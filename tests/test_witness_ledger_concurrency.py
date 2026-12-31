# -*- coding: utf-8 -*-
"""Cross-process regression tests for witness ledger append serialization."""
import json
import multiprocessing
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ledger import append_witness, verify_ledger

SAMPLE = {
    "schema": "witness/1",
    "witness_id": "WP-CONCURRENT",
    "claim": {"предмет": "тест", "суть": "конкурентная запись", "тело": "test/repo"},
    "evidence": {
        "run_id": "run-concurrent", "sha": "0123456789abcdef01234567",
        "такт": "2026-12-31", "artifacts": ["artifact.txt"],
        "test_command": "python3 -m unittest", "test_cases": 1
    },
    "status": {"execution_status": "PASSED", "acceptance_status": "IMPLEMENTED_NOT_ACCEPTED"},
    "limitations": ["тестовая запись не является приёмкой"],
    "utc": "2026-12-31T12:00:00Z",
    "actor": "test"
}


def append_worker(witness_path, ledger_path, root, barrier, result_queue):
    barrier.wait()
    try:
        entry = append_witness(witness_path, ledger_path, root)
        result_queue.put(("ok", entry["seq"]))
    except ValueError as exc:
        result_queue.put(("rejected", str(exc)))


class ConcurrentLedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.witness_dir = self.root / "witness"
        self.witness_dir.mkdir()
        self.ledger = self.root / "ledger.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def write_witness(self, witness_id):
        record = dict(SAMPLE, witness_id=witness_id)
        path = self.witness_dir / (witness_id + ".json")
        path.write_text(json.dumps(record, ensure_ascii=False), encoding="utf-8")
        return str(path)

    def run_race(self, paths):
        ctx = multiprocessing.get_context("fork" if os.name != "nt" else "spawn")
        barrier = ctx.Barrier(len(paths))
        queue = ctx.Queue()
        processes = [
            ctx.Process(target=append_worker,
                        args=(path, str(self.ledger), str(self.root), barrier, queue))
            for path in paths
        ]
        for process in processes:
            process.start()
        results = [queue.get(timeout=20) for _ in processes]
        for process in processes:
            process.join(20)
            self.assertFalse(process.is_alive(), "writer process did not exit")
            self.assertEqual(process.exitcode, 0)
        return results

    def test_concurrent_distinct_appends_form_one_linear_chain(self):
        paths = [self.write_witness("WP-RACE-A"), self.write_witness("WP-RACE-B")]
        results = self.run_race(paths)
        self.assertEqual(sum(result[0] == "ok" for result in results), 2)
        ok, count, message = verify_ledger(self.ledger, root=self.root)
        self.assertTrue(ok, message)
        self.assertEqual(count, 2)
        entries = [json.loads(line) for line in self.ledger.read_text().splitlines()]
        self.assertEqual([entry["seq"] for entry in entries], [1, 2])
        self.assertEqual(entries[1]["prev_hash"], entries[0]["entry_hash"])

    def test_concurrent_duplicate_appends_accept_exactly_one(self):
        path = self.write_witness("WP-RACE-DUP")
        results = self.run_race([path, path])
        self.assertEqual(sum(result[0] == "ok" for result in results), 1)
        self.assertEqual(sum(result[0] == "rejected" for result in results), 1)
        ok, count, message = verify_ledger(self.ledger, root=self.root)
        self.assertTrue(ok, message)
        self.assertEqual(count, 1)

    def test_truncated_tail_is_not_silently_extended(self):
        path = self.write_witness("WP-TRUNCATED")
        self.ledger.write_bytes(b'{"seq":1')
        with self.assertRaisesRegex(ValueError, "последняя запись"):
            append_witness(path, self.ledger, self.root)
        self.assertEqual(self.ledger.read_bytes(), b'{"seq":1')


if __name__ == "__main__":
    unittest.main(verbosity=2)
