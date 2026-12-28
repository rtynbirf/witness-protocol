# -*- coding: utf-8 -*-
"""Испытания внутренней летописи свидетельств."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ledger import LEDGER, append_witness, verify_ledger

SAMPLE = {
    "schema": "witness/1",
    "witness_id": "WP-0001",
    "claim": {"предмет": "тест", "суть": "проверка цепи свидетельств", "тело": "test/repo"},
    "evidence": {
        "run_id": "run-test", "sha": "0123456789abcdef01234567",
        "такт": "2026-12-28", "artifacts": ["artifact.txt"],
        "test_command": "python3 -m unittest", "test_cases": 4
    },
    "status": {"execution_status": "PASSED", "acceptance_status": "IMPLEMENTED_NOT_ACCEPTED"},
    "limitations": ["тестовая запись не является приёмкой Хозяина"],
    "utc": "2026-12-28T12:00:00Z",
    "actor": "test"
}


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "witness").mkdir()
        self.witness = self.root / "witness" / "WP-0001.json"
        self.witness.write_text(json.dumps(SAMPLE, ensure_ascii=False), encoding="utf-8")
        self.ledger = self.root / "ledger.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def test_committed_seed_is_valid(self):
        root = Path(__file__).resolve().parents[1]
        self.assertEqual(verify_ledger(LEDGER, root=root), (True, 1, "цепь цела"))

    def test_append_and_verify(self):
        entry = append_witness(self.witness, self.ledger, self.root)
        self.assertEqual(entry["seq"], 1)
        self.assertEqual(entry["prev_hash"], "0" * 64)
        self.assertEqual(verify_ledger(self.ledger, self.root), (True, 1, "цепь цела"))

    def test_tampered_witness_detected(self):
        append_witness(self.witness, self.ledger, self.root)
        changed = dict(SAMPLE)
        changed["claim"] = dict(SAMPLE["claim"], суть="подмена свидетельства")
        self.witness.write_text(json.dumps(changed, ensure_ascii=False), encoding="utf-8")
        ok, _, message = verify_ledger(self.ledger, self.root)
        self.assertFalse(ok)
        self.assertIn("содержимое свидетельства изменено", message)

    def test_tampered_ledger_detected(self):
        append_witness(self.witness, self.ledger, self.root)
        raw = self.ledger.read_text(encoding="utf-8").replace("WP-0001", "WP-0002")
        self.ledger.write_text(raw, encoding="utf-8")
        ok, _, message = verify_ledger(self.ledger, self.root)
        self.assertFalse(ok)
        self.assertIn("entry_hash", message)

    def test_duplicate_refused(self):
        append_witness(self.witness, self.ledger, self.root)
        with self.assertRaisesRegex(ValueError, "уже внесено"):
            append_witness(self.witness, self.ledger, self.root)

    def test_chain_linked(self):
        append_witness(self.witness, self.ledger, self.root)
        second = dict(SAMPLE, witness_id="WP-0002")
        second_path = self.root / "witness" / "WP-0002.json"
        second_path.write_text(json.dumps(second, ensure_ascii=False), encoding="utf-8")
        entry = append_witness(second_path, self.ledger, self.root)
        first = json.loads(self.ledger.read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(entry["prev_hash"], first["entry_hash"])
        self.assertEqual(verify_ledger(self.ledger, self.root), (True, 2, "цепь цела"))


if __name__ == "__main__":
    unittest.main()
