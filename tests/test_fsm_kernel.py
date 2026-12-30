import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fsm_kernel import AUTHORITY_FILE, KernelError, transition, update_authority, verify_ledger
from authority_test_helpers import make_signed_authority

GOOD = {k: True for k in (
    "inventory_complete", "scope_known", "tests_defined", "tests_passed",
    "diff_bounded", "non_destructive", "secrets_clear", "evidence_present",
    "ledger_valid", "reversible",
)}
PROOF = hashlib.sha256(b"proof-reference-only").hexdigest()


class KernelTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "ledger.sqlite"
        self.authority = self.root / "authority.json"
        self.authority.write_text(json.dumps({
            "version": 1,
            "actors": {
                "ci-runner": ["execute_transition"],
                "observer": ["read_only"],
                "authority-admin": ["manage_authority"],
            },
        }), encoding="utf-8")
        self.authority_patch = patch("fsm_kernel.AUTHORITY_FILE", self.authority)
        self.authority_patch.start()

    def tearDown(self):
        self.authority_patch.stop()
        self.tmp.cleanup()

    def move(self, event_id, facts=GOOD):
        return transition(self.db, event_id=event_id, actor="ci-runner",
                          proof_sha256=PROOF, facts=facts)

    def test_state_is_derived_and_happy_path_is_sequential(self):
        expected = ["VALIDATE", "PLAN", "APPLY", "VERIFY", "RECORD", "DONE"]
        for index, state in enumerate(expected):
            self.assertEqual(self.move(f"evt-{index}")["state"], state)
        self.assertEqual(verify_ledger(self.db)["state"], "DONE")

    def test_caller_cannot_supply_or_jump_state(self):
        with self.assertRaises(TypeError):
            transition(self.db, event_id="jump", actor="ci-runner",
                       proof_sha256=PROOF, facts=GOOD, state="APPLY")

    def test_caller_cannot_supply_authority(self):
        with self.assertRaises(TypeError):
            transition(self.db, event_id="forged", actor="ci-runner",
                       proof_sha256=PROOF, facts=GOOD,
                       authority={"forged": ["execute_transition"]})

    def test_manifest_controls_capabilities(self):
        with self.assertRaises(KernelError):
            transition(self.db, event_id="read-only", actor="observer",
                       proof_sha256=PROOF, facts=GOOD)

    def test_unknown_actor_is_rejected(self):
        with self.assertRaises(KernelError):
            transition(self.db, event_id="unknown", actor="self-appointed",
                       proof_sha256=PROOF, facts=GOOD)

    def test_invalid_manifest_fails_closed(self):
        self.authority.write_text('{"version": 2, "actors": {}}', encoding="utf-8")
        with self.assertRaises(KernelError):
            self.move("no-manifest")

    def test_duplicate_event_is_rejected(self):
        self.move("same-event")
        with self.assertRaises(KernelError):
            self.move("same-event")

    def test_missing_proof_is_rejected(self):
        with self.assertRaises(KernelError):
            transition(self.db, event_id="no-proof", actor="ci-runner",
                       proof_sha256="", facts=GOOD)

    def test_failed_criteria_do_not_advance_state(self):
        self.move("observe")
        self.move("validate")  # now in PLAN, where diff_bounded is enforced
        with self.assertRaises(KernelError):
            self.move("unsafe", dict(GOOD, diff_bounded=False))
        self.assertEqual(verify_ledger(self.db)["seq"], 2)

    def test_revocation_is_atomic_and_honoured(self):
        self.move("bootstrap")
        policy = {
            "version": 1,
            "actors": {
                "ci-runner": ["read_only"],
                "observer": ["read_only"],
                "authority-admin": ["manage_authority"],
            },
        }
        envelope, roots = make_signed_authority(self.db, "authority-admin", policy)
        update_authority(self.db, envelope=envelope, trusted_roots=roots)
        with self.assertRaisesRegex(KernelError, "lacks execute_transition"):
            self.move("after-revocation")
        self.assertEqual(verify_ledger(self.db)["seq"], 1)

    def test_policy_change_requires_separate_capability(self):
        self.move("bootstrap")
        with self.assertRaisesRegex(KernelError, "lacks manage_authority"):
            policy = {
                "version": 1, "actors": {"ci-runner": ["execute_transition"]}
            }
            envelope, roots = make_signed_authority(self.db, "ci-runner", policy)
            update_authority(self.db, envelope=envelope, trusted_roots=roots)
        self.assertEqual(verify_ledger(self.db)["authority_head"], 1)

    def test_two_real_writer_threads_serialize(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        barrier = threading.Barrier(2)
        def run(event_id):
            barrier.wait(timeout=5)
            return self.move(event_id)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(run, ("thread-a", "thread-b")))
        self.assertEqual(sorted(r["seq"] for r in results), [1, 2])
        self.assertEqual(verify_ledger(self.db)["seq"], 2)

    def test_insert_failure_rolls_back_event_and_state(self):
        import sqlite3
        self.move("bootstrap")
        conn = sqlite3.connect(self.db)
        conn.execute("CREATE TRIGGER reject_event BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'injected insert failure'); END")
        conn.commit()
        conn.close()
        with self.assertRaises(sqlite3.IntegrityError):
            self.move("must-rollback")
        self.assertEqual(verify_ledger(self.db)["seq"], 1)
    def test_tampering_is_detected(self):
        self.move("first")
        import sqlite3
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE events SET to_state='DONE' WHERE event_id='first'")
        conn.commit()
        conn.close()
        with self.assertRaises(KernelError):
            verify_ledger(self.db)

    def test_rehashed_but_illegal_transition_is_rejected(self):
        self.move("first")
        import sqlite3
        conn = sqlite3.connect(self.db)
        row = conn.execute("SELECT seq,event_id,prev_hash,from_state,to_state,actor,"
                           "proof_sha256,facts_json,canon_version,authority_version,authority_hash FROM events").fetchone()
        seq, event_id, prev_hash, from_state, _, actor, proof, facts_json, canon, authority_version, authority_hash = row
        body = {
            "seq": seq, "event_id": event_id, "prev_hash": prev_hash,
            "from_state": from_state, "to_state": "APPLY", "actor": actor,
            "proof_sha256": proof, "facts": json.loads(facts_json),
            "canon_version": canon, "authority_version": authority_version,
            "authority_hash": authority_hash,
        }
        encoded = json.dumps(body, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
        forged_hash = hashlib.sha256(encoded).hexdigest()
        conn.execute("UPDATE events SET to_state='APPLY', event_hash=? WHERE event_id=?",
                     (forged_hash, event_id))
        conn.execute("UPDATE kernel_meta SET state='APPLY', head_hash=? WHERE singleton=1",
                     (forged_hash,))
        conn.commit()
        conn.close()
        with self.assertRaisesRegex(KernelError, "forbidden by the Canon"):
            verify_ledger(self.db)

    def test_verifier_does_not_create_missing_database(self):
        missing = self.root / "must-not-be-created.sqlite"
        with self.assertRaises(KernelError):
            verify_ledger(missing)
        self.assertFalse(missing.exists())


if __name__ == "__main__":
    unittest.main()
