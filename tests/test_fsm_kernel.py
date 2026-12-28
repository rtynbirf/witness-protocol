import hashlib
import tempfile
import unittest
from pathlib import Path

from fsm_kernel import KernelError, transition, verify_ledger

GOOD = {k: True for k in (
    "inventory_complete", "scope_known", "tests_defined", "tests_passed",
    "diff_bounded", "non_destructive", "secrets_clear", "evidence_present",
    "ledger_valid", "reversible",
)}
AUTHORITY = {"ci-runner": ["execute_transition"], "observer": ["read_only"]}
PROOF = hashlib.sha256(b"independent-proof-reference").hexdigest()


class KernelTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "ledger.sqlite"

    def tearDown(self):
        self.tmp.cleanup()

    def move(self, event_id, facts=GOOD):
        return transition(self.db, event_id=event_id, actor="ci-runner",
                          proof_sha256=PROOF, facts=facts, authority=AUTHORITY)

    def test_state_is_derived_and_happy_path_is_sequential(self):
        expected = ["VALIDATE", "PLAN", "APPLY", "VERIFY", "RECORD", "DONE"]
        for index, state in enumerate(expected):
            self.assertEqual(self.move(f"evt-{index}")["state"], state)
        self.assertEqual(verify_ledger(self.db)["state"], "DONE")

    def test_caller_cannot_supply_or_jump_state(self):
        # The API has no state parameter; a fresh ledger can only start at OBSERVE.
        with self.assertRaises(KernelError):
            transition(self.db, event_id="jump", actor="ci-runner",
                       proof_sha256=PROOF, facts=GOOD,
                       authority=AUTHORITY, state="APPLY")

    def test_duplicate_event_is_rejected(self):
        self.move("same-event")
        with self.assertRaises(KernelError):
            self.move("same-event")

    def test_unauthorized_actor_is_rejected(self):
        with self.assertRaises(KernelError):
            transition(self.db, event_id="unauthorized", actor="observer",
                       proof_sha256=PROOF, facts=GOOD, authority=AUTHORITY)

    def test_missing_proof_is_rejected(self):
        with self.assertRaises(KernelError):
            transition(self.db, event_id="no-proof", actor="ci-runner",
                       proof_sha256="", facts=GOOD, authority=AUTHORITY)

    def test_failed_criteria_do_not_advance_state(self):
        with self.assertRaises(KernelError):
            self.move("unsafe", dict(GOOD, diff_bounded=False))
        self.assertEqual(verify_ledger(self.db)["seq"], 0)

    def test_tampering_is_detected(self):
        self.move("first")
        import sqlite3
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE events SET to_state='DONE' WHERE event_id='first'")
        conn.commit()
        conn.close()
        with self.assertRaises(KernelError):
            verify_ledger(self.db)


if __name__ == "__main__":
    unittest.main()
