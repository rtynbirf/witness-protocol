import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fsm_kernel import AUTHORITY_FILE, KernelError, transition, verify_ledger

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

    def revoke(self):
        self.authority.write_text('{"version": 1, "actors": {}}', encoding="utf-8")

    def test_revocation_while_waiting_for_lock_is_honoured(self):
        import fsm_kernel
        real = fsm_kernel._connect

        def connect_then_revoke(path):
            db = real(path)
            self.revoke()
            return db

        with patch("fsm_kernel._connect", connect_then_revoke):
            with self.assertRaises(KernelError):
                self.move("late")
        self.assertEqual(verify_ledger(self.db)["seq"], 0)

    def test_revocation_before_commit_rolls_back(self):
        from fsm import decide

        def decide_then_revoke(state, facts):
            self.revoke()
            return decide(state, facts)

        with patch("fsm_kernel.decide", decide_then_revoke):
            with self.assertRaises(KernelError):
                self.move("revoked")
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

    def test_rehashed_but_illegal_transition_is_rejected(self):
        self.move("first")
        import sqlite3
        conn = sqlite3.connect(self.db)
        row = conn.execute("SELECT seq,event_id,prev_hash,from_state,to_state,actor,"
                           "proof_sha256,facts_json,canon_version FROM events").fetchone()
        seq, event_id, prev_hash, from_state, _, actor, proof, facts_json, canon = row
        body = {
            "seq": seq, "event_id": event_id, "prev_hash": prev_hash,
            "from_state": from_state, "to_state": "APPLY", "actor": actor,
            "proof_sha256": proof, "facts": json.loads(facts_json),
            "canon_version": canon,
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
