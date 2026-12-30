"""E3 experiment: demonstrate the current self-modification boundary.

These tests are intentionally test-only. They do not change the FSM kernel,
Canon, verifier, or production branch. They record what the current verifier
does when its executable criterion is replaced while the persisted version
label remains unchanged.
"""
import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import fsm_verifier
from fsm_kernel import AUTHORITY_FILE, transition
from fsm_verifier import VerificationError, verify_ledger

GOOD = {name: True for name in (
    "inventory_complete", "scope_known", "tests_defined", "tests_passed",
    "diff_bounded", "non_destructive", "secrets_clear", "evidence_present",
    "ledger_valid", "reversible",
)}
PROOF = hashlib.sha256(b"e3-self-modification-experiment").hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"))


class VerifierSelfModificationExperiment(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "ledger.sqlite"
        self.authority = self.root / "authority.json"
        self.authority.write_text(json.dumps({
            "version": 1,
            "actors": {
                "ci-runner": ["execute_transition"],
                "authority-admin": ["manage_authority"],
            },
        }), encoding="utf-8")
        self.authority_patch = patch("fsm_kernel.AUTHORITY_FILE", self.authority)
        self.authority_patch.start()
        transition(self.db, event_id="e3-origin", actor="ci-runner",
                   proof_sha256=PROOF, facts=GOOD)

    def tearDown(self):
        self.authority_patch.stop()
        self.tmp.cleanup()

    def rewrite_single_event_for_new_criterion(self):
        with sqlite3.connect(self.db) as db:
            row = db.execute(
                "SELECT seq,event_id,prev_hash,from_state,actor,proof_sha256,"
                "facts_json,canon_version,authority_version,authority_hash "
                "FROM events WHERE seq=1"
            ).fetchone()
            (seq, event_id, prev_hash, from_state, actor, proof, facts_json,
             canon, authority_version, authority_hash) = row
            body = {
                "seq": seq, "event_id": event_id, "prev_hash": prev_hash,
                "from_state": from_state, "to_state": "PLAN", "actor": actor,
                "proof_sha256": proof, "facts": json.loads(facts_json),
                "canon_version": canon,
                "authority_version": authority_version,
                "authority_hash": authority_hash,
            }
            digest = hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()
            db.execute("UPDATE events SET to_state='PLAN', event_hash=? WHERE seq=1",
                       (digest,))
            db.execute(
                "UPDATE kernel_meta SET state='PLAN', head_hash=? WHERE singleton=1",
                (digest,),
            )

    def test_e3_b_changed_criterion_and_verifier_can_self_accept_without_transition_record(self):
        # State A: the original implementation accepts the original ledger.
        self.assertEqual(verify_ledger(self.db)["status"], "VALID")

        # Attacker/developer changes the recorded result and recomputes local hashes.
        # The old verifier rejects this history under the original Canon v1.
        self.rewrite_single_event_for_new_criterion()
        with self.assertRaisesRegex(
            VerificationError, "independent Canon replay"
        ):
            verify_ledger(self.db)

        # State C: replace the executable criterion but keep the persisted label "1".
        # No A->B->C transition record, approval evidence, or predecessor contract
        # is introduced. The new implementation now accepts the rewritten history.
        original = fsm_verifier._derive_next_state

        def changed_criterion(state, facts):
            if state == "OBSERVE":
                return "PLAN"
            return original(state, facts)

        with patch.object(fsm_verifier, "_derive_next_state", changed_criterion):
            result = verify_ledger(self.db)

        self.assertTrue(result["valid"])
        self.assertEqual(result["status"], "VALID")
        self.assertEqual(result["canon_version"], "1")
        self.assertEqual(result["state"], "PLAN")

    def test_e2_unknown_canon_version_is_rejected_not_migrated(self):
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE kernel_meta SET canon_version='2' WHERE singleton=1"
            )
            db.execute("UPDATE events SET canon_version='2' WHERE seq=1")
        with self.assertRaisesRegex(VerificationError, "unsupported Canon version"):
            verify_ledger(self.db)


if __name__ == "__main__":
    unittest.main()
