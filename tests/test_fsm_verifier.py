import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fsm import decide
from fsm_kernel import KernelError, transition, update_authority
from fsm_verifier import VerificationError, _derive_next_state, verify_ledger

GOOD = {key: True for key in (
    "inventory_complete", "scope_known", "tests_defined", "tests_passed",
    "diff_bounded", "non_destructive", "secrets_clear", "evidence_present",
    "ledger_valid", "reversible",
)}
PROOF = hashlib.sha256(b"independent-verifier-test").hexdigest()

def _rehash_authority_records(conn: sqlite3.Connection) -> None:
    """Recompute the integrity chain after a deliberate metadata rewrite.

    This lets semantic verifier tests get past the lower-level tamper detector
    and exercise the specific invariant they are intended to test.
    """
    rows = conn.execute(
        "SELECT version, policy_json, policy_hash, previous_hash, created_by, "
        "created_at, effective_seq FROM authority_versions ORDER BY version"
    ).fetchall()
    previous_record_hash = None
    for row in rows:
        body = {
            "version": int(row[0]), "policy_json": row[1],
            "policy_hash": row[2], "previous_hash": row[3],
            "created_by": row[4], "created_at": row[5],
            "effective_seq": int(row[6]) if row[6] is not None else None,
            "previous_record_hash": previous_record_hash,
        }
        encoded = json.dumps(body, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
        record_hash = hashlib.sha256(encoded).hexdigest()
        conn.execute(
            "UPDATE authority_versions SET previous_record_hash=?, record_hash=? WHERE version=?",
            (previous_record_hash, record_hash, row[0]),
        )
        previous_record_hash = record_hash



class IndependentVerifierTests(unittest.TestCase):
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

    def tearDown(self):
        self.authority_patch.stop()
        self.tmp.cleanup()

    def build_valid_ledger(self):
        for index in range(6):
            transition(self.db, event_id=f"independent-{index}", actor="ci-runner",
                       proof_sha256=PROOF, facts=GOOD)

    def test_independent_replay_accepts_valid_ledger(self):
        self.build_valid_ledger()
        result = verify_ledger(self.db)
        self.assertTrue(result["valid"])
        self.assertEqual(result["state"], "DONE")
        self.assertEqual(result["seq"], 6)
        self.assertEqual(result["verifier"], "independent-fsm-verifier-v1")

    def test_verifier_does_not_import_executor_policy(self):
        self.build_valid_ledger()
        with patch("fsm.decide", side_effect=AssertionError("executor called")):
            self.assertTrue(verify_ledger(self.db)["valid"])

    def test_missing_database_is_not_created(self):
        missing = self.root / "missing.sqlite"
        with self.assertRaises(VerificationError):
            verify_ledger(missing)
        self.assertFalse(missing.exists())

    def test_read_only_connection_rejects_writes(self):
        self.build_valid_ledger()
        uri = self.db.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("DELETE FROM events")
        finally:
            conn.close()

    def test_rehashed_but_illegal_transition_is_rejected_independently(self):
        transition(self.db, event_id="first", actor="ci-runner",
                   proof_sha256=PROOF, facts=GOOD)
        conn = sqlite3.connect(self.db)
        row = conn.execute(
            "SELECT seq,event_id,prev_hash,from_state,actor,proof_sha256,facts_json,canon_version,authority_version,authority_hash "
            "FROM events"
        ).fetchone()
        seq, event_id, prev_hash, from_state, actor, proof, facts_json, canon, authority_version, authority_hash = row
        body = {
            "seq": seq, "event_id": event_id, "prev_hash": prev_hash,
            "from_state": from_state, "to_state": "DONE", "actor": actor,
            "proof_sha256": proof, "facts": json.loads(facts_json),
            "canon_version": canon, "authority_version": authority_version,
            "authority_hash": authority_hash,
        }
        encoded = json.dumps(body, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
        forged_hash = hashlib.sha256(encoded).hexdigest()
        conn.execute("UPDATE events SET to_state='DONE', event_hash=?", (forged_hash,))
        conn.execute("UPDATE kernel_meta SET state='DONE', head_hash=?", (forged_hash,))
        conn.commit()
        conn.close()
        with self.assertRaisesRegex(VerificationError, "independent Canon replay"):
            verify_ledger(self.db)

    def test_differential_conformance_over_all_boolean_fact_vectors(self):
        from itertools import product

        keys = (
            "inventory_complete", "scope_known", "tests_defined", "tests_passed",
            "diff_bounded", "non_destructive", "secrets_clear", "evidence_present",
            "ledger_valid", "reversible",
        )
        for values in product((False, True), repeat=len(keys)):
            facts = dict(zip(keys, values))
            for state in ("OBSERVE", "VALIDATE", "PLAN", "APPLY", "VERIFY", "RECORD"):
                expected = decide(state, facts)["state"]
                if expected in ("HALT", "QUARANTINE"):
                    with self.assertRaises(VerificationError):
                        _derive_next_state(state, facts)
                else:
                    self.assertEqual(_derive_next_state(state, facts), expected)

    def test_policy_hash_tampering_is_rejected(self):
        self.build_valid_ledger()
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE authority_versions SET policy_hash=? WHERE version=1", ("0" * 64,))
        conn.commit()
        conn.close()
        with self.assertRaisesRegex(VerificationError, "policy hash mismatch"):
            verify_ledger(self.db)

    def test_historical_policy_is_used_after_revocation(self):
        transition(self.db, event_id="before-revoke", actor="ci-runner",
                   proof_sha256=PROOF, facts=GOOD)
        update_authority(self.db, actor="authority-admin", policy={
            "version": 1, "actors": {
                "ci-runner": ["read_only"],
                "authority-admin": ["manage_authority"],
            }
        })
        result = verify_ledger(self.db)
        self.assertEqual(result["status"], "VALID")
        self.assertEqual(result["authority_head"], 2)

    def test_authority_version_creator_must_be_authorized_by_previous_policy(self):
        transition(self.db, event_id="before-authority-change", actor="ci-runner",
                   proof_sha256=PROOF, facts=GOOD)
        update_authority(self.db, actor="authority-admin", policy={
            "version": 1, "actors": {
                "ci-runner": ["execute_transition"],
                "authority-admin": ["manage_authority"],
            }
        })
        conn = sqlite3.connect(self.db)
        conn.execute(
            "UPDATE authority_versions SET created_by='ci-runner' WHERE version=2"
        )
        _rehash_authority_records(conn)
        conn.commit()
        conn.close()
        with self.assertRaisesRegex(
            VerificationError,
            "authority version creator lacked manage_authority in the previous policy",
        ):
            verify_ledger(self.db)

    def test_missing_historical_version_is_rejected(self):
        transition(self.db, event_id="bound", actor="ci-runner",
                   proof_sha256=PROOF, facts=GOOD)
        conn = sqlite3.connect(self.db)
        conn.execute("DELETE FROM authority_versions WHERE version=1")
        conn.commit()
        conn.close()
        # Deleting the head version fails closed either at head binding or sequence walk.
        with self.assertRaisesRegex(
            VerificationError,
            r"version sequence is discontinuous|authority head does not match version history",
        ):
            verify_ledger(self.db)

    def test_future_authority_version_cannot_authorize_past_event(self):
        transition(self.db, event_id="before-policy-change", actor="ci-runner",
                   proof_sha256=PROOF, facts=GOOD)
        update_authority(self.db, actor="authority-admin", policy={
            "version": 1, "actors": {
                "ci-runner": ["execute_transition"],
                "authority-admin": ["manage_authority"],
            }
        })
        conn = sqlite3.connect(self.db)
        row = conn.execute(
            "SELECT seq,event_id,prev_hash,from_state,to_state,actor,proof_sha256,"
            "facts_json,canon_version,authority_version,authority_hash FROM events"
        ).fetchone()
        (seq, event_id, prev_hash, from_state, to_state, actor, proof, facts_json, canon,
         _old_version, _old_hash) = row
        policy_hash = conn.execute(
            "SELECT policy_hash FROM authority_versions WHERE version=2"
        ).fetchone()[0]
        body = {
            "seq": seq, "event_id": event_id, "prev_hash": prev_hash,
            "from_state": from_state, "to_state": to_state, "actor": actor,
            "proof_sha256": proof, "facts": json.loads(facts_json),
            "canon_version": canon, "authority_version": 2,
            "authority_hash": policy_hash,
        }
        encoded = json.dumps(body, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
        forged_hash = hashlib.sha256(encoded).hexdigest()
        conn.execute(
            "UPDATE events SET authority_version=2, authority_hash=?, event_hash=?",
            (policy_hash, forged_hash),
        )
        conn.execute("UPDATE kernel_meta SET head_hash=? WHERE singleton=1",
                     (forged_hash,))
        conn.commit()
        conn.close()
        with self.assertRaisesRegex(
            VerificationError, "before its effective sequence"
        ):
            verify_ledger(self.db)

    def test_terminal_state_cannot_accept_another_event(self):
        self.build_valid_ledger()
        with self.assertRaises(KernelError):
            transition(self.db, event_id="after-done", actor="ci-runner",
                       proof_sha256=PROOF, facts=GOOD)
        self.assertEqual(verify_ledger(self.db)["state"], "DONE")

    def test_concurrent_append_does_not_break_replay(self):
        def append(event_id):
            transition(self.db, event_id=event_id, actor="ci-runner",
                       proof_sha256=PROOF, facts=GOOD)

        append("first")
        real_connect = sqlite3.connect
        fired = []

        def traced_connect(*args, **kwargs):
            conn = real_connect(*args, **kwargs)
            if kwargs.get("uri"):
                def on_statement(sql):
                    if sql.startswith("SELECT * FROM events") and not fired:
                        fired.append(True)
                        with patch("sqlite3.connect", real_connect):
                            append("concurrent")
                conn.set_trace_callback(on_statement)
            return conn

        with patch("sqlite3.connect", traced_connect):
            result = verify_ledger(self.db)
        self.assertTrue(fired)
        self.assertEqual(result["seq"], 1)


    def test_authority_record_created_at_tampering_is_rejected(self):
        transition(self.db, event_id="before-created-at-tamper", actor="ci-runner",
                   proof_sha256=PROOF, facts=GOOD)
        update_authority(self.db, actor="authority-admin", policy={
            "version": 1, "actors": {
                "ci-runner": ["execute_transition"],
                "authority-admin": ["manage_authority"],
                "observer": ["read_only"],
            }
        })
        conn = sqlite3.connect(self.db)
        conn.execute(
            "UPDATE authority_versions SET created_at=? WHERE version=2",
            ("2099-01-01T00:00:00+00:00",),
        )
        conn.commit()
        conn.close()
        with self.assertRaisesRegex(VerificationError, "authority record hash mismatch"):
            verify_ledger(self.db)

    def test_authority_record_rejects_creator_swap_between_authorized_admins(self):
        self.authority.write_text(json.dumps({
            "version": 1,
            "actors": {
                "ci-runner": ["execute_transition"],
                "authority-admin": ["manage_authority"],
                "backup-admin": ["manage_authority"],
            },
        }), encoding="utf-8")
        transition(self.db, event_id="before-creator-swap", actor="ci-runner",
                   proof_sha256=PROOF, facts=GOOD)
        update_authority(self.db, actor="authority-admin", policy={
            "version": 1, "actors": {
                "ci-runner": ["execute_transition"],
                "authority-admin": ["manage_authority"],
                "backup-admin": ["manage_authority"],
                "observer": ["read_only"],
            }
        })
        conn = sqlite3.connect(self.db)
        conn.execute(
            "UPDATE authority_versions SET created_by='backup-admin' WHERE version=2"
        )
        conn.commit()
        conn.close()
        with self.assertRaisesRegex(VerificationError, "authority record hash mismatch"):
            verify_ledger(self.db)


    def test_authority_record_hash_chain_rejects_missing_intermediate_anchor(self):
        transition(self.db, event_id="before-record-gap", actor="ci-runner",
                   proof_sha256=PROOF, facts=GOOD)
        update_authority(self.db, actor="authority-admin", policy={
            "version": 1, "actors": {
                "ci-runner": ["execute_transition"],
                "authority-admin": ["manage_authority"],
            }
        })
        update_authority(self.db, actor="authority-admin", policy={
            "version": 1, "actors": {
                "ci-runner": ["execute_transition"],
                "authority-admin": ["manage_authority"],
                "observer": ["read_only"],
            }
        })
        conn = sqlite3.connect(self.db)
        conn.execute(
            "UPDATE authority_versions SET record_hash=NULL WHERE version=2"
        )
        conn.commit()
        conn.close()
        with self.assertRaisesRegex(
            VerificationError, "authority record hash chain has a gap"
        ):
            verify_ledger(self.db)

    def test_legacy_unanchored_prefix_can_continue_as_partial_with_new_hash_chain(self):
        transition(self.db, event_id="legacy-prefix-event", actor="ci-runner",
                   proof_sha256=PROOF, facts=GOOD)
        conn = sqlite3.connect(self.db)
        # Simulate a pre-integrity registry: the historical row has no trusted anchor.
        conn.execute(
            "UPDATE authority_versions SET record_hash=NULL, previous_record_hash=NULL "
            "WHERE version=1"
        )
        conn.commit()
        conn.close()

        update_authority(self.db, actor="authority-admin", policy={
            "version": 1, "actors": {
                "ci-runner": ["execute_transition"],
                "authority-admin": ["manage_authority"],
                "observer": ["read_only"],
            }
        })
        result = verify_ledger(self.db)
        self.assertTrue(result["valid"])
        self.assertEqual(result["status"], "PARTIAL")

        conn = sqlite3.connect(self.db)
        legacy_hash, new_hash, new_previous = conn.execute(
            "SELECT "
            "(SELECT record_hash FROM authority_versions WHERE version=1), "
            "(SELECT record_hash FROM authority_versions WHERE version=2), "
            "(SELECT previous_record_hash FROM authority_versions WHERE version=2)"
        ).fetchone()
        conn.close()
        self.assertIsNone(legacy_hash)
        self.assertIsNotNone(new_hash)
        self.assertIsNone(new_previous)

    def test_internal_hash_chain_cannot_detect_a_fully_rewritten_registry(self):
        # This is an explicit trust-boundary test, not an accepted security guarantee:
        # anyone able to rewrite the whole database and recompute every hash can replace
        # the internally consistent history unless an external anchor/signature exists.
        self.authority.write_text(json.dumps({
            "version": 1,
            "actors": {
                "ci-runner": ["execute_transition"],
                "authority-admin": ["manage_authority"],
                "backup-admin": ["manage_authority"],
            },
        }), encoding="utf-8")
        transition(self.db, event_id="before-full-rewrite", actor="ci-runner",
                   proof_sha256=PROOF, facts=GOOD)
        update_authority(self.db, actor="authority-admin", policy={
            "version": 1, "actors": {
                "ci-runner": ["execute_transition"],
                "authority-admin": ["manage_authority"],
                "backup-admin": ["manage_authority"],
                "observer": ["read_only"],
            }
        })

        conn = sqlite3.connect(self.db)
        conn.execute(
            "UPDATE authority_versions SET created_by='backup-admin', "
            "created_at='2099-01-01T00:00:00+00:00' WHERE version=2"
        )
        _rehash_authority_records(conn)
        conn.commit()
        conn.close()

        result = verify_ledger(self.db)
        self.assertTrue(result["valid"])
        self.assertEqual(result["status"], "VALID")


if __name__ == "__main__":
    unittest.main()
