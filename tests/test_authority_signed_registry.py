"""Increment 2: signed envelopes wired into the SQLite authority registry.

Covers: verify-before-write, predecessor binding to the live head, atomic
rollback on rejection, honest unsigned-history reporting, tamper detection in
stored envelopes, and root-authorized recovery without manifest membership.
"""
import base64
import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from authority_crypto import canonical_json
from fsm_kernel import KernelError, transition, update_authority_signed, verify_ledger
from fsm_verifier import VerificationError

GOOD = {k: True for k in (
    "inventory_complete", "scope_known", "tests_defined", "tests_passed",
    "diff_bounded", "non_destructive", "secrets_clear", "evidence_present",
    "ledger_valid", "reversible",
)}
PROOF = hashlib.sha256(b"proof-reference-only").hexdigest()


def public_b64(private_key):
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


class SignedRegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root_dir = Path(self.tmp.name)
        self.db = self.root_dir / "ledger.sqlite"
        authority = self.root_dir / "authority.json"
        authority.write_text(json.dumps({
            "version": 1,
            "actors": {
                "ci-runner": ["execute_transition"],
                "observer": ["read_only"],
                "authority-admin": ["manage_authority"],
            },
        }), encoding="utf-8")
        self.authority_patch = patch("fsm_kernel.AUTHORITY_FILE", authority)
        self.authority_patch.start()
        # Bootstrap the registry (v1, unsigned) with one recorded transition.
        transition(self.db, event_id="evt-0", actor="ci-runner",
                   proof_sha256=PROOF, facts=GOOD)
        self.root_key = Ed25519PrivateKey.generate()
        self.roots = {"offline-root-2026": public_b64(self.root_key)}

    def tearDown(self):
        self.authority_patch.stop()
        self.tmp.cleanup()

    def make_envelope(self, policy, previous_hash, *, creator="authority-admin",
                      key_id="authority-admin-key-1",
                      root_id="offline-root-2026", actor_key=None):
        actor_key = actor_key or Ed25519PrivateKey.generate()
        certificate_body = {
            "actor": creator, "key_id": key_id,
            "public_key": public_b64(actor_key), "root_key_id": root_id,
        }
        certificate = dict(certificate_body, root_signature=base64.b64encode(
            self.root_key.sign(canonical_json(certificate_body))).decode("ascii"))
        policy_hash = hashlib.sha256(canonical_json(policy)).hexdigest()
        signed_body = {
            "version": 1, "created_by": creator, "key_id": key_id,
            "previous_hash": previous_hash, "policy_hash": policy_hash,
        }
        return dict(
            version=1, created_by=creator, key_id=key_id,
            previous_hash=previous_hash, policy=policy, certificate=certificate,
            signature=base64.b64encode(
                actor_key.sign(canonical_json(signed_body))).decode("ascii"),
        )

    def head_hash(self):
        db = sqlite3.connect(self.db)
        try:
            row = db.execute(
                "SELECT v.policy_hash FROM authority_versions v "
                "JOIN authority_head h ON h.current_version = v.version"
            ).fetchone()
            return row[0]
        finally:
            db.close()

    def signed_policy(self, creator="authority-admin"):
        return {"version": 1, "actors": {
            creator: ["manage_authority"],
            "ci-runner": ["execute_transition"],
        }}

    def test_signed_update_appends_version_and_chain_verifies(self):
        result = update_authority_signed(
            self.db, envelope=self.make_envelope(
                self.signed_policy(), self.head_hash()),
            trusted_roots=self.roots)
        self.assertEqual(result["authority_version"], 2)
        self.assertEqual(result["signature_status"], "VALID")
        report = verify_ledger(self.db, trusted_roots=self.roots)
        self.assertTrue(report["valid"])
        self.assertEqual(report["authority_head"], 2)
        self.assertEqual(report["status"], "PARTIAL")
        self.assertFalse(report["authority_trust_established"])
        self.assertEqual(report["authority_signatures"]["status"],
                         "PARTIAL_UNSIGNED_HISTORY")
        self.assertEqual(report["authority_signatures"]["signed_versions"], 1)
        self.assertEqual(report["authority_signatures"]["unsigned_versions"], 1)

    def test_wrong_predecessor_rejected_atomically(self):
        envelope = self.make_envelope(
            self.signed_policy(), "0" * 64)  # не привязан к живому head
        with self.assertRaises(KernelError):
            update_authority_signed(self.db, envelope=envelope,
                                    trusted_roots=self.roots)
        self.assertEqual(
            verify_ledger(self.db)["authority_head"], 1)  # откат целостен

    def test_untrusted_root_rejected(self):
        envelope = self.make_envelope(self.signed_policy(), self.head_hash())
        with self.assertRaises(KernelError):
            update_authority_signed(self.db, envelope=envelope,
                                    trusted_roots={"other-root": "A" * 64})

    def test_tampered_stored_envelope_detected_by_verifier(self):
        update_authority_signed(
            self.db, envelope=self.make_envelope(
                self.signed_policy(), self.head_hash()),
            trusted_roots=self.roots)
        db = sqlite3.connect(self.db)
        try:
            row = db.execute(
                "SELECT envelope_json FROM authority_versions WHERE version=2"
            ).fetchone()
            forged = json.loads(row[0])
            forged["policy"]["actors"]["ci-runner"] = ["manage_authority"]
            db.execute("UPDATE authority_versions SET envelope_json=? WHERE version=2",
                       (json.dumps(forged),))
            db.commit()
        finally:
            db.close()
        with self.assertRaises((VerificationError, KernelError)):
            verify_ledger(self.db, trusted_roots=self.roots)

    def test_unsigned_history_reported_honestly(self):
        report = verify_ledger(self.db, trusted_roots=self.roots)
        self.assertTrue(report["valid"])
        self.assertEqual(report["status"], "PARTIAL")
        self.assertFalse(report["authority_trust_established"])
        self.assertEqual(report["authority_signatures"]["status"],
                         "UNSIGNED_HISTORY")
        self.assertEqual(report["authority_signatures"]["signed_versions"], 0)

    def test_roots_not_supplied_reported_not_faked(self):
        update_authority_signed(
            self.db, envelope=self.make_envelope(
                self.signed_policy(), self.head_hash()),
            trusted_roots=self.roots)
        report = verify_ledger(self.db)  # корни не переданы
        self.assertTrue(report["valid"])
        self.assertEqual(report["status"], "PARTIAL")
        self.assertFalse(report["authority_trust_established"])
        self.assertEqual(report["authority_signatures"]["status"],
                         "ROOTS_NOT_SUPPLIED")
        self.assertEqual(report["authority_signatures"]["signed_versions"], 1)

    def test_root_authorized_recovery_without_manifest_membership(self):
        # recovery-admin отсутствует в политике v1: право даёт корневая подпись,
        # а не членство в прежней политике (это и есть внешняя якорная власть).
        result = update_authority_signed(
            self.db, envelope=self.make_envelope(
                self.signed_policy(creator="recovery-admin"), self.head_hash(),
                creator="recovery-admin", key_id="recovery-key-1"),
            trusted_roots=self.roots)
        self.assertEqual(result["created_by"], "recovery-admin")
        report = verify_ledger(self.db, trusted_roots=self.roots)
        self.assertTrue(report["valid"])
        self.assertEqual(report["status"], "PARTIAL")
        self.assertFalse(report["authority_trust_established"])
        self.assertEqual(report["authority_signatures"]["status"],
                         "PARTIAL_UNSIGNED_HISTORY")

    def test_events_after_signed_update_bind_to_new_version(self):
        update_authority_signed(
            self.db, envelope=self.make_envelope(
                self.signed_policy(), self.head_hash()),
            trusted_roots=self.roots)
        moved = transition(self.db, event_id="evt-1", actor="ci-runner",
                           proof_sha256=PROOF, facts=GOOD)
        self.assertEqual(moved["authority_version"], 2)
        report = verify_ledger(self.db, trusted_roots=self.roots)
        self.assertTrue(report["valid"])


if __name__ == "__main__":
    unittest.main()
