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

from fsm_kernel import KernelError, transition, update_authority_signed
from fsm_verifier import VerificationError, verify_ledger
from authority_crypto import canonical_json

GOOD = {key: True for key in (
    "inventory_complete", "scope_known", "tests_defined", "tests_passed",
    "diff_bounded", "non_destructive", "secrets_clear", "evidence_present",
    "ledger_valid", "reversible",
)}
PROOF = hashlib.sha256(b"signed-authority-integration").hexdigest()


def public_b64(key):
    raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def signed_envelope(root, actor_key, actor, key_id, policy, previous_hash):
    certificate_body = {
        "actor": actor,
        "key_id": key_id,
        "public_key": public_b64(actor_key),
        "root_key_id": "test-root",
    }
    certificate = {
        **certificate_body,
        "root_signature": base64.b64encode(
            root.sign(canonical_json(certificate_body))
        ).decode("ascii"),
    }
    policy_hash = hashlib.sha256(canonical_json(policy)).hexdigest()
    signed_body = {
        "version": 1,
        "created_by": actor,
        "key_id": key_id,
        "previous_hash": previous_hash,
        "policy_hash": policy_hash,
    }
    return {
        "version": 1,
        "created_by": actor,
        "key_id": key_id,
        "previous_hash": previous_hash,
        "policy": policy,
        "certificate": certificate,
        "signature": base64.b64encode(
            actor_key.sign(canonical_json(signed_body))
        ).decode("ascii"),
    }


class SignedAuthorityIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "ledger.sqlite"
        self.authority = Path(self.tmp.name) / "authority.json"
        self.authority.write_text(json.dumps({
            "version": 1,
            "actors": {
                "authority-admin": ["manage_authority"],
                "ci-runner": ["execute_transition"],
            },
        }), encoding="utf-8")
        self.patch = patch("fsm_kernel.AUTHORITY_FILE", self.authority)
        self.patch.start()
        self.root = Ed25519PrivateKey.generate()
        self.admin = Ed25519PrivateKey.generate()
        self.runner = Ed25519PrivateKey.generate()
        self.roots = {"test-root": public_b64(self.root)}
        transition(self.db, event_id="bootstrap", actor="ci-runner",
                   proof_sha256=PROOF, facts=GOOD)
        with sqlite3.connect(self.db) as db:
            self.previous_hash = db.execute(
                "SELECT policy_hash FROM authority_versions WHERE version=1"
            ).fetchone()[0]

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def policy(self):
        return {
            "version": 1,
            "actors": {
                "authority-admin": ["manage_authority"],
                "ci-runner": ["execute_transition"],
            },
        }

    def test_signed_update_is_stored_and_replayed(self):
        envelope = signed_envelope(
            self.root, self.admin, "authority-admin", "admin-key-1",
            self.policy(), self.previous_hash,
        )
        result = update_authority_signed(
            self.db, envelope=envelope, trusted_roots=self.roots,
        )
        self.assertEqual(result["signature_status"], "VALID")
        verified = verify_ledger(self.db, trusted_roots=self.roots)
        self.assertTrue(verified["valid"])
        self.assertEqual(verified["authority_signatures"]["signed_versions"], 1)
        self.assertEqual(verified["authority_signatures"]["unsigned_versions"], 1)
        self.assertEqual(verified["status"], "PARTIAL")

    def test_certified_but_unauthorized_actor_cannot_update_policy(self):
        envelope = signed_envelope(
            self.root, self.runner, "ci-runner", "runner-key-1",
            self.policy(), self.previous_hash,
        )
        with self.assertRaisesRegex(KernelError, "lacks manage_authority"):
            update_authority_signed(
                self.db, envelope=envelope, trusted_roots=self.roots,
            )
        with sqlite3.connect(self.db) as db:
            count = db.execute(
                "SELECT COUNT(*) FROM authority_versions"
            ).fetchone()[0]
        self.assertEqual(count, 1)

    def test_missing_external_roots_keeps_signed_history_partial(self):
        envelope = signed_envelope(
            self.root, self.admin, "authority-admin", "admin-key-1",
            self.policy(), self.previous_hash,
        )
        update_authority_signed(
            self.db, envelope=envelope, trusted_roots=self.roots,
        )
        self.assertEqual(verify_ledger(self.db)["status"], "PARTIAL")
        self.assertEqual(
            verify_ledger(self.db)["authority_signatures"]["status"],
            "ROOTS_NOT_SUPPLIED",
        )

    def test_stored_creator_must_match_signed_creator(self):
        envelope = signed_envelope(
            self.root, self.admin, "authority-admin", "admin-key-1",
            self.policy(), self.previous_hash,
        )
        update_authority_signed(
            self.db, envelope=envelope, trusted_roots=self.roots,
        )
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE authority_versions SET created_by='ci-runner' WHERE version=2"
            )
        with self.assertRaisesRegex(VerificationError, "creator column does not match"):
            verify_ledger(self.db, trusted_roots=self.roots)


if __name__ == "__main__":
    unittest.main()
