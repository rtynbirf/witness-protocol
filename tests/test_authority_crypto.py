import base64
import copy
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from authority_crypto import (
    AuthoritySignatureError,
    canonical_json,
    verify_signed_authority,
)


def public_b64(private_key):
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


class SignedAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.root = Ed25519PrivateKey.generate()
        self.actor = Ed25519PrivateKey.generate()
        self.roots = {"offline-root-2026": public_b64(self.root)}
        self.policy = {
            "version": 1,
            "actors": {
                "authority-admin": ["manage_authority"],
                "ci-runner": ["execute_transition"],
            },
        }
        actor_public = public_b64(self.actor)
        certificate_body = {
            "actor": "authority-admin",
            "key_id": "authority-admin-key-1",
            "public_key": actor_public,
            "root_key_id": "offline-root-2026",
        }
        certificate = {
            **certificate_body,
            "root_key_id": "offline-root-2026",
            "root_signature": base64.b64encode(
                self.root.sign(canonical_json(certificate_body))
            ).decode("ascii"),
        }
        import hashlib
        policy_hash = hashlib.sha256(canonical_json(self.policy)).hexdigest()
        signed_body = {
            "version": 1,
            "created_by": "authority-admin",
            "key_id": "authority-admin-key-1",
            "previous_hash": None,
            "policy_hash": policy_hash,
        }
        self.envelope = {
            "version": 1,
            "created_by": "authority-admin",
            "key_id": "authority-admin-key-1",
            "previous_hash": None,
            "policy": self.policy,
            "certificate": certificate,
            "signature": base64.b64encode(
                self.actor.sign(canonical_json(signed_body))
            ).decode("ascii"),
        }

    def test_valid_root_certified_policy(self):
        result = verify_signed_authority(
            self.envelope, self.roots, expected_previous_hash=None
        )
        self.assertEqual(result["status"], "VALID")
        self.assertEqual(result["created_by"], "authority-admin")

    def test_policy_tampering_is_rejected(self):
        changed = copy.deepcopy(self.envelope)
        changed["policy"]["actors"]["ci-runner"] = ["manage_authority"]
        with self.assertRaisesRegex(AuthoritySignatureError, "signature verification failed"):
            verify_signed_authority(changed, self.roots, expected_previous_hash=None)

    def test_policy_signature_tampering_is_rejected(self):
        changed = copy.deepcopy(self.envelope)
        changed["signature"] = base64.b64encode(b"x" * 64).decode("ascii")
        with self.assertRaises(AuthoritySignatureError):
            verify_signed_authority(changed, self.roots, expected_previous_hash=None)

    def test_creator_substitution_is_rejected(self):
        changed = copy.deepcopy(self.envelope)
        changed["created_by"] = "attacker"
        with self.assertRaisesRegex(AuthoritySignatureError, "identity does not match"):
            verify_signed_authority(changed, self.roots, expected_previous_hash=None)

    def test_actor_public_key_substitution_is_rejected(self):
        changed = copy.deepcopy(self.envelope)
        changed["certificate"]["public_key"] = public_b64(Ed25519PrivateKey.generate())
        with self.assertRaises(AuthoritySignatureError):
            verify_signed_authority(changed, self.roots, expected_previous_hash=None)

    def test_untrusted_root_is_rejected(self):
        with self.assertRaisesRegex(AuthoritySignatureError, "not externally trusted"):
            verify_signed_authority(self.envelope, {}, expected_previous_hash=None)

    def test_root_certificate_tampering_is_rejected(self):
        changed = copy.deepcopy(self.envelope)
        changed["certificate"]["actor"] = "attacker"
        with self.assertRaisesRegex(AuthoritySignatureError, "identity does not match"):
            verify_signed_authority(changed, self.roots, expected_previous_hash=None)

    def test_predecessor_binding_is_mandatory(self):
        with self.assertRaises(TypeError):
            verify_signed_authority(self.envelope, self.roots)

    def test_predecessor_mismatch_is_rejected(self):
        with self.assertRaisesRegex(AuthoritySignatureError, "predecessor mismatch"):
            verify_signed_authority(self.envelope, self.roots,
                                    expected_previous_hash="a" * 64)


if __name__ == "__main__":
    unittest.main()
