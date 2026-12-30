"""Ephemeral Ed25519 fixtures for authority-registry tests.

Private keys are generated in memory per test; no production trust root is
created, persisted, or committed.
"""
import base64
import hashlib
import json
import sqlite3

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from authority_crypto import canonical_json
from fsm_kernel import update_authority_signed


def public_b64(private_key):
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def new_test_root():
    root_key = Ed25519PrivateKey.generate()
    return root_key, {"test-root": public_b64(root_key)}


def append_signed_policy(db_path, policy, root_key, trusted_roots, *, creator="authority-admin"):
    db = sqlite3.connect(db_path)
    try:
        previous_hash = db.execute(
            "SELECT v.policy_hash FROM authority_versions v "
            "JOIN authority_head h ON h.current_version=v.version"
        ).fetchone()[0]
    finally:
        db.close()
    actor_key = Ed25519PrivateKey.generate()
    key_id = creator + "-test-key"
    certificate_body = {
        "actor": creator, "key_id": key_id,
        "public_key": public_b64(actor_key), "root_key_id": "test-root",
    }
    certificate = dict(
        certificate_body,
        root_signature=base64.b64encode(
            root_key.sign(canonical_json(certificate_body))
        ).decode("ascii"),
    )
    policy_hash = hashlib.sha256(canonical_json(policy)).hexdigest()
    signed_body = {
        "version": 1, "created_by": creator, "key_id": key_id,
        "previous_hash": previous_hash, "policy_hash": policy_hash,
    }
    envelope = {
        "version": 1, "created_by": creator, "key_id": key_id,
        "previous_hash": previous_hash, "policy": policy,
        "certificate": certificate,
        "signature": base64.b64encode(
            actor_key.sign(canonical_json(signed_body))
        ).decode("ascii"),
    }
    return update_authority_signed(
        db_path, envelope=envelope, trusted_roots=trusted_roots
    )
