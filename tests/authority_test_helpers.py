import base64
import hashlib
import sqlite3

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from authority_crypto import canonical_json


def _public_b64(key):
    raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def make_signed_authority(db_path, actor, policy):
    """Create an isolated test-only root, actor certificate, and bound envelope."""
    root = Ed25519PrivateKey.generate()
    actor_key = Ed25519PrivateKey.generate()
    roots = {"test-root": _public_b64(root)}
    with sqlite3.connect(db_path) as db:
        previous_hash = db.execute(
            "SELECT v.policy_hash FROM authority_head h "
            "JOIN authority_versions v ON v.version=h.current_version "
            "WHERE h.singleton=1"
        ).fetchone()[0]
    key_id = actor + "-test-key"
    certificate_body = {
        "actor": actor,
        "key_id": key_id,
        "public_key": _public_b64(actor_key),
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
    envelope = {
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
    return envelope, roots
