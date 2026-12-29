"""Ed25519 verification for externally anchored authority policy envelopes.

Trust roots are supplied by the verifier operator, never loaded from the
repository or the envelope being verified. This module is deliberately
read-only: it verifies an envelope but does not create or rotate trust roots.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_UNSET = object()


class AuthoritySignatureError(ValueError):
    """Raised when an authority envelope is malformed or not trusted."""


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _decode_key(value: Any, label: str) -> bytes:
    if not isinstance(value, str):
        raise AuthoritySignatureError(label + " must be base64 text")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise AuthoritySignatureError(label + " is not valid base64") from exc
    if len(raw) != 32:
        raise AuthoritySignatureError(label + " must encode a 32-byte Ed25519 key")
    return raw


def _decode_signature(value: Any, label: str) -> bytes:
    if not isinstance(value, str):
        raise AuthoritySignatureError(label + " must be base64 text")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise AuthoritySignatureError(label + " is not valid base64") from exc
    if len(raw) != 64:
        raise AuthoritySignatureError(label + " must encode a 64-byte Ed25519 signature")
    return raw


def _verify(public_key: bytes, signature: bytes, message: bytes, label: str) -> None:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError) as exc:
        raise AuthoritySignatureError(label + " signature verification failed") from exc


def verify_signed_authority(
    envelope: Mapping[str, Any],
    trusted_roots: Mapping[str, str],
    *,
    expected_previous_hash: str | None | object = _UNSET,
) -> dict[str, str]:
    """Verify root-certified actor key and actor-signed authority policy.

    trusted_roots maps externally pinned root key IDs to base64 raw Ed25519
    public keys. It must come from operator-controlled configuration, not from
    the repository, database, or envelope.
    """
    required = {
        "version", "created_by", "key_id", "previous_hash", "policy",
        "certificate", "signature",
    }
    if not isinstance(envelope, Mapping) or set(envelope) != required:
        raise AuthoritySignatureError("authority envelope has an invalid shape")
    if envelope["version"] != 1:
        raise AuthoritySignatureError("unsupported authority envelope version")
    creator = envelope["created_by"]
    key_id = envelope["key_id"]
    previous_hash = envelope["previous_hash"]
    if not isinstance(creator, str) or not creator:
        raise AuthoritySignatureError("invalid authority creator")
    if not isinstance(key_id, str) or not key_id:
        raise AuthoritySignatureError("invalid authority key_id")
    if previous_hash is not None and (
        not isinstance(previous_hash, str) or not _HEX64.fullmatch(previous_hash)
    ):
        raise AuthoritySignatureError("invalid previous authority hash")
    if expected_previous_hash is not _UNSET and previous_hash != expected_previous_hash:
        raise AuthoritySignatureError("authority predecessor mismatch")

    policy = envelope["policy"]
    if (not isinstance(policy, dict) or set(policy) != {"version", "actors"}
            or policy["version"] != 1 or not isinstance(policy["actors"], dict)):
        raise AuthoritySignatureError("invalid authority policy")
    normalized: dict[str, list[str]] = {}
    for actor, capabilities in policy["actors"].items():
        if (not isinstance(actor, str) or not actor or not isinstance(capabilities, list)
                or any(not isinstance(item, str) or not item for item in capabilities)
                or len(capabilities) != len(set(capabilities))):
            raise AuthoritySignatureError("invalid authority actor entry")
        normalized[actor] = sorted(capabilities)
    if canonical_json(policy) != canonical_json({"version": 1, "actors": normalized}):
        raise AuthoritySignatureError("authority policy is not canonical")

    cert = envelope["certificate"]
    cert_fields = {"actor", "key_id", "public_key", "root_key_id", "root_signature"}
    if not isinstance(cert, dict) or set(cert) != cert_fields:
        raise AuthoritySignatureError("actor key certificate has an invalid shape")
    if cert["actor"] != creator or cert["key_id"] != key_id:
        raise AuthoritySignatureError("certificate identity does not match policy creator")
    root_id = cert["root_key_id"]
    if not isinstance(root_id, str) or root_id not in trusted_roots:
        raise AuthoritySignatureError("certificate root is not externally trusted")

    root_public = _decode_key(trusted_roots[root_id], "trusted root public key")
    actor_public = _decode_key(cert["public_key"], "actor public key")
    root_signature = _decode_signature(cert["root_signature"], "root certificate")
    certificate_body = {
        "actor": creator, "key_id": key_id, "public_key": cert["public_key"],
        "root_key_id": root_id,
    }
    _verify(root_public, root_signature, canonical_json(certificate_body),
            "root certificate")

    policy_hash = hashlib.sha256(canonical_json(policy)).hexdigest()
    signed_body = {
        "version": 1,
        "created_by": creator,
        "key_id": key_id,
        "previous_hash": previous_hash,
        "policy_hash": policy_hash,
    }
    signature = _decode_signature(envelope["signature"], "authority policy")
    _verify(actor_public, signature, canonical_json(signed_body), "authority policy")
    return {
        "status": "VALID",
        "created_by": creator,
        "key_id": key_id,
        "root_key_id": root_id,
        "policy_hash": policy_hash,
        "previous_hash": previous_hash or "",
    }
