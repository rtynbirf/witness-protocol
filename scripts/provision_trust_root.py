#!/usr/bin/env python3
"""Provision the production Ed25519 trust root ON THE OPERATOR'S MACHINE.

The private key is generated here and never leaves this machine: it is written
with 0600 permissions to the path you choose, and only the public key and its
key_id are printed for pinning into operator configuration (trusted_roots).
No network access, no repository writes, no key upload — by design.

Usage:
    python3 scripts/provision_trust_root.py <output-private-key-path> [key-id]

Then pin the printed public key, e.g.:
    trusted_roots = {"<key-id>": "<printed-public-key>"}
"""
import base64
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def main() -> int:
    if len(sys.argv) < 2 or len(sys.argv) > 3:
        print(__doc__)
        return 2
    private_path = Path(sys.argv[1]).expanduser().resolve()
    key_id = sys.argv[2] if len(sys.argv) == 3 else (
        "authority-root-" + datetime.now(timezone.utc).strftime("%Y%m%d"))
    if private_path.exists():
        print(f"refusing to overwrite existing file: {private_path}", file=sys.stderr)
        return 1
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    private_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(private_pem)
    public_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_b64 = base64.b64encode(public_raw).decode("ascii")
    fingerprint = hashlib.sha256(public_raw).hexdigest()[:16]
    print(json.dumps({
        "key_id": key_id,
        "public_key_base64": public_b64,
        "public_sha256_fingerprint": fingerprint,
        "private_key_path": str(private_path),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "note": "pin public_key_base64 in operator trusted_roots config; "
                "keep the private key offline and backed up by the owner only",
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
