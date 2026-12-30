#!/usr/bin/env python3
"""Independent, read-only replay verifier for the FSM-KERNEL SQLite ledger.

This module deliberately does not import fsm.py or fsm_kernel.py. Its policy
implementation is separately written so replay can detect executor defects.
It verifies ledger structure and transition legality, not actor identity or
the truth/provenance of external evidence.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from authority_crypto import AuthoritySignatureError, verify_signed_authority

INITIAL_STATE = "OBSERVE"
CANON_VERSION = "1"
ZERO_HASH = "0" * 64
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
REQUIRED_FACTS = (
    "inventory_complete",
    "scope_known",
    "tests_defined",
    "tests_passed",
    "diff_bounded",
    "non_destructive",
    "secrets_clear",
    "evidence_present",
    "ledger_valid",
    "reversible",
)
TERMINAL_STATES = frozenset(("DONE", "HALT"))


class VerificationError(Exception):
    """Raised when a ledger cannot be independently verified."""


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _hash_event(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _derive_next_state(state: str, facts: Any) -> str:
    """Independent executable statement of Canon v1 transition semantics."""
    known = {
        "OBSERVE", "VALIDATE", "PLAN", "APPLY", "VERIFY", "RECORD",
        "DONE", "QUARANTINE", "HALT",
    }
    if state not in known:
        raise VerificationError("unknown source state")
    if state in TERMINAL_STATES:
        raise VerificationError("event follows a terminal state")
    if not isinstance(facts, dict):
        raise VerificationError("facts must be an object")
    for name in REQUIRED_FACTS:
        if name not in facts or type(facts[name]) is not bool:
            raise VerificationError("missing or non-boolean fact: " + name)
    if facts["secrets_clear"] is False:
        raise VerificationError("secret criterion failed")
    if state == "OBSERVE":
        return "VALIDATE"
    if state == "VALIDATE":
        if not (facts["inventory_complete"] and facts["scope_known"] and facts["tests_defined"]):
            raise VerificationError("incomplete inventory, scope, or test definition")
        return "PLAN"
    if state == "PLAN":
        if not (facts["diff_bounded"] and facts["non_destructive"] and facts["reversible"]):
            raise VerificationError("unsafe plan")
        return "APPLY"
    if state == "APPLY":
        return "VERIFY"
    if state == "VERIFY":
        if not facts["tests_passed"]:
            raise VerificationError("acceptance tests failed")
        if not (facts["evidence_present"] and facts["ledger_valid"]):
            raise VerificationError("evidence or ledger criterion failed")
        return "RECORD"
    if state == "RECORD":
        return "DONE"
    raise VerificationError("state has no permitted transition")


def _canonical_policy(actors: dict[str, list[str]]) -> str:
    return json.dumps({"version": 1, "actors": actors}, ensure_ascii=False,
                      sort_keys=True, separators=(",", ":"))


def _verify_authority_registry(
    db: sqlite3.Connection,
) -> tuple[dict[int, dict[str, list[str]]], int, dict[int, int | None]]:
    tables = {r["name"] for r in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    has_versions = "authority_versions" in tables
    has_head = "authority_head" in tables
    if not has_versions and not has_head:
        # Legacy ledger predating the registry: replay remains useful, but authority is UNKNOWN.
        return {}, 0, {}
    if has_versions != has_head:
        raise VerificationError("authority registry is incomplete")
    versions: dict[int, dict[str, list[str]]] = {}
    effective_sequences: dict[int, int | None] = {}
    version_columns = {r["name"] for r in db.execute("PRAGMA table_info(authority_versions)")}
    has_effective_seq = "effective_seq" in version_columns
    previous_hash = None
    expected = 1
    for row in db.execute("SELECT * FROM authority_versions ORDER BY version"):
        if row["version"] != expected:
            raise VerificationError("authority version sequence is discontinuous")
        try:
            policy = json.loads(row["policy_json"])
        except (TypeError, json.JSONDecodeError) as exc:
            raise VerificationError("invalid historical authority policy JSON") from exc
        if not isinstance(policy, dict) or set(policy) != {"version", "actors"} or policy["version"] != 1:
            raise VerificationError("invalid historical authority policy shape")
        actors = policy["actors"]
        if not isinstance(actors, dict):
            raise VerificationError("invalid historical authority actors")
        normalized = {}
        for actor, caps in actors.items():
            if (not isinstance(actor, str) or not actor or not isinstance(caps, list)
                    or any(not isinstance(c, str) or not c for c in caps)
                    or len(caps) != len(set(caps))):
                raise VerificationError("invalid historical authority actor entry")
            normalized[actor] = sorted(caps)
        canonical = _canonical_policy(normalized)
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if canonical != row["policy_json"] or digest != row["policy_hash"]:
            raise VerificationError("historical authority policy hash mismatch")
        if row["previous_hash"] != previous_hash:
            raise VerificationError("authority version predecessor hash mismatch")
        creator = row["created_by"]
        if not isinstance(creator, str) or not creator:
            raise VerificationError("authority version has an invalid creator")
        envelope_present = (
            "envelope_json" in version_columns and row["envelope_json"] is not None
        )
        if expected > 1 and not envelope_present:
            # Unsigned rows require manage_authority membership in the previous
            # policy. Signed rows are instead authorized by a root-certified
            # signature, verified by _verify_signed_envelopes when roots are
            # supplied, and reported as ROOTS_NOT_SUPPLIED when they are not.
            previous_policy = versions[expected - 1]
            if "manage_authority" not in previous_policy.get(creator, []):
                raise VerificationError(
                    "authority version creator lacked manage_authority in the previous policy"
                )
        versions[int(row["version"])] = normalized
        effective_sequences[int(row["version"])] = (
            int(row["effective_seq"]) if has_effective_seq and row["effective_seq"] is not None else None
        )
        previous_hash = digest
        expected += 1
    head = db.execute("SELECT current_version FROM authority_head WHERE singleton=1").fetchone()
    if head is None or head["current_version"] != len(versions) or not versions:
        raise VerificationError("authority head does not match version history")
    return versions, int(head["current_version"]), effective_sequences


def _verify_signed_envelopes(
    db: sqlite3.Connection, trusted_roots: Any,
    authority_versions: dict[int, dict[str, list[str]]],
) -> dict[str, Any]:
    """Verify stored signed authority envelopes; report unsigned history honestly.

    authority_crypto is the shared cryptographic primitive, not the kernel:
    importing it does not compromise independent Canon replay. No trust root is
    ever read from the database or from an envelope itself.
    """
    tables = {r["name"] for r in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    if "authority_versions" not in tables:
        return {"status": "UNSIGNED_HISTORY", "signed_versions": 0,
                "unsigned_versions": 0}
    version_columns = {r["name"] for r in db.execute(
        "PRAGMA table_info(authority_versions)")}
    if "envelope_json" not in version_columns:
        return {"status": "UNSIGNED_HISTORY", "signed_versions": 0,
                "unsigned_versions": 0}
    signed = unsigned = 0
    for row in db.execute(
        "SELECT version, policy_json, policy_hash, previous_hash, created_by, envelope_json "
        "FROM authority_versions ORDER BY version"
    ):
        if row["envelope_json"] is None:
            unsigned += 1
            continue
        try:
            envelope = json.loads(row["envelope_json"])
        except (TypeError, json.JSONDecodeError) as exc:
            raise VerificationError(
                "stored signed authority envelope is not valid JSON") from exc
        if trusted_roots is None:
            signed += 1
            continue
        try:
            verdict = verify_signed_authority(
                envelope, trusted_roots,
                expected_previous_hash=row["previous_hash"],
            )
        except AuthoritySignatureError as exc:
            raise VerificationError(
                "signed authority version %s failed verification: %s"
                % (row["version"], exc)) from exc
        if verdict["created_by"] != row["created_by"]:
            raise VerificationError(
                "signed authority version %s creator column does not match its signature"
                % row["version"])
        previous_policy = authority_versions.get(int(row["version"]) - 1)
        if previous_policy is None or "manage_authority" not in previous_policy.get(
            verdict["created_by"], []
        ):
            raise VerificationError(
                "signed authority version %s creator lacked manage_authority in the previous policy"
                % row["version"])
        try:
            policy = envelope["policy"]
            canonical = json.dumps(
                policy, ensure_ascii=False, sort_keys=True,
                separators=(",", ":"))
            if (canonical != row["policy_json"]
                    or verdict["policy_hash"] != row["policy_hash"]):
                raise VerificationError(
                    "signed authority version %s policy does not match its "
                    "stored binding" % row["version"])
        except (TypeError, KeyError) as exc:
            raise VerificationError(
                "signed authority version %s envelope is malformed"
                % row["version"]) from exc
        signed += 1
    if signed == 0:
        status = "UNSIGNED_HISTORY"
    elif trusted_roots is None:
        status = "ROOTS_NOT_SUPPLIED"
    elif unsigned:
        status = "PARTIAL_UNSIGNED_HISTORY"
    else:
        status = "SIGNED_CHAIN_VALID"
    return {
        "status": status, "signed_versions": signed,
        "unsigned_versions": unsigned,
    }


def verify_ledger(
    db_path: str | Path, *, trusted_roots: Any = None
) -> dict[str, Any]:
    """Independently replay Canon and historical authority snapshots read-only.

    trusted_roots, when supplied, additionally verifies stored signed authority
    envelopes against operator-pinned Ed25519 roots. Roots never come from the
    repository, database, or envelopes themselves.
    """
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    try:
        db = sqlite3.connect(uri, uri=True, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
    except sqlite3.Error as exc:
        raise VerificationError("ledger unavailable for read-only verification") from exc
    try:
        db.execute("BEGIN")
        meta = db.execute("SELECT * FROM kernel_meta WHERE singleton=1").fetchone()
        if meta is None or meta["canon_version"] != CANON_VERSION:
            raise VerificationError("missing metadata or unsupported Canon version")
        versions, head_version, effective_sequences = _verify_authority_registry(db)
        signature_report = _verify_signed_envelopes(db, trusted_roots, versions)
        authority_timeline_complete = bool(versions) and all(
            value is not None for value in effective_sequences.values()
        )
        event_columns = {r["name"] for r in db.execute("PRAGMA table_info(events)")}
        has_authority = {"authority_version", "authority_hash"} <= event_columns
        expected_seq, previous_hash, state = 1, ZERO_HASH, INITIAL_STATE
        seen_ids: set[str] = set()
        partial = signature_report["status"] != "SIGNED_CHAIN_VALID"
        for row in db.execute("SELECT * FROM events ORDER BY seq"):
            if row["seq"] != expected_seq or row["prev_hash"] != previous_hash:
                raise VerificationError("ledger sequence or predecessor mismatch")
            if row["event_id"] in seen_ids or not isinstance(row["event_id"], str) or not row["event_id"]:
                raise VerificationError("duplicate or invalid event identifier")
            if not isinstance(row["actor"], str) or not row["actor"]:
                raise VerificationError("invalid actor field")
            if row["canon_version"] != CANON_VERSION:
                raise VerificationError("event Canon version mismatch")
            if not isinstance(row["proof_sha256"], str) or not HASH_RE.fullmatch(row["proof_sha256"]):
                raise VerificationError("invalid evidence digest reference")
            try:
                facts = json.loads(row["facts_json"])
            except (TypeError, json.JSONDecodeError) as exc:
                raise VerificationError("invalid facts JSON") from exc
            if row["from_state"] != state:
                raise VerificationError("source state does not match replay state")
            expected_state = _derive_next_state(state, facts)
            if row["to_state"] != expected_state:
                raise VerificationError("recorded transition violates independent Canon replay")
            body = {
                "seq": row["seq"], "event_id": row["event_id"],
                "prev_hash": row["prev_hash"], "from_state": row["from_state"],
                "to_state": row["to_state"], "actor": row["actor"],
                "proof_sha256": row["proof_sha256"], "facts": facts,
                "canon_version": row["canon_version"],
            }
            if has_authority:
                av, ah = row["authority_version"], row["authority_hash"]
                if av is None and ah is None:
                    partial = True
                elif av is None or ah is None:
                    raise VerificationError("incomplete event authority binding")
                else:
                    event_version = int(av)
                    policy = versions.get(event_version)
                    if policy is None:
                        raise VerificationError("event references missing authority version")
                    activation = effective_sequences.get(event_version)
                    if activation is None:
                        partial = True
                    elif row["seq"] < activation:
                        raise VerificationError("event references an authority version before its effective sequence")
                    if authority_timeline_complete:
                        active_versions = [
                            version for version, effective in effective_sequences.items()
                            if effective is not None and effective <= row["seq"]
                        ]
                        if not active_versions or event_version != max(active_versions):
                            raise VerificationError("event does not reference the authority version effective at its sequence")
                    else:
                        partial = True
                    canonical = _canonical_policy(policy)
                    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                    if digest != ah:
                        raise VerificationError("event authority hash mismatch")
                    if "execute_transition" not in policy.get(row["actor"], []):
                        raise VerificationError("historical actor lacked execute_transition")
                    body["authority_version"] = int(av)
                    body["authority_hash"] = ah
            else:
                partial = True
            if not isinstance(row["event_hash"], str) or not HASH_RE.fullmatch(row["event_hash"]):
                raise VerificationError("invalid event hash")
            calculated = _hash_event(body)
            if calculated != row["event_hash"]:
                raise VerificationError("event hash mismatch")
            seen_ids.add(row["event_id"])
            previous_hash, state = calculated, expected_state
            expected_seq += 1
        actual_seq = expected_seq - 1
        if (meta["seq"] != actual_seq or meta["head_hash"] != previous_hash
                or meta["state"] != state):
            raise VerificationError("materialized state differs from independent replay")
        return {
            "valid": True, "status": "PARTIAL" if partial else "VALID",
            "seq": actual_seq, "state": state, "head_hash": previous_hash,
            "canon_version": CANON_VERSION,
            "authority_head": head_version,
            "authority_timeline_complete": authority_timeline_complete,
            "authority_signatures": signature_report,
            "verifier": "independent-fsm-verifier-v1",
        }
    except sqlite3.Error as exc:
        raise VerificationError("invalid ledger schema or unreadable contents") from exc
    finally:
        db.close()
