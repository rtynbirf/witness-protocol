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


def verify_ledger(db_path: str | Path) -> dict[str, Any]:
    """Verify an existing SQLite ledger without creating or mutating it."""
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    try:
        db = sqlite3.connect(uri, uri=True, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
    except sqlite3.Error as exc:
        raise VerificationError("ledger unavailable for read-only verification") from exc

    try:
        db.execute("BEGIN")  # metadata and events must come from one snapshot
        meta = db.execute("SELECT * FROM kernel_meta WHERE singleton=1").fetchone()
        if meta is None:
            raise VerificationError("missing ledger metadata")
        if meta["canon_version"] != CANON_VERSION:
            raise VerificationError("unsupported Canon version")

        expected_seq = 1
        previous_hash = ZERO_HASH
        state = INITIAL_STATE
        seen_ids: set[str] = set()

        for row in db.execute("SELECT * FROM events ORDER BY seq"):
            if row["seq"] != expected_seq:
                raise VerificationError("non-contiguous event sequence")
            if row["prev_hash"] != previous_hash:
                raise VerificationError("previous hash mismatch")
            if row["event_id"] in seen_ids:
                raise VerificationError("duplicate event identifier")
            if not isinstance(row["event_id"], str) or not row["event_id"]:
                raise VerificationError("invalid event identifier")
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
                "seq": row["seq"],
                "event_id": row["event_id"],
                "prev_hash": row["prev_hash"],
                "from_state": row["from_state"],
                "to_state": row["to_state"],
                "actor": row["actor"],
                "proof_sha256": row["proof_sha256"],
                "facts": facts,
                "canon_version": row["canon_version"],
            }
            if not isinstance(row["event_hash"], str) or not HASH_RE.fullmatch(row["event_hash"]):
                raise VerificationError("invalid event hash")
            calculated = _hash_event(body)
            if calculated != row["event_hash"]:
                raise VerificationError("event hash mismatch")

            seen_ids.add(row["event_id"])
            previous_hash = calculated
            state = expected_state
            expected_seq += 1

        actual_seq = expected_seq - 1
        if (meta["seq"] != actual_seq or meta["head_hash"] != previous_hash
                or meta["state"] != state):
            raise VerificationError("materialized state differs from independent replay")

        return {
            "valid": True,
            "seq": actual_seq,
            "state": state,
            "head_hash": previous_hash,
            "canon_version": CANON_VERSION,
            "verifier": "independent-fsm-verifier-v1",
        }
    except sqlite3.Error as exc:
        raise VerificationError("invalid ledger schema or unreadable contents") from exc
    finally:
        db.close()
