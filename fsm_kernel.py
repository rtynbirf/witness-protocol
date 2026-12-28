#!/usr/bin/env python3
"""Stateful FSM kernel with a transactional SQLite event ledger.

Authority is loaded from a repository-local, versioned manifest rather than
accepted as a transition argument. The manifest is policy, not authentication:
production trust still depends on protected review/branch controls.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from fsm import decide

_HASH = re.compile(r"^[0-9a-f]{64}$")
_INITIAL_STATE = "OBSERVE"
_CANON_VERSION = "1"
AUTHORITY_FILE = Path(__file__).with_name("authority.json")


class KernelError(Exception):
    """Rejected transition or invalid ledger."""


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _load_authority() -> dict[str, list[str]]:
    """Load a strict, versioned allowlist from the fixed manifest location."""
    try:
        raw = json.loads(AUTHORITY_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise KernelError("authority manifest unavailable or invalid") from exc
    if not isinstance(raw, dict) or set(raw) != {"version", "actors"}:
        raise KernelError("authority manifest has an invalid shape")
    if raw["version"] != 1 or not isinstance(raw["actors"], dict):
        raise KernelError("unsupported authority manifest")
    actors: dict[str, list[str]] = {}
    for actor, capabilities in raw["actors"].items():
        if (not isinstance(actor, str) or not actor or
                not isinstance(capabilities, list) or
                any(not isinstance(item, str) or not item for item in capabilities) or
                len(capabilities) != len(set(capabilities))):
            raise KernelError("invalid actor entry in authority manifest")
        actors[actor] = capabilities
    return actors


def _authorize(actor: str) -> str:
    """Require execute_transition now; return a digest of the policy relied on."""
    authority = _load_authority()
    if actor not in authority:
        raise KernelError("unknown actor")
    if "execute_transition" not in authority[actor]:
        raise KernelError("actor lacks execute_transition authority")
    return _digest(authority)


def _connect(path: str | Path) -> sqlite3.Connection:
    """Open the writable ledger and create its schema if needed."""
    db = sqlite3.connect(str(path), timeout=30, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS kernel_meta (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            state TEXT NOT NULL,
            seq INTEGER NOT NULL,
            head_hash TEXT NOT NULL,
            canon_version TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS events (
            seq INTEGER NOT NULL UNIQUE,
            event_id TEXT PRIMARY KEY,
            prev_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL,
            from_state TEXT NOT NULL,
            to_state TEXT NOT NULL,
            actor TEXT NOT NULL,
            proof_sha256 TEXT NOT NULL,
            facts_json TEXT NOT NULL,
            canon_version TEXT NOT NULL
        );
    """)
    db.execute(
        "INSERT OR IGNORE INTO kernel_meta VALUES (1, ?, 0, ?, ?)",
        (_INITIAL_STATE, "0" * 64, _CANON_VERSION),
    )
    return db


def _connect_readonly(path: str | Path) -> sqlite3.Connection:
    """Open an existing ledger without schema creation or metadata writes."""
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    try:
        db = sqlite3.connect(uri, uri=True, timeout=30, isolation_level=None)
    except sqlite3.Error as exc:
        raise KernelError("ledger is unavailable for read-only verification") from exc
    db.row_factory = sqlite3.Row
    return db


def transition(
    db_path: str | Path,
    *,
    event_id: str,
    actor: str,
    proof_sha256: str,
    facts: dict[str, bool],
) -> dict[str, Any]:
    """Apply exactly the next policy transition using ledger-derived state."""
    if not isinstance(event_id, str) or not event_id or len(event_id) > 200:
        raise KernelError("invalid event_id")
    if not isinstance(actor, str) or not actor:
        raise KernelError("invalid actor")
    _authorize(actor)  # fail fast, before the ledger is created
    if not isinstance(proof_sha256, str) or not _HASH.fullmatch(proof_sha256):
        raise KernelError("proof_sha256 must be a lowercase SHA-256 digest")
    if not isinstance(facts, dict):
        raise KernelError("facts must be an object")

    db = _connect(db_path)
    try:
        db.execute("BEGIN IMMEDIATE")
        # Waiting for the writer lock can take up to 30 s: authorize again under it.
        policy = _authorize(actor)
        if db.execute("SELECT 1 FROM events WHERE event_id=?", (event_id,)).fetchone():
            raise KernelError("duplicate event_id")
        meta = db.execute("SELECT * FROM kernel_meta WHERE singleton=1").fetchone()
        current = meta["state"]
        if current == "DONE":
            raise KernelError("terminal state cannot accept transitions")
        result = decide(current, facts)
        if result["state"] in ("HALT", "QUARANTINE"):
            raise KernelError("policy rejected transition: " + result["reason"])
        body = {
            "seq": meta["seq"] + 1,
            "event_id": event_id,
            "prev_hash": meta["head_hash"],
            "from_state": current,
            "to_state": result["state"],
            "actor": actor,
            "proof_sha256": proof_sha256,
            "facts": facts,
            "canon_version": meta["canon_version"],
        }
        event_hash = _digest(body)
        db.execute(
            """INSERT INTO events
               (seq,event_id,prev_hash,event_hash,from_state,to_state,actor,
                proof_sha256,facts_json,canon_version)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (body["seq"], event_id, body["prev_hash"], event_hash, current,
             result["state"], actor, proof_sha256, _canonical(facts),
             meta["canon_version"]),
        )
        db.execute(
            "UPDATE kernel_meta SET state=?, seq=?, head_hash=? WHERE singleton=1",
            (result["state"], body["seq"], event_hash),
        )
        # Narrows, but cannot close, the window: a file is not covered by SQLite locks.
        if _authorize(actor) != policy:
            raise KernelError("authority manifest changed during transition")
        db.execute("COMMIT")
        return {"state": result["state"], "action": result["action"],
                "seq": body["seq"], "event_hash": event_hash}
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    finally:
        db.close()


def verify_ledger(db_path: str | Path) -> dict[str, Any]:
    """Read-only replay of the ledger against the applicable transition law."""
    db = _connect_readonly(db_path)
    try:
        db.execute("BEGIN")  # metadata and events must come from one snapshot
        meta = db.execute("SELECT * FROM kernel_meta WHERE singleton=1").fetchone()
        if meta is None or meta["canon_version"] != _CANON_VERSION:
            raise KernelError("missing metadata or unsupported Canon version")
        previous = "0" * 64
        expected_seq = 1
        state = _INITIAL_STATE
        for row in db.execute("SELECT * FROM events ORDER BY seq"):
            if row["seq"] != expected_seq or row["prev_hash"] != previous:
                raise KernelError("ledger sequence or predecessor mismatch")
            if row["canon_version"] != meta["canon_version"]:
                raise KernelError("event Canon version mismatch")
            if not isinstance(row["proof_sha256"], str) or not _HASH.fullmatch(row["proof_sha256"]):
                raise KernelError("invalid evidence digest format in ledger")
            try:
                facts = json.loads(row["facts_json"])
            except (TypeError, json.JSONDecodeError) as exc:
                raise KernelError("invalid facts JSON in ledger") from exc
            body = {
                "seq": row["seq"], "event_id": row["event_id"],
                "prev_hash": row["prev_hash"], "from_state": row["from_state"],
                "to_state": row["to_state"], "actor": row["actor"],
                "proof_sha256": row["proof_sha256"], "facts": facts,
                "canon_version": row["canon_version"],
            }
            if row["from_state"] != state or _digest(body) != row["event_hash"]:
                raise KernelError("ledger event hash or state continuity mismatch")
            # Re-evaluate the transition law; a valid hash is not proof of a legal transition.
            result = decide(state, facts)
            if result["state"] in ("HALT", "QUARANTINE") or result["state"] != row["to_state"]:
                raise KernelError("ledger contains a transition forbidden by the Canon")
            previous = row["event_hash"]
            state = row["to_state"]
            expected_seq += 1
        if (meta["seq"] != expected_seq - 1 or meta["head_hash"] != previous
                or meta["state"] != state):
            raise KernelError("materialized state does not match verified ledger")
        return {"valid": True, "seq": meta["seq"], "state": state,
                "head_hash": previous, "canon_version": meta["canon_version"]}
    except sqlite3.Error as exc:
        raise KernelError("ledger schema or contents are invalid") from exc
    finally:
        db.close()
