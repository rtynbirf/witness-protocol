#!/usr/bin/env python3
"""Stateful FSM kernel with a transactional SQLite event ledger.

The existing decide() function remains a pure policy evaluator. This module is
the stateful entry point: state is loaded from the ledger, never supplied by
the caller. The ledger is tamper-evident, not tamper-proof; independent
verification and protected repository history remain required.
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


class KernelError(Exception):
    """Rejected transition or invalid ledger."""


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _connect(path: str | Path) -> sqlite3.Connection:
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


def transition(
    db_path: str | Path,
    *,
    event_id: str,
    actor: str,
    proof_sha256: str,
    facts: dict[str, bool],
    authority: dict[str, list[str]],
) -> dict[str, Any]:
    """Apply exactly the next policy transition using ledger-derived state."""
    if not event_id or len(event_id) > 200:
        raise KernelError("invalid event_id")
    if not actor or actor not in authority:
        raise KernelError("unknown actor")
    if "execute_transition" not in authority[actor]:
        raise KernelError("actor lacks execute_transition authority")
    if not _HASH.fullmatch(proof_sha256 or ""):
        raise KernelError("proof_sha256 must be a lowercase SHA-256 digest")

    db = _connect(db_path)
    try:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT 1 FROM events WHERE event_id=?", (event_id,)).fetchone():
            raise KernelError("duplicate event_id")
        meta = db.execute("SELECT * FROM kernel_meta WHERE singleton=1").fetchone()
        current = meta["state"]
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
    """Verify sequence, hash links, event hashes, and the materialized head."""
    db = _connect(db_path)
    try:
        meta = db.execute("SELECT * FROM kernel_meta WHERE singleton=1").fetchone()
        previous = "0" * 64
        expected_seq = 1
        state = _INITIAL_STATE
        for row in db.execute("SELECT * FROM events ORDER BY seq"):
            if row["seq"] != expected_seq or row["prev_hash"] != previous:
                raise KernelError("ledger sequence or predecessor mismatch")
            facts = json.loads(row["facts_json"])
            body = {
                "seq": row["seq"], "event_id": row["event_id"],
                "prev_hash": row["prev_hash"], "from_state": row["from_state"],
                "to_state": row["to_state"], "actor": row["actor"],
                "proof_sha256": row["proof_sha256"], "facts": facts,
                "canon_version": row["canon_version"],
            }
            if row["from_state"] != state or _digest(body) != row["event_hash"]:
                raise KernelError("ledger event hash or state continuity mismatch")
            previous = row["event_hash"]
            state = row["to_state"]
            expected_seq += 1
        if (meta["seq"] != expected_seq - 1 or meta["head_hash"] != previous
                or meta["state"] != state):
            raise KernelError("materialized state does not match verified ledger")
        return {"valid": True, "seq": meta["seq"], "state": state,
                "head_hash": previous, "canon_version": meta["canon_version"]}
    finally:
        db.close()
