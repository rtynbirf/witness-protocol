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
import time
from pathlib import Path
from typing import Any, Mapping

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
    db.execute("PRAGMA busy_timeout=30000")
    # journal_mode=WAL needs a brief exclusive lock; concurrent openers can race.
    for attempt in range(20):
        try:
            db.execute("PRAGMA journal_mode=WAL")
            break
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower() or attempt == 19:
                raise
            time.sleep(0.05 * (attempt + 1))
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


# Transactional Authority Registry (TAR)
# The manifest is read only for the one-time bootstrap of a new registry.
def _validate_policy(policy: Any) -> dict[str, list[str]]:
    if not isinstance(policy, dict) or set(policy) != {"version", "actors"}:
        raise KernelError("authority policy has an invalid shape")
    if policy["version"] != 1 or not isinstance(policy["actors"], dict):
        raise KernelError("unsupported authority policy")
    actors: dict[str, list[str]] = {}
    for actor, caps in policy["actors"].items():
        if (not isinstance(actor, str) or not actor or
                not isinstance(caps, list) or
                any(not isinstance(c, str) or not c for c in caps) or
                len(caps) != len(set(caps))):
            raise KernelError("invalid authority actor entry")
        actors[actor] = sorted(caps)
    return actors


def _policy_document(actors: dict[str, list[str]]) -> str:
    return _canonical({"version": 1, "actors": actors})


def _ensure_authority_registry(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS authority_versions (
        version INTEGER PRIMARY KEY,
        policy_json TEXT NOT NULL,
        policy_hash TEXT NOT NULL,
        previous_hash TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        effective_seq INTEGER
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS authority_head (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        current_version INTEGER NOT NULL REFERENCES authority_versions(version)
    )""")
    version_columns = {row["name"] for row in db.execute("PRAGMA table_info(authority_versions)")}
    if "effective_seq" not in version_columns:
        # Historical activation order cannot be inferred safely; keep NULL and
        # let the independent verifier report PARTIAL for those old versions.
        db.execute("ALTER TABLE authority_versions ADD COLUMN effective_seq INTEGER")
    if "envelope_json" not in version_columns:
        # Signed-authority increment: envelopes are stored for audit; historical
        # unsigned rows deliberately remain NULL (append-only law).
        db.execute("ALTER TABLE authority_versions ADD COLUMN envelope_json TEXT")
    columns = {row["name"] for row in db.execute("PRAGMA table_info(events)")}
    if "authority_version" not in columns:
        db.execute("ALTER TABLE events ADD COLUMN authority_version INTEGER")
    if "authority_hash" not in columns:
        db.execute("ALTER TABLE events ADD COLUMN authority_hash TEXT")
    count = db.execute("SELECT COUNT(*) FROM authority_versions").fetchone()[0]
    if count == 0:
        # Bootstrap only an empty registry. Existing ledger rows deliberately
        # remain unbound; today's policy is never backdated onto old events.
        actors = _load_authority()
        doc = _policy_document(actors)
        digest = hashlib.sha256(doc.encode("utf-8")).hexdigest()
        next_seq = db.execute(
            "SELECT seq FROM kernel_meta WHERE singleton=1"
        ).fetchone()["seq"] + 1
        db.execute(
            "INSERT INTO authority_versions "
            "(version,policy_json,policy_hash,previous_hash,created_by,created_at,effective_seq) "
            "VALUES (1,?,?,?,?,?,?)",
            (doc, digest, None, "bootstrap", __import__("datetime").datetime.now(
                __import__("datetime").timezone.utc).isoformat(), next_seq),
        )
        db.execute("INSERT INTO authority_head VALUES (1,1)")
    head = db.execute("SELECT current_version FROM authority_head WHERE singleton=1").fetchone()
    if head is None:
        raise KernelError("authority head is missing")
    row = db.execute("SELECT 1 FROM authority_versions WHERE version=?",
                     (head["current_version"],)).fetchone()
    if row is None:
        raise KernelError("authority head references a missing version")


# Wrap the original connection initializer so schema migration/bootstrap is
# performed under the same SQLite writer lock as transitions and administration.
_connect_without_registry = _connect
def _connect(path: str | Path) -> sqlite3.Connection:
    db = _connect_without_registry(path)
    try:
        db.execute("BEGIN IMMEDIATE")
        _ensure_authority_registry(db)
        db.execute("COMMIT")
        return db
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        db.close()
        raise


def _current_policy(db: sqlite3.Connection) -> tuple[int, str, dict[str, list[str]]]:
    head = db.execute(
        "SELECT current_version FROM authority_head WHERE singleton=1"
    ).fetchone()
    if head is None:
        raise KernelError("authority head is missing")
    row = db.execute(
        "SELECT policy_json, policy_hash FROM authority_versions WHERE version=?",
        (head["current_version"],),
    ).fetchone()
    if row is None:
        raise KernelError("current authority version is missing")
    try:
        doc = json.loads(row["policy_json"])
    except (TypeError, json.JSONDecodeError) as exc:
        raise KernelError("current authority policy is invalid") from exc
    actors = _validate_policy(doc)
    canonical = _policy_document(actors)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    if canonical != row["policy_json"] or digest != row["policy_hash"]:
        raise KernelError("current authority policy hash mismatch")
    return int(head["current_version"]), digest, actors


def update_authority(
    db_path: str | Path, *, actor: str, policy: dict[str, Any]
) -> dict[str, Any]:
    """Append a policy version. Requires manage_authority in the current policy."""
    if not isinstance(actor, str) or not actor:
        raise KernelError("invalid administrator actor")
    actors = _validate_policy(policy)
    doc = _policy_document(actors)
    digest = hashlib.sha256(doc.encode("utf-8")).hexdigest()
    db = _connect(db_path)
    try:
        db.execute("BEGIN IMMEDIATE")
        version, _, current = _current_policy(db)
        if "manage_authority" not in current.get(actor, []):
            raise KernelError("actor lacks manage_authority authority")
        previous = db.execute(
            "SELECT policy_hash FROM authority_versions WHERE version=?", (version,)
        ).fetchone()["policy_hash"]
        next_version = version + 1
        effective_seq = db.execute(
            "SELECT seq FROM kernel_meta WHERE singleton=1"
        ).fetchone()["seq"] + 1
        db.execute(
            "INSERT INTO authority_versions "
            "(version,policy_json,policy_hash,previous_hash,created_by,created_at,effective_seq) "
            "VALUES (?,?,?,?,?,?,?)",
            (next_version, doc, digest, previous, actor,
             __import__("datetime").datetime.now(
                 __import__("datetime").timezone.utc).isoformat(), effective_seq),
        )
        db.execute("UPDATE authority_head SET current_version=? WHERE singleton=1",
                   (next_version,))
        db.execute("COMMIT")
        return {"authority_version": next_version, "authority_hash": digest}
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    finally:
        db.close()


def update_authority_signed(
    db_path: str | Path, *, envelope: Mapping[str, Any],
    trusted_roots: Mapping[str, str],
) -> dict[str, Any]:
    """Append a root-certified, actor-signed policy version (increment 2).

    Authorization is cryptographic, not manifest-based: the envelope must carry
    a certificate signed by an operator-supplied trust root and a policy
    signature binding the exact current head hash. Verification happens before
    any write; unsigned history is never rewritten.
    """
    from authority_crypto import AuthoritySignatureError, verify_signed_authority

    if not isinstance(envelope, Mapping):
        raise KernelError("authority envelope must be a mapping")
    if not isinstance(trusted_roots, Mapping) or not trusted_roots:
        raise KernelError("trusted roots must be a non-empty operator-supplied mapping")
    db = _connect(db_path)
    try:
        db.execute("BEGIN IMMEDIATE")
        head = db.execute(
            "SELECT current_version FROM authority_head WHERE singleton=1"
        ).fetchone()
        if head is None:
            raise KernelError("authority head is missing")
        current = db.execute(
            "SELECT policy_hash FROM authority_versions WHERE version=?",
            (head["current_version"],),
        ).fetchone()
        if current is None:
            raise KernelError("current authority version is missing")
        try:
            verdict = verify_signed_authority(
                envelope, trusted_roots,
                expected_previous_hash=current["policy_hash"],
            )
        except AuthoritySignatureError as exc:
            raise KernelError("signed authority envelope rejected: " + str(exc)) from exc
        actors = _validate_policy(dict(envelope["policy"]))
        doc = _policy_document(actors)
        digest = hashlib.sha256(doc.encode("utf-8")).hexdigest()
        envelope_doc = _canonical(dict(envelope["policy"]))
        if doc != envelope_doc or digest != verdict["policy_hash"]:
            raise KernelError("signed policy does not match its cryptographic binding")
        next_version = int(head["current_version"]) + 1
        effective_seq = db.execute(
            "SELECT seq FROM kernel_meta WHERE singleton=1"
        ).fetchone()["seq"] + 1
        envelope_json = json.dumps(
            dict(envelope), ensure_ascii=False, sort_keys=True,
            separators=(",", ":"),
        )
        db.execute(
            "INSERT INTO authority_versions "
            "(version,policy_json,policy_hash,previous_hash,created_by,created_at,"
            "effective_seq,envelope_json) VALUES (?,?,?,?,?,?,?,?)",
            (next_version, doc, digest, current["policy_hash"], verdict["created_by"],
             __import__("datetime").datetime.now(
                 __import__("datetime").timezone.utc).isoformat(),
             effective_seq, envelope_json),
        )
        db.execute("UPDATE authority_head SET current_version=? WHERE singleton=1",
                   (next_version,))
        db.execute("COMMIT")
        return {
            "authority_version": next_version, "authority_hash": digest,
            "signature_status": "VALID", "created_by": verdict["created_by"],
            "root_key_id": verdict["root_key_id"], "key_id": verdict["key_id"],
        }
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    finally:
        db.close()


def transition(
    db_path: str | Path, *, event_id: str, actor: str,
    proof_sha256: str, facts: dict[str, bool],
) -> dict[str, Any]:
    """Apply a transition using the authority snapshot locked in this transaction."""
    if not isinstance(event_id, str) or not event_id or len(event_id) > 200:
        raise KernelError("invalid event_id")
    if not isinstance(actor, str) or not actor:
        raise KernelError("invalid actor")
    if not isinstance(proof_sha256, str) or not _HASH.fullmatch(proof_sha256):
        raise KernelError("proof_sha256 must be a lowercase SHA-256 digest")
    if not isinstance(facts, dict):
        raise KernelError("facts must be an object")
    db = _connect(db_path)
    try:
        db.execute("BEGIN IMMEDIATE")
        version, policy_hash, actors = _current_policy(db)
        if actor not in actors:
            raise KernelError("unknown actor")
        if "execute_transition" not in actors[actor]:
            raise KernelError("actor lacks execute_transition authority")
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
            "seq": meta["seq"] + 1, "event_id": event_id,
            "prev_hash": meta["head_hash"], "from_state": current,
            "to_state": result["state"], "actor": actor,
            "proof_sha256": proof_sha256, "facts": facts,
            "canon_version": meta["canon_version"],
            "authority_version": version, "authority_hash": policy_hash,
        }
        event_hash = _digest(body)
        db.execute(
            """INSERT INTO events
               (seq,event_id,prev_hash,event_hash,from_state,to_state,actor,
                proof_sha256,facts_json,canon_version,authority_version,authority_hash)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (body["seq"], event_id, body["prev_hash"], event_hash, current,
             result["state"], actor, proof_sha256, _canonical(facts),
             meta["canon_version"], version, policy_hash),
        )
        db.execute(
            "UPDATE kernel_meta SET state=?, seq=?, head_hash=? WHERE singleton=1",
            (result["state"], body["seq"], event_hash),
        )
        db.execute("COMMIT")
        return {"state": result["state"], "action": result["action"],
                "seq": body["seq"], "event_hash": event_hash,
                "authority_version": version, "authority_hash": policy_hash}
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    finally:
        db.close()


def verify_ledger(
    db_path: str | Path, *, trusted_roots: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """Compatibility entry point; the separately implemented verifier owns replay.

    trusted_roots, when supplied, additionally verifies stored signed authority
    envelopes against operator-pinned Ed25519 roots (read-only).
    """
    from fsm_verifier import VerificationError, verify_ledger as independent_verify
    try:
        return independent_verify(db_path, trusted_roots=trusted_roots)
    except VerificationError as exc:
        message = str(exc)
        if "independent Canon replay" in message:
            message = "ledger contains a transition forbidden by the Canon"
        raise KernelError(message) from exc
