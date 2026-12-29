"""Evidence tests: legacy migration, dual connections, authority races.

These close acceptance gaps for the stateful kernel. They do not claim PROVEN.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from unittest.mock import patch

from fsm_kernel import KernelError, transition, update_authority, verify_ledger
from fsm_verifier import VerificationError, verify_ledger as independent_verify

GOOD = {k: True for k in (
    "inventory_complete", "scope_known", "tests_defined", "tests_passed",
    "diff_bounded", "non_destructive", "secrets_clear", "evidence_present",
    "ledger_valid", "reversible",
)}
PROOF = hashlib.sha256(b"migration-concurrency-evidence").hexdigest()

def _rehash_authority_records(conn: sqlite3.Connection) -> None:
    """Recompute the integrity chain after a deliberate metadata rewrite.

    This lets semantic verifier tests get past the lower-level tamper detector
    and exercise the specific invariant they are intended to test.
    """
    rows = conn.execute(
        "SELECT version, policy_json, policy_hash, previous_hash, created_by, "
        "created_at, effective_seq FROM authority_versions ORDER BY version"
    ).fetchall()
    previous_record_hash = None
    for row in rows:
        body = {
            "version": int(row[0]), "policy_json": row[1],
            "policy_hash": row[2], "previous_hash": row[3],
            "created_by": row[4], "created_at": row[5],
            "effective_seq": int(row[6]) if row[6] is not None else None,
            "previous_record_hash": previous_record_hash,
        }
        encoded = json.dumps(body, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
        record_hash = hashlib.sha256(encoded).hexdigest()
        conn.execute(
            "UPDATE authority_versions SET previous_record_hash=?, record_hash=? WHERE version=?",
            (previous_record_hash, record_hash, row[0]),
        )
        previous_record_hash = record_hash



def _legacy_schema(conn: sqlite3.Connection) -> None:
    """Create a pre-effective_seq authority registry (historical shape)."""
    conn.executescript("""
        CREATE TABLE kernel_meta (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            state TEXT NOT NULL,
            seq INTEGER NOT NULL,
            head_hash TEXT NOT NULL,
            canon_version TEXT NOT NULL
        );
        CREATE TABLE events (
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
        CREATE TABLE authority_versions (
            version INTEGER PRIMARY KEY,
            policy_json TEXT NOT NULL,
            policy_hash TEXT NOT NULL,
            previous_hash TEXT,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE authority_head (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            current_version INTEGER NOT NULL REFERENCES authority_versions(version)
        );
    """)
    policy = json.dumps({
        "version": 1,
        "actors": {
            "ci-runner": ["execute_transition"],
            "authority-admin": ["manage_authority"],
        },
    }, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(policy.encode("utf-8")).hexdigest()
    conn.execute(
        "INSERT INTO kernel_meta VALUES (1, ?, 0, ?, ?)",
        ("OBSERVE", "0" * 64, "1"),
    )
    conn.execute(
        "INSERT INTO authority_versions "
        "(version, policy_json, policy_hash, previous_hash, created_by, created_at) "
        "VALUES (1, ?, ?, NULL, 'legacy-bootstrap', '1970-01-01T00:00:00+00:00')",
        (policy, digest),
    )
    conn.execute("INSERT INTO authority_head VALUES (1, 1)")
    conn.commit()


class MigrationAndConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "ledger.sqlite"
        self.authority = self.root / "authority.json"
        self.authority.write_text(json.dumps({
            "version": 1,
            "actors": {
                "ci-runner": ["execute_transition"],
                "authority-admin": ["manage_authority"],
            },
        }), encoding="utf-8")
        self.authority_patch = patch("fsm_kernel.AUTHORITY_FILE", self.authority)
        self.authority_patch.start()

    def tearDown(self):
        self.authority_patch.stop()
        self.tmp.cleanup()

    def move(self, event_id: str, db=None):
        return transition(
            db or self.db,
            event_id=event_id,
            actor="ci-runner",
            proof_sha256=PROOF,
            facts=GOOD,
        )

    def test_legacy_registry_gains_effective_seq_column_on_open(self):
        conn = sqlite3.connect(self.db)
        _legacy_schema(conn)
        cols = {row[1] for row in conn.execute("PRAGMA table_info(authority_versions)")}
        self.assertNotIn("effective_seq", cols)
        conn.close()

        # Opening through the kernel must migrate schema under the writer lock.
        self.move("after-migration")

        conn = sqlite3.connect(self.db)
        cols = {row[1] for row in conn.execute("PRAGMA table_info(authority_versions)")}
        self.assertIn("effective_seq", cols)
        # Pre-existing version keeps NULL effective_seq (no unsafe backfill).
        legacy = conn.execute(
            "SELECT effective_seq FROM authority_versions WHERE version=1"
        ).fetchone()[0]
        self.assertIsNone(legacy)
        conn.close()

        result = independent_verify(self.db)
        # The legacy activation boundary is unknowable; verification must remain PARTIAL.
        self.assertEqual(result.get("status"), "PARTIAL")
        self.assertTrue(result.get("valid"))
        self.assertFalse(result.get("authority_timeline_complete"))
        if "authority_timeline_complete" in result:
            self.assertFalse(result["authority_timeline_complete"])

    def test_repeated_bootstrap_does_not_duplicate_authority_versions(self):
        self.move("bootstrap-once")
        conn = sqlite3.connect(self.db)
        count_before = conn.execute("SELECT COUNT(*) FROM authority_versions").fetchone()[0]
        conn.close()

        # Second open/bootstrap path must not invent a second version=1.
        self.move("bootstrap-twice")

        conn = sqlite3.connect(self.db)
        count_after = conn.execute("SELECT COUNT(*) FROM authority_versions").fetchone()[0]
        versions = [r[0] for r in conn.execute(
            "SELECT version FROM authority_versions ORDER BY version"
        )]
        conn.close()
        self.assertEqual(count_before, count_after)
        self.assertEqual(versions, list(range(1, count_after + 1)))
        self.assertEqual(verify_ledger(self.db)["seq"], 2)

    def test_two_sqlite_connections_two_threads_serialize_sequences(self):
        barrier = threading.Barrier(2)
        errors: list[BaseException] = []

        def worker(event_id: str):
            try:
                barrier.wait(timeout=5)
                return self.move(event_id)
            except BaseException as exc:  # noqa: BLE001 — collect for assertion
                errors.append(exc)
                raise

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(worker, "conn-thread-a"),
                pool.submit(worker, "conn-thread-b"),
            ]
            results = [f.result(timeout=30) for f in as_completed(futures)]

        self.assertEqual(errors, [])
        self.assertEqual(sorted(r["seq"] for r in results), [1, 2])
        verified = verify_ledger(self.db)
        self.assertEqual(verified["seq"], 2)
        self.assertTrue(verified.get("valid", True))

    def test_transition_snapshot_is_serialized_before_concurrent_authority_revocation(self):
        snapshot_loaded = threading.Event()
        release_transition = threading.Event()
        update_started = threading.Event()
        original_current_policy = __import__("fsm_kernel")._current_policy
        outcomes: dict[str, object] = {}

        def hold_transition_snapshot(db):
            snapshot = original_current_policy(db)
            if threading.current_thread().name == "authority-bound-transition":
                snapshot_loaded.set()
                if not release_transition.wait(timeout=10):
                    raise TimeoutError("transition snapshot was not released")
            return snapshot

        def do_transition():
            try:
                outcomes["transition"] = self.move("serialized-before-revocation")
            except BaseException as exc:  # noqa: BLE001 — surfaced below
                outcomes["transition"] = exc

        def do_revoke():
            update_started.set()
            try:
                outcomes["revoke"] = update_authority(
                    self.db,
                    actor="authority-admin",
                    policy={
                        "version": 1,
                        "actors": {
                            "ci-runner": ["read_only"],
                            "authority-admin": ["manage_authority"],
                        },
                    },
                )
            except BaseException as exc:  # noqa: BLE001 — surfaced below
                outcomes["revoke"] = exc

        with patch("fsm_kernel._current_policy", side_effect=hold_transition_snapshot):
            transition_thread = threading.Thread(
                target=do_transition, name="authority-bound-transition"
            )
            transition_thread.start()
            self.assertTrue(snapshot_loaded.wait(timeout=10))

            revoke_thread = threading.Thread(target=do_revoke, name="authority-revocation")
            revoke_thread.start()
            self.assertTrue(update_started.wait(timeout=10))
            release_transition.set()

            transition_thread.join(timeout=20)
            revoke_thread.join(timeout=20)

        self.assertFalse(transition_thread.is_alive())
        self.assertFalse(revoke_thread.is_alive())
        self.assertNotIsInstance(outcomes.get("transition"), BaseException)
        self.assertNotIsInstance(outcomes.get("revoke"), BaseException)
        self.assertEqual(outcomes["transition"]["authority_version"], 1)
        self.assertEqual(outcomes["revoke"]["authority_version"], 2)

        conn = sqlite3.connect(self.db)
        event = conn.execute(
            "SELECT authority_version, authority_hash FROM events WHERE event_id=?",
            ("serialized-before-revocation",),
        ).fetchone()
        versions = {
            row[0]: (row[1], row[2])
            for row in conn.execute(
                "SELECT version, policy_hash, effective_seq FROM authority_versions"
            )
        }
        conn.close()
        self.assertEqual(event[0], 1)
        self.assertEqual(event[1], versions[1][0])
        self.assertEqual(versions[1][1], 1)
        self.assertEqual(versions[2][1], 2)

        verified = independent_verify(self.db)
        self.assertTrue(verified["valid"])
        self.assertEqual(verified["status"], "VALID")
        self.assertTrue(verified["authority_timeline_complete"])

    def test_authority_update_races_transition_without_ledger_corruption(self):
        self.move("before-race")
        barrier = threading.Barrier(2)
        outcomes: dict[str, object] = {}

        def do_transition():
            barrier.wait(timeout=5)
            try:
                outcomes["transition"] = self.move("racing-transition")
            except KernelError as exc:
                outcomes["transition"] = exc

        def do_revoke():
            barrier.wait(timeout=5)
            try:
                outcomes["revoke"] = update_authority(
                    self.db,
                    actor="authority-admin",
                    policy={
                        "version": 1,
                        "actors": {
                            "ci-runner": ["read_only"],
                            "authority-admin": ["manage_authority"],
                        },
                    },
                )
            except KernelError as exc:
                outcomes["revoke"] = exc

        t1 = threading.Thread(target=do_transition)
        t2 = threading.Thread(target=do_revoke)
        t1.start()
        t2.start()
        t1.join(timeout=30)
        t2.join(timeout=30)

        # This scenario starts from a fully known timeline; either serialization
        # order must preserve a complete, independently VALID history.
        verified = independent_verify(self.db)
        self.assertTrue(verified["valid"])
        self.assertEqual(verified["status"], "VALID")
        self.assertTrue(verified["authority_timeline_complete"])

        # After both complete, further execute_transition must honour final policy.
        # If revoke won last, transition is forbidden; if transition won last, one more
        # revoke may still be applied — either is acceptable if chain is intact.
        conn = sqlite3.connect(self.db)
        seq = conn.execute("SELECT seq FROM kernel_meta WHERE singleton=1").fetchone()[0]
        head_version = conn.execute(
            "SELECT current_version FROM authority_head WHERE singleton=1"
        ).fetchone()[0]
        conn.close()
        self.assertGreaterEqual(seq, 1)
        self.assertGreaterEqual(head_version, 1)

    def test_multiple_authority_versions_follow_event_sequence_boundaries(self):
        first = self.move("timeline-v1-event")
        self.assertEqual(first["seq"], 1)
        second_policy = update_authority(
            self.db,
            actor="authority-admin",
            policy={
                "version": 1,
                "actors": {
                    "ci-runner": ["execute_transition"],
                    "authority-admin": ["manage_authority"],
                    "auditor": ["read_only"],
                },
            },
        )
        third_policy = update_authority(
            self.db,
            actor="authority-admin",
            policy={
                "version": 1,
                "actors": {
                    "ci-runner": ["execute_transition"],
                    "authority-admin": ["manage_authority"],
                    "auditor": ["read_only"],
                    "release-bot": ["read_only"],
                },
            },
        )
        second = self.move("timeline-v3-event")
        self.assertEqual(second["seq"], 2)
        self.assertEqual(second["authority_version"], 3)
        self.assertEqual(second_policy["authority_version"], 2)
        self.assertEqual(third_policy["authority_version"], 3)

        update_authority(
            self.db,
            actor="authority-admin",
            policy={
                "version": 1,
                "actors": {
                    "ci-runner": ["execute_transition"],
                    "authority-admin": ["manage_authority"],
                    "auditor": ["read_only"],
                    "release-bot": ["read_only"],
                    "observer": ["read_only"],
                },
            },
        )
        third = self.move("timeline-v4-event")
        self.assertEqual(third["seq"], 3)
        self.assertEqual(third["authority_version"], 4)

        verified = independent_verify(self.db)
        self.assertTrue(verified["valid"])
        self.assertEqual(verified["status"], "VALID")
        self.assertTrue(verified["authority_timeline_complete"])

    def test_independent_verifier_rejects_non_monotonic_authority_activation_history(self):
        self.move("nonmonotonic-v1-event")
        policy_v2 = {
            "version": 1,
            "actors": {
                "ci-runner": ["execute_transition"],
                "authority-admin": ["manage_authority"],
                "auditor": ["read_only"],
            },
        }
        policy_v3 = {
            "version": 1,
            "actors": {
                "ci-runner": ["execute_transition"],
                "authority-admin": ["manage_authority"],
                "auditor": ["read_only"],
                "observer": ["read_only"],
            },
        }
        update_authority(self.db, actor="authority-admin", policy=policy_v2)
        update_authority(self.db, actor="authority-admin", policy=policy_v3)

        conn = sqlite3.connect(self.db)
        # Both versions are scheduled before the next event; v3 may legitimately
        # share v2's activation sequence, but it may not precede v2.
        conn.execute(
            "UPDATE authority_versions SET effective_seq=3 WHERE version=2"
        )
        conn.execute(
            "UPDATE authority_versions SET effective_seq=2 WHERE version=3"
        )
        _rehash_authority_records(conn)
        conn.commit()
        conn.close()

        with self.assertRaisesRegex(
            VerificationError, "authority activation sequence is not monotonic"
        ):
            independent_verify(self.db)

    def test_independent_verifier_rejects_authority_activation_sequence_tampering(self):
        self.move("activation-tamper-v1")
        update_authority(
            self.db,
            actor="authority-admin",
            policy={
                "version": 1,
                "actors": {
                    "ci-runner": ["execute_transition"],
                    "authority-admin": ["manage_authority"],
                },
            },
        )
        self.move("activation-tamper-v2")

        conn = sqlite3.connect(self.db)
        conn.execute(
            "UPDATE authority_versions SET effective_seq=3 WHERE version=2"
        )
        _rehash_authority_records(conn)
        conn.commit()
        conn.close()

        with self.assertRaisesRegex(
            VerificationError, "before its effective sequence"
        ):
            independent_verify(self.db)

    def test_historical_replay_after_policy_change(self):
        self.move("hist-1")
        self.move("hist-2")
        update_authority(self.db, actor="authority-admin", policy={
            "version": 1,
            "actors": {
                "ci-runner": ["execute_transition"],
                "authority-admin": ["manage_authority"],
                "auditor": ["read_only"],
            },
        })
        result = independent_verify(self.db)
        self.assertGreaterEqual(result.get("seq", 0), 2)
        self.assertGreaterEqual(result.get("authority_head", 0), 2)


    def test_legacy_with_existing_events_survives_migration(self):
        """Migration preserves a non-empty legacy ledger and its replay history."""
        conn = sqlite3.connect(self.db)
        _legacy_schema(conn)
        facts = json.dumps(GOOD, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        body = {
            "seq": 1,
            "event_id": "legacy-seed-1",
            "prev_hash": "0" * 64,
            "from_state": "OBSERVE",
            "to_state": "VALIDATE",
            "actor": "ci-runner",
            "proof_sha256": PROOF,
            "facts": GOOD,
            "canon_version": "1",
        }
        event_hash = hashlib.sha256(
            json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        conn.execute(
            "INSERT INTO events "
            "(seq,event_id,prev_hash,event_hash,from_state,to_state,actor,"
            "proof_sha256,facts_json,canon_version) "
            "VALUES (1,?,?,?,?,?,?,?,?,?)",
            ("legacy-seed-1", "0" * 64, event_hash, "OBSERVE", "VALIDATE",
             "ci-runner", PROOF, facts, "1"),
        )
        conn.execute(
            "UPDATE kernel_meta SET state=?, seq=?, head_hash=? WHERE singleton=1",
            ("VALIDATE", 1, event_hash),
        )
        conn.commit()
        conn.close()

        self.move("post-legacy-history")

        conn = sqlite3.connect(self.db)
        seq = conn.execute("SELECT seq FROM kernel_meta WHERE singleton=1").fetchone()[0]
        n_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        cols = {row[1] for row in conn.execute("PRAGMA table_info(authority_versions)")}
        legacy_eff = conn.execute(
            "SELECT effective_seq FROM authority_versions WHERE version=1"
        ).fetchone()[0]
        conn.close()
        self.assertEqual(seq, 2)
        self.assertEqual(n_events, 2)
        self.assertIn("effective_seq", cols)
        self.assertIsNone(legacy_eff)

        result = independent_verify(self.db)
        self.assertTrue(result.get("valid"))
        self.assertEqual(result.get("status"), "PARTIAL")
        self.assertFalse(result.get("authority_timeline_complete", True))


    def test_new_events_bind_exact_authority_snapshot_and_verify_valid(self):
        result = self.move("authority-bound-event")
        conn = sqlite3.connect(self.db)
        conn.row_factory = sqlite3.Row
        event = conn.execute(
            "SELECT authority_version, authority_hash FROM events WHERE event_id=?",
            ("authority-bound-event",),
        ).fetchone()
        policy = conn.execute(
            "SELECT policy_hash, effective_seq FROM authority_versions WHERE version=?",
            (event["authority_version"],),
        ).fetchone()
        conn.close()

        self.assertIsNotNone(event["authority_version"])
        self.assertIsNotNone(event["authority_hash"])
        self.assertEqual(result["authority_version"], event["authority_version"])
        self.assertEqual(result["authority_hash"], event["authority_hash"])
        self.assertEqual(event["authority_hash"], policy["policy_hash"])
        self.assertEqual(policy["effective_seq"], 1)
        verified = independent_verify(self.db)
        self.assertTrue(verified["valid"])
        self.assertEqual(verified["status"], "VALID")
        self.assertTrue(verified["authority_timeline_complete"])

    def test_independent_verifier_rejects_tampered_event_authority_hash(self):
        self.move("authority-hash-tamper")
        conn = sqlite3.connect(self.db)
        conn.execute(
            "UPDATE events SET authority_hash=? WHERE event_id=?",
            ("f" * 64, "authority-hash-tamper"),
        )
        conn.commit()
        conn.close()
        with self.assertRaises(VerificationError):
            independent_verify(self.db)

    def test_independent_verifier_rejects_missing_event_authority_version(self):
        self.move("authority-version-tamper")
        conn = sqlite3.connect(self.db)
        conn.execute(
            "UPDATE events SET authority_version=? WHERE event_id=?",
            (999, "authority-version-tamper"),
        )
        conn.commit()
        conn.close()
        with self.assertRaises(VerificationError):
            independent_verify(self.db)


if __name__ == "__main__":
    unittest.main()
