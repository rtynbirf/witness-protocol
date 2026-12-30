    def test_legacy_with_existing_events_survives_migration(self):
        """Non-empty pre-effective_seq ledger must migrate without losing history."""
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

    def test_authority_creator_must_have_held_manage_authority(self):
        """Independent verifier rejects a version forged by an unauthorized creator."""
        self.move("auth-chain-1")
        update_authority(self.db, actor="authority-admin", policy={
            "version": 1,
            "actors": {
                "ci-runner": ["execute_transition"],
                "authority-admin": ["manage_authority"],
            },
        })
        conn = sqlite3.connect(self.db)
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT policy_hash FROM authority_versions WHERE version=2"
        ).fetchone()
        forged = json.dumps({
            "version": 1,
            "actors": {"ci-runner": ["execute_transition"]},
        }, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(forged.encode()).hexdigest()
        conn.execute(
            "INSERT INTO authority_versions "
            "(version,policy_json,policy_hash,previous_hash,created_by,created_at,effective_seq) "
            "VALUES (3,?,?,?,?,?,?)",
            (forged, digest, row["policy_hash"], "ci-runner",
             "2099-01-01T00:00:00+00:00", 99),
        )
        conn.execute("UPDATE authority_head SET current_version=3 WHERE singleton=1")
        conn.commit()
        conn.close()

        with self.assertRaises(VerificationError) as cm:
            independent_verify(self.db)
        self.assertIn("manage_authority", str(cm.exception).lower())
