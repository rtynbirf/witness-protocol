# -*- coding: utf-8 -*-
"""Тесты протокола свидетельств: храповик дома — тесты только добавляются."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from verify_witness import check_record

VALID = {
    "schema": "witness/1", "witness_id": "WP-0002",
    "claim": {"предмет": "пункт", "суть": "пункт приёмки выполнен и проверен", "тело": "rtynbirf/witness-protocol"},
    "evidence": {"run_id": "r1", "sha": "0123456789abcdef0123456789abcdef01234567", "такт": "2026-12-28",
                 "artifacts": ["SPEC.md"], "test_command": "python3 -m unittest", "test_cases": 1},
    "status": {"execution_status": "PASSED", "acceptance_status": "IMPLEMENTED_NOT_ACCEPTED"},
    "limitations": ["граница"], "utc": "2026-12-28T00:00:00Z", "actor": "tests",
}


class TestWitnessProtocol(unittest.TestCase):
    def test_valid_record_passes(self):
        self.assertEqual(check_record(VALID), [])

    def test_bad_schema_rejected(self):
        rec = dict(VALID); rec["schema"] = "witness/9"
        self.assertTrue(any("schema" in e for e in check_record(rec)))

    def test_bad_witness_id_rejected(self):
        rec = dict(VALID); rec["witness_id"] = "WP-7"
        self.assertTrue(any("witness_id" in e for e in check_record(rec)))

    def test_bad_sha_rejected(self):
        rec = json.loads(json.dumps(VALID)); rec["evidence"]["sha"] = "xyz"
        self.assertTrue(any("sha" in e for e in check_record(rec)))

    def test_pending_push_allowed_until_accepted(self):
        rec = json.loads(json.dumps(VALID)); rec["evidence"]["sha"] = "PENDING_PUSH"
        rec["status"]["acceptance_status"] = "IMPLEMENTED_NOT_ACCEPTED"
        self.assertEqual(check_record(rec), [])

    def test_pending_push_with_accepted_rejected(self):
        rec = json.loads(json.dumps(VALID)); rec["evidence"]["sha"] = "PENDING_PUSH"
        rec["status"]["acceptance_status"] = "ACCEPTED"
        self.assertTrue(any("PENDING_PUSH" in e for e in check_record(rec)))

    def test_green_lie_rejected(self):
        rec = json.loads(json.dumps(VALID))
        rec["status"] = {"execution_status": "FAILED", "acceptance_status": "ACCEPTED"}
        self.assertTrue(any("зелёная ложь" in e for e in check_record(rec)))

    def test_missing_limitations_rejected(self):
        rec = json.loads(json.dumps(VALID)); rec["limitations"] = []
        self.assertTrue(any("limitations" in e for e in check_record(rec)))

    def test_missing_claim_key_rejected(self):
        rec = json.loads(json.dumps(VALID)); del rec["claim"]["тело"]
        self.assertTrue(any("claim.тело" in e for e in check_record(rec)))

    def test_bad_utc_rejected(self):
        rec = json.loads(json.dumps(VALID)); rec["utc"] = "вчера"
        self.assertTrue(any("utc" in e for e in check_record(rec)))

    def test_self_record_clean(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "witness", "WP-0001.json")
        rec = json.load(open(path, encoding="utf-8"))
        self.assertEqual(check_record(rec), [], "собственное свидетельство WP-0001 должно быть чистым")


if __name__ == "__main__":
    unittest.main()
