#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify_witness.py — верификатор свидетельств ПРОТОКОЛА СВИДЕТЕЛЬСТВА (witness/1).
Только stdlib. Выход 0 = все честны; 1 = дефект (файл, поле, причина)."""
import argparse
import json
import re
import sys
from pathlib import Path

EXEC = {"PENDING_CI", "PASSED", "FAILED"}
ACC = {"ACCEPTED", "IMPLEMENTED_NOT_ACCEPTED", "REJECTED"}
CLAIM_KEYS = {"предмет", "суть", "тело"}
EVID_KEYS = {"run_id", "sha", "такт", "artifacts", "test_command", "test_cases"}
REQUIRED = ["schema", "witness_id", "claim", "evidence", "status", "limitations", "utc", "actor"]


def check_record(rec, strict_files=False, base="."):
    errs = []
    for k in REQUIRED:
        if k not in rec:
            errs.append(f"нет обязательного поля {k}")
    if rec.get("schema") != "witness/1":
        errs.append(f'schema={rec.get("schema")!r} != "witness/1"')
    if not re.fullmatch(r"WP-\d{4}", rec.get("witness_id", "")):
        errs.append(f'witness_id={rec.get("witness_id")!r} не WP-NNNN')
    claim = rec.get("claim", {})
    for k in CLAIM_KEYS:
        if k not in claim or not str(claim[k]).strip():
            errs.append(f"claim.{k} пуст")
    ev = rec.get("evidence", {})
    for k in EVID_KEYS:
        if k not in ev:
            errs.append(f"evidence.{k} пуст")
    sha_val = str(ev.get("sha", ""))
    if not re.fullmatch(r"[0-9a-f]{7,64}", sha_val) and sha_val != "PENDING_PUSH":
        errs.append("evidence.sha не git-хеш и не PENDING_PUSH")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(ev.get("такт", ""))):
        errs.append("evidence.такт не дата YYYY-MM-DD")
    if "sha256" in ev and not re.fullmatch(r"[0-9a-f]{64}", str(ev.get("sha256"))):
        errs.append("evidence.sha256 не 64 hex")
    arts = ev.get("artifacts", [])
    if not arts:
        errs.append("evidence.artifacts пуст")
    if strict_files:
        for a in arts:
            if not (Path(base) / a).exists():
                errs.append(f"артефакт отсутствует: {a}")
    st = rec.get("status", {})
    if st.get("execution_status") not in EXEC:
        errs.append(f"execution_status={st.get('execution_status')!r} вне {sorted(EXEC)}")
    if st.get("acceptance_status") not in ACC:
        errs.append(f"acceptance_status={st.get('acceptance_status')!r} вне {sorted(ACC)}")
    if st.get("acceptance_status") == "ACCEPTED" and st.get("execution_status") != "PASSED":
        errs.append("КАНОН-ДЕФЕКТ: ACCEPTED без PASSED — зелёная ложь")
    if st.get("acceptance_status") == "ACCEPTED" and sha_val == "PENDING_PUSH":
        errs.append("КАНОН-ДЕФЕКТ: ACCEPTED с sha=PENDING_PUSH — приёмка без вбитого SHA")
    if not rec.get("limitations"):
        errs.append("limitations пуст — свидетельство без честного красного недопустимо")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", rec.get("utc", "")):
        errs.append("utc не YYYY-MM-DDTHH:MM:SSZ")
    return errs


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8")), None
    except Exception as e:
        return None, str(e)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Верификация свидетельств witness/1")
    ap.add_argument("paths", nargs="*", help="файлы или каталоги *.json")
    ap.add_argument("--files", action="store_true", help="проверять существование артефактов")
    ap.add_argument("--selftest", action="store_true", help="встроенные векторы")
    args = ap.parse_args(argv)

    if args.selftest:
        ok = {
            "schema": "witness/1", "witness_id": "WP-0001",
            "claim": {"предмет": "пункт", "суть": "пункт приёмки выполнен и проверен", "тело": "rtynbirf/witness-protocol"},
            "evidence": {"run_id": "run-1", "sha": "0123456789abcdef0123456789abcdef01234567", "такт": "2026-12-28",
                         "artifacts": ["SPEC.md"], "test_command": "python3 -m unittest", "test_cases": 1},
            "status": {"execution_status": "PASSED", "acceptance_status": "ACCEPTED"},
            "limitations": ["не доказывает ничего кроме пункта"],
            "utc": "2026-12-28T00:00:00Z", "actor": "selftest",
        }
        bad = dict(ok)
        bad["witness_id"] = "WP-01"
        self_bad_green = json.loads(json.dumps(ok))
        self_bad_green["status"]["acceptance_status"] = "ACCEPTED"
        self_bad_green["status"]["execution_status"] = "FAILED"
        t1, t2, t3 = check_record(ok), check_record(bad), check_record(self_bad_green)
        if not t1 and t2 and t3:
            print("selftest: 3/3 вектора верны (честный валиден, id-дефект пойман, зелёная ложь поймана)")
            return 0
        print(f"selftest FAILED: t1={t1} t2={t2} t3={t3}")
        return 1

    targets = []
    for p in (args.paths or ["witness"]):
        pp = Path(p)
        if pp.is_dir():
            targets += sorted(pp.glob("*.json"))
        else:
            targets.append(pp)
    if not targets:
        print("witness: не найдено ни одного свидетельства (нечего проверять)")
        return 1
    bad = 0
    for t in targets:
        rec, err = load_json(t)
        if err:
            print(f"ДЕФЕКТ {t}: не JSON — {err}")
            bad += 1
            continue
        errs = check_record(rec, strict_files=args.files, base=".")
        if errs:
            bad += 1
            for e in errs:
                print(f"ДЕФЕКТ {t}: {e}")
        else:
            st = rec["status"]
            print(f"ЧИСТО {t}: {rec['witness_id']} {st['execution_status']}/{st['acceptance_status']}")
    print(f"итог: {len(targets) - bad}/{len(targets)} чисто, дефектов {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
