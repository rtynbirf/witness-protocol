#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Летопись свидетельств: локальная append-only SHA-256 цепь, stdlib-only."""
import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from verify_witness import check_record

GENESIS = "0" * 64
LEDGER = Path(__file__).with_name("ledger.jsonl")
ENTRY_KEYS = {"seq", "witness_id", "witness_path", "witness_sha256", "prev_hash", "entry_hash"}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def witness_digest(record):
    return digest(record)


def load_witness(path):
    try:
        record = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:
        raise ValueError("свидетельство не читается как JSON: %s" % exc)
    errors = check_record(record)
    if errors:
        raise ValueError("свидетельство не прошло witness/1: " + "; ".join(errors))
    return record


def verify_ledger(ledger_path=LEDGER, root=None, verify_witness_files=True):
    ledger_path = Path(ledger_path)
    root = Path(root) if root is not None else ledger_path.parent
    if not ledger_path.exists():
        return True, 0, "пустая летопись"
    prev = GENESIS
    seen = set()
    count = 0
    for number, raw in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip():
            return False, count, "строка %d: пустая строка запрещена" % number
        try:
            entry = json.loads(raw)
        except Exception as exc:
            return False, count, "строка %d: JSON повреждён: %s" % (number, exc)
        if not isinstance(entry, dict) or set(entry) != ENTRY_KEYS:
            return False, count, "строка %d: набор полей неверен" % number
        if entry["seq"] != number:
            return False, count, "строка %d: seq=%r" % (number, entry["seq"])
        if entry["prev_hash"] != prev:
            return False, count, "строка %d: разрыв prev_hash" % number
        if entry["witness_id"] in seen:
            return False, count, "строка %d: повтор witness_id=%s" % (number, entry["witness_id"])
        body = {k: entry[k] for k in ENTRY_KEYS if k != "entry_hash"}
        expected = digest(body)
        if entry["entry_hash"] != expected:
            return False, count, "строка %d: entry_hash не совпадает" % number
        if verify_witness_files:
            witness_path = (root / entry["witness_path"]).resolve()
            try:
                witness_path.relative_to(root.resolve())
            except ValueError:
                return False, count, "строка %d: путь свидетельства выходит за корень тела" % number
            try:
                record = load_witness(witness_path)
            except Exception as exc:
                return False, count, "строка %d: %s" % (number, exc)
            if record["witness_id"] != entry["witness_id"]:
                return False, count, "строка %d: witness_id не совпадает с файлом" % number
            if witness_digest(record) != entry["witness_sha256"]:
                return False, count, "строка %d: содержимое свидетельства изменено" % number
        prev = entry["entry_hash"]
        seen.add(entry["witness_id"])
        count += 1
    return True, count, "цепь цела"


from contextlib import contextmanager


@contextmanager
def ledger_lock(ledger_path):
    """Cross-process exclusive lock; lock file is stable and never unlinked."""
    lock_path = Path(str(ledger_path) + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    stream = lock_path.open("a+b")
    try:
        if os.name == "nt":
            import msvcrt
            stream.seek(0, os.SEEK_END)
            if stream.tell() == 0:
                stream.write(b"\\0")
                stream.flush()
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
    finally:
        stream.close()


def append_witness(witness_path, ledger_path=LEDGER, root=None):
    ledger_path = Path(ledger_path)
    root = Path(root) if root is not None else ledger_path.parent
    witness_path = Path(witness_path)
    if not witness_path.is_absolute():
        witness_path = root / witness_path
    witness_path = witness_path.resolve()
    try:
        relative_path = witness_path.relative_to(root.resolve()).as_posix()
    except ValueError:
        raise ValueError("путь свидетельства выходит за корень тела")

    # Serialize the complete read/verify/deduplicate/derive/append transaction.
    # All cooperating writers use the same persistent sidecar lock.
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with ledger_lock(ledger_path):
        record = load_witness(witness_path)
        ok, count, message = verify_ledger(ledger_path, root=root)
        if not ok:
            raise ValueError("сначала восстановить целостность летописи: " + message)

        existing = []
        if ledger_path.exists():
            raw = ledger_path.read_bytes()
            # A non-newline-terminated tail is an interrupted/ambiguous record.
            # Never silently truncate or append behind it.
            if raw and not raw.endswith(b"\\n"):
                raise ValueError("последняя запись летописи не завершена переводом строки; требуется ручное восстановление")
            existing = [json.loads(x) for x in raw.decode("utf-8").splitlines() if x.strip()]

        if any(x["witness_id"] == record["witness_id"] for x in existing):
            raise ValueError("свидетельство уже внесено: " + record["witness_id"])

        prev = existing[-1]["entry_hash"] if existing else GENESIS
        body = {
            "seq": count + 1,
            "witness_id": record["witness_id"],
            "witness_path": relative_path,
            "witness_sha256": witness_digest(record),
            "prev_hash": prev,
        }
        entry = dict(body, entry_hash=digest(body))
        with ledger_path.open("ab") as stream:
            stream.write(canonical(entry) + b"\\n")
            stream.flush()
            os.fsync(stream.fileno())
        return entry


def main(argv=None):
    parser = argparse.ArgumentParser(description="Летопись свидетельств witness/1")
    parser.add_argument("--ledger", default=str(LEDGER))
    parser.add_argument("--root", default=None, help="корень тела для путей свидетельств")
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--append", metavar="WITNESS_JSON")
    args = parser.parse_args(argv)
    try:
        if args.append:
            entry = append_witness(args.append, args.ledger, args.root)
            print("ЗАПИСАНО %s seq=%d hash=%s" % (entry["witness_id"], entry["seq"], entry["entry_hash"]))
        ok, count, message = verify_ledger(args.ledger, args.root)
        print("%s: %d записей; %s" % ("ЧИСТО" if ok else "ДЕФЕКТ", count, message))
        return 0 if ok else 1
    except Exception as exc:
        print("ДЕФЕКТ: %s" % exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
