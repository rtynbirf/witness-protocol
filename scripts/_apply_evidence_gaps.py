#!/usr/bin/env python3
"""Apply evidence gap patches to fsm_verifier and migration tests. One-shot."""
from pathlib import Path

V_MARKER = "authority version creator lacked manage_authority in prior policy"
T_MARKER = "test_legacy_with_existing_events_survives_migration"


def main():
    vpath = Path("fsm_verifier.py")
    v = vpath.read_text()
    if V_MARKER not in v:
        old = (
            '        if row["previous_hash"] != previous_hash:\n'
            '            raise VerificationError("authority version predecessor hash mismatch")\n'
            '        versions[int(row["version"])] = normalized'
        )
        new = (
            '        if row["previous_hash"] != previous_hash:\n'
            '            raise VerificationError("authority version predecessor hash mismatch")\n'
            '        # Version 1 is bootstrap (no prior policy). Later versions require that\n'
            '        # created_by held manage_authority in the immediately previous policy.\n'
            '        if expected > 1:\n'
            '            created_by = row["created_by"]\n'
            '            if not isinstance(created_by, str) or not created_by:\n'
            '                raise VerificationError("invalid authority version created_by")\n'
            '            prior = versions[expected - 1]\n'
            '            if "manage_authority" not in prior.get(created_by, []):\n'
            '                raise VerificationError(\n'
            '                    "authority version creator lacked manage_authority in prior policy"\n'
            '                )\n'
            '        versions[int(row["version"])] = normalized'
        )
        if old not in v:
            raise SystemExit("verifier pattern missing")
        vpath.write_text(v.replace(old, new))
        print("verifier ok")
    else:
        print("verifier skip")

    tpath = Path("tests/test_fsm_migration_concurrency.py")
    t = tpath.read_text()
    if T_MARKER not in t:
        extra = Path("scripts/_evidence_extra_tests.py").read_text()
        if extra.startswith('"""'):
            extra = extra.split('"""', 2)[-1]
        marker = '\nif __name__ == "__main__":\n'
        if marker not in t:
            raise SystemExit("test marker missing")
        tpath.write_text(t.replace(marker, "\n" + extra + marker))
        print("tests ok")
    else:
        print("tests skip")


if __name__ == "__main__":
    main()
