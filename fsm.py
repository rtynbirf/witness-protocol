#!/usr/bin/env python3
"""Pure finite-state policy engine; stdlib only. Never executes commands or writes repos."""
import argparse, json, sys
STATES = ("OBSERVE","VALIDATE","PLAN","APPLY","VERIFY","RECORD","DONE","QUARANTINE","HALT")
TERMINAL = {"DONE","HALT"}
REQUIRED = ("inventory_complete","scope_known","tests_defined","tests_passed","diff_bounded","non_destructive","secrets_clear","evidence_present","ledger_valid","reversible")
def decide(state, facts):
    if state not in STATES: return {"state":"HALT","action":"STOP_UNKNOWN_STATE","reason":"unknown state"}
    if state in TERMINAL: return {"state":state,"action":"NOOP","reason":"terminal"}
    for key in REQUIRED:
        if key not in facts or type(facts[key]) is not bool: return {"state":"QUARANTINE","action":"REQUEST_MISSING_EVIDENCE","reason":"missing/invalid: "+key}
    if not facts["secrets_clear"]: return {"state":"HALT","action":"STOP_SECRET_EXPOSURE","reason":"secret criterion failed"}
    if state == "OBSERVE": return {"state":"VALIDATE","action":"READ_ONLY_INVENTORY","reason":"observation complete"}
    if state == "VALIDATE":
        if not facts["inventory_complete"] or not facts["scope_known"] or not facts["tests_defined"]: return {"state":"QUARANTINE","action":"ISOLATE_UNKNOWN_SCOPE","reason":"inventory/scope/tests incomplete"}
        return {"state":"PLAN","action":"BUILD_MINIMAL_DIFF","reason":"preconditions valid"}
    if state == "PLAN":
        if not facts["diff_bounded"] or not facts["non_destructive"] or not facts["reversible"]: return {"state":"QUARANTINE","action":"REJECT_UNSAFE_PLAN","reason":"unsafe plan"}
        return {"state":"APPLY","action":"APPLY_BOUNDED_CHANGE","reason":"safe envelope passed"}
    if state == "APPLY": return {"state":"VERIFY","action":"RUN_ACCEPTANCE_SUITE","reason":"change applied"}
    if state == "VERIFY":
        if not facts["tests_passed"]: return {"state":"QUARANTINE","action":"ROLLBACK_OR_ISOLATE","reason":"tests failed"}
        if not facts["evidence_present"] or not facts["ledger_valid"]: return {"state":"QUARANTINE","action":"REJECT_UNWITNESSED_CHANGE","reason":"evidence/ledger invalid"}
        return {"state":"RECORD","action":"SEAL_WITNESS","reason":"all criteria passed"}
    if state == "RECORD": return {"state":"DONE","action":"PUBLISH_VERIFIED_STATE","reason":"witness sealed"}
    return {"state":"HALT","action":"STOP_UNHANDLED_TRANSITION","reason":"no transition"}
def main():
    p=argparse.ArgumentParser(); p.add_argument("--state",required=True,choices=STATES); p.add_argument("--facts",required=True); a=p.parse_args()
    try:
        with open(a.facts,encoding="utf-8") as f: facts=json.load(f)
        result=decide(a.state,facts); print(json.dumps(result,ensure_ascii=False,sort_keys=True))
        return 0 if result["state"] not in ("HALT","QUARANTINE") else 2
    except Exception as e: print(json.dumps({"state":"HALT","action":"STOP_INVALID_INPUT","reason":str(e)},ensure_ascii=False)); return 2
if __name__=="__main__": sys.exit(main())
