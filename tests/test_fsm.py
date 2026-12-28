import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from fsm import decide
GOOD={k:True for k in ("inventory_complete","scope_known","tests_defined","tests_passed","diff_bounded","non_destructive","secrets_clear","evidence_present","ledger_valid","reversible")}
class FiniteStateTests(unittest.TestCase):
 def test_happy_path(self):
  s="OBSERVE"
  for target in ("VALIDATE","PLAN","APPLY","VERIFY","RECORD","DONE"):
   s=decide(s,GOOD)["state"]; self.assertEqual(s,target)
 def test_missing_criterion(self):
  f=dict(GOOD); del f["ledger_valid"]; self.assertEqual(decide("VERIFY",f)["state"],"QUARANTINE")
 def test_secret_stops(self): self.assertEqual(decide("PLAN",dict(GOOD,secrets_clear=False))["state"],"HALT")
 def test_unsafe_plan(self): self.assertEqual(decide("PLAN",dict(GOOD,diff_bounded=False))["state"],"QUARANTINE")
 def test_failed_tests(self): self.assertEqual(decide("VERIFY",dict(GOOD,tests_passed=False))["state"],"QUARANTINE")
 def test_terminal_idempotent(self): self.assertEqual(decide("DONE",GOOD)["action"],"NOOP")
if __name__=="__main__": unittest.main()
