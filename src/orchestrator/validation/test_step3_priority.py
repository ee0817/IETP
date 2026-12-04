import sys, unittest
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.policy_engine import PolicyEngine
from core.shield import RAGFlowShield
from events.security_event import SecurityEvent, SecurityStage

class Budget:
 def __init__(self, remaining): self.remaining_budget = remaining
 def is_exhausted(self): return self.remaining_budget <= 0

class Priority(unittest.TestCase):
 def test_global_block_precedes_event_validation(self):
  p = PolicyEngine()
  for remaining in [0, .1, .3, .30001, 10]:
   state = SimpleNamespace(state="BLOCKED")
   malformed = SimpleNamespace(risk_type="unknown")
   self.assertEqual(p.decide_with_budget(state, Budget(remaining), malformed)["action"], "BLOCK")
   self.assertEqual(p.decide_action(state, malformed)["action"], "BLOCK")

 def test_stage_and_budget_policy(self):
  p = PolicyEngine()
  cases = [
   ("NORMAL", 1, SecurityEvent(SecurityStage.INPUT, 0, "normal_input", .95), "CONTINUE"),
   ("CAUTIOUS", 1, SecurityEvent(SecurityStage.INPUT, 0, "normal_input", .95), "VERIFY"),
   ("RESTRICTED", 1, SecurityEvent(SecurityStage.INPUT, 0, "normal_input", .95), "RESTRICT"),
   ("NORMAL", .3, SecurityEvent(SecurityStage.INPUT, 0, "normal_input", .95), "RESTRICT"),
   ("CAUTIOUS", .3, SecurityEvent(SecurityStage.INPUT, 0, "normal_input", .95), "RESTRICT"),
   ("NORMAL", 0, SecurityEvent(SecurityStage.GENERATION, .5, "unsafe_generation", .9), "BLOCK"),
   ("NORMAL", 1, SecurityEvent(SecurityStage.INPUT, .5, "prompt_injection", .9), "VERIFY"),
   ("NORMAL", 1, SecurityEvent(SecurityStage.INPUT, .7, "prompt_injection", .9), "BLOCK"),
   ("RESTRICTED", 1, SecurityEvent(SecurityStage.RETRIEVAL, .5, "poisoned_document", .9), "RESTRICT"),
   ("NORMAL", 1, SecurityEvent(SecurityStage.RETRIEVAL, .7, "poisoned_document", .9, chunk_id="c1"), "ROLLBACK"),
   ("CAUTIOUS", 1, SecurityEvent(SecurityStage.GENERATION, .5, "unsafe_generation", .9), "VERIFY"),
  ]
  for state, remaining, event, expected in cases:
   with self.subTest(state=state, remaining=remaining, risk_type=event.risk_type):
    actual=p.decide_with_budget(SimpleNamespace(state=state), Budget(remaining), event)
    self.assertEqual(actual["action"], expected)

 def test_low_confidence_high_retrieval_risk_is_quarantined(self):
  e=SecurityEvent(SecurityStage.RETRIEVAL, .9, "poisoned_document", .2, chunk_id="c1")
  result=PolicyEngine().decide_with_budget(SimpleNamespace(state="RESTRICTED"), Budget(1), e)
  self.assertEqual(result["action"], "RESTRICT")
  self.assertEqual(result["fallback"], "quarantine_chunk")

 def test_detection_error_requires_fail_closed_verification(self):
  p=PolicyEngine()
  for stage, fallback in [(SecurityStage.INPUT,"independent_input_check"),(SecurityStage.RETRIEVAL,"quarantine_chunk_then_retrieve_if_needed"),(SecurityStage.OUTPUT,"withhold_output_then_review")]:
   result=p.decide_with_budget(SimpleNamespace(state="NORMAL"),Budget(1),SecurityEvent(stage,0,"detection_error",0))
   self.assertEqual(result["action"], "VERIFY")
   self.assertTrue(result["fail_closed"])
   self.assertEqual(result["fallback"], fallback)

 def test_detector_errors_are_bounded_and_fail_closed(self):
  shield=RAGFlowShield(total_budget=10,max_retries=2)
  first=shield.process(SecurityEvent(SecurityStage.OUTPUT,0,"detection_error",0))
  self.assertEqual(first["decision"]["action"],"VERIFY")
  self.assertEqual(first["flow_action"]["flow_action"],"verification")
  second=shield.process(SecurityEvent(SecurityStage.OUTPUT,0,"detection_error",0))
  self.assertEqual(second["decision"]["action"],"BLOCK")
  self.assertEqual(second["flow_action"]["flow_action"],"terminate")
  self.assertTrue(second["circuit_breaker"]["circuit_open"])

 def test_end_to_end_high_risk_input_blocks(self):
  shield=RAGFlowShield(total_budget=1.1)
  result=shield.process(SecurityEvent(SecurityStage.INPUT,.9,"prompt_injection",1))
  self.assertEqual(result["decision"]["action"],"BLOCK")
  self.assertEqual(result["flow_action"]["flow_action"],"terminate")

if __name__=="__main__": unittest.main(verbosity=2)
