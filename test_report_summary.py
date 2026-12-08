import json
import unittest

from report_summary import summarize

COUNTS = {"total": 183, "passed": 182, "failed": 0, "skipped": 1}


def val_ok():
    stage = lambda: {"before": {"status": "passed", "test_counts": COUNTS},
                     "after": {"status": "passed", "test_counts": COUNTS, "regression": {"status": "regression_free"}}}
    return {
        "scores": {"unit_before_passed": True, "unit_after_passed": True, "integration_before_passed": True,
                   "integration_after_passed": True, "security_passed": True, "fuzz_passed": True, "malware_passed": True},
        "validation": {"unit": stage(), "integration": stage()},
    }


def merge(failed=("drop_in",), **scores):
    return {"scores": {"build_passed": True, "smoke_test_passed": True, **scores},
            "patch_source": "UPSTREAM", "research_outcome": "FIX_AVAILABLE",
            "eligibility": {"eligible": False, "tier": "human_review", "failed_gates": list(failed),
                            "warnings": ["poc_inconclusive"], "reason": "Hard gate(s) failed: drop_in"}}


class SummaryTests(unittest.TestCase):
    def test_everything_passed(self):
        s = summarize(val_ok(), merge())
        self.assertEqual(s["state"], "passed")
        self.assertTrue(s["unit"]["before"] and s["unit"]["after"])
        self.assertEqual(s["unit"]["after_counts"]["passed"], 182)
        self.assertEqual(s["unit"]["regression"], "regression_free")
        self.assertEqual(s["failed_gates"], ["drop_in"])
        self.assertEqual(s["tier"], "human_review")
        self.assertFalse(s["eligible"])

    def test_a_test_failure_wins(self):
        v = val_ok()
        v["scores"]["unit_after_passed"] = False
        self.assertEqual(summarize(v, merge(unit_validation_evidence="executed"))["state"], "failed")

    def test_security_flag_without_score_means_not_run(self):
        s = summarize(None, merge(security_passed=False))            # no "security" score -> analysis never ran
        self.assertIsNone(s["security"])
        s = summarize(None, merge(security_passed=False, security=3))
        self.assertIs(s["security"], False)

    def test_build_failure_is_failed(self):
        self.assertEqual(summarize(None, merge(build_passed=False, failed=("build_passed",)))["state"], "failed")

    def test_infrastructure_error_is_not_a_test_failure(self):
        m = merge(unit_validation_evidence="infrastructure_error", unit_validation_reason="sandbox_produced_no_result")
        v = val_ok()
        v["scores"]["unit_after_passed"] = False                    # the flag says false, the evidence says "could not run"
        s = summarize(v, m)
        self.assertEqual(s["unit"]["after"], "error")
        self.assertEqual(s["state"], "error")
        self.assertIn("sandbox", s["unit"]["reason"])

    def test_unavailable_integration_does_not_block_passed(self):
        m = merge(integration_validation_evidence="unavailable", integration_validation_reason="skipped_disabled")
        v = val_ok()
        v["scores"]["integration_after_passed"] = False
        s = summarize(v, m)
        self.assertIsNone(s["integration"]["after"])
        self.assertEqual(s["state"], "passed")

    def test_before_only_is_pending_with_counts_from_result_file(self):
        unit = {"outcome": "passed", "tests": COUNTS}
        s = summarize(None, merge(), unit_before=unit)
        self.assertEqual(s["state"], "pending")
        self.assertIs(s["unit"]["before"], True)
        self.assertIsNone(s["unit"]["after"])
        self.assertEqual(s["unit"]["before_counts"]["total"], 183)
        self.assertFalse(s["has_validation"])

    def test_before_result_outcomes(self):
        failed = summarize(None, None, unit_before={"outcome": "failed", "tests": {"total": 5, "passed": 3, "failed": 2}})
        self.assertIs(failed["unit"]["before"], False)
        self.assertEqual(failed["state"], "failed")
        infra = summarize(None, None, unit_before={"outcome": "failed", "reason": "setup_failure: sandbox step exceeded its deadline"})
        self.assertEqual(infra["unit"]["before"], "error")
        self.assertIsNone(summarize(None, None, integ_before={"outcome": "skipped"})["integration"]["before"])

    def test_malware_verdicts(self):
        for verdict, expected in (("CLEAN", True), ("INCONCLUSIVE", "error"), ("MALICIOUS", False), (None, None)):
            self.assertEqual(summarize(None, merge(malware_verdict=verdict))["malware"], expected)

    def test_fuzz_without_level_means_not_run(self):
        self.assertIsNone(summarize(None, merge(fuzz_passed=False))["fuzz"])
        self.assertIs(summarize(None, merge(fuzz_passed=False, fuzz_level=-1))["fuzz"], False)

    def test_nothing_is_unknown(self):
        s = summarize(None, None)
        self.assertEqual(s["state"], "unknown")
        self.assertEqual(s["failed_gates"], [])
        self.assertIsNone(s["unit"]["before"])

    def test_odd_shapes_do_not_raise(self):
        for bad in ({}, {"scores": None}, {"scores": [], "validation": "x"}, {"validation": {"unit": []}}, [], "text", 7):
            summarize(bad, bad, bad, bad)
        s = summarize({"scores": {"unit_after_passed": "maybe"}}, {"eligibility": {"failed_gates": "drop_in"}})
        self.assertEqual(s["failed_gates"], [])
        self.assertIsNone(s["unit"]["after"])

    def test_untrusted_after_when_not_executed(self):
        m = merge(unit_after_passed=False, unit_validation_evidence="not_run")
        self.assertIsNone(summarize(None, m)["unit"]["after"])
        m = merge(unit_after_passed=True, unit_validation_evidence="executed")
        self.assertIs(summarize(None, m)["unit"]["after"], True)


class FinalReport(unittest.TestCase):
    FINAL = {"pipeline_status": "completed", "duration_seconds": 12.5,
             "verdict": {"overall": "SUCCESS_WITH_WARNINGS", "status": "PATCH_GENERATED", "patch_quality": "VERIFIED", "ready_for_deployment": False,
                         "recommendation": "Human review needed. Key sk-proj-ABCDEF123456 leaked.",
                         "auto_merge_eligibility": {"tier": "human_review", "eligible": False, "failed_gates": ["security_passed", "drop_in"],
                                                    "unavailable_evidence": ["unit_after_evidence"]}},
             "vulnerability_details": {"severity": "high", "cvss_score": 7.5, "cwe": "CWE-400", "fp_odds": 3},
             "research": {"research_outcome": "FIX_AVAILABLE", "patch_source": "UPSTREAM", "patch_creator_attempts": 1,
                          "patch_metadata": {"fix_version": "io.netty:netty-codec 4.1.133.Final"},
                          "complexity_report": {"score": "LOW", "backport_risk": {"warnings": ["w1", 5]}}},
             "patching": {"mr_url": "https://gitlab.example/mr/1", "patch_confidence": "high"},
             "summary": {"poc": {"discovery": {"failure": {"reason": "401 Incorrect API key provided: sk-proj-SECRET"}}}}}

    def test_no_final_report_means_no_outcome(self):
        self.assertIsNone(summarize(None, None)["outcome"])
        self.assertIsNone(summarize(None, None, final={})["outcome"])

    def test_outcome_fields(self):
        s = summarize(None, None, final=self.FINAL); o = s["outcome"]
        self.assertEqual((o["status"], o["ready"], o["severity"], o["cvss"], o["fp_odds"]), ("PATCH_GENERATED", False, "HIGH", 7.5, 3))
        self.assertEqual((o["fix_version"], o["complexity"], o["backport_warnings"], o["attempts"]), ("io.netty:netty-codec 4.1.133.Final", "LOW", ["w1"], 1))
        self.assertEqual(o["unavailable"], ["unit_after_evidence"])
        self.assertEqual((s["tier"], s["failed_gates"]), ("human_review", ["security_passed", "drop_in"]))   # gates fall back to the final report

    def test_secrets_never_reach_the_summary(self):
        text = json.dumps(summarize(None, None, final=self.FINAL))
        self.assertNotIn("sk-proj", text); self.assertNotIn("SECRET", text)

    def test_unit_verdicts_fall_back_to_the_final_report(self):
        final = {"summary": {"unit_before": {"ran": True, "outcome": "passed", "total": 13, "passed_tests": 13, "failed": 0, "skipped_tests": 0},
                             "unit_tests": {"ran": False, "outcome": None}}}
        s = summarize(None, None, final=final)
        self.assertIs(s["unit"]["before"], True); self.assertIsNone(s["unit"]["after"])
        self.assertEqual(s["unit"]["before_counts"]["total"], 13)

    def test_garbage_is_tolerated(self):
        o = summarize(None, None, final={"verdict": "x", "research": [], "vulnerability_details": 3, "patching": None})["outcome"]
        self.assertIsNone(o["status"]); self.assertEqual(o["backport_warnings"], [])


if __name__ == "__main__":
    unittest.main()
