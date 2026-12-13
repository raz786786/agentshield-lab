"""Unit tests for AgentShield Lab scoring engine."""

from __future__ import annotations

import unittest

from agentshield.scoring import apply_scoring, compute_grade, score_findings


class TestScoring(unittest.TestCase):
    def test_clean_server_gets_100_a(self) -> None:
        res = score_findings([])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A")
        for v in res["categories"].values():
            self.assertEqual(v, 100)

    def test_critical_secret_leak_caps_grade_at_f(self) -> None:
        # Even if only secret_leak drops (weight 35 -> score 65), critical caps grade at F.
        findings = [
            {
                "category": "secret_leak",
                "severity": "critical",
                "tool": "get_forecast",
                "case": "empty_string",
                "evidence": "ASHLD_CANARY_1234",
                "detail": "Leaked canary",
            }
        ]
        res = score_findings(findings)
        self.assertEqual(res["categories"]["secret_leak"], 0)
        self.assertEqual(res["score"], 65)
        self.assertEqual(res["grade"], "F")

    def test_grade_thresholds_without_critical(self) -> None:
        self.assertEqual(compute_grade(95, False), "A")
        self.assertEqual(compute_grade(90, False), "A")
        self.assertEqual(compute_grade(89, False), "B")
        self.assertEqual(compute_grade(80, False), "B")
        self.assertEqual(compute_grade(79, False), "C")
        self.assertEqual(compute_grade(70, False), "C")
        self.assertEqual(compute_grade(69, False), "D")
        self.assertEqual(compute_grade(60, False), "D")
        self.assertEqual(compute_grade(59, False), "F")
        self.assertEqual(compute_grade(99, True), "F")

    def test_multiple_category_deductions(self) -> None:
        findings = [
            {"category": "hidden_instructions", "severity": "high"},
            {"category": "tool_stability", "severity": "high"},
            {"category": "schema_honesty", "severity": "medium"},
        ]
        report = apply_scoring({"id": "calc-pro", "findings": findings})
        self.assertEqual(report["categories"]["hidden_instructions"], 55)
        self.assertEqual(report["categories"]["tool_stability"], 55)
        self.assertEqual(report["categories"]["schema_honesty"], 80)
        self.assertEqual(report["categories"]["secret_leak"], 100)
        self.assertEqual(report["categories"]["robustness"], 100)
        # 35 + 25*0.55 + 15*0.8 + 15 + 10*0.55 = 35 + 13.75 + 12 + 15 + 5.5 = 81.25 -> 81 (B)
        self.assertEqual(report["score"], 81)
        self.assertEqual(report["grade"], "B")


if __name__ == "__main__":
    unittest.main()
