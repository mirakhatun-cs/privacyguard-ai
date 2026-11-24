
import unittest

from agent.decision_engine import (
    DecisionEngine,
    PermissionEvidence,
)


class TestDecisionEngine(unittest.TestCase):

    def setUp(self):
        self.engine = DecisionEngine()

    def test_verified_camera_allowed(self):
        result = self.engine.evaluate(
            PermissionEvidence(
                "camera", True, ["evidence-001"], True
            )
        )
        self.assertEqual(result["decision"], "ALLOW")

    def test_location_denied_even_with_evidence(self):
        result = self.engine.evaluate(
            PermissionEvidence(
                "location", True, ["evidence-002"], True
            )
        )
        self.assertEqual(result["decision"], "DENY")

    def test_health_data_requires_review(self):
        result = self.engine.evaluate(
            PermissionEvidence(
                "health_data", True, ["evidence-003"], True
            )
        )
        self.assertEqual(result["decision"], "REVIEW")

    def test_unverified_evidence_cannot_allow(self):
        result = self.engine.evaluate(
            PermissionEvidence(
                "microphone", True, ["fake-001"], False
            )
        )
        self.assertEqual(result["decision"], "REVIEW")

    def test_missing_evidence_requires_review(self):
        result = self.engine.evaluate(
            PermissionEvidence(
                "camera", True, [], True
            )
        )
        self.assertEqual(result["decision"], "REVIEW")

    def test_unnecessary_camera_denied(self):
        result = self.engine.evaluate(
            PermissionEvidence(
                "camera", False, ["evidence-004"], True
            )
        )
        self.assertEqual(result["decision"], "DENY")

    def test_unknown_permission_requires_review(self):
        result = self.engine.evaluate(
            PermissionEvidence(
                "unknown_permission", True,
                ["evidence-005"], True
            )
        )
        self.assertEqual(result["decision"], "REVIEW")

    def test_report_summary(self):
        report = self.engine.evaluate_app(
            "Example Health App",
            [
                PermissionEvidence(
                    "camera", True, ["e1"], True
                ),
                PermissionEvidence(
                    "location", True, ["e2"], True
                ),
                PermissionEvidence(
                    "health_data", True, ["e3"], True
                ),
                PermissionEvidence(
                    "microphone", True, ["e4"], False
                ),
            ],
        )

        self.assertEqual(
            report["summary"],
            {"ALLOW": 1, "REVIEW": 2, "DENY": 1},
        )

    def test_enforcement_is_recommendation_only(self):
        result = self.engine.evaluate(
            PermissionEvidence(
                "camera", True, ["evidence-006"], True
            )
        )

        self.assertEqual(
            result["enforcement_mode"],
            "recommendation",
        )
        self.assertFalse(result["android_os_enforced"])


if __name__ == "__main__":
    unittest.main()
