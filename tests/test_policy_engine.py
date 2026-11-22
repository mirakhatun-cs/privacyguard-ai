
import unittest

from agent.policy_engine import PolicyEngine


class TestPolicyEngine(unittest.TestCase):

    def setUp(self):
        self.engine = PolicyEngine()

    def test_authorized_camera(self):
        result = self.engine.evaluate_permission(
            "camera", True, ["test-001"]
        )
        self.assertEqual(result["decision"], "ALLOW")

    def test_location_cannot_be_overridden(self):
        result = self.engine.evaluate_permission(
            "location", True, ["test-002"]
        )
        self.assertEqual(result["decision"], "DENY")

    def test_contacts_cannot_be_overridden(self):
        result = self.engine.evaluate_permission(
            "contacts", True, ["test-003"]
        )
        self.assertEqual(result["decision"], "DENY")

    def test_health_data_requires_approval(self):
        result = self.engine.evaluate_permission(
            "health_data", True, ["test-004"]
        )
        self.assertEqual(result["decision"], "REVIEW")
        self.assertTrue(result["requires_user_approval"])

    def test_missing_evidence(self):
        result = self.engine.evaluate_permission(
            "camera", True, []
        )
        self.assertEqual(result["decision"], "REVIEW")

    def test_unnecessary_permission(self):
        result = self.engine.evaluate_permission(
            "camera", False, ["test-005"]
        )
        self.assertEqual(result["decision"], "DENY")

    def test_unknown_permission(self):
        result = self.engine.evaluate_permission(
            "unknown_permission", True, ["test-006"]
        )
        self.assertEqual(result["decision"], "REVIEW")

    def test_cloud_disabled_by_default(self):
        self.assertFalse(
            self.engine.is_cloud_processing_allowed()
        )

    def test_explicit_cloud_authorization(self):
        engine = PolicyEngine({
            "cloud_processing_allowed": True
        })
        self.assertTrue(
            engine.is_cloud_processing_allowed()
        )

    def test_custom_user_preferences(self):
        engine = PolicyEngine({
            "permission_preferences": {
                "camera": "always_deny"
            }
        })

        result = engine.evaluate_permission(
            "camera", True, ["test-007"]
        )

        self.assertEqual(result["decision"], "DENY")


if __name__ == "__main__":
    unittest.main()
