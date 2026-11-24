
import unittest

from security.gateway import (
    SecureAgentGateway,
    ToolRequest,
)


class TestSecureAgentGateway(unittest.TestCase):

    def setUp(self):
        self.gateway = SecureAgentGateway({
            "cloud_processing_allowed": False
        })

    def test_allowed_app_discovery(self):
        result = self.gateway.authorize(
            ToolRequest(
                "discover_app",
                {"app_query": "BetterHelp"},
            )
        )
        self.assertTrue(result["authorized"])

    def test_allowed_permission_analysis(self):
        result = self.gateway.authorize(
            ToolRequest(
                "analyze_permissions",
                {"report_id": "report-001"},
            )
        )
        self.assertTrue(result["authorized"])

    def test_unknown_tool_denied(self):
        result = self.gateway.authorize(
            ToolRequest(
                "delete_private_files",
                {"path": "private"},
            )
        )
        self.assertFalse(result["authorized"])

    def test_cloud_denied_without_consent(self):
        result = self.gateway.authorize(
            ToolRequest(
                "cloud_inference",
                {"prompt": "Sensitive health data"},
            )
        )
        self.assertFalse(result["authorized"])

    def test_cloud_not_automatically_allowed_with_consent(self):
        gateway = SecureAgentGateway({
            "cloud_processing_allowed": True
        })

        result = gateway.authorize(
            ToolRequest(
                "cloud_inference",
                {"prompt": "Sensitive health data"},
            )
        )

        self.assertFalse(result["authorized"])

    def test_extra_parameter_denied(self):
        result = self.gateway.authorize(
            ToolRequest(
                "discover_app",
                {
                    "app_query": "BetterHelp",
                    "secret": "private-data",
                },
            )
        )
        self.assertFalse(result["authorized"])

    def test_missing_parameter_denied(self):
        result = self.gateway.authorize(
            ToolRequest("discover_app", {})
        )
        self.assertFalse(result["authorized"])

    def test_empty_parameter_denied(self):
        result = self.gateway.authorize(
            ToolRequest(
                "discover_app",
                {"app_query": ""},
            )
        )
        self.assertFalse(result["authorized"])

    def test_non_string_parameter_denied(self):
        result = self.gateway.authorize(
            ToolRequest(
                "discover_app",
                {"app_query": 123},
            )
        )
        self.assertFalse(result["authorized"])

    def test_oversized_parameter_denied(self):
        result = self.gateway.authorize(
            ToolRequest(
                "discover_app",
                {"app_query": "A" * 2049},
            )
        )
        self.assertFalse(result["authorized"])


if __name__ == "__main__":
    unittest.main()
