
from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass(frozen=True)
class ToolRequest:
    tool_name: str
    parameters: dict[str, Any] = field(default_factory=dict)


class SecureAgentGateway:
    """
    Checks AI tool requests before execution.

    This module authorizes requests only. It does not
    execute tools or establish the caller's identity.
    """

    ALLOWED_TOOLS = {
        "discover_app": {"app_query"},
        "get_app_metadata": {"package_id"},
        "analyze_permissions": {"report_id"},
        "analyze_sdks": {"report_id"},
        "generate_privacy_report": {"report_id"},
        "cloud_inference": {"prompt"},
    }

    def __init__(self, user_policy=None):
        self.user_policy = (
            user_policy if user_policy is not None else {}
        )

    def authorize(self, request: ToolRequest) -> dict:
        if not isinstance(request, ToolRequest):
            raise TypeError("Expected ToolRequest")

        name = request.tool_name

        if name not in self.ALLOWED_TOOLS:
            return self._deny(
                name, "Tool is not allowlisted."
            )

        if not isinstance(request.parameters, dict):
            return self._deny(
                name, "Invalid tool parameters."
            )

        required = self.ALLOWED_TOOLS[name]
        supplied = set(request.parameters)

        if supplied != required:
            return self._deny(
                name, "Unexpected or missing parameters."
            )

        for value in request.parameters.values():
            if not isinstance(value, str):
                return self._deny(
                    name, "Parameters must be strings."
                )

            if not value.strip() or len(value) > 2048:
                return self._deny(
                    name, "Invalid parameter length."
                )

        if name == "cloud_inference":
            if self.user_policy.get(
                "cloud_processing_allowed", False
            ) is not True:
                return self._deny(
                    name,
                    "Cloud processing is not authorized.",
                )

            # Authorization for cloud use is not
            # authorization to transmit sensitive data.
            return self._deny(
                name,
                "Cloud payload requires separate "
                "data-classification approval.",
            )

        return {
            "tool_name": name,
            "authorized": True,
            "reason": "Allowed by the initial tool policy.",
        }

    @staticmethod
    def _deny(name: str, reason: str) -> dict:
        return {
            "tool_name": name,
            "authorized": False,
            "reason": reason,
        }


if __name__ == "__main__":
    gateway = SecureAgentGateway({
        "cloud_processing_allowed": False
    })

    tests = [
        ToolRequest(
            "discover_app",
            {"app_query": "BetterHelp"},
        ),
        ToolRequest(
            "analyze_permissions",
            {"report_id": "report-001"},
        ),
        ToolRequest(
            "delete_private_files",
            {"path": "C:/Users/private"},
        ),
        ToolRequest(
            "cloud_inference",
            {"prompt": "Sensitive health data"},
        ),
    ]

    print("\nPrivacyGuard AI - Secure Gateway")
    print("=" * 45)

    for request in tests:
        result = gateway.authorize(request)
        status = (
            "ALLOW" if result["authorized"] else "DENY"
        )
        print(
            f"{request.tool_name:25} -> {status}"
        )
        print(result["reason"])
        print()
