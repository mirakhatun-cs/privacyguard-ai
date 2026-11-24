
from agent.decision_engine import DecisionEngine, PermissionEvidence
from security.gateway import SecureAgentGateway, ToolRequest
from security.audit import AuditLogger


class PrivacyGuardOrchestrator:
    """
    Coordinates security authorization, audit logging,
    and privacy decisions.

    Real app discovery and scanning will be integrated later.
    """

    def __init__(self, user_policy=None, audit_path=None):
        self.gateway = SecureAgentGateway(user_policy)
        self.decision_engine = DecisionEngine(user_policy)
        self.audit = AuditLogger(audit_path)

    def authorize_tool(self, tool_name, parameters):
        request = ToolRequest(tool_name, parameters)
        result = self.gateway.authorize(request)

        event = self.audit.record(
            tool_name=result["tool_name"],
            authorized=result["authorized"],
            reason=result["reason"],
        )

        return {
            **result,
            "audit_event_id": event["event_id"],
        }

    def evaluate_app(self, app_name, evidence):
        if not isinstance(app_name, str) or not app_name.strip():
            raise ValueError("App name must be provided")

        if not isinstance(evidence, list):
            raise TypeError("Evidence must be a list")

        for item in evidence:
            if not isinstance(item, PermissionEvidence):
                raise TypeError("Invalid evidence item")

        return self.decision_engine.evaluate_app(
            app_name=app_name,
            permissions=evidence,
        )


if __name__ == "__main__":
    agent = PrivacyGuardOrchestrator(
        user_policy={
            "cloud_processing_allowed": False,
            "permission_preferences": {
                "camera": "allow_when_necessary",
                "location": "always_deny",
                "health_data": "ask_first",
            },
        }
    )

    # Demonstrate tool authorization
    check = agent.authorize_tool(
        "discover_app",
        {"app_query": "Example Health App"},
    )

    print("\nPrivacyGuard AI - Orchestrator")
    print("=" * 45)
    print("Tool authorized:", check["authorized"])
    print("Audit event:", check["audit_event_id"])

    # Synthetic evidence for our first integration test
    evidence = [
        PermissionEvidence(
            "camera", True, ["demo-camera-001"], True
        ),
        PermissionEvidence(
            "location", True, ["demo-location-001"], True
        ),
        PermissionEvidence(
            "health_data", True, ["demo-health-001"], True
        ),
    ]

    report = agent.evaluate_app(
        "Example Health App",
        evidence,
    )

    print("Decisions:", report["summary"])

    for item in report["decisions"]:
        print(
            f"{item['permission']}: {item['decision']}"
        )
