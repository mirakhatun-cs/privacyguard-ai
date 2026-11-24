
from dataclasses import dataclass, field
from typing import Optional

from agent.policy_engine import PolicyEngine


@dataclass
class PermissionEvidence:
    permission: str
    justified: Optional[bool] = None
    evidence_ids: list[str] = field(default_factory=list)
    verified: bool = False


class DecisionEngine:
    """
    Combines verified evidence with the user's privacy policy.

    The AI may propose whether a permission is justified,
    but the policy engine has the final authority.
    """

    def __init__(self, user_policy=None):
        self.policy_engine = PolicyEngine(user_policy)

    def evaluate(self, evidence: PermissionEvidence) -> dict:
        if not isinstance(evidence, PermissionEvidence):
            raise TypeError("Expected PermissionEvidence")

        permission = evidence.permission.strip().lower()

        if not permission:
            raise ValueError("Permission cannot be empty")

        # Never trust unsupported evidence as proof.
        verified_ids = (
            evidence.evidence_ids
            if evidence.verified
            else []
        )

        justified = (
            evidence.justified
            if evidence.verified
            else None
        )

        result = self.policy_engine.evaluate_permission(
            permission=permission,
            justified=justified,
            evidence_ids=verified_ids,
        )

        result["evidence_verified"] = evidence.verified
        result["enforcement_mode"] = "recommendation"
        result["android_os_enforced"] = False

        return result

    def evaluate_app(
        self,
        app_name: str,
        permissions: list[PermissionEvidence],
    ) -> dict:
        decisions = [
            self.evaluate(item)
            for item in permissions
        ]

        return {
            "app_name": app_name,
            "decisions": decisions,
            "summary": {
                "ALLOW": sum(
                    d["decision"] == "ALLOW"
                    for d in decisions
                ),
                "REVIEW": sum(
                    d["decision"] == "REVIEW"
                    for d in decisions
                ),
                "DENY": sum(
                    d["decision"] == "DENY"
                    for d in decisions
                ),
            },
        }


if __name__ == "__main__":
    engine = DecisionEngine()

    # Synthetic test evidence, not a real app scan.
    sample_permissions = [
        PermissionEvidence(
            "camera",
            True,
            ["test-camera-001"],
            True,
        ),
        PermissionEvidence(
            "location",
            True,
            ["test-location-001"],
            True,
        ),
        PermissionEvidence(
            "health_data",
            True,
            ["test-health-001"],
            True,
        ),
        PermissionEvidence(
            "microphone",
            True,
            ["unverified-001"],
            False,
        ),
    ]

    report = engine.evaluate_app(
        "Example Health App",
        sample_permissions,
    )

    print("\nPrivacyGuard AI - Decision Engine")
    print("=" * 45)

    for decision in report["decisions"]:
        print(
            f"{decision['permission']:15} "
            f"-> {decision['decision']}"
        )
        print(f"Reason: {decision['reason']}\n")

    print("Summary:", report["summary"])
