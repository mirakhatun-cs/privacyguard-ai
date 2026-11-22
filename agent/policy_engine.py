
from enum import Enum


class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REVIEW = "REVIEW"


class Preference(str, Enum):
    ALWAYS_ALLOW = "always_allow"
    ALWAYS_DENY = "always_deny"
    ALLOW_WHEN_NECESSARY = "allow_when_necessary"
    ASK_FIRST = "ask_first"


DEFAULT_POLICY = {
    "protection_level": "balanced",
    "cloud_processing_allowed": False,
    "permission_preferences": {
        "camera": "allow_when_necessary",
        "microphone": "allow_when_necessary",
        "location": "always_deny",
        "contacts": "always_deny",
        "health_data": "ask_first",
        "storage": "ask_first",
        "notifications": "allow_when_necessary",
    },
}


class PolicyEngine:

    def __init__(self, user_policy=None):
        self.user_policy = (
            DEFAULT_POLICY if user_policy is None
            else user_policy
        )

    def evaluate_permission(
        self,
        permission,
        justified=None,
        evidence_ids=None,
    ):
        permission = permission.strip().lower()
        evidence_ids = evidence_ids or []

        preferences = self.user_policy.get(
            "permission_preferences", {}
        )

        preference = preferences.get(
            permission,
            Preference.ASK_FIRST.value,
        )

        decision = Decision.REVIEW
        reason = "Additional user approval is required."
        confidence = "unknown"

        if preference == Preference.ALWAYS_DENY:
            decision = Decision.DENY
            reason = "Explicitly prohibited by the user's privacy policy."
            confidence = "high"

        elif preference == Preference.ASK_FIRST:
            decision = Decision.REVIEW
            reason = "The user requires approval before allowing access."
            confidence = "high"

        elif preference in (
            Preference.ALWAYS_ALLOW,
            Preference.ALLOW_WHEN_NECESSARY,
        ):
            if justified is True and evidence_ids:
                decision = Decision.ALLOW
                reason = "Authorized by user policy and supported by evidence."
                confidence = "medium"

            elif justified is False and evidence_ids:
                decision = Decision.DENY
                reason = "Available evidence does not justify this permission."
                confidence = "medium"

            else:
                decision = Decision.REVIEW
                reason = "Insufficient evidence to authorize this permission."

        return {
            "permission": permission,
            "decision": decision.value,
            "reason": reason,
            "evidence_ids": evidence_ids,
            "confidence": confidence,
            "requires_user_approval": decision == Decision.REVIEW,
        }

    def is_cloud_processing_allowed(self):
        return (
            self.user_policy.get(
                "cloud_processing_allowed", False
            ) is True
        )


if __name__ == "__main__":

    engine = PolicyEngine()

    test_cases = [
        ("camera", True, ["example-001"]),
        ("microphone", True, ["example-002"]),
        ("location", True, ["example-003"]),
        ("contacts", False, ["example-004"]),
        ("health_data", True, ["example-005"]),
        ("storage", None, []),
        ("notifications", True, ["example-006"]),
        ("unknown_permission", None, []),
    ]

    print("\nPrivacyGuard AI - Policy Engine Test")
    print("=" * 55)

    for permission, justified, evidence in test_cases:
        result = engine.evaluate_permission(
            permission,
            justified,
            evidence,
        )

        print(
            f"{result['permission']:20} "
            f"-> {result['decision']}"
        )
        print(f"Reason: {result['reason']}\n")

    print(
        "Cloud processing authorized:",
        engine.is_cloud_processing_allowed(),
    )
