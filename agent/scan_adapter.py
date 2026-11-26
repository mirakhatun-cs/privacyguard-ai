
import json
from pathlib import Path

from agent.decision_engine import (
    DecisionEngine,
    PermissionEvidence,
)

REPORT_PATH = Path(
    "backend/data/apk_scans/com.betterhelp.json"
)

# Map Android manifest names to our existing policy categories.
PERMISSION_MAP = {
    "CAMERA": "camera",
    "RECORD_AUDIO": "microphone",
    "ACCESS_FINE_LOCATION": "location",
    "ACCESS_COARSE_LOCATION": "location",
    "READ_CONTACTS": "contacts",
    "WRITE_CONTACTS": "contacts",
    "POST_NOTIFICATIONS": "notifications",
}


def main():
    report = json.loads(
        REPORT_PATH.read_text(encoding="utf-8")
    )

    if report.get("package_name") != "com.betterhelp":
        raise ValueError("Unexpected application package ID")

    permissions = []
    seen = set()

    for item in report.get("uses_permission", []):
        if not isinstance(item, dict):
            continue

        android_name = item.get("name", "")
        if not isinstance(android_name, str):
            continue

        short_name = android_name.rsplit(".", 1)[-1]
        policy_name = PERMISSION_MAP.get(
            short_name, short_name.lower()
        )

        if policy_name in seen:
            continue

        seen.add(policy_name)

        # This ID references an observed manifest entry.
        evidence_id = f"manifest:{android_name}"

        permissions.append(
            PermissionEvidence(
                permission=policy_name,
                justified=None,
                evidence_ids=[evidence_id],
                verified=False,
            )
        )

    engine = DecisionEngine()
    result = engine.evaluate_app(
        app_name="BetterHelp",
        permissions=permissions,
    )

    print("\nPrivacyGuard AI — BetterHelp Assessment")
    print("=" * 55)
    print("Package:", report["package_name"])
    print("Version:", report.get("version_name", "Unknown"))
    print("Permissions examined:", len(permissions))
    print()

    for decision in result["decisions"]:
        print(
            f"{decision['permission']:30} "
            f"{decision['decision']}"
        )

    print("\nSummary:", result["summary"])
    print(
        "\nNote: Permission presence does not prove necessity. "
        "Evidence provenance and justification have not yet "
        "been independently verified."
    )


if __name__ == "__main__":
    main()
