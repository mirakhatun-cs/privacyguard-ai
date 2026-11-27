
import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ManifestFinding:
    permission: str
    evidence_id: str
    package_name: str
    observed_in_manifest: bool
    purpose_verified: bool = False


def load_manifest_findings(
    report_path: str | Path,
    expected_package: str,
) -> list[ManifestFinding]:
    """Verify reported permission presence, not permission necessity."""

    report = json.loads(
        Path(report_path).read_text(encoding="utf-8")
    )

    if report.get("package_name") != expected_package:
        raise ValueError("Report package does not match expected app")

    permissions = report.get("uses_permission")

    if not isinstance(permissions, list):
        raise ValueError("Invalid manifest permission list")

    findings = []
    seen = set()

    for item in permissions:
        if not isinstance(item, dict):
            continue

        name = item.get("name")

        if not isinstance(name, str):
            continue

        if not name.startswith("android.permission."):
            continue

        if name in seen:
            continue

        seen.add(name)

        findings.append(
            ManifestFinding(
                permission=name,
                evidence_id=f"manifest:{expected_package}:{name}",
                package_name=expected_package,
                observed_in_manifest=True,
                purpose_verified=False,
            )
        )

    return findings


if __name__ == "__main__":
    findings = load_manifest_findings(
        "backend/data/apk_scans/com.betterhelp.json",
        "com.betterhelp",
    )

    print("PrivacyGuard AI - Manifest Evidence Validation")
    print("=" * 55)
    print("Android permissions validated:", len(findings))

    for finding in findings:
        print(
            finding.permission,
            "| observed:", finding.observed_in_manifest,
            "| purpose verified:", finding.purpose_verified,
        )
