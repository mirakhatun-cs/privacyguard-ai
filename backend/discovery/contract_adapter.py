"""Map an EvidenceBundle to the shape defined in shared/contracts.json.

THIS IS THE ONLY FILE TO CHANGE when contracts.json changes. The field names
below are a provisional mapping: compare them with the "evidence" definition
in shared/contracts.json and rename keys here so the output validates.
"""

from __future__ import annotations

from typing import Any

from .models import EvidenceBundle

CONTRACT_VERSION = "provisional-0.1"


def to_contract(bundle: EvidenceBundle) -> dict[str, Any]:
    a = bundle.app
    return {
        "contract_version": CONTRACT_VERSION,
        "app": {
            "package_id": a.package_id,
            "name": a.title,
            "developer": a.developer,
            "store_url": a.store_url,
            "version": a.store_version,
            "last_updated": a.store_updated,
            "privacy_policy_url": a.privacy_policy_url,
        },
        "sources": [
            {
                "id": s.source_id,
                "name": s.source_name,
                "url": s.source_url,
                "retrieved_at": s.retrieved_at,
                "status": s.status,
                "app_version": s.app_version,
                "version_code": s.version_code,
                "report_id": s.report_id,
                "report_date": s.report_date,
                "sha256": s.raw_sha256,
                "detail": s.detail,
            }
            for s in bundle.sources
        ],
        "evidence": [
            {
                "type": f.claim_type,
                "value": f.value,
                "evidence_class": f.evidence_class,
                "verified": f.evidence_class == "verified_static_scan",
                "source_id": f.source_id,
                "source_url": f.source_url,
                "retrieved_at": f.retrieved_at,
                "app_version": f.app_version,
                "caveat": f.caveat,
            }
            for f in bundle.findings
        ],
        "missing_evidence": [
            {"topic": m.topic, "reason": m.reason, "effect": m.effect} for m in bundle.missing
        ],
        "warnings": list(bundle.warnings),
        "collected_at": bundle.collected_at,
    }


def permission_names(bundle: EvidenceBundle) -> list[str]:
    """Verified manifest permissions, for the existing /api/evaluate input."""
    return sorted({f.value for f in bundle.findings
                   if f.claim_type == "manifest_permission" and f.evidence_class == "verified_static_scan"})
