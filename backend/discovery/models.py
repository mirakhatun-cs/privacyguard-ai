"""Internal evidence model for app discovery and evidence collection.

Every fact carries its provenance. Nothing in this package fills in a value
it did not retrieve: when a source is missing, the gap is recorded as a
MissingEvidence entry instead.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


# How much a finding can be trusted, strongest first.
# verified_static_scan  - found by a static scan of a specific APK build
#                         (Exodus report or the user's own MobSF export).
# store_listed          - shown by Google Play for the current listing.
# developer_declared    - stated by the developer (Data safety, privacy policy).
EVIDENCE_CLASSES = ("verified_static_scan", "store_listed", "developer_declared")

# What a finding is about.
CLAIM_TYPES = (
    "manifest_permission",     # android.permission.* requested in the APK manifest
    "tracker_signature",       # tracker code signature present in the APK
    "sdk_signature",           # non-tracking SDK code present (payments, video, ...)
    "manifest_config",         # a setting read from the APK manifest
    "store_permission_group",  # permission text shown on the Play listing
    "data_safety_reference",   # where the developer's Data safety form lives
    "privacy_policy_reference" # where the developer's privacy policy lives
)


@dataclass
class SourceRecord:
    """One retrieval from one source."""
    source_id: str                 # e.g. "exodus", "google_play", "mobsf_local"
    source_name: str
    source_url: str
    retrieved_at: str
    status: str                    # "ok" | "not_found" | "error" | "skipped"
    app_version: Optional[str] = None
    version_code: Optional[str] = None
    report_id: Optional[str] = None
    report_date: Optional[str] = None
    raw_sha256: Optional[str] = None   # hash of the stored raw response
    snapshot_path: Optional[str] = None
    detail: Optional[str] = None       # error or skip reason


@dataclass
class Finding:
    claim_type: str
    value: str
    evidence_class: str
    source_id: str
    source_url: str
    retrieved_at: str
    app_version: Optional[str] = None
    caveat: Optional[str] = None

    def __post_init__(self) -> None:
        if self.claim_type not in CLAIM_TYPES:
            raise ValueError(f"unknown claim_type {self.claim_type!r}")
        if self.evidence_class not in EVIDENCE_CLASSES:
            raise ValueError(f"unknown evidence_class {self.evidence_class!r}")
        if not self.value or not str(self.value).strip():
            raise ValueError("a finding must have a non-empty value")


@dataclass
class MissingEvidence:
    topic: str       # e.g. "manifest_permissions", "trackers", "network_transmission"
    reason: str
    effect: str = "decisions relying on this topic must be REVIEW, not ALLOW"


@dataclass
class AppIdentity:
    package_id: str
    title: Optional[str] = None
    developer: Optional[str] = None
    developer_id: Optional[str] = None
    store_url: Optional[str] = None
    store_version: Optional[str] = None
    store_updated: Optional[str] = None
    privacy_policy_url: Optional[str] = None
    identity_source: Optional[str] = None


@dataclass
class Candidate:
    package_id: str
    title: Optional[str]
    developer: Optional[str]
    store_url: str


@dataclass
class EvidenceBundle:
    app: AppIdentity
    sources: list[SourceRecord] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    missing: list[MissingEvidence] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    collected_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
