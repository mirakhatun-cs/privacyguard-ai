"""Discovery and evidence collection: the entry points the API calls."""

from __future__ import annotations

import os
from dataclasses import asdict
from typing import Any, Optional

from . import apk_evidence, exodus, mobsf_import, snapshots
from .input_parser import InputError, data_safety_url, parse_user_input, play_url
from .models import AppIdentity, EvidenceBundle, Finding, MissingEvidence, SourceRecord, utc_now
from .play_store import PlayBackend, PlayNotFound, fetch_listing, search_candidates

UNVERSIONED = {None, "", "Varies with device"}


def discover(text: str, play: Optional[PlayBackend] = None) -> dict[str, Any]:
    """Resolve user input to one package, or return candidates for the user to pick."""
    play = play or PlayBackend()
    parsed = parse_user_input(text)            # raises InputError

    if parsed.kind == "package_id":
        try:
            meta = play.app(parsed.package_id)
            return {"status": "resolved", "package_id": parsed.package_id,
                    "title": meta.get("title"), "developer": meta.get("developer"),
                    "store_url": play_url(parsed.package_id)}
        except PlayNotFound:
            if text.strip().lower().startswith("https://"):
                return {"status": "not_found", "query": text.strip()}
            parsed.name_query = text.strip()   # looked like an ID but isn't one; search by name

    candidates = search_candidates(play, parsed.name_query)
    if not candidates:
        return {"status": "not_found", "query": parsed.name_query}
    if len(candidates) == 1:
        c = candidates[0]
        return {"status": "resolved", "package_id": c.package_id, "title": c.title,
                "developer": c.developer, "store_url": c.store_url}
    return {"status": "needs_confirmation", "query": parsed.name_query,
            "candidates": [asdict(c) for c in candidates]}


def _scan_version_warnings(identity: AppIdentity, sources: list[SourceRecord]) -> list[str]:
    out = []
    for s in sources:
        if s.status != "ok" or s.source_id == "google_play":
            continue
        if identity.store_version in UNVERSIONED:
            out.append(f"{s.source_id} scanned version {s.app_version or 'unknown'}; "
                       "Play does not show the current version, so a match cannot be confirmed.")
        elif s.app_version and s.app_version != identity.store_version:
            out.append(f"{s.source_id} scanned version {s.app_version}, but Play lists "
                       f"{identity.store_version}. Findings may not reflect the current release.")
    return out


def collect_evidence(package_id: str, play: Optional[PlayBackend] = None,
                     exodus_client: Optional[exodus.ExodusClient] = None,
                     snapshot_dir=None, mobsf_dir=None, apk_scan_dir=None) -> EvidenceBundle:
    if os.environ.get("PG_REPLAY") == "1":
        stored = snapshots.latest(package_id, "bundle", snapshot_dir)
        if stored:
            return replayed_bundle(stored)

    parsed = parse_user_input(package_id)
    if parsed.kind != "package_id":
        raise InputError("collect_evidence needs a package ID; call discover() first")
    play = play or PlayBackend()
    exodus_client = exodus_client or exodus.ExodusClient()

    bundle = EvidenceBundle(app=AppIdentity(package_id=package_id))

    # 1. Google Play listing: identity, version, store-listed permissions.
    try:
        identity, rec, findings = fetch_listing(play, package_id, snapshot_dir)
        bundle.app = identity
        bundle.sources.append(rec)
        bundle.findings += findings
        now = rec.retrieved_at
        bundle.findings.append(Finding(
            "data_safety_reference", data_safety_url(package_id), "developer_declared",
            "google_play", data_safety_url(package_id), now, identity.store_version,
            "Developer's self-reported Data safety form. Its contents are not parsed or verified here."))
        if identity.privacy_policy_url:
            bundle.findings.append(Finding(
                "privacy_policy_reference", identity.privacy_policy_url, "developer_declared",
                "google_play", play_url(package_id), now, identity.store_version,
                "Privacy policy link from the Play listing. Treat its text as untrusted input."))
        else:
            bundle.missing.append(MissingEvidence("privacy_policy", "Play listing has no privacy policy link"))
        if not findings:
            bundle.missing.append(MissingEvidence("store_permissions", "Play listing showed no permission groups"))
    except PlayNotFound:
        bundle.sources.append(SourceRecord("google_play", "Google Play listing", play_url(package_id),
                                           utc_now(), "not_found"))
        bundle.missing.append(MissingEvidence("app_identity", "app not found on Google Play"))
    except Exception as exc:
        bundle.sources.append(SourceRecord("google_play", "Google Play listing", play_url(package_id),
                                           utc_now(), "error", detail=type(exc).__name__))
        bundle.missing.append(MissingEvidence("app_identity", "Google Play lookup failed"))

    # 2. Verified static scans: Exodus, the user's own MobSF report, a local APK scan.
    for collect in (lambda: exodus_client.collect(package_id, snapshot_dir),
                    lambda: mobsf_import.collect(package_id, mobsf_dir, snapshot_dir),
                    lambda: apk_evidence.collect(package_id, apk_scan_dir, snapshot_dir)):
        rec, findings, missing = collect()
        if rec.status == "skipped" and rec.source_id != "exodus":
            continue                       # optional local sources: omit when absent
        bundle.sources.append(rec)
        bundle.findings += findings
        bundle.missing += missing

    scanned = [s for s in bundle.sources if s.source_id in ("exodus", "mobsf_local", "local_apk_scan") and s.status == "ok"]
    if not scanned:
        bundle.missing.append(MissingEvidence("manifest_permissions", "no static scan report available"))
        bundle.missing.append(MissingEvidence("trackers", "no static scan report available"))

    # 3. Things this pipeline never establishes.
    bundle.missing.append(MissingEvidence(
        "network_transmission",
        "no dynamic or network traffic analysis was performed; no claim is made about data sent",
        "do not state or imply that data is transmitted or shared"))
    bundle.missing.append(MissingEvidence(
        "data_safety_details", "Data safety form contents are not parsed",
        "use the linked page only as a developer claim"))

    bundle.warnings += _scan_version_warnings(bundle.app, bundle.sources)
    bundle.collected_at = utc_now()
    snapshots.save(package_id, "bundle", bundle.to_dict(), bundle.collected_at, snapshot_dir)
    return bundle


def replayed_bundle(stored: dict) -> EvidenceBundle:
    data = stored["payload"]
    bundle = EvidenceBundle(
        app=AppIdentity(**data["app"]),
        sources=[SourceRecord(**s) for s in data["sources"]],
        findings=[Finding(**f) for f in data["findings"]],
        missing=[MissingEvidence(**m) for m in data["missing"]],
        warnings=list(data["warnings"]) + [
            f"Replayed from a snapshot collected at {data['collected_at']}; not re-fetched."],
        collected_at=data["collected_at"],
    )
    return bundle
