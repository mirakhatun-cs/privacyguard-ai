"""Exodus Privacy client: static-scan reports of Play Store APKs.

API docs: https://github.com/Exodus-Privacy/exodus/blob/v1/doc/api.md
The API needs a key (request one from api@exodus-privacy.eu.org) sent as
"Authorization: Token <key>". Set it in the EXODUS_API_TOKEN environment
variable; never commit it.

Exodus reports what a static scan of one APK version found:
- permissions requested in the manifest
- tracker code signatures
A tracker signature is not proof the tracker runs or sends data.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any, Callable, Optional

from .models import Finding, MissingEvidence, SourceRecord, utc_now
from . import snapshots

SOURCE_ID = "exodus"
SOURCE_NAME = "Exodus Privacy static analysis report"
API_BASE = "https://reports.exodus-privacy.eu.org/api"
REPORT_PAGE = "https://reports.exodus-privacy.eu.org/en/reports/{report_id}/"
APP_PAGE = "https://reports.exodus-privacy.eu.org/en/reports/{package_id}/latest/"
TIMEOUT_S = 15
MAX_BYTES = 5_000_000

TRACKER_CAVEAT = ("Exodus found this tracker's code signature in the APK. "
                  "That is not proof the tracker is active or sends data.")
PERMISSION_CAVEAT = ("Requested in the APK manifest. Requested is not granted, "
                     "and not proof the permission is used.")

Fetcher = Callable[[str, str], Any]   # (url, token) -> parsed JSON


def http_get_json(url: str, token: str) -> Any:
    if not url.startswith(API_BASE + "/"):
        raise ValueError("refusing to call a non-Exodus URL")
    req = urllib.request.Request(url, headers={
        "Authorization": f"Token {token}",
        "Accept": "application/json",
        "User-Agent": "PrivacyGuardAI-research/0.1",
    })
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:
        body = resp.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError("Exodus response too large")
    return json.loads(body.decode("utf-8"))


def _pick_latest(reports: list[dict]) -> Optional[dict]:
    def key(r: dict):
        rid = r.get("report")
        rid_num = int(rid) if isinstance(rid, (int, str)) and str(rid).isdigit() else -1
        return (str(r.get("updated") or r.get("created") or ""), rid_num)
    usable = [r for r in reports if isinstance(r, dict)]
    return max(usable, key=key) if usable else None


class ExodusClient:
    def __init__(self, token: Optional[str] = None, fetch: Optional[Fetcher] = None):
        self.token = token if token is not None else os.environ.get("EXODUS_API_TOKEN", "")
        self.fetch = fetch or http_get_json
        self._trackers: Optional[dict] = None

    def tracker_catalog(self) -> dict:
        if self._trackers is None:
            data = self.fetch(f"{API_BASE}/trackers", self.token)
            self._trackers = (data or {}).get("trackers", {}) if isinstance(data, dict) else {}
        return self._trackers

    def collect(self, package_id: str, snapshot_dir=None
                ) -> tuple[SourceRecord, list[Finding], list[MissingEvidence]]:
        retrieved_at = utc_now()
        app_page = APP_PAGE.format(package_id=package_id)
        rec = SourceRecord(source_id=SOURCE_ID, source_name=SOURCE_NAME,
                           source_url=app_page, retrieved_at=retrieved_at, status="skipped")

        if not self.token:
            rec.detail = "EXODUS_API_TOKEN not set"
            return rec, [], [MissingEvidence("exodus_report", "Exodus API key not configured")]

        url = f"{API_BASE}/search/{package_id}/details"
        try:
            details = self.fetch(url, self.token)
        except urllib.error.HTTPError as exc:
            rec.status = "not_found" if exc.code == 404 else "error"
            rec.detail = f"HTTP {exc.code}"
            return rec, [], [MissingEvidence("exodus_report", f"Exodus returned HTTP {exc.code}")]
        except Exception as exc:
            rec.status, rec.detail = "error", f"{type(exc).__name__}: {exc}"[:300]
            return rec, [], [MissingEvidence("exodus_report", "Exodus request failed")]

        reports = details if isinstance(details, list) else []
        latest = _pick_latest(reports)
        if latest is None:
            rec.status, rec.detail = "not_found", "no Exodus report for this package"
            path, digest = snapshots.save(package_id, SOURCE_ID, {"details": details}, retrieved_at, snapshot_dir)
            rec.snapshot_path, rec.raw_sha256 = path, digest
            return rec, [], [MissingEvidence("exodus_report", "Exodus has not scanned this app")]

        if latest.get("handle") and latest["handle"] != package_id:
            rec.status, rec.detail = "error", "Exodus report handle does not match package"
            return rec, [], [MissingEvidence("exodus_report", "Exodus returned a different app")]

        tracker_ids = latest.get("trackers") or []
        try:
            catalog = self.tracker_catalog() if tracker_ids else {}
        except Exception:
            catalog = {}
        used = {str(t): catalog.get(str(t)) for t in tracker_ids}

        path, digest = snapshots.save(
            package_id, SOURCE_ID, {"details": details, "trackers_used": used}, retrieved_at, snapshot_dir)

        version = latest.get("version_name")
        report_id = latest.get("report")
        report_url = REPORT_PAGE.format(report_id=report_id) if report_id is not None else app_page
        rec.status = "ok"
        rec.source_url = report_url
        rec.app_version = str(version) if version is not None else None
        rec.version_code = str(latest.get("version_code")) if latest.get("version_code") is not None else None
        rec.report_id = str(report_id) if report_id is not None else None
        rec.report_date = latest.get("updated") or latest.get("created")
        rec.raw_sha256, rec.snapshot_path = digest, path

        findings: list[Finding] = []
        missing: list[MissingEvidence] = []
        for perm in sorted({p for p in (latest.get("permissions") or []) if isinstance(p, str) and p}):
            findings.append(Finding("manifest_permission", perm, "verified_static_scan", SOURCE_ID,
                                    report_url, retrieved_at, rec.app_version, PERMISSION_CAVEAT))
        if "permissions" not in latest:
            missing.append(MissingEvidence("manifest_permissions", "Exodus report has no permissions field"))

        for tid, info in sorted(used.items()):
            name = (info or {}).get("name")
            value = name if name else f"Exodus tracker id {tid} (name not resolved)"
            findings.append(Finding("tracker_signature", value, "verified_static_scan", SOURCE_ID,
                                    report_url, retrieved_at, rec.app_version, TRACKER_CAVEAT))
        return rec, findings, missing
