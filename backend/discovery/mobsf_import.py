"""Import a MobSF JSON report the user produced themselves (optional).

Only reports stored under backend/data/mobsf_reports/ are read, and the
report's package_name must match the app being investigated.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

from .models import Finding, MissingEvidence, SourceRecord, utc_now
from . import snapshots
from .exodus import PERMISSION_CAVEAT

SOURCE_ID = "mobsf_local"
SOURCE_NAME = "User's own MobSF static analysis report"
REPORT_DIR = Path(os.environ.get("PG_MOBSF_DIR", Path(__file__).resolve().parents[1] / "data" / "mobsf_reports"))
TRACKER_CAVEAT = "MobSF matched this tracker in the APK code. Not proof it is active or sends data."


def _tracker_names(raw) -> list[str]:
    if isinstance(raw, dict):                      # MobSF: {"trackers": [{"name": ...}], ...}
        raw = raw.get("trackers", [])
    names = []
    for t in raw or []:
        if isinstance(t, str) and t.strip():
            names.append(t.strip())
        elif isinstance(t, dict) and str(t.get("name", "")).strip():
            names.append(str(t["name"]).strip())
    return sorted(set(names))


def _permission_names(raw) -> list[str]:
    if isinstance(raw, dict):
        return sorted(k for k in raw if isinstance(k, str) and k)
    out = []
    for p in raw or []:
        if isinstance(p, str) and p:
            out.append(p)
        elif isinstance(p, dict) and (p.get("permission") or p.get("name")):
            out.append(str(p.get("permission") or p.get("name")))
    return sorted(set(out))


def collect(package_id: str, report_dir: Optional[Path] = None, snapshot_dir=None
            ) -> tuple[SourceRecord, list[Finding], list[MissingEvidence]]:
    folder = Path(report_dir) if report_dir else REPORT_DIR
    path = folder / f"{package_id}.json"
    retrieved_at = utc_now()
    rec = SourceRecord(source_id=SOURCE_ID, source_name=SOURCE_NAME,
                       source_url=f"local:mobsf_reports/{package_id}.json",
                       retrieved_at=retrieved_at, status="skipped")
    if not path.is_file():
        rec.detail = "no local MobSF report for this package"
        return rec, [], []

    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        rec.status, rec.detail = "error", f"unreadable report: {type(exc).__name__}"
        return rec, [], [MissingEvidence("mobsf_report", "local MobSF report could not be parsed")]

    if not isinstance(report, dict) or report.get("package_name") != package_id:
        rec.status, rec.detail = "error", "report package_name does not match"
        return rec, [], [MissingEvidence("mobsf_report", "local MobSF report is for a different app")]

    version = report.get("version_name")
    rec.status = "ok"
    rec.app_version = str(version) if version else None
    rec.version_code = str(report["version_code"]) if report.get("version_code") else None
    rec.report_date = report.get("timestamp") or report.get("scan_date")
    snap_path, digest = snapshots.save(package_id, SOURCE_ID, report, retrieved_at, snapshot_dir)
    rec.snapshot_path, rec.raw_sha256 = snap_path, digest
    if report.get("sha256"):
        rec.detail = f"APK sha256 {report['sha256']}"

    findings = [Finding("manifest_permission", p, "verified_static_scan", SOURCE_ID, rec.source_url,
                        retrieved_at, rec.app_version, PERMISSION_CAVEAT)
                for p in _permission_names(report.get("permissions"))]
    findings += [Finding("tracker_signature", t, "verified_static_scan", SOURCE_ID, rec.source_url,
                         retrieved_at, rec.app_version, TRACKER_CAVEAT)
                 for t in _tracker_names(report.get("trackers"))]
    missing = []
    if rec.app_version is None:
        missing.append(MissingEvidence("scan_version", "MobSF report has no version_name",
                                       "cannot confirm the scan matches the current release"))
    return rec, findings, missing
