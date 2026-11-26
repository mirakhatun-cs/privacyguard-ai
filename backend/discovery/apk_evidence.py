"""Static scan of an APK/XAPK the user supplies, stored as reproducible evidence.

    python -m discovery.apk_evidence path\\to\\app.xapk --origin "APKPure mirror"

Writes backend/data/apk_scans/<package>.json. The collector then reads it as the
"local_apk_scan" source. Nothing from the APK is executed.

What the scan establishes: permissions requested in the manifest, SDK code
present in the DEX files, the signing certificate. What it does not: whether
code runs, what data it sends, or whether this build is the current release.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import sys
import zipfile
from pathlib import Path
from typing import Optional

from . import apk_static, snapshots
from .input_parser import is_package_id
from .models import Finding, MissingEvidence, SourceRecord, utc_now

SOURCE_ID = "local_apk_scan"
SOURCE_NAME = "PrivacyGuard static scan of a user-supplied APK"
SCANNER_VERSION = "0.1"
SCAN_DIR = Path(os.environ.get("PG_APK_SCAN_DIR", Path(__file__).resolve().parents[1] / "data" / "apk_scans"))

# (name, category, tracker_like, class-name prefixes). A match means classes
# with these prefixes are defined in the APK's DEX files, nothing more.
SDK_SIGNATURES = [
    ("AppsFlyer", "attribution and analytics", True, ("com.appsflyer.",)),
    ("Google Firebase Analytics", "analytics", True, ("com.google.firebase.analytics.", "com.google.android.gms.measurement.")),
    ("Google Firebase Crashlytics", "crash reporting", True, ("com.google.firebase.crashlytics.",)),
    ("Google Firebase Performance Monitoring", "performance analytics", True, ("com.google.firebase.perf.",)),
    ("Iterable", "marketing messaging", True, ("com.iterable.",)),
    ("Google Play Install Referrer", "install attribution", True, ("com.android.installreferrer.",)),
    ("Facebook SDK", "analytics and advertising", True, ("com.facebook.",)),
    ("Google AdMob", "advertising", True, ("com.google.android.gms.ads.",)),
    ("Adjust", "attribution", True, ("com.adjust.sdk.",)),
    ("Branch", "attribution", True, ("io.branch.",)),
    ("Braze", "marketing messaging", True, ("com.braze.", "com.appboy.")),
    ("Segment", "analytics", True, ("com.segment.analytics.",)),
    ("Mixpanel", "analytics", True, ("com.mixpanel.",)),
    ("Amplitude", "analytics", True, ("com.amplitude.",)),
    ("Sentry", "crash reporting", True, ("io.sentry.",)),
    ("Datadog", "monitoring", True, ("com.datadog.",)),
    ("New Relic", "monitoring", True, ("com.newrelic.",)),
    ("OneSignal", "push and marketing", True, ("com.onesignal.",)),
    ("Google Firebase Remote Config / A/B Testing", "configuration and experiments", False, ("com.google.firebase.remoteconfig.", "com.google.firebase.abt.")),
    ("Google Firebase Cloud Messaging", "push notifications", False, ("com.google.firebase.messaging.",)),
    ("Google Sign-In", "authentication", False, ("com.google.android.gms.auth.",)),
    ("Google Pay (Wallet)", "payments", False, ("com.google.android.gms.wallet.",)),
    ("Stripe", "payments", False, ("com.stripe.android.",)),
    ("Zoom Video SDK", "video calling", False, ("us.zoom.", "com.zipow.")),
    ("Vonage Video (OpenTok)", "video calling", False, ("com.opentok.", "com.vonage.")),
    ("Twilio Voice", "voice calling", False, ("com.twilio.",)),
]
SDK_CAVEAT = ("Classes from this SDK are present in the APK. That does not show the code runs "
              "or what data it sends.")
PERMISSION_CAVEAT = ("Requested in the APK manifest. Requested is not granted, "
                     "and not proof the permission is used.")


def _base_and_splits(raw: bytes) -> tuple[bytes, list[tuple[str, bytes]]]:
    z = zipfile.ZipFile(io.BytesIO(raw))
    names = z.namelist()
    if "AndroidManifest.xml" in names:
        return raw, []
    apks = [n for n in names if n.endswith(".apk")]
    base = None
    splits = []
    for n in apks:
        if z.getinfo(n).file_size > apk_static.MAX_ENTRY_BYTES:
            raise ValueError(f"{n} is too large to scan")
        data = z.read(n)
        inner = zipfile.ZipFile(io.BytesIO(data)).namelist()
        if base is None and any(x.startswith("classes") and x.endswith(".dex") for x in inner):
            base = data
        else:
            splits.append((n, data))
    if base is None:
        raise ValueError("no base APK with DEX code found in the bundle")
    return base, splits


def _manifest_config(elements: list[dict], classes: list[str]) -> list[str]:
    notes = []
    meta = {e["attrs"].get("name"): e["attrs"].get("value") for e in elements if e["tag"] == "meta-data"}
    for key in ("firebase_analytics_collection_enabled", "firebase_crashlytics_collection_enabled",
                "firebase_performance_collection_enabled", "google_analytics_adid_collection_enabled"):
        if key in meta and isinstance(meta[key], bool):
            notes.append(f"{key}={str(meta[key]).lower()} (manifest default; the app can change it at runtime)")
    if "com.facebook.sdk.ApplicationId" in meta:
        fb = any(c.startswith("com.facebook.") for c in classes)
        notes.append("com.facebook.sdk.ApplicationId is declared (value not recorded); "
                     + ("Facebook SDK classes are present" if fb else "no com.facebook classes were found in the DEX files"))
    stamp = meta.get("com.android.stamp.source")
    if isinstance(stamp, str):
        notes.append(f"com.android.stamp.source={stamp} (source stamp present; its signature was not verified)")
    return notes


def scan_file(path: str, origin: str) -> dict:
    raw = Path(path).read_bytes()
    base, splits = _base_and_splits(raw)
    r = apk_static.scan_apk_bytes(base)
    classes = r["classes"]
    m = r["manifest"]
    if not is_package_id(str(m.get("package") or "")):
        raise ValueError("manifest has no valid package name")

    detections = []
    for name, category, tracker_like, prefixes in SDK_SIGNATURES:
        hits = [c for c in classes if c.startswith(prefixes)]
        if hits:
            detections.append({"name": name, "category": category, "tracker_like": tracker_like,
                               "matched_prefixes": list(prefixes), "matched_class_count": len(hits),
                               "example_classes": sorted(hits)[:3]})
    short = sum(1 for c in classes if len(c.rsplit(".", 1)[-1].split("$")[0]) <= 2)
    native = sorted({n.rsplit("/", 1)[-1] for _, d in splits
                     for n in zipfile.ZipFile(io.BytesIO(d)).namelist() if n.endswith(".so")})

    return {
        "scanner": {"name": "privacyguard-apk-static", "version": SCANNER_VERSION,
                    "signature_table_size": len(SDK_SIGNATURES)},
        "scanned_at": utc_now(),
        "input": {"file_name": Path(path).name, "sha256": hashlib.sha256(raw).hexdigest(),
                  "origin": origin, "base_apk_sha256": r["apk_sha256"],
                  "split_count": len(splits)},
        "package_name": m["package"], "version_name": m.get("versionName"),
        "version_code": m.get("versionCode"), "min_sdk": m.get("minSdk"), "target_sdk": m.get("targetSdk"),
        "signing": r["signing"],
        "uses_permission": m["uses_permission"],
        "declared_permission": m["declared_permission"],
        "sdk_detections": detections,
        "manifest_config": _manifest_config(r["elements"], classes),
        "native_libraries": native,
        "class_count": len(classes),
        "obfuscation": {"short_name_class_share": round(short / max(len(classes), 1), 3),
                        "note": "Renamed (obfuscated) code can hide SDKs; no match does not prove absence."},
    }


def save_scan(summary: dict, scan_dir: Optional[Path] = None) -> Path:
    folder = Path(scan_dir) if scan_dir else SCAN_DIR
    folder.mkdir(parents=True, exist_ok=True)
    out = folder / f"{summary['package_name']}.json"
    out.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return out


def collect(package_id: str, scan_dir: Optional[Path] = None, snapshot_dir=None
            ) -> tuple[SourceRecord, list[Finding], list[MissingEvidence]]:
    folder = Path(scan_dir) if scan_dir else SCAN_DIR
    path = folder / f"{package_id}.json"
    retrieved_at = utc_now()
    rec = SourceRecord(SOURCE_ID, SOURCE_NAME, f"local:apk_scans/{package_id}.json", retrieved_at, "skipped")
    if not path.is_file():
        rec.detail = "no local APK scan for this package"
        return rec, [], []
    try:
        s = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        rec.status, rec.detail = "error", f"unreadable scan: {type(exc).__name__}"
        return rec, [], [MissingEvidence("local_apk_scan", "local APK scan could not be parsed")]
    if s.get("package_name") != package_id:
        rec.status, rec.detail = "error", "scan package_name does not match"
        return rec, [], [MissingEvidence("local_apk_scan", "local APK scan is for a different app")]

    ver = str(s["version_name"]) if s.get("version_name") else None
    certs = s.get("signing", {}).get("certs", [])
    rec.status, rec.app_version = "ok", ver
    rec.version_code = str(s["version_code"]) if s.get("version_code") is not None else None
    rec.report_date = s.get("scanned_at")
    rec.detail = (f"origin: {s['input']['origin']}; file sha256 {s['input']['sha256']}; "
                  f"signer {certs[0]['subject'] if certs else 'unknown'} "
                  f"(cert sha256 {certs[0]['sha256'] if certs else 'n/a'})")
    snap, digest = snapshots.save(package_id, SOURCE_ID, s, retrieved_at, snapshot_dir)
    rec.snapshot_path, rec.raw_sha256 = snap, digest
    url = rec.source_url

    findings = [Finding("manifest_permission", p["name"], "verified_static_scan", SOURCE_ID, url, retrieved_at, ver,
                        PERMISSION_CAVEAT + (f" Only requested up to API {p['maxSdkVersion']}." if p.get("maxSdkVersion") else ""))
                for p in s.get("uses_permission", []) if p.get("name")]
    for d in s.get("sdk_detections", []):
        findings.append(Finding("tracker_signature" if d["tracker_like"] else "sdk_signature",
                                f"{d['name']} ({d['category']})", "verified_static_scan", SOURCE_ID, url,
                                retrieved_at, ver, f"{SDK_CAVEAT} {d['matched_class_count']} classes matched."))
    for note in s.get("manifest_config", []):
        findings.append(Finding("manifest_config", note, "verified_static_scan", SOURCE_ID, url, retrieved_at, ver,
                                "Read from the APK manifest."))

    missing = [MissingEvidence("sdk_completeness", s.get("obfuscation", {}).get("note", "obfuscation not measured"),
                               "an SDK not listed may still be present")]
    if "play.google.com" not in str(s["input"].get("origin", "")).lower():
        missing.append(MissingEvidence(
            "apk_provenance", "APK came from a third-party mirror; signer certificate not checked against an official reference",
            "treat findings as describing this file; confirm the signer fingerprint before relying on them"))
    return rec, findings, missing


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m discovery.apk_evidence")
    ap.add_argument("path", help=".apk, .xapk or .apks file")
    ap.add_argument("--origin", required=True, help='where the file came from, e.g. "APKPure mirror"')
    args = ap.parse_args(argv)
    summary = scan_file(args.path, args.origin)
    out = save_scan(summary)
    print(f"Saved {out}")
    print(json.dumps({k: summary[k] for k in ("package_name", "version_name", "version_code")}, indent=2))
    print(f"{len(summary['uses_permission'])} permissions, {len(summary['sdk_detections'])} SDKs detected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
