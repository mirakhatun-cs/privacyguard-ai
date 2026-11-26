"""Offline tests for discovery and evidence collection.

All data here is FAKE and uses com.example.* packages. It only checks that
the pipeline reports exactly what sources return and nothing more.
"""

import json
import sys
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from discovery import collector, exodus
from discovery.contract_adapter import permission_names, to_contract
from discovery.input_parser import InputError, parse_user_input
from discovery.play_store import PlayNotFound

PKG = "com.example.fakehealth"


class FakePlay:
    def __init__(self, apps=None, search_results=None, perms=None):
        self.apps = apps or {}
        self.search_results = search_results or []
        self.perms = perms or {}

    def search(self, query, n_hits=5):
        return self.search_results[:n_hits]

    def app(self, pid):
        if pid not in self.apps:
            raise PlayNotFound(pid)
        return self.apps[pid]

    def permissions(self, pid):
        return self.perms.get(pid, {})


FAKE_APP = {"title": "Fake Health", "developer": "Example Inc.", "developerId": "Example+Inc",
            "version": "Varies with device", "updated": 1788998400,
            "privacyPolicy": "https://example.com/privacy"}


def fake_exodus_fetch(details, trackers):
    def fetch(url, token):
        if url.endswith("/details"):
            return details
        if url.endswith("/trackers"):
            return {"trackers": trackers}
        raise AssertionError(url)
    return fetch


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.delenv("PG_REPLAY", raising=False)
    monkeypatch.delenv("EXODUS_API_TOKEN", raising=False)
    return tmp_path


# ---------- input parsing ----------

def test_play_url_extracts_package():
    p = parse_user_input("https://play.google.com/store/apps/details?id=com.betterhelp&hl=en_US")
    assert (p.kind, p.package_id) == ("package_id", "com.betterhelp")


@pytest.mark.parametrize("bad", [
    "https://evil.example.com/store/apps/details?id=com.betterhelp",
    "http://play.google.com/store/apps/details?id=com.betterhelp",
    "https://play.google.com/store/apps/details?id=../../etc",
    "https://play.google.com/store/search?q=betterhelp",
    "   ",
])
def test_rejects_bad_input(bad):
    with pytest.raises(InputError):
        parse_user_input(bad)


def test_name_query():
    p = parse_user_input("BetterHelp")
    assert (p.kind, p.name_query) == ("name", "BetterHelp")


# ---------- discovery ----------

def test_multiple_matches_need_confirmation():
    play = FakePlay(search_results=[
        {"appId": "com.example.a", "title": "Fake A", "developer": "X"},
        {"appId": "com.example.b", "title": "Fake A Lite", "developer": "Y"},
    ])
    r = collector.discover("Fake A", play)
    assert r["status"] == "needs_confirmation"
    assert [c["package_id"] for c in r["candidates"]] == ["com.example.a", "com.example.b"]


def test_package_id_resolves_directly():
    r = collector.discover(PKG, FakePlay(apps={PKG: FAKE_APP}))
    assert r["status"] == "resolved" and r["developer"] == "Example Inc."


def test_unknown_url_is_not_found():
    r = collector.discover(f"https://play.google.com/store/apps/details?id={PKG}", FakePlay())
    assert r["status"] == "not_found"


# ---------- evidence collection ----------

def test_no_scan_source_means_no_permissions_and_missing_flags(isolated):
    play = FakePlay(apps={PKG: FAKE_APP}, perms={PKG: {"Location": ["precise location"]}})
    b = collector.collect_evidence(PKG, play, exodus.ExodusClient(token=""), isolated, isolated / "none")
    topics = {m.topic for m in b.missing}
    assert {"exodus_report", "manifest_permissions", "trackers", "network_transmission"} <= topics
    assert not [f for f in b.findings if f.evidence_class == "verified_static_scan"]
    store = [f for f in b.findings if f.evidence_class == "store_listed"]
    assert [f.value for f in store] == ["Location: precise location"]
    assert permission_names(b) == []


def test_exodus_findings_are_exactly_what_was_returned(isolated):
    details = [
        {"handle": PKG, "report": 10, "version_name": "1.0", "version_code": 1,
         "updated": "2025-01-01T00:00:00Z", "permissions": ["android.permission.CAMERA"], "trackers": [1]},
        {"handle": PKG, "report": 11, "version_name": "2.0", "version_code": 2,
         "updated": "2026-01-01T00:00:00Z",
         "permissions": ["android.permission.INTERNET", "android.permission.ACCESS_FINE_LOCATION"],
         "trackers": [1, 999]},
    ]
    client = exodus.ExodusClient(token="t", fetch=fake_exodus_fetch(details, {"1": {"name": "Fake Tracker"}}))
    b = collector.collect_evidence(PKG, FakePlay(apps={PKG: FAKE_APP}), client, isolated, isolated / "none")

    assert permission_names(b) == ["android.permission.ACCESS_FINE_LOCATION", "android.permission.INTERNET"]
    trackers = sorted(f.value for f in b.findings if f.claim_type == "tracker_signature")
    assert trackers == ["Exodus tracker id 999 (name not resolved)", "Fake Tracker"]
    ex = next(s for s in b.sources if s.source_id == "exodus")
    assert (ex.status, ex.app_version, ex.report_id) == ("ok", "2.0", "11")
    assert ex.raw_sha256 and ex.source_url.endswith("/reports/11/")
    assert any("cannot be confirmed" in w for w in b.warnings)   # Play shows "Varies with device"

    out = to_contract(b)
    json.dumps(out)
    assert all(e["source_url"] and e["retrieved_at"] for e in out["evidence"])


def test_exodus_handle_mismatch_yields_nothing(isolated):
    details = [{"handle": "com.example.other", "report": 1, "permissions": ["android.permission.CAMERA"], "trackers": []}]
    client = exodus.ExodusClient(token="t", fetch=fake_exodus_fetch(details, {}))
    rec, findings, missing = client.collect(PKG, isolated)
    assert rec.status == "error" and findings == [] and missing


def test_exodus_http_error_is_recorded(isolated):
    def fetch(url, token):
        raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, None)
    rec, findings, missing = exodus.ExodusClient(token="bad", fetch=fetch).collect(PKG, isolated)
    assert rec.status == "error" and rec.detail == "HTTP 401" and findings == []


def test_mobsf_report_for_other_app_is_rejected(isolated):
    d = isolated / "mobsf"
    d.mkdir()
    (d / f"{PKG}.json").write_text(json.dumps({"package_name": "com.example.other",
                                               "permissions": {"android.permission.CAMERA": {}}}))
    b = collector.collect_evidence(PKG, FakePlay(apps={PKG: FAKE_APP}), exodus.ExodusClient(token=""), isolated, d)
    assert permission_names(b) == []
    assert any("different app" in m.reason for m in b.missing)


def test_mobsf_report_is_used_when_it_matches(isolated):
    d = isolated / "mobsf"
    d.mkdir()
    (d / f"{PKG}.json").write_text(json.dumps({
        "package_name": PKG, "version_name": "3.1",
        "permissions": {"android.permission.RECORD_AUDIO": {"status": "dangerous"}},
        "trackers": {"detected_trackers": 1, "trackers": [{"name": "Fake SDK"}]}}))
    b = collector.collect_evidence(PKG, FakePlay(apps={PKG: FAKE_APP}), exodus.ExodusClient(token=""), isolated, d)
    assert permission_names(b) == ["android.permission.RECORD_AUDIO"]
    assert "manifest_permissions" not in {m.topic for m in b.missing}


def test_play_not_found_still_reports_gaps(isolated):
    b = collector.collect_evidence(PKG, FakePlay(), exodus.ExodusClient(token=""), isolated, isolated / "none")
    assert b.sources[0].status == "not_found"
    assert "app_identity" in {m.topic for m in b.missing}


def test_replay_returns_stored_bundle(isolated, monkeypatch):
    play = FakePlay(apps={PKG: FAKE_APP})
    first = collector.collect_evidence(PKG, play, exodus.ExodusClient(token=""), isolated, isolated / "none")
    monkeypatch.setenv("PG_REPLAY", "1")
    again = collector.collect_evidence(PKG, FakePlay(), exodus.ExodusClient(token=""), isolated, isolated / "none")
    assert again.app.title == first.app.title
    assert any("Replayed" in w for w in again.warnings)


# ---------- local APK scan ----------

from discovery import apk_evidence  # noqa: E402

FAKE_SCAN = {
    "package_name": PKG, "version_name": "9.9", "version_code": 99, "scanned_at": "2026-11-26T00:00:00+00:00",
    "input": {"file_name": "fake.apk", "sha256": "00", "origin": "APKPure mirror", "base_apk_sha256": "00", "split_count": 0},
    "signing": {"certs": [{"subject": "O=Example", "sha256": "ab"}]},
    "uses_permission": [{"name": "android.permission.CAMERA", "maxSdkVersion": None},
                        {"name": "android.permission.BLUETOOTH", "maxSdkVersion": 30}],
    "sdk_detections": [{"name": "Fake Analytics", "category": "analytics", "tracker_like": True, "matched_class_count": 4},
                       {"name": "Fake Payments", "category": "payments", "tracker_like": False, "matched_class_count": 2}],
    "manifest_config": ["firebase_analytics_collection_enabled=false (manifest default; the app can change it at runtime)"],
    "obfuscation": {"note": "Renamed code can hide SDKs."},
}


def test_local_apk_scan_becomes_verified_findings(isolated):
    d = isolated / "scans"
    d.mkdir()
    (d / f"{PKG}.json").write_text(json.dumps(FAKE_SCAN))
    b = collector.collect_evidence(PKG, FakePlay(apps={PKG: FAKE_APP}), exodus.ExodusClient(token=""),
                                   isolated, isolated / "none", d)
    assert permission_names(b) == ["android.permission.BLUETOOTH", "android.permission.CAMERA"]
    types = {f.value: f.claim_type for f in b.findings if f.source_id == "local_apk_scan"}
    assert types["Fake Analytics (analytics)"] == "tracker_signature"
    assert types["Fake Payments (payments)"] == "sdk_signature"
    topics = {m.topic for m in b.missing}
    assert "apk_provenance" in topics and "sdk_completeness" in topics
    assert "manifest_permissions" not in topics


def test_local_apk_scan_rejects_other_package(isolated):
    d = isolated / "scans"
    d.mkdir()
    (d / f"{PKG}.json").write_text(json.dumps({**FAKE_SCAN, "package_name": "com.example.other"}))
    rec, findings, _ = apk_evidence.collect(PKG, d, isolated)
    assert rec.status == "error" and findings == []


REAL_XAPK = Path(__file__).resolve().parents[1] / "data" / "apks" / "BetterHelp_-_Therapy_3_04_APKPure.xapk"


@pytest.mark.skipif(not REAL_XAPK.is_file(), reason="BetterHelp XAPK not present")
def test_real_betterhelp_scan_is_reproducible():
    s = apk_evidence.scan_file(str(REAL_XAPK), "APKPure mirror (third-party; user-supplied)")
    assert s["input"]["sha256"] == "59935edb4bcb3971291d42cadf91db07445b274a5819fa76ccdb2bdb92190bb5"
    assert (s["package_name"], s["version_name"], s["version_code"]) == ("com.betterhelp", "3.04", 304)
    assert len(s["uses_permission"]) == 26
    assert "android.permission.READ_EXTERNAL_STORAGE" not in {p["name"] for p in s["uses_permission"]}
    stored = json.loads((Path(__file__).resolve().parents[1] / "data" / "apk_scans" / "com.betterhelp.json").read_text())
    assert [d["name"] for d in s["sdk_detections"]] == [d["name"] for d in stored["sdk_detections"]]
