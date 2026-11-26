"""Google Play lookups: resolve names to package IDs and read listing metadata.

Uses the unofficial `google-play-scraper` package (pip install google-play-scraper),
which reads the public Play web pages. Keep it to one user-initiated lookup at a
time and rely on snapshots rather than repeat requests.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Optional

from .input_parser import is_package_id, play_url
from .models import AppIdentity, Candidate, Finding, SourceRecord, utc_now
from . import snapshots

SOURCE_ID = "google_play"
SOURCE_NAME = "Google Play listing (via google-play-scraper)"


class PlayNotFound(LookupError):
    pass


class PlayBackend:
    """Thin wrapper so tests can swap in a fake without network access."""

    def __init__(self, lang: str = "en", country: str = "us"):
        self.lang, self.country = lang, country

    def _lib(self):
        try:
            import google_play_scraper  # noqa: F401
            return google_play_scraper
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("google-play-scraper is not installed: pip install google-play-scraper") from exc

    def search(self, query: str, n_hits: int = 5) -> list[dict]:
        return self._lib().search(query, lang=self.lang, country=self.country, n_hits=n_hits)

    def app(self, package_id: str) -> dict:
        lib = self._lib()
        try:
            return lib.app(package_id, lang=self.lang, country=self.country)
        except lib.exceptions.NotFoundError as exc:
            raise PlayNotFound(package_id) from exc

    def permissions(self, package_id: str) -> dict:
        lib = self._lib()
        try:
            return lib.permissions(package_id, lang=self.lang, country=self.country)
        except lib.exceptions.NotFoundError as exc:
            raise PlayNotFound(package_id) from exc


def search_candidates(backend: PlayBackend, query: str, limit: int = 5) -> list[Candidate]:
    results = backend.search(query, n_hits=limit) or []
    out: list[Candidate] = []
    seen: set[str] = set()
    for r in results:
        pid = r.get("appId")
        if not pid or not is_package_id(pid) or pid in seen:
            continue
        seen.add(pid)
        out.append(Candidate(package_id=pid, title=r.get("title"),
                             developer=r.get("developer"), store_url=play_url(pid)))
    return out[:limit]


def _updated_iso(meta: dict) -> Optional[str]:
    ts = meta.get("updated")
    if isinstance(ts, (int, float)) and ts > 0:
        return datetime.fromtimestamp(ts, tz=timezone.utc).date().isoformat()
    return meta.get("lastUpdatedOn")


def fetch_listing(backend: PlayBackend, package_id: str, snapshot_dir=None
                  ) -> tuple[AppIdentity, SourceRecord, list[Finding]]:
    """Read the Play listing and store-listed permission groups for one package."""
    retrieved_at = utc_now()
    url = play_url(package_id)
    meta = backend.app(package_id)          # raises PlayNotFound
    try:
        perms = backend.permissions(package_id) or {}
        perm_error = None
    except Exception as exc:                # listing found, permissions unavailable
        perms, perm_error = {}, f"permissions lookup failed: {type(exc).__name__}"

    payload = {"app": meta, "permissions": perms}
    path, digest = snapshots.save(package_id, SOURCE_ID, payload, retrieved_at, snapshot_dir)

    version = meta.get("version")
    identity = AppIdentity(
        package_id=package_id,
        title=meta.get("title"),
        developer=meta.get("developer"),
        developer_id=str(meta.get("developerId")) if meta.get("developerId") else None,
        store_url=url,
        store_version=version,
        store_updated=_updated_iso(meta),
        privacy_policy_url=meta.get("privacyPolicy"),
        identity_source=SOURCE_ID,
    )
    record = SourceRecord(
        source_id=SOURCE_ID, source_name=SOURCE_NAME, source_url=url,
        retrieved_at=retrieved_at, status="ok", app_version=version,
        raw_sha256=digest, snapshot_path=path, detail=perm_error,
    )
    findings: list[Finding] = []
    for group, items in sorted(perms.items()):
        for item in items or []:
            if not item:
                continue
            findings.append(Finding(
                claim_type="store_permission_group",
                value=f"{group}: {item}",
                evidence_class="store_listed",
                source_id=SOURCE_ID, source_url=url, retrieved_at=retrieved_at,
                app_version=version,
                caveat="Text shown on the Play listing, not android.permission names; "
                       "says what the app may request, not what it uses.",
            ))
    return identity, record, findings
