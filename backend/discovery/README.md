# discovery: app lookup and evidence collection

Turns "BetterHelp", `com.betterhelp` or a Play Store link into one confirmed
package, then collects evidence with provenance. Does not touch `agent/` or `security/`.

## Sources and how far each is trusted

| Source | evidence_class | What it gives | Needs |
|---|---|---|---|
| Exodus Privacy API | `verified_static_scan` | manifest permissions and tracker signatures for one scanned APK version, report ID, version | `EXODUS_API_TOKEN` (email api@exodus-privacy.eu.org) |
| Local APK scan (`python -m discovery.apk_evidence file.xapk --origin "..."`) | `verified_static_scan` | manifest permissions, SDK code present, manifest settings, signer certificate, file hashes | the APK/XAPK file |
| Your own MobSF JSON (`data/mobsf_reports/<package>.json`) | `verified_static_scan` | same, from your own scan | the file |
| Google Play listing (google-play-scraper) | `store_listed` | title, developer, version, last updated, permission text | nothing |
| Play Data safety page, privacy policy link | `developer_declared` | links only; contents are not parsed | nothing |

Always reported as missing: `network_transmission` (no traffic analysis is done)
and `data_safety_details` (the form is linked, not read).

## Endpoints (added; existing ones unchanged)

- `POST /api/discover` `{"query": "BetterHelp"}` returns `resolved`, `needs_confirmation` (with candidates) or `not_found`
- `POST /api/evidence` `{"package_id": "com.betterhelp", "confirmed": true}` returns the contract-shaped bundle. Without `confirmed: true` it returns 409.

## Offline demo

Every response is saved under `data/snapshots/<package>/`. With `PG_REPLAY=1`
the API returns the last saved bundle instead of fetching again, with a warning saying so.

## Local APK scans

    python -m discovery.apk_evidence data\apks\BetterHelp_-_Therapy_3_04_APKPure.xapk --origin "APKPure mirror (third-party; user-supplied)"

Writes `data/apk_scans/<package>.json`. Commit that JSON. Do **not** commit the
APK itself: keep `data/apks/` in `.gitignore`, since redistributing the app
binary in a public repo isn't yours to do. Record the file's SHA-256 (it is in
the JSON) so reviewers who obtain the same file can reproduce the scan.
