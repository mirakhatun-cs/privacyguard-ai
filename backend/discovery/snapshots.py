"""Store every raw source response on disk.

Snapshots make each investigation reproducible (the evaluation can replay
exactly what was retrieved) and let the demo run offline if a source is down.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Optional

DEFAULT_DIR = Path(os.environ.get("PG_SNAPSHOT_DIR", Path(__file__).resolve().parents[1] / "data" / "snapshots"))
_SAFE = re.compile(r"[^A-Za-z0-9_.-]")


def _canonical(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")


def sha256_of(payload: Any) -> str:
    return hashlib.sha256(_canonical(payload)).hexdigest()


def save(package_id: str, source_id: str, payload: Any, retrieved_at: str,
         base_dir: Optional[Path] = None) -> tuple[str, str]:
    """Write payload to <dir>/<package>/<source>-<timestamp>.json. Returns (path, sha256)."""
    base = Path(base_dir) if base_dir else DEFAULT_DIR
    folder = base / _SAFE.sub("_", package_id)
    folder.mkdir(parents=True, exist_ok=True)
    stamp = _SAFE.sub("-", retrieved_at)
    path = folder / f"{_SAFE.sub('_', source_id)}-{stamp}.json"
    record = {"package_id": package_id, "source_id": source_id,
              "retrieved_at": retrieved_at, "payload": payload}
    path.write_bytes(_canonical(record))
    return str(path), sha256_of(payload)


def latest(package_id: str, source_id: str, base_dir: Optional[Path] = None) -> Optional[dict]:
    """Most recent stored record for this package and source, or None."""
    base = Path(base_dir) if base_dir else DEFAULT_DIR
    folder = base / _SAFE.sub("_", package_id)
    if not folder.is_dir():
        return None
    files = sorted(folder.glob(f"{_SAFE.sub('_', source_id)}-*.json"))
    if not files:
        return None
    return json.loads(files[-1].read_text(encoding="utf-8"))
