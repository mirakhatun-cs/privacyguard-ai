"""Turn user input into a package ID or a name query.

Only play.google.com URLs are accepted as links, so a user (or text the
agent retrieved) cannot point the backend at an arbitrary host.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qs, urlparse

# Android application IDs: at least two dot-separated segments, each starting
# with a letter, containing letters, digits and underscores.
PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")
ALLOWED_STORE_HOSTS = {"play.google.com"}
MAX_QUERY_LEN = 100


@dataclass
class ParsedInput:
    kind: str                    # "package_id" | "name"
    package_id: Optional[str] = None
    name_query: Optional[str] = None


class InputError(ValueError):
    pass


def is_package_id(text: str) -> bool:
    return bool(PACKAGE_RE.match(text)) and len(text) <= 255


def parse_user_input(text: str) -> ParsedInput:
    if text is None:
        raise InputError("empty input")
    text = text.strip()
    if not text:
        raise InputError("empty input")

    if text.lower().startswith(("http://", "https://")):
        url = urlparse(text)
        if url.scheme != "https" or url.hostname not in ALLOWED_STORE_HOSTS:
            raise InputError("only https://play.google.com links are accepted")
        if not url.path.startswith("/store/apps/details"):
            raise InputError("link is not a Google Play app page")
        ids = parse_qs(url.query).get("id", [])
        if len(ids) != 1 or not is_package_id(ids[0]):
            raise InputError("link has no valid ?id= package parameter")
        return ParsedInput(kind="package_id", package_id=ids[0])

    if is_package_id(text):
        return ParsedInput(kind="package_id", package_id=text)

    if len(text) > MAX_QUERY_LEN:
        raise InputError(f"app name longer than {MAX_QUERY_LEN} characters")
    return ParsedInput(kind="name", name_query=text)


def play_url(package_id: str) -> str:
    return f"https://play.google.com/store/apps/details?id={package_id}"


def data_safety_url(package_id: str) -> str:
    return f"https://play.google.com/store/apps/datasafety?id={package_id}"
