"""Helpers to validate path probes against a positive content signature."""
from __future__ import annotations

import re

import httpx

_HTML_RE = re.compile(r"<\s*(?:!doctype|html|head|body)\b", re.IGNORECASE)
_LISTING_RE = re.compile(r"<title>\s*index of", re.IGNORECASE)


def json_body(r: httpx.Response) -> list[object] | dict[str, object] | None:
    """Parsed JSON body of a direct 200 response, or None."""
    if r.status_code != 200:
        return None
    try:
        data = r.json()
    except ValueError:
        return None
    return data if isinstance(data, (list, dict)) else None


def is_listing(r: httpx.Response) -> bool:
    """Direct 200 with an Apache/Nginx 'Index of' directory listing."""
    return r.status_code == 200 and bool(_LISTING_RE.search(r.text[:4096]))


def is_non_html_200(r: httpx.Response) -> bool:
    """Direct 200 whose body is not an HTML page (a PHP file run outside WP, raw source)."""
    return r.status_code == 200 and not _HTML_RE.search(r.text[:2048])
