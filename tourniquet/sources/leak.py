"""Leak log: does any value from the hidden probe appear in the text the model is allowed to see?

Endpoints legitimately appear in advisories, so a matching *path* is recorded but is not a leak.
A matching *attacker value* (query/body/header value) is a leak: that row cannot count as
probe-withheld.
"""

from __future__ import annotations

import json
import re
import urllib.parse

from pydantic import BaseModel, Field

from ..models import HttpRequest
from ..nuclei import BASE_VARS, DEFAULT_HEADERS

_GENERIC = {
    "true", "false", "null", "none", "admin", "test", "user", "root", "guest", "1", "0", "yes", "no",
    "json", "html", "text", "utf-8", "application/json", "application/x-www-form-urlencoded",
    BASE_VARS["randstr"], "target.local", "oast.example", "email", "query", "en-us", "en", "localhost",
    "127.0.0.1", "0.0.0.0", "http", "https", "password", "username", "token",
}
_PLAIN_WORD = re.compile(r"^[A-Za-z0-9_-]+$")


def _distinctive(v: str) -> bool:
    """A value is worth checking for leakage if it is not a generic word.

    Plain alphanumeric tokens shorter than 10 characters (e.g. 'export', 'sdcust') are too common in
    prose to count; values with special characters (payload shapes) or long tokens are checked.
    """
    s = v.strip()
    if s.lower() in _GENERIC or s.startswith("/"):
        return False
    return not (_PLAIN_WORD.match(s) and len(s) < 10)
_STD_HEADERS = {h.lower() for h in DEFAULT_HEADERS} | {
    "content-type", "content-length", "accept-encoding", "accept-language", "connection", "origin", "referer",
}


class LeakReport(BaseModel):
    leaked: bool
    leaked_values: list[str] = Field(default_factory=list)
    path_mentioned: list[str] = Field(default_factory=list)  # informative, not a leak
    checked_values: int = 0


def _values_from_body(body: str) -> list[str]:
    body = body.strip()
    if not body:
        return []
    if body.startswith(("{", "[")):
        try:
            data = json.loads(body)
        except ValueError:
            return [body]
        out: list[str] = []

        def walk(x: object) -> None:
            if isinstance(x, dict):
                for v in x.values():
                    walk(v)
            elif isinstance(x, list):
                for v in x:
                    walk(v)
            elif x is not None:
                out.append(str(x))

        walk(data)
        return out
    if "=" in body and "\n" not in body:
        return [v for _, v in urllib.parse.parse_qsl(body, keep_blank_values=False)]
    return [body]


def probe_values(requests: list[HttpRequest]) -> tuple[list[str], list[str]]:
    """Return (attacker_values, paths) for a probe."""
    values: list[str] = []
    paths: list[str] = []
    for r in requests:
        parsed = urllib.parse.urlsplit(r.uri)
        if parsed.path and parsed.path != "/":
            paths.append(parsed.path)
        values += [v for _, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=False)]
        values += _values_from_body(r.body)
        for k, vs in r.headers.items():
            if k.lower() not in _STD_HEADERS:
                values += vs
    decoded = {urllib.parse.unquote(v).strip() for v in values}
    paths += [v for v in decoded if v.startswith("/")]  # path-like values are endpoints, not payloads
    clean = sorted(v for v in decoded if len(v) >= 4 and _distinctive(v))
    return clean, sorted(set(paths))


def check(requests: list[HttpRequest], visible_text: str) -> LeakReport:
    values, paths = probe_values(requests)
    hay = visible_text.lower()
    leaked = [v for v in values if v.lower() in hay]
    mentioned = [p for p in paths if len(p) > 3 and p.lower() in hay]
    return LeakReport(leaked=bool(leaked), leaked_values=leaked[:20], path_mentioned=mentioned,
                      checked_values=len(values))
