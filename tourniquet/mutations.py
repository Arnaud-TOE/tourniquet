"""The 8 pre-registered request mutations (docs/EVALUATION.md, gate G3).

Each operator returns a mutated copy of a request, or None when it does not apply. Mutations test the
robustness of a frozen rule to common encodings; they do not all preserve exploitability, and we only
publish their names and pass/fail — never the mutated requests themselves.
"""

from __future__ import annotations

import urllib.parse
from collections.abc import Callable

from .models import HttpRequest

_SAFE = "-_.~"


def _split(r: HttpRequest) -> tuple[str, list[tuple[str, str]]]:
    parts = urllib.parse.urlsplit(r.uri)
    return parts.path, urllib.parse.parse_qsl(parts.query, keep_blank_values=True)


def _join(path: str, q: list[tuple[str, str]], quote: Callable[[str], str] = urllib.parse.quote_plus) -> str:
    if not q:
        return path
    return path + "?" + "&".join(f"{quote(k)}={quote(v)}" for k, v in q)


def _form(r: HttpRequest) -> list[tuple[str, str]] | None:
    ct = " ".join(v for k, vs in r.headers.items() if k.lower() == "content-type" for v in vs).lower()
    if r.body and ("x-www-form-urlencoded" in ct or ("=" in r.body and "\n" not in r.body.strip())):
        return urllib.parse.parse_qsl(r.body, keep_blank_values=True)
    return None


def _copy(r: HttpRequest, suffix: str, **kw: object) -> HttpRequest:
    d = r.model_dump()
    d.update(kw)
    d["id"] = f"{r.id}~{suffix}"
    headers = kw.get("headers")
    src: dict[str, list[str]] = headers if isinstance(headers, dict) else r.headers
    d["headers"] = {k: list(v) for k, v in src.items()}
    return HttpRequest(**d)


def m1_urlencode(r: HttpRequest) -> HttpRequest | None:
    path, q = _split(r)
    form = _form(r)
    if not q and not form:
        return None
    full = lambda s: "".join(c if c.isalnum() else f"%{ord(c):02X}" for c in s)  # noqa: E731
    uri = _join(path, q, full) if q else r.uri
    body = "&".join(f"{full(k)}={full(v)}" for k, v in form) if form else r.body
    return _copy(r, "M1", uri=uri, body=body)


def m2_double_urlencode(r: HttpRequest) -> HttpRequest | None:
    path, q = _split(r)
    if not q:
        return None
    dbl = lambda s: urllib.parse.quote(urllib.parse.quote(s, safe=""), safe="")  # noqa: E731
    return _copy(r, "M2", uri=_join(path, q, dbl))


def m3_case_swap(r: HttpRequest) -> HttpRequest | None:
    path, q = _split(r)
    form = _form(r)
    if not q and not form:
        return None
    swap = lambda s: "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(s))  # noqa: E731
    uri = _join(path, [(k, swap(v)) for k, v in q]) if q else r.uri
    body = urllib.parse.urlencode([(k, swap(v)) for k, v in form]) if form else r.body
    return _copy(r, "M3", uri=uri, body=body)


def m4_param_reorder(r: HttpRequest) -> HttpRequest | None:
    path, q = _split(r)
    form = _form(r)
    if len(q) < 2 and (not form or len(form) < 2):
        return None
    uri = _join(path, list(reversed(q))) if len(q) >= 2 else r.uri
    body = urllib.parse.urlencode(list(reversed(form))) if form and len(form) >= 2 else r.body
    return _copy(r, "M4", uri=uri, body=body)


def m5_param_pollution(r: HttpRequest) -> HttpRequest | None:
    path, q = _split(r)
    if not q:
        return None
    polluted: list[tuple[str, str]] = []
    for k, v in q:
        polluted += [(k, "1"), (k, v)]
    return _copy(r, "M5", uri=_join(path, polluted))


def m6_whitespace(r: HttpRequest) -> HttpRequest | None:
    path, q = _split(r)
    if not q or not any(" " in v for _, v in q):
        return None
    tab = lambda s: urllib.parse.quote(s, safe="").replace("%20", "%09")  # noqa: E731
    return _copy(r, "M6", uri=_join(path, q, tab))


def m7_get_to_post(r: HttpRequest) -> HttpRequest | None:
    path, q = _split(r)
    if r.method != "GET" or not q:
        return None
    headers = {k: list(v) for k, v in r.headers.items()}
    headers["Content-Type"] = ["application/x-www-form-urlencoded"]
    return _copy(r, "M7", method="POST", uri=path, headers=headers, body=urllib.parse.urlencode(q))


def m8_path_normalisation(r: HttpRequest) -> HttpRequest | None:
    parts = urllib.parse.urlsplit(r.uri)
    segs = [s for s in parts.path.split("/") if s]
    if not segs:
        return None
    path = "//" + "/./".join(segs) + "/"
    # Built by hand: urlunsplit() would prepend another '//' to a path that starts with '//'.
    return _copy(r, "M8", uri=path + (f"?{parts.query}" if parts.query else ""))


MUTATIONS: dict[str, Callable[[HttpRequest], HttpRequest | None]] = {
    "M1_urlencode": m1_urlencode,
    "M2_double_urlencode": m2_double_urlencode,
    "M3_case_swap": m3_case_swap,
    "M4_param_reorder": m4_param_reorder,
    "M5_param_pollution": m5_param_pollution,
    "M6_whitespace": m6_whitespace,
    "M7_get_to_post": m7_get_to_post,
    "M8_path_normalisation": m8_path_normalisation,
}


def mutate(r: HttpRequest) -> dict[str, HttpRequest]:
    out = {}
    for name, fn in MUTATIONS.items():
        m = fn(r)
        if m is not None and (m.uri, m.body, m.method) != (r.uri, r.body, r.method):
            out[name] = m
    return out
