"""Deterministic benign twins.

For every probe request that carries input, generate legitimate-looking requests to the SAME method
and path with boring values. They are produced by code (no model), frozen and committed before any
rule exists, and used only by the evaluator. A rule that blocks the whole endpoint fails here.
"""

from __future__ import annotations

import hashlib
import json
import urllib.parse

from pydantic import BaseModel, Field

from .models import HttpRequest
from .nuclei import DEFAULT_HEADERS
from .sources.leak import probe_values

# (category, value) — ordinary values a real user or client sends.
BENIGN_VALUES: list[tuple[str, str]] = [
    ("numeric", "42"),
    ("word", "report"),
    ("alnum", "summary2026"),
    ("apostrophe", "O'Brien quarterly report"),
    ("filename", "invoice-2026_v2.pdf"),
    ("unicode", "café crème"),
    ("email", "jane.doe@example.com"),
    ("sentence", "please select the best option from the list"),
]
_STD = {h.lower() for h in DEFAULT_HEADERS} | {"content-type", "content-length", "accept-encoding",
                                                "accept-language", "connection"}
# Browser headers whose value an attacker chooses: twins carry a same-site value instead (twins v2).
_SAME_SITE = {"origin": "http://target.local", "referer": "http://target.local/"}
TWINS_VERSION = 2


class TwinSet(BaseModel):
    cve: str
    twins: list[HttpRequest]
    categories: dict[str, str] = Field(default_factory=dict)  # twin id -> category
    sha256: str = ""

    def seal(self) -> TwinSet:
        body = json.dumps([t.model_dump() for t in self.twins], sort_keys=True).encode()
        self.sha256 = hashlib.sha256(body).hexdigest()
        return self


# Standard headers a twin resets to a browser's default (twins v4): a probe may carry attack syntax in them
# (e.g. a Host header ending in "/?" for a Host-parsing bypass), which no legitimate client sends.
_RESET_STD = {"host", "user-agent", "accept"}


def _with_value(r: HttpRequest, value: str, tid: str, drop_custom_headers: bool,
                reset_std: bool = False) -> HttpRequest:
    parts = urllib.parse.urlsplit(r.uri)
    q = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query = urllib.parse.urlencode([(k, value) for k, _ in q]) if q else ""
    uri = urllib.parse.urlunsplit(("", "", parts.path, query, ""))
    headers = {k: ([_SAME_SITE[k.lower()]] if k.lower() in _SAME_SITE else list(v)) for k, v in r.headers.items()
               if not (drop_custom_headers and k.lower() not in _STD and k.lower() not in _SAME_SITE)}
    if reset_std:
        headers = {k: v for k, v in headers.items() if k.lower() not in _RESET_STD}
        headers.update({k: list(v) for k, v in DEFAULT_HEADERS.items() if k.lower() in _RESET_STD})
    body = r.body
    ctype = " ".join(v for k, vs in r.headers.items() if k.lower() == "content-type" for v in vs).lower()
    if body:
        if body.lstrip().startswith(("{", "[")) or "json" in ctype:
            try:
                data = json.loads(body)

                def repl(x: object) -> object:
                    if isinstance(x, dict):
                        return {k: repl(v) for k, v in x.items()}
                    if isinstance(x, list):
                        return [repl(v) for v in x]
                    if isinstance(x, bool) or x is None:
                        return x
                    if isinstance(x, int | float):
                        return 42
                    return value

                body = json.dumps(repl(data))
            except ValueError:
                body = json.dumps({"q": value})
        elif "=" in body and "\n" not in body.strip():
            body = urllib.parse.urlencode([(k, value) for k, _ in urllib.parse.parse_qsl(body, True)])
        else:
            body = value
    return HttpRequest(id=tid, method=r.method, uri=uri or "/", headers=headers, body=body)


def _body_key(body: str) -> object:
    try:
        return ("json", json.loads(body))
    except ValueError:
        return ("raw", body)


def _same(a: HttpRequest, b: HttpRequest) -> bool:
    """Equal up to JSON re-serialisation (whitespace, key spacing)."""
    return (a.method, a.uri, a.headers) == (b.method, b.uri, b.headers) and _body_key(a.body) == _body_key(b.body)


AUTH_HEADERS = {"Cookie": ["session=3f9c2a71d4e8b6050c1d"], "Authorization": ["Bearer 9b8f7e6d5c4b3a291807"]}


def _authenticated(t: HttpRequest, tid: str) -> HttpRequest:
    a = t.model_copy(deep=True)
    a.id = tid
    a.headers.update({k: list(v) for k, v in AUTH_HEADERS.items()})
    return a


def make_twins(cve: str, requests: list[HttpRequest], version: int = 2, auth_class: bool = False) -> TwinSet:
    """Twins for every input-carrying request of a probe (method and path preserved).

    version 3 (agent v4 and later): every benign value also gets an authenticated variant (legitimate users of
    an endpoint that must require a session are authenticated); for rows whose template is in the
    authentication class (``classes.is_auth_class``), bare probe requests also get authenticated twins.
    version 4 (agent v4.2 and later): as 3, but Host, User-Agent and Accept are reset to a browser's defaults (a
    probe can carry attack syntax in a standard header, e.g. a malformed Host, that no legitimate client sends).
    """
    reset = version >= 4
    twins: list[HttpRequest] = []
    cats: dict[str, str] = {}
    attacker_values = {v.lower() for v in probe_values(requests)[0]}
    attack_digests = {r.digest() for r in requests if r.has_input()}
    for ri, r in enumerate(requests):
        if not r.has_input():
            if version >= 3 and auth_class:
                bare = _with_value(r, "", f"{cve}#twin{ri}.bare", drop_custom_headers=True, reset_std=reset)
                for k, extra in (("bare+auth", ""), ("page+auth", "page=2"), ("query+auth", "q=report")):
                    t = _authenticated(bare, f"{cve}#twin{ri}.{k}")
                    if extra and t.method in ("GET", "HEAD"):
                        t.uri = t.uri + ("&" if "?" in t.uri else "?") + extra
                    elif extra:
                        continue
                    twins.append(t)
                    cats[t.id] = k
            continue
        # v2: if the benign substitution leaves the request unchanged (nothing replaceable, e.g. the attacker value
        # is a JSON boolean or the body is "{}"), this request has no benign twin. v1 emitted copies of the attack.
        unchanged = _same(_with_value(r, BENIGN_VALUES[0][1], "probe-check", drop_custom_headers=True,
                                      reset_std=reset), r)
        if unchanged and not (version >= 3 and auth_class):
            continue
        for cat, value in BENIGN_VALUES:
            t = _with_value(r, value, f"{cve}#twin{ri}.{cat}", drop_custom_headers=True, reset_std=reset)
            if not unchanged:
                twins.append(t)
                cats[t.id] = cat
            if version >= 3:
                a = _authenticated(t, f"{cve}#twin{ri}.{cat}+auth")
                twins.append(a)
                cats[a.id] = f"{cat}+auth"
        if version < 3:
            auth = _authenticated(_with_value(r, "42", "x", drop_custom_headers=True), f"{cve}#twin{ri}.authenticated")
            twins.append(auth)
            cats[auth.id] = "authenticated"
    # Safety nets: a twin never equals an input-carrying probe request, never contains an attacker value from the
    # hidden probe, and is not duplicated.
    seen: set[str] = set()
    clean = []
    attacks = [r for r in requests if r.has_input()]
    for t in twins:
        d = t.digest()
        if d in attack_digests or d in seen or any(_same(t, r) for r in attacks):
            continue
        if any(v in (t.uri + t.body + json.dumps(t.headers)).lower() for v in attacker_values):
            continue
        seen.add(d)
        clean.append(t)
    return TwinSet(cve=cve, twins=clean, categories={t.id: cats[t.id] for t in clean}).seal()


GENERIC_BENIGN: list[HttpRequest] = [
    HttpRequest(id="generic#home", method="GET", uri="/", headers={k: list(v) for k, v in DEFAULT_HEADERS.items()}),
    HttpRequest(id="generic#search", method="GET", uri="/search?q=O%27Brien+quarterly+report&page=2",
                headers={k: list(v) for k, v in DEFAULT_HEADERS.items()}),
    HttpRequest(id="generic#login", method="POST", uri="/login",
                headers={**{k: list(v) for k, v in DEFAULT_HEADERS.items()},
                         "Content-Type": ["application/x-www-form-urlencoded"]},
                body="username=jane.doe%40example.com&password=Correct-Horse-Battery-9"),
    HttpRequest(id="generic#api-json", method="POST", uri="/api/v1/items",
                headers={**{k: list(v) for k, v in DEFAULT_HEADERS.items()}, "Content-Type": ["application/json"]},
                body=json.dumps({"name": "café crème", "qty": 3, "tags": ["new", "promo"]})),
    HttpRequest(id="generic#download", method="GET", uri="/files/download?name=invoice-2026_v2.pdf",
                headers={k: list(v) for k, v in DEFAULT_HEADERS.items()}),
    HttpRequest(id="generic#static", method="GET", uri="/assets/app.4f9c2a.js",
                headers={k: list(v) for k, v in DEFAULT_HEADERS.items()}),
]
