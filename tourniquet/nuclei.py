"""Render nuclei HTTP templates into concrete requests and classify them, with no model involved.

Only a practical subset of the nuclei DSL is supported. Anything we cannot render faithfully is
recorded in ``Probe.unsupported`` so callers can abstain (UNSUPPORTED_TEMPLATE) instead of
guessing.
"""

from __future__ import annotations

import base64
import hashlib
import re
import urllib.parse
from pathlib import Path
from typing import Any

import yaml

from .models import HttpRequest, Probe, ProbeKind, VulnClass

HOST = "target.local"
BASE_VARS = {
    "BaseURL": f"http://{HOST}",
    "RootURL": f"http://{HOST}",
    "Hostname": HOST,
    "Host": HOST,
    "Port": "80",
    "Scheme": "http",
    "Path": "",
    "File": "",
    "randstr": "q7x2k9",
    "interactsh-url": "oast.example",
}
DEFAULT_HEADERS = {
    "Host": [HOST],
    "User-Agent": ["Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"],
    "Accept": ["*/*"],
}

# Recognisable attack signatures. Used only to label a probe SIGNATURE vs LOGIC (descriptive column).
ATTACK_SIGNATURE = re.compile(
    r"(\.\./|\.\.\\|%2e%2e|%252e|<script|onerror\s*=|javascript:|\bunion\b.{0,20}\bselect\b|"
    r"\bselect\b.{1,40}\bfrom\b|\bsleep\s*\(|benchmark\s*\(|pg_sleep|waitfor\s+delay|'\s*or\s+'?\d|"
    r"\bor\s+1\s*=\s*1|;\s*(id|cat|ls|whoami|uname)\b|\$\(|`[^`]+`|\|\s*(id|whoami)\b|/etc/passwd|"
    r"win\.ini|\$\{jndi:|\$\{[^}]*\}|<\?php|base64_decode|\beval\s*\(|\bexec\s*\(|\bsystem\s*\(|"
    r"file://|gopher://|dict://|169\.254\.169\.254|<!entity|<!doctype\s+\w+\s*\[|\{\{.*\}\}|"
    r"__proto__|constructor\[|\bphpinfo\b)",
    re.IGNORECASE | re.DOTALL,
)

_FUNC = re.compile(r"^(\w+)\((.*)\)$", re.DOTALL)


class _Renderer:
    def __init__(self, extra: dict[str, str]) -> None:
        self.extra = extra
        self.unsupported: set[str] = set()

    def expr(self, e: str) -> str:
        e = e.strip()
        if e in self.extra:
            return str(self.extra[e])
        if e in BASE_VARS:
            return BASE_VARS[e]
        if (e.startswith('"') and e.endswith('"')) or (e.startswith("'") and e.endswith("'")):
            return e[1:-1]
        if e.isdigit():
            return e
        m = _FUNC.match(e)
        if m:
            fn, arg = m.group(1), m.group(2).strip()
            args = [self.expr(a) for a in _split_args(arg)] if arg else []
            first = args[0] if args else ""
            if fn == "base64":
                return base64.b64encode(first.encode()).decode()
            if fn == "base64_decode":
                try:
                    return base64.b64decode(first).decode(errors="replace")
                except Exception:  # noqa: BLE001
                    return first
            if fn in ("url_encode", "urlencode"):
                return urllib.parse.quote(first, safe="")
            if fn in ("url_decode", "urldecode"):
                return urllib.parse.unquote(first)
            if fn.startswith("rand"):
                return "7" if "int" in fn else "q7x2k9"
            if fn == "to_lower":
                return first.lower()
            if fn == "to_upper":
                return first.upper()
            if fn == "hex_encode":
                return first.encode().hex()
            if fn == "md5":
                return hashlib.md5(first.encode()).hexdigest()  # noqa: S324 - not security relevant
            if fn == "sha256":
                return hashlib.sha256(first.encode()).hexdigest()
            if fn == "concat":
                return "".join(args)
            if fn == "unix_time":
                return "1764547200"
            if fn == "date_time":
                return "2026-12-01 00:00:00"
            if fn == "replace" and len(args) >= 3:
                return args[0].replace(args[1], args[2])
            self.unsupported.add(f"func:{fn}")
            return first
        self.unsupported.add(f"var:{e[:40]}")
        return "x"

    def render(self, s: Any) -> str:
        return re.sub(r"\{\{(.*?)\}\}", lambda m: self.expr(m.group(1)), str(s or ""), flags=re.DOTALL)


def _split_args(arg: str) -> list[str]:
    out, depth, cur, quote = [], 0, "", ""
    for ch in arg:
        if quote:
            cur += ch
            if ch == quote:
                quote = ""
            continue
        if ch in "'\"":
            quote = ch
            cur += ch
        elif ch == "(":
            depth += 1
            cur += ch
        elif ch == ")":
            depth -= 1
            cur += ch
        elif ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return out


def _path_of(url: str) -> str:
    if url.startswith(("http://", "https://")):
        parts = url.split("/", 3)
        return "/" + (parts[3] if len(parts) > 3 else "")
    return url if url.startswith("/") else "/" + url


def _parse_raw(raw: str, rnd: _Renderer) -> tuple[str, str, dict[str, list[str]], str]:
    text = rnd.render(raw).replace("\r\n", "\n").lstrip("\n")
    lines = [ln for ln in text.split("\n")]
    while lines and lines[0].startswith("@"):  # nuclei request annotations (@timeout, @Host...)
        lines.pop(0)
    text = "\n".join(lines)
    head, _, body = text.partition("\n\n")
    hl = head.split("\n")
    parts = hl[0].split(" ")
    method = parts[0].upper() if parts and parts[0] else "GET"
    uri = _path_of(parts[1]) if len(parts) > 1 else "/"
    headers: dict[str, list[str]] = {}
    for ln in hl[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers.setdefault(k.strip(), []).append(v.strip())
    return method, uri, headers, body.rstrip("\n")


def _finalise(req: HttpRequest) -> HttpRequest:
    lower = {k.lower() for k in req.headers}
    for k, v in DEFAULT_HEADERS.items():
        if k.lower() not in lower:
            req.headers[k] = list(v)
    if req.body and "content-type" not in lower:
        req.headers["Content-Type"] = ["application/x-www-form-urlencoded"]
    return req


def classify(requests: list[HttpRequest]) -> tuple[ProbeKind, VulnClass]:
    kind = ProbeKind.HAS_INPUT if any(r.has_input() for r in requests) else ProbeKind.NO_INPUT
    blob = " ".join(
        r.uri + " " + r.body + " " + " ".join(v for vs in r.headers.values() for v in vs) for r in requests
    )
    vclass = VulnClass.SIGNATURE if ATTACK_SIGNATURE.search(urllib.parse.unquote(blob)) else VulnClass.LOGIC
    return kind, vclass


def render_template(text: str, template_path: str) -> Probe:
    t = yaml.safe_load(text) or {}
    tid = str(t.get("id") or Path(template_path).stem)
    info = t.get("info") or {}
    tags = info.get("tags") or []
    if isinstance(tags, str):
        tags = [x.strip() for x in tags.split(",") if x.strip()]
    refs = info.get("reference") or []
    if isinstance(refs, str):
        refs = [refs]

    unsupported: set[str] = set()
    requests: list[HttpRequest] = []
    blocks = t.get("http") or t.get("requests") or []
    if not blocks:
        unsupported.add("no-http-block")
    for bi, b in enumerate(blocks):
        extra: dict[str, str] = {}
        for k, v in (t.get("variables") or {}).items():
            extra[k] = _Renderer(extra).render(v)
        for k, v in (b.get("payloads") or {}).items():
            if isinstance(v, list) and v:
                extra[k] = str(v[0])
            else:
                extra[k] = "x"
                unsupported.add(f"payload-file:{k}")
        rnd = _Renderer(extra)
        for ri, raw in enumerate(b.get("raw") or []):
            m, u, h, body = _parse_raw(str(raw), rnd)
            requests.append(_finalise(HttpRequest(id=f"{tid}#{bi}.{ri}", method=m, uri=u, headers=h, body=body)))
        for pi, p in enumerate(b.get("path") or []):
            hdrs = {k: [rnd.render(v)] for k, v in (b.get("headers") or {}).items()}
            requests.append(
                _finalise(
                    HttpRequest(
                        id=f"{tid}#{bi}.p{pi}",
                        method=str(b.get("method") or "GET").upper(),
                        uri=_path_of(rnd.render(p)),
                        headers=hdrs,
                        body=rnd.render(b.get("body") or ""),
                    )
                )
            )
        unsupported |= rnd.unsupported
        if b.get("extractors") and any(e.get("internal") for e in b.get("extractors") or []):
            unsupported.add("multi-step-extractor")
    # `flow:` only sequences requests; it is not by itself a rendering problem. Values that depend on
    # earlier responses (internal extractors) are what we cannot reproduce offline.
    kind, vclass = classify(requests) if requests else (ProbeKind.NO_INPUT, VulnClass.LOGIC)
    cve = tid.upper() if tid.upper().startswith("CVE-") else Path(template_path).stem.upper()
    return Probe(
        cve=cve,
        template_path=template_path,
        template_sha256=hashlib.sha256(text.encode()).hexdigest(),
        name=str(info.get("name") or "")[:160],
        severity=info.get("severity"),
        tags=[str(x) for x in tags],
        references=[str(x) for x in refs],
        requests=requests,
        kind=kind,
        vuln_class=vclass,
        unsupported=sorted(unsupported),
    )


class ProbeWithheld(RuntimeError):
    """Raised when code on the proposer side tries to read a probe (or anything derived from it)."""


_WITHHELD = False


def withhold_probes() -> None:
    """Called by the proposer process before any model call. Irreversible for the life of the process."""
    global _WITHHELD
    _WITHHELD = True


def probes_withheld() -> bool:
    return _WITHHELD


def load_probe(path: Path, root: Path | None = None) -> Probe:
    if _WITHHELD:
        raise ProbeWithheld(f"probe {path.name} requested in a probe-withheld process")
    rel = str(path.relative_to(root)).replace("\\", "/") if root else path.name
    return render_template(path.read_text(encoding="utf-8"), rel)
