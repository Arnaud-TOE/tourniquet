"""Fetch advisories (GitHub, NVD) and fix diffs, cache them on disk, and scrub them.

Everything written under data/inputs/<CVE>/ is exactly what the proposer may read in
probe-withheld mode, plus a record of what was removed and why.
"""

from __future__ import annotations

import os
import re
import time
from pathlib import Path

import httpx
from pydantic import BaseModel, Field

from .scrub import scrub_advisory, scrub_diff

UA = "tourniquet-research/0.1 (virtual-patching benchmark; contact via repository issues)"
_GH_ADV_URL = re.compile(r"github\.com/([\w.-]+)/([\w.-]+)/security/advisories/(GHSA-[\w-]+)", re.I)
_FIX_URL = re.compile(
    r"(https://github\.com/[^/]+/[^/]+/(?:commit|pull)/[0-9a-f]+|https://github\.com/[^/]+/[^/]+/pull/\d+)"
)


class AdvisoryInput(BaseModel):
    cve: str
    sources: list[str] = Field(default_factory=list)
    summary: str = ""
    text: str = ""  # scrubbed, model-visible
    removed: list[str] = Field(default_factory=list)
    affected: list[str] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)
    fix_urls: list[str] = Field(default_factory=list)


class DiffInput(BaseModel):
    cve: str
    urls: list[str] = Field(default_factory=list)
    kept_paths: list[str] = Field(default_factory=list)
    removed_paths: list[str] = Field(default_factory=list)
    truncated: bool = False
    chars: int = 0


class Fetcher:
    def __init__(self, cache_dir: Path, pause_s: float = 1.0) -> None:
        self.cache = cache_dir
        self.pause_s = pause_s
        headers = {"User-Agent": UA, "Accept": "application/vnd.github+json"}
        token = os.environ.get("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.client = httpx.Client(headers=headers, timeout=30.0, follow_redirects=True)

    def close(self) -> None:
        self.client.close()

    def _get(self, url: str, accept: str | None = None) -> httpx.Response | None:
        for attempt in range(3):
            try:
                r = self.client.get(url, headers={"Accept": accept} if accept else None)
            except httpx.HTTPError:
                time.sleep(2 * (attempt + 1))
                continue
            if r.status_code in (429, 502, 503):
                time.sleep(int(r.headers.get("Retry-After", 5 * (attempt + 1))))
                continue
            time.sleep(self.pause_s)
            return r
        return None

    # --- advisories -----------------------------------------------------------------------
    def ghsa(self, ghsa_id: str, ref_urls: list[str]) -> dict | None:
        r = self._get(f"https://api.github.com/advisories/{ghsa_id}")
        if r is not None and r.status_code == 200:
            return r.json()
        for u in ref_urls:  # repository-level advisory
            m = _GH_ADV_URL.search(u)
            if m and m.group(3).upper() == ghsa_id.upper():
                r = self._get(f"https://api.github.com/repos/{m.group(1)}/{m.group(2)}/security-advisories/{ghsa_id}")
                if r is not None and r.status_code == 200:
                    return r.json()
        return None

    def nvd(self, cve: str) -> dict | None:
        time.sleep(6.5)  # NVD public rate limit: 5 requests per rolling 30 s without an API key
        r = self._get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}", accept="application/json")
        if r is None or r.status_code != 200:
            return None
        vulns = r.json().get("vulnerabilities") or []
        return vulns[0].get("cve") if vulns else None

    def advisory(self, cve: str, ghsa_ids: list[str], refs: list[str]) -> AdvisoryInput:
        out = AdvisoryInput(cve=cve)
        texts: list[str] = []
        for gid in ghsa_ids:
            a = self.ghsa(gid, refs)
            if not a:
                continue
            out.sources.append(a.get("html_url") or f"https://github.com/advisories/{gid}")
            out.summary = out.summary or (a.get("summary") or "")
            texts.append(f"# {a.get('summary') or gid}\n\n{a.get('description') or ''}")
            for v in a.get("vulnerabilities") or []:
                pkg = (v.get("package") or {}).get("name")
                rng = v.get("vulnerable_version_range")
                if pkg:
                    out.affected.append(f"{pkg} {rng or ''}".strip())
            out.cwe += [c.get("cwe_id") for c in a.get("cwes") or [] if c.get("cwe_id")]
            for ref in a.get("references") or []:
                url = ref if isinstance(ref, str) else ref.get("url", "")
                if re.search(r"github\.com/[^/]+/[^/]+/(commit|pull)/", url or ""):
                    out.fix_urls.append(url)
        n = self.nvd(cve)
        if n:
            out.sources.append(f"https://nvd.nist.gov/vuln/detail/{cve}")
            desc = next((d["value"] for d in n.get("descriptions", []) if d.get("lang") == "en"), "")
            if desc:
                texts.append(f"# NVD description\n\n{desc}")
            for w in n.get("weaknesses") or []:
                out.cwe += [d["value"] for d in w.get("description", []) if d.get("value", "").startswith("CWE-")]
            for ref in n.get("references") or []:
                url = ref.get("url", "")
                if re.search(r"github\.com/[^/]+/[^/]+/(commit|pull)/", url):
                    out.fix_urls.append(url)
        out.text, out.removed = scrub_advisory("\n\n".join(texts))
        out.cwe = sorted(set(out.cwe))
        out.fix_urls = sorted(set(out.fix_urls))
        return out

    # --- fix diffs ------------------------------------------------------------------------
    def diff(self, cve: str, urls: list[str]) -> tuple[str, DiffInput]:
        raw_parts: list[str] = []
        used: list[str] = []
        for u in urls:
            u = u.split("#")[0].rstrip("/")
            m = _FIX_URL.search(u)
            if not m:
                continue
            r = self._get(m.group(1) + ".diff", accept="text/plain")
            if r is not None and r.status_code == 200 and r.text.startswith("diff --git"):
                raw_parts.append(r.text)
                used.append(m.group(1))
        text, kept, removed, truncated = scrub_diff("\n".join(raw_parts))
        return text, DiffInput(cve=cve, urls=used, kept_paths=kept, removed_paths=removed,
                               truncated=truncated, chars=len(text))

    # --- orchestration --------------------------------------------------------------------
    def fetch_all(self, cve: str, ghsa_ids: list[str], refs: list[str], fix_refs: list[str]) -> Path:
        d = self.cache / cve
        d.mkdir(parents=True, exist_ok=True)
        adv_path = d / "advisory.json"
        if adv_path.exists():
            adv = AdvisoryInput.model_validate_json(adv_path.read_text(encoding="utf-8"))
        else:
            adv = self.advisory(cve, ghsa_ids, refs)
            adv_path.write_text(adv.model_dump_json(indent=2), encoding="utf-8")
        diff_path = d / "fix.diff"
        if not diff_path.exists():
            urls = sorted(set(fix_refs) | set(adv.fix_urls))
            text, meta = self.diff(cve, urls)
            diff_path.write_text(text, encoding="utf-8")
            (d / "fix_meta.json").write_text(meta.model_dump_json(indent=2), encoding="utf-8")
        return d
