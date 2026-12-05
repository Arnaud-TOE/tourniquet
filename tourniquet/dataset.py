"""Freeze the evaluation pool before any model is called.

The selection rule is written here, applied mechanically, and its output (with hashes) is
committed. Templates added during the hackathon week form a separate "fresh" set that the
autonomous runner processes as they appear.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, Field

from .nuclei import load_probe

GHSA_RE = re.compile(r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}", re.IGNORECASE)
COMMIT_RE = re.compile(r"https://github\.com/[\w.-]+/[\w.-]+/(?:commit|pull)/[0-9a-f]{7,40}\b|"
                       r"https://github\.com/[\w.-]+/[\w.-]+/pull/\d+", re.IGNORECASE)
POC_HINT_RE = re.compile(r"exploit-db|packetstorm|/poc|github\.com/[^/]+/cve-\d{4}-\d+", re.IGNORECASE)

TEMPLATE_DIR = "http/cves/2026"


class PoolEntry(BaseModel):
    cve: str
    template_path: str
    template_sha256: str
    added_at: str
    kind: str
    vuln_class: str
    severity: str | None = None
    name: str = ""
    ghsa: list[str] = Field(default_factory=list)
    fix_refs: list[str] = Field(default_factory=list)
    poc_refs: list[str] = Field(default_factory=list)  # stripped from every model input
    unsupported: list[str] = Field(default_factory=list)


class Manifest(BaseModel):
    name: str
    created_at: str
    nuclei_repo: str = "https://github.com/projectdiscovery/nuclei-templates"
    nuclei_commit: str
    criteria: dict[str, str]
    eligible_count: int
    entries: list[PoolEntry]
    manifest_sha256: str = ""

    def seal(self) -> Manifest:
        body = self.model_dump(exclude={"manifest_sha256"})
        self.manifest_sha256 = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        return self


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True).stdout


def added_dates(repo: Path, subdir: str = TEMPLATE_DIR) -> dict[str, str]:
    """Map template path -> ISO date of the commit that first added it."""
    out: dict[str, str] = {}
    current = ""
    for line in git(repo, "log", "--diff-filter=A", "--format=@@%cI", "--name-only", "--", subdir).splitlines():
        if line.startswith("@@"):
            current = datetime.fromisoformat(line[2:]).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        elif line.strip() and line not in out:
            out[line.strip()] = current
    return out


def read_dev_ids(path: Path) -> set[str]:
    return {ln.strip().upper() for ln in path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")}


def build_entries(repo: Path, dates: dict[str, str]) -> list[PoolEntry]:
    entries = []
    for rel, added in dates.items():
        f = repo / rel
        if not f.exists() or f.suffix != ".yaml":
            continue
        p = load_probe(f, repo)
        refs = " ".join(p.references)
        entries.append(
            PoolEntry(
                cve=p.cve, template_path=p.template_path, template_sha256=p.template_sha256,
                added_at=added, kind=p.kind.value, vuln_class=p.vuln_class.value,
                severity=p.severity, name=p.name,
                ghsa=sorted({m.upper() for m in GHSA_RE.findall(refs)}),
                fix_refs=sorted({m for m in COMMIT_RE.findall(refs)}),
                poc_refs=sorted({r for r in p.references if POC_HINT_RE.search(r)}),
                unsupported=p.unsupported,
            )
        )
    return entries


def freeze(repo: Path, dev_ids: set[str], since: str, until: str, cap: int, name: str,
           offset: int = 0, subdir: str = TEMPLATE_DIR) -> Manifest:
    entries = build_entries(repo, added_dates(repo, subdir))
    eligible = sorted(
        (e for e in entries
         if since <= e.added_at < until and e.cve not in dev_ids and (e.ghsa or e.fix_refs)),
        key=lambda e: (e.added_at, e.cve),
    )
    return Manifest(
        name=name,
        created_at=datetime.now(UTC).isoformat(timespec="seconds"),
        nuclei_commit=git(repo, "rev-parse", "HEAD").strip(),
        criteria={
            "source": f"{subdir} at nuclei_commit",
            "added_window": f"first added in [{since}, {until})",
            "excluded": "the 90 development CVEs listed in data/dev_ids.txt",
            "required": "references include a GitHub security advisory (GHSA) or a GitHub commit/PR",
            "order": "added_at ascending, then CVE id",
            "offset": str(offset),
            "cap": str(cap),
            "model_cutoff_assumption": "templates added after 2026-11-01 are assumed unseen by the model; "
                                       "verified against the model card before any model call",
        },
        eligible_count=len(eligible),
        entries=eligible[offset:offset + cap],
    ).seal()


def freeze_dev(repo: Path, dev_ids: set[str], name: str = "dev") -> Manifest:
    """The development pool: the 90 design-time CVEs. Agent prompts are tuned here, never on evaluation pools."""
    entries = build_entries(repo, added_dates(repo))
    chosen = sorted((e for e in entries if e.cve in dev_ids and (e.ghsa or e.fix_refs)),
                    key=lambda e: (e.added_at, e.cve))
    return Manifest(
        name=name,
        created_at=datetime.now(UTC).isoformat(timespec="seconds"),
        nuclei_commit=git(repo, "rev-parse", "HEAD").strip(),
        criteria={
            "source": f"{TEMPLATE_DIR} at nuclei_commit",
            "purpose": "DEVELOPMENT ONLY: agent prompt and tools are tuned on these rows; never reported as results",
            "included": "the 90 development CVEs listed in data/dev_ids.txt",
            "required": "references include a GitHub security advisory (GHSA) or a GitHub commit/PR",
            "order": "added_at ascending, then CVE id",
        },
        eligible_count=len(chosen),
        entries=chosen,
    ).seal()


def write_pool(manifest: Manifest, repo: Path, out_dir: Path) -> None:
    tdir = out_dir / "templates"
    tdir.mkdir(parents=True, exist_ok=True)
    for e in manifest.entries:
        shutil.copyfile(repo / e.template_path, tdir / Path(e.template_path).name)
    (out_dir / "manifest.json").write_text(manifest.model_dump_json(indent=2), encoding="utf-8")
