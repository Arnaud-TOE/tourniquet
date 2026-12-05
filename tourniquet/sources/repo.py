"""Read-only snapshot of the vendor repository at the fix commit, for the agent's code-reading tools.

The archive comes from GitHub's codeload CDN (not the rate-limited REST API). Only source-like text files are
extracted; tests, fixtures, examples, docs, changelogs, lockfiles and vendored dependencies are dropped with the
same rules as the fix diff (``scrub._TEST_PATH``) so that no ready-made exploit or test payload reaches the
agent. Nothing from the archive is ever executed. Extracted trees live in ``data/repos/`` (git-ignored); the
committed ``data/inputs/<CVE>/repo_index.json`` lists every kept file with its SHA-256.
"""

from __future__ import annotations

import hashlib
import json
import re
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import httpx

from .scrub import _TEST_PATH

ROOT = Path(__file__).resolve().parents[2]
REPOS = ROOT / "data" / "repos"
INPUTS = ROOT / "data" / "inputs"
UA = "tourniquet-research/0.1 (virtual-patching benchmark; contact via repository issues)"

_REF = re.compile(r"github\.com/([\w.-]+)/([\w.-]+)/(?:commit/([0-9a-f]{7,40})|pull/(\d+))", re.I)
SRC_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".java", ".kt", ".kts", ".php", ".rb", ".rs",
           ".cs", ".scala", ".ex", ".exs", ".lua", ".pl", ".pm", ".sh", ".yaml", ".yml", ".json", ".toml", ".ini",
           ".cfg", ".conf", ".xml", ".html", ".htm", ".vue", ".svelte", ".c", ".h", ".cc", ".cpp", ".hpp", ".swift",
           ".dart", ".groovy", ".gradle", ".proto", ".graphql", ".gql", ".jsp", ".asp", ".aspx", ".erb", ".twig",
           ".tpl", ".properties", ".sql", ".nginx"}
_SKIP_DIR = re.compile(r"(^|/)(node_modules|vendor|third[_-]party|dist|build|out|target|\.git|\.github|__pycache__|"
                       r"site-packages|bower_components|coverage|\.next|\.nuxt|public/build|static/vendor|locales?|"
                       r"i18n|translations?|benchmarks?|mocks?|__mocks__|stories|storybook)/", re.I)
MAX_FILE = 300_000
MAX_TOTAL = 60_000_000
MAX_DOWNLOAD = 200_000_000


def repo_ref(fix_urls: list[str]) -> tuple[str, str, str] | None:
    for u in fix_urls:
        m = _REF.search(u)
        if m:
            owner, name, sha, pr = m.groups()
            return owner, name, sha if sha else f"refs/pull/{pr}/head"
    return None


def _keep(rel: str, size: int) -> bool:
    p = PurePosixPath(rel)
    return (size <= MAX_FILE and p.suffix.lower() in SRC_EXT and not _TEST_PATH.search(rel)
            and not _SKIP_DIR.search(rel) and not p.name.endswith((".min.js", ".map", ".bundle.js")))


@dataclass
class RepoIndex:
    cve: str
    source: str
    files: dict[str, str]  # path -> sha256
    skipped: int
    note: str = ""


def snapshot(cve: str, fix_urls: list[str], client: httpx.Client | None = None) -> RepoIndex:
    ref = repo_ref(fix_urls)
    if ref is None:
        return RepoIndex(cve, "", {}, 0, "no GitHub commit or pull request in the fix references")
    owner, name, commit = ref
    url = f"https://codeload.github.com/{owner}/{name}/tar.gz/{commit}"
    dest = REPOS / cve
    own = client is None
    c = client or httpx.Client(timeout=180, follow_redirects=True, headers={"User-Agent": UA})
    files: dict[str, str] = {}
    skipped = total = 0
    note = ""
    try:
        with tempfile.TemporaryFile() as tmp:
            try:
                with c.stream("GET", url) as r:
                    if r.status_code != 200:
                        return RepoIndex(cve, url, {}, 0, f"HTTP {r.status_code}")
                    size = 0
                    for chunk in r.iter_bytes():
                        size += len(chunk)
                        if size > MAX_DOWNLOAD:
                            return RepoIndex(cve, url, {}, 0, "archive larger than 200 MB")
                        tmp.write(chunk)
            except httpx.HTTPError as e:  # e.g. GitHub closing a very large archive mid-stream: as for > 200 MB
                return RepoIndex(cve, url, {}, 0, f"download failed: {type(e).__name__}")
            tmp.seek(0)
            with tarfile.open(fileobj=tmp, mode="r:gz") as tar:
                for m in tar:
                    if not m.isfile():
                        continue
                    parts = PurePosixPath(m.name).parts[1:]  # drop "<repo>-<sha>/"
                    if not parts or any(x in ("..", "") or x.startswith("/") for x in parts):
                        continue
                    rel = "/".join(parts)
                    if not _keep(rel, m.size) or total + m.size > MAX_TOTAL:
                        skipped += 1
                        continue
                    f = tar.extractfile(m)
                    if f is None:
                        continue
                    data = f.read()
                    if b"\x00" in data[:4096]:
                        skipped += 1
                        continue
                    out = dest / Path(*parts)
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_bytes(data)
                    files[rel] = hashlib.sha256(data).hexdigest()
                    total += m.size
            if total >= MAX_TOTAL:
                note = "source cap (60 MB) reached; remaining files skipped"
    finally:
        if own:
            c.close()
    idx = RepoIndex(cve, url, dict(sorted(files.items())), skipped, note)
    (INPUTS / cve).mkdir(parents=True, exist_ok=True)
    (INPUTS / cve / "repo_index.json").write_text(json.dumps(idx.__dict__, indent=1), encoding="utf-8")
    return idx


class Repo:
    """The agent's read-only view of one snapshot. Every method returns plain text."""

    def __init__(self, cve: str) -> None:
        self.root = REPOS / cve
        idx = INPUTS / cve / "repo_index.json"
        self.files: list[str] = sorted(json.loads(idx.read_text(encoding="utf-8"))["files"]) if idx.exists() else []

    def available(self) -> bool:
        return bool(self.files) and self.root.exists()

    def list_files(self, contains: str = "", limit: int = 80) -> str:
        sub = contains.lower()
        hits = [f for f in self.files if sub in f.lower()]
        more = f"\n... {len(hits) - limit} more (narrow the filter)" if len(hits) > limit else ""
        return (f"{len(hits)} files match {contains!r}:\n" + "\n".join(hits[:limit]) + more) if hits else \
            f"no file path contains {contains!r} ({len(self.files)} files in the snapshot)"

    def grep(self, pattern: str, path_contains: str = "", limit: int = 30) -> str:
        try:
            rx = re.compile(pattern, re.IGNORECASE)
        except re.error as e:
            return f"invalid regex: {e}"
        out: list[str] = []
        for f in self.files:
            if path_contains and path_contains.lower() not in f.lower():
                continue
            try:
                text = (self.root / f).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if len(line) > 1000:  # minified/generated lines: skip (slow regexes, useless hits)
                    continue
                if rx.search(line):
                    out.append(f"{f}:{i}: {line.strip()[:200]}")
                    if len(out) >= limit:
                        return "\n".join(out) + f"\n... stopped at {limit} hits (narrow the pattern or path)"
        return "\n".join(out) if out else f"no match for /{pattern}/"

    def read_file(self, path: str, start_line: int = 1, n_lines: int = 80) -> str:
        if path not in self.files:
            close = [f for f in self.files if f.endswith(path.lstrip("/"))][:5]
            return f"not in snapshot: {path}" + (f"; did you mean {close}?" if close else "")
        lines = (self.root / path).read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(1, start_line)
        end = min(len(lines), start + max(1, min(n_lines, 120)) - 1)
        body = "\n".join(f"{i:5d}  {lines[i - 1][:240]}" for i in range(start, end + 1))
        return f"{path} lines {start}-{end} of {len(lines)}\n{body}"
