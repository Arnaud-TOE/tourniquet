"""Remove material that could leak the hidden probe: proof-of-concept sections, test files, fixtures."""

from __future__ import annotations

import re

# Advisory sections that typically contain a ready-made request (removed in probe-withheld mode).
_POC_HEADING = re.compile(
    r"^(#{1,6}\s*|\*\*)?\s*(poc|proof[- ]of[- ]concept|exploit(ation)?|steps to reproduce|reproduc\w*|"
    r"payload|example (request|attack))\b.*$",
    re.IGNORECASE | re.MULTILINE,
)
_HEADING = re.compile(r"^(#{1,6}\s+\S|\*\*[^*]+\*\*\s*$)", re.MULTILINE)
_CODE_BLOCK = re.compile(r"```.*?```", re.DOTALL)
_REQUESTISH = re.compile(r"\b(curl\s|wget\s|GET\s+/|POST\s+/|PUT\s+/|HTTP/1\.[01]|Host:\s)", re.IGNORECASE)

# Diff paths that are tests, fixtures, examples or docs.
_TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs|fixtures?|examples?|e2e|testdata|test-data|docs?|cypress|playwright)/|"
    r"(_test|\.test|\.spec|_spec)\.[a-z]+$|(^|/)test_[^/]+\.py$|Tests?\.(java|kt|cs)$|"
    r"(^|/)(CHANGELOG|CHANGES|HISTORY|NEWS)[^/]*$|\.(md|rst|txt|snap)$|"
    r"(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|go\.sum|composer\.lock|poetry\.lock|Cargo\.lock)$",
    re.IGNORECASE,
)

MAX_DIFF_CHARS = 60_000


def scrub_advisory(text: str) -> tuple[str, list[str]]:
    """Drop PoC-like sections and code blocks that look like HTTP requests. Returns (text, removed)."""
    removed: list[str] = []
    lines = text.splitlines()
    out: list[str] = []
    skipping = False
    for ln in lines:
        if _POC_HEADING.match(ln.strip()):
            skipping = True
            removed.append(f"section: {ln.strip()[:80]}")
            continue
        if skipping and _HEADING.match(ln):
            skipping = False
        if not skipping:
            out.append(ln)
    kept = "\n".join(out)

    def _drop_block(m: re.Match[str]) -> str:
        if _REQUESTISH.search(m.group(0)):
            removed.append("code block resembling an HTTP request")
            return "[code block removed: resembles an HTTP request]"
        return m.group(0)

    kept = _CODE_BLOCK.sub(_drop_block, kept)
    return kept.strip(), removed


def split_diff(diff: str) -> list[tuple[str, str]]:
    """Split a unified git diff into (path, chunk) pairs."""
    parts = re.split(r"(?m)^(?=diff --git )", diff)
    out = []
    for p in parts:
        if not p.startswith("diff --git "):
            continue
        m = re.match(r"diff --git a/(\S+) b/(\S+)", p)
        out.append((m.group(2) if m else "?", p))
    return out


def scrub_diff(diff: str, max_chars: int = MAX_DIFF_CHARS) -> tuple[str, list[str], list[str], bool]:
    """Keep source files only. Returns (diff, kept_paths, removed_paths, truncated)."""
    kept, removed, chunks = [], [], []
    for path, chunk in split_diff(diff):
        if _TEST_PATH.search(path):
            removed.append(path)
        else:
            kept.append(path)
            chunks.append(chunk)
    text = "".join(chunks)
    truncated = len(text) > max_chars
    if truncated:
        text = text[:max_chars] + "\n[... diff truncated ...]\n"
    return text, kept, removed, truncated
