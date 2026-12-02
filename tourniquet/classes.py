"""Vulnerability-class oracle, independent of the agent.

Whether an endpoint *must* require authentication is decided from the frozen nuclei template's own metadata
(name and tags, written by the template authors before any rule existed), never from the agent's claim. Only rows
in this class may end ``PROTECTED_AUTH_GATE``.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

# Nuclei's "unauth" tag only says the *template* needs no account; it is not a vulnerability class, so it is excluded.
AUTH_TAGS = {"auth-bypass", "missing-auth", "broken-access-control", "authorization-bypass",
             "improper-authentication", "improper-access-control"}
AUTH_NAME = re.compile(r"\b(authentication bypass|authorization bypass|auth bypass|missing authentication|"
                       r"broken access control|improper access control|access control bypass|unauthenticated access|"
                       r"unauthorized access|missing authorization)\b", re.I)


def template_info(path: Path) -> tuple[str, set[str]]:
    """(name, tags) from a nuclei template. Reads only the ``info`` block, never the requests."""
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    info = doc.get("info") or {}
    tags = info.get("tags") or ""
    tag_set = {t.strip().lower() for t in (tags.split(",") if isinstance(tags, str) else tags) if str(t).strip()}
    return str(info.get("name") or ""), tag_set


def is_auth_class(name: str, tags: set[str]) -> bool:
    return bool(tags & AUTH_TAGS) or bool(AUTH_NAME.search(name))
