"""Typed data model shared by every stage of the pipeline."""

from __future__ import annotations

import hashlib
import json
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class HttpRequest(BaseModel):
    """An HTTP request expressed as data. Tourniquet never sends these anywhere."""

    id: str
    method: str = "GET"
    uri: str = "/"
    headers: dict[str, list[str]] = Field(default_factory=dict)
    body: str = ""

    def has_input(self) -> bool:
        """True when the request carries attacker-controllable input beyond a bare path."""
        standard = {"host", "user-agent", "accept", "accept-encoding", "accept-language", "connection"}
        extra_headers = [h for h in self.headers if h.lower() not in standard]
        return "?" in self.uri or bool(self.body) or bool(extra_headers)

    def digest(self) -> str:
        payload = json.dumps(
            {"m": self.method, "u": self.uri, "h": self.headers, "b": self.body}, sort_keys=True
        ).encode()
        return hashlib.sha256(payload).hexdigest()


class ProbeKind(StrEnum):
    HAS_INPUT = "HAS_INPUT"  # probe carries attacker input (query, body or non-standard header)
    NO_INPUT = "NO_INPUT"  # bare request: detection by response only -> nothing to filter


class VulnClass(StrEnum):
    SIGNATURE = "SIGNATURE"  # the probe contains a recognisable attack pattern
    LOGIC = "LOGIC"  # input without an attack signature (auth bypass, IDOR, logic flaw...)


class Probe(BaseModel):
    """A nuclei template rendered into concrete requests (the hidden test in probe-withheld mode)."""

    cve: str
    template_path: str
    template_sha256: str
    name: str = ""
    severity: str | None = None
    tags: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    requests: list[HttpRequest]
    kind: ProbeKind
    vuln_class: VulnClass
    unsupported: list[str] = Field(default_factory=list)  # DSL features we could not render


class JudgeResult(BaseModel):
    id: str
    interrupted: bool
    status: int = 0
    rule_id: int = 0
    matches: list[dict[str, Any]] = Field(default_factory=list)
    latency_us: float = 0.0


class Baseline(BaseModel):
    """How stock OWASP CRS treats a probe, per paranoia level."""

    pl1_blocked: bool
    pl2_blocked: bool
    pl1_rules: list[int] = Field(default_factory=list)
    pl2_rules: list[int] = Field(default_factory=list)
