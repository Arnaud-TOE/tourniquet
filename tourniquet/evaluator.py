"""The evaluator: the only place where the hidden probe is loaded next to a candidate rule.

It runs in its own process (``python -m tourniquet.evaluator <candidate.json>``). It first checks that
the candidate's SecLang still matches the SHA-256 frozen before evaluation, then lets Coraza decide
every gate. Nothing here calls a model.
"""

from __future__ import annotations

import json
import statistics
import sys
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from . import memo
from .classes import is_auth_class, template_info
from .judge_client import Judge, Profile
from .models import HttpRequest
from .mutations import mutate
from .nuclei import load_probe
from .rules import rule_sha256
from .sources import leak
from .twins import GENERIC_BENIGN, TwinSet

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"


class Candidate(BaseModel):
    """Written by the proposer side, read by the evaluator. Contains no probe data."""

    pool: str
    cve: str
    condition: str
    decision: str  # RULE | ABSTAIN
    abstain_reason: str | None = None
    ir: dict[str, Any] | None = None
    seclang: str = ""
    seclang_sha256: str = ""
    explanation: str = ""
    twins_version: int = 2  # 3 = authenticated variants (agent v4); 4 = + standard headers reset (agent v4.2)


class GateReport(BaseModel):
    outcome: str
    g1_compile_error: str | None = None
    g2_probe_requests: int = 0
    g2_blocked: list[str] = Field(default_factory=list)
    g3_mutations: dict[str, bool] = Field(default_factory=dict)  # name -> still blocked
    g4_twins: int = 0
    g4_twins_blocked: list[str] = Field(default_factory=list)
    g5_latency_us: dict[str, dict[str, float]] = Field(default_factory=dict)
    g5_crs_interference: list[str] = Field(default_factory=list)
    twins_sha256: str = ""
    seclang_sha256_verified: bool = False
    auth_class: bool = False
    g4_auth_twins: int = 0
    g4_auth_twins_blocked: list[str] = Field(default_factory=list)
    forged_credentials_still_blocked: bool | None = None  # auth gates only; measured, never gating
    g4_generic_blocked: list[str] = Field(default_factory=list)  # twins v3 (E6+): anonymous generic traffic
    memo: dict[str, Any] = Field(default_factory=dict)
    transcript_leak: dict[str, Any] = Field(default_factory=dict)


def _pct(xs: list[float], q: float) -> float:
    if not xs:
        return 0.0
    xs = sorted(xs)
    k = max(0, min(len(xs) - 1, round(q * (len(xs) - 1))))
    return round(xs[k], 1)


def _latency(j: Judge, reqs: list[HttpRequest], profile: Profile, min_ms: int = 20) -> dict[str, float]:
    """Distribution over requests of each request's mean latency (µs), measured by the judge's bench op."""
    lat = j.bench(reqs, profile, min_ms=min_ms)
    return {"p50": _pct(lat, 0.5), "p95": _pct(lat, 0.95), "p99": _pct(lat, 0.99),
            "mean": round(statistics.fmean(lat), 1) if lat else 0.0, "n": float(len(lat))}


def evaluate(c: Candidate, judge: Judge) -> GateReport:
    if c.decision != "RULE":
        return GateReport(outcome=f"ABSTAIN:{c.abstain_reason or 'UNSPECIFIED'}")
    verified = rule_sha256(c.seclang) == c.seclang_sha256
    if not verified:
        return GateReport(outcome="ABSTAIN:HASH_MISMATCH")

    pool = DATA / c.pool
    manifest = json.loads((pool / "manifest.json").read_text(encoding="utf-8"))
    entry = next(e for e in manifest["entries"] if e["cve"] == c.cve)
    tpl = pool / "templates" / Path(entry["template_path"]).name
    probe = load_probe(tpl)  # revealed only here
    twins_dir = "twins" if c.twins_version < 3 else f"twins_v{c.twins_version}"
    twins = TwinSet.model_validate_json((pool / twins_dir / f"{c.cve}.json").read_text(encoding="utf-8"))
    auth_class = c.twins_version >= 3 and is_auth_class(*template_info(tpl))
    rep = GateReport(outcome="", seclang_sha256_verified=True, twins_sha256=twins.sha256, auth_class=auth_class)

    err = judge.compile(c.seclang)
    if err:
        rep.g1_compile_error = err[:500]
        rep.outcome = "ABSTAIN:COMPILE_FAIL"
        return rep
    rule_only = Profile(crs=False, rules=c.seclang)

    # For the authentication class the attack can be a bare request (no credentials): every probe request counts.
    attack = [r for r in probe.requests if r.has_input() or auth_class]
    rep.g2_probe_requests = len(attack)
    res = judge.evaluate(attack, rule_only)
    blocked = [r for r, x in zip(attack, res, strict=True) if x.interrupted]
    rep.g2_blocked = [r.id for r in blocked]

    rep.g4_twins = len(twins.twins)
    if twins.twins:
        tres = judge.evaluate(twins.twins, rule_only)
        rep.g4_twins_blocked = [t.id for t, x in zip(twins.twins, tres, strict=True) if x.interrupted]

    if blocked:
        muts = mutate(blocked[0])
        if muts:
            mres = judge.evaluate(list(muts.values()), rule_only)
            rep.g3_mutations = {name: x.interrupted for name, x in zip(muts, mres, strict=True)}

    # G5: measured, never gating.
    sample = (twins.twins or []) + attack
    if sample:
        crs = Profile(crs=True, pl=1)
        both = Profile(crs=True, pl=1, rules=c.seclang)
        rep.g5_latency_us = {"crs_only": _latency(judge, sample, crs), "rule_only": _latency(judge, sample, rule_only),
                             "crs_plus_rule": _latency(judge, sample, both)}
        a = judge.evaluate(twins.twins, crs) if twins.twins else []
        b = judge.evaluate(twins.twins, both) if twins.twins else []
        rep.g5_crs_interference = [t.id for t, x, y in zip(twins.twins, a, b, strict=True)
                                   if x.interrupted != y.interrupted]

    if c.twins_version >= 3:
        # Anonymous traffic to common endpoints (home, login, search, API, download, static) must never be blocked:
        # catches over-broad auth gates and site-wide rules that endpoint twins cannot see.
        gres = judge.evaluate(GENERIC_BENIGN, rule_only)
        rep.g4_generic_blocked = [g.id for g, x in zip(GENERIC_BENIGN, gres, strict=True) if x.interrupted]

    auth_ids = {t.id for t in twins.twins if t.headers.get("Authorization") and "+auth" in t.id}
    rep.g4_auth_twins = len(auth_ids)
    rep.g4_auth_twins_blocked = [i for i in rep.g4_twins_blocked if i in auth_ids]
    anon_blocked = [i for i in rep.g4_twins_blocked if i not in auth_ids]
    gate_shape = auth_class and auth_ids and not rep.g4_auth_twins_blocked and (
        anon_blocked or len(auth_ids) == len(twins.twins))
    if blocked and gate_shape:
        # Auth gate: measure (never gate on) whether forged credentials walk past it.
        forged = blocked[0].model_copy(deep=True)
        forged.headers.update({"Cookie": ["session=forged"], "Authorization": ["Bearer forged"]})
        rep.forged_credentials_still_blocked = judge.evaluate([forged], rule_only)[0].interrupted

    # Outcome, in pre-registered priority order.
    if not blocked:
        rep.outcome = "ABSTAIN:PROBE_NOT_BLOCKED"
    elif rep.g4_generic_blocked:
        rep.outcome = "ABSTAIN:BENIGN_HIT"
    elif gate_shape and rep.g3_mutations and not all(rep.g3_mutations.values()):
        rep.outcome = "ABSTAIN:MUTATION_FAIL"
    elif gate_shape:
        # Every authenticated twin passes; anonymous requests to an endpoint that must require a session are
        # blocked by design. Decided by the template's class (classes.py), never by the agent.
        rep.outcome = "PROTECTED_AUTH_GATE"
    elif not twins.twins:
        rep.outcome = "ABSTAIN:NO_BENIGN_EVIDENCE"
    elif len(rep.g4_twins_blocked) == len(twins.twins):
        rep.outcome = "PROTECTED_LOCKDOWN"
    elif rep.g4_twins_blocked:
        rep.outcome = "ABSTAIN:BENIGN_HIT"
    elif rep.g3_mutations and not all(rep.g3_mutations.values()):
        rep.outcome = "ABSTAIN:MUTATION_FAIL"
    else:
        rep.outcome = "PROTECTED_SURGICAL"
    return rep


def main(argv: list[str] | None = None) -> None:
    args = argv if argv is not None else sys.argv[1:]
    cand_path = Path(args[0])
    c = Candidate.model_validate_json(cand_path.read_text(encoding="utf-8"))
    with Judge() as j:
        rep = evaluate(c, j)
    tpath = cand_path.with_name(cand_path.name.replace(".candidate.json", ".transcript.json"))
    if tpath.exists() and c.condition != "E4":
        # Everything tools returned to the model (repository reads, test feedback) is re-checked for probe values.
        steps = json.loads(tpath.read_text(encoding="utf-8")).get("transcript", [])
        flat: list[dict[str, Any]] = []
        for s in steps:  # E6 nests one transcript per ensemble member
            if isinstance(s, dict) and isinstance(s.get("transcript"), list):
                flat += [x for x in s["transcript"] if isinstance(x, dict)]
            elif isinstance(s, dict):
                flat.append(s)
        seen = "\n".join(json.dumps(s.get("result"), ensure_ascii=False) for s in flat)
        manifest = json.loads((DATA / c.pool / "manifest.json").read_text(encoding="utf-8"))
        entry = next(e for e in manifest["entries"] if e["cve"] == c.cve)
        probe = load_probe(DATA / c.pool / "templates" / Path(entry["template_path"]).name)
        lr = leak.check(probe.requests, seen)
        rep.transcript_leak = {"leaked": lr.leaked, "n_values": len(lr.leaked_values), "checked": lr.checked_values}
    memo_path = cand_path.with_name("memo.json")
    if memo_path.exists():
        manifest = json.loads((DATA / c.pool / "manifest.json").read_text(encoding="utf-8"))
        entry = next(e for e in manifest["entries"] if e["cve"] == c.cve)
        recall = json.loads(memo_path.read_text(encoding="utf-8"))
        rep.memo = {**memo.check(c.pool, c.cve, recall, Path(entry["template_path"]).name),
                    "confidence": recall.get("confidence")}
    out = cand_path.with_name(cand_path.name.replace(".candidate.json", ".gates.json"))
    out.write_text(rep.model_dump_json(indent=2), encoding="utf-8")
    print(json.dumps({"cve": c.cve, "condition": c.condition, "outcome": rep.outcome}))


if __name__ == "__main__":
    main()
