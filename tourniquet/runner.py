"""Drive one condition over the rows that reach the agent: propose -> freeze (SHA-256) -> evaluate.

Proposal happens in this process with probes withheld (except E4). Evaluation happens in a separate
process (``python -m tourniquet.evaluator``) that reads the frozen candidate file and nothing else from us.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from . import agent, agent_v3, agent_v4, agent_v42, agent_v43, agent_v44, heuristic, memo
from .classes import is_auth_class, template_info
from .evaluator import Candidate
from .judge_client import Judge
from .ledger import build
from .llm import Client, Gemini, make_client
from .nuclei import load_probe, withhold_probes
from .rules import compile_rule, explain, rule_sha256
from .sources.repo import snapshot

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
CONDITIONS = ("E1", "E2", "E3", "E4", "E5", "E6", "E7", "E8", "E9")
V4_FAMILY = ("E6", "E7", "E8", "E9")  # twins v3, auth-class rows, leak rows skipped
DEFAULT_MODEL = {"E5": agent_v3.DEFAULT_MODEL, "E8": agent_v43.DEFAULT_MODEL, "E9": agent_v44.DEFAULT_MODEL}
HEADLINE = "E3"


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def agent_rows(pool: str, condition: str = "E3") -> list[dict[str, Any]]:
    """Rows that reach the agent. From E6 on, bare-request probes of the authentication class (template metadata,
    classes.py) also reach it: an auth gate can block a request whose only 'input' is missing credentials."""
    led = build(DATA, pool)
    out = []
    for r in led["rows"]:
        if r["unsupported"] or (r["baseline"] or {}).get("pl1") is True or (r["baseline"] or {}).get("pl1") is None:
            continue
        if r["kind"] == "NO_INPUT":
            tpl = DATA / pool / "templates" / Path(r["template_path"]).name
            if condition not in V4_FAMILY or not is_auth_class(*template_info(tpl)):
                continue
        out.append(r)
    return out


def _probe_text(pool: str, row: dict[str, Any]) -> str:
    probe = load_probe(DATA / pool / "templates" / Path(row["template_path"]).name)
    out = []
    for r in probe.requests:
        hdrs = "\n".join(f"{k}: {v}" for k, vs in r.headers.items() for v in vs)
        out.append(f"{r.method} {r.uri} HTTP/1.1\n{hdrs}\n\n{r.body}".rstrip())
    return "\n\n".join(out)


def _propose(pool: str, row: dict[str, Any], condition: str, client: Client | None,
             judge: Judge) -> agent.Proposal:
    cve = row["cve"]
    if condition == "E1":
        diff_path = DATA / "inputs" / cve / "fix.diff"
        ir = heuristic.propose(diff_path.read_text(encoding="utf-8", errors="replace") if diff_path.exists() else "")
        p = agent.Proposal(cve=cve, condition=condition, decision=ir.decision, abstain_reason=ir.abstain_reason,
                           ir=ir.model_dump(), explanation=explain(ir), model="none (E1 heuristic)")
        if ir.decision == "RULE":
            p.seclang = compile_rule(ir, cve)
            p.seclang_sha256 = rule_sha256(p.seclang)
        return p
    assert client is not None
    if condition in ("E5", "E6", "E7", "E8", "E9"):
        if not (DATA / "inputs" / cve / "repo_index.json").exists():
            fixm = json.loads((DATA / "inputs" / cve / "fix_meta.json").read_text(encoding="utf-8"))
            snapshot(cve, fixm.get("urls", []))
        if condition == "E9":
            return agent_v44.propose(cve, client, judge, condition)
        if condition == "E8":
            return agent_v43.propose(cve, client, judge, condition)
        client = cast(Gemini, client)  # frozen agents v3-v4.2 were run on Gemini only
        if condition == "E7":
            return agent_v42.propose(cve, client, judge, condition)
        if condition == "E6":
            return agent_v4.propose(cve, client, judge, condition)
        return agent_v3.propose(cve, client, judge, condition)
    probe_text = _probe_text(pool, row) if condition == "E4" else ""
    return agent.propose(cve, condition, cast(Gemini, client), judge, probe_text)


def run(pool: str, condition: str, model: str | None, cves: list[str] | None = None, limit: int | None = None,
        force: bool = False) -> list[dict[str, Any]]:
    if condition not in CONDITIONS:
        raise ValueError(f"unknown condition {condition}")
    model = model or DEFAULT_MODEL.get(condition, "gemini-3.5-flash-lite")
    rows = agent_rows(pool, condition)  # selection reads manifest/baseline and template info, never requests
    if condition != "E4":
        withhold_probes()
    if cves:
        rows = [r for r in rows if r["cve"] in cves]
    if limit:
        rows = rows[:limit]
    runs = DATA / pool / "runs"
    leaks = {r["cve"]: r for r in json.loads((DATA / pool / "leaks.json").read_text(encoding="utf-8"))["rows"]}
    client = make_client(model, cache_dir=DATA / "llm_cache") if condition != "E1" else None
    if client is None:
        cfg = "E1-heuristic"
    elif condition == "E5":
        cfg = agent_v3.config_sha256(model, client.thinking_level)
    elif condition == "E6":
        cfg = agent_v4.config_sha256(model, client.thinking_level)
    elif condition == "E7":
        cfg = agent_v42.config_sha256(model, client.thinking_level)
    elif condition == "E8":
        cfg = agent_v43.config_sha256(model, client.thinking_level)
    elif condition == "E9":
        cfg = agent_v44.config_sha256(model, client.thinking_level)
    else:
        cfg = agent.config_sha256(model, client.thinking_level)
    summaries = []
    try:
        with Judge() as judge:
            for row in rows:
                cve = row["cve"]
                cdir = runs / cve
                cand_path = cdir / f"{condition}.candidate.json"
                if cand_path.exists() and not force:
                    continue
                if condition in V4_FAMILY and ((leaks.get(cve) or {}).get("advisory_plus_fix") or {}).get("leaked"):
                    # Never counted as probe-withheld anyway; skipped to fit the 500 requests/day free tier.
                    print(json.dumps({"cve": cve, "condition": condition, "skipped": "leak-flagged inputs"}),
                          flush=True)
                    continue
                cdir.mkdir(parents=True, exist_ok=True)
                memo_path = cdir / "memo.json"
                if client is not None and not memo_path.exists():  # memorization control, asked once per row
                    memo_path.write_text(json.dumps(memo.ask(cve, client), indent=1, ensure_ascii=False),
                                         encoding="utf-8")
                p = _propose(pool, row, condition, client, judge)
                cand = Candidate(pool=pool, cve=cve, condition=condition, decision=p.decision,
                                 abstain_reason=p.abstain_reason, ir=p.ir, seclang=p.seclang,
                                 seclang_sha256=p.seclang_sha256, explanation=p.explanation,
                                 twins_version={"E6": 3, "E7": 4, "E8": 4, "E9": 4}.get(condition, 2))
                cand_path.write_text(cand.model_dump_json(indent=2), encoding="utf-8")
                frozen_at = _now()
                with (runs / "freeze.log").open("a", encoding="utf-8") as f:
                    f.write(f"{frozen_at}\t{cve}\t{condition}\t{p.decision}\t{p.seclang_sha256 or '-'}\n")
                (cdir / f"{condition}.transcript.json").write_text(json.dumps({
                    "cve": cve, "condition": condition, "model": p.model, "served_models": p.served_models,
                    "tokens": p.tokens, "turns": p.turns, "tests_used": p.tests_used,
                    "context_chars": p.context_chars, "transcript": p.transcript}, indent=1, ensure_ascii=False),
                    encoding="utf-8")
                # Separate process: the evaluator is the only code that loads the probe next to the rule.
                proc = subprocess.run([sys.executable, "-m", "tourniquet.evaluator", str(cand_path)], cwd=ROOT,
                                      capture_output=True, text=True, timeout=600)
                if proc.returncode != 0:
                    raise RuntimeError(f"evaluator failed for {cve}: {proc.stderr[-800:]}")
                gates = json.loads((cdir / f"{condition}.gates.json").read_text(encoding="utf-8"))
                lk = leaks.get(cve, {})
                leak_key = {"E2": "advisory_only", "E3": "advisory_plus_fix"}.get(condition)
                leak_key = "advisory_plus_fix" if condition in ("E5", "E6", "E7", "E8", "E9") else leak_key
                withheld = condition in ("E1", "E2", "E3", "E5", "E6", "E7", "E8", "E9") and not (
                    leak_key and (lk.get(leak_key) or {}).get("leaked")) and not (
                    (gates.get("transcript_leak") or {}).get("leaked"))
                s = {
                    "outcome": gates["outcome"], "decision": p.decision, "abstain_reason": p.abstain_reason,
                    "explanation": p.explanation, "seclang": p.seclang, "seclang_sha256": p.seclang_sha256,
                    "frozen_at": frozen_at,
                    "probe_withheld": withheld, "model": p.model, "served_models": p.served_models,
                    "turns": p.turns, "tests_used": p.tests_used, "tokens": p.tokens, "agent_config": cfg,
                    "gates": {
                        "probe_blocked": f"{len(gates['g2_blocked'])}/{gates['g2_probe_requests']}",
                        "mutations": gates["g3_mutations"],
                        "twins_blocked": f"{len(gates['g4_twins_blocked'])}/{gates['g4_twins']}",
                        "latency_us": gates["g5_latency_us"], "crs_interference": gates["g5_crs_interference"],
                        "auth_twins_blocked": f"{len(gates.get('g4_auth_twins_blocked') or [])}/"
                                              f"{gates.get('g4_auth_twins', 0)}",
                        "forged_credentials_still_blocked": gates.get("forged_credentials_still_blocked"),
                    },
                    "memorization": gates.get("memo") or None,
                }
                rpath = runs / f"{cve}.json"
                rec = json.loads(rpath.read_text(encoding="utf-8")) if rpath.exists() else {"cve": cve,
                                                                                           "conditions": {}}
                rec["conditions"][condition] = s
                if HEADLINE in rec["conditions"]:
                    rec["outcome"] = rec["conditions"][HEADLINE]["outcome"]
                rpath.write_text(json.dumps(rec, indent=1, ensure_ascii=False), encoding="utf-8")
                summaries.append({"cve": cve, "condition": condition, "outcome": gates["outcome"],
                                  "explanation": p.explanation})
                print(json.dumps(summaries[-1], ensure_ascii=False), flush=True)
    finally:
        if client:
            client.close()
    return summaries


def reevaluate(pool: str, cve: str, condition: str) -> str:
    """Re-run only the evaluator on an existing frozen candidate (no model call) and refresh its run record.

    For evaluator fixes on development data; the candidate file and its hash are not touched.
    """
    cdir = DATA / pool / "runs" / cve
    cand_path = cdir / f"{condition}.candidate.json"
    proc = subprocess.run([sys.executable, "-m", "tourniquet.evaluator", str(cand_path)], cwd=ROOT,
                          capture_output=True, text=True, timeout=600)
    if proc.returncode != 0:
        raise RuntimeError(f"evaluator failed for {cve}: {proc.stderr[-800:]}")
    gates = json.loads((cdir / f"{condition}.gates.json").read_text(encoding="utf-8"))
    rpath = DATA / pool / "runs" / f"{cve}.json"
    rec = json.loads(rpath.read_text(encoding="utf-8"))
    s = rec["conditions"][condition]
    s["outcome"] = gates["outcome"]
    s["gates"].update({
        "probe_blocked": f"{len(gates['g2_blocked'])}/{gates['g2_probe_requests']}",
        "mutations": gates["g3_mutations"],
        "twins_blocked": f"{len(gates['g4_twins_blocked'])}/{gates['g4_twins']}",
        "latency_us": gates["g5_latency_us"], "crs_interference": gates["g5_crs_interference"]})
    if "g4_auth_twins" in gates:
        s["gates"]["auth_twins_blocked"] = f"{len(gates['g4_auth_twins_blocked'])}/{gates['g4_auth_twins']}"
        s["gates"]["forged_credentials_still_blocked"] = gates.get("forged_credentials_still_blocked")
    s["reevaluated_at"] = _now()
    rpath.write_text(json.dumps(rec, indent=1, ensure_ascii=False), encoding="utf-8")
    return str(gates["outcome"])
