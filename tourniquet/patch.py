"""`tourniquet patch <CVE>`: the product path for any fresh CVE, with or without a public exploit template.

1. Fetch the public advisory (GitHub Security Advisories + NVD) and the vendor fix diff; snapshot the vendor
   repository at the fix commit (read-only, scrubbed).
2. Run the frozen agent (v4.2, the configuration measured on held-out CVEs) to write a virtual patch.
3. Verify the final patch in Coraza without any exploit: the agent's own attacks and their 8 mutations must be
   blocked; its legitimate examples, tricky-but-legitimate values and generic anonymous traffic must pass.
4. Write a deployable patch for the `gate` proxy (or any Coraza / ModSecurity v3 deployment):

     patches/<CVE>/<CVE>.count.conf   pass,log - deploy first, watch what it would block
     patches/<CVE>/<CVE>.block.conf   deny     - flip after count mode shows no legitimate hits
     patches/<CVE>/report.json        rules in plain English, the agent's spec, verification, hashes

No exploit is needed. When a nuclei template for the CVE is published later, `refresh-live` replays it against the
frozen patch. Nothing ships when the agent abstains or the verification fails.
"""

from __future__ import annotations

import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import agent_v42, agent_v43
from .agent import DATA
from .judge_client import Judge, Profile
from .llm import make_client
from .mutations import mutate
from .rules import RuleIR, compile_patch, explain, rule_sha256
from .sources.fetch import Fetcher
from .sources.repo import snapshot
from .twins import GENERIC_BENIGN

ROOT = Path(__file__).resolve().parent.parent
AGENTS = {"v4.2": agent_v42, "v4.3": agent_v43}  # v4.2: best measured on CVEs it never saw
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def find_ghsa(f: Fetcher, cve: str) -> list[str]:
    """GitHub Security Advisory ids for a CVE (global advisory database)."""
    r = f._get(f"https://api.github.com/advisories?cve_id={cve}", accept="application/vnd.github+json")
    if r is None or r.status_code != 200:
        return []
    return [a["ghsa_id"] for a in r.json() if isinstance(a, dict) and a.get("ghsa_id")]


def fetch_inputs(cve: str, ghsa: list[str], fix_urls: list[str]) -> dict[str, Any]:
    f = Fetcher(DATA / "inputs")
    try:
        ids = ghsa or find_ghsa(f, cve)
        d = f.fetch_all(cve, ids, [], fix_urls)
    finally:
        f.close()
    adv = json.loads((d / "advisory.json").read_text(encoding="utf-8"))
    meta_path = d / "fix_meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    if meta.get("urls") and not (d / "repo_index.json").exists():
        try:
            snapshot(cve, meta["urls"])
        except Exception as e:  # noqa: BLE001 - the repository is optional context
            print(f"  repository snapshot unavailable: {e}", file=sys.stderr)
    return {"ghsa": ids, "advisory_sources": adv.get("sources", []), "advisory_chars": len(adv.get("text", "")),
            "fix_urls": meta.get("urls", []), "diff_chars": meta.get("chars", 0)}


def _own_examples(transcript: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for member in transcript:
        for s in member.get("transcript") or []:
            c = s.get("call") or {}
            if c.get("name") == "test_patch":
                out += list(((c.get("args") or {}).get(key) or [])[:6])
    return out


def _specs(transcript: list[dict[str, Any]]) -> list[dict[str, Any]]:
    specs = []
    for member in transcript:
        for s in member.get("transcript") or []:
            c = s.get("call") or {}
            if c.get("name") == "submit_patch" and s.get("result") == "final":
                specs.append({"member": member.get("member"), **((c.get("args") or {}).get("spec") or {})})
    return specs


def verify(rules: list[RuleIR], cve: str, attacks: list[dict[str, Any]], benign: list[dict[str, Any]],
           judge: Judge, wp_rest: bool = True) -> dict[str, Any]:
    """Exploit-free verification of the final patch in Coraza (rule only, no CRS)."""
    agent_v4 = agent_v43  # request builders and the tricky-value corpus are identical in v4.2 and v4.3
    prof = Profile(crs=False, rules=compile_patch(rules, cve, robust=True, wp_rest=wp_rest))
    a_reqs = [agent_v4._example(e, i, "attack") for i, e in enumerate(attacks)]
    b_reqs = [agent_v4._example(e, i, "benign") for i, e in enumerate(benign)]
    out: dict[str, Any] = {"attacks": len(a_reqs), "attacks_blocked": 0, "mutations": 0, "mutations_blocked": 0,
                           "benign": len(b_reqs), "benign_blocked": 0, "tricky_benign": 0, "tricky_benign_blocked": 0,
                           "generic_benign": len(GENERIC_BENIGN), "generic_benign_blocked": 0}
    if a_reqs:
        res = judge.evaluate(a_reqs, prof)
        out["attacks_blocked"] = sum(r.interrupted for r in res)
        for a, r in zip(a_reqs, res, strict=True):
            muts = list(mutate(a).values()) if r.interrupted else []
            if muts:
                out["mutations"] += len(muts)
                out["mutations_blocked"] += sum(x.interrupted for x in judge.evaluate(muts, prof))
    if b_reqs:
        res = judge.evaluate(b_reqs, prof)
        out["benign_blocked"] = sum(r.interrupted for r in res)
        tricky = [v for b in b_reqs for v in [agent_v4._with_values(b, x) for x in agent_v4.HARD_BENIGN]
                  if v is not None]
        out["tricky_benign"] = len(tricky)
        if tricky:
            out["tricky_benign_blocked"] = sum(r.interrupted for r in judge.evaluate(tricky, prof))
    out["generic_benign_blocked"] = sum(r.interrupted for r in judge.evaluate(GENERIC_BENIGN, prof))
    out["passed"] = bool(a_reqs) and out["attacks_blocked"] == len(a_reqs) and \
        out["mutations_blocked"] == out["mutations"] and not out["benign_blocked"] and \
        not out["tricky_benign_blocked"] and not out["generic_benign_blocked"]
    return out


def patch(cve: str, ghsa: list[str] | None = None, fix_urls: list[str] | None = None, model: str | None = None,
          out_dir: Path | None = None, agent_version: str = "v4.2") -> dict[str, Any]:
    cve = cve.strip().upper()
    if not _CVE.match(cve):
        raise ValueError(f"not a CVE id: {cve}")
    out_dir = (out_dir or ROOT / "patches") / cve
    print(f"[1/4] fetching the advisory and the fix for {cve}", file=sys.stderr, flush=True)
    inputs = fetch_inputs(cve, ghsa or [], fix_urls or [])
    if not inputs["advisory_chars"] and not inputs["diff_chars"]:
        raise RuntimeError(f"no public advisory or fix diff found for {cve}; pass --ghsa or --fix")
    agent_v4 = AGENTS[agent_version]
    wp = agent_version != "v4.2"  # the WordPress ?rest_route= form is a v4.3 compiler option
    client = make_client(model or agent_v4.DEFAULT_MODEL, cache_dir=DATA / "llm_cache")
    try:
        with Judge() as judge:
            print(f"[2/4] agent {agent_version} is writing the patch (advisory + fix diff + vendor code)",
                  file=sys.stderr, flush=True)
            p = agent_v4.propose(cve, client, judge)
            cfg = agent_v4.config_sha256(client.model, client.thinking_level)
            report: dict[str, Any] = {
                "cve": cve, "created_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "inputs": inputs,
                "agent": {"version": agent_version, "config_sha256": cfg, "model": p.model,
                          "served_models": p.served_models, "turns": p.turns, "tests_used": p.tests_used,
                          "tokens": p.tokens},
                "decision": p.decision, "abstain_reason": p.abstain_reason, "explanation": p.explanation,
                "spec": _specs(p.transcript)}
            if p.decision == "RULE":
                rules = [RuleIR.model_validate(r) for r in (p.ir or {}).get("rules", [])]
                print("[3/4] verifying the patch in Coraza (no exploit needed)", file=sys.stderr, flush=True)
                v = verify(rules, cve, _own_examples(p.transcript, "attack_examples"),
                           _own_examples(p.transcript, "benign_examples"), judge, wp_rest=wp)
                report["verification"] = v
                report["rules"] = [explain(r) for r in rules]
                if not v["passed"]:
                    report["decision"], report["abstain_reason"] = "ABSTAIN", "VERIFICATION_FAILED"
    finally:
        client.close()
    out_dir.mkdir(parents=True, exist_ok=True)
    print("[4/4] writing the patch", file=sys.stderr, flush=True)
    if report["decision"] == "RULE":
        for mode in ("count", "block"):
            text = compile_patch(rules, cve, mode, robust=True, wp_rest=wp)
            (out_dir / f"{cve}.{mode}.conf").write_text(text, encoding="utf-8")
            report[f"{mode}_sha256"] = rule_sha256(text)
    else:
        for mode in ("count", "block"):
            (out_dir / f"{cve}.{mode}.conf").unlink(missing_ok=True)
    (out_dir / "report.json").write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    return report


def summary(r: dict[str, Any], out_dir: Path) -> str:
    lines = [f"{r['cve']} · agent {r['agent']['version']} ({r['agent']['config_sha256'][:8]}) · "
             f"{r['agent']['turns']} turns"]
    if r["decision"] != "RULE":
        lines.append(f"  NO PATCH ({r['abstain_reason']}): {r['explanation']}")
        v = r.get("verification")
        if v:
            lines.append(f"  verification: attacks {v['attacks_blocked']}/{v['attacks']} · mutations "
                         f"{v['mutations_blocked']}/{v['mutations']} · legitimate blocked {v['benign_blocked']}"
                         f"+{v['tricky_benign_blocked']}+{v['generic_benign_blocked']}")
        return "\n".join(lines)
    v = r["verification"]
    lines += [f"  - {x}" for x in r["rules"]]
    lines.append(f"  verified in Coraza: attacks blocked {v['attacks_blocked']}/{v['attacks']} · mutations blocked "
                 f"{v['mutations_blocked']}/{v['mutations']} · legitimate requests passed "
                 f"{v['benign'] - v['benign_blocked']}/{v['benign']} · tricky legitimate values passed "
                 f"{v['tricky_benign'] - v['tricky_benign_blocked']}/{v['tricky_benign']} · generic traffic passed "
                 f"{v['generic_benign'] - v['generic_benign_blocked']}/{v['generic_benign']}")
    d = out_dir / r["cve"]
    lines += [f"  count mode: {d / (r['cve'] + '.count.conf')}",
              f"  block mode: {d / (r['cve'] + '.block.conf')}",
              "  deploy    : copy the count file into the gate's -patches directory (hot-reloaded); "
              "swap in the block file once the hit log shows only attacks"]
    return "\n".join(lines)
