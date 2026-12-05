"""Agent v4.4 (condition E9): agent v4.3 with a four-member ensemble and two merge rules, written from the pool-F
post-mortem (pool F is development data since pool G was frozen; docs/EVALUATION.md).

- Ensemble: four members instead of two - advisory + diff and + repository, each at two sampling temperatures
  (0.2 and 0.7). The free NIM endpoint has no daily cap, so recall is bought with more drafts; precision is kept by
  v4.3's deterministic merge filters (benign regression, self-twins, gate conflicts, pre-login gates).
- Collateral gates: when no member's spec calls the flaw missing authentication and the union holds a conditioned
  rule on the attacker input, auth gates are dropped (on pool F, an SSRF fixed by input checks shipped with an
  extra gate that blocked anonymous legitimate requests).
- Lockdowns to gates: an unconditional route rule whose members say the fix adds an authentication or permission
  check becomes a CREDENTIALS-absent gate (logged-in users keep the route).
Everything else - prompts, tools, compiler, self-checks - is agent v4.3 unchanged (imported, not copied).
"""

from __future__ import annotations

import copy
import hashlib
import json
from typing import Any

from . import agent_v43 as v43
from .agent import Proposal
from .judge_client import Judge
from .llm import Client
from .rules import Condition, RuleIR, compile_patch, explain, rule_sha256

VERSION = "v4.4"
DEFAULT_MODEL = v43.DEFAULT_MODEL
MEMBERS: list[tuple[str, bool, float]] = [("no_repo", False, 0.2), ("repo", True, 0.2), ("no_repo_t07", False, 0.7),
                                          ("repo_t07", True, 0.7)]
_AUTH_KINDS = {"adds_authentication", "adds_permission_or_ownership_check"}


def config_sha256(model: str, thinking_level: str | None) -> str:
    blob = json.dumps({"version": VERSION, "base": v43.config_sha256(model, thinking_level),
                       "members": MEMBERS, "merge": ["collateral_gates", "lockdown_to_gate"]}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


def _final_specs(transcripts: list[list[dict[str, Any]]]) -> list[dict[str, Any]]:
    out = []
    for t in transcripts:
        subs = v43._member_calls(t, "submit_patch")
        if subs:
            out.append(subs[-1].get("spec") or {})
    return out


def collateral_gates_and_lockdowns(rules: list[RuleIR], specs: list[dict[str, Any]]) -> list[RuleIR]:
    classes = {str(s.get("vuln_class") or "") for s in specs}
    kinds = {str(s.get("fix_kind") or "") for s in specs}
    has_input_rule = any(ir.conditions and not v43._is_gate(ir) for ir in rules)
    out = []
    for ir in rules:
        if v43._is_gate(ir) and "missing_authentication" not in classes and has_input_rule:
            continue
        if not ir.conditions and ir.scope is not None and ir.scope.path.match != "any" and kinds & _AUTH_KINDS:
            ir = ir.model_copy(update={"conditions": [Condition(target="CREDENTIALS", operator="absent")]})
        out.append(ir)
    return out


def _member_client(client: Client, temperature: float) -> Client:
    if not hasattr(client, "temperature"):
        return client  # Gemini client: one sampling setting
    c = copy.copy(client)
    c.temperature = temperature
    return c


def propose(cve: str, client: Client, judge: Judge, condition: str = "E9") -> Proposal:
    members = [(name, *v43.propose_member(cve, _member_client(client, t), judge, use_repo=repo))
               for name, repo, t in MEMBERS]
    rules: list[RuleIR] = []
    seen: set[str] = set()
    for _, _, irs in members:
        for ir in irs:
            key = ir.model_dump_json(exclude={"rationale"})
            if key not in seen:
                seen.add(key)
                rules.append(ir)
    transcripts = [m.transcript for _, m, _ in members]
    benign = [b for t in transcripts for b in v43._benign_examples(t)]
    submitted = len(rules)
    rules = v43.drop_subsumed_lockdowns(rules)
    rules = collateral_gates_and_lockdowns(rules, _final_specs(transcripts))
    conflicts = set(v43.gate_conflicts(rules, cve, judge))
    rules = [ir for i, ir in enumerate(rules) if i not in conflicts]
    rules = v43.benign_regression(rules, cve, benign, judge)
    rules = v43.self_twin_regression(rules, cve, transcripts, judge)
    rules = [ir for ir in rules if not (v43._is_gate(ir) and ir.scope is not None
                                        and any(v43._PRELOGIN.search(v) for v in ir.scope.path.all_values()))]
    first = members[0][1]
    p = Proposal(cve=cve, condition=condition, decision="ABSTAIN", model=client.model,
                 context_chars={"members": len(members), **first.context_chars})
    for _, m, _ in members:
        p.turns += m.turns
        p.tests_used += m.tests_used
        p.served_models = sorted(set(p.served_models) | set(m.served_models))
        for k, v in m.tokens.items():
            p.tokens[k] = p.tokens.get(k, 0) + v
    p.transcript = [{"member": name, "transcript": m.transcript} for name, m, _ in members]
    p.transcript.append({"merge": {"rules_submitted": submitted, "rules_kept": len(rules)}})
    if rules:
        p.decision = "RULE"
        p.ir = {"decision": "RULE", "rules": [r.model_dump() for r in rules]}
        p.seclang = compile_patch(rules, cve, robust=True, wp_rest=True)
        p.seclang_sha256 = rule_sha256(p.seclang)
        p.explanation = " OR ".join(explain(r).rstrip(".") for r in rules) + "."
    elif submitted:
        p.abstain_reason = "BENIGN_SELF_CHECK"
    else:
        reasons = [m.abstain_reason for _, m, _ in members]
        p.abstain_reason = "NOT_WAF_PATCHABLE" if "NOT_WAF_PATCHABLE" in reasons else (reasons[0] or "NO_DECISION")
    if not rules:  # same wording as agent v4.3
        ir = RuleIR(decision="ABSTAIN", abstain_reason=(p.abstain_reason if p.abstain_reason in  # type: ignore[arg-type]
                    ("ADVISORY_TOO_THIN", "NOT_WAF_PATCHABLE") else "ADVISORY_TOO_THIN"))
        p.ir, p.explanation = ir.model_dump(), explain(ir)
        if p.abstain_reason == "BENIGN_SELF_CHECK":
            p.explanation = "No patch: every submitted rule blocked legitimate values in the agent's own benign check."
    return p
