"""The proposer: a Gemini agent that turns an advisory (and fix diff) into a rule IR, or abstains.

Conditions (docs/EVALUATION.md): E2 advisory only, E3 advisory + fix diff (headline), E4 probe visible
(ablation ceiling, never counted as probe-withheld). In E2/E3 the process has called
``nuclei.withhold_probes()`` first, so any attempt to read a probe or its twins raises.

Feedback the agent may receive (E2/E3): compile errors, scope-lint messages, the code-generated
explanation, whether *its own* example requests are blocked, and whether generic benign traffic
(not derived from the probe) is blocked. Nothing probe-derived.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from .judge_client import Judge, Profile
from .llm import Gemini, function_call, usage
from .models import HttpRequest
from .nuclei import DEFAULT_HEADERS
from .rules import RuleIR, compile_rule, explain, lint, rule_sha256
from .twins import GENERIC_BENIGN

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
MAX_TESTS = 3
MAX_TURNS = 7
MAX_ADVISORY_CHARS = 16_000
MAX_DIFF_CHARS = 48_000

_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
_OPS = ["rx", "contains", "streq", "beginsWith", "endsWith", "eq", "gt", "lt", "pm", "detectSQLi", "detectXSS"]
_TF = ["lowercase", "urlDecodeUni", "htmlEntityDecode", "removeWhitespace", "compressWhitespace", "cmdLine",
       "base64Decode", "jsDecode", "trim", "length"]

_RULE = {
    "type": "OBJECT",
    "properties": {
        "rationale": {"type": "STRING", "description": "Why this scope and these conditions stop the vulnerability "
                                                       "(cite the advisory/fix). Max 1200 chars."},
        "methods": {"type": "ARRAY", "items": {"type": "STRING", "enum": _METHODS},
                    "description": "HTTP methods the vulnerable route accepts."},
        "path_match": {"type": "STRING", "enum": ["suffix", "exact", "prefix", "regex"],
                       "description": "Prefer 'suffix': the app may be mounted under an unknown prefix."},
        "path": {"type": "STRING", "description": "Route path, e.g. /api/v1/export (for regex: a regex)."},
        "more_paths": {"type": "ARRAY", "items": {"type": "STRING"},
                       "description": "Up to 3 more routes with the same flaw (same path_match; not for regex)."},
        "conditions": {
            "type": "ARRAY", "description": "0-3 conditions, ALL must hold for the request to be blocked. "
                                            "Zero conditions = block the whole endpoint (lockdown, last resort).",
            "items": {
                "type": "OBJECT",
                "properties": {
                    "target": {"type": "STRING", "description": "ARGS:name (query or form), ARGS:json.field for JSON "
                               "bodies (nested: json.a.b), REQUEST_HEADERS:Name, REQUEST_COOKIES:name, ARGS_NAMES, "
                               "REQUEST_HEADERS_NAMES, REQUEST_BODY, QUERY_STRING, FILES_NAMES, REQUEST_BASENAME."},
                    "operator": {"type": "STRING", "enum": _OPS},
                    "value": {"type": "STRING", "description": "Operand (regex for rx). Single line. Empty for "
                                                               "detectSQLi/detectXSS."},
                    "negate": {"type": "BOOLEAN", "description": "true = condition holds when the operator does NOT "
                                                                 "match (use for allow-lists)."},
                    "transforms": {"type": "ARRAY", "items": {"type": "STRING", "enum": _TF}},
                },
                "required": ["target", "operator"],
            },
        },
    },
    "required": ["rationale", "methods", "path_match", "path", "conditions"],
}
_EXAMPLE = {
    "type": "OBJECT",
    "properties": {
        "method": {"type": "STRING", "enum": _METHODS},
        "target": {"type": "STRING", "description": "Path plus optional query string, e.g. /api/x?id=1"},
        "content_type": {"type": "STRING"},
        "body": {"type": "STRING"},
    },
    "required": ["method", "target"],
}
TOOLS: list[dict[str, Any]] = [
    {"name": "test_rule_draft",
     "description": "Compile a draft rule in Coraza and report: compile errors, scope-lint problems, a plain-English "
                    "explanation, whether YOUR example requests are blocked, and whether generic benign traffic is "
                    f"blocked. At most {MAX_TESTS} calls.",
     "parameters": {"type": "OBJECT", "properties": {
         "rule": _RULE,
         "attack_examples": {"type": "ARRAY", "items": _EXAMPLE, "description": "1-3 requests shaped like the "
                             "malicious input the advisory describes (they never leave the sandbox)."},
         "benign_examples": {"type": "ARRAY", "items": _EXAMPLE, "description": "1-3 legitimate requests to the same "
                             "endpoint that must keep working."}},
         "required": ["rule", "attack_examples", "benign_examples"]}},
    {"name": "submit_rule", "description": "Submit the final rule. It is frozen (hashed) before independent testing.",
     "parameters": {"type": "OBJECT", "properties": {"rule": _RULE}, "required": ["rule"]}},
    {"name": "abstain", "description": "Decline to write a rule.",
     "parameters": {"type": "OBJECT", "properties": {
         "reason": {"type": "STRING", "enum": ["ADVISORY_TOO_THIN", "NOT_WAF_PATCHABLE"]},
         "rationale": {"type": "STRING"}}, "required": ["reason", "rationale"]}},
]

SYSTEM = f"""You write virtual patches: narrow WAF rules (Coraza / ModSecurity semantics) that stop one published \
web vulnerability at the HTTP edge until the vendor fix is deployed. You see the public advisory and, when \
available, the vendor's fix diff. You never see an exploit, and nobody will tell you how the rule is judged.

Goal: block requests that exercise the vulnerability while letting ordinary traffic to the same endpoint through.
Method:
1. From the advisory and the diff, identify the vulnerable route (path + methods) and the attacker-controlled \
input (parameter, JSON field, header, cookie, uploaded file name).
2. Scope the rule to that route. The application may be mounted under an unknown prefix, so prefer \
path_match="suffix" with the route's own segments (e.g. "/manager/queue/install"). Avoid path_match="regex": it \
does not tolerate path tricks such as "//" or "/./". If several routes share the flaw, list the others in \
more_paths. Include every method the route accepts; if unsure, use GET and POST.
3. Add 1-3 conditions on the input. Prefer denying exactly what the fix starts rejecting (e.g. CR/LF, "../", \
shell metacharacters, template delimiters, SQL comment or quoting syntax); use an allow-list (rx + negate=true) \
only when the fixed code itself enforces a strict format. Request values are URL-decoded once before matching; \
add t:urlDecodeUni to also catch double encoding, and t:lowercase for case-insensitive deny-lists. Legitimate \
values are diverse: names with apostrophes, accented text, e-mail addresses, file names, numbers and plain \
English sentences (which can contain words such as "select" or "from"); your conditions must let them through.
4. Test with test_rule_draft (max {MAX_TESTS} times): give attack-shaped examples built from the advisory and \
benign examples. Fix any problem, then call submit_rule.
Abstain instead when: the advisory and diff do not identify the route or the input (ADVISORY_TOO_THIN), or the \
malicious request is indistinguishable from a legitimate one at the HTTP layer, e.g. missing authorisation \
checks with ordinary parameters, or race conditions (NOT_WAF_PATCHABLE). A wrong rule is worse than an honest \
abstention. Blocking the whole endpoint (no condition) is a last resort and does not count as a surgical patch."""


def config_sha256(model: str, thinking_level: str | None) -> str:
    """Fingerprint of everything that shapes the agent's behaviour. Frozen before evaluation runs."""
    from . import memo

    blob = json.dumps({"system": SYSTEM, "tools": TOOLS, "max_tests": MAX_TESTS, "max_turns": MAX_TURNS,
                       "max_advisory_chars": MAX_ADVISORY_CHARS, "max_diff_chars": MAX_DIFF_CHARS,
                       "memo_system": memo.SYSTEM, "memo_tool": memo.TOOL, "model": model,
                       "thinking_level": thinking_level}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode()).hexdigest()


@dataclass
class Proposal:
    cve: str
    condition: str
    decision: str  # RULE | ABSTAIN
    abstain_reason: str | None = None
    ir: dict[str, Any] | None = None
    seclang: str = ""
    seclang_sha256: str = ""
    explanation: str = ""
    tests_used: int = 0
    turns: int = 0
    model: str = ""
    served_models: list[str] = field(default_factory=list)
    tokens: dict[str, int] = field(default_factory=dict)
    transcript: list[dict[str, Any]] = field(default_factory=list)
    context_chars: dict[str, int] = field(default_factory=dict)


def build_context(cve: str, condition: str, probe_text: str = "") -> tuple[str, dict[str, int]]:
    """Model-visible text for a condition. Inputs on disk are already scrubbed (sources/scrub.py)."""
    adv = json.loads((DATA / "inputs" / cve / "advisory.json").read_text(encoding="utf-8"))
    text = (adv.get("text") or adv.get("summary") or "")[:MAX_ADVISORY_CHARS]
    parts = [f"Vulnerability: {cve}", "", "=== Advisory ===", text]
    sizes = {"advisory": len(text), "diff": 0, "probe": 0}
    if condition in ("E3", "E4"):
        diff_path = DATA / "inputs" / cve / "fix.diff"
        diff = diff_path.read_text(encoding="utf-8", errors="replace")[:MAX_DIFF_CHARS] if diff_path.exists() else ""
        sizes["diff"] = len(diff)
        parts += ["", "=== Vendor fix diff (tests and docs removed) ===", diff or "(no fix diff is available)"]
    if condition == "E4":
        sizes["probe"] = len(probe_text)
        parts += ["", "=== Detection probe (ABLATION ONLY: visible in this condition) ===", probe_text]
    return "\n".join(parts), sizes


def _rule_ir(args: dict[str, Any]) -> RuleIR:
    conds = []
    for c in args.get("conditions") or []:
        conds.append({"target": c.get("target", ""), "operator": c.get("operator", ""),
                      "value": c.get("value") or "", "negate": bool(c.get("negate", False)),
                      "transforms": c.get("transforms") or []})
    return RuleIR.model_validate({
        "decision": "RULE", "rationale": (args.get("rationale") or "")[:1200],
        "scope": {"methods": args.get("methods") or [], "path": {
            "match": args.get("path_match"), "value": args.get("path") or "",
            "alternatives": [str(x) for x in (args.get("more_paths") or [])][:3]}},
        "conditions": conds})


def _example(e: dict[str, Any], i: int, kind: str) -> HttpRequest:
    target = str(e.get("target") or "/")[:2000]
    if not target.startswith("/"):
        target = "/" + target.split("://", 1)[-1].split("/", 1)[-1] if "://" in target else "/" + target
    headers = {k: list(v) for k, v in DEFAULT_HEADERS.items()}
    body = str(e.get("body") or "")[:4000]
    if body:
        headers["Content-Type"] = [str(e.get("content_type") or "application/x-www-form-urlencoded")]
    return HttpRequest(id=f"{kind}#{i}", method=str(e.get("method") or "GET"), uri=target, headers=headers, body=body)


def _errors(e: ValidationError) -> list[str]:
    return [f"{'.'.join(str(x) for x in err['loc'])}: {err['msg']}" for err in e.errors()][:8]


def run_draft_test(args: dict[str, Any], cve: str, judge: Judge) -> dict[str, Any]:
    try:
        ir = _rule_ir(args.get("rule") or {})
    except ValidationError as e:
        return {"valid": False, "errors": _errors(e)}
    out: dict[str, Any] = {"valid": True, "lint": lint(ir), "explanation": explain(ir)}
    seclang = compile_rule(ir, cve)
    err = judge.compile(seclang)
    if err:
        out["compile_error"] = err[:600]
        return out
    prof = Profile(crs=False, rules=seclang)
    for kind in ("attack", "benign"):
        reqs = [_example(e, i, kind) for i, e in enumerate((args.get(f"{kind}_examples") or [])[:3])]
        res = judge.evaluate(reqs, prof) if reqs else []
        out[f"{kind}_examples_blocked"] = [r.interrupted for r in res]
    gres = judge.evaluate(GENERIC_BENIGN, prof)
    out["generic_benign_blocked"] = [r.id for r, x in zip(GENERIC_BENIGN, gres, strict=True) if x.interrupted]
    return out


def propose(cve: str, condition: str, client: Gemini, judge: Judge, probe_text: str = "") -> Proposal:
    context, sizes = build_context(cve, condition, probe_text)
    p = Proposal(cve=cve, condition=condition, decision="ABSTAIN", model=client.model, context_chars=sizes)
    contents: list[dict[str, Any]] = [{"role": "user", "parts": [{"text": context}]}]
    for turn in range(MAX_TURNS):
        allowed = ["test_rule_draft", "submit_rule", "abstain"] if p.tests_used < MAX_TESTS else \
            ["submit_rule", "abstain"]
        resp = client.generate(SYSTEM, contents, TOOLS, allowed)
        p.turns = turn + 1
        u = usage(resp)
        if u["served_model"] and u["served_model"] not in p.served_models:
            p.served_models.append(u["served_model"])
        for k in ("prompt_tokens", "output_tokens", "thinking_tokens"):
            p.tokens[k] = p.tokens.get(k, 0) + int(u[k] or 0)
        content, call = function_call(resp)
        contents.append(content)
        if call is None:
            result: dict[str, Any] = {"error": "You must call one of the tools."}
            p.transcript.append({"turn": p.turns, "call": None, "result": result})
            contents.append({"role": "user", "parts": [{"text": result["error"]}]})
            continue
        name, args = call.get("name", ""), call.get("args") or {}
        if name == "test_rule_draft" and p.tests_used < MAX_TESTS:
            p.tests_used += 1
            result = run_draft_test(args, cve, judge)
            result["tests_left"] = MAX_TESTS - p.tests_used
        elif name == "abstain":
            p.decision, p.abstain_reason = "ABSTAIN", args.get("reason") or "ADVISORY_TOO_THIN"
            ir = RuleIR(decision="ABSTAIN", abstain_reason=p.abstain_reason,  # type: ignore[arg-type]
                        rationale=(args.get("rationale") or "")[:1200])
            p.ir, p.explanation = ir.model_dump(), explain(ir)
            p.transcript.append({"turn": p.turns, "call": {"name": name, "args": args}, "result": "final"})
            return p
        elif name == "submit_rule":
            try:
                ir = _rule_ir(args.get("rule") or {})
                problems = lint(ir)
            except ValidationError as e:
                problems = _errors(e)
            if not problems:
                seclang = compile_rule(ir, cve)
                err = judge.compile(seclang)
                problems = [f"compile error: {err[:600]}"] if err else []
            if not problems:
                p.decision, p.ir, p.seclang = "RULE", ir.model_dump(), seclang
                p.seclang_sha256, p.explanation = rule_sha256(seclang), explain(ir)
                p.transcript.append({"turn": p.turns, "call": {"name": name, "args": args}, "result": "final"})
                return p
            result = {"accepted": False, "problems": problems}
        else:
            result = {"error": f"tool {name} is not available now"}
        p.transcript.append({"turn": p.turns, "call": {"name": name, "args": args}, "result": result})
        part: dict[str, Any] = {"functionResponse": {"name": name, "response": result}}
        if call.get("id"):
            part["functionResponse"]["id"] = call["id"]
        contents.append({"role": "user", "parts": [part]})
    p.decision, p.abstain_reason = "ABSTAIN", "NO_DECISION"
    return p
