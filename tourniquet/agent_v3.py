"""Agent v3 (condition E5): agent v2 plus read-only access to the vendor repository at the fix commit.

Designed after the post-hoc analysis of the v2 kill test (wrong routes, wrong parameter names, a SecLang
absent-field trap). v2 (``agent.py``) is left byte-identical so its frozen hash stays valid.
Probe-withheld like E3: the repository snapshot excludes tests, fixtures, examples and docs, and the evaluator
re-checks the whole transcript for probe values after the fact.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from typing import Any

from pydantic import ValidationError

from .agent import _EXAMPLE, _RULE, Proposal, _errors, _rule_ir, build_context, run_draft_test
from .judge_client import Judge
from .llm import Gemini, function_call, usage
from .rules import RuleIR, compile_rule, explain, lint, rule_sha256, warnings
from .sources.repo import Repo

VERSION = "v3"
DEFAULT_MODEL = "gemini-3.5-flash-lite"  # same model as v2: the A/B isolates the tools
MAX_TESTS = 3
MAX_REPO_CALLS = 14
MAX_TURNS = 20

_RULE_V3: dict[str, Any] = copy.deepcopy(_RULE)
_props = _RULE_V3["properties"]
_props["path_match"]["enum"] = ["route", "suffix", "exact", "prefix", "regex", "any"]
_props["path_match"]["description"] = ("'route': the route's segments anywhere in the path, sub-paths included "
                                       "(use for routes with path parameters or sub-resources); 'suffix': the "
                                       "path ends with the route; 'any': every path, only for attacks carried by "
                                       "a specific non-standard request header; avoid 'regex'.")
_cond = _props["conditions"]["items"]["properties"]
_cond["operator"]["enum"] = _cond["operator"]["enum"] + ["present", "absent"]
_cond["operator"]["description"] = ("'present'/'absent' test whether a named field (REQUEST_HEADERS:Name, "
                                    "REQUEST_COOKIES:name, ARGS:name) exists; they need no value.")

REPO_TOOLS: list[dict[str, Any]] = [
    {"name": "list_files", "description": "List source files of the vendor repository at the fixed commit whose path "
                                          "contains a substring (tests and docs were removed).",
     "parameters": {"type": "OBJECT", "properties": {"contains": {"type": "STRING"}}, "required": ["contains"]}},
    {"name": "grep", "description": "Case-insensitive regex search over the repository snapshot; returns up to 30 "
                                    "'path:line: text' hits. Use it to find route registrations and parameter reads.",
     "parameters": {"type": "OBJECT", "properties": {
         "pattern": {"type": "STRING"},
         "path_contains": {"type": "STRING", "description": "Optional filter on file paths."}},
         "required": ["pattern"]}},
    {"name": "read_file", "description": "Read up to 120 lines of one file of the snapshot.",
     "parameters": {"type": "OBJECT", "properties": {
         "path": {"type": "STRING"}, "start_line": {"type": "INTEGER"}, "n_lines": {"type": "INTEGER"}},
         "required": ["path"]}},
]
CORE_TOOLS: list[dict[str, Any]] = [
    {"name": "test_rule_draft",
     "description": "Compile a draft rule in Coraza and report: compile errors, scope-lint problems, SecLang "
                    "warnings, a plain-English explanation, whether YOUR example requests are blocked, and whether "
                    f"generic benign traffic is blocked. At most {MAX_TESTS} calls.",
     "parameters": {"type": "OBJECT", "properties": {
         "rule": _RULE_V3,
         "attack_examples": {"type": "ARRAY", "items": _EXAMPLE, "description": "1-3 requests shaped like the "
                             "malicious input the advisory describes (they never leave the sandbox)."},
         "benign_examples": {"type": "ARRAY", "items": _EXAMPLE, "description": "1-3 legitimate requests to the same "
                             "endpoint that must keep working."}},
         "required": ["rule", "attack_examples", "benign_examples"]}},
    {"name": "submit_rule", "description": "Submit the final rule. It is frozen (hashed) before independent testing.",
     "parameters": {"type": "OBJECT", "properties": {"rule": _RULE_V3}, "required": ["rule"]}},
    {"name": "abstain", "description": "Decline to write a rule.",
     "parameters": {"type": "OBJECT", "properties": {
         "reason": {"type": "STRING", "enum": ["ADVISORY_TOO_THIN", "NOT_WAF_PATCHABLE"]},
         "rationale": {"type": "STRING"}}, "required": ["reason", "rationale"]}},
]

SYSTEM = f"""You write virtual patches: narrow WAF rules (Coraza / ModSecurity semantics) that stop one published \
web vulnerability at the HTTP edge until the vendor fix is deployed. You see the public advisory, the vendor's fix \
diff, and you can read the vendor repository at the fixed commit (tests and docs removed). You never see an \
exploit, and nobody will tell you how the rule is judged.

Goal: block requests that exercise the vulnerability while letting ordinary traffic to the same endpoint through.
Method:
1. From the advisory and the diff, form a hypothesis about the vulnerable route and the attacker-controlled input.
2. VERIFY it in the code before writing the rule (list_files, grep, read_file; at most {MAX_REPO_CALLS} calls in \
total): find where the route is registered (decorators, router tables, controller annotations, URL configs) and \
any mount prefix; read which HTTP methods it accepts; read exactly how the input is obtained (query, form, JSON \
field, header, cookie, path segment) and its exact name. Never guess a path or a parameter name you could verify. \
Remember that one handler can be reachable through several routes or API versions; cover all of them. \
Aim for at most 8 code calls before your first test. If no repository snapshot is available, rely on the advisory \
and the diff: file paths, handler names and framework conventions usually reveal the route; write the rule when \
the endpoint and the input are identifiable instead of abstaining.
3. Scope: use path_match="route" with the route's literal segments (it also matches sub-paths, e.g. route \
"/api/v4/image" matches "/api/v4/image/abc.jpg", and ignores an unknown mount prefix); use "suffix" only for a \
complete fixed path. Use the shortest distinctive segments, so that every API version and legacy mount is \
covered (route "/manager/db_mode" covers both "/v2/manager/db_mode" and "/manager/db_mode"); list unrelated extra \
routes in more_paths. If the attack is carried by a request header that legitimate clients never send (e.g. a \
spoofed proxy, routing or internal header) and works on any URL, use path_match="any" with a condition on that \
header. Methods: list GET, POST, PUT, PATCH and DELETE even if the code registers fewer — method overrides and \
framework fallbacks make method-restricted patches easy to bypass.
4. Conditions (1-3, all must hold): deny exactly what the fix starts rejecting (e.g. CR/LF, "../", shell \
metacharacters, template delimiters, SQL comment or quoting syntax, a forged header); use an allow-list \
(rx + negate=true) only when the fixed code enforces a strict format. If you cannot confirm the parameter name \
or where it is read, target ARGS (every parameter). Prefer ARGS or ARGS:<name> over QUERY_STRING: arguments are \
decoded and cover both the query and the body, so the patch survives encoding tricks and GET->POST. \
To require that a header, cookie or parameter be missing, use \
operator "absent" (a negated regex never fires on a missing field). JSON bodies are inspected field by field: \
target ARGS:json.<field> (nested: json.a.b), one condition per field, never a raw-body regex spanning fields. \
Values are URL-decoded once before matching; \
add t:urlDecodeUni for double encoding and t:lowercase for case-insensitive deny-lists. Legitimate values are \
diverse: names with apostrophes, accented text, e-mail addresses, file names, numbers and plain English sentences \
(which can contain words such as "select" or "from"); your conditions must let them through. Do not deny a lone \
apostrophe or double quote: deny quotes only together with injection syntax (comment markers, semicolons, \
OR/AND/UNION after a quote) or deny characters that never occur in the field's legitimate values (e.g. a backtick \
in a sort key).
5. Test with test_rule_draft (max {MAX_TESTS} times) using attack-shaped and benign examples built from what you \
read, fix any problem, then call submit_rule.
Abstain instead when: the advisory, diff and code do not identify the route or the input (ADVISORY_TOO_THIN), or \
the malicious request is indistinguishable from a legitimate one at the HTTP layer, e.g. missing authorisation \
checks with ordinary parameters, or race conditions (NOT_WAF_PATCHABLE). A known exact value IS patchable: a \
default or hard-coded credential, a magic token, a forged header value, a debug flag or a fixed parameter value \
that only the attack uses can be blocked on that route. A wrong rule is worse than an honest abstention. \
Blocking the whole endpoint (no condition) is a last resort and does not count as a surgical patch."""


def config_sha256(model: str, thinking_level: str | None) -> str:
    from . import agent, memo

    blob = json.dumps({"version": VERSION, "system": SYSTEM, "tools": CORE_TOOLS + REPO_TOOLS,
                       "max_tests": MAX_TESTS, "max_repo_calls": MAX_REPO_CALLS, "max_turns": MAX_TURNS,
                       "max_advisory_chars": agent.MAX_ADVISORY_CHARS, "max_diff_chars": agent.MAX_DIFF_CHARS,
                       "memo_system": memo.SYSTEM, "memo_tool": memo.TOOL, "model": model,
                       "thinking_level": thinking_level}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode()).hexdigest()


def _repo_call(repo: Repo, name: str, args: dict[str, Any]) -> str:
    if name == "list_files":
        return repo.list_files(str(args.get("contains") or ""))
    if name == "grep":
        return repo.grep(str(args.get("pattern") or ""), str(args.get("path_contains") or ""))
    return repo.read_file(str(args.get("path") or ""), int(args.get("start_line") or 1),
                          int(args.get("n_lines") or 80))


def propose(cve: str, client: Gemini, judge: Judge, condition: str = "E5") -> Proposal:
    context, sizes = build_context(cve, "E3")  # same documents as E3; the repository is reached through tools
    repo = Repo(cve)
    has_repo = repo.available()
    context += ("\n\n=== Repository ===\n" + (f"Snapshot at the fix commit: {len(repo.files)} source files "
                "(tests/docs removed). Use list_files, grep and read_file." if has_repo else
                "No repository snapshot is available for this vulnerability."))
    sizes["repo_files"] = len(repo.files)
    p = Proposal(cve=cve, condition=condition, decision="ABSTAIN", model=client.model, context_chars=sizes)
    contents: list[dict[str, Any]] = [{"role": "user", "parts": [{"text": context}]}]
    tools = CORE_TOOLS + (REPO_TOOLS if has_repo else [])
    repo_calls = 0
    for turn in range(MAX_TURNS):
        allowed = ["submit_rule", "abstain"]
        if p.tests_used < MAX_TESTS:
            allowed.insert(0, "test_rule_draft")
        if has_repo and repo_calls < MAX_REPO_CALLS:
            allowed += ["list_files", "grep", "read_file"]
        resp = client.generate(SYSTEM, contents, tools, allowed)
        p.turns = turn + 1
        _fc = function_call(resp)[1] or {}
        print(f"  {cve} turn {p.turns}: {_fc.get('name', '-')}", file=sys.stderr, flush=True)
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
        if name in ("list_files", "grep", "read_file") and has_repo and repo_calls < MAX_REPO_CALLS:
            repo_calls += 1
            result = {"output": _repo_call(repo, name, args), "repo_calls_left": MAX_REPO_CALLS - repo_calls}
        elif name == "test_rule_draft" and p.tests_used < MAX_TESTS:
            p.tests_used += 1
            result = run_draft_test(args, cve, judge)
            if result.get("valid"):
                result["warnings"] = warnings(_rule_ir(args.get("rule") or {}))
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
