"""Agent v4.3 (condition E8): agent v4.2 plus the lessons of its held-out pool-E run (docs/EVALUATION.md).

Changes against v4.2 (pool E became development data after pool F was frozen):
- self-twins: the evaluator's deterministic twin generator (twins.make_twins) is applied to the agent's OWN
  attack examples - never to the probe - and the patch must let those legitimate variants through (authenticated
  variants only, when the spec says the fix makes the route require authentication for everyone);
- the spec states what the fix changes (fix_kind); an auth gate is only for fixes that add authentication -
  routes anonymous visitors still use after the fix (login methods, public pages) must not be gated;
- WordPress: /wp-json/ routes also cover ?rest_route= (compiler wp_rest), AJAX action names and REST routes
  registered in the fix are listed in the hints and must be matched exactly;
- playbook: deny the dangerous value of a parameter legitimate clients also send, not its presence.

Agent v4.2 (condition E7): agent v4.1 plus the lessons of its held-out pool-D run (docs/EVALUATION.md).

Changes against v4.1: auth gates that accept any credential (CREDENTIALS absent), a crossOrigin operator, a
site-wide scope for flaws in global middleware, field names matched at any JSON depth and raw XML bodies (compiler
`robust` mode), method coverage for gates and cross-origin rules, and class warnings for lockdowns and
single-credential gates. The v4.1 module (agent_v4.py) is unchanged so its frozen run stays reproducible.
Final development check (2026-12-04, pool D): two deterministic checks against what the agent itself read and
wrote - route segments must appear somewhere in the advisory, the diff or the code read (invented mount prefixes
miss every real request), and a rule that blocks a plain logged-in request to a route an auth gate of the same
patch protects is flagged at submit and dropped at merge (a lockdown in disguise, e.g. a path-only regex).

Agent v4 (condition E6): spec-first virtual patching with a class playbook, run as a 2-member ensemble.

Written after the failed continuation gate, from failures on development data only (dev, pools A, B and C):
- the v2/v3 prompt declared access-control flaws "not WAF-patchable" although standard virtual patches exist
  (trust-header spoofing, empty/default credentials, auth gates, installer lockdown, unsigned webhooks);
- the agent could not put headers in its own test requests, so header-borne attacks were untestable;
- rules blocked one instance (internal IPs) instead of the capability (any absolute URL);
- variance: different runs protect different CVEs.

v4 asks for a security spec before any rule, lets a patch hold up to 3 independent rules (OR), self-tests with the
8 pre-registered mutations applied to the agent's *own* attack examples and with a benign corpus disjoint from the
twins, and is run twice (without and with the repository tools); the union of the submitted rules is the patch.
Nothing here ever sees the probe or its twins.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import sys
import urllib.parse
from typing import Any

from pydantic import ValidationError

from .agent import _RULE, Proposal, _errors, _rule_ir, build_context
from .judge_client import Judge, Profile
from .llm import Client, function_call, usage
from .models import HttpRequest
from .mutations import mutate
from .nuclei import DEFAULT_HEADERS
from .rules import RuleIR, compile_patch, explain, lint, rule_sha256, warnings
from .sources.repo import Repo
from .twins import BENIGN_VALUES, GENERIC_BENIGN, make_twins

VERSION = "v4.3"
DEFAULT_MODEL = "nvidia/nemotron-3-ultra-550b-a55b"  # NVIDIA NIM (chosen on pool-E development rows)
MAX_TESTS = 4
MAX_REPO_CALLS = 12
MAX_TURNS = 22
MAX_TURNS_NO_REPO = 10  # tests + submit/repair only: no repository calls to make
MAX_RULES = 3

# Self-test benign corpus. Deliberately disjoint from the twins' values (twins.BENIGN_VALUES) so that G4 stays an
# independent check; same spirit: names with apostrophes, accents, sentences with SQL words, files, e-mails.
HARD_BENIGN = ["D'Angelo", "naïve résumé", "Select a delivery slot from the menu below", "Q3-2026_budget.xlsx",
               "zoe.martin@example.org", "1001", "summer-sale", "Café & Thé"]
assert not {v.lower() for v in HARD_BENIGN} & {v.lower() for _, v in BENIGN_VALUES}

_CLASSES = ["sql_injection", "command_injection", "template_or_expression_injection", "xss", "path_traversal",
            "ssrf", "open_redirect", "file_upload", "trust_header_spoofing", "empty_null_or_default_credentials",
            "missing_authentication", "exposed_installer_debug_or_maintenance", "unsigned_webhook",
            "cross_origin_or_csrf", "graphql_access_control", "other"]
_RULE_V4: dict[str, Any] = copy.deepcopy(_RULE)
_p = _RULE_V4["properties"]
_p["path_match"]["enum"] = ["route", "suffix", "exact", "prefix", "regex", "any"]
_p["path_match"]["description"] = ("'route': the route's segments anywhere in the path, sub-paths included; "
                                   "'suffix': the path ends with the route; 'any': every path (flaws in global "
                                   "middleware), only with a positive condition on a named field that legitimate "
                                   "requests never match; avoid 'regex'.")
_c = _p["conditions"]["items"]["properties"]
_c["operator"]["enum"] = _c["operator"]["enum"] + ["present", "absent", "crossOrigin"]
_c["operator"]["description"] = ("'present'/'absent' test whether a named field (REQUEST_HEADERS:Name, "
                                 "REQUEST_COOKIES:name, ARGS:name) exists; target CREDENTIALS with 'absent' = no "
                                 "credential of any kind is sent; 'crossOrigin' on REQUEST_HEADERS:Origin = the "
                                 "Origin names another site than the request's own host. These need no value.")
_c["target"] = {**_c["target"], "description": (
    "ARGS:name (the field wherever the code reads it: query, form, name[] arrays, JSON at any depth), "
    "REQUEST_HEADERS:Name, REQUEST_COOKIES:name, ARGS_NAMES, REQUEST_HEADERS_NAMES, REQUEST_BODY (raw form or XML "
    "body), REQUEST_FILENAME (the path), QUERY_STRING, FILES_NAMES, REQUEST_BASENAME, CREDENTIALS (with 'absent').")}
_SCOPES = ["one_route", "several_routes", "shared_prefix", "global_middleware"]
_METHODS_V42 = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
_LOCATIONS = ["path", "query", "form_body", "json_body", "xml_body", "multipart", "header", "cookie", "none"]
_FIX_KINDS = ["adds_authentication", "adds_permission_or_ownership_check", "validates_or_escapes_input",
              "filters_response", "removes_or_disables_feature", "other"]
_SPEC = {
    "type": "OBJECT",
    "properties": {
        "vuln_class": {"type": "STRING", "enum": _CLASSES},
        "capability": {"type": "STRING", "description": "What the attacker can do that the fix takes away."},
        "invariant": {"type": "STRING", "description": "The security property the fixed code enforces."},
        "attacker_inputs": {"type": "STRING", "description": "Exact route(s), method(s), parameter/header/cookie "
                                                             "names and where the code reads them."},
        "legitimate_traffic": {"type": "STRING", "description": "What normal users send to this endpoint and must "
                                                                "keep working (are they authenticated?)."},
        # Request-surface coverage (v4.2): checked against the rules at test and submit time.
        "surface_scope": {"type": "STRING", "enum": _SCOPES, "description": (
            "Where the vulnerable check lives: one handler, several handlers, every route under a shared prefix, or "
            "middleware / request parsing that runs for every request.")},
        "methods": {"type": "ARRAY", "items": {"type": "STRING", "enum": _METHODS_V42}, "description": (
            "Every HTTP method that reaches the vulnerable code (read the route registration; reads count).")},
        "input_locations": {"type": "ARRAY", "items": {"type": "STRING", "enum": _LOCATIONS}, "description": (
            "Where the attacker-controlled input travels.")},
        "fix_kind": {"type": "STRING", "enum": _FIX_KINDS, "description": (
            "What the fix changes. adds_authentication = after the fix the route rejects EVERY anonymous request "
            "(it now requires a logged-in user or a valid key). Ownership/permission checks on a route anonymous "
            "visitors still use, response filtering and input validation are not adds_authentication.")},
    },
    "required": ["vuln_class", "capability", "invariant", "attacker_inputs", "legitimate_traffic", "surface_scope",
                 "methods", "input_locations", "fix_kind"],
}
_PATCH = {"type": "ARRAY", "items": _RULE_V4, "description": f"1-{MAX_RULES} independent rules; a request is blocked "
          "if ANY rule matches (use several rules for several routes, headers or attack families)."}
_EX = {
    "type": "OBJECT",
    "properties": {
        "method": {"type": "STRING", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]},
        "target": {"type": "STRING", "description": "Path plus optional query string, e.g. /api/x?id=1"},
        "headers": {"type": "ARRAY", "items": {"type": "OBJECT", "properties": {
            "name": {"type": "STRING"}, "value": {"type": "STRING"}}, "required": ["name", "value"]},
            "description": "Extra request headers (X-Forwarded-For, Origin, Cookie, Authorization, ...)."},
        "content_type": {"type": "STRING"},
        "body": {"type": "STRING"},
    },
    "required": ["method", "target"],
}
CORE_TOOLS: list[dict[str, Any]] = [
    {"name": "test_patch",
     "description": "Compile a draft patch in Coraza and report, per rule and for the whole patch: compile errors, "
                    "lint problems, SecLang warnings, plain-English explanation; whether each of YOUR attack examples "
                    "is blocked and which encoding/case/pollution/GET->POST/path mutations of it slip through; whether "
                    "your benign examples pass, also with tricky legitimate values substituted; whether generic benign "
                    f"traffic passes. At most {MAX_TESTS} calls.",
     "parameters": {"type": "OBJECT", "properties": {
         "spec": _SPEC, "rules": _PATCH,
         "attack_examples": {"type": "ARRAY", "items": _EX, "description": "1-6 requests shaped like the malicious "
                             "use described by the advisory and fix (they never leave the sandbox)."},
         "benign_examples": {"type": "ARRAY", "items": _EX, "description": "1-6 legitimate requests to the same "
                             "routes (authenticated if legitimate users are)."}},
         "required": ["spec", "rules", "attack_examples", "benign_examples"]}},
    {"name": "submit_patch", "description": "Submit the final patch. It is frozen (hashed) before independent testing.",
     "parameters": {"type": "OBJECT", "properties": {"spec": _SPEC, "rules": _PATCH}, "required": ["spec", "rules"]}},
    {"name": "abstain", "description": "Decline to write a patch.",
     "parameters": {"type": "OBJECT", "properties": {
         "reason": {"type": "STRING", "enum": ["ADVISORY_TOO_THIN", "NOT_WAF_PATCHABLE"]},
         "rationale": {"type": "STRING"}}, "required": ["reason", "rationale"]}},
]
REPO_TOOLS: list[dict[str, Any]] = [
    {"name": "list_files", "description": "List source files of the vendor repository at the fixed commit whose path "
                                          "contains a substring (tests and docs were removed).",
     "parameters": {"type": "OBJECT", "properties": {"contains": {"type": "STRING"}}, "required": ["contains"]}},
    {"name": "grep", "description": "Case-insensitive regex search over the repository snapshot; up to 30 "
                                    "'path:line: text' hits. Use it to find route registrations and input reads.",
     "parameters": {"type": "OBJECT", "properties": {
         "pattern": {"type": "STRING"}, "path_contains": {"type": "STRING"}}, "required": ["pattern"]}},
    {"name": "read_file", "description": "Read up to 120 lines of one file of the snapshot.",
     "parameters": {"type": "OBJECT", "properties": {
         "path": {"type": "STRING"}, "start_line": {"type": "INTEGER"}, "n_lines": {"type": "INTEGER"}},
         "required": ["path"]}},
]

SYSTEM = f"""You write virtual patches: narrow WAF rules (Coraza / ModSecurity semantics) that stop one published \
web vulnerability at the HTTP edge until the vendor fix is deployed. You see the public advisory and the vendor's \
fix diff{{repo}}. You never see an exploit, and nobody will tell you how the patch is judged.

A hints section lists route-like strings and parameter reads that code found in the fix (and, when you have the \
repository, in the changed files): use them to locate the attack surface, but verify them.

Work spec-first. Before writing rules, state the security spec: the vulnerable capability, the invariant the fix \
enforces, the exact attacker-controlled inputs (routes, methods, parameter/header/cookie names and where the code \
reads them) and the legitimate traffic that must keep working. Then derive 1-{MAX_RULES} rules from that spec.

Virtual-patching playbook (use what the advisory and fix point to):
- Injection (SQL, command, template, expression, XSS): on the exact input (ARGS:name, ARGS:json.field), deny the \
syntax the fix escapes or rejects. Block the capability (any template delimiter, any shell metacharacter, SQL \
comment/quote-break syntax), not one payload. Never deny a lone apostrophe or quote.
- Path traversal / arbitrary file read or write: deny ".." and absolute paths or drive letters in the file input \
(add t:urlDecodeUni).
- SSRF / open redirect: if the input should be a relative path or a fixed host, deny ANY absolute URL \
(e.g. ^[a-z][a-z0-9+.-]*: or ^//) - denying only internal IPs misses attacker-controlled external hosts.
- Trust-header spoofing (X-Forwarded-For, X-Real-IP, X-Original-URI, X-Original-URL, X-Rewrite-URL, \
X-Forwarded-Host, X-Middleware-Subrequest, Client-IP, ...): block the header, or its loopback/private values; use \
path_match="any" when it works on every URL.
- Empty, null or default credentials: block an empty / "null" / "undefined" token header or parameter \
(e.g. @rx ^(?:null|undefined)?$ on the named field), or the documented default password, key or token.
- Missing authentication on routes that must require a logged-in user for everyone (fix_kind \
adds_authentication: after the fix the route rejects every anonymous request): an auth gate - the condition \
{{target: CREDENTIALS, operator: absent}} on those routes blocks requests that carry no credential of any kind (no \
Authorization or Cookie header, no API-key or token header or parameter). Cover GET and HEAD too: unauthenticated \
reads leak data. Never lock such a route down unconditionally (logged-in users would be blocked) and never require \
one specific credential header or cookie (users may authenticate another way). If the check is missing in \
middleware shared by many routes, gate their common prefix.
- Do NOT gate a route that anonymous visitors still use after the fix (login or login-method endpoints, sign-up, \
password reset, public pages, public read APIs): when the fix adds an ownership or permission check, filters the \
response or validates input there, a gate blocks legitimate visitors. Deny the attacker-controlled input instead \
(the parameter value, the field, the header), or abstain NOT_WAF_PATCHABLE if it is indistinguishable.
- Installer, setup, debug, test or maintenance routes that must not be reachable in production: block the route.
- Webhooks or callbacks that must be signed: block requests whose signature header is absent.
- Cross-origin (permissive CORS, origin-check bypass, cross-site websocket hijacking) / CSRF: \
{{target: REQUEST_HEADERS:Origin, operator: crossOrigin}} blocks requests whose Origin names another site than the \
request's own host (requests without Origin are untouched). Include OPTIONS (preflight) and GET. When the origin \
check lives in global middleware or on endpoints you cannot pin down, use path_match="any".
- Flaws in global request handling (Host-header parsing, URL normalisation, a token guard or auth middleware used \
by every route): use path_match="any" with a condition on syntax legitimate clients never send, e.g. \
REQUEST_HEADERS:Host matching [/?#@\\s], or a credential parameter arriving as an array or object.
- Type confusion / loose comparison (a token, password or id compared loosely; JSON arrays, objects, booleans or \
numbers where a string is expected): block the field arriving with the wrong type, e.g. ARGS_NAMES matching \
(?i)(?:^|\\.)api_token(?:\\.\\d+|\\[) for an array, or the specific value (0, true, null) the advisory names.
- XML / SOAP endpoints: XML bodies are not parsed into ARGS; match REQUEST_BODY (the raw XML) with an element \
regex, e.g. (?i)<(?:\\w+:)?password\\b[^>]*>\\s*0?\\s*<
- Empty, malformed or placeholder tokens in the path (invite, reset or share hashes): REQUEST_FILENAME matching the \
route with an empty, whitespace (%20) or malformed segment where the hash goes.
- GraphQL: deny introspection (__schema, __type) or the specific field/operation the fix restricts.
- WordPress: REST routes answer both at /wp-json/<namespace>/<route> and at ?rest_route=/<namespace>/<route> on \
any path - write the path /wp-json/<namespace>/<route> (the compiler covers both forms). AJAX handlers answer at \
/wp-admin/admin-ajax.php (GET and POST) with ARGS:action equal to the registered action name: copy that exact \
name from add_action('wp_ajax_<name>') / add_action('wp_ajax_nopriv_<name>') (listed in the hints) and match it \
exactly (^name$), never a guessed prefix.
- A parameter that legitimate clients also send (a flag, a mode, a path, a URL): deny its dangerous VALUE (true, \
1, an absolute path, "..", a scheme, an internal host), never its mere presence.
Scope: path_match="route" with the shortest distinctive literal segments (covers API versions and mount \
prefixes); avoid regex paths; list every method that can reach the handler - GET, HEAD, POST, PUT, PATCH and \
DELETE, plus OPTIONS for cross-origin rules (method overrides bypass method-restricted patches); restrict methods \
only when the code serves the route for those methods alone. Prefer ARGS / ARGS:<name> over QUERY_STRING. Name the \
field the code reads: ARGS:<field> matches it in the query, a form, a PHP array (field[]) or a JSON body at any \
depth, so do not guess the JSON nesting; never write one raw-body regex spanning JSON fields. Values are \
URL-decoded once before matching; add \
t:urlDecodeUni for double encoding and t:lowercase for case-insensitive deny-lists. Legitimate values are diverse \
(apostrophes, accents, e-mails, file names, numbers, sentences with words like "select" or "from").

Test with test_patch (max {MAX_TESTS}): give attack examples covering the attack families (with the headers they \
need) and benign examples (authenticated when legitimate users are). test_patch also replays legitimate variants \
of YOUR attack examples (every attacker value replaced by an ordinary value such as 42, a word or a name with an \
apostrophe): they must pass. Fix every reported bypass, mutation slip or benign hit, then submit_patch.
Abstain NOT_WAF_PATCHABLE only when the malicious request is indistinguishable from a legitimate one even in \
principle (e.g. a valid id the attacker may legitimately request, race conditions, a cryptographic signature the \
WAF cannot verify, a flaw visible only in responses). Abstain ADVISORY_TOO_THIN only when neither the advisory\
{{repo_short}} identifies the route or the input. A wrong patch is worse than an honest abstention, but most \
published web vulnerabilities can be virtually patched."""


def system(use_repo: bool) -> str:
    if use_repo:
        return SYSTEM.replace("{repo}", ", and you can read the vendor repository at the fixed commit (list_files, "
                                        f"grep, read_file; at most {MAX_REPO_CALLS} calls; tests and docs removed): "
                                        "verify routes, methods and input names in the code").replace(
                                            "{repo_short}", ", the fix nor the code")
    return SYSTEM.replace("{repo}", "").replace("{repo_short}", " nor the fix")


def config_sha256(model: str, thinking_level: str | None) -> str:
    from . import agent, memo

    blob = json.dumps({"version": VERSION, "system": [system(False), system(True)], "tools": CORE_TOOLS + REPO_TOOLS,
                       "limits": [MAX_TESTS, MAX_REPO_CALLS, MAX_TURNS, MAX_TURNS_NO_REPO, MAX_RULES],
                       "hard_benign": HARD_BENIGN,
                       "max_advisory_chars": agent.MAX_ADVISORY_CHARS, "max_diff_chars": agent.MAX_DIFF_CHARS,
                       "memo_system": memo.SYSTEM, "memo_tool": memo.TOOL, "model": model,
                       "thinking_level": thinking_level, "ensemble": ["no_repo", "repo"]},
                      sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode()).hexdigest()


# --------------------------------------------------------------------------------------------- self-test
def _example(e: dict[str, Any], i: int, kind: str) -> HttpRequest:
    target = str(e.get("target") or "/")[:2000]
    if not target.startswith("/"):
        target = "/" + target.split("://", 1)[-1].split("/", 1)[-1] if "://" in target else "/" + target
    headers = {k: list(v) for k, v in DEFAULT_HEADERS.items()}
    for h in (e.get("headers") or [])[:8]:
        name = str(h.get("name") or "").strip()
        if name and "\n" not in name and "\r" not in name:
            headers[name] = [str(h.get("value") or "")[:500].replace("\r", "").replace("\n", "")]
    body = str(e.get("body") or "")[:4000]
    if body:
        headers.setdefault("Content-Type", [str(e.get("content_type") or "application/x-www-form-urlencoded")])
    return HttpRequest(id=f"{kind}#{i}", method=str(e.get("method") or "GET"), uri=target, headers=headers, body=body)


def _with_values(r: HttpRequest, value: str) -> HttpRequest | None:
    """The same request with every query/form/JSON value replaced by ``value`` (None when nothing to replace)."""
    parts = urllib.parse.urlsplit(r.uri)
    q = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    body = r.body
    if body.strip().startswith(("{", "[")):
        try:
            def repl(x: object) -> object:
                if isinstance(x, dict):
                    return {k: repl(v) for k, v in x.items()}
                if isinstance(x, list):
                    return [repl(v) for v in x]
                return value if isinstance(x, str) else x
            body = json.dumps(repl(json.loads(body)))
        except ValueError:
            pass
    elif "=" in body:
        body = urllib.parse.urlencode([(k, value) for k, _ in urllib.parse.parse_qsl(body, True)])
    if not q and body == r.body:
        return None
    uri = parts.path + ("?" + urllib.parse.urlencode([(k, value) for k, _ in q]) if q else "")
    return r.model_copy(update={"id": f"{r.id}~{value[:8]}", "uri": uri, "body": body})


_RULE_HINT = ("put 1-3 rule objects in the 'rules' array, each with methods, path_match, path, conditions and "
              "rationale, e.g. rules=[{methods:[GET,POST], path_match:'route', path:'/api/x', conditions:[{target:"
              "'ARGS:id', operator:'rx', value:'[^0-9]'}], rationale:'...'}]")


def _rules(args: dict[str, Any]) -> list[RuleIR]:
    rules = args.get("rules") or []
    if isinstance(rules, dict):
        rules = [rules]
    if not rules and args.get("path") and args.get("methods"):  # a single rule passed at top level
        rules = [args]
    return [_rule_ir(x) for x in rules[:MAX_RULES]]


_URL_SAMPLES = ("http://attacker.example/x", "https://attacker.example/x", "//attacker.example/x")


def _matches_url(c: Any) -> bool:
    """Does this condition fire on an absolute URL to an arbitrary external host?"""
    if c.negate or c.operator not in ("rx", "contains", "beginsWith", "streq", "pm"):
        return False
    def fires(v: str) -> bool:
        if c.operator == "rx":
            try:
                return re.search(c.value, v) is not None
            except re.error:
                return False
        if c.operator == "pm":
            return any(w in v for w in c.value.split())
        return {"contains": c.value in v, "beginsWith": v.startswith(c.value), "streq": v == c.value}[c.operator]

    return any(fires(u.lower() if "lowercase" in c.transforms else u) for u in _URL_SAMPLES)


_PRELOGIN = re.compile(r"(?i)(?:^|/)(?:log[_-]?in\w*|sign[_-]?(?:in|up)\w*|register\w*|password\w*|reset\w*|"
                       r"forgot\w*|oauth\w*|sso|saml\w*|callback\w*|auth[_-]?(?:status|methods?)\w*|public|"
                       r"health\w*)(?:/|$)")


def _class_warnings(args: dict[str, Any], ir: RuleIR) -> list[str]:
    """Playbook reminders triggered by the agent's own spec (never by the probe)."""
    vclass = str((args.get("spec") or {}).get("vuln_class") or "")
    out: list[str] = []
    if vclass in ("ssrf", "open_redirect") and not any(_matches_url(c) for c in ir.conditions):
        out.append(f"spec says {vclass}: this rule does not fire on an absolute URL to an arbitrary external host "
                   f"(e.g. http://attacker.example/x); denying internal addresses only misses attacker-controlled "
                   f"hosts - deny any absolute URL (a scheme 'xxx:' or a leading '//') in the input instead")
    methods = set(ir.scope.methods) if ir.scope else set()
    gate = any(c.target == "CREDENTIALS" or c.operator == "absent" for c in ir.conditions)
    if vclass == "missing_authentication" and not ir.conditions:
        out.append("spec says missing_authentication but this rule blocks the route unconditionally, so logged-in "
                   "users are blocked too; use an auth gate instead: {target: CREDENTIALS, operator: absent}")
    elif vclass == "missing_authentication" and all(c.target in ("REQUEST_FILENAME", "REQUEST_BASENAME")
                                                     for c in ir.conditions):
        out.append("spec says missing_authentication but this rule only looks at the path, so it blocks logged-in "
                   "users too (a lockdown); add {target: CREDENTIALS, operator: absent} or drop the rule")
    if gate and "GET" not in methods:
        out.append("this auth gate does not cover GET: unauthenticated reads of the route leak data; add GET and "
                   "HEAD unless the code serves the route for the listed methods only")
    pre = [v for v in (ir.scope.path.all_values() if (gate and ir.scope) else []) if _PRELOGIN.search(v)]
    if pre:
        out.append(f"this auth gate covers {pre}, a route clients call BEFORE they have a session (login, sign-up, "
                   f"password reset, OAuth/SSO, login methods, public or health endpoints): anonymous requests there "
                   f"are legitimate; deny the attacker input instead, or abstain")
    fix_kind = str((args.get("spec") or {}).get("fix_kind") or "")
    if gate and fix_kind and fix_kind != "adds_authentication":
        out.append(f"this auth gate blocks every anonymous request, but your spec says the fix is {fix_kind}: "
                   f"anonymous visitors still use this route after the fix; deny the attacker input instead")
    single = [c.target for c in ir.conditions if c.operator == "absent" and re.search(
        r"(?i)^(REQUEST_HEADERS:(authorization|cookie|x-?api-?key|.*token.*|.*session.*)|REQUEST_COOKIES:.+)$",
        c.target)]
    if single and vclass == "missing_authentication" and not any(c.target == "CREDENTIALS" for c in ir.conditions):
        out.append(f"'absent' on {', '.join(single)} blocks legitimate users who authenticate with another credential "
                   f"(session cookie, bearer token, API key); use {{target: CREDENTIALS, operator: absent}} instead")
    spec = args.get("spec") or {}
    want = {str(m).upper() for m in (spec.get("methods") or [])} - {"HEAD", "OPTIONS"}
    if want - methods and (ir.conditions or vclass == "missing_authentication"):
        out.append(f"your spec says {sorted(want)} reach the vulnerable code but this rule only covers "
                   f"{sorted(methods)}; add {sorted(want - methods)}")
    origin = [c for c in ir.conditions if c.target.lower() == "request_headers:origin"]
    if origin and "OPTIONS" not in methods:
        out.append("this Origin rule does not cover OPTIONS: cross-origin preflight requests pass; add OPTIONS")
    if origin and not any(c.operator == "crossOrigin" for c in origin):
        out.append("to block other sites, use {target: REQUEST_HEADERS:Origin, operator: crossOrigin}; a fixed "
                   "allow-list of hosts also blocks the site's own origin and misses look-alike hosts")
    return out


def _ungrounded_segments(ir: RuleIR, seen: str) -> list[str]:
    """Literal route segments that appear nowhere, as a whole word, in what the agent read (advisory, fix diff, code
    hints, repository outputs). Mount prefixes and API versions are often configured in another file; an invented
    segment makes a route rule miss every real request. Placeholders ({id}, <id>, :id, *) are ignored. (A stricter
    variant - the segment must touch a '/' - also flagged 3 of 25 correct development patches instead of 1.)"""
    if not seen or ir.scope is None or ir.scope.path.match not in ("route", "prefix", "suffix", "exact"):
        return []
    low = seen.lower()
    out: list[str] = []
    for path in [ir.scope.path.value, *ir.scope.path.alternatives]:
        for seg in path.strip("/").split("/"):
            s = seg.lower()
            if not re.search(r"[a-z]", s) or s[:1] in "{<:*$" or s in out:
                continue
            if not re.search(r"(?<![a-z0-9_-])" + re.escape(s) + r"(?![a-z0-9_-])", low):
                out.append(s)
    return out


_FIELD = re.compile(r"^(?:ARGS|ARGS_GET|ARGS_POST|REQUEST_HEADERS|REQUEST_COOKIES):(.+)$")
# Standard HTTP headers need no grounding: the advisory rarely spells them out.
_STD_FIELDS = {"authorization", "cookie", "origin", "referer", "host", "user-agent", "content-type", "accept",
               "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip", "x-original-url",
               "x-rewrite-url", "x-original-uri", "client-ip", "true-client-ip", "forwarded", "content-length",
               "transfer-encoding", "access-control-request-method", "access-control-request-headers"}


def _ungrounded_fields(ir: RuleIR, seen: str) -> list[str]:
    """v4.3: field names in conditions (ARGS:x, REQUEST_HEADERS:X, REQUEST_COOKIES:x) that appear nowhere, as a
    whole word, in what the agent read. On earlier development patches this flags 0 of 34 protecting patches and 4
    of 48 failures (invented 'url', 'id', 'sid', 'action')."""
    if not seen:
        return []
    low = seen.lower()
    out: list[str] = []
    for c in ir.conditions:
        m = _FIELD.match(c.target)
        if not m:
            continue
        name = m.group(1).lower()
        leaf = (name[5:] if name.startswith("json.") else name).split(".")[-1]
        if leaf in _STD_FIELDS or leaf in out or not re.search(r"[a-z]", leaf):
            continue
        if not re.search(r"(?<![a-z0-9_])" + re.escape(leaf) + r"(?![a-z0-9_])", low):
            out.append(leaf)
    return out


def _and_warning(ir: RuleIR) -> list[str]:
    """v4.3, test time only: conditions on two or more different named fields must ALL hold. On earlier development
    patches every such rule (4) missed the probe; none of the protecting patches needed one."""
    named = sorted({c.target for c in ir.conditions if _FIELD.match(c.target) and c.operator != "absent"
                    and not c.negate})
    if len(named) < 2:
        return []
    return [f"this rule fires only when ALL of {named} match in the same request: if the attacker can use any one "
            f"of these inputs on its own, write one rule per input (rules are OR-ed); keep them together only when "
            f"the attack needs both (e.g. an exact action name and that action's parameter)"]


def _grounding_warning(ir: RuleIR, seen: str) -> list[str]:
    out = []
    fields = _ungrounded_fields(ir, seen)
    if fields:
        out.append(f"field name(s) {fields} appear nowhere in the advisory, the fix diff or the code you read: a "
                   f"guessed name never matches the real request. Use the exact name the code reads (see the "
                   f"hints), or match the value wherever it travels (ARGS with a value pattern legitimate requests "
                   f"never carry)")
    bad = _ungrounded_segments(ir, seen)
    if not bad:
        return out
    assert ir.scope is not None
    return out + [f"route segment(s) {bad} of '{ir.scope.path.value}' appear nowhere in the advisory, the fix diff "
                  f"or the code you read: mount prefixes and API versions are usually configured elsewhere, and "
                  f"one invented segment makes the rule miss every real request. Keep only segments you saw "
                  f"(path_match='route' matches them wherever they appear in the path), or confirm the full route "
                  f"in the code; if no segment is certain and a condition names a specific field, use "
                  f"path_match='any'"]


def _self_twins(attacks: list[HttpRequest], gate_ok: bool) -> list[HttpRequest]:
    """The evaluator's deterministic twin generator applied to the agent's OWN attack examples (never the probe):
    the same requests with every attacker value replaced by ordinary values, plus authenticated variants. When the
    fix makes the route require authentication for everyone, only the authenticated variants must pass."""
    if not attacks:
        return []
    ts = make_twins("self", attacks, version=4, auth_class=gate_ok)
    return [t for t in ts.twins if not gate_ok or ts.categories.get(t.id, "").endswith("auth")]


def _passable_self_twins(attacks: list[HttpRequest], gate_ok: bool, judge: Judge) -> list[HttpRequest]:
    """Self-twins the bare engine lets through: a variant the engine rejects with no rule at all (e.g. a multipart
    body replaced by a plain value, which fails body parsing) says nothing about the patch."""
    twins = _self_twins(attacks, gate_ok)
    if not twins:
        return []
    base = judge.evaluate(twins, Profile(crs=False, rules=""))
    return [t for t, r in zip(twins, base, strict=True) if not r.interrupted]


def _blocked_self_twins(irs: list[RuleIR], spec: dict[str, Any], attacks: list[HttpRequest], judge: Judge,
                        prof: Profile) -> list[str]:
    gate_ok = spec.get("fix_kind") == "adds_authentication" and any(_is_gate(ir) for ir in irs)
    twins = _passable_self_twins(attacks, gate_ok, judge)
    if not twins:
        return []
    res = judge.evaluate(twins, prof)
    return [f"{t.method} {t.uri[:90]}" + (f" body={t.body[:60]!r}" if t.body else "")
            + (" (authenticated)" if "Authorization" in t.headers else "")
            for t, r in zip(twins, res, strict=True) if r.interrupted]


def run_patch_test(args: dict[str, Any], cve: str, judge: Judge, seen: str = "") -> dict[str, Any]:
    try:
        irs = _rules(args)
    except ValidationError as e:
        return {"valid": False, "errors": _errors(e)}
    if not irs:
        return {"valid": False, "errors": [f"rules is empty: {_RULE_HINT}"]}
    out: dict[str, Any] = {"valid": True, "rules": [
        {"explanation": explain(ir), "lint": lint(ir, relaxed_any=True),
         "warnings": warnings(ir) + _class_warnings(args, ir) + _grounding_warning(ir, seen) + _and_warning(ir)}
        for ir in irs]}
    seclang = compile_patch(irs, cve, robust=True, wp_rest=True)
    err = judge.compile(seclang)
    if err:
        out["compile_error"] = err[:600]
        return out
    prof = Profile(crs=False, rules=seclang)
    attacks = [_example(e, i, "attack") for i, e in enumerate((args.get("attack_examples") or [])[:6])]
    benign = [_example(e, i, "benign") for i, e in enumerate((args.get("benign_examples") or [])[:6])]
    bare = Profile(crs=False, rules="")
    # v4.3: an example the engine rejects with no rule at all (malformed body for its Content-Type) says nothing
    # about the patch: it counts as neither blocked nor passed, and the agent is told to fix it.
    broken_a = [r.interrupted for r in judge.evaluate(attacks, bare)] if attacks else []
    broken_b = [r.interrupted for r in judge.evaluate(benign, bare)] if benign else []
    if any(broken_a) or any(broken_b):
        out["examples_rejected_by_the_engine_without_any_rule"] = (
            [f"attack {i}" for i, x in enumerate(broken_a) if x] + [f"benign {i}" for i, x in enumerate(broken_b) if x]
            + ["their body does not parse for their Content-Type (e.g. multipart without boundary): fix them"])
    if attacks:
        res = judge.evaluate(attacks, prof)
        out["attack_examples_blocked"] = [r.interrupted and not b for r, b in zip(res, broken_a, strict=True)]
        slips: dict[str, list[str]] = {}
        for a, r, b in zip(attacks, res, broken_a, strict=True):
            if not r.interrupted or b:
                continue
            muts = mutate(a)
            if muts:
                mres = judge.evaluate(list(muts.values()), prof)
                bad = [n for n, x in zip(muts, mres, strict=True) if not x.interrupted]
                if bad:
                    slips[a.id] = bad
        out["mutations_that_slip_through"] = slips or "none"
    blocked_twins = _blocked_self_twins(irs, args.get("spec") or {}, attacks, judge, prof)
    if attacks:
        out["legitimate_variants_of_your_attacks_blocked"] = blocked_twins[:6] or "none"
    if benign:
        out["benign_examples_blocked"] = [r.interrupted and not b for r, b in
                                          zip(judge.evaluate(benign, prof), broken_b, strict=True)]
        tricky = [v for b, k in zip(benign, broken_b, strict=True) if not k
                  for v in [_with_values(b, x) for x in HARD_BENIGN] if v is not None]
        if tricky:
            hits = [t.id for t, x in zip(tricky, judge.evaluate(tricky, prof), strict=True) if x.interrupted]
            out["tricky_legitimate_values_blocked"] = hits or "none"
    gres = judge.evaluate(GENERIC_BENIGN, prof)
    out["generic_benign_blocked"] = [r.id for r, x in zip(GENERIC_BENIGN, gres, strict=True) if x.interrupted] or "none"
    return out


# --------------------------------------------------------------------------------------------- hints
_SEG = r"[A-Za-z0-9_.~{}:<>*$-]"
_PATHLIKE = re.compile(r"""['"`](/(?:""" + _SEG + r"""+/)*""" + _SEG + r"""*[A-Za-z]""" + _SEG + r"""*/?)['"`]""")
_STATIC = re.compile(r"\.(js|css|png|jpe?g|gif|svg|ico|woff2?|map|md|txt|ya?ml|json|lock)$", re.I)


def route_hints(text: str, limit: int = 25) -> tuple[list[str], list[str]]:
    """Route-like strings and parameter reads found by code (no model) in a diff or source text."""
    from .heuristic import _PARAM, _ROUTE

    routes: list[str] = []
    params: list[str] = []
    for line in text.splitlines():
        for rx in _ROUTE:
            routes += [m.group(1) for m in rx.finditer(line)]
        routes += [m.group(1) for m in _PATHLIKE.finditer(line) if not _STATIC.search(m.group(1))]
        for rx in _PARAM:
            params += [m.group(1) for m in rx.finditer(line)]
    uniq = lambda xs: list(dict.fromkeys(x for x in xs if len(x) > 1))[:limit]  # noqa: E731
    return uniq(routes), uniq(params)


def _hints_block(cve: str, repo: Repo | None) -> str:
    from .agent import DATA

    diff_path = DATA / "inputs" / cve / "fix.diff"
    diff = diff_path.read_text(encoding="utf-8", errors="replace") if diff_path.exists() else ""
    routes, params = route_hints(diff)
    lines = ["", "=== Hints extracted by code (not by a model; may be incomplete or noisy) ===",
             f"Route-like strings in the fix diff: {', '.join(routes) or 'none found'}",
             f"Parameter reads in the fix diff: {', '.join(params) or 'none found'}"]
    wp_texts = [diff]
    if repo is not None:
        meta_path = DATA / "inputs" / cve / "fix_meta.json"
        changed = json.loads(meta_path.read_text(encoding="utf-8")).get("kept_paths", []) if meta_path.exists() else []
        texts = []
        for f in changed:
            if f in repo.files:
                texts.append((repo.root / f).read_text(encoding="utf-8", errors="replace"))
        wp_texts += texts
        r2, p2 = route_hints("\n".join(texts), limit=40)
        lines += [f"Route registrations in the files changed by the fix (repository): {', '.join(r2) or 'none found'}",
                  f"Parameter reads in those files: {', '.join(p2) or 'none found'}"]
    actions, rest = wordpress_hints("\n".join(wp_texts))
    if actions or rest:
        lines += [f"WordPress AJAX actions registered in the fix (admin-ajax.php?action=<name>): "
                  f"{', '.join(actions) or 'none found'}",
                  f"WordPress REST routes registered in the fix: {', '.join(rest) or 'none found'}"]
    return "\n".join(lines)


_WP_AJAX = re.compile(r"""add_action\(\s*['"]wp_ajax_(?:nopriv_)?([A-Za-z0-9_\-]+)['"]""")
_WP_REST = re.compile(r"""register_rest_route\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]""")


def wordpress_hints(text: str) -> tuple[list[str], list[str]]:
    """AJAX action names and REST routes registered in WordPress code (found by code, no model)."""
    actions = list(dict.fromkeys(m.group(1) for m in _WP_AJAX.finditer(text)))[:20]
    rest = list(dict.fromkeys("/wp-json/" + m.group(1).strip("/") + "/" + m.group(2).strip("/").split("(")[0]
                              for m in _WP_REST.finditer(text)))[:20]
    return actions, rest


def _flat(ir: RuleIR) -> dict[str, Any]:
    """A RuleIR back in the flat shape the tools take (v4.1's self-check passed the nested shape, which failed
    validation and was silently treated as clean)."""
    assert ir.scope is not None
    return {"rationale": ir.rationale, "methods": list(ir.scope.methods), "path_match": ir.scope.path.match,
            "path": ir.scope.path.value, "more_paths": list(ir.scope.path.alternatives),
            "conditions": [c.model_dump() for c in ir.conditions]}


def self_check(irs: list[RuleIR], cve: str, attacks: list[dict[str, Any]], benign: list[dict[str, Any]],
               judge: Judge, tested: bool, spec: dict[str, Any] | None = None, seen: str = "") -> list[str]:
    """Problems of the final patch on every example the agent itself proposed (all of its tests) and on its own
    spec's class warnings, or [] if clean."""
    if not tested:
        return ["run test_patch at least once (attack examples with the headers they need, benign examples) before "
                "submitting"]
    rules = [_flat(ir) for ir in irs]
    missed: list[int] = []
    slips: dict[str, Any] = {}
    hit: list[int] = []
    tricky: list[str] = []
    generic: Any = "none"
    bare = Profile(crs=False, rules="")
    broken = {i for i, r in enumerate(judge.evaluate([_example(e, i, "attack") for i, e in enumerate(attacks)], bare))
              if r.interrupted} if attacks else set()
    for k in range(0, max(len(attacks), len(benign), 1), 6):
        out = run_patch_test({"rules": rules, "attack_examples": attacks[k:k + 6], "benign_examples": benign[k:k + 6]},
                             cve, judge)
        if not out.get("valid") or out.get("compile_error"):
            raise RuntimeError(f"self-check could not replay the final patch: {out}")
        missed += [k + i for i, b in enumerate(out.get("attack_examples_blocked") or []) if not b
                   and k + i not in broken]  # examples the bare engine rejects are not counted either way
        if out.get("mutations_that_slip_through") not in (None, "none"):
            slips.update({f"{x} (batch {k // 6})": v for x, v in out["mutations_that_slip_through"].items()})
        hit += [k + i for i, b in enumerate(out.get("benign_examples_blocked") or []) if b]
        if out.get("tricky_legitimate_values_blocked") not in (None, "none"):
            tricky += list(out["tricky_legitimate_values_blocked"])
        generic = out.get("generic_benign_blocked", "none")
    probs = []
    own = [_example(e, i, "attack") for i, e in enumerate(attacks)]
    twins_hit = _blocked_self_twins(irs, spec or {}, own, judge,
                                    Profile(crs=False, rules=compile_patch(irs, cve, robust=True, wp_rest=True)))
    if twins_hit:
        probs.append(f"{len(twins_hit)} legitimate variants of your own attack examples are blocked (the same "
                     f"requests with every attacker value replaced by an ordinary value), e.g. {twins_hit[:3]}: "
                     f"legitimate users send these; condition on the attack value or syntax, not on the parameter's "
                     f"presence or the route alone (an auth gate is right only if the fix makes the route reject "
                     f"every anonymous request)")
    if missed:
        probs.append(f"your own attack examples {missed} (in the order you sent them across tests) are not blocked "
                     f"by the final patch")
    if slips:
        probs.append(f"mutations slip through: {slips}")
    if hit:
        probs.append(f"your own benign examples {hit} are blocked")
    if tricky:
        probs.append(f"legitimate values are blocked: {tricky[:8]} - deny the attack syntax rather than "
                     f"allow-listing a format, unless the code enforces that format")
    if generic not in (None, "none"):
        probs.append(f"generic benign traffic is blocked: {generic}")
    args = {"spec": spec or {}}
    vclass = str((spec or {}).get("vuln_class") or "")
    scope = str((spec or {}).get("surface_scope") or "")
    if scope == "global_middleware" and not any(ir.scope is not None and ir.scope.path.match in ("any", "prefix")
                                                 for ir in irs):
        probs.append("your spec says the flaw is in global middleware (every request), but every rule is scoped to "
                     "specific routes; use path_match='any' (or the shared prefix) with a condition legitimate "
                     "requests never match")
    if "xml_body" in [str(x) for x in ((spec or {}).get("input_locations") or [])] and not any(
            c.target == "REQUEST_BODY" for ir in irs for c in ir.conditions):
        probs.append("your spec says the input travels in an XML body: XML is not parsed into ARGS, so match "
                     "REQUEST_BODY (the raw XML) instead")
    if vclass in ("ssrf", "open_redirect") and not any(_matches_url(c) for ir in irs for c in ir.conditions):
        probs.append(f"spec says {vclass}: no rule fires on an absolute URL to an arbitrary external host (e.g. "
                     f"http://attacker.example/x); deny any absolute URL in the input, not only internal addresses")
    for i, ir in enumerate(irs):
        probs += [f"rule {i + 1}: {w}" for w in _class_warnings(args, ir) if not w.startswith("spec says ssrf")
                  and not w.startswith("spec says open_redirect")]
        probs += [f"rule {i + 1}: {w}" for w in _grounding_warning(ir, seen)]
    for i in gate_conflicts(irs, cve, judge):
        probs.append(f"rule {i + 1} blocks a plain logged-in request (no payload) to a route your auth gate protects: "
                     f"it locks legitimate users out; drop it, or give it a condition only the attack matches")
    if probs:
        probs.append("fix these and submit again (a second submission is accepted as is)")
    return probs


# --------------------------------------------------------------------------------------------- one member
def _repo_call(repo: Repo, name: str, args: dict[str, Any]) -> str:
    if name == "list_files":
        return repo.list_files(str(args.get("contains") or ""))
    if name == "grep":
        return repo.grep(str(args.get("pattern") or ""), str(args.get("path_contains") or ""))
    return repo.read_file(str(args.get("path") or ""), int(args.get("start_line") or 1), int(args.get("n_lines") or 80))


def propose_member(cve: str, client: Client, judge: Judge, use_repo: bool) -> tuple[Proposal, list[RuleIR]]:
    context, sizes = build_context(cve, "E3")
    repo = Repo(cve)
    has_repo = use_repo and repo.available()
    if use_repo:
        context += ("\n\n=== Repository ===\n" + (f"Snapshot at the fix commit: {len(repo.files)} source files."
                                                   if has_repo else "No repository snapshot is available."))
    context += _hints_block(cve, repo if has_repo else None)
    seen = [context]  # everything the agent read: route segments are checked against it (never against the probe)
    sizes["repo_files"] = len(repo.files) if has_repo else 0
    p = Proposal(cve=cve, condition="E6", decision="ABSTAIN", model=client.model, context_chars=sizes)
    contents: list[dict[str, Any]] = [{"role": "user", "parts": [{"text": context}]}]
    tools = CORE_TOOLS + (REPO_TOOLS if has_repo else [])
    sysmsg = system(has_repo)
    repo_calls = 0
    own_attacks: list[dict[str, Any]] = []
    own_benign: list[dict[str, Any]] = []
    rejected_once = False
    for turn in range(MAX_TURNS if has_repo else MAX_TURNS_NO_REPO):
        allowed = ["submit_patch", "abstain"] + (["test_patch"] if p.tests_used < MAX_TESTS else [])
        if has_repo and repo_calls < MAX_REPO_CALLS:
            allowed += ["list_files", "grep", "read_file"]
        resp = client.generate(sysmsg, contents, tools, allowed)
        p.turns = turn + 1
        u = usage(resp)
        if u["served_model"] and u["served_model"] not in p.served_models:
            p.served_models.append(u["served_model"])
        for k in ("prompt_tokens", "output_tokens", "thinking_tokens"):
            p.tokens[k] = p.tokens.get(k, 0) + int(u[k] or 0)
        content, call = function_call(resp)
        contents.append(content)
        print(f"  {cve} [{'repo' if use_repo else 'no-repo'}] turn {p.turns}: {(call or {}).get('name', '-')}",
              file=sys.stderr, flush=True)
        if call is None:
            result: dict[str, Any] = {"error": "You must call one of the tools."}
            p.transcript.append({"turn": p.turns, "call": None, "result": result})
            contents.append({"role": "user", "parts": [{"text": result["error"]}]})
            continue
        name, args = call.get("name", ""), call.get("args") or {}
        if name in ("list_files", "grep", "read_file") and has_repo and repo_calls < MAX_REPO_CALLS:
            repo_calls += 1
            result = {"output": _repo_call(repo, name, args), "repo_calls_left": MAX_REPO_CALLS - repo_calls}
            seen.append(result["output"])
        elif name == "test_patch" and p.tests_used < MAX_TESTS:
            p.tests_used += 1
            own_attacks += list((args.get("attack_examples") or [])[:6])
            own_benign += list((args.get("benign_examples") or [])[:6])
            result = run_patch_test(args, cve, judge, seen="\n".join(seen))
            result["tests_left"] = MAX_TESTS - p.tests_used
        elif name == "abstain":
            p.decision, p.abstain_reason = "ABSTAIN", args.get("reason") or "ADVISORY_TOO_THIN"
            ir = RuleIR(decision="ABSTAIN", abstain_reason=p.abstain_reason,  # type: ignore[arg-type]
                        rationale=(args.get("rationale") or "")[:1200])
            p.ir, p.explanation = ir.model_dump(), explain(ir)
            p.transcript.append({"turn": p.turns, "call": {"name": name, "args": args}, "result": "final"})
            return p, []
        elif name == "submit_patch":
            problems: list[str] = []
            irs: list[RuleIR] = []
            try:
                irs = _rules(args)
                problems = [f"rule {i + 1}: {x}" for i, ir in enumerate(irs) for x in lint(ir, relaxed_any=True)]
                if not irs:
                    problems = [f"rules is empty: {_RULE_HINT}"]
            except ValidationError as e:
                problems = _errors(e)
            if not problems:
                err = judge.compile(compile_patch(irs, cve, robust=True, wp_rest=True))
                problems = [f"compile error: {err[:600]}"] if err else []
            if not problems and not rejected_once:
                # One repair chance: replay everything the agent itself proposed (never the probe) on the final patch.
                problems = self_check(irs, cve, own_attacks, own_benign, judge, tested=p.tests_used > 0,
                                      spec=args.get("spec"), seen="\n".join(seen))
                rejected_once = bool(problems)
            if not problems:
                p.decision = "RULE"
                p.transcript.append({"turn": p.turns, "call": {"name": name, "args": args}, "result": "final"})
                return p, irs
            result = {"accepted": False, "problems": problems}
        else:
            result = {"error": f"tool {name} is not available now"}
        p.transcript.append({"turn": p.turns, "call": {"name": name, "args": args}, "result": result})
        part: dict[str, Any] = {"functionResponse": {"name": name, "response": result}}
        if call.get("id"):
            part["functionResponse"]["id"] = call["id"]
        contents.append({"role": "user", "parts": [part]})
    p.decision, p.abstain_reason = "ABSTAIN", "NO_DECISION"
    return p, []


# --------------------------------------------------------------------------------------------- ensemble
def _benign_examples(transcript: list[dict[str, Any]]) -> list[HttpRequest]:
    out: list[HttpRequest] = []
    for s in transcript:
        c = s.get("call") or {}
        if c.get("name") == "test_patch":
            examples = ((c.get("args") or {}).get("benign_examples") or [])[:6]
            out += [_example(e, i, f"b{len(out)}") for i, e in enumerate(examples)]
    return out


def benign_regression(rules: list[RuleIR], cve: str, benign: list[HttpRequest], judge: Judge) -> list[RuleIR]:
    """Deterministic, probe-free filter before shipping: drop a rule that lets a benign example through in its normal
    form but blocks the same request once a legitimate-but-tricky value (HARD_BENIGN) is substituted."""
    kept = []
    for ir in rules:
        prof = Profile(crs=False, rules=compile_patch([ir], cve, robust=True, wp_rest=True))
        base = judge.evaluate(benign, prof) if benign else []
        passing = [b for b, r in zip(benign, base, strict=True) if not r.interrupted]
        tricky = [v for b in passing for v in [_with_values(b, x) for x in HARD_BENIGN] if v is not None]
        if tricky and any(r.interrupted for r in judge.evaluate(tricky, prof)):
            continue
        kept.append(ir)
    return kept


def _member_calls(transcript: list[dict[str, Any]], name: str) -> list[dict[str, Any]]:
    return [(s.get("call") or {}).get("args") or {} for s in transcript if (s.get("call") or {}).get("name") == name]


def self_twin_regression(rules: list[RuleIR], cve: str, transcripts: list[list[dict[str, Any]]],
                         judge: Judge) -> list[RuleIR]:
    """v4.3 merge filter: drop a conditioned rule that blocks legitimate variants of either member's own attack
    examples (authenticated variants only for an auth gate when a member's spec says the fix adds authentication).
    One member's over-broad rule would otherwise sink the other member's correct one in the union."""
    attacks: list[HttpRequest] = []
    gate_ok = False
    for t in transcripts:
        tests = _member_calls(t, "test_patch")
        attacks += [_example(e, i, f"m{len(attacks)}") for a in tests
                    for i, e in enumerate((a.get("attack_examples") or [])[:6])]
        specs = [a.get("spec") or {} for a in tests + _member_calls(t, "submit_patch")]
        gate_ok = gate_ok or any(s.get("fix_kind") == "adds_authentication" for s in specs[-1:])
    kept = []
    for ir in rules:
        if ir.conditions and attacks:
            twins = _passable_self_twins(attacks, gate_ok and _is_gate(ir), judge)
            prof = Profile(crs=False, rules=compile_patch([ir], cve, robust=True, wp_rest=True))
            if twins and any(r.interrupted for r in judge.evaluate(twins, prof)):
                continue
        kept.append(ir)
    return kept


def _routes(ir: RuleIR) -> set[str]:
    assert ir.scope is not None
    return {"/" + "/".join(x for x in v.lower().split("/") if x) for v in ir.scope.path.all_values()}


def _is_gate(ir: RuleIR) -> bool:
    return any(c.target == "CREDENTIALS" for c in ir.conditions)


def _gated_requests(rules: list[RuleIR]) -> list[HttpRequest]:
    """A plain logged-in request (no payload) to every literal route an auth gate protects."""
    out: list[HttpRequest] = []
    for ir in rules:
        if not _is_gate(ir) or ir.scope is None or ir.scope.path.match in ("any", "regex"):
            continue
        method = "GET" if "GET" in ir.scope.methods else ir.scope.methods[0]
        for v in ir.scope.path.all_values():
            path = "/" + "/".join(x for x in v.split("/") if x)
            headers = {k: list(x) for k, x in DEFAULT_HEADERS.items()}
            headers.update({"Authorization": ["Bearer 0f3c9a7e51d24b68"], "Cookie": ["session=8d1e4b7a2c905f36"]})
            out.append(HttpRequest(id=f"gated{len(out)}", method=method, uri=path, headers=headers))
    return out


def gate_conflicts(rules: list[RuleIR], cve: str, judge: Judge) -> list[int]:
    """Indexes of non-gate rules that block a plain logged-in request to a route an auth gate of the same patch
    protects: a lockdown in disguise (e.g. a path-only regex) that locks legitimate users out."""
    reqs = _gated_requests(rules)
    bad: list[int] = []
    if not reqs:
        return bad
    for i, ir in enumerate(rules):
        if _is_gate(ir):
            continue
        res = judge.evaluate(reqs, Profile(crs=False, rules=compile_patch([ir], cve, robust=True, wp_rest=True)))
        if any(r.interrupted for r in res):
            bad.append(i)
    return bad


def drop_subsumed_lockdowns(rules: list[RuleIR]) -> list[RuleIR]:
    """Ensemble merge (v4.2): when one member locks a route down unconditionally and another member wrote a
    conditioned rule for the same route, keep the conditioned rule - the union would otherwise block every
    legitimate request to that route and discard the surgical answer."""
    conditioned = [ir for ir in rules if ir.conditions and ir.scope is not None]
    out = []
    for ir in rules:
        if not ir.conditions and ir.scope is not None and ir.scope.path.match != "regex" and any(
                _routes(ir) & _routes(c) for c in conditioned):
            continue
        out.append(ir)
    return out


def propose(cve: str, client: Client, judge: Judge, condition: str = "E6") -> Proposal:
    """Two members (advisory + diff; + repository). The patch is the union of their rules (deduplicated)."""
    members = [propose_member(cve, client, judge, use_repo=False), propose_member(cve, client, judge, use_repo=True)]
    rules: list[RuleIR] = []
    seen: set[str] = set()
    for _, irs in members:
        for ir in irs:
            key = ir.model_dump_json(exclude={"rationale"})
            if key not in seen:
                seen.add(key)
                rules.append(ir)
    benign = [b for m, _ in members for b in _benign_examples(m.transcript)]
    submitted = len(rules)
    rules = drop_subsumed_lockdowns(rules)
    conflicts = set(gate_conflicts(rules, cve, judge))
    rules = [ir for i, ir in enumerate(rules) if i not in conflicts]
    rules = benign_regression(rules, cve, benign, judge)
    rules = self_twin_regression(rules, cve, [m.transcript for m, _ in members], judge)
    # Never ship an auth gate on a route clients call before they have a session: it would break login for all.
    rules = [ir for ir in rules if not (_is_gate(ir) and ir.scope is not None
                                        and any(_PRELOGIN.search(v) for v in ir.scope.path.all_values()))]
    first = members[0][0]
    p = Proposal(cve=cve, condition=condition, decision="ABSTAIN", model=client.model,
                 context_chars={"members": len(members), **first.context_chars})
    for m, _ in members:
        p.turns += m.turns
        p.tests_used += m.tests_used
        p.served_models = sorted(set(p.served_models) | set(m.served_models))
        for k, v in m.tokens.items():
            p.tokens[k] = p.tokens.get(k, 0) + v
    p.transcript = [{"member": "no_repo", "transcript": members[0][0].transcript},
                    {"member": "repo", "transcript": members[1][0].transcript},
                    {"merge": {"rules_submitted": submitted, "rules_kept_after_benign_regression": len(rules)}}]
    if rules:
        p.decision = "RULE"
        p.ir = {"decision": "RULE", "rules": [r.model_dump() for r in rules]}
        p.seclang = compile_patch(rules, cve, robust=True, wp_rest=True)
        p.seclang_sha256 = rule_sha256(p.seclang)
        p.explanation = " OR ".join(explain(r).rstrip(".") for r in rules) + "."
    elif submitted:
        p.abstain_reason = "BENIGN_SELF_CHECK"  # every submitted rule failed the agent's own benign regression
    else:
        reasons = [m.abstain_reason for m, _ in members]
        p.abstain_reason = "NOT_WAF_PATCHABLE" if "NOT_WAF_PATCHABLE" in reasons else (reasons[0] or "NO_DECISION")
    if not rules:
        ir = RuleIR(decision="ABSTAIN", abstain_reason=(p.abstain_reason if p.abstain_reason in  # type: ignore[arg-type]
                    ("ADVISORY_TOO_THIN", "NOT_WAF_PATCHABLE") else "ADVISORY_TOO_THIN"))
        p.ir, p.explanation = ir.model_dump(), explain(ir)
        if p.abstain_reason == "BENIGN_SELF_CHECK":
            p.explanation = "No patch: every submitted rule blocked legitimate values in the agent's own benign check."
    return p
