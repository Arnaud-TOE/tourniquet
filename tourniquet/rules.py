"""Constrained rule IR, deterministic compiler to SecLang, scope lint and plain-English rendering.

The model never writes SecLang. It fills this IR; code validates it, lints its scope, compiles it,
and describes it in plain English. Coraza then decides whether it may ship.
"""

from __future__ import annotations

import hashlib
import re
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

Method = Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
Operator = Literal["rx", "contains", "streq", "beginsWith", "endsWith", "eq", "gt", "lt", "pm",
                   "detectSQLi", "detectXSS", "present", "absent", "crossOrigin"]
Transform = Literal["lowercase", "urlDecodeUni", "htmlEntityDecode", "removeWhitespace", "compressWhitespace",
                    "normalizePath", "cmdLine", "base64Decode", "jsDecode", "trim", "length"]

# Targets the model may use. "<name>" suffixes are validated separately.
_TARGET = re.compile(
    r"^(ARGS|ARGS_GET|ARGS_POST|REQUEST_HEADERS|REQUEST_COOKIES|FILES|FILES_NAMES)(:[A-Za-z0-9_.\-\[\]]{1,64})?$|"
    r"^(ARGS_NAMES|REQUEST_HEADERS_NAMES|REQUEST_COOKIES_NAMES|REQUEST_BODY|QUERY_STRING|REQUEST_FILENAME|"
    r"REQUEST_BASENAME|CREDENTIALS)$"
)
_NO_VALUE_OPS = {"detectSQLi", "detectXSS", "present", "absent", "crossOrigin"}
# CREDENTIALS + absent (v4.2): an auth gate that accepts any credential carrier - no Authorization header, no Cookie
# header, no API-key/token header, no API-key/token parameter. It blocks unauthenticated requests without assuming
# which credential the application's legitimate users send.
CREDENTIAL_LINKS = [
    "&REQUEST_HEADERS:Authorization",
    "&REQUEST_HEADERS:Cookie",
    "&REQUEST_HEADERS:/(?i)^x-(?:api-?key|auth-?token|access-?token|token|session-?token|csrf-?token)$/",
    "&ARGS:/(?i)^(?:api_?key|apikey|access_?token|auth_?token|token|jwt|session_?id)$/",
]
_COUNT_OPS = {"present": "@gt 0", "absent": "@eq 0"}  # compiled on the &TARGET count: safe when the field is absent
RULE_ID_BASE = 1_000_000
BODY_TARGETS = "REQUEST_BODY|ARGS_POST|ARGS_POST_NAMES"  # what "the body" means once compiled


def _clean_path(v: str) -> str:
    if any(c in v for c in "\r\n\"") or "\\x00" in v or v.endswith("\\"):
        raise ValueError("path must not contain quotes or newlines, nor end with a backslash")
    return v


class PathScope(BaseModel):
    match: Literal["exact", "prefix", "suffix", "route", "regex", "any"]
    value: str = Field(min_length=1, max_length=256)
    alternatives: list[str] = Field(default_factory=list, max_length=3)  # more routes, same match kind

    @field_validator("value")
    @classmethod
    def _clean(cls, v: str) -> str:
        return _clean_path(v)

    @field_validator("alternatives")
    @classmethod
    def _clean_alts(cls, vs: list[str]) -> list[str]:
        return [_clean_path(v) for v in vs if v]

    @model_validator(mode="after")
    def _no_regex_alts(self) -> PathScope:
        if self.match in ("regex", "any") and self.alternatives:
            raise ValueError(f"alternatives are not allowed with a {self.match} path")
        return self

    def all_values(self) -> list[str]:
        return [self.value, *self.alternatives]


class Scope(BaseModel):
    methods: list[Method] = Field(min_length=1, max_length=7)
    path: PathScope


class Condition(BaseModel):
    target: str
    operator: Operator
    value: str = Field(default="", max_length=512)
    negate: bool = False
    transforms: list[Transform] = Field(default_factory=list, max_length=6)

    @field_validator("target")
    @classmethod
    def _target(cls, v: str) -> str:
        if not _TARGET.match(v):
            raise ValueError(f"unsupported target {v!r}")
        return v

    @model_validator(mode="after")
    def _value(self) -> Condition:
        if any(c in self.value for c in "\r\n"):
            raise ValueError("value must be a single line")
        if self.value.endswith("\\"):
            raise ValueError("value must not end with a backslash")
        if self.operator not in _NO_VALUE_OPS and not self.value:
            raise ValueError(f"operator {self.operator} needs a value")
        if self.target == "CREDENTIALS" and (self.operator != "absent" or self.negate):
            raise ValueError("CREDENTIALS only supports operator 'absent' (no credential of any kind is sent)")
        if self.operator == "crossOrigin" and (self.negate or self.target.lower() not in (
                "request_headers:origin", "request_headers:referer")):
            raise ValueError("crossOrigin applies to REQUEST_HEADERS:Origin (or Referer) and cannot be negated")
        if self.operator in _COUNT_OPS and self.target != "CREDENTIALS":
            if ":" not in self.target:
                raise ValueError(f"operator {self.operator} needs a named field, e.g. REQUEST_HEADERS:Cookie")
            if self.negate:
                raise ValueError(f"operator {self.operator} cannot be negated (use the other one)")
        if self.operator == "rx":
            try:
                re.compile(self.value)
            except re.error as e:
                raise ValueError(f"invalid regex: {e}") from e
        return self


class RuleIR(BaseModel):
    """What the agent submits. Either a rule or a reasoned abstention."""

    decision: Literal["RULE", "ABSTAIN"]
    abstain_reason: Literal["ADVISORY_TOO_THIN", "NOT_WAF_PATCHABLE"] | None = None
    rationale: str = Field(default="", max_length=1200)
    scope: Scope | None = None
    conditions: list[Condition] = Field(default_factory=list, max_length=3)

    @model_validator(mode="after")
    def _shape(self) -> RuleIR:
        if self.decision == "RULE" and self.scope is None:
            raise ValueError("a RULE needs a scope (methods + path)")
        if self.decision == "ABSTAIN" and self.abstain_reason is None:
            raise ValueError("an ABSTAIN needs an abstain_reason")
        return self


# --------------------------------------------------------------------------------------------- lint
_BROAD_PATHS = {"/", "/*", ".*", "^/", "^/.*", "/.*", ""}


def _specific_positive(c: Condition) -> bool:
    """v4.2: a positive test on one named field (any header, parameter, cookie, parameter names) or crossOrigin."""
    if c.negate or c.operator in ("absent", "present") or c.target == "CREDENTIALS":
        return False
    return ":" in c.target or c.target == "ARGS_NAMES" or c.operator == "crossOrigin"


def lint(ir: RuleIR, relaxed_any: bool = False) -> list[str]:
    """Deterministic scope checks. Any message here rejects the draft before Coraza even sees it.

    ``relaxed_any`` (agent v4.2): a site-wide scope is allowed with any positive test on a named field (e.g. a Host
    header containing '/', '?' or '#', a token parameter sent as an array), since flaws in global middleware are
    reachable on every route; generic and tricky benign traffic still has to pass.
    """
    problems: list[str] = []
    if ir.decision != "RULE" or ir.scope is None:
        return problems
    p = ir.scope.path
    if p.match == "any" and relaxed_any:
        if not any(_specific_positive(c) for c in ir.conditions):
            problems.append("a site-wide scope ('any') needs a positive condition on a named field (header, "
                            "parameter, cookie or parameter names) that legitimate requests never match")
        return problems + _condition_lint(ir)
    if p.match == "any":
        if not any(c.target.lower().startswith("request_headers:") and c.target.split(":", 1)[1].lower()
                   not in _COMMON_HEADERS and not c.negate and c.operator != "absent" for c in ir.conditions):
            problems.append("a site-wide scope ('any') is only allowed with a positive condition on a specific "
                            "non-standard request header (e.g. a spoofed proxy or routing header)")
        return problems + _condition_lint(ir)
    for v in p.all_values():
        if v.strip() in _BROAD_PATHS:
            problems.append("path scope covers the whole site")
        segments = [s for s in v.split("/") if s]
        if p.match != "regex" and not v.startswith("/"):
            problems.append("exact/prefix/suffix paths must start with '/'")
        if p.match != "regex" and len(segments) == 0:
            problems.append("path must name at least one segment")
        if p.match in ("suffix", "route") and len(segments) == 1 and not ir.conditions:
            problems.append(f"a one-segment {p.match} scope with no condition is too broad")
    if p.match == "regex":
        try:
            rx = re.compile(p.value)
        except re.error as e:
            problems.append(f"invalid path regex: {e}")
        else:
            if all(rx.search(x) for x in ("/", "/index.html", "/a/b/c", "/static/app.js")):
                problems.append("path regex matches unrelated paths (too broad)")
    return problems + _condition_lint(ir)


_COMMON_HEADERS = {"host", "user-agent", "accept", "accept-language", "accept-encoding", "connection", "cookie",
                   "authorization", "content-type", "content-length", "referer", "origin", "cache-control"}


def _condition_lint(ir: RuleIR) -> list[str]:
    problems: list[str] = []
    for i, c in enumerate(ir.conditions):
        if c.operator == "rx":
            rx = re.compile(c.value)
            if rx.search("") and not c.negate:
                problems.append(f"condition {i + 1} regex matches the empty string (always true)")
            if c.target in ("ARGS", "REQUEST_BODY", "QUERY_STRING") and all(
                    rx.search(x) for x in ("42", "report", "jane.doe@example.com")):
                problems.append(f"condition {i + 1} matches ordinary values on every argument")
    return problems


def warnings(ir: RuleIR) -> list[str]:
    """Non-blocking advice returned to the agent by its test tool (SecLang semantics that surprise authors)."""
    out: list[str] = []
    for i, c in enumerate(ir.conditions):
        if c.negate and ":" in c.target and c.operator not in _COUNT_OPS:
            out.append(f"condition {i + 1}: a negated test on {c.target} never fires when that field is absent "
                       f"from the request; if absence matters, use operator 'absent' instead")
    for i, c in enumerate(ir.conditions):
        cased = c.operator in ("rx", "contains", "streq", "pm", "beginsWith", "endsWith")
        insensitive = "(?i)" in c.value or "lowercase" in c.transforms
        if cased and not insensitive and re.search(r"[A-Za-z]", re.sub(r"\\.", "", c.value)):  # ignore \r, \n…
            out.append(f"condition {i + 1}: matching is case-sensitive; add t:lowercase (and lowercase the value) "
                       f"or (?i) if the application accepts any case")
    for i, c in enumerate(ir.conditions):
        if c.target == "REQUEST_BODY" and c.operator == "rx" and re.search(r'"(?:\\s\*)?\s*:|\[\\s\\S\]', c.value):
            out.append(f"condition {i + 1}: JSON bodies are inspected field by field (each value and each name), not "
                       f"as raw text, so a pattern spanning several JSON fields never matches; use one "
                       f"ARGS:json.<field> condition per field instead")
    if ir.scope is not None and ir.scope.path.match in ("route", "suffix", "exact", "prefix"):
        for v in ir.scope.path.all_values():
            segs = [x for x in v.split("/") if x]
            if len(segs) > 1 and re.fullmatch(r"v\d+(\.\d+)?", segs[0], re.I):
                out.append(f"path {v!r} starts with a version segment; if the handler is also mounted without it "
                           f"(legacy routes) or under other versions, use {'/' + '/'.join(segs[1:])!r} instead")
    for i, c in enumerate(ir.conditions):
        if c.target == "QUERY_STRING":
            out.append(f"condition {i + 1}: QUERY_STRING is the raw query only: double encoding and moving the "
                       f"parameter to the body (GET->POST) bypass it; prefer ARGS or ARGS:<name>")
    if ir.scope is not None and ir.scope.path.match == "regex":
        out.append("regex paths are not tolerant to '//', '/./' or case tricks; prefer suffix or route")
    return out


# ----------------------------------------------------------------------------------------- compile
def rule_id(cve: str, salt: str = "") -> int:
    h = int(hashlib.sha256(f"{cve}|{salt}".encode()).hexdigest()[:8], 16)
    return RULE_ID_BASE + h % 900_000


def _esc(v: str) -> str:
    """Escape for a double-quoted SecLang operator argument.

    SecLang passes backslashes through literally (regex escapes like '\\.' must survive), and only '\\"'
    is an escape. A trailing backslash would escape the closing quote, so it is rejected upstream.
    """
    if v.endswith("\\"):
        raise ValueError("operator argument must not end with a backslash")
    return v.replace('"', '\\"')


_SEP = r"/+(?:\./+)*"  # tolerates '//', '/./' and repeated slashes


def path_regex(p: PathScope) -> str:
    """Portable, normalisation-tolerant path regex.

    We deliberately avoid Coraza's t:normalizePath: it relies on the OS path library and turns '/' into
    '\\' on Windows builds, so the same rule would behave differently per platform.
    """
    if p.match == "regex":
        return p.value
    bodies = []
    for v in p.all_values():
        segs = [s for s in v.split("/") if s]
        tail = "/" if p.match == "prefix" and v.endswith("/") else ""
        bodies.append(_SEP + _SEP.join(re.escape(s) for s in segs) + tail)
    body = bodies[0] if len(bodies) == 1 else "(?:" + "|".join(bodies) + ")"
    if p.match == "exact":
        return f"(?i)^{body}/*$"
    if p.match == "suffix":  # deployment prefix unknown: match the route's trailing segments only
        return f"(?i){body}/*$"
    if p.match == "route":  # the route's segments anywhere, sub-paths included (/v2/users matches /v2/users/me)
        return f"(?i){body}(?:/|$)"
    return f"(?i)^{body}"


def _path_condition(p: PathScope) -> tuple[str, str]:
    return "@rx", path_regex(p)


_NAMED_ARGS = re.compile(r"^(ARGS|ARGS_GET|ARGS_POST):(.+)$")


def _any_depth(target: str) -> str:
    """v4.2: ARGS:name matches the field wherever the application reads it - query, form, PHP-style arrays
    (name[], name[key]) and JSON at any depth (json.name, json.a.b.name, json.name.0)."""
    m = _NAMED_ARGS.match(target)
    if not m:
        return target
    name = m.group(2)[5:] if m.group(2).lower().startswith("json.") else m.group(2)
    return f"{m.group(1)}:/(?i)^(?:json\\.(?:.+\\.)?)?{re.escape(name)}(?:\\.\\d+|\\[[^\\]]*\\])*$/"


def _cross_origin_links(target: str) -> list[str]:
    """The header names another site than the request's own Host (absent header: never fires)."""
    if target.lower().endswith("referer"):
        return [f'SecRule {target} "!@beginsWith {s}://%{{request_headers.host}}/" "t:none'
                for s in ("http", "https")]
    return [f'SecRule {target} "!@streq {s}://%{{request_headers.host}}" "t:none' for s in ("http", "https")]


def _wp_rest_twin(ir: RuleIR) -> RuleIR | None:
    """WordPress serves every REST route twice: /wp-json/<ns>/<route> and ?rest_route=/<ns>/<route> on any path
    (/, /index.php). For a rule scoped to /wp-json/... routes: the same rule keyed on ARGS_GET:rest_route."""
    if ir.scope is None or ir.scope.path.match in ("any", "regex"):
        return None
    rests = []
    for v in ir.scope.path.all_values():
        segs = [x for x in v.lower().split("/") if x]
        if "wp-json" in segs and segs.index("wp-json") < len(segs) - 1:
            rests.append("/+".join(re.escape(x) for x in segs[segs.index("wp-json") + 1:]))
    if not rests:
        return None
    body = rests[0] if len(rests) == 1 else "(?:" + "|".join(rests) + ")"
    cond = Condition(target="ARGS_GET:rest_route", operator="rx", value=f"(?i)^/*{body}(?:/|$)",
                     transforms=["urlDecodeUni"])
    scope = ir.scope.model_copy(update={"path": PathScope(match="any", value="/")})
    return ir.model_copy(update={"scope": scope, "conditions": [cond, *ir.conditions]})


def compile_rule(ir: RuleIR, cve: str, mode: Literal["block", "count"] = "block", salt: str = "",
                 robust: bool = False, wp_rest: bool = False) -> str:
    """Compile a RULE IR into one SecLang chained rule. Raises ValueError for an ABSTAIN.

    ``robust`` (agent v4.2 and later): named parameters match at any JSON depth and as arrays, and raw XML / SOAP
    bodies are made visible to REQUEST_BODY on the patched route. ``wp_rest`` (agent v4.3): a rule scoped to a
    WordPress /wp-json/ route also covers the ?rest_route= form. Older agents compile exactly as frozen.
    """
    if ir.decision != "RULE" or ir.scope is None:
        raise ValueError("cannot compile an abstention")
    twin = _wp_rest_twin(ir) if wp_rest else None
    if twin is not None:
        return "\n".join([compile_rule(ir, cve, mode, salt, robust),
                          compile_rule(twin, cve, mode, salt + "wp", robust)])
    rid = rule_id(cve, salt)
    action = "deny,status:403" if mode == "block" else "pass"
    msg = f"tourniquet virtual patch for {cve}"
    methods = "|".join(sorted(set(ir.scope.methods)))
    head = (f'SecRule REQUEST_METHOD "@rx ^(?:{methods})$" '
            f'"id:{rid},phase:2,{action},log,msg:\'{msg}\',tag:\'tourniquet\',tag:\'{cve}\',chain"')
    site_wide = ir.scope.path.match == "any"
    op, val = ("@unconditionalMatch", "") if site_wide else _path_condition(ir.scope.path)
    prelude: list[str] = []
    if site_wide and any(c.target == "REQUEST_BODY" for c in ir.conditions):
        body_id = rule_id(cve, salt + "body")
        prelude.append(f'SecAction "id:{body_id},phase:1,pass,nolog,ctl:forceRequestBodyVariable=On"')
    elif any(c.target == "REQUEST_BODY" for c in ir.conditions):
        # Coraza fills REQUEST_BODY only for form bodies. The patch carries its own phase-1 switch (scoped to the
        # route) so raw text/XML bodies are visible too, and also inspects parsed body fields (JSON) and their names.
        body_id = rule_id(cve, salt + "body")
        prelude.append(f'SecRule REQUEST_FILENAME "{op} {_esc(val)}" "id:{body_id},phase:1,pass,nolog,'
                       f't:none,t:urlDecodeUni,ctl:forceRequestBodyVariable=On"')
    if robust and any(c.target == "REQUEST_BODY" for c in ir.conditions):
        # XML/SOAP bodies are parsed into XML:/* and never reach REQUEST_BODY: switch them to RAW on this route only.
        xml_id = rule_id(cve, salt + "xml")
        where = ("" if site_wide else f',chain"\n  SecRule REQUEST_FILENAME "{op} {_esc(val)}" '
                 f'"t:none,t:urlDecodeUni')
        prelude.append(f'SecRule REQUEST_HEADERS:Content-Type "@rx (?i)xml" "id:{xml_id},phase:1,pass,nolog,t:none'
                       f'{where},ctl:requestBodyProcessor=RAW"')
    links = [] if site_wide else [(f'SecRule REQUEST_FILENAME "{op} {_esc(val)}" "t:none,t:urlDecodeUni',
                                    bool(ir.conditions))]
    for i, c in enumerate(ir.conditions):
        last = i == len(ir.conditions) - 1
        if c.target == "CREDENTIALS":
            links += [(f'SecRule {x} "@eq 0" "t:none', not (last and j == len(CREDENTIAL_LINKS) - 1))
                      for j, x in enumerate(CREDENTIAL_LINKS)]
            continue
        if c.operator == "crossOrigin":
            xs = _cross_origin_links(c.target)
            links += [(x, not (last and j == len(xs) - 1)) for j, x in enumerate(xs)]
            continue
        if c.operator in _COUNT_OPS:
            t = _any_depth(c.target) if robust else c.target
            links.append((f'SecRule &{t} "{_COUNT_OPS[c.operator]}" "t:none', not last))
            continue
        target = BODY_TARGETS if c.target == "REQUEST_BODY" else (_any_depth(c.target) if robust else c.target)
        neg = "!" if c.negate else ""
        operand = f"@{c.operator}" + (f" {_esc(c.value)}" if c.value and c.operator not in _NO_VALUE_OPS else "")
        tf = "".join(f",t:{t}" for t in c.transforms)
        links.append((f'SecRule {target} "{neg}{operand}" "t:none{tf}', i < len(ir.conditions) - 1))
    if not links:  # site-wide rule without conditions cannot pass lint; keep the SecLang well-formed anyway
        head = head.replace(",chain\"", "\"")
    lines = prelude + [head]
    for text, more in links:
        lines.append("  " + text + (',chain"' if more else '"'))
    return "\n".join(lines)


def compile_patch(rules: list[RuleIR], cve: str, mode: Literal["block", "count"] = "block",
                  robust: bool = False, wp_rest: bool = False) -> str:
    """Several independent rules (OR): a request is blocked if any rule matches. Each gets its own ids."""
    if not rules:
        raise ValueError("empty patch")
    if len(rules) == 1:
        return compile_rule(rules[0], cve, mode, robust=robust, wp_rest=wp_rest)
    return "\n".join(compile_rule(ir, cve, mode, salt=f"r{i}", robust=robust, wp_rest=wp_rest)
                     for i, ir in enumerate(rules))


def rule_sha256(seclang: str) -> str:
    return hashlib.sha256(seclang.encode()).hexdigest()


# -------------------------------------------------------------------------------------- explain
_OP_TEXT = {
    "rx": "matches the pattern", "contains": "contains", "streq": "equals", "beginsWith": "starts with",
    "endsWith": "ends with", "eq": "equals the number", "gt": "is greater than", "lt": "is less than",
    "pm": "contains one of", "detectSQLi": "looks like SQL injection (libinjection)",
    "detectXSS": "looks like cross-site scripting (libinjection)",
    "present": "is present", "absent": "is absent",
}


def _target_text(t: str) -> str:
    kind, _, name = t.partition(":")
    names = {"ARGS": "parameter", "ARGS_GET": "query parameter", "ARGS_POST": "form parameter",
             "REQUEST_HEADERS": "header", "REQUEST_COOKIES": "cookie", "FILES": "uploaded file field",
             "FILES_NAMES": "uploaded file name"}
    if name:
        return f"{names.get(kind, kind.lower())} `{name}`"
    return {"ARGS": "any parameter", "ARGS_NAMES": "a parameter name", "REQUEST_HEADERS_NAMES": "a header name",
            "REQUEST_BODY": "the body (raw, or any parsed field or field name)",
            "QUERY_STRING": "the query string", "REQUEST_FILENAME": "the path",
            "REQUEST_COOKIES_NAMES": "a cookie name", "REQUEST_BASENAME": "the file name in the path",
            "FILES_NAMES": "an uploaded file name"}.get(kind, kind.lower())


def explain(ir: RuleIR) -> str:
    """One plain-English sentence, generated by code (not by the model)."""
    if ir.decision == "ABSTAIN":
        why = {"ADVISORY_TOO_THIN": "the advisory and fix do not identify the attack surface precisely enough",
               "NOT_WAF_PATCHABLE": "the exploit cannot be told apart from legitimate traffic at the edge"}
        return f"No rule: {why.get(ir.abstain_reason or '', 'abstained')}."
    assert ir.scope is not None
    m = "/".join(ir.scope.methods)
    p = ir.scope.path
    vals = " or ".join(f"`{v}`" for v in p.all_values())
    where = {"exact": f"to {vals}", "prefix": f"to paths starting with {vals}",
             "suffix": f"to paths ending with {vals}", "route": f"to paths containing the route {vals}",
             "any": "to any path",
             "regex": f"to paths matching {vals}"}[p.match]
    if not ir.conditions:
        return f"Blocks every {m} request {where} (endpoint lockdown)."
    parts = []
    for c in ir.conditions:
        if c.target == "CREDENTIALS":
            parts.append("no credential is sent (no Authorization or Cookie header, no API-key or token header "
                         "or parameter)")
            continue
        if c.operator == "crossOrigin":
            parts.append(f"{_target_text(c.target)} names another site than the request's own host")
            continue
        val = "" if c.operator in _NO_VALUE_OPS else f" `{c.value}`"
        neg = "does not " if c.negate else ""
        verb = _OP_TEXT[c.operator]
        if c.negate:
            verb = verb.replace("matches", "match").replace("contains", "contain").replace("equals", "equal")
        parts.append(f"{_target_text(c.target)} {neg}{verb}{val}")
    return f"Blocks {m} requests {where} when " + " and ".join(parts) + "."
