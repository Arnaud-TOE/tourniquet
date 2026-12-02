import pytest
from pydantic import ValidationError

from tourniquet.judge_client import Judge, Profile, default_binary
from tourniquet.models import HttpRequest
from tourniquet.rules import RuleIR, compile_rule, explain, lint, rule_id

H = {"Host": ["target.local"], "User-Agent": ["Mozilla/5.0"], "Accept": ["*/*"]}

SQLI = RuleIR.model_validate({
    "decision": "RULE",
    "rationale": "sort is concatenated into ORDER BY; allow only column names",
    "scope": {"methods": ["GET"], "path": {"match": "exact", "value": "/api/export"}},
    "conditions": [{"target": "ARGS:sort", "operator": "rx", "value": "^[A-Za-z0-9_]+$", "negate": True,
                    "transforms": ["urlDecodeUni"]}],
})
HEADER = RuleIR.model_validate({
    "decision": "RULE",
    "scope": {"methods": ["GET", "POST"], "path": {"match": "prefix", "value": "/api/"}},
    "conditions": [{"target": "REQUEST_HEADERS_NAMES", "operator": "rx", "value": "(?i)^x-webauth-user$"}],
})


def test_compile_is_deterministic_and_chained():
    a, b = compile_rule(SQLI, "CVE-2099-0001"), compile_rule(SQLI, "CVE-2099-0001")
    assert a == b
    assert a.count("SecRule") == 3 and a.count("chain") == 2
    assert f"id:{rule_id('CVE-2099-0001')}" in a
    assert "deny,status:403" in a
    assert "pass" in compile_rule(SQLI, "CVE-2099-0001", mode="count")


def test_explain_is_plain_english():
    assert explain(SQLI) == ("Blocks GET requests to `/api/export` when parameter `sort` does not match the "
                             "pattern `^[A-Za-z0-9_]+$`.")
    assert "endpoint lockdown" in explain(RuleIR.model_validate(
        {"decision": "RULE", "scope": {"methods": ["GET"], "path": {"match": "exact", "value": "/admin/export"}}}))


@pytest.mark.parametrize("bad", [
    {"decision": "RULE"},                                                     # no scope
    {"decision": "ABSTAIN"},                                                  # no reason
    {"decision": "RULE", "scope": {"methods": ["GET"], "path": {"match": "exact", "value": "/x"}},
     "conditions": [{"target": "SecRuleEngine Off", "operator": "rx", "value": "."}]},  # injection attempt
    {"decision": "RULE", "scope": {"methods": ["GET"], "path": {"match": "exact", "value": "/x\"\nSecRuleEngine Off"}}},
    {"decision": "RULE", "scope": {"methods": ["TRACE"], "path": {"match": "exact", "value": "/x"}}},
])
def test_invalid_ir_is_rejected(bad):
    with pytest.raises(ValidationError):
        RuleIR.model_validate(bad)


def test_lint_rejects_site_wide_and_always_true_rules():
    broad = RuleIR.model_validate(
        {"decision": "RULE", "scope": {"methods": ["GET"], "path": {"match": "prefix", "value": "/"}}})
    assert "path scope covers the whole site" in lint(broad)
    always = RuleIR.model_validate({
        "decision": "RULE", "scope": {"methods": ["GET"], "path": {"match": "exact", "value": "/x"}},
        "conditions": [{"target": "ARGS", "operator": "rx", "value": ".*"}]})
    assert any("empty string" in p for p in lint(always))
    assert lint(SQLI) == []


def test_compiled_rules_never_use_os_dependent_normalize_path():
    assert "normalizePath" not in compile_rule(SQLI, "CVE-2099-0001")


@pytest.mark.skipif(not default_binary().exists(), reason="judge binary not built")
def test_path_scope_tolerates_normalisation_tricks_but_not_other_paths():
    rule = compile_rule(RuleIR.model_validate({
        "decision": "RULE", "scope": {"methods": ["GET"], "path": {"match": "exact", "value": "/api/export"}}}),
        "CVE-2099-0003")
    same = ["/api/export", "/api/./export", "//api//export", "/api/export/", "/API/Export", "/api/%65xport"]
    other = ["/api/exports", "/api/export/extra", "/api", "/other/api/export"]
    with Judge() as j:
        res = j.evaluate([HttpRequest(id=p, uri=p + "?x=1", headers=dict(H)) for p in same + other],
                         Profile(crs=False, rules=rule))
    assert [r.interrupted for r in res] == [True] * len(same) + [False] * len(other)


@pytest.mark.skipif(not default_binary().exists(), reason="judge binary not built")
def test_compiled_rules_load_and_behave_in_coraza():
    rules = compile_rule(SQLI, "CVE-2099-0001")
    probe = HttpRequest(id="p", uri="/api/export?sort=id,(select%20pg_sleep(5))", headers=dict(H))
    twin = HttpRequest(id="t", uri="/api/export?sort=created_at", headers=dict(H))
    other = HttpRequest(id="o", uri="/api/other?sort=id,(select%20pg_sleep(5))", headers=dict(H))
    with Judge() as j:
        assert j.compile(rules) is None
        res = j.evaluate([probe, twin, other], Profile(crs=False, rules=rules))
        assert [r.interrupted for r in res] == [True, False, False]
        hdr = compile_rule(HEADER, "CVE-2099-0002")
        res2 = j.evaluate([HttpRequest(id="h", uri="/api/v1/user", headers={**H, "X-WebAuth-User": ["admin"]}),
                           HttpRequest(id="n", uri="/api/v1/user", headers=dict(H))], Profile(crs=False, rules=hdr))
        assert [r.interrupted for r in res2] == [True, False]


@pytest.mark.skipif(not default_binary().exists(), reason="judge binary not built")
def test_suffix_scope_tolerates_unknown_mount_prefix():
    rule = compile_rule(RuleIR.model_validate({
        "decision": "RULE", "scope": {"methods": ["GET"], "path": {"match": "suffix", "value": "/manager/config"}}}),
        "CVE-2099-0004")
    same = ["/manager/config", "/app/manager/config", "//x/manager//config/", "/x/./manager/./config"]
    other = ["/xmanager/config", "/manager/config2", "/manager/config/extra", "/config"]
    with Judge() as j:
        res = j.evaluate([HttpRequest(id=p, uri=p + "?x=1", headers=dict(H)) for p in same + other],
                         Profile(crs=False, rules=rule))
    assert [r.interrupted for r in res] == [True] * len(same) + [False] * len(other)


def test_lint_rejects_bare_one_segment_suffix():
    ir = RuleIR.model_validate(
        {"decision": "RULE", "scope": {"methods": ["GET"], "path": {"match": "suffix", "value": "/index.php"}}})
    assert any("too broad" in p for p in lint(ir))


@pytest.mark.skipif(not default_binary().exists(), reason="judge binary not built")
def test_path_alternatives_cover_several_routes_and_stay_normalisation_tolerant():
    ir = RuleIR.model_validate({"decision": "RULE", "scope": {"methods": ["GET"], "path": {
        "match": "suffix", "value": "/api/system/fileView", "alternatives": ["/api/system/fileDownload"]}},
        "conditions": [{"target": "ARGS:file", "operator": "contains", "value": ".."}]})
    assert "`/api/system/fileView` or `/api/system/fileDownload`" in explain(ir)
    rule = compile_rule(ir, "CVE-2099-0005")
    hit = ["/api/system/fileView", "//api/./system/fileDownload/"]
    miss = ["/api/system/fileList"]
    with Judge() as j:
        res = j.evaluate([HttpRequest(id=p, uri=p + "?file=../x", headers=dict(H)) for p in hit + miss],
                         Profile(crs=False, rules=rule))
    assert [r.interrupted for r in res] == [True, True, False]
    with pytest.raises(ValidationError):
        RuleIR.model_validate({"decision": "RULE", "scope": {"methods": ["GET"], "path": {
            "match": "regex", "value": "^/a$", "alternatives": ["/b"]}}})


@pytest.mark.skipif(not default_binary().exists(), reason="judge binary not built")
def test_route_match_and_absent_operator_behave_in_coraza():
    from tourniquet.rules import warnings
    ir = RuleIR.model_validate({"decision": "RULE", "scope": {"methods": ["GET"], "path": {
        "match": "route", "value": "/v2/users"}},
        "conditions": [{"target": "REQUEST_HEADERS:Cookie", "operator": "absent"}]})
    assert "is absent" in explain(ir) and "containing the route" in explain(ir)
    rule = compile_rule(ir, "CVE-2099-0006")
    assert 'SecRule &REQUEST_HEADERS:Cookie "@eq 0"' in rule
    reqs = [HttpRequest(id="anon-me", uri="/api/v2/users/me?x=1", headers=dict(H)),
            HttpRequest(id="anon-root", uri="//v2/./users", headers=dict(H)),
            HttpRequest(id="cookie", uri="/v2/users/me", headers={**H, "Cookie": ["s=1"]}),
            HttpRequest(id="other", uri="/v2/usersettings", headers=dict(H))]
    with Judge() as j:
        res = j.evaluate(reqs, Profile(crs=False, rules=rule))
    assert [r.interrupted for r in res] == [True, True, False, False]
    neg = RuleIR.model_validate({"decision": "RULE", "scope": {"methods": ["GET"], "path": {
        "match": "route", "value": "/v2/users"}},
        "conditions": [{"target": "REQUEST_HEADERS:Cookie", "operator": "rx", "value": ".+", "negate": True}]})
    assert any("never fires when that field is absent" in w for w in warnings(neg))
    with pytest.raises(ValidationError):
        RuleIR.model_validate({"decision": "RULE", "scope": {"methods": ["GET"], "path": {
            "match": "route", "value": "/x/y"}}, "conditions": [{"target": "ARGS", "operator": "absent"}]})


@pytest.mark.skipif(not default_binary().exists(), reason="judge binary not built")
def test_body_conditions_see_form_json_and_text_bodies():
    from tourniquet.rules import warnings
    ir = RuleIR.model_validate({"decision": "RULE", "scope": {"methods": ["POST"], "path": {
        "match": "route", "value": "/options/set"}},
        "conditions": [{"target": "REQUEST_BODY", "operator": "rx", "value": "noauth", "transforms": ["lowercase"]}]})
    rule = compile_rule(ir, "CVE-2099-0007")
    assert "forceRequestBodyVariable=On" in rule and "REQUEST_BODY|ARGS_POST|ARGS_POST_NAMES" in rule
    mk = lambda i, ct, b: HttpRequest(id=i, method="POST", uri="/api/options/set",  # noqa: E731
                                      headers={**H, "Content-Type": [ct]}, body=b)
    reqs = [mk("json", "application/json", '{"rc":{"NoAuth":true}}'), mk("form", "application/x-www-form-urlencoded",
            "NoAuth=1"), mk("text", "text/plain", "NoAuth"), mk("benign", "application/json", '{"rc":{"Auth":true}}')]
    with Judge() as j:
        assert j.compile(rule) is None
        res = j.evaluate(reqs, Profile(crs=False, rules=rule))
    assert [r.interrupted for r in res] == [True, True, True, False]
    cs = RuleIR.model_validate({"decision": "RULE", "scope": {"methods": ["POST"], "path": {
        "match": "route", "value": "/options/set"}},
        "conditions": [{"target": "ARGS", "operator": "rx", "value": "noauth"}]})
    assert any("case-sensitive" in w for w in warnings(cs))


@pytest.mark.skipif(not default_binary().exists(), reason="judge binary not built")
def test_any_path_scope_only_for_specific_headers():
    def site_wide(cond):
        return RuleIR.model_validate({"decision": "RULE", "scope": {"methods": ["GET"], "path": {
            "match": "any", "value": "/"}}, "conditions": [cond]})

    ok = site_wide({"target": "REQUEST_HEADERS:X-Original-URI", "operator": "present"})
    assert lint(ok) == [] and "to any path" in explain(ok)
    assert any("site-wide" in p for p in lint(site_wide({"target": "ARGS", "operator": "rx", "value": r"\.\./"})))
    ua = site_wide({"target": "REQUEST_HEADERS:User-Agent", "operator": "contains", "value": "curl"})
    assert any("site-wide" in p for p in lint(ua))
    rule = compile_rule(ok, "CVE-2099-0008")
    assert "REQUEST_FILENAME" not in rule
    reqs = [HttpRequest(id="spoof", uri="/", headers={**H, "X-Original-URI": ["/.well-known/x"]}),
            HttpRequest(id="plain", uri="/", headers=dict(H))]
    with Judge() as j:
        assert j.compile(rule) is None
        assert [r.interrupted for r in j.evaluate(reqs, Profile(crs=False, rules=rule))] == [True, False]
