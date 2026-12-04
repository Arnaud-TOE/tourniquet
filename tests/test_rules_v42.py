import json

import pytest

from tourniquet import agent_v42
from tourniquet.judge_client import Judge, Profile, default_binary
from tourniquet.models import HttpRequest
from tourniquet.rules import RuleIR, compile_patch, explain, lint

pytestmark = pytest.mark.skipif(not default_binary().exists(), reason="judge binary not built")

H = {"Host": ["target.local"]}


def rule(methods, match, path, conds):
    return RuleIR(decision="RULE", scope={"methods": methods, "path": {"match": match, "value": path}},
                  conditions=conds)


def blocked(ir, reqs, robust=True):
    sl = compile_patch([ir], "CVE-2099-0400", robust=robust)
    with Judge() as j:
        assert not j.compile(sl), sl
        return {r.id: x.interrupted for r, x in zip(reqs, j.evaluate(reqs, Profile(crs=False, rules=sl)), strict=True)}


def req(i, uri, method="GET", body="", **headers):
    h = {**H, **{k.replace("_", "-"): [v] for k, v in headers.items()}}
    return HttpRequest(id=i, method=method, uri=uri, headers=h, body=body)


def test_credentials_gate_accepts_any_credential():
    ir = rule(["GET", "HEAD", "POST"], "route", "/api/config", [{"target": "CREDENTIALS", "operator": "absent"}])
    out = blocked(ir, [req("anon", "/api/config"), req("bearer", "/api/config", Authorization="Bearer x"),
                       req("cookie", "/api/config", Cookie="sid=1"), req("key", "/api/config", X_API_Key="k"),
                       req("qtoken", "/api/config?access_token=1"), req("elsewhere", "/home")])
    assert out == {"anon": True, "bearer": False, "cookie": False, "key": False, "qtoken": False, "elsewhere": False}
    assert "no credential" in explain(ir)


def test_cross_origin_compares_origin_with_host():
    ir = rule(["GET", "OPTIONS"], "any", "/", [{"target": "REQUEST_HEADERS:Origin", "operator": "crossOrigin"}])
    assert lint(ir, relaxed_any=True) == []
    out = blocked(ir, [req("same", "/ping", Origin="http://target.local"),
                       req("same_tls", "/ping", Origin="https://target.local"),
                       req("lookalike", "/ping", Origin="http://127.0.0.1.evil.example"),
                       req("null", "/q", method="OPTIONS", Origin="null"), req("none", "/ping")])
    assert out == {"same": False, "same_tls": False, "lookalike": True, "null": True, "none": False}


def test_named_field_matches_at_any_json_depth_and_as_array():
    ir = rule(["POST"], "route", "/ingest", [{"target": "ARGS:value", "operator": "rx",
                                              "value": "(?i)^[a-z][a-z0-9+.-]*:"}])
    deep = json.dumps({"ingest_body": {"input": {"type": "uri", "value": "http://oast.example/x"}}})
    reqs = [req("deep", "/v1/ingest/async", "POST", deep, Content_Type="application/json"),
            req("form", "/ingest", "POST", "value=http://x", Content_Type="application/x-www-form-urlencoded"),
            req("benign", "/ingest", "POST", json.dumps({"input": {"value": "report.pdf"}}),
                Content_Type="application/json")]
    assert blocked(ir, reqs) == {"deep": True, "form": True, "benign": False}
    assert blocked(ir, reqs, robust=False)["deep"] is False  # frozen agents compile exactly as before


def test_raw_xml_body_is_visible_on_the_patched_route_only():
    ir = rule(["POST"], "route", "/api/soap", [{"target": "REQUEST_BODY", "operator": "rx",
                                                "value": r"(?i)<(?:\w+:)?password\b[^>]*>\s*0\s*<"}])
    body = "<E><password>0</password></E>"
    out = blocked(ir, [req("soap", "/api/soap/x.php", "POST", body, Content_Type="text/xml; charset=utf-8"),
                       req("ok", "/api/soap/x.php", "POST", "<E><password>s3cret</password></E>",
                           Content_Type="text/xml")])
    assert out == {"soap": True, "ok": False}


def test_site_wide_scope_needs_a_specific_positive_condition():
    host = rule(["GET"], "any", "/", [{"target": "REQUEST_HEADERS:Host", "operator": "rx", "value": "[/?#]"}])
    gate = rule(["GET"], "any", "/", [{"target": "CREDENTIALS", "operator": "absent"}])
    assert lint(host, relaxed_any=True) == [] and lint(host) != []  # v4.1 lint unchanged
    assert lint(gate, relaxed_any=True) != []


def test_credentials_and_cross_origin_validation():
    with pytest.raises(ValueError):
        rule(["GET"], "route", "/a", [{"target": "CREDENTIALS", "operator": "present"}])
    with pytest.raises(ValueError):
        rule(["GET"], "route", "/a", [{"target": "ARGS:x", "operator": "crossOrigin"}])


def test_v42_warnings_for_lockdowns_single_credentials_and_methods():
    spec = {"spec": {"vuln_class": "missing_authentication"}}
    lock = rule(["POST"], "route", "/api/system", [])
    single = rule(["POST"], "route", "/api/x", [{"target": "REQUEST_HEADERS:X-API-Key", "operator": "absent"}])
    cors = rule(["GET"], "route", "/rpc", [{"target": "REQUEST_HEADERS:Origin", "operator": "rx", "value": "evil"}])
    assert any("unconditionally" in w for w in agent_v42._class_warnings(spec, lock))
    ws = agent_v42._class_warnings(spec, single)
    assert any("CREDENTIALS" in w for w in ws) and any("GET" in w for w in ws)
    ws = agent_v42._class_warnings({"spec": {"vuln_class": "cross_origin_or_csrf"}}, cors)
    assert any("OPTIONS" in w for w in ws) and any("crossOrigin" in w for w in ws)


def test_merge_drops_a_lockdown_when_a_conditioned_rule_covers_the_same_route():
    gate = rule(["GET"], "route", "/api/system", [{"target": "CREDENTIALS", "operator": "absent"}])
    lock = rule(["GET"], "route", "/api/system/", [])
    other = rule(["GET"], "route", "/install", [])
    assert agent_v42.drop_subsumed_lockdowns([gate, lock, other]) == [gate, other]
    assert agent_v42.drop_subsumed_lockdowns([lock]) == [lock]


def test_self_check_really_replays_the_final_patch():
    irs = agent_v42._rules({"rules": [{"methods": ["GET"], "path_match": "route", "path": "/api/image",
                                       "rationale": "x", "conditions": [{"target": "ARGS:format", "operator": "rx",
                                                                         "value": "^https?://"}]}]})
    with Judge() as j:
        probs = agent_v42.self_check(irs, "CVE-2099-0401", [{"method": "GET", "target": "/api/image?format=//evil"}],
                                     [{"method": "GET", "target": "/api/image?format=png"}], j, tested=True,
                                     spec={"vuln_class": "ssrf"})
    assert any("not blocked" in p for p in probs)


def test_surface_spec_drives_method_scope_and_body_checks():
    spec = {"vuln_class": "missing_authentication", "surface_scope": "global_middleware", "methods": ["GET", "POST"],
            "input_locations": ["xml_body"]}
    gate = rule(["POST"], "route", "/api/config", [{"target": "CREDENTIALS", "operator": "absent"}])
    assert any("only covers" in w for w in agent_v42._class_warnings({"spec": spec}, gate))
    with Judge() as j:
        probs = agent_v42.self_check([gate], "CVE-2099-0402", [{"method": "POST", "target": "/api/config"}],
                                     [], j, tested=True, spec=spec)
    assert any("global middleware" in p for p in probs) and any("XML" in p for p in probs)


def test_route_segments_must_come_from_what_the_agent_read():
    seen = "Advisory: SSRF in load_file_from_uri (private_gpt/server/ingest/uri_loader.py). The {id} route ..."
    invented = rule(["POST"], "route", "/api/v1/ingest", [{"target": "ARGS:value", "operator": "rx", "value": "^x"}])
    grounded = rule(["POST"], "route", "/ingest/{id}", [{"target": "ARGS:value", "operator": "rx", "value": "^x"}])
    anywhere = rule(["POST"], "any", "/", [{"target": "ARGS:value", "operator": "rx", "value": "^x"}])
    assert agent_v42._ungrounded_segments(invented, seen) == ["api", "v1"]
    assert agent_v42._ungrounded_segments(grounded, seen) == []
    assert agent_v42._ungrounded_segments(anywhere, seen) == []
    assert agent_v42._ungrounded_segments(invented, "") == []  # nothing recorded: no check
    with Judge() as j:
        probs = agent_v42.self_check([invented], "CVE-2099-0403",
                                     [{"method": "POST", "target": "/api/v1/ingest?value=x"}], [], j, tested=True,
                                     seen=seen)
    assert any("appear nowhere" in p and "'api'" in p for p in probs)


def test_rule_that_locks_logged_in_users_out_of_a_gated_route_is_flagged_and_dropped():
    gate = rule(["GET", "POST"], "prefix", "/api/cache/", [{"target": "CREDENTIALS", "operator": "absent"}])
    disguised = rule(["GET"], "route", "/api", [{"target": "REQUEST_FILENAME", "operator": "rx",
                                                 "value": r"^/api/(?:env|cache)"}])
    traversal = rule(["GET"], "route", "/api", [{"target": "REQUEST_FILENAME", "operator": "rx", "value": r"\.\./"}])
    with Judge() as j:
        assert agent_v42.gate_conflicts([gate, disguised, traversal], "CVE-2099-0404", j) == [1]
        assert agent_v42.gate_conflicts([disguised], "CVE-2099-0404", j) == []  # no gate: nothing to protect
        probs = agent_v42.self_check([gate, disguised], "CVE-2099-0404", [{"method": "GET", "target": "/api/cache/x"}],
                                     [], j, tested=True)
    assert any("locks legitimate users out" in p for p in probs)
    ws = agent_v42._class_warnings({"spec": {"vuln_class": "missing_authentication"}}, disguised)
    assert any("only looks at the path" in w for w in ws)
