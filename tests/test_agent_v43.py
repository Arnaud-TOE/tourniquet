import pytest

from tourniquet import agent_v42, agent_v43
from tourniquet.judge_client import Judge, default_binary
from tourniquet.rules import RuleIR

pytestmark = pytest.mark.skipif(not default_binary().exists(), reason="judge binary not built")


def rule(methods, match, path, conds):
    return RuleIR(decision="RULE", scope={"methods": methods, "path": {"match": match, "value": path}},
                  conditions=conds)


ATTACK = [{"method": "GET", "target": "/api/fs/read?allowOutsideWorkspace=true&path=/etc/hosts"}]


def test_presence_rule_on_a_parameter_legitimate_clients_send_is_caught_by_self_twins():
    present = rule(["GET"], "route", "/api/fs/read", [{"target": "ARGS:allowOutsideWorkspace", "operator": "present"}])
    value = rule(["GET"], "route", "/api/fs/read", [{"target": "ARGS:allowOutsideWorkspace", "operator": "rx",
                                                     "value": "(?i)^(?:true|1|yes)$"}])
    spec = {"vuln_class": "path_traversal", "fix_kind": "validates_or_escapes_input"}
    with Judge() as j:
        bad = agent_v43.self_check([present], "CVE-2099-0600", ATTACK, [], j, tested=True, spec=spec)
        good = agent_v43.self_check([value], "CVE-2099-0600", ATTACK, [], j, tested=True, spec=spec)
    assert any("legitimate variants of your own attack examples" in p for p in bad)
    assert not any("legitimate variants" in p for p in good)


def test_auth_gate_needs_a_fix_that_adds_authentication():
    gate = rule(["GET", "HEAD"], "route", "/api/v1/loginmethod", [{"target": "CREDENTIALS", "operator": "absent"}])
    attack = [{"method": "GET", "target": "/api/v1/loginmethod?organizationId=x"}]
    with Judge() as j:
        public = agent_v43.self_check([gate], "CVE-2099-0601", attack, [], j, tested=True,
                                      spec={"vuln_class": "missing_authentication", "fix_kind": "filters_response"})
        private = agent_v43.self_check([gate], "CVE-2099-0601", attack, [], j, tested=True,
                                       spec={"vuln_class": "missing_authentication",
                                             "fix_kind": "adds_authentication"})
    assert any("legitimate variants" in p for p in public)
    assert any("anonymous visitors still use this route" in p for p in public)
    assert not any("legitimate variants" in p for p in private)  # authenticated variants pass the gate


def test_wordpress_hints_and_rest_route_form():
    php = ("add_action( 'wp_ajax_nopriv_formcraft3_get', 'fc_get' );\nadd_action('wp_ajax_formcraft3_get', 'fc_get');\n"
           "register_rest_route( 'myplugin/v1', '/items/(?P<id>\\d+)', array() );")
    actions, rest = agent_v43.wordpress_hints(php)
    assert actions == ["formcraft3_get"] and rest == ["/wp-json/myplugin/v1/items/"]
    assert "WordPress" in agent_v43.SYSTEM and "WordPress" not in agent_v42.SYSTEM


def test_v43_hash_differs_and_v42_is_unchanged():
    assert agent_v42.config_sha256("gemini-3.5-flash-lite", "high").startswith("f9a863d3")
    assert agent_v43.config_sha256("gemini-3.5-flash-lite", "high") != agent_v42.config_sha256(
        "gemini-3.5-flash-lite", "high")


def test_guessed_field_names_are_flagged_but_standard_headers_are_not():
    seen = "The handler reads $_GET['URL'] after checking the nonce."
    guessed = rule(["GET"], "any", "/", [{"target": "ARGS:server", "operator": "rx", "value": "^https?://"}])
    real = rule(["GET"], "any", "/", [{"target": "ARGS:url", "operator": "rx", "value": "^https?://"}])
    header = rule(["GET"], "any", "/", [{"target": "REQUEST_HEADERS:X-Forwarded-For", "operator": "present"}])
    assert agent_v43._ungrounded_fields(guessed, seen) == ["server"]
    assert agent_v43._ungrounded_fields(real, seen) == []
    assert agent_v43._ungrounded_fields(header, seen) == []
    assert any("field name(s) ['server']" in w for w in agent_v43._grounding_warning(guessed, seen))


def test_merge_drops_the_member_rule_that_blocks_legitimate_variants_and_keeps_the_surgical_one():
    surgical = rule(["POST"], "route", "/api/cli-tools/cowork-settings",
                    [{"target": "ARGS:command", "operator": "rx", "value": "(?i)^(?:curl|wget|sh|bash|nc)$"}])
    gate = rule(["POST"], "route", "/api/cli-tools", [{"target": "CREDENTIALS", "operator": "absent"}])
    attack = {"method": "POST", "target": "/api/cli-tools/cowork-settings", "content_type": "application/json",
              "body": '{"customPlugins":[{"name":"p","command":"curl","args":["x"]}]}'}
    t_public = [{"call": {"name": "test_patch", "args": {"attack_examples": [attack],
                                                         "spec": {"fix_kind": "validates_or_escapes_input"}}}}]
    t_private = [{"call": {"name": "test_patch", "args": {"attack_examples": [attack],
                                                          "spec": {"fix_kind": "adds_authentication"}}}}]
    with Judge() as j:
        assert agent_v43.self_twin_regression([gate, surgical], "CVE-2099-0602", [t_public], j) == [surgical]
        assert agent_v43.self_twin_regression([gate, surgical], "CVE-2099-0602", [t_private], j) == [gate, surgical]


class FakeGemini:
    model = "fake"

    def __init__(self, calls):
        self.calls = list(calls)

    def generate(self, system, contents, tools, allowed):
        name, args = self.calls.pop(0)
        return {"modelVersion": "fake-1", "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1},
                "candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": name,
                                                                                         "args": args}}]}}]}


def test_end_to_end_ensemble_with_self_twins_and_fix_kind(tmp_path, monkeypatch):
    import json

    from tourniquet import agent
    d = tmp_path / "inputs" / "CVE-2099-0603"
    d.mkdir(parents=True)
    (d / "advisory.json").write_text(json.dumps({"text": "Unauthenticated RCE: /api/cli-tools/cowork-settings "
                                                         "stores customPlugins whose command is executed."}))
    monkeypatch.setattr(agent, "DATA", tmp_path)
    spec = {"vuln_class": "command_injection", "capability": "run commands", "invariant": "no plugin commands",
            "attacker_inputs": "customPlugins[].command", "legitimate_traffic": "settings saves",
            "surface_scope": "one_route", "methods": ["POST"], "input_locations": ["json_body"],
            "fix_kind": "validates_or_escapes_input"}
    gate = {"rationale": "g", "methods": ["POST"], "path_match": "route", "path": "/api/cli-tools",
            "conditions": [{"target": "CREDENTIALS", "operator": "absent"}]}
    cmd = {"rationale": "c", "methods": ["POST"], "path_match": "route", "path": "/api/cli-tools/cowork-settings",
           "conditions": [{"target": "ARGS:command", "operator": "rx", "value": "(?i)^(?:curl|wget|sh|bash|nc)$"}]}
    attack = [{"method": "POST", "target": "/api/cli-tools/cowork-settings", "content_type": "application/json",
               "body": '{"customPlugins":[{"name":"p","command":"curl","args":["x"]}]}'}]
    benign = [{"method": "POST", "target": "/api/cli-tools/cowork-settings", "content_type": "application/json",
               "body": '{"baseUrl":"https://api.example.org"}'}]
    fake = FakeGemini([
        ("test_patch", {"spec": spec, "rules": [gate, cmd], "attack_examples": attack, "benign_examples": benign}),
        ("submit_patch", {"spec": spec, "rules": [gate, cmd]}),   # rejected once: twins blocked, gate warning
        ("submit_patch", {"spec": spec, "rules": [gate, cmd]}),   # accepted as is
        ("test_patch", {"spec": spec, "rules": [cmd], "attack_examples": attack, "benign_examples": benign}),
        ("submit_patch", {"spec": spec, "rules": [cmd]}),
    ])
    with Judge() as j:
        p = agent_v43.propose("CVE-2099-0603", fake, j, "E8")  # type: ignore[arg-type]
    member1 = p.transcript[0]["transcript"]
    assert member1[0]["result"]["legitimate_variants_of_your_attacks_blocked"] != "none"
    probs = member1[1]["result"]["problems"]
    assert any("legitimate variants" in x for x in probs) and any("anonymous visitors" in x for x in probs)
    assert p.decision == "RULE" and [r["conditions"][0]["target"] for r in p.ir["rules"]] == ["ARGS:command"]


def test_and_of_two_named_fields_gets_a_test_time_warning():
    both = rule(["POST"], "route", "/crawl", [{"target": "ARGS:server", "operator": "rx", "value": "^h"},
                                              {"target": "ARGS:proxy", "operator": "rx", "value": "^h"}])
    one = rule(["POST"], "route", "/crawl", [{"target": "ARGS:server", "operator": "rx", "value": "^h"}])
    assert agent_v43._and_warning(both) and not agent_v43._and_warning(one)


def test_self_twins_the_bare_engine_rejects_are_ignored():
    gate = rule(["POST"], "prefix", "/documents", [{"target": "CREDENTIALS", "operator": "absent"}])
    upload = [{"method": "POST", "target": "/documents/upload", "content_type": "multipart/form-data",
               "body": "test file content"}]
    spec = {"vuln_class": "missing_authentication", "fix_kind": "adds_authentication"}
    with Judge() as j:
        probs = agent_v43.self_check([gate], "CVE-2099-0604", upload, [], j, tested=True, spec=spec)
    assert not any("legitimate variants" in p for p in probs)


def test_examples_the_bare_engine_rejects_count_neither_way():
    gate = rule(["POST"], "prefix", "/documents", [{"target": "CREDENTIALS", "operator": "absent"}])
    args = {"spec": {"fix_kind": "adds_authentication"}, "rules": [agent_v43._flat(gate)],
            "attack_examples": [{"method": "POST", "target": "/documents/upload", "content_type": "multipart/form-data",
                                 "body": "x"}],
            "benign_examples": [{"method": "POST", "target": "/documents/upload", "content_type": "multipart/form-data",
                                 "body": "x", "headers": [{"name": "Authorization", "value": "Bearer t"}]}]}
    with Judge() as j:
        out = agent_v43.run_patch_test(args, "CVE-2099-0605", j)
    assert out["attack_examples_blocked"] == [False] and out["benign_examples_blocked"] == [False]
    assert "attack 0" in out["examples_rejected_by_the_engine_without_any_rule"]


def test_gate_on_a_pre_login_route_is_flagged():
    pre = rule(["GET"], "route", "/api/v1/loginmethod", [{"target": "CREDENTIALS", "operator": "absent"}])
    ok = rule(["GET"], "route", "/api/v1/documents", [{"target": "CREDENTIALS", "operator": "absent"}])
    spec = {"spec": {"vuln_class": "missing_authentication", "fix_kind": "adds_authentication"}}
    assert any("BEFORE they have a session" in w for w in agent_v43._class_warnings(spec, pre))
    assert not any("BEFORE they have a session" in w for w in agent_v43._class_warnings(spec, ok))
