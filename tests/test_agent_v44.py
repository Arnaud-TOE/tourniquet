from tourniquet import agent_v44
from tourniquet.rules import RuleIR


def rule(path, conds, match="route"):
    return RuleIR(decision="RULE", scope={"methods": ["GET", "POST"], "path": {"match": match, "value": path}},
                  conditions=conds)


GATE = rule("/api/proxy", [{"target": "CREDENTIALS", "operator": "absent"}])
URL = rule("/api/proxy", [{"target": "ARGS:url", "operator": "rx", "value": "^[a-z][a-z0-9+.-]*:"}])
LOCK = rule("/importer", [], match="prefix")


def test_collateral_gate_dropped_for_an_input_flaw_but_kept_for_missing_authentication():
    ssrf = [{"vuln_class": "ssrf", "fix_kind": "adds_authentication"}]
    auth = [{"vuln_class": "missing_authentication", "fix_kind": "adds_authentication"}]
    assert agent_v44.collateral_gates_and_lockdowns([GATE, URL], ssrf) == [URL]
    assert agent_v44.collateral_gates_and_lockdowns([GATE, URL], auth) == [GATE, URL]
    assert agent_v44.collateral_gates_and_lockdowns([GATE], ssrf) == [GATE]  # no input rule: nothing to prefer


def test_lockdown_becomes_a_gate_when_the_fix_adds_a_permission_check():
    out = agent_v44.collateral_gates_and_lockdowns([LOCK], [{"vuln_class": "other",
                                                              "fix_kind": "adds_permission_or_ownership_check"}])
    assert out[0].conditions[0].target == "CREDENTIALS"
    assert agent_v44.collateral_gates_and_lockdowns([LOCK], [{"fix_kind": "removes_or_disables_feature"}]) == [LOCK]


def test_v44_hash_is_distinct():
    assert agent_v44.config_sha256("x", None) != agent_v44.config_sha256("y", None)
