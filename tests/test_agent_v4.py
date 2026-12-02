import json

import pytest

from tourniquet import agent, agent_v4
from tourniquet.judge_client import Judge, default_binary
from tourniquet.models import HttpRequest
from tourniquet.rules import RuleIR

pytestmark = pytest.mark.skipif(not default_binary().exists(), reason="judge binary not built")

XFF_RULE = {"rationale": "loopback spoofing", "methods": ["GET", "POST"], "path_match": "any", "path": "/",
            "conditions": [{"target": "REQUEST_HEADERS:X-Forwarded-For", "operator": "rx",
                            "value": r"^\s*(127\.|::1|localhost)"}]}
ALLOW_LIST = {"rationale": "format must be alnum", "methods": ["GET"], "path_match": "route", "path": "/api/image",
              "conditions": [{"target": "ARGS:format", "operator": "rx", "value": "[^a-zA-Z0-9]"}]}
DENY_URL = {"rationale": "no absolute URL", "methods": ["GET"], "path_match": "route", "path": "/api/image",
            "conditions": [{"target": "ARGS:format", "operator": "rx", "value": "(?i)^[a-z][a-z0-9+.-]*:|//"}]}


def test_examples_carry_headers_and_values_are_substituted():
    r = agent_v4._example({"method": "GET", "target": "/x?a=1", "headers": [
        {"name": "X-Forwarded-For", "value": "127.0.0.1"}, {"name": "Bad\nName", "value": "x"}]}, 0, "attack")
    assert r.headers["X-Forwarded-For"] == ["127.0.0.1"] and "Bad\nName" not in r.headers
    j = HttpRequest(id="j", method="POST", uri="/x", headers={"Content-Type": ["application/json"]},
                    body=json.dumps({"a": "b", "n": 3}))
    v = agent_v4._with_values(j, "D'Angelo")
    assert v is not None and json.loads(v.body) == {"a": "D'Angelo", "n": 3}
    assert agent_v4._with_values(HttpRequest(id="bare", uri="/x"), "v") is None


def test_patch_test_reports_header_attacks_and_tricky_benign_hits():
    with Judge() as j:
        out = agent_v4.run_patch_test({
            "rules": [XFF_RULE, ALLOW_LIST],
            "attack_examples": [{"method": "GET", "target": "/admin",
                                 "headers": [{"name": "X-Forwarded-For", "value": "127.0.0.1"}]}],
            "benign_examples": [{"method": "GET", "target": "/api/image?format=png"}]}, "CVE-2099-0100", j)
    assert out["valid"] and out["attack_examples_blocked"] == [True]
    assert out["benign_examples_blocked"] == [False]
    assert out["tricky_legitimate_values_blocked"] != "none"  # the allow-list rejects "D'Angelo" etc.


def test_benign_regression_drops_allow_list_keeps_capability_deny():
    benign = [agent_v4._example({"method": "GET", "target": "/api/image?format=png"}, 0, "b")]
    rules = [RuleIR.model_validate({"decision": "RULE", **agent_v4._rule_ir(x).model_dump(exclude={"decision"})})
             for x in (ALLOW_LIST, DENY_URL)]
    with Judge() as j:
        kept = agent_v4.benign_regression(rules, "CVE-2099-0101", benign, j)
    assert len(kept) == 1 and kept[0].conditions[0].value.startswith("(?i)^[a-z]")


class FakeGemini:
    """Replays scripted function calls; ensemble members run one after the other, so one flat list suffices."""

    model = "fake"

    def __init__(self, calls):
        self.calls = list(calls)

    def generate(self, system, contents, tools, allowed):
        name, args = self.calls.pop(0)
        return {"modelVersion": "fake-1", "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1},
                "candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": name,
                                                                                         "args": args}}]}}]}


@pytest.fixture
def inputs(tmp_path, monkeypatch):
    d = tmp_path / "inputs" / "CVE-2099-0102"
    d.mkdir(parents=True)
    (d / "advisory.json").write_text(json.dumps({"text": "SSRF in format; X-Forwarded-For trusted."}))
    monkeypatch.setattr(agent, "DATA", tmp_path)
    return tmp_path


def test_ensemble_unites_members_and_filters_tricky_benign_hits(inputs):
    spec = {"vuln_class": "ssrf", "capability": "fetch any URL", "invariant": "only image formats",
            "attacker_inputs": "ARGS:format", "legitimate_traffic": "format=png"}
    benign = [{"method": "GET", "target": "/api/image?format=png"}]
    fake = FakeGemini([  # member 1 (no repo): test then submit; member 2 (repo): submit directly
        ("test_patch", {"spec": spec, "rules": [ALLOW_LIST], "attack_examples": [
            {"method": "GET", "target": "/api/image?format=http://x"}], "benign_examples": benign}),
        ("submit_patch", {"spec": spec, "rules": [ALLOW_LIST, XFF_RULE]}),
        ("submit_patch", {"spec": spec, "rules": [DENY_URL]}),
    ])
    with Judge() as j:
        p = agent_v4.propose("CVE-2099-0102", fake, j)  # type: ignore[arg-type]
    assert p.decision == "RULE"
    kinds = [r["conditions"][0]["target"] for r in p.ir["rules"]]
    assert "REQUEST_HEADERS:X-Forwarded-For" in kinds and kinds.count("ARGS:format") == 1  # allow-list dropped
    assert p.transcript[-1]["merge"] == {"rules_submitted": 3, "rules_kept_after_benign_regression": 2}
    assert p.seclang.count("SecRule REQUEST_METHOD") == 2
