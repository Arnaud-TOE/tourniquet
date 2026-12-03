import pytest

from tourniquet import agent_v4, patch
from tourniquet.judge_client import Judge, default_binary

pytestmark = pytest.mark.skipif(not default_binary().exists(), reason="judge binary not built")

DENY_URL = {"rationale": "no absolute URL", "methods": ["GET", "POST"], "path_match": "route", "path": "/api/image",
            "conditions": [{"target": "ARGS:format", "operator": "rx", "value": "(?i)^[a-z][a-z0-9+.-]*:|//",
                            "transforms": ["urlDecodeUni"]}]}
GET_ONLY = {**DENY_URL, "methods": ["GET"]}
ALLOW_LIST = {"rationale": "format must be alnum", "methods": ["GET"], "path_match": "route", "path": "/api/image",
              "conditions": [{"target": "ARGS:format", "operator": "rx", "value": "[^a-zA-Z0-9]"}]}
ATTACK = [{"method": "GET", "target": "/api/image?format=http://attacker.example/x"}]
BENIGN = [{"method": "GET", "target": "/api/image?format=png"}]


def test_verification_passes_a_surgical_patch():
    with Judge() as j:
        v = patch.verify(agent_v4._rules({"rules": [DENY_URL]}), "CVE-2099-0200", ATTACK, BENIGN, j)
    assert v["passed"] and v["attacks_blocked"] == 1 and v["mutations"] > 0
    assert v["mutations_blocked"] == v["mutations"] and v["tricky_benign"] > 0 and v["tricky_benign_blocked"] == 0


def test_verification_fails_an_allow_list_that_blocks_legitimate_values():
    with Judge() as j:
        v = patch.verify(agent_v4._rules({"rules": [ALLOW_LIST]}), "CVE-2099-0201", ATTACK, BENIGN, j)
    assert not v["passed"] and v["tricky_benign_blocked"] > 0


def test_verification_fails_when_a_mutation_slips_through():
    with Judge() as j:
        v = patch.verify(agent_v4._rules({"rules": [GET_ONLY]}), "CVE-2099-0203", ATTACK, BENIGN, j)
    assert not v["passed"] and v["mutations_blocked"] < v["mutations"]


def test_verification_needs_an_attack():
    with Judge() as j:
        v = patch.verify(agent_v4._rules({"rules": [DENY_URL]}), "CVE-2099-0202", [], BENIGN, j)
    assert not v["passed"]


def test_rejects_non_cve_ids():
    with pytest.raises(ValueError):
        patch.patch("not-a-cve")


def test_specs_and_examples_come_from_final_submissions_and_tests():
    t = [{"member": "no_repo", "transcript": [
        {"call": {"name": "test_patch", "args": {"attack_examples": ATTACK, "benign_examples": BENIGN}}},
        {"call": {"name": "submit_patch", "args": {"spec": {"vuln_class": "ssrf"}}}, "result": {"accepted": False}},
        {"call": {"name": "submit_patch", "args": {"spec": {"vuln_class": "ssrf"}}}, "result": "final"}]},
        {"member": "repo", "transcript": []}]
    assert patch._own_examples(t, "attack_examples") == ATTACK
    assert patch._specs(t) == [{"member": "no_repo", "vuln_class": "ssrf"}]
