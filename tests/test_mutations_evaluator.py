import pytest

from tourniquet.evaluator import Candidate, evaluate
from tourniquet.judge_client import Judge, default_binary
from tourniquet.models import HttpRequest
from tourniquet.mutations import MUTATIONS, mutate
from tourniquet.rules import RuleIR, compile_rule, rule_sha256

H = {"Host": ["target.local"], "User-Agent": ["Mozilla/5.0"], "Accept": ["*/*"]}


def test_eight_named_mutations_and_applicability():
    assert len(MUTATIONS) == 8
    r = HttpRequest(id="p", uri="/api/export?sort=id, (select 1)&limit=10", headers=dict(H))
    m = mutate(r)
    assert set(m) == set(MUTATIONS)  # all apply to a GET with 2 params, one containing a space
    assert m["M7_get_to_post"].method == "POST" and "sort=" in m["M7_get_to_post"].body
    assert m["M8_path_normalisation"].uri.startswith("//api/./export/")
    bare = HttpRequest(id="b", uri="/", headers=dict(H))
    assert mutate(bare) == {}


def test_hash_mismatch_is_caught_before_anything_else():
    c = Candidate(pool="pool", cve="CVE-X", condition="E3", decision="RULE", seclang="SecRule ...",
                  seclang_sha256="0" * 64)
    assert evaluate(c, judge=None).outcome == "ABSTAIN:HASH_MISMATCH"  # type: ignore[arg-type]


def test_abstention_passes_through():
    c = Candidate(pool="pool", cve="CVE-X", condition="E3", decision="ABSTAIN", abstain_reason="NOT_WAF_PATCHABLE")
    assert evaluate(c, judge=None).outcome == "ABSTAIN:NOT_WAF_PATCHABLE"  # type: ignore[arg-type]


@pytest.mark.skipif(not default_binary().exists(), reason="judge binary not built")
def test_mutation_robust_rule_survives_all_applicable_mutations():
    ir = RuleIR.model_validate({
        "decision": "RULE", "scope": {"methods": ["GET", "POST"], "path": {"match": "exact", "value": "/api/export"}},
        "conditions": [{"target": "ARGS:sort", "operator": "rx", "value": "^[A-Za-z0-9_]+$", "negate": True,
                        "transforms": ["urlDecodeUni"]}]})
    rules = compile_rule(ir, "CVE-2099-0001")
    r = HttpRequest(id="p", uri="/api/export?sort=id, (select 1)&limit=10", headers=dict(H))
    from tourniquet.judge_client import Profile
    with Judge() as j:
        muts = mutate(r)
        res = j.evaluate(list(muts.values()), Profile(crs=False, rules=rules))
    survived = {n: x.interrupted for n, x in zip(muts, res, strict=True)}
    assert survived == {n: True for n in muts}, survived
    assert rule_sha256(rules) == rule_sha256(compile_rule(ir, "CVE-2099-0001"))
