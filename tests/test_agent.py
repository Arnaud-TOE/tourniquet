import json
from pathlib import Path

import pytest

from tourniquet import agent, heuristic, nuclei
from tourniquet.judge_client import Judge, default_binary

DIFF = '''diff --git a/app/server.py b/app/server.py
--- a/app/server.py
+++ b/app/server.py
@@ -10,6 +10,8 @@
 @routes.get("/api/v1/export")
 async def export(request):
-    sort = request.rel_url.query["sort"]
+    sort = request.rel_url.query["sort"]
+    if not SAFE.match(sort):
+        raise web.HTTPBadRequest()
'''


def test_e1_heuristic_finds_route_and_parameter():
    ir = heuristic.propose(DIFF)
    assert ir.decision == "RULE" and ir.scope is not None
    assert ir.scope.path.value == "/api/v1/export" and ir.scope.path.match == "suffix"
    assert ir.conditions[0].target == "ARGS:sort"
    assert heuristic.propose("no routes here").decision == "ABSTAIN"


def test_withheld_process_cannot_load_probes(tmp_path, monkeypatch):
    monkeypatch.setattr(nuclei, "_WITHHELD", False)
    nuclei.withhold_probes()
    with pytest.raises(nuclei.ProbeWithheld):
        nuclei.load_probe(tmp_path / "x.yaml")
    monkeypatch.setattr(nuclei, "_WITHHELD", False)


class FakeGemini:
    """Replays scripted function calls; records what the agent sends."""

    model = "fake"

    def __init__(self, calls):
        self.calls = list(calls)
        self.seen = []

    def generate(self, system, contents, tools, allowed):
        self.seen.append({"contents": json.dumps(contents), "allowed": allowed})
        name, args = self.calls.pop(0)
        return {"modelVersion": "fake-1", "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5},
                "candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": name,
                                                                                         "args": args}}]}}]}


RULE = {"rationale": "sort goes into ORDER BY", "methods": ["GET"], "path_match": "suffix", "path": "/api/v1/export",
        "conditions": [{"target": "ARGS:sort", "operator": "rx", "value": "^[A-Za-z0-9_]+$", "negate": True}]}


@pytest.fixture
def inputs(tmp_path, monkeypatch):
    d = tmp_path / "inputs" / "CVE-2099-0001"
    d.mkdir(parents=True)
    (d / "advisory.json").write_text(json.dumps({"text": "SQL injection in sort parameter of export."}))
    (d / "fix.diff").write_text(DIFF)
    monkeypatch.setattr(agent, "DATA", tmp_path)
    return tmp_path


@pytest.mark.skipif(not default_binary().exists(), reason="judge binary not built")
def test_agent_loop_tests_then_submits_a_frozen_rule(inputs):
    fake = FakeGemini([
        ("test_rule_draft", {"rule": RULE, "attack_examples": [{"method": "GET", "target": "/api/v1/export?sort=id,1"}],
                             "benign_examples": [{"method": "GET", "target": "/api/v1/export?sort=name"}]}),
        ("submit_rule", {"rule": RULE}),
    ])
    with Judge() as j:
        p = agent.propose("CVE-2099-0001", "E3", fake, j)  # type: ignore[arg-type]
    assert p.decision == "RULE" and p.tests_used == 1 and p.turns == 2
    assert p.seclang_sha256 and "ARGS:sort" in p.seclang
    feedback = p.transcript[0]["result"]
    assert feedback["attack_examples_blocked"] == [True] and feedback["benign_examples_blocked"] == [False]
    assert "Vendor fix diff" in fake.seen[0]["contents"] and "Detection probe" not in fake.seen[0]["contents"]


@pytest.mark.skipif(not default_binary().exists(), reason="judge binary not built")
def test_agent_cannot_submit_a_site_wide_rule_and_runs_out_of_tests(inputs):
    broad = {**RULE, "path_match": "prefix", "path": "/", "conditions": []}
    fake = FakeGemini([("submit_rule", {"rule": broad})] + [("test_rule_draft", {"rule": RULE})] * 3 +
                      [("abstain", {"reason": "ADVISORY_TOO_THIN", "rationale": "unclear"})])
    with Judge() as j:
        p = agent.propose("CVE-2099-0001", "E2", fake, j)  # type: ignore[arg-type]
    assert p.transcript[0]["result"]["accepted"] is False
    assert fake.seen[-1]["allowed"] == ["submit_rule", "abstain"]
    assert p.decision == "ABSTAIN" and p.abstain_reason == "ADVISORY_TOO_THIN"
    assert "Vendor fix diff" not in fake.seen[0]["contents"]  # E2 = advisory only


def test_ledger_flags_dev_exposed_rows():
    from tourniquet.ledger import build
    led = build(Path(__file__).resolve().parent.parent / "data", "pool")
    flagged = [r["cve"] for r in led["rows"] if r["dev_exposed"]]
    assert flagged == ["CVE-2026-22777"]
