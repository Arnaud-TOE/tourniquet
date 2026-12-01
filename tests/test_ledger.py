from tourniquet.ledger import pre_agent_outcome


def row(**kw):
    base = {"unsupported": [], "kind": "HAS_INPUT", "baseline": {"pl1": False, "pl2": False}}
    base.update(kw)
    return base


def test_priority_unsupported_before_everything():
    assert pre_agent_outcome(row(unsupported=["var:csrf"], kind="NO_INPUT", baseline={"pl1": True})) == \
        "ABSTAIN:UNSUPPORTED_TEMPLATE"


def test_response_only_before_crs():
    assert pre_agent_outcome(row(kind="NO_INPUT", baseline={"pl1": True})) == "ABSTAIN:RESPONSE_ONLY"


def test_covered_by_crs_pl1():
    assert pre_agent_outcome(row(baseline={"pl1": True, "pl2": True})) == "ABSTAIN:COVERED_BY_CRS_PL1"


def test_pl2_only_coverage_still_reaches_agent():
    # The headline baseline is stock PL1; PL2 coverage is reported but does not remove the row.
    assert pre_agent_outcome(row(baseline={"pl1": False, "pl2": True})) == "PENDING:AGENT"


def test_missing_baseline_is_pending():
    assert pre_agent_outcome(row(baseline={"pl1": None, "pl2": None})) == "PENDING:BASELINE"
