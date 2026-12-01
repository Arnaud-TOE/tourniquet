"""Integration tests against the real Go judge binary (skipped if it has not been built)."""

import pytest

from tourniquet.judge_client import Judge, Profile, default_binary
from tourniquet.models import HttpRequest
from tourniquet.twins import GENERIC_BENIGN

pytestmark = pytest.mark.skipif(not default_binary().exists(), reason="judge binary not built (make judge)")

H = {"Host": ["target.local"], "User-Agent": ["Mozilla/5.0"], "Accept": ["*/*"]}
RULE = ('SecRule REQUEST_HEADERS:X-WebAuth-User "@rx ." '
        '"id:1000001,phase:1,deny,status:403,log,msg:\'tourniquet: trusted-proxy header from client\'"')


def test_versions_and_crs_baseline():
    with Judge() as j:
        v = j.versions()
        assert any("coraza" in k for k in v)
        attack = HttpRequest(id="a", uri="/download?file=../../../../etc/passwd", headers=dict(H))
        res = j.evaluate([attack, *GENERIC_BENIGN], Profile(crs=True, pl=1))
        assert res[0].interrupted
        assert not any(r.interrupted for r in res[1:]), [r.id for r in res[1:] if r.interrupted]


def test_rule_only_profile_blocks_probe_and_passes_twin():
    with Judge() as j:
        assert j.compile(RULE) is None
        probe = HttpRequest(id="p", uri="/api/v1/user", headers={**H, "X-WebAuth-User": ["admin"]})
        twin = HttpRequest(id="t", uri="/api/v1/user", headers=dict(H))
        res = j.evaluate([probe, twin], Profile(crs=False, rules=RULE))
        assert res[0].interrupted and res[0].rule_id == 1000001
        assert not res[1].interrupted


def test_compile_error_is_reported_not_raised():
    with Judge() as j:
        err = j.compile('SecRule ARGS "@nosuchop x" "id:1000002,deny"')
        assert err and "nosuchop" in err.lower()


@pytest.mark.skipif(not default_binary().exists(), reason="judge binary not built")
def test_bench_reports_positive_mean_latency_per_request():
    reqs = [HttpRequest(id="a", uri="/search?q=hello", headers={"Host": ["t"]}),
            HttpRequest(id="b", uri="/x?id=1%27%20or%201=1", headers={"Host": ["t"]})]
    with Judge() as j:
        lat = j.bench(reqs, Profile(crs=True, pl=1), min_ms=5)
    assert len(lat) == 2 and all(x > 0 for x in lat)
