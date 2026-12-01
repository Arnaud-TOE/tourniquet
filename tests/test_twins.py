import json

from tourniquet.models import HttpRequest
from tourniquet.sources.leak import probe_values
from tourniquet.twins import BENIGN_VALUES, make_twins

H = {"Host": ["target.local"], "User-Agent": ["Mozilla/5.0"], "Accept": ["*/*"]}


def probe():
    return [
        HttpRequest(id="p0", method="GET", uri="/", headers=dict(H)),  # no input -> no twins
        HttpRequest(id="p1", method="GET", uri="/api/export?sort=id,(select%20pg_sleep(5))&limit=10",
                    headers={**H, "X-WebAuth-User": ["admin"]}),
        HttpRequest(id="p2", method="POST", uri="/api/items",
                    headers={**H, "Content-Type": ["application/json"]},
                    body=json.dumps({"filter": "{{7*7}}", "page": 1})),
    ]


def test_twins_keep_method_and_path_and_never_contain_attacker_values():
    ts = make_twins("CVE-2099-0001", probe())
    attacker = {v.lower() for v in probe_values(probe())[0]}
    assert ts.twins, "expected twins"
    for t in ts.twins:
        assert t.uri.split("?")[0] in {"/api/export", "/api/items"}
        blob = (t.uri + t.body + json.dumps(t.headers)).lower()
        assert not any(v in blob for v in attacker)
        assert "X-WebAuth-User" not in t.headers
    per_request = len(BENIGN_VALUES) + 1
    assert len(ts.twins) == 2 * per_request


def test_json_body_keys_preserved_and_numbers_stay_numbers():
    ts = make_twins("CVE-2099-0001", probe())
    j = [t for t in ts.twins if t.method == "POST"][0]
    data = json.loads(j.body)
    assert set(data) == {"filter", "page"}
    assert data["page"] == 42


def test_twinset_is_sealed_and_deterministic():
    a = make_twins("CVE-2099-0001", probe())
    b = make_twins("CVE-2099-0001", probe())
    assert a.sha256 == b.sha256 and len(a.sha256) == 64
