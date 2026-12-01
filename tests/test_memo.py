from tourniquet import memo

TEMPLATE = """id: CVE-2099-0009
info:
  name: Demo
  severity: high
http:
  - raw:
      - |
        GET /app/api/v2/export?sort=id%20desc&limit=5 HTTP/1.1
        Host: {{Hostname}}
    matchers:
      - type: status
        status: [200]
"""


def test_memorization_check_matches_route_suffix_and_parameter(tmp_path, monkeypatch):
    (tmp_path / "p" / "templates").mkdir(parents=True)
    (tmp_path / "p" / "templates" / "CVE-2099-0009.yaml").write_text(TEMPLATE, encoding="utf-8")
    monkeypatch.setattr(memo, "DATA", tmp_path)
    hit = memo.check("p", "CVE-2099-0009", {"route": "/api/v2/export", "parameter": "sort", "confidence": "high"},
                     "CVE-2099-0009.yaml")
    assert hit == {"route_recalled": True, "parameter_recalled": True, "possibly_memorized": True}
    miss = memo.check("p", "CVE-2099-0009", {"route": "unknown", "parameter": "unknown", "confidence": "none"},
                      "CVE-2099-0009.yaml")
    assert miss["possibly_memorized"] is False and miss["route_recalled"] is False
    other = memo.check("p", "CVE-2099-0009", {"route": "/v2/import", "parameter": "id", "confidence": "low"},
                       "CVE-2099-0009.yaml")
    assert other["route_recalled"] is False
