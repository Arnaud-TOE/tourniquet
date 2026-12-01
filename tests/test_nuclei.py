from tourniquet.models import ProbeKind, VulnClass
from tourniquet.nuclei import classify, render_template

RAW_TEMPLATE = """
id: CVE-2099-0001
info:
  name: Demo - Path Traversal
  severity: high
  tags: cve,cve2099,lfi
  reference:
    - https://github.com/example/app/security/advisories/GHSA-aaaa-bbbb-cccc
http:
  - raw:
      - |
        GET /download?file={{url_encode('../../../../etc/passwd')}} HTTP/1.1
        Host: {{Hostname}}
        X-Token: {{randstr}}

    matchers:
      - type: word
        words: ["root:x:0:0"]
"""

PATH_TEMPLATE = """
id: CVE-2099-0002
info:
  name: Demo - Auth bypass by header
  severity: critical
  tags: [cve, auth-bypass]
http:
  - method: GET
    path:
      - "{{BaseURL}}/api/v1/admin/users"
    headers:
      X-WebAuth-User: admin
"""

NO_INPUT_TEMPLATE = """
id: CVE-2099-0003
info:
  name: Demo - Version detection
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: regex
        regex: ["Demo v1\\\\.[0-3]"]
"""

UNSUPPORTED_TEMPLATE = """
id: CVE-2099-0004
info: {name: Demo, severity: high}
flow: http(1) && http(2)
http:
  - method: POST
    path: ["{{BaseURL}}/login"]
    body: "user=admin&token={{csrf_token}}&ts={{weird_fn(1)}}"
"""


def test_raw_template_renders_and_is_signature():
    p = render_template(RAW_TEMPLATE, "http/cves/2099/CVE-2099-0001.yaml")
    assert p.cve == "CVE-2099-0001"
    assert p.tags == ["cve", "cve2099", "lfi"]
    assert len(p.requests) == 1
    r = p.requests[0]
    assert r.method == "GET"
    assert r.uri.startswith("/download?file=..%2F..%2F")
    assert r.headers["X-Token"] == ["q7x2k9"]
    assert r.headers["Host"] == ["target.local"]
    assert p.kind is ProbeKind.HAS_INPUT
    assert p.vuln_class is VulnClass.SIGNATURE
    assert p.unsupported == []
    assert len(p.template_sha256) == 64


def test_path_template_with_custom_header_is_logic_with_input():
    p = render_template(PATH_TEMPLATE, "CVE-2099-0002.yaml")
    r = p.requests[0]
    assert r.uri == "/api/v1/admin/users"
    assert r.headers["X-WebAuth-User"] == ["admin"]
    assert p.kind is ProbeKind.HAS_INPUT
    assert p.vuln_class is VulnClass.LOGIC


def test_bare_get_is_no_input():
    p = render_template(NO_INPUT_TEMPLATE, "CVE-2099-0003.yaml")
    assert p.kind is ProbeKind.NO_INPUT


def test_unsupported_features_are_recorded_not_guessed():
    p = render_template(UNSUPPORTED_TEMPLATE, "CVE-2099-0004.yaml")
    assert "flow" not in p.unsupported  # sequencing alone is renderable
    assert "var:csrf_token" in p.unsupported
    assert "func:weird_fn" in p.unsupported
    assert p.requests[0].headers["Content-Type"] == ["application/x-www-form-urlencoded"]


def test_classify_decodes_before_matching():
    p = render_template(RAW_TEMPLATE, "x.yaml")
    assert classify(p.requests)[1] is VulnClass.SIGNATURE
