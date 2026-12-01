package main

import "testing"

func req(id, method, uri, body string) HTTPRequest {
	h := map[string][]string{"Host": {"target.local"}, "User-Agent": {"Mozilla/5.0"}, "Accept": {"*/*"}}
	if body != "" {
		h["Content-Type"] = []string{"application/x-www-form-urlencoded"}
	}
	return HTTPRequest{ID: id, Method: method, URI: uri, Headers: h, Body: body}
}

func TestCRSBlocksClassicTraversal(t *testing.T) {
	w, err := Build(Profile{CRS: true, PL: 1})
	if err != nil {
		t.Fatal(err)
	}
	if r := Evaluate(w, req("t", "GET", "/download?file=../../../../etc/passwd", "")); !r.Interrupted {
		t.Fatalf("expected CRS to block path traversal, got %+v", r)
	}
	if r := Evaluate(w, req("b", "GET", "/download?file=report.pdf", "")); r.Interrupted {
		t.Fatalf("benign request blocked: %+v", r)
	}
}

func TestRuleOnlyProfile(t *testing.T) {
	rule := `SecRule REQUEST_HEADERS:X-WebAuth-User "@rx ." "id:1000001,phase:1,deny,status:403,log,msg:'tourniquet test'"`
	w, err := Build(Profile{CRS: false, Rules: rule})
	if err != nil {
		t.Fatal(err)
	}
	r := req("p", "GET", "/api/v1/user", "")
	r.Headers["X-WebAuth-User"] = []string{"admin"}
	if got := Evaluate(w, r); !got.Interrupted || got.RuleID != 1000001 {
		t.Fatalf("expected rule 1000001 to block, got %+v", got)
	}
	if got := Evaluate(w, req("b", "GET", "/api/v1/user", "")); got.Interrupted {
		t.Fatalf("benign blocked: %+v", got)
	}
}

func TestCompileRejectsBrokenRule(t *testing.T) {
	if _, err := Build(Profile{Rules: `SecRule ARGS "@nosuchop x" "id:1000002,deny"`}); err == nil {
		t.Fatal("expected compile error for unknown operator")
	}
}

func TestPoolCaches(t *testing.T) {
	p := NewPool(2)
	a, err := p.Get(Profile{CRS: true, PL: 1})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := p.Get(Profile{CRS: true, PL: 1})
	if a != b {
		t.Fatal("expected cached WAF instance")
	}
}
