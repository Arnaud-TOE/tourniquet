// Package main implements the Tourniquet judge: a deterministic, long-lived Coraza
// evaluation service. It never calls a model and never sends traffic anywhere: it only
// runs HTTP requests (as data) through an in-memory WAF and reports what happened.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/jcchavezs/mergefs"
	mergefsio "github.com/jcchavezs/mergefs/io"
)

// Profile selects which rules a WAF instance runs.
type Profile struct {
	CRS   bool   `json:"crs"`   // load OWASP CRS v4
	PL    int    `json:"pl"`    // CRS blocking paranoia level (1-4); ignored when CRS is false
	Rules string `json:"rules"` // extra SecLang rules (e.g. a candidate virtual patch)
}

func (p Profile) key() string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%t|%d|%s", p.CRS, p.PL, p.Rules)))
	return hex.EncodeToString(h[:])
}

// HTTPRequest is an HTTP request expressed as data.
type HTTPRequest struct {
	ID      string              `json:"id"`
	Method  string              `json:"method"`
	URI     string              `json:"uri"`
	Headers map[string][]string `json:"headers"`
	Body    string              `json:"body"`
}

// Match is one rule that fired on a request.
type Match struct {
	ID   int    `json:"id"`
	Msg  string `json:"msg,omitempty"`
	Data string `json:"data,omitempty"`
}

// Result is the judge's verdict on one request.
type Result struct {
	ID          string  `json:"id"`
	Interrupted bool    `json:"interrupted"`
	Status      int     `json:"status"`
	RuleID      int     `json:"rule_id,omitempty"` // rule that interrupted, if any
	Matches     []Match `json:"matches"`
	LatencyUS   float64 `json:"latency_us"`
}

const maxBody = 1 << 20

// Pool caches compiled WAF instances by profile so repeated evaluations are cheap.
type Pool struct {
	mu    sync.Mutex
	wafs  map[string]coraza.WAF
	order []string
	cap   int
}

func NewPool(capacity int) *Pool {
	return &Pool{wafs: map[string]coraza.WAF{}, cap: capacity}
}

func directives(p Profile) []string {
	d := []string{
		"Include @coraza.conf-recommended",
		"SecRuleEngine On",
		"SecRequestBodyLimit 1048576",
		"SecRequestBodyLimitAction ProcessPartial",
	}
	if p.CRS {
		pl := p.PL
		if pl < 1 || pl > 4 {
			pl = 1
		}
		d = append(d,
			"Include @crs-setup.conf.example",
			fmt.Sprintf(`SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"`, pl),
		)
	}
	if strings.TrimSpace(p.Rules) != "" {
		d = append(d, p.Rules)
	}
	if p.CRS {
		d = append(d, "Include @owasp_crs/*.conf")
	}
	return d
}

// Build compiles a WAF for the profile (no caching). Used to validate candidate rules.
func Build(p Profile) (coraza.WAF, error) {
	cfg := coraza.NewWAFConfig().WithRootFS(mergefs.Merge(coreruleset.FS, mergefsio.OSFS))
	for _, d := range directives(p) {
		cfg = cfg.WithDirectives(d)
	}
	return coraza.NewWAF(cfg)
}

// Get returns a cached WAF for the profile, compiling it on first use.
func (pl *Pool) Get(p Profile) (coraza.WAF, error) {
	k := p.key()
	pl.mu.Lock()
	if w, ok := pl.wafs[k]; ok {
		pl.mu.Unlock()
		return w, nil
	}
	pl.mu.Unlock()
	w, err := Build(p)
	if err != nil {
		return nil, err
	}
	pl.mu.Lock()
	defer pl.mu.Unlock()
	if _, ok := pl.wafs[k]; !ok {
		pl.wafs[k] = w
		pl.order = append(pl.order, k)
		if len(pl.order) > pl.cap {
			old := pl.order[0]
			pl.order = pl.order[1:]
			delete(pl.wafs, old)
		}
	}
	return pl.wafs[k], nil
}

// Evaluate runs one request through the WAF and reports the outcome.
func Evaluate(w coraza.WAF, r HTTPRequest) Result {
	start := time.Now()
	tx := w.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()
	method := r.Method
	if method == "" {
		method = "GET"
	}
	uri := r.URI
	if uri == "" {
		uri = "/"
	}
	tx.ProcessConnection("198.51.100.7", 40000, "192.0.2.10", 80)
	tx.ProcessURI(uri, method, "HTTP/1.1")
	// Deterministic header order.
	keys := make([]string, 0, len(r.Headers))
	for k := range r.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range r.Headers[k] {
			tx.AddRequestHeader(k, v)
		}
	}
	var it *types.Interruption
	it = tx.ProcessRequestHeaders()
	if it == nil && r.Body != "" {
		body := r.Body
		if len(body) > maxBody {
			body = body[:maxBody]
		}
		if it2, _, err := tx.WriteRequestBody([]byte(body)); err == nil && it2 != nil {
			it = it2
		}
	}
	if it == nil {
		it, _ = tx.ProcessRequestBody()
	}
	res := Result{ID: r.ID, Matches: []Match{}}
	if it != nil {
		res.Interrupted = true
		res.Status = it.Status
		res.RuleID = it.RuleID
	}
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		if id >= 900000 && id < 902000 { // CRS setup/initialisation actions, not detections
			continue
		}
		res.Matches = append(res.Matches, Match{ID: id, Msg: m.Message(), Data: truncate(m.Data(), 200)})
	}
	res.LatencyUS = float64(time.Since(start).Nanoseconds()) / 1000.0
	return res
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
