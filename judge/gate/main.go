// Command gate is Tourniquet's deployment shape: an HTTP reverse proxy that runs Coraza with OWASP CRS v4
// plus the virtual patches found in a directory. Patches are hot-reloaded (poll every second), so a patch can
// ship in count mode ("pass,log") and be flipped to block mode ("deny") without restarting the proxy.
//
// Every patch hit is written as one JSON line on stdout (or -log). The proxy never calls a model.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	txhttp "github.com/corazawaf/coraza/v3/http"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/jcchavezs/mergefs"
	mergefsio "github.com/jcchavezs/mergefs/io"
)

type event struct {
	Time   string `json:"time"`
	Kind   string `json:"kind"` // patch_hit | crs_block | reload | error
	RuleID int    `json:"rule_id,omitempty"`
	CVE    string `json:"cve,omitempty"`
	Mode   string `json:"mode,omitempty"` // count | block
	Method string `json:"method,omitempty"`
	URI    string `json:"uri,omitempty"`
	Msg    string `json:"msg,omitempty"`
}

type state struct {
	waf     coraza.WAF
	patches []string
	sig     string
}

var (
	out   io.Writer = os.Stdout
	outMu sync.Mutex
)

func emit(e event) {
	e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	b, _ := json.Marshal(e)
	outMu.Lock()
	defer outMu.Unlock()
	_, _ = out.Write(append(b, '\n'))
}

func tagValue(tags []string, prefix string) string {
	for _, t := range tags {
		if strings.HasPrefix(t, prefix) {
			return t
		}
	}
	return ""
}

func onMatch(rule types.MatchedRule) {
	md := rule.Rule()
	tags := md.Tags()
	isPatch := false
	for _, t := range tags {
		if t == "tourniquet" {
			isPatch = true
		}
	}
	switch {
	case isPatch:
		mode := "count"
		if rule.Disruptive() {
			mode = "block"
		}
		emit(event{Kind: "patch_hit", RuleID: md.ID(), CVE: tagValue(tags, "CVE-"), Mode: mode, URI: rule.URI(),
			Msg: rule.Message()})
	case md.ID() == 949110: // CRS inbound anomaly score exceeded
		emit(event{Kind: "crs_block", RuleID: md.ID(), URI: rule.URI(), Msg: rule.Message()})
	}
}

func load(dir string, crs bool, pl int) (*state, error) {
	files, _ := filepath.Glob(filepath.Join(dir, "*.conf"))
	sort.Strings(files)
	d := []string{"Include @coraza.conf-recommended", "SecRuleEngine On",
		"SecRequestBodyLimit 1048576", "SecRequestBodyLimitAction ProcessPartial"}
	if crs {
		d = append(d, "Include @crs-setup.conf.example",
			fmt.Sprintf(`SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"`, pl))
	}
	var sig strings.Builder
	var names []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		d = append(d, string(b))
		names = append(names, filepath.Base(f))
		sig.WriteString(f)
		sig.Write(b)
	}
	if crs {
		d = append(d, "Include @owasp_crs/*.conf")
	}
	cfg := coraza.NewWAFConfig().WithRootFS(mergefs.Merge(coreruleset.FS, mergefsio.OSFS)).WithErrorCallback(onMatch)
	for _, x := range d {
		cfg = cfg.WithDirectives(x)
	}
	w, err := coraza.NewWAF(cfg)
	if err != nil {
		return nil, err
	}
	return &state{waf: w, patches: names, sig: sig.String()}, nil
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "address to listen on")
	upstream := flag.String("upstream", "http://127.0.0.1:8081", "application to protect")
	dir := flag.String("patches", "patches", "directory of *.conf virtual patches (hot-reloaded)")
	crs := flag.Bool("crs", true, "load OWASP CRS v4")
	pl := flag.Int("pl", 1, "CRS paranoia level")
	logPath := flag.String("log", "", "write JSON events here instead of stdout")
	flag.Parse()
	if *logPath != "" {
		f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			log.Fatal(err)
		}
		out = f
	}
	up, err := url.Parse(*upstream)
	if err != nil {
		log.Fatal(err)
	}
	st, err := load(*dir, *crs, *pl)
	if err != nil {
		log.Fatal(err)
	}
	var cur atomic.Pointer[state]
	cur.Store(st)
	emit(event{Kind: "reload", Msg: fmt.Sprintf("%d patches: %s", len(st.patches), strings.Join(st.patches, ", "))})

	go func() { // hot reload: count mode -> block mode without a restart
		for range time.Tick(time.Second) {
			next, err := load(*dir, *crs, *pl)
			if err != nil {
				emit(event{Kind: "error", Msg: err.Error()})
				continue
			}
			if next.sig != cur.Load().sig {
				cur.Store(next)
				emit(event{Kind: "reload", Msg: fmt.Sprintf("%d patches: %s", len(next.patches),
					strings.Join(next.patches, ", "))})
			}
		}
	}()

	proxy := httputil.NewSingleHostReverseProxy(up)
	// No http.ServeMux: it would "clean" paths such as //a/./b and answer with a redirect before the WAF sees
	// the request. The WAF must inspect the raw request; normalisation tricks are the patch's job.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/__tourniquet/health" {
			_ = json.NewEncoder(w).Encode(map[string]any{"patches": cur.Load().patches, "crs": *crs, "pl": *pl})
			return
		}
		txhttp.WrapHandler(cur.Load().waf, proxy).ServeHTTP(w, r)
	})
	log.Printf("gate listening on %s -> %s (patches: %s)", *listen, *upstream, *dir)
	log.Fatal(http.ListenAndServe(*listen, handler))
}
