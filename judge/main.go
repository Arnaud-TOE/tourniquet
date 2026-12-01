package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"time"
)

// Command is one JSON line read from stdin.
//
//	{"id":"1","op":"ping"}
//	{"id":"2","op":"version"}
//	{"id":"3","op":"compile","profile":{"crs":false,"rules":"SecRule ..."}}
//	{"id":"4","op":"eval","profile":{"crs":true,"pl":1,"rules":""},"requests":[...]}
type Command struct {
	ID       string        `json:"id"`
	Op       string        `json:"op"`
	Profile  Profile       `json:"profile"`
	Requests []HTTPRequest `json:"requests"`
	MinMS    int           `json:"min_ms,omitempty"` // bench: minimum measured time per request
}

// Reply is one JSON line written to stdout.
type Reply struct {
	ID       string            `json:"id"`
	OK       bool              `json:"ok"`
	Error    string            `json:"error,omitempty"`
	Results  []Result          `json:"results,omitempty"`
	Versions map[string]string `json:"versions,omitempty"`
	MeanUS   []float64         `json:"mean_us,omitempty"` // bench: mean latency per request
	Iters    []int             `json:"iters,omitempty"`
}

const maxRequestsPerCommand = 5000

func versions() map[string]string {
	out := map[string]string{}
	if bi, ok := debug.ReadBuildInfo(); ok {
		out["go"] = bi.GoVersion
		for _, d := range bi.Deps {
			if strings.Contains(d.Path, "coraza") {
				out[d.Path] = d.Version
			}
		}
	}
	return out
}

func handle(pool *Pool, c Command) Reply {
	r := Reply{ID: c.ID}
	switch c.Op {
	case "ping":
		r.OK = true
	case "version":
		r.OK, r.Versions = true, versions()
	case "compile":
		if _, err := Build(c.Profile); err != nil {
			r.Error = err.Error()
		} else {
			r.OK = true
		}
	case "eval":
		if len(c.Requests) > maxRequestsPerCommand {
			r.Error = fmt.Sprintf("too many requests (%d > %d)", len(c.Requests), maxRequestsPerCommand)
			return r
		}
		w, err := pool.Get(c.Profile)
		if err != nil {
			r.Error = "compile: " + err.Error()
			return r
		}
		r.Results = make([]Result, 0, len(c.Requests))
		for _, req := range c.Requests {
			r.Results = append(r.Results, Evaluate(w, req))
		}
		r.OK = true
	case "bench":
		// Per-request latency must not rely on one clock reading: on Windows the monotonic clock ticks at
		// ~0.5 ms. Each request is evaluated repeatedly until at least min_ms has elapsed; we report the mean.
		if len(c.Requests) > 500 {
			r.Error = "bench: too many requests"
			return r
		}
		w, err := pool.Get(c.Profile)
		if err != nil {
			r.Error = "compile: " + err.Error()
			return r
		}
		minDur := time.Duration(max(c.MinMS, 5)) * time.Millisecond
		for _, req := range c.Requests {
			Evaluate(w, req) // warm-up
			n, start := 0, time.Now()
			for {
				Evaluate(w, req)
				n++
				if el := time.Since(start); el >= minDur && n >= 10 {
					r.MeanUS = append(r.MeanUS, float64(el.Nanoseconds())/float64(n)/1000.0)
					r.Iters = append(r.Iters, n)
					break
				}
			}
		}
		r.OK = true
	default:
		r.Error = "unknown op: " + c.Op
	}
	return r
}

func main() {
	pool := NewPool(64)
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 0, 1<<20), 64<<20)
	out := bufio.NewWriter(os.Stdout)
	enc := json.NewEncoder(out)
	for in.Scan() {
		var c Command
		var rep Reply
		if err := json.Unmarshal(in.Bytes(), &c); err != nil {
			rep = Reply{Error: "bad json: " + err.Error()}
		} else {
			rep = func() (rr Reply) {
				defer func() {
					if p := recover(); p != nil {
						rr = Reply{ID: c.ID, Error: fmt.Sprintf("panic: %v", p)}
					}
				}()
				return handle(pool, c)
			}()
		}
		_ = enc.Encode(rep)
		_ = out.Flush()
	}
}
