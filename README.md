# Tourniquet — verified virtual patches for fresh CVEs

> **A CVE is published. The vendor fix will take days or weeks to reach production. Tourniquet writes the WAF
> patch now, proves it in a real WAF engine, and refuses to ship it when it cannot be made safe.**

```bash
python -m tourniquet.cli patch CVE-2026-XXXXX
```

One command:

1. reads the public advisory (GitHub Security Advisories, NVD), the vendor's fix diff and, read-only, the vendor
   code at the fix commit;
2. has an AI agent (function calling; Nemotron 3 Ultra on NVIDIA's free NIM endpoint, or Gemini) write a **security spec**: the vulnerable capability, the invariant
   the fix enforces, the exact attacker inputs, the methods and the scope (one route or global middleware). The
   agent then derives 1–3 rules from that spec;
3. compiles the rules **deterministically** into SecLang. The model fills a small constrained rule IR and never
   writes SecLang;
4. **attacks its own patch** in Coraza + OWASP CRS v4. Every attack the agent imagined, plus 8 evasion mutations of
   each, must be blocked. Its legitimate requests, the same requests carrying tricky but legitimate values
   (`D'Angelo`, `naïve résumé`, e-mails, file names, sentences with "select … from") and generic anonymous traffic
   must all pass. Any failure goes back to the agent for repair once;
5. writes a **count-mode** patch (log only) and a **block-mode** patch for the `gate` proxy, or any Coraza or
   ModSecurity v3 deployment, with a report: every rule in plain English, the spec, the verification and the
   hashes.

When the patch cannot be made safe, Tourniquet ships nothing and says why: `NOT_WAF_PATCHABLE`,
`ADVISORY_TOO_THIN`, or a failed verification.

A real run on CVE-2026-34847 (open redirect in Hoppscotch; files in [`examples/CVE-2026-34847`](examples/CVE-2026-34847)):

```
[1/4] fetching the advisory and the fix for CVE-2026-34847
[2/4] agent v4.3 is writing the patch (advisory + fix diff + vendor code)
[3/4] verifying the patch in Coraza (no exploit needed)
[4/4] writing the patch
CVE-2026-34847 · agent v4.3 (0188b46a) · 12 turns
  - Blocks GET/HEAD/POST requests to paths containing the route `/enter` when parameter `redirect` matches
    the pattern `^(?:[a-z][a-z0-9+.-]*://|//)`.
  - … (2 more rules)
  verified in Coraza: attacks blocked 48/48 · mutations blocked 316/316 · legitimate requests passed 48/48 ·
  tricky legitimate values passed 352/352 · generic traffic passed 6/6
  count mode: patches/CVE-2026-34847/CVE-2026-34847.count.conf
  block mode: patches/CVE-2026-34847/CVE-2026-34847.block.conf
```

## Proof on CVEs it never saw

<!-- results:start -->
Each agent version is **frozen** (configuration hash and code commit recorded) before it touches a batch of
CVEs. A **separate evaluator process** then replays the public **nuclei exploit template** for each CVE in
Coraza; the agent never sees that template. The evaluator also replays 8 evasion mutations of the template and
frozen legitimate requests to the same endpoint (anonymous and authenticated). Only Coraza decides. Everything
below is regenerated from committed files by `python -m tourniquet.cli report` ([`docs/RESULTS.md`](docs/RESULTS.md)).

| On fresh CVEs the agent had never seen | |
|---|---|
| Fresh public exploits (pools E + F + G: 180 nuclei templates first published Mar–Dec 2026) blocked by stock OWASP CRS v4 (PL1) | 83 of 180 (46%) |
| **… blocked by stock CRS or protected by a verified Tourniquet patch** (agent v4.2) | **99 of 180 (55%)** |
| **Agent v4.2** (Gemini 3.5 Flash-Lite, free tier) on CVEs that CRS misses: pools E + F + G + live | **16 of 50 protected** |
| Agent v4.3 (Nemotron 3 Ultra 550B, free NVIDIA NIM) on pools F + G + live | 11 of 39 |
| Agent v4.1 (pool D + live) · agents v2 / v3 (pool C + live) | 4 of 22 · 2 of 13 / 2 of 13 |
| No-model heuristic (diff → rule) | 0 |

*Protected* = the frozen patch blocks the hidden exploit and every applicable evasion mutation, and lets every
frozen legitimate request to the same endpoint through. Rows whose inputs leak exploit values are excluded. Two
honest caveats: the larger model did not beat the smaller one on the same 35 CVEs (v4.2 alone 4, v4.3 alone 3, sign test p = 1.0); and
three of v4.2's protected SSRF patches deny every absolute URL in a parameter that legitimately carries URLs —
our legitimate requests carry no URL, so the check passes, but in production that rule would disable the feature
(this is what count mode is for). Details and every amendment: [`docs/EVALUATION.md`](docs/EVALUATION.md).
<!-- results:end -->

**What "protected" means.** The frozen patch blocks the hidden public exploit and its evasion variants. It also
lets through every frozen legitimate request to the same endpoint, under pinned Coraza and CRS versions. It
does **not** prove the vulnerability is fixed: a different exploit path may exist. A patch that blocks any frozen
legitimate request counts as a failure, never as protected. In production there is no hidden legitimate traffic
to check against: Tourniquet verifies the patch against its own legitimate requests and their variants, then
ships it in **count mode first**, so the hit log shows any false positive before blocking.

## How it got better — and how we kept ourselves honest

| Version | What changed | Measured on CVEs it had never seen |
|---|---|---|
| v2 | advisory + fix diff → one rule | 0/23 (kill test), then 2/13 |
| v3 | + reads the vendor code | 2/13 (different CVEs) |
| v4.1 | spec-first playbook, header-aware self-tests, 2-member ensemble, auth-gate outcome | 4/22 |
| v4.2 | any-credential auth gates, `crossOrigin` operator, global-middleware scope, fields matched at any JSON depth, raw XML/SOAP bodies, surface spec (methods, scope, input location), a self-check that really replays the final patch, route segments checked against what the agent read, no rule may lock logged-in users out of a gated route | pools E + F + G + live: **16 of 50** |
| v4.3 | checks its patch against legitimate variants of its own attacks; auth gates only when the fix adds authentication; WordPress REST/AJAX routes; field names checked against what it read; Nemotron 3 Ultra 550B (free NVIDIA NIM) | pools F + G + live: 11 of 39 |

Each version was written from failures on development data only, then frozen before it met new CVEs. Every
amendment to the protocol is dated in [`docs/EVALUATION.md`](docs/EVALUATION.md), including our own bugs. One
example: v4.1's submit-time self-check silently never replayed the final patch. Another: an evaluator flaw
copied a malformed attack `Host` header into "legitimate" requests. We checked that fixing it changes no earlier
result.

## Deploy

`judge/gate` is a Coraza + OWASP CRS v4 reverse proxy with hot-reloaded patches and a JSON hit log:

```bash
judge/bin/gate -listen :8080 -upstream http://127.0.0.1:8081 -patches patches/active
cp patches/CVE-2026-XXXXX/CVE-2026-XXXXX.count.conf patches/active/CVE-2026-XXXXX.conf   # log only
# ...once the hit log shows only attacks, swap in block mode (hot reload, no restart):
cp patches/CVE-2026-XXXXX/CVE-2026-XXXXX.block.conf patches/active/CVE-2026-XXXXX.conf
```

`make demo` replays real HTTP traffic through the proxy in front of a stand-in application on 127.0.0.1: count
mode first (nothing is blocked, every hit is logged), then block mode (attacks get 403, legitimate requests still
get 200).

## Reproduce every number

```bash
make judge                 # build the Coraza judge and the gate proxy (Go)
pip install -e ".[dev]"
make test                  # Go + Python tests, including integration tests against the real judge
python -m tourniquet.cli report        # regenerate docs/RESULTS.md from committed files
python -m tourniquet.cli run --pool pool-e --condition E7   # cached model responses in data/llm_cache are replayed
```

API keys are needed only for new model calls (cached responses are replayed): put them in `.env` as `NVIDIA_API_KEY`
(agent v4.3, free at build.nvidia.com) and `GEMINI_API_KEY` (earlier agents).

## Repository map

| Path | What |
|---|---|
| `tourniquet/patch.py` | `tourniquet patch <CVE>`: fetch, agent, verification, count/block patch files |
| `tourniquet/agent_v42.py` | the current agent (v4.2); earlier agents kept unchanged for reproducibility |
| `tourniquet/rules.py` | constrained rule IR, lint, deterministic SecLang compiler, plain-English explanation |
| `tourniquet/evaluator.py`, `mutations.py`, `twins.py` | separate-process evaluator: hash check, hidden exploit, 8 mutations, legitimate twins |
| `judge/` | Go: Coraza v3.8.1 + OWASP CRS v4.25.0 judge; `judge/gate` reverse proxy |
| `tourniquet/sources/` | advisory and fix-diff fetching, scrubbing, leak checks, vendor repository snapshots |
| `data/` | frozen CVE pools, inputs, twins, every candidate, verdict and transcript |
| `docs/` | protocol and changelog, results, submission, video script |
| `site/` | static judging site (reads committed JSON, calls no model) |

Apache-2.0. Not affiliated with OWASP, Coraza, ProjectDiscovery or Google. Third-party components:
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
