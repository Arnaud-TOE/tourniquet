# Tourniquet — verified virtual patches for fresh CVEs

> **A CVE is published. The vendor fix will take days or weeks to reach production. Tourniquet writes the WAF
> patch now, proves it in a real WAF engine, and refuses to ship it when it cannot be made safe.**

**Live site:** ⟦SITE_URL⟧ · **Demo film (2:53):** ⟦SITE_URL⟧film/ · **Video:** ⟦VIDEO_URL⟧ ·
**Every number:** [`docs/RESULTS.md`](docs/RESULTS.md) · **Protocol and every amendment:** [`docs/EVALUATION.md`](docs/EVALUATION.md)

## For judges — the project in five minutes

**What it is.** An AI agent reads a fresh CVE's advisory, its fix and the vendor code, and writes a virtual patch:
a WAF rule that blocks the attack until the real fix is deployed. The model only *proposes*. Deterministic code
compiles its proposal into the WAF language, and a real engine (Coraza + OWASP CRS v4) *decides*. The engine
attacks the patch with the agent's own exploits and 8 evasions of each, and replays legitimate traffic. A patch
that blocks a single legitimate request is not shipped.

**Does it work on CVEs it never saw?** We froze each agent version before it met a batch of CVEs. A separate
process then replayed the real public exploit, which the agent never saw.

| | |
|---|---|
| Fresh public exploits (180, first published Mar–Dec 2026) stopped by stock OWASP CRS v4 | 83 (46%) |
| … stopped by CRS **or** a verified Tourniquet patch (agent v4.2) | **99 (55%)** |
| CVEs that CRS misses, protected by the frozen agent v4.2 | **16 of 50** (95% CI 21–46%) |
| A held-out patch (CVE-2026-34847, agent v4.3) served by our proxy, count mode then block mode (hot reload) | legitimate 16/16 → 200 both times; exploit + evasions 7/7 logged, then 7/7 → 403 |
| Cost of each protecting patch in the engine (rule only) | p50 16–98 µs, p95 ≤ 155 µs |

**Check it yourself.**

1. Open the live site. Its evidence explorer shows every CVE, every agent's outcome and the rule it wrote. It
   reads committed JSON and calls no model.
2. Run `make judge && pip install -e ".[dev]" && make test` to build the Coraza judge and run 93 tests (Go and
   Python, including integration tests against the real engine).
3. Run `python -m tourniquet.cli report` to rebuild `docs/RESULTS.md` from committed files only. Run `make check`
   to confirm the site's data matches the committed artifacts.
4. Run `make demo` to replay real HTTP traffic through the `gate` proxy, first in count mode, then in block mode.

**What it does not claim.**

- A protected patch blocks the public exploit and its variants. It does not prove the flaw is fixed.
- The samples are small; the intervals are wide.
- The legitimate traffic is generated, not real.
- 4 of the 16 are authentication gates, and they do not stop an attacker who forges a cookie.
- 3 SSRF patches deny every URL in a parameter that legitimately carries URLs. This is why patches ship in count
  mode first.

All the limits are listed below and in [`docs/EVALUATION.md`](docs/EVALUATION.md).

## How it works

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
| `tourniquet/agent_v42.py`, `agent_v43.py` | the agents measured above: v4.2 (default, best measured) and v4.3 (`--agent v4.3`); earlier agents kept unchanged for reproducibility |
| `tourniquet/agent_v44.py` | a four-member-ensemble variant written after pool F; never frozen or evaluated, used in no result |
| `tourniquet/rules.py` | constrained rule IR, lint, deterministic SecLang compiler, plain-English explanation |
| `tourniquet/evaluator.py`, `mutations.py`, `twins.py` | separate-process evaluator: hash check, hidden exploit, 8 mutations, legitimate twins |
| `judge/` | Go: Coraza v3.8.1 + OWASP CRS v4.25.0 judge; `judge/gate` reverse proxy |
| `tourniquet/sources/` | advisory and fix-diff fetching, scrubbing, leak checks, vendor repository snapshots |
| `data/` | frozen CVE pools, inputs, twins, every candidate, verdict and transcript |
| `docs/` | protocol and changelog, results, Devpost text, gallery images, how to record the film |
| `site/` | static judging site (reads committed JSON, calls no model) |
| `site/film/` | the demo film: a self-playing page built from the same committed data, recordable to WebM |

Apache-2.0. Not affiliated with OWASP, Coraza, ProjectDiscovery or Google. Third-party components:
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
