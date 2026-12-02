# Tourniquet — probe-withheld, evidence-driven virtual patching

> **The AI proposes. The WAF decides. When in doubt, nothing ships.**
> A rule marked `PROTECTED_SURGICAL` blocks the hidden nuclei probe for that CVE and all 8 pre-registered
> mutations under pinned Coraza + OWASP CRS versions, and blocks **none** of the frozen benign twins of the same
> endpoint. It does **not** prove the vulnerability is fixed. Rules ship in count mode first.

When a CVE is published, teams often wait days or weeks before they can deploy the vendor fix, and stock WAF rules
miss most fresh attacks. Tourniquet asks a precise question: **can an AI agent write a safe, surgical virtual patch
from the public advisory and the fix diff alone — without ever seeing the attack?** The attack (a nuclei probe) is
withheld from the agent; the rule is hashed before a separate evaluator reveals the probe; Coraza alone decides.

## Results (Dec 2, 2026 — all pre-registered, all reproducible: [`docs/RESULTS.md`](docs/RESULTS.md))

| | |
|---|---|
| Fresh CVE probes (nuclei templates added Nov 1 → Dec 2, 2026) | **120**; stock OWASP CRS v4 PL1 blocks **46 (38%)** |
| CRS gaps that reach the agent (replayable, carry attacker input, missed by CRS) | 39 |
| **Held-out A/B** (pool C + live, 13 probe-withheld CVEs, both agents frozen first) | agent v2 **2/13** surgical · agent v3 (+ reads the vendor code) **2/13** — on *different* CVEs |
| Pre-registered kill test (agent v2, pools A + B) | **0/23** — failed, reported as such |
| No-model heuristic baseline | 0/38 |
| Flawed drafts rejected by Coraza before shipping (missed probe, mutation bypass, benign hit, lockdown) | **22** |
| False positives shipped | **0** |
| Probe-visible ablation (same agent *sees* the attack) | 4/15 surgical — hiding the attack costs about one CVE; 6/15 are judged not WAF-patchable even then |
| Memorization control (model asked with no document) | 0/30 routes recalled |
| Every surgical patch, served by a real proxy | count mode: 100% of traffic passes · block mode: probe + all mutations 403, benign twins 200 · rule-only latency 30–60 µs p50 |

**Honest reading.** A free-tier model, without seeing the attack, produced a surgical patch for 2 of 13 fresh
held-out CVEs that stock CRS misses (15%, 95% CI 4–42%), with either agent version. Agent v3, which reads the vendor repository, did not beat v2 on
held-out data, so the pre-registered continuation gate failed and agent tuning stopped. What holds is the system
around the model: every draft is compiled from a constrained IR, linted, frozen, attacked with mutations and checked
against benign traffic by a deterministic WAF — and none of the 22 flawed drafts would have shipped.

## Deployment demo

```bash
make demo   # or: python -m tourniquet.cli demo --pool pool-c --cve CVE-2026-39938 --condition E5
```

The `gate` reverse proxy (Coraza + OWASP CRS v4, `judge/gate`) loads the frozen patch in **count mode** in front of a
stand-in application on 127.0.0.1, real HTTP traffic is replayed (benign twins, hidden probe, mutations), then the
patch is flipped to **block mode** by hot reload — no restart:

```
CVE-2026-39938 · E5 · frozen rule sha256 15ccad3a367fe8ac…
  Blocks GET/POST/PUT/PATCH/DELETE requests to paths containing the route `/graph_image.php` or `/graph_json.php`
  or `/remote_agent.php` when parameter `graph_theme` matches the pattern `(\.\.|[/\\])`.
  COUNT mode : benign 200 9/9 · attacks still 200 8/8 · patch hits logged 8
  BLOCK mode : benign 200 9/9 · probe 403 1/1 · mutations 403 7/7
```

## How it works

```
nuclei template ──► deterministic renderer ──► stock CRS PL1/PL2 baseline ──► gap?
advisory + fix diff (+ vendor repo, v3) — scrubbed, leak-checked ──► agent fills a constrained rule IR (Gemini function calling)
      ──► lint ──► deterministic SecLang compiler ──► SHA-256 frozen ──► separate evaluator process reveals the probe:
          G1 compile · G2 probe blocked · G3 8 mutations · G4 frozen benign twins · G5 latency ──► Coraza decides
```

Outcomes are decided by gates, never by the model: `PROTECTED_SURGICAL`, `PROTECTED_LOCKDOWN` (count mode only, not
a success) or `ABSTAIN:<reason>`. The proposer process cannot load a probe (`nuclei.withhold_probes()`); every text
the model saw is re-checked against the probe's attacker values after the fact.

## Reproduce

```bash
make judge         # build the Coraza judge (Go 1.27)
pip install -e ".[dev]"
make test          # Go + Python tests, including integration tests against the real judge
make check         # the published ledgers are a pure function of the committed artifacts
make site          # static judging site on http://localhost:8765

# re-run a condition (needs GEMINI_API_KEY in .env; cached responses in data/llm_cache are replayed)
python -m tourniquet.cli run --pool pool --condition E3
python -m tourniquet.cli agent-hash   # must match the hash recorded in docs/EVALUATION.md
```

- Protocol, pools, leak rule, gates and metrics: [`docs/EVALUATION.md`](docs/EVALUATION.md) (pre-registered before any model call).
- Third-party components and data: [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## Repository map

| Path | What |
|---|---|
| `judge/` | Go service: Coraza v3.8.1 + OWASP CRS v4.25.0, JSON lines over stdin/stdout, cached WAF instances |
| `tourniquet/nuclei.py` | nuclei template renderer and classifier (no model) |
| `tourniquet/dataset.py` | pool freezing with SHA-256 manifests |
| `tourniquet/sources/` | advisory + fix-diff fetching, scrubbing, leak log |
| `tourniquet/twins.py` | deterministic benign twins |
| `tourniquet/rules.py` | constrained rule IR, scope lint, deterministic SecLang compiler, plain-English explanation |
| `tourniquet/agent.py`, `llm.py` | Gemini function-calling agent (self-test ≤3, submit or abstain); proposer process withholds probes |
| `tourniquet/heuristic.py` | E1 no-model baseline |
| `tourniquet/evaluator.py`, `mutations.py` | separate-process evaluator: hash check, gates G1–G5, 8 mutations |
| `tourniquet/memo.py` | memorization control (model asked with no document; compared with the probe by the evaluator) |
| `tourniquet/runner.py` | propose → freeze → evaluate, one condition at a time |
| `tourniquet/agent_v3.py`, `sources/repo.py` | agent v3: read-only, scrubbed vendor repository at the fix commit |
| `tourniquet/report.py` | `docs/RESULTS.md` from committed files (Wilson intervals, paired sign test) |
| `judge/gate/` | deployment shape: Coraza + CRS reverse proxy, hot-reloaded patches, JSON hit log |
| `tourniquet/demo.py` | count mode → block mode demo over real HTTP on 127.0.0.1 |
| `tourniquet/ledger.py` | public ledger built from committed files only |
| `data/` | frozen pools, inputs, twins, baselines, runs (candidates, gates, transcripts, `freeze.log`) |
| `data/dev/` | development pool (the agent is tuned here only; never reported as results) |
| `site/` | static judging site (reads `data/ledger.json`, calls no model) |

Apache-2.0. Not affiliated with OWASP, Coraza or ProjectDiscovery.
