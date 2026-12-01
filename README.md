# Tourniquet — probe-withheld virtual patching

> **Contract.** A rule marked `PROTECTED` blocks the hidden nuclei probe for that CVE under pinned
> Coraza + OWASP CRS versions, with zero false positives on frozen same-endpoint benign twins.
> It does **not** prove the vulnerability is fixed. Rules ship in count mode first.

When a CVE is published, teams often wait weeks before they can deploy the patch, and stock WAF rules miss most new
attacks: on 90 CVE-2026 nuclei probes, OWASP CRS v4 at paranoia level 1 blocked 35 (39%); on logic-flaw CVEs,
15 of 47. Tourniquet drafts a temporary virtual patch **from the advisory and the fix diff only — the attack probe is
withheld** — then lets a deterministic WAF engine decide whether it may ship. **The AI proposes. The WAF decides.**

*Status (Dec 1, 2026 — Zyrelyx Global AI Hackathon, Dec 1–7):*

| What | Result |
|---|---|
| Stock OWASP CRS v4 PL1 on 114 frozen fresh-CVE probes | blocks 44 (39%) |
| **Pre-registered kill test** — frozen agent v2, advisory + fix diff, probe withheld, pools A+B | **0 / 23** `PROTECTED_SURGICAL` (12 honest abstentions, 11 rules missed the hidden probe, **0 false positives**; 1 dev-exposed row reported apart) |
| No-model heuristic (E1) on the same rows | 0 / 23 |
| Agent v3 (reads the vendor code at the fix commit) vs v2 on held-out pool C + live | pending — gate: ≥ 3 surgical by Dec 3 18:00 UTC |

The kill test failed and is reported as such; every number above links to committed evidence
([`docs/EVALUATION.md`](docs/EVALUATION.md) changelog). Failure analysis: wrong or too-narrow routes, wrong parameter
names, and two Coraza/SecLang traps (a negated test never fires on an absent header; `REQUEST_BODY` is empty for
JSON bodies) — fixed in the compiler, and the agent now verifies routes and parameters in the source code.

## How it works

```
nuclei template ──► deterministic renderer ──► stock CRS PL1/PL2 baseline ──► gap?
advisory + fix diff (scrubbed, leak-checked) ──► agent drafts a constrained rule (JSON IR) ──► compiled to SecLang ──► hash frozen
                                                     separate evaluator: hidden probe · 8 mutations · frozen twins ──► Coraza decides
```

Outcomes are decided by gates, never by the model: `PROTECTED_SURGICAL`, `PROTECTED_LOCKDOWN` (count mode only,
not counted as success) or `ABSTAIN:<reason>`.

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
| `tourniquet/ledger.py` | public ledger built from committed files only |
| `data/` | frozen pools, inputs, twins, baselines, runs (candidates, gates, transcripts, `freeze.log`) |
| `data/dev/` | development pool (the agent is tuned here only; never reported as results) |
| `site/` | static judging site (reads `data/ledger.json`, calls no model) |

Apache-2.0. Not affiliated with OWASP, Coraza or ProjectDiscovery.
