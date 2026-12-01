# Tourniquet — probe-withheld virtual patching

> **Contract.** A rule marked `PROTECTED` blocks the hidden nuclei probe for that CVE under pinned
> Coraza + OWASP CRS versions, with zero false positives on frozen same-endpoint benign twins.
> It does **not** prove the vulnerability is fixed. Rules ship in count mode first.

When a CVE is published, teams often wait weeks before they can deploy the patch, and stock WAF rules miss most new
attacks: on 90 CVE-2026 nuclei probes, OWASP CRS v4 at paranoia level 1 blocked 35 (39%); on logic-flaw CVEs,
15 of 47. Tourniquet drafts a temporary virtual patch **from the advisory and the fix diff only — the attack probe is
withheld** — then lets a deterministic WAF engine decide whether it may ship. **The AI proposes. The WAF decides.**

*Status: work in progress during the Zyrelyx Global AI Hackathon (Dec 1–7, 2026). Day 1: judge, frozen pools,
baselines, scrubbed inputs, leak log, benign twins, static ledger. The agent arrives on Day 2.*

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
| `tourniquet/ledger.py` | public ledger built from committed files only |
| `data/` | frozen pools, inputs, twins, baselines |
| `site/` | static judging site (reads `data/ledger.json`, calls no model) |

Apache-2.0. Not affiliated with OWASP, Coraza or ProjectDiscovery.
