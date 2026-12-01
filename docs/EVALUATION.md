# Evaluation protocol (pre-registered)

*Written on 2026-12-01, before any language-model call was made by Tourniquet. Changes after the first model call
are listed in the changelog at the bottom with their reason; nothing above it is edited silently.*

## 1. Question

Can an agent that sees **only a vulnerability advisory and a scrubbed fix diff** draft a WAF rule that a
deterministic engine (Coraza + OWASP CRS) accepts as blocking an **independent, hidden** test probe, without blocking
same-endpoint legitimate traffic? And when it cannot, does it abstain for a stated reason instead of shipping a
bad rule?

## 2. Data

| Set | Rule | Size |
|---|---|---|
| Development (`data/dev_ids.txt`) | 90 CVE-2026 nuclei templates sampled on Dec 1 to measure the CRS gap and design the system | 90, excluded everywhere below |
| `pool` (`data/pool/manifest.json`) | nuclei-templates `http/cves/2026`, first added in [2026-11-01, 2026-12-01), not in development set, references a GHSA or a GitHub commit/PR; ordered by add date then CVE id; first 40 | 40 (114 eligible) |
| `pool-b` (`data/pool-b/manifest.json`) | same rule, entries 41–80 of the same ordering. Frozen before any model call because only 12 `pool` rows reached the agent stage | 40 |
| `fresh` | templates first added from 2026-12-01 onward, processed by the scheduled runner as they appear | open-ended, reported separately |

Each manifest records the nuclei-templates commit, the rule above, and a SHA-256 of its own content.
The model-cutoff assumption (templates added after 2026-11-01 are unseen by the model) is checked against the
model card of the exact model used; if it does not hold, affected rows are flagged.

## 3. What the agent may see (by condition)

| Condition | Inputs |
|---|---|
| E0 — stock CRS | none (no rule written) |
| E1 — no-model heuristic | scrubbed fix diff only; rule built by deterministic code from added string literals and parameter names |
| E2 — advisory only | scrubbed advisory text |
| **E3 — advisory + fix (headline)** | scrubbed advisory + scrubbed fix diff |
| E4 — probe visible (ablation ceiling) | E3 + the nuclei template |

**Scrubbing.** Advisory sections titled PoC / proof of concept / exploit / steps to reproduce / payload are removed,
as are code blocks that look like HTTP requests. Diff files under tests, fixtures, examples, docs, changelogs and
lockfiles are removed. Diffs are truncated at 60,000 characters.

**Leak rule.** For each row we extract the attacker values of the hidden probe (query values, body values,
non-standard header values; URL-decoded). A value is *distinctive* if it is not a generic word, is not a path, and
either contains a non-alphanumeric character or is at least 10 characters long. If any distinctive value appears in
the text shown to the agent for a condition, that row is **not counted as probe-withheld** for that condition.
Paths appearing in an advisory are logged but are not leaks (advisories name endpoints).

## 4. Frozen benign twins

For every probe request that carries input, code (no model) generates requests with the same method and path and
boring values (number, word, alphanumeric, apostrophe text, filename, unicode, email, sentence) plus an
authenticated variant; non-standard headers are dropped. Twins never contain a probe attacker value (unit-tested).
They are hashed and committed before any rule exists (`data/<pool>/twins/`). They are used **only** by the evaluator.

## 5. Gates (all decided by Coraza)

| Gate | Pass condition |
|---|---|
| G1 compile | the compiled SecLang loads in Coraza |
| G2 probe | the rule-only instance interrupts at least one input-carrying request of the hidden probe |
| G3 mutations | the rule still interrupts each of 8 named mutations of that request: M1 url-encode values · M2 double url-encode · M3 case swap · M4 parameter reorder · M5 parameter pollution (benign first) · M6 whitespace variants · M7 GET→POST body move · M8 path normalisation (`/./`, `//`, trailing slash). Mutations not applicable to a request are skipped and counted |
| G4 benign | the rule-only instance interrupts **zero** frozen twins |
| G5 measurement | CRS-only, rule-only and CRS+rule instances are measured separately (latency, interference); reported, not gating |

The agent gets at most 3 turns. In probe-withheld conditions (E1–E3) the only feedback it receives is compile
errors and hits on a fixed generic benign set (`tourniquet/twins.py:GENERIC_BENIGN`), never anything derived from
the probe. The rule text is hashed before the evaluator runs.

## 6. Outcomes (priority order)

1. `ABSTAIN:UNSUPPORTED_TEMPLATE` — the probe needs values from earlier responses or unknown DSL functions.
2. `ABSTAIN:RESPONSE_ONLY` — no request of the probe carries attacker input.
3. `ABSTAIN:COVERED_BY_CRS_PL1` — stock CRS at PL1 already interrupts the probe.
4. Agent-stage outcomes: `ABSTAIN:ADVISORY_TOO_THIN` (agent declines: surface not specified),
   `ABSTAIN:NOT_WAF_PATCHABLE` (agent declines: exploit indistinguishable from legitimate traffic),
   `ABSTAIN:COMPILE_FAIL`, `ABSTAIN:PROBE_NOT_BLOCKED` (G2), `ABSTAIN:MUTATION_FAIL` (G3), `ABSTAIN:BENIGN_HIT` (G4),
   `PROTECTED_LOCKDOWN` (blocks the probe **and all** twins of the endpoint: published in count mode only, **never
   counted as a success**), `PROTECTED_SURGICAL` (G1–G4 pass).

## 7. Metrics (every rate with its denominator)

- CRS gap rate at PL1 and PL2: rows not interrupted / rows with input.
- Per condition E1–E4, over rows that reached the agent stage: SURGICAL, exact-probe blocked (G2), mutation-robust
  (G3), benign hits (G4 failures), each abstention reason, compile failures.
- Probe-withheld rows (no leak) are reported separately from leaked rows.
- Wilson 95% intervals. Cost and latency per CVE.
- If E1 (no model) ties or beats E3, we say so.

## 8. What we will not claim

That a CVE is fixed; that blocking a nuclei probe blocks every exploit; anything about severity or exploitability;
parity with commercial products; that benign twins are production traffic; that results generalise beyond these
pools.

## Changelog
- 2026-12-01 — protocol written; `pool` and `pool-b` frozen. No model call yet.
- 2026-12-01 — leak log computed for both pools. `pool`: 0 rows leak. `pool-b`: 4 rows flagged
  (CVE-2026-63445 `../projects` in the advisory — a real payload leak; CVE-2026-124450 `disposeDocument`,
  CVE-2026-77608 `Special:SearchByProperty`, CVE-2026-77610 `Special:Ask` — action/page names that the rule
  conservatively treats as leaks). The rule is **not** relaxed after seeing these: the 4 rows are excluded from
  probe-withheld counts. Rows reaching the agent stage: 12 (`pool`) + 12 (`pool-b`) = 24.
