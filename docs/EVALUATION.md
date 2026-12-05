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
| E1 — no-model heuristic | scrubbed fix diff only; deterministic code picks the most frequent route declaration and parameter access in the diff and applies a generic deny-list (`tourniquet/heuristic.py`) |
| E2 — advisory only | scrubbed advisory text |
| **E3 — advisory + fix (headline)** | scrubbed advisory + scrubbed fix diff |
| E4 — probe visible (ablation ceiling) | E3 + the nuclei template |
| **E5 — advisory + fix + code (agent v3; held-out headline, added 2026-12-01)** | E3 + read-only tools over the vendor repository at the fix commit (tests, fixtures, examples, docs removed) |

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
authenticated variant; non-standard headers are dropped and `Origin`/`Referer` get same-site values. A probe request
whose values cannot be substituted (e.g. the attacker value is a JSON boolean, or the body is `{}`) gets no twin.
Twins never contain a probe attacker value and never equal an input-carrying probe request (unit-tested).
They are hashed and committed before any rule exists (`data/<pool>/twins/`). They are used **only** by the evaluator.

## 5. Gates (all decided by Coraza)

| Gate | Pass condition |
|---|---|
| G1 compile | the compiled SecLang loads in Coraza |
| G2 probe | the rule-only instance interrupts at least one input-carrying request of the hidden probe |
| G3 mutations | the rule still interrupts each of 8 named mutations of that request: M1 url-encode values · M2 double url-encode · M3 case swap · M4 parameter reorder · M5 parameter pollution (benign first) · M6 whitespace variants · M7 GET→POST body move · M8 path normalisation (`/./`, `//`, trailing slash). Mutations not applicable to a request are skipped and counted |
| G4 benign | the rule-only instance interrupts **zero** frozen twins |
| G5 measurement | CRS-only, rule-only and CRS+rule instances are measured separately (latency, interference); reported, not gating |

The agent may call its test tool at most 3 times (at most 7 model turns in total). In probe-withheld conditions
(E1–E3) the test tool reports only: schema/compile errors, scope-lint messages, the code-generated explanation,
whether the agent's **own** example requests are blocked, and hits on a fixed generic benign set
(`tourniquet/twins.py:GENERIC_BENIGN`) — never anything derived from the probe or its twins. The proposer process
calls `nuclei.withhold_probes()` before any model call, after which loading a probe raises. The rule text is hashed
and logged (`data/<pool>/runs/freeze.log`) before the evaluator runs in a separate process.

## 6. Outcomes (priority order)

1. `ABSTAIN:UNSUPPORTED_TEMPLATE` — the probe needs values from earlier responses or unknown DSL functions.
2. `ABSTAIN:RESPONSE_ONLY` — no request of the probe carries attacker input.
3. `ABSTAIN:COVERED_BY_CRS_PL1` — stock CRS at PL1 already interrupts the probe.
4. Agent-stage outcomes: `ABSTAIN:ADVISORY_TOO_THIN` (agent declines: surface not specified),
   `ABSTAIN:NOT_WAF_PATCHABLE` (agent declines: exploit indistinguishable from legitimate traffic),
   `ABSTAIN:COMPILE_FAIL`, `ABSTAIN:PROBE_NOT_BLOCKED` (G2), `ABSTAIN:MUTATION_FAIL` (G3), `ABSTAIN:BENIGN_HIT` (G4),
   `PROTECTED_LOCKDOWN` (blocks the probe **and all** twins of the endpoint: published in count mode only, **never
   counted as a success**), `PROTECTED_SURGICAL` (G1–G4 pass).
5. Bookkeeping outcomes: `ABSTAIN:NO_BENIGN_EVIDENCE` (the probe has no twin, so G4 cannot be checked — never a
   success), `ABSTAIN:HASH_MISMATCH` (rule text changed after freezing), `ABSTAIN:NO_DECISION` (agent made no valid
   decision within 7 turns).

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
- 2026-12-01 ~17:45 UTC — **evaluation model**: `gemini-3.5-flash-lite` (Gemini API free tier), `thinkingLevel=high`,
  `seed=0`, function calling in `ANY` mode; the served `modelVersion` is recorded per row. Stronger free models
  (`gemini-3.8-flash`, `gemini-4-hydrogen`, `gemini-3.1-flash-lite`) returned HTTP 503 "high demand" on every
  attempt on 2026-12-01. Google publishes no training cutoff for this model; we therefore rely on (a) pools made of
  templates first added after 2026-11-01, (b) CVEs published during the hackathon week, and (c) a memorization
  control (model asked, with no document, which endpoint and parameter are vulnerable).
- 2026-12-01 — **protocol amendments before any reported run**: (1) test-tool feedback widened to scope-lint
  messages, the code-generated explanation, and whether the agent's own example requests are blocked (none of these
  is probe-derived); (2) path scope gains a `suffix` match (route segments at the end of the path, tolerant to
  `//`, `/./`, trailing slash and case) because applications are mounted under unknown prefixes; (3) bookkeeping
  outcomes `NO_BENIGN_EVIDENCE`, `HASH_MISMATCH`, `NO_DECISION` added; (4) E1 description made exact.
- 2026-12-01 — **development pool** `dev` frozen from the 90 design-time CVEs (46 with a GHSA or fix reference;
  10 reach the agent stage). Agent prompt and tools are tuned on `dev` only, where probes may be inspected. `dev`
  results are never reported as results.
- 2026-12-01 — **disclosure**: before creating `dev`, the agent was smoke-tested twice on one evaluation row,
  `pool` CVE-2026-22777 (outcomes seen: `ADVISORY_TOO_THIN`, then `PROBE_NOT_BLOCKED`; the probe itself was not
  inspected). That row is flagged as development-exposed and reported separately from the headline count.
  E1 (fixed heuristic, written before any run) was run once on `pool`: 0 `PROTECTED_SURGICAL` out of 12.
- 2026-12-01 ~17:55 UTC — **twins v2** (bug found on `dev`, CVE-2026-54069 and CVE-2026-41176): v1 kept
  attacker-chosen `Origin`/`Referer` values and emitted "twins" for requests with nothing to substitute, so some
  twins were byte-identical (or equal up to JSON whitespace) to the attack. v2 (`tourniquet/twins.py`,
  3 regression tests) gives `Origin`/`Referer`
  same-site values, skips requests whose substitution changes nothing, and removes duplicates. Regenerated for
  all pools before any evaluation-pool agent run (except the disclosed smoke row): `pool` 26 → 24 rows with twins
  (369 → 282 requests), `pool-b` 31 → 30 (414 → 368). v1 files remain in git history (commit e6a0ff9). Rows left
  without twins can never be `PROTECTED_SURGICAL` (`ABSTAIN:NO_BENIGN_EVIDENCE`).
- 2026-12-01 — E1 (unchanged heuristic) re-evaluated with twins v2: `pool` 0/12 and `pool-b` 0/12
  `PROTECTED_SURGICAL` (10 + 12 `ADVISORY_TOO_THIN`, 2 `PROBE_NOT_BLOCKED`).
- 2026-12-01 — agent prompt v2, from `dev` failures only: avoid regex paths (not normalisation-tolerant; a `dev`
  rule failed M8), allow up to 3 extra routes (`more_paths`), prefer deny-lists of what the fix rejects, and a
  generic reminder that legitimate values include apostrophes, accents, e-mails, file names and English sentences.
- 2026-12-01 18:05 UTC — G5 latency now uses the judge's `bench` op (each request repeated until ≥20 ms elapsed,
  mean per request): single clock readings are meaningless on Windows (~0.5 ms tick).
- 2026-12-01 18:05 UTC — **agent frozen**: `tourniquet agent-hash` =
  `1a2629f9b7a1aed5c84fecbacc4d6dbfac6dbbb6401124b2fcbf775312c35d74` (system prompt, tool schemas, limits,
  memorization prompt, model `gemini-3.5-flash-lite`, thinking `high`). `dev` with this agent: 5/10
  `PROTECTED_SURGICAL`, 1 lockdown, 2 `NOT_WAF_PATCHABLE`, 1 `PROBE_NOT_BLOCKED`, 1 `BENIGN_HIT`; memorization
  control: 0/10 routes recalled. Every evaluation-pool run records this hash; a run with another hash is not
  reported as the headline.
- 2026-12-01 ~18:15 UTC — **kill test (pre-registered gate) failed**: frozen agent `1a2629f9` on `pool` + `pool-b`,
  E3: 0/24 `PROTECTED_SURGICAL` (0/23 excluding the dev-exposed row); 11 `NOT_WAF_PATCHABLE`, 2 `ADVISORY_TOO_THIN`,
  11 `PROBE_NOT_BLOCKED`; 0 `BENIGN_HIT`, 0 `MUTATION_FAIL`. Committed as-is (commit c64d03b) before any analysis.
  `pool-c` (34 CVEs, next eligible batch) and `live` (templates added from 2026-12-01) were frozen and prepared
  before the analysis and have not been inspected.
- 2026-12-01 ~18:17 UTC — **post-hoc analysis of the 11 misses** (`pool`/`pool-b` probes inspected from here on, so
  both pools become development data for any later agent): 6 wrong or too-narrow routes, 1 wrong parameter name,
  1 wrong method, 2 SSRF probes that use an out-of-band callback URL (internal-address deny-lists cannot match),
  1 SecLang trap (a negated test on an absent header never fires).
- 2026-12-01 ~18:20 UTC — **decision** (cross-checked with ChatGPT, Gemini and Grok; all three: continue, no pivot):
  build agent v3 and judge it only on held-out data. **Pre-registered A/B on `pool-c` + `live`**: E3 with the
  frozen v2 agent (`1a2629f9`, `gemini-3.5-flash-lite`) versus **E5** = E3 documents + read-only access to the
  vendor repository at the fix commit (agent v3), both probe-withheld. v3 is tuned on `dev`,
  `pool` and `pool-b` only and frozen (hash recorded here) before either agent touches `pool-c` or `live`.
  **Continuation gate, 2026-12-03 18:00 UTC**: E5 ≥ 3 `PROTECTED_SURGICAL` on held-out rows, more than E3 on the
  same rows, 0 `BENIGN_HIT`, 0 transcript leaks. Otherwise the agent work stops and the submission reports the
  benchmark and its negative result.
- 2026-12-01 — **E5 additions** (all apply to E5 only; E3 rows keep their frozen behaviour): repository snapshot
  from GitHub's archive at the fix commit with the diff's scrub rules (tests, fixtures, examples, docs, changelogs,
  lockfiles and vendored code removed; file list + SHA-256 committed in `data/inputs/<CVE>/repo_index.json`);
  tools `list_files`, `grep`, `read_file` (≤14 calls); IR path match `route` (route segments anywhere, sub-paths
  included); operators `present`/`absent` compiled on the `&TARGET` count; non-blocking SecLang warnings in the test
  tool; the evaluator re-checks every tool result shown to the model against the probe's attacker values
  (`transcript_leak`); a leaked row is not counted as probe-withheld.
- 2026-12-01 ~18:30 UTC — E5 model set to **`gemini-3.5-flash-lite`**, the same as v2: `gemini-3.8-flash` returned
  HTTP 503 again (27 s per attempt) and cannot carry a schedule. With one model on both sides, the held-out A/B
  measures the agent change (repository tools + IR) alone.
- 2026-12-01 → 2026-12-02 — **agent v3 development** (only on `dev`, `pool`, `pool-b`; no `pool-c`/`live` run):
  v3a → v3e. Generic lessons, each from a development failure: known exact values (default credentials, magic
  tokens) are patchable; fall back to advisory + diff when no repository exists; never deny a lone quote; do not
  restrict HTTP methods (GET→POST mutation); JSON bodies are inspected field by field (compiler: `REQUEST_BODY`
  conditions compile to `REQUEST_BODY|ARGS_POST|ARGS_POST_NAMES` with a route-scoped phase-1
  `ctl:forceRequestBodyVariable=On`); shortest distinctive route segments; prefer `ARGS` over `QUERY_STRING`;
  `path_match="any"` only with a positive condition on a specific non-standard request header (lint-enforced).
  Development results (never reported as held-out): pools A+B, E3 v2 **0/24** vs E5 v3d **3/24** surgical;
  targeted v3e re-check 2/3; `dev` pool v3b 4/10 (v2: 5/10).
- 2026-12-02 11:48 UTC — **agent v3 frozen**: `tourniquet agent-hash --version v3` =
  `a30aff1d22ce1ad3cc4439a4d8ec9a94e3b220d9fe39b9727d444fcd033b7e83`, code at commit `3260b1c` (compiler, lint and
  test-tool warnings included), model `gemini-3.5-flash-lite`, thinking `high`. Agent v2 unchanged
  (`1a2629f9…`). Both agents now run with the same compiler (commit `3260b1c`), so the held-out A/B compares agents,
  not compilers. **Held-out A/B starts now**: E3 (v2) then E5 (v3) on `pool-c` (13 rows reach the agent) and `live`
  (2 rows). Gate unchanged: E5 ≥ 3 `PROTECTED_SURGICAL`, more than E3 on the same rows, 0 `BENIGN_HIT` on reported
  rules, 0 transcript leaks.
- 2026-12-02 12:20 UTC — **held-out A/B result** (`pool-c` + `live`, 15 rows reach the agent; 2 rows are not
  probe-withheld because the advisory + diff leak probe values — CVE-2026-129243, CVE-2026-77616 — so the
  pre-registered count is over 13 rows): **E3 (agent v2) 2/13 `PROTECTED_SURGICAL`, E5 (agent v3) 2/13**, on
  different CVEs (v3 only: CVE-2026-41327, CVE-2026-39938; v2 only: CVE-2026-133469, CVE-2026-53998). E5 also has
  1 `BENIGN_HIT` (rule rejected by the evaluator, never shipped) and 1 `PROTECTED_LOCKDOWN` (live CVE-2026-41473,
  count mode only). E1 (no model): 0/15. Memorization control: 0 of 30 condition-rows recalled the route.
  All rows, leaks included: E3 3/15, E5 3/15.
- 2026-12-02 12:30 UTC — **continuation gate: FAILED** (E5 2 < 3; E5 does not beat E3; 1 `BENIGN_HIT`). As
  pre-registered, agent tuning stops. No further agent version is evaluated; the submission reports the
  benchmark, the kill test, the held-out A/B and their negative result. The pipeline keeps running unchanged
  (frozen v2 and v3) on CVEs published during the hackathon week (`live`), reported as they come.
- 2026-12-02 ~13:40 UTC — **E4 ablation** (pre-registered since day 1; frozen agent v2, probe visible, diagnostic
  only, never counted as probe-withheld) on the 15 held-out rows: **4/15 `PROTECTED_SURGICAL`** versus 3/15 for the
  same agent with the probe withheld (all rows, leaks included). 6/15 abstain `NOT_WAF_PATCHABLE` even with the probe
  in view; 2 probe missed, 1 mutation bypass, 1 benign hit, 1 too thin. Seeing the attack is not the main limit.
- 2026-12-02 ~14:00 UTC — **owner's decision: agent development resumes** after the failed gate. The gate result
  stands as recorded; nothing below re-scores pools A, B or C. Diagnosis over all 113 agent runs (development
  data): the most frequent failure was `NOT_WAF_PATCHABLE` (35 runs, 19 CVEs), mostly access-control flaws that
  standard virtual patches handle (trust-header spoofing, empty/default credentials, missing authentication,
  reachable installers, unsigned webhooks, GraphQL introspection) — the v2/v3 prompt itself declared them
  unpatchable; the agent could not put headers in its own test requests; and anonymous twins scored correct auth
  gates as false positives. Cross-checked with ChatGPT (diagnosis right; auth-gate outcome defensible only if the
  authentication requirement is defined independently of the agent; add a spec-first step) and Grok (diagnosis
  right, abstention self-inflicted by the prompt); Gemini errored.
- 2026-12-02 ~14:10 UTC — **pool D frozen** (templates first added 2026-09-01 → 2026-11-01, 76 CVEs, disjoint from
  every other pool and from the 90 design CVEs) and prepared without inspection, **before any v4 code**.
- 2026-12-02 ~15:00 UTC — **E6 = agent v4** (`tourniquet/agent_v4.py`), pre-registered additions, all applying
  to E6 only:
  - *Authentication class* (`tourniquet/classes.py`): decided from the frozen template's name and specific tags
    (`auth-bypass`, `missing-auth`, `broken-access-control`, …; nuclei's generic `unauth` tag excluded), never from
    the agent. Bare-request probes of this class now reach the agent (an auth gate can block them).
  - *Twins v3* (`data/<pool>/twins_v3/`, v2 files untouched): every benign value also gets an authenticated
    variant; bare requests of the auth class get authenticated twins.
  - *New outcome `PROTECTED_AUTH_GATE`* (auth class only): probe and applicable mutations blocked, **every
    authenticated twin passes**, anonymous requests blocked by design. Reported separately from
    `PROTECTED_SURGICAL`; whether a forged cookie/token walks past the gate is measured and published (a WAF
    cannot validate credentials: auth gates stop unauthenticated mass exploitation, not a targeted attacker).
  - Agent: security spec before rules, per-class playbook, headers in its own test requests, the 8 mutations run
    on its own attack examples, a self-test benign corpus disjoint from the twins, up to 3 rules per patch (OR),
    2-member ensemble (advisory + diff; + repository) whose submitted rules are united.
  - **Pre-registered evaluation**: E6 frozen (hash recorded here before the run) then run once on **pool D** and
    **live**; headline = `PROTECTED_SURGICAL` + `PROTECTED_AUTH_GATE` over probe-withheld rows, each reported
    separately with Wilson intervals; development uses dev, A, B, C only.
- 2026-12-02 ~15:00 UTC — v4 development stopped by the Gemini free tier: **500 requests per day and model**
  (`gemini-3.5-flash-lite`), exhausted at ~15:00 UTC. Development evidence so far (never headline): on six pool-B
  rows where agents v2 and v3 protected none, v4 protected three — CVE-2026-30975 (X-Forwarded-For bypass,
  surgical), CVE-2026-35413 (GraphQL introspection bypass, surgical), CVE-2026-24124 (missing authentication,
  auth gate). Fixes found on development rows: the authentication-class regex contained literal backspace
  characters (editing accident; rewritten and tested, twins v3 regenerated), empty `rules` arrays (explicit hint),
  allow-lists hitting legitimate values (deterministic benign-regression filter at merge time, corpus disjoint from
  the twins), SSRF instance-vs-capability (self-test warning), silent waits on the quota (fail fast).
- 2026-12-02 15:20 UTC — **agent v4 frozen**: `agent_v4.config_sha256` =
  `7b47834d35412041541d26a0478f0a73f4e548471f27600acea6949b1d21cdfa`, code at commit `634ac68` (compiler, lint,
  self-tests, merge filter and evaluator included), model `gemini-3.5-flash-lite`, thinking `high`. Scheduled
  run after the quota reset (~08:00 UTC, 2026-12-03): two development rows as a crash check (not reported), then
  **E6 on pool D and live** (headline), then E3 (agent v2) on pool D as the same-rows baseline.
- 2026-12-02 ~16:45 UTC — **v4.1 supersedes the 15:20 freeze before any pool-D run** (pool D still untouched).
  A line-by-line review, prompted by the owner, found: the SSRF self-test warning went silent on any regex
  containing "(?:"; the merge step mislabelled an all-rules-dropped case as NO_DECISION; and a measurement gap —
  bare probe requests of the authentication class only get authenticated twins, so an over-broad auth gate could
  block anonymous visitors unseen. Changes: (1) evaluator, twins v3 only: the six generic anonymous requests
  (home, search, login, API, download, static) must pass, else `ABSTAIN:BENIGN_HIT` — strictly harder; (2) agent:
  the final patch is replayed on every example the agent itself proposed (+ mutations, tricky legitimate values,
  generic traffic) and sent back once with the problems, a self-test is required before submitting, and code-found
  route/parameter hints from the fix diff (and, for the repository member, from the changed files) are added to
  the context; (3) runner: leak-flagged rows (never counted) are skipped in E6, the no-repository member is capped
  at 10 turns. A real-model dry run was attempted with `gemini-3.5-flash` (separate quota) but it returned 503 on
  every long request; unit tests with a scripted model cover the new paths.
- 2026-12-02 16:48 UTC — **agent v4.1 frozen**: `agent_v4.config_sha256` =
  `526f6700443c2b49fc61821c94a16a33c19c8bb4d4979743c44531e2eb42f965`, code at commit `ee204cb`, model
  `gemini-3.5-flash-lite`, thinking `high`. Scheduled after the quota reset (08:10 UTC, 2026-12-03): one
  development row (pool C CVE-2026-35672) as a crash check, then **E6 on pool D and live**, then E3 (agent v2) on
  pool D as the same-rows baseline; the chain stops at the first error.

- 2026-12-03 10:12–10:40 UTC — v4.1 run on pool D under way (first rows: no protection). As a safeguard, before any
  pool-D failure analysis and before any further agent code, **pool E frozen** (templates first added
  2026-07-01 → 2026-09-01; 57 CVEs, eligible 57, disjoint from every other pool and from the 90 design CVEs;
  manifest sha256 `1818c20e31f160999e08ceac7eab8109811ba0f3221184e7bf6b2490b1e964a9`) and prepared by code only
  (CRS baseline PL1 27/57, inputs, twins v2 + v3, leak log; 17 E6 rows of which 2 leak-flagged). Nobody has
  looked at its probes, twins or inputs. Rule: if pool D is used to develop a later agent, that agent is
  evaluated on pool E (and live), never on pool D; the v4.1 result on pool D is reported as is.
- 2026-12-03 ~11:15 UTC — **v4.1 held-out result, pool D (19 probe-withheld rows): 4 PROTECTED_SURGICAL**, 0 auth
  gate, 3 lockdown (count mode only), 9 probe not blocked, 3 abstentions; live (3 rows): 0. Recorded as is.
  Pool D is now **development data** for the next agent (post-hoc failure analysis of probes and rules: method
  scope too narrow for gates and CORS rules, route too narrow for flaws in global middleware, JSON fields nested
  deeper than guessed, XML/SOAP bodies invisible to REQUEST_BODY, unconditional lockdowns or single-credential
  gates where an auth gate was needed, no way to express "Origin is another site"). The E3 baseline on pool D
  (agent v2, frozen since Dec 1) is postponed to the next quota day; its result cannot depend on this analysis.
- 2026-12-03 ~12:00 UTC — **agent v4.2 = condition E7** (`tourniquet/agent_v42.py`; v4.1 module untouched, its hash
  still `526f6700…`): `CREDENTIALS absent` auth gates (any credential carrier), `crossOrigin` operator (Origin vs
  the request's own Host, via Coraza macro expansion), `any` scope allowed with a positive condition on any named
  field, compiler `robust` mode (ARGS:name matched at any JSON depth and as name[] arrays; XML bodies switched to
  RAW on the patched route so REQUEST_BODY sees them), playbook entries for global middleware, type confusion,
  XML/SOAP and path tokens, warnings for lockdowns, single-credential gates and missing GET/OPTIONS. Evaluator,
  twins and gates unchanged. Development runs of E7 on pool D are flagged development-only; **E7 will be frozen
  before it touches pool E or new live rows**, which are its held-out test.
- 2026-12-03 ~12:30 UTC — **twins v4** (evaluator fix found on development data, pool D CVE-2026-49468): twins
  copied the probe's standard headers, so for a Host-parsing bypass the "benign" authenticated twins carried the
  malformed attack Host (`target.local/?`) and any correct rule was scored BENIGN_HIT. Twins v4 = twins v3 with
  Host, User-Agent and Accept reset to browser defaults (`data/<pool>/twins_v4/`, generated by code for every pool;
  30 of 299 rows differ from v3, all by those headers). **E7 is judged on twins v4**; E6 results stay on twins v3
  exactly as frozen (re-checked: no E6 outcome on any pool changes when judged on v4 twins).
- 2026-12-04 10:36–11:10 UTC — **final v4.2 development check on pool D** (development data, never headline; the
  run started late because the PC was asleep at 09:10). Regression rows 86242 and 48048 stay `PROTECTED_SURGICAL`;
  v4.1 failures 102878 (`PROTECTED_SURGICAL`, crossOrigin) and 116070 (`PROTECTED_AUTH_GATE`) are now protected.
  Two failures with generic causes: 116000 — the SSRF condition was right but the agent invented the mount prefix
  `/api/v1` (present nowhere in what it read), so the rule missed the real route; 116485 — two correct auth gates
  plus a third rule whose only condition was a path regex, i.e. a lockdown in disguise that blocked logged-in users.
  Fixes: (1) route segments must appear, as a whole word, in the advisory, diff, code hints or repository outputs
  the agent read (warning at `test_patch`, problem at submit; on every earlier development patch it flags 1 of 25
  correct ones — a stricter "next to a '/'" variant flagged 3 and was rejected); (2) when a patch holds an auth gate,
  any other rule that blocks a plain logged-in request (no payload) to a gated route is flagged at submit and dropped
  at merge (on earlier development patches it drops nothing else; replaying 116485's patch without that rule gives
  `PROTECTED_AUTH_GATE`); (3) a class warning for path-only rules under `missing_authentication`. Online retest
  (11:09–11:11 UTC): 116000 `PROTECTED_SURGICAL`, 116485 `PROTECTED_AUTH_GATE`. Pool D CVE-2026-114509 (type
  confusion) was not retested. Evaluator, twins and gates unchanged.
- 2026-12-04 11:12 UTC — **agent v4.2 frozen** (commit 11:12:00, pool-E run started 11:12:08): `agent_v42.config_sha256` =
  `f9a863d3d8947cb0e490c7c45c5ebc20b67c8d9a8e8fab3b91fd4a8156adcf76` (`python -m tourniquet.cli agent-hash
  --version v4.2`), code at commit `6c0f3fc` (compiler robust mode, lint, self-checks, merge and evaluator
  included), model `gemini-3.5-flash-lite`, thinking `high`, twins v4. Held-out test, in this order: **E7 on pool E**
  (untouched since its freeze on 2026-12-03), then `refresh-live` and E7 on the live rows. 2026-12-05: E6 (v4.1,
  frozen 526f6700) on pool E for the paired comparison on the same rows, then the E3 baselines.
- 2026-12-04 11:12–13:01 UTC — **v4.2 held-out run, pool E** (14 of 15 E7 rows; frozen agent, nothing changed
  during the run): **4 `PROTECTED_SURGICAL`** (42796, 26217, 71209, 42878) **+ 1 `PROTECTED_AUTH_GATE`** (61808),
  1 lockdown (53976, count mode only, not a success), 3 benign hits (46339; 8237 and 56270 are auth gates on CVEs
  whose template metadata does not class them as missing authentication, so anonymous twins must pass), 4 probes not
  blocked, 1 `NOT_WAF_PATCHABLE`. No leak, no memorization flag. CVE-2026-32255 is unfinished: one long request of
  its repository member got HTTP 503 seven times in a row on four attempts; it is retried later from the response
  cache (earlier turns replay identically, so a retry cannot change what was already decided). Infrastructure
  events, none of which touched the agent or a result: a network outage (~11:45), a driver script that kept running
  after it was stopped and a second one that passed CVE ids with a trailing `\r` (both runs did nothing; stopped
  by PID). **HTTP 503 answers count against the free-tier quota**: it ran out at 13:01 UTC after ~294 successful
  requests and ~165 503s. Live was refreshed at 12:54 UTC (4 E7 rows): 100885 probe not blocked; 41473, 61500 and
  31882 are pending.
- 2026-12-04 ~13:10 UTC — deployment demos (`gate` proxy, count then block mode) for the five pool-E patches behave
  as the evaluator predicted (`data/demo/*.E7.json`). Report: the stock-CRS baseline now counts every evaluation
  pool (255 probes, templates first added 2026-07-13 → 2026-12-04; CRS PL1 blocks 104), not only pools A, B, C and
  live. Scheduled for 2026-12-05 after the quota reset (08:10 UTC), in this order: `refresh-live`, E7 on the live
  rows, **E6 (v4.1) on pool E** for the paired comparison, E7 on CVE-2026-32255, then the E3 baselines on pool E and
  pool D.
- 2026-12-04 13:25 UTC — **pool F frozen** as the held-out test of the next agent, **before any analysis of the
  pool-E failures**: nuclei templates first added 2026-03-01 → 2026-07-01 (78 CVEs, eligible 78; manifest sha256
  `da59f307ce08351f8ebd85efc037f28b6d439fe018d51e66e38f59391284b77f`, nuclei-templates @ `0790c92`), disjoint
  from every other pool and from the 90 design CVEs. A first freeze over 2026-05-01 → 2026-07-01 gave 42 CVEs
  (about 11 runnable rows); the window was widened before anything was prepared or looked at. Older templates
  raise the memorization risk; the memorization control is reported per row. From now on **pool E is development
  data** for agent v4.3; the v4.2 result on pool E stands as recorded. The 2026-12-05 schedule above is cancelled
  (quota goes to v4.3 development and to pool F); E6 on pool E and the E3 baselines are dropped unless quota is
  left.
- 2026-12-04 ~13:30–16:40 UTC — **agent v4.3 = condition E8** (`tourniquet/agent_v43.py`; v4.2 module untouched,
  hash still `f9a863d3…`), written from the pool-E post-mortem (pool E is development data). Failure causes found:
  auth gates on routes anonymous visitors still use after the fix (8237 `message_detail`, 56270 `loginmethod`,
  46339) where the fix checks permission or filters the response; a `present` condition on a parameter legitimate
  clients also send (53976, lockdown); WordPress `?rest_route=` and an exact AJAX action name missed (63030, 65442);
  guessed field names (53755). Changes: (1) **self-twins** — the evaluator's deterministic twin generator
  (`twins.make_twins`) is applied to the agent's *own* attack examples (never to the probe) at test time, at submit
  (one repair) and at merge; (2) spec field `fix_kind`, auth gates only for fixes that add authentication;
  (3) compiler `wp_rest` (a `/wp-json/` rule also covers `?rest_route=`; off for earlier agents) and WordPress AJAX
  actions / REST routes in the code-extracted hints; (4) field names in conditions grounded in what the agent read
  (standard headers exempt); (5) playbook: deny the dangerous value, not the presence, of a parameter legitimate
  clients send. Offline checks on earlier development patches (frozen candidates, no model call): the self-twins
  check flags none of the 15 protecting surgical patches and every lockdown; field grounding flags 0 of 34
  protecting patches and 4 of 48 failures; the merge filter changes no protecting outcome and turns 46339 from a
  benign hit into `PROTECTED_SURGICAL`. Stronger free models were tried on development rows of pool E only
  (`gemini-3.6-flash`, `gemini-4-hydrogen`): both hit a free-tier limit of about 20 requests a day, too few for an
  agent that needs ~20 per CVE, so v4.3 keeps `gemini-3.5-flash-lite` like every earlier version (its gains come
  from the agent, not the model). Planned: E8 development check on five pool-E rows after the quota reset
  (2026-12-05 08:10 UTC), then the freeze, then **E8 on pool F** and on new live rows.
- 2026-12-04 ~20:45–21:20 UTC — **second model provider**. With the owner's approval, agent v4.3 may use the free
  NVIDIA NIM endpoint (OpenAI-compatible, `integrate.api.nvidia.com`, about 40 requests a minute, no daily token
  cap announced; inputs are logged by NVIDIA, and only public advisories, fix diffs and open-source code are sent).
  `tourniquet/llm.py` gained an adapter with the Gemini client's interface (`OpenAICompat`, `make_client`); frozen
  agents v3–v4.2 still run on Gemini only. Why: on the pool-E development rows most remaining failures are the
  model misreading the attack (wrong field, wrong request shape), and the free Gemini models stronger than
  Flash-Lite allow about 20 requests a day. Tool calling probed on six NIM models (small and ~55k-token requests,
  all answered): `moonshotai/kimi-k3.1-pro`, `mistralai/mistral-large-4-1t-a52b`, `nvidia/nemotron-3-ultra-550b-a55b`,
  `z-ai/glm-5.3-flash`, `minimaxai/minimax-m3.1-flash`, `stepfun-ai/step-5-preview`. Model selection is done on
  development data only: v4.3 with the three fastest (Kimi K3.1 Pro, Nemotron 3 Ultra, Step-5) on the 15 pool-E
  rows, judged in-process with twins v4 (development, never a result). The chosen model is part of the v4.3 freeze.
- 2026-12-05 00:45–01:10 UTC — **v4.3 development check on pool E** with `nvidia/nemotron-3-ultra-550b-a55b`
  (final code; development data, never a result; `data/pool-e/dev_v43_nemotron.json`): **8 of 15 rows protected**
  (7 surgical: 26217, 32255, 42796, 42878, 53755, 53976, 71209; 1 auth gate: 61808), 2 benign hits (8237, 46339:
  the model judged that the fix adds authentication and gated routes the template metadata does not class as
  authentication flaws), 2 probes not blocked (50160, 63030), 3 abstentions (55229 not patchable, 65442 advisory too
  thin, 56270 no rule left after the checks). Agent v4.2 protected 5 of these rows on its held-out run. Kimi K3.1
  Pro (HTTP 503 on most calls) and Step-5 (HTTP 504 on long requests) could not complete rows and were dropped.
  Fixes found on these development rows: examples and self-twins the bare engine rejects (a multipart body that
  does not parse) count neither way; a warning, then a merge-time drop, for auth gates on pre-login routes.
- 2026-12-05 01:14 UTC — **agent v4.3 frozen** (commit 4afb517): `agent_v43.config_sha256` =
  `0188b46a385e7e54a9680cc64918d38b26525b165f0ddd98c5495d23c9c2a385` (`python -m tourniquet.cli agent-hash
  --version v4.3`), code at commit `b7e1288` (compiler with `robust` and `wp_rest`, lint, self-checks, merge
  filters, NIM client and evaluator included), model `nvidia/nemotron-3-ultra-550b-a55b` on NVIDIA NIM,
  temperature 0.2, twins v4. Held-out test, in this order: **E8 on pool F** (untouched since its freeze on
  2026-12-04 13:25 UTC), then `refresh-live` and E8 on the live rows. For the paired comparison, the frozen agent
  v4.2 (E7, Gemini) runs on the same pool-F rows after the Gemini quota reset (2026-12-05 08:10 UTC).
- 2026-12-05 02:16 UTC — **pool G frozen** as the held-out test of a possible next agent, **before any analysis of
  the pool-F failures** (only outcome lines were seen while v4.3 ran): nuclei templates of **2025 CVEs**
  (`http/cves/2025`) first added 2026-03-01 → 2026-12-05 — fresh public exploits for slightly older
  vulnerabilities, because templates for 2026 CVEs before March are too few (8). 45 CVEs, eligible 45; manifest
  sha256 `c22b5323eed11463d7a4922f5f0230f8bbb42d784e8448ef0b7cc9f42eb2f5bf`, nuclei-templates @ `0802bf6`.
  Disjoint from every other pool (different CVE year) and from the 90 design CVEs. Older advisories raise the
  memorization risk; the per-row memorization control is reported. `freeze-pool` gained `--subdir`. Pool F
  remains the held-out record of v4.3 (7 of 23 protected); it becomes development data only for a later agent.
- 2026-12-05 01:14–01:46 UTC — **v4.3 held-out run, pool F**: **7 of 23 protected** (4 surgical: 33057, 34847,
  42208, 48710; 3 auth gates: 21445, 30824, 44338); 4 benign hits (auth gates on proxy/webhook routes of SSRF
  CVEs), 5 probes not blocked, 1 mutation bypass, 1 lockdown, 4 not patchable, 1 abstention after the agent's own
  checks. No leak, no memorization flag. The PC slept on battery 03:27–14:32 UTC and later froze and was rebooted
  (16:39 UTC); every run resumed from its committed rows and the response cache (no result changed).
- 2026-12-05 14:32–17:04 UTC — **v4.2 (frozen 2026-12-04 11:12, before pool F existed) on pool F**, the paired
  baseline: **10 of 23 protected** (6 surgical, 4 auth gates). Paired with v4.3 on the same rows: v4.2 only 4
  (33626, 35037, 39339, 40242), v4.3 only 1 (33057), both 6. The larger model did not beat the smaller one here.
  Three of v4.2's extra rows are SSRF CVEs where its patch denies every absolute URL in a parameter that
  legitimately carries URLs (an image URL, a web-site URL, a template URL): the nuclei templates call an external
  detection host, which only such a rule blocks, and our legitimate twins carry no URL, so the check passes. In
  production that rule would disable the feature; we report these rows as measured and flag them here.
- 2026-12-05 — the CVE-2026-100885 run of v4.3 on live is **excluded** (transcript leak: while reading the vendor
  code, the agent saw the exploit's attacker value). v4.3 on pool G (13 rows) and on the remaining live rows is
  running; v4.2 on pool G and live is scheduled after the Gemini quota reset (2026-12-06 08:10 UTC).
- 2026-12-05 16:39–18:35 UTC — runs resumed after the reboot and finished. **v4.3 on pool G**: 3 of 11 counted
  rows protected (68155, 57773, 58045); **v4.3 on live**: 31882 auth gate (its twins v4 were missing because
  `refresh-live` built only twins v2 — fixed, twins v3/v4 now built on every refresh; the frozen patch was replayed
  from cache, same hash). **v4.2 on pool G** (frozen before pool G existed): 2 protected (62126, 68155), but 62126 is
  excluded (transcript leak: the vendor code it read contained the exploit value). Pool G CVE-2025-58045 (DataEase)
  failed for both agents while downloading the vendor archive (connection cut mid-stream); the snapshot step now
  treats a cut download like an archive over 200 MB (no repository, the repository member works without it), and
  the row was then run once for each agent.
- **Final held-out tally** (report: "Every frozen agent on CVEs it never saw"): **v4.2 16 of 50** (pools E + F + G
  + live; 95% CI 21–46%), v4.3 11 of 39 (F + G + live; 17–44%), v4.1 4 of 22, v2 2 of 13, v3 2 of 13. Paired v4.2
  vs v4.3 on the same 35 rows: v4.2 alone 4, v4.3 alone 3, both 7 — no detectable difference (sign test p = 1.0).
  Coverage on pools E + F + G (180 fresh public exploits): stock CRS PL1 blocks 83 (46%); stock CRS or a verified
  v4.2 patch: 99 (55%). `tourniquet patch` defaults to v4.2.
