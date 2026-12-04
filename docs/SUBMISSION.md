# Devpost submission — draft

<!-- Numbers marked ⟦…⟧ are filled from docs/RESULTS.md once the v4.2 held-out run (pool E + live) is finished. -->

**Name:** Tourniquet

**Tagline (≤ 200 chars):** A CVE drops; the fix is weeks away. Tourniquet's AI agent writes the WAF patch now, attacks it in a
real WAF engine, and ships it only if legitimate traffic still gets through.

**Links:** live site (GitHub Pages) · public repository · 3-minute video.

---

## Inspiration

When a CVE is published, the vendor fix often takes days or weeks to reach production, and attackers start scanning
within hours. Virtual patching, a WAF rule that blocks the attack in the meantime, is the standard stopgap. It is
slow to write well, and stock rule sets miss most fresh attacks: on 253 public exploit templates for 2026 CVEs, OWASP
CRS v4 (paranoia level 1) blocked 104.

An AI can write WAF rules in seconds. Shipping one is the hard part: a rule that blocks the attack but also blocks
your customers is an outage. Tourniquet is built around that problem: the AI proposes, a real WAF engine decides.

## What it does

```
python -m tourniquet.cli patch CVE-2026-XXXXX
```

1. **Reads** the public advisory (GitHub Security Advisories, NVD), the vendor's fix diff and, read-only, the vendor
   code at the fix commit.
2. **Writes a security spec**: the agent (Gemini, function calling) states the vulnerable capability, the invariant
   the fix enforces, the attacker inputs, the HTTP methods, where the input lives (query, JSON, XML, header…) and
   the scope (one route, several, or global middleware). Then it derives 1–3 rules from that spec.
3. **Compiles deterministically.** The model fills a small constrained rule IR (scope, conditions, operators such as
   "no credential of any kind is present" or "Origin is another site"); code lints it and compiles it to SecLang. The
   model never writes SecLang.
4. **Attacks its own patch** in Coraza + OWASP CRS v4: every attack the agent imagined plus 8 evasion mutations of
   each must be blocked; its legitimate requests, tricky legitimate values (`D'Angelo`, `naïve résumé`, e-mails,
   sentences with "select … from") and generic anonymous traffic must pass. Any failure goes back to the agent once.
5. **Ships a count-mode patch and a block-mode patch** for `gate` (our Coraza + CRS reverse proxy with hot reload) or
   any Coraza / ModSecurity v3 deployment, with a report: each rule in plain English, the spec, the verification and
   the hashes. Count mode first (log only), then block mode, without a restart.

When the patch cannot be made safe, Tourniquet ships nothing and says why: not patchable at the HTTP layer, advisory
too thin, or a failed verification.

## Does it work? Proof on CVEs it never saw

Before each batch the agent is **frozen** (configuration hash recorded and committed). A **separate evaluator**
then replays the public **nuclei exploit template** for each CVE, which the agent never saw, plus 8 evasion mutations,
plus frozen legitimate requests to the same endpoint (anonymous and authenticated). Only Coraza decides.

| | |
|---|---|
| Stock OWASP CRS v4 (PL1) on 2026 CVE exploit templates | 104 / 253 blocked |
| **Agent v4.2**, held-out pool E + live (CVEs CRS misses) | ⟦x / n protected⟧ |
| Agent v4.1, held-out pool D + live | 4 / 22 protected (18%, 95% CI 7–39%) |
| Agents v2 / v3, held-out | 2 / 13 each |
| No-model heuristic (diff → rule) | 0 / 69 |
| Patches shipped that blocked a legitimate request | **0** |
| Flawed AI drafts rejected by the WAF before shipping | ⟦n⟧ |
| Protected patches replayed through the real proxy | count mode: everything 200 and logged; block mode: exploit + mutations 403, legitimate 200 |

"Protected" means: the frozen patch blocks the hidden exploit and its evasion variants and lets every frozen
legitimate request through, under pinned Coraza and CRS versions. It does not prove the vulnerability is fixed.

## How we built it

- **Agent:** Gemini function calling (free tier, `gemini-3.5-flash-lite`, thinking high). A two-member ensemble (with
  and without the vendor code) writes the spec and the rules, self-tests drafts with a `test_patch` tool, and must pass
  a submit-time replay of its final patch. A playbook covers the classes stock rules miss: missing authentication
  (gate on "no credential of any kind"), cross-origin abuse (`crossOrigin` operator comparing Origin with the request's
  own Host), SSRF, path traversal, type confusion, XML/SOAP bodies, flaws in global middleware.
- **Rule IR and compiler:** Pydantic-validated IR, lint, deterministic SecLang with fields matched at any JSON depth,
  raw XML on the patched route, transformations against evasion; a plain-English explanation generated from the IR.
- **Judge and gate:** Go services embedding Coraza v3.8.1 + OWASP CRS v4.25.0; `gate` is a reverse proxy with
  hot-reloaded patches and a JSON hit log.
- **Evaluation harness:** nuclei templates rendered deterministically into HTTP requests; advisories and diffs scrubbed
  of proof-of-concept sections; a leak check flags any exploit value visible to the agent; legitimate "twin" requests
  generated by code before any rule exists; CVE pools frozen by date with SHA-256 manifests.
- **Site:** static page reading committed JSON, no backend, no model call.

## Challenges

- **Real WAF semantics bite.** A negated test on a missing header never fires; Coraza leaves `REQUEST_BODY` empty for
  JSON and parses XML elsewhere; JSON field names get prefixes. Each became a compiler feature or a lint rule, with tests.
- **Most fresh CVEs are logic flaws, not signatures.** Early agents declared authorization flaws "unpatchable". The
  fix was a spec-first playbook and new IR primitives, not a bigger prompt.
- **Keeping ourselves honest.** Each version was developed on CVEs it would never be scored on, then frozen. We found
  and disclosed our own bugs: an evaluator flaw that copied a malformed attack `Host` header into "legitimate"
  requests, and a v4.1 self-check that silently never replayed the final patch.
- **Free tier:** 500 requests a day; one CVE costs about 18. Every evaluation day was planned around the quota.

## Accomplishments

- An agent that turns a fresh advisory into a verified, deployable WAF patch, measured on CVEs it never saw.
- A safety layer that held across every version: ⟦n⟧ flawed drafts rejected, 0 false positives shipped.
- Patches that behave in a real proxy exactly as the evaluator predicted.

## What we learned

A deterministic judge is what makes an unreliable generator usable. Progress came from understanding *why* patches
failed (wrong scope, missing methods, fields nested deeper than guessed, a single credential type checked) and giving
the agent the right primitives, not from showing it more data.

## What's next

Run on every CVE as it is published (the live pool refreshes with one command) and open a pull request with the
count-mode patch; learn from production hit logs before switching to block mode; packages for Caddy and Envoy.

**Built with:** Go, Coraza, OWASP CRS, Python, Pydantic, httpx, Gemini API, nuclei-templates, GitHub Actions,
GitHub Pages.

*Not affiliated with OWASP, Coraza, ProjectDiscovery or Google.*
