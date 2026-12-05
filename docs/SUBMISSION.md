# Devpost submission

**Name:** Tourniquet

**Tagline (≤ 200 chars):** A CVE drops; the fix is weeks away. Tourniquet's AI agent writes the WAF patch now, attacks it in a
real WAF engine, and ships it only if legitimate traffic still gets through.

**Links:** live site (GitHub Pages) · public repository · 3-minute video.

---

## Inspiration

When a CVE is published, the vendor fix often takes days or weeks to reach production, and attackers start scanning
within hours. Virtual patching — a WAF rule that blocks the attack in the meantime — is the standard stopgap. It is
slow to write well, and stock rule sets miss most fresh attacks: on 135 public exploit templates published for fresh
CVEs (March–August 2026), stock OWASP CRS v4 blocked 62.

An AI can write WAF rules in seconds. Shipping one is the hard part: a rule that blocks the attack but also blocks
your customers is an outage. Tourniquet is built around that problem: the AI proposes, a real WAF engine decides.

## What it does

```
python -m tourniquet.cli patch CVE-2026-XXXXX
```

1. **Reads** the public advisory (GitHub Security Advisories, NVD), the vendor's fix diff and, read-only, the vendor
   code at the fix commit.
2. **Writes a security spec**: an agent (Gemini function calling) states the vulnerable capability, the invariant the
   fix enforces, the attacker inputs, the HTTP methods, where the input lives and the scope. Then it derives 1–3
   rules from that spec. A two-member ensemble (with and without the vendor code) proposes; the union is filtered.
3. **Compiles deterministically.** The model fills a small constrained rule IR (scope, conditions, operators such as
   "no credential of any kind is present" or "Origin names another site"); code lints it and compiles it to SecLang.
   The model never writes SecLang.
4. **Attacks its own patch** in Coraza + OWASP CRS v4: every attack the agent imagined plus 8 evasion mutations of
   each must be blocked; its legitimate requests, tricky legitimate values (`D'Angelo`, `naïve résumé`, e-mails,
   sentences with "select … from") and generic anonymous traffic must pass. Any failure goes back to the agent once.
5. **Ships a count-mode patch and a block-mode patch** for `gate` (our Coraza + CRS reverse proxy with hot reload) or
   any Coraza / ModSecurity v3 deployment, with a report: each rule in plain English, the spec, the verification and
   the hashes. Count mode first (log only), then block mode, without a restart.

When the patch cannot be made safe, Tourniquet ships nothing and says why: not patchable at the HTTP layer, advisory
too thin, or a failed verification.

## Does it work? Proof on CVEs it never saw

Before each batch the agent is **frozen** (configuration hash and code commit recorded and committed). A **separate
evaluator** then replays the public **nuclei exploit template** for each CVE — which the agent never saw — plus 8
evasion mutations and frozen legitimate requests to the same endpoint (anonymous and authenticated). Only Coraza
decides. Batches are frozen by date, before any agent that is evaluated on them was written.

| | |
|---|---|
| Fresh exploits (135 templates) blocked by stock OWASP CRS v4 (PL1) | 62 (46%) |
| **… blocked by stock CRS or protected by a verified Tourniquet patch** | **77 (57%)** |
| **Agent v4.2**, CVEs that CRS misses, never seen (4 batches) | **⟦v42⟧** |
| Agent v4.3 (Nemotron 3 Ultra 550B on NVIDIA's free endpoint), same protocol | ⟦v43⟧ |
| Agent v4.1 · agents v2 / v3 (earlier batches) | 4 of 22 · 2 of 13 / 2 of 13 |
| No-model heuristic | 0 |
| Patches replayed through the real proxy | count mode: everything 200 and logged; block mode: exploit + mutations 403, legitimate 200 |

"Protected" means the frozen patch blocks the hidden exploit and its evasion variants and lets every frozen
legitimate request through, under pinned Coraza and CRS versions. It does not prove the vulnerability is fixed.

## How we built it

- **Agent:** Gemini function calling (free tier, `gemini-3.5-flash-lite`). Spec-first playbook for the classes stock
  rules miss: missing authentication (gate on "no credential of any kind"), cross-origin abuse (`crossOrigin`
  operator comparing Origin with the request's own Host), SSRF, path traversal, type confusion, XML/SOAP bodies,
  flaws in global middleware. Self-tests with its own attacks, their mutations and legitimate traffic; a submit-time
  replay of the final patch; route segments checked against what it read.
- **Rule IR and compiler:** Pydantic-validated IR, lint, deterministic SecLang (fields matched at any JSON depth, raw
  XML on the patched route, transformations against evasion) and a plain-English explanation.
- **Judge and gate:** Go services embedding Coraza v3.8.1 + OWASP CRS v4.25.0; `gate` is a reverse proxy with
  hot-reloaded patches and a JSON hit log.
- **Evaluation harness:** nuclei templates rendered deterministically into HTTP requests; advisories and diffs scrubbed
  of proof-of-concept sections; a leak check flags any exploit value the agent saw (such rows are excluded);
  legitimate "twin" requests generated by code before any rule exists; batches frozen by date with SHA-256 manifests.
- **Site:** static page reading committed JSON, no backend, no model call.

## Challenges

- **Real WAF semantics bite.** A negated test on a missing header never fires; Coraza leaves `REQUEST_BODY` empty for
  JSON and parses XML elsewhere; JSON field names get prefixes. Each became a compiler feature or a lint rule.
- **Most fresh CVEs are logic flaws, not signatures.** Early agents declared authorization flaws "unpatchable". The
  fix was a spec-first playbook and new IR primitives, not a bigger prompt.
- **A bigger model was not the answer.** We switched to a 550B model (Nemotron 3 Ultra, free on NVIDIA NIM) and
  froze it as v4.3. On the same 23 unseen CVEs it protected 7 where the small Gemini agent protected 10: it reached
  for authentication gates where an input rule was needed.
- **Keeping ourselves honest.** Each version was developed on CVEs it would never be scored on, then frozen. We
  disclose our own bugs and the limits of our measurement, e.g. SSRF templates call an external host, so a patch
  that denies every URL passes our check while a production-grade "deny internal destinations" patch does not.
- **Free tier and a laptop:** 500 requests a day, a PC that slept on battery, a reboot — every run is resumable from
  committed rows and a response cache.

## Accomplishments

- On fresh CVEs it had never seen, the frozen agent turned the advisory into a verified, deployable WAF patch for
  ⟦v42short⟧ of the exploits stock CRS misses — and raised CRS coverage from 46% to 57% on 135 fresh exploits.
- Every number is regenerated from committed files; every protocol change is dated.
- Patches behave in a real proxy exactly as the evaluator predicted.

## What we learned

A deterministic judge is what makes an unreliable generator usable. Progress came from understanding *why* patches
failed (wrong scope, missing methods, invented route prefixes, gates where input rules were needed) and giving the
agent the right primitives and checks — not from a bigger model.

## What's next

Run on every CVE as it is published and open a pull request with the count-mode patch; learn from production hit logs
before switching to block mode; give legitimate URL parameters URL-shaped test values; packages for Caddy and Envoy.

**Built with:** Go, Coraza, OWASP CRS, Python, Pydantic, httpx, Gemini API, NVIDIA NIM, nuclei-templates, GitHub
Actions, GitHub Pages.

*Not affiliated with OWASP, Coraza, ProjectDiscovery, NVIDIA or Google.*
