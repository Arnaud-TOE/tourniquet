# Video script — 3 minutes (target 2:50)

Screen recording + voice-over. Every number on screen comes from `docs/RESULTS.md`; ⟦…⟧ are filled once the v4.2
held-out run is finished.

| Time | Screen | Voice-over |
|---|---|---|
| 0:00–0:15 | Site hero | "A CVE is published. The vendor fix will take days or weeks to reach production; attackers scan within hours. Stock WAF rules? On 253 fresh exploit templates, OWASP CRS blocked 104." |
| 0:15–0:55 | Terminal: `tourniquet patch ⟦CVE⟧` (cached run), then `patches/⟦CVE⟧/report.json` | "One command. The agent reads the advisory, the fix diff and the vendor code. It writes a security spec — what the attacker sends, on which methods, where — and derives the rules. Code compiles them; the model never writes WAF syntax. Then it attacks its own patch in a real WAF engine: its attacks, eight evasions of each, and legitimate traffic with apostrophes, accents, e-mails. Everything passes, so it writes a count-mode and a block-mode patch." |
| 0:55–1:25 | Terminal: `make demo` — count mode, then block mode | "It ships like a real patch. Our gate proxy runs Coraza and CRS in front of the app. Count mode: nothing blocked, every hit logged. Flip to block mode, hot reload, no restart: attacks get 403, legitimate users still get 200." |
| 1:25–1:50 | Site: a row with "blocked a legitimate request" → detail | "And when the patch is not safe, nothing ships. Here, a draft also blocked a legitimate request to the same page. Rejected. Across every version, ⟦n⟧ flawed AI drafts were stopped this way, and not one patch that blocks legitimate traffic was shipped." |
| 1:50–2:30 | Site KPIs, then pool E ledger rows | "Does it work on CVEs it has never seen? We freeze the agent, then a separate process replays the public exploit, which the agent never saw. On ⟦n⟧ held-out CVEs that stock rules miss, version 4.2 protects ⟦x⟧, up from 4 of 22 for version 4.1: authentication gates, cross-origin abuse, SSRF. The rest are reported as they are." |
| 2:30–2:50 | Repository: `docs/EVALUATION.md`, `report` command | "Every version, freeze and bug is dated; one command rebuilds every number. The AI proposes. The WAF decides. When in doubt, nothing ships." |

**Recording checklist**
- Close every other window; browser zoom 110%; terminal font ≥ 16 pt.
- Run `make demo` and the cached `tourniquet patch` once before recording (warm caches), then on camera.
- Do not show the `.env` file, the browser's account menu or any personal information.
- Upload as unlisted (YouTube) and paste the link in Devpost; check it plays in a private window.
