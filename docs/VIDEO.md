# Video script — 3 minutes (target 2:50)

Screen recording + voice-over. Every number on screen comes from `docs/RESULTS.md`.

| Time | Screen | Voice-over |
|---|---|---|
| 0:00–0:15 | Site hero | "A CVE is published. The vendor fix will take days or weeks to reach production; attackers scan within hours. Stock WAF rules? On 135 fresh public exploits, OWASP CRS blocked 46 percent." |
| 0:15–0:55 | Terminal: `python -m tourniquet.cli patch CVE-2026-34847` (pre-recorded run), then `patches/CVE-2026-34847/report.json` and the `.count.conf` | "One command. The agent reads the advisory, the fix diff and the vendor code. It writes a security spec — what the attacker sends, on which methods, where — and derives the rules. Code compiles them; the model never writes WAF syntax. Then it attacks its own patch in a real WAF engine: its attacks, eight evasions of each, and legitimate traffic with apostrophes, accents, e-mails. Everything passes, so it writes a count-mode and a block-mode patch." |
| 0:55–1:25 | Terminal: `make demo` — count mode, then block mode | "It ships like a real patch. Our gate proxy runs Coraza and CRS in front of the app. Count mode: nothing blocked, every hit logged. Flip to block mode, hot reload, no restart: the exploit and its evasions get 403, legitimate users still get 200." |
| 1:25–1:50 | Site: pool F ledger, a row "blocked benign twin" → detail | "And when the patch is not safe, it does not count. Here a draft also blocked a legitimate request to the same page: rejected. Count mode is there for the cases our test traffic cannot foresee." |
| 1:50–2:30 | Site KPIs, then the "Every frozen agent" table in RESULTS.md | "Does it work on CVEs it has never seen? We freeze the agent, then a separate process replays the public exploit, which the agent never saw. On ⟦n⟧ fresh CVEs that stock rules miss, it protects ⟦x⟧. Together with CRS, coverage of fresh exploits goes from 46 to 57 percent. And a surprise: a 550-billion-parameter model did not beat our small free model. The system around the model is what works." |
| 2:30–2:50 | Repository: `docs/EVALUATION.md`, `report` command | "Every version, freeze, bug and limit is dated; one command rebuilds every number. The AI proposes. The WAF decides. When in doubt, nothing ships." |

**Recording checklist**
- Close every other window; browser zoom 110%; terminal font ≥ 16 pt.
- Run `make demo` and the `tourniquet patch` command once before recording (warm caches), then on camera.
- Do not show the `.env` file, the browser's account menu or any personal information.
- Upload as unlisted (YouTube) and paste the link in Devpost; check it plays in a private window.
