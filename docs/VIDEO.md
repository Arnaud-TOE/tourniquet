# Video script — 3 minutes (target 2:50)

Screen recording + voice-over. Every number on screen comes from `docs/RESULTS.md`.

| Time | Screen | Voice-over |
|---|---|---|
| 0:00–0:15 | Site hero, the line "The AI proposes. The WAF decides." | "A new CVE is public. The vendor fix will take days to reach production. Stock WAF rules? On 120 fresh CVE probes, OWASP CRS blocked 38 percent." |
| 0:15–0:35 | Protocol section, step by step | "Tourniquet asks one question: can an AI write a safe, surgical WAF patch from the advisory and the fix — without ever seeing the attack? The attack is withheld. The rule is hashed. Then a separate evaluator reveals it." |
| 0:35–1:05 | Ledger, pool C, click CVE-2026-39938 → rule text, explanation, Coraza verdicts | "Here, the agent read the Cacti advisory and fix, found the vulnerable parameter, and wrote this rule. Coraza replayed the hidden probe: blocked. Seven mutations: blocked. Nine legitimate requests to the same page — apostrophes, accents, e-mails: all allowed. That is what we call surgical." |
| 1:05–1:45 | Terminal: `make demo` — count mode, then block mode | "And it ships like a real patch. Our gate proxy runs Coraza and CRS in front of the application. Count mode first: nothing is blocked, every hit is logged. Then we flip it to block mode — hot reload, no restart. Attacks get 403. Legitimate traffic still gets 200." |
| 1:45–2:25 | KPIs, then rows with "probe not blocked", "blocked benign twin" | "Now the honest part. On thirteen held-out CVEs, both versions of our agent wrote a surgical patch for two — on different CVEs. Our pre-registered kill test failed, and so did our continuation gate. Even when we let the agent see the attack, it protects four of fifteen — most fresh CVEs are logic flaws, not signatures. We publish all of it. But look at what didn't happen: twenty-two flawed AI drafts — wrong route, a bypass, a false positive — were rejected by the WAF before shipping. Zero false positives shipped." |
| 2:25–2:50 | Repository: `docs/EVALUATION.md` changelog, `docs/RESULTS.md`, `report` command | "Everything is pre-registered, frozen, hashed and reproducible: one command rebuilds every number. The AI proposes. The WAF decides. And when in doubt — nothing ships." |

**Recording checklist**
- Close every other window; browser zoom 110%; terminal font ≥ 16 pt.
- Run `make demo` once before recording (warm caches) and once on camera.
- Do not show the `.env` file, the browser's account menu or any personal information.
- Upload as unlisted (YouTube) and paste the link in Devpost; check it plays in a private window.
