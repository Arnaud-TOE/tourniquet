# The demo video — record it from the film page

The video is a page that plays itself: `site/film/` (2:53, 1920×1080, 10 scenes). Animation, music, sound effects and
subtitles are all generated in the browser. Every number on screen is computed when the page loads, from the same files
as the site: `data/example/report.json`, `block.conf`, `gate-demo.json` (recorded gate traffic) and the ledgers
(`docs/RESULTS.md` gives the same numbers).

## 1. Open it

Locally, from the repository root:

```
.venv/Scripts/python.exe -m http.server 8765 --bind 127.0.0.1 --directory site
```

then open <http://127.0.0.1:8765/film/> in Chrome or Edge. Once GitHub Pages is on, the same page is at
`https://<user>.github.io/<repo>/film/`, and the closing scene shows the site and code addresses by itself.

Optional URL parameters:

| Parameter | Effect |
|---|---|
| `?site=…&repo=…` | addresses shown in the closing scene when the page is not served from github.io |
| `?by=…&org=…` | byline in the closing scene |
| `?nosubs` | start with subtitles off |
| `?at=95` | show one still frame at 95 s (thumbnail, poster); controls hidden |

Keys: <kbd>Space</kbd> play/pause · <kbd>←</kbd>/<kbd>→</kbd> previous/next scene · <kbd>F</kbd> fullscreen ·
<kbd>S</kbd> subtitles · <kbd>M</kbd> sound · <kbd>H</kbd> hide the controls · <kbd>R</kbd> restart.

## 2. Record it — pick one

**A. With your voice (recommended).** Click **● Record WebM with my microphone**. Chrome asks what to share: choose
**this tab**, then allow the microphone. After a 3-2-1 countdown the film plays from the start; read each subtitle as it
appears. At the end the browser downloads `tourniquet-film.webm` (VP9 + Opus, 16 Mbit/s) with the music, the effects and
your voice mixed in. Use a headset so the music is not picked up twice.

**B. Music and subtitles only.** Click **● Record WebM (music only)**. Same steps, no microphone. The subtitles carry the story,
which also suits judges who watch with the sound off.

**C. Rehearsal voice.** Tick **robot voice (rehearsal)** on the start screen (the browser's built-in speech voice reads the subtitles), press
<kbd>F</kbd>, then record the screen with Xbox Game Bar (<kbd>Win</kbd>+<kbd>Alt</kbd>+<kbd>R</kbd> to start and stop),
which captures system sound. Good for a draft; a human voice sounds better.

Before recording: close other tabs and notifications, set the window to 1920×1080 or go fullscreen, and do not show the
`.env` file, the browser's account menu or any personal information.

## 3. Publish it

Upload the file to YouTube as **unlisted** (YouTube accepts WebM), check it plays in a private window, and paste the
link into Devpost. For the thumbnail, open `film/?at=30` (logo) or `film/?at=120` (proof) and take a screenshot.

## Narration (= subtitles)

| Time | Scene | Narration |
|---|---|---|
| 0:00 | Cold open | A CVE is published. The exploit is already public. The vendor fix is still days — often weeks — from production. |
| 0:12 | 01 · The gap | We replayed 180 fresh public exploits through the standard open-source WAF rules, OWASP CRS. They blocked 46 percent. The rest got straight through. |
| 0:26 | Logo | This is Tourniquet. An AI agent writes the virtual patch now — and a real WAF engine decides if it ships. |
| 0:36 | 02 · One command | One command. The agent reads the advisory, the fix and the vendor code. It writes a security spec first: what the attacker sends, where, and on which methods. It never writes WAF syntax. It fills a typed rule format; our compiler writes the rule. Then it attacks its own patch in Coraza: 48 attacks and 316 evasions — all blocked. 406 legitimate requests — apostrophes, accents, e-mails — all pass. |
| 1:10 | 03 · Architecture | The model only proposes. Deterministic code compiles. A real WAF judges. A failed check goes back to the agent once. If it still isn't safe, nothing ships. |
| 1:28 | 04 · Live replay | It ships like a real patch. Count mode first: nothing is blocked, every hit is logged. Then flip to block mode. Hot reload, no restart. The exploit and its evasions get 403. Every legitimate user still gets 200. |
| 1:52 | 05 · The proof | But does it work on CVEs it has never seen? We froze the agent before each batch. A separate process replayed the public exploit — which the agent never saw. On 50 fresh CVEs that stock rules miss, it protected 16. Together with CRS, coverage of fresh exploits went from 46 to 55 percent. |
| 2:20 | 06 · A surprise | And a surprise: a 550-billion-parameter model did not beat our small free one. The system around the model is what works. |
| 2:32 | 07 · Limits | We publish the limits too. A stopgap, not a fix. Generated test traffic. Small samples, wide intervals. |
| 2:44 | Close | Tourniquet. The AI proposes. The WAF decides. |

Where the numbers come from: CVE-2026-34847 run report (48 attacks, 316 mutations, 406 legitimate requests); recorded
gate traffic `data/demo/CVE-2026-34847.E8.json` (count then block); pools E+F+G (CRS 83/180 = 46%, with v4.2 99/180 = 55%);
held-out v4.2 16/50, Wilson 95% interval 21–46%; v4.2 vs v4.3 (Nemotron 3 Ultra, 550B) on the same 35 rows, p = 1.0.
