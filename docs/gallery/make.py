"""Build the Devpost gallery: one 3:2 card per fact, rendered from HTML with headless Chrome.

    python docs/gallery/make.py

Every number comes from committed files (examples/, data/demo/, the run ledgers) or from docs/RESULTS.md.
"""

from __future__ import annotations

import html
import json
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "gallery"
SRC = OUT / "src"
W, H = 1500, 1000

CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{width:1500px;height:1000px;background:#0f1216;color:#e6edf3;font-family:'Segoe UI',system-ui,sans-serif;
 padding:64px 80px;display:flex;flex-direction:column;overflow:hidden}
.kicker{color:#3fb950;font-weight:600;letter-spacing:.08em;text-transform:uppercase;font-size:22px}
h1{font-size:58px;line-height:1.12;margin:14px 0 10px;font-weight:700}
.sub{color:#9aa7b4;font-size:26px;line-height:1.4;max-width:1300px}
.main{flex:1;display:flex;flex-direction:column;justify-content:center}
.foot{color:#9aa7b4;font-size:20px;border-top:1px solid #26303b;padding-top:16px;display:flex;justify-content:space-between}
.foot b{color:#e6edf3}
.ok{color:#3fb950}.bad{color:#f85149}.warn{color:#d29922}.blue{color:#58a6ff}.muted{color:#9aa7b4}
.panel{background:#161b22;border:1px solid #26303b;border-radius:14px;padding:26px 30px}
.mono{font-family:Consolas,'Cascadia Mono',monospace}
.row{display:flex;gap:28px}
.big{font-size:120px;font-weight:800;line-height:1}
table{border-collapse:collapse;width:100%;font-size:24px}
td,th{padding:12px 14px;border-bottom:1px solid #26303b;text-align:left}
th{color:#9aa7b4;font-weight:600;font-size:20px}
"""


def page(kicker: str, title: str, sub: str, body: str, fact: str) -> str:
    return (f"<!doctype html><html><head><meta charset='utf-8'><style>{CSS}</style></head><body>"
            f"<div class='kicker'>{kicker}</div><h1>{title}</h1><div class='sub'>{sub}</div>"
            f"<div class='main'>{body}</div>"
            f"<div class='foot'><span><b>Tourniquet</b> · the AI proposes, the WAF decides</span><span>{fact}</span>"
            f"</div></body></html>")


def bar(label: str, n: int, d: int, color: str) -> str:
    pct = 100 * n / d
    return (f"<div style='margin:26px 0'><div style='font-size:28px;margin-bottom:10px'>{label}</div>"
            f"<div style='background:#161b22;border:1px solid #26303b;border-radius:10px;height:74px;position:relative'>"
            f"<div style='width:{pct:.1f}%;height:100%;background:{color};border-radius:9px'></div>"
            f"<div style='position:absolute;right:24px;top:12px;font-size:40px;font-weight:700'>{n} / {d}"
            f" <span class='muted' style='font-size:30px'>({pct:.0f}%)</span></div></div></div>")


def cards() -> dict[str, str]:
    ex = json.loads((ROOT / "examples/CVE-2026-34847/report.json").read_text(encoding="utf-8"))
    demo = json.loads((ROOT / "data/demo/CVE-2026-34847.E8.json").read_text(encoding="utf-8"))
    v = ex["verification"]
    spec = ex["spec"][0]
    first_rule = ex["rules"][0] if ex.get("rules") else ex["explanation"].split(" OR ")[0]
    c: dict[str, str] = {}

    c["01-tourniquet"] = page(
        "Zyrelyx Global AI Hackathon", "Tourniquet: verified virtual patches for fresh CVEs",
        "A CVE drops. The vendor fix takes days or weeks to reach production. Tourniquet's AI agent writes the WAF "
        "patch in minutes, attacks it in a real WAF engine, and ships it only if legitimate traffic still gets through.",
        "<div class='row' style='margin-top:30px'>" + "".join(
            f"<div class='panel' style='flex:1'><div class='blue' style='font-size:22px;font-weight:600'>{i}</div>"
            f"<div style='font-size:28px;margin-top:8px;line-height:1.35'>{t}</div></div>"
            for i, t in [("1 · READ", "advisory, fix diff and vendor code"),
                         ("2 · SPEC", "what the attacker sends, where, on which methods"),
                         ("3 · ATTACK", "its own patch in Coraza + OWASP CRS"),
                         ("4 · SHIP", "count mode first, then block mode")]) + "</div>",
        "free models · reproducible · every number from one command")

    c["02-coverage"] = page(
        "Result on CVEs the agent never saw", "Fresh public exploits blocked: 46% → 55%",
        "180 nuclei exploit templates first published March–December 2026. The agent was frozen before it saw any of "
        "them; a separate process replayed each hidden exploit in Coraza.",
        bar("Stock OWASP CRS v4 (paranoia level 1)", 83, 180, "#58a6ff")
        + bar("Stock CRS + Tourniquet's verified patches (agent v4.2)", 99, 180, "#3fb950"),
        "pools E + F + G · docs/RESULTS.md")

    boxes = [("Advisory · fix diff · vendor code", "GHSA, NVD, the fix commit; read-only repository", "#26303b"),
             ("AI agent: security spec → 1–3 rules", "a constrained rule IR, never WAF syntax", "#1f3a5f"),
             ("Deterministic compiler", "IR → SecLang, lint, plain-English explanation", "#26303b"),
             ("Self-attack in Coraza + CRS", "own attacks × 8 evasions · legitimate & tricky values", "#3a2a12"),
             ("Count-mode → block-mode patch", "for the gate proxy or any ModSecurity v3 / Coraza", "#173a26")]
    flow = "".join(
        f"<div class='panel' style='flex:1;background:{bg}'><div style='font-size:26px;font-weight:700'>{t}</div>"
        f"<div class='muted' style='font-size:21px;margin-top:10px;line-height:1.35'>{s}</div></div>"
        + ("<div style='align-self:center;font-size:40px;color:#9aa7b4'>→</div>" if i < len(boxes) - 1 else "")
        for i, (t, s, bg) in enumerate(boxes))
    c["03-pipeline"] = page(
        "How it works", "The model proposes. Code compiles. Coraza decides.",
        "The model fills a small typed rule IR; a deterministic compiler writes the SecLang. Any failure on its own "
        "attacks, their evasions or legitimate traffic goes back to the agent once; otherwise nothing ships.",
        f"<div class='row' style='gap:14px;margin-top:20px'>{flow}</div>"
        "<div class='panel' style='margin-top:26px;font-size:24px'><b class='warn'>Evaluation only:</b> a separate "
        "process replays the public nuclei exploit (hidden from the agent), 8 mutations and frozen legitimate "
        "requests; leaked rows are excluded.</div>",
        "tourniquet/agent_v42.py · rules.py · judge/ (Go)")

    term = (f"$ python -m tourniquet.cli patch CVE-2026-34847\n"
            f"[1/4] fetching the advisory and the fix for CVE-2026-34847\n"
            f"[2/4] agent is writing the patch (advisory + fix diff + vendor code)\n"
            f"[3/4] verifying the patch in Coraza (no exploit needed)\n[4/4] writing the patch\n"
            f"  - {first_rule}\n"
            f"  verified in Coraza:\n"
            f"    attacks blocked            {v['attacks_blocked']}/{v['attacks']}\n"
            f"    evasion mutations blocked  {v['mutations_blocked']}/{v['mutations']}\n"
            f"    legitimate requests passed {v['benign'] - v['benign_blocked']}/{v['benign']}\n"
            f"    tricky legitimate values   {v['tricky_benign'] - v['tricky_benign_blocked']}/{v['tricky_benign']}\n"
            f"  count mode: patches/CVE-2026-34847/CVE-2026-34847.count.conf\n"
            f"  block mode: patches/CVE-2026-34847/CVE-2026-34847.block.conf")
    c["04-one-command"] = page(
        "One command, a real CVE", "Open redirect in Hoppscotch → verified WAF patch",
        "The agent fetched the advisory live, wrote the spec and the rules, and attacked its own patch.",
        f"<pre class='panel mono' style='font-size:21px;line-height:1.5;white-space:pre-wrap;margin-top:18px'>"
        f"{html.escape(term)}</pre>", "examples/CVE-2026-34847/report.json")

    fields = [("Vulnerability class", spec["vuln_class"]), ("Capability", spec["capability"]),
              ("Invariant the fix enforces", spec["invariant"]), ("Attacker inputs", spec["attacker_inputs"]),
              ("Methods · where", f"{', '.join(spec['methods'])} · {', '.join(spec['input_locations'])}")]
    rows = "".join(f"<tr><th style='width:270px'>{k}</th><td style='font-size:21px'>{html.escape(str(val)[:230])}</td>"
                   f"</tr>" for k, val in fields)
    c["05-spec"] = page(
        "Spec first", "The agent writes a security spec before any rule",
        "Then 1–3 rules, each explained in plain English and compiled deterministically.",
        f"<table class='panel' style='margin-top:10px'>{rows}</table>"
        f"<div class='panel' style='margin-top:18px;font-size:23px'><b class='ok'>Rule:</b> "
        f"{html.escape(first_rule[:260])}</div>", "examples/CVE-2026-34847")

    cm, bm = demo["count_mode"], demo["block_mode"]
    col = ("<div class='panel' style='flex:1'><div style='font-size:30px;font-weight:700;margin-bottom:18px'>{t}</div>"
           "{rows}</div>")

    def line(label: str, val: str, cls: str) -> str:
        return (f"<div style='display:flex;justify-content:space-between;font-size:28px;margin:12px 0'>"
                f"<span>{label}</span><b class='{cls}'>{val}</b></div>")
    c["06-count-then-block"] = page(
        "Deployment", "Count mode first, then block mode, no restart",
        "Real HTTP traffic through the gate proxy (Coraza + OWASP CRS) in front of a stand-in application.",
        "<div class='row' style='margin-top:20px'>"
        + col.format(t="COUNT mode <span class='muted' style='font-size:22px'>(log only)</span>",
                     rows=line("legitimate requests → 200", cm["benign_200"], "ok")
                     + line("attacks still → 200", cm["attack_200"], "warn")
                     + line("patch hits logged", str(cm["patch_hits_logged"]), "blue"))
        + col.format(t="BLOCK mode <span class='muted' style='font-size:22px'>(hot reload)</span>",
                     rows=line("legitimate requests → 200", bm["benign_200"], "ok")
                     + line("hidden exploit → 403", bm["probe_403"], "bad")
                     + line("evasion mutations → 403", bm["mutations_403"], "bad"))
        + "</div>", "data/demo/CVE-2026-34847.E8.json")

    steps = [("Dec 4 · 11:12", "agent v4.2 frozen", "hash f9a863d3 @ 6c0f3fc"),
             ("Dec 4 · 13:25", "pool F frozen", "78 CVEs, nobody looks inside"),
             ("Dec 5 · 01:14", "agent v4.3 frozen", "hash 0188b46a @ b7e1288"),
             ("Dec 5 · 02:16", "pool G frozen", "45 CVEs, before the pool-F post-mortem")]
    tl = "".join(f"<div class='panel' style='flex:1'><div class='blue' style='font-size:22px'>{d}</div>"
                 f"<div style='font-size:30px;font-weight:700;margin:8px 0'>{t}</div>"
                 f"<div class='muted' style='font-size:21px'>{s}</div></div>" for d, t, s in steps)
    c["07-protocol"] = page(
        "How we know it works", "Frozen first. Then a hidden exploit.",
        "Each agent version is written on old CVEs, frozen (hash + commit), and only then meets a batch it has never "
        "seen. A separate evaluator replays the public exploit the agent never saw, 8 evasions and frozen legitimate "
        "requests. Rows whose inputs leak an exploit value are excluded.",
        f"<div class='row' style='gap:16px;margin-top:24px'>{tl}</div>", "docs/EVALUATION.md (every step dated)")

    agents = [("v2", "Gemini 3.5 Flash-Lite", "13", "2", "4–42%"), ("v3 (+ vendor code)", "Flash-Lite", "13", "2",
              "4–42%"), ("v4.1", "Flash-Lite", "22", "4", "7–39%"),
              ("<b>v4.2</b>", "<b>Flash-Lite (free tier)</b>", "<b>50</b>", "<b class='ok'>16</b>", "<b>21–46%</b>"),
              ("v4.3", "Nemotron 3 Ultra 550B", "39", "11", "17–44%")]
    trs = "".join(f"<tr><td>{a}</td><td>{m}</td><td>{n}</td><td>{p}</td><td>{ci}</td></tr>" for a, m, n, p, ci in agents)
    c["08-every-agent"] = page(
        "Every frozen agent, on CVEs it never saw", "16 of 50 protected by the agent we ship",
        "Only CVEs that stock CRS misses. Protected = blocks the hidden exploit and every evasion, and lets every "
        "frozen legitimate request through.",
        f"<table class='panel' style='margin-top:14px'><tr><th>Agent</th><th>Model</th><th>CVEs</th>"
        f"<th>Protected</th><th>95% CI</th></tr>{trs}</table>", "python -m tourniquet.cli report")

    c["09-rejected"] = page(
        "When in doubt, nothing ships", "A draft that blocks a legitimate request does not count",
        "LoLLMs WebUI SSRF (CVE-2026-33340): the draft also gated the proxy route behind a login. It blocked the "
        "exploit, but it also blocked 8 of 16 legitimate anonymous requests, so it was rejected.",
        "<div class='row' style='margin-top:26px'>"
        "<div class='panel' style='flex:1'><div class='big ok'>1/1</div><div style='font-size:28px'>hidden exploit "
        "blocked</div></div><div class='panel' style='flex:1'><div class='big bad'>8/16</div>"
        "<div style='font-size:28px'>legitimate requests blocked → rejected</div></div></div>",
        "data/pool-f/runs/CVE-2026-33340")

    c["10-leak-check"] = page(
        "We exclude our own wins", "Saw the exploit's value? Not counted.",
        "Krayin CRM installer bypass (CVE-2026-100885): the patch worked, but while reading the vendor code the agent "
        "saw the exact value the exploit sends. Our leak check flags it and the row is excluded.",
        "<div class='row' style='margin-top:26px'><div class='panel' style='flex:1'><div class='big blue'>2</div>"
        "<div style='font-size:28px'>protected rows excluded by the leak check</div></div>"
        "<div class='panel' style='flex:1'><div class='big'>0</div><div style='font-size:28px'>numbers typed by "
        "hand: the report regenerates from committed files</div></div></div>", "docs/EVALUATION.md")

    c["11-model"] = page(
        "A surprise", "A 550-billion-parameter model did not beat our small free model",
        "Same 35 CVEs, never seen by either agent: what decides is the system around the model, not its size.",
        "<div class='row' style='margin-top:24px'>" + "".join(
            f"<div class='panel' style='flex:1;text-align:center'><div class='big {cls}'>{n}</div>"
            f"<div style='font-size:24px;margin-top:10px'>{t}</div></div>"
            for n, t, cls in [("4", "only Gemini 3.5 Flash-Lite (v4.2)", "ok"),
                              ("3", "only Nemotron 3 Ultra 550B (v4.3)", "blue"), ("7", "both", ""),
                              ("21", "neither", "muted")]) + "</div>"
        "<div class='muted' style='font-size:24px;margin-top:20px'>sign test on discordant pairs: p = 1.0</div>",
        "docs/RESULTS.md")
    return c


def chrome() -> str:
    for p in (r"C:\Program Files\Google\Chrome\Application\chrome.exe",
              r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "google-chrome", "chromium"):
        if Path(p).exists() or shutil.which(p):
            return p
    raise SystemExit("needs Chrome, Edge or Chromium")


def render(src: Path, png: Path, url: str | None = None) -> None:
    subprocess.run([chrome(), "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--window-size={W},{H}",
                    f"--screenshot={png}", url or src.as_uri()], check=True, capture_output=True, timeout=120)


def main() -> None:
    SRC.mkdir(parents=True, exist_ok=True)
    for name, doc in cards().items():
        src = SRC / f"{name}.html"
        src.write_text(doc, encoding="utf-8")
        render(src, OUT / f"{name}.png")
        print("wrote", (OUT / f"{name}.png").relative_to(ROOT))


if __name__ == "__main__":
    main()
