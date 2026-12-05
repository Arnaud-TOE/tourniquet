"""docs/RESULTS.md, generated from committed run files only (no network, no model).

Every number in the submission comes from here. Rerun with ``python -m tourniquet.cli report``.
"""

from __future__ import annotations

import json
import math
from collections import Counter
from pathlib import Path
from typing import Any

from .ledger import build

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"

KILL = ["pool", "pool-b"]
HELD = ["pool-c", "live"]
HELD_V4 = ["pool-d", "live"]  # agent v4.1 (E6) held-out set, frozen before any v4 code
HELD_V42 = ["pool-e", "pool-f", "pool-g", "live"]  # agent v4.2 (E7): frozen before pools E (pre-post-mortem), F, G
LATER = ["pool-d", "pool-e", "pool-f", "pool-g"]  # pools frozen for agents v4.1 and later
HELD_V43 = ["pool-f", "pool-g", "live"]  # agent v4.3 (E8): pool F frozen before the pool-E post-mortem, pool G
# (CVE-2025 templates added from March 2026) frozen before the pool-F post-mortem
LABEL = {"pool": "A", "pool-b": "B", "pool-c": "C", "pool-d": "D", "pool-e": "E", "pool-f": "F", "pool-g": "G",
         "live": "live",
         "dev": "dev"}


def wilson(k: int, n: int, z: float = 1.96) -> str:
    if n == 0:
        return "—"
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return f"{100 * max(0.0, c - h):.0f}–{100 * min(1.0, c + h):.0f}%"


def _rows(pools: list[str]) -> list[tuple[str, dict[str, Any]]]:
    out = []
    for p in pools:
        if (DATA / p / "manifest.json").exists():
            out += [(p, r) for r in build(DATA, p)["rows"]]
    return out


def _clean(pool: str, row: dict[str, Any], cond: str) -> bool:
    c = row["conditions"].get(cond)
    exposed = json.loads((DATA / pool / "dev_exposed.json").read_text(encoding="utf-8")) \
        if (DATA / pool / "dev_exposed.json").exists() else {}
    return bool(c and c.get("probe_withheld") and not row.get("dev_exposed")
                and cond not in (exposed.get("conditions") or {}))


AGENTS = [  # condition, agent, model, held-out pools (frozen before the agent was written, or created after it froze)
    ("E3", "v2", "gemini-3.5-flash-lite", ["pool-c", "live"]),
    ("E5", "v3 (+ vendor code)", "gemini-3.5-flash-lite", ["pool-c", "live"]),
    ("E6", "v4.1", "gemini-3.5-flash-lite", ["pool-d", "live"]),
    ("E7", "v4.2", "gemini-3.5-flash-lite", ["pool-e", "pool-f", "pool-g", "live"]),
    ("E8", "v4.3", "nemotron-3-ultra-550b (NVIDIA NIM)", ["pool-f", "pool-g", "live"]),
]


def headline() -> list[str]:
    """Every frozen agent on the CVEs it never saw (probe withheld, leak-free, not development rows)."""
    lines = ["| Agent | Model | Held-out batches | CVEs (CRS misses) | **Protected** | 95% CI | surgical | auth gate |",
             "|---|---|---|---|---|---|---|---|"]
    for cond, name, model, pools in AGENTS:
        rows = [(p, r) for p, r in _rows(pools) if _clean(p, r, cond)]
        if not rows:
            continue
        o = Counter(r["conditions"][cond]["outcome"] for _, r in rows)
        s, ag = o["PROTECTED_SURGICAL"], o["PROTECTED_AUTH_GATE"]
        used = sorted({LABEL[p] for p, _ in rows}, key=lambda x: (x == "live", x))
        lines.append(f"| {name} | {model} | {' + '.join(used)} | {len(rows)} | **{s + ag}** | "
                     f"{wilson(s + ag, len(rows))} | {s} | {ag} |")
    return lines


def condition_table(pools: list[str], conds: list[str]) -> list[str]:
    rows = _rows(pools)
    lines = ["| Condition | rows | **surgical** | **auth gate** | protected 95% CI | probe blocked (G2) | "
             "mutation bypass | benign hit | lockdown | no twin | abstain: not patchable | abstain: too thin | "
             "missed probe |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for cond in conds:
        cs = [r["conditions"][cond] for p, r in rows if _clean(p, r, cond)]
        if not cs:
            continue
        o = Counter(c["outcome"] for c in cs)
        g2 = sum(1 for c in cs if c["gates"]["probe_blocked"].split("/")[0] not in ("0", ""))
        s, ag = o["PROTECTED_SURGICAL"], o["PROTECTED_AUTH_GATE"]
        lines.append(f"| {cond} | {len(cs)} | **{s}** | **{ag}** | {wilson(s + ag, len(cs))} | {g2} | "
                     f"{o['ABSTAIN:MUTATION_FAIL']} | "
                     f"{o['ABSTAIN:BENIGN_HIT']} | {o['PROTECTED_LOCKDOWN']} | {o['ABSTAIN:NO_BENIGN_EVIDENCE']} | "
                     f"{o['ABSTAIN:NOT_WAF_PATCHABLE']} | {o['ABSTAIN:ADVISORY_TOO_THIN']} | "
                     f"{o['ABSTAIN:PROBE_NOT_BLOCKED']} |")
    return lines


def paired(pools: list[str], a: str, b: str) -> list[str]:
    both = [(p, r) for p, r in _rows(pools) if _clean(p, r, a) and _clean(p, r, b)]
    ok = ("PROTECTED_SURGICAL", "PROTECTED_AUTH_GATE")

    def good(r: dict[str, Any], cond: str) -> bool:
        return r["conditions"][cond]["outcome"] in ok

    win = [r["cve"] for _, r in both if good(r, b) and not good(r, a)]
    loss = [r["cve"] for _, r in both if good(r, a) and not good(r, b)]
    tie = len(both) - len(win) - len(loss)
    # exact two-sided sign (McNemar) test on discordant pairs
    n, k = len(win) + len(loss), min(len(win), len(loss))
    pval = min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n) if n else 1.0
    return [f"Paired on the same {len(both)} rows: {b} protects where {a} does not: **{len(win)}** "
            f"({', '.join(win) or '—'}); the reverse: **{len(loss)}** ({', '.join(loss) or '—'}); unchanged: {tie}. "
            f"Exact sign test on discordant pairs: p = {pval:.2f}."]


def forged(pools: list[str], cond: str = "E6") -> list[str]:
    gates = []
    for p, r in _rows(pools):
        c = r["conditions"].get(cond)
        if c and c["outcome"] == "PROTECTED_AUTH_GATE" and _clean(p, r, cond):
            gates.append(c["gates"].get("forged_credentials_still_blocked"))
    if not gates:
        return []
    held = sum(1 for g in gates if g)
    return [f"Auth gates and forged credentials: {held} of {len(gates)} gates still block the probe when a fake "
            f"session cookie and bearer token are added. A WAF cannot validate credentials: auth gates stop "
            f"unauthenticated mass exploitation, not a targeted attacker who forges a cookie."]


def development(pool: str, cond: str) -> list[str]:
    """Development runs (flagged in dev_exposed.json): shown for transparency, never counted as results."""
    rows = [r for _, r in _rows([pool]) if cond in r["conditions"]]
    if not rows:
        return ["Not run."]
    o = Counter(r["conditions"][cond]["outcome"] for r in rows)
    parts = ", ".join(f"{k.split(':')[-1].lower().replace('_', ' ')} {v}" for k, v in o.most_common())
    return [f"{len(rows)} development rows of pool {LABEL[pool]} re-run with {cond} after the post-mortem: {parts}. "
            f"These rows were analysed to write the agent, so they show that the fixes work as intended, not how "
            f"well the agent generalises."]


def dev_summary(pool: str, name: str) -> str:
    """Development runs kept outside the ledgers (judged in-process): shown for transparency, never counted."""
    path = DATA / pool / name
    if not path.exists():
        return "Not run."
    rows = json.loads(path.read_text(encoding="utf-8"))["rows"]
    o = Counter(r["outcome"] for r in rows)
    parts = ", ".join(f"{k.split(':')[-1].lower().replace('_', ' ')} {v}" for k, v in o.most_common())
    return (f"{len(rows)} development rows of pool {LABEL[pool]} run with the final agent before its freeze "
            f"(`data/{pool}/{name}`): {parts}. These rows were analysed to write the agent, so they show that the "
            f"fixes work as intended, not how well the agent generalises.")


def ablation(pools: list[str], cond: str = "E4", ref: str = "E3") -> list[str]:
    """Probe-visible ablation: not probe-withheld by design, so counted apart from every headline number."""
    rows = [(p, r) for p, r in _rows(pools) if cond in r["conditions"]]
    if not rows:
        return ["Not run."]
    o = Counter(r["conditions"][cond]["outcome"] for _, r in rows)
    s = o["PROTECTED_SURGICAL"]
    ref_s = sum(1 for _, r in rows if (r["conditions"].get(ref) or {}).get("outcome") == "PROTECTED_SURGICAL")
    parts = ", ".join(f"{k.split(':')[-1].lower()} {v}" for k, v in o.most_common())
    return [f"With the probe **visible** (agent v2, same model), **{s}/{len(rows)}** rows end `PROTECTED_SURGICAL` "
            f"({wilson(s, len(rows))}) versus {ref_s}/{len(rows)} for the same agent with the probe withheld. "
            f"Outcomes: {parts}.",
            f"Reading: seeing the attack is worth {s - ref_s:+d} row(s) here. The larger limit is the vulnerability "
            f"class ({o['ABSTAIN:NOT_WAF_PATCHABLE']} rows judged not WAF-patchable even with the probe in view) and "
            f"rule robustness (probe missed, mutation bypass or benign hit: "
            f"{o['ABSTAIN:PROBE_NOT_BLOCKED'] + o['ABSTAIN:MUTATION_FAIL'] + o['ABSTAIN:BENIGN_HIT']})."]


def surgical_rules(pools: list[str], conds: list[str]) -> list[str]:
    out = ["| Pool | CVE | Condition | Rule (generated explanation) | twins passed | mutations | "
           "rule-only p50 / p95 µs |",
           "|---|---|---|---|---|---|---|"]
    for p, r in _rows(pools):
        for cond in conds:
            c = r["conditions"].get(cond)
            if not c or c["outcome"] not in ("PROTECTED_SURGICAL", "PROTECTED_AUTH_GATE") or not _clean(p, r, cond):
                continue
            g = c["gates"]
            muts = g.get("mutations") or {}
            lat = (g.get("latency_us") or {}).get("rule_only") or {}
            tb = g["twins_blocked"].split("/")
            tag = "" if c["outcome"] == "PROTECTED_SURGICAL" else " **(auth gate)**"
            out.append(f"| {LABEL[p]} | {r['cve']} | {cond}{tag} | {c['explanation'].replace('|', '/')} | "
                       f"{int(tb[1]) - int(tb[0])}/{tb[1]} | {sum(muts.values())}/{len(muts)} | "
                       f"{lat.get('p50', '—')} / {lat.get('p95', '—')} |")
    return out


def controls(pools: list[str], conds: list[str]) -> list[str]:
    mem = leak = n = 0
    for _p, r in _rows(pools):
        for cond in conds:
            c = r["conditions"].get(cond)
            if not c:
                continue
            n += 1
            mem += bool((c.get("memorization") or {}).get("possibly_memorized"))
            leak += not c.get("probe_withheld")
    return [f"- Memorization control: the model recalled the vulnerable route from memory (no document) in "
            f"**{mem}** of {n} condition-rows.",
            f"- Rows not counted as probe-withheld (advisory/diff/transcript leak): **{leak}** of {n}."]


def baseline(pools: list[str]) -> list[str]:
    rows = _rows(pools)
    n = len(rows)
    pl1 = sum(1 for _, r in rows if r["baseline"]["pl1"])
    pl2 = sum(1 for _, r in rows if r["baseline"]["pl2"])
    agent = sum(1 for _, r in rows
                if not r["unsupported"] and r["kind"] != "NO_INPUT" and r["baseline"]["pl1"] is False)
    added = [e["added_at"][:10] for p in pools if (DATA / p / "manifest.json").exists()
             for e in json.loads((DATA / p / "manifest.json").read_text(encoding="utf-8"))["entries"]]
    return [f"- {n} frozen CVE probes in the evaluation pools (nuclei templates first added {min(added)} → "
            f"{max(added)}; the 90 design CVEs excluded); stock OWASP CRS v4 blocks **{pl1}** at PL1 "
            f"({wilson(pl1, n)}) and **{pl2}** at PL2.",
            f"- {agent} carry attacker input, are replayable and are missed by CRS PL1: they reach the agent."]


def render() -> str:
    out = ["# Results", "",
           "Generated by `python -m tourniquet.cli report` from committed files only. Protocol and every change to it:",
           "[`EVALUATION.md`](EVALUATION.md). *Surgical* = the frozen rule blocks the hidden probe and all applicable",
           "mutations in Coraza, and blocks none of the frozen benign twins of the same endpoint.", "",
           "## Stock WAF baseline", "", *baseline(KILL + HELD + ["pool-d", "pool-e", "pool-f", "pool-g"]), "",
           "## Every frozen agent on CVEs it never saw", "",
           "Each agent was frozen (configuration hash and code commit recorded in EVALUATION.md) before it met these",
           "batches; a separate evaluator replays the hidden public exploit. Rows whose inputs leak exploit values",
           "and development rows are excluded. Batches overlap across agents only where both were frozen first.", "",
           *headline(), "",
           "## Agent v4.3 — held-out pools F + G + live (headline)", "",
           "Agent v4.3 (E8, model nvidia/nemotron-3-ultra-550b-a55b) was written from the post-mortem of agent v4.2",
           "on pool E, then frozen before it touched pool F (frozen, untouched, before that post-mortem), pool G",
           "(2025 CVEs whose nuclei template appeared from March 2026) or new live rows. Judged on twins v4.", "",
           *condition_table(HELD_V43, ["E1", "E7", "E8"]), "", *paired(HELD_V43, "E7", "E8"), "",
           *forged(HELD_V43, "E8"), "",
           "Development (not a result): " + dev_summary("pool-e", "dev_v43_nemotron.json"), "",
           "## Agent v4.2 — held-out pools E + F + G + live", "",
           "Agent v4.2 (E7) was written from the post-mortem of agent v4.1 on pool D, then frozen before it touched",
           "pool E (frozen, untouched, before that post-mortem) or the live rows. Judged on twins v4.", "",
           *condition_table(HELD_V42, ["E1", "E3", "E6", "E7"]), "", *paired(HELD_V42, "E3", "E7"), "",
           *paired(HELD_V42, "E6", "E7"), "", *forged(HELD_V42, "E7"), "",
           "Development (not a result): " + " ".join(development("pool-d", "E7")), "",
           "## Agent v4.1 — held-out pool D + live", "",
           "Agent v4.1 (E6: spec-first playbook, header-aware self-tests, 2-member ensemble), frozen before it touched",
           "pool D, which was frozen before any v4 code. *Auth gate* = the patch blocks the probe and its mutations,",
           "every authenticated twin passes and anonymous requests are blocked by design; only allowed when the",
           "template's own metadata classes the CVE as missing/broken authentication (`tourniquet/classes.py`).", "",
           *condition_table(HELD_V4, ["E1", "E3", "E6"]), "", *paired(HELD_V4, "E3", "E6"), "",
           *forged(HELD_V4), "",
           "## Earlier held-out A/B — pool C + live (agents v2 / v3)", "",
           "Agent v2 (E3: advisory + fix diff) versus agent v3 (E5: + read-only vendor code at the fix commit). Both",
           "frozen before these rows were touched; same model (`gemini-3.5-flash-lite`), same compiler.", "",
           *condition_table(HELD, ["E1", "E3", "E5"]), "", *paired(HELD, "E3", "E5"), "",
           "## Ablation — probe visible (E4, diagnostic only)", "", *ablation(HELD), "",
           "## Pre-registered kill test — pools A + B (agent v2)", "",
           *condition_table(KILL, ["E1", "E3"]), "",
           "The kill test failed (0 surgical). Pools A and B were then analysed and used to develop agent v3; v3 runs",
           "on them are development data and are not reported here.", "",
           "## Every protecting patch", "",
           *surgical_rules(KILL + HELD + LATER, ["E3", "E5", "E6", "E7", "E8", "E9"]), "",
           "## Controls", "", *controls(HELD + LATER, ["E3", "E5", "E6", "E7", "E8", "E9"]), ""]
    return "\n".join(out)


def write() -> Path:
    path = ROOT / "docs" / "RESULTS.md"
    path.write_text(render(), encoding="utf-8")
    return path
