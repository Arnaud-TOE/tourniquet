"""Assemble the public ledger (site/data/ledger.json) from committed artifacts only.

The ledger is a pure function of files in the repository: manifest, baseline, leak log, twins and
(later) agent runs. Rebuilding it needs no network and no model.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PRE_AGENT_ABSTAIN = ("UNSUPPORTED_TEMPLATE", "RESPONSE_ONLY", "COVERED_BY_CRS")


def _load(path: Path) -> dict[str, Any] | None:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def pre_agent_outcome(row: dict[str, Any]) -> str:
    """Outcomes decided before any model call, in priority order."""
    if row["unsupported"]:
        return "ABSTAIN:UNSUPPORTED_TEMPLATE"
    if row["kind"] == "NO_INPUT":
        return "ABSTAIN:RESPONSE_ONLY"
    b = row.get("baseline") or {}
    if b.get("pl1") is True:
        return "ABSTAIN:COVERED_BY_CRS_PL1"
    if b.get("pl1") is None:
        return "PENDING:BASELINE"
    return "PENDING:AGENT"


def build(data_dir: Path, pool: str = "pool") -> dict[str, Any]:
    p = data_dir / pool
    manifest = _load(p / "manifest.json") or {}
    baseline = {r["cve"]: r for r in (_load(p / "baseline.json") or {}).get("rows", [])}
    leaks = {r["cve"]: r for r in (_load(p / "leaks.json") or {}).get("rows", [])}
    twins = ((_load(p / "twins" / "index.json") or {}).get("twins")) or {}
    runs_dir = p / "runs"
    exposed_doc = _load(p / "dev_exposed.json") or {}
    exposed = exposed_doc.get("rows", {})
    exposed_conditions: dict[str, str] = exposed_doc.get("conditions", {})
    rows = []
    for e in manifest.get("entries", []):
        cve = e["cve"]
        b = baseline.get(cve)
        lk = leaks.get(cve, {})
        adv = _load(data_dir / "inputs" / cve / "advisory.json") or {}
        fixm = _load(data_dir / "inputs" / cve / "fix_meta.json") or {}
        row: dict[str, Any] = {
            "cve": cve,
            "name": e.get("name", ""),
            "severity": e.get("severity"),
            "added_at": e["added_at"],
            "kind": e["kind"],
            "vuln_class": e["vuln_class"],
            "template_path": e["template_path"],
            "template_sha256": e["template_sha256"],
            "unsupported": e.get("unsupported", []),
            "baseline": {"pl1": b["pl1_blocked"], "pl2": b["pl2_blocked"]} if b else {"pl1": None, "pl2": None},
            "inputs": {
                "advisory_sources": adv.get("sources", []),
                "advisory_chars": len(adv.get("text", "")),
                "advisory_removed": adv.get("removed", []),
                "fix_urls": fixm.get("urls", []),
                "diff_chars": fixm.get("chars", 0),
                "diff_files_kept": len(fixm.get("kept_paths", [])),
                "diff_files_removed": len(fixm.get("removed_paths", [])),
            },
            "leak": {
                "advisory_only": (lk.get("advisory_only") or {}).get("leaked"),
                "advisory_plus_fix": (lk.get("advisory_plus_fix") or {}).get("leaked"),
            },
            "twins": (twins.get(cve) or {}).get("twins", 0),
            "twins_sha256": (twins.get(cve) or {}).get("sha256"),
            "conditions": {},
            "dev_exposed": exposed.get(cve),
        }
        run = _load(runs_dir / f"{cve}.json") if runs_dir.exists() else None
        if run:
            row["conditions"] = run.get("conditions", {})
        row["outcome"] = run["outcome"] if run and run.get("outcome") else pre_agent_outcome(row)
        rows.append(row)

    def count(pred: Any) -> int:
        return sum(1 for r in rows if pred(r))

    outcomes: dict[str, int] = {}
    for r in rows:
        outcomes[r["outcome"]] = outcomes.get(r["outcome"], 0) + 1
    by_condition: dict[str, dict[str, Any]] = {}
    for r in rows:
        for cond, c in (r.get("conditions") or {}).items():
            bc = by_condition.setdefault(cond, {"rows": 0, "headline_rows": 0, "outcomes": {},
                                                "surgical_probe_withheld": 0, "auth_gate_probe_withheld": 0})
            bc["rows"] += 1
            bc["outcomes"][c["outcome"]] = bc["outcomes"].get(c["outcome"], 0) + 1
            bc["development_only"] = cond in exposed_conditions
            clean = c.get("probe_withheld") and not r["dev_exposed"] and cond not in exposed_conditions
            if clean:
                bc["headline_rows"] += 1
                if c["outcome"] == "PROTECTED_SURGICAL":
                    bc["surgical_probe_withheld"] += 1
                if c["outcome"] == "PROTECTED_AUTH_GATE":
                    bc["auth_gate_probe_withheld"] += 1
    summary: dict[str, Any] = {
        "pool_size": len(rows),
        "eligible": manifest.get("eligible_count"),
        "has_input": count(lambda r: r["kind"] == "HAS_INPUT"),
        "logic": count(lambda r: r["vuln_class"] == "LOGIC"),
        "signature": count(lambda r: r["vuln_class"] == "SIGNATURE"),
        "crs_pl1_blocked": count(lambda r: r["baseline"]["pl1"] is True),
        "crs_pl2_blocked": count(lambda r: r["baseline"]["pl2"] is True),
        "baseline_measured": count(lambda r: r["baseline"]["pl1"] is not None),
        "outcomes": outcomes,
        "dev_exposed": count(lambda r: bool(r["dev_exposed"])),
        "agent_stage": count(lambda r: not r["unsupported"] and r["kind"] != "NO_INPUT"
                             and r["baseline"]["pl1"] is False),
        "by_condition": by_condition,
        "development_conditions": exposed_conditions,
    }
    return {
        "schema": "tourniquet.ledger/v1",
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "pool": pool,
        "manifest_sha256": manifest.get("manifest_sha256"),
        "nuclei_commit": manifest.get("nuclei_commit"),
        "criteria": manifest.get("criteria", {}),
        "judge_versions": (_load(p / "baseline.json") or {}).get("judge_versions", {}),
        "summary": summary,
        "rows": rows,
    }
