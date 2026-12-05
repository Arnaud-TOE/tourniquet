"""Command-line entry points. Every number Tourniquet publishes is produced by one of these."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from . import dataset
from .judge_client import Judge, Profile
from .nuclei import load_probe

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
NUCLEI = ROOT / "vendor" / "nuclei-templates"


def cmd_freeze_pool(a: argparse.Namespace) -> None:
    dev_ids = dataset.read_dev_ids(DATA / "dev_ids.txt")
    if a.dev:
        m = dataset.freeze_dev(NUCLEI, dev_ids, a.name)
    else:
        m = dataset.freeze(NUCLEI, dev_ids, a.since, a.until, a.cap, a.name, a.offset, a.subdir)
    out = DATA / a.name
    dataset.write_pool(m, NUCLEI, out)
    print(f"{m.name}: {len(m.entries)} entries (eligible {m.eligible_count}), sha256 {m.manifest_sha256}")
    print(f"written to {out / 'manifest.json'}")


def cmd_baseline(a: argparse.Namespace) -> None:
    pool = DATA / a.pool
    manifest = dataset.Manifest.model_validate_json((pool / "manifest.json").read_text(encoding="utf-8"))
    rows: list[dict[str, Any]] = []
    with Judge() as j:
        versions = j.versions()
        for e in manifest.entries:
            probe = load_probe(pool / "templates" / Path(e.template_path).name)
            row: dict[str, Any] = {"cve": e.cve, "kind": probe.kind.value, "vuln_class": probe.vuln_class.value,
                   "requests": len(probe.requests)}
            for pl in (1, 2):
                res = j.evaluate(probe.requests, Profile(crs=True, pl=pl))
                row[f"pl{pl}_blocked"] = any(r.interrupted for r in res)
                row[f"pl{pl}_rules"] = sorted({m["id"] for r in res for m in r.matches})
            rows.append(row)
    out = {"pool": a.pool, "manifest_sha256": manifest.manifest_sha256, "judge_versions": versions, "rows": rows}
    (pool / "baseline.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    n = len(rows)
    for pl in (1, 2):
        b = sum(r[f"pl{pl}_blocked"] for r in rows)
        print(f"CRS PL{pl}: blocked {b}/{n}")


def _manifest(pool_name: str) -> dataset.Manifest:
    return dataset.Manifest.model_validate_json((DATA / pool_name / "manifest.json").read_text(encoding="utf-8"))


def cmd_fetch_inputs(a: argparse.Namespace) -> None:
    from .sources.fetch import Fetcher

    m = _manifest(a.pool)
    f = Fetcher(DATA / "inputs")
    try:
        for i, e in enumerate(m.entries, 1):
            probe = load_probe(DATA / a.pool / "templates" / Path(e.template_path).name)
            d = f.fetch_all(e.cve, e.ghsa, probe.references, e.fix_refs)
            meta = json.loads((d / "fix_meta.json").read_text(encoding="utf-8"))
            adv = json.loads((d / "advisory.json").read_text(encoding="utf-8"))
            print(f"[{i:2}/{len(m.entries)}] {e.cve}: advisory {len(adv['text'])} chars "
                  f"({len(adv['sources'])} sources), diff {meta['chars']} chars, "
                  f"{len(meta['kept_paths'])} files kept / {len(meta['removed_paths'])} removed", flush=True)
    finally:
        f.close()


def cmd_leak_log(a: argparse.Namespace) -> None:
    from .sources.leak import check

    m = _manifest(a.pool)
    rows: list[dict[str, Any]] = []
    for e in m.entries:
        probe = load_probe(DATA / a.pool / "templates" / Path(e.template_path).name)
        d = DATA / "inputs" / e.cve
        if not (d / "advisory.json").exists():
            rows.append({"cve": e.cve, "status": "NOT_FETCHED"})
            continue
        adv = json.loads((d / "advisory.json").read_text(encoding="utf-8"))
        diff = (d / "fix.diff").read_text(encoding="utf-8") if (d / "fix.diff").exists() else ""
        adv_only = check(probe.requests, adv["text"])
        with_fix = check(probe.requests, adv["text"] + "\n" + diff)
        rows.append({
            "cve": e.cve,
            "advisory_chars": len(adv["text"]),
            "diff_chars": len(diff),
            "advisory_only": adv_only.model_dump(),
            "advisory_plus_fix": with_fix.model_dump(),
        })
    out = {"pool": a.pool, "manifest_sha256": m.manifest_sha256, "rows": rows}
    (DATA / a.pool / "leaks.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    n = len(rows)
    l2 = sum(1 for r in rows if r.get("advisory_only", {}).get("leaked"))
    l3 = sum(1 for r in rows if r.get("advisory_plus_fix", {}).get("leaked"))
    thin = sum(1 for r in rows if r.get("advisory_chars", 0) < 200)
    nodiff = sum(1 for r in rows if r.get("diff_chars", 0) == 0)
    print(f"{n} rows | leaked (advisory only): {l2} | leaked (advisory+fix): {l3} | "
          f"thin advisory (<200 chars): {thin} | no fix diff: {nodiff}")


def cmd_make_twins(a: argparse.Namespace) -> None:
    from .classes import is_auth_class, template_info
    from .twins import make_twins

    m = _manifest(a.pool)
    version = getattr(a, "version", 2)
    out = DATA / a.pool / ("twins" if version < 3 else f"twins_v{version}")
    out.mkdir(parents=True, exist_ok=True)
    index: dict[str, dict[str, Any]] = {}
    for e in m.entries:
        tpl = DATA / a.pool / "templates" / Path(e.template_path).name
        probe = load_probe(tpl)
        ts = make_twins(e.cve, probe.requests, version=version, auth_class=is_auth_class(*template_info(tpl)))
        (out / f"{e.cve}.json").write_text(ts.model_dump_json(indent=2), encoding="utf-8")
        index[e.cve] = {"twins": len(ts.twins), "sha256": ts.sha256}
    (out / "index.json").write_text(json.dumps({"manifest_sha256": m.manifest_sha256, "twins": index},
                                               indent=2), encoding="utf-8")
    with_twins = sum(1 for v in index.values() if v["twins"])
    print(f"twins frozen for {len(index)} CVEs ({with_twins} with >=1 twin, "
          f"{sum(v['twins'] for v in index.values())} requests)")


def cmd_build_ledger(a: argparse.Namespace) -> None:
    from .ledger import build

    led = build(DATA, a.pool)
    out = ROOT / "site" / "data"
    target = out / ("ledger.json" if a.pool == "pool" else f"ledger-{a.pool}.json")
    if a.check:
        committed = json.loads(target.read_text(encoding="utf-8"))
        committed.pop("generated_at", None)
        fresh = {k: v for k, v in led.items() if k != "generated_at"}
        if committed != fresh:
            raise SystemExit(f"{target} is out of date: rebuild with `tourniquet build-ledger --pool {a.pool}`")
        print(f"{target.name} matches the committed artifacts")
        return
    out.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(led, indent=2), encoding="utf-8")
    s = led["summary"]
    print(f"ledger: {s['pool_size']} rows | baseline measured {s['baseline_measured']} | "
          f"CRS PL1 blocked {s['crs_pl1_blocked']} | outcomes {s['outcomes']}")


def cmd_prepare(a: argparse.Namespace) -> None:
    """Everything a frozen pool needs before the agent: CRS baseline, inputs, twins, leak log, ledger."""
    for step in (cmd_baseline, cmd_fetch_inputs, cmd_make_twins, cmd_leak_log):
        step(a)
    a.check = False
    cmd_build_ledger(a)


def cmd_refresh_live(a: argparse.Namespace) -> None:
    """Pull new nuclei templates, re-freeze the live pool (templates added from 2026-12-01) and prepare it.

    Rows already in the live pool keep their position (order is by date added); their runs are kept.
    """
    import subprocess

    for args in (["fetch", "-q", "origin"], ["merge", "-q", "--ff-only", "FETCH_HEAD"]):
        subprocess.run(["git", "-C", str(NUCLEI), *args], check=True)
    cmd_freeze_pool(argparse.Namespace(name="live", since="2026-12-01T00:00:00Z", until="2026-12-08T00:00:00Z",
                                       cap=500, offset=0, dev=False, subdir=dataset.TEMPLATE_DIR))
    cmd_prepare(argparse.Namespace(pool="live"))
    for v in (3, 4):  # authenticated twins (agents v4+) and reset standard headers (v4.2+), for new rows too
        cmd_make_twins(argparse.Namespace(pool="live", version=v))


def cmd_report(a: argparse.Namespace) -> None:
    from .report import write

    print(f"written {write()}")


def cmd_demo(a: argparse.Namespace) -> None:
    from .demo import print_summary, run

    print_summary(run(a.pool, a.cve, a.condition))


def cmd_reevaluate(a: argparse.Namespace) -> None:
    from .runner import reevaluate

    for cve in a.cve:
        print(cve, reevaluate(a.pool, cve, a.condition))


def cmd_run(a: argparse.Namespace) -> None:
    from .runner import run  # imported lazily: only this command needs the model client

    run(a.pool, a.condition, a.model, cves=a.cve or None, limit=a.limit, force=a.force)


def cmd_patch(a: argparse.Namespace) -> None:
    from .patch import patch, summary  # imported lazily: only this command needs the model client

    out = Path(a.out) if a.out else ROOT / "patches"
    print(summary(patch(a.cve, a.ghsa, a.fix, a.model, out, a.agent), out))


def cmd_agent_hash(a: argparse.Namespace) -> None:
    from . import agent, agent_v3, agent_v4, agent_v42, agent_v43, agent_v44

    model = a.model or "gemini-3.5-flash-lite"
    if a.version == "v3":
        print(agent_v3.config_sha256(a.model or agent_v3.DEFAULT_MODEL, a.thinking_level))
    elif a.version == "v4.1":
        print(agent_v4.config_sha256(model, a.thinking_level))
    elif a.version == "v4.2":
        print(agent_v42.config_sha256(model, a.thinking_level))
    elif a.version == "v4.3":  # thinking level applies to Gemini models only (the NIM client sends none)
        m43 = a.model or agent_v43.DEFAULT_MODEL
        print(agent_v43.config_sha256(m43, a.thinking_level if m43.startswith("gemini") else None))
    elif a.version == "v4.4":
        m44 = a.model or agent_v44.DEFAULT_MODEL
        print(agent_v44.config_sha256(m44, a.thinking_level if m44.startswith("gemini") else None))
    else:
        print(agent.config_sha256(model, a.thinking_level))


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="tourniquet")
    sub = p.add_subparsers(required=True)

    f = sub.add_parser("freeze-pool", help="select and hash the evaluation pool (no model involved)")
    f.add_argument("--name", default="pool")
    f.add_argument("--since", default="2026-11-01T00:00:00Z")
    f.add_argument("--until", default="2026-12-01T00:00:00Z")
    f.add_argument("--cap", type=int, default=40)
    f.add_argument("--offset", type=int, default=0, help="skip the first N eligible entries (next batch)")
    f.add_argument("--dev", action="store_true", help="freeze the development pool from data/dev_ids.txt")
    f.add_argument("--subdir", default=dataset.TEMPLATE_DIR, help="template folder (default http/cves/2026)")
    f.set_defaults(func=cmd_freeze_pool)

    b = sub.add_parser("baseline", help="replay pool probes against stock OWASP CRS (PL1, PL2)")
    b.add_argument("--pool", default="pool")
    b.set_defaults(func=cmd_baseline)

    fi = sub.add_parser("fetch-inputs", help="fetch + scrub advisories and fix diffs for a pool")
    fi.add_argument("--pool", default="pool")
    fi.set_defaults(func=cmd_fetch_inputs)

    lk = sub.add_parser("leak-log", help="check whether hidden-probe values appear in model-visible inputs")
    lk.add_argument("--pool", default="pool")
    lk.set_defaults(func=cmd_leak_log)

    tw = sub.add_parser("make-twins", help="generate and freeze deterministic benign twins")
    tw.add_argument("--pool", default="pool")
    tw.add_argument("--version", type=int, default=2, choices=[2, 3, 4],
                    help="3: authenticated variants (agent v4); 4: + standard headers reset (agent v4.2)")
    tw.set_defaults(func=cmd_make_twins)

    bl = sub.add_parser("build-ledger", help="assemble site/data/ledger.json from committed artifacts")
    bl.add_argument("--pool", default="pool")
    bl.add_argument("--check", action="store_true", help="fail if the committed ledger is out of date")
    bl.set_defaults(func=cmd_build_ledger)

    pr = sub.add_parser("prepare", help="baseline + fetch-inputs + make-twins + leak-log + build-ledger")
    pr.add_argument("--pool", required=True)
    pr.set_defaults(func=cmd_prepare)

    dm = sub.add_parser("demo", help="serve a frozen patch through the gate proxy: count mode, then block mode")
    dm.add_argument("--pool", default="pool-c")
    dm.add_argument("--cve", required=True)
    dm.add_argument("--condition", default="E5")
    dm.set_defaults(func=cmd_demo)

    rv = sub.add_parser("reevaluate", help="re-run only the evaluator on frozen candidates (no model call)")
    rv.add_argument("--pool", required=True)
    rv.add_argument("--cve", action="append", required=True)
    rv.add_argument("--condition", required=True)
    rv.set_defaults(func=cmd_reevaluate)

    rp = sub.add_parser("report", help="regenerate docs/RESULTS.md from committed run files")
    rp.set_defaults(func=cmd_report)

    rl = sub.add_parser("refresh-live", help="pull nuclei-templates, re-freeze and prepare the live pool")
    rl.set_defaults(func=cmd_refresh_live)

    rn = sub.add_parser("run", help="propose (probe withheld), freeze, then evaluate in a separate process")
    rn.add_argument("--pool", default="pool")
    rn.add_argument("--condition", required=True, choices=["E1", "E2", "E3", "E4", "E5", "E6", "E7", "E8", "E9"])
    rn.add_argument("--model", default=None, help="default: gemini-3.5-flash-lite")
    rn.add_argument("--cve", action="append", help="restrict to this CVE (repeatable)")
    rn.add_argument("--limit", type=int)
    rn.add_argument("--force", action="store_true", help="re-run rows that already have a candidate")
    rn.set_defaults(func=cmd_run)

    pa = sub.add_parser("patch", help="write and verify a virtual patch for any CVE (no exploit needed)")
    pa.add_argument("cve")
    pa.add_argument("--ghsa", action="append", help="GitHub advisory id (default: looked up from the CVE)")
    pa.add_argument("--fix", action="append", help="fix commit or pull request URL (default: from the advisory)")
    pa.add_argument("--agent", default="v4.2", choices=["v4.2", "v4.3"],
                    help="v4.2 (Gemini Flash-Lite, best measured on unseen CVEs) or v4.3 (Nemotron on NVIDIA NIM)")
    pa.add_argument("--model", default=None, help="default: the agent's model")
    pa.add_argument("--out", default=None, help="output directory (default: patches/)")
    pa.set_defaults(func=cmd_patch)

    ah = sub.add_parser("agent-hash", help="print the SHA-256 of the frozen agent configuration")
    ah.add_argument("--version", default="v2", choices=["v2", "v3", "v4.1", "v4.2", "v4.3", "v4.4"])
    ah.add_argument("--model", default=None)
    ah.add_argument("--thinking-level", default="high")
    ah.set_defaults(func=cmd_agent_hash)

    a = p.parse_args(argv)
    a.func(a)


if __name__ == "__main__":
    main()
