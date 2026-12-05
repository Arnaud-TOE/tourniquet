"""Deployment demo: a frozen virtual patch served by the `gate` reverse proxy (Coraza + OWASP CRS v4).

1. A stand-in application (local stub that answers 200 to everything; nothing is exploited) listens on
   127.0.0.1. The `gate` proxy sits in front of it with CRS and the patch in **count mode** (``pass,log``).
2. Real HTTP requests are replayed through the proxy: the frozen benign twins, the hidden probe and its
   mutations. Count mode must change no response; the proxy logs which requests the patch *would* block.
3. The patch file is rewritten in **block mode** (``deny``); the proxy hot-reloads it without a restart and
   the same traffic is replayed: attacks get 403, benign twins still get 200.

Output lists methods, paths and verdicts only — never attack payloads. Everything stays on 127.0.0.1.
"""

from __future__ import annotations

import http.client
import json
import socket
import statistics
import subprocess
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .classes import is_auth_class, template_info
from .models import HttpRequest
from .mutations import mutate
from .nuclei import load_probe
from .rules import RuleIR, compile_patch, compile_rule, rule_sha256
from .twins import TwinSet

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"


class _Stub(BaseHTTPRequestHandler):
    def _ok(self) -> None:
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        body = json.dumps({"app": "stand-in", "path": urllib.parse.urlsplit(self.path).path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _ok  # noqa: N815

    def log_message(self, *args: Any) -> None:
        return


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _send(port: int, r: HttpRequest) -> tuple[int, float]:
    """Send the request byte-for-byte (no URI normalisation) and return (status, milliseconds)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    t = time.perf_counter()
    conn.putrequest(r.method, r.uri, skip_host=True, skip_accept_encoding=True)
    for k, vs in r.headers.items():
        if k.lower() == "content-length":
            continue
        for v in vs:
            conn.putheader(k, v)
    body = r.body.encode()
    if body or r.method in ("POST", "PUT", "PATCH"):
        conn.putheader("Content-Length", str(len(body)))
    conn.endheaders(body or None)
    resp = conn.getresponse()
    resp.read()
    conn.close()
    return resp.status, (time.perf_counter() - t) * 1000


def _wait(pred: Any, timeout: float = 15.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.1)
    return False


def _gate_binary() -> Path:
    exe = ROOT / "judge" / "bin" / ("gate.exe" if (ROOT / "judge" / "bin" / "gate.exe").exists() else "gate")
    if not exe.exists():
        raise FileNotFoundError("build the proxy first: cd judge && go build -o bin/gate ./gate")
    return exe


def run(pool: str, cve: str, condition: str) -> dict[str, Any]:
    cand = json.loads((DATA / pool / "runs" / cve / f"{condition}.candidate.json").read_text(encoding="utf-8"))
    if cand["decision"] != "RULE":
        raise ValueError(f"{cve} {condition}: the agent abstained, there is no patch to deploy")
    if "rules" in (cand["ir"] or {}):  # agent v4 patches: several independent rules
        irs = [RuleIR.model_validate(x) for x in cand["ir"]["rules"]]
        robust = condition >= "E7"  # agent v4.2+: robust compiler mode (any-depth fields, raw XML bodies)
        wp = condition >= "E8"  # E9 (v4.4) too  # agent v4.3+: WordPress /wp-json/ rules also cover ?rest_route=
        block = compile_patch(irs, cve, "block", robust=robust, wp_rest=wp)
        count = compile_patch(irs, cve, "count", robust=robust, wp_rest=wp)
    else:
        ir = RuleIR.model_validate(cand["ir"])
        block, count = compile_rule(ir, cve, mode="block"), compile_rule(ir, cve, mode="count")
    if rule_sha256(block) != cand["seclang_sha256"]:
        raise ValueError("compiled rule does not match the frozen hash")

    manifest = json.loads((DATA / pool / "manifest.json").read_text(encoding="utf-8"))
    entry = next(e for e in manifest["entries"] if e["cve"] == cve)
    tpl = DATA / pool / "templates" / Path(entry["template_path"]).name
    tv = int(cand.get("twins_version") or 2)
    auth_class = tv >= 3 and is_auth_class(*template_info(tpl))
    probe = [r for r in load_probe(tpl).requests if r.has_input() or auth_class]
    twins_dir = "twins" if tv < 3 else f"twins_v{tv}"
    twins = TwinSet.model_validate_json((DATA / pool / twins_dir / f"{cve}.json").read_text(encoding="utf-8")).twins
    muts = [m for r in probe for m in mutate(r).values()]
    def twin_kind(t: HttpRequest) -> str:
        return "benign (auth)" if "+auth" in t.id or t.id.endswith(".authenticated") else "benign (anon)"

    traffic = [(twin_kind(t), t) for t in twins] + [("probe", r) for r in probe] + [("mutation", m) for m in muts]

    app_port, gate_port = _free_port(), _free_port()
    app = ThreadingHTTPServer(("127.0.0.1", app_port), _Stub)
    threading.Thread(target=app.serve_forever, daemon=True).start()
    work = Path(tempfile.mkdtemp(prefix="tourniquet-demo-"))
    patches, log = work / "patches", work / "events.jsonl"
    patches.mkdir()
    patch = patches / f"{cve}.conf"
    patch.write_text(count + "\n", encoding="utf-8")
    proc = subprocess.Popen([str(_gate_binary()), "-listen", f"127.0.0.1:{gate_port}", "-upstream",
                             f"http://127.0.0.1:{app_port}", "-patches", str(patches), "-log", str(log)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def events() -> list[dict[str, Any]]:
        if not log.exists():
            return []
        return [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines() if x.strip()]

    def healthy() -> bool:
        try:
            c = http.client.HTTPConnection("127.0.0.1", gate_port, timeout=1)
            c.request("GET", "/__tourniquet/health")
            return c.getresponse().status == 200
        except OSError:
            return False

    phases: dict[str, Any] = {}
    try:
        if not _wait(healthy):
            raise RuntimeError("gate did not start")
        for mode in ("count", "block"):
            if mode == "block":
                n_reload = sum(1 for e in events() if e["kind"] == "reload")
                patch.write_text(block + "\n", encoding="utf-8")
                if not _wait(lambda n=n_reload: sum(1 for e in events() if e["kind"] == "reload") > n):
                    raise RuntimeError("gate did not hot-reload the patch")
            before = len(events())
            rows: list[dict[str, Any]] = []
            times: list[float] = []
            for label, r in traffic:
                status, ms = _send(gate_port, r)
                times.append(ms)
                rows.append({"kind": label, "id": r.id, "method": r.method,
                             "path": r.uri.split("?", 1)[0][:80], "status": status, "ms": round(ms, 2)})
            time.sleep(0.3)
            hits = [e for e in events()[before:] if e["kind"] == "patch_hit"]
            phases[mode] = {"requests": rows, "patch_hits": len(hits),
                            "median_ms": round(statistics.median(times), 2)}
    finally:
        proc.terminate()
        app.shutdown()

    def tally(mode: str, kind: str, code: int) -> str:
        rs = [x for x in phases[mode]["requests"] if x["kind"].startswith(kind)]
        return f"{sum(1 for x in rs if x['status'] == code)}/{len(rs)}"

    # As in the evaluator: mutations count only for probe requests the patch blocks (a probe may include a harmless
    # preliminary request, e.g. fetching the home page).
    blocked_probe = {x["id"] for x in phases["block"]["requests"] if x["kind"] == "probe" and x["status"] == 403}
    rel = [x for x in phases["block"]["requests"] if x["kind"] == "mutation" and x["id"].split("~")[0] in blocked_probe]
    gates_path = DATA / pool / "runs" / cve / f"{condition}.gates.json"
    outcome = json.loads(gates_path.read_text(encoding="utf-8"))["outcome"] if gates_path.exists() else ""

    summary = {
        "pool": pool, "cve": cve, "condition": condition, "seclang_sha256": cand["seclang_sha256"],
        "count_mode_sha256": rule_sha256(count), "explanation": cand["explanation"],
        "auth_class": auth_class, "outcome": outcome,
        "count_mode": {"benign_200": tally("count", "benign", 200), "attack_200": f"{sum(1 for x in phases['count']['requests'] if not x['kind'].startswith('benign') and x['status'] == 200)}/{len(probe) + len(muts)}",  # noqa: E501
                       "patch_hits_logged": phases["count"]["patch_hits"], "median_ms": phases["count"]["median_ms"]},
        "block_mode": {"benign_200": tally("block", "benign", 200),
                       "benign_auth_200": tally("block", "benign (auth)", 200),
                       "benign_anon_403": tally("block", "benign (anon)", 403),
                       "probe_403": tally("block", "probe", 403),
                       "mutations_403": f"{sum(1 for x in rel if x['status'] == 403)}/{len(rel)}",
                       "median_ms": phases["block"]["median_ms"]},
        "phases": phases,
    }
    out = DATA / "demo" / f"{cve}.{condition}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=1), encoding="utf-8")
    return summary


def print_summary(s: dict[str, Any]) -> None:
    print(f"\n{s['cve']} · {s['condition']} · frozen rule sha256 {s['seclang_sha256'][:16]}…")
    print(f"  {s['explanation']}")
    c, b = s["count_mode"], s["block_mode"]
    print(f"  COUNT mode : benign 200 {c['benign_200']} · attacks still 200 {c['attack_200']} · "
          f"patch hits logged {c['patch_hits_logged']} · median {c['median_ms']} ms")
    if s.get("outcome") == "PROTECTED_AUTH_GATE":
        print(f"  BLOCK mode : authenticated 200 {b['benign_auth_200']} · anonymous 403 {b['benign_anon_403']} · "
              f"probe 403 {b['probe_403']} · mutations 403 {b['mutations_403']} · median {b['median_ms']} ms")
    else:
        print(f"  BLOCK mode : benign 200 {b['benign_200']} · probe 403 {b['probe_403']} · mutations 403 "
              f"{b['mutations_403']} · median {b['median_ms']} ms")
    for r in s["phases"]["block"]["requests"]:
        print(f"    {r['status']}  {r['kind']:<13} {r['method']:<6} {r['path']}")
