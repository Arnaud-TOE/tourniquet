// Tourniquet site. Static: every number is computed here from the committed JSON in data/; no model, no backend.
(function () {
  "use strict";
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const REDUCE = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const sleep = (ms) => new Promise((r) => setTimeout(r, REDUCE ? 0 : ms));
  const setK = (k, v) => $$(`[data-k="${k}"]`).forEach((el) => { el.textContent = v; });

  // ───────────── chrome: repo links, nav, progress, spotlight, reveal, copy ─────────────
  const REPO = (() => {
    const h = location.hostname;
    if (!h.endsWith(".github.io")) return null;
    const owner = h.split(".")[0];
    const name = location.pathname.split("/").filter(Boolean)[0] || h;
    return `https://github.com/${owner}/${name}`;
  })();
  $$("[data-repo]").forEach((a) => { if (REPO) a.href = REPO; });

  const nav = $("#nav"), bar = $("#progress");
  const onScroll = () => {
    nav.classList.toggle("scrolled", scrollY > 12);
    const h = document.documentElement.scrollHeight - innerHeight;
    bar.style.width = `${h > 0 ? (scrollY / h) * 100 : 0}%`;
  };
  addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  document.addEventListener("pointermove", (e) => {
    const el = e.target.closest && e.target.closest(".spot");
    if (!el) return;
    const r = el.getBoundingClientRect();
    el.style.setProperty("--mx", `${e.clientX - r.left}px`);
    el.style.setProperty("--my", `${e.clientY - r.top}px`);
  });

  const onVisible = (el, fn, threshold = 0.25) => {
    if (!el) return;
    const io = new IntersectionObserver((ents) => ents.forEach((x) => { if (x.isIntersecting) { io.disconnect(); fn(); } }), { threshold });
    io.observe(el);
  };
  const rio = new IntersectionObserver((ents) => ents.forEach((x) => {
    if (x.isIntersecting) { x.target.classList.add("in"); rio.unobserve(x.target); }
  }), { threshold: 0.12, rootMargin: "0px 0px -40px 0px" });
  $$(".reveal").forEach((el) => rio.observe(el));

  const links = $$(".links a");
  const sio = new IntersectionObserver((ents) => ents.forEach((x) => {
    if (x.isIntersecting) links.forEach((a) => a.classList.toggle("active", a.getAttribute("href") === `#${x.target.id}`));
  }), { rootMargin: "-45% 0px -50% 0px" });
  ["how", "demo", "proof", "ledger", "limits"].forEach((id) => { const s = document.getElementById(id); if (s) sio.observe(s); });

  $$(".copy").forEach((b) => b.addEventListener("click", () => {
    navigator.clipboard && navigator.clipboard.writeText(b.dataset.copy).then(() => {
      b.textContent = "copied"; setTimeout(() => { b.textContent = "copy"; }, 1400);
    });
  }));

  function countTo(el, to, { dur = 1400, suffix = "", from = 0 } = {}) {
    if (!el) return;
    if (REDUCE) { el.textContent = `${to}${suffix}`; return; }
    const t0 = performance.now();
    const step = (t) => {
      const p = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - p, 3);
      el.textContent = `${Math.round(from + (to - from) * e)}${suffix}`;
      if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  function wilson(k, n, z = 1.96) {
    if (!n) return [0, 0];
    const p = k / n, d = 1 + (z * z) / n, c = (p + (z * z) / (2 * n)) / d;
    const h = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
    return [Math.max(0, c - h), Math.min(1, c + h)];
  }
  const pct = (x) => `${Math.round(x * 100)}%`;

  // ───────────── hero terminal: replay of examples/CVE-2026-34847/report.json ─────────────
  function terminal(rep) {
    const el = $("#term");
    const v = rep.verification, a = rep.agent, s = (rep.spec || [])[0] || {};
    const legit = v.benign + v.tricky_benign + v.generic_benign;
    const legitOk = legit - v.benign_blocked - v.tricky_benign_blocked - v.generic_benign_blocked;
    const nSrc = (rep.inputs.advisory_sources || []).length;
    const steps = [
      { cmd: `python -m tourniquet.cli patch ${rep.cve} --agent ${a.version}` },
      { segs: [["[1/4] ", "d"], ["fetching the advisory and the fix for "], [rep.cve, "s"]], wait: 650 },
      { segs: [["      ↳ ", "d"], [`${nSrc} advisory sources · ${rep.inputs.advisory_chars.toLocaleString("en")} chars`], [rep.inputs.diff_chars ? ` · fix diff ${rep.inputs.diff_chars} chars` : " · no fix diff published", "d"]], wait: 380 },
      { segs: [["[2/4] ", "d"], ["agent "], [a.version, "v"], [" is writing the patch "], ["(advisory + fix diff + vendor code)", "d"]], wait: 700 },
      { segs: [["      ↳ spec  ", "d"], [s.vuln_class || "", "y"], [` · ${s.surface_scope} · ${(s.methods || []).join("/")} · ${(s.input_locations || []).join(",")}`]], wait: 900 },
      { segs: [["      ↳ ", "d"], [`${a.turns} turns · ${a.tests_used} self-tests · ${(rep.rules || []).length} rules · `], [a.model.split("/").pop(), "d"]], wait: 520 },
      { segs: [["[3/4] ", "d"], ["verifying the patch in "], ["Coraza", "s"], [" (no exploit needed)", "d"]], wait: 700 },
      { count: ["attacks blocked        ", v.attacks_blocked, v.attacks, "bad"], wait: 200 },
      { count: ["evasion variants       ", v.mutations_blocked, v.mutations, "bad"], wait: 200 },
      { count: ["legitimate passed      ", legitOk, legit, "ok"], wait: 200 },
      { segs: [["[4/4] ", "d"], ["writing the patch"]], wait: 650 },
      { segs: [["      ✓ ", "ok"], [`${rep.cve}.count.conf  `], [`sha256 ${rep.count_sha256.slice(0, 8)}…`, "d"]], wait: 260 },
      { segs: [["      ✓ ", "ok"], [`${rep.cve}.block.conf  `], [`sha256 ${rep.block_sha256.slice(0, 8)}…`, "d"]], wait: 260 },
      { segs: [["      decision ", "d"], [rep.decision, "ok"], [" · ship count mode first, then block", "d"]], wait: 400 },
    ];
    let run = 0;
    async function play() {
      const me = ++run;
      el.innerHTML = "";
      const caret = document.createElement("span"); caret.className = "caret";
      const line = (cls) => { const d = document.createElement("div"); if (cls) d.className = cls; el.appendChild(d); return d; };
      for (const st of steps) {
        if (me !== run) return;
        if (st.cmd) {
          const d = line(); d.innerHTML = '<span class="p">❯ </span><span class="c"></span>'; d.appendChild(caret);
          const c = $(".c", d);
          for (const ch of st.cmd) { if (me !== run) return; c.textContent += ch; await sleep(22 + Math.random() * 30); }
          await sleep(450);
          continue;
        }
        await sleep(st.wait || 300);
        if (me !== run) return;
        const d = line();
        if (st.count) {
          const [label, k, n, cls] = st.count;
          d.innerHTML = `<span class="d">      </span>${esc(label)}<span class="${cls}"><span class="num">0</span> / ${n}</span>  <span class="ok">✓</span>`;
          countTo($(".num", d), k, { dur: 650 });
          await sleep(500);
        } else {
          d.innerHTML = st.segs.map(([t, c]) => (c ? `<span class="${c}">${esc(t)}</span>` : esc(t))).join("");
        }
        d.appendChild(caret);
      }
    }
    onVisible(el, play, 0.2);
    $("#term-replay").addEventListener("click", play);
  }

  // ───────────── bento: spec, compiled rule, self-attack meters, hashes ─────────────
  function bento(rep, conf) {
    const s = (rep.spec || [])[0] || {};
    const inv = (s.invariant || "").length > 120 ? `${s.invariant.slice(0, 118)}…` : s.invariant;
    const kv = (k, val, last) => `  <span class="k">"${k}"</span>: ${Array.isArray(val)
      ? `[${val.map((x) => `<span class="s">"${esc(x)}"</span>`).join(", ")}]` : `<span class="s">"${esc(val)}"</span>`}${last ? "" : ","}`;
    $("#spec-code").innerHTML = ["{", kv("vuln_class", s.vuln_class), kv("surface_scope", s.surface_scope), kv("methods", s.methods || []),
      kv("input_locations", s.input_locations || []), kv("fix_kind", s.fix_kind), kv("invariant", inv, true), "}"].join("\n");

    const chain = conf.split("\n").filter((l) => l.trim()).slice(0, 3).join("\n");
    $("#rule-code").innerHTML = chain.split(/("(?:[^"\\]|\\.)*")/).map((part, i) => {
      if (i % 2) return `<span class="s">${esc(part).replace(/\b(deny|status:403)\b/g, '<span class="x">$1</span>').replace(/\b(id:\d+)/, '<span class="n">$1</span>')}</span>`;
      return esc(part).replace(/SecRule/g, '<span class="k">SecRule</span>');
    }).join("");

    const v = rep.verification;
    const legit = v.benign + v.tricky_benign + v.generic_benign;
    const legitOk = legit - v.benign_blocked - v.tricky_benign_blocked - v.generic_benign_blocked;
    const meters = [[v.attacks_blocked, v.attacks, "att"], [v.mutations_blocked, v.mutations, "mut"], [legitOk, legit, "ben"]];
    onVisible($("#meters"), () => {
      const fills = $$("#meters .bar i");
      meters.forEach(([k, n, key], i) => {
        const b = $(`[data-k="${key}"]`); b.innerHTML = `<span>0</span> / ${n}`;
        countTo($("span", b), k, { dur: 1600 });
        setTimeout(() => { fills[i].style.width = `${(k / n) * 100}%`; }, 60 + i * 180);
      });
    }, 0.4);
    setK("count-sha", `sha256 ${rep.count_sha256.slice(0, 12)}…`);
    setK("block-sha", `sha256 ${rep.block_sha256.slice(0, 12)}…`);
  }

  // ───────────── live replay: recorded gate proxy traffic, count mode then block mode ─────────────
  const MUT = { M1: "URL-encode", M2: "double URL-encode", M3: "case swap", M4: "parameter reorder", M5: "parameter pollution",
                M6: "whitespace", M7: "GET → POST", M8: "path normalisation" };
  function demoPlayer(demo) {
    const list = $("#reqs"), thumb = $("#seg-thumb"), btns = $$(".seg button");
    let run = 0, auto = true;
    const order = (reqs) => {
      const ben = reqs.filter((r) => r.kind.startsWith("benign")), atk = reqs.filter((r) => !r.kind.startsWith("benign"));
      const out = [];
      while (ben.length || atk.length) { out.push(...ben.splice(0, 2)); if (atk.length) out.push(atk.shift()); }
      return out;
    };
    const who = (r) => {
      if (r.kind.startsWith("benign")) {
        const val = r.id.split(".").pop().replace("+auth", "");
        return `legitimate user <em>· ${r.kind.includes("auth") ? "signed in" : "anonymous"} · ${esc(val)} value</em>`;
      }
      if (r.kind === "probe") return "hidden public exploit <em>· nuclei template</em>";
      const m = (r.id.split("~")[1] || "");
      return `evasion ${esc(m)} <em>· ${esc(MUT[m] || "mutation")}</em>`;
    };
    const setThumb = (mode) => {
      const b = btns.find((x) => x.dataset.mode === mode);
      btns.forEach((x) => x.classList.toggle("on", x === b));
      thumb.style.left = `${b.offsetLeft}px`; thumb.style.width = `${b.offsetWidth}px`;
      thumb.classList.toggle("block", mode === "block");
    };
    async function play(mode) {
      const me = ++run;
      setThumb(mode);
      const ph = demo.phases[mode], reqs = order(ph.requests);
      const nBen = reqs.filter((r) => r.kind.startsWith("benign")).length, nAtk = reqs.length - nBen;
      let ben = 0, atk = 0;
      $("#demo-status").innerHTML = mode === "count"
        ? `<b>COUNT</b> · log only · ${reqs.length} requests through <b>gate</b>`
        : `<b>BLOCK</b> · hot-reloaded · no restart`;
      $("#t-ben").textContent = `0/${nBen}`; $("#t-att").textContent = `0/${nAtk}`;
      $("#t-att-s").textContent = mode === "count" ? "HTTP 200 · logged, not blocked" : "HTTP 403 · blocked";
      $("#t-hits").textContent = "…"; $("#t-ms").textContent = "…";
      $("#tally-note").textContent = mode === "count"
        ? "Count mode only logs. Nothing is blocked yet: you watch the hit log for false positives on your real traffic first."
        : "Same patch, flipped to block mode by hot reload: the exploit and every evasion get 403, every legitimate user still gets 200.";
      list.innerHTML = "";
      for (const r of reqs) {
        if (me !== run) return;
        const isAtk = !r.kind.startsWith("benign");
        const row = document.createElement("div");
        row.className = `req${isAtk ? " attack" : ""}${isAtk && mode === "count" ? " logged" : ""}`;
        row.innerHTML = `<span class="m">${esc(r.method)}</span><span class="path">${esc(r.path)}</span><span class="who">${who(r)}</span>` +
          `<span class="tag ${isAtk ? (mode === "count" ? "log" : "atk") : "legit"}">${isAtk ? (mode === "count" ? "LOGGED" : "ATTACK") : "LEGIT"}</span>` +
          `<span class="st">···</span>`;
        list.prepend(row);
        while (list.children.length > 14) list.lastElementChild.remove();
        await sleep(isAtk ? 360 : 190);
        if (me !== run) return;
        const st = $(".st", row); st.textContent = r.status; st.classList.add(`s${r.status}`);
        if (isAtk) { if ((mode === "count" && r.status === 200) || (mode === "block" && r.status === 403)) atk++; $("#t-att").textContent = `${atk}/${nAtk}`; }
        else { if (r.status === 200) ben++; $("#t-ben").textContent = `${ben}/${nBen}`; }
        await sleep(isAtk ? 260 : 110);
      }
      if (me !== run) return;
      $("#t-hits").textContent = ph.patch_hits;
      $("#t-ms").textContent = `${ph.median_ms} ms`;
      if (auto && mode === "count") { await sleep(1800); if (me === run && auto) play("block"); }
    }
    btns.forEach((b) => b.addEventListener("click", () => { auto = false; play(b.dataset.mode); }));
    $("#demo-replay").addEventListener("click", () => { auto = true; play("count"); });
    addEventListener("resize", () => setThumb(btns.find((x) => x.classList.contains("on")).dataset.mode));
    setThumb("count");
    onVisible($(".demo"), () => play("count"), 0.35);
  }

  // ───────────── ledgers: KPIs, coverage, agent chart ─────────────
  const POOLS = [["pool", "data/ledger.json", "Pool A · kill test (agent v2)"],
                 ["pool-b", "data/ledger-pool-b.json", "Pool B · kill test (agent v2)"],
                 ["pool-c", "data/ledger-pool-c.json", "Pool C · held out for v2 / v3"],
                 ["pool-d", "data/ledger-pool-d.json", "Pool D · held out for v4.1"],
                 ["pool-e", "data/ledger-pool-e.json", "Pool E · held out for v4.2 (Jul–Aug 2026)"],
                 ["pool-f", "data/ledger-pool-f.json", "Pool F · held out for v4.2 + v4.3 (Mar–Jun 2026)"],
                 ["pool-g", "data/ledger-pool-g.json", "Pool G · 2025 CVEs, templates from Mar 2026"],
                 ["live", "data/ledger-live.json", "Live · templates added from Dec 1"]];
  const KILL = ["pool", "pool-b"], HELD = ["pool-c", "live"], HELD4 = ["pool-d", "live"],
        HELD42 = ["pool-e", "pool-f", "pool-g", "live"], HELD43 = ["pool-f", "pool-g", "live"], COV = ["pool-e", "pool-f", "pool-g"];
  const isProt = (c) => c && c.probe_withheld !== false && /^PROTECTED_(SURGICAL|AUTH_GATE)$/.test(c.outcome);

  function protectedOf(leds, names, cond) {
    const have = leds.filter((l) => names.includes(l.pool) && (l.summary.by_condition || {})[cond] && !l.summary.by_condition[cond].development_only);
    if (!have.length) return null;
    const s = have.reduce((a, l) => a + l.summary.by_condition[cond].surgical_probe_withheld + (l.summary.by_condition[cond].auth_gate_probe_withheld || 0), 0);
    const n = have.reduce((a, l) => a + l.summary.by_condition[cond].headline_rows, 0);
    return { s, n };
  }

  function proof(leds) {
    // coverage on the 180 fresh exploits of pools E + F + G
    const cov = leds.filter((l) => COV.includes(l.pool));
    const n = cov.reduce((a, l) => a + (l.summary.baseline_measured || 0), 0);
    const crs = cov.reduce((a, l) => a + (l.summary.crs_pl1_blocked || 0), 0);
    const tqp = protectedOf(leds, COV, "E7");
    const tq = tqp ? tqp.s : 0;
    if (n) {
      setK("cov-n", n); setK("cov-crs", crs); setK("cov-tq", `+${tq}`); setK("cov-miss", n - crs - tq);
      $("#cov-legend").textContent = `${crs} → ${crs + tq} of ${n} (${pct(crs / n)} → ${pct((crs + tq) / n)})`;
      onVisible($("#cov-bar"), () => {
        const [a, b, c] = $$("#cov-bar i");
        a.style.width = `${(crs / n) * 100}%`; b.style.width = `${(tq / n) * 100}%`; c.style.width = `${((n - crs - tq) / n) * 100}%`;
      }, 0.5);
      const ringFg = $("#ring-fg"), C = 2 * Math.PI * 84;
      onVisible($(".ring-card"), () => {
        ringFg.style.strokeDashoffset = `${C * (1 - crs / n)}`;
        countTo($("#ring-pct"), Math.round((crs / n) * 100), { dur: 2000, suffix: "%" });
      }, 0.4);
      onVisible($(".kpi-grid"), () => {
        const a = $('[data-k="cov-a"]'), b = $('[data-k="cov-b"]');
        countTo(a, Math.round((crs / n) * 100), { suffix: "%" });
        countTo(b, Math.round(((crs + tq) / n) * 100), { suffix: "%", dur: 1900 });
      }, 0.3);
    }

    const v42 = protectedOf(leds, HELD42, "E7"), v43 = protectedOf(leds, HELD43, "E8");
    if (v42) {
      const [lo, hi] = wilson(v42.s, v42.n);
      setK("v42-ci", `${pct(lo)}–${pct(hi)}`);
      onVisible($(".kpi-grid"), () => { countTo($('[data-k="v42-s"]'), v42.s); countTo($('[data-k="v42-n"]'), v42.n, { dur: 900 }); }, 0.3);
    }
    if (v43) onVisible($(".kpi-grid"), () => { countTo($('[data-k="v43-s"]'), v43.s); countTo($('[data-k="v43-n"]'), v43.n, { dur: 900 }); }, 0.3);

    // paired v4.2 vs v4.3 on the same rows
    let pn = 0, pa = 0, pb = 0;
    leds.filter((l) => HELD43.includes(l.pool)).forEach((l) => {
      const dev = l.summary.development_conditions || {};
      if (dev.E7 || dev.E8) return;
      l.rows.forEach((r) => {
        const c7 = (r.conditions || {}).E7, c8 = (r.conditions || {}).E8;
        if (!c7 || !c8 || c7.probe_withheld === false || c8.probe_withheld === false || r.dev_exposed) return;
        pn++; if (isProt(c7) && !isProt(c8)) pa++; if (isProt(c8) && !isProt(c7)) pb++;
      });
    });
    if (pn) { setK("pair-n", pn); setK("pair-a", pa); setK("pair-b", pb); }

    const AG = [
      ["v2", "E3", HELD, "Gemini 3.5 Flash-Lite", "advisory + fix · pool C + live"],
      ["v3", "E5", HELD, "Gemini 3.5 Flash-Lite", "+ vendor code · pool C + live"],
      ["v4.1", "E6", HELD4, "Gemini 3.5 Flash-Lite", "spec-first + ensemble · pool D + live"],
      ["v4.2", "E7", HELD42, "Gemini 3.5 Flash-Lite", "pools E + F + G + live", "best"],
      ["v4.3", "E8", HELD43, "Nemotron 3 Ultra 550B", "pools F + G + live", "big"],
    ];
    const chart = $("#agent-chart");
    chart.innerHTML = AG.map(([name, cond, pools, model, where, cls]) => {
      const p = protectedOf(leds, pools, cond);
      if (!p) return "";
      const [lo, hi] = wilson(p.s, p.n), r = p.s / p.n;
      return `<div class="arow ${cls || ""}" data-w="${r}">
        <div class="who"><b>Agent ${esc(name)}${cls === "best" ? '<span class="pill-mini">DEFAULT</span>' : ""}</b><span>${esc(model)} · ${esc(where)}</span></div>
        <div class="track2"><div class="fill"></div><div class="ci" style="left:${lo * 100}%;width:${(hi - lo) * 100}%"></div></div>
        <div class="val">${p.s} / ${p.n}<small>${pct(r)} · CI ${pct(lo)}–${pct(hi)}</small></div></div>`;
    }).join("");
    onVisible(chart, () => $$(".arow", chart).forEach((row, i) => setTimeout(() => {
      row.classList.add("in"); $(".fill", row).style.width = `${Number(row.dataset.w) * 100}%`;
    }, i * 140)), 0.3);
  }

  // ───────────── evidence explorer ─────────────
  const OUTCOME = {
    "PROTECTED_SURGICAL": ["ok", "PROTECTED · surgical", "Blocks the hidden probe and its mutations; passes every same-endpoint benign twin."],
    "PROTECTED_AUTH_GATE": ["ok", "PROTECTED · auth gate", "Blocks the probe and its mutations; every authenticated request passes; anonymous access to this endpoint is blocked by design (authentication-class CVE)."],
    "PROTECTED_LOCKDOWN": ["warn", "LOCKDOWN · count mode", "Only an endpoint lockdown blocks the probe; it also hits legitimate traffic. Not counted as success."],
    "ABSTAIN:RESPONSE_ONLY": ["abstain", "abstain · no attacker input", "The probe is a bare request detected by its response: nothing to filter."],
    "ABSTAIN:UNSUPPORTED_TEMPLATE": ["abstain", "abstain · not replayable", "The probe depends on values from earlier responses; we do not guess them."],
    "ABSTAIN:COVERED_BY_CRS_PL1": ["info", "covered by stock CRS", "Stock OWASP CRS (PL1) already blocks the probe: no rule needed."],
    "ABSTAIN:ADVISORY_TOO_THIN": ["abstain", "abstain · advisory too thin", "The advisory and diff do not specify the attack surface well enough."],
    "ABSTAIN:NOT_WAF_PATCHABLE": ["abstain", "abstain · not WAF-patchable", "The exploit is indistinguishable from legitimate traffic at the edge."],
    "ABSTAIN:COMPILE_FAIL": ["bad", "rule did not compile", ""],
    "ABSTAIN:PROBE_NOT_BLOCKED": ["bad", "probe not blocked", "The frozen rule missed the hidden probe."],
    "ABSTAIN:MUTATION_FAIL": ["bad", "mutation bypass", ""],
    "ABSTAIN:BENIGN_HIT": ["bad", "blocked a legitimate twin", ""],
    "ABSTAIN:NO_BENIGN_EVIDENCE": ["abstain", "abstain · no benign twin", "The probe has no twin, so false positives cannot be checked."],
    "ABSTAIN:BENIGN_SELF_CHECK": ["abstain", "abstain · failed own benign check", "Every rule the agent submitted blocked legitimate values in its own pre-shipping check, so nothing shipped."],
    "ABSTAIN:NO_DECISION": ["bad", "no decision", "The agent made no valid decision within 7 turns."],
    "ABSTAIN:HASH_MISMATCH": ["bad", "hash mismatch", "The rule text changed after it was frozen."],
    "PENDING:BASELINE": ["pending", "pending · baseline", ""],
    "PENDING:AGENT": ["pending", "pending · agent", "Gap confirmed; waiting for the agent run."],
  };
  // row-level outcomes decided before any agent runs (the rest reach the agents)
  const TRIAGE = ["ABSTAIN:COVERED_BY_CRS_PL1", "ABSTAIN:RESPONSE_ONLY", "ABSTAIN:UNSUPPORTED_TEMPLATE", "ABSTAIN:NO_BENIGN_EVIDENCE", "PENDING:BASELINE"];
  const pill = (o) => { const [c, l] = OUTCOME[o] || ["pending", o]; return `<span class="pill ${c}">${esc(l)}</span>`; };
  const yn = (v, good) => v === true ? `<span class="${good ? "yes" : "no"}">blocked</span>`
    : v === false ? `<span class="${good ? "no" : "yes"}">missed</span>` : '<span class="na">—</span>';
  const leakTag = (c) => c && c.probe_withheld === false ? ' <span class="tag dim" title="probe values appear in what the agent saw: not counted">leak · not counted</span>' : "";
  const COND = { E1: "E1 · no-model heuristic", E2: "E2 · advisory only", E3: "E3 · agent v2 · advisory + fix", E4: "E4 · probe visible (ablation)",
    E5: "E5 · agent v3 · + vendor code", E6: "E6 · agent v4.1 · spec-first playbook + ensemble",
    E7: "E7 · agent v4.2 · any-credential auth gates, crossOrigin, global scope, robust fields",
    E8: "E8 · agent v4.3 · self-checked on legitimate variants of its own attacks (Nemotron 550B)" };

  function cell(r, cond, dev) {
    const c = r.conditions[cond];
    if (!c) return '<span class="na">—</span>';
    if (dev[cond]) return '<span class="na" title="development run, not a result">dev only</span>';
    return pill(c.outcome) + leakTag(c);
  }

  function condition(k, v) {
    const g = v.gates || {};
    const muts = Object.entries(g.mutations || {});
    const mutTxt = muts.length ? `${muts.filter(([, x]) => x).length}/${muts.length} still blocked` +
      (muts.some(([, x]) => !x) ? ` (bypassed: ${esc(muts.filter(([, x]) => !x).map(([n]) => n).join(", "))})` : "") : "—";
    const lat = (g.latency_us || {}).rule_only;
    return `<div class="cond">
      <div class="cond-h"><strong>${esc(COND[k] || k)}</strong> ${pill(v.outcome)} ${v.probe_withheld ? '<span class="tag">probe withheld</span>' : '<span class="tag dim">probe visible or leaked</span>'}</div>
      <p class="explain">${esc(v.explanation)}</p>
      ${v.seclang ? `<pre class="rule">${esc(v.seclang)}</pre>` : ""}
      <dl>
        <dt>Frozen</dt><dd>${esc(v.frozen_at)}${v.seclang_sha256 ? ` · sha256 <code>${esc(v.seclang_sha256.slice(0, 16))}…</code>` : ""}</dd>
        <dt>Coraza verdicts</dt><dd>probe ${esc(g.probe_blocked || "—")} blocked · mutations ${mutTxt} · benign twins ${esc(g.twins_blocked || "—")} blocked</dd>
        ${lat ? `<dt>Rule-only latency</dt><dd>p50 ${lat.p50} µs · p95 ${lat.p95} µs · p99 ${lat.p99} µs (n=${lat.n})</dd>` : ""}
        <dt>Proposer</dt><dd>${esc(v.model)}${(v.served_models || []).length ? ` (served: ${esc(v.served_models.join(", "))})` : ""} · ${v.turns ?? 0} turns · ${v.tests_used ?? 0} self-tests</dd>
      </dl></div>`;
  }

  const drawer = $("#drawer");
  const closeDrawer = () => { drawer.classList.remove("open"); drawer.setAttribute("aria-hidden", "true"); };
  $$("[data-close]", drawer).forEach((b) => b.addEventListener("click", closeDrawer));
  addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });

  function detail(led, cve) {
    const r = led.rows.find((x) => x.cve === cve);
    if (!r) return;
    const [, , why] = OUTCOME[r.outcome] || ["", r.outcome, ""];
    const conds = Object.entries(r.conditions || {});
    $("#detail").innerHTML = `
      <h3>${esc(r.cve)}</h3>
      <p class="note">${esc(r.name)}</p>
      <p>${pill(r.outcome)} <span class="note">${esc(why)}</span></p>
      <dl>
        <dt>Template</dt><dd><code>${esc(r.template_path)}</code> · added ${esc(r.added_at)} · sha256 <code>${esc(r.template_sha256.slice(0, 16))}…</code></dd>
        <dt>Probe</dt><dd>${esc(r.kind)} · ${esc(r.vuln_class)}${r.unsupported.length ? ` · not replayable: <code>${esc(r.unsupported.join(", "))}</code>` : ""}</dd>
        <dt>Stock CRS</dt><dd>PL1 ${yn(r.baseline.pl1, true)} · PL2 ${yn(r.baseline.pl2, true)}</dd>
        <dt>Advisory seen</dt><dd>${r.inputs.advisory_chars} chars from ${r.inputs.advisory_sources.map((u) => `<a href="${esc(u)}" rel="noopener">${esc(new URL(u).hostname)}</a>`).join(", ") || "—"}${r.inputs.advisory_removed.length ? ` · removed: ${esc(r.inputs.advisory_removed.join("; "))}` : ""}</dd>
        <dt>Fix diff seen</dt><dd>${r.inputs.diff_chars} chars · ${r.inputs.diff_files_kept} files kept, ${r.inputs.diff_files_removed} removed (tests/fixtures/docs)${r.inputs.fix_urls.map((u) => ` · <a href="${esc(u)}" rel="noopener">fix</a>`).join("")}</dd>
        <dt>Leak check</dt><dd>advisory only: ${r.leak.advisory_only === false ? '<span class="yes">no leak</span>' : esc(r.leak.advisory_only)} · advisory + fix: ${r.leak.advisory_plus_fix === false ? '<span class="yes">no leak</span>' : esc(r.leak.advisory_plus_fix)}</dd>
        <dt>Legitimate twins</dt><dd>${r.twins} frozen requests${r.twins_sha256 ? ` · sha256 <code>${esc(r.twins_sha256.slice(0, 16))}…</code>` : ""}</dd>
        ${r.dev_exposed ? `<dt>Development exposure</dt><dd class="warnline">${esc(r.dev_exposed)} — reported apart from the headline.</dd>` : ""}
      </dl>
      ${conds.length ? `<h4>Agent runs</h4>${conds.sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => condition(k, v)).join("")}` : '<p class="na">No agent run on this row.</p>'}`;
    drawer.classList.add("open"); drawer.setAttribute("aria-hidden", "false");
    $(".drawer-panel").scrollTop = 0;
  }

  function rows(led) {
    const dev = led.summary.development_conditions || {};
    // show only the agent columns that ran on this batch
    const present = ["E3", "E5", "E6", "E7", "E8"].filter((c) => led.rows.some((r) => (r.conditions || {})[c]));
    $$("th[data-c]").forEach((th) => { th.style.display = present.includes(th.dataset.c) ? "" : "none"; });
    const q = ($("#q").value || "").toLowerCase(), only = $("#only-agent").checked;
    const list = led.rows.filter((r) => {
      if (only && !(r.outcome.startsWith("PROTECTED") || Object.keys(r.conditions || {}).length || r.outcome === "PENDING:AGENT")) return false;
      return !q || [r.cve, r.name, r.outcome, r.vuln_class].join(" ").toLowerCase().includes(q);
    });
    $("#rows").innerHTML = list.map((r) => `
      <tr data-cve="${esc(r.cve)}">
        <td class="cve">${esc(r.cve)}</td><td class="what">${esc(r.name)}</td><td>${esc(r.vuln_class)}</td>
        <td>${yn(r.baseline.pl1, true)}</td><td>${yn(r.baseline.pl2, true)}</td><td>${r.twins || '<span class="na">0</span>'}</td>
        <td class="tri">${TRIAGE.includes(r.outcome) && !Object.keys(r.conditions || {}).length ? pill(r.outcome) : '<span class="tag">→ agents</span>'}</td>
        ${present.map((c) => `<td>${cell(r, c, dev)}</td>`).join("")}
      </tr>`).join("") || '<tr><td colspan="12" class="na">No row matches.</td></tr>';
    $$("#rows tr[data-cve]").forEach((tr) => tr.addEventListener("click", () => detail(led, tr.dataset.cve)));
  }

  function explorer(leds) {
    const sel = $("#pool-sel");
    sel.innerHTML = leds.map((l, i) => `<option value="${i}">${esc(l._label)}</option>`).join("");
    const head = leds.findIndex((l) => l.pool === "pool-f");
    if (head >= 0) { sel.value = String(head); $("#only-agent").checked = true; }
    const show = () => {
      const led = leds[Number(sel.value) || 0];
      $("#meta").textContent = `ledger ${led.generated_at} · manifest sha256 ${String(led.manifest_sha256).slice(0, 16)}… · nuclei-templates @ ${String(led.nuclei_commit).slice(0, 7)} · ${led.rows.length} CVEs`;
      rows(led);
    };
    show();
    sel.addEventListener("change", show);
    $("#q").addEventListener("input", show);
    $("#only-agent").addEventListener("change", show);
  }

  // ───────────── load ─────────────
  const json = (u) => fetch(u, { cache: "no-store" }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
  const text = (u) => fetch(u, { cache: "no-store" }).then((r) => (r.ok ? r.text() : "")).catch(() => "");

  Promise.all([json("data/example/report.json"), text("data/example/block.conf"), json("data/example/gate-demo.json")])
    .then(([rep, conf, demo]) => {
      if (rep) { terminal(rep); bento(rep, conf); }
      if (demo) demoPlayer(demo);
    });

  Promise.all(POOLS.map(([, url, label]) => json(url).then((l) => (l ? Object.assign(l, { _label: label }) : null))))
    .then((all) => {
      const leds = all.filter(Boolean);
      if (!leds.length) throw new Error("no ledger found");
      proof(leds);
      explorer(leds);
    })
    .catch((e) => { $("#rows").innerHTML = `<tr><td colspan="12">Could not load the ledgers: ${esc(e)}</td></tr>`; });
})();
