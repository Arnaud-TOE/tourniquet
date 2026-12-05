// Static ledger viewer. Reads the committed data/ledger*.json files; calls no model and no backend.
(function () {
  "use strict";
  const $ = (s) => document.querySelector(s);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  const OUTCOME = {
    "PROTECTED_SURGICAL": ["ok", "PROTECTED · surgical", "Blocks the hidden probe and its mutations; passes every same-endpoint benign twin."],
    "PROTECTED_AUTH_GATE": ["ok", "PROTECTED · auth gate", "Blocks the probe and its mutations; every authenticated request passes; anonymous access to this endpoint is blocked by design (authentication-class CVE)."],
    "PROTECTED_LOCKDOWN": ["warn", "LOCKDOWN · count mode", "Only an endpoint lockdown blocks the probe; it also hits legitimate traffic. Not counted as success."],
    "ABSTAIN:RESPONSE_ONLY": ["abstain", "abstain · no attacker input", "The probe is a bare request detected by its response: nothing to filter."],
    "ABSTAIN:UNSUPPORTED_TEMPLATE": ["abstain", "abstain · template not replayable", "The probe depends on values from earlier responses; we do not guess them."],
    "ABSTAIN:COVERED_BY_CRS_PL1": ["info", "covered by stock CRS", "Stock OWASP CRS (PL1) already blocks the probe: no rule needed."],
    "ABSTAIN:ADVISORY_TOO_THIN": ["abstain", "abstain · advisory too thin", "The advisory and diff do not specify the attack surface well enough."],
    "ABSTAIN:NOT_WAF_PATCHABLE": ["abstain", "abstain · not WAF-patchable", "The exploit is indistinguishable from legitimate traffic at the edge."],
    "ABSTAIN:COMPILE_FAIL": ["bad", "abstain · rule did not compile", ""],
    "ABSTAIN:PROBE_NOT_BLOCKED": ["bad", "abstain · probe not blocked", "The frozen rule missed the hidden probe."],
    "ABSTAIN:MUTATION_FAIL": ["bad", "abstain · mutation bypass", ""],
    "ABSTAIN:BENIGN_HIT": ["bad", "abstain · blocked benign twin", ""],
    "ABSTAIN:NO_BENIGN_EVIDENCE": ["abstain", "abstain · no benign twin", "The probe has no twin, so false positives cannot be checked."],
    "ABSTAIN:BENIGN_SELF_CHECK": ["abstain", "abstain · failed own benign check", "Every rule the agent submitted blocked legitimate values in its own pre-shipping check, so nothing shipped."],
    "ABSTAIN:NO_DECISION": ["bad", "abstain · no decision", "The agent made no valid decision within 7 turns."],
    "ABSTAIN:HASH_MISMATCH": ["bad", "abstain · hash mismatch", "The rule text changed after it was frozen."],
    "PENDING:BASELINE": ["pending", "pending · baseline", ""],
    "PENDING:AGENT": ["pending", "pending · agent", "Gap confirmed; waiting for the agent run."],
  };
  const pill = (o) => { const [c, l] = OUTCOME[o] || ["pending", o]; return `<span class="pill ${c}">${esc(l)}</span>`; };
  const yn = (v, blockedIsGood) => v === true ? `<span class="${blockedIsGood ? "yes" : "no"}">blocked</span>`
    : v === false ? `<span class="${blockedIsGood ? "no" : "yes"}">missed</span>` : `<span class="na">—</span>`;

  // Frozen batches of the same population. Pools A and B carried the pre-registered kill test (agent v2);
  // pool C and the live pool are held out for the agent v2 vs v3 comparison.
  const POOLS = [["pool", "data/ledger.json", "pool A (frozen, kill test)"],
                 ["pool-b", "data/ledger-pool-b.json", "pool B (frozen, kill test)"],
                 ["pool-c", "data/ledger-pool-c.json", "pool C (frozen, held out for v2 / v3)"],
                 ["pool-d", "data/ledger-pool-d.json", "pool D (frozen, held out for v4.1)"],
                 ["pool-e", "data/ledger-pool-e.json", "pool E (frozen, held out for v4.2)"],
                 ["pool-f", "data/ledger-pool-f.json", "pool F (frozen, held out for v4.3)"],
                 ["pool-g", "data/ledger-pool-g.json", "pool G (2025 CVEs, templates from Mar 2026; held out for v4.3)"],
                 ["live", "data/ledger-live.json", "live (templates added from Dec 1)"]];
  const KILL = ["pool", "pool-b"], HELD = ["pool-c", "live"], HELD4 = ["pool-d", "live"], HELD42 = ["pool-e", "live"], HELD43 = ["pool-f", "pool-g", "live"];

  function surgical(leds, names, cond) {
    const have = leds.filter((l) => names.includes(l.pool) && (l.summary.by_condition || {})[cond]
                                    && !l.summary.by_condition[cond].development_only);
    if (!have.length) return null;
    const s = have.reduce((a, l) => a + l.summary.by_condition[cond].surgical_probe_withheld
                                      + (l.summary.by_condition[cond].auth_gate_probe_withheld || 0), 0);
    const d = have.reduce((a, l) => a + l.summary.by_condition[cond].headline_rows, 0);
    return `${s}/${d}`;
  }

  function kpis(leds) {
    const all = leds.filter((l) => KILL.concat(HELD, HELD4, HELD42, HELD43).includes(l.pool));
    const sum = (f) => all.reduce((a, l) => a + (f(l.summary) || 0), 0);
    const m = sum((s) => s.baseline_measured);
    const items = [
      [m ? `${sum((s) => s.crs_pl1_blocked)}/${m}` : "—", "fresh CVE exploits blocked by stock OWASP CRS (PL1)"],
    ];
    const add = (v, l) => { if (v) items.push([v, l]); };
    const v43 = surgical(leds, HELD43, "E8");
    add(v43, "protected by agent v4.3 (current) on CVEs it never saw · pools F + G + live");
    add(surgical(leds, HELD42, "E7"), v43 ? "agent v4.2, same protocol · pool E + live"
                                          : "protected by agent v4.2 (current) on CVEs it never saw · pool E + live");
    add(surgical(leds, HELD4, "E6"), "agent v4.1, same protocol · pool D + live");
    const v2 = surgical(leds, HELD, "E3"), v3 = surgical(leds, HELD, "E5");
    add(v2 && v3 ? `${v2} · ${v3}` : null, "earlier agents v2 · v3 · pool C + live");
    add(surgical(leds, KILL.concat(HELD, ["pool-d", "pool-e", "pool-f", "pool-g"]), "E1"), "no-model heuristic (diff → rule)");
    $("#kpis").innerHTML = items.map(([v, l]) => `<div class="kpi"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join("");
  }

  const leakTag = (c) => c && c.probe_withheld === false
    ? ' <span class="tag dim" title="probe values appear in what the agent saw: not counted">leak · not counted</span>' : "";

  function cell(r, cond, devOnly) {
    const c = r.conditions[cond];
    if (!c) return '<span class="na">—</span>';
    if (devOnly[cond]) return '<span class="na" title="development run, not a result">dev only</span>';
    return pill(c.outcome) + leakTag(c);
  }

  function rows(led) {
    const devOnly = led.summary.development_conditions || {};
    const q = ($("#q").value || "").toLowerCase();
    const onlyAgent = $("#only-agent").checked;
    const list = led.rows.filter((r) => {
      if (onlyAgent && !(r.outcome.startsWith("PROTECTED") || Object.keys(r.conditions || {}).length || r.outcome === "PENDING:AGENT")) return false;
      if (!q) return true;
      return [r.cve, r.name, r.outcome, r.vuln_class].join(" ").toLowerCase().includes(q);
    });
    $("#rows").innerHTML = list.map((r) => `
      <tr data-cve="${esc(r.cve)}">
        <td class="cve">${esc(r.cve)}</td>
        <td class="what">${esc(r.name)}</td>
        <td>${esc(r.vuln_class)}</td>
        <td>${yn(r.baseline.pl1, true)}</td>
        <td>${yn(r.baseline.pl2, true)}</td>
        <td>${r.twins || '<span class="na">0</span>'}</td>
        <td>${pill((r.conditions.E3 || {}).outcome || r.outcome)}${leakTag(r.conditions.E3)}</td>
        <td>${cell(r, "E5", devOnly)}</td>
        <td>${cell(r, "E6", devOnly)}</td>
        <td>${cell(r, "E7", devOnly)}</td>
        <td>${cell(r, "E8", devOnly)}</td>
      </tr>`).join("");
    $("#rows").querySelectorAll("tr").forEach((tr) => tr.addEventListener("click", () => detail(led, tr.dataset.cve)));
  }

  const COND = { E1: "E1 · no-model heuristic", E2: "E2 · advisory only", E3: "E3 · advisory + fix · agent v2", E4: "E4 · probe visible (ablation)", E5: "E5 · advisory + fix + code reading · agent v3", E6: "E6 · spec-first playbook + ensemble · agent v4.1", E7: "E7 · any-credential auth gates, cross-origin, global scope, robust fields · agent v4.2", E8: "E8 · self-checked against legitimate variants of its own attacks, fix-kind-aware auth gates, WordPress routes · agent v4.3" };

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

  function detail(led, cve) {
    const r = led.rows.find((x) => x.cve === cve);
    if (!r) return;
    const [, label, why] = OUTCOME[r.outcome] || ["", r.outcome, ""];
    const conds = Object.entries(r.conditions || {});
    const el = $("#detail");
    el.classList.remove("hidden");
    el.innerHTML = `
      <h3>${esc(r.cve)} — ${esc(r.name)}</h3>
      <p>${pill(r.outcome)} <span class="note">${esc(why)}</span></p>
      <dl>
        <dt>Template</dt><dd><code>${esc(r.template_path)}</code> · added ${esc(r.added_at)} · sha256 <code>${esc(r.template_sha256.slice(0, 16))}…</code></dd>
        <dt>Probe</dt><dd>${esc(r.kind)} · ${esc(r.vuln_class)}${r.unsupported.length ? ` · not replayable: <code>${esc(r.unsupported.join(", "))}</code>` : ""}</dd>
        <dt>Stock CRS</dt><dd>PL1 ${yn(r.baseline.pl1, true)} · PL2 ${yn(r.baseline.pl2, true)}</dd>
        <dt>Advisory seen by agent</dt><dd>${r.inputs.advisory_chars} chars from ${r.inputs.advisory_sources.map((u) => `<a href="${esc(u)}" rel="noopener">${esc(new URL(u).hostname)}</a>`).join(", ") || "—"}${r.inputs.advisory_removed.length ? ` · removed: ${esc(r.inputs.advisory_removed.join("; "))}` : ""}</dd>
        <dt>Fix diff seen by agent</dt><dd>${r.inputs.diff_chars} chars · ${r.inputs.diff_files_kept} files kept, ${r.inputs.diff_files_removed} removed (tests/fixtures/docs)${r.inputs.fix_urls.map((u) => ` · <a href="${esc(u)}" rel="noopener">fix</a>`).join("")}</dd>
        <dt>Leak check</dt><dd>advisory only: ${r.leak.advisory_only === false ? '<span class="yes">no leak</span>' : esc(r.leak.advisory_only)} · advisory + fix: ${r.leak.advisory_plus_fix === false ? '<span class="yes">no leak</span>' : esc(r.leak.advisory_plus_fix)}</dd>
        <dt>Benign twins (frozen)</dt><dd>${r.twins} requests${r.twins_sha256 ? ` · sha256 <code>${esc(r.twins_sha256.slice(0, 16))}…</code>` : ""}</dd>
        ${r.dev_exposed ? `<dt>Development exposure</dt><dd class="warnline">${esc(r.dev_exposed)} — reported apart from the headline.</dd>` : ""}
      </dl>
      ${conds.length ? `<h4>Conditions</h4>${conds.sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => condition(k, v)).join("")}` : '<p class="na">No agent run yet.</p>'}`;
    el.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  Promise.all(POOLS.map(([name, url, label]) => fetch(url, { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null)).then((l) => (l ? Object.assign(l, { _label: label }) : null)).catch(() => null)))
    .then((all) => {
      const leds = all.filter(Boolean);
      if (!leds.length) throw new Error("no ledger found");
      kpis(leds);
      const sel = $("#pool-sel");
      sel.innerHTML = leds.map((l, i) => `<option value="${i}">${esc(l._label)}</option>`).join("");
      const hasE8 = leds.some((l) => l.pool === "pool-f" && (l.summary.by_condition || {}).E8);
      const head = leds.findIndex((l) => l.pool === (hasE8 ? "pool-f" : "pool-e"));  // current agent's held-out batch
      if (head >= 0) { sel.value = String(head); $("#only-agent").checked = true; }
      const show = () => {
        const led = leds[Number(sel.value) || 0];
        $("#meta").textContent = `Ledger ${led.generated_at} · manifest sha256 ${String(led.manifest_sha256).slice(0, 16)}… · nuclei-templates @ ${String(led.nuclei_commit).slice(0, 7)}`;
        $("#detail").classList.add("hidden");
        rows(led);
      };
      $("#legend").textContent = "Click a row for the evidence. Every count shows its denominator; abstentions stay in the table.";
      show();
      sel.addEventListener("change", show);
      $("#q").addEventListener("input", show);
      $("#only-agent").addEventListener("change", show);
    })
    .catch((e) => { $("#rows").innerHTML = `<tr><td colspan="11">Could not load the ledgers: ${esc(e)}</td></tr>`; });
})();
