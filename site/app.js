// Static ledger viewer. Reads data/ledger.json; calls no model and no backend.
(function () {
  "use strict";
  const $ = (s) => document.querySelector(s);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  const OUTCOME = {
    "PROTECTED_SURGICAL": ["ok", "PROTECTED · surgical", "Blocks the hidden probe and its mutations; passes every same-endpoint benign twin."],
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
    "ABSTAIN:NO_DECISION": ["bad", "abstain · no decision", "The agent made no valid decision within 7 turns."],
    "ABSTAIN:HASH_MISMATCH": ["bad", "abstain · hash mismatch", "The rule text changed after it was frozen."],
    "PENDING:BASELINE": ["pending", "pending · baseline", ""],
    "PENDING:AGENT": ["pending", "pending · agent", "Gap confirmed; waiting for the agent run."],
  };
  const pill = (o) => { const [c, l] = OUTCOME[o] || ["pending", o]; return `<span class="pill ${c}">${esc(l)}</span>`; };
  const yn = (v, blockedIsGood) => v === true ? `<span class="${blockedIsGood ? "yes" : "no"}">blocked</span>`
    : v === false ? `<span class="${blockedIsGood ? "no" : "yes"}">missed</span>` : `<span class="na">—</span>`;

  function kpis(s) {
    const n = s.pool_size, m = s.baseline_measured;
    const items = [
      [`${n}`, `frozen CVEs (eligible ${s.eligible ?? "?"})`],
      [m ? `${s.crs_pl1_blocked}/${m}` : "—", "probes blocked by stock CRS PL1"],
      [m ? `${s.crs_pl2_blocked}/${m}` : "—", "probes blocked by stock CRS PL2"],
      [`${s.logic}/${n}`, "logic-flaw class (no attack signature)"],
    ];
    const bc = s.by_condition || {};
    const cond = (k, label) => bc[k] ? [`${bc[k].surgical_probe_withheld}/${bc[k].headline_rows}`, label] : null;
    [cond("E3", "E3 surgical · probe withheld (headline)"), cond("E1", "E1 surgical · no-model heuristic"),
     cond("E2", "E2 surgical · advisory only")].forEach((x) => { if (x) items.push(x); });
    if (!bc.E3) items.push([`${(s.outcomes["PROTECTED_SURGICAL"] || 0)}`, "PROTECTED · surgical"]);
    $("#kpis").innerHTML = items.map(([v, l]) => `<div class="kpi"><div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`).join("");
  }

  function rows(led) {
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
        <td>${pill(r.outcome)}</td>
      </tr>`).join("");
    $("#rows").querySelectorAll("tr").forEach((tr) => tr.addEventListener("click", () => detail(led, tr.dataset.cve)));
  }

  const COND = { E1: "E1 · no-model heuristic", E2: "E2 · advisory only", E3: "E3 · advisory + fix (headline)", E4: "E4 · probe visible (ablation)" };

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

  fetch("data/ledger.json", { cache: "no-store" })
    .then((r) => r.json())
    .then((led) => {
      kpis(led.summary);
      $("#meta").textContent = `Ledger ${led.generated_at} · manifest sha256 ${String(led.manifest_sha256).slice(0, 16)}… · nuclei-templates @ ${String(led.nuclei_commit).slice(0, 7)}`;
      $("#legend").textContent = "Click a row for the evidence. Every count shows its denominator; abstentions stay in the table.";
      rows(led);
      $("#q").addEventListener("input", () => rows(led));
      $("#only-agent").addEventListener("change", () => rows(led));
    })
    .catch((e) => { $("#rows").innerHTML = `<tr><td colspan="7">Could not load data/ledger.json: ${esc(e)}</td></tr>`; });
})();
