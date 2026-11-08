/* Model performance: leaderboard and diagnostics from /api/models/leaderboard. */
(() => {
  const state = { split: "val" };
  const charts = {};
  const css = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const pct = (x, d = 1) => (x == null ? "–" : (x * 100).toFixed(d) + "%");
  const set = (id, h) => { document.getElementById(id).innerHTML = h; };

  // Fixed color per model, so a model keeps its color whatever else is shown.
  const COLORS = { tabular: "#3987e5", epss: "#d95926", cvss: "#199e70", encoder: "#9085e9", llm: "#c98500",
                   ensemble: "#d55181" };
  const LABEL = { tabular: "Tabular (gradient boosting)", epss: "EPSS at publication", cvss: "CVSS severity",
                  encoder: "Encoder + head", llm: "LLM + LoRA", ensemble: "Ensemble" };
  // Family by registry family first (ensembles can have any name), then by name prefix.
  const familyOf = {};
  // Variants such as "encoder-lr2e5" share their family's color and label.
  const fam = (m) => (COLORS[m] ? m : familyOf[m] && COLORS[familyOf[m]] ? familyOf[m] : String(m).split("-")[0]);
  const color = (m) => COLORS[fam(m)] || "#8f8e86";
  const label = (m) => {
    if (LABEL[m]) return LABEL[m];
    const f = fam(m), base = LABEL[f];
    if (!base) return m;
    return String(m).startsWith(f + "-") ? `${base} · ${String(m).slice(f.length + 1)}` : base;
  };

  Chart.defaults.font.family = css("--font");
  Chart.defaults.font.size = 11;
  Chart.defaults.color = css("--text-3");

  const tooltip = () => ({
    backgroundColor: "#0c0f12", borderColor: css("--line-strong"), borderWidth: 1, cornerRadius: 2,
    titleColor: css("--text"), bodyColor: css("--text-2"), bodyFont: { family: css("--mono"), size: 11 },
    padding: 10, boxWidth: 8, boxHeight: 8, boxPadding: 4,
  });
  const axis = (pctAxis, title) => ({
    border: { display: false }, grid: { color: css("--grid"), drawTicks: false },
    title: title ? { display: true, text: title, color: css("--text-3"), font: { size: 10.5 } } : undefined,
    ticks: { color: css("--text-3"), padding: 6, font: { family: css("--mono"), size: 10.5 },
             callback: (v) => (pctAxis ? Math.round(v * 100) + "%" : v) },
  });
  function draw(id, cfg) { if (charts[id]) charts[id].destroy(); charts[id] = new Chart(document.getElementById(id), cfg); }
  const key = (id, models) => set(id, models.map((m) => `<span><i style="background:${color(m)}"></i>${esc(m)}</span>`).join(""));

  function ciBar(m) {
    const ci = m.ci && m.ci.recall_at_10pct;
    if (!ci) return "";
    const lo = Math.round(ci[0] * 100), hi = Math.round(ci[1] * 100), v = Math.round(m.recall_at_10pct * 100);
    return `<span class="ci"><span class="ci-range" style="left:${lo}%;width:${Math.max(hi - lo, 1)}%"></span>` +
           `<span class="ci-point" style="left:${v}%"></span></span><span class="ci-text">${lo}–${hi}%</span>`;
  }

  async function load() {
    const rows = (await fetch(`/api/models/leaderboard?split=${state.split}`).then((r) => r.json())).filter((r) => r.metrics);
    rows.forEach((r) => { if (r.family !== "baseline") familyOf[r.model] = r.family; });
    if (!rows.length) {
      set("banner", `<div class="notice ${state.split === "test" ? "" : "warn"}" style="margin-bottom:10px;border:1px solid var(--line);border-radius:3px">${
        state.split === "test"
          ? "Test results are locked until the final run (<code>edgewatch evaluate --final</code>), after the winner is chosen on validation."
          : "No model runs yet. Run <code>edgewatch evaluate</code> to train and grade the baselines."}</div>`);
      ["t-board", "rule"].forEach((id) => set(id, ""));
      Object.values(charts).forEach((c) => c.destroy());
      ["k-leader", "k-recall", "k-epss", "k-set"].forEach((id) => set(id, "–"));
      return;
    }
    const cov = rows[0].data.coverage || {};
    const c = cov[state.split];
    set("banner", c && c.snapshot_share < 0.9
      ? `<div class="notice warn" style="margin-bottom:10px;border:1px solid var(--line);border-radius:3px">Provisional: only ${pct(c.snapshot_share, 0)} of ${state.split} rows have day-one snapshots. The rest use today's record, which can leak later information. Re-run <code>edgewatch evaluate</code> after snapshots finish.</div>`
      : "");

    const lead = rows[0], epss = rows.find((r) => r.model === "epss");
    const m0 = lead.metrics;
    set("k-leader", esc(lead.model));
    set("k-leader-note", esc(label(lead.model)) + ` · run #${lead.run_id}`);
    set("k-recall", pct(m0.recall_at_10pct, 0));
    const ci = m0.ci && m0.ci.recall_at_10pct;
    set("k-recall-note", ci ? `90% range <b>${pct(ci[0], 0)}–${pct(ci[1], 0)}</b>` : "");
    if (epss && epss.metrics && lead.model !== "epss") {
      const d = m0.recall_at_10pct - epss.metrics.recall_at_10pct;
      set("k-epss", `${d >= 0 ? "+" : ""}${(d * 100).toFixed(0)}<small>pts</small>`);
      set("k-epss-note", `EPSS catches <b>${pct(epss.metrics.recall_at_10pct, 0)}</b> at the same budget`);
    } else {
      set("k-epss", "–"); set("k-epss-note", lead.model === "epss" ? "EPSS is leading" : "EPSS not run");
    }
    set("k-set", m0.n.toLocaleString());
    set("k-set-note", `<b>${m0.positives}</b> exploited · base rate ${pct(m0.base_rate)}`);

    // leaderboard
    const head = ["#", "Model", "Family", "Recall @10%", "90% range", "vs EPSS (paired)", "Recall @20%", "Avg precision", "Warned / caught", "Median warning", "Brier"];
    const numCols = new Set([0, 3, 6, 7, 8, 9, 10]);
    const vsCell = (r) => {
      const v = r.vs_epss;
      if (r.model === "epss") return '<span style="color:var(--text-3)">reference</span>';
      if (!v) return '<span style="color:var(--text-3)">–</span>';
      const sure = v.range[0] > 0 ? "ok" : v.range[1] < 0 ? "no" : "";
      return `<span class="vs ${sure}" title="Difference in recall @10% vs EPSS on the same resampled weeks; better in ${Math.round(v.p_better * 100)}% of resamples">` +
             `${v.diff >= 0 ? "+" : ""}${Math.round(v.diff * 100)} pts</span> <span style="color:var(--text-3)">(${Math.round(v.range[0] * 100)} to ${Math.round(v.range[1] * 100)})</span>`;
    };
    const body = rows.map((r, i) => {
      const m = r.metrics, l = m.lead || {};
      return [
        i + 1,
        `<span class="dot-key" style="background:${color(r.model)}"></span><span class="strong">${esc(r.model)}</span> <span style="color:var(--text-3)">${esc(label(r.model))}</span>`,
        `<span class="tag">${esc(r.family)}</span>`,
        `<span class="strong">${pct(m.recall_at_10pct)}</span>`,
        ciBar(m),
        vsCell(r),
        pct(m.recall_at_20pct), pct(m.avg_precision),
        `${l.with_warning ?? 0} / ${l.caught ?? 0}`,
        l.median_days_warning == null ? "–" : `${Math.round(l.median_days_warning)}d`,
        m.calibration ? m.calibration.brier.toFixed(3) : "–",
      ];
    });
    set("t-board", `<table><thead><tr>${head.map((h, i) => `<th class="${numCols.has(i) ? "num" : ""}">${h}</th>`).join("")}</tr></thead><tbody>` +
      body.map((r) => "<tr>" + r.map((v, i) => `<td class="${numCols.has(i) ? "num" : ""}">${v}</td>`).join("") + "</tr>").join("") + "</tbody></table>");

    // Charts: the top 4 candidates plus the EPSS and CVSS references (the table lists everything).
    const refs = rows.filter((r) => r.model === "epss" || r.model === "cvss");
    const charted = [...rows.filter((r) => !refs.includes(r) && !/smoke/.test(r.model)).slice(0, 4), ...refs];
    const allRows = rows;

    // catch curve
    const models = charted.map((r) => r.model);
    key("curve-key", models);
    draw("c-curve", {
      type: "line",
      data: { datasets: [
        ...charted.map((r) => ({ label: r.model, data: r.metrics.pr_curve.map((p) => ({ x: p.budget, y: p.recall })),
          borderColor: color(r.model), backgroundColor: color(r.model), borderWidth: 2, pointRadius: 0, tension: 0 })),
        { label: "random", data: [{ x: 0, y: 0 }, { x: 1, y: 1 }], borderColor: css("--line-strong"), borderDash: [4, 4], borderWidth: 1, pointRadius: 0 },
      ] },
      options: { responsive: true, maintainAspectRatio: false, animation: { duration: 250 },
        interaction: { mode: "nearest", axis: "x", intersect: false },
        plugins: { legend: { display: false }, tooltip: { ...tooltip(),
          callbacks: { title: (it) => `Reviewing ${Math.round(it[0].parsed.x * 100)}%`,
                       label: (ctx) => ` ${ctx.dataset.label}: ${pct(ctx.parsed.y, 0)} caught` } } },
        scales: { x: { type: "linear", min: 0, max: 1, ...axis(true, "share of core edge CVEs reviewed") },
                  y: { min: 0, max: 1, ...axis(true) } } },
    });

    // warning time
    draw("c-lead", {
      type: "bar",
      data: { labels: models, datasets: [
        { label: "Warned", data: charted.map((r) => r.metrics.lead.with_warning), backgroundColor: css("--edge"), maxBarThickness: 18, borderSkipped: "start" },
        { label: "Zero-day", data: charted.map((r) => r.metrics.lead.zero_day), backgroundColor: css("--other"), maxBarThickness: 18,
          borderColor: css("--panel"), borderWidth: { left: 2 }, borderSkipped: false, borderRadius: { topRight: 2, bottomRight: 2 } },
      ] },
      options: { indexAxis: "y", responsive: true, maintainAspectRatio: false, animation: { duration: 250 },
        plugins: { legend: { display: false }, tooltip: { ...tooltip(), callbacks: {
          afterBody: (it) => { const l = charted[it[0].dataIndex].metrics.lead;
            return l.median_days_warning == null ? "" : `median warning: ${Math.round(l.median_days_warning)} days`; } } } },
        scales: { x: { stacked: true, beginAtZero: true, ...axis(false), ticks: { ...axis(false).ticks, precision: 0 } },
                  y: { stacked: true, grid: { display: false }, border: { color: css("--line-strong") }, ticks: { color: css("--text-2") } } } },
    });

    // calibration
    const prob = charted.filter((r) => r.metrics.calibration);
    key("cal-key", prob.map((r) => r.model));
    // Exploitation is rare, so zoom both axes to the range the bins actually use.
    const calMax = Math.min(1, Math.max(0.05, ...prob.flatMap((r) => r.metrics.calibration.bins.flatMap((b) => [b.predicted, b.observed]))) * 1.15);
    draw("c-cal", {
      type: "line",
      data: { datasets: [
        ...prob.map((r) => ({ label: r.model, data: r.metrics.calibration.bins.map((b) => ({ x: b.predicted, y: b.observed, n: b.n })),
          borderColor: color(r.model), backgroundColor: color(r.model), borderWidth: 2, pointRadius: 4,
          pointBorderColor: css("--panel"), pointBorderWidth: 2 })),
        { label: "perfect", data: [{ x: 0, y: 0 }, { x: 1, y: 1 }], borderColor: css("--line-strong"), borderDash: [4, 4], borderWidth: 1, pointRadius: 0 },
      ] },
      options: { responsive: true, maintainAspectRatio: false, animation: { duration: 250 },
        plugins: { legend: { display: false }, tooltip: { ...tooltip(), callbacks: {
          label: (ctx) => ctx.raw.n ? ` ${ctx.dataset.label}: predicted ${pct(ctx.parsed.x)}, observed ${pct(ctx.parsed.y)} (n=${ctx.raw.n})` : "" } } },
        scales: { x: { type: "linear", min: 0, max: calMax, ...axis(true, "predicted") }, y: { min: 0, max: calMax, ...axis(true, "observed") } } },
    });

    // tabular features
    const tab = rows.find((r) => r.model === "tabular");
    const feats = ((tab && tab.top_features) || []).slice(0, 10);
    draw("c-feat", {
      type: "bar",
      data: { labels: feats.map((f) => f.feature), datasets: [{ data: feats.map((f) => f.importance), backgroundColor: color("tabular"), maxBarThickness: 14, borderRadius: 2, borderSkipped: "start" }] },
      options: { indexAxis: "y", responsive: true, maintainAspectRatio: false, animation: { duration: 250 },
        plugins: { legend: { display: false }, tooltip: { ...tooltip(), callbacks: { label: (c) => ` drop in avg precision when shuffled: ${c.parsed.x.toFixed(3)}` } } },
        scales: { x: { beginAtZero: true, ...axis(false) }, y: { grid: { display: false }, border: { color: css("--line-strong") },
                  ticks: { color: css("--text-2"), font: { family: css("--mono"), size: 10.5 } } } } },
    });

    // selection rule
    const contenders = rows.filter((r) => r.family !== "baseline" && !/smoke/.test(r.model));
    const best = contenders[0];
    const epssR = epss && epss.metrics ? epss.metrics.recall_at_10pct : null;
    const check = (ok, text) => `<div class="rule-row"><span class="rule-mark ${ok === null ? "" : ok ? "ok" : "no"}">${ok === null ? "○" : ok ? "✓" : "✕"}</span>${text}</div>`;
    set("rule", [
      check(null, "Primary: recall when reviewing the top 10% of core edge CVEs, on validation. Tie-break within 2 points: median warning days, then average precision."),
      check(best ? (best.vs_epss ? best.vs_epss.range[0] > 0 : best.metrics.recall_at_10pct > (epssR ?? 1)) : null,
        best ? `Best candidate <b>${esc(best.model)}</b> ${pct(best.metrics.recall_at_10pct)} vs EPSS ${pct(epssR)}` +
               (best.vs_epss ? `; paired difference ${Math.round(best.vs_epss.diff * 100)} pts, 90% range ${Math.round(best.vs_epss.range[0] * 100)} to ${Math.round(best.vs_epss.range[1] * 100)}. Passes only if the whole range is above zero.` : ".")
             : "No text models yet: the encoder and LLM arrive in Week 3. Until one beats EPSS, production uses the best baseline."),
      check(null, "Test split is scored once, after the winner is frozen, for the final report."),
      check(null, `Practical gate: score one day's new CVEs in under 10 minutes on this Mac.`),
    ].join(""));
  }

  // ---------------------------------------------------------------- rolling evaluation + decision
  async function loadRolling() {
    const v = await fetch("/api/models/rolling").then((r) => r.json());
    const rep = v.report;
    if (!rep || !rep.folds || !rep.folds.length) {
      set("t-roll", `<div class="notice" style="padding:12px 14px">Not run yet. <code>edgewatch rolling run</code> trains and grades every model on four half-years (2023H2 – 2025H1) for about three times the exploited CVEs validation has.</div>`);
      return v;
    }
    const folds = rep.folds;
    const tot = folds.reduce((a, f) => a + f.positives, 0), n = folds.reduce((a, f) => a + f.n, 0);
    set("roll-hint", `${folds.length} folds · ${tot} exploited of ${n.toLocaleString()} core edge CVEs · ranked within each half-year`);
    const names = Object.keys(rep.models).sort((a, b) =>
      ((rep.models[b].pooled || {}).recall_at_10pct || 0) - ((rep.models[a].pooled || {}).recall_at_10pct || 0));
    const sel = v.selection || {};
    const role = (m) => m === sel.active ? '<span class="tag" style="color:var(--good);border-color:var(--good)">active</span>'
                      : m === sel.shadow ? '<span class="tag">shadow</span>' : "";
    const famOf = (m) => rep.models[m].family === "baseline" ? m : rep.models[m].family;
    const head = ["Model", "Recall @10%", "90% range", "vs EPSS (paired)", "Avg precision", "Median warning", "Folds > EPSS",
                  ...folds.map((f) => {
                    const low = f.day_one_share != null && f.day_one_share < 0.8;
                    return `<span title="${f.start} to ${f.end} · ${f.n} graded · ${f.positives} exploited · ${f.day_one_share == null ? "?" : Math.round(f.day_one_share * 100)}% NVD day-one text">${f.name}${low ? "†" : ""}</span>` +
                           `<br><span style="color:var(--text-3);font-weight:400">${f.positives} expl</span>`;
                  })];
    const numFrom = 1;
    const rows = names.map((m) => {
      const r = rep.models[m], p = r.pooled || {}, vs = r.vs_epss, l = p.lead || {};
      const vsTxt = m === "epss" ? '<span style="color:var(--text-3)">reference</span>' : !vs ? "–" :
        `<span class="vs ${vs.range[0] > 0 ? "ok" : vs.range[1] < 0 ? "no" : ""}">${vs.diff >= 0 ? "+" : ""}${Math.round(vs.diff * 100)} pts</span> <span style="color:var(--text-3)">(${Math.round(vs.range[0] * 100)} to ${Math.round(vs.range[1] * 100)})</span>`;
      return [
        `<span style="white-space:nowrap"><span class="dot-key" style="background:${COLORS[famOf(m)] || "#8f8e86"}"></span><span class="strong">${esc(m)}</span> ${role(m)}</span>`,
        `<span class="strong">${pct(p.recall_at_10pct)}</span>`, ciBar(p), vsTxt, pct(p.avg_precision),
        l.median_days_warning == null ? "–" : `${Math.round(l.median_days_warning)}d`,
        r.folds_beating_epss == null ? "–" : `${r.folds_beating_epss} / ${folds.length}`,
        ...folds.map((f) => pct((r.by_fold[f.name] || {}).recall_at_10pct, 0)),
      ];
    });
    set("t-roll", `<table><thead><tr>${head.map((h, i) => `<th class="${i >= numFrom ? "num" : ""}">${h}</th>`).join("")}</tr></thead><tbody>` +
      rows.map((r) => "<tr>" + r.map((x, i) => `<td class="${i >= numFrom ? "num" : ""}">${x}</td>`).join("") + "</tr>").join("") + "</tbody></table>" +
      `<div class="notice" style="padding:8px 14px;color:var(--text-3)">Encoder seeds per fold: ${esc((rep.seeds || []).join(", ") || "none")}. ` +
      `† under 80% NVD day-one text: those CVEs are read from vendor (CNA) records, since NVD history starts about Nov 2023. ` +
      `Folds with true day-one text: ${esc((rep.day_one_folds || []).join(", "))}. Hover a fold for details.</div>`);
    return v;
  }

  function renderDecision(v) {
    const sel = v.selection, fz = v.frozen, fin = v.final;
    if (!sel) return false;
    const check = (ok, text) => `<div class="rule-row"><span class="rule-mark ${ok === null ? "" : ok ? "ok" : "no"}">${ok === null ? "○" : ok ? "✓" : "✕"}</span>${text}</div>`;
    const rowsHtml = [
      check(null, `Primary: recall at a 10% review budget, pooled over the rolling folds. Tie-break within 2 points: median warning, then average precision.`),
      check(null, `Decision (${esc(sel.created_at.slice(0, 10))}): <b>${esc(sel.active)}</b> active, <b>${esc(sel.shadow || "none")}</b> in shadow.`),
      ...sel.reasons.map((r) => check(null, esc(r))),
      check(fz ? true : null, fz ? `Frozen ${esc(fz.frozen_at.slice(0, 10))}: active run #${fz.active.run_id} (${esc(fz.active.model)})` +
                                  (fz.shadow ? `, shadow run #${fz.shadow.run_id} (${esc(fz.shadow.model)})` : "") +
                                  (fz.overridden ? " · overrides the rule's choice" : "")
                               : "Not frozen yet: <code>edgewatch freeze</code>"),
      check(fin ? true : null, fin ? `Test split scored once on ${esc(fin.scored_at.slice(0, 10))}: active ${pct(fin.rows.active.recall_at_10pct)} vs EPSS ${pct((fin.rows.epss || {}).recall_at_10pct)} recall @10%. See the Test tab.`
                                   : "Test split not scored yet: <code>edgewatch final</code>, once, after freezing."),
    ];
    set("rule", rowsHtml.join(""));
    set("rule-hint", "applied to the rolling evaluation · paired check vs EPSS");
    return true;
  }

  async function loadAll() {
    await load();
    const v = await loadRolling();
    renderDecision(v);
  }

  document.querySelectorAll("#split button").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll("#split button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    state.split = b.dataset.v;
    loadAll().catch(console.error);
  }));
  loadAll().catch(console.error);
})();
