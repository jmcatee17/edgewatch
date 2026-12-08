/* Model performance: leaderboard and diagnostics from /api/models/leaderboard. */
import { esc, set, css, getJSON, check, buttonGroup, pct as basePct } from "./common.js";

const pct = (x, d = 1) => basePct(x, d);
const state = { split: "val" };
const charts = {};

// Fixed color per model, so a model keeps its color whatever else is shown.
const COLORS = { tabular: "#3987e5", epss: "#d95926", cvss: "#199e70", encoder: "#9085e9", llm: "#c98500",
                 ensemble: "#d55181" };
const LABEL = { tabular: "Tabular (gradient boosting)", epss: "EPSS at publication", cvss: "CVSS severity",
                encoder: "Encoder + head", llm: "LLM + LoRA", ensemble: "Ensemble" };
const GREY = "#8f8e86";
const MUTED = (html) => `<span style="color:var(--text-3)">${html}</span>`;
const NOTICE_STYLE = "margin-bottom:10px;border:1px solid var(--line);border-radius:3px";
// Family by registry family first (ensembles can have any name), then by name prefix.
const familyOf = {};

// Variants such as "encoder-lr2e5" share their family's color and label.
function fam(m) {
  if (COLORS[m]) return m;
  const f = familyOf[m];
  return f && COLORS[f] ? f : String(m).split("-")[0];
}
const color = (m) => COLORS[fam(m)] || GREY;
function label(m) {
  if (LABEL[m]) return LABEL[m];
  const f = fam(m), base = LABEL[f];
  if (!base) return m;
  return String(m).startsWith(f + "-") ? `${base} · ${String(m).slice(f.length + 1)}` : base;
}
const signed = (x) => `${x >= 0 ? "+" : ""}${Math.round(x * 100)}`;
const range = (r) => `${Math.round(r[0] * 100)} to ${Math.round(r[1] * 100)}`;
const warnDays = (l) => (l.median_days_warning == null ? "–" : `${Math.round(l.median_days_warning)}d`);
const sureness = (v) => (v.range[0] > 0 ? "ok" : v.range[1] < 0 ? "no" : "");

Chart.defaults.font.family = css("--font");
Chart.defaults.font.size = 11;
Chart.defaults.color = css("--text-3");

// ---------------------------------------------------------------- chart helpers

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
const categoryAxis = (font) => ({ grid: { display: false }, border: { color: css("--line-strong") },
                                  ticks: { color: css("--text-2"), ...(font ? { font } : {}) } });
const diagonal = (name) => ({ label: name, data: [{ x: 0, y: 0 }, { x: 1, y: 1 }], borderColor: css("--line-strong"),
                              borderDash: [4, 4], borderWidth: 1, pointRadius: 0 });
const base = (plugins, scales, extra = {}) => ({
  ...extra, responsive: true, maintainAspectRatio: false, animation: { duration: 250 },
  plugins: { legend: { display: false }, tooltip: { ...tooltip(), callbacks: plugins } }, scales });
function draw(id, cfg) { if (charts[id]) charts[id].destroy(); charts[id] = new Chart(document.getElementById(id), cfg); }
const key = (id, models) => set(id, models.map((m) => `<span><i style="background:${color(m)}"></i>${esc(m)}</span>`).join(""));

function ciBar(m) {
  const ci = m.ci && m.ci.recall_at_10pct;
  if (!ci) return "";
  const lo = Math.round(ci[0] * 100), hi = Math.round(ci[1] * 100), v = Math.round(m.recall_at_10pct * 100);
  return `<span class="ci"><span class="ci-range" style="left:${lo}%;width:${Math.max(hi - lo, 1)}%"></span>` +
         `<span class="ci-point" style="left:${v}%"></span></span><span class="ci-text">${lo}–${hi}%</span>`;
}

function htmlTable(head, rows, isNum) {
  const cls = (i) => (isNum(i) ? "num" : "");
  return `<table><thead><tr>${head.map((h, i) => `<th class="${cls(i)}">${h}</th>`).join("")}</tr></thead><tbody>` +
    rows.map((r) => "<tr>" + r.map((v, i) => `<td class="${cls(i)}">${v}</td>`).join("") + "</tr>").join("") + "</tbody></table>";
}

// ---------------------------------------------------------------- leaderboard (one split)

function renderEmpty() {
  const msg = state.split === "test"
    ? "Test results are locked until the final run (<code>edgewatch evaluate --final</code>), after the winner is chosen on validation."
    : "No model runs yet. Run <code>edgewatch evaluate</code> to train and grade the baselines.";
  set("banner", `<div class="notice ${state.split === "test" ? "" : "warn"}" style="${NOTICE_STYLE}">${msg}</div>`);
  ["t-board", "rule"].forEach((id) => set(id, ""));
  Object.values(charts).forEach((c) => c.destroy());
  ["k-leader", "k-recall", "k-epss", "k-set"].forEach((id) => set(id, "–"));
}

function renderBanner(rows) {
  const c = (rows[0].data.coverage || {})[state.split];
  set("banner", c && c.snapshot_share < 0.9
    ? `<div class="notice warn" style="${NOTICE_STYLE}">Provisional: only ${pct(c.snapshot_share, 0)} of ${state.split} rows have day-one snapshots. The rest use today's record, which can leak later information. Re-run <code>edgewatch evaluate</code> after snapshots finish.</div>`
    : "");
}

function renderVsEpss(lead, epss) {
  if (epss && epss.metrics && lead.model !== "epss") {
    const d = lead.metrics.recall_at_10pct - epss.metrics.recall_at_10pct;
    set("k-epss", `${d >= 0 ? "+" : ""}${(d * 100).toFixed(0)}<small>pts</small>`);
    set("k-epss-note", `EPSS catches <b>${pct(epss.metrics.recall_at_10pct, 0)}</b> at the same budget`);
    return;
  }
  set("k-epss", "–");
  set("k-epss-note", lead.model === "epss" ? "EPSS is leading" : "EPSS not run");
}

function renderKpis(lead, epss) {
  const m0 = lead.metrics;
  set("k-leader", esc(lead.model));
  set("k-leader-note", esc(label(lead.model)) + ` · run #${lead.run_id}`);
  set("k-recall", pct(m0.recall_at_10pct, 0));
  const ci = m0.ci && m0.ci.recall_at_10pct;
  set("k-recall-note", ci ? `90% range <b>${pct(ci[0], 0)}–${pct(ci[1], 0)}</b>` : "");
  renderVsEpss(lead, epss);
  set("k-set", m0.n.toLocaleString());
  set("k-set-note", `<b>${m0.positives}</b> exploited · base rate ${pct(m0.base_rate)}`);
}

function vsCell(r) {
  const v = r.vs_epss;
  if (r.model === "epss") return MUTED("reference");
  if (!v) return MUTED("–");
  return `<span class="vs ${sureness(v)}" title="Difference in recall @10% vs EPSS on the same resampled weeks; better in ${Math.round(v.p_better * 100)}% of resamples">` +
         `${signed(v.diff)} pts</span> ${MUTED(`(${range(v.range)})`)}`;
}

function boardRow(r, i) {
  const m = r.metrics, l = m.lead || {};
  return [
    i + 1,
    `<span class="dot-key" style="background:${color(r.model)}"></span><span class="strong">${esc(r.model)}</span> ${MUTED(esc(label(r.model)))}`,
    `<span class="tag">${esc(r.family)}</span>`,
    `<span class="strong">${pct(m.recall_at_10pct)}</span>`,
    ciBar(m),
    vsCell(r),
    pct(m.recall_at_20pct), pct(m.avg_precision),
    `${l.with_warning ?? 0} / ${l.caught ?? 0}`,
    warnDays(l),
    m.calibration ? m.calibration.brier.toFixed(3) : "–",
  ];
}

const BOARD_HEAD = ["#", "Model", "Family", "Recall @10%", "90% range", "vs EPSS (paired)", "Recall @20%", "Avg precision", "Warned / caught", "Median warning", "Brier"];
const BOARD_NUM = new Set([0, 3, 6, 7, 8, 9, 10]);
const renderBoard = (rows) => set("t-board", htmlTable(BOARD_HEAD, rows.map(boardRow), (i) => BOARD_NUM.has(i)));

// The top 4 candidates plus the EPSS and CVSS references (the table lists everything).
function chartedRows(rows) {
  const refs = rows.filter((r) => r.model === "epss" || r.model === "cvss");
  return [...rows.filter((r) => !refs.includes(r) && !/smoke/.test(r.model)).slice(0, 4), ...refs];
}

function drawCurve(charted) {
  key("curve-key", charted.map((r) => r.model));
  draw("c-curve", {
    type: "line",
    data: { datasets: [
      ...charted.map((r) => ({ label: r.model, data: r.metrics.pr_curve.map((p) => ({ x: p.budget, y: p.recall })),
        borderColor: color(r.model), backgroundColor: color(r.model), borderWidth: 2, pointRadius: 0, tension: 0 })),
      diagonal("random"),
    ] },
    options: base({ title: (it) => `Reviewing ${Math.round(it[0].parsed.x * 100)}%`,
                    label: (ctx) => ` ${ctx.dataset.label}: ${pct(ctx.parsed.y, 0)} caught` },
      { x: { type: "linear", min: 0, max: 1, ...axis(true, "share of core edge CVEs reviewed") },
        y: { min: 0, max: 1, ...axis(true) } },
      { interaction: { mode: "nearest", axis: "x", intersect: false } }),
  });
}

function drawLead(charted) {
  const leadNote = (it) => {
    const l = charted[it[0].dataIndex].metrics.lead;
    return l.median_days_warning == null ? "" : `median warning: ${Math.round(l.median_days_warning)} days`;
  };
  draw("c-lead", {
    type: "bar",
    data: { labels: charted.map((r) => r.model), datasets: [
      { label: "Warned", data: charted.map((r) => r.metrics.lead.with_warning), backgroundColor: css("--edge"), maxBarThickness: 18, borderSkipped: "start" },
      { label: "Zero-day", data: charted.map((r) => r.metrics.lead.zero_day), backgroundColor: css("--other"), maxBarThickness: 18,
        borderColor: css("--panel"), borderWidth: { left: 2 }, borderSkipped: false, borderRadius: { topRight: 2, bottomRight: 2 } },
    ] },
    options: base({ afterBody: leadNote },
      { x: { stacked: true, beginAtZero: true, ...axis(false), ticks: { ...axis(false).ticks, precision: 0 } },
        y: { stacked: true, ...categoryAxis() } },
      { indexAxis: "y" }),
  });
}

// Exploitation is rare, so zoom both axes to the range the bins actually use.
const calibrationMax = (prob) => Math.min(1, Math.max(0.05, ...prob.flatMap((r) =>
  r.metrics.calibration.bins.flatMap((b) => [b.predicted, b.observed]))) * 1.15);

function drawCalibration(charted) {
  const prob = charted.filter((r) => r.metrics.calibration);
  key("cal-key", prob.map((r) => r.model));
  const calMax = calibrationMax(prob);
  draw("c-cal", {
    type: "line",
    data: { datasets: [
      ...prob.map((r) => ({ label: r.model, data: r.metrics.calibration.bins.map((b) => ({ x: b.predicted, y: b.observed, n: b.n })),
        borderColor: color(r.model), backgroundColor: color(r.model), borderWidth: 2, pointRadius: 4,
        pointBorderColor: css("--panel"), pointBorderWidth: 2 })),
      diagonal("perfect"),
    ] },
    options: base({ label: (ctx) => ctx.raw.n ? ` ${ctx.dataset.label}: predicted ${pct(ctx.parsed.x)}, observed ${pct(ctx.parsed.y)} (n=${ctx.raw.n})` : "" },
      { x: { type: "linear", min: 0, max: calMax, ...axis(true, "predicted") }, y: { min: 0, max: calMax, ...axis(true, "observed") } }),
  });
}

function drawFeatures(rows) {
  const tab = rows.find((r) => r.model === "tabular");
  const feats = ((tab && tab.top_features) || []).slice(0, 10);
  draw("c-feat", {
    type: "bar",
    data: { labels: feats.map((f) => f.feature), datasets: [{ data: feats.map((f) => f.importance), backgroundColor: color("tabular"), maxBarThickness: 14, borderRadius: 2, borderSkipped: "start" }] },
    options: base({ label: (c) => ` drop in avg precision when shuffled: ${c.parsed.x.toFixed(3)}` },
      { x: { beginAtZero: true, ...axis(false) }, y: categoryAxis({ family: css("--mono"), size: 10.5 }) },
      { indexAxis: "y" }),
  });
}

// ---------------------------------------------------------------- selection rule (before a decision exists)

function candidateCheck(best, epssR) {
  if (!best) {
    return check(null, "No text models yet: the encoder and LLM arrive in Week 3. Until one beats EPSS, production uses the best baseline.");
  }
  const v = best.vs_epss;
  const ok = v ? v.range[0] > 0 : best.metrics.recall_at_10pct > (epssR ?? 1);
  const paired = v ? `; paired difference ${Math.round(v.diff * 100)} pts, 90% range ${range(v.range)}. Passes only if the whole range is above zero.` : ".";
  return check(ok, `Best candidate <b>${esc(best.model)}</b> ${pct(best.metrics.recall_at_10pct)} vs EPSS ${pct(epssR)}` + paired);
}

function renderRule(rows, epss) {
  const best = rows.filter((r) => r.family !== "baseline" && !/smoke/.test(r.model))[0];
  const epssR = epss && epss.metrics ? epss.metrics.recall_at_10pct : null;
  set("rule", [
    check(null, "Primary: recall when reviewing the top 10% of core edge CVEs, on validation. Tie-break within 2 points: median warning days, then average precision."),
    candidateCheck(best, epssR),
    check(null, "Test split is scored once, after the winner is frozen, for the final report."),
    check(null, `Practical gate: score one day's new CVEs in under 10 minutes on this Mac.`),
  ].join(""));
}

async function load() {
  const rows = (await getJSON(`/api/models/leaderboard?split=${state.split}`)).filter((r) => r.metrics);
  rows.forEach((r) => { if (r.family !== "baseline") familyOf[r.model] = r.family; });
  if (!rows.length) {
    renderEmpty();
    return;
  }
  const epss = rows.find((r) => r.model === "epss");
  renderBanner(rows);
  renderKpis(rows[0], epss);
  renderBoard(rows);
  const charted = chartedRows(rows);
  drawCurve(charted);
  drawLead(charted);
  drawCalibration(charted);
  drawFeatures(rows);
  renderRule(rows, epss);
}

// ---------------------------------------------------------------- rolling evaluation + decision

function foldHead(f) {
  const low = f.day_one_share != null && f.day_one_share < 0.8;
  const share = f.day_one_share == null ? "?" : Math.round(f.day_one_share * 100);
  return `<span title="${f.start} to ${f.end} · ${f.n} graded · ${f.positives} exploited · ${share}% NVD day-one text">${f.name}${low ? "†" : ""}</span>` +
         `<br><span style="color:var(--text-3);font-weight:400">${f.positives} expl</span>`;
}

function roleTag(m, sel) {
  if (m === sel.active) return '<span class="tag" style="color:var(--good);border-color:var(--good)">active</span>';
  return m === sel.shadow ? '<span class="tag">shadow</span>' : "";
}

function rollingVs(m, vs) {
  if (m === "epss") return MUTED("reference");
  if (!vs) return "–";
  return `<span class="vs ${sureness(vs)}">${signed(vs.diff)} pts</span> ${MUTED(`(${range(vs.range)})`)}`;
}

function rollingRow(m, rep, sel) {
  const r = rep.models[m], p = r.pooled || {}, folds = rep.folds;
  const famOf = r.family === "baseline" ? m : r.family;
  return [
    `<span style="white-space:nowrap"><span class="dot-key" style="background:${COLORS[famOf] || GREY}"></span><span class="strong">${esc(m)}</span> ${roleTag(m, sel)}</span>`,
    `<span class="strong">${pct(p.recall_at_10pct)}</span>`, ciBar(p), rollingVs(m, r.vs_epss), pct(p.avg_precision),
    warnDays(p.lead || {}),
    r.folds_beating_epss == null ? "–" : `${r.folds_beating_epss} / ${folds.length}`,
    ...folds.map((f) => pct((r.by_fold[f.name] || {}).recall_at_10pct, 0)),
  ];
}

const recall = (rep, m) => (rep.models[m].pooled || {}).recall_at_10pct || 0;

function rollingTable(rep, sel) {
  const head = ["Model", "Recall @10%", "90% range", "vs EPSS (paired)", "Avg precision", "Median warning", "Folds > EPSS",
                ...rep.folds.map(foldHead)];
  const names = Object.keys(rep.models).sort((a, b) => recall(rep, b) - recall(rep, a));
  return htmlTable(head, names.map((m) => rollingRow(m, rep, sel)), (i) => i >= 1) +
    `<div class="notice" style="padding:8px 14px;color:var(--text-3)">Encoder seeds per fold: ${esc((rep.seeds || []).join(", ") || "none")}. ` +
    `† under 80% NVD day-one text: those CVEs are read from vendor (CNA) records, since NVD history starts about Nov 2023. ` +
    `Folds with true day-one text: ${esc((rep.day_one_folds || []).join(", "))}. Hover a fold for details.</div>`;
}

async function loadRolling() {
  const v = await getJSON("/api/models/rolling");
  const rep = v.report;
  if (!rep || !rep.folds || !rep.folds.length) {
    set("t-roll", `<div class="notice" style="padding:12px 14px">Not run yet. <code>edgewatch rolling run</code> trains and grades every model on four half-years (2023H2 – 2025H1) for about three times the exploited CVEs validation has.</div>`);
    return v;
  }
  const tot = rep.folds.reduce((a, f) => a + f.positives, 0), n = rep.folds.reduce((a, f) => a + f.n, 0);
  set("roll-hint", `${rep.folds.length} folds · ${tot} exploited of ${n.toLocaleString()} core edge CVEs · ranked within each half-year`);
  set("t-roll", rollingTable(rep, v.selection || {}));
  return v;
}

function frozenCheck(fz) {
  if (!fz) return check(null, "Not frozen yet: <code>edgewatch freeze</code>");
  return check(true, `Frozen ${esc(fz.frozen_at.slice(0, 10))}: active run #${fz.active.run_id} (${esc(fz.active.model)})` +
                     (fz.shadow ? `, shadow run #${fz.shadow.run_id} (${esc(fz.shadow.model)})` : "") +
                     (fz.overridden ? " · overrides the rule's choice" : ""));
}

function finalCheck(fin) {
  if (!fin) return check(null, "Test split not scored yet: <code>edgewatch final</code>, once, after freezing.");
  return check(true, `Test split scored once on ${esc(fin.scored_at.slice(0, 10))}: active ${pct(fin.rows.active.recall_at_10pct)} vs EPSS ${pct((fin.rows.epss || {}).recall_at_10pct)} recall @10%. See the Test tab.`);
}

function renderDecision(v) {
  const sel = v.selection;
  if (!sel) return false;
  set("rule", [
    check(null, `Primary: recall at a 10% review budget, pooled over the rolling folds. Tie-break within 2 points: median warning, then average precision.`),
    check(null, `Decision (${esc(sel.created_at.slice(0, 10))}): <b>${esc(sel.active)}</b> active, <b>${esc(sel.shadow || "none")}</b> in shadow.`),
    ...sel.reasons.map((r) => check(null, esc(r))),
    frozenCheck(v.frozen),
    finalCheck(v.final),
  ].join(""));
  set("rule-hint", "applied to the rolling evaluation · paired check vs EPSS");
  return true;
}

async function loadAll() {
  await load();
  renderDecision(await loadRolling());
}

buttonGroup("#split", (v) => {
  state.split = v;
  loadAll().catch(console.error);
});
loadAll().catch(console.error);
