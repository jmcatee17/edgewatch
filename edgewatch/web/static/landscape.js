/* Threat landscape: fetches /api/* and draws the panels. */
import { esc, pct, fmt, set, text, css, buttonGroup } from "./common.js";

const state = { period: "all" };
const charts = {};
const CATEGORY = {
  firewall_vpn: "Firewall / VPN", remote_access: "Remote access", router: "Router",
  adc_gateway: "ADC / gateway", email_gateway: "Email gateway", edge_mgmt: "Edge mgmt plane",
};
const DASH = '<span style="color:var(--text-3)">–</span>';
const api = (p) => fetch(p).then((r) => { if (!r.ok) throw new Error(`${p} ${r.status}`); return r.json(); });
const q = () => `period=${state.period}`;

Chart.defaults.font.family = css("--font");
Chart.defaults.font.size = 11;
Chart.defaults.color = css("--text-3");

// ---------------------------------------------------------------- chart and table helpers

function valueAxis(percent, stacked, mono) {
  return {
    beginAtZero: true, stacked, border: { display: false },
    grid: { color: css("--grid"), lineWidth: 1, drawTicks: false },
    ticks: { color: css("--text-3"), padding: 8, font: mono,
             ...(percent ? { maxTicksLimit: 6 } : { precision: 0 }),
             callback: (v) => (percent ? Math.round(v * 100) + "%" : Number(v).toLocaleString()) },
  };
}

function categoryAxis(horizontal, stacked, mono) {
  return {
    stacked, border: { color: css("--line-strong") }, grid: { display: false },
    ticks: { color: css("--text-2"), autoSkip: true, maxRotation: 0, padding: 6,
             font: horizontal ? { size: 11 } : mono },
  };
}

function options({ horizontal = false, percent = false, stacked = false } = {}) {
  const mono = { family: css("--mono"), size: 10.5 };
  const value = valueAxis(percent, stacked, mono), cat = categoryAxis(horizontal, stacked, mono);
  return {
    responsive: true, maintainAspectRatio: false, animation: { duration: 300 },
    indexAxis: horizontal ? "y" : "x",
    interaction: { mode: "index", intersect: false },
    plugins: {
      legend: { display: false },
      tooltip: {
        backgroundColor: "#0c0f12", borderColor: css("--line-strong"), borderWidth: 1, cornerRadius: 2,
        titleColor: css("--text"), bodyColor: css("--text-2"), titleFont: { weight: "600", size: 11.5 },
        bodyFont: { family: css("--mono"), size: 11 }, padding: 10, boxWidth: 8, boxHeight: 8, boxPadding: 4,
      },
    },
    scales: horizontal ? { x: value, y: cat } : { x: cat, y: value },
  };
}

function draw(id, config) {
  if (charts[id]) charts[id].destroy();
  charts[id] = new Chart(document.getElementById(id), config);
}

function table(id, cols, rows, empty = "No data for this period") {
  const head = cols.map(([h, c]) => `<th class="${c || ""}">${esc(h)}</th>`).join("");
  const body = rows.length
    ? rows.map((r) => "<tr>" + r.map((v, i) => `<td class="${cols[i][1] || ""}">${v}</td>`).join("") + "</tr>").join("")
    : `<tr><td colspan="${cols.length}" class="empty-row">${empty}</td></tr>`;
  set(id, `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`);
}

const barCell = (share, label) =>
  `<div class="bar-cell"><span>${label}</span><span class="track"><span class="fill" style="display:block;width:${Math.round((share || 0) * 100)}%"></span></span></div>`;
const catTag = (c) => (c ? `<span class="tag cat-${esc(c)}">${esc(CATEGORY[c] || c)}</span>` : "");
const sevClass = (s) => (s >= 9 ? "crit" : s >= 7 ? "high" : "med");
const sev = (s) => (s == null ? DASH : `<span class="sev ${sevClass(s)}">${Number(s).toFixed(1)}</span>`);

// ---------------------------------------------------------------- KPIs

function renderKpis(s) {
  text("k-share", pct(s.edge_share, 1));
  document.getElementById("k-share-meter").style.width = pct(s.edge_share || 0, 1);
  set("k-share-note", `<b>${fmt(s.kev_edge)}</b> of ${fmt(s.kev_total)} KEV entries`);
  text("k-edge", fmt(s.kev_edge));
  set("k-edge-note", state.period === "all" ? "All entries · trend: last 24 months" : "Added in period · trend: last 24 months");
  set("k-days", s.edge_median_days_to_kev == null ? "–" : `${fmt(Math.round(s.edge_median_days_to_kev))}<small>d</small>`);
  set("k-days-note", s.edge_days_sample
    ? `<b>${pct(s.edge_within_30d_share)}</b> within 30 days · n=${fmt(s.edge_days_sample)}` : "Needs CVE publication dates");
  text("k-ransom", fmt(s.edge_ransomware));
  set("k-ransom-note", s.kev_edge ? `<b>${pct(s.edge_ransomware / s.kev_edge)}</b> of edge entries · CISA flag` : "CISA known ransomware use");
}

function drawSpark(months) {
  const last = months.slice(-24);
  draw("spark", {
    type: "bar",
    data: { labels: last.map((m) => m.month), datasets: [{ data: last.map((m) => m.edge), backgroundColor: css("--edge"), barPercentage: 0.7, categoryPercentage: 1, borderRadius: 1 }] },
    options: { responsive: true, maintainAspectRatio: false, animation: false, events: [],
               plugins: { legend: { display: false }, tooltip: { enabled: false } },
               scales: { x: { display: false }, y: { display: false, beginAtZero: true } } },
  });
}

async function loadSummary(months) {
  renderKpis(await api(`/api/landscape/summary?${q()}`));
  drawSpark(months);
}

// ---------------------------------------------------------------- charts

function drawMonthly(rows) {
  draw("c-monthly", {
    type: "bar",
    data: {
      labels: rows.map((r) => r.month),
      datasets: [
        { label: "Edge", data: rows.map((r) => r.edge), backgroundColor: css("--edge"), maxBarThickness: 20, borderSkipped: "bottom" },
        { label: "Other", data: rows.map((r) => r.non_edge), backgroundColor: css("--other"), maxBarThickness: 20,
          borderColor: css("--panel"), borderWidth: { bottom: 2 }, borderSkipped: false, borderRadius: { topLeft: 2, topRight: 2 } },
      ],
    },
    options: options({ stacked: true }),
  });
  table("t-monthly", [["Month"], ["Edge", "num"], ["Other", "num"], ["Edge share", "num"]],
    rows.slice().reverse().map((r) => [esc(r.month), fmt(r.edge), fmt(r.non_edge), pct(r.edge / ((r.edge + r.non_edge) || 1), 1)]));
}

function hbar(id, rows, labelFn) {
  const opts = options({ horizontal: true });
  opts.plugins.tooltip.callbacks = {
    label: (ctx) => {
      const r = rows[ctx.dataIndex];
      return ` ${fmt(r.count)} entries` + (r.ransomware ? ` · ${fmt(r.ransomware)} ransomware` : "");
    },
  };
  draw(id, {
    type: "bar",
    data: { labels: rows.map(labelFn), datasets: [
      { label: "Entries", data: rows.map((r) => r.count), backgroundColor: css("--edge"), maxBarThickness: 14, borderRadius: 2, borderSkipped: "start" },
    ] },
    options: opts,
  });
}

async function loadBreakdowns() {
  const [vendors, cats] = await Promise.all([
    api(`/api/trends/kev?group_by=vendor&edge_only=true&limit=15&${q()}`),
    api(`/api/trends/kev?group_by=category&${q()}`),
  ]);
  hbar("c-vendors", vendors, (r) => r.name);
  hbar("c-cats", cats, (r) => CATEGORY[r.name] || r.name);
  table("t-vendors", [["Vendor"], ["Entries", "num"], ["Ransomware", "num"]],
    vendors.map((r) => [`<span class="strong">${esc(r.name)}</span>`, fmt(r.count), fmt(r.ransomware)]));
  table("t-cats", [["Class"], ["Entries", "num"], ["Ransomware", "num"]],
    cats.map((r) => [catTag(r.name), fmt(r.count), fmt(r.ransomware)]));
}

function drawHistogram(h) {
  const e = h.series.edge, o = h.series.non_edge;
  const opts = options({ percent: true });
  opts.plugins.tooltip.callbacks = {
    label: (ctx) => {
      const s = ctx.datasetIndex === 0 ? e : o;
      return ` ${ctx.dataset.label}: ${pct(s.shares[ctx.dataIndex], 1)} (${fmt(s.counts[ctx.dataIndex])})`;
    },
  };
  const ds = (label, s, color) => ({ label, data: s.shares, backgroundColor: color, maxBarThickness: 22,
    borderRadius: 2, borderSkipped: "bottom", categoryPercentage: 0.66, barPercentage: 0.92 });
  draw("c-hist", { type: "bar", data: { labels: h.buckets, datasets: [ds("Edge", e, css("--edge")), ds("Other", o, css("--other"))] }, options: opts });
}

async function loadTiming() {
  const [h, vendors] = await Promise.all([
    api(`/api/trends/time-to-kev?${q()}`), api(`/api/trends/time-to-kev/vendors?${q()}`),
  ]);
  const e = h.series.edge, o = h.series.non_edge;
  text("hist-hint", `share of entries by days to KEV · edge n=${fmt(e.n)} · other n=${fmt(o.n)}`);
  drawHistogram(h);
  table("t-hist", [["Days to KEV"], ["Edge", "num"], ["Edge %", "num"], ["Other", "num"], ["Other %", "num"]],
    h.buckets.map((b, i) => [esc(b), fmt(e.counts[i]), pct(e.shares[i], 1), fmt(o.counts[i]), pct(o.shares[i], 1)]));
  table("t-vendor-timing",
    [["Vendor"], ["CVEs", "num"], ["Median", "num"], ["≤30 days", "num"], ["Zero-day", "num"]],
    vendors.slice(0, 16).map((r) => [
      `<span class="strong">${esc(r.vendor)}</span>`, fmt(r.n),
      `${fmt(Math.round(r.median_days))}d`, barCell(r.within_30d_share, pct(r.within_30d_share)), pct(r.zero_day_share),
    ]));
}

// ---------------------------------------------------------------- recent additions

// The vulnerability name without the vendor's name in front ("Fortinet FortiOS ..." -> "FortiOS ...").
function withoutVendor(name, vendor) {
  const prefix = new RegExp("^" + (vendor || "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\s*", "i");
  return (name || "").replace(prefix, "");
}

function daysCell(d) {
  if (d == null) return DASH;
  return `<span class="${d <= 0 ? "delta-0" : ""}">${fmt(d)}</span>`;
}

function recentRow(r) {
  return [
    `<span class="mono">${esc(r.date_added)}</span>`,
    `<a class="mono" href="https://nvd.nist.gov/vuln/detail/${esc(r.cve_id)}" target="_blank" rel="noopener">${esc(r.cve_id)}</a>`,
    `<span class="strong">${esc(r.vendor)}</span> · ${esc(withoutVendor(r.vulnerability_name, r.vendor))}` +
      (r.known_ransomware === "Known" ? ' <span class="tag ransom">Ransomware</span>' : ""),
    catTag(r.edge_category),
    daysCell(r.days_to_kev),
    sev(r.cvss_score),
  ];
}

async function loadRecent() {
  const rows = await api("/api/kev/recent?edge_only=true&limit=25");
  table("t-recent", [["Added"], ["CVE"], ["Vendor / vulnerability"], ["Class"], ["Days", "num"], ["CVSS", "num"]],
    rows.map(recentRow));
}

// ---------------------------------------------------------------- dataset readiness

const SPLITS = ["train", "val", "test", "live"];
const GROUPS = [["core", "Core edge", "graded"], ["soho", "Consumer routers", "tracked"], ["all", "All CVEs", "training"]];

// Sum of field k over label rows of split sp in segment g ("all" = every segment).
const labelSum = (labels, g, sp, k) => labels.filter((r) => r.split === sp && (g === "all" || r.segment === g))
  .reduce((a, r) => a + (r[k] || 0), 0);

function readinessStats(d) {
  set("ready-stats", [
    [fmt(d.cves_nvd), "CVEs loaded from NVD"],
    [fmt(d.edge_in_scope), "Core edge CVEs in scope since Nov 2021"],
    [d.tagger_recall == null ? "–" : pct(d.tagger_recall, 1), `Tagger recall on edge KEV · n=${fmt(d.tagger_recall_n)}`],
    [`${fmt(d.modeling_snapshots)} / ${fmt(d.modeling_set)}`, "Modeling set: publication snapshots done"],
  ].map(([v, l]) => `<div class="stat"><b>${v}</b><span>${esc(l)}</span></div>`).join(""));
}

function readinessCallout(d) {
  if (!d.labels.length) {
    set("ready-callout", `<div class="notice">No labels yet. Load NVD with <code>edgewatch backfill</code>, then <code>edgewatch labels</code>. The panels above need only the KEV catalog.</div>`);
    return;
  }
  const core = labelSum(d.labels, "core", "train", "positives"), all = labelSum(d.labels, "all", "train", "positives");
  const ok = all >= 200;
  set("ready-callout", `<div class="notice ${ok ? "ok" : "warn"}">${d.primary_window}-day label · ` +
    `train positives: <b>${fmt(all)}</b> across all CVEs (model learns from these), <b>${fmt(core)}</b> in core edge (model is graded on these). ` +
    (ok ? "Checkpoint met." : "Below the ≈200 target.") + `</div>`);
}

function labelRow(labels, [g, name, role]) {
  const p = labelSum(labels, g, "train", "positives"), n = labelSum(labels, g, "train", "negatives");
  return [`<span class="strong">${name}</span>`, `<span class="tag">${role}</span>`,
    ...SPLITS.map((sp) => `${fmt(labelSum(labels, g, sp, "positives"))} / ${fmt(labelSum(labels, g, sp, "negatives"))}`),
    p + n ? pct(p / (p + n), 2) : "–"];
}

async function loadReadiness() {
  const d = await api("/api/dataset/summary");
  text("rules-version", `Edge rules ${d.rules_version}`);
  readinessStats(d);
  readinessCallout(d);
  table("t-labels", [["Segment"], ["Role"], ...SPLITS.map((s) => [`${s} pos / neg`, "num"]), ["Train rate", "num"]],
    d.labels.length ? GROUPS.map((grp) => labelRow(d.labels, grp)) : [], "Labels appear after the NVD backfill");
}

// ---------------------------------------------------------------- wiring

async function loadFiltered() {
  try {
    const months = await api(`/api/trends/kev?group_by=month&${q()}`);
    const allMonths = state.period === "all" ? months : await api("/api/trends/kev?group_by=month&period=24m");
    drawMonthly(months);
    await Promise.all([loadSummary(allMonths), loadBreakdowns(), loadTiming()]);
  } catch (e) { console.error(e); }
}

buttonGroup("#period", (v) => {
  state.period = v;
  loadFiltered();
});
document.querySelectorAll("[data-table]").forEach((b) => b.addEventListener("click", () => {
  const el = document.getElementById(b.dataset.table);
  el.hidden = !el.hidden;
  b.setAttribute("aria-pressed", String(!el.hidden));
}));

loadFiltered();
loadRecent().catch(console.error);
loadReadiness().catch(console.error);
