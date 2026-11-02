/* Threat landscape page: fetches /api/* and draws charts + tables. */
(() => {
  const state = { period: "all" };
  const charts = {};

  const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmt = (n) => (n == null ? "–" : Number(n).toLocaleString());
  const pct = (x, d = 0) => (x == null ? "–" : (x * 100).toFixed(d) + "%");
  const CATEGORY = {
    firewall_vpn: "Firewall / VPN", remote_access: "Remote access", router: "Router",
    adc_gateway: "ADC / gateway", email_gateway: "Email gateway", edge_mgmt: "Edge management",
  };
  const api = (path) => fetch(path).then((r) => { if (!r.ok) throw new Error(path + " " + r.status); return r.json(); });
  const q = (extra = "") => `period=${state.period}${extra}`;

  function baseOptions({ horizontal = false, percent = false, stacked = false } = {}) {
    const grid = css("--grid"), muted = css("--text-muted");
    const valueAxis = {
      beginAtZero: true, stacked, border: { display: false },
      grid: { color: grid, lineWidth: 1, drawTicks: false },
      ticks: { color: muted, padding: 8, ...(percent ? { maxTicksLimit: 6 } : { precision: 0 }), font: { size: 11 },
               callback: (v) => (percent ? Math.round(v * 100) + "%" : Number(v).toLocaleString()) },
    };
    const catAxis = {
      stacked, border: { color: css("--border") }, grid: { display: false },
      ticks: { color: css("--text-secondary"), font: { size: 11 }, autoSkip: true, maxRotation: 0 },
    };
    return {
      responsive: true, maintainAspectRatio: false, animation: { duration: 250 },
      indexAxis: horizontal ? "y" : "x",
      interaction: { mode: "index", intersect: false },
      plugins: {
        legend: { display: false },
        tooltip: {
          backgroundColor: css("--surface-1"), titleColor: css("--text-primary"), bodyColor: css("--text-secondary"),
          borderColor: css("--border"), borderWidth: 1, padding: 10, boxPadding: 4, usePointStyle: true,
        },
      },
      scales: horizontal ? { x: valueAxis, y: catAxis } : { x: catAxis, y: valueAxis },
    };
  }

  function draw(id, config) {
    if (charts[id]) charts[id].destroy();
    charts[id] = new Chart(document.getElementById(id), config);
  }

  function table(el, headers, rows) {
    const head = headers.map(([h, cls]) => `<th class="${cls || ""}">${esc(h)}</th>`).join("");
    const body = rows.length
      ? rows.map((r) => "<tr>" + r.map((c, i) => `<td class="${headers[i][1] || ""}">${c}</td>`).join("") + "</tr>").join("")
      : `<tr><td colspan="${headers.length}" class="muted">No data for this period.</td></tr>`;
    document.getElementById(el).innerHTML = `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
  }

  // ------------------------------------------------------------- sections

  async function loadSummary() {
    const s = await api(`/api/landscape/summary?${q()}`);
    document.getElementById("k-share").textContent = pct(s.edge_share);
    document.getElementById("k-share-note").textContent = `${fmt(s.kev_edge)} of ${fmt(s.kev_total)} KEV additions`;
    document.getElementById("k-edge").textContent = fmt(s.kev_edge);
    document.getElementById("k-edge-note").textContent = state.period === "all" ? "All entries in the catalog" : "Added in this period";
    document.getElementById("k-days").textContent = s.edge_median_days_to_kev == null ? "–" : fmt(Math.round(s.edge_median_days_to_kev));
    document.getElementById("k-days-note").textContent = s.edge_days_sample
      ? `${pct(s.edge_within_30d_share)} listed within 30 days (n=${fmt(s.edge_days_sample)})` : "Needs CVE publication dates";
    document.getElementById("k-ransom").textContent = fmt(s.edge_ransomware);
  }

  async function loadMonthly() {
    const rows = await api(`/api/trends/kev?group_by=month&${q()}`);
    const surface = css("--surface-1");
    draw("c-monthly", {
      type: "bar",
      data: {
        labels: rows.map((r) => r.month),
        datasets: [
          { label: "Edge", data: rows.map((r) => r.edge), backgroundColor: css("--series-edge"),
            maxBarThickness: 24, borderSkipped: "bottom", borderRadius: 0 },
          { label: "Other", data: rows.map((r) => r.non_edge), backgroundColor: css("--series-other"),
            maxBarThickness: 24, borderColor: surface, borderWidth: { bottom: 2 }, borderSkipped: false,
            borderRadius: { topLeft: 4, topRight: 4 } },
        ],
      },
      options: baseOptions({ stacked: true }),
    });
    table("t-monthly", [["Month"], ["Edge", "num"], ["Other", "num"], ["Edge share", "num"]],
      rows.slice().reverse().map((r) => [esc(r.month), fmt(r.edge), fmt(r.non_edge), pct(r.edge / (r.edge + r.non_edge))]));
  }

  async function loadBreakdowns() {
    const [vendors, cats] = await Promise.all([
      api(`/api/trends/kev?group_by=vendor&edge_only=true&limit=15&${q()}`),
      api(`/api/trends/kev?group_by=category&${q()}`),
    ]);
    const hbar = (id, rows, labelFn) => {
      const opts = baseOptions({ horizontal: true });
      opts.plugins.tooltip.callbacks = {
        label: (ctx) => {
          const r = rows[ctx.dataIndex];
          return ` ${fmt(r.count)} entries${r.ransomware ? `, ${fmt(r.ransomware)} ransomware-linked` : ""}`;
        },
      };
      draw(id, {
        type: "bar",
        data: { labels: rows.map(labelFn),
                datasets: [{ data: rows.map((r) => r.count), backgroundColor: css("--series-edge"),
                             maxBarThickness: 18, borderRadius: 4, borderSkipped: "start" }] },
        options: opts,
      });
    };
    hbar("c-vendors", vendors, (r) => r.name);
    hbar("c-cats", cats, (r) => CATEGORY[r.name] || r.name);
    table("t-vendors", [["Vendor"], ["Entries", "num"], ["Ransomware-linked", "num"]],
      vendors.map((r) => [esc(r.name), fmt(r.count), fmt(r.ransomware)]));
    table("t-cats", [["Category"], ["Entries", "num"], ["Ransomware-linked", "num"]],
      cats.map((r) => [esc(CATEGORY[r.name] || r.name), fmt(r.count), fmt(r.ransomware)]));
  }

  async function loadTiming() {
    const [h, vendors] = await Promise.all([
      api(`/api/trends/time-to-kev?${q()}`),
      api(`/api/trends/time-to-kev/vendors?${q()}`),
    ]);
    const e = h.series.edge, o = h.series.non_edge;
    document.getElementById("hist-sub").textContent =
      `Share of KEV entries by days from CVE publication to KEV addition (edge n=${fmt(e.n)}, other n=${fmt(o.n)})`;
    const opts = baseOptions({ percent: true });
    opts.plugins.tooltip.callbacks = {
      label: (ctx) => {
        const s = ctx.datasetIndex === 0 ? e : o;
        return ` ${ctx.dataset.label}: ${pct(s.shares[ctx.dataIndex], 1)} (${fmt(s.counts[ctx.dataIndex])})`;
      },
    };
    draw("c-hist", {
      type: "bar",
      data: {
        labels: h.buckets,
        datasets: [
          { label: "Edge", data: e.shares, backgroundColor: css("--series-edge"), maxBarThickness: 24,
            borderRadius: 4, borderSkipped: "bottom", categoryPercentage: 0.7, barPercentage: 0.9 },
          { label: "Other", data: o.shares, backgroundColor: css("--series-other"), maxBarThickness: 24,
            borderRadius: 4, borderSkipped: "bottom", categoryPercentage: 0.7, barPercentage: 0.9 },
        ],
      },
      options: opts,
    });
    table("t-hist", [["Days to KEV"], ["Edge", "num"], ["Edge share", "num"], ["Other", "num"], ["Other share", "num"]],
      h.buckets.map((b, i) => [esc(b), fmt(e.counts[i]), pct(e.shares[i], 1), fmt(o.counts[i]), pct(o.shares[i], 1)]));
    table("t-vendor-timing",
      [["Vendor"], ["CVEs", "num"], ["Median days", "num"], ["Within 30 days", "num"], ["Zero-day", "num"]],
      vendors.slice(0, 14).map((r) => [esc(r.vendor), fmt(r.n), fmt(Math.round(r.median_days)), pct(r.within_30d_share), pct(r.zero_day_share)]));
  }

  async function loadRecent() {
    const rows = await api("/api/kev/recent?edge_only=true&limit=12");
    table("t-recent",
      [["CVE"], ["Added"], ["Vendor"], ["Vulnerability"], ["Category"], ["Days after publication", "num"], ["CVSS", "num"]],
      rows.map((r) => [
        `<a class="mono" href="https://nvd.nist.gov/vuln/detail/${esc(r.cve_id)}" target="_blank" rel="noopener">${esc(r.cve_id)}</a>`,
        esc(r.date_added), esc(r.vendor),
        esc(r.vulnerability_name) + (r.known_ransomware === "Known" ? ' <span class="pill ransom">ransomware</span>' : ""),
        `<span class="pill">${esc(CATEGORY[r.edge_category] || r.edge_category || "")}</span>`,
        r.days_to_kev == null ? '<span class="muted">–</span>' : fmt(r.days_to_kev),
        r.cvss_score == null ? '<span class="muted">–</span>' : Number(r.cvss_score).toFixed(1),
      ]));
  }

  async function loadReadiness() {
    const d = await api("/api/dataset/summary");
    document.getElementById("rules-version").textContent = `edge rules ${d.rules_version}`;
    const snaps = Object.values(d.snapshots).reduce((a, b) => a + b, 0);
    const histSnaps = d.snapshots.nvd_history || 0;
    document.getElementById("ready-stats").innerHTML = [
      [fmt(d.cves_nvd), "CVEs loaded from NVD"],
      [fmt(d.edge_in_scope), "edge CVEs in scope (since Nov 2021)"],
      [d.tagger_recall == null ? "–" : pct(d.tagger_recall), `edge tagger recall on KEV (n=${fmt(d.tagger_recall_n)})`],
      [`${fmt(snaps)} / ${fmt(d.epss_scored)}`, `publication snapshots / EPSS scores${snaps ? ` · ${pct(histSnaps / snaps)} from NVD history` : ""}`],
    ].map(([v, l]) => `<div class="stat"><b>${v}</b><span>${esc(l)}</span></div>`).join("");

    const train = d.labels.filter((r) => r.split === "train");
    const callout = document.getElementById("ready-callout");
    if (!d.labels.length) {
      callout.innerHTML = `<div class="callout">No labels yet. Run <code>edgewatch backfill</code> to load NVD, then <code>edgewatch daily</code>. The charts above only need the KEV catalog.</div>`;
    } else {
      const best = train.reduce((a, r) => ((r.positives || 0) > (a?.positives || 0) ? r : a), null);
      const ok = best && best.positives >= 200;
      callout.innerHTML = `<div class="callout ${ok ? "" : "warn"}">${ok
        ? `Checkpoint met: ${fmt(best.positives)} edge positives in train at the ${best.window_days}-day window.`
        : `Below target: the best window has ${fmt(best?.positives || 0)} edge positives in train (target ≈200). Consider a longer window or a wider edge definition.`}</div>`;
    }
    const order = { train: 0, val: 1, test: 2, live: 3 };
    const rows = d.labels.slice().sort((a, b) => a.window_days - b.window_days || order[a.split] - order[b.split]);
    table("t-labels",
      [["Window"], ["Split"], ["Positives", "num"], ["Negatives", "num"], ["Pending", "num"], ["Positive rate", "num"]],
      rows.map((r) => {
        const done = (r.positives || 0) + (r.negatives || 0);
        return [`${r.window_days} days`, esc(r.split), fmt(r.positives || 0), fmt(r.negatives || 0), fmt(r.pending || 0),
                done ? pct((r.positives || 0) / done, 2) : "–"];
      }));
  }

  // ------------------------------------------------------------- wiring

  const loadFiltered = () => Promise.all([loadSummary(), loadMonthly(), loadBreakdowns(), loadTiming()])
    .catch((e) => console.error(e));

  document.querySelectorAll("#period button").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll("#period button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    state.period = b.dataset.v;
    loadFiltered();
  }));
  document.querySelectorAll(".toggle-table").forEach((b) => b.addEventListener("click", () => {
    const el = document.getElementById(b.dataset.table);
    el.hidden = !el.hidden;
    b.textContent = el.hidden ? "Show table" : "Hide table";
  }));
  const redraw = () => { loadFiltered(); };
  window.addEventListener("themechange", redraw);
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", redraw);

  loadFiltered();
  loadRecent().catch(console.error);
  loadReadiness().catch(console.error);
})();
