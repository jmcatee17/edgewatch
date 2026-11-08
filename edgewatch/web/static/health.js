/* System health: /api/health/detail. */
(() => {
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const set = (id, h) => { document.getElementById(id).innerHTML = h; };
  const t = (s) => (s ? esc(s.slice(0, 16).replace("T", " ")) + "Z" : "–");

  fetch("/api/health/detail").then((r) => r.json()).then((h) => {
    const ok = h.checks.filter((c) => c.ok).length;
    const f = h.frozen;
    set("h-stats", [
      [`${ok} / ${h.checks.length}`, "checks passing"],
      [esc(h.newest.nvd_published || "–"), "newest NVD publication"],
      [esc(h.newest.kev_added || "–"), "newest KEV addition"],
      [f ? esc(f.active) : "–", f ? `production · shadow ${esc(f.shadow || "none")} · frozen ${esc(f.frozen_at.slice(0, 10))}` : "nothing frozen"],
    ].map(([b, s]) => `<div class="stat"><b>${b}</b><span>${s}</span></div>`).join(""));
    set("c-hint", h.final_scored_at ? `test split scored ${esc(h.final_scored_at.slice(0, 10))}` : "test split not scored yet");
    set("h-checks", h.checks.map((c) => `<div class="rule-row"><span class="rule-mark ${c.ok ? "ok" : "no"}">${c.ok ? "✓" : "✕"}</span><div><b>${esc(c.check)}</b> <span>${esc(c.detail)}</span></div></div>`).join(""));
    const c = h.coverage, n = c.live_core || 0;
    const line = (label, v) => `<tr><td>${label}</td><td class="num"><span class="strong">${v ?? 0}</span></td><td class="num">${n ? Math.round(100 * (v || 0) / n) + "%" : "–"}</td></tr>`;
    set("h-cov", `<table><thead><tr><th>Stage</th><th class="num">CVEs</th><th class="num">Share</th></tr></thead><tbody>` +
      line("Live core edge CVEs", n) + line("Day-one snapshot", c.with_snapshot) + line("EPSS at publication", c.with_epss) +
      Object.keys(c).filter((k) => k.startsWith("scored_")).map((k) => line(`Scored by ${esc(k.slice(7))}`, c[k])).join("") +
      (c.explained != null ? line("Written brief (flagged only)", c.explained) : "") + "</tbody></table>");
    set("h-jobs", `<table><thead><tr><th>Job</th><th>Status</th><th>Finished</th><th class="num">Records</th><th>Message</th></tr></thead><tbody>` +
      h.jobs.map((j) => `<tr><td class="strong">${esc(j.job)}</td><td><span class="rule-mark ${j.status === "ok" ? "ok" : j.status === "error" ? "no" : ""}">${j.status === "ok" ? "✓" : j.status === "error" ? "✕" : "…"}</span> ${esc(j.status)}</td>
        <td class="mono">${t(j.finished_at || j.started_at)}</td><td class="num">${j.records ?? "–"}</td><td style="color:var(--text-3)">${esc((j.message || "").slice(0, 160))}</td></tr>`).join("") +
      "</tbody></table>");
  }).catch(console.error);
})();
