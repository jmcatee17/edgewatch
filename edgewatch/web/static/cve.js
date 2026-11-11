/* One CVE: /api/cve/<id> (the same record Ask EdgeWatch's get_cve tool returns). */
(async () => {
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const set = (id, h) => { document.getElementById(id).innerHTML = h; };
  const id = document.getElementById("c-board").dataset.cve;
  const r = await fetch(`/api/cve/${encodeURIComponent(id)}`);
  if (!r.ok) { set("c-day1", `<div class="notice warn">${esc(id)} is not in the EdgeWatch database.</div>`); return; }
  const c = await r.json();
  const d = c.day_one;
  set("c-sub", `${esc(c.vendor || "")} ${esc(c.product || "")} · published ${esc(c.published)} · ${esc(c.segment || "")} · ${esc(c.split || "")}`);
  const kv = (k, v) => `<tr><td style="color:var(--text-3);white-space:nowrap">${k}</td><td class="strong">${v}</td></tr>`;
  const ctx = d.publication_context || {};
  set("c-day1", `<p style="margin:0 0 10px;color:var(--text)">${esc(d.description)}</p>
    <table>${kv("CVSS", `${esc(d.cvss_score_current ?? "–")} <span class="mono" style="color:var(--text-3)">${esc(d.cvss_vector || "")}</span>`)}
    ${kv("Weakness", esc((d.cwe_ids || []).join(", ") || "–"))}
    ${kv("EPSS at publication", d.epss_at_publication == null ? "–" : (d.epss_at_publication * 100).toFixed(2) + "% <span style='color:var(--text-3)'>(" + esc(d.epss_score_date) + ")</span>")}
    ${kv("Same-vendor CVEs nearby", ctx.same_vendor_cves_nearby == null ? "–" : `${ctx.same_vendor_cves_nearby} · ${esc(ctx.reading)}`)}
    ${kv("Snapshot", esc(d.source || "–"))}</table>`);
  const roles = Object.entries(c.scores || {});
  set("c-scores", roles.length ? `<table><thead><tr><th>Role</th><th>Model</th><th class="num">Rank</th></tr></thead><tbody>${roles.map(([role, s]) =>
    `<tr><td>${esc(role)}</td><td class="strong">${esc(s.model)}</td><td class="num">${s.flagged ? '<span class="tag" style="color:var(--accent);border-color:var(--accent)">flag</span> ' : ""}top ${esc(s.top_pct)}%</td></tr>`).join("")}</tbody></table>
    <div style="padding:8px 12px;color:var(--text-3);font-size:11.5px">${esc(roles[0][1].basis)}; ranked among ${esc(roles[0][1].ranked_among)}</div>`
    : `<div class="empty-row">No scores for this CVE.</div>`);
  set("c-brief", c.brief ? `<p style="margin:0;color:var(--text)">${esc(c.brief.text)}</p><div style="color:var(--text-3);font-size:11.5px;margin-top:8px">Base Llama 3.2 3B · prompt v${esc(c.brief.prompt_version)}</div>`
    : `<div style="color:var(--text-3)">No brief (briefs are written for flagged CVEs).</div>`);
  const h = c.hindsight;
  set("c-hind", h.in_kev
    ? `<p style="margin:0"><span class="tag ransom">KEV</span> Added ${esc(h.kev_date_added)}${h.days_to_kev != null ? `, ${esc(h.days_to_kev)} days after publication` : ""}.</p>
       <p style="color:var(--text-2)">${esc(h.kev_name || "")}</p><p style="color:var(--text-3);font-size:11.5px">Ransomware use: ${esc(h.known_ransomware || "Unknown")}</p>`
    : `<p style="margin:0;color:var(--text-2)">Not in CISA KEV as of the last refresh.</p>`);
})();
