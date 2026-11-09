/* Today's brief: /api/brief (ranked live CVEs + briefs) and /api/live/scorecard. */
(() => {
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const pct = (x, d = 0) => (x == null ? "–" : (x * 100).toFixed(d) + "%");
  const set = (id, h) => { document.getElementById(id).innerHTML = h; };
  const state = { days: 14, onlyFlag: false, data: null };
  try { state.days = +localStorage.getItem("ew-brief-days") || 14; } catch (e) { /* storage unavailable */ }

  const top = (p) => (p == null ? "–" : `top ${Math.max(1, Math.round((1 - p) * 100 + 0.5))}%`);
  const sev = (s) => (s == null ? "" : s >= 9 ? "crit" : s >= 7 ? "high" : "med");

  function rowHtml(r, i, roles) {
    const flagged = r.active_flagged;
    const inKev = r.kev_date_added;
    const shadow = roles.includes("shadow")
      ? `<span class="mono ${r.shadow_flagged ? "strong" : ""}" title="shadow model's rank">${top(r.shadow_pct)}</span>` : "";
    const flags = (r.brief_flags || []).length
      ? `<span class="tag" style="color:var(--warn)" title="automatic checks">check: ${esc(r.brief_flags.join(", "))}</span>` : "";
    const brief = r.brief
      ? `<div style="color:var(--text);margin:6px 0 2px;max-width:980px">${esc(r.brief)} ${flags}</div>`
      : flagged ? `<div style="color:var(--text-3);margin-top:4px">Brief pending (written by the daily job on the Mac).</div>` : "";
    return `<tr${flagged ? "" : ' style="opacity:.78"'}>
      <td class="num" style="vertical-align:top">${i + 1}</td>
      <td style="vertical-align:top;white-space:nowrap"><a class="mono" href="https://nvd.nist.gov/vuln/detail/${esc(r.cve_id)}" target="_blank" rel="noopener">${esc(r.cve_id)}</a>
        <div style="color:var(--text-3);font-size:11px">${esc(r.published)}</div></td>
      <td style="vertical-align:top"><span class="strong">${esc(r.edge_vendor || "")}</span> <span style="color:var(--text-3)">${esc(r.product || "")}</span>
        ${r.edge_category ? `<span class="tag cat-${esc(r.edge_category)}">${esc(r.edge_category.replace("_", " "))}</span>` : ""}
        ${inKev ? `<span class="tag ransom" title="added to KEV ${esc(r.kev_date_added)}">KEV +${r.days_to_kev}d</span>` : ""}
        ${brief || `<div style="color:var(--text-3);margin-top:4px">${esc((r.description || "").slice(0, 220))}${(r.description || "").length > 220 ? "…" : ""}</div>`}</td>
      <td class="num" style="vertical-align:top">${flagged ? '<span class="tag" style="color:var(--accent);border-color:var(--accent)">review</span> ' : ""}<span class="strong">${top(r.active_pct)}</span></td>
      <td class="num" style="vertical-align:top">${shadow}</td>
      <td class="num" style="vertical-align:top">${r.epss == null ? "–" : (r.epss * 100).toFixed(2) + "%"}</td>
      <td class="num" style="vertical-align:top"><span class="sev ${sev(r.cvss_base)}">${r.cvss_base ?? "–"}</span></td>
    </tr>`;
  }

  function render() {
    const d = state.data;
    if (!d.frozen) {
      set("t-queue", `<div class="notice warn">No production model is frozen yet. Run <code>edgewatch select</code> and <code>edgewatch freeze</code>, then <code>edgewatch live score</code>.</div>`);
      return;
    }
    const rows = d.rows, scored = rows.filter((r) => r.active_pct != null);
    const flagged = rows.filter((r) => r.active_flagged), inKev = rows.filter((r) => r.kev_date_added);
    set("b-sub", `Core edge CVEs from the last ${d.days} days, ranked by <b>${esc(d.frozen.active)}</b> (production)` +
      (d.frozen.shadow ? ` with <b>${esc(d.frozen.shadow)}</b> in shadow` : "") + `. Frozen ${esc(d.frozen.frozen_at.slice(0, 10))}.`);
    set("k-new", rows.length);
    set("k-new-note", `${scored.length} scored · last scoring ${d.scored_at ? esc(d.scored_at.slice(0, 16).replace("T", " ")) + "Z" : "never"}`);
    set("k-flag", flagged.length);
    set("k-flag-note", `top ${Math.round(d.budget * 100)}% of the trailing ${d.trailing_days} days`);
    set("k-kev", inKev.length);
    set("k-kev-note", inKev.length ? `${inKev.filter((r) => r.active_flagged).length} of them were flagged` : "none listed yet");
    const show = state.onlyFlag ? flagged : rows;
    set("q-hint", `${show.length} shown · rank = position among live CVEs the model scored in the last ${d.trailing_days} days`);
    const head = ["#", "CVE", "Device and brief", `Rank · ${esc(d.frozen.active)}`, d.roles.includes("shadow") ? `Shadow · ${esc(d.frozen.shadow)}` : "", "EPSS", "CVSS"];
    set("t-queue", show.length ? `<table><thead><tr>${head.map((h, i) => `<th class="${[0, 3, 4, 5, 6].includes(i) ? "num" : ""}">${h}</th>`).join("")}</tr></thead><tbody>` +
      show.map((r, i) => rowHtml(r, i, d.roles)).join("") + "</tbody></table>"
      : `<div class="empty-row">No core edge CVEs ${state.onlyFlag ? "flagged " : ""}in the last ${d.days} days.</div>`);
  }

  async function loadScorecard() {
    const s = await fetch("/api/live/scorecard").then((r) => r.json());
    const act = (s.rows || []).find((r) => r.role === "active");
    set("k-live", act && act.recall_at_10pct != null ? pct(act.recall_at_10pct) : "–");
    set("k-live-note", s.closed ? `${s.closed_positives} exploited of ${s.closed} closed · ${s.open} still open` : "no 30-day window has closed yet");
    set("s-hint", `${s.closed || 0} live CVEs whose ${s.window || 30}-day window closed by ${esc(s.closed_through || "–")} (KEV refreshed ${esc(s.kev_refreshed || "–")}) · ${s.open || 0} open`);
    const rows = (s.rows || []).map((r) => `<tr>
      <td><span class="strong">${esc(r.role)}</span></td><td>${esc(r.model)} <span style="color:var(--text-3)">#${r.run_id}</span></td>
      <td class="num">${r.scored}</td><td class="num"><span class="strong">${pct(r.recall_at_10pct)}</span>${r.ci ? ` <span style="color:var(--text-3)">(${pct(r.ci[0])}–${pct(r.ci[1])})</span>` : ""}</td>
      <td class="num">${pct(r.avg_precision)}</td>
      <td class="num">${r.lead && r.lead.caught != null ? `${r.lead.with_warning} / ${r.lead.caught}` : "–"}</td>
      <td class="num">${r.flagged_now}</td><td>${(r.flagged_in_kev || []).map((c) => `<span class="mono">${esc(c)}</span>`).join(", ") || "–"}</td></tr>`).join("");
    set("t-score", rows ? `<table><thead><tr><th>Role</th><th>Model</th><th class="num">Scored</th><th class="num">Recall @10%</th><th class="num">Avg precision</th><th class="num">Warned / caught</th><th class="num">Flagged now</th><th>Flagged and already in KEV</th></tr></thead><tbody>${rows}</tbody></table>`
      : `<div class="empty-row">Nothing scored yet.</div>`);
  }

  async function load() {
    state.data = await fetch(`/api/brief?days=${state.days}`).then((r) => r.json());
    render();
  }

  document.querySelectorAll("#days button").forEach((b) => {
    b.setAttribute("aria-pressed", String(+b.dataset.v === state.days));
    b.addEventListener("click", () => {
      state.days = +b.dataset.v;
      try { localStorage.setItem("ew-brief-days", state.days); } catch (e) { /* ignore */ }
      document.querySelectorAll("#days button").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
      load().catch(console.error);
    });
  });
  document.getElementById("only-flag").addEventListener("click", (e) => {
    state.onlyFlag = !state.onlyFlag;
    e.currentTarget.setAttribute("aria-pressed", String(state.onlyFlag));
    if (state.data) render();
  });
  load().catch(console.error);
  loadScorecard().catch(console.error);
})();
