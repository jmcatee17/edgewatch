/* Today's brief: /api/brief (ranked live CVEs + briefs) and /api/live/scorecard. */
import { esc, pct, set, getJSON, buttonGroup } from "./common.js";

const state = { days: 14, onlyFlag: false, data: null };
try { state.days = +localStorage.getItem("ew-brief-days") || 14; } catch (e) { /* storage unavailable */ }

const MUTED = "color:var(--text-3)";
const TOP = "vertical-align:top";
const top = (p) => (p == null ? "–" : `top ${Math.max(1, Math.round((1 - p) * 100 + 0.5))}%`);
const sev = (s) => (s == null ? "" : s >= 9 ? "crit" : s >= 7 ? "high" : "med");

// ---------------------------------------------------------------- ranked queue

function shadowCell(r, roles) {
  if (!roles.includes("shadow")) return "";
  return `<span class="mono ${r.shadow_flagged ? "strong" : ""}" title="shadow model's rank">${top(r.shadow_pct)}</span>`;
}

function briefBlock(r) {
  const flags = (r.brief_flags || []).length
    ? `<span class="tag" style="color:var(--warn)" title="automatic checks">check: ${esc(r.brief_flags.join(", "))}</span>` : "";
  if (r.brief) return `<div style="color:var(--text);margin:6px 0 2px;max-width:980px"><span class="tag" title="written by a language model from the day-one facts; check it against the advisory">machine-written</span> ${esc(r.brief)} ${flags}</div>`;
  return r.active_flagged ? `<div style="${MUTED};margin-top:4px">Brief pending (written by the daily job on the Mac).</div>` : "";
}

function descriptionBlock(r) {
  const d = r.description || "";
  return `<div style="${MUTED};margin-top:4px">${esc(d.slice(0, 220))}${d.length > 220 ? "…" : ""}</div>`;
}

function deviceCell(r) {
  const cat = r.edge_category ? `<span class="tag cat-${esc(r.edge_category)}">${esc(r.edge_category.replace("_", " "))}</span>` : "";
  const kev = r.kev_date_added ? `<span class="tag ransom" title="added to KEV ${esc(r.kev_date_added)}">KEV +${r.days_to_kev}d</span>` : "";
  return `<td style="${TOP}"><span class="strong">${esc(r.edge_vendor || "")}</span> <span style="${MUTED}">${esc(r.product || "")}</span>
        ${cat}
        ${kev}
        ${briefBlock(r) || descriptionBlock(r)}</td>`;
}

function rowHtml(r, i, roles) {
  const flagged = r.active_flagged;
  const review = flagged ? '<span class="tag" style="color:var(--accent);border-color:var(--accent)">review</span> ' : "";
  return `<tr${flagged ? "" : ' style="opacity:.78"'}>
      <td class="num" style="${TOP}">${i + 1}</td>
      <td style="${TOP};white-space:nowrap"><a class="mono" href="/cve/${esc(r.cve_id)}">${esc(r.cve_id)}</a>
        <div style="${MUTED};font-size:11px">${esc(r.published)}</div></td>
      ${deviceCell(r)}
      <td class="num" style="${TOP}">${review}<span class="strong">${top(r.active_pct)}</span></td>
      <td class="num" style="${TOP}">${shadowCell(r, roles)}</td>
      <td class="num" style="${TOP}">${r.epss == null ? "–" : (r.epss * 100).toFixed(2) + "%"}</td>
      <td class="num" style="${TOP}"><span class="sev ${sev(r.cvss_base)}">${r.cvss_base ?? "–"}</span></td>
    </tr>`;
}

function renderKpis(d, rows, flagged, inKev) {
  const scored = rows.filter((r) => r.active_pct != null);
  set("b-sub", `Core edge CVEs from the last ${d.days} days, ranked by <b>${esc(d.frozen.active)}</b> (production)` +
    (d.frozen.shadow ? ` with <b>${esc(d.frozen.shadow)}</b> in shadow` : "") + `. Frozen ${esc(d.frozen.frozen_at.slice(0, 10))}. ` +
    "A ranking aid for deciding what to review first, not an exploitation verdict; see the live scorecard below for how often it is right.");
  set("k-new", rows.length);
  set("k-new-note", `${scored.length} scored · last scoring ${d.scored_at ? esc(d.scored_at.slice(0, 16).replace("T", " ")) + "Z" : "never"}`);
  set("k-flag", flagged.length);
  set("k-flag-note", `top ${Math.round(d.budget * 100)}% of the trailing ${d.trailing_days} days`);
  set("k-kev", inKev.length);
  set("k-kev-note", inKev.length ? `${inKev.filter((r) => r.active_flagged).length} of them were flagged` : "none listed yet");
}

const QUEUE_NUM = [0, 3, 4, 5, 6];

function queueTable(d, show) {
  const head = ["#", "CVE", "Device and brief", `Rank · ${esc(d.frozen.active)}`, d.roles.includes("shadow") ? `Shadow · ${esc(d.frozen.shadow)}` : "", "EPSS", "CVSS"];
  return `<table><thead><tr>${head.map((h, i) => `<th class="${QUEUE_NUM.includes(i) ? "num" : ""}">${h}</th>`).join("")}</tr></thead><tbody>` +
    show.map((r, i) => rowHtml(r, i, d.roles)).join("") + "</tbody></table>";
}

function render() {
  const d = state.data;
  if (!d.frozen) {
    set("t-queue", `<div class="notice warn">No production model is frozen yet. Run <code>edgewatch select</code> and <code>edgewatch freeze</code>, then <code>edgewatch live score</code>.</div>`);
    return;
  }
  const rows = d.rows;
  const flagged = rows.filter((r) => r.active_flagged), inKev = rows.filter((r) => r.kev_date_added);
  renderKpis(d, rows, flagged, inKev);
  const show = state.onlyFlag ? flagged : rows;
  set("q-hint", `${show.length} shown · rank = position among live CVEs the model scored in the last ${d.trailing_days} days`);
  set("t-queue", show.length ? queueTable(d, show)
    : `<div class="empty-row">No core edge CVEs ${state.onlyFlag ? "flagged " : ""}in the last ${d.days} days.</div>`);
}

// ---------------------------------------------------------------- live scorecard

function scoreRow(r) {
  const ci = r.ci ? ` <span style="${MUTED}">(${pct(r.ci[0])}–${pct(r.ci[1])})</span>` : "";
  const caught = r.lead && r.lead.caught != null ? `${r.lead.with_warning} / ${r.lead.caught}` : "–";
  const inKev = (r.flagged_in_kev || []).map((c) => `<span class="mono">${esc(c)}</span>`).join(", ") || "–";
  return `<tr>
      <td><span class="strong">${esc(r.role)}</span></td><td>${esc(r.model)} <span style="${MUTED}">#${r.run_id}</span></td>
      <td class="num">${r.scored}</td><td class="num"><span class="strong">${pct(r.recall_at_10pct)}</span>${ci}</td>
      <td class="num">${pct(r.avg_precision)}</td>
      <td class="num">${caught}</td>
      <td class="num">${r.flagged_now}</td><td>${inKev}</td></tr>`;
}

const SCORE_HEAD = `<th>Role</th><th>Model</th><th class="num">Scored</th><th class="num">Recall @10%</th><th class="num">Avg precision</th><th class="num">Warned / caught</th><th class="num">Flagged now</th><th>Flagged and already in KEV</th>`;

function renderLiveKpi(s) {
  const act = (s.rows || []).find((r) => r.role === "active");
  set("k-live", act && act.recall_at_10pct != null ? pct(act.recall_at_10pct) : "–");
  set("k-live-note", s.closed ? `${s.closed_positives} exploited of ${s.closed} closed · ${s.open} still open` : "no 30-day window has closed yet");
}

function renderScorecard(s) {
  renderLiveKpi(s);
  set("s-hint", `${s.closed || 0} live CVEs whose ${s.window || 30}-day window closed by ${esc(s.closed_through || "–")} (KEV refreshed ${esc(s.kev_refreshed || "–")}) · ${s.open || 0} open`);
  const rows = (s.rows || []).map(scoreRow).join("");
  set("t-score", rows ? `<table><thead><tr>${SCORE_HEAD}</tr></thead><tbody>${rows}</tbody></table>`
    : `<div class="empty-row">Nothing scored yet.</div>`);
}

async function load() {
  state.data = await getJSON(`/api/brief?days=${state.days}`);
  render();
}

// ---------------------------------------------------------------- wiring

buttonGroup("#days", (v) => {
  state.days = +v;
  try { localStorage.setItem("ew-brief-days", state.days); } catch (e) { /* ignore */ }
  load().catch(console.error);
}).forEach((b) => b.setAttribute("aria-pressed", String(+b.dataset.v === state.days)));
document.getElementById("only-flag").addEventListener("click", (e) => {
  state.onlyFlag = !state.onlyFlag;
  e.currentTarget.setAttribute("aria-pressed", String(state.onlyFlag));
  if (state.data) render();
});
load().catch(console.error);
getJSON("/api/live/scorecard").then(renderScorecard).catch(console.error);
