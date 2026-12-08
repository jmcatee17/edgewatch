/* One CVE: /api/cve/<id> (the same record Ask EdgeWatch's get_cve tool returns). */
import { esc, set, reportForm, liveAccuracy } from "./common.js";

const SMALL = "color:var(--text-3);font-size:11.5px";
const kv = (k, v) => `<tr><td style="color:var(--text-3);white-space:nowrap">${k}</td><td class="strong">${v}</td></tr>`;

function epssAtPublication(d) {
  if (d.epss_at_publication == null) return "–";
  return (d.epss_at_publication * 100).toFixed(2) + "% <span style='color:var(--text-3)'>(" + esc(d.epss_score_date) + ")</span>";
}

function nearby(ctx) {
  return ctx.same_vendor_cves_nearby == null ? "–" : `${ctx.same_vendor_cves_nearby} · ${esc(ctx.reading)}`;
}

function renderDayOne(d) {
  set("c-day1", `<p style="margin:0 0 10px;color:var(--text)">${esc(d.description)}</p>
    <table>${kv("CVSS", `${esc(d.cvss_score_current ?? "–")} <span class="mono" style="color:var(--text-3)">${esc(d.cvss_vector || "")}</span>`)}
    ${kv("Weakness", esc((d.cwe_ids || []).join(", ") || "–"))}
    ${kv("EPSS at publication", epssAtPublication(d))}
    ${kv("Same-vendor CVEs nearby", nearby(d.publication_context || {}))}
    ${kv("Snapshot", esc(d.source || "–"))}</table>`);
}

function scoreRow([role, s]) {
  const flag = s.flagged ? '<span class="tag" style="color:var(--accent);border-color:var(--accent)">flag</span> ' : "";
  return `<tr><td>${esc(role)}</td><td class="strong">${esc(s.model)}</td><td class="num">${flag}top ${esc(s.top_pct)}%</td></tr>`;
}

function renderScores(scores) {
  const roles = Object.entries(scores || {});
  if (!roles.length) {
    set("c-scores", `<div class="empty-row">No scores for this CVE.</div>`);
    return;
  }
  set("c-scores", `<table><thead><tr><th>Role</th><th>Model</th><th class="num">Rank</th></tr></thead><tbody>${roles.map(scoreRow).join("")}</tbody></table>
    <div style="padding:8px 12px;${SMALL}">${esc(roles[0][1].basis)}; ranked among ${esc(roles[0][1].ranked_among)}</div>`);
}

function renderBrief(brief) {
  set("c-brief", brief ? `<p style="margin:0;color:var(--text)">${esc(brief.text)}</p><div style="${SMALL};margin-top:8px">Machine-written by base Llama 3.2 3B (prompt v${esc(brief.prompt_version)}) from the day-one facts. Check it against the vendor advisory before acting.</div>`
    : `<div style="color:var(--text-3)">No brief (briefs are written for flagged CVEs).</div>`);
}

function renderHindsight(h) {
  if (!h.in_kev) {
    set("c-hind", `<p style="margin:0;color:var(--text-2)">Not in CISA KEV as of the last refresh.</p>`);
    return;
  }
  const after = h.days_to_kev != null ? `, ${esc(h.days_to_kev)} days after publication` : "";
  set("c-hind", `<p style="margin:0"><span class="tag ransom">KEV</span> Added ${esc(h.kev_date_added)}${after}.</p>
       <p style="color:var(--text-2)">${esc(h.kev_name || "")}</p><p style="${SMALL}">Ransomware use: ${esc(h.known_ransomware || "Unknown")}</p>`);
}

const STATUS_WORDS = {
  exploited: "Vendor reports exploitation", not_known_exploited: "Vendor not aware of exploitation",
  fixed: "Fixed versions available", partially_fixed: "Fixed for some products only", no_fix_yet: "No fix yet",
};

function quoted(items) {
  if (!items.length) return "–";
  return items.map((i) => `<div title="${esc(i.quote)}">${esc(i.value)}</div>`).join("");
}

function statusCell(s) {
  return s.status === "not_mentioned" ? "Not stated" : `<span title="${esc(s.quote)}">${esc(STATUS_WORDS[s.status] || s.status)}</span>`;
}

function advisoryRow(p) {
  const host = new URL(p.url).hostname;
  return `<tr><td><a href="${esc(p.url)}" target="_blank" rel="noopener">${esc(host)}</a><div style="${SMALL}">fetched ${esc(p.fetched)}</div></td>
    <td>${statusCell(p.exploitation)}</td><td>${statusCell(p.fix)}</td><td>${quoted(p.fixed_versions)}</td>
    <td>${quoted(p.affected_versions)}</td><td>${quoted(p.workarounds)}</td></tr>`;
}

function renderAdvisories(a) {
  if (!a) {
    set("c-adv", `<div class="empty-row">No vendor advisory has been read for this CVE.</div>`);
    return;
  }
  set("c-adv", `<div class="scroll capped"><table><thead><tr><th>Advisory</th><th>Exploitation</th><th>Fix</th><th>Fixed in</th>
    <th>Affected</th><th>Workarounds</th></tr></thead><tbody>${a.pages.map(advisoryRow).join("")}</tbody></table></div>
    <div class="aid-note">Hover a value to see the sentence it was read from. Check the advisory before acting.</div>`);
}

async function load() {
  const id = document.getElementById("c-board").dataset.cve;
  const r = await fetch(`/api/cve/${encodeURIComponent(id)}`);
  if (!r.ok) {
    set("c-day1", `<div class="notice warn">${esc(id)} is not in the EdgeWatch database.</div>`);
    return;
  }
  const c = await r.json();
  set("c-sub", `${esc(c.vendor || "")} ${esc(c.product || "")} · published ${esc(c.published)} · ${esc(c.segment || "")} · ${esc(c.split || "")}`);
  renderDayOne(c.day_one);
  renderScores(c.scores);
  renderBrief(c.brief);
  renderHindsight(c.hindsight);
  renderAdvisories(c.vendor_advisories);
  reportForm("c-report", c.brief ? "brief" : "score", id, c.brief ? "Report a problem with this brief or score" : "Report a problem with this score");
  if (Object.keys(c.scores || {}).length) {
    liveAccuracy().then((a) => set("c-aid", `A ranking aid for triage, not an exploitation verdict: ${esc(a)}.`)).catch(console.error);
  }
}

load();
