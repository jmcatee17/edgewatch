/* System health: /api/health/detail. */
import { esc, set, getJSON } from "./common.js";

const t = (s) => (s ? esc(s.slice(0, 16).replace("T", " ")) + "Z" : "–");
const JOB_MARK = new Map([["ok", ["ok", "✓"]], ["error", ["no", "✕"]]]);

function renderStats(h) {
  const ok = h.checks.filter((c) => c.ok).length;
  const f = h.frozen;
  set("h-stats", [
    [`${ok} / ${h.checks.length}`, "checks passing"],
    [esc(h.newest.nvd_published || "–"), "newest NVD publication"],
    [esc(h.newest.kev_added || "–"), "newest KEV addition"],
    [f ? esc(f.active) : "–", f ? `production · shadow ${esc(f.shadow || "none")} · frozen ${esc(f.frozen_at.slice(0, 10))}` : "nothing frozen"],
  ].map(([b, s]) => `<div class="stat"><b>${b}</b><span>${s}</span></div>`).join(""));
}

function renderChecks(h) {
  set("c-hint", h.final_scored_at ? `test split scored ${esc(h.final_scored_at.slice(0, 10))}` : "test split not scored yet");
  set("h-checks", h.checks.map((c) => `<div class="rule-row"><span class="rule-mark ${c.ok ? "ok" : "no"}">${c.ok ? "✓" : "✕"}</span><div><b>${esc(c.check)}</b> <span>${esc(c.detail)}</span></div></div>`).join(""));
}

function renderCoverage(c) {
  const n = c.live_core || 0;
  const line = (label, v) => `<tr><td>${label}</td><td class="num"><span class="strong">${v ?? 0}</span></td><td class="num">${n ? Math.round(100 * (v || 0) / n) + "%" : "–"}</td></tr>`;
  const scored = Object.keys(c).filter((k) => k.startsWith("scored_")).map((k) => line(`Scored by ${esc(k.slice(7))}`, c[k]));
  set("h-cov", `<table><thead><tr><th>Stage</th><th class="num">CVEs</th><th class="num">Share</th></tr></thead><tbody>` +
    line("Live core edge CVEs", n) + line("Day-one snapshot", c.with_snapshot) + line("EPSS at publication", c.with_epss) +
    scored.join("") +
    (c.explained != null ? line("Written brief (flagged only)", c.explained) : "") + "</tbody></table>");
}

function jobRow(j) {
  const [cls, mark] = JOB_MARK.get(j.status) || ["", "…"];
  return `<tr><td class="strong">${esc(j.job)}</td><td><span class="rule-mark ${cls}">${mark}</span> ${esc(j.status)}</td>
        <td class="mono">${t(j.finished_at || j.started_at)}</td><td class="num">${j.records ?? "–"}</td><td style="color:var(--text-3)">${esc((j.message || "").slice(0, 160))}</td></tr>`;
}

function renderJobs(jobs) {
  set("h-jobs", `<table><thead><tr><th>Job</th><th>Status</th><th>Finished</th><th class="num">Records</th><th>Message</th></tr></thead><tbody>` +
    jobs.map(jobRow).join("") + "</tbody></table>");
}

function renderTable(id, head, rows, empty) {
  set(id, rows.length ? `<table><thead><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>` +
    rows.map((cells) => `<tr>${cells.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("") + "</tbody></table>"
    : `<div class="empty-row">${empty}</div>`);
}

function renderChanges(changes) {
  renderTable("h-changes", ["When", "Change", "Active", "Shadow", "By", "Why"], (changes || []).map((c) =>
    [`<span class="mono">${t(c.at)}</span>`, `<span class="strong">${esc(c.action)}</span>`, esc(c.active || "–"),
     esc(c.shadow || "–"), esc(c.by || "–"), `<span style="color:var(--text-2)">${esc(c.reason || "")}</span>`]),
  "No model changes logged yet.");
}

function renderReports(reports) {
  renderTable("h-reports", ["#", "When", "Kind", "CVE", "Report"], (reports || []).map((r) =>
    [String(r.id), `<span class="mono">${t(r.at)}</span>`, esc(r.kind),
     r.cve_id ? `<a class="mono" href="/cve/${esc(r.cve_id)}">${esc(r.cve_id)}</a>` : "–",
     `<span style="color:var(--text-2)">${esc(r.note)}</span>`]),
  "No open reports.");
}

getJSON("/api/health/detail").then((h) => {
  renderStats(h);
  renderChecks(h);
  renderCoverage(h.coverage);
  renderJobs(h.jobs);
  renderChanges(h.model_changes);
  renderReports(h.reports);
}).catch(console.error);
