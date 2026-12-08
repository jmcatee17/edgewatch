/* Weekly threat summary: /api/weekly (text, facts, checks). */
import { esc, pct, set, text, getJSON } from "./common.js";

const CVE = /CVE-\d{4}-\d{4,7}/g;

// The summary is markdown from the model: escape it first, then allow headings, lists, bold and CVE links.
function inline(s) {
  return esc(s).replace(/\*\*(.+?)\*\*/g, "<b>$1</b>").replace(CVE, (id) => `<a href="/cve/${id}">${id}</a>`);
}

function block(lines) {
  if (lines[0].startsWith("- ")) return `<ul>${lines.map((l) => `<li>${inline(l.slice(2))}</li>`).join("")}</ul>`;
  return `<p>${lines.map(inline).join(" ")}</p>`;
}

function markdown(md) {
  const out = [];
  let run = [];
  const flush = () => { if (run.length) out.push(block(run)); run = []; };
  for (const raw of md.split("\n")) {
    const line = raw.trim();
    const heading = line.match(/^#{1,4}\s+(.*)$/);
    if (!line || heading || (run.length && line.startsWith("- ") !== run[0].startsWith("- "))) flush();
    if (heading) out.push(`<h3>${inline(heading[1])}</h3>`);
    else if (line) run.push(line);
  }
  flush();
  return out.join("");
}

function checkHint(c) {
  if (!c.ok) return "some claims could not be checked";
  return c.rewritten ? "checked · rewritten once" : "checked";
}

function note(c) {
  if (c.ok) return `Checked against the facts by the regex checks and a judge model (${c.judge ? c.judge.checked + " claims" : "no judge run"}). Machine-written: check the linked records before acting.`;
  return "Not every claim matched the facts: " + c.problems.map((p) => esc(p)).join("; ");
}

const MODEL_VIEW = (v) => (!v.scored ? "not scored" : v.flagged ? `flagged (top ${v.rank_top_pct}%)` : `not flagged (top ${v.rank_top_pct}%)`);

function table(title, head, rows, empty) {
  const body = rows.length ? `<table><thead><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table>`
    : `<div class="empty-row" style="padding:10px">${empty}</div>`;
  return `<div class="wk-sub">${title}</div>${body}`;
}

const cveLink = (id) => `<a class="mono" href="/cve/${esc(id)}">${esc(id)}</a>`;
const trend = (t) => [esc(t.vendor), String(t.this_week), String(t.weekly_average_before)];

function facts(f) {
  const p = f.published_this_week;
  const acc = f.production_model_accuracy;
  return [
    table("New KEV entries (edge)", ["CVE", "Vendor", "Days", "EdgeWatch on day one"], f.new_kev_edge.map((k) =>
      [cveLink(k.cve_id), esc(k.vendor), String(k.days_after_publication ?? "–"), esc(MODEL_VIEW(k.edgewatch))]), "None this week."),
    table(`Published this week: ${p.core_edge_cves_published_this_week} core, ${p.flagged_by_production_model} flagged`,
      ["CVE", "Vendor", "Rank"], p.top_flagged.map((c) => [cveLink(c.cve_id), esc(c.vendor), `top ${c.rank_top_pct}%`]), "Nothing flagged."),
    table("Vendors trending: new CVEs", ["Vendor", "This week", "Weekly avg before"], f.vendors_trending_new_cves.map(trend), "None."),
    table("Vendors trending: KEV entries", ["Vendor", "This week", "Weekly avg before"], f.vendors_trending_kev.map(trend), "None."),
    `<div class="aid-note">${acc ? `Production model (${esc(acc.production_model)}) live recall at 10%: ${pct(acc.live_recall_at_10pct)}` +
      (acc.range_90pct ? ` (90% range ${pct(acc.range_90pct[0])}–${pct(acc.range_90pct[1])})` : "") : "Live accuracy not known yet."}</div>`,
  ].join("");
}

function render(s) {
  text("w-title", `${s.week} · ${s.start} to ${s.end}`);
  text("w-check", checkHint(s.checks));
  set("w-text", markdown(s.text));
  set("w-note", note(s.checks));
  set("w-facts", facts(s.facts));
}

function picker(weeks, current) {
  const sel = document.getElementById("w-pick");
  sel.innerHTML = weeks.map((w) => `<option${w === current ? " selected" : ""}>${esc(w)}</option>`).join("");
  sel.addEventListener("change", () => load(sel.value));
}

async function load(week) {
  const r = await getJSON("/api/weekly" + (week ? `?week=${encodeURIComponent(week)}` : ""));
  if (!r.summary) {
    set("w-text", `<div class="empty-row">No weekly summary yet. Write one with <code>edgewatch weekly</code>.</div>`);
    return r;
  }
  render(r.summary);
  return r;
}

load().then((r) => r.summary && picker(r.weeks, r.summary.week)).catch(console.error);
