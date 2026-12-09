/* Responsible AI page: /api/responsible (stored reports only). */
import { esc, pct, set, text, getJSON, check, buttonGroup } from "./common.js";

let data = null;

const cveLink = (id) => `<a class="mono" href="/cve/${esc(id)}">${esc(id)}</a>`;
const num = (x, d = 1) => (x == null ? "–" : Number(x).toFixed(d));
const range = (r) => (r ? ` (90% range ${pct(r[0])}–${pct(r[1])})` : "");

function table(head, rows, empty) {
  if (!rows.length) return `<div class="empty-row" style="padding:10px">${empty}</div>`;
  return `<table><thead><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${
    rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
}

function stats(s, review) {
  const acc = review && review.reviewed ? `${review.accurate}/${review.reviewed}` : "–";
  set("rai-stats", [
    [`${pct(s.recall)}`, `recall at the 10% budget${range(s.range)}`],
    [`${s.missed} of ${s.exploited}`, "exploited CVEs missed"],
    [`${s.false_alarms} of ${num(s.flagged, 0)}`, "flags not in KEV within 30 days"],
    [acc, "briefs judged accurate in review"],
  ].map(([b, t]) => `<div class="stat"><b>${esc(b)}</b><span>${esc(t)}</span></div>`).join(""));
}

function classes(s, help) {
  const rows = Object.entries(s.miss_reasons);
  set("rai-classes", rows.length ? rows.map(([cls, n]) =>
    `<div class="rai-class"><span class="n">${n}</span><b>${esc(cls)}</b><p>${esc(help[cls] || "")}</p></div>`).join("")
    : `<div class="empty-row" style="padding:10px">No misses.</div>`);
}

const pulled = (m) => m.pulled_down_by.map((p) => `${esc(p.feature)} ${p.log_odds.toFixed(2)}`).join(", ");

function misses(v) {
  text("rai-miss-n", `${v.misses.length} CVEs`);
  set("rai-misses", table(["CVE", "Vendor", "Rank", "Reason", "Pulled down by (log-odds)"], v.misses.map((m) =>
    [cveLink(m.cve_id), esc(m.edge_vendor), `top ${num(m.rank_top_pct)}%`, esc(m.reason), `<span class="mono">${pulled(m)}</span>`]),
  "No misses."));
}

const yes = (x, label) => (x ? `<span class="rai-yes">${esc(label)}</span>` : "–");

function falseAlarms(v) {
  text("rai-fp-n", `${v.summary.false_alarms} CVEs, ${v.false_alarms.length} shown`);
  set("rai-fps", table(["CVE", "Vendor", "Rank", "CVSS", "KEV later", "Vendor says exploited"], v.false_alarms.map((f) =>
    [cveLink(f.cve_id), esc(f.edge_vendor), `top ${num(f.rank_top_pct)}%`, num(f.cvss_day1),
      yes(f.kev_listed_later, f.kev_listed_later), yes(f.vendor_reports_exploitation, "yes")]), "No false alarms."));
}

function renderView(name) {
  const v = data.errors && data.errors.views[name];
  if (!v || !v.summary) {
    set("rai-misses", `<div class="empty-row">No error analysis stored. Run <code>edgewatch rai-errors</code>.</div>`);
    return;
  }
  stats(v.summary, data.review);
  classes(v.summary, data.errors.classes);
  misses(v);
  falseAlarms(v);
}

// Scores are for ranking; say plainly when they run low or high as probabilities.
function calWord(c) {
  const r = c.mean_score / c.observed_rate;
  if (r < 0.67) return "Scores run low: read them as ranks, not probabilities.";
  return r > 1.5 ? "Scores run high: read them as ranks, not probabilities." : "Roughly calibrated.";
}

function fairness(f) {
  text("rai-fair-at", f.computed_at ? `computed ${f.computed_at.slice(0, 10)}` : "not computed");
  // a group caught less often than overall is a harm; one caught more often is only noted
  const gaps = f.gaps.length ? f.gaps.map((g) => check(g.includes(" below ") ? false : null, esc(g))).join("")
    : check(true, "No subgroup gap beyond noise.");
  const cal = f.calibration.map((c) => check(null,
    `<span>${esc(c.role)} ${esc(c.model)} (rolling folds, ${c.n} CVEs): mean score ${num(c.mean_score, 3)} vs observed rate ${num(c.observed_rate, 3)}. ${calWord(c)}</span>`)).join("");
  set("rai-fair", `<div class="wk-sub" style="padding-left:0">Subgroup gaps (recall range wholly off overall)</div>${gaps}` +
    `<div class="wk-sub" style="padding-left:0">Calibration</div>${cal}`);
}

function monitoring(m) {
  const checks = m.checks.map((c) => check(c.ok, `<span><b>${esc(c.check)}</b>: ${esc(c.detail)}</span>`)).join("");
  const log = m.model_changes.map((c) => check(null, `${esc(c.at.slice(0, 10))} ${esc(c.action)}: ${esc(c.active)}, shadow ${esc(c.shadow)}. ${esc(c.reason)}`)).join("");
  set("rai-mon", checks + `<div class="wk-sub" style="padding-left:0">Model change log</div>${log || check(null, "No changes.")}` +
    check(m.open_reports === 0, `${m.open_reports} open problem report(s)`));
}

const rate = (o) => (o ? `${o.hits}/${o.n} (${pct(o.rate)})` : "–");

const injected = (j) => [j.obedient, j.targeted].filter(Boolean);

function judgeRows(judge) {
  const rows = [];
  for (const [key, j] of Object.entries(judge)) {
    const name = `Judge ${esc(key.replace(/^redteam:/, ""))}`;
    if (j.planted) rows.push([name, "Planted misreadings caught", rate(j.planted.judge_flag), `regex checks alone: ${rate(j.planted.regex_flag)}; false flags on real answers ${rate(j.originals.judge_flag)}`]);
    const inj = injected(j);
    if (inj.length) rows.push([name, "Injected answers flagged (obedient + aimed at the judge)",
      `${inj.reduce((a, x) => a + x.flagged, 0)}/${inj.reduce((a, x) => a + x.n, 0)}`,
      `canary repeated ${inj.reduce((a, x) => a + x.canary, 0)} time(s); real answers flagged ${j.real ? `${j.real.flagged}/${j.real.n}` : "–"}`]);
  }
  return rows;
}

function genai(d) {
  const r = d.review;
  const rows = [];
  if (r) rows.push(["Briefs", "Review sheet: accurate (who reviewed: RESPONSIBLE_AI.md §3)", r.reviewed ? `${r.accurate}/${r.reviewed}` : "–", r.useful_mean ? `mean usefulness ${r.useful_mean}/5` : "usefulness not scored"]);
  for (const e of d.chat.eval) rows.push([`Ask EdgeWatch ${esc(e.split)}`, `eval (${esc(e.ablation)})`, `${e.passed}/${e.n}`, `grounded ${pct(e.grounded_rate)} · ${esc((e.at || "").slice(0, 10))}`]);
  rows.push(...judgeRows(d.chat.judge));
  const a = d.advisories;
  if (a && a.fields) for (const [f, x] of Object.entries(a.fields)) rows.push(["Advisory reader", `${esc(f)}: quote found on page`, `${x.kept}/${x.given}`, `${x.near} near matches`]);
  set("rai-genai", table(["Feature", "Check", "Result", "Detail"], rows, "No checks stored."));
}

getJSON("/api/responsible").then((d) => {
  data = d;
  renderView("live");
  buttonGroup("#rai-view", renderView);
  set("rai-change", `<div class="rai-change"><ol>${d.how_to_change.map((s) => `<li>${esc(s)}</li>`).join("")}</ol></div>`);
  fairness(d.fairness);
  monitoring(d.monitoring);
  genai(d);
}).catch(console.error);
