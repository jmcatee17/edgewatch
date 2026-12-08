/* Brief review: /api/review (sheet) and PUT /api/review/{cve_id} (one verdict). */
import { esc, pct, set, text, getJSON, buttonGroup } from "./common.js";

const state = { rows: [], i: 0, acc: "", use: null };
const VERDICT = new Map([["y", ["ok", "✓"]], ["n", ["no", "✕"]]]);
const kv = (k, v) => `<tr><td class="rv-k">${k}</td><td>${v}</td></tr>`;
const range = (t) => (t.range ? ` (90% range ${pct(t.range[0])}–${pct(t.range[1])})` : "");

function share(t) {
  return t.reviewed ? `${t.accurate} / ${t.reviewed} accurate` : "none reviewed";
}

function renderStats(s) {
  set("r-stats", [
    [`${s.reviewed} / ${s.briefs}`, "briefs reviewed"],
    [pct(s.accuracy), `accurate${range(s)}`],
    [s.useful_mean ?? "–", `mean usefulness (1–5) over ${s.useful_n}`],
    [`${share(s.flagged)}`, `flagged by the automatic checks · unflagged: ${share(s.unflagged)}`],
  ].map(([b, t]) => `<div class="stat"><b>${esc(b)}</b><span>${esc(t)}</span></div>`).join(""));
}

function listRow(r, i) {
  const [cls, mark] = VERDICT.get(r.review.accurate) || ["", "○"];
  const flag = r.auto_flags ? `<span class="tag ransom" title="${esc(r.auto_flags)}">flag</span>` : "";
  return `<tr data-i="${i}" class="${i === state.i ? "rv-on" : ""}"><td><span class="rule-mark ${cls}">${mark}</span></td>
    <td class="mono">${esc(r.cve_id)}</td><td>${flag}</td><td class="num">${esc(r.rank_top_pct)}%</td></tr>`;
}

function renderList() {
  const done = state.rows.filter((r) => r.review.accurate).length;
  text("r-count", `${done} of ${state.rows.length} done`);
  set("r-list", `<table><tbody>${state.rows.map(listRow).join("")}</tbody></table>`);
  document.querySelectorAll("#r-list tr").forEach((tr) => tr.addEventListener("click", () => show(Number(tr.dataset.i))));
}

function facts(r) {
  return `<table class="rv-facts">${kv("Device", `${esc(r.vendor)} ${esc(r.product)}`)}${kv("CVSS at publication", esc(r.cvss_day1 || "–"))}
    ${kv("Vendor KEV entries before", esc(r.vendor_prior_kev || "–"))}${kv("EPSS at publication", esc(r.epss || "–"))}
    ${kv("Automatic flags", r.auto_flags ? `<span class="tag ransom">${esc(r.auto_flags)}</span>` : "none")}
    ${kv("Description (day one)", `<span class="rv-desc">${esc(r.description)}</span>`)}</table>`;
}

function hindsight(h) {
  const rows = Object.entries(h).map(([k, v]) => kv(esc(k.replaceAll("_", " ")), esc(v === "nan" || v === "" ? "–" : v)));
  return `<table class="rv-facts">${rows.join("")}</table>`;
}

function pressOnly(selector, value) {
  document.querySelectorAll(`${selector} button`).forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.v === value)));
}

function loadForm(r) {
  state.acc = r.review.accurate || "";
  state.use = r.review.useful ? Number(r.review.useful) : null;
  pressOnly("#r-acc", state.acc);
  pressOnly("#r-use", String(state.use));
  document.getElementById("r-notes").value = r.review.notes || "";
  document.getElementById("r-hind").open = false;
  text("r-msg", r.review.accurate ? "Already reviewed: saving replaces the verdict." : "Keys: Y / N, 1–5, ⌘/Ctrl+Enter saves and moves on.");
}

function show(i) {
  state.i = Math.max(0, Math.min(i, state.rows.length - 1));
  const r = state.rows[state.i];
  text("r-title", r.cve_id);
  set("r-rank", `#${state.i + 1} of ${state.rows.length} · top ${esc(r.rank_top_pct)}% of the ranking · <a href="/cve/${esc(r.cve_id)}">CVE page</a>`);
  set("r-detail", `<p class="rv-brief">${esc(r.brief)}</p>${facts(r)}`);
  set("r-hind-body", hindsight(r.hindsight));
  loadForm(r);
  renderList();
}

async function save(next) {
  const r = state.rows[state.i];
  if (!state.acc) return text("r-msg", "Pick Yes or No for accuracy first.");
  const body = { accurate: state.acc, useful: state.use, notes: document.getElementById("r-notes").value };
  const res = await fetch(`/api/review/${encodeURIComponent(r.cve_id)}`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!res.ok) return text("r-msg", `Not saved: ${(await res.json()).detail ?? res.status}`);
  r.review = { accurate: body.accurate, useful: body.useful ? String(body.useful) : "", notes: body.notes };
  renderStats(await res.json());
  document.activeElement.blur();   // so Y / N and 1–5 work on the next brief straight away
  show(next ? nextOpen() : state.i);
  if (!next) text("r-msg", "Saved.");
}

function nextOpen() {
  const later = state.rows.findIndex((r, j) => j > state.i && !r.review.accurate);
  return later >= 0 ? later : state.i + 1;
}

const KEYS = { y: () => pick("#r-acc", "y"), n: () => pick("#r-acc", "n") };

function pick(selector, value) {
  document.querySelector(`${selector} button[data-v="${value}"]`).click();
}

function onKey(e) {
  if ((e.metaKey || e.ctrlKey) && e.key === "Enter") return save(true);
  if (e.target.tagName === "TEXTAREA" || e.metaKey || e.ctrlKey) return;
  if ("12345".includes(e.key) && e.key.length === 1) return pick("#r-use", e.key);
  (KEYS[e.key.toLowerCase()] || (() => {}))();
}

function wire() {
  buttonGroup("#r-acc", (v) => { state.acc = v; });
  buttonGroup("#r-use", (v) => { state.use = Number(v); });
  document.getElementById("r-save").addEventListener("click", () => save(false));
  document.getElementById("r-next").addEventListener("click", () => save(true));
  document.addEventListener("keydown", onKey);
}

function empty(sheet) {
  set("r-detail", `<div class="empty-row">No review sheet at <code>${esc(sheet.path)}</code>. Write one with
    <code>edgewatch explain --split val --review ${esc(sheet.path)}</code>.</div>`);
}

getJSON("/api/review").then((sheet) => {
  renderStats(sheet.summary);
  if (!sheet.exists || !sheet.rows.length) return empty(sheet);
  state.rows = sheet.rows;
  document.getElementById("r-form").hidden = false;
  wire();
  state.i = -1;              // start at the first brief not yet reviewed
  show(nextOpen());
}).catch(console.error);
