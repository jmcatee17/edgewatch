/* Helpers shared by the page scripts (ES modules: `import { esc } from "./common.js"`). */
const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

export const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ESCAPES[c]);
export const pct = (x, d = 0) => (x == null ? "–" : (x * 100).toFixed(d) + "%");
export const fmt = (n) => (n == null ? "–" : Number(n).toLocaleString());
export const set = (id, html) => { document.getElementById(id).innerHTML = html; };
export const text = (id, t) => { document.getElementById(id).textContent = t; };
export const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
export const getJSON = (path) => fetch(path).then((r) => r.json());

// A row of the pass / fail / neutral checklist (rule-row): ok is true, false or null.
const MARKS = new Map([[true, ["ok", "✓"]], [false, ["no", "✕"]], [null, ["", "○"]]]);
export function check(ok, html) {
  const [cls, mark] = MARKS.get(ok === null ? null : Boolean(ok));
  return `<div class="rule-row"><span class="rule-mark ${cls}">${mark}</span>${html}</div>`;
}

// Radio-style button group: marks the clicked button pressed, then calls onPick(value, button).
export function buttonGroup(selector, onPick) {
  const buttons = document.querySelectorAll(`${selector} button`);
  buttons.forEach((b) => b.addEventListener("click", () => {
    buttons.forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    onPick(b.dataset.v, b);
  }));
  return buttons;
}

// "Report a problem" form in element `id`: posts {kind, note, cve_id} to /api/feedback.
export function reportForm(id, kind, cveId = null, label = "Report a problem") {
  const box = document.getElementById(id);
  box.innerHTML = `<details class="report"><summary>${esc(label)}</summary>
    <textarea rows="3" maxlength="2000" placeholder="What is wrong? Reports stay on this machine and are listed on System health."></textarea>
    <div><button class="btn-link" type="button">Send report</button> <span class="report-msg"></span></div></details>`;
  const [area, button, msg] = ["textarea", "button", ".report-msg"].map((s) => box.querySelector(s));
  button.addEventListener("click", () => sendReport({ kind, note: area.value, cve_id: cveId }, area, msg));
}

async function sendReport(body, area, msg) {
  const r = await fetch("/api/feedback", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  msg.textContent = r.ok ? `Thanks: report #${(await r.json()).id} is listed on System health.` : "Please describe the problem in a few words.";
  if (r.ok) area.value = "";
}

// The production model's live accuracy, for the "ranking aid" note next to scores.
export async function liveAccuracy() {
  const s = await getJSON("/api/live/scorecard");
  const a = (s.rows || []).find((r) => r.role === "active");
  if (!a || a.recall_at_10pct == null) return "no 30-day window has closed yet, so live accuracy is not known";
  const range = a.ci ? ` (90% range ${pct(a.ci[0])}–${pct(a.ci[1])})` : "";
  return `live recall at the 10% budget is ${pct(a.recall_at_10pct)}${range} on ${s.closed} CVEs whose window has closed`;
}
