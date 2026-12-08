/* Ask EdgeWatch: OpenAI ChatKit front end talking to this app's /chatkit endpoint. */
import { reportForm } from "./common.js";

const LOCAL_HOSTS = ["localhost", "127.0.0.1"];

const OPTIONS = {
  theme: {
    colorScheme: "dark", radius: "soft", density: "compact",
    color: { accent: { primary: "#4c90f0", level: 1 }, surface: { background: "#1a1f25", foreground: "#20262d" } },
    typography: { fontFamily: "Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif" },
  },
  header: { title: { text: "Ask EdgeWatch" } },
  history: { enabled: true },
  composer: { placeholder: "Ask about a CVE, a vendor, today's queue or the models…" },
  startScreen: {
    greeting: "What should we look at?",
    prompts: [
      { label: "Today's flagged CVEs", prompt: "Which CVEs did the production model flag in the last 14 days, and which look most urgent?", icon: "calendar" },
      { label: "Why this score?", prompt: "Pick the top-ranked CVE in today's queue and explain why the production model ranks it so high.", icon: "analytics" },
      { label: "Vendor track record", prompt: "How often have Ivanti's edge vulnerabilities been added to KEV in the past year, and how fast?", icon: "book-clock" },
      { label: "How accurate is it?", prompt: "How well does the production model do compared with EPSS, on the test split and live?", icon: "chart" },
      { label: "Why lr-small, not EPSS?", prompt: "Why is lr-small in production instead of EPSS? Cite the documentation.", icon: "book-open" },
    ],
  },
};

// What still needs setting up, from /api/chat/status (null when it could not be reached).
function setupProblems(st) {
  if (!st) return ["could not reach /api/chat/status"];
  return [
    [!st.packages.agents || !st.packages.chatkit, "install the chat extras: <code>pip install -e \".[chat]\"</code>"],
    [!st.api_key, "add <code>OPENAI_API_KEY</code> to <code>.env</code> and restart <code>edgewatch serve</code>"],
    [!st.index, "build the retrieval index: <code>edgewatch rag build</code> (search_docs is unavailable until then)"],
  ].filter(([missing]) => missing).map(([, fix]) => fix);
}

const usable = (st) => Boolean(st && st.packages.agents && st.api_key);

function domainKey() {
  return LOCAL_HOSTS.includes(location.hostname) ? "local-dev" : (window.EDGEWATCH_CHATKIT_DOMAIN_KEY || "local-dev");
}

// ?q=... opens the panel with that question asked (or, failing that, typed into the composer).
function askOnReady(el, q) {
  el.addEventListener("chatkit.ready", () => {
    try { el.sendUserMessage({ text: q }); } catch (e) { if (el.setComposerValue) el.setComposerValue({ text: q }); }
  }, { once: true });
}

async function start() {
  const off = document.getElementById("chat-off");
  const el = document.getElementById("chat");
  let st = null;
  try { st = await (await fetch("/api/chat/status")).json(); } catch (e) { /* shown below */ }
  if (st) {
    const t = st.today;
    document.getElementById("chat-status").textContent = `${st.model} · today ${t.turns} turns · $${t.cost_usd.toFixed(2)} of $${t.cap_usd.toFixed(2)}`;
  }
  const problems = setupProblems(st);
  if (problems.length) {
    off.hidden = false;
    off.innerHTML = "<div>Ask EdgeWatch is not fully set up: " + problems.join("; ") + ".</div>";
    if (!usable(st)) { el.style.display = "none"; return; }
  }
  await customElements.whenDefined("openai-chatkit");
  el.setOptions({ api: { url: "/chatkit", domainKey: domainKey() }, ...OPTIONS });
  el.addEventListener("chatkit.error", (e) => console.error("chatkit", e.detail));
  const q = new URLSearchParams(location.search).get("q");
  if (q) askOnReady(el, q);
}

reportForm("ask-report", "answer", null, "Report a wrong answer (paste the question and what was wrong)");
start();
