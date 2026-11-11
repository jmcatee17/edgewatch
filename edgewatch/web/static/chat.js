/* Ask EdgeWatch: OpenAI ChatKit front end talking to this app's /chatkit endpoint. */
(async () => {
  const off = document.getElementById("chat-off");
  const status = document.getElementById("chat-status");
  const el = document.getElementById("chat");
  const q = new URLSearchParams(location.search).get("q");

  let st = null;
  try { st = await (await fetch("/api/chat/status")).json(); } catch (e) { /* shown below */ }
  const problems = [];
  if (!st) problems.push("could not reach /api/chat/status");
  else {
    if (!st.packages.agents || !st.packages.chatkit) problems.push("install the chat extras: <code>pip install -e \".[chat]\"</code>");
    if (!st.api_key) problems.push("add <code>OPENAI_API_KEY</code> to <code>.env</code> and restart <code>edgewatch serve</code>");
    if (!st.index) problems.push("build the retrieval index: <code>edgewatch rag build</code> (search_docs is unavailable until then)");
    const t = st.today;
    status.textContent = `${st.model} · today ${t.turns} turns · $${t.cost_usd.toFixed(2)} of $${t.cap_usd.toFixed(2)}`;
  }
  if (problems.length) {
    off.hidden = false;
    off.innerHTML = "<div>Ask EdgeWatch is not fully set up: " + problems.join("; ") + ".</div>";
    if (!st || !st.packages.agents || !st.api_key) { el.style.display = "none"; return; }
  }

  await customElements.whenDefined("openai-chatkit");
  el.setOptions({
    api: { url: "/chatkit", domainKey: location.hostname === "localhost" || location.hostname === "127.0.0.1" ? "local-dev" : (window.EDGEWATCH_CHATKIT_DOMAIN_KEY || "local-dev") },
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
  });
  el.addEventListener("chatkit.error", (e) => console.error("chatkit", e.detail));
  if (q) {
    el.addEventListener("chatkit.ready", () => { try { el.sendUserMessage({ text: q }); } catch (e) { el.setComposerValue && el.setComposerValue({ text: q }); } }, { once: true });
  }
})();
