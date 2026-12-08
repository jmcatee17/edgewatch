"""Ask EdgeWatch: a chat assistant over EdgeWatch's data (Part 2).

    tools.py      read-only tools the agent calls (facts, scores, KEV, scorecard)
    rag.py        retrieval index over CVE text, KEV entries, briefs, docs, advisories
    agent.py      the agent (OpenAI Agents SDK), its instructions and a run helper
    grounding.py  checks on answers before they are shown
    server.py     the ChatKit server behind the dashboard's chat panel
    evalset.py    the evaluation question set and its scorer
"""
