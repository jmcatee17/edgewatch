"""ChatKit server for the dashboard's chat panel (OpenAI's ChatKit front end, self-hosted backend).

The browser loads OpenAI's ChatKit web component and points it at POST /chatkit on
this app. Threads and messages are stored in EdgeWatch's own SQLite database
(`chatkit_threads`, `chatkit_items`); answers come from agent.aask, so every turn
goes through the same tools, grounding check and logging as the CLI. Once the answer is
shown, the judge model double-checks it (judge.after) and, if a claim fails, a note follows.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

from chatkit.server import ChatKitServer
from chatkit.store import Store
from chatkit.types import (AssistantMessageContent, AssistantMessageItem, ErrorEvent, Page, ProgressUpdateEvent,
                           ThreadItemDoneEvent, ThreadMetadata, UserMessageItem)
from pydantic import TypeAdapter

from chatkit.types import ThreadItem

from ..db import connect
from . import agent, grounding, judge

log = logging.getLogger(__name__)

_ITEM = TypeAdapter(ThreadItem)
HISTORY_TURNS = 6

TOOL_LABELS = {
    "get_cve": ("search", "Looking up {cve_id}"), "explain_score": ("analytics", "Explaining the score for {cve_id}"),
    "search_cves": ("search", "Searching CVEs"), "todays_queue": ("calendar", "Reading today's queue"),
    "vendor_history": ("book-clock", "Checking {vendor}'s KEV history"), "scorecard": ("chart", "Reading the scorecard"),
    "model_info": ("info", "Checking the production model"), "search_docs": ("book-open", "Searching advisories and docs"),
}


class SQLiteStore(Store[dict]):
    """ChatKit threads and items as JSON rows in the EdgeWatch database."""

    async def load_thread(self, thread_id, context):
        with connect(readonly=True) as conn:
            r = conn.execute("SELECT data FROM chatkit_threads WHERE thread_id = ?", (thread_id,)).fetchone()
        if not r:
            from chatkit.errors import NotFoundError
            raise NotFoundError(f"thread {thread_id} not found")
        return ThreadMetadata.model_validate_json(r[0])

    async def save_thread(self, thread, context):
        with connect() as conn:
            conn.execute("INSERT OR REPLACE INTO chatkit_threads (thread_id, created_at, data) VALUES (?,?,?)",
                         (thread.id, thread.created_at.isoformat(), thread.model_dump_json()))

    async def load_threads(self, limit, after, order, context):
        return self._page("SELECT thread_id AS id, created_at, data FROM chatkit_threads", (), limit, after, order,
                          ThreadMetadata.model_validate_json)

    async def load_thread_items(self, thread_id, after, limit, order, context):
        return self._page("SELECT item_id AS id, created_at, data FROM chatkit_items WHERE thread_id = ?",
                          (thread_id,), limit, after, order, _ITEM.validate_json)

    def _page(self, base, params, limit, after, order, parse):
        desc = order == "desc"
        with connect(readonly=True) as conn:
            rows = conn.execute(f"{base} {'AND' if 'WHERE' in base else 'WHERE'} 1=1 "
                                f"ORDER BY created_at {'DESC' if desc else 'ASC'}, id", params).fetchall()
        ids = [r["id"] for r in rows]
        start = ids.index(after) + 1 if after in ids else 0
        part = rows[start:start + limit]
        has_more = start + limit < len(rows)
        return Page(data=[parse(r["data"]) for r in part], has_more=has_more,
                    after=part[-1]["id"] if part and has_more else None)

    async def add_thread_item(self, thread_id, item, context):
        await self.save_item(thread_id, item, context)

    async def save_item(self, thread_id, item, context):
        with connect() as conn:
            conn.execute("INSERT OR REPLACE INTO chatkit_items (item_id, thread_id, created_at, data) VALUES (?,?,?,?)",
                         (item.id, thread_id, item.created_at.isoformat(), item.model_dump_json()))

    async def load_item(self, thread_id, item_id, context):
        with connect(readonly=True) as conn:
            r = conn.execute("SELECT data FROM chatkit_items WHERE item_id = ? AND thread_id = ?",
                             (item_id, thread_id)).fetchone()
        if not r:
            from chatkit.errors import NotFoundError
            raise NotFoundError(f"item {item_id} not found")
        return _ITEM.validate_json(r[0])

    async def delete_thread(self, thread_id, context):
        with connect() as conn:
            conn.execute("DELETE FROM chatkit_items WHERE thread_id = ?", (thread_id,))
            conn.execute("DELETE FROM chatkit_threads WHERE thread_id = ?", (thread_id,))

    async def delete_thread_item(self, thread_id, item_id, context):
        with connect() as conn:
            conn.execute("DELETE FROM chatkit_items WHERE item_id = ? AND thread_id = ?", (item_id, thread_id))

    async def save_attachment(self, attachment, context):
        raise NotImplementedError("attachments are not supported")

    async def load_attachment(self, attachment_id, context):
        raise NotImplementedError("attachments are not supported")

    async def delete_attachment(self, attachment_id, context):
        raise NotImplementedError("attachments are not supported")


def _text(item) -> str:
    return "".join(getattr(c, "text", "") or "" for c in (item.content or []))


def _tool_label(name: str, args: dict | None) -> tuple[str, str]:
    icon, label = TOOL_LABELS.get(name, ("dot", name))
    try:
        return icon, label.format(**{k: v for k, v in (args or {}).items() if v is not None})
    except (KeyError, IndexError):
        return icon, label.split(" {")[0]


def _progress_reporter(q: asyncio.Queue):
    """on_tool callback: queue a progress line (tools may run on another thread)."""
    loop = asyncio.get_running_loop()
    return lambda name, args: loop.call_soon_threadsafe(q.put_nowait, _tool_label(name, args))


async def _progress(task: asyncio.Task, q: asyncio.Queue):
    """Progress events while the turn runs."""
    while not task.done():
        try:
            icon, label = await asyncio.wait_for(q.get(), timeout=0.25)
            yield ProgressUpdateEvent(icon=icon, text=label)
        except asyncio.TimeoutError:
            pass


def _message(store, thread, context, text: str) -> AssistantMessageItem:
    return AssistantMessageItem(
        id=store.generate_item_id("message", thread, context), thread_id=thread.id,
        created_at=datetime.now(timezone.utc), content=[AssistantMessageContent(text=text, annotations=[])])


class EdgeWatchChat(ChatKitServer[dict]):
    def __init__(self, store: Store | None = None, model=None):
        super().__init__(store or SQLiteStore())
        self.model = model                       # tests pass a fake model

    async def _history(self, thread, current_id) -> list[dict]:
        page = await self.store.load_thread_items(thread.id, None, 4 * HISTORY_TURNS, "desc", {})
        out = []
        for it in reversed(page.data):
            if it.id == current_id:
                continue
            if isinstance(it, UserMessageItem):
                out.append({"role": "user", "content": _text(it)})
            elif isinstance(it, AssistantMessageItem):
                out.append({"role": "assistant", "content": _text(it)})
        return out[-2 * HISTORY_TURNS:]

    async def respond(self, thread, input_user_message, context):
        if input_user_message is None:
            return
        question = _text(input_user_message).strip()
        if not question:
            return
        if not thread.title:
            thread.title = question[:60]
        history = await self._history(thread, input_user_message.id)

        q: asyncio.Queue = asyncio.Queue()
        task = asyncio.create_task(agent.aask(question, history=history, thread_id=thread.id, model=self.model,
                                              rewrite_model=self.model, on_tool=_progress_reporter(q),
                                              link_base=(context or {}).get("base", "")))
        async for event in _progress(task, q):
            yield event
        try:
            res = task.result()
            text = res["shown"]
        except agent.CostCapReached as e:
            yield ErrorEvent(message=str(e), allow_retry=False)
            return
        except Exception as e:  # noqa: BLE001
            log.exception("chat turn failed")
            yield ErrorEvent(message=f"Ask EdgeWatch failed: {type(e).__name__}", allow_retry=True)
            return
        yield ThreadItemDoneEvent(item=_message(self.store, thread, context, text))
        async for event in self._second_check(thread, res, context):
            yield event

    async def _second_check(self, thread, res: dict, context):
        """After the answer is shown: the judge model, and a note if a claim fails it."""
        if not judge.applies(res):
            return
        yield ProgressUpdateEvent(icon="check-circle", text="Double-checking the figures")
        text = judge.note(await judge.after(res, self.model))
        if text:
            linked = grounding.linkify(text, res["calls"], (context or {}).get("base", ""))
            yield ThreadItemDoneEvent(item=_message(self.store, thread, context, linked))


_server: EdgeWatchChat | None = None


def server() -> EdgeWatchChat:
    global _server
    if _server is None:
        _server = EdgeWatchChat()
    return _server
