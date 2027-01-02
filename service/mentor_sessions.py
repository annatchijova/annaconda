"""Process-local, single-writer conversations with isolated ADK runners."""
from __future__ import annotations

import logging
import threading
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass

from fastapi import HTTPException

log = logging.getLogger(__name__)


@dataclass
class _Conversation:
    owner: tuple
    runner: object = None
    active: bool = True
    idle_since: float = 0


async def _close(item):
    if item.runner is not None:
        try:
            await item.runner.close()
        except Exception:
            log.warning("Mentor runner cleanup failed")


class Conversations:
    """Keep active turns pinned. Expire idle sessions on the next request.

    At capacity the longest-idle conversation makes room. Refusing instead
    would let one caller opening new conversations at the permitted rate lock
    everyone out for the whole idle period.
    """

    def __init__(self, capacity=128, idle_seconds=1800):
        self._items = {}
        self._lock = threading.Lock()
        self.capacity = capacity
        self.idle_seconds = idle_seconds

    @asynccontextmanager
    async def turn(self, owner, requested, factory):
        now = time.monotonic()
        with self._lock:
            expired = [key for key, item in self._items.items()
                       if not item.active and now - item.idle_since >= self.idle_seconds]
            retired = [self._items.pop(key) for key in expired]
            if requested is None and len(self._items) >= self.capacity:
                idle = [key for key, item in self._items.items() if not item.active]
                if idle:
                    oldest = min(idle, key=lambda key: self._items[key].idle_since)
                    retired.append(self._items.pop(oldest))
        for item in retired:
            await _close(item)

        with self._lock:
            if requested is None:
                if len(self._items) >= self.capacity:
                    raise HTTPException(503, "mentor at capacity")
                sid = uuid.uuid4().hex
                item = self._items[sid] = _Conversation(owner)
            else:
                sid = requested
                item = self._items.get(sid)
                if item is None or item.owner != owner:
                    raise HTTPException(404, "conversation not found")
                if item.active:
                    raise HTTPException(409, "another turn is in progress")
                item.active = True
        try:
            if requested is None:
                item.runner = factory()
                await item.runner.session_service.create_session(
                    app_name="vigia_mentor", user_id=sid, session_id=sid)
            yield sid, item.runner
        except BaseException:
            # Interrupted streams can leave partial ADK events. Never resume
            # them, including when the caller disconnected mid-turn.
            with self._lock:
                del self._items[sid]
            await _close(item)
            raise
        else:
            with self._lock:
                item.idle_since = time.monotonic()
                item.active = False
