"""In-process asynchronous event bus + WebSocket fan-out (Redis optional)."""

from __future__ import annotations

import asyncio
import json
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, AsyncIterator

from pydantic import BaseModel, Field

from backend.core.logging import get_logger

log = get_logger("events")


class Event(BaseModel):
    id: str = Field(default_factory=lambda: __import__("uuid").uuid4().hex)
    type: str
    payload: dict[str, Any] = Field(default_factory=dict)
    severity: str = "info"
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EventBus:
    """Lightweight pub/sub suitable for single-worker 8 GB deployments."""

    def __init__(self, history_size: int = 500) -> None:
        self._subscribers: dict[str, set[asyncio.Queue[Event]]] = defaultdict(set)
        self._history: deque[Event] = deque(maxlen=history_size)

    async def publish(self, event: Event) -> Event:
        self._history.append(event)
        for queue in set(self._subscribers.get("*", set())) | set(self._subscribers.get(event.type, set())):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                log.warning("event_queue_full", extra={"event": event.type})
        return event

    async def emit(self, event_type: str, payload: dict[str, Any], severity: str = "info") -> Event:
        event = Event(type=event_type, payload=payload, severity=severity)
        return await self.publish(event)

    def history(self, event_type: str | None = None, limit: int = 50) -> list[Event]:
        items = list(self._history)
        if event_type:
            items = [e for e in items if e.type == event_type]
        return items[-limit:]

    async def subscribe(self, patterns: list[str] | None = None, maxsize: int = 100) -> AsyncIterator[Event]:
        queue: asyncio.Queue[Event] = asyncio.Queue(maxsize=maxsize)
        keys = patterns or ["*"]
        for key in keys:
            self._subscribers[key].add(queue)
        try:
            while True:
                yield await queue.get()
        finally:
            for key in keys:
                self._subscribers[key].discard(queue)

    def to_sse(self, event: Event) -> str:
        return f"data: {json.dumps(event.model_dump(mode='json'))}\n\n"

    def set_loop(self, loop: asyncio.AbstractEventLoop | None) -> None:
        """Register the main application loop so sync workers can emit events safely."""
        self._loop = loop

    def emit_sync(self, event_type: str, payload: dict[str, Any], severity: str = "info") -> None:
        """Thread-safe emit from sync endpoints/workers; no-op if no loop is registered."""
        loop = getattr(self, "_loop", None)
        if loop is None or loop.is_closed():
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            loop.create_task(self.emit(event_type, payload, severity))
        else:
            loop.call_soon_threadsafe(lambda: loop.create_task(self.emit(event_type, payload, severity)))


event_bus = EventBus()
