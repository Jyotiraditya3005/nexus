"""
Live event delivery.

The audit table is the source of truth and doubles as the event outbox: a
stream is a cursor over `audit_events.seq`. Nothing is dropped when a client is
slow, a reconnecting client resumes from its `Last-Event-ID`, and events
written by another replica show up on the next poll. `wake()` only makes
same-process delivery immediate.
"""
from __future__ import annotations

import asyncio


class EventBus:
    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._waiters: set[asyncio.Event] = set()

    def bind(self, loop: asyncio.AbstractEventLoop | None) -> None:
        self._loop = loop
        self._waiters.clear()

    def wake(self) -> None:
        """Safe to call from any thread."""
        loop = self._loop
        if loop is not None and not loop.is_closed():
            loop.call_soon_threadsafe(self._set_all)

    def _set_all(self) -> None:
        for w in self._waiters:
            w.set()

    def subscribe(self) -> asyncio.Event:
        waiter = asyncio.Event()
        self._waiters.add(waiter)
        return waiter

    def unsubscribe(self, waiter: asyncio.Event) -> None:
        self._waiters.discard(waiter)

    @property
    def subscribers(self) -> int:
        return len(self._waiters)


bus = EventBus()
