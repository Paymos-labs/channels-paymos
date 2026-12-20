"""Pluggable and bounded in-memory webhook event deduplication stores.

Prevents duplicate real-time broadcasts when Paymos retries webhook deliveries while
bounding memory usage (strict FIFO TTL + bounded capacity eviction) so workers cannot
OOM under high throughput. Loop-agnostic (no bound ``asyncio.Lock`` in ``__init__``) so
instances remain safe across multiple event loops on Python 3.10+.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Protocol, runtime_checkable

__all__ = (
    "DEFAULT_DEDUP_MAX_ENTRIES",
    "DEFAULT_DEDUP_TTL_SECONDS",
    "EventDedupStore",
    "InMemoryEventDedupStore",
)

DEFAULT_DEDUP_MAX_ENTRIES = 10_000
DEFAULT_DEDUP_TTL_SECONDS = 86_400  # 24 hours


@runtime_checkable
class EventDedupStore(Protocol):
    """Async idempotency store protocol for deduplicating verified Paymos webhook events."""

    async def check_and_mark(self, key: str) -> bool:
        """Atomically record ``key``.

        Return ``True`` if ``key`` is new (newly marked), or ``False`` if ``key`` was
        already processed within the active deduplication window.
        """
        ...

    async def unmark(self, key: str) -> None:
        """Remove ``key`` if downstream broadcast failed so a retry can succeed."""
        ...


class InMemoryEventDedupStore:
    """Bounded O(1) FIFO-TTL in-memory webhook deduplication store.

    Preserves strict monotonic insertion order so ``_evict_expired`` never evicts live
    entries prematurely, and uses no loop-bound ``asyncio.Lock`` (all mutations execute
    synchronously without ``await``), avoiding cross-loop ``RuntimeError`` on Python 3.10.
    """

    __slots__ = ("_max_entries", "_ttl_seconds", "_clock", "_entries")

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_DEDUP_MAX_ENTRIES,
        ttl_seconds: int = DEFAULT_DEDUP_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer.")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds < 1:
            raise ValueError("ttl_seconds must be a positive integer.")
        self._max_entries = max_entries
        self._ttl_seconds = ttl_seconds
        self._clock = clock
        self._entries: OrderedDict[str, float] = OrderedDict()

    def _evict_expired(self, now: float) -> None:
        cutoff = now - self._ttl_seconds
        while self._entries:
            oldest_key, ts = next(iter(self._entries.items()))
            if ts > cutoff:
                break
            self._entries.pop(oldest_key, None)

    async def check_and_mark(self, key: str) -> bool:
        """Mark ``key`` if unseen or expired. Return ``True`` for fresh events, ``False`` for duplicates."""
        if not isinstance(key, str) or not key:
            raise ValueError("Deduplication key must be a non-empty string.")
        now = self._clock()
        self._evict_expired(now)
        existing_ts = self._entries.get(key)
        if existing_ts is not None and (now - existing_ts) < self._ttl_seconds:
            # Never reorder on duplicate hit: preserves strict FIFO timestamp order for TTL eviction.
            return False
        if existing_ts is not None:
            del self._entries[key]
        self._entries[key] = now
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)
        return True

    async def unmark(self, key: str) -> None:
        """Delete ``key`` so failed downstream broadcasts can be retried cleanly."""
        if not isinstance(key, str) or not key:
            return
        self._entries.pop(key, None)

    async def is_seen(self, key: str) -> bool:
        """Return ``True`` iff ``key`` is currently active in the deduplication window."""
        now = self._clock()
        self._evict_expired(now)
        existing_ts = self._entries.get(key)
        return existing_ts is not None and (now - existing_ts) < self._ttl_seconds

    @property
    def size(self) -> int:
        """Current number of tracked keys."""
        return len(self._entries)

    async def clear(self) -> None:
        """Clear all tracked keys."""
        self._entries.clear()
