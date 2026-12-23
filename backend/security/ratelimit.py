"""In-memory sliding-window rate limiter (single-worker deployment).

Used for login brute-force protection. State is per-process; with multiple
workers each worker enforces its own window (documented limitation).
"""

from __future__ import annotations

import threading
import time
from collections import deque


class SlidingWindowLimiter:
    def __init__(self, max_attempts: int = 5, window_seconds: int = 300) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._attempts: dict[str, deque[float]] = {}

    def _prune(self, key: str, now: float) -> deque[float]:
        bucket = self._attempts.setdefault(key, deque())
        while bucket and now - bucket[0] > self.window_seconds:
            bucket.popleft()
        return bucket

    def check(self, key: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        with self._lock:
            now = time.monotonic()
            bucket = self._prune(key, now)
            if len(bucket) < self.max_attempts:
                return True, 0
            retry_after = int(self.window_seconds - (now - bucket[0])) + 1
            return False, max(1, retry_after)

    def fail(self, key: str) -> None:
        with self._lock:
            now = time.monotonic()
            self._prune(key, now).append(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._attempts.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._attempts.clear()


login_limiter = SlidingWindowLimiter(max_attempts=5, window_seconds=300)
mfa_limiter = SlidingWindowLimiter(max_attempts=5, window_seconds=300)
