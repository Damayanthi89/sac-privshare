"""Thread-safe sliding-window rate limiter."""

import threading
import time
from collections import defaultdict, deque


class SlidingWindowRateLimiter:
    """Tracks attempt timestamps per key inside a sliding time window."""

    def __init__(self) -> None:
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, dq: deque[float], cutoff: float) -> None:
        while dq and dq[0] <= cutoff:
            dq.popleft()

    def is_allowed(self, key: str, max_attempts: int, window_seconds: int) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            dq = self._events[key]
            self._prune(dq, cutoff)
            if len(dq) >= max_attempts:
                retry_after = max(1, int(dq[0] + window_seconds - now) + 1)
                return False, retry_after
            return True, 0

    def record(self, key: str, window_seconds: int) -> None:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            dq = self._events[key]
            self._prune(dq, cutoff)
            dq.append(now)

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._events.clear()
            else:
                self._events.pop(key, None)


rate_limiter = SlidingWindowRateLimiter()
