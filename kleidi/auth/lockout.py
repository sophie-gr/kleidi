"""Защита от перебора ключей: временная блокировка IP после серии неудач."""

from __future__ import annotations

import time
from collections import defaultdict, deque


class FailedAuthTracker:
    def __init__(self, max_failures: int, window_s: float, lockout_s: float) -> None:
        self.max_failures = max_failures
        self.window_s = window_s
        self.lockout_s = lockout_s
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._locked_until: dict[str, float] = {}

    def is_locked(self, ip: str) -> bool:
        until = self._locked_until.get(ip)
        if until is None:
            return False
        if time.monotonic() >= until:
            del self._locked_until[ip]
            return False
        return True

    def register_failure(self, ip: str) -> None:
        now = time.monotonic()
        attempts = self._failures[ip]
        attempts.append(now)
        while attempts and now - attempts[0] > self.window_s:
            attempts.popleft()
        if len(attempts) >= self.max_failures:
            self._locked_until[ip] = now + self.lockout_s
            attempts.clear()

    def register_success(self, ip: str) -> None:
        self._failures.pop(ip, None)
