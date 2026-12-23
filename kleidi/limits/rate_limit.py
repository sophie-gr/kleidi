"""Ограничение частоты запросов: алгоритм «ведро с токенами» (token bucket).

У каждого ключа своё «ведро» ёмкостью rpm. Каждый запрос забирает одну
единицу, ведро равномерно пополняется со скоростью rpm в минуту. Состояние
хранится в памяти процесса: для одного экземпляра шлюза Redis не нужен.
"""

from __future__ import annotations

import time
from dataclasses import dataclass


@dataclass
class _Bucket:
    tokens: float
    updated: float


class RateLimiter:
    def __init__(self) -> None:
        self._buckets: dict[str, _Bucket] = {}

    def allow(self, key: str, rpm: int) -> bool:
        now = time.monotonic()
        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = self._buckets[key] = _Bucket(tokens=float(rpm), updated=now)
        bucket.tokens = min(float(rpm), bucket.tokens + (now - bucket.updated) * rpm / 60.0)
        bucket.updated = now
        if bucket.tokens >= 1.0:
            bucket.tokens -= 1.0
            return True
        return False
