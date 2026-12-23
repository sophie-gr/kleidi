"""Журнал аудита (регистрация событий безопасности, FR-12, FR-13, NFR-07).

Каждое обращение к модели и каждый отказ записываются с метаданными:
кто, когда, к какой модели, куда направлен запрос, по какому правилу,
какие типы ПДн найдены, сколько токенов и рублей потрачено. Текст запросов
и ответов не сохраняется: иначе журнал сам стал бы базой персональных данных
(ч. 5 ст. 18 152-ФЗ).

Защита от изменения задним числом:
  1) триггеры SQLite запрещают UPDATE и DELETE в таблице журнала;
  2) записи связаны хеш-цепочкой: хеш каждой записи вычисляется из её полей
     и хеша предыдущей. Изменение любой записи в обход триггеров нарушает
     цепочку, что обнаруживает проверка verify_chain.
"""

from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import json
import logging
from dataclasses import asdict, dataclass, fields
from datetime import datetime, timezone

from sqlalchemy import select

from kleidi.db import AuditLog, Database, utcnow

log = logging.getLogger("kleidi.audit")

GENESIS_HASH = "0" * 64


@dataclass
class AuditEvent:
    """Событие для журнала (без текста запроса)."""

    ip: str
    status: int = 0
    decision: str = ""          # local | cloud | cloud_masked | deny | block | reject | error | auth_failed
    key_id: str | None = None
    login: str | None = None
    role: str | None = None
    model: str | None = None
    backend: str | None = None
    rule: str | None = None
    reason: str | None = None
    pii_types: str = ""
    injection: bool = False
    tokens_in: int = 0
    tokens_out: int = 0
    cost_rub: float = 0.0
    latency_ms: int = 0


EVENT_FIELDS = [f.name for f in fields(AuditEvent)]
EXPORT_FIELDS = ["id", "ts", *EVENT_FIELDS, "prev_hash", "record_hash"]


def _ts(value: datetime) -> str:
    """Единое строковое представление времени (UTC) для вычисления хеша."""
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value.isoformat(timespec="microseconds")


def _canonical(ts: datetime, values: dict) -> str:
    data = {"ts": _ts(ts)}
    for name in EVENT_FIELDS:
        v = values[name]
        if name == "cost_rub":
            v = f"{float(v):.6f}"
        elif name == "injection":
            v = bool(v)
        data[name] = v
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def compute_hash(prev_hash: str, ts: datetime, values: dict) -> str:
    return hashlib.sha256((prev_hash + _canonical(ts, values)).encode("utf-8")).hexdigest()


class AuditLogger:
    """Последовательная запись событий с продолжением хеш-цепочки."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self._lock = asyncio.Lock()
        self._last_hash: str | None = None

    async def write(self, event: AuditEvent) -> None:
        async with self._lock:  # записи добавляются строго по одной: цепочка не ветвится
            async with self.db.session() as session:
                if self._last_hash is None:
                    self._last_hash = await session.scalar(
                        select(AuditLog.record_hash).order_by(AuditLog.id.desc()).limit(1)
                    ) or GENESIS_HASH
                ts = utcnow()
                values = asdict(event)
                record_hash = compute_hash(self._last_hash, ts, values)
                session.add(AuditLog(ts=ts, **values, prev_hash=self._last_hash,
                                     record_hash=record_hash))
                await session.commit()
                self._last_hash = record_hash


@dataclass
class ChainCheck:
    ok: bool
    records: int
    broken_at: int | None = None   # id первой записи, где цепочка нарушена


async def verify_chain(db: Database) -> ChainCheck:
    """Проверить целостность журнала."""
    prev = GENESIS_HASH
    count = 0
    async with db.session() as session:
        rows = await session.stream_scalars(select(AuditLog).order_by(AuditLog.id))
        async for row in rows:
            count += 1
            values = {name: getattr(row, name) for name in EVENT_FIELDS}
            if row.prev_hash != prev or compute_hash(prev, row.ts, values) != row.record_hash:
                return ChainCheck(False, count, row.id)
            prev = row.record_hash
    return ChainCheck(True, count)


async def fetch_records(db: Database, limit: int = 100, login: str | None = None,
                        since: datetime | None = None) -> list[dict]:
    """Последние записи журнала (новые сверху)."""
    async with db.session() as session:
        query = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
        if login:
            query = query.where(AuditLog.login == login)
        if since:
            query = query.where(AuditLog.ts >= since)
        rows = (await session.scalars(query)).all()
    result = []
    for row in rows:
        item = {name: getattr(row, name) for name in EXPORT_FIELDS}
        item["ts"] = _ts(row.ts) + "Z"
        result.append(item)
    return result


def to_csv(records: list[dict]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=EXPORT_FIELDS)
    writer.writeheader()
    writer.writerows(records)
    return buffer.getvalue()
