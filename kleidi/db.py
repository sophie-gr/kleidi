"""Хранилище шлюза: SQLite через SQLAlchemy (асинхронный драйвер aiosqlite).

Таблицы: пользователи, API-ключи (только хеши секретов), учёт потребления,
журнал аудита (только добавление записей), сессии веб-интерфейса,
зашифрованные секреты, заданные администратором в интерфейсе.
Отдельный сервер СУБД не нужен: база — один файл (требование NFR-05).
"""

from __future__ import annotations

from datetime import date, datetime, timezone

from sqlalchemy import (
    event,
    Boolean, Date, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint, text,
)
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.pool import NullPool


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    login: Mapped[str] = mapped_column(String(64), unique=True)
    # имя для интерфейса («Анна Петрова»); в журнал аудита пишется только логин
    display_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    role: Mapped[str] = mapped_column(String(32))
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    keys: Mapped[list[ApiKey]] = relationship(back_populates="user")


class ApiKey(Base):
    """API-ключ. Сам секрет не хранится — только его HMAC (FR-02)."""

    __tablename__ = "api_keys"

    key_id: Mapped[str] = mapped_column(String(16), primary_key=True)
    secret_hmac: Mapped[str] = mapped_column(String(64))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped[User] = relationship(back_populates="keys")


class WebSession(Base):
    """Сессия веб-интерфейса: одна на браузер, действует, пока действует ключ входа."""

    __tablename__ = "web_sessions"

    token_hmac: Mapped[str] = mapped_column(String(64), primary_key=True)
    key_id: Mapped[str] = mapped_column(ForeignKey("api_keys.key_id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class StoredSecret(Base):
    """Секрет, заданный в интерфейсе (ключ облака). Хранится только зашифрованным."""

    __tablename__ = "secrets"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    ciphertext: Mapped[str] = mapped_column(Text)
    hint: Mapped[str] = mapped_column(String(16), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_by: Mapped[str] = mapped_column(String(64), default="")


class Usage(Base):
    """Потребление пользователя за сутки: токены и расходы на облачные модели."""

    __tablename__ = "usage"
    __table_args__ = (UniqueConstraint("user_id", "day"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    day: Mapped[date] = mapped_column(Date)
    tokens_in: Mapped[int] = mapped_column(Integer, default=0)
    tokens_out: Mapped[int] = mapped_column(Integer, default=0)
    cost_rub: Mapped[float] = mapped_column(Float, default=0.0)


class AuditLog(Base):
    """Журнал аудита. Изменение и удаление записей запрещены триггерами."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    ip: Mapped[str] = mapped_column(String(64))
    status: Mapped[int] = mapped_column(Integer)
    decision: Mapped[str] = mapped_column(String(16))
    key_id: Mapped[str | None] = mapped_column(String(16), nullable=True)
    login: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    model: Mapped[str | None] = mapped_column(String(64), nullable=True)
    backend: Mapped[str | None] = mapped_column(String(32), nullable=True)
    rule: Mapped[str | None] = mapped_column(String(8), nullable=True)
    reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    pii_types: Mapped[str] = mapped_column(String(128), default="")
    injection: Mapped[bool] = mapped_column(Boolean, default=False)
    tokens_in: Mapped[int] = mapped_column(Integer, default=0)
    tokens_out: Mapped[int] = mapped_column(Integer, default=0)
    cost_rub: Mapped[float] = mapped_column(Float, default=0.0)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0)
    prev_hash: Mapped[str] = mapped_column(String(64))
    record_hash: Mapped[str] = mapped_column(String(64))


#: триггеры, делающие журнал аудита «только для добавления» (NFR-07)
AUDIT_TRIGGERS = [
    """CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
       BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END""",
    """CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
       BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END""",
]


#: столбцы, добавленные после первой версии: в существующую базу добавляются при запуске
LATER_COLUMNS = {"users": {"display_name": "VARCHAR(128)"}}


def _add_missing_columns(sync_conn) -> None:
    """Простейшая миграция: недостающие необязательные столбцы добавляются ALTER TABLE."""
    from sqlalchemy import inspect

    inspector = inspect(sync_conn)
    for table, columns in LATER_COLUMNS.items():
        present = {c["name"] for c in inspector.get_columns(table)}
        for name, ddl in columns.items():
            if name not in present:
                sync_conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))


class Database:
    def __init__(self, url: str, pooled: bool = False) -> None:
        """pooled=True — для работающего шлюза: соединения переиспользуются, база
        в режиме WAL с synchronous=NORMAL. Это вдвое сокращает накладные расходы
        на запрос (п. 3.3). pooled=False — соединение на время операции; так удобнее
        в консольных командах и автотестах, где у каждой операции свой цикл событий.
        """
        if pooled:
            self.engine = create_async_engine(url)
            if url.startswith("sqlite"):
                @event.listens_for(self.engine.sync_engine, "connect")
                def _sqlite_pragmas(dbapi_conn, _record) -> None:
                    cur = dbapi_conn.cursor()
                    cur.execute("PRAGMA journal_mode=WAL")      # чтение не ждёт записи
                    cur.execute("PRAGMA synchronous=NORMAL")    # надёжно в режиме WAL
                    cur.execute("PRAGMA busy_timeout=5000")
                    cur.close()
        else:
            self.engine = create_async_engine(url, poolclass=NullPool)
        self.session: async_sessionmaker[AsyncSession] = async_sessionmaker(
            self.engine, expire_on_commit=False
        )

    async def create_all(self) -> None:
        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            await conn.run_sync(_add_missing_columns)
            for ddl in AUDIT_TRIGGERS:
                await conn.execute(text(ddl))

    async def dispose(self) -> None:
        await self.engine.dispose()
