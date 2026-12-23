"""API-ключи: выпуск, хранение, проверка, отзыв.

Формат ключа: kl_<идентификатор 8 символов>_<секрет 32 символа>.
В базе хранится только HMAC-SHA256 секрета с «перцем» (pepper) — секретным
значением из переменной окружения KLEIDI_KEY_PEPPER, которого нет в базе.
Поэтому даже при краже файла базы рабочие ключи восстановить нельзя (FR-02).

Ключи имеют высокую энтропию (около 190 бит), поэтому медленное хеширование
(Argon2, bcrypt) не требуется: HMAC быстр и не добавляет задержку к запросу.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from kleidi.db import ApiKey, Database, User, utcnow

KEY_PREFIX = "kl_"
KEY_ID_LEN = 8


@dataclass(frozen=True)
class Principal:
    """Аутентифицированный субъект запроса."""

    user_id: int
    login: str
    role: str
    key_id: str


def generate_key() -> tuple[str, str, str]:
    """Вернуть (идентификатор, секрет, полный ключ)."""
    key_id = secrets.token_hex(KEY_ID_LEN // 2)
    secret = secrets.token_urlsafe(24)  # 32 символа
    return key_id, secret, f"{KEY_PREFIX}{key_id}_{secret}"


def hash_secret(secret: str, pepper: str) -> str:
    return hmac.new(pepper.encode(), secret.encode(), hashlib.sha256).hexdigest()


def parse_key(raw: str) -> tuple[str, str] | None:
    """Разобрать ключ на идентификатор и секрет; None — неверный формат."""
    if not raw.startswith(KEY_PREFIX):
        return None
    body = raw[len(KEY_PREFIX):]
    key_id, sep, secret = body[:KEY_ID_LEN], body[KEY_ID_LEN:KEY_ID_LEN + 1], body[KEY_ID_LEN + 1:]
    if sep != "_" or len(key_id) != KEY_ID_LEN or len(secret) < 32:
        return None
    return key_id, secret


async def issue_key(db: Database, login: str, pepper: str,
                    days: int | None = None) -> tuple[str, str]:
    """Выпустить ключ пользователю. Возвращает (key_id, полный ключ).

    Полный ключ показывается один раз и нигде не сохраняется.
    """
    async with db.session() as session:
        user = await session.scalar(select(User).where(User.login == login))
        if user is None:
            raise ValueError(f"Пользователь {login!r} не найден")
        key_id, secret, full = generate_key()
        expires = utcnow() + timedelta(days=days) if days else None
        session.add(ApiKey(key_id=key_id, secret_hmac=hash_secret(secret, pepper),
                           user_id=user.id, expires_at=expires))
        await session.commit()
        return key_id, full


async def revoke_key(db: Database, key_id: str) -> bool:
    async with db.session() as session:
        key = await session.get(ApiKey, key_id)
        if key is None or key.revoked_at is not None:
            return False
        key.revoked_at = utcnow()
        await session.commit()
        return True


def _as_aware(value: datetime) -> datetime:
    """SQLite возвращает время без часового пояса; приводим к UTC."""
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


async def authenticate(db: Database, raw_key: str, pepper: str) -> Principal | None:
    """Проверить ключ. None — ключ неверный, отозван, истёк или пользователь отключён."""
    parsed = parse_key(raw_key)
    if parsed is None:
        return None
    key_id, secret = parsed
    async with db.session() as session:
        row = (await session.execute(
            select(ApiKey, User).join(User, ApiKey.user_id == User.id)
            .where(ApiKey.key_id == key_id)
        )).first()
        if row is None:
            # Сравнение всё равно выполняется, чтобы время ответа
            # не выдавало, существует ли идентификатор ключа.
            hmac.compare_digest(hash_secret(secret, pepper), "0" * 64)
            return None
        key, user = row
        if not hmac.compare_digest(hash_secret(secret, pepper), key.secret_hmac):
            return None
        now = utcnow()
        if key.revoked_at is not None or not user.active:
            return None
        if key.expires_at is not None and _as_aware(key.expires_at) <= now:
            return None
        key.last_used_at = now
        await session.commit()
        return Principal(user_id=user.id, login=user.login, role=user.role, key_id=key.key_id)


async def principal_for_login(db: Database, login: str, via_key_id: str) -> Principal | None:
    """Субъект для запроса, переданного веб-клиентом от имени сотрудника (делегирование).

    Возвращает активного пользователя с этим логином (без учёта регистра) или None.
    key_id — ключ веб-клиента, чтобы в журнале было видно, через что пришёл запрос.
    """
    login = login.strip()
    if not login:
        return None
    async with db.session() as session:
        users = (await session.execute(
            select(User).where(func.lower(User.login) == login.lower())
        )).scalars().all()
    if len(users) != 1:  # нет такого или логин неоднозначен
        return None
    user = users[0]
    if not user.active:
        return None
    return Principal(user_id=user.id, login=user.login, role=user.role, key_id=via_key_id)
