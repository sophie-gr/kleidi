"""Управление сотрудниками: общие операции для веб-панели и консольных команд.

Логины сравниваются без учёта регистра: Open WebUI передаёт e-mail сотрудника
в том виде, в каком он записан у него, а в шлюзе логин может быть набран иначе.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from sqlalchemy import func, select

from kleidi.auth.rbac import Policies
from kleidi.db import ApiKey, Database, User, utcnow

#: логин: e-mail сотрудника или короткое имя (латиница, цифры, точка, дефис, подчёркивание)
LOGIN_RE = re.compile(r"^[A-Za-z0-9._%+-]+(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})?$")


class UserError(ValueError):
    """Ошибка операции с пользователем; code — машинный код для API."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class KeyInfo:
    key_id: str
    created_at: str
    expires_at: str | None
    last_used_at: str | None
    active: bool


@dataclass(frozen=True)
class UserInfo:
    login: str
    name: str | None
    role: str
    active: bool
    created_at: str
    last_used_at: str | None
    keys: list[KeyInfo]

    @property
    def active_keys(self) -> int:
        return sum(k.active for k in self.keys)


def _iso(value) -> str | None:
    return value.isoformat() if value else None


def is_email(login: str) -> bool:
    return "@" in login


def validate_login(login: str) -> str:
    login = login.strip()
    if not 2 <= len(login) <= 64 or not LOGIN_RE.match(login):
        raise UserError("invalid_login",
                        "Логин — e-mail сотрудника или имя латиницей (буквы, цифры, . _ -), до 64 символов")
    return login


def clean_name(name: str | None) -> str | None:
    """Имя для интерфейса: без управляющих символов и лишних пробелов, до 128 символов."""
    if name is None:
        return None
    name = "".join(ch for ch in " ".join(name.split()) if ch.isprintable())
    if len(name) > 128:
        raise UserError("invalid_name", "Имя — не длиннее 128 символов")
    return name or None


def validate_role(policies: Policies, role: str) -> str:
    if policies.role(role) is None:
        raise UserError("unknown_role",
                        f"Неизвестная роль {role!r}. Доступные: {', '.join(policies.roles)}")
    return role


async def find_user(db: Database, login: str) -> User | None:
    async with db.session() as session:
        return await session.scalar(select(User).where(func.lower(User.login) == login.strip().lower()))


async def add_user(db: Database, policies: Policies, login: str, role: str,
                   name: str | None = None) -> User:
    login = validate_login(login)
    name = clean_name(name)
    validate_role(policies, role)
    async with db.session() as session:
        if await session.scalar(select(User).where(func.lower(User.login) == login.lower())):
            raise UserError("user_exists", f"Пользователь {login} уже существует")
        user = User(login=login, role=role, display_name=name)
        session.add(user)
        await session.commit()
        await session.refresh(user)
        return user


async def update_user(db: Database, policies: Policies, login: str, *,
                      role: str | None = None, active: bool | None = None,
                      name: str | None = None) -> User:
    """name=None — имя не меняется; пустая строка — имя удаляется."""
    if role is not None:
        validate_role(policies, role)
    async with db.session() as session:
        user = await session.scalar(select(User).where(func.lower(User.login) == login.strip().lower()))
        if user is None:
            raise UserError("user_not_found", f"Пользователь {login} не найден")
        if role is not None:
            user.role = role
        if active is not None:
            user.active = active
        if name is not None:
            user.display_name = clean_name(name)
        await session.commit()
        await session.refresh(user)
        return user


async def list_users(db: Database) -> list[UserInfo]:
    now = utcnow()
    async with db.session() as session:
        users = (await session.scalars(select(User).order_by(func.lower(User.login)))).all()
        keys = (await session.scalars(select(ApiKey).order_by(ApiKey.created_at))).all()
    by_user: dict[int, list[ApiKey]] = {}
    for k in keys:
        by_user.setdefault(k.user_id, []).append(k)

    def key_active(k: ApiKey) -> bool:
        if k.revoked_at is not None:
            return False
        if k.expires_at is None:
            return True
        exp = k.expires_at if k.expires_at.tzinfo else k.expires_at.replace(tzinfo=now.tzinfo)
        return exp > now

    out = []
    for u in users:
        ks = by_user.get(u.id, [])
        used = [k.last_used_at for k in ks if k.last_used_at]
        out.append(UserInfo(
            login=u.login, name=u.display_name, role=u.role, active=u.active, created_at=_iso(u.created_at),
            last_used_at=_iso(max(used)) if used else None,
            keys=[KeyInfo(k.key_id, _iso(k.created_at), _iso(k.expires_at), _iso(k.last_used_at),
                          key_active(k)) for k in ks],
        ))
    return out


async def key_owner(db: Database, key_id: str) -> str | None:
    async with db.session() as session:
        row = (await session.execute(
            select(User.login).join(ApiKey, ApiKey.user_id == User.id).where(ApiKey.key_id == key_id)
        )).first()
        return row[0] if row else None
