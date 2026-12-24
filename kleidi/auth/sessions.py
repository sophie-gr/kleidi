"""Сессии веб-интерфейса.

Сотрудник входит по API-ключу один раз, а браузер получает cookie сессии
(HttpOnly, SameSite=Strict): все вкладки работают под одним пользователем,
а выход завершает сессию везде. В базе хранится только HMAC токена сессии.
Сессия действует, пока не истекла и пока действует ключ, по которому
выполнен вход: отзыв ключа или отключение сотрудника завершают и сессию.
"""

from __future__ import annotations

import secrets
from datetime import timedelta

from sqlalchemy import delete, select

from kleidi.auth.keys import Principal, _as_aware, hash_secret
from kleidi.db import ApiKey, Database, User, WebSession, utcnow

COOKIE = "kleidi_session"
#: заголовок, без которого cookie не принимается: сторонний сайт не может его
#: добавить к запросу в шлюз (защита от подделки межсайтовых запросов)
UI_HEADER = "X-Kleidi-UI"
LIFETIME = timedelta(hours=8)


async def create_session(db: Database, principal: Principal, pepper: str) -> str:
    token = secrets.token_urlsafe(32)
    now = utcnow()
    async with db.session() as s:
        await s.execute(delete(WebSession).where(WebSession.expires_at <= now))
        s.add(WebSession(token_hmac=hash_secret(token, pepper), key_id=principal.key_id,
                         created_at=now, expires_at=now + LIFETIME))
        await s.commit()
    return token


async def session_principal(db: Database, token: str, pepper: str) -> Principal | None:
    if not token or len(token) > 128:
        return None
    now = utcnow()
    async with db.session() as s:
        row = (await s.execute(
            select(WebSession, ApiKey, User)
            .join(ApiKey, WebSession.key_id == ApiKey.key_id)
            .join(User, ApiKey.user_id == User.id)
            .where(WebSession.token_hmac == hash_secret(token, pepper))
        )).first()
    if row is None:
        return None
    sess, key, user = row
    if _as_aware(sess.expires_at) <= now or key.revoked_at is not None or not user.active:
        return None
    if key.expires_at is not None and _as_aware(key.expires_at) <= now:
        return None
    return Principal(user_id=user.id, login=user.login, role=user.role, key_id=key.key_id)


async def end_session(db: Database, token: str, pepper: str) -> None:
    if not token:
        return
    async with db.session() as s:
        await s.execute(delete(WebSession).where(WebSession.token_hmac == hash_secret(token, pepper)))
        await s.commit()
