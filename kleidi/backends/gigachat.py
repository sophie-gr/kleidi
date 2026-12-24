"""Адаптер облачного бэкенда GigaChat.

Схема доступа (документация GigaChat API):
1. Ключ авторизации из личного кабинета обменивается на токен доступа:
   POST https://ngw.devices.sberbank.ru:9443/api/v2/oauth,
   заголовки Authorization: Basic <ключ>, RqUID: <uuid4>, тело scope=...
2. Токен действует 30 минут и передаётся как Bearer.
3. Запросы генерации — в OpenAI-совместимом формате на https://api.giga.chat/v1.

Ключ авторизации хранится только на шлюзе и не выдаётся клиентам (FR-17).
"""

from __future__ import annotations

import asyncio
import ssl
import time
import uuid

import httpx

from kleidi.backends.base import BackendError
from kleidi.backends.openai_compat import OpenAICompatBackend

#: обновлять токен за минуту до истечения срока действия
TOKEN_REFRESH_MARGIN_S = 60


class GigaChatTokenManager:
    """Получение и кэширование токена доступа GigaChat."""

    def __init__(self, client: httpx.AsyncClient, oauth_url: str,
                 auth_key: str, scope: str) -> None:
        self._client = client
        self._oauth_url = oauth_url
        self._auth_key = auth_key
        self._scope = scope
        self._token: str | None = None
        self._expires_at: float = 0.0
        self._lock = asyncio.Lock()

    def _valid(self) -> bool:
        return self._token is not None and time.time() < self._expires_at - TOKEN_REFRESH_MARGIN_S

    async def get(self) -> str:
        if self._valid():
            return self._token  # type: ignore[return-value]
        async with self._lock:  # один запрос токена при параллельных обращениях
            if self._valid():
                return self._token  # type: ignore[return-value]
            try:
                resp = await self._client.post(
                    self._oauth_url,
                    headers={
                        "Authorization": f"Basic {self._auth_key}",
                        "RqUID": str(uuid.uuid4()),
                        "Accept": "application/json",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                    data={"scope": self._scope},
                )
                resp.raise_for_status()
                data = resp.json()
                self._token = data["access_token"]
                expires_at = float(data["expires_at"])
            except (httpx.HTTPError, KeyError, ValueError) as exc:
                raise BackendError(f"gigachat oauth: {type(exc).__name__}") from exc
            # expires_at приходит в секундах или миллисекундах Unix-времени
            self._expires_at = expires_at / 1000 if expires_at > 1e11 else expires_at
            return self._token


class StaticToken:
    """Готовый токен доступа, введённый администратором: не обновляется.

    Токен GigaChat действует около 30 минут; после этого запросы получают отказ,
    и нужно ввести новый токен или ключ авторизации.
    """

    def __init__(self, token: str) -> None:
        self._token = token

    async def get(self) -> str:
        return self._token


class GigaChatBackend(OpenAICompatBackend):
    def __init__(self, name: str, base_url: str, model: str, auth_key: str,
                 scope: str, oauth_url: str, timeout: float = 60.0,
                 verify: bool | str | ssl.SSLContext = True,
                 client: httpx.AsyncClient | None = None, access_token: str = "") -> None:
        super().__init__(name=name, base_url=base_url, model=model,
                         timeout=timeout, verify=verify, client=client)
        self.tokens: GigaChatTokenManager | StaticToken = (
            GigaChatTokenManager(self._client, oauth_url, auth_key, scope) if auth_key
            else StaticToken(access_token))

    async def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {await self.tokens.get()}"}

    async def health(self) -> bool:
        try:
            return await super().health()
        except BackendError:
            return False
