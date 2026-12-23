"""Учётные записи сотрудников в веб-чате Open WebUI («один вход»).

Сотрудник заводится один раз — в панели шлюза: шлюз создаёт пользователя у себя
и учётную запись в Open WebUI с тем же e-mail. Для этого шлюз входит в Open WebUI
под служебной учётной записью администратора (OPENWEBUI_ADMIN_EMAIL и
OPENWEBUI_ADMIN_PASSWORD в .env; в Docker Compose та же учётная запись создаётся
при первом запуске Open WebUI через WEBUI_ADMIN_EMAIL / WEBUI_ADMIN_PASSWORD).

Используются методы API Open WebUI (проверено по исходному коду версии 0.13.0):
POST /api/v1/auths/signin, POST /api/v1/auths/add, GET /api/v1/users/search,
POST /api/v1/users/{id}/update. Отключённому в шлюзе сотруднику в Open WebUI
назначается роль pending: войти он может, но чат ему недоступен.
"""

from __future__ import annotations

import secrets
import string

import httpx

#: роли Open WebUI
ROLE_USER, ROLE_ADMIN, ROLE_PENDING = "user", "admin", "pending"


class ChatAccountError(RuntimeError):
    """Open WebUI недоступен или отклонил операцию."""


def generate_password(length: int = 14) -> str:
    """Временный пароль: буквы и цифры, без похожих символов (0/O, 1/l/I)."""
    alphabet = "".join(c for c in string.ascii_letters + string.digits if c not in "0O1lI")
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if any(c.isdigit() for c in pw) and any(c.isupper() for c in pw) and any(c.islower() for c in pw):
            return pw


class OpenWebUI:
    def __init__(self, base_url: str, admin_email: str, admin_password: str,
                 timeout: float = 15.0, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.admin_email = admin_email
        self.admin_password = admin_password
        self._client = httpx.AsyncClient(base_url=self.base_url, timeout=timeout, transport=transport)
        self._token: str | None = None

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.admin_email and self.admin_password)

    async def close(self) -> None:
        await self._client.aclose()

    async def _request(self, method: str, path: str, **kw) -> dict:
        for attempt in (1, 2):
            if self._token is None:
                await self._signin()
            try:
                resp = await self._client.request(method, path, headers={"Authorization": f"Bearer {self._token}"}, **kw)
            except httpx.HTTPError as exc:
                raise ChatAccountError(f"Open WebUI недоступен ({type(exc).__name__})") from exc
            if resp.status_code == 401 and attempt == 1:
                self._token = None  # истёк токен — войти заново
                continue
            if resp.status_code >= 400:
                raise ChatAccountError(_detail(resp))
            return resp.json() if resp.content else {}
        raise ChatAccountError("Open WebUI: не удалось войти служебной учётной записью")

    async def _signin(self) -> None:
        try:
            resp = await self._client.post("/api/v1/auths/signin",
                                           json={"email": self.admin_email, "password": self.admin_password})
        except httpx.HTTPError as exc:
            raise ChatAccountError(f"Open WebUI недоступен ({type(exc).__name__})") from exc
        if resp.status_code >= 400:
            raise ChatAccountError("Open WebUI отклонил служебную учётную запись "
                                   "(проверьте OPENWEBUI_ADMIN_EMAIL и OPENWEBUI_ADMIN_PASSWORD): " + _detail(resp))
        token = resp.json().get("token")
        if not token:
            raise ChatAccountError("Open WebUI не выдал токен (включена двухфакторная аутентификация?)")
        self._token = token

    async def find(self, email: str) -> dict | None:
        data = await self._request("GET", "/api/v1/users/search", params={"query": email})
        for user in data.get("users", []):
            if user.get("email", "").lower() == email.lower():
                return user
        return None

    async def create(self, email: str, name: str, role: str = ROLE_USER) -> str:
        """Создать учётную запись; возвращает временный пароль (показывается один раз)."""
        password = generate_password()
        await self._request("POST", "/api/v1/auths/add",
                            json={"email": email, "name": name, "password": password, "role": role})
        return password

    async def set_role(self, email: str, role: str) -> bool:
        """Сменить роль в Open WebUI; False — учётной записи нет."""
        user = await self.find(email)
        if user is None:
            return False
        await self._request("POST", f"/api/v1/users/{user['id']}/update", json={"role": role})
        return True

    async def reset_password(self, email: str) -> str | None:
        user = await self.find(email)
        if user is None:
            return None
        password = generate_password()
        await self._request("POST", f"/api/v1/users/{user['id']}/update", json={"password": password})
        return password


def _detail(resp: httpx.Response) -> str:
    try:
        detail = resp.json().get("detail")
    except ValueError:
        detail = None
    return f"Open WebUI: {detail or resp.reason_phrase} ({resp.status_code})"


def display_name(login: str) -> str:
    """Имя для Open WebUI из e-mail: anna.petrova@firm.ru → Anna Petrova."""
    local = login.split("@", 1)[0]
    return " ".join(p.capitalize() for p in local.replace("_", ".").replace("-", ".").split(".") if p) or login
