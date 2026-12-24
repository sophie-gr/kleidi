"""HTTP-приложение шлюза Kleidi.

Порядок обработки запроса к модели:
аутентификация (401) → авторизация по роли (403) → частота запросов (429)
→ размер запроса (413) → суточная квота токенов (429) → поиск персональных
данных и шаблонов внедрения инструкций → маршрутизатор R1–R11 (403 при
блокировке) → маскирование ПДн (если выбрано) → обращение к модели
(503 при недоступности) → обратная подстановка ПДн → учёт потребления.

Каждый исход — успех, отказ, ошибка — записывается в журнал аудита
и учитывается в метриках.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Callable, Literal
from pathlib import Path

from fastapi import Depends, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from fastapi.responses import (
    JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse,
)
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from kleidi import __version__
from kleidi.audit import AuditEvent, AuditLogger, fetch_records, to_csv, verify_chain
from kleidi.auth.keys import Principal, authenticate, issue_key, parse_key, principal_for_login, revoke_key
from kleidi.auth.lockout import FailedAuthTracker
from kleidi.auth import sessions as web_sessions
from kleidi.auth.rbac import Policies, load_policies
from kleidi.backends import Backend, BackendError, BackendRequest, build_backend, build_backends, build_gigachat
from kleidi.backends.diagnose import diagnose
from kleidi.backends.mock import MockBackend
from kleidi.config import BackendConfig, GatewayConfig, Settings, load_gateway_config
from kleidi import secret_store
from kleidi.db import Database
from kleidi.guard import suspicious
from kleidi.integrations.openwebui import ROLE_ADMIN, ROLE_PENDING, ROLE_USER, ChatAccountError, OpenWebUI, display_name
from kleidi.limits.rate_limit import RateLimiter
from kleidi.limits.usage import UsageService, estimate_tokens
from kleidi.metrics import Metrics
from kleidi.pii import Masker, StreamUnmasker, analyze
from kleidi.pii import detector as pii_detector
from kleidi.routing import Action, RouteContext, Router
from kleidi.stats import collect_stats
from kleidi import users as user_service
from kleidi.schemas import (
    ChatCompletionRequest,
    ChatMessage,
    Usage,
    completion_chunk,
    completion_response,
    error_body,
    new_completion_id,
)

log = logging.getLogger("kleidi")


class GatewayError(Exception):
    """Отказ в обслуживании запроса с кодом HTTP и машиночитаемым кодом."""

    def __init__(self, status: int, code: str, message: str,
                 err_type: str = "invalid_request_error") -> None:
        self.status, self.code, self.message, self.err_type = status, code, message, err_type


#: описание ответов для документации /docs
ERROR_RESPONSES = {
    400: {"description": "Некорректный формат запроса"},
    401: {"description": "Ключ отсутствует, неверен, отозван или истёк"},
    403: {"description": "Модель недоступна для роли или запрос отклонён политикой безопасности"},
    413: {"description": "Запрос превышает допустимый размер"},
    429: {"description": "Превышен лимит запросов или суточная квота; IP временно заблокирован"},
    503: {"description": "Модель временно недоступна"},
}

bearer = HTTPBearer(auto_error=False, description="API-ключ вида kl_xxxxxxxx_…")

WEB_DIR = Path(__file__).parent / "web"


class NewUserRequest(BaseModel):
    login: str = Field(min_length=2, max_length=64, description="E-mail сотрудника (он же вход в веб-чат)")
    name: str | None = Field(None, max_length=128, description="Имя для интерфейса, например «Анна Петрова»")
    role: str
    issue_key: bool = Field(True, description="Сразу выпустить API-ключ")
    chat_account: bool = Field(True, description="Создать учётную запись в веб-чате Open WebUI")


class UserUpdateRequest(BaseModel):
    role: str | None = None
    active: bool | None = None
    name: str | None = Field(None, max_length=128, description="Новое имя; пустая строка — удалить")


class KeyRequest(BaseModel):
    days: int | None = Field(None, ge=1, le=3650, description="Срок действия, дней; пусто — бессрочно")
    revoke_existing: bool = Field(False, description="Отозвать прежние ключи сотрудника")


class LoginRequest(BaseModel):
    key: str = Field(min_length=1, max_length=128, description="API-ключ вида kl_xxxxxxxx_…")


GIGACHAT_SCOPES = ("GIGACHAT_API_PERS", "GIGACHAT_API_B2B", "GIGACHAT_API_CORP")


class CloudKeyRequest(BaseModel):
    mode: Literal["auth_key", "access_token"] = Field(
        "auth_key", description="auth_key — ключ авторизации, токен обновляется сам; "
                                "access_token — готовый токен доступа на ~30 минут")
    auth_key: str = Field("", max_length=512,
                          description="Ключ авторизации GigaChat (строка «Authorization key»)")
    scope: Literal["GIGACHAT_API_PERS", "GIGACHAT_API_B2B", "GIGACHAT_API_CORP"] = "GIGACHAT_API_PERS"
    access_token: str = Field("", max_length=8192, description="Готовый токен доступа GigaChat")


PROBE_TEXT = "Ответь одним словом: работает?"


class SandboxRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20000)
    model: str = "assistant"


RULE_TEXT = {
    "R1": "Модель не разрешена роли — отказ",
    "R2": "Признаки внедрения инструкций — запрос блокируется",
    "R3": "Паспорт, карта или строгая политика роли — только локальная модель",
    "R4": "Персональные данные — в облако только в маскированном виде",
    "R5": "Персональные данные — только локальная модель",
    "R6": "Персональные данные, а локальная модель недоступна — отказ",
    "R7": "Запрошена локальная модель",
    "R8": "Облачный бюджет исчерпан — локальная модель",
    "R9": "Облако недоступно — локальная модель",
    "R10": "Запрошено облако или длинный запрос — облачная модель",
    "R11": "Бэкенд по умолчанию для роли",
}


def create_app(settings: Settings | None = None,
               gateway_config: GatewayConfig | None = None,
               backends: dict[str, Backend] | None = None,
               policies: Policies | None = None,
               db: Database | None = None,
               chat: OpenWebUI | None = None,
               cloud_factory: Callable[[str, BackendConfig, dict], Backend] | None = None) -> FastAPI:
    """Фабрика приложения: в тестах можно подставить свои компоненты."""
    settings = settings or Settings()
    if not settings.kleidi_key_pepper:
        raise RuntimeError("Не задан KLEIDI_KEY_PEPPER. Выполните «python -m kleidi.cli init».")
    config = gateway_config or load_gateway_config(settings.kleidi_config)
    policies = policies or load_policies(settings.kleidi_policies)
    db = db or Database(settings.kleidi_db_url, pooled=True)
    backend_map = backends if backends is not None else build_backends(config, settings)
    pii_detector.configure(config.pii.fio_detector)
    if chat is None and settings.openwebui_url:
        chat = OpenWebUI(settings.openwebui_url, settings.openwebui_admin_email,
                         settings.openwebui_admin_password)
    router = Router(config, backend_map, policies)
    # Ключ GigaChat можно задать на странице «Модели»: тогда бэкенд пересоздаётся на лету.
    make_cloud = cloud_factory or (lambda n, c, secret: build_gigachat(n, c, settings, **secret))
    retired: list[Backend] = []  # заменённые бэкенды: закрываются при остановке шлюза
    usage = UsageService(db, policies)
    rate_limiter = RateLimiter()
    lockout = FailedAuthTracker(policies.security.max_failed_auth,
                                policies.security.failed_auth_window_s,
                                policies.security.lockout_s)
    audit = AuditLogger(db)
    metrics = Metrics()
    metrics_allow = {h.strip() for h in settings.kleidi_metrics_allow.split(",") if h.strip()}

    def secret_name(backend_name: str) -> str:
        return f"backend:{backend_name}"

    def swap_backend(name: str, new: Backend) -> None:
        """Заменить бэкенд без перезапуска: маршрутизатор сразу видит новый."""
        old = backend_map.get(name)
        backend_map[name] = new
        if router.cloud is old:
            router.cloud = new
        if router.local is old:
            router.local = new
        router._health.pop(name, None)
        if old is not None:
            retired.append(old)

    async def record(event: AuditEvent) -> None:
        """Записать событие в журнал и метрики. Сбой журнала не прерывает работу шлюза,
        но фиксируется в системном логе с уровнем ERROR."""
        metrics.observe(event)
        try:
            await audit.write(event)
        except Exception:  # noqa: BLE001
            log.exception("Не удалось записать событие в журнал аудита")

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        await db.create_all()
        for name, cfg in config.backends.items():  # ключи облака, сохранённые в интерфейсе
            if cfg.type == "gigachat" and (saved := await secret_store.get(db, secret_name(name), settings.kleidi_key_pepper)):
                try:
                    swap_backend(name, make_cloud(name, cfg, saved))
                    log.info("Ключ облака %r взят из настроек веб-интерфейса", name)
                except Exception:  # noqa: BLE001
                    log.exception("Не удалось подключить облако %r с ключом из интерфейса", name)
        yield
        for backend in [*backend_map.values(), *retired]:
            await backend.aclose()
        if chat is not None:
            await chat.close()
        await db.dispose()

    app = FastAPI(
        title="Kleidi",
        description="Гибридный шлюз управления доступом к генеративным языковым моделям",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.router = router
    app.state.metrics = metrics

    origins = [o.strip() for o in settings.kleidi_cors_origins.split(",") if o.strip()]
    if origins:  # запросы из браузера (например, от Open WebUI) — только с указанных адресов
        app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST"],
                           allow_headers=["*"],
                           expose_headers=["X-Kleidi-Backend", "X-Kleidi-Route", "X-Kleidi-Rule",
                                           "X-Kleidi-PII", "X-Kleidi-Injection"])

    # --- обработка ошибок ------------------------------------------------------

    @app.exception_handler(GatewayError)
    async def gateway_error(_: Request, exc: GatewayError) -> JSONResponse:
        return JSONResponse(status_code=exc.status,
                            content=error_body(exc.message, exc.code, exc.err_type))

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Без перечисления внутренних деталей — только факт некорректного запроса.
        return JSONResponse(status_code=400,
                            content=error_body("Некорректный формат запроса", "invalid_request"))

    # --- аутентификация и права ------------------------------------------------------

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    async def current_principal(
        request: Request,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    ) -> Principal:
        ip = client_ip(request)
        if lockout.is_locked(ip):
            await record(AuditEvent(ip=ip, status=429, decision="auth_failed",
                                    reason="too_many_failed_attempts"))
            raise GatewayError(429, "too_many_failed_attempts",
                               "Слишком много неудачных попыток входа", "rate_limit_error")
        principal = None
        if credentials is not None:
            principal = await authenticate(db, credentials.credentials, settings.kleidi_key_pepper)
        elif (token := request.cookies.get(web_sessions.COOKIE)) and \
                request.headers.get(web_sessions.UI_HEADER) == "1":
            # Веб-интерфейс: cookie сессии принимается только вместе с заголовком X-Kleidi-UI,
            # который сторонний сайт не может добавить к запросу (защита от CSRF).
            principal = await web_sessions.session_principal(db, token, settings.kleidi_key_pepper)
        if principal is None:
            lockout.register_failure(ip)
            parsed = parse_key(credentials.credentials) if credentials else None
            await record(AuditEvent(ip=ip, status=401, decision="auth_failed",
                                    key_id=parsed[0] if parsed else None,
                                    reason="invalid_api_key"))
            raise GatewayError(401, "invalid_api_key", "Неверный или отсутствующий ключ",
                               "authentication_error")
        lockout.register_success(ip)
        role = policies.role(principal.role)
        if role is not None and role.act_for_users:
            principal = await delegated(request, principal, ip)
        return principal

    async def delegated(request: Request, frontend: Principal, ip: str) -> Principal:
        """Ключ веб-клиента: запрос выполняется от имени сотрудника из заголовка."""
        header = policies.security.delegation_header
        login = request.headers.get(header, "").strip()
        user = await principal_for_login(db, login, frontend.key_id) if login else None
        if user is not None and (r := policies.role(user.role)) is not None and r.act_for_users:
            user = None  # цепочки делегирования запрещены
        if user is None:
            reason = "delegation_header_missing" if not login else "delegated_user_unknown"
            await record(AuditEvent(ip=ip, status=403, decision="deny", login=frontend.login,
                                    role=frontend.role, key_id=frontend.key_id, reason=reason))
            message = (f"Ключ веб-клиента действует только от имени сотрудника (заголовок {header})"
                       if not login else "Сотрудник не зарегистрирован в шлюзе или отключён")
            raise GatewayError(403, reason, message, "permission_error")
        return user

    async def audit_reader(principal: Principal = Depends(current_principal)) -> Principal:
        role = policies.role(principal.role)
        if role is None or not role.can_read_audit:
            raise GatewayError(403, "audit_forbidden", "Нет доступа к журналу",
                               "permission_error")
        return principal

    async def user_manager(principal: Principal = Depends(current_principal)) -> Principal:
        role = policies.role(principal.role)
        if role is None or not role.can_manage_users:
            raise GatewayError(403, "users_forbidden", "Нет права управлять сотрудниками",
                               "permission_error")
        return principal

    # --- служебные эндпоинты -----------------------------------------------------------

    @app.get("/health", tags=["Служебные"])
    async def health() -> dict:
        """Состояние шлюза (без аутентификации и без сведений о конфигурации)."""
        return {"status": "ok"}

    @app.get("/metrics", tags=["Служебные"], include_in_schema=False)
    async def prometheus_metrics(request: Request) -> Response:
        """Метрики Prometheus — только с разрешённых адресов (по умолчанию localhost)."""
        if client_ip(request) not in metrics_allow:
            return JSONResponse(status_code=403,
                                content=error_body("Доступ запрещён", "forbidden",
                                                   "permission_error"))
        return Response(metrics.render(), media_type="text/plain; version=0.0.4")

    # --- журнал аудита ---------------------------------------------------------------------

    @app.get("/admin/audit", tags=["Журнал аудита"],
             responses={401: ERROR_RESPONSES[401], 403: {"description": "Нет доступа к журналу"}})
    async def audit_list(
        limit: int = Query(100, ge=1, le=1000, description="Сколько последних записей"),
        login: str | None = Query(None, description="Только этот пользователь"),
        since: datetime | None = Query(None, description="Начиная с момента (ISO 8601)"),
        format: str = Query("json", pattern="^(json|csv)$", description="json или csv"),
        _: Principal = Depends(audit_reader),
    ):
        """Записи журнала аудита (роли auditor и admin). Текст запросов не хранится."""
        records = await fetch_records(db, limit=limit, login=login, since=since)
        if format == "csv":
            return PlainTextResponse(to_csv(records), media_type="text/csv; charset=utf-8")
        return {"records": records}

    @app.get("/admin/audit/verify", tags=["Журнал аудита"],
             responses={401: ERROR_RESPONSES[401], 403: {"description": "Нет доступа к журналу"}})
    async def audit_verify(_: Principal = Depends(audit_reader)) -> dict:
        """Проверить целостность хеш-цепочки журнала."""
        check = await verify_chain(db)
        return {"ok": check.ok, "records": check.records, "broken_at": check.broken_at}

    @app.get("/admin/stats", tags=["Журнал аудита"],
             responses={401: ERROR_RESPONSES[401], 403: {"description": "Нет доступа к журналу"}})
    async def admin_stats(days: int = Query(14, ge=1, le=90),
                          _: Principal = Depends(audit_reader)) -> dict:
        """Сводная статистика для веб-панели: запросы, правила, ПДн, расходы и бюджеты."""
        return await collect_stats(db, policies, days)

    # --- вход в веб-интерфейс ----------------------------------------------------------

    @app.post("/ui/session", tags=["Веб-интерфейс"], responses={401: ERROR_RESPONSES[401]})
    async def ui_login(body: LoginRequest, request: Request) -> JSONResponse:
        """Войти по API-ключу: браузер получает cookie сессии на 8 часов, общую для всех вкладок."""
        ip = client_ip(request)
        if lockout.is_locked(ip):
            raise GatewayError(429, "too_many_failed_attempts",
                               "Слишком много неудачных попыток входа", "rate_limit_error")
        principal = await authenticate(db, body.key.strip(), settings.kleidi_key_pepper)
        role = policies.role(principal.role) if principal else None
        if principal is None or role is None or role.act_for_users:
            lockout.register_failure(ip)
            parsed = parse_key(body.key.strip())
            await record(AuditEvent(ip=ip, status=401, decision="auth_failed",
                                    key_id=parsed[0] if parsed else None, reason="invalid_api_key"))
            raise GatewayError(401, "invalid_api_key", "Ключ не принят: неверный, отозван или истёк",
                               "authentication_error")
        lockout.register_success(ip)
        token = await web_sessions.create_session(db, principal, settings.kleidi_key_pepper)
        resp = JSONResponse({"login": principal.login})
        https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        resp.set_cookie(web_sessions.COOKIE, token, max_age=int(web_sessions.LIFETIME.total_seconds()),
                        httponly=True, samesite="strict", secure=https, path="/")
        return resp

    @app.delete("/ui/session", tags=["Веб-интерфейс"])
    async def ui_logout(request: Request) -> JSONResponse:
        """Выйти: сессия удаляется на сервере, cookie стирается во всех вкладках браузера."""
        await web_sessions.end_session(db, request.cookies.get(web_sessions.COOKIE, ""),
                                       settings.kleidi_key_pepper)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(web_sessions.COOKIE, path="/")
        return resp

    @app.get("/me", tags=["Служебные"], responses={401: ERROR_RESPONSES[401]})
    async def me(principal: Principal = Depends(current_principal)) -> dict:
        """Сведения о текущем пользователе: роль, доступные модели, лимиты и потребление."""
        role = policies.role(principal.role)
        limits = policies.limits(principal.role)
        user = await user_service.find_user(db, principal.login)
        return {
            "login": principal.login,
            "name": user.display_name if user else None,
            "role": principal.role,
            "key_id": principal.key_id,
            "models": policies.visible_models(principal.role),
            "model_info": {m: config.models[m].description for m in policies.visible_models(principal.role)
                           if m in config.models},
            "can_read_audit": bool(role and role.can_read_audit),
            "can_manage_users": bool(role and role.can_manage_users),
            "pii_policy": role.pii_policy if role else None,
            "limits": limits.model_dump(),
            "tokens_today": await usage.tokens_today(principal.user_id),
            "cloud_spend_month_rub": round(await usage.cloud_spend_month(principal.user_id), 4),
            "cloud_budget_month_rub": role.user_cloud_budget_rub_month if role else 0.0,
            "backends": {name: {"local": b.is_local, "test": isinstance(b, MockBackend)}
                         for name, b in backend_map.items()},
        }

    @app.get("/me/history", tags=["Служебные"], responses={401: ERROR_RESPONSES[401]})
    async def my_history(limit: int = Query(15, ge=1, le=100),
                         principal: Principal = Depends(current_principal)) -> dict:
        """Мои последние обращения: куда ушёл запрос и почему (только метаданные из журнала)."""
        fields = ("ts", "model", "backend", "decision", "rule", "reason", "pii_types",
                  "status", "tokens_in", "tokens_out", "cost_rub", "latency_ms")
        records = await fetch_records(db, limit=limit, login=principal.login)
        return {"records": [{f: r[f] for f in fields} for r in records if r["decision"] != "admin"]}

    # --- сотрудники (веб-панель администратора) ----------------------------------------

    chat_enabled = chat is not None and chat.configured

    async def admin_event(request: Request, actor: Principal, reason: str) -> None:
        """Действия администратора тоже попадают в журнал аудита (но не в метрики запросов)."""
        try:
            await audit.write(AuditEvent(ip=client_ip(request), status=200, decision="admin",
                                         login=actor.login, role=actor.role, key_id=actor.key_id,
                                         reason=reason[:64]))
        except Exception:  # noqa: BLE001
            log.exception("Не удалось записать действие администратора в журнал аудита")

    def user_error(exc: user_service.UserError) -> GatewayError:
        status = 404 if exc.code == "user_not_found" else 409 if exc.code == "user_exists" else 400
        return GatewayError(status, exc.code, str(exc))

    def chat_role_for(role: str) -> str:
        return ROLE_ADMIN if policies.role(role) and policies.role(role).can_manage_users else ROLE_USER

    def user_json(u: user_service.UserInfo) -> dict:
        return {"login": u.login, "name": u.name, "role": u.role, "active": u.active, "created_at": u.created_at,
                "last_used_at": u.last_used_at, "active_keys": u.active_keys,
                "keys": [k.__dict__ for k in u.keys]}

    @app.get("/admin/users", tags=["Сотрудники"],
             responses={401: ERROR_RESPONSES[401], 403: {"description": "Нет права управлять сотрудниками"}})
    async def users_list(_: Principal = Depends(user_manager)) -> dict:
        """Сотрудники, их роли и ключи (без секретов), доступные роли."""
        roles = [{"name": name, "models": r.models, "pii_policy": r.pii_policy if r.models else None,
                  "can_read_audit": r.can_read_audit, "can_manage_users": r.can_manage_users,
                  "service": r.act_for_users, "chat": policies.chat_role(name)}
                 for name, r in policies.roles.items()]
        return {"users": [user_json(u) for u in await user_service.list_users(db)],
                "roles": roles, "chat_enabled": chat_enabled}

    @app.post("/admin/users", tags=["Сотрудники"], status_code=201,
              responses={401: ERROR_RESPONSES[401], 403: {"description": "Нет права управлять сотрудниками"},
                         409: {"description": "Сотрудник уже существует"}})
    async def users_add(body: NewUserRequest, request: Request,
                        actor: Principal = Depends(user_manager)) -> dict:
        """Добавить сотрудника; по желанию сразу выпустить ключ и учётную запись в веб-чате.

        Ключ и пароль от чата показываются один раз."""
        try:
            user = await user_service.add_user(db, policies, body.login, body.role, body.name)
        except user_service.UserError as exc:
            raise user_error(exc) from exc
        await admin_event(request, actor, f"user_add:{user.login}")
        result: dict = {"login": user.login, "name": user.display_name, "role": user.role,
                        "key": None, "chat": None}
        if body.issue_key:
            key_id, full = await issue_key(db, user.login, settings.kleidi_key_pepper)
            result["key"] = {"key_id": key_id, "key": full}
            await admin_event(request, actor, f"key_issue:{key_id}")
        if body.chat_account and policies.chat_role(user.role):
            result["chat"] = await create_chat_account(user.login, user.role, user.display_name)
        return result

    async def create_chat_account(login: str, role: str, name: str | None = None) -> dict:
        if not chat_enabled:
            return {"created": False, "error": "Веб-чат не подключён к шлюзу (OPENWEBUI_URL в .env)"}
        if not user_service.is_email(login):
            return {"created": False, "error": "Для входа в веб-чат логин должен быть e-mail"}
        try:
            if await chat.find(login):
                await chat.set_role(login, chat_role_for(role))
                return {"created": False, "exists": True, "email": login}
            password = await chat.create(login, name or display_name(login), chat_role_for(role))
            return {"created": True, "email": login, "password": password}
        except ChatAccountError as exc:
            return {"created": False, "error": str(exc)}

    @app.patch("/admin/users/{login}", tags=["Сотрудники"],
               responses={401: ERROR_RESPONSES[401], 403: {"description": "Нет права управлять сотрудниками"},
                          404: {"description": "Сотрудник не найден"}})
    async def users_update(login: str, body: UserUpdateRequest, request: Request,
                           actor: Principal = Depends(user_manager)) -> dict:
        """Сменить роль или отключить / включить сотрудника (вместе с учётной записью в чате)."""
        if login.lower() == actor.login.lower() and (body.active is False or body.role is not None):
            raise GatewayError(400, "self_change_forbidden",
                               "Нельзя отключить себя или сменить свою роль — это может сделать другой администратор")
        try:
            user = await user_service.update_user(db, policies, login, role=body.role,
                                                  active=body.active, name=body.name)
        except user_service.UserError as exc:
            raise user_error(exc) from exc
        if body.role is not None:
            await admin_event(request, actor, f"user_role:{user.login}:{user.role}")
        if body.active is not None:
            await admin_event(request, actor, f"user_{'enable' if user.active else 'disable'}:{user.login}")
        if body.name is not None:
            await admin_event(request, actor, f"user_name:{user.login}")
        chat_sync = None
        if chat_enabled and user_service.is_email(user.login):
            try:
                target = chat_role_for(user.role) if user.active and policies.chat_role(user.role) else ROLE_PENDING
                chat_sync = {"ok": await chat.set_role(user.login, target)}
            except ChatAccountError as exc:
                chat_sync = {"ok": False, "error": str(exc)}
        return {"login": user.login, "name": user.display_name, "role": user.role,
                "active": user.active, "chat": chat_sync}

    @app.post("/admin/users/{login}/keys", tags=["Сотрудники"], status_code=201,
              responses={401: ERROR_RESPONSES[401], 403: {"description": "Нет права управлять сотрудниками"},
                         404: {"description": "Сотрудник не найден"}})
    async def users_issue_key(login: str, body: KeyRequest, request: Request,
                              actor: Principal = Depends(user_manager)) -> dict:
        """Выпустить новый ключ (показывается один раз); по желанию отозвать прежние."""
        user = await user_service.find_user(db, login)
        if user is None:
            raise GatewayError(404, "user_not_found", f"Пользователь {login} не найден")
        revoked = []
        if body.revoke_existing:
            for info in await user_service.list_users(db):
                if info.login == user.login:
                    for k in info.keys:
                        if k.active and await revoke_key(db, k.key_id):
                            revoked.append(k.key_id)
                            await admin_event(request, actor, f"key_revoke:{k.key_id}")
        key_id, full = await issue_key(db, user.login, settings.kleidi_key_pepper, body.days)
        await admin_event(request, actor, f"key_issue:{key_id}")
        return {"login": user.login, "key_id": key_id, "key": full, "revoked": revoked}

    @app.delete("/admin/keys/{key_id}", tags=["Сотрудники"],
                responses={401: ERROR_RESPONSES[401], 403: {"description": "Нет права управлять сотрудниками"},
                           404: {"description": "Ключ не найден или уже отозван"}})
    async def keys_revoke(key_id: str, request: Request, actor: Principal = Depends(user_manager)) -> dict:
        """Отозвать ключ: он сразу перестаёт действовать."""
        if key_id == actor.key_id:
            raise GatewayError(400, "self_key_revoke_forbidden",
                               "Нельзя отозвать ключ, которым вы сейчас вошли")
        if not await revoke_key(db, key_id):
            raise GatewayError(404, "key_not_found", "Ключ не найден или уже отозван")
        await admin_event(request, actor, f"key_revoke:{key_id}")
        return {"key_id": key_id, "revoked": True}

    @app.post("/admin/users/{login}/chat", tags=["Сотрудники"],
              responses={401: ERROR_RESPONSES[401], 403: {"description": "Нет права управлять сотрудниками"},
                         404: {"description": "Сотрудник не найден"}})
    async def users_chat(login: str, request: Request, actor: Principal = Depends(user_manager)) -> dict:
        """Создать учётную запись в веб-чате или выдать новый временный пароль."""
        user = await user_service.find_user(db, login)
        if user is None:
            raise GatewayError(404, "user_not_found", f"Пользователь {login} не найден")
        if not chat_enabled:
            raise GatewayError(400, "chat_not_configured", "Веб-чат не подключён к шлюзу (OPENWEBUI_URL в .env)")
        if not policies.chat_role(user.role):
            raise GatewayError(400, "chat_not_for_role", "Этой роли веб-чат не нужен: у неё нет доступа к моделям")
        try:
            if await chat.find(user.login):
                password = await chat.reset_password(user.login)
                created = False
            else:
                result = await create_chat_account(user.login, user.role, user.display_name)
                if not result.get("created"):
                    raise GatewayError(400, "chat_error", result.get("error", "Не удалось создать учётную запись"))
                password, created = result["password"], True
        except ChatAccountError as exc:
            raise GatewayError(502, "chat_error", str(exc)) from exc
        await admin_event(request, actor, f"chat_{'create' if created else 'password'}:{user.login}")
        return {"email": user.login, "password": password, "created": created}

    # --- модели и ключ облака (веб-панель администратора) -------------------------------

    def admin_backend(name: str) -> tuple[Backend, BackendConfig]:
        backend, cfg = backend_map.get(name), config.backends.get(name)
        if backend is None or cfg is None:
            raise GatewayError(404, "backend_not_found", "Такой модели нет в kleidi.yaml")
        return backend, cfg

    async def backend_view(name: str) -> dict:
        backend, cfg = admin_backend(name)
        view = {"name": name, "local": backend.is_local, "type": cfg.type,
                "model": getattr(backend, "model", "") or cfg.model,
                "test": isinstance(backend, MockBackend)}
        if cfg.type == "gigachat":
            saved = await secret_store.info(db, secret_name(name))
            stored = await secret_store.get(db, secret_name(name), settings.kleidi_key_pepper) if saved else None
            source = "ui" if stored else "env" if settings.gigachat_auth_key else "none"
            view["key"] = {
                "source": source,
                "mode": "access_token" if stored and stored.get("access_token") else "auth_key",
                "hint": saved.hint if source == "ui" else secret_store.hint_of(settings.gigachat_auth_key) if source == "env" else "",
                "scope": (stored or {}).get("scope") or settings.gigachat_scope,
                "updated_at": saved.updated_at.isoformat() if source == "ui" else None,
                "updated_by": saved.updated_by if source == "ui" else None,
                "unreadable": bool(saved and not stored),  # зашифрован другим KLEIDI_KEY_PEPPER
                "scopes": list(GIGACHAT_SCOPES),
            }
        return view

    @app.get("/admin/backends", tags=["Сотрудники"],
             responses={401: ERROR_RESPONSES[401], 403: {"description": "Только администратор"}})
    async def backends_list(_: Principal = Depends(user_manager)) -> dict:
        """Модели шлюза и состояние ключа облака (сам ключ не выдаётся — только 4 последних символа)."""
        return {"backends": [await backend_view(name) for name in config.backends if name in backend_map]}

    @app.put("/admin/backends/{name}/key", tags=["Сотрудники"],
             responses={401: ERROR_RESPONSES[401], 403: {"description": "Только администратор"}})
    async def backend_set_key(name: str, body: CloudKeyRequest, request: Request,
                              actor: Principal = Depends(user_manager)) -> dict:
        """Задать ключ GigaChat. Ключ шифруется в базе и действует сразу, без перезапуска шлюза."""
        _, cfg = admin_backend(name)
        if cfg.type != "gigachat":
            raise GatewayError(400, "key_not_supported", "Ключ задаётся только для облака GigaChat")
        if body.mode == "auth_key":
            value = body.auth_key.strip().removeprefix("Basic ").strip()
            secret = {"auth_key": value, "scope": body.scope}
        else:
            value = body.access_token.strip().removeprefix("Bearer ").strip()
            secret = {"access_token": value}
        if len(value) < 20:
            raise GatewayError(400, "invalid_request",
                               "Вставьте ключ авторизации" if body.mode == "auth_key" else "Вставьте токен доступа")
        new = make_cloud(name, cfg, secret)
        await secret_store.put(db, secret_name(name), secret, secret_store.hint_of(value),
                               actor.login, settings.kleidi_key_pepper)
        swap_backend(name, new)
        await admin_event(request, actor, f"cloud_{'key' if body.mode == 'auth_key' else 'token'}_set:{name}")
        return await backend_view(name)

    @app.delete("/admin/backends/{name}/key", tags=["Сотрудники"],
                responses={401: ERROR_RESPONSES[401], 403: {"description": "Только администратор"}})
    async def backend_delete_key(name: str, request: Request,
                                 actor: Principal = Depends(user_manager)) -> dict:
        """Удалить ключ, заданный в интерфейсе: шлюз вернётся к ключу из .env или к тестовой модели."""
        _, cfg = admin_backend(name)
        if await secret_store.remove(db, secret_name(name)):
            swap_backend(name, build_backend(name, cfg, settings, True))
            await admin_event(request, actor, f"cloud_key_deleted:{name}")
        return await backend_view(name)

    @app.post("/admin/backends/{name}/check", tags=["Сотрудники"],
              responses={401: ERROR_RESPONSES[401], 403: {"description": "Только администратор"}})
    async def backend_check(name: str, _: Principal = Depends(user_manager)) -> dict:
        """Пробный запрос к модели в обход журнала (облако расходует несколько десятков токенов)."""
        backend, _cfg = admin_backend(name)
        started = time.perf_counter()
        try:
            resp = await asyncio.wait_for(backend.complete(BackendRequest(
                messages=[ChatMessage(role="user", content=PROBE_TEXT)], max_tokens=20)), 120)
        except Exception as exc:  # noqa: BLE001 — показываем понятную причину любой ошибки
            router._health[name] = (time.monotonic(), False)
            return {"ok": False, "message": diagnose(exc, backend.is_local)}
        router._health[name] = (time.monotonic(), True)
        return {"ok": True, "seconds": round(time.perf_counter() - started, 1),
                "answer": (resp.content or "").strip()[:200]}

    # --- песочница маршрутизации ---------------------------------------------------------

    @app.post("/sandbox/analyze", tags=["Песочница"],
              responses={401: ERROR_RESPONSES[401]})
    async def sandbox_analyze(body: SandboxRequest,
                              principal: Principal = Depends(current_principal)) -> dict:
        """Показать, что шлюз сделает с запросом, не обращаясь к модели:
        найденные ПДн, маскированный текст и сработавшее правило маршрутизации.
        Модель не вызывается, бюджет не расходуется."""
        pii = analyze([body.text])
        injection = suspicious([body.text])
        decision = await router.decide(RouteContext(
            role=principal.role, model=body.model, pii=pii, injection=injection,
            prompt_tokens=estimate_tokens(body.text),
            cloud_budget_exhausted=await usage.cloud_budget_exhausted(principal),
        ))
        return {
            "role": principal.role,
            "model": body.model,
            "pii": [{"type": m.kind, "start": m.start, "end": m.end,
                     "high_risk": m.high_risk} for m in pii.matches],
            "masked": Masker().mask(body.text),
            "injection": injection,
            "decision": {
                "action": decision.action.value, "rule": decision.rule,
                "reason": decision.reason, "mask": decision.mask,
                "backend": decision.backend.name if decision.backend else None,
                "explanation": RULE_TEXT.get(decision.rule, ""),
            },
        }

    # --- веб-интерфейс ----------------------------------------------------------------------

    @app.get("/", include_in_schema=False)
    async def root() -> RedirectResponse:
        return RedirectResponse("/ui/")

    app.mount("/ui", StaticFiles(directory=WEB_DIR, html=True), name="ui")

    # --- модели ------------------------------------------------------------------------------

    @app.get("/v1/models", tags=["OpenAI-совместимый API"],
             responses={401: ERROR_RESPONSES[401], 429: ERROR_RESPONSES[429]})
    async def list_models(principal: Principal = Depends(current_principal)) -> dict:
        """Логические модели, доступные роли пользователя."""
        allowed = policies.visible_models(principal.role)
        return {
            "object": "list",
            "data": [
                {"id": name, "object": "model", "owned_by": "kleidi",
                 "description": m.description}
                for name, m in config.models.items() if name in allowed
            ],
        }

    @app.post("/v1/chat/completions", tags=["OpenAI-совместимый API"],
              responses=ERROR_RESPONSES)
    async def chat_completions(body: ChatCompletionRequest, request: Request,
                               principal: Principal = Depends(current_principal)):
        """Генерация ответа модели (полностью или потоком при stream=true)."""
        started = time.perf_counter()
        event = AuditEvent(ip=client_ip(request), key_id=principal.key_id,
                           login=principal.login, role=principal.role, model=body.model)

        def elapsed_ms() -> int:
            return int((time.perf_counter() - started) * 1000)

        async def reject(status: int, code: str, message: str, err_type: str,
                         decision: str = "reject", rule: str | None = None):
            event.status, event.decision, event.reason = status, decision, code
            event.rule = event.rule or rule
            event.latency_ms = elapsed_ms()
            await record(event)
            raise GatewayError(status, code, message, err_type)

        # Авторизация: модель есть в реестре и разрешена роли (deny by default, R1).
        if body.model not in config.models or not policies.allows(principal.role, body.model):
            await reject(403, "model_not_allowed", "Модель недоступна", "permission_error",
                         decision="deny", rule="R1")

        limits = policies.limits(principal.role)
        if not rate_limiter.allow(principal.key_id, limits.rpm):
            await reject(429, "rate_limited", "Превышена частота запросов", "rate_limit_error")

        prompt_estimate = estimate_tokens("".join(m.content for m in body.messages))
        if prompt_estimate > limits.max_input_tokens:
            await reject(413, "request_too_large", "Запрос слишком большой",
                         "invalid_request_error")
        if await usage.tokens_today(principal.user_id) >= limits.tokens_per_day:
            await reject(429, "quota_exceeded", "Исчерпана суточная квота токенов",
                         "rate_limit_error")

        max_tokens = min(body.max_tokens or limits.max_output_tokens, limits.max_output_tokens)
        texts = [m.content for m in body.messages]
        pii = analyze(texts)
        injection = suspicious(texts)
        event.pii_types, event.injection = ",".join(pii.codes), injection
        decision = await router.decide(RouteContext(
            role=principal.role, model=body.model, pii=pii, injection=injection,
            prompt_tokens=prompt_estimate,
            cloud_budget_exhausted=await usage.cloud_budget_exhausted(principal),
        ))
        event.rule, event.reason = decision.rule, decision.reason
        headers = {"X-Kleidi-Route": decision.reason, "X-Kleidi-Rule": decision.rule}
        if pii.found:
            headers["X-Kleidi-PII"] = ",".join(pii.codes)
        if injection:
            headers["X-Kleidi-Injection"] = "suspected"

        if decision.action is Action.DENY:
            await reject(403, decision.reason, "Модель недоступна", "permission_error",
                         decision="deny")
        if decision.action is Action.BLOCK:
            event.status, event.decision, event.latency_ms = 403, "block", elapsed_ms()
            await record(event)
            return JSONResponse(
                status_code=403,
                content=error_body("Запрос отклонён политикой безопасности", decision.reason,
                                   "policy_violation"),
                headers=headers)

        backend = decision.backend
        event.backend = backend.name
        event.decision = ("cloud_masked" if decision.mask
                          else "local" if decision.action is Action.LOCAL else "cloud")
        headers["X-Kleidi-Backend"] = backend.name
        messages = body.messages
        masker = None
        if decision.mask:  # R4: ПДн заменяются метками до отправки в облако
            masker = Masker()
            messages = [ChatMessage(role=m.role, content=masker.mask(m.content))
                        for m in body.messages]
        backend_cfg = config.backends.get(backend.name)
        if backend_cfg and backend_cfg.system_prompt:  # инструкция бэкенда (kleidi.yaml)
            messages = [ChatMessage(role="system", content=backend_cfg.system_prompt.strip()),
                        *messages]
        backend_request = BackendRequest(messages, body.temperature, max_tokens)
        metrics.overhead.observe(time.perf_counter() - started)  # накладные расходы шлюза

        if body.stream:
            return StreamingResponse(
                _sse_stream(backend, backend_request, body.model, router, usage, principal,
                            prompt_estimate, masker, event, record, started),
                media_type="text/event-stream",
                headers=headers,
            )

        try:
            result = await backend.complete(backend_request)
        except BackendError as exc:
            router.mark_unhealthy(backend)
            log.warning("Ошибка бэкенда: %s", exc)
            event.status, event.decision, event.reason = 503, "error", "backend_unavailable"
            event.latency_ms = elapsed_ms()
            await record(event)
            return JSONResponse(
                status_code=503,
                content=error_body("Модель временно недоступна", "backend_unavailable",
                                   "server_error"),
                headers=headers)
        content = masker.unmask(result.content) if masker else result.content
        tokens_in = result.prompt_tokens or prompt_estimate
        tokens_out = result.completion_tokens or estimate_tokens(result.content)
        event.cost_rub = await usage.record(principal.user_id, backend.name, tokens_in, tokens_out,
                                        billable=backend.billable)
        event.tokens_in, event.tokens_out = tokens_in, tokens_out
        event.status, event.latency_ms = 200, elapsed_ms()
        await record(event)
        totals = Usage(prompt_tokens=tokens_in, completion_tokens=tokens_out,
                       total_tokens=tokens_in + tokens_out)
        return JSONResponse(completion_response(body.model, content, totals), headers=headers)

    def custom_openapi() -> dict:
        """Схема для /docs без автоматического ответа 422: шлюз возвращает 400."""
        if app.openapi_schema:
            return app.openapi_schema
        schema = get_openapi(title=app.title, version=app.version,
                             description=app.description, routes=app.routes)
        for path in schema.get("paths", {}).values():
            for operation in path.values():
                operation.get("responses", {}).pop("422", None)
        for name in ("HTTPValidationError", "ValidationError"):
            schema.get("components", {}).get("schemas", {}).pop(name, None)
        app.openapi_schema = schema
        return schema

    app.openapi = custom_openapi
    return app


async def _sse_stream(backend: Backend, request: BackendRequest, model: str,
                      router: Router, usage: UsageService, principal: Principal,
                      prompt_estimate: int, masker: Masker | None,
                      event: AuditEvent, record, started: float) -> AsyncIterator[str]:
    """Преобразовать поток бэкенда в события SSE формата OpenAI, учесть потребление
    и записать событие в журнал по окончании потока."""
    completion_id = new_completion_id()
    unmasker = StreamUnmasker(masker) if masker else None

    def sse(delta: str | None, finish: bool = False) -> str:
        chunk = completion_chunk(completion_id, model, delta, finish)
        return f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"

    text_parts: list[str] = []
    tokens_in = tokens_out = None
    try:
        async for piece in backend.stream(request):
            if piece.prompt_tokens is not None:
                tokens_in, tokens_out = piece.prompt_tokens, piece.completion_tokens
            if piece.delta:
                text_parts.append(piece.delta)
                delta = unmasker.feed(piece.delta) if unmasker else piece.delta
                if delta:
                    yield sse(delta)
    except BackendError as exc:
        router.mark_unhealthy(backend)
        log.warning("Ошибка бэкенда в потоке: %s", exc)
        event.status, event.decision, event.reason = 503, "error", "backend_unavailable"
        event.latency_ms = int((time.perf_counter() - started) * 1000)
        await record(event)
        err = error_body("Модель временно недоступна", "backend_unavailable", "server_error")
        yield f"data: {json.dumps(err, ensure_ascii=False)}\n\n"
        yield "data: [DONE]\n\n"
        return
    if unmasker:
        tail = unmasker.flush()
        if tail:
            yield sse(tail)
    tokens_in = tokens_in or prompt_estimate
    tokens_out = tokens_out or estimate_tokens("".join(text_parts))
    event.cost_rub = await usage.record(principal.user_id, backend.name, tokens_in, tokens_out,
                                        billable=backend.billable)
    event.tokens_in, event.tokens_out = tokens_in, tokens_out
    event.status = 200
    event.latency_ms = int((time.perf_counter() - started) * 1000)
    await record(event)
    yield sse(None, finish=True)
    yield "data: [DONE]\n\n"
