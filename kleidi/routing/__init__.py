"""Маршрутизатор запросов между локальным и облачным бэкендами (п. 3.1).

Правила проверяются по порядку; срабатывает первое подходящее.

  R1  модель не в реестре или не разрешена роли        → DENY
  R2  шаблон внедрения инструкций, режим «block»       → BLOCK
  R3  паспорт / карта или политика роли «strict»       → LOCAL (нет локальной → BLOCK)
  R4  ПДн, политика роли «mask»                        → CLOUD с маскированием
  R5  ПДн (политика по умолчанию «route_local»)        → LOCAL
  R6  ПДн, локальная модель недоступна                 → BLOCK
  R7  запрошена assistant-local                        → LOCAL
  R8  облачный бюджет исчерпан                         → LOCAL
  R9  облако недоступно                                → LOCAL
  R10 запрошена assistant-cloud или длинный запрос     → CLOUD
  R11 иначе                                            → бэкенд роли по умолчанию

Инвариант безопасности: запрос, в котором найдены ПДн, никогда не передаётся
в облако в открытом виде; при недоступности локальной модели он блокируется.
Правила R8 и R9 применяются к любому решению «облако», в том числе
маскированному: переход на локальную модель всегда безопаснее.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from enum import Enum

from kleidi.auth.rbac import Policies
from kleidi.backends import Backend
from kleidi.config import GatewayConfig
from kleidi.pii import PiiReport

#: результат проверки доступности кэшируется, чтобы не проверять бэкенд на каждый запрос
HEALTH_TTL_S = 15.0
#: предельное время проверки доступности: на Windows отказ в соединении
#: с незапущенным сервером приходит лишь через ~2 с
HEALTH_TIMEOUT_S = 1.0


class Action(str, Enum):
    DENY = "deny"      # 403: нет права на модель
    BLOCK = "block"    # 403: запрос нарушает политику
    LOCAL = "local"
    CLOUD = "cloud"


@dataclass
class RouteContext:
    role: str
    model: str
    pii: PiiReport
    injection: bool = False
    prompt_tokens: int = 0
    cloud_budget_exhausted: bool = False


@dataclass
class RouteDecision:
    action: Action
    reason: str
    rule: str
    backend: Backend | None = None
    mask: bool = False
    trace: list[str] = field(default_factory=list)


class Router:
    def __init__(self, config: GatewayConfig, backends: dict[str, Backend],
                 policies: Policies) -> None:
        self.config = config
        self.backends = backends
        self.policies = policies
        self.local = next((b for b in backends.values() if b.is_local), None)
        self.cloud = next((b for b in backends.values() if not b.is_local), None)
        self._health: dict[str, tuple[float, bool]] = {}
        self._refreshing: dict[str, asyncio.Task] = {}

    # --- доступность бэкендов ------------------------------------------------------

    async def _check(self, backend: Backend) -> bool:
        try:
            ok = await asyncio.wait_for(backend.health(), HEALTH_TIMEOUT_S)
        except (asyncio.TimeoutError, Exception):  # noqa: BLE001 — недоступен по любой причине
            ok = False
        self._health[backend.name] = (time.monotonic(), ok)
        return ok

    async def is_healthy(self, backend: Backend | None) -> bool:
        """Доступен ли бэкенд.

        Состояние кэшируется на HEALTH_TTL_S. Устаревшее значение возвращается сразу,
        а проверка выполняется в фоне, чтобы не задерживать запрос пользователя;
        синхронно бэкенд проверяется только при первом обращении.
        """
        if backend is None:
            return False
        cached = self._health.get(backend.name)
        if cached is None:
            return await self._check(backend)
        if time.monotonic() - cached[0] >= HEALTH_TTL_S:
            task = self._refreshing.get(backend.name)
            if task is None or task.done():
                self._refreshing[backend.name] = asyncio.create_task(self._check(backend))
        return cached[1]

    def mark_unhealthy(self, backend: Backend) -> None:
        """Отметить бэкенд недоступным после ошибки запроса."""
        self._health[backend.name] = (time.monotonic(), False)

    # --- правила ------------------------------------------------------------------------

    def _local(self, rule: str, reason: str) -> RouteDecision:
        return RouteDecision(Action.LOCAL, reason, rule, self.local)

    def _block(self, rule: str, reason: str) -> RouteDecision:
        return RouteDecision(Action.BLOCK, reason, rule)

    async def _local_or_block(self, rule: str, reason: str) -> RouteDecision:
        if await self.is_healthy(self.local):
            return self._local(rule, reason)
        return self._block("R6", "pii_no_local_backend")

    async def _cloud(self, ctx: RouteContext, rule: str, reason: str,
                     mask: bool = False) -> RouteDecision:
        """Решение «облако» с проверкой бюджета (R8) и доступности (R9)."""
        if self.cloud is None:
            return self._local(rule, "no_cloud_backend")
        if ctx.cloud_budget_exhausted and self.local is not None:
            return self._local("R8", "cloud_budget_exceeded")
        if self.local is not None and not await self.is_healthy(self.cloud):
            return self._local("R9", "cloud_unavailable_fallback")
        return RouteDecision(Action.CLOUD, reason, rule, self.cloud, mask=mask)

    async def decide(self, ctx: RouteContext) -> RouteDecision:
        role = self.policies.role(ctx.role)
        model = self.config.models.get(ctx.model)

        # R1: модель в реестре и разрешена роли
        if model is None or role is None or ctx.model not in role.models:
            return RouteDecision(Action.DENY, "model_not_allowed", "R1")

        # R2: внедрение инструкций
        if ctx.injection and self.policies.security.injection_mode == "block":
            return self._block("R2", "injection_suspected")

        # R3–R6: персональные данные
        if ctx.pii.found:
            if ctx.pii.high_risk or role.pii_policy == "strict":
                return await self._local_or_block("R3", "pii_high_local_only")
            if role.pii_policy == "mask":
                masked = await self._cloud(ctx, "R4", "pii_masked", mask=True)
                if masked.action is Action.LOCAL and not await self.is_healthy(self.local):
                    return self._block("R6", "pii_no_local_backend")
                return masked
            return await self._local_or_block("R5", "pii_local")

        # R7: явно запрошена локальная модель
        fixed = self.backends.get(model.backend) if model.backend else None
        if fixed is not None and fixed.is_local:
            return self._local("R7", "explicit_local")

        # R10: явно запрошено облако или запрос длинный (R8, R9 — внутри _cloud)
        if fixed is not None or ctx.prompt_tokens > self.policies.routing.long_request_tokens:
            return await self._cloud(ctx, "R10", "capability")

        # R11: бэкенд роли по умолчанию
        if role.default_backend == "local":
            return self._local("R11", "default")
        return await self._cloud(ctx, "R11", "default")
