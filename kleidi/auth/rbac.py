"""Ролевая модель доступа (RBAC) и лимиты ролей из policies.yaml.

Роль определяет, какие логические модели доступны пользователю, политику
обработки персональных данных и лимиты. Неизвестная роль и не указанная
в роли модель означают отказ (принцип наименьших привилегий, FR-05).
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field


class Limits(BaseModel):
    rpm: int = 20
    tokens_per_day: int = 100_000
    max_input_tokens: int = 16_000
    max_output_tokens: int = 2_000


class RolePolicy(BaseModel):
    models: list[str] = Field(default_factory=list)
    pii_policy: Literal["route_local", "mask", "strict"] = "route_local"
    default_backend: Literal["cloud", "local"] = "cloud"
    can_read_audit: bool = False
    # Управление сотрудниками в веб-панели: добавить, сменить роль, отключить, выдать ключ
    can_manage_users: bool = False
    # Ключ этой роли выдаётся веб-клиенту (Open WebUI) и действует только от имени
    # сотрудника, логин которого клиент передаёт в заголовке security.delegation_header.
    # Права, лимиты и бюджет — этого сотрудника; сама роль к моделям доступа не имеет.
    act_for_users: bool = False
    cloud_budget_rub_month: float = 0.0
    user_cloud_budget_rub_month: float = 0.0
    rpm: int | None = None
    tokens_per_day: int | None = None
    max_input_tokens: int | None = None
    max_output_tokens: int | None = None


class SecurityPolicy(BaseModel):
    max_failed_auth: int = 10
    failed_auth_window_s: int = 300
    lockout_s: int = 900
    # Заголовок, в котором веб-клиент передаёт логин сотрудника (для ролей act_for_users).
    # Open WebUI: ENABLE_FORWARD_USER_INFO_HEADERS=true → X-OpenWebUI-User-Email.
    delegation_header: str = "X-OpenWebUI-User-Email"
    #: «flag» — только пометить запрос с признаками внедрения инструкций,
    #: «block» — отклонить его (правило R2)
    injection_mode: Literal["flag", "block"] = "flag"


class RoutingPolicy(BaseModel):
    #: запросы длиннее порога (в токенах) направляются в облако (правило R10)
    long_request_tokens: int = 1500


class Policies(BaseModel):
    defaults: Limits = Field(default_factory=Limits)
    tariffs: dict[str, float] = Field(default_factory=dict)
    roles: dict[str, RolePolicy]
    security: SecurityPolicy = Field(default_factory=SecurityPolicy)
    routing: RoutingPolicy = Field(default_factory=RoutingPolicy)

    def role(self, name: str) -> RolePolicy | None:
        return self.roles.get(name)

    def allows(self, role: str, model: str) -> bool:
        policy = self.roles.get(role)
        return policy is not None and model in policy.models

    def chat_role(self, role: str) -> bool:
        """Нужна ли сотруднику с этой ролью учётная запись в веб-чате."""
        policy = self.roles.get(role)
        return bool(policy and policy.models and not policy.act_for_users)

    def visible_models(self, role: str) -> list[str]:
        policy = self.roles.get(role)
        return list(policy.models) if policy else []

    def limits(self, role: str) -> Limits:
        """Лимиты роли: значения роли перекрывают значения по умолчанию."""
        policy = self.roles.get(role)
        merged = self.defaults.model_dump()
        if policy:
            for field in merged:
                value = getattr(policy, field)
                if value is not None:
                    merged[field] = value
        return Limits(**merged)

    def tariff(self, backend_name: str) -> float:
        """Цена, руб. за 1000 токенов; для бэкендов без тарифа — 0."""
        return self.tariffs.get(backend_name, 0.0)


def load_policies(path: Path) -> Policies:
    with open(path, encoding="utf-8") as fh:
        return Policies.model_validate(yaml.safe_load(fh))
