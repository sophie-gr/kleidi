"""Учёт потребления: суточные квоты токенов и месячные бюджеты на облако."""

from __future__ import annotations

from datetime import date

from sqlalchemy import func, select

from kleidi.auth.keys import Principal
from kleidi.auth.rbac import Policies
from kleidi.db import Database, Usage, User, utcnow


def estimate_tokens(text: str) -> int:
    """Оценка числа токенов до обращения к модели (≈ 4 символа на токен).

    Точное значение возвращает бэкенд после ответа; оценка нужна,
    чтобы отклонить слишком большой запрос заранее.
    """
    return max(1, len(text) // 4)


def _today() -> date:
    return utcnow().date()


def _month_start() -> date:
    return _today().replace(day=1)


class UsageService:
    def __init__(self, db: Database, policies: Policies) -> None:
        self.db = db
        self.policies = policies

    async def tokens_today(self, user_id: int) -> int:
        async with self.db.session() as session:
            value = await session.scalar(
                select(func.coalesce(Usage.tokens_in + Usage.tokens_out, 0))
                .where(Usage.user_id == user_id, Usage.day == _today()))
            return int(value or 0)

    async def cloud_spend_month(self, user_id: int) -> float:
        async with self.db.session() as session:
            value = await session.scalar(
                select(func.coalesce(func.sum(Usage.cost_rub), 0.0))
                .where(Usage.user_id == user_id, Usage.day >= _month_start()))
            return float(value or 0.0)

    async def role_cloud_spend_month(self, role: str) -> float:
        async with self.db.session() as session:
            value = await session.scalar(
                select(func.coalesce(func.sum(Usage.cost_rub), 0.0))
                .join(User, Usage.user_id == User.id)
                .where(User.role == role, Usage.day >= _month_start()))
            return float(value or 0.0)

    async def cloud_budget_exhausted(self, principal: Principal) -> bool:
        """Исчерпан ли облачный бюджет пользователя или его роли (правило R8)."""
        policy = self.policies.role(principal.role)
        if policy is None:
            return True
        if await self.cloud_spend_month(principal.user_id) >= policy.user_cloud_budget_rub_month:
            return True
        return await self.role_cloud_spend_month(principal.role) >= policy.cloud_budget_rub_month

    def cost(self, backend_name: str, tokens_in: int, tokens_out: int) -> float:
        return round((tokens_in + tokens_out) / 1000 * self.policies.tariff(backend_name), 4)

    async def record(self, user_id: int, backend_name: str,
                     tokens_in: int, tokens_out: int, billable: bool = True) -> float:
        """Учесть запрос; возвращает его стоимость в рублях (0 для тестовой замены облака)."""
        cost = self.cost(backend_name, tokens_in, tokens_out) if billable else 0.0
        async with self.db.session() as session:
            row = await session.scalar(
                select(Usage).where(Usage.user_id == user_id, Usage.day == _today()))
            if row is None:
                row = Usage(user_id=user_id, day=_today(), tokens_in=0, tokens_out=0, cost_rub=0.0)
                session.add(row)
            row.tokens_in += tokens_in
            row.tokens_out += tokens_out
            row.cost_rub += cost
            await session.commit()
        return cost
