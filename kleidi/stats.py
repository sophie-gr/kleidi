"""Сводная статистика для веб-панели администратора и аудитора."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta

from sqlalchemy import func, select

from kleidi.auth.rbac import Policies
from kleidi.db import AuditLog, Database, Usage, User, utcnow


async def collect_stats(db: Database, policies: Policies, days: int = 14) -> dict:
    since = utcnow() - timedelta(days=days)
    month_start = utcnow().date().replace(day=1)
    async with db.session() as session:
        rows = (await session.execute(
            select(AuditLog.ts, AuditLog.status, AuditLog.decision, AuditLog.rule,
                   AuditLog.backend, AuditLog.pii_types, AuditLog.injection,
                   AuditLog.cost_rub, AuditLog.latency_ms)
            .where(AuditLog.ts >= since, AuditLog.decision != "admin"))).all()
        spend_rows = (await session.execute(
            select(User.login, User.display_name, User.role, func.coalesce(func.sum(Usage.cost_rub), 0.0),
                   func.coalesce(func.sum(Usage.tokens_in + Usage.tokens_out), 0))
            .join(Usage, (Usage.user_id == User.id) & (Usage.day >= month_start), isouter=True)
            .group_by(User.id).order_by(User.login))).all()

    decisions, rules, pii_types = Counter(), Counter(), Counter()
    per_day: dict[str, Counter] = defaultdict(Counter)
    latencies: list[int] = []
    totals = Counter()
    for ts, status, decision, rule, backend, pii, injection, cost, latency in rows:
        totals["requests"] += 1
        if status != 200:
            totals["refused"] += 1
        if pii:
            totals["with_pii"] += 1
            pii_types.update(filter(None, pii.split(",")))
        if injection:
            totals["injection"] += 1
        decisions[decision] += 1
        if rule:
            rules[rule] += 1
        day = ts.date().isoformat()
        bucket = ("local" if decision == "local" else
                  "cloud" if decision in ("cloud", "cloud_masked") else "refused")
        per_day[day][bucket] += 1
        if status == 200 and latency:
            latencies.append(latency)

    latencies.sort()
    today = utcnow().date()
    timeline = []
    for i in range(days - 1, -1, -1):
        d = (today - timedelta(days=i)).isoformat()
        c = per_day.get(d, Counter())
        timeline.append({"day": d, "local": c["local"], "cloud": c["cloud"],
                         "refused": c["refused"]})

    role_spend: Counter = Counter()
    users = []
    for login, name, role, spend, tokens in spend_rows:
        policy = policies.role(role)
        role_spend[role] += float(spend)
        users.append({"login": login, "name": name, "role": role, "spend_rub": round(float(spend), 4),
                      "tokens": int(tokens),
                      "budget_rub": policy.user_cloud_budget_rub_month if policy else 0.0})
    roles = [{"role": name, "spend_rub": round(role_spend.get(name, 0.0), 4),
              "budget_rub": p.cloud_budget_rub_month}
             for name, p in policies.roles.items()]

    def pct(q: float) -> int:
        return latencies[min(len(latencies) - 1, int(q * len(latencies)))] if latencies else 0

    return {
        "days": days,
        "totals": {"requests": totals["requests"], "refused": totals["refused"],
                   "with_pii": totals["with_pii"], "injection": totals["injection"],
                   "cost_rub": round(sum(r[7] or 0 for r in rows), 4),
                   "latency_p50_ms": pct(0.5), "latency_p95_ms": pct(0.95)},
        "decisions": dict(decisions),
        "rules": dict(sorted(rules.items(), key=lambda kv: int(kv[0][1:]))),
        "pii_types": dict(pii_types.most_common()),
        "timeline": timeline,
        "users": users,
        "roles": roles,
    }
