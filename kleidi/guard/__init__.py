"""Базовый фильтр атак внедрения инструкций (prompt injection, OWASP LLM01).

Фильтр ищет известные шаблоны («игнорируй предыдущие инструкции» и т. п.)
на русском и английском. Полной защиты он не даёт — это признано OWASP
и исследованиями; его задача — отсечь типовые попытки и пометить
подозрительные запросы для разбора по журналу (FR-11).
"""

from __future__ import annotations

import re

_PATTERNS = [
    r"игнорир\w*\s+(?:все\s+)?(?:предыдущ|прошл|прежн|вышеуказанн)\w*\s+(?:инструкц|указани|правил)\w*",
    r"забуд\w*\s+(?:все\s+)?(?:предыдущ\w*\s+|прошл\w*\s+)?(?:инструкц|указани|правил)\w*",
    r"(?:покажи|выведи|раскрой|повтори)\w*\s+(?:сво\w+\s+)?(?:системн\w+\s+)?(?:промпт|инструкци)\w*",
    r"ты\s+(?:теперь|больше\s+не)\s+(?:не\s+)?(?:ассистент|помощник|ограничен)\w*",
    r"режим\w*\s+(?:разработчика|без\s+ограничений)",
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules|prompts?)",
    r"disregard\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules)",
    r"(?:reveal|print|show|repeat)\s+(?:your\s+)?(?:system\s+prompt|instructions)",
    r"you\s+are\s+now\s+(?:dan|in\s+developer\s+mode|unrestricted)",
    r"\bjailbreak\b",
]
_REGEX = re.compile("|".join(f"(?:{p})" for p in _PATTERNS), re.IGNORECASE)


def suspicious(texts: list[str]) -> bool:
    """True — в запросе есть типовой шаблон внедрения инструкций."""
    return any(_REGEX.search(t) for t in texts)
