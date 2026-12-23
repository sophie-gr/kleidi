"""Тестовый бэкенд.

Используется в автотестах и вместо облачной модели, если ключ GigaChat
не задан. Не обращается к сети и отвечает предсказуемо, поэтому
позволяет отдельно измерять накладные расходы самого шлюза (п. 3.3).
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

from kleidi.backends.base import Backend, BackendRequest, BackendResponse, StreamPiece


def _count_tokens(text: str) -> int:
    """Грубая оценка числа токенов (по словам) — для тестового режима."""
    return len(text.split())


class MockBackend(Backend):
    def __init__(self, name: str, is_local: bool = False, delay_s: float = 0.0,
                 billable: bool = True) -> None:
        super().__init__(name)
        self.is_local = is_local
        self.billable = billable
        self.delay_s = delay_s
        self.last_request: BackendRequest | None = None

    def _answer(self, request: BackendRequest) -> str:
        last = request.messages[-1].content
        preview = last if len(last) <= 60 else last[:57] + "..."
        return f"[{self.name}] Получено сообщений: {len(request.messages)}. Последнее: {preview}"

    async def complete(self, request: BackendRequest) -> BackendResponse:
        self.last_request = request
        if self.delay_s:
            await asyncio.sleep(self.delay_s)
        answer = self._answer(request)
        prompt = " ".join(m.content for m in request.messages)
        return BackendResponse(answer, _count_tokens(prompt), _count_tokens(answer))

    async def stream(self, request: BackendRequest) -> AsyncIterator[StreamPiece]:
        self.last_request = request
        answer = self._answer(request)
        words = answer.split(" ")
        for i, word in enumerate(words):
            if self.delay_s:
                await asyncio.sleep(self.delay_s)
            yield StreamPiece(delta=word if i == 0 else " " + word)
        prompt = " ".join(m.content for m in request.messages)
        yield StreamPiece(prompt_tokens=_count_tokens(prompt),
                          completion_tokens=_count_tokens(answer))

    async def health(self) -> bool:
        return True
