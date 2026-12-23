"""Единый интерфейс бэкенда генеративной модели.

Каждый адаптер (Ollama, GigaChat, OpenAI-совместимый, тестовый) реализует
три операции: полный ответ, потоковый ответ и проверку доступности.
Ядро шлюза работает только с этим интерфейсом, поэтому новый бэкенд
добавляется без изменения ядра (требование расширяемости NFR-10).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from dataclasses import dataclass, field

from kleidi.schemas import ChatMessage


class BackendError(Exception):
    """Бэкенд недоступен или вернул ошибку."""


@dataclass
class BackendRequest:
    messages: list[ChatMessage]
    temperature: float | None = None
    max_tokens: int | None = None


@dataclass
class BackendResponse:
    content: str
    prompt_tokens: int = 0
    completion_tokens: int = 0


@dataclass
class StreamPiece:
    """Фрагмент потокового ответа: текст и (в последнем фрагменте) статистика."""

    delta: str = ""
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    extra: dict = field(default_factory=dict)


class Backend(ABC):
    """Абстрактный бэкенд."""

    #: признак размещения: True — модель работает на сервере предприятия
    is_local: bool = False
    #: учитывать ли стоимость по тарифу; False — для тестовой замены облака без ключа
    billable: bool = True

    def __init__(self, name: str) -> None:
        self.name = name

    @abstractmethod
    async def complete(self, request: BackendRequest) -> BackendResponse:
        """Получить полный ответ модели."""

    @abstractmethod
    def stream(self, request: BackendRequest) -> AsyncIterator[StreamPiece]:
        """Получить ответ модели по частям."""

    @abstractmethod
    async def health(self) -> bool:
        """Проверить доступность бэкенда (без исключений)."""

    async def aclose(self) -> None:
        """Освободить ресурсы (HTTP-соединения)."""
