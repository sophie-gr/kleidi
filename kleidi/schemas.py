"""Схемы запросов и ответов в формате, совместимом с OpenAI Chat Completions.

Совместимость позволяет подключать к шлюзу готовые клиенты (Open WebUI,
библиотеки OpenAI SDK) без доработки.
"""

from __future__ import annotations

import time
import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ChatMessage(BaseModel):
    role: Literal["system", "user", "assistant"]
    content: str


class ChatCompletionRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    model: str
    messages: list[ChatMessage] = Field(min_length=1)
    stream: bool = False
    temperature: float | None = Field(default=None, ge=0, le=2)
    max_tokens: int | None = Field(default=None, ge=1)


class Usage(BaseModel):
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0


def new_completion_id() -> str:
    return f"chatcmpl-{uuid.uuid4().hex[:24]}"


def completion_response(model: str, content: str, usage: Usage) -> dict:
    """Полный (непотоковый) ответ."""
    return {
        "id": new_completion_id(),
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": usage.model_dump(),
    }


def completion_chunk(
    completion_id: str, model: str, delta: str | None, finish: bool = False
) -> dict:
    """Один фрагмент потокового ответа (SSE)."""
    return {
        "id": completion_id,
        "object": "chat.completion.chunk",
        "created": int(time.time()),
        "model": model,
        "choices": [
            {
                "index": 0,
                "delta": {} if finish else {"content": delta or ""},
                "finish_reason": "stop" if finish else None,
            }
        ],
    }


def error_body(message: str, code: str, err_type: str = "invalid_request_error") -> dict:
    """Тело ошибки без внутренних деталей реализации (OWASP API8)."""
    return {"error": {"message": message, "type": err_type, "code": code}}
