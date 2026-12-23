"""Адаптер для серверов с OpenAI-совместимым API.

Используется напрямую для облачных провайдеров с таким API и как основа
для адаптеров Ollama и GigaChat, которые поддерживают тот же формат запросов.
"""

from __future__ import annotations

import ssl

import json
from collections.abc import AsyncIterator

import httpx

from kleidi.backends.base import (
    Backend,
    BackendError,
    BackendRequest,
    BackendResponse,
    StreamPiece,
)


class OpenAICompatBackend(Backend):
    def __init__(
        self,
        name: str,
        base_url: str,
        model: str,
        api_key: str = "",
        timeout: float = 60.0,
        verify: bool | str | ssl.SSLContext = True,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        super().__init__(name)
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._api_key = api_key
        self._client = client or httpx.AsyncClient(timeout=timeout, verify=verify)

    # --- построение запроса -------------------------------------------------

    async def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}

    def _payload(self, request: BackendRequest, stream: bool) -> dict:
        payload: dict = {
            "model": self.model,
            "messages": [m.model_dump() for m in request.messages],
            "stream": stream,
        }
        if request.temperature is not None:
            payload["temperature"] = request.temperature
        if request.max_tokens is not None:
            payload["max_tokens"] = request.max_tokens
        return payload

    # --- операции -------------------------------------------------------------

    async def complete(self, request: BackendRequest) -> BackendResponse:
        try:
            resp = await self._client.post(
                f"{self.base_url}/chat/completions",
                json=self._payload(request, stream=False),
                headers=await self._auth_headers(),
            )
            resp.raise_for_status()
            data = resp.json()
            content = data["choices"][0]["message"]["content"]
        except (httpx.HTTPError, KeyError, IndexError, ValueError) as exc:
            raise BackendError(f"{self.name}: {type(exc).__name__}") from exc
        usage = data.get("usage") or {}
        return BackendResponse(
            content=content,
            prompt_tokens=usage.get("prompt_tokens", 0),
            completion_tokens=usage.get("completion_tokens", 0),
        )

    async def stream(self, request: BackendRequest) -> AsyncIterator[StreamPiece]:
        try:
            async with self._client.stream(
                "POST",
                f"{self.base_url}/chat/completions",
                json=self._payload(request, stream=True),
                headers=await self._auth_headers(),
            ) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    piece = self._parse_sse_line(line)
                    if piece is None:
                        continue
                    if piece == "done":
                        break
                    yield piece
        except httpx.HTTPError as exc:
            raise BackendError(f"{self.name}: {type(exc).__name__}") from exc

    @staticmethod
    def _parse_sse_line(line: str) -> StreamPiece | str | None:
        """Разобрать строку SSE вида «data: {...}»."""
        line = line.strip()
        if not line.startswith("data:"):
            return None
        data = line[len("data:"):].strip()
        if data == "[DONE]":
            return "done"
        try:
            event = json.loads(data)
        except json.JSONDecodeError:
            return None
        piece = StreamPiece()
        choices = event.get("choices") or []
        if choices:
            piece.delta = (choices[0].get("delta") or {}).get("content") or ""
        usage = event.get("usage")
        if usage:
            piece.prompt_tokens = usage.get("prompt_tokens")
            piece.completion_tokens = usage.get("completion_tokens")
        return piece

    async def health(self) -> bool:
        try:
            resp = await self._client.get(
                f"{self.base_url}/models", headers=await self._auth_headers()
            )
            return resp.status_code == 200
        except httpx.HTTPError:
            return False

    async def list_models(self) -> list[str]:
        """Имена моделей, доступных по этому ключу (GET /models)."""
        try:
            resp = await self._client.get(
                f"{self.base_url}/models", headers=await self._auth_headers()
            )
            resp.raise_for_status()
            return sorted(m["id"] for m in resp.json().get("data", []) if "id" in m)
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise BackendError(f"{self.name}: models {type(exc).__name__}") from exc

    async def aclose(self) -> None:
        await self._client.aclose()
