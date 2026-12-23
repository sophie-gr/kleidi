"""Адаптер локального бэкенда Ollama.

Ollama предоставляет OpenAI-совместимый эндпоинт /v1/chat/completions,
поэтому адаптер наследует OpenAICompatBackend. Встроенной аутентификации
у Ollama нет: сервер должен слушать только 127.0.0.1 или внутреннюю сеть,
а доступ к нему — проходить через шлюз (требование NFR-01).
"""

from __future__ import annotations

import httpx

from kleidi.backends.openai_compat import OpenAICompatBackend


class OllamaBackend(OpenAICompatBackend):
    is_local = True

    def __init__(self, name: str, base_url: str, model: str, timeout: float = 120.0,
                 client: httpx.AsyncClient | None = None) -> None:
        self.server_url = base_url.rstrip("/")
        super().__init__(
            name=name,
            base_url=f"{self.server_url}/v1",
            model=model,
            timeout=timeout,
            client=client,
        )

    async def health(self) -> bool:
        """Сервер отвечает и нужная модель загружена (GET /api/tags)."""
        try:
            resp = await self._client.get(f"{self.server_url}/api/tags")
            if resp.status_code != 200:
                return False
            names = {m.get("name") for m in resp.json().get("models", [])}
            return self.model in names or f"{self.model}:latest" in names
        except (httpx.HTTPError, ValueError):
            return False
