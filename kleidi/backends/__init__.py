"""Создание бэкендов по конфигурации."""

from __future__ import annotations

import logging
import os

from kleidi.backends.base import Backend, BackendError, BackendRequest, BackendResponse, StreamPiece
from kleidi.backends.gigachat import GigaChatBackend
from kleidi.backends.mock import MockBackend
from kleidi.backends.ollama import OllamaBackend
from kleidi.backends.openai_compat import OpenAICompatBackend
from kleidi.backends.trust import ssl_context_with
from kleidi.config import BackendConfig, GatewayConfig, Settings

log = logging.getLogger("kleidi.backends")

__all__ = [
    "Backend", "BackendError", "BackendRequest", "BackendResponse", "StreamPiece",
    "build_backends",
]


def _build_one(name: str, cfg: BackendConfig, settings: Settings,
               fallback_to_mock: bool) -> Backend:
    if cfg.type == "ollama":
        url = settings.kleidi_ollama_url or cfg.base_url or "http://127.0.0.1:11434"
        return OllamaBackend(name, url, settings.kleidi_ollama_model or cfg.model,
                             timeout=cfg.timeout)
    if cfg.type == "gigachat":
        if not settings.gigachat_auth_key:
            if fallback_to_mock:
                log.warning("GIGACHAT_AUTH_KEY не задан: бэкенд %r заменён тестовым", name)
                # ответы тестовой замены бесплатны: в бюджет не идут
                return MockBackend(name, is_local=False, billable=False)
            raise ValueError("GIGACHAT_AUTH_KEY не задан")
        verify = ssl_context_with(settings.gigachat_ca_bundle) if settings.gigachat_ca_bundle else True
        return GigaChatBackend(
            name, base_url=cfg.base_url or settings.gigachat_base_url,
            model=cfg.model or "GigaChat-2", auth_key=settings.gigachat_auth_key,
            scope=settings.gigachat_scope, oauth_url=settings.gigachat_oauth_url,
            timeout=cfg.timeout, verify=verify,
        )
    if cfg.type == "openai_compat":
        api_key = os.environ.get(cfg.api_key_env, "") if cfg.api_key_env else ""
        return OpenAICompatBackend(name, cfg.base_url, cfg.model, api_key=api_key,
                                   timeout=cfg.timeout)
    if cfg.type == "mock":
        return MockBackend(name, is_local=name.startswith("local"))
    raise ValueError(f"Неизвестный тип бэкенда: {cfg.type}")


def build_backends(config: GatewayConfig, settings: Settings) -> dict[str, Backend]:
    return {
        name: _build_one(name, cfg, settings, config.cloud_fallback_to_mock)
        for name, cfg in config.backends.items()
    }
