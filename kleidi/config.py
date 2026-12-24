"""Конфигурация шлюза.

Секреты (ключ авторизации GigaChat и т. п.) читаются из переменных окружения
или файла .env. Описание бэкендов и логических моделей — из YAML-файла
(по умолчанию kleidi.yaml в корне проекта).
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Параметры запуска и секреты из окружения."""

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    kleidi_host: str = "127.0.0.1"
    kleidi_port: int = 8000
    kleidi_config: Path = PROJECT_ROOT / "kleidi.yaml"
    kleidi_policies: Path = PROJECT_ROOT / "policies.yaml"
    kleidi_db_url: str = f"sqlite+aiosqlite:///{(PROJECT_ROOT / 'kleidi.db').as_posix()}"
    kleidi_log_level: str = "info"
    # Секретное значение для хеширования API-ключей. Создаётся командой
    # «kleidi init» и хранится только в .env, не в базе данных.
    kleidi_key_pepper: str = ""
    # Адреса, с которых доступен /metrics (через запятую).
    kleidi_metrics_allow: str = "127.0.0.1,::1"
    # Источники (origin) веб-клиентов, которым разрешены запросы из браузера,
    # например http://localhost:3000 для Open WebUI (через запятую; пусто — запрещены).
    kleidi_cors_origins: str = ""
    # HTTPS: пути к сертификату и ключу (создаются командой «kleidi cert»).
    # Пусто — шлюз работает по HTTP (допустимо, только если он слушает 127.0.0.1
    # или стоит за обратным прокси с TLS, например Caddy из docker-compose.yml).
    kleidi_ssl_certfile: str = ""
    kleidi_ssl_keyfile: str = ""
    # Адреса обратных прокси, которым доверяется заголовок X-Forwarded-For
    # (настоящий IP сотрудника для журнала и блокировки). По умолчанию — только 127.0.0.1.
    kleidi_forwarded_allow_ips: str = "127.0.0.1"
    # Переопределение адреса Ollama (например, http://ollama:11434 в Docker Compose).
    kleidi_ollama_url: str = ""
    # Переопределение модели Ollama из kleidi.yaml (установщик выбирает её по объёму памяти).
    kleidi_ollama_model: str = ""

    # GigaChat: ключ авторизации из личного кабинета (Base64-строка).
    gigachat_auth_key: str = ""
    gigachat_scope: str = "GIGACHAT_API_PERS"
    gigachat_oauth_url: str = "https://ngw.devices.sberbank.ru:9443/api/v2/oauth"
    gigachat_base_url: str = "https://api.giga.chat/v1"
    # Путь к сертификату НУЦ Минцифры (если система его не доверяет).
    gigachat_ca_bundle: str = ""

    # Веб-чат Open WebUI: при добавлении сотрудника в панели шлюза для него создаётся
    # и учётная запись в чате («один вход»). Пусто — учётные записи в чате заводятся вручную.
    openwebui_url: str = ""
    openwebui_admin_email: str = ""
    openwebui_admin_password: str = ""


BackendType = Literal["ollama", "openai_compat", "gigachat", "mock"]


class BackendConfig(BaseModel):
    """Описание одного физического бэкенда."""

    type: BackendType
    base_url: str = ""
    model: str = ""
    api_key_env: str = ""
    timeout: float = 60.0
    #: служебная инструкция, которую шлюз ставит первой в диалог для этого бэкенда
    system_prompt: str = ""


class LogicalModelConfig(BaseModel):
    """Логическая модель, которую видит пользователь.

    backend — фиксированный бэкенд; если не задан, используется
    default_backend (на этапе 3 выбор передаётся маршрутизатору).
    """

    backend: str | None = None
    default_backend: str | None = None
    description: str = ""


class PiiConfig(BaseModel):
    """Настройки детектора персональных данных."""

    # rules — правила (отчество, инициалы); natasha — модель NER; combined — оба способа
    fio_detector: Literal["rules", "natasha", "combined"] = "combined"


class GatewayConfig(BaseModel):
    backends: dict[str, BackendConfig]
    models: dict[str, LogicalModelConfig]
    # Бэкенд, на который заменяется облачный, если ключ GigaChat не задан.
    cloud_fallback_to_mock: bool = True
    pii: PiiConfig = Field(default_factory=PiiConfig)

    def backend_for(self, model_name: str) -> str | None:
        model = self.models.get(model_name)
        if model is None:
            return None
        return model.backend or model.default_backend


def load_gateway_config(path: Path) -> GatewayConfig:
    with open(path, encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    return GatewayConfig.model_validate(raw)
