"""Общие фикстуры: приложение с тестовыми бэкендами, временной базой и ключами."""

import asyncio

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from kleidi.auth.keys import issue_key
from kleidi.auth.rbac import Policies
from kleidi.backends.mock import MockBackend
from kleidi.config import GatewayConfig, Settings
from kleidi.db import Database, User
from kleidi.main import create_app

PEPPER = "test-pepper"

TEST_CONFIG = {
    "backends": {"local": {"type": "mock", "system_prompt": "Ты — ассистент компании."},
                 "cloud": {"type": "mock"}},
    "models": {
        "assistant": {"default_backend": "cloud"},
        "assistant-local": {"backend": "local"},
        "assistant-cloud": {"backend": "cloud"},
    },
}

TEST_POLICIES = {
    "defaults": {"rpm": 100, "tokens_per_day": 100000,
                 "max_input_tokens": 1000, "max_output_tokens": 500},
    "tariffs": {"cloud": 1.0, "local": 0},
    "roles": {
        "accountant": {"models": ["assistant", "assistant-local", "assistant-cloud"],
                       "cloud_budget_rub_month": 1000, "user_cloud_budget_rub_month": 100},
        "manager": {"models": ["assistant", "assistant-local", "assistant-cloud"],
                    "pii_policy": "mask",
                    "cloud_budget_rub_month": 1000, "user_cloud_budget_rub_month": 100},
        "auditor": {"models": [], "can_read_audit": True},
        "admin": {"models": ["assistant", "assistant-local", "assistant-cloud"],
                  "can_read_audit": True, "can_manage_users": True},
        "service": {"models": ["assistant-local"], "pii_policy": "strict",
                    "default_backend": "local"},
        "limited": {"models": ["assistant-local"], "rpm": 2},
        "tiny": {"models": ["assistant-local"], "tokens_per_day": 5},
        "broke": {"models": ["assistant", "assistant-cloud", "assistant-local"],
                  "cloud_budget_rub_month": 0, "user_cloud_budget_rub_month": 0},
        "webui": {"act_for_users": True},
    },
    "security": {"max_failed_auth": 3, "failed_auth_window_s": 60, "lockout_s": 60},
}


class Env:
    """Тестовое окружение: клиент, бэкенды, база и выдача ключей."""

    def __init__(self, client, backends, db):
        self.client, self.backends, self.db = client, backends, db

    def add_user(self, login: str, role: str, active: bool = True) -> None:
        async def go():
            async with self.db.session() as s:
                s.add(User(login=login, role=role, active=active))
                await s.commit()
        asyncio.run(go())

    def key(self, login: str, role: str = "accountant", days: int | None = None) -> str:
        async def exists():
            async with self.db.session() as s:
                return await s.scalar(select(User).where(User.login == login))
        if asyncio.run(exists()) is None:
            self.add_user(login, role)
        return asyncio.run(issue_key(self.db, login, PEPPER, days))[1]

    def auth(self, key: str) -> dict:
        return {"Authorization": f"Bearer {key}"}


@pytest.fixture
def env(tmp_path):
    db = Database(f"sqlite+aiosqlite:///{(tmp_path / 'test.db').as_posix()}")
    asyncio.run(db.create_all())
    backends = {"local": MockBackend("local", is_local=True),
                "cloud": MockBackend("cloud", is_local=False)}
    app = create_app(
        settings=Settings(_env_file=None, kleidi_key_pepper=PEPPER),
        gateway_config=GatewayConfig.model_validate(TEST_CONFIG),
        backends=backends,
        policies=Policies.model_validate(TEST_POLICIES),
        db=db,
    )
    with TestClient(app) as client:
        yield Env(client, backends, db)


@pytest.fixture
def client(env):
    return env.client


@pytest.fixture
def backends(env):
    return env.backends
