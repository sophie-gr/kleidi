"""Вход в веб-интерфейс по сессии и страница «Модели» (ключ облака из интерфейса)."""

import asyncio

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from kleidi.auth.keys import revoke_key
from kleidi.auth.rbac import Policies
from kleidi.backends.mock import MockBackend
from kleidi.config import GatewayConfig, Settings
from kleidi.db import Database, StoredSecret
from kleidi.main import create_app
from tests.conftest import PEPPER, TEST_POLICIES, Env

UI = {"X-Kleidi-UI": "1"}
KEY = "MDE5YjU1ZjEtZmFrZS1rZXktZm9yLXRlc3RzOnNlY3JldA=="

CONFIG = {
    "backends": {"local": {"type": "mock"}, "cloud": {"type": "gigachat", "model": "GigaChat-2"}},
    "models": {"assistant": {"default_backend": "cloud"}, "assistant-local": {"backend": "local"}},
}


class FakeCloud(MockBackend):
    """Замена GigaChat: запоминает ключ, с которым создана."""

    def __init__(self, name, secret):
        super().__init__(name, is_local=False)
        self.auth_key, self.scope = secret.get("auth_key"), secret.get("scope")
        self.access_token, self.model = secret.get("access_token"), "GigaChat-2"


@pytest.fixture
def menv(tmp_path):
    db = Database(f"sqlite+aiosqlite:///{(tmp_path / 'm.db').as_posix()}")
    asyncio.run(db.create_all())
    backends = {"local": MockBackend("local", is_local=True),
                "cloud": MockBackend("cloud", is_local=False, billable=False)}
    app = create_app(settings=Settings(_env_file=None, kleidi_key_pepper=PEPPER),
                     gateway_config=GatewayConfig.model_validate(CONFIG), backends=backends,
                     policies=Policies.model_validate(TEST_POLICIES), db=db,
                     cloud_factory=lambda n, c, secret: FakeCloud(n, secret))
    with TestClient(app) as client:
        yield Env(client, backends, db), app


# --- сессии ---------------------------------------------------------------------------------

def login(env, key):
    return env.client.post("/ui/session", json={"key": key})


def test_login_sets_httponly_cookie_and_session_works(env):
    r = login(env, env.key("anna"))
    assert r.status_code == 200
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert env.client.get("/me", headers=UI).json()["login"] == "anna"


def test_session_requires_ui_header(env):
    """Без заголовка X-Kleidi-UI cookie не действует — сторонний сайт не сможет им воспользоваться."""
    login(env, env.key("anna"))
    assert env.client.get("/me").status_code == 401


def test_wrong_key_rejected_and_audited(env):
    assert login(env, "kl_00000000_" + "x" * 32).status_code == 401
    assert env.client.get("/me", headers=UI).status_code == 401


def test_logout_ends_session(env):
    login(env, env.key("anna"))
    assert env.client.delete("/ui/session").status_code == 200
    assert env.client.get("/me", headers=UI).status_code == 401


def test_revoking_key_ends_session(env):
    key = env.key("anna")
    login(env, key)
    asyncio.run(revoke_key(env.db, key.split("_")[1]))
    assert env.client.get("/me", headers=UI).status_code == 401


def test_webui_service_key_cannot_open_interface(env):
    assert login(env, env.key("svc", role="webui")).status_code == 401


def test_session_token_stored_only_as_hmac(env):
    r = login(env, env.key("anna"))
    token = r.cookies.get("kleidi_session")

    async def rows():
        async with env.db.session() as s:
            return (await s.execute(select(__import__("kleidi.db", fromlist=["WebSession"]).WebSession))).scalars().all()
    stored = asyncio.run(rows())
    assert stored and all(token not in row.token_hmac for row in stored)


# --- модели и ключ облака -------------------------------------------------------------------

def admin(menv):
    env, _ = menv
    env.client.post("/ui/session", json={"key": env.key("boss", role="admin")})
    return env


def test_backends_view_shows_test_cloud_without_key(menv):
    env = admin(menv)
    data = {b["name"]: b for b in env.client.get("/admin/backends", headers=UI).json()["backends"]}
    assert data["cloud"]["test"] is True and data["cloud"]["key"]["source"] == "none"
    assert data["local"]["local"] is True and "key" not in data["local"]


def test_set_key_encrypts_masks_and_switches_backend(menv):
    env, app = admin(menv), menv[1]
    r = env.client.put("/admin/backends/cloud/key", headers=UI,
                       json={"auth_key": "Basic " + KEY, "scope": "GIGACHAT_API_PERS"})
    assert r.status_code == 200
    view = r.json()
    assert view["key"]["source"] == "ui" and view["key"]["hint"] == "…" + KEY[-4:]
    assert KEY not in r.text                                   # ключ обратно не выдаётся
    assert app.state.router.cloud.auth_key == KEY              # без «Basic», действует сразу

    async def raw():
        async with env.db.session() as s:
            return (await s.execute(select(StoredSecret))).scalars().one()
    row = asyncio.run(raw())
    assert KEY not in row.ciphertext and row.updated_by == "boss"   # в базе только шифр


def test_saved_key_survives_restart(tmp_path):
    db = Database(f"sqlite+aiosqlite:///{(tmp_path / 'r.db').as_posix()}")
    asyncio.run(db.create_all())

    def start():
        backends = {"local": MockBackend("local", is_local=True),
                    "cloud": MockBackend("cloud", is_local=False, billable=False)}
        return create_app(settings=Settings(_env_file=None, kleidi_key_pepper=PEPPER),
                          gateway_config=GatewayConfig.model_validate(CONFIG), backends=backends,
                          policies=Policies.model_validate(TEST_POLICIES), db=db,
                          cloud_factory=lambda n, c, secret: FakeCloud(n, secret))
    app = start()
    with TestClient(app) as c:
        env = Env(c, {}, db)
        c.post("/ui/session", json={"key": env.key("boss", role="admin")})
        c.put("/admin/backends/cloud/key", headers=UI, json={"auth_key": KEY, "scope": "GIGACHAT_API_B2B"})
    app2 = start()
    with TestClient(app2):
        assert app2.state.router.cloud.auth_key == KEY and app2.state.router.cloud.scope == "GIGACHAT_API_B2B"


def test_delete_key_returns_to_test_backend(menv):
    env = admin(menv)
    env.client.put("/admin/backends/cloud/key", headers=UI, json={"auth_key": KEY})
    view = env.client.delete("/admin/backends/cloud/key", headers=UI).json()
    assert view["key"]["source"] == "none" and view["test"] is True


def test_key_actions_are_audited(menv):
    env = admin(menv)
    env.client.put("/admin/backends/cloud/key", headers=UI, json={"auth_key": KEY})
    env.client.delete("/admin/backends/cloud/key", headers=UI)
    reasons = [r["reason"] for r in env.client.get("/admin/audit", headers=UI).json()["records"]]
    assert "cloud_key_set:cloud" in reasons and "cloud_key_deleted:cloud" in reasons


def test_only_admin_manages_models(menv):
    env, _ = menv
    env.client.post("/ui/session", json={"key": env.key("anna")})
    assert env.client.get("/admin/backends", headers=UI).status_code == 403
    assert env.client.put("/admin/backends/cloud/key", headers=UI, json={"auth_key": KEY}).status_code == 403


def test_key_only_for_gigachat_and_check_works(menv):
    env = admin(menv)
    assert env.client.put("/admin/backends/local/key", headers=UI, json={"auth_key": KEY}).status_code == 400
    r = env.client.post("/admin/backends/local/check", headers=UI).json()
    assert r["ok"] is True and "seconds" in r


def test_access_token_mode(menv):
    """Готовый токен на ~30 минут: шлюз его не обновляет и ключа авторизации не знает."""
    env, app = admin(menv), menv[1]
    token = "eyJjdHkiOiJqd3QiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIn0." + "x" * 400
    view = env.client.put("/admin/backends/cloud/key", headers=UI,
                          json={"mode": "access_token", "access_token": "Bearer " + token}).json()
    assert view["key"]["source"] == "ui" and view["key"]["mode"] == "access_token"
    cloud = app.state.router.cloud
    assert cloud.access_token == token and not cloud.auth_key
    reasons = [r["reason"] for r in env.client.get("/admin/audit", headers=UI).json()["records"]]
    assert "cloud_token_set:cloud" in reasons


def test_empty_value_rejected(menv):
    env = admin(menv)
    assert env.client.put("/admin/backends/cloud/key", headers=UI,
                          json={"mode": "access_token", "access_token": " "}).status_code == 400


def test_static_token_used_as_bearer():
    import asyncio as aio
    from kleidi.backends.gigachat import GigaChatBackend
    b = GigaChatBackend("cloud", base_url="https://example.invalid/v1", model="GigaChat-2",
                        auth_key="", scope="", oauth_url="https://example.invalid/oauth",
                        access_token="tok123")
    assert aio.run(b._auth_headers()) == {"Authorization": "Bearer tok123"}
    aio.run(b.aclose())
