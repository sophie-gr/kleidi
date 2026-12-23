"""Управление сотрудниками в веб-панели и «один вход» в веб-чат Open WebUI."""

import asyncio

import httpx
import pytest
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from kleidi.audit import fetch_records
from kleidi.auth.rbac import Policies
from kleidi.backends.mock import MockBackend
from kleidi.config import GatewayConfig, Settings
from kleidi.db import Database
from kleidi.integrations.openwebui import OpenWebUI, display_name, generate_password
from kleidi.main import create_app
from tests.conftest import PEPPER, TEST_CONFIG, TEST_POLICIES, Env

SERVICE_EMAIL, SERVICE_PASSWORD = "kleidi@kleidi.local", "service-pass-1"


def fake_openwebui() -> tuple[FastAPI, dict]:
    """Имитация API Open WebUI 0.13: вход, добавление, поиск, изменение пользователя."""
    app, users = FastAPI(), {}
    users["0"] = {"id": "0", "email": SERVICE_EMAIL, "name": "Kleidi", "role": "admin",
                  "password": SERVICE_PASSWORD}

    def admin(authorization: str | None) -> None:
        if authorization != "Bearer token-0":
            raise HTTPException(401, detail="Not authenticated")

    @app.post("/api/v1/auths/signin")
    def signin(form: dict):
        for u in users.values():
            if u["email"] == form["email"] and u["password"] == form["password"]:
                return {"token": f"token-{u['id']}", "token_type": "Bearer", "id": u["id"]}
        raise HTTPException(400, detail="The email or password provided is incorrect.")

    @app.post("/api/v1/auths/add")
    def add(form: dict, authorization: str | None = Header(None)):
        admin(authorization)
        if any(u["email"] == form["email"].lower() for u in users.values()):
            raise HTTPException(400, detail="Uh-oh! This email is already registered.")
        uid = str(len(users))
        users[uid] = {"id": uid, "email": form["email"].lower(), "name": form["name"],
                      "role": form.get("role", "pending"), "password": form["password"]}
        return {"token": "x", "id": uid, "email": users[uid]["email"], "role": users[uid]["role"]}

    @app.get("/api/v1/users/search")
    def search(query: str = "", authorization: str | None = Header(None)):
        admin(authorization)
        found = [{k: v for k, v in u.items() if k != "password"} for u in users.values()
                 if query.lower() in u["email"] or query.lower() in u["name"].lower()]
        return {"users": found, "total": len(found)}

    @app.post("/api/v1/users/{uid}/update")
    def update(uid: str, form: dict, authorization: str | None = Header(None)):
        admin(authorization)
        users[uid].update({k: v for k, v in form.items() if v is not None})
        return {k: v for k, v in users[uid].items() if k != "password"}

    return app, users


@pytest.fixture
def admin_env(tmp_path):
    db = Database(f"sqlite+aiosqlite:///{(tmp_path / 'test.db').as_posix()}")
    asyncio.run(db.create_all())
    owui, chat_users = fake_openwebui()
    chat = OpenWebUI("http://open-webui", SERVICE_EMAIL, SERVICE_PASSWORD,
                     transport=httpx.ASGITransport(app=owui))
    app = create_app(
        settings=Settings(_env_file=None, kleidi_key_pepper=PEPPER),
        gateway_config=GatewayConfig.model_validate(TEST_CONFIG),
        backends={"local": MockBackend("local", is_local=True),
                  "cloud": MockBackend("cloud", is_local=False)},
        policies=Policies.model_validate(TEST_POLICIES), db=db, chat=chat)
    with TestClient(app) as client:
        e = Env(client, None, db)
        e.chat_users = chat_users
        e.admin_key = e.key("boss@firm.ru", role="admin")
        yield e


def chat_user(env, email):
    return next((u for u in env.chat_users.values() if u["email"] == email), None)


def test_only_admin_manages_users(env):
    for role, login in (("accountant", "anna"), ("auditor", "olga")):
        r = env.client.get("/admin/users", headers=env.auth(env.key(login, role=role)))
        assert r.status_code == 403
    assert env.client.get("/admin/users").status_code == 401


def test_me_shows_manage_flag(admin_env):
    me = admin_env.client.get("/me", headers=admin_env.auth(admin_env.admin_key)).json()
    assert me["can_manage_users"] is True


def test_add_user_creates_key_and_chat_account(admin_env):
    e = admin_env
    r = e.client.post("/admin/users", headers=e.auth(e.admin_key),
                      json={"login": "Anna.Petrova@firm.ru", "role": "accountant"})
    assert r.status_code == 201, r.text
    body = r.json()
    key = body["key"]["key"]
    assert key.startswith("kl_")
    # ключ сразу работает
    me = e.client.get("/me", headers=e.auth(key)).json()
    assert me["login"] == "Anna.Petrova@firm.ru" and me["role"] == "accountant"
    # учётная запись в чате с тем же e-mail и временным паролем
    assert body["chat"]["created"] is True
    acc = chat_user(e, "anna.petrova@firm.ru")
    assert acc["role"] == "user" and acc["password"] == body["chat"]["password"]
    assert acc["name"] == "Anna Petrova"
    # в списке — без секретов
    listed = e.client.get("/admin/users", headers=e.auth(e.admin_key)).json()
    anna = next(u for u in listed["users"] if u["login"] == "Anna.Petrova@firm.ru")
    assert anna["active_keys"] == 1 and "key" not in anna["keys"][0]
    assert listed["chat_enabled"] is True
    assert {r["name"] for r in listed["roles"]} >= {"accountant", "manager", "admin"}


def test_duplicate_and_invalid(admin_env):
    e = admin_env
    ok = e.client.post("/admin/users", headers=e.auth(e.admin_key), json={"login": "ivan@firm.ru", "role": "manager"})
    assert ok.status_code == 201
    dup = e.client.post("/admin/users", headers=e.auth(e.admin_key), json={"login": "IVAN@firm.ru", "role": "manager"})
    assert dup.status_code == 409
    bad_role = e.client.post("/admin/users", headers=e.auth(e.admin_key), json={"login": "x@firm.ru", "role": "god"})
    assert bad_role.status_code == 400
    bad_login = e.client.post("/admin/users", headers=e.auth(e.admin_key), json={"login": "<script>", "role": "manager"})
    assert bad_login.status_code == 400


def test_roles_without_models_get_no_chat_account(admin_env):
    e = admin_env
    r = e.client.post("/admin/users", headers=e.auth(e.admin_key), json={"login": "olga@firm.ru", "role": "auditor"})
    assert r.json()["chat"] is None and chat_user(e, "olga@firm.ru") is None


def test_disable_blocks_key_and_chat(admin_env):
    e = admin_env
    key = e.client.post("/admin/users", headers=e.auth(e.admin_key),
                        json={"login": "anna@firm.ru", "role": "accountant"}).json()["key"]["key"]
    r = e.client.patch("/admin/users/anna@firm.ru", headers=e.auth(e.admin_key), json={"active": False})
    assert r.status_code == 200 and r.json()["chat"]["ok"] is True
    assert e.client.get("/me", headers=e.auth(key)).status_code == 401
    assert chat_user(e, "anna@firm.ru")["role"] == "pending"
    e.client.patch("/admin/users/anna@firm.ru", headers=e.auth(e.admin_key), json={"active": True})
    assert e.client.get("/me", headers=e.auth(key)).status_code == 200
    assert chat_user(e, "anna@firm.ru")["role"] == "user"


def test_change_role(admin_env):
    e = admin_env
    key = e.client.post("/admin/users", headers=e.auth(e.admin_key),
                        json={"login": "anna@firm.ru", "role": "accountant"}).json()["key"]["key"]
    e.client.patch("/admin/users/anna@firm.ru", headers=e.auth(e.admin_key), json={"role": "manager"})
    assert e.client.get("/me", headers=e.auth(key)).json()["role"] == "manager"


def test_admin_cannot_lock_himself_out(admin_env):
    e = admin_env
    for body in ({"active": False}, {"role": "accountant"}):
        r = e.client.patch("/admin/users/boss@firm.ru", headers=e.auth(e.admin_key), json=body)
        assert r.status_code == 400
    me = e.client.get("/me", headers=e.auth(e.admin_key)).json()
    r = e.client.delete(f"/admin/keys/{me['key_id']}", headers=e.auth(e.admin_key))
    assert r.status_code == 400


def test_new_key_and_revoke(admin_env):
    e = admin_env
    first = e.client.post("/admin/users", headers=e.auth(e.admin_key),
                          json={"login": "anna@firm.ru", "role": "accountant", "chat_account": False}).json()["key"]
    r = e.client.post("/admin/users/anna@firm.ru/keys", headers=e.auth(e.admin_key), json={"revoke_existing": True})
    assert r.status_code == 201 and r.json()["revoked"] == [first["key_id"]]
    assert e.client.get("/me", headers=e.auth(first["key"])).status_code == 401
    second = r.json()
    assert e.client.get("/me", headers=e.auth(second["key"])).status_code == 200
    assert e.client.delete(f"/admin/keys/{second['key_id']}", headers=e.auth(e.admin_key)).status_code == 200
    assert e.client.get("/me", headers=e.auth(second["key"])).status_code == 401
    assert e.client.delete(f"/admin/keys/{second['key_id']}", headers=e.auth(e.admin_key)).status_code == 404


def test_chat_password_reset(admin_env):
    e = admin_env
    first = e.client.post("/admin/users", headers=e.auth(e.admin_key),
                          json={"login": "anna@firm.ru", "role": "accountant"}).json()["chat"]["password"]
    r = e.client.post("/admin/users/anna@firm.ru/chat", headers=e.auth(e.admin_key))
    assert r.status_code == 200 and r.json()["created"] is False
    assert r.json()["password"] != first
    assert chat_user(e, "anna@firm.ru")["password"] == r.json()["password"]


def test_delegated_chat_request_works_for_new_employee(admin_env):
    """Сотрудник, заведённый в панели, сразу работает через веб-чат (делегирование)."""
    e = admin_env
    e.client.post("/admin/users", headers=e.auth(e.admin_key), json={"login": "anna@firm.ru", "role": "accountant"})
    webui_key = e.key("open-webui", role="webui")
    r = e.client.post("/v1/chat/completions",
                      headers={**e.auth(webui_key), "X-OpenWebUI-User-Email": "anna@firm.ru"},
                      json={"model": "assistant", "messages": [{"role": "user", "content": "Привет"}]})
    assert r.status_code == 200


def test_chat_unavailable_does_not_block_employee(env):
    """Без подключённого чата сотрудник всё равно создаётся, а причина видна."""
    admin = env.key("boss@firm.ru", role="admin")
    r = env.client.post("/admin/users", headers=env.auth(admin), json={"login": "anna@firm.ru", "role": "accountant"})
    assert r.status_code == 201
    assert r.json()["chat"]["created"] is False and "OPENWEBUI_URL" in r.json()["chat"]["error"]


def test_wrong_service_password_is_reported(tmp_path):
    owui, _ = fake_openwebui()
    chat = OpenWebUI("http://open-webui", SERVICE_EMAIL, "wrong", transport=httpx.ASGITransport(app=owui))

    async def go():
        with pytest.raises(Exception, match="OPENWEBUI_ADMIN"):
            await chat.create("a@firm.ru", "A")
        await chat.close()
    asyncio.run(go())


def test_admin_actions_are_audited_but_not_counted_as_requests(admin_env):
    e = admin_env
    e.client.post("/admin/users", headers=e.auth(e.admin_key), json={"login": "anna@firm.ru", "role": "accountant"})
    records = asyncio.run(fetch_records(e.db, limit=10))
    reasons = [r["reason"] for r in records if r["decision"] == "admin"]
    assert "user_add:anna@firm.ru" in reasons and any(x.startswith("key_issue:") for x in reasons)
    stats = e.client.get("/admin/stats", headers=e.auth(e.admin_key)).json()
    assert "admin" not in stats["decisions"]


def test_helpers():
    pw = generate_password()
    assert len(pw) == 14 and any(c.isdigit() for c in pw) and not set(pw) & set("0O1lI")
    assert display_name("anna.petrova@firm.ru") == "Anna Petrova"


def test_display_name_everywhere(admin_env):
    e = admin_env
    r = e.client.post("/admin/users", headers=e.auth(e.admin_key),
                      json={"login": "anna@firm.ru", "name": "  Анна\tПетрова ", "role": "accountant"})
    assert r.json()["name"] == "Анна Петрова"
    assert chat_user(e, "anna@firm.ru")["name"] == "Анна Петрова"
    key = r.json()["key"]["key"]
    assert e.client.get("/me", headers=e.auth(key)).json()["name"] == "Анна Петрова"
    e.client.patch("/admin/users/anna@firm.ru", headers=e.auth(e.admin_key), json={"name": "Анна Сергеевна Петрова"})
    listed = e.client.get("/admin/users", headers=e.auth(e.admin_key)).json()["users"]
    assert next(u for u in listed if u["login"] == "anna@firm.ru")["name"] == "Анна Сергеевна Петрова"
    # в журнал пишется логин, а не имя
    records = asyncio.run(fetch_records(e.db, limit=20))
    assert not any("Анна" in str(v) for r in records for v in r.values())


def test_my_history_shows_only_own_requests(admin_env):
    e = admin_env
    anna = e.client.post("/admin/users", headers=e.auth(e.admin_key),
                         json={"login": "anna@firm.ru", "role": "accountant", "chat_account": False}).json()["key"]["key"]
    ivan = e.key("ivan@firm.ru", role="manager")
    for key, text in ((anna, "СНИЛС 112-233-445 95"), (ivan, "Привет")):
        e.client.post("/v1/chat/completions", headers=e.auth(key),
                      json={"model": "assistant", "messages": [{"role": "user", "content": text}]})
    hist = e.client.get("/me/history", headers=e.auth(anna)).json()["records"]
    assert len(hist) == 1 and hist[0]["rule"] == "R5" and hist[0]["pii_types"] == "snils"
    assert "login" not in hist[0]
    assert e.client.get("/me/history").status_code == 401


def test_old_database_gets_new_column(tmp_path):
    import sqlite3
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as con:
        con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, login VARCHAR(64) UNIQUE, role VARCHAR(32),"
                    " active BOOLEAN, created_at DATETIME)")
        con.execute("INSERT INTO users (login, role, active) VALUES ('anna', 'accountant', 1)")
    db = Database(f"sqlite+aiosqlite:///{path.as_posix()}")
    asyncio.run(db.create_all())
    with sqlite3.connect(path) as con:
        cols = [r[1] for r in con.execute("PRAGMA table_info(users)")]
        assert "display_name" in cols
        assert con.execute("SELECT login FROM users").fetchone()[0] == "anna"
