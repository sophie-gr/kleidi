"""Делегирование: ключ веб-клиента (Open WebUI) действует от имени сотрудника."""

import asyncio

from kleidi.audit import fetch_records

HEADER = "X-OpenWebUI-User-Email"
MSG = [{"role": "user", "content": "Привет"}]


def ask(env, key, user=None, content="Привет", model="assistant"):
    headers = env.auth(key) | ({HEADER: user} if user is not None else {})
    return env.client.post("/v1/chat/completions", headers=headers,
                           json={"model": model, "messages": [{"role": "user", "content": content}]})


def last(env):
    return asyncio.run(fetch_records(env.db, limit=1))[0]


def test_frontend_key_acts_as_employee(env):
    env.add_user("anna@firm.ru", "accountant")
    key = env.key("open-webui", role="webui")
    r = ask(env, key, "Anna@Firm.ru", model="assistant-cloud")
    assert r.status_code == 200
    rec = last(env)
    assert rec["login"] == "anna@firm.ru" and rec["role"] == "accountant"
    assert rec["key_id"] == key[3:11]  # в журнале виден ключ веб-клиента


def test_employee_role_rules_apply(env):
    env.add_user("olga@firm.ru", "auditor")
    r = ask(env, env.key("open-webui", role="webui"), "olga@firm.ru")
    assert r.status_code == 403 and r.json()["error"]["code"] == "model_not_allowed"


def test_employee_pii_policy_applies(env):
    env.add_user("anna@firm.ru", "accountant")
    r = ask(env, env.key("open-webui", role="webui"), "anna@firm.ru", "СНИЛС 112-233-445 95",
            model="assistant-cloud")
    assert r.headers["x-kleidi-backend"] == "local"


def test_header_required(env):
    r = ask(env, env.key("open-webui", role="webui"))
    assert r.status_code == 403 and r.json()["error"]["code"] == "delegation_header_missing"
    assert last(env)["reason"] == "delegation_header_missing"


def test_unknown_or_disabled_user_rejected(env):
    key = env.key("open-webui", role="webui")
    assert ask(env, key, "nobody@firm.ru").json()["error"]["code"] == "delegated_user_unknown"
    env.add_user("gone@firm.ru", "accountant", active=False)
    assert ask(env, key, "gone@firm.ru").status_code == 403


def test_no_delegation_chains(env):
    env.add_user("other-webui", "webui")
    r = ask(env, env.key("open-webui", role="webui"), "other-webui")
    assert r.status_code == 403


def test_header_ignored_for_ordinary_keys(env):
    env.add_user("boss@firm.ru", "manager")
    ask(env, env.key("anna"), "boss@firm.ru")
    assert last(env)["login"] == "anna"  # обычный ключ не может представиться другим


def test_me_shows_delegated_user(env):
    env.add_user("anna@firm.ru", "accountant")
    key = env.key("open-webui", role="webui")
    me = env.client.get("/me", headers=env.auth(key) | {HEADER: "anna@firm.ru"}).json()
    assert me["login"] == "anna@firm.ru" and me["role"] == "accountant"


def test_ambiguous_login_rejected(env):
    env.add_user("anna@firm.ru", "accountant")
    env.add_user("Anna@firm.ru", "manager")  # в обход CLI, который такого не допускает
    r = ask(env, env.key("open-webui", role="webui"), "anna@firm.ru")
    assert r.status_code == 403
