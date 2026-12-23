"""Тесты аутентификации, авторизации и ограничения потребления (этап 2).

Соответствуют модели угроз (docs/ARCHITECTURE.md, разд. 12) и требованиям
главы 1: FR-01, FR-02, FR-04, FR-05, FR-06, FR-15.
"""

import asyncio
from datetime import timedelta

from sqlalchemy import select, update

from kleidi.auth.keys import parse_key, revoke_key
from kleidi.db import ApiKey, User, utcnow

MSG = [{"role": "user", "content": "Привет"}]


def chat(env, key, model="assistant-local"):
    return env.client.post("/v1/chat/completions", headers=env.auth(key),
                           json={"model": model, "messages": MSG})


# --- аутентификация (OWASP API2) ------------------------------------------------------

def test_request_without_key_is_rejected(env):
    resp = env.client.post("/v1/chat/completions", json={"model": "assistant-local", "messages": MSG})
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "invalid_api_key"


def test_models_require_key(env):
    assert env.client.get("/v1/models").status_code == 401


def test_wrong_secret_is_rejected(env):
    key = env.key("anna")
    forged = key[:-4] + ("AAAA" if not key.endswith("AAAA") else "BBBB")
    assert chat(env, forged).status_code == 401


def test_malformed_key_is_rejected(env):
    assert chat(env, "not-a-key").status_code == 401


def test_revoked_key_is_rejected(env):
    key = env.key("anna")
    assert chat(env, key).status_code == 200
    key_id, _ = parse_key(key)
    assert asyncio.run(revoke_key(env.db, key_id))
    assert chat(env, key).status_code == 401


def test_expired_key_is_rejected(env):
    key = env.key("anna", days=30)
    key_id, _ = parse_key(key)

    async def expire():
        async with env.db.session() as s:
            await s.execute(update(ApiKey).where(ApiKey.key_id == key_id)
                            .values(expires_at=utcnow() - timedelta(seconds=1)))
            await s.commit()
    asyncio.run(expire())
    assert chat(env, key).status_code == 401


def test_disabled_user_is_rejected(env):
    key = env.key("anna")

    async def disable():
        async with env.db.session() as s:
            await s.execute(update(User).where(User.login == "anna").values(active=False))
            await s.commit()
    asyncio.run(disable())
    assert chat(env, key).status_code == 401


def test_secret_is_not_stored_in_database(env):
    key = env.key("anna")
    key_id, secret = parse_key(key)

    async def stored():
        async with env.db.session() as s:
            return await s.scalar(select(ApiKey.secret_hmac).where(ApiKey.key_id == key_id))
    stored_value = asyncio.run(stored())
    assert secret not in stored_value and len(stored_value) == 64


def test_ip_is_locked_after_repeated_failures(env):
    good = env.key("anna")
    for _ in range(3):  # max_failed_auth = 3 в тестовых политиках
        assert chat(env, "kl_00000000_" + "x" * 32).status_code == 401
    resp = chat(env, good)  # даже верный ключ — IP заблокирован
    assert resp.status_code == 429
    assert resp.json()["error"]["code"] == "too_many_failed_attempts"


# --- авторизация (OWASP API5, принцип наименьших привилегий) -------------------------------

def test_auditor_cannot_use_models(env):
    key = env.key("olga", role="auditor")
    assert chat(env, key).status_code == 403
    assert env.client.get("/v1/models", headers=env.auth(key)).json()["data"] == []


def test_service_role_only_local_model(env):
    key = env.key("onec", role="service")
    assert chat(env, key, "assistant-local").status_code == 200
    resp = chat(env, key, "assistant-cloud")
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "model_not_allowed"
    ids = [m["id"] for m in env.client.get("/v1/models", headers=env.auth(key)).json()["data"]]
    assert ids == ["assistant-local"]


def test_unknown_role_has_no_access(env):
    env.add_user("ghost", "no_such_role")
    key = env.key("ghost")
    assert chat(env, key).status_code == 403


# --- ограничение потребления (OWASP LLM10, API4) -------------------------------------------

def test_rate_limit(env):
    key = env.key("rita", role="limited")  # rpm = 2
    assert chat(env, key).status_code == 200
    assert chat(env, key).status_code == 200
    resp = chat(env, key)
    assert resp.status_code == 429
    assert resp.json()["error"]["code"] == "rate_limited"


def test_daily_token_quota(env):
    key = env.key("tim", role="tiny")  # tokens_per_day = 5
    assert chat(env, key).status_code == 200  # первый запрос исчерпывает квоту
    resp = chat(env, key)
    assert resp.status_code == 429
    assert resp.json()["error"]["code"] == "quota_exceeded"


def test_request_too_large(env):
    big = [{"role": "user", "content": "слово " * 2000}]  # ≈ 3000 токенов > 1000
    resp = env.client.post("/v1/chat/completions", headers=env.auth(env.key("anna")),
                           json={"model": "assistant-local", "messages": big})
    assert resp.status_code == 413


def test_max_tokens_is_capped_by_role_limit(env):
    resp = env.client.post("/v1/chat/completions", headers=env.auth(env.key("anna")),
                           json={"model": "assistant-local", "messages": MSG, "max_tokens": 99999})
    assert resp.status_code == 200
    assert env.backends["local"].last_request.max_tokens == 500


def test_exhausted_cloud_budget_routes_to_local(env):
    key = env.key("boris", role="broke")  # облачный бюджет = 0
    resp = chat(env, key, "assistant-cloud")
    assert resp.status_code == 200
    assert resp.headers["X-Kleidi-Backend"] == "local"
    assert resp.headers["X-Kleidi-Route"] == "cloud_budget_exceeded"


def test_cloud_usage_is_counted_and_local_is_free(env):
    from kleidi.auth.rbac import Policies
    from kleidi.limits.usage import UsageService
    from tests.conftest import TEST_POLICIES

    key = env.key("anna")
    chat(env, key, "assistant-local")
    service = UsageService(env.db, Policies.model_validate(TEST_POLICIES))

    async def user_id():
        async with env.db.session() as s:
            return await s.scalar(select(User.id).where(User.login == "anna"))
    uid = asyncio.run(user_id())
    assert asyncio.run(service.cloud_spend_month(uid)) == 0  # локальная модель бесплатна
    chat(env, key, "assistant-cloud")
    assert asyncio.run(service.cloud_spend_month(uid)) > 0
    assert asyncio.run(service.tokens_today(uid)) > 0
