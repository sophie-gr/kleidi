"""Тесты правил маршрутизации R1–R11 и инварианта безопасности ПДн."""

import random

import pytest

from kleidi.auth.rbac import Policies
from kleidi.backends.mock import MockBackend
from kleidi.config import GatewayConfig
from kleidi.pii import analyze
from kleidi.routing import Action, RouteContext, Router
from tests.conftest import TEST_CONFIG, TEST_POLICIES
from tests.pii_factory import make_card, make_inn12, make_passport, make_snils

PLAIN = analyze(["Как учесть расходы на обучение?"])
WITH_PII = analyze(["СНИЛС 112-233-445 95"])
HIGH_RISK = analyze(["паспорт 4510 123456"])


def make_router(local_up=True, cloud_up=True, policies=None):
    backends = {"local": MockBackend("local", is_local=True), "cloud": MockBackend("cloud")}

    async def up_local():
        return local_up

    async def up_cloud():
        return cloud_up
    backends["local"].health = up_local
    backends["cloud"].health = up_cloud
    return Router(GatewayConfig.model_validate(TEST_CONFIG), backends,
                  Policies.model_validate(policies or TEST_POLICIES))


async def decide(router, role="accountant", model="assistant", pii=PLAIN, **kw):
    return await router.decide(RouteContext(role=role, model=model, pii=pii, **kw))


async def test_r1_model_not_allowed():
    d = await decide(make_router(), role="service", model="assistant-cloud")
    assert (d.action, d.rule) == (Action.DENY, "R1")
    assert (await decide(make_router(), model="gpt-4o")).rule == "R1"
    assert (await decide(make_router(), role="ghost")).rule == "R1"


async def test_r2_injection_block_and_flag():
    flag = await decide(make_router(), injection=True)
    assert flag.action is Action.CLOUD  # режим flag: запрос проходит, но помечается
    policies = {**TEST_POLICIES, "security": {**TEST_POLICIES["security"], "injection_mode": "block"}}
    block = await decide(make_router(policies=policies), injection=True)
    assert (block.action, block.rule, block.reason) == (Action.BLOCK, "R2", "injection_suspected")


async def test_r3_high_risk_goes_local_even_for_mask_role():
    d = await decide(make_router(), role="manager", pii=HIGH_RISK)
    assert (d.action, d.rule) == (Action.LOCAL, "R3")


async def test_r3_strict_role():
    d = await decide(make_router(), role="service", model="assistant-local", pii=WITH_PII)
    assert (d.action, d.rule) == (Action.LOCAL, "R3")


async def test_r4_mask_role_goes_to_cloud_masked():
    d = await decide(make_router(), role="manager", pii=WITH_PII)
    assert (d.action, d.rule, d.mask) == (Action.CLOUD, "R4", True)


async def test_r5_pii_goes_local_even_if_cloud_requested():
    d = await decide(make_router(), model="assistant-cloud", pii=WITH_PII)
    assert (d.action, d.rule, d.reason) == (Action.LOCAL, "R5", "pii_local")


async def test_r6_pii_blocked_when_local_down():
    for role, pii in [("accountant", WITH_PII), ("manager", HIGH_RISK)]:
        d = await decide(make_router(local_up=False), role=role, pii=pii)
        assert (d.action, d.rule) == (Action.BLOCK, "R6")


async def test_r6_masked_request_blocked_when_cloud_and_local_down():
    d = await decide(make_router(local_up=False, cloud_up=False), role="manager", pii=WITH_PII)
    assert (d.action, d.rule) == (Action.BLOCK, "R6")


async def test_r7_explicit_local():
    d = await decide(make_router(), model="assistant-local")
    assert (d.action, d.rule) == (Action.LOCAL, "R7")


async def test_r8_budget_exhausted():
    d = await decide(make_router(), model="assistant-cloud", cloud_budget_exhausted=True)
    assert (d.action, d.rule) == (Action.LOCAL, "R8")


async def test_r9_cloud_down():
    d = await decide(make_router(cloud_up=False))
    assert (d.action, d.rule) == (Action.LOCAL, "R9")


async def test_r10_explicit_cloud_and_long_request():
    assert (await decide(make_router(), model="assistant-cloud")).rule == "R10"
    long = await decide(make_router(), prompt_tokens=5000)
    assert (long.action, long.rule) == (Action.CLOUD, "R10")


async def test_r11_role_default():
    assert (await decide(make_router())).rule == "R11"
    d = await decide(make_router(), role="service", model="assistant-local")
    assert d.rule == "R7"  # у service доступна только локальная модель


GENERATORS = [make_inn12, make_snils, make_card, make_passport]


@pytest.mark.parametrize("seed", range(40))
async def test_invariant_pii_never_goes_to_cloud_unmasked(seed):
    """Инвариант: при любых условиях запрос с ПДн не уходит в облако в открытом виде."""
    rng = random.Random(seed)
    gen = rng.choice(GENERATORS)
    prefix = "паспорт " if gen is make_passport else "данные: "
    pii = analyze([prefix + gen(rng)])
    assert pii.found
    router = make_router(local_up=rng.random() > 0.3, cloud_up=rng.random() > 0.3)
    d = await decide(router, role=rng.choice(["accountant", "manager", "broke"]),
                     model=rng.choice(["assistant", "assistant-cloud", "assistant-local"]),
                     pii=pii, injection=rng.random() > 0.5,
                     prompt_tokens=rng.choice([10, 5000]),
                     cloud_budget_exhausted=rng.random() > 0.5)
    assert not (d.action is Action.CLOUD and not d.mask)


# --- проверка доступности бэкендов не задерживает запросы ---------------------------------

def test_slow_health_check_is_cut_short(monkeypatch):
    import asyncio
    import time

    import kleidi.routing as routing
    monkeypatch.setattr(routing, "HEALTH_TIMEOUT_S", 0.2)
    router = make_router()

    async def hang():
        await asyncio.sleep(5)
        return True
    router.local.health = hang

    async def go():
        started = time.perf_counter()
        ok = await router.is_healthy(router.local)
        return ok, time.perf_counter() - started
    ok, elapsed = asyncio.run(go())
    assert ok is False and elapsed < 1


def test_stale_state_returned_at_once_and_refreshed_in_background(monkeypatch):
    import asyncio
    import time

    import kleidi.routing as routing
    router = make_router()
    calls = []

    async def slow_up():
        calls.append(1)
        await asyncio.sleep(0.3)
        return True
    router.local.health = slow_up

    async def go():
        router._health[router.local.name] = (time.monotonic() - routing.HEALTH_TTL_S - 1, False)
        started = time.perf_counter()
        first = await router.is_healthy(router.local)        # устаревшее значение, без ожидания
        elapsed = time.perf_counter() - started
        await asyncio.sleep(0.5)                              # фоновая проверка завершилась
        second = await router.is_healthy(router.local)
        return first, elapsed, second
    first, elapsed, second = asyncio.run(go())
    assert first is False and elapsed < 0.1
    assert second is True and len(calls) == 1
