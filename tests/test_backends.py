"""Тесты адаптеров бэкендов с подменой HTTP (respx), без реальной сети."""

import httpx
import pytest
import respx

from kleidi.backends import BackendError, BackendRequest
from kleidi.backends.gigachat import GigaChatBackend
from kleidi.backends.ollama import OllamaBackend
from kleidi.schemas import ChatMessage

REQ = BackendRequest([ChatMessage(role="user", content="Привет")])
COMPLETION = {
    "choices": [{"message": {"role": "assistant", "content": "Здравствуйте!"}}],
    "usage": {"prompt_tokens": 3, "completion_tokens": 2},
}
SSE_BODY = (
    'data: {"choices":[{"delta":{"content":"Здрав"}}]}\n\n'
    'data: {"choices":[{"delta":{"content":"ствуйте"}}]}\n\n'
    'data: {"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2}}\n\n'
    "data: [DONE]\n\n"
)


@respx.mock
async def test_ollama_complete():
    route = respx.post("http://127.0.0.1:11434/v1/chat/completions").mock(
        return_value=httpx.Response(200, json=COMPLETION))
    backend = OllamaBackend("local", "http://127.0.0.1:11434", "qwen2.5:1.5b")
    result = await backend.complete(REQ)
    assert result.content == "Здравствуйте!"
    assert result.prompt_tokens == 3
    assert route.calls[0].request.headers.get("Authorization") is None
    await backend.aclose()


@respx.mock
async def test_ollama_stream_parses_sse():
    respx.post("http://127.0.0.1:11434/v1/chat/completions").mock(
        return_value=httpx.Response(200, text=SSE_BODY))
    backend = OllamaBackend("local", "http://127.0.0.1:11434", "qwen2.5:1.5b")
    pieces = [p async for p in backend.stream(REQ)]
    assert "".join(p.delta for p in pieces) == "Здравствуйте"
    assert pieces[-1].completion_tokens == 2
    await backend.aclose()


@respx.mock
async def test_ollama_health_requires_model():
    respx.get("http://127.0.0.1:11434/api/tags").mock(
        return_value=httpx.Response(200, json={"models": [{"name": "qwen2.5:1.5b"}]}))
    assert await OllamaBackend("local", "http://127.0.0.1:11434", "qwen2.5:1.5b").health()
    assert not await OllamaBackend("local", "http://127.0.0.1:11434", "qwen2.5:3b").health()


@respx.mock
async def test_ollama_error_raises_backend_error():
    respx.post("http://127.0.0.1:11434/v1/chat/completions").mock(
        return_value=httpx.Response(500))
    backend = OllamaBackend("local", "http://127.0.0.1:11434", "qwen2.5:1.5b")
    with pytest.raises(BackendError):
        await backend.complete(REQ)


def _gigachat() -> GigaChatBackend:
    return GigaChatBackend(
        "cloud", base_url="https://api.giga.chat/v1", model="GigaChat",
        auth_key="dGVzdDp0ZXN0", scope="GIGACHAT_API_PERS",
        oauth_url="https://ngw.devices.sberbank.ru:9443/api/v2/oauth",
    )


@respx.mock
async def test_gigachat_token_is_requested_once_and_cached():
    oauth = respx.post("https://ngw.devices.sberbank.ru:9443/api/v2/oauth").mock(
        return_value=httpx.Response(200, json={"access_token": "tok-1",
                                               "expires_at": 9_999_999_999_000}))
    chat = respx.post("https://api.giga.chat/v1/chat/completions").mock(
        return_value=httpx.Response(200, json=COMPLETION))
    backend = _gigachat()
    await backend.complete(REQ)
    await backend.complete(REQ)
    assert oauth.call_count == 1
    token_req = oauth.calls[0].request
    assert token_req.headers["Authorization"] == "Basic dGVzdDp0ZXN0"
    assert "RqUID" in token_req.headers
    assert b"scope=GIGACHAT_API_PERS" in token_req.content
    assert chat.calls[0].request.headers["Authorization"] == "Bearer tok-1"
    await backend.aclose()


@respx.mock
async def test_gigachat_expired_token_is_refreshed():
    oauth = respx.post("https://ngw.devices.sberbank.ru:9443/api/v2/oauth").mock(
        side_effect=[
            httpx.Response(200, json={"access_token": "old", "expires_at": 1}),
            httpx.Response(200, json={"access_token": "new", "expires_at": 9_999_999_999}),
        ])
    chat = respx.post("https://api.giga.chat/v1/chat/completions").mock(
        return_value=httpx.Response(200, json=COMPLETION))
    backend = _gigachat()
    await backend.complete(REQ)
    await backend.complete(REQ)
    assert oauth.call_count == 2
    assert chat.calls[1].request.headers["Authorization"] == "Bearer new"


@respx.mock
async def test_gigachat_oauth_failure_is_backend_error():
    respx.post("https://ngw.devices.sberbank.ru:9443/api/v2/oauth").mock(
        return_value=httpx.Response(401))
    with pytest.raises(BackendError):
        await _gigachat().complete(REQ)


def test_mock_substitute_for_cloud_is_free(tmp_path):
    """Без ключа GigaChat облако заменяется тестовым бэкендом, и его ответы ничего не стоят."""
    import asyncio

    from kleidi.auth.rbac import Policies
    from kleidi.backends import build_backends
    from kleidi.config import GatewayConfig, Settings
    from kleidi.db import Database, User
    from kleidi.limits.usage import UsageService

    cfg = GatewayConfig.model_validate({"backends": {"cloud": {"type": "gigachat"}},
                                        "models": {"a": {"backend": "cloud"}}})
    backend = build_backends(cfg, Settings(_env_file=None, gigachat_auth_key=""))["cloud"]
    assert backend.billable is False

    async def go():
        db = Database(f"sqlite+aiosqlite:///{(tmp_path / 'u.db').as_posix()}")
        await db.create_all()
        async with db.session() as s:
            s.add(User(login="a", role="r"))
            await s.commit()
        usage = UsageService(db, Policies.model_validate({"roles": {"r": {}}, "tariffs": {"cloud": 1.0}}))
        return await usage.record(1, "cloud", 500, 500, billable=backend.billable)
    assert asyncio.run(go()) == 0.0
