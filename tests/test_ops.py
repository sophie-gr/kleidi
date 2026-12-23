"""Тесты эксплуатационных команд: HTTPS-сертификат и проверка бэкендов."""

import ipaddress

import httpx
import pytest
import respx
from cryptography import x509
from typer.testing import CliRunner

from kleidi import cli
from kleidi.__main__ import uvicorn_options
from kleidi.config import Settings
from kleidi.tls import generate_self_signed

runner = CliRunner()


# --- HTTPS ----------------------------------------------------------------------------------

def test_generate_self_signed_has_names_and_ips(tmp_path):
    cert = generate_self_signed(tmp_path / "c.crt", tmp_path / "c.key",
                                ["kleidi.local", "192.168.1.10"], days=30)
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "kleidi.local" in san.get_values_for_type(x509.DNSName)
    assert ipaddress.ip_address("192.168.1.10") in san.get_values_for_type(x509.IPAddress)
    assert b"PRIVATE KEY" in (tmp_path / "c.key").read_bytes()
    loaded = x509.load_pem_x509_certificate((tmp_path / "c.crt").read_bytes())
    assert loaded.serial_number == cert.serial_number


def test_cert_command_enables_https_in_env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "PROJECT_ROOT", tmp_path)
    (tmp_path / ".env").write_text("KLEIDI_PORT=8000\nKLEIDI_SSL_CERTFILE=\n", encoding="utf-8")
    result = runner.invoke(cli.app, ["cert", "--host", "kleidi.local", "--out", str(tmp_path / "certs")])
    assert result.exit_code == 0, result.output
    env = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "KLEIDI_SSL_CERTFILE=" + (tmp_path / "certs" / "kleidi.crt").as_posix() in env
    assert "KLEIDI_SSL_KEYFILE=" + (tmp_path / "certs" / "kleidi.key").as_posix() in env
    assert env.count("KLEIDI_SSL_CERTFILE=") == 1  # строка заменена, а не добавлена второй


def test_uvicorn_options_http_and_https():
    plain = uvicorn_options(Settings(_env_file=None))
    assert "ssl_certfile" not in plain
    tls = uvicorn_options(Settings(_env_file=None, kleidi_ssl_certfile="a.crt",
                                   kleidi_ssl_keyfile="a.key"))
    assert tls["ssl_certfile"] == "a.crt" and tls["ssl_keyfile"] == "a.key"
    with pytest.raises(SystemExit):
        uvicorn_options(Settings(_env_file=None, kleidi_ssl_certfile="a.crt"))


# --- kleidi check ---------------------------------------------------------------------------

def _config(tmp_path, backends: str) -> str:
    path = tmp_path / "gw.yaml"
    path.write_text(f"backends:\n{backends}\nmodels:\n  assistant:\n    default_backend: cloud\n",
                    encoding="utf-8")
    return str(path)


@pytest.fixture
def check_env(tmp_path, monkeypatch):
    monkeypatch.setenv("GIGACHAT_AUTH_KEY", "")
    monkeypatch.setenv("KLEIDI_OLLAMA_URL", "")
    return tmp_path


def test_check_mock_backends_ok(check_env, monkeypatch):
    monkeypatch.setenv("KLEIDI_CONFIG", _config(check_env,
        "  local:\n    type: mock\n  cloud:\n    type: gigachat\n    model: GigaChat"))
    result = runner.invoke(cli.app, ["check"])
    assert result.exit_code == 0, result.output
    assert "GIGACHAT_AUTH_KEY в .env не задан" in result.output
    assert "Все бэкенды отвечают" in result.output


def test_check_reports_unreachable_ollama(check_env, monkeypatch):
    monkeypatch.setenv("KLEIDI_CONFIG", _config(check_env,
        "  local:\n    type: ollama\n    base_url: http://127.0.0.1:9\n    model: qwen2.5:1.5b"))
    result = runner.invoke(cli.app, ["check", "--timeout", "10"])
    assert result.exit_code == 1
    assert "ollama serve" in result.output


@respx.mock
def test_check_explains_rejected_gigachat_key(check_env, monkeypatch):
    monkeypatch.setenv("GIGACHAT_AUTH_KEY", "bad-key")
    monkeypatch.setenv("KLEIDI_CONFIG", _config(check_env,
        "  cloud:\n    type: gigachat\n    model: GigaChat"))
    respx.post(Settings().gigachat_oauth_url).mock(return_value=httpx.Response(401))
    result = runner.invoke(cli.app, ["check"])
    assert result.exit_code == 1
    assert "GIGACHAT_AUTH_KEY" in result.output and "не принят" in result.output


@respx.mock
def test_check_real_gigachat_flow(check_env, monkeypatch):
    monkeypatch.setenv("GIGACHAT_AUTH_KEY", "good-key")
    monkeypatch.setenv("KLEIDI_CONFIG", _config(check_env,
        "  cloud:\n    type: gigachat\n    model: GigaChat"))
    s = Settings()
    oauth = respx.post(s.gigachat_oauth_url).mock(return_value=httpx.Response(
        200, json={"access_token": "tok", "expires_at": 4102444800000}))
    chat = respx.post(f"{s.gigachat_base_url}/chat/completions").mock(return_value=httpx.Response(
        200, json={"choices": [{"message": {"role": "assistant", "content": "Да"}}],
                   "usage": {"prompt_tokens": 12, "completion_tokens": 1}}))
    result = runner.invoke(cli.app, ["check"])
    assert result.exit_code == 0, result.output
    assert oauth.calls[0].request.headers["Authorization"] == "Basic good-key"
    assert chat.calls[0].request.headers["Authorization"] == "Bearer tok"
    assert "«Да»" in result.output


# --- сертификат НУЦ Минцифры для GigaChat -------------------------------------------------

def _ca_file(tmp_path, der: bool):
    from cryptography.hazmat.primitives.serialization import Encoding
    cert = generate_self_signed(tmp_path / "ca.crt", tmp_path / "ca.key", ["test-root"])
    path = tmp_path / ("root.cer" if der else "root.pem")
    path.write_bytes(cert.public_bytes(Encoding.DER if der else Encoding.PEM))
    return path


@pytest.mark.parametrize("der", [False, True])
def test_extra_ca_is_added_to_standard_roots(tmp_path, der):
    import ssl

    import certifi

    from kleidi.backends.trust import ssl_context_with
    standard = ssl.create_default_context(cafile=certifi.where()).cert_store_stats()["x509_ca"]
    ctx = ssl_context_with(_ca_file(tmp_path, der))
    assert ctx.cert_store_stats()["x509_ca"] + ctx.cert_store_stats()["x509"] > standard
    assert ctx.verify_mode == ssl.CERT_REQUIRED


def test_check_reports_missing_ca_file(check_env, monkeypatch):
    monkeypatch.setenv("GIGACHAT_AUTH_KEY", "k")
    monkeypatch.setenv("GIGACHAT_CA_BUNDLE", str(check_env / "nope.cer"))
    monkeypatch.setenv("KLEIDI_CONFIG", _config(check_env,
        "  cloud:\n    type: gigachat\n    model: GigaChat"))
    result = runner.invoke(cli.app, ["check"])
    assert result.exit_code == 1 and "не найден" in result.output


@respx.mock
def test_check_lists_models_when_model_missing(check_env, monkeypatch):
    monkeypatch.setenv("GIGACHAT_AUTH_KEY", "good-key")
    monkeypatch.setenv("KLEIDI_CONFIG", _config(check_env,
        "  cloud:\n    type: gigachat\n    model: GigaChat"))
    s = Settings()
    respx.post(s.gigachat_oauth_url).mock(return_value=httpx.Response(
        200, json={"access_token": "tok", "expires_at": 4102444800000}))
    respx.post(f"{s.gigachat_base_url}/chat/completions").mock(return_value=httpx.Response(404))
    respx.get(f"{s.gigachat_base_url}/models").mock(return_value=httpx.Response(
        200, json={"data": [{"id": "GigaChat-2"}, {"id": "GigaChat-2-Max"}]}))
    result = runner.invoke(cli.app, ["check"])
    assert result.exit_code == 1
    assert "GigaChat-2, GigaChat-2-Max" in result.output and "'GigaChat'" in result.output
