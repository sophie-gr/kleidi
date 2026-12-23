"""Тесты консольных команд администратора."""

import re

import pytest
from typer.testing import CliRunner

from kleidi import cli

runner = CliRunner()


@pytest.fixture
def cli_env(tmp_path, monkeypatch):
    monkeypatch.setenv("KLEIDI_DB_URL", f"sqlite+aiosqlite:///{(tmp_path / 'cli.db').as_posix()}")
    monkeypatch.setenv("KLEIDI_KEY_PEPPER", "cli-pepper")
    return tmp_path


def test_ensure_env_pepper_creates_and_keeps(tmp_path):
    env, example = tmp_path / ".env", tmp_path / ".env.example"
    example.write_text("KLEIDI_PORT=8000\nKLEIDI_KEY_PEPPER=\n", encoding="utf-8")
    assert cli.ensure_env_pepper(env, example) is True
    first = env.read_text(encoding="utf-8")
    assert re.search(r"KLEIDI_KEY_PEPPER=[0-9a-f]{64}", first)
    assert cli.ensure_env_pepper(env, example) is False  # повторно не перезаписывается
    assert env.read_text(encoding="utf-8") == first


def test_ensure_env_pepper_appends_to_old_env(tmp_path):
    env = tmp_path / ".env"
    env.write_text("KLEIDI_PORT=8000\n", encoding="utf-8")  # .env без строки KLEIDI_KEY_PEPPER
    assert cli.ensure_env_pepper(env, tmp_path / "missing") is True
    assert "KLEIDI_KEY_PEPPER=" in env.read_text(encoding="utf-8")


def test_user_and_key_lifecycle(cli_env):
    result = runner.invoke(cli.app, ["user", "add", "anna", "--role", "accountant"])
    assert result.exit_code == 0, result.output
    assert runner.invoke(cli.app, ["user", "add", "anna", "--role", "accountant"]).exit_code == 1
    assert runner.invoke(cli.app, ["user", "add", "bob", "--role", "superuser"]).exit_code == 1

    issued = runner.invoke(cli.app, ["key", "issue", "anna", "--days", "30"])
    assert issued.exit_code == 0, issued.output
    key = re.search(r"kl_[0-9a-f]{8}_\S+", issued.output).group(0)
    key_id = key[3:11]

    listing = runner.invoke(cli.app, ["key", "list"]).output
    assert key_id in listing and "действует" in listing
    assert key[12:] not in listing  # секрет не выводится в списке

    rotated = runner.invoke(cli.app, ["key", "rotate", key_id])
    assert rotated.exit_code == 0, rotated.output
    assert "отозван" in runner.invoke(cli.app, ["key", "list", "--login", "anna"]).output

    assert runner.invoke(cli.app, ["key", "revoke", key_id]).exit_code == 1  # уже отозван
    assert runner.invoke(cli.app, ["user", "disable", "anna"]).exit_code == 0
    assert "отключён" in runner.invoke(cli.app, ["user", "list"]).output
    assert "anna" in runner.invoke(cli.app, ["usage"]).output


def test_issue_key_requires_pepper(cli_env, monkeypatch):
    monkeypatch.setenv("KLEIDI_KEY_PEPPER", "")
    runner.invoke(cli.app, ["user", "add", "anna", "--role", "accountant"])
    assert runner.invoke(cli.app, ["key", "issue", "anna"]).exit_code == 1


def test_user_add_rejects_case_duplicate(cli_env):
    assert runner.invoke(cli.app, ["user", "add", "anna@firm.ru", "--role", "accountant"]).exit_code == 0
    assert runner.invoke(cli.app, ["user", "add", "Anna@Firm.ru", "--role", "manager"]).exit_code == 1


def test_user_enable_and_role(cli_env):
    runner.invoke(cli.app, ["user", "add", "anna@firm.ru", "--role", "accountant"])
    assert runner.invoke(cli.app, ["user", "disable", "Anna@firm.ru"]).exit_code == 0
    out = runner.invoke(cli.app, ["user", "enable", "anna@firm.ru"]).output
    assert "активен" in out
    out = runner.invoke(cli.app, ["user", "role", "anna@firm.ru", "manager"]).output
    assert "роль manager" in out
    assert runner.invoke(cli.app, ["user", "role", "anna@firm.ru", "god"]).exit_code == 1
    assert runner.invoke(cli.app, ["user", "add", "<b>", "--role", "accountant"]).exit_code == 1


def test_user_chat_requires_configuration(cli_env, monkeypatch):
    monkeypatch.setenv("OPENWEBUI_URL", "")
    runner.invoke(cli.app, ["user", "add", "anna@firm.ru", "--role", "accountant"])
    result = runner.invoke(cli.app, ["user", "chat", "anna@firm.ru"])
    assert result.exit_code == 1 and "OPENWEBUI_URL" in result.output


def test_bootstrap_is_idempotent(cli_env):
    first = runner.invoke(cli.app, ["bootstrap", "--admin", "boss@firm.ru"])
    assert first.exit_code == 0, first.output
    lines = dict(line.split("=", 1) for line in first.stdout.splitlines() if "=" in line)
    assert lines["KLEIDI_WEBUI_KEY"].startswith("kl_") and lines["ADMIN_KEY"].startswith("kl_")
    again = runner.invoke(cli.app, ["bootstrap", "--admin", "boss@firm.ru"])
    lines = dict(line.split("=", 1) for line in again.stdout.splitlines() if "=" in line)
    assert lines == {"KLEIDI_WEBUI_KEY": "", "ADMIN_KEY": ""}
    users = runner.invoke(cli.app, ["user", "list"]).output
    assert "open-webui" in users and "boss@firm.ru" in users and "admin" in users


def test_backup_and_restore(cli_env, tmp_path):
    runner.invoke(cli.app, ["user", "add", "anna", "--role", "accountant"])
    out = tmp_path / "copies"
    result = runner.invoke(cli.app, ["backup", "--output", str(out), "--keep", "2"])
    assert result.exit_code == 0, result.output
    copies = sorted(out.glob("kleidi-*.db"))
    assert len(copies) == 1
    runner.invoke(cli.app, ["user", "add", "bob", "--role", "accountant"])
    assert runner.invoke(cli.app, ["restore", str(copies[0])]).exit_code == 1  # без --yes
    restored = runner.invoke(cli.app, ["restore", str(copies[0]), "--yes"])
    assert restored.exit_code == 0 and "цепочка не нарушена" in restored.output
    users = runner.invoke(cli.app, ["user", "list"]).output
    assert "anna" in users and "bob" not in users
    junk = tmp_path / "junk.db"
    junk.write_text("not a db")
    assert runner.invoke(cli.app, ["restore", str(junk), "--yes"]).exit_code == 1


def test_user_name(cli_env):
    runner.invoke(cli.app, ["user", "add", "anna@firm.ru", "--role", "accountant", "--name", "Анна Петрова"])
    assert "Анна Петрова" in runner.invoke(cli.app, ["user", "list"]).output
    runner.invoke(cli.app, ["user", "name", "anna@firm.ru", "Анна С. Петрова"])
    assert "Анна С. Петрова" in runner.invoke(cli.app, ["user", "list"]).output


def test_local_model_override(cli_env, monkeypatch):
    monkeypatch.setenv("KLEIDI_OLLAMA_MODEL", "hf.co/ai-sage/GigaChat3.1-10B-A1.8B-GGUF:Q4_K_M")
    assert runner.invoke(cli.app, ["local-models"]).stdout.strip() == "hf.co/ai-sage/GigaChat3.1-10B-A1.8B-GGUF:Q4_K_M"
