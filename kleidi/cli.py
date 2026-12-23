"""Консольные команды администратора шлюза Kleidi.

Запуск: python -m kleidi.cli <команда>  (или «kleidi <команда>» после pip install -e .)

  init                         подготовить .env (секрет для ключей) и базу данных
  user add ЛОГИН --role РОЛЬ [--name ИМЯ]  добавить пользователя
  user list                    список пользователей
  user disable ЛОГИН           отключить пользователя (все его ключи перестают работать)
  user enable ЛОГИН            снова включить пользователя
  user role ЛОГИН РОЛЬ         сменить роль
  user name ЛОГИН "ИМЯ"        имя для интерфейса («Анна Петрова»)
  user chat ЛОГИН              учётная запись в веб-чате: создать или выдать новый пароль
  key issue ЛОГИН [--days N]   выпустить ключ (показывается один раз)
  key list [--login ЛОГИН]     список ключей (без секретов)
  key revoke ID                отозвать ключ
  key rotate ID                отозвать ключ и выпустить новый тому же пользователю
  usage [--login ЛОГИН]        потребление за сегодня и расходы на облако за месяц
  audit tail [-n N]            последние записи журнала аудита
  audit verify                 проверить целостность журнала (хеш-цепочку)
  audit export --output ФАЙЛ   выгрузить журнал в CSV или JSON
  check                        проверить бэкенды: доступность и пробный запрос
  cert [--host ИМЯ]            создать самоподписанный сертификат и включить HTTPS
  backup [--output ПАПКА]      резервная копия базы (пользователи, ключи, журнал аудита)
  restore ФАЙЛ --yes           восстановить базу из резервной копии (шлюз остановлен)
  bootstrap --admin E-MAIL     первичная настройка для установщика: ключ веб-чата и администратор
  local-models                 модели Ollama из kleidi.yaml (для установщика)
  serve                        запустить шлюз
"""

from __future__ import annotations

import asyncio
import json
import secrets
import ssl
import time
from pathlib import Path

import typer
from sqlalchemy import func, select

from kleidi.audit import fetch_records, to_csv, verify_chain
from kleidi.auth.keys import issue_key, revoke_key
from kleidi.auth.rbac import load_policies
from kleidi.backends import BackendRequest, build_backends
from kleidi.backends.mock import MockBackend
from kleidi.config import PROJECT_ROOT, Settings, load_gateway_config
from kleidi.db import ApiKey, Database, User
from kleidi import users as user_service
from kleidi.integrations.openwebui import (ROLE_ADMIN, ROLE_PENDING, ROLE_USER, ChatAccountError,
                                           OpenWebUI, display_name)
from kleidi.limits.usage import UsageService
from kleidi.schemas import ChatMessage

app = typer.Typer(help="Администрирование шлюза Kleidi", no_args_is_help=True,
                  add_completion=False)
user_app = typer.Typer(help="Пользователи", no_args_is_help=True)
key_app = typer.Typer(help="API-ключи", no_args_is_help=True)
audit_app = typer.Typer(help="Журнал аудита", no_args_is_help=True)
app.add_typer(user_app, name="user")
app.add_typer(key_app, name="key")
app.add_typer(audit_app, name="audit")


def _settings() -> Settings:
    return Settings()


def _db(settings: Settings) -> Database:
    return Database(settings.kleidi_db_url)


def _require_pepper(settings: Settings) -> str:
    if not settings.kleidi_key_pepper:
        typer.secho("Не задан KLEIDI_KEY_PEPPER. Сначала выполните: python -m kleidi.cli init",
                    fg=typer.colors.RED)
        raise typer.Exit(1)
    return settings.kleidi_key_pepper


def _run(coro):
    return asyncio.run(coro)


# --- init ------------------------------------------------------------------------

def _ensure_env_file(env_path: Path, example_path: Path) -> None:
    if not env_path.exists():
        env_path.write_text(example_path.read_text(encoding="utf-8") if example_path.exists()
                            else "", encoding="utf-8")


def set_env_value(env_path: Path, example_path: Path, name: str, value: str,
                  overwrite: bool = True) -> bool:
    """Записать NAME=value в .env (создав его из примера). Возвращает True, если записано."""
    _ensure_env_file(env_path, example_path)
    lines = env_path.read_text(encoding="utf-8").splitlines()
    for i, line in enumerate(lines):
        if line.startswith(f"{name}="):
            if line.split("=", 1)[1].strip() and not overwrite:
                return False
            lines[i] = f"{name}={value}"
            break
    else:
        lines.append(f"{name}={value}")
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return True


def ensure_env_pepper(env_path: Path, example_path: Path) -> bool:
    """Создать .env из примера (если нет) и записать в него случайный pepper.

    Возвращает True, если pepper был создан сейчас.
    """
    return set_env_value(env_path, example_path, "KLEIDI_KEY_PEPPER",
                         secrets.token_hex(32), overwrite=False)


@app.command()
def init() -> None:
    """Подготовить шлюз к работе: секрет для ключей в .env и таблицы базы данных."""
    created = ensure_env_pepper(PROJECT_ROOT / ".env", PROJECT_ROOT / ".env.example")
    typer.echo("Секрет KLEIDI_KEY_PEPPER " + ("создан в .env" if created else "уже задан"))
    if created:
        typer.secho("Не меняйте и не теряйте его: без него выданные ключи перестанут работать.",
                    fg=typer.colors.YELLOW)
    _run(_db(_settings()).create_all())
    typer.echo("База данных готова.")


# --- пользователи --------------------------------------------------------------------

@user_app.command("add")
def user_add(login: str, role: str = typer.Option(..., help="Роль из policies.yaml"),
             name: str = typer.Option(None, help="Имя для интерфейса, например «Анна Петрова»")) -> None:
    """Добавить пользователя (логин — e-mail сотрудника или имя латиницей)."""
    settings = _settings()
    policies = load_policies(settings.kleidi_policies)

    async def go():
        db = _db(settings)
        await db.create_all()
        return await user_service.add_user(db, policies, login, role, name)

    try:
        user = _run(go())
    except user_service.UserError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1)
    typer.echo(f"Пользователь {user.login} добавлен с ролью {user.role}")


@user_app.command("list")
def user_list() -> None:
    """Список пользователей."""
    async def go():
        db = _db(_settings())
        await db.create_all()
        async with db.session() as session:
            return (await session.scalars(select(User).order_by(User.login))).all()

    users = _run(go())
    if not users:
        typer.echo("Пользователей нет")
    for u in users:
        typer.echo(f"{u.login:<24} {u.role:<12} {'активен' if u.active else 'отключён':<9} {u.display_name or ''}")


def _chat_client(settings: Settings) -> OpenWebUI | None:
    if not settings.openwebui_url:
        return None
    return OpenWebUI(settings.openwebui_url, settings.openwebui_admin_email,
                     settings.openwebui_admin_password)


def _set_user(login: str, *, role: str | None = None, active: bool | None = None,
              name: str | None = None) -> None:
    settings = _settings()
    policies = load_policies(settings.kleidi_policies)

    async def go():
        user = await user_service.update_user(_db(settings), policies, login, role=role,
                                              active=active, name=name)
        chat = _chat_client(settings)
        note = ""
        if chat is not None and user_service.is_email(user.login):
            target = ((ROLE_ADMIN if policies.role(user.role).can_manage_users else ROLE_USER)
                      if user.active and policies.chat_role(user.role) else ROLE_PENDING)
            try:
                if await chat.set_role(user.login, target):
                    note = f"; веб-чат: роль {target}"
            except ChatAccountError as exc:
                note = f"; веб-чат не обновлён: {exc}"
            finally:
                await chat.close()
        return user, note

    try:
        user, note = _run(go())
    except user_service.UserError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1)
    state = "активен" if user.active else "отключён"
    typer.echo(f"Пользователь {user.login}: роль {user.role}, {state}{note}")


@user_app.command("disable")
def user_disable(login: str) -> None:
    """Отключить пользователя: все его ключи и вход в веб-чат перестают действовать."""
    _set_user(login, active=False)


@user_app.command("enable")
def user_enable(login: str) -> None:
    """Снова включить пользователя."""
    _set_user(login, active=True)


@user_app.command("role")
def user_role(login: str, role: str) -> None:
    """Сменить роль пользователя."""
    _set_user(login, role=role)


@user_app.command("name")
def user_name(login: str, name: str) -> None:
    """Задать имя для интерфейса («Анна Петрова»); пустая строка — удалить."""
    _set_user(login, name=name)


@user_app.command("chat")
def user_chat(login: str,
              create_only: bool = typer.Option(False, "--create-only",
                                               help="Только создать; существующую не трогать")) -> None:
    """Учётная запись сотрудника в веб-чате: создать или выдать новый временный пароль."""
    settings = _settings()
    policies = load_policies(settings.kleidi_policies)
    chat = _chat_client(settings)
    if chat is None:
        typer.secho("Веб-чат не подключён: задайте OPENWEBUI_URL, OPENWEBUI_ADMIN_EMAIL и "
                    "OPENWEBUI_ADMIN_PASSWORD в .env", fg=typer.colors.RED)
        raise typer.Exit(1)

    async def go():
        try:
            user = await user_service.find_user(_db(settings), login)
            if user is None:
                raise user_service.UserError("user_not_found", f"Пользователь {login} не найден")
            if not user_service.is_email(user.login):
                raise user_service.UserError("invalid_login", "Для веб-чата логин должен быть e-mail")
            if await chat.find(user.login):
                if create_only:
                    return user.login, None, False
                return user.login, await chat.reset_password(user.login), False
            role = ROLE_ADMIN if (r := policies.role(user.role)) and r.can_manage_users else ROLE_USER
            return user.login, await chat.create(user.login, user.display_name or display_name(user.login), role), True
        finally:
            await chat.close()

    try:
        email, password, created = _run(go())
    except (user_service.UserError, ChatAccountError) as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1)
    if password is None:
        typer.echo(f"Учётная запись {email} в веб-чате уже есть (пароль не менялся)")
        return
    typer.echo(("Учётная запись в веб-чате создана" if created else "Новый пароль для веб-чата")
               + " (показывается один раз):")
    typer.secho(f"{email}  /  {password}", fg=typer.colors.GREEN, bold=True)


# --- ключи --------------------------------------------------------------------------

def _print_new_key(full_key: str) -> None:
    typer.echo("Ключ (показывается один раз, сохраните его):")
    typer.secho(full_key, fg=typer.colors.GREEN, bold=True)


@key_app.command("issue")
def key_issue(login: str,
              days: int = typer.Option(None, help="Срок действия в днях (по умолчанию бессрочно)")
              ) -> None:
    """Выпустить ключ пользователю."""
    settings = _settings()
    pepper = _require_pepper(settings)
    try:
        key_id, full = _run(issue_key(_db(settings), login, pepper, days))
    except ValueError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1)
    typer.echo(f"Выпущен ключ {key_id} для {login}")
    _print_new_key(full)


@key_app.command("list")
def key_list(login: str = typer.Option(None, help="Только ключи этого пользователя")) -> None:
    """Список ключей (идентификаторы и состояние, без секретов)."""
    async def go():
        db = _db(_settings())
        async with db.session() as session:
            query = select(ApiKey, User).join(User, ApiKey.user_id == User.id)
            if login:
                query = query.where(User.login == login)
            return (await session.execute(query.order_by(ApiKey.created_at))).all()

    rows = _run(go())
    if not rows:
        typer.echo("Ключей нет")
    for key, user in rows:
        state = "отозван" if key.revoked_at else "действует"
        expires = key.expires_at.date().isoformat() if key.expires_at else "бессрочно"
        used = key.last_used_at.strftime("%Y-%m-%d %H:%M") if key.last_used_at else "—"
        typer.echo(f"{key.key_id}  {user.login:<16} {state:<10} до: {expires:<10} "
                   f"последнее использование: {used}")


@key_app.command("revoke")
def key_revoke(key_id: str) -> None:
    """Отозвать ключ."""
    if not _run(revoke_key(_db(_settings()), key_id)):
        typer.secho(f"Ключ {key_id} не найден или уже отозван", fg=typer.colors.RED)
        raise typer.Exit(1)
    typer.echo(f"Ключ {key_id} отозван")


@key_app.command("rotate")
def key_rotate(key_id: str,
               days: int = typer.Option(None, help="Срок действия нового ключа в днях")) -> None:
    """Заменить ключ: отозвать старый и выпустить новый тому же пользователю."""
    settings = _settings()
    pepper = _require_pepper(settings)

    async def go():
        db = _db(settings)
        async with db.session() as session:
            row = (await session.execute(
                select(ApiKey, User).join(User, ApiKey.user_id == User.id)
                .where(ApiKey.key_id == key_id))).first()
        if row is None or row[0].revoked_at is not None:
            return None
        await revoke_key(db, key_id)
        return await issue_key(db, row[1].login, pepper, days)

    result = _run(go())
    if result is None:
        typer.secho(f"Ключ {key_id} не найден или уже отозван", fg=typer.colors.RED)
        raise typer.Exit(1)
    new_id, full = result
    typer.echo(f"Ключ {key_id} отозван, выпущен новый ключ {new_id}")
    _print_new_key(full)


# --- потребление ---------------------------------------------------------------------

@app.command()
def usage(login: str = typer.Option(None, help="Только этот пользователь")) -> None:
    """Потребление токенов за сегодня и расходы на облако за месяц."""
    settings = _settings()
    policies = load_policies(settings.kleidi_policies)

    async def go():
        db = _db(settings)
        service = UsageService(db, policies)
        async with db.session() as session:
            query = select(User).order_by(User.login)
            if login:
                query = query.where(User.login == login)
            users = (await session.scalars(query)).all()
        return [(u, await service.tokens_today(u.id), await service.cloud_spend_month(u.id))
                for u in users]

    for user, tokens, spend in _run(go()):
        limits = policies.limits(user.role)
        role = policies.role(user.role)
        budget = role.user_cloud_budget_rub_month if role else 0
        typer.echo(f"{user.login:<20} токенов сегодня: {tokens}/{limits.tokens_per_day}   "
                   f"облако за месяц: {spend:.2f}/{budget:.2f} ₽")


# --- журнал аудита -------------------------------------------------------------------

@audit_app.command("tail")
def audit_tail(n: int = typer.Option(20, "-n", help="Сколько последних записей")) -> None:
    """Последние записи журнала (новые снизу)."""
    records = _run(fetch_records(_db(_settings()), limit=n))
    if not records:
        typer.echo("Журнал пуст")
    for r in reversed(records):
        typer.echo(f"{r['ts'][:19]}  {r['status']}  {r['decision']:<12} {r['rule'] or '-':<4} "
                   f"{r['login'] or '-':<12} {r['model'] or '-':<16} {r['backend'] or '-':<6} "
                   f"ПДн: {r['pii_types'] or '-':<12} {r['reason'] or ''}")


@audit_app.command("verify")
def audit_verify() -> None:
    """Проверить, что записи журнала не изменялись (хеш-цепочка)."""
    check = _run(verify_chain(_db(_settings())))
    if check.ok:
        typer.secho(f"Журнал цел: проверено записей — {check.records}", fg=typer.colors.GREEN)
    else:
        typer.secho(f"Целостность нарушена в записи id={check.broken_at}", fg=typer.colors.RED)
        raise typer.Exit(1)


@audit_app.command("export")
def audit_export(
    output: Path = typer.Option(..., help="Файл для выгрузки (.csv или .json)"),
    limit: int = typer.Option(100000, help="Максимум записей"),
    login: str = typer.Option(None, help="Только этот пользователь"),
) -> None:
    """Выгрузить журнал (например, для анализа или передачи в SIEM)."""
    records = list(reversed(_run(fetch_records(_db(_settings()), limit=limit, login=login))))
    if output.suffix.lower() == ".json":
        output.write_text(json.dumps(records, ensure_ascii=False, indent=2), encoding="utf-8")
    else:
        output.write_text(to_csv(records), encoding="utf-8-sig")  # BOM — для Excel
    typer.echo(f"Выгружено записей: {len(records)} → {output}")


# --- проверка бэкендов ---------------------------------------------------------------

PROBE = "Ответь одним словом: ты на связи?"


def _diagnose(exc: BaseException, is_local: bool = True) -> str:
    """Подсказка по типичным ошибкам подключения."""
    chain, cur = [], exc
    while cur is not None:
        chain.append(cur)
        cur = cur.__cause__ or cur.__context__
    text = " ".join(f"{type(e).__name__}: {e}" for e in chain)
    status = next((getattr(getattr(e, "response", None), "status_code", None)
                   for e in chain if getattr(e, "response", None) is not None), None)
    if "CERTIFICATE_VERIFY_FAILED" in text or "certificate verify failed" in text:
        return ("Система не доверяет сертификату сервера. Для GigaChat скачайте корневой "
                "сертификат НУЦ Минцифры «Russian Trusted Root CA» (gosuslugi.ru/crt, файл "
                ".cer или .crt — подходит любой) и укажите путь к нему в .env: "
                "GIGACHAT_CA_BUNDLE=C:/certs/russian_trusted_root_ca.cer")
    if "oauth" in text and status in (400, 401, 403):
        return ("Ключ авторизации GigaChat не принят: проверьте GIGACHAT_AUTH_KEY "
                "(строка «Authorization key» из личного кабинета, без слова Basic) "
                "и GIGACHAT_SCOPE (для физлица — GIGACHAT_API_PERS).")
    if status == 402:
        return "Закончился пакет токенов GigaChat: проверьте баланс в личном кабинете."
    if status == 404:
        return ("Сервер ответил 404: модель с таким именем не найдена (для Ollama — "
                "ollama pull) или неверен адрес API.")
    if "ConnectError" in text or "ConnectTimeout" in text or "RemoteProtocolError" in text:
        if is_local:
            return "Сервер недоступен: для Ollama проверьте, что она запущена (ollama serve)."
        return ("Нет соединения с облачным сервером или он оборвал соединение: проверьте "
                "интернет, VPN/прокси и имя модели. Подробности: " + text[:200])
    if "Timeout" in text:
        return "Нет ответа за отведённое время: модель загружается или сервер перегружен."
    return text


async def _show_models(backend) -> None:
    """При ошибке — показать модели, которые сервер реально предлагает по этому ключу."""
    lister = getattr(backend, "list_models", None)
    if lister is None:
        return
    try:
        names = await lister()
    except Exception:  # noqa: BLE001 — список моделей лишь подсказка
        return
    current = getattr(backend, "model", "")
    typer.echo(f"  в kleidi.yaml указана модель: {current!r}")
    typer.echo("  доступные модели: " + (", ".join(names) if names else "(список пуст)"))
    if names and current not in names:
        typer.secho("  укажите одну из них в kleidi.yaml → backends → model", fg=typer.colors.YELLOW)


@app.command()
def check(timeout: float = typer.Option(120.0, help="Предельное время ответа модели, с")) -> None:
    """Проверить бэкенды из kleidi.yaml: доступность и пробный запрос к каждой модели.

    Пробные запросы не проходят через шлюз и не записываются в журнал,
    но облачная модель расходует несколько десятков токенов.
    """
    settings = _settings()
    config = load_gateway_config(settings.kleidi_config)
    try:
        backends = build_backends(config, settings)
    except (OSError, ValueError, ssl.SSLError) as exc:
        typer.secho(f"Ошибка настройки: {exc}", fg=typer.colors.RED)
        raise typer.Exit(1) from exc

    async def probe(name, backend) -> bool:
        place = "локальный" if backend.is_local else "облачный"
        typer.secho(f"\n[{name}] {place} бэкенд, {type(backend).__name__}", bold=True)
        if isinstance(backend, MockBackend):
            typer.secho("  тестовая модель вместо настоящей"
                        + ("" if backend.is_local else
                           " — GIGACHAT_AUTH_KEY в .env не задан"), fg=typer.colors.YELLOW)
        try:
            started = time.perf_counter()
            resp = await asyncio.wait_for(backend.complete(BackendRequest(
                messages=[ChatMessage(role="user", content=PROBE)], max_tokens=20)), timeout)
            elapsed = time.perf_counter() - started
        except Exception as exc:  # noqa: BLE001 — показываем любую причину
            typer.secho(f"  ОШИБКА: {_diagnose(exc, backend.is_local)}", fg=typer.colors.RED)
            await _show_models(backend)
            return False
        finally:
            await backend.aclose()
        answer = " ".join(resp.content.split())[:80]
        typer.secho(f"  ответ за {elapsed:.1f} с: «{answer}»", fg=typer.colors.GREEN)
        typer.echo(f"  токены: запрос {resp.prompt_tokens}, ответ {resp.completion_tokens}")
        return True

    async def go() -> bool:
        results = [await probe(name, b) for name, b in backends.items()]
        return all(results)

    ok = _run(go())
    typer.echo("")
    if ok:
        typer.secho("Все бэкенды отвечают.", fg=typer.colors.GREEN)
    else:
        typer.secho("Есть недоступные бэкенды. Шлюз будет работать, но запросы к ним "
                    "получат отказ или будут перенаправлены (правила R6, R9).",
                    fg=typer.colors.YELLOW)
        raise typer.Exit(1)


# --- HTTPS ---------------------------------------------------------------------------

@app.command()
def cert(
    host: list[str] = typer.Option(None, "--host", help="Имя или IP сервера (можно несколько)"),
    days: int = typer.Option(825, help="Срок действия, дней"),
    out: Path = typer.Option(PROJECT_ROOT / "certs", help="Папка для сертификата и ключа"),
    no_env: bool = typer.Option(False, "--no-env", help="Не включать HTTPS в .env"),
) -> None:
    """Создать самоподписанный сертификат и включить HTTPS в .env.

    Пример для сервера в локальной сети: kleidi cert --host kleidi.local --host 192.168.1.10
    """
    from kleidi.tls import generate_self_signed

    hosts = list(dict.fromkeys([*(host or []), "localhost", "127.0.0.1"]))
    cert_path, key_path = out / "kleidi.crt", out / "kleidi.key"
    generate_self_signed(cert_path, key_path, hosts, days)
    typer.echo(f"Сертификат: {cert_path}\nЗакрытый ключ: {key_path}  (не передавайте его никому)")
    typer.echo("Имена в сертификате: " + ", ".join(hosts))
    if not no_env:
        env, example = PROJECT_ROOT / ".env", PROJECT_ROOT / ".env.example"
        set_env_value(env, example, "KLEIDI_SSL_CERTFILE", cert_path.as_posix())
        set_env_value(env, example, "KLEIDI_SSL_KEYFILE", key_path.as_posix())
        typer.echo("HTTPS включён в .env. После перезапуска шлюз доступен по https://.")
    typer.secho("Чтобы браузер не предупреждал о сертификате, добавьте kleidi.crt в доверенные "
                "корневые сертификаты на компьютерах сотрудников (см. README).",
                fg=typer.colors.YELLOW)


# --- резервная копия ----------------------------------------------------------------

def _db_path(settings: Settings) -> Path:
    url = settings.kleidi_db_url
    if not url.startswith("sqlite") or ":///" not in url:
        typer.secho("Резервное копирование поддерживается только для SQLite", fg=typer.colors.RED)
        raise typer.Exit(1)
    return Path(url.split(":///", 1)[1])


def sqlite_copy(src: Path, dst: Path) -> None:
    """Согласованная копия базы средствами SQLite (работает и при запущенном шлюзе)."""
    import sqlite3

    dst.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(src) as source, sqlite3.connect(dst) as target:
        source.backup(target)


@app.command()
def backup(output: Path = typer.Option(None, help="Папка для копий (по умолчанию backups/ рядом с базой)"),
           keep: int = typer.Option(30, help="Сколько последних копий хранить")) -> None:
    """Резервная копия базы: пользователи, хеши ключей, расход и журнал аудита.

    Можно выполнять при работающем шлюзе. Секрет KLEIDI_KEY_PEPPER в копию не входит —
    храните .env отдельно: без него восстановленные ключи не будут работать.
    """
    db_file = _db_path(_settings())
    if not db_file.exists():
        typer.secho(f"База {db_file} не найдена", fg=typer.colors.RED)
        raise typer.Exit(1)
    folder = output or db_file.parent / "backups"
    target = folder / f"kleidi-{time.strftime('%Y%m%d-%H%M%S')}.db"
    sqlite_copy(db_file, target)
    copies = sorted(folder.glob("kleidi-*.db"))
    for old in copies[:-keep] if keep > 0 else []:
        old.unlink()
    typer.echo(f"Резервная копия: {target} ({target.stat().st_size // 1024} КБ); "
               f"хранится копий: {min(len(copies), keep) if keep > 0 else len(copies)}")


@app.command()
def restore(file: Path, yes: bool = typer.Option(False, "--yes", help="Подтвердить замену базы")) -> None:
    """Восстановить базу из резервной копии. Шлюз должен быть остановлен.

    Текущая база перед заменой сохраняется в backups/before-restore-*.db.
    """
    import sqlite3

    db_file = _db_path(_settings())
    if not file.exists():
        typer.secho(f"Файл {file} не найден", fg=typer.colors.RED)
        raise typer.Exit(1)
    try:
        with sqlite3.connect(f"file:{file}?mode=ro", uri=True) as con:
            tables = {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
    except sqlite3.DatabaseError:
        tables = set()
    if not {"users", "api_keys", "audit_log"} <= tables:
        typer.secho(f"{file} не похож на резервную копию Kleidi", fg=typer.colors.RED)
        raise typer.Exit(1)
    if not yes:
        typer.secho("Текущая база будет заменена. Остановите шлюз и повторите команду с --yes",
                    fg=typer.colors.YELLOW)
        raise typer.Exit(1)
    if db_file.exists():
        saved = db_file.parent / "backups" / f"before-restore-{time.strftime('%Y%m%d-%H%M%S')}.db"
        sqlite_copy(db_file, saved)
        typer.echo(f"Текущая база сохранена: {saved}")
    sqlite_copy(file, db_file)
    check = _run(verify_chain(_db(_settings())))
    typer.echo(f"База восстановлена из {file}; журнал аудита: "
               + ("цепочка не нарушена" if check.ok else f"цепочка нарушена в записи {check.broken_at}"))


# --- первичная настройка (установщик) -------------------------------------------------

@app.command()
def bootstrap(admin: str = typer.Option(..., help="E-mail первого администратора"),
              webui_login: str = typer.Option("open-webui", help="Служебный пользователь веб-чата")) -> None:
    """Первичная настройка для установщика (повторный запуск безопасен).

    Создаёт служебного пользователя веб-чата с ключом и первого администратора с ключом.
    В stdout — строки KLEIDI_WEBUI_KEY=… и ADMIN_KEY=… (пустые, если уже были созданы).
    """
    import sys

    settings = _settings()
    pepper = _require_pepper(settings)
    policies = load_policies(settings.kleidi_policies)
    webui_role = next((n for n, r in policies.roles.items() if r.act_for_users), None)
    admin_role = next((n for n, r in policies.roles.items() if r.can_manage_users), None)
    if webui_role is None or admin_role is None:
        typer.secho("В policies.yaml нужны роль с act_for_users и роль с can_manage_users",
                    fg=typer.colors.RED)
        raise typer.Exit(1)

    async def ensure(db: Database, login: str, role: str) -> str:
        if await user_service.find_user(db, login) is not None:
            return ""
        user = await user_service.add_user(db, policies, login, role)
        return (await issue_key(db, user.login, pepper))[1]

    async def go():
        db = _db(settings)
        await db.create_all()
        return await ensure(db, webui_login, webui_role), await ensure(db, admin, admin_role)

    try:
        webui_key, admin_key = _run(go())
    except user_service.UserError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(1)
    print("Служебный пользователь веб-чата: " + ("создан" if webui_key else "уже был"), file=sys.stderr)
    print(f"Администратор {admin}: " + ("создан" if admin_key else "уже был"), file=sys.stderr)
    print(f"KLEIDI_WEBUI_KEY={webui_key}")
    print(f"ADMIN_KEY={admin_key}")


@app.command("local-models")
def local_models() -> None:
    """Имена моделей Ollama из kleidi.yaml (их скачивает установщик)."""
    settings = _settings()
    config = load_gateway_config(settings.kleidi_config)
    for name in sorted({settings.kleidi_ollama_model or b.model
                        for b in config.backends.values() if b.type == "ollama" and b.model}):
        print(name)


@app.command()
def serve() -> None:
    """Запустить шлюз (то же, что python -m kleidi)."""
    from kleidi.__main__ import main
    main()


if __name__ == "__main__":
    app()
