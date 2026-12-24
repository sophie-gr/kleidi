"""Понятные подсказки по типичным ошибкам подключения к моделям (консоль и веб-интерфейс)."""

from __future__ import annotations


def diagnose(exc: BaseException, is_local: bool = True) -> str:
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
        return ("Ключ авторизации GigaChat не принят: проверьте ключ (строка «Authorization key» "
                "из личного кабинета, без слова Basic) и тип доступа (для физлица — "
                "GIGACHAT_API_PERS). Ключ задаётся в .env (GIGACHAT_AUTH_KEY) или на странице «Модели».")
    if status == 401:
        return ("Облако отклонило токен доступа: если введён готовый токен, он, скорее всего, "
                "истёк (действует около 30 минут). Введите новый токен или ключ авторизации.")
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
