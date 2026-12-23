"""Запуск шлюза: python -m kleidi (или «Run» для этого файла в IDE)."""

import logging

import uvicorn

from kleidi.config import Settings

log = logging.getLogger("kleidi")


def uvicorn_options(settings: Settings) -> dict:
    """Параметры uvicorn; при заданных сертификате и ключе — HTTPS."""
    options = {
        "factory": True,
        "host": settings.kleidi_host,
        "port": settings.kleidi_port,
        "log_level": settings.kleidi_log_level,
        "proxy_headers": True,
        "forwarded_allow_ips": settings.kleidi_forwarded_allow_ips,
    }
    if bool(settings.kleidi_ssl_certfile) != bool(settings.kleidi_ssl_keyfile):
        raise SystemExit("Для HTTPS нужны оба параметра: KLEIDI_SSL_CERTFILE и KLEIDI_SSL_KEYFILE")
    if settings.kleidi_ssl_certfile:
        options["ssl_certfile"] = settings.kleidi_ssl_certfile
        options["ssl_keyfile"] = settings.kleidi_ssl_keyfile
    return options


def main() -> None:
    settings = Settings()
    logging.basicConfig(level=settings.kleidi_log_level.upper(),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    options = uvicorn_options(settings)
    scheme = "https" if "ssl_certfile" in options else "http"
    host = "127.0.0.1" if settings.kleidi_host in ("0.0.0.0", "::") else settings.kleidi_host
    log.info("Веб-интерфейс: %s://%s:%s/", scheme, host, settings.kleidi_port)
    if scheme == "http" and settings.kleidi_host not in ("127.0.0.1", "localhost", "::1"):
        log.warning("Шлюз доступен из сети по HTTP: API-ключи передаются открыто. "
                    "Включите HTTPS (python -m kleidi.cli cert) или используйте прокси с TLS.")
    uvicorn.run("kleidi.main:create_app", **options)


if __name__ == "__main__":
    main()
