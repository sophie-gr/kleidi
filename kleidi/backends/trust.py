"""Доверенные корневые сертификаты для обращения к облачным моделям.

Серверы GigaChat используют сертификаты Национального удостоверяющего центра
(НУЦ Минцифры), которых нет в стандартном наборе Python (certifi). Корневой
сертификат НУЦ добавляется к стандартному набору, а не заменяет его: иначе
перестанут проверяться серверы с обычными сертификатами.
"""

from __future__ import annotations

import ssl
from pathlib import Path

import certifi


def ssl_context_with(extra_ca: str | Path) -> ssl.SSLContext:
    """Стандартные корневые сертификаты + сертификат(ы) из файла в формате PEM или DER."""
    path = Path(extra_ca)
    if not path.is_file():
        raise FileNotFoundError(f"Файл сертификата не найден: {path} (GIGACHAT_CA_BUNDLE)")
    data = path.read_bytes()
    ctx = ssl.create_default_context(cafile=certifi.where())
    if b"-----BEGIN CERTIFICATE-----" in data:
        ctx.load_verify_locations(cadata=data.decode("ascii", errors="ignore"))
    else:  # двоичный DER — так часто скачивается .cer с Госуслуг
        ctx.load_verify_locations(cadata=data)
    return ctx
