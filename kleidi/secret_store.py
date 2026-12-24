"""Секреты, которые администратор задаёт в веб-интерфейсе (ключ облачной модели).

Секрет шифруется (Fernet: AES-128-CBC и HMAC-SHA256) ключом, выведенным из
KLEIDI_KEY_PEPPER функцией HKDF. Ключа шифрования в базе нет, поэтому копия
базы без файла .env секрет не раскрывает. Обратно в интерфейс секрет
не выдаётся: показываются только его последние 4 символа.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import datetime

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from kleidi.db import Database, StoredSecret, utcnow


@dataclass(frozen=True)
class SecretInfo:
    hint: str
    updated_at: datetime
    updated_by: str


def _fernet(pepper: str) -> Fernet:
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"kleidi",
               info=b"kleidi-stored-secrets").derive(pepper.encode())
    return Fernet(base64.urlsafe_b64encode(key))


def hint_of(value: str) -> str:
    return "…" + value[-4:] if len(value) >= 8 else "…"


async def put(db: Database, name: str, data: dict, hint: str, actor: str, pepper: str) -> None:
    token = _fernet(pepper).encrypt(json.dumps(data).encode()).decode()
    async with db.session() as s:
        row = await s.get(StoredSecret, name)
        if row is None:
            s.add(StoredSecret(name=name, ciphertext=token, hint=hint, updated_by=actor))
        else:
            row.ciphertext, row.hint, row.updated_by, row.updated_at = token, hint, actor, utcnow()
        await s.commit()


async def get(db: Database, name: str, pepper: str) -> dict | None:
    """Расшифрованный секрет; None — секрета нет или он зашифрован другим KLEIDI_KEY_PEPPER."""
    async with db.session() as s:
        row = await s.get(StoredSecret, name)
    if row is None:
        return None
    try:
        return json.loads(_fernet(pepper).decrypt(row.ciphertext.encode()))
    except (InvalidToken, ValueError):
        return None


async def info(db: Database, name: str) -> SecretInfo | None:
    async with db.session() as s:
        row = await s.get(StoredSecret, name)
    return None if row is None else SecretInfo(row.hint, row.updated_at, row.updated_by)


async def remove(db: Database, name: str) -> bool:
    async with db.session() as s:
        row = await s.get(StoredSecret, name)
        if row is None:
            return False
        await s.delete(row)
        await s.commit()
        return True
