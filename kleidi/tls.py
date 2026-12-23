"""HTTPS для шлюза: самоподписанный сертификат для внутренней сети предприятия.

API-ключи передаются в заголовке Authorization, поэтому за пределами одного
компьютера шлюз должен работать по HTTPS. Варианты:

1. Сам шлюз: сертификат создаётся командой ``kleidi cert``, пути к нему —
   в .env (KLEIDI_SSL_CERTFILE, KLEIDI_SSL_KEYFILE), uvicorn поднимает TLS.
2. Обратный прокси Caddy в Docker Compose (профиль https): Caddy выпускает
   сертификат своим внутренним центром сертификации и проксирует запросы.

Самоподписанный сертификат браузер не знает — его нужно добавить в доверенные
на компьютерах сотрудников (для малого предприятия это несколько машин).
"""

from __future__ import annotations

import datetime as dt
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _san(host: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        return x509.DNSName(host)


def generate_self_signed(cert_path: Path, key_path: Path, hosts: list[str],
                         days: int = 825) -> x509.Certificate:
    """Создать ключ ECDSA P-256 и самоподписанный сертификат для перечисленных имён и IP.

    825 дней — наибольший срок, который принимают современные браузеры.
    """
    if not hosts:
        raise ValueError("нужно хотя бы одно имя или IP-адрес")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, hosts[0]),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Kleidi"),
    ])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([_san(h) for h in hosts]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    try:
        key_path.chmod(0o600)  # на Windows не действует, там защищает профиль пользователя
    except OSError:
        pass
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert
