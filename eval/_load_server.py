"""Служебный модуль нагрузочного теста: шлюз в отдельном процессе.

Генератор нагрузки и сервер в одном процессе Python делят блокировку
интерпретатора (GIL) и искажают измерения, поэтому шлюз запускается отдельно.
"""

from __future__ import annotations

import argparse

import uvicorn

from eval.security_eval import PEPPER
from kleidi.auth.rbac import load_policies
from kleidi.backends.mock import MockBackend
from kleidi.config import PROJECT_ROOT, Settings, load_gateway_config
from kleidi.db import Database
from kleidi.main import create_app


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--db", required=True)
    p.add_argument("--policies", required=True)
    p.add_argument("--delay", type=float, default=0.0)
    p.add_argument("--port", type=int, required=True)
    a = p.parse_args()
    app = create_app(
        settings=Settings(_env_file=None, kleidi_key_pepper=PEPPER),
        gateway_config=load_gateway_config(PROJECT_ROOT / "kleidi.yaml"),
        backends={"local": MockBackend("local", is_local=True, delay_s=a.delay),
                  "cloud": MockBackend("cloud", delay_s=a.delay)},
        policies=load_policies(a.policies), db=Database(a.db, pooled=True))
    uvicorn.run(app, host="127.0.0.1", port=a.port, log_level="warning", access_log=False)


if __name__ == "__main__":
    main()
