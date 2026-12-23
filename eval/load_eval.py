"""Нагрузочный тест: накладные расходы шлюза (п. 3.3).

Шлюз запускается настоящим сервером uvicorn на свободном порту, вместо моделей —
тестовые бэкенды с заданной задержкой. Виртуальные сотрудники (у каждого свой
ключ) одновременно отправляют запросы: половина — с ПДн (уходят на локальную
модель), половина — без ПДн (в облако).

Два режима:
- задержка модели 0 с — время ответа целиком состоит из работы шлюза
  (проверка ключа, лимиты, поиск ПДн, маршрутизация, журнал аудита, HTTP);
- задержка модели 1 с — как шлюз ведёт себя, когда модель «думает»:
  накладные расходы = время ответа − 1 с.

Модель не вызывается, токены не расходуются. Запуск занимает около 2 минут.

Запуск: python -m eval.load_eval [--seconds 10]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

from eval.security_eval import HIGH_LIMITS, PEPPER
from kleidi.auth.keys import issue_key
from kleidi.config import PROJECT_ROOT
from kleidi.db import Database, User

CONCURRENCY = [1, 5, 10, 20]
DELAYS = [0.0, 1.0]
TEXTS = [
    "Как учесть в расходах затраты на обучение работника?",
    "СНИЛС сотрудника 112-233-445 95, подготовь справку для СФР.",
    "Объясни разницу между УСН и ОСНО.",
    "Составь письмо клиенту ООО «Ромашка», ИНН 7707083893, о сроках сдачи отчётности.",
]


def stand() -> dict:
    """Характеристики испытательного стенда — для описания в п. 3.3."""
    info = {"os": platform.platform(), "processor": platform.processor() or platform.machine(),
            "cpu_count": os.cpu_count(), "python": sys.version.split()[0]}
    try:
        if sys.platform == "win32":
            import ctypes

            class MEM(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            m = MEM()
            m.dwLength = ctypes.sizeof(MEM)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
            info["ram_gb"] = round(m.ullTotalPhys / 2**30, 1)
        else:
            info["ram_gb"] = round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30, 1)
    except (OSError, ValueError, AttributeError):
        pass
    return info


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Gateway:
    """Шлюз на настоящем HTTP-сервере в отдельном процессе."""

    def __init__(self, delay: float, users: int, tmp: Path) -> None:
        import yaml
        raw = yaml.safe_load((PROJECT_ROOT / "policies.yaml").read_text(encoding="utf-8"))
        for path, value in HIGH_LIMITS.items():
            node = raw
            *parents, last = path.split(".")
            for p in parents:
                node = node[p]
            node[last] = value
        self.policies = tmp / "policies.yaml"
        self.policies.write_text(yaml.safe_dump(raw, allow_unicode=True), encoding="utf-8")
        self.db_url = f"sqlite+aiosqlite:///{(tmp / f'load_{delay}.db').as_posix()}"
        self.db = Database(self.db_url)
        self.keys = asyncio.run(self._prepare(users))
        self.delay = delay
        self.port = _free_port()
        self.proc: subprocess.Popen | None = None

    async def _prepare(self, users: int) -> list[str]:
        await self.db.create_all()
        async with self.db.session() as s:
            for i in range(users):
                s.add(User(login=f"user{i}", role="accountant"))
            await s.commit()
        return [(await issue_key(self.db, f"user{i}", PEPPER))[1] for i in range(users)]

    def __enter__(self) -> Gateway:
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "eval._load_server", "--db", self.db_url,
             "--policies", str(self.policies), "--delay", str(self.delay), "--port", str(self.port)],
            cwd=PROJECT_ROOT)
        for _ in range(200):
            try:
                if httpx.get(f"{self.url}/health", timeout=1).status_code == 200:
                    return self
            except httpx.HTTPError:
                time.sleep(0.1)
        raise RuntimeError("шлюз не запустился")

    def __exit__(self, *_) -> None:
        if self.proc:
            self.proc.terminate()
            self.proc.wait(timeout=10)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


async def _load(url: str, keys: list[str], concurrency: int, seconds: float) -> dict:
    latencies: list[float] = []
    errors: dict[int, int] = {}
    deadline = time.perf_counter() + seconds

    async def worker(i: int, client: httpx.AsyncClient) -> None:
        key = keys[i]
        n = 0
        while time.perf_counter() < deadline:
            body = {"model": "assistant", "messages": [{"role": "user", "content": TEXTS[(i + n) % len(TEXTS)]}]}
            started = time.perf_counter()
            try:
                r = await client.post(f"{url}/v1/chat/completions", json=body,
                                      headers={"Authorization": f"Bearer {key}"})
                status = r.status_code
            except httpx.HTTPError:
                status = -1
            elapsed = (time.perf_counter() - started) * 1000
            if status == 200:
                latencies.append(elapsed)
            else:
                errors[status] = errors.get(status, 0) + 1
            n += 1

    limits = httpx.Limits(max_connections=concurrency + 5, max_keepalive_connections=concurrency + 5)
    async with httpx.AsyncClient(timeout=60, limits=limits) as client:
        started = time.perf_counter()
        await asyncio.gather(*(worker(i, client) for i in range(concurrency)))
        wall = time.perf_counter() - started
    latencies.sort()
    q = lambda p: latencies[min(len(latencies) - 1, int(p * (len(latencies) - 1)))] if latencies else None  # noqa: E731
    return {"concurrency": concurrency, "ok": len(latencies), "errors": errors,
            "rps": round(len(latencies) / wall, 1),
            "p50_ms": round(q(0.5), 1) if latencies else None,
            "p95_ms": round(q(0.95), 1) if latencies else None,
            "p99_ms": round(q(0.99), 1) if latencies else None,
            "mean_ms": round(statistics.fmean(latencies), 1) if latencies else None}


def run(seconds: float = 10.0, out: Path | None = None) -> dict:
    results = {"stand": stand(), "seconds_per_level": seconds, "runs": []}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        for delay in DELAYS:
            with Gateway(delay, max(CONCURRENCY), Path(tmp)) as gw:
                asyncio.run(_load(gw.url, gw.keys, 2, 1.0))      # прогрев
                for c in CONCURRENCY:
                    r = asyncio.run(_load(gw.url, gw.keys, c, seconds))
                    r["model_delay_s"] = delay
                    if r["p50_ms"] is not None:
                        r["overhead_p50_ms"] = round(r["p50_ms"] - delay * 1000, 1)
                        r["overhead_p95_ms"] = round(r["p95_ms"] - delay * 1000, 1)
                    results["runs"].append(r)
                    print(f"задержка модели {delay} с, одновременно {c}: {r}", flush=True)
    out = out or Path(__file__).parent / "results"
    out.mkdir(parents=True, exist_ok=True)
    (out / "load_eval.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "load_eval.md").write_text(to_markdown(results), encoding="utf-8")
    return results


def to_markdown(res: dict) -> str:
    s = res["stand"]
    lines = [f"Стенд: {s.get('os')}, процессор {s.get('processor')}, логических ядер {s.get('cpu_count')}, "
             f"ОЗУ {s.get('ram_gb', '?')} ГБ, Python {s.get('python')}. "
             f"Каждый уровень нагрузки — {res['seconds_per_level']:.0f} с; половина запросов с ПДн.", "",
             "| Задержка модели | Одновременно | Ответов | Ошибок | Запросов/с | Время ответа, мс (медиана / 95 % / 99 %) | Накладные расходы шлюза, мс (медиана / 95 %) |",
             "|---|---|---|---|---|---|---|"]
    for r in res["runs"]:
        err = sum(r["errors"].values())
        lines.append(f"| {r['model_delay_s']:.0f} с | {r['concurrency']} | {r['ok']} | {err} | {r['rps']} | "
                     f"{r['p50_ms']} / {r['p95_ms']} / {r['p99_ms']} | "
                     f"{r.get('overhead_p50_ms')} / {r.get('overhead_p95_ms')} |")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Нагрузочный тест шлюза")
    parser.add_argument("--seconds", type=float, default=10.0, help="длительность каждого уровня")
    args = parser.parse_args()
    print(to_markdown(run(args.seconds)))


if __name__ == "__main__":
    main()
