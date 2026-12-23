"""Все измерения для п. 3.3 одной командой: python -m eval.run_all

Результаты — в eval/results/: по файлу .md (таблицы для ВКР) и .json (исходные цифры)
на каждое измерение и сводка SUMMARY.md с характеристиками стенда.
Модели не вызываются, токены не расходуются. Время работы — около 3 минут.
"""

from __future__ import annotations

import argparse
import datetime as dt
import time
from pathlib import Path

from eval import fio_compare, load_eval, passport_heldout, pii_eval, security_eval, tco

OUT = Path(__file__).parent / "results"


def main() -> None:
    parser = argparse.ArgumentParser(description="Все измерения для п. 3.3")
    parser.add_argument("--quick", action="store_true", help="сокращённый нагрузочный тест (3 с на уровень)")
    args = parser.parse_args()
    stand = load_eval.stand()
    steps = []

    def step(title: str, fn) -> None:
        print(f"→ {title}…", flush=True)
        started = time.perf_counter()
        fn()
        steps.append((title, time.perf_counter() - started))

    step("Детектор ПДн", lambda: pii_eval.run())
    step("Поиск ФИО: правила и Natasha", _fio)
    step("Паспорт: контрольная выборка", lambda: passport_heldout.run())
    step("Сценарии безопасности", lambda: security_eval.run())
    step("Нагрузочный тест", lambda: load_eval.run(3.0 if args.quick else 10.0))
    step("Стоимость владения", lambda: tco.run())

    parts = [
        "# Результаты оценки шлюза Kleidi (п. 3.3)", "",
        f"Дата запуска: {dt.datetime.now():%d.%m.%Y %H:%M}.",
        f"Стенд: {stand.get('os')}; процессор: {stand.get('processor')}; логических ядер: "
        f"{stand.get('cpu_count')}; ОЗУ: {stand.get('ram_gb', '?')} ГБ; Python {stand.get('python')}.", "",
    ]
    for title, file in [("1. Детектор персональных данных", "pii_eval.md"),
                        ("2. Поиск ФИО: правила и модель Natasha", "fio_compare.md"),
                        ("3. Поиск паспорта: контрольная выборка, до и после доработки",
                         "passport_heldout.md"),
                        ("4. Сценарии безопасности", "security_eval.md"),
                        ("5. Накладные расходы шлюза", "load_eval.md"),
                        ("6. Стоимость владения", "tco.md")]:
        path = OUT / file
        if path.exists():
            parts += [f"## {title}", "", path.read_text(encoding="utf-8"), ""]
    parts += ["---", "Время выполнения: " + ", ".join(f"{t} — {s:.0f} с" for t, s in steps) + "."]
    (OUT / "SUMMARY.md").write_text("\n".join(parts), encoding="utf-8")
    print(f"\nГотово: {OUT / 'SUMMARY.md'}")


def _fio() -> None:
    import sys
    argv, sys.argv = sys.argv, ["fio_compare"]
    try:
        fio_compare.main()
    finally:
        sys.argv = argv


if __name__ == "__main__":
    main()
