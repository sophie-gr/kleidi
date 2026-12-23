"""Контрольная выборка для поиска паспорта: формулировки, не входящие в pii_eval.

Поиск паспорта был расширен (контекст «серия», «сер.», «удостоверение личности»,
«документ, удостоверяющий личность», «выдан» после номера). Чтобы не подогнать
детектор под основной набор, качество проверяется ещё и на отдельных
формулировках и на «трудных» текстах без ПДн: 10 цифр рядом со словами
«документ», «серия», «выдан». Для сравнения считается и прежнее правило
(только рядом со словом «паспорт»).

    python -m eval.passport_heldout
"""

from __future__ import annotations

import json
import random
import re
from pathlib import Path

from kleidi.pii.detector import detect

#: правило до доработки — для сравнения «до/после»
OLD_RULE = re.compile(r"(?i:паспорт\w*)\D{0,30}?(?P<value>\b\d{2}\s?\d{2}\s?(?:№\s?)?\d{6}\b)")

POSITIVE = [
    ("серия … номер … выдан", "Серия {a}{b} номер {c}, выдан ГУ МВД по г. Москве, внеси в карточку."),
    ("серия и номер:", "Серия и номер: {a} {b} {c}. Подготовь согласие на обработку."),
    ("удостоверение личности", "Удостоверение личности {a}{b} {c}, сделай копию для архива."),
    ("документ, удостоверяющий личность —", "Документ, удостоверяющий личность — {a} {b} № {c}."),
    ("номер, затем «выдан»", "{a} {b} {c} выдан Отделом УФМС России 12.03.2015, код подразделения 770-001."),
    ("паспортные данные слитно", "Заполни анкету: паспортные данные {a}{b}{c}."),
    ("сер. … №", "Сер. {a} {b} № {c} — проверь срок действия."),
]

NEGATIVE = [
    ("«документ» и 10 цифр", lambda r: f"Документ № {r.randint(10**9, 10**10 - 1)} проведён, закрой месяц."),
    ("облигации серии", lambda r: f"Облигации серии БО-{r.randint(1, 99):02d}, выпуск {r.randint(1000, 9999)} "
                                  f"{r.randint(100000, 999999)}, проверь купон."),
    ("счёт и 10 цифр", lambda r: f"Счёт {r.randint(10**9, 10**10 - 1)} выставлен, напомни об оплате."),
    ("«выдан» и сумма", lambda r: f"Акт сверки выдан на сумму {r.randint(10, 99)} {r.randint(100, 999)} руб., сохрани."),
    ("номер в ЭДО", lambda r: f"Номер документа в ЭДО {r.randint(10**9, 10**10 - 1)}, найди его."),
    ("справка выдана", lambda r: f"Справка выдана {r.randint(1, 28):02d}.{r.randint(1, 12):02d}.2026, "
                                 f"номер {r.randint(100000, 999999)}."),
]


def _new(text: str) -> bool:
    return any(m.kind == "ПАСПОРТ" for m in detect(text, fio="rules"))


def _old(text: str) -> bool:
    return bool(OLD_RULE.search(text))


def run(n: int = 50, seed: int = 5, out: Path | None = None) -> dict:
    rng = random.Random(seed)
    res: dict = {"positive": {}, "negative": {}, "n": n, "seed": seed}
    for name, template in POSITIVE:
        texts = [template.format(a=rng.randint(10, 99), b=rng.randint(10, 99), c=rng.randint(100000, 999999))
                 for _ in range(n)]
        res["positive"][name] = {"before": sum(map(_old, texts)) / n, "after": sum(map(_new, texts)) / n}
    for name, make in NEGATIVE:
        texts = [make(rng) for _ in range(n)]
        res["negative"][name] = {"before": sum(map(_old, texts)) / n, "after": sum(map(_new, texts)) / n}

    def mean(d: dict, key: str) -> float:
        return sum(v[key] for v in d.values()) / len(d)

    res["recall"] = {"before": mean(res["positive"], "before"), "after": mean(res["positive"], "after")}
    res["false_alarm"] = {"before": mean(res["negative"], "before"), "after": mean(res["negative"], "after")}
    out = out or Path(__file__).parent / "results"
    out.mkdir(parents=True, exist_ok=True)
    (out / "passport_heldout.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "passport_heldout.md").write_text(to_markdown(res), encoding="utf-8")
    return res


def _pct(x: float) -> str:
    return f"{x * 100:.1f} %".replace(".", ",")


def to_markdown(res: dict) -> str:
    n = res["n"]
    lines = [f"Контрольная выборка: {len(POSITIVE)} формулировок с паспортом и {len(NEGATIVE)} видов "
             f"текстов без ПДн, по {n} примеров каждого.", "",
             "| Формулировка с паспортом | До доработки | После |", "|---|---|---|"]
    for name, v in res["positive"].items():
        lines.append(f"| {name} | {_pct(v['before'])} | {_pct(v['after'])} |")
    lines.append(f"| **Полнота, среднее** | {_pct(res['recall']['before'])} | {_pct(res['recall']['after'])} |")
    lines += ["", "| Текст без ПДн | Ложные срабатывания до | После |", "|---|---|---|"]
    for name, v in res["negative"].items():
        lines.append(f"| {name} | {_pct(v['before'])} | {_pct(v['after'])} |")
    lines.append(f"| **Среднее** | {_pct(res['false_alarm']['before'])} | {_pct(res['false_alarm']['after'])} |")
    return "\n".join(lines) + "\n"


def main() -> None:
    print(to_markdown(run()))


if __name__ == "__main__":
    main()
