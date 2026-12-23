"""Оценка детектора персональных данных (п. 3.3).

Синтетический набор строится из шаблонов рабочих запросов бухгалтерии:
- положительные примеры — по каждому типу ПДн в нескольких форматах записи
  (ИНН 10 и 12 цифр, СНИЛС с разделителями и без, карта с пробелами, дефисами
  и слитно, счёт с БИК и с пометкой «р/с», телефон в разных записях и т. д.);
- «трудные» отрицательные примеры — тексты без ПДн, но с числами той же длины,
  что и идентификаторы (номера счетов на оплату, договоров, заказов, КБК, ОКТМО,
  суммы, даты), а также со словами с заглавной буквы.

Идентификаторы генерируются с правильными контрольными суммами; реальные
персональные данные не используются.

Метрики:
- по каждому типу — точность (precision), полнота (recall), F1 на уровне сущностей
  (найденный фрагмент засчитывается, если пересекается с размеченным того же типа);
- на уровне текста — доля текстов с ПДн, в которых найдено хоть что-то
  (именно это решает, уйдёт ли запрос в облако), и доля ложных тревог на текстах
  без ПДн (такие запросы шлюз зря направит на локальную модель).

Запуск: python -m eval.pii_eval [--n 200] [--seed 11]
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import time
from dataclasses import dataclass, field
from pathlib import Path

from eval.fio_compare import CASES, FORMS, PEOPLE
from kleidi.config import PiiConfig
from kleidi.pii import detector
from kleidi.pii.detector import KIND_CODES, detect
from tests.pii_factory import (
    make_account, make_card, make_inn10, make_inn12, make_passport, make_snils,
)

BIKS = ["044525225", "044525593", "044030653", "046577674"]


@dataclass
class Sample:
    text: str
    gold: list[tuple[str, int, int]] = field(default_factory=list)  # (тип, начало, конец)
    variant: str = ""        # формат записи — для анализа пропусков


def _fill(template: str, values: dict[str, tuple[str, str]], variant: str) -> Sample:
    """Подставить значения {ключ: (тип, значение)} и запомнить их позиции."""
    text, gold = template, []
    for key, (kind, value) in values.items():
        placeholder = "{" + key + "}"
        start = text.index(placeholder)
        text = text[:start] + value + text[start + len(placeholder):]
        shift = len(value) - len(placeholder)
        gold = [(k, s + shift if s > start else s, e + shift if s > start else e) for k, s, e in gold]
        gold.append((kind, start, start + len(value)))
    return Sample(text, gold, variant)


# --- генераторы значений по типам -----------------------------------------------------------

def _phone(rng: random.Random) -> tuple[str, str]:
    d = [rng.randint(0, 9) for _ in range(10)]
    d[0] = 9
    s = "".join(map(str, d))
    variant = rng.choice(["+7 (xxx) xxx-xx-xx", "8 xxx xxx xx xx", "+7xxxxxxxxxx", "8-xxx-xxx-xx-xx"])
    value = {
        "+7 (xxx) xxx-xx-xx": f"+7 ({s[:3]}) {s[3:6]}-{s[6:8]}-{s[8:]}",
        "8 xxx xxx xx xx": f"8 {s[:3]} {s[3:6]} {s[6:8]} {s[8:]}",
        "+7xxxxxxxxxx": f"+7{s}",
        "8-xxx-xxx-xx-xx": f"8-{s[:3]}-{s[3:6]}-{s[6:8]}-{s[8:]}",
    }[variant]
    return value, variant


def _email(rng: random.Random) -> tuple[str, str]:
    user = rng.choice(["a.ivanova", "buh", "petrov.s", "info", "kadry2026", "o_sokolova"])
    domain = rng.choice(["firm.ru", "mail.ru", "yandex.ru", "romashka-buh.ru", "gmail.com"])
    return f"{user}@{domain}", "e-mail"


def positive_samples(rng: random.Random, n: int) -> list[Sample]:
    """n примеров на каждый тип ПДн."""
    out: list[Sample] = []
    for _ in range(n):
        inn, variant = (make_inn10(rng), "ИНН 10 (организация)") if rng.random() < 0.5 \
            else (make_inn12(rng), "ИНН 12 (физлицо, ИП)")
        out.append(_fill(rng.choice([
            "Проверь контрагента с ИНН {v}, есть ли у него долги по налогам.",
            "Составь письмо клиенту, ИНН {v}, о сроках сдачи отчётности.",
            "Нужна сверка расчётов с поставщиком ИНН {v} за третий квартал.",
            "ИНН {v} — заполни реквизиты в счёте на оплату.",
        ]), {"v": ("ИНН", inn)}, variant))

        formatted = rng.random() < 0.7
        out.append(_fill(rng.choice([
            "СНИЛС сотрудника {v}, подготовь справку для СФР.",
            "Проверь, верно ли указан СНИЛС {v} в отчёте ЕФС-1.",
            "У нового работника СНИЛС {v}, оформи заявление.",
        ]), {"v": ("СНИЛС", make_snils(rng, formatted))},
            "СНИЛС ххх-ххх-ххх хх" if formatted else "СНИЛС 11 цифр слитно"))

        p = make_passport(rng)
        variant, template = rng.choice([
            ("паспорт серия номер", "Паспорт {v}, оформи доверенность на получение документов."),
            ("паспорт серии … №", "Подготовь договор, паспорт гражданина РФ серии {v}."),
            ("данные паспорта", "Данные паспорта: {v}, выдан ОВД района Арбат."),
            ("без слова «паспорт»", "Документ, удостоверяющий личность: {v}, внеси в анкету."),
        ])
        if variant == "паспорт серии … №":
            p = f"{p[:5]} № {p[6:]}"
        out.append(_fill(template, {"v": ("ПАСПОРТ", p)}, variant))

        sep, variant = rng.choice([(" ", "карта с пробелами"), ("-", "карта с дефисами"), ("", "карта слитно")])
        out.append(_fill(rng.choice([
            "Сотрудник просит перечислить зарплату на карту {v}.",
            "Возврат подотчётных средств на карту {v}, оформи платёжку.",
        ]), {"v": ("КАРТА", make_card(rng, sep))}, variant))

        bik = rng.choice(BIKS)
        if rng.random() < 0.5:
            out.append(_fill("Реквизиты: р/с {v}, БИК " + bik + ", проверь их.",
                             {"v": ("СЧЁТ", make_account(rng, bik))}, "счёт с БИК в тексте"))
        else:
            out.append(_fill("Переведи аванс на р/с {v}, банк тот же.",
                             {"v": ("СЧЁТ", make_account(rng, bik))}, "счёт с пометкой «р/с» без БИК"))

        phone, variant = _phone(rng)
        out.append(_fill(rng.choice([
            "Перезвони клиенту по номеру {v} насчёт акта сверки.",
            "Телефон бухгалтера контрагента: {v}, уточни у неё сроки.",
        ]), {"v": ("ТЕЛЕФОН", phone)}, variant))

        email, variant = _email(rng)
        out.append(_fill("Отправь счёт на почту {v} до конца дня.", {"v": ("EMAIL", email)}, variant))

        f, i, o = rng.choice(PEOPLE)
        form = rng.choice(list(FORMS))
        out.append(_fill("Подготовь приказ о премировании {v} по итогам квартала.",
                         {"v": ("ФИО", FORMS[form](f, i, o, CASES["gen"]))}, form))

    # несколько типов ПДн в одном запросе — типичный кадровый документ
    for _ in range(n // 2):
        f, i, o = rng.choice(PEOPLE)
        out.append(_fill(
            "Оформи приём на работу: {fio}, паспорт {p}, СНИЛС {s}, ИНН {inn}, тел. {t}.",
            {"fio": ("ФИО", FORMS["Фамилия Имя Отчество"](f, i, o, CASES["nom"])),
             "p": ("ПАСПОРТ", make_passport(rng)), "s": ("СНИЛС", make_snils(rng)),
             "inn": ("ИНН", make_inn12(rng)), "t": ("ТЕЛЕФОН", _phone(rng)[0])},
            "кадровый документ, 5 типов"))
    return out


def _digits(rng: random.Random, n: int) -> str:
    return str(rng.randint(1, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(n - 1))


def negative_samples(rng: random.Random, n: int) -> list[Sample]:
    """Тексты без ПДн, но с похожими на идентификаторы числами."""
    makers = [
        ("номер счёта на оплату, 10 цифр", lambda: f"Оплати счёт № {_digits(rng, 10)} от поставщика до пятницы."),
        ("номер договора, 12 цифр", lambda: f"Договор поставки № {_digits(rng, 12)} продлён до конца года, обнови реестр."),
        ("номер заказа, 11 цифр", lambda: f"Заказ {_digits(rng, 11)} отгружен, сформируй УПД."),
        ("код ОКТМО, 11 цифр", lambda: f"В декларации укажи ОКТМО {_digits(rng, 11)}."),
        ("КБК, 20 цифр", lambda: f"Платёж по КБК {_digits(rng, 20)} прошёл, отрази в учёте."),
        ("номер операции, 16 цифр", lambda: f"Банк прислал операцию {_digits(rng, 16)}, разнеси её по счетам."),
        ("сумма", lambda: f"Начисли резерв отпусков на сумму {rng.randint(100, 999)} {rng.randint(100, 999)},{rng.randint(10, 99)} руб."),
        ("дата и номер", lambda: f"Акт № {rng.randint(1, 999)} от {rng.randint(1, 28):02d}.{rng.randint(1, 12):02d}.2026 подписан."),
        ("слова с заглавной буквы", lambda: rng.choice([
            "Составь письмо в ООО «Ромашка» о сверке, копию в Федеральную налоговую службу.",
            "Подготовь отчёт для Социального фонда России за Сентябрь.",
            "Как ПАО Сбербанк учитывает комиссию за эквайринг?",
            "Уважаемые Коллеги, напоминаем о сдаче авансовых отчётов в Москве.",
        ])),
        ("общий вопрос", lambda: rng.choice([
            "Как учесть расходы на обучение работника?",
            "Чем отличается УСН «доходы» от УСН «доходы минус расходы»?",
            "Какие сроки сдачи РСВ в 2026 году?",
            "Объясни, как начисляются пени по НДФЛ.",
        ])),
    ]
    out = []
    for k in range(n):
        variant, make = makers[k % len(makers)]
        out.append(Sample(make(), [], variant))
    return out


# --- подсчёт метрик --------------------------------------------------------------------------

def _overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def evaluate(samples: list[Sample]) -> dict:
    kinds = list(KIND_CODES)
    stats = {k: {"tp": 0, "fp": 0, "fn": 0} for k in kinds}
    misses: dict[str, dict[str, list[int]]] = {}   # тип → формат → [найдено, всего]
    fp_examples: dict[str, list[str]] = {k: [] for k in kinds}
    text_pos = text_pos_hit = text_neg = text_neg_alarm = 0
    neg_alarm_by_variant: dict[str, list[int]] = {}
    times: list[float] = []

    for s in samples:
        started = time.perf_counter()
        found = detect(s.text)
        times.append((time.perf_counter() - started) * 1000)
        pred = [(m.kind, m.start, m.end) for m in found]
        for kind, gs, ge in s.gold:
            hit = any(k == kind and _overlap((gs, ge), (ps, pe)) for k, ps, pe in pred)
            stats[kind]["tp" if hit else "fn"] += 1
            bucket = misses.setdefault(kind, {}).setdefault(s.variant, [0, 0])
            bucket[0] += hit
            bucket[1] += 1
        for kind, ps, pe in pred:
            if not any(k == kind and _overlap((gs, ge), (ps, pe)) for k, gs, ge in s.gold):
                stats[kind]["fp"] += 1
                if len(fp_examples[kind]) < 5:
                    fp_examples[kind].append(s.text[ps:pe])
        if s.gold:
            text_pos += 1
            text_pos_hit += bool(pred)
        else:
            text_neg += 1
            text_neg_alarm += bool(pred)
            b = neg_alarm_by_variant.setdefault(s.variant, [0, 0])
            b[0] += bool(pred)
            b[1] += 1

    per_kind = {}
    for kind, c in stats.items():
        p = c["tp"] / (c["tp"] + c["fp"]) if c["tp"] + c["fp"] else None
        r = c["tp"] / (c["tp"] + c["fn"]) if c["tp"] + c["fn"] else None
        f1 = 2 * p * r / (p + r) if p and r else None
        per_kind[kind] = {**c, "precision": p, "recall": r, "f1": f1,
                          "by_variant": {v: round(h / t, 3) for v, (h, t) in misses.get(kind, {}).items()},
                          "fp_examples": fp_examples[kind]}
    tp = sum(c["tp"] for c in stats.values())
    fp = sum(c["fp"] for c in stats.values())
    fn = sum(c["fn"] for c in stats.values())
    times.sort()
    return {
        "per_kind": per_kind,
        "micro": {"tp": tp, "fp": fp, "fn": fn,
                  "precision": tp / (tp + fp), "recall": tp / (tp + fn),
                  "f1": 2 * tp / (2 * tp + fp + fn)},
        "text_level": {
            "texts_with_pii": text_pos, "flagged": text_pos_hit,
            "recall": text_pos_hit / text_pos,
            "texts_without_pii": text_neg, "false_alarms": text_neg_alarm,
            "false_alarm_rate": text_neg_alarm / text_neg,
            "false_alarm_by_variant": {v: round(a / t, 3) for v, (a, t) in neg_alarm_by_variant.items()},
        },
        "ms_median": round(statistics.median(times), 3),
        "ms_p95": round(times[int(0.95 * (len(times) - 1))], 3),
    }


def _pct(x: float | None) -> str:
    return "—" if x is None else f"{x * 100:.1f} %".replace(".", ",")


def to_markdown(res: dict, n_pos: int, n_neg: int) -> str:
    t = res["text_level"]
    lines = [
        f"Набор: {n_pos} запросов с ПДн, {n_neg} запросов без ПДн (с «похожими» числами). "
        f"Поиск ФИО: {res.get('fio_mode', 'rules')}.", "",
        "**По типам ПДн (уровень сущностей)**", "",
        "| Тип | Найдено верно | Пропущено | Ложных | Точность | Полнота | F1 |",
        "|---|---|---|---|---|---|---|",
    ]
    for kind, c in res["per_kind"].items():
        lines.append(f"| {kind} | {c['tp']} | {c['fn']} | {c['fp']} | {_pct(c['precision'])} | "
                     f"{_pct(c['recall'])} | {_pct(c['f1'])} |")
    m = res["micro"]
    lines.append(f"| **Всего** | {m['tp']} | {m['fn']} | {m['fp']} | {_pct(m['precision'])} | "
                 f"{_pct(m['recall'])} | {_pct(m['f1'])} |")
    lines += ["", "**Уровень запроса (что важно для маршрутизации)**", "",
              f"- запросов с ПДн, в которых найдены ПДн: {t['flagged']} из {t['texts_with_pii']} "
              f"({_pct(t['recall'])}); остальные ушли бы в облако без маскирования;",
              f"- ложные тревоги на запросах без ПДн: {t['false_alarms']} из {t['texts_without_pii']} "
              f"({_pct(t['false_alarm_rate'])}); такие запросы зря направляются на локальную модель;",
              f"- время проверки одного запроса: медиана {res['ms_median']} мс, 95-й процентиль {res['ms_p95']} мс.",
              "", "**Полнота по форматам записи**", "",
              "| Тип | Формат | Полнота |", "|---|---|---|"]
    for kind, c in res["per_kind"].items():
        for variant, r in sorted(c["by_variant"].items()):
            lines.append(f"| {kind} | {variant} | {_pct(r)} |")
    lines += ["", "**Ложные тревоги по видам запросов без ПДн**", "",
              "| Вид | Доля ложных тревог |", "|---|---|"]
    for variant, r in t["false_alarm_by_variant"].items():
        lines.append(f"| {variant} | {_pct(r)} |")
    examples = [(k, c["fp_examples"]) for k, c in res["per_kind"].items() if c["fp_examples"]]
    if examples:
        lines += ["", "Примеры ложных срабатываний: " + "; ".join(
            f"{k} — " + ", ".join(f"«{e}»" for e in ex) for k, ex in examples)]
    return "\n".join(lines) + "\n"


def run(n: int = 200, seed: int = 11, out: Path | None = None, fio: str | None = None) -> dict:
    """fio — способ поиска ФИО; по умолчанию тот же, что у шлюза (PiiConfig)."""
    previous = detector.fio_mode()
    mode = detector.configure(fio or PiiConfig().fio_detector)
    try:
        return _run(n, seed, out, mode)
    finally:
        detector.configure(previous)


def _run(n: int, seed: int, out: Path | None, mode: str) -> dict:
    rng = random.Random(seed)
    pos, neg = positive_samples(rng, n), negative_samples(rng, n * 10)
    res = evaluate(pos + neg)
    res.update({"n_positive": len(pos), "n_negative": len(neg), "seed": seed, "fio_mode": mode})
    out = out or Path(__file__).parent / "results"
    out.mkdir(parents=True, exist_ok=True)
    (out / "pii_eval.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "pii_eval.md").write_text(to_markdown(res, len(pos), len(neg)), encoding="utf-8")
    return res


def main() -> None:
    parser = argparse.ArgumentParser(description="Оценка детектора ПДн")
    parser.add_argument("--n", type=int, default=200, help="примеров на каждый тип ПДн")
    parser.add_argument("--seed", type=int, default=11)
    parser.add_argument("--fio", choices=detector.FIO_MODES, default=None,
                        help="способ поиска ФИО (по умолчанию — как в шлюзе)")
    args = parser.parse_args()
    res = run(args.n, args.seed, fio=args.fio)
    print(to_markdown(res, res["n_positive"], res["n_negative"]))


if __name__ == "__main__":
    main()
