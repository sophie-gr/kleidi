"""Сравнение способов поиска ФИО: правила, модель NER Natasha и их сочетание.

Синтетический набор: шаблоны рабочих запросов бухгалтерии, в которые подставляются
ФИО в разных формах (полное, с инициалами, «Имя Фамилия», только фамилия и т. д.)
и падежах, а также отрицательные примеры — тексты без ФИО, но со словами
с заглавной буквы (организации, города, документы, глаголы в начале предложения).

Метрики считаются по сущностям: найденный фрагмент засчитывается, если он
пересекается с размеченным ФИО. Точность (precision) — доля верных среди
найденных, полнота (recall) — доля найденных среди размеченных.

Запуск:  python -m eval.fio_compare [--n 400] [--seed 7]
Результаты: eval/results/fio_compare.json и .md
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import time
from dataclasses import dataclass
from pathlib import Path

from kleidi.pii.detector import detect

# --- люди: формы по падежам (им., род., дат., твор.) -------------------------------------

PEOPLE = [
    # фамилия, имя, отчество — каждое в 4 падежах
    (("Сидоров", "Сидорова", "Сидорову", "Сидоровым"), ("Пётр", "Петра", "Петру", "Петром"),
     ("Алексеевич", "Алексеевича", "Алексеевичу", "Алексеевичем")),
    (("Ковалёва", "Ковалёвой", "Ковалёвой", "Ковалёвой"), ("Анна", "Анны", "Анне", "Анной"),
     ("Сергеевна", "Сергеевны", "Сергеевне", "Сергеевной")),
    (("Кузнецов", "Кузнецова", "Кузнецову", "Кузнецовым"), ("Дмитрий", "Дмитрия", "Дмитрию", "Дмитрием"),
     ("Игоревич", "Игоревича", "Игоревичу", "Игоревичем")),
    (("Морозова", "Морозовой", "Морозовой", "Морозовой"), ("Елена", "Елены", "Елене", "Еленой"),
     ("Викторовна", "Викторовны", "Викторовне", "Викторовной")),
    (("Волков", "Волкова", "Волкову", "Волковым"), ("Андрей", "Андрея", "Андрею", "Андреем"),
     ("Николаевич", "Николаевича", "Николаевичу", "Николаевичем")),
    (("Лебедева", "Лебедевой", "Лебедевой", "Лебедевой"), ("Ольга", "Ольги", "Ольге", "Ольгой"),
     ("Павловна", "Павловны", "Павловне", "Павловной")),
    (("Новиков", "Новикова", "Новикову", "Новиковым"), ("Сергей", "Сергея", "Сергею", "Сергеем"),
     ("Михайлович", "Михайловича", "Михайловичу", "Михайловичем")),
    (("Соколова", "Соколовой", "Соколовой", "Соколовой"), ("Мария", "Марии", "Марии", "Марией"),
     ("Андреевна", "Андреевны", "Андреевне", "Андреевной")),
    (("Петренко", "Петренко", "Петренко", "Петренко"), ("Виктор", "Виктора", "Виктору", "Виктором"),
     ("Олегович", "Олеговича", "Олеговичу", "Олеговичем")),
    (("Ким", "Ким", "Ким", "Ким"), ("Наталья", "Натальи", "Наталье", "Натальей"),
     ("Юрьевна", "Юрьевны", "Юрьевне", "Юрьевной")),
    (("Попов", "Попова", "Попову", "Поповым"), ("Иван", "Ивана", "Ивану", "Иваном"),
     ("Васильевич", "Васильевича", "Васильевичу", "Васильевичем")),
    (("Федорова", "Федоровой", "Федоровой", "Федоровой"), ("Татьяна", "Татьяны", "Татьяне", "Татьяной"),
     ("Борисовна", "Борисовны", "Борисовне", "Борисовной")),
]

CASES = {"nom": 0, "gen": 1, "dat": 2, "ins": 3}

# Формы записи ФИО. Ключ — название формы в отчёте.
FORMS = {
    "Фамилия Имя Отчество": lambda f, i, o, c: f"{f[c]} {i[c]} {o[c]}",
    "Имя Отчество Фамилия": lambda f, i, o, c: f"{i[c]} {o[c]} {f[c]}",
    "Фамилия И. О.": lambda f, i, o, c: f"{f[c]} {i[0][0]}. {o[0][0]}.",
    "И. О. Фамилия": lambda f, i, o, c: f"{i[0][0]}.{o[0][0]}. {f[c]}",
    "Имя Отчество": lambda f, i, o, c: f"{i[c]} {o[c]}",
    "Имя Фамилия": lambda f, i, o, c: f"{i[c]} {f[c]}",
    "только фамилия": lambda f, i, o, c: f"{f[c]}",
}

# Шаблоны: {p} — место ФИО, падеж указан вторым элементом.
POSITIVE_TEMPLATES = [
    ("Подготовь приказ о приёме на работу {p} на должность бухгалтера.", "gen"),
    ("Составь письмо {p} о задолженности по договору поставки.", "dat"),
    ("{p} просит предоставить справку 2-НДФЛ за прошлый год.", "nom"),
    ("Рассчитай отпускные для {p} за 14 календарных дней.", "gen"),
    ("Напиши служебную записку от имени главного бухгалтера {p}.", "gen"),
    ("Договор аренды подписан {p}, проверь, всё ли заполнено верно.", "ins"),
    ("Напомни {p}, что авансовый отчёт нужно сдать до пятницы.", "dat"),
    ("Сотрудник {p} уходит в декрет, какие документы оформить?", "nom"),
    ("Сформулируй благодарность {p} за помощь с годовой отчётностью.", "dat"),
    ("Акт сверки согласован с {p}, отправь его контрагенту.", "ins"),
]

NEGATIVE_TEXTS = [
    "Подготовь шаблон приказа о приёме на работу.",
    "Составь письмо контрагенту ООО «Ромашка» о задолженности.",
    "Как учесть расходы на обучение работника по Налоговому кодексу?",
    "Объясни разницу между УСН и ОСНО для ИП в Москве.",
    "Проверь формулу расчёта НДС в таблице Excel.",
    "Напиши напоминание сотрудникам о сдаче авансовых отчётов.",
    "Сделай сводку по счетам ПАО Сбербанк и АО «Альфа-Банк» за квартал.",
    "Какие сроки сдачи отчётности в Социальный фонд России в 2026 году?",
    "Уважаемые коллеги, напоминаем о корпоративе в Санкт-Петербурге.",
    "Переведи на английский: Акт выполненных работ по Договору № 15.",
    "Рассчитай пени по ставке Центрального банка за 30 дней.",
    "Составь график отпусков отдела Бухгалтерия на Январь и Февраль.",
    "Что изменилось в Трудовом кодексе с Сентября?",
    "Подбери формулировку для письма в Федеральную налоговую службу.",
    "Сравни тарифы GigaChat и YandexGPT для небольшой компании.",
    "Пушкинская улица, дом 5: оформи договор аренды офиса.",
]


@dataclass
class Sample:
    text: str
    spans: list[tuple[int, int]]   # размеченные ФИО
    form: str | None               # форма записи (None — отрицательный пример)


def build_dataset(n: int, seed: int) -> list[Sample]:
    rng = random.Random(seed)
    samples: list[Sample] = []
    forms = list(FORMS)
    for k in range(n):
        template, case = POSITIVE_TEMPLATES[k % len(POSITIVE_TEMPLATES)]
        form = forms[(k // len(POSITIVE_TEMPLATES)) % len(forms)]
        f, i, o = rng.choice(PEOPLE)
        person = FORMS[form](f, i, o, CASES[case])
        start = template.index("{p}")
        text = template.replace("{p}", person)
        samples.append(Sample(text, [(start, start + len(person))], form))
    for t in NEGATIVE_TEXTS:
        samples.append(Sample(t, [], None))
    return samples


def evaluate(samples: list[Sample], mode: str) -> dict:
    """mode: rules | natasha | combined | natasha-1 (модель без отбора однословных персон)."""
    if mode == "natasha-1":
        from kleidi.pii.ner import persons
        saved, persons().min_tokens = persons().min_tokens, 1
        try:
            return {**evaluate(samples, "natasha"), "mode": mode}
        finally:
            persons().min_tokens = saved
    tp = fp = fn = 0
    per_form: dict[str, list[int]] = {}
    times: list[float] = []
    false_positives: list[str] = []
    for s in samples:
        started = time.perf_counter()
        found = [(m.start, m.end) for m in detect(s.text, fio=mode) if m.kind == "ФИО"]
        times.append((time.perf_counter() - started) * 1000)
        hit = [any(a < e and g < b for a, b in found) for g, e in s.spans]
        tp += sum(hit)
        fn += len(hit) - sum(hit)
        for a, b in found:
            if not any(a < e and g < b for g, e in s.spans):
                fp += 1
                false_positives.append(s.text[a:b])
        if s.form:
            per_form.setdefault(s.form, [0, 0])
            per_form[s.form][0] += sum(hit)
            per_form[s.form][1] += len(hit)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    times.sort()
    return {
        "mode": mode, "tp": tp, "fp": fp, "fn": fn,
        "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3),
        "recall_by_form": {k: round(v[0] / v[1], 3) for k, v in per_form.items()},
        "ms_median": round(statistics.median(times), 3),
        "ms_p95": round(times[int(0.95 * (len(times) - 1))], 3),
        "false_positives": sorted(set(false_positives)),
    }


def to_markdown(results: list[dict], n_pos: int, n_neg: int) -> str:
    names = {"rules": "Правила", "natasha": "Natasha (NER)", "combined": "Правила + Natasha",
             "natasha-1": "Natasha без отбора однословных"}
    lines = [
        f"Набор: {n_pos} текстов с ФИО, {n_neg} текстов без ФИО.", "",
        "| Способ | Точность | Полнота | F1 | Ложные срабатывания | Время, мс (медиана / 95%) |",
        "|---|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(f"| {names[r['mode']]} | {r['precision']:.3f} | {r['recall']:.3f} | "
                     f"{r['f1']:.3f} | {r['fp']} | {r['ms_median']} / {r['ms_p95']} |")
    lines += ["", "Полнота по формам записи:", "",
              "| Форма | " + " | ".join(names[r["mode"]] for r in results) + " |",
              "|---|" + "---|" * len(results)]
    for form in FORMS:
        lines.append(f"| {form} | " + " | ".join(
            f"{r['recall_by_form'].get(form, 0):.2f}" for r in results) + " |")
    for r in results:
        if r["false_positives"]:
            lines += ["", f"Ложные срабатывания ({names[r['mode']]}): "
                      + ", ".join(f"«{x}»" for x in r["false_positives"])]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--n", type=int, default=420, help="число текстов с ФИО")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--out", type=Path, default=Path(__file__).parent / "results")
    args = parser.parse_args()

    samples = build_dataset(args.n, args.seed)
    modes = ["rules"]
    try:
        from kleidi.pii.ner import persons
        persons().load()
        detect("прогрев модели", fio="natasha")
        modes += ["natasha", "combined", "natasha-1"]
    except RuntimeError as exc:
        print(f"Natasha недоступна ({exc}); сравнение только для правил.")
    results = [evaluate(samples, m) for m in modes]

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "fio_compare.json").write_text(
        json.dumps({"n_positive": args.n, "n_negative": len(NEGATIVE_TEXTS), "seed": args.seed,
                    "results": results}, ensure_ascii=False, indent=2), encoding="utf-8")
    md = to_markdown(results, args.n, len(NEGATIVE_TEXTS))
    (args.out / "fio_compare.md").write_text(md, encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
