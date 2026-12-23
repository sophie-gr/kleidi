"""Модель стоимости владения: только облако, только локальная модель, гибридная схема (п. 3.3).

Исходные данные — eval/tco_params.yaml (у каждого числа указан источник или пометка
«допущение»). Считается:
- ежемесячная стоимость и стоимость за горизонт (по умолчанию 36 месяцев);
- для локальной модели — время ответа и загрузка оборудования (хватит ли мощности);
- чувствительность к доле запросов с ПДн и к уровню облачной модели (Lite / Pro / Max);
- объём токенов, при котором локальная модель становится дешевле облака (точка безубыточности).

Модель учитывает только затраты на работу моделей. Шлюз нужен во всех трёх схемах
и в сравнении не участвует. Снижение рисков (штрафы по 152-ФЗ, утечки) в рублях
не оценивается — это качественный аргумент в тексте ВКР.

Запуск: python -m eval.tco [--params eval/tco_params.yaml]
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

HERE = Path(__file__).parent


@dataclass
class Demand:
    requests_month: float
    tokens_month: float
    pii_share: float


@dataclass
class Scenario:
    name: str
    tier: str
    hardware: str | None
    pii_share: float
    cloud_rub: float
    hardware_rub: float
    electricity_rub: float
    admin_rub: float
    monthly_rub: float
    horizon_rub: float
    local_answer_s: float | None
    local_utilization: float | None


def demand(p: dict, pii_share: float) -> Demand:
    e = p["enterprise"]
    req = e["active_users"] * e["requests_per_user_day"] * e["work_days_month"]
    return Demand(req, req * (e["tokens_in"] + e["tokens_out"]), pii_share)


def cloud_cost(p: dict, tier: str, tokens: float) -> float:
    if tokens <= 0:
        return 0.0
    c = p["cloud"]
    return max(c["min_monthly_rub"], tokens / 1000 * c["tiers"][tier])


def local_parts(p: dict, hw_key: str, requests: float) -> dict:
    """Ежемесячные затраты на локальную модель и показатели производительности."""
    e, loc = p["enterprise"], p["local"]
    hw = loc["hardware"][hw_key]
    answer_s = e["tokens_in"] / hw["prefill_tps"] + e["tokens_out"] / hw["decode_tps"]
    busy_h = requests * answer_s / 3600
    hours_month = 24 * 30
    kwh = (hw["power_load_w"] * busy_h + hw["power_idle_w"] * (hours_month - busy_h)) / 1000
    work_h = e["work_days_month"] * 8
    return {
        "hardware": hw["price_rub"] / loc["amortization_months"],
        "electricity": kwh * loc["electricity_rub_kwh"],
        "admin": loc["admin_rate_rub_hour"] * (loc["admin_monthly_hours"]
                                               + loc["admin_setup_hours"] / p["horizon_months"]),
        "answer_s": answer_s,
        "utilization": busy_h / work_h,     # доля рабочего времени, когда модель занята
    }


def scenarios(p: dict, pii_share: float) -> list[Scenario]:
    d = demand(p, pii_share)
    H = p["horizon_months"]
    out = []
    for tier in p["cloud"]["tiers"]:
        c = cloud_cost(p, tier, d.tokens_month)
        out.append(Scenario("Только облако", tier, None, pii_share, c, 0, 0, 0, c, c * H, None, None))
    for hw in p["local"]["hardware"]:
        lp = local_parts(p, hw, d.requests_month)
        m = lp["hardware"] + lp["electricity"] + lp["admin"]
        out.append(Scenario("Только локальная модель", "—", hw, pii_share, 0, lp["hardware"],
                            lp["electricity"], lp["admin"], m, m * H, lp["answer_s"], lp["utilization"]))
    for tier in p["cloud"]["tiers"]:
        for hw in p["local"]["hardware"]:
            lp = local_parts(p, hw, d.requests_month * pii_share)
            c = cloud_cost(p, tier, d.tokens_month * (1 - pii_share))
            m = c + lp["hardware"] + lp["electricity"] + lp["admin"]
            out.append(Scenario("Гибридная схема", tier, hw, pii_share, c, lp["hardware"],
                                lp["electricity"], lp["admin"], m, m * H, lp["answer_s"], lp["utilization"]))
    return out


def break_even_tokens(p: dict, tier: str, hw: str) -> float:
    """Объём токенов в месяц, при котором локальная модель дешевле облака.

    Затраты на локальную модель почти не зависят от объёма (оборудование, обслуживание),
    облако — линейно. Электроэнергия под нагрузкой учитывается приближённо.
    """
    lp = local_parts(p, hw, 0)
    fixed = lp["hardware"] + lp["electricity"] + lp["admin"]
    price = p["cloud"]["tiers"][tier] / 1000
    return max(fixed, p["cloud"]["min_monthly_rub"]) / price


def _rub(x: float) -> str:
    return f"{x:,.0f}".replace(",", " ") + " ₽"


def to_markdown(p: dict, base: list[Scenario], sens: dict[float, list[Scenario]]) -> str:
    e = p["enterprise"]
    d = demand(p, e["pii_share"])
    hw_names = {k: v["name"] for k, v in p["local"]["hardware"].items()}
    lines = [
        f"**Профиль:** {e['name']}, {e['employees']} сотрудников, из них {e['active_users']} пользуются ИИ; "
        f"{e['requests_per_user_day']} запросов в день на человека, {e['work_days_month']} рабочий день; "
        f"{e['tokens_in']} + {e['tokens_out']} токенов на запрос; доля запросов с ПДн {e['pii_share']:.0%}.",
        f"**Нагрузка:** {d.requests_month:,.0f} запросов и {d.tokens_month / 1e6:.2f} млн токенов в месяц."
        .replace(",", " "), "",
        f"**Стоимость при доле ПДн {e['pii_share']:.0%}** (горизонт {p['horizon_months']} мес.)", "",
        "| Схема | Облако | Оборудование | ₽ в месяц | ₽ за горизонт | Время ответа локальной модели | Загрузка оборудования |",
        "|---|---|---|---|---|---|---|",
    ]
    for s in base:
        lines.append(
            f"| {s.name} | {s.tier} | {hw_names.get(s.hardware, '—')} | {_rub(s.monthly_rub)} | "
            f"{_rub(s.horizon_rub)} | {f'{s.local_answer_s:.0f} с' if s.local_answer_s else '—'} | "
            f"{f'{s.local_utilization:.0%}' if s.local_utilization is not None else '—'} |")
    lines += ["", "**Состав ежемесячных затрат (гибридная схема, Lite)**", "",
              "| Оборудование | Облако | Амортизация | Электроэнергия | Обслуживание | Итого |", "|---|---|---|---|---|---|"]
    for s in base:
        if s.name == "Гибридная схема" and s.tier == "Lite":
            lines.append(f"| {hw_names[s.hardware]} | {_rub(s.cloud_rub)} | {_rub(s.hardware_rub)} | "
                         f"{_rub(s.electricity_rub)} | {_rub(s.admin_rub)} | {_rub(s.monthly_rub)} |")
    lines += ["", "**Чувствительность к доле запросов с ПДн** (₽ в месяц; гибридная схема на мини-ПК)", "",
              "| Доля ПДн | Только облако, Lite | Гибрид, Lite | Только облако, Pro | Гибрид, Pro | Только облако, Max | Гибрид, Max |",
              "|---|---|---|---|---|---|---|"]
    for share, ss in sens.items():
        get = lambda n, t: next(x for x in ss if x.name == n and x.tier == t  # noqa: E731
                                and x.hardware in (None, "mini_pc")).monthly_rub
        lines.append(f"| {share:.0%} | " + " | ".join(
            _rub(get(n, t)) for t in ("Lite", "Pro", "Max") for n in ("Только облако", "Гибридная схема")) + " |")
    lines += ["", "**Точка безубыточности** — объём, при котором своё оборудование дешевле облака", "",
              "| Облачная модель | Мини-ПК | ПК с видеокартой |", "|---|---|---|"]
    for tier in p["cloud"]["tiers"]:
        row = [f"{break_even_tokens(p, tier, hw) / 1e6:.1f} млн токенов/мес." for hw in ("mini_pc", "gpu_pc")]
        lines.append(f"| {tier} | " + " | ".join(row) + " |")
    lines.append(f"\nТекущий объём предприятия: {d.tokens_month / 1e6:.2f} млн токенов в месяц.")
    return "\n".join(lines) + "\n"


def run(params: Path | None = None, out: Path | None = None) -> dict:
    p = yaml.safe_load((params or HERE / "tco_params.yaml").read_text(encoding="utf-8"))
    base = scenarios(p, p["enterprise"]["pii_share"])
    sens = {s: scenarios(p, s) for s in p["enterprise"]["pii_share_sensitivity"]}
    res = {"params": p, "base": [asdict(s) for s in base],
           "sensitivity": {str(k): [asdict(s) for s in v] for k, v in sens.items()},
           "break_even_tokens": {t: {hw: break_even_tokens(p, t, hw) for hw in p["local"]["hardware"]}
                                 for t in p["cloud"]["tiers"]}}
    out = out or HERE / "results"
    out.mkdir(parents=True, exist_ok=True)
    (out / "tco.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "tco.md").write_text(to_markdown(p, base, sens), encoding="utf-8")
    return res


def main() -> None:
    parser = argparse.ArgumentParser(description="Модель стоимости владения")
    parser.add_argument("--params", type=Path, default=HERE / "tco_params.yaml")
    args = parser.parse_args()
    run(args.params)
    print((HERE / "results" / "tco.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
