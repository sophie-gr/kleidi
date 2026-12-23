"""Тесты детектора персональных данных, контрольных сумм и маскирования."""

import random

import pytest

from kleidi.pii import Masker, StreamUnmasker, analyze, detect
from kleidi.pii.validators import account_valid, inn_valid, luhn_valid, snils_valid
from tests.pii_factory import (
    make_account, make_card, make_inn10, make_inn12, make_passport, make_snils,
)

rng = random.Random(42)
BIK = "044525225"


def kinds(text: str) -> list[str]:
    return [m.kind for m in detect(text)]


# --- контрольные суммы -------------------------------------------------------------------

def test_known_valid_identifiers():
    assert inn_valid("7707083893")        # ИНН организации
    assert inn_valid("500100732259")      # ИНН физического лица
    assert snils_valid("112-233-445 95")
    assert luhn_valid("4111 1111 1111 1111")


def test_known_invalid_identifiers():
    assert not inn_valid("7707083894")
    assert not inn_valid("500100732258")
    assert not snils_valid("112-233-445 96")
    assert not luhn_valid("4111 1111 1111 1112")


@pytest.mark.parametrize("_", range(50))
def test_generated_identifiers_are_valid(_):
    assert inn_valid(make_inn10(rng)) and inn_valid(make_inn12(rng))
    assert snils_valid(make_snils(rng))
    assert luhn_valid(make_card(rng))
    assert account_valid(make_account(rng, BIK), BIK)


# --- обнаружение ---------------------------------------------------------------------------

@pytest.mark.parametrize("text, kind", [
    ("ИНН организации 7707083893", "ИНН"),
    ("ИНН сотрудника 500100732259", "ИНН"),
    ("СНИЛС 112-233-445 95", "СНИЛС"),
    ("снилс 11223344595", "СНИЛС"),
    ("Паспорт серии 45 10 № 123456", "ПАСПОРТ"),
    ("паспорт 4510 123456", "ПАСПОРТ"),
    ("Серия и номер 4510 123456", "ПАСПОРТ"),
    ("Серия 4510 номер 123456, выдан ГУ МВД", "ПАСПОРТ"),
    ("Сер. 45 10 № 123456", "ПАСПОРТ"),
    ("Удостоверение личности 4510 123456", "ПАСПОРТ"),
    ("Документ, удостоверяющий личность: 45 10 123456", "ПАСПОРТ"),
    ("45 10 123456 выдан Отделом УФМС России", "ПАСПОРТ"),
    ("карта 4111 1111 1111 1111", "КАРТА"),
    ("тел. +7 (912) 345-67-89", "ТЕЛЕФОН"),
    ("звоните 8 912 345 67 89", "ТЕЛЕФОН"),
    ("почта anna.petrova@example.ru", "EMAIL"),
    ("приказ о приёме Иванова И.И. на работу", "ФИО"),
    ("подготовь письмо И. И. Иванову", "ФИО"),
    ("уведомить Сидорова Петра Алексеевича", "ФИО"),
    ("для Анны Сергеевны Ковалёвой", "ФИО"),
])
def test_detects(text, kind):
    assert kind in kinds(text)


def test_account_with_bik():
    account = make_account(rng, BIK)
    assert "СЧЁТ" in kinds(f"р/с {account}, БИК {BIK}")
    assert "СЧЁТ" in kinds(f"реквизиты: {account} {BIK}")


@pytest.mark.parametrize("text", [
    "Как учесть расходы на обучение работника?",
    "Сумма 1 000 000 руб., срок до 03.11.2026",
    "Номер договора 1234567890",            # 10 цифр, но не ИНН
    "Код 12345678901",                      # 11 цифр, но не СНИЛС
    "Документ № 4510123456 проведён",       # 10 цифр рядом со словом «документ»
    "Счёт 4510123456 выставлен",            # 10 цифр без признаков паспорта
    "Облигации серии БО-07, выпуск 4510 123456",  # «серия» не перед номером
    "ОКВЭД 69.20, КБК 18210102010011000110",
    "Москва, Россия, Налоговый Кодекс",
])
def test_no_false_positives(text):
    assert detect(text) == []


def test_analyze_reports_high_risk_and_codes():
    report = analyze(["СНИЛС 112-233-445 95", "паспорт 4510 123456"])
    assert report.found and report.high_risk
    assert report.codes == ["passport", "snils"]
    assert not analyze(["СНИЛС 112-233-445 95"]).high_risk


# --- маскирование ------------------------------------------------------------------------

def test_mask_and_unmask():
    masker = Masker()
    text = "Письмо Иванову И.И., ИНН 7707083893; копия Иванову И.И."
    masked = masker.mask(text)
    assert "7707083893" not in masked and "Иванову И.И." not in masked
    assert masked.count("[ФИО_1]") == 2 and "[ИНН_1]" in masked  # одинаковые значения — одна метка
    assert masker.unmask(masked) == text


def test_stream_unmasker_handles_split_placeholder():
    masker = Masker()
    masker.mask("ИНН 7707083893")
    unmasker = StreamUnmasker(masker)
    parts = ["Ваш ИНН: [ИН", "Н_1", "], проверьте."]
    out = "".join(unmasker.feed(p) for p in parts) + unmasker.flush()
    assert out == "Ваш ИНН: 7707083893, проверьте."


def test_stream_unmasker_passes_plain_brackets():
    unmasker = StreamUnmasker(Masker())
    out = unmasker.feed("Список [см. приложение] готов") + unmasker.flush()
    assert out == "Список [см. приложение] готов"


@pytest.mark.parametrize("_", range(30))
def test_generated_pii_is_detected_and_masked(_):
    values = [make_inn10(rng), make_inn12(rng), make_snils(rng), make_card(rng)]
    text = (f"ИНН {values[0]}, ИНН физлица {values[1]}, СНИЛС {values[2]}, "
            f"карта {values[3]}, паспорт {make_passport(rng)}")
    masked = Masker().mask(text)
    for v in values:
        assert v not in masked
