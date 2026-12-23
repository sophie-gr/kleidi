"""Тесты поиска ФИО моделью Natasha (пропускаются, если natasha не установлена)."""

import pytest

from kleidi.pii import Masker, detector
from kleidi.pii.detector import detect


@pytest.fixture
def mode():
    yield detector.configure
    detector.configure("rules")


def test_unknown_mode_is_rejected():
    with pytest.raises(ValueError):
        detector.configure("magic")


def test_combined_is_default():
    from kleidi.config import PiiConfig
    assert PiiConfig().fio_detector == "combined"


def test_combined_falls_back_to_rules_without_natasha(monkeypatch, mode, caplog):
    from kleidi.pii import ner

    def unavailable(self):
        raise ner.NatashaUnavailable("нет библиотеки")

    monkeypatch.setattr(ner.NatashaPersons, "load", unavailable)
    assert mode("combined") == "rules"
    assert detector.fio_mode() == "rules"
    assert "natasha" in caplog.text
    with pytest.raises(ner.NatashaUnavailable):
        mode("natasha")


def test_rules_mode_misses_name_without_patronymic():
    assert [m for m in detect("Напиши Анне Ковалёвой", fio="rules") if m.kind == "ФИО"] == []


natasha = pytest.importorskip("natasha")


def test_natasha_finds_name_surname():
    found = [m.value for m in detect("Напиши напоминание Анне Ковалёвой о сдаче отчёта", fio="natasha")]
    assert found == ["Анне Ковалёвой"]


def test_single_word_persons_are_filtered():
    # «Подготовь» модель считает персоной; однословные совпадения отбрасываются
    assert detect("Подготовь шаблон приказа.", fio="natasha") == []


def test_combined_keeps_rules_and_other_pii(mode):
    mode("combined")
    text = "Сидоров П.А. и Анна Ковалёва, ИНН 7707083893"
    kinds = [(m.kind, m.value) for m in detect(text)]
    assert ("ФИО", "Сидоров П.А.") in kinds and ("ФИО", "Анна Ковалёва") in kinds
    assert ("ИНН", "7707083893") in kinds


def test_masker_uses_configured_mode(mode):
    mode("combined")
    assert Masker().mask("Напиши Анне Ковалёвой") == "Напиши [ФИО_1]"
    mode("rules")
    assert Masker().mask("Напиши Анне Ковалёвой") == "Напиши Анне Ковалёвой"
