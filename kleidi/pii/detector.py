"""Детектор персональных данных в тексте запроса (FR-07, FR-08).

Распознаются российские идентификаторы, которых нет в Microsoft Presidio
(паспорт РФ, ИНН, СНИЛС), а также номера карт, расчётные счета, телефоны,
адреса электронной почты и ФИО. Числовые идентификаторы проверяются по
контрольным суммам; паспорт распознаётся только в контексте («паспорт», «серия»,
«удостоверение личности», «выдан»);
ФИО — правилами (по инициалам и отчеству) и моделью NER Natasha
(pii.fio_detector в kleidi.yaml, по умолчанию combined). Качество детектора
измеряется на синтетическом наборе данных (п. 3.3).
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from kleidi.pii.validators import account_valid, inn_valid, luhn_valid, snils_valid

#: латинские коды типов — для заголовков HTTP и журнала аудита
KIND_CODES = {"ФИО": "fio", "ИНН": "inn", "СНИЛС": "snils", "ПАСПОРТ": "passport",
              "КАРТА": "card", "СЧЁТ": "account", "ТЕЛЕФОН": "phone", "EMAIL": "email"}

#: особо чувствительные сведения: никогда не уходят в облако даже маскированными (R3)
HIGH_RISK = {"ПАСПОРТ", "КАРТА"}


@dataclass(frozen=True)
class PiiMatch:
    kind: str
    start: int
    end: int
    value: str

    @property
    def high_risk(self) -> bool:
        return self.kind in HIGH_RISK


@dataclass(frozen=True)
class PiiReport:
    matches: tuple[PiiMatch, ...]

    @property
    def found(self) -> bool:
        return bool(self.matches)

    @property
    def high_risk(self) -> bool:
        return any(m.high_risk for m in self.matches)

    @property
    def kinds(self) -> list[str]:
        return sorted({m.kind for m in self.matches})

    @property
    def codes(self) -> list[str]:
        return sorted({KIND_CODES[m.kind] for m in self.matches})


log = logging.getLogger("kleidi.pii")

_UP, _LO = "А-ЯЁ", "а-яё"
_NAME = rf"[{_UP}][{_LO}]+(?:-[{_UP}][{_LO}]+)?"
_PATRONYMIC = rf"[{_UP}][{_LO}]+(?:ович|евич|ич)(?:а|у|ем|е)?|[{_UP}][{_LO}]+(?:овн|евн|ичн)(?:а|ы|е|у|ой)"

_PASSPORT_NUMBER = r"\b\d{2}\s?\d{2}\s?(?:(?:№|N|номер)\s?)?\d{6}\b"
_PASSPORT_BEFORE = (r"паспорт\w*|сери[яиюей]\b|сер\.|удостоверени\w*\s+личност\w*"
                    r"|удостоверяющ\w*\s+личност\w*")

# Порядок важен: при пересечении остаётся совпадение, найденное раньше.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("EMAIL", re.compile(r"(?P<value>\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b)")),
    # серия и номер паспорта (10 цифр) распознаются только в контексте: перед номером —
    # «паспорт», «серия», «сер.», «удостоверение личности», «документ, удостоверяющий
    # личность»; после номера — «выдан». Без контекста 10 цифр неотличимы от ИНН и
    # номеров документов, поэтому ложных срабатываний было бы слишком много.
    ("ПАСПОРТ", re.compile(
        rf"(?i:{_PASSPORT_BEFORE})\D{{0,30}}?(?P<value>{_PASSPORT_NUMBER})")),
    ("ПАСПОРТ", re.compile(rf"(?P<value>{_PASSPORT_NUMBER})\D{{0,25}}?(?i:выдан)")),
    ("КАРТА", re.compile(r"(?<![\d-])(?P<value>\d{4}(?:[ -]?\d{4}){2}[ -]?\d{4}(?:\d{0,3}))(?![\d-])")),
    ("СЧЁТ", re.compile(r"(?<!\d)(?P<value>\d{20})(?!\d)")),
    ("СНИЛС", re.compile(r"(?<![\d-])(?P<value>\d{3}-\d{3}-\d{3}[ -]\d{2}|\d{11})(?![\d-])")),
    ("ИНН", re.compile(r"(?<!\d)(?P<value>\d{12}|\d{10})(?!\d)")),
    ("ТЕЛЕФОН", re.compile(
        r"(?<!\d)(?P<value>(?:\+7|8)[\s(-]*\d{3}[\s)-]*\d{3}[\s-]*\d{2}[\s-]*\d{2})(?!\d)")),
    ("ФИО", re.compile(
        rf"(?P<value>(?:{_NAME}\s+){{1,2}}(?:{_PATRONYMIC})(?:\s+{_NAME})?"
        rf"|{_NAME}\s+[{_UP}]\.\s?[{_UP}]\."
        rf"|[{_UP}]\.\s?[{_UP}]\.\s?{_NAME})")),
]

_BIK = re.compile(r"(?<!\d)(04\d{7})(?!\d)")
_ACCOUNT_CONTEXT = re.compile(r"(?i)(?:р/с|к/с|сч[её]т|account)")


def _valid(kind: str, value: str, text: str, start: int, biks: list[str]) -> bool:
    if kind == "ИНН":
        return inn_valid(value)
    if kind == "СНИЛС":
        return snils_valid(value)
    if kind == "КАРТА":
        return luhn_valid(value)
    if kind == "СЧЁТ":
        if biks:
            return any(account_valid(value, b) for b in biks)
        return bool(_ACCOUNT_CONTEXT.search(text[max(0, start - 30):start]))
    return True


#: способы поиска ФИО: rules — правила, natasha — только модель NER,
#: combined — правила, а затем модель для того, что правила не нашли (по умолчанию)
FIO_MODES = ("rules", "natasha", "combined")
_fio_mode = "rules"


def configure(fio_mode: str = "combined") -> str:
    """Выбрать способ поиска ФИО для всего процесса (вызывается при запуске шлюза).

    Возвращает действующий способ. Если для combined не установлена библиотека
    natasha, шлюз работает по правилам и пишет предупреждение в журнал: поиск
    ПДн остаётся включённым, теряются только ФИО без отчества и инициалов.
    Для natasha без библиотеки — ошибка запуска: других способов найти ФИО
    в этом режиме нет.
    """
    global _fio_mode
    if fio_mode not in FIO_MODES:
        raise ValueError(f"pii.fio_detector: ожидается одно из {FIO_MODES}, получено {fio_mode!r}")
    if fio_mode != "rules":
        from kleidi.pii.ner import NatashaUnavailable, persons
        try:
            persons().load()  # ошибка установки видна сразу при запуске, а не на первом запросе
        except NatashaUnavailable:
            if fio_mode == "natasha":
                raise
            log.warning("Библиотека natasha не установлена (pip install -r requirements.txt): "
                        "ФИО ищутся только правилами (pii.fio_detector: rules)")
            fio_mode = "rules"
    _fio_mode = fio_mode
    return fio_mode


def fio_mode() -> str:
    return _fio_mode


def detect(text: str, fio: str | None = None) -> list[PiiMatch]:
    """Найти персональные данные; совпадения не пересекаются.

    fio — способ поиска ФИО для этого вызова (по умолчанию — заданный configure()).
    """
    mode = fio or _fio_mode
    biks = _BIK.findall(text)
    found: list[PiiMatch] = []

    def overlaps(start: int, end: int) -> bool:
        return any(start < f.end and f.start < end for f in found)

    for kind, pattern in _PATTERNS:
        if kind == "ФИО" and mode == "natasha":
            continue
        for m in pattern.finditer(text):
            start, end = m.span("value")
            value = m.group("value")
            if overlaps(start, end):
                continue
            if _valid(kind, value, text, start, biks):
                found.append(PiiMatch(kind, start, end, value))
    if mode in ("natasha", "combined"):
        from kleidi.pii.ner import persons
        for start, end in persons().find(text):
            if not overlaps(start, end):
                found.append(PiiMatch("ФИО", start, end, text[start:end]))
    return sorted(found, key=lambda p: p.start)


def analyze(texts: list[str]) -> PiiReport:
    """Проверить все сообщения запроса."""
    return PiiReport(tuple(m for t in texts for m in detect(t)))
