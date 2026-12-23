"""Поиск ФИО нейросетевой моделью Natasha (необязательный компонент).

Natasha (проект natasha.github.io) — открытая библиотека обработки русского
языка; модель NER из пакета slovnet размером около 27 МБ работает на процессоре
и не требует видеокарты. В отличие от правил detector.py, которые опираются
на отчество и инициалы, модель находит и сочетания «Имя Фамилия»
(«Анна Ковалёва»), но может ошибаться на словах с заглавной буквы.

Устанавливается вместе со шлюзом (requirements.txt).
Режим: kleidi.yaml → pii.fio_detector: combined (по умолчанию) | natasha | rules
"""

from __future__ import annotations

import threading

#: однословные «персоны» модели отбрасываются: это чаще всего глагол
#: в начале предложения («Подготовь …») или обращение, а не ФИО
MIN_TOKENS = 2


class NatashaUnavailable(RuntimeError):
    """Библиотека natasha не установлена."""


class NatashaPersons:
    """Ленивая обёртка над моделью: загружается при первом обращении (~1 с)."""

    def __init__(self, min_tokens: int = MIN_TOKENS) -> None:
        self.min_tokens = min_tokens
        self._lock = threading.Lock()
        self._segmenter = None
        self._tagger = None

    def load(self) -> None:
        if self._tagger is not None:
            return
        with self._lock:
            if self._tagger is not None:
                return
            try:
                from natasha import NewsEmbedding, NewsNERTagger, Segmenter
            except ImportError as exc:
                raise NatashaUnavailable(
                    "Для pii.fio_detector: natasha нужна библиотека natasha: "
                    "pip install -r requirements.txt") from exc
            self._segmenter = Segmenter()
            self._tagger = NewsNERTagger(NewsEmbedding())

    def find(self, text: str) -> list[tuple[int, int]]:
        """Позиции (начало, конец) найденных персон."""
        from natasha import Doc

        self.load()
        doc = Doc(text)
        doc.segment(self._segmenter)
        doc.tag_ner(self._tagger)
        return [(s.start, s.stop) for s in doc.spans
                if s.type == "PER" and len(s.text.split()) >= self.min_tokens]


_instance: NatashaPersons | None = None


def persons() -> NatashaPersons:
    global _instance
    if _instance is None:
        _instance = NatashaPersons()
    return _instance
