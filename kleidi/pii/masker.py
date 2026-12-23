"""Маскирование персональных данных перед отправкой в облако и обратная подстановка.

Пример: «Письмо Иванову И.И., ИНН 7707083893» → «Письмо [ФИО_1], ИНН [ИНН_1]».
Таблица соответствий хранится только в памяти на время одного запроса
и нигде не сохраняется. Одинаковые значения получают одинаковую метку,
поэтому модель видит, что речь об одном и том же лице.
"""

from __future__ import annotations

import re

from kleidi.pii.detector import detect

_PLACEHOLDER = re.compile(r"\[[А-ЯЁA-Z]+_\d+\]")
_MAX_PLACEHOLDER_LEN = 20


class Masker:
    def __init__(self) -> None:
        self.mapping: dict[str, str] = {}   # метка → исходное значение
        self._by_value: dict[str, str] = {}
        self._counters: dict[str, int] = {}

    def _placeholder(self, kind: str, value: str) -> str:
        if value not in self._by_value:
            self._counters[kind] = self._counters.get(kind, 0) + 1
            label = f"[{kind}_{self._counters[kind]}]"
            self._by_value[value] = label
            self.mapping[label] = value
        return self._by_value[value]

    def mask(self, text: str) -> str:
        result, pos = [], 0
        for m in detect(text):
            result.append(text[pos:m.start])
            result.append(self._placeholder(m.kind, m.value))
            pos = m.end
        result.append(text[pos:])
        return "".join(result)

    def unmask(self, text: str) -> str:
        return _PLACEHOLDER.sub(lambda m: self.mapping.get(m.group(0), m.group(0)), text)


class StreamUnmasker:
    """Обратная подстановка в потоковом ответе.

    Метка может прийти разрезанной между фрагментами («[ИН» + «Н_1]»),
    поэтому хвост после последней «[» придерживается до получения «]».
    """

    def __init__(self, masker: Masker) -> None:
        self.masker = masker
        self._buffer = ""

    def feed(self, chunk: str) -> str:
        self._buffer += chunk
        cut = self._buffer.rfind("[")
        if cut != -1 and "]" not in self._buffer[cut:] \
                and len(self._buffer) - cut <= _MAX_PLACEHOLDER_LEN:
            ready, self._buffer = self._buffer[:cut], self._buffer[cut:]
        else:
            ready, self._buffer = self._buffer, ""
        return self.masker.unmask(ready)

    def flush(self) -> str:
        ready, self._buffer = self._buffer, ""
        return self.masker.unmask(ready)
