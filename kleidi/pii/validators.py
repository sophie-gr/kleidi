"""Проверка контрольных сумм российских идентификаторов.

Контрольная сумма отсекает случайные последовательности цифр (номера
документов, суммы, даты), которые совпадают с идентификатором по длине.
Это главное отличие детектора от простого поиска по шаблону.
"""

from __future__ import annotations


def _digits(value: str) -> list[int]:
    return [int(c) for c in value if c.isdigit()]


def inn_valid(value: str) -> bool:
    """ИНН: 10 цифр (организация) или 12 цифр (физическое лицо)."""
    d = _digits(value)

    def check(weights: list[int], n: int) -> int:
        return sum(w * x for w, x in zip(weights, d[:n])) % 11 % 10

    if len(d) == 10:
        return check([2, 4, 10, 3, 5, 9, 4, 6, 8], 9) == d[9]
    if len(d) == 12:
        return (check([7, 2, 4, 10, 3, 5, 9, 4, 6, 8], 10) == d[10]
                and check([3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8], 11) == d[11])
    return False


def snils_control(first9: list[int]) -> int:
    total = sum(x * (9 - i) for i, x in enumerate(first9))
    if total < 100:
        return total
    if total in (100, 101):
        return 0
    rest = total % 101
    return 0 if rest == 100 else rest


def snils_valid(value: str) -> bool:
    """СНИЛС: 11 цифр, последние две — контрольное число."""
    d = _digits(value)
    if len(d) != 11:
        return False
    number = int("".join(map(str, d[:9])))
    if number <= 1001998:  # для малых номеров контрольное число не определено
        return False
    return snils_control(d[:9]) == d[9] * 10 + d[10]


def luhn_valid(value: str) -> bool:
    """Номер банковской карты: алгоритм Луна."""
    d = _digits(value)
    if not 13 <= len(d) <= 19:
        return False
    total = 0
    for i, x in enumerate(reversed(d)):
        if i % 2 == 1:
            x *= 2
            if x > 9:
                x -= 9
        total += x
    return total % 10 == 0


ACCOUNT_WEIGHTS = [7, 1, 3] * 8


def account_valid(account: str, bik: str) -> bool:
    """Расчётный счёт (20 цифр): ключевание по трём последним цифрам БИК."""
    a, b = _digits(account), _digits(bik)
    if len(a) != 20 or len(b) != 9:
        return False
    digits = b[-3:] + a
    return sum(w * x for w, x in zip(ACCOUNT_WEIGHTS, digits)) % 10 == 0
