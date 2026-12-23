"""Генераторы синтетических персональных данных с корректными контрольными суммами.

Используются в автотестах и при построении синтетического набора
для оценки детектора (п. 3.3). Реальные персональные данные не используются.
"""

from __future__ import annotations

import random

from kleidi.pii.validators import ACCOUNT_WEIGHTS, snils_control


def make_inn10(rng: random.Random) -> str:
    d = [rng.randint(0, 9) for _ in range(9)]
    d[0] = rng.randint(1, 9)
    d.append(sum(w * x for w, x in zip([2, 4, 10, 3, 5, 9, 4, 6, 8], d)) % 11 % 10)
    return "".join(map(str, d))


def make_inn12(rng: random.Random) -> str:
    d = [rng.randint(0, 9) for _ in range(10)]
    d[0] = rng.randint(1, 9)
    d.append(sum(w * x for w, x in zip([7, 2, 4, 10, 3, 5, 9, 4, 6, 8], d)) % 11 % 10)
    d.append(sum(w * x for w, x in zip([3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8], d)) % 11 % 10)
    return "".join(map(str, d))


def make_snils(rng: random.Random, formatted: bool = True) -> str:
    d = [rng.randint(0, 9) for _ in range(9)]
    d[0] = rng.randint(1, 9)
    ctrl = snils_control(d)
    s = "".join(map(str, d))
    return f"{s[:3]}-{s[3:6]}-{s[6:9]} {ctrl:02d}" if formatted else f"{s}{ctrl:02d}"


def make_card(rng: random.Random, sep: str = " ") -> str:
    d = [4] + [rng.randint(0, 9) for _ in range(14)]
    total = 0
    for i, x in enumerate(reversed(d)):
        if i % 2 == 0:  # позиции, которые удваиваются после добавления контрольной цифры
            x *= 2
            if x > 9:
                x -= 9
        total += x
    d.append((10 - total % 10) % 10)
    s = "".join(map(str, d))
    return sep.join(s[i:i + 4] for i in range(0, 16, 4))


def make_account(rng: random.Random, bik: str) -> str:
    base = [4, 0, 7, 0, 2, 8, 1, 0] + [rng.randint(0, 9) for _ in range(12)]
    digits = [int(c) for c in bik[-3:]] + base
    for k in range(10):  # подбор контрольного разряда (9-я цифра счёта)
        digits[3 + 8] = k
        if sum(w * x for w, x in zip(ACCOUNT_WEIGHTS, digits)) % 10 == 0:
            break
    return "".join(map(str, digits[3:]))


def make_passport(rng: random.Random) -> str:
    return f"{rng.randint(10, 99)} {rng.randint(10, 99)} {rng.randint(100000, 999999)}"
