"""Голый СНИЛС (11 цифр подряд) — с проверкой контрольной суммы.

Форматный СНИЛС (``XXX-XXX-XXX XX``) ловит regex-паттерн в ``privyx.yaml``;
здесь — случай без разделителей, который иначе неотличим от 11-значного
телефона. Контрольная сумма (9 первых цифр × веса 9..1, остаток mod 101,
официальное правило: остаток 100 → «00») отсекает случайные числа: шанс,
что телефон пройдёт проверку, ~1/101.

Синтетические фикстуры лаборатории с заведомо неверной контрольной суммой
(``12345678900``) детектор НЕ маскирует — это не СНИЛС, и это проверяется
отдельным кейсом в docs/manual-tests.md.
"""

from __future__ import annotations

import re

from privyx.core import Context, Detection
from privyx.detectors import Detector

#: Ровно 11 цифр, не часть более длинной последовательности.
_CANDIDATE = re.compile(r"(?<!\d)\d{11}(?!\d)")


def _valid(digits: str) -> bool:
    """Контрольная сумма СНИЛС сходится (последние 2 цифры = остаток mod 101)."""
    if digits == "0" * 11:
        return False  # «00000000000» формально сходится, но это не СНИЛС
    total = sum(int(d) * w for d, w in zip(digits[:9], range(9, 0, -1)))
    rest = total % 101
    control = 0 if rest == 100 else rest  # официально: остаток 100 → «00»
    return digits[9:] == f"{control:02d}"


class RuSnilsDetector(Detector):
    """Голый СНИЛС (11 цифр) → сущность SNILS, если сходится контрольная сумма."""

    name = "ru_snils"

    def detect_sync(self, text: str, context: Context) -> Detection:
        detection = Detection()
        for match in _CANDIDATE.finditer(text):
            digits = match.group(0)
            if _valid(digits):
                detection.add(match.start(), match.end(), "SNILS", digits)
        return detection


def setup(app) -> None:
    """Точка входа: Privyx вызовет её при загрузке плагина."""
    app.add(RuSnilsDetector)
