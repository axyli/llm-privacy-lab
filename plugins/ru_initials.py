"""Кастомный детектор Privyx: ФИО в форме «Фамилия И.О.» и «Фамилия ИО».

Штатный regex-детектор ловит только полные ФИО из 3–4 слов. Форма с
инициалами («Иванов В.П.», «Иванов В. П.», «Иванов ВП») в него не попадает.

Подключение (privyx.yaml):

    plugins:
      paths: [./plugins]

    detectors:
      regex: { ... }
      ru_initials: {}          # имя записи = name класса

Детектор не форкает Privyx: это обычный плагин, который регистрирует
класс в приложении через setup(app).
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from privyx.core import Context, Detection
from privyx.detectors import Detector

if TYPE_CHECKING:
    from privyx import Privyx

#: Типичные окончания русских фамилий. Нужны, чтобы «Москва РФ» не считалось
#: ФИО: форму «Иванов ВП» (две заглавные без точек) от аббревиатуры
#: отличает только фамильная основа. Женские формы (ова/ева/ина) добавлены
#: 10.12.2026 (день 4): «Иванова ВП» без точек не ловился.
_SURNAME = re.compile(
    r"(?:ов|ев|ёв|ева|ёва|ова|ин|ын|ина|ына|ский|цкий|ская|цкая|ой|ая|ий|ко|ук|юк|ич|енко|чук|ян|дзе|швили)$",
    re.IGNORECASE,
)

#: Иванов В.П. | Иванов В. П. | Иванов ВП
_NAME = re.compile(
    r"""
    \b
    [А-ЯЁ][а-яё]+(?:-[А-ЯЁ][а-яё]+)?        # Фамилия
    \s+
    (?:
        [А-ЯЁ]\.\s?[А-ЯЁ]\.                # инициалы с точками
      | [А-ЯЁ]{2}                          # инициалы без точек: ВП
    )
    (?![\wА-Яа-яЁё])                       # не часть более длинного слова; после точки \b не работает
    """,
    re.VERBOSE,
)


class RuInitialsDetector(Detector):
    """Фамилия + инициалы → сущность PERSON."""

    name = "ru_initials"

    def detect_sync(self, text: str, context: Context) -> Detection:
        detection = Detection()
        for match in _NAME.finditer(text):
            value = match.group(0)
            surname = value.split()[0]
            # «Москва РФ», «Россия РФ» и прочие аббревиатуры отсекаем:
            # без точек требуем фамильное окончание.
            if "." not in value and not _SURNAME.search(surname):
                continue
            detection.add(match.start(), match.end(), "PERSON", value)
        return detection


def setup(app: Privyx) -> None:
    """Точка входа плагина: Privyx вызовет её при загрузке."""
    app.add(RuInitialsDetector)
