"""Латинские ФИО: кандидаты → транслит → (правило ∘ подтверждение NER).

Проблема: `Ivanov AA`, `Petr Sidorov`, `Ivanova V.P.` не ловит ни regex
(они латиницей), ни ru-модель NER (обучена на кириллице). Прогонять
английскую модель по всему тексту — ×2 по времени и памяти (findings),
поэтому здесь **кандидатный** подход: дешёвая регулярка находит кандидатов,
кандидат транслитерируется в кириллицу и проверяется слоями:

  1. Правило — окончание русской фамилии в транслите (ов/ева/ин/…),
     позиция зависит от формы (см. ниже). Работает всегда, без моделей.
  2. Подтверждение — ru-модель spaCy (`sm` по умолчанию) ТОЛЬКО на
     транслит-куске-кандидате, не на всём тексте. Ленивая загрузка: модель
     платится один раз при первом полном кандидате.

Формы и решения (эксперименты /tmp/exp_translit.py и exp_translit2.py,
7 TP / 9 FP, после правок — 0 FP):

  Форма I  «Ivanov AA», «Ivanova V.P.» — фамилия + инициалы: только
           правило, фамилия — ПЕРВОЕ слово span'а (поэтому «Client
           Ivanov AA» маскируется как «Ivanov AA», без слова «Client»).
           NER здесь не нужен и вреден: sm не подтверждает инициальные
           формы (5/7 TP против 7/7 у md).
  Форма II «Petr Sidorov» (2 слова) — правило: окончание только на
           ВТОРОМ слове (иначе «New York» → «Нев» = FP), затем
           подтверждение NER (убивает «Visit Berlin», «San Francisco»).
  Форма II «Ivanov Ivan Ivanovich» (3 слова) — правило: ≥2 фамильных
           окончания ИЛИ фамильное окончание + патронимичное (-ич/-на);
           затем подтверждение NER. «Our San Francisco» (1 окончание)
           отсекается правилом — sm на транслите его подтверждает.

Границы (честно, задокументированы в findings):
  - «Ivanov Ivan» (2 слова, фамилия первая) — пропуск: правило требует
    окончания на втором слове, иначе ловится «New York»;
  - «Ivanoff» — пропуск: это словарь вариантов клиента (Фаза 5);
  - «IVANOV AA» (заглавными целиком) — пропуск: регистр кандидата;
  - «Cisco IP» — возможный FP («Киско» оканчивается на «ко»):
    безопасная сторона ошибки, задокументирована.

Подключение (privyx.yaml):

    detectors:
      latin_names: {}        # или {confirm: false} — только правила
"""

from __future__ import annotations

import re
import threading
from typing import TYPE_CHECKING, Any

from privyx.core import Context, Detection
from privyx.detectors import Detector

if TYPE_CHECKING:
    from privyx import Privyx

# ------------------------------------------------------------------ транслит
#: Двух- и трёхбуквенные — первыми (порядок важен: shch перед sh и т.п.).
_GRAPHS = [
    ("shch", "щ"), ("sch", "ш"), ("zh", "ж"), ("ch", "ч"), ("sh", "ш"),
    ("ts", "ц"), ("yu", "ю"), ("ya", "я"), ("yo", "ё"), ("kh", "х"),
    ("ii", "ий"),
]
#: Посимвольная таблица. c→к (а «ch» ловит граф), y→ы, w→в, x→кс.
_SINGLE = {
    "a": "а", "b": "б", "v": "в", "g": "г", "d": "д", "e": "е", "z": "з",
    "i": "и", "j": "й", "k": "к", "l": "л", "m": "м", "n": "н", "o": "о",
    "p": "п", "r": "р", "s": "с", "t": "т", "u": "у", "f": "ф", "h": "х",
    "c": "к", "y": "ы", "w": "в", "q": "к", "x": "кс",
}


def _match_case(src: str, cyr: str) -> str:
    """Сохраняем регистр исходного символа — от него зависит NER."""
    if src.isupper():
        return cyr.upper()
    if src[:1].isupper():
        return cyr[:1].upper() + cyr[1:]
    return cyr


def translit(word: str) -> str:
    out: list[str] = []
    i, low = 0, word.lower()
    while i < len(low):
        for graph, cyr in _GRAPHS:
            if low.startswith(graph, i):
                out.append(_match_case(word[i : i + len(graph)], cyr))
                i += len(graph)
                break
        else:
            ch = low[i]
            out.append(_match_case(word[i], _SINGLE[ch]) if ch in _SINGLE else word[i])
            i += 1
    return "".join(out)


def translit_text(text: str) -> str:
    """Транслитерирует только латинские слова; кириллица и знаки не трогаются."""
    return re.sub(r"[A-Za-z][A-Za-z'\-]*", lambda m: translit(m.group(0)), text)


# ------------------------------------------------------------------- правила
#: Окончания русских фамилий. Женские формы (ова/ева/ина) — те же, что
#: добавлены в plugins/ru_initials.py (день 4: «Иванова ВП» не ловился).
_SURNAME_END = re.compile(
    r"(?:ов|ев|ёв|ева|ёва|ова|ин|ын|ина|ына|ский|цкий|ская|цкая|ой|ая|ий|ко|ук|юк|"
    r"ич|енко|чук|ян|дзе|швили)$",
    re.IGNORECASE,
)
#: Патронимичные окончания — НЕ фамилии, но сильный сигнал в 3-словной
#: форме: «Ivanova Maria Ivanovna» (фамилия + имя + отчество).
_PATRONYMIC = re.compile(r"(?:ич|на)$", re.IGNORECASE)

#: Форма I: фамилия + инициалы («Ivanov AA», «Ivanova V.P.»).
_FORM_I = re.compile(
    r"\b([A-Z][a-z]+(?:-[A-Z][a-z]+)?)\s+([A-Z]{1,2}(?:\.[A-Z])?\.?)\b"
)

#: Форма II: 2–3 слова с заглавной латиницей. Заголовочный регистр обязателен
#: (отсев «hello world»). Отрицательный lookahead не даёт поглотить контекст
#: инициальной формы: «Client Ivanov AA» → форме II не соответствует,
#: маскируется формой I как «Ivanov AA».
_FORM_II = re.compile(
    r"\b[A-Z][a-z]+(?:-[A-Z][a-z]+)?(?:\s+[A-Z][a-z]+(?:-[A-Z][a-z]+)?){1,2}"
    r"(?!\s+[A-Z]{1,2}(?:\.[A-Z])?\.?(?![a-z]))"
)


def _end(word: str) -> bool:
    return bool(_SURNAME_END.search(translit(word)))


def _patronymic(word: str) -> bool:
    return bool(_PATRONYMIC.search(translit(word)))


class LatinNamesDetector(Detector):
    """Латинское ФИО → PERSON: транслит + правило, для полных имён — NER-подтверждение."""

    name = "latin_names"

    class Options(Detector.Options):
        """Подтверждение NER — включаемо/выключаемо (для замеров и бедных окружений)."""

        confirm: bool = True  # подтверждать полные имена ru-моделью на транслите
        confirm_model: str = "ru_core_news_sm"  # лёгкая модель: md здесь не нужна

    options: Options

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self._nlp: Any = None
        self._nlp_lock = threading.Lock()

    # ------------------------------------------------------------- NER (lazy)
    def _loaded(self) -> Any:
        """Загружает sm-модель один раз (первый полный кандидат), потокобезопасно."""
        if self._nlp is None:
            with self._nlp_lock:
                if self._nlp is None:
                    import spacy

                    self._nlp = spacy.load(self.options.confirm_model)
        return self._nlp

    # ------------------------------------------------------------- детект
    def detect_sync(self, text: str, context: Context) -> Detection:
        detection = Detection()
        for match in _FORM_I.finditer(text):
            if _end(match.group(1)):  # фамилия — первое слово span'а
                detection.add(match.start(), match.end(), "PERSON", match.group(0))
        for match in _FORM_II.finditer(text):
            words = match.group(0).split()
            if not self._passes_form_ii(words):
                continue
            detection.add(match.start(), match.end(), "PERSON", match.group(0))
        return detection

    def _passes_form_ii(self, words: list[str]) -> bool:
        if len(words) == 2:
            # Окончание только на втором слове: «New York» («Нев» = «ев»)
            # отсекается здесь детерминированно, без NER.
            if not _end(words[1]):
                return False
        else:
            ends = sum(_end(w) for w in words)
            # ≥2 фамильных окончания («Ivanov Ivan Ivanovich») либо
            # фамильное + патронимичное («Ivanova Maria Ivanovna»);
            # «Our San Francisco» (1 окончание) — отсекается.
            if ends < 1 or (ends < 2 and not (ends == 1 and any(_patronymic(w) for w in words))):
                return False

        if not self.options.confirm:
            return True
        doc = self._loaded()(translit_text(" ".join(words)))
        return any(ent.label_ == "PER" for ent in doc.ents)


def setup(app: Privyx) -> None:
    """Точка входа: Privyx вызовет её при загрузке плагина."""
    app.add(LatinNamesDetector)
