#!/usr/bin/env python3
"""Эксперимент: латинские ФИО → транслит → (ru NER | regex-правила).

Цель — понять, что ловит каждый слой на кандидатах:
  1. транслит + regex-правило (фамилия с русским окончанием / инициалы);
  2. транслит + ru NER (ru_core_news_md) на куске-кандидате;
и где ложные срабатывания. Запуск: python3 /tmp/exp_translit.py
"""

from __future__ import annotations

import re
import sys

# ---------------------------------------------------------------- транслит
# Двух- и трёхбуквенные первыми, затем посимвольно; регистр исходного
# символа сохраняем (для NER важны заглавные).
_GRAPHS = [
    ("shch", "щ"), ("sch", "ш"), ("zh", "ж"), ("ch", "ч"), ("sh", "ш"),
    ("ts", "ц"), ("yu", "ю"), ("ya", "я"), ("yo", "ё"), ("kh", "х"),
    ("ii", "ий"),
]
_SINGLE = {
    "a": "а", "b": "б", "v": "в", "g": "г", "d": "д", "e": "е", "z": "з",
    "i": "и", "j": "й", "k": "к", "l": "л", "m": "м", "n": "н", "o": "о",
    "p": "п", "r": "р", "s": "с", "t": "т", "u": "у", "f": "ф", "h": "х",
    "c": "к", "y": "ы", "w": "в", "q": "к", "x": "кс",
}


def translit(word: str) -> str:
    out: list[str] = []
    i = 0
    low = word.lower()
    while i < len(low):
        for graph, cyr in _GRAPHS:
            if low.startswith(graph, i):
                out.append(_match_case(word[i : i + len(graph)], cyr))
                i += len(graph)
                break
        else:
            ch = low[i]
            if ch in _SINGLE:
                out.append(_match_case(word[i], _SINGLE[ch]))
            else:
                out.append(word[i])
            i += 1
    return "".join(out)


def _match_case(src: str, cyr: str) -> str:
    if src.isupper():
        return cyr.upper()
    if src[:1].isupper():
        return cyr[:1].upper() + cyr[1:]
    return cyr


def translit_text(text: str) -> str:
    """Транслитерирует только латинские слова (кириллицу не трогает)."""
    return re.sub(r"[A-Za-z][A-Za-z'\-]*", lambda m: translit(m.group(0)), text)


# ---------------------------------------------------------------- правила
# Окончания русских фамилий — те же, что в plugins/ru_initials.py.
_SURNAME_END = re.compile(
    r"(?:ов|ев|ёв|ин|ын|ский|цкий|ская|цкая|ой|ая|ий|ко|ук|юк|ич|енко|чук|ян|дзе|швили)$",
    re.IGNORECASE,
)

# Кандидат: 2-3 подряд слова с заглавной латиницей (Ivanov AA, Ivanov Ivan Ivanovich)
_CANDIDATE = re.compile(r"\b(?:[A-Z][a-z]+(?:-[A-Z][a-z]+)?)(?:\s+(?:[A-Z]{1,2}(?:\.[A-Z])?\.?|[A-Z][a-z]+)){1,2}\b")

# Форма «фамилия + инициалы»: Ivanov AA / Ivanov A.A.
_INITIALS = re.compile(r"\b([A-Z][a-z]+)\s+([A-Z]{1,2}(?:\.[A-Z])?\.?)\b")


def rule_detect(text: str) -> list[str]:
    """Слой 1: чистые правила по транслиту. Возвращает найденные span-ы."""
    found = []
    for m in _CANDIDATE.finditer(text):
        chunk = m.group(0)
        # фамилия с русским окончанием в транслите — в любом из слов
        words = chunk.split()
        if any(_SURNAME_END.search(translit(w)) for w in words):
            found.append(chunk)
    return found


# ---------------------------------------------------------------- NER
_nlp = None


def nlp():
    global _nlp
    if _nlp is None:
        import spacy

        _nlp = spacy.load("ru_core_news_md")
    return _nlp


def ner_detect(text: str) -> list[tuple[str, str]]:
    """Слой 2: ru NER на транслированном куске-кандидате."""
    out = []
    for m in _CANDIDATE.finditer(text):
        chunk = m.group(0)
        tr = translit_text(chunk)
        doc = nlp()(tr)
        pers = [e.text for e in doc.ents if e.label_ == "PER"]
        if pers:
            out.append((chunk, tr, pers))
    return out


# ---------------------------------------------------------------- тестовые
TP = [
    "Ivanov AA",                      # фамилия + инициалы без точек
    "Ivanov A.A.",                    # фамилия + инициалы с точками
    "Ivanov Ivan Ivanovich",          # полное ФИО, порядок как в русском
    "Petrov I.I.",                    # фамилия + инициалы с точками
    "Sidorov Petr Sergeevich",        # фамилия вперёд
    "Petr Sidorov",                   # имя вперёд, фамилия второй
    "Client: Ivanov V.P. signed it",  # в контексте
    "Contact Ivanoff at desk",        # ??? -ivoff форма (проверим)
]
FP = [
    "Visit Berlin today",
    "Read Python Docs",
    "Hello World",
    "OpenAI GPT 4",
    "Hotel Europa Center",
    "Microsoft Windows Update",
    "San Francisco office",
    "New York times",
    "Use Markdown tables",
]

print("=" * 70)
print("СЛОЙ 1: транслит + regex-правило (окончание фамилии)")
print("=" * 70)
for t in TP:
    print(f"  TP  {t!r:40} → {rule_detect(t)}")
for t in FP:
    hits = rule_detect(t)
    mark = "⚠️ FP" if hits else "ok  "
    print(f"  {mark} {t!r:40} → {hits}")

print()
print("=" * 70)
print("СЛОЙ 2: транслит + ru NER (ru_core_news_md) на кандидате")
print("=" * 70)
for t in TP:
    print(f"  TP  {t!r:40} → {ner_detect(t)}")
for t in FP:
    hits = ner_detect(t)
    mark = "⚠️ FP" if hits else "ok  "
    print(f"  {mark} {t!r:40} → {hits}")
