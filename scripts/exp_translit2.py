#!/usr/bin/env python3
"""Эксперимент 2: ru_core_news_sm как «подтверждающий» слой + цена памяти.

Правило (окончание фамилии по транслиту) ∧ NER на транслите:
  - sm vs md на одних и тех же кандидатах (TP/FP);
  - RSS процесса до/после загрузки модели, время загрузки.
"""
from __future__ import annotations

import re
import resource
import time

# ---------------- транслит и правила (дубликат из exp_translit.py) ------------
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


def _match_case(src: str, cyr: str) -> str:
    if src.isupper():
        return cyr.upper()
    if src[:1].isupper():
        return cyr[:1].upper() + cyr[1:]
    return cyr


def translit(word: str) -> str:
    out, i, low = [], 0, word.lower()
    while i < len(low):
        for graph, cyr in _GRAPHS:
            if low.startswith(graph, i):
                out.append(_match_case(word[i : i + len(graph)], cyr))
                i += len(graph)
                break
        else:
            out.append(_match_case(word[i], _SINGLE.get(low[i], low[i])) if low[i] in _SINGLE else word[i])
            i += 1
    return "".join(out)


def translit_text(text: str) -> str:
    return re.sub(r"[A-Za-z][A-Za-z'\-]*", lambda m: translit(m.group(0)), text)


_SURNAME_END = re.compile(
    r"(?:ов|ев|ёв|ин|ын|ский|цкий|ская|цкая|ой|ая|ий|ко|ук|юк|ич|енко|чук|ян|дзе|швили)$",
    re.IGNORECASE,
)
_CANDIDATE = re.compile(
    r"\b(?:[A-Z][a-z]+(?:-[A-Z][a-z]+)?)(?:\s+(?:[A-Z]{1,2}(?:\.[A-Z])?\.?|[A-Z][a-z]+)){1,2}\b"
)


def rule_detect(text: str) -> bool:
    for m in _CANDIDATE.finditer(text):
        if any(_SURNAME_END.search(translit(w)) for w in m.group(0).split()):
            return True
    return False


# ---------------- тестовые ---------------------------------------------------
TP = [
    "Ivanov AA", "Ivanov A.A.", "Ivanov Ivan Ivanovich", "Petrov I.I.",
    "Sidorov Petr Sergeevich", "Petr Sidorov", "Client: Ivanov V.P. signed it",
]
FP = [
    "Visit Berlin today", "Read Python Docs", "Hello World", "OpenAI GPT 4",
    "Hotel Europa Center", "Microsoft Windows Update", "San Francisco office",
    "New York times", "Use Markdown tables",
]


def rss_mb() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def run(model: str):
    import spacy

    t0 = time.monotonic()
    nlp = spacy.load(model)
    load_s = time.monotonic() - t0
    print(f"\n--- модель {model}: загрузка {load_s:.2f} с, RSS {rss_mb():.0f} МБ")

    tp = fp = 0
    for t in TP + FP:
        rule = rule_detect(t)
        ner_ok = False
        for m in _CANDIDATE.finditer(t):
            doc = nlp(translit_text(m.group(0)))
            if any(e.label_ == "PER" for e in doc.ents):
                ner_ok = True
        verdict = rule and ner_ok
        expect = t in TP
        mark = "ok " if verdict == expect else ("FP!" if verdict else "MISS")
        tp += int(expect and verdict)
        fp += int(not expect and verdict)
        print(f"  {mark} rule={rule!s:5} ner={ner_ok!s:5} {t!r}")
    print(f"  ИТОГО: TP {tp}/{len(TP)}, FP {fp}/{len(FP)}")


if __name__ == "__main__":
    print(f"RSS до загрузки моделей: {rss_mb():.0f} МБ")
    run("ru_core_news_sm")
    run("ru_core_news_md")
