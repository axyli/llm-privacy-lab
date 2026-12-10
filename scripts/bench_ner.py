#!/usr/bin/env python3
"""A/B/N-бенчмарк прокси: без NER / spaCy sm / spaCy md, разные размеры запроса."""
import json
import time
import urllib.request

PROXIES = {
    "без NER": 8011,
    "NER sm": 8012,
    "NER md": 8010,
}
AUDIT = "/home/tigrenka/.privyx/audit.log"

PARAGRAPH = (
    "Клиент Иванов Иван Иванович из Москвы, email ivan.petrov@acme-corp.ru, "
    "тел +7 999 123-45-67, подписант Иванов В.П. Обсудили договор с ООО «Ромашка» "
    "и поставку оборудования в Санкт-Петербург. "
)


def make_payload(size: int) -> str:
    body = (PARAGRAPH * (size // len(PARAGRAPH) + 1))[:size]
    return json.dumps(
        {"model": "m", "messages": [{"role": "user", "content": body}]},
        ensure_ascii=False,
    ).encode()


def last_transform_ms() -> float | None:
    last = None
    with open(AUDIT, encoding="utf-8") as fh:
        for line in fh:
            if '"event": "proxy.request"' in line:
                last = line
    if last is None:
        return None
    try:
        return float(json.loads(last).get("transform_ms"))
    except (ValueError, TypeError):
        return None


def run(port: int, payload: bytes) -> tuple[float, float | None]:
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/v1/chat/completions",
        data=payload,
        headers={"Content-Type": "application/json", "Authorization": "Bearer test-key-lab"},
    )
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=300) as resp:
        resp.read()
    wall = (time.perf_counter() - t0) * 1000
    return wall, last_transform_ms()


sizes = [2_000, 20_000, 100_000, 500_000]
print(f"{'размер':>9} | {'вариант':<9} | {'стенка, мс':>10} | {'transform, мс':>13}")
print("-" * 52)
for size in sizes:
    payload = make_payload(size)
    for label, port in PROXIES.items():
        wall, tr = run(port, payload)          # 1-й прогон — холодный кэш
        wall2, _ = run(port, payload)          # 2-й — тёплый
        print(
            f"{size:>8}Б | {label:<9} | {wall:>6.0f}/{wall2:<4.0f} | "
            f"{tr if tr is not None else float('nan'):>10.1f}"
        )
    print("-" * 52)
