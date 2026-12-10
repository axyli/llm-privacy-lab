#!/usr/bin/env python3
"""demo_boundary — чекер границы маскирования: что реально уходит в апстрим.

Контрольные значения берутся из fixtures/demo-client/manifest.json
(синтетические, помеченные fake). Чекер поднимает СВОЙ экземпляр прокси
Privyx со СВОИМ capture-апстримом (запоминает тело запроса), гоняет через
него фикстуры и проверяет три вещи:

  1. must_mask  — контрольные значения НЕ доехали до апстрима (утечка);
  2. must_pass  — слова-обвязка ДОЕХАЛА (нет перемаскирования);
  3. restore    — ответ апстрима восстановился для клиента.

Режимы:
  python3 scripts/demo_boundary.py            # профиль лаборатории → ЗЕЛЁНЫЙ
  python3 scripts/demo_boundary.py --broken   # «профиль забыли» → ожидаемо КРАСНЫЙ

Exit codes: 0 — граница чиста; 1 — утечка/перемаскирование/сбой restore;
2 — инфраструктурная ошибка (прокси не поднялся и т.п.).

Запуск из любого места; конфиги и фикстуры ищутся относительно корня репо.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "fixtures" / "demo-client" / "manifest.json"
GREEN_CFG = ROOT / "privyx.yaml"
BROKEN_CFG = ROOT / "fixtures" / "demo-client" / "broken.yaml"

STARTUP_TIMEOUT_S = 120.0  # NER грузит spaCy-модель на старте (~5 с)
REQUEST_TIMEOUT_S = 60.0


# --------------------------------------------------------------------------
# capture-апстрим: запоминает тела запросов, отвечает как OpenAI-совместимый echo
# --------------------------------------------------------------------------
class _Capture(BaseHTTPRequestHandler):
    captured: list[bytes] = []

    def do_POST(self) -> None:  # noqa: N802 (API BaseHTTPRequestHandler)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        _Capture.captured.append(body)
        # тела запросов сохраняем — по ним видно, что реально ушло в апстрим
        dump = Path("/tmp/opencode/demo-boundary") / f"body-{len(_Capture.captured)}.json"
        try:
            dump.write_bytes(body)
        except OSError:
            pass
        text = ""
        try:
            payload = json.loads(body)
            messages = payload.get("messages") or []
            last = messages[-1].get("content") if messages else None
            if isinstance(last, str):
                text = last
        except (ValueError, AttributeError, IndexError, TypeError):
            pass
        reply = {
            "id": "demo-boundary",
            "object": "chat.completion",
            "created": 0,
            "model": "m",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": f"ECHO: {text}"},
                    "finish_reason": "stop",
                }
            ],
        }
        data = json.dumps(reply, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args: object) -> None:  # тишина в консоли
        pass


# --------------------------------------------------------------------------
# вспомогательное
# --------------------------------------------------------------------------
def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_port(port: int, proc: subprocess.Popen, deadline: float) -> None:
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"прокси завершился (exit {proc.returncode})")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.3)
    raise RuntimeError(f"прокси не поднялся за {STARTUP_TIMEOUT_S:.0f} с (порт {port})")


def _post(proxy_url: str, text: str) -> tuple[int, str]:
    body = json.dumps(
        {
            "model": "m",
            "messages": [{"role": "user", "content": text}],
        },
        ensure_ascii=False,
    ).encode()
    req = urllib.request.Request(
        proxy_url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer test-key-lab",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT_S) as resp:
            payload = json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(errors="replace")
    content = payload["choices"][0]["message"].get("content", "")
    return 200, content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)


# --------------------------------------------------------------------------
# основной сценарий
# --------------------------------------------------------------------------
def run(broken: bool, manifest_path: Path) -> int:
    cfg = BROKEN_CFG if broken else GREEN_CFG
    mode = "--broken (профиль без лаборатории)" if broken else "профиль лаборатории"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    fixtures = manifest["fixtures"]

    # самопроверка манифеста: каждое контрольное значение должно быть
    # подстрокой текста своей фикстуры (иначе проверка всегда «зелёная»)
    bad = [
        f"{fx['name']}: {key}={v!r}"
        for fx in fixtures
        for key in ("must_mask", "must_pass")
        for v in fx.get(key, [])
        if v not in fx["text"]
    ]
    if bad:
        print("ОШИБКА манифеста — значения нет в тексте фикстуры:", file=sys.stderr)
        for line in bad:
            print(f"  {line}", file=sys.stderr)
        return 2

    def _rel(p: Path) -> str:
        try:
            return str(p.relative_to(ROOT))
        except ValueError:
            return str(p)

    print(f"== demo_boundary: {mode} ==")
    print(f"   конфиг:   {_rel(cfg)}")
    print(f"   манифест: {_rel(manifest_path)} ({len(fixtures)} фикстур, synthetic={manifest.get('synthetic')})")
    if not cfg.is_file():
        print(f"ОШИБКА: нет конфига {cfg}", file=sys.stderr)
        return 2

    proxy_port, capture_port = _free_port(), _free_port()
    proxy_url = f"http://127.0.0.1:{proxy_port}/v1/chat/completions"
    log_dir = Path("/tmp/opencode/demo-boundary")
    log_dir.mkdir(parents=True, exist_ok=True)
    tag = "broken" if broken else "green"
    proxy_log = log_dir / f"proxy-{tag}.log"
    audit_path = log_dir / f"audit-{tag}.log"
    for old in log_dir.glob("body-*.json"):
        old.unlink(missing_ok=True)

    capture = ThreadingHTTPServer(("127.0.0.1", capture_port), _Capture)
    _Capture.captured = []
    threading.Thread(target=capture.serve_forever, daemon=True).start()

    env = {
        **os.environ,
        "PRIVYX_PROVIDER__BASE_URL": f"http://127.0.0.1:{capture_port}",
        "PRIVYX_SERVER__PORT": str(proxy_port),
        "PRIVYX_AUDIT_PATH": str(audit_path),
    }
    log_f = proxy_log.open("w")
    proc = subprocess.Popen(
        ["privyx", "-c", str(cfg), "proxy"],
        cwd=ROOT,  # plugins.paths ./plugins резолвится отсюда
        env=env,
        stdout=log_f,
        stderr=subprocess.STDOUT,
    )
    try:
        _wait_port(proxy_port, proc, time.monotonic() + STARTUP_TIMEOUT_S)
    except RuntimeError as exc:
        print(f"ОШИБКА: {exc}; лог: {proxy_log}", file=sys.stderr)
        print(proxy_log.read_text(errors="replace")[-2000:], file=sys.stderr)
        proc.terminate()
        capture.shutdown()
        return 2

    leaks_total = overmask_total = restore_total = 0
    rows: list[tuple[str, str, str, str]] = []
    details: list[str] = []
    try:
        for fx in fixtures:
            status, response = _post(proxy_url, fx["text"])
            if status != 200:
                print(f"ОШИБКА: {fx['name']}: HTTP {status}: {response[:300]}", file=sys.stderr)
                return 2

            # что реально увидел апстрим (тело последнего запроса)
            seen = _Capture.captured[-1].decode(errors="replace").casefold()

            leaks = [v for v in fx.get("must_mask", []) if v.casefold() in seen]
            over = [v for v in fx.get("must_pass", []) if v.casefold() not in seen]
            lost = [v for v in fx.get("must_mask", []) if v not in response]

            leaks_total += len(leaks)
            overmask_total += len(over)
            restore_total += len(lost)
            for v in leaks:
                details.append(f"  УТЕЧКА      {fx['name']}: {v!r} дошёл(а) до апстрима")
            for v in over:
                details.append(f"  ПЕРЕМАСК    {fx['name']}: {v!r} не дошёл(а) до апстрима (не должен был маскироваться)")
            for v in lost:
                details.append(f"  RESTORE     {fx['name']}: {v!r} не восстановился в ответе")

            nm, npass = len(fx.get("must_mask", [])), len(fx.get("must_pass", []))
            rows.append(
                (
                    fx["name"],
                    f"{nm - len(leaks)}/{nm}",
                    f"{len(over)}" if over else "0",
                    f"{nm - len(lost)}/{nm}",
                )
            )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        log_f.close()
        capture.shutdown()

    width = max(len(r[0]) for r in rows)
    print()
    print(f"{'фикстура'.ljust(width)}  mask    перебор  restore")
    for name, mask, over, rest in rows:
        print(f"{name.ljust(width)}  {mask.ljust(6)}  {over.ljust(8)}  {rest}")
    if details:
        print()
        for line in details:
            print(line)
    print()
    if leaks_total == 0 and overmask_total == 0 and restore_total == 0:
        print(f"ИТОГО: утечек {leaks_total} — ГРАНИЦА ЧИСТА ✅")
        return 0
    print(
        f"ИТОГО: утечек {leaks_total}, перемаскирований {overmask_total}, "
        f"сбоев restore {restore_total} — ГРАНИЦА НАРУШЕНА ❌"
    )
    if broken:
        print("(в режиме --broken это ожидаемо: так выглядит «профиль забыли»)")
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Чекер границы маскирования (demo_boundary)")
    parser.add_argument(
        "--broken",
        action="store_true",
        help="профиль без лаборатории (fixtures/demo-client/broken.yaml): ожидаемо красный",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=MANIFEST,
        help=f"манифест контрольных значений (по умолчанию {MANIFEST})",
    )
    args = parser.parse_args()
    try:
        return run(args.broken, args.manifest)
    except KeyboardInterrupt:
        return 2


if __name__ == "__main__":
    sys.exit(main())
