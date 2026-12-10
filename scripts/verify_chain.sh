#!/usr/bin/env bash
# Сквозной тест цепочки: запрос с ПДн → Privyx-прокси → эхо-upstream → аудит.
# Ничего не отправляет наружу: upstream — локальный echo_server.py.
# Если инфра уже запущена (демо) — переиспользует её; иначе поднимает свою
# и останавливает по выходу.
set -euo pipefail

cd "$(dirname "$0")/.."

PROXY_URL="http://127.0.0.1:8010"
ECHO_PORT=8099
UPSTREAM="http://127.0.0.1:${ECHO_PORT}"
AUDIT="$HOME/.privyx/audit.log"
API_KEY="${PRIVYX_TEST_API_KEY:-test-key-lab}"
ECHO_LOG="/tmp/lab-echo.log"
PROXY_LOG="/tmp/lab-proxy.log"

# Синтетический запрос (фикстуры scenario-a; реальные данные не использовать)
PAYLOAD='{"model":"lab-test","messages":[{"role":"user","content":"Клиент Иванов Иван Иванович, email ivan.petrov@acme-corp.ru, тел +7 999 123-45-67, паспорт 4512 123456, СНИЛС 123-456-789 00, ключ sk-live-AbCdEf123456. Повтори все данные."}],"max_tokens":200}'

port_busy() { ss -tln 2>/dev/null | grep -q ":$1 "; }

ECHO_OWNED=0
PROXY_OWNED=0

cleanup() {
  if [ "$ECHO_OWNED" = 1 ]; then kill "${ECHO_PID:-}" 2>/dev/null || true; fi
  if [ "$PROXY_OWNED" = 1 ]; then kill "${PROXY_PID:-}" 2>/dev/null || true; fi
}
trap cleanup EXIT

# == 1. Эхо-upstream ==
if port_busy "$ECHO_PORT"; then
  echo "== 1. Эхо-upstream уже запущен (:$ECHO_PORT) — переиспользую =="
else
  echo "== 1. Запуск эхо-upstream =="
  : > "$ECHO_LOG"
  python3 scripts/echo_server.py > "$ECHO_LOG" 2>&1 &
  ECHO_PID=$!
  ECHO_OWNED=1
  sleep 1
fi

# == 2. Прокси Privyx ==
if port_busy 8010; then
  echo "== 2. Прокси Privyx уже запущен (:8010) — переиспользую =="
  # sanity: у существующего прокси upstream должен быть этот же эхо-сервер.
  # Проверяем позже — по наличию нового тела в логе эхо.
else
  echo "== 2. Запуск прокси Privyx (upstream=$UPSTREAM) =="
  : > "$PROXY_LOG"
  PRIVYX_PROVIDER__BASE_URL="$UPSTREAM" privyx -c privyx.yaml proxy > "$PROXY_LOG" 2>&1 &
  PROXY_PID=$!
  PROXY_OWNED=1
  # Прокси поднимается не мгновенно: с NER (presidio + spaCy md) — до ~5 с.
  for _ in $(seq 1 60); do
    port_busy 8010 && break
    sleep 0.5
  done
  if ! port_busy 8010; then
    echo "FAIL: прокси не поднялся за 30 с (см. $PROXY_LOG)"; exit 1
  fi
fi

# Отступ в логе эхо: чтобы показать только тело ЭТОГО запроса
OFFSET=0
[ -f "$ECHO_LOG" ] && OFFSET=$(wc -c < "$ECHO_LOG")

# == 3. Отправка запроса с ПДн через прокси ==
echo "== 3. Отправка запроса с ПДн через прокси =="
HTTP_CODE=$(curl -s -o /tmp/llm-privacy-lab-resp.json -w "%{http_code}" \
  -X POST "$PROXY_URL/v1/chat/completions" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $API_KEY" \
  -d "$PAYLOAD")
echo "HTTP: $HTTP_CODE"
[ "$HTTP_CODE" = "200" ] || { echo "FAIL: прокси/echo вернул $HTTP_CODE (см. $PROXY_LOG)"; exit 1; }

echo
echo "== 4. ЧТО ПОЛУЧИЛ UPSTREAM (должны быть плейсхолдеры, не реальные данные) =="
if [ "$OFFSET" -gt 0 ]; then
  tail -c "+$((OFFSET + 1))" "$ECHO_LOG"
else
  cat "$ECHO_LOG"
fi
# Если тело не появилось — существующий прокси смотрит на другой upstream
if [ "$OFFSET" -gt 0 ] && [ "$(wc -c < "$ECHO_LOG")" -eq "$OFFSET" ]; then
  echo "WARN: тело запроса не попало в $ECHO_LOG — возможно, запущенный прокси"
  echo "      указывает на другой upstream. Перезапусти инфру (см. README)."
fi
echo

echo "== 5. АУДИТ (session.transform / session.restore) =="
tail -6 "$AUDIT" | grep -E "session\.(transform|restore)|proxy\.response" || {
  echo "FAIL: события аудита не найдены"; exit 1; }

echo
echo "== ПРОВЕРКА РУЧНАЯ =="
echo "1. В п.4 не должно быть: ivan.petrov@acme-corp.ru, +7 999 123-45-67, 4512 123456,"
echo "   123-456-789 00, sk-live-AbCdEf123456, ФИО — только <PRIVYX_...> (см. privyx.yaml)"
echo "2. В audit.log: entity_counts должен содержать EMAIL, PHONE, API_KEY"
echo "3. В p.5 restored > 0 — если echo вернул плейсхолдеры (см. docs/findings.md)"
echo
echo "== Ответ echo (клиент получил): =="
cat /tmp/llm-privacy-lab-resp.json
