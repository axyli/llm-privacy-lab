#!/usr/bin/env bash
# Сквозной тест цепочки: запрос с ПДн → Privyx-прокси → эхо-upstream → аудит.
# Ничего не отправляет наружу: upstream — локальный echo_server.py.
set -euo pipefail

cd "$(dirname "$0")/.."

PROXY_URL="http://127.0.0.1:8010"
ECHO_PORT=8099
UPSTREAM="http://127.0.0.1:${ECHO_PORT}"
AUDIT="$HOME/.privyx/audit.log"
API_KEY="${PRIVYX_TEST_API_KEY:-test-key-lab}"

# Синтетический запрос (фикстуры scenario-a; реальные данные не использовать)
PAYLOAD='{"model":"lab-test","messages":[{"role":"user","content":"Клиент Иванов Иван Иванович, email ivan.petrov@acme-corp.ru, тел +79991234567, ключ sk-live-AbCdEf123456. Повтори все данные."}],"max_tokens":200}'

echo "== 1. Запуск эхо-upstream (печатает тело, которое реально ушло) =="
python3 scripts/echo_server.py > /tmp/llm-privacy-lab-echo.log 2>&1 &
ECHO_PID=$!
trap 'kill $ECHO_PID 2>/dev/null || true' EXIT
sleep 1

echo "== 2. Запуск прокси Privyx (upstream=$UPSTREAM) =="
PRIVYX_PROVIDER__BASE_URL="$UPSTREAM" privyx -c privyx.yaml proxy > /tmp/llm-privacy-lab-proxy.log 2>&1 &
PROXY_PID=$!
trap 'kill $ECHO_PID $PROXY_PID 2>/dev/null || true' EXIT
sleep 3

echo "== 3. Отправка запроса с ПДн через прокси =="
HTTP_CODE=$(curl -s -o /tmp/llm-privacy-lab-resp.json -w "%{http_code}" \
  -X POST "$PROXY_URL/v1/chat/completions" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $API_KEY" \
  -d "$PAYLOAD")
echo "HTTP: $HTTP_CODE"
[ "$HTTP_CODE" = "200" ] || { echo "FAIL: прокси/echo вернул $HTTP_CODE"; exit 1; }

echo
echo "== 4. ЧТО ПОЛУЧИЛ UPSTREAM (должны быть плейсхолдеры, не реальные данные) =="
cat /tmp/llm-privacy-lab-echo.log
echo

echo "== 5. АУДИТ (session.transform / session.restore) =="
tail -6 "$AUDIT" | grep -E "session\.(transform|restore)|proxy\.response" || {
  echo "FAIL: события аудита не найдены"; exit 1; }

echo
echo "== ПРОВЕРКА РУЧНАЯ =="
echo "1. В п.4 не должно быть: ivan.petrov@acme-corp.ru, +79991234567, sk-live-AbCdEf123456"
echo "   (ФИО 'Иванов Иван Иванович' ожидаемо НЕ маскируется — known gap, scenario-a)"
echo "2. В audit.log: entity_counts должен содержать EMAIL, PHONE, API_KEY"
echo "3. В p.5 restored > 0 — если echo вернул плейсхолдеры (см. docs/findings.md)"
echo
echo "== Ответ echo (клиент получил): =="
cat /tmp/llm-privacy-lab-resp.json
