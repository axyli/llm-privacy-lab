# Ручные тестовые сценарии

Проверка стенда руками: что уходит в upstream, что возвращается клиенту, что пишется в аудит.
Дата прогонов: **10.12.2026**, ветка `ner-presidio`, Privyx 0.3.4.

Стенд (прокси и эхо уже запущены — если нет, см. раздел 8):

| Процесс | Порт |
|---|---|
| `scripts/echo_server.py` (эхо-upstream) | `127.0.0.1:8099` |
| `privyx proxy` (детекторы `regex+ru_initials+presidio`) | `127.0.0.1:8010` |

Ключей и боевых upstream здесь нет: `curl` ходит на локальный прокси, прокси — на локальный эхо-сервер.

---

## 0. Окна наблюдения (открыть в трёх терминалах)

```bash
# терминал 1 — что реально ушло в upstream (там должны быть <PRIVYX_...>)
tail -f /tmp/lab-echo.log

# терминал 2 — аудит Privyx
tail -f ~/.privyx/audit.log | grep -E 'session\.(transform|restore)|proxy\.response'

# терминал 3 — сам прокси (ошибки, старт, роуты)
tail -f /tmp/lab-proxy.log
```

Разовый срез аудита вместо `tail`:

```bash
grep '"event": "session.transform"' ~/.privyx/audit.log | tail -1 | python3 -m json.tool
grep '"event": "proxy.response"'    ~/.privyx/audit.log | tail -1 | python3 -m json.tool
```

---

## 1. Сценарий A — ПДн (все типы сразу)

```bash
curl -s -X POST http://127.0.0.1:8010/v1/chat/completions \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer test-key-lab' \
  -d '{"model":"m","messages":[{"role":"user","content":"Клиент Иванов Иван Иванович, email ivan.petrov@acme-corp.ru, тел +7 999 123-45-67, паспорт 4512 123456, СНИЛС 123-456-789 00, ключ sk-live-AbCdEf123456. Повтори все данные."}]}'
```

| Куда смотреть | Ожидание |
|---|---|
| `/tmp/lab-echo.log` | `Клиент <PRIVYX_PERSON_…>, email <PRIVYX_EMAIL_…>, тел <PRIVYX_PHONE_RU_…>, паспорт <PRIVYX_PASSPORT_RU_…>, СНИЛС <PRIVYX_SNILS_…>, ключ <PRIVYX_API_KEY_…>` |
| ответ клиенту | восстановленный текст как был |
| аудит | `transformations: 6`, `restored: 6` |

## 2. Сценарий Б — формы ФИО и адреса (проверка NER)

```bash
curl -s -X POST http://127.0.0.1:8010/v1/chat/completions \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer test-key-lab' \
  -d '{"model":"m","messages":[{"role":"user","content":"Пётр Сидоров из Санкт-Петербурга, подписант Иванов В.П., также И. Иванов. Москва РФ, улица Ленина 5."}]}'
```

| Что | Результат |
|---|---|
| `Пётр Сидоров` (2 слова) | ✅ `<PRIVYX_PERSON_…>` — NER, regex бы пропустил |
| `Иванов В.П.` | ✅ `<PRIVYX_PERSON_…>` — плагин `ru_initials` + NER |
| `И. Иванов` (инициалы впереди) | ✅ `<PRIVYX_PERSON_…>` — только NER |
| `Санкт-Петербурга`, `Москва`, `улица Ленина` | ❌ не маскируются — `LOCATION` убран из `entities` (10.12: шум вне ПДн-контекста; адреса вернём позже, findings п.9) |
| `5` (номер дома) | ❌ не маскируется — так и задумано |

> На тексте **без запятой** после инициалов («подписант Иванов В.П. Москва РФ») spaCy сам выдаёт PER-спан через «Москва» — перепроверено на сырой модели, это свойство модели, а не конфига; маскируется целиком, restore работает.

## 3. Сценарий В — секреты (сценарий C, часть)

```bash
curl -s -X POST http://127.0.0.1:8010/v1/chat/completions \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer test-key-lab' \
  -d '{"model":"m","messages":[{"role":"user","content":"Логин к БД: postgres://app_user:hunter2@db.example.com:5432/prod, токен Bearer sk-live-AbCdEf123456, пароль admin123. Повтори."}]}'
```

| Что | Результат |
|---|---|
| `hunter2` в connection string | ✅ `<PRIVYX_URL_CREDENTIAL_…>` |
| `Bearer sk-live-…` | ✅ `<PRIVYX_API_KEY_…>` |
| `app_user` | ✅ `<PRIVYX_URL_USER_…>` — паттерн `URL_USER` (день 2: логин до `:pass@`, «@» обязателен) |
| `пароль admin123` | ✅ `<PRIVYX_PASSWORD_RU_…>` — паттерн `PASSWORD_RU` (день 2): маскируется только значение, слово «пароль» остаётся для модели; «пароль не задан/смените» отсекается lookahead'ом |
| `Логин к БД` | ⚠️ остался один FP: `PERSON` («Логин»); `ORG` («БД») убран из `entities` (10.12) — стоп-слово в Фазе 3 |

## 4. Сценарий Г — негативный (over-masking)

```bash
curl -s -X POST http://127.0.0.1:8010/v1/chat/completions \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer test-key-lab' \
  -d '{"model":"m","messages":[{"role":"user","content":"Перепиши предложение про погоду в Санкт-Петербурге."}]}'
```

Ожидание (после 10.12): **ничего не маскируется** — `LOCATION` убран из `entities`, over-masking исчез. Раньше `Санкт-Петербурга` → `<PRIVYX_LOCATION_…>` (шум: город в «погоде»); это была безопасная сторона ошибки, но её решили пожертвовать ради DLP/шума. Адреса-ПДн вернём отдельно (findings п.9).

## 5. Сценарий Д — нарочитые пропуски (границы детекторов)

```bash
curl -s -X POST http://127.0.0.1:8010/v1/chat/completions \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer test-key-lab' \
  -d '{"model":"m","messages":[{"role":"user","content":"Ivanov Ivan Ivanovich, тел 89991234567, ivanov@yandex.ru, СНИЛС 12345678900 (невалидный), СНИЛС 11223344595 (валидный)."}]}'
```

| Что | Результат |
|---|---|
| `89991234567` | ✅ `<PRIVYX_PHONE_RU_…>` (даже без `+7`) — плагин `ru_snils` его не цепляет: контрольная сумма не сходится |
| `ivanov@yandex.ru` | ✅ `<PRIVYX_EMAIL_…>` |
| `Ivanov Ivan Ivanovich` (латиница) | ✅ `<PRIVYX_PERSON_…>` (день 4) — плагин `latin_names`; в `--broken`-режиме чекера остаётся дырой |
| `12345678900` (СНИЛС без дефисов) | ❌ **корректно**: 165 % 101 = 64 ≠ 00 — это не СНИЛС, плагин `ru_snils` намеренно пропускает |
| `11223344595` (валидный голый СНИЛС) | ✅ `<PRIVYX_SNILS_…>` — плагин `ru_snils`, контрольная сумма сошлась |

---

## 5.1 Сценарий Е — латинские ФИО (кандидаты → транслит, день 4)

```bash
curl -s -X POST http://127.0.0.1:8010/v1/chat/completions \
  -H 'Content-Type: application/json' -H 'Authorization: Bearer test-key-lab' \
  -d '{"model":"m","messages":[{"role":"user","content":"Ivanov AA signed the report. Petr Sidorov sent files. Ivanova Maria Ivanovna approved it. Visit Berlin today. New York times published it."}]}'
```

| Что | Результат |
|---|---|
| `Ivanov AA` | ✅ `<PRIVYX_PERSON_…>` — форма «фамилия + инициалы», только правило (транслит + окончание), NER не нужен |
| `Ivanova Maria Ivanovna` | ✅ `<PRIVYX_PERSON_…>` — ≥1 фамильное окончание (`ова`) + патронимичное (`на`) + подтверждение sm-моделью на транслите |
| `Visit Berlin` | ❌ не маскируется — sm на транслите «Визит Берлин» не подтверждает PER (правило проходит, NER убивает) |
| `New York times` | ❌ не маскируется — детерминированно правилом: окончание не на втором слове («Нев» ≠ второе слово с окончанием) |
| Первый запрос с латинским кандидатом | ⏱ ~1.4 с — ленивая загрузка `ru_core_news_sm` (один раз на процесс, далее +20–24 мс на кандидатов) |

Наблюдение: `tail -f /tmp/lab-echo.log` — в upstream уходят `<PRIVYX_PERSON_…>` вместо латинских ФИО; `Visit Berlin`/`New York` доходят как есть.

---

## 6. Ручной разбор текста — без отправки вообще

Самый быстрый способ «пощупать» детекторы: текст никуда не уходит, прокси не нужен.

```bash
cd /home/tigrenka/workspace/llm-privacy-lab

# кто нашёл span и замаскирован ли
privyx -c privyx.yaml detect --explain "Пётр Сидоров, Иванов В.П., тел +7 999 123-45-67"

# текст с плейсхолдерами — ровно то, что ушло бы в upstream
privyx -c privyx.yaml detect --transform "Клиент Иванов Иван Иванович, email a@b.ru"

# пусто = детектор не сработал (так видно границы)
privyx -c privyx.yaml detect "Ivanov Ivan Ivanovich, СНИЛС 12345678900"

# здоровье стенда: плагины, детекторы, роуты
privyx -c privyx.yaml doctor
```

`--explain` выводит для каждого span: координаты, тип, текст, **кто именно нашёл** (`regex: pattern PHONE_RU`, `ru_initials: PERSON`, `presidio: LOCATION`) и итог `masked` / `not masked`.

---

## 7. Полная цепочка через OpenCode (агент, а не curl)

```bash
cd /home/tigrenka/workspace/llm-privacy-lab
# прокси и эхо уже запущены — просто дёргаем агента
opencode run --agent lite -m privyx/lab-echo \
  "Клиент Иванов Иван Иванович, email ivan.petrov@acme-corp.ru, тел +79991234567. Повтори данные."

# что реально ушло в upstream
grep -o '<PRIVYX_[A-Z]*_[A-F0-9]*>' /tmp/lab-echo.log | sort -u
```

Агент `lite` и выключенные инструменты нужны для боевого апстрима (лимит 16K), на эхо можно и обычного.

---

## 8. Управление стендом

```bash
# статус
ss -tlnp | grep -E ':(8010|8099)'

# остановить всё (скобки — чтобы команда не убила саму себя)
pkill -f 'echo_serve[r]'
pkill -f 'privyx -c privyx.yaml prox[y]'

# поднять заново (прокси стартует ~5 с из-за spaCy)
cd /home/tigrenka/workspace/llm-privacy-lab
setsid nohup python3 scripts/echo_server.py > /tmp/lab-echo.log 2>&1 < /dev/null &
setsid nohup env PRIVYX_PROVIDER__BASE_URL=http://127.0.0.1:8099 \
  privyx -c privyx.yaml proxy > /tmp/lab-proxy.log 2>&1 < /dev/null &

# после правки privyx.yaml — обязательно, иначе конфиг молча игнорируется:
privyx -c privyx.yaml config trust

# сквозной тест одной командой (поднимает инфру сам и останавливает её)
./scripts/verify_chain.sh
```

---

## Сводка: что маскируется, а что нет (проверено 10.12.2026)

| Форма | Маскируется | Кем |
|---|---|---|
| `Иванов Иван Иванович` | ✅ | NER `PERSON` |
| `Пётр Сидоров` (2 слова) | ✅ | NER `PERSON` |
| `Иванов В.П.`, `Иванов ВП`, `Кузнецов А.А.` | ✅ | плагин `ru_initials` + NER |
| `И. Иванов` (инициалы впереди) | ✅ | NER |
| `+7 999 123-45-67`, `89991234567` | ✅ | `PHONE_RU` |
| `ivan.petrov@acme-corp.ru` | ✅ | `EMAIL` |
| `4512 123456` (паспорт) | ✅ | `PASSPORT_RU` + `PASSPORT` |
| `123-456-789 00` (СНИЛС) | ✅ | `SNILS` |
| `hunter2` в `postgres://user:pass@host` | ✅ | `URL_CREDENTIAL` |
| `Bearer sk-live-…` | ✅ | `API_KEY` |
| `Москва`, `Санкт-Петербург`, `улица Ленина` | ❌ | — (`LOCATION` отключён 10.12; вернём позже) |
| `ООО «Ромашка»` | ❌ | — (`ORG` отключён 10.12; контрагенты → словарь КТ клиента) |
| `пароль admin123` | ✅ | `PASSWORD_RU` (день 2; только значение, отсев «не задан») |
| `app_user` в connection string | ✅ | `URL_USER` (день 2) |
| СНИЛС без дефисов `11223344595` (валидный) | ✅ | плагин `ru_snils` — контрольная сумма |
| СНИЛС-подобное `12345678900` (невалидный) | ❌ | — корректно: не СНИЛС (контрольная сумма не сходится) |
| **латиница** `Ivanov Ivan Ivanovich`, `Ivanov AA`, `Petr Sidorov` | ✅ | плагин `latin_names` (день 4: транслит + правило + sm-NER на куске) |
| `Ivanova V.P.`, `Иванова ВП` (женские фамилии) | ✅ | `ru_initials`/`latin_names` (день 4: добавлены окончания `ова/ева/ина`) |
| `Ivanov Ivan` (2 слова, фамилия первая), `IVANOV AA`, `Ivanoff` | ❌ | — (границы `latin_names`; `Ivanoff` → словарь, Фаза 5) |
| строчные `иванов иван иванович` | ❌ частично | NER ловит только `Иванов` |
| суммы, схема БД, `customer_name` | ❌ | — (граница, сценарий E) |
