# Находки лаборатории

Фиксируются сразу после каждого теста. Дата проверки: **09.12.2026**, версия Privyx 0.3.4, OpenCode 2.4.6.

## 1. Сквозная цепочка: работает ✅

Проверено end-to-end двумя способами: curl → прокси и **через сам OpenCode** (`opencode run -m privyx/lab-echo ...` из репозитория, 09.12.2026).

- **Upstream получил плейсхолдеры**, а не реальные данные: `<PRIVYX_EMAIL_...>`, `<PRIVYX_PHONE_...>`, `<PRIVYX_API_KEY_...>` (подтверждено телом запроса в `echo_server.py`; реального email/ключа в логе upstream — 0 вхождений).
- **Клиент/агент получил восстановленные данные** в ответе (эхо-upstream возвращает текст запроса — как модель, цитирующая данные; поддерживает и JSON, и SSE-стрим).
- **Аудит** (`~/.privyx/audit.log`): `session.transform` с `entity_counts: {EMAIL, PHONE, API_KEY}`, `session.restore` с `restored: 6`.
- **Стриминг работает**: `stream: true`, `frames: 3` (в прогоне через OpenCode) / 68 фреймов (ранний прогон).
- **OpenCode-интеграция**: провайдер `privyx` в `opencode.json` репо (`@opencode/ai/providers/openai-compatible` → `http://127.0.0.1:8010/v1`), модель `lab-echo`. Прогон идёт без ошибок.

## 2. Пробелы детекторов Privyx (сценарий A) — все закрыты конфигом

| Вектор | Результат |
|---|---|
| `ivan.petrov@acme-corp.ru` | ✅ EMAIL (built-in) |
| `+79991234567` | ✅ PHONE (built-in) |
| `+7 999 123-45-67` (пробелы/дефисы) | ✅ `PHONE_RU` (кастомный; built-in не дотягивает — 5 групп цифр при лимите 4) |
| `4512 123456` (паспорт) | ✅ `PASSPORT_RU` + built-in `PASSPORT` (включён через `enable`, русский `context`) |
| `123-456-789 00` (СНИЛС) | ✅ `SNILS` (кастомный перехватывает span у built-in PHONE) |
| `Иванов Иван Иванович` (ФИО) | ✅ `FULLNAME` (кастомный, 3–4 слова с заглавной) |
| `sk-live-AbCdEf123456` | ✅ API_KEY (built-in) |

**Вывод:** форк Privyx **не потребовался** — все пробелы закрыты штатным механизмом
`detectors.regex` (`patterns`, `enable`, `context`) в `privyx.yaml`. Подробности и ограничения — в
`fixtures/scenario-a-clients.md` (over-masking FULLNAME, приоритет SNILS над PHONE, перезапуск
прокси после правки конфига, `privyx config trust`).

### Механика (из исходников, `site-packages/privyx/detectors/`)

- `_pattern.py` — core-паттерны (EMAIL, PHONE, SSN…); `PHONE` лимитируется 4 группами цифр.
- `_catalog.py` — расширенные (PASSPORT, IBAN, ID_… под национальные форматы); многие **выключены
  по умолчанию** (нужен `enable: [...]`) и требуют контекстные слова (`context`), которые заданы
  только для иноязычных формулировок.
- Сущности «СНИЛС/ИНН РФ» в коде нет — закрывается только кастомным паттерном.

## 3. Коммерческая тайна (сценарий B) — отложен

Сущности «КТ» в Privyx нет: цены, суммы, наименования контрагентов не покрыты дефолтными детекторами. Механизм есть (`detectors.regex.terms`, `merge_terms`, `term_variants`) — наполнение наше. Тест не проводился.

## 4. Ограничения окружения (доступность апстримов, проверено 09.12.2026)

| Апстрим | Результат запроса | Вывод |
|---|---|---|
| `openrouter.ai` (GET/POST, валидный ключ) | **403** Cloudflare «Access denied by security policy» | Блокирует сеть/регион |
| `api.deepseek.com` | **401** | Нужен ключ, бесплатного доступа без ключа нет |
| `api.groq.com`, `api.cerebras.ai`, `generativelanguage.googleapis.com` | **403** | Блокировка по региону/IP |
| `api.mistral.ai` | **401** | Доступен, но нужен ключ |
| `models.opencode.ai`, `api.llmgateway.io`, `api.novita.ai`, `api.commandcode.ai` | 200 на `/models`, но **401 на chat** | Каталог открыт, вызовы — только с ключом |
| `text.pollinations.ai` | **200 + SSE, без ключа** | ✅ единственный рабочий бесплатный апстрим |

- **Модели OpenCode (`opencode/*-free`) через прокси не работают.** Запрос напрямую от бинарника OpenCode — `200`, а **дословное воспроизведение того же запроса** (те же заголовки `Authorization`/`x-opencode-*`, то же тело, тот же URL `opencode.ai/inference/openai/v1`, HTTP/2) через curl/httpx/прокси — стабильно `429 FreeUsageLimitError`. Блокировка идёт **выше HTTP-слоя** (TLS/HTTP2-отпечаток клиента): официальный клиент OpenCode проходит, любой прокси — нет. Значит, `privyx run opencode` на бесплатных моделях OpenCode не рассчитан.
- **100milionseek.top** — удалён из конфигов (признан ужасно ограниченным). Использовался только для первичного прогона, до эхо-теста.
- Локальные модели (Ollama и т.п.) не рассматриваются — ноутбук не тянет.

### Реальный бесплатный апстрим: Pollinations ✅

`https://text.pollinations.ai` — OpenAI-совместимый, keyless, SSE. Модель у анонимного tier одна: `openai-fast` (алиас `openai` → `gpt-6-luna-classic`).

**Лимиты бесплатного tier:**

- **16 000 символов** на запрос (сообщения + инструменты) → `413 PAYLOAD_TOO_LARGE`.
- **1 ответ в 45 секунд** на IP → `402 FREE_LIMIT`.

**Ловушка с инструментами OpenCode:** запрос агента = системный промпт 9 587 символов + определения 12 инструментов 14 185 байт ≈ **24 КБ** → всегда 413. Отключение инструментов через `tools: {…: false}` в `opencode.json`:

- убирает определения инструментов **и** секцию `# Code Mode` из системного промпта (7 869 → 831 символ);
- но «всплывают» ещё 17 инструментов OpenCode/Code Mode (`automation_*`, `opencode_*`, `classify`, `generate_image`, `generate_video`) — их тоже надо выключить;
- итог: запрос **1 233 байта, 0 инструментов** → `200`.

Отключение инструментов через `agents.<name>.request.body.tools = []` действует **только на вспомогательные запросы** (саммаризация сессии), но **не на основной запрос агента** — там OpenCode всегда подставляет доступные инструменты. Рабочая комбинация: `tools: {…: false}` (глобально) + `permissions: [{action: tool, resource: '*', effect: deny}]` + короткий `system` у агента.

**Результат сквозного теста (09.12.2026):** OpenCode → Privyx → Pollinations → OpenCode, `proxy.request 200`, `session.restore`, `restored: 3`; апстрим получил `DB_PASSWORD=<PRIVYX_SECRET_C7072BBA98A201C9>, телефон <PRIVYX_PHONE_RU_6AEE876C72BB86F5>, email <PRIVYX_EMAIL_…>` и в ответе назвал эти токены; клиент получил `hunter2, +7 999 123-45-67, ivan.petrov@acme-corp.ru`.

## 5. Секреты (сценарий C) — не проведён

8 векторов фейковых секретов описаны в `fixtures/scenario-c-secrets.md`, статус «проверить». Требуется прогон `privyx detect --explain` по каждому, затем `privyx scan` и `privyx hook` в тестовой копии репозитория.

## Журнал изменений

- **09.12.2026** — собрана лаборатория; проведён сквозной тест ПДн (п.1, п.2); зафиксированы пробелы детекторов; OpenRouter-сценарий заблокирован 403.
- **09.12.2026 (позже)** — демо воспроизводимо через OpenCode: `opencode.json` с провайдером `privyx`, SSE-поддержка в echo-сервере (OpenCode запрашивает стриминг — без SSE были retry «stream ended without finish_reason»), прогон `opencode run` с восстановлением 6 сущностей.
- **09.12.2026 (ещё позже)** — провенанс: Privyx = `privyx` 0.3.4, MIT, `github.com/ohp1x/privyx` (Alpha). Прочитаны исходники `detectors/`. Все пробелы сценария A закрыты конфигом без форка: `FULLNAME`, `PHONE_RU`, `PASSPORT_RU`, `SNILS` + `enable: [PASSPORT]` + русский `context`. Сквозной тест: `entity_counts` 8 типов, `restored: 6`, upstream видит только плейсхолдеры.
- **09.12.2026 (вечер)** — сценарий E прогнан: 10 маскирований `{EMAIL:4, FULLNAME:2, PHONE:2, PHONE_RU:3, URL_CREDENTIAL:1}`; границы: «Пётр Сидоров» (2 слова) не ловится, `app_user` в connection string не маскируется, суммы/схема БД не маскируются. Разобраны внутренности Privyx: `detectors/_base.py`+`_pattern.py`+`_catalog.py`, `vaults/{_memory,_sqlite,_redis}.py`, `streaming/sse.py`+`recognizer.py`, `app/_plugins.py` (плагины `plugins.paths`/`plugins.modules` → `setup(app)` → `app.registry(Detector).add(cls)`), `config/defaults.py` (профиль `opencode`), `proxy/_pipeline.py` (`path_mapping: origin|prefix`).
- **09.12.2026 (ночь)** — найден и проверен **реальный бесплатный апстрим**: `text.pollinations.ai` (keyless, SSE). Подтверждены лимиты 16K/45с и «всплывающие» инструменты OpenCode; сквозной прогон через OpenCode с реальной моделью успешен (`restored: 3`). Доказано, что бесплатные модели самого OpenCode через прокси недоступны (429 при дословном воспроизведении запроса) — барьер на уровне отпечатка клиента.
