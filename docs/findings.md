# Находки лаборатории

Фиксируются сразу после каждого теста. Даты проверок: **09–10.12.2026**, версия Privyx 0.3.4, OpenCode 2.4.6.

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

## 6. Кастомный детектор (плагин) — работает ✅ (10.12.2026)

В `plugins/ru_initials.py` добавлен детектор «фамилия + инициалы»: `Иванов В.П.`, `Иванов В. П.`, `Иванов ВП`, `Петрова-Водкина А. С.` → сущность `PERSON`. Регистрация через `setup(app)` + `app.add()`, подключение — `plugins.paths: [./plugins]` в `privyx.yaml` и запись `detectors.ru_initials: {}`.

Проверено на 09.12–10.12.2026:

```
$ privyx -c privyx.yaml doctor
✓ plugins: 1 plugin(s) — detector: ru_initials

$ privyx -c privyx.yaml detect --transform "Клиент Иванов В.П., тел +7 999 123-45-67."
     7:18    PERSON            'Иванов В.П.'
    24:40    PHONE_RU          '+7 999 123-45-67'
Клиент <PRIVYX_PERSON_AAEC36DD5A3C1233>, тел <PRIVYX_PHONE_RU_6AEE876C72BB86F5>.
```

Пограничные случаи: `Сидоров ВП.` — маскируется; `Москва РФ` — **нет** (защита от ложных срабатываний: для формы без точек требуется фамильное окончание `-ов/-ев/-ин/-ский/-цкий/-енко/-чук/-ян/…`).

**Границы regex для ФИО (почему регулярки мало):**

| Форма | Результат |
|---|---|
| `Иванов Иван Иванович` | ✅ `FULLNAME`, но «Клиент Иван Иванович» тоже маскируется (over-masking) |
| `Иванов В.П.` / `Иванов В. П.` / `Иванов ВП` | ✅ плагин `ru_initials` |
| `Петрова-Водкина А. С.` | ✅ плагин `ru_initials` |
| `Пётр Сидоров` (2 слова) | ❌ |
| `Иванов В.` (один инициал) | ❌ |
| `И. Иванов` (инициалы впереди) | ❌ |
| `иванов в.п.` строчными / `Ivanov V.P.` латиницей | ❌ |
| `Москва РФ`, `ООО Ромашка` | ❌ (специально) |

Почему так: регулярка видит форму, а не смысл — «Иванов ВП» неотличим от аббревиатуры. Отсюда и правило: **regex для структурного, плагин для логики, NER для того, что нерегулярно по форме.**

**Внутренности Privyx по детекторам (из исходников):**

- `detectors/_base.py` — `Detector(Component, kind="detector")` + `detect_sync(text, context) -> Detection`; ошибка в детекторе → `503`, запрос не уходит наверх (fail closed).
- `detectors/_regex.py` — `RegexDetector` собирает `(entity, compiled, check, context_words)`. **Свой `patterns` не получает встроенных проверок** (`_check_for` возвращает check только если `builtin` или это `SECRET` с группами `name/value`) — контрольные суммы (СНИЛС, ИНН, карты) → только плагин.
- `detectors/_pattern.py` — `DEFAULT_PATTERNS` (EMAIL/PHONE/CREDIT_CARD/API_KEY/SECRET…) + `_CHECKS`.
- `detectors/_catalog.py` — национальные форматы (IBAN, UK_NHS, IN_AADHAAR, PASSPORT, …): многие выключены по умолчанию, требуют `enable` и `context`.
- `detectors/_composite.py` — несколько детекторов под `detectors:` работают как один; пересечения отдаются policy на слияние.
- `app/_plugins.py` + `core/_registry.py` — `plugins.paths`/`plugins.modules` → `setup(app)` → `app.add(cls)`; имя не может совпадать с встроенным (`regex`, `presidio`, `llm`).
- `detectors/_presidio.py` — NER-детектор (spaCy), опциональная зависимость; установлен и проверен — см. п.7. Для русского обязательно задать `model` (пустое значение уходит на несуществующий `ru_core_web_sm`).
- `detectors/_llm.py` — детектор через LLM: отправляет текст в модель, для контура 152-ФЗ годится только с локальной/доверенной моделью.

**Дальше (план, кода нет):** отдельный пакет кастомных детекторов (СНИЛС/ИНН с контрольной суммой, карты, адреса, словарь фамилий), подключаемый как `plugins.modules: [privyx_ru]` — entry-point-автопоиска у Privyx нет, модуль надо называть явно.

## 7. NER: Presidio + spaCy на русском — работает ✅ (10.12.2026)

Ветка `ner-presidio`. Детектор `presidio` включён в `privyx.yaml` рядом с `regex` и плагином `ru_initials` — собираются в один `CompositeDetector`.

### Установка (нюансы)

Privyx стоит через `uv tool`, там **нет pip**, поэтому `python -m spacy download ...` не работает. Ставим через `uv pip install --python <env python>`:

```bash
PY=~/.local/share/uv/tools/privyx/bin/python
uv pip install --python "$PY" 'presidio-analyzer>=2.2' 'spacy>=3.6'
# модель — wheel с GitHub releases (версия под spacy 3.8.x):
uv pip install --python "$PY" \
  https://github.com/explosion/spacy-models/releases/download/ru_core_news_md-3.8.0/ru_core_news_md-3.8.0-py3-none-any.whl
```

Установлено: `spacy 3.8.21`, `presidio-analyzer 2.2.366`, `ru_core_news_md 3.8.0` (+ `pymorphy3` как зависимость модели).

### Выбор модели: sm vs md vs lg

| Модель | Размер wheel | Результат на наших фикстурах |
|---|---|---|
| `ru_core_news_sm` | 15 МБ | ❌ пропускает «Пётр Сидоров из Санкт-Петербурга»; «Клиент Иванов» входит в span (over-masking) |
| **`ru_core_news_md`** | **42 МБ** | ✅ ловит 2-словные ФИО, span «Иванов Иван Иванович» без «Клиент» |
| `ru_core_news_lg` | 513 МБ | избыточно для ноутбука, не ставилась |

**Вывод: `ru_core_news_md`** — разумный компромисс. `sm` оставляет дыры в 2-словных ФИО, ради которых NER и включали.

### Конфиг

```yaml
detectors:
  ru_initials: {}
  presidio:
    type: presidio
    language: ru
    model: ru_core_news_md
    entities: [PERSON, LOCATION, ORGANIZATION]
    score_threshold: 0.5
  regex:
    ...
```

### Результаты `privyx detect --explain` (10.12.2026)

| Текст | Что нашёл |
|---|---|
| `Пётр Сидоров из Санкт-Петербурга` | ✅ `PERSON` (presidio) + `LOCATION` — **2-словное ФИО теперь ловится** |
| `Клиент Иванов Иван Иванович из Москвы, тел +7 999 123-45-67.` | `FULLNAME` (regex) + `PERSON` (presidio) на одном span, `LOCATION`, `PHONE_RU` |
| `Иванов В.П. подписал договор с ООО «Ромашка»` | ✅ `PERSON` (ru_initials + presidio) + `ORG` |
| `Согласовал Сидоров ВП.` | ✅ `PERSON` (ru_initials + presidio PER + presidio ORG — пересечение слилось в один span) |
| `Сотрудник: Кузнецов А.А., тел +7 999 123-45-67` | ✅ `PERSON` + `PHONE_RU` |
| `Москва РФ, улица Ленина 5` | `LOCATION` ×3: Москва, РФ, Ленина — адреса маскируются, но и «РФ» отдельно (шум) |

### Побочные эффекты

- **Старт прокси ~5 с** (был ~1 с): spaCy md + Presidio грузятся на старте, а не на первом запросе. Из-за этого `scripts/verify_chain.sh` падал на фиксированном `sleep 3` → заменён на ожидание порта (до 30 с).
- **`entity_counts` теперь содержит `PERSON`** наряду с `FULLNAME` — два детектора накладываются на одно ФИО; pseudonym один (`transformations` не растёт), счётчики в аудите разные.
- **Шум от `LOCATION`**: «РФ», «Ленина» маскируются отдельно от «Москва». Для демо допустимо; в бою — сузить `entities` или поднять `score_threshold`.
- **Over-masking `FULLNAME`**: «Клиент Иванов Иван Иванович» маскировалось целиком (regex), span объединялся с `PERSON` от NER. **Отключено в п.8.**

### Сквозной тест с NER

`./scripts/verify_chain.sh` → `HTTP 200`, upstream получил только `<PRIVYX_...>` (FULLNAME/EMAIL/PHONE_RU/PASSPORT_RU/SNILS/API_KEY), в аудите `entity_counts` с `PERSON: 1`, `transformations: 6`, `restored: 6`.

## 8. `FULLNAME` отключён — NER его заменяет ✅ (10.12.2026)

Эксперимент на ветке `ner-presidio`: убрать regex-`FULLNAME` (он давал over-masking) и проверить, не потеряется ли что-то.

**Метод:** одна и та же батарея из 8 текстов через `privyx detect` до/после, сравнение `diff`.

| Текст | `FULLNAME` вкл | `FULLNAME` выкл |
|---|---|---|
| `Клиент Иванов Иван Иванович из Москвы, тел +7 999 123-45-67.` | `FULLNAME 0:27 'Клиент Иванов Иван Иванович'` — **over-masking** | `PERSON 7:27 'Иванов Иван Иванович'` ✅ |
| `ФИО клиента — Иванов Иван Иванович` | `FULLNAME 14:34` | `PERSON 14:34` — тот же span |
| `Пётр Сидоров из Санкт-Петербурга` | `PERSON` + `LOCATION` | идентично |
| `Согласовал: Сидоров ВП` / `Кузнецов А.А.` / `Петрова-Водкина А. С.` / `Иванов В.П.… ООО «Ромашка»` | `PERSON` (± `ORG`) | идентично |
| `Контакт: иванов в.п. и петров п.с.` | `PERSON` ×2 + `ORG` | идентично |

**Вывод: изменилась ровно одна строка, и в лучшую сторону — ничего не потеряно.**

Дополнительная батарея (10 сложных форм) с выключенным `FULLNAME` — всё найдено, включая то, что regex **не ловил вообще**:

- `И. Иванов приехал` → `PERSON 'И. Иванов'` (инициалы впереди);
- `г-н Иванов Иван Иванович опоздал` → `PERSON`;
- `Заявитель — Кузнецов Сергей Петрович` → `PERSON`;
- `Сидоров Пётр Алексеевич подписал` → `PERSON` (в два span: `Сидоров`, `Пётр Алексеевич` — маскируется целиком, просто токенов больше).

Одинаково слабы оба варианта (не регрессия, а констатация):

- `иванов иван иванович` строчными → NER ловит только `Иванов`; regex требовал заглавных у каждого слова;
- `Ivanov Ivan Ivanovich` (латиница) → не ловит ни один из трёх (regex тоже кириллический).

**Сквозной тест** (`./scripts/verify_chain.sh`) с выключенным `FULLNAME`:

- upstream получил `Клиент <PRIVYX_PERSON_104D74AD77CC6329>, email <…>, тел <…>, паспорт <…>, СНИЛС <…>, ключ <…>` — слово «Клиент» больше не является частью ФИО-токена;
- `entity_counts`: `PERSON: 1`, `FULLNAME` исчез; `transformations: 6`, `restored: 6` — как и было.

**Зависимость:** теперь ФИО целиком на spaCy. Но это fail-closed: если модель не установлена, Privyx падает на старте с `ConfigError`, а не молча пропускает ПДн.

## Журнал изменений

- **09.12.2026** — собрана лаборатория; проведён сквозной тест ПДн (п.1, п.2); зафиксированы пробелы детекторов; OpenRouter-сценарий заблокирован 403.
- **09.12.2026 (позже)** — демо воспроизводимо через OpenCode: `opencode.json` с провайдером `privyx`, SSE-поддержка в echo-сервере (OpenCode запрашивает стриминг — без SSE были retry «stream ended without finish_reason»), прогон `opencode run` с восстановлением 6 сущностей.
- **09.12.2026 (ещё позже)** — провенанс: Privyx = `privyx` 0.3.4, MIT, `github.com/ohp1x/privyx` (Alpha). Прочитаны исходники `detectors/`. Все пробелы сценария A закрыты конфигом без форка: `FULLNAME`, `PHONE_RU`, `PASSPORT_RU`, `SNILS` + `enable: [PASSPORT]` + русский `context`. Сквозной тест: `entity_counts` 8 типов, `restored: 6`, upstream видит только плейсхолдеры.
- **09.12.2026 (вечер)** — сценарий E прогнан: 10 маскирований `{EMAIL:4, FULLNAME:2, PHONE:2, PHONE_RU:3, URL_CREDENTIAL:1}`; границы: «Пётр Сидоров» (2 слова) не ловится, `app_user` в connection string не маскируется, суммы/схема БД не маскируются. Разобраны внутренности Privyx: `detectors/_base.py`+`_pattern.py`+`_catalog.py`, `vaults/{_memory,_sqlite,_redis}.py`, `streaming/sse.py`+`recognizer.py`, `app/_plugins.py` (плагины `plugins.paths`/`plugins.modules` → `setup(app)` → `app.registry(Detector).add(cls)`), `config/defaults.py` (профиль `opencode`), `proxy/_pipeline.py` (`path_mapping: origin|prefix`).
- **09.12.2026 (ночь)** — найден и проверен **реальный бесплатный апстрим**: `text.pollinations.ai` (keyless, SSE). Подтверждены лимиты 16K/45с и «всплывающие» инструменты OpenCode; сквозной прогон через OpenCode с реальной моделью успешен (`restored: 3`). Доказано, что бесплатные модели самого OpenCode через прокси недоступны (429 при дословном воспроизведении запроса) — барьер на уровне отпечатка клиента.
- **10.12.2026** — добавлен **свой детектор-плагин** `plugins/ru_initials.py` (ФИО с инициалами: `Иванов В.П.` / `Иванов ВП` / `Петрова-Водкина А. С.`), подключён через `plugins.paths` + `detectors.ru_initials: {}`. Проверено `privyx doctor` и `privyx detect --transform` (плейсхолдер `<PRIVYX_PERSON_…>`). Разобраны `detectors/_base.py`, `_regex.py` (свой `patterns` не получает встроенных проверок), `_presidio.py` (NER, на тот момент не установлен), `_llm.py`; раздел «Свой детектор» добавлен в README, подробности — в п.6.
- **10.12.2026 (ветка `ner-presidio`)** — включён **NER**: `presidio-analyzer 2.2.366` + `spacy 3.8.21` + модель `ru_core_news_md` (см. п.7). `sm` пропускает 2-словные ФИО, `md` ловит, `lg` (513 МБ) избыточен. 2-словное ФИО («Пётр Сидоров») и адреса теперь маскируются. Побочный эффект: старт прокси ~5 с → в `verify_chain.sh` `sleep 3` заменён на ожидание порта. Сквозной тест с NER: `restored: 6`, `PERSON` в `entity_counts`.
- **10.12.2026 (ветка `ner-presidio`, позже)** — regex-`FULLNAME` **отключён**: сравнение батареей из 8 текстов (diff «до/после») показало ровно одно отличение — убран over-masking («Клиент Иванов Иван Иванович» больше не уходит в upstream целиком), потеряно ничего. Доп. батарея из 10 форм (включая `И. Иванов`, `г-н Иванов…`) — всё найдено NER. Сквозной тест: `Клиент <PRIVYX_PERSON_…>`, `restored: 6`. Подробности — п.8.
