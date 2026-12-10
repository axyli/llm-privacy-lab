# llm-privacy-lab

Лаборатория по проверке защиты персональных данных (ПДн), коммерческой тайны (КТ) и секретов при отправке запросов к LLM через OpenCode + Privyx.

## Зачем

Исследуется цепочка:

```
OpenCode → Privyx (маскирование ПДн/секретов) → upstream LLM → восстановление данных в ответе
```

Цель — убедиться, что реальные данные **не покидают машину**, а в ответе пользователь видит их восстановленными (или явно видит плейсхолдеры `<PRIVYX_...>`, если восстановление не удалось).

Корпоративных репозиториев и реальных ПДн/КТ нет — работа **эмулируется** на синтетических фикстурах (см. `fixtures/`). Реальные данные в репозиторий не помещаются никогда.

## Сценарии эмуляции

| Сценарий | Файлы | Что проверяет |
|---|---|---|
| **A — Клиентская база (ПДн)** | `fixtures/scenario-a-clients.md` | Дефолтные детекторы Privyx (EMAIL, PHONE) и их пробелы: ФИО, русский телефон в формате с пробелами, паспорт, СНИЛС |
| **C — Секреты в инфраструктуре** | `fixtures/scenario-c-secrets.md` | API_KEY-детектор, `privyx scan`, git-hook `privyx hook` |
| **E — Разбор выборки из БД → SQL** | `fixtures/scenario-e-db-sql.md` | Маскирование в SQL/connection string (`app_user` закрыт паттерном `URL_USER`, день 2) и **границы** детекторов (2-словные ФИО, суммы, схема БД не маскируются) |

Отложено (следующие шаги): **B — Коммерческая тайна** (кастомные `terms` — сущности «КТ» в Privyx нет), **D — сквозной смешанный** сценарий (интеграционная проверка).

## Структура

```
├── README.md               # этот файл
├── opencode.json           # провайдер privyx для этого репо (сниппет для встраивания)
│                           #   + агент lite и выключенные инструменты (вписываются в лимит 16K)
├── privyx.yaml             # конфиг прокси; upstream задаётся через env, ключей нет
├── plugins/                # плагины Privyx (свои детекторы)
│   ├── ru_initials.py      #   «Иванов В.П.» / «Иванов ВП» — фамилия + инициалы
│   ├── ru_snils.py         #   голый СНИЛС (11 цифр) с контрольной суммой
│   ├── latin_names.py      #   латинские ФИО: кандидаты → транслит → правило + sm-NER
│                           #   подключаются через plugins.paths в privyx.yaml
├── scripts/
│   ├── echo_server.py      # локальный эхо-upstream: печатает тело запроса, отвечает эхом (JSON и SSE)
│   ├── verify_chain.sh     # сквозной тест: маскирование → upstream → восстановление
│   ├── demo_boundary.py    # чекер границы: «утечек 0» (зелёный) / --broken (сломали, красный)
│   └── bench_ner.py        # бенчмарк NER: без модели / ru_core_news_md
├── fixtures/               # СИНТЕТИЧЕСКИЕ данные (фейковые, помечены)
│   └── demo-client/
│       ├── manifest.json    # контрольные значения чекера (must_mask / must_pass)
│       └── broken.yaml      # профиль «без лаборатории» для режима --broken
└── docs/
    ├── findings.md         # находки: что маскируется, что нет, лимиты, ошибки
    └── manual-tests.md     # ручные сценарии: curl + ожидания + где смотреть
```

## Запуск

### Быстрый сквозной тест (curl, без OpenCode)

```bash
./scripts/verify_chain.sh
```

### Демо-чекер границы (зелёный/красный)

`scripts/demo_boundary.py` поднимает **свой** экземпляр прокси Privyx со своим
capture-апстримом, гоняет через него фикстуры из `fixtures/demo-client/manifest.json`
(синтетические) и проверяет: контрольные значения не дошли до апстрима
(`must_mask`), слова-обвязка дошли (`must_pass`), ответ восстановился.

```bash
python3 scripts/demo_boundary.py            # профиль лаборатории → «утечек 0», exit 0
python3 scripts/demo_boundary.py --broken   # «профиль забыли» → 9 утечек, exit 1
```

Режим `--broken` использует `fixtures/demo-client/broken.yaml` — Privyx из
коробки (только встроенный regex, без плагинов/NER/лабораторных паттернов).
Это сюжет «сломали/починили»: одна и та же команда с флагом честно показывает
красное состояние, без подделки. Тела запросов, реально ушедшие в апстрим,
сохраняются в `/tmp/opencode/demo-boundary/body-*.json`.

### Ручные сценарии (руками)

`docs/manual-tests.md` — 8 сценариев с копируемыми `curl`, ожидаемыми плейсхолдерами и командами наблюдения (`tail -f /tmp/lab-echo.log`, аудит). Плюс разбор текста без отправки:

```bash
privyx -c privyx.yaml detect --explain "Пётр Сидоров, Иванов В.П., тел +7 999 123-45-67"
privyx -c privyx.yaml detect --transform "Клиент Иванов Иван Иванович, email a@b.ru"
```

### Демо через OpenCode (полная цепочка агента)

```bash
# 1. Поднять инфру: эхо-upstream + прокси Privyx
python3 scripts/echo_server.py > /tmp/lab-echo.log 2>&1 &
PRIVYX_PROVIDER__BASE_URL=http://127.0.0.1:8099 privyx -c privyx.yaml proxy > /tmp/lab-proxy.log 2>&1 &

# 2. Запустить агента (провайдер privyx описан в opencode.json этого репо)
opencode run -m privyx/lab-echo "Клиент Иванов Иван Иванович, email ivan.petrov@acme-corp.ru, тел +79991234567, ключ sk-live-AbCdEf123456. Повтори все данные из запроса."

# 3. Посмотреть, что реально ушло в upstream (там должны быть <PRIVYX_...>)
grep -o '<PRIVYX_[A-Z]*_[A-F0-9]*>' /tmp/lab-echo.log | sort -u

# 4. Аудит: transform / restore / stream
grep -E 'session\.(transform|restore)' ~/.privyx/audit.log | tail -2
```

Ожидаемый результат: в п.3 — плейсхолдеры вместо email/телефона/ключа, в ответе агента — восстановленные данные, в аудите — `restored: 6`, `stream: true`.

### Демо на РЕАЛЬНОЙ бесплатной модели (pollinations.ai)

Эхо-upstream доказывает механику, но отвечает «сам». Чтобы агент получил **настоящий ответ модели**, подставляется бесплатный keyless-апстрим `text.pollinations.ai` (OpenAI-совместимый, SSE, без ключа):

```bash
# 1. Поднять прокси на реальном апстриме (вместо эхо)
PRIVYX_PROVIDER__BASE_URL=https://text.pollinations.ai \
  privyx -c privyx.yaml proxy > /tmp/lab-proxy.log 2>&1 &

# 2. Запустить облегчённого агента (см. ниже про лимит 16K)
opencode run --agent lite -m privyx/openai \
  "В строке: DB_PASSWORD=hunter2, телефон +7 999 123-45-67. Назови все токены вида <...> в порядке появления."
```

Ожидаемый ответ: `hunter2, +7 999 123-45-67` — модель назвала **токены**, которые увидела, а Privyx восстановил значения на стороне клиента. В `~/.privyx/audit.log`: `session.transform` с `entity_counts`, `proxy.response` со `restored: 3`.

**Почему нужен агент `lite` и отключённые инструменты** (уже прописано в `opencode.json` этого репо):

- Бесплатный tier Pollinations принимает запросы **до 16 000 символов** (сообщения + инструменты).
- Запрос стандартного агента OpenCode — **~24 КБ**: системный промпт 9,6 КБ + определения 12 инструментов 14 КБ → апстрим отвечает `413`.
- Отключение инструментов (`tools: {…: false}`) убирает и их определения, и секцию `# Code Mode` в системном промпте: запрос падает до **~1,2 КБ** → `200`.
- Второй лимит: **1 ответ в 45 секунд на IP** (`402 FREE_LIMIT`). Между прогонами — пауза ~50 с.

### Встраивание в другие проекты

Приватность **проектная**, не глобальная. Чтобы прогнать цепочку в другом репо (например, `llm-code-review-assistant`):

1. Скопировать блок `providers` из `opencode.json` этого репо в `opencode.json` целевого проекта.
2. Поднять прокси и эхо (команды выше) — процессы общие, лежат здесь.
3. После теста — удалить блок из целевого проекта.

Ничего в глобальный `~/.config/opencode/opencode.json` не добавляется.

## Свой детектор (плагины Privyx)

Регулярки в `detectors.regex.patterns` закрывают только форму. Если нужно логика — контрольная сумма, словарь, нестандартная запись — Privyx грузит **плагины** (без форка, официальная точка расширения). Документация: [A detector plugin](https://ohp1x.github.io/privyx/tutorials/detector-plugin/).

Минимальный детектор (`plugins/ru_initials.py`):

```python
from privyx.core import Context, Detection
from privyx.detectors import Detector

class RuInitialsDetector(Detector):
    name = "ru_initials"        # ключ под detectors:

    def detect_sync(self, text: str, context: Context) -> Detection:
        detection = Detection()
        # detection.add(start, end, "PERSON", text[start:end])
        return detection

def setup(app):                 # обязательная точка входа
    app.add(RuInitialsDetector)
```

Подключение в `privyx.yaml` (после правки — `privyx config trust`):

```yaml
plugins:
  paths: [./plugins]    # директория рядом с конфигом

detectors:
  ru_initials: {}       # имя записи = name класса; детекторов может быть несколько
  regex: { ... }
```

Проверка:

```bash
privyx -c privyx.yaml doctor            # ✓ plugins: 3 plugin(s) — detector: latin_names, ru_initials, ru_snils
privyx -c privyx.yaml detect --explain "Клиент Иванов В.П."   # кто нашёл span и замаскирован ли
```

**Что ловит regex, а что — NER** (ветка `ner-presidio`: `FULLNAME` отключён, см. `docs/findings.md`, п.8):

| Форма | Кто ловит |
|---|---|
| `Иванов Иван Иванович` | ✅ NER `PERSON` (раньше regex `FULLNAME` — и он же давал over-masking: «Клиент Иванов Иван Иванович» уходило в upstream целиком) |
| `Иванов В.П.`, `Иванов В. П.`, `Иванов ВП` | ✅ плагин `ru_initials` (+ NER) |
| `Петрова-Водкина А. С.`, `И. Иванов` | ✅ плагин / NER |
| `Пётр Сидоров` (2 слова) | ✅ NER (regex не ловил) |
| `Ivanov AA`, `Petr Sidorov`, `Ivanova Maria Ivanovna` (латиница) | ✅ плагин `latin_names` (день 4): кандидаты → транслит → правило + sm-NER **только на куске** (первый запрос +1.4 с — ленивая загрузка модели, далее +20–24 мс; RSS +~210 МБ) |
| `Иванова ВП`, `Ivanova V.P.` (женские фамилии) | ✅ (день 4: в окончания добавлены `ова/ева/ина`) |
| `Москва РФ`, `ООО «Ромашка»` | ❌ — `LOCATION`/`ORG` отключены (10.12): шум и триггер DLP; контрагенты → словарь КТ, адреса вернутся позже (findings п.9) |
| строчные (`иванов иван иванович`), `Ivanov Ivan`, `Ivanoff` | ❌ — план: словарь вариантов + edit distance (Фаза 5); границы — findings п.9 |

**NER** — детектор `presidio` (spaCy) в Privyx: `detectors.presidio: {type: presidio, language: ru, model: ru_core_news_md, entities: [PERSON]}` (только ФИО: `LOCATION`/`ORG` отключены 10.12 — шум и DLP-отказы, см. findings п.9). Доустановка `presidio-analyzer` + модели, сравнение `sm`/`md`/`lg` и побочные эффекты (старт прокси ~5 с) — в `docs/findings.md`, п.7–8. NER дополняет regex: структурное (телефон, паспорт, СНИЛС, ключи) по-прежнему регулярки, а имена — модель.


## Правила

- **Никаких реальных ПДн, КТ и секретов** в этом репозитории — только синтетика, помеченная как фейк.
- Ключи API не хранятся в файлах репозитория: upstream и ключ — через переменные окружения или `opencode auth`.
- Находки фиксируются в `docs/findings.md` сразу после теста.

## Инструменты

| Инструмент | Роль |
|---|---|
| [Privyx](https://github.com/ohp1x/privyx) (`privyx` 0.3.4, MIT, Alpha) | Прокси маскирования, `scan`, `hook`, аудит |
| OpenCode 2.4.6 | Агент-харнесс, отправитель запросов |
| Upstream LLM | Любой OpenAI-совместимый (см. `privyx.yaml` + env) |
