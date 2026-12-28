# witness-protocol — ПРОТОКОЛ СВИДЕТЕЛЬСТВА

**1 смысл = 1 репо:** здесь живёт открытый стандарт машинной приёмки пункта агентом:
`claim → evidence {run_id, sha, http, sha256, такт}` + честные статусы + встроенная верификация.
Не портфолио, не декларация — работающий механизм: спека, схема, верификатор на stdlib, CI-гейт.

| Параметр | Значение |
|---|---|
| Спека | [SPEC.md](SPEC.md) · v0.2 · `witness/1` + внутренняя летопись |
| Конечный автомат | [FSM.md](FSM.md) · OBSERVE → VALIDATE → PLAN → APPLY → VERIFY → RECORD → DONE |
| Ядро переходов | [fsm.py](fsm.py) · детерминированная функция, stdlib-only |
| Схема | [evidence.schema.json](evidence.schema.json) · JSON Schema draft 2020-12 |
| Верификатор | [verify_witness.py](verify_witness.py) · только stdlib |
| Летопись | [ledger.jsonl](ledger.jsonl) · цепь SHA-256 свидетельств |
| Исполнитель летописи | [ledger.py](ledger.py) · только stdlib |
| Схема летописи | [ledger.schema.json](ledger.schema.json) |
| Свидетельства | [WP-0001](witness/WP-0001.json) · [WP-0002](witness/WP-0002.json) |
| Статус тела | `IMPLEMENTED_NOT_ACCEPTED` — честный красный: издано, приёмка Хозяина впереди |

## Проверка

```bash
python3 verify_witness.py --selftest
python3 verify_witness.py witness/ --files
python3 ledger.py --verify
python3 -m unittest discover -s tests -v
```

## Происхождение

Практика родилась в организме rtynbirf: автомат `invariant-witness` (87 тел флота),
такты pentad, `claim→evidence` в lex-domus, вещество-корпус `cycle-212` в genesis.
Издание — 2026-12-28, агентная сессия по прямому поручению Хозяина.

## Летопись Дома

`ledger.jsonl` связывает свидетельства цепью SHA-256. Каждая запись содержит
номер, адрес свидетельства, печать его канонического содержимого и печать
предыдущей записи. Изменение свидетельства, разрыв цепи и повторный ID
отклоняются локальной проверкой.

```bash
python3 ledger.py --append witness/WP-NNNN.json  # путь к новому, ещё не внесённому свидетельству
python3 ledger.py --verify
python3 -m unittest discover -s tests -v
```

Механизм работает только с файлами тела и Python stdlib. Никаких внешних
источников, сетевых запросов, API или адаптеров.

## Границы (честный красный)

- Цепь доказывает целостность записей относительно сохранённого корня, но не истинность утверждений.
- Полная перепись истории вместе с корнем не обнаруживается одной лишь цепью; история Git остаётся отдельным слоем сохранения.
- Приёмка Хозяина не подменяется зелёным тестом.

## Связанные тела

`rtynbirf/invariant-manifest` (ядро инварианта) · `rtynbirf/assembly-protocol` (верификация через исполнение) ·
`rtynbirf/genesis-engine-project/genesis` (вещество) · `rtynbirf/index` (SSOT-реестр) · `rtynbirf/repo-seed` (мембрана)
