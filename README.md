# witness-protocol — ПРОТОКОЛ СВИДЕТЕЛЬСТВА

**1 смысл = 1 репо:** здесь живёт открытый стандарт машинной приёмки пункта агентом:
`claim → evidence {run_id, sha, http, sha256, такт}` + честные статусы + встроенная верификация.
Не портфолио, не декларация — работающий механизм: спека, схема, верификатор на stdlib, CI-гейт.

| Параметр | Значение |
|---|---|
| Спека | [SPEC.md](SPEC.md) · v0.1 · `witness/1` |
| Схема | [evidence.schema.json](evidence.schema.json) · JSON Schema draft 2020-12 |
| Верификатор | [verify_witness.py](verify_witness.py) · только stdlib |
| Свидетельство об издании | [witness/WP-0001.json](witness/WP-0001.json) |
| Статус тела | `IMPLEMENTED_NOT_ACCEPTED` — честный красный: издано, приёмка Хозяина впереди |

## Проверка в три команды

```bash
python3 verify_witness.py --selftest
python3 verify_witness.py witness/ --files
python3 -m unittest discover -s tests -v
```

## Происхождение

Практика родилась в организме rtynbirf: автомат `invariant-witness` (87 тел флота),
такты pentad, `claim→evidence` в lex-domus, вещество-корпус `cycle-212` в genesis.
Издание — 2026-12-28, агентная сессия по прямому поручению Хозяина.

## Совместимость

SLSA-аттестации, C2PA-манифесты, W3C PROV/VC, MCP-инструмент `witness.verify`,
поле `witness.uri` в A2A Agent Card — см. SPEC §5. Одно другого не исключает.

## Границы (честный красный)

- Протокол не доказывает корректность принимаемых пунктов — только факт машинной проверки.
- MCP-обёртка и Agent Card — §5 спеки, реализуются приёмкой.
- Мембранная автоматика (hologram, ноосетка, баннеры) подключается автоматом дома при приёмке.

## Связанные тела

`rtynbirf/invariant-manifest` (ядро инварианта) · `rtynbirf/assembly-protocol` (верификация через исполнение) ·
`rtynbirf/genesis-engine-project/genesis` (вещество) · `rtynbirf/index` (SSOT-реестр) · `rtynbirf/repo-seed` (мембрана)
