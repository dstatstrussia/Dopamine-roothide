# Debug / Experimental mode

Это диагностический режим для исследования совместимости, а не способ получить джейлбрейк на неподдерживаемой версии.

## Включение

Settings → **Debug / Experimental**:

| Переключатель | Ключ предпочтения | Действие |
|---|---|---|
| Extended Debug Logging | `extendedDebugLoggingEnabled` | Пишет полную NDJSON-трассировку всех событий в файл; включает подробный UI-лог. |
| Experimental iOS 27 Mode | `experimentalModeEnabled` | На iOS 27.x снимает блокировку кнопки jailbreak, чтобы записать весь путь до отказа. |

После включения перезапустите приложение, чтобы меню перестроилось (спекifiers кэшируются).

## Что пишется в лог

Файл: `~/Documents/DopamineDebug/session-YYYYMMDD-HHMMSS.ndjson` (папка доступна через «Файлы» — в форке включён `UIFileSharingEnabled`).

Строка — JSON-объект:

```json
{"ts":"2026-11-26T20:31:02.481+0000","category":"log","event":"Patchfinding","data":{"debug":false,"update":false,"elapsedMs":812}}
```

Категории:

- `log` — каждое сообщение, которое проходит через `sendLog`, с временем от предыдущего события (`elapsedMs`). Сюда попадают все шаги: patchfinding, exploitation, phys r/w, elevate privileges, launchd hook и т.д.
- `session` — `environment_snapshot`, `jailbreak_started`, `jailbreak_finished`, `jailbreak_failed`, `jailbreak_succeeded`.
- `compat` — `support_evaluated` с причиной и количеством доступных exploit/PAC/PPL, а также `experimentalOverride`.

Снимок окружения содержит: версию и major-номер iOS, модель устройства (`hw.machine`), `cpufamily`, флаги arm64e/SPTM/PAC/PPL, состояние поддержки и джейлбрейка, число доступных эксплойтов, состояние обоих переключателей.

## Важно

- Логирование **best-effort**: ошибка записи никогда не прерывает джейлбрейк (`@try/@catch` вокруг сериализации и записи).
- В лог не пишутся пароли, ключи, токены и содержимое пользовательских данных — только технические поля и те же сообщения, что видны в UI.
- Файлы логов всё же содержат модель устройства и версию iOS — перед публикацией проверьте содержимое.
- Experimental mode **не добавляет эксплойт**. Для iOS 27.x публичной цепочки нет; попытка завершится ошибкой в `doExploitation` (`Kernel exploit is required but we did not find any`), и эта ошибка будет записана в лог. Это и есть цель режима — собрать диагностику.
- Никаких выдуманных оффсетов, «CVE-2026-…» или профилей конкретных устройств в код не вносилось. См. [`SCOPE_AND_STATUS.md`](SCOPE_AND_STATUS.md).
- Режим предназначен только для своего устройства / авторизованного тестирования. См. [`JAILBREAK_RESEARCH_METHODOLOGY.md`](JAILBREAK_RESEARCH_METHODOLOGY.md).
