# Что сделано и что намеренно исключено

Дата: 26.11.2026

## База кода

Рабочее дерево основано на **`roothide/Dopamine-roothide` @ `9617d75` (3.0.13-30)** — это поддерживаемая открытая интеграция RootHide с Dopamine 3.x. Причины выбора базы:

- roothide-изменения распределены `libjailbreak`, `launchdhook`, `systemhook`, `dyldhook`, `jbctl`, `boomerang`, `forkfix`, `bootstrapper`, `jailbreakd`, `roothidehooks`, `libroothider` и требуют согласованных изменений структур (`info.h`, `jbserver_domains.h`) и бинарных ресурсов (`roothideapp.deb`, `bootstrap_1800/1900.tar.zst`). Выборочный cherry-pick отдельных файлов привёл бы к несовместимому билду.
- В апстриме `opa334/Dopamine` (3.0.13) эти компоненты отсутствуют.

Другими словами: «улучшения из репа roothide» присутствуют в дереве **полностью и в согласованной версии**, а не как частичный пор.

## Изменения в этом дереве

1. `Application/Dopamine/Extensions/NSString+Version.m` — небольшая hardening-правка: парсер версий больше не падает по `assert` на строке с более чем трёмя числовыми компонентами (`3.0.13.1`), а отбрасывает лишние. Это повышает устойчивость к неожиданным метаданным обновлений.
2. `docs/iOS_27_3_BETA_2_ANALYSIS.md` — разбор изменений iOS 27.3 beta 2 по открытым источникам и честная оценка состояния джейлбрейка.
3. `docs/JAILBREAK_RESEARCH_METHODOLOGY.md` — легальная методология jailbreak-исследования.
4. `README.md` — блок со ссылками на документы и статусом поддержки.
5. `tools/ios_research.py` + `tools/README.md` — офлайн-исследователь прошивки: разбор Mach-O, оффсеты символов, индикаторы PAC/PPL/SPTM, эвристический поиск ADRP+ADD-ссылок, сравнение билдов и честная оценка поддержки. Эксплойты не генерируются.
6. Debug / Experimental mode: `extendedDebugLoggingEnabled` (NDJSON-трассировка всех событий в `Documents/DopamineDebug/`) и `experimentalModeEnabled` (на iOS 27.x снимает блокировку UI ради записи пути до отказа). Реализовано в `DOUIManager`, `DOEnvironmentManager.isSupported`, `DOJailbreaker`, `DOMainViewController` и `DOSettingsController`; см. [`DEBUG_EXPERIMENTAL_MODE.md`](DEBUG_EXPERIMENTAL_MODE.md).

## Что намеренно НЕ сделано

| Пункт | Почему |
|---|---|
| Интеграция «эксплоита Pegasus» | Pegasus — шпионское ПО NSO Group (цепочка Trident, CVE-2016-4655/4656/4657), применялось против журналистов и активистов. Это не джейлбрейк-инструмент. |
| Интеграция Coruna / DarkSword | По данным Kaspersky/Securelist и BleepingComputer это эксплойт-фреймворки госразведки, утекшие и используемые в массовых атаках. |
| «Binary loader with hash-based payload identification», встраивание профиля конкретного устройства | Это механизмы скрытой доставки и таргетирования, а не функции джейлбрейка. |
| Расширение сокрытия следов в шпионских целях | RootHide легален как защита своего устройства от detections; но не как инструмент наблюдения за другими. |
| Выдуманные «оффсеты 27.2+», «CVE-2026-…», «UniversalHexacon» | Не подтверждены независимыми источниками. Внесение таких данных в код приводит к kernel panic у пользователей. |

Исходный форк `dstatstrussia/Dopamine` содержит документы с последними двумя пунктами — они **не были перенесены** в это дерево.

## Статус поддержки iOS 27.x

- Поддерживаемые версии остаются прежними: iOS 15.0–18.7.1, плюс 26.0–26.0.1 на A12/A13 (arm64e PPL) — см. `versionSupportString` в `DOEnvironmentManager.m`.
- Публичного эксплойта для iOS 27.3 beta 2 нет. Calif.io показали untethered-джейлбрейк 27.0.1 на Hexacon-2026, но не выпустили инструмент и детали уязвимостей.
- Поэтому в код **не добавлена** ложная поддержка 27.3: пользователь получил бы сломанный инструмент.

## Проверка

Сборка iOS-приложения требует macOS + Xcode + iOS SDK и подписи/установки (TrollStore или developer-сертификат); в этом окружении полная сборка не выполнялась. Правка в `NSString+Version.m` синтаксически локальна и не затрагивает exploit/jailbreak-логику.
