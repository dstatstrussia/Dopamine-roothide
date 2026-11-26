# ios_research.py

Офлайн-помощник для исследования iOS-прошивки. Вместо выдуманного «эксплойта для 27.3» он даёт **реальные данные**, на основе которых исследователь сам пишет реализацию:

- разбирает Mach-O kernelcache (в т.ч. fat-бинарник, выбор slice `arm64e`/`arm64`);
- извлекает сегменты, `staticBase`, UUID, версию ядра;
- находит интересующие символы и считает их оффсеты от `staticBase` (только по реальной symbol table);
- определяет индикаторы PAC / PPL / SPTM / TXM;
- ищет ADRP+ADD-ссылки на строку (эвристика, результаты помечены как кандидаты);
- честно сообщает, что публичного эксплойта для iOS 27.x нет.

Скрипт **не генерирует эксплойты**, не патчит память и не подключается к устройству. Используйте только публичные IPSW и своё устройство/авторизованное тестирование.

## Запуск

```bash
# Анализ публичного IPSW
python3 tools/ios_research.py inspect --ipsw iPhone15,3_27.3_24C5049f_Restore.ipsw \
    --version 27.3 --build 24C5049f --device iPhone15,3 --out ./research

# Анализ уже распакованного kernelcache (рекомендуемый путь: ipsw/pyimg4 → Mach-O)
python3 tools/ios_research.py inspect --kernelcache ./kernelcache.release.iphone16 \
    --version 27.3 --build 24C5049f --arch arm64e --out ./research

# Поиск кссылок на строку (кандидаты требуют ручной проверки)
python3 tools/ios_research.py inspect --kernelcache ./kernelcache ... \
    --xrefs "Darwin Kernel Version" "SPTM" --out ./research

# Сравнение двух билдов: какие оффсеты изменились
python3 tools/ios_research.py compare ./research/report.json ./research-2/report.json

# Статус поддержки версии без анализа файла
python3 tools/ios_research.py status --version 27.3 --build 24C5049f
```

Результат: `report.json` (машиночитаемый) и `report.md` (для чтения) в `--out`.
Если kernelcache внутри IPSW запакован в IM4P, скрипт сохранит payload и скажет, что нужно распаковать его внешним инструментом (`ipsw`, `pyimg4` + LZFSE) и запустить `--kernelcache`.

## Что делать с отчётом

1. Сверить `kernelVersion`, `staticBase` и UUID с ожидаемым билдом.
2. Перенести оффсеты символов в свою реализацию — но **проверить каждый вручную**.
3. Использовать `compare` между билдами, чтобы найти сдвинувшиеся оффсеты (patchfinding).
4. Для strip-нутых кэшей: symbol table отсутствует — нужна pattern-подобная работа XPF; см. [`../docs/JAILBREAK_RESEARCH_METHODOLOGY.md`](../docs/JAILBREAK_RESEARCH_METHODOLOGY.md).
5. Помнить: наличие оффсетов ещё не даёт рабочую цепочку. Уязвимость и её воспроизводимость нужно находить отдельно.

## Ограничения

- Поддерживаются 64-битные Mach-O (`MH_MAGIC_64`) и fat-бинарники.
- Распаковка IM4P/LZFSE не реализована намеренно: лучше использовать проверенные внешние утилиты, чем неполный парсер.
- Эвристический xref-сканер ищет только связку `ADRP + ADD #imm` — это кандидаты, а не гарантированные ссылки.
- Скрипт не знает о «новых» уязвимостях и не придумывает CVE.
