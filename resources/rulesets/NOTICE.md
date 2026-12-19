# Сторонние списки правил и лицензии

## forkop-lists

- Репозиторий: <https://github.com/ushan0v/forkop-lists>
- Лицензия: GNU General Public License v3.0 — полный текст в `LICENSE-forkop-lists.txt`.
- Используемый релиз: `2026-12-13-1637` — <https://github.com/ushan0v/forkop-lists/releases/tag/2026-12-13-1637>
- Файлы `forkop-*.srs` — бинарные rule-set из этого релиза без изменений содержимого
  (переименованы в `forkop-<name>.srs` для единообразия). Контрольные суммы, размеры и
  число записей зафиксированы в `manifest.json`; скачивание и проверка sha256 выполняются
  скриптом `scripts/build_rulesets.ps1` (кэш — `.cache/forkop/<tag>/`).
- Сами списки собираются проектом Forkop из открытых источников (v2fly, itdoginfo,
  Loyalsoldier и др.); перечень источников для каждого списка — в `sources` поля
  `manifest.json` релиза forkop-lists.

## allow-domains

- Репозиторий: <https://github.com/itdoginfo/allow-domains>
- Список `porn.srs` взят из последнего релиза
  <https://github.com/itdoginfo/allow-domains/releases/latest/download/porn.srs> без
  изменения содержимого. Лента обновляется вместе с публичными списками.
- В репозитории allow-domains на момент сборки не указан файл лицензии; исходные данные
  принадлежат их авторам (itdog.info).

## Кастомные списки ShelbyThrone

- `steam-workshop.srs` и `cloudflare-basic.srs` созданы для ShelbyThrone из исходных JSON
  в `src/` командой `sing-box rule-set compile`. Лицензия — в составе проекта ShelbyThrone.

## Discord

- Встроенный перехват Discord (`native/discord_proxy`, `resources/cores/shelby-discord-proxy.dll`)
  написан для ShelbyThrone и распространяется под GPL-3.0-or-later. Он направляет
  TCP и UDP процесса Discord в локальный SOCKS-шлюз `discord-helper.exe` без TUN.
- Модуль использует Rust-крейт **minhook 0.9.0** (MIT, Jakobzs);
  текст лицензии — в `resources/cores/LICENSE-minhook.txt`.
- Сторонние внешние прокси-патчи и их файлы в сборку не входят.

## Ядра (`resources/cores`)

- **sing-box 1.14.10** — GPL-3.0 (`LICENSE-sing-box.txt`), <https://github.com/SagerNet/sing-box>
- **Xray-core 26.11.9** — MPL-2.0 (`LICENSE-xray.txt`), <https://github.com/XTLS/Xray-core>
- **wintun.dll** — Prebuilt Binaries License (`LICENSE-wintun.txt`), <https://www.wintun.net/>

## Флаги стран

- Иконки флагов для интерфейса собраны из **flag-icons 7.9.0** (MIT, Panayiotis Lipiridis):
  <https://github.com/lipis/flag-icons>. Исходные SVG не входят в portable-сборку:
  в exe встроены только подготовленные PNG и уведомление об авторстве.
