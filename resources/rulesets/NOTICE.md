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

## Discord и droute

- **droute** — открытый проект snowluwu для TCP/UDP через SOCKS5 в Discord:
  <https://github.com/snowluwu/droute> (GPL-3.0).
- `resources/droute/electron/droute.exe` — официальный релиз **2.3.1** для Discord
  Electron (Stable/PTB/Canary), SHA-256 `1c6a6400606dda80b8bdb7bba50d009f7a9c1d1c809b55ade78e1754cb9823f8`.
- `resources/droute/phoenix/droute.exe` — официальный релиз **3.0.0-rc.2** для Discord
  Phoenix/Sunbird, SHA-256 `35944e35f887243585b394903e8b8ff917e7ffc41eea8e54ddc9636276bfa7a1`.
- Лицензии и README каждой ветки лежат рядом с её exe. Droute использует Weave и
  MinHook; их лицензии — в `resources/droute/*/licenses/`.
- Старые файлы force-proxy (`native/assets/discord-proxy`) больше не устанавливаются.
  Код умеет распознать и удалить только установленные ShelbyThrone 1.0 файлы.

## Ядра (`resources/cores`)

- **sing-box 1.14.10** — GPL-3.0 (`LICENSE-sing-box.txt`), <https://github.com/SagerNet/sing-box>
- **Xray-core 26.11.9** — MPL-2.0 (`LICENSE-xray.txt`), <https://github.com/XTLS/Xray-core>
- **wintun.dll** — Prebuilt Binaries License (`LICENSE-wintun.txt`), <https://www.wintun.net/>

## Флаги стран

- Иконки флагов для интерфейса собраны из **flag-icons 7.9.0** (MIT, Panayiotis Lipiridis):
  <https://github.com/lipis/flag-icons>. Исходные SVG не входят в portable-сборку:
  в exe встроены только подготовленные PNG и уведомление об авторстве.
