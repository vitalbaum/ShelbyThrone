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
  изменения содержимого. Лента обновляется вместе с глобальными списками.
- В репозитории allow-domains на момент сборки не указан файл лицензии; исходные данные
  принадлежат их авторам (itdog.info).

## Кастомные списки ShelbyThrone

- `steam-workshop.srs` и `cloudflare-basic.srs` созданы для ShelbyThrone из исходных JSON
  в `src/` командой `sing-box rule-set compile`. Лицензия — в составе проекта ShelbyThrone.

## Встроенный помощник Discord

- **discord-voice-proxy** — открытый проект для загрузки force-proxy в процесс Discord:
  <https://github.com/runetfreedom/discord-voice-proxy> (GPL-3.0,
  `LICENSE-discord-voice-proxy.txt`). Используются официальные DLL `DWrite.dll` и
  `force-proxy.dll` из релиза `v0.2.1`.
- **force-proxy** — перехват TCP/UDP через SOCKS5:
  <https://github.com/runetfreedom/force-proxy> (GPL-3.0, `LICENSE-force-proxy.txt`).
- Помощник включается в настройках и автоматически настраивает обычный Discord
  (Electron: Stable/PTB/Canary). Локальный SOCKS5 при выключенном VPN переходит на
  прямое соединение. Discord Phoenix/Sunbird не затрагивается.

## Ядра (`resources/cores`)

- **sing-box 1.14.9** — GPL-3.0 (`LICENSE-sing-box.txt`), <https://github.com/SagerNet/sing-box>
- **Xray-core 26.11.9** — MPL-2.0 (`LICENSE-xray.txt`), <https://github.com/XTLS/Xray-core>
- **wintun.dll** — Prebuilt Binaries License (`LICENSE-wintun.txt`), <https://www.wintun.net/>
