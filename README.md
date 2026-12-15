# ShelbyThrone

VPN для Windows, который просто работает: распаковал, добавил VLESS — подключился.

![Главная](docs/screenshots/home.png)

## Зачем

Чтобы быстро подключиться к своему VPN-серверу и не возиться с настройками. Можно пустить в VPN весь трафик или только нужные сайты и приложения. Голос в обычном Discord при этом работает через системный прокси — TUN для этого не нужен.

## Что умеет

- VLESS, Reality, XHTTP, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, WireGuard и другие протоколы.
- Ссылки, подписки, несколько профилей и проверка задержки.
- Весь трафик через VPN или только выбранные сайты и приложения.
- Системный прокси или TUN.
- Голос обычного Discord (Stable, PTB, Canary) через системный прокси вместо TUN — помощник включается сам.
- Portable: все данные лежат рядом с exe.

## Скачать

Готовые сборки — в [Releases](../../releases/latest). Как запускать portable — в [README_PORTABLE.md](README_PORTABLE.md).

## Быстрый старт

1. Распакуй архив.
2. Запусти `ShelbyThrone.exe`.
3. Добавь VLESS-ссылку или подписку.
4. Нажми большую кнопку подключения.

Windows 10/11, 64 бита. Exe не подписан, SmartScreen может предупредить.

## Discord

Помощник Discord - опция в настройках. Позволяет голосу работать через системный прокси вместо TUN. Поддерживается обычный Discord (Electron: Stable, PTB, Canary). Если Discord установлен или обновлён после запуска ShelbyThrone, перезапусти ShelbyThrone.

**Phoenix/Sunbird пока не поддерживается** — добавим отдельно после официального релиза Phoenix.

## Готовые списки маршрутизации или свои настройки

В разделе «Правила» уже есть готовые списки для популярных сервисов и сайтов. Включи нужные — и через VPN пойдёт только их трафик, остальное останется напрямую.

Свои правила тоже можно добавить:

- выбрать готовые списки;
- добавить свои домены, IP или приложения;
- создать свой список прямо в приложении;
- импортировать `.srs` или `.json`;
- обновить глобальные списки одной кнопкой.

Всё это работает в режиме «Только выбранное — в VPN». Если включить «Весь трафик в VPN», правила не нужны — через VPN пойдёт всё.

![Правила](docs/screenshots/ruleset.png)

## Скриншоты

![Настройки](docs/screenshots/settings.png)

## Благодарности

- [throneproj/Throne](https://github.com/throneproj/Throne) — идеи, вдохновившие ShelbyThrone.
- [SagerNet/sing-box](https://github.com/SagerNet/sing-box) — маршрутизация.
- [XTLS/Xray-core](https://github.com/XTLS/Xray-core) — XHTTP.
- [runetfreedom/discord-voice-proxy](https://github.com/runetfreedom/discord-voice-proxy) и [runetfreedom/force-proxy](https://github.com/runetfreedom/force-proxy) — голос Discord.
- [ushan0v/forkop-lists](https://github.com/ushan0v/forkop-lists) и [itdoginfo/allow-domains](https://github.com/itdoginfo/allow-domains) — списки правил.
- [WireGuard/wintun](https://github.com/WireGuard/wintun) — TUN-драйвер.
- [rsms/inter](https://github.com/rsms/inter) и [JetBrains/JetBrainsMono](https://github.com/JetBrains/JetBrainsMono) — шрифты.
- [emilk/egui](https://github.com/emilk/egui) — интерфейс; остальные библиотеки — в `native/Cargo.toml`.

Лицензия ShelbyThrone — GPL-3.0 ([LICENSE](LICENSE)). Лицензии и атрибуция компонентов — в [NOTICE.md](resources/rulesets/NOTICE.md) и [ARCHITECTURE.md](ARCHITECTURE.md).
