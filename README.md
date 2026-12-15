# ShelbyThrone

**Нативный VPN-клиент для Windows на Rust.** Графический интерфейс — egui/eframe: без WebView, Electron, HTML и JavaScript. Ядро маршрутизации — **sing-box 1.14.9**, помощник для XHTTP — **Xray 26.11.9**.

## Возможности

- **Протоколы:** VLESS (Reality, WS, gRPC, HTTP/HTTPUpgrade, XHTTP через Xray), VMess, Trojan, Shadowsocks, Hysteria, Hysteria2, TUIC, WireGuard, SOCKS/HTTP, AnyTLS, SSH, ShadowTLS.
- **Подписки и импорт:** одиночные ссылки, списки ссылок, base64-обёртки, sing-box JSON, v2rayN JSON, базовый Clash YAML; обновление подписок, выбор и удаление профилей, тест задержки.
- **Два режима:** «Только выбранное — в VPN» (по умолчанию `direct`, выбранные `.srs`/домены/IP/приложения → `proxy`) и «Весь трафик в VPN» (весь трафик через `proxy`, списки/домены/приложения в этом режиме отключены). Переключатель TUN/системный прокси — на главной.
- **Правила `.srs`:** 28 списков `ushan0v/forkop-lists` + **Porn (allow-domains)** из `itdoginfo/allow-domains` + наборы **STEAM WORKSHOP** и **CLOUDFLARE БАЗОВЫЙ**; кнопка «Обновить глобальные списки» обновляет forkop и allow-domains одним действием, импорт своих `.srs`/JSON, включение/выключение.
- **Приложения и домены:** маршрутизация по домену/подсети/IP/ключевому слову и по `.exe` (через TUN).
- **Правила в одном месте:** списки, свои локальные правила, домены/IP и приложения объединены в разделе «Правила»; поиск расположен прямо над списками, создание своих локальных списков — в заголовке «Моих правил» (сохраняются как `.srs` и включаются/выключаются).
- **TUN / системный прокси:** переключатель на главном экране; при выборе TUN без прав администратора приложение само предлагает перезапуск от администратора и автоматически подключается. В TUN IP сервера Xray исключается из маршрута TUN, чтобы не было петли. Для голоса обычного Discord (Electron) встроен SOCKS-помощник (открытые `DWrite.dll`/`force-proxy.dll`): он работает без TUN и сам выбирает VPN/прямое соединение; после установки/обновления перезапустите Discord. Поддержка Discord Phoenix/Sunbird запланирована отдельно после официального релиза Phoenix.
- **Автопереключение сервера:** если текущий сервер перестал отвечать (проверка реального выхода через туннель) или ядро завершилось, выбирается следующий сервер (сначала из той же подписки). Страна фактического выхода определяется через VPN (учитывает каскады) и показывается с эмодзи-флагом; до первого подключения — страна сервера с пометкой «сервер».
- **Устойчивость и скорость:** при старте восстанавливается системный прокси после аварийного завершения, убираются осиротевшие ядра прошлого запуска, а список правил кэшируется. Тяжёлая проверка конфига убрана из release-запуска; переключение режима и отключение стали быстрее. Во время подключения интерфейс обновляется плавно.
- **Резервная копия:** экспорт/импорт настроек, профилей, подписок, правил и локальных/импортированных списков одним JSON-файлом; кнопки есть в верхней панели и в настройках.
- **Мастер починки системного прокси:** находит конкретную причину (права, env, WinHTTP, политики, порты, зависшие ядра, мёртвый прокси/исключения/PAC), исправляет HKCU Internet Settings с backup/restore и WinINet notify, проверяет реальным HTTPS-запросом через прокси; TUN как резерв при наличии прав. Подробный отчёт «что было не так → что сделано → результат».
- **TUN** (нужны права администратора): стек mixed/system/gvisor, MTU, исключение приватных сетей, маршрутизация приложений.
- **Трей:** левый клик — показать/скрыть окно, правое меню — подключить/отключить, режим, профиль, **перезапустить ShelbyThrone**, выход. При перезапуске показывается анимация. Крестик прячет окно в трей.
- **Темы:** тёмная и светлая (плюс системная), собственные шрифты Inter и JetBrains Mono, адаптивная вёрстка под окна от 980×680.
- **Portable:** все данные в `data/` рядом с exe; не требует установки, Node.js или WebView2.

## Запуск

Готовая портативная сборка публикуется в разделе **Releases** репозитория. Инструкция по portable-запуску — в [`README_PORTABLE.md`](README_PORTABLE.md).

Сборка из исходников (Rust 1.85+, MSVC toolchain и Visual Studio Build Tools C++; Windows SDK желателен для встраивания иконки в exe):

```powershell
cd ShelbyThrone_src\native
cargo build --release
.\target\release\ShelbyThrone.exe
```

Одной командой с упаковкой portable:

```powershell
cd ShelbyThrone_src
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build_portable.ps1
```

Node.js, npm, Tauri CLI, WebView2 Runtime и Chrome для работы приложения **не нужны**.

## Проверка

```powershell
cd ShelbyThrone_src\native
cargo test --lib --offline
cargo run --offline --example smoke
cargo run --offline --example e2e_local_vless     # реальный системный прокси + мастер
cargo run --offline --example e2e_local_xhttp     # XHTTP через Xray-помощник
```

Правила `.srs` проверяются скриптом [`scripts/validate_rulesets.ps1`](scripts/validate_rulesets.ps1).

## Данные и конфиги

| Путь (portable) | Назначение |
|---|---|
| `data/settings.json` | настройки (тема, режим, порты, DNS, MTU, сканер, TUN, прокси) |
| `data/profiles.json` | внутренние записи профилей (секреты не логируются) |
| `data/subscriptions.json` | подписки |
| `data/state.json` | активный профиль, включённые `.srs`, домены/IP, приложения |
| `data/system_proxy_backup.json` | снимок прежних настроек прокси для отката |
| `data/runtime/sing-box.json`, `xray.json` | сгенерированные конфиги ядер |
| `data/logs/` | `app.log`, `core.log`, `xray.log` |
| `data/rulesets/` | импортированные `.srs` и их реестр |
| `resources/cores/` | `sing-box.exe`, `xray.exe`, `wintun.dll` |
| `resources/rulesets/` | `.srs`, `registry.json`, `manifest.json`, исходники кастомных списков |

При первом запуске каталог `data/` создаётся автоматически. В dev-сборке данные лежат в `native/dev-data` (или в `SHELBY_DATA_DIR`).

## Архитектура

Кратко: [`ARCHITECTURE.md`](ARCHITECTURE.md). Ядро — библиотека `native/src/{models,state,parse,config_singbox,config_xray,doctor,scanner,system_proxy,...}.rs` без зависимостей от GUI; интерфейс — `native/src/{main,app,tray}.rs` и `native/src/ui/**` на egui/eframe 0.38. Фоновые операции не блокируют UI-поток; трей и скрытое окно работают через `App::logic` egui.

## Ограничения

- XDRIVE официальным Xray не поддерживается (XHTTP — поддерживается и проверен).
- Экзотические протоколы оригинального Throne (NaiveProxy, Mieru, Snell, MASQUE, DNSTT/MasterDNS, OpenVPN/OpenConnect, IKEv2, TrustTunnel) в этой версии отсутствуют.
- Приложения маршрутизируются только через TUN; для TUN нужны права администратора.
- WinHTTP и машинные групповые политики мастер только диагностирует.
- Сканер не гарантирует 100 % охвата трафика вне TUN (UDP/QUIC, часть прямых соединений).
- Exe не подписан — SmartScreen может предупредить при первом запуске.

## Лицензии и благодарности

- Оригинальный **Throne** (GPL-3.0) — источник идей, форматов и дизайна иконки: <https://github.com/throneproj/Throne>.
- **sing-box** (GPL-3.0) — <https://github.com/SagerNet/sing-box>.
- **Xray-core** (MPL-2.0) — <https://github.com/XTLS/Xray-core>.
- **forkop-lists** (GPL-3.0) — <https://github.com/ushan0v/forkop-lists>; атрибуция в `resources/rulesets/NOTICE.md`.
- **discord-voice-proxy** и **force-proxy** (GPL-3.0) — помощник голоса обычного Discord (Electron); лицензии и атрибуция в `resources/rulesets/` и `native/assets/discord-proxy/`.
- Шрифты **Inter** и **JetBrains Mono** — SIL Open Font License (`native/assets/fonts/`).
- Иконка и брендинг ShelbyThrone созданы на основе идеи трёх лент Throne; исходники — `resources/branding/`, `scripts/generate_branding.py` (опциональная перегенерация требует Chrome, для сборки приложения не нужен).
