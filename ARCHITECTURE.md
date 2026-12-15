# ShelbyThrone — архитектура

Актуальная реализация: **нативный клиент на Rust + egui/eframe 0.38**, без WebView, HTML, JavaScript и Tauri. Ядро вынесено в независимую библиотеку `shelbythrone_lib`; GUI — бинарник `ShelbyThrone`. Оригинальные исходники Throne в корне репозитория не изменялись, а новый код и ресурсы находятся только в `ShelbyThrone_src/` и `ShelbyThrone_portable/`.

## 1. Что взято из оригинального Throne

Анализ исходников Throne (C++/Qt + Go-ядро) зафиксировал следующее.

- **Хранение.** Throne держит настройки, профили, группы-подписки, route-профили и правила в SQLite `<exe_dir>/config/throne.db`; подписка — это группа с `url`, а профиль хранит канонический JSON outbound'а. Данные по умолчанию лежат рядом с exe. В ShelbyThrone вместо SQLite — атомарно записываемые JSON-файлы в `data/`, что упрощает переносимый режим и резервное копирование.
- **Протоколы и ссылки.** Throne поддерживает `vless`, `vmess`, `trojan`, `shadowsocks`, `hysteria`, `hysteria2`/`hy2`, `tuic`, `wireguard`, `socks`, `http`, `anytls`, `ssh`, `shadowtls` и ряд экзотических протоколов (`naive`, `mieru`, `snell`, `masque`, `dnstt`, OpenVPN/OpenConnect, IKEv2). Подписки: base64/plain-список ссылок, sing-box JSON, v2rayN JSON, Clash YAML, SIP008, WireGuard `.conf`, OpenVPN-профили, `vpn://`, `json://`, `throne://add/`. XHTTP/XDRIVE VLESS уходит в Xray-профиль. ShelbyThrone реализует основное ядро протоколов и форматов, перечисленное в §3.
- **Конфигурация.** У Throne собственный Go-бинарник `ThroneCore.exe` со встроенными форками sing-box и Xray; Xray-профили подключаются к sing-box через локальный SOCKS-мост. ShelbyThrone использует штатные `sing-box.exe` 1.14.9 и `xray.exe` 26.11.9 по тому же принципу: Xray поднимает локальный SOCKS, а sing-box отвечает за inbound'ы, TUN, маршрутизацию и Clash API.
- **Маршрутизация.** В Throne нет режимов selected/full/direct; дефолтный route profile имеет `final=proxy`. В ShelbyThrone режимы добавлены отдельно. Правила `process_name`/`process_path` в Throne, как и в ShelbyThrone, работают только через TUN и требуют достаточных прав; системный прокси не умеет выбирать приложения.
- **TUN.** Throne использует `tun` inbound с `auto_route`, `strict_route` (в Windows по умолчанию включён), MTU 1500, адресом `172.19.0.1/24`, исключением приватных диапазонов. В ShelbyThrone — `172.19.0.1/30`, MTU из настроек (по умолчанию 1400), `stack = mixed/system/gvisor`. IP сервера Xray-профиля дополнительно исключается из TUN (`route_exclude_address`), иначе Xray-помощник зацикливал бы собственное соединение к серверу.
- **Системный прокси.** Throne работает через WinINet per-connection API для LAN и RAS-подключений, сохраняя AutoDetect/PAC-флаги; `ProxyOverride`, WinHTTP и реестр Internet Settings он напрямую не трогает. ShelbyThrone пишет HKCU `...\Internet Settings` (`ProxyEnable`, `ProxyServer`, `ProxyOverride`, `AutoConfigURL`), уведомляет WinINet, сохраняет снимок для отката. WinHTTP и политики мастер диагностирует; мёртвые локальные proxy-переменные окружения может безопасно очистить с бэкапом.
- **Сканер.** Сканер Throne ищет DNS-резолверы и WARP-эндпоинты, а не проблемные сайты. Real-time сканер ShelbyThrone удалён из интерфейса и фоновых потоков (см. §5).
- **Иконка.** `res/public/Throne.png` и `res/Throne.ico` — три зелёные градиентные ленты, образующие W/горы. ShelbyThrone сохраняет идею трёх взлетающих пиков, добавляет кристалл-корону и плинт на графитовой плитке, меняет палитру на emerald → mint → cyan.
- **Дефолты Throne:** mixed `127.0.0.1:2080`, TUN `172.19.0.1/24`, remote DNS `https://8.8.8.8/dns-query`, Clash API выключен. В ShelbyThrone: mixed 20808, Clash API 20809, системный DNS по умолчанию.
- **Лицензия.** Throne распространяется под GPL-3.0; встроенные списки `forkop-lists` — GPL-3.0 (атрибуция в `resources/rulesets/NOTICE.md`, `LICENSE-forkop-lists.txt`). Код ShelbyThrone написан заново.

## 2. Структура проекта

```text
ShelbyThrone_src/
  native/                       # единственный исполняемый проект (Rust)
    Cargo.toml, Cargo.lock, build.rs
    assets/fonts/               # Inter + JetBrains Mono (TTF, OFL)
    assets/branding/            # PNG/ICO/SVG-логотипы
    src/
      lib.rs                    # shelbythrone_lib: ядро без GUI
      models.rs                 # модели данных (camelCase)
      state.rs                  # AppState: профили, ядро, маршруты, мастер, настройки
      store.rs, paths.rs        # JSON-хранилище, поиск ресурсов/данных
      parse.rs                  # парсинг ссылок и форматов подписок
      config_singbox.rs         # генерация sing-box конфига
      config_xray.rs            # генерация конфига Xray-помощника
      system_proxy.rs           # HKCU-прокси, backup/restore, WinINet notify
      doctor.rs                 # мастер диагностики и починки
      scanner.rs                # real-time сканер
      http.rs, util.rs, win.rs, autostart.rs
      main.rs                   # точка входа eframe, --minimized/--theme/--page
      app.rs                    # eframe::App, состояние UI, фоновые задачи
      tray.rs                   # трей (tray-icon 0.28) и меню
      ui/                       # тема, иконки, виджеты, 6 страниц
    examples/                   # smoke + e2e_local_vless / xhttp / noproxy
  resources/
    cores/                      # sing-box.exe, xray.exe, wintun.dll, лицензии
    rulesets/                   # 30 .srs, registry.json, manifest.json, src/*.json
    branding/                   # иконки (исходники и PNG/ICO)
  scripts/                      # build_portable.ps1/.sh, .srs, ядра, брендинг
  qa/                           # отчёты, E2E-логи, скриншоты
  README.md, ARCHITECTURE.md, README_PORTABLE.md

ShelbyThrone_portable/          # готовая portable-поставка
```

`build.rs` встраивает иконку и VERSIONINFO в `ShelbyThrone.exe` через `rc.exe` из Windows SDK (если SDK доступен; иначе сборка не падает, а выводит предупреждение).

## 3. Ядро и данные

### 3.1. Расположение ресурсов и данных

- Ресурсы: `SHELBY_RESOURCES_DIR` → `<exe_dir>/resources` → `<exe_dir>/../resources` → `<exe_dir>/../../resources` → `CARGO_MANIFEST_DIR/resources` → `CARGO_MANIFEST_DIR/../resources`.
- Данные: `SHELBY_DATA_DIR` → в debug `<project_root>/dev-data` → в release `<exe_dir>/data`. В portable это `data/` рядом с exe.
- Файлы: `settings.json`, `profiles.json` (внутренние записи с секретами), `subscriptions.json`, `state.json` (активный профиль, включённые `.srs`, правила, приложения, состояние автозапуска и т.п.), `system_proxy_backup.json`, `runtime/sing-box.json`, `runtime/xray.json`, `logs/app.log`, `logs/core.log`, `logs/xray.log`, `rulesets/` (импортированные `.srs` и их реестр). Запись — атомарная (temp + rename).
- Секреты (UUID, пароли, ключи) не логируются; наружу в `AppSnapshot` отдаются только публичные `Profile`/`Subscription`.

### 3.2. Модели и контракт (`shelbythrone_lib::models`)

Точные Rust-структуры с `#[serde(rename_all = "camelCase")]`:

- `Settings` — тема, режим, порты, DNS, MTU, TUN, системный прокси, автозапуск, автосканирование, TUN-страховка, logLevel. Значения по умолчанию: `theme=system`, `mode=selected`, `mixed_port=20808`, `clash_port=20809`, `dns_mode=system`, `dns_server="1.1.1.1"`, `mtu=1400`, `system_proxy=true`, `scanner_enabled=false`, `scanner_sensitivity=normal`, `scanner_error_threshold=3`, `scanner_auto_add=true`, `tun_fallback=true`.
- `Profile` — `id, name, protocol, server, port, core, groupId, groupName, latencyMs, source, createdAt, testedAt`.
- `Subscription` — `id, name, url, profileCount, updatedAt, autoUpdate, lastError`.
- `CoreStatus` — `phase, message, mode, activeProfileId, activeProfileName, mixedPort, systemProxyApplied, tunActive, startedAt, uptimeSecs, downloadBytes, uploadBytes, downloadRate, uploadRate, connections, lastError`.
- `RuleSetInfo` — `id, name, description, category, source, fileName, sizeBytes, enabled, entryCount`.
- `DomainRule` — `id, value, kind (domain|keyword|ip|cidr), source (manual|scanner), note, createdAt`.
- `AppRule` — `id, processName, path, source, createdAt`.
- `ScannerState` / `ScannerHit` — переключатель, агрегаты, до 200 находок с причиной, источником, score, счётчиком и флагом авто-добавления.
- `DoctorReport` / `DoctorStep` — verdict, заголовок, summary, шаги `before → after → detail`, флаги systemProxyConfigured / inboundReachable / realRequestOk / tunFallbackAvailable / tunFallbackActive, technicalLog.
- `AppSnapshot` — полный снимок состояния для UI (`status`, `settings`, `profiles`, `subscriptions`, `activeProfileId`, `ruleSets`, `domainRules`, `appRules`, `scanner`, `doctor`, `cores`, `isAdmin`, `portable`, пути).
- `ImportResult`, `ProfileTestResult`, `AppCandidate`, `DoctorOptions`, `CoreInfo`.

Публичный API состояния (`AppState`, синхронные методы; UI вызывает их из фоновых потоков и получает результат через канал):

```text
snapshot(), logs(limit), current_settings(), lock_inner()
update_settings(Settings)
connect_blocking(), disconnect_blocking(), restart_core_blocking(), shutdown()
monitor_tick(), scanner::run_scanner(Arc<AppState>)   # фоновые циклы, запускаются из App::new
set_active_profile_blocking(Option<String>), delete_profile_blocking(&str), delete_subscription_blocking(&str)
import_share_text_blocking(&str) -> ImportAddResult
import_subscription_blocking(url, name) -> ImportAddResult
import_subscription_text_blocking(name, content) -> ImportAddResult
refresh_subscription_blocking(&str) -> ImportAddResult
test_profile_blocking(&str) -> ProfileTestResult
set_rule_set_enabled_blocking(id, enabled), import_rule_set_blocking(path), remove_rule_set_blocking(id)
add_domain_rule_blocking(value, kind), remove_domain_rule_blocking(id)
add_app_rules_blocking(Vec<AppCandidate>), remove_app_rule_blocking(id)
set_scanner_enabled_blocking(enabled), clear_scanner_auto_blocking()
set_doctor_report(DoctorReport)
doctor::run_doctor(&Arc<AppState>, DoctorOptions) -> DoctorReport
```

UI-команды старой Tauri-версии больше не используются: egui-интерфейс вызывает эти методы напрямую. Диалоги выбора файлов (.srs/JSON/.exe) реализованы через `rfd` в UI-слое; открытие папки данных — через Проводник.

### 3.3. Маршрутизация

| Режим | final | Включённые пользователем `.srs`/домены/IP/приложения | Записи сканера |
|---|---|---|---|
| `selected` | `direct` | `proxy` | `proxy` |
| `full` | `proxy` | не применяются (правила в конфиг не попадают) | не применяются |
| `direct` | `direct` | не применяются | не применяются (скрыт в UI; старые настройки переводятся в `selected`) |

- Включённые по умолчанию `.srs`: `steam-workshop`; `cloudflare-basic` выключен. Список хранится в `state.json`.
- В `full` списки, домены и приложения отключены: весь трафик идёт через VPN без исключений. Вкладка «Правила» в сайдбаре блокируется и тускнеет, страница показывает пояснение; автосканер удалён из UI и не запускается.
- Приложения (`process_name`/`process_path`) работают только при активном TUN; без TUN UI не заявляет их как идущие через VPN и показывает предупреждение. Для `find_process` в конфиг добавляется соответствующее поле.
- Служебные домены проверки связи и определения страны выхода (`www.gstatic.com`, `ipwho.is`, `api.country.is`, `ipinfo.io`, `cp.cloudflare.com`) всегда идут через `proxy`. Процессы Discord (`Discord.exe`, `DiscordPTB.exe`, `DiscordCanary.exe`, `DiscordDevelopment.exe`) при активном TUN также принудительно направляются в `proxy` — это встроенный помощник для Discord RTC; системный HTTP-прокси не передаёт UDP.
- Приватные/локальные сети всегда идут `direct` в не-direct режимах.
- TUN активен → приложение не выставляет системный прокси; при выключенном TUN и `system_proxy=true` прокси применяется после готовности mixed-порта.
- Страна фактического выхода определяется через VPN после каждого подключения (каскады учитываются); до этого показывается страна сервера с пометкой «сервер».
- Список `.srs` кэшируется по ревизии; при старте после аварийного завершения восстанавливается системный прокси и убираются осиротевшие ядра прошлого запуска.

### 3.4. Генерация конфигов

- **sing-box 1.14.9** (legacy-поля запрещены): `mixed` inbound (`127.0.0.1` или `0.0.0.0` при allowLan), опционально `tun` inbound (`172.19.0.1/30`, `auto_route`, `strict_route`, `stack`, `mtu`, `interface_name: "ShelbyThrone"`). DNS нового формата: `{"type":"local","tag":"dns-local"}` или `{"type":"https|udp|tcp", "tag":"dns-remote", "server":..., "detour":...}`. Route rules: `{"action":"sniff"}`, `{"protocol":"dns","action":"hijack-dns"}`, private CIDR → direct, scanner rules → proxy, rule_set / ручные домены → target, process_name/process_path → target, `final`, `auto_detect_interface`, `default_domain_resolver: "dns-local"`, при необходимости `find_process`.
- Rule-set подключаются как `{"tag": id, "type":"local", "format":"binary", "path": abs}`.
- Outbound'ы: VLESS (TLS/Reality, WS/gRPC/HTTP/HTTPUpgrade), VMess, Trojan, Shadowsocks, Hysteria/Hysteria2, TUIC, AnyTLS, SSH, ShadowTLS, SOCKS, HTTP; WireGuard — через `endpoints`; VLESS XHTTP — через Xray-мост. Перед запуском выполняется `sing-box check`; ошибки конфига показываются человеку + попадают в лог.
- **Xray 26.11.9** используется как helper для XHTTP: локальный SOCKS-inbound на свободном порту, outbound по профилю, `xhttpSettings`. Конфиг пишется в `runtime/xray.json`, лог — `logs/xray.log`. Итоговый proxy-outbound sing-box — `socks` на порт Xray. Xray запускается и останавливается вместе с sing-box. Официальный Xray не поддерживает XDRIVE — такие ссылки при импорте отклоняются с понятной ошибкой; XHTTP поддержан и проверен E2E.
- **Подписки/ссылки:** `vless://`, `vmess://` (v2rayN JSON и URI), `trojan://`, `ss://` (SIP002/legacy, плагин), `hysteria2://`/`hy2://`, `hysteria://`, `tuic://`, `wireguard://`/`wg://`, `socks://`, `http(s)://`, `anytls://`, `ssh://`, `shadowtls://`, а также base64-обёртки, plain-списки, sing-box JSON, v2rayN JSON и базовый Clash YAML. Неподдерживаемая строка не валит весь импорт — попадает в `errors`.
- Импорт подписок идёт через HTTPS (ureq + native-tls/SChannel). При обновлении подписки id профилей детерминированные, замеры задержки сохраняются, если профиль не исчез.
- `test_profile` — TCP-connect с таймаутом до сервера профиля; результат кэшируется в `latencyMs`/`testedAt`.

### 3.5. Процессы и потоки

- `AppState::bootstrap()` загружает состояние, проверяет ядра, но фоновые циклы не запускает.
- `App::new` (UI-поток) запускает:
  - поток монитора: раз в секунду `state.monitor_tick()` (живость ядер, Clash API, статистика, health);
  - поток `scanner::run_scanner(state.clone())`;
  - при `auto_connect` и наличии активного профиля — фоновое подключение.
- Долгие операции UI (connect/disconnect, импорт, doctor, сохранение настроек, тест задержки, выбор файлов) уходят в `std::thread`; результат возвращается по `mpsc`-каналу, после чего вызывается `egui::Context::request_repaint()`. UI-поток не блокируется.
- Дочерние процессы ядер запускаются без консольного окна (`CREATE_NO_WINDOW`). При ошибке запуска и при выходе приложения процессы останавливаются, системный прокси восстанавливается. Health-монитор отслеживает завершение и логи.
- Системные операции: реестр HKCU, WinINet notify, `GetExtendedTcpTable` (сканер), Toolhelp32/QueryFullProcessImageNameW (осиротевшие ядра), ShellExecuteW runas (перезапуск от администратора), HKCU Run (автозапуск). Всё под `#[cfg(windows)]`; для не-Windows есть заглушки, но целевая платформа — Windows.

## 4. Мастер диагностики и починки системного прокси

`doctor::run_doctor` (шаги `env`, `ports`, `system-proxy`, `fix`, `verify`, `tun-fallback`):

1. **Права и окружение.** Администратор ли пользователь; переменные процесса/пользователя `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`; `netsh winhttp show proxy`; политики Internet Settings (HKCU/HKLM). Мёртвые локальные proxy-переменные могут быть удалены из пользовательского окружения с резервной копией; машинные политики только диагностируются.
2. **Порты и зависшие процессы.** Проверяются mixed/clash-порты, свои осиротевшие процессы ядер из `resources/cores` (чужие не трогаются), при занятости выбирается свободный порт/перезапускается ядро.
3. **Системный прокси.** Конкретные проблемы: выключен, мёртвый/чужой порт, отсутствие локальных исключений, битый `AutoConfigURL`, политика запрета.
4. **Починка.** Сохранение прежних значений в `system_proxy_backup.json`, запись корректных значений, уведомление WinINet, при необходимости запуск ядра/выбор порта. Существующие чужие настройки не перетираются без анализа; после отключения восстанавливается исходный снимок, если значения всё ещё наши.
5. **Проверка.** TCP-доступность mixed-порта и реальный HTTP(S)-запрос через прокси (`https://www.gstatic.com/generate_204`, таймаут ~5–8 с). Без активного профиля/ядра мастер не имитирует успех: `verdict=partial`, `realRequestOk=false`, в summary — причина.
6. **TUN-резерв.** Если системный прокси починить нельзя и `tunFallback=true`, при наличии прав поднимается TUN и ядро перезапускается; без прав отчёт говорит, что нужен запуск от администратора, а UI предлагает соответствующую кнопку.

Проверено E2E на реальном HKCU (см. `qa/e2e/REPORT.md`): реестр выставляется на `127.0.0.1:22808`, полный `ProxyOverride`, реальный HTTPS 204 через системный прокси, `verdict=ok` у диагностики и починки, после отключения реестр возвращается к исходному.

## 5. Автосканер (удалён из интерфейса)

Автосканер и его фоновый поток отключены в текущей версии: он не запускается вместе с приложением, не показывается в навигации и меню трея. Старый код модуля `scanner.rs` оставлен только для совместимости данных (исторические auto-правила с `source=scanner` продолжают учитываться как правила «в VPN всегда»). Это устранило фоновые проверки и перезапуски ядра, которые влияли на скорость и стабильность соединения.

## 6. Интерфейс (egui/eframe 0.38)

- Четыре раздела: **Главная**, **Правила**, **Починка прокси**, **Настройки**. Сайдбар с логотипом, брендом, счётчиками, компактным статусом и версией; на ширине < 1050 px сворачивается. В режиме «Весь трафик в VPN» пункт «Правила» заблокирован и приглушён.
- Тёмная и светлая темы — самостоятельные палитры (`ui/theme.rs`), переключение в верхней панели и в Настройках; тема `system` следует теме Windows. Шрифты Inter (Regular/Medium/SemiBold/Bold) и JetBrains Mono встроены (`assets/fonts`).
- Собственные виджеты (`ui/widgets.rs`): карточки, градиентные кнопки/индикаторы, пилюли, переключатели, сегментированные контролы, поля ввода, skeleton, empty state, callout'ы, тосты, модальные окна. Числа выводятся табличными моноширинными цифрами.
- Страницы:
  - Главная — большая кнопка подключения, переключатель «Системный прокси / TUN» (TUN с автопредложением перезапуска от администратора и автоподключением), профиль/подписка со страной, две карточки режимов, человеческий статус, метрики (задержка/скорость/трафик/аптайм), сводка «Что идёт через VPN», empty state.
  - Правила — объединённый раздел: списки `.srs` (локальные, custom, forkop, imported), приложения и домены/IP, поиск по спискам, создание локального списка (сохраняется как `.srs`), импорт `.srs/.json`, обновление Forkop, удаление импортированных/локальных списков.
  - Приложения и домены (внутри «Правил») — выбор `.exe`, «Диспетчер задач» со списком запущенных процессов и поиском, ручное добавление процесса, домены/IP/подсети/ключевые слова с валидацией, предупреждение о TUN.
  - Починка прокси — запуск мастера, пошаговый прогресс, отчёт с verdict/summary/чипами/таймлайном, повтор, TUN-страховка, технический лог.
  - Настройки — тема, системный прокси, TUN, стек, автопереключение сервера, сворачиваемое «Для продвинутых» (порты, DNS, MTU, allowLan, logLevel, автозапуск, старт свёрнутым, автоподключение), экспорт/импорт резервной копии, папка данных, сведения о ядрах/правах. Сохранение оптимистичное, с защитой черновиков от фонового опроса.
- Кнопка «Лог» в верхней панели открывает панель с объединёнными логами приложения и ядер.
- QA-аргументы запуска (не влияют на обычную работу): `--minimized`, `--theme dark|light`, `--page home|rules|doctor|settings` (устаревшие `apps`/`scanner` открывают «Правила»).
- Иконка встраивается в exe (`build.rs`), задаётся окну (`ViewportBuilder::with_icon`) и трею (`tray-icon`). Логотип — PNG из `assets/branding`.

### Трей и окно

- `tray-icon` 0.28 + `muda` 0.22. Меню: «Открыть ShelbyThrone», «Подключить/Отключить», «Режим» (радио-пункты), «Профиль» (список + отметка активного), «Выход». Меню перестраивается при изменении модели (подключение, режим, профили).
- Левый клик — показать/скрыть окно; правый — меню. Крестик окна перехватывается и прячет окно в трей. «Выход» завершает приложение, останавливает ядра и восстанавливает системный прокси. Колбэки трея только шлют команды в канал и вызывают `request_repaint()`; состояние меняется в UI-потоке.
- eframe 0.38 разделяет `App::logic` (вызывается и для скрытого окна) и `App::ui`; поэтому команды трея работают при скрытом окне.

## 7. `.srs` и portable

- В комплекте 30 списков: 28 `.srs` из релиза `ushan0v/forkop-lists` `2026-12-13-1637` (sha256 сверены с релизным манифестом) и 2 кастомных: `steam-workshop.srs` (STEAM WORKSHOP, 4 домена) и `cloudflare-basic.srs` (CLOUDFLARE БАЗОВЫЙ, 3 домена). Исходники кастомных — в `resources/rulesets/src/`.
- `registry.json` — поля `id, name, description, file, category, source, sourceUrl, entryCount, defaultEnabled`; включён по умолчанию только `steam-workshop`. `manifest.json` — версия/тег источника, размеры, sha256, результаты валидации, версия sing-box. `NOTICE.md` и лицензии — атрибуция forkop-lists.
- Валидация в sing-box 1.14: сигнатура `SRS` + `rule-set decompile` + подсчёт записей + для кастомных `rule-set match` по доменам и отрицательная проверка + `sing-box check` конфига со всеми 30 rule-set (команды `rule-set validate` в 1.14 нет). Скрипты: `build_rulesets.ps1/.sh`, `validate_rulesets.ps1`.
- `build_portable.ps1` собирает frontend больше не нужно: запускает `cargo build --release` в `native/`, тесты `cargo test --release --lib`, копирует `ShelbyThrone.exe`, cores, rulesets, branding, README, portable.flag, скрипты; создаёт/сохраняет `data/`; валидирует `.srs`. `-SkipBuild` упаковывает готовый exe, `-SkipTests` пропускает тесты, `-CargoOffline` — офлайн-сборка. `build_portable.sh` — обёртка для Git Bash/MSYS. Инструкция — `README_PORTABLE.md`.
- Portable не требует установки, Node.js, WebView2 или интернета при запуске (интернет нужен для VPN и обновления подписок/списков). Данные — только в `data/`.

## 8. Тестирование и проверка

- `cargo test --lib --offline` — **36 тестов** (парсеры ссылок/подписок, генерация и реальная проверка конфигов sing-box/Xray, TUN, DNS, режимы, мастер, сканер, системный прокси).
- `cargo run --offline --example smoke` — цепочка sing-box → SOCKS → HTTPS 204, мастер, disconnect.
- `cargo run --offline --example e2e_local_vless` — **31 проверка**: локальный VLESS-сервер, импорт, connect, реальный HKCU-прокси, HTTPS 204 через системный прокси, мастер (диагностика и починка), disconnect + восстановление реестра.
- `cargo run --offline --example e2e_local_xhttp` — **20 проверок**: Xray-помощник, `xhttpSettings`, связка SOCKS-моста, HTTPS 204 через mixed-порт.
- `cargo run --offline --example e2e_local_vless_noproxy` — **21 проверка** (среда без доступа к HKCU).
- UI проверен нативными скриншотами и поведенческими сценариями (темы, навигация, модалки, настройки, TUN-ошибка, лог, скрытие в трей и возврат). Скриншоты — `qa/screenshots-native/`.
- В `qa/e2e/REPORT.md` зафиксированы результаты и особенность среды: корень рабочей папки имел Low-метку целостности, из-за чего exe из старых каталогов не могли писать в HKCU. После поднятия метки до Medium и запуска exe из свежей папки все E2E прошли. В обычной системе пользователя такой проблемы нет.

## 9. Известные ограничения

- Заявленная поддержка протоколов: VLESS (Reality, WS, gRPC, HTTP/HTTPUpgrade, XHTTP через Xray), VMess, Trojan, Shadowsocks, Hysteria/Hysteria2, TUIC, WireGuard (endpoint), SOCKS/HTTP, AnyTLS, SSH, ShadowTLS. Экзотические протоколы оригинального Throne (NaiveProxy, Mieru, Snell, MASQUE, DNSTT/MasterDNS, OpenVPN/OpenConnect, IKEv2, TrustTunnel) и XDRIVE в этой версии не реализованы.
- TUN требует прав администратора; без них приложение предлагает перезапуск от имени администратора. Автоматический запрос UAC изнутри приложения не выполняется — используется ShellExecuteW("runas").
- Per-app маршрутизация возможна только через TUN; в режиме системного прокси Windows не предоставляет процесс отправителя.
- WinHTTP-прокси и машинные групповые политики мастер только диагностирует, не изменяет.
- Сканер не видит 100 % трафика вне TUN (UDP/QUIC, часть прямых соединений); это отражено в UI.
- Официальный Xray 26.11.9 поддерживает XHTTP, но не XDRIVE; XDRIVE-ссылки отклоняются с пояснением.
- Exe не подписан; SmartScreen может показать предупреждение при первом запуске.
