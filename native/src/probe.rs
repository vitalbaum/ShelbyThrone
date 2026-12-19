//! Проверка неактивного VPN-профиля через его собственный туннель.
//!
//! Простое TCP-подключение к `server:port` не отвечает на вопрос «работает ли
//! этот сервер как VPN»: вход может принимать TCP (сайт, фронтенд, балансер),
//! пока сам VLESS/Reality/XHTTP-путь не работает. Поэтому для проверки
//! ненадолго поднимается отдельное ядро sing-box (и Xray-помощник, если он
//! нужен профилю) на свободных локальных портах, а через его SOCKS-порт
//! выполняется настоящий HTTP-запрос. Активное ядро и системный прокси при
//! этом не затрагиваются.

use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::config_singbox::{self, ConfigInput};
use crate::config_xray;
use crate::latency;
use crate::models::*;
use crate::paths;
use crate::util;

use std::path::Path;

static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
struct ProbeChildren {
    xray: Option<Child>,
    singbox: Option<Child>,
}

impl ProbeChildren {
    fn kill_xray(&mut self) {
        if let Some(mut child) = self.xray.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn kill_singbox(&mut self) {
        if let Some(mut child) = self.singbox.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ProbeChildren {
    fn drop(&mut self) {
        self.kill_singbox();
        self.kill_xray();
    }
}

fn wait_port(
    child: &mut Option<Child>,
    port: u16,
    limit: Duration,
    label: &str,
) -> Result<(), String> {
    let started = Instant::now();
    loop {
        if let Some(c) = child.as_mut() {
            if let Ok(Some(status)) = c.try_wait() {
                return Err(format!(
                    "{label} завершился до открытия порта (код {:?})",
                    status.code()
                ));
            }
        }
        if util::tcp_port_open("127.0.0.1", port, 150) {
            return Ok(());
        }
        if started.elapsed() >= limit {
            return Err(format!(
                "{label} не открыл локальный порт {port} за {} с",
                limit.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(60));
    }
}

fn log_tail(path: &Path) -> String {
    if !path.is_file() {
        return String::new();
    }
    util::truncate_chars(&util::read_tail_lines(path, 8, 8192).join("\n"), 900)
}

/// Поднять временное ядро для одного профиля и проверить реальный HTTPS-выход.
/// Возвращает «точную задержку» Forkop: время второго HTTPS HEAD-запроса к его
/// check URL по уже открытому через туннель соединению. Это число и показывается
/// в колонке «Пинг». Временные процессы и файлы удаляются при выходе.
pub fn probe_profile_blocking(
    data_dir: &Path,
    resources_dir: &Path,
    base_settings: &Settings,
    profile: &ProfileInternal,
) -> Result<u64, String> {
    let runtime_dir = data_dir.join("runtime");
    let logs_dir = data_dir.join("logs");
    std::fs::create_dir_all(&runtime_dir)
        .map_err(|e| format!("Не удалось создать каталог runtime для проверки: {e}"))?;
    std::fs::create_dir_all(&logs_dir)
        .map_err(|e| format!("Не удалось создать каталог log для проверки: {e}"))?;

    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stem = format!("probe-{}-{}", std::process::id(), seq);
    let xray_cfg = runtime_dir.join(format!("{stem}-xray.json"));
    let singbox_cfg = runtime_dir.join(format!("{stem}-singbox.json"));
    let core_log = logs_dir.join(format!("{stem}.log"));

    let mut settings = base_settings.clone();
    settings.tun_enabled = false;
    settings.system_proxy = false;
    settings.mode = RouteMode::Full;
    settings.log_level = LogLevel::Error;
    settings.discord_helper = false;
    settings.allow_lan = false;

    let mut avoid = vec![
        base_settings.mixed_port,
        base_settings.clash_port,
        settings.mixed_port,
        settings.clash_port,
    ];
    settings.mixed_port = util::find_free_port(&avoid)
        .ok_or_else(|| "Не удалось подобрать порт для временной проверки VPN".to_string())?;
    avoid.push(settings.mixed_port);
    settings.clash_port = util::find_free_port(&avoid)
        .ok_or_else(|| "Не удалось подобрать второй порт для временной проверки VPN".to_string())?;

    let mut children = ProbeChildren::default();
    let result = (|| -> Result<u64, String> {
        let xray_port = if profile.profile.core == CoreKind::Xray {
            let xray_bin = paths::xray_path(resources_dir);
            if !xray_bin.is_file() {
                return Err("Xray-помощник не найден для проверки профиля".to_string());
            }
            avoid.push(settings.clash_port);
            let port = util::find_free_port(&avoid)
                .ok_or_else(|| "Не удалось подобрать порт Xray для проверки".to_string())?;
            let cfg = config_xray::build_xray_config(profile, port)?;
            util::write_json(&xray_cfg, &cfg)?;
            let mut cmd = Command::new(&xray_bin);
            cmd.arg("run")
                .arg("-c")
                .arg(&xray_cfg)
                .current_dir(&runtime_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let assets = resources_dir.join("xray-assets");
            if assets.is_dir() {
                cmd.env("XRAY_LOCATION_ASSET", assets);
            }
            util::apply_no_window(&mut cmd);
            children.xray = Some(cmd.spawn().map_err(|e| {
                format!("Не удалось запустить Xray для проверки профиля: {e}")
            })?);
            wait_port(&mut children.xray, port, Duration::from_secs(5), "Xray-помощник")
                .map_err(|e| format!("{e}. {}", log_tail(&core_log)))?;
            Some(port)
        } else {
            None
        };

        let sb_bin = paths::sing_box_path(resources_dir);
        if !sb_bin.is_file() {
            return Err("sing-box не найден для проверки профиля".to_string());
        }
        let cfg = config_singbox::build_config(&ConfigInput {
            settings: &settings,
            profile: Some(profile),
            xray_port,
            rule_sets: &[],
            domain_rules: &[],
            app_rules: &[],
            core_log: &core_log,
        })?;
        util::write_json(&singbox_cfg, &cfg)?;

        let mut cmd = Command::new(&sb_bin);
        cmd.arg("run")
            .arg("-c")
            .arg(&singbox_cfg)
            .current_dir(&runtime_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        util::apply_no_window(&mut cmd);
        children.singbox = Some(cmd.spawn().map_err(|e| {
            format!("Не удалось запустить sing-box для проверки профиля: {e}")
        })?);
        wait_port(
            &mut children.singbox,
            settings.mixed_port,
            Duration::from_secs(8),
            "sing-box",
        )
        .map_err(|e| {
            let detail = log_tail(&core_log);
            if detail.is_empty() {
                e
            } else {
                format!("{e}. {detail}")
            }
        })?;

        latency::proxy_check_rtt(
            settings.mixed_port,
            latency::CHECK_URL,
            latency::CHECK_TIMEOUT,
        )
    })();

    drop(children);
    let _ = std::fs::remove_file(&xray_cfg);
    let _ = std::fs::remove_file(&singbox_cfg);
    let _ = std::fs::remove_file(&core_log);

    result.map_err(|e| format!("Проверка через VPN не удалась: {e}"))
}
