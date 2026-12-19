//! Модели данных ShelbyThrone. Имена полей соответствуют CONTRACT.md (camelCase, unix ms).
//! Внутренние записи профилей (NodeConfig) наружу не отдаются: в AppSnapshot попадает только Profile.

use serde::{Deserialize, Serialize};

pub const DEFAULT_MIXED_PORT: u16 = 20808;
pub const DEFAULT_CLASH_PORT: u16 = 20809;
pub const DEFAULT_RULESET: &str = "steam-workshop";

// ---------------------------------------------------------------------------
// Перечисления
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    Dark,
    System,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RouteMode {
    #[default]
    Selected,
    Full,
    Direct,
}

impl RouteMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            RouteMode::Selected => "selected",
            RouteMode::Full => "full",
            RouteMode::Direct => "direct",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum CorePhase {
    #[default]
    Stopped,
    Starting,
    Running,
    Stopping,
    Error,
}

impl CorePhase {
    pub fn is_active(&self) -> bool {
        matches!(self, CorePhase::Running | CorePhase::Starting | CorePhase::Stopping)
    }
    pub fn is_running(&self) -> bool {
        matches!(self, CorePhase::Running)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DnsMode {
    #[default]
    System,
    Https,
    Udp,
    Tcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            LogLevel::Debug => "debug",
            LogLevel::Info => "info",
            LogLevel::Warn => "warn",
            LogLevel::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TunStack {
    Gvisor,
    #[default]
    Mixed,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum CoreKind {
    #[default]
    #[serde(rename = "sing-box")]
    SingBox,
    #[serde(rename = "xray")]
    Xray,
}

impl CoreKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            CoreKind::SingBox => "sing-box",
            CoreKind::Xray => "xray",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProfileSource {
    #[default]
    Manual,
    Subscription,
    Import,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleSource {
    Manual,
    Scanner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DomainKind {
    Domain,
    Keyword,
    Ip,
    Cidr,
}

impl DomainKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            DomainKind::Domain => "domain",
            DomainKind::Keyword => "keyword",
            DomainKind::Ip => "ip",
            DomainKind::Cidr => "cidr",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppRuleSource {
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DoctorStepStatus {
    Ok,
    Fixed,
    Issue,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DoctorVerdict {
    Ok,
    Fixed,
    Partial,
    Failed,
    Diagnosed,
}

// ---------------------------------------------------------------------------
// Настройки
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub theme: ThemeMode,
    /// Выбранная тема интерфейса: black, polar, ember, forest, violet или paper.
    #[serde(default = "default_appearance")]
    pub appearance: String,
    pub mode: RouteMode,
    pub mixed_port: u16,
    pub clash_port: u16,
    pub dns_mode: DnsMode,
    pub dns_server: String,
    pub mtu: u32,
    pub tun_enabled: bool,
    pub tun_stack: TunStack,
    pub system_proxy: bool,
    pub allow_lan: bool,
    pub launch_at_login: bool,
    pub start_minimized: bool,
    pub auto_connect: bool,
    /// Автоматически переключаться на другой сервер, если текущий потерял соединение.
    pub auto_switch: bool,
    /// Дополнительный локальный SOCKS-шлюз Discord (нужен droute для голоса и медиа).
    pub discord_helper: bool,
    /// Какую ветку Discord подключает droute: обычный Electron или Phoenix/Sunbird.
    #[serde(default)]
    pub discord_branch: DiscordBranch,
    /// Версия схемы настроек. Нужна для безопасных миграций уже сохранённых значений.
    #[serde(default)]
    pub config_version: u32,
    pub tun_fallback: bool,
    pub log_level: LogLevel,
}

fn default_appearance() -> String {
    "polar".to_string()
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: ThemeMode::Dark,
            appearance: default_appearance(),
            mode: RouteMode::Selected,
            mixed_port: DEFAULT_MIXED_PORT,
            clash_port: DEFAULT_CLASH_PORT,
            dns_mode: DnsMode::System,
            dns_server: "1.1.1.1".to_string(),
            mtu: 1400,
            tun_enabled: false,
            tun_stack: TunStack::Mixed,
            system_proxy: true,
            allow_lan: false,
            launch_at_login: false,
            start_minimized: false,
            auto_connect: false,
            auto_switch: true,
            discord_helper: true,
            discord_branch: DiscordBranch::Electron,
            config_version: 3,
            tun_fallback: true,
            log_level: LogLevel::Info,
        }
    }
}

/// Ветка Discord, для которой устанавливается droute.
///
/// droute 2.3.x поддерживает Electron (Stable/PTB/Canary), droute 3.x —
/// только Discord Phoenix. Это разные бинарники и разные способы установки,
/// поэтому выбор хранится явно и никогда не определяется угадыванием.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DiscordBranch {
    #[default]
    Electron,
    Phoenix,
}

impl DiscordBranch {
    pub fn as_str(self) -> &'static str {
        match self {
            DiscordBranch::Electron => "electron",
            DiscordBranch::Phoenix => "phoenix",
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            DiscordBranch::Electron => "Electron (обычный)",
            DiscordBranch::Phoenix => "Phoenix / Sunbird",
        }
    }
}

/// Короткая строка состояния Discord: только выбранная ветка, без списка
/// всех найденных клиентов. «Активен» пишем только когда droute выбранной
/// ветки действительно применён; иначе честно показываем выбор/переключение.
pub fn discord_branch_summary(
    active: bool,
    switching: bool,
    any_detected: bool,
    branch: DiscordBranch,
) -> String {
    if !any_detected {
        "Discord не найден".to_string()
    } else if active {
        format!("Активен: {}", branch.title())
    } else if switching {
        format!("Переключаю: {}", branch.title())
    } else {
        format!("Выбран: {}", branch.title())
    }
}

impl Settings {
    /// Валидация по CONTRACT.md (порты 1024..65535, different, MTU 576..9000, порог 1..10).
    pub fn validate(&self) -> Result<(), String> {
        if !(1024..=65535).contains(&self.mixed_port) {
            return Err(format!(
                "Некорректный порт mixed: {}. Допустимый диапазон — 1024–65535.",
                self.mixed_port
            ));
        }
        if !(1024..=65535).contains(&self.clash_port) {
            return Err(format!(
                "Некорректный порт Clash API: {}. Допустимый диапазон — 1024–65535.",
                self.clash_port
            ));
        }
        if self.mixed_port == self.clash_port {
            return Err(
                "Порт mixed и порт Clash API не должны совпадать. Выберите разные порты.".to_string(),
            );
        }
        if !(576..=9000).contains(&self.mtu) {
            return Err(format!(
                "Некорректный MTU: {}. Допустимый диапазон — 576–9000.",
                self.mtu
            ));
        }
        let dns = self.dns_server.trim();
        if dns.is_empty() && !matches!(self.dns_mode, DnsMode::System) {
            return Err("Укажите DNS-сервер (например, 1.1.1.1).".to_string());
        }
        if matches!(self.dns_mode, DnsMode::Https | DnsMode::Udp | DnsMode::Tcp)
            && (dns.contains(':') && dns.parse::<std::net::IpAddr>().is_err())
        {
            return Err(format!(
                "DNS-сервер «{}» должен быть IP-адресом или доменом без схемы и порта.",
                dns
            ));
        }
        if dns.chars().any(|c| c.is_whitespace()) {
            return Err("DNS-сервер не должен содержать пробелы.".to_string());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Публичные модели (CONTRACT.md §3)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    pub core: CoreKind,
    pub group_id: Option<String>,
    pub group_name: Option<String>,
    pub latency_ms: Option<u64>,
    pub source: ProfileSource,
    pub created_at: u64,
    pub tested_at: Option<u64>,
    /// Геолокация сервера (заполняется фоновым lookup по IP; необязательна).
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    /// Страна фактического выхода (после каскадов), определяется через VPN.
    #[serde(default)]
    pub exit_country: Option<String>,
    #[serde(default)]
    pub exit_country_code: Option<String>,
    #[serde(default)]
    pub exit_city: Option<String>,
    /// Основной сервер (true) или резервный (false). Основные имеют приоритет
    /// при автопереключении; на оборвавшийся основной приложение возвращается,
    /// когда его порт снова начинает отвечать.
    #[serde(default = "default_profile_primary")]
    pub primary: bool,
}

fn default_profile_primary() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub profile_count: u32,
    pub updated_at: u64,
    pub auto_update: bool,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CoreInfo {
    pub name: String,
    pub available: bool,
    pub version: Option<String>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreStatus {
    pub phase: CorePhase,
    pub message: String,
    pub mode: RouteMode,
    pub active_profile_id: Option<String>,
    pub active_profile_name: Option<String>,
    pub mixed_port: u16,
    pub system_proxy_applied: bool,
    pub tun_active: bool,
    pub started_at: Option<u64>,
    pub uptime_secs: u64,
    pub download_bytes: u64,
    pub upload_bytes: u64,
    pub download_rate: u64,
    pub upload_rate: u64,
    pub connections: u32,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSetInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: String,
    pub source: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub enabled: bool,
    pub entry_count: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainRule {
    pub id: String,
    pub value: String,
    pub kind: DomainKind,
    pub source: RuleSource,
    pub note: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRule {
    pub id: String,
    pub process_name: String,
    pub path: Option<String>,
    pub source: AppRuleSource,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorStep {
    pub id: String,
    pub title: String,
    pub status: DoctorStepStatus,
    pub before: String,
    pub after: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorReport {
    pub id: String,
    pub started_at: u64,
    pub finished_at: u64,
    pub verdict: DoctorVerdict,
    pub title: String,
    pub summary: String,
    pub steps: Vec<DoctorStep>,
    pub fix_applied: bool,
    pub system_proxy_configured: bool,
    pub inbound_reachable: bool,
    pub real_request_ok: bool,
    pub tun_fallback_available: bool,
    pub tun_fallback_active: bool,
    pub technical_log: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSnapshot {
    pub version: String,
    pub os: String,
    pub data_dir: String,
    pub resources_dir: String,
    pub portable: bool,
    pub is_admin: bool,
    pub cores: CoresInfo,
    pub status: CoreStatus,
    pub settings: Settings,
    pub profiles: Vec<Profile>,
    pub subscriptions: Vec<Subscription>,
    pub active_profile_id: Option<String>,
    pub rule_sets: Vec<RuleSetInfo>,
    pub domain_rules: Vec<DomainRule>,
    pub app_rules: Vec<AppRule>,
    pub doctor: Option<DoctorReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoresInfo {
    pub sing_box: CoreInfo,
    pub xray: CoreInfo,
    #[serde(default)]
    pub droute_electron: CoreInfo,
    #[serde(default)]
    pub droute_phoenix: CoreInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    pub imported: u32,
    pub failed: u32,
    pub errors: Vec<String>,
    pub snapshot: AppSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileTestResult {
    pub id: String,
    pub latency_ms: Option<u64>,
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppCandidate {
    pub process_name: String,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorOptions {
    pub apply_fix: bool,
    pub allow_tun_fallback: bool,
}

// ---------------------------------------------------------------------------
// Внутренние записи профилей (полная конфигурация узла)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    #[default]
    Tcp,
    Ws,
    Grpc,
    Http,
    HttpUpgrade,
    Quic,
    Kcp,
    #[serde(rename = "xhttp")]
    Xhttp,
}

impl TransportKind {
    /// sing-box не умеет KCP и XHTTP — для них поднимаем Xray-мост.
    pub fn requires_xray(&self) -> bool {
        matches!(self, TransportKind::Kcp | TransportKind::Xhttp)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TransportCfg {
    pub kind: TransportKind,
    pub path: Option<String>,
    pub host: Option<String>,
    pub service_name: Option<String>,
    pub grpc_mode: Option<String>,
    pub header_type: Option<String>,
    /// XHTTP mode (auto / packet-up / stream-up / stream-one).
    pub mode: Option<String>,
    /// XHTTP extra (произвольный JSON-объект).
    pub extra: Option<serde_json::Value>,
    pub seed: Option<String>,
    pub quic_security: Option<String>,
    pub quic_key: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TlsCfg {
    pub enabled: bool,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub insecure: bool,
    pub reality_enabled: bool,
    pub reality_public_key: Option<String>,
    pub reality_short_id: Option<String>,
    pub reality_spider_x: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VlessConfig {
    pub uuid: String,
    pub flow: Option<String>,
    pub encryption: Option<String>,
    pub tls: TlsCfg,
    pub transport: TransportCfg,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VmessConfig {
    pub uuid: String,
    pub alter_id: u32,
    pub security: Option<String>,
    pub tls: TlsCfg,
    pub transport: TransportCfg,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrojanConfig {
    pub password: String,
    pub tls: TlsCfg,
    pub transport: TransportCfg,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ShadowsocksConfig {
    pub method: String,
    pub password: String,
    pub plugin: Option<String>,
    pub plugin_opts: Option<String>,
    pub udp_over_tcp: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Hysteria2Config {
    pub password: String,
    pub obfs: Option<String>,
    pub obfs_password: Option<String>,
    pub sni: Option<String>,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub up_mbps: Option<u64>,
    pub down_mbps: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HysteriaConfig {
    pub auth_str: String,
    pub protocol: Option<String>,
    pub obfs: Option<String>,
    pub alpn: Vec<String>,
    pub sni: Option<String>,
    pub insecure: bool,
    pub up_mbps: Option<u64>,
    pub down_mbps: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TuicConfig {
    pub uuid: String,
    pub password: String,
    pub congestion_control: Option<String>,
    pub udp_relay_mode: Option<String>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub insecure: bool,
    pub zero_rtt: bool,
    pub disable_sni: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WireguardConfig {
    pub private_key: String,
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub address: Vec<String>,
    pub mtu: Option<u32>,
    pub reserved: Option<Vec<u8>>,
    pub persistent_keepalive: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SocksConfig {
    pub username: Option<String>,
    pub password: Option<String>,
    /// "4" | "4a" | "5"
    pub version: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HttpProxyConfig {
    pub username: Option<String>,
    pub password: Option<String>,
    pub tls: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AnyTlsConfig {
    pub password: String,
    pub sni: Option<String>,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SshConfig {
    pub user: String,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub private_key_passphrase: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ShadowTlsConfig {
    pub password: String,
    pub version: u8,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub insecure: bool,
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum NodeConfig {
    Vless(VlessConfig),
    Vmess(VmessConfig),
    Trojan(TrojanConfig),
    Shadowsocks(ShadowsocksConfig),
    Hysteria2(Hysteria2Config),
    Hysteria(HysteriaConfig),
    Tuic(TuicConfig),
    Wireguard(WireguardConfig),
    Socks(SocksConfig),
    Http(HttpProxyConfig),
    Anytls(AnyTlsConfig),
    Ssh(SshConfig),
    Shadowtls(ShadowTlsConfig),
}

impl Default for NodeConfig {
    fn default() -> Self {
        NodeConfig::Socks(SocksConfig::default())
    }
}

impl NodeConfig {
    pub fn protocol(&self) -> &'static str {
        match self {
            NodeConfig::Vless(_) => "vless",
            NodeConfig::Vmess(_) => "vmess",
            NodeConfig::Trojan(_) => "trojan",
            NodeConfig::Shadowsocks(_) => "shadowsocks",
            NodeConfig::Hysteria2(_) => "hysteria2",
            NodeConfig::Hysteria(_) => "hysteria",
            NodeConfig::Tuic(_) => "tuic",
            NodeConfig::Wireguard(_) => "wireguard",
            NodeConfig::Socks(_) => "socks",
            NodeConfig::Http(_) => "http",
            NodeConfig::Anytls(_) => "anytls",
            NodeConfig::Ssh(_) => "ssh",
            NodeConfig::Shadowtls(_) => "shadowtls",
        }
    }

    /// Какое ядро должно обслуживать профиль.
    pub fn required_core(&self) -> CoreKind {
        match self {
            NodeConfig::Vless(v) => {
                if v.transport.kind.requires_xray()
                    || v.flow
                        .as_deref()
                        .map(|f| !f.is_empty() && f != "xtls-rprx-vision")
                        .unwrap_or(false)
                    || v.encryption
                        .as_deref()
                        .map(|e| !e.is_empty() && e != "none")
                        .unwrap_or(false)
                {
                    CoreKind::Xray
                } else {
                    CoreKind::SingBox
                }
            }
            NodeConfig::Vmess(v) => {
                if v.transport.kind.requires_xray() {
                    CoreKind::Xray
                } else {
                    CoreKind::SingBox
                }
            }
            NodeConfig::Trojan(v) => {
                if v.transport.kind.requires_xray() {
                    CoreKind::Xray
                } else {
                    CoreKind::SingBox
                }
            }
            _ => CoreKind::SingBox,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileInternal {
    #[serde(flatten)]
    pub profile: Profile,
    #[serde(default)]
    pub config: NodeConfig,
}

impl ProfileInternal {
    pub fn new(
        id: String,
        name: String,
        server: String,
        port: u16,
        config: NodeConfig,
        source: ProfileSource,
        group_id: Option<String>,
        group_name: Option<String>,
    ) -> Self {
        let core = config.required_core();
        let protocol = config.protocol().to_string();
        Self {
            profile: Profile {
                id,
                name,
                protocol,
                server,
                port,
                core,
                group_id,
                group_name,
                latency_ms: None,
                source,
                created_at: now_ms(),
                tested_at: None,
                country: None,
                country_code: None,
                city: None,
                exit_country: None,
                exit_country_code: None,
                exit_city: None,
                primary: true,
            },
            config,
        }
    }
}

// ---------------------------------------------------------------------------
// Внутренние вспомогательные структуры
// ---------------------------------------------------------------------------

/// Запись реестра наборов правил (resources/rulesets/registry.json и data/rulesets/registry.json).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryEntry {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub file: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub source_url: String,
    #[serde(default)]
    pub entry_count: Option<u64>,
    #[serde(default)]
    pub default_enabled: bool,
}

/// Содержимое data/state.json.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PersistedState {
    pub active_profile_id: Option<String>,
    /// None — файл ещё не сохранялся, применяем набор по умолчанию.
    pub enabled_rule_sets: Option<Vec<String>>,
    pub domain_rules: Vec<DomainRule>,
    pub app_rules: Vec<AppRule>,
    pub doctor: Option<DoctorReport>,
}

// ---------------------------------------------------------------------------
// Время
// ---------------------------------------------------------------------------

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{discord_branch_summary, DiscordBranch};

    #[test]
    fn discord_branch_labels_name_regular_electron_and_keep_phoenix() {
        assert_eq!(DiscordBranch::Electron.title(), "Electron (обычный)");
        assert_eq!(DiscordBranch::Phoenix.title(), "Phoenix / Sunbird");
        // Сохранённые настройки и внутренние ключи не меняются.
        assert_eq!(DiscordBranch::Electron.as_str(), "electron");
        assert_eq!(DiscordBranch::Phoenix.as_str(), "phoenix");
    }

    #[test]
    fn active_discord_summary_names_only_the_selected_branch() {
        assert_eq!(
            discord_branch_summary(true, false, true, DiscordBranch::Phoenix),
            "Активен: Phoenix / Sunbird"
        );
        assert_eq!(
            discord_branch_summary(true, false, true, DiscordBranch::Electron),
            "Активен: Electron (обычный)"
        );
    }

    #[test]
    fn discord_summary_never_lists_both_detected_clients() {
        for branch in [DiscordBranch::Electron, DiscordBranch::Phoenix] {
            let selected = branch.title();
            assert_eq!(
                discord_branch_summary(false, false, true, branch),
                format!("Выбран: {selected}")
            );
            assert_eq!(
                discord_branch_summary(false, true, true, branch),
                format!("Переключаю: {selected}")
            );
            let label = discord_branch_summary(true, false, true, branch);
            assert!(label.contains(selected));
            assert!(!label.contains("Найдено"));
            assert!(!label.contains(" · "));
        }
        assert_eq!(
            discord_branch_summary(false, false, false, DiscordBranch::Phoenix),
            "Discord не найден"
        );
    }
}
