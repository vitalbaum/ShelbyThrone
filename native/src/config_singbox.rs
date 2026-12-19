//! Генерация конфигурации sing-box 1.14 (без legacy-полей) по CONTRACT.md §2, §6.

use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;

use serde_json::{json, Map, Value};

use crate::models::*;

pub struct RuleSetRef {
    pub tag: String,
    pub path: std::path::PathBuf,
}

pub struct ConfigInput<'a> {
    pub settings: &'a Settings,
    pub profile: Option<&'a ProfileInternal>,
    pub xray_port: Option<u16>,
    pub rule_sets: &'a [RuleSetRef],
    pub domain_rules: &'a [DomainRule],
    pub app_rules: &'a [AppRule],
    pub core_log: &'a Path,
}

const PRIVATE_CIDRS: [&str; 8] = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

/// Сколько секунд приложениям разрешено помнить настоящий IP, полученный
/// через VPN-DNS в TUN-режиме. После выключения ShelbyThrone роутерный Forkop
/// умеет заворачивать домены только тогда, когда приложение снова спросит
/// DNS. С пятиминутным TTL приложение ещё долго ходит по старым реальным IP
/// мимо Forkop. Короткий TTL заставляет переспросить адрес вскоре после
/// отключения; `ipconfig /flushdns` при этом очищает кэш Windows, а временный
/// TTL — кэши самих приложений (браузер, Discord и т. п.).
const TUN_DNS_TTL_SECS: u32 = 15;

fn tls_obj(tls: &TlsCfg, force_enabled: bool) -> Option<Value> {
    if !tls.enabled && !force_enabled && !tls.reality_enabled {
        return None;
    }
    let mut o = Map::new();
    o.insert("enabled".into(), json!(true));
    if let Some(sni) = &tls.sni {
        if !sni.is_empty() {
            o.insert("server_name".into(), json!(sni));
        }
    }
    if tls.insecure {
        o.insert("insecure".into(), json!(true));
    }
    if !tls.alpn.is_empty() {
        o.insert("alpn".into(), json!(tls.alpn));
    }
    if tls.reality_enabled {
        let fp = tls
            .fingerprint
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "chrome".to_string());
        o.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
        let mut r = Map::new();
        r.insert("enabled".into(), json!(true));
        if let Some(pk) = &tls.reality_public_key {
            r.insert("public_key".into(), json!(pk));
        }
        if let Some(sid) = &tls.reality_short_id {
            r.insert("short_id".into(), json!(sid));
        }
        o.insert("reality".into(), Value::Object(r));
    } else if let Some(fp) = &tls.fingerprint {
        if !fp.is_empty() {
            o.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
        }
    }
    Some(Value::Object(o))
}

fn transport_obj(tr: &TransportCfg) -> Result<Option<Value>, String> {
    let o = match tr.kind {
        TransportKind::Tcp => return Ok(None),
        TransportKind::Ws => {
            let mut m = Map::new();
            m.insert("type".into(), json!("ws"));
            if let Some(p) = &tr.path {
                m.insert("path".into(), json!(p));
            }
            if let Some(h) = &tr.host {
                m.insert("headers".into(), json!({"Host": h}));
            }
            Value::Object(m)
        }
        TransportKind::Grpc => {
            let mut m = Map::new();
            m.insert("type".into(), json!("grpc"));
            if let Some(s) = &tr.service_name {
                m.insert("service_name".into(), json!(s));
            }
            Value::Object(m)
        }
        TransportKind::Http => {
            let mut m = Map::new();
            m.insert("type".into(), json!("http"));
            if let Some(h) = &tr.host {
                m.insert("host".into(), json!([h]));
            }
            if let Some(p) = &tr.path {
                m.insert("path".into(), json!(p));
            }
            Value::Object(m)
        }
        TransportKind::HttpUpgrade => {
            let mut m = Map::new();
            m.insert("type".into(), json!("httpupgrade"));
            if let Some(h) = &tr.host {
                m.insert("host".into(), json!(h));
            }
            if let Some(p) = &tr.path {
                m.insert("path".into(), json!(p));
            }
            Value::Object(m)
        }
        TransportKind::Quic => json!({"type": "quic"}),
        TransportKind::Kcp | TransportKind::Xhttp => {
            return Err(
                "Этот транспорт не поддерживается sing-box и должен обслуживаться Xray-ядром"
                    .to_string(),
            );
        }
    };
    Ok(Some(o))
}

fn ensure_domain_resolver(o: &mut Map<String, Value>) {
    o.insert("domain_resolver".into(), json!("dns-local"));
}

/// Outbound (или endpoint) с тегом "proxy" для активного профиля.
/// Возвращает (outbound_value, endpoint_value).
fn proxy_outbound(
    profile: &ProfileInternal,
    xray_port: Option<u16>,
    resolve_server: bool,
) -> Result<(Option<Value>, Option<Value>), String> {
    let port = profile.profile.port;
    let server = profile.profile.server.clone();
    if server.trim().is_empty() || port == 0 {
        return Err("У профиля не указан адрес или порт сервера".to_string());
    }
    // При активном TUN системный DNS уходит внутрь туннеля. Для нативного
    // прокси-ядра заранее заменяем домен сервера на IP, иначе его соединение с
    // сервером тоже начинает зависеть от DNS, который идёт через этот прокси.
    // SNI и Host остаются прежними — меняется только адрес подключения.
    let server = if resolve_server {
        crate::util::resolve_server_ip(&server, port)
            .map(|ip| ip.to_string())
            .unwrap_or(server)
    } else {
        server
    };
    if profile.profile.core == CoreKind::Xray {
        let Some(xp) = xray_port else {
            return Err("Для Xray-профиля не выделен локальный порт".to_string());
        };
        let mut o = Map::new();
        o.insert("type".into(), json!("socks"));
        o.insert("tag".into(), json!("proxy"));
        o.insert("server".into(), json!("127.0.0.1"));
        o.insert("server_port".into(), json!(xp));
        o.insert("version".into(), json!("5"));
        ensure_domain_resolver(&mut o);
        return Ok((Some(Value::Object(o)), None));
    }
    match &profile.config {
        NodeConfig::Vless(v) => {
            let mut o = Map::new();
            o.insert("type".into(), json!("vless"));
            o.insert("tag".into(), json!("proxy"));
            o.insert("server".into(), json!(server));
            o.insert("server_port".into(), json!(port));
            o.insert("uuid".into(), json!(v.uuid));
            if let Some(flow) = &v.flow {
                // Vision имеет смысл только поверх raw/TCP.
                if !flow.is_empty() && v.transport.kind == TransportKind::Tcp {
                    o.insert("flow".into(), json!(flow));
                }
            }
            if let Some(t) = tls_obj(&v.tls, false) {
                o.insert("tls".into(), t);
            }
            if let Some(t) = transport_obj(&v.transport)? {
                o.insert("transport".into(), t);
            }
            ensure_domain_resolver(&mut o);
            Ok((Some(Value::Object(o)), None))
        }
        NodeConfig::Vmess(v) => {
            let mut o = Map::new();
            o.insert("type".into(), json!("vmess"));
            o.insert("tag".into(), json!("proxy"));
            o.insert("server".into(), json!(server));
            o.insert("server_port".into(), json!(port));
            o.insert("uuid".into(), json!(v.uuid));
            o.insert("alter_id".into(), json!(v.alter_id));
            let sec = v.security.clone().unwrap_or_else(|| "auto".to_string());
            let sec = if sec.is_empty() { "auto".to_string() } else { sec };
            o.insert("security".into(), json!(sec));
            if let Some(t) = tls_obj(&v.tls, false) {
                o.insert("tls".into(), t);
            }
            if let Some(t) = transport_obj(&v.transport)? {
                o.insert("transport".into(), t);
            }
            ensure_domain_resolver(&mut o);
            Ok((Some(Value::Object(o)), None))
        }
        NodeConfig::Trojan(v) => {
            let mut o = Map::new();
            o.insert("type".into(), json!("trojan"));
            o.insert("tag".into(), json!("proxy"));
            o.insert("server".into(), json!(server));
            o.insert("server_port".into(), json!(port));
            o.insert("password".into(), json!(v.password));
            if let Some(t) = tls_obj(&v.tls, false) {
                o.insert("tls".into(), t);
            }
            if let Some(t) = transport_obj(&v.transport)? {
                o.insert("transport".into(), t);
            }
            ensure_domain_resolver(&mut o);
            Ok((Some(Value::Object(o)), None))
        }
        NodeConfig::Shadowsocks(v) => {
            let mut o = Map::new();
            o.insert("type".into(), json!("shadowsocks"));
            o.insert("tag".into(), json!("proxy"));
            o.insert("server".into(), json!(server));
            o.insert("server_port".into(), json!(port));
            o.insert("method".into(), json!(v.method));
            o.insert("password".into(), json!(v.password));
            if let Some(p) = &v.plugin {
                if !p.is_empty() {
                    o.insert("plugin".into(), json!(p));
                }
            }
            if let Some(p) = &v.plugin_opts {
                if !p.is_empty() {
                    o.insert("plugin_opts".into(), json!(p));
                }
            }
            if v.udp_over_tcp {
                o.insert("udp_over_tcp".into(), json!(true));
            }
            ensure_domain_resolver(&mut o);
            Ok((Some(Value::Object(o)), None))
        }
        NodeConfig::Hysteria2(v) => {
            let mut o = Map::new();
            o.insert("type".into(), json!("hysteria2"));
            o.insert("tag".into(), json!("proxy"));
            o.insert("server".into(), json!(server));
            o.insert("server_port".into(), json!(port));
            o.insert("password".into(), json!(v.password));
            if let Some(up) = v.up_mbps {
                o.insert("up_mbps".into(), json!(up));
            }
            if let Some(down) = v.down_mbps {
                o.insert("down_mbps".into(), json!(down));
            }
            if let Some(obfs) = &v.obfs {
                if !obfs.is_empty() {
                    let mut ob = Map::new();
                    ob.insert("type".into(), json!(obfs));
                    if let Some(p) = &v.obfs_password {
                        ob.insert("password".into(), json!(p));
                    }
                    o.insert("obfs".into(), Value::Object(ob));
                }
            }
            let mut tls = Map::new();
            tls.insert("enabled".into(), json!(true));
            if let Some(s) = &v.sni {
                tls.insert("server_name".into(), json!(s));
            }
            if v.insecure {
                tls.insert("insecure".into(), json!(true));
            }
            if !v.alpn.is_empty() {
                tls.insert("alpn".into(), json!(v.alpn));
            }
            if let Some(fp) = &v.fingerprint {
                if !fp.is_empty() {
                    tls.insert("utls".into(), json!({"enabled": true, "fingerprint": fp}));
                }
            }
            o.insert("tls".into(), Value::Object(tls));
            ensure_domain_resolver(&mut o);
            Ok((Some(Value::Object(o)), None))
        }
        NodeConfig::Hysteria(v) => {
            let mut o = Map::new();
            o.insert("type".into(), json!("hysteria"));
            o.insert("tag".into(), json!("proxy"));
            o.insert("server".into(), json!(server));
            o.insert("server_port".into(), json!(port));
            if !v.auth_str.is_empty() {
                o.insert("auth_str".into(), json!(v.auth_str));
            }
            if let Some(up) = v.up_mbps {
                o.insert("up_mbps".into(), json!(up));
            }
            if let Some(down) = v.down_mbps {
                o.insert("down_mbps".into(), json!(down));
            }
            if let Some(obfs) = &v.obfs {
                if !obfs.is_empty() {
                    o.insert("obfs".into(), json!(obfs));
                }
            }
            let mut tls = Map::new();
            tls.insert("enabled".into(), json!(true));
            if let Some(s) = &v.sni {
                tls.insert("server_name".into(), json!(s));
            }
            if v.insecure {
                tls.insert("insecure".into(), json!(true));
            }
            if !v.alpn.is_empty() {
                tls.insert("alpn".into(), json!(v.alpn));
            }
            o.insert("tls".into(), Value::Object(tls));
            ensure_domain_resolver(&mut o);
            Ok((Some(Value::Object(o)), None))
        }
        NodeConfig::Tuic(v) => {
            let mut o = Map::new();
            o.insert("type".into(), json!("tuic"));
            o.insert("tag".into(), json!("proxy"));
            o.insert("server".into(), json!(server));
            o.insert("server_port".into(), json!(port));
            o.insert("uuid".into(), json!(v.uuid));
            o.insert("password".into(), json!(v.password));
            if let Some(c) = &v.congestion_control {
                if !c.is_empty() {
                    let c = match c.to_ascii_lowercase().as_str() {
                        "congestion_controller" => "cubic".to_string(),
                        "new_reno" => "new_reno".to_string(),
                        "bbr" => "bbr".to_string(),
                        "cubic" => "cubic".to_string(),
                        _ => c.clone(),
                    };
                    o.insert("congestion_control".into(), json!(c));
                }
            }
            if let Some(m) = &v.udp_relay_mode {
                if !m.is_empty() {
                    o.insert("udp_relay_mode".into(), json!(m));
                }
            }
            if v.zero_rtt {
                o.insert("zero_rtt_handshake".into(), json!(true));
            }
            let mut tls = Map::new();
            tls.insert("enabled".into(), json!(true));
            if let Some(s) = &v.sni {
                tls.insert("server_name".into(), json!(s));
            }
            if v.insecure {
                tls.insert("insecure".into(), json!(true));
            }
            if v.disable_sni {
                tls.insert("disable_sni".into(), json!(true));
            }
            if !v.alpn.is_empty() {
                tls.insert("alpn".into(), json!(v.alpn));
            }
            o.insert("tls".into(), Value::Object(tls));
            ensure_domain_resolver(&mut o);
            Ok((Some(Value::Object(o)), None))
        }
        NodeConfig::Wireguard(v) => {
            let mut e = Map::new();
            e.insert("type".into(), json!("wireguard"));
            e.insert("tag".into(), json!("proxy"));
            let address: Vec<String> = if v.address.is_empty() {
                vec!["172.16.0.2/32".to_string()]
            } else {
                v.address.clone()
            };
            e.insert("address".into(), json!(address));
            e.insert("private_key".into(), json!(v.private_key));
            let mtu = v.mtu.unwrap_or(1400);
            e.insert("mtu".into(), json!(mtu));
            let mut peer = Map::new();
            peer.insert("address".into(), json!(server));
            peer.insert("port".into(), json!(port));
            peer.insert("public_key".into(), json!(v.public_key));
            if let Some(psk) = &v.preshared_key {
                if !psk.is_empty() {
                    peer.insert("pre_shared_key".into(), json!(psk));
                }
            }
            peer.insert("allowed_ips".into(), json!(["0.0.0.0/0", "::/0"]));
            if let Some(k) = v.persistent_keepalive {
                if k > 0 {
                    peer.insert("persistent_keepalive_interval".into(), json!(k));
                }
            }
            if let Some(r) = &v.reserved {
                if !r.is_empty() {
                    peer.insert("reserved".into(), json!(r));
                }
            }
            e.insert("peers".into(), json!([Value::Object(peer)]));
            e.insert("domain_resolver".into(), json!("dns-local"));
            Ok((None, Some(Value::Object(e))))
        }
        NodeConfig::Socks(v) => {
            let mut o = Map::new();
            o.insert("type".into(), json!("socks"));
            o.insert("tag".into(), json!("proxy"));
            o.insert("server".into(), json!(server));
            o.insert("server_port".into(), json!(port));
            o.insert(
                "version".into(),
                json!(v.version.clone().unwrap_or_else(|| "5".to_string())),
            );
            if let Some(u) = &v.username {
                o.insert("username".into(), json!(u));
            }
            if let Some(p) = &v.password {
                o.insert("password".into(), json!(p));
            }
            ensure_domain_resolver(&mut o);
            Ok((Some(Value::Object(o)), None))
        }
        NodeConfig::Http(v) => {
            let mut o = Map::new();
            o.insert("type".into(), json!("http"));
            o.insert("tag".into(), json!("proxy"));
            o.insert("server".into(), json!(server));
            o.insert("server_port".into(), json!(port));
            if let Some(u) = &v.username {
                o.insert("username".into(), json!(u));
            }
            if let Some(p) = &v.password {
                o.insert("password".into(), json!(p));
            }
            if v.tls {
                let mut t = Map::new();
                t.insert("enabled".into(), json!(true));
                o.insert("tls".into(), Value::Object(t));
            }
            ensure_domain_resolver(&mut o);
            Ok((Some(Value::Object(o)), None))
        }
        NodeConfig::Anytls(v) => {
            let mut o = Map::new();
            o.insert("type".into(), json!("anytls"));
            o.insert("tag".into(), json!("proxy"));
            o.insert("server".into(), json!(server));
            o.insert("server_port".into(), json!(port));
            o.insert("password".into(), json!(v.password));
            let tls = TlsCfg {
                enabled: true,
                sni: v.sni.clone(),
                alpn: v.alpn.clone(),
                fingerprint: v.fingerprint.clone(),
                insecure: v.insecure,
                ..Default::default()
            };
            if let Some(t) = tls_obj(&tls, true) {
                o.insert("tls".into(), t);
            }
            ensure_domain_resolver(&mut o);
            Ok((Some(Value::Object(o)), None))
        }
        NodeConfig::Ssh(v) => {
            let mut o = Map::new();
            o.insert("type".into(), json!("ssh"));
            o.insert("tag".into(), json!("proxy"));
            o.insert("server".into(), json!(server));
            o.insert("server_port".into(), json!(port));
            o.insert("user".into(), json!(v.user));
            if let Some(p) = &v.password {
                if !p.is_empty() {
                    o.insert("password".into(), json!(p));
                }
            }
            if let Some(k) = &v.private_key {
                if !k.is_empty() {
                    o.insert("private_key".into(), json!(k));
                }
            }
            if let Some(p) = &v.private_key_passphrase {
                if !p.is_empty() {
                    o.insert("private_key_passphrase".into(), json!(p));
                }
            }
            ensure_domain_resolver(&mut o);
            Ok((Some(Value::Object(o)), None))
        }
        NodeConfig::Shadowtls(v) => {
            let mut o = Map::new();
            o.insert("type".into(), json!("shadowtls"));
            o.insert("tag".into(), json!("proxy"));
            o.insert("server".into(), json!(server));
            o.insert("server_port".into(), json!(port));
            let version = if (1..=3).contains(&v.version) { v.version } else { 3 };
            o.insert("version".into(), json!(version));
            if !v.password.is_empty() {
                o.insert("password".into(), json!(v.password));
            }
            let tls = TlsCfg {
                enabled: true,
                sni: v.sni.clone(),
                alpn: v.alpn.clone(),
                fingerprint: v.fingerprint.clone(),
                insecure: v.insecure,
                ..Default::default()
            };
            if let Some(t) = tls_obj(&tls, true) {
                o.insert("tls".into(), t);
            }
            ensure_domain_resolver(&mut o);
            Ok((Some(Value::Object(o)), None))
        }
    }
}

fn ip_cidr(value: &str) -> String {
    if value.contains('/') {
        value.to_string()
    } else if value.contains(':') {
        format!("{value}/128")
    } else {
        format!("{value}/32")
    }
}

/// IP-адреса VPN-сервера, которые нельзя забирать в TUN: иначе сам исходящий
/// сокет ядра (и Xray-помощника) уходит обратно в туннель и получается петля.
///
/// Раньше это делалось только для Xray-профилей. Но собственный outbound
/// sing-box тоже может замкнуться, особенно если auto_detect_interface не смог
/// определить физический интерфейс. Поэтому исключаем адрес сервера для
/// любого TUN-профиля и для обоих ядер.
fn tun_server_excludes(profile: Option<&ProfileInternal>) -> Vec<String> {
    let Some(p) = profile else {
        return Vec::new();
    };
    let host = p.profile.server.trim();
    if host.is_empty() {
        return Vec::new();
    }
    let mut ips: Vec<IpAddr> = Vec::new();
    if let Ok(ip) = host.parse::<IpAddr>() {
        ips.push(ip);
    } else {
        // Берём все адреса, которые может выбрать резолвер. Для CDN-фронтинга
        // это важно: один A-адрес может отличаться от того, что выберет ядро.
        if let Ok(addrs) = (host, p.profile.port).to_socket_addrs() {
            for a in addrs {
                ips.push(a.ip());
            }
        }
    }
    let mut out = Vec::new();
    for ip in ips {
        let cidr = match ip {
            IpAddr::V4(_) => format!("{ip}/32"),
            IpAddr::V6(_) => format!("{ip}/128"),
        };
        if !out.contains(&cidr) {
            out.push(cidr);
        }
    }
    out
}

/// Адреса серверов ВСЕХ профилей, которые нужно исключить из TUN.
///
/// Фоновые проверки доступности открывают соединение к неактивному серверу.
/// Если его адрес не исключён, в TUN-режиме такая проверка сама уходит в
/// активный туннель: «пинг» неактивного сервера оказывается суммой пути через
/// другой сервер и не имеет ничего общего с реальной задержкой до него.
/// Кроме того, проверка через чужой выход может «успешно» достучаться до
/// сервера, который с этой машины напрямую недоступен, и показать ложный пинг.
pub fn all_server_tun_excludes(profiles: &[ProfileInternal]) -> Vec<String> {
    let mut out = Vec::new();
    for p in profiles {
        for cidr in tun_server_excludes(Some(p)) {
            if !out.contains(&cidr) {
                out.push(cidr);
            }
        }
    }
    out
}

/// Дополнить `route_exclude_address` TUN-входа адресами остальных серверов.
/// Само поле генерирует `build_config`; здесь только добавляем адреса в уже
/// собранный JSON, не меняя публичный `ConfigInput` и его многочисленные тесты.
pub fn add_tun_excludes(config: &mut Value, excludes: &[String]) {
    let Some(inbounds) = config.get_mut("inbounds").and_then(Value::as_array_mut) else {
        return;
    };
    for inbound in inbounds {
        if inbound.get("type").and_then(Value::as_str) != Some("tun") {
            continue;
        }
        let Some(list) = inbound
            .get_mut("route_exclude_address")
            .and_then(Value::as_array_mut)
        else {
            continue;
        };
        for cidr in excludes {
            if !list.iter().any(|v| v.as_str() == Some(cidr.as_str())) {
                list.push(Value::String(cidr.clone()));
            }
        }
    }
}

/// Правила маршрутизации для доменов/IP. `outbound` — "proxy" или "direct".
fn domain_rule_objects(rules: &[&DomainRule], outbound: &str, target: &mut Vec<Value>) {
    let mut domains: Vec<String> = Vec::new();
    let mut keywords: Vec<String> = Vec::new();
    let mut cidrs: Vec<String> = Vec::new();
    for r in rules {
        match r.kind {
            DomainKind::Domain => {
                let v = r.value.trim().trim_start_matches("*.").trim_start_matches('.').to_lowercase();
                if !v.is_empty() && !domains.contains(&v) {
                    domains.push(v);
                }
            }
            DomainKind::Keyword => {
                let v = r.value.trim().to_lowercase();
                if !v.is_empty() && !keywords.contains(&v) {
                    keywords.push(v);
                }
            }
            DomainKind::Ip | DomainKind::Cidr => {
                let v = ip_cidr(r.value.trim());
                if !v.is_empty() && v != "/32" && v != "/128" && !cidrs.contains(&v) {
                    cidrs.push(v);
                }
            }
        }
    }
    if !domains.is_empty() {
        target.push(json!({"domain_suffix": domains, "outbound": outbound}));
    }
    if !keywords.is_empty() {
        target.push(json!({"domain_keyword": keywords, "outbound": outbound}));
    }
    if !cidrs.is_empty() {
        target.push(json!({"ip_cidr": cidrs, "outbound": outbound}));
    }
}

/// Сгенерировать полный конфиг sing-box.
pub fn build_config(input: &ConfigInput<'_>) -> Result<Value, String> {
    let s = input.settings;
    let profile = input.profile;
    let has_profile = profile.is_some();
    // Без профиля (диагностика/локальный inbound) маршрутизация — напрямую.
    let mode = if has_profile { s.mode } else { RouteMode::Direct };

    let mut outbounds: Vec<Value> = vec![
        json!({"type": "direct", "tag": "direct"}),
        json!({"type": "block", "tag": "block"}),
    ];
    let mut endpoints: Vec<Value> = Vec::new();
    if let Some(p) = profile {
        if mode != RouteMode::Direct {
            let (ob, ep) = proxy_outbound(p, input.xray_port, s.tun_enabled)?;
            if let Some(ob) = ob {
                outbounds.push(ob);
            }
            if let Some(ep) = ep {
                endpoints.push(ep);
            }
        }
    }
    let proxy_available = mode != RouteMode::Direct && profile.is_some();

    // --- log ---
    let log = json!({
        "disabled": false,
        "level": s.log_level.as_str(),
        "output": input.core_log.to_string_lossy(),
        "timestamp": true,
    });

    // --- dns ---
    // В TUN нельзя отдавать DNS «как в системе»: системный резолвер сам
    // уходит в TUN, а локальный DNS-сервер sing-box обратится к нему повторно —
    // получится петля. Поэтому в обоих режимах маршрутизации (и в «Весь
    // трафик», и в «Только выбранное») используем DNS поверх VPN. Для явно
    // выбранных UDP/TCP/DoH это делает detour ниже.
    let tun_proxy_dns = s.tun_enabled && proxy_available;
    let mut dns = match s.dns_mode {
        DnsMode::System if tun_proxy_dns => json!({
            "servers": [
                {"type": "local", "tag": "dns-local"},
                {"type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": "proxy"}
            ],
            "final": "dns-remote",
        }),
        DnsMode::System => json!({
            "servers": [{"type": "local", "tag": "dns-local"}],
            "final": "dns-local",
        }),
        other => {
            let kind = match other {
                DnsMode::Https => "https",
                DnsMode::Udp => "udp",
                DnsMode::Tcp => "tcp",
                DnsMode::System => unreachable!(),
            };
            let detour = if (s.mode == RouteMode::Full || s.tun_enabled) && proxy_available {
                "proxy"
            } else {
                "direct"
            };
            let mut remote = Map::new();
            remote.insert("type".into(), json!(kind));
            remote.insert("tag".into(), json!("dns-remote"));
            remote.insert("server".into(), json!(util_sanitize_dns(&s.dns_server)));
            remote.insert("detour".into(), json!(detour));
            json!({
                "servers": [
                    {"type": "local", "tag": "dns-local"},
                    Value::Object(remote)
                ],
                "final": "dns-remote",
            })
        }
    };
    if tun_proxy_dns {
        if let Some(obj) = dns.as_object_mut() {
            obj.insert(
                "rules".into(),
                json!([
                    {"action": "route-options", "rewrite_ttl": TUN_DNS_TTL_SECS}
                ]),
            );
        }
    }

    // --- inbounds ---
    let mut inbounds: Vec<Value> = Vec::new();
    inbounds.push(json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": if s.allow_lan { "0.0.0.0" } else { "127.0.0.1" },
        "listen_port": s.mixed_port,
    }));
    // На уровне ОС исключаем ТОЛЬКО адрес VPN-сервера. Частные сети не
    // исключаем: они и так уходят в direct правилом ниже, но при этом остаются
    // под управлением TUN. Исключение 172.16.0.0/12 задевало собственный адрес
    // адаптера 172.19.0.1/30 и на Windows могло оставить систему без маршрута.
    let tun_exclude = if s.tun_enabled {
        tun_server_excludes(profile)
    } else {
        Vec::new()
    };
    if s.tun_enabled {
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "ShelbyThrone",
            "address": ["172.19.0.1/30"],
            "auto_route": true,
            "strict_route": true,
            "dns_mode": "hijack",
            "route_exclude_address": tun_exclude,
            "stack": s.tun_stack,
            "mtu": s.mtu,
        }));
    }
    // Отдельный локальный inbound для встроенного помощника Discord. Через него
    // трафик Discord всегда идёт в proxy, независимо от пользовательских списков.
    if proxy_available && s.discord_helper {
        let (_, discord_vpn_port) = crate::discord_helper::ports(s);
        inbounds.push(json!({
            "type": "mixed",
            "tag": "discord-vpn-in",
            "listen": "127.0.0.1",
            "listen_port": discord_vpn_port,
        }));
    }

    // --- route ---
    let mut rules: Vec<Value> = Vec::new();
    rules.push(json!({"action": "sniff"}));
    rules.push(json!({"protocol": "dns", "action": "hijack-dns"}));
    if proxy_available && s.discord_helper {
        rules.push(json!({"inbound": ["discord-vpn-in"], "outbound": "proxy"}));
    }
    if mode != RouteMode::Direct {
        rules.push(json!({"ip_cidr": PRIVATE_CIDRS, "outbound": "direct"}));
    }
    // Служебные проверки доступности VPN и определения страны выхода через
    // локальный mixed-порт должны гарантированно идти через proxy, а не напрямую.
    // Встроенный помощник для Discord: когда он включён, голос/RTC и остальной
    // трафик Discord идут через VPN даже без пользовательских списков.
    if proxy_available && s.discord_helper {
        rules.push(json!({
            "process_name": [
                "Discord.exe",
                "DiscordPTB.exe",
                "DiscordCanary.exe",
                "DiscordDevelopment.exe"
            ],
            "outbound": "proxy"
        }));
    }
    if proxy_available {
        rules.push(json!({
            "domain": [
                "www.gstatic.com",
                "cp.cloudflare.com",
                "ipwho.is",
                "api.country.is",
                "ipinfo.io"
            ],
            "outbound": "proxy"
        }));
    }

    // Пользовательские списки, домены и приложения работают только в режиме
    // «Только выбранное — в VPN». В режиме full весь трафик идёт через proxy,
    // никакие списки/исключения не применяются.
    if proxy_available && mode == RouteMode::Selected {
        let manual_rules: Vec<&DomainRule> = input
            .domain_rules
            .iter()
            .filter(|r| r.source == RuleSource::Manual)
            .collect();
        let user_target = "proxy";
        if !input.rule_sets.is_empty() {
            let tags: Vec<&str> = input.rule_sets.iter().map(|r| r.tag.as_str()).collect();
            rules.push(json!({"rule_set": tags, "outbound": user_target}));
        }
        domain_rule_objects(&manual_rules, user_target, &mut rules);

        // Приложения: process_name / process_path (работает через TUN).
        let names: Vec<String> = input
            .app_rules
            .iter()
            .map(|a| a.process_name.trim().to_string())
            .filter(|n| !n.is_empty())
            .collect();
        let paths: Vec<String> = input
            .app_rules
            .iter()
            .filter_map(|a| a.path.as_ref().map(|p| p.trim().to_string()))
            .filter(|p| !p.is_empty())
            .collect();
        if !names.is_empty() {
            rules.push(json!({"process_name": names, "outbound": user_target}));
        }
        if !paths.is_empty() {
            rules.push(json!({"process_path": paths, "outbound": user_target}));
        }
    }

    let final_tag = match mode {
        RouteMode::Full => {
            if proxy_available {
                "proxy"
            } else {
                "direct"
            }
        }
        _ => "direct",
    };

    let mut route = Map::new();
    route.insert("rules".into(), Value::Array(rules));
    if !input.rule_sets.is_empty() && proxy_available && mode == RouteMode::Selected {
        let mut rs: Vec<Value> = Vec::new();
        for r in input.rule_sets {
            rs.push(json!({
                "tag": r.tag,
                "type": "local",
                "format": "binary",
                "path": r.path.to_string_lossy(),
            }));
        }
        route.insert("rule_set".into(), Value::Array(rs));
    }
    route.insert("final".into(), json!(final_tag));
    route.insert("auto_detect_interface".into(), json!(true));
    // В TUN системный/локальный резолвер недоступен (strict_route блокирует
    // DNS вне туннеля), поэтому и правила, и исходящие соединения используют
    // DNS поверх прокси. Вне TUN оставляем локальный резолвер.
    route.insert(
        "default_domain_resolver".into(),
        json!(if tun_proxy_dns { "dns-remote" } else { "dns-local" }),
    );
    if proxy_available
        && (s.discord_helper
            || input.app_rules.iter().any(|a| {
                !a.process_name.trim().is_empty()
                    || a.path.as_deref().map(|p| !p.trim().is_empty()).unwrap_or(false)
            }))
    {
        route.insert("find_process".into(), json!(true));
    }

    let mut root = Map::new();
    root.insert("log".into(), log);
    root.insert("dns".into(), dns);
    root.insert("inbounds".into(), Value::Array(inbounds));
    root.insert("outbounds".into(), Value::Array(outbounds));
    if !endpoints.is_empty() {
        root.insert("endpoints".into(), Value::Array(endpoints));
    }
    root.insert("route".into(), Value::Object(route));
    root.insert(
        "experimental".into(),
        json!({
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", s.clash_port),
                "default_mode": "Rule",
            }
        }),
    );
    Ok(Value::Object(root))
}

fn util_sanitize_dns(s: &str) -> String {
    crate::util::sanitize_dns_server(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::exe_file;
    use std::path::PathBuf;

    fn test_dir(tag: &str) -> PathBuf {
        // Пишем во временную папку внутри target, чтобы не зависеть от TEMP окружения.
        let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-tmp")
            .join(format!("{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).expect("не удалось создать тестовую папку");
        d
    }

    fn singbox_bin() -> Option<PathBuf> {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("resources")
            .join("cores")
            .join(exe_file("sing-box"));
        if p.is_file() {
            Some(p)
        } else {
            None
        }
    }

    fn check_with_singbox(config: &Value, tag: &str) -> Result<(), String> {
        let Some(bin) = singbox_bin() else {
            return Ok(());
        };
        let dir = test_dir(tag);
        let path = dir.join("config.json");
        std::fs::write(&path, serde_json::to_vec_pretty(config).unwrap()).unwrap();
        let out = crate::util::run_cmd(&bin, &["check", "-c", path.to_str().unwrap()], std::time::Duration::from_secs(20))?;
        if out.success {
            Ok(())
        } else {
            Err(format!("sing-box check failed: {}", out.combined_tail(20)))
        }
    }

    fn profile(config: NodeConfig, server: &str, port: u16) -> ProfileInternal {
        ProfileInternal::new(
            "p1".into(),
            "Test".into(),
            server.into(),
            port,
            config,
            ProfileSource::Import,
            None,
            None,
        )
    }

    fn base_settings() -> Settings {
        Settings::default()
    }

    #[test]
    fn config_selected_with_rules_and_processes() {
        let dir = test_dir("cfg1");
        let srs = dir.join("steam.srs");
        let real_srs = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join(".cache")
            .join("rstest")
            .join("steam.srs");
        let have_real = real_srs.is_file();
        if have_real {
            std::fs::copy(&real_srs, &srs).unwrap();
        } else {
            std::fs::write(&srs, b"SRS").unwrap();
        }
        let settings = base_settings();
        let p = profile(
            NodeConfig::Vless(VlessConfig {
                uuid: "11111111-2222-3333-4444-555555555555".into(),
                flow: Some("xtls-rprx-vision".into()),
                encryption: None,
                tls: TlsCfg {
                    enabled: true,
                    sni: Some("example.com".into()),
                    alpn: vec![],
                    fingerprint: Some("chrome".into()),
                    insecure: false,
                    reality_enabled: true,
                    reality_public_key: Some("NCrTkKAEQv_kzCP3Fkmr2nLk2bW6M65SBAB805C4BE0".into()),
                    reality_short_id: Some("abcd".into()),
                    reality_spider_x: None,
                },
                transport: TransportCfg::default(),
            }),
            "example.com",
            443,
        );
        let rule_sets = vec![RuleSetRef {
            tag: "steam-workshop".into(),
            path: srs.clone(),
        }];
        let domain_rules = vec![
            DomainRule {
                id: "d1".into(),
                value: "example.org".into(),
                kind: DomainKind::Domain,
                source: RuleSource::Manual,
                note: String::new(),
                created_at: 1,
            },
            DomainRule {
                id: "d2".into(),
                value: "1.2.3.0/24".into(),
                kind: DomainKind::Cidr,
                source: RuleSource::Manual,
                note: String::new(),
                created_at: 1,
            },
        ];
        let app_rules = vec![AppRule {
            id: "a1".into(),
            process_name: "Telegram.exe".into(),
            path: Some("C:\\Program Files\\Telegram\\Telegram.exe".into()),
            source: AppRuleSource::Manual,
            created_at: 1,
        }];
        let log = dir.join("core.log");
        let cfg = build_config(&ConfigInput {
            settings: &settings,
            profile: Some(&p),
            xray_port: None,
            rule_sets: &rule_sets,
            domain_rules: &domain_rules,
            app_rules: &app_rules,
            core_log: &log,
        })
        .unwrap();
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let text = serde_json::to_string(rules).unwrap();
        assert!(text.contains("\"action\":\"sniff\""));
        assert!(text.contains("hijack-dns"));
        assert!(text.contains("1.2.3.0/24"));
        assert!(text.contains("Telegram.exe"));
        assert!(text.contains("rule_set"));
        assert!(text.contains("domain_suffix"));
        assert_eq!(cfg["route"]["final"], "direct");
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 3);
        assert!(cfg["route"]["rule_set"][0]["format"] == "binary");
        if have_real {
            check_with_singbox(&cfg, "cfg1").unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_full_mode_and_wireguard() {
        let dir = test_dir("cfg2");
        let mut settings = base_settings();
        settings.mode = RouteMode::Full;
        settings.dns_mode = DnsMode::Https;
        settings.dns_server = "1.1.1.1".into();
        let p = profile(
            NodeConfig::Wireguard(WireguardConfig {
                private_key: "cHJpdmF0ZS1rZXk=".into(),
                public_key: "cHVibGljLWtleQ==".into(),
                address: vec!["10.0.0.2/32".into()],
                mtu: Some(1400),
                ..Default::default()
            }),
            "wg.example.com",
            51820,
        );
        let log = dir.join("core.log");
        let cfg = build_config(&ConfigInput {
            settings: &settings,
            profile: Some(&p),
            xray_port: None,
            rule_sets: &[],
            domain_rules: &[DomainRule {
                id: "d".into(),
                value: "blocked.example".into(),
                kind: DomainKind::Domain,
                source: RuleSource::Manual,
                note: String::new(),
                created_at: 1,
            }],
            app_rules: &[],
            core_log: &log,
        })
        .unwrap();
        assert_eq!(cfg["route"]["final"], "proxy");
        assert!(cfg.get("endpoints").is_some());
        assert_eq!(cfg["dns"]["final"], "dns-remote");
        assert_eq!(cfg["dns"]["servers"][1]["type"], "https");
        assert_eq!(cfg["dns"]["servers"][1]["detour"], "proxy");
        check_with_singbox(&cfg, "cfg2").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_tun_and_direct_and_no_profile() {
        let dir = test_dir("cfg3");
        let log = dir.join("core.log");
        let mut settings = base_settings();
        settings.tun_enabled = true;
        let p = profile(
            NodeConfig::Hysteria2(Hysteria2Config {
                password: "pw".into(),
                obfs: Some("salamander".into()),
                obfs_password: Some("op".into()),
                sni: Some("h.example.com".into()),
                insecure: true,
                ..Default::default()
            }),
            "h.example.com",
            443,
        );
        let cfg = build_config(&ConfigInput {
            settings: &settings,
            profile: Some(&p),
            xray_port: None,
            rule_sets: &[],
            domain_rules: &[],
            app_rules: &[],
            core_log: &log,
        })
        .unwrap();
        assert_eq!(cfg["inbounds"][1]["type"], "tun");
        assert_eq!(cfg["inbounds"][1]["address"][0], "172.19.0.1/30");
        check_with_singbox(&cfg, "cfg3").unwrap();

        // direct mode: прокси-outbound не нужен, всё напрямую
        let mut settings2 = base_settings();
        settings2.mode = RouteMode::Direct;
        let cfg = build_config(&ConfigInput {
            settings: &settings2,
            profile: Some(&p),
            xray_port: None,
            rule_sets: &[],
            domain_rules: &[],
            app_rules: &[],
            core_log: &log,
        })
        .unwrap();
        assert_eq!(cfg["route"]["final"], "direct");
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 2);
        check_with_singbox(&cfg, "cfg3d").unwrap();

        // без профиля — inbound-only
        let cfg = build_config(&ConfigInput {
            settings: &base_settings(),
            profile: None,
            xray_port: None,
            rule_sets: &[],
            domain_rules: &[],
            app_rules: &[],
            core_log: &log,
        })
        .unwrap();
        assert_eq!(cfg["route"]["final"], "direct");
        check_with_singbox(&cfg, "cfg3n").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_all_protocol_variants_validate() {
        let dir = test_dir("cfg-all");
        let log = dir.join("core.log");
        let settings = base_settings();
        let tls = TlsCfg {
            enabled: true,
            sni: Some("node.example.com".into()),
            fingerprint: Some("chrome".into()),
            ..Default::default()
        };
        let ws = TransportCfg {
            kind: TransportKind::Ws,
            path: Some("/ws".into()),
            host: Some("cdn.example.com".into()),
            ..Default::default()
        };
        let cases: Vec<(NodeConfig, &str, u16)> = vec![
            (
                NodeConfig::Vless(VlessConfig {
                    uuid: "11111111-2222-3333-4444-555555555555".into(),
                    tls: tls.clone(),
                    transport: ws.clone(),
                    ..Default::default()
                }),
                "vless-ws",
                443,
            ),
            (
                NodeConfig::Vmess(VmessConfig {
                    uuid: "11111111-2222-3333-4444-555555555555".into(),
                    alter_id: 0,
                    security: Some("auto".into()),
                    tls: tls.clone(),
                    transport: ws.clone(),
                }),
                "vmess-ws",
                443,
            ),
            (
                NodeConfig::Trojan(TrojanConfig {
                    password: "pw".into(),
                    tls: tls.clone(),
                    transport: ws.clone(),
                }),
                "trojan-ws",
                443,
            ),
            (
                NodeConfig::Shadowsocks(ShadowsocksConfig {
                    method: "aes-256-gcm".into(),
                    password: "pw".into(),
                    plugin: Some("obfs-local".into()),
                    plugin_opts: Some("obfs=http;obfs-host=example.com".into()),
                    udp_over_tcp: false,
                }),
                "ss",
                8388,
            ),
            (
                NodeConfig::Hysteria2(Hysteria2Config {
                    password: "pw".into(),
                    obfs: Some("salamander".into()),
                    obfs_password: Some("op".into()),
                    sni: Some("h.example.com".into()),
                    insecure: true,
                    ..Default::default()
                }),
                "hy2",
                443,
            ),
            (
                NodeConfig::Hysteria(HysteriaConfig {
                    auth_str: "pw".into(),
                    obfs: Some("xplus".into()),
                    up_mbps: Some(100),
                    down_mbps: Some(100),
                    sni: Some("h.example.com".into()),
                    insecure: true,
                    alpn: vec!["hysteria".into()],
                    ..Default::default()
                }),
                "hy1",
                443,
            ),
            (
                NodeConfig::Tuic(TuicConfig {
                    uuid: "11111111-2222-3333-4444-555555555555".into(),
                    password: "pw".into(),
                    congestion_control: Some("bbr".into()),
                    udp_relay_mode: Some("native".into()),
                    sni: Some("t.example.com".into()),
                    alpn: vec!["h3".into()],
                    ..Default::default()
                }),
                "tuic",
                443,
            ),
            (
                NodeConfig::Wireguard(WireguardConfig {
                    private_key: "cHJpdmF0ZS1rZXk=".into(),
                    public_key: "cHVibGljLWtleQ==".into(),
                    address: vec!["10.0.0.2/32".into(), "fd00::2/128".into()],
                    mtu: Some(1400),
                    reserved: Some(vec![1, 2, 3]),
                    persistent_keepalive: Some(25),
                    ..Default::default()
                }),
                "wg",
                51820,
            ),
            (
                NodeConfig::Socks(SocksConfig {
                    username: Some("u".into()),
                    password: Some("p".into()),
                    version: Some("5".into()),
                }),
                "socks",
                1080,
            ),
            (
                NodeConfig::Http(HttpProxyConfig {
                    username: Some("u".into()),
                    password: Some("p".into()),
                    tls: false,
                }),
                "http",
                8080,
            ),
            (
                NodeConfig::Anytls(AnyTlsConfig {
                    password: "pw".into(),
                    sni: Some("a.example.com".into()),
                    insecure: true,
                    alpn: vec!["h2".into()],
                    fingerprint: Some("chrome".into()),
                }),
                "anytls",
                443,
            ),
            (
                NodeConfig::Ssh(SshConfig {
                    user: "root".into(),
                    password: Some("pw".into()),
                    private_key: None,
                    private_key_passphrase: None,
                }),
                "ssh",
                22,
            ),
            (
                NodeConfig::Shadowtls(ShadowTlsConfig {
                    password: "pw".into(),
                    version: 3,
                    sni: Some("s.example.com".into()),
                    alpn: vec![],
                    insecure: false,
                    fingerprint: Some("chrome".into()),
                }),
                "shadowtls",
                443,
            ),
        ];
        for (cfg, tag, port) in cases {
            let p = profile(cfg, "node.example.com", port);
            let built = build_config(&ConfigInput {
                settings: &settings,
                profile: Some(&p),
                xray_port: None,
                rule_sets: &[],
                domain_rules: &[],
                app_rules: &[],
                core_log: &log,
            })
            .unwrap_or_else(|e| panic!("{tag}: {e}"));
            if tag == "wg" {
                assert_eq!(
                    built["endpoints"].as_array().map(|a| a.len()).unwrap_or(0),
                    1,
                    "{tag}: нет wireguard endpoint"
                );
                assert_eq!(built["endpoints"][0]["tag"], "proxy");
            } else {
                assert_eq!(
                    built["outbounds"].as_array().unwrap().len(),
                    3,
                    "{tag}: нет proxy-outbound"
                );
            }
            check_with_singbox(&built, &format!("cfg-all-{tag}"))
                .unwrap_or_else(|e| panic!("{tag}: {e}"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_xray_bridge_socks_outbound() {
        let dir = test_dir("cfg4");
        let log = dir.join("core.log");
        let p = profile(
            NodeConfig::Vless(VlessConfig {
                uuid: "11111111-2222-3333-4444-555555555555".into(),
                flow: None,
                encryption: None,
                tls: TlsCfg {
                    enabled: true,
                    sni: Some("x.example.com".into()),
                    alpn: vec![],
                    fingerprint: Some("chrome".into()),
                    insecure: false,
                    reality_enabled: false,
                    reality_public_key: None,
                    reality_short_id: None,
                    reality_spider_x: None,
                },
                transport: TransportCfg {
                    kind: TransportKind::Xhttp,
                    path: Some("/x".into()),
                    host: Some("x.example.com".into()),
                    mode: Some("auto".into()),
                    ..Default::default()
                },
            }),
            "x.example.com",
            443,
        );
        assert_eq!(p.profile.core, CoreKind::Xray);
        let cfg = build_config(&ConfigInput {
            settings: &base_settings(),
            profile: Some(&p),
            xray_port: Some(23456),
            rule_sets: &[],
            domain_rules: &[],
            app_rules: &[],
            core_log: &log,
        })
        .unwrap();
        let proxy = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "proxy")
            .unwrap();
        assert_eq!(proxy["type"], "socks");
        assert_eq!(proxy["server_port"], 23456);
        check_with_singbox(&cfg, "cfg4").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tun_excludes_server_address_for_every_core() {
        let dir = test_dir("cfg5");
        let log = dir.join("core.log");
        let mut settings = base_settings();
        settings.tun_enabled = true;
        let p = profile(
            NodeConfig::Vless(VlessConfig {
                uuid: "11111111-2222-3333-4444-555555555555".into(),
                flow: None,
                encryption: None,
                tls: TlsCfg {
                    enabled: true,
                    sni: Some("x.example.com".into()),
                    alpn: vec![],
                    fingerprint: Some("chrome".into()),
                    insecure: false,
                    reality_enabled: false,
                    reality_public_key: None,
                    reality_short_id: None,
                    reality_spider_x: None,
                },
                transport: TransportCfg {
                    kind: TransportKind::Xhttp,
                    path: Some("/x".into()),
                    host: Some("x.example.com".into()),
                    mode: Some("auto".into()),
                    ..Default::default()
                },
            }),
            "203.0.113.7",
            443,
        );
        let cfg = build_config(&ConfigInput {
            settings: &settings,
            profile: Some(&p),
            xray_port: Some(23456),
            rule_sets: &[],
            domain_rules: &[],
            app_rules: &[],
            core_log: &log,
        })
        .unwrap();
        let excluded = cfg["inbounds"][1]["route_exclude_address"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>();
        assert!(excluded.contains(&"203.0.113.7/32"), "server IP must bypass TUN: {excluded:?}");
        // Частные сети не должны выпадать из системного маршрута TUN.
        assert!(!excluded.contains(&"172.16.0.0/12"), "TUN subnet must not be excluded: {excluded:?}");
        assert!(!excluded.contains(&"10.0.0.0/8"), "private ranges are routed by rules: {excluded:?}");
        check_with_singbox(&cfg, "cfg5").unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        // Тот же сервер, но нативный outbound sing-box (без Xray).
        let native_profile = profile(
            NodeConfig::Hysteria2(Hysteria2Config {
                password: "pw".into(),
                sni: Some("h.example.com".into()),
                insecure: true,
                ..Default::default()
            }),
            "203.0.113.7",
            443,
        );
        let cfg = build_config(&ConfigInput {
            settings: &settings,
            profile: Some(&native_profile),
            xray_port: None,
            rule_sets: &[],
            domain_rules: &[],
            app_rules: &[],
            core_log: &log,
        })
        .unwrap();
        let excluded = cfg["inbounds"][1]["route_exclude_address"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>();
        assert_eq!(excluded, vec!["203.0.113.7/32"]);
        check_with_singbox(&cfg, "cfg5b").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tun_full_uses_dns_through_vpn_and_mixed_by_default() {
        let dir = test_dir("cfg-full-tun");
        let log = dir.join("core.log");
        let mut settings = base_settings();
        settings.tun_enabled = true;
        settings.mode = RouteMode::Full;
        // Пользователь оставил «Как в системе» — в полном TUN это раньше
        // превращалось в системный резолвер, завёрнутый сам в себя.
        settings.dns_mode = DnsMode::System;
        assert_eq!(settings.tun_stack, TunStack::Mixed);
        let p = profile(
            NodeConfig::Hysteria2(Hysteria2Config {
                password: "pw".into(),
                sni: Some("h.example.com".into()),
                insecure: true,
                ..Default::default()
            }),
            "203.0.113.7",
            443,
        );
        let cfg = build_config(&ConfigInput {
            settings: &settings,
            profile: Some(&p),
            xray_port: None,
            rule_sets: &[],
            domain_rules: &[],
            app_rules: &[],
            core_log: &log,
        })
        .unwrap();
        assert_eq!(cfg["inbounds"][1]["stack"], "mixed");
        assert_eq!(cfg["dns"]["final"], "dns-remote");
        assert_eq!(cfg["dns"]["servers"][1]["type"], "https");
        assert_eq!(cfg["dns"]["servers"][1]["detour"], "proxy");
        assert_eq!(cfg["route"]["final"], "proxy");
        assert_eq!(cfg["inbounds"][1]["route_exclude_address"], serde_json::json!(["203.0.113.7/32"]));
        assert_eq!(
            cfg["dns"]["rules"],
            serde_json::json!([
                {"action": "route-options", "rewrite_ttl": TUN_DNS_TTL_SECS}
            ])
        );
        check_with_singbox(&cfg, "cfg-full-tun").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tun_excludes_every_known_server_not_only_active() {
        let dir = test_dir("cfg-all-server-excludes");
        let log = dir.join("core.log");
        let mut settings = base_settings();
        settings.tun_enabled = true;
        settings.mode = RouteMode::Full;
        let make = |server: &str| {
            profile(
                NodeConfig::Hysteria2(Hysteria2Config {
                    password: "pw".into(),
                    sni: Some("h.example.com".into()),
                    insecure: true,
                    ..Default::default()
                }),
                server,
                443,
            )
        };
        let active = make("203.0.113.7");
        let other = make("198.51.100.9");
        let mut cfg = build_config(&ConfigInput {
            settings: &settings,
            profile: Some(&active),
            xray_port: None,
            rule_sets: &[],
            domain_rules: &[],
            app_rules: &[],
            core_log: &log,
        })
        .unwrap();
        let all = all_server_tun_excludes(&[active, other]);
        assert!(all.contains(&"203.0.113.7/32".to_string()));
        assert!(all.contains(&"198.51.100.9/32".to_string()));
        add_tun_excludes(&mut cfg, &all);
        let excluded = cfg["inbounds"][1]["route_exclude_address"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        assert!(excluded.contains(&"203.0.113.7/32"), "{excluded:?}");
        assert!(excluded.contains(&"198.51.100.9/32"), "{excluded:?}");
        check_with_singbox(&cfg, "cfg-all-server-excludes").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tun_selected_uses_literal_proxy_server_and_proxy_dns() {
        let dir = test_dir("cfg-selected-tun");
        let log = dir.join("core.log");
        let mut settings = base_settings();
        settings.tun_enabled = true;
        settings.mode = RouteMode::Selected;
        settings.dns_mode = DnsMode::System;
        // localhost гарантированно разрешается и в изолированном тестовом
        // окружении; для TUN адрес сервера должен стать IP до запуска ядра.
        let p = profile(
            NodeConfig::Hysteria2(Hysteria2Config {
                password: "pw".into(),
                sni: Some("h.example.com".into()),
                insecure: true,
                ..Default::default()
            }),
            "localhost",
            443,
        );
        let cfg = build_config(&ConfigInput {
            settings: &settings,
            profile: Some(&p),
            xray_port: None,
            rule_sets: &[],
            domain_rules: &[],
            app_rules: &[],
            core_log: &log,
        })
        .unwrap();
        let proxy = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "proxy")
            .unwrap();
        assert!(
            proxy["server"].as_str().unwrap().parse::<IpAddr>().is_ok(),
            "TUN должен подключаться к уже разрешённому IP сервера: {}",
            proxy["server"]
        );
        assert_eq!(proxy["tls"]["server_name"], "h.example.com");
        // Даже в выборочном режиме системный DNS внутри TUN должен идти
        // поверх прокси, иначе strict_route блокирует локальный резолвер.
        assert_eq!(cfg["dns"]["final"], "dns-remote");
        assert_eq!(cfg["dns"]["servers"][1]["type"], "https");
        assert_eq!(cfg["dns"]["servers"][1]["server"], "1.1.1.1");
        assert_eq!(cfg["dns"]["servers"][1]["detour"], "proxy");
        assert_eq!(cfg["route"]["default_domain_resolver"], "dns-remote");
        assert_eq!(cfg["route"]["final"], "direct");
        check_with_singbox(&cfg, "cfg-selected-tun").unwrap();

        // Явно выбранный пользователем DNS-протокол тоже не должен пытаться
        // выйти наружу мимо TUN.
        settings.dns_mode = DnsMode::Udp;
        settings.dns_server = "8.8.8.8".into();
        let cfg = build_config(&ConfigInput {
            settings: &settings,
            profile: Some(&p),
            xray_port: None,
            rule_sets: &[],
            domain_rules: &[],
            app_rules: &[],
            core_log: &log,
        })
        .unwrap();
        assert_eq!(cfg["dns"]["final"], "dns-remote");
        assert_eq!(cfg["dns"]["servers"][1]["type"], "udp");
        assert_eq!(cfg["dns"]["servers"][1]["server"], "8.8.8.8");
        assert_eq!(cfg["dns"]["servers"][1]["detour"], "proxy");
        assert_eq!(cfg["route"]["default_domain_resolver"], "dns-remote");
        check_with_singbox(&cfg, "cfg-selected-tun-udp").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discord_is_forced_through_vpn_only_when_the_switch_is_on() {
        let dir = test_dir("cfg-discord-toggle");
        let log = dir.join("core.log");
        let p = profile(
            NodeConfig::Hysteria2(Hysteria2Config {
                password: "pw".into(),
                sni: Some("h.example.com".into()),
                insecure: true,
                ..Default::default()
            }),
            "203.0.113.7",
            443,
        );
        let build = |settings: &Settings| {
            build_config(&ConfigInput {
                settings,
                profile: Some(&p),
                xray_port: None,
                rule_sets: &[],
                domain_rules: &[],
                app_rules: &[],
                core_log: &log,
            })
            .unwrap()
        };

        // Выключенный переключатель — обычная маршрутизация по спискам.
        // Ни отдельного Discord-inbound, ни принудительного правила нет.
        let mut settings = base_settings();
        settings.mode = RouteMode::Selected;
        settings.discord_helper = false;
        let off = build(&settings);
        assert!(off["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["tag"] != "discord-vpn-in"));
        let off_rules = serde_json::to_string(&off["route"]["rules"]).unwrap();
        assert!(!off_rules.contains("Discord.exe"));
        assert!(!off_rules.contains("discord-vpn-in"));
        assert!(off["route"].get("find_process").is_none());
        check_with_singbox(&off, "cfg-discord-off").unwrap();

        // Включённый — Discord идёт в proxy независимо от выбранных списков.
        settings.discord_helper = true;
        let on = build(&settings);
        assert!(on["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["tag"] == "discord-vpn-in"));
        let on_rules = serde_json::to_string(&on["route"]["rules"]).unwrap();
        assert!(on_rules.contains("discord-vpn-in"));
        assert!(on_rules.contains("Discord.exe"));
        assert_eq!(on["route"]["find_process"], true);
        check_with_singbox(&on, "cfg-discord-on").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
