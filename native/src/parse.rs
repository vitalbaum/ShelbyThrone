//! Парсинг share-ссылок и содержимого подписок:
//! vless, vmess (JSON/URI), trojan, ss, hysteria2/hy2, hysteria, tuic, wireguard, socks, http(s),
//! anytls, ssh, shadowtls; base64/plain-списки, sing-box JSON, v2rayN JSON, Clash YAML.
//! Одна плохая строка не валит импорт целиком: ошибки копятся в ParseOutput.errors.

use serde_json::Value;

use crate::models::*;
use crate::util;

#[derive(Debug, Clone)]
pub struct ParsedProfile {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub config: NodeConfig,
}

#[derive(Debug, Default)]
pub struct ParseOutput {
    pub profiles: Vec<ParsedProfile>,
    pub errors: Vec<String>,
}

// ---------------------------------------------------------------------------
// Вспомогательные функции
// ---------------------------------------------------------------------------

fn pct(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .to_string()
}

fn decode_b64_text(s: &str) -> Option<String> {
    util::b64_decode_any(s).and_then(|b| String::from_utf8(b).ok())
}

fn clean_name(s: Option<String>) -> Option<String> {
    s.map(|x| x.trim().trim_matches('"').to_string())
        .filter(|x| !x.is_empty())
        .map(|x| util::truncate_chars(&x, 100))
}

fn default_name(display: &str, host: &str, port: u16) -> String {
    format!("{display} {host}:{port}")
}

struct LinkParts<'a> {
    scheme: String,
    userinfo: &'a str,
    hostport: &'a str,
    query: &'a str,
    fragment: &'a str,
}

fn split_link(raw: &str) -> Option<LinkParts<'_>> {
    let line = raw.trim();
    let (scheme, rest) = line.split_once("://")?;
    let (rest, fragment) = match rest.split_once('#') {
        Some((a, b)) => (a, b),
        None => (rest, ""),
    };
    let (rest, query) = match rest.split_once('?') {
        Some((a, b)) => (a, b),
        None => (rest, ""),
    };
    let rest = rest.trim_end_matches('/');
    let (userinfo, hostport) = match rest.rsplit_once('@') {
        Some((u, h)) => (u, h),
        None => ("", rest),
    };
    Some(LinkParts {
        scheme: scheme.to_ascii_lowercase(),
        userinfo,
        hostport,
        query,
        fragment,
    })
}

fn parse_query(q: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        out.push((pct(k), pct(v)));
    }
    out
}

fn qget(q: &[(String, String)], keys: &[&str]) -> Option<String> {
    for (k, v) in q {
        for key in keys {
            if k.eq_ignore_ascii_case(key) {
                let t = v.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    None
}

fn qbool(q: &[(String, String)], keys: &[&str]) -> bool {
    match qget(q, keys) {
        Some(v) => matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        None => false,
    }
}

fn qalpn(q: &[(String, String)]) -> Vec<String> {
    qget(q, &["alpn"])
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_host_port(hostport: &str, default_port: u16) -> Result<(String, u16), String> {
    let hp = hostport.trim().trim_end_matches('/');
    if hp.is_empty() {
        return Err("не указан адрес сервера".to_string());
    }
    if let Some(stripped) = hp.strip_prefix('[') {
        let (host, rest) = stripped
            .split_once(']')
            .ok_or_else(|| "некорректный IPv6-адрес сервера".to_string())?;
        let port = rest
            .strip_prefix(':')
            .and_then(|p| p.trim().parse::<u16>().ok())
            .unwrap_or(default_port);
        if host.is_empty() {
            return Err("не указан адрес сервера".to_string());
        }
        return Ok((host.to_string(), port));
    }
    if let Some((h, p)) = hp.rsplit_once(':') {
        if !h.contains(':') && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
            let port = p
                .parse::<u16>()
                .map_err(|_| "некорректный порт сервера".to_string())?;
            if h.is_empty() {
                return Err("не указан адрес сервера".to_string());
            }
            if port == 0 {
                return Err("некорректный порт сервера".to_string());
            }
            return Ok((h.to_string(), port));
        }
    }
    if hp.contains(':') {
        return Err("некорректный адрес сервера".to_string());
    }
    Ok((hp.to_string(), default_port))
}

fn transport_kind(network: &str) -> Result<TransportKind, String> {
    match network.to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => Ok(TransportKind::Tcp),
        "ws" | "websocket" => Ok(TransportKind::Ws),
        "grpc" => Ok(TransportKind::Grpc),
        "http" | "h2" => Ok(TransportKind::Http),
        "httpupgrade" => Ok(TransportKind::HttpUpgrade),
        "quic" => Ok(TransportKind::Quic),
        "kcp" | "mkcp" => Ok(TransportKind::Kcp),
        "xhttp" | "splithttp" => Ok(TransportKind::Xhttp),
        "xdrive" => Err(
            "транспорт XDRIVE не поддерживается установленным Xray 26.11.9 — используйте XHTTP"
                .to_string(),
        ),
        other => Err(format!("транспорт «{other}» не поддерживается")),
    }
}

/// Разбор TLS-параметров из query (vless/trojan/anytls/shadowtls и т.п.).
fn tls_from_query(
    q: &[(String, String)],
    security: &str,
    protocol: &str,
) -> Result<TlsCfg, String> {
    let sec = security.to_ascii_lowercase();
    let reality = sec == "reality";
    let enabled = sec == "tls" || sec == "reality" || sec == "xtls";
    let tls = TlsCfg {
        enabled,
        sni: qget(q, &["sni", "peer", "servername", "serverName"]),
        alpn: qalpn(q),
        fingerprint: qget(q, &["fp", "fingerprint"]),
        insecure: qbool(q, &["allowinsecure", "insecure", "allow_insecure", "skip-cert-verify"]),
        reality_enabled: reality,
        reality_public_key: qget(q, &["pbk", "publickey", "public_key"]),
        reality_short_id: qget(q, &["sid", "shortid", "short_id"]),
        reality_spider_x: qget(q, &["spx", "spiderx", "spider_x"]),
    };
    if reality && tls.reality_public_key.is_none() {
        return Err(format!(
            "{protocol} Reality: не указан публичный ключ (pbk)"
        ));
    }
    Ok(tls)
}

/// Транспорт из query-параметров VLESS/VMess/Trojan-ссылок.
/// `header_type` нужен для Xray-обфускации TCP HTTP-заголовком.
fn transport_from_query(q: &[(String, String)]) -> Result<TransportCfg, String> {
    let network = qget(q, &["type", "network"]).unwrap_or_else(|| "tcp".to_string());
    let kind = transport_kind(&network)?;
    let transport = TransportCfg {
        kind,
        path: qget(q, &["path"]),
        host: qget(q, &["host"]).map(|h| pct(&h)),
        service_name: qget(q, &["servicename", "service_name", "serviceName"]),
        grpc_mode: if kind == TransportKind::Grpc {
            qget(q, &["mode"])
        } else {
            None
        },
        header_type: qget(q, &["headertype", "header_type"]),
        mode: if kind == TransportKind::Xhttp {
            qget(q, &["mode"])
        } else {
            None
        },
        extra: qget(q, &["extra"]).and_then(|s| serde_json::from_str::<Value>(&s).ok()),
        seed: qget(q, &["seed"]),
        quic_security: qget(q, &["quicsecurity", "quic_security"]),
        quic_key: qget(q, &["key"]),
    };
    if kind == TransportKind::Xhttp {
        // mode мог быть задан и в общем поле mode — уже прочитан выше.
    }
    Ok(transport)
}

fn pack_vless(
    name: String,
    server: String,
    port: u16,
    uuid: String,
    q: &[(String, String)],
    security_override: Option<String>,
) -> Result<ParsedProfile, String> {
    let security = security_override.or_else(|| qget(q, &["security"])).unwrap_or_else(|| "none".to_string());
    let tls = tls_from_query(q, &security, "VLESS")?;
    let transport = transport_from_query(q)?;
    // XHTTP должен работать через Xray; sing-box его не умеет.
    let config = NodeConfig::Vless(VlessConfig {
        uuid,
        flow: qget(q, &["flow"]),
        encryption: qget(q, &["encryption"]),
        tls,
        transport,
    });
    Ok(ParsedProfile {
        name,
        server,
        port,
        config,
    })
}

fn parse_vless(parts: &LinkParts<'_>) -> Result<ParsedProfile, String> {
    let uuid = pct(parts.userinfo);
    if uuid.trim().is_empty() {
        return Err("VLESS: не указан идентификатор пользователя (uuid)".to_string());
    }
    let (server, port) = parse_host_port(parts.hostport, 443)?;
    let q = parse_query(parts.query);
    let name = clean_name(Some(pct(parts.fragment)))
        .unwrap_or_else(|| default_name("VLESS", &server, port));
    pack_vless(name, server, port, uuid, &q, None)
}

fn parse_trojan(parts: &LinkParts<'_>) -> Result<ParsedProfile, String> {
    let password = pct(parts.userinfo);
    if password.trim().is_empty() {
        return Err("Trojan: не указан пароль".to_string());
    }
    let (server, port) = parse_host_port(parts.hostport, 443)?;
    let q = parse_query(parts.query);
    let security = qget(&q, &["security"]).unwrap_or_else(|| "tls".to_string());
    let tls = tls_from_query(&q, &security, "Trojan")?;
    let transport = transport_from_query(&q)?;
    let config = NodeConfig::Trojan(TrojanConfig {
        password,
        tls,
        transport,
    });
    let name = clean_name(Some(pct(parts.fragment)))
        .unwrap_or_else(|| default_name("Trojan", &server, port));
    Ok(ParsedProfile {
        name,
        server,
        port,
        config,
    })
}

// ---------------------------------------------------------------------------
// VLESS
// ---------------------------------------------------------------------------

fn parse_vless_line(line: &str) -> Result<ParsedProfile, String> {
    let parts = split_link(line).ok_or_else(|| "VLESS: некорректная ссылка".to_string())?;
    parse_vless(&parts)
}

// ---------------------------------------------------------------------------
// VMess
// ---------------------------------------------------------------------------

fn parse_vmess_link(line: &str) -> Result<ParsedProfile, String> {
    let rest = line
        .strip_prefix("vmess://")
        .or_else(|| line.strip_prefix("VMESS://"))
        .ok_or_else(|| "VMess: некорректная ссылка".to_string())?;
    let (body, fragment) = match rest.split_once('#') {
        Some((a, b)) => (a, b),
        None => (rest, ""),
    };
    let body = body.trim();
    if body.is_empty() {
        return Err("VMess: пустая ссылка".to_string());
    }
    // Вариант 1: v2rayN base64(JSON). Вариант 2: VMess URI вида uuid@host:port?...
    let trimmed = body.trim_end_matches('/');
    let looks_b64 = !trimmed.contains('@') && !trimmed.contains('?');
    if looks_b64 {
        let text = decode_b64_text(trimmed)
            .ok_or_else(|| "VMess: не удалось декодировать base64-данные".to_string())?;
        let text = text.trim().trim_start_matches('\u{feff}');
        let value: Value = serde_json::from_str(text)
            .map_err(|_| "VMess: данные не являются JSON-объектом v2rayN".to_string())?;
        return parse_vmess_json(&value, &pct(fragment));
    }
    // VMess URI
    let full = format!("vmess://{body}");
    let parts = split_link(&full).ok_or_else(|| "VMess: некорректная ссылка".to_string())?;
    let uuid = pct(parts.userinfo);
    if uuid.trim().is_empty() {
        return Err("VMess: не указан идентификатор пользователя (uuid)".to_string());
    }
    let (server, port) = parse_host_port(parts.hostport, 443)?;
    let q = parse_query(parts.query);
    let security = qget(&q, &["security"]).unwrap_or_else(|| "none".to_string());
    let tls = tls_from_query(&q, &security, "VMess")?;
    let transport = transport_from_query(&q)?;
    let aid = qget(&q, &["alterid", "aid"])
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let cipher = qget(&q, &["encryption", "scy", "security_cipher"]).unwrap_or_else(|| "auto".to_string());
    let name = clean_name(Some(pct(parts.fragment)))
        .unwrap_or_else(|| default_name("VMess", &server, port));
    Ok(ParsedProfile {
        name,
        server,
        port,
        config: NodeConfig::Vmess(VmessConfig {
            uuid,
            alter_id: aid,
            security: Some(cipher),
            tls,
            transport,
        }),
    })
}

fn value_str_any(v: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        match v.get(*key) {
            Some(Value::String(s)) if !s.trim().is_empty() => return Some(s.trim().to_string()),
            Some(Value::Number(n)) => return Some(n.to_string()),
            Some(Value::Bool(b)) => return Some(b.to_string()),
            _ => {}
        }
    }
    None
}

fn value_u64_any(v: &Value, keys: &[&str]) -> Option<u64> {
    for key in keys {
        match v.get(*key) {
            Some(Value::Number(n)) => {
                if let Some(u) = n.as_u64() {
                    return Some(u);
                }
                if let Some(f) = n.as_f64() {
                    return Some(f as u64);
                }
            }
            Some(Value::String(s)) => {
                if let Ok(u) = s.trim().parse::<u64>() {
                    return Some(u);
                }
            }
            _ => {}
        }
    }
    None
}

fn value_bool_any(v: &Value, keys: &[&str]) -> Option<bool> {
    for key in keys {
        match v.get(*key) {
            Some(Value::Bool(b)) => return Some(*b),
            Some(Value::Number(n)) => return Some(n.as_u64().unwrap_or(0) != 0),
            Some(Value::String(s)) => {
                let l = s.trim().to_ascii_lowercase();
                if matches!(l.as_str(), "1" | "true" | "yes" | "on") {
                    return Some(true);
                }
                if matches!(l.as_str(), "0" | "false" | "no" | "off") {
                    return Some(false);
                }
            }
            _ => {}
        }
    }
    None
}

fn value_string_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                Vec::new()
            } else if s.contains(',') {
                s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
            } else {
                vec![s.trim().to_string()]
            }
        }
        _ => Vec::new(),
    }
}

fn first_string(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(Value::Array(a)) => a.iter().find_map(|x| match x {
            Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            _ => None,
        }),
        _ => None,
    }
}

fn parse_vmess_json(v: &Value, fragment_name: &str) -> Result<ParsedProfile, String> {
    let server = value_str_any(v, &["add", "address", "server"])
        .ok_or_else(|| "VMess: не указан адрес сервера (add)".to_string())?;
    let port = value_u64_any(v, &["port"])
        .filter(|p| *p >= 1 && *p <= 65535)
        .ok_or_else(|| "VMess: не указан корректный порт".to_string())? as u16;
    let uuid = value_str_any(v, &["id", "uuid"])
        .ok_or_else(|| "VMess: не указан идентификатор пользователя (id)".to_string())?;
    let aid = value_u64_any(v, &["aid", "alterId", "alterid"]).unwrap_or(0) as u32;
    let cipher = value_str_any(v, &["scy", "security", "cipher"]).unwrap_or_else(|| "auto".to_string());
    let network = value_str_any(v, &["net", "network"]).unwrap_or_else(|| "tcp".to_string());
    let kind = transport_kind(&network)?;
    let tls_flag = value_str_any(v, &["tls"]).map(|s| s.to_ascii_lowercase());
    let tls_enabled = matches!(tls_flag.as_deref(), Some("tls") | Some("reality") | Some("xtls"));
    let tls = TlsCfg {
        enabled: tls_enabled,
        sni: value_str_any(v, &["sni", "peer"]),
        alpn: value_string_list(v.get("alpn")),
        fingerprint: value_str_any(v, &["fp", "fingerprint"]),
        insecure: value_bool_any(v, &["allowInsecure", "allow_insecure", "insecure", "skip-cert-verify"]).unwrap_or(false),
        reality_enabled: matches!(tls_flag.as_deref(), Some("reality")),
        reality_public_key: value_str_any(v, &["pbk", "publicKey"]),
        reality_short_id: value_str_any(v, &["sid", "shortId"]),
        reality_spider_x: value_str_any(v, &["spx", "spiderX"]),
    };
    let header_type = value_str_any(v, &["type"]).filter(|t| t.eq_ignore_ascii_case("http"));
    let path = value_str_any(v, &["path"]);
    let host = value_str_any(v, &["host"]);
    let transport = TransportCfg {
        kind,
        path: if kind == TransportKind::Grpc {
            value_str_any(v, &["path"]).or_else(|| host.clone().filter(|_| false))
        } else {
            path.clone().filter(|_| kind != TransportKind::Tcp || header_type.is_some())
        },
        host: if kind == TransportKind::Grpc { None } else { host.clone() },
        service_name: if kind == TransportKind::Grpc { path } else { None },
        grpc_mode: if kind == TransportKind::Grpc { value_str_any(v, &["mode"]) } else { None },
        header_type,
        mode: if kind == TransportKind::Xhttp { value_str_any(v, &["mode"]) } else { None },
        extra: None,
        seed: value_str_any(v, &["seed"]),
        quic_security: value_str_any(v, &["quicSecurity"]),
        quic_key: value_str_any(v, &["key"]),
    };
    let name = clean_name(value_str_any(v, &["ps", "remarks", "name"]))
        .or_else(|| clean_name(Some(fragment_name.to_string())))
        .unwrap_or_else(|| default_name("VMess", &server, port));
    Ok(ParsedProfile {
        name,
        server,
        port,
        config: NodeConfig::Vmess(VmessConfig {
            uuid,
            alter_id: aid,
            security: Some(cipher),
            tls,
            transport,
        }),
    })
}

// ---------------------------------------------------------------------------
// Shadowsocks
// ---------------------------------------------------------------------------

fn parse_ss(line: &str) -> Result<ParsedProfile, String> {
    let rest = line
        .strip_prefix("ss://")
        .or_else(|| line.strip_prefix("SS://"))
        .ok_or_else(|| "Shadowsocks: некорректная ссылка".to_string())?;
    let (rest, fragment) = match rest.split_once('#') {
        Some((a, b)) => (a, b),
        None => (rest, ""),
    };
    let (authority, query) = match rest.split_once('?') {
        Some((a, b)) => (a, b),
        None => (rest, ""),
    };
    let authority = authority.trim_end_matches('/');
    if authority.is_empty() {
        return Err("Shadowsocks: пустая ссылка".to_string());
    }
    // userinfo@host:port  ИЛИ  base64(method:password@host:port)
    let (userinfo_raw, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h.to_string()),
        None => (None, authority.to_string()),
    };
    let (method, password, host, port) = if let Some(u) = userinfo_raw {
        let mut decoded = pct(u);
        if !decoded.contains(':') {
            if let Some(d) = decode_b64_text(&decoded) {
                if d.contains(':') {
                    decoded = d;
                }
            }
        }
        let (method, password) = decoded
            .split_once(':')
            .ok_or_else(|| "Shadowsocks: не удалось разобрать метод и пароль".to_string())?;
        let (host, port) = parse_host_port(&hostport, 8388)?;
        (method.to_string(), password.to_string(), host, port)
    } else {
        let decoded = decode_b64_text(authority)
            .ok_or_else(|| "Shadowsocks: не удалось декодировать base64".to_string())?;
        let (creds, hostport2) = decoded.rsplit_once('@').ok_or_else(|| {
            "Shadowsocks: в данных нет адреса сервера (ожидается method:password@host:port)"
                .to_string()
        })?;
        let (method, password) = creds
            .split_once(':')
            .ok_or_else(|| "Shadowsocks: не удалось разобрать метод и пароль".to_string())?;
        let (host, port) = parse_host_port(hostport2, 8388)?;
        (method.to_string(), password.to_string(), host, port)
    };
    if method.trim().is_empty() || password.is_empty() {
        return Err("Shadowsocks: не указан метод шифрования или пароль".to_string());
    }
    let q = parse_query(query);
    let mut plugin: Option<String> = None;
    let mut plugin_opts: Option<String> = None;
    if let Some(p) = qget(&q, &["plugin"]) {
        let mut parts = p.split(';');
        let name = parts.next().unwrap_or("").trim().to_string();
        let opts = parts.collect::<Vec<_>>().join(";");
        if !name.is_empty() {
            plugin = Some(name);
            if !opts.is_empty() {
                plugin_opts = Some(opts);
            }
        }
    }
    let config = NodeConfig::Shadowsocks(ShadowsocksConfig {
        method,
        password,
        plugin,
        plugin_opts,
        udp_over_tcp: qbool(&q, &["uot", "udp-over-tcp"]),
    });
    let name = clean_name(Some(pct(fragment)))
        .unwrap_or_else(|| default_name("Shadowsocks", &host, port));
    Ok(ParsedProfile {
        name,
        server: host,
        port,
        config,
    })
}

// ---------------------------------------------------------------------------
// Hysteria2 / Hysteria / TUIC
// ---------------------------------------------------------------------------

fn auth_from_parts(parts: &LinkParts<'_>, q: &[(String, String)]) -> String {
    if !parts.userinfo.is_empty() {
        let u = pct(parts.userinfo);
        // userinfo формата user:pass — сохраняем оба (для tuic/hysteria2 встречается редко)
        return u;
    }
    qget(q, &["auth", "auth_str", "password"]).unwrap_or_default()
}

fn parse_hysteria2(parts: &LinkParts<'_>) -> Result<ParsedProfile, String> {
    let (server, port) = parse_host_port(parts.hostport, 443)?;
    let q = parse_query(parts.query);
    let password = auth_from_parts(parts, &q);
    if password.is_empty() {
        return Err("Hysteria2: не указан пароль (auth)".to_string());
    }
    let alpn = qalpn(&q);
    let config = Hysteria2Config {
        password,
        obfs: qget(&q, &["obfs"]),
        obfs_password: qget(&q, &["obfs-password", "obfs_password", "obfspassword"]),
        sni: qget(&q, &["sni", "peer"]),
        insecure: qbool(&q, &["insecure", "allowinsecure", "allow_insecure", "skip-cert-verify"]),
        alpn,
        fingerprint: qget(&q, &["fp", "fingerprint"]),
        up_mbps: qget(&q, &["up", "upmbps"]).and_then(|v| v.parse().ok()),
        down_mbps: qget(&q, &["down", "downmbps"]).and_then(|v| v.parse().ok()),
    };
    let name = clean_name(Some(pct(parts.fragment)))
        .unwrap_or_else(|| default_name("Hysteria2", &server, port));
    Ok(ParsedProfile {
        name,
        server,
        port,
        config: NodeConfig::Hysteria2(config),
    })
}

fn parse_hysteria(parts: &LinkParts<'_>) -> Result<ParsedProfile, String> {
    let (server, port) = parse_host_port(parts.hostport, 443)?;
    let q = parse_query(parts.query);
    let auth_str = if !parts.userinfo.is_empty() {
        pct(parts.userinfo)
    } else {
        qget(&q, &["auth", "auth_str", "auth-str"]).unwrap_or_default()
    };
    let alpn = qalpn(&q);
    let config = HysteriaConfig {
        auth_str,
        protocol: qget(&q, &["protocol"]),
        obfs: qget(&q, &["obfs"]),
        alpn,
        sni: qget(&q, &["peer", "sni"]),
        insecure: qbool(&q, &["insecure", "allowinsecure", "allow_insecure", "skip-cert-verify"]),
        up_mbps: qget(&q, &["upmbps", "up"]).and_then(|v| v.parse().ok()),
        down_mbps: qget(&q, &["downmbps", "down"]).and_then(|v| v.parse().ok()),
    };
    let name = clean_name(Some(pct(parts.fragment)))
        .unwrap_or_else(|| default_name("Hysteria", &server, port));
    Ok(ParsedProfile {
        name,
        server,
        port,
        config: NodeConfig::Hysteria(config),
    })
}

fn parse_tuic(parts: &LinkParts<'_>) -> Result<ParsedProfile, String> {
    let (server, port) = parse_host_port(parts.hostport, 443)?;
    let q = parse_query(parts.query);
    let userinfo = pct(parts.userinfo);
    // Формат uuid:password; uuid может быть пустым, если всё в query.
    let (uuid, password) = match userinfo.split_once(':') {
        Some((u, p)) => (u.to_string(), p.to_string()),
        None => (
            qget(&q, &["uuid"]).unwrap_or(userinfo),
            qget(&q, &["password"]).unwrap_or_default(),
        ),
    };
    if uuid.is_empty() || password.is_empty() {
        return Err("TUIC: не указаны uuid и password".to_string());
    }
    let config = TuicConfig {
        uuid,
        password,
        congestion_control: qget(&q, &["congestion_control", "congestion-controller", "congestion_controller"]),
        udp_relay_mode: qget(&q, &["udp_relay_mode", "udp-relay-mode"]),
        sni: qget(&q, &["sni", "peer"]),
        alpn: qalpn(&q),
        insecure: qbool(&q, &["allow_insecure", "insecure", "allowinsecure", "skip-cert-verify"]),
        zero_rtt: qbool(&q, &["zero_rtt", "zero-rtt", "reduce_rtt", "enable_zero_rtt"]),
        disable_sni: qbool(&q, &["disable_sni", "disable-sni"]),
    };
    let name = clean_name(Some(pct(parts.fragment)))
        .unwrap_or_else(|| default_name("TUIC", &server, port));
    Ok(ParsedProfile {
        name,
        server,
        port,
        config: NodeConfig::Tuic(config),
    })
}

// ---------------------------------------------------------------------------
// WireGuard
// ---------------------------------------------------------------------------

fn parse_wireguard(parts: &LinkParts<'_>) -> Result<ParsedProfile, String> {
    // Ключи WireGuard — base64; в userinfo может быть private key, в query — публичный ключ и параметры.
    let (server, port) = parse_host_port(parts.hostport, 51820)?;
    let q = parse_query(parts.query);
    let private_key = match qget(&q, &["privatekey", "private_key", "secretkey", "secret_key"]) {
        Some(k) => k,
        None => pct(parts.userinfo),
    };
    if private_key.trim().is_empty() {
        return Err("WireGuard: не указан приватный ключ".to_string());
    }
    let public_key = qget(
        &q,
        &["publickey", "public_key", "peer_public_key", "peerpublickey", "public-key"],
    )
    .ok_or_else(|| "WireGuard: не указан публичный ключ сервера (publickey)".to_string())?;
    let address: Vec<String> = qget(&q, &["address", "ip", "local_address", "localaddress"])
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let (address, mtu, reserved) = (
        if address.is_empty() {
            vec!["172.16.0.2/32".to_string()]
        } else {
            address
        },
        qget(&q, &["mtu"]).and_then(|v| v.parse::<u32>().ok()),
        qget(&q, &["reserved"])
            .map(|v| {
                v.split(',')
                    .filter_map(|s| s.trim().parse::<u8>().ok())
                    .collect::<Vec<u8>>()
            })
            .filter(|v| !v.is_empty()),
    );
    let config = WireguardConfig {
        private_key,
        public_key,
        preshared_key: qget(&q, &["presharedkey", "preshared_key", "pre_shared_key", "psk"]),
        address,
        mtu,
        reserved,
        persistent_keepalive: qget(&q, &["persistentkeepalive", "persistent_keepalive", "keepalive"])
            .and_then(|v| v.parse::<u64>().ok()),
    };
    let name = clean_name(Some(pct(parts.fragment)))
        .unwrap_or_else(|| default_name("WireGuard", &server, port));
    Ok(ParsedProfile {
        name,
        server,
        port,
        config: NodeConfig::Wireguard(config),
    })
}

// ---------------------------------------------------------------------------
// SOCKS / HTTP / AnyTLS / SSH / ShadowTLS
// ---------------------------------------------------------------------------

/// userinfo → (username, password). Поддерживает base64(user:pass) и percent-encoding.
fn split_user_pass(userinfo: &str) -> (Option<String>, Option<String>) {
    if userinfo.is_empty() {
        return (None, None);
    }
    let mut s = pct(userinfo);
    if !s.contains(':') {
        if let Some(d) = decode_b64_text(&s) {
            if d.contains(':') && d.chars().all(|c| !c.is_control()) {
                s = d;
            }
        }
    }
    match s.split_once(':') {
        Some((u, p)) => (
            if u.is_empty() { None } else { Some(u.to_string()) },
            if p.is_empty() { None } else { Some(p.to_string()) },
        ),
        None => (Some(s), None),
    }
}

fn parse_socks_link(parts: &LinkParts<'_>) -> Result<ParsedProfile, String> {
    let (server, port) = parse_host_port(parts.hostport, 1080)?;
    let (username, password) = split_user_pass(parts.userinfo);
    let version = match parts.scheme.as_str() {
        "socks4" => "4".to_string(),
        _ => "5".to_string(),
    };
    let config = NodeConfig::Socks(SocksConfig {
        username,
        password,
        version: Some(version),
    });
    let name = clean_name(Some(pct(parts.fragment)))
        .unwrap_or_else(|| default_name("SOCKS", &server, port));
    Ok(ParsedProfile {
        name,
        server,
        port,
        config,
    })
}

fn parse_http_link(parts: &LinkParts<'_>) -> Result<ParsedProfile, String> {
    let (server, port) = parse_host_port(
        parts.hostport,
        if parts.scheme == "https" { 443 } else { 80 },
    )?;
    let (username, password) = split_user_pass(parts.userinfo);
    let config = NodeConfig::Http(HttpProxyConfig {
        username,
        password,
        tls: parts.scheme == "https",
    });
    let name = clean_name(Some(pct(parts.fragment)))
        .unwrap_or_else(|| default_name("HTTP", &server, port));
    Ok(ParsedProfile {
        name,
        server,
        port,
        config,
    })
}

fn parse_anytls(parts: &LinkParts<'_>) -> Result<ParsedProfile, String> {
    let (server, port) = parse_host_port(parts.hostport, 443)?;
    let q = parse_query(parts.query);
    let password = if !parts.userinfo.is_empty() {
        pct(parts.userinfo)
    } else {
        qget(&q, &["password", "auth"]).unwrap_or_default()
    };
    if password.is_empty() {
        return Err("AnyTLS: не указан пароль".to_string());
    }
    let config = AnyTlsConfig {
        password,
        sni: qget(&q, &["sni", "peer"]),
        insecure: qbool(&q, &["insecure", "allowinsecure", "allow_insecure", "skip-cert-verify"]),
        alpn: qalpn(&q),
        fingerprint: qget(&q, &["fp", "fingerprint"]),
    };
    let name = clean_name(Some(pct(parts.fragment)))
        .unwrap_or_else(|| default_name("AnyTLS", &server, port));
    Ok(ParsedProfile {
        name,
        server,
        port,
        config: NodeConfig::Anytls(config),
    })
}

fn parse_ssh(parts: &LinkParts<'_>) -> Result<ParsedProfile, String> {
    let (server, port) = parse_host_port(parts.hostport, 22)?;
    let q = parse_query(parts.query);
    let (username, password) = split_user_pass(parts.userinfo);
    let user = username
        .or_else(|| qget(&q, &["user", "username"]))
        .unwrap_or_default();
    if user.is_empty() {
        return Err("SSH: не указан пользователь".to_string());
    }
    let private_key = qget(&q, &["privatekey", "private_key", "key"]).map(|k| {
        // Ключ часто передают в base64 без PEM-заголовков.
        if !k.contains("BEGIN") {
            decode_b64_text(&k).filter(|d| d.contains("BEGIN")).unwrap_or(k)
        } else {
            k
        }
    });
    let config = SshConfig {
        user,
        password,
        private_key,
        private_key_passphrase: qget(&q, &["privatekeypassphrase", "private_key_passphrase", "passphrase"]),
    };
    let name = clean_name(Some(pct(parts.fragment)))
        .unwrap_or_else(|| default_name("SSH", &server, port));
    Ok(ParsedProfile {
        name,
        server,
        port,
        config: NodeConfig::Ssh(config),
    })
}

fn parse_shadowtls(parts: &LinkParts<'_>) -> Result<ParsedProfile, String> {
    let (server, port) = parse_host_port(parts.hostport, 443)?;
    let q = parse_query(parts.query);
    let password = if !parts.userinfo.is_empty() {
        pct(parts.userinfo)
    } else {
        qget(&q, &["password"]).unwrap_or_default()
    };
    let version = qget(&q, &["version"])
        .and_then(|v| v.parse::<u8>().ok())
        .filter(|v| (1..=3).contains(v))
        .unwrap_or(3);
    if version == 3 && password.is_empty() {
        return Err("ShadowTLS: для версии 3 не указан пароль".to_string());
    }
    let config = ShadowTlsConfig {
        password,
        version,
        sni: qget(&q, &["sni", "peer"]),
        alpn: qalpn(&q),
        insecure: qbool(&q, &["insecure", "allowinsecure", "allow_insecure", "skip-cert-verify"]),
        fingerprint: qget(&q, &["fp", "fingerprint"]),
    };
    let name = clean_name(Some(pct(parts.fragment)))
        .unwrap_or_else(|| default_name("ShadowTLS", &server, port));
    Ok(ParsedProfile {
        name,
        server,
        port,
        config: NodeConfig::Shadowtls(config),
    })
}

// ---------------------------------------------------------------------------
// Единая точка входа для строки-ссылки
// ---------------------------------------------------------------------------

pub fn parse_share_link(raw: &str) -> Result<ParsedProfile, String> {
    let line = raw.trim().trim_matches('"').trim();
    if line.is_empty() {
        return Err("пустая строка".to_string());
    }
    let scheme = line
        .split_once("://")
        .map(|(s, _)| s.to_ascii_lowercase())
        .unwrap_or_default();
    match scheme.as_str() {
        "vless" => parse_vless_line(line),
        "vmess" => parse_vmess_link(line),
        "trojan" => {
            let parts = split_link(line).ok_or_else(|| "Trojan: некорректная ссылка".to_string())?;
            parse_trojan(&parts)
        }
        "ss" => parse_ss(line),
        "hysteria2" | "hy2" => {
            let parts = split_link(line)
                .ok_or_else(|| "Hysteria2: некорректная ссылка".to_string())?;
            parse_hysteria2(&parts)
        }
        "hysteria" | "hy" => {
            let parts = split_link(line)
                .ok_or_else(|| "Hysteria: некорректная ссылка".to_string())?;
            parse_hysteria(&parts)
        }
        "tuic" => {
            let parts = split_link(line).ok_or_else(|| "TUIC: некорректная ссылка".to_string())?;
            parse_tuic(&parts)
        }
        "wireguard" | "wg" => {
            let parts = split_link(line)
                .ok_or_else(|| "WireGuard: некорректная ссылка".to_string())?;
            parse_wireguard(&parts)
        }
        "socks" | "socks5" | "socks4" => {
            let parts = split_link(line).ok_or_else(|| "SOCKS: некорректная ссылка".to_string())?;
            parse_socks_link(&parts)
        }
        "http" | "https" => {
            let parts = split_link(line).ok_or_else(|| "HTTP: некорректная ссылка".to_string())?;
            parse_http_link(&parts)
        }
        "anytls" => {
            let parts = split_link(line).ok_or_else(|| "AnyTLS: некорректная ссылка".to_string())?;
            parse_anytls(&parts)
        }
        "ssh" => {
            let parts = split_link(line).ok_or_else(|| "SSH: некорректная ссылка".to_string())?;
            parse_ssh(&parts)
        }
        "shadowtls" => {
            let parts =
                split_link(line).ok_or_else(|| "ShadowTLS: некорректная ссылка".to_string())?;
            parse_shadowtls(&parts)
        }
        "" => Err("не распознана ссылка (ожидается protocol://...)".to_string()),
        other => Err(format!("схема «{other}» не поддерживается")),
    }
}

// ---------------------------------------------------------------------------
// sing-box JSON → NodeConfig
// ---------------------------------------------------------------------------

fn tls_from_singbox(v: Option<&Value>) -> TlsCfg {
    let Some(o) = v else {
        return TlsCfg::default();
    };
    if !o.is_object() {
        return TlsCfg::default();
    }
    let enabled = value_bool_any(o, &["enabled"]).unwrap_or(true);
    let alpn = value_string_list(o.get("alpn"));
    let utls = o.get("utls");
    let reality = o.get("reality");
    TlsCfg {
        enabled,
        sni: value_str_any(o, &["server_name"]),
        alpn,
        fingerprint: utls.and_then(|u| {
            if value_bool_any(u, &["enabled"]).unwrap_or(true) {
                value_str_any(u, &["fingerprint"])
            } else {
                None
            }
        }),
        insecure: value_bool_any(o, &["insecure"]).unwrap_or(false),
        reality_enabled: reality
            .and_then(|r| value_bool_any(r, &["enabled"]))
            .unwrap_or(false),
        reality_public_key: reality.and_then(|r| value_str_any(r, &["public_key"])),
        reality_short_id: reality.and_then(|r| value_str_any(r, &["short_id"])),
        reality_spider_x: None,
    }
}

fn transport_from_singbox(v: Option<&Value>) -> TransportCfg {
    let Some(o) = v else {
        return TransportCfg::default();
    };
    if !o.is_object() {
        return TransportCfg::default();
    }
    let t = value_str_any(o, &["type"])
        .unwrap_or_default()
        .to_ascii_lowercase();
    let kind = match t.as_str() {
        "ws" => TransportKind::Ws,
        "grpc" => TransportKind::Grpc,
        "http" => TransportKind::Http,
        "httpupgrade" => TransportKind::HttpUpgrade,
        "quic" => TransportKind::Quic,
        "xhttp" => TransportKind::Xhttp,
        _ => TransportKind::Tcp,
    };
    let headers = o.get("headers");
    let host = value_str_any(o, &["host"]).or_else(|| {
        headers.and_then(|h| {
            value_str_any(h, &["Host", "host"]).or_else(|| h.as_array().and_then(|_| None))
        })
    });
    TransportCfg {
        kind,
        path: value_str_any(o, &["path"]),
        host,
        service_name: value_str_any(o, &["service_name"]),
        grpc_mode: None,
        header_type: None,
        mode: value_str_any(o, &["mode"]),
        extra: o.get("extra").cloned(),
        seed: None,
        quic_security: None,
        quic_key: None,
    }
}

/// Возвращает Ok(None) для служебных outbound'ов (direct/block/selector/urltest/dns).
fn parse_singbox_outbound(v: &Value) -> Result<Option<ParsedProfile>, String> {
    let t = value_str_any(v, &["type"])
        .ok_or_else(|| "не указан тип outbound".to_string())?
        .to_ascii_lowercase();
    let tag = value_str_any(v, &["tag", "name"]);
    match t.as_str() {
        "direct" | "block" | "dns" | "selector" | "urltest" | "bridge" | "tor" => {
            return Ok(None);
        }
        _ => {}
    }
    let server = value_str_any(v, &["server"]);
    let port_u = value_u64_any(v, &["server_port"]);
    let mut server = server.unwrap_or_default();
    let mut port = port_u.unwrap_or(0) as u16;

    let make = |name_fallback: &str,
                server: String,
                port: u16,
                config: NodeConfig|
     -> Result<Option<ParsedProfile>, String> {
        if server.trim().is_empty() {
            return Err(format!("{name_fallback}: не указан адрес сервера"));
        }
        if port == 0 {
            return Err(format!("{name_fallback}: не указан порт сервера"));
        }
        let name = clean_name(tag.clone())
            .unwrap_or_else(|| format!("{name_fallback} {server}:{port}"));
        Ok(Some(ParsedProfile {
            name,
            server,
            port,
            config,
        }))
    };

    match t.as_str() {
        "vless" => {
            let uuid = value_str_any(v, &["uuid"]).unwrap_or_default();
            if uuid.is_empty() {
                return Err("sing-box VLESS: не указан uuid".to_string());
            }
            let config = VlessConfig {
                uuid,
                flow: value_str_any(v, &["flow"]),
                encryption: None,
                tls: tls_from_singbox(v.get("tls")),
                transport: transport_from_singbox(v.get("transport")),
            };
            make("VLESS", server, port, NodeConfig::Vless(config))
        }
        "vmess" => {
            let uuid = value_str_any(v, &["uuid"]).unwrap_or_default();
            if uuid.is_empty() {
                return Err("sing-box VMess: не указан uuid".to_string());
            }
            let config = VmessConfig {
                uuid,
                alter_id: value_u64_any(v, &["alter_id"]).unwrap_or(0) as u32,
                security: value_str_any(v, &["security"]),
                tls: tls_from_singbox(v.get("tls")),
                transport: transport_from_singbox(v.get("transport")),
            };
            make("VMess", server, port, NodeConfig::Vmess(config))
        }
        "trojan" => {
            let password = value_str_any(v, &["password"]).unwrap_or_default();
            let config = TrojanConfig {
                password,
                tls: tls_from_singbox(v.get("tls")),
                transport: transport_from_singbox(v.get("transport")),
            };
            make("Trojan", server, port, NodeConfig::Trojan(config))
        }
        "shadowsocks" => {
            let method = value_str_any(v, &["method"]).unwrap_or_default();
            let password = value_str_any(v, &["password"]).unwrap_or_default();
            let config = ShadowsocksConfig {
                method,
                password,
                plugin: value_str_any(v, &["plugin"]),
                plugin_opts: value_str_any(v, &["plugin_opts"]),
                udp_over_tcp: value_bool_any(v, &["udp_over_tcp"]).unwrap_or(false),
            };
            make("Shadowsocks", server, port, NodeConfig::Shadowsocks(config))
        }
        "hysteria2" => {
            let obfs_obj = v.get("obfs");
            let (obfs, obfs_password) = match obfs_obj {
                Some(Value::String(s)) if !s.is_empty() => (Some(s.clone()), None),
                Some(Value::Object(o)) => (
                    value_str_any(&Value::Object(o.clone()), &["type"]),
                    value_str_any(&Value::Object(o.clone()), &["password"]),
                ),
                _ => (None, None),
            };
            let tls = tls_from_singbox(v.get("tls"));
            let config = Hysteria2Config {
                password: value_str_any(v, &["password"]).unwrap_or_default(),
                obfs,
                obfs_password,
                sni: tls.sni.clone(),
                insecure: tls.insecure,
                alpn: tls.alpn.clone(),
                fingerprint: tls.fingerprint.clone(),
                up_mbps: value_u64_any(v, &["up_mbps"]),
                down_mbps: value_u64_any(v, &["down_mbps"]),
            };
            make("Hysteria2", server, port, NodeConfig::Hysteria2(config))
        }
        "hysteria" => {
            let tls = tls_from_singbox(v.get("tls"));
            let config = HysteriaConfig {
                auth_str: value_str_any(v, &["auth_str"]).unwrap_or_default(),
                protocol: value_str_any(v, &["network"]),
                obfs: value_str_any(v, &["obfs"]),
                alpn: tls.alpn.clone(),
                sni: tls.sni.clone(),
                insecure: tls.insecure,
                up_mbps: value_u64_any(v, &["up_mbps"]),
                down_mbps: value_u64_any(v, &["down_mbps"]),
            };
            make("Hysteria", server, port, NodeConfig::Hysteria(config))
        }
        "tuic" => {
            let tls = tls_from_singbox(v.get("tls"));
            let config = TuicConfig {
                uuid: value_str_any(v, &["uuid"]).unwrap_or_default(),
                password: value_str_any(v, &["password"]).unwrap_or_default(),
                congestion_control: value_str_any(v, &["congestion_control"]),
                udp_relay_mode: value_str_any(v, &["udp_relay_mode"]),
                sni: tls.sni.clone(),
                alpn: tls.alpn.clone(),
                insecure: tls.insecure,
                zero_rtt: value_bool_any(v, &["zero_rtt_handshake"]).unwrap_or(false),
                disable_sni: tls.sni.is_none(),
            };
            make("TUIC", server, port, NodeConfig::Tuic(config))
        }
        "socks" => {
            let config = SocksConfig {
                username: value_str_any(v, &["username"]),
                password: value_str_any(v, &["password"]),
                version: value_str_any(v, &["version"]).or_else(|| Some("5".to_string())),
            };
            make("SOCKS", server, port, NodeConfig::Socks(config))
        }
        "http" => {
            let tls = tls_from_singbox(v.get("tls"));
            let config = HttpProxyConfig {
                username: value_str_any(v, &["username"]),
                password: value_str_any(v, &["password"]),
                tls: tls.enabled,
            };
            make("HTTP", server, port, NodeConfig::Http(config))
        }
        "anytls" => {
            let tls = tls_from_singbox(v.get("tls"));
            let config = AnyTlsConfig {
                password: value_str_any(v, &["password"]).unwrap_or_default(),
                sni: tls.sni.clone(),
                insecure: tls.insecure,
                alpn: tls.alpn.clone(),
                fingerprint: tls.fingerprint.clone(),
            };
            make("AnyTLS", server, port, NodeConfig::Anytls(config))
        }
        "ssh" => {
            let config = SshConfig {
                user: value_str_any(v, &["user"]).unwrap_or_default(),
                password: value_str_any(v, &["password"]),
                private_key: match v.get("private_key") {
                    Some(Value::String(s)) => Some(s.clone()),
                    Some(Value::Array(a)) => Some(
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .collect::<Vec<_>>()
                            .join("\n"),
                    ),
                    _ => None,
                },
                private_key_passphrase: value_str_any(v, &["private_key_passphrase"]),
            };
            make("SSH", server, port, NodeConfig::Ssh(config))
        }
        "shadowtls" => {
            let tls = tls_from_singbox(v.get("tls"));
            let config = ShadowTlsConfig {
                password: value_str_any(v, &["password"]).unwrap_or_default(),
                version: value_u64_any(v, &["version"]).unwrap_or(3) as u8,
                sni: tls.sni.clone(),
                alpn: tls.alpn.clone(),
                insecure: tls.insecure,
                fingerprint: tls.fingerprint.clone(),
            };
            make("ShadowTLS", server, port, NodeConfig::Shadowtls(config))
        }
        "wireguard" => {
            // Современный endpoint: peers[...]; legacy outbound: server/server_port/peer_public_key.
            let peers = v.get("peers").and_then(|p| p.as_array());
            let (p_server, p_port) = if let Some(peer) = peers.and_then(|p| p.first()) {
                (
                    value_str_any(peer, &["address"]),
                    value_u64_any(peer, &["port"]),
                )
            } else {
                (None, None)
            };
            if server.is_empty() {
                if let Some(s) = p_server {
                    server = s;
                }
            }
            if port == 0 {
                if let Some(p) = p_port {
                    port = p as u16;
                }
            }
            let peer = peers.and_then(|p| p.first());
            let public_key = peer
                .and_then(|p| value_str_any(p, &["public_key"]))
                .or_else(|| value_str_any(v, &["peer_public_key", "public_key"]))
                .unwrap_or_default();
            let preshared_key = peer
                .and_then(|p| value_str_any(p, &["pre_shared_key"]))
                .or_else(|| value_str_any(v, &["pre_shared_key", "preshared_key"]));
            let address = {
                let mut a = Vec::new();
                if let Some(x) = v.get("address") {
                    a.extend(value_string_list(Some(x)));
                }
                if a.is_empty() {
                    if let Some(x) = v.get("local_address") {
                        a.extend(value_string_list(Some(x)));
                    }
                }
                if a.is_empty() {
                    a.push("172.16.0.2/32".to_string());
                }
                a
            };
            let reserved = peer
                .and_then(|p| p.get("reserved"))
                .or_else(|| v.get("reserved"))
                .and_then(|r| match r {
                    Value::Array(a) => Some(
                        a.iter()
                            .filter_map(|x| x.as_u64().map(|n| n as u8))
                            .collect::<Vec<u8>>(),
                    ),
                    Value::String(s) => Some(
                        s.split(',')
                            .filter_map(|x| x.trim().parse::<u8>().ok())
                            .collect::<Vec<u8>>(),
                    ),
                    _ => None,
                });
            let config = WireguardConfig {
                private_key: value_str_any(v, &["private_key"]).unwrap_or_default(),
                public_key,
                preshared_key,
                address,
                mtu: value_u64_any(v, &["mtu"]).map(|m| m as u32),
                reserved,
                persistent_keepalive: peer
                    .and_then(|p| value_u64_any(p, &["persistent_keepalive_interval", "persistent_keepalive"]))
                    .or_else(|| value_u64_any(v, &["persistent_keepalive_interval", "persistent_keepalive"])),
            };
            make("WireGuard", server, port, NodeConfig::Wireguard(config))
        }
        other => Err(format!("тип outbound «{other}» не поддерживается")),
    }
}

// ---------------------------------------------------------------------------
// v2rayN JSON → NodeConfig
// ---------------------------------------------------------------------------

fn pick_obj_any(v: &Value, keys: &[&str]) -> Option<Value> {
    for k in keys {
        if let Some(x) = v.get(*k) {
            if x.is_object() {
                return Some(x.clone());
            }
        }
    }
    None
}

fn stream_part<'a>(ss: &'a Value, camel: &str, snake: &str) -> Option<&'a Value> {
    ss.get(camel).or_else(|| ss.get(snake))
}

fn transport_from_v2ray_stream(ss: &Value) -> Result<(TlsCfg, TransportCfg), String> {
    let network = value_str_any(ss, &["network"]).unwrap_or_else(|| "tcp".to_string());
    let kind = transport_kind(&network)?;
    let security = value_str_any(ss, &["security"]).unwrap_or_else(|| "none".to_string());
    let sec = security.to_ascii_lowercase();
    let tls_obj = stream_part(ss, "tlsSettings", "tls_settings")
        .cloned()
        .unwrap_or(Value::Null);
    let reality_obj = stream_part(ss, "realitySettings", "reality_settings")
        .cloned()
        .unwrap_or(Value::Null);
    let utls_fp = value_str_any(&tls_obj, &["fingerprint", "fingerprints"]);
    let reality_enabled = sec == "reality";
    let tls = TlsCfg {
        enabled: sec == "tls" || sec == "reality" || sec == "xtls",
        sni: value_str_any(&tls_obj, &["serverName", "server_name"])
            .or_else(|| value_str_any(&reality_obj, &["serverName", "server_name"])),
        alpn: value_string_list(tls_obj.get("alpn")),
        fingerprint: utls_fp
            .or_else(|| value_str_any(&reality_obj, &["fingerprint"])),
        insecure: value_bool_any(&tls_obj, &["allowInsecure", "allow_insecure"]).unwrap_or(false),
        reality_enabled,
        reality_public_key: if reality_enabled {
            value_str_any(&reality_obj, &["publicKey", "public_key"])
        } else {
            None
        },
        reality_short_id: if reality_enabled {
            value_str_any(&reality_obj, &["shortId", "short_id"])
        } else {
            None
        },
        reality_spider_x: if reality_enabled {
            value_str_any(&reality_obj, &["spiderX", "spider_x"])
        } else {
            None
        },
    };
    if reality_enabled && tls.reality_public_key.is_none() {
        return Err("Reality: не указан publicKey".to_string());
    }
    let mut transport = TransportCfg {
        kind,
        ..Default::default()
    };
    match kind {
        TransportKind::Ws => {
            let o = stream_part(ss, "wsSettings", "ws_settings");
            if let Some(o) = o {
                transport.path = value_str_any(o, &["path"]);
                let hdr = o.get("headers");
                transport.host = hdr
                    .and_then(|h| first_string(h.get("Host")).or_else(|| first_string(h.get("host"))))
                    .or_else(|| value_str_any(o, &["host"]));
            }
        }
        TransportKind::Grpc => {
            let o = stream_part(ss, "grpcSettings", "grpc_settings");
            if let Some(o) = o {
                transport.service_name = value_str_any(o, &["serviceName", "service_name"]).or_else(|| value_str_any(o, &["path"]));
                transport.grpc_mode = if value_bool_any(o, &["multiMode", "multi_mode"]).unwrap_or(false) {
                    Some("multi".to_string())
                } else {
                    None
                };
            }
        }
        TransportKind::Http => {
            let o = stream_part(ss, "httpSettings", "http_settings")
                .or_else(|| ss.get("httpSettings"));
            if let Some(o) = o {
                transport.path = value_str_any(o, &["path"]).or_else(|| first_string(o.get("path")));
                transport.host = first_string(o.get("host"))
                    .or_else(|| value_str_any(o, &["host"]))
                    .or_else(|| o.get("headers").and_then(|h| first_string(h.get("Host"))));
            }
        }
        TransportKind::HttpUpgrade => {
            let o = stream_part(ss, "httpupgradeSettings", "httpupgrade_settings");
            if let Some(o) = o {
                transport.path = value_str_any(o, &["path"]);
                transport.host = value_str_any(o, &["host"])
                    .or_else(|| o.get("headers").and_then(|h| first_string(h.get("Host"))));
            }
        }
        TransportKind::Xhttp => {
            let o = stream_part(ss, "xhttpSettings", "xhttp_settings");
            if let Some(o) = o {
                transport.path = value_str_any(o, &["path"]);
                transport.host = value_str_any(o, &["host"]);
                transport.mode = value_str_any(o, &["mode"]);
                transport.extra = o.get("extra").filter(|e| e.is_object()).cloned();
            }
        }
        TransportKind::Kcp => {
            let o = stream_part(ss, "kcpSettings", "kcp_settings");
            if let Some(o) = o {
                transport.seed = value_str_any(o, &["seed"]);
                transport.header_type = o
                    .get("header")
                    .and_then(|h| value_str_any(h, &["type"]));
            }
        }
        TransportKind::Quic => {
            let o = stream_part(ss, "quicSettings", "quic_settings");
            if let Some(o) = o {
                transport.quic_security = value_str_any(o, &["security"]);
                transport.quic_key = value_str_any(o, &["key"]);
                transport.header_type = o
                    .get("header")
                    .and_then(|h| value_str_any(h, &["type"]));
            }
        }
        TransportKind::Tcp => {
            let o = stream_part(ss, "tcpSettings", "tcp_settings");
            if let Some(o) = o {
                if let Some(header) = o.get("header") {
                    let ty = value_str_any(header, &["type"]).unwrap_or_default();
                    if ty.eq_ignore_ascii_case("http") {
                        transport.header_type = Some("http".to_string());
                        if let Some(req) = header.get("request") {
                            transport.path = first_string(req.get("path"))
                                .or_else(|| req.get("path").and_then(|p| p.as_array().and_then(|a| a.first()).and_then(|x| x.as_str()).map(String::from)));
                            transport.host = req
                                .get("headers")
                                .and_then(|h| first_string(h.get("Host")).or_else(|| first_string(h.get("host"))));
                        }
                    }
                }
            }
        }
    }
    Ok((tls, transport))
}

fn parse_v2rayn_outbound(v: &Value) -> Result<ParsedProfile, String> {
    let protocol = value_str_any(v, &["protocol"])
        .ok_or_else(|| "v2rayN: не указан protocol".to_string())?
        .to_ascii_lowercase();
    let settings = v.get("settings").cloned().unwrap_or(Value::Null);
    let stream = part_stream(v);
    let (tls, transport) = match stream {
        Some(s) => transport_from_v2ray_stream(&s)?,
        None => (TlsCfg::default(), TransportCfg::default()),
    };
    let remarks = value_str_any(v, &["remarks", "tag", "name"]);

    // Адрес/порт/данные лежат либо в vnext/servers[0], либо прямо в settings.
    let server_obj = settings
        .get("vnext")
        .and_then(|x| x.as_array())
        .and_then(|a| a.first())
        .or_else(|| {
            settings
                .get("servers")
                .and_then(|x| x.as_array())
                .and_then(|a| a.first())
        })
        .cloned()
        .unwrap_or_else(|| settings.clone());
    let user_obj = server_obj
        .get("users")
        .and_then(|x| x.as_array())
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or_else(|| settings.get("users").and_then(|x| x.as_array()).and_then(|a| a.first()).cloned().unwrap_or(server_obj.clone()));

    let server = value_str_any(&server_obj, &["address", "server"]);
    let port = value_u64_any(&server_obj, &["port"]).unwrap_or(0) as u16;
    let make = |serv: Option<String>, port: u16, config: NodeConfig, proto: &str| -> Result<ParsedProfile, String> {
        let server = serv.ok_or_else(|| format!("v2rayN {proto}: не указан адрес сервера"))?;
        if port == 0 {
            return Err(format!("v2rayN {proto}: не указан порт сервера"));
        }
        let name = clean_name(remarks.clone())
            .unwrap_or_else(|| format!("{proto} {server}:{port}"));
        Ok(ParsedProfile {
            name,
            server,
            port,
            config,
        })
    };

    match protocol.as_str() {
        "vless" => {
            let uuid = value_str_any(&user_obj, &["id", "uuid"]).unwrap_or_default();
            if uuid.is_empty() {
                return Err("v2rayN VLESS: не указан id".to_string());
            }
            let config = VlessConfig {
                uuid,
                flow: value_str_any(&user_obj, &["flow"]),
                encryption: value_str_any(&user_obj, &["encryption"]),
                tls,
                transport,
            };
            make(server, port, NodeConfig::Vless(config), "VLESS")
        }
        "vmess" => {
            let uuid = value_str_any(&user_obj, &["id", "uuid"]).unwrap_or_default();
            if uuid.is_empty() {
                return Err("v2rayN VMess: не указан id".to_string());
            }
            let config = VmessConfig {
                uuid,
                alter_id: value_u64_any(&user_obj, &["alterId", "alterid", "aid"]).unwrap_or(0) as u32,
                security: value_str_any(&user_obj, &["security", "scy"]),
                tls,
                transport,
            };
            make(server, port, NodeConfig::Vmess(config), "VMess")
        }
        "trojan" => {
            let password = value_str_any(&user_obj, &["password", "id"]).unwrap_or_default();
            if password.is_empty() {
                return Err("v2rayN Trojan: не указан password".to_string());
            }
            let config = TrojanConfig {
                password,
                tls,
                transport,
            };
            make(server, port, NodeConfig::Trojan(config), "Trojan")
        }
        "shadowsocks" => {
            let method = value_str_any(&user_obj, &["method", "cipher"]).unwrap_or_default();
            let password = value_str_any(&user_obj, &["password"]).unwrap_or_default();
            let config = ShadowsocksConfig {
                method,
                password,
                plugin: None,
                plugin_opts: None,
                udp_over_tcp: false,
            };
            make(server, port, NodeConfig::Shadowsocks(config), "Shadowsocks")
        }
        "socks" | "socks5" => {
            let config = SocksConfig {
                username: value_str_any(&user_obj, &["user", "username"]),
                password: value_str_any(&user_obj, &["pass", "password"]),
                version: Some("5".to_string()),
            };
            make(server, port, NodeConfig::Socks(config), "SOCKS")
        }
        "http" => {
            let config = HttpProxyConfig {
                username: value_str_any(&user_obj, &["user", "username"]),
                password: value_str_any(&user_obj, &["pass", "password"]),
                tls: tls.enabled,
            };
            make(server, port, NodeConfig::Http(config), "HTTP")
        }
        "wireguard" => {
            let private_key = value_str_any(&settings, &["secretKey", "privateKey", "private_key"]).unwrap_or_default();
            let mut address = Vec::new();
            if let Some(a) = settings.get("address") {
                address.extend(value_string_list(Some(a)));
            }
            if address.is_empty() {
                address.push("172.16.0.2/32".to_string());
            }
            let peers = settings.get("peers").and_then(|p| p.as_array());
            let peer = peers.and_then(|p| p.first());
            let (pw_server, pw_port) = if let Some(peer) = peer {
                if let Some(ep) = value_str_any(peer, &["endpoint"]) {
                    match parse_host_port(&ep, 51820) {
                        Ok((h, p)) => (Some(h), Some(p)),
                        Err(_) => (None, None),
                    }
                } else {
                    (
                        value_str_any(peer, &["address", "server"]),
                        value_u64_any(peer, &["port"]).map(|p| p as u16),
                    )
                }
            } else {
                (None, None)
            };
            let config = WireguardConfig {
                private_key,
                public_key: peer.and_then(|p| value_str_any(p, &["publicKey", "public_key"])).unwrap_or_default(),
                preshared_key: peer.and_then(|p| value_str_any(p, &["preSharedKey", "pre_shared_key", "presharedKey"])),
                address,
                mtu: value_u64_any(&settings, &["mtu"]).map(|m| m as u32),
                reserved: peer.and_then(|p| p.get("reserved")).and_then(|r| match r {
                    Value::Array(a) => Some(a.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect()),
                    Value::String(s) => Some(s.split(',').filter_map(|x| x.trim().parse().ok()).collect()),
                    _ => None,
                }),
                persistent_keepalive: peer.and_then(|p| value_u64_any(p, &["persistentKeepalive", "persistent_keepalive"])),
            };
            make(
                pw_server.or(server),
                pw_port.unwrap_or(port),
                NodeConfig::Wireguard(config),
                "WireGuard",
            )
        }
        other => Err(format!("v2rayN: протокол «{other}» не поддерживается")),
    }
}

fn part_stream(v: &Value) -> Option<Value> {
    v.get("streamSettings")
        .or_else(|| v.get("stream_settings"))
        .cloned()
        .filter(|x| x.is_object())
}

// ---------------------------------------------------------------------------
// Clash YAML / JSON proxies
// ---------------------------------------------------------------------------

fn clash_transport(p: &Value) -> Result<TransportCfg, String> {
    let network = value_str_any(p, &["network"]).unwrap_or_else(|| "tcp".to_string());
    let kind = transport_kind(&network)?;
    let mut transport = TransportCfg {
        kind,
        ..Default::default()
    };
    let opts = |key: &str| p.get(key).cloned().unwrap_or(Value::Null);
    match kind {
        TransportKind::Ws => {
            let o = opts("ws-opts");
            if o.is_object() {
                transport.path = value_str_any(&o, &["path"]);
                let headers = o.get("headers");
                transport.host = headers
                    .and_then(|h| first_string(h.get("Host")).or_else(|| first_string(h.get("host"))))
                    .or_else(|| value_str_any(&o, &["host"]));
            }
        }
        TransportKind::Grpc => {
            let o = opts("grpc-opts");
            if o.is_object() {
                transport.service_name = value_str_any(&o, &["grpc-service-name", "service-name", "service_name"]);
            }
        }
        TransportKind::Http => {
            let o = opts("h2-opts");
            let o = if o.is_object() { o } else { opts("http-opts") };
            if o.is_object() {
                transport.path = first_string(o.get("path"));
                transport.host = first_string(o.get("host")).or_else(|| {
                    o.get("headers")
                        .and_then(|h| first_string(h.get("Host")).or_else(|| first_string(h.get("host"))))
                });
            }
        }
        TransportKind::HttpUpgrade => {
            let o = opts("httpupgrade-opts");
            if o.is_object() {
                transport.path = value_str_any(&o, &["path"]);
                transport.host = value_str_any(&o, &["host"])
                    .or_else(|| o.get("headers").and_then(|h| first_string(h.get("Host"))));
            }
        }
        TransportKind::Xhttp => {
            let o = opts("xhttp-opts");
            if o.is_object() {
                transport.path = value_str_any(&o, &["path"]);
                transport.host = value_str_any(&o, &["host"]);
                transport.mode = value_str_any(&o, &["mode"]);
                transport.extra = o.get("extra").filter(|e| e.is_object()).cloned();
            }
        }
        TransportKind::Kcp => {
            let o = opts("kcp-opts");
            if o.is_object() {
                transport.seed = value_str_any(&o, &["seed"]);
                transport.header_type = o.get("header").and_then(|h| value_str_any(h, &["type"]));
            }
        }
        TransportKind::Quic => {
            let o = opts("quic-opts");
            if o.is_object() {
                transport.quic_security = value_str_any(&o, &["security"]);
                transport.quic_key = value_str_any(&o, &["key"]);
                transport.header_type = o.get("header").and_then(|h| value_str_any(h, &["type"]));
            }
        }
        TransportKind::Tcp => {}
    }
    Ok(transport)
}

fn clash_common_tls(p: &Value, default_enabled: bool) -> (TlsCfg, TransportCfg) {
    let transport = clash_transport(p).unwrap_or_default();
    let tls_flag = value_bool_any(p, &["tls"]);
    let enabled = tls_flag.unwrap_or(default_enabled);
    let reality = p.get("reality-opts").filter(|r| r.is_object());
    let tls = TlsCfg {
        enabled: enabled || reality.is_some(),
        sni: value_str_any(p, &["servername", "sni", "server-name"]),
        alpn: value_string_list(p.get("alpn")),
        fingerprint: value_str_any(p, &["client-fingerprint", "fingerprint"]),
        insecure: value_bool_any(p, &["skip-cert-verify"]).unwrap_or(false),
        reality_enabled: reality.is_some(),
        reality_public_key: reality.and_then(|r| value_str_any(r, &["public-key", "public_key"])),
        reality_short_id: reality.and_then(|r| value_str_any(r, &["short-id", "short_id"])),
        reality_spider_x: None,
    };
    (tls, transport)
}

fn clash_proxy(v: &Value) -> Result<ParsedProfile, String> {
    let ty = value_str_any(v, &["type"])
        .ok_or_else(|| "Clash: не указан type".to_string())?
        .to_ascii_lowercase();
    let name = value_str_any(v, &["name"]);
    let server = value_str_any(v, &["server"])
        .ok_or_else(|| format!("Clash {ty}: не указан server"))?;
    let port = value_u64_any(v, &["port"])
        .filter(|p| *p >= 1 && *p <= 65535)
        .ok_or_else(|| format!("Clash {ty}: не указан корректный port"))? as u16;
    let proto_disp = match ty.as_str() {
        "vless" => "VLESS",
        "vmess" => "VMess",
        "trojan" => "Trojan",
        "ss" => "Shadowsocks",
        "hysteria2" | "hy2" => "Hysteria2",
        "hysteria" => "Hysteria",
        "tuic" => "TUIC",
        "wireguard" => "WireGuard",
        "socks5" | "socks" => "SOCKS",
        "http" => "HTTP",
        "anytls" => "AnyTLS",
        "ssh" => "SSH",
        "shadowtls" => "ShadowTLS",
        _ => ty.as_str(),
    };
    let profile_name = clean_name(name).unwrap_or_else(|| format!("{proto_disp} {server}:{port}"));
    let build = |config: NodeConfig| ParsedProfile {
        name: profile_name.clone(),
        server: server.clone(),
        port,
        config,
    };
    match ty.as_str() {
        "vless" => {
            let uuid = value_str_any(v, &["uuid"]).unwrap_or_default();
            if uuid.is_empty() {
                return Err("Clash VLESS: не указан uuid".to_string());
            }
            let (tls, transport) = clash_common_tls(v, false);
            Ok(build(NodeConfig::Vless(VlessConfig {
                uuid,
                flow: value_str_any(v, &["flow"]),
                encryption: value_str_any(v, &["encryption"]),
                tls,
                transport,
            })))
        }
        "vmess" => {
            let uuid = value_str_any(v, &["uuid"]).unwrap_or_default();
            let (tls, transport) = clash_common_tls(v, false);
            Ok(build(NodeConfig::Vmess(VmessConfig {
                uuid,
                alter_id: value_u64_any(v, &["alterId", "alterid"]).unwrap_or(0) as u32,
                security: value_str_any(v, &["cipher", "security"]),
                tls,
                transport,
            })))
        }
        "trojan" => {
            let password = value_str_any(v, &["password"]).unwrap_or_default();
            if password.is_empty() {
                return Err("Clash Trojan: не указан password".to_string());
            }
            let (tls, transport) = clash_common_tls(v, true);
            Ok(build(NodeConfig::Trojan(TrojanConfig {
                password,
                tls,
                transport,
            })))
        }
        "ss" => {
            let method = value_str_any(v, &["cipher", "method"]).unwrap_or_default();
            let password = value_str_any(v, &["password"]).unwrap_or_default();
            let mut plugin = value_str_any(v, &["plugin"]);
            if plugin.as_deref() == Some("obfs") {
                plugin = Some("obfs-local".to_string());
            }
            let plugin_opts = match v.get("plugin-opts") {
                Some(Value::String(s)) => Some(s.clone()),
                Some(Value::Object(o)) => {
                    let mut parts: Vec<String> = Vec::new();
                    for (k, val) in o {
                        match val {
                            Value::Bool(true) => parts.push(k.clone()),
                            Value::Bool(false) => {}
                            Value::String(s) => parts.push(format!("{k}={s}")),
                            Value::Number(n) => parts.push(format!("{k}={n}")),
                            _ => {}
                        }
                    }
                    if parts.is_empty() { None } else { Some(parts.join(";")) }
                }
                _ => None,
            };
            Ok(build(NodeConfig::Shadowsocks(ShadowsocksConfig {
                method,
                password,
                plugin,
                plugin_opts,
                udp_over_tcp: value_bool_any(v, &["udp-over-tcp"]).unwrap_or(false),
            })))
        }
        "hysteria2" | "hy2" => {
            let password = value_str_any(v, &["password", "auth"]).unwrap_or_default();
            Ok(build(NodeConfig::Hysteria2(Hysteria2Config {
                password,
                obfs: value_str_any(v, &["obfs"]),
                obfs_password: value_str_any(v, &["obfs-password", "obfs_password"]),
                sni: value_str_any(v, &["sni", "servername"]),
                insecure: value_bool_any(v, &["skip-cert-verify"]).unwrap_or(false),
                alpn: value_string_list(v.get("alpn")),
                fingerprint: value_str_any(v, &["client-fingerprint", "fingerprint"]),
                up_mbps: value_u64_any(v, &["up", "up_mbps"]),
                down_mbps: value_u64_any(v, &["down", "down_mbps"]),
            })))
        }
        "hysteria" => {
            Ok(build(NodeConfig::Hysteria(HysteriaConfig {
                auth_str: value_str_any(v, &["auth-str", "auth_str", "auth"]).unwrap_or_default(),
                protocol: value_str_any(v, &["protocol"]),
                obfs: value_str_any(v, &["obfs"]),
                alpn: value_string_list(v.get("alpn")),
                sni: value_str_any(v, &["sni", "servername"]),
                insecure: value_bool_any(v, &["skip-cert-verify"]).unwrap_or(false),
                up_mbps: value_u64_any(v, &["up", "up_mbps"]),
                down_mbps: value_u64_any(v, &["down", "down_mbps"]),
            })))
        }
        "tuic" => {
            let uuid = value_str_any(v, &["uuid"]).unwrap_or_default();
            let password = value_str_any(v, &["password"]).unwrap_or_default();
            if uuid.is_empty() || password.is_empty() {
                return Err("Clash TUIC: не указаны uuid/password".to_string());
            }
            Ok(build(NodeConfig::Tuic(TuicConfig {
                uuid,
                password,
                congestion_control: value_str_any(v, &["congestion-controller", "congestion_control"]),
                udp_relay_mode: value_str_any(v, &["udp-relay-mode", "udp_relay_mode"]),
                sni: value_str_any(v, &["sni", "servername"]),
                alpn: value_string_list(v.get("alpn")),
                insecure: value_bool_any(v, &["skip-cert-verify"]).unwrap_or(false),
                zero_rtt: value_bool_any(v, &["reduce-rtt", "zero_rtt"]).unwrap_or(false),
                disable_sni: value_bool_any(v, &["disable-sni"]).unwrap_or(false),
            })))
        }
        "wireguard" => {
            let private_key = value_str_any(v, &["private-key", "private_key"]).unwrap_or_default();
            let public_key = value_str_any(v, &["public-key", "public_key"]).unwrap_or_default();
            if private_key.is_empty() || public_key.is_empty() {
                return Err("Clash WireGuard: не указаны private-key/public-key".to_string());
            }
            let mut address = Vec::new();
            if let Some(ip) = value_str_any(v, &["ip"]) {
                address.extend(ip.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
            }
            if let Some(ip) = value_str_any(v, &["ipv6"]) {
                address.extend(ip.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
            }
            if let Some(a) = v.get("address") {
                address.extend(value_string_list(Some(a)));
            }
            if address.is_empty() {
                address.push("172.16.0.2/32".to_string());
            }
            let reserved = match v.get("reserved") {
                Some(Value::Array(a)) => Some(a.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect()),
                Some(Value::String(s)) => Some(s.split(',').filter_map(|x| x.trim().parse().ok()).collect()),
                _ => None,
            };
            Ok(build(NodeConfig::Wireguard(WireguardConfig {
                private_key,
                public_key,
                preshared_key: value_str_any(v, &["pre-shared-key", "preshared-key", "preshared_key"]),
                address,
                mtu: value_u64_any(v, &["mtu"]).map(|m| m as u32),
                reserved,
                persistent_keepalive: value_u64_any(v, &["persistent-keepalive", "persistent_keepalive"]),
            })))
        }
        "socks5" | "socks" => Ok(build(NodeConfig::Socks(SocksConfig {
            username: value_str_any(v, &["username", "user"]),
            password: value_str_any(v, &["password", "pass"]),
            version: Some("5".to_string()),
        }))),
        "http" => Ok(build(NodeConfig::Http(HttpProxyConfig {
            username: value_str_any(v, &["username", "user"]),
            password: value_str_any(v, &["password", "pass"]),
            tls: value_bool_any(v, &["tls"]).unwrap_or(false),
        }))),
        "anytls" => {
            let password = value_str_any(v, &["password"]).unwrap_or_default();
            Ok(build(NodeConfig::Anytls(AnyTlsConfig {
                password,
                sni: value_str_any(v, &["sni", "servername"]),
                insecure: value_bool_any(v, &["skip-cert-verify"]).unwrap_or(false),
                alpn: value_string_list(v.get("alpn")),
                fingerprint: value_str_any(v, &["client-fingerprint", "fingerprint"]),
            })))
        }
        "ssh" => {
            let user = value_str_any(v, &["username", "user"]).unwrap_or_default();
            if user.is_empty() {
                return Err("Clash SSH: не указан username".to_string());
            }
            Ok(build(NodeConfig::Ssh(SshConfig {
                user,
                password: value_str_any(v, &["password"]),
                private_key: value_str_any(v, &["private-key", "private_key"]),
                private_key_passphrase: value_str_any(v, &["private-key-passphrase"]),
            })))
        }
        "shadowtls" => Ok(build(NodeConfig::Shadowtls(ShadowTlsConfig {
            password: value_str_any(v, &["password"]).unwrap_or_default(),
            version: value_u64_any(v, &["version"]).unwrap_or(3) as u8,
            sni: value_str_any(v, &["sni", "servername"]),
            alpn: value_string_list(v.get("alpn")),
            insecure: value_bool_any(v, &["skip-cert-verify"]).unwrap_or(false),
            fingerprint: value_str_any(v, &["client-fingerprint", "fingerprint"]),
        }))),
        other => Err(format!("Clash: тип прокси «{other}» не поддерживается")),
    }
}

// ---------------------------------------------------------------------------
// Определение формата и разбор подписки
// ---------------------------------------------------------------------------

fn looks_like_clash_yaml(text: &str) -> bool {
    let mut has_proxies = false;
    let mut has_proxy_groups = false;
    for line in text.lines().take(400) {
        let l = line.trim_start();
        if l.starts_with("proxies:") || l == "proxies" {
            has_proxies = true;
        }
        if l.starts_with("proxy-groups:") || l.starts_with("proxy-providers:") {
            has_proxy_groups = true;
        }
        if l.starts_with('{') || l.starts_with('[') {
            return false;
        }
    }
    has_proxies || (has_proxy_groups && text.contains("- name:"))
}

fn parse_json_subscription(text: &str, out: &mut ParseOutput) -> Result<bool, String> {
    let value: Value = serde_json::from_str(text).map_err(|e| format!("Некорректный JSON: {e}"))?;
    let items: Vec<Value> = match &value {
        Value::Array(a) => a.clone(),
        Value::Object(map) => {
            let mut list = Vec::new();
            if let Some(arr) = map.get("outbounds").and_then(|v| v.as_array()) {
                list.extend(arr.iter().cloned());
            }
            if let Some(arr) = map.get("endpoints").and_then(|v| v.as_array()) {
                list.extend(arr.iter().cloned());
            }
            if list.is_empty() {
                if let Some(arr) = map.get("proxies").and_then(|v| v.as_array()) {
                    for (i, item) in arr.iter().enumerate() {
                        match clash_proxy(item) {
                            Ok(p) => out.profiles.push(p),
                            Err(e) => out.errors.push(format!("Запись {}: {e}", i + 1)),
                        }
                    }
                    return Ok(true);
                }
                // Одиночный outbound (sing-box или v2rayN).
                if map.contains_key("protocol")
                    || (map.get("type").and_then(|t| t.as_str()).is_some()
                        && (map.contains_key("server") || map.contains_key("server_port") || map.contains_key("tag")))
                {
                    list.push(value.clone());
                } else {
                    return Ok(false);
                }
            }
            list
        }
        _ => return Ok(false),
    };
    let mut recognized = false;
    for (i, item) in items.iter().enumerate() {
        let type_s = item.get("type").and_then(|t| t.as_str());
        let has_protocol = item.get("protocol").and_then(|p| p.as_str()).is_some();
        let is_singbox = type_s.is_some()
            && (item.get("server_port").is_some()
                || item.get("peers").is_some()
                || item.get("tag").is_some()
                || matches!(type_s, Some("selector") | Some("urltest") | Some("direct") | Some("block") | Some("dns") | Some("wireguard") | Some("vless") | Some("vmess") | Some("trojan") | Some("shadowsocks") | Some("hysteria2") | Some("hysteria") | Some("tuic") | Some("socks") | Some("http") | Some("anytls") | Some("ssh") | Some("shadowtls")));
        if has_protocol {
            recognized = true;
            match parse_v2rayn_outbound(item) {
                Ok(p) => out.profiles.push(p),
                Err(e) => out.errors.push(format!("Запись {}: {e}", i + 1)),
            }
        } else if is_singbox {
            recognized = true;
            match parse_singbox_outbound(item) {
                Ok(Some(p)) => out.profiles.push(p),
                Ok(None) => {}
                Err(e) => out.errors.push(format!("Запись {}: {e}", i + 1)),
            }
        } else if item.get("server").is_some()
            && item.get("port").is_some()
            && item.get("type").and_then(|t| t.as_str()).is_some()
        {
            recognized = true;
            match clash_proxy(item) {
                Ok(p) => out.profiles.push(p),
                Err(e) => out.errors.push(format!("Запись {}: {e}", i + 1)),
            }
        } else {
            out.errors.push(format!("Запись {}: не распознан формат прокси", i + 1));
        }
    }
    Ok(recognized)
}

fn parse_clash_yaml(text: &str, out: &mut ParseOutput) {
    let yaml: serde_yaml::Value = match serde_yaml::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            out.errors
                .push(format!("Clash YAML: ошибка разбора ({e})"));
            return;
        }
    };
    let json = match serde_json::to_value(&yaml) {
        Ok(v) => v,
        Err(e) => {
            out.errors.push(format!("Clash YAML: ошибка преобразования ({e})"));
            return;
        }
    };
    let Some(proxies) = json.get("proxies").and_then(|p| p.as_array()) else {
        out.errors
            .push("Clash YAML: не найден список proxies".to_string());
        return;
    };
    for (i, item) in proxies.iter().enumerate() {
        match clash_proxy(item) {
            Ok(p) => out.profiles.push(p),
            Err(e) => out.errors.push(format!("Прокси {}: {e}", i + 1)),
        }
    }
}

fn parse_content_inner(text: &str, out: &mut ParseOutput, depth: usize) {
    if depth > 2 {
        out.errors
            .push("Слишком глубокая вложенность формата подписки".to_string());
        return;
    }
    let t = text.trim();
    if t.is_empty() {
        return;
    }
    if t.starts_with('{') || t.starts_with('[') {
        match parse_json_subscription(t, out) {
            Ok(true) => return,
            Ok(false) => {}
            Err(e) => {
                out.errors.push(e);
                return;
            }
        }
    }
    if looks_like_clash_yaml(t) {
        parse_clash_yaml(t, out);
        return;
    }
    // base64 всего содержимого?
    let compact: String = t.chars().filter(|c| !c.is_whitespace()).collect();
    if !compact.contains("://") {
        if let Some(decoded) = util::b64_decode_any(&compact) {
            if let Ok(dec) = String::from_utf8(decoded) {
                let dt = dec.trim();
                if !dt.is_empty()
                    && (dt.contains("://")
                        || dt.starts_with('{')
                        || dt.starts_with('[')
                        || dt.contains("proxies:")
                        || dt.contains('\n'))
                {
                    parse_content_inner(dt, out, depth + 1);
                    return;
                }
            }
        }
    }
    // Обычный список ссылок (через пробел/переводы строк).
    let mut line_no = 0usize;
    for raw_line in t.lines() {
        line_no += 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() > 1 && line.contains("://") && line.matches("://").count() == 1 {
            // Сначала пробуем строку целиком (имя профиля может содержать пробелы),
            // но только если в строке ровно одна ссылка.
            if let Ok(p) = parse_share_link(line) {
                out.profiles.push(p);
                continue;
            }
        }
        for token in tokens {
            match parse_share_link(token) {
                Ok(p) => out.profiles.push(p),
                Err(e) => out.errors.push(format!("Строка {line_no}: {e}")),
            }
        }
    }
}

/// Разбор содержимого подписки в любом поддерживаемом формате.
pub fn parse_content(content: &str) -> ParseOutput {
    let mut out = ParseOutput::default();
    let text = content.trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        out.errors.push("Пустое содержимое подписки".to_string());
        return out;
    }
    parse_content_inner(text, &mut out, 0);
    if out.profiles.is_empty() && out.errors.is_empty() {
        out.errors.push("Не найдено ни одного профиля".to_string());
    }
    out
}

/// Импорт текста со ссылками (может быть base64-списком или содержать JSON/Clash).
pub fn parse_share_text(text: &str) -> ParseOutput {
    parse_content(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn b64(s: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
    }

    #[test]
    fn vless_reality_link() {
        let link = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=reality&pbk=pubkey123&fp=chrome&sni=www.microsoft.com&sid=abcd&spx=%2F&flow=xtls-rprx-vision#Reality%20node";
        let p = parse_share_link(link).unwrap();
        assert_eq!(p.server, "example.com");
        assert_eq!(p.port, 443);
        assert_eq!(p.name, "Reality node");
        assert_eq!(p.config.required_core(), CoreKind::SingBox);
        match &p.config {
            NodeConfig::Vless(v) => {
                assert_eq!(v.uuid, "11111111-2222-3333-4444-555555555555");
                assert!(v.tls.reality_enabled);
                assert_eq!(v.tls.reality_public_key.as_deref(), Some("pubkey123"));
                assert_eq!(v.tls.reality_short_id.as_deref(), Some("abcd"));
                assert_eq!(v.tls.sni.as_deref(), Some("www.microsoft.com"));
                assert_eq!(v.flow.as_deref(), Some("xtls-rprx-vision"));
            }
            _ => panic!("не VLESS"),
        }
    }

    #[test]
    fn vless_ws_and_xhttp() {
        let ws = "vless://u@host.net:8443?type=ws&security=tls&path=%2Fws&host=cdn.example.com&sni=cdn.example.com&alpn=h2,http/1.1#WS";
        let p = parse_share_link(ws).unwrap();
        match &p.config {
            NodeConfig::Vless(v) => {
                assert_eq!(v.transport.kind, TransportKind::Ws);
                assert_eq!(v.transport.path.as_deref(), Some("/ws"));
                assert_eq!(v.transport.host.as_deref(), Some("cdn.example.com"));
                assert_eq!(v.tls.alpn, vec!["h2", "http/1.1"]);
            }
            _ => panic!(),
        }
        let xhttp = "vless://u@host.net:443?type=xhttp&security=tls&path=%2Fx&mode=packet-up&sni=host.net#X";
        let p = parse_share_link(xhttp).unwrap();
        assert_eq!(p.config.required_core(), CoreKind::Xray);
        match &p.config {
            NodeConfig::Vless(v) => {
                assert_eq!(v.transport.kind, TransportKind::Xhttp);
                assert_eq!(v.transport.mode.as_deref(), Some("packet-up"));
            }
            _ => panic!(),
        }
        let xdrive = "vless://u@host.net:443?type=xdrive&security=tls#X";
        let err = parse_share_link(xdrive).unwrap_err();
        assert!(err.contains("XDRIVE"));
    }

    #[test]
    fn vmess_base64_json() {
        let json = r#"{"v":"2","ps":"Мой VMess","add":"vm.example.com","port":"443","id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","aid":"0","scy":"auto","net":"ws","type":"none","host":"vm.example.com","path":"/ray","tls":"tls","sni":"vm.example.com","alpn":"h2,http/1.1","fp":"chrome"}"#;
        let link = format!("vmess://{}#ignored", b64(json));
        let p = parse_share_link(&link).unwrap();
        assert_eq!(p.name, "Мой VMess");
        assert_eq!(p.server, "vm.example.com");
        assert_eq!(p.port, 443);
        match &p.config {
            NodeConfig::Vmess(v) => {
                assert_eq!(v.uuid, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
                assert!(v.tls.enabled);
                assert_eq!(v.transport.kind, TransportKind::Ws);
                assert_eq!(v.transport.path.as_deref(), Some("/ray"));
                assert_eq!(v.tls.alpn, vec!["h2", "http/1.1"]);
            }
            _ => panic!(),
        }
    }

    #[test]
    fn vmess_uri() {
        let link = "vmess://bbbbbbbb-cccc-dddd-eeee-ffffffffffff@vm2.example.com:8443?type=grpc&security=tls&serviceName=svc&sni=vm2.example.com&alterId=0&encryption=auto#URI";
        let p = parse_share_link(link).unwrap();
        match &p.config {
            NodeConfig::Vmess(v) => {
                assert_eq!(v.transport.kind, TransportKind::Grpc);
                assert_eq!(v.transport.service_name.as_deref(), Some("svc"));
            }
            _ => panic!(),
        }
    }

    #[test]
    fn trojan_link() {
        let link = "trojan://p%40ssw0rd@tr.example.com:443?security=tls&sni=tr.example.com&type=ws&path=%2Ftj&host=cdn.example.com#Trojan%20WS";
        let p = parse_share_link(link).unwrap();
        assert_eq!(p.name, "Trojan WS");
        match &p.config {
            NodeConfig::Trojan(t) => {
                assert_eq!(t.password, "p@ssw0rd");
                assert!(t.tls.enabled);
                assert_eq!(t.transport.kind, TransportKind::Ws);
            }
            _ => panic!(),
        }
    }

    #[test]
    fn shadowsocks_sip002_and_legacy() {
        let userinfo = b64("aes-256-gcm:my-password");
        let link = format!("ss://{}@ss.example.com:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com#SS%20Node", userinfo);
        let p = parse_share_link(&link).unwrap();
        assert_eq!(p.name, "SS Node");
        match &p.config {
            NodeConfig::Shadowsocks(s) => {
                assert_eq!(s.method, "aes-256-gcm");
                assert_eq!(s.password, "my-password");
                assert_eq!(s.plugin.as_deref(), Some("obfs-local"));
                assert_eq!(s.plugin_opts.as_deref(), Some("obfs=http;obfs-host=example.com"));
            }
            _ => panic!(),
        }
        let legacy = format!("ss://{}#Legacy", b64("chacha20-ietf-poly1305:pw@legacy.example.com:1234"));
        let p2 = parse_share_link(&legacy).unwrap();
        assert_eq!(p2.server, "legacy.example.com");
        assert_eq!(p2.port, 1234);
    }

    #[test]
    fn hysteria2_link() {
        let link = "hy2://secret%40pw@hy.example.com:443?sni=hy.example.com&insecure=1&obfs=salamander&obfs-password=op&alpn=h3#HY2";
        let p = parse_share_link(link).unwrap();
        assert_eq!(p.name, "HY2");
        match &p.config {
            NodeConfig::Hysteria2(h) => {
                assert_eq!(h.password, "secret@pw");
                assert_eq!(h.obfs.as_deref(), Some("salamander"));
                assert_eq!(h.obfs_password.as_deref(), Some("op"));
                assert!(h.insecure);
            }
            _ => panic!(),
        }
    }

    #[test]
    fn tuic_and_anytls_and_ssh() {
        let tuic = "tuic://11111111-2222-3333-4444-555555555555:pass@tu.example.com:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=tu.example.com#TUIC";
        let p = parse_share_link(tuic).unwrap();
        match &p.config {
            NodeConfig::Tuic(t) => {
                assert_eq!(t.uuid, "11111111-2222-3333-4444-555555555555");
                assert_eq!(t.password, "pass");
                assert_eq!(t.congestion_control.as_deref(), Some("bbr"));
            }
            _ => panic!(),
        }
        let any = "anytls://apw@any.example.com:443?sni=any.example.com&insecure=1#Any";
        let p = parse_share_link(any).unwrap();
        assert!(matches!(p.config, NodeConfig::Anytls(_)));
        let ssh = "ssh://root:pw@ssh.example.com:2222#SSH";
        let p = parse_share_link(ssh).unwrap();
        match &p.config {
            NodeConfig::Ssh(s) => {
                assert_eq!(s.user, "root");
                assert_eq!(s.password.as_deref(), Some("pw"));
            }
            _ => panic!(),
        }
        let st = "shadowtls://pw@st.example.com:443?version=3&sni=st.example.com#ST";
        let p = parse_share_link(st).unwrap();
        match &p.config {
            NodeConfig::Shadowtls(s) => {
                assert_eq!(s.version, 3);
                assert_eq!(s.password, "pw");
            }
            _ => panic!(),
        }
    }

    #[test]
    fn wireguard_link() {
        let link = "wireguard://cHJpdmF0ZS1rZXk=@wg.example.com:51820?publickey=cHVibGljLWtleQ==&address=10.66.0.2/32,fd00::2/128&mtu=1420&reserved=1,2,3&keepalive=25#WG%20Node";
        let p = parse_share_link(link).unwrap();
        assert_eq!(p.name, "WG Node");
        assert_eq!(p.port, 51820);
        match &p.config {
            NodeConfig::Wireguard(w) => {
                assert_eq!(w.private_key, "cHJpdmF0ZS1rZXk=");
                assert_eq!(w.public_key, "cHVibGljLWtleQ==");
                assert_eq!(w.address, vec!["10.66.0.2/32", "fd00::2/128"]);
                assert_eq!(w.mtu, Some(1420));
                assert_eq!(w.reserved, Some(vec![1, 2, 3]));
                assert_eq!(w.persistent_keepalive, Some(25));
            }
            _ => panic!(),
        }
    }

    #[test]
    fn socks_and_http_links() {
        let userinfo = b64("user:pa:ss");
        let socks = format!("socks://{}@socks.example.com:1080#SOCKS", userinfo);
        let p = parse_share_link(&socks).unwrap();
        match &p.config {
            NodeConfig::Socks(s) => {
                assert_eq!(s.username.as_deref(), Some("user"));
                assert_eq!(s.password.as_deref(), Some("pa:ss"));
                assert_eq!(s.version.as_deref(), Some("5"));
            }
            _ => panic!(),
        }
        let http = "http://user:pw@proxy.example.com:8080#HTTP";
        let p = parse_share_link(http).unwrap();
        assert_eq!(p.port, 8080);
        match &p.config {
            NodeConfig::Http(h) => {
                assert_eq!(h.username.as_deref(), Some("user"));
                assert!(!h.tls);
            }
            _ => panic!(),
        }
    }

    #[test]
    fn base64_list_with_bad_line_keeps_good() {
        let good = "trojan://pw@t.example.com:443?sni=t.example.com#T";
        let list = format!("{good}\nnot-a-link\nvless://@bad:443\n");
        let encoded = b64(&list);
        let out = parse_content(&encoded);
        assert_eq!(out.profiles.len(), 1);
        assert_eq!(out.errors.len(), 2, "ошибки: {:?}", out.errors);
    }

    #[test]
    fn plain_list_and_whitespace() {
        let text = "socks://socks.example.com:1080#A socks://b.example.com:1081#B\nhysteria2://pw@h.example.com:443#C";
        let out = parse_content(text);
        assert_eq!(out.profiles.len(), 3);
        assert!(out.errors.is_empty());
    }

    #[test]
    fn singbox_json_outbounds() {
        let cfg = r#"{
          "outbounds": [
            {"type":"selector","tag":"select","outbounds":["proxy","direct"]},
            {"type":"direct","tag":"direct"},
            {"type":"vless","tag":"first","server":"a.example.com","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555",
             "tls":{"enabled":true,"server_name":"a.example.com","utls":{"enabled":true,"fingerprint":"chrome"}},
             "transport":{"type":"ws","path":"/ws","headers":{"Host":"a.example.com"}}},
            {"type":"wireguard","tag":"wg","address":["10.0.0.2/32"],"private_key":"priv","peers":[{"address":"wg.example.com","port":51820,"public_key":"pub","allowed_ips":["0.0.0.0/0"]}]},
            {"type":"hysteria2","tag":"hy","server":"h.example.com","server_port":443,"password":"pw","obfs":{"type":"salamander","password":"x"},"tls":{"enabled":true,"server_name":"h.example.com"}}
          ]
        }"#;
        let out = parse_content(cfg);
        assert_eq!(out.profiles.len(), 3, "errors: {:?}", out.errors);
        assert_eq!(out.profiles[0].name, "first");
        assert_eq!(out.profiles[1].port, 51820);
        match &out.profiles[2].config {
            NodeConfig::Hysteria2(h) => {
                assert_eq!(h.obfs.as_deref(), Some("salamander"));
                assert_eq!(h.obfs_password.as_deref(), Some("x"));
            }
            _ => panic!(),
        }
    }

    #[test]
    fn v2rayn_json_array() {
        let cfg = r#"[
          {"remarks":"VM","protocol":"vmess","settings":{"vnext":[{"address":"v.example.com","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555","alterId":0,"security":"auto"}]}]},
           "streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"v.example.com","fingerprint":"chrome"},"wsSettings":{"path":"/p","headers":{"Host":"v.example.com"}}}},
          {"remarks":"SS","protocol":"shadowsocks","settings":{"servers":[{"address":"s.example.com","port":8388,"method":"aes-128-gcm","password":"pw"}]}}
        ]"#;
        let out = parse_content(cfg);
        assert_eq!(out.profiles.len(), 2, "errors: {:?}", out.errors);
        match &out.profiles[0].config {
            NodeConfig::Vmess(v) => {
                assert_eq!(v.transport.kind, TransportKind::Ws);
                assert!(v.tls.enabled);
            }
            _ => panic!(),
        }
        assert_eq!(out.profiles[1].server, "s.example.com");
    }

    #[test]
    fn clash_yaml() {
        let yaml = r#"
proxies:
  - name: "VLESS Reality"
    type: vless
    server: r.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: tcp
    tls: true
    servername: www.microsoft.com
    flow: xtls-rprx-vision
    client-fingerprint: chrome
    reality-opts:
      public-key: pubkey
      short-id: abcd
  - name: "SS"
    type: ss
    server: s.example.com
    port: 8388
    cipher: aes-256-gcm
    password: pw
    plugin: obfs
    plugin-opts:
      mode: http
      host: example.com
  - name: "WG"
    type: wireguard
    server: wg.example.com
    port: 51820
    private-key: priv
    public-key: pub
    ip: 10.0.0.2/32
    mtu: 1280
  - name: "HY2"
    type: hysteria2
    server: h.example.com
    port: 443
    password: pw
    sni: h.example.com
    skip-cert-verify: true
"#;
        let out = parse_content(yaml);
        assert_eq!(out.profiles.len(), 4, "errors: {:?}", out.errors);
        match &out.profiles[0].config {
            NodeConfig::Vless(v) => {
                assert!(v.tls.reality_enabled);
                assert_eq!(v.tls.reality_public_key.as_deref(), Some("pubkey"));
            }
            _ => panic!(),
        }
        match &out.profiles[1].config {
            NodeConfig::Shadowsocks(s) => {
                assert_eq!(s.plugin.as_deref(), Some("obfs-local"));
                let opts = s.plugin_opts.clone().unwrap_or_default();
                assert!(opts.contains("mode=http"), "opts: {opts}");
                assert!(opts.contains("host=example.com"), "opts: {opts}");
            }
            _ => panic!(),
        }
        assert!(matches!(out.profiles[2].config, NodeConfig::Wireguard(_)));
        assert!(matches!(out.profiles[3].config, NodeConfig::Hysteria2(_)));
    }

    #[test]
    fn unsupported_scheme_reported() {
        let out = parse_content("ssr://abcdef\nunknown://x\n");
        assert!(out.profiles.is_empty());
        assert_eq!(out.errors.len(), 2);
    }
}
