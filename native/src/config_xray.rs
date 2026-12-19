//! Генерация конфигурации Xray-помощника для профилей, которые не умеет sing-box
//! (XHTTP-транспорт, KCP, Xray-специфичные VLESS-параметры).
//! Xray поднимает локальный SOCKS на 127.0.0.1:<свободный порт>, sing-box ходит в него как в proxy-outbound.

use serde_json::{json, Map, Value};

use crate::models::*;

fn transport_settings(tr: &TransportCfg, sni: Option<&str>) -> (String, Option<(String, Value)>) {
    match tr.kind {
        TransportKind::Tcp => {
            if tr.header_type.as_deref().map(|h| h.eq_ignore_ascii_case("http")).unwrap_or(false) {
                let path = vec![tr.path.clone().filter(|p| !p.is_empty()).unwrap_or_else(|| "/".to_string())];
                let mut headers = Map::new();
                if let Some(h) = &tr.host {
                    headers.insert("Host".into(), json!([h]));
                }
                let mut request = Map::new();
                request.insert("path".into(), json!(path));
                if !headers.is_empty() {
                    request.insert("headers".into(), Value::Object(headers));
                }
                let settings = json!({"header": {"type": "http", "request": Value::Object(request)}});
                ("raw".to_string(), Some(("rawSettings".to_string(), settings)))
            } else {
                ("raw".to_string(), None)
            }
        }
        TransportKind::Ws => {
            let mut m = Map::new();
            m.insert(
                "path".into(),
                json!(tr.path.clone().filter(|p| !p.is_empty()).unwrap_or_else(|| "/".to_string())),
            );
            if let Some(h) = &tr.host {
                if !h.is_empty() {
                    m.insert("headers".into(), json!({"Host": h}));
                }
            }
            ("ws".to_string(), Some(("wsSettings".to_string(), Value::Object(m))))
        }
        TransportKind::Grpc => {
            let mut m = Map::new();
            if let Some(s) = &tr.service_name {
                m.insert("serviceName".into(), json!(s));
            }
            if tr.grpc_mode.as_deref() == Some("multi") {
                m.insert("multiMode".into(), json!(true));
            }
            ("grpc".to_string(), Some(("grpcSettings".to_string(), Value::Object(m))))
        }
        TransportKind::Http => {
            let mut m = Map::new();
            m.insert(
                "path".into(),
                json!(tr.path.clone().filter(|p| !p.is_empty()).unwrap_or_else(|| "/".to_string())),
            );
            if let Some(h) = tr.host.clone().or_else(|| sni.map(|s| s.to_string())) {
                if !h.is_empty() {
                    m.insert("host".into(), json!([h]));
                }
            }
            ("http".to_string(), Some(("httpSettings".to_string(), Value::Object(m))))
        }
        TransportKind::HttpUpgrade => {
            let mut m = Map::new();
            m.insert(
                "path".into(),
                json!(tr.path.clone().filter(|p| !p.is_empty()).unwrap_or_else(|| "/".to_string())),
            );
            if let Some(h) = tr.host.clone() {
                if !h.is_empty() {
                    m.insert("host".into(), json!(h));
                }
            }
            (
                "httpupgrade".to_string(),
                Some(("httpupgradeSettings".to_string(), Value::Object(m))),
            )
        }
        TransportKind::Kcp => {
            let mut m = Map::new();
            if let Some(seed) = &tr.seed {
                if !seed.is_empty() {
                    m.insert("seed".into(), json!(seed));
                }
            }
            let header_type = tr
                .header_type
                .clone()
                .filter(|h| !h.is_empty())
                .unwrap_or_else(|| "none".to_string());
            m.insert("header".into(), json!({"type": header_type}));
            ("kcp".to_string(), Some(("kcpSettings".to_string(), Value::Object(m))))
        }
        TransportKind::Quic => {
            let mut m = Map::new();
            m.insert(
                "security".into(),
                json!(tr.quic_security.clone().unwrap_or_else(|| "none".to_string())),
            );
            if let Some(k) = &tr.quic_key {
                if !k.is_empty() {
                    m.insert("key".into(), json!(k));
                }
            }
            let header_type = tr
                .header_type
                .clone()
                .filter(|h| !h.is_empty())
                .unwrap_or_else(|| "none".to_string());
            m.insert("header".into(), json!({"type": header_type}));
            ("quic".to_string(), Some(("quicSettings".to_string(), Value::Object(m))))
        }
        TransportKind::Xhttp => {
            let mut m = Map::new();
            m.insert(
                "path".into(),
                json!(tr.path.clone().filter(|p| !p.is_empty()).unwrap_or_else(|| "/".to_string())),
            );
            if let Some(h) = &tr.host {
                if !h.is_empty() {
                    m.insert("host".into(), json!(h));
                }
            }
            m.insert(
                "mode".into(),
                json!(tr.mode.clone().filter(|mo| !mo.is_empty()).unwrap_or_else(|| "auto".to_string())),
            );
            if let Some(extra) = &tr.extra {
                if extra.is_object() {
                    m.insert("extra".into(), extra.clone());
                }
            }
            ("xhttp".to_string(), Some(("xhttpSettings".to_string(), Value::Object(m))))
        }
    }
}

fn stream_settings(tls: &TlsCfg, tr: &TransportCfg) -> Value {
    let (network, settings) = transport_settings(tr, tls.sni.as_deref());
    let mut s = Map::new();
    s.insert("network".into(), json!(network));
    if tls.reality_enabled {
        s.insert("security".into(), json!("reality"));
        let mut r = Map::new();
        r.insert("show".into(), json!(false));
        r.insert(
            "fingerprint".into(),
            json!(tls.fingerprint.clone().filter(|f| !f.is_empty()).unwrap_or_else(|| "chrome".to_string())),
        );
        if let Some(sni) = &tls.sni {
            if !sni.is_empty() {
                r.insert("serverName".into(), json!(sni));
            }
        }
        if let Some(pk) = &tls.reality_public_key {
            r.insert("publicKey".into(), json!(pk));
        }
        r.insert(
            "shortId".into(),
            json!(tls.reality_short_id.clone().unwrap_or_default()),
        );
        r.insert(
            "spiderX".into(),
            json!(tls.reality_spider_x.clone().unwrap_or_else(|| "/".to_string())),
        );
        s.insert("realitySettings".into(), Value::Object(r));
    } else if tls.enabled {
        s.insert("security".into(), json!("tls"));
        let mut t = Map::new();
        if let Some(sni) = &tls.sni {
            if !sni.is_empty() {
                t.insert("serverName".into(), json!(sni));
            }
        }
        if tls.insecure {
            t.insert("allowInsecure".into(), json!(true));
        }
        if let Some(fp) = &tls.fingerprint {
            if !fp.is_empty() {
                t.insert("fingerprint".into(), json!(fp));
            }
        }
        if !tls.alpn.is_empty() {
            t.insert("alpn".into(), json!(tls.alpn));
        }
        s.insert("tlsSettings".into(), Value::Object(t));
    } else {
        s.insert("security".into(), json!("none"));
    }
    if let Some((key, value)) = settings {
        s.insert(key, value);
    }
    Value::Object(s)
}

/// Собрать конфиг Xray с SOCKS-inbound на 127.0.0.1:<socks_port> и outbound'ом профиля.
pub fn build_xray_config(profile: &ProfileInternal, socks_port: u16) -> Result<Value, String> {
    let port = profile.profile.port;
    let server = profile.profile.server.clone();
    if server.trim().is_empty() || port == 0 {
        return Err("У профиля не указан адрес или порт сервера".to_string());
    }
    // TUN забирает системный DNS в себя. Если Xray будет разрешать домен
    // сервера через систему уже после поднятия TUN, он попадёт в зависимость
    // от sing-box, который сам ходит к серверу через Xray. Фиксируем IP сейчас,
    // до запуска TUN; TLS SNI/Host и остальные параметры профиля не меняются.
    let server = crate::util::resolve_server_ip(&server, port)
        .map(|ip| ip.to_string())
        .unwrap_or(server);
    let (protocol, settings, stream) = match &profile.config {
        NodeConfig::Vless(v) => {
            if v.transport.kind == TransportKind::Xhttp && v.encryption.as_deref().map(|e| !e.is_empty() && e != "none").unwrap_or(false) {
                return Err("VLESS с шифрованием Xray (encryption) не поддерживается этим конфигуратором. Используйте обычный VLESS/XHTTP.".to_string());
            }
            let mut user = Map::new();
            user.insert("id".into(), json!(v.uuid));
            user.insert(
                "encryption".into(),
                json!(v.encryption.clone().filter(|e| !e.is_empty()).unwrap_or_else(|| "none".to_string())),
            );
            if let Some(flow) = &v.flow {
                // Xray допускает Vision только на raw/TCP (без отдельного VLESS-шифрования).
                if !flow.is_empty() && v.transport.kind == TransportKind::Tcp {
                    user.insert("flow".into(), json!(flow));
                }
            }
            user.insert("level".into(), json!(0));
            (
                "vless",
                json!({"vnext": [{"address": server, "port": port, "users": [Value::Object(user)]}]}),
                stream_settings(&v.tls, &v.transport),
            )
        }
        NodeConfig::Vmess(v) => {
            let mut user = Map::new();
            user.insert("id".into(), json!(v.uuid));
            user.insert("alterId".into(), json!(v.alter_id));
            user.insert(
                "security".into(),
                json!(v.security.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| "auto".to_string())),
            );
            user.insert("level".into(), json!(0));
            (
                "vmess",
                json!({"vnext": [{"address": server, "port": port, "users": [Value::Object(user)]}]}),
                stream_settings(&v.tls, &v.transport),
            )
        }
        NodeConfig::Trojan(v) => {
            let mut server_obj = Map::new();
            server_obj.insert("address".into(), json!(server));
            server_obj.insert("port".into(), json!(port));
            server_obj.insert("password".into(), json!(v.password));
            (
                "trojan",
                json!({"servers": [Value::Object(server_obj)]}),
                stream_settings(&v.tls, &v.transport),
            )
        }
        other => {
            return Err(format!(
                "Протокол «{}» не поддерживается Xray-помощником (требуется только для XHTTP/KCP-транспорта VLESS/VMess/Trojan)",
                other.protocol()
            ));
        }
    };
    let config = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "shelby-socks",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": true}
        }],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": protocol,
                "settings": settings,
                "streamSettings": stream
            },
            {"tag": "direct", "protocol": "freedom"}
        ],
        "routing": {"domainStrategy": "AsIs", "rules": []}
    });
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::exe_file;
    use std::path::PathBuf;

    fn xray_bin() -> Option<PathBuf> {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("resources")
            .join("cores")
            .join(exe_file("xray"));
        if p.is_file() {
            Some(p)
        } else {
            None
        }
    }

    fn vless_xhttp() -> ProfileInternal {
        ProfileInternal::new(
            "p".into(),
            "X".into(),
            "x.example.com".into(),
            443,
            NodeConfig::Vless(VlessConfig {
                uuid: "11111111-2222-3333-4444-555555555555".into(),
                flow: Some("xtls-rprx-vision".into()),
                encryption: None,
                tls: TlsCfg {
                    enabled: true,
                    sni: Some("x.example.com".into()),
                    alpn: vec!["h2".into()],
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
                    mode: Some("packet-up".into()),
                    ..Default::default()
                },
            }),
            ProfileSource::Import,
            None,
            None,
        )
    }

    #[test]
    fn xray_config_xhttp_validates() {
        let p = vless_xhttp();
        let cfg = build_xray_config(&p, 23456).unwrap();
        assert_eq!(cfg["outbounds"][0]["streamSettings"]["network"], "xhttp");
        assert_eq!(cfg["outbounds"][0]["streamSettings"]["xhttpSettings"]["mode"], "packet-up");
        if let Some(bin) = xray_bin() {
            let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join("test-tmp")
                .join(format!("xray-{}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("не удалось создать тестовую папку");
            let path = dir.join("xray.json");
            std::fs::write(&path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
            let out = crate::util::run_cmd(
                &bin,
                &["run", "-test", "-config", path.to_str().unwrap()],
                std::time::Duration::from_secs(20),
            )
            .unwrap();
            assert!(out.success, "{}", out.combined_tail(20));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn xray_reality_ws_builds() {
        let mut p = vless_xhttp();
        if let NodeConfig::Vless(v) = &mut p.config {
            v.transport.kind = TransportKind::Ws;
            v.transport.path = Some("/ws".into());
            v.transport.host = Some("x.example.com".into());
            v.tls.reality_enabled = true;
            v.tls.reality_public_key = Some("pub".into());
            v.tls.reality_short_id = Some("ab".into());
        }
        let cfg = build_xray_config(&p, 23457).unwrap();
        let ss = &cfg["outbounds"][0]["streamSettings"];
        assert_eq!(ss["security"], "reality");
        assert_eq!(ss["realitySettings"]["publicKey"], "pub");
        assert_eq!(ss["wsSettings"]["path"], "/ws");
    }

    #[test]
    fn xray_resolves_server_before_tun_can_hijack_dns() {
        let mut p = vless_xhttp();
        p.profile.server = "localhost".into();
        p.profile.port = 443;
        let cfg = build_xray_config(&p, 23458).unwrap();
        let vnext = &cfg["outbounds"][0]["settings"]["vnext"][0];
        assert!(
            vnext["address"].as_str().unwrap().parse::<std::net::IpAddr>().is_ok(),
            "адрес сервера Xray должен быть IP: {}",
            vnext["address"]
        );
        // Адрес TCP-соединения заменён, но идентификация сервера не изменилась.
        assert_eq!(cfg["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"], "x.example.com");
        assert_eq!(
            cfg["outbounds"][0]["streamSettings"]["xhttpSettings"]["host"],
            "x.example.com"
        );
    }

    #[test]
    fn xray_rejects_other_protocols() {
        let p = ProfileInternal::new(
            "p".into(),
            "H".into(),
            "h.example.com".into(),
            443,
            NodeConfig::Hysteria2(Hysteria2Config {
                password: "pw".into(),
                ..Default::default()
            }),
            ProfileSource::Import,
            None,
            None,
        );
        assert!(build_xray_config(&p, 12345).is_err());
    }
}
