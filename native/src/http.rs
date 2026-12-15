//! Минимальный HTTP-клиент (ureq + native-tls/SChannel на Windows): загрузка подписок,
//! Clash API, проверки мастера.

use std::sync::Arc;
use std::time::Duration;
use std::io::Read;

pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

fn read_response(resp: ureq::Response) -> Result<HttpResponse, String> {
    let status = resp.status();
    let body = resp
        .into_string()
        .map_err(|e| format!("Ошибка чтения HTTP-ответа: {e}"))?;
    Ok(HttpResponse { status, body })
}

/// Сборка агента с явным TLS-коннектором native-tls (иначе ureq без фичи rustls не умеет HTTPS).
fn build_agent(
    timeout: Duration,
    user_agent: Option<&str>,
    proxy_url: Option<&str>,
) -> Result<ureq::Agent, String> {
    let mut builder = ureq::AgentBuilder::new().timeout(timeout);
    match ureq::native_tls::TlsConnector::new() {
        Ok(connector) => {
            builder = builder.tls_connector(Arc::new(connector));
        }
        Err(e) => {
            return Err(format!("Не удалось инициализировать TLS (SChannel): {e}"));
        }
    }
    if let Some(ua) = user_agent {
        builder = builder.user_agent(ua);
    }
    if let Some(p) = proxy_url {
        let proxy = ureq::Proxy::new(p)
            .map_err(|e| format!("Некорректный адрес прокси {p}: {e}"))?;
        builder = builder.proxy(proxy);
    }
    Ok(builder.build())
}

fn call_get(agent: &ureq::Agent, url: &str) -> Result<HttpResponse, String> {
    match agent.get(url).call() {
        Ok(resp) => read_response(resp),
        Err(ureq::Error::Status(code, resp)) => {
            let status = code;
            let body = resp.into_string().unwrap_or_default();
            Ok(HttpResponse { status, body })
        }
        Err(ureq::Error::Transport(t)) => Err(t.to_string()),
    }
}

/// Обычный GET с таймаутом. HTTP-ошибки (4xx/5xx) возвращаются как Ok со статусом.
pub fn get(url: &str, timeout: Duration, user_agent: Option<&str>) -> Result<HttpResponse, String> {
    let agent = build_agent(timeout, user_agent, None)?;
    call_get(&agent, url)
}

/// Бинарная загрузка (например, `.srs` и `.json` релизов) без преобразования в UTF-8.
pub fn get_bytes(url: &str, timeout: Duration, user_agent: Option<&str>) -> Result<Vec<u8>, String> {
    let agent = build_agent(timeout, user_agent, None)?;
    match agent.get(url).call() {
        Ok(resp) => {
            let mut buf = Vec::new();
            resp.into_reader()
                .read_to_end(&mut buf)
                .map_err(|e| format!("Ошибка чтения ответа: {e}"))?;
            Ok(buf)
        }
        Err(ureq::Error::Status(code, _)) => Err(format!("HTTP {code}")),
        Err(ureq::Error::Transport(t)) => Err(t.to_string()),
    }
}

/// GET через локальный HTTP-прокси (CONNECT для https).
pub fn get_via_proxy(
    url: &str,
    proxy_url: &str,
    timeout: Duration,
) -> Result<HttpResponse, String> {
    let agent = build_agent(timeout, Some("ShelbyThrone/1.0"), Some(proxy_url))?;
    call_get(&agent, url)
}
