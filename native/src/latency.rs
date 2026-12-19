//! Задержка сервера по схеме Forkop.
//!
//! «Пинг» — это время второго HTTPS HEAD-запроса к check URL через собственный
//! туннель проверяемого профиля. Первый запрос открывает соединение и выполняет
//! TLS-рукопожатие; замер идёт только по уже готовому соединению. Так работает
//! включённое в Forkop «Точное измерение задержки» (`unified_delay`): в число
//! входит путь до VPN-сервера, работа VPN-протокола и ответ сайта, но не
//! установка соединения и рукопожатия. Поэтому «пинг» получается заметно больше
//! прямого TCP RTT до точки входа, зато совпадает с задержкой, которую Forkop
//! показывает для того же сервера.
//!
//! Остальные параметры также повторяют Forkop: check URL
//! `https://www.gstatic.com/generate_204`, ожидаемый статус Any (подходит любой
//! полученный HTTP-статус), интервал проверки 5 минут, таймаут запроса 5 секунд.
//! Для каждого неактивного профиля проверка идёт через его временный туннель,
//! для активного — через уже подключённый локальный mixed-порт.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use url::Url;

/// Check URL из настроек fallback Forkop.
pub const CHECK_URL: &str = "https://www.gstatic.com/generate_204";
/// Как часто обновляется показанный пользователю пинг.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// Таймаут проверки (включая подключение к check URL и получение ответа).
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(5);
/// Версия методики, сохранённая рядом с замером в profiles.json. Замеры
/// версии 1.1.0 (прямой TCP) помечены нулём и сразу пересчитываются после
/// обновления, даже если tested_at ещё свежий.
pub const LATENCY_SCHEME_VERSION: u32 = 2;

const MAX_HEAD_BYTES: usize = 64 * 1024;
const PROBE_USER_AGENT: &str = "ShelbyThrone-Ping/1.1";

struct HttpsTunnel {
    tls: ureq::native_tls::TlsStream<DeadlineTcp>,
    /// Байты, прочитанные из потока сверх очередного заголовка ответа.
    pending: Vec<u8>,
}

/// TCP-поток с общим дедлайном на всю проверку: настройка, CONNECT, TLS и оба
/// запроса. Forkop задаёт `Check timeout` на всю проверку, а не отдельный
/// таймаут на каждое чтение.
#[derive(Debug)]
struct DeadlineTcp {
    inner: TcpStream,
    deadline: Instant,
}

impl DeadlineTcp {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "истёк таймаут проверки"))
    }
}

impl Read for DeadlineTcp {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.set_read_timeout(Some(self.remaining()?))?;
        self.inner.read(buf)
    }
}

impl Write for DeadlineTcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.set_write_timeout(Some(self.remaining()?))?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl HttpsTunnel {
    /// Открыть CONNECT-туннель через локальный mixed-порт и выполнить TLS.
    /// Время установки соединения и рукопожатия в точный пинг не входит.
    fn open(proxy_port: u16, target: &Url, timeout: Duration) -> Result<Self, String> {
        let host = target
            .host_str()
            .ok_or_else(|| "В URL проверки нет имени хоста".to_string())?;
        let port = target
            .port_or_known_default()
            .ok_or_else(|| "В URL проверки нет порта".to_string())?;
        let deadline = Instant::now() + timeout;
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, proxy_port));
        let inner = TcpStream::connect_timeout(&address, timeout)
            .map_err(|e| format!("локальный прокси 127.0.0.1:{proxy_port}: {e}"))?;
        let _ = inner.set_nodelay(true);
        let mut stream = DeadlineTcp { inner, deadline };

        let authority = format!("{host}:{port}");
        let connect = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {PROBE_USER_AGENT}\r\nProxy-Connection: keep-alive\r\n\r\n"
        );
        stream
            .write_all(connect.as_bytes())
            .map_err(|e| format!("CONNECT через локальный прокси: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("CONNECT через локальный прокси: {e}"))?;

        let mut buffer = Vec::new();
        let head = read_head(&mut stream, &mut buffer, "ответ прокси на CONNECT")?;
        let status = parse_status(&head)?;
        if status != 200 {
            return Err(format!(
                "локальный прокси отклонил CONNECT к {authority}: HTTP {status}"
            ));
        }
        // После ответа CONNECT прокси не должен присылать ничего до ClientHello.
        if !buffer.is_empty() {
            return Err("локальный прокси прислал лишние байты после CONNECT".to_string());
        }

        let connector = ureq::native_tls::TlsConnector::new()
            .map_err(|e| format!("Не удалось инициализировать TLS для проверки: {e}"))?;
        let tls = connector
            .connect(host, stream)
            .map_err(|e| format!("TLS-рукопожатие с {host}: {e}"))?;
        Ok(Self {
            tls,
            pending: Vec::new(),
        })
    }

    fn send_head(&mut self, target: &Url, label: &str) -> Result<(), String> {
        let host = target
            .host_str()
            .ok_or_else(|| "В URL проверки нет имени хоста".to_string())?;
        let host_header = match target.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        let mut path = target.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(query) = target.query() {
            path.push('?');
            path.push_str(query);
        }
        let request = format!(
            "HEAD {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {PROBE_USER_AGENT}\r\nAccept: */*\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n"
        );
        self.tls
            .write_all(request.as_bytes())
            .map_err(|e| format!("{label}: отправка HEAD: {e}"))?;
        self.tls
            .flush()
            .map_err(|e| format!("{label}: отправка HEAD: {e}"))
    }

    fn read_status(&mut self, label: &str) -> Result<u16, String> {
        let head = read_head(&mut self.tls, &mut self.pending, label)?;
        parse_status(&head)
    }
}

/// Прочитать HTTP-заголовки до пустой строки. Лишние байты остаются в `buffer`
/// для следующего ответа на том же соединении.
fn read_head(reader: &mut impl Read, buffer: &mut Vec<u8>, label: &str) -> Result<String, String> {
    loop {
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..end]).into_owned();
            buffer.drain(..end + 4);
            return Ok(head);
        }
        if buffer.len() > MAX_HEAD_BYTES {
            return Err(format!("{label}: слишком большой HTTP-заголовок"));
        }
        let mut chunk = [0u8; 4096];
        let n = reader
            .read(&mut chunk)
            .map_err(|e| format!("{label}: ожидание HTTP-ответа: {e}"))?;
        if n == 0 {
            return Err(format!("{label}: соединение закрыто без HTTP-ответа"));
        }
        buffer.extend_from_slice(&chunk[..n]);
    }
}

/// Разобрать стартовую строку HTTP-ответа. Принимается любой трёхзначный
/// статус: Forkop использует `Expected status: Any`.
fn parse_status(head: &str) -> Result<u16, String> {
    let line = head.lines().next().unwrap_or("").trim_end_matches('\r');
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let status = parts.next().and_then(|value| value.parse::<u16>().ok());
    match (version.starts_with("HTTP/"), status) {
        (true, Some(code)) if (100..=599).contains(&code) => Ok(code),
        _ => Err(format!("некорректная стартовая строка HTTP: {line:?}")),
    }
}

fn parse_https_url(url: &str) -> Result<Url, String> {
    let target = Url::parse(url).map_err(|e| format!("Некорректный URL проверки задержки: {e}"))?;
    if target.scheme() != "https" {
        return Err("Проверка задержки поддерживает только HTTPS URL".to_string());
    }
    if target.host_str().is_none() {
        return Err("В URL проверки нет имени хоста".to_string());
    }
    Ok(target)
}

/// Измерить «точную задержку» через локальный HTTP-прокси.
///
/// Первый HEAD открывает туннель, выполняет TLS-рукопожатие и потому не
/// учитывается. Возвращаются миллисекунды второго HEAD через уже открытое
/// соединение — от отправки запроса до полученных заголовков ответа. Любой
/// HTTP-статус считается успешной проверкой (Forkop: `Expected status: Any`).
/// Подготовка временного ядра и первый запрос в результат не входят.
pub fn proxy_check_rtt(proxy_port: u16, url: &str, timeout: Duration) -> Result<u64, String> {
    let target = parse_https_url(url.trim())?;
    let mut tunnel = HttpsTunnel::open(proxy_port, &target, timeout)?;
    // Прогрев: открыть соединение, выполнить TLS и получить первый ответ.
    // Ошибка уже здесь означает, что туннель или выход не работают — ложного
    // пинга не будет.
    tunnel.send_head(&target, "прогрев проверки")?;
    tunnel.read_status("прогрев проверки")?;

    let started = Instant::now();
    tunnel.send_head(&target, "HTTPS-проверка через VPN")?;
    let _status = tunnel.read_status("HTTPS-проверка через VPN")?;
    Ok(started.elapsed().as_millis().max(1) as u64)
}

/// Один HEAD-запрос через прокси для быстрого health-check автопереключения.
///
/// В отличие от `proxy_check_rtt`, здесь не нужен второй замер: монитору важно
/// лишь подтвердить, что через активный туннель проходит реальный HTTPS-ответ.
pub fn proxy_health_check(proxy_port: u16, url: &str, timeout: Duration) -> Result<u16, String> {
    let target = parse_https_url(url.trim())?;
    let mut tunnel = HttpsTunnel::open(proxy_port, &target, timeout)?;
    tunnel.send_head(&target, "HTTPS-проверка через VPN")?;
    tunnel
        .read_status("HTTPS-проверка через VPN")
        .map_err(|e| format!("HTTPS-проверка через VPN не удалась: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn measurement_parameters_match_forkop_fallback() {
        assert_eq!(CHECK_URL, "https://www.gstatic.com/generate_204");
        assert_eq!(CHECK_INTERVAL, Duration::from_secs(300));
        assert_eq!(CHECK_TIMEOUT, Duration::from_secs(5));
    }

    #[test]
    fn accepts_any_http_status() {
        for (line, expected) in [
            ("HTTP/1.1 204 No Content", 204),
            ("HTTP/1.1 302 Found", 302),
            ("HTTP/1.1 418 I'm a teapot", 418),
            ("HTTP/1.1 503 Service Unavailable", 503),
        ] {
            assert_eq!(parse_status(line).unwrap(), expected);
        }
        assert!(parse_status("not an http response").is_err());
        assert!(parse_status("HTTP/1.1 999 Weird").is_err());
    }

    #[test]
    fn keeps_the_next_response_after_reading_headers() {
        // Два ответа пришли одним чтением: второй не должен потеряться.
        let wire = b"HTTP/1.1 204 No Content\r\nX-Test: 1\r\n\r\nHTTP/1.1 418 Teapot\r\n\r\n";
        let mut reader: &[u8] = wire;
        let mut buffer = Vec::new();
        let first = read_head(&mut reader, &mut buffer, "test").unwrap();
        assert_eq!(parse_status(&first).unwrap(), 204);
        let second = read_head(&mut reader, &mut buffer, "test").unwrap();
        assert_eq!(parse_status(&second).unwrap(), 418);
        assert!(buffer.is_empty());
    }

    #[test]
    fn rejects_incomplete_headers_and_closed_stream() {
        let mut reader: &[u8] = b"HTTP/1.1 204 No Content\r\n";
        let mut buffer = Vec::new();
        assert!(read_head(&mut reader, &mut buffer, "test").is_err());
    }

    #[test]
    fn requires_an_https_check_url() {
        assert!(parse_https_url("http://check.invalid/generate_204").is_err());
        assert!(parse_https_url("").is_err());
        let target = parse_https_url(CHECK_URL).unwrap();
        assert_eq!(target.host_str(), Some("www.gstatic.com"));
        assert_eq!(target.path(), "/generate_204");
    }

    #[test]
    fn reports_an_unavailable_local_proxy() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        assert!(proxy_check_rtt(port, CHECK_URL, Duration::from_millis(200)).is_err());
        assert!(proxy_health_check(port, CHECK_URL, Duration::from_millis(200)).is_err());
    }
}
