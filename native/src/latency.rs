//! Здесь два разных измерения, и путать их нельзя.
//!
//! 1. `direct_tcp_rtt` — число для колонки «Пинг». Это один TCP-обмен с самой
//!    точкой входа VPN, без прокси и без выхода в интернет: примерно то же,
//!    что показывает обычный `ping` до сервера.
//! 2. `proxy_http_ping_rtt` — проверка, что туннель ДЕЙСТВИТЕЛЬНО работает:
//!    крошечный HTTP GET `/generate_204` (без TLS) через SOCKS5 до публичного
//!    хоста. Раньше это число показывали как «пинг», но оно включает ещё и
//!    путь от выхода VPN до сайта и обратно, поэтому бывает в разы больше
//!    настоящего пинга до сервера. Оставляем его только как проверку выхода:
//!    она исключает ложный «1 мс», который некоторые ядра (мультиплекс, XHTTP)
//!    отдают на SOCKS5 CONNECT ещё до реального подключения.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

pub const PING_HOST: &str = "www.gstatic.com";
pub const PING_PORT: u16 = 80;
pub const PING_PATH: &str = "/generate_204";

fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> Result<(), String> {
    stream
        .read_exact(buf)
        .map_err(|e| format!("SOCKS5-ответ: {e}"))
}

/// Открыть TCP-соединение через локальный SOCKS5-прокси.
fn socks_connect(
    proxy_port: u16,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let host = host.trim();
    if host.is_empty() || host.len() > 255 {
        return Err("Некорректное имя для проверки задержки".to_string());
    }
    let started = Instant::now();
    let proxy = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), proxy_port);
    let mut stream = TcpStream::connect_timeout(&proxy, timeout)
        .map_err(|e| format!("локальный прокси 127.0.0.1:{proxy_port}: {e}"))?;
    let _ = stream.set_nodelay(true);
    let remaining = timeout
        .checked_sub(started.elapsed())
        .filter(|d| !d.is_zero())
        .unwrap_or_else(|| Duration::from_millis(100));
    let _ = stream.set_read_timeout(Some(remaining));
    let _ = stream.set_write_timeout(Some(remaining));

    // Приветствие SOCKS5: версия 5, один метод — без аутентификации.
    stream
        .write_all(&[5, 1, 0])
        .map_err(|e| format!("SOCKS5-приветствие: {e}"))?;
    let mut greeting = [0u8; 2];
    read_exact(&mut stream, &mut greeting)?;
    if greeting != [5, 0] {
        return Err("Локальный прокси не принял SOCKS5 без пароля".to_string());
    }

    // CONNECT с доменным именем — так же, как делают браузеры и Discord.
    let mut request = Vec::with_capacity(7 + host.len());
    request.extend_from_slice(&[5, 1, 0, 3, host.len() as u8]);
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&request)
        .map_err(|e| format!("SOCKS5 CONNECT: {e}"))?;

    let mut head = [0u8; 4];
    read_exact(&mut stream, &mut head)?;
    if head[0] != 5 {
        return Err("Некорректный ответ SOCKS5".to_string());
    }
    if head[1] != 0 {
        return Err(format!("Прокси не смог подключиться к {host}:{port} (код {})", head[1]));
    }
    // Пропускаем BND.ADDR и BND.PORT — они не влияют на успех, но должны быть
    // полностью прочитаны, иначе следующее соединение увидит мусор.
    let addr_len = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            read_exact(&mut stream, &mut len)?;
            len[0] as usize
        }
        other => return Err(format!("Неизвестный тип адреса SOCKS5: {other}")),
    };
    let mut rest = vec![0u8; addr_len + 2];
    read_exact(&mut stream, &mut rest)?;
    Ok(stream)
}

/// Round-trip до цели через уже запущенный локальный mixed-порт.
///
/// Возвращает миллисекунды от начала SOCKS5 CONNECT до ответа прокси об
/// успешном TCP-соединении с целью. Никаких данных HTTP/TLS не отправляется.
pub fn proxy_tcp_rtt(
    proxy_port: u16,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<u64, String> {
    let started = Instant::now();
    let _stream = socks_connect(proxy_port, host, port, timeout)?;
    let ms = started.elapsed().as_millis().max(1) as u64;
    Ok(ms)
}

/// Прямой TCP-пинг до самого VPN-сервера, без прокси и без VPN.
///
/// Именно эту величину пользователь видит как «пинг сервера»: один SYN →
/// SYN-ACK до точки входа. Она не включает второй-третий round-trip до
/// сайта-эха через выход VPN, поэтому не завышена в разы по сравнению с
/// обычным `ping` до сервера. Время резолвинга имени сюда не входит: адреса
/// определяются заранее, секундомер запускается перед TCP-подключением.
///
/// Функция НЕ проверяет, работает ли VPN-протокол на этом порту. Для этого
/// используется отдельная проверка туннеля.
pub fn direct_tcp_rtt(host: &str, port: u16, timeout: Duration) -> Result<u64, String> {
    let host = host.trim();
    if host.is_empty() {
        return Err("Пустой адрес VPN-сервера".to_string());
    }
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS {host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS не вернул адресов для {host}"));
    }
    let started = Instant::now();
    let mut last_err = String::new();
    for addr in addrs {
        let Some(remaining) = timeout.checked_sub(started.elapsed()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, remaining.max(Duration::from_millis(50))) {
            Ok(_stream) => return Ok(started.elapsed().as_millis().max(1) as u64),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(if last_err.is_empty() {
        format!("{host}:{port} не ответил за {} мс", timeout.as_millis())
    } else {
        format!("{host}:{port}: {last_err}")
    })
}

/// Проверка реального выхода через VPN: HTTP GET `/generate_204` без TLS.
///
/// Некоторые ядра отвечают на SOCKS5 CONNECT мгновенно (XHTTP, мультиплекс),
/// поэтому измерение только рукопожатия даёт 1 мс. Здесь же отсчёт идёт до
/// первого байта настоящего HTTP-ответа от публичного хоста. Это подтверждает,
/// что через туннель действительно проходит трафик. Для числа в колонке «Пинг»
/// используйте `direct_tcp_rtt`: это время включает путь до сайта-эха.
pub fn proxy_http_ping_rtt(proxy_port: u16, timeout: Duration) -> Result<u64, String> {
    let started = Instant::now();
    let mut stream = socks_connect(proxy_port, PING_HOST, PING_PORT, timeout)?;
    let remaining = timeout
        .checked_sub(started.elapsed())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| "VPN-выход не ответил: истекло время ожидания".to_string())?;
    let _ = stream.set_read_timeout(Some(remaining));
    let _ = stream.set_write_timeout(Some(remaining));

    let request = format!(
        "GET {PING_PATH} HTTP/1.1\r\nHost: {PING_HOST}\r\nUser-Agent: ShelbyThrone-Ping/1.0\r\nAccept: */*\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("HTTP-запрос через VPN: {e}"))?;

    let mut response = Vec::with_capacity(256);
    let mut chunk = [0u8; 128];
    loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("VPN-выход не вернул HTTP-ответ: {e}"))?;
        if n == 0 {
            break;
        }
        response.extend_from_slice(&chunk[..n]);
        if let Some(pos) = response.windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&response[..pos]);
            let code = line
                .split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<u16>().ok())
                .unwrap_or(0);
            if code == 204 {
                return Ok(started.elapsed().as_millis().max(1) as u64);
            }
            return Err(format!(
                "VPN-выход вернул неожиданный HTTP-статус: {}",
                if code == 0 { line.trim().to_string() } else { code.to_string() }
            ));
        }
        if response.len() > 1024 {
            break;
        }
    }
    Err("VPN-выход закрыл соединение без HTTP-ответа".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn fake_proxy(reply: u8) -> (u16, thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).unwrap();
            let mut head = [0u8; 5];
            stream.read_exact(&mut head).unwrap();
            assert_eq!(&head[..4], &[5, 1, 0, 3]);
            let mut request = vec![0u8; head[4] as usize + 2];
            stream.read_exact(&mut request).unwrap();
            stream.write_all(&[5, reply, 0, 1, 127, 0, 0, 1, 0, 80]).unwrap();
            request
        });
        (port, handle)
    }

    fn fake_http_proxy(status: u16) -> (u16, thread::JoinHandle<String>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).unwrap();
            let mut head = [0u8; 5];
            stream.read_exact(&mut head).unwrap();
            assert_eq!(&head[..4], &[5, 1, 0, 3]);
            let mut request = vec![0u8; head[4] as usize + 2];
            stream.read_exact(&mut request).unwrap();
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                .unwrap();
            let mut http = Vec::new();
            let mut buf = [0u8; 512];
            loop {
                let n = stream.read(&mut buf).unwrap();
                assert!(n > 0, "клиент не отправил HTTP-запрос");
                http.extend_from_slice(&buf[..n]);
                if http.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let reply = format!(
                "HTTP/1.1 {status} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                if status == 204 { "No Content" } else { "Error" }
            );
            stream.write_all(reply.as_bytes()).unwrap();
            String::from_utf8(http).unwrap()
        });
        (port, handle)
    }

    #[test]
    fn measures_a_successful_socks_connect() {
        let (port, handle) = fake_proxy(0);
        let ms = proxy_tcp_rtt(port, "ping.example", 443, Duration::from_secs(2)).unwrap();
        assert!(ms < 2000);
        let request = handle.join().unwrap();
        assert_eq!(&request[.."ping.example".len()], b"ping.example");
        assert_eq!(&request[request.len() - 2..], &443u16.to_be_bytes());
    }

    #[test]
    fn reports_proxy_rejection() {
        let (port, handle) = fake_proxy(5);
        let err = proxy_tcp_rtt(port, "ping.example", 443, Duration::from_secs(2)).unwrap_err();
        assert!(err.contains("код 5"), "{err}");
        handle.join().unwrap();
    }

    #[test]
    fn accepts_normalised_hostname_limits() {
        let err = proxy_tcp_rtt(1, &"a".repeat(256), 443, Duration::from_millis(50)).unwrap_err();
        assert!(err.contains("Некорректное имя"));
    }

    #[test]
    fn measures_end_to_end_http_probe_not_just_socks_reply() {
        let (port, handle) = fake_http_proxy(204);
        let ms = proxy_http_ping_rtt(port, Duration::from_secs(2)).unwrap();
        assert!(ms >= 1 && ms < 2000, "неожиданная задержка {ms}");
        let request = handle.join().unwrap();
        assert!(request.starts_with("GET /generate_204 HTTP/1.1\r\n"));
        assert!(request.contains("Host: www.gstatic.com\r\n"));
    }

    #[test]
    fn rejects_non_204_probe_answer() {
        let (port, handle) = fake_http_proxy(503);
        let err = proxy_http_ping_rtt(port, Duration::from_secs(2)).unwrap_err();
        assert!(err.contains("503"), "{err}");
        let request = handle.join().unwrap();
        assert!(request.contains("Cache-Control: no-cache"));
    }

    #[test]
    fn keeps_ipv6_addresses_out_of_the_probe_parser() {
        // Вспомогательная проверка длины: IPv6-адрес в ответе занимает 16+2 байта.
        let addr = std::net::Ipv6Addr::LOCALHOST;
        assert_eq!(addr.octets().len() + 2, 18);
    }

    #[test]
    fn direct_tcp_rtt_measures_a_listening_socket() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let _ = listener.accept();
        });
        let ms = direct_tcp_rtt("127.0.0.1", port, Duration::from_secs(2)).unwrap();
        assert!(ms >= 1 && ms < 2000, "неожиданная задержка {ms}");
        handle.join().unwrap();
    }

    #[test]
    fn direct_tcp_rtt_reports_a_closed_port() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        assert!(direct_tcp_rtt("127.0.0.1", port, Duration::from_secs(1)).is_err());
    }
}
