//! Локальный SOCKS5-помощник для Discord.
//!
//! Зачем он нужен: force-proxy (DLL для Discord) умеет только SOCKS5. Чтобы голос
//! Discord шёл через VPN без TUN, помощник принимает SOCKS5 и для каждого нового
//! соединения (а для UDP — динамически, по пакетам) сначала пробует основной
//! VPN-inbound ShelbyThrone на 127.0.0.1:<vpn-port>, а если его нет — идёт напрямую.
//! В отличие от outbound-группы `urltest`, здесь приоритет именно у VPN, а не у
//! более быстрого маршрута.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
    UdpSocket,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(700);
const VPN_CONNECT_TIMEOUT: Duration = Duration::from_millis(400);
/// Кэш DNS для UDP-ассоциации. Не вечный: после смены VPN/DNS ответ может
/// устареть, а WinAPI-кэш мог уже очистить основной процесс.
const DIRECT_DNS_TTL: Duration = Duration::from_secs(60);

#[derive(Clone, Debug)]
enum Target {
    Ip(SocketAddr),
    Domain(String, u16),
}

struct Logger {
    file: Option<Mutex<File>>,
}

impl Logger {
    fn new(path: Option<&str>) -> Arc<Self> {
        let file = path.and_then(|p| File::create(p).ok()).map(Mutex::new);
        Arc::new(Self { file })
    }

    fn info(&self, msg: &str) {
        if let Some(file) = &self.file {
            if let Ok(mut f) = file.lock() {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let _ = writeln!(f, "[{now}] {msg}");
                let _ = f.flush();
            }
        }
    }
}

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.first().map(String::as_str) == Some("--launch-phoenix") {
        if let Err(e) = launch_phoenix_client(&raw_args[1..]) {
            let log = std::env::var_os("LOCALAPPDATA")
                .map(std::path::PathBuf::from)
                .map(|p| p.join("droute").join("shelby-launch-error.log"));
            if let Some(log) = log {
                if let Some(parent) = log.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::write(log, format!("{e}\n"));
            }
            std::process::exit(1);
        }
        return;
    }
    let mut listen_port: u16 = 20810;
    let mut vpn_port: u16 = 20811;
    let mut log_path: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--listen" => {
                listen_port = args.next().and_then(|v| v.parse().ok()).unwrap_or(listen_port);
            }
            "--vpn" => {
                vpn_port = args.next().and_then(|v| v.parse().ok()).unwrap_or(vpn_port);
            }
            "--log" => log_path = args.next(),
            _ => {}
        }
    }
    let logger = Logger::new(log_path.as_deref());
    let listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listen_port);
    let vpn = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), vpn_port);
    logger.info(&format!("start listen={listen} vpn={vpn}"));
    let listener = match TcpListener::bind(listen) {
        Ok(l) => l,
        Err(e) => {
            logger.info(&format!("bind {listen}: {e}"));
            return;
        }
    };
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let vpn = vpn;
                let logger = logger.clone();
                thread::spawn(move || {
                    if let Err(e) = handle_client(stream, vpn, logger.clone()) {
                        logger.info(&format!("client error: {e}"));
                    }
                });
            }
            Err(e) => logger.info(&format!("accept: {e}")),
        }
    }
}

/// Ответвить выбранный Phoenix-корень от имени обычного ярлыка.
///
/// drun.exe читает цель из HKCU\Software\droute\launcher. Один общий drun не
/// умеет хранить несколько целей, поэтому ярлыки каждого установленного
/// Phoenix/ Sunbird передают сюда свой корень. Здесь цель обновляется перед
/// запуском, после чего стартует штатный drun со своими droute.dll и weave.
#[cfg(windows)]
fn launch_phoenix_client(args: &[String]) -> Result<(), String> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    let root = args
        .first()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "не передан каталог Discord Phoenix".to_string())?;
    let root = std::fs::canonicalize(root).unwrap_or_else(|_| std::path::PathBuf::from(root));
    if !root.is_dir() {
        return Err(format!("каталог Discord Phoenix не найден: {}", root.display()));
    }
    let sunbird = args.get(1).map(|s| s == "1").unwrap_or(false);
    let root_text = root.to_string_lossy().to_string();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (launcher, _) = hkcu
        .create_subkey(r"Software\droute\launcher")
        .map_err(|e| format!("не удалось открыть настройки droute: {e}"))?;
    launcher
        .set_value("LaunchTarget", &1u32)
        .map_err(|e| format!("LaunchTarget: {e}"))?;
    launcher
        .set_value("CustomDiscordDirectory", &root_text)
        .map_err(|e| format!("CustomDiscordDirectory: {e}"))?;
    launcher
        .set_value("DiscordBranch", &0u32)
        .map_err(|e| format!("DiscordBranch: {e}"))?;
    launcher
        .set_value("UseSunbird", &(if sunbird { 1u32 } else { 0u32 }))
        .map_err(|e| format!("UseSunbird: {e}"))?;

    let drun = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .ok_or_else(|| "LOCALAPPDATA не задан".to_string())?
        .join("droute")
        .join("drun.exe");
    if !drun.is_file() {
        return Err(format!("не найден {}", drun.display()));
    }
    let mut cmd = std::process::Command::new(&drun);
    cmd.current_dir(drun.parent().unwrap_or(&root))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("не удалось запустить {}: {e}", drun.display()))
}

#[cfg(not(windows))]
fn launch_phoenix_client(_args: &[String]) -> Result<(), String> {
    Err("запуск Discord Phoenix поддерживается только в Windows".to_string())
}

fn handle_client(mut stream: TcpStream, vpn: SocketAddr, logger: Arc<Logger>) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    socks_greeting(&mut stream)?;
    let (cmd, target) = read_request(&mut stream)?;
    match cmd {
        0x01 => handle_connect(stream, target, vpn, logger),
        0x03 => handle_udp_associate(stream, vpn, logger),
        _ => {
            let _ = send_reply(&mut stream, 0x07, None);
            Ok(())
        }
    }
}

fn socks_greeting(stream: &mut TcpStream) -> io::Result<()> {
    let mut h = [0u8; 2];
    stream.read_exact(&mut h)?;
    if h[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not socks5"));
    }
    let mut methods = vec![0u8; h[1] as usize];
    stream.read_exact(&mut methods)?;
    if !methods.contains(&0) {
        stream.write_all(&[5, 0xff])?;
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "no no-auth method"));
    }
    stream.write_all(&[5, 0])?;
    Ok(())
}

fn read_u16(stream: &mut TcpStream) -> io::Result<u16> {
    let mut b = [0u8; 2];
    stream.read_exact(&mut b)?;
    Ok(u16::from_be_bytes(b))
}

fn read_request(stream: &mut TcpStream) -> io::Result<(u8, Target)> {
    let mut h = [0u8; 4];
    stream.read_exact(&mut h)?;
    if h[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad request version"));
    }
    let target = read_target(stream, h[3])?;
    Ok((h[1], target))
}

fn read_target(stream: &mut TcpStream, atyp: u8) -> io::Result<Target> {
    match atyp {
        0x01 => {
            let mut a = [0u8; 4];
            stream.read_exact(&mut a)?;
            let port = read_u16(stream)?;
            Ok(Target::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(a)), port)))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            let mut host = vec![0u8; len[0] as usize];
            stream.read_exact(&mut host)?;
            let port = read_u16(stream)?;
            Ok(Target::Domain(String::from_utf8_lossy(&host).into_owned(), port))
        }
        0x04 => {
            let mut a = [0u8; 16];
            stream.read_exact(&mut a)?;
            let port = read_u16(stream)?;
            Ok(Target::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(a)), port)))
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "bad address type")),
    }
}

fn encode_target(target: &Target, out: &mut Vec<u8>) {
    match target {
        Target::Ip(SocketAddr::V4(addr)) => {
            out.push(0x01);
            out.extend_from_slice(&addr.ip().octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        Target::Ip(SocketAddr::V6(addr)) => {
            out.push(0x04);
            out.extend_from_slice(&addr.ip().octets());
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
        Target::Domain(host, port) => {
            let bytes = host.as_bytes();
            let len = bytes.len().min(255);
            out.push(0x03);
            out.push(len as u8);
            out.extend_from_slice(&bytes[..len]);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
}

fn send_reply(stream: &mut TcpStream, rep: u8, bind: Option<SocketAddr>) -> io::Result<()> {
    let addr = bind.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    let mut b = vec![5, rep, 0];
    encode_target(&Target::Ip(addr), &mut b);
    stream.write_all(&b)
}

fn handle_connect(
    mut client: TcpStream,
    target: Target,
    vpn: SocketAddr,
    logger: Arc<Logger>,
) -> io::Result<()> {
    match vpn_tcp_connect(vpn, &target) {
        VpnTcp::Connected(mut upstream) => {
            let bind = upstream.local_addr().ok();
            send_reply(&mut client, 0, bind)?;
            logger.info(&format!("tcp vpn {target:?}"));
            relay_tcp(client, upstream)
        }
        VpnTcp::Rejected(rep) => {
            let _ = send_reply(&mut client, rep, None);
            Ok(())
        }
        VpnTcp::Unavailable => match direct_tcp_connect(&target) {
            Ok(mut upstream) => {
                let bind = upstream.local_addr().ok();
                send_reply(&mut client, 0, bind)?;
                logger.info(&format!("tcp direct {target:?}"));
                relay_tcp(client, upstream)
            }
            Err(_) => {
                let _ = send_reply(&mut client, 0x05, None);
                Ok(())
            }
        },
    }
}

enum VpnTcp {
    Connected(TcpStream),
    Rejected(u8),
    Unavailable,
}

fn vpn_tcp_connect(vpn: SocketAddr, target: &Target) -> VpnTcp {
    let mut stream = match TcpStream::connect_timeout(&vpn, VPN_CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(_) => return VpnTcp::Unavailable,
    };
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    if stream.write_all(&[5, 1, 0]).is_err() {
        return VpnTcp::Unavailable;
    }
    let mut greet = [0u8; 2];
    if stream.read_exact(&mut greet).is_err() || greet != [5, 0] {
        return VpnTcp::Unavailable;
    }
    let mut req = vec![5, 1, 0];
    encode_target(target, &mut req);
    if stream.write_all(&req).is_err() {
        return VpnTcp::Unavailable;
    }
    let mut head = [0u8; 4];
    if stream.read_exact(&mut head).is_err() || head[0] != 5 {
        return VpnTcp::Unavailable;
    }
    if read_target(&mut stream, head[3]).is_err() {
        return VpnTcp::Unavailable;
    }
    if head[1] != 0 {
        return VpnTcp::Rejected(head[1]);
    }
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    VpnTcp::Connected(stream)
}

fn direct_tcp_connect(target: &Target) -> io::Result<TcpStream> {
    match target {
        Target::Ip(addr) => TcpStream::connect_timeout(addr, Duration::from_secs(5)),
        Target::Domain(host, port) => {
            let addrs = (host.as_str(), *port).to_socket_addrs()?;
            let mut last = None;
            for a in addrs {
                match TcpStream::connect_timeout(&a, Duration::from_secs(5)) {
                    Ok(s) => return Ok(s),
                    Err(e) => last = Some(e),
                }
            }
            Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "dns")))
        }
    }
}

fn relay_tcp(mut client: TcpStream, mut upstream: TcpStream) -> io::Result<()> {
    let mut client_reader = client.try_clone()?;
    let mut upstream_writer = upstream.try_clone()?;
    let t = thread::spawn(move || {
        let _ = io::copy(&mut client_reader, &mut upstream_writer);
        let _ = upstream_writer.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    let _ = t.join();
    Ok(())
}

struct VpnUdp {
    control: TcpStream,
    socket: UdpSocket,
    relay: SocketAddr,
}

impl VpnUdp {
    fn alive(&mut self) -> bool {
        let mut b = [0u8; 1];
        match self.control.read(&mut b) {
            Ok(0) => false,
            Ok(_) => true,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => true,
            Err(_) => false,
        }
    }
}

fn establish_vpn_udp(vpn: SocketAddr) -> io::Result<VpnUdp> {
    let mut control = TcpStream::connect_timeout(&vpn, VPN_CONNECT_TIMEOUT)?;
    control.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    control.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    control.write_all(&[5, 1, 0])?;
    let mut greet = [0u8; 2];
    control.read_exact(&mut greet)?;
    if greet != [5, 0] {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "vpn socks greeting"));
    }
    // UDP ASSOCIATE 0.0.0.0:0
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])?;
    let mut head = [0u8; 4];
    control.read_exact(&mut head)?;
    if head[0] != 5 || head[1] != 0 {
        return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "vpn udp associate"));
    }
    let relay = match read_target(&mut control, head[3])? {
        Target::Ip(addr) => addr,
        Target::Domain(host, port) => {
            let mut addrs = (host.as_str(), port).to_socket_addrs()?;
            addrs.next().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "vpn udp relay"))?
        }
    };
    control.set_nonblocking(true)?;
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.set_nonblocking(true)?;
    Ok(VpnUdp { control, socket, relay })
}

fn encode_udp_header(addr: &SocketAddr, out: &mut Vec<u8>) {
    out.extend_from_slice(&[0, 0, 0]);
    match addr {
        SocketAddr::V4(a) => {
            out.push(1);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
        SocketAddr::V6(a) => {
            out.push(4);
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.port().to_be_bytes());
        }
    }
}

fn parse_udp_target(data: &[u8]) -> Option<(Target, usize)> {
    if data.len() < 4 || data[0] != 0 || data[1] != 0 || data[2] != 0 {
        return None;
    }
    match data[3] {
        0x01 if data.len() >= 10 => {
            let ip = Ipv4Addr::new(data[4], data[5], data[6], data[7]);
            let port = u16::from_be_bytes([data[8], data[9]]);
            Some((Target::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 10))
        }
        0x03 if data.len() >= 5 => {
            let len = data[4] as usize;
            let end = 5 + len;
            if data.len() < end + 2 {
                return None;
            }
            let host = String::from_utf8_lossy(&data[5..end]).into_owned();
            let port = u16::from_be_bytes([data[end], data[end + 1]]);
            Some((Target::Domain(host, port), end + 2))
        }
        0x04 if data.len() >= 22 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([data[20], data[21]]);
            Some((Target::Ip(SocketAddr::new(IpAddr::V6(ip), port)), 22))
        }
        _ => None,
    }
}

fn resolve_direct(target: &Target) -> Option<SocketAddr> {
    match target {
        Target::Ip(addr) if addr.is_ipv4() => Some(*addr),
        Target::Ip(_) => None,
        Target::Domain(host, port) => (host.as_str(), *port)
            .to_socket_addrs()
            .ok()?
            .find(|a| a.is_ipv4()),
    }
}

fn resolve_direct_cached(
    target: &Target,
    cache: &mut HashMap<(String, u16), (SocketAddr, Instant)>,
    now: Instant,
) -> SocketAddr {
    let unspecified = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    match target {
        Target::Domain(host, port) => {
            let key = (host.clone(), *port);
            if let Some((addr, expires)) = cache.get(&key) {
                if *expires > now {
                    return *addr;
                }
            }
            cache.remove(&key);
            match resolve_direct(target) {
                Some(addr) => {
                    cache.insert(key, (addr, now + DIRECT_DNS_TTL));
                    addr
                }
                // Ошибку DNS не запоминаем: иначе после возврата сети или
                // смены VPN голос останется без адреса до перезапуска Discord.
                None => unspecified,
            }
        }
        Target::Ip(_) => resolve_direct(target).unwrap_or(unspecified),
    }
}

fn handle_udp_associate(
    mut control: TcpStream,
    vpn: SocketAddr,
    logger: Arc<Logger>,
) -> io::Result<()> {
    let client_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let client_relay = client_sock.local_addr()?;
    send_reply(&mut control, 0, Some(client_relay))?;

    let stop = Arc::new(AtomicBool::new(false));
    {
        let mut ctl = control.try_clone()?;
        let stop = stop.clone();
        thread::spawn(move || {
            let mut b = [0u8; 1];
            loop {
                match ctl.read(&mut b) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            stop.store(true, Ordering::Relaxed);
        });
    }

    client_sock.set_nonblocking(true)?;
    let direct_sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    direct_sock.set_nonblocking(true)?;

    let mut client_addr: Option<SocketAddr> = None;
    let mut vpn_udp: Option<VpnUdp> = None;
    let mut last_vpn_attempt = Instant::now() - Duration::from_secs(10);
    let mut dns_cache: HashMap<(String, u16), (SocketAddr, Instant)> = HashMap::new();
    let mut buf = [0u8; 65535];
    let mut out = [0u8; 65535];

    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if vpn_udp.is_none() && last_vpn_attempt.elapsed() >= Duration::from_secs(2) {
            last_vpn_attempt = Instant::now();
            if let Ok(v) = establish_vpn_udp(vpn) {
                logger.info("udp vpn on");
                vpn_udp = Some(v);
                dns_cache.clear();
            }
        }
        let mut vpn_lost = false;
        if let Some(v) = vpn_udp.as_mut() {
            if !v.alive() {
                vpn_lost = true;
            }
        }
        if vpn_lost {
            logger.info("udp vpn off");
            vpn_udp = None;
            // При выходе из VPN сразу берём адреса у DNS текущего маршрута,
            // а не используем ответы, полученные через выключенный туннель.
            dns_cache.clear();
        }

        // Клиент -> SOCKS5 UDP.
        while let Ok((n, src)) = client_sock.recv_from(&mut buf) {
            if client_addr.is_none() {
                client_addr = Some(src);
            }
            if Some(src) != client_addr {
                continue;
            }
            let datagram = &buf[..n];
            let mut sent_via_vpn = false;
            if let Some(v) = vpn_udp.as_mut() {
                if v.socket.send_to(datagram, v.relay).is_ok() {
                    sent_via_vpn = true;
                } else {
                    vpn_lost = true;
                }
            }
            if vpn_lost {
                vpn_udp = None;
                logger.info("udp vpn send failed");
            }
            if sent_via_vpn {
                continue;
            }
            if let Some((target, start)) = parse_udp_target(datagram) {
                let dest = resolve_direct_cached(&target, &mut dns_cache, Instant::now());
                if dest.ip() != IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
                    let _ = direct_sock.send_to(&datagram[start..], dest);
                }
            }
        }

        // Прямые ответы -> клиенту с SOCKS5-заголовком.
        while let Ok((n, src)) = direct_sock.recv_from(&mut out) {
            if let Some(ca) = client_addr {
                let mut packet = Vec::with_capacity(n + 22);
                encode_udp_header(&src, &mut packet);
                packet.extend_from_slice(&out[..n]);
                let _ = client_sock.send_to(&packet, ca);
            }
        }

        // Ответы VPN уже приходят с SOCKS5-заголовком.
        if let Some(v) = vpn_udp.as_mut() {
            while let Ok((n, _)) = v.socket.recv_from(&mut out) {
                if let Some(ca) = client_addr {
                    let _ = client_sock.send_to(&out[..n], ca);
                }
            }
        }

        thread::sleep(Duration::from_millis(4));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_dns_cache_is_not_used_after_vpn_switch() {
        let mut cache = HashMap::new();
        let target = Target::Domain("localhost".to_string(), 443);
        let now = Instant::now();
        let stale = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 9), 443));
        cache.insert(
            ("localhost".to_string(), 443),
            (stale, now + Duration::from_millis(1)),
        );

        let fresh = resolve_direct_cached(&target, &mut cache, now + DIRECT_DNS_TTL);
        assert_ne!(
            fresh, stale,
            "просроченный адрес из старого VPN не должен использоваться"
        );
        let (cached, expires) = cache
            .get(&("localhost".to_string(), 443))
            .expect("новый адрес закэширован");
        assert_eq!(*cached, fresh);
        assert!(*expires > now + DIRECT_DNS_TTL);
        assert_eq!(
            resolve_direct_cached(&target, &mut cache, now + DIRECT_DNS_TTL),
            fresh,
            "свежий адрес переиспользуется до истечения TTL"
        );
    }
}
