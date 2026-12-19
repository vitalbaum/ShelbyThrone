//! In-process Discord transport hook.
//!
//! The DLL is loaded into Discord processes by ShelbyThrone. It redirects
//! Winsock TCP and UDP traffic to the local ShelbyThrone SOCKS5 gateway. It
//! never creates a TUN adapter and never changes the Windows system proxy.
//!
//! Configuration is a single line in `shelby-discord-proxy.cfg` next to the
//! DLL: `port=20810`.

#![allow(non_snake_case, non_camel_case_types)]

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Mutex, Once, OnceLock};
use std::time::{Duration, Instant};

use minhook::MinHook;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, SetLastError, HANDLE, HMODULE};
use windows_sys::Win32::Networking::WinSock::*;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Diagnostics::Debug::{FlushInstructionCache, WriteProcessMemory};
use windows_sys::Win32::System::IO::{OVERLAPPED, OVERLAPPED_ENTRY};
use windows_sys::Win32::System::LibraryLoader::{
    DisableThreadLibraryCalls, GetModuleFileNameW, GetModuleHandleW, GetProcAddress, LoadLibraryW,
};
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, VirtualProtect, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE,
    PAGE_EXECUTE_READWRITE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{
    CreateThread, GetCurrentProcess, GetCurrentProcessId, QueueUserAPC, ResumeThread,
    CREATE_SUSPENDED, PROCESS_INFORMATION, STARTUPINFOW,
};

const DLL_PROCESS_ATTACH: u32 = 1;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);

static MODULE: AtomicUsize = AtomicUsize::new(0);
static GATEWAY_PORT: AtomicU16 = AtomicU16::new(0);
static BYPASS_PRIVATE: AtomicBool = AtomicBool::new(true);
static INIT: Once = Once::new();
static ENTRY_ADDRESS: AtomicUsize = AtomicUsize::new(0);
static ENTRY_ORIGINAL: AtomicUsize = AtomicUsize::new(0);
static ENTRY_PROTECT: AtomicUsize = AtomicUsize::new(0);
static mut ENTRY_BYTES: [u8; 14] = [0; 14];
static REALS: OnceLock<Reals> = OnceLock::new();
static UDP: OnceLock<Mutex<HashMap<usize, UdpState>>> = OnceLock::new();
static SEEN_SENDTO: AtomicBool = AtomicBool::new(false);
static SEEN_TCP_CONNECT: AtomicBool = AtomicBool::new(false);
static SEEN_WSA_CONNECT: AtomicBool = AtomicBool::new(false);
static SEEN_WSA_SENDTO: AtomicBool = AtomicBool::new(false);
static SEEN_UDP_SEND: AtomicBool = AtomicBool::new(false);
static SEEN_WSA_SENDMSG: AtomicBool = AtomicBool::new(false);
static SEEN_WSA_RECVMSG: AtomicBool = AtomicBool::new(false);
static SEEN_WSA_RECVMSG_RESULT: AtomicBool = AtomicBool::new(false);
static WSARECVMSG_ORIG: AtomicUsize = AtomicUsize::new(0);
static CONNECTEX_ORIG: AtomicUsize = AtomicUsize::new(0);
static RECV_DIAG_LEFT: AtomicUsize = AtomicUsize::new(0);
static PENDING_OPS: OnceLock<Mutex<HashMap<usize, PendingOp>>> = OnceLock::new();
static NON_UDP: OnceLock<Mutex<HashSet<usize>>> = OnceLock::new();

type ConnectFn = unsafe extern "system" fn(SOCKET, *const SOCKADDR, i32) -> i32;
type WSAConnectFn = unsafe extern "system" fn(
    SOCKET,
    *const SOCKADDR,
    i32,
    *const WSABUF,
    *mut WSABUF,
    *const QOS,
    *const QOS,
) -> i32;
type SendtoFn =
    unsafe extern "system" fn(SOCKET, *const i8, i32, i32, *const SOCKADDR, i32) -> i32;
type RecvfromFn =
    unsafe extern "system" fn(SOCKET, *mut i8, i32, i32, *mut SOCKADDR, *mut i32) -> i32;
type CloseFn = unsafe extern "system" fn(SOCKET) -> i32;
type WsaSendToFn = unsafe extern "system" fn(
    SOCKET,
    *const WSABUF,
    u32,
    *mut u32,
    u32,
    *const SOCKADDR,
    i32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;
type WsaRecvFromFn = unsafe extern "system" fn(
    SOCKET,
    *const WSABUF,
    u32,
    *mut u32,
    *mut u32,
    *mut SOCKADDR,
    *mut i32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;
type SendFn = unsafe extern "system" fn(SOCKET, *const i8, i32, i32) -> i32;
type RecvFn = unsafe extern "system" fn(SOCKET, *mut i8, i32, i32) -> i32;
type WsaSendFn = unsafe extern "system" fn(
    SOCKET,
    *const WSABUF,
    u32,
    *mut u32,
    u32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;
type WsaRecvFn = unsafe extern "system" fn(
    SOCKET,
    *const WSABUF,
    u32,
    *mut u32,
    *mut u32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;
type WsaSendMsgFn = unsafe extern "system" fn(
    SOCKET,
    *const WSAMSG,
    u32,
    *mut u32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;
/// `WSARecvMsg` isn't exported by name. Winsock returns its address through
/// `WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER)`, so the original lives here
/// instead of in the `Reals` table filled by `GetProcAddress`.
type WsaRecvMsgFn = unsafe extern "system" fn(
    SOCKET,
    *mut WSAMSG,
    *mut u32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;
type ConnectExFn = unsafe extern "system" fn(
    SOCKET,
    *const SOCKADDR,
    i32,
    *const c_void,
    u32,
    *mut u32,
    *mut OVERLAPPED,
) -> i32;
type GqcsFn = unsafe extern "system" fn(
    HANDLE,
    *mut u32,
    *mut usize,
    *mut *mut OVERLAPPED,
    u32,
) -> i32;
type GqcsExFn = unsafe extern "system" fn(
    HANDLE,
    *mut OVERLAPPED_ENTRY,
    u32,
    *mut u32,
    u32,
    i32,
) -> i32;
type GetOverlappedResultFn =
    unsafe extern "system" fn(HANDLE, *const OVERLAPPED, *mut u32, i32) -> i32;
type WsaGetOverlappedResultFn =
    unsafe extern "system" fn(SOCKET, *const OVERLAPPED, *mut u32, i32, *mut u32) -> i32;
type CreateProcessWFn = unsafe extern "system" fn(
    *const u16,
    *mut u16,
    *const SECURITY_ATTRIBUTES,
    *const SECURITY_ATTRIBUTES,
    i32,
    u32,
    *const c_void,
    *const u16,
    *const STARTUPINFOW,
    *mut PROCESS_INFORMATION,
) -> i32;

#[derive(Clone, Copy)]
struct Reals {
    connect: ConnectFn,
    wsa_connect: WSAConnectFn,
    sendto: SendtoFn,
    recvfrom: RecvfromFn,
    close: CloseFn,
    wsa_send_to: WsaSendToFn,
    wsa_recv_from: WsaRecvFromFn,
    send: SendFn,
    recv: RecvFn,
    wsa_send: WsaSendFn,
    wsa_recv: WsaRecvFn,
    wsa_send_msg: WsaSendMsgFn,
    gqcs: GqcsFn,
    gqcs_ex: GqcsExFn,
    get_overlapped_result: GetOverlappedResultFn,
    wsa_get_overlapped_result: WsaGetOverlappedResultFn,
    create_process: CreateProcessWFn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Target {
    family: u16,
    port: [u8; 2],
    addr: [u8; 16],
}

impl Target {
    unsafe fn from_raw(name: *const SOCKADDR, namelen: i32) -> Option<Self> {
        if name.is_null() || namelen < 2 {
            return None;
        }
        let family = (*name).sa_family;
        if family == AF_INET && namelen >= std::mem::size_of::<SOCKADDR_IN>() as i32 {
            let p = name.cast::<SOCKADDR_IN>();
            let b = (*p).sin_addr.S_un.S_un_b;
            let mut addr = [0u8; 16];
            addr[..4].copy_from_slice(&[b.s_b1, b.s_b2, b.s_b3, b.s_b4]);
            Some(Self {
                family,
                port: (*p).sin_port.to_ne_bytes(),
                addr,
            })
        } else if family == AF_INET6 && namelen >= std::mem::size_of::<SOCKADDR_IN6>() as i32 {
            let p = name.cast::<SOCKADDR_IN6>();
            Some(Self {
                family,
                port: (*p).sin6_port.to_ne_bytes(),
                addr: (*p).sin6_addr.u.Byte,
            })
        } else {
            None
        }
    }

    fn is_bypass(&self) -> bool {
        self.is_bypass_with(BYPASS_PRIVATE.load(Ordering::Relaxed))
    }

    fn is_bypass_with(&self, bypass_private: bool) -> bool {
        if self.family == AF_INET {
            let a = self.addr;
            let private = a[0] == 10
                || (a[0] == 172 && (16..=31).contains(&a[1]))
                || (a[0] == 192 && a[1] == 168);
            a[0] == 0
                || a[0] == 127
                || (a[0] == 169 && a[1] == 254)
                || (private && bypass_private)
                || a[0] >= 224
        } else if self.family == AF_INET6 {
            let a = self.addr;
            let is_zero = a.iter().all(|b| *b == 0);
            let is_loopback = a[..15].iter().all(|b| *b == 0) && a[15] == 1;
            let is_unique_local = (a[0] & 0xfe) == 0xfc;
            let is_link_local = a[0] == 0xfe && (a[1] & 0xc0) == 0x80;
            let is_multicast = a[0] == 0xff;
            let mapped_private = a[..10].iter().all(|b| *b == 0)
                && a[10] == 0xff
                && a[11] == 0xff
                && (a[12] == 10
                    || (a[12] == 172 && (16..=31).contains(&a[13]))
                    || (a[12] == 192 && a[13] == 168)
                    || a[12] == 127);
            is_zero
                || is_loopback
                || (is_unique_local && bypass_private)
                || is_link_local
                || is_multicast
                || (mapped_private && bypass_private)
        } else {
            true
        }
    }

    fn write_socks(&self, out: &mut Vec<u8>) {
        if self.family == AF_INET {
            out.push(0x01);
            out.extend_from_slice(&self.addr[..4]);
        } else {
            out.push(0x04);
            out.extend_from_slice(&self.addr);
        }
        out.extend_from_slice(&self.port);
    }

    fn from_socks_udp(packet: &[u8]) -> Option<(usize, Self)> {
        if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
            return None;
        }
        match packet[3] {
            0x01 if packet.len() >= 10 => {
                let mut addr = [0u8; 16];
                addr[..4].copy_from_slice(&packet[4..8]);
                Some((
                    10,
                    Self {
                        family: AF_INET,
                        port: [packet[8], packet[9]],
                        addr,
                    },
                ))
            }
            0x04 if packet.len() >= 22 => {
                let mut addr = [0u8; 16];
                addr.copy_from_slice(&packet[4..20]);
                Some((
                    22,
                    Self {
                        family: AF_INET6,
                        port: [packet[20], packet[21]],
                        addr,
                    },
                ))
            }
            _ => None,
        }
    }

    unsafe fn write_to(&self, name: *mut SOCKADDR, namelen: *mut i32) -> bool {
        if name.is_null() || namelen.is_null() {
            return false;
        }
        let available = *namelen;
        if self.family == AF_INET {
            let needed = std::mem::size_of::<SOCKADDR_IN>() as i32;
            if available < needed {
                return false;
            }
            let mut sa: SOCKADDR_IN = std::mem::zeroed();
            sa.sin_family = AF_INET;
            sa.sin_port = u16::from_ne_bytes(self.port);
            sa.sin_addr.S_un.S_un_b.s_b1 = self.addr[0];
            sa.sin_addr.S_un.S_un_b.s_b2 = self.addr[1];
            sa.sin_addr.S_un.S_un_b.s_b3 = self.addr[2];
            sa.sin_addr.S_un.S_un_b.s_b4 = self.addr[3];
            ptr::write_unaligned(name.cast::<SOCKADDR_IN>(), sa);
            *namelen = needed;
            true
        } else if self.family == AF_INET6 {
            let needed = std::mem::size_of::<SOCKADDR_IN6>() as i32;
            if available < needed {
                return false;
            }
            let mut sa: SOCKADDR_IN6 = std::mem::zeroed();
            sa.sin6_family = AF_INET6;
            sa.sin6_port = u16::from_ne_bytes(self.port);
            sa.sin6_addr.u.Byte = self.addr;
            ptr::write_unaligned(name.cast::<SOCKADDR_IN6>(), sa);
            *namelen = needed;
            true
        } else {
            false
        }
    }

    fn matches_sockaddr(&self, name: *const SOCKADDR, namelen: i32) -> bool {
        let Some(other) = (unsafe { Self::from_raw(name, namelen) }) else {
            return false;
        };
        other.family == self.family && other.port == self.port && other.addr == self.addr
    }
}

#[derive(Clone, Copy)]
struct UdpState {
    control: SOCKET,
    relay: SOCKADDR_IN,
    /// Local endpoint of the application's UDP socket. Duplicate handles
    /// (WSADuplicateSocket / DuplicateHandle) share this endpoint but have
    /// different SOCKET values, so it is the identity of the association.
    local: Option<Target>,
    /// Original destination of a connected UDP socket. Windows applications
    /// (including WebRTC) often call connect() once and then send/recv without
    /// a destination. We connect the real socket to our local relay instead
    /// and remember the real peer here.
    remote: Option<Target>,
}

fn udp_map() -> &'static Mutex<HashMap<usize, UdpState>> {
    UDP.get_or_init(|| Mutex::new(HashMap::new()))
}

unsafe fn socket_local_endpoint(s: SOCKET) -> Option<Target> {
    let mut storage: SOCKADDR_STORAGE = std::mem::zeroed();
    let mut len = std::mem::size_of::<SOCKADDR_STORAGE>() as i32;
    if getsockname(
        s,
        (&mut storage as *mut SOCKADDR_STORAGE).cast::<SOCKADDR>(),
        &mut len,
    ) != 0
    {
        return None;
    }
    Target::from_raw(
        (&storage as *const SOCKADDR_STORAGE).cast::<SOCKADDR>(),
        len,
    )
}

fn reals() -> Option<&'static Reals> {
    REALS.get()
}

fn recv_diag() -> bool {
    let left = RECV_DIAG_LEFT.load(Ordering::Relaxed);
    left != 0 && RECV_DIAG_LEFT.fetch_sub(1, Ordering::Relaxed) != 0
}

fn module_dir() -> Option<PathBuf> {
    let module = MODULE.load(Ordering::Relaxed) as HMODULE;
    if module.is_null() {
        return None;
    }
    let mut buf = [0u16; 32768];
    let n = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 {
        return None;
    }
    let path = PathBuf::from(std::ffi::OsString::from_wide(&buf[..n as usize]));
    path.parent().map(PathBuf::from)
}

fn log(message: &str) {
    let Some(dir) = module_dir() else { return };
    let path = dir.join("shelby-discord-proxy.log");
    let pid = unsafe { GetCurrentProcessId() };
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "[{pid}] {message}");
    }
}

fn gateway_port() -> u16 {
    GATEWAY_PORT.load(Ordering::Relaxed)
}

fn gateway_addr() -> SOCKADDR_IN {
    let mut sa: SOCKADDR_IN = unsafe { std::mem::zeroed() };
    sa.sin_family = AF_INET;
    sa.sin_port = gateway_port().to_be();
    sa.sin_addr.S_un.S_un_b = IN_ADDR_0_0 {
        s_b1: 127,
        s_b2: 0,
        s_b3: 0,
        s_b4: 1,
    };
    sa
}

unsafe fn wait_socket(s: SOCKET, write: bool, timeout: Duration) -> bool {
    let mut set: FD_SET = std::mem::zeroed();
    set.fd_count = 1;
    set.fd_array[0] = s;
    let tv = TIMEVAL {
        tv_sec: timeout.as_secs().min(i32::MAX as u64) as i32,
        tv_usec: timeout.subsec_micros() as i32,
    };
    let rc = if write {
        select(0, ptr::null_mut(), &mut set, ptr::null_mut(), &tv)
    } else {
        select(0, &mut set, ptr::null_mut(), ptr::null_mut(), &tv)
    };
    rc > 0
}

fn remaining(deadline: Instant) -> Option<Duration> {
    deadline.checked_duration_since(Instant::now())
}

unsafe fn send_all(s: SOCKET, mut data: &[u8]) -> Result<(), i32> {
    let r = reals().ok_or(0)?;
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    while !data.is_empty() {
        let n = (r.send)(s, data.as_ptr().cast(), data.len() as i32, 0);
        if n > 0 {
            data = &data[n as usize..];
            continue;
        }
        let err = WSAGetLastError();
        if err == WSAEWOULDBLOCK || err == WSAEINTR || err == WSAEINPROGRESS {
            let Some(left) = remaining(deadline) else { return Err(WSAETIMEDOUT) };
            if !wait_socket(s, true, left) {
                return Err(WSAETIMEDOUT);
            }
            continue;
        }
        return Err(err);
    }
    Ok(())
}

unsafe fn recv_exact(s: SOCKET, out: &mut [u8]) -> Result<(), i32> {
    let r = reals().ok_or(0)?;
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let mut pos = 0usize;
    while pos < out.len() {
        let n = (r.recv)(s, out.as_mut_ptr().add(pos).cast(), (out.len() - pos) as i32, 0);
        if n > 0 {
            pos += n as usize;
            continue;
        }
        let err = WSAGetLastError();
        if err == WSAEWOULDBLOCK || err == WSAEINTR || err == WSAEINPROGRESS {
            let Some(left) = remaining(deadline) else { return Err(WSAETIMEDOUT) };
            if !wait_socket(s, false, left) {
                return Err(WSAETIMEDOUT);
            }
            continue;
        }
        return Err(if n == 0 { WSAECONNRESET } else { err });
    }
    Ok(())
}

unsafe fn tcp_through_gateway(s: SOCKET, target: Target) -> Result<(), i32> {
    let r = reals().ok_or(WSAENOTSOCK)?;
    let gw = gateway_addr();
    let n = (r.connect)(
        s,
        (&gw as *const SOCKADDR_IN).cast::<SOCKADDR>(),
        std::mem::size_of::<SOCKADDR_IN>() as i32,
    );
    if n != 0 {
        let err = WSAGetLastError();
        if err != WSAEWOULDBLOCK && err != WSAEINPROGRESS {
            return Err(err);
        }
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        loop {
            let Some(left) = remaining(deadline) else { return Err(WSAETIMEDOUT) };
            if wait_socket(s, true, left) {
                let mut soerr = 0i32;
                let mut len = std::mem::size_of::<i32>() as i32;
                let _ = getsockopt(
                    s,
                    SOL_SOCKET,
                    SO_ERROR,
                    (&mut soerr as *mut i32).cast(),
                    &mut len,
                );
                if soerr == 0 {
                    break;
                }
                return Err(soerr);
            }
        }
    }
    send_all(s, &[5, 1, 0])?;
    let mut greeting = [0u8; 2];
    recv_exact(s, &mut greeting)?;
    if greeting != [5, 0] {
        return Err(WSAECONNREFUSED);
    }
    let mut request = Vec::with_capacity(22);
    request.extend_from_slice(&[5, 1, 0]);
    target.write_socks(&mut request);
    send_all(s, &request)?;
    let mut reply = [0u8; 4];
    recv_exact(s, &mut reply)?;
    if reply[0] != 5 || reply[1] != 0 {
        return Err(WSAECONNREFUSED);
    }
    let skip = match reply[3] {
        0x01 => 4usize,
        0x04 => 16usize,
        0x03 => {
            let mut len = [0u8; 1];
            recv_exact(s, &mut len)?;
            len[0] as usize
        }
        _ => return Err(WSAECONNREFUSED),
    };
    let mut tail = vec![0u8; skip + 2];
    recv_exact(s, &mut tail)?;
    Ok(())
}

unsafe fn create_udp_assoc() -> Result<UdpState, i32> {
    let r = reals().ok_or(WSAENOTSOCK)?;
    let control = socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP);
    if control == INVALID_SOCKET {
        return Err(WSAGetLastError());
    }
    let mut ok = false;
    let result = (|| -> Result<UdpState, i32> {
        let gw = gateway_addr();
        if (r.connect)(
            control,
            (&gw as *const SOCKADDR_IN).cast::<SOCKADDR>(),
            std::mem::size_of::<SOCKADDR_IN>() as i32,
        ) != 0
        {
            return Err(WSAGetLastError());
        }
        send_all(control, &[5, 1, 0])?;
        let mut greet = [0u8; 2];
        recv_exact(control, &mut greet)?;
        if greet != [5, 0] {
            return Err(WSAECONNREFUSED);
        }
        send_all(control, &[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])?;
        let mut reply = [0u8; 4];
        recv_exact(control, &mut reply)?;
        if reply[0] != 5 || reply[1] != 0 {
            return Err(WSAECONNREFUSED);
        }
        match reply[3] {
            0x01 => {
                let mut rest = [0u8; 6];
                recv_exact(control, &mut rest)?;
                let mut relay: SOCKADDR_IN = std::mem::zeroed();
                relay.sin_family = AF_INET;
                relay.sin_port = u16::from_ne_bytes([rest[4], rest[5]]);
                relay.sin_addr.S_un.S_un_b = IN_ADDR_0_0 {
                    s_b1: rest[0],
                    s_b2: rest[1],
                    s_b3: rest[2],
                    s_b4: rest[3],
                };
                ok = true;
                return Ok(UdpState {
                    control,
                    relay,
                    local: None,
                    remote: None,
                });
            }
            0x04 => {
                let mut rest = [0u8; 18];
                recv_exact(control, &mut rest)?;
                // The local helper always returns IPv4. Still consume an IPv6
                // reply cleanly, but there is no IPv6 relay socket in helper.
                return Err(WSAEAFNOSUPPORT);
            }
            _ => return Err(WSAECONNREFUSED),
        }
    })();
    if !ok {
        let _ = (r.close)(control);
    }
    result
}

unsafe fn ensure_udp_state(s: SOCKET) -> Option<UdpState> {
    if let Ok(map) = udp_map().lock() {
        if let Some(state) = map.get(&(s as usize)) {
            return Some(*state);
        }
    }
    // Rust/WebRTC transports often duplicate a UDP socket and issue I/O on
    // both handles. They share one local endpoint. Creating a second SOCKS
    // UDP association for the duplicate makes both relays deliver datagrams
    // to the same underlying socket, which mixes their SOCKS headers (and was
    // exactly what broke Phoenix/Sunbird RTC). Reuse the association by its
    // local endpoint instead.
    let local = socket_local_endpoint(s);
    if let Some(local) = local {
        if let Ok(mut map) = udp_map().lock() {
            if let Some(existing) = map
                .values()
                .find(|state| state.local == Some(local))
                .copied()
            {
                map.insert(s as usize, existing);
                drop(map);
                log(&format!(
                    "udp association reused s={s} local={local:?} relay={:?} control={}",
                    relay_target(&existing),
                    existing.control
                ));
                return Some(existing);
            }
        }
    }
    let mut fresh = match create_udp_assoc() {
        Ok(state) => state,
        Err(err) => {
            log(&format!("udp association failed: {err}"));
            return None;
        }
    };
    fresh.local = local;
    let mut map = udp_map().lock().ok()?;
    if let Some(existing) = map.get(&(s as usize)) {
        if let Some(r) = reals() {
            let _ = (r.close)(fresh.control);
        }
        return Some(*existing);
    }
    if let Some(local) = local {
        if let Some(existing) = map
            .values()
            .find(|state| state.local == Some(local))
            .copied()
        {
            if let Some(r) = reals() {
                let _ = (r.close)(fresh.control);
            }
            map.insert(s as usize, existing);
            drop(map);
            log(&format!(
                "udp association reused s={s} local={local:?} relay={:?} control={}",
                relay_target(&existing),
                existing.control
            ));
            return Some(existing);
        }
    }
    map.insert(s as usize, fresh);
    log(&format!(
        "udp association s={s} local={local:?} relay={:?} control={}",
        relay_target(&fresh),
        fresh.control
    ));
    Some(fresh)
}

unsafe fn udp_state(s: SOCKET) -> Option<UdpState> {
    let key = s as usize;
    if let Ok(map) = udp_map().lock() {
        if let Some(state) = map.get(&key) {
            return Some(*state);
        }
    }
    if NON_UDP
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .ok()
        .map(|set| set.contains(&key))
        .unwrap_or(false)
    {
        return None;
    }
    let mut kind = 0i32;
    let mut kind_len = std::mem::size_of::<i32>() as i32;
    if getsockopt(
        s,
        SOL_SOCKET,
        SO_TYPE,
        (&mut kind as *mut i32).cast(),
        &mut kind_len,
    ) != 0
        || kind != SOCK_DGRAM
    {
        if let Ok(mut set) = NON_UDP.get_or_init(|| Mutex::new(HashSet::new())).lock() {
            set.insert(key);
        }
        return None;
    }
    // Duplicate handle path: bind it to the existing association for the
    // same underlying local endpoint without opening another relay.
    let local = socket_local_endpoint(s)?;
    if let Ok(mut map) = udp_map().lock() {
        if let Some(existing) = map
            .values()
            .find(|state| state.local == Some(local))
            .copied()
        {
            map.insert(key, existing);
            return Some(existing);
        }
    }
    None
}

/// A receive is often posted *before* the first send on an unconnected UDP
/// socket (libuv/asyncio do this). If that receive bypassed the hook, the
/// first datagram from the helper would expose the raw SOCKS5 header. Start
/// the association here too, but only for datagram sockets.
unsafe fn receive_state(s: SOCKET) -> Result<Option<UdpState>, i32> {
    if let Some(state) = udp_state(s) {
        return Ok(Some(state));
    }
    if NON_UDP
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .ok()
        .map(|set| set.contains(&(s as usize)))
        .unwrap_or(false)
    {
        return Ok(None);
    }
    let mut kind = 0i32;
    let mut kind_len = std::mem::size_of::<i32>() as i32;
    if getsockopt(
        s,
        SOL_SOCKET,
        SO_TYPE,
        (&mut kind as *mut i32).cast(),
        &mut kind_len,
    ) != 0
        || kind != SOCK_DGRAM
    {
        if let Ok(mut set) = NON_UDP.get_or_init(|| Mutex::new(HashSet::new())).lock() {
            set.insert(s as usize);
        }
        return Ok(None);
    }
    match ensure_udp_state(s) {
        Some(state) => Ok(Some(state)),
        None => Err(WSAENETUNREACH),
    }
}

unsafe fn set_udp_remote(s: SOCKET, remote: Option<Target>) {
    if let Ok(mut map) = udp_map().lock() {
        let Some(control) = map.get(&(s as usize)).map(|state| state.control) else {
            return;
        };
        // A duplicated handle refers to the same underlying socket, so its
        // connection state is shared too.
        for state in map.values_mut() {
            if state.control == control {
                state.remote = remote;
            }
        }
    }
}

unsafe fn drop_udp_state(s: SOCKET) {
    let mut removed_control = None;
    if let Ok(mut map) = udp_map().lock() {
        let Some(control) = map.get(&(s as usize)).map(|state| state.control) else {
            return;
        };
        map.retain(|_, state| state.control != control);
        removed_control = Some(control);
    }
    if let Some(control) = removed_control {
        if let Some(r) = reals() {
            let _ = (r.close)(control);
        }
    }
}

fn socks_udp_packet(target: Target, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 22);
    out.extend_from_slice(&[0, 0, 0]);
    target.write_socks(&mut out);
    out.extend_from_slice(payload);
    out
}

unsafe fn send_wrapped_udp(s: SOCKET, data: &[u8], target: Target, flags: i32) -> Option<i32> {
    let state = ensure_udp_state(s)?;
    if !SEEN_UDP_SEND.swap(true, Ordering::Relaxed) {
        log(&format!(
            "udp via gateway target={target:?} relay_port={:?}",
            state.relay.sin_port.to_ne_bytes()
        ));
    }
    let packet = socks_udp_packet(target, data);
    let n = (reals()?.sendto)(
        s,
        packet.as_ptr().cast(),
        packet.len() as i32,
        flags,
        (&state.relay as *const SOCKADDR_IN).cast::<SOCKADDR>(),
        std::mem::size_of::<SOCKADDR_IN>() as i32,
    );
    Some(if n >= 0 { data.len() as i32 } else { n })
}

fn target_matches_relay(state: &UdpState, from: *mut SOCKADDR, fromlen: i32) -> bool {
    let relay = Target {
        family: AF_INET,
        port: state.relay.sin_port.to_ne_bytes(),
        addr: {
            let b = unsafe { state.relay.sin_addr.S_un.S_un_b };
            let mut a = [0u8; 16];
            a[..4].copy_from_slice(&[b.s_b1, b.s_b2, b.s_b3, b.s_b4]);
            a
        },
    };
    relay.matches_sockaddr(from, fromlen)
}

unsafe fn connect_detour(s: SOCKET, name: *const SOCKADDR, namelen: i32) -> i32 {
    let Some(r) = reals() else { return SOCKET_ERROR };
    let Some(target) = Target::from_raw(name, namelen) else {
        let rc = (r.connect)(s, name, namelen);
        // connect(AF_UNSPEC) or another family dissolves an association.
        if name.is_null() || (*name).sa_family == AF_UNSPEC {
            drop_udp_state(s);
        }
        return rc;
    };
    if !SEEN_TCP_CONNECT.swap(true, Ordering::Relaxed) {
        log(&format!(
            "TCP connect target={target:?} bypass={}",
            target.is_bypass()
        ));
    }
    if target.is_bypass() {
        // The old association is pointing at our relay. Reconnect the real
        // socket to the local destination and stop translating its datagrams.
        drop_udp_state(s);
        return (r.connect)(s, name, namelen);
    }
    let mut kind: i32 = 0;
    let mut kind_len = std::mem::size_of::<i32>() as i32;
    if getsockopt(
        s,
        SOL_SOCKET,
        SO_TYPE,
        (&mut kind as *mut i32).cast(),
        &mut kind_len,
    ) != 0
        || (kind != SOCK_STREAM && kind != SOCK_DGRAM)
    {
        return (r.connect)(s, name, namelen);
    }
    if kind == SOCK_DGRAM {
        let Some(state) = ensure_udp_state(s) else {
            WSASetLastError(WSAENETUNREACH);
            return SOCKET_ERROR;
        };
        let rc = (r.connect)(
            s,
            (&state.relay as *const SOCKADDR_IN).cast::<SOCKADDR>(),
            std::mem::size_of::<SOCKADDR_IN>() as i32,
        );
        if rc == 0 {
            set_udp_remote(s, Some(target));
        } else {
            let err = WSAGetLastError();
            drop_udp_state(s);
            WSASetLastError(err);
        }
        return rc;
    }
    match tcp_through_gateway(s, target) {
        Ok(()) => 0,
        Err(err) => {
            WSASetLastError(err);
            SOCKET_ERROR
        }
    }
}

unsafe fn wsa_connect_detour(
    s: SOCKET,
    name: *const SOCKADDR,
    namelen: i32,
    caller_data: *const WSABUF,
    callee_data: *mut WSABUF,
    sqos: *const QOS,
    gqos: *const QOS,
) -> i32 {
    let Some(r) = reals() else { return SOCKET_ERROR };
    if !SEEN_WSA_CONNECT.swap(true, Ordering::Relaxed) {
        log(&format!(
            "WSAConnect caller_data={} callee_data={} sqos={} gqos={}",
            !caller_data.is_null(),
            !callee_data.is_null(),
            !sqos.is_null(),
            !gqos.is_null()
        ));
    }
    if !name.is_null() && caller_data.is_null() && callee_data.is_null() && sqos.is_null() && gqos.is_null() {
        return connect_detour(s, name, namelen);
    }
    (r.wsa_connect)(s, name, namelen, caller_data, callee_data, sqos, gqos)
}

/// Winsock extension function used by modern async runtimes (including Rust
/// networking stacks) instead of plain `connect`. We hook the function
/// address returned by WSAIoctl just like WSARecvMsg, so callers that cached
/// the pointer earlier still pass through this detour.
///
/// The call is completed synchronously because the real SOCKS handshake has
/// to run over the same socket. Winsock explicitly allows a successful
/// overlapped call to complete inline; the caller must not wait on IOCP when
/// ConnectEx returns TRUE.
unsafe fn connect_ex_detour(
    s: SOCKET,
    name: *const SOCKADDR,
    namelen: i32,
    send_buffer: *const c_void,
    send_length: u32,
    bytes_sent: *mut u32,
    overlapped: *mut OVERLAPPED,
) -> i32 {
    let original_ptr = CONNECTEX_ORIG.load(Ordering::Relaxed) as usize;
    if original_ptr == 0 {
        WSASetLastError(WSAENOTCONN);
        return 0;
    }
    let Some(target) = Target::from_raw(name, namelen) else {
        let original: ConnectExFn = std::mem::transmute(original_ptr);
        let ok = original(
            s,
            name,
            namelen,
            send_buffer,
            send_length,
            bytes_sent,
            overlapped,
        );
        return if ok != 0 { 1 } else { 0 };
    };
    if target.is_bypass() {
        let original: ConnectExFn = std::mem::transmute(original_ptr);
        let ok = original(
            s,
            name,
            namelen,
            send_buffer,
            send_length,
            bytes_sent,
            overlapped,
        );
        return if ok != 0 { 1 } else { 0 };
    }
    if connect_detour(s, name, namelen) != 0 {
        return 0;
    }
    if !bytes_sent.is_null() {
        *bytes_sent = 0;
    }
    if send_length != 0 && !send_buffer.is_null() {
        let data = std::slice::from_raw_parts(send_buffer.cast::<u8>(), send_length as usize);
        match send_all(s, data) {
            Ok(()) => {
                if !bytes_sent.is_null() {
                    *bytes_sent = send_length;
                }
            }
            Err(err) => {
                WSASetLastError(err);
                return 0;
            }
        }
    }
    1
}

unsafe fn sendto_detour(
    s: SOCKET,
    buf: *const i8,
    len: i32,
    flags: i32,
    to: *const SOCKADDR,
    tolen: i32,
) -> i32 {
    let Some(r) = reals() else { return SOCKET_ERROR };
    if len < 0 || (len > 0 && buf.is_null()) {
        return (r.sendto)(s, buf, len, flags, to, tolen);
    }
    if to.is_null() {
        if let Some(state) = udp_state(s) {
            if let Some(remote) = state.remote {
                let data = if len == 0 {
                    &[][..]
                } else {
                    std::slice::from_raw_parts(buf.cast::<u8>(), len as usize)
                };
                if let Some(result) = send_wrapped_udp(s, data, remote, flags) {
                    return result;
                }
                WSASetLastError(WSAENETUNREACH);
                return SOCKET_ERROR;
            }
        }
        return (r.sendto)(s, buf, len, flags, to, tolen);
    }
    let Some(target) = Target::from_raw(to, tolen) else {
        return (r.sendto)(s, buf, len, flags, to, tolen);
    };
    if !SEEN_SENDTO.swap(true, Ordering::Relaxed) {
        log(&format!("sendto target={target:?} bypass={}", target.is_bypass()));
    }
    if target.is_bypass() {
        return (r.sendto)(s, buf, len, flags, to, tolen);
    }
    let data = std::slice::from_raw_parts(buf.cast::<u8>(), len as usize);
    if let Some(result) = send_wrapped_udp(s, data, target, flags) {
        return result;
    }
    WSASetLastError(WSAENETUNREACH);
    SOCKET_ERROR
}

unsafe fn recvfrom_detour(
    s: SOCKET,
    buf: *mut i8,
    len: i32,
    flags: i32,
    from: *mut SOCKADDR,
    fromlen: *mut i32,
) -> i32 {
    let Some(r) = reals() else { return SOCKET_ERROR };
    let state = match receive_state(s) {
        Ok(Some(state)) => state,
        Ok(None) => return (r.recvfrom)(s, buf, len, flags, from, fromlen),
        Err(error) => {
            WSASetLastError(error);
            return SOCKET_ERROR;
        }
    };
    if len < 0 || (len > 0 && buf.is_null()) {
        WSASetLastError(WSAEFAULT);
        return SOCKET_ERROR;
    }
    let mut scratch = vec![0u8; 65535];
    let datagram = match recv_datagram(s, &mut scratch, flags, &state) {
        Ok(d) => d,
        Err(e) => {
            WSASetLastError(e);
            return SOCKET_ERROR;
        }
    };
    if let Some(target) = datagram.decoded_target {
        if !from.is_null() && !fromlen.is_null() {
            let mut out_len = *fromlen;
            let _ = target.write_to(from, &mut out_len);
            *fromlen = out_len;
        }
    } else if !from.is_null() && !fromlen.is_null() {
        let available = *fromlen as usize;
        let n = available.min(datagram.source_len as usize);
        if n > 0 {
            ptr::copy_nonoverlapping(
                (&datagram.source as *const SOCKADDR_STORAGE).cast::<u8>(),
                from.cast::<u8>(),
                n,
            );
        }
        *fromlen = datagram.source_len;
    }
    let payload = &scratch[..datagram.payload_len];
    if payload.len() > len as usize {
        ptr::copy_nonoverlapping(payload.as_ptr(), buf.cast::<u8>(), len as usize);
        WSASetLastError(WSAEMSGSIZE);
        SOCKET_ERROR
    } else {
        ptr::copy_nonoverlapping(payload.as_ptr(), buf.cast::<u8>(), payload.len());
        payload.len() as i32
    }
}

struct UdpDatagram {
    payload_len: usize,
    source: SOCKADDR_STORAGE,
    source_len: i32,
    /// Present when the datagram came from the local SOCKS5 helper and the
    /// SOCKS5 header was stripped. It carries the real remote address.
    decoded_target: Option<Target>,
}

struct PendingOp {
    kind: PendingKind,
    completion: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
}

enum PendingKind {
    Send {
        /// Keeps the wrapped datagram's memory alive until the overlapped
        /// operation really completes.
        _packet: Vec<u8>,
        /// Winsock keeps the WSABUF array pointer until completion as well.
        _wsabuf: Box<WSABUF>,
        payload_len: u32,
    },
    Recv {
        shadow: Vec<u8>,
        _wsabuf: Box<WSABUF>,
        /// Buffer addresses/limits copied at call time. They remain the
        /// caller's receive buffers; only the WSABUF array itself may be a
        /// temporary whose lifetime is shorter than the overlapped request.
        segments: Vec<(usize, usize)>,
        from: usize,
        fromlen: usize,
        from_capacity: i32,
        connected: bool,
        relay: Target,
    },
    /// `WSARecvMsg` used by Discord's native RTC transport. Its shadow message
    /// owns every pointer Winsock can write to; the caller's WSAMSG and receive
    /// buffers are filled only from `finish_pending`, after the SOCKS5 header,
    /// source address and control data have been translated back.
    RecvMsg {
        shadow: Vec<u8>,
        _wsabuf: Box<WSABUF>,
        shadow_msg: Box<WSAMSG>,
        _shadow_name: Box<SOCKADDR_STORAGE>,
        _shadow_received: Box<u32>,
        _control: Vec<u64>,
        msg: usize,
        segments: Vec<(usize, usize)>,
        name: usize,
        name_capacity: i32,
        control: usize,
        control_capacity: u32,
        received: usize,
        connected: bool,
        relay: Target,
    },
}

// The raw pointers in WSABUF are addresses of live buffers owned by the
// pending operation. They are only dereferenced on the thread that completes
// the operation, never concurrently.
unsafe impl Send for PendingOp {}

fn pending_ops() -> &'static Mutex<HashMap<usize, PendingOp>> {
    PENDING_OPS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// IOCP-очередь процесса общая для всех Winsock- и файловых операций.
/// Приложение может класть туда свои пакеты, где `lpOverlapped` — не
/// указатель на OVERLAPPED, а произвольный токен. Поэтому сначала проверяем,
/// что завершение принадлежит операции, которую создал именно наш перехват.
fn pending_contains(overlapped: *const OVERLAPPED) -> bool {
    if overlapped.is_null() {
        return false;
    }
    pending_ops()
        .lock()
        .map(|map| map.contains_key(&(overlapped as usize)))
        .unwrap_or(false)
}

fn relay_target(state: &UdpState) -> Target {
    let b = unsafe { state.relay.sin_addr.S_un.S_un_b };
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&[b.s_b1, b.s_b2, b.s_b3, b.s_b4]);
    Target {
        family: AF_INET,
        port: state.relay.sin_port.to_ne_bytes(),
        addr,
    }
}

unsafe fn snapshot_wsabufs(buffers: *const WSABUF, count: u32) -> Vec<(usize, usize)> {
    if buffers.is_null() || count == 0 {
        return Vec::new();
    }
    std::slice::from_raw_parts(buffers, count as usize)
        .iter()
        .map(|b| (b.buf as usize, b.len as usize))
        .collect()
}

unsafe fn copy_segments_out(segments: &[(usize, usize)], mut source: &[u8]) {
    for &(ptr, len) in segments {
        if source.is_empty() {
            break;
        }
        if ptr == 0 || len == 0 {
            continue;
        }
        let n = source.len().min(len);
        ptr::copy_nonoverlapping(source.as_ptr(), ptr as *mut u8, n);
        source = &source[n..];
    }
}

struct PendingResult {
    transferred: u32,
    error: u32,
    completion: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
    handled: bool,
}

/// Translate a completed overlapped operation back to the caller's reality:
/// strip the SOCKS5 UDP header, restore the real peer address and report the
/// payload length rather than the length of the wrapper.
unsafe fn finish_pending(overlapped: *mut OVERLAPPED, transferred: u32, error: u32) -> PendingResult {
    let mut completion = None;
    let Some(op) = pending_ops()
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&(overlapped as usize)))
    else {
        return PendingResult {
            transferred,
            error,
            completion,
            handled: false,
        };
    };
    completion = op.completion;
    if error != 0 {
        return PendingResult {
            transferred,
            error,
            completion,
            handled: true,
        };
    }
    match op.kind {
        PendingKind::Send {
            _packet,
            _wsabuf,
            payload_len,
        } => {
            (*overlapped).InternalHigh = payload_len as usize;
            PendingResult {
                transferred: payload_len,
                error: 0,
                completion,
                handled: true,
            }
        }
        PendingKind::Recv {
            mut shadow,
            _wsabuf,
            segments,
            from,
            fromlen,
            from_capacity,
            connected,
            relay,
        } => {
            let n = (transferred as usize).min(shadow.len());
            let mut payload_len = n;
            let mut decoded: Option<Target> = None;
            let from_source = if from != 0 && fromlen != 0 {
                let from_ptr = from as *mut SOCKADDR;
                let flen = *(fromlen as *mut i32);
                Target::from_raw(from_ptr, flen)
            } else {
                None
            };
            if from_source == Some(relay) {
                if let Some((header, target)) = Target::from_socks_udp(&shadow[..n]) {
                    if header <= n {
                        payload_len = n - header;
                        decoded = Some(target);
                        ptr::copy(shadow.as_ptr().add(header), shadow.as_mut_ptr(), payload_len);
                    }
                }
            } else if connected {
                if let Some((header, target)) = Target::from_socks_udp(&shadow[..n]) {
                    if header <= n {
                        payload_len = n - header;
                        decoded = Some(target);
                        ptr::copy(shadow.as_ptr().add(header), shadow.as_mut_ptr(), payload_len);
                    }
                }
            }
            if recv_diag() {
                log(&format!(
                    "recv_diag finish Recv raw={n} source={from_source:?} decoded={decoded:?} connected={connected}"
                ));
            }
            if let Some(target) = decoded {
                if from != 0 && fromlen != 0 {
                    let from_ptr = from as *mut SOCKADDR;
                    let mut capacity = from_capacity;
                    let _ = target.write_to(from_ptr, &mut capacity);
                    *(fromlen as *mut i32) = capacity;
                }
                copy_segments_out(&segments, &shadow[..payload_len]);
                (*overlapped).InternalHigh = payload_len as usize;
                PendingResult {
                    transferred: payload_len as u32,
                    error: 0,
                    completion,
                    handled: true,
                }
            } else {
                // A normal (non-SOCKS) datagram can only arrive here for an
                // unconnected socket that also talks to local/bypass peers.
                copy_segments_out(&segments, &shadow[..n]);
                (*overlapped).InternalHigh = n;
                PendingResult {
                    transferred: n as u32,
                    error: 0,
                    completion,
                    handled: true,
                }
            }
        }
        PendingKind::RecvMsg {
            mut shadow,
            _wsabuf,
            shadow_msg,
            _shadow_name,
            _shadow_received,
            _control,
            msg,
            segments,
            name,
            name_capacity,
            control,
            control_capacity,
            received,
            connected,
            relay,
        } => {
            let n = (transferred as usize).min(shadow.len());
            let source_len = shadow_msg.namelen.max(0);
            let from_source = if source_len > 0 {
                Target::from_raw(
                    (&*_shadow_name as *const SOCKADDR_STORAGE).cast::<SOCKADDR>(),
                    source_len,
                )
            } else {
                None
            };
            let mut payload_len = n;
            let mut decoded: Option<Target> = None;
            if from_source == Some(relay) || connected {
                if let Some((header, target)) = Target::from_socks_udp(&shadow[..n]) {
                    if header <= n {
                        payload_len = n - header;
                        decoded = Some(target);
                        ptr::copy(shadow.as_ptr().add(header), shadow.as_mut_ptr(), payload_len);
                    }
                }
            }
            let caller_msg = msg as *mut WSAMSG;
            if !caller_msg.is_null() {
                (*caller_msg).dwFlags = shadow_msg.dwFlags;
                if name != 0 && name_capacity > 0 {
                    let name_ptr = name as *mut SOCKADDR;
                    if let Some(target) = decoded {
                        let mut capacity = name_capacity;
                        if target.write_to(name_ptr, &mut capacity) {
                            (*caller_msg).namelen = capacity;
                        }
                    } else if source_len > 0 {
                        let ncopy = (source_len as usize)
                            .min(name_capacity as usize)
                            .min(std::mem::size_of::<SOCKADDR_STORAGE>());
                        ptr::copy_nonoverlapping(
                            (&*_shadow_name as *const SOCKADDR_STORAGE).cast::<u8>(),
                            name as *mut u8,
                            ncopy,
                        );
                        (*caller_msg).namelen = source_len;
                    }
                }
                let control_len = ((*shadow_msg).Control.len as usize)
                    .min(control_capacity as usize)
                    .min(_control.len() * std::mem::size_of::<u64>());
                if control != 0 && control_len > 0 {
                    ptr::copy_nonoverlapping(
                        _control.as_ptr().cast::<u8>(),
                        control as *mut u8,
                        control_len,
                    );
                }
                (*caller_msg).Control.len = control_len as u32;
            }
            copy_segments_out(&segments, &shadow[..payload_len]);
            if received != 0 {
                *(received as *mut u32) = payload_len as u32;
            }
            (*overlapped).InternalHigh = payload_len as usize;
            PendingResult {
                transferred: payload_len as u32,
                error: 0,
                completion,
                handled: true,
            }
        }
    }
}

unsafe extern "system" fn completion_trampoline(
    error: u32,
    transferred: u32,
    overlapped: *mut OVERLAPPED,
    flags: u32,
) {
    let result = finish_pending(overlapped, transferred, error);
    if let Some(callback) = result.completion {
        callback(result.error, result.transferred, overlapped, flags);
    }
}

fn completion_arg_for(
    completion: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> LPWSAOVERLAPPED_COMPLETION_ROUTINE {
    if completion.is_some() {
        Some(completion_trampoline as unsafe extern "system" fn(u32, u32, *mut OVERLAPPED, u32))
    } else {
        None
    }
}

unsafe fn recv_datagram(
    s: SOCKET,
    scratch: &mut [u8],
    flags: i32,
    state: &UdpState,
) -> Result<UdpDatagram, i32> {
    let r = reals().ok_or(WSAENOTSOCK)?;
    loop {
        let mut source: SOCKADDR_STORAGE = std::mem::zeroed();
        let mut source_len = std::mem::size_of::<SOCKADDR_STORAGE>() as i32;
        let n = (r.recvfrom)(
            s,
            scratch.as_mut_ptr().cast::<i8>(),
            scratch.len() as i32,
            flags,
            (&mut source as *mut SOCKADDR_STORAGE).cast::<SOCKADDR>(),
            &mut source_len,
        );
        if n == SOCKET_ERROR {
            return Err(WSAGetLastError());
        }
        let n = n as usize;
        let matches_relay = target_matches_relay(
            state,
            (&source as *const SOCKADDR_STORAGE as *mut SOCKADDR_STORAGE).cast::<SOCKADDR>(),
            source_len,
        );
        if recv_diag() {
            let raw_source = Target::from_raw(
                (&source as *const SOCKADDR_STORAGE).cast::<SOCKADDR>(),
                source_len,
            );
            log(&format!(
                "recv_diag recvfrom s={s} n={n} source={raw_source:?} relay={:?} relay_match={matches_relay} connected={:?}",
                relay_target(state),
                state.remote
            ));
        }
        if matches_relay {
            let Some((header, target)) = Target::from_socks_udp(&scratch[..n]) else {
                return Err(WSAECONNRESET);
            };
            if header > n {
                return Err(WSAECONNRESET);
            }
            if let Some(remote) = state.remote {
                if remote != target {
                    // Connected UDP must only receive datagrams from its peer.
                    continue;
                }
            }
            let payload_len = n - header;
            ptr::copy(scratch.as_ptr().add(header), scratch.as_mut_ptr(), payload_len);
            return Ok(UdpDatagram {
                payload_len,
                source: std::mem::zeroed(),
                source_len: 0,
                decoded_target: Some(target),
            });
        }
        return Ok(UdpDatagram {
            payload_len: n,
            source,
            source_len,
            decoded_target: None,
        });
    }
}

unsafe fn gather_wsabuf(lp_buffers: *const WSABUF, count: u32) -> Option<Vec<u8>> {
    if lp_buffers.is_null() || count == 0 {
        return Some(Vec::new());
    }
    let list = std::slice::from_raw_parts(lp_buffers, count as usize);
    let total: usize = list.iter().map(|b| b.len as usize).sum();
    let mut out = Vec::with_capacity(total);
    for b in list {
        if b.len == 0 {
            continue;
        }
        if b.buf.is_null() {
            return None;
        }
        out.extend_from_slice(std::slice::from_raw_parts(b.buf.cast::<u8>(), b.len as usize));
    }
    Some(out)
}

unsafe fn wsa_send_to_detour(
    s: SOCKET,
    buffers: *const WSABUF,
    count: u32,
    sent: *mut u32,
    flags: u32,
    to: *const SOCKADDR,
    tolen: i32,
    overlapped: *mut OVERLAPPED,
    completion: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    let Some(r) = reals() else { return SOCKET_ERROR };
    if to.is_null() {
        if let Some(state) = udp_state(s) {
            if state.remote.is_some() {
                return wsa_send_detour(s, buffers, count, sent, flags, overlapped, completion);
            }
        }
        return (r.wsa_send_to)(s, buffers, count, sent, flags, to, tolen, overlapped, completion);
    }
    let Some(target) = Target::from_raw(to, tolen) else {
        return (r.wsa_send_to)(s, buffers, count, sent, flags, to, tolen, overlapped, completion);
    };
    if !SEEN_WSA_SENDTO.swap(true, Ordering::Relaxed) {
        log(&format!("WSASendTo target={target:?} bypass={}", target.is_bypass()));
    }
    if target.is_bypass() {
        return (r.wsa_send_to)(s, buffers, count, sent, flags, to, tolen, overlapped, completion);
    }
    let Some(payload) = gather_wsabuf(buffers, count) else {
        WSASetLastError(WSAEFAULT);
        return SOCKET_ERROR;
    };
    let Some(state) = ensure_udp_state(s) else {
        WSASetLastError(WSAENETUNREACH);
        return SOCKET_ERROR;
    };
    let payload_len = payload.len();
    let mut packet = socks_udp_packet(target, &payload);
    let one_box = Box::new(WSABUF {
        len: packet.len() as u32,
        buf: packet.as_mut_ptr().cast(),
    });
    let one_ptr = one_box.as_ref() as *const WSABUF;
    let completion_arg = completion_arg_for(completion);
    if !overlapped.is_null() {
        if let Ok(mut map) = pending_ops().lock() {
            map.insert(
                overlapped as usize,
                PendingOp {
                    kind: PendingKind::Send {
                        _packet: packet,
                        _wsabuf: one_box,
                        payload_len: payload_len as u32,
                    },
                    completion,
                },
            );
        }
    }
    let status = (r.wsa_send_to)(
        s,
        one_ptr,
        1,
        sent,
        flags,
        (&state.relay as *const SOCKADDR_IN).cast::<SOCKADDR>(),
        std::mem::size_of::<SOCKADDR_IN>() as i32,
        overlapped,
        completion_arg,
    );
    let call_err = if status == SOCKET_ERROR { WSAGetLastError() } else { 0 };
    if overlapped.is_null() {
        if status == 0 {
            if !sent.is_null() {
                *sent = payload_len as u32;
            }
        }
        if status == SOCKET_ERROR {
            WSASetLastError(call_err);
        }
        return status;
    }
    if status == SOCKET_ERROR {
        let err = call_err;
        if err != WSAEWOULDBLOCK && err != WSA_IO_PENDING {
            let _ = pending_ops().lock().ok().and_then(|mut m| m.remove(&(overlapped as usize)));
        }
        WSASetLastError(call_err);
    } else if status == 0 {
        // The completion packet (or the completion routine) still owns the
        // result. For a completion routine we have already fixed the result
        // inside the trampoline; for IOCP / events finish_pending fixes it.
        if !sent.is_null() {
            *sent = payload_len as u32;
        }
    }
    status
}

unsafe fn wsa_recv_from_detour(
    s: SOCKET,
    buffers: *const WSABUF,
    count: u32,
    received_bytes: *mut u32,
    flags: *mut u32,
    from: *mut SOCKADDR,
    fromlen: *mut i32,
    overlapped: *mut OVERLAPPED,
    completion: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    let Some(r) = reals() else { return SOCKET_ERROR };
    let state = match receive_state(s) {
        Ok(Some(state)) => state,
        Ok(None) => {
            return (r.wsa_recv_from)(s, buffers, count, received_bytes, flags, from, fromlen, overlapped, completion);
        }
          Err(error) => {
              WSASetLastError(error);
              return SOCKET_ERROR;
          }
      };
      if recv_diag() {
          log(&format!(
              "recv_diag WSARecvFrom overlapped={} connected={:?}",
              !overlapped.is_null(),
              state.remote
          ));
      }
      if overlapped.is_null() {
        let read_flags = if flags.is_null() { 0 } else { *flags as i32 };
        let mut scratch = vec![0u8; 65535];
        let datagram = match recv_datagram(s, &mut scratch, read_flags, &state) {
            Ok(d) => d,
            Err(e) => {
                WSASetLastError(e);
                return SOCKET_ERROR;
            }
        };
        let total = wsabuf_total(buffers, count);
        let payload = &scratch[..datagram.payload_len];
        copy_wsabuf_out(buffers, count, payload);
        if !received_bytes.is_null() {
            *received_bytes = payload.len().min(total) as u32;
        }
        if !flags.is_null() {
            *flags = 0;
        }
        if let Some(target) = datagram.decoded_target {
            if !from.is_null() && !fromlen.is_null() {
                let mut out_len = *fromlen;
                let _ = target.write_to(from, &mut out_len);
                *fromlen = out_len;
            }
        } else if !from.is_null() && !fromlen.is_null() {
            let available = *fromlen as usize;
            let n = available.min(datagram.source_len as usize);
            if n > 0 {
                ptr::copy_nonoverlapping(
                    (&datagram.source as *const SOCKADDR_STORAGE).cast::<u8>(),
                    from.cast::<u8>(),
                    n,
                );
            }
            *fromlen = datagram.source_len;
        }
        return if payload.len() > total {
            WSASetLastError(WSAEMSGSIZE);
            SOCKET_ERROR
        } else {
            0
        };
    }

    // Overlapped UDP is the normal path in libuv / Chromium. Give Winsock a
    // private shadow buffer (so the SOCKS5 header never reaches the caller),
    // but keep the caller's OVERLAPPED pointer: it is the IOCP completion key.
    let mut shadow = vec![0u8; 65535];
    let one_box = Box::new(WSABUF {
        len: shadow.len() as u32,
        buf: shadow.as_mut_ptr().cast(),
    });
    let one_ptr = one_box.as_ref() as *const WSABUF;
    let from_capacity = if from.is_null() || fromlen.is_null() {
        0
    } else {
        *fromlen
    };
    if let Ok(mut map) = pending_ops().lock() {
        map.insert(
            overlapped as usize,
            PendingOp {
                kind: PendingKind::Recv {
                    shadow,
                    _wsabuf: one_box,
                    segments: snapshot_wsabufs(buffers, count),
                    from: from as usize,
                    fromlen: fromlen as usize,
                    from_capacity,
                    connected: state.remote.is_some(),
                    relay: relay_target(&state),
                },
                completion,
            },
        );
    }
    let completion_arg = completion_arg_for(completion);
    let status = (r.wsa_recv_from)(
        s,
        one_ptr,
        1,
        received_bytes,
        flags,
        from,
        fromlen,
        overlapped,
        completion_arg,
    );
    let call_err = if status == SOCKET_ERROR { WSAGetLastError() } else { 0 };
    if status == SOCKET_ERROR {
        let err = call_err;
        if err != WSAEWOULDBLOCK && err != WSA_IO_PENDING {
            let _ = pending_ops().lock().ok().and_then(|mut m| m.remove(&(overlapped as usize)));
        }
        WSASetLastError(call_err);
    }
    status
}

unsafe fn copy_wsabuf_out(buffers: *const WSABUF, count: u32, mut source: &[u8]) {
    if buffers.is_null() {
        return;
    }
    let list = std::slice::from_raw_parts(buffers, count as usize);
    for b in list {
        if source.is_empty() {
            break;
        }
        if b.len == 0 || b.buf.is_null() {
            continue;
        }
        let n = source.len().min(b.len as usize);
        ptr::copy_nonoverlapping(source.as_ptr(), b.buf.cast::<u8>(), n);
        source = &source[n..];
    }
}

unsafe fn closesocket_detour(s: SOCKET) -> i32 {
    let Some(r) = reals() else { return SOCKET_ERROR };
    if let Ok(mut set) = NON_UDP.get_or_init(|| Mutex::new(HashSet::new())).lock() {
        set.remove(&(s as usize));
    }
    let mut removed_control = None;
    if let Ok(mut map) = udp_map().lock() {
        if let Some(removed) = map.remove(&(s as usize)) {
            // Another duplicated SOCKET handle may still own this association.
            if !map.values().any(|state| state.control == removed.control) {
                removed_control = Some(removed.control);
            }
        }
    }
    if let Some(control) = removed_control {
        let _ = (r.close)(control);
    }
    (r.close)(s)
}

unsafe fn wsa_send_detour(
    s: SOCKET,
    buffers: *const WSABUF,
    count: u32,
    sent: *mut u32,
    flags: u32,
    overlapped: *mut OVERLAPPED,
    completion: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    let Some(r) = reals() else { return SOCKET_ERROR };
    let Some(state) = udp_state(s) else {
        return (r.wsa_send)(s, buffers, count, sent, flags, overlapped, completion);
    };
    let Some(remote) = state.remote else {
        return (r.wsa_send)(s, buffers, count, sent, flags, overlapped, completion);
    };
    let Some(payload) = gather_wsabuf(buffers, count) else {
        WSASetLastError(WSAEFAULT);
        return SOCKET_ERROR;
    };
    let payload_len = payload.len();
    let mut packet = socks_udp_packet(remote, &payload);
    let one_box = Box::new(WSABUF {
        len: packet.len() as u32,
        buf: packet.as_mut_ptr().cast(),
    });
    let one_ptr = one_box.as_ref() as *const WSABUF;
    if overlapped.is_null() {
        let status = (r.wsa_send)(s, one_ptr, 1, sent, flags, overlapped, completion);
        if status == 0 {
            if !sent.is_null() {
                *sent = payload_len as u32;
            }
        }
        return status;
    }
    if let Ok(mut map) = pending_ops().lock() {
        map.insert(
            overlapped as usize,
            PendingOp {
                kind: PendingKind::Send {
                    _packet: packet,
                    _wsabuf: one_box,
                    payload_len: payload_len as u32,
                },
                completion,
            },
        );
    }
    let completion_arg = completion_arg_for(completion);
    let status = (r.wsa_send)(s, one_ptr, 1, sent, flags, overlapped, completion_arg);
    let call_err = if status == SOCKET_ERROR { WSAGetLastError() } else { 0 };
    if status == SOCKET_ERROR {
        let err = call_err;
        if err != WSAEWOULDBLOCK && err != WSA_IO_PENDING {
            let _ = pending_ops().lock().ok().and_then(|mut m| m.remove(&(overlapped as usize)));
        }
        WSASetLastError(call_err);
    } else if status == 0 {
        if !sent.is_null() {
            *sent = payload_len as u32;
        }
    }
    status
}

unsafe fn wsa_recv_detour(
    s: SOCKET,
    buffers: *const WSABUF,
    count: u32,
    received_bytes: *mut u32,
    flags: *mut u32,
    overlapped: *mut OVERLAPPED,
    completion: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    let Some(r) = reals() else { return SOCKET_ERROR };
      let Some(state) = udp_state(s) else {
          return (r.wsa_recv)(s, buffers, count, received_bytes, flags, overlapped, completion);
      };
      if recv_diag() {
          log(&format!(
              "recv_diag WSARecv overlapped={} connected={:?}",
              !overlapped.is_null(),
              state.remote
          ));
      }
      if !overlapped.is_null() {
        let mut shadow = vec![0u8; 65535];
        let one_box = Box::new(WSABUF {
            len: shadow.len() as u32,
            buf: shadow.as_mut_ptr().cast(),
        });
        let one_ptr = one_box.as_ref() as *const WSABUF;
        if let Ok(mut map) = pending_ops().lock() {
            map.insert(
                overlapped as usize,
                PendingOp {
                    kind: PendingKind::Recv {
                        shadow,
                        _wsabuf: one_box,
                        segments: snapshot_wsabufs(buffers, count),
                        from: 0,
                        fromlen: 0,
                        from_capacity: 0,
                        connected: state.remote.is_some(),
                        relay: relay_target(&state),
                    },
                    completion,
                },
            );
        }
        let completion_arg = completion_arg_for(completion);
        let status = (r.wsa_recv)(
            s,
            one_ptr,
            1,
            received_bytes,
            flags,
            overlapped,
            completion_arg,
        );
        let call_err = if status == SOCKET_ERROR { WSAGetLastError() } else { 0 };
        if status == SOCKET_ERROR {
            let err = call_err;
            if err != WSAEWOULDBLOCK && err != WSA_IO_PENDING {
                let _ = pending_ops().lock().ok().and_then(|mut m| m.remove(&(overlapped as usize)));
            }
            WSASetLastError(call_err);
        }
        return status;
    }
    let read_flags = if flags.is_null() { 0 } else { *flags as i32 };
    let mut packet = vec![0u8; 65535];
    let datagram = match recv_datagram(s, &mut packet, read_flags, &state) {
        Ok(d) => d,
        Err(e) => {
            WSASetLastError(e);
            return SOCKET_ERROR;
        }
    };
    let payload = &packet[..datagram.payload_len];
    let total = wsabuf_total(buffers, count);
    copy_wsabuf_out(buffers, count, payload);
    if !received_bytes.is_null() {
        *received_bytes = payload.len().min(total) as u32;
    }
    if !flags.is_null() {
        *flags = 0;
    }
    if payload.len() > total {
        WSASetLastError(WSAEMSGSIZE);
        SOCKET_ERROR
    } else {
        0
    }
}

unsafe fn wsabuf_total(buffers: *const WSABUF, count: u32) -> usize {
    if buffers.is_null() || count == 0 {
        return 0;
    }
    std::slice::from_raw_parts(buffers, count as usize)
        .iter()
        .map(|b| b.len as usize)
        .sum()
}

unsafe fn apply_completion_result(
    overlapped: *mut OVERLAPPED,
    transferred: u32,
    error: u32,
) -> u32 {
    let result = finish_pending(overlapped, transferred, error);
    if !result.handled {
        return transferred;
    }
    if let Some(callback) = result.completion {
        callback(result.error, result.transferred, overlapped, 0);
    }
    result.transferred
}

unsafe fn gqcs_detour(
    port: HANDLE,
    number_of_bytes: *mut u32,
    completion_key: *mut usize,
    overlapped_out: *mut *mut OVERLAPPED,
    timeout: u32,
) -> i32 {
    let Some(r) = reals() else { return 0 };
    let ok = (r.gqcs)(port, number_of_bytes, completion_key, overlapped_out, timeout);
    let last = GetLastError();
    if ok != 0 && !overlapped_out.is_null() {
        let overlapped = *overlapped_out;
        if pending_contains(overlapped) {
            let error = (*overlapped).Internal as u32;
            let transferred = if number_of_bytes.is_null() {
                0
            } else {
                *number_of_bytes
            };
            let adjusted = apply_completion_result(overlapped, transferred, error);
            if !number_of_bytes.is_null() {
                *number_of_bytes = adjusted;
            }
        }
    }
    SetLastError(last);
    ok
}

unsafe fn gqcs_ex_detour(
    port: HANDLE,
    entries: *mut OVERLAPPED_ENTRY,
    count: u32,
    removed: *mut u32,
    timeout: u32,
    alertable: i32,
) -> i32 {
    let Some(r) = reals() else { return 0 };
    let ok = (r.gqcs_ex)(port, entries, count, removed, timeout, alertable);
    let last = GetLastError();
    if ok != 0 && !entries.is_null() && !removed.is_null() {
        let n = (*removed).min(count) as usize;
        for i in 0..n {
            let entry = &mut *entries.add(i);
            if !pending_contains(entry.lpOverlapped) {
                continue;
            }
            let error = entry.Internal as u32;
            let adjusted = apply_completion_result(
                entry.lpOverlapped,
                entry.dwNumberOfBytesTransferred,
                error,
            );
            entry.dwNumberOfBytesTransferred = adjusted;
        }
    }
    SetLastError(last);
    ok
}

unsafe fn get_overlapped_result_detour(
    file: HANDLE,
    overlapped: *const OVERLAPPED,
    transferred: *mut u32,
    wait: i32,
) -> i32 {
    let Some(r) = reals() else { return 0 };
    let ok = (r.get_overlapped_result)(file, overlapped, transferred, wait);
    let last = GetLastError();
    if !overlapped.is_null() && (ok != 0 || last != 996) {
        let error = if ok != 0 { 0 } else { last };
        let bytes = if transferred.is_null() { 0 } else { *transferred };
        let adjusted = apply_completion_result(overlapped as *mut OVERLAPPED, bytes, error);
        if !transferred.is_null() {
            *transferred = adjusted;
        }
    }
    SetLastError(last);
    ok
}

unsafe fn wsa_get_overlapped_result_detour(
    socket: SOCKET,
    overlapped: *const OVERLAPPED,
    transferred: *mut u32,
    wait: i32,
    flags: *mut u32,
) -> i32 {
    let Some(r) = reals() else { return 0 };
    let ok = (r.wsa_get_overlapped_result)(socket, overlapped, transferred, wait, flags);
    let last = GetLastError();
    if !overlapped.is_null() && (ok != 0 || last != 996) {
        let error = if ok != 0 { 0 } else { last };
        let bytes = if transferred.is_null() { 0 } else { *transferred };
        let adjusted = apply_completion_result(overlapped as *mut OVERLAPPED, bytes, error);
        if !transferred.is_null() {
            *transferred = adjusted;
        }
    }
    SetLastError(last);
    ok
}

/// `WSASendMsg` is what Discord Phoenix's Rust RTC transport uses for its
/// IP-discovery requests. Electron uses the older WSASendTo/WSASend paths, so
/// the missing hook only showed up as a failed voice join on Phoenix/Sunbird.
unsafe fn wsa_send_msg_detour(
    s: SOCKET,
    msg: *const WSAMSG,
    flags: u32,
    sent: *mut u32,
    overlapped: *mut OVERLAPPED,
    completion: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    let Some(r) = reals() else { return SOCKET_ERROR };
    if msg.is_null() {
        WSASetLastError(WSAEFAULT);
        return SOCKET_ERROR;
    }
    let m = &*msg;
    if m.name.is_null() {
        if let Some(state) = udp_state(s) {
            if state.remote.is_some() {
                return wsa_send_detour(
                    s,
                    m.lpBuffers,
                    m.dwBufferCount,
                    sent,
                    flags,
                    overlapped,
                    completion,
                );
            }
        }
        return (r.wsa_send_msg)(s, msg, flags, sent, overlapped, completion);
    }
    let Some(target) = Target::from_raw(m.name, m.namelen) else {
        return (r.wsa_send_msg)(s, msg, flags, sent, overlapped, completion);
    };
    if target.is_bypass() {
        return (r.wsa_send_msg)(s, msg, flags, sent, overlapped, completion);
    }
    if !SEEN_WSA_SENDMSG.swap(true, Ordering::Relaxed) {
        log(&format!(
            "WSASendMsg target={target:?} buffers={} control={} overlapped={}",
            m.dwBufferCount,
            m.Control.len,
            !overlapped.is_null()
        ));
    }
    let Some(payload) = gather_wsabuf(m.lpBuffers, m.dwBufferCount) else {
        WSASetLastError(WSAEFAULT);
        return SOCKET_ERROR;
    };
    let one = WSABUF {
        len: payload.len() as u32,
        buf: payload.as_ptr() as *mut u8,
    };
    // Let the existing WSASendTo translator build the SOCKS5 UDP datagram,
    // register the overlapped operation and keep the wrapper alive until
    // completion. The extra copy is negligible for RTC/discovery datagrams.
    wsa_send_to_detour(
        s,
        &one,
        1,
        sent,
        flags,
        m.name,
        m.namelen,
        overlapped,
        completion,
    )
}

/// Translate a completed `WSARecvMsg` received from the local helper back into
/// the caller's WSAMSG: strip the SOCKS5 UDP header, restore the real source
/// address, copy the payload into the caller's WSABUF array and preserve the
/// ancillary-data/flag fields.
unsafe fn finish_recv_msg(
    caller_msg: *mut WSAMSG,
    shadow_msg: &WSAMSG,
    shadow_name: &SOCKADDR_STORAGE,
    shadow: &mut [u8],
    raw_len: usize,
    segments: &[(usize, usize)],
    name: usize,
    name_capacity: i32,
    control: usize,
    control_capacity: u32,
    control_buf: &[u64],
    connected: bool,
    relay: Target,
) -> usize {
    let n = raw_len.min(shadow.len());
    let source_len = shadow_msg.namelen.max(0);
    let from_source = if source_len > 0 {
        Target::from_raw(
            (shadow_name as *const SOCKADDR_STORAGE).cast::<SOCKADDR>(),
            source_len,
        )
    } else {
        None
    };
    let mut payload_len = n;
    let mut decoded: Option<Target> = None;
    if from_source == Some(relay) || connected {
        if let Some((header, target)) = Target::from_socks_udp(&shadow[..n]) {
            if header <= n {
                payload_len = n - header;
                decoded = Some(target);
                ptr::copy(shadow.as_ptr().add(header), shadow.as_mut_ptr(), payload_len);
            }
        }
    }
    if !caller_msg.is_null() {
        let caller = &mut *caller_msg;
        caller.dwFlags = shadow_msg.dwFlags;
        if name != 0 && name_capacity > 0 {
            let name_ptr = name as *mut SOCKADDR;
            if let Some(target) = decoded {
                let mut capacity = name_capacity;
                if target.write_to(name_ptr, &mut capacity) {
                    caller.namelen = capacity;
                }
            } else if source_len > 0 {
                let ncopy = (source_len as usize)
                    .min(name_capacity as usize)
                    .min(std::mem::size_of::<SOCKADDR_STORAGE>());
                ptr::copy_nonoverlapping(
                    (shadow_name as *const SOCKADDR_STORAGE).cast::<u8>(),
                    name as *mut u8,
                    ncopy,
                );
                caller.namelen = source_len;
            }
        }
        let control_len = (shadow_msg.Control.len as usize)
            .min(control_capacity as usize)
            .min(control_buf.len() * std::mem::size_of::<u64>());
        if control != 0 && control_len > 0 {
            ptr::copy_nonoverlapping(
                control_buf.as_ptr().cast::<u8>(),
                control as *mut u8,
                control_len,
            );
        }
        caller.Control.len = control_len as u32;
    }
    copy_segments_out(segments, &shadow[..payload_len]);
    payload_len
}

unsafe fn wsa_recv_msg_detour(
    s: SOCKET,
    msg: *mut WSAMSG,
    received: *mut u32,
    overlapped: *mut OVERLAPPED,
    completion: LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32 {
    let Some(_) = reals() else { return SOCKET_ERROR };
    let original: WsaRecvMsgFn = std::mem::transmute(WSARECVMSG_ORIG.load(Ordering::Relaxed));
    if original as usize == 0 || msg.is_null() {
        WSASetLastError(WSAEFAULT);
        return SOCKET_ERROR;
    }
      let state = match receive_state(s) {
          Ok(Some(state)) => state,
        Ok(None) => return original(s, msg, received, overlapped, completion),
        Err(error) => {
            WSASetLastError(error);
            return SOCKET_ERROR;
          }
      };
      if recv_diag() {
          log(&format!(
              "recv_diag WSARecvMsg overlapped={} connected={:?}",
              !overlapped.is_null(),
              state.remote
          ));
      }
      let caller = &mut *msg;
    let segments = snapshot_wsabufs(caller.lpBuffers, caller.dwBufferCount);
    let name = caller.name as usize;
    let name_capacity = caller.namelen.max(0);
    let control = caller.Control.buf as usize;
    let control_capacity = caller.Control.len;
    let mut shadow = vec![0u8; 65535];
    let mut one_box = Box::new(WSABUF {
        len: shadow.len() as u32,
        buf: shadow.as_mut_ptr().cast(),
    });
    let shadow_name: Box<SOCKADDR_STORAGE> = Box::new(std::mem::zeroed());
    let mut control_buf = vec![0u64; ((control_capacity as usize) + 7) / 8];
    let mut shadow_received = Box::new(0u32);
    let mut shadow_msg = Box::new(WSAMSG {
        name: (&*shadow_name as *const SOCKADDR_STORAGE as *mut SOCKADDR_STORAGE).cast(),
        namelen: std::mem::size_of::<SOCKADDR_STORAGE>() as i32,
        lpBuffers: &mut *one_box as *mut WSABUF,
        dwBufferCount: 1,
        Control: WSABUF {
            len: control_capacity,
            buf: if control_capacity > 0 {
                control_buf.as_mut_ptr().cast()
            } else {
                ptr::null_mut()
            },
        },
        dwFlags: caller.dwFlags,
    });
    if !SEEN_WSA_RECVMSG.swap(true, Ordering::Relaxed) {
        log(&format!(
            "WSARecvMsg name_cap={name_capacity} control_cap={control_capacity} overlapped={}",
            !overlapped.is_null()
        ));
    }
    if overlapped.is_null() {
        let status = original(
            s,
            &mut *shadow_msg as *mut WSAMSG,
            &mut *shadow_received as *mut u32,
            ptr::null_mut(),
            None,
        );
        if status == SOCKET_ERROR {
            return status;
        }
        let raw_len = *shadow_received as usize;
        let payload_len = finish_recv_msg(
            msg,
            &shadow_msg,
            &shadow_name,
            &mut shadow,
            raw_len,
            &segments,
            name,
            name_capacity,
            control,
            control_capacity,
            &control_buf,
            state.remote.is_some(),
            relay_target(&state),
        );
        if !received.is_null() {
            *received = payload_len as u32;
        }
        return 0;
    }
    // These heap allocations are moved into PendingOp below; their contents
    // stay at the same address, so the pointers remain valid until completion.
    let shadow_msg_ptr = &mut *shadow_msg as *mut WSAMSG;
    let shadow_received_ptr = &mut *shadow_received as *mut u32;
    {
        let Ok(mut map) = pending_ops().lock() else {
            WSASetLastError(WSAENOBUFS);
            return SOCKET_ERROR;
        };
        map.insert(
            overlapped as usize,
            PendingOp {
                kind: PendingKind::RecvMsg {
                    shadow,
                    _wsabuf: one_box,
                    shadow_msg,
                    _shadow_name: shadow_name,
                    _shadow_received: shadow_received,
                    _control: control_buf,
                    msg: msg as usize,
                    segments,
                    name,
                    name_capacity,
                    control,
                    control_capacity,
                    received: received as usize,
                    connected: state.remote.is_some(),
                    relay: relay_target(&state),
                },
                completion,
            },
        );
        drop(map);
    }
    let completion_arg = completion_arg_for(completion);
    let status = original(
        s,
        shadow_msg_ptr,
        shadow_received_ptr,
        overlapped,
        completion_arg,
    );
    let call_err = if status == SOCKET_ERROR { WSAGetLastError() } else { 0 };
    if !SEEN_WSA_RECVMSG_RESULT.swap(true, Ordering::Relaxed) {
        log(&format!(
            "WSARecvMsg call status={status} wsa_err={call_err} original={original:p}"
        ));
    }
    if status == SOCKET_ERROR {
        if call_err != WSAEWOULDBLOCK && call_err != WSA_IO_PENDING {
            let _ = pending_ops()
                .lock()
                .ok()
                .and_then(|mut m| m.remove(&(overlapped as usize)));
        }
        WSASetLastError(call_err);
    }
    status
}

unsafe fn resolve_wsa_recv_msg() -> Option<WsaRecvMsgFn> {
    let s = socket(AF_INET as i32, SOCK_DGRAM, IPPROTO_UDP);
    if s == INVALID_SOCKET {
        return None;
    }
    let mut ptr_value: *mut c_void = ptr::null_mut();
    let mut returned = 0u32;
    let guid: *const windows_sys::core::GUID = &WSAID_WSARECVMSG;
    let rc = WSAIoctl(
        s,
        SIO_GET_EXTENSION_FUNCTION_POINTER,
        guid.cast(),
        std::mem::size_of::<windows_sys::core::GUID>() as u32,
        (&mut ptr_value as *mut *mut c_void).cast(),
        std::mem::size_of::<*mut c_void>() as u32,
        &mut returned,
        ptr::null_mut(),
        None,
    );
    let _ = closesocket(s);
    if rc == 0 && !ptr_value.is_null() {
        Some(std::mem::transmute::<*mut c_void, WsaRecvMsgFn>(ptr_value))
    } else {
        None
    }
}

unsafe fn resolve_connect_ex() -> Option<ConnectExFn> {
    let s = socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP);
    if s == INVALID_SOCKET {
        return None;
    }
    let mut ptr_value: *mut c_void = ptr::null_mut();
    let mut returned = 0u32;
    let guid: *const windows_sys::core::GUID = &WSAID_CONNECTEX;
    let rc = WSAIoctl(
        s,
        SIO_GET_EXTENSION_FUNCTION_POINTER,
        guid.cast(),
        std::mem::size_of::<windows_sys::core::GUID>() as u32,
        (&mut ptr_value as *mut *mut c_void).cast(),
        std::mem::size_of::<*mut c_void>() as u32,
        &mut returned,
        ptr::null_mut(),
        None,
    );
    let _ = closesocket(s);
    if rc == 0 && !ptr_value.is_null() {
        Some(std::mem::transmute::<*mut c_void, ConnectExFn>(ptr_value))
    } else {
        None
    }
}

unsafe fn register_hooks() -> Result<(), String> {
    let module = "ws2_32.dll";
    let connect = MinHook::create_hook_api(module, "connect", connect_detour as *mut c_void)
        .map_err(|e| format!("connect: {e:?}"))?;
    let wsa_connect = MinHook::create_hook_api(module, "WSAConnect", wsa_connect_detour as *mut c_void)
        .map_err(|e| format!("WSAConnect: {e:?}"))?;
    let sendto = MinHook::create_hook_api(module, "sendto", sendto_detour as *mut c_void)
        .map_err(|e| format!("sendto: {e:?}"))?;
    let recvfrom = MinHook::create_hook_api(module, "recvfrom", recvfrom_detour as *mut c_void)
        .map_err(|e| format!("recvfrom: {e:?}"))?;
    let close = MinHook::create_hook_api(module, "closesocket", closesocket_detour as *mut c_void)
        .map_err(|e| format!("closesocket: {e:?}"))?;
    let wsa_send_to = MinHook::create_hook_api(module, "WSASendTo", wsa_send_to_detour as *mut c_void)
        .map_err(|e| format!("WSASendTo: {e:?}"))?;
    let wsa_recv_from = MinHook::create_hook_api(module, "WSARecvFrom", wsa_recv_from_detour as *mut c_void)
        .map_err(|e| format!("WSARecvFrom: {e:?}"))?;
    let send = MinHook::create_hook_api(module, "send", send_detour as *mut c_void)
        .map_err(|e| format!("send: {e:?}"))?;
    let recv = MinHook::create_hook_api(module, "recv", recv_detour as *mut c_void)
        .map_err(|e| format!("recv: {e:?}"))?;
    let wsa_send = MinHook::create_hook_api(module, "WSASend", wsa_send_detour as *mut c_void)
        .map_err(|e| format!("WSASend: {e:?}"))?;
    let wsa_recv = MinHook::create_hook_api(module, "WSARecv", wsa_recv_detour as *mut c_void)
        .map_err(|e| format!("WSARecv: {e:?}"))?;
    let wsa_send_msg = MinHook::create_hook_api(module, "WSASendMsg", wsa_send_msg_detour as *mut c_void)
        .map_err(|e| format!("WSASendMsg: {e:?}"))?;
    match resolve_wsa_recv_msg() {
        Some(target) => match MinHook::create_hook(
            target as *mut c_void,
            wsa_recv_msg_detour as *mut c_void,
        ) {
            Ok(trampoline) => {
                log(&format!(
                    "WSARecvMsg hooked target={target:p} trampoline={trampoline:p}"
                ));
                WSARECVMSG_ORIG.store(trampoline as usize, Ordering::Relaxed);
            }
            Err(e) => {
                WSARECVMSG_ORIG.store(0, Ordering::Relaxed);
                log(&format!("WSARecvMsg hook skipped: {e:?}"));
            }
        },
        None => log("WSARecvMsg hook skipped: extension pointer unavailable"),
    }
    match resolve_connect_ex() {
        Some(target) => match MinHook::create_hook(
            target as *mut c_void,
            connect_ex_detour as *mut c_void,
        ) {
            Ok(trampoline) => {
                CONNECTEX_ORIG.store(trampoline as usize, Ordering::Relaxed);
                log("ConnectEx hooked");
            }
            Err(e) => {
                CONNECTEX_ORIG.store(0, Ordering::Relaxed);
                log(&format!("ConnectEx hook skipped: {e:?}"));
            }
        },
        None => log("ConnectEx hook skipped: extension pointer unavailable"),
    }
    let gqcs = MinHook::create_hook_api(
        "kernel32.dll",
        "GetQueuedCompletionStatus",
        gqcs_detour as *mut c_void,
    )
    .map_err(|e| format!("GetQueuedCompletionStatus: {e:?}"))?;
    let gqcs_ex = MinHook::create_hook_api(
        "kernel32.dll",
        "GetQueuedCompletionStatusEx",
        gqcs_ex_detour as *mut c_void,
    )
    .map_err(|e| format!("GetQueuedCompletionStatusEx: {e:?}"))?;
    let get_overlapped_result = MinHook::create_hook_api(
        "kernel32.dll",
        "GetOverlappedResult",
        get_overlapped_result_detour as *mut c_void,
    )
    .map_err(|e| format!("GetOverlappedResult: {e:?}"))?;
    let wsa_get_overlapped_result = MinHook::create_hook_api(
        module,
        "WSAGetOverlappedResult",
        wsa_get_overlapped_result_detour as *mut c_void,
    )
    .map_err(|e| format!("WSAGetOverlappedResult: {e:?}"))?;
    let create_process =
        MinHook::create_hook_api("kernel32.dll", "CreateProcessW", create_process_detour as *mut c_void)
            .map_err(|e| format!("CreateProcessW: {e:?}"))?;
    let reals = Reals {
        connect: std::mem::transmute(connect),
        wsa_connect: std::mem::transmute(wsa_connect),
        sendto: std::mem::transmute(sendto),
        recvfrom: std::mem::transmute(recvfrom),
        close: std::mem::transmute(close),
        wsa_send_to: std::mem::transmute(wsa_send_to),
        wsa_recv_from: std::mem::transmute(wsa_recv_from),
        send: std::mem::transmute(send),
        recv: std::mem::transmute(recv),
        wsa_send: std::mem::transmute(wsa_send),
        wsa_recv: std::mem::transmute(wsa_recv),
        wsa_send_msg: std::mem::transmute(wsa_send_msg),
        gqcs: std::mem::transmute(gqcs),
        gqcs_ex: std::mem::transmute(gqcs_ex),
        get_overlapped_result: std::mem::transmute(get_overlapped_result),
        wsa_get_overlapped_result: std::mem::transmute(wsa_get_overlapped_result),
        create_process: std::mem::transmute(create_process),
    };
    REALS.set(reals).map_err(|_| "real API table already initialised".to_string())?;
    MinHook::enable_all_hooks().map_err(|e| format!("enable hooks: {e:?}"))?;
    Ok(())
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn wide_from_ptr(ptr: *const u16, limit: usize) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < limit && *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

/// Only inject real user-facing Discord processes, not crash handlers, system
/// helpers, codec probes or updater tools that happen to live in the same
/// installation directory. Electron's renderer/network/GPU children have the
/// same image name as their parent; a renamed copy is covered by the same
/// comparison, so it works for custom distributions too.
unsafe fn child_is_discord(app: *const u16, command_line: *mut u16) -> bool {
    let mut text = if !app.is_null() {
        wide_from_ptr(app, 32768)
    } else if !command_line.is_null() {
        wide_from_ptr(command_line, 32768)
    } else {
        return false;
    };
    // A command line starts with the executable (quoted or up to whitespace).
    let trimmed = text.trim_start_matches([' ', '\t']);
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            text = rest[..end].to_string();
        }
    } else if let Some(end) = trimmed.find([' ', '\t']) {
        text = trimmed[..end].to_string();
    } else {
        text = trimmed.to_string();
    }
    let lower = text.replace('/', "\\").to_ascii_lowercase();
    let name = lower.rsplit('\\').next().unwrap_or(lower.as_str());
    if name == "shelbythrone.exe"
        || name == "discord-helper.exe"
        || name == "sunbird.exe"
        || name.contains("probe")
        || name.contains("crash")
        || name.contains("helper")
        || name.contains("update")
        || name.contains("install")
        || name.contains("setup")
    {
        return false;
    }
    if name == current_image_name().to_ascii_lowercase() {
        return true;
    }
    matches!(
        name,
        "discord.exe" | "discordptb.exe" | "discordcanary.exe" | "discorddevelopment.exe"
    )
}

/// Queue `LoadLibraryW` as an APC on the suspended child's main thread. The
/// loader runs it before the entry point, which means DllMain can install the
/// PE entry trampoline and no application code gets to create a socket first.
unsafe fn inject_child(process: *mut c_void, thread: *mut c_void, pid: u32) -> bool {
    let Some(dir) = module_dir() else { return false };
    let dll = dir.join("shelby-discord-proxy.dll");
    if !dll.is_file() {
        return false;
    }
    use std::os::windows::ffi::OsStrExt;
    let dll_wide: Vec<u16> = dll
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let bytes = dll_wide.len() * 2;
    let remote = VirtualAllocEx(
        process,
        ptr::null(),
        bytes,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE,
    );
    if remote.is_null() {
        log(&format!("child inject alloc failed pid={pid}: {}", WSAGetLastError()));
        return false;
    }
    let mut written = 0usize;
    let ok = WriteProcessMemory(
        process,
        remote,
        dll_wide.as_ptr().cast(),
        bytes,
        &mut written,
    );
    let kernel = wide("kernel32.dll");
    let kmod = GetModuleHandleW(kernel.as_ptr());
    let proc = GetProcAddress(kmod, b"LoadLibraryW\0".as_ptr());
    let mut queued = false;
    if ok != 0 && written == bytes {
        if let Some(proc) = proc {
            let callback: unsafe extern "system" fn(usize) = std::mem::transmute(proc);
            queued = QueueUserAPC(Some(callback), thread, remote as usize) != 0;
        }
    }
    if queued {
        // The remote path is read by the APC after ResumeThread. Do not free
        // it here; the child process owns and eventually releases it.
        log(&format!("child injection queued pid={pid}"));
    } else {
        let _ = VirtualFreeEx(process, remote, 0, MEM_RELEASE);
        log(&format!(
            "child inject failed pid={pid} winerr={}",
            std::io::Error::last_os_error()
        ));
    }
    queued
}

unsafe fn create_process_detour(
    app: *const u16,
    command_line: *mut u16,
    process_attributes: *const SECURITY_ATTRIBUTES,
    thread_attributes: *const SECURITY_ATTRIBUTES,
    inherit_handles: i32,
    creation_flags: u32,
    environment: *const c_void,
    current_directory: *const u16,
    startup_info: *const STARTUPINFOW,
    process_information: *mut PROCESS_INFORMATION,
) -> i32 {
    let Some(r) = reals() else { return 0 };
    let discord_child = child_is_discord(app, command_line);
    if !discord_child {
        return (r.create_process)(
            app,
            command_line,
            process_attributes,
            thread_attributes,
            inherit_handles,
            creation_flags,
            environment,
            current_directory,
            startup_info,
            process_information,
        );
    }
    // Always create suspended. We inject the hook and only then let the child
    // run, otherwise its first TLS/STUN/WebSocket traffic can race the hook
    // and go out directly (which is exactly what breaks RTC through a proxy).
    let caller_suspended = creation_flags & CREATE_SUSPENDED != 0;
    let flags = creation_flags | CREATE_SUSPENDED;
    let result = (r.create_process)(
        app,
        command_line,
        process_attributes,
        thread_attributes,
        inherit_handles,
        flags,
        environment,
        current_directory,
        startup_info,
        process_information,
    );
    if result == 0 || process_information.is_null() {
        return result;
    }
    let pi = &*process_information;
    let queued = inject_child(pi.hProcess.cast(), pi.hThread.cast(), pi.dwProcessId);
    if !queued {
        // Do not delay a child with no loader attached: let it start normally
        // (and log the failure) instead of leaving a suspended orphan.
        log(&format!("child not prepared pid={}", pi.dwProcessId));
    }
    if !caller_suspended {
        if ResumeThread(pi.hThread) == u32::MAX {
            log(&format!(
                "resume child failed pid={} err={}",
                pi.dwProcessId,
                WSAGetLastError()
            ));
        }
    }
    result
}

unsafe fn send_detour(s: SOCKET, buf: *const i8, len: i32, flags: i32) -> i32 {
    let Some(r) = reals() else { return SOCKET_ERROR };
    if let Some(state) = udp_state(s) {
        if let Some(remote) = state.remote {
            if len < 0 || (len > 0 && buf.is_null()) {
                WSASetLastError(WSAEFAULT);
                return SOCKET_ERROR;
            }
            let data = if len == 0 {
                &[][..]
            } else {
                std::slice::from_raw_parts(buf.cast::<u8>(), len as usize)
            };
            let packet = socks_udp_packet(remote, data);
            let n = (r.send)(s, packet.as_ptr().cast(), packet.len() as i32, flags);
            return if n >= 0 { data.len() as i32 } else { n };
        }
    }
    (r.send)(s, buf, len, flags)
}

unsafe fn recv_detour(s: SOCKET, buf: *mut i8, len: i32, flags: i32) -> i32 {
    let Some(r) = reals() else { return SOCKET_ERROR };
      let Some(state) = udp_state(s) else {
          return (r.recv)(s, buf, len, flags);
      };
      if recv_diag() {
          log(&format!("recv_diag recv connected={:?}", state.remote));
      }
      if len < 0 || (len > 0 && buf.is_null()) {
        WSASetLastError(WSAEFAULT);
        return SOCKET_ERROR;
    }
    let mut scratch = vec![0u8; 65535];
    let datagram = match recv_datagram(s, &mut scratch, flags, &state) {
        Ok(d) => d,
        Err(e) => {
            WSASetLastError(e);
            return SOCKET_ERROR;
        }
    };
    let payload = &scratch[..datagram.payload_len];
    if payload.len() > len as usize {
        ptr::copy_nonoverlapping(payload.as_ptr(), buf.cast::<u8>(), len as usize);
        WSASetLastError(WSAEMSGSIZE);
        SOCKET_ERROR
    } else {
        ptr::copy_nonoverlapping(payload.as_ptr(), buf.cast::<u8>(), payload.len());
        payload.len() as i32
    }
}

fn parse_config(text: &str) -> Option<(u16, bool, bool)> {
    let port = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("port="))
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|port| *port != 0)?;
    // Private/local destinations bypass the proxy by default, matching the
    // route policy of Droute/Weave so LAN access and local services are never
    // pulled through the tunnel. QA can opt out for a loopback test fixture.
    let bypass_private = !text.lines().any(|line| {
        line.trim()
            .strip_prefix("bypass_private=")
            .is_some_and(|value| value.trim() == "0")
    });
    let recv_diag = text.lines().any(|line| {
        line.trim()
            .strip_prefix("recv_diag=")
            .is_some_and(|value| value.trim() == "1")
    });
    Some((port, bypass_private, recv_diag))
}

unsafe fn read_config() -> Option<(u16, bool, bool)> {
    let dir = module_dir()?;
    let text = fs::read_to_string(dir.join("shelby-discord-proxy.cfg")).ok()?;
    parse_config(&text)
}

fn current_image_name() -> String {
    let mut buf = [0u16; 32768];
    let n = unsafe { GetModuleFileNameW(ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 {
        return String::new();
    }
    PathBuf::from(std::ffi::OsString::from_wide(&buf[..n as usize]))
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Patch the executable entry point while the loader still has the process
/// suspended. The trampoline restores the original bytes and initializes the
/// hook outside the loader lock before any application code (including Rust
/// static constructors that cache WSARecvMsg) can run.
///
/// A late injected process has already passed this address. It is not used
/// then; the background fallback thread below initializes it instead.
unsafe fn prepare_entry_trampoline() -> bool {
    if ENTRY_ADDRESS.load(Ordering::Acquire) != 0 {
        return false;
    }
    let base = GetModuleHandleW(ptr::null());
    if base.is_null() {
        return false;
    }
    let bytes = base.cast::<u8>();
    if ptr::read_unaligned(bytes.cast::<u16>()) != 0x5a4d {
        return false;
    }
    let nt_offset = ptr::read_unaligned(bytes.add(0x3c).cast::<u32>()) as usize;
    let nt = bytes.add(nt_offset);
    if ptr::read_unaligned(nt.cast::<u32>()) != 0x0000_4550 {
        return false;
    }
    // IMAGE_NT_HEADERS64: signature(4) + file header(20) + optional header.
    let optional = nt.add(24);
    if ptr::read_unaligned(optional.cast::<u16>()) != 0x20b {
        return false;
    }
    let entry_rva = ptr::read_unaligned(optional.add(16).cast::<u32>()) as usize;
    let image_size = ptr::read_unaligned(optional.add(56).cast::<u32>()) as usize;
    if entry_rva == 0 || image_size < 14 || entry_rva + 14 > image_size {
        return false;
    }
    let entry = bytes.add(entry_rva);
    ptr::copy_nonoverlapping(
        entry,
        ptr::addr_of_mut!(ENTRY_BYTES).cast::<u8>(),
        14,
    );
    let original = entry as usize;
    let target = entry_trampoline as *const () as usize;
    let mut jump = [0u8; 14];
    jump[..6].copy_from_slice(&[0xff, 0x25, 0, 0, 0, 0]);
    jump[6..].copy_from_slice(&target.to_ne_bytes());

    let mut old_protect = 0u32;
    if VirtualProtect(
        entry.cast(),
        14,
        PAGE_EXECUTE_READWRITE,
        &mut old_protect,
    ) == 0
    {
        return false;
    }
    ptr::copy_nonoverlapping(jump.as_ptr(), entry, 14);
    let _ = FlushInstructionCache(GetCurrentProcess(), entry.cast(), 14);
    let mut ignored = 0u32;
    let _ = VirtualProtect(entry.cast(), 14, old_protect, &mut ignored);
    ENTRY_ORIGINAL.store(original, Ordering::Release);
    ENTRY_PROTECT.store(old_protect as usize, Ordering::Release);
    ENTRY_ADDRESS.store(original, Ordering::Release);
    true
}

unsafe fn restore_entry_trampoline() -> bool {
    let entry = ENTRY_ADDRESS.swap(0, Ordering::AcqRel) as *mut u8;
    if entry.is_null() {
        return true;
    }
    let old_protect = ENTRY_PROTECT.load(Ordering::Acquire) as u32;
    let mut ignored = 0u32;
    if VirtualProtect(entry.cast(), 14, PAGE_EXECUTE_READWRITE, &mut ignored) == 0 {
        return false;
    }
    ptr::copy_nonoverlapping(ptr::addr_of!(ENTRY_BYTES).cast::<u8>(), entry, 14);
    let _ = FlushInstructionCache(GetCurrentProcess(), entry.cast(), 14);
    let _ = VirtualProtect(entry.cast(), 14, old_protect, &mut ignored);
    true
}

unsafe extern "system" fn entry_trampoline() {
    if !restore_entry_trampoline() {
        return;
    }
    initialize_once("entry");
    let original = ENTRY_ORIGINAL.swap(0, Ordering::AcqRel);
    if original != 0 {
        let entry: unsafe extern "system" fn() = std::mem::transmute(original);
        entry();
    }
}

fn initialize_once(via: &'static str) {
    INIT.call_once(|| {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            initialize(via)
        }));
        if result.is_err() {
            log("bootstrap initialization panicked");
        }
    });
}

unsafe fn initialize(via: &str) {
    // Keep WSA usage out of the loader lock and out of a process where the
    // feature is disabled. Config is written before the injected launch.
    let Some((port, bypass_private, recv_diag)) = read_config() else {
        log("bootstrap loaded; proxy config is missing");
        return;
    };
    BYPASS_PRIVATE.store(bypass_private, Ordering::Relaxed);
    if recv_diag {
        RECV_DIAG_LEFT.store(400, Ordering::Relaxed);
    }
    log(&format!(
        "bootstrap init via={via} image={} gateway port {port}",
        current_image_name()
    ));
    let wide: Vec<u16> = "ws2_32.dll".encode_utf16().chain(std::iter::once(0)).collect();
    let _ = LoadLibraryW(wide.as_ptr());
    // WSARecvMsg is only reachable after Winsock is initialised, so take a
    // reference here to resolve and hook it before the client caches either
    // extension pointer.
    let mut wsa: WSADATA = std::mem::zeroed();
    let startup = WSAStartup(0x0202, &mut wsa);
    if startup != 0 {
        log(&format!("WSAStartup before hook setup failed: {startup}"));
    }
    GATEWAY_PORT.store(port, Ordering::Relaxed);
    match register_hooks() {
        Ok(()) => log("hooked ws2_32 and process creation"),
        Err(error) => log(&format!("hook init failed: {error}")),
    }
}

unsafe extern "system" fn init_thread(_: *mut c_void) -> u32 {
    // The entry trampoline wins for an APC/pre-entry load. A late injection
    // (for example a client that was already running when the option was
    // enabled) has no future entry call, so this thread initializes instead.
    // The executable entry runs after every queued DLL (Sunbird's 37 MB
    // phoenix.dll included) finishes its DllMain. Give those APCs time to
    // finish so the entry trampoline always performs the initialization in a
    // pre-entry launch; this delay is only paid by a late/retroactive load.
    std::thread::sleep(Duration::from_millis(1000));
    initialize_once("thread");
    0
}

#[no_mangle]
pub extern "system" fn DllMain(module: HMODULE, reason: u32, _reserved: *mut c_void) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        MODULE.store(module as usize, Ordering::Relaxed);
        unsafe {
            let _ = DisableThreadLibraryCalls(module);
            let _ = prepare_entry_trampoline();
            let thread = CreateThread(
                ptr::null(),
                0,
                Some(init_thread),
                ptr::null(),
                0,
                ptr::null_mut(),
            );
            if !thread.is_null() {
                let _ = CloseHandle(thread);
            }
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(addr: [u8; 4], port: u16) -> Target {
        let mut bytes = [0u8; 16];
        bytes[..4].copy_from_slice(&addr);
        Target {
            family: AF_INET as u16,
            port: port.to_be_bytes(),
            addr: bytes,
        }
    }

    fn v6(addr: [u8; 16]) -> Target {
        Target {
            family: AF_INET6 as u16,
            port: [0, 0],
            addr,
        }
    }

    #[test]
    fn local_and_private_destinations_bypass_by_default() {
        for addr in [
            [127, 0, 0, 1],
            [10, 1, 2, 3],
            [172, 16, 0, 1],
            [172, 31, 255, 254],
            [192, 168, 1, 20],
            [169, 254, 0, 1],
            [239, 255, 255, 250],
        ] {
            assert!(v4(addr, 443).is_bypass_with(true), "{addr:?}");
        }
        assert!(!v4([203, 0, 113, 10], 443).is_bypass_with(true));
        assert!(!v4([172, 15, 0, 1], 443).is_bypass_with(true));
        assert!(!v4([172, 32, 0, 1], 443).is_bypass_with(true));
        assert!(!v4([192, 169, 0, 1], 443).is_bypass_with(true));
    }

    #[test]
    fn qa_can_opt_route_private_traffic_through_the_gateway() {
        assert!(!v4([192, 168, 1, 159], 19090).is_bypass_with(false));
        assert!(v4([127, 0, 0, 1], 19090).is_bypass_with(false));
        assert!(!v4([203, 0, 113, 10], 19090).is_bypass_with(true));
        assert!(!v4([203, 0, 113, 10], 19090).is_bypass_with(false));
    }

    #[test]
    fn ipv6_local_ranges_are_handled() {
        let mut loopback = [0u8; 16];
        loopback[15] = 1;
        assert!(v6(loopback).is_bypass_with(false));
        let mut ula = [0u8; 16];
        ula[0] = 0xfd;
        assert!(v6(ula).is_bypass_with(true));
        assert!(!v6(ula).is_bypass_with(false));
        let mut global = [0u8; 16];
        global[0] = 0x20;
        assert!(!v6(global).is_bypass_with(true));
    }

    #[test]
    fn config_requires_a_real_port_and_defaults_to_local_bypass() {
        assert_eq!(parse_config("port=20810\n"), Some((20810, true, false)));
        assert_eq!(
            parse_config("port=20810\nbypass_private=0\n"),
            Some((20810, false, false))
        );
        assert_eq!(
            parse_config("port=20810\nrecv_diag=1\n"),
            Some((20810, true, true))
        );
        assert_eq!(parse_config("bypass_private=0\n"), None);
        assert_eq!(parse_config("port=0\n"), None);
        assert_eq!(parse_config("port=not-a-port\n"), None);
    }
}
