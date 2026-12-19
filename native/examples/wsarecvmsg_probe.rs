#![allow(non_snake_case)]
use std::ffi::c_void;
use std::ptr;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Networking::WinSock::*;
use windows_sys::Win32::System::IO::OVERLAPPED;

fn main() {
    unsafe {
        let mut data: WSADATA = std::mem::zeroed();
        println!("WSAStartup {}", WSAStartup(0x0202, &mut data));
        let s = socket(AF_INET as i32, SOCK_DGRAM, IPPROTO_UDP);
        println!("socket {:#x} err {}", s, WSAGetLastError());
        let mut local: SOCKADDR_IN = std::mem::zeroed();
        local.sin_family = AF_INET;
        local.sin_addr.S_un.S_un_b.s_b1 = 127;
        local.sin_addr.S_un.S_un_b.s_b4 = 1;
        println!(
            "bind {} err {}",
            bind(s, &local as *const SOCKADDR_IN as *const SOCKADDR, std::mem::size_of::<SOCKADDR_IN>() as i32),
            WSAGetLastError()
        );
        let mut nonblocking: u32 = 1;
        println!(
            "ioctlsocket {} err {}",
            ioctlsocket(s, FIONBIO, &mut nonblocking),
            WSAGetLastError()
        );
        let guid: *const windows_sys::core::GUID = &WSAID_WSARECVMSG;
        let mut ptr_value: *mut c_void = ptr::null_mut();
        let mut returned = 0u32;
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
        println!("ioctl {rc} ptr {ptr_value:p} returned {returned} err {}", WSAGetLastError());
        let original: WsaRecvMsgFn = std::mem::transmute(ptr_value);
        let mut shadow = vec![0u8; 65535];
        let one = &mut WSABUF { len: shadow.len() as u32, buf: shadow.as_mut_ptr() };
        let mut name: SOCKADDR_STORAGE = std::mem::zeroed();
        let control: Vec<u64> = vec![0; 8];
        let mut msg = WSAMSG {
            name: (&mut name as *mut SOCKADDR_STORAGE).cast(),
            namelen: std::mem::size_of::<SOCKADDR_STORAGE>() as i32,
            lpBuffers: one,
            dwBufferCount: 1,
            Control: WSABUF { len: 0, buf: ptr::null_mut() },
            dwFlags: 0,
        };
        let mut recv = 0u32;
        println!("before err {}", GetLastError());
        let rc = original(s, &mut msg, &mut recv, ptr::null_mut(), None);
        let wsa_err = WSAGetLastError();
        let os_err = GetLastError();
        println!("blocking recv rc {rc} wsa_err {wsa_err} os_err {os_err} recv {recv} namelen {}", msg.namelen);
        closesocket(s);
    }
}

type WsaRecvMsgFn = unsafe extern "system" fn(
    SOCKET,
    *mut WSAMSG,
    *mut u32,
    *mut OVERLAPPED,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE,
) -> i32;
