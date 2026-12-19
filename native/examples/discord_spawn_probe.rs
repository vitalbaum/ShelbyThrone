//! QA probe for the Discord child-process injection hook.
//! Usage: discord_spawn_probe.exe <path-to-shelby-discord-proxy.dll>
//! The parent loads the DLL itself and then spawns a child of the same exe.
//! The CreateProcessW hook must inject the DLL into the child before it runs.

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn main() {
    use std::io::{Read, Write};
    use std::net::{TcpStream, UdpSocket};
    use std::time::Duration;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, LoadLibraryW};

    let dll = std::env::args().nth(1).expect("dll path");
    let dll_wide = wide(&dll);
    let is_child = std::env::args().any(|a| a == "--child");
    unsafe {
        if is_child {
            let module = GetModuleHandleW(wide("shelby-discord-proxy.dll").as_ptr());
            println!("CHILD injected={}", module as usize != 0);
            if module as usize == 0 {
                std::process::exit(2);
            }
        } else {
            let module = LoadLibraryW(dll_wide.as_ptr());
            println!("PARENT loaded={}", module as usize != 0);
            if module as usize == 0 {
                std::process::exit(2);
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    if is_child {
        let mut stream = TcpStream::connect("192.168.1.159:19090").expect("tcp connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(b"child-tcp").unwrap();
        let mut response = [0u8; 64];
        let n = stream.read(&mut response).expect("tcp read");
        println!("CHILD tcp={:?}", String::from_utf8_lossy(&response[..n]));
        drop(stream);

        let udp = UdpSocket::bind("0.0.0.0:0").expect("bind udp");
        udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        udp.send_to(b"child-udp", "192.168.1.159:19091")
            .expect("udp send");
        let mut buf = [0u8; 2048];
        let (n, from) = udp.recv_from(&mut buf).expect("udp recv");
        println!(
            "CHILD udp={:?} from={}",
            String::from_utf8_lossy(&buf[..n]),
            from
        );
        return;
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--child")
        .arg(&dll)
        .status()
        .expect("spawn child");
    println!("PARENT child_status={status}");
}

#[cfg(not(windows))]
fn main() {}
