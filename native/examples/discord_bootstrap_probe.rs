//! QA probe for the pre-entry APC launch path.
//!
//! Usage: discord_bootstrap_probe.exe <path-to-shelby-discord-proxy.dll>
//! The parent launches itself suspended through ShelbyThrone's own launcher.
//! The child is resumed and must already have the DLL loaded when its main
//! starts; it reports that and exits. The parent waits for the marker.

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn main() {
    use std::path::PathBuf;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

    if std::env::var_os("SHELBY_BOOTSTRAP_CHILD").is_some() {
        let loaded = unsafe { GetModuleHandleW(wide("shelby-discord-proxy.dll").as_ptr()) };
        let marker = std::env::var("SHELBY_BOOTSTRAP_MARKER").expect("marker path");
        let _ = std::fs::write(&marker, format!("loaded={}\n", loaded as usize != 0));
        std::process::exit(if loaded as usize != 0 { 0 } else { 3 });
    }

    let mut args = std::env::args().skip(1);
    let first = args.next().expect("dll path or --launch");
    if first == "--launch" {
        let target = PathBuf::from(args.next().expect("target exe"));
        let modules: Vec<PathBuf> = args.map(PathBuf::from).collect();
        match shelbythrone_lib::win::launch_suspended_injected_modules(&target, &modules) {
            Ok(pid) => {
                println!("launched pid={pid}");
                return;
            }
            Err(error) => {
                eprintln!("launch failed: {error}");
                std::process::exit(2);
            }
        }
    }
    let dll = first;
    let marker = std::env::temp_dir().join(format!(
        "shelby-bootstrap-probe-{}.txt",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&marker);
    std::env::set_var("SHELBY_BOOTSTRAP_CHILD", "1");
    std::env::set_var("SHELBY_BOOTSTRAP_MARKER", &marker);
    let exe = std::env::current_exe().expect("current exe");
    match shelbythrone_lib::win::launch_suspended_injected_modules(
        &exe,
        &[PathBuf::from(&dll)],
    ) {
        Ok(pid) => println!("launched pid={pid}"),
        Err(error) => {
            eprintln!("launch failed: {error}");
            std::process::exit(2);
        }
    }
    for _ in 0..100 {
        if let Ok(text) = std::fs::read_to_string(&marker) {
            print!("marker: {text}");
            let _ = std::fs::remove_file(&marker);
            std::process::exit(if text.trim() == "loaded=true" { 0 } else { 3 });
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    eprintln!("child marker was not written");
    std::process::exit(4);
}

#[cfg(not(windows))]
fn main() {}
