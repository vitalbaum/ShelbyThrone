//! Встраивает иконку и сведения о версии в ShelbyThrone.exe.
//!
//! Используем rc.exe из Windows SDK напрямую (без build-зависимостей): .res
//! передаётся линкеру MSVC. Если SDK нет, сборка не падает — выводится
//! предупреждение, экзешник собирается без встроенного значка и версии.

use std::path::{Path, PathBuf};
use std::process::Command;

fn find_rc() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("RC_EXE") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    for var in ["WindowsSdkVerBinPath", "WindowsSdkBinPath"] {
        if let Ok(p) = std::env::var(var) {
            for rel in ["x64\\rc.exe", "rc.exe"] {
                let pb = PathBuf::from(&p).join(rel);
                if pb.is_file() {
                    return Some(pb);
                }
            }
        }
    }
    // Стандартные места Windows Kits: берём самую свежую версию SDK.
    let roots = [
        "C:\\Program Files (x86)\\Windows Kits\\10\\bin",
        "C:\\Program Files\\Windows Kits\\10\\bin",
    ];
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for root in roots {
        if let Ok(rd) = std::fs::read_dir(root) {
            for entry in rd.flatten() {
                let p = entry.path().join("x64").join("rc.exe");
                if p.is_file() {
                    candidates.push((entry.file_name().to_string_lossy().to_string(), p));
                }
            }
        }
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    candidates.into_iter().next().map(|(_, p)| p)
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/branding/icon.ico");
    // Компилируем декларативный интерфейс Slint вместе с ресурсами (шрифты, иконки).
    println!("cargo:rerun-if-changed=ui");
    slint_build::compile("ui/main.slint").expect("Не удалось скомпилировать интерфейс Slint из ui/main.slint");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    // .res понимает линкер MSVC; на других тулчейнах ресурс не встраиваем.
    if std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default() != "msvc" {
        return;
    }
    let Some(rc) = find_rc() else {
        println!("cargo:warning=rc.exe (Windows SDK) не найден: иконка и версия не будут встроены в exe.");
        return;
    };
    let out_dir = match std::env::var("OUT_DIR") {
        Ok(v) => PathBuf::from(v),
        Err(_) => return,
    };
    let icon_dst = out_dir.join("shelbythrone.ico");
    if let Err(e) = std::fs::copy("assets/branding/icon.ico", &icon_dst) {
        println!("cargo:warning=Не удалось скопировать icon.ico ({e}): ресурс иконки не встроен.");
        return;
    }
    let rc_file = out_dir.join("shelbythrone.rc");
    let res_file = out_dir.join("shelbythrone.res");
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
    let mut nums: Vec<u16> = version
        .split('.')
        .filter_map(|part| part.parse::<u16>().ok())
        .collect();
    nums.resize(4, 0);
    nums.truncate(4);
    let version_comma = format!("{},{},{},{}", nums[0], nums[1], nums[2], nums[3]);
    let content = r#"#pragma code_page(65001)
1 ICON "shelbythrone.ico"
1 VERSIONINFO
FILEVERSION 1,0,0,0
PRODUCTVERSION 1,0,0,0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "ShelbyThrone"
      VALUE "FileDescription", "ShelbyThrone"
      VALUE "FileVersion", "1.0.0.0"
      VALUE "InternalName", "ShelbyThrone"
      VALUE "LegalCopyright", "ShelbyThrone"
      VALUE "OriginalFilename", "ShelbyThrone.exe"
      VALUE "ProductName", "ShelbyThrone"
      VALUE "ProductVersion", "1.0.0.0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#
    .replace("1,0,0,0", &version_comma)
    .replace("1.0.0.0", &version);
    if let Err(e) = std::fs::write(&rc_file, content) {
        println!("cargo:warning=Не удалось записать .rc ({e}).");
        return;
    }
    let status = Command::new(&rc)
        .current_dir(&out_dir)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_file)
        .arg(&rc_file)
        .status();
    match status {
        Ok(s) if s.success() => {
            // Передаём .res линкеру только для бинарника (не для lib-тестов).
            println!("cargo:rustc-link-arg-bins={}", res_file.display());
        }
        Ok(s) => println!("cargo:warning=rc.exe завершился с кодом {s}: иконка и версия не встроены."),
        Err(e) => println!("cargo:warning=Не удалось запустить rc.exe ({e}): иконка и версия не встроены."),
    }
    let _ = Path::new("assets/branding/icon.ico");
}
