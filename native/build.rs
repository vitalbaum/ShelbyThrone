//! Встраивает иконку, сведения о версии и манифест UAC в ShelbyThrone.exe.
//!
//! Используем rc.exe из Windows SDK напрямую (без build-зависимостей): .res
//! передаётся линкеру MSVC. Манифест `requireAdministrator` встраиваем только
//! в основной exe: вспомогательный discord-helper не должен требовать UAC.
//! Если SDK нет, сборка не падает — выводится предупреждение.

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
    println!("cargo:rerun-if-changed=assets/branding/shelbythrone.manifest");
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
        println!("cargo:warning=rc.exe (Windows SDK) не найден: иконка, версия и манифест UAC не будут встроены в exe.");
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
    let manifest_src = Path::new("assets/branding/shelbythrone.manifest");
    let manifest_dst = out_dir.join("shelbythrone.manifest");
    if let Err(e) = std::fs::copy(manifest_src, &manifest_dst) {
        println!("cargo:warning=Не удалось подготовить манифест UAC ({e}): приложение не будет требовать права администратора.");
    }
    let manifest_rc_file = out_dir.join("shelbythrone-manifest.rc");
    let manifest_res_file = out_dir.join("shelbythrone-manifest.res");
    let manifest_rc = "1 24 \"shelbythrone.manifest\"\n";
    let manifest_ready = std::fs::write(&manifest_rc_file, manifest_rc).is_ok() && manifest_dst.is_file();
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
    // RT_MANIFEST (24), ID 1. Основной exe должен ВСЕГДА запускаться через
    // UAC: без прав администратора ipconfig /flushdns возвращает ошибку.
    if manifest_ready {
        let status = Command::new(&rc)
            .current_dir(&out_dir)
            .arg("/nologo")
            .arg("/fo")
            .arg(&manifest_res_file)
            .arg(&manifest_rc_file)
            .status();
        match status {
            Ok(s) if s.success() => {
                println!(
                    "cargo:rustc-link-arg-bin=ShelbyThrone={}",
                    manifest_res_file.display()
                );
            }
            Ok(s) => println!("cargo:warning=rc.exe завершился с кодом {s}: манифест requireAdministrator не встроен."),
            Err(e) => println!("cargo:warning=Не удалось запустить rc.exe для манифеста UAC ({e})."),
        }
    } else {
        println!("cargo:warning=Манифест requireAdministrator не подготовлен: приложение не будет требовать права администратора.");
    }
    let _ = Path::new("assets/branding/icon.ico");
}
