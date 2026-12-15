//! Автозапуск: HKCU\Software\Microsoft\Windows\CurrentVersion\Run, значение ShelbyThrone.

use std::path::Path;

/// Включить/выключить автозапуск. Включает `"<exe>" --minimized`.
#[cfg(windows)]
pub fn apply(enabled: bool, exe: &Path) -> Result<(), String> {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE: &str = "ShelbyThrone";
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if enabled {
        let (key, _) = hkcu
            .create_subkey(RUN_KEY)
            .map_err(|e| format!("Не удалось открыть ключ автозапуска: {e}"))?;
        let cmd = format!("\"{}\" --minimized", exe.display());
        key.set_value(VALUE, &cmd)
            .map_err(|e| format!("Не удалось записать автозапуск: {e}"))?;
        Ok(())
    } else {
        match hkcu.open_subkey_with_flags(RUN_KEY, KEY_READ | KEY_WRITE) {
            Ok(key) => match key.delete_value(VALUE) {
                Ok(()) => Ok(()),
                Err(e) => {
                    let not_found = e.kind() == std::io::ErrorKind::NotFound;
                    if not_found || e.raw_os_error() == Some(2) {
                        Ok(())
                    } else {
                        Err(format!("Не удалось удалить автозапуск: {e}"))
                    }
                }
            },
            Err(_) => Ok(()),
        }
    }
}

#[cfg(not(windows))]
pub fn apply(_enabled: bool, _exe: &Path) -> Result<(), String> {
    Ok(())
}

/// Автозапуск только фонового помощника Discord (без окна и без автоподключения VPN).
#[cfg(windows)]
pub fn discord_helper_autostart(enabled: bool, exe: &Path) -> Result<(), String> {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE: &str = "ShelbyThroneDiscordHelper";
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if enabled {
        let (key, _) = hkcu
            .create_subkey(RUN_KEY)
            .map_err(|e| format!("Не удалось открыть ключ автозапуска: {e}"))?;
        let cmd = format!("\"{}\" --discord-helper", exe.display());
        key.set_value(VALUE, &cmd)
            .map_err(|e| format!("Не удалось записать автозапуск помощника Discord: {e}"))?;
        Ok(())
    } else {
        match hkcu.open_subkey_with_flags(RUN_KEY, KEY_READ | KEY_WRITE) {
            Ok(key) => match key.delete_value(VALUE) {
                Ok(()) => Ok(()),
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(2) {
                        Ok(())
                    } else {
                        Err(format!("Не удалось удалить автозапуск помощника Discord: {e}"))
                    }
                }
            },
            Err(_) => Ok(()),
        }
    }
}

#[cfg(not(windows))]
pub fn discord_helper_autostart(_enabled: bool, _exe: &Path) -> Result<(), String> {
    Ok(())
}
