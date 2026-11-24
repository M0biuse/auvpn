//! Windows autostart via HKCU\...\Run. The stored value is the quoted path to
//! the current executable; disabling only removes our value (missing = OK).

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
    KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
};

const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const VALUE_NAME: &str = "AUVPN";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Run-key data: the exe path wrapped in quotes (paths may contain spaces).
pub fn run_value(exe: &str) -> String {
    format!("\"{exe}\"")
}

fn sync_in(subkey: &str, enabled: bool, data: &str) -> anyhow::Result<()> {
    let mut key: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wide(subkey).as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        )
    };
    anyhow::ensure!(status == ERROR_SUCCESS, "Не удалось открыть ключ реестра автозапуска: код {status}");
    let name = wide(VALUE_NAME);
    let status = if enabled {
        let bytes = wide(data);
        unsafe {
            RegSetValueExW(key, name.as_ptr(), 0, REG_SZ, bytes.as_ptr() as *const u8, (bytes.len() * 2) as u32)
        }
    } else {
        unsafe { RegDeleteValueW(key, name.as_ptr()) }
    };
    unsafe { RegCloseKey(key) };
    if !enabled && status == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    anyhow::ensure!(status == ERROR_SUCCESS, "Не удалось изменить автозапуск в реестре: код {status}");
    Ok(())
}

/// Enable/disable autostart for the current executable.
pub fn sync(enabled: bool) -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    sync_in(RUN_KEY, enabled, &run_value(&exe.to_string_lossy()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_value_quotes_the_exe_path() {
        assert_eq!(run_value(r"C:\Program Files\AUVPN\auvpn.exe"), "\"C:\\Program Files\\AUVPN\\auvpn.exe\"");
        assert_eq!(run_value(r"C:\auvpn.exe"), "\"C:\\auvpn.exe\"");
        assert_eq!(run_value(""), "\"\"");
    }

    #[test]
    fn registry_round_trip_in_isolated_key() {
        use windows_sys::Win32::System::Registry::{RegDeleteKeyW, RegGetValueW, RRF_RT_REG_SZ};
        // Never touch the real Run key: write/read/delete inside a pid-scoped key.
        let sub = format!("Software\\AUVPN-autostart-test-{}", std::process::id());
        let data = run_value(r"C:\Program Files\AUVPN\auvpn.exe");
        sync_in(&sub, true, &data).unwrap();
        let mut buf = [0u16; 512];
        let mut size = (buf.len() * 2) as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                wide(&sub).as_ptr(),
                wide(VALUE_NAME).as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut _,
                &mut size,
            )
        };
        assert_eq!(status, ERROR_SUCCESS);
        let len = (size as usize / 2).saturating_sub(1);
        assert_eq!(String::from_utf16_lossy(&buf[..len]), data);
        sync_in(&sub, false, "").unwrap();
        // Deleting a missing value is not an error.
        sync_in(&sub, false, "").unwrap();
        let status = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, wide(&sub).as_ptr()) };
        assert_eq!(status, ERROR_SUCCESS);
    }
}