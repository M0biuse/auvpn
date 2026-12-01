//! Detection of the other programs that capture the traffic.
//!
//! The capture driver is a shared resource: every program that holds a
//! WinDivert filter rewrites the packets of the whole machine. Two layers at
//! once break the TLS of every site, because the fake segment of one layer
//! lands in the middle of the handshake of the other.
//!
//! The check looks at the loaded modules of every process: the driver is
//! reached through `WinDivert.dll`, so its presence in the module list is the
//! proof that the process captures the traffic. The service owns the check
//! because it is the only part of the app that runs as LocalSystem and may
//! look into the processes of other users.

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
    MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};

/// The module through which the capture driver is reached.
const DRIVER_MODULE: &str = "WinDivert.dll";

/// A program that captures the traffic besides the bypass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict {
    /// The process id.
    pub pid: u32,
    /// The name of the image, with the extension.
    pub name: String,
}

impl Conflict {
    /// The conflict as the protocol carries it: `name:pid`.
    pub fn entry(&self) -> String {
        format!("{}:{}", self.name, self.pid)
    }
}

/// Find the programs that capture the traffic besides ours.
///
/// The process of the service and the bypass it owns are not conflicts: the
/// service knows about them.
pub fn detect(own_pid: u32, own_child: Option<u32>) -> Vec<Conflict> {
    let mut found = Vec::new();
    let Some(snapshot) = snapshot_processes() else { return found };
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut ok = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while ok {
        let pid = entry.th32ProcessID;
        if pid != own_pid && Some(pid) != own_child {
            if let Some(name) = name_of(&entry.szExeFile) {
                if has_driver(pid) {
                    found.push(Conflict { pid, name });
                }
            }
        }
        ok = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    unsafe { CloseHandle(snapshot) };
    found
}

/// Whether the process holds the capture driver.
pub fn has_driver(pid: u32) -> bool {
    let Some(snapshot) = snapshot_modules(pid) else { return false };
    let mut entry: MODULEENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
    let mut ok = unsafe { Module32FirstW(snapshot, &mut entry) } != 0;
    let mut found = false;
    while ok && !found {
        if let Some(name) = name_of(&entry.szModule) {
            found = name.eq_ignore_ascii_case(DRIVER_MODULE);
        }
        ok = unsafe { Module32NextW(snapshot, &mut entry) } != 0;
    }
    unsafe { CloseHandle(snapshot) };
    found
}

/// The snapshot of the process list.
fn snapshot_processes() -> Option<HANDLE> {
    let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if handle == INVALID_HANDLE_VALUE { None } else { Some(handle) }
}

/// The snapshot of the modules of one process.
///
/// A 32-bit process is only visible through `TH32CS_SNAPMODULE32`, and the
/// snapshot may fail while the process is starting — the call is retried.
fn snapshot_modules(pid: u32) -> Option<HANDLE> {
    for attempt in 0..3 {
        let handle = unsafe {
            CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
        };
        if handle != INVALID_HANDLE_VALUE {
            return Some(handle);
        }
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    None
}

/// The name of a wide string, trimmed.
fn name_of(raw: &[u16]) -> Option<String> {
    let len = raw.iter().position(|c| *c == 0).unwrap_or(raw.len());
    if len == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&raw[..len]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_service_does_not_conflict_with_itself() {
        // The process of the service never holds the driver, and the bypass
        // it owns must not be reported as a conflict.
        let own = std::process::id();
        let found = detect(own, None);
        assert!(found.iter().all(|c| c.pid != own));
    }

    #[test]
    fn a_conflict_is_carried_with_its_pid() {
        let conflict = Conflict { pid: 42, name: "winws.exe".into() };
        assert_eq!(conflict.entry(), "winws.exe:42");
    }

    #[test]
    fn the_driver_module_is_matched_without_case() {
        assert!("windivert.dll".eq_ignore_ascii_case(DRIVER_MODULE));
        assert!("WinDivert.dll".eq_ignore_ascii_case(DRIVER_MODULE));
    }

    #[test]
    fn a_process_that_loaded_the_driver_is_found() {
        // The check is done on the real module list of a real process: the
        // library of the bundle is loaded into this one and must be seen.
        let bundle = std::path::Path::new("../vendor/zapret2/WinDivert.dll");
        if !bundle.is_file() {
            // The bundle is fetched by scripts/fetch-zapret2.ps1; without it
            // there is nothing to load and nothing to find.
            return;
        }
        use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
        let wide: Vec<u16> = bundle
            .canonicalize()
            .unwrap_or_else(|_| bundle.to_path_buf())
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        assert!(!module.is_null(), "the driver library must load");
        assert!(
            has_driver(std::process::id()),
            "the process that loaded the driver must be found"
        );
    }
}
