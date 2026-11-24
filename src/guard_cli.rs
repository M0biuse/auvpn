//! Elevated recovery CLI: --guard-status / --guard-release.
//! Handled before any Slint window exists; restores networking without reboot
//! when the app was killed while armed.
use auvpn::guard_controller::{PeerEvidence, Store};
use auvpn::guard_static::{Durable, native::{Native, ABSENT}};
use std::ptr::{null, null_mut};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action { Status, Release }

pub fn parse(args: &[String]) -> Result<Option<Action>, String> {
    let mut action: Option<Action> = None;
    for arg in args {
        let next = match arg.as_str() {
            "--guard-status" => Action::Status,
            "--guard-release" => Action::Release,
            _ => continue,
        };
        if action.is_some() { return Err("use only one of --guard-status / --guard-release".into()); }
        action = Some(next);
    }
    Ok(action)
}

pub fn run(action: Action) -> anyhow::Result<()> {
    let attached = attach_console();
    let result = execute(action);
    let text = match &result { Ok(text) => text.clone(), Err(e) => format!("AUVPN guard: {e}") };
    emit(&text, attached);
    result.map(|_| ()).map_err(|e| anyhow::anyhow!(e))
}

fn execute(action: Action) -> Result<String, String> {
    if !crate::elevate::is_elevated() {
        return Err("requires an elevated console. Run as administrator: auvpn.exe --guard-release".into());
    }
    let native = match Native::open_existing() {
        Ok(n) => n,
        Err(ABSENT) => return Ok(match action {
            Action::Status => "AUVPN static kill switch: not armed (no owned objects)".into(),
            Action::Release => "AUVPN static kill switch: nothing to release".into(),
        }),
        Err(e) => return Err(format!("cannot open static guard store: {e}")),
    };
    let mut store = Durable::reopen(native);
    let snapshot = store.inspect_owned().map_err(|e| format!("owned namespace audit failed: {e}"))?;
    match action {
        Action::Status => Ok(format!("AUVPN static kill switch: state={:?} generation={} filters={}",
            snapshot.state, snapshot.generation, snapshot.filters.len())),
        Action::Release => {
            let peer = PeerEvidence { elevated: true, protected_install: true, core_verified: true };
            store.destroy_authorized(&peer, snapshot.generation, true)
                .map_err(|e| format!("release failed (network may still be blocked): {e}"))?;
            Ok("AUVPN static kill switch: owned objects deleted; networking restored".into())
        }
    }
}

/// GUI-subsystem exe: reconnect stdout to the parent console when launched from one.
fn attach_console() -> bool {
    use windows_sys::Win32::{Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{CreateFileW, FILE_SHARE_WRITE, OPEN_EXISTING},
        System::Console::{AttachConsole, SetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE}};
    unsafe {
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 { return false; }
        let con: Vec<u16> = "CONOUT$".encode_utf16().chain(Some(0)).collect();
        let out = CreateFileW(con.as_ptr(), GENERIC_WRITE, FILE_SHARE_WRITE, null(), OPEN_EXISTING, 0, null_mut());
        if out != INVALID_HANDLE_VALUE {
            SetStdHandle(STD_OUTPUT_HANDLE, out);
            SetStdHandle(STD_ERROR_HANDLE, out);
        }
        true
    }
}

fn emit(text: &str, attached: bool) {
    if attached {
        println!("{text}");
        return;
    }
    // No parent console (e.g. launched from Explorer): show the result in a dialog.
    use windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW;
    let wide: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    let caption: Vec<u16> = "AUVPN guard".encode_utf16().chain(Some(0)).collect();
    unsafe { MessageBoxW(null_mut(), wide.as_ptr(), caption.as_ptr(), 0); }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(list: &[&str]) -> Vec<String> { list.iter().map(|s| s.to_string()).collect() }
    #[test]
    fn parses_guard_flags_only() {
        assert_eq!(parse(&args(&[])).unwrap(), None);
        assert_eq!(parse(&args(&["--other", "value"])).unwrap(), None);
        assert_eq!(parse(&args(&["--guard-status"])).unwrap(), Some(Action::Status));
        assert_eq!(parse(&args(&["--guard-release"])).unwrap(), Some(Action::Release));
        assert_eq!(parse(&args(&["--noise", "--guard-release"])).unwrap(), Some(Action::Release));
        assert!(parse(&args(&["--guard-status", "--guard-release"])).is_err());
        assert!(parse(&args(&["--guard-status", "--guard-status"])).is_err());
    }
}