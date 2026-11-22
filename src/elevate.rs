//! Admin-elevation helpers for TUN mode ("Весь компьютер").
//! TUN needs an elevated process; the settings UI shows a warning and a
//! one-click "restart as administrator" button when it is missing.

#[link(name = "shell32")]
extern "system" {
    fn IsUserAnAdmin() -> i32;
    fn ShellExecuteW(
        hwnd: isize,
        op: *const u16,
        file: *const u16,
        params: *const u16,
        dir: *const u16,
        show: i32,
    ) -> isize;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Whether the current process runs with administrator rights.
pub fn is_elevated() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

/// Relaunch the current executable elevated (UAC prompt) and exit this
/// instance. No-op when the exe path is unknown or the user declines UAC
/// (ShellExecuteW returns <= 32 on failure/cancel).
pub fn restart_elevated() {
    let Ok(exe) = std::env::current_exe() else { return };
    let op = wide("runas");
    let file = wide(&exe.to_string_lossy());
    let dir = exe.parent().map(|p| wide(&p.to_string_lossy()));
    let ret = unsafe {
        ShellExecuteW(
            0,
            op.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            dir.as_ref().map(|d| d.as_ptr()).unwrap_or(std::ptr::null()),
            1, // SW_SHOWNORMAL
        )
    };
    if ret > 32 {
        std::process::exit(0);
    }
}