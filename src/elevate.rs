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
    fn ShellExecuteExW(info: *mut ShellExecuteInfoW) -> i32;
}

/// The information block of `ShellExecuteExW`.
///
/// The layout is the one of the Win32 API: the structure is passed to the
/// system as it is, so every field must keep its place.
#[repr(C)]
struct ShellExecuteInfoW {
    cb_size: u32,
    f_mask: u32,
    hwnd: isize,
    lp_verb: *const u16,
    lp_file: *const u16,
    lp_parameters: *const u16,
    lp_directory: *const u16,
    n_show: i32,
    h_inst_app: isize,
    lp_id_list: *mut std::ffi::c_void,
    lp_class: *const u16,
    hkey_class: isize,
    dw_hot_key: u32,
    h_icon: isize,
    h_process: *mut std::ffi::c_void,
}

/// Ask the system for the process handle of the launched program.
const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;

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

/// Run a program with administrator rights and wait for it.
///
/// The user confirms the UAC prompt: nothing is started without it. The
/// answer is `false` when the prompt was declined or the program refused to
/// start — the caller shows that to the user.
pub fn run_elevated(program: &str, arguments: &str) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::WaitForSingleObject;
    let op = wide("runas");
    let file = wide(program);
    let params = wide(arguments);
    let mut info = ShellExecuteInfoW {
        cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
        f_mask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: 0,
        lp_verb: op.as_ptr(),
        lp_file: file.as_ptr(),
        lp_parameters: params.as_ptr(),
        lp_directory: std::ptr::null(),
        n_show: 0, // SW_HIDE
        h_inst_app: 0,
        lp_id_list: std::ptr::null_mut(),
        lp_class: std::ptr::null(),
        hkey_class: 0,
        dw_hot_key: 0,
        h_icon: 0,
        h_process: std::ptr::null_mut(),
    };
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return false;
    }
    if info.h_process.is_null() {
        return true;
    }
    // The service must be registered before the app asks it for anything.
    let waited = unsafe { WaitForSingleObject(info.h_process, 60_000) };
    unsafe { CloseHandle(info.h_process as windows_sys::Win32::Foundation::HANDLE) };
    waited == WAIT_OBJECT_0
}