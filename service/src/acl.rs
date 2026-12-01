//! The access list of the pipe.
//!
//! The app runs unprivileged, the service runs as LocalSystem. The pipe must
//! be reachable for the interactive user and for the administrators — and for
//! nobody else, so a SYSTEM pipe is never an open door to the whole machine.

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
};
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_USER};
use windows_sys::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};

/// SDDL revision 1 — the only one Windows understands.
const SDDL_REVISION_1: u32 = 1;
/// The fallback: every user logged into the machine interactively.
///
/// The group is always in the list, not only when the console user cannot be
/// found: the console session of the machine is not necessarily the session
/// of the app, and a pipe that the app cannot open is a broken module. The
/// real check is the identity of the caller (see `identity`), not this list.
const INTERACTIVE_USERS: &str = "S-1-5-4";

/// The SDDL of the pipe: LocalSystem, the administrators and the users who
/// are logged in interactively. Everyone else is denied.
pub fn sddl() -> String {
    let user = console_user_sid().unwrap_or_else(|| INTERACTIVE_USERS.to_string());
    format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{user})(A;;GA;;;{INTERACTIVE_USERS})")
}

/// The SID of the user sitting at the console, as a string.
fn console_user_sid() -> Option<String> {
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session == u32::MAX {
        return None;
    }
    let mut token: HANDLE = INVALID_HANDLE_VALUE;
    if unsafe { WTSQueryUserToken(session, &mut token) } == 0 {
        return None;
    }
    let sid = sid_of_token(token);
    unsafe { CloseHandle(token) };
    sid
}

/// The user SID of a token, as a string.
fn sid_of_token(token: HANDLE) -> Option<String> {
    let mut needed = 0u32;
    unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        return None;
    }
    // The buffer holds a pointer, so it must be aligned to a machine word.
    let words = (needed as usize).div_ceil(8).max(1);
    let mut buffer = vec![0u64; words];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr() as *mut std::ffi::c_void,
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return None;
    }
    let user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
    let mut raw: windows_sys::core::PWSTR = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut raw) } == 0 {
        return None;
    }
    // The SID comes back as a wide string: read it as one, or the result is
    // the first letter and the list of the pipe becomes nonsense.
    let text = wide_text(raw);
    unsafe { LocalFree(raw as *mut std::ffi::c_void) };
    Some(text)
}

/// The text of a wide string that the system allocated.
fn wide_text(raw: windows_sys::core::PWSTR) -> String {
    if raw.is_null() {
        return String::new();
    }
    unsafe {
        let len = (0..512).find(|&i| *raw.add(i) == 0).unwrap_or(0);
        String::from_utf16_lossy(std::slice::from_raw_parts(raw, len))
    }
}

/// The list of the pipe in one line — the log of the service shows what it
/// really uses.
pub fn summary() -> String {
    let user = console_user_sid();
    format!("sddl={} console_user={:?}", sddl(), user)
}

/// What the pipe allows and why — the diagnostic of a pipe that the app
/// cannot open.
pub fn describe() -> String {
    let user = console_user_sid();
    let sddl = sddl();
    let mut text = format!("sddl={sddl}\nconsole_user={:?}", user);
    let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut descriptor: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let mut size = 0u32;
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            &mut size,
        )
    };
    text.push_str(&format!("\nconvert_ok={ok}"));
    if ok == 0 {
        text.push_str(&format!("\nconvert_error={}", std::io::Error::last_os_error()));
    } else {
        unsafe { LocalFree(descriptor as *mut std::ffi::c_void) };
    }
    text
}

/// Build the security descriptor of the pipe. The kernel copies it, so the
/// caller may free it right after `CreateNamedPipeW`.
pub fn security_attributes(
    attributes: &mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES,
) -> Option<*mut std::ffi::c_void> {
    let wide: Vec<u16> = sddl().encode_utf16().chain(std::iter::once(0)).collect();
    let mut descriptor: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let mut size = 0u32;
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            &mut size,
        )
    };
    if ok == 0 {
        return None;
    }
    attributes.nLength = std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>() as u32;
    attributes.lpSecurityDescriptor = descriptor as *mut std::ffi::c_void;
    attributes.bInheritHandle = 0;
    Some(descriptor as *mut std::ffi::c_void)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_console_user_sid_looks_like_a_sid() {
        // The SID comes from the system as a wide string. Read it as a narrow
        // one and the list of the pipe gets "S" instead of the SID: the
        // descriptor is then refused and the app cannot open the pipe.
        if let Some(sid) = console_user_sid() {
            assert!(sid.starts_with("S-1-"), "not a SID: {sid}");
            assert!(sid.len() > 8, "SID too short: {sid}");
        }
    }

    #[test]
    fn a_wide_string_is_read_as_wide() {
        let wide: Vec<u16> = "S-1-5-32-544".encode_utf16().chain(std::iter::once(0)).collect();
        let text = wide_text(wide.as_ptr() as windows_sys::core::PWSTR);
        assert_eq!(text, "S-1-5-32-544");
    }

    #[test]
    fn the_sddl_always_grants_system_and_administrators() {
        let sddl = sddl();
        assert!(sddl.contains(";;;SY)"), "{sddl}");
        assert!(sddl.contains(";;;BA)"), "{sddl}");
        assert!(sddl.starts_with("D:P("), "{sddl}");
        // four trustees: SYSTEM, administrators, the console user and the
        // interactive users
        assert_eq!(sddl.matches("(A;;GA;;;").count(), 4, "{sddl}");
        assert!(sddl.contains("S-1-5-4"), "{sddl}");
    }
}
