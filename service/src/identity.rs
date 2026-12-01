//! Who is on the other end of the pipe.
//!
//! The access list of the pipe has to let the app in, but it must not be an
//! open door: the service runs as LocalSystem and starts a capture driver.
//! The list alone cannot decide it — the console session of the machine is
//! not necessarily the session of the app, and the token of a filtered
//! administrator carries its groups in a form the list check does not
//! understand.
//!
//! So the list opens the pipe, and the service asks the kernel who the
//! caller is: the client process of the pipe is looked up, its token is
//! opened, and the call must come from an administrator of the machine.

use std::ffi::c_void;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, TokenGroups, TOKEN_GROUPS, TOKEN_QUERY,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows_sys::Win32::System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

/// The group of the local administrators.
const ADMINISTRATORS: &str = "S-1-5-32-544";

/// The SID of the local administrators, once.
fn administrators_sid() -> Option<*mut c_void> {
    static SID: OnceLock<Option<usize>> = OnceLock::new();
    let value = *SID.get_or_init(|| {
        let wide: Vec<u16> = ADMINISTRATORS.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sid: *mut c_void = std::ptr::null_mut();
        let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) };
        if ok == 0 {
            None
        } else {
            Some(sid as usize)
        }
    });
    value.map(|sid| sid as *mut c_void)
}

/// Is the client of the pipe an administrator of this machine?
///
/// The answer is `false` when the caller cannot be identified at all: the
/// check fails closed.
pub fn caller_is_administrator(pipe: HANDLE) -> bool {
    let Some(admin) = administrators_sid() else { return false };
    let mut pid = 0u32;
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 || pid == 0 {
        return false;
    }
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return false;
    }
    let mut token = INVALID_HANDLE_VALUE;
    let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    unsafe { CloseHandle(process) };
    if opened == 0 {
        return false;
    }
    let answer = token_has_administrators(token, admin);
    unsafe { CloseHandle(token) };
    answer
}

/// Whether the groups of the token contain the administrators.
///
/// A filtered administrator keeps its group in the token, only marked
/// "deny only": the group is still the one of the user who owns the
/// machine, and the pipe is opened by that very user.
fn token_has_administrators(token: HANDLE, admin: *mut c_void) -> bool {
    let mut needed = 0u32;
    unsafe { GetTokenInformation(token, TokenGroups, std::ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        return false;
    }
    // The buffer holds pointers, so it must be aligned to a machine word.
    let words = (needed as usize).div_ceil(8).max(1);
    let mut buffer = vec![0u64; words];
    let ok = unsafe {
        GetTokenInformation(token, TokenGroups, buffer.as_mut_ptr() as *mut c_void, needed, &mut needed)
    };
    if ok == 0 {
        return false;
    }
    let groups = unsafe { &*(buffer.as_ptr() as *const TOKEN_GROUPS) };
    let count = groups.GroupCount as usize;
    if count == 0 {
        return false;
    }
    // The structure carries one group inline; the rest follow it in the
    // buffer, so the whole list is a slice from the first one.
    let list = unsafe { std::slice::from_raw_parts(groups.Groups.as_ptr(), count) };
    list.iter().any(|entry| unsafe { EqualSid(entry.Sid, admin) } != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_administrators_group_is_resolved() {
        assert!(administrators_sid().is_some(), "S-1-5-32-544 must resolve");
    }

    #[test]
    fn an_unknown_caller_is_not_an_administrator() {
        // A pipe that has no client: the check fails closed.
        assert!(!caller_is_administrator(INVALID_HANDLE_VALUE));
    }
}
