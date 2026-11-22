//! Local, bounded transport. SCM supplies SID/PID, never an IPC payload.
use crate::guard_protocol::{Operation, Session, FRAME_SIZE};
use std::{io, mem, ptr};
use windows_sys::Win32::{Foundation::*, Security::{*, Authorization::*},
    Storage::FileSystem::*, System::{IO::*, Pipes::*, Threading::*}};

pub const PIPE_NAME: &str = r"\\.\pipe\AUVPN.Guard.v1";
pub const DEADLINE_MS: u32 = 2000;
pub struct Handle(pub(crate) HANDLE);
impl Handle {
    pub(crate) fn new(raw: HANDLE) -> io::Result<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE { Err(io::Error::last_os_error()) }
        else { Ok(Self(raw)) }
    }
}
impl Drop for Handle { fn drop(&mut self) { unsafe { CloseHandle(self.0); } } }
fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() }
fn check(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

// Aligned storage for TOKEN_USER / TOKEN_STATISTICS. Never trust variable-length IPC.
fn token_info(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<usize>> {
    unsafe {
        let mut size = 0;
        GetTokenInformation(token, class, ptr::null_mut(), 0, &mut size);
        if size == 0 || size > 65536 { return Err(io::Error::other("invalid token size")); }
        let mut data = vec![0usize; (size as usize).div_ceil(mem::size_of::<usize>())];
        check(GetTokenInformation(token, class, data.as_mut_ptr().cast(), size, &mut size))?;
        Ok(data)
    }
}
fn identity(token: HANDLE) -> io::Result<(String, LUID, u32)> {
    unsafe {
        let user = token_info(token, TokenUser)?;
        let sid = (*(user.as_ptr().cast::<TOKEN_USER>())).User.Sid;
        let mut text = ptr::null_mut();
        check(ConvertSidToStringSidW(sid, &mut text))?;
        let mut len = 0;
        while *text.add(len) != 0 { len += 1; }
        let sid_text = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        let stats = token_info(token, TokenStatistics)?;
        let stats = &*stats.as_ptr().cast::<TOKEN_STATISTICS>();
        let session = token_info(token, TokenSessionId)?;
        Ok((sid_text, stats.AuthenticationId, *session.as_ptr().cast::<u32>()))
    }
}

pub struct Server {
    pipe: Handle,
    process: Handle,
    pid: u32,
    identity: (String, LUID, u32),
}
impl Server {
    // Only trusted SCM startup configuration may select the client. An administrator
    // is part of the trust boundary. No environment or pipe-supplied identity.
    pub fn new(sid: &str, pid: u32) -> io::Result<Self> {
        if pid == 0 { return Err(io::Error::other("missing authorized client PID")); }
        unsafe {
            let mut own_raw = ptr::null_mut();
            check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut own_raw))?;
            let own_token = Handle::new(own_raw)?;
            if identity(own_token.0)?.0 != "S-1-5-18" {
                return Err(io::Error::other("guard host requires LocalSystem"));
            }
            let process = Handle::new(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid))?;
            let mut raw = ptr::null_mut();
            check(OpenProcessToken(process.0, TOKEN_QUERY, &mut raw))?;
            let token = Handle::new(raw)?;
            let identity = identity(token.0)?;
            if identity.0 != sid || identity.2 == 0 {
                return Err(io::Error::other("authorized client SID/session mismatch"));
            }
            // Never grant FILE_APPEND_DATA (also FILE_CREATE_PIPE_INSTANCE) to client.
            let sddl = wide(&format!("O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00120183;;;{})", identity.0));
            let mut sd = ptr::null_mut();
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, ptr::null_mut()))?;
            let sa = SECURITY_ATTRIBUTES { nLength: mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd, bInheritHandle: 0 };
            let pipe = Handle::new(CreateNamedPipeW(wide(PIPE_NAME).as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
                1, FRAME_SIZE as u32, FRAME_SIZE as u32, DEADLINE_MS, &sa));
            LocalFree(sd);
            Ok(Self { pipe: pipe?, process, pid, identity })
        }
    }
    fn authenticate(&self) -> io::Result<()> {
        unsafe {
            let mut pid = 0;
            check(GetNamedPipeClientProcessId(self.pipe.0, &mut pid))?;
            if pid != self.pid || WaitForSingleObject(self.process.0, 0) != WAIT_TIMEOUT {
                return Err(io::Error::other("client process mismatch or exited"));
            }
            check(ImpersonateNamedPipeClient(self.pipe.0))?;
            // Always revert, even when token acquisition or verification fails.
            let result = (|| {
                let mut raw = ptr::null_mut();
                check(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw))?;
                let token = Handle::new(raw)?;
                let level = token_info(token.0, TokenImpersonationLevel)?;
                if *level.as_ptr().cast::<i32>() < SecurityIdentification {
                    return Err(io::Error::other("anonymous impersonation"));
                }
                let id = identity(token.0)?;
                if id.0 != self.identity.0 || id.1.LowPart != self.identity.1.LowPart
                    || id.1.HighPart != self.identity.1.HighPart || id.2 != self.identity.2 {
                    return Err(io::Error::other("token identity/logon/session mismatch"));
                }
                Ok(())
            })();
            if RevertToSelf() == 0 {
                // Microsoft requires terminating rather than continuing impersonated.
                std::process::abort();
            }
            result
        }
    }
    pub fn serve(&mut self, stop: HANDLE) -> io::Result<()> {
        unsafe {
            while WaitForSingleObject(stop, 0) == WAIT_TIMEOUT {
                let connected = transfer(self.pipe.0, stop, None, false);
                if WaitForSingleObject(stop, 0) != WAIT_TIMEOUT { break; }
                if connected.is_err() { DisconnectNamedPipe(self.pipe.0); continue; }
                let mut session = Session::default();
                // Fixed connection budget prevents one authenticated client monopolizing.
                for _ in 0..16 {
                    let mut frame = [0; FRAME_SIZE];
                    if transfer(self.pipe.0, stop, Some(&mut frame), false).is_err() { break; }
                    if self.authenticate().is_err() { break; }
                    let Ok(request) = session.read(&mut &frame[..]) else { break; };
                    let mut response = unavailable_response(request.operation, request.sequence);
                    if transfer(self.pipe.0, stop, Some(&mut response), true).is_err() { break; }
                }
                // No FlushFileBuffers: it could wait forever for a malicious reader.
                DisconnectNamedPipe(self.pipe.0);
            }
        }
        Ok(())
    }
}

// AUGR v1: code 1 = backend unavailable; state 0 = unknown (NOT Released).
// No generation or persistence claim is emitted without actual store inspection.
pub fn unavailable_response(operation: Operation, sequence: u64) -> [u8; FRAME_SIZE] {
    let mut frame = [0; FRAME_SIZE];
    frame[..4].copy_from_slice(b"AUGR"); frame[4] = 1; frame[5] = 1;
    frame[6] = match operation { Operation::Status => 0, Operation::Arm => 1, Operation::Release => 2 };
    frame[16..24].copy_from_slice(&sequence.to_le_bytes()); frame
}

fn transfer(pipe: HANDLE, stop: HANDLE, buffer: Option<&mut [u8; FRAME_SIZE]>, write: bool) -> io::Result<()> {
    unsafe {
        let event = Handle::new(CreateEventW(ptr::null(), 1, 0, ptr::null()))?;
        let mut ov: OVERLAPPED = mem::zeroed(); ov.hEvent = event.0;
        let is_connect = buffer.is_none();
        let mut count = 0;
        let ok = match buffer {
            None => ConnectNamedPipe(pipe, &mut ov),
            Some(bytes) if write => WriteFile(pipe, bytes.as_ptr(), FRAME_SIZE as u32, ptr::null_mut(), &mut ov),
            Some(bytes) => ReadFile(pipe, bytes.as_mut_ptr(), FRAME_SIZE as u32, ptr::null_mut(), &mut ov),
        };
        if ok == 0 {
            let error = GetLastError();
            if is_connect && error == ERROR_PIPE_CONNECTED { return Ok(()); }
            if error != ERROR_IO_PENDING { return Err(io::Error::from_raw_os_error(error as i32)); }
            let handles = [stop, event.0];
            let wait = WaitForMultipleObjects(2, handles.as_ptr(), 0, DEADLINE_MS);
            if wait != WAIT_OBJECT_0 + 1 {
                CancelIoEx(pipe, &ov);
                // Drain completion before stack buffer/OVERLAPPED/event are dropped.
                GetOverlappedResult(pipe, &ov, &mut count, 1);
                return Err(io::Error::new(io::ErrorKind::TimedOut, "stopped or IPC deadline"));
            }
        }
        check(GetOverlappedResult(pipe, &ov, &mut count, 0))?;
        if !is_connect && count != FRAME_SIZE as u32 { return Err(io::Error::other("partial frame")); }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unavailable_never_claims_policy_or_durability() {
        for operation in [Operation::Status, Operation::Arm, Operation::Release] {
            let bytes = unavailable_response(operation, 7);
            assert_eq!(&bytes[..4], b"AUGR");
            assert_eq!(bytes[5], 1);
            assert_eq!(&bytes[7..16], &[0; 9]);
            assert_eq!(&bytes[24..], &[0; 8]);
            assert_eq!(u64::from_le_bytes(bytes[16..24].try_into().unwrap()), 7);
        }
    }
}
