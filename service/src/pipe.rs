//! The named pipe server: one request line in, one answer line out.
//!
//! The next instance of the pipe is created before the current one is
//! closed, so the app never sees "the pipe is busy" between two requests.

use crate::acl;
use crate::engine::Engine;
use auvpn_antidpi::protocol::{Answer, Command, SERVICE_PIPE};
use std::ffi::c_void;
use std::sync::Arc;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_MESSAGE,
    PIPE_TYPE_MESSAGE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

/// The buffer of one request or answer.
const BUFFER: u32 = 4096;

/// Start the pipe server in the background.
pub fn spawn(engine: Arc<Engine>) {
    std::thread::spawn(move || serve(engine));
}

/// The server loop.
fn serve(engine: Arc<Engine>) {
    let name: Vec<u16> = SERVICE_PIPE.encode_utf16().chain(std::iter::once(0)).collect();
    let mut handle = match create_pipe(&name) {
        Some(handle) => handle,
        None => return,
    };
    loop {
        // The next instance must exist before the current one is closed:
        // while the service is busy with a long request (a scan takes
        // minutes), a client that arrives has to wait for its turn instead
        // of being told that the service is not running.
        let next = create_pipe(&name);
        // A client may already be waiting: ConnectNamedPipe then fails with
        // ERROR_PIPE_CONNECTED, which is not an error for us.
        unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
        // The list of the pipe lets the interactive users in; the service
        // decides who may command it. The check fails closed: a caller that
        // cannot be identified gets nothing.
        let allowed = crate::identity::caller_is_administrator(handle);
        let answer = match read_request(handle) {
            Some(request) if allowed => {
                let command = Command::parse(&request);
                engine.handle(command).encode()
            }
            Some(_) => Answer::Error(auvpn_antidpi::protocol::ERR_NOT_ALLOWED.to_string()).encode(),
            None => Answer::Error(auvpn_antidpi::protocol::ERR_UNKNOWN.to_string()).encode(),
        };
        write_answer(handle, &answer);
        unsafe {
            DisconnectNamedPipe(handle);
            CloseHandle(handle);
        }
        match next {
            Some(next) => handle = next,
            None => return,
        }
    }
}

/// Create one instance of the pipe.
fn create_pipe(name: &[u16]) -> Option<HANDLE> {
    let mut attributes = SECURITY_ATTRIBUTES::default();
    let descriptor = acl::security_attributes(&mut attributes);
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            BUFFER,
            BUFFER,
            0,
            &attributes,
        )
    };
    if let Some(descriptor) = descriptor {
        unsafe { windows_sys::Win32::Foundation::LocalFree(descriptor as *mut c_void) };
    }
    if handle == INVALID_HANDLE_VALUE { None } else { Some(handle) }
}

/// Read the request line.
fn read_request(handle: HANDLE) -> Option<String> {
    let mut buffer = vec![0u8; BUFFER as usize];
    let mut read = 0u32;
    let ok = unsafe {
        ReadFile(handle, buffer.as_mut_ptr(), BUFFER, &mut read, std::ptr::null_mut())
    };
    if ok == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&buffer[..read as usize]).to_string();
    let line = text.lines().next().unwrap_or("").trim().to_string();
    if line.is_empty() { None } else { Some(line) }
}

/// Write the answer line.
fn write_answer(handle: HANDLE, answer: &str) {
    let mut bytes = answer.as_bytes().to_vec();
    bytes.push(b'\n');
    let mut written = 0u32;
    unsafe {
        WriteFile(
            handle,
            bytes.as_ptr(),
            bytes.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        )
    };
}
