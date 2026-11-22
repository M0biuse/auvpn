//! SCM-only host. STOP shuts down transport, not policy; no persistence promise.
use crate::guard_pipe::{Handle, Server};
use std::{io, ptr, sync::{Mutex, atomic::{AtomicBool, Ordering}}};
use windows_sys::Win32::{Foundation::*, System::{Services::*, Threading::*}};

const NAME: &str = "AUVPNGuard";
static STOP: AtomicBool = AtomicBool::new(false);
static STATUS: Mutex<Option<Status>> = Mutex::new(None);
struct Status { handle: usize, state: u32, checkpoint: u32 }
fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() }
fn report(status: &mut Status, state: u32, error: u32) -> io::Result<()> {
    let pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
    status.checkpoint = if pending { status.checkpoint + 1 } else { 0 };
    let value = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS, dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
        dwWin32ExitCode: error, dwServiceSpecificExitCode: 0,
        dwCheckPoint: status.checkpoint, dwWaitHint: if pending { 5000 } else { 0 },
    };
    if unsafe { SetServiceStatus(status.handle as SERVICE_STATUS_HANDLE, &value) } == 0 {
        return Err(io::Error::last_os_error());
    }
    status.state = state;
    Ok(())
}
unsafe extern "system" fn control(code: u32, _: u32, _: *mut std::ffi::c_void, _: *mut std::ffi::c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => { STOP.store(true, Ordering::Release); NO_ERROR }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}
unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    // Register before any fallible initialization. SCM StartService arguments are ignored.
    let handle = RegisterServiceCtrlHandlerExW(wide(NAME).as_ptr(), Some(control), ptr::null());
    if handle.is_null() { return; }
    let outcome = std::panic::catch_unwind(|| -> io::Result<()> {
        let mut status = STATUS.lock().map_err(|_| io::Error::other("status poisoned"))?;
        *status = Some(Status { handle: handle as usize, state: SERVICE_STOPPED, checkpoint: 0 });
        let status = status.as_mut().unwrap();
        report(status, SERVICE_START_PENDING, NO_ERROR)?;
        // Fixed service ImagePath arguments are administrator-controlled bootstrap
        // configuration. No client executable paths, environment or arbitrary filters.
        let args: Vec<String> = std::env::args().collect();
        if args.len() != 3 { return Err(io::Error::other("expected authorized SID and PID in SCM ImagePath")); }
        let pid = args[2].parse::<u32>().map_err(|_| io::Error::other("invalid authorized PID"))?;
        let mut server = Server::new(&args[1], pid)?;
        let stop = Handle::new(CreateEventW(ptr::null(), 1, 0, ptr::null()))?;
        // Callback only sets an atomic; this small watcher gives overlapped waits a
        // stop event without races against handle destruction or callback lifetime.
        let event = stop.0 as usize;
        let watcher = std::thread::spawn(move || {
            while !STOP.load(Ordering::Acquire) { std::thread::sleep(std::time::Duration::from_millis(20)); }
            unsafe { SetEvent(event as HANDLE); }
        });
        let running = report(status, SERVICE_RUNNING, NO_ERROR);
        let result = running.and_then(|_| server.serve(stop.0));
        STOP.store(true, Ordering::Release);
        report(status, SERVICE_STOP_PENDING, NO_ERROR).ok();
        let _ = watcher.join();
        drop(server);
        result
    });
    let error = match outcome {
        Ok(Ok(())) => NO_ERROR,
        Ok(Err(e)) => e.raw_os_error().unwrap_or(ERROR_INVALID_DATA as i32) as u32,
        Err(_) => ERROR_EXCEPTION_IN_SERVICE,
    };
    if let Ok(mut lock) = STATUS.lock() {
        if let Some(status) = lock.as_mut() { let _ = report(status, SERVICE_STOPPED, error); }
    } else {
        let mut status = Status { handle: handle as usize, state: SERVICE_STOPPED, checkpoint: 0 };
        let _ = report(&mut status, SERVICE_STOPPED, error);
    }
}

pub fn dispatch() -> io::Result<()> {
    STOP.store(false, Ordering::Release);
    let mut name = wide(NAME);
    let table = [SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: ptr::null_mut(), lpServiceProc: None }];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 { Err(io::Error::last_os_error()) }
    else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unknown_control_is_rejected_without_stop() {
        STOP.store(false, Ordering::Release);
        assert_eq!(unsafe { control(999, 0, ptr::null_mut(), ptr::null_mut()) }, ERROR_CALL_NOT_IMPLEMENTED);
        assert!(!STOP.load(Ordering::Acquire));
        assert_eq!(unsafe { control(SERVICE_CONTROL_INTERROGATE, 0, ptr::null_mut(), ptr::null_mut()) }, NO_ERROR);
    }
}
