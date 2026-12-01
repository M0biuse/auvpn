//! A tiny client for the pipe of the service.
//!
//! The app has its own client; this one is for diagnostics: it answers
//! "is the service alive and what does it say?" without starting the app.

use auvpn_antidpi::protocol::SERVICE_PIPE;
use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING};

/// Send a command and read the one-line answer.
pub fn send(command: &str) -> anyhow::Result<String> {
    let pipe = open()?;
    let mut line = command.as_bytes().to_vec();
    line.push(b'\n');
    let result = write(pipe, &line).and_then(|_| {
        let mut buffer = [0u8; 1024];
        let read = read(pipe, &mut buffer)?;
        Ok(String::from_utf8_lossy(&buffer[..read]).trim().to_string())
    });
    close(pipe);
    result
}

/// Open the pipe of the service.
fn open() -> anyhow::Result<HANDLE> {
    let wide: Vec<u16> = SERVICE_PIPE.encode_utf16().chain(std::iter::once(0)).collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        anyhow::bail!("служба не запущена");
    }
    Ok(handle)
}

/// Write the request line.
fn write(handle: HANDLE, data: &[u8]) -> anyhow::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::WriteFile;
    let mut written = 0u32;
    let ok = unsafe {
        WriteFile(handle, data.as_ptr(), data.len() as u32, &mut written, std::ptr::null_mut())
    };
    anyhow::ensure!(ok != 0, "запись в службу не удалась");
    Ok(())
}

/// Read the answer line.
fn read(handle: HANDLE, buffer: &mut [u8]) -> anyhow::Result<usize> {
    use windows_sys::Win32::Storage::FileSystem::ReadFile;
    let mut count = 0u32;
    let ok = unsafe {
        ReadFile(handle, buffer.as_mut_ptr(), buffer.len() as u32, &mut count, std::ptr::null_mut())
    };
    anyhow::ensure!(ok != 0, "чтение из службы не удалось");
    Ok(count as usize)
}

/// Close the pipe.
pub fn close(handle: HANDLE) {
    unsafe { CloseHandle(handle) };
}
