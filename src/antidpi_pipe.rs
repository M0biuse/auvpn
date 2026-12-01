//! The named pipe client of the anti-DPI service.
//!
//! The service listens as LocalSystem on `\\.\pipe\auvpn-antidpi`; the app
//! is an ordinary user and only writes one line and reads one line. The
//! mechanics of the pipe live here so that the module of the state stays
//! inside the 500-line rule.

use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING};

/// Send a command to a pipe and read the one-line answer.
pub fn send(name: &str, command: &str) -> anyhow::Result<String> {
    let pipe = connect(name).ok_or_else(|| anyhow::anyhow!("Служба AUVPN Anti-DPI не запущена"))?;
    let mut line = command.as_bytes().to_vec();
    line.push(b'\n');
    pipe.write(&line)?;
    let mut buf = [0u8; 512];
    let read = pipe.read(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf[..read]).trim().to_string())
}

/// Open a named pipe. `None` when nothing listens there.
pub fn connect(name: &str) -> Option<Pipe> {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // The service keeps the next instance of the pipe ready, but a request
    // may still arrive in the small window between two instances.
    for attempt in 0..3 {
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
        if handle != INVALID_HANDLE_VALUE {
            return Some(Pipe(handle));
        }
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    None
}

/// An open pipe of the service.
pub struct Pipe(HANDLE);

impl Drop for Pipe {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

impl Pipe {
    /// Write the request line.
    fn write(&self, data: &[u8]) -> anyhow::Result<()> {
        use windows_sys::Win32::Storage::FileSystem::WriteFile;
        let mut written = 0u32;
        let ok = unsafe {
            WriteFile(self.0, data.as_ptr(), data.len() as u32, &mut written, std::ptr::null_mut())
        };
        anyhow::ensure!(ok != 0, "запись в службу не удалась");
        Ok(())
    }

    /// Read the answer line.
    fn read(&self, buf: &mut [u8]) -> anyhow::Result<usize> {
        use windows_sys::Win32::Storage::FileSystem::ReadFile;
        let mut read = 0u32;
        let ok = unsafe { ReadFile(self.0, buf.as_mut_ptr(), buf.len() as u32, &mut read, std::ptr::null_mut()) };
        anyhow::ensure!(ok != 0, "чтение из службы не удалось");
        Ok(read as usize)
    }
}
