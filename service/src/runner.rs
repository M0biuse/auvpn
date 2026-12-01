//! The zapret bundle: where `winws2.exe` lives and how it is started.
//!
//! Only the service starts the process: WinDivert needs Administrator and the
//! app must stay unprivileged.

use auvpn_antidpi::strategies::Strategy;
use std::ffi::c_void;
use std::fs::OpenOptions;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

/// The port the bypass works on: TLS over 443.
pub const TLS_PORT: &str = "443";

/// The Lua libraries of zapret2. winws2 loads them once at startup; without
/// them it has no desync handler at all and every strategy fails.
pub const LUA_LIBS: &[&str] = &["lua\\zapret-lib.lua", "lua\\zapret-antidpi.lua"];

/// The addresses the bypass must not touch: the local networks. A router or a
/// NAS that serves TLS on 443 has no business in a DPI bypass.
pub const PRIVATE_NETWORKS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
];

/// A located zapret bundle.
#[derive(Clone, Debug)]
pub struct Bundle {
    /// The directory of the bundle; the process runs with it as work dir.
    pub dir: PathBuf,
    /// The `winws2.exe` inside it.
    pub exe: PathBuf,
}

impl Bundle {
    /// The command line of `winws2.exe` for a strategy.
    ///
    /// The order matters: the capture filter, the Lua libraries and the
    /// profile filters come first, the strategy itself last. The strategy
    /// arguments are the payload and the desync handlers, and they belong to
    /// the profile the filters above open.
    pub fn arguments(&self, strategy: &Strategy, exclude: Option<&Path>) -> Vec<String> {
        let mut args: Vec<String> = Vec::new();
        // WinDivert takes the outbound TLS; the profile narrows it down.
        args.push(format!("--wf-tcp-out={TLS_PORT}"));
        // Empty ACKs are of no use to the strategies and cost a lot of CPU.
        args.push("--wf-tcp-empty=0".to_string());
        // The Lua libraries: without them winws2 has no handler to call and
        // every `--lua-desync` of the strategy fails.
        for lib in LUA_LIBS {
            args.push(format!("--lua-init=@{}", self.dir.join(lib).display()));
        }
        // The blob a strategy refers to has to exist before it starts.
        if let Some(init) = strategy.init {
            args.push(format!("--lua-init={init}"));
        }
        // The profile: TLS only, and only on the port above.
        args.push(format!("--filter-tcp={TLS_PORT}"));
        args.push("--filter-l7=tls".to_string());
        // The local networks stay untouched.
        if let Some(path) = exclude {
            args.push(format!("--ipset-exclude={}", path.display()));
        }
        // The strategy itself.
        args.extend(strategy.args.iter().map(|a| a.to_string()));
        args
    }
}

/// Look for the bundle: the path the app gave, then next to the service, then
/// in ProgramData.
pub fn find_bundle(explicit: Option<&Path>) -> Option<Bundle> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(path) = explicit {
        candidates.push(path.to_path_buf());
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("zapret2"));
            candidates.push(dir.join("..").join("zapret2"));
        }
    }
    if let Some(program_data) = std::env::var_os("ProgramData") {
        candidates.push(PathBuf::from(program_data).join("AUVPN").join("zapret2"));
    }
    for dir in candidates {
        let exe = dir.join("winws2.exe");
        if exe.is_file() {
            return Some(Bundle { dir, exe });
        }
    }
    None
}

/// The bypass process owned by the service.
pub struct Runner {
    child: Mutex<Option<Child>>,
    job: Option<Job>,
}

/// A job that kills the bypass process when the service goes away.
///
/// Without it the child survives a forced stop of the service and keeps
/// mangling the traffic of the whole machine with nobody able to stop it:
/// two capture layers at once break TLS for every site.
struct Job(HANDLE);

impl Job {
    /// Create the job and ask Windows to kill its members when the last
    /// handle closes.
    fn new() -> Option<Job> {
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return None;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            unsafe { CloseHandle(handle) };
            return None;
        }
        Some(Job(handle))
    }

    /// Put a process into the job.
    fn assign(&self, process: &Child) -> bool {
        unsafe { AssignProcessToJobObject(self.0, process.as_raw_handle() as HANDLE) != 0 }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

// The handle of the job is only used from the thread that owns the runner,
// and the runner is shared through a mutex.
unsafe impl Send for Job {}
unsafe impl Sync for Job {}

impl Runner {
    /// A runner without a process.
    pub fn new() -> Self {
        Runner { child: Mutex::new(None), job: Job::new() }
    }

    /// Start `winws2.exe` with the strategy. A running process is replaced.
    pub fn start(&self, bundle: &Bundle, strategy: &Strategy) -> anyhow::Result<()> {
        self.stop()?;
        let exclude = write_exclude_list();
        let mut command = Command::new(&bundle.exe);
        command.args(bundle.arguments(strategy, exclude.as_deref()));
        command.current_dir(&bundle.dir);
        // winws2 talks on stdout and stderr: without a log the failure of a
        // strategy is invisible. The handles must always be valid — a child
        // that inherits nothing dies before it prints a word.
        let (out, err) = log_handles();
        command.stdout(out);
        command.stderr(err);
        // winws2 keeps running until it is stopped: the service owns it.
        let child = command
            .spawn()
            .map_err(|e| anyhow::anyhow!("не удалось запустить winws2.exe: {e}"))?;
        log_line(&format!(
            "winws2.exe started: pid={} strategy={}",
            child.id(),
            strategy.id
        ));
        // The job takes the process with the service: a service that dies must
        // not leave a bypass running that nobody can switch off.
        if let Some(job) = &self.job {
            job.assign(&child);
        }
        // The process needs a moment to open the capture filter. A request
        // that arrives before that is not intercepted and hangs: the module
        // would look alive and not work.
        wait_ready(child.id());
        let mut slot = self.lock();
        *slot = Some(child);
        Ok(())
    }

    /// Stop the bypass process.
    pub fn stop(&self) -> anyhow::Result<()> {
        let mut slot = self.lock();
        let Some(mut child) = slot.take() else { return Ok(()) };
        // The process may have ended on its own: its exit code says why.
        match child.try_wait() {
            Ok(Some(status)) => log_exit(status),
            _ => {
                log_line(&format!("winws2.exe stopped: pid={}", child.id()));
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        Ok(())
    }

    /// Is the process running right now?
    pub fn running(&self) -> bool {
        let mut slot = self.lock();
        match slot.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        }
    }

    /// The process id of the bypass, if it runs.
    ///
    /// The conflict check needs it: the bypass of the service is not a
    /// conflict with the bypass of the service.
    pub fn child_pid(&self) -> Option<u32> {
        let mut slot = self.lock();
        match slot.as_mut() {
            Some(child) => Some(child.id()),
            None => None,
        }
    }

    /// Take the lock; a poisoned lock must not take the service down.
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Child>> {
        self.child.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// Wait until the bypass process holds the capture driver.
///
/// The driver is reached through `WinDivert.dll`: the process has it mapped
/// when the filter is about to be opened. The wait is short — a slow start
/// must not hold the module hostage — and it never fails the start: a
/// process that is still loading is better than no process at all.
fn wait_ready(pid: u32) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if crate::conflict::has_driver(pid) {
            // The library is mapped: give the filter a moment to open.
            std::thread::sleep(std::time::Duration::from_millis(300));
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    log_line(&format!("winws2.exe pid={pid} did not map the capture driver in time"));
}

/// The directory of the service state.
fn service_dir() -> PathBuf {
    let program_data = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    program_data.join("AUVPN")
}

/// Where the output of `winws2.exe` goes.
fn log_file() -> Option<PathBuf> {
    Some(service_dir().join("winws2.log"))
}

/// The handles for the output of `winws2.exe`. They are always valid: a
/// process that inherits nothing dies before it manages to say a word, and
/// then the failure leaves no trace at all.
fn log_handles() -> (Stdio, Stdio) {
    let log = match log_file() {
        Some(log) => log,
        None => return (Stdio::null(), Stdio::null()),
    };
    if let Some(parent) = log.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    match OpenOptions::new().create(true).append(true).open(&log) {
        Ok(file) => match file.try_clone() {
            Ok(errors) => (Stdio::from(file), Stdio::from(errors)),
            Err(_) => (Stdio::null(), Stdio::null()),
        },
        Err(_) => (Stdio::null(), Stdio::null()),
    }
}

/// Write a line to the log of the service. The file is appended to, so the
/// history of one run stays readable.
pub fn log_line(text: &str) {
    let path = service_dir().join("antidpi-service.log");
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut existing = std::fs::read_to_string(&path).unwrap_or_default();
    existing.push_str(text);
    existing.push('\n');
    let _ = std::fs::write(&path, existing);
}

/// Write down how the bypass process ended. A process that dies right away
/// is the difference between "the strategy did not help" and "the arguments
/// are wrong".
fn log_exit(status: std::process::ExitStatus) {
    log_line(&format!(
        "winws2.exe ended: {status} (code {:?})",
        status.code()
    ));
}

/// Write the list of addresses the bypass must not touch.
fn write_exclude_list() -> Option<PathBuf> {
    let path = service_dir().join("antidpi-ipset.txt");
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).ok()?;
    }
    let mut text = String::new();
    for network in PRIVATE_NETWORKS {
        text.push_str(network);
        text.push('\n');
    }
    std::fs::write(&path, text).ok()?;
    Some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle() -> Bundle {
        Bundle { dir: PathBuf::from(r"C:\zapret2"), exe: PathBuf::from(r"C:\zapret2\winws2.exe") }
    }

    #[test]
    fn a_missing_bundle_is_not_found() {
        let missing = Path::new(r"C:\definitely\not\here");
        assert!(find_bundle(Some(missing)).is_none());
    }

    #[test]
    fn the_lua_libraries_come_before_the_strategy() {
        // Without the libraries winws2 has no handler and the strategy fails.
        let strategy = auvpn_antidpi::strategies::by_id("fake_multisplit").unwrap();
        let args = bundle().arguments(strategy, None);
        let lib = args.iter().position(|a| a.contains("zapret-lib.lua")).unwrap();
        let desync = args.iter().position(|a| a.starts_with("--lua-desync=")).unwrap();
        assert!(lib < desync);
    }

    #[test]
    fn the_profile_filters_come_before_the_payload() {
        // The payload and the handlers belong to the profile the filters open.
        let strategy = auvpn_antidpi::strategies::by_id("fake_multisplit").unwrap();
        let args = bundle().arguments(strategy, None);
        let filter = args.iter().position(|a| a == "--filter-l7=tls").unwrap();
        let payload = args.iter().position(|a| a.starts_with("--payload=")).unwrap();
        assert!(filter < payload);
    }

    #[test]
    fn the_capture_filter_takes_the_outbound_tls() {
        let strategy = auvpn_antidpi::strategies::by_id("fake_multisplit").unwrap();
        let args = bundle().arguments(strategy, None);
        assert!(args.iter().any(|a| a == "--wf-tcp-out=443"));
        assert!(args.iter().any(|a| a == "--filter-tcp=443"));
    }

    #[test]
    fn a_strategy_with_an_init_gets_it_as_a_lua_argument() {
        let strategy = auvpn_antidpi::strategies::by_id("multisplit_multisplit_seq").unwrap();
        let args = bundle().arguments(strategy, None);
        let init = args.iter().find(|a| a.starts_with("--lua-init=public_tls_pattern")).unwrap();
        assert!(init.contains("fake_default_tls"));
        // the init must not be mistaken for a file
        assert!(!init.contains("@"));
    }

    #[test]
    fn the_exclusion_list_is_passed_as_a_file() {
        let strategy = auvpn_antidpi::strategies::by_id("fake_multisplit").unwrap();
        let args = bundle().arguments(strategy, Some(Path::new(r"C:\ProgramData\AUVPN\antidpi-ipset.txt")));
        assert!(args.iter().any(|a| a == r"--ipset-exclude=C:\ProgramData\AUVPN\antidpi-ipset.txt"));
    }

    #[test]
    fn a_fresh_runner_is_not_running() {
        let runner = Runner::new();
        assert!(!runner.running());
        // stopping nothing is not an error
        assert!(runner.stop().is_ok());
    }
}
