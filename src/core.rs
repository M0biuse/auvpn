//! sing-box core lifecycle: spawn/stop the child process, talk to Clash API.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const CLASH_API: &str = "http://127.0.0.1:9090";

pub struct CoreManager {
    child: Option<Child>,
    job: Option<crate::core_job::Job>,
    guard: Option<crate::guard::Guard>,
}

impl CoreManager {
    pub fn new() -> Self {
        Self { child: None, job: None, guard: None }
    }

    pub fn exe_path() -> PathBuf {
        // Dev layout: <project>/vendor/sing-box/sing-box.exe.
        // Installed layout: sing-box.exe next to the app exe (checked first).
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let bundled = dir.join("sing-box.exe");
                if bundled.exists() {
                    return bundled;
                }
            }
        }
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("vendor")
            .join("sing-box")
            .join("sing-box.exe")
    }

    pub fn start(&mut self, config_path: &std::path::Path) -> anyhow::Result<()> {
        crate::settings::validate(&crate::settings::get())?;
        if self.running()? {
            return Ok(());
        }
        Self::check_config(config_path)?;
        let s = crate::settings::get();
        crate::guard::validate(&s, crate::elevate::is_elevated())?;
        if s.security.kill_switch && self.guard.is_none() {
            self.guard = Some(crate::guard::Guard::install(&Self::exe_path())?);
        }
        let log = std::fs::File::create(crate::config::data_dir().join("core.log"))?;
        use std::os::windows::process::CommandExt;
        let mut cfg: serde_json::Value = serde_json::from_slice(&std::fs::read(config_path)?)?;
        cfg["experimental"]["clash_api"] = crate::security::api_config(9090);
        let child = Command::new(Self::exe_path())
            .arg("run")
            .args(["-c", "stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log))
            .creation_flags(crate::win::CREATE_NO_WINDOW)
            .spawn()?;
        self.child = Some(child);
        match crate::core_job::Job::assign(self.child.as_ref().unwrap()) {
            Ok(job) => self.job = Some(job),
            Err(e) => { let cleanup = self.stop_for_restart(); return Err(anyhow::anyhow!("{e}; cleanup: {cleanup:?}")); }
        }
        use std::io::Write;
        let bytes = serde_json::to_vec(&cfg)?;
        if let Err(e) = self.child.as_mut().unwrap().stdin.take().unwrap().write_all(&bytes) {
            let cleanup = self.stop_for_restart();
            anyhow::bail!("core stdin: {e}; cleanup: {cleanup:?}");
        }
        Ok(())
    }

    pub fn check_config(path: &std::path::Path) -> anyhow::Result<()> {
        let check = Command::new(Self::exe_path()).args(["check", "-c"]).arg(path).output()?;
        anyhow::ensure!(check.status.success(), "{}", config_check_error(&check.stderr));
        Ok(())
    }
    pub fn stop_for_restart(&mut self) -> anyhow::Result<()> {
        if let Some(g) = self.guard.as_mut() { g.seal()?; }
        if let Some(child) = self.child.as_mut() {
            if child.try_wait()?.is_none() {
                if let Err(e) = child.kill() {
                    if child.try_wait()?.is_none() { return Err(e.into()); }
                }
            }
            child.wait()?;
        }
        self.child = None;
        self.job = None;
        Ok(())
    }
    pub fn stop(&mut self) -> anyhow::Result<()> {
        self.stop_for_restart()?;
        self.release_guard()
    }
    pub fn release_guard(&mut self) -> anyhow::Result<()> {
        if let Some(g) = self.guard.as_mut() { g.release()?; }
        self.guard = None;
        Ok(())
    }

    pub fn is_running(&mut self) -> bool {
        match self.running() {
            Ok(state) => state,
            Err(e) => { eprintln!("Core lifecycle: {e}"); false }
        }
    }

    pub fn running(&mut self) -> anyhow::Result<bool> {
        let state = match self.child.as_mut() {
            Some(child) => child.try_wait().map(|s| s.is_none()),
            None => Ok(false),
        };
        checked_state(state, || {
            if let Some(g) = self.guard.as_mut() { g.seal()?; }
            Ok(())
        })
    }

    /// Wait until Clash API answers (core fully started).
    pub fn wait_api(&mut self, timeout: Duration) -> anyhow::Result<String> {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            anyhow::ensure!(self.running()?, "core exited before API readiness");
            if let Ok(version) = self.api_version() {
                if let Some(g) = self.guard.as_mut() { g.allow_tun()?; }
                return Ok(version);
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        anyhow::bail!("core did not start (Clash API timeout), see core.log")
    }

    pub fn api_version(&self) -> anyhow::Result<String> {
        let resp: serde_json::Value = crate::security::authorize(ureq::get(&format!("{CLASH_API}/version")))
            .timeout(Duration::from_secs(2))
            .call()?
            .into_json()?;
        Ok(resp["version"].as_str().unwrap_or("?").to_string())
    }

    /// Pin the `select` selector group to a server tag, or "auto" for urltest.
    pub fn select(&self, name: &str) -> anyhow::Result<()> {
        crate::security::authorize(ureq::put(&format!("{CLASH_API}/proxies/select")))
            .timeout(Duration::from_secs(3))
            .send_json(serde_json::json!({ "name": name }))?;
        Ok(())
    }
}

// Only expose a schema field name, never arbitrary core diagnostics or values.
fn config_check_error(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    if let Some((_, rest)) = text.split_once("unknown field \"") {
        if let Some((field, _)) = rest.split_once('"') {
            if !field.is_empty() && field.len() <= 80
                && field.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return format!("sing-box rejected config: unknown field {field}");
            }
        }
    }
    "sing-box rejected config (diagnostics withheld to protect credentials)".into()
}

fn checked_state(state: std::io::Result<bool>, seal: impl FnOnce() -> anyhow::Result<()>) -> anyhow::Result<bool> {
    if !matches!(state, Ok(true)) {
        if let Err(e) = seal() { anyhow::bail!("core status: {state:?}; WFP seal: {e}"); }
    }
    Ok(state?)
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    #[test]
    fn mock_exit_and_probe_error_seal_without_release() {
        for state in [Ok(false), Err(std::io::Error::other("probe failed"))] {
            let mut sealed = false;
            let _ = checked_state(state, || { sealed = true; Ok(()) });
            assert!(sealed);
        }
        assert!(checked_state(Ok(true), || panic!("must not seal live core")).unwrap());
        let error = checked_state(Ok(false), || anyhow::bail!("mock seal failure")).unwrap_err();
        assert!(error.to_string().contains("mock seal failure"));
    }
    #[test]
    fn config_diagnostics_expose_only_schema_fields() {
        let error = config_check_error(b"outbounds[17]: unknown field \"unsupported_option\"; password=hidden");
        assert!(error.contains("unsupported_option"));
        assert!(!error.contains("hidden"));
        assert!(!config_check_error(b"invalid password: hidden").contains("hidden"));
        assert!(!config_check_error(b"unknown field \"https://hidden\"").contains("hidden"));
    }

    #[test]
    fn core_logging_captures_both_streams() {
        let source = include_str!("core.rs");
        assert!(source.contains(".stdout(Stdio::from(log.try_clone()?))"));
        assert!(source.contains(".stderr(Stdio::from(log))"));
    }

    #[test]
    fn saved_kill_switch_requires_prerequisites_before_spawn() {
        let mut s = crate::settings::Settings::default();
        s.security.kill_switch = true;
        s.connection.mode = crate::settings::ConnMode::Tun;
        // Default DNS ("local"/empty) is not IP-literal: rejected regardless of elevation.
        assert!(crate::settings::validate(&s).is_err());
        s.dns.remote_dns = "https://1.1.1.1/dns-query".into();
        s.dns.direct_dns = "udp://1.1.1.1".into();
        s.dns.bootstrap_dns = "udp://1.1.1.1".into();
        assert!(crate::guard::validate(&s, false).is_err());
        assert!(crate::guard::validate(&s, true).is_ok());
        assert_eq!(crate::settings::validate(&s).is_ok(), crate::elevate::is_elevated());
    }
}

impl Drop for CoreManager {
    fn drop(&mut self) {
        if let Err(e) = self.stop_for_restart() { eprintln!("Core drop cleanup: {e}"); }
    }
}