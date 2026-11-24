//! Env-gated local control channel for deterministic testing/automation.
//!
//! Active only when `AUVPN_CONTROL=1` is set in the app's environment. The
//! worker polls a command file in the user-local data dir; `auvpn.exe --ctl
//! <cmd>` queues a command for the running instance. Normal production runs do
//! not set the variable, so no control surface exists there. The data dir is
//! per-user, so only the same user can queue commands (they can already click
//! the dock). This bypasses the magnifying dock / UIPI for reliable automation.
use crate::worker::Command;
use std::path::PathBuf;

pub fn enabled() -> bool {
    std::env::var("AUVPN_CONTROL").ok().as_deref() == Some("1")
}

fn path() -> PathBuf {
    crate::config::data_dir().join("control.cmd")
}

/// Worker side: consume a pending control command, if any.
pub fn poll() -> Option<Command> {
    if !enabled() {
        return None;
    }
    let p = path();
    let text = std::fs::read_to_string(&p).ok()?;
    let _ = std::fs::remove_file(&p);
    parse(text.trim())
}

/// CLI side: queue a command for the running instance.
pub fn queue(cmd: &str) -> anyhow::Result<()> {
    anyhow::ensure!(parse(cmd).is_some(), "unknown control command: {cmd}");
    std::fs::write(path(), cmd)?;
    Ok(())
}

fn parse(s: &str) -> Option<Command> {
    match s {
        "toggle" => Some(Command::Toggle),
        "update" => Some(Command::Update),
        "shutdown" => Some(Command::Shutdown),
        "auto" => Some(Command::Select(None)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_known_commands_only() {
        assert!(matches!(parse("toggle"), Some(Command::Toggle)));
        assert!(matches!(parse("update"), Some(Command::Update)));
        assert!(matches!(parse("shutdown"), Some(Command::Shutdown)));
        assert!(matches!(parse("auto"), Some(Command::Select(None))));
        assert!(parse("bogus").is_none());
        assert!(parse("").is_none());
    }
    #[test]
    fn disabled_by_default() {
        // The test harness does not set AUVPN_CONTROL.
        assert!(!enabled());
        assert!(poll().is_none());
    }
}