//! The TCP timestamps switch.
//!
//! Some strategies rewrite the TCP timestamp field of the ClientHello, and
//! the stack only carries it when timestamps are on. Only the elevated
//! service can flip the switch, so the probe owns it.

use std::process::Command;

/// Read the current value out of the `netsh` output.
/// `None` when the output does not mention the switch.
pub fn parse_show(output: &str) -> Option<bool> {
    for line in output.lines() {
        let lower = line.to_lowercase();
        if !lower.contains("timestamp") && !lower.contains("метк") {
            continue;
        }
        // "disabled" and "отключено" must be checked first: the Russian
        // "включено" is not a substring of "выключено", but the order keeps
        // the rule obvious.
        if lower.contains("disabled") || lower.contains("отключ") {
            return Some(false);
        }
        if lower.contains("enabled") || lower.contains("включ") {
            return Some(true);
        }
    }
    None
}

/// The current value of the switch, `None` when it cannot be read.
pub fn current() -> Option<bool> {
    let output = Command::new("netsh")
        .args(["interface", "tcp", "show", "global"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    parse_show(&text)
}

/// Switch the timestamps on or off. Only the service may do this.
pub fn set(enabled: bool) -> anyhow::Result<()> {
    let value = if enabled { "enabled" } else { "disabled" };
    let output = Command::new("netsh")
        .args(["interface", "tcp", "set", "global", &format!("timestamps={value}")])
        .output()
        .map_err(|e| anyhow::anyhow!("netsh не запустился: {e}"))?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("netsh не смог переключить timestamps: {message}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_output_is_read() {
        let output = "Querying active state...\n\nTCP Global Parameters\n----------------------------------------------\nReceive-Side Scaling State          : enabled\ntimestamps                          : disabled\n";
        assert_eq!(parse_show(output), Some(false));
        let output = "timestamps : enabled\n";
        assert_eq!(parse_show(output), Some(true));
    }

    #[test]
    fn russian_output_is_read() {
        let output = "Временные метки TCP                  : отключено\n";
        assert_eq!(parse_show(output), Some(false));
        let output = "Временные метки TCP                  : включено\n";
        assert_eq!(parse_show(output), Some(true));
    }

    #[test]
    fn an_unrelated_output_gives_nothing() {
        assert_eq!(parse_show("nothing here\n"), None);
        assert_eq!(parse_show(""), None);
    }

    #[test]
    fn disabled_is_not_read_as_enabled() {
        assert_eq!(parse_show("timestamps : disabled\n"), Some(false));
    }
}
