//! The DNS switch of the adapter.
//!
//! The system resolver is the weak point of this machine: the provider fakes
//! its answers, so a blocked site has no address and nothing that happens
//! later can help. The only way out is to replace the resolver of the adapter
//! with the local one, which asks over HTTPS.
//!
//! The original list of the adapter is kept, so the switch can be given back
//! as it was. The service is the only part of AUVPN that may do this: the
//! change belongs to the whole system.

use serde::Deserialize;

/// The adapter that carries the traffic, as the system reports it.
#[derive(Clone, Debug, Deserialize)]
pub struct Adapter {
    /// The index of the adapter.
    pub index: u32,
    /// Its name.
    pub alias: String,
    /// The DNS servers it uses now, separated by commas.
    pub dns: String,
}

impl Adapter {
    /// The DNS servers of the adapter as a list.
    pub fn servers(&self) -> Vec<String> {
        self.dns
            .split(',')
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect()
    }
}

/// The addresses the local resolver is reachable at.
///
/// Both families are set: the adapter keeps the DNS of the router in the
/// IPv6 half of the list, and the router answers before the local resolver
/// can.
pub const LOCAL_SERVERS: &[&str] = &["127.0.0.1", "::1"];

/// The adapter that carries the traffic.
pub fn current() -> anyhow::Result<Adapter> {
    let output = powershell(&script_read())?;
    let trimmed = output.trim();
    anyhow::ensure!(!trimmed.is_empty(), "у машины нет адаптера с интернетом");
    let adapter: Adapter = serde_json::from_str(trimmed)
        .map_err(|e| anyhow::anyhow!("не удалось прочитать адаптер: {e}"))?;
    Ok(adapter)
}

/// Point the adapter at the local resolver.
pub fn apply(adapter: &Adapter) -> anyhow::Result<()> {
    powershell(&script_set(adapter.index, LOCAL_SERVERS))
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("не удалось переключить DNS на «{}»: {e:#}", adapter.alias))
}

/// Give the adapter its own DNS servers back.
pub fn restore(index: u32, servers: &[String]) -> anyhow::Result<()> {
    if servers.is_empty() {
        // Nothing was remembered: the adapter takes its servers from the
        // network again.
        let script = format!(
            "Set-DnsClientServerAddress -InterfaceIndex {index} -ResetServerAddresses; \
             Clear-DnsClientCache -ErrorAction SilentlyContinue"
        );
        return powershell(&script).map(|_| ());
    }
    powershell(&script_set(index, servers))
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("не удалось вернуть DNS: {e:#}"))
}

/// Forget the addresses of the cache.
pub fn flush() {
    let _ = powershell("Clear-DnsClientCache -ErrorAction SilentlyContinue");
}

/// The script that reads the adapter.
fn script_read() -> String {
    "Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway } | \
     Select-Object -First 1 | ForEach-Object { [pscustomobject]@{ \
     index = $_.InterfaceIndex; alias = $_.InterfaceAlias; \
     dns = ($_.DNSServer.ServerAddresses -join ',') } } | ConvertTo-Json -Compress"
        .to_string()
}

/// The script that sets the servers of the adapter.
fn script_set<S: AsRef<str>>(index: u32, servers: &[S]) -> String {
    let list = servers
        .iter()
        .map(|item| item.as_ref())
        .collect::<Vec<_>>()
        .join("','");
    format!(
        "Set-DnsClientServerAddress -InterfaceIndex {index} -ServerAddresses ('{list}'); \
         Clear-DnsClientCache -ErrorAction SilentlyContinue"
    )
}

/// Run a PowerShell script and return its output.
fn powershell(script: &str) -> anyhow::Result<String> {
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .map_err(|e| anyhow::anyhow!("PowerShell не запустился: {e}"))?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        let message = message.trim();
        anyhow::bail!("PowerShell не смог переключить DNS: {message}");
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_adapter_is_read_from_json() {
        let json = r#"{"index":20,"alias":"Ethernet","dns":"fe80::1%20,192.168.0.1"}"#;
        let adapter: Adapter = serde_json::from_str(json).unwrap();
        assert_eq!(adapter.index, 20);
        assert_eq!(adapter.alias, "Ethernet");
        assert_eq!(adapter.servers(), vec!["fe80::1%20".to_string(), "192.168.0.1".to_string()]);
    }

    #[test]
    fn an_empty_list_is_read_as_empty() {
        let json = r#"{"index":7,"alias":"Wi-Fi","dns":""}"#;
        let adapter: Adapter = serde_json::from_str(json).unwrap();
        assert!(adapter.servers().is_empty());
    }

    #[test]
    fn the_script_sets_both_families() {
        let script = script_set(20, LOCAL_SERVERS);
        assert!(script.contains("-InterfaceIndex 20"));
        assert!(script.contains("'127.0.0.1','::1'"));
        assert!(script.contains("Clear-DnsClientCache"));
    }

    #[test]
    fn the_read_script_asks_for_the_adapter_with_a_gateway() {
        let script = script_read();
        assert!(script.contains("IPv4DefaultGateway"));
        assert!(script.contains("ConvertTo-Json"));
    }
}
