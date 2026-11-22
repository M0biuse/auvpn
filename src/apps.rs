use serde::Deserialize;
use std::collections::BTreeMap;
use std::process::Command;

#[derive(Clone, Debug, Deserialize)]
pub struct App {
    pub path: String,
    pub running: bool,
}

pub fn browser(path: &str) -> bool {
    matches!(path.rsplit(['\\', '/']).next().unwrap_or("").to_ascii_lowercase().as_str(),
        "chrome.exe" | "msedge.exe" | "firefox.exe" | "opera.exe" | "brave.exe" |
        "vivaldi.exe" | "browser.exe" | "waterfox.exe" | "librewolf.exe" | "floorp.exe")
}

pub fn discover() -> anyhow::Result<Vec<App>> {
    use std::os::windows::process::CommandExt;
    // Only registered executables and accessible running processes; no disk traversal.
    let script = r#"
$ErrorActionPreference='Stop'
$r=@()
Get-Process | ForEach-Object {
 try { if ($_.Path) { $r += @{path=$_.Path;running=$true} } } catch {}
}
$roots=@('Registry::HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\App Paths',
'Registry::HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\App Paths',
'Registry::HKEY_LOCAL_MACHINE\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths')
foreach ($root in $roots) {
 if (Test-Path -LiteralPath $root) {
  Get-ChildItem -LiteralPath $root | ForEach-Object {
   $p=[Environment]::ExpandEnvironmentVariables([string]$_.GetValue('')).Trim('"')
   if ($p -and $p.EndsWith('.exe',[StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $p -PathType Leaf)) {
    $r += @{path=$p;running=$false}
   }
  }
 }
}
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
ConvertTo-Json -InputObject @($r) -Compress
"#;
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(0x08000000).output()?;
    anyhow::ensure!(out.status.success(), "Не удалось прочитать процессы / App Paths");
    let apps: Vec<App> = serde_json::from_slice(&out.stdout)?;
    let mut unique = BTreeMap::<String, App>::new();
    for app in apps {
        let key = app.path.to_lowercase();
        unique.entry(key).and_modify(|a| a.running |= app.running).or_insert(app);
    }
    Ok(unique.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn browsers_use_exact_executable_names() {
        assert!(browser(r"C:\Program Files\Chrome\CHROME.EXE"));
        assert!(!browser(r"C:\chrome-helper.exe"));
    }
}
