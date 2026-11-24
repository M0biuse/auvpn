//! Validate/check before commit; restore persisted model/config and attempt core recovery.
use crate::{settings, config, core::CoreManager};
use anyhow::Result;
use std::time::Duration;
fn write(s: &settings::Settings, path: &std::path::Path) -> Result<()> {
    let mut cfg = config::build_config_with(s);
    cfg["experimental"]["clash_api"].as_object_mut().unwrap().remove("secret");
    std::fs::write(path, serde_json::to_vec_pretty(&cfg)?)?;
    Ok(())
}
pub fn apply(mgr: &mut CoreManager, new: settings::Settings, connected: bool) -> Result<bool> {
    settings::validate(&new)?;
    crate::guard::validate(&new, crate::elevate::is_elevated())?;
    if connected { anyhow::ensure!(!new.connection.mode.needs_tun() || crate::elevate::is_elevated(), "TUN требует права администратора"); }
    let old = settings::get();
    let dir = config::data_dir();
    let candidate = dir.join("candidate.json");
    write(&new, &candidate)?;
    CoreManager::check_config(&candidate)?;
    let path = dir.join("config.json");
    let previous = match std::fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let restart = connected && old.effect_to(&new) == settings::Effect::RestartCore;
    let result: Result<()> = (|| {
        if restart { mgr.stop_for_restart()?; }
        settings::apply(new.clone())?;
        std::fs::rename(&candidate, &path)?;
        if restart { mgr.start(&path)?; mgr.wait_api(Duration::from_secs(15))?; }
        if !new.security.kill_switch { mgr.release_guard()?; }
        Ok(())
    })();
    if let Err(e) = result {
        let mut rollback = Vec::new();
        if restart { if let Err(e) = mgr.stop_for_restart() { rollback.push(format!("stop: {e}")); } }
        let mut recovered = true;
        if let Err(e) = settings::restore(old) { recovered = false; rollback.push(format!("settings: {e}")); }
        if let Some(bytes) = previous {
            let restore = path.with_extension("restore.tmp");
            if let Err(e) = std::fs::write(&restore, bytes).and_then(|_| std::fs::rename(&restore, &path)) {
                recovered = false; rollback.push(format!("config: {e}"));
            }
        } else if let Err(e) = config::write_config() { recovered = false; rollback.push(format!("config: {e}")); }
        if restart && recovered && rollback.is_empty() {
            if let Err(e) = mgr.start(&path).and_then(|_| mgr.wait_api(Duration::from_secs(15))) {
                rollback.push(format!("core recovery: {e}"));
                if let Err(e) = mgr.stop_for_restart() { rollback.push(format!("recovery cleanup: {e}")); }
            }
        }
        anyhow::bail!("Применение не удалось: {e}. Rollback: {}", if rollback.is_empty() { "предыдущие настройки/конфиг восстановлены".into() } else { rollback.join("; ") });
    }
    Ok(connected)
}
