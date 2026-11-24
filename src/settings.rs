//! Production settings framework.
//!
//! Layered like Throne's settings store:
//!   * a serde [`Settings`] model grouped by section, with sane defaults that
//!     reproduce the current working tunnel (so loading never regresses);
//!   * atomic persistence to `data_dir()/settings.json` (partial files fill
//!     defaults via `#[serde(default)]` — forward/backward compatible);
//!   * an apply pipeline that diffs old vs new and reports the strongest
//!     [`Effect`] needed: app-only changes apply live, core-affecting changes
//!     require a sing-box restart (verified: sing-box 1.14.4 Clash API only
//!     applies `mode` live; everything else is config + restart).
//!
//! The UI collects edits and fires one explicit "Apply" (Throne-style OK/Apply),
//! the worker calls [`apply`] and restarts the core only when needed.

use crate::profile::Profile;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::RwLock;
#[cfg(not(test))]
use std::sync::OnceLock;

#[path = "settings_validation.rs"]
pub mod validation;
/// How a settings change must be applied.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Effect {
    /// No core impact (UI / autostart / subscription timer / WFP kill switch).
    AppOnly,
    /// sing-box config changed: restart the core to apply.
    RestartCore,
}

/// Connection mode → which inbounds sing-box generates.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum ConnMode {
    /// mixed SOCKS+HTTP inbound only (apps configure proxy manually).
    Proxy,
    /// mixed inbound + sing-box sets the Windows system proxy.
    SystemProxy,
    /// mixed inbound + TUN inbound (whole-system traffic, needs admin).
    Tun,
    SelectiveApps,
    SelectiveBrowsers,
}

impl ConnMode {
    pub fn selective(self) -> bool {
        matches!(self, Self::SelectiveApps | Self::SelectiveBrowsers)
    }
    pub fn needs_tun(self) -> bool { self == Self::Tun || self.selective() }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct General {
    pub autostart: bool,
    pub start_minimized: bool,
    pub close_to_tray: bool,
    /// Simple/Advanced UI mode: hides advanced rows when false.
    pub advanced: bool,
}
impl Default for General {
    fn default() -> Self {
        Self { autostart: false, start_minimized: false, close_to_tray: true, advanced: false }
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Connection {
    pub mode: ConnMode,
    pub port: u16,
    pub allow_lan: bool,
    pub selected_apps: Vec<String>,
    pub selected_browsers: Vec<String>,
}
impl Connection {
    pub fn selected(&self) -> &[String] {
        if self.mode == ConnMode::SelectiveBrowsers { &self.selected_browsers }
        else { &self.selected_apps }
    }
}
impl Default for Connection {
    fn default() -> Self {
        Self { mode: ConnMode::Proxy, port: 2080, allow_lan: false, selected_apps: Vec::new(), selected_browsers: Vec::new() }
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Tun {
    pub mtu: u32,
    pub ipv6: bool,
    pub strict_route: bool,
    /// system | gvisor | mixed
    pub stack: String,
    pub auto_route: bool,
    pub inet4_address: String,
    /// exclude private CIDRs from the TUN route (LAN stays direct).
    pub bypass_private: bool,
}
impl Default for Tun {
    fn default() -> Self {
        Self {
            mtu: 9000,
            ipv6: false,
            strict_route: true,
            stack: "mixed".into(),
            auto_route: true,
            inet4_address: "172.19.0.1/30".into(),
            bypass_private: true,
        }
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RoutingRule {
    pub enabled: bool,
    pub action: String,
    pub kind: String,
    pub value: String,
}
impl Default for RoutingRule {
    fn default() -> Self {
        Self { enabled: true, action: "proxy".into(), kind: "domain_suffix".into(), value: String::new() }
    }
}
impl RoutingRule {
    pub fn validate(&self) -> anyhow::Result<()> {
        validation::rule(self)
    }
}
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Routing {
    /// ip_is_private -> direct (printers, router, LAN).
    pub bypass_lan: bool,
    /// .ru/.su/.рф domains -> direct.
    pub bypass_ru: bool,
    /// remote ad rule-set -> reject.
    pub block_ads: bool,
    /// user-defined domains that always go direct (comma/space separated).
    pub rules: Vec<RoutingRule>,
    pub direct_domains: String,
}
impl Default for Routing {
    fn default() -> Self {
        Self { bypass_lan: true, bypass_ru: false, block_ads: false, direct_domains: String::new(), rules: Vec::new() }
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Dns {
    /// empty = use system DNS (no `dns` section emitted, current behavior).
    pub remote_dns: String,
    pub direct_dns: String,
    /// prefer_ipv4 | ipv4_only | prefer_ipv6 | ipv6_only
    pub bootstrap_dns: String,
    pub cache: bool,
    pub strategy: String,
    pub fakeip: bool,
}
impl Default for Dns {
    fn default() -> Self {
        Self { remote_dns: String::new(), direct_dns: "local".into(), bootstrap_dns: "local".into(), cache: true, strategy: "prefer_ipv4".into(), fakeip: false }
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Subscription {
    pub auto_update: bool,
    pub interval_min: u32,
    pub user_agent: String,
}
impl Default for Subscription {
    fn default() -> Self {
        Self { auto_update: true, interval_min: 60, user_agent: String::new() }
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Core {
    /// trace | debug | info | warn | error | fatal | panic
    pub log_level: String,
    pub ntp_enabled: bool,
    pub urltest_interval: String,
    pub urltest_tolerance: u32,
    pub sniff: bool,
    pub cache_file: bool,
}
impl Default for Core {
    fn default() -> Self {
        Self {
            log_level: "info".into(),
            ntp_enabled: false,
            urltest_interval: "3m".into(),
            urltest_tolerance: 50,
            sniff: false,
            cache_file: false,
        }
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Security {
    /// OS firewall (WFP) kill switch — app-level, not a sing-box field.
    pub kill_switch: bool,
    /// default allowInsecure for imported profiles (elaborated later).
    pub allow_insecure: bool,
    /// system | mozilla | none
    pub cert_store: String,
}
impl Default for Security {
    fn default() -> Self {
        Self { kill_switch: false, allow_insecure: false, cert_store: "system".into() }
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Interface {
    /// "dark" | "light" | "system"
    pub theme: String,
    /// accent preset key (see ui/theme.rs ACCENTS)
    pub accent: String,
}
impl Default for Interface {
    fn default() -> Self {
        Self { theme: "dark".into(), accent: "green".into() }
    }
}

#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    pub general: General,
    pub connection: Connection,
    pub tun: Tun,
    pub routing: Routing,
    pub dns: Dns,
    pub subscription: Subscription,
    pub core: Core,
    pub security: Security,
    pub interface: Interface,
    /// Environment profile layer (separate from the explicit user sections).
    pub profile: Profile,
}

impl Settings {
    /// Signature of everything that feeds sing-box config generation.
    /// Two settings with equal signatures produce an identical core config,
    /// so no restart is needed. App-only sections (general/subscription/
    /// interface) and the WFP kill switch are deliberately excluded.
    pub fn core_signature(&self) -> Value {
        json!({
            "connection": self.connection,
            "tun": self.tun,
            "routing": self.routing,
            "dns": self.dns,
            "core": self.core,
            "certStore": self.security.cert_store,
            "allowInsecure": self.security.allow_insecure,
        })
    }

    /// Strongest effect required to move from `self` to `new`.
    pub fn effect_to(&self, new: &Settings) -> Effect {
        if self.core_signature() != new.core_signature() || self.security.kill_switch != new.security.kill_switch {
            Effect::RestartCore
        } else {
            Effect::AppOnly
        }
    }
}

fn store() -> &'static RwLock<Settings> {
    #[cfg(test)]
    {
        thread_local! { static STORE: &'static RwLock<Settings> = Box::leak(Box::new(RwLock::new(Settings::default()))); }
        return STORE.with(|s| *s);
    }
    #[cfg(not(test))]
    {
        static STORE: OnceLock<RwLock<Settings>> = OnceLock::new();
        STORE.get_or_init(|| RwLock::new(Settings::default()))
    }
}

fn path() -> std::path::PathBuf {
    crate::config::data_dir().join("settings.json")
}

/// Load persisted settings into the store (defaults when missing/corrupt).
pub fn init() {
    let loaded = std::fs::read_to_string(path())
        .ok()
        .and_then(|t| serde_json::from_str::<Settings>(&t).ok())
        .unwrap_or_default();
    *store().write().unwrap() = loaded;
}

/// Snapshot of the current settings.
pub fn get() -> Settings {
    store().read().unwrap().clone()
}

/// Atomic write: tmp file + rename, so a crash never leaves a half file.
pub fn save(s: &Settings) -> anyhow::Result<()> {
    let p = path();
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(s)?)?;
    std::fs::rename(&tmp, &p)?;
    Ok(())
}

/// Persist a profile-only update (AppOnly): refresh the in-memory store and
/// write it to disk. Used by the environment profiler so config generation
/// sees the new layer without going through the core-restart apply pipeline.
pub fn save_profile(profile: Profile) -> anyhow::Result<()> {
    let mut cur = store().write().unwrap();
    let mut new = cur.clone();
    new.profile = profile;
    save(&new)?;
    *cur = new;
    Ok(())
}

/// Apply pipeline entry point: store + persist `new`, return the effect the
/// caller must act on (restart the core for [`Effect::RestartCore`]).
pub fn validate(s: &Settings) -> anyhow::Result<()> {
    validation::settings(s)
}
pub(crate) fn restore(old: Settings) -> anyhow::Result<()> {
    let mut cur = store().write().unwrap();
    save(&old)?;
    *cur = old;
    Ok(())
}

pub fn apply(new: Settings) -> anyhow::Result<Effect> {
    let mut cur = store().write().unwrap();
    validate(&new)?;
    let effect = cur.effect_to(&new);
    save(&new)?;
    *cur = new;
    Ok(effect)
}

pub const SETTINGS_W: f32 = 744.0;
/// Fixed popup height: must match SettingsWindow in ui/app.slint.
pub const SETTINGS_H: f32 = 420.0;

/// Place the popup centered on the bar: above it, or below when top-notch.
/// Size is fixed (SETTINGS_W x SETTINGS_H), independent of any data.
pub fn place(main: &crate::MainWindow, win: &crate::SettingsWindow) {
    use slint::ComponentHandle;
    use std::sync::atomic::Ordering;
    let scale = main.window().scale_factor();
    let pos = main.window().position();
    let bar_x = pos.x as f32 + main.get_dock_x() * scale;
    let bar_y = pos.y as f32 + main.get_dock_y() * scale;
    let bar_w = main.get_dock_width() * scale;
    let bar_h = main.get_dock_h() * scale;
    let pw = SETTINGS_W * scale;
    let ph = SETTINGS_H * scale;
    let mut x = bar_x + bar_w / 2.0 - pw / 2.0;
    let y = if main.get_dock_mode() == 2 {
        bar_y + bar_h + 8.0 * scale
    } else {
        bar_y - ph - 8.0 * scale
    };
    if let Some(r) = crate::win::monitor_rects(crate::win::HWND.load(Ordering::Relaxed)) {
        x = x.clamp(r.monitor.left as f32 + 4.0, r.monitor.right as f32 - pw - 4.0);
    }
    win.window()
        .set_position(slint::PhysicalPosition::new(x as i32, y as i32));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_rules_and_keeps_state() {
        let base = get();
        let mut invalid = base.clone();
        invalid.routing.rules.push(RoutingRule::default());
        assert!(apply(invalid).is_err());
        assert_eq!(get(), base);
        let mut rule = RoutingRule { kind:"ip_cidr".into(), value:"10.0.0.0/99".into(), ..Default::default() };
        assert!(rule.validate().is_err());
        rule.value = "10.0.0.0/8".into();
        assert!(rule.validate().is_ok());
        let mut s = base;
        s.dns.bootstrap_dns = "udp://dns.example".into();
        assert!(validate(&s).is_err());
        s.dns.bootstrap_dns = "local".into();
        s.dns.remote_dns = "http://dns.example".into();
        assert!(validate(&s).is_err());
    }
    #[test]
    fn failed_write_keeps_state() {
        let base = get();
        let tmp = path().with_extension("json.tmp");
        std::fs::create_dir(&tmp).unwrap();
        let mut changed = base.clone();
        changed.general.advanced = !changed.general.advanced;
        let result = apply(changed);
        std::fs::remove_dir(&tmp).unwrap();
        assert!(result.is_err());
        assert_eq!(get(), base);
    }
    #[test]
    fn defaults_roundtrip_and_partial_fill() {
        let s = Settings::default();
        let json = serde_json::to_string(&s).unwrap();
        let back: Settings = serde_json::from_str(&json).unwrap();
        assert_eq!(s, back);
        // a partial file fills every missing field with defaults
        let partial: Settings = serde_json::from_str(r#"{"connection":{"port":3000}}"#).unwrap();
        assert_eq!(partial.connection.port, 3000);
        assert_eq!(partial.connection.mode, ConnMode::Proxy);
        assert_eq!(partial.routing, Routing::default());
        assert_eq!(partial.core.log_level, "info");
    }

    #[test]
    fn effect_detection() {
        let base = Settings::default();
        // app-only changes never restart the core
        let mut app = base.clone();
        app.general.autostart = true;
        app.general.advanced = true;
        app.subscription.interval_min = 30;
        app.interface.theme = "light".into();
        app.security.kill_switch = false;
        assert_eq!(base.effect_to(&app), Effect::AppOnly);
        // any core-affecting change requires a restart
        let mut core = base.clone();
        core.connection.port = 3000;
        assert_eq!(base.effect_to(&core), Effect::RestartCore);
        let mut tun = base.clone();
        tun.connection.mode = ConnMode::Tun;
        assert_eq!(base.effect_to(&tun), Effect::RestartCore);
        let mut route = base.clone();
        route.routing.bypass_ru = true;
        assert_eq!(base.effect_to(&route), Effect::RestartCore);
        let mut dns = base.clone();
        dns.dns.remote_dns = "https://8.8.8.8/dns-query".into();
        assert_eq!(base.effect_to(&dns), Effect::RestartCore);
        let mut log = base.clone();
        log.core.log_level = "debug".into();
        assert_eq!(base.effect_to(&log), Effect::RestartCore);
    }

    #[test]
    fn signature_ignores_app_only_sections() {
        let mut a = Settings::default();
        let mut b = Settings::default();
        a.general.autostart = true;
        b.subscription.interval_min = 999;
        b.interface.theme = "light".into();
        b.security.kill_switch = true;
        assert_eq!(a.core_signature(), b.core_signature());
    }

    // Single test: the store is global, scenarios run sequentially.
    #[test]
    fn apply_persists_and_reports_effect() {
        let base = Settings::default();
        assert_eq!(apply(base.clone()).unwrap(), Effect::AppOnly);
        let mut app = base.clone();
        app.general.advanced = true;
        assert_eq!(apply(app.clone()).unwrap(), Effect::AppOnly);
        assert!(get().general.advanced);
        let mut core = app.clone();
        core.connection.port = 4000;
        assert_eq!(apply(core).unwrap(), Effect::RestartCore);
        assert_eq!(get().connection.port, 4000);
        // persisted file reloads to the same value
        let reloaded: Settings =
            serde_json::from_str(&std::fs::read_to_string(path()).unwrap()).unwrap();
        assert_eq!(reloaded.connection.port, 4000);
        // restore defaults so other runs start clean
        apply(base).unwrap();
    }
}