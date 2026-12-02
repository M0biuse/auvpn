//! Mapping between the settings model and the SettingsWindow UI properties.
//! Kept out of main.rs so the entry point stays thin (<= 500 lines rule).
//! `from_ui` starts from the current store, so fields not exposed in the UI
//! are preserved across Apply.

use crate::settings::{self, ConnMode, Settings};
use crate::SettingsWindow;
#[path = "apps.rs"]
mod apps;
#[path = "app_icons.rs"]
mod app_icons;
use slint::{ComponentHandle, Model, ModelRc, VecModel};
use std::rc::Rc;

/// Push the settings model into the settings window's properties.
pub fn to_ui(w: &SettingsWindow, s: &Settings) {
    w.set_selected_apps(ModelRc::new(VecModel::from(s.connection.selected_apps.iter().map(|p| p.clone().into()).collect::<Vec<_>>())));
    wire_rules(w, s.routing.rules.clone());
    w.set_direct_dns(s.dns.direct_dns.clone().into());
    w.set_bootstrap_dns(s.dns.bootstrap_dns.clone().into());
    w.set_dns_cache(s.dns.cache);
    w.set_selected_browsers(ModelRc::new(VecModel::from(s.connection.selected_browsers.iter().map(|p| p.clone().into()).collect::<Vec<_>>())));
    w.set_autostart(s.general.autostart);
    w.set_start_minimized(s.general.start_minimized);
    w.set_close_to_tray(s.general.close_to_tray);
    w.set_advanced_mode(s.general.advanced);
    w.set_conn_mode(match s.connection.mode {
        ConnMode::Proxy => 0,
        ConnMode::SystemProxy => 1,
        ConnMode::Tun => 2,
        ConnMode::SelectiveApps => 3,
        ConnMode::SelectiveBrowsers => 4,
    });
    w.set_port(s.connection.port as i32);
    w.set_allow_lan(s.connection.allow_lan);
    w.set_tun_mtu(s.tun.mtu as i32);
    w.set_tun_ipv6(s.tun.ipv6);
    w.set_tun_strict_route(s.tun.strict_route);
    w.set_tun_stack(s.tun.stack.clone().into());
    w.set_tun_bypass_private(s.tun.bypass_private);
    w.set_tun_auto_route(s.tun.auto_route);
    w.set_tun_address(s.tun.inet4_address.clone().into());
    w.set_bypass_lan(s.routing.bypass_lan);
    w.set_bypass_ru(s.routing.bypass_ru);
    w.set_block_ads(s.routing.block_ads);
    w.set_routing_direct_domains(s.routing.direct_domains.clone().into());
    w.set_remote_dns(s.dns.remote_dns.clone().into());
    w.set_dns_strategy(s.dns.strategy.clone().into());
    w.set_fakeip(s.dns.fakeip);
    w.set_sub_auto_update(s.subscription.auto_update);
    w.set_sub_interval(s.subscription.interval_min as i32);
    w.set_sub_user_agent(s.subscription.user_agent.clone().into());
    w.set_log_level(s.core.log_level.clone().into());
    w.set_urltest_interval(s.core.urltest_interval.clone().into());
    w.set_urltest_tolerance(s.core.urltest_tolerance as i32);
    w.set_sniff(s.core.sniff);
    w.set_cache_file(s.core.cache_file);
    w.set_ntp(s.core.ntp_enabled);
    w.set_security_warning(crate::security::warning().into());
    w.set_kill_switch(s.security.kill_switch);
    w.set_allow_insecure(s.security.allow_insecure);
    w.set_cert_store(s.security.cert_store.clone().into());
    w.set_theme(s.interface.theme.clone().into());
    w.set_accent(s.interface.accent.clone().into());
    w.set_profile_summary(ModelRc::new(VecModel::from(
        s.profile.summary.iter().map(|x| x.clone().into()).collect::<Vec<_>>())));
    w.set_profile_last_scan(format_scan(s.profile.last_scan).into());
    w.set_profile_scanning(crate::profiler::snapshot().running);
    w.set_antidpi_mode(if s.antidpi.mode == "manual" { 1 } else { 0 });
    w.set_antidpi_strategy(crate::antidpi_strategies::index_of(&s.antidpi.strategy));
    w.set_antidpi_labels(ModelRc::new(VecModel::from(
        crate::antidpi_strategies::labels().into_iter().map(Into::into).collect::<Vec<_>>())));
    w.set_antidpi_note(crate::antidpi_ui::probe_note().into());
    // The module belongs to the elevated service: the switch shows what the
    // service really does, not what the settings of this copy of the app
    // remember. The service answers in the background, so the first open may
    // still show the stored value.
    let enabled = crate::antidpi::last_service_state()
        .map(|state| state.enabled)
        .unwrap_or(s.antidpi.enabled);
    w.set_antidpi_enabled(enabled);
    refresh_antidpi(w, enabled);
    w.set_apps_open(false);
    wire_apps(w);
}

/// Refresh the anti-DPI state line (phase, detail, error). Cheap: it only
/// reads the cached selection and pokes the service pipe.
pub fn refresh_antidpi(w: &SettingsWindow, enabled: bool) {
    let st = crate::antidpi::status(enabled);
    w.set_antidpi_phase(st.phase.label().into());
    w.set_antidpi_detail(st.detail.into());
    w.set_antidpi_message(st.message.into());
    w.set_antidpi_warning(st.warning.into());
    w.set_antidpi_dns_enabled(st.dns_enabled);
    w.set_antidpi_service_missing(st.phase == crate::antidpi::Phase::ServiceMissing);
}

/// Refresh only the read-only diagnostics view (cheap; called on a timer).
pub fn refresh_profile(w: &SettingsWindow) {
    let s = settings::get();
    w.set_profile_summary(ModelRc::new(VecModel::from(
        s.profile.summary.iter().map(|x| x.clone().into()).collect::<Vec<_>>())));
    w.set_profile_last_scan(format_scan(s.profile.last_scan).into());
    w.set_profile_scanning(crate::profiler::snapshot().running);
}

/// Format a unix-ms scan timestamp as a UTC string; empty when never scanned.
fn format_scan(ms: Option<u64>) -> String {
    let Some(ms) = ms else { return String::new() };
    let secs = (ms / 1000) as i64;
    let (y, mo, d) = civil_from_days(secs.div_euclid(86400));
    let tod = secs.rem_euclid(86400);
    format!("{d:02}.{mo:02}.{y:04} {:02}:{:02}:{:02} UTC", tod / 3600, (tod % 3600) / 60, tod % 60)
}
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

/// Collect the settings window's properties back into a model.
pub fn from_ui(w: &SettingsWindow) -> Settings {
    let mut s = settings::get();
    s.general.autostart = w.get_autostart();
    s.general.start_minimized = w.get_start_minimized();
    s.general.close_to_tray = w.get_close_to_tray();
    s.general.advanced = w.get_advanced_mode();
    s.connection.mode = match w.get_conn_mode() {
        1 => ConnMode::SystemProxy,
        2 => ConnMode::Tun,
        3 => ConnMode::SelectiveApps,
        4 => ConnMode::SelectiveBrowsers,
        _ => ConnMode::Proxy,
    };
    s.connection.selected_apps = w.get_selected_apps().iter().map(|p| p.to_string()).collect();
    s.connection.selected_browsers = w.get_selected_browsers().iter().map(|p| p.to_string()).collect();
    s.connection.port = w.get_port().clamp(1, 65535) as u16;
    s.connection.allow_lan = w.get_allow_lan();
    s.tun.mtu = w.get_tun_mtu().clamp(1000, 10000) as u32;
    s.tun.ipv6 = w.get_tun_ipv6();
    s.tun.strict_route = w.get_tun_strict_route();
    s.tun.stack = w.get_tun_stack().to_string();
    s.tun.bypass_private = w.get_tun_bypass_private();
    s.tun.auto_route = w.get_tun_auto_route();
    let addr = w.get_tun_address().to_string();
    if !addr.trim().is_empty() {
        s.tun.inet4_address = addr.trim().to_string();
    }
    s.routing.bypass_lan = w.get_bypass_lan();
    s.routing.bypass_ru = w.get_bypass_ru();
    s.routing.block_ads = w.get_block_ads();
    s.routing.direct_domains = w.get_routing_direct_domains().to_string();
    s.routing.rules = w.get_routing_rules().iter().filter_map(|r| serde_json::from_str(&r).ok()).collect();
    s.dns.direct_dns = w.get_direct_dns().to_string();
    s.dns.bootstrap_dns = w.get_bootstrap_dns().to_string();
    s.dns.cache = w.get_dns_cache();
    s.dns.remote_dns = w.get_remote_dns().to_string();
    s.dns.strategy = w.get_dns_strategy().to_string();
    s.dns.fakeip = w.get_fakeip();
    s.subscription.auto_update = w.get_sub_auto_update();
    s.subscription.interval_min = w.get_sub_interval().clamp(30, 1440) as u32;
    s.subscription.user_agent = w.get_sub_user_agent().to_string();
    s.core.log_level = w.get_log_level().to_string();
    s.core.urltest_interval = w.get_urltest_interval().to_string();
    s.core.urltest_tolerance = w.get_urltest_tolerance().clamp(0, 1000) as u32;
    s.core.sniff = w.get_sniff();
    s.core.cache_file = w.get_cache_file();
    s.core.ntp_enabled = w.get_ntp();
    s.security.kill_switch = w.get_kill_switch();
    s.security.allow_insecure = w.get_allow_insecure();
    s.security.cert_store = w.get_cert_store().to_string();
    s.interface.theme = w.get_theme().to_string();
    s.interface.accent = w.get_accent().to_string();
    s.antidpi.enabled = w.get_antidpi_enabled();
    s.antidpi.mode = if w.get_antidpi_mode() == 1 { "manual".into() } else { "auto".into() };
    s.antidpi.strategy = crate::antidpi_strategies::STRATEGIES
        .get(w.get_antidpi_strategy().max(0) as usize)
        .map(|s| s.id.to_string())
        .unwrap_or_default();
    s
}

fn wire_rules(w: &SettingsWindow, rules: Vec<settings::RoutingRule>) {
    fn push(w: &SettingsWindow, rules: &[settings::RoutingRule]) {
        w.set_routing_rules(ModelRc::new(VecModel::from(rules.iter()
            .map(|r| serde_json::to_string(r).unwrap().into()).collect::<Vec<_>>())));
        w.set_rule_summaries(ModelRc::new(VecModel::from(rules.iter().enumerate()
            .map(|(i,r)| format!("{}. {} | {}: {} | {}", i+1, if r.enabled {"Вкл"} else {"Выкл"},
                settings::validation::kind_label(&r.kind), r.value, settings::validation::action_label(&r.action)).into()).collect::<Vec<_>>())));
        w.set_rule_error(settings::validation::warnings(rules).into());
    }
    push(w, &rules);
    w.set_rule_index(-1);
    let weak = w.as_weak();
    w.on_rule_command(move |cmd, index| {
        let Some(w) = weak.upgrade() else { return };
        let mut rules: Vec<settings::RoutingRule> = w.get_routing_rules().iter()
            .filter_map(|r| serde_json::from_str(&r).ok()).collect();
        let i = index as usize;
        let kinds = ["domain", "domain_suffix", "domain_keyword", "ip_cidr", "process_name", "process_path"];
        let actions = ["proxy", "direct", "block"];
        match cmd {
            0 => {
                let rule = settings::RoutingRule { enabled: rules.get(i).map(|r| r.enabled).unwrap_or(true),
                    kind: kinds[w.get_rule_kind().clamp(0,5) as usize].into(),
                    action: actions[w.get_rule_action().clamp(0,2) as usize].into(), value: w.get_rule_value().to_string() };
                if let Err(e) = rule.validate() { w.set_rule_error(e.to_string().into()); return; }
                if i < rules.len() { rules[i] = rule; } else { rules.push(rule); }
            }
            1 if i < rules.len() => rules[i].enabled = !rules[i].enabled,
            2 if i < rules.len() => {
                w.set_rule_index(index);
                w.set_rule_value(rules[i].value.clone().into());
                w.set_rule_kind(kinds.iter().position(|k| *k == rules[i].kind).unwrap_or(0) as i32);
                w.set_rule_action(actions.iter().position(|a| *a == rules[i].action).unwrap_or(0) as i32);
                return;
            }
            3 if i > 0 && i < rules.len() => rules.swap(i,i-1),
            4 if i+1 < rules.len() => rules.swap(i,i+1),
            5 if i < rules.len() => { rules.remove(i); }
            _ => return,
        }
        push(&w, &rules);
        w.set_rule_index(-1);
    });
}
fn wire_apps(w: &SettingsWindow) {
    let weak = w.as_weak();
    w.on_discover_apps(move |browsers| {
        let Some(w) = weak.upgrade() else { return };
        w.set_browsers_only(browsers);
        w.set_apps_open(true);
        w.set_discovery_status("Чтение процессов и зарегистрированных App Paths…".into());
        let selected: Vec<String> = if browsers { w.get_selected_browsers() } else { w.get_selected_apps() }
            .iter().map(|p| p.to_string()).collect();
        let weak = w.as_weak();
        let icon_scale = w.window().scale_factor();
        std::thread::spawn(move || {
            let result = apps::discover();
            let (mut list, status) = match result {
                    Ok(list) => (list, "App Paths не содержит все приложения. Недоступные процессы пропущены."),
                    Err(_) => (Vec::new(), "Обнаружение недоступно; сохранённый выбор оставлен."),
                };
                for path in &selected {
                    if !list.iter().any(|a| a.path.eq_ignore_ascii_case(path)) {
                        list.push(apps::App { path: path.clone(), running: false });
                    }
                }
            let list = list.into_iter().map(|a| {
                let icon = app_icons::load(&a.path, icon_scale);
                (a, icon)
            }).collect::<Vec<_>>();
            let _ = slint::invoke_from_event_loop(move || {
                let Some(w) = weak.upgrade() else { return };
                if !w.get_apps_open() || w.get_browsers_only() != browsers { return; }
                let mut rows = list.into_iter().map(|(a, icon)| crate::AppRow {
                    selected: selected.iter().any(|p| p.eq_ignore_ascii_case(&a.path)),
                    name: a.path.rsplit(['\\', '/']).next().unwrap_or(&a.path).trim_end_matches(".exe").into(),
                    icon: icon.map(slint::Image::from_rgba8).unwrap_or_default(),
                    browser: apps::browser(&a.path), path: a.path.into(), running: a.running,
                    ..Default::default()
                }).collect::<Vec<_>>();
                let mut running_slot = 0;
                let mut installed_slot = 0;
                for row in &mut rows {
                    row.installed_slot = -1;
                    row.running_slot = -1;
                    if !browsers || row.browser || row.selected {
                        row.installed_slot = installed_slot;
                        installed_slot += 1;
                        if row.running || row.selected {
                            row.running_slot = running_slot;
                            running_slot += 1;
                        }
                    }
                }
                for row in &mut rows {
                    row.running_count = running_slot;
                    row.installed_count = installed_slot;
                }
                w.set_app_rows(ModelRc::new(VecModel::from(rows)));
                w.set_discovery_status(status.into());
            });
        });
    });
    let weak = w.as_weak();
    w.on_toggle_app(move |i| {
        if let Some(w) = weak.upgrade() {
            let model = w.get_app_rows();
            if let Some(mut row) = model.row_data(i as usize) {
                row.selected = !row.selected;
                model.set_row_data(i as usize, row);
            }
        }
    });
    let weak = w.as_weak();
    w.on_save_apps(move || {
        if let Some(w) = weak.upgrade() {
            let paths = w.get_app_rows().iter().filter(|r| r.selected).map(|r| r.path).collect::<Vec<_>>();
            let model = ModelRc::from(Rc::new(VecModel::from(paths)));
            if w.get_browsers_only() { w.set_selected_browsers(model); }
            else { w.set_selected_apps(model); }
            w.set_apps_open(false);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn format_scan_is_utc_and_blank_when_never() {
        assert_eq!(format_scan(None), "");
        // 2024-01-01 00:00:00 UTC
        assert_eq!(format_scan(Some(1_704_067_200_000)), "01.01.2024 00:00:00 UTC");
        // 1970 epoch
        assert_eq!(format_scan(Some(0)), "01.01.1970 00:00:00 UTC");
    }
}