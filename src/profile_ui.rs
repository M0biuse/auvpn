//! Wires the environment-profiler progress into the dock + servers popups and
//! triggers the first-launch scan. Kept out of main.rs so the entry point
//! stays under the 500-line limit (same pattern as servers_ui / settings_ui).

use crate::{panel, profiler, settings, MainWindow, ServerWindow};
use slint::Weak;
use std::time::Duration;

/// Spawn the first-launch scan (only when the machine has never been scanned)
/// and start a timer mirroring profiler progress into both windows. Returns
/// the join handle (`None` when nothing ran) and the timer to keep alive.
pub fn spawn_and_wire(
    mw: &Weak<MainWindow>,
    sw: &Weak<ServerWindow>,
    tests: &panel::Tests,
) -> (Option<std::thread::JoinHandle<()>>, slint::Timer) {
    let handle = if settings::get().profile.last_scan.is_none() {
        Some(profiler::spawn(tests))
    } else {
        None
    };
    let timer = slint::Timer::default();
    let mw = mw.clone();
    let sw = sw.clone();
    timer.start(slint::TimerMode::Repeated, Duration::from_millis(100), move || {
        let s = profiler::snapshot();
        if let Some(m) = mw.upgrade() {
            m.set_profile_running(s.running);
            m.set_profile_text(s.text.clone().into());
        }
        if let Some(p) = sw.upgrade() {
            p.set_profile_text(s.text.into());
            p.set_profile_done(s.done as i32);
            p.set_profile_total(s.total as i32);
            p.set_profile_running(s.running);
        }
    });
    (handle, timer)
}

#[cfg(test)]
mod diag_snapshot {
    /// Renders the Settings "Диагностика" section headlessly (software
    /// renderer, off-screen) so the layout can be verified without touching
    /// the user's desktop. Run: `cargo test diag -- --ignored --nocapture`.
    #[test]
    #[ignore = "renders UI snapshot to run/settings-diag.png"]
    fn settings_diag_section_renders() {
        slint::platform::set_platform(Box::new(
            i_slint_backend_testing::TestingBackend::new(i_slint_backend_testing::TestingBackendOptions {
                renderer_name: Some("software".into()),
                ..Default::default()
            }),
        ))
        .expect("testing backend");
        use slint::ComponentHandle;
        let mut s = crate::settings::Settings::default();
        s.profile = crate::profile::Profile {
            last_scan: Some(1_795_479_790_814),
            udp_blocked: Some(true),
            tcp443_ok: Some(false),
            ipv6_available: Some(false),
            clock_skew_ms: Some(-684),
            loss_high: Some(false),
            protocol_priority: vec!["reality".into(), "vless".into(), "trojan".into()],
            mtu: None,
            summary: vec![
                "IPv6 недоступен".into(),
                "UDP/QUIC блокируются — приоритет TCP-протоколам".into(),
                "TCP/443 недоступен".into(),
                "Расхождение часов: -684 мс".into(),
            ],
        };
        let w = crate::SettingsWindow::new().unwrap();
        crate::settings_ui::to_ui(&w, &s);
        w.set_section(9);
        w.show().unwrap();
        let snap = w.window().take_snapshot().unwrap();
        let rgba: Vec<u8> = snap.as_slice().iter().flat_map(|p| [p.r, p.g, p.b, p.a]).collect();
        let img = image::RgbaImage::from_raw(snap.width(), snap.height(), rgba).unwrap();
        img.save_with_format("D:/AUVPN/run/settings-diag.png", image::ImageFormat::Png).unwrap();
        println!("snapshot {}x{}", snap.width(), snap.height());
    }
}
