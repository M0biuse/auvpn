//! Off-screen snapshots of the app windows.
//!
//! The island has its own pixel-level assertions (see the parent module).
//! Here we render every popup with representative data, so the layout of
//! the whole app can be reviewed in one place — the images land in `run/`.
//!
//! Run: `cargo test --features live snapshots -- --ignored --nocapture`

use super::{bounds, save, testing_backend};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::rc::Rc;

fn model<T: Clone + 'static>(items: Vec<T>) -> ModelRc<T> {
    ModelRc::from(Rc::new(VecModel::from(items)))
}

/// The dock, the servers list, the status window, the settings and the home
/// popup — one image each, with data that exercises the alignment-sensitive
/// parts (icon rows, switch rows, banners).
#[test]
#[ignore = "renders the app windows to run/snap-*.png"]
fn app_windows_render() {
    let _serial = testing_backend();

    // ---- dock ------------------------------------------------------------
    {
        let dock = crate::MainWindow::new().unwrap();
        dock.set_connected(true);
        dock.set_active_index(4);
        dock.set_antidpi_state(3);
        dock.set_profile_text("Серверы".into());
        dock.set_error_text("".into());
        dock.show().unwrap();
        let snap = dock.window().take_snapshot().unwrap();
        save(&snap, "snap-dock.png");
    }

    // ---- servers ---------------------------------------------------------
    {
        let rows = vec![
            crate::ServerRow {
                tag: "bl-1".into(),
                address: "10.20.30.40:443".into(),
                name: "Москва-1 · основной".into(),
                ping: "42 ms".into(),
                ping_ms: 42,
                speed: "120 Mb/s".into(),
                traffic: "1.4 Gb".into(),
                active: true,
                testing_ping: false,
                testing_speed: false,
            },
            crate::ServerRow {
                tag: "bl-2".into(),
                address: "10.20.30.41:443".into(),
                name: "Санкт-Петербург-2".into(),
                ping: "118 ms".into(),
                ping_ms: 118,
                speed: "64 Mb/s".into(),
                traffic: "820 Mb".into(),
                active: false,
                testing_ping: false,
                testing_speed: false,
            },
            crate::ServerRow {
                tag: "wl-1".into(),
                address: "10.20.30.42:443".into(),
                name: "Казань-3".into(),
                ping: "—".into(),
                ping_ms: -1,
                speed: "—".into(),
                traffic: "0 B".into(),
                active: false,
                testing_ping: true,
                testing_speed: false,
            },
        ];
        let w = crate::ServerWindow::new().unwrap();
        w.set_rows(model(rows));
        w.set_active_name("Москва-1 · основной".into());
        w.set_bl_count(2);
        w.set_wl_count(1);
        w.set_source_tab(0);
        w.show().unwrap();
        let snap = w.window().take_snapshot().unwrap();
        save(&snap, "snap-servers.png");
    }

    // ---- status: the anti-DPI card (tab 3) and the connections (tab 1) ---
    {
        let w = crate::StatusWindow::new().unwrap();
        w.set_tab(3);
        w.set_connected(true);
        w.set_antidpi_state(3);
        w.set_antidpi_phase("Обход включён".into());
        w.set_antidpi_detail("Стратегия fake_multisplit, проверка TCP/443 пройдена".into());
        w.set_antidpi_message(
            "Служба не смогла применить стратегию: бандл winws2.exe не найден в каталоге модуля"
                .into(),
        );
        w.show().unwrap();
        let snap = w.window().take_snapshot().unwrap();
        save(&snap, "snap-status-dpi.png");

        let conns = vec![crate::StatusConn {
            domain: "example.com".into(),
            process: "chrome.exe".into(),
            protocol: "quic".into(),
            outbound: "proxy".into(),
            traffic: "12.4 Mb".into(),
            speed: "1.2 Mb/s".into(),
        }];
        w.set_tab(1);
        w.set_conns(model(conns));
        w.show().unwrap();
        let snap = w.window().take_snapshot().unwrap();
        save(&snap, "snap-status-conn.png");
    }

    // ---- settings: general (switches), interface (swatches), DPI --------
    {
        let w = crate::SettingsWindow::new().unwrap();
        w.set_section(0);
        w.set_advanced_mode(true);
        w.set_connected(true);
        w.show().unwrap();
        let snap = w.window().take_snapshot().unwrap();
        save(&snap, "snap-settings-general.png");

        // The left nav must fit into the body of the window: 11 items of
        // 28px + 2px gaps = 328px, the body is 334px. When the items were
        // 30px tall the last one ("Обход DPI") ran into the footer band.
        // The nav labels are the only muted text in the nav column.
        let nav = bounds(&snap, (20, 40, 178, 420), |r, g, b| {
            r > 140 && r < 190 && g > 140 && g < 190 && b > 145 && b < 200
        })
        .expect("nav labels");
        println!("settings nav labels end at y {}", nav.y1);
        assert!(
            nav.y1 < 380,
            "the nav column runs into the footer (last label at y {})",
            nav.y1
        );

        // The header row is 28px tall (y 12..40): the switch, the status dot
        // and the "Применить" button must sit on its centre line.
        let toggle = bounds(&snap, (520, 0, 620, 60), |r, g, b| {
            g > 150 && g as i32 - r as i32 > 80 && g as i32 - b as i32 > 60
        })
        .expect("advanced switch");
        println!(
            "settings header switch y {}..{} (cy {:.1})",
            toggle.y0,
            toggle.y1,
            toggle.cy()
        );
        assert!(
            (toggle.cy() - 26.0).abs() <= 1.5,
            "the header switch is not on the header's line: cy {:.1}",
            toggle.cy()
        );

        w.set_section(8);
        w.show().unwrap();
        let snap = w.window().take_snapshot().unwrap();
        save(&snap, "snap-settings-interface.png");

        w.set_section(10);
        w.set_antidpi_enabled(true);
        w.set_antidpi_phase("Подбор стратегии".into());
        w.set_antidpi_detail("Проверка 3 целей, попытка 2".into());
        w.show().unwrap();
        let snap = w.window().take_snapshot().unwrap();
        save(&snap, "snap-settings-dpi.png");
    }

    // ---- home ------------------------------------------------------------
    {
        let w = crate::HomeWindow::new().unwrap();
        w.set_active_scenario(0);
        w.set_connected(true);
        w.set_server_name("Москва-1 · основной".into());
        w.show().unwrap();
        let snap = w.window().take_snapshot().unwrap();
        save(&snap, "snap-home.png");
    }
}
