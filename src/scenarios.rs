//! «Главная»: one-click scenario presets. Each preset scores every live
//! server by protocol traits + measured ping/speed and pins the best match
//! through the existing selector, connecting if needed.

use crate::config;
use crate::panel::Tests;
use crate::win;
use serde_json::Value;
use slint::ComponentHandle;
use std::sync::atomic::Ordering;

pub const HOME_W: f32 = 744.0;
/// Fixed popup height: must match HomeWindow in ui/app.slint.
pub const HOME_H: f32 = 420.0;

/// Active scenario id persisted across restarts; None = plain auto/manual.
pub fn active() -> Option<i32> {
    let t = std::fs::read_to_string(config::data_dir().join("scenario.txt")).ok()?;
    t.trim().parse::<i32>().ok().filter(|&i| (0..5).contains(&i))
}

pub fn set_active(id: Option<i32>) {
    let _ = std::fs::write(
        config::data_dir().join("scenario.txt"),
        id.map(|i| i.to_string()).unwrap_or_default(),
    );
}

fn proto(o: &Value) -> &str {
    o["type"].as_str().unwrap_or("")
}

fn insecure(o: &Value) -> bool {
    o["tls"]["insecure"].as_bool() == Some(true)
}

fn reality(o: &Value) -> bool {
    o["tls"]["reality"]["enabled"].as_bool() == Some(true)
}

fn transport(o: &Value) -> &str {
    o["transport"]["type"].as_str().unwrap_or("")
}

/// Higher score = better fit. Dead servers (manual ping -1) are excluded.
/// Untested servers get neutral defaults so tested-live ones win, but the
/// list never leaves a scenario without a candidate.
fn score(id: i32, o: &Value, ping: Option<i64>, speed: u64) -> f64 {
    let p = ping.unwrap_or(400) as f64; // neutral latency when untested
    let kb = speed as f64 / 1024.0;
    let udp = matches!(proto(o), "hysteria2" | "tuic");
    let tcp = matches!(proto(o), "vmess" | "vless" | "trojan");
    let mut s = 0.0;
    match id {
        0 => {
            // streaming: stable TCP transport, secure TLS, low latency
            if tcp { s += 200.0; }
            if matches!(transport(o), "ws" | "grpc" | "http") { s += 80.0; }
            if udp { s += 50.0; }
            if !insecure(o) { s += 60.0; } else { s -= 80.0; }
            s -= p * 0.5;
        }
        1 => {
            // games: latency dominates; UDP keeps jitter low on lossy links
            s -= p * 2.0;
            if udp { s += 60.0; }
            if insecure(o) { s -= 20.0; }
        }
        2 => {
            // torrents: bandwidth first, brutal-CC UDP protocols preferred
            s += kb;
            if proto(o) == "hysteria2" { s += 300.0; }
            if proto(o) == "tuic" { s += 150.0; }
            s -= p * 0.1;
        }
        3 => {
            // max speed: measured throughput, then protocol, then latency
            s += kb * 2.0;
            if udp { s += 200.0; }
            s -= p * 0.3;
        }
        4 => {
            // max protection: Reality camouflage, strict TLS, no insecure
            if reality(o) { s += 1000.0; }
            if matches!(proto(o), "vless" | "trojan") { s += 300.0; }
            if proto(o) == "vmess" { s += 150.0; }
            if !insecure(o) { s += 200.0; } else { s -= 600.0; }
            if proto(o) == "shadowsocks" { s -= 100.0; }
            s -= p * 0.2;
        }
        _ => {}
    }
    s
}

/// Pure scoring over an explicit list (unit-testable, no global store).
pub fn pick_from(id: i32, servers: &[crate::parse::ParsedServer], tests: &Tests) -> Option<String> {
    let t = tests.lock().unwrap();
    let mut best: Option<(f64, i64, &str)> = None;
    for s in servers {
        let e = t.get(&s.tag);
        let ping = e.map(|e| e.ping).filter(|&p| p >= 0);
        if e.map(|e| e.ping) == Some(-1) {
            continue; // known dead
        }
        let speed = e.map(|e| e.speed).unwrap_or(0);
        let sc = score(id, &s.outbound, ping, speed);
        let tie = ping.unwrap_or(i64::MAX);
        let better = match &best {
            None => true,
            Some((bs, bt, _)) => sc > *bs || (sc == *bs && tie < *bt),
        };
        if better {
            best = Some((sc, tie, &s.tag));
        }
    }
    best.map(|(_, _, tag)| tag.to_string())
}

/// Pick the best server for a scenario from the current store.
pub fn pick(id: i32, tests: &Tests) -> Option<String> {
    pick_from(id, &config::servers(), tests)
}

/// Place the popup centered on the bar: above it, or below when top-notch.
/// Size is fixed (HOME_W x HOME_H), independent of any data.
pub fn place(main: &crate::MainWindow, home: &crate::HomeWindow) {
    let scale = main.window().scale_factor();
    let pos = main.window().position();
    let bar_x = pos.x as f32 + main.get_dock_x() * scale;
    let bar_y = pos.y as f32 + main.get_dock_y() * scale;
    let bar_w = main.get_dock_width() * scale;
    let bar_h = main.get_dock_h() * scale;
    let pw = HOME_W * scale;
    let ph = HOME_H * scale;
    let mut x = bar_x + bar_w / 2.0 - pw / 2.0;
    let y = if main.get_dock_mode() == 2 {
        bar_y + bar_h + 8.0 * scale
    } else {
        bar_y - ph - 8.0 * scale
    };
    if let Some(r) = win::monitor_rects(win::HWND.load(Ordering::Relaxed)) {
        x = x.clamp(r.monitor.left as f32 + 4.0, r.monitor.right as f32 - pw - 4.0);
    }
    home.window()
        .set_position(slint::PhysicalPosition::new(x as i32, y as i32));
}

/// Human-readable summary of the pinned server for the home footer.
pub fn server_label(tag: &str) -> String {
    config::servers()
        .iter()
        .find(|s| s.tag == tag)
        .map(|s| s.name.clone())
        .unwrap_or_else(|| tag.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panel::TestEntry;
    use crate::parse::ParsedServer;
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    fn srv(tag: &str, ob: Value) -> ParsedServer {
        ParsedServer {
            tag: tag.into(),
            name: tag.into(),
            address: "1.2.3.4:443".into(),
            outbound: ob,
        }
    }

    fn tests(entries: &[(&str, i64, u64)]) -> Tests {
        let mut m = HashMap::new();
        for (tag, ping, speed) in entries {
            m.insert(
                tag.to_string(),
                TestEntry { testing: false, kind: 0, ping: *ping, speed: *speed, at: 0 },
            );
        }
        Arc::new(Mutex::new(m))
    }

    #[test]
    fn scenarios_pick_expected_servers() {
        let servers = vec![
            srv("hy2-fast", json!({ "type": "hysteria2", "tls": { "insecure": true } })),
            srv("vless-reality", json!({ "type": "vless", "tls": { "reality": { "enabled": true } } })),
            srv("vmess-ws", json!({ "type": "vmess", "transport": { "type": "ws" }, "tls": {} })),
            srv("trojan-plain", json!({ "type": "trojan", "tls": {} })),
            srv("dead", json!({ "type": "hysteria2" })),
        ];
        // hy2-fast: 90ms 5MB/s; reality: 200ms; vmess-ws: 120ms; trojan: 300ms; dead: -1
        let t = tests(&[
            ("hy2-fast", 90, 5 * 1024 * 1024),
            ("vless-reality", 200, 0),
            ("vmess-ws", 120, 0),
            ("trojan-plain", 300, 0),
            ("dead", -1, 0),
        ]);

        // games: lowest ping wins (hy2-fast 90ms)
        assert_eq!(pick_from(1, &servers, &t).as_deref(), Some("hy2-fast"));
        // streaming: stable TCP ws transport beats UDP despite higher ping
        assert_eq!(pick_from(0, &servers, &t).as_deref(), Some("vmess-ws"));
        // torrents: measured bandwidth + hysteria2 bonus
        assert_eq!(pick_from(2, &servers, &t).as_deref(), Some("hy2-fast"));
        // max speed: measured throughput dominates
        assert_eq!(pick_from(3, &servers, &t).as_deref(), Some("hy2-fast"));
        // max protection: Reality wins even with worse ping
        assert_eq!(pick_from(4, &servers, &t).as_deref(), Some("vless-reality"));
        // dead server never picked
        for id in 0..5 {
            assert_ne!(pick_from(id, &servers, &t).as_deref(), Some("dead"));
        }
    }

    #[test]
    fn protection_prefers_secure_over_insecure() {
        let servers = vec![
            srv("insecure-hy2", json!({ "type": "hysteria2", "tls": { "insecure": true } })),
            srv("secure-trojan", json!({ "type": "trojan", "tls": { "server_name": "example.com" } })),
        ];
        let t = tests(&[("insecure-hy2", 50, 0), ("secure-trojan", 250, 0)]);
        assert_eq!(pick_from(4, &servers, &t).as_deref(), Some("secure-trojan"));
    }

    #[test]
    fn untested_list_still_returns_candidate() {
        let servers = vec![srv("only", json!({ "type": "trojan", "tls": {} }))];
        let t = tests(&[]);
        for id in 0..5 {
            assert_eq!(pick_from(id, &servers, &t).as_deref(), Some("only"));
        }
        assert_eq!(pick_from(0, &[], &t), None);
    }
}