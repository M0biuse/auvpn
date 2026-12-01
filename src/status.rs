//! Status popup: core log tail, live connections from the Clash API
//! (domain / process / protocol / outbound / traffic / speed) and a rolling
//! 60-second up/down traffic graph. Polls once per second while open.

use crate::config;
use crate::win;
use serde_json::Value;
use slint::ComponentHandle;
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Seek};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc::Sender, Arc};
use std::time::Duration;

const API: &str = "http://127.0.0.1:9090";
pub const STATUS_W: f32 = 744.0;
pub const STATUS_H: f32 = 420.0;
pub const GRAPH_W: f64 = 696.0;
pub const GRAPH_H: f64 = 250.0;
const SAMPLES: usize = 60;

pub struct ConnRow {
    pub domain: String,
    pub process: String,
    pub protocol: String,
    pub outbound: String,
    pub traffic_b: u64,
    pub speed_bps: u64,
}

/// level: 0 = info/debug, 1 = warn, 2 = error/fatal
pub struct LogLine {
    pub level: u8,
    pub text: String,
}

pub struct StatusSnapshot {
    pub logs: Vec<LogLine>,
    pub conns: Vec<ConnRow>,
    pub up_path: String,
    pub down_path: String,
    pub down_fill: String,
    pub up_now: u64,
    pub down_now: u64,
    pub scale_max: u64,
    pub connected: bool,
}

/// Strip ANSI color escapes, drop the "+1100 " uptime prefix, classify level.
pub fn parse_log_line(line: &str) -> LogLine {
    let mut clean = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for c2 in chars.by_ref() {
                if c2 == 'm' {
                    break;
                }
            }
        } else {
            clean.push(c);
        }
    }
    let text = if clean.starts_with('+') {
        clean.splitn(2, ' ').nth(1).unwrap_or(&clean).to_string()
    } else {
        clean.clone()
    };
    // sing-box format: "<date> <time> <LEVEL> <message>"
    let token = text.split_whitespace().nth(2).unwrap_or("");
    let level = match token {
        "ERROR" | "FATAL" | "PANIC" => 2,
        "WARN" | "WARNING" => 1,
        _ => 0,
    };
    LogLine { level, text }
}

/// Last `max_lines` non-empty lines of core.log, newest first.
fn tail_log(max_lines: usize) -> Vec<LogLine> {
    let path = config::data_dir().join("core.log");
    let Ok(mut f) = std::fs::File::open(&path) else { return Vec::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(128 * 1024);
    if f.seek(std::io::SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0); // partial first line from the mid-file seek
    }
    lines.iter().rev().take(max_lines).map(|l| parse_log_line(l)).collect()
}

/// Extract connection rows + total up/down deltas since the previous poll.
/// `prev` holds per-connection counters and is pruned to live connections.
pub fn conn_rows(conns: &Value, prev: &mut HashMap<String, (u64, u64)>) -> (Vec<ConnRow>, u64, u64) {
    let mut rows = Vec::new();
    let (mut tu, mut td) = (0u64, 0u64);
    let mut live: Vec<String> = Vec::new();
    if let Some(list) = conns["connections"].as_array() {
        for c in list {
            let id = c["id"].as_str().unwrap_or("").to_string();
            let u = c["upload"].as_u64().unwrap_or(0);
            let d = c["download"].as_u64().unwrap_or(0);
            let (du, dd) = match prev.get(&id) {
                Some(&(pu, pd)) => (u.saturating_sub(pu), d.saturating_sub(pd)),
                None => (0, 0),
            };
            prev.insert(id.clone(), (u, d));
            live.push(id);
            tu += du;
            td += dd;
            let m = &c["metadata"];
            let domain = m["host"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    let ip = m["destinationIP"].as_str().unwrap_or("");
                    let port = m["destinationPort"].as_str().unwrap_or("");
                    if ip.is_empty() {
                        "—".into()
                    } else if port.is_empty() {
                        ip.to_string()
                    } else {
                        format!("{ip}:{port}")
                    }
                });
            let process = m["processPath"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(|p| p.rsplit(['\\', '/']).next().unwrap_or(p).to_string())
                .unwrap_or_else(|| "—".into());
            let protocol = m["network"].as_str().unwrap_or("").to_uppercase();
            let outbound = c["chains"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .unwrap_or("—")
                .to_string();
            rows.push(ConnRow {
                domain,
                process,
                protocol,
                outbound,
                traffic_b: u + d,
                speed_bps: du + dd,
            });
        }
    }
    prev.retain(|id, _| live.contains(id));
    rows.sort_by(|a, b| b.traffic_b.cmp(&a.traffic_b));
    rows.truncate(100);
    (rows, tu, td)
}

/// Build Slint Path commands for the graph: newest sample at the right edge.
/// Returns (up stroke, down stroke, down area fill, scale max).
pub fn graph_paths(up: &VecDeque<u64>, down: &VecDeque<u64>) -> (String, String, String, u64) {
    let max = up.iter().chain(down.iter()).copied().max().unwrap_or(0).max(1024);
    let n = down.len();
    let step = GRAPH_W / (SAMPLES - 1) as f64;
    let mut up_cmd = String::new();
    let mut down_cmd = String::new();
    let mut first_x = 0.0;
    let mut last_x = 0.0;
    for i in 0..n {
        let x = GRAPH_W - (n - 1 - i) as f64 * step;
        let yu = GRAPH_H * (1.0 - up[i] as f64 / max as f64);
        let yd = GRAPH_H * (1.0 - down[i] as f64 / max as f64);
        let op = if i == 0 { "M" } else { "L" };
        up_cmd.push_str(&format!("{op}{x:.1} {yu:.1} "));
        down_cmd.push_str(&format!("{op}{x:.1} {yd:.1} "));
        if i == 0 {
            first_x = x;
        }
        last_x = x;
    }
    let fill = if n > 1 {
        format!("{down_cmd}L{last_x:.1} {GRAPH_H:.1} L{first_x:.1} {GRAPH_H:.1} Z")
    } else {
        String::new()
    };
    (up_cmd.trim().to_string(), down_cmd.trim().to_string(), fill, max)
}

/// Background poller: one snapshot per second while the popup is open.
pub fn spawn_poll(tx: Sender<StatusSnapshot>, open: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let mut prev: HashMap<String, (u64, u64)> = HashMap::new();
        let mut up: VecDeque<u64> = VecDeque::new();
        let mut down: VecDeque<u64> = VecDeque::new();
        loop {
            std::thread::sleep(Duration::from_secs(1));
            if !open.load(Ordering::Relaxed) {
                continue;
            }
            let logs = tail_log(200);
            let json = crate::security::authorize(ureq::get(&format!("{API}/connections")))
                .timeout(Duration::from_secs(2))
                .call()
                .ok()
                .and_then(|r| r.into_json::<Value>().ok());
            let (conns, connected, du, dd) = match json {
                Some(v) => {
                    let (rows, du, dd) = conn_rows(&v, &mut prev);
                    (rows, true, du, dd)
                }
                None => {
                    prev.clear();
                    (Vec::new(), false, 0, 0)
                }
            };
            up.push_back(du);
            down.push_back(dd);
            while up.len() > SAMPLES {
                up.pop_front();
                down.pop_front();
            }
            let (up_path, down_path, down_fill, scale_max) = graph_paths(&up, &down);
            let _ = tx.send(StatusSnapshot {
                logs,
                conns,
                up_path,
                down_path,
                down_fill,
                up_now: du,
                down_now: dd,
                scale_max,
                connected,
            });
        }
    });
}

/// Place the popup centered on the bar: above it, or below when top-notch.
pub fn place(main: &crate::MainWindow, panel: &crate::StatusWindow) {
    let scale = main.window().scale_factor();
    let pos = main.window().position();
    let bar_x = pos.x as f32 + main.get_dock_x() * scale;
    let bar_y = pos.y as f32 + main.get_dock_y() * scale;
    let bar_w = main.get_dock_width() * scale;
    let bar_h = main.get_dock_h() * scale;
    let pw = STATUS_W * scale;
    let ph = STATUS_H * scale;
    let mut x = bar_x + bar_w / 2.0 - pw / 2.0;
    let y = if main.get_dock_mode() == 2 {
        bar_y + bar_h + 8.0 * scale
    } else {
        bar_y - ph - 8.0 * scale
    };
    if let Some(r) = win::monitor_rects(win::HWND.load(Ordering::Relaxed)) {
        x = x.clamp(r.monitor.left as f32 + 4.0, r.monitor.right as f32 - pw - 4.0);
    }
    panel.window().set_position(slint::PhysicalPosition::new(x as i32, y as i32));
}

/// Drain status snapshots into the popup on the UI thread. Returns the timer,
/// which the caller must keep alive for the duration of the event loop.
pub fn wire_timer(
    win: &crate::StatusWindow,
    rx: std::sync::mpsc::Receiver<StatusSnapshot>,
) -> slint::Timer {
    let weak = win.as_weak();
    let timer = slint::Timer::default();
    let mut tick = 0u32;
    timer.start(slint::TimerMode::Repeated, Duration::from_millis(250), move || {
        let mut last = None;
        while let Ok(s) = rx.try_recv() {
            last = Some(s);
        }
        if let Some(s) = last {
            if let Some(p) = weak.upgrade() {
                let logs: Vec<crate::StatusLog> = s
                    .logs
                    .into_iter()
                    .map(|l| crate::StatusLog { level: l.level as i32, text: l.text.into() })
                    .collect();
                let conns: Vec<crate::StatusConn> = s
                    .conns
                    .into_iter()
                    .map(|c| crate::StatusConn {
                        domain: c.domain.into(),
                        process: c.process.into(),
                        protocol: c.protocol.into(),
                        outbound: c.outbound.into(),
                        traffic: crate::panel::fmt_bytes(c.traffic_b).into(),
                        speed: crate::panel::fmt_speed(c.speed_bps).into(),
                    })
                    .collect();
                p.set_logs(slint::ModelRc::new(slint::VecModel::from(logs)));
                p.set_conns(slint::ModelRc::new(slint::VecModel::from(conns)));
                p.set_up_path(s.up_path.into());
                p.set_down_path(s.down_path.into());
                p.set_down_fill(s.down_fill.into());
                p.set_up_now(crate::panel::fmt_speed(s.up_now).into());
                p.set_down_now(crate::panel::fmt_speed(s.down_now).into());
                p.set_scale_label(format!("{}/s", crate::panel::fmt_bytes(s.scale_max)).into());
                p.set_connected(s.connected);
            }
        }
        // the anti-DPI card: refreshed once per second, not on every tick
        tick += 1;
        if tick % 4 == 0 {
            if let Some(p) = weak.upgrade() {
                let st = crate::antidpi::status(crate::settings::get().antidpi.enabled);
                p.set_antidpi_phase(st.headline.into());
                p.set_antidpi_detail(st.detail.into());
                p.set_antidpi_message(st.message.into());
                p.set_antidpi_state(st.phase.indicator());
            }
        }
    });
    timer
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn log_line_strips_ansi_and_classifies() {
        let l = parse_log_line("+1100 2026-11-20 21:38:28 \u{1b}[36mINFO\u{1b}[0m outbound/vmess[x]: ok");
        assert_eq!(l.level, 0);
        assert_eq!(l.text, "2026-11-20 21:38:28 INFO outbound/vmess[x]: ok");
        let e = parse_log_line("+0000 2026-11-20 21:00:00 \u{1b}[31mERROR\u{1b}[0m boom");
        assert_eq!(e.level, 2);
        let w = parse_log_line("2026-11-20 21:00:00 WARN careful");
        assert_eq!(w.level, 1);
    }

    #[test]
    fn conn_rows_deltas_fallbacks_and_prune() {
        let mut prev = HashMap::new();
        let snap1 = json!({ "connections": [
            { "id": "a", "upload": 100, "download": 1000,
              "chains": ["vmess-012", "auto", "select"],
              "metadata": { "host": "example.com", "network": "tcp",
                            "processPath": "C:\\Windows\\System32\\curl.exe" } },
            { "id": "b", "upload": 5, "download": 5,
              "chains": ["direct"],
              "metadata": { "host": "", "destinationIP": "1.2.3.4",
                            "destinationPort": "443", "network": "udp" } }
        ]});
        let (rows, du, dd) = conn_rows(&snap1, &mut prev);
        assert_eq!((du, dd), (0, 0)); // first sight: no delta yet
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].domain, "example.com"); // sorted by traffic desc
        assert_eq!(rows[0].process, "curl.exe");
        assert_eq!(rows[0].outbound, "vmess-012");
        assert_eq!(rows[1].domain, "1.2.3.4:443");
        assert_eq!(rows[1].process, "—");
        assert_eq!(rows[1].protocol, "UDP");

        let snap2 = json!({ "connections": [
            { "id": "a", "upload": 300, "download": 5000,
              "chains": ["vmess-012"],
              "metadata": { "host": "example.com", "network": "tcp" } }
        ]});
        let (rows, du, dd) = conn_rows(&snap2, &mut prev);
        assert_eq!((du, dd), (200, 4000));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].speed_bps, 4200);
        assert_eq!(rows[0].traffic_b, 5300);
        assert!(!prev.contains_key("b")); // closed connection pruned
    }

    #[test]
    fn graph_paths_shape_and_scale() {
        let mut up = VecDeque::new();
        let mut down = VecDeque::new();
        for i in 0..60 {
            up.push_back(0);
            down.push_back(i * 100);
        }
        let (u, d, fill, max) = graph_paths(&up, &down);
        assert_eq!(max, 5900);
        assert!(u.starts_with('M'));
        assert!(d.starts_with('M'));
        assert!(fill.ends_with('Z'));
        // newest sample at the right edge, oldest 60 steps left
        assert!(d.contains(&format!("L{GRAPH_W:.1} ")));
        // empty history: floor scale, no fill
        let (u2, d2, fill2, max2) = graph_paths(&VecDeque::new(), &VecDeque::new());
        assert_eq!(max2, 1024);
        assert!(u2.is_empty() && d2.is_empty() && fill2.is_empty());
    }

    /// Live check against a running core on 9090 (start it headless first):
    /// cargo test live_poller -- --ignored
    #[test]
    #[ignore]
    fn live_poller() {
        let (tx, rx) = std::sync::mpsc::channel();
        let open = Arc::new(AtomicBool::new(true));
        spawn_poll(tx, open);
        // push traffic through the tunnel so /connections is non-empty
        std::thread::spawn(|| {
            if let Ok(proxy) = ureq::Proxy::new("http://127.0.0.1:2080") {
                let agent = ureq::AgentBuilder::new().proxy(proxy).timeout(Duration::from_secs(12)).build();
                let _ = agent.get("https://speed.cloudflare.com/__down?bytes=8000000").call();
            }
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(12);
        let mut saw_conns = false;
        let mut saw_logs = false;
        let mut saw_graph = false;
        while std::time::Instant::now() < deadline {
            if let Ok(s) = rx.recv_timeout(Duration::from_secs(2)) {
                saw_logs |= !s.logs.is_empty();
                saw_conns |= !s.conns.is_empty();
                saw_graph |= !s.down_path.is_empty();
                if saw_conns && saw_logs && saw_graph {
                    break;
                }
            }
        }
        assert!(saw_logs, "no log lines captured");
        assert!(saw_graph, "no graph samples captured");
        assert!(saw_conns, "no live connections captured (is the core running?)");
    }
}