//! Servers popup: live rows from the Clash API (ping via /proxies history +
//! active delay probes, speed/traffic aggregated per outbound from
//! /connections), manual per-server / bulk tests on detached probe cores,
//! and frameless placement above the bar / below the notch.

use crate::config;
use crate::win;
use slint::ComponentHandle;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const API: &str = "http://127.0.0.1:9090";
pub const PANEL_W: f32 = 744.0;
/// Fixed popup height (12 rows): must match ServerWindow in ui/app.slint.
/// Never derive it from the row count — the list prunes/sorts live.
pub const PANEL_H: f32 = 518.0;

#[derive(Clone)]
pub struct RowData {
    pub tag: String,
    pub address: String,
    pub name: String,
    pub ping_ms: i64,
    pub speed_bps: u64,
    pub test_speed_bps: u64,
    pub traffic_b: u64,
    pub active: bool,
    pub testing_ping: bool,
    pub testing_speed: bool,
    /// Which list the server belongs to: 0 = VPN (BL), 1 = Белые списки (WL).
    pub source: u8,
}

/// Per-server manual test results, shared between the tester thread and poller.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct TestEntry {
    #[serde(skip)]
    pub testing: bool,
    #[serde(skip)]
    pub kind: u8, // 1 = ping, 2 = speed
    pub ping: i64, // -1 = no manual result yet
    pub speed: u64,
    /// Unix time of the last measurement. A fresh result is reused by the
    /// next scan instead of measuring the same server again.
    #[serde(default)]
    pub at: u64,
}

impl Default for TestEntry {
    fn default() -> Self {
        Self { testing: false, kind: 0, ping: -1, speed: 0, at: 0 }
    }
}

pub type Tests = Arc<Mutex<HashMap<String, TestEntry>>>;

/// One poller snapshot: rows + current selection mode (auto vs manual pin).
pub struct Snapshot {
    pub rows: Vec<RowData>,
    pub auto_mode: bool,
    pub pinned_tag: String,
    /// (kind: 0 idle / 1 ping / 2 speed, done, total) of the running manual test
    pub progress: (u8, usize, usize),
}

/// Shared manual-test progress, written by the tester and read by the poller.
pub struct Progress {
    pub kind: AtomicU8,
    pub done: AtomicUsize,
    pub total: AtomicUsize,
}

pub fn new_progress() -> Arc<Progress> {
    Arc::new(Progress {
        kind: AtomicU8::new(0),
        done: AtomicUsize::new(0),
        total: AtomicUsize::new(0),
    })
}

pub enum TestCmd {
    PingAll,
    SpeedAll,
    PingOne(String),
    SpeedOne(String),
    /// A named list: the white lists are checked right after the start,
    /// they are the quick path.
    PingList(crate::source::Source),
}

static TEST_GENERATION: AtomicUsize = AtomicUsize::new(0);

pub fn test_generation() -> usize { TEST_GENERATION.load(Ordering::SeqCst) }

pub fn save_tests(state: &HashMap<String, TestEntry>) {
    let path = config::data_dir().join("test-results.json");
    let result = serde_json::to_vec(state).map_err(std::io::Error::other)
        .and_then(|bytes| std::fs::write(path, bytes));
    if let Err(e) = result { eprintln!("Save test results: {e}"); }
}

pub fn reset_tests(tests: &Tests) {
    let mut state = tests.lock().unwrap();
    TEST_GENERATION.fetch_add(1, Ordering::SeqCst);
    state.clear();
    save_tests(&state);
}

/// Move the manual test results onto a refreshed list. The tags are
/// index-based, so a re-sorted list would otherwise attach a ping to a
/// different server: every result follows its own endpoint.
pub fn remap_tests(tests: &Tests, old: &[crate::parse::ParsedServer], new: &[crate::parse::ParsedServer]) {
    let mut state = tests.lock().unwrap();
    let mut moved: HashMap<String, TestEntry> = HashMap::new();
    for (tag, entry) in state.iter() {
        if let Some(new_tag) = crate::config::retag(old, new, tag) {
            moved.insert(new_tag, entry.clone());
        }
    }
    *state = moved;
    let results: HashMap<String, i64> =
        state.iter().map(|(tag, e)| (tag.clone(), e.ping)).collect();
    crate::config::reorder_by_ping(&results);
    save_tests(&state);
}

pub fn new_tests() -> Tests {
    let mut state: HashMap<String, TestEntry> = std::fs::read(config::data_dir().join("test-results.json"))
        .ok().and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default();
    let servers = config::servers();
    state.retain(|tag, _| servers.iter().any(|s| &s.tag == tag));
    config::reorder_by_ping(&state.iter().map(|(tag, e)| (tag.clone(), e.ping)).collect());
    Arc::new(Mutex::new(state))
}

pub fn fmt_bytes(b: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = b as f64;
    if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{:.0} B", b)
    }
}

pub fn fmt_speed(bps: u64) -> String {
    if bps == 0 {
        "—".into()
    } else {
        format!("{}/s", fmt_bytes(bps))
    }
}

fn get_json(path: &str) -> anyhow::Result<serde_json::Value> {
    Ok(crate::security::authorize(ureq::get(&format!("{API}{path}")))
        .timeout(Duration::from_secs(2))
        .call()?
        .into_json()?)
}

/// Background poller. Sends a full row snapshot once per second while the
/// popup is open; delay probes run detached every 10s, 16 servers per thread.
pub fn spawn_poll(
    tx: std::sync::mpsc::Sender<Snapshot>,
    open: Arc<AtomicBool>,
    tests: Tests,
    prog: Arc<Progress>,
) {
    std::thread::spawn(move || {
        let pings: Arc<Mutex<HashMap<String, i64>>> = Arc::new(Mutex::new(HashMap::new()));
        let probing = Arc::new(AtomicBool::new(false));
        let mut totals: HashMap<String, (u64, u64)> = HashMap::new();
        let mut prev: HashMap<String, (u64, u64)> = HashMap::new();
        let mut core_down = true;
        let mut tick: u64 = 0;
        let mut generation = test_generation();

        loop {
            std::thread::sleep(Duration::from_secs(1));
            if !open.load(Ordering::Relaxed) {
                continue;
            }
            if generation != test_generation() {
                generation = test_generation();
                pings.lock().unwrap().clear();
            }
            tick += 1;
            let progress = (
                prog.kind.load(Ordering::Relaxed),
                prog.done.load(Ordering::Relaxed),
                prog.total.load(Ordering::Relaxed),
            );
            let servers = config::all_servers();
            let known: Vec<&str> = servers.iter().map(|(s, _)| s.tag.as_str()).collect();

            let conns = get_json("/connections");
            let proxies = get_json("/proxies");
            let (conns, proxies) = match (conns, proxies) {
                (Ok(c), Ok(p)) => (c, p),
                _ => {
                    core_down = true;
                    let st = tests.lock().unwrap();
                    let rows = servers
                        .iter()
                        .map(|(s, src)| {
                            let e = st.get(&s.tag).cloned().unwrap_or_default();
                            RowData {
                                tag: s.tag.clone(),
                                address: s.address.clone(),
                                name: s.name.clone(),
                                ping_ms: e.ping,
                                speed_bps: 0,
                                test_speed_bps: e.speed,
                                traffic_b: 0,
                                active: false,
                                testing_ping: e.testing && e.kind == 1,
                                testing_speed: e.testing && e.kind == 2,
                                source: src.id(),
                            }
                        })
                        .collect();
                    let pinned = config::selection().filter(|t| known.contains(&t.as_str()));
                    let _ = tx.send(Snapshot {
                        rows,
                        auto_mode: pinned.is_none(),
                        pinned_tag: pinned.unwrap_or_default(),
                        progress,
                    });
                    continue;
                }
            };
            if core_down {
                totals.clear();
                prev.clear();
                core_down = false;
            }

            // per-connection deltas -> per-server speed + cumulative traffic
            let mut deltas: HashMap<String, (u64, u64)> = HashMap::new();
            let mut live_ids: Vec<String> = Vec::new();
            if let Some(list) = conns["connections"].as_array() {
                for c in list {
                    let id = c["id"].as_str().unwrap_or("").to_string();
                    let tag = c["chains"]
                        .as_array()
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if !known.contains(&tag) {
                        continue;
                    }
                    let u = c["upload"].as_u64().unwrap_or(0);
                    let d = c["download"].as_u64().unwrap_or(0);
                    if let Some(&(pu, pd)) = prev.get(&id) {
                        let du = u.saturating_sub(pu);
                        let dd = d.saturating_sub(pd);
                        let e = deltas.entry(tag.to_string()).or_insert((0, 0));
                        e.0 += du;
                        e.1 += dd;
                        let t = totals.entry(tag.to_string()).or_insert((0, 0));
                        t.0 += du;
                        t.1 += dd;
                    }
                    prev.insert(id.clone(), (u, d));
                    live_ids.push(id);
                }
            }
            prev.retain(|id, _| live_ids.contains(id));

            // effective active server: manual pin wins, otherwise urltest's
            // choice of the list that is currently in use
            let pinned = proxies["proxies"]["select"]["now"].as_str().unwrap_or("auto");
            let auto_mode = pinned == "auto" || pinned == "wl-auto";
            let active = if auto_mode {
                let group = if pinned == "wl-auto" { "wl-auto" } else { "auto" };
                proxies["proxies"][group]["now"].as_str().unwrap_or("")
            } else {
                pinned
            };

            // active ping probes every 10s, parallel chunks, no overlap
            if tick % 10 == 1 && !probing.load(Ordering::Relaxed) {
                probing.store(true, Ordering::Relaxed);
                let pings = pings.clone();
                let probing = probing.clone();
                let tags: Vec<String> = known.iter().map(|s| s.to_string()).collect();
                std::thread::spawn(move || {
                    std::thread::scope(|sc| {
                        for chunk in tags.chunks(16) {
                            let pings = pings.clone();
                            sc.spawn(move || {
                                for tag in chunk {
                                    let r = crate::security::authorize(ureq::get(&format!(
                                        "{API}/proxies/{tag}/delay?url=https://www.gstatic.com/generate_204&timeout=3000"
                                    )))
                                    .timeout(Duration::from_secs(4))
                                    .call()
                                    .ok()
                                    .and_then(|r| r.into_json::<serde_json::Value>().ok())
                                    .and_then(|v| v["delay"].as_i64());
                                    let mut map = pings.lock().unwrap();
                                    if generation == test_generation() {
                                        map.insert(tag.clone(), r.unwrap_or(-1));
                                    }
                                }
                            });
                        }
                    });
                    probing.store(false, Ordering::Relaxed);
                });
            }

            let probe_map = pings.lock().unwrap();
            let st = tests.lock().unwrap();
            let rows: Vec<RowData> = servers
                .iter()
                .map(|(s, src)| {
                    let e = st.get(&s.tag).cloned().unwrap_or_default();
                    let hist = proxies["proxies"][&s.tag]["history"]
                        .as_array()
                        .and_then(|h| h.last())
                        .and_then(|h| h["delay"].as_i64())
                        .unwrap_or(-1);
                    let ping = if e.ping >= 0 {
                        e.ping
                    } else {
                        probe_map.get(&s.tag).copied().unwrap_or(hist)
                    };
                    let (tu, td) = totals.get(&s.tag).copied().unwrap_or((0, 0));
                    let (su, sd) = deltas.get(&s.tag).copied().unwrap_or((0, 0));
                    RowData {
                        tag: s.tag.clone(),
                        address: s.address.clone(),
                        name: s.name.clone(),
                        ping_ms: ping,
                        speed_bps: su + sd,
                        test_speed_bps: e.speed,
                        traffic_b: tu + td,
                        active: s.tag == active,
                        testing_ping: e.testing && e.kind == 1,
                        testing_speed: e.testing && e.kind == 2,
                        source: src.id(),
                    }
                })
                .collect();
            let pinned_tag = config::selection()
                .filter(|t| known.contains(&t.as_str()))
                .unwrap_or_default();
            let _ = tx.send(Snapshot { rows, auto_mode, pinned_tag, progress });
        }
    });
}

/// Place the popup centered on the bar: above it, or below when top-notch.
/// Size is fixed (PANEL_W x PANEL_H), independent of the server list.
pub fn place(main: &crate::MainWindow, panel: &crate::ServerWindow) {
    let scale = main.window().scale_factor();
    let pos = main.window().position();
    let bar_x = pos.x as f32 + main.get_dock_x() * scale;
    let bar_y = pos.y as f32 + main.get_dock_y() * scale;
    let bar_w = main.get_dock_width() * scale;
    let bar_h = main.get_dock_h() * scale;
    let pw = PANEL_W * scale;
    let ph = PANEL_H * scale;
    let mut x = bar_x + bar_w / 2.0 - pw / 2.0;
    let y = if main.get_dock_mode() == 2 {
        bar_y + bar_h + 8.0 * scale
    } else {
        bar_y - ph - 8.0 * scale
    };
    if let Some(r) = win::monitor_rects(win::HWND.load(Ordering::Relaxed)) {
        x = x.clamp(r.monitor.left as f32 + 4.0, r.monitor.right as f32 - pw - 4.0);
    }
    panel
        .window()
        .set_position(slint::PhysicalPosition::new(x as i32, y as i32));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tester::spawn_tester;
    use std::time::Instant;

    #[test]
    fn scan_results_persistence_and_reset() {
        config::set_servers(crate::parse::parse_list("hy2://pw@example.com:443#slow\nhy2://pw@example.org:443#fast\nhy2://pw@example.net:443#dead"));
        let original = config::servers();
        let state = new_tests();
        {
            let mut st = state.lock().unwrap();
            for (server, ping) in original.iter().zip([300, 50, -1]) {
                st.insert(server.tag.clone(), TestEntry { testing: true, kind: 1, ping, speed: 1234, at: 0 });
            }
            save_tests(&st);
        }
        let restored = new_tests();
        assert_eq!(config::servers().len(), 2);
        assert_eq!(config::servers()[0].tag, original[1].tag);
        assert!(restored.lock().unwrap().values().all(|e| !e.testing && e.kind == 0 && e.speed == 1234));
        let before = test_generation();
        reset_tests(&restored);
        assert_ne!(before, test_generation());
        assert!(new_tests().lock().unwrap().is_empty());
        std::fs::write(config::data_dir().join("test-results.json"), b"broken").unwrap();
        assert!(new_tests().lock().unwrap().is_empty());
    }

    /// Headless end-to-end bulk ping against the real cached list:
    /// cargo test live_bulk_ping -- --ignored
    /// Verifies speed, progress counting, live pruning and ping ordering.
    #[test]
    #[ignore]
    fn live_bulk_ping() {
        config::init();
        let initial = config::servers().len();
        assert!(initial > 1, "need a real server list in the cache");
        let tests = new_tests();
        let prog = new_progress();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        spawn_tester(rx, tests.clone(), prog.clone(), stop);
        tx.send(TestCmd::PingAll).unwrap();

        let start = Instant::now();
        let mut max_done = 0usize;
        let mut finished = false;
        while start.elapsed() < Duration::from_secs(90) {
            std::thread::sleep(Duration::from_millis(300));
            let done = prog.done.load(Ordering::Relaxed);
            assert!(done >= max_done, "progress went backwards");
            max_done = done;
            if prog.kind.load(Ordering::Relaxed) == 0 && done > 0 {
                finished = true;
                break;
            }
        }
        let elapsed = start.elapsed();
        assert!(finished, "bulk ping did not finish in 90s");
        assert_eq!(max_done, initial, "progress must count every server");
        assert!(elapsed < Duration::from_secs(60), "too slow: {elapsed:?}");

        // every surviving server was tested and the list is ping-ascending
        let st = tests.lock().unwrap();
        let servers = config::servers();
        let mut prev_ping = -1i64;
        for s in &servers {
            let p = st.get(&s.tag).map(|e| e.ping).unwrap_or(-1);
            assert!(p >= 0, "dead server {} survived pruning", s.tag);
            assert!(p >= prev_ping, "list not sorted by ping at {}", s.tag);
            prev_ping = p;
        }
        assert!(servers.len() <= initial);
        eprintln!(
            "bulk ping: {initial} servers in {elapsed:?}, {} alive, {} pruned",
            servers.len(),
            initial - servers.len()
        );
    }

    /// Cancellation: connecting mid-test must abort the remaining queue fast.
    /// cargo test live_cancel_ping -- --ignored
    #[test]
    #[ignore]
    fn live_cancel_ping() {
        config::init();
        let initial = config::servers().len();
        assert!(initial > 8);
        let tests = new_tests();
        let prog = new_progress();
        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        spawn_tester(rx, tests.clone(), prog.clone(), stop.clone());
        tx.send(TestCmd::PingAll).unwrap();
        std::thread::sleep(Duration::from_secs(3));
        assert!(prog.done.load(Ordering::Relaxed) > 0, "test never started");
        stop.store(true, Ordering::Relaxed); // what Connect does
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline && prog.kind.load(Ordering::Relaxed) != 0 {
            std::thread::sleep(Duration::from_millis(200));
        }
        assert_eq!(prog.kind.load(Ordering::Relaxed), 0, "tester did not abort");
        assert!(
            prog.done.load(Ordering::Relaxed) < initial,
            "expected a partial run, got full completion"
        );
        // untested servers must survive (no result recorded for them)
        assert!(config::servers().len() > 0);
    }
}
