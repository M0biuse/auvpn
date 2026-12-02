//! Tests of the tester module.
//! Kept in a separate file so the module itself stays inside the 500-line rule.
use super::*;

/// The scan of a real list: the two stages have to finish in a fraction
/// of the time a sequential probe of every server would take.
///
/// AUVPN_DATA_DIR=<copy of %LOCALAPPDATA%\AUVPN> cargo test live_scan_speed -- --ignored --nocapture
#[test]
#[ignore]
fn live_scan_speed() {
    config::init();
    let list = config::list_of(crate::source::Source::Blacklist);
    if list.len() < 10 {
        println!("no list in the data directory");
        return;
    }
    let state = crate::panel::new_tests();
    let prog = crate::panel::new_progress();
    let stop = Arc::new(AtomicBool::new(false));
    let start = Instant::now();
    ping_all(list.clone(), &state, &prog, &stop);
    let elapsed = start.elapsed();
    let st = state.lock().unwrap();
    let alive = st.values().filter(|e| e.ping >= 0).count();
    let dead = st.values().filter(|e| e.ping < 0).count();
    println!(
        "scan: {} servers in {elapsed:?}, {alive} alive, {dead} dead",
        list.len()
    );
    assert!(
        elapsed < Duration::from_secs(180),
        "the scan is too slow: {elapsed:?}"
    );
    assert!(prog.done.load(Ordering::Relaxed) > 0, "no result at all");
}

/// The old way: one probe at a time, the whole chunk in a row. It is the
/// measurement the two stages are compared with.
#[test]
#[ignore]
fn live_scan_sequential_baseline() {
    config::init();
    let list = config::list_of(crate::source::Source::Blacklist);
    if list.len() < 20 {
        println!("no list in the data directory");
        return;
    }
    let sample: Vec<crate::parse::ParsedServer> = list.iter().take(100).cloned().collect();
    let outbounds: Vec<serde_json::Value> =
        sample.iter().map(|s| s.outbound.clone()).collect();
    let (Ok(pp), Ok(ap)) = (free_port(), free_port()) else { return };
    let file = config::data_dir().join(format!("baseline-{ap}.json"));
    let cfg = config::build_probe_config_multi(&outbounds, pp, ap);
    std::fs::write(&file, serde_json::to_string(&cfg).unwrap()).unwrap();
    use std::os::windows::process::CommandExt;
    let mut child = std::process::Command::new(crate::core::CoreManager::exe_path())
        .arg("run")
        .arg("-c")
        .arg(&file)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(crate::win::CREATE_NO_WINDOW)
        .spawn()
        .unwrap();
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], ap));
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    let start = Instant::now();
    let mut dead = 0;
    for server in &sample {
        // the old request: the full timeout of the core
        let ping = crate::security::authorize(ureq::get(&format!(
            "http://127.0.0.1:{ap}/proxies/{}/delay?url=https://www.gstatic.com/generate_204&timeout=3000",
            server.tag
        )))
        .timeout(Duration::from_secs(4))
        .call()
        .ok()
        .and_then(|r| r.into_json::<serde_json::Value>().ok())
        .and_then(|v| v["delay"].as_i64())
        .unwrap_or(-1);
        if ping < 0 {
            dead += 1;
        }
    }
    let elapsed = start.elapsed();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&file);
    let per = elapsed.as_secs_f64() / sample.len() as f64;
    // the old scan ran eight chunks in parallel
    let old_total = per * list.len() as f64 / 8.0;
    println!(
        "sequential: {sample_len} servers in {elapsed:?} ({dead} dead); the old scan of {} servers took ~{:.0} s",
        list.len(),
        old_total,
        sample_len = sample.len()
    );
}

/// The scan of the white lists: they are the quick path, they have to
/// give living servers.
#[test]
#[ignore]
fn live_scan_whitelist() {
    config::init();
    let list = config::list_of(crate::source::Source::Whitelist);
    if list.is_empty() {
        println!("no white list in the data directory");
        return;
    }
    let state = crate::panel::new_tests();
    let prog = crate::panel::new_progress();
    let stop = Arc::new(AtomicBool::new(false));
    let start = Instant::now();
    ping_all(list.clone(), &state, &prog, &stop);
    let elapsed = start.elapsed();
    let st = state.lock().unwrap();
    let alive = st.values().filter(|e| e.ping >= 0).count();
    let wl_alive = st
        .iter()
        .filter(|(tag, e)| tag.starts_with("wl-") && e.ping >= 0)
        .count();
    println!(
        "white list: {} servers in {elapsed:?}, state alive={alive}, wl alive={wl_alive}",
        list.len()
    );
    for (tag, entry) in st.iter().filter(|(t, _)| t.starts_with("wl-")).take(5) {
        println!("  {tag}: {} ms", entry.ping);
    }
}

/// The errors of the probe core: what the servers answer.
#[test]
#[ignore]
fn live_probe_errors() {
    config::init();
    let list = config::list_of(crate::source::Source::Blacklist);
    if list.is_empty() {
        println!("no list in the data directory");
        return;
    }
    let sample: Vec<crate::parse::ParsedServer> = list
        .iter()
        .filter(|s| s.tag.starts_with("vless-"))
        .take(3)
        .cloned()
        .collect();
    if sample.is_empty() {
        println!("no vless server in the list");
        return;
    }
    let outbounds: Vec<serde_json::Value> =
        sample.iter().map(|s| s.outbound.clone()).collect();
    let (Ok(pp), Ok(ap)) = (free_port(), free_port()) else { return };
    let file = config::data_dir().join("probe-diag.json");
    let mut cfg = config::build_probe_config_multi(&outbounds, pp, ap);
    cfg["log"]["level"] = serde_json::json!("debug");
    std::fs::write(
        &file,
        serde_json::to_string(&cfg).unwrap(),
    )
    .unwrap();
    let log = config::data_dir().join("probe-diag.log");
    use std::os::windows::process::CommandExt;
    let stderr = std::fs::File::create(&log).unwrap();
    let mut child = std::process::Command::new(crate::core::CoreManager::exe_path())
        .arg("run")
        .arg("-c")
        .arg(&file)
        .stdout(std::process::Stdio::null())
        .stderr(stderr)
        .creation_flags(crate::win::CREATE_NO_WINDOW)
        .spawn()
        .unwrap();
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], ap));
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    for server in &sample {
        let url = format!(
            "http://127.0.0.1:{ap}/proxies/{}/delay?url=https://www.gstatic.com/generate_204&timeout=8000",
            server.tag
        );
        let answer = crate::security::authorize(ureq::get(&url))
            .timeout(Duration::from_secs(12))
            .call()
            .map(|r| r.into_string().unwrap_or_default())
            .unwrap_or_else(|e| format!("request failed: {e}"));
        println!("{} -> {answer}", server.tag);
        println!("   outbound: {}", server.outbound);
    }
    let _ = child.kill();
    let _ = child.wait();
    if let Ok(text) = std::fs::read_to_string(&log) {
        for line in text.lines().rev().take(15).collect::<Vec<_>>().into_iter().rev() {
            println!("log: {line}");
        }
    }
}

/// The bench core measures the servers of a chunk: the switch of the
/// selector and the download through the mixed inbound must work.
///
/// The test finds living servers itself, so it does not depend on the
/// results of an earlier scan.
#[test]
#[ignore]
fn live_speed_bench() {
    config::init();
    let list = config::list_of(crate::source::Source::Blacklist);
    if list.len() < 5 {
        println!("no list in the data directory");
        return;
    }
    let state = crate::panel::new_tests();
    let prog = crate::panel::new_progress();
    let stop = Arc::new(AtomicBool::new(false));
    // a sample spread over the whole list is enough to find a server that answers
    let step = (list.len() / 16).max(1);
    let sample: Vec<crate::parse::ParsedServer> = list.iter().step_by(step).take(16).cloned().collect();
    // the old results are dropped: the test measures the servers itself
    {
        let mut st = state.lock().unwrap();
        for server in &sample {
            if let Some(entry) = st.get_mut(&server.tag) {
                entry.at = 0;
            }
        }
    }
    ping_all(sample.clone(), &state, &prog, &stop);
    let st = state.lock().unwrap();
    let living: Vec<crate::parse::ParsedServer> = sample
        .iter()
        .filter(|s| st.get(&s.tag).map(|e| e.ping >= 0).unwrap_or(false))
        .cloned()
        .collect();
    for server in &sample {
        let ping = st.get(&server.tag).map(|e| e.ping).unwrap_or(-1);
        println!("  {}: {ping} ms", server.tag);
    }
    drop(st);
    // the bench core measures the whole sample: the core has to survive the
    // whole chunk, otherwise every server stays at zero
    crate::tester_speed::speed_all(sample.clone(), &state, &prog, &stop);
    let st = state.lock().unwrap();
    let mut measured = 0;
    for server in &sample {
        let entry = st.get(&server.tag).cloned().unwrap_or_default();
        println!("  {}: {} B/s", server.tag, entry.speed);
        assert!(!entry.testing, "the server stays in the measuring state");
        if entry.speed > 0 {
            measured += 1;
        }
    }
    drop(st);
    if living.is_empty() {
        println!("no living server in the sample: the bench ran without a target");
        return;
    }
    assert!(measured > 0, "the bench core did not measure a living server");
}

/// A fresh result is reused: the second scan measures nothing new.
#[test]
fn a_fresh_result_is_not_measured_again() {
    let server = crate::parse::parse_list("vless://u@example.com:443?security=tls");
    let state: Tests = Arc::new(Mutex::new(HashMap::new()));
    {
        let mut st = state.lock().unwrap();
        for s in &server {
            st.insert(
                s.tag.clone(),
                crate::panel::TestEntry {
                    testing: false,
                    kind: 1,
                    ping: 120,
                    speed: 0,
                    at: unix_now(),
                },
            );
        }
    }
    let (known, todo) = split_fresh(&server, &state);
    assert_eq!(known.len(), 1);
    assert!(todo.is_empty(), "a fresh result must not be measured again");
    // an old result is measured again
    let mut st = state.lock().unwrap();
    for entry in st.values_mut() {
        entry.at = unix_now() - 3600;
    }
    drop(st);
    let (known, todo) = split_fresh(&server, &state);
    assert!(known.is_empty());
    assert_eq!(todo.len(), 1);
}

/// A result taken from the cache keeps the time of its measurement: the cache
/// expires and the server is checked again instead of staying alive forever.
#[test]
fn a_cached_result_is_not_made_fresh_again() {
    let server = crate::parse::parse_list("vless://u@example.com:443?security=tls");
    let state: Tests = Arc::new(Mutex::new(HashMap::new()));
    let old = unix_now() - 60;
    {
        let mut st = state.lock().unwrap();
        for s in &server {
            st.insert(
                s.tag.clone(),
                crate::panel::TestEntry {
                    testing: false,
                    kind: 1,
                    ping: 120,
                    speed: 0,
                    at: old,
                },
            );
        }
    }
    let (known, todo) = split_fresh(&server, &state);
    assert_eq!(known.len(), 1);
    assert!(todo.is_empty());
    let results = Arc::new(Mutex::new(known));
    apply(&state, &results, crate::panel::test_generation(), false);
    let st = state.lock().unwrap();
    let entry = st.get(&server[0].tag).expect("the entry is there");
    assert_eq!(
        entry.at, old,
        "the cached result must keep the time of its measurement"
    );
    assert_eq!(entry.ping, 120, "the cached result must stay in the row");
}
