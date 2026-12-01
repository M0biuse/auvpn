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
    let alive = config::list_of(crate::source::Source::Blacklist).len();
    println!(
        "scan: {} servers in {elapsed:?}, {alive} alive",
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
