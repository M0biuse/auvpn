//! Speed tests: the download runs through a bench core that holds the whole
//! chunk of the list behind a selector. The core is switched through the
//! Clash API, so a list of thousands of servers is measured with a few
//! sing-box processes instead of one process per server.

use crate::config;
use crate::panel::{Progress, Tests};
use crate::parse::ParsedServer;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How many bench cores measure at the same time.
const BENCHES: usize = 4;
/// Size of one measurement.
const BYTES: u32 = 3_000_000;
/// How long one measurement may take.
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(8);
/// Timeout of the whole measurement request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Measure every server of the list.
pub fn speed_all(
    list: Vec<ParsedServer>,
    state: &Tests,
    prog: &Arc<Progress>,
    stop: &Arc<AtomicBool>,
) {
    let generation = crate::panel::test_generation();
    prog.kind.store(2, Ordering::Relaxed);
    prog.done.store(0, Ordering::Relaxed);
    prog.total.store(list.len(), Ordering::Relaxed);
    if list.is_empty() {
        prog.kind.store(0, Ordering::Relaxed);
        return;
    }
    let benches = BENCHES.min(list.len());
    let chunk_size = list.len().div_ceil(benches);
    let queue = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from(list)));
    std::thread::scope(|scope| {
        for _ in 0..benches {
            let queue = queue.clone();
            let state = state.clone();
            let prog = prog.clone();
            let stop = stop.clone();
            scope.spawn(move || loop {
                let chunk: Vec<ParsedServer> = {
                    let mut q = queue.lock().unwrap();
                    (0..chunk_size).filter_map(|_| q.pop_front()).collect()
                };
                if chunk.is_empty() {
                    break;
                }
                bench_chunk(&chunk, &state, &prog, &stop, generation);
                if stop.load(Ordering::Relaxed) {
                    break;
                }
            });
        }
    });
    prog.kind.store(0, Ordering::Relaxed);
}

/// Measure one chunk of the list through a single bench core.
fn bench_chunk(
    chunk: &[ParsedServer],
    state: &Tests,
    prog: &Arc<Progress>,
    stop: &Arc<AtomicBool>,
    generation: usize,
) {
    let outbounds: Vec<serde_json::Value> = chunk.iter().map(|s| s.outbound.clone()).collect();
    let Ok(proxy_port) = crate::tester::free_port() else { return };
    let Ok(api_port) = crate::tester::free_port() else { return };
    let file = config::data_dir().join(format!("bench-{api_port}.json"));
    let cfg = config::build_probe_config_bench(&outbounds, proxy_port, api_port);
    let Ok(text) = serde_json::to_string(&cfg) else { return };
    if std::fs::write(&file, text).is_err() {
        return;
    }
    use std::os::windows::process::CommandExt;
    let Ok(mut child) = std::process::Command::new(crate::core::CoreManager::exe_path())
        .arg("run")
        .arg("-c")
        .arg(&file)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(crate::win::CREATE_NO_WINDOW)
        .spawn()
    else {
        let _ = std::fs::remove_file(&file);
        return;
    };
    crate::win::kill_on_close(child.id());
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], proxy_port));
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut api_up = false;
    while Instant::now() < deadline {
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            api_up = true;
            break;
        }
        if matches!(child.try_wait(), Ok(Some(_))) {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    if !api_up {
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&file);
        return;
    }

    for server in chunk {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        {
            let mut st = state.lock().unwrap();
            if generation != crate::panel::test_generation() {
                break;
            }
            let entry = st.entry(server.tag.clone()).or_default();
            entry.testing = true;
            entry.kind = 2;
        }
        // The bench switches the selector: the traffic of the mixed inbound
        // goes through the server that is measured now.
        let switched = select(api_port, &server.tag);
        let speed = if switched { measure(proxy_port) } else { 0 };
        {
            let mut st = state.lock().unwrap();
            if generation != crate::panel::test_generation() {
                break;
            }
            let entry = st.entry(server.tag.clone()).or_default();
            entry.testing = false;
            entry.speed = speed;
        }
        crate::panel::save_tests(&state.lock().unwrap());
        prog.done.fetch_add(1, Ordering::Relaxed);
    }
    // The core lives as long as the measurements: it holds the servers of the
    // chunk and switches between them.
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&file);
}

/// Switch the bench to one server of the list.
fn select(api_port: u16, tag: &str) -> bool {
    let request = crate::security::authorize(ureq::put(&format!(
        "http://127.0.0.1:{api_port}/proxies/bench"
    )))
    .set("Content-Type", "application/json");
    request
        .send_json(&serde_json::json!({ "name": tag }))
        .is_ok()
}

/// Download the test file through the bench and return the speed in bytes
/// per second.
fn measure(proxy_port: u16) -> u64 {
    let Ok(proxy) = ureq::Proxy::new(format!("http://127.0.0.1:{proxy_port}")) else {
        return 0;
    };
    let agent = ureq::AgentBuilder::new()
        .proxy(proxy)
        .timeout(REQUEST_TIMEOUT)
        .build();
    let start = Instant::now();
    let mut total = 0u64;
    if let Ok(resp) = agent
        .get(&format!("https://speed.cloudflare.com/__down?bytes={BYTES}"))
        .call()
    {
        let mut reader = resp.into_reader();
        let mut buf = [0u8; 64 * 1024];
        loop {
            if start.elapsed() > DOWNLOAD_LIMIT {
                break;
            }
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => total += n as u64,
                Err(_) => break,
            }
        }
    }
    let secs = start.elapsed().as_secs_f64();
    if total > 0 && secs > 0.2 {
        (total as f64 / secs) as u64
    } else {
        0
    }
}

/// Measure one server through its own probe core (the row button).
pub fn speed_one(tag: String, state: &Tests, prog: &Arc<Progress>) {
    let generation = crate::panel::test_generation();
    prog.kind.store(2, Ordering::Relaxed);
    prog.done.store(0, Ordering::Relaxed);
    prog.total.store(1, Ordering::Relaxed);
    {
        let mut st = state.lock().unwrap();
        let entry = st.entry(tag.clone()).or_default();
        entry.testing = true;
        entry.kind = 2;
    }
    let speed = probe_one(&tag);
    {
        let mut st = state.lock().unwrap();
        if generation == crate::panel::test_generation() {
            let entry = st.entry(tag).or_default();
            entry.testing = false;
            entry.speed = speed;
        }
    }
    crate::panel::save_tests(&state.lock().unwrap());
    prog.done.fetch_add(1, Ordering::Relaxed);
    prog.kind.store(0, Ordering::Relaxed);
}

/// Speed of one server through its own probe core.
fn probe_one(tag: &str) -> u64 {
    let Some(server) = config::servers().into_iter().find(|s| s.tag == tag) else {
        return 0;
    };
    let Ok(proxy_port) = crate::tester::free_port() else { return 0 };
    let Ok(api_port) = crate::tester::free_port() else { return 0 };
    let file = config::data_dir().join(format!("probe-{proxy_port}.json"));
    let cfg = config::build_probe_config(&server.outbound, proxy_port, api_port);
    let Ok(text) = serde_json::to_string(&cfg) else { return 0 };
    if std::fs::write(&file, text).is_err() {
        return 0;
    }
    use std::os::windows::process::CommandExt;
    let Ok(mut child) = std::process::Command::new(crate::core::CoreManager::exe_path())
        .arg("run")
        .arg("-c")
        .arg(&file)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(crate::win::CREATE_NO_WINDOW)
        .spawn()
    else {
        let _ = std::fs::remove_file(&file);
        return 0;
    };
    crate::win::kill_on_close(child.id());
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], proxy_port));
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut up = false;
    while Instant::now() < deadline {
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            up = true;
            break;
        }
        if matches!(child.try_wait(), Ok(Some(_))) {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    let speed = if up { measure(proxy_port) } else { 0 };
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&file);
    speed
}
