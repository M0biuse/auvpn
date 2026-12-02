//! Manual server tests: the bulk ping (reachability stage + parallel protocol
//! probes through shared probe cores, live sort/prune + progress) and the
//! per-server tests. Extracted from panel.rs (<= 500 lines rule).
//!
//! The bulk ping checks the list of the tab that is open: the black list
//! holds thousands of entries, the white lists a few hundred. Both are
//! scanned the same way — the stage one drops the servers whose endpoint does
//! not answer, the stage two probes the survivors.

use crate::config;
use crate::panel::{Progress, TestCmd, Tests};
use crate::scan;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a measured result stays valid: a server that answered a minute
/// ago is still alive, so the next scan starts with what is already known.
const FRESH_SECONDS: u64 = 300;
/// How many probe requests one core answers at the same time.
const PARALLEL_PROBES: usize = 8;
/// How many probe cores run at the same time.
const CORES: usize = 8;
/// How many results are collected before the list is sorted and saved again.
const RESORT_EVERY: usize = 16;
/// Timeout of one probe request (the core has its own deadline as well).
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// After this time the core gives the server up.
const PROBE_DEADLINE_MS: u32 = 2000;

/// Unix time in seconds.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A result of a scan: the ping of the server and the moment it was
/// measured. A result taken from the cache keeps the time of the old
/// measurement, so the cache expires and the server is checked again.
type Results = HashMap<String, (i64, u64)>;

/// Manual tests. The bulk ping runs the reachability stage and then the
/// protocol probes, the speed tests download through a bench core. `stop`
/// aborts the remaining queue (set when the user connects or updates).
pub fn spawn_tester(
    rx: std::sync::mpsc::Receiver<TestCmd>,
    state: Tests,
    prog: Arc<Progress>,
    stop: Arc<AtomicBool>,
) {
    std::thread::spawn(move || {
        while let Ok(cmd) = rx.recv() {
            stop.store(false, Ordering::Relaxed);
            match cmd {
                TestCmd::PingAll => {
                    // the list that is open in the window is the one that is
                    // checked: the black list holds thousands of entries, the
                    // white lists a few hundred
                    config::init();
                    let list = config::list_of(config::source());
                    ping_all(list, &state, &prog, &stop);
                }
                TestCmd::SpeedAll => {
                    let list = config::list_of(config::source());
                    crate::tester_speed::speed_all(list, &state, &prog, &stop);
                }
                TestCmd::PingOne(tag) => {
                    let list = config::servers()
                        .into_iter()
                        .filter(|s| s.tag == tag)
                        .collect();
                    ping_all(list, &state, &prog, &stop);
                }
                TestCmd::SpeedOne(tag) => {
                    crate::tester_speed::speed_one(tag, &state, &prog);
                }
                TestCmd::PingList(source) => {
                    let list = config::list_of(source);
                    ping_all(list, &state, &prog, &stop);
                }
            }
        }
    });
}

/// The bulk ping of one list.
fn ping_all(
    list: Vec<crate::parse::ParsedServer>,
    state: &Tests,
    prog: &Arc<Progress>,
    stop: &Arc<AtomicBool>,
) {
    let generation = crate::panel::test_generation();
    prog.kind.store(1, Ordering::Relaxed);
    prog.done.store(0, Ordering::Relaxed);
    prog.total.store(list.len(), Ordering::Relaxed);
    if list.is_empty() {
        prog.kind.store(0, Ordering::Relaxed);
        return;
    }

    // The fresh results are reused: the scan starts with what is already
    // known and measures the rest.
    let (known, todo) = split_fresh(&list, state);
    let fresh = known.len();
    let results = Arc::new(Mutex::new(known));
    prog.done.fetch_add(fresh, Ordering::Relaxed);

    // Stage one: an endpoint that does not answer takes its servers with it.
    let eps = scan::endpoints(&todo);
    let verdicts = scan::probe_endpoints(&eps, scan::TCP_TIMEOUT, scan::ENDPOINT_WORKERS, stop);
    let dead: HashSet<String> = scan::dead_tags(&eps, &verdicts).into_iter().collect();
    if !dead.is_empty() {
        let mut map = results.lock().unwrap();
        let now = unix_now();
        for tag in &dead {
            map.insert(tag.clone(), (-1, now));
        }
        drop(map);
        apply(state, &results, generation, true);
        prog.done.fetch_add(dead.len(), Ordering::Relaxed);
    }

    // Stage two: the protocol probe of the survivors.
    let alive: Vec<crate::parse::ParsedServer> = todo
        .into_iter()
        .filter(|s| !dead.contains(&s.tag))
        .collect();
    probe_all(alive, state, prog, stop, generation, &results);

    // The final order of the list.
    apply(state, &results, generation, true);
    prog.kind.store(0, Ordering::Relaxed);
}

/// Split the list into the servers with a fresh result and the ones that
/// have to be measured again.
fn split_fresh(
    list: &[crate::parse::ParsedServer],
    state: &Tests,
) -> (Results, Vec<crate::parse::ParsedServer>) {
    let now = unix_now();
    let st = state.lock().unwrap();
    let mut known = Results::new();
    let mut todo = Vec::new();
    for server in list {
        let entry = st.get(&server.tag);
        let fresh = entry.is_some_and(|e| e.at > 0 && now.saturating_sub(e.at) < FRESH_SECONDS);
        if let (Some(entry), true) = (entry, fresh) {
            // the old measurement keeps its own time: the result stays valid
            // for exactly as long as it was meant to
            known.insert(server.tag.clone(), (entry.ping, entry.at));
        } else {
            todo.push(server.clone());
        }
    }
    (known, todo)
}

/// Apply the results: the rows are updated at once, the list is sorted and
/// saved from time to time. Sorting a list of thousands of servers after
/// every single result would cost more than the probes themselves.
fn apply(
    state: &Tests,
    results: &Arc<Mutex<Results>>,
    generation: usize,
    resort: bool,
) {
    let snapshot: Results = results.lock().unwrap().clone();
    let mut st = state.lock().unwrap();
    if generation != crate::panel::test_generation() {
        return;
    }
    for (tag, (ping, at)) in &snapshot {
        let entry = st.entry(tag.clone()).or_default();
        entry.testing = false;
        entry.ping = *ping;
        entry.at = *at;
    }
    if resort {
        let pings: HashMap<String, i64> =
            snapshot.iter().map(|(tag, (ping, _))| (tag.clone(), *ping)).collect();
        crate::config::reorder_by_ping(&pings);
        crate::panel::save_tests(&st);
    }
}

/// Run the protocol probes over the survivors: a few cores, each with a chunk
/// of the list, each answering several requests at the same time.
fn probe_all(
    list: Vec<crate::parse::ParsedServer>,
    state: &Tests,
    prog: &Arc<Progress>,
    stop: &Arc<AtomicBool>,
    generation: usize,
    results: &Arc<Mutex<Results>>,
) {
    if list.is_empty() {
        return;
    }
    let cores = CORES.min(list.len());
    let chunk_size = list.len().div_ceil(cores);
    let queue = Arc::new(Mutex::new(VecDeque::from(list)));
    std::thread::scope(|scope| {
        for _ in 0..cores {
            let queue = queue.clone();
            let state = state.clone();
            let prog = prog.clone();
            let stop = stop.clone();
            let results = results.clone();
            scope.spawn(move || loop {
                let chunk: Vec<crate::parse::ParsedServer> = {
                    let mut q = queue.lock().unwrap();
                    (0..chunk_size).filter_map(|_| q.pop_front()).collect()
                };
                if chunk.is_empty() {
                    break;
                }
                probe_chunk(&chunk, &state, &prog, &stop, generation, &results);
                if stop.load(Ordering::Relaxed) {
                    break;
                }
            });
        }
    });
}

/// Probe one chunk through a single probe core. The core holds the whole
/// chunk as outbounds and the Clash delay API measures them by tag: no
/// sing-box respawn per server.
fn probe_chunk(
    chunk: &[crate::parse::ParsedServer],
    state: &Tests,
    prog: &Arc<Progress>,
    stop: &Arc<AtomicBool>,
    generation: usize,
    results: &Arc<Mutex<Results>>,
) {
    let outbounds: Vec<serde_json::Value> =
        chunk.iter().map(|s| s.outbound.clone()).collect();
    {
        let mut st = state.lock().unwrap();
        if generation != crate::panel::test_generation() {
            return;
        }
        for server in chunk {
            let entry = st.entry(server.tag.clone()).or_default();
            entry.testing = true;
            entry.kind = 1;
        }
    }

    let mut child: Option<std::process::Child> = None;
    let mut path: Option<std::path::PathBuf> = None;
    if let (Ok(pp), Ok(ap)) = (free_port(), free_port()) {
        let file = config::data_dir().join(format!("probe-{ap}.json"));
        let cfg = config::build_probe_config_multi(&outbounds, pp, ap);
        let spawned = std::fs::write(&file, serde_json::to_string(&cfg).unwrap_or_default())
            .ok()
            .and_then(|_| {
                use std::os::windows::process::CommandExt;
                std::process::Command::new(crate::core::CoreManager::exe_path())
                    .arg("run")
                    .arg("-c")
                    .arg(&file)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .creation_flags(crate::win::CREATE_NO_WINDOW)
                    .spawn()
                    .ok()
            });
        if let Some(mut c) = spawned {
            crate::win::kill_on_close(c.id());
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], ap));
            let deadline = Instant::now() + Duration::from_secs(6);
            let mut api_up = false;
            while Instant::now() < deadline {
                if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
                    api_up = true;
                    break;
                }
                if matches!(c.try_wait(), Ok(Some(_))) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            child = Some(c);
            path = Some(file);
            if api_up {
                probe_parallel(chunk, ap, state, prog, stop, generation, results);
            } else {
                // the core did not come up: the servers of the chunk stay
                // without a result, the old one is not shown as fresh
                let mut map = results.lock().unwrap();
                let now = unix_now();
                for server in chunk {
                    map.insert(server.tag.clone(), (-1, now));
                }
            }
        }
    }

    if let Some(mut c) = child {
        let _ = c.kill();
        let _ = c.wait();
    }
    if let Some(p) = path {
        let _ = std::fs::remove_file(&p);
    }
    // clear the leftover testing flags (a cancelled tail of the chunk)
    let mut st = state.lock().unwrap();
    if generation != crate::panel::test_generation() {
        return;
    }
    for server in chunk {
        st.entry(server.tag.clone()).or_default().testing = false;
    }
}

/// The requests of one chunk run in parallel: the core answers them one by
/// one, the wall clock is the slowest server instead of the sum of all.
fn probe_parallel(
    chunk: &[crate::parse::ParsedServer],
    api_port: u16,
    state: &Tests,
    prog: &Arc<Progress>,
    stop: &Arc<AtomicBool>,
    generation: usize,
    results: &Arc<Mutex<Results>>,
) {
    let pending = Arc::new(Mutex::new(VecDeque::from(
        chunk.iter().map(|s| s.tag.clone()).collect::<Vec<String>>(),
    )));
    let applied = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..PARALLEL_PROBES {
            let pending = pending.clone();
            let state = state.clone();
            let prog = prog.clone();
            let stop = stop.clone();
            let results = results.clone();
            let applied = &applied;
            scope.spawn(move || loop {
                let tag = {
                    let mut q = pending.lock().unwrap();
                    q.pop_front()
                };
                let Some(tag) = tag else { break };
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let ping = delay(api_port, &tag);
                results.lock().unwrap().insert(tag.clone(), (ping, unix_now()));
                {
                    let mut st = state.lock().unwrap();
                    if generation != crate::panel::test_generation() {
                        return;
                    }
                    let entry = st.entry(tag.clone()).or_default();
                    entry.testing = false;
                    entry.ping = ping;
                    entry.at = unix_now();
                }
                prog.done.fetch_add(1, Ordering::Relaxed);
                if applied.fetch_add(1, Ordering::Relaxed) % RESORT_EVERY == 0 {
                    apply(&state, &results, generation, true);
                }
            });
        }
    });
}

/// Ask the core how long the server takes to answer.
fn delay(api_port: u16, tag: &str) -> i64 {
    crate::security::authorize(ureq::get(&format!(
        "http://127.0.0.1:{api_port}/proxies/{tag}/delay?url=https://www.gstatic.com/generate_204&timeout={PROBE_DEADLINE_MS}"
    )))
    .timeout(PROBE_TIMEOUT)
    .call()
    .ok()
    .and_then(|r| r.into_json::<serde_json::Value>().ok())
    .and_then(|v| v["delay"].as_i64())
    .unwrap_or(-1)
}

/// A free TCP port on the loopback.
pub fn free_port() -> anyhow::Result<u16> {
    let l = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(l.local_addr()?.port())
}

#[cfg(test)]
#[path = "tester_tests.rs"]
mod tests;
