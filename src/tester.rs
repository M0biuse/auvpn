//! Manual server tests: bulk ping (8 workers, one shared probe core per chunk,
//! live sort/prune + progress) and per-server speed tests (3 MB download through
//! a detached probe core). Extracted from panel.rs (<= 500 lines rule).

use crate::config;
use crate::panel::{Progress, TestCmd, Tests};
use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Manual tests. Bulk ping runs 8 workers, each holding ONE probe core with
/// its whole chunk of outbounds (Clash delay API tests them by tag) — no
/// per-server sing-box respawn. Results sort/prune the list live and feed the
/// progress counter. Speed tests download through per-server probe cores.
/// `stop` aborts the remaining queue (set when the user connects/updates).
pub fn spawn_tester(
    rx: std::sync::mpsc::Receiver<TestCmd>,
    state: Tests,
    prog: Arc<Progress>,
    stop: Arc<AtomicBool>,
) {
    std::thread::spawn(move || {
        while let Ok(cmd) = rx.recv() {
            stop.store(false, Ordering::Relaxed);
            if matches!(&cmd, TestCmd::PingAll) { config::init(); }
            let all: Vec<String> = config::servers().iter().map(|s| s.tag.clone()).collect();
            let (tags, do_ping) = match cmd {
                TestCmd::PingAll => (all, true),
                TestCmd::SpeedAll => (all, false),
                TestCmd::PingOne(t) => (vec![t], true),
                TestCmd::SpeedOne(t) => (vec![t], false),
            };
            if do_ping { crate::panel::reset_tests(&state); }
            let generation = crate::panel::test_generation();
            prog.kind.store(if do_ping { 1 } else { 2 }, Ordering::Relaxed);
            prog.done.store(0, Ordering::Relaxed);
            prog.total.store(tags.len(), Ordering::Relaxed);

            if do_ping {
                let results: Arc<Mutex<HashMap<String, i64>>> = Arc::new(Mutex::new(HashMap::new()));
                let workers = if tags.len() > 1 { 8 } else { 1 };
                let chunk_size = (tags.len() + workers - 1) / workers;
                let queue = Arc::new(Mutex::new(VecDeque::from(tags)));
                std::thread::scope(|sc| {
                    for _ in 0..workers {
                        let q = queue.clone();
                        let st = state.clone();
                        let res = results.clone();
                        let prog = prog.clone();
                        let stop = stop.clone();
                        sc.spawn(move || loop {
                            let chunk: Vec<String> = {
                                let mut qq = q.lock().unwrap();
                                if qq.is_empty() {
                                    break;
                                }
                                let n = chunk_size.min(qq.len());
                                qq.drain(..n).collect()
                            };
                            ping_chunk(&st, &chunk, &res, &prog, &stop, generation);
                            if stop.load(Ordering::Relaxed) {
                                break;
                            }
                        });
                    }
                });
                let st = state.lock().unwrap();
                if generation == crate::panel::test_generation() {
                    config::reorder_by_ping(&results.lock().unwrap());
                    crate::panel::save_tests(&st);
                }
            } else {
                let workers = if tags.len() > 1 { 4 } else { 1 };
                let queue = Arc::new(Mutex::new(VecDeque::from(tags)));
                std::thread::scope(|sc| {
                    for _ in 0..workers {
                        let q = queue.clone();
                        let st = state.clone();
                        let prog = prog.clone();
                        let stop = stop.clone();
                        sc.spawn(move || loop {
                            let tag = {
                                let mut qq = q.lock().unwrap();
                                qq.pop_front()
                            };
                            let Some(tag) = tag else { break };
                            if stop.load(Ordering::Relaxed) {
                                break;
                            }
                            run_one(&st, tag, &prog, generation);
                        });
                    }
                });
            }
            prog.kind.store(0, Ordering::Relaxed);
        }
    });
}

/// Ping a chunk of servers through one shared probe core. Each result is
/// applied immediately: row updated, list re-sorted, dead server pruned,
/// progress incremented. Cancellation leaves untested servers untouched.
fn ping_chunk(
    state: &Tests,
    tags: &[String],
    results: &Arc<Mutex<HashMap<String, i64>>>,
    prog: &Arc<Progress>,
    stop: &Arc<AtomicBool>,
    generation: usize,
) {
    let servers = config::servers();
    let obs: Vec<serde_json::Value> = tags
        .iter()
        .filter_map(|t| servers.iter().find(|s| &s.tag == t).map(|s| s.outbound.clone()))
        .collect();
    {
        let mut st = state.lock().unwrap();
        if generation != crate::panel::test_generation() { return; }
        for t in tags {
            let e = st.entry(t.clone()).or_default();
            e.testing = true;
            e.kind = 1;
        }
    }

    let mut child: Option<std::process::Child> = None;
    let mut path: Option<std::path::PathBuf> = None;
    let mut api_up = false;
    let mut api_port = 0u16;
    if !obs.is_empty() {
        if let (Ok(pp), Ok(ap)) = (free_port(), free_port()) {
            api_port = ap;
            let p = config::data_dir().join(format!("probe-{ap}.json"));
            let cfg = config::build_probe_config_multi(&obs, pp, ap);
            let spawned = std::fs::write(&p, serde_json::to_string(&cfg).unwrap_or_default())
                .ok()
                .and_then(|_| {
                    use std::os::windows::process::CommandExt;
                    std::process::Command::new(crate::core::CoreManager::exe_path())
                        .arg("run")
                        .arg("-c")
                        .arg(&p)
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
                path = Some(p);
            }
        }
    }

    for t in tags {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let ping = if api_up {
            crate::security::authorize(ureq::get(&format!(
                "http://127.0.0.1:{api_port}/proxies/{t}/delay?url=https://www.gstatic.com/generate_204&timeout=3000"
            )))
            .timeout(Duration::from_secs(4))
            .call()
            .ok()
            .and_then(|r| r.into_json::<serde_json::Value>().ok())
            .and_then(|v| v["delay"].as_i64())
            .unwrap_or(-1)
        } else {
            -1
        };
        {
            let mut st = state.lock().unwrap();
            if generation != crate::panel::test_generation() { break; }
            let e = st.entry(t.clone()).or_default();
            e.testing = false;
            e.ping = ping;
            let mut res = results.lock().unwrap();
            res.insert(t.clone(), ping);
            config::reorder_by_ping(&res);
            crate::panel::save_tests(&st);
        }
        prog.done.fetch_add(1, Ordering::Relaxed);
    }

    if let Some(mut c) = child {
        let _ = c.kill();
        let _ = c.wait();
    }
    if let Some(p) = path {
        let _ = std::fs::remove_file(&p);
    }
    // clear leftover testing flags (cancelled tail of the chunk)
    let mut st = state.lock().unwrap();
    if generation != crate::panel::test_generation() { return; }
    for t in tags {
        st.entry(t.clone()).or_default().testing = false;
    }
}

/// Speed test of one server through its own probe core (3 MB download).
fn run_one(state: &Tests, tag: String, prog: &Arc<Progress>, generation: usize) {
    {
        let mut st = state.lock().unwrap();
        if generation != crate::panel::test_generation() { return; }
        let e = st.entry(tag.clone()).or_default();
        e.testing = true;
        e.kind = 2;
    }
    let result = probe(&tag);
    let mut st = state.lock().unwrap();
    if generation != crate::panel::test_generation() { return; }
    let e = st.entry(tag).or_default();
    e.testing = false;
    e.speed = result.unwrap_or(0);
    crate::panel::save_tests(&st);
    prog.done.fetch_add(1, Ordering::Relaxed);
}

fn free_port() -> anyhow::Result<u16> {
    let l = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(l.local_addr()?.port())
}

fn probe(tag: &str) -> anyhow::Result<u64> {
    let ob = config::servers()
        .into_iter()
        .find(|s| s.tag == tag)
        .map(|s| s.outbound)
        .ok_or_else(|| anyhow::anyhow!("unknown server tag"))?;
    let proxy_port = free_port()?;
    let api_port = free_port()?;
    let path = config::data_dir().join(format!("probe-{proxy_port}.json"));
    std::fs::write(&path, serde_json::to_string(&config::build_probe_config(&ob, proxy_port, api_port))?)?;
    use std::os::windows::process::CommandExt;
    let mut child = std::process::Command::new(crate::core::CoreManager::exe_path())
        .arg("run")
        .arg("-c")
        .arg(&path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(crate::win::CREATE_NO_WINDOW)
        .spawn()?;
    crate::win::kill_on_close(child.id());

    let result = (|| {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], proxy_port));
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
                break;
            }
            if Instant::now() > deadline {
                anyhow::bail!("probe core did not start");
            }
            if matches!(child.try_wait(), Ok(Some(_))) {
                anyhow::bail!("probe core exited early");
            }
            std::thread::sleep(Duration::from_millis(150));
        }

        let mut speed = 0u64;
        let agent = ureq::AgentBuilder::new()
            .proxy(ureq::Proxy::new(format!("http://127.0.0.1:{proxy_port}"))?)
            .timeout(Duration::from_secs(15))
            .build();
        let t = Instant::now();
        if let Ok(resp) = agent.get("https://speed.cloudflare.com/__down?bytes=3000000").call() {
            let mut reader = resp.into_reader();
            let mut buf = [0u8; 64 * 1024];
            let mut total = 0u64;
            loop {
                if t.elapsed() > Duration::from_secs(8) {
                    break;
                }
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => total += n as u64,
                    Err(_) => break,
                }
            }
            let secs = t.elapsed().as_secs_f64();
            if total > 0 && secs > 0.2 {
                speed = (total as f64 / secs) as u64;
            }
        }
        Ok(speed)
    })();

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&path);
    result
}
