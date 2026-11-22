//! Bounded startup-only delay assessment. Never writes manual measurements or settings.
use crate::{config, panel};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone, Default)]
pub struct State {
    pub cancelled: bool,
    pub running: bool,
    pub done: usize,
    pub total: usize,
    pub text: String,
    pub winner: Option<String>,
}
fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(State::default()))
}
pub fn snapshot() -> State { state().lock().unwrap().clone() }
/// Called synchronously at user intent, before commands enter a worker queue.
pub fn cancel() {
    let mut s = state().lock().unwrap();
    s.cancelled = true;
    if s.running { s.text = "Стартовая оценка отменяется; очистка probe".into(); }
}
pub fn invalidate() {
    let mut s = state().lock().unwrap();
    s.cancelled = true;
    s.winner = None;
    s.text = if s.running { "Стартовая оценка отменяется; очистка probe" } else { "Стартовая рекомендация сброшена действием пользователя" }.into();
}
pub fn seed() -> Option<String> { snapshot().winner }
fn candidates(all: &[crate::parse::ParsedServer], past: &std::collections::HashMap<String, panel::TestEntry>) -> Vec<crate::parse::ParsedServer> {
    let mut ranked: Vec<_> = all.iter().filter(|s| past.get(&s.tag).is_some_and(|p| p.ping >= 0)).cloned().collect();
    ranked.sort_by_key(|s| past[&s.tag].ping);
    ranked.truncate(4);
    for s in all {
        if ranked.len() == 6 { break; }
        if !ranked.iter().any(|r| r.tag == s.tag) { ranked.push(s.clone()); }
    }
    ranked
}
fn summary(samples: &[i64]) -> (Option<i64>, usize) {
    let mut good: Vec<_> = samples.iter().copied().filter(|p| *p >= 0).collect();
    good.sort_unstable();
    let errors = samples.len() - good.len();
    // Require a majority of successful samples; one lucky response is not enough.
    (if good.len() >= 2 { Some(good[good.len()/2]) } else { None }, errors)
}
struct Probe {
    child: Option<std::process::Child>,
    job: Option<crate::core_job::Job>,
    path: std::path::PathBuf,
    port: u16,
}
impl Drop for Probe {
    fn drop(&mut self) {
        if let Some(c) = self.child.as_mut() { let _ = c.kill(); let _ = c.wait(); }
        self.job.take();
        let _ = std::fs::remove_file(&self.path);
    }
}
impl Probe {
    fn start(obs: &[serde_json::Value]) -> anyhow::Result<Self> {
        use std::os::windows::process::CommandExt;
        let proxy = std::net::TcpListener::bind("127.0.0.1:0")?;
        let api = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = api.local_addr()?.port();
        let cfg = config::build_probe_config_multi(obs, proxy.local_addr()?.port(), port);
        let mut p = Self { child: None, job: None, path: config::data_dir().join(format!("startup-probe-{}-{port}.json", std::process::id())), port };
        std::fs::write(&p.path, serde_json::to_vec(&cfg)?)?;
        drop(proxy); drop(api);
        p.child = Some(std::process::Command::new(crate::core::CoreManager::exe_path())
            .args(["run", "-c"]).arg(&p.path).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
            .creation_flags(crate::win::CREATE_NO_WINDOW).spawn()?);
        p.job = Some(crate::core_job::Job::assign(p.child.as_ref().unwrap())?);
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline && !snapshot().cancelled {
            if matches!(p.child.as_mut().unwrap().try_wait(), Ok(Some(_))) { anyhow::bail!("probe exited"); }
            let url = format!("http://127.0.0.1:{port}/version");
            if crate::security::authorize(ureq::get(&url)).timeout(Duration::from_millis(200)).call().is_ok() { return Ok(p); }
            std::thread::sleep(Duration::from_millis(100));
        }
        anyhow::bail!("probe API unavailable or cancelled")
    }
    fn delay(&self, tag: &str) -> i64 {
        let tag: String = url::form_urlencoded::byte_serialize(tag.as_bytes()).collect();
        crate::security::authorize(ureq::get(&format!("http://127.0.0.1:{}/proxies/{tag}/delay?url=https://www.gstatic.com/generate_204&timeout=2000", self.port)))
            .timeout(Duration::from_secs(3)).call().ok().and_then(|r| r.into_json::<serde_json::Value>().ok())
            .and_then(|v| v["delay"].as_i64()).unwrap_or(-1)
    }
}
fn assess(tags: &[String], mut delay: impl FnMut(&str) -> i64, shared: &Mutex<State>) -> Option<(String, i64, usize)> {
    let mut best = None;
    for tag in tags {
        let mut samples = Vec::new();
        for _ in 0..3 {
            if shared.lock().unwrap().cancelled { return None; }
            let value = delay(tag);
            let mut s = shared.lock().unwrap();
            if s.cancelled { return None; }
            samples.push(value);
            s.done += 1;
            s.text = format!("Стартовая оценка: {}/{} замеров", s.done, s.total);
        }
        let (median, errors) = summary(&samples);
        if let Some(ms) = median {
            if best.as_ref().is_none_or(|(_, old_ms, old_errors)| (errors, ms) < (*old_errors, *old_ms)) {
                best = Some((tag.clone(), ms, errors));
            }
        }
    }
    best
}
pub fn spawn(tests: &panel::Tests) -> std::thread::JoinHandle<()> {
    let list = candidates(&config::servers(), &tests.lock().unwrap());
    {
        let mut s = state().lock().unwrap();
        s.running = true; s.total = list.len() * 3;
        s.text = "Стартовая оценка: подготовка изолированного probe".into();
    }
    std::thread::spawn(move || {
        let result = (|| {
            anyhow::ensure!(!snapshot().cancelled && !list.is_empty(), "cancelled or empty");
            crate::settings::validate(&crate::settings::get())?;
            let obs = list.iter().map(|s| s.outbound.clone()).collect::<Vec<_>>();
            let probe = Probe::start(&obs)?;
            let tags = list.iter().map(|s| s.tag.clone()).collect::<Vec<_>>();
            let best = assess(&tags, |t| probe.delay(t), state());
            state().lock().unwrap().text = "Стартовая оценка: очистка probe".into();
            drop(probe);
            Ok(best)
        })();
        let mut s = state().lock().unwrap();
        s.running = false;
        if s.cancelled { s.text = "Стартовая оценка отменена; probe очищен".into(); return; }
        match result {
            Ok(Some((tag, ms, errors))) => {
                let name = list.iter().find(|r| r.tag == tag).map(|r| r.name.as_str()).unwrap_or(&tag);
                s.text = format!("{}: {} · median {} ms · ошибок {}/3", if config::selection().is_none() { "Приоритет Auto" } else { "Рекомендация" }, name, ms, errors);
                s.winner = Some(tag);
            }
            Ok(None) => s.text = "Стартовая оценка: нет устойчивого результата".into(),
            Err(_) => s.text = "Стартовая оценка: probe недоступен; прежний выбор сохранён".into(),
        }
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn startup_mock_median_errors_progress_and_cancel() {
        assert_eq!(summary(&[100, 20, 60]), (Some(60), 0));
        assert_eq!(summary(&[-1, 20, -1]), (None, 2));
        let s = Mutex::new(State { total: 6, ..Default::default() });
        let tags = vec!["a".into(), "b".into()];
        let mut values = [10, -1, 20, 40, 50, 60].into_iter();
        assert_eq!(assess(&tags, |_| values.next().unwrap(), &s), Some(("b".into(), 50, 0)));
        assert_eq!(s.lock().unwrap().done, 6);
        let s = Mutex::new(State::default());
        assert!(assess(&tags, |_| { s.lock().unwrap().cancelled = true; 1 }, &s).is_none());
        assert_eq!(s.lock().unwrap().done, 0);
    }
    #[test]
    fn startup_auto_seed_preserves_manual_selection_and_server_order() {
        let all = crate::parse::parse_list("hy2://pw@one.example:443#one\nhy2://pw@two.example:443#two");
        config::set_servers(all.clone());
        state().lock().unwrap().winner = Some(all[1].tag.clone());
        config::set_selection(None);
        let cfg = config::build_config();
        let auto = cfg["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "auto").unwrap();
        assert_eq!(auto["outbounds"][0], all[1].tag);
        config::set_selection(Some(&all[0].tag));
        let cfg = config::build_config();
        let auto = cfg["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "auto").unwrap();
        assert_eq!(auto["outbounds"][0], all[0].tag);
        assert_eq!(config::selection(), Some(all[0].tag.clone()));
        assert_eq!(config::servers()[0].tag, all[0].tag);
        invalidate();
        assert!(seed().is_none());
    }
    #[test]
    fn startup_candidates_bounded_without_mutating_manual_data() {
        let all = crate::parse::parse_list(&(0..12).map(|i| format!("hy2://pw@host{i}.example:443#s{i}")).collect::<Vec<_>>().join("\n"));
        let mut past = std::collections::HashMap::new();
        past.insert(all[10].tag.clone(), panel::TestEntry { ping: 5, speed: 77, ..Default::default() });
        let chosen = candidates(&all, &past);
        assert_eq!(chosen.len(), 6);
        assert_eq!(chosen[0].tag, all[10].tag);
        assert_eq!(all.len(), 12);
        assert_eq!(past[&all[10].tag].speed, 77);
        let cfg = config::build_probe_config_multi(&[all[0].outbound.clone()], 12001, 12002);
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert!(cfg["inbounds"][0].get("set_system_proxy").is_none());
        assert!(cfg.get("dns").is_none());
        assert!(cfg.get("experimental").unwrap().get("cache_file").is_none());
    }
}
