//! The reachability probe.
//!
//! One HTTPS request to a check target tells whether the traffic got through.
//! The probe runs in the service, over the normal system route: a target that
//! answers without any bypass does not need one, and a target that stays
//! silent is the one the strategy has to open.

use std::time::{Duration, Instant};

/// The check targets: services that are blocked by DPI and not by geography.
/// The first one that answers ends the probe.
pub const CHECK_URLS: &[&str] = &[
    "https://rutracker.org/forum/index.php",
    "https://discord.com/api/v9/gateway",
    "https://www.instagram.com/accounts/login/",
];

/// The outcome of one check target.
#[derive(Clone, Debug)]
pub struct Target {
    /// The URL that was asked.
    pub url: String,
    /// The time to the first answer. `None` when the target did not answer.
    pub latency_ms: Option<u64>,
}

/// A probe against the check targets.
pub struct Probe {
    agent: ureq::Agent,
    urls: Vec<String>,
}

impl Probe {
    /// A probe with the given timeout for a single request.
    pub fn new(timeout: Duration) -> Self {
        let agent = ureq::AgentBuilder::new().timeout(timeout).build();
        Probe { agent, urls: CHECK_URLS.iter().map(|s| s.to_string()).collect() }
    }

    /// Try every check target and report the outcome of each.
    pub fn check(&self) -> Vec<Target> {
        self.urls
            .iter()
            .map(|url| {
                let started = Instant::now();
                let answered = self.agent.get(url).call().is_ok();
                let latency_ms =
                    answered.then(|| started.elapsed().as_millis() as u64);
                Target { url: url.clone(), latency_ms }
            })
            .collect()
    }

    /// The targets that did not answer: the ones the bypass has to open.
    ///
    /// A target that answers on its own needs no strategy, and a target that
    /// is blocked at the DNS level cannot be opened by a TLS desync either.
    pub fn blocked(&self) -> Vec<String> {
        self.check()
            .into_iter()
            .filter(|target| target.latency_ms.is_none())
            .map(|target| target.url)
            .collect()
    }

    /// The latency of the first of the given targets that answers.
    pub fn reach_in(&self, urls: &[String]) -> Option<u64> {
        for url in urls {
            let started = Instant::now();
            if self.agent.get(url).call().is_ok() {
                return Some(started.elapsed().as_millis() as u64);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_check_targets_are_https_and_unique() {
        let mut seen = std::collections::HashSet::new();
        for url in CHECK_URLS {
            assert!(url.starts_with("https://"), "{url}");
            assert!(seen.insert(*url), "duplicate check target {url}");
        }
    }

    #[test]
    fn an_unreachable_target_gives_no_latency() {
        // 127.0.0.1:1 refuses the connection, so the probe must report nothing.
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_millis(300)).build();
        let probe = Probe { agent, urls: vec!["http://127.0.0.1:1/".into()] };
        let targets = probe.check();
        assert_eq!(targets.len(), 1);
        assert!(targets[0].latency_ms.is_none());
        // and it counts as blocked
        assert_eq!(probe.blocked().len(), 1);
    }

    #[test]
    fn a_target_that_answers_is_not_blocked() {
        use std::io::{Read, Write};
        // A tiny local server answers; the closed port does not.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut buffer = [0u8; 256];
                let _ = stream.read(&mut buffer);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_millis(2000)).build();
        let probe = Probe {
            agent,
            urls: vec![format!("http://127.0.0.1:{port}/"), "http://127.0.0.1:1/".into()],
        };
        let blocked = probe.blocked();
        assert_eq!(blocked.len(), 1, "{blocked:?}");
        assert!(blocked[0].contains(":1/"), "{blocked:?}");
    }
}
