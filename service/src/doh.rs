//! The DNS-over-HTTPS client of the local resolver.
//!
//! The provider of this machine spoofs the answers of the plain DNS: a
//! blocked name comes back as "does not exist", and some other names come
//! back with foreign addresses. Only an encrypted query tells the truth, so
//! the resolver asks the upstream over HTTPS.
//!
//! The upstreams are IP addresses on purpose. The name of a resolver must
//! never be resolved through DNS — the stub is the resolver of the whole
//! system, so a lookup of its own upstream would come back to it — and the
//! certificates of these addresses carry the address itself as a subject
//! alternative name, so no name lookup is needed at all.

use std::collections::HashMap;
use std::io::Read;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// The resolvers, in the order they are tried.
///
/// They are addresses on purpose. The name of a resolver must never be
/// resolved through DNS — the stub is the resolver of the whole system, so a
/// lookup of its own upstream would come back to it — and the certificates of
/// these addresses carry the address itself as a subject alternative name, so
/// no name lookup is needed at all.
///
/// The list is wide on purpose. The provider of this machine blocks the
/// addresses of the popular resolvers from time to time and lets others
/// through: four providers and eight addresses give the resolver something
/// to fall back on when the block moves.
pub const UPSTREAMS: &[&str] = &[
    "https://1.1.1.1/dns-query",
    "https://1.0.0.1/dns-query",
    "https://8.8.8.8/dns-query",
    "https://8.8.4.4/dns-query",
    "https://208.67.222.222/dns-query",
    "https://208.67.220.220/dns-query",
    "https://94.140.14.14/dns-query",
    "https://94.140.15.15/dns-query",
];

/// How long a resolver that failed is left alone.
///
/// The block of the provider lasts minutes, not seconds: a resolver that
/// does not answer is not asked again right away.
const SKIP: Duration = Duration::from_secs(120);

/// How long an answer is kept. A minute saves the round trip of every page
/// and is short enough to survive a change of the addresses of a site.
const TTL: Duration = Duration::from_secs(60);

/// The largest answer that is read from a resolver.
const MAX_ANSWER: u64 = 64 * 1024;

/// The most answers that are kept in the cache.
const MAX_CACHED: usize = 512;

/// A cached answer with the time it was received.
struct Entry {
    at: Instant,
    bytes: Vec<u8>,
}

/// The DoH client with a small cache.
pub struct Doh {
    agent: ureq::Agent,
    cache: std::sync::Mutex<HashMap<Vec<u8>, Entry>>,
    /// The resolver that answered last — it is tried first.
    preferred: std::sync::atomic::AtomicUsize,
    /// The resolvers that did not answer, with the time of the failure.
    failed: std::sync::Mutex<Vec<(usize, Instant)>>,
}

impl Doh {
    /// A client with the default timeouts.
    pub fn new() -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(2))
            .timeout(Duration::from_secs(6))
            .build();
        Doh {
            agent,
            cache: std::sync::Mutex::new(HashMap::new()),
            preferred: std::sync::atomic::AtomicUsize::new(0),
            failed: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// The answer for a raw DNS query, with the identifier of the query.
    ///
    /// The query is forwarded as it is: the upstream sees the same question
    /// and returns the same answer, only the transport is different.
    pub fn query(&self, wire: &[u8]) -> anyhow::Result<Vec<u8>> {
        if wire.len() < 12 {
            anyhow::bail!("запрос слишком короткий");
        }
        if let Some(bytes) = self.cached(wire) {
            return Ok(bytes);
        }
        let bytes = self.ask(wire)?;
        self.remember(wire, &bytes);
        Ok(bytes)
    }

    /// The key of the cache: the query without its identifier.
    ///
    /// The client picks a new identifier for every query, so two queries for
    /// the same name must land on the same entry.
    fn key(wire: &[u8]) -> Vec<u8> {
        let mut key = wire.to_vec();
        key[..2].copy_from_slice(&[0, 0]);
        key
    }

    /// The cached answer, if it is still fresh.
    fn cached(&self, wire: &[u8]) -> Option<Vec<u8>> {
        let key = Self::key(wire);
        let mut cache = self.cache.lock().ok()?;
        let entry = cache.get(&key)?;
        if entry.at.elapsed() > TTL {
            cache.remove(&key);
            return None;
        }
        let mut bytes = entry.bytes.clone();
        bytes[..2].copy_from_slice(&wire[..2]);
        Some(bytes)
    }

    /// Remember an answer.
    fn remember(&self, wire: &[u8], bytes: &[u8]) {
        let Ok(mut cache) = self.cache.lock() else { return };
        if cache.len() >= MAX_CACHED {
            cache.clear();
        }
        cache.insert(Self::key(wire), Entry { at: Instant::now(), bytes: bytes.to_vec() });
    }

    /// Ask the upstreams, one after the other.
    ///
    /// The resolver that answered last is tried first: a resolver that was
    /// reachable a minute ago is the best guess for the next query. The
    /// resolvers that failed recently are skipped while another one is left.
    fn ask(&self, wire: &[u8]) -> anyhow::Result<Vec<u8>> {
        let start = self.preferred.load(Ordering::Relaxed) % UPSTREAMS.len();
        let skipped = self.recently_failed();
        let mut failures: Vec<String> = Vec::new();
        for step in 0..UPSTREAMS.len() {
            let index = (start + step) % UPSTREAMS.len();
            if skipped.contains(&index) {
                continue;
            }
            let url = UPSTREAMS[index];
            match self.send(url, wire) {
                Ok(bytes) => {
                    self.preferred.store(index, Ordering::Relaxed);
                    self.forget_failure(index);
                    return Ok(bytes);
                }
                Err(e) => {
                    failures.push(format!("{url}: {e:#}"));
                    self.note_failure(index);
                }
            }
        }
        // Every resolver was marked as failed: they are all worth a try again.
        if failures.is_empty() {
            for step in 0..UPSTREAMS.len() {
                let index = (start + step) % UPSTREAMS.len();
                let url = UPSTREAMS[index];
                match self.send(url, wire) {
                    Ok(bytes) => {
                        self.preferred.store(index, Ordering::Relaxed);
                        self.forget_failure(index);
                        return Ok(bytes);
                    }
                    Err(e) => failures.push(format!("{url}: {e:#}")),
                }
            }
        }
        anyhow::bail!("резолверы DoH не ответили: {}", failures.join("; "))
    }

    /// The resolvers that failed in the last minutes.
    fn recently_failed(&self) -> Vec<usize> {
        let Ok(mut failed) = self.failed.lock() else { return Vec::new() };
        failed.retain(|(_, at)| at.elapsed() < SKIP);
        failed.iter().map(|(index, _)| *index).collect()
    }

    /// Remember that a resolver did not answer.
    fn note_failure(&self, index: usize) {
        let Ok(mut failed) = self.failed.lock() else { return };
        failed.retain(|(other, _)| *other != index);
        failed.push((index, Instant::now()));
    }

    /// Forget the failure of a resolver that answered.
    fn forget_failure(&self, index: usize) {
        let Ok(mut failed) = self.failed.lock() else { return };
        failed.retain(|(other, _)| *other != index);
    }

    /// One request to one resolver.
    fn send(&self, url: &str, wire: &[u8]) -> anyhow::Result<Vec<u8>> {
        let response = self
            .agent
            .post(url)
            .set("content-type", "application/dns-message")
            .set("accept", "application/dns-message")
            .send_bytes(wire)
            .map_err(|e| anyhow::anyhow!("{url}: {e}"))?;
        let mut bytes = Vec::new();
        response
            .into_reader()
            .take(MAX_ANSWER)
            .read_to_end(&mut bytes)
            .map_err(|e| anyhow::anyhow!("{url}: {e}"))?;
        if bytes.len() < 12 {
            anyhow::bail!("{url}: короткий ответ");
        }
        // The resolver answers with its own identifier: the client only
        // accepts the answer that carries the one it sent.
        bytes[..2].copy_from_slice(&wire[..2]);
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A query for `example.com`, type A, with the identifier 0x1234.
    fn example_query() -> Vec<u8> {
        let mut wire = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        wire.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
        wire.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        wire
    }

    #[test]
    fn the_cache_key_ignores_the_identifier() {
        let mut other = example_query();
        other[0] = 0xab;
        other[1] = 0xcd;
        assert_eq!(Doh::key(&example_query()), Doh::key(&other));
    }

    #[test]
    fn a_short_query_is_refused() {
        let client = Doh::new();
        assert!(client.query(&[0x12, 0x34]).is_err());
    }

    #[test]
    fn a_fresh_answer_is_served_from_the_cache() {
        let client = Doh::new();
        let query = example_query();
        let mut answer = query.clone();
        answer[2] = 0x81;
        answer[3] = 0x80;
        client.remember(&query, &answer);
        // the identifier of the caller is put back into the cached answer
        let mut second = query.clone();
        second[0] = 0x77;
        second[1] = 0x88;
        let served = client.cached(&second).expect("the answer must be cached");
        assert_eq!(served[..2], [0x77, 0x88]);
        assert_eq!(served[2], 0x81);
    }

    #[test]
    fn the_upstreams_are_addresses() {
        // A name would have to be resolved through DNS, and the stub is the
        // resolver of the system: that would be a loop.
        for url in UPSTREAMS {
            assert!(url.starts_with("https://"), "{url}");
            let host = url.trim_start_matches("https://").split('/').next().unwrap_or("");
            assert!(
                host.chars().all(|c| c.is_ascii_digit() || c == '.'),
                "{url} must address the resolver by its address"
            );
        }
    }

    #[test]
    fn the_resolvers_do_not_repeat() {
        let mut seen = std::collections::HashSet::new();
        for url in UPSTREAMS {
            assert!(seen.insert(*url), "{url} is in the list twice");
        }
        assert!(UPSTREAMS.len() >= 3, "one resolver is not enough");
    }

    /// A live check: the resolver must tell the truth about a blocked name.
    /// The plain DNS of this machine answers "does not exist" for it.
    #[test]
    #[ignore]
    fn a_blocked_name_is_resolved_over_doh() {
        let client = Doh::new();
        let mut wire = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        for label in "rutracker.org".split('.') {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        wire.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let answer = client.query(&wire).expect("the resolver must answer");
        // rcode 0 and at least one answer
        assert_eq!(answer[3] & 0x0f, 0, "the answer must not be an error");
        let count = u16::from_be_bytes([answer[6], answer[7]]);
        assert!(count > 0, "the answer must carry records");
    }

    /// A live check: every resolver of the list must be usable by its address.
    #[test]
    #[ignore]
    fn every_resolver_answers() {
        let client = Doh::new();
        let mut wire = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        for label in "example.com".split('.') {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        wire.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        for url in UPSTREAMS {
            let answer = client
                .send(url, &wire)
                .unwrap_or_else(|e| panic!("{url}: {e:#}"));
            assert_eq!(answer[3] & 0x0f, 0, "{url} answered with an error");
        }
    }
}
