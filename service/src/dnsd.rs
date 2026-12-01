//! The local resolver of the service.
//!
//! The provider of this machine fakes the answers of the plain DNS, so the
//! system has no address for a blocked site and the browser gives up before
//! any bypass can help. The resolver takes the queries of the system and
//! asks the upstream over HTTPS instead.
//!
//! It listens on the loopback only: the machine asks its own resolver, no
//! other computer may use it.

use crate::doh::Doh;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// The addresses the resolver listens on.
///
/// Both families are needed: the list of the adapter keeps the DNS of the
/// router in the IPv6 half, and the router answers faster than the resolver
/// can. The DNS of the adapter is therefore pointed at both of them.
const LISTEN: &[&str] = &["127.0.0.1:53", "[::1]:53"];

/// The largest query that is read.
const MAX_QUERY: usize = 64 * 1024;

/// The running resolver.
pub struct Resolver {
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Resolver {
    /// Start the resolver and bind the sockets.
    pub fn start(doh: Arc<Doh>) -> anyhow::Result<Resolver> {
        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        for addr in LISTEN {
            let udp = UdpSocket::bind(addr)
                .map_err(|e| anyhow::anyhow!("порт 53 занят ({addr}): {e}"))?;
            udp.set_read_timeout(Some(Duration::from_millis(500)))?;
            let tcp = TcpListener::bind(addr)
                .map_err(|e| anyhow::anyhow!("порт 53 занят ({addr}): {e}"))?;
            tcp.set_nonblocking(true)?;
            let udp_stop = Arc::clone(&stop);
            let tcp_stop = Arc::clone(&stop);
            let udp_doh = Arc::clone(&doh);
            let tcp_doh = Arc::clone(&doh);
            threads.push(std::thread::spawn(move || serve_udp(udp, udp_doh, udp_stop)));
            threads.push(std::thread::spawn(move || serve_tcp(tcp, tcp_doh, tcp_stop)));
        }
        Ok(Resolver { stop, threads })
    }

    /// Stop the resolver and wait for its threads.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Answer the queries that arrive over UDP.
fn serve_udp(socket: UdpSocket, doh: Arc<Doh>, stop: Arc<AtomicBool>) {
    let mut buf = vec![0u8; MAX_QUERY];
    while !stop.load(Ordering::Relaxed) {
        // A timeout is the normal case: it is how the thread learns that it
        // has to stop.
        let Ok((len, from)) = socket.recv_from(&mut buf) else { continue };
        let query = &buf[..len];
        let answer = match doh.query(query) {
            Ok(bytes) => bytes,
            Err(e) => {
                log_failure(query, &e.to_string());
                match servfail(query) {
                    Some(bytes) => bytes,
                    None => continue,
                }
            }
        };
        let _ = socket.send_to(&answer, from);
    }
}

/// The moment of the last line of the log, in seconds.
static LAST_LOG: AtomicU64 = AtomicU64::new(0);

/// Write down a name that could not be resolved.
///
/// A broken upstream would otherwise fill the log with one line per query.
fn log_failure(query: &[u8], error: &str) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let last = LAST_LOG.load(Ordering::Relaxed);
    if now.saturating_sub(last) < 10 {
        return;
    }
    LAST_LOG.store(now, Ordering::Relaxed);
    let name = query_name(query).unwrap_or_else(|| "?".to_string());
    crate::runner::log_line(&format!("dns: {name} не разрешён: {error}"));
}

/// Answer the queries that arrive over TCP.
///
/// The client falls back to TCP when the answer does not fit into a datagram.
fn serve_tcp(listener: TcpListener, doh: Arc<Doh>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                answer_tcp(stream, &doh);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(_) => break,
        }
    }
}

/// One exchange over TCP: two bytes of length, the query, two bytes of
/// length, the answer.
fn answer_tcp(mut stream: TcpStream, doh: &Doh) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut len = [0u8; 2];
    if stream.read_exact(&mut len).is_err() {
        return;
    }
    let size = u16::from_be_bytes(len) as usize;
    if size == 0 || size > MAX_QUERY {
        return;
    }
    let mut query = vec![0u8; size];
    if stream.read_exact(&mut query).is_err() {
        return;
    }
    let answer = match doh.query(&query) {
        Ok(bytes) => bytes,
        Err(_) => match servfail(&query) {
            Some(bytes) => bytes,
            None => return,
        },
    };
    let Ok(size) = u16::try_from(answer.len()) else { return };
    if stream.write_all(&size.to_be_bytes()).is_err() {
        return;
    }
    let _ = stream.write_all(&answer);
}

/// The length of the question section: the name, the type and the class.
pub fn question_len(wire: &[u8]) -> Option<usize> {
    if wire.len() < 12 {
        return None;
    }
    let mut i = 12;
    loop {
        let len = *wire.get(i)? as usize;
        if len == 0 {
            return Some(i - 12 + 1 + 4);
        }
        if len & 0xC0 != 0 {
            // A compressed name is not allowed in a question.
            return None;
        }
        i += len + 1;
    }
}

/// The name of the question — for the log.
pub fn query_name(wire: &[u8]) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut i = 12;
    loop {
        let len = *wire.get(i)? as usize;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        i += 1;
        let bytes = wire.get(i..i + len)?;
        parts.push(String::from_utf8_lossy(bytes).to_string());
        i += len;
    }
    Some(parts.join("."))
}

/// The answer that says "I could not do it".
///
/// A client that gets nothing waits for the timeout; a client that gets a
/// failure moves on at once.
pub fn servfail(wire: &[u8]) -> Option<Vec<u8>> {
    let question = question_len(wire)?;
    let mut out = Vec::with_capacity(12 + question);
    out.extend_from_slice(&wire[..2]); // the identifier of the query
    out.extend_from_slice(&[0x81, 0x82]); // response, recursion available, rcode 2
    out.extend_from_slice(&[0x00, 0x01]); // one question
    out.extend_from_slice(&[0x00, 0x00]); // no answer
    out.extend_from_slice(&[0x00, 0x00]); // no authority
    out.extend_from_slice(&[0x00, 0x00]); // no additional
    out.extend_from_slice(&wire[12..12 + question]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str) -> Vec<u8> {
        let mut wire = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        for label in name.split('.') {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        wire.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        wire
    }

    #[test]
    fn the_question_is_found() {
        let wire = query("rutracker.org");
        assert_eq!(question_len(&wire), Some(wire.len() - 12));
        assert_eq!(query_name(&wire).as_deref(), Some("rutracker.org"));
    }

    #[test]
    fn a_broken_query_has_no_question() {
        assert_eq!(question_len(&[0x00; 4]), None);
        // a name that never ends
        let mut wire = query("a");
        wire.truncate(13);
        assert_eq!(question_len(&wire), None);
        assert_eq!(query_name(&wire), None);
    }

    #[test]
    fn the_failure_carries_the_question_back() {
        let wire = query("example.com");
        let answer = servfail(&wire).expect("the failure must be built");
        assert_eq!(answer[..2], wire[..2]);
        // rcode 2 is "servfail"
        assert_eq!(answer[3] & 0x0f, 2);
        // the question is copied as it was
        assert_eq!(&answer[12..], &wire[12..]);
    }

    #[test]
    fn the_failure_is_not_built_from_a_broken_query() {
        assert_eq!(servfail(&[0u8; 3]), None);
    }

    #[test]
    fn the_resolver_binds_the_loopback() {
        for addr in LISTEN {
            assert!(addr.starts_with("127.0.0.1:") || addr.starts_with("[::1]:"), "{addr}");
        }
    }
}
