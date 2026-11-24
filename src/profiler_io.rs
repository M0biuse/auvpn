//! Environment-profiler network probes: an isolated sing-box probe core,
//! an IPv6 reachability check, a minimal NTP clock-skew client and a
//! best-effort DoH DNS-pollution note. None of these run in unit tests; the
//! profiler thread calls them and feeds the results into pure verdict logic.

use crate::config;
use std::net::{TcpListener, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub struct Probe {
    child: Option<std::process::Child>,
    job: Option<crate::core_job::Job>,
    path: std::path::PathBuf,
    port: u16,
}

impl Drop for Probe {
    fn drop(&mut self) {
        if let Some(c) = self.child.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
        self.job.take();
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Probe {
    /// Boot a throwaway sing-box core holding every candidate outbound on
    /// dynamic ports. Bounded readiness wait; aborts if `cancelled` fires.
    pub fn start(obs: &[serde_json::Value], cancelled: impl Fn() -> bool) -> anyhow::Result<Self> {
        use std::os::windows::process::CommandExt;
        let proxy = TcpListener::bind("127.0.0.1:0")?;
        let api = TcpListener::bind("127.0.0.1:0")?;
        let port = api.local_addr()?.port();
        let cfg = config::build_probe_config_multi(obs, proxy.local_addr()?.port(), port);
        let mut p = Self {
            child: None,
            job: None,
            path: config::data_dir().join(format!("profiler-probe-{}-{port}.json", std::process::id())),
            port,
        };
        std::fs::write(&p.path, serde_json::to_vec(&cfg)?)?;
        drop(proxy);
        drop(api);
        p.child = Some(
            std::process::Command::new(crate::core::CoreManager::exe_path())
                .args(["run", "-c"])
                .arg(&p.path)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(crate::win::CREATE_NO_WINDOW)
                .spawn()?,
        );
        p.job = Some(crate::core_job::Job::assign(p.child.as_ref().unwrap())?);
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline && !cancelled() {
            if matches!(p.child.as_mut().unwrap().try_wait(), Ok(Some(_))) {
                anyhow::bail!("probe exited");
            }
            let url = format!("http://127.0.0.1:{port}/version");
            if crate::security::authorize(ureq::get(&url))
                .timeout(Duration::from_millis(200))
                .call()
                .is_ok()
            {
                return Ok(p);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        anyhow::bail!("probe API unavailable or cancelled")
    }

    /// One delay sample for a tag; -1 on any failure/timeout.
    pub fn delay(&self, tag: &str) -> i64 {
        let encoded: String = url::form_urlencoded::byte_serialize(tag.as_bytes()).collect();
        crate::security::authorize(ureq::get(&format!(
            "http://127.0.0.1:{}/proxies/{encoded}/delay?url=https://www.gstatic.com/generate_204&timeout=2000",
            self.port
        )))
        .timeout(Duration::from_secs(3))
        .call()
        .ok()
        .and_then(|r| r.into_json::<serde_json::Value>().ok())
        .and_then(|v| v["delay"].as_i64())
        .unwrap_or(-1)
    }
}

/// UDP connect-only probe to Google DNS over IPv6: no packets leave, but the
/// connect fails immediately when the host has no IPv6 route.
pub fn ipv6_available() -> Option<bool> {
    let sock = UdpSocket::bind("[::]:0").ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(3000)));
    Some(sock.connect(("2001:4860:4860::8888", 80u16)).is_ok())
}

fn unix_ms(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// Minimal NTPv3 client: compute the signed clock offset (ms) vs a server.
/// Returns None on any resolution/socket/parse failure (graceful verdict).
pub fn clock_skew_ms() -> Option<i64> {
    let addr = ("time.cloudflare.com", 123u16).to_socket_addrs().ok()?.next()?;
    let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = UdpSocket::bind(bind).ok()?;
    sock.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut pkt = [0u8; 48];
    pkt[0] = 0x1B; // LI=0, VN=3, Mode=3 (client)
    let t1 = unix_ms(SystemTime::now());
    // stamp the local transmit time into bytes 40..47 (seconds + fraction).
    let secs = (t1 / 1000) + 2_208_988_800; // unix -> NTP epoch (1900)
    let s = secs.max(0) as u32;
    pkt[40..44].copy_from_slice(&s.to_be_bytes());
    sock.send_to(&pkt, addr).ok()?;
    let mut buf = [0u8; 48];
    let n = sock.recv(&mut buf).ok()?;
    let t4 = unix_ms(SystemTime::now());
    if n < 48 || buf[0] & 0x38 == 0 {
        return None; // reject mode (0) means the reply is not valid
    }
    let server_secs = u32::from_be_bytes([buf[40], buf[41], buf[42], buf[43]]) as i64 - 2_208_988_800;
    let server_ms = server_secs * 1000;
    let midpoint = (t1 + t4) / 2;
    Some(server_ms - midpoint)
}

fn first_ipv4(host: &str) -> Option<[u8; 4]> {
    (host, 0u16).to_socket_addrs().ok()?.find_map(|a| match a {
        std::net::SocketAddr::V4(v4) => Some(v4.ip().octets()),
        _ => None,
    })
}

/// Best-effort DoH comparison: system resolver vs Cloudflare DoH, first IPv4
/// /16 prefix. Returns a RU note only on a confident mismatch; any failure is
/// tolerated silently (None).
pub fn dns_note() -> Option<String> {
    let sys = first_ipv4("example.com")?;
    let resp = ureq::get("https://cloudflare-dns.com/dns-query?name=example.com&type=A")
        .set("Accept", "application/dns-json")
        .timeout(Duration::from_secs(5))
        .call()
        .ok()?;
    let body: serde_json::Value = resp.into_json().ok()?;
    let doh: [u8; 4] = body["Answer"].as_array()?.iter().find_map(|a| {
        let ip: std::net::Ipv4Addr = a["data"].as_str()?.parse().ok()?;
        Some(ip.octets())
    })?;
    if sys[0] == doh[0] && sys[1] == doh[1] {
        None
    } else {
        Some("системный DNS отвечает иначе, чем DoH".into())
    }
}
