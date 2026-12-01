//! The network side of the list refresh.
//!
//! The plain path to the sources is cut in Russia now and then: the address
//! of the raw host of GitHub stops answering and comes back later. Three ways
//! around it are used, in this order:
//!
//! 1. several hosts — different addresses, not the same one twice;
//! 2. the API of GitHub — another host with the same file;
//! 3. the tunnel of the app — the exit of the tunnel is abroad.
//!
//! Every attempt is a plain request: the transport does not care where the
//! file comes from, only the chain in `fetch.rs` decides the order.

use std::time::Duration;

/// The proxy of the core: the download goes through the tunnel when the
/// plain path to a source is cut.
pub const LOCAL_PROXY: &str = "socks5://127.0.0.1:2080";

/// How long one request may take.
const TIMEOUT: Duration = Duration::from_secs(12);

/// The repository with the lists.
pub const GITHUB_REPO: &str = "igareck/vpn-configs-for-russia";
/// The branch of that repository.
pub const GITHUB_REF: &str = "main";

/// One way to get a file of the source repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attempt {
    /// A plain URL: straight ahead or through the tunnel of the app.
    Url {
        /// The address of the file.
        url: String,
        /// Through the tunnel of the app.
        tunnel: bool,
    },
    /// The API of GitHub: another host with the same file.
    Api {
        /// The name of the file.
        file: String,
    },
}

/// The two ways out: straight ahead and through the tunnel.
pub struct Reach {
    direct: ureq::Agent,
    tunnel: ureq::Agent,
}

impl Reach {
    /// The agents. The tunnel agent talks to the local proxy of the core; it
    /// fails at once when the core is not running, so it costs nothing.
    pub fn new() -> Self {
        let direct = ureq::AgentBuilder::new().timeout(TIMEOUT).build();
        // The proxy is built once: a wrong address is a programming error,
        // not a network condition.
        let proxy = ureq::Proxy::new(LOCAL_PROXY).expect("the proxy address must be valid");
        let tunnel = ureq::AgentBuilder::new().timeout(TIMEOUT).proxy(proxy).build();
        Reach { direct, tunnel }
    }

    /// The text of a URL.
    pub fn text(&self, url: &str, ua: &str, tunnel: bool) -> Option<String> {
        let agent = if tunnel { &self.tunnel } else { &self.direct };
        agent
            .get(url)
            .set("User-Agent", ua)
            .call()
            .ok()?
            .into_string()
            .ok()
    }

    /// The text of a file through the API of GitHub.
    ///
    /// The answer comes back as JSON with the file in base64. A file that is
    /// too big for the API comes back without the text — then only the
    /// address of the file is left, and it is asked for directly.
    pub fn github_api(&self, file: &str, ua: &str) -> Option<String> {
        let body = self.text(&api_url(file), ua, false)?;
        let value: serde_json::Value = serde_json::from_str(&body).ok()?;
        let encoding = value.get("encoding")?.as_str()?;
        if encoding == "base64" {
            let content = value.get("content")?.as_str()?;
            let bytes = decode_base64(content)?;
            return String::from_utf8(bytes).ok();
        }
        let download_url = value.get("download_url")?.as_str()?.to_string();
        self.text(&download_url, ua, false)
            .or_else(|| self.text(&download_url, ua, true))
    }
}

/// The address of the API for a file of the repository.
///
/// The names of the mirrors are percent encoded; the API wants the plain
/// name of the file.
pub fn api_url(file: &str) -> String {
    format!(
        "https://api.github.com/repos/{GITHUB_REPO}/contents/{}?ref={GITHUB_REF}",
        file.replace("%2B", "+")
    )
}

/// Decode the base64 of the API.
///
/// The answer of the API comes in lines of 76 characters: the breaks are
/// removed before the decoding.
fn decode_base64(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD.decode(clean).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_api_url_holds_the_plain_name() {
        let url = api_url("BLACK_SS%2BAll_RUS.txt");
        assert!(url.contains("BLACK_SS+All_RUS.txt"), "{url}");
        assert!(url.contains(GITHUB_REPO), "{url}");
        assert!(url.contains("ref=main"), "{url}");
    }

    #[test]
    fn base64_is_decoded() {
        // "hello" in base64
        let bytes = decode_base64("aGVsbG8=").expect("the text must be decoded");
        assert_eq!(bytes, b"hello");
    }

    #[test]
    fn base64_of_the_api_is_decoded_over_breaks() {
        let text = "aGVsbG8g\nd29ybGQ=\n";
        let bytes = decode_base64(text).expect("the text must be decoded");
        assert_eq!(bytes, b"hello world");
    }

    #[test]
    fn a_broken_base64_is_not_an_error() {
        assert_eq!(decode_base64("not base64!!"), None);
    }

    #[test]
    fn the_tunnel_is_the_local_proxy_of_the_core() {
        assert!(LOCAL_PROXY.starts_with("socks5://127.0.0.1:"), "{LOCAL_PROXY}");
    }
}
