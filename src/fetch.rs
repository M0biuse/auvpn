//! Upstream list files: each one has its own mirror chain and offline cache.
//!
//! The source repository publishes two families of files:
//!   * VPN (BL) — the black lists, the main subscription;
//!   * Белые списки (WL) — four curated white-list profiles.
//! Both families are downloaded, cached and parsed independently, and the
//! servers window shows them as two tabs.
//!
//! The plain path to the sources is cut in Russia now and then, so the chain
//! holds more than one host: the mirrors are asked first, then the API of
//! GitHub, and only then the tunnel of the app. See `fetch_net.rs`.
use std::time::{Duration, Instant};

use crate::fetch_net::Attempt;
use crate::whitelist::Profile;

/// Upstream file name and the cache file it is stored in.
type File = (&'static str, &'static str);

const BLACKLIST_FILES: &[File] = &[
    ("BLACK_SS%2BAll_RUS.txt", "list.txt"),
    ("BLACK_VLESS_RUS.txt", "list-vless.txt"),
];

/// The mirrors of the source repository.
///
/// They are different hosts, not the same one twice: the address of the raw
/// host of GitHub is cut from time to time, and the next host answers.
const BASES: &[&str] = &[
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/",
    "https://cdn.jsdelivr.net/gh/igareck/vpn-configs-for-russia@main/",
    "https://gitlab.com/igareck/vpn-configs-for-russia/-/raw/main/",
    "https://codeberg.org/igareck/vpn-configs-for-russia/raw/branch/main/",
    "https://raw.githack.com/igareck/vpn-configs-for-russia/main/",
    "https://gitea.com/igareck/vpn-configs-for-russia/raw/branch/main/",
    "https://bitbucket.org/igareck/vpn-configs-for-russia/raw/main/",
];

/// How many times one mirror is asked.
///
/// The address of a host may stop answering for a moment; the next try goes
/// to another address of the same host.
const ATTEMPTS: usize = 2;

/// How many mirrors are tried through the tunnel.
///
/// The tunnel is slower than the plain path, and the first mirrors are the
/// ones that answer anyway.
const TUNNEL_TRIES: usize = 4;

/// One upstream refresh.
#[derive(Default)]
pub struct Lists {
    /// Black-list text (the main subscription). Empty when nothing is cached.
    pub blacklist: String,
    /// The white-list profiles with their text. Empty when the profiles could
    /// not be reached and there is no cache: the white list imported earlier
    /// stays in place.
    pub whitelist: Vec<(Profile, String)>,
}

fn cache_path(name: &str) -> std::path::PathBuf {
    crate::config::data_dir().join(name)
}

fn has_link(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim();
        ["ss://", "vmess://", "vless://", "trojan://", "hysteria2://", "hy2://"]
            .iter()
            .any(|prefix| line.starts_with(prefix))
    })
}

/// A black-list file must carry at least one share link.
fn looks_like_subscription(text: &str) -> bool {
    !text.trim_start().starts_with('<') && has_link(text)
}

/// A white-list profile may legitimately hold zero entries (the upstream CIDR
/// and SNI profiles are empty right now), so it is accepted in the upstream
/// plain-text shape: a comment header and no HTML. An empty body is refused —
/// that is a broken download, not an empty profile.
fn looks_like_profile(text: &str) -> bool {
    let t = text.trim();
    if t.is_empty() || t.starts_with('<') {
        return false;
    }
    has_link(t) || t.lines().any(|l| l.trim_start().starts_with('#'))
}

fn cached(name: &str) -> Option<String> {
    std::fs::read_to_string(cache_path(name)).ok()
}

/// Age of a cache file. `None` when it is missing or unreadable.
fn cache_age(name: &str) -> Option<Duration> {
    let modified = std::fs::metadata(cache_path(name)).ok()?.modified().ok()?;
    std::time::SystemTime::now().duration_since(modified).ok()
}

/// The ways to get one file, in the order they are tried.
///
/// The mirrors come first, each of them twice. The API of GitHub is another
/// host with the same file and comes next. The tunnel of the app is the last
/// resort: it is the slowest way, but it works when the plain path is cut.
fn attempts(file: &str) -> Vec<Attempt> {
    let mut list = Vec::new();
    for base in BASES {
        for _ in 0..ATTEMPTS {
            list.push(Attempt::Url { url: format!("{base}{file}"), tunnel: false });
        }
    }
    list.push(Attempt::Api { file: file.to_string() });
    for base in BASES.iter().take(TUNNEL_TRIES) {
        list.push(Attempt::Url { url: format!("{base}{file}"), tunnel: true });
    }
    list
}

/// Download one file through the mirror chain and cache it. Falls back to the
/// offline cache when no mirror answers. `fresh` = always hit the network;
/// otherwise a cache younger than `CACHE_TTL` is reused as is.
fn fetch_file(
    file: &str,
    cache: &str,
    accept: fn(&str) -> bool,
    fresh: bool,
    deadline: Instant,
    download: &mut impl FnMut(&Attempt) -> Option<String>,
) -> anyhow::Result<Option<String>> {
    if !fresh && cache_age(cache).is_some_and(|age| age < CACHE_TTL) {
        if let Some(text) = cached(cache).filter(|t| accept(t)) {
            return Ok(Some(text));
        }
    }
    for attempt in attempts(file) {
        if Instant::now() >= deadline {
            break;
        }
        if let Some(text) = download(&attempt).filter(|t| accept(t)) {
            std::fs::write(cache_path(cache), &text)
                .map_err(|_| anyhow::anyhow!("Не удалось сохранить кэш источника {file}"))?;
            return Ok(Some(text));
        }
    }
    Ok(cached(cache).filter(|t| accept(t)))
}

/// Fetch a whole family of files. `required` = every file must resolve,
/// otherwise the family is reported as unavailable. White-list profiles are
/// optional: one unreachable profile must not break the refresh. `budget`
/// bounds the total time spent on the network.
fn fetch_family(
    files: &[File],
    accept: fn(&str) -> bool,
    required: bool,
    fresh: bool,
    budget: Duration,
    download: &mut impl FnMut(&Attempt) -> Option<String>,
) -> anyhow::Result<Vec<String>> {
    let deadline = Instant::now() + budget;
    let mut parts = Vec::new();
    for (file, cache) in files {
        match fetch_file(file, cache, accept, fresh, deadline, download)? {
            Some(text) => parts.push(text),
            None if required => anyhow::bail!(
                "Источник {file} недоступен, кэша нет; прежний список сохранён"
            ),
            None => {}
        }
    }
    Ok(parts)
}

/// Read every cached file from disk (offline start).
pub fn load_cached() -> Lists {
    let blacklist: Vec<String> = BLACKLIST_FILES
        .iter()
        .filter_map(|(_, cache)| cached(cache))
        .filter(|t| looks_like_subscription(t))
        .collect();
    let whitelist: Vec<(Profile, String)> = crate::whitelist::PROFILES
        .iter()
        .filter_map(|profile| {
            cached(profile.cache)
                .filter(|t| looks_like_profile(t))
                .map(|text| (*profile, text))
        })
        .collect();
    Lists {
        blacklist: blacklist.join("\n"),
        whitelist,
    }
}

/// Configured User-Agent, falling back to the app default when blank.
fn user_agent(configured: &str) -> String {
    let trimmed = configured.trim();
    if trimmed.is_empty() { "auvpn/0.1".into() } else { trimmed.to_string() }
}

/// A cache younger than this is reused instead of hitting the network.
const CACHE_TTL: Duration = Duration::from_secs(30 * 60);
/// Network budget for the startup refresh (the app must stay responsive).
const STARTUP_BUDGET: Duration = Duration::from_secs(60);
/// Network budget for an explicit refresh.
const MANUAL_BUDGET: Duration = Duration::from_secs(180);

/// Fetch the white-list profiles. Every profile has its own file and its own
/// cache; a profile that cannot be reached is skipped, one missing profile
/// must not break the refresh of the others.
fn fetch_profiles(
    fresh: bool,
    budget: Duration,
    download: &mut impl FnMut(&Attempt) -> Option<String>,
) -> Vec<(Profile, String)> {
    let deadline = Instant::now() + budget;
    let mut out = Vec::new();
    for profile in crate::whitelist::PROFILES {
        match fetch_file(profile.file, profile.cache, looks_like_profile, fresh, deadline, download) {
            Ok(Some(text)) => out.push((*profile, text)),
            Ok(None) => {}
            Err(e) => eprintln!("White list {file}: {e}", file = profile.file),
        }
    }
    out
}

fn fetch_lists(fresh: bool, budget: Duration) -> anyhow::Result<Lists> {
    let ua = user_agent(&crate::settings::get().subscription.user_agent);
    let reach = crate::fetch_net::Reach::new();
    let mut download = |attempt: &Attempt| match attempt {
        Attempt::Url { url, tunnel } => reach.text(url, &ua, *tunnel),
        Attempt::Api { file } => reach.github_api(file, &ua),
    };
    let blacklist =
        fetch_family(BLACKLIST_FILES, looks_like_subscription, true, fresh, budget, &mut download)?;
    let whitelist = fetch_profiles(fresh, budget, &mut download);
    Ok(Lists {
        blacklist: blacklist.join("\n"),
        whitelist,
    })
}

/// Explicit refresh (the "Обновить конфиг" button): always hit the network.
pub fn fetch_list() -> anyhow::Result<Lists> {
    fetch_lists(true, MANUAL_BUDGET)
}

/// Startup refresh: a cache younger than the TTL is reused, so a launch
/// right after the last update costs no network at all.
pub fn fetch_list_cached() -> anyhow::Result<Lists> {
    fetch_lists(false, STARTUP_BUDGET)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BL0: &str = BLACKLIST_FILES[0].0;
    const BL1: &str = BLACKLIST_FILES[1].0;
    const WL0: &str = crate::whitelist::PROFILES[0].file;

    /// The name of the file an attempt asks for, if the attempt is about one.
    fn file_of(attempt: &Attempt) -> Option<&str> {
        match attempt {
            Attempt::Url { url, .. } => {
                let base = BASES.iter().find(|base| url.starts_with(**base))?;
                Some(url.trim_start_matches(*base))
            }
            Attempt::Api { file } => Some(file.as_str()),
        }
    }

    #[test]
    fn user_agent_falls_back_when_blank() {
        assert_eq!(user_agent(""), "auvpn/0.1");
        assert_eq!(user_agent(" \t "), "auvpn/0.1");
        assert_eq!(user_agent("MyAgent/2.0"), "MyAgent/2.0");
        assert_eq!(user_agent("  MyAgent/2.0  "), "MyAgent/2.0");
    }

    #[test]
    fn the_chain_holds_different_hosts() {
        // the same host twice would mean the same address twice: the block
        // of the address would take the whole chain down
        let mut hosts: Vec<&str> = BASES
            .iter()
            .map(|base| base.split("/").nth(2).unwrap_or(base))
            .collect();
        let count = hosts.len();
        hosts.sort_unstable();
        hosts.dedup();
        assert_eq!(hosts.len(), count, "the chain holds the same host twice");
        assert!(BASES.iter().any(|b| b.contains("cdn.jsdelivr.net")), "no mirror of jsDelivr");
    }

    #[test]
    fn every_mirror_is_asked_twice() {
        let list = attempts(BL0);
        let direct = list
            .iter()
            .filter(|a| matches!(a, Attempt::Url { tunnel: false, .. }))
            .count();
        assert_eq!(direct, BASES.len() * ATTEMPTS);
    }

    #[test]
    fn the_api_comes_after_the_mirrors_and_before_the_tunnel() {
        let list = attempts(BL0);
        let api = list
            .iter()
            .position(|a| matches!(a, Attempt::Api { .. }))
            .expect("the API must be in the chain");
        let last_direct = list
            .iter()
            .rposition(|a| matches!(a, Attempt::Url { tunnel: false, .. }))
            .expect("the mirrors must be in the chain");
        let first_tunnel = list
            .iter()
            .position(|a| matches!(a, Attempt::Url { tunnel: true, .. }))
            .expect("the tunnel must be in the chain");
        assert!(last_direct < api, "the API comes after the mirrors");
        assert!(api < first_tunnel, "the API comes before the tunnel");
    }

    #[test]
    fn the_tunnel_is_tried_on_a_few_mirrors_only() {
        let list = attempts(BL0);
        let tunnel = list
            .iter()
            .filter(|a| matches!(a, Attempt::Url { tunnel: true, .. }))
            .count();
        assert_eq!(tunnel, TUNNEL_TRIES);
    }

    #[test]
    fn merges_blacklist_sources_and_uses_independent_cache() {
        let mut calls = 0;
        let mut download = |attempt: &Attempt| {
            calls += 1;
            match file_of(attempt) {
                Some(f) if f == BL0 => Some("hy2://pw@example.com:443".into()),
                Some(f) if f == BL1 => Some("vless://u@example.org:443".into()),
                _ => None,
            }
        };
        let lists = fetch_family(BLACKLIST_FILES, looks_like_subscription, true, true, Duration::from_secs(30), &mut download).unwrap();
        assert!(calls >= 2);
        assert_eq!(crate::parse::parse_list(&lists.join("\n")).len(), 2);
        // the white list is a separate family and is not touched by a black-list fetch
        let mut only_black = |attempt: &Attempt| match file_of(attempt) {
            Some(f) if f == BL0 => Some("hy2://new@example.net:443".into()),
            _ => None,
        };
        assert!(BL1.ends_with(".txt"));
        let lists = fetch_family(BLACKLIST_FILES, looks_like_subscription, true, true, Duration::from_secs(30), &mut only_black).unwrap();
        assert_eq!(crate::parse::parse_list(&lists.join("\n")).len(), 2);
        assert!(lists.join("\n").contains("example.org"));
    }

    #[test]
    fn the_api_saves_the_refresh_when_the_mirrors_are_cut() {
        // every mirror is dead, but the API of GitHub answers
        let mut download = |attempt: &Attempt| match attempt {
            Attempt::Api { file } if file == BL0 => Some("hy2://pw@example.com:443".into()),
            Attempt::Api { file } if file == BL1 => Some("vless://u@example.org:443".into()),
            _ => None,
        };
        let lists = fetch_family(BLACKLIST_FILES, looks_like_subscription, true, true, Duration::from_secs(30), &mut download).unwrap();
        assert_eq!(lists.len(), 2);
        assert!(lists.join("\n").contains("example.com"));
    }

    #[test]
    fn white_list_family_tolerates_missing_profiles() {
        // only the first profile resolves: the rest are skipped, not fatal
        let mut download = |attempt: &Attempt| match file_of(attempt) {
            Some(f) if f == WL0 => Some("# profile-title: x\n# Количество: 0\n".into()),
            _ => None,
        };
        let got = fetch_profiles(true, Duration::from_secs(30), &mut download);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, crate::whitelist::PROFILES[0]);
        // but the black list still fails hard when a file is missing
        let mut download = |attempt: &Attempt| match file_of(attempt) {
            Some(f) if f == BL0 => Some("hy2://pw@example.com:443".into()),
            _ => None,
        };
        assert!(fetch_family(BLACKLIST_FILES, looks_like_subscription, true, true, Duration::from_secs(30), &mut download).is_err());
    }

    #[test]
    fn fresh_cache_is_reused_without_touching_the_network() {
        // the startup refresh must not re-download a list that is still fresh
        const CACHE: &str = "test-fresh-cache.txt";
        const FILES: &[File] = &[("BLACK_SS%2BAll_RUS.txt", CACHE)];
        std::fs::create_dir_all(crate::config::data_dir()).unwrap();
        std::fs::write(cache_path(CACHE), "hy2://pw@example.com:443#cached").unwrap();
        let calls = std::cell::Cell::new(0u32);
        let mut download = |_: &Attempt| {
            calls.set(calls.get() + 1);
            None
        };
        let got =
            fetch_family(FILES, looks_like_subscription, true, false, Duration::from_secs(30), &mut download).unwrap();
        assert_eq!(calls.get(), 0, "a fresh cache must not hit the network");
        assert!(got.join("\n").contains("cached"));
        // an explicit refresh ignores the cache age and tries every mirror;
        // when they are all down the cached copy is kept
        let got =
            fetch_family(FILES, looks_like_subscription, true, true, Duration::from_secs(30), &mut download).unwrap();
        assert!(calls.get() as usize > BASES.len(), "an explicit refresh must try every mirror");
        assert!(got.join("\n").contains("cached"), "the cache is the fallback when the mirrors are down");
    }

    #[test]
    fn empty_profile_is_valid_but_empty_body_is_not() {
        assert!(looks_like_profile("# profile-title: x\n# Количество: 0\n"));
        assert!(looks_like_profile("vless://u@example.com:443"));
        assert!(!looks_like_profile(""));
        assert!(!looks_like_profile("   \n  "));
        assert!(!looks_like_profile("<html>nope</html>"));
    }

    #[test]
    fn cache_save_failure_is_not_success() {
        // The cache of the test has its own name: the files of the user must
        // not be touched by the tests.
        const CACHE: &str = "test-broken-cache.txt";
        let path = cache_path(CACHE);
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        let files: &[File] = &[("BLACK_SS%2BAll_RUS.txt", CACHE)];
        let mut download = |_: &Attempt| Some("hy2://test@example.com:443".into());
        let error = fetch_family(files, looks_like_subscription, true, true, Duration::from_secs(30), &mut download).unwrap_err();
        assert!(error.to_string().contains("Не удалось сохранить кэш источника"));
        // The directory must not stay behind: it would break the cache of
        // every later run.
        std::fs::remove_dir_all(&path).ok();
    }

    /// A live check: the chain must reach the source from this machine.
    ///
    /// The plain path to the sources is cut in Russia now and then, so this
    /// test is the one that says whether the chain still works.
    #[test]
    #[ignore]
    fn the_chain_reaches_the_source() {
        let reach = crate::fetch_net::Reach::new();
        let ua = "auvpn/0.1";
        let mut answered = Vec::new();
        for attempt in attempts(BLACKLIST_FILES[0].0) {
            let result = match &attempt {
                Attempt::Url { url, tunnel } => reach.text(url, ua, *tunnel),
                Attempt::Api { file } => reach.github_api(file, ua),
            };
            let Some(text) = result else { continue };
            assert!(looks_like_subscription(&text), "the answer must be a subscription");
            answered.push(attempt);
            break;
        }
        assert!(!answered.is_empty(), "no mirror of the chain answered");
        println!("the chain answered: {answered:?}");
    }

    /// A live check: the API of GitHub must answer on its own.
    ///
    /// It is the tier that survives the block of the raw host: another host,
    /// another set of addresses.
    #[test]
    #[ignore]
    fn the_api_of_github_answers_on_its_own() {
        let reach = crate::fetch_net::Reach::new();
        let text = reach
            .github_api(BLACKLIST_FILES[0].0, "auvpn/0.1")
            .expect("the API must answer");
        assert!(looks_like_subscription(&text), "the answer must be a subscription");
        let servers = crate::parse::parse_list(&text).len();
        assert!(servers > 0, "the subscription must carry servers");
        println!("the API answered: {servers} servers");
    }
}
