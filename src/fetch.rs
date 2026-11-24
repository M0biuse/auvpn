//! Each subscription has its own mirror chain and offline cache.
use std::time::Duration;

const FILES: &[&str] = &["BLACK_SS%2BAll_RUS.txt", "BLACK_VLESS_RUS.txt"];
const BASES: &[&str] = &[
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/",
    "https://gitlab.com/igareck/vpn-configs-for-russia/-/raw/main/",
    "https://codeberg.org/igareck/vpn-configs-for-russia/raw/branch/main/",
    "https://bitbucket.org/igareck/vpn-configs-for-russia/raw/main/",
    "https://raw.githack.com/igareck/vpn-configs-for-russia/main/",
    "https://gitea.com/igareck/vpn-configs-for-russia/raw/branch/main/",
];

fn cache_path(index: usize) -> std::path::PathBuf {
    crate::config::data_dir().join(if index == 0 { "list.txt" } else { "list-vless.txt" })
}

fn looks_like_subscription(text: &str) -> bool {
    !text.trim_start().starts_with('<') && text.lines().any(|line| {
        let line = line.trim();
        ["ss://", "vmess://", "vless://", "trojan://", "hysteria2://", "hy2://"]
            .iter().any(|prefix| line.starts_with(prefix))
    })
}

fn cached(index: usize) -> Option<String> {
    std::fs::read_to_string(cache_path(index)).ok().filter(|t| looks_like_subscription(t))
}

pub fn load_cached() -> Option<String> {
    let parts: Vec<_> = (0..FILES.len()).filter_map(cached).collect();
    if parts.is_empty() { None } else { Some(parts.join("\n")) }
}

fn fetch_with(mut download: impl FnMut(&str) -> Option<String>) -> anyhow::Result<String> {
    let mut parts = Vec::new();
    for (index, file) in FILES.iter().enumerate() {
        let fresh = BASES.iter().find_map(|base| {
            download(&format!("{base}{file}")).filter(|t| looks_like_subscription(t))
        });
        if let Some(text) = fresh {
            std::fs::write(cache_path(index), &text)
                .map_err(|_| anyhow::anyhow!("Не удалось сохранить кэш источника {}", index + 1))?;
            parts.push(text);
        } else if let Some(text) = cached(index) {
            parts.push(text);
        } else {
            anyhow::bail!("Источник {} недоступен, кэша нет; прежний список сохранён", index + 1);
        }
    }
    Ok(parts.join("\n"))
}

/// Configured User-Agent, falling back to the app default when blank.
fn user_agent(configured: &str) -> String {
    let trimmed = configured.trim();
    if trimmed.is_empty() { "auvpn/0.1".into() } else { trimmed.to_string() }
}

pub fn fetch_list() -> anyhow::Result<String> {
    let ua = user_agent(&crate::settings::get().subscription.user_agent);
    fetch_with(|src| {
        ureq::get(src).timeout(Duration::from_secs(10)).set("User-Agent", &ua)
            .call().ok()?.into_string().ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_agent_falls_back_when_blank() {
        assert_eq!(user_agent(""), "auvpn/0.1");
        assert_eq!(user_agent(" \t "), "auvpn/0.1");
        assert_eq!(user_agent("MyAgent/2.0"), "MyAgent/2.0");
        assert_eq!(user_agent("  MyAgent/2.0  "), "MyAgent/2.0");
    }

    #[test]
    fn merges_sources_and_uses_independent_cache() {
        let mut calls = 0;
        let text = fetch_with(|src| {
            calls += 1;
            Some(if src.ends_with(FILES[0]) { "hy2://pw@example.com:443" } else { "vless://u@example.org:443" }.into())
        }).unwrap();
        assert_eq!(calls, 2);
        assert_eq!(crate::parse::parse_list(&text).len(), 2);
        let text = fetch_with(|src| {
            if src.ends_with(FILES[0]) { Some("hy2://new@example.net:443".into()) } else { None }
        }).unwrap();
        assert_eq!(crate::parse::parse_list(&text).len(), 2);
        assert!(text.contains("example.org"));
        assert_eq!(load_cached().unwrap(), text);
    }

    #[test]
    fn preserves_duplicates_across_both_sources() {
        let text = fetch_with(|_| Some("hy2://test@example.com:443#same\nhy2://test@example.com:443#same".into())).unwrap();
        let list = crate::parse::parse_list(&text);
        assert_eq!(list.len(), 4);
        let tags: std::collections::HashSet<_> = list.iter().map(|s| &s.tag).collect();
        assert_eq!(tags.len(), 4);
        assert!(list.iter().all(|s| s.name == "same"));
    }

    #[test]
    fn cache_save_failure_is_not_success() {
        std::fs::create_dir_all(cache_path(0)).unwrap();
        let error = fetch_with(|_| Some("hy2://test@example.com:443".into())).unwrap_err();
        assert_eq!(error.to_string(), "Не удалось сохранить кэш источника 1");
    }

    #[test]
    fn missing_source_is_not_success() {
        assert!(fetch_with(|src| if src.ends_with(FILES[0]) {
            Some("hy2://pw@example.com:443".into())
        } else { None }).is_err());
        assert!(!looks_like_subscription("<html>vless://fake</html>"));
        assert!(!looks_like_subscription("# see https://example.com"));
    }
}
