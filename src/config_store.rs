//! Server storage: the two upstream lists, the manual pin and the active list.
//! Split out of `config.rs` (500-line file limit).
//!
//! The black list and the white lists are stored side by side so both can be
//! shipped in one sing-box config, but they are ordered, pinned and displayed
//! independently.

use super::ParsedServer;
use crate::source::Source;
use std::collections::HashMap;
use std::sync::RwLock;
#[cfg(not(test))]
use std::sync::OnceLock;

/// Black-list store (the main subscription).
fn store() -> &'static RwLock<Vec<ParsedServer>> {
    #[cfg(test)]
    {
        thread_local! { static STORE: &'static RwLock<Vec<ParsedServer>> = Box::leak(Box::new(RwLock::new(Vec::new()))); }
        return STORE.with(|s| *s);
    }
    #[cfg(not(test))]
    {
        static STORE: OnceLock<RwLock<Vec<ParsedServer>>> = OnceLock::new();
        STORE.get_or_init(|| RwLock::new(Vec::new()))
    }
}

/// White-list store (the curated profiles).
fn wl_store() -> &'static RwLock<Vec<ParsedServer>> {
    #[cfg(test)]
    {
        thread_local! { static WL: &'static RwLock<Vec<ParsedServer>> = Box::leak(Box::new(RwLock::new(Vec::new()))); }
        return WL.with(|s| *s);
    }
    #[cfg(not(test))]
    {
        static WL: OnceLock<RwLock<Vec<ParsedServer>>> = OnceLock::new();
        WL.get_or_init(|| RwLock::new(Vec::new()))
    }
}

pub fn set_servers(list: Vec<ParsedServer>) {
    *store().write().unwrap() = list;
}

pub fn set_whitelist(list: Vec<ParsedServer>) {
    *wl_store().write().unwrap() = list;
}

/// Black-list servers — the main subscription.
pub fn blacklist() -> Vec<ParsedServer> {
    store().read().unwrap().clone()
}

/// White-list servers — the curated profiles.
pub fn whitelist() -> Vec<ParsedServer> {
    wl_store().read().unwrap().clone()
}

/// Every known server: black list first, white list after.
pub fn servers() -> Vec<ParsedServer> {
    let mut all = blacklist();
    all.extend(whitelist());
    all
}

/// The servers of one list only. The window shows one list at a time, and
/// the scan checks the list that is open.
pub fn list_of(source: Source) -> Vec<ParsedServer> {
    match source {
        Source::Blacklist => blacklist(),
        Source::Whitelist => whitelist(),
    }
}

/// Every known server with the list it belongs to.
pub fn all_servers() -> Vec<(ParsedServer, Source)> {
    let mut all: Vec<(ParsedServer, Source)> = blacklist()
        .into_iter()
        .map(|s| (s, Source::Blacklist))
        .collect();
    all.extend(
        whitelist()
            .into_iter()
            .map(|s| (s, Source::Whitelist)),
    );
    all
}

/// The list a server tag belongs to.
pub fn source_of(tag: &str) -> Option<Source> {
    if blacklist().iter().any(|s| s.tag == tag) {
        return Some(Source::Blacklist);
    }
    if whitelist().iter().any(|s| s.tag == tag) {
        return Some(Source::Whitelist);
    }
    None
}

/// After a ping check: drop servers that failed (tested ping < 0) and sort the
/// rest by ping ascending (lowest first). Untested servers keep their relative
/// order and sink to the bottom. Never empties a list — if every tested server
/// failed, the original set is kept so there is still something to try.
pub fn reorder_by_ping(results: &HashMap<String, i64>) {
    reorder_store(store(), results);
    reorder_store(wl_store(), results);
}

fn reorder_store(list: &RwLock<Vec<ParsedServer>>, results: &HashMap<String, i64>) {
    let mut servers = list.write().unwrap();
    let mut kept: Vec<ParsedServer> = servers
        .iter()
        .filter(|s| !matches!(results.get(&s.tag), Some(&ms) if ms < 0))
        .cloned()
        .collect();
    if kept.is_empty() {
        kept = servers.clone();
    }
    // stable sort: known pings ascending, unknown (untested) last in place
    kept.sort_by_key(|s| {
        results.get(&s.tag).copied().filter(|&p| p >= 0).unwrap_or(i64::MAX)
    });
    *servers = kept;
}

/// Manually pinned server tag; None = automatic (urltest) mode.
/// Persisted so the choice survives restarts and list updates.
pub fn selection() -> Option<String> {
    let t = std::fs::read_to_string(super::data_dir().join("selection.txt")).ok()?;
    let t = t.trim().to_string();
    if t.is_empty() { None } else { Some(t) }
}

/// Pin a server (or clear the pin). Pinning also switches the active list to
/// the one that holds the server, so the servers window follows the choice.
pub fn set_selection(tag: Option<&str>) {
    let _ = std::fs::write(super::data_dir().join("selection.txt"), tag.unwrap_or(""));
    if let Some(t) = tag {
        if let Some(src) = source_of(t) {
            set_source(src);
        }
    }
}

/// Two outbounds describe the same endpoint when they differ only in the tag.
fn same_endpoint(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    let mut a = a.clone();
    let mut b = b.clone();
    if let Some(map) = a.as_object_mut() { map.remove("tag"); }
    if let Some(map) = b.as_object_mut() { map.remove("tag"); }
    a == b
}

/// Map a tag of `old` onto the tag of the same endpoint in `new`. The tags are
/// index-based, so a refreshed list re-numbers the servers: a pin and a test
/// result must follow their server, not its position in the file.
pub fn retag(old: &[ParsedServer], new: &[ParsedServer], tag: &str) -> Option<String> {
    let o = old.iter().find(|s| s.tag == tag)?;
    new.iter()
        .find(|s| same_endpoint(&s.outbound, &o.outbound))
        .map(|s| s.tag.clone())
}

/// The list currently in use (shown tab and automatic group).
///
/// The white lists are the curated and quick path: they are the default
/// when the user has not chosen a list yet and they are not empty.
pub fn source() -> Source {
    let raw = std::fs::read_to_string(super::data_dir().join("source.txt")).unwrap_or_default();
    if raw.trim().is_empty() {
        return if whitelist().is_empty() {
            Source::Blacklist
        } else {
            Source::Whitelist
        };
    }
    Source::from_marker(&raw)
}
pub fn set_source(src: Source) {
    let _ = std::fs::write(super::data_dir().join("source.txt"), src.marker());
}

/// sing-box tag of the automatic group of the active list. Falls back to the
/// black list when the active list holds no servers (no group is emitted then).
pub fn auto_group() -> &'static str {
    let src = source();
    if src == Source::Whitelist && whitelist().is_empty() {
        Source::Blacklist.group_tag()
    } else {
        src.group_tag()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn srv(tag: &str) -> ParsedServer {
        ParsedServer {
            tag: tag.into(),
            name: tag.into(),
            address: "1.2.3.4:443".into(),
            outbound: json!({ "type": "trojan", "tag": tag }),
        }
    }

    fn tags() -> Vec<String> {
        blacklist().iter().map(|s| s.tag.clone()).collect()
    }

    #[test]
    fn lists_are_stored_separately_and_merged() {
        set_servers(vec![srv("vless-000")]);
        set_whitelist(vec![srv("wl-vless-000")]);
        assert_eq!(blacklist().len(), 1);
        assert_eq!(whitelist().len(), 1);
        assert_eq!(servers().len(), 2);
        assert_eq!(servers()[0].tag, "vless-000");
        assert_eq!(servers()[1].tag, "wl-vless-000");
        assert_eq!(source_of("vless-000"), Some(Source::Blacklist));
        assert_eq!(source_of("wl-vless-000"), Some(Source::Whitelist));
        assert_eq!(source_of("nope"), None);
        assert_eq!(all_servers().len(), 2);
        assert_eq!(all_servers()[1].1, Source::Whitelist);
    }

    #[test]
    fn reorder_sorts_prunes_and_protects_both_lists() {
        set_servers(vec![srv("slow"), srv("dead"), srv("fast")]);
        set_whitelist(vec![srv("wl-slow"), srv("wl-dead"), srv("wl-fast")]);
        let results: HashMap<String, i64> = [
            ("slow".to_string(), 800),
            ("dead".to_string(), -1),
            ("fast".to_string(), 120),
            ("wl-slow".to_string(), 800),
            ("wl-dead".to_string(), -1),
            ("wl-fast".to_string(), 120),
        ]
        .into_iter()
        .collect();
        reorder_by_ping(&results);
        assert_eq!(
            blacklist().iter().map(|s| s.tag.clone()).collect::<Vec<_>>(),
            vec!["fast", "slow"]
        );
        assert_eq!(
            whitelist().iter().map(|s| s.tag.clone()).collect::<Vec<_>>(),
            vec!["wl-fast", "wl-slow"]
        );
        // every server dead -> the list must not be emptied
        set_whitelist(vec![srv("wl-x"), srv("wl-y")]);
        let all_dead: HashMap<String, i64> =
            [("wl-x".to_string(), -1), ("wl-y".to_string(), -1)].into_iter().collect();
        reorder_by_ping(&all_dead);
        assert_eq!(whitelist().len(), 2);
    }

    #[test]
    fn reorder_sorts_prunes_and_protects() {
        // 1. sort ascending + prune dead + untested sink to bottom
        set_servers(vec![srv("slow"), srv("dead"), srv("fast"), srv("mid"), srv("untested")]);
        let results: HashMap<String, i64> = [
            ("slow".to_string(), 800),
            ("dead".to_string(), -1),
            ("fast".to_string(), 120),
            ("mid".to_string(), 350),
        ]
        .into_iter()
        .collect();
        reorder_by_ping(&results);
        assert_eq!(tags(), vec!["fast", "mid", "slow", "untested"]);

        // 2. individual ping of one server: only it is judged, rest untouched
        set_servers(vec![srv("a"), srv("b"), srv("c")]);
        let one: HashMap<String, i64> = [("b".to_string(), -1)].into_iter().collect();
        reorder_by_ping(&one);
        assert_eq!(tags(), vec!["a", "c"]);

        // 3. all tested servers dead -> list must not be emptied
        set_servers(vec![srv("x"), srv("y")]);
        let all_dead: HashMap<String, i64> =
            [("x".to_string(), -1), ("y".to_string(), -1)].into_iter().collect();
        reorder_by_ping(&all_dead);
        assert_eq!(tags(), vec!["x", "y"]);

        // 4. equal pings keep stable relative order
        set_servers(vec![srv("p"), srv("q"), srv("r")]);
        let eq: HashMap<String, i64> =
            [("p".to_string(), 200), ("q".to_string(), 200), ("r".to_string(), 100)]
                .into_iter()
                .collect();
        reorder_by_ping(&eq);
        assert_eq!(tags(), vec!["r", "p", "q"]);
    }

    #[test]
    fn pinning_switches_the_active_list() {
        set_servers(vec![srv("vless-000")]);
        set_whitelist(vec![srv("wl-vless-000")]);
        set_source(Source::Blacklist);
        set_selection(Some("wl-vless-000"));
        assert_eq!(source(), Source::Whitelist);
        assert_eq!(selection().as_deref(), Some("wl-vless-000"));
        assert_eq!(auto_group(), "wl-auto");
        set_selection(None);
        assert_eq!(selection(), None);
        // clearing the pin keeps the active list
        assert_eq!(source(), Source::Whitelist);
    }

    #[test]
    fn retag_follows_the_server_not_the_position() {
        let old = vec![
            ParsedServer {
                tag: "vless-000".into(),
                name: "a".into(),
                address: "1.2.3.4:443".into(),
                outbound: json!({ "type": "vless", "tag": "vless-000", "server": "1.2.3.4" }),
            },
            ParsedServer {
                tag: "vless-001".into(),
                name: "b".into(),
                address: "5.6.7.8:443".into(),
                outbound: json!({ "type": "vless", "tag": "vless-001", "server": "5.6.7.8" }),
            },
        ];
        // the same servers, re-numbered
        let new = vec![
            ParsedServer {
                tag: "vless-000".into(),
                name: "b".into(),
                address: "5.6.7.8:443".into(),
                outbound: json!({ "type": "vless", "tag": "vless-000", "server": "5.6.7.8" }),
            },
            ParsedServer {
                tag: "vless-001".into(),
                name: "a".into(),
                address: "1.2.3.4:443".into(),
                outbound: json!({ "type": "vless", "tag": "vless-001", "server": "1.2.3.4" }),
            },
        ];
        assert_eq!(retag(&old, &new, "vless-000").as_deref(), Some("vless-001"));
        assert_eq!(retag(&old, &new, "vless-001").as_deref(), Some("vless-000"));
        // a server that is gone from the new list has no new tag
        assert_eq!(retag(&old, &new[..1], "vless-000"), None);
    }
}
