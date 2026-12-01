//! The upstream list groups shown as tabs in the servers window.
//!
//! One source repository publishes two independent families of files:
//!   * VPN (BL) — the black lists, the main subscription;
//!   * Белые списки (WL) — four curated white-list profiles.
//! They are fetched, cached, tagged and displayed separately, yet both live
//! in one sing-box config: every list gets its own `urltest` group and both
//! are reachable from the `select` selector.

/// Which list a server belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    /// VPN (BL) — the black-list files.
    Blacklist,
    /// Белые списки (WL) — the white-list profiles.
    Whitelist,
}

impl Source {
    /// Tag prefix. Black-list tags keep their historic shape (`vless-000`) so
    /// an existing `selection.txt` still resolves after an upgrade; white-list
    /// tags are namespaced (`wl-vless-000`) so both lists can share one
    /// sing-box config without colliding.
    pub fn tag_prefix(self) -> &'static str {
        match self {
            Source::Blacklist => "",
            Source::Whitelist => "wl-",
        }
    }

    /// Caption of the tab in the servers window.
    pub fn label(self) -> &'static str {
        match self {
            Source::Blacklist => "VPN (BL)",
            Source::Whitelist => "Белые списки (WL)",
        }
    }

    /// sing-box group tag holding this list's `urltest` members.
    pub fn group_tag(self) -> &'static str {
        match self {
            Source::Blacklist => "auto",
            Source::Whitelist => "wl-auto",
        }
    }

    /// Numeric id: the Slint tab property and the `RowData` marker.
    pub fn id(self) -> u8 {
        match self {
            Source::Blacklist => 0,
            Source::Whitelist => 1,
        }
    }

    pub fn from_id(id: u8) -> Source {
        match id {
            1 => Source::Whitelist,
            _ => Source::Blacklist,
        }
    }

    /// Short persisted marker ("bl" / "wl").
    pub fn marker(self) -> &'static str {
        match self {
            Source::Blacklist => "bl",
            Source::Whitelist => "wl",
        }
    }

    pub fn from_marker(marker: &str) -> Source {
        match marker.trim() {
            "wl" => Source::Whitelist,
            _ => Source::Blacklist,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_namespaces_only_the_white_list() {
        assert_eq!(Source::Blacklist.tag_prefix(), "");
        assert_eq!(Source::Whitelist.tag_prefix(), "wl-");
        // the two tag spaces must never overlap
        assert_ne!(
            format!("{}vless-000", Source::Blacklist.tag_prefix()),
            format!("{}vless-000", Source::Whitelist.tag_prefix())
        );
    }

    #[test]
    fn group_tags_are_distinct_sing_box_groups() {
        assert_eq!(Source::Blacklist.group_tag(), "auto");
        assert_eq!(Source::Whitelist.group_tag(), "wl-auto");
    }

    #[test]
    fn id_and_marker_round_trip() {
        for s in [Source::Blacklist, Source::Whitelist] {
            assert_eq!(Source::from_id(s.id()), s);
            assert_eq!(Source::from_marker(s.marker()), s);
        }
        assert_eq!(Source::from_id(7), Source::Blacklist);
        assert_eq!(Source::from_marker("nonsense"), Source::Blacklist);
        assert_eq!(Source::from_marker(" wl\n"), Source::Whitelist);
    }
}
