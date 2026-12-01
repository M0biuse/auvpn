//! The white lists: four curated profiles of the upstream repository.
//!
//! Every profile has its own file, its own cache and its own space of tags,
//! so the servers of the four profiles never collide in one config. The
//! profile of a server is shown in the window: the upstream publishes the
//! same server under several profiles, and the category of the profile
//! (mobile, CIDR, SNI) is what makes a server useful for a certain site.

/// One profile of the white lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    /// Short id: part of the internal tag of the servers.
    pub id: &'static str,
    /// Short caption of the profile.
    pub label: &'static str,
    /// Upstream file name.
    pub file: &'static str,
    /// Cache file name.
    pub cache: &'static str,
}

/// The profiles of the white lists, in the order they are published.
pub const PROFILES: &[Profile] = &[
    Profile {
        id: "mob",
        label: "Мобильные",
        file: "Vless-Reality-White-Lists-Rus-Mobile.txt",
        cache: "wl-mobile.txt",
    },
    Profile {
        id: "cidr",
        label: "CIDR",
        file: "WHITE-CIDR-RU-all.txt",
        cache: "wl-cidr-all.txt",
    },
    Profile {
        id: "chk",
        label: "CIDR: VK, CDN",
        file: "WHITE-CIDR-RU-checked.txt",
        cache: "wl-cidr-checked.txt",
    },
    Profile {
        id: "sni",
        label: "SNI",
        file: "WHITE-SNI-RU-all.txt",
        cache: "wl-sni-all.txt",
    },
];

impl Profile {
    /// The prefix of the internal tags of this profile. The servers of the
    /// black list keep their historic shape, the white lists are namespaced
    /// by the profile.
    pub fn tag_prefix(&self) -> String {
        format!("wl-{}-", self.id)
    }
}

/// Clean the caption of the upstream.
///
/// The upstream writes the category of the profile as a marker at the end of
/// the name ("Бельгия | [*CIDR] CDN"). The marker is replaced by the profile
/// of the server, so the window shows where the server comes from.
pub fn clean_name(name: &str, profile: &Profile) -> String {
    let mut parts: Vec<String> = Vec::new();
    for part in name.split('|') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let rest = part
            .trim_start_matches("[*CIDR]")
            .trim_start_matches("[CIDR]")
            .trim_start_matches("[SNI-RU]")
            .trim_start_matches(']')
            .trim();
        if rest.is_empty() {
            continue;
        }
        parts.push(rest.to_string());
    }
    if parts.is_empty() {
        return profile.label.to_string();
    }
    format!("{} · {}", profile.label, parts.join(" · "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_profiles_have_their_own_files_and_tags() {
        let mut ids: Vec<&str> = PROFILES.iter().map(|p| p.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), PROFILES.len(), "two profiles share an id");
        let mut files: Vec<&str> = PROFILES.iter().map(|p| p.file).collect();
        files.sort_unstable();
        files.dedup();
        assert_eq!(files.len(), PROFILES.len(), "two profiles share a file");
        for profile in PROFILES {
            assert!(profile.tag_prefix().starts_with("wl-"));
        }
    }

    #[test]
    fn the_marker_becomes_the_profile() {
        let profile = PROFILES[1]; // CIDR
        assert_eq!(
            clean_name("🇧🇬 Bulgaria | [*CIDR] CDN", &profile),
            "CIDR · 🇧🇬 Bulgaria · CDN"
        );
        assert_eq!(clean_name("🖔 ЮГ | [*CIDR]", &profile), "CIDR · 🖔 ЮГ");
        assert_eq!(clean_name("only a name", &profile), "CIDR · only a name");
        // a name without any marker still carries the profile
        assert_eq!(clean_name("", &profile), "CIDR");
    }
}
