//! Theme resolution + application bridge between the settings model and the
//! `Theme` global in `ui/theme.slint`.
//!
//! `theme` can be "dark" | "light" | "system"; `accent` is a preset key. The
//! actual palette lives entirely in Slint (derived from the two `Theme` inputs),
//! so this module only decides `dark`/`accent` and pushes them into each
//! window's `Theme` global. Globals are per-component in Slint, so every
//! exported window gets the same values.

use crate::settings::Settings;
use slint::{Color, ComponentHandle};

/// Accent presets: (key, human label, rgb). The first entry reproduces the
/// original brand green, so the default look is unchanged.
pub const ACCENTS: &[(&str, &str, [u8; 3])] = &[
    ("green", "Зелёный", [48, 209, 88]),
    ("blue", "Синий", [10, 132, 255]),
    ("violet", "Фиолетовый", [191, 90, 242]),
    ("orange", "Оранжевый", [255, 159, 10]),
    ("pink", "Розовый", [255, 55, 95]),
    ("cyan", "Голубой", [100, 210, 255]),
];

pub fn accent_rgb(key: &str) -> [u8; 3] {
    ACCENTS.iter().find(|(k, _, _)| *k == key).map(|(_, _, rgb)| *rgb).unwrap_or(ACCENTS[0].2)
}

pub fn accent_color(key: &str) -> Color {
    let [r, g, b] = accent_rgb(key);
    Color::from_rgb_u8(r, g, b)
}

/// Resolve the theme string to a dark/light decision.
pub fn resolve_dark(theme: &str, system_dark: bool) -> bool {
    match theme {
        "light" => false,
        "system" => system_dark,
        _ => true, // "dark" and any unknown value default to dark
    }
}

/// Windows light/dark preference (HKCU AppsUseLightTheme). Defaults to dark
/// when the value is missing or unreadable — matches the app's default theme.
pub fn system_prefers_dark() -> bool {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_CURRENT_USER, RRF_RT_DWORD,
    };
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    let sub = wide("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize");
    let val = wide("AppsUseLightTheme");
    let mut data: u32 = 1;
    let mut size = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            sub.as_ptr(),
            val.as_ptr(),
            RRF_RT_DWORD,
            std::ptr::null_mut(),
            &mut data as *mut u32 as *mut _,
            &mut size,
        )
    };
    if status == ERROR_SUCCESS { data == 0 } else { true }
}

/// Push the current settings' theme into every window's `Theme` global.
pub fn apply(
    s: &Settings,
    main: &slint::Weak<crate::MainWindow>,
    servers: &slint::Weak<crate::ServerWindow>,
    status: &slint::Weak<crate::StatusWindow>,
    home: &slint::Weak<crate::HomeWindow>,
    settings: &slint::Weak<crate::SettingsWindow>,
) {
    let dark = resolve_dark(&s.interface.theme, system_prefers_dark());
    let accent = accent_color(&s.interface.accent);
    if let Some(w) = main.upgrade() {
        let g = w.global::<crate::Theme>();
        g.set_dark(dark);
        g.set_accent(accent);
    }
    if let Some(w) = servers.upgrade() {
        let g = w.global::<crate::Theme>();
        g.set_dark(dark);
        g.set_accent(accent);
    }
    if let Some(w) = status.upgrade() {
        let g = w.global::<crate::Theme>();
        g.set_dark(dark);
        g.set_accent(accent);
    }
    if let Some(w) = home.upgrade() {
        let g = w.global::<crate::Theme>();
        g.set_dark(dark);
        g.set_accent(accent);
    }
    if let Some(w) = settings.upgrade() {
        let g = w.global::<crate::Theme>();
        g.set_dark(dark);
        g.set_accent(accent);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_dark_maps_theme_strings() {
        assert!(resolve_dark("dark", false));
        assert!(!resolve_dark("light", true));
        // "system" follows the OS flag
        assert!(resolve_dark("system", true));
        assert!(!resolve_dark("system", false));
        // unknown defaults to dark
        assert!(resolve_dark("weird", false));
    }

    #[test]
    fn accent_presets_are_unique_and_default_green() {
        assert_eq!(accent_rgb("green"), [48, 209, 88]);
        assert_eq!(accent_rgb("unknown-key"), [48, 209, 88]); // falls back to first
        let mut keys: Vec<_> = ACCENTS.iter().map(|a| a.0).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), ACCENTS.len());
    }
}
