//! The build identity of the app.
//!
//! The product ships as a release build. The debug binary is a development
//! tool: it carries the debug assertions, it is not the build that was
//! tested and it must never be handed to a user as the app. It refuses to
//! start and says how to build the release.

/// True when the binary was built with the development profile.
pub fn is_debug_build() -> bool {
    cfg!(debug_assertions)
}

/// The name of the app.
pub const APP_NAME: &str = "AUVPN";
/// The version of the app.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The message of the refusal.
pub fn refusal() -> String {
    format!(
        "{APP_NAME} {APP_VERSION} запускается только в релиз-версии.\n\n\
         Отладочная сборка — это инструмент разработки, а не продукт: она не проверена \
         и не должна попасть к пользователю.\n\n\
         Соберите релиз:\n\
         \x20   cargo build --release\n\
         \x20   .\\scripts\\package.ps1"
    )
}

/// Show the refusal to the user and stop the start. The release build
/// passes through: the check is the point of the function, not a barrier
/// for the product.
pub fn refuse_debug_build() {
    if !is_debug_build() {
        return;
    }
    show(&refusal());
    std::process::exit(2);
}

/// Show a message box with the text.
fn show(text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, MB_ICONWARNING, MB_OK,
    };
    let title: Vec<u16> = APP_NAME.encode_utf16().chain(Some(0)).collect();
    let body: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            body.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONWARNING,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refusal_names_the_release_build() {
        let text = refusal();
        assert!(text.contains(APP_NAME));
        assert!(text.contains("--release"));
        assert!(text.contains("package.ps1"));
    }
}
