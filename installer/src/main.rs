#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod payload;
use slint::ComponentHandle;
use std::{path::PathBuf, process::Command};
slint::include_modules!();

fn main() -> anyhow::Result<()> {
    // Verification has no GUI, install, elevation or network side effects.
    if std::env::args().any(|a| a == "--verify-payload") {
        payload::entries(payload::PAYLOAD)?;
        return Ok(());
    }
    let ui = InstallerWindow::new()?;
    let base = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or_else(|| anyhow::anyhow!("LOCALAPPDATA unavailable"))?);
    ui.set_destination(base.join("AUVPN-App-0.2.0").to_string_lossy().as_ref().into());
    match payload::entries(payload::PAYLOAD) {
        Ok(files) => {
            // User-facing documents only, in reading order. Internal packaging /
            // build notes (legal/packaging.txt) are shipped as a file but are not
            // shown in this screen. Each document carries its own title.
            let mut sections: Vec<String> = Vec::new();
            for name in ["legal/draft-terms.txt", "legal/draft-privacy.txt"] {
                if let Some(e) = files.iter().find(|e| e.name == name) {
                    sections.push(String::from_utf8_lossy(e.bytes).into_owned());
                }
            }
            ui.set_documents(sections.join("\n\n────────────────────────────\n\n").into());
        }
        Err(e) => { ui.set_status(format!("Комплект повреждён: {e:#}").into()); ui.set_busy(true); }
    }
    let weak = ui.as_weak();
    ui.on_install(move |destination| {
        let Some(ui) = weak.upgrade() else { return };
        if ui.get_busy() || ui.get_installed() { return; }
        if !ui.get_reviewed() {
            ui.set_status("Примите условия использования, чтобы установить.".into());
            return;
        }
        ui.set_busy(true);
        ui.set_status("Проверка и запись файлов…".into());
        let weak = ui.as_weak();
        std::thread::spawn(move || {
            let result = payload::install(&PathBuf::from(destination.as_str()));
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = weak.upgrade() {
                    ui.set_busy(false);
                    match result {
                        Ok(()) => {
                            ui.set_installed(true);
                            ui.set_status("Установлено. Запуск только по вашей команде. Ярлыки, автозагрузка и службы не создавались.".into());
                        }
                        Err(e) => ui.set_status(format!("Установка не завершена: {e:#}").into()),
                    }
                }
            });
        });
    });
    let weak = ui.as_weak();
    ui.on_launch(move || {
        if let Some(ui) = weak.upgrade() {
            let dir = PathBuf::from(ui.get_destination().as_str());
            match Command::new(dir.join("auvpn.exe")).current_dir(&dir).spawn() {
                Ok(_) => ui.set_status("Команда запуска передана AUVPN. VPN автоматически не включался установщиком.".into()),
                Err(e) => ui.set_status(format!("Не удалось запустить AUVPN: {e}. Откройте auvpn.exe в папке установки.").into()),
            }
        }
    });
    ui.on_dismiss(|| { let _ = slint::quit_event_loop(); });
    ui.run()?;
    Ok(())
}

#[cfg(test)]
mod ui_snapshot {
    /// Renders both installer screens headlessly (software renderer, off-screen)
    /// so layout can be verified without touching the user's desktop.
    /// Run: `cargo test ui_snapshot -- --ignored --nocapture`.
    #[test]
    #[ignore = "renders installer screens to run/installer-*.png"]
    fn installer_screens_render() {
        slint::platform::set_platform(Box::new(
            i_slint_backend_testing::TestingBackend::new(i_slint_backend_testing::TestingBackendOptions {
                renderer_name: Some("software".into()),
                ..Default::default()
            }),
        ))
        .expect("testing backend");
        use slint::ComponentHandle;
        let w = crate::InstallerWindow::new().unwrap();
        w.set_destination("C:\\Users\\Test\\AppData\\Local\\AUVPN-App-0.2.0".into());
        let docs = format!(
            "{}\n\n────────────────────────────\n\n{}",
            include_str!("../../legal/draft-terms.txt"),
            include_str!("../../legal/draft-privacy.txt")
        );
        w.set_documents(docs.into());
        w.show().unwrap();
        let snap = w.window().take_snapshot().unwrap();
        save(&snap, "D:/AUVPN/run/installer-main.png");
        println!("main {}x{}", snap.width(), snap.height());
        w.set_show_documents(true);
        let snap = w.window().take_snapshot().unwrap();
        save(&snap, "D:/AUVPN/run/installer-docs.png");
        println!("docs {}x{}", snap.width(), snap.height());
    }

    fn save(snap: &slint::SharedPixelBuffer<slint::Rgba8Pixel>, path: &str) {
        let rgba: Vec<u8> = snap.as_slice().iter().flat_map(|p| [p.r, p.g, p.b, p.a]).collect();
        let img = image::RgbaImage::from_raw(snap.width(), snap.height(), rgba).unwrap();
        img.save_with_format(path, image::ImageFormat::Png).unwrap();
    }
}
