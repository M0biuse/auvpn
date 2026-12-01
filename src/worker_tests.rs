//! Tests of the worker module.
//! Kept in a separate file so the module itself stays inside the 500-line rule.
use super::*;
#[test]
fn selected_lists_save_and_load_isolated() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("auvpn-lists-{}-{}.json", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    let mut s = settings::Settings::default();
    s.connection.mode = settings::ConnMode::SelectiveApps;
    s.connection.selected_apps = vec![r"C:\Apps\app.exe".into(), r"C:\Программы\tool.exe".into()];
    s.connection.selected_browsers = vec![r"C:\Browsers\chrome.exe".into()];
    std::fs::write(&path, serde_json::to_vec_pretty(&s).unwrap()).unwrap();
    let loaded: settings::Settings = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(loaded, s);
    s.connection.selected_apps.clear();
    std::fs::write(&path, serde_json::to_vec_pretty(&s).unwrap()).unwrap();
    let loaded: settings::Settings = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(loaded.connection.selected_apps.is_empty());
    assert_eq!(loaded.connection.selected_browsers, s.connection.selected_browsers);
}

#[test]
fn update_waits_for_apply_and_propagates_failure() {
    let text = "hy2://test@example.com:443#same\nhy2://test@example.com:443#same";
    let lists = fetch::Lists { blacklist: text.into(), whitelist: Vec::new() };
    let mut applied = false;
    let result = import_and_apply(&lists, |path| {
        assert!(path.is_file());
        assert_eq!(config::servers().len(), 2);
        applied = true;
        anyhow::bail!("mock apply failed")
    });
    assert!(applied);
    assert_eq!(result.unwrap_err().to_string(), "mock apply failed");
    let result = import_and_apply(&lists, |_| Ok(())).unwrap();
    assert!(result.contains("2 профилей из 2"));
}

#[test]
fn white_list_is_imported_next_to_the_black_list() {
    let lists = fetch::Lists {
        blacklist: "hy2://test@example.com:443".into(),
        whitelist: vec![(crate::whitelist::PROFILES[0], "vless://u@example.org:443?security=reality&pbk=k&sid=a#w".into())],
    };
    let message = import_and_apply(&lists, |_| Ok(())).unwrap();
    assert!(message.contains("белые списки: 1"), "{message}");
    assert_eq!(config::blacklist().len(), 1);
    assert_eq!(config::whitelist().len(), 1);
    assert_eq!(config::whitelist()[0].tag, "wl-mob-vless-000");
    // a missing white list keeps the previous one
    let only_black = fetch::Lists { blacklist: "hy2://test@example.com:443".into(), whitelist: Vec::new() };
    import_and_apply(&only_black, |_| Ok(())).unwrap();
    assert_eq!(config::whitelist().len(), 1);
}

#[test]
fn rejected_import_and_save_failure_do_not_apply() {
    config::set_servers(parse::parse_list("hy2://test@example.com:443"));
    let lists = fetch::Lists { blacklist: "unknown://hidden".into(), whitelist: Vec::new() };
    let result = import_and_apply(&lists, |_| panic!("must not apply"));
    let message = result.unwrap_err().to_string();
    assert!(message.contains("пропущено: 1"));
    assert!(!message.contains("hidden"));
    assert_eq!(config::servers().len(), 1);
    std::fs::create_dir_all(config::data_dir().join("config.json")).unwrap();
    let lists = fetch::Lists { blacklist: "hy2://test@example.org:443".into(), whitelist: Vec::new() };
    let result = import_and_apply(&lists, |_| panic!("must not apply"));
    assert!(result.is_err());
    assert_eq!(config::servers()[0].outbound["server"], "example.com");
}

#[test]
fn auto_update_due_boundaries() {
    assert!(!auto_update_due(false, 60, Duration::from_secs(3600)));
    assert!(!auto_update_due(true, 0, Duration::from_secs(u64::from(u32::MAX) * 60)));
    assert!(!auto_update_due(true, 60, Duration::from_secs(3599)));
    assert!(auto_update_due(true, 60, Duration::from_secs(3600)));
    assert!(auto_update_due(true, 60, Duration::from_secs(3601)));
    assert!(!auto_update_due(true, 1, Duration::from_secs(59)));
    assert!(auto_update_due(true, 1, Duration::from_secs(60)));
    assert!(!auto_update_due(true, 60, Duration::ZERO));
}

#[test]
fn blocks_all_tun_modes_without_uac() {
    use settings::ConnMode::*;
    for mode in [Tun, SelectiveApps, SelectiveBrowsers] {
        assert!(check_admin(mode, false).is_err());
        assert!(check_admin(mode, true).is_ok());
    }
    assert!(check_admin(Proxy, false).is_ok());
    assert!(check_admin(SystemProxy, false).is_ok());
}
