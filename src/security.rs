//! Security policy shared by config generation and every local API client.
use serde_json::{json, Value};
use std::sync::OnceLock;

fn api_secret() -> &'static str {
    static SECRET: OnceLock<String> = OnceLock::new();
    SECRET.get_or_init(|| {
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(algorithm: *mut std::ffi::c_void, buffer: *mut u8, length: u32, flags: u32) -> i32;
        }
        let mut bytes = [0u8; 32];
        let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), bytes.as_mut_ptr(), 32, 2) };
        assert!(status >= 0, "Windows secure random unavailable");
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    })
}
pub fn api_config(port: u16) -> Value {
    json!({"external_controller":format!("127.0.0.1:{port}"), "secret":api_secret(),
        "access_control_allow_origin":["http://127.0.0.1"], "access_control_allow_private_network":false})
}
pub fn authorize(request: ureq::Request) -> ureq::Request {
    request.set("Authorization", &format!("Bearer {}", api_secret()))
}
pub fn probe_outbound(outbound: &Value) -> Value {
    let mut ob = outbound.clone();
    if !crate::settings::get().security.allow_insecure && ob["tls"]["insecure"] == true {
        ob["tls"]["insecure"] = json!(false);
    }
    ob
}
pub fn warning() -> String {
    let settings = crate::settings::get();
    let count = crate::config::servers().iter().filter(|s| s.outbound["tls"]["insecure"] == true).count();
    if count == 0 { return String::new(); }
    if settings.security.allow_insecure {
        format!("Внимание: {count} профилей отключают проверку TLS. Возможна подмена сервера.")
    } else {
        format!("Для {count} профилей принудительно включена проверка TLS; подключение может не пройти. Исходные профили сохранены.")
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy_config_without_process_or_disk_io() {
        use crate::{config, settings::Settings};
        let server = crate::parse::parse_list("trojan://fixture@127.0.0.1:443?insecure=1&sni=example.com");
        config::set_servers(server);
        let mut s = Settings::default();
        assert!(!s.security.allow_insecure);
        for store in ["system", "mozilla", "chrome", "none"] {
            for allow in [false, true] {
                s.security.cert_store = store.into();
                s.security.allow_insecure = allow;
                let cfg = config::build_config_with(&s);
                assert_eq!(cfg["outbounds"][0]["tls"]["insecure"], allow);
                assert_eq!(config::servers()[0].outbound["tls"]["insecure"], true);
                assert!(cfg["experimental"]["clash_api"]["secret"].as_str().is_some());
            }
        }
        s.connection.mode = crate::settings::ConnMode::Proxy;
        s.security.kill_switch = true;
        assert!(crate::settings::validate(&s).is_err());
        s.security.kill_switch = false;
        s.connection.allow_lan = true;
        assert!(crate::settings::validate(&s).is_err());
        let base = Settings::default();
        let mut changed = base.clone();
        changed.security.allow_insecure = true;
        assert_eq!(base.effect_to(&changed), crate::settings::Effect::RestartCore);
    }
    #[test]
    fn loopback_and_authentication() {
        let cfg = api_config(9090);
        assert_eq!(cfg["external_controller"], "127.0.0.1:9090");
        assert_eq!(cfg["secret"].as_str().unwrap().len(), 64);
        assert_eq!(cfg["access_control_allow_private_network"], false);
    }
}
