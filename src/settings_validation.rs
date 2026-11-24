use super::{ConnMode, RoutingRule, Settings};
use anyhow::{ensure, Result};

pub fn kind_label(kind: &str) -> &str {
    match kind { "domain" => "Домен", "domain_suffix" => "Суффикс", "domain_keyword" => "Слово",
        "ip_cidr" => "CIDR", "process_name" => "Процесс", "process_path" => "Путь", _ => "Неизвестный тип" }
}
pub fn action_label(action: &str) -> &str {
    match action { "proxy" => "Прокси", "direct" => "Напрямую", "block" => "Блок", _ => "Неизвестное действие" }
}
pub fn domain(value: &str, suffix: bool) -> Result<String> {
    let value = if suffix { value.strip_prefix('.').unwrap_or(value) } else { value };
    ensure!(!value.is_empty() && !value.chars().any(|c| c.is_whitespace() || c.is_control()), "Пустой домен или пробелы");
    ensure!(!value.contains(['/', ':', '*', '@', '?', '#', '\\']), "Нужен домен без URL, порта и wildcard");
    let host = url::Host::parse(value)?;
    let url::Host::Domain(ascii) = host else { anyhow::bail!("IP задаётся правилом CIDR"); };
    ensure!(ascii.len() <= 253 && !ascii.ends_with('.'), "Недопустимая длина или завершающая точка домена");
    for label in ascii.split('.') {
        ensure!(!label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'), "Недопустимая метка домена");
    }
    Ok(ascii)
}
pub fn normalized(r: &RoutingRule) -> String {
    if matches!(r.kind.as_str(), "domain" | "domain_suffix") {
        domain(r.value.trim(), r.kind == "domain_suffix").unwrap_or_else(|_| r.value.trim().into())
    } else { r.value.trim().into() }
}
pub fn rule(r: &RoutingRule) -> Result<()> {
    ensure!(["proxy", "direct", "block"].contains(&r.action.as_str()), "Неизвестное действие правила");
    let v = r.value.trim();
    ensure!(!v.is_empty() && v.len() <= 32767 && !v.chars().any(char::is_control), "Пустое, слишком длинное значение или управляющие символы");
    match r.kind.as_str() {
        "domain" | "domain_suffix" => { domain(v, r.kind == "domain_suffix")?; }
        "domain_keyword" => {
            ensure!(v.len() <= 253 && !v.chars().any(|c| c.is_whitespace() || "/\\:*?[]@#".contains(c)), "Ключевое слово: без пробелов, URL и wildcard");
        }
        "ip_cidr" => {
            let (ip, prefix) = v.split_once('/').ok_or_else(|| anyhow::anyhow!("CIDR: нужен адрес/префикс"))?;
            let ip: std::net::IpAddr = ip.parse()?;
            ensure!(!prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit()), "CIDR: неверный префикс");
            let prefix: u8 = prefix.parse()?;
            ensure!(prefix <= if ip.is_ipv4() {32} else {128}, "Недопустимый CIDR префикс");
        }
        "process_name" => {
            ensure!(v.len() <= 255 && !v.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|']) && v != "." && v != ".." && !v.ends_with('.'), "Нужно имя файла процесса, не путь или wildcard");
        }
        "process_path" => {
            ensure!(std::path::Path::new(v).is_absolute() && !v.starts_with("\\\\?\\") && !v.starts_with("\\\\.\\"), "Нужен абсолютный обычный путь процесса");
            ensure!(!v.contains(['*','?','"','<','>','|']) && !v.ends_with(['\\','/'])
                && !v.split(['\\','/']).any(|p| p == "." || p == ".."), "Недопустимый путь процесса");
            ensure!(!v.get(2..).unwrap_or("").contains(':'), "Потоки NTFS в пути не поддерживаются");
        }
        _ => anyhow::bail!("Неизвестный тип правила"),
    }
    Ok(())
}
fn endpoint(value: &str, empty: bool, bootstrap: bool) -> Result<()> {
    if value.is_empty() { ensure!(empty, "DNS не должен быть пустым: используйте local"); return Ok(()); }
    if value == "local" { return Ok(()); }
    ensure!(value == value.trim() && !value.chars().any(|c| c.is_whitespace() || c.is_control()), "DNS URL содержит пробелы");
    let u = url::Url::parse(value)?;
    ensure!(["https", "tls", "udp"].contains(&u.scheme()), "DNS: https://, tls:// или udp://");
    ensure!(u.host_str().is_some() && u.username().is_empty() && u.password().is_none()
        && u.fragment().is_none() && u.query().is_none() && u.port() != Some(0), "Недопустимый DNS endpoint / порт");
    ensure!(u.scheme() == "https" || u.path().is_empty() || u.path() == "/", "DoT/UDP не поддерживают путь URL");
    let host = u.host_str().unwrap().trim_matches(['[',']']);
    if host.parse::<std::net::IpAddr>().is_err() { ensure!(!bootstrap, "Bootstrap DNS требует IP"); domain(host, false)?; }
    Ok(())
}
pub fn settings(s: &Settings) -> Result<()> {
    crate::guard::validate(s, crate::elevate::is_elevated())?;
    ensure!(!s.connection.allow_lan, "LAN proxy без аутентификации запрещён. Используйте loopback; настройка пользователей LAN пока недоступна.");
    ensure!(["system", "mozilla", "chrome", "none"].contains(&s.security.cert_store.as_str()), "Неизвестное хранилище сертификатов");
    for (i, r) in s.routing.rules.iter().enumerate() { rule(r).map_err(|e| anyhow::anyhow!("Правило {}: {e}", i+1))?; }
    for d in s.routing.direct_domains.split([',',';',' ','\n','\r','\t']).filter(|d| !d.is_empty()) { domain(d, true)?; }
    endpoint(&s.dns.remote_dns, true, false)?;
    endpoint(&s.dns.direct_dns, false, false)?;
    endpoint(&s.dns.bootstrap_dns, false, true)?;
    ensure!(s.connection.port != 0, "Недопустимый порт");
    ensure!(["prefer_ipv4","ipv4_only","prefer_ipv6","ipv6_only"].contains(&s.dns.strategy.as_str()), "Недопустимая IP strategy");
    ensure!(!s.dns.fakeip || s.connection.mode == ConnMode::Tun, "FakeIP требует режим всего компьютера (TUN)");
    for p in s.connection.selected_apps.iter().chain(&s.connection.selected_browsers) {
        rule(&RoutingRule { kind:"process_path".into(), value:p.clone(), ..Default::default() })?;
    }
    Ok(())
}
pub fn warnings(rules: &[RoutingRule]) -> String {
    for (j, b) in rules.iter().enumerate().filter(|(_,r)| r.enabled) {
        for (i, a) in rules[..j].iter().enumerate().filter(|(_,r)| r.enabled) {
            let av = normalized(a).to_lowercase(); let bv = normalized(b).to_lowercase();
            let duplicate = a.kind == b.kind && av == bv;
            let overlap = a.kind == "domain_suffix" && matches!(b.kind.as_str(), "domain" | "domain_suffix")
                && (av == bv || bv.ends_with(&format!(".{av}")));
            if duplicate || overlap { return format!("Внимание: правило {} перекрывается правилом {} выше; действует первое совпадение.", j+1, i+1); }
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rule_boundaries() {
        for (kind, good, bad) in [("domain","пример.рф","https://example.com"), ("domain_suffix",".example.com","a..com"),
            ("domain_keyword","example","a b"), ("ip_cidr","::/0","::/129"),
            ("process_name","My App.exe","a/b.exe"), ("process_path",r"C:\My Apps\a.exe",r"C:\Apps\..\a.exe")] {
            let mut r = RoutingRule {kind:kind.into(), value:good.into(), ..Default::default()};
            assert!(rule(&r).is_ok(), "{kind}"); r.value = bad.into(); assert!(rule(&r).is_err());
            r.value = "  ".into(); assert!(rule(&r).is_err());
        }
        assert_eq!(domain("ПРИМЕР.РФ",false).unwrap(), "xn--e1afmkfd.xn--p1ai");
    }
    #[test]
    fn kill_switch_gate_follows_prerequisites() {
        let mut s = Settings::default();
        s.security.kill_switch = true;
        assert!(settings(&s).is_err());
        s.connection.mode = ConnMode::Tun;
        assert!(settings(&s).is_err());
        s.dns.remote_dns = "https://1.1.1.1/dns-query".into();
        s.dns.direct_dns = "udp://1.1.1.1".into();
        s.dns.bootstrap_dns = "udp://1.1.1.1".into();
        assert_eq!(settings(&s).is_ok(), crate::elevate::is_elevated());
        s.security.kill_switch = false;
        assert!(settings(&s).is_ok());
    }
    #[test]
    fn dns_boundaries_and_overlap() {
        for bad in ["udp://1.1.1.1:0", "tls://1.1.1.1:65536", "udp://1.1.1.1/path", "https://x.com?q=1", "http://x.com", " "] {
            assert!(endpoint(bad, true, false).is_err(), "{bad}");
        }
        for good in ["https://dns.example/dns-query", "udp://[::1]:53", "tls://1.1.1.1:853", "local"] { assert!(endpoint(good,false,false).is_ok()); }
        assert!(endpoint("",false,false).is_err()); assert!(endpoint("",true,false).is_ok());
        assert!(endpoint("udp://dns.example",false,true).is_err());
        let a = RoutingRule {value:"example.com".into(), ..Default::default()};
        let mut b = a.clone(); b.value = "www.example.com".into();
        assert!(!warnings(&[a.clone(),b.clone()]).is_empty()); b.enabled = false;
        assert!(warnings(&[a,b]).is_empty());
    }
}
