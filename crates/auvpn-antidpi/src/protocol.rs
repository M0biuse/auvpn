//! The line protocol between the app and the elevated helper service.
//!
//! One request line in, one answer line out. Tokens are `key=value` pairs
//! separated by spaces; neither side puts a newline inside a line.
//!
//! The app never trusts the service and the service never trusts the app:
//! every value is checked against the strategy catalogue before it is used.

/// The pipe of the helper service.
pub const SERVICE_PIPE: &str = r"\\.\pipe\auvpn-antidpi";

/// The command the app sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Liveness check.
    Ping,
    /// The state of the module.
    Status,
    /// Turn the module on: the service keeps the strategy applied.
    Enable,
    /// Turn the module off and stop the bypass process.
    Disable,
    /// Apply a strategy from the catalogue.
    Apply(String),
    /// Probe every strategy and pick the best one.
    Rescan,
    /// Stop the bypass process but keep the selection.
    Stop,
    /// Point the service at a zapret bundle directory.
    SetBundle(String),
    /// Ask which other programs capture the traffic with WinDivert.
    Conflicts,
    /// Switch the DNS bypass on or off.
    ///
    /// The DNS bypass answers the queries of the system over DoH: the provider
    /// spoofs the answers of the plain DNS, so a blocked site has no address
    /// at all until the resolver is replaced.
    Dns(bool),
    /// Anything the service does not know.
    Unknown(String),
}

impl Command {
    /// Parse a request line.
    pub fn parse(line: &str) -> Command {
        let line = line.trim();
        let mut parts = line.split_whitespace();
        let head = parts.next().unwrap_or("");
        match head {
            "ping" => Command::Ping,
            "status" => Command::Status,
            "enable" => Command::Enable,
            "disable" => Command::Disable,
            "rescan" => Command::Rescan,
            "stop" => Command::Stop,
            "apply" => match value(parts.next(), "strategy") {
                Some(id) => Command::Apply(id),
                None => Command::Unknown(line.to_string()),
            },
            "set-bundle" => match value(parts.next(), "path") {
                Some(path) => Command::SetBundle(path),
                None => Command::Unknown(line.to_string()),
            },
            "conflicts" => Command::Conflicts,
            "dns" => match parts.next() {
                Some("on") => Command::Dns(true),
                Some("off") => Command::Dns(false),
                _ => Command::Unknown(line.to_string()),
            },
            _ => Command::Unknown(line.to_string()),
        }
    }
}

/// The state of the module, as the service sees it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The strategy that is applied, if any.
    pub strategy: Option<String>,
    /// The verdict of the last probe: PASS, UNSTABLE or FAIL.
    pub verdict: Option<String>,
    /// Latency of the successful attempt, milliseconds.
    pub latency_ms: u64,
    /// The bypass process is running.
    pub running: bool,
    /// The module is switched on.
    pub enabled: bool,
    /// The DNS bypass is switched on.
    pub dns_enabled: bool,
}

/// The answer of the service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The command was accepted.
    Ok,
    /// The state of the module.
    State(State),
    /// A strategy was selected by the probe.
    Selected {
        /// Strategy id from the catalogue.
        strategy: String,
        /// PASS or UNSTABLE.
        verdict: String,
        /// Latency of the successful attempt, milliseconds.
        latency_ms: u64,
    },
    /// The command failed; the code is short and stable.
    Error(String),
    /// The programs that capture the traffic besides the bypass.
    ///
    /// Every entry is `name:pid`. The list is empty when the machine is
    /// clean: nobody else holds the capture driver.
    Conflicts(Vec<String>),
}

/// The bundle with `winws2.exe` is not installed.
pub const ERR_BUNDLE_MISSING: &str = "bundle-missing";
/// The target is reachable without any bypass: nothing to bypass here.
pub const ERR_NO_BLOCK: &str = "no-block";
/// Every strategy failed.
pub const ERR_PROBE_FAILED: &str = "probe-failed";
/// Another probe is already running.
pub const ERR_BUSY: &str = "busy";
/// The service does not know the command.
pub const ERR_UNKNOWN: &str = "unknown-command";
/// The strategy is not in the catalogue.
pub const ERR_UNKNOWN_STRATEGY: &str = "unknown-strategy";
/// The bypass process could not be started.
pub const ERR_START_FAILED: &str = "start-failed";
/// The service is not running with the needed rights.
pub const ERR_NOT_ALLOWED: &str = "not-allowed";
/// The DNS bypass could not be switched on or off.
pub const ERR_DNS_FAILED: &str = "dns-failed";

impl Answer {
    /// Encode the answer as a single line.
    pub fn encode(&self) -> String {
        match self {
            Answer::Ok => "ok".to_string(),
            Answer::State(state) => format!(
                "ok strategy={} verdict={} latency={} running={} enabled={} dns={}",
                state.strategy.clone().unwrap_or_else(|| "-".into()),
                state.verdict.clone().unwrap_or_else(|| "-".into()),
                state.latency_ms,
                u8::from(state.running),
                u8::from(state.enabled),
                u8::from(state.dns_enabled)
            ),
            Answer::Selected { strategy, verdict, latency_ms } => {
                format!("strategy={strategy} verdict={verdict} latency={latency_ms}")
            }
            Answer::Error(code) => format!("error={code}"),
            Answer::Conflicts(list) => format!("conflicts={}", list.join(",")),
        }
    }

    /// Decode an answer line.
    pub fn parse(line: &str) -> Answer {
        let line = line.trim();
        if line == "ok" {
            return Answer::Ok;
        }
        if let Some(code) = field(line, "error") {
            return Answer::Error(code);
        }
        // The list of the other capture programs comes first: it has no
        // state flags and must not be read as an empty state.
        if let Some(list) = line.strip_prefix("conflicts=") {
            let list = list
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_string)
                .collect();
            return Answer::Conflicts(list);
        }
        // A state line carries the flags of the module, a selection does not.
        let running = field(line, "running");
        let enabled = field(line, "enabled");
        let dns = field(line, "dns");
        if running.is_some() || enabled.is_some() || dns.is_some() {
            return Answer::State(State {
                strategy: field(line, "strategy"),
                verdict: field(line, "verdict"),
                latency_ms: field(line, "latency").and_then(|v| v.parse().ok()).unwrap_or(0),
                running: running.map(|v| v == "1").unwrap_or(false),
                enabled: enabled.map(|v| v == "1").unwrap_or(false),
                dns_enabled: dns.map(|v| v == "1").unwrap_or(false),
            });
        }
        if let Some(strategy) = field(line, "strategy") {
            let verdict = field(line, "verdict").unwrap_or_default();
            let latency_ms = field(line, "latency").and_then(|v| v.parse().ok()).unwrap_or(0);
            return Answer::Selected { strategy, verdict, latency_ms };
        }
        Answer::State(State::default())
    }

    /// The error code of a failed answer, if it failed.
    pub fn error_code(&self) -> Option<&str> {
        match self {
            Answer::Error(code) => Some(code),
            _ => None,
        }
    }
}

/// A human-readable text for an error code — the UI shows it as is.
pub fn error_text(code: &str) -> String {
    match code {
        ERR_BUNDLE_MISSING => "Не установлен пакет zapret2: нет winws2.exe".to_string(),
        ERR_NO_BLOCK => "Цель доступна без обхода — DPI не блокирует этот трафик".to_string(),
        ERR_PROBE_FAILED => "Ни одна стратегия не помогла".to_string(),
        ERR_BUSY => "Подбор уже идёт".to_string(),
        ERR_UNKNOWN_STRATEGY => "Служба вернула неизвестную стратегию".to_string(),
        ERR_START_FAILED => "Не удалось запустить обход: проверьте установку zapret2".to_string(),
        ERR_NOT_ALLOWED => "Служба не имеет прав на запуск обхода".to_string(),
        ERR_DNS_FAILED => "Не удалось переключить DNS на защищённый резолвер".to_string(),
        _ => format!("Ошибка службы: {code}"),
    }
}

/// The value of `key=value`, or `None` when the key is absent or empty.
/// The placeholder `-` means "no value" and is read as absent.
fn field(line: &str, key: &str) -> Option<String> {
    for part in line.split_whitespace() {
        if let Some((name, value)) = part.split_once('=') {
            if name == key && !value.is_empty() && value != "-" {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// The value of a `key=value` token, checked against the expected key.
fn value(token: Option<&str>, key: &str) -> Option<String> {
    let token = token?;
    let (name, value) = token.split_once('=')?;
    if name != key || value.is_empty() {
        return None;
    }
    Some(value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_are_parsed() {
        assert_eq!(Command::parse("ping"), Command::Ping);
        assert_eq!(Command::parse("status"), Command::Status);
        assert_eq!(Command::parse("enable"), Command::Enable);
        assert_eq!(Command::parse("disable"), Command::Disable);
        assert_eq!(Command::parse("rescan"), Command::Rescan);
        assert_eq!(Command::parse("stop"), Command::Stop);
        assert_eq!(Command::parse("apply strategy=fake_multisplit"),
            Command::Apply("fake_multisplit".into()));
        assert_eq!(Command::parse("set-bundle path=C:/zapret"),
            Command::SetBundle("C:/zapret".into()));
        assert_eq!(Command::parse("conflicts"), Command::Conflicts);
        assert_eq!(Command::parse("dns on"), Command::Dns(true));
        assert_eq!(Command::parse("dns off"), Command::Dns(false));
        assert!(matches!(Command::parse("dns"), Command::Unknown(_)));
        assert!(matches!(Command::parse("dns maybe"), Command::Unknown(_)));
    }

    #[test]
    fn the_conflict_list_round_trips() {
        let empty = Answer::Conflicts(Vec::new());
        assert_eq!(Answer::parse(&empty.encode()), empty);
        let some = Answer::Conflicts(vec!["winws.exe:3856".into(), "zapret.exe:100".into()]);
        let line = some.encode();
        assert!(line.starts_with("conflicts="));
        assert_eq!(Answer::parse(&line), some);
        // an empty list is not an error and not a state
        assert!(matches!(Answer::parse("conflicts="), Answer::Conflicts(list) if list.is_empty()));
    }

    #[test]
    fn broken_commands_are_unknown() {
        assert!(matches!(Command::parse("apply"), Command::Unknown(_)));
        assert!(matches!(Command::parse("apply strategy="), Command::Unknown(_)));
        assert!(matches!(Command::parse("apply other=fake_multisplit"), Command::Unknown(_)));
        assert!(matches!(Command::parse("rm -rf"), Command::Unknown(_)));
        assert!(matches!(Command::parse(""), Command::Unknown(_)));
    }

    #[test]
    fn answers_round_trip() {
        let answers = [
            Answer::Ok,
            Answer::State(State {
                strategy: Some("fake_multisplit".into()),
                verdict: Some("PASS".into()),
                latency_ms: 420,
                running: true,
                enabled: true,
                dns_enabled: true,
            }),
            Answer::State(State::default()),
            Answer::Selected {
                strategy: "fake_multisplit".into(),
                verdict: "PASS".into(),
                latency_ms: 420,
            },
            Answer::Error(ERR_BUNDLE_MISSING.into()),
        ];
        for answer in answers {
            let line = answer.encode();
            assert!(!line.contains('\n'), "the answer must be one line: {line}");
            assert_eq!(Answer::parse(&line), answer, "round trip failed for {line}");
        }
    }

    #[test]
    fn errors_are_recognised_before_anything_else() {
        let answer = Answer::parse("error=bundle-missing");
        assert_eq!(answer.error_code(), Some(ERR_BUNDLE_MISSING));
        assert!(error_text(ERR_BUNDLE_MISSING).contains("winws2"));
    }

    #[test]
    fn an_empty_state_is_read_as_absent() {
        let state = match Answer::parse("ok strategy=- verdict=- latency=0 running=0 enabled=0 dns=0") {
            Answer::State(state) => state,
            other => panic!("expected a state, got {other:?}"),
        };
        assert_eq!(state.strategy, None);
        assert_eq!(state.verdict, None);
        assert!(!state.running);
        assert!(!state.enabled);
        assert!(!state.dns_enabled);
    }

    #[test]
    fn the_dns_flag_is_read_from_the_state_line() {
        let state = match Answer::parse("ok strategy=- verdict=- latency=0 running=1 enabled=1 dns=1") {
            Answer::State(state) => state,
            other => panic!("expected a state, got {other:?}"),
        };
        assert!(state.dns_enabled);
        assert!(state.running);
    }
}
