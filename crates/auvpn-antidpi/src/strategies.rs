//! Anti-DPI strategy catalogue: pure data, no side effects.
//!
//! One representative per family (23 families). That is enough coverage for
//! the auto selection — the upstream catalogue holds 484 variants that differ
//! only in split positions and blob contents — and keeps the probe short.
//!
//! The argument vectors and the Golden/Silver family split come from the
//! Igareck AntiDPI strategy catalogue (GPL-3.0, (c) Igor Krauch). They are
//! combined into AGPL-3.0 AUVPN under the AGPL-3.0 §13 rule (see
//! `docs/anti-dpi.md` §8). Adapted: one variant per family, stable English
//! ids, short Russian labels for the UI.

/// One ready-to-run strategy: a `winws2.exe` argument vector plus the labels
/// the UI shows.
pub struct Strategy {
    /// Stable id, stored in the settings and in the cached selection.
    pub id: &'static str,
    /// Short Russian label for the UI.
    pub label: &'static str,
    /// Family chain, e.g. "fake + multisplit".
    pub chain: &'static str,
    /// Golden families are probed first: they survived more field testing.
    pub golden: bool,
    /// Requires `netsh interface tcp set global timestamps=enabled`.
    pub needs_timestamps: bool,
    /// Lua code that must run before the strategy: it prepares the blobs the
    /// strategy refers to. `None` for the strategies that need nothing.
    pub init: Option<&'static str>,
    /// `winws2.exe` arguments, in order.
    pub args: &'static [&'static str],
}

/// The catalogue, ordered the way the probe walks it: Golden first, then
/// Silver, each family in upstream order.
pub const STRATEGIES: &[Strategy] = &[
    Strategy {
        id: "fake_multisplit",
        label: "Фейк + разрыв ClientHello",
        chain: "fake + multisplit",
        golden: true,
        needs_timestamps: true,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1",
            "--lua-desync=multisplit:pos=1,midsld",
        ],
    },
    Strategy {
        id: "multisplit_multisplit",
        label: "Двойной разрыв ClientHello",
        chain: "multisplit + multisplit",
        golden: true,
        needs_timestamps: true,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=multisplit:blob=fake_default_tls:tcp_ts=-1000:pos=2:nodrop:repeats=1",
            "--lua-desync=multisplit:pos=1,midsld",
        ],
    },
    Strategy {
        id: "fake_multidisorder",
        label: "Фейк + обратный порядок",
        chain: "fake + multidisorder",
        golden: true,
        needs_timestamps: true,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1",
            "--lua-desync=multidisorder:pos=2,midsld:seqovl=1",
        ],
    },
    Strategy {
        id: "hostfakesplit_named",
        label: "Вставки в SNI (google.com)",
        chain: "hostfakesplit",
        golden: true,
        needs_timestamps: true,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=hostfakesplit:host=google.com:tcp_ts=-1000:repeats=1",
        ],
    },
    Strategy {
        id: "reasm_fake_multisplit",
        label: "Фейк из ClientHello + разрыв",
        chain: "real ClientHello + fake + multisplit",
        golden: true,
        needs_timestamps: true,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=reasm_data:tls_mod=sni=google.com:tcp_ts=-1000:repeats=1",
            "--lua-desync=multisplit:pos=1,midsld",
        ],
    },
    Strategy {
        id: "nullfake_multisplit",
        label: "Нулевой фейк + разрыв",
        chain: "fake + multisplit",
        golden: false,
        needs_timestamps: false,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=0x00000000:tcp_seq=-3000:repeats=1",
            "--lua-desync=multisplit:pos=1,midsld,1220",
        ],
    },
    Strategy {
        id: "multisplit_multisplit_seq",
        label: "Двойной разрыв (по SEQ)",
        chain: "multisplit + multisplit",
        golden: false,
        needs_timestamps: false,
        init: Some(
            "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')",
        ),
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=multisplit:blob=public_tls_pattern:tcp_seq=1000000:pos=2:nodrop:repeats=1",
            "--lua-desync=multisplit:pos=1,midsld",
        ],
    },
    Strategy {
        id: "fake_multidisorder_mod",
        label: "Фейк + обратный порядок (мусорный TLS)",
        chain: "fake + multidisorder",
        golden: false,
        needs_timestamps: true,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:tls_mod=rnd,dupsid,padencap:repeats=1",
            "--lua-desync=multidisorder:pos=2,midsld:seqovl=1",
        ],
    },
    Strategy {
        id: "hostfakesplit_md5",
        label: "Вставки в SNI (yandex.ru, MD5)",
        chain: "hostfakesplit",
        golden: false,
        needs_timestamps: false,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=hostfakesplit:host=yandex.ru:midhost=midsld:disorder_after:tcp_md5:repeats=1",
        ],
    },
    Strategy {
        id: "reasm_fake_multisplit_alt",
        label: "Фейк из ClientHello (тестовый SNI)",
        chain: "real ClientHello + fake + multisplit",
        golden: false,
        needs_timestamps: true,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=reasm_data:tls_mod=sni=9e1ca.test:tcp_ts=-1000:repeats=1",
            "--lua-desync=multisplit:pos=1,midsld",
        ],
    },
    Strategy {
        id: "fake_only",
        label: "Только фейк ClientHello",
        chain: "fake",
        golden: false,
        needs_timestamps: true,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:tcp_ack=-66000:tcp_ts_up:tls_mod=rnd,dupsid,padencap:repeats=1",
        ],
    },
    Strategy {
        id: "nullfake_fake_fakeddisorder",
        label: "Два фейка + перестановка",
        chain: "fake + fake + fakeddisorder",
        golden: false,
        needs_timestamps: false,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=0x00000000:tcp_seq=1000000:repeats=1",
            "--lua-desync=fake:blob=fake_default_tls:tcp_seq=1000000:tls_mod=rnd,dupsid:repeats=1",
            "--lua-desync=fakeddisorder:pos=1:tcp_seq=1000000",
        ],
    },
    Strategy {
        id: "nullfake_fake_multidisorder",
        label: "Два фейка + обратный порядок",
        chain: "fake + fake + multidisorder",
        golden: false,
        needs_timestamps: true,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=0x00000000:tcp_ack=-66000:tcp_ts_up:repeats=1",
            "--lua-desync=fake:blob=fake_default_tls:tcp_ack=-66000:tcp_ts_up:tls_mod=rnd,dupsid:repeats=1",
            "--lua-desync=multidisorder:pos=1,midsld",
        ],
    },
    Strategy {
        id: "nullfake_fake_multisplit",
        label: "Два фейка + разрыв",
        chain: "fake + fake + multisplit",
        golden: false,
        needs_timestamps: true,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=0x00000000:tcp_ts=-1000:repeats=1",
            "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:tls_mod=rnd,dupsid:repeats=1",
            "--lua-desync=multisplit:pos=1,midsld,1220",
        ],
    },
    Strategy {
        id: "fake_fakeddisorder",
        label: "Фейк + перестановка фейков",
        chain: "fake + fakeddisorder",
        golden: false,
        needs_timestamps: true,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:tls_mod=rnd,dupsid,padencap:repeats=1",
            "--lua-desync=fakeddisorder:pos=1:tcp_ts=-1000",
        ],
    },
    Strategy {
        id: "fake_fakedsplit",
        label: "Фейк + разрыв с нулевыми фейками",
        chain: "fake + fakedsplit",
        golden: false,
        needs_timestamps: false,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:tcp_md5:tls_mod=rnd,dupsid,padencap:repeats=1",
            "--lua-desync=fakedsplit:pos=sniext+4:tcp_md5",
        ],
    },
    Strategy {
        id: "fake_hostfakesplit",
        label: "Фейк + вставки в SNI",
        chain: "fake + hostfakesplit",
        golden: false,
        needs_timestamps: true,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:tls_mod=rnd,dupsid,padencap:repeats=1",
            "--lua-desync=hostfakesplit:disorder_after:nofake2:tcp_ts=-1000:repeats=1",
        ],
    },
    Strategy {
        id: "fake_tcpseg",
        label: "Фейк + лишний TCP-сегмент",
        chain: "fake + tcpseg",
        golden: false,
        needs_timestamps: true,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=fake:blob=fake_default_tls:tcp_ts=-1000:tls_mod=rnd,dupsid,padencap:repeats=1",
            "--lua-desync=tcpseg:pos=0,1:ip_id=rnd:repeats=1",
        ],
    },
    Strategy {
        id: "fakedsplit",
        label: "Разрыв с нулевыми фейками",
        chain: "fakedsplit",
        golden: false,
        needs_timestamps: true,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=fakedsplit:pos=host+1:tcp_ts=-1000",
        ],
    },
    Strategy {
        id: "hostfakesplit_random",
        label: "Вставки в SNI (случайный host)",
        chain: "hostfakesplit",
        golden: false,
        needs_timestamps: true,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=hostfakesplit:disorder_after:nofake2:tcp_ts=-1000:repeats=1",
        ],
    },
    Strategy {
        id: "multisplit_fakeddisorder",
        label: "Разрыв фейка + перестановка",
        chain: "multisplit + fakeddisorder",
        golden: false,
        needs_timestamps: false,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=multisplit:blob=fake_default_tls:ip_ttl=1:pos=2:nodrop:repeats=1",
            "--lua-desync=fakeddisorder:pos=sniext+4:ip_ttl=1",
        ],
    },
    Strategy {
        id: "tcpseg",
        label: "Только лишний TCP-сегмент",
        chain: "tcpseg",
        golden: false,
        needs_timestamps: false,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=tcpseg:pos=0,1:ip_id=rnd:repeats=1",
        ],
    },
    Strategy {
        id: "multisplit_bigprefix",
        label: "Большой префикс + разрыв",
        chain: "multisplit",
        golden: false,
        needs_timestamps: false,
        init: None,
        args: &[
            "--payload=tls_client_hello",
            "--lua-desync=multisplit:pos=1,midsld:seqovl=2048",
        ],
    },
];

/// Look up a strategy by its stable id.
pub fn by_id(id: &str) -> Option<&'static Strategy> {
    STRATEGIES.iter().find(|s| s.id == id)
}

/// The strategies that need TCP timestamps, in catalogue order.
pub fn needing_timestamps() -> impl Iterator<Item = &'static Strategy> {
    STRATEGIES.iter().filter(|s| s.needs_timestamps)
}

/// UI labels, in catalogue order — the picker model.
pub fn labels() -> Vec<String> {
    STRATEGIES.iter().map(|s| s.label.to_string()).collect()
}

/// Index of a strategy id in the catalogue; 0 when unknown.
pub fn index_of(id: &str) -> i32 {
    STRATEGIES.iter().position(|s| s.id == id).map(|i| i as i32).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalogue_is_unique_and_well_formed() {
        let mut ids = HashSet::new();
        for s in STRATEGIES {
            assert!(ids.insert(s.id), "duplicate strategy id {}", s.id);
            assert!(!s.label.is_empty());
            assert!(!s.chain.is_empty());
            assert!(!s.args.is_empty(), "{} has no arguments", s.id);
            assert_eq!(s.args[0], "--payload=tls_client_hello", "{} must carry the payload", s.id);
            assert!(
                s.args[1..].iter().all(|a| a.starts_with("--lua-desync=")),
                "{} may only use lua-desync handlers after the payload",
                s.id
            );
        }
        assert_eq!(STRATEGIES.len(), 23, "one representative per upstream family");
    }

    #[test]
    fn golden_families_come_first() {
        let golden: Vec<&str> = STRATEGIES.iter().filter(|s| s.golden).map(|s| s.id).collect();
        assert_eq!(golden.len(), 5, "upstream marks five families Golden");
        let first_silver = STRATEGIES.iter().position(|s| !s.golden).unwrap();
        assert!(STRATEGIES.iter().take(first_silver).all(|s| s.golden));
    }

    #[test]
    fn a_strategy_that_names_a_blob_has_the_init_that_builds_it() {
        for s in STRATEGIES {
            // `public_tls_pattern` is not a file and not a stock blob: the
            // strategy that uses it dies at startup without the init.
            let names_pattern = s.args.iter().any(|a| a.contains("blob=public_tls_pattern"));
            assert_eq!(names_pattern, s.init.is_some(), "{} and its init disagree", s.id);
            if let Some(init) = s.init {
                assert!(init.contains("public_tls_pattern"), "{}: init must build the blob", s.id);
            }
        }
    }

    #[test]
    fn lookup_and_labels_stay_in_sync() {
        assert_eq!(by_id("fake_multisplit").unwrap().chain, "fake + multisplit");
        assert!(by_id("nope").is_none());
        assert_eq!(labels().len(), STRATEGIES.len());
        // the index of a strategy is its position in the catalogue
        let idx = STRATEGIES.iter().position(|s| s.id == "tcpseg").unwrap() as i32;
        assert_eq!(index_of("tcpseg"), idx);
        assert_eq!(index_of("nope"), 0);
    }
}
