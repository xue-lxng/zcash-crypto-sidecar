use std::{net::SocketAddr, num::NonZeroUsize, time::Duration};

#[derive(Debug, Clone)]
pub struct Config {
    /// `BIND_ADDR`, default `127.0.0.1:8080`. The API has no auth: the Docker image's `0.0.0.0` relies on network isolation.
    pub bind_addr: SocketAddr,
    /// `MAX_BODY_MB`: max request body in MiB (default `10`).
    pub max_body_bytes: usize,
    /// `KEY_CACHE_SIZE`: max parsed viewing keys kept in memory (default `10000`).
    pub key_cache_size: u64,
    /// `REQUEST_TIMEOUT_SECS`: per-request timeout (default `30`).
    pub request_timeout: Duration,
    /// `MAX_KEYS_PER_REQUEST`: max viewing keys in one scan/decrypt request (default `1000`).
    pub max_keys_per_request: usize,
    /// `MAX_SCAN_WORK`: max trial decryptions (outputs × IVKs) per heavy request; default `500000` ≈ 12 s on one core.
    pub max_scan_work: u64,
    /// `CRYPTO_CONCURRENCY`: crypto pool size and the cap on concurrent heavy and light jobs, each (default: CPU count).
    pub crypto_concurrency: usize,
    /// `LOG_FORMAT`: `text` (default) or `json`.
    pub log_json: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8080)),
            max_body_bytes: 10 * 1024 * 1024,
            key_cache_size: 10_000,
            request_timeout: Duration::from_secs(30),
            max_keys_per_request: 1_000,
            max_scan_work: 500_000,
            crypto_concurrency: std::thread::available_parallelism()
                .map(NonZeroUsize::get)
                .unwrap_or(2),
            log_json: false,
        }
    }
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let mut cfg = Config::default();

        if let Some(v) = get("BIND_ADDR") {
            cfg.bind_addr = v
                .parse()
                .map_err(|e| format!("BIND_ADDR={v:?} is not a socket address: {e}"))?;
        }
        if let Some(mb) = parse_num::<usize>(&get, "MAX_BODY_MB")? {
            if mb == 0 || mb > 1024 {
                return Err("MAX_BODY_MB must be in 1..=1024".into());
            }
            cfg.max_body_bytes = mb * 1024 * 1024;
        }
        if let Some(n) = parse_num::<u64>(&get, "KEY_CACHE_SIZE")? {
            cfg.key_cache_size = n;
        }
        if let Some(s) = parse_num::<u64>(&get, "REQUEST_TIMEOUT_SECS")? {
            if s == 0 {
                return Err("REQUEST_TIMEOUT_SECS must be > 0".into());
            }
            cfg.request_timeout = Duration::from_secs(s);
        }
        if let Some(n) = parse_num::<usize>(&get, "MAX_KEYS_PER_REQUEST")? {
            if n == 0 {
                return Err("MAX_KEYS_PER_REQUEST must be > 0".into());
            }
            cfg.max_keys_per_request = n;
        }
        if let Some(n) = parse_num::<u64>(&get, "MAX_SCAN_WORK")? {
            if n == 0 {
                return Err("MAX_SCAN_WORK must be > 0".into());
            }
            cfg.max_scan_work = n;
        }
        if let Some(n) = parse_num::<usize>(&get, "CRYPTO_CONCURRENCY")? {
            if n == 0 {
                return Err("CRYPTO_CONCURRENCY must be > 0".into());
            }
            cfg.crypto_concurrency = n;
        }
        if let Some(v) = get("LOG_FORMAT") {
            cfg.log_json = match v.to_ascii_lowercase().as_str() {
                "json" => true,
                "text" | "" => false,
                other => {
                    return Err(format!(
                        "LOG_FORMAT must be 'text' or 'json', got {other:?}"
                    ))
                }
            };
        }
        Ok(cfg)
    }
}

fn parse_num<T: std::str::FromStr>(
    get: &impl Fn(&str) -> Option<String>,
    key: &str,
) -> Result<Option<T>, String>
where
    T::Err: std::fmt::Display,
{
    match get(key) {
        None => Ok(None),
        Some(v) if v.trim().is_empty() => Ok(None),
        Some(v) => v
            .trim()
            .parse::<T>()
            .map(Some)
            .map_err(|e| format!("{key}={v:?} is invalid: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    #[test]
    fn defaults() {
        let cfg = Config::from_lookup(lookup(&[])).unwrap();
        // Loopback unless the deployment opts in (the Docker image sets 0.0.0.0).
        assert_eq!(cfg.bind_addr.to_string(), "127.0.0.1:8080");
        assert_eq!(cfg.max_body_bytes, 10 * 1024 * 1024);
        assert_eq!(cfg.key_cache_size, 10_000);
        assert_eq!(cfg.request_timeout, Duration::from_secs(30));
        assert_eq!(cfg.max_keys_per_request, 1_000);
        assert_eq!(cfg.max_scan_work, 500_000);
        assert!(cfg.crypto_concurrency >= 1);
        assert!(!cfg.log_json);
    }

    #[rstest::rstest]
    #[case::bind_addr("BIND_ADDR", "nope")]
    #[case::body_zero("MAX_BODY_MB", "0")]
    #[case::body_too_big("MAX_BODY_MB", "1025")]
    #[case::body_not_a_number("MAX_BODY_MB", "abc")]
    #[case::timeout_zero("REQUEST_TIMEOUT_SECS", "0")]
    #[case::keys_zero("MAX_KEYS_PER_REQUEST", "0")]
    #[case::work_zero("MAX_SCAN_WORK", "0")]
    #[case::work_negative("MAX_SCAN_WORK", "-1")]
    #[case::concurrency_zero("CRYPTO_CONCURRENCY", "0")]
    #[case::concurrency_not_a_number("CRYPTO_CONCURRENCY", "abc")]
    #[case::log_format_unknown("LOG_FORMAT", "yaml")]
    fn invalid_setting_is_rejected_naming_the_variable(#[case] var: &str, #[case] value: &str) {
        let err = Config::from_lookup(lookup(&[(var, value)])).unwrap_err();
        assert!(err.contains(var), "{err}");
    }

    #[test]
    fn body_limit_upper_bound_is_accepted() {
        let cfg = Config::from_lookup(lookup(&[("MAX_BODY_MB", "1024")])).unwrap();
        assert_eq!(cfg.max_body_bytes, 1024 * 1024 * 1024);
    }

    #[test]
    fn crypto_settings_are_read() {
        let cfg = Config::from_lookup(lookup(&[
            ("MAX_SCAN_WORK", "7"),
            ("CRYPTO_CONCURRENCY", "3"),
            ("REQUEST_TIMEOUT_SECS", "5"),
            ("MAX_KEYS_PER_REQUEST", "9"),
        ]))
        .unwrap();
        assert_eq!(cfg.max_scan_work, 7);
        assert_eq!(cfg.crypto_concurrency, 3);
        assert_eq!(cfg.request_timeout, Duration::from_secs(5));
        assert_eq!(cfg.max_keys_per_request, 9);
    }

    #[test]
    fn overrides_and_errors() {
        let cfg = Config::from_lookup(lookup(&[
            ("BIND_ADDR", "127.0.0.1:9000"),
            ("MAX_BODY_MB", "2"),
            ("KEY_CACHE_SIZE", "5"),
            ("LOG_FORMAT", "json"),
        ]))
        .unwrap();
        assert_eq!(cfg.bind_addr.port(), 9000);
        assert_eq!(cfg.max_body_bytes, 2 * 1024 * 1024);
        assert_eq!(cfg.key_cache_size, 5);
        assert!(cfg.log_json);
    }
}
