//! Configuration from environment variables, with errors an operator can act on.

use std::net::SocketAddr;
use std::path::PathBuf;

use bridge_core::Limits;
use thiserror::Error;

const MIN_KEY_LEN: usize = 16;

/// Why the configuration is unusable.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    /// Neither key variable is set.
    #[error("set BRIDGE_ACCESS_KEY or BRIDGE_ACCESS_KEY_FILE to the operator access key")]
    MissingAccessKey,
    /// Both key variables are set.
    #[error("set only one of BRIDGE_ACCESS_KEY and BRIDGE_ACCESS_KEY_FILE")]
    AmbiguousAccessKey,
    /// The key is too short to resist guessing.
    #[error("the access key must be at least {MIN_KEY_LEN} characters")]
    ShortAccessKey,
    /// The key file could not be read.
    #[error("cannot read BRIDGE_ACCESS_KEY_FILE: {0}")]
    UnreadableKeyFile(String),
    /// A variable has a value that does not parse.
    #[error("{0} has an invalid value")]
    InvalidValue(&'static str),
}

/// Everything the binary needs to start.
pub struct Config {
    /// Address to listen on.
    pub listen: SocketAddr,
    /// SQLite database file.
    pub database: PathBuf,
    /// The operator access key. Never printed.
    pub access_key: String,
    /// Quotas and caps.
    pub limits: Limits,
}

impl Config {
    /// Reads the process environment.
    ///
    /// # Errors
    /// [`ConfigError`] describing the first problem found.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Reads configuration through `get`, so tests need no real environment.
    ///
    /// # Errors
    /// [`ConfigError`] describing the first problem found.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let defaults = Limits::default();
        let limits = Limits {
            max_mailboxes: Some(number(
                &get,
                "BRIDGE_MAX_MAILBOXES",
                defaults.max_mailboxes.unwrap_or(u64::MAX),
            )?),
            max_total_bytes: Some(number(
                &get,
                "BRIDGE_MAX_TOTAL_BYTES",
                defaults.max_total_bytes.unwrap_or(u64::MAX),
            )?),
            max_envelopes_per_mailbox: number(
                &get,
                "BRIDGE_MAX_ENVELOPES_PER_MAILBOX",
                defaults.max_envelopes_per_mailbox,
            )?,
            max_bytes_per_mailbox: number(&get, "BRIDGE_MAX_BYTES_PER_MAILBOX", defaults.max_bytes_per_mailbox)?,
            max_posts_per_day: number(&get, "BRIDGE_MAX_POSTS_PER_DAY", defaults.max_posts_per_day)?,
            max_requests_per_minute: number(&get, "BRIDGE_MAX_REQUESTS_PER_MINUTE", defaults.max_requests_per_minute)?,
            ..defaults
        };
        let listen = get("BRIDGE_LISTEN").unwrap_or_else(|| "0.0.0.0:8080".into());
        Ok(Self {
            listen: listen.parse().map_err(|_| ConfigError::InvalidValue("BRIDGE_LISTEN"))?,
            database: get("BRIDGE_DB").unwrap_or_else(|| "bridge.db".into()).into(),
            access_key: access_key(&get)?,
            limits,
        })
    }
}

fn number(get: &impl Fn(&str) -> Option<String>, name: &'static str, default: u64) -> Result<u64, ConfigError> {
    get(name).map_or(Ok(default), |text| {
        text.trim().parse().map_err(|_| ConfigError::InvalidValue(name))
    })
}

fn access_key(get: &impl Fn(&str) -> Option<String>) -> Result<String, ConfigError> {
    let key = match (get("BRIDGE_ACCESS_KEY"), get("BRIDGE_ACCESS_KEY_FILE")) {
        (Some(_), Some(_)) => return Err(ConfigError::AmbiguousAccessKey),
        (Some(key), None) => key,
        (None, Some(path)) => {
            std::fs::read_to_string(path).map_err(|e| ConfigError::UnreadableKeyFile(e.kind().to_string()))?
        }
        (None, None) => return Err(ConfigError::MissingAccessKey),
    };
    let key = key.trim().to_owned();
    if key.len() < MIN_KEY_LEN {
        return Err(ConfigError::ShortAccessKey);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |name| pairs.iter().find(|(k, _)| *k == name).map(|(_, v)| (*v).to_owned())
    }

    const KEY: &str = "0123456789abcdef";

    #[test]
    fn defaults_apply_when_only_the_key_is_set() {
        let config = Config::from_lookup(env(&[("BRIDGE_ACCESS_KEY", KEY)])).unwrap();
        assert_eq!(config.listen.port(), 8080);
        assert_eq!(config.limits, Limits::default());
    }

    #[test]
    fn a_missing_key_is_a_clear_error() {
        assert!(matches!(
            Config::from_lookup(env(&[])),
            Err(ConfigError::MissingAccessKey)
        ));
    }

    #[test]
    fn a_short_key_is_refused() {
        assert!(matches!(
            Config::from_lookup(env(&[("BRIDGE_ACCESS_KEY", "short")])),
            Err(ConfigError::ShortAccessKey)
        ));
    }

    #[test]
    fn both_key_sources_are_refused() {
        let both = env(&[("BRIDGE_ACCESS_KEY", KEY), ("BRIDGE_ACCESS_KEY_FILE", "/x")]);
        assert!(matches!(
            Config::from_lookup(both),
            Err(ConfigError::AmbiguousAccessKey)
        ));
    }

    #[test]
    fn the_key_file_is_read_and_trimmed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, format!("{KEY}\n")).unwrap();
        let path = path.to_str().unwrap().to_owned();
        let config = Config::from_lookup(move |name| (name == "BRIDGE_ACCESS_KEY_FILE").then(|| path.clone())).unwrap();
        assert_eq!(config.access_key, KEY);
    }

    #[test]
    fn a_bad_number_names_the_variable() {
        let bad = env(&[("BRIDGE_ACCESS_KEY", KEY), ("BRIDGE_MAX_MAILBOXES", "lots")]);
        assert!(matches!(
            Config::from_lookup(bad),
            Err(ConfigError::InvalidValue("BRIDGE_MAX_MAILBOXES"))
        ));
    }
}
