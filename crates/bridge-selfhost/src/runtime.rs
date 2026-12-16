//! Wiring: system clock, OS entropy, bridge assembly, expiry timer and shutdown signal.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bridge_core::{Bridge, Clock, Entropy, StoreError};

use crate::app::{SelfHostBridge, SharedBridge};
use crate::authority::AccessKeyAuthority;
use crate::config::Config;
use crate::store::SqliteStore;

/// Wall-clock time. Lives here, not in the core, so the core stays testable.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    }
}

/// Operating-system randomness.
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&self, buffer: &mut [u8]) {
        // No usable randomness means no safe nonces; stopping is the only safe answer.
        if getrandom::fill(buffer).is_err() {
            std::process::abort();
        }
    }
}

/// Builds the shared bridge for a configuration.
///
/// # Errors
/// [`StoreError`] when the database cannot be opened.
pub fn build(config: &Config) -> Result<SharedBridge, StoreError> {
    let store = SqliteStore::open(&config.database)?;
    let authority = AccessKeyAuthority::new(&config.access_key);
    let bridge: SelfHostBridge = Bridge::new(
        store,
        authority,
        Arc::new(SystemClock),
        OsEntropy,
        config.limits.clone(),
    );
    Ok(Arc::new(Mutex::new(bridge)))
}

/// Runs the expiry pass once a minute, forever.
pub async fn expire_periodically(bridge: SharedBridge) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tick.tick().await;
        let result = bridge.lock().unwrap_or_else(PoisonError::into_inner).expire();
        if let Err(error) = result {
            tracing::error!(code = error.code(), "expiry pass failed");
        }
    }
}

/// Resolves on Ctrl-C or, on Unix, SIGTERM (what `docker stop` sends).
pub async fn shutdown_signal() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => tokio::select! { () = interrupt => {}, _ = term.recv() => {} },
            Err(_) => interrupt.await,
        }
    }
    #[cfg(not(unix))]
    interrupt.await;
}
