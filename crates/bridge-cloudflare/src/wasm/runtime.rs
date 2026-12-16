//! Time and entropy for the Worker.

use bridge_core::{Clock, Entropy};
use worker::{Date, Env, Request, Result};

/// The time of the request being served, in seconds. One value per request, so every check
/// inside it agrees.
pub struct RequestClock(pub u64);

impl Clock for RequestClock {
    fn now(&self) -> u64 {
        self.0
    }
}

/// `crypto.getRandomValues`, through `getrandom`'s wasm backend.
pub struct WebEntropy;

impl Entropy for WebEntropy {
    fn fill(&self, buffer: &mut [u8]) {
        // No usable randomness means no safe nonces; trapping is the only safe answer.
        if getrandom::fill(buffer).is_err() {
            std::process::abort();
        }
    }
}

/// Workers time in milliseconds, as the core's seconds.
pub fn system_now() -> u64 {
    Date::now().as_millis() / 1000
}

/// The time to use for a request arriving at the Worker. Production: the system clock.
#[cfg(not(feature = "dev"))]
#[allow(clippy::unused_async)] // same signature as the dev build, which asks the dev clock
pub async fn now(_env: &Env) -> Result<u64> {
    Ok(system_now())
}

/// The time to use for a request arriving at the Worker: the system clock plus the dev offset.
#[cfg(feature = "dev")]
pub async fn now(env: &Env) -> Result<u64> {
    Ok(system_now() + super::dev::offset(env).await?)
}

/// The time a Durable Object serves a request at: what the Worker decided.
#[cfg(not(feature = "dev"))]
pub fn request_now(_request: &Request) -> u64 {
    system_now()
}

/// The time a Durable Object serves a request at: what the Worker decided, passed in a header.
#[cfg(feature = "dev")]
pub fn request_now(request: &Request) -> u64 {
    request
        .headers()
        .get(super::dev::NOW_HEADER)
        .ok()
        .flatten()
        .and_then(|text| text.parse().ok())
        .unwrap_or_else(system_now)
}
