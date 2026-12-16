//! Shared protocol test suite for bridge adapters.
// This crate is test code: it panics on any deviation by design, so the panics/must_use docs
// lints add nothing.
#![allow(
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::return_self_not_must_use
)]

//!
//! An adapter implements [`Harness`] (start a fresh bridge, move its clock, run its expiry
//! pass) and invokes [`protocol_suite!`]; every scenario then runs against it over real HTTP.
//! The self-host adapter and the Cloudflare adapter run the same scenarios, so they cannot drift.

mod client;
pub mod scenarios;

pub use client::{Client, Reply, TestMailbox};

/// What an adapter must give the suite. One harness is one fresh, empty bridge.
pub trait Harness {
    /// Base URL of the running bridge, without a trailing slash.
    fn base_url(&self) -> String;
    /// A write credential the bridge accepts. Called once per use: a reusable key returns the
    /// same string every time, a token bridge mints a fresh single-use token.
    fn write_credential(&self) -> String;
    /// Whether a credential works only once (tokens) rather than repeatedly (an access key).
    fn single_use_credentials(&self) -> bool {
        false
    }
    /// The limits the bridge was started with.
    fn limits(&self) -> bridge_core::Limits;
    /// Moves the bridge's clock forward.
    fn advance_clock(&self, secs: u64);
    /// Runs the expiry pass now (the timer or alarm, made deterministic).
    fn run_expiry(&self);
}

/// Declares one `#[test]` per scenario, each building a fresh harness with `$make`.
///
/// `protocol_suite!(optional $make)` takes a `$make` that returns `Option<harness>`: a test whose
/// harness is `None` (the adapter needs a running server that is not configured) prints why and
/// passes without running.
#[macro_export]
macro_rules! protocol_suite {
    ($make:expr) => {
        $crate::scenario_names!(run_scenarios($make));
    };
    (optional $make:expr) => {
        $crate::scenario_names!(run_optional_scenarios($make));
    };
}

/// The scenario list, written once and handed to another macro.
#[doc(hidden)]
#[macro_export]
macro_rules! scenario_names {
    ($callback:ident($($args:tt)*)) => {
        $crate::$callback!($($args)*;
            an_envelope_is_deleted_after_acknowledgement,
            unacknowledged_envelopes_expire,
            only_the_mailbox_key_can_read,
            a_full_group_can_still_rotate,
            creating_a_mailbox_needs_the_access_key,
            posting_needs_the_mailbox_delivery_capability_not_the_access_key,
            an_envelope_that_is_not_a_bucket_size_is_refused,
            a_duplicate_mailbox_id_is_refused,
            a_mailbox_stops_accepting_at_its_envelope_quota,
            a_mailbox_is_deleted_by_its_key,
            a_signature_for_reading_cannot_delete_the_mailbox,
            a_signature_for_reading_cannot_acknowledge,
            a_batch_acknowledgement_leaves_the_skipped_envelope_readable,
            a_reused_write_credential_is_refused,
            renewal_needs_a_valid_challenge_and_credential,
            posts_are_refused_after_the_posting_window_lapses,
            the_daily_post_quota_is_enforced,
            a_mailbox_is_rate_limited_per_minute
        );
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! run_scenarios {
    ($make:expr; $($name:ident),+) => {
        $( #[test] fn $name() { $crate::scenarios::$name(&$make); } )+
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! run_optional_scenarios {
    ($make:expr; $($name:ident),+) => {
        $( #[test] fn $name() {
            match $make {
                Some(harness) => $crate::scenarios::$name(&harness),
                None => eprintln!("skipped {}: the adapter's server is not configured", stringify!($name)),
            }
        } )+
    };
}
