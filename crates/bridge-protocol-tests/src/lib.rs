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
    /// The operator access key (or equivalent write credential) the bridge accepts.
    fn access_key(&self) -> String;
    /// The limits the bridge was started with.
    fn limits(&self) -> bridge_core::Limits;
    /// Moves the bridge's clock forward.
    fn advance_clock(&self, secs: u64);
    /// Runs the expiry pass now (the timer or alarm, made deterministic).
    fn run_expiry(&self);
}

/// Declares one `#[test]` per scenario, each building a fresh harness with `$make`.
#[macro_export]
macro_rules! protocol_suite {
    ($make:expr) => {
        $crate::protocol_suite!(@tests $make;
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
            a_signature_for_reading_cannot_acknowledge
        );
    };
    (@tests $make:expr; $($name:ident),+) => {
        $( #[test] fn $name() { $crate::scenarios::$name(&$make); } )+
    };
}
