//! Quotas, caps and lifetimes. Every value is configurable by the adapter.

use crate::types::Timestamp;

/// Per-mailbox quotas, global caps and lifetimes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Envelopes one mailbox may hold unacknowledged.
    pub max_envelopes_per_mailbox: u64,
    /// Bytes one mailbox may hold unacknowledged.
    pub max_bytes_per_mailbox: u64,
    /// Mailboxes the bridge may hold in total; `None` for no global cap (the hosted bridge,
    /// where tokens bound the total).
    pub max_mailboxes: Option<u64>,
    /// Bytes the bridge may hold in total; `None` for no global cap.
    pub max_total_bytes: Option<u64>,
    /// Seconds after its last renewal that a mailbox still accepts posts; `None` turns the
    /// window off (self-host). Reads, acks and deletes are never affected.
    pub posting_window_secs: Option<Timestamp>,
    /// Envelopes one mailbox may receive per UTC day.
    pub max_posts_per_day: u64,
    /// Requests of any kind one mailbox may receive per minute. Counted per mailbox, never
    /// per client address.
    pub max_requests_per_minute: u64,
    /// Seconds an unacknowledged envelope lives.
    pub envelope_ttl_secs: Timestamp,
    /// Seconds a challenge nonce stays valid.
    pub challenge_ttl_secs: Timestamp,
    /// Live challenges one mailbox may have outstanding.
    pub max_pending_challenges: u64,
    /// Largest page a list request may return.
    pub max_list_page: usize,
}

impl Limits {
    /// The hosted bridge: posts need a renewal in the last 48 hours, and no global caps because
    /// tokens bound the total. Everything else is as [`Limits::default`].
    #[must_use]
    pub fn hosted() -> Self {
        Self {
            max_mailboxes: None,
            max_total_bytes: None,
            posting_window_secs: Some(48 * 60 * 60),
            ..Self::default()
        }
    }
}

impl Default for Limits {
    /// Spike §3.4 defaults: 500 envelopes and 5 MiB per mailbox, 14 days TTL.
    fn default() -> Self {
        Self {
            max_envelopes_per_mailbox: 500,
            max_bytes_per_mailbox: 5 * 1024 * 1024,
            max_mailboxes: Some(10_000),
            max_total_bytes: Some(1024 * 1024 * 1024),
            posting_window_secs: None,
            max_posts_per_day: 500,
            max_requests_per_minute: 60,
            envelope_ttl_secs: 14 * 24 * 60 * 60,
            challenge_ttl_secs: 60,
            max_pending_challenges: 16,
            max_list_page: 100,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hosted_limits_window_posts_and_leave_the_totals_uncapped() {
        let hosted = Limits::hosted();
        assert_eq!(hosted.posting_window_secs, Some(48 * 3600));
        assert_eq!((hosted.max_mailboxes, hosted.max_total_bytes), (None, None));
        assert_eq!(hosted.max_posts_per_day, Limits::default().max_posts_per_day);
        assert_eq!(hosted.envelope_ttl_secs, 14 * 24 * 3600);
    }
}
