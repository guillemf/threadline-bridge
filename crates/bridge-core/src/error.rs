//! Typed errors. Each variant has a stable protocol `code` for clients to map to their own text.

use thiserror::Error;

/// A failure reported by a [`crate::MailboxStore`] adapter. The text is for operators only.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("storage failure: {0}")]
pub struct StoreError(pub String);

/// Everything a bridge operation can refuse or fail with.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BridgeError {
    /// The write authority refused the request (missing or wrong credential).
    #[error("write not authorised")]
    NotAuthorised,
    /// No valid signature over a live, unused challenge for this mailbox.
    #[error("challenge rejected")]
    ChallengeRejected,
    /// No mailbox has this id.
    #[error("mailbox not found")]
    MailboxNotFound,
    /// A mailbox with this id exists already.
    #[error("mailbox already exists")]
    MailboxExists,
    /// The verification key is not a valid Ed25519 public key.
    #[error("invalid verification key")]
    InvalidKey,
    /// The envelope is not exactly 1, 4, 16 or 64 KiB.
    #[error("envelope size is not a bucket size")]
    EnvelopeSizeInvalid,
    /// An acknowledgement must name between one and a page's worth of envelopes.
    #[error("acknowledgement batch size invalid")]
    AckBatchInvalid,
    /// The mailbox holds as many envelopes or bytes as its quota allows.
    #[error("mailbox quota reached")]
    MailboxQuota,
    /// The bridge as a whole is at its mailbox or byte cap.
    #[error("bridge capacity reached")]
    GlobalCap,
    /// The mailbox was not renewed within the posting window, so it takes no more posts.
    #[error("posting window closed")]
    PostingWindowClosed,
    /// The mailbox has received its daily allowance of envelopes.
    #[error("daily post quota reached")]
    DailyPostQuota,
    /// The mailbox received too many requests this minute.
    #[error("rate limited")]
    RateLimited,
    /// The mailbox already has the maximum number of live challenges.
    #[error("too many pending challenges")]
    TooManyChallenges,
    /// The storage adapter failed.
    #[error(transparent)]
    Storage(#[from] StoreError),
}

impl BridgeError {
    /// Stable machine-readable code sent to clients.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotAuthorised => "not_authorised",
            Self::ChallengeRejected => "challenge_rejected",
            Self::MailboxNotFound => "mailbox_not_found",
            Self::MailboxExists => "mailbox_exists",
            Self::InvalidKey => "invalid_key",
            Self::EnvelopeSizeInvalid => "envelope_size_invalid",
            Self::AckBatchInvalid => "ack_batch_invalid",
            Self::MailboxQuota => "mailbox_quota",
            Self::GlobalCap => "global_cap",
            Self::PostingWindowClosed => "posting_window_closed",
            Self::DailyPostQuota => "daily_post_quota",
            Self::RateLimited => "rate_limited",
            Self::TooManyChallenges => "too_many_challenges",
            Self::Storage(_) => "storage",
        }
    }
}
