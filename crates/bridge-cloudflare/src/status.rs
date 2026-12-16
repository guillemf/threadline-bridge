//! How a core error becomes an HTTP status. Pure, so a host test pins the table.

use bridge_core::BridgeError;

/// HTTP status for a [`BridgeError`]; the same table as the self-host adapter.
#[must_use]
pub fn status_of(error: &BridgeError) -> u16 {
    match error {
        BridgeError::NotAuthorised | BridgeError::ChallengeRejected => 401,
        BridgeError::PostingWindowClosed => 403,
        BridgeError::MailboxNotFound => 404,
        BridgeError::MailboxExists => 409,
        BridgeError::InvalidKey | BridgeError::EnvelopeSizeInvalid | BridgeError::AckBatchInvalid => 400,
        BridgeError::MailboxQuota
        | BridgeError::TooManyChallenges
        | BridgeError::DailyPostQuota
        | BridgeError::RateLimited => 429,
        BridgeError::GlobalCap => 503,
        BridgeError::Storage(_) => 500,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge_core::StoreError;

    #[test]
    fn statuses_match_the_documented_routes() {
        assert_eq!(status_of(&BridgeError::NotAuthorised), 401);
        assert_eq!(status_of(&BridgeError::PostingWindowClosed), 403);
        assert_eq!(status_of(&BridgeError::MailboxExists), 409);
        assert_eq!(status_of(&BridgeError::RateLimited), 429);
        assert_eq!(status_of(&BridgeError::Storage(StoreError(String::new()))), 500);
    }
}
