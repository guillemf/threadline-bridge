//! When a mailbox object's next expiry pass is due. Pure, so a host test pins the 14 days.

use bridge_core::{Limits, Timestamp};

/// When the mailbox is over: after its last renewal it takes posts for the window, and its last
/// envelope lives one TTL more. Past that it holds nothing and will take nothing.
#[must_use]
pub fn dead_at(limits: &Limits, renewed_at: Timestamp) -> Timestamp {
    renewed_at + limits.posting_window_secs.unwrap_or(0) + limits.envelope_ttl_secs
}

/// When the next expiry pass is due: as the oldest envelope expires, or when the mailbox is over.
#[must_use]
pub fn next_alarm(limits: &Limits, renewed_at: Timestamp, oldest: Option<Timestamp>) -> Timestamp {
    let dead_at = dead_at(limits, renewed_at);
    oldest.map_or(dead_at, |oldest| dead_at.min(oldest + limits.envelope_ttl_secs))
}

/// Whether the alarm must be set to ring at `due`: there is none, or it rings later. An alarm
/// that is soon enough is left alone, so most posts write no alarm.
#[must_use]
pub fn rings_too_late(current: Option<Timestamp>, due: Timestamp) -> bool {
    current.is_none_or(|current| due < current)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 24 * 60 * 60;
    const CREATED: Timestamp = 1_000_000;

    #[test]
    fn an_empty_mailbox_is_next_looked_at_when_it_is_over() {
        assert_eq!(next_alarm(&Limits::hosted(), CREATED, None), CREATED + 16 * DAY);
    }

    #[test]
    fn an_envelope_is_dropped_fourteen_days_after_it_arrived() {
        let arrived = CREATED + 60;
        assert_eq!(
            next_alarm(&Limits::hosted(), CREATED, Some(arrived)),
            arrived + 14 * DAY
        );
    }

    #[test]
    fn a_renewal_does_not_extend_an_envelope_already_held() {
        let (arrived, renewed) = (CREATED + 60, CREATED + 10 * DAY);
        assert_eq!(
            next_alarm(&Limits::hosted(), renewed, Some(arrived)),
            arrived + 14 * DAY
        );
    }

    #[test]
    fn the_alarm_only_ever_moves_earlier() {
        let due = CREATED + 14 * DAY;
        assert!(rings_too_late(None, due), "no alarm");
        assert!(rings_too_late(Some(due + 1), due), "later than due");
        assert!(!rings_too_late(Some(due), due), "on time: no write");
        assert!(!rings_too_late(Some(due - 1), due), "earlier: no write");
    }
}
