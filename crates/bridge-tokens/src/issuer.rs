//! The issuer's decisions that need no I/O: how Polar's answer is read, and how each way a
//! draw can fail is reported.

use crate::policy::Refusal;

/// What the licence vendor said about a licence key and activation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// The licence is valid and activated.
    Granted,
    /// The vendor says no (unknown, revoked, disabled, expired, wrong activation).
    Refused,
    /// The vendor could not answer; the app retries later.
    Unavailable,
}

/// Reads Polar's `validate` reply: HTTP `status` and the `status` field of a 200 body.
#[must_use]
pub fn polar_verdict(http_status: u16, licence_status: Option<&str>) -> Verdict {
    match http_status {
        200 if licence_status == Some("granted") => Verdict::Granted,
        200 | 400..=499 if http_status != 429 => Verdict::Refused,
        _ => Verdict::Unavailable,
    }
}

/// Everything that stops a draw, each with a stable protocol code and HTTP status.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IssueError {
    /// The request is not shaped as documented.
    InvalidRequest,
    /// Only the current month is issuable.
    MonthNotIssuable,
    /// The vendor does not recognise the licence or activation.
    LicenceInvalid,
    /// The vendor could not be asked.
    VendorUnavailable,
    /// No key is configured for the month: an operator fault.
    KeyUnavailable,
    /// The licence's draw or month cap.
    Policy(Refusal),
    /// The quota record could not be read or written.
    Storage,
}

impl IssueError {
    /// Stable machine-readable code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::MonthNotIssuable => "month_not_issuable",
            Self::LicenceInvalid => "licence_invalid",
            Self::VendorUnavailable => "vendor_unavailable",
            Self::KeyUnavailable => "month_key_unavailable",
            Self::Policy(refusal) => refusal.code(),
            Self::Storage => "storage",
        }
    }

    /// HTTP status to answer with.
    #[must_use]
    pub fn http_status(self) -> u16 {
        match self {
            Self::InvalidRequest | Self::MonthNotIssuable | Self::Policy(Refusal::DrawSize) => 400,
            Self::LicenceInvalid => 401,
            Self::Policy(Refusal::TooManyDraws | Refusal::MonthQuota) => 429,
            Self::VendorUnavailable | Self::KeyUnavailable => 503,
            Self::Storage => 500,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_granted_licence_is_accepted() {
        assert_eq!(polar_verdict(200, Some("granted")), Verdict::Granted);
        for status in [Some("revoked"), Some("disabled"), None] {
            assert_eq!(polar_verdict(200, status), Verdict::Refused, "{status:?}");
        }
    }

    #[test]
    fn not_found_and_forbidden_refuse_while_throttling_and_outages_retry_later() {
        for refused in [400, 401, 403, 404, 422] {
            assert_eq!(polar_verdict(refused, None), Verdict::Refused, "{refused}");
        }
        for retry in [429, 500, 502, 503, 504, 0, 302] {
            assert_eq!(polar_verdict(retry, None), Verdict::Unavailable, "{retry}");
        }
    }

    #[test]
    fn each_failure_has_a_stable_code_and_status() {
        assert_eq!(
            (
                IssueError::LicenceInvalid.code(),
                IssueError::LicenceInvalid.http_status()
            ),
            ("licence_invalid", 401)
        );
        assert_eq!(IssueError::VendorUnavailable.http_status(), 503);
        assert_eq!(IssueError::Policy(Refusal::MonthQuota).http_status(), 429);
        assert_eq!(IssueError::Policy(Refusal::DrawSize).code(), "draw_size_invalid");
    }
}
