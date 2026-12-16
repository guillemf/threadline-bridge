//! Typed token failures. The text is for operators; clients get a protocol code.

use thiserror::Error;

/// Why a token, a month or a key was refused.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TokenError {
    /// Not a `YYYY-MM` month.
    #[error("invalid month")]
    InvalidMonth,
    /// The text is not a token of the documented shape.
    #[error("malformed token")]
    Malformed,
    /// The signature does not verify under the month's key.
    #[error("bad signature")]
    BadSignature,
    /// The token's month is not within its validity period.
    #[error("token outside its validity period")]
    Expired,
    /// A key could not be read or used.
    #[error("invalid key")]
    InvalidKey,
    /// A blinded message could not be signed or finalised.
    #[error("blind signing failed")]
    Signing,
}
