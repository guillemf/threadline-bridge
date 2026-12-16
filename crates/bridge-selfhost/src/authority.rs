//! Write authority backed by one operator access key.

use std::fmt;

use bridge_core::{BridgeError, WriteAuthority};
use subtle::ConstantTimeEq;

/// Authorises writes that present the operator's access key.
pub struct AccessKeyAuthority {
    key: Vec<u8>,
}

impl AccessKeyAuthority {
    /// Wraps the operator's key.
    #[must_use]
    pub fn new(key: &str) -> Self {
        Self {
            key: key.as_bytes().to_vec(),
        }
    }
}

// shortcut: `ct_eq` on slices of different length returns early, so only the key's length
// can leak by timing; hash both sides first if that ever matters.
impl WriteAuthority for AccessKeyAuthority {
    fn authorise(&self, credential: Option<&str>) -> Result<(), BridgeError> {
        match credential {
            Some(given) if bool::from(given.as_bytes().ct_eq(&self.key)) => Ok(()),
            _ => Err(BridgeError::NotAuthorised),
        }
    }
}

impl fmt::Debug for AccessKeyAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessKeyAuthority(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_key_is_authorised() {
        let authority = AccessKeyAuthority::new("correct-horse-battery");
        assert!(authority.authorise(Some("correct-horse-battery")).is_ok());
        for wrong in [
            None,
            Some(""),
            Some("correct-horse-batter"),
            Some("correct-horse-batteryy"),
            Some("Correct-horse-battery"),
        ] {
            assert_eq!(authority.authorise(wrong), Err(BridgeError::NotAuthorised), "{wrong:?}");
        }
    }

    #[test]
    fn the_key_never_shows_in_debug_output() {
        let text = format!("{:?}", AccessKeyAuthority::new("super-secret-key-value"));
        assert!(!text.contains("super-secret"));
    }
}
