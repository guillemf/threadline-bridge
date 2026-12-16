//! The token a client presents, and its wire encoding.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};

use crate::error::TokenError;
use crate::month::Month;

/// Bytes of an RSA-2048 signature.
pub const SIGNATURE_LEN: usize = 256;
const MONTH_LEN: usize = 7;
/// Bytes of a token on the wire, before base64url.
pub const WIRE_LEN: usize = MONTH_LEN + 32 + 32 + SIGNATURE_LEN;
/// Number of spent-token shards per month.
pub const SHARDS: u8 = 16;

/// A signed token: RFC 9474 RSABSSA-SHA384-PSS-Randomized over `randomizer ‖ message`, made
/// under the key of `month`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Token {
    /// Month whose key signed it.
    pub month: Month,
    /// RFC 9474 message randomizer, chosen by the client when it blinds.
    pub randomizer: [u8; 32],
    /// The 32 random bytes the client chose and the issuer never saw.
    pub message: [u8; 32],
    /// The unblinded signature.
    pub signature: [u8; SIGNATURE_LEN],
}

/// What identifies a token for single use: SHA-256 of `month ‖ randomizer ‖ message`. The
/// signature is left out so no other encoding of the same signed message can be spent again.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TokenId(pub [u8; 32]);

impl Token {
    /// Base64url (no padding) of `month (7 ASCII) ‖ randomizer ‖ message ‖ signature`.
    #[must_use]
    pub fn encode(&self) -> String {
        let bytes = [
            self.month.to_string().as_bytes(),
            &self.randomizer,
            &self.message,
            &self.signature,
        ]
        .concat();
        URL_SAFE_NO_PAD.encode(bytes)
    }

    /// Parses the wire form.
    ///
    /// # Errors
    /// [`TokenError::Malformed`] for anything that is not exactly one token,
    /// [`TokenError::InvalidMonth`] for a bad month prefix.
    pub fn decode(text: &str) -> Result<Self, TokenError> {
        let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|_| TokenError::Malformed)?;
        if bytes.len() != WIRE_LEN {
            return Err(TokenError::Malformed);
        }
        let (month, rest) = bytes.split_at(MONTH_LEN);
        let month = std::str::from_utf8(month)
            .map_err(|_| TokenError::InvalidMonth)?
            .parse()?;
        let (randomizer, rest) = rest.split_at(32);
        let (message, signature) = rest.split_at(32);
        Ok(Self {
            month,
            randomizer: randomizer.try_into().map_err(|_| TokenError::Malformed)?,
            message: message.try_into().map_err(|_| TokenError::Malformed)?,
            signature: signature.try_into().map_err(|_| TokenError::Malformed)?,
        })
    }

    /// Name of the spent-token list that holds this token: `YYYY-MM:<shard in hex>`. A month's
    /// lists can be dropped whole once the month's grace has passed.
    #[must_use]
    pub fn spent_list(&self) -> String {
        format!("{}:{:x}", self.month, self.id().shard())
    }

    /// The single-use identity.
    #[must_use]
    pub fn id(&self) -> TokenId {
        let mut hash = Sha256::new();
        hash.update(self.month.to_string());
        hash.update(self.randomizer);
        hash.update(self.message);
        TokenId(hash.finalize().into())
    }
}

impl TokenId {
    /// Which of the month's [`SHARDS`] spent lists holds this token.
    #[must_use]
    pub fn shard(&self) -> u8 {
        self.0[0] % SHARDS
    }

    /// Lowercase hex.
    #[must_use]
    pub fn hex(&self) -> String {
        hex::encode(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(first: u8) -> Token {
        Token {
            month: "2026-12".parse().unwrap(),
            randomizer: [first; 32],
            message: [2; 32],
            signature: [3; SIGNATURE_LEN],
        }
    }

    #[test]
    fn a_token_survives_its_wire_form() {
        let token = sample(1);
        assert_eq!(Token::decode(&token.encode()), Ok(token));
    }

    #[test]
    fn anything_but_one_whole_token_is_malformed() {
        let wire = sample(1).encode();
        for bad in ["", "!!!", &wire[1..], &format!("{wire}AA"), &wire[..wire.len() - 4]] {
            assert!(Token::decode(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_token_is_listed_under_its_month_and_shard() {
        let token = sample(1);
        let name = token.spent_list();
        assert_eq!(name, format!("2026-12:{:x}", token.id().shard()));
    }

    #[test]
    fn the_id_ignores_the_signature_and_the_shard_is_below_sixteen() {
        let mut other = sample(1);
        other.signature = [9; SIGNATURE_LEN];
        assert_eq!(other.id(), sample(1).id());
        assert_ne!(sample(2).id(), sample(1).id());
        assert!((0..=255u8).all(|n| sample(n).id().shard() < SHARDS));
    }
}
