//! Checking and spending write tokens on the mailbox side.

use bridge_core::{BridgeError, Timestamp, WriteAuthority};
use bridge_tokens::Token;
use worker::{Env, Method, Request, RequestInit};

use super::api::{ApiError, ApiResult};
use super::keys::month_keys;
use super::namespaces::{stub, SPENT};

/// Proof that a token was spent by this request. Only [`redeem`] makes one.
pub struct Spent(());

/// Reads a bearer credential as a token and checks its month, validity and signature. Spends
/// nothing: a caller does that only after everything else about the request checked out.
pub fn check(env: &Env, credential: Option<&str>, now: Timestamp) -> ApiResult<Token> {
    let refused = || ApiError::Bridge(BridgeError::NotAuthorised);
    let token = Token::decode(credential.ok_or_else(refused)?).map_err(|_| refused())?;
    let keys = month_keys(env, token.month).ok_or_else(refused)?;
    keys.public.verify(token.month, &token, now).map_err(|_| refused())?;
    Ok(token)
}

/// Spends the token in its spent-token object. Succeeds once per token across the whole bridge.
pub async fn redeem(env: &Env, token: &Token) -> ApiResult<Spent> {
    let list = stub(env, SPENT, &token.spent_list())?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post).with_body(Some(token.id().hex().into()));
    let url = format!("https://spent.internal/redeem/{}", token.month);
    let reply = list.fetch_with_request(Request::new_with_init(&url, &init)?).await?;
    match reply.status_code() {
        200 => Ok(Spent(())),
        409 => Err(ApiError::Bridge(BridgeError::NotAuthorised)),
        _ => Err(ApiError::Internal),
    }
}

/// The write authority of a request: refuses everything unless it holds proof of a spent token.
///
/// The core's [`WriteAuthority`] is synchronous, but spending a token calls another object, which
/// is not. So the handler checks the token, runs the checks that must come first (the renewal
/// proof, a free id), spends the token with [`redeem`], and only then runs the core with
/// [`TokenAuthority::spent`]. See the README.
pub enum TokenAuthority {
    /// No token was spent: any write is refused.
    None,
    /// A token was spent by this request.
    Spent,
}

impl TokenAuthority {
    /// An authority for a request that has spent its token.
    pub fn spent(_proof: Spent) -> Self {
        Self::Spent
    }
}

impl WriteAuthority for TokenAuthority {
    fn authorise(&mut self, _credential: Option<&str>, _now: Timestamp) -> Result<(), BridgeError> {
        match self {
            Self::Spent => Ok(()),
            Self::None => Err(BridgeError::NotAuthorised),
        }
    }
}
