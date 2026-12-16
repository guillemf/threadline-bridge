//! Spent-token lists: one Durable Object per (month, shard), so a token works once across
//! every mailbox and no single object holds a month's tokens.

use std::time::Duration;

use bridge_tokens::Month;
use worker::wasm_bindgen; // the macro below expands to paths through it
use worker::{durable_object, DurableObject, Env, Request, Response, Result, SqlStorageValue, State};

use super::api::{bad_request, empty_reply, ApiError, ApiResult};
use super::runtime::system_now;

/// One list of spent token ids.
#[durable_object]
pub struct SpentTokens {
    state: State,
}

impl DurableObject for SpentTokens {
    fn new(state: State, _env: Env) -> Self {
        Self { state }
    }

    async fn fetch(&self, request: Request) -> Result<Response> {
        match self.serve(request).await {
            Ok(reply) => Ok(reply),
            Err(error) => error.into_response(),
        }
    }

    /// The month's grace has passed: every token in this list is invalid anyway, so drop it all.
    async fn alarm(&self) -> Result<Response> {
        self.state.storage().delete_all().await?;
        Response::ok("")
    }
}

impl SpentTokens {
    async fn serve(&self, mut request: Request) -> ApiResult<Response> {
        let path = request.path();
        #[cfg(feature = "dev")]
        if let Some(month) = path.strip_prefix(super::dev::EXPIRE_SPENT_PREFIX) {
            return self.expire_if_past(month, super::runtime::request_now(&request)).await;
        }
        let month = path.strip_prefix("/redeem/").ok_or(ApiError::Plain(404, "not_found"))?;
        let month: Month = month.parse().map_err(|_| bad_request("invalid_request"))?;
        let id = request.text().await?;
        if id.len() != 64 || hex::decode(&id).is_err() {
            return Err(bad_request("invalid_request"));
        }
        if !self.insert(&id)? {
            return Err(ApiError::Plain(409, "spent"));
        }
        self.drop_after(month).await?;
        empty_reply(200)
    }

    /// Records the id. `false` when it was there already: the token was spent before.
    fn insert(&self, id: &str) -> ApiResult<bool> {
        let sql = self.state.storage().sql();
        sql.exec("CREATE TABLE IF NOT EXISTS spent (id TEXT PRIMARY KEY)", None)?
            .raw()
            .for_each(drop);
        let cursor = sql.exec(
            "INSERT INTO spent (id) VALUES (?) ON CONFLICT (id) DO NOTHING RETURNING id",
            vec![SqlStorageValue::from(id)],
        )?;
        Ok(cursor.raw().count() > 0)
    }

    /// Arranges for the list to delete itself when the month's grace ends.
    async fn drop_after(&self, month: Month) -> ApiResult<()> {
        let storage = self.state.storage();
        if storage.get_alarm().await?.is_none() {
            let wait = month.valid_until().saturating_sub(system_now()).max(1);
            storage.set_alarm(Duration::from_secs(wait)).await?;
        }
        Ok(())
    }

    #[cfg(feature = "dev")]
    async fn expire_if_past(&self, month: &str, now: u64) -> ApiResult<Response> {
        let month: Month = month.parse().map_err(|_| bad_request("invalid_request"))?;
        if now >= month.valid_until() {
            self.state.storage().delete_alarm().await?;
            self.state.storage().delete_all().await?;
        }
        empty_reply(204)
    }
}
