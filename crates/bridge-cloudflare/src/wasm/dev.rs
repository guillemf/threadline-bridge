//! The development test surface. Compiled only with the `dev` feature, which the production
//! build never enables: a movable clock, a manual expiry pass and a token mint with the dev key.
//! Every path starts with `/__dev/`; `just cf-check` proves the release wasm contains none of it.

use bridge_core::MailboxId;
use bridge_tokens::{Month, PendingToken, SHARDS};
use serde::Deserialize;
use serde_json::json;
use worker::wasm_bindgen; // the macro below expands to paths through it
use worker::{durable_object, DurableObject, Env, Method, Request, RequestInit, Response, Result, State};

use super::api::{bad_request, json_reply, ApiError, ApiResult};
use super::keys::month_keys;
use super::namespaces::{stub, ISSUER, MAILBOX, SPENT};

/// Header the Worker uses to tell objects the time of a request.
pub const NOW_HEADER: &str = "x-bridge-dev-now";
/// Path a mailbox object runs its expiry pass on.
pub const EXPIRE_PATH: &str = "/__dev/expire";
/// Path prefix a spent-token object drops itself on.
pub const EXPIRE_SPENT_PREFIX: &str = "/__dev/expire/";
/// Path a licence's quota object reports its alarm and stored tables on.
pub const QUOTA_STATE_PATH: &str = "/__dev/quota/state";
/// Path a licence's quota object runs its alarm on.
pub const QUOTA_ALARM_PATH: &str = "/__dev/quota/alarm";
/// Path a mailbox object reports its alarm on.
pub const MAILBOX_ALARM_PATH: &str = "/__dev/mailbox/alarm";
const CONTROL: &str = "DEV";

/// The dev clock offset and the ids the test surface has seen.
#[durable_object]
pub struct DevControl {
    state: State,
}

impl DurableObject for DevControl {
    fn new(state: State, _env: Env) -> Self {
        Self { state }
    }

    async fn fetch(&self, mut request: Request) -> Result<Response> {
        let storage = self.state.storage();
        let path = request.path();
        match path.as_str() {
            "/offset" => Response::from_json(&json!(storage.get::<u64>("offset").await?.unwrap_or(0))),
            "/reset" => {
                storage.put("offset", 0_u64).await?;
                Response::ok("")
            }
            "/advance" => {
                let secs: u64 = request.text().await?.parse().map_err(|_| worker::Error::from("secs"))?;
                let offset = storage.get::<u64>("offset").await?.unwrap_or(0) + secs;
                storage.put("offset", offset).await?;
                Response::from_json(&json!(offset))
            }
            "/note" => {
                let (kind, value) = request
                    .text()
                    .await?
                    .split_once(' ')
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .unwrap_or_default();
                let mut known: Vec<String> = storage.get(&kind).await?.unwrap_or_default();
                if !known.contains(&value) {
                    known.push(value);
                    storage.put(&kind, known).await?;
                }
                Response::ok("")
            }
            "/known" => Response::from_json(&json!({
                "mailboxes": storage.get::<Vec<String>>("mailbox").await?.unwrap_or_default(),
                "months": storage.get::<Vec<String>>("month").await?.unwrap_or_default(),
            })),
            _ => Response::error("not found", 404),
        }
    }
}

async fn control(env: &Env, path: &str, body: Option<String>) -> Result<Response> {
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    if let Some(body) = body {
        init.with_body(Some(body.into()));
    }
    let request = Request::new_with_init(&format!("https://dev.internal{path}"), &init)?;
    stub(env, CONTROL, "dev")?.fetch_with_request(request).await
}

/// Seconds the dev clock is ahead of the system clock.
pub async fn offset(env: &Env) -> Result<u64> {
    control(env, "/offset", None).await?.json().await
}

/// Remembers a mailbox so the manual expiry pass can reach it (objects cannot be listed).
pub async fn note_mailbox(env: &Env, id: &MailboxId) -> ApiResult<()> {
    control(env, "/note", Some(format!("mailbox {id}"))).await?;
    Ok(())
}

#[derive(Deserialize)]
struct Known {
    mailboxes: Vec<String>,
    months: Vec<String>,
}

#[derive(Deserialize)]
struct Query {
    secs: Option<u64>,
    month: Option<String>,
    licence: Option<String>,
    mailbox: Option<String>,
}

/// Serves `/__dev/...`; `None` when the path is not one.
pub async fn handle(request: Request, env: &Env, now: u64) -> Option<ApiResult<Response>> {
    let path = request.path();
    let query: Query = request.query().ok()?;
    let reply = match (request.method(), path.strip_prefix("/__dev/")?) {
        (Method::Get, "now") => json_reply(200, &json!({ "now": now })),
        (Method::Post, "clock/advance") => advance(env, query.secs).await,
        (Method::Post, "clock/reset") => {
            let reset = control(env, "/reset", None).await;
            reset
                .map(drop)
                .map_err(ApiError::from)
                .and_then(|()| json_reply(200, &json!({ "offset": 0 })))
        }
        (Method::Post, "expire") => expire(env, now).await,
        (Method::Post, "quota/state") => quota(env, query.licence, QUOTA_STATE_PATH).await,
        (Method::Post, "quota/alarm") => quota(env, query.licence, QUOTA_ALARM_PATH).await,
        (Method::Post, "mailbox/alarm") => mailbox_alarm(env, query.mailbox).await,
        (Method::Post, "token") => mint(env, query.month, now).await,
        _ => return None,
    };
    Some(reply)
}

async fn advance(env: &Env, secs: Option<u64>) -> ApiResult<Response> {
    let secs = secs.ok_or_else(|| bad_request("invalid_request"))?;
    let offset: u64 = control(env, "/advance", Some(secs.to_string())).await?.json().await?;
    json_reply(200, &json!({ "offset": offset }))
}

/// Runs the expiry pass on every mailbox and spent list the surface has seen, at `now`.
async fn expire(env: &Env, now: u64) -> ApiResult<Response> {
    let known: Known = control(env, "/known", None).await?.json().await?;
    for id in &known.mailboxes {
        timed(&stub(env, MAILBOX, id)?, "/__dev/expire", now).await?;
    }
    for month in &known.months {
        for shard in 0..SHARDS {
            timed(
                &stub(env, SPENT, &format!("{month}:{shard:x}"))?,
                &format!("/__dev/expire/{month}"),
                now,
            )
            .await?;
        }
    }
    json_reply(200, &json!({ "mailboxes": known.mailboxes.len() }))
}

async fn timed(object: &worker::Stub, path: &str, now: u64) -> Result<()> {
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    let mut request = Request::new_with_init(&format!("https://dev.internal{path}"), &init)?;
    request.headers_mut()?.set(NOW_HEADER, &now.to_string())?;
    object.fetch_with_request(request).await.map(drop)
}

/// Calls `path` on the quota object of the licence whose key hashes to `licence`.
async fn quota(env: &Env, licence: Option<String>, path: &str) -> ApiResult<Response> {
    let licence = licence.ok_or_else(|| bad_request("invalid_request"))?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    let request = Request::new_with_init(&format!("https://dev.internal{path}"), &init)?;
    Ok(stub(env, ISSUER, &licence)?.fetch_with_request(request).await?)
}

/// Asks a mailbox object when its alarm rings.
async fn mailbox_alarm(env: &Env, mailbox: Option<String>) -> ApiResult<Response> {
    let mailbox = mailbox.ok_or_else(|| bad_request("invalid_request"))?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    let request = Request::new_with_init(&format!("https://dev.internal{MAILBOX_ALARM_PATH}"), &init)?;
    Ok(stub(env, MAILBOX, &mailbox)?.fetch_with_request(request).await?)
}

/// Mints a valid single-use token for `month` (default: the current one) with the dev key, with
/// no licence check, so the protocol suite has credentials without Polar.
async fn mint(env: &Env, month: Option<String>, now: u64) -> ApiResult<Response> {
    let month: Month = match month {
        Some(text) => text.parse().map_err(|_| bad_request("invalid_request"))?,
        None => Month::containing(now),
    };
    let keys = month_keys(env, month).ok_or(ApiError::Plain(503, "month_key_unavailable"))?;
    let (pending, blinded) = PendingToken::blind(month, &keys.public).map_err(|_| ApiError::Internal)?;
    let signature = keys.secret.blind_sign(&blinded).map_err(|_| ApiError::Internal)?;
    let token = pending
        .finalize(&keys.public, signature)
        .map_err(|_| ApiError::Internal)?;
    control(env, "/note", Some(format!("month {month}"))).await?;
    json_reply(200, &json!({ "token": token.encode() }))
}
