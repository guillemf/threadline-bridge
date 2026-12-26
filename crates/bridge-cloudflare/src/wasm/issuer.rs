//! The token issuer: `POST /v1/tokens` and `GET /v1/tokens/keys`, and the per-licence quota object.

use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use bridge_tokens::policy::{Refusal, Usage, MAX_PER_DRAW};
use bridge_tokens::{IssueError, Month, Verdict};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use worker::wasm_bindgen; // the macro below expands to paths through it
use worker::{
    durable_object, DurableObject, Env, Method, Request, RequestInit, Response, Result, SqlStorageValue, State,
};

use super::api::{json_reply, ApiError, ApiResult};
use super::keys::month_keys;
use super::namespaces::{stub, ISSUER};
use super::polar;
use super::runtime::system_now;

/// How many months ahead of the current one keys are published.
const MONTHS_PUBLISHED: u32 = 24;

#[derive(Deserialize)]
struct IssueRequest {
    licence_key: String,
    activation_id: String,
    month: String,
    blinded: Vec<String>,
}

#[derive(Serialize)]
struct Issued {
    month: String,
    signatures: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct Reservation {
    month: String,
    count: u32,
}

fn decode_blinded(items: &[String]) -> Result<Vec<Vec<u8>>, IssueError> {
    Usage::default()
        .after_draw(u32::try_from(items.len()).unwrap_or(u32::MAX))
        .map_err(IssueError::Policy)?;
    items
        .iter()
        .map(|item| match URL_SAFE_NO_PAD.decode(item) {
            Ok(bytes) if bytes.len() == 256 => Ok(bytes),
            _ => Err(IssueError::InvalidRequest),
        })
        .collect()
}

/// Issues blind signatures for one draw: checks the request, asks Polar, counts the draw
/// against the licence, then signs. The licence key is hashed at once and never stored or logged.
pub async fn issue(mut request: Request, env: &Env, now: u64) -> ApiResult<Response> {
    if request
        .headers()
        .get("content-length")?
        .and_then(|text| text.parse::<usize>().ok())
        .unwrap_or(0)
        > 64 * 1024
    {
        return Err(ApiError::Plain(413, "body_too_large"));
    }
    let body: IssueRequest = request.json().await.map_err(|_| IssueError::InvalidRequest)?;
    let month: Month = body.month.parse().map_err(|_| IssueError::InvalidRequest)?;
    if month != Month::containing(now) {
        return Err(IssueError::MonthNotIssuable.into());
    }
    let blinded = decode_blinded(&body.blinded)?;
    let keys = month_keys(env, month).ok_or(IssueError::KeyUnavailable)?;
    match polar::validate(env, &body.licence_key, &body.activation_id).await {
        Verdict::Granted => {}
        Verdict::Refused => return Err(IssueError::LicenceInvalid.into()),
        Verdict::Unavailable => return Err(IssueError::VendorUnavailable.into()),
    }
    reserve(env, &body.licence_key, month, blinded.len()).await?;
    let signatures = blinded
        .iter()
        .map(|message| {
            keys.secret
                .blind_sign(message)
                .map(|signature| URL_SAFE_NO_PAD.encode(signature))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| IssueError::Storage)?;
    json_reply(
        200,
        &Issued {
            month: month.to_string(),
            signatures,
        },
    )
}

/// Counts the draw in the licence's quota object, named by the key's hash.
async fn reserve(env: &Env, licence_key: &str, month: Month, count: usize) -> Result<(), ApiError> {
    let quota = stub(env, ISSUER, &hex::encode(Sha256::digest(licence_key.as_bytes())))?;
    let reservation = Reservation {
        month: month.to_string(),
        count: u32::try_from(count).unwrap_or(u32::MAX),
    };
    let mut init = RequestInit::new();
    init.with_method(Method::Post).with_body(Some(
        serde_json::to_string(&reservation)
            .map_err(|_| ApiError::Internal)?
            .into(),
    ));
    let mut reply = quota
        .fetch_with_request(Request::new_with_init("https://issuer.internal/reserve", &init)?)
        .await?;
    match reply.status_code() {
        200 => Ok(()),
        400 | 429 => Err(refusal_from(&reply.text().await?).into()),
        _ => Err(IssueError::Storage.into()),
    }
}

fn refusal_from(text: &str) -> IssueError {
    let refusals = [Refusal::DrawSize, Refusal::TooManyDraws, Refusal::MonthQuota];
    refusals
        .into_iter()
        .find(|refusal| text.contains(refusal.code()))
        .map_or(IssueError::Storage, IssueError::Policy)
}

/// `GET /v1/tokens/keys`: the public keys that are configured, from the previous month (still in
/// its grace) to two years ahead. The apps pin their own copy; this is for tooling.
pub fn keys(env: &Env, now: u64) -> ApiResult<Response> {
    let current = Month::containing(now);
    let previous = Month::containing(current.starts_at().saturating_sub(1));
    let published: Vec<_> = (0..=MONTHS_PUBLISHED + 1)
        .map(|offset| previous.plus(offset))
        .filter_map(|month| {
            let spki = month_keys(env, month)?.public.to_spki().ok()?;
            Some(json!({ "month": month.to_string(), "public_key": URL_SAFE_NO_PAD.encode(spki) }))
        })
        .collect();
    json_reply(200, &json!({ "keys": published }))
}

/// One licence's draw counts per month, in the object named by SHA-256 of the key. It holds the
/// month and two counters, never the key or an activation id, and deletes itself when the grace
/// of its last month ends, so nothing of an ended licence stays behind.
#[durable_object]
pub struct IssuerQuota {
    state: State,
}

impl DurableObject for IssuerQuota {
    fn new(state: State, _env: Env) -> Self {
        Self { state }
    }

    async fn fetch(&self, mut request: Request) -> Result<Response> {
        #[cfg(feature = "dev")]
        match request.path().as_str() {
            super::dev::QUOTA_STATE_PATH => return self.dev_state().await,
            super::dev::QUOTA_ALARM_PATH => return self.forget().await,
            _ => {}
        }
        let reservation: Reservation = request.json().await?;
        // Before the first write, so there is never a record without an end.
        self.drop_after(&reservation.month).await?;
        match self.reserve(&reservation)? {
            Ok(()) => Response::ok(""),
            Err(refusal) => Ok(Response::from_json(&json!({ "error": refusal.code() }))?
                .with_status(IssueError::Policy(refusal).http_status())),
        }
    }

    /// No draw since the last month's grace ended: forget the licence.
    async fn alarm(&self) -> Result<Response> {
        self.forget().await
    }
}

impl IssuerQuota {
    async fn forget(&self) -> Result<Response> {
        self.state.storage().delete_all().await?;
        Response::ok("")
    }

    fn run(&self, query: &str, params: Vec<SqlStorageValue>) -> Result<Vec<Vec<SqlStorageValue>>> {
        let cursor = self.state.storage().sql().exec(query, params)?;
        cursor.raw().collect()
    }

    /// Arranges for the record to delete itself when `month`'s grace ends. Each draw replaces the
    /// alarm, so a licence in use keeps its counts.
    async fn drop_after(&self, month: &str) -> Result<()> {
        let month: Month = month.parse().map_err(|_| worker::Error::from("month"))?;
        let wait = month.valid_until().saturating_sub(system_now()).max(1);
        self.state.storage().set_alarm(Duration::from_secs(wait)).await
    }

    /// When the alarm rings (Unix seconds) and how many tables are stored, for the tests.
    #[cfg(feature = "dev")]
    async fn dev_state(&self) -> Result<Response> {
        let alarm = self.state.storage().get_alarm().await?.map(|millis| millis / 1000);
        let tables = self
            .run("SELECT name FROM sqlite_master WHERE name = 'quota'", vec![])?
            .len();
        Response::from_json(&json!({ "alarm": alarm, "tables": tables }))
    }

    /// Counts the draw, or says which cap it would cross. Runs without awaiting, so it is atomic.
    fn reserve(&self, reservation: &Reservation) -> Result<std::result::Result<(), Refusal>> {
        let month = || SqlStorageValue::from(reservation.month.as_str());
        self.run(
            "CREATE TABLE IF NOT EXISTS quota (month TEXT PRIMARY KEY, draws INTEGER NOT NULL, tokens INTEGER NOT NULL)",
            vec![],
        )?;
        self.run("DELETE FROM quota WHERE month < ?", vec![month()])?;
        let rows = self.run("SELECT draws, tokens FROM quota WHERE month = ?", vec![month()])?;
        let used = rows.first().map_or(Usage::default(), |row| Usage {
            draws: count(row.first()),
            tokens: count(row.get(1)),
        });
        let after = match used.after_draw(reservation.count.min(MAX_PER_DRAW + 1)) {
            Ok(after) => after,
            Err(refusal) => return Ok(Err(refusal)),
        };
        self.run(
            "INSERT INTO quota (month, draws, tokens) VALUES (?1, ?2, ?3)
             ON CONFLICT (month) DO UPDATE SET draws = excluded.draws, tokens = excluded.tokens",
            vec![month(), i64::from(after.draws).into(), i64::from(after.tokens).into()],
        )?;
        Ok(Ok(()))
    }
}

fn count(value: Option<&SqlStorageValue>) -> u32 {
    match value {
        Some(SqlStorageValue::Integer(number)) => u32::try_from(*number).unwrap_or(u32::MAX),
        _ => 0,
    }
}
