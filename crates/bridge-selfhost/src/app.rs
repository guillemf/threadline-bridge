//! The HTTP API. Handlers only translate: parse, call the core, map the result.

use std::sync::{Arc, Mutex, PoisonError};

use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use bridge_core::{
    Bridge, BridgeError, Challenge, Clock, CreateMailboxRequest, EnvelopeId, EnvelopeList, MailboxId, MailboxKeys,
    PostedEnvelope, SignedChallenge, BUCKET_SIZES,
};
use serde::Deserialize;

use crate::authority::AccessKeyAuthority;
use crate::runtime::OsEntropy;
use crate::store::SqliteStore;

/// The bridge as the self-host adapter assembles it.
pub type SelfHostBridge = Bridge<SqliteStore, AccessKeyAuthority, Arc<dyn Clock + Send + Sync>, OsEntropy>;
/// One bridge behind one lock: the core expects operations to be serialised.
pub type SharedBridge = Arc<Mutex<SelfHostBridge>>;

const NONCE_HEADER: &str = "x-bridge-nonce";
const SIGNATURE_HEADER: &str = "x-bridge-signature";

/// Builds the router. It is deliberately not given connection info, so no handler can see
/// the peer address.
pub fn router(bridge: SharedBridge) -> Router {
    let max_body = BUCKET_SIZES[BUCKET_SIZES.len() - 1];
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/v1/mailboxes", post(create_mailbox))
        .route("/v1/mailboxes/{id}", delete(delete_mailbox))
        .route("/v1/mailboxes/{id}/challenge", post(challenge))
        .route("/v1/mailboxes/{id}/renew", post(renew_mailbox))
        .route("/v1/mailboxes/{id}/envelopes", post(post_envelope).get(list_envelopes))
        .route("/v1/mailboxes/{id}/ack", post(acknowledge))
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(bridge)
}

/// A core error, or a request the core never saw.
struct ApiError(Result<BridgeError, &'static str>);

impl From<BridgeError> for ApiError {
    fn from(error: BridgeError) -> Self {
        Self(Ok(error))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = match self.0 {
            Err(code) => (StatusCode::BAD_REQUEST, code),
            Ok(error) => {
                if let BridgeError::Storage(_) = error {
                    tracing::error!("storage failure");
                }
                (status_of(&error), error.code())
            }
        };
        (status, Json(serde_json::json!({ "error": code }))).into_response()
    }
}

fn status_of(error: &BridgeError) -> StatusCode {
    match error {
        BridgeError::NotAuthorised | BridgeError::ChallengeRejected => StatusCode::UNAUTHORIZED,
        BridgeError::PostingWindowClosed => StatusCode::FORBIDDEN,
        BridgeError::MailboxNotFound => StatusCode::NOT_FOUND,
        BridgeError::MailboxExists => StatusCode::CONFLICT,
        BridgeError::InvalidKey | BridgeError::EnvelopeSizeInvalid | BridgeError::AckBatchInvalid => {
            StatusCode::BAD_REQUEST
        }
        BridgeError::MailboxQuota
        | BridgeError::TooManyChallenges
        | BridgeError::DailyPostQuota
        | BridgeError::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        BridgeError::GlobalCap => StatusCode::SERVICE_UNAVAILABLE,
        BridgeError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

// shortcut: SQLite runs on the async worker under the lock; operations are sub-millisecond
// at these sizes. Move to spawn_blocking if the bridge ever serves heavy traffic.
fn run<T>(
    bridge: &SharedBridge,
    op: impl FnOnce(&mut SelfHostBridge) -> Result<T, BridgeError>,
) -> Result<T, ApiError> {
    let mut guard = bridge.lock().unwrap_or_else(PoisonError::into_inner);
    Ok(op(&mut guard)?)
}

fn mailbox_id(text: &str) -> Result<MailboxId, ApiError> {
    text.parse().map_err(|_| ApiError(Err("invalid_id")))
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// Creation credential: `Authorization: Bearer <access key>`. Header only.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    header_text(headers, header::AUTHORIZATION.as_str())?.strip_prefix("Bearer ")
}

/// Delivery credential: `Authorization: Capability <base64url>`. Header only.
fn capability(headers: &HeaderMap) -> Option<&str> {
    header_text(headers, header::AUTHORIZATION.as_str())?.strip_prefix("Capability ")
}

fn proof(headers: &HeaderMap) -> Result<SignedChallenge, ApiError> {
    Ok(SignedChallenge::parse(
        header_text(headers, NONCE_HEADER),
        header_text(headers, SIGNATURE_HEADER),
    )?)
}

fn parse_keys(request: &CreateMailboxRequest) -> Result<MailboxKeys, ApiError> {
    let bad = || ApiError(Err("invalid_request"));
    let mut keys = MailboxKeys {
        verification_key: [0; 32],
        delivery_verifier: [0; 32],
    };
    hex::decode_to_slice(&request.verification_key, &mut keys.verification_key).map_err(|_| bad())?;
    hex::decode_to_slice(&request.delivery_verifier, &mut keys.delivery_verifier).map_err(|_| bad())?;
    Ok(keys)
}

async fn create_mailbox(
    State(bridge): State<SharedBridge>,
    headers: HeaderMap,
    Json(request): Json<CreateMailboxRequest>,
) -> Result<StatusCode, ApiError> {
    let (id, keys) = (mailbox_id(&request.mailbox_id)?, parse_keys(&request)?);
    run(&bridge, |b| b.create_mailbox(bearer(&headers), &id, &keys))?;
    Ok(StatusCode::CREATED)
}

async fn renew_mailbox(
    State(bridge): State<SharedBridge>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let (id, proof) = (mailbox_id(&id)?, proof(&headers)?);
    run(&bridge, |b| b.renew_mailbox(bearer(&headers), &id, &proof))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn post_envelope(
    State(bridge): State<SharedBridge>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<PostedEnvelope>), ApiError> {
    let id = mailbox_id(&id)?;
    let posted = run(&bridge, |b| b.post(capability(&headers), &id, &body))?;
    Ok((StatusCode::CREATED, Json(posted)))
}

async fn challenge(State(bridge): State<SharedBridge>, Path(id): Path<String>) -> Result<Json<Challenge>, ApiError> {
    let id = mailbox_id(&id)?;
    Ok(Json(run(&bridge, |b| b.challenge(&id))?))
}

#[derive(Deserialize)]
struct ListParams {
    after: Option<EnvelopeId>,
    limit: Option<usize>,
}

async fn list_envelopes(
    State(bridge): State<SharedBridge>,
    Path(id): Path<String>,
    Query(params): Query<ListParams>,
    headers: HeaderMap,
) -> Result<Json<EnvelopeList>, ApiError> {
    let (id, proof) = (mailbox_id(&id)?, proof(&headers)?);
    Ok(Json(run(&bridge, |b| {
        b.list(&id, &proof, params.after.unwrap_or(0), params.limit)
    })?))
}

#[derive(Deserialize)]
struct AckBody {
    ids: Vec<EnvelopeId>,
}

async fn acknowledge(
    State(bridge): State<SharedBridge>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<AckBody>,
) -> Result<StatusCode, ApiError> {
    let (id, proof) = (mailbox_id(&id)?, proof(&headers)?);
    run(&bridge, |b| b.acknowledge(&id, &body.ids, &proof))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_mailbox(
    State(bridge): State<SharedBridge>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let (id, proof) = (mailbox_id(&id)?, proof(&headers)?);
    run(&bridge, |b| b.delete_mailbox(&id, &proof))?;
    Ok(StatusCode::NO_CONTENT)
}
