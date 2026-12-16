//! The Worker's front door: routes a request to the mailbox object or the issuer.

use bridge_core::{CreateMailboxRequest, MailboxId};
use worker::js_sys::Uint8Array;
use worker::{Env, Request, RequestInit, Response};

use super::api::{bad_request, method_of, ApiError, ApiResult};
use super::namespaces::{stub, MAILBOX};
use super::{issuer, runtime};
use crate::route::{self, Route, RouteError};

/// The largest body any route takes: the biggest envelope bucket (64 KiB).
const MAX_BODY: usize = 64 * 1024;

/// Entry point of every request.
pub async fn handle(request: Request, env: Env) -> ApiResult<Response> {
    let now = runtime::now(&env).await?;
    match route::parse(method_of(&request), &request.path()) {
        Ok(Route::Health) => Ok(Response::ok("ok")?),
        Ok(Route::IssueTokens) => issuer::issue(request, &env, now).await,
        Ok(Route::IssuerKeys) => issuer::keys(&env, now),
        Ok(Route::CreateMailbox) => create(request, &env, now).await,
        Ok(Route::Mailbox(id, _)) => relay(request, &env, &id, now).await,
        Err(RouteError::InvalidId) => Err(bad_request("invalid_id")),
        Err(RouteError::NotFound) => not_found(request, &env, now).await,
    }
}

#[cfg(not(feature = "dev"))]
#[allow(clippy::unused_async)] // same signature as the dev build
async fn not_found(_request: Request, _env: &Env, _now: u64) -> ApiResult<Response> {
    Err(ApiError::Plain(404, "not_found"))
}

#[cfg(feature = "dev")]
async fn not_found(request: Request, env: &Env, now: u64) -> ApiResult<Response> {
    match super::dev::handle(request, env, now).await {
        Some(reply) => reply,
        None => Err(ApiError::Plain(404, "not_found")),
    }
}

fn too_large(request: &Request) -> bool {
    let length = request.headers().get("content-length").ok().flatten();
    length
        .and_then(|text| text.parse::<usize>().ok())
        .is_some_and(|bytes| bytes > MAX_BODY)
}

/// Sends the request to the object that owns the mailbox. The id names the object, so a request
/// for an unknown mailbox reaches an empty object that answers without storing anything.
async fn relay(request: Request, env: &Env, id: &MailboxId, now: u64) -> ApiResult<Response> {
    if too_large(&request) {
        return Err(ApiError::Plain(413, "body_too_large"));
    }
    #[cfg(feature = "dev")]
    super::dev::note_mailbox(env, id).await?;
    let owner = stub(env, MAILBOX, &id.to_string())?;
    Ok(owner.fetch_with_request(with_time(request, now)?).await?)
}

/// A create request names its mailbox only in the body, so the Worker reads the id from it and
/// passes the same bytes on.
async fn create(mut request: Request, env: &Env, now: u64) -> ApiResult<Response> {
    if too_large(&request) {
        return Err(ApiError::Plain(413, "body_too_large"));
    }
    let bytes = request.bytes().await?;
    let body: CreateMailboxRequest = serde_json::from_slice(&bytes).map_err(|_| bad_request("invalid_request"))?;
    let id: MailboxId = body.mailbox_id.parse().map_err(|_| bad_request("invalid_id"))?;
    let mut init = RequestInit::new();
    init.with_method(worker::Method::Post)
        .with_headers(request.headers().clone())
        .with_body(Some(Uint8Array::from(bytes.as_slice()).into()));
    let relayed = Request::new_with_init(request.url()?.as_ref(), &init)?;
    #[cfg(feature = "dev")]
    super::dev::note_mailbox(env, &id).await?;
    let owner = stub(env, MAILBOX, &id.to_string())?;
    Ok(owner.fetch_with_request(with_time(relayed, now)?).await?)
}

/// Production objects read the system clock themselves.
#[cfg(not(feature = "dev"))]
#[allow(clippy::unnecessary_wraps)] // same signature as the dev build
fn with_time(request: Request, _now: u64) -> worker::Result<Request> {
    Ok(request)
}

/// The dev build tells objects the (movable) time in a header.
#[cfg(feature = "dev")]
#[allow(clippy::needless_pass_by_value)] // same signature as the production build
fn with_time(request: Request, now: u64) -> worker::Result<Request> {
    let mut request = request.clone_mut()?;
    request.headers_mut()?.set(super::dev::NOW_HEADER, &now.to_string())?;
    Ok(request)
}
