//! Replies and request parsing shared by the Worker and its Durable Objects.

use bridge_core::{BridgeError, EnvelopeId, MailboxKeys, SignedChallenge, StoreError};
use bridge_tokens::IssueError;
use serde::Serialize;
use serde_json::json;
use worker::{console_error, Method, Request, Response};

use crate::route;
use crate::status::status_of;

/// Everything a handler can fail with; each becomes `{"error": code}` and a status.
#[derive(Debug)]
pub enum ApiError {
    /// A refusal from the core.
    Bridge(BridgeError),
    /// A refusal from the issuer.
    Issue(IssueError),
    /// A request the core never saw: status and code.
    Plain(u16, &'static str),
    /// Something broke; the detail is not sent.
    Internal,
}

/// A handler's result.
pub type ApiResult<T> = Result<T, ApiError>;

impl From<BridgeError> for ApiError {
    fn from(error: BridgeError) -> Self {
        Self::Bridge(error)
    }
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        Self::Bridge(error.into())
    }
}

impl From<IssueError> for ApiError {
    fn from(error: IssueError) -> Self {
        Self::Issue(error)
    }
}

impl From<worker::Error> for ApiError {
    fn from(_: worker::Error) -> Self {
        Self::Internal
    }
}

impl ApiError {
    /// The error reply. Internal detail is never put in it, and never in a log: only a fixed line.
    pub fn into_response(self) -> worker::Result<Response> {
        let (status, code) = match self {
            Self::Bridge(error) => (status_of(&error), error.code()),
            Self::Issue(error) => (error.http_status(), error.code()),
            Self::Plain(status, code) => (status, code),
            Self::Internal => (500, "internal"),
        };
        if status >= 500 {
            console_error!("request failed with status {status}");
        }
        Ok(Response::from_json(&json!({ "error": code }))?.with_status(status))
    }
}

/// A 400 with a code, for a body or header that is not as documented.
pub fn bad_request(code: &'static str) -> ApiError {
    ApiError::Plain(400, code)
}

/// A JSON reply with a status.
pub fn json_reply(status: u16, body: &impl Serialize) -> ApiResult<Response> {
    Ok(Response::from_json(body)?.with_status(status))
}

/// An empty reply with a status.
pub fn empty_reply(status: u16) -> ApiResult<Response> {
    Ok(Response::empty()?.with_status(status))
}

/// The request's method in the routing table's terms.
pub fn method_of(request: &Request) -> route::Method {
    match request.method() {
        Method::Get => route::Method::Get,
        Method::Post => route::Method::Post,
        Method::Delete => route::Method::Delete,
        _ => route::Method::Other,
    }
}

fn header(request: &Request, name: &str) -> Option<String> {
    request.headers().get(name).ok().flatten()
}

/// `Authorization: Bearer <credential>`. Header only; a query parameter is never read.
pub fn bearer(request: &Request) -> Option<String> {
    header(request, "authorization")?
        .strip_prefix("Bearer ")
        .map(str::to_owned)
}

/// `Authorization: Capability <base64url>`.
pub fn capability(request: &Request) -> Option<String> {
    header(request, "authorization")?
        .strip_prefix("Capability ")
        .map(str::to_owned)
}

/// The nonce and signature headers of a signed request.
pub fn proof(request: &Request) -> ApiResult<SignedChallenge> {
    let nonce = header(request, "x-bridge-nonce");
    let signature = header(request, "x-bridge-signature");
    Ok(SignedChallenge::parse(nonce.as_deref(), signature.as_deref())?)
}

/// The `after` and `limit` query parameters of a list request.
pub fn list_window(request: &Request) -> ApiResult<(EnvelopeId, Option<usize>)> {
    let url = request.url()?;
    let mut after = 0;
    let mut limit = None;
    for (name, value) in url.query_pairs() {
        match name.as_ref() {
            "after" => after = value.parse().map_err(|_| bad_request("invalid_request"))?,
            "limit" => limit = Some(value.parse().map_err(|_| bad_request("invalid_request"))?),
            _ => {}
        }
    }
    Ok((after, limit))
}

/// Decodes the two hex fields of a create request.
pub fn parse_keys(verification_key: &str, delivery_verifier: &str) -> ApiResult<MailboxKeys> {
    let mut keys = MailboxKeys {
        verification_key: [0; 32],
        delivery_verifier: [0; 32],
    };
    hex::decode_to_slice(verification_key, &mut keys.verification_key).map_err(|_| bad_request("invalid_request"))?;
    hex::decode_to_slice(delivery_verifier, &mut keys.delivery_verifier).map_err(|_| bad_request("invalid_request"))?;
    Ok(keys)
}
