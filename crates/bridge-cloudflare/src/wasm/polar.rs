//! Asking Polar whether a licence is valid, through its keyless validate endpoint (ADR-0033).

use bridge_tokens::{polar_verdict, Verdict};
use serde::Deserialize;
use serde_json::json;
use worker::{Env, Fetch, Headers, Method, Request, RequestInit};

#[derive(Deserialize)]
struct Validated {
    status: Option<String>,
}

/// Validates a licence key and activation for the organisation. Nothing here is logged: the
/// key is a credential. A transport failure is [`Verdict::Unavailable`], never a refusal.
pub async fn validate(env: &Env, licence_key: &str, activation_id: &str) -> Verdict {
    let (Ok(base), Ok(organisation)) = (env.var("POLAR_API_BASE"), env.var("POLAR_ORGANIZATION_ID")) else {
        return Verdict::Unavailable;
    };
    let (base, organisation) = (base.to_string(), organisation.to_string());
    if base.is_empty() || organisation.is_empty() {
        return Verdict::Unavailable;
    }
    let body = json!({ "key": licence_key, "organization_id": organisation, "activation_id": activation_id });
    ask(
        &format!("{base}/v1/customer-portal/license-keys/validate"),
        &body.to_string(),
    )
    .await
    .unwrap_or(Verdict::Unavailable)
}

async fn ask(url: &str, body: &str) -> worker::Result<Verdict> {
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.into()));
    let mut reply = Fetch::Request(Request::new_with_init(url, &init)?).send().await?;
    let status = reply.status_code();
    let licence_status = if status == 200 {
        reply
            .json::<Validated>()
            .await
            .ok()
            .and_then(|validated| validated.status)
    } else {
        None
    };
    Ok(polar_verdict(status, licence_status.as_deref()))
}
