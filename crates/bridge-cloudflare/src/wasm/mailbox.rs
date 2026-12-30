//! The mailbox Durable Object: one object per mailbox id, its SQLite behind `bridge-core`.

use bridge_core::{Bridge, BridgeError, CreateMailboxRequest, EnvelopeId, Limits, MailboxId, Timestamp};
use serde::Deserialize;
use worker::wasm_bindgen; // the macro below expands to paths through it
use worker::{durable_object, Date, DateInit, DurableObject, Env, Request, Response, Result, ScheduledTime, State};

use super::api::{
    bad_request, bearer, capability, empty_reply, json_reply, list_window, method_of, parse_keys, proof, ApiError,
    ApiResult,
};
use super::runtime::{request_now, system_now, RequestClock, WebEntropy};
use super::store::DoStore;
use super::tokens::{self, TokenAuthority};
use crate::alarm;
use crate::route::{self, MailboxOp, Route, RouteError};

type HostedBridge = Bridge<DoStore, TokenAuthority, RequestClock, WebEntropy>;

#[derive(Deserialize)]
struct AckBody {
    ids: Vec<EnvelopeId>,
}

/// One mailbox and everything it holds.
#[durable_object]
pub struct Mailbox {
    state: State,
    env: Env,
}

impl DurableObject for Mailbox {
    fn new(state: State, env: Env) -> Self {
        Self { state, env }
    }

    async fn fetch(&self, request: Request) -> Result<Response> {
        match self.serve(request).await {
            Ok(reply) => Ok(reply),
            Err(error) => error.into_response(),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        // An error makes the runtime retry the alarm.
        self.expire(system_now())
            .await
            .map_err(|_| worker::Error::RustError("expiry pass failed".into()))?;
        Response::ok("")
    }
}

impl Mailbox {
    fn store(&self) -> DoStore {
        DoStore::new(self.state.storage().sql())
    }

    fn bridge(&self, now: Timestamp, authority: TokenAuthority) -> HostedBridge {
        Bridge::new(self.store(), authority, RequestClock(now), WebEntropy, Limits::hosted())
    }

    async fn serve(&self, request: Request) -> ApiResult<Response> {
        let now = request_now(&request);
        #[cfg(feature = "dev")]
        if request.path() == super::dev::EXPIRE_PATH {
            self.expire(now).await?;
            return empty_reply(204);
        }
        #[cfg(feature = "dev")]
        if request.path() == super::dev::MAILBOX_ALARM_PATH {
            return json_reply(200, &self.alarm_at().await?);
        }
        match route::parse(method_of(&request), &request.path()) {
            Ok(Route::CreateMailbox) => self.create(request, now).await,
            Ok(Route::Mailbox(id, op)) => self.operate(request, id, op, now).await,
            Err(RouteError::InvalidId) => Err(bad_request("invalid_id")),
            _ => Err(ApiError::Plain(404, "not_found")),
        }
    }

    /// Operations on a mailbox. An object nobody created answers like an unknown mailbox
    /// without writing anything, so probing random ids leaves no storage behind.
    async fn operate(&self, request: Request, id: MailboxId, op: MailboxOp, now: Timestamp) -> ApiResult<Response> {
        if !self.store().initialised()? {
            return Err(unknown_mailbox(op));
        }
        match op {
            MailboxOp::Challenge => json_reply(200, &self.bridge(now, TokenAuthority::None).challenge(&id)?),
            MailboxOp::Post => self.post(request, &id, now).await,
            MailboxOp::List => self.list(&request, &id, now),
            MailboxOp::Ack => self.acknowledge(request, &id, now).await,
            MailboxOp::Renew => self.renew(&request, &id, now).await,
            MailboxOp::Delete => self.delete(&request, &id, now).await,
        }
    }

    async fn create(&self, mut request: Request, now: Timestamp) -> ApiResult<Response> {
        let credential = bearer(&request);
        let token = tokens::check(&self.env, credential.as_deref(), now)?;
        let body: CreateMailboxRequest = request.json().await.map_err(|_| bad_request("invalid_request"))?;
        let id: MailboxId = body.mailbox_id.parse().map_err(|_| bad_request("invalid_id"))?;
        let keys = parse_keys(&body.verification_key, &body.delivery_verifier)?;
        self.store().create_schema()?;
        // A request that cannot succeed (bad key, taken id) must not cost a token.
        self.bridge(now, TokenAuthority::None).check_creatable(&id, &keys)?;
        let spent = tokens::redeem(&self.env, &token).await?;
        self.bridge(now, TokenAuthority::spent(spent))
            .create_mailbox(credential.as_deref(), &id, &keys)?;
        self.set_alarm(alarm::next_alarm(&Limits::hosted(), now, None)).await?;
        empty_reply(201)
    }

    async fn post(&self, mut request: Request, id: &MailboxId, now: Timestamp) -> ApiResult<Response> {
        let capability = capability(&request);
        let body = request.bytes().await?;
        let posted = self
            .bridge(now, TokenAuthority::None)
            .post(capability.as_deref(), id, &body)?;
        self.ring_for_oldest_envelope().await?;
        json_reply(201, &posted)
    }

    fn list(&self, request: &Request, id: &MailboxId, now: Timestamp) -> ApiResult<Response> {
        let (after, limit) = list_window(request)?;
        let listed = self
            .bridge(now, TokenAuthority::None)
            .list(id, &proof(request)?, after, limit)?;
        json_reply(200, &listed)
    }

    async fn acknowledge(&self, mut request: Request, id: &MailboxId, now: Timestamp) -> ApiResult<Response> {
        let proof = proof(&request)?;
        let body: AckBody = request.json().await.map_err(|_| bad_request("invalid_request"))?;
        self.bridge(now, TokenAuthority::None)
            .acknowledge(id, &body.ids, &proof)?;
        empty_reply(204)
    }

    /// Moves the alarm earlier if it would ring after the oldest envelope expires.
    async fn ring_for_oldest_envelope(&self) -> ApiResult<()> {
        let store = self.store();
        let Some(renewed_at) = store.renewed_at()? else {
            return Ok(());
        };
        let due = alarm::next_alarm(&Limits::hosted(), renewed_at, store.oldest_received_at()?);
        if alarm::rings_too_late(self.alarm_at().await?, due) {
            self.set_alarm(due).await?;
        }
        Ok(())
    }

    /// Renewal order: the signed challenge first, then the token's signature and month, then the
    /// token is spent, then the renewal is recorded. A bad proof never reaches the spending.
    /// The alarm stays as it is: a renewal never makes an expiry pass due sooner, and the pass
    /// sets the next one from the new renewal time.
    async fn renew(&self, request: &Request, id: &MailboxId, now: Timestamp) -> ApiResult<Response> {
        let credential = bearer(request);
        self.bridge(now, TokenAuthority::None)
            .verify_renewal_proof(id, &proof(request)?)?;
        let token = tokens::check(&self.env, credential.as_deref(), now)?;
        let spent = tokens::redeem(&self.env, &token).await?;
        self.bridge(now, TokenAuthority::spent(spent))
            .renew_after_proof(credential.as_deref(), id)?;
        empty_reply(204)
    }

    async fn delete(&self, request: &Request, id: &MailboxId, now: Timestamp) -> ApiResult<Response> {
        self.bridge(now, TokenAuthority::None)
            .delete_mailbox(id, &proof(request)?)?;
        self.wipe().await?;
        empty_reply(204)
    }

    /// The expiry pass, from the alarm. Drops envelopes past their TTL, then either removes the
    /// whole object (the mailbox can no longer hold anything) or sets the next alarm.
    pub async fn expire(&self, now: Timestamp) -> ApiResult<()> {
        let store = self.store();
        if !store.initialised()? {
            return Ok(());
        }
        let limits = Limits::hosted();
        self.bridge(now, TokenAuthority::None).expire()?;
        let Some(renewed_at) = store.renewed_at()? else {
            return self.wipe().await;
        };
        if now >= alarm::dead_at(&limits, renewed_at) {
            return self.wipe().await;
        }
        let next = alarm::next_alarm(&limits, renewed_at, store.oldest_received_at()?);
        self.set_alarm(next.max(now + 1)).await
    }

    /// When the alarm rings, in Unix seconds.
    async fn alarm_at(&self) -> ApiResult<Option<Timestamp>> {
        let millis = self.state.storage().get_alarm().await?;
        Ok(millis.and_then(|millis| Timestamp::try_from(millis / 1000).ok()))
    }

    /// Replaces the alarm, whatever it was, with one at `at` (Unix seconds).
    async fn set_alarm(&self, at: Timestamp) -> ApiResult<()> {
        let at = Date::new(DateInit::Millis(at * 1000));
        Ok(self.state.storage().set_alarm(ScheduledTime::new(at.into())).await?)
    }

    /// Removes everything the object stores, including its alarm.
    async fn wipe(&self) -> ApiResult<()> {
        let storage = self.state.storage();
        storage.delete_alarm().await?;
        Ok(storage.delete_all().await?)
    }
}

fn unknown_mailbox(op: MailboxOp) -> ApiError {
    ApiError::Bridge(match op {
        // Posting never reveals whether a mailbox exists.
        MailboxOp::Post => BridgeError::NotAuthorised,
        _ => BridgeError::MailboxNotFound,
    })
}
