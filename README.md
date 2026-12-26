# threadline-bridge

A blind relay for Threadline's end-to-end encrypted sync between devices.

The bridge stores sealed, padded envelopes in per-device mailboxes and deletes
them once they are acknowledged or after 14 days. It never sees content, never
learns which devices belong together, and never reads client IP addresses.

- `bridge-core`: protocol types, mailbox rules, quotas and expiry. No I/O.
- Self-host adapter: a single binary (axum + SQLite) in a distroless container.
- Hosted adapter: a Cloudflare Worker with Durable Objects, plus the issuer of single-use write tokens.

Design: Threadline ADR-0050 (encrypted sync bridge for Pro).

## Crates

- `bridge-core`: protocol types, mailbox rules, quotas, expiry, challenge checks. No I/O, no async runtime.
  Adapters supply storage (`MailboxStore`), time (`Clock`), randomness (`Entropy`) and creation
  authorisation (`WriteAuthority`). The bridge has no notion of sync groups.
- `bridge-selfhost`: the self-host binary (axum + SQLite, WAL).
- `bridge-tokens`: the blind-RSA write tokens of the hosted bridge: wire format, monthly keys, validity,
  issuance policy, client blinding. No I/O. See [docs/tokens.md](docs/tokens.md).
- `bridge-cloudflare`: the hosted bridge, a Worker (wasm) with Durable Objects. See "Hosted bridge" below.
- `bridge-cloudflare-tests`: the protocol suite and Cloudflare-specific scenarios over HTTP, against a
  running `wrangler dev`; they skip with a message when `BRIDGE_CF_URL` is unset.
- `bridge-protocol-tests`: the shared protocol suite. An adapter implements `Harness` and calls
  `protocol_suite!(...)`; every scenario then runs over real HTTP. The Cloudflare adapter runs the same suite.

## Security model

| Action | Authorised by |
|---|---|
| Create a mailbox | A write credential, `Authorization: Bearer <credential>`. Self-host: the operator access key (reusable, constant-time compare, never logged). Hosted: a single-use token, spent by the call that accepts it |
| Renew a mailbox | A write credential (a token spent per renewal) **and** a signed challenge with action 4 |
| Post an envelope | That mailbox's delivery capability, `Authorization: Capability <base64url>`. The access key is neither required nor accepted. The bridge stores only SHA-256 of the capability |
| Read, acknowledge, delete mailbox | A signed challenge: the mailbox's Ed25519 key signs `"threadline-bridge/v1/challenge" || action (1 byte) || mailbox id (16 bytes) || nonce (32 bytes)` over a single-use nonce that lives 60 seconds. The action byte is 1 for list, 2 for acknowledge, 3 for deleting the mailbox, 4 for renewing it, and the bridge checks it against the route called, so a signature for one action authorises no other |

Credentials are never read from query parameters. The server never reads or stores the peer address
(no `ConnectInfo`, no forwarded headers, no access log; a test guards the source). Envelope bodies are
opaque and must be exactly 1, 4, 16 or 64 KiB. Unacknowledged envelopes expire after 14 days.

## Routes

Errors are JSON `{"error": "<code>"}`. Ids and keys are lowercase hex; envelope bodies in lists are standard base64.

| Route | Auth | Success | Notes |
|---|---|---|---|
| `GET /health` | none | 200 `ok` | |
| `POST /v1/mailboxes` | `Bearer` access key | 201 | JSON `{"mailbox_id": 32 hex, "verification_key": 64 hex, "delivery_verifier": 64 hex (SHA-256 of the raw capability bytes)}`. Duplicate id 409, bad key 400, bridge full 503, no/wrong/spent credential 401 |
| `POST /v1/mailboxes/{id}/renew` | `Bearer` credential and signed (action 4) | 204 | Records the renewal; the signature is checked before the credential is spent, so a bad proof never costs a token. Bad proof or credential 401 |
| `POST /v1/mailboxes/{id}/envelopes` | `Capability` | 201 `{"envelope_id"}` | Raw bytes body (`application/octet-stream`). Missing/wrong capability, or unknown mailbox: 401 (the same answer). Wrong size 400/413. Mailbox or daily quota 429, rate limit 429, window closed 403, bridge byte cap 503 |
| `POST /v1/mailboxes/{id}/challenge` | none | 200 `{"nonce", "expires_at"}` | Unknown mailbox 404; too many live nonces 429 |
| `GET /v1/mailboxes/{id}/envelopes?after=<id>&limit=<n>` | signed | 200 `{"envelopes": [{"id","received_at","body"}]}` | Oldest first; at most 100 per page |
| `POST /v1/mailboxes/{id}/ack` | signed (action 2) | 204 | JSON `{"ids": [..]}`, 1 to 100 ids under one signature; the rest stay queued. Ids already gone are ignored (idempotent). Empty or over 100: 400 `ack_batch_invalid` |
| `DELETE /v1/mailboxes/{id}` | signed | 204 | Revocation and drain; removes the envelopes too |
| `POST /v1/tokens` | licence key (hosted only) | 200 `{"month","signatures"}` | Blind-signs a draw of write tokens; see "Issuer" and [docs/tokens.md](docs/tokens.md) |
| `GET /v1/tokens/keys` | none (hosted only) | 200 `{"keys": [{"month","public_key"}]}` | The configured monthly public keys, for tooling |

On the hosted bridge the `Bearer` credential of `POST /v1/mailboxes` and `/renew` is a single-use token.

## Posting window, daily quota, rate limit

- **Posting window.** Off by default (self-host). When `posting_window_secs` is set (hosted: 48 hours), a
  mailbox whose last renewal is older than the window refuses posts with **403 `posting_window_closed`**.
  Creating a mailbox counts as a renewal. Reads, acknowledgements and deletion keep working until the 14-day TTL.
- **Daily post quota.** At most 500 envelopes per mailbox per UTC day (`BRIDGE_MAX_POSTS_PER_DAY`); more gives
  **429 `daily_post_quota`**. A post refused for another reason after the size check still counts.
- **Rate limit.** At most 60 requests per mailbox per minute (`BRIDGE_MAX_REQUESTS_PER_MINUTE`), fixed one-minute
  windows, counting every operation addressed to an existing mailbox (a signed call is two: challenge plus the
  operation) and refused ones too; more gives **429 `rate_limited`**. Counted per mailbox, never per client address.
- **Global caps** (`max_mailboxes`, `max_total_bytes`) are optional in the core; `None` skips them. Self-host
  keeps its defaults.

A full 500-envelope mailbox drains in about ten requests: five list pages and five acknowledgements of up to
100 ids, plus a challenge for each, well inside the 60 requests a minute.

"Signed" means two headers: `X-Bridge-Nonce` (from the challenge) and `X-Bridge-Signature` (hex, 64 bytes).
A bad or missing signature, or a reused, expired or unknown nonce, gives 401.

## Hosted bridge (Cloudflare)

Same routes, errors and rules as above, run by `bridge-core` inside Durable Objects. Nothing is deployed:
the production deploy to `sync.tline.tools` is Threadline **#515**. Everything here runs locally
under `wrangler dev` (workerd), with no Cloudflare account or token.

- **One Durable Object per mailbox** (SQLite-backed, named by the mailbox id) implements `MailboxStore` over
  `storage.sql()`; the synchronous SQL fits the core's synchronous ports. A request for an id nobody created
  answers like an unknown mailbox and writes nothing.
- **Limits** are `Limits::hosted()`: posts accepted for 48 hours after the last renewal, no global caps (tokens
  bound the total), everything else the core's defaults.
- **Expiry** is a per-object alarm. It drops envelopes past the 14-day TTL and, once a mailbox can hold nothing
  and take nothing (48 hours of window plus 14 days after its last renewal), deletes the object's whole storage.
- **Time** is the Workers clock in seconds, one value per request. **Entropy** is `crypto.getRandomValues`.
- **Jurisdiction:** objects are created with `namespace.jurisdiction("eu")` when the `DO_JURISDICTION` variable is
  set (production `wrangler.toml`: `eu`). workerd does not implement jurisdictions, so `wrangler.dev.toml` leaves it
  empty; the production setting is untested until #515.

### Tokens and renewal

Creating a mailbox costs one token, and renewing costs one more (about once a day, with a signed action-4
challenge). Format, validity and the issuer are in [docs/tokens.md](docs/tokens.md).

**Redemption ordering.** The core's `WriteAuthority` is synchronous, but spending a token is a call to another
Durable Object. So the mailbox object does not spend inside the core: it runs the core in two halves around an
await, and the core hands it the seam (`Bridge::check_creatable`, `verify_renewal_proof`, `renew_after_proof`).

1. *Create:* check the token's month, validity and signature (synchronous); `check_creatable` (valid key, id free);
   **spend the token** in the spent-token object for `(month, SHA-256(token) mod 16)`; `create_mailbox`.
2. *Renew:* `verify_renewal_proof` (consumes the nonce, checks the action-4 signature); check the token; **spend
   it**; `renew_after_proof`.

A token is therefore spent only after every check that does not need it has passed: **a bad signed challenge never
burns a token**, and neither does a create that would be refused (bad key, id taken). It is spent at most once across
all mailboxes, because the spent-token object inserts atomically. The type that lets the core proceed
(`TokenAuthority::spent`) can only be built from the proof `redeem` returns. Two caveats: a race of two creates for
one id, or a mailbox deleted during the await, can still spend a token for nothing; and a token spent just before a
crash is not given back.

### Issuer

`POST /v1/tokens` and `GET /v1/tokens/keys` live in the same Worker. A draw is checked against Polar's keyless
`POST {POLAR_API_BASE}/v1/customer-portal/license-keys/validate` (`key`, `organization_id`, `activation_id`):
200 `granted` is accepted, other 4xx and non-granted statuses are refused (401 `licence_invalid`), and 429, 5xx or a
network failure are 503 `vendor_unavailable`. The draw is then counted against the licence (5 draws, 80 messages per
draw, 400 tokens per month) in an object named by `SHA-256(licence_key)`, which deletes itself three days
after the month of the last draw ends, and signed with that month's key. Only the current month is issuable. Full table of codes in [docs/tokens.md](docs/tokens.md).

### Configuration

| Name | Kind | Meaning |
|---|---|---|
| `ISSUER_KEY_YYYY_MM` | secret | Month's RSA-2048 key, base64 of PKCS#8 DER. Local: `.dev.vars` from `just dev-keys` |
| `POLAR_API_BASE` | var | Default `https://api.polar.sh` |
| `POLAR_ORGANIZATION_ID` | var | Polar organisation id (not a secret), set in `wrangler.toml` |
| `DO_JURISDICTION` | var | `eu` in production, empty to turn it off |

`wrangler.toml` turns Cloudflare's observability, logs and sampling off. The code never reads a client address or
forwarding header (including `CF-Connecting-IP`), never logs request content, and never logs a licence key; its only
log line is a fixed "request failed with status N". A source-scanning test in `bridge-cloudflare-tests` guards this.

### Local development

```sh
rustup target add wasm32-unknown-unknown && cargo install worker-build --version 0.9.0 --locked
just dev-keys                          # throwaway monthly keys into crates/bridge-cloudflare/.dev.vars
cd crates/bridge-cloudflare && npm ci  # the pinned wrangler (a dev tool, never shipped)
WRANGLER_SEND_METRICS=false npx wrangler dev --config wrangler.dev.toml
```

`wrangler.dev.toml` builds with the **`dev` cargo feature**, which adds `/__dev/...` routes: move a shared test clock
(`POST /__dev/clock/advance?secs=N`, `/__dev/clock/reset`), run the expiry pass (`POST /__dev/expire`), mint a token
with the dev key (`POST /__dev/token[?month=YYYY-MM]`). The production build never enables it; `just cf-check` proves
the release wasm contains none of it. The suite plays Polar with a small stub on `127.0.0.1:8791`.

`just cf-check` is the whole local gate: wasm clippy (with and without `dev`), the release-has-no-dev check, then the
protocol suite and the Cloudflare scenarios against `wrangler dev`. CI runs the same in its `cloudflare` job.

## Configuration (self-host)

| Variable | Default | Meaning |
|---|---|---|
| `BRIDGE_ACCESS_KEY` or `BRIDGE_ACCESS_KEY_FILE` | required, one of them | Operator access key, at least 16 characters. The file form suits Docker secrets |
| `BRIDGE_LISTEN` | `0.0.0.0:8080` | Listen address |
| `BRIDGE_DB` | `bridge.db` (`/data/bridge.db` in the image) | SQLite file |
| `BRIDGE_MAX_MAILBOXES` | 10000 | Global mailbox cap |
| `BRIDGE_MAX_TOTAL_BYTES` | 1 GiB | Global stored-bytes cap |
| `BRIDGE_MAX_ENVELOPES_PER_MAILBOX` | 500 | Per-mailbox quota |
| `BRIDGE_MAX_BYTES_PER_MAILBOX` | 5 MiB | Per-mailbox quota |
| `BRIDGE_MAX_POSTS_PER_DAY` | 500 | Per-mailbox daily post quota |
| `BRIDGE_MAX_REQUESTS_PER_MINUTE` | 60 | Per-mailbox request rate limit |

A bad configuration prints one line and exits with status 2.

## Run

```sh
docker build -t threadline-bridge .
docker run -d --name bridge -p 8080:8080 -v bridge-data:/data \
  -e BRIDGE_ACCESS_KEY="$(openssl rand -hex 24)" threadline-bridge
```

Terminate TLS at a reverse proxy and turn its access log off, so the proxy does not keep client addresses either.
The image has no shell or `curl`, so it declares no `HEALTHCHECK`; probe `GET /health` from outside.

## Development

`just check` runs fmt, clippy (`-D warnings`), tests and `cargo deny check`, as CI does. It stays host-only:
the Worker's wasm-only code compiles to nothing on the host, and the Cloudflare tests skip without a running
worker. `just cf-check` covers the hosted bridge (see above).

## Security

Report a vulnerability in private: see [SECURITY.md](SECURITY.md).

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option.
