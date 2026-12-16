# threadline-bridge

A blind relay for Threadline's end-to-end encrypted sync between devices.

The bridge stores sealed, padded envelopes in per-device mailboxes and deletes
them once they are acknowledged or after 14 days. It never sees content, never
learns which devices belong together, and never reads client IP addresses.

- `bridge-core`: protocol types, mailbox rules, quotas and expiry. No I/O.
- Self-host adapter: a single binary (axum + SQLite) in a distroless container.

Design: Threadline ADR-0050 (encrypted sync bridge for Pro).

## Crates

- `bridge-core`: protocol types, mailbox rules, quotas, expiry, challenge checks. No I/O, no async runtime.
  Adapters supply storage (`MailboxStore`), time (`Clock`), randomness (`Entropy`) and creation
  authorisation (`WriteAuthority`). The bridge has no notion of sync groups.
- `bridge-selfhost`: the self-host binary (axum + SQLite, WAL).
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

## Configuration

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

`just check` runs fmt, clippy (`-D warnings`), tests and `cargo deny check`, as CI does.

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option.
