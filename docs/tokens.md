# Write tokens

The hosted bridge lets a client create or renew a mailbox only against a **single-use token**.
A token proves "a licensed desktop asked for this" without saying which one: it is a blind RSA
signature (RFC 9474, `RSABSSA-SHA384-PSS-Randomized`, 2048-bit keys), so the issuer cannot link a
token it signed to the request it was signed for. Self-host does not use tokens.

Code: `crates/bridge-tokens` (no I/O; the Threadline app reuses it). Test vectors:
`token-test-vectors.json`, checked on every `cargo test`.

## Keys

One RSA-2048 key pair per **calendar month, UTC**, named `YYYY-MM`. The operator holds 24 months
ahead as Worker secrets `ISSUER_KEY_YYYY_MM` (base64, standard alphabet, of the PKCS#8 DER). The
app bundles the 24 public keys (SPKI DER). `GET /v1/tokens/keys` lists the configured ones for
tooling; the app pins its own copy and does not trust that endpoint.

## Validity

A token of month M works from the first second of M until **3 days after M ends** (the grace).
Before M, or from that instant on, it is refused with `401 not_authorised` like any bad token.

## Wire format

```
token = base64url_nopad( month ‖ randomizer ‖ message ‖ signature )      327 bytes, 436 characters
        month      7 bytes   ASCII "YYYY-MM"
        randomizer 32 bytes  RFC 9474 message randomizer (the client's blinding step makes it)
        message    32 bytes  random bytes the client chose; the issuer never sees them
        signature  256 bytes the unblinded RSA-PSS signature
```

The signed message is `randomizer ‖ message` hashed as RFC 9474 specifies (the randomized variant
prefixes the 32-byte randomizer to the message). Verification:
`PublicKey(month).verify(signature, randomizer, message)`.

It travels as `Authorization: Bearer <token>`; never in a query string.

## Single use

`id = SHA-256(month ‖ randomizer ‖ message)` (month as its 7 ASCII bytes). The signature is not in
the id, so no other encoding of the same signed message can be spent again. `shard = id[0] mod 16`.
The spent list for `(month, shard)` is one Durable Object, named `YYYY-MM:<shard in hex>`; a token is
inserted atomically, and a second insert is refused. The list deletes itself when the month's grace
ends, because every token in it is invalid from then on anyway.

## Getting tokens: `POST /v1/tokens`

```json
{ "licence_key": "...", "activation_id": "...", "month": "2026-12",
  "blinded": ["<base64url of 256 bytes>", "..."] }
```

Client side, per token: pick 32 random bytes `message`; blind it against the month's public key
(`PendingToken::blind` in `bridge-tokens`); send the 256-byte blinded message. On the answer
`{"month": "2026-12", "signatures": ["<base64url of 256 bytes>", ...]}` (same order) finalise each
(`PendingToken::finalize`), which also verifies the signature.

| Status | `error` | Meaning |
|---|---|---|
| 400 | `invalid_request` | Body not as above, or a blinded message that is not 256 bytes of base64url |
| 400 | `draw_size_invalid` | No messages, or more than 80 |
| 400 | `month_not_issuable` | Only the current UTC month is issuable |
| 401 | `licence_invalid` | Polar does not know the key, or it is revoked, or the activation is wrong |
| 413 | `body_too_large` | |
| 429 | `draws_exhausted` | Five draws made this month |
| 429 | `month_quota` | The draw would pass 400 tokens this month |
| 503 | `vendor_unavailable` | Polar answered 429 or 5xx, or could not be reached: retry later |
| 503 | `month_key_unavailable` | No key configured for the month (an operator fault) |

Per licence key and month: at most 5 draws, 80 blinded messages per draw, 400 tokens. Counted per
`SHA-256(licence_key)` in one Durable Object, which stores only the month and two counters
and deletes itself three days after the month of the licence's last draw ends. The
licence key and activation id are never stored or logged. The ten-mailboxes-per-licence cap is
bounded by the 400-token cap: the issuer cannot see creations, so it tracks nothing more.

## Test vectors

`token-test-vectors.json` has a throwaway key (public and private), the wire fields of valid and
invalid tokens, their ids and shards, and for each case the instant to verify at and the expected
result (`ok`, `expired`, `bad_signature`). Regenerate with
`UPDATE_TOKEN_VECTORS=1 cargo test -p bridge-tokens --test vectors`.
