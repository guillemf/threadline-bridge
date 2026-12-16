# threadline-bridge

A blind relay for Threadline's end-to-end encrypted sync between devices.

The bridge stores sealed, padded envelopes in per-device mailboxes and deletes
them once they are acknowledged or after 14 days. It never sees content, never
learns which devices belong together, and never reads client IP addresses.

- `bridge-core`: protocol types, mailbox rules, quotas and expiry. No I/O.
- Self-host adapter: a single binary (axum + SQLite) in a distroless container.

Design: Threadline ADR-0050 (encrypted sync bridge for Pro).

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option.
