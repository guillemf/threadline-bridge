//! Mailbox storage over a Durable Object's SQLite database. The only place SQL lives.
//!
//! One object holds one mailbox, so there is no global total to maintain: the hosted bridge
//! has no global caps. Within one synchronous run the object's input gate makes a sequence of
//! statements atomic, which is what the multi-row writes rely on.

use bridge_core::{
    EnvelopeId, MailboxId, MailboxKeys, MailboxRecord, MailboxStore, Nonce, StoreError, StoredEnvelope, Timestamp,
    Totals, UsageKind,
};
use worker::{SqlStorage, SqlStorageValue};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS mailbox (
    id BLOB PRIMARY KEY, verification_key BLOB NOT NULL, delivery_verifier BLOB NOT NULL,
    created_at INTEGER NOT NULL, renewed_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS usage (
    mailbox_id BLOB NOT NULL, kind INTEGER NOT NULL, period INTEGER NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, kind));
CREATE TABLE IF NOT EXISTS envelope (
    id INTEGER PRIMARY KEY AUTOINCREMENT, mailbox_id BLOB NOT NULL,
    received_at INTEGER NOT NULL, body BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS envelope_by_mailbox ON envelope(mailbox_id, id);
CREATE INDEX IF NOT EXISTS envelope_by_age ON envelope(received_at);
CREATE TABLE IF NOT EXISTS challenge (
    mailbox_id BLOB NOT NULL, nonce BLOB NOT NULL, expires_at INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, nonce));
";

type Row = Vec<SqlStorageValue>;
type Params = Vec<SqlStorageValue>;

/// [`MailboxStore`] over the object's own SQLite.
pub struct DoStore {
    sql: SqlStorage,
}

// By value so it works directly as `map_err(failure)`.
#[allow(clippy::needless_pass_by_value)]
fn failure(error: worker::Error) -> StoreError {
    StoreError(error.to_string())
}

fn signed(value: u64) -> SqlStorageValue {
    SqlStorageValue::Integer(i64::try_from(value).unwrap_or(i64::MAX))
}

fn blob(bytes: &[u8]) -> SqlStorageValue {
    SqlStorageValue::Blob(bytes.to_vec())
}

fn unexpected() -> StoreError {
    StoreError("unexpected row shape".into())
}

fn number(row: &Row, index: usize) -> Result<u64, StoreError> {
    match row.get(index) {
        Some(SqlStorageValue::Integer(value)) => Ok(u64::try_from(*value).unwrap_or(0)),
        _ => Err(unexpected()),
    }
}

fn bytes32(row: &Row, index: usize) -> Result<[u8; 32], StoreError> {
    match row.get(index) {
        Some(SqlStorageValue::Blob(bytes)) => bytes.as_slice().try_into().map_err(|_| unexpected()),
        _ => Err(unexpected()),
    }
}

impl DoStore {
    /// Wraps the object's SQL storage.
    pub fn new(sql: SqlStorage) -> Self {
        Self { sql }
    }

    /// Runs one statement and collects its rows. Draining the cursor also makes sure a write ran.
    fn run(&self, query: &str, params: Params) -> Result<Vec<Row>, StoreError> {
        let cursor = self.sql.exec(query, params).map_err(failure)?;
        cursor.raw().collect::<Result<_, _>>().map_err(failure)
    }

    /// Whether the schema exists, without creating it: a request for an id nobody made must
    /// not leave a database behind.
    pub fn initialised(&self) -> Result<bool, StoreError> {
        let rows = self.run(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'mailbox'",
            vec![],
        )?;
        Ok(!rows.is_empty())
    }

    /// Creates the tables if they are missing.
    pub fn create_schema(&self) -> Result<(), StoreError> {
        self.run(SCHEMA, vec![]).map(drop)
    }

    /// When the (single) mailbox was created or last renewed; `None` when there is none.
    pub fn renewed_at(&self) -> Result<Option<Timestamp>, StoreError> {
        let rows = self.run("SELECT renewed_at FROM mailbox LIMIT 1", vec![])?;
        rows.first().map(|row| number(row, 0)).transpose()
    }

    /// Arrival time of the oldest envelope held.
    pub fn oldest_received_at(&self) -> Result<Option<Timestamp>, StoreError> {
        let rows = self.run("SELECT MIN(received_at) FROM envelope", vec![])?;
        Ok(rows.first().and_then(|row| number(row, 0).ok()))
    }
}

impl MailboxStore for DoStore {
    fn mailbox(&self, id: &MailboxId) -> Result<Option<MailboxRecord>, StoreError> {
        let rows = self.run(
            "SELECT verification_key, delivery_verifier, renewed_at,
                    (SELECT COUNT(*) FROM envelope WHERE mailbox_id = mailbox.id),
                    (SELECT COALESCE(SUM(length(body)), 0) FROM envelope WHERE mailbox_id = mailbox.id)
             FROM mailbox WHERE id = ?",
            vec![blob(&id.0)],
        )?;
        rows.first()
            .map(|row| {
                Ok(MailboxRecord {
                    verification_key: bytes32(row, 0)?,
                    delivery_verifier: bytes32(row, 1)?,
                    renewed_at: number(row, 2)?,
                    envelopes: number(row, 3)?,
                    bytes: number(row, 4)?,
                })
            })
            .transpose()
    }

    fn totals(&self) -> Result<Totals, StoreError> {
        let rows = self.run(
            "SELECT (SELECT COUNT(*) FROM mailbox), (SELECT COALESCE(SUM(length(body)), 0) FROM envelope)",
            vec![],
        )?;
        let row = rows.first().ok_or_else(unexpected)?;
        Ok(Totals {
            mailboxes: number(row, 0)?,
            bytes: number(row, 1)?,
        })
    }

    fn create_mailbox(&mut self, id: &MailboxId, keys: &MailboxKeys, now: Timestamp) -> Result<(), StoreError> {
        let params = vec![
            blob(&id.0),
            blob(&keys.verification_key),
            blob(&keys.delivery_verifier),
            signed(now),
        ];
        self.run(
            "INSERT INTO mailbox (id, verification_key, delivery_verifier, created_at, renewed_at)
             VALUES (?1, ?2, ?3, ?4, ?4)",
            params,
        )
        .map(drop)
    }

    fn renew_mailbox(&mut self, id: &MailboxId, now: Timestamp) -> Result<(), StoreError> {
        self.run(
            "UPDATE mailbox SET renewed_at = ?2 WHERE id = ?1",
            vec![blob(&id.0), signed(now)],
        )
        .map(drop)
    }

    fn bump_usage(&mut self, id: &MailboxId, kind: UsageKind, period: u64) -> Result<u64, StoreError> {
        let rows = self.run(
            "INSERT INTO usage (mailbox_id, kind, period, count) VALUES (?1, ?2, ?3, 1)
             ON CONFLICT (mailbox_id, kind) DO UPDATE SET
                 count = CASE WHEN period = excluded.period THEN count + 1 ELSE 1 END,
                 period = excluded.period
             RETURNING count",
            vec![blob(&id.0), signed(kind as u64), signed(period)],
        )?;
        number(rows.first().ok_or_else(unexpected)?, 0)
    }

    fn delete_mailbox(&mut self, id: &MailboxId) -> Result<(), StoreError> {
        for table in ["envelope", "usage", "challenge"] {
            self.run(&format!("DELETE FROM {table} WHERE mailbox_id = ?"), vec![blob(&id.0)])?;
        }
        self.run("DELETE FROM mailbox WHERE id = ?", vec![blob(&id.0)])
            .map(drop)
    }

    fn append_envelope(&mut self, id: &MailboxId, body: &[u8], now: Timestamp) -> Result<EnvelopeId, StoreError> {
        let rows = self.run(
            "INSERT INTO envelope (mailbox_id, received_at, body) VALUES (?1, ?2, ?3) RETURNING id",
            vec![blob(&id.0), signed(now), blob(body)],
        )?;
        number(rows.first().ok_or_else(unexpected)?, 0)
    }

    fn envelopes_after(
        &self,
        id: &MailboxId,
        after: EnvelopeId,
        limit: usize,
    ) -> Result<Vec<StoredEnvelope>, StoreError> {
        let rows = self.run(
            "SELECT id, received_at, body FROM envelope WHERE mailbox_id = ?1 AND id > ?2 ORDER BY id LIMIT ?3",
            vec![blob(&id.0), signed(after), signed(limit as u64)],
        )?;
        rows.iter()
            .map(|row| match row.get(2) {
                Some(SqlStorageValue::Blob(body)) => Ok(StoredEnvelope {
                    id: number(row, 0)?,
                    received_at: number(row, 1)?,
                    body: body.clone(),
                }),
                _ => Err(unexpected()),
            })
            .collect()
    }

    fn delete_envelopes(&mut self, id: &MailboxId, envelopes: &[EnvelopeId]) -> Result<(), StoreError> {
        for envelope in envelopes {
            self.run(
                "DELETE FROM envelope WHERE mailbox_id = ?1 AND id = ?2",
                vec![blob(&id.0), signed(*envelope)],
            )?;
        }
        Ok(())
    }

    fn delete_envelopes_received_before(&mut self, cutoff: Timestamp) -> Result<u64, StoreError> {
        let rows = self.run(
            "DELETE FROM envelope WHERE received_at < ? RETURNING id",
            vec![signed(cutoff)],
        )?;
        Ok(rows.len() as u64)
    }

    fn put_challenge(&mut self, id: &MailboxId, nonce: &Nonce, expires_at: Timestamp) -> Result<(), StoreError> {
        self.run(
            "INSERT INTO challenge (mailbox_id, nonce, expires_at) VALUES (?1, ?2, ?3)",
            vec![blob(&id.0), blob(&nonce.0), signed(expires_at)],
        )
        .map(drop)
    }

    fn take_challenge(&mut self, id: &MailboxId, nonce: &Nonce) -> Result<Option<Timestamp>, StoreError> {
        let rows = self.run(
            "DELETE FROM challenge WHERE mailbox_id = ?1 AND nonce = ?2 RETURNING expires_at",
            vec![blob(&id.0), blob(&nonce.0)],
        )?;
        rows.first().map(|row| number(row, 0)).transpose()
    }

    fn live_challenges(&self, id: &MailboxId, now: Timestamp) -> Result<u64, StoreError> {
        let rows = self.run(
            "SELECT COUNT(*) FROM challenge WHERE mailbox_id = ?1 AND expires_at > ?2",
            vec![blob(&id.0), signed(now)],
        )?;
        number(rows.first().ok_or_else(unexpected)?, 0)
    }

    fn delete_challenges_expired_by(&mut self, now: Timestamp) -> Result<(), StoreError> {
        self.run("DELETE FROM challenge WHERE expires_at <= ?", vec![signed(now)])
            .map(drop)
    }
}
