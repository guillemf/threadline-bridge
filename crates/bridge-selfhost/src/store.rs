//! SQLite storage for the bridge. The only place SQL lives.

use std::path::Path;

use bridge_core::{
    EnvelopeId, MailboxId, MailboxKeys, MailboxRecord, MailboxStore, Nonce, StoreError, StoredEnvelope, Timestamp,
    Totals, UsageKind,
};
use rusqlite::{params, Connection, OptionalExtension};

// Triggers keep `totals.bytes` current so the global byte cap is O(1), including when a
// mailbox delete cascades to its envelopes.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS mailbox (
    id BLOB PRIMARY KEY, verification_key BLOB NOT NULL, delivery_verifier BLOB NOT NULL, created_at INTEGER NOT NULL,
    renewed_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS usage (
    mailbox_id BLOB NOT NULL REFERENCES mailbox(id) ON DELETE CASCADE,
    kind INTEGER NOT NULL, period INTEGER NOT NULL, count INTEGER NOT NULL, PRIMARY KEY (mailbox_id, kind));
CREATE TABLE IF NOT EXISTS envelope (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mailbox_id BLOB NOT NULL REFERENCES mailbox(id) ON DELETE CASCADE,
    received_at INTEGER NOT NULL, body BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS envelope_by_mailbox ON envelope(mailbox_id, id);
CREATE INDEX IF NOT EXISTS envelope_by_age ON envelope(received_at);
CREATE TABLE IF NOT EXISTS challenge (
    mailbox_id BLOB NOT NULL REFERENCES mailbox(id) ON DELETE CASCADE,
    nonce BLOB NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY (mailbox_id, nonce));
CREATE TABLE IF NOT EXISTS totals (bytes INTEGER NOT NULL);
INSERT INTO totals (bytes) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM totals);
CREATE TRIGGER IF NOT EXISTS envelope_added AFTER INSERT ON envelope
    BEGIN UPDATE totals SET bytes = bytes + length(NEW.body); END;
CREATE TRIGGER IF NOT EXISTS envelope_removed AFTER DELETE ON envelope
    BEGIN UPDATE totals SET bytes = bytes - length(OLD.body); END;
";

/// [`MailboxStore`] over one SQLite connection in WAL mode.
pub struct SqliteStore {
    connection: Connection,
}

/// SQLite integers are signed 64-bit; ids, counts and seconds here never get near the top.
fn signed(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn unsigned(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    row.get::<_, i64>(index).map(|value| u64::try_from(value).unwrap_or(0))
}

fn fixed(bytes: Vec<u8>) -> rusqlite::Result<[u8; 32]> {
    bytes.try_into().map_err(|_| rusqlite::Error::InvalidQuery)
}

// By value so it works directly as `map_err(failure)`.
#[allow(clippy::needless_pass_by_value)]
fn failure(error: rusqlite::Error) -> StoreError {
    StoreError(error.to_string())
}

/// A database made before renewals has no `renewed_at`: add it, treating creation as the last
/// renewal. A database that already has the column is left alone.
fn add_renewed_at_to_old_databases(connection: &Connection) -> Result<(), StoreError> {
    let has_column: bool = connection
        .query_row(
            "SELECT COUNT(*) > 0 FROM pragma_table_info('mailbox') WHERE name = 'renewed_at'",
            [],
            |row| row.get(0),
        )
        .map_err(failure)?;
    if has_column {
        return Ok(());
    }
    connection
        .execute_batch(
            "ALTER TABLE mailbox ADD COLUMN renewed_at INTEGER NOT NULL DEFAULT 0;
             UPDATE mailbox SET renewed_at = created_at;",
        )
        .map_err(failure)
}

impl SqliteStore {
    /// Opens (creating if needed) the database file.
    ///
    /// # Errors
    /// [`StoreError`] when the file cannot be opened or migrated.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Self::init(Connection::open(path).map_err(failure)?)
    }

    /// Opens a private in-memory database.
    ///
    /// # Errors
    /// [`StoreError`] when SQLite fails.
    pub fn in_memory() -> Result<Self, StoreError> {
        Self::init(Connection::open_in_memory().map_err(failure)?)
    }

    fn init(connection: Connection) -> Result<Self, StoreError> {
        // `journal_mode` returns a row, so it goes through query_row; in-memory stays "memory".
        connection
            .query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))
            .map_err(failure)?;
        connection.execute_batch("PRAGMA foreign_keys = ON;").map_err(failure)?;
        connection.execute_batch(SCHEMA).map_err(failure)?;
        add_renewed_at_to_old_databases(&connection)?;
        Ok(Self { connection })
    }
}

impl MailboxStore for SqliteStore {
    fn mailbox(&self, id: &MailboxId) -> Result<Option<MailboxRecord>, StoreError> {
        self.connection
            .query_row(
                "SELECT verification_key, delivery_verifier, renewed_at,                        (SELECT COUNT(*) FROM envelope WHERE mailbox_id = mailbox.id),
                        (SELECT COALESCE(SUM(length(body)), 0) FROM envelope WHERE mailbox_id = mailbox.id)
                 FROM mailbox WHERE id = ?1",
                [&id.0[..]],
                |row| {
                    Ok(MailboxRecord {
                        verification_key: fixed(row.get(0)?)?,
                        delivery_verifier: fixed(row.get(1)?)?,
                        renewed_at: unsigned(row, 2)?,
                        envelopes: unsigned(row, 3)?,
                        bytes: unsigned(row, 4)?,
                    })
                },
            )
            .optional()
            .map_err(failure)
    }

    fn totals(&self) -> Result<Totals, StoreError> {
        self.connection
            .query_row(
                "SELECT (SELECT COUNT(*) FROM mailbox), (SELECT bytes FROM totals)",
                [],
                |row| {
                    Ok(Totals {
                        mailboxes: unsigned(row, 0)?,
                        bytes: unsigned(row, 1)?,
                    })
                },
            )
            .map_err(failure)
    }

    fn create_mailbox(&mut self, id: &MailboxId, keys: &MailboxKeys, now: Timestamp) -> Result<(), StoreError> {
        self.connection
            .execute(
                "INSERT INTO mailbox (id, verification_key, delivery_verifier, created_at, renewed_at)
                 VALUES (?1, ?2, ?3, ?4, ?4)",
                params![
                    &id.0[..],
                    &keys.verification_key[..],
                    &keys.delivery_verifier[..],
                    signed(now)
                ],
            )
            .map(drop)
            .map_err(failure)
    }

    fn renew_mailbox(&mut self, id: &MailboxId, now: Timestamp) -> Result<(), StoreError> {
        self.connection
            .execute(
                "UPDATE mailbox SET renewed_at = ?2 WHERE id = ?1",
                params![&id.0[..], signed(now)],
            )
            .map(drop)
            .map_err(failure)
    }

    fn bump_usage(&mut self, id: &MailboxId, kind: UsageKind, period: u64) -> Result<u64, StoreError> {
        self.connection
            .query_row(
                "INSERT INTO usage (mailbox_id, kind, period, count) VALUES (?1, ?2, ?3, 1)
                 ON CONFLICT (mailbox_id, kind) DO UPDATE SET
                     count = CASE WHEN period = excluded.period THEN count + 1 ELSE 1 END,
                     period = excluded.period
                 RETURNING count",
                params![&id.0[..], kind as i64, signed(period)],
                |row| unsigned(row, 0),
            )
            .map_err(failure)
    }

    fn delete_mailbox(&mut self, id: &MailboxId) -> Result<(), StoreError> {
        self.connection
            .execute("DELETE FROM mailbox WHERE id = ?1", [&id.0[..]])
            .map(drop)
            .map_err(failure)
    }

    fn append_envelope(&mut self, id: &MailboxId, body: &[u8], now: Timestamp) -> Result<EnvelopeId, StoreError> {
        self.connection
            .query_row(
                "INSERT INTO envelope (mailbox_id, received_at, body) VALUES (?1, ?2, ?3) RETURNING id",
                params![&id.0[..], signed(now), body],
                |row| unsigned(row, 0),
            )
            .map_err(failure)
    }

    fn envelopes_after(
        &self,
        id: &MailboxId,
        after: EnvelopeId,
        limit: usize,
    ) -> Result<Vec<StoredEnvelope>, StoreError> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT id, received_at, body FROM envelope WHERE mailbox_id = ?1 AND id > ?2 ORDER BY id LIMIT ?3",
            )
            .map_err(failure)?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = statement
            .query_map(params![&id.0[..], signed(after), limit], |row| {
                Ok(StoredEnvelope {
                    id: unsigned(row, 0)?,
                    received_at: unsigned(row, 1)?,
                    body: row.get(2)?,
                })
            })
            .map_err(failure)?;
        rows.collect::<Result<_, _>>().map_err(failure)
    }

    fn delete_envelopes(&mut self, id: &MailboxId, envelopes: &[EnvelopeId]) -> Result<(), StoreError> {
        let transaction = self.connection.transaction().map_err(failure)?;
        {
            let mut delete = transaction
                .prepare("DELETE FROM envelope WHERE mailbox_id = ?1 AND id = ?2")
                .map_err(failure)?;
            for envelope in envelopes {
                delete.execute(params![&id.0[..], signed(*envelope)]).map_err(failure)?;
            }
        }
        transaction.commit().map_err(failure)
    }

    fn delete_envelopes_received_before(&mut self, cutoff: Timestamp) -> Result<u64, StoreError> {
        self.connection
            .execute("DELETE FROM envelope WHERE received_at < ?1", [signed(cutoff)])
            .map(|deleted| deleted as u64)
            .map_err(failure)
    }

    fn put_challenge(&mut self, id: &MailboxId, nonce: &Nonce, expires_at: Timestamp) -> Result<(), StoreError> {
        self.connection
            .execute(
                "INSERT INTO challenge (mailbox_id, nonce, expires_at) VALUES (?1, ?2, ?3)",
                params![&id.0[..], &nonce.0[..], signed(expires_at)],
            )
            .map(drop)
            .map_err(failure)
    }

    fn take_challenge(&mut self, id: &MailboxId, nonce: &Nonce) -> Result<Option<Timestamp>, StoreError> {
        self.connection
            .query_row(
                "DELETE FROM challenge WHERE mailbox_id = ?1 AND nonce = ?2 RETURNING expires_at",
                params![&id.0[..], &nonce.0[..]],
                |row| unsigned(row, 0),
            )
            .optional()
            .map_err(failure)
    }

    fn live_challenges(&self, id: &MailboxId, now: Timestamp) -> Result<u64, StoreError> {
        self.connection
            .query_row(
                "SELECT COUNT(*) FROM challenge WHERE mailbox_id = ?1 AND expires_at > ?2",
                params![&id.0[..], signed(now)],
                |row| unsigned(row, 0),
            )
            .map_err(failure)
    }

    fn delete_challenges_expired_by(&mut self, now: Timestamp) -> Result<(), StoreError> {
        self.connection
            .execute("DELETE FROM challenge WHERE expires_at <= ?1", [signed(now)])
            .map(drop)
            .map_err(failure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEYS: MailboxKeys = MailboxKeys {
        verification_key: [2; 32],
        delivery_verifier: [5; 32],
    };

    #[test]
    fn deleting_a_mailbox_releases_its_bytes_from_the_global_total() {
        let mut store = SqliteStore::in_memory().unwrap();
        let id = MailboxId([1; 16]);
        store.create_mailbox(&id, &KEYS, 0).unwrap();
        store.append_envelope(&id, &[0; 1024], 0).unwrap();
        assert_eq!(
            store.totals().unwrap(),
            Totals {
                mailboxes: 1,
                bytes: 1024
            }
        );
        store.delete_mailbox(&id).unwrap();
        assert_eq!(store.totals().unwrap(), Totals { mailboxes: 0, bytes: 0 });
    }

    #[test]
    fn mailboxes_survive_reopening_the_database_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bridge.db");
        let id = MailboxId([3; 16]);
        SqliteStore::open(&path).unwrap().create_mailbox(&id, &KEYS, 0).unwrap();
        assert!(SqliteStore::open(&path).unwrap().mailbox(&id).unwrap().is_some());
    }

    #[test]
    fn a_counter_restarts_when_its_period_changes_and_dies_with_its_mailbox() {
        let mut store = SqliteStore::in_memory().unwrap();
        let id = MailboxId([1; 16]);
        store.create_mailbox(&id, &KEYS, 0).unwrap();
        assert_eq!(store.bump_usage(&id, UsageKind::Posts, 7).unwrap(), 1);
        assert_eq!(store.bump_usage(&id, UsageKind::Posts, 7).unwrap(), 2);
        assert_eq!(store.bump_usage(&id, UsageKind::Requests, 7).unwrap(), 1);
        assert_eq!(store.bump_usage(&id, UsageKind::Posts, 8).unwrap(), 1);
        store.delete_mailbox(&id).unwrap();
        store.create_mailbox(&id, &KEYS, 0).unwrap();
        assert_eq!(store.bump_usage(&id, UsageKind::Posts, 8).unwrap(), 1);
    }

    #[test]
    fn renewing_moves_renewed_at_and_creation_counts_as_a_renewal() {
        let mut store = SqliteStore::in_memory().unwrap();
        let id = MailboxId([1; 16]);
        store.create_mailbox(&id, &KEYS, 100).unwrap();
        assert_eq!(store.mailbox(&id).unwrap().unwrap().renewed_at, 100);
        store.renew_mailbox(&id, 250).unwrap();
        assert_eq!(store.mailbox(&id).unwrap().unwrap().renewed_at, 250);
    }

    #[test]
    fn a_database_from_before_renewals_is_migrated_with_creation_as_the_last_renewal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.db");
        let old = Connection::open(&path).unwrap();
        old.execute_batch(
            "CREATE TABLE mailbox (id BLOB PRIMARY KEY, verification_key BLOB NOT NULL,
                 delivery_verifier BLOB NOT NULL, created_at INTEGER NOT NULL);
             INSERT INTO mailbox VALUES (x'01010101010101010101010101010101', x'00', x'00', 4242);",
        )
        .unwrap();
        drop(old);
        let store = SqliteStore::open(&path);
        // The old row's placeholder keys are not 32 bytes, so read the column directly.
        let renewed: i64 = store
            .unwrap()
            .connection
            .query_row("SELECT renewed_at FROM mailbox", [], |row| row.get(0))
            .unwrap();
        assert_eq!(renewed, 4242);
    }
}
