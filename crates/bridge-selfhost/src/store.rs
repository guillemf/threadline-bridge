//! SQLite storage for the bridge. The only place SQL lives.

use std::path::Path;

use bridge_core::{
    EnvelopeId, MailboxId, MailboxKeys, MailboxRecord, MailboxStore, Nonce, StoreError, StoredEnvelope, Timestamp,
    Totals,
};
use rusqlite::{params, Connection, OptionalExtension};

// Triggers keep `totals.bytes` current so the global byte cap is O(1), including when a
// mailbox delete cascades to its envelopes.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS mailbox (
    id BLOB PRIMARY KEY, verification_key BLOB NOT NULL, delivery_verifier BLOB NOT NULL, created_at INTEGER NOT NULL);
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
        Ok(Self { connection })
    }
}

impl MailboxStore for SqliteStore {
    fn mailbox(&self, id: &MailboxId) -> Result<Option<MailboxRecord>, StoreError> {
        self.connection
            .query_row(
                "SELECT verification_key, delivery_verifier,
                        (SELECT COUNT(*) FROM envelope WHERE mailbox_id = mailbox.id),
                        (SELECT COALESCE(SUM(length(body)), 0) FROM envelope WHERE mailbox_id = mailbox.id)
                 FROM mailbox WHERE id = ?1",
                [&id.0[..]],
                |row| {
                    Ok(MailboxRecord {
                        verification_key: fixed(row.get(0)?)?,
                        delivery_verifier: fixed(row.get(1)?)?,
                        envelopes: unsigned(row, 2)?,
                        bytes: unsigned(row, 3)?,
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
                "INSERT INTO mailbox (id, verification_key, delivery_verifier, created_at) VALUES (?1, ?2, ?3, ?4)",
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

    fn delete_envelope(&mut self, id: &MailboxId, envelope: EnvelopeId) -> Result<bool, StoreError> {
        self.connection
            .execute(
                "DELETE FROM envelope WHERE mailbox_id = ?1 AND id = ?2",
                params![&id.0[..], signed(envelope)],
            )
            .map(|deleted| deleted > 0)
            .map_err(failure)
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
}
