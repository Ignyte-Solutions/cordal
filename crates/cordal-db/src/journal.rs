use camino::Utf8Path;
use cordal_core::ids::{DeviceId, ObjectId, WorkspaceId};
use rusqlite::{Connection, OptionalExtension, params};

#[derive(Debug)]
pub struct JournalDb {
    connection: Connection,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JournalEntryDraft {
    pub workspace_id: WorkspaceId,
    pub device_id: DeviceId,
    pub encrypted_path: Vec<u8>,
    pub change_kind: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JournalEntry {
    pub id: i64,
    pub workspace_id: WorkspaceId,
    pub device_id: DeviceId,
    pub encrypted_path: Vec<u8>,
    pub change_kind: String,
    pub status: JournalStatus,
    pub uploaded_object_id: Option<ObjectId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JournalStatus {
    Observed,
    Uploaded,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetryState {
    pub operation_key: String,
    pub attempts: u32,
    pub next_attempt_after_ms: u64,
    pub last_error: String,
}

#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("invalid id in database: {0}")]
    InvalidId(#[from] cordal_core::ids::OpaqueIdError),
    #[error("unknown journal status: {0}")]
    UnknownStatus(String),
    #[error("retry value is out of range: {field}")]
    RetryValueOutOfRange { field: &'static str },
}

impl JournalDb {
    pub fn open(path: &Utf8Path) -> Result<Self, JournalError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }

        let connection = Connection::open(path.as_std_path())?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.execute_batch(include_str!("schema.sql"))?;
        Ok(Self { connection })
    }

    pub fn journal_mode(&self) -> Result<String, JournalError> {
        self.connection
            .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
            .map(|mode| mode.to_lowercase())
            .map_err(Into::into)
    }

    pub fn has_table(&self, table: &str) -> Result<bool, JournalError> {
        self.connection
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map(|value| value.is_some())
            .map_err(Into::into)
    }

    pub fn journal_local_change(&self, draft: JournalEntryDraft) -> Result<i64, JournalError> {
        self.connection.execute(
            "INSERT INTO journal_entries (workspace_id, device_id, encrypted_path, change_kind, status)
             VALUES (?1, ?2, ?3, ?4, 'observed')",
            params![
                draft.workspace_id.as_str(),
                draft.device_id.as_str(),
                draft.encrypted_path,
                draft.change_kind,
            ],
        )?;
        Ok(self.connection.last_insert_rowid())
    }

    pub fn journal_local_change_if_changed(
        &self,
        draft: JournalEntryDraft,
        path_digest: Vec<u8>,
        content_fingerprint: &str,
    ) -> Result<Option<i64>, JournalError> {
        let existing = self
            .connection
            .query_row(
                "SELECT content_fingerprint FROM observed_paths WHERE path_digest = ?1",
                [&path_digest],
                |row| row.get::<_, String>(0),
            )
            .optional()?;

        if existing.as_deref() == Some(content_fingerprint) {
            return Ok(None);
        }

        let entry_id = self.journal_local_change(draft)?;
        self.connection.execute(
            "INSERT INTO observed_paths (path_digest, content_fingerprint, last_journal_entry_id)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(path_digest) DO UPDATE SET
               content_fingerprint = excluded.content_fingerprint,
               last_journal_entry_id = excluded.last_journal_entry_id,
               updated_at = CURRENT_TIMESTAMP",
            params![path_digest, content_fingerprint, entry_id],
        )?;
        Ok(Some(entry_id))
    }

    pub fn record_remote_observed_path(
        &self,
        workspace_id: &WorkspaceId,
        device_id: &DeviceId,
        path_digest: Vec<u8>,
        content_fingerprint: &str,
    ) -> Result<i64, JournalError> {
        self.connection.execute(
            "INSERT INTO journal_entries (workspace_id, device_id, encrypted_path, change_kind, status, manifest_committed_at)
             VALUES (?1, ?2, ?3, 'remote_apply', 'committed', CURRENT_TIMESTAMP)",
            params![workspace_id.as_str(), device_id.as_str(), &path_digest],
        )?;
        let entry_id = self.connection.last_insert_rowid();
        self.connection.execute(
            "INSERT INTO observed_paths (path_digest, content_fingerprint, last_journal_entry_id)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(path_digest) DO UPDATE SET
               content_fingerprint = excluded.content_fingerprint,
               last_journal_entry_id = excluded.last_journal_entry_id,
               updated_at = CURRENT_TIMESTAMP",
            params![path_digest, content_fingerprint, entry_id],
        )?;
        Ok(entry_id)
    }

    pub fn observed_content_fingerprint(
        &self,
        path_digest: &[u8],
    ) -> Result<Option<String>, JournalError> {
        self.connection
            .query_row(
                "SELECT content_fingerprint FROM observed_paths WHERE path_digest = ?1",
                [path_digest],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn observed_path_was_remote_apply(&self, path_digest: &[u8]) -> Result<bool, JournalError> {
        self.connection
            .query_row(
                "SELECT journal_entries.change_kind
                 FROM observed_paths
                 JOIN journal_entries
                   ON journal_entries.id = observed_paths.last_journal_entry_id
                 WHERE observed_paths.path_digest = ?1",
                [path_digest],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map(|change_kind| change_kind.as_deref() == Some("remote_apply"))
            .map_err(Into::into)
    }

    pub fn mark_uploaded(&self, entry_id: i64, object_id: &ObjectId) -> Result<(), JournalError> {
        self.connection.execute(
            "UPDATE journal_entries
             SET status = 'uploaded', uploaded_object_id = ?2, uploaded_at = CURRENT_TIMESTAMP
             WHERE id = ?1 AND manifest_committed_at IS NULL",
            params![entry_id, object_id.as_str()],
        )?;
        self.connection.execute(
            "INSERT INTO pending_uploads (journal_entry_id, object_id)
             VALUES (?1, ?2)",
            params![entry_id, object_id.as_str()],
        )?;
        Ok(())
    }

    pub fn mark_manifest_committed(&self, entry_id: i64) -> Result<(), JournalError> {
        self.connection.execute(
            "UPDATE journal_entries
             SET status = 'committed', manifest_committed_at = CURRENT_TIMESTAMP
             WHERE id = ?1",
            [entry_id],
        )?;
        Ok(())
    }

    pub fn mark_all_pending_manifest_committed(
        &self,
        workspace_id: &WorkspaceId,
        device_id: &DeviceId,
    ) -> Result<usize, JournalError> {
        self.connection
            .execute(
                "UPDATE journal_entries
                 SET status = 'committed', manifest_committed_at = CURRENT_TIMESTAMP
                 WHERE workspace_id = ?1 AND device_id = ?2 AND manifest_committed_at IS NULL",
                params![workspace_id.as_str(), device_id.as_str()],
            )
            .map_err(Into::into)
    }

    pub fn mark_pending_manifest_committed_for_path_digests(
        &self,
        workspace_id: &WorkspaceId,
        device_id: &DeviceId,
        path_digests: &[Vec<u8>],
    ) -> Result<usize, JournalError> {
        let mut committed = 0;
        for path_digest in path_digests {
            committed += self.connection.execute(
                "UPDATE journal_entries
                 SET status = 'committed', manifest_committed_at = CURRENT_TIMESTAMP
                 WHERE workspace_id = ?1
                   AND device_id = ?2
                   AND encrypted_path = ?3
                   AND manifest_committed_at IS NULL",
                params![workspace_id.as_str(), device_id.as_str(), path_digest],
            )?;
        }
        Ok(committed)
    }

    pub fn pending_journal_entries(&self) -> Result<Vec<JournalEntry>, JournalError> {
        let mut statement = self.connection.prepare(
            "SELECT id, workspace_id, device_id, encrypted_path, change_kind, status, uploaded_object_id
             FROM journal_entries
             WHERE manifest_committed_at IS NULL
             ORDER BY id ASC",
        )?;
        let rows = statement.query_map([], decode_entry)?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row?);
        }
        Ok(entries)
    }

    pub fn record_retry_failure(
        &self,
        operation_key: &str,
        attempts: u32,
        next_attempt_after_ms: u64,
        last_error: &str,
    ) -> Result<(), JournalError> {
        let attempts = i64::from(attempts);
        let next_attempt_after_ms = i64::try_from(next_attempt_after_ms).map_err(|_| {
            JournalError::RetryValueOutOfRange {
                field: "next_attempt_after_ms",
            }
        })?;
        self.connection.execute(
            "INSERT INTO retry_state (operation_key, attempts, next_attempt_after_ms, last_error)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(operation_key) DO UPDATE SET
               attempts = excluded.attempts,
               next_attempt_after_ms = excluded.next_attempt_after_ms,
               last_error = excluded.last_error,
               updated_at = CURRENT_TIMESTAMP",
            params![operation_key, attempts, next_attempt_after_ms, last_error,],
        )?;
        Ok(())
    }

    pub fn retry_state(&self, operation_key: &str) -> Result<Option<RetryState>, JournalError> {
        self.connection
            .query_row(
                "SELECT operation_key, attempts, next_attempt_after_ms, last_error
                 FROM retry_state
                 WHERE operation_key = ?1",
                [operation_key],
                decode_retry_state,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn clear_retry_state(&self, operation_key: &str) -> Result<(), JournalError> {
        self.connection.execute(
            "DELETE FROM retry_state WHERE operation_key = ?1",
            [operation_key],
        )?;
        Ok(())
    }

    pub fn store_sync_cursor(
        &self,
        workspace_id: &WorkspaceId,
        cursor: &str,
    ) -> Result<(), JournalError> {
        self.connection.execute(
            "INSERT INTO sync_cursors (workspace_id, opaque_cursor)
             VALUES (?1, ?2)
             ON CONFLICT(workspace_id) DO UPDATE SET
               opaque_cursor = excluded.opaque_cursor,
               updated_at = CURRENT_TIMESTAMP",
            params![workspace_id.as_str(), cursor],
        )?;
        Ok(())
    }

    pub fn sync_cursor(&self, workspace_id: &WorkspaceId) -> Result<Option<String>, JournalError> {
        self.connection
            .query_row(
                "SELECT opaque_cursor FROM sync_cursors WHERE workspace_id = ?1",
                [workspace_id.as_str()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn clear_sync_cursor(&self, workspace_id: &WorkspaceId) -> Result<(), JournalError> {
        self.connection.execute(
            "DELETE FROM sync_cursors WHERE workspace_id = ?1",
            [workspace_id.as_str()],
        )?;
        Ok(())
    }
}

fn decode_entry(row: &rusqlite::Row<'_>) -> Result<JournalEntry, rusqlite::Error> {
    let workspace_id = row.get::<_, String>(1)?;
    let device_id = row.get::<_, String>(2)?;
    let status = row.get::<_, String>(5)?;
    let uploaded_object_id = row.get::<_, Option<String>>(6)?;

    Ok(JournalEntry {
        id: row.get(0)?,
        workspace_id: WorkspaceId::parse(workspace_id).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                1,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?,
        device_id: DeviceId::parse(device_id).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?,
        encrypted_path: row.get(3)?,
        change_kind: row.get(4)?,
        status: match status.as_str() {
            "observed" => JournalStatus::Observed,
            "uploaded" => JournalStatus::Uploaded,
            other => {
                return Err(rusqlite::Error::FromSqlConversionFailure(
                    5,
                    rusqlite::types::Type::Text,
                    Box::new(JournalError::UnknownStatus(other.to_owned())),
                ));
            }
        },
        uploaded_object_id: uploaded_object_id
            .map(ObjectId::parse)
            .transpose()
            .map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    6,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?,
    })
}

fn decode_retry_state(row: &rusqlite::Row<'_>) -> Result<RetryState, rusqlite::Error> {
    let attempts = row.get::<_, i64>(1)?;
    let next_attempt_after_ms = row.get::<_, i64>(2)?;
    Ok(RetryState {
        operation_key: row.get(0)?,
        attempts: u32::try_from(attempts).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                1,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })?,
        next_attempt_after_ms: u64::try_from(next_attempt_after_ms).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                2,
                rusqlite::types::Type::Integer,
                Box::new(error),
            )
        })?,
        last_error: row.get(3)?,
    })
}
