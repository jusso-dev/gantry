//! Searches through stored files, and which files there are to search.

use chrono::{DateTime, Duration, Utc};
use gantry_models::{Hunt, TransferQuarantineItem};
use rusqlite::{params, OptionalExtension};

use crate::datastore::{fmt_dt, parse_dt, Datastore};
use crate::error::StoreResult;

pub(crate) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS hunts (
    id TEXT PRIMARY KEY,
    started_by TEXT NOT NULL,
    started_at TEXT NOT NULL,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hunts_started_at ON hunts(started_at);
";

/// How long hunts are kept. They quote from files that may have been deleted since.
const DAYS_KEPT: i64 = 30;

/// A file whose contents may still be there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredFile {
    pub sha256: String,
    pub name: Option<String>,
    pub classification: String,
    pub at: DateTime<Utc>,
    pub sid: Option<String>,
    pub transfer_id: Option<String>,
}

impl Datastore {
    /// What a submitted file was called, the last time that it came in.
    pub fn name_of_file(&self, sha256: &str) -> StoreResult<Option<String>> {
        let conn = self.conn()?;
        let sql = "SELECT name FROM submission_files WHERE sha256 = ?1 ORDER BY rowid DESC LIMIT 1";
        Ok(conn.query_row(sql, [sha256], |r| r.get(0)).optional()?)
    }

    /// The files that came in with submissions since then and that somebody may see, by their marking,
    /// latest first. What was in them is there too.
    pub fn submitted_files(
        &self,
        since: DateTime<Utc>,
        most: usize,
        is_visible: impl Fn(&str) -> bool,
    ) -> StoreResult<Vec<StoredFile>> {
        let conn = self.conn()?;
        let mut query = conn.prepare(
            "SELECT f.sha256, e.name, f.classification, f.seen_last, e.sid
             FROM files f LEFT JOIN submission_files e
                ON e.rowid = (SELECT MAX(rowid) FROM submission_files WHERE sha256 = f.sha256)
             WHERE f.seen_last >= ?1 ORDER BY f.seen_last DESC",
        )?;
        let rows = query.query_map([fmt_dt(since)], |r| {
            Ok(StoredFile {
                sha256: r.get(0)?,
                name: r.get(1)?,
                classification: r.get(2)?,
                at: parse_dt(&r.get::<_, String>(3)?).unwrap_or_default(),
                sid: r.get(4)?,
                transfer_id: None,
            })
        })?;
        let mut files = Vec::new();
        for file in rows {
            let file: StoredFile = file?;
            if is_visible(&file.classification) {
                files.push(file);
            }
            if files.len() == most {
                break;
            }
        }
        Ok(files)
    }

    /// The files of the transfers since then that somebody may see, latest first, as they came in.
    pub fn transferred_files(
        &self,
        since: DateTime<Utc>,
        most: usize,
        is_visible: impl Fn(&TransferQuarantineItem) -> bool,
    ) -> StoreResult<Vec<StoredFile>> {
        let conn = self.conn()?;
        let mut query = conn.prepare(
            "SELECT data FROM transfer_quarantine WHERE created_at >= ?1 ORDER BY created_at DESC",
        )?;
        let mut rows = query.query([fmt_dt(since)])?;
        let mut files = Vec::new();
        while let Some(row) = rows.next()? {
            let item: TransferQuarantineItem = serde_json::from_str(&row.get::<_, String>(0)?)?;
            if !is_visible(&item) {
                continue;
            }
            files.push(StoredFile {
                sha256: item.sha256.to_ascii_lowercase(),
                name: Some(item.filename),
                classification: item.classification,
                at: item.created_at,
                sid: None,
                transfer_id: Some(item.id),
            });
            if files.len() == most {
                break;
            }
        }
        Ok(files)
    }

    pub fn put_hunt(&self, hunt: &Hunt) -> StoreResult<()> {
        let conn = self.conn()?;
        let data = serde_json::to_string(hunt)?;
        conn.execute(
            "INSERT INTO hunts (id, started_by, started_at, data) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data",
            params![hunt.id, hunt.by, fmt_dt(hunt.started_at), data],
        )?;
        Ok(())
    }

    /// Keep how far a hunt is. `false` if somebody deleted it.
    pub fn update_hunt(&self, hunt: &Hunt) -> StoreResult<bool> {
        let conn = self.conn()?;
        let data = serde_json::to_string(hunt)?;
        let changed = conn.execute(
            "UPDATE hunts SET data = ?2 WHERE id = ?1",
            params![hunt.id, data],
        )?;
        Ok(changed == 1)
    }

    pub fn get_hunt(&self, id: &str) -> StoreResult<Option<Hunt>> {
        let conn = self.conn()?;
        let sql = "SELECT data FROM hunts WHERE id = ?1";
        let data: Option<String> = conn.query_row(sql, [id], |r| r.get(0)).optional()?;
        data.map(|data| Ok(serde_json::from_str(&data)?))
            .transpose()
    }

    /// The latest hunts of somebody, or of everybody, without what they found.
    pub fn list_hunts(&self, by: Option<&str>, most: usize) -> StoreResult<Vec<Hunt>> {
        let conn = self.conn()?;
        let mut query = conn.prepare(
            "SELECT json_remove(data, '$.matches') FROM hunts
             WHERE ?1 IS NULL OR started_by = ?1 ORDER BY started_at DESC LIMIT ?2",
        )?;
        let rows = query.query_map(params![by, most as i64], |r| r.get::<_, String>(0))?;
        let mut hunts = Vec::new();
        for row in rows {
            hunts.push(serde_json::from_str(&row?)?);
        }
        Ok(hunts)
    }

    /// Delete old hunts. Hunts that go on are not that old.
    pub fn forget_hunts(&self, now: DateTime<Utc>) -> StoreResult<()> {
        let conn = self.conn()?;
        let before = fmt_dt(now - Duration::days(DAYS_KEPT));
        conn.execute("DELETE FROM hunts WHERE started_at < ?1", [before])?;
        Ok(())
    }

    pub fn delete_hunt(&self, id: &str) -> StoreResult<bool> {
        let conn = self.conn()?;
        Ok(conn.execute("DELETE FROM hunts WHERE id = ?1", [id])? > 0)
    }
}
