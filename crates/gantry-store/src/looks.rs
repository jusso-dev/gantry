//! Who looked at the content of a transfer before deciding about it.

use chrono::{DateTime, Utc};
use rusqlite::{params, OptionalExtension};

use crate::datastore::{fmt_dt, parse_dt, Datastore};
use crate::error::StoreResult;

pub(crate) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS transfer_looks (
    transfer_id TEXT NOT NULL,
    reviewer TEXT NOT NULL COLLATE NOCASE,
    sha256 TEXT NOT NULL,
    looked_at TEXT NOT NULL,
    PRIMARY KEY (transfer_id, reviewer, sha256)
);
";

impl Datastore {
    /// Note that `reviewer` has seen the file with this hash, which is what would leave.
    pub fn note_look(&self, transfer_id: &str, reviewer: &str, sha256: &str) -> StoreResult<()> {
        self.conn()?.execute(
            "INSERT INTO transfer_looks (transfer_id, reviewer, sha256, looked_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT DO UPDATE SET looked_at = excluded.looked_at",
            params![transfer_id, reviewer, sha256, fmt_dt(Utc::now())],
        )?;
        Ok(())
    }

    /// When `reviewer` last saw the file with this hash. Another file does not count, not even if the
    /// transfer had it before.
    pub fn last_look(
        &self,
        transfer_id: &str,
        reviewer: &str,
        sha256: &str,
    ) -> StoreResult<Option<DateTime<Utc>>> {
        let conn = self.conn()?;
        let sql = "SELECT looked_at FROM transfer_looks
                   WHERE transfer_id = ?1 AND reviewer = ?2 AND sha256 = ?3";
        let at: Option<String> = conn
            .query_row(sql, params![transfer_id, reviewer, sha256], |r| r.get(0))
            .optional()?;
        Ok(at.and_then(|at| parse_dt(&at).ok()))
    }

    /// Forget the looks at transfers that are gone.
    pub fn forget_looks(&self) -> StoreResult<()> {
        self.conn()?.execute(
            "DELETE FROM transfer_looks
             WHERE transfer_id NOT IN (SELECT id FROM transfer_quarantine)",
            [],
        )?;
        Ok(())
    }
}
