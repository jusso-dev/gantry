//! Stores whose files are scanned where they are, and what was found out about each file.

use std::collections::{BTreeMap, HashMap};

use gantry_models::{StorageObject, StorageRun, StorageScan};
use rusqlite::{params, OptionalExtension};

use crate::datastore::{fmt_dt, Datastore};
use crate::error::StoreResult;

pub(crate) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS storage_scans (
    id TEXT PRIMARY KEY,
    updated_at TEXT NOT NULL,
    data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS storage_objects (
    scan_id TEXT NOT NULL,
    object_key TEXT NOT NULL,
    run INTEGER NOT NULL,
    word TEXT NOT NULL,
    is_spill INTEGER NOT NULL,
    is_there INTEGER NOT NULL,
    classification TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (scan_id, object_key)
);
CREATE INDEX IF NOT EXISTS idx_storage_objects_word ON storage_objects(scan_id, is_there, word);
";

/// How many files of a store have one marking.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StorageObjectCount {
    pub classification: String,
    pub files: u64,
    /// Files by verdict. One with malware that is also a spill counts as both.
    pub by_word: BTreeMap<String, u64>,
}

/// Files that were moved, deleted, or removed by somebody else.
pub const PUT_AWAY: &str = "put-away";

/// Which of the files of a store to list.
#[derive(Debug, Default)]
pub struct StorageObjectFilter<'a> {
    /// `malicious`, `spill`, `suspicious`, `clean`, or `not-scanned`. A file can be both of the first
    /// two. Those that were put away or are gone are only in `put-away`.
    pub word: Option<&'a str>,
    /// Part of the name.
    pub text: Option<&'a str>,
    pub offset: u64,
    pub rows: u64,
}

impl Datastore {
    pub fn list_storage_scans(&self) -> StoreResult<Vec<StorageScan>> {
        let conn = self.conn()?;
        let mut query = conn.prepare("SELECT data FROM storage_scans")?;
        let rows = query.query_map([], |r| r.get::<_, String>(0))?;
        let mut scans: Vec<StorageScan> = Vec::new();
        for row in rows {
            scans.push(serde_json::from_str(&row?)?);
        }
        scans.sort_by_key(|scan| scan.name.to_lowercase());
        Ok(scans)
    }

    pub fn get_storage_scan(&self, id: &str) -> StoreResult<Option<StorageScan>> {
        let conn = self.conn()?;
        let sql = "SELECT data FROM storage_scans WHERE id = ?1";
        let data: Option<String> = conn.query_row(sql, [id], |r| r.get(0)).optional()?;
        data.map(|data| Ok(serde_json::from_str(&data)?))
            .transpose()
    }

    pub fn put_storage_scan(&self, scan: &StorageScan) -> StoreResult<()> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO storage_scans (id, updated_at, data) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET updated_at = excluded.updated_at, data = excluded.data",
            params![
                scan.id,
                fmt_dt(scan.updated_at),
                serde_json::to_string(scan)?
            ],
        )?;
        Ok(())
    }

    /// Keep how far a run has got. `false` if the scan is gone, or has begun another run.
    pub fn update_storage_run(&self, id: &str, run: &StorageRun) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let sql = "SELECT data FROM storage_scans WHERE id = ?1";
        let data: Option<String> = tx.query_row(sql, [id], |r| r.get(0)).optional()?;
        let Some(data) = data else {
            return Ok(false);
        };
        let mut scan: StorageScan = serde_json::from_str(&data)?;
        if scan.run.as_ref().is_some_and(|r| r.number != run.number) {
            return Ok(false);
        }
        scan.run = Some(run.clone());
        tx.execute(
            "UPDATE storage_scans SET data = ?2 WHERE id = ?1",
            params![id, serde_json::to_string(&scan)?],
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub fn delete_storage_scan(&self, id: &str) -> StoreResult<bool> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM storage_objects WHERE scan_id = ?1", [id])?;
        let deleted = tx.execute("DELETE FROM storage_scans WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(deleted > 0)
    }

    /// Forget all files of a store, because the scan looks at another one from now on.
    pub fn clear_storage_objects(&self, scan_id: &str) -> StoreResult<()> {
        let conn = self.conn()?;
        conn.execute("DELETE FROM storage_objects WHERE scan_id = ?1", [scan_id])?;
        Ok(())
    }

    /// Have the next run scan files that did not change: those with findings, or all of them.
    pub fn look_again_at_storage_objects(
        &self,
        scan_id: &str,
        only_found: bool,
    ) -> StoreResult<()> {
        let conn = self.conn()?;
        conn.execute(
            "UPDATE storage_objects SET data = json_set(data, '$.version', '')
             WHERE scan_id = ?1 AND (?2 = 0 OR is_spill = 1 OR word = 'malicious')",
            params![scan_id, only_found],
        )?;
        Ok(())
    }

    /// What is known about these files, by name.
    pub fn storage_objects_named(
        &self,
        scan_id: &str,
        keys: &[&str],
    ) -> StoreResult<HashMap<String, StorageObject>> {
        let conn = self.conn()?;
        let mut query = conn.prepare(
            "SELECT data FROM storage_objects
             WHERE scan_id = ?1 AND object_key IN (SELECT value FROM json_each(?2))",
        )?;
        let keys = serde_json::to_string(keys)?;
        let rows = query.query_map(params![scan_id, keys], |r| r.get::<_, String>(0))?;
        let mut known = HashMap::new();
        for row in rows {
            let object: StorageObject = serde_json::from_str(&row?)?;
            known.insert(object.key.clone(), object);
        }
        Ok(known)
    }

    pub fn put_storage_object(
        &self,
        scan_id: &str,
        run: u64,
        object: &StorageObject,
    ) -> StoreResult<()> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO storage_objects
                (scan_id, object_key, run, word, is_spill, is_there, classification, scanned_at, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(scan_id, object_key) DO UPDATE SET
                run = excluded.run, word = excluded.word, is_spill = excluded.is_spill,
                is_there = excluded.is_there,
                classification = excluded.classification, scanned_at = excluded.scanned_at,
                data = excluded.data",
            params![
                scan_id,
                object.key,
                run as i64,
                object.word(),
                object.is_spill,
                object.action.is_none(),
                object.classification,
                fmt_dt(object.scanned_at),
                serde_json::to_string(object)?,
            ],
        )?;
        Ok(())
    }

    /// Note that these files are still there.
    pub fn storage_objects_seen(&self, scan_id: &str, run: u64, keys: &[&str]) -> StoreResult<()> {
        let conn = self.conn()?;
        conn.execute(
            "UPDATE storage_objects SET run = ?2
             WHERE scan_id = ?1 AND object_key IN (SELECT value FROM json_each(?3))",
            params![scan_id, run as i64, serde_json::to_string(keys)?],
        )?;
        Ok(())
    }

    /// After a run over the whole store, forget the files that were not there any more. What was found
    /// in one stays on record.
    pub fn storage_objects_gone(&self, scan_id: &str, run: u64) -> StoreResult<()> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM storage_objects
             WHERE scan_id = ?1 AND run < ?2 AND is_spill = 0 AND word <> 'malicious'",
            params![scan_id, run as i64],
        )?;
        tx.execute(
            "UPDATE storage_objects SET is_there = 0, data = json_set(data, '$.action', 'gone')
             WHERE scan_id = ?1 AND run < ?2 AND is_there = 1",
            params![scan_id, run as i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// How many files there are, for each marking.
    pub fn storage_object_counts(&self, scan_id: &str) -> StoreResult<Vec<StorageObjectCount>> {
        let conn = self.conn()?;
        let mut query = conn.prepare(
            "SELECT classification, word, is_spill, is_there, COUNT(*) FROM storage_objects
             WHERE scan_id = ?1 GROUP BY 1, 2, 3, 4 ORDER BY 1",
        )?;
        let mut rows = query.query([scan_id])?;
        let mut counts: Vec<StorageObjectCount> = Vec::new();
        while let Some(row) = rows.next()? {
            let (classification, word): (String, String) = (row.get(0)?, row.get(1)?);
            let (is_spill, is_there): (bool, bool) = (row.get(2)?, row.get(3)?);
            let files = row.get::<_, i64>(4)? as u64;
            if counts
                .last()
                .is_none_or(|c| c.classification != classification)
            {
                counts.push(StorageObjectCount {
                    classification,
                    ..Default::default()
                });
            }
            let Some(count) = counts.last_mut() else {
                continue;
            };
            count.files += files;
            let is_both = is_spill && word == "malicious";
            let words = match (is_there, is_both) {
                (false, _) => vec![PUT_AWAY],
                (true, true) => vec!["malicious", "spill"],
                (true, false) => vec![word.as_str()],
            };
            for word in words {
                *count.by_word.entry(word.to_string()).or_default() += files;
            }
        }
        Ok(counts)
    }

    /// The files of a store with one of these markings, worst and latest first, and how many there are.
    pub fn list_storage_objects(
        &self,
        scan_id: &str,
        markings: &[String],
        filter: &StorageObjectFilter,
    ) -> StoreResult<(Vec<StorageObject>, u64)> {
        let conn = self.conn()?;
        let wanted = "FROM storage_objects WHERE scan_id = ?1
             AND classification IN (SELECT value FROM json_each(?2))
             AND (?3 IS NULL OR (?3 = 'put-away' AND is_there = 0)
                OR (is_there = 1 AND (word = ?3 OR (?3 = 'spill' AND is_spill = 1))))
             AND (?4 IS NULL OR instr(lower(object_key), lower(?4)) > 0)";
        let markings = serde_json::to_string(markings)?;
        let total: i64 = conn.query_row(
            &format!("SELECT COUNT(*) {wanted}"),
            params![scan_id, markings, filter.word, filter.text],
            |r| r.get(0),
        )?;
        let mut query = conn.prepare(&format!(
            "SELECT data {wanted} ORDER BY is_there DESC, CASE word
                WHEN 'malicious' THEN 0 WHEN 'spill' THEN 1 WHEN 'suspicious' THEN 2
                WHEN 'not-scanned' THEN 3 ELSE 4 END, scanned_at DESC, object_key
             LIMIT ?5 OFFSET ?6"
        ))?;
        let rows = query.query_map(
            params![
                scan_id,
                markings,
                filter.word,
                filter.text,
                filter.rows as i64,
                filter.offset as i64
            ],
            |r| r.get::<_, String>(0),
        )?;
        let mut objects = Vec::new();
        for row in rows {
            objects.push(serde_json::from_str(&row?)?);
        }
        Ok((objects, total as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use gantry_models::Verdict;

    fn object(key: &str, verdict: Option<Verdict>, is_spill: bool) -> StorageObject {
        let marking = if is_spill { "TLP:RED" } else { "TLP:CLEAR" };
        serde_json::from_value(serde_json::json!({
            "key": key, "version": "1", "verdict": verdict, "is_spill": is_spill,
            "classification": marking, "scanned_at": Utc::now(),
        }))
        .unwrap()
    }

    #[test]
    fn files_are_listed_counted_and_forgotten() {
        let db = Datastore::in_memory().unwrap();
        for object in [
            object("in/clean.txt", Some(Verdict::Info), false),
            object("in/worm.exe", Some(Verdict::Malicious), false),
            object("in/PLAN.docx", Some(Verdict::Info), true),
            object("in/huge.iso", None, false),
        ] {
            db.put_storage_object("s", 1, &object).unwrap();
        }
        db.put_storage_object("other", 1, &object("x", None, false))
            .unwrap();
        let names = |markings: &[&str], filter: StorageObjectFilter| {
            let markings: Vec<String> = markings.iter().map(|m| m.to_string()).collect();
            let rows = 10;
            let filter = StorageObjectFilter { rows, ..filter };
            let (objects, total) = db.list_storage_objects("s", &markings, &filter).unwrap();
            assert_eq!(objects.len() as u64, total);
            objects.into_iter().map(|o| o.key).collect::<Vec<_>>()
        };
        let all = ["TLP:CLEAR", "TLP:RED"];
        assert_eq!(
            names(&all, Default::default()),
            ["in/worm.exe", "in/PLAN.docx", "in/huge.iso", "in/clean.txt"]
        );
        let cleared = names(&all[..1], Default::default());
        assert!(!cleared.iter().any(|key| key == "in/PLAN.docx"));
        let with = |word, text| StorageObjectFilter {
            word,
            text,
            ..Default::default()
        };
        assert_eq!(names(&all, with(Some("spill"), None)), ["in/PLAN.docx"]);
        assert_eq!(names(&all, with(None, Some("plan"))), ["in/PLAN.docx"]);
        let mut both = object("in/both.exe", Some(Verdict::Malicious), true);
        db.put_storage_object("s", 1, &both).unwrap();
        assert_eq!(names(&all, with(Some("spill"), None)).len(), 2);
        both.action = Some("deleted".to_string());
        let red = |db: &Datastore| {
            let counts = db.storage_object_counts("s").unwrap();
            let red = counts.into_iter().find(|c| c.classification == "TLP:RED");
            let red = red.unwrap();
            let of = |word: &str| red.by_word.get(word).copied().unwrap_or(0);
            (red.files, of("spill"), of("malicious"), of(PUT_AWAY))
        };
        assert_eq!(red(&db), (2, 2, 1, 0));
        db.put_storage_object("s", 1, &both).unwrap();
        assert_eq!(red(&db), (2, 1, 0, 1));
        assert_eq!(names(&all, with(Some(PUT_AWAY), None)), ["in/both.exe"]);
        assert_eq!(names(&all, with(Some("spill"), None)), ["in/PLAN.docx"]);

        let known = db.storage_objects_named("s", &["in/clean.txt", "in/%"]);
        assert_eq!(known.unwrap().len(), 1);
        db.look_again_at_storage_objects("s", true).unwrap();
        let known = db.storage_objects_named("s", &["in/worm.exe", "in/clean.txt"]);
        let known = known.unwrap();
        assert_eq!(known["in/worm.exe"].version, "");
        assert_eq!(known["in/clean.txt"].version, "1");
        db.storage_objects_seen("s", 2, &["in/huge.iso"]).unwrap();
        db.storage_objects_gone("s", 2).unwrap();
        assert_eq!(
            names(&all, Default::default()),
            ["in/huge.iso", "in/both.exe", "in/worm.exe", "in/PLAN.docx"]
        );
        let known = db.storage_objects_named("s", &["in/worm.exe", "in/huge.iso"]);
        let known = known.unwrap();
        assert_eq!(known["in/worm.exe"].action.as_deref(), Some("gone"));
        assert_eq!(known["in/huge.iso"].action, None);
    }

    #[test]
    fn progress_of_an_earlier_run_is_not_kept() {
        let db = Datastore::in_memory().unwrap();
        let mut scan: StorageScan =
            serde_json::from_str(r#"{"id":"s","name":"n","kind":"s3","bucket":"b"}"#).unwrap();
        let mut run = StorageRun {
            number: 1,
            ..Default::default()
        };
        assert!(!db.update_storage_run("s", &run).unwrap());
        db.put_storage_scan(&scan).unwrap();
        assert!(db.update_storage_run("s", &run).unwrap());
        run.number = 2;
        scan.run = Some(run.clone());
        db.put_storage_scan(&scan).unwrap();
        run.number = 1;
        assert!(!db.update_storage_run("s", &run).unwrap());
        assert!(db.delete_storage_scan("s").unwrap());
        assert!(db.list_storage_scans().unwrap().is_empty());
    }
}
