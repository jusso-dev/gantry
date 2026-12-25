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
    classification TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (scan_id, object_key)
);
CREATE INDEX IF NOT EXISTS idx_storage_objects_word ON storage_objects(scan_id, word, scanned_at);
";

/// Which of the files of a store to list.
#[derive(Debug, Default)]
pub struct StorageObjectFilter<'a> {
    /// `malicious`, `spill`, `suspicious`, `clean`, or `not-scanned`. `spill` also has malware.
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
                (scan_id, object_key, run, word, is_spill, classification, scanned_at, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(scan_id, object_key) DO UPDATE SET
                run = excluded.run, word = excluded.word, is_spill = excluded.is_spill,
                classification = excluded.classification, scanned_at = excluded.scanned_at,
                data = excluded.data",
            params![
                scan_id,
                object.key,
                run as i64,
                object.word(),
                object.is_spill,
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
            "UPDATE storage_objects SET data = json_set(data, '$.action', 'gone')
             WHERE scan_id = ?1 AND run < ?2 AND json_extract(data, '$.action') IS NULL",
            params![scan_id, run as i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// How many files there are by marking and verdict. Files with malware that are also spills are
    /// counted as `malicious`.
    pub fn storage_object_counts(
        &self,
        scan_id: &str,
    ) -> StoreResult<BTreeMap<(String, String), u64>> {
        let conn = self.conn()?;
        let mut query = conn.prepare(
            "SELECT classification, word, COUNT(*) FROM storage_objects
             WHERE scan_id = ?1 GROUP BY classification, word",
        )?;
        let rows = query.query_map([scan_id], |r| {
            let of = (r.get::<_, String>(0)?, r.get::<_, String>(1)?);
            Ok((of, r.get::<_, i64>(2)? as u64))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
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
             AND (?3 IS NULL OR word = ?3 OR (?3 = 'spill' AND is_spill = 1))
             AND (?4 IS NULL OR instr(lower(object_key), lower(?4)) > 0)";
        let markings = serde_json::to_string(markings)?;
        let total: i64 = conn.query_row(
            &format!("SELECT COUNT(*) {wanted}"),
            params![scan_id, markings, filter.word, filter.text],
            |r| r.get(0),
        )?;
        let mut query = conn.prepare(&format!(
            "SELECT data {wanted} ORDER BY CASE word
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
        assert!(!cleared.contains(&"in/PLAN.docx".to_string()));
        let with = |word, text| StorageObjectFilter {
            word,
            text,
            ..Default::default()
        };
        assert_eq!(names(&all, with(Some("spill"), None)), ["in/PLAN.docx"]);
        assert_eq!(names(&all, with(None, Some("plan"))), ["in/PLAN.docx"]);
        let counts = db.storage_object_counts("s").unwrap();
        assert_eq!(counts[&("TLP:RED".to_string(), "spill".to_string())], 1);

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
            ["in/worm.exe", "in/PLAN.docx", "in/huge.iso"]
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
