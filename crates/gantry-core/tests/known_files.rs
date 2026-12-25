//! Files that somebody has submitted before with a higher marking.

use std::io::Write;

use gantry_core::GantryEngine;
use gantry_markings::ClassificationEngine;
use gantry_models::{Submission, SubmissionParams, User, Verdict};
use gantry_store::Storage;
use serde_json::json;

const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

fn engine(dir: &std::path::Path) -> GantryEngine {
    let storage = Storage::open(dir, ClassificationEngine::default()).unwrap();
    let engine = GantryEngine::with_defaults(storage);
    engine.bootstrap().unwrap();
    for (name, clearance) in [("boss", "TLP:RED"), ("jo", "TLP:CLEAR")] {
        let user: User = serde_json::from_value(json!({
            "username": name, "name": name, "classification": clearance, "roles": ["user"],
            "is_active": true, "created": chrono::Utc::now(),
        }))
        .unwrap();
        engine.db().put_user(&user).unwrap();
    }
    engine
}

async fn submit(
    engine: &GantryEngine,
    who: &str,
    marking: &str,
    name: &str,
    data: &[u8],
) -> Submission {
    let params = SubmissionParams {
        classification: marking.to_string(),
        ..Default::default()
    };
    engine
        .submit_and_wait(data.to_vec(), name, params, who)
        .await
        .unwrap()
}

fn archive(name: &str, data: &[u8]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    zip.start_file(name, options).unwrap();
    zip.write_all(data).unwrap();
    zip.finish().unwrap().into_inner()
}

#[tokio::test]
async fn malware_is_found_even_if_somebody_marked_it_higher_before() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    let known = submit(&engine, "boss", "TLP:RED", "sample.com", EICAR).await;
    assert_eq!(known.verdict, Verdict::HighlyMalicious);

    let zip = archive("invoice.com", EICAR);
    for (name, data) in [("mail.zip", zip.as_slice()), ("invoice.com", EICAR)] {
        let found = submit(&engine, "jo", "TLP:CLEAR", name, data).await;
        assert_eq!(found.verdict, Verdict::HighlyMalicious, "{name}");
        assert_eq!(found.max_score, known.max_score, "{name}");
        // What they submitted stays visible to them, and says nothing about the earlier copy.
        assert_eq!(found.classification, "TLP:CLEAR", "{name}");
        let view = engine
            .build_submission_full(&found.sid, Some("TLP:CLEAR"))
            .unwrap()
            .unwrap();
        let file = &view.files[&known.files[0].sha256];
        assert_eq!(
            (file.classification.as_str(), file.seen_count),
            ("TLP:CLEAR", 1)
        );
        assert_eq!(file.seen_first, found.times.submitted);
        assert_eq!(view.submission.max_score, known.max_score, "{name}");
        assert!(!view.summary.filtered, "{name}");
        let text = serde_json::to_string(&view).unwrap();
        assert!(
            !text.contains("TLP:RED") && !text.contains("sample.com"),
            "{text}"
        );
        let mut node = &view.file_tree[0];
        while let Some(child) = node.children.first() {
            node = child;
        }
        assert_eq!(node.name, ["invoice.com"]);
    }

    // The stored file keeps its marking, and the people who may read the audit log can tell.
    let sha256 = &known.files[0].sha256;
    let stored = engine.db().get_file(sha256).unwrap().unwrap();
    assert_eq!(stored.classification, "TLP:RED");
    let (entries, total) = engine
        .db()
        .list_audit_logs(10, 0, Some("submission.marked_higher_before"))
        .unwrap();
    assert_eq!(total, 2);
    assert_eq!(entries[0].actor, "jo");
    assert_eq!(entries[0].detail["known_as"], "TLP:RED");
}

#[tokio::test]
async fn somebody_who_is_cleared_for_the_higher_marking_gets_it() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    submit(&engine, "boss", "TLP:RED", "sample.com", EICAR).await;
    let zip = archive("invoice.com", EICAR);
    for (name, data) in [("mail.zip", zip.as_slice()), ("invoice.com", EICAR)] {
        let again = submit(&engine, "boss", "TLP:CLEAR", name, data).await;
        assert_eq!(again.classification, "TLP:RED", "{name}");
        assert_eq!(again.verdict, Verdict::HighlyMalicious, "{name}");
    }
}

#[tokio::test]
async fn a_file_is_analysed_as_what_it_is_called_now() {
    // Only the name says that this is a batch file.
    let script = b"start calc\r\ndel *.log\r\n";
    let fresh_dir = tempfile::tempdir().unwrap();
    let fresh = engine(fresh_dir.path());
    let expected = submit(&fresh, "jo", "TLP:CLEAR", "invoice.bat", script).await;
    let services = |engine: &GantryEngine, submission: &Submission| {
        let view = engine
            .build_submission_full(&submission.sid, None)
            .unwrap()
            .unwrap();
        let mut names: Vec<String> = view
            .results
            .values()
            .map(|r| r.service_name.clone())
            .collect();
        names.sort();
        (
            names,
            view.files[&submission.files[0].sha256].file_type.clone(),
        )
    };

    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    submit(&engine, "jo", "TLP:CLEAR", "invoice.txt", script).await;
    submit(&engine, "jo", "TLP:CLEAR", "invoice", script).await;
    let again = submit(&engine, "jo", "TLP:CLEAR", "invoice.bat", script).await;
    assert_eq!(services(&engine, &again), services(&fresh, &expected));
    assert_eq!(again.max_score, expected.max_score);
    assert_eq!(services(&engine, &again).1, "code/batch");

    // A name that says less does not take that back.
    let later = submit(&engine, "jo", "TLP:CLEAR", "invoice", script).await;
    assert_eq!(services(&engine, &later).1, "code/batch");
}

#[tokio::test]
async fn matches_are_counted_for_the_signature_that_they_are_from() {
    let dir = tempfile::tempdir().unwrap();
    let engine = engine(dir.path());
    let mut rule = engine.db().get_deployed_signatures(None).unwrap().remove(0);
    let edited = rule.last_modified;
    rule.id = "loader".to_string();
    rule.data = r#"rule Loader { strings: $a = "loader-4471" condition: $a }
        rule Second_Stage { strings: $a = "stage-4471" condition: $a }"#
        .to_string();
    rule.classification = "TLP:CLEAR".to_string();
    engine.db().put_signature(&rule).unwrap();
    let hits = || engine.db().get_signature("loader").unwrap().unwrap();
    assert_eq!(hits().stats.count, 0);

    submit(&engine, "jo", "TLP:CLEAR", "a.txt", b"loader-4471").await;
    submit(&engine, "jo", "TLP:CLEAR", "b.txt", b"nothing").await;
    assert_eq!(hits().stats.count, 1);
    let both = b"loader-4471 and stage-4471";
    submit(&engine, "jo", "TLP:CLEAR", "c.txt", both).await;
    assert_eq!(hits().stats.count, 3);
    // Those who see the signature must not learn that something they may not see matched.
    submit(&engine, "boss", "TLP:RED", "d.txt", b"loader-4471 again").await;
    let now = hits();
    assert_eq!(now.stats.count, 3);
    assert_eq!((now.last_modified, now.data), (edited, rule.data));
}
