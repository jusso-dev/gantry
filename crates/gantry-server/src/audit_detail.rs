//! What the audit log says about a change to a setting.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{json, Map, Value};

/// How many changed fields one entry lists.
const MAX_CHANGES: usize = 60;
const MAX_VALUE_CHARS: usize = 200;
/// These always change, or say nothing about how Gantry behaves.
const LEFT_OUT: &[&str] = &[
    "updated",
    "updated_at",
    "last_modified",
    "last_edit",
    "edited_by",
    "configured_by",
    "last_run",
    "last_login",
    "last_used",
    "last_error",
    "files_processed",
    "files_quarantined",
    "hit_count",
    "stats",
];
/// That these changed is recorded, but not what they are.
const SECRET: &[&str] = &[
    "secret",
    "password",
    "token",
    "key",
    "credential",
    "pattern",
    "dirty_words",
];

/// Add to `detail` which fields differ between two versions of a setting, with both values. Without
/// a version before, it says that the setting is new.
pub(crate) fn with_changes<T: Serialize>(
    mut detail: Value,
    before: Option<&T>,
    after: &T,
) -> Value {
    let Some(fields) = detail.as_object_mut() else {
        return detail;
    };
    let Some(before) = before else {
        fields.insert("created".to_string(), Value::Bool(true));
        return detail;
    };
    let (before, after) = (flat(before), flat(after));
    let mut paths: Vec<&String> = before.keys().chain(after.keys()).collect();
    paths.sort();
    paths.dedup();
    let mut changes = Map::new();
    let mut left = 0;
    for path in paths {
        let (from, to) = (before.get(path), after.get(path));
        if from == to {
            continue;
        }
        if changes.len() >= MAX_CHANGES {
            left += 1;
            continue;
        }
        changes.insert(
            path.clone(),
            json!({ "from": shown(path, from), "to": shown(path, to) }),
        );
    }
    fields.insert("changes".to_string(), Value::Object(changes));
    if left > 0 {
        fields.insert("more_changes".to_string(), json!(left));
    }
    detail
}

fn shown(path: &str, value: Option<&Value>) -> Value {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Value::Null;
    };
    let name = path.rsplit('.').next().unwrap_or(path).to_ascii_lowercase();
    if SECRET.iter().any(|secret| name.contains(secret)) {
        return json!("[hidden]");
    }
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Array(_) => value.to_string(),
        other => return other.clone(),
    };
    if text.chars().count() <= MAX_VALUE_CHARS {
        return value.clone();
    }
    let start: String = text.chars().take(MAX_VALUE_CHARS).collect();
    json!(format!("{start}…"))
}

/// Every value with the path to it, such as `pdf.javascript`.
fn flat<T: Serialize>(setting: &T) -> BTreeMap<String, Value> {
    fn add(path: String, value: Value, out: &mut BTreeMap<String, Value>) {
        let join = |name: &str| match path.as_str() {
            "" => name.to_string(),
            path => format!("{path}.{name}"),
        };
        match value {
            Value::Object(fields) => {
                for (name, value) in fields {
                    if !LEFT_OUT.contains(&name.as_str()) {
                        add(join(&name), value, out);
                    }
                }
            }
            Value::Array(items) if items.iter().any(Value::is_object) => {
                for (index, item) in items.into_iter().enumerate() {
                    let name = ["id", "name"]
                        .iter()
                        .find_map(|key| item.get(key)?.as_str());
                    let name = name.map_or_else(|| index.to_string(), str::to_string);
                    add(join(&name), item, out);
                }
            }
            value => {
                out.insert(path, value);
            }
        }
    }
    let mut out = BTreeMap::new();
    add(
        String::new(),
        serde_json::to_value(setting).unwrap_or_default(),
        &mut out,
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_changed_is_listed_and_no_secrets() {
        let before = json!({
            "pdf": { "javascript": "sanitise", "forms": "allow" },
            "enabled": true, "updated_at": "yesterday", "roles": ["a"],
            "rules": [{ "id": "r1", "pattern": "CANARY-one" }, { "id": "r2", "score": 1 }],
        });
        let after = json!({
            "pdf": { "javascript": "allow", "forms": "allow" },
            "enabled": false, "updated_at": "today", "roles": ["a", "b"],
            "rules": [{ "id": "r1", "pattern": "CANARY-two" }],
            "text": "x".repeat(1000),
        });
        let detail = with_changes(json!({ "name": "strict" }), Some(&before), &after);
        assert_eq!(detail["name"], "strict");
        let changes = detail["changes"].as_object().unwrap();
        assert_eq!(
            changes["pdf.javascript"],
            json!({ "from": "sanitise", "to": "allow" })
        );
        assert_eq!(changes["enabled"], json!({ "from": true, "to": false }));
        assert_eq!(changes["roles"], json!({ "from": ["a"], "to": ["a", "b"] }));
        assert_eq!(
            changes["rules.r1.pattern"],
            json!({ "from": "[hidden]", "to": "[hidden]" })
        );
        assert_eq!(changes["rules.r2.score"], json!({ "from": 1, "to": null }));
        assert_eq!(changes["text"]["to"].as_str().unwrap().chars().count(), 201);
        assert_eq!(changes.len(), 7, "{changes:?}");
        assert!(!detail.to_string().contains("CANARY"));
        assert_eq!(
            with_changes(json!({}), None, &after),
            json!({ "created": true })
        );
    }

    #[test]
    fn an_entry_does_not_grow_without_limit() {
        let many = |n: usize| -> BTreeMap<String, usize> {
            (0..500).map(|i| (format!("f{i}"), i * n)).collect()
        };
        let detail = with_changes(json!({}), Some(&many(1)), &many(2));
        assert_eq!(detail["changes"].as_object().unwrap().len(), MAX_CHANGES);
        // The first field is zero in both.
        assert_eq!(detail["more_changes"], 499 - MAX_CHANGES);
    }
}
