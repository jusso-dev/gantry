//! The audit log says what was changed, and not only that something was.

#[path = "support/server.rs"]
mod server;

use serde_json::{json, Value};
use server::Server;

#[tokio::test]
async fn a_changed_setting_is_recorded_with_both_values() {
    let server = Server::new();
    let boss = server.person("boss", true);
    server.person("jo", false);
    let call = async |method: &str, path: &str, body: Value| -> Value {
        let (status, reply) = server.call(&boss, method, path, &body).await;
        assert_eq!(status, 200, "{method} {path}: {reply}");
        serde_json::from_str::<Value>(&reply).unwrap()["api_response"].take()
    };
    let last = |action: &str| {
        let (entries, _) = server
            .engine
            .db()
            .list_audit_logs(1, 0, Some(action))
            .unwrap();
        entries[0].detail.clone()
    };
    let changed = |from: Value, to: Value| json!({ "from": from, "to": to });

    call("put", "/api/v4/service/ClamAV", json!({ "enabled": false })).await;
    let detail = last("service.update");
    assert_eq!(
        detail["changes"],
        json!({ "enabled": changed(json!(true), json!(false)) })
    );

    let mut policy = call("get", "/api/v4/cdr/policy/default", Value::Null).await;
    let was = policy["pdf"]["javascript"].clone();
    policy["pdf"]["javascript"] = json!("allow");
    call("put", "/api/v4/cdr/policy/default", policy).await;
    let detail = last("cdr.policy.save");
    assert_eq!(
        detail["changes"],
        json!({ "pdf.javascript": changed(was, json!("allow")) })
    );

    // Roles decide who can release files.
    let roles = json!({ "roles": ["user", "reviewer"] });
    call("post", "/api/v4/user/jo", roles).await;
    let detail = last("user.update");
    let roles = changed(json!(["user"]), json!(["user", "reviewer"]));
    assert_eq!(detail["changes"], json!({ "roles": roles }));

    let quiet = json!({ "name": "Quiet", "query": "score:<900", "status": "NON-MALICIOUS" });
    let id = call("post", "/api/v4/workflow", quiet).await["workflow_id"].clone();
    assert_eq!(last("workflow.create")["status"], "NON-MALICIOUS");
    let path = format!("/api/v4/workflow/{}", id.as_str().unwrap());
    call("put", &path, json!({ "query": "*" })).await;
    let query = changed(json!("score:<900"), json!("*"));
    assert_eq!(
        last("workflow.update")["changes"],
        json!({ "query": query })
    );
    call("delete", &path, Value::Null).await;
    assert_eq!(last("workflow.delete")["name"], "Quiet");

    // The words themselves can be secret.
    let policies = call("get", "/api/v4/transfer/policy", Value::Null).await;
    let mut policy = policies["items"][0].clone();
    policy["name"] = json!("ours");
    policy["is_builtin"] = json!(false);
    call("put", "/api/v4/transfer/policy/ours", policy.clone()).await;
    assert_eq!(last("directional_policy.save")["created"], true);
    policy["dirty_words"] = json!(["CANARY-project"]);
    policy["required_approvals"] = json!(3);
    call("put", "/api/v4/transfer/policy/ours", policy).await;
    let detail = last("directional_policy.save");
    assert_eq!(detail["changes"]["required_approvals"]["to"], 3);
    assert_eq!(detail["changes"]["dirty_words"]["to"], "[hidden]");
    assert!(!detail.to_string().contains("CANARY"), "{detail}");
}
