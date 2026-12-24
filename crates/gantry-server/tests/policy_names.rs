//! Profiles name policies, and connectors name both. Those names have to lead somewhere.

#[path = "support/server.rs"]
mod server;

use serde_json::{json, Value};
use server::Server;

const PROFILE: &str = "/api/v4/gatekeeper/profile/agency";
const CONNECTOR: &str = "/api/v4/transfer/connectors/inbox";

fn connector(profile: &str, policy: &str) -> Value {
    json!({
        "id": "inbox", "name": "Inbox", "kind": "watched_folder", "enabled": false,
        "watch_subdir": "in", "output_subdir": "out", "quarantine_subdir": "held",
        "profile_name": profile, "directional_policy_name": policy,
        "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR",
    })
}

#[tokio::test]
async fn names_that_lead_nowhere_are_refused_when_saving() {
    let server = Server::new();
    let admin = server.person("root", true);
    let put = |path: &'static str, body: Value| {
        let (server, admin) = (&server, &admin);
        async move { server.call(admin, "put", path, &body).await }
    };

    for (field, what) in [
        ("cdr_policy_name", "CDR policy"),
        ("dlp_policy_name", "DLP policy"),
    ] {
        let (status, body) = put(PROFILE, json!({ field: "typo" })).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains(&format!("{what} 'typo' not found")), "{body}");
    }
    // The built-in DLP policies count, although they are not stored until somebody changes them.
    let strict = json!({ "cdr_policy_name": "strict", "dlp_policy_name": "Strict" });
    let (status, body) = put(PROFILE, strict).await;
    assert_eq!(status, 200, "{body}");

    for (profile, policy, status) in [
        ("typo", "one-way-low-to-high", 400),
        ("agency", "typo", 400),
        ("agency", "one-way-low-to-high", 200),
    ] {
        let (got, body) = put(CONNECTOR, connector(profile, policy)).await;
        assert_eq!(got, status, "{body}");
    }
}

#[tokio::test]
async fn what_a_connector_uses_cannot_be_deleted() {
    let server = Server::new();
    let admin = server.person("root", true);
    let policy = "/api/v4/transfer/policy/agency-policy";
    for (path, body) in [
        (PROFILE, json!({})),
        (
            policy,
            json!({ "name": "agency-policy", "source_domain": "a", "target_domain": "b" }),
        ),
        (CONNECTOR, connector("agency", "agency-policy")),
    ] {
        let (status, body) = server.call(&admin, "put", path, &body).await;
        assert_eq!(status, 200, "{path}: {body}");
    }
    for path in [PROFILE, policy] {
        let (status, body) = server.call(&admin, "delete", path, &json!({})).await;
        assert_eq!(status, 409, "{path}: {body}");
        assert!(body.contains("Inbox"), "{body}");
    }
    let (status, _) = server.call(&admin, "delete", CONNECTOR, &json!({})).await;
    assert_eq!(status, 200);
    for path in [PROFILE, policy] {
        let (status, body) = server.call(&admin, "delete", path, &json!({})).await;
        assert_eq!(status, 200, "{path}: {body}");
    }
}

#[tokio::test]
async fn a_dlp_policy_that_is_turned_off_is_reported_as_skipped() {
    let server = Server::new();
    let admin = server.person("root", true);
    let off = json!({ "name": "agency", "enabled": false, "financial_action": "block" });
    let (status, body) = server
        .call(&admin, "put", "/api/v4/dlp/policy/agency", &off)
        .await;
    assert_eq!(status, 200, "{body}");
    let profile = json!({ "dlp_mode": "block", "dlp_policy_name": "agency" });
    let (status, body) = server.call(&admin, "put", PROFILE, &profile).await;
    assert_eq!(status, 200, "{body}");

    let file = json!({
        "content": "Card 4111 1111 1111 1111", "filename": "a.txt", "profile": "agency",
    });
    let (status, body) = server
        .call(&admin, "post", "/api/v4/gatekeeper/evaluate", &file)
        .await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("DLP policy 'agency' is turned off"), "{body}");
}

#[tokio::test]
async fn a_clearance_that_does_not_exist_is_refused_when_saving_a_provider() {
    let server = Server::new();
    let admin = server.person("root", true);
    let path = "/api/v4/auth/sso/providers/agency";
    let provider = |clearance: &str| {
        json!({
            "id": "agency", "name": "Agency", "kind": "oidc", "enabled": false,
            "issuer_url": "https://login.example.org", "client_id": "gantry",
            "redirect_uri": "https://gantry.example.org/api/v4/auth/oidc/callback",
            "clearance_mappings": { "Cleared": clearance },
        })
    };
    let (status, body) = server
        .call(&admin, "put", path, &provider("TLP:AMBR"))
        .await;
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("'Cleared' has a marking"), "{body}");
    let (status, body) = server
        .call(&admin, "put", path, &provider("TLP:AMBER"))
        .await;
    assert_eq!(status, 200, "{body}");
    let (entries, _) = server
        .engine
        .db()
        .list_audit_logs(1, 0, Some("sso.save"))
        .unwrap();
    assert!(format!("{:?}", entries[0]).contains("TLP:AMBER"));
}
