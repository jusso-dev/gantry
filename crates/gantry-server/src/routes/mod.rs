pub mod alert;
pub mod auth;
pub mod cdr;
pub mod drives;
pub mod file;
pub mod gatekeeper;
pub mod heuristic;
pub mod hunt;
pub mod ingest;
pub mod lists;
pub mod look_back;
pub mod look_inside;
pub mod mcp;
pub mod openapi;
pub mod safe_text;
pub mod search;
pub mod service;
pub mod signature;
pub mod storage;
pub mod submission;
pub mod submit;
pub mod system;
pub mod tip;
pub mod transfers;
pub mod user;
pub mod worker;
pub mod workflow;
pub mod ws;

use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, post, put};
use axum::Router;

use crate::state::AppState;

/// Mount all Gantry REST v4, external worker v1, MCP, health, and WebSocket routes.
///
/// All paths are registered without trailing slashes; outer `NormalizePath::trim_trailing_slash`
/// ensures both `/api/v4/foo` and `/api/v4/foo/` resolve cleanly.
pub fn api_router() -> Router<AppState> {
    Router::new()
        // Health, readiness, Prometheus metrics & Public OpenAPI 3.1.0 Specification
        .route("/healthz", get(system::healthz))
        .route("/readyz", get(system::readyz))
        .route("/metrics", get(system::prometheus_metrics))
        .route("/api/v4/openapi.json", get(openapi::openapi_spec))
        // Enterprise CDR Policies, Catalogue & Sync Protect
        .route("/api/v4/cdr/catalogue", get(cdr::get_catalogue))
        .route("/api/v4/cdr/policy", get(cdr::list_policies))
        .route(
            "/api/v4/cdr/policy/{name}",
            get(cdr::get_policy)
                .put(cdr::put_policy)
                .delete(cdr::delete_policy),
        )
        .route("/api/v4/cdr/policy/{name}/reset", post(cdr::reset_policy))
        .route(
            "/api/v4/cdr/protect",
            post(cdr::protect).layer(DefaultBodyLimit::max(crate::upload_limit())),
        )
        // Unified Gatekeeper Profiles, Proactive DLP, SBOM/CVE, Open Threat Feeds & Intel
        .route("/api/v4/gatekeeper/profile", get(gatekeeper::list_profiles))
        .route(
            "/api/v4/gatekeeper/profile/{name}",
            get(gatekeeper::get_profile)
                .put(gatekeeper::put_profile)
                .delete(gatekeeper::delete_profile),
        )
        .route(
            "/api/v4/gatekeeper/evaluate",
            post(gatekeeper::evaluate).layer(DefaultBodyLimit::max(crate::upload_limit())),
        )
        .route("/api/v4/dlp/policy", get(gatekeeper::list_dlp_policies))
        .route(
            "/api/v4/dlp/policy/{name}",
            put(gatekeeper::put_dlp_policy).delete(gatekeeper::delete_dlp_policy),
        )
        .route(
            "/api/v4/dlp/scan",
            post(gatekeeper::scan_dlp).layer(DefaultBodyLimit::max(crate::upload_limit())),
        )
        .route(
            "/api/v4/sbom/assess",
            post(gatekeeper::assess_sbom).layer(DefaultBodyLimit::max(crate::upload_limit())),
        )
        .route(
            "/api/v4/feeds/import",
            post(gatekeeper::import_feed).layer(DefaultBodyLimit::max(crate::upload_limit())),
        )
        .route(
            "/api/v4/intel/metadefender/status",
            get(gatekeeper::metadefender_status),
        )
        .route("/api/v4/av/health", get(gatekeeper::av_health))
        .route("/api/v4/av/test", post(gatekeeper::av_test))
        .route("/api/v4/intel/ioc", post(gatekeeper::lookup_ioc))
        // Threat Intelligence Platforms (OpenCTI, MISP, TAXII 2.1 / STIX 2.1)
        .route(
            "/api/v4/intel/tip",
            get(tip::list_tip_connectors).post(tip::upsert_tip_connector),
        )
        .route("/api/v4/intel/tip/{id}", delete(tip::delete_tip_connector))
        .route(
            "/api/v4/intel/tip/{id}/test",
            post(tip::test_tip_connector_route),
        )
        .route(
            "/api/v4/intel/tip/{id}/sync",
            post(tip::sync_tip_connector_route),
        )
        .route(
            "/api/v4/intel/tip/{id}/push/{sid}",
            post(tip::push_submission_to_tip_route),
        )
        .route(
            "/api/v4/intel/stix/submission/{sid}",
            get(tip::export_submission_stix),
        )
        .route("/api/v4/intel/stix/alert/{id}", get(tip::export_alert_stix))
        // The text of a file for an assistant
        .route("/api/v4/text", post(safe_text::read_text))
        // Searches with YARA rules through stored files
        .route("/api/v4/hunt", get(hunt::list_hunts).post(hunt::start_hunt))
        .route(
            "/api/v4/hunt/{id}",
            get(hunt::get_hunt).delete(hunt::delete_hunt),
        )
        .route("/api/v4/hunt/{id}/stop", post(hunt::stop_hunt))
        // Files that went out and turned out to be malicious later
        .route("/api/v4/look-back", get(look_back::list_findings))
        .route("/api/v4/look-back/open", get(look_back::count_open))
        .route("/api/v4/look-back/ask", post(look_back::ask))
        .route("/api/v4/look-back/{id}", post(look_back::close_finding))
        // Stores in the cloud whose files are scanned where they are
        .route(
            "/api/v4/storage",
            get(storage::list_storage_scans).post(storage::add_storage_scan),
        )
        .route("/api/v4/storage/test", post(storage::test_storage_scan))
        .route(
            "/api/v4/storage/{id}",
            get(storage::get_storage_scan)
                .put(storage::change_storage_scan)
                .delete(storage::delete_storage_scan),
        )
        .route("/api/v4/storage/{id}/run", post(storage::run_storage_scan))
        .route(
            "/api/v4/storage/{id}/stop",
            post(storage::stop_storage_scan),
        )
        .route(
            "/api/v4/storage/{id}/objects",
            get(storage::list_storage_objects),
        )
        // Cross-Domain Directional Policies, Quarantine & Human Approval (SoD)
        .route(
            "/api/v4/transfer/policy",
            get(transfers::list_directional_policies),
        )
        .route(
            "/api/v4/transfer/policy/{name}",
            put(transfers::put_directional_policy).delete(transfers::delete_directional_policy),
        )
        .route(
            "/api/v4/transfer/submit",
            post(transfers::submit_transfer).layer(DefaultBodyLimit::max(crate::upload_limit())),
        )
        .route(
            "/api/v4/transfer/quarantine",
            get(transfers::list_quarantine),
        )
        .route(
            "/api/v4/transfer/quarantine/{id}",
            get(transfers::get_quarantine),
        )
        .route(
            "/api/v4/drive",
            get(drives::list_imports).post(drives::start_import),
        )
        .route("/api/v4/drive/public-key", get(drives::public_key))
        .route("/api/v4/drive/{id}", get(drives::get_import))
        .route(
            "/api/v4/drive/{id}/files",
            post(drives::note_files).layer(DefaultBodyLimit::max(drives::MOST_BYTES)),
        )
        .route(
            "/api/v4/drive/{id}/list",
            post(drives::sign_list).layer(DefaultBodyLimit::max(drives::MOST_BYTES)),
        )
        .route(
            "/api/v4/transfer/quarantine/{id}/content",
            get(look_inside::look_inside),
        )
        .route(
            "/api/v4/transfer/quarantine/{id}/review",
            post(transfers::review_quarantine),
        )
        .route(
            "/api/v4/transfer/quarantine/{id}/download",
            get(transfers::download_quarantine),
        )
        .route(
            "/api/v4/transfer/quarantine/{id}/receipt",
            get(transfers::get_transfer_receipt),
        )
        .route(
            "/api/v4/transfer/receipt/verify",
            post(transfers::verify_transfer_receipt),
        )
        .route(
            "/api/v4/transfer/status/{id}",
            get(transfers::get_transfer_status),
        )
        .route(
            "/api/v4/transfer/report/monthly",
            get(transfers::monthly_transfer_report),
        )
        // Diode-Friendly One-Way Transport (Priority 2 Item 8)
        .route(
            "/api/v4/diode/package",
            post(transfers::package_diode_transfer),
        )
        .route(
            "/api/v4/diode/ingest",
            post(transfers::ingest_diode_bundle)
                .layer(DefaultBodyLimit::max(crate::upload_limit())),
        )
        .route(
            "/api/v4/diode/channels",
            get(transfers::list_diode_channels),
        )
        // Structured Data Guard (Priority 2 Item 12 + Canonicalizing Structured Data CDR)
        .route(
            "/api/v4/gatekeeper/structured/validate",
            post(transfers::validate_structured_payload)
                .layer(DefaultBodyLimit::max(crate::upload_limit())),
        )
        .route(
            "/api/v4/gatekeeper/structured/sanitize",
            post(transfers::sanitize_structured_payload)
                .layer(DefaultBodyLimit::max(crate::upload_limit())),
        )
        // Watched Folder / Scheduled Transfer Connectors
        .route(
            "/api/v4/transfer/connectors",
            get(transfers::list_connectors),
        )
        .route(
            "/api/v4/transfer/connectors/{id}",
            put(transfers::put_connector).delete(transfers::delete_connector),
        )
        .route(
            "/api/v4/transfer/connectors/{id}/run",
            post(transfers::run_connector_now),
        )
        // External Share Links & Entity Dropboxes (Qld CSU / DAFF)
        .route(
            "/api/v4/shares",
            get(transfers::list_shares).post(transfers::create_share),
        )
        .route("/api/v4/shares/{id}", delete(transfers::revoke_share))
        .route(
            "/api/v4/public/share/{token}",
            get(transfers::public_share_info),
        )
        .route(
            "/api/v4/public/share/{token}/upload",
            post(transfers::public_share_upload)
                .layer(DefaultBodyLimit::max(crate::upload_limit())),
        )
        .route(
            "/api/v4/public/share/{token}/download",
            get(transfers::public_share_download),
        )
        // Enterprise Identity: TOTP MFA, OIDC/SSO & AD/LDAP Directory
        .route("/api/v4/auth/mfa/status", get(transfers::mfa_status))
        .route("/api/v4/auth/mfa/enroll", post(transfers::mfa_enroll))
        .route("/api/v4/auth/mfa/verify", post(transfers::mfa_verify))
        .route("/api/v4/auth/mfa/disable", post(transfers::mfa_disable))
        .route(
            "/api/v4/auth/sso/providers",
            get(transfers::list_sso_providers),
        )
        .route(
            "/api/v4/auth/sso/providers/{id}",
            put(transfers::put_sso_provider).delete(transfers::delete_sso_provider),
        )
        .route(
            "/api/v4/auth/oidc/{id}/authorize",
            get(transfers::oidc_authorize),
        )
        .route("/api/v4/auth/oidc/callback", get(transfers::oidc_callback))
        .route("/api/v4/auth/sso/callback", get(transfers::oidc_callback))
        .route(
            "/api/v4/auth/directory",
            get(transfers::get_directory_config).put(transfers::put_directory_config),
        )
        // Auth & Session
        .route("/api/v4/user/whoami", get(auth::whoami))
        .route(
            "/api/v4/auth/login",
            post(auth::login).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route("/api/v4/auth/logout", post(auth::logout))
        .route("/api/v4/auth/apikey", post(auth::create_apikey))
        .route("/api/v4/auth/apikey/{name}", delete(auth::delete_apikey))
        // Submit, Fast-Path Ingress & Submissions
        .route(
            "/api/v4/submit",
            post(submit::submit).layer(DefaultBodyLimit::max(crate::upload_limit())),
        )
        .route(
            "/api/v4/ingest",
            post(ingest::ingest).layer(DefaultBodyLimit::max(crate::upload_limit())),
        )
        .route("/api/v4/submission", get(submission::list_submissions))
        .route(
            "/api/v4/submission/full/{sid}",
            get(submission::get_submission_full),
        )
        .route(
            "/api/v4/submission/tree/{sid}",
            get(submission::get_submission_tree),
        )
        .route(
            "/api/v4/submission/summary/{sid}",
            get(submission::get_submission_summary),
        )
        .route(
            "/api/v4/submission/{sid}/resubmit",
            post(submission::resubmit_submission),
        )
        .route(
            "/api/v4/submission/{sid}",
            get(submission::get_submission).delete(submission::delete_submission),
        )
        // Files, Results, Errors, Hash Search, Ontology
        .route("/api/v4/file/info/{sha256}", get(file::get_file_info))
        .route("/api/v4/file/result/{sha256}", get(file::get_file_result))
        .route("/api/v4/file/hex/{sha256}", get(file::get_file_hex))
        .route("/api/v4/file/strings/{sha256}", get(file::get_file_strings))
        .route("/api/v4/file/download/{sha256}", get(file::download_file))
        .route(
            "/api/v4/file/disarm/{sha256}/info",
            get(file::disarm_file_info),
        )
        .route("/api/v4/file/disarm/{sha256}", get(file::disarm_file))
        .route("/api/v4/result/{key}", get(file::get_result))
        .route("/api/v4/error/{key}", get(file::get_error))
        .route("/api/v4/hash_search/{hash}", get(file::hash_search))
        .route(
            "/api/v4/ontology/submission/{sid}",
            get(file::get_submission_ontology),
        )
        // Alerts
        .route("/api/v4/alert", get(alert::list_alerts))
        .route("/api/v4/alert/statistics", get(alert::alert_statistics))
        .route("/api/v4/alert/batch", post(alert::batch_alerts))
        .route("/api/v4/alert/label/{alert_id}", post(alert::add_labels))
        .route(
            "/api/v4/alert/label/{alert_id}/{label}",
            delete(alert::remove_label),
        )
        .route(
            "/api/v4/alert/priority/{alert_id}",
            post(alert::set_priority),
        )
        .route("/api/v4/alert/status/{alert_id}", post(alert::set_status))
        .route(
            "/api/v4/alert/verdict/{alert_id}/{verdict}",
            put(alert::set_verdict).post(alert::set_verdict),
        )
        .route(
            "/api/v4/alert/ownership/{alert_id}",
            post(alert::claim_ownership),
        )
        .route("/api/v4/alert/{alert_id}", get(alert::get_alert))
        // Workflows
        .route(
            "/api/v4/workflow",
            get(workflow::list_workflows).post(workflow::create_workflow),
        )
        .route("/api/v4/workflow/{id}/run", post(workflow::run_workflow))
        .route(
            "/api/v4/workflow/{id}",
            get(workflow::get_workflow)
                .put(workflow::update_workflow)
                .delete(workflow::delete_workflow),
        )
        // Search
        .route("/api/v4/search/fields", get(search::search_fields))
        .route("/api/v4/search/{index}", get(search::search_index))
        // Services
        .route("/api/v4/service/all", get(service::list_services))
        .route("/api/v4/service/constants", get(service::service_constants))
        .route(
            "/api/v4/service/{name}",
            get(service::get_service).put(service::update_service),
        )
        // Signatures
        .route(
            "/api/v4/signature",
            get(signature::list_signatures).post(signature::create_signature),
        )
        .route(
            "/api/v4/signature/change_status/{id}/{status}",
            put(signature::change_signature_status),
        )
        .route(
            "/api/v4/signature/{id}",
            get(signature::get_signature)
                .put(signature::update_signature)
                .delete(signature::delete_signature),
        )
        // Heuristics
        .route("/api/v4/heuristic", get(heuristic::list_heuristics))
        .route("/api/v4/heuristic/{id}", get(heuristic::get_heuristic))
        // Badlist
        .route(
            "/api/v4/badlist",
            get(lists::list_badlist).post(lists::add_badlist),
        )
        .route("/api/v4/badlist/enable/{id}", put(lists::enable_badlist))
        .route(
            "/api/v4/badlist/{id}",
            get(lists::get_badlist).delete(lists::delete_badlist),
        )
        // Safelist
        .route(
            "/api/v4/safelist",
            get(lists::list_safelist).post(lists::add_safelist),
        )
        .route("/api/v4/safelist/enable/{id}", put(lists::enable_safelist))
        .route(
            "/api/v4/safelist/{id}",
            get(lists::get_safelist).delete(lists::delete_safelist),
        )
        // Users
        .route("/api/v4/user/list", get(user::list_users))
        .route(
            "/api/v4/user/settings/{username}",
            get(user::get_user_settings).post(user::save_user_settings),
        )
        .route("/api/v4/user/{username}/mfa", delete(user::reset_user_mfa))
        .route(
            "/api/v4/user/{username}",
            get(user::get_user)
                .post(user::save_user)
                .delete(user::delete_user),
        )
        // System & Help
        .route("/api/v4/system/status", get(system::system_status))
        .route("/api/v4/system/icap", get(system::system_icap))
        .route("/api/v4/system/smtp", get(system::system_smtp))
        .route("/api/v4/system/mde", get(system::system_mde))
        .route("/api/v4/system/audit", get(system::list_audit_logs))
        .route(
            "/api/v4/system/audit/verify",
            get(system::verify_audit_logs),
        )
        .route(
            "/api/v4/system/audit/export",
            get(system::export_audit_logs),
        )
        .route(
            "/api/v4/system/classification",
            get(system::system_classification),
        )
        .route(
            "/api/v4/system/sinks",
            get(system::list_sinks).post(system::add_sink),
        )
        .route("/api/v4/system/sinks/{id}", delete(system::delete_sink))
        .route("/api/v4/system/sinks/{id}/test", post(system::test_sink))
        .route("/api/v4/system/sinks/{id}/dlq", get(system::list_sink_dlq))
        .route(
            "/api/v4/system/sinks/{id}/dlq/replay",
            post(system::replay_sink_dlq),
        )
        .route(
            "/api/v4/help/configuration",
            get(system::help_configuration),
        )
        // External Service Worker API v1
        .route("/api/v1/service/register", put(worker::register_service))
        .route(
            "/api/v1/service/task",
            get(worker::poll_task).post(worker::complete_task),
        )
        .route("/api/v1/service/task/poll", post(worker::poll_task))
        .route(
            "/api/v1/service/file/{sha256}",
            get(worker::get_worker_file)
                .put(worker::put_worker_file)
                .layer(DefaultBodyLimit::max(crate::upload_limit())),
        )
        // Built-in MCP JSON-RPC 2.0 Server
        .route("/api/v4/mcp", post(mcp::handle_mcp))
        // WebSockets
        .route("/api/v4/ws/submission/{sid}", get(ws::ws_submission))
        .route("/api/v4/ws/events", get(ws::ws_events))
}

/// The longest password that is tried on a file.
const MAX_FILE_PASSWORD_BYTES: usize = 256;

/// A password that somebody sent for the file they are uploading, or `None` if it is blank. One that
/// cannot be used is refused, because the file would otherwise be reported as if there was none.
pub(crate) fn file_password(raw: &str) -> crate::error::ApiResult<Option<String>> {
    let password = raw.trim();
    if password.len() > MAX_FILE_PASSWORD_BYTES {
        return Err(crate::error::ApiError::BadRequest(format!(
            "The file password is longer than {MAX_FILE_PASSWORD_BYTES} bytes"
        )));
    }
    Ok((!password.is_empty()).then(|| password.to_string()))
}

/// The password in the `X-File-Password` header, which may hold any letters in UTF-8.
pub(crate) fn file_password_header(
    headers: &axum::http::HeaderMap,
) -> crate::error::ApiResult<Option<String>> {
    let Some(value) = headers.get("x-file-password") else {
        return Ok(None);
    };
    let password = std::str::from_utf8(value.as_bytes()).map_err(|_| {
        crate::error::ApiError::BadRequest("The X-File-Password header is not UTF-8".to_string())
    })?;
    file_password(password)
}
