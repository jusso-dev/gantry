pub mod alert;
pub mod auth;
pub mod cdr;
pub mod file;
pub mod gatekeeper;
pub mod heuristic;
pub mod ingest;
pub mod lists;
pub mod mcp;
pub mod openapi;
pub mod search;
pub mod service;
pub mod signature;
pub mod submission;
pub mod submit;
pub mod system;
pub mod user;
pub mod worker;
pub mod workflow;
pub mod ws;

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
        .route("/api/v4/cdr/protect", post(cdr::protect))
        // Unified Gatekeeper Profiles, Proactive DLP, SBOM/CVE, Open Threat Feeds & Intel
        .route("/api/v4/gatekeeper/profile", get(gatekeeper::list_profiles))
        .route(
            "/api/v4/gatekeeper/profile/{name}",
            get(gatekeeper::get_profile)
                .put(gatekeeper::put_profile)
                .delete(gatekeeper::delete_profile),
        )
        .route("/api/v4/gatekeeper/evaluate", post(gatekeeper::evaluate))
        .route("/api/v4/dlp/policy", get(gatekeeper::list_dlp_policies))
        .route(
            "/api/v4/dlp/policy/{name}",
            put(gatekeeper::put_dlp_policy).delete(gatekeeper::delete_dlp_policy),
        )
        .route("/api/v4/dlp/scan", post(gatekeeper::scan_dlp))
        .route("/api/v4/sbom/assess", post(gatekeeper::assess_sbom))
        .route("/api/v4/feeds/import", post(gatekeeper::import_feed))
        .route(
            "/api/v4/intel/metadefender/status",
            get(gatekeeper::metadefender_status),
        )
        .route("/api/v4/intel/ioc", post(gatekeeper::lookup_ioc))
        // Auth & Session
        .route("/api/v4/user/whoami", get(auth::whoami))
        .route("/api/v4/auth/login", post(auth::login))
        .route("/api/v4/auth/logout", post(auth::logout))
        .route("/api/v4/auth/apikey", post(auth::create_apikey))
        .route("/api/v4/auth/apikey/{name}", delete(auth::delete_apikey))
        // Submit, Fast-Path Ingress & Submissions
        .route("/api/v4/submit", post(submit::submit))
        .route("/api/v4/ingest", post(ingest::ingest))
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
        .route(
            "/api/v4/user/{username}",
            get(user::get_user)
                .post(user::save_user)
                .delete(user::delete_user),
        )
        // System & Help
        .route("/api/v4/system/status", get(system::system_status))
        .route("/api/v4/system/icap", get(system::system_icap))
        .route("/api/v4/system/audit", get(system::list_audit_logs))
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
        .route(
            "/api/v1/service/file/{sha256}",
            get(worker::get_worker_file).put(worker::put_worker_file),
        )
        // Built-in MCP JSON-RPC 2.0 Server
        .route("/api/v4/mcp", post(mcp::handle_mcp))
        // WebSockets
        .route("/api/v4/ws/submission/{sid}", get(ws::ws_submission))
        .route("/api/v4/ws/events", get(ws::ws_events))
}
