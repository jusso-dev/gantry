#[cfg(verus_only)]
mod verus_specs;

pub mod adapters;
pub mod alerter;
pub mod config;
pub mod decrypt;
pub mod diode;
pub mod directional;
pub mod dispatcher;
pub mod error;
pub mod gatekeeper;
pub mod housekeeping;
pub mod ingester;
pub mod ingress;
pub mod marking_detector;
pub mod mft_connectors;
pub mod notifications;
pub mod registry;
pub mod release_scan;
pub mod signing;
pub mod sinks;
pub mod smtp_client;
pub mod structured_data;
mod tls_client;
pub mod workflow;

pub use adapters::{StoreListLookup, StoreSignatureProvider};
pub use alerter::Alerter;
pub use config::EngineConfig;
pub use decrypt::{attempt_controlled_decryption, DecryptOutcome};
pub use diode::{
    encode_diode_udp_fec_frames, pack_diode_bundle, receive_diode_bundle_udp,
    receive_diode_bundle_udp_fec, send_diode_bundle_udp, send_diode_bundle_udp_fec,
    verify_and_unpack_diode_bundle, write_diode_drop_bundle, DiodeFecConfig, DiodeUdpReceiveStats,
    DiodeUdpSendStats, PackedDiodeBundle, VerifiedDiodeBundle, DEFAULT_DIODE_FEC_GROUP_SIZE,
    DIODE_UDP_CHUNK_BYTES, MAX_DIODE_BUNDLE_BYTES, MAX_DIODE_FEC_GROUP_SIZE,
    MAX_DIODE_PAYLOAD_BYTES,
};
pub use directional::{
    deliver_status_callback, evaluate_directional_transfer, hmac_sha256_hex,
    is_forbidden_callback_ip, resolve_confined_transfer_dir, validate_callback_url,
};
pub use dispatcher::Dispatcher;
pub use error::{CoreError, CoreResult};
pub use gatekeeper::{evaluate_gatekeeper, evaluate_gatekeeper_with_cdr, GatekeeperEvalOutput};
pub use housekeeping::{
    publish_heartbeat, run_housekeeping_once, spawn_housekeeping, HousekeepingHandle,
};
pub use ingester::GantryEngine;
pub use ingress::{
    IngressOptions, PersistMode, StrelkaFileInfo, StrelkaScanEvent, StrelkaScanSummary,
};
pub use marking_detector::{
    inspect_email_text_markings, inspect_file_markings_and_keywords, inspect_rebuilt_file,
    ContentInspectionReport, DetectedMarkingHit, KeywordHit, MipSensitivityLabel,
};
pub use mft_connectors::{
    azure_blob_delete_object, azure_blob_get_object, azure_blob_list_objects, azure_blob_list_page,
    azure_blob_put_object, azure_blob_resolve_auth, build_azure_shared_key_auth,
    build_s3_sigv4_headers, claimed_file, is_allowed_mft_secret_env, is_claimed, is_connector_due,
    is_partial_upload_name, is_too_large, local_name_for_remote, remote_file_problem,
    resolve_azure_outbound_target, resolve_mft_secret, s3_delete_object, s3_get_object,
    s3_list_objects, s3_list_page, s3_put_object, sftp_delete_files, sftp_fetch_files,
    sftp_list_files, sftp_push_file, sharepoint_acquire_token, sharepoint_download_item,
    sharepoint_list_files, sharepoint_list_page, sharepoint_upload_item, smb_delete_files,
    smb_fetch_files, smb_list_files, smb_push_file, validate_mft_config, AzureBlobAuth, ObjectPage,
    RemoteMftObject, MAX_MFT_OBJECT_BYTES, MAX_MFT_SWEEP_ITEMS, TOO_LARGE_PROBLEM,
};
pub use notifications::{
    remediation_steps_for_reasons, send_smtp_notification, spawn_transfer_notification,
    TransferNotificationEvent, TransferNotificationPayload,
};
pub use registry::{
    ExternalTask, ExternalTaskError, ExternalTaskQueue, ExternalTaskResult, ServiceRegistry,
};
pub use release_scan::{EngineRun, EngineRunStatus, ReleaseScan, ReleaseScanRequest, ScanScope};
pub use signing::{
    compute_key_id, sign_release_receipt, verify_bytes, verify_signed_release_receipt,
    AgencySigningKey, ReleaseReceiptManifest, SignedReleaseReceipt,
};
pub use sinks::{
    build_mde_indicator_payload, escape_cef_extension, escape_cef_header, format_cef_line,
    format_ecs_document, format_sentinel_record, format_splunk_hec_event, validate_sink_url,
    MdeIndicatorAction, SiemDlqReplaySummary, SinkConfig, SinkEvent, SinkHandle, SinkKind,
    SinkManager, SinkStatus, SyslogProtocol, DEFAULT_MDE_MIN_SCORE,
};
pub use smtp_client::{MailServer, MailStream, SmtpClient, SmtpRefusal};
pub use structured_data::{
    sanitize_structured_data, validate_structured_data, CsvColumnType, StructuredSanitizeResult,
    StructuredSchemaKind, StructuredSchemaRule, StructuredValidationResult,
};
pub use workflow::WorkflowEngine;
