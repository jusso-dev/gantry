# Gantry — Enterprise & Australian Government Readiness Audit

An evidence-based gap analysis of Gantry against Enterprise and Australian Federal/State Government security, operational, and procurement requirements (PSPF, ISM, IRAP, Essential Eight, BuyICT / AusTender).

## Executive Summary

**What is already strong:** Gantry has a memory-safe pure-Rust core pipeline, hierarchical TLP 2.0 + Australian PSPF/ISM classification lattice (`crates/gantry-markings/src/pspf.rs`) with SQL-indexed `access_lvl` isolation, spec-driven structural CDR rebuilders across 9 format families, pure-Rust RFC 6238 TOTP MFA with atomic replay protection, Separation-of-Duties (SoD) cross-domain transfer quarantine, Argon2id + SHA-256 hashed sessions/API keys, air-gap-safe embedded SPA (`@fontsource/ibm-plex-sans` + `@fontsource/ibm-plex-mono`), and outbound `TLP:RED` / `PROTECTED+` egress guardrails.

**Honest procurement readiness:** Not yet ready for Federal/State Government (`PROTECTED` / `OFFICIAL: Sensitive`) or Tier-1 Enterprise production sale without closing the **P0** gaps below. Specifically: OIDC callback/token exchange and SAML/LDAPS sync are config-only stubs, persistence/queuing is single-node SQLite with no HA or crash recovery, transport lacks native TLS 1.3 / mTLS, sensitive SQLite secrets and blobs lack application-level encryption at rest, audit logs are neither tamper-evident nor SIEM-shipped, and commercial release/IRAP packaging is not yet built.

---

## P0 — Deal-Blockers for Gov/Enterprise Production Sale

### 1. Stubbed / Config-Only Enterprise Identity (OIDC, SAML 2.0, AD/LDAP)
- **OIDC lacks callback, token exchange, JWKS verification, and JIT login:**
  - `crates/gantry-server/src/routes/mod.rs` registers `/api/v4/auth/sso/providers` and `GET /api/v4/auth/oidc/{id}/authorize`, but has no `/api/v4/auth/oidc/callback` route.
  - `Datastore::consume_oidc_state` (`crates/gantry-store/src/datastore.rs`) and `map_external_groups` (`crates/gantry-server/src/enterprise_auth.rs`) are not wired to a live login flow, and `frontend/src/pages/LoginPage.tsx` has no SSO sign-in buttons.
- **SAML 2.0 is unimplemented:** `put_sso_provider` accepts `kind: "saml"` without SAML AuthnRequest, XMLDSig validation, or an ACS endpoint.
- **AD / LDAP Directory Sync is config-only:** `GET/PUT /api/v4/auth/directory` validates and persists config JSON, but no LDAP client crate, live LDAPS bind test, or scheduled sync job exists yet.
- **Required fix:** Implement full OIDC PKCE callback + JWKS RSA/ECDSA verification + JIT provisioning + Login UI SSO button, and implement real `ldap3` LDAPS/StartTLS bind & sync (or mark SAML/LDAP as roadmap in UI/docs until complete).

### 2. Single-Node Persistence, Blob Storage & In-Memory State
- **SQLite single-writer bottleneck:** `crates/gantry-store/src/datastore.rs` is file-backed SQLite (WAL, `max_size(16)`). Cannot scale active-active across Kubernetes pods or multi-AZ nodes.
- **Local-only filestore:** `BlobStore` (`crates/gantry-store/src/filestore.rs`) only implements `LocalFileStore` — no S3/MinIO/Azure Blob backend or WORM/Object-Lock quarantine.
- **Process-local brokers & state:** `EventHub`, `ExternalTaskQueue`, `ApiRateLimiter`, and `login_failures` are in-memory only.
- **Required fix:** Add PostgreSQL (`sqlx`) + S3-compatible `BlobStore` + shared queue/pubsub (`SKIP LOCKED` / `LISTEN/NOTIFY` or NATS/Redis) for HA tiers while retaining SQLite as the zero-dependency air-gap appliance mode.

### 3. No Native TLS 1.3 / mTLS or Encrypted Syslog (ISM-1139 / ISM-1446)
- HTTP (`crates/gantry-server/src/main.rs`) and ICAP (`crates/gantry-server/src/icap.rs`) bind plaintext TCP only — no native TLS 1.3, **ICAPS (TLS 11344)**, or **mTLS client-certificate auth**.
- `SyslogProtocol` (`crates/gantry-core/src/sinks.rs`) supports only plaintext UDP/TCP — no **RFC 5425 Syslog over TLS/mTLS**.
- Missing `Strict-Transport-Security` header in `crates/gantry-server/src/lib.rs`.
- **Required fix:** Native `rustls` TLS 1.3 + optional mTLS for HTTP, ICAP, and RFC 5425 Syslog; emit HSTS when serving TLS or `--cookie-secure`.

### 4. Encryption at Rest & Plaintext Secrets in SQLite (ISM-0459 / ISM-1080)
- SQLite DB and filestore blobs are written unencrypted to disk.
- `user_mfa.secret_b32` (`crates/gantry-store/src/datastore.rs`) and `siem_sinks.config_json` (`bearer_token`, `api_key`, `secret_header`) are stored in plaintext in SQLite.
- No native encrypted backup/restore CLI (`gantry backup` / `gantry restore`).
- **Required fix:** Envelope-encrypt sensitive DB columns and filestore blobs with AES-256-GCM backed by KMS/HSM or sealed master key with rotation, plus native backup/verify tooling.

### 5. Audit Log Immutability, SIEM Forwarding, PSPF Coverage & Auditor Access (ISM-0580 / ISM-0585 / ISM-0859)
- `audit_log` has no cryptographic SHA-256 hash chain (`prev_hash`/`entry_hash`), no signing, and no SQLite `BEFORE UPDATE`/`BEFORE DELETE` immutability triggers.
- `SinkManager` forwards alerts/submissions only — security `audit_log` events (logins, MFA failures, RBAC/SoD denials, policy changes, classified downloads) are **not shipped to SIEM**.
- **AU PSPF bug:** `crates/gantry-server/src/routes/file.rs` logs `file.download.restricted` only when `classification.starts_with("TLP:RED")`, leaving `PROTECTED`, `SECRET`, and `TOP SECRET` downloads unaudited under `--classification-preset au_pspf_ism`.
- **`auditor` role locked out:** `GET /api/v4/system/audit` requires `AdminUser`, preventing `auditor`-role operators from reading audit logs.
- **Required fix:** Add hash-chaining + verification endpoint, immutability triggers, SIEM forwarding for `audit_log`, PSPF-aware restricted-download auditing (via `is_tlp_red()`), signed export, and `auditor` read access.

### 6. Crash Recovery, Durable Job Queue & SIEM Retry/DLQ
- In-flight `SubmissionState::Submitted` jobs spawned via `tokio::spawn` are stranded forever after crash/restart (`main.rs` performs no startup reconciliation); `ExternalTaskQueue` drops queued tasks on restart.
- `SinkEntry` performs a single fire-and-forget delivery with no backoff/retry and drops events when the 256-slot channel fills.
- **Required fix:** DB-backed durable job leases with startup reconciliation + DLQ, and persistent disk/DB retry queue for SIEM sinks.

---

## P1 — High-Value Procurement & IRAP/ISM Differentiators

1. **Stronger CDR Sandbox & Format Coverage:** Add Linux `seccomp-bpf` + Landlock + `CLONE_NEWNET` (or Wasmtime) to `--cdr-worker` (currently `setrlimit`-only); add `fail_closed_on_unsupported` policy option; expand CDR to `.tar.gz`/`.7z`, `.tiff`, Outlook `.msg`, and legacy OLE2 (`.doc`/`.xls`/`.ppt`) or bundled pixel-flattening.
2. **ClamAV Fail-Closed & On-Prem Multi-AV:** Stop failing open silently when `clamd` is unreachable (`crates/gantry-services/src/clamav.rs`); expose AV definition-age Prometheus metrics (`zVERSION`); add on-prem multi-AV adapter (Defender for Linux / MetaDefender Core / Sophos SAVDI).
3. **Australian Gov DLP Pack & PDF/OCR Redaction:** Add AU ABN/ACN, BSB/account, AU Passport, Driver Licence, Centrelink/DVA CRN, and **PSPF/ISM document banner mismatch detection**; fail closed when `Redact` is requested on non-redactable PDFs; add optional offline Tesseract OCR worker.
4. **Offline SBOM/CVE DB Lifecycle:** Replace per-scan synchronous JSON parsing of `GANTRY_OSV_BUNDLE_PATH` with indexed SQLite/cached OSV/NVD/CISA-KEV storage, Ed25519 bundle signature verification, admin bundle upload UI, and freshness metrics.
5. **ISM Auth Controls, Strict CSP & Scheduled Connectors:** Add ISM-0421 passphrase length/complexity + forced bootstrap password rotation, ISM-0428 configurable idle session timeout (15 min), org-wide Require MFA toggle, granular RBAC across all routes + UI role assignment on `/admin/users`, `Sec-Fetch-Site` CSRF defense-in-depth, nonce-based CSP (removing `script-src 'unsafe-inline'`), and background cron execution for Watched Folder connectors + SFTP/SMB/S3/SharePoint connectors.

---

## P2 — Commercial Packaging & Operational Maturity

1. **Signed Releases & Supply Chain:** Tagged multi-arch release binaries, GHCR container images, **Cosign signing**, **SLSA provenance**, **CycloneDX/SPDX release SBOM**, **Trivy/Grype** CI CVE gate, pinned `@sha256:` LTS base images (replacing `node:25-alpine` non-LTS), and documented RustSec waivers.
2. **Kubernetes / Helm Chart & Air-Gap Bundle:** Production Helm chart (`Deployment`/`StatefulSet`, `HPA`, `PDB`, default-deny `NetworkPolicy`, `readOnlyRootFilesystem`, `ServiceMonitor`) plus a signed single-tarball air-gap installer (`gantry-airgap-vX.Y.Z.tar.gz`) with offline OCI image, ClamAV `.cvd`, YARA, OSV bundles, and `systemd`/Podman Quadlet units.
3. **FIPS 140-3 / ASD AACP Build Profile:** Optional `--features fips` wiring `rustls` to FIPS-validated `aws-lc-rs` (`aws-lc-fips-sys`) and audited crypto primitives.
4. **IRAP / ISM / Essential Eight Compliance Pack:** ISM Control Traceability Matrix, System Security Plan (SSP) starter template, IRAP evidence runbook, and consolidating `docs/THREAT_MODEL.md` with root `THREAT_MODEL.md`.

---

## Recommended 3-Sprint Execution Plan

1. **Sprint 1 (Honest Enterprise MVP — Close P0 Credibility Gaps):** Full OIDC PKCE callback + JWKS + JIT login + Login SSO button; real `ldap3` LDAPS sync (or explicit UI/doc scoping); encrypt `user_mfa.secret_b32` & `siem_sinks` credentials at rest; audit log hash-chaining + SIEM forwarding + `auditor` access + AU PSPF restricted-download audit fix; ClamAV fail-closed mode.
2. **Sprint 2 (Resilience & Transport Hardening):** Native TLS 1.3 / mTLS (HTTP, ICAP, RFC 5425 Syslog) + HSTS; startup crash recovery for stranded jobs + persistent SIEM retry/DLQ; Linux `seccomp-bpf` + Landlock + `CLONE_NEWNET` on `--cdr-worker`; org-wide MFA toggle, ISM password policy, idle timeout, and background connector scheduler.
3. **Sprint 3 (HA Scale & Gov Procurement Packaging):** PostgreSQL + S3 `BlobStore` backends; Helm chart + Cosign/SBOM/Trivy release pipeline + pinned LTS Docker images + air-gap bundle script; AU Gov DLP pack + PSPF banner detector; ISM/IRAP/Essential Eight Control Matrix & SSP starter pack.
