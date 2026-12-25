# Gantry ASD ISM, Essential Eight & NCSC Cross-Domain Controls Matrix

> **Purpose:** Machine-traceable mapping between Australian Government Information Security Manual (**ASD ISM**), **Essential Eight Maturity Level 3**, and **NCSC Cross-Domain Solutions** requirements and Gantry's verified proofs, automated E2E tests, and production runtime controls.

---

## 1. Controls Traceability Matrix

| Control / Framework | Requirement Summary | Formal Proof (`PDD Kit / Verus`) | Automated Verification (`cargo test` / Live Stack) | Production Runtime Flag / Module |
| :--- | :--- | :--- | :--- | :--- |
| **ISM-0421** | Strong passphrase complexity & phishing-resistant/TOTP MFA for privileged actions | — | `high_assurance_sandbox_gateways_e2e` (rejects weak passwords `400`), `cds_p1_e2e` (TOTP MFA enroll/verify/enforce) | `--ism-password-policy`, `--require-mfa`, `crates/gantry-server/src/enterprise_auth.rs` |
| **ISM-1595** | Credentials provided to users are changed on first use | — | `access` (nothing else works until the password is changed) | `must_change_password` when an administrator sets a password; the console's default. Change `GANTRY_ADMIN_PASSWORD` by hand |
| **ISM-0428** | Sessions end after at most 15 minutes without activity | — | `oidc_sso_e2e` (`an_open_page_does_not_keep_a_session_alive`), `a_session_ends_when_nobody_uses_it` in `gantry-store` | `--session-idle-minutes` (default `15`), `crates/gantry-store/src/datastore.rs` |
| **ISM-0459 / ISM-1080** | Application-level encryption at rest (ASD-approved AES-256-GCM) with protected key custody | — | `high_assurance_sandbox_gateways_e2e` & live stack verify **0 plaintext blobs** on disk; `aes_256_gcm_string_and_blob_roundtrip_and_aad_tamper_rejection` | `--encrypt-at-rest`, `GANTRY_MASTER_KEY_FILE` (`0600` enforced), `--features fips` (`aws-lc-rs/fips`), `crates/gantry-store/src/crypto.rs` |
| **ISM-0580 / ISM-0585 / ISM-0588** | Tamper-evident, monotonic centralized security audit logging & offline verification | **A7** (`audit_chain_step_valid_bytes`, 3 lemmas, 3 refuted SPOTs in `gantry-store`) | `audit_chain_e2e`, `high_assurance_transfers_e2e` (`/api/v4/system/audit/verify`), `high_assurance_mtls_diode_chaos_e2e` (`SIGKILL` recovery + `--verify-audit-log`) | `gantry --verify-audit-log --data-dir <dir>`, `GET /api/v4/system/audit/verify`, SIEM sinks |
| **ISM-0634 / ISM-0635 / NCSC CDS** | Cross-domain directional enforcement, incomparable-caveat fail-closed handling, Separation of Duties & N-of-M quorum | **A1** (Bell-LaPadula lattice), **A2** (SoD & quorum bounds `1..=10`), **A4** (directional gate & incomparable markings) | `high_assurance_transfers_e2e` (100-file L2H + 100-file H2L + 3-of-N quorum + Sponsor SoD), `frontend/e2e/transfers_cdr.spec.ts` | `--classification-preset au_pspf_ism`, `DirectionalPolicy`, `crates/gantry-core/src/directional.rs` |
| **ISM-0664 / ISM-0675** | Cryptographically signed release receipts & one-way data-diode transport with zero return channel | **A8** (`validate_diode_fec_frame_header`, 2 lemmas, 2 refuted SPOTs in `gantry-core`) | `high_assurance_mtls_diode_chaos_e2e` (two-node air-gap UDP/FEC diode with 20% packet loss, replay `409`, 1-byte tamper rejected) | `POST /api/v4/diode/package`, `POST /api/v4/diode/ingest`, `GANTRY_SIGNING_KEY_FILE` (`0600` enforced) |
| **ISM-1139 / ISM-1446** | TLS 1.3 & Mutual TLS (mTLS) authentication for data in transit (HTTP & ICAPS), and STARTTLS for mail | — | `high_assurance_mtls_diode_chaos_e2e` (valid client cert `200`, missing cert rejected, untrusted CA cert rejected, ICAPS TLS 1.3 `RESPMOD`) | `--tls-cert`, `--tls-key`, `--tls-client-ca`, `--icap-tls-cert`, `--icap-tls-key` |
| **ISM-1293** | Controlled pre-inspection decryption of password-protected archives/PDFs; fail closed when unreadable | — | `high_assurance_cdr_e2e` (`F083`–`F086`, `encrypted_pdf_controlled_decryption_then_cdr_roundtrip`), `password_protected_cdr_e2e` | `crates/gantry-core/src/decrypt.rs`, `DirectionalPolicy::decryption_passwords` |
| **ISM-1585 / Essential Eight ML3 (Office Macros & Active Content)** | Deep Content Disarm & Reconstruction (CDR), strict Pass-2 idempotency, zero active scripts/macros/OLE/XXE/polyglots | **A6** (`is_zip_slip_path_bytes`, archive path confinement lemma, 3 refuted SPOTs) | `high_assurance_cdr_e2e` (100/100 files + Pass-2 idempotency), `cdr_fuzz_and_invariants` (1,600 adversarial mutations), `scripts/cdr-external-oracle.py` (`qpdf`, `exiftool`, `olevba`, `pdftoppm`, `xmllint`) | `POST /api/v4/cdr/protect`, `--icap-bind`, `--smtp-bind`, `crates/gantry-services/src/cdr/` |
| **Kernel Parser Isolation** | Zero-filesystem, zero-network, zero-exec, W^X sandbox around untrusted file parsers | — | Live Linux container `--sandbox-selftest` + `open`/`socket`/`exec` probes killed with `SIGSYS` (`159`); `live_external_stack_100_file_e2e` | `--cdr-sandbox` (`GANTRY_CDR_SANDBOX=true`, default), `crates/gantry-server/src/seccomp.rs` |
| **Filestore & Outbound Egress Confinement** | Zero path traversal in local blob storage; exhaustive RFC 6890 SSRF blocking; no `TLP:RED`/`PROTECTED`+ external intel egress | **A1** (egress monotonicity), **A3** (filestore path confinement), **A5** (exhaustive $2^{32}$ IPv4 + $2^{128}$ IPv6 SSRF blocklist) | `security_hardening`, `sinks_and_ingress`, `gantry-markings` / `gantry-store` / `gantry-core` Verus SPOTs | `LocalFileStore`, `is_forbidden_callback_ip`, `parts_restricted_for_egress` |
| **Supply Chain & Minimal Runtime Surface (SLSA / ISM)** | Zero-shell non-root Distroless container, CycloneDX SBOM, SLSA provenance, `cargo-audit` + `cargo-deny` + Trivy CVE gates | All 4 core crates (`A1`–`A8`) gated via `.github/pdd-kit/trust-gate.mjs` | `.github/workflows/ci.yml` (`formal_verification`, `security_audit`, `docker` + Trivy + Syft SBOM + SLSA attestation) | `Dockerfile` (`gcr.io/distroless/cc-debian13:nonroot`), `deny.toml` |

---

## 2. Generating a Signed-Ready Assurance Evidence Bundle

```bash
# Generates a self-contained, SHA-256 checksummed evidence bundle (Verus trust logs,
# 100-file CDR/L2H/H2L scorecards, mutation fuzzing, mTLS/diode/chaos results, and audit summary)
./scripts/generate-assurance-bundle.sh --out-dir ./assurance-evidence-bundle
```
