# Gantry Threat Model

> **Living document** — Keep this file current on every PR that changes authentication, RBAC, classification enforcement, CDR parsers/rebuilders, file storage, external connectors, ICAP/REST/MCP/WebSocket endpoints, or deployment defaults.
> Designed for both human design review and automated code-audit tools (such as Cloudflare's `security-audit-skill`). For the exhaustive STRIDE audit ledger and historical remediation evidence, see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). For machine-checked Verus formal proofs and CI trust-gate attestations, see [docs/ASSURANCE.md](docs/ASSURANCE.md).

---

## 1. Assets to Protect

| Asset | Location / Store | Security Properties |
| :--- | :--- | :--- |
| **Classified submissions, alerts, results, IOCs & raw sample blobs** | SQLite `gantry.db`, sharded `filestore/` | Confidentiality (TLP 2.0 clearance isolation), integrity, no unauthorized egress (`TLP:RED` never leaves host) |
| **User credentials, MFA secrets, sessions & API keys** | `users`, `user_mfa`, `api_keys`, `sessions`, `external_shares` tables | Argon2id password & share-passphrase hashes; SHA-256 hashed session tokens, API keys, recovery codes & share tokens; atomic TOTP replay-step guard; ACL least-privilege (`R`/`W`/`E`) & RBAC (`approver`/`auditor`/`submitter`) |
| **Cross-domain transfer & quarantine integrity** | `directional_policies`, `transfer_quarantine`, `transfer_connectors`, `idempotency_keys` tables | Enforced directional controls (low-to-high / high-to-low), strict Separation of Duties (submitter & sponsor cannot self-approve), fail-closed hold on unscanned payloads, confined watched-folder paths (no `..`/symlinks), signed HMAC-SHA256 callbacks |
| **CDR policy integrity & clean-file guarantee** | `cdr_policies` table, `crates/gantry-services/src/cdr.rs`, `cdr_sandbox.rs` | Fail-closed sanitization: active content/polyglots/corrupt structures never pass through as "clean" |
| **Host OS, filesystem, memory & availability** | `gantry` process, `gantry --cdr-worker`, Docker container | No RCE, no arbitrary file write/read, no SSRF to cloud metadata/internal admin ports, bounded CPU/RAM/disk |
| **Security audit trail & SIEM telemetry** | `audit_log`, `siem_sinks`, outbound CEF/Sentinel/Elastic sinks | Append-only auditability, no secret leakage in responses/logs, no head-of-line DoS from unreachable sinks |

---

## 2. Actors & Trust Levels

1. **Unauthenticated External Attacker** — Sends untrusted files via email/web gateways (reaching ICAP `:1344` or `/api/v4/ingest`), probes HTTP/WebSocket endpoints, or crafts polyglot/malformed PDF/OOXML/HTML/SVG/Image/ZIP payloads.
2. **Authenticated Low-Privilege Analyst (`is_admin = false`, e.g., `TLP:CLEAR`)** — Holds valid session cookie or `R`/`W` API key; trusted only within their own clearance level and non-admin routes.
3. **Administrator (`is_admin = true`, `TLP:RED`, API key `E` ACL)** — Manages users, CDR policies, SIEM sinks, services, and views `/api/v4/system/audit` and `/metrics`.
4. **External Service Worker** — Authenticated via dedicated `GANTRY_SERVICE_API_KEY` (`X-Service-Key` / Bearer) or admin credentials; polls `/api/v1/service/task` and uploads results/blobs.
5. **Upstream Proxy / ICAP Client** — Streams untrusted HTTP request/response bodies to RFC 3507 ICAP (`:1344`) with optional `?policy=<name>`.

---

## 3. Trust Boundaries & Data Flows

```mermaid
flowchart LR
  subgraph Untrusted["Boundary 1: Untrusted Ingress"]
    U["Browser / API Client / MCP Agent"]
    P["ICAP Proxy (:1344)"]
    F["Untrusted Files (PDF/OOXML/HTML/SVG/Img/ZIP)"]
  end

  subgraph Server["Boundary 2: Gantry Server (Axum + Tokio)"]
    MW["CSRF Origin + Security Headers + Auth/RBAC + Rate Limit"]
    API["REST v4 / WS / MCP / ICAP Handlers"]
    PIPE["5-Stage DAG Dispatcher & YARA (Aho-Corasick)"]
    SBX["Boundary 3: Isolated CDR Worker (gantry --cdr-worker, rlimits + timeout)"]
  end

  subgraph State["Boundary 4: Local Persistence"]
    DB["SQLite WAL (gantry.db: access_lvl, hashed sessions, api_keys, audit_log, siem_sinks)"]
    FS["Sharded Content-Addressed Filestore (0600/no-symlink)"]
  end

  subgraph Egress["Boundary 5: Outbound Integrations"]
    SIEM["Bounded Per-Sink mpsc Workers (CEF/Sentinel/Elastic/Webhook)"]
    EXT["ClamAV / VT / MetaDefender / CAPEv2 (TLP:RED blocked, SSRF guarded)"]
  end

  U --> MW --> API
  P --> API
  F --> API
  API --> PIPE
  API --> SBX
  PIPE --> DB
  PIPE --> FS
  PIPE --> EXT
  API --> SIEM
```

| Boundary | Enforcement Mechanism | Primary Code |
| :--- | :--- | :--- |
| **Ingress → HTTP/WS/MCP** | Session cookie (`HttpOnly`, `SameSite=Lax`, auto `Secure`), CSRF `Origin` check, Argon2id + atomic pre-verify login/MFA rate limits, pure-Rust RFC 6238 TOTP MFA + recovery codes, per-credential/peer-IP API rate limiter (`__overflow__` bounded bucket), API key ACLs (`R`/`W`/`E`), `Cache-Control: no-store` on secret/token responses, strict air-gap CSP | `crates/gantry-server/src/lib.rs`, `auth.rs`, `enterprise_auth.rs`, `routes/auth.rs`, `routes/transfers.rs` |
| **Analyst → Classified Data & Cross-Domain Release** | `ClassificationEngine::is_accessible` (TLP 2.0 & AU PSPF/ISM presets), SQL-indexed `access_lvl <= user_lvl`, section-level redaction, directional transfer policy evaluation, Separation of Duties (`submitter` + `sponsor`), approved-release gate on classified external read shares | `crates/gantry-markings/`, `crates/gantry-core/src/directional.rs`, `crates/gantry-store/src/datastore.rs`, `crates/gantry-server/src/routes/transfers.rs` |
| **Server → Untrusted Parsers** | Out-of-process `gantry --cdr-worker` & `gantry --parser-worker` (`RLIMIT_CPU`, `RLIMIT_NOFILE`, `RLIMIT_CORE=0`, Linux `RLIMIT_AS`, Linux `seccomp-bpf` zero-FS/zero-net/zero-exec/W^X syscall filter, `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`, cleared env, wall-clock kill) isolating Deep CDR + `Extract`, `BinaryInspector`, `ScriptDocAnalyzer`, `ProactiveDlp`, and `VulnSbom`; the marking inspection, DLP check, and decryption of a transfer run in the server process, in memory-safe Rust and with limits on size and depth; fail-closed CDR rebuilders; bounded YARA/DLP/SBOM/Lucene depth & size limits | `crates/gantry-server/src/cdr_sandbox.rs`, `crates/gantry-server/src/seccomp.rs`, `crates/gantry-services/src/cdr/`, `dlp.rs`, `sbom_vuln.rs`, `yara_scanner.rs` |
| **Server → Local Disk** | SHA-256 path validation, confined `ndjson_path` inside `data_dir` (no `..`, no symlinks), non-root container user (`uid 10001`), `cap_drop: ALL` | `crates/gantry-store/src/filestore.rs`, `crates/gantry-server/src/routes/system.rs`, `Dockerfile` |
| **Server → External Network** | `TLP:RED` / `TLP:AMBER+STRICT` outbound egress block (incl. OSV & IOC lookups), `TLP:CLEAR`-only guard for community uploads, cloud-metadata/link-local SSRF filter, redirects disabled, bounded response sizes, masked DLP outputs | `crates/gantry-core/src/sinks.rs`, `crates/gantry-services/src/external_intel.rs`, `threat_feeds.rs`, `dlp.rs` |

---

## 4. Top 10 Realistic Abuse Cases (Adversarial Review Checklist)

1. **Classification leakage across clearance tiers (`TLP:CLEAR` probing `TLP:RED`)**
   - *Attack:* Low-privilege analyst crafts Lucene queries, parent/child file-tree requests, WebSocket `/ws/events` subscriptions, MCP tool calls, or retroactive workflow runs to infer existence or contents of `TLP:RED` submissions/alerts.
   - *Invariant:* Every search (`datastore.rs` `access_lvl` / `is_accessible_row`), point lookup (`ensure_accessible`), file parent/child edge (`get_file_*_accessible`), WS event (`routes/ws.rs`), MCP tool (`routes/mcp.rs`), and retroactive workflow (`workflow.rs`) enforces the caller's clearance.
2. **CDR bypass via parser differential or polyglot smuggling**
   - *Attack:* Attacker submits a PDF with comment/stream confusion or `/RichMedia`, an OOXML with UTF-16 XML / XXE / split `instrText` DDE / backslash Zip Slip paths, an HTML/SVG with SMIL/XLink/UTF-16 script vectors, or a ZIP/JPEG/PNG polyglot hoping CDR strips nothing or falls back to passing through raw bytes.
   - *Invariant:* Strict parser allow-lists (`lopdf` reachable-object rebuild, `quick-xml` ECMA-376 rebuild, pixel decode+re-encode for all 5 image formats), fail-closed `CdrOutcome::Disallowed` on corrupt/encrypted/unsupported-nesting inputs, and Pass-1/Pass-2 idempotency tests (`crates/gantry-services/tests/security_hardening.rs`, `cdr_idempotency.rs`).
3. **Parser memory/CPU exhaustion DoS against the main triage server**
   - *Attack:* Attacker sends a deeply nested PDF/ZIP/OOXML, decompression bomb, or pathological YARA regex/Lucene query (`((((...))))`) to crash or hang `gantry`.
   - *Invariant:* Out-of-process `gantry --cdr-worker` (`--cdr-sandbox`, enabled by default in `docker-compose.yml`), per-file `SysPolicyLimits` (clamped for non-admins on dynamic overrides), Lucene AST depth cap (64), YARA regex `size_limit` (2 MiB) & hex backtracking step budget.
4. **Stored XSS or active-content execution via downloaded/previewed samples**
   - *Attack:* Analyst clicks a raw SVG/HTML/PDF download link in the console, executing attacker JS under Gantry's origin to steal admin actions.
   - *Invariant:* Only safe raster MIME types (`png`/`jpeg`/`gif`/`webp`/`bmp`) render inline; all other downloads force `application/octet-stream`, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: default-src 'none'; sandbox`; malware archives use real ZipCrypto password `infected` or CSE CaRT v1 neutering (`routes/file.rs`).
5. **Privilege escalation via API key ACLs, external worker routes, or self-service account edits**
   - *Attack:* Read-only (`R`) API key attempts `POST`/`DELETE` or admin routes; unauthenticated network caller hits `/api/v1/service/*`; analyst modifies own `is_admin`, `classification`, or rotates password without knowing `current_password`.
   - *Invariant:* `AuthUser` enforces `R`/`W` ACLs and `AdminUser` enforces `E` ACL (`auth.rs`); `/api/v1/service/*` requires `WorkerAuth` (`GANTRY_SERVICE_API_KEY` or `AdminUser`); `save_user` ignores privilege fields for non-admins, verifies `current_password`, and revokes active sessions on password change/deactivation (`routes/user.rs`).
6. **Database read-exposure leading to session hijacking or API key replay**
   - *Attack:* Attacker obtains a backup of `gantry.db` and replays raw `sessions.token` cookies or `api_keys.key_hash` values (Pass-the-Hash).
   - *Invariant:* Both `sessions.token` and `api_keys.key_hash` store SHA-256 digests (`datastore.rs`); submitting a stored hash as a Bearer token or cookie hashes it again and fails authentication.
7. **SSRF & arbitrary file write via SIEM sink or external connector configuration**
   - *Attack:* Admin (or compromised admin session) registers an `elastic_ecs` sink with `ndjson_path: "../../etc/cron.d/pwn"` or a webhook pointing to `http://169.254.169.254/latest/meta-data/` or a redirector to internal services.
   - *Invariant:* `ndjson_path` is canonicalized and confined inside `data_dir` with symlink and `gantry.db*` rejection (`routes/system.rs`); `validate_sink_url` blocks non-HTTP(S), link-local, and cloud metadata endpoints; HTTP clients disable automatic redirects (`sinks.rs`, `external_intel.rs`).
8. **Cross-Site Request Forgery (CSRF) against authenticated browser sessions**
   - *Attack:* Malicious web page submits cross-origin `POST`/`DELETE` requests to Gantry while an operator is logged in via `gantry_session` cookie.
   - *Invariant:* `SameSite=Lax` cookie attribute + `security_headers_and_csrf` middleware rejecting cross-origin mutating requests whose `Origin` does not match `Host` or `GANTRY_CORS_ORIGINS` (`lib.rs`).
9. **Slow/unreachable SIEM sink stalling real-time analysis & alert fan-out**
   - *Attack:* Downstream SIEM TCP/webhook endpoint hangs or tarpits connections, backing up `EventHub` and dropping live alerts.
   - *Invariant:* Each SIEM sink owns an independent bounded `mpsc::channel(256)` delivery worker task with non-blocking `try_send` and `dropped_count` Prometheus telemetry (`sinks.rs`, `routes/system.rs`).
10. **Air-gap egress / supply-chain compromise**
    - *Attack:* Console phones home to third-party font/CDN hosts in air-gapped networks, or vulnerable npm/Rust crates slip into releases.
    - *Invariant:* `@fontsource/geist` & `@fontsource/geist-mono` are self-hosted inside `frontend/dist` with strict `'self'` CSP (`lib.rs`); CI enforces `npm audit --audit-level=high`, `cargo-audit`, Clippy `-D warnings`, and a live Docker container smoke test (`.github/workflows/ci.yml`).

11. **Malware released because a scanner was down, skipped, or cut short**
    - *Attack:* Attacker waits for or causes an antivirus outage, buries a payload below the archive depth or file-count limit, hides it in an unnamed or nested MIME part, or uses an entry point that does not scan.
    - *Invariant:* Every release path calls `GantryEngine::scan_for_release` (`release_scan.rs`), which returns a hold unless each configured engine gave a fresh verdict and the extractor reported no unscanned contents. ICAP is the only path with an opt-out, per policy. The email gateway both scans and rebuilds from one walk of the message (`extract_mime_parts`), so no part can be seen by one step and missed by the other. Verified by `release_scan_and_recovery` and `gateway_scan_e2e`.
12. **Remote connector used to lose, replay, or smuggle files**
    - *Attack:* A remote party picks a file name that injects `sftp` or `smbclient` commands, swaps a file during download, or relies on a local write failure so that Gantry deletes the only copy.
    - *Invariant:* Names that could be read as quoting, globbing, or command separators are refused (`mft_connectors.rs`); remote files are deleted only after an fsynced local write (`connector_pull.rs`); scheduled runs name the administrator who saved the connector as sponsor, which blocks self-approval.

13. **Marked or sensitive files uploaded to a website or partner through the proxy**
    - *Attack:* An insider or a compromised workstation uploads a `PROTECTED` document, pastes its text into a form, or sends it through a transfer product that labels outbound files as downloads.
    - *Invariant:* With `--icap-upload-policy` set, every `REQMOD` body, form field, and service marked `outbound=true` must satisfy the transfer policy before it is rebuilt or passed on (`UploadRules` in `icap.rs`), and refusals are audited. Without it, startup and the status page warn that uploads are not checked. Verified by `assurance_matrix` and `gateway_scan_e2e`.

---

## 5. Compact STRIDE Summary

| Category | Key Controls Implemented | Primary Verification |
| :--- | :--- | :--- |
| **Spoofing** | Argon2id + constant-time login equalization, login rate limit, SHA-256 hashed sessions & `api_keys`, `WorkerAuth` | `api_e2e::auth_login_cookie_apikey_rbac_and_no_auth_flow`, `security_threat_model_regressions` |
| **Tampering** | Parameterized SQLite queries, fail-closed CDR rebuilders, immutable `audit_log`, `current_password` verification | `cdr_idempotency`, `security_hardening`, `enterprise_hardening_observability_cart_encrypted_zip_and_cdr_sandbox_e2e` |
| **Repudiation** | Append-only `audit_log` on login/logout/user/API-key/policy/sink/TLP:RED file actions + structured JSON logs | `GET /api/v4/system/audit/`, `gantry-store` unit tests |
| **Information Disclosure** | TLP 2.0 / AU PSPF classification lattice (`gantry-markings`), SQL `access_lvl` + per-section redaction, `TLP:RED` egress block, secret redaction in sink/user APIs, admin-gated `/metrics` & `/sinks` | Verus formal proofs & trust gate (`.github/pdd-kit/trust-gate.mjs`, `crates/gantry-markings/src/engine.rs`), `classification_enforcement_*`, `security_threat_model_regressions` |
| **Denial of Service** | `gantry --cdr-worker` rlimit sandbox, `SysPolicyLimits`, Lucene depth cap, YARA regex/hex budgets, bounded per-sink `mpsc` queues | `security_hardening`, `sinks_and_ingress`, `api_e2e` |
| **Elevation of Privilege** | `AdminUser` + `E` ACL enforcement, `<AdminRoute>` UI guards, non-root container (`uid 10001`, `cap_drop: ALL`, `no-new-privileges`) | `api_e2e`, `Dockerfile`, `docker-compose.yml` |

> **Compliance Notice:** Gantry is a community Apache-2.0-licensed open-source platform. It does not claim Common Criteria, NSA ISG, or IRAP certification.
