# Gantry Threat Model & Security Posture

> **Scope:** Full-repository STRIDE threat model covering all 7 Rust workspace crates (`gantry-markings`, `gantry-models`, `gantry-identify`, `gantry-store`, `gantry-core`, `gantry-services`, `gantry-server`), the embedded React 19 security console (`frontend/`), RFC 3507 ICAP gateway (`:1344`), built-in 17-tool MCP JSON-RPC 2.0 server, SIEM output sinks, and container packaging (`Dockerfile`, `docker-compose.yml`).
>
> **Last Reviewed:** 2026-12-18 (Commit series following P0 Deep CDR Hardening)
>
> **Important Note:** Gantry is an open-source Apache-2.0-licensed threat triage and Content Disarm & Reconstruction (CDR) platform. It does **not** claim formal Common Criteria, NSA ISG, or IRAP certifications.

---

## 1. System Architecture & Trust Boundaries

Gantry processes **actively hostile, untrusted files** (malware, polyglots, decompression bombs, exploit documents) while simultaneously handling **sensitive threat intelligence** marked up to `TLP:RED`.

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Inputs & Clients"]
        U1["Browser / Analyst Console"]
        U2["REST / MCP / Ingest Clients"]
        U3["ICAP Proxies (:1344)"]
        U4["Hostile Artifacts (PDF, OOXML, ZIP, SVG, Images)"]
    end

    subgraph TB1["Trust Boundary 1: HTTP/WS/ICAP Edge (gantry-server)"]
        S1["Auth / RBAC / API Key ACLs / CSRF & Origin Checks"]
        S2["Security Headers (CSP, nosniff, X-Frame-Options)"]
        S3["ICAP Bounded Framing & Policy Gate"]
    end

    subgraph TB2["Trust Boundary 2: Analysis & CDR Core (gantry-core, gantry-services)"]
        C1["5-Stage DAG Dispatcher & TLP Classification Lattice"]
        C2["Spec-Driven Pure-Rust CDR (PDF, OOXML, HTML/SVG, Image, Archive)"]
        C3["Static / YARA / Extract Engines"]
        C4["External Worker Queue (/api/v1/service/*)"]
    end

    subgraph TB3["Trust Boundary 3: Persistence & Outbound Egress"]
        D1["SQLite WAL + Parameterized Lucene Compiler"]
        D2["4-Level Sharded Filestore"]
        E1["SIEM Sinks (CEF, Sentinel, Elastic ECS, Webhook)"]
        E2["External Intel / Sandbox (ClamAV, MetaDefender, VT, CAPE)"]
    end

    U1 & U2 --> S1 --> C1
    U3 --> S3 --> C2
    U4 --> C2 & C3
    C1 --> D1 & D2
    C1 --> E1 & E2
    C4 -. "WorkerAuth (GANTRY_SERVICE_API_KEY / Admin)" .-> C1
```

### Critical Assets
1. **Operator Credentials & Sessions:** Argon2id password hashes, `gantry_session` cookies, SHA-256 hashed API keys with `R`/`W`/`E` ACLs, and `GANTRY_SERVICE_API_KEY`.
2. **Classified Intelligence (`TLP:AMBER+STRICT`, `TLP:RED`):** Raw malware blobs, filenames, extracted IOCs, alerts, badlist/safelist intelligence, and external threat-intel API keys (`GANTRY_VT_API_KEY`, `GANTRY_METADEFENDER_API_KEY`, `GANTRY_CAPE_TOKEN`).
3. **CDR Integrity & Availability:** Reconstructed clean files delivered via `/api/v4/cdr/protect`, `/api/v4/file/disarm`, `/api/v4/ingest`, and ICAP `:1344`, plus server memory/CPU availability under decompression bombs and parser attacks.
4. **Host Filesystem & Internal Network:** SQLite database (`gantry.db`), local NDJSON sink files, and internal LAN/cloud-metadata endpoints reachable from the Gantry host.

---

## 2. STRIDE Threat Register & Remediations

All **Critical** and **High** findings identified during the repository-wide threat modeling exercise have been remediated and covered by automated regression tests.

### Critical Findings (All Remediated)

| ID | STRIDE | Finding & Affected Component | Status | Remediation Implemented |
|---|---|---|---|---|
| **TM-CRIT-01** | EoP / Info / Tampering | **Unprivileged External Worker API (`/api/v1/service/*`)**: Any `TLP:CLEAR` `AuthUser` could fetch `TLP:RED` blobs, hijack tasks, or overwrite native services (`routes/worker.rs`, `registry.rs`). | **Fixed** | Added `WorkerAuth` extractor requiring dedicated `GANTRY_SERVICE_API_KEY` (`X-Service-Key` / `Bearer`) or `AdminUser`; blocked external registration colliding with native service names; enforced 64-hex SHA-256 validation. |
| **TM-CRIT-02** | Tampering / EoP | **Arbitrary File Append via `elastic_ecs` `ndjson_path`**: Unconstrained paths allowed writing outside `data_dir` or corrupting `gantry.db` (`routes/system.rs`, `sinks.rs`). | **Fixed** | Confined API-supplied `ndjson_path` strictly inside `data_dir` (canonical ancestor check, symlink rejection, `..` rejection, `.ndjson`/`.jsonl`/`.log` suffix enforcement, `gantry.db*` block). |
| **TM-CRIT-03** | Spoofing / Tampering / Info | **Permissive CORS (`CorsLayer::very_permissive()`) + Cookie Auth + GET Logout**: Arbitrary origins reflected with credentials enabled cross-origin reads and state-changing CSRF (`lib.rs`, `routes/auth.rs`, `routes/mod.rs`). | **Fixed** | Replaced wildcard CORS with same-origin default + explicit `GANTRY_CORS_ORIGINS` allowlist; added CSRF `Origin` validation middleware for cookie-authenticated mutations; restricted `/api/v4/auth/logout` to `POST` only; added global CSP/security headers. |
| **TM-CRIT-04** | Info / Tampering | **`TLP:RED` Bypass & Classification Downgrade via `submit_hash`**: `TLP:CLEAR` users could submit existing `TLP:RED` hashes and downgrade file classification (`ingester.rs`). | **Fixed** | `submit_hash` now requires an existing `FileInfo` record, verifies caller clearance via `ClassificationEngine::is_accessible`, and uses `max_classification` so hash-only submissions can never downgrade markings. |
| **TM-CRIT-05** | Spoofing / EoP | **Stored XSS via Inline `image/svg+xml` on Raw Download**: `download_file` served any `image/*` inline without `CSP` or `nosniff`, executing SVG scripts on Gantry's origin (`routes/file.rs`). | **Fixed** | Restricted inline rendering strictly to safe raster MIME types (`png`, `jpeg`, `gif`, `webp`, `bmp`); forced `application/octet-stream` + `Content-Disposition: attachment` for SVGs; added `Content-Security-Policy: default-src 'none'; sandbox` and `X-Content-Type-Options: nosniff` on all download & disarm responses. |
| **TM-CRIT-06** | Info / Tampering | **SSRF & Server API Key Exfiltration via `service_spec`**: Untrusted submission params could override `base_url`/`url`/`addr`/`submit_on_miss` on `MetaDefender`/`VirusTotal`/`CapeSandbox`/`ClamAV` (`dispatcher.rs`, `external_intel.rs`). | **Fixed** | Blocked sensitive endpoint/credential keys in `build_effective_service_params`; disabled HTTP redirects (`Policy::none()`) and capped response sizes (10 MiB) in external connectors; blocked cloud metadata hosts. |
| **TM-CRIT-07** | Tampering | **ZIP/OOXML Polyglot & Prepended-Stub CDR Bypass**: Adding `AndroidManifest.xml`/`META-INF/MANIFEST.MF` or prepended stub bytes caused OOXML/ZIP payloads to skip CDR (`magic.rs`, `cdr/mod.rs`). | **Fixed** | Checked OOXML `[Content_Types].xml` before APK/JAR in `gantry-identify` and across any ZIP/EOCD payload in `cdr/mod.rs`; expanded `CdrSanitizer` & `ScriptDocAnalyzer` `accepts` regexes to include `archive/apk|archive/jar`. |
| **TM-CRIT-08** | Tampering | **Silent Fail-Open on Encrypted/Corrupt ZIP & OOXML Entries**: Unreadable or encrypted entries were skipped with `continue`, returning original malicious archives as `Clean` (`cdr/archive.rs`, `cdr/ooxml.rs`). | **Fixed** | Inspected `by_index_raw` for `encrypted()` and failed closed (`Disallowed`) on any encryption, CRC error, or unsupported compression method. |
| **TM-CRIT-09** | Tampering | **OOXML `.rels` / `[Content_Types].xml` Regex & Backslash Bypasses**: Whitespace around `=`, XML character references, `<Default>` elements, and internal backslashes (`word/activeX\activeX1.xml`) evaded stripping (`cdr/ooxml.rs`). | **Fixed** | Replaced regex sanitizers with streaming `quick-xml` parsers using `attr.unescape_value()` covering `<Override>` + `<Default>`, normalized/rejected internal backslashes before allowlisting, and enforced fail-closed XML error handling. |
| **TM-CRIT-10** | Tampering | **PDF Comment/String `stream` Delimiter Confusion**: Malformed PDFs using lexical fallback could hide `/JavaScript`/`/Encrypt` inside comment-delimited pseudo-streams (`cdr/pdf.rs`). | **Fixed** | Hardened `split_pdf_segments` to respect PDF comments (`%...\n`), literal strings (`(...)`), and `>>` dictionary termination before entering stream mode. |
| **TM-CRIT-11** | Tampering | **HTML/SVG CDR Regex Bypasses**: 5-level tag nesting, slash/quote-adjacent `on*` handlers, HTML entity-encoded URI schemes, XML-namespaced tags, external DTDs, SMIL tags, and UTF-16 BOMs evaded 4-pass stripping (`cdr/html_svg.rs`). | **Fixed** | Added UTF-16 BOM transcoding, iterative convergence sanitization (fail-closed if non-convergent), entity decoding + control-char stripping for URI validation, slash/quote-adjacent event matching, XML namespace support, external DTD stripping, and SMIL/meta/base/style/srcdoc stripping. |
| **TM-CRIT-12** | Tampering | **CDR Engine Chosen by Content, Not Name**: A script or web page that began like an email, RTF or calendar file, or was declared as one, was cleaned as that format and released unchanged. Web pages containing `<svg>` were cleaned as XML (`cdr/mod.rs`, `icap.rs`). | **Fixed** | One check on every release path requires the engine to suit the file name (`cdr/file_name.rs`); ICAP checks every name and type its headers give (`icap_names.rs`). |

### High Findings (All Remediated)

| ID | STRIDE | Finding & Affected Component | Status | Remediation Implemented |
|---|---|---|---|---|
| **TM-HIGH-01** | Spoofing | **Pass-the-Hash in `verify_api_key`**: Accepted stored SHA-256 hash verbatim as an API key (`datastore.rs`). | **Fixed** | Removed raw-hash comparison branch; only `hash_api_key(raw_key) == stored_hash` (constant-time) or Argon2 verification succeeds. |
| **TM-HIGH-02** | Info / Tampering | **SIEM Sink SSRF, Redirects, Secret Query Leakage & Non-Admin Access**: Unvalidated URLs, redirect following, `list_sinks` accessible to non-admins (`sinks.rs`, `routes/system.rs`, `routes/mcp.rs`). | **Fixed** | Disabled redirects, enforced `validate_sink_url` (HTTP/HTTPS only, cloud metadata/link-local blocked), masked query strings in `target_display()`, added TCP syslog timeouts, and restricted `list_sinks` (REST + MCP) to `AdminUser`. |
| **TM-HIGH-03** | Info | **`TLP:RED` / `TLP:AMBER+STRICT` Leakage to SIEM & External Intel**: Naive substring `contains("TLP:RED")` missed `TLP:R`, `RESTRICTED`, `TLP:AMBER+STRICT`, and SIEM sinks exported `TLP:RED` (`sinks.rs`, `external_intel.rs`, `ingress.rs`). | **Fixed** | Replaced substring checks with `ClassificationEngine` level checks (`lvl >= 125` blocked fail-closed); propagated real classification into `StrelkaScanEvent` and blocked restricted SIEM exports by default. |
| **TM-HIGH-04** | Info / Tampering | **Workflow Classification Bypass Oracle & Cross-Classification Overwrite**: `run_workflow_retroactive` queried alerts without caller/workflow clearance (`workflow.rs`, `routes/workflow.rs`). | **Fixed** | Enforced `min_classification(caller, workflow)` in `run_workflow_retroactive_as`, gated `evaluate_alert` by workflow clearance, and checked `ensure_accessible` before overwriting existing workflow IDs. |
| **TM-HIGH-05** | Info | **Cross-Classification Leakage (Cache, File Edges, Tree, Badlist, Ingress, WS)**: Secondary paths omitted classification checks (`dispatcher.rs`, `datastore.rs`, `routes/file.rs`, `routes/submission.rs`, `routes/ws.rs`). | **Fixed** | Gated result cache reuse by classification, elevated badlist-hit section markings, added `get_file_parents_accessible` / `get_file_children_accessible`, filtered tree edges & supplementary files, filtered `scan_ingress` results, and re-checked clearance on WS completion frames. |
| **TM-HIGH-06** | DoS | **Lucene Recursive Parser Stack Overflow**: Unbounded nesting `(((...)))` crashed server (`query.rs`). | **Fixed** | Enforced max query length (4,096 B), max tokens (256), and max AST recursion depth (32) in parser and SQL emitter. |
| **TM-HIGH-07** | EoP / Tampering | **Unenforced API Key ACLs & Cross-Classification Upserts**: Read-only `["R"]` API keys had full write/admin rights; `POST` upserts overwrote `TLP:RED` signatures/lists (`auth.rs`, `signature.rs`, `lists.rs`, `mcp.rs`). | **Fixed** | Enforced `R`/`W`/`E` ACLs in `AuthUser` & `AdminUser`; added `ensure_accessible` checks before mutating existing signatures, badlist, and safelist entries. |
| **TM-HIGH-08** | DoS / Tampering | **ICAP Slowloris, Unbounded `read_line` OOM & Policy Fallback Downgrade**: Unbounded chunk/trailer lines and unknown `?policy=` silently downgrading to `default` (`icap.rs`). | **Fixed** | Added bounded 4 KiB line reader, empty-line caps, per-request timeouts on encapsulated read/write, and fail-closed `ICAP/1.0 404 Service Not Found` on unknown explicit `?policy=`. |
| **TM-HIGH-09** | DoS | **UTF-8 Slice Panic in SIEM Error Bodies**: `&body[..256]` panicked on multi-byte UTF-8 (`sinks.rs`). | **Fixed** | Replaced byte-offset slice with char-boundary-safe `char_indices()` truncation. |
| **TM-HIGH-10** | DoS | **Unbounded `mimetype` Zip Bomb in `gantry-identify`**: `read_to_string` had no `.take()` cap (`magic.rs`). | **Fixed** | Wrapped `mimetype` reads in `Read::take(256)` and capped entry inspection loop. |
| **TM-HIGH-11** | Tampering / DoS | **Fail-Open `disarm_bytes`, Missing Post-Read Expansion Ratio, Symlinks & Exec Gaps**: Disallowed files returned original bytes; symlinks & script/installer extensions passed archive CDR (`cdr/mod.rs`, `archive.rs`, `ooxml.rs`, `extract.rs`). | **Fixed** | Made `disarm_bytes` & `/api/v4/file/disarm` fail closed (HTTP 422); enforced post-read expansion ratios & remaining byte caps; stripped/blocked ZIP symlinks; expanded executable/script detection across extensions and file types. |
| **TM-HIGH-12** | Tampering | **OOXML UTF-16, XXE (`<!DOCTYPE>`), Split `<w:instrText>`, Excel `<definedName>` & 64 KiB `customXml` Cap**: Active Office constructs bypassed inspection (`cdr/ooxml.rs`). | **Fixed** | Added UTF-16 transcoding, dropped `Event::DocType`, accumulated split `<w:instrText>` runs, unescaped `w:instr`, expanded Word/Excel formula rules + `<definedName>`, and removed 64 KiB `customXml` cap. |
| **TM-HIGH-13** | Tampering / DoS | **PDF Missing RichMedia/3D/External-Stream Stripping, `/ObjStm` Retention & Recursion Depth**: Active ISO 32000-2 constructs survived `lopdf` rebuild (`cdr/pdf.rs`). | **Fixed** | Stripped `/Subtype` RichMedia/3D/Screen/Movie/Sound, `/OnInstantiate`, `/RichMediaExecute`, external `/F` stream keys, pruned unpacked `/ObjStm`, capped recursion depth (64), and detected trailing `%%EOF` polyglots. |
| **TM-HIGH-14** | Tampering | **Image CDR Fail-Open on Corrupt JPEG/PNG & Non-Reencoded Payload Channels**: Undecodable bitstreams returned `Clean`; JPEG `APP0`, WebP custom chunks, BMP gaps, and GIF extensions bypassed checks (`cdr/image.rs`). | **Fixed** | Enforced fail-closed `Disallowed` on JPEG/PNG decode errors and tightened structural checks across JPEG/PNG/GIF/BMP/WebP. |
| **TM-HIGH-15** | DoS | **YARA UTF-8 Char-Boundary Panic & Exponential Hex-Jump Backtracking**: Non-ASCII rules panicked and chained `[0-N]` hex jumps caused CPU exhaustion (`yara_strings.rs`). | **Fixed** | Fixed UTF-8-safe comment stripping/lexing; a step budget for hex strings, a time limit for the whole scan (20 s), and a cap on condition recursion depth (64). |
| **TM-HIGH-16** | Spoofing / Tampering | **Frontend Stored XSS & Live C2 Click-Through in `URL` Section Renderer**: Unsanitized `<a href={item.url}>` permitted `javascript:` execution and live C2 clicks (`ResultSectionRenderer.tsx`). | **Fixed** | Validated `http:`/`https:` schemes via `URL`, defanged URLs (`hxxp://`/`hxxps://`) with copy-only controls, and rendered non-HTTP schemes as inert text with a `Blocked Scheme` badge. |

### Additional Medium/Hardening Fixes Applied
- **Login Brute-Force & Timing Hardening (`routes/auth.rs`, `state.rs`):** Moved Argon2id verification to `tokio::task::spawn_blocking`, added dummy Argon2id verification + uniform error messages to prevent username/disabled-account enumeration, added per-username rate limiting (15 failures / 5 min), and added automatic `Secure` cookie attribute under HTTPS / `GANTRY_COOKIE_SECURE=true`.
- **Session Revocation on Password Change / Deactivation (`routes/user.rs`, `datastore.rs`):** `save_user` revokes all active sessions for the user whenever their password changes or `is_active` becomes `false`.
- **Alert Hijacking & Submission Bounds (`routes/submit.rs`, `alerter.rs`):** Stripped untrusted `params.psid`, clamped `max_depth`/`max_extracted`/`max_supplementary`, restricted `ignore_size` to admins, sanitized URL shortcut newlines, and verified alert clearance before merging.
- **Fail-Closed File Blobs & Static Symlink Guard (`routes/file.rs`, `static_files.rs`):** Required DB metadata + 64-hex SHA-256 on `/hex`, `/strings`, `/download`, and canonicalized `--static-dir` paths to prevent symlink escapes.
- **WebSocket CSWSH Protection (`routes/ws.rs`):** Validated HTTP `Origin` on WS upgrades against `Host` / `GANTRY_CORS_ORIGINS`.
- **Dynamic CDR Policy Limit Ceiling (`routes/cdr.rs`):** Prevented non-admin per-request dynamic policy overrides from loosening `sys` or `archive` resource limits above baseline ceilings.
- **Bootstrap Secret Hygiene & Container Hardening (`main.rs`, `LoginPage.tsx`, `Dockerfile`, `.dockerignore`, `docker-compose.yml`):** Removed plaintext operator password logging, removed default credentials banner from login UI, added `.dockerignore`, enforced `npm ci` + `cargo build --locked`, bound `docker-compose.yml` to `127.0.0.1` with `cap_drop: [ALL]` and `/healthz` healthcheck, and hardened `try_dangerzone_cli` with `tempfile::Builder` + child timeout.
- **Markings Sentinel Guard (`gantry-markings`):** Rejected reserved `EMPTY_GROUP` (`__EMPTY__`) sentinel in dynamic group tokens.

---

## 3. Residual Risks & Recommended Next Improvements

For production/enterprise deployments, consider prioritizing these follow-up hardening & product enhancements:

1. **Out-of-Process Sandboxed CDR Workers (seccomp / WebAssembly / MicroVM):** Pure-Rust memory safety eliminates buffer overflows, but complex parsers (`lopdf`, `image`, `zip`) still share the server's address space and OOM domain. Running CDR rebuilds in isolated worker processes with per-job `RLIMIT_AS` / cgroup memory caps eliminates whole-server OOM risk.
2. **Encrypted Session Tokens & Indexed `api_keys` Table:** Hash `sessions.token` with SHA-256 in SQLite (matching API keys) and normalize `api_keys` into an indexed table with debounced `last_used` updates to eliminate full-user scans and write amplification on high-throughput Bearer API traffic.
3. **Immutable Security Audit Log & Prometheus `/metrics` + `/readyz`:** Add an append-only `audit_log` table (logins, failures, API key lifecycle, policy edits, `TLP:RED` downloads), split `/readyz` (SQLite + filestore probe) from `/healthz`, expose Prometheus metrics, and add `--log-format json`.
4. **Role-Aware Frontend Guards, ErrorBoundary & Air-Gap Font Bundling:** Add `<AdminRoute>` guards, a React `ErrorBoundary`, self-service password change on `AccountPage`, custom confirmation modals replacing `window.confirm`, and bundled `@fontsource/geist` fonts so air-gapped SOCs make zero external font requests.
5. **SQLite-Native Classification Indexing:** Store precomputed `access_lvl` columns so paginated Lucene searches under enforced classification execute `COUNT(*)` and `LIMIT/OFFSET` inside SQLite rather than scanning all rows in Rust.
6. **True Password-Protected (`infected`) / CaRT Sample Downloads:** Implement ZipCrypto/AES encryption or CaRT wrapping for analyst malware sample downloads (`encoding=zip` / `encoding=cart`).
7. **Supply-Chain Hardening in CI:** Replace deprecated `serde_yaml` (`RUSTSEC-2024-0320`) with `serde_yml`, pin Docker base images and GitHub Actions by immutable SHA digests, and add `cargo-audit`, `npm audit`, and `trivy` gates to `.github/workflows/ci.yml`.
8. **Pre-Compiled YARA Engine with Aho-Corasick:** Cache compiled YARA rulesets and regex automatons per signature revision instead of reparsing on each file.
9. **Persisted SIEM Sink Configurations:** Persist UI/API-created SIEM sinks in SQLite (with encrypted secret fields or vault references) so configurations survive server restarts.
10. **Graceful Task Tracking on Shutdown:** Use `tokio_util::task::TaskTracker` across ICAP connections and in-flight submissions, and reconcile stale `Submitted` rows on startup.
