# Gantry Architecture Guide

**Gantry** is a standalone, single-binary Rust + React re-architecture of the Canadian Centre for Cyber Security's [Assemblyline 4](https://github.com/CybercentreCanada/assemblyline) automated file triage and malware analysis platform, extended with Content Disarm & Reconstruction (CDR), Strelka-inspired fast-path ingress, pure-Rust external engine connectors, and SIEM/Sentinel/Elastic output sinks.

Where upstream Assemblyline deploys 10+ microservices backed by Elasticsearch, three Redis clusters, a Python Flask API, a single-worker Socket.IO server, a separate MCP proxy container, C FFI libraries (`libmagic`, `libyara`, ONNX Runtime), and an embedded Python interpreter (`pyo3`) inside Rust daemons, **Gantry** compiles the entire platform—backend pipeline, 18 native Rust analyzers & connectors, spec-driven pure-Rust CDR, RFC 3507 ICAP gateway, Strelka fast-path ingress, SIEM sink fan-out, REST API v4 + OpenAPI 3.1, native WebSockets, external worker bridge, embedded 24-tool MCP server, and React SPA—into a **single self-contained Rust binary** backed by embedded SQLite (WAL) and a content-addressed local filestore.

---

## Table of Contents

1. [System Overview & Workspace Layout](#1-system-overview--workspace-layout)
2. [Crate Dependency Graph](#2-crate-dependency-graph)
3. [Upstream-to-Gantry Parity Matrix](#3-upstream-to-gantry-parity-matrix)
4. [Analysis Pipeline Sequence](#4-analysis-pipeline-sequence)
5. [Core Subsystems Deep Dive](#5-core-subsystems-deep-dive)
6. [Storage, Indexing & Runtime State](#6-storage-indexing--runtime-state)
7. [Security, Authentication & Classification Model](#7-security-authentication--classification-model)
8. [Extension Points](#8-extension-points)

---

## 1. System Overview & Workspace Layout

Gantry is organized as a **7-crate Cargo workspace** paired with a **Vite + React 19 + TypeScript + Tailwind CSS** single-page application embedded directly into the `gantry` binary at compile time via `rust-embed`.

| Component | Path | Responsibility |
| :--- | :--- | :--- |
| **`gantry-markings`** | `crates/gantry-markings` | Pure-Rust hierarchical classification & markings lattice engine (TLP 2.0 default + custom YAML), normalization, `is_accessible`, `min`/`max` lattice math, and access-control query part expansion. |
| **`gantry-models`** | `crates/gantry-models` | Canonical domain models (`Submission`, `FileInfo`, `AnalysisResult`, `ResultSection`, 14-variant `BodyFormat`, `Heuristic`, `Signature`, `Alert`, `Workflow`, `BadlistEntry`, `SafelistEntry`, `ServiceSpec`, `AnalysisError`, `User`, `OntologyRecord`, `LiveEvent`), `ApiEnvelope<T>`, 5-tier `Verdict` scale, deterministic cache keys, and built-in MITRE ATT&CK lookup table. |
| **`gantry-identify`** | `crates/gantry-identify` | Pure-Rust, zero-FFI single-pass file identification engine: MD5/SHA-1/SHA-256/SSDEEP hashing, Shannon entropy & block entropy profiles, ASCII/hex previews, and multi-stage magic/header/container inspection (PE/ELF/Mach-O via `goblin`, ZIP/OOXML/APK/JAR, OLE2, PDF, scripts, archives, images) returning Assemblyline-compatible file type strings. |
| **`gantry-store`** | `crates/gantry-store` | Embedded persistence & search layer: SQLite (WAL mode via `rusqlite` + `r2d2`) for all metadata collections, Lucene-compatible query parser & faceted search with classification filtering, 4-level sharded content-addressed local filestore (`a/b/c/d/<sha256>`), and in-process runtime state. |
| **`gantry-services`** | `crates/gantry-services` | Native Rust service SDK (`GantryService` trait, section/heuristic/tag builders, execution context) and 21 built-in services spanning all 5 stages (`SafelistBadlist`, `Extract`, `Characterize`, `BinaryInspector`, `FrankenStrings`, `YaraScanner`, `ScriptDocAnalyzer`, `QrCodeReader`, `HiddenTextAnalyzer`, `ProactiveDlp`, `VulnSbom`, `ClamAV`, `IcapMultiAv`, `MetaDefenderCore`, `MicrosoftDefender`, `MetaDefender`, `VirusTotal`, `CapeSandbox`, `MicrosoftDefenderCloud`, `CdrSanitizer`). |
| **`gantry-core`** | `crates/gantry-core` | Tokio async orchestration runtime: Ingester (intake, dedup, `FileScore` caching), per-submission Actor Dispatcher (5-stage DAG scheduler, extraction recursion, depth/file limits, result caching, heuristic/safelist scoring), Strelka-inspired fast-path ingress (`scan_ingress`), `SinkManager` (CEF/Syslog, Sentinel DCR, Elastic ECS, Generic webhook), Alerter (IOC aggregation, verdict & alert merging), Workflow Engine (event-driven + retroactive evaluation), Expiry manager, Metrics/Heartbeat broadcaster, and External Worker task broker. |
| **`gantry-server`** | `crates/gantry-server` | Binary entrypoint (`gantry`): Axum 0.8 HTTP server hosting the Assemblyline v4 REST API (`/api/v4/*`), Enterprise CDR policy/catalogue/protect endpoints (`/api/v4/cdr/*`), OpenAPI 3.1 (`/api/v4/openapi.json`), opt-in RFC 3507 ICAP server (`--icap-bind`, conventionally `:1344`), fast-path ingress (`/api/v4/ingest/`), SIEM sinks API (`/api/v4/system/sinks/*`), native WebSockets (`/api/v4/ws/*`), External Service Worker API (`/api/v1/service/*`), built-in 24-tool Streamable HTTP MCP server (`/api/v4/mcp`), Argon2id auth/sessions/API key ACLs, CSRF/CORS/security headers, classification enforcement, Clap CLI, and embedded React SPA fallback. |
| **`frontend/`** | `frontend/` | Enterprise Light Executive (with Midnight Marine Dark toggle) React 19 + TypeScript (strict) + Tailwind CSS security console (`Clean File`, `CDR Policies`, `Dashboard`, `Submit`, `Submissions`, `SubmissionDetail` with live WebSocket FileTree + Hex/Strings viewer + clean-copy modal + all `BodyFormat` renderers, `Alerts` triage drawer, `Search`, `Services`, `Signatures`, `Heuristics`, `Badlist`, `Safelist`, `Workflows`, `Status` with web and mail gateways, antivirus engines + SIEM sinks, `Users`, `Account`). |

---

## 2. Crate Dependency Graph

The workspace forms a strict, acyclic dependency DAG. Foundation crates have zero web or database dependencies and can be tested or reused independently; `gantry-server` assembles all layers and embeds `frontend/dist` at compile time.

```mermaid
flowchart TD
    Frontend["frontend/dist (Vite + React SPA)"]

    Markings["gantry-markings"]
    Models["gantry-models"]
    Identify["gantry-identify"]
    Store["gantry-store"]
    Services["gantry-services"]
    Core["gantry-core"]
    Server["gantry-server (bin: gantry)"]

    Markings --> Models
    Models --> Identify
    Markings --> Store
    Models --> Store

    Models --> Services
    Markings --> Services
    Identify --> Services
    Store --> Services

    Markings --> Core
    Models --> Core
    Identify --> Core
    Store --> Core
    Services --> Core

    Markings --> Server
    Models --> Server
    Identify --> Server
    Store --> Server
    Services --> Server
    Core --> Server
    Frontend -. "rust-embed" .-> Server
```

---

## 3. Upstream-to-Gantry Parity Matrix

Gantry was engineered via line-by-line analysis of **all 9 CybercentreCanada Assemblyline repositories** (documented in `docs/research/01-base-and-rust.md` through `05-frontend-ui.md`). The matrix below maps every upstream repository and its subsystems to their exact Gantry counterparts.

| # | Upstream Repository | Upstream Stack & Role | Gantry Equivalent | Parity & Architectural Improvements |
|---:|---|---|---|---|
| 1 | **`assemblyline`** | Monorepo orchestration, submodules, `build-image`, `root-image`, `pipelines/`, `e2e/` | Root `Cargo.toml`, `Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml` | Replaces 10+ multi-container services, Helm/K8s manifests, Elasticsearch, and 3 Redis clusters with a single multi-stage Docker image and one-command `docker compose up`. |
| 2 | **`assemblyline-base`** | Python ODM (24 models), `classification.py`, `identify.py` (libmagic/YARA/msoffcrypto), `heuristics.py`, `attack_map.py`, `tagging.py`, `datastore/*` (ES), `filestore/*`, `cachestore/*`, `remote/datatypes/*` (Redis) | `gantry-markings`, `gantry-models`, `gantry-identify`, `gantry-store` | Full ODM model & tag taxonomy parity (reconciling AL 4.0 and AL 4.8 models including `Badlist`, `ApiKey`, `Ontology`); pure-Rust markings lattice; zero-FFI streaming identifier; embedded SQLite WAL + Lucene search + 4-level sharded `LocalFileStore`; in-process `tokio`/`DashMap` state replacing Redis. |
| 3 | **`assemblyline-core`** | Python multi-process daemons: `ingester`, `dispatching`, `alerter`, `workflow`, `expiry`, `metrics` (heartbeats/stats), `plumber`, `scaler`, `updater` | `gantry-core` | Consolidates all core daemons into supervised Tokio tasks inside one binary. Per-submission Tokio actors eliminate cross-submission lock contention; `FILTER → EXTRACT → CORE → SECONDARY → POST` stage barrier, cache keys, depth/file limits, alert merging, workflow precedence, and expiry sweeps are preserved verbatim. |
| 4 | **`assemblyline-ui`** | Flask + Gunicorn REST API v4 (25 blueprints, JSON envelope, auth/RBAC/XSRF/sessions/API keys, c12n filtering) + separate single-worker Flask-SocketIO server (`/alerts`, `/submissions`, `/live_submission`, `/status`) | `gantry-server` (Axum REST `/api/v4/*` + WebSockets `/api/v4/ws/*`) | Exact Assemblyline v4 JSON envelope (`api_response`, `api_error_message`, `api_server_version`, `api_status_code`), Argon2id password hashing, cookie + `X-User`/`X-Apikey` + Bearer auth, optional `--no-auth` lab mode, classification query & result-section sanitization, and multi-core native WebSockets backed by `tokio::sync::broadcast` hubs (fixing upstream's 1-Redis-conn-per-tab Socket.IO bottleneck). |
| 5 | **`assemblyline-ui-frontend`** | Create React App (React 17 + MUI v4 + Flow.js + Socket.IO + Chart.js/D3 + Monaco, ~39k LOC) | `frontend/` (Vite + React 19 + TypeScript + Tailwind CSS + `lucide-react`) | Complete console parity: Dashboard, Submit (File/URL/Hash + ServiceTree + Classification picker), Submissions list, Submission Detail (live WebSocket FileTree, File Inspector, all `BodyFormat` renderers, Hex & Strings viewers, Badlist/Safelist quick actions), Alerts triage drawer + batch actions, Global Lucene Search, Services/Signatures/Heuristics/Badlist/Safelist/Workflows/Status/Users/Account pages—at a fraction of the bundle size and zero MUI/CRA bloat. |
| 6 | **`assemblyline-v4-service`** | Python Service SDK (`ServiceBase`, `ServiceRequest`, `ResultSection`, `Heuristic`, `BODY_FORMAT`, `SandboxOntology`), `balbuzard`/`bbcrack`, PEStudio XML datasets, base64/PE extractors, `tag_reducer`, `section_reducer` | `gantry-services` (`GantryService` trait + 18 built-in Rust services) | Native zero-copy Rust SDK with zero import-time I/O and all 14 `BodyFormat` variants. Compiles 18 native services (analyzers, CDR sanitizer, `clamd` TCP client, and external intel/sandbox connectors) directly into `gantry`, running 50x–100x faster than Python/FIFO containers. |
| 7 | **`assemblyline-service-client`** | Container sidecar `TaskHandler` (`PUT /api/v1/service/register/`, `GET /api/v1/service/task/`, `GET/PUT /api/v1/service/file/{sha256}/`, `POST /api/v1/service/task/`) + FIFO IPC | `gantry-server` (`/api/v1/service/*`) + `gantry-core` external task broker | Full HTTP protocol parity so unmodified Assemblyline v4 Docker services (e.g., Ghidra, custom sandboxes) or custom Python/Go/Rust workers can register, poll tasks, download/upload blobs, and submit results alongside native Rust services. |
| 8 | **`assemblyline-mcp`** | Separate Python FastMCP HTTP container looping back over HTTP to `assemblyline-ui` via `assemblyline_client` | `gantry-server` (`/api/v4/mcp`) | Embedded directly inside `gantry-server` as a native JSON-RPC 2.0 Streamable HTTP endpoint (`initialize`, `tools/list`, `tools/call`) exposing 24 tools (including `protect_file`, `list_cdr_policies`, `get_cdr_catalogue`, `disarm_file`, and `list_sinks`). Executes in-process against `AppState` with identical auth, API key ACLs, and classification enforcement—zero extra container or HTTP hop. |
| 9 | **`assemblyline-rust`** | CybercentreCanada's partial Rust rewrite (v4.8): `assemblyline-markings`, `assemblyline-models`, `assemblyline-filestore`, `redis-objects`, `assemblyline-server` (Ingester, Dispatcher, Plumber, ServiceAPI only—still requires ES, Redis, `pyo3`, `libmagic`, `libyara`, `ort`) | Entire Gantry workspace (all 7 crates) | Adopts `assemblyline-rust`'s strongest patterns (per-submission Tokio actors, RAII guards, `task_id` nonces, TLP 2.0 markings, AL 4.8 models) while closing every unported gap (UI API, WebSockets, Alerter, Workflows, Expiry, Signatures, Heuristics, MCP, Frontend) and eliminating all C/Python FFI and external infrastructure dependencies. |

### Ecosystem Extensions Beyond Assemblyline (Research 06)

Detailed in [06-cdr-siem-ecosystem.md](research/06-cdr-siem-ecosystem.md), Gantry integrates five high-value SOC capabilities inspired by the broader open-source ecosystem while retaining its zero-daemon default posture:

| Capability | Inspiration | Gantry Implementation | Runtime Requirement |
|---|---|---|---|
| **Content Disarm & Reconstruction (CDR)** | **DocBleach** + **Dangerzone** | `gantry-services::cdr` (`CdrSanitizer`, `protect_bytes`) + `/api/v4/file/disarm/{sha256}/` + MCP `disarm_file` | **None** (pure Rust) |
| **Fast-Path Bulk/Email/Network Ingress** | **Target Strelka** | `gantry-core::ingress` (`GantryEngine::scan_ingress`, `StrelkaScanEvent`, `PersistMode`) + `POST /api/v4/ingest/` | **None** |
| **Local AV Daemon Client** | **ClamAV (`clamd`)** | `gantry-services::clamav` (`ClamAvService`, async TCP `zINSTREAM\0`) | Optional `clamd` (`GANTRY_CLAMD_ADDR`) |
| **Multi-AV & Sandbox Connectors** | **MetaDefender Cloud**, **VirusTotal**, **CAPEv2** | `gantry-services::external_intel` (`MetaDefender`, `VirusTotal`, `CapeSandbox`) with strict `TLP:RED` guardrail | Optional API keys / CAPEv2 URL |
| **SIEM / Sentinel / Elastic Output Sinks** | **ArcSight CEF / RFC 5424**, **Sentinel DCR**, **Elastic ECS 8.11** | `gantry-core::sinks` (`SinkManager` on `EventHub`) + `/api/v4/system/sinks/` + MCP `list_sinks` | Optional sink targets (env or Admin API) |

---

## 4. Analysis Pipeline Sequence

When a file, URL, or hash is submitted via the UI, REST API, or MCP server, it flows through Gantry's single-binary Tokio pipeline with deterministic caching, stage barriers, recursive extraction, and real-time WebSocket streaming:

```mermaid
sequenceDiagram
    autonumber
    actor User as Analyst / API / MCP
    participant Server as gantry-server (Axum)
    participant Ident as gantry-identify
    participant Store as gantry-store (SQLite + Filestore)
    participant Core as gantry-core (Ingester & Dispatcher Actor)
    participant Native as gantry-services (Native Tokio Workers)
    participant Ext as External Worker (/api/v1/service)
    participant Alert as Alerter & Workflow Engine

    User->>Server: POST /api/v4/submit/ (file | url | sha256 + SubmissionParams)
    Server->>Ident: identify(bytes) -> hashes, entropy, magic, file_type
    Server->>Store: put_blob(a/b/c/d/sha256) & save_or_freshen_file(FileInfo)
    Server->>Store: save_submission(state=Submitted)
    Server->>Core: submit(Submission)
    Server-->>User: 200 ApiEnvelope<Submission> (sid)
    User->>Server: WS /api/v4/ws/submission/{sid}

    Core->>Core: Spawn SubmissionActor(sid) & build 5-stage schedule
    Core-->>Server: Broadcast {type: "start", sid}
    Server-->>User: WS frame (start)

    loop Stages: FILTER -> EXTRACT -> CORE -> SECONDARY -> POST
        Note over Core: Services in stage N run concurrently; stage N+1 waits for the stage N barrier
        Core->>Store: Lookup result cache (sha256.svc.vVer.cConfKey)
        alt Cache Hit (and child blobs intact)
            Store-->>Core: Cached AnalysisResult
        else Cache Miss
            par Native Rust Services
                Core->>Native: execute(ServiceRequest) via spawn_blocking
                Native-->>Core: AnalysisResult (sections, heuristics, tags, extracted, drop_file)
            and External Workers (optional)
                Ext->>Server: GET /api/v1/service/task/
                Ext->>Server: GET /api/v1/service/file/{sha256}/
                Ext->>Server: PUT /api/v1/service/file/{child_sha256}/ (if extracted)
                Ext->>Server: POST /api/v1/service/task/ (result or error)
                Server->>Core: Deliver result/error
            end
            Core->>Core: Score heuristics, resolve ATT&CK, apply Tag/Sig Safelist
            Core->>Store: Persist AnalysisResult / AnalysisError
        end

        Core-->>Server: Broadcast {type: "result"|"error", sid, sha256, service, score, key}
        Server-->>User: WS frame (live update)

        opt drop_file == true && !ignore_filtering
            Core->>Core: Clear remaining stages (> N) for sha256
        end

        opt Extracted children && depth + 1 < max_depth && files < max_extracted
            Core->>Ident: Identify extracted child bytes
            Core->>Store: Store child blob & FileInfo
            Core-->>Server: Broadcast {type: "file_extracted", sid, sha256}
            Core->>Core: Enqueue child at depth + 1 into stage 0 (FILTER)
        end
    end

    Core->>Core: Compute FileTree, SubmissionSummary & max_score
    Core->>Store: Update Submission (state=Completed, max_score, file_count, results, errors)
    Core-->>Server: Broadcast {type: "completed", sid, submission}
    Server-->>User: WS frame (completed)

    opt params.generate_alert || max_score >= 500
        Core->>Alert: process_submission(sid)
        Alert->>Alert: Extract IOCs, ATT&CK, verdicts & evaluate Workflows
        Alert->>Store: Upsert Alert & apply Workflow labels/priority/status
        Alert-->>Server: Broadcast {type: "alert_created", payload}
    end

    Note over Core,Alert: EventHub live events (alert_created, alert_updated, submission_completed) fan out concurrently via SinkManager to CEF Syslog, Sentinel DCR, Elastic ECS, and Webhooks
```

For inline gateways, `POST /api/v4/ingest/` executes the same pipeline synchronously through `GantryEngine::scan_ingress`, returns a flat `StrelkaScanEvent` (with optional inline `cdr=true` sanitization), and prunes temporary submission/alert records according to `PersistMode` (`malicious_only`, `always`, or `never`).

---

## 5. Core Subsystems Deep Dive

### 5.1 File Identification (`gantry-identify`)

Replaces `libmagic`, `libyara` C bindings, ONNX Magika, and `pyo3` (`msoffcrypto`) with a deterministic, zero-FFI streaming pipeline:

1. **Single-Pass Digests & Statistics:** Computes `sha256`, `sha1`, `md5`, pure-Rust rolling-hash `ssdeep` (CTPH), overall Shannon entropy ($H \in [0.0, 8.0]$) plus partitioned block entropy arrays, byte size, and 64-byte printable ASCII + hex previews.
2. **Multi-Stage Type Classification:**
   - **Empty / Magic Signatures:** Fast binary header checks for PE (`MZ` + `PE\0\0` via `goblin` → `pe32`/`pe64`/`dll32`/`dll64`), ELF (`elf32`/`elf64`), Mach-O, PDF (`%PDF-`), OLE2 (`D0 CF 11 E0`), RTF, GZIP, TAR, 7-Zip, RAR, PNG/JPEG/GIF/BMP, PCAP, SQLite, and CaRT containers.
   - **Container Introspection:** Opens ZIP archives in-memory to distinguish `archive/zip` from OOXML (`document/office/word`, `excel`, `powerpoint`), `archive/apk` (`AndroidManifest.xml`), and `archive/jar` (`META-INF/MANIFEST.MF`).
   - **Text & Script Heuristics:** Detects shebangs, JSON/XML structural validity, HTML, PowerShell, Python, Shell, Batch, VBS, JavaScript, YARA rules, and C/C++ source code.

### 5.2 Stage-Ordered DAG Dispatcher (`gantry-core`)

Each active submission is isolated inside a dedicated Tokio actor (`SubmissionActor`) communicating via bounded/unbounded channels, eliminating lock contention between concurrent analyses:

- **Canonical Stage Order:**
  ```text
  FILTER (0) ──► EXTRACT (1) ──► CORE (2) ──► SECONDARY (3) ──► POST (4)
  ```
- **Service Selection:** Filters enabled services by submitter classification clearance, expands category selections (`selected \ excluded`), and matches `file_type` against each service's `accepts` and `!rejects` regular expressions.
- **Stage Barrier & File Dropping:** Services within a stage run in parallel; stage $N+1$ begins only after all services in stage $N$ reach a terminal state (`Completed` or `Failed`). If a `FILTER` service (such as `SafelistBadlist`) sets `drop_file = true` and `ignore_filtering` is false, all subsequent stages ($> N$) are pruned for that file.
- **Extraction Bounds & Cycle Protection:** Extracted children enter stage 0 at `depth + 1` subject to `max_extraction_depth` and `max_extracted`, with ancestor tracking preventing extraction cycles and fork-bomb fan-out.
- **Scoring & Verdict Scale:**
  - Heuristic score precedence: `definition.signature_score_map[sig]` $\succ$ `service_score_map[sig]` $\succ$ `definition.score`, capped at `max_score` and zeroized when all matched signatures/tags are safelisted.
  - Result score = $\sum \text{section.heuristic.score}$; File score = $\sum \text{result.score}$; Submission `max_score` = $\max(\text{FileScore})$.
  - **5-Tier Verdict Scale:**
    - `score < 0`: `safe` (green)
    - `0 <= score < 100`: `info` (slate/blue)
    - `100 <= score < 500`: `suspicious` (amber)
    - `500 <= score < 1000`: `malicious` (red)
    - `score >= 1000`: `highly_malicious` (crimson)

### 5.3 Built-in Native Rust Services (`gantry-services`)

Gantry ships with **21 built-in services** compiled directly into the binary spanning all 5 pipeline stages. External engine connectors (`ClamAV`, `IcapMultiAv`, `MetaDefenderCore`, `MicrosoftDefender`, `MetaDefender`, `VirusTotal`, `CapeSandbox`, `MicrosoftDefenderCloud`) require zero C FFI and cleanly return empty output when unconfigured. The table below covers 12 of them; `ProactiveDlp`, `VulnSbom`, `IcapMultiAv`, `MetaDefenderCore`, `MicrosoftDefender` and `MicrosoftDefenderCloud` are described in the [Detection & Scoring Reference](reference/DETECTION_REFERENCE.md#5-service-reference):

| Stage | Service | Category | Key Capabilities |
| :--- | :--- | :--- | :--- |
| `FILTER` | **`SafelistBadlist`** | Filtering | Zero-disk-I/O (`file_required=false`) MD5/SHA-1/SHA-256, fuzzy hash, and tag matching against Gantry's `safelist` and `badlist`. Drops known-safe files (`-1000`, `SB-2`) or flags known-malicious hashes (`+1000`, `SB-1`). |
| `EXTRACT` | **`Extract`** | Extraction | Unpacks ZIP (including common malware passwords like `infected`), TAR, GZIP, and embedded Base64 payloads with zip-bomb ratio (`EXT-2`) and `../` path-traversal protection; flags nested executables (`EXT-3`) and extracts children into stage 0. |
| `CORE` | **`Characterize`** | Static Analysis | Computes full & 24-bucket Shannon entropy (`GRAPH_DATA` colormap, `CHAR-1`), byte distributions, extension-vs-magic masquerading (`CHAR-2`), double-extension / Unicode RLO (`U+202E`) spoofing, and trailing EOF data. |
| `CORE` | **`BinaryInspector`** | Static Analysis | Parses PE32/PE64/DLL, ELF32/ELF64, and Mach-O via `goblin`: section table & RWX/high-entropy/packer detection (`BIN-1`), imphash, imports & suspicious API clusters (`BIN-2`/`BIN-3`/`BIN-4`), exports, and timestamps. |
| `CORE` | **`FrankenStrings`** | Static Analysis | Single-pass ASCII/UTF-16LE string carving, IOC extraction (public IPv4, domains, URLs, emails, registry keys, paths, wallets; `FS-1`, `FS-4`), PowerShell `-EncodedCommand` & Base64 decoding (`FS-2`), and single-byte XOR recovery (`FS-3`). |
| `CORE` | **`YaraScanner`** | Antivirus | Pure-Rust YARA engine scanning deployed signatures from Gantry's `signature` database (seeded with 12 default rules, hot reload + ruleset-hash cache invalidation), emitting matched rule metadata, ATT&CK mappings, and string offset tables (`YARA-1`). |
| `CORE` | **`ScriptDocAnalyzer`** | Static Analysis | Analyzes PDFs (`SCR-1`), obfuscated HTML/JS (`SCR-2`), PowerShell/Batch/Shell/Python scripts (`SCR-3`), and OLE/OOXML/RTF Office macros & DDE/external templates (`SCR-4`). |
| `CORE` | **`QrCodeReader`** | Static Analysis | Reads QR codes wherever a picture can be, and those drawn without one, and reports where they lead (`QR-1` to `QR-3`). |
| `CORE` | **`HiddenTextAnalyzer`** | Static Analysis | Finds text that nobody sees, and instructions for an AI (`HID-1` to `HID-4`). |
| `CORE` | **`ModelInspector`** | Static Analysis | Says what an AI model is, and finds those that run code when they are opened, or work against their users (`MDL-1` to `MDL-4`). |
| `CORE` | **`ClamAV`** | Antivirus | Pure-Rust async TCP client (`GANTRY_CLAMD_ADDR`) speaking `zINSTREAM\0` (64 KiB big-endian chunks + `0u32` terminator, plus `zPING\0`/`zVERSION\0`), emitting `CLAMAV-1` (`+1000`) and `av.virus_name` tags. |
| `SECONDARY` | **`MetaDefender`** | External | Queries OPSWAT MetaDefender Cloud v4 (`/v4/hash/{sha256}`, `GANTRY_METADEFENDER_API_KEY`) with `MD-1` (≥3 AVs, `+750`) / `MD-2` (1–2 AVs, `+300`) heuristics and strict `TLP:RED` outbound blocking. |
| `SECONDARY` | **`VirusTotal`** | External | Queries VirusTotal v3 (`/api/v3/files/{sha256}`, `GANTRY_VT_API_KEY`) for multi-AV consensus (`VT-1` `+750`, `VT-2` `+300`) and `attribution.family` threat classification with strict `TLP:RED` outbound blocking. |
| `SECONDARY` | **`CapeSandbox`** | Dynamic Analysis | Queries CAPEv2 REST API v2 (`GANTRY_CAPE_URL`, optional `GANTRY_CAPE_TOKEN` and `submit_on_miss`), mapping `malscore` (`CAPE-1` ≥6.0 `+800`, `CAPE-2` ≥3.0 `+350`), behavioral signatures + MITRE TTPs, `PROCESS_TREE`, and `CAPE.configs` with strict `TLP:RED` blocking. |
| `POST` | **`CdrSanitizer`** | Sanitization | DocBleach-inspired pure-Rust structural CDR for OOXML, PDF, HTML, SVG, images and ZIP archives under the built-in `default` CDR policy. Emits `CDR-1`/`CDR-2`/`CDR-3` heuristics, a `TABLE` report of disarmed elements, and attaches `sanitized_<filename>` as a supplementary artifact. |

### 5.4 Alerter & Workflow Engine (`gantry-core`)

- **Alerter:** Generates alerts for submissions with `generate_alert = true` (whatever their score) or `max_score >= GANTRY_ALERT_THRESHOLD` (default `500`), aggregating IOCs (`al.domain`, `al.ip`, `al.uri`, `al.yara`, `al.attrib`, `al.av`, `al.behavior`), ATT&CK IDs, and verdict votes (`malicious` / `non_malicious`).
- **Workflows:** Evaluates Lucene-like alert queries automatically on alert creation and on-demand via retroactive execution (`POST /api/v4/workflow/{id}/run/`), applying labels, priority, and status in strict non-clobbering precedence (`MALICIOUS` → `NON-MALICIOUS` → `ASSESS` → unlabeled) and updating `hit_count` / `last_seen`.

### 5.5 Content Disarm & Reconstruction (`gantry-services::cdr`)

Inspired by **DocBleach** and **Dangerzone**, Gantry provides both pipeline-integrated (`CdrSanitizer` in `ServiceStage::Post`) and on-demand (`GET /api/v4/file/disarm/{sha256}/info/`, `GET /api/v4/file/disarm/{sha256}/`, MCP `disarm_file`) sanitisation via `protect_bytes(bytes, file_type, filename, policy)` (run in the isolated `--cdr-worker` when `GANTRY_CDR_SANDBOX=true`, the default):

- **Name check:** After any engine runs, `protect_bytes` refuses the result unless that engine suits what the file name opens as (`cdr/file_name.rs`). Content and declared types are only hints, because the recipient's computer goes by the name.
- **OOXML (`ooxml-cdr`):** Rebuilds ZIP containers from scratch with zip-slip and zip-bomb guardrails (max 2,048 entries, 128 MiB uncompressed, 100x ratio cap), stripping VBA (`vbaProject.bin`, `vbaData.xml`), Excel 4.0 XLM macro/dialog sheets, ActiveX controls, embedded OLE objects, external `customXml`/data connections, `TargetMode="External"` relationships, Word DDE fields, and dangerous Excel formulas, while downgrading macro-enabled `[Content_Types].xml` entries and extensions (`.docm`→`.docx`, `.xlsm`→`.xlsx`, `.pptm`→`.pptx`).
- **PDF (`pdf-cdr`):** Strips leading polyglot bytes before `%PDF-`, normalizes `#XX` hex-escaped PDF names, removes active keys/actions (`/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/XFA`, `/EmbeddedFiles`, `/RichMedia`, etc.) in non-stream segments, and runs a multi-round verification sweep asserting zero surviving active tokens.
- **HTML & SVG (`html-svg-cdr`):** Multi-pass stripping (defeating nested-tag reconstruction bypasses) of `<script>`, `<iframe>`, `<object>`, `<embed>`, `<applet>`, `<foreignObject>`, XML DTD entity subsets (`<!DOCTYPE ... [ ... ]>`), inline `on*` DOM event handlers, and `javascript:`/`vbscript:` URIs.

### 5.6 Strelka-Inspired Fast-Path Ingress (`gantry-core::ingress`)

For high-throughput inline email gateways, ICAP proxies, and Zeek/Suricata network taps, `POST /api/v4/ingest/` invokes `GantryEngine::scan_ingress(bytes, IngressOptions, username)`:

- Executes a timeout-bounded synchronous scan (`timeout` default 30s) and returns a flat `StrelkaScanEvent` containing file hashes/entropy, `verdict`, `score`, `malicious`, `elapsed_ms`, `services_run`, `heuristics`, `signatures`, `attack_ids`, `tags`, and `extracted_count`.
- Controls database footprint via `PersistMode`: `malicious_only` (default — retains submission & alert only when `score >= alert_threshold`), `always`, or `never` (ephemeral scan; temporary submission/alert records are cleaned up immediately).
- Supports `cdr=true` to attach `cdr: CdrReport` and `sanitized_base64` in the same HTTP response so gateways receive verdict and disarmed payload in one round-trip.

### 5.7 SIEM, Microsoft Sentinel & Elastic Output Sinks (`gantry-core::sinks`)

`SinkManager` subscribes to `EventHub::subscribe_live()` in a background Tokio task and concurrently fans out `AlertCreated`, `AlertUpdated`, and `SubmissionCompleted` events (filtered by per-sink `enabled` and `min_score`) across these output backends (the API also accepts `splunk_hec` and `mde_indicators` sinks; see the [API Reference](reference/API_REFERENCE.md)):

- **`cef_syslog`:** Formats ArcSight CEF v0 inside RFC 5424 Syslog frames (proper header/extension escaping, severity mapping, Sentinel `CommonSecurityLog` fields) over UDP, TCP or TLS (`GANTRY_SYSLOG_ADDR` = `udp://`, `tcp://`, `tls://` or bare `host:port`; `tls://` requires `GANTRY_SYSLOG_CA_PEM` PEM text).
- **`sentinel_webhook`:** Posts JSON record arrays (`[record]`) to Microsoft Sentinel / Azure Monitor DCE/DCR HTTP endpoints with optional Bearer authentication (`GANTRY_SENTINEL_WEBHOOK_URL`, `GANTRY_SENTINEL_TOKEN`).
- **`elastic_ecs`:** Emits Elastic Common Schema **ECS 8.11.0** documents to local NDJSON files (`GANTRY_ELASTIC_NDJSON_PATH`) and/or Elasticsearch/OpenSearch `_bulk` HTTP endpoints (`GANTRY_ELASTIC_URL`, `GANTRY_ELASTIC_INDEX` (default `logs-gantry.triage-default`), `GANTRY_ELASTIC_API_KEY`).
- **`generic_webhook`:** Posts normalized `SinkEvent` JSON with optional `X-Gantry-Secret` or custom `Header: Value` auth (`GANTRY_WEBHOOK_URL`, `GANTRY_WEBHOOK_SECRET`) for SOAR, Slack, Teams, or Sentinel Logic Apps.

Events that could not be delivered are kept, also across a restart, and sent again every 30 seconds, less often (up to every 15 minutes) to a receiver that stays down. Each sink keeps its newest 5,000.

Sinks are auto-loaded from environment variables on startup and can be added, inspected, connectivity-tested, and deleted live via `/api/v4/system/sinks/` or the Status page. Sensitive credentials (`bearer_token`, `api_key`, `secret_header`) are always redacted (`[REDACTED]`) in API responses and logs.

---

## 6. Storage, Indexing & Runtime State

Gantry replaces Elasticsearch + 3 Redis instances + MinIO/S3 with a unified, zero-config embedded storage directory (`GANTRY_DATA_DIR`, default `./data` locally or `/data` in Docker):

```text
$GANTRY_DATA_DIR/
├── gantry.db            # SQLite database (WAL mode, synchronous=NORMAL, foreign_keys=ON)
├── gantry.db-wal        # Write-ahead log for concurrent readers + writers
├── gantry.db-shm        # Shared-memory index
└── filestore/           # Content-addressed 4-level hex-sharded blob store
    └── c/b/3/f/
        └── cb3f7b19...  # Immutable file blob keyed by lowercase SHA-256
```

### 6.1 SQLite Metadata & Document Store (`gantry-store`)
- **Hybrid Relational + JSON Schema:** Every collection (`submissions`, `files`, `results`, `errors`, `alerts`, `workflows`, `services`, `signatures`, `heuristics`, `badlist`, `safelist`, `users`, `sessions`, `ontologies`) stores its canonical JSON payload alongside indexed scalar columns (`id`, `sha256`, `sid`, `score`, `state`, `status`, `priority`, `classification`, `access_lvl`, `access_req`, `access_grp1`, `access_grp2`, `created_ts`, `expiry_ts`, `enabled`, `search_text`).
- **Concurrency & Durability:** Configured with `PRAGMA journal_mode = WAL`, `PRAGMA busy_timeout = 5000`, and an `r2d2` connection pool so concurrent API reads, WebSocket hydrations, and pipeline writes never block each other.
- **Deterministic Caching:** Result keys follow `{sha256}.{service_name}.v{service_version}.c{params_hash}` (bypassed when `ignore_cache = true` or `service.disable_cache = true`). Before serving a cached result, Gantry verifies that the target file and any extracted/supplementary child blobs still exist in the filestore.
- **Expiry & Cleanup:** Background expiry sweeps remove records past `expiry_ts` and reclaim unreferenced blobs safely.

### 6.2 Search & Query Engine
- Supports Assemblyline-style Lucene queries across all indices (`submission`, `file`, `result`, `alert`, `signature`, `heuristic`, `badlist`, `safelist`, `workflow`, `error`, `all`):
  - Free-text matching (`ransomware`), field-scoped matching (`type:executable/*`, `labels:phishing`, `status:ASSESS`), numeric comparisons (`score:>=500`, `max_score:>100`), boolean operators (`AND`, `OR`, `NOT`), and quoted phrases.
  - Every query automatically injects the caller's classification access-control predicates and computes facet aggregations (`facets`) alongside paginated results (`items`, `total`, `offset`, `rows`).

### 6.3 Content-Addressed Filestore
- Mirrors Assemblyline's exact 4-level hex prefix sharding (`{s[0]}/{s[1]}/{s[2]}/{s[3]}/{sha256}`), yielding $16^4 = 65,536$ leaf directories to avoid filesystem inode contention.
- Validates all hashes as strict 64-char lowercase hex (preventing path traversal) and writes atomically via temp file + rename so concurrent readers never observe partial blobs.

### 6.4 In-Process Runtime State (Zero Redis)
- **Live Events:** `tokio::sync::broadcast` channels power `/api/v4/ws/submission/{sid}` (per-submission live updates) and `/api/v4/ws/events` (global submissions, alerts, and system heartbeats).
- **Active Tasks & External Worker Queues:** `DashMap` + async notification primitives manage in-flight `SubmissionActor` handles, external service work queues, and in-memory session/metrics caches.

---

## 7. Security, Authentication & Classification Model

### 7.1 Authentication & Access Control
Gantry supports four seamless authentication mechanisms, all resolving into a unified `AuthContext` extractor in `gantry-server`:

1. **Session Cookie (`gantry_session`):** Issued by `POST /api/v4/auth/login/` (`HttpOnly`, `SameSite=Lax`) for browser users; passwords are verified using **Argon2id** (`argon2` crate) and `User.password_hash` is annotated with `#[serde(skip_serializing)]` so hashes can never leak in API responses.
2. **API Key Headers (`X-User` + `X-Apikey`):** Assemblyline v4 compatible programmatic auth with scoped ACLs (`["R"]`, `["W"]`, `["R", "W"]`, `["R", "W", "E"]`). Keys are generated via `POST /api/v4/auth/apikey/`, shown once, and stored hashed.
3. **Bearer Token (`Authorization: Bearer <key>`):** Supported for REST and MCP clients.
4. **Local Lab Mode (`--no-auth` / `GANTRY_NO_AUTH=true`):** Auto-authenticates requests as the local `admin` user for frictionless single-analyst workstation labs.
5. **Bootstrap Admin:** On first boot with an empty database, Gantry creates the `admin` account using `GANTRY_ADMIN_PASSWORD`. There is no default: if it is unset on a loopback bind, a random password is written to `bootstrap-admin-password.txt` (mode `0600`) in the data directory; if it is unset, or set to `gantry-admin`, on a non-loopback bind, Gantry refuses to start (unless `--no-auth`). Changing the variable later has no effect.

### 7.2 Classification & Markings Lattice (`gantry-markings`)
Gantry implements Assemblyline's full four-component hierarchical security lattice:

- **Default TLP 2.0 Hierarchy:** `TLP:CLEAR` (0) < `TLP:GREEN` (10) < `TLP:AMBER` (20) < `TLP:AMBER+STRICT` (25) < `TLP:RED` (30), with full support for custom YAML `ClassificationDefinition` files defining `levels`, `required` tokens, `groups`, `subgroups`, `enforce`, and UI badge colors.
- **Lattice Operations:**
  - `normalize_classification(c, long_format)` — Canonicalizes aliases, enforces `require_lvl` / `require_group` / `limited_to_group` rules, and formats short or long strings.
  - `is_accessible(user_c, target_c)` — Evaluates:
    1. `user.level >= target.level`
    2. `target.required ⊆ user.required`
    3. If `target.groups` is non-empty: `target.groups ∩ user.groups ≠ ∅`
    4. If `target.subgroups` is non-empty: `target.subgroups ∩ user.subgroups ≠ ∅`
  - `min_classification(c1, c2)` / `max_classification(c1, c2)` — Computes greatest lower bound (e.g., shared `FileInfo` visibility across submissions) and least upper bound (e.g., aggregate `AnalysisResult` / `Submission` classification).
- **Defense-in-Depth Enforcement:**
  - **Search Queries:** Every index query filters rows using expanded `access_lvl`, `access_req`, `access_grp1`, and `access_grp2` columns.
  - **Point Lookups:** Direct fetches on submissions, files, results, alerts, signatures, heuristics, workflows, badlist, and safelist check `is_accessible` before returning `403 Forbidden`.
  - **Result Sanitization:** Inaccessible `ResultSection`s and extracted/supplementary files are stripped from responses, and a redaction notice section is prepended when content has been filtered.

### 7.3 Hardening & Privacy Guardrails
See [**docs/THREAT_MODEL.md**](THREAT_MODEL.md) for the complete STRIDE threat model and remediation register. Key built-in controls include:
- **Memory-Safe Parsing & Bounded Rebuilders:** Binary, archive, script, PDF (`lopdf`), OOXML (`quick-xml`), 5-format image pixel re-encoding (`image`), HTML/SVG, YARA, and `clamd` protocol handling execute in safe Rust with decompression-ratio, object-count, recursion-depth, and timeout caps.
- **TLP Outbound Guardrail:** External lookup/detonation connectors (`MetaDefender`, `VirusTotal`, `CapeSandbox`) and SIEM sinks evaluate markings via `ClassificationEngine` and block `TLP:AMBER+STRICT` / `TLP:RED` outbound transmission by default.
- **Auth, ACL & Edge Hardening:** Argon2id password verification (offloaded to blocking threads with rate limiting and timing equalization), enforced API key `R`/`W`/`E` ACLs, dedicated `WorkerAuth` (`GANTRY_SERVICE_API_KEY` or an admin API key with `E`/`C`) on `/api/v1/service/*`, same-origin-by-default CORS + CSRF/WS `Origin` verification, POST-only logout, global CSP/security headers, and sandboxed `attachment` downloads (blocking inline `image/svg+xml` XSS).
- **Safe URL Submission & Confinement:** URL submissions package indicators into static `.url` `[InternetShortcut]` artifacts without issuing server-side HTTP fetches; SIEM `ndjson_path` targets are strictly confined to `GANTRY_DATA_DIR`, HTTP redirects are disabled, and cloud-metadata addresses are blocked.

---

## 8. Extension Points

Gantry is designed to be extended at three cleanly separated boundaries without modifying core orchestration logic:

### 8.1 Native Rust Services (`crates/gantry-services`)
Implement the async `GantryService` trait to add high-throughput, in-process analyzers compiled directly into `gantry`:
- Declare a `ServiceSpec` manifest (`name`, `version`, `stage`, `category`, `accepts`/`rejects` regexes, `timeout`, `submission_params`, `heuristics`).
- Receive a `ServiceRequest` containing file metadata, zero-copy file bytes, submission parameters, and helper methods (`add_extracted`, `add_supplementary`, `drop_file`).
- Return structured `ResultSection`s using any of the 14 `BodyFormat` variants (`TEXT`, `KEY_VALUE`, `ORDERED_KEY_VALUE`, `TABLE`, `JSON`, `GRAPH_DATA`, `PROCESS_TREE`, `URL`, `MEMORY_DUMP`, `HEX`, `TIMELINE`, `MULTI`, `DIVIDER`, `IMAGE`), attached `SectionHeuristic`s, and typed tags.

### 8.2 External Service Workers (`/api/v1/service/*`)
Attach out-of-process workers (Python, Go, Rust, or existing Assemblyline v4 Docker service containers) over HTTP without recompiling Gantry:

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `PUT` | `/api/v1/service/register/` | Register external service manifest, stage, regex filters, and heuristics. |
| `GET` | `/api/v1/service/task/` | Long-poll for the next queued task matching the worker's service name. |
| `GET` | `/api/v1/service/file/{sha256}/` | Download the target file blob for analysis. |
| `PUT` | `/api/v1/service/file/{sha256}/` | Upload extracted child or supplementary artifacts discovered during analysis. |
| `POST` | `/api/v1/service/task/` | Submit the completed `AnalysisResult` or `AnalysisError` back to the owning `SubmissionActor`. |

External services participate identically in the 5-stage DAG, result caching, heuristic scoring, WebSocket streaming, and UI Services management page (`is_external: true`).

### 8.3 Built-in MCP Server (`/api/v4/mcp`)
Gantry embeds a **JSON-RPC 2.0 Streamable HTTP Model Context Protocol (MCP)** server directly at `POST /api/v4/mcp` (`initialize`, `tools/list`, `tools/call`):
- Authenticates via the same `X-User`/`X-Apikey` or `Authorization: Bearer` headers (or auto-authenticates in `--no-auth` local lab mode) and enforces full user classification clearance. API keys need `R` and `W` (or `E`/`C`).
- Exposes **24 tools** directly to AI coding/SOC agents (Claude, Gemini, Cursor, MCP Inspector):
  - Search & submissions: `search_submissions`, `search_alerts`, `get_submission`, `get_submission_summary`, `submit_content`
  - Files, hashes & Enterprise CDR: `get_file_info`, `read_file_text`, `hash_lookup`, `disarm_file`, `protect_file`, `list_cdr_policies`, `get_cdr_catalogue`
  - Triage, services, SIEM & lists: `triage_alert`, `list_services`, `list_sinks` *(Admin)*, `search_signatures`, `add_badlist` *(Admin)*, `add_safelist` *(Admin)*
  - Gatekeeper, DLP, SBOM & cross-domain: `list_gatekeeper_profiles`, `scan_dlp`, `assess_sbom`, `enrich_ioc`, `list_directional_policies`, `list_quarantine`

### 8.4 REST API v4, Fast-Path Ingress, SIEM Sinks & Live WebSockets
External integrations, email/ICAP gateways, SIEMs, CLIs, and custom dashboards can build against the Assemblyline v4 JSON envelope on `/api/v4/*` (including `/api/v4/ingest/`, `/api/v4/file/disarm/{sha256}/`, and `/api/v4/system/sinks/`), configure outbound SIEM sinks via env vars or API, and subscribe to real-time JSON event streams on `/api/v4/ws/submission/{sid}` and `/api/v4/ws/events`. See the [API Reference](reference/API_REFERENCE.md) for the complete endpoint and payload specification, and the [Configuration Reference](reference/CONFIGURATION.md) for every environment variable.
