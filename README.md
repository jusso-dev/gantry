<p align="center">
  <img src="docs/assets/gantry-banner.png" alt="Gantry — Automated File Triage, CDR Sanitization & Malware Analysis" width="100%" />
</p>

<p align="center">
  <img src="docs/assets/gantry-logo.png" alt="Gantry Logo" width="76" />
</p>

<h1 align="center">Gantry</h1>

<p align="center">
  <em>Open-source (Apache-2.0) automated file triage, CDR sanitization, and malware analysis pipeline — forged in Rust with an embedded React console.</em>
</p>

<p align="center">
  <a href="https://github.com/yumaitau/gantry/actions/workflows/ci.yml"><img src="https://github.com/yumaitau/gantry/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-Pure%20Rust-orange.svg" alt="Rust" /></a>
  <a href="frontend/package.json"><img src="https://img.shields.io/badge/React-19%20%2B%20TypeScript-61dafb.svg" alt="React 19" /></a>
  <a href="frontend/package.json"><img src="https://img.shields.io/badge/Tailwind%20CSS-v4-38bdf8.svg" alt="Tailwind CSS v4" /></a>
</p>

---

> **Gantry is free, open-source software** licensed under the [Apache License 2.0](LICENSE). Every feature in this repository can be used in production at no cost, with no licence keys, node limits or paid feature tiers. [Yuma IT](https://yumait.com.au) maintains the project and offers **optional** commercial support; see [Open source & licensing](docs/OPEN_SOURCE.md).

## Documentation & Guides

- **Public Knowledge Centre ([`gantry.yumait.au/docs`](https://gantry.yumait.au/docs)) & Built-in Offline Docs (`/docs`):** Searchable OPSWAT-style enterprise documentation hub (also embedded inside every Gantry deployment for offline/air-gapped use) covering architecture, quick start, Deep CDR, cross-domain governance, backup & DR, integrations, API reference, and troubleshooting.
- [**Open Source & Licensing**](docs/OPEN_SOURCE.md) — What the Apache-2.0 licence lets you do, what is free (everything), what optional Yuma IT support covers, and how to contribute.
- [**Complete Reference Manual**](docs/reference/README.md) — Exhaustive reference: every configuration option and environment variable, every API endpoint, every console page with all controls and step-by-step user flows, and how detection scores and verdicts are calculated.
- [**Backup, Restore & Disaster Recovery Guide**](docs/BACKUP_AND_DR.md) — Back up a running Gantry with one command, check the backup, and restore it; key escrow rules (`gantry.master.key`, `agency_signing_key.pem`), schedules, Docker Compose, and a restore checklist.
- [**Product Positioning & Buyer Assurance Guide**](docs/PRODUCT_POSITIONING.md) — Crystal-clear explanation of what Gantry solves natively vs. where it orchestrates third-party tools (MetaDefender, MDE, ClamAV, CAPEv2, SIEMs), deployment profiles, and verifiable malicious-file containment assurances.
- [**User & Analyst Guide**](docs/USER_GUIDE.md) — Step-by-step walkthrough for cleaning files, triaging alerts, running Gatekeeper/DLP/SBOM checks, reviewing quarantined transfers, and using external dropboxes.
- [**Administrator & Deployment Guide**](docs/ADMIN_GUIDE.md) — Production security checklist, Docker & binary deployment, RBAC/SoD, MFA/SSO, CDR policies, ICAP, SIEM sinks, backups, and troubleshooting.
- [**Enterprise & Government Readiness Audit**](docs/ENTERPRISE_READINESS_AUDIT.md) — What is missing and what is in place for government and enterprise use, checked against the code.

---

## Screenshots

### Overview Dashboard & Real-Time Telemetry
![Gantry Overview Dashboard](docs/assets/screenshots/01-dashboard.png)

### Clean File CDR Workbench (Inspect → Sanitise → Rebuild → Deliver)
![Gantry Clean File CDR Workbench](docs/assets/screenshots/03-cdr-disarm.png)

### Gatekeeper Profiles, Proactive DLP, SBOM & Threat Feeds
![Gantry Gatekeeper Workbench](docs/assets/screenshots/08-gatekeeper.png)

### Cross-Domain Transfers & Separation-of-Duties Quarantine Queue
![Gantry Cross-Domain Transfers](docs/assets/screenshots/09-transfers.png)

### Granular CDR Policy Management (`Allow` / `Sanitise` / `Disallow`)
![Gantry CDR Policy Management](docs/assets/screenshots/07-cdr-policies.png)

### Nested Submission Detail, Recursive File Tree & MITRE ATT&CK Mapping
![Gantry Submission Detail](docs/assets/screenshots/02-submission-detail.png)

### Alert Triage Queue & Slide-Over Investigation Drawer
![Gantry Alerts Triage](docs/assets/screenshots/04-alerts-triage.png)

### 21 Built-in Analysis Services, RFC 3507 ICAP (`:1344`), MDE, OpenAPI 3.1 & SIEM Sinks
<table>
  <tr>
    <td><img src="docs/assets/screenshots/05-services.png" alt="Analysis Services" /></td>
    <td><img src="docs/assets/screenshots/06-siem-status.png" alt="ICAP Server, OpenAPI 3.1 & SIEM Output Sinks" /></td>
  </tr>
  <tr>
    <td align="center"><sub>5-Stage DAG Analysis Services (FILTER → EXTRACT → CORE → SECONDARY → POST)</sub></td>
    <td align="center"><sub>Live RFC 3507 ICAP (:1344), OpenAPI 3.1, SIEM/Sentinel Sinks & Telemetry</sub></td>
  </tr>
</table>

<details>
<summary>Operator Sign-In Screen</summary>

![Gantry Operator Sign-In](docs/assets/screenshots/00-login.png)

</details>

---

## Why Gantry?

Traditional automated malware analysis platforms require a heavy cluster of Elasticsearch, multiple Redis instances, Python API workers, Socket.IO servers, C FFI libraries (`libmagic`, `libyara`), and dozens of container sidecars just to triage a suspicious file.

**Gantry** compiles the entire pipeline—multi-stage dispatcher, 20 pure-Rust analysis services (including Proactive DLP & SBOM/CVE assessment), spec-driven Content Disarm & Reconstruction (CDR), Unified Gatekeeper profiles, directional cross-domain transfer & quarantine/SoD workflows, RFC 3507 ICAP gateway, Strelka-inspired fast-path ingress, SIEM/Sentinel/Elastic output sinks, Assemblyline v4-compatible REST API with OpenAPI 3.1.0, pure-Rust TOTP MFA, OIDC SSO & stored LDAPS directory settings, external entity dropboxes, native WebSockets, external worker bridge, built-in 24-tool MCP server, and a clean warm-stone / matte-graphite React 19 security console—into a **single self-contained Rust binary** (`gantry`):

- **Zero External Daemons Required:** Runs out of the box with embedded SQLite (WAL mode) and a 4-level sharded content-addressed local filestore. No Elasticsearch, Redis, Python runtime, or C FFI (`libmagic`, `libyara`, `libclamav`) required.
- **Pure-Rust Speed & Memory Safety:** Binary parsing (`goblin`), archive unpacking, entropy analysis, string/IOC carving, YARA scanning, spec-driven CDR (`lopdf` PDF object-graph rebuild, `quick-xml` ECMA-376 OOXML allow-list rebuild, pixel-decoded JPEG/PNG/GIF/BMP/WebP re-encoding, HTML/SVG sanitisation, recursive ZIP reconstruction), RFC 3507 ICAP (`:1344`), and async `clamd` streaming execute natively in safe Rust inside Tokio.
- **Pluggable Ecosystem Connectors:** Enable built-in connectors for ClamAV (`clamd`), OPSWAT MetaDefender Cloud v4, VirusTotal v3, CAPEv2, and SIEM/Sentinel/Elastic sinks via environment variables—or attach out-of-process Python, Go, Rust, or Assemblyline v4 Docker workers over `/api/v1/service/`.
- **AI-Native SOC Workflows:** Includes a native Streamable HTTP **Model Context Protocol (MCP)** endpoint (`/api/v4/mcp`) exposing 24 tools so coding and SOC agents can search, submit, inspect, clean/protect files under named policies, run Proactive DLP & SBOM/CVE assessments, evaluate Gatekeeper profiles, query directional transfer policies and quarantine queues, query the permanent CDR ID catalogue, inspect SIEM sinks, and triage directly against Gantry with full authentication and TLP/PSPF classification enforcement.

Gantry is an independent Rust + React re-architecture inspired by [Assemblyline 4](https://github.com/CybercentreCanada/assemblyline) by the Canadian Centre for Cyber Security (`CybercentreCanada`), extended with ecosystem capabilities inspired by [DocBleach](https://github.com/docbleach/DocBleach), [Dangerzone](https://dangerzone.rocks/), [Strelka](https://github.com/target/strelka), [CAPEv2](https://github.com/kevoreilly/CAPEv2), [ClamAV](https://www.clamav.net/), and [MetaDefender Cloud](https://metadefender.opswat.com/), released under the Apache License 2.0.

---

## Key Capabilities

- **5-Stage DAG Analysis Pipeline:** Orchestrates submissions across `FILTER → EXTRACT → CORE → SECONDARY → POST` with concurrent per-stage execution, stage barriers, deterministic result caching, safelist short-circuiting, cycle-safe recursive extraction, and a 5-tier verdict scale (`safe`, `info`, `suspicious`, `malicious`, `highly_malicious`).
- **21 Built-in Pure-Rust Services:** Local static, extraction, YARA, DLP, SBOM/CVE, and filtering analyzers (`SafelistBadlist`, `Extract`, `Characterize`, `BinaryInspector`, `FrankenStrings`, `YaraScanner`, `ScriptDocAnalyzer`, `QrCodeReader`, `HiddenTextAnalyzer`, `ModelInspector`, `ProactiveDlp`, `VulnSbom`), pure-Rust `CdrSanitizer`, local on-prem AV engines (`ClamAV` TCP `zINSTREAM\0`, `IcapMultiAv` ICAP multi-AV consensus, `MetaDefenderCore` on-prem multi-AV, and `MicrosoftDefender` via `mdatp`/`MpCmdRun`), and `TLP:RED`/`PROTECTED+`-guarded external connectors (`MicrosoftDefenderCloud`, `MetaDefender`, `VirusTotal`, `CapeSandbox`) that gracefully no-op when unconfigured.
- **Enterprise Spec-Driven Content Disarm & Reconstruction (CDR):** Pure-Rust policy-driven rebuilders (`Allow` / `Sanitise` / `Disallow` across a versioned 43-switch v1 schema + per-file `sys` resource limits) covering:
  - **PDF (`lopdf`):** Reachable object-graph rewrite with fresh xref table, encrypted PDF rejection (result code `15`), JavaScript/action/AcroForm/XFA/embedded-file/hyperlink/metadata/signature controls, and structural fallback repair.
  - **OOXML (`quick-xml` + `zip`):** ECMA-376 allow-list package rebuild (`.docm`→`.docx`, `.xlsm`→`.xlsx`, `.pptm`→`.pptx`), recursive embedded OOXML CDR (depth up to 9), 14-element `core.xml`/`app.xml`/`custom.xml` metadata scrub, tracked-changes acceptance, hidden sheet/slide/text reveal, field-code flattening, and embedded image CDR.
  - **Images (`image`):** Pixel decode and clean re-encode for **JPEG, PNG, GIF, BMP, and WebP**, stripping EXIF/XMP/IPTC/ancillary chunks and trailing polyglot payloads with verified Pass-2 idempotency.
  - **Video, sound, and pictures of phones:** MP4, MOV, M4A, 3GP, MP3, WAV, HEIC, and AVIF files are written again with nothing but their pictures and sound, at the same quality. Places, names, subtitles, messages between the pictures, and hidden data do not get through. See [Video, sound, and pictures of phones](docs/RECORDINGS.md).
  - **HTML/SVG & Recursive Archives:** Active script/event-handler/XXE stripping and recursive ZIP reconstruction with Zip Slip path normalisation, `.txt` placeholders for disallowed members, and `manifest.json` generation.
  - **Permanent Numeric ID Catalogue & Dynamic Policy API:** Immutable item IDs (`1001..9006`) via `GET /api/v4/cdr/catalogue/`, synchronous `POST /api/v4/cdr/protect/` (`json` / `xml` / `binary`, plus per-request `policy_json` / `X-Gantry-Policy-Json` overrides and `X-Applied-Policy` / `X-Gantry-Result-Code` headers), built-in **RFC 3507 ICAP** (`RESPMOD`/`REQMOD` on `:1344`), and strict Pass-1/Pass-2 idempotency tests in CI.
- **OpenAPI 3.1.0 & Strelka-Inspired Fast-Path Ingress:** Public OpenAPI 3.1.0 specification at `GET /api/v4/openapi.json` plus synchronous `POST /api/v4/ingest/` returning flat `StrelkaScanEvent` JSON for email gateways, ICAP proxies, and Zeek/Suricata network taps—with configurable persistence (`persist=malicious_only|always|never`) and optional inline `cdr=true` sanitization in a single round-trip.
- **SIEM / Microsoft Sentinel / Elastic Output Sinks:** Event-driven `SinkManager` forwarding alerts and completions to **CEF v0 over RFC 5424 Syslog** (UDP/TCP/TLS, mapped to Sentinel `CommonSecurityLog`), **Microsoft Sentinel DCE/DCR webhooks**, **Elastic ECS 8.11** (NDJSON file and/or Elasticsearch/OpenSearch `_bulk`), and **Generic webhooks**—configurable via env vars or `/api/v4/system/sinks/` and the Status UI.
- **Pure-Rust YARA Engine + 12 Default Rules:** Zero-FFI YARA parser & evaluator that is compared with the original YARA 4.5: every string modifier, hex strings, regular expressions, loops, and arithmetic (no modules)—preloaded with 12 ready-to-run detection rules (EICAR, PowerShell cradles, reverse shells, PE injection, Office macros, webshells, Mimikatz/LSASS, ransomware notes, PDF JavaScript, encoded bash droppers, HTML smuggling, and AMSI/ETW bypasses).
- **Hierarchical TLP 2.0 & Australian PSPF/ISM Classification Engine:** Ships with `TLP:CLEAR` → `TLP:RED` (default) and a built-in `--classification-preset au-pspf-ism` (`OFFICIAL` → `OFFICIAL: Sensitive` → `PROTECTED` → `SECRET` → `TOP SECRET`, plus `CABINET`/`NATIONAL CABINET`/`LEGAL PRIVILEGE`/`PERSONAL PRIVACY` and `AUSTEO`/`AGAO`/`REL FVEY`), enforced across search, point lookups, redaction, external shares, directional transfer policies, and outbound egress blocks.
- **Look Back:** Remembers what went out through transfers, mail, the web gateway, and shares, with the hashes of everything in it. When a file becomes known as malicious later, reviewers learn who got it and whether they got the file or a cleaned copy. Paste an advisory to find out whether its files went out. See [Look back](docs/reference/console/look-back.md).
- **Text for an AI:** Gives assistants the text of a file that a person sees, through the MCP server or the API. White letters, hidden cells, and names under a black box are left out, sensitive data is blacked out, and orders to an AI are pointed out. See [Text for an AI](docs/AI_TEXT.md).
- **AI models:** Reads PyTorch, safetensors, GGUF, ONNX, Keras, and NumPy files without running them, finds those that run code when they are opened, and converts the weights to safetensors, which cannot hold code. `gantry --check-model` does that on disk for models of any size. See [AI models](docs/AI_MODELS.md).
- **Security labels:** Reads the labels of Microsoft Purview and STANAG 4774 (NATO and partners), treats them as the markings that your policy says they stand for, and keeps them in cleaned files. See [Security labels](docs/SECURITY_LABELS.md).
- **Files from USB drives:** Reads a drive in the browser, checks and cleans every file by the rules for transfers, copies the released ones to another drive, and signs a list of them. `gantry --check-drive` or `openssl` and `sha256sum` find out later whether anything was changed, without a server. See [Files from USB drives](docs/DRIVES.md).
- **Hunt:** Runs a YARA rule over the files that Gantry still has, and shows what it matched on, and whether the file went out. Find older files that a new rule catches, or see what a rule would catch before it is used on everything. See [Hunt](docs/reference/console/hunt.md).
- **Storage Scanning:** Goes through S3 buckets and Azure containers, finds malware and files whose protective marking is higher than the store may hold, writes the verdict on each file as a tag, and can move or delete what should not be there. Files stay in your storage. See [Scanning files where they are stored](docs/STORAGE_SCANNING.md).
- **Cross-Domain Transfers, Quarantine Approval (SoD), External Dropboxes & Enterprise Identity:** Directional policies (`one-way-low-to-high`, `bidirectional-controlled`, `external-exchange`), human-in-the-loop quarantine queue with strict Separation of Duties (`approver`/`auditor`/`submitter` RBAC), `Idempotency-Key` + API rate limiting + HMAC-SHA256 signed status callbacks, time-limited/one-time/passphrase-protected external entity dropboxes, confined watched-folder connectors, pure-Rust RFC 6238 TOTP MFA with single-use recovery codes, and single sign-on with OpenID Connect providers such as Entra ID, Okta, and Keycloak (`/transfers`).
- **Lucene-Style Search & Sharded Filestore:** Queries across `submission`, `file`, `result`, `alert`, `signature`, `heuristic`, `badlist`, `safelist`, `workflow`, `error`, and `all` over SQLite WAL with boolean operators, wildcards, ranges, and facets, backed by a 4-level hex-sharded blob store (`a/b/c/d/<sha256>`).
- **Live WebSocket Streaming:** Real-time per-submission analysis progress (`/api/v4/ws/submission/{sid}`) and global dashboard/alert event streams (`/api/v4/ws/events`) powered by in-process `tokio::sync::broadcast` hubs.
- **Alert Triage & Automated Workflows:** Automatic alert generation at or above the threshold (default score `>= 500`) or whenever the submission requests one (`generate_alert`), IOC & MITRE ATT&CK aggregation, verdict/status/priority/label/batch triage, and event-driven + retroactive workflow automation.
- **Built-in MCP Server (23 Tools):** Native JSON-RPC 2.0 endpoint (`POST /api/v4/mcp`) exposing search, content submission, submission summaries, file metadata, hash lookup, CDR file disarm & policy-driven `protect_file`, Proactive DLP & SBOM/CVE assessment, Gatekeeper profile evaluation, directional transfer policy & quarantine inspection, CDR policy & permanent catalogue inspection (`list_cdr_policies`, `get_cdr_catalogue`), SIEM sink inspection (`list_sinks`), alert triage, service/signature inspection, and badlist/safelist management.

---

## Quickstart

### Option 1: Build & Run with Cargo

Prerequisites: **Rust 1.86+** and **Node.js 22+**.

`gantry-server` embeds `frontend/dist` at compile time via `rust-embed`, so build the React bundle once before compiling the Rust binary:

```bash
# 1. Build the embedded React console
cd frontend && npm ci && npm run build && cd ..

# 2. Build and run the single binary
cargo build --release --bin gantry
./target/release/gantry --no-auth --data-dir ./data
```

Open **http://127.0.0.1:8080** in your browser.

For multi-user or networked deployments, omit `--no-auth` and set a strong bootstrap admin password:

```bash
GANTRY_ADMIN_PASSWORD="change-this-password" \
  ./target/release/gantry --bind 0.0.0.0:8080 --data-dir ./data
```

> **Note:** There is no default password. On first boot with an empty database, Gantry creates the `admin` user from `GANTRY_ADMIN_PASSWORD`. If it is unset and Gantry is bound to a loopback address (the default `127.0.0.1:8080`), Gantry generates a random password and writes it to `bootstrap-admin-password.txt` (mode `0600`) in the data directory; read it, sign in, and choose a new one. The file is then deleted. If it is unset on a non-loopback bind, Gantry refuses to start (unless `--no-auth`), and it also refuses the value `gantry-admin` on a non-loopback bind. The variable only seeds a new, empty datastore; changing it later has no effect. Authenticate via session cookie (`POST /api/v4/auth/login/`), `X-User` + `X-Apikey` headers, or `Authorization: Bearer <apikey>`.

### Option 2: Docker Compose

Released images are at `ghcr.io/yumaitau/gantry`, [signed so that you can check them](docs/RELEASES.md):

```bash
docker run -d --name gantry -p 127.0.0.1:8080:8080 -v gantry_data:/data \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  -e GANTRY_ADMIN_PASSWORD='a-long-random-password' ghcr.io/yumaitau/gantry:latest
```

Or build it from source, with the settings in `docker-compose.yml`:

```bash
# Authenticated mode (username: admin). A strong password is required: the shipped
# compose file binds 0.0.0.0 inside the container and refuses to start without
# GANTRY_ADMIN_PASSWORD ("gantry-admin" is also refused on a fresh volume).
GANTRY_ADMIN_PASSWORD='a-long-random-password' docker compose up --build

# Or passwordless local lab mode on a custom host port (the compose file still
# requires a non-default GANTRY_ADMIN_PASSWORD)
GANTRY_PORT=8080 GANTRY_NO_AUTH=true GANTRY_ADMIN_PASSWORD='any-non-default-value' docker compose up --build
```

The compose health check uses the binary's built-in probe (`/usr/local/bin/gantry --healthcheck`); see [Configuration Reference](docs/reference/CONFIGURATION.md).

See [docker-compose.yml](docker-compose.yml) for the commented `worker-example` template showing how to attach external containerized analyzers alongside Gantry.

### Option 3: Local Development (Vite HMR Proxy)

Run the Rust API server and the Vite dev server side by side for instant React/Tailwind hot reload:

```bash
# Terminal 1 — Rust backend on http://127.0.0.1:8080
GANTRY_NO_AUTH=true RUST_LOG=info,gantry=debug \
  cargo run -p gantry-server --bin gantry

# Terminal 2 — Vite dev server on http://localhost:5173 (proxies /api & WebSockets to :8080)
cd frontend && npm run dev
```

### CLI Flags & Environment Variables

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--bind` | `GANTRY_BIND` | `127.0.0.1:8080` (`0.0.0.0:8080` in Docker) | HTTP & WebSocket bind address |
| `--data-dir` | `GANTRY_DATA_DIR` | `./data` (`/data` in Docker) | Directory for `gantry.db` (SQLite WAL) and `filestore/` |
| `--admin-password` | `GANTRY_ADMIN_PASSWORD` | *(unset)* | Seeds the `admin` account on an empty datastore only. Unset on loopback: random password written to `<data-dir>/bootstrap-admin-password.txt`. Unset or `gantry-admin` on a non-loopback bind: start-up is refused |
| `--no-auth` | `GANTRY_NO_AUTH` | `false` | Local lab mode — auto-authenticates all requests as `admin` |
| `--static-dir` | `GANTRY_STATIC_DIR` | *(embedded)* | Optional filesystem directory overriding embedded `frontend/dist` |
| `--alert-threshold` | `GANTRY_ALERT_THRESHOLD` | `500` | Minimum submission score that automatically generates an alert |
| `--log-level` | `GANTRY_LOG_LEVEL` | `info` | Base tracing log level, used only when `RUST_LOG` is unset or invalid. The container image and compose file set `RUST_LOG`, so this has no effect there |
| `--log-format` | `GANTRY_LOG_FORMAT` | `pretty` | Log output format (`pretty` or `json` for structured SIEM/log ingestion) |
| `--icap-bind` | `GANTRY_ICAP_BIND` | *(disabled)* | Optional RFC 3507 ICAP CDR TCP bind address (e.g. `0.0.0.0:1344`) |
| `--icap-policy` | `GANTRY_ICAP_POLICY` | `default` | Default CDR policy applied to ICAP requests without `?policy=` |
| `--cdr-sandbox` | `GANTRY_CDR_SANDBOX` | `true` | Isolate CDR document parsing & reconstruction in an OS-rlimit child process (`gantry --cdr-worker`) |
| `--metrics-public` | `GANTRY_METRICS_PUBLIC` | `false` | Allow unauthenticated Prometheus `/metrics` scraping (default: admin-only) |
| `--cors-origins` | `GANTRY_CORS_ORIGINS` | *(same-origin)* | Optional comma-separated allowed CORS origins |
| `--service-api-key` | `GANTRY_SERVICE_API_KEY` | *(admin only)* | Dedicated shared secret for external `/api/v1/service/*` workers |
| `--cookie-secure` | `GANTRY_COOKIE_SECURE` | `false` | Force `Secure` cookie flag (also auto-enabled under `X-Forwarded-Proto: https`) |

### Optional External Engine, CDR & SIEM Environment Variables

All external engines, pixel CDR, and SIEM output sinks are **opt-in** and safely skipped with zero errors when unset. Outbound lookups (`MetaDefender`, `VirusTotal`, `CapeSandbox`) automatically enforce a strict **`TLP:RED` guardrail** and never transmit `TLP:RED` hashes or files externally.

| Environment Variable | Component | Description |
| :--- | :--- | :--- |
| `GANTRY_CLAMD_ADDR` | `ClamAV` | `clamd` TCP address (e.g. `127.0.0.1:3310` or `tcp://clamd:3310`); alias `CLAMD_ADDR` |
| `GANTRY_MDE_LOCAL_CMD` | `MicrosoftDefender` | On-prem MDE local AV CLI (`/usr/bin/mdatp` on Linux/macOS or `MpCmdRun.exe` on Windows); optional `GANTRY_MDE_LOCAL_FAIL_CLOSED=true` |
| `GANTRY_MDE_TENANT_ID` / `GANTRY_MDE_CLIENT_ID` / `GANTRY_MDE_CLIENT_SECRET` | `MicrosoftDefenderCloud` & `MDE Indicators` | Microsoft Entra ID OAuth2 credentials (`File.Read.All` for cloud reputation & fleet prevalence; `Ti.ReadWrite.All` + `GANTRY_MDE_INDICATOR_PUSH=true` for closed-loop SHA-256 blocking; defaults to `GANTRY_MDE_API_URL=https://au.api.security.microsoft.com`) |
| `GANTRY_METADEFENDER_API_KEY` | `MetaDefender` | OPSWAT MetaDefender Cloud v4 API key (optional `GANTRY_METADEFENDER_URL` override) |
| `GANTRY_VT_API_KEY` | `VirusTotal` | VirusTotal v3 API key (optional `GANTRY_VT_URL` override) |
| `GANTRY_CAPE_URL` | `CapeSandbox` | CAPEv2 REST API v2 base URL (optional `GANTRY_CAPE_TOKEN` auth token) |
| `GANTRY_SYSLOG_ADDR` | SIEM Sink | CEF v0 over RFC 5424 Syslog endpoint: `udp://host:514`, `tcp://host:514`, `tls://host:6514`, or bare `host:port` (UDP). `tls://` requires `GANTRY_SYSLOG_CA_PEM` (the CA certificate PEM **text**, not a path) |
| `GANTRY_SENTINEL_WEBHOOK_URL` | SIEM Sink | Microsoft Sentinel / Azure Monitor DCE/DCR HTTPS URL (optional `GANTRY_SENTINEL_TOKEN`) |
| `GANTRY_ELASTIC_URL` | SIEM Sink | Elasticsearch/OpenSearch base URL for ECS 8.11 `_bulk` (`GANTRY_ELASTIC_INDEX`, default `logs-gantry.triage-default`; `GANTRY_ELASTIC_API_KEY`) |
| `GANTRY_ELASTIC_NDJSON_PATH` | SIEM Sink | Local file path for Elastic ECS 8.11 NDJSON log output (usable alone or alongside `GANTRY_ELASTIC_URL`) |
| `GANTRY_WEBHOOK_URL` | SIEM Sink | Generic JSON webhook URL (optional `GANTRY_WEBHOOK_SECRET`, `GANTRY_SIEM_MIN_SCORE` default `0`) |

This is a selection. For every flag and environment variable, see the [Configuration Reference](docs/reference/CONFIGURATION.md).

---

## Architecture Overview

Gantry is organized as a **7-crate Cargo workspace** plus a **Vite 8 + React 19 + TypeScript + Tailwind CSS v4** frontend embedded directly into the `gantry` binary:

| Component | Path | Responsibility |
| :--- | :--- | :--- |
| **`gantry-markings`** | `crates/gantry-markings` | Pure-Rust hierarchical TLP 2.0, AU PSPF/ISM (`au-pspf-ism`), & custom YAML classification lattice (`normalize`, `is_accessible`, `min`/`max`). |
| **`gantry-models`** | `crates/gantry-models` | Canonical domain models (`Submission`, `FileInfo`, `AnalysisResult`, 14 `BodyFormat` variants, `Alert`, `Workflow`, `Signature`, `Heuristic`, `Badlist`/`Safelist`), `ApiEnvelope<T>`, 5-tier `Verdict`, and MITRE ATT&CK table. |
| **`gantry-identify`** | `crates/gantry-identify` | Zero-FFI single-pass file identification: MD5/SHA-1/SHA-256/SSDEEP hashing, Shannon & block entropy, and PE/ELF/Mach-O/ZIP/OOXML/OLE2/PDF/script classification. |
| **`gantry-store`** | `crates/gantry-store` | Embedded SQLite WAL datastore (`rusqlite` + `r2d2`), safe parameterized Lucene query compiler & faceted search, 4-level sharded `LocalFileStore`, and `EventHub` broadcast channels. |
| **`gantry-services`** | `crates/gantry-services` | Async `GantryService` trait SDK, result/section/tag builders, 21 built-in pure-Rust analysis/CDR/DLP/SBOM/connector services, and 12 default YARA rules. |
| **`gantry-core`** | `crates/gantry-core` | Tokio `GantryEngine`: ingester, per-submission 5-stage DAG dispatcher, Strelka fast-path ingress (`scan_ingress`), `SinkManager` (CEF/Sentinel/Elastic/Webhook), external worker task queue, alerter, workflow engine, and expiry/heartbeat housekeeping. |
| **`gantry-server`** | `crates/gantry-server` | `gantry` binary entrypoint: Axum 0.8 REST API v4 (`/api/v4/*`, including CDR `/cdr/protect`, `/cdr/policy`, `/cdr/catalogue`, Gatekeeper/DLP/SBOM/Feeds, Cross-Domain Transfers/Quarantine/Shares/TOTP, `/openapi.json`, `/ingest/`, and `/system/sinks/`), opt-in RFC 3507 ICAP server (`--icap-bind`, conventionally `:1344`), WebSockets (`/api/v4/ws/*`), external worker API (`/api/v1/service/*`), 24-tool MCP server (`/api/v4/mcp`), Argon2id auth/RBAC, and embedded SPA serving. |
| **`frontend/`** | `frontend/` | Clean warm-stone / matte-graphite React 19 workbench using self-hosted IBM Plex Sans & Mono typography, Clean File CDR workbench, Gatekeeper & Proactive DLP/SBOM/Feeds console, Cross-Domain Transfers & Quarantine SoD workbench, CDR Policy editor + searchable Item ID catalogue, live WebSocket file trees, Hex/Strings viewers, ICAP & SIEM telemetry, alert triage drawer, Playwright E2E tests (`npm run test:e2e`), and Lucene search. |

### Further Documentation

- [**User & Analyst Guide**](docs/USER_GUIDE.md) — Plain-English step-by-step operator guide covering Clean File, Submit, Alerts, Gatekeeper, Cross-Domain Transfers, External Dropboxes, and Search.
- [**Administrator & Deployment Guide**](docs/ADMIN_GUIDE.md) — Production security checklist, deployment, RBAC/SoD, MFA/SSO, policies, ICAP, SIEM sinks, backups, and troubleshooting.
- [**Enterprise & Government Readiness Audit**](docs/ENTERPRISE_READINESS_AUDIT.md) — What is missing and what is in place for government and enterprise use, checked against the code.
- [**Security Policy**](SECURITY.md) — Supported versions, private vulnerability reporting, PoC sample handling, and response timelines.
- [**Assurance Matrix**](docs/ASSURANCE_MATRIX.md) — Test results for each kind of prohibited content through each way into Gantry, including what is not checked.
- [**Living Threat Model**](THREAT_MODEL.md) — Concise assets, actors, trust boundaries, data flows, top 10 abuse cases, and STRIDE posture maintained on every major PR (and full remediation ledger in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)).
- [**Architecture Guide**](docs/ARCHITECTURE.md) — Crate dependency graph, upstream Assemblyline 4 parity & ecosystem matrices, pipeline sequence diagrams, storage layout, CDR/ingress/SIEM architecture, and extension points.
- [**Unified API & WebSocket Contract**](docs/api-contract.md) — Summary of the `/api/v4/*` REST (including Enterprise CDR, fast-path ingress, ICAP, and SIEM sinks), `/api/v4/ws/*` WebSocket, `/api/v1/service/*` worker, and 24-tool `/api/v4/mcp` specifications. The complete endpoint list is the [API Reference](docs/reference/API_REFERENCE.md).
- [**Contributing Guide**](CONTRIBUTING.md) — Local development workflow, writing native Rust or external Python/Docker services, commit conventions, and running CI checks.
- [**Code of Conduct**](CODE_OF_CONDUCT.md) | [**Support**](SUPPORT.md) | [**Changelog**](CHANGELOG.md)
- [**Upstream & Ecosystem Research Notes**](docs/research/) — Deep-dive specifications across [base & Rust](docs/research/01-base-and-rust.md), [core pipeline](docs/research/02-core-pipeline.md), [UI API & MCP](docs/research/03-ui-api-and-mcp.md), [service SDK](docs/research/04-service-sdk.md), [frontend UI](docs/research/05-frontend-ui.md), and [CDR, Strelka ingress, external connectors & SIEM sinks](docs/research/06-cdr-siem-ecosystem.md).

---

## Built-in Analysis Services

All 20 analyzers ship compiled into the `gantry` binary and are automatically registered on startup (external connectors gracefully return empty output when their environment variable / service param is unset):

Heuristic triggers, caps and how scores combine into a verdict are documented in the [Detection & Scoring Reference](docs/reference/DETECTION_REFERENCE.md).

| Stage | Service | Category | What It Inspects | Heuristics (Default Score) |
| :--- | :--- | :--- | :--- | :--- |
| `FILTER` | **`SafelistBadlist`** | Filtering | Checks file SHA-256, SHA-1, and MD5 hashes against the local badlist and safelist. Drops known-safe files from downstream stages unless `deep_scan` is enabled. | `SB-1` Known Badlisted File (`+1000`), `SB-2` Known Safelisted File (`-1000`) |
| `EXTRACT` | **`Extract`** | Extraction | Unpacks ZIP (including common malware ZipCrypto passwords like `infected`), GZIP, TAR, TAR.GZ, and embedded Base64 payloads with archive-bomb ratio caps and `../` path-traversal sanitization. | `EXT-1` Encrypted Archive (`+100`), `EXT-2` Archive Bomb (`+500`), `EXT-3` Executable Inside Archive (`+250`), `EXT-4` Malformed / Evasive Archive (`+500`) |
| `CORE` | **`Characterize`** | Static Analysis | Computes full & 24-bucket block Shannon entropy (`GRAPH_DATA` colormap), byte distribution anomalies, and filename extension vs. detected file-type masquerading. | `CHAR-1` High File Entropy (`+150`), `CHAR-2` Extension / Type Masquerading (`+300`) |
| `CORE` | **`BinaryInspector`** | Static Analysis | Parses PE32/PE64/DLL, ELF32/ELF64, and Mach-O headers via `goblin`, computing imphash, section entropy/RWX/packer flags, and suspicious import API clusters. | `BIN-1` Packed / RWX Section (`+300`), `BIN-2` Process Injection APIs (`+500`), `BIN-3` Persistence / Evasion / Credential APIs (`+250`), `BIN-4` Network / C2 APIs (`+150`) |
| `CORE` | **`FrankenStrings`** | Static Analysis | Carves ASCII & UTF-16LE strings, decodes PowerShell `-EncodedCommand` & Base64 blobs, recovers single-byte XOR-encoded strings, and extracts public IPv4s, domains, URLs, emails, registry keys, paths, and wallets. | `FS-1` Embedded URLs / C2 Endpoints (`+150`), `FS-2` Obfuscated Base64 / PS Decoded (`+400`), `FS-3` XOR-Encoded Strings Recovered (`+500`), `FS-4` Registry Persistence / Credential Path (`+250`) |
| `CORE` | **`YaraScanner`** | Antivirus | Pure-Rust YARA engine scanning deployed signatures from Gantry's signature store (seeded with 12 built-in rules) with match offsets, dynamic ATT&CK mapping, and ruleset cache invalidation. | `YARA-1` YARA Signature Match (`+500` or rule `meta.score`) |
| `CORE` | **`ScriptDocAnalyzer`** | Static Analysis | Inspects PDFs (active content, JS, URIs), HTML/JavaScript (obfuscation, hidden iframes), PowerShell/Batch/Shell/Python scripts, and OLE/OOXML/RTF Office macros & external templates. | `SCR-1` Suspicious PDF Active Content (`+350`), `SCR-2` Obfuscated JS / HTML (`+350`), `SCR-3` Suspicious Shell / PS / Python Exec (`+450`), `SCR-4` Office Macro / DDE Indicators (`+500`) |
| `CORE` | **`QrCodeReader`** | Static Analysis | Reads QR codes in pictures, PDFs, Office documents, and emails, and those drawn with rectangles, text characters, or table cells, and reports where they lead. | `QR-1` Link (`+50`), `QR-2` Link that hides where it leads (`+250`), `QR-3` Email with a link in a QR code (`+200`) |
| `CORE` | **`HiddenTextAnalyzer`** | Static Analysis | Finds text that nobody sees (white, tiny, invisible, next to the page, or spelled with invisible characters) in PDFs, Office files, web pages, and emails, and instructions in it for an AI that reads the file. | `HID-1` Instructions for an AI (`+50`), `HID-2` Hidden instructions for an AI (`+500`), `HID-3` Message in invisible characters (`+300`) |
| `CORE` | **`ModelInspector`** | Static Analysis | Says what an AI model is, and whether it can run code when it is opened or works against its user. Reads PyTorch, safetensors, GGUF, ONNX, Keras, TensorFlow, and NumPy files without running them. | `MDL-1` Runs code (`+1000`), `MDL-2` Can run code (`+300`), `MDL-3` Manipulated template (`+500`), `MDL-4` Damaged (`+100`) |
| `CORE` | **`ProactiveDlp`** | DLP | Detects secrets, payment card and bank numbers, government IDs (for example AU TFN/Medicare, US SSN), PII, and custom regex rules, with checksum and context validation. Uses the `default` DLP policy unless the `policy_mode` parameter says otherwise. | `DLP-1` Secrets / Credentials (`+450`), `DLP-2` Regulated PII / Financial (`+300`), `DLP-3` Custom Policy Match (`+200`) |
| `CORE` | **`VulnSbom`** | SBOM / CVE | Builds a CycloneDX 1.5 SBOM from manifests (`Cargo.lock`, `package-lock.json`, `requirements.txt`, `go.mod`, `pom.xml`, `composer.lock`, and those of Yarn, pnpm, Poetry, uv, Bundler, NuGet, and Gradle), archives and PE version info, and matches components against the built-in offline advisory set, an optional OSV bundle (`GANTRY_OSV_BUNDLE_PATH`) or, opt-in, OSV.dev (`GANTRY_OSV_ONLINE=true`). | `VULN-1` Critical/High CVE (`+700`), `VULN-2` Medium/Low CVE (`+250`), `VULN-3` SBOM Extracted (`0`) |
| `CORE` | **`ClamAV`** | Antivirus | Pure-Rust async TCP client speaking `zINSTREAM\0` (64 KiB chunks) to `clamd` (`GANTRY_CLAMD_ADDR`, zero `libclamav` FFI). | `CLAMAV-1` ClamAV Malware Signature Match (`+1000`), `CLAMAV-2` Scanner Unavailable, fail-closed only (`+1000`) |
| `CORE` | **`IcapMultiAv`** | Antivirus | Sends the file to one or more RFC 3507 ICAP antivirus servers in parallel (`GANTRY_ICAP_AV_ENDPOINTS`) and applies a consensus quorum (`GANTRY_ICAP_AV_MIN_CONSENSUS`, default `1`). | `ICAPAV-1` Consensus Detection (`+1000`), `ICAPAV-2` Sub-Quorum Hit (`+500`), `ICAPAV-3` Fail-Closed Outage (`+1000`) |
| `CORE` | **`MetaDefenderCore`** | Antivirus | Submits the file to an on-premises OPSWAT MetaDefender Core (`GANTRY_METADEFENDER_CORE_URL`) and applies a consensus quorum. | `MDCORE-1` Consensus Detection (`+1000`), `MDCORE-2` Sub-Quorum Detection (`+350`), `MDCORE-3` Unavailable, fail-closed only (`+1000`) |
| `CORE` | **`MicrosoftDefender`** | Antivirus | Runs the local Microsoft Defender command-line scanner (`GANTRY_MDE_LOCAL_CMD`: `mdatp` or `MpCmdRun.exe`). | `MDE-1` Local Malware Detection (`+1000`), `MDE-2` Local Scan Error, fail-closed only (`+500`) |
| `SECONDARY` | **`MetaDefender`** | External | Queries OPSWAT MetaDefender Cloud v4 (`/v4/hash/{sha256}`) for multi-AV hash reputation (`GANTRY_METADEFENDER_API_KEY`). Enforces `TLP:RED` outbound block. | `MD-1` High Consensus ≥3 engines (`+750`), `MD-2` Low Consensus 1–2 engines (`+300`) |
| `SECONDARY` | **`VirusTotal`** | External | Queries VirusTotal v3 (`/api/v3/files/{sha256}`) for multi-engine detections and threat labels (`GANTRY_VT_API_KEY`). Enforces `TLP:RED` outbound block. | `VT-1` High Consensus ≥3 engines (`+750`), `VT-2` Low Consensus 1–2 engines (`+300`) |
| `SECONDARY` | **`CapeSandbox`** | Dynamic Analysis | Integrates with CAPEv2 REST API v2 (`GANTRY_CAPE_URL`, optional `submit_on_miss`), mapping `malscore`, behavioral signatures + MITRE TTPs, `PROCESS_TREE`, and `CAPE.configs`. Enforces `TLP:RED` outbound block. | `CAPE-1` High Malscore ≥6.0 (`+800`), `CAPE-2` Moderate Malscore ≥3.0 (`+350`) |
| `SECONDARY` | **`MicrosoftDefenderCloud`** | External | Hash lookup against the Microsoft Defender for Endpoint API plus tenant fleet prevalence (`GANTRY_MDE_TENANT_ID`, `GANTRY_MDE_CLIENT_ID`, `GANTRY_MDE_CLIENT_SECRET`). Enforces restricted-classification outbound block. | `MDE-CLOUD-1` Confirmed Malware (`+900`), `MDE-CLOUD-2` Suspicious / Unwanted (`+400`), `MDE-CLOUD-3` Observed in Tenant Fleet (`+150`) |
| `POST` | **`CdrSanitizer`** | Sanitization | Spec-driven pure-Rust CDR across PDF (`lopdf`), OOXML (`quick-xml` ECMA-376 allow-list, `.docm`→`.docx`), 5-format pixel-re-encoded images (JPEG/PNG/GIF/BMP/WebP), HTML/SVG, and recursive ZIP archives (`manifest.json`, `.txt` placeholders, Zip Slip normalisation), under the built-in `default` CDR policy. Emits a `sanitized_*` supplementary artifact. | `CDR-1` Macro / Active Content Disarmed (`+200`), `CDR-2` External Link / OLE / Embedded Disarmed (`+150`), `CDR-3` Script / JavaScript Disarmed (`+200`) |

---

## API & MCP Examples

All `/api/v4/*` endpoints return the Assemblyline v4 JSON envelope (`{ api_response, api_error_message, api_server_version, api_status_code }`). When authentication is enabled, pass `-H "X-User: admin" -H "X-Apikey: <key>"` (or `-H "Authorization: Bearer <key>"`); in `--no-auth` mode, auth headers can be omitted.

### Submit a File for Analysis

```bash
curl -sS -X POST http://127.0.0.1:8080/api/v4/submit/ \
  -H "X-User: admin" \
  -H "X-Apikey: $GANTRY_API_KEY" \
  -F "bin=@./sample.zip" \
  -F 'json={"description":"Suspicious email attachment","classification":"TLP:AMBER","generate_alert":true}'
```

Fetch the full submission results, file tree, and ATT&CK summary once completed:

```bash
curl -sS http://127.0.0.1:8080/api/v4/submission/full/<sid>/ \
  -H "X-User: admin" \
  -H "X-Apikey: $GANTRY_API_KEY"
```

### Strelka-Style Fast-Path Ingress & Inline CDR

Scan a file synchronously from an email gateway, ICAP proxy, or network tap, persisting to SQLite only when malicious and returning a flat `StrelkaScanEvent` plus an optional disarmed copy:

```bash
curl -sS -X POST "http://127.0.0.1:8080/api/v4/ingest/?source=postfix-milter&persist=malicious_only&cdr=true" \
  -H "X-User: admin" \
  -H "X-Apikey: $GANTRY_API_KEY" \
  -F "bin=@./invoice.docm"
```

### On-Demand CDR Disarm & Sanitized Download

Inspect what CDR would strip from any stored file, then download the reconstructed clean artifact:

```bash
# Preview disarmed elements (CdrReport JSON)
curl -sS http://127.0.0.1:8080/api/v4/file/disarm/<sha256>/info/ \
  -H "X-User: admin" \
  -H "X-Apikey: $GANTRY_API_KEY"

# Download sanitized binary (e.g. .docm downgraded to clean .docx)
curl -sS -OJ http://127.0.0.1:8080/api/v4/file/disarm/<sha256>/ \
  -H "X-User: admin" \
  -H "X-Apikey: $GANTRY_API_KEY"
```

### Search Submissions with Lucene Syntax

```bash
curl -sS -G http://127.0.0.1:8080/api/v4/search/submission/ \
  -H "X-User: admin" \
  -H "X-Apikey: $GANTRY_API_KEY" \
  --data-urlencode 'query=max_score:>=500 AND state:completed' \
  --data-urlencode 'rows=25'
```

### Query the Built-in MCP Server (`tools/list` & `tools/call`)

```bash
# List available MCP tools
curl -sS -X POST http://127.0.0.1:8080/api/v4/mcp \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $GANTRY_API_KEY" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/list",
    "params": {}
  }'

# Call a tool directly (e.g. search recent high-scoring alerts)
curl -sS -X POST http://127.0.0.1:8080/api/v4/mcp \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $GANTRY_API_KEY" \
  -d '{
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {
      "name": "search_alerts",
      "arguments": { "query": "al.score:>=500", "rows": 10 }
    }
  }'
```

---

## License & Acknowledgments

Gantry is free, open-source software licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for copyright and attribution notices, and [Open Source & Licensing](docs/OPEN_SOURCE.md) for a plain-English summary of what you may do and how optional commercial support relates to the open-source project.

- **Assemblyline 4:** Gantry's domain model, REST API v4 contract, TLP 2.0 classification lattice, and external worker protocol are inspired by [Assemblyline 4](https://github.com/CybercentreCanada/assemblyline) by the Canadian Centre for Cyber Security (`CybercentreCanada`), licensed under MIT.
- **Ecosystem Inspirations:** Structural CDR is inspired by [DocBleach](https://github.com/docbleach/DocBleach), and pixel-rendering CDR ideas by [Dangerzone](https://dangerzone.rocks/); synchronous flat-event fast-path ingress is inspired by Target's [Strelka](https://github.com/target/strelka); built-in connectors integrate with [CAPEv2](https://github.com/kevoreilly/CAPEv2), [ClamAV](https://www.clamav.net/), [OPSWAT MetaDefender Cloud](https://metadefender.opswat.com/), VirusTotal, Microsoft Sentinel, and Elastic ECS.
- **Core Stack:** Built with [Rust](https://www.rust-lang.org/), [Tokio](https://tokio.rs/), [Axum](https://github.com/tokio-rs/axum), [SQLite (`rusqlite`)](https://github.com/rusqlite/rusqlite), [`goblin`](https://github.com/m4b/goblin), [`rust-embed`](https://github.com/pyrossh/rust-embed), [React 19](https://react.dev/), [Vite](https://vite.dev/), and [Tailwind CSS](https://tailwindcss.com/).
