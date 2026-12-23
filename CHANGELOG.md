# Changelog

All notable changes to **Gantry** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Security
- **CDR now cleans a file as what its name opens as.** The content and declared type of a file used to choose the CDR engine, while the recipient's computer goes by the name. A file could be cleaned as the wrong format and released as "Clean" with working content. Tests: `file_name_match.rs`, `icap_file_names_e2e.rs`.
  - Every file, attachment and archive member is refused if the engine that cleaned it does not suit its name. Names are read as Windows reads them, so `a.bat.` and `a.bat::$DATA` count as `a.bat`.
  - Web pages that contain an `<svg>` element are cleaned as HTML, not as SVG.
  - ICAP checks every name in `Content-Disposition`, and refuses a body whose name and `Content-Type` need different cleaning or whose headers contradict each other. A body with no `Content-Type` that starts with markup is cleaned as a web page.
  - An attached message named after its subject, such as `Fwd: plan.xlsx`, is renamed to end in `.eml`.
  - Attachment names are judged without quotes inside them, so `a.b"at"` counts as `a.bat`.
  - An email with parts after its closing boundary, or with a boundary line that mail programs read differently, is refused. Those parts were delivered without being checked.
  - Fixed a crash in the SVG engine on a malformed processing instruction.
  - **Behaviour change:** web pages named `.doc` or `.xls`, web archives (`.mht`), and text formats with an unfamiliar extension are no longer released.
- **Adversarial review fixes (December 2026).** Each was reproduced against a running server where possible, and the main ones have regression tests (`review_regressions.rs`, `review_regressions_e2e.rs`).
  - **Scan pipeline:** a scan that failed, timed out or skipped content is now reported (`scan.failed_services`) and holds the file instead of counting as clean. Inline scans no longer skip archive members whose parent was cached. The Extract service unpacks 7z, bzip2, xz and zstd. Antivirus verdicts are never cached.
  - **Transfers:** a blocked file that arrived encrypted can no longer be approved and downloaded raw. Receipt bundles and diode packages apply the same release checks as downloads. Diode ingest scans the payload, keeps held payloads and does not use up a sequence number on a bad request.
  - **Connectors:** remote files are deleted only after a durable local write. Objects with equal names no longer overwrite each other. Failed pushes are reported as `delivery_failed` and retried. Files approved later are delivered. Each automatic release is recorded.
  - **SMTP gateway:** every MIME part is inspected at any depth. Bare line feeds, unparseable messages and mail with no configured upstream are refused. New `GANTRY_SMTP_ALLOWED_DOMAINS`.
  - **CDR:** closed bypasses in HTML, RTF, CSV, EML, MSG, ICS, Markdown, legacy Office and single-file Office XML, and fixed damage to accented CSVs, grayscale and CMYK scans in PDFs, non-ASCII TAR members, empty archive members, long JSON numbers and XML spacing. Multi-page TIFFs are refused rather than cut to one page.
  - **Threat-intel export:** `OFFICIAL: Sensitive` is exported to STIX and MISP as `TLP:AMBER`, and `OFFICIAL` as `TLP:GREEN`, not `TLP:CLEAR`. Caveats raise the marking to at least `TLP:AMBER+STRICT`, and an unrecognised classification is marked `TLP:RED`.
  - **Threat-intel import:** an item is stored at the strictest marking it carries, including MISP event tags, TLP 2.0 STIX definitions and PSPF names. One that cannot be read is stored as `TLP:RED` and counted in the sync result, not stored at the lowest level.
  - **Accounts and server:** the last active administrator cannot be removed, a deleted `admin` is not recreated while another administrator exists, and one silent TLS client no longer blocks new HTTPS connections.

### Changed
- ClamAV on a private network address now scans restricted files too. Public addresses are still refused them.
- `structured_schema_name` on transfer policies is rejected, because nothing ever enforced it.
- `docker-compose.yml` requires `GANTRY_ADMIN_PASSWORD`. Volumes made by images that ran as UID 10001 need `chown -R 65532:65532`.
- `--smtp-bind` requires `--smtp-upstream`, and `--tls-client-ca` requires a certificate and key.

### Changed
- Relicensed the repository from MIT to the **Apache License 2.0** (`LICENSE`, `NOTICE`, workspace `Cargo.toml` manifests, `frontend/package.json`, OpenAPI 3.1.0 specification, `Dockerfile` OCI labels, and documentation).

### Added
- **Pure-Rust MetaDefender-Core Independence Suite (Zero External Dependencies, Air-Gap & `TLP:RED` Safe):**
  - **Proactive DLP (`ProactiveDlpService`, `/api/v4/dlp/*`):** Pure-Rust PII & secrets detection with mathematical checksum validators (Luhn credit cards, ATO mod-11 AU TFN, AU Medicare, US SSN, ISO 7064 mod-97 IBAN, AWS/GitHub/GCP/Stripe/Slack/JWT/PEM keys, bounded custom regexes), strict secret-masking invariant, and inline redaction across text, CSV, HTML, and OOXML/ODF documents.
  - **Expanded Deep CDR Formats & Provenance Watermarking (`6001..=6013`):** Pure-Rust fail-closed, Pass-1/Pass-2 idempotent rebuilders for **RFC 5322 `.eml` emails** (recursive MIME & attachment CDR), **CSV formula/DDE neutralization**, **RTF active-group stripping**, **OpenDocument (`.odt`/`.ods`/`.odp`)** allow-list reconstruction, and deterministic **PDF/image provenance watermarking**.
  - **File-Based Vulnerability Assessment & CycloneDX 1.5 SBOM (`VulnSbomService`, `/api/v4/sbom/assess`):** Extracts components from PE `VS_VERSION_INFO` and lockfiles/manifests (`Cargo.lock`, `package-lock.json`, `package.json`, `requirements.txt`, `go.mod`, `pom.xml`, `META-INF/MANIFEST.MF`, `composer.lock`, inside archives/JARs/TARs), emits CycloneDX 1.5 JSON (`sbom.cdx.json`), and matches CVEs against a built-in offline advisory DB, optional `GANTRY_OSV_BUNDLE_PATH`, or TLP-guarded `GANTRY_OSV_ONLINE`.
  - **Unified Gatekeeper Profiles & Open Threat Feeds (`/api/v4/gatekeeper/*`, `/api/v4/feeds/import`, `/api/v4/ingest?profile=...`):** Chained 5-stage ingress profiles (`default`, `zero-trust`, `email-gateway`, `kiosk`) combining True-Type verification, Threat Score gate, Proactive DLP, Deep CDR + watermarking, and SBOM/CVE gates; offline importers for MalwareBazaar SHA-256, ThreatFox IOC JSON, multi-rule YARA bundles, and OSV bundles; SQLite TTL `intel_cache` + live MetaDefender Cloud v4 quota & cached IOC reputation (`/api/v4/intel/*`); and new **Gatekeeper & DLP** React workbench page (`/gatekeeper`).
- **Government Cross-Domain, Quarantine & Enterprise Identity Suite (5 Pillars):**
  - **Quarantine Queue, Human Approval & Separation of Duties (`/api/v4/transfer/quarantine/*`):** Dedicated quarantine lifecycle (`pending_review`, `approved_released`, `rejected`, `remediated`) with RBAC roles (`approver`, `auditor`, `submitter`, `admin`), strict Separation of Duties against both submitter and external-share/connector sponsor, directional-block admin override guard, fail-closed hold on oversized/skipped inline scans, and hardened attachment downloads.
  - **Directional Cross-Domain Policies & Australian PSPF/ISM Classification Preset (`--classification-preset au-pspf-ism` / `GANTRY_CLASSIFICATION_PRESET`):** Built-in `OFFICIAL`, `OFFICIAL: Sensitive`, `PROTECTED`, `SECRET`, and `TOP SECRET` lattice with required markings (`CABINET`, `NATIONAL CABINET`, `LEGAL PRIVILEGE`, `PERSONAL PRIVACY`) and dissemination groups (`AUSTEO`, `AGAO`, `REL FVEY`); built-in `one-way-low-to-high`, `bidirectional-controlled`, and `external-exchange` policies (`/api/v4/transfer/policy/*`).
  - **Production Transfer API Controls (`/api/v4/transfer/submit`):** `Idempotency-Key` deduplication with 24-hour SQLite persistence and `409 Conflict` payload-hash checks, per-credential/peer-IP API rate limiter (`GANTRY_API_RATE_LIMIT_RPM`, `X-RateLimit-*`, `429 Too Many Requests`, bounded overflow bucket), and SSRF-checked HMAC-SHA256 signed transfer status callbacks (`X-Gantry-Signature-256`).
  - **Enterprise Identity — Pure-Rust RFC 6238 TOTP MFA, OIDC/SSO PKCE & AD/LDAP Config (`/api/v4/auth/mfa/*`, `/api/v4/auth/sso/*`, `/api/v4/auth/oidc/*`, `/api/v4/auth/directory`):** Zero-dependency SHA-1/HMAC-SHA1/Base32/TOTP authenticator enrollment with atomic replay-step advancement, single-use SHA-256 recovery codes, session invalidation on MFA enable, OIDC Authorization Code + PKCE (`S256`) state tracking with housekeeping purge, TLS-only AD/LDAP configuration, and 2 new MCP tools (23 total).
  - **External Entity Dropboxes, Watched-Folder Connectors & Retention Expiry (`/api/v4/shares/*`, `/api/v4/public/share/*`, `/api/v4/transfer/connectors/*`):** Time-limited, usage-capped, passphrase-protected write-only/read-only/read-write external share links with atomic SQLite use-reservation and passphrase-lockout revocation; confined watched-folder connectors with symlink/traversal rejection; automated housekeeping expiry; and the **Cross-Domain Transfers, Shares & Identity** React workbench (`/transfers`).
- Open-source community & governance documentation: `SECURITY.md`, `CODE_OF_CONDUCT.md`, `NOTICE`, `SUPPORT.md`, `CHANGELOG.md`, expanded `CONTRIBUTING.md`, GitHub issue forms, pull request template, `CODEOWNERS`, Dependabot configuration, and `.editorconfig`.

### Security
- **Benchmark harness: pypdf CVE-2026-156183 (GHSA-rvrg-hgq3-7xhv) exposure reduced.** `scripts/benchmark-suite.py` now parses untrusted PDFs with pypdf only in a child process capped by memory (`GANTRY_BENCH_PYPDF_MEM_MB`, default 1024) and wall-clock time (`GANTRY_BENCH_PYPDF_TIMEOUT_S`, default 120); a killed or timed-out child degrades to raw-token grading (fail-closed). Python deps are pinned in `scripts/requirements-benchmark.txt` (`pypdf==7.4.2`, still affected; no fixed release yet). Follow-up: upgrade pypdf once a release containing py-pdf/pypdf@2550097 ships.
- **Cloudflare 10-Step Security Audit Remediation (358 Confirmed Findings & Primitives Fixed Across 86 Files):**
  - Enforced true document-to-document security lattice dominance (`ClassificationEngine::document_dominates`), per-row `is_accessible` checks + nested result/list source redaction, uniform `404 Not Found` anti-oracle responses on cross-clearance lookups, and atomic SQLite `Immediate` transactions across user, MFA, OIDC, alert, submission, workflow, and idempotency mutations.
  - Hardened auth & worker boundaries: required `current_password` for MFA enroll/disable, rotated sessions & revoked pre-MFA API keys on MFA activation, blocked browser session cookies on `/api/v1/service/*` worker routes (CSRF defense), bound worker blob access to active task leases, bounded Argon2/WebSocket/packing concurrency, and revalidated live user/session/clearance state over WebSockets.
  - Hardened CDR, ICAP & parsers: enabled `--cdr-sandbox` by default, removed lexical fallback on malformed PDFs, failed closed on unsupported/compressed/206 ICAP payloads, added single-EOCD & bounded ZIP64 pre-validation (`validate_zip_bytes`), added NUL-tolerant HTML/SVG polyglot detection, implemented true in-memory `dispatch_ephemeral` for `PersistMode::Never`, and pinned GitHub Actions to commit SHAs.
- **Linux `seccomp-bpf` Kernel Parser Sandbox (`crates/gantry-server/src/seccomp.rs` & `cdr_sandbox.rs`):**
  - Added strict `seccomp-bpf` syscall filtering (`PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`, zero-filesystem, zero-network, zero-exec/clone, W^X `PROT_EXEC` denial -> `SECCOMP_RET_KILL_PROCESS` / `SIGSYS`) on Linux `x86_64` and `aarch64`.
  - Extended worker isolation (`gantry --parser-worker`) to cover all 5 untrusted triage parsers (`Extract`, `BinaryInspector`, `ScriptDocAnalyzer`, `ProactiveDlp`, `VulnSbom`) alongside Deep CDR (`--cdr-worker`), disabled `rayon` thread-spawning in `lopdf`, added `--sandbox-selftest` (+ `open`/`socket`/`exec` probes), and surfaced live `sandbox_mode` in `/api/v4/system/status` and the System Status UI.
- **Real-World CDR Verification Gauntlet & EXIF Orientation Baking:** Added `scripts/cdr-gauntlet.py` (29-case live verification suite using independent LibreOffice, Poppler `pdfinfo`/`pdftoppm` visual diff, `openpyxl`, `Pillow`, `unzip`, ICAP, and `seccomp-bpf` triage verification with `--corpus-dir` support) and updated image CDR (`crates/gantry-services/src/cdr/image.rs`) to bake EXIF orientation upright into pixels before stripping EXIF metadata.
- **Product Positioning & Buyer Assurance Guide:** Added `docs/PRODUCT_POSITIONING.md` and embedded `/docs/positioning` page documenting what Gantry owns natively vs. where it integrates with third-party giants (OPSWAT MetaDefender Core, MDE, ClamAV, CAPEv2, OIDC IdPs, SIEMs) and verifiable malicious-file containment controls.
- Upgraded `rusqlite` (`0.43`), `lopdf` (`0.48`), `quick-xml` (`0.42`), and `zip` (`9.10`) to remediate 10 RustSec advisories.

---

## [0.1.0] - 2026-12-18

### Added
- **Single-Binary 7-Crate Rust Workspace + Embedded React 19 Console:** `gantry-markings`, `gantry-models`, `gantry-identify`, `gantry-store`, `gantry-services`, `gantry-core`, and `gantry-server`, with embedded Vite 6 + React 19 + TypeScript + Tailwind CSS v4 SPA via `rust-embed`.
- **5-Stage DAG Analysis Pipeline & 12 Built-in Services:** `SafelistBadlist`, `Extract`, `Characterize`, `BinaryInspector`, `FrankenStrings`, `YaraScanner` (pure-Rust YARA engine with 12 built-in rules), `ScriptDocAnalyzer`, `ClamAV` (pure-Rust async TCP `zINSTREAM`), `MetaDefender`, `VirusTotal`, `CapeSandbox`, and `CdrSanitizer`.
- **Enterprise Spec-Driven Pure-Rust CDR:** Policy-driven (`Allow` / `Sanitise` / `Disallow`) rebuilders for PDF (`lopdf`), OOXML (`quick-xml` + `zip`, `.docm`→`.docx` / `.xlsm`→`.xlsx` / `.pptm`→`.pptx`), Images (JPEG, PNG, GIF, BMP, WebP pixel re-encode), HTML/SVG, and Recursive ZIP archives with permanent numeric item ID catalogue (`1001..9006`), dynamic policy API (`/api/v4/cdr/protect/`, `/api/v4/cdr/policy/`), and RFC 3507 ICAP server (`:1344`).
- **Assemblyline v4-Compatible REST API, OpenAPI 3.1.0, WebSockets & MCP:** Full `/api/v4/*` REST API, `/api/v4/openapi.json`, Strelka-inspired synchronous fast-path ingress (`/api/v4/ingest/`), live WebSocket streams (`/api/v4/ws/*`), external worker protocol (`/api/v1/service/*`), and 17-tool built-in Model Context Protocol server (`/api/v4/mcp`).
- **SIEM Output Sinks & TLP 2.0 Classification:** CEF Syslog, Microsoft Sentinel DCE/DCR, Elastic ECS 8.11 (NDJSON / `_bulk`), and generic webhooks; full hierarchical TLP 2.0 lattice (`TLP:CLEAR` through `TLP:RED`) enforced across search, point lookups, WebSockets, workflows, and MCP.
- **Packaging & CI:** Multi-stage non-root `Dockerfile`, hardened `docker-compose.yml`, and GitHub Actions CI covering frontend build/audit, Rust `fmt`/`clippy`/`test`, `cargo-audit`, and live container smoke tests.

[Unreleased]: https://github.com/jusso-dev/gantry/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/jusso-dev/gantry/releases/tag/v0.1.0
