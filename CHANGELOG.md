# Changelog

All notable changes to **Gantry** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Upgrade notes
- **Enabled connectors now run on their poll interval.** Previously they ran only when an administrator pressed the button. Disable any that should stay manual before upgrading.
- **Files are held or blocked when a configured antivirus engine is unavailable.** Email is deferred with `451`, and ICAP blocks. Files above `TLP:AMBER` or at `PROTECTED` and higher are held if ClamAV runs on another host, because Gantry does not send them there.
- **The email gateway now rebuilds attachments anywhere in a message.** Unsupported file types that used to pass because they were nested or unnamed are now quarantined, as they already were at the top level.
- **More email will be held for protective markings,** because markings in encoded text and subject lines are now seen. Uploaded `.eml` files are also held if an attachment cannot be read.
- **Files containing a password-protected archive are always held** unless a policy password opens it, even where a Gatekeeper profile sets `encrypted_archive_action` to `allow`. Their contents cannot be scanned.
- **Diode ingest now enforces the receiving side's transfer policy,** including its DLP, CDR, and approval rules. Bundles that were accepted before may be held.
- **A transfer is held if the DLP check could not finish,** for example on a very large document.
- **More PDFs, RTF files, and email will be held for markings and sensitive data,** because text that was missed before is now read (see Fixed). A PDF is also held if its fonts do not say which letters they draw.
- **Files over 32 MB of plain text, and PDFs with over 4 MB of text, are held for a marking check.** Previously only the first 4 MB was checked, without saying so.
- **ICAP traffic is malware-scanned by default.** Set `sys.icap_malware_scan: false` on a CDR policy to opt out.

### Fixed
- The email gateway and diode ingest never ran a malware scan; both passed files on with a threat score of 0. ICAP only rebuilt files.
- An unreachable ClamAV or Defender was recorded, and cached, as a clean result.
- Archive contents beyond the depth or file-count limits were skipped without any sign that they had not been scanned.
- Email body parts that were unnamed, nested, or the whole message were never inspected for malware.
- The email gateway forwarded attachments without rebuilding them when they were nested, unnamed, named only with `filename*=`, quoted-printable, inside a forwarded message, or the whole message. It also rewrote message text as UTF-8, corrupting other character sets, and kept the old file name when rebuilding changed the format.
- Protective markings, caveats, and dirty words were missed in email text sent as base64, quoted-printable, or UTF-16, in encoded `Subject` lines, and in the attachments and forwarded messages of uploaded `.eml` files. Email held for a caveat or dirty word is now recorded with that reason instead of as a marking mismatch.
- Protective markings in file names were missed when words were joined by underscores (`SECRET_briefing.pdf`) and in the names of files and folders inside archives. `OFFICIAL Sensitive`, written without a colon, was treated as `OFFICIAL`.
- Malware attached to an uploaded email file, or in UTF-16 text, was not seen by YARA or the hash lists. Contents of OpenDocument files were not unpacked for scanning.
- Archives that Gantry accepts but cannot open, such as 7z and RAR, and password-protected archives inside other files counted as fully scanned.
- DLP did not look inside archives within archives, documents within archives, or encoded email parts.
- **Protective markings, caveats, and dirty words were missed in PDFs saved by Chrome, LibreOffice, and other programs that store text as glyph numbers.** Watermarks and stamps in such PDFs were missed by DLP too.
- Protective markings and DLP matches were missed in RTF files, and in Word, Excel, and OpenDocument files where a heading, cell, or property ran into the text after it or a space was stored as an element.
- Protective markings were missed in email headers other than the subject and classification headers, and in the first lines of text files that start like an email.
- A CSV cell could keep a live formula after rebuilding if the spreadsheet splits columns on a different character, as Excel does with semicolons in some regions.
- Some CSV files with non-English text in the first few characters crashed the rebuild, so the file was refused.
- A CSV file containing a NUL byte skipped the check for web page code, so a script could remain in the rebuilt copy.
- Rebuilding a forwarded message added a blank line to the end.
- Protective markings, caveats, dirty words, and DLP matches in web pages and HTML email were missed when formatting, character codes, or invisible characters broke up the text, as in `PROT<b>ECTED</b>`.
- Web pages starting with `<!DOCTYPE html>` were blocked as an XXE attack by the `strict` CDR policy, and lost that line under `default`, which changed how they display.
- ICAP uploads:
  - Login forms, JSON, and plain-text requests were always blocked. Their text is now checked, including percent-encoded, escaped, and Base64 text, and files inside it.
  - Form fields that were long, contained `<`, or began with "BM" were mistaken for files and blocked.
  - Content outside the parts of a form, and the names of form fields, passed without being checked.
  - The audit log did not record the user name that Squid sends.
- The Squid configuration in the ICAP guide blocked most web pages. It has been corrected and tested with Squid 7.8.
- Diode ingest ignored DLP findings and did not report which cleaned file it stored. The response now includes `clean_sha256`.
- S3 connectors deleted the remote object even when saving it locally had failed, let same-named objects overwrite each other, and misread keys containing `&`.
- SFTP and SMB connectors could push files but not pull them, and the container image lacked the commands they need.
- Editing a remote connector in the console turned it into a local folder and erased its server settings.
- Submissions in progress when Gantry stopped were never finished.

### Changed
- Relicensed the repository from MIT to the **Apache License 2.0** (`LICENSE`, `NOTICE`, workspace `Cargo.toml` manifests, `frontend/package.json`, OpenAPI 3.1.0 specification, `Dockerfile` OCI labels, and documentation).

### Added
- `--icap-upload-policy` and `--icap-upload-classification`, which block files leaving through ICAP that are marked above the destination or contain caveats, dirty words, or sensitive data. Startup and the status page warn if ICAP is on without them. Services marked `outbound=true` are checked the same way.
- Fuzz tests for the file, email, and ICAP parsers in `fuzz/`, and tests using documents saved by real programs.
- An assurance matrix that sends each kind of prohibited content through every entry path, published in `docs/ASSURANCE_MATRIX.md` and checked on every test run.
- One release scan shared by every entry path, with per-engine evidence on quarantine items, audit entries, and ICAP responses.
- A connector scheduler with retry backoff, visible errors, and protection against partial and repeated files.
- Resumption of interrupted submissions at startup.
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
