# Gantry Research 06 — Ecosystem Extensions: CDR, Strelka Ingress, ClamAV, Sandbox/Multiscan Lookups & SIEM Sinks

> **Scope:** Concrete, implementation-ready specification extending **Gantry** beyond standalone Assemblyline parity by integrating five high-value capabilities inspired by the broader open-source file-triage ecosystem:
> 1. **Content Disarm & Reconstruction (CDR)** — DocBleach-style structural sanitization (OOXML, PDF, HTML/SVG) + Dangerzone-style container-isolated pixel-rendering CDR.
> 2. **Bulk / Email / Network Ingress** — Target Strelka-inspired low-latency fast-path scanning, flat NDJSON event output, RFC 3507 ICAP, and Zeek/Suricata filestore ingestion.
> 3. **ClamAV (`clamd`)** — Pure-Rust async TCP/Unix socket `zINSTREAM\0` protocol client and `GantryService` (zero `libclamav` C dependencies).
> 4. **Detonation & Multiscan Lookups** — CAPEv2 REST API v2 dynamic detonation, OPSWAT MetaDefender Cloud v4 hash lookup, and VirusTotal v3 hash lookup with TLP privacy guardrails.
> 5. **SIEM / Microsoft Sentinel / Elastic Output Sinks** — CEF over RFC 5424 Syslog (UDP/TCP/TLS), Azure Monitor / Sentinel DCR Logs Ingestion HTTP API, and Elastic ECS v8.x NDJSON / Bulk sink.
>
> **Alignment:** Every trait, struct, stage, file type, and route below maps directly onto Gantry's existing workspace crates (`gantry-models`, `gantry-identify`, `gantry-markings`, `gantry-store`, `gantry-core`, `gantry-services`, `gantry-server`) while preserving Gantry's single-binary, zero-C-dependency default posture.

---

## Table of Contents

1. [Architectural Integration Overview](#1-architectural-integration-overview)
2. [Content Disarm & Reconstruction (CDR) — DocBleach & Dangerzone](#2-content-disarm--reconstruction-cdr--docbleach--dangerzone)
   - [2.1 Dual-Mode CDR Architecture & Escalation Policy](#21-dual-mode-cdr-architecture--escalation-policy)
   - [2.2 DocBleach-Style Structural CDR: OOXML Sanitization Rules & Threat Catalog](#22-docbleach-style-structural-cdr-ooxml-sanitization-rules--threat-catalog)
   - [2.3 DocBleach-Style Structural CDR: PDF Sanitization Rules & Threat Catalog](#23-docbleach-style-structural-cdr-pdf-sanitization-rules--threat-catalog)
   - [2.4 DocBleach-Style Structural CDR: HTML & SVG Sanitization Rules & Threat Catalog](#24-docbleach-style-structural-cdr-html--svg-sanitization-rules--threat-catalog)
   - [2.5 Dangerzone-Style Pixel-Rendering CDR (Isolated Container Protocol)](#25-dangerzone-style-pixel-rendering-cdr-isolated-container-protocol)
   - [2.6 Rust Module Design, Heuristics & API Surface (`CdrSanitizerService`)](#26-rust-module-design-heuristics--api-surface-cdrsanitizerservice)
3. [Bulk / Email / Network Ingress — Strelka Fast-Path Engine](#3-bulk--email--network-ingress--strelka-fast-path-engine)
   - [3.1 Synchronous & Streaming Fast-Path HTTP API](#31-synchronous--streaming-fast-path-http-api)
   - [3.2 Canonical Strelka-Compatible Flat JSON Event Schema](#32-canonical-strelka-compatible-flat-json-event-schema)
   - [3.3 RFC 3507 ICAP Server (`RESPMOD` / `REQMOD`)](#33-rfc-3507-icap-server-respmod--reqmod)
   - [3.4 Zeek / Suricata Filestore Watcher & Email `.eml` Ingress](#34-zeek--suricata-filestore-watcher--email-eml-ingress)
   - [3.5 Rust Module Design (`gantry-core::ingress` & `gantry-server::routes::scan`)](#35-rust-module-design-gantry-coreingress--gantry-serverroutesscan)
4. [ClamAV (`clamd`) Pure-Rust `zINSTREAM\0` Client & Service](#4-clamav-clamd-pure-rust-zinstream0-client--service)
   - [4.1 Wire Protocol Framing & Byte Layout](#41-wire-protocol-framing--byte-layout)
   - [4.2 Edge Cases, Limits & Cache Invalidation](#42-edge-cases-limits--cache-invalidation)
   - [4.3 Rust Module Design & Heuristics (`ClamAvService`)](#43-rust-module-design--heuristics-clamavservice)
5. [Detonation & Multiscan Threat Intelligence Lookups](#5-detonation--multiscan-threat-intelligence-lookups)
   - [5.1 TLP Privacy Guardrails, Secret Redaction & Rate-Limit Caching](#51-tlp-privacy-guardrails-secret-redaction--rate-limit-caching)
   - [5.2 CAPEv2 REST API v2 Detonation Service](#52-capev2-rest-api-v2-detonation-service)
   - [5.3 OPSWAT MetaDefender Cloud v4 Hash Lookup Service](#53-opswat-metadefender-cloud-v4-hash-lookup-service)
   - [5.4 VirusTotal v3 Hash Lookup Service](#54-virustotal-v3-hash-lookup-service)
6. [SIEM, Microsoft Sentinel & Elastic Output Sinks](#6-siem-microsoft-sentinel--elastic-output-sinks)
   - [6.1 Event-Driven Sink Pipeline (`EventHub` → `SinkManager`)](#61-event-driven-sink-pipeline-eventhub--sinkmanager)
   - [6.2 CEF over RFC 5424 Syslog (UDP / TCP / TLS)](#62-cef-over-rfc-5424-syslog-udp--tcp--tls)
   - [6.3 Azure Monitor / Microsoft Sentinel DCR Logs Ingestion Webhook](#63-azure-monitor--microsoft-sentinel-dcr-logs-ingestion-webhook)
   - [6.4 Elastic ECS v8.x NDJSON & Bulk Sink](#64-elastic-ecs-v8x-ndjson--bulk-sink)
7. [Workspace Wiring, Cargo Dependencies, Configuration & Verification Plan](#7-workspace-wiring-cargo-dependencies-configuration--verification-plan)

---

## 1. Architectural Integration Overview

Standalone Assemblyline excels at asynchronous recursive triage and SOC analyst review, but production deployments routinely need five surrounding capabilities that operators otherwise glue together with brittle Python scripts:

| Ecosystem Gap | Inspiration | Gantry Capability | Crate / Module | Default Enabled? | External Runtime Required? |
|---|---|---|---|---|---|
| Triage detects threats but does not produce a safe copy for end users | **DocBleach** + **Dangerzone** | `CdrSanitizerService` (structural + pixel CDR) & `POST /api/v4/cdr/sanitize` | `gantry-services::cdr` | Structural: **Yes**; Pixel: opt-in | Structural: **None** (pure Rust); Pixel: Docker/Podman (+ gVisor optional) |
| Async submission model is too heavy for inline email/proxy/Zeek pipelines | **Target Strelka** | Fast-path `POST /api/v4/scan`, NDJSON stream, ICAP server, Zeek/Suricata watcher | `gantry-core::ingress`, `gantry-server::routes::scan` | HTTP `/scan`: **Yes**; ICAP/Watcher: opt-in | **None** |
| Local signature AV without C/FFI build pain | **ClamAV `clamd`** | `ClamAvService` speaking pure-Rust `zINSTREAM\0` over TCP or Unix socket | `gantry-services::clamav` | Auto-enabled when `GANTRY_CLAMD_ADDR` set | External `clamd` daemon |
| Dynamic detonation & multi-AV hash reputation | **CAPEv2**, **MetaDefender v4**, **VirusTotal v3** | `CapeService`, `MetaDefenderService`, `VirusTotalService` (TLP-guarded) | `gantry-services::{cape, metadefender, virustotal}` | Auto-enabled when respective URL/key set | External HTTP APIs |
| Alerts remain trapped in Gantry instead of flowing to SOC SIEM | **CEF/Syslog**, **Sentinel DCR**, **Elastic ECS** | `SinkManager` subscribing to `EventHub` with CEF, Sentinel DCR, ECS sinks | `gantry-core::sinks` | Opt-in per configured sink | Target SIEM / file collector |

### Pipeline Placement Across Gantry's 5 `ServiceStage`s

```mermaid
flowchart LR
    subgraph Ingress["Ingress Layer"]
        UI["Web / REST /api/v4/submit"]
        Fast["Strelka Fast-Path /api/v4/scan"]
        ICAP["RFC 3507 ICAP :1344"]
        Watch["Zeek / Suricata Watcher"]
    end

    subgraph Pipeline["Gantry Dispatcher (ServiceStage Order)"]
        F["FILTER<br/>SafelistBadlist"]
        E["EXTRACT<br/>Extract (ZIP/TAR/GZ/EML)"]
        C["CORE<br/>Characterize, BinaryInspector,<br/>FrankenStrings, YaraScanner,<br/>ScriptDocAnalyzer, ClamAvService"]
        S["SECONDARY<br/>MetaDefenderService,<br/>VirusTotalService, CapeService"]
        P["POST<br/>CdrSanitizerService<br/>(DocBleach + Dangerzone)"]
    end

    subgraph Output["Outputs & EventHub"]
        Hub["gantry-store::EventHub<br/>(LiveEvent broadcast)"]
        CEF["CEF / RFC 5424 Syslog"]
        DCR["Sentinel DCR Webhook"]
        ECS["Elastic ECS NDJSON / Bulk"]
        Strelka["Strelka Flat JSON / ICAP Response"]
    end

    Ingress --> F --> E --> C --> S --> P
    P --> Hub
    P --> Strelka
    Hub --> CEF
    Hub --> DCR
    Hub --> ECS
```

### Prerequisite File-Type Addition in `gantry-identify`

Currently `gantry-identify/src/text.rs` classifies `<svg ...>` files as `code/xml`. Add an explicit SVG check immediately before the generic XML rule in `identify_text`:
- Match `(?is)<svg[\s>]` in the first 4 KiB OR extension `svg` when trimmed text starts with `<` → return `TypeMatch::new("image/svg", "image/svg+xml", "SVG Scalable Vector Graphics image")`.
- This allows `CdrSanitizerService` (and `ScriptDocAnalyzerService`) to target `image/svg` cleanly without touching benign data XML files.

---

## 2. Content Disarm & Reconstruction (CDR) — DocBleach & Dangerzone

### 2.1 Dual-Mode CDR Architecture & Escalation Policy

Gantry implements **two complementary CDR tiers** inside `crates/gantry-services/src/cdr/`:

| Mode | Inspiration | Fidelity | Latency | Zero-Day Protection | Dependencies |
|---|---|---|---|---|---|
| **`structural`** (Tier 1) | **DocBleach** | High (editable `.docx`/`.xlsx`/`.pptx`/`.pdf`/`.html`/`.svg` preserved) | 2–40 ms | Neutralizes active content (macros, scripts, OLE, actions, external links); does *not* eliminate parser bugs in remaining static objects | Pure Rust (`zip`, `quick-xml`, `lopdf`, `ammonia`) |
| **`pixel`** (Tier 2) | **Dangerzone** | Visual-only (flattened safe PDF; optional OCR text layer) | 1.5–8 s | **Maximum** — destroys all original file syntax, fonts, streams, and parser exploits via `doc → raw RGB pixels → fresh PDF` | Ephemeral OCI container (Docker/Podman, optional gVisor `runsc`) |
| **`auto`** (Default) | Hybrid | Uses `structural`, escalates to `pixel` on high-risk triggers | Adaptive | Best balance of usability and containment | Pure Rust + optional container |

**Auto-Escalation Triggers (`cdr_mode == "auto"`):**
Escalate from `structural` to `pixel` (when a pixel container runtime is configured) if **any** of the following holds:
1. Prior stage accumulated score `>= 500` (exposed via `ServiceRequest::temp_data["gantry.current_score"]` populated by `Dispatcher` before `ServiceStage::Post`).
2. File type is legacy binary OLE2 (`document/office/ole`, `document/office/word` with `application/msword`, `document/office/excel` with `application/vnd.ms-excel`, `document/office/powerpoint` with `application/vnd.ms-powerpoint`) or `document/office/rtf` — formats too structurally brittle for reliable in-place surgical stripping.
3. PDF contains `/JBIG2Decode`, `/Crypt`, malformed xref/trailer, or fails post-sanitization verification.
4. Structural sanitizer encounters an unparseable XML/PDF construct (`CdrError::MalformedContainer`).

**Output Artifact Semantics:**
- The disarmed file is emitted via `ResultBuilder::add_supplementary(...)` (`is_supplementary: true`, so the dispatcher does **not** recursively re-scan the sanitized copy as a malicious child) with `parent_relation: "SANITIZED"` (extending `ExtractedArtifact` with optional `parent_relation: Option<String>` defaulting to `"EXTRACTED"`).
- Filename convention: `<stem>.sanitized.<safe_ext>` (e.g., `invoice.docm` → `invoice.sanitized.docx`; pixel mode `report.docx` → `report.sanitized.pdf`).
- `temp_data_updates` records `"cdr.sanitized_sha256"`, `"cdr.mode"`, and `"cdr.disarmed_count"` so the HTTP `/api/v4/cdr/sanitize`, ICAP `RESPMOD`, and Strelka fast-path endpoints can immediately fetch the clean blob from `LocalFileStore`.

---

### 2.2 DocBleach-Style Structural CDR: OOXML Sanitization Rules & Threat Catalog

OOXML files (`document/office/word`, `document/office/excel`, `document/office/powerpoint`, `document/office/unknown` starting with `PK\x03\x04`) are Open Packaging Conventions (OPC, ECMA-376) ZIP containers. Following DocBleach's philosophy, Gantry performs **ZIP-level surgical reconstruction**: every archive entry is inspected, dangerous parts are dropped, XML/relationship parts are token-rewritten via `quick-xml`, and a brand-new ZIP archive is emitted (automatically eliminating prepended/appended polyglot payloads and ZIP header anomalies).

#### Zip Container Safety Guardrails (Pre-Parse)
Before reading any entry:
- Reject / fail-closed if entry count `> 2,048`, total uncompressed size `> 128 MiB`, or compression ratio (`uncompressed / compressed`) `> 100.0` (ZIP bomb defense).
- Normalize and reject any entry path containing `..`, leading `/`, leading `\`, or NUL bytes (ZIP-slip defense).
- Strip duplicate entry names (keep strictly rejected or fail-closed — attackers abuse duplicate `[Content_Types].xml` / `vbaProject.bin` entries to confuse scanners vs. Microsoft Word).

#### Complete OOXML Threat Catalog & Sanitization Rules

| ID | Threat Vector | ATT&CK | Heuristic Score | ZIP Entry Path / Glob to Strip | `.rels` Relationship `Type` Suffixes to Remove | `[Content_Types].xml` / XML Mutation Rule |
|---|---|---|---|---|---|---|
| `OOXML-VBA` | VBA Macros (`vbaProject.bin`, `vbaData.xml`) | `T1204.002`, `T1059.005` | 500 | `**/vbaProject.bin`, `**/vbaData.xml`, `**/vbaProjectSignature.bin` | `.../relationships/vbaProject`, `.../relationships/wordVbaData` | Remove `<Override>` for `vbaProject`/`vbaData`; rewrite macro-enabled main document ContentType (see table below); rename output ext `.docm`→`.docx`, `.xlsm`→`.xlsx`, `.pptm`→`.pptx`, `.dotm`→`.dotx`, `.xltm`→`.xltx`, `.ppsm`→`.ppsx`. |
| `OOXML-XLM` | Excel 4.0 XLM Macro Sheets & Dialog Sheets | `T1059.005` | 700 | `xl/macrosheets/**`, `xl/dialogsheets/**` | `.../excel/2006/relationships/xlMacrosheet`, `.../xlIntlMacrosheet`, `.../xlDialogsheet` | Remove corresponding `<sheet>` elements from `xl/workbook.xml` referencing dropped `r:id`s; remove `<definedName>` entries matching `(?i)^(Auto_Open|Auto_Close|Auto_Activate|_xlfn\.)`. |
| `OOXML-AX` | ActiveX Controls | `T1204.002` | 600 | `**/activeX/activeX*.xml`, `**/activeX/activeX*.bin`, `**/activeX/_rels/**` | `.../relationships/control` | Remove `<Override>` with `ContentType` containing `activeX`; strip `<w:control>`, `<w:object>`, `<mc:AlternateContent>` wrapping ActiveX, `<x:control>`, `<p:control>`. |
| `OOXML-OLE` | Embedded OLE2 Objects & Packages | `T1566.001`, `T1204.002` | 500 | `**/embeddings/**` (e.g., `oleObject*.bin`, `*.exe`, `*.js`, `*.vbs`, `*.lnk`, `*.pdf`) | `.../relationships/oleObject`, `.../relationships/package` | Remove `<o:OLEObject>`, `<p:oleObj>`, `<x:oleObject>`, and `<Override>` for `oleObject`/`package`. (Optional config `keep_office_embeddings = false`.) |
| `OOXML-EXTREL` | External Template Injection, Follina (`ms-msdt:`), Remote Frames, Tracking Pixels | `T1221`, `T1187` | 750 | — | Any `<Relationship TargetMode="External" ...>` where `Type` is `attachedTemplate`, `oleObject`, `externalLink`, `externalLinkPath`, `frame`, `subDocument`, `slideUpdateUrl`, `audio`, `video`, `image` (tracking pixel / SMB NTLM leak) | Remove the `<Relationship>` element from `*.rels`; for `word/settings.xml`, strip `<w:attachedTemplate .../>`. |
| `OOXML-LINK` | Weaponized Hyperlinks (`mhtml:`, `ms-msdt:`, `file:`, `smb:`, `search-ms:`, `javascript:`) | `T1204.001`, `T1187` | 500 | — | `<Relationship Type=".../hyperlink" TargetMode="External">` whose `Target` scheme is NOT in allowlist (`http`, `https`, `mailto`) or starts with `\\` (UNC path) | Strip the `<Relationship>` (or rewrite `Target` to `about:blank` if `preserve_link_structure = true` so XML `r:id` refs remain valid). |
| `OOXML-DDE` | Word DDE / Field Code Injection (`DDE`, `DDEAUTO`, `INCLUDEPICTURE`, `INCLUDETEXT`, `LINK`, `IMPORT`) | `T1559.002` | 800 | — | — | In `word/document.xml`, `word/header*.xml`, `word/footer*.xml`: inspect `<w:instrText>` and `<w:fldSimple w:instr="...">`. If normalized instruction matches `(?i)\b(DDEAUTO|DDE|INCLUDEPICTURE|INCLUDETEXT|LINK|IMPORT|MACROBUTTON)\b`, clear the instruction text and strip the field (`<w:fldChar>` sequence). |
| `OOXML-FORMULA` | Excel DDE / External Formula Injection (`=cmd|`, `=WEBSERVICE(`, `=CALL(`, `=REGISTER.ID(`) | `T1559.002` | 600 | — | — | In `xl/worksheets/sheet*.xml`: inspect `<f>` formula elements. If formula contains `|` (DDE pipe) or matches `(?i)\b(WEBSERVICE|CALL|REGISTER\.ID|EXEC|FOPEN|HALT|CMD|POWERSHELL|MSEXCEL|MSWORD)\b`, replace `<f>` with empty element and preserve cached static `<v>` value (if safe) or blank string. |
| `OOXML-CONN` | External Data Connections & PowerQuery / Web Queries | `T1105` | 400 | `xl/connections.xml`, `xl/queryTables/**`, `xl/externalLinks/**`, `customXml/**` (when containing `DataMashup` / PowerQuery) | `.../relationships/connections`, `.../relationships/queryTable`, `.../relationships/externalLink`, `.../relationships/customXml` | Remove matching `<Override>` entries from `[Content_Types].xml`. |
| `OOXML-META` | Metadata / PII Scrubbing (optional `strip_metadata = true`) | — | 0 | `docProps/custom.xml` | — | In `docProps/core.xml` & `docProps/app.xml`: blank `<dc:creator>`, `<cp:lastModifiedBy>`, `<Company>`, `<Manager>`, `<Template>`. |

#### Macro-Enabled Content-Type Rewrite Table (`[Content_Types].xml`)
If macro parts are stripped without updating `[Content_Types].xml`, Microsoft Office refuses to open the file as corrupt. Gantry MUST apply these exact substitutions:

| Macro-Enabled ContentType (Before) | Clean ContentType (After) |
|---|---|
| `application/vnd.ms-word.document.macroEnabled.main+xml` | `application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml` |
| `application/vnd.ms-word.template.macroEnabledTemplate.main+xml` | `application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml` |
| `application/vnd.ms-excel.sheet.macroEnabled.main+xml` | `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml` |
| `application/vnd.ms-excel.template.macroEnabled.main+xml` | `application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml` |
| `application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml` | `application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml` |
| `application/vnd.ms-powerpoint.template.macroEnabled.main+xml` | `application/vnd.openxmlformats-officedocument.presentationml.template.main+xml` |
| `application/vnd.ms-powerpoint.slideshow.macroEnabled.main+xml` | `application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml` |

---

### 2.3 DocBleach-Style Structural CDR: PDF Sanitization Rules & Threat Catalog

PDF (`document/pdf`) structural CDR uses **`lopdf`** (pure Rust, zero C dependencies) to parse the indirect object graph, recursively walk every dictionary and array, neutralize active/executable keys, prune unreferenced/orphaned objects, strip leading/trailing polyglot bytes, and re-serialize with a fresh cross-reference table (`doc.prune_objects(); doc.renumber_objects(); doc.save_to(&mut out)`).

#### Complete PDF Threat Catalog & Sanitization Rules

| ID | Threat Vector | ATT&CK | Heuristic Score | PDF Dictionary Keys / Object Targets | Sanitization Action |
|---|---|---|---|---|---|
| `PDF-JS` | Embedded JavaScript | `T1059.007` | 700 | `/JS`, `/JavaScript`, `/Names` → `/JavaScript`, Action dicts with `/S /JavaScript` | Remove `/JS` & `/JavaScript` keys from all dicts and Catalog `/Names` tree; remove entire Action dicts where `/S == /JavaScript`. |
| `PDF-AUTO` | Auto-Execution Actions | `T1204.002` | 600 | `/OpenAction` (Catalog), `/AA` (Catalog, Page, Annotation, AcroForm Field), `/Next` (chained actions) | Remove `/OpenAction`, `/AA`, and `/Next` keys from every dictionary in the document. |
| `PDF-LAUNCH` | OS Command / External Program Launch | `T1204.002`, `T1059` | 900 | Action dicts with `/S /Launch`, `/Win`, `/Unix`, `/Mac`, `/F` inside Launch action | Remove entire Action dictionary and referencing `/A` key on annotations/outlines. |
| `PDF-EXTACT` | Remote / Form / Multimedia Actions | `T1105`, `T1187` | 500 | Action dicts with `/S` in `{/GoToR, /GoToE, /SubmitForm, /ImportData, /ResetForm, /RichMediaExecute, /Sound, /Movie, /Rendition, /Trans, /Thread, /SetOCGState}` or `/S /Named` not in safe navigation allowlist (`NextPage`, `PrevPage`, `FirstPage`, `LastPage`) | Remove the Action dictionary and referencing `/A` key. |
| `PDF-URI` | Malicious URI / SMB / NTLM Leak Links | `T1187`, `T1204.001` | 400 | Action dicts with `/S /URI` whose `/URI` string uses non-`http://`/`https://`/`mailto:` scheme (e.g., `file://`, `\\host\share`, `javascript:`, `ms-msdt:`), or all `/URI` when `strip_all_uris = true` | Remove `/A` action from annotation dictionary (preserving visible annotation text/rect). |
| `PDF-EMBED` | Embedded Files & PDF Portfolios | `T1027.009`, `T1566.001` | 500 | `/EmbeddedFiles` (Catalog `/Names`), `/EmbeddedFile`, `/Filespec`, `/EF`, `/Collection` (Catalog), `FileAttachment` annotations (`/Subtype /FileAttachment`) | Strip `/EmbeddedFiles` from `/Names`, `/Collection` from Catalog, `/EF` from `/Filespec`, and remove `FileAttachment` annotations from page `/Annots` arrays. |
| `PDF-XFA` | Dynamic XFA XML Forms & AcroForm Actions | `T1204.002` | 600 | `/XFA` (inside `/AcroForm`), `/AcroForm` `/CO` (calculation order) & field `/AA`/`/A` | Remove `/XFA` and `/CO` keys; flatten or strip scriptable field actions. |
| `PDF-MEDIA` | Flash / RichMedia / 3D U3D/PRC Exploits | `T1203` | 600 | `/RichMedia`, `/RichMediaContent`, `/RichMediaSettings`, `/3D`, `/3DD`, `/U3D`, `/PRC`, annotations with `/Subtype` in `{/RichMedia, /3D, /Screen, /Movie, /Sound}` | Remove annotations and referenced multimedia streams. |
| `PDF-EXTSTRM` | External Stream References (`/F` on Stream dicts) | `T1187` | 700 | Any `Object::Stream` dictionary containing `/F`, `/FFilter`, or `/FDecodeParms` | Strip external stream reference keys and zero stream data (or escalate to pixel CDR). |
| `PDF-JBIG2` | JBIG2 Decoder Attack Surface (e.g., CVE-2021-30860) | `T1203` | 400 | Stream `/Filter` containing `/JBIG2Decode` | Flag threat; in `auto` mode escalate to **Pixel CDR**; in strict `structural` mode fail-closed or blank the JBIG2 image XObject with a placeholder notice. |
| `PDF-POLY` | Polyglot Header / Trailing Data & Incremental Updates | `T1027` | 300 | Bytes before `%PDF-` or after final `%%EOF`, multiple `startxref` generations | Fresh `lopdf::Document::save_to()` writes clean `%PDF-1.x` header + single consolidated xref table + single `%%EOF`, destroying hidden incremental revisions and appended archives. |

#### Post-Sanitization Verification Pass (Mandatory)
After re-serializing the sanitized PDF bytes, Gantry MUST re-parse the output with `lopdf::Document::load_mem(&out_bytes)` and assert zero occurrences of `/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/XFA`, `/EmbeddedFiles`, `/RichMedia`. If any forbidden key survives (e.g., via obfuscated hex name `#4A#53` decoded on second pass), the structural sanitizer MUST return `CdrError::VerificationFailed` (triggering escalation to Pixel CDR or fail-closed rejection).

> **Implementation note on PDF Name Hex Escaping (`#XX`):** Attackers obfuscate `/JavaScript` as `/#4Aava#53cript`. `lopdf` decodes `#XX` escapes when parsing `Object::Name`, so matching on decoded byte slices catches obfuscated names automatically — verify this explicitly in unit tests!

---

### 2.4 DocBleach-Style Structural CDR: HTML & SVG Sanitization Rules & Threat Catalog

HTML (`code/html`) and SVG (`image/svg`) are frequently weaponized for **HTML Smuggling** (`atob` + `Blob` + `URL.createObjectURL` delivering ISO/ZIP/LNK), credential phishing, XSS, and XXE.

Gantry uses a **strict allowlist** sanitizer:
- **HTML (`code/html`)**: Pure-Rust **`ammonia`** (built on Servo's `html5ever` spec-compliant HTML5 parser — immune to regex bypasses and mutation XSS) configured with a hardened security profile.
- **SVG (`image/svg`)**: Pure-Rust **`quick-xml`** streaming allowlist rewriter (re-emitting only safe vector geometry elements and attributes, rejecting DTDs).

#### HTML & SVG Threat Catalog & Sanitization Rules

| ID | Threat Vector | ATT&CK | Heuristic Score | Target Elements / Attributes / Patterns | Sanitization Action |
|---|---|---|---|---|---|
| `HTML-SCRIPT` | Inline & External Scripts / HTML Smuggling | `T1027.006`, `T1059.007` | 700 | `<script>`, `<noscript>` (optional), `<template>` containing scripts | Strip element **and entire inner text content**. Detect smuggling indicators (`atob`, `Blob`, `createObjectURL`, `msSaveOrOpenBlob`) prior to stripping for telemetry/scoring. |
| `HTML-EMBED` | Active Containers & Framing | `T1189` | 600 | `<iframe>`, `<frame>`, `<frameset>`, `<object>`, `<embed>`, `<applet>`, `<portal>`, `<base>` | Strip element and inner content completely. |
| `HTML-EVENT` | DOM Event Handlers | `T1059.007` | 600 | Any attribute matching `(?i)^on[a-z0-9_-]+$` (`onload`, `onerror`, `onclick`, `onfocus`, `onmouseover`, `onanimationstart`, `onpointerenter`, etc.) | Strip attribute via allowlist (no `on*` attribute is permitted on any tag). |
| `HTML-URI` | Executable / Local / Smuggling URI Schemes | `T1027.006`, `T1204.001` | 600 | `href`, `src`, `action`, `formaction`, `poster`, `data`, `srcset`, `xlink:href` with scheme not in `{http, https, mailto}` (blocks `javascript:`, `vbscript:`, `data:text/html`, `data:image/svg+xml`, `blob:`, `file:`, `ms-msdt:`, `mhtml:`) | Reject/strip attribute (`ammonia::Builder::url_schemes` set to `["http", "https", "mailto"]`; optional `data:image/png|jpeg|gif|webp` only if `allow_inline_raster_images = true`). |
| `HTML-META` | Meta Refresh Redirects & External Resource Links | `T1566.002` | 400 | `<meta http-equiv="refresh" ...>`, `<link rel="import|preload|prefetch|dns-prefetch">`, external `<img src="http...">` (tracking pixel when `strip_external_images = true`) | Strip `<meta http-equiv>`, `<link>`, and optionally rewrite external `<img>` `src`. |
| `HTML-FORM` | Credential Harvesting Forms (optional `strip_forms = true`) | `T1566` | 300 | `<form>`, `<input type="password">`, `formaction` | Strip `<form>` tag (or neutralize `action` attribute) when `strip_forms = true`. |
| `HTML-CSS` | Active CSS Expressions & External `@import` | `T1059.007` | 400 | `<style>` and `style="..."` containing `expression(`, `javascript:`, `behavior:`, `-moz-binding:`, `@import` | Strip `<style>` blocks and `style` attributes by default (or filter via strict CSS property allowlist). |
| `SVG-ACTIVE` | SVG Scripting, ForeignObject HTML Injection & SMIL Animation Hijacks | `T1027.006`, `T1059.007` | 750 | `<script>`, `<foreignObject>`, `<animate>`, `<animateTransform>`, `<animateMotion>`, `<set>`, `<handler>`, `<listener>`, `<a xlink:href="javascript:...">` | Strict SVG element allowlist: `{svg, g, defs, title, desc, path, rect, circle, ellipse, line, polyline, polygon, text, tspan, linearGradient, radialGradient, stop, clipPath, mask, pattern, symbol, use}`. Note: `<use>` `href`/`xlink:href` MUST start with `#` (local fragment only — rejects external SSRF/file refs!). |
| `SVG-XXE` | XML DTD / Entity Expansion (XXE / Billion Laughs) | `T1203` | 800 | `<!DOCTYPE ...>`, `<!ENTITY ...>` | Drop all `Event::DocType` tokens; never resolve external entities (`quick-xml` does not expand DTD entities by default). |

---

### 2.5 Dangerzone-Style Pixel-Rendering CDR (Isolated Container Protocol)

When `cdr_mode == "pixel"` (or auto-escalated), Gantry adopts **Dangerzone's trust-boundary split**:

```
┌────────────────────────────────────────────────────────────────────────────┐
│ UNTRUSTED PHASE (Ephemeral Hardened Container: gantry-cdr-render)          │
│                                                                            │
│  stdin (GCDR frame) ──► LibreOffice headless (if Office/RTF/HTML/Image)    │
│                     ──► Poppler / PDFium / MuPDF page-to-RGB24 @ 150 DPI   │
│                     ──► stdout (GPXL raw RGB24 frames ONLY)                │
│                                                                            │
│  Sandbox: --network=none --read-only --cap-drop=ALL --pids-limit=128       │
│           --memory=512m --cpus=1.0 --user=65534:65534 [--runtime=runsc]    │
│           --security-opt=no-new-privileges:true  (ZERO host bind mounts)   │
└────────────────────────────────────┬───────────────────────────────────────┘
                                     │ Raw RGB24 pixels ONLY (no fonts, no PDF objs)
                                     ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ TRUSTED PHASE (In-Process Pure Rust inside Gantry Host)                    │
│                                                                            │
│  1. Validate GPXL header, bounds-check width/height (<= 4096x4096) & pages │
│  2. Compress each RGB24 page (FlateDecode or JPEG DCTDecode)               │
│  3. Emit minimal, deterministic PDF 1.4 (Catalog -> Pages -> Page -> XObj) │
│  4. Zero JS, zero actions, zero fonts, zero metadata, zero embedded files  │
└────────────────────────────────────────────────────────────────────────────┘
```

#### Exact Binary Wire Protocol (Host ↔ Container `stdin`/`stdout`)

Using `stdin`/`stdout` binary framing eliminates **all** host filesystem bind mounts (zero risk of symlink traversal or host directory escape).

**Host → Container (`stdin`, `GCDR` v1 frame):**

| Offset | Size (bytes) | Type | Field | Constraints |
|---|---:|---|---|---|
| 0 | 5 | `[u8; 5]` | `magic` | Literal `b"GCDR\x01"` |
| 5 | 2 | `u16 BE` | `dpi` | Target render DPI (`72..=300`, default `150`) |
| 7 | 2 | `u16 BE` | `max_pages` | Page cap (`1..=200`, default `100`) |
| 9 | 2 | `u16 BE` | `ext_len` | Byte length of sanitized extension (`<= 16`) |
| 11 | `ext_len` | UTF-8 | `ext` | Alphanumeric lowercase extension (e.g. `pdf`, `docx`, `doc`, `xlsx`, `pptx`, `rtf`, `html`, `png`) |
| `11+ext_len` | 8 | `u64 BE` | `payload_len` | Raw document byte length (`<= 50 MiB`) |
| `19+ext_len` | `payload_len` | `[u8]` | `payload` | Untrusted document bytes |

**Container → Host (`stdout`, `GPXL` v1 frame):**

| Offset | Size (bytes) | Type | Field | Constraints |
|---|---:|---|---|---|
| 0 | 5 | `[u8; 5]` | `magic` | Literal `b"GPXL\x01"` |
| 5 | 4 | `u32 BE` | `page_count` | `1..=max_pages` |
| Repeating `page_count` times: | | | | |
| +0 | 4 | `u32 BE` | `width` | `1..=4096` pixels |
| +4 | 4 | `u32 BE` | `height` | `1..=4096` pixels |
| +8 | 1 | `u8` | `channels` | Must be `3` (RGB24) |
| +9 | 4 | `u32 BE` | `data_len` | Must equal `width * height * 3` (checked with `checked_mul`) |
| +13 | `data_len` | `[u8]` | `rgb_pixels` | Row-major RGB24 bitmap |

#### Container Invocation Command Template

```rust
// Executed via tokio::process::Command with kill_on_drop(true) and timeout(60s)
let mut args = vec![
    "run", "--rm", "-i",
    "--network=none",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges:true",
    "--pids-limit=128",
    "--memory=512m",
    "--memory-swap=512m",
    "--cpus=1.0",
    "--user=65534:65534",
    "--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",
];
if let Some(ref rt) = config.oci_runtime { // e.g., "runsc" (gVisor)
    args.push("--runtime");
    args.push(rt.as_str());
}
args.push(&config.pixel_image); // default: "ghcr.io/jusso-dev/gantry-cdr-render:latest"
```

#### Trusted Rust `pixels_to_pdf()` Rebuilder

In `crates/gantry-services/src/cdr/pixel_pdf.rs`, Gantry constructs a fresh PDF 1.4 directly from validated `Vec<RawRgbPage>` without any external library:
- Compress each RGB24 page with `flate2::write::ZlibEncoder` (`/Filter /FlateDecode`, `/ColorSpace /DeviceRGB`, `/BitsPerComponent 8`) — or JPEG via `image` crate when `pixel_compression == "jpeg"` for smaller PDFs.
- Page size in PDF points: `width_pt = (width as f64) * 72.0 / (dpi as f64)`, `height_pt = (height as f64) * 72.0 / (dpi as f64)`.
- Emit exactly `3 + 3 * N` indirect objects:
  - `1 0 obj`: `<< /Type /Catalog /Pages 2 0 R >>`
  - `2 0 obj`: `<< /Type /Pages /Kids [3 0 R 6 0 R ...] /Count N >>`
  - Per page `i`: Page dict (`MediaBox [0 0 W H]`), Content stream (`q W 0 0 H 0 0 cm /Im0 Do Q`), and Image XObject stream.
- Emit exact byte-offset `xref` table, `trailer << /Size ... /Root 1 0 R >>`, `startxref`, `%%EOF`.
- Guarantees **100% clean structure**: zero scripts, zero fonts, zero annotations, zero metadata.

---

### 2.6 Rust Module Design, Heuristics & API Surface (`CdrSanitizerService`)

#### Module Layout (`crates/gantry-services/src/cdr/`)
```
crates/gantry-services/src/cdr/
├── mod.rs          # CdrSanitizerService (impl GantryService), CdrConfig, CdrMode, CdrReport, CdrThreat
├── ooxml.rs        # DocBleach-style OOXML ZIP + quick-xml surgical sanitizer
├── pdf.rs          # DocBleach-style lopdf sanitizer + post-sanitization verification pass
├── html_svg.rs     # ammonia HTML5 sanitizer + quick-xml SVG allowlist sanitizer
├── pixel.rs        # Dangerzone-style OCI container runner (GCDR/GPXL framing)
└── pixel_pdf.rs    # Pure-Rust trusted RGB24 -> minimal PDF 1.4 builder
```

#### Core Rust Types
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum CdrMode {
    #[default]
    Auto,
    Structural,
    Pixel,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdrThreat {
    pub threat_id: String,        // e.g. "OOXML-VBA", "PDF-JS", "HTML-SCRIPT"
    pub category: String,         // "macro" | "activex" | "ole" | "external_ref" | "script" | "action" | "embedded"
    pub location: String,         // e.g. "word/vbaProject.bin", "obj 14 0 R (/OpenAction)", "<script> #1"
    pub action: String,           // "removed" | "rewritten" | "flattened_to_pixels"
    pub detail: String,
    pub score: i32,
    pub attack_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdrOutcome {
    pub mode_used: CdrMode,
    pub escalated_to_pixel: bool,
    pub original_size: usize,
    pub sanitized_size: usize,
    pub sanitized_filename: String,
    pub sanitized_bytes: Vec<u8>,
    pub threats: Vec<CdrThreat>,
}
```

#### `ServiceSpec` & Heuristics (`CdrSanitizerService`)
- **Name:** `"CdrSanitizer"` | **Stage:** `ServiceStage::Post` | **Category:** `"Content Disarm & Reconstruction"`
- **Accepts:** `r"^(document/(office/.*|pdf)|code/html|image/svg)$"`
- **Timeout:** `90` seconds | **`disable_cache`:** `false`
- **Submission Params:**
  - `cdr_mode`: `List` (`["auto", "structural", "pixel", "disabled"]`, default `"auto"`)
  - `strip_metadata`: `Bool` (default `true`)
  - `strip_external_images`: `Bool` (default `true`)
  - `strip_all_uris`: `Bool` (default `false`)
  - `pixel_dpi`: `Int` (default `150`)
- **Heuristics:**
  - `CDR_001` (score 500, `T1204.002`): Active Macros / XLM Disarmed
  - `CDR_002` (score 600, `T1204.002`): ActiveX Controls Disarmed
  - `CDR_003` (score 500, `T1566.001`): Embedded OLE / Package / File Attachment Stripped
  - `CDR_004` (score 750, `T1221`, `T1187`): External Template / Tracking / Remote Reference Stripped
  - `CDR_005` (score 700, `T1059.007`): PDF / HTML / SVG Active Script or Auto-Action Disarmed
  - `CDR_006` (score 800, `T1559.002`): DDE / Weaponized Formula Neutralized
  - `CDR_007` (score 400, `T1203`): Structural Anomaly Escalated to Pixel-Rendering CDR
  - `CDR_008` (score 0): File Reconstructed Clean (Zero Active Threats Found)

#### Synchronous CDR Endpoint & MCP Tool
- **`POST /api/v4/cdr/sanitize`** (mounted in `crates/gantry-server/src/routes/mod.rs`):
  - Accepts `multipart/form-data` (`file`, optional `mode=auto|structural|pixel`, `strip_metadata=true|false`) OR raw binary with `X-Gantry-Filename` & `X-Gantry-Cdr-Mode`.
  - If `Accept: application/octet-stream` (or `?download=true`): returns sanitized file bytes directly with `Content-Disposition: attachment; filename="<sanitized_name>"`, `X-Gantry-Cdr-Mode`, `X-Gantry-Cdr-Threats-Removed`, `X-Gantry-Sanitized-Sha256`.
  - Otherwise returns `ApiEnvelope` JSON with `{ sanitized_sha256, sanitized_filename, mode_used, threats, download_url }`.
- **MCP Tool `sanitize_file`** (in `crates/gantry-server/src/routes/mcp.rs`): accepts `{ sha256, mode?: "auto"|"structural"|"pixel" }`, runs CDR on a file already in `LocalFileStore`, stores the clean artifact, and returns the threat summary + download path.

---

## 3. Bulk / Email / Network Ingress — Strelka Fast-Path Engine

Standalone Assemblyline treats every file as a heavy persistent submission. Target's **Strelka** solves high-throughput inline/tap scanning (email MTAs, ICAP web proxies, Zeek/Suricata network taps) with **low-latency execution**, **flat per-file JSON events**, and **ephemeral storage**.

### 3.1 Synchronous & Streaming Fast-Path HTTP API

Add a dedicated fast-path route module (`crates/gantry-server/src/routes/scan.rs`) backed by `GantryEngine::fast_scan(...)`:

| Endpoint | Request Format | Response Format | Use Case |
|---|---|---|---|
| `POST /api/v4/scan` | Raw binary body (with headers) OR `multipart/form-data` (`file`, optional `metadata` JSON) | `application/json`: `FastScanResponse` containing `verdict`, `max_score`, `elapsed_ms`, `sid` (if persisted), `sanitized_sha256` (if CDR), and `events: Vec<StrelkaScanEvent>` | Email gateways (Haraka/Milter/Exchange), upload gates, CI/CD artifact checks |
| `POST /api/v4/scan/stream` | Same as `/scan` | `application/x-ndjson` (`Transfer-Encoding: chunked`): streams one `StrelkaScanEvent` per line as root + each extracted child finishes | Large archives / `.eml` messages with many attachments |
| `POST /api/v4/scan/batch` | `multipart/form-data` (multiple `file` parts) + `callback_url` + `batch_id` | `202 Accepted` `{ batch_id, queued_count, sids[] }`; posts `FastScanResponse` JSON to `callback_url` on completion | Bulk directory / mailbox triage |

**Control Headers / Query Parameters for `/api/v4/scan`:**
- `X-Gantry-Filename`: Original filename (used for extension tiebreakers & logging).
- `X-Gantry-Source`: Ingress sensor identifier (e.g., `postfix-milter-01`, `zeek-edge-dmz`, `squid-icap`).
- `X-Gantry-Profile`: Execution profile:
  - `fast` (default): `SafelistBadlist`, `Extract` (depth ≤ 2), `Characterize`, `BinaryInspector`, `FrankenStrings`, `YaraScanner`, `ScriptDocAnalyzer`, `ClamAvService` (if configured). Skips slow cloud lookups & detonation. Typical p95 latency: **15–120 ms**.
  - `standard`: Adds hash-only lookups (`MetaDefender`, `VirusTotal`).
  - `deep`: Full pipeline including `CAPEv2` and `CdrSanitizer`.
- `X-Gantry-Timeout-Ms`: Hard latency budget (default `5000`, max `60000`). On timeout, returns partial `StrelkaScanEvent`s collected so far with `"timed_out": true`.
- `X-Gantry-Persist`: `never` (default for clean fast-path — zero SQLite/disk writes!), `malicious` (auto-persist `Submission` + `FileInfo` + `Alert` only when `max_score >= alert_threshold`), or `always`.
- `X-Gantry-Cdr`: `none` (default), `structural`, `pixel`, `auto`.

### 3.2 Canonical Strelka-Compatible Flat JSON Event Schema

One flat JSON object is emitted **per analyzed file** (depth `0` for the submitted root, depth `1..N` for every extracted attachment/archive member), making it directly queryable in Splunk, Sentinel, OpenSearch, ClickHouse, or `jq`:

```json
{
  "request": {
    "id": "01947c2a-9e81-7d34-b0f2-9214f5a8c001",
    "source": "postfix-milter-01",
    "profile": "fast",
    "client": "gantry-ingress/0.1.0",
    "metadata": {
      "smtp_mail_from": "billing@spoofed-vendor.example",
      "smtp_rcpt_to": ["ap@corp.example"],
      "smtp_subject": "Urgent Invoice #9482",
      "src_ip": "198.51.100.42"
    }
  },
  "file": {
    "name": "invoice_9482.docm",
    "size": 48128,
    "depth": 1,
    "source": "Extract",
    "flavors": {
      "gantry": ["document/office/word"],
      "mime": ["application/vnd.openxmlformats-officedocument.wordprocessingml.document"]
    },
    "hashes": {
      "md5": "d41d8cd98f00b204e9800998ecf8427e",
      "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "ssdeep": "768:abcd...:efgh..."
    },
    "entropy": 6.42,
    "tree": {
      "root": "a1b2c3d4...",
      "parent": "a1b2c3d4...",
      "node": "e3b0c442..."
    }
  },
  "scan": {
    "yara": {
      "elapsed": 0.004,
      "matches": ["Suspicious_Office_VBA_Shell"],
      "tags": ["office", "macro"]
    },
    "script_doc": {
      "elapsed": 0.009,
      "indicators": ["vbaProject.bin", "AutoOpen", "WScript.Shell"],
      "urls": ["http://evil.example/stage2.ps1"]
    },
    "clamav": {
      "elapsed": 0.012,
      "infected": true,
      "signature": "Doc.Downloader.Agent-9912341-0"
    },
    "cdr": {
      "elapsed": 0.018,
      "mode": "structural",
      "threats_removed": 2,
      "threat_ids": ["OOXML-VBA", "OOXML-EXTREL"],
      "sanitized_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    }
  },
  "gantry": {
    "verdict": "malicious",
    "score": 1500,
    "classification": "TLP:CLEAR",
    "heuristics": ["CLAMAV_001", "SDOC_002", "CDR_001"],
    "attack_ids": ["T1204.002", "T1059.005"],
    "persisted_sid": "20261217-9f86d081-01947c2a",
    "alert_id": "20261217-9f86d081-01947c2a"
  },
  "time": "2026-12-17T21:50:11.123Z"
}
```

### 3.3 RFC 3507 ICAP Server (`RESPMOD` / `REQMOD`)

Optional TCP listener (`--icap-bind 0.0.0.0:1344`, pure Rust on `tokio::net::TcpListener`, zero C deps) enabling direct integration with **Squid, Palo Alto, Broadcom ProxySG, F5, and NGINX ICAP**:

| ICAP Method / Path | Behavior |
|---|---|
| `OPTIONS icap://<host>/gantry-respmod` (and `/gantry-reqmod`) | Replies `ICAP/1.0 200 OK` with `Methods: RESPMOD` (or `REQMOD`), `Service: Gantry File Triage & CDR 0.1.0`, `ISTag: "GANTRY-<sig_epoch>"`, `Max-Connections: 64`, `Options-TTL: 3600`, `Allow: 204`, `Preview: 1024`, `Transfer-Complete: *`, `Encapsulated: null-body=0`. |
| `RESPMOD` (HTTP download inspection) | Parses `Encapsulated` header offsets (`req-hdr`, `res-hdr`, `res-body` / `null-body`). Supports `Preview` negotiation (`100 Continue` when body needs full scan; immediate `204` if `Content-Type` is in skip list or `Content-Length > max_icap_size`). Reassembles chunked `res-body` (handling `ieof`), runs `GantryEngine::fast_scan()`. |
| `REQMOD` (HTTP upload inspection) | Parses `req-hdr` + `req-body` (e.g., browser file upload / webmail attachment), runs `fast_scan()`. |

**ICAP Decision Matrix:**
1. **Clean (`score < block_threshold` and CDR disabled or nothing stripped):** Reply `ICAP/1.0 204 No Modifications Needed` (if client sent `Allow: 204`) or echo original `res-hdr` + `res-body` with `X-Gantry-Verdict: safe`.
2. **Disarmed by CDR (`cdr_mode != none` and sanitized bytes produced and `score < hard_block_threshold`):** Reply `ICAP/1.0 200 OK` with rewritten `res-hdr` (updated `Content-Length`, `Content-Disposition` extension if `.docm`→`.docx`, plus `X-Gantry-CDR: disarmed; threats=<N>`) and chunked `sanitized_bytes` as `res-body`.
3. **Malicious (`score >= block_threshold`):** Reply `ICAP/1.0 200 OK` containing a synthetic `HTTP/1.1 403 Forbidden` block page (`Content-Type: text/html`), plus industry-standard ICAP headers:
   - `X-Infection-Found: Type=0; Resolution=2; Threat=<top_signature>;`
   - `X-Violations-Found: 1`
   - `X-Gantry-Verdict: malicious`
   - `X-Gantry-Score: <score>`
   - `X-Gantry-SHA256: <sha256>`

### 3.4 Zeek / Suricata Filestore Watcher & Email `.eml` Ingress

#### Directory Watcher (`gantry-core::ingress::watcher`)
Configured via `--watch-dir <path>` and `--watch-mode <generic|zeek|suricata>`:
- Polls/watches directory (via `notify` crate or lightweight 500 ms directory scan with file-size stability check so partially written Zeek/Suricata extractions are never read mid-flush!).
- **Suricata `file-store` v2 layout** (`filestore/<2-hex>/<sha256>` + companion `<sha256>.json` metadata): parses companion `.json` (`src_ip`, `dest_ip`, `proto`, `http.hostname`, `http.url`, `smtp.mail_from`, `smtp.rcpt_to`, `filename`) into `request.metadata`.
- **Zeek `extract_files/` layout** (`extract-<ts>-<proto>-<fuid>.<ext>`): parses protocol and `fuid` from filename into `request.metadata`; optionally correlates with `files.log` if present.
- Enforces bounded concurrency (`--watch-concurrency`, default `4`) via `tokio::sync::Semaphore`, emits `StrelkaScanEvent`s to configured SIEM sinks / NDJSON log file, and optionally unlinks processed files (`--watch-delete-after-scan`).

#### Email `.eml` (`document/email`) MIME Extraction Enhancement
To make email gateway and `.eml` triage first-class in `ExtractService` (`crates/gantry-services/src/extract.rs`):
- Recognize `document/email` (`message/rfc822`) in `ExtractService::accepts`.
- Parse RFC 5322 headers (`From`, `To`, `Reply-To`, `Return-Path`, `Subject`, `Message-ID`, `Date`, `Received`, `Authentication-Results`, `X-Originating-IP`) into a `KeyValue` `ResultSection` + `network.email.address` / `network.static.ip` tags.
- Recursively walk `multipart/*` boundaries, decode `Content-Transfer-Encoding: base64` and `quoted-printable` parts, and extract:
  - All `Content-Disposition: attachment` parts (with RFC 2047 filename decoding).
  - Non-trivial `text/html` bodies (`email_body.html`) so `ScriptDocAnalyzer` and `CdrSanitizer` catch HTML smuggling / credential phishing.
  - Nested `message/rfc822` forwarded emails.

### 3.5 Rust Module Design (`gantry-core::ingress` & `gantry-server::routes::scan`)

```
crates/gantry-core/src/ingress/
├── mod.rs       # FastScanRequest, FastScanProfile, PersistPolicy, FastScanResponse, execute_fast_scan()
├── strelka.rs   # StrelkaScanEvent serializer (maps AnalysisResult + FileInfo -> flat JSON)
├── icap.rs      # Pure-Rust async RFC 3507 ICAP server (OPTIONS / RESPMOD / REQMOD)
└── watcher.rs   # Zeek / Suricata / generic directory watcher with stability check
```

**Fast-Path Execution in `GantryEngine` (Zero-Disk Clean Path):**
- `execute_fast_scan()` runs the same `ServiceRegistry` and `GantryService::execute()` pipeline **in memory** using an ephemeral `HashMap<String, Arc<Vec<u8>>>` file buffer (bypassing SQLite and `LocalFileStore` writes during execution).
- Only if `persist == PersistPolicy::Always` OR (`persist == PersistPolicy::Malicious && max_score >= config.alert_threshold`) does it commit the `Submission`, `FileInfo`, `AnalysisResult`s, blobs, and `Alert` into `Storage` (which automatically broadcasts `LiveEvent::AlertCreated` to SIEM sinks and the React UI).

---

## 4. ClamAV (`clamd`) Pure-Rust `zINSTREAM\0` Client & Service

### 4.1 Wire Protocol Framing & Byte Layout

Gantry speaks the native `clamd` socket protocol directly over `tokio::net::TcpStream` or `tokio::net::UnixStream` — **zero `libclamav` C bindings, zero `clamscan` fork overhead**.

#### Supported Endpoints
- TCP: `tcp://127.0.0.1:3310` (or `127.0.0.1:3310`, `clamav:3310` in Docker Compose)
- Unix socket (`#[cfg(unix)]`): `unix:///var/run/clamav/clamd.ctl` or `unix:///tmp/clamd.socket`

#### Command Wire Diagrams (NUL-Delimited `z`-Prefix Mode)

Always use the `z`-prefixed commands (`\0`-terminated) rather than `n`-prefixed (`\n`-terminated) so response boundaries are unambiguous even if a signature or error contains whitespace.

**1. Health Check (`zPING\0`):**
```
Client -> clamd:  7A 50 49 4E 47 00                    ("zPING\0")
clamd  -> Client: 50 4F 4E 47 00                       ("PONG\0")
```

**2. Version / DB Generation Query (`zVERSION\0`):**
```
Client -> clamd:  7A 56 45 52 53 49 4F 4E 00           ("zVERSION\0")
clamd  -> Client: "ClamAV 1.4.1/27450/Thu Dec 17 08:22:11 2026\0"
```
Gantry caches this string for 60 seconds and stores it in `AnalysisResult::service_tool_version`. Because Gantry's result cache key includes `service_tool_version`, any `freshclam` signature database update automatically invalidates stale clean cache entries!

**3. Stream Scan (`zINSTREAM\0`):**
```
Client -> clamd:
  [7A 49 4E 53 54 52 45 41 4D 00]                      "zINSTREAM\0"  (10 bytes)
  [00 01 00 00] [65,536 payload bytes]                 Chunk 1: u32 BE length + data
  [00 01 00 00] [65,536 payload bytes]                 Chunk 2: u32 BE length + data
  ...
  [00 00 1A 40] [ 6,720 payload bytes]                 Final data chunk
  [00 00 00 00]                                        Zero-length u32 BE terminator (4 bytes)

clamd -> Client (read until 0x00, max 4096 bytes):
  Clean:    "stream: OK\0"
  Infected: "stream: Win.Test.EICAR_HDB-1 FOUND\0"
  Error:    "stream: INSTREAM size limit exceeded. ERROR\0"
```

#### Response Parsing Grammar
Given response string `resp` (trimmed of trailing `\0` and `\r\n`):
1. Strip leading `"stream:"` (or `"<id>: stream:"` if `IDSESSION` is ever enabled), trim ASCII whitespace.
2. If `body == "OK"` → `ClamdVerdict::Clean`.
3. Else if let `Some(sig) = body.strip_suffix(" FOUND")` → `ClamdVerdict::Infected(sig.trim().to_string())`.
4. Else if let `Some(err) = body.strip_suffix(" ERROR")` → `ClamdVerdict::ScanError(err.trim().to_string())`.
5. Else → `ClamdError::ProtocolError(resp)`.

### 4.2 Edge Cases, Limits & Cache Invalidation

| Edge Case | Behavior in `ClamAvService` |
|---|---|
| `file_bytes.len() > config.max_stream_size` (default `25 * 1024 * 1024` matching `clamd.conf` `StreamMaxLength 25M`) | Do **not** send over socket (avoids `clamd` slamming connection shut mid-stream); emit informational section (`CLAMAV_003`, score 0): *"Skipped: file size exceeds clamd StreamMaxLength (25 MiB)"*. |
| `clamd` returns `INSTREAM size limit exceeded. ERROR` | Treat identically to size-limit skip (score 0 informational section, NOT a fatal service crash). |
| `clamd` resets connection during chunk write (`BrokenPipe` / `ConnectionReset`) | Attempt to read any final error message still buffered on socket (e.g., `INSTREAM size limit exceeded. ERROR\0`) before returning transport error! This is a well-known `clamd` quirk: when `StreamMaxLength` is exceeded, `clamd` writes the error and immediately closes the socket while the client is still writing chunks. |
| `clamd` unreachable / dial timeout (`3s`) | If `soft_fail == true` (default for optional local AV): log warning and return empty `ServiceOutput`. If `soft_fail == false`: return error (`ErrorType::ServiceDown`). |
| Concurrent load protection | Gate socket connections with `Arc<tokio::sync::Semaphore>` (default `16`, matching `clamd.conf` `MaxThreads`). |

### 4.3 Rust Module Design & Heuristics (`ClamAvService`)

**File:** `crates/gantry-services/src/clamav.rs`

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamdEndpoint {
    Tcp(String),          // "127.0.0.1:3310"
    #[cfg(unix)]
    Unix(PathBuf),        // "/var/run/clamav/clamd.ctl"
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamdVerdict {
    Clean,
    Infected { signature: String },
    SizeLimitExceeded,
    ScanError(String),
}

pub struct ClamdClient {
    endpoint: ClamdEndpoint,
    connect_timeout: Duration,
    io_timeout: Duration,
    chunk_size: usize,         // default 65_536 (64 KiB)
    max_stream_size: usize,    // default 25 * 1024 * 1024 (25 MiB)
    concurrency: Arc<Semaphore>,
    cached_version: Arc<RwLock<Option<(Instant, String)>>>,
}
```

**`GantryService` Contract:**
- **Name:** `"ClamAV"` | **Stage:** `ServiceStage::Core` | **Category:** `"Antivirus"`
- **Accepts:** `".*"` | **Timeout:** `30`s | **`enabled`:** `true` iff `GANTRY_CLAMD_ADDR` is configured.
- **Heuristics:**
  - `CLAMAV_001` (score `1000`, `T1204`): Malware signature detected (`!sig.starts_with("PUA.") && !sig.starts_with("Heuristics.")`). Emits tag `av.virus_name = signature` (automatically aggregated into `Alert.al.av` by `gantry-core::alerter`!).
  - `CLAMAV_002` (score `300`): Potentially Unwanted Application or ClamAV heuristic (`sig.starts_with("PUA.") || sig.starts_with("Heuristics.")`). Emits tag `av.virus_name = signature` (or `av.heuristic`).
  - `CLAMAV_003` (score `0`): File skipped due to `StreamMaxLength` or non-fatal `clamd` scan warning.

---

## 5. Detonation & Multiscan Threat Intelligence Lookups

### 5.1 TLP Privacy Guardrails, Secret Redaction & Rate-Limit Caching

External threat-intel and sandbox integrations introduce three operational risks that Gantry MUST enforce centrally via a shared helper module `crates/gantry-services/src/intel_common.rs`:

1. **Mandatory TLP Guardrail (Pre-Flight Check):**
   - Check `req.file_info.classification` against `max_export_classification` (default `"TLP:AMBER"` for hash-only lookups; `"TLP:GREEN"` for cloud file upload if ever enabled; `"TLP:RED"` allowed **only** for self-hosted on-prem CAPEv2 when `cape_is_internal = true`).
   - If the file's classification exceeds the service's export ceiling, **do not make any outbound network call**; emit an informational section (`"Skipped outbound lookup: file classification TLP:RED exceeds export ceiling TLP:AMBER"`).
2. **Hash-Only by Default:**
   - `MetaDefenderService` and `VirusTotalService` perform **SHA-256 hash lookups ONLY** — raw file bytes are **never** uploaded to third-party cloud APIs unless an admin explicitly opts in per service (`allow_upload: false` default).
3. **Secret Isolation:**
   - API tokens (`GANTRY_CAPE_TOKEN`, `GANTRY_METADEFENDER_APIKEY`, `GANTRY_VT_APIKEY`) are loaded into the in-process Rust service structs at startup and **never** persisted into `ServiceSpec.config` in SQLite or returned by `GET /api/v4/service/{name}`. Any key configured via file/env is masked as `"***"` in diagnostic responses.
4. **Shared Response Cache & Token-Bucket Rate Limiter:**
   - Cache external lookup responses in SQLite (new table `intel_cache(provider TEXT, sha256 TEXT, fetched_at TEXT, expires_at TEXT, status_code INTEGER, payload_json TEXT, PRIMARY KEY(provider, sha256))`) with configurable TTL (default `24h` for hits, `6h` for 404 misses).
   - Per-provider async rate limiter (`min_interval` + daily quota counter) prevents 429 storms on free-tier API keys.
5. **Pure-Rust TLS:**
   - Use `reqwest` with `default-features = false, features = ["json", "multipart", "gzip", "rustls-tls"]` — zero OpenSSL C dependency!

---

### 5.2 CAPEv2 REST API v2 Detonation Service

**File:** `crates/gantry-services/src/cape.rs`
**Stage:** `ServiceStage::Secondary` | **Category:** `"Dynamic Analysis"` | **Timeout:** `300`s
**Accepts:** `r"^(executable/(windows|linux)/.*|document/(office/.*|pdf)|code/(powershell|vbs|javascript|batch|html|hta)|archive/(zip|iso|rar|7-zip)|shortcut/windows)$"`

#### Exact CAPEv2 `/apiv2/` Wire Protocol

Authentication header on all requests (when token configured): `Authorization: Token <GANTRY_CAPE_TOKEN>`.

**Step 1 — Optional Deduplication Lookup (when `reuse_existing_report = true`):**
```http
GET {base_url}/apiv2/tasks/search/sha256/{sha256}/
Authorization: Token <token>
```
If `200 OK` and `data[]` contains a recent task with `status == "reported"` younger than `reuse_max_age_hours` (default `24`), jump directly to Step 4 using that `task_id`.

**Step 2 — File Submission:**
```http
POST {base_url}/apiv2/tasks/create/file/
Authorization: Token <token>
Content-Type: multipart/form-data; boundary=----GantryBoundary

--file:     <raw file bytes> (filename = req.file_name)
--timeout:  "120"                    (from submission_param, default 120)
--package:  ""                       (auto-detect unless overridden)
--platform: "windows"                (optional)
--machine:  ""                       (optional)
--tags:     ""                       (optional VM tag selector, e.g. "win10,x64")
--route:    "none"                   (default "none" / "drop" / VPN route)
--options:  "procmemdump=yes"        (optional comma-separated CAPEv2 options)
--memory:   "0"                      (1 for full RAM dump)
--enforce_timeout: "0"
```

**Submission Response Parsing (supports both CAPEv2 wrapper & flat variants):**
```json
// Standard CAPEv2 DRF response:
{ "error": false, "data": { "task_ids": [1234], "errors": [] } }
// Alternate / legacy flat variant:
{ "error": false, "task_id": 1234, "status": "success" }
```
Parser checks `data.task_ids[0]` first, then `data.task_id`, then top-level `task_id`.

**Step 3 — Task Status Polling:**
```http
GET {base_url}/apiv2/tasks/view/{task_id}/
Authorization: Token <token>
```
Response excerpt:
```json
{
  "error": false,
  "data": {
    "id": 1234,
    "status": "reported",
    "machine": "win10_x64_01",
    "package": "exe",
    "started_on": "2026-12-17 21:50:12",
    "completed_on": "2026-12-17 21:52:14",
    "errors": []
  }
}
```
Poll schedule: `5s` → `5s` → `10s` → `10s` → `15s` steady-state until `status == "reported"` or terminal failure (`failed_analysis`, `failed_processing`, `failed_reporting`) or `max_poll_secs` (default `240s`).

**Step 4 — Fetch Full JSON Report:**
```http
GET {base_url}/apiv2/tasks/get/report/{task_id}/json/
Authorization: Token <token>
```
*(Fallback to `/apiv2/tasks/get/report/{task_id}/` if `/json/` returns `404`.)*

#### CAPEv2 JSON Report → Gantry `ServiceOutput` Mapping

| CAPEv2 JSON Path | Gantry Representation | Tags & Scoring |
|---|---|---|
| `malscore` (`f64`, `0.0..=10.0`) & `detections[]` | Top summary `KeyValue` section (`task_id`, `malscore`, `package`, `machine`, `duration`, `detections`) + `BodyFormat::Url` link to `{base_url}/analysis/{task_id}/` | `CAPE_001`: score = `(malscore * 100.0).round().clamp(0.0, 1000.0) as i32` (only attached if `malscore >= 1.0`). Detections → `attribution.family`. |
| `CAPE.configs[]` (`{ "<FamilyName>": { "C2": [...], "Mutex": [...], ... } }`) | Dedicated high-priority `KeyValue` / `Json` section `"Extracted Malware Configuration (<Family>)"` | `CAPE_002` (score `1000`, `T1071`): emits `attribution.family`, `attribution.implant`, `network.static.uri`, `network.static.ip`, `network.static.domain`, `dynamic.mutex`. |
| `signatures[]` (`name`, `description`, `severity` 1..=3+, `ttps[]`, `marks[]`) | `Table` section `"Behavioral Signatures"` + per-high-severity signature heuristic entries | `CAPE_003` (`severity >= 3` → 500, `severity == 2` → 200, `severity == 1` → 50); maps `ttps[]` (e.g. `T1055`) directly into `SectionHeuristic.attack_ids`. |
| `behavior.processtree[]` (`name`, `pid`, `ppid`, `command_line`, `children[]`) | `BodyFormat::ProcessTree` section mapped to Gantry/ALv4 `ProcessTree` JSON schema (`process_pid`, `process_name`, `command_line`, `signatures`, `children`) | `dynamic.process.command_line`, `dynamic.process.file_name`. |
| `network.dns[]`, `network.http[]`, `network.hosts[]`, `network.domains[]`, `network.tcp[]` | `Table` section `"Dynamic Network Activity"` (filtering benign OS noise via safelist) | `network.dynamic.domain`, `network.dynamic.ip`, `network.dynamic.uri`, `network.port`. |
| `dropped[]` / `CAPE.payloads[]` (`name`, `sha256`, `size`, `cape_type`, `yara[]`) | `Table` section `"Dropped & Unpacked Payloads"` (optionally download top N payloads via `/apiv2/tasks/get/procdump/{task_id}/` when `extract_payloads = true`) | `file.pe.exports` / `file.rule.yara`. |

**Submission Parameter Guard:** By default `detonate_policy = "on_demand"` (runs only when `req.deep_scan == true` OR `req.param_bool("detonate", false) == true` OR `temp_data["gantry.current_score"] >= 200`) so benign text/images never flood sandbox VMs.

---

### 5.3 OPSWAT MetaDefender Cloud v4 Hash Lookup Service

**File:** `crates/gantry-services/src/metadefender.rs`
**Stage:** `ServiceStage::Secondary` | **Category:** `"External Lookup"` | **Accepts:** `".*"` | **Timeout:** `20`s

#### Exact Wire Contract

```http
GET https://api.metadefender.com/v4/hash/{sha256}
apikey: <GANTRY_METADEFENDER_APIKEY>
Accept: application/json
```

**Response Schema (`200 OK`):**
```json
{
  "data_id": "bzI2MTIxN0...",
  "file_info": {
    "file_size": 68,
    "upload_timestamp": "2026-12-17T10:12:00.000Z",
    "md5": "44D88612FEA8A8F36DE82E1278ABB02F",
    "sha1": "3395856CE81F2B7382DEE72602F798B642F14140",
    "sha256": "275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F",
    "display_name": "eicar.com",
    "file_type_description": "ASCII text"
  },
  "scan_results": {
    "scan_all_result_i": 1,
    "scan_all_result_a": "Infected",
    "total_avs": 32,
    "total_detected_avs": 29,
    "progress_percentage": 100,
    "start_time": "2026-12-17T10:12:01.000Z",
    "scan_details": {
      "ClamAV": {
        "scan_result_i": 1,
        "threat_found": "Win.Test.EICAR_HDB-1",
        "def_time": "2026-12-17T08:00:00.000Z",
        "scan_time": 14
      },
      "ESET": {
        "scan_result_i": 1,
        "threat_found": "Eicar",
        "def_time": "2026-12-17T07:30:00.000Z",
        "scan_time": 21
      },
      "BitDefender": {
        "scan_result_i": 0,
        "threat_found": "",
        "def_time": "2026-12-17T06:00:00.000Z",
        "scan_time": 18
      }
    }
  }
}
```

**`scan_result_i` / `scan_all_result_i` Codes:**
- `0`: No Threat Detected
- `1`: Infected / Known Threat
- `2`: Suspicious
- `3`: Failed to Scan
- `4`: Cleaned / Deleted
- `7`: Skipped / Clean
- `9`: Exceeded Archive Depth / Size

**HTTP Error Handling:**
- `404 Not Found` (`error.code == 404003`): Hash unknown to MetaDefender → cache 404 for `6h`, return empty `ServiceOutput` (NOT an error).
- `429 Too Many Requests`: Read `X-RateLimit-Reset-In` (seconds) / `Retry-After`, pause provider limiter until reset, emit non-fatal informational section.
- `401` / `403`: Log invalid API key, return recoverable error.
- Free-tier default rate limit: `10 req/min` (`6s` spacing) and `1,000 req/day` soft cap (configurable).

**Heuristics & Result Sections:**
- `MD_001` (`total_detected_avs` in `1..=2`): score `250` — Low Multi-AV Consensus
- `MD_002` (`total_detected_avs` in `3..=9`): score `500` — Moderate Multi-AV Consensus
- `MD_003` (`total_detected_avs >= 10`): score `1000` — High Multi-AV Consensus
- Sections:
  1. `KeyValue` summary (`total_detected_avs`, `total_avs`, `scan_all_result_a`, `start_time`, `data_id`).
  2. `Table` of all engines where `scan_result_i == 1 || scan_result_i == 2` (`engine`, `threat_found`, `def_time`), tagging each hit as `av.virus_name = "{engine}.{threat_found}"`.
  3. `Url` section linking to `https://metadefender.opswat.com/results/file/{data_id}/regular/overview`.

---

### 5.4 VirusTotal v3 Hash Lookup Service

**File:** `crates/gantry-services/src/virustotal.rs`
**Stage:** `ServiceStage::Secondary` | **Category:** `"External Lookup"` | **Accepts:** `".*"` | **Timeout:** `20`s

#### Exact Wire Contract

```http
GET https://www.virustotal.com/api/v3/files/{sha256}
x-apikey: <GANTRY_VT_APIKEY>
Accept: application/json
```

**Key Response Fields (`200 OK`, `data.attributes`):**
```json
{
  "data": {
    "id": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
    "type": "file",
    "attributes": {
      "meaningful_name": "eicar.com",
      "reputation": -120,
      "times_submitted": 48210,
      "first_submission_date": 1148421471,
      "last_analysis_date": 1765980000,
      "tags": ["text", "eicar"],
      "last_analysis_stats": {
        "malicious": 64,
        "suspicious": 0,
        "undetected": 8,
        "harmless": 0,
        "timeout": 0
      },
      "popular_threat_classification": {
        "suggested_threat_label": "trojan.eicar/test",
        "popular_threat_name": [{ "count": 45, "value": "eicar" }]
      },
      "last_analysis_results": {
        "Microsoft": {
          "category": "malicious",
          "engine_name": "Microsoft",
          "result": "Virus:DOS/EICAR_Test_File",
          "engine_update": "20261217"
        }
      },
      "crowdsourced_yara_results": [
        { "rule_name": "EICAR_Test_File", "ruleset_name": "core", "source": "https://..." }
      ]
    }
  }
}
```

**HTTP Error & Quota Handling:**
- `404 Not Found` (`error.code == "NotFoundError"`): Cache 404 for `6h`, return clean empty `ServiceOutput`.
- `429 Too Many Requests` (`QuotaExceededError`): Free public tier is **4 req/min, 500 req/day** — default rate limiter enforces `15s` spacing and `500/day` budget (overridable via `GANTRY_VT_RPM` / `GANTRY_VT_DAILY_QUOTA` for Enterprise keys).

**Heuristics & Result Sections:**
- `VT_001` (`malicious >= 5`): score `1000` — High VirusTotal Detection Consensus
- `VT_002` (`malicious` in `1..=4`): score `400` — Low VirusTotal Detection Consensus
- `VT_003` (`malicious == 0 && suspicious >= 2`): score `250` — VirusTotal Suspicious Classification
- Tags: `av.virus_name` (`{engine}.{result}` for all `category == "malicious"|"suspicious"`), `attribution.family` (`suggested_threat_label`), `file.rule.yara` (`crowdsourced_yara_results[].rule_name`).
- `Url` link: `https://www.virustotal.com/gui/file/{sha256}`.

---

## 6. SIEM, Microsoft Sentinel & Elastic Output Sinks

### 6.1 Event-Driven Sink Pipeline (`EventHub` → `SinkManager`)

Gantry already exposes an in-process Tokio broadcast bus (`gantry_store::EventHub::subscribe_live()` emitting `LiveEvent::AlertCreated`, `LiveEvent::AlertUpdated`, `LiveEvent::SubmissionCompleted`). The SIEM subsystem attaches as a background consumer inside `GantryEngine::start_sinks()` with zero impact on triage latency:

```
gantry-store::EventHub (broadcast<LiveEvent>)
        │
        ▼
  SinkManager (filter by event_type, min_score, max_export_classification TLP ceiling)
        ├──► Bounded mpsc(1024) ──► CefSyslogSink       (UDP / TCP / TLS, RFC 5424 + CEF v0)
        ├──► Bounded mpsc(1024) ──► SentinelDcrSink     (Batched gzipped JSON -> Azure Monitor DCR API)
        └──► Bounded mpsc(1024) ──► ElasticEcsSink      (Rolling NDJSON file / ES _bulk / Logstash TCP)
                                          │
                                    (on retry exhaustion)
                                          ▼
                              Dead-Letter Queue: <data_dir>/dlq/<sink_name>.ndjson
```

#### Core Trait & Types (`crates/gantry-core/src/sinks/mod.rs`)

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SinkEvent {
    AlertCreated { alert: Box<Alert>, gantry_base_url: Option<String> },
    AlertUpdated { alert: Box<Alert>, gantry_base_url: Option<String> },
    SubmissionCompleted { submission: Box<Submission>, gantry_base_url: Option<String> },
    FastScan { event: Box<StrelkaScanEvent> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SinkFilter {
    pub emit_alerts: bool,            // default true
    pub emit_submissions: bool,       // default false (alerts only unless opted in)
    pub emit_fast_scans: bool,        // default false
    pub min_score: i32,               // default 100 (skip benign noise)
    pub max_classification: String,   // default "TLP:AMBER" (blocks TLP:RED leak)
}

#[async_trait]
pub trait EventSink: Send + Sync {
    fn name(&self) -> &str;
    fn filter(&self) -> &SinkFilter;
    async fn send_batch(&self, events: &[SinkEvent]) -> anyhow::Result<()>;
    async fn health(&self) -> SinkHealth;
}
```

**Reliability Rules:**
- Every sink runs in its own Tokio task with an isolated bounded channel (`1024` events); a slow/down SIEM **never** stalls the dispatcher or other sinks.
- Batching: flush when `batch.len() >= batch_size` (default `50` for HTTP sinks, `1` for real-time syslog) OR `flush_interval` (`2000 ms`) elapses.
- Retries: 4 attempts with exponential backoff (`500 ms`, `2s`, `8s`, `30s`) + jitter; on permanent failure, append raw JSON `SinkEvent` to `<data_dir>/dlq/<sink_name>.ndjson` and increment `SinkHealth.dropped_count` (exposed via `/api/v4/system/status/`).
- `broadcast::error::RecvError::Lagged(n)`: log warning, increment `lagged_events` counter, continue receiving without crashing.

---

### 6.2 CEF over RFC 5424 Syslog (UDP / TCP / TLS)

**File:** `crates/gantry-core/src/sinks/cef_syslog.rs`
Feeds **Microsoft Sentinel (via Azure Monitor Agent / CEF Connector → `CommonSecurityLog`)**, **IBM QRadar**, **Splunk**, **ArcSight**, and **rsyslog/syslog-ng** natively.

#### RFC 5424 Wire Format
```
<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA CEF:0|DeviceVendor|DeviceProduct|DeviceVersion|SignatureID|Name|Severity|Extension
```

- **`PRI`**: `(facility * 8) + severity`, where default `facility = 20` (`local4`).
  - Score `>= 1000` → Syslog Severity `2` (`Crit`, `<162>`)
  - Score `>= 500` → Syslog Severity `3` (`Err`, `<163>`)
  - Score `>= 100` → Syslog Severity `4` (`Warning`, `<164>`)
  - Score `< 100` → Syslog Severity `6` (`Informational`, `<166>`)
- **`VERSION`**: Literal `1`.
- **`TIMESTAMP`**: RFC 3339 UTC millisecond precision (`2026-12-17T21:50:11.123Z`).
- **`HOSTNAME`**: Local hostname or configured `GANTRY_SINK_HOSTNAME` (ASCII printable, no spaces, max 255 chars; `-` if unknown).
- **`APP-NAME`**: `Gantry`.
- **`PROCID`**: Current process PID (`std::process::id()`).
- **`MSGID`**: `ALERT_CREATED`, `ALERT_UPDATED`, `SUBMISSION_DONE`, or `FAST_SCAN`.
- **`STRUCTURED-DATA`**: `-` (NILVALUE — Sentinel AMA CEF parser expects `CEF:0|` immediately after `- `).

#### Transport Framing
- **`udp`**: Single datagram per event (truncate extension values cleanly at `60 KiB` or `4096 B` configurable `max_udp_bytes` to prevent IP fragmentation drops).
- **`tcp` / `tls`**: Supports:
  - **RFC 6587 Octet-Counting** (`framing = "octet"`): `format!("{} {}", msg.len(), msg)` (recommended for rsyslog/syslog-ng/AMA).
  - **Non-Transparent LF Framing** (`framing = "lf"`, default for legacy syslog receivers): `format!("{}\n", msg)`.
  - Persistent TCP/TLS connection with automatic reconnect on write failure (`tokio-rustls` for TLS).

#### ArcSight CEF v0 Escaping Rules (Strict Compliance)
1. **Header fields** (`DeviceVendor`, `DeviceProduct`, `DeviceVersion`, `SignatureID`, `Name`):
   - `\` → `\\`
   - `|` → `\|`
   - `\r` / `\n` → space `' '`
2. **Extension values** (`key=value` pairs separated by single ASCII space):
   - `\` → `\\`
   - `=` → `\=`
   - `\n` → `\n` (two chars: backslash + `n`)
   - `\r` → `\r` (two chars: backslash + `r`)
   - Multi-value lists joined with `,` (e.g., `T1204.002,T1059.005`).

#### CEF Header & Extension Mapping (Verified for Microsoft Sentinel `CommonSecurityLog`)

| CEF Field / Key | Sentinel `CommonSecurityLog` Column | Source in Gantry `Alert` / `Submission` |
|---|---|---|
| `DeviceVendor` | `DeviceVendor` | `"Gantry"` |
| `DeviceProduct` | `DeviceProduct` | `"GantryFileTriage"` |
| `DeviceVersion` | `DeviceVersion` | `env!("CARGO_PKG_VERSION")` (e.g. `"0.1.0"`) |
| `SignatureID` | `DeviceEventClassID` | Top heuristic ID (e.g. `"CLAMAV_001"` / `"YARA_001"`) or `"GANTRY_ALERT"` |
| `Name` | `Activity` | `format!("{} file detected: {}", verdict, file.name)` |
| `Severity` (`0..=10`) | `LogSeverity` | `>=1000`→`10`, `>=500`→`8`, `>=100`→`5`, `>0`→`3`, `<=0`→`1` |
| `externalId` | `AdditionalExtensions` | `alert.alert_id` (or `submission.sid`) |
| `rt` | `ReceiptTime` | `alert.reporting_ts.timestamp_millis()` (epoch ms) |
| `fname` | `FileName` | `alert.file.name` |
| `fsize` | `FileSize` | `alert.file.size` |
| `fileType` | `FileType` | `alert.file.file_type` |
| `fileHash` | `FileHash` | `alert.file.sha256` |
| `act` | `DeviceAction` | `"alert"` / `"disarmed"` / `"blocked"` / `"allowed"` |
| `cat` | `DeviceEventCategory` | `alert.attack_categories.join(",")` or `"FileTriage"` |
| `outcome` | `EventOutcome` | `"malicious"` / `"suspicious"` / `"safe"` |
| `cn1` / `cn1Label` | `DeviceCustomNumber1` | `alert.score` / `"GantryScore"` |
| `cs1` / `cs1Label` | `DeviceCustomString1` | `alert.verdict` / `"Verdict"` |
| `cs2` / `cs2Label` | `DeviceCustomString2` | `alert.classification` / `"TLP"` |
| `cs3` / `cs3Label` | `DeviceCustomString3` | `alert.attack_patterns.join(",")` / `"MitreAttack"` |
| `cs4` / `cs4Label` | `DeviceCustomString4` | Top 10 AV + YARA hits joined by `,` / `"Signatures"` |
| `cs5` / `cs5Label` | `DeviceCustomString5` | Top 10 IOC domains/IPs joined by `,` / `"NetworkIOCs"` |
| `cs6` / `cs6Label` | `DeviceCustomString6` | `"{base_url}/submission/detail/{sid}"` / `"GantryUrl"` |
| `duser` | `DestinationUserName` | `alert.owner` or `metadata["smtp_rcpt_to"]` (if present) |
| `suser` | `SourceUserName` | `metadata["smtp_mail_from"]` or submitter `uid` (if present) |
| `src` | `SourceIP` | `metadata["src_ip"]` (if present) |
| `dst` | `DestinationIP` | First `alert.al.ip` (if present) |
| `request` | `RequestURL` | First `alert.al.uri` (if present) |

**Concrete Example Wire Line:**
```
<162>1 2026-12-17T21:50:11.123Z gantry-prod-01 Gantry 4182 ALERT_CREATED - CEF:0|Gantry|GantryFileTriage|0.1.0|CLAMAV_001|Malicious file detected: invoice_9482.docm|10|externalId=20261217-9f86d081 rt=1797544211123 fname=invoice_9482.docm fsize=48128 fileType=document/office/word fileHash=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 act=alert cat=Execution outcome=malicious cn1=1500 cn1Label=GantryScore cs1=malicious cs1Label=Verdict cs2=TLP:CLEAR cs2Label=TLP cs3=T1204.002,T1059.005 cs3Label=MitreAttack cs4=Doc.Downloader.Agent-9912341-0,Suspicious_Office_VBA_Shell cs4Label=Signatures cs5=evil.example cs5Label=NetworkIOCs cs6=https://gantry.corp.example/submission/detail/20261217-9f86d081 cs6Label=GantryUrl
```

---

### 6.3 Azure Monitor / Microsoft Sentinel DCR Logs Ingestion Webhook

**File:** `crates/gantry-core/src/sinks/sentinel_dcr.rs`
Uses Microsoft's GA **Azure Monitor Logs Ingestion API** (`api-version=2023-01-01`), replacing the retired Log Analytics HTTP Data Collector API.

#### Exact HTTP Request Contract
```http
POST {dce_endpoint}/dataCollectionRules/{dcr_immutable_id}/streams/{stream_name}?api-version=2023-01-01
Authorization: Bearer <entra_access_token>
Content-Type: application/json
Content-Encoding: gzip
```
- `dce_endpoint`: e.g., `https://gantry-dce-abcd.australiaeast-1.ingest.monitor.azure.com`
- `dcr_immutable_id`: e.g., `dcr-0123456789abcdef0123456789abcdef`
- `stream_name`: Default `Custom-GantryAlerts_CL`
- **Success Response:** `204 No Content`
- **Payload Limit:** Azure Monitor enforces **1 MiB max compressed body** per POST request (and 64 KiB max per column). Gantry's batcher gzip-compresses via `flate2::write::GzEncoder` and automatically splits batches whenever compressed size exceeds `900 KiB` (921,600 bytes).

#### Authentication Modes
1. **Entra ID Client Credentials (Default for direct Azure ingestion):**
   - `POST https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token`
   - `application/x-www-form-urlencoded`: `client_id=...&client_secret=...&grant_type=client_credentials&scope=https%3A%2F%2Fmonitor.azure.com%2F.default`
   - Cache bearer token in `Arc<RwLock<CachedToken>>`; proactively refresh when `Instant::now() + 120s >= expires_at`.
   - Required Azure RBAC role on the DCR resource: **Monitoring Metrics Publisher**.
2. **Custom Webhook Relay Mode (`auth_mode = "bearer"` or `"hmac_sha256"`):**
   - Allows posting the exact same JSON array to an Azure Function, Logic App, Cribl Stream, or custom SOAR webhook (`X-Gantry-Signature: sha256=<hex>`).

#### `Custom-GantryAlerts_CL` Record Schema
```json
[
  {
    "TimeGenerated": "2026-12-17T21:50:11.123Z",
    "EventType": "AlertCreated",
    "AlertId": "20261217-9f86d081",
    "SubmissionId": "20261217-9f86d081",
    "Verdict": "malicious",
    "Priority": "CRITICAL",
    "Score": 1500,
    "Classification": "TLP:CLEAR",
    "FileName": "invoice_9482.docm",
    "FileSize": 48128,
    "FileType": "document/office/word",
    "FileSha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "FileSha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "FileMd5": "d41d8cd98f00b204e9800998ecf8427e",
    "AvSignatures": ["Doc.Downloader.Agent-9912341-0"],
    "YaraRules": ["Suspicious_Office_VBA_Shell"],
    "Heuristics": ["CLAMAV_001", "SDOC_002", "CDR_001"],
    "AttackPatterns": ["T1204.002", "T1059.005"],
    "AttackCategories": ["Execution"],
    "Ips": ["198.51.100.42"],
    "Domains": ["evil.example"],
    "Uris": ["http://evil.example/stage2.ps1"],
    "Labels": ["macro", "email-ingress"],
    "Metadata": { "source": "postfix-milter-01" },
    "GantryUrl": "https://gantry.corp.example/submission/detail/20261217-9f86d081"
  }
]
```

#### Reference Sentinel DCR `streamDeclarations` Snippet
Operators define this stream in their DCR pointing `outputStream: "Custom-GantryAlerts_CL"` with `transformKql: "source"`:
```json
"streamDeclarations": {
  "Custom-GantryAlerts_CL": {
    "columns": [
      { "name": "TimeGenerated", "type": "datetime" },
      { "name": "EventType", "type": "string" },
      { "name": "AlertId", "type": "string" },
      { "name": "SubmissionId", "type": "string" },
      { "name": "Verdict", "type": "string" },
      { "name": "Priority", "type": "string" },
      { "name": "Score", "type": "int" },
      { "name": "Classification", "type": "string" },
      { "name": "FileName", "type": "string" },
      { "name": "FileSize", "type": "long" },
      { "name": "FileType", "type": "string" },
      { "name": "FileSha256", "type": "string" },
      { "name": "FileSha1", "type": "string" },
      { "name": "FileMd5", "type": "string" },
      { "name": "AvSignatures", "type": "dynamic" },
      { "name": "YaraRules", "type": "dynamic" },
      { "name": "Heuristics", "type": "dynamic" },
      { "name": "AttackPatterns", "type": "dynamic" },
      { "name": "AttackCategories", "type": "dynamic" },
      { "name": "Ips", "type": "dynamic" },
      { "name": "Domains", "type": "dynamic" },
      { "name": "Uris", "type": "dynamic" },
      { "name": "Labels", "type": "dynamic" },
      { "name": "Metadata", "type": "dynamic" },
      { "name": "GantryUrl", "type": "string" }
    ]
  }
}
```

---

### 6.4 Elastic ECS v8.x NDJSON & Bulk Sink

**File:** `crates/gantry-core/src/sinks/elastic_ecs.rs`

#### Supported Transports
1. **Rolling NDJSON File (`transport = "file"`):** Appends one compact ECS JSON line (`\n`-terminated) to `<path>/gantry-ecs.ndjson` with size-based rotation (default `100 MiB`, keep `5` archives) — zero-dependency drop-in for **Elastic Agent**, **Filebeat**, **Fluent Bit**, and **Vector**.
2. **Elasticsearch / OpenSearch `_bulk` API (`transport = "bulk"`):**
   - `POST {es_url}/_bulk`
   - Headers: `Content-Type: application/x-ndjson`, `Content-Encoding: gzip`, `Authorization: ApiKey <base64_api_key>` (or Basic Auth).
   - Uses `{"create":{"_index":"logs-gantry.triage-default"}}` action line (required for Elastic Data Streams — `create` rather than `index`!) followed by the ECS document line.
   - Parses `_bulk` response `errors: true` to isolate failed items and retry/DLQ only failed documents.
3. **TCP / TLS NDJSON Stream (`transport = "tcp"|"tls"`):** One JSON line + `\n` directly to Logstash `tcp` input or Fluentd.

#### Elastic Common Schema (ECS v8.11) Document Mapping

```json
{
  "@timestamp": "2026-12-17T21:50:11.123Z",
  "ecs": { "version": "8.11.0" },
  "event": {
    "kind": "alert",
    "category": ["malware", "file"],
    "type": ["indicator", "info"],
    "action": "file-triage-alert",
    "outcome": "success",
    "severity": 90,
    "risk_score": 100.0,
    "risk_score_norm": 100.0,
    "id": "20261217-9f86d081",
    "module": "gantry",
    "dataset": "gantry.triage",
    "url": "https://gantry.corp.example/submission/detail/20261217-9f86d081"
  },
  "observer": {
    "vendor": "Gantry",
    "product": "Gantry File Triage",
    "version": "0.1.0",
    "type": "file-triage"
  },
  "file": {
    "name": "invoice_9482.docm",
    "size": 48128,
    "mime_type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "type": "file",
    "hash": {
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
      "md5": "d41d8cd98f00b204e9800998ecf8427e"
    }
  },
  "threat": {
    "framework": "MITRE ATT&CK",
    "tactic": { "name": ["Execution"] },
    "technique": { "id": ["T1204.002", "T1059.005"] },
    "indicator": { "type": "file" }
  },
  "rule": {
    "name": "Doc.Downloader.Agent-9912341-0",
    "id": "CLAMAV_001",
    "ruleset": "gantry"
  },
  "related": {
    "hash": [
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "da39a3ee5e6b4b0d3255bfef95601890afd80709",
      "d41d8cd98f00b204e9800998ecf8427e"
    ],
    "ip": ["198.51.100.42"],
    "hosts": ["evil.example"]
  },
  "labels": {
    "tlp": "TLP:CLEAR",
    "verdict": "malicious",
    "priority": "CRITICAL"
  },
  "gantry": {
    "sid": "20261217-9f86d081",
    "alert_id": "20261217-9f86d081",
    "score": 1500,
    "file_type": "document/office/word",
    "av_signatures": ["Doc.Downloader.Agent-9912341-0"],
    "yara_rules": ["Suspicious_Office_VBA_Shell"],
    "heuristics": ["CLAMAV_001", "SDOC_002", "CDR_001"],
    "uris": ["http://evil.example/stage2.ps1"]
  }
}
```

> **Elastic SIEM Correlation Note:** Always populate `related.hash` (all non-empty SHA256/SHA1/MD5), `related.ip`, and `related.hosts` — Elastic Security's built-in indicator-match rules and timeline pivot queries rely directly on `related.*` fields!

---

## 7. Workspace Wiring, Cargo Dependencies, Configuration & Verification Plan

### 7.1 New Pure-Rust Workspace Dependencies (`Cargo.toml`)

All new dependencies compile cleanly in pure Rust with **zero C system library requirements** (preserving Gantry's single-binary cross-platform build):

| Crate | Version | Used In | Purpose |
|---|---|---|---|
| `quick-xml` | `0.37` | `gantry-services::cdr` | Streaming OOXML XML/rels/Content_Types + SVG allowlist rewriter |
| `lopdf` | `0.34` | `gantry-services::cdr` | Pure-Rust PDF object graph parser, sanitizer & xref rebuilder |
| `ammonia` | `4` | `gantry-services::cdr` | Spec-compliant `html5ever`-backed HTML5 allowlist sanitizer |
| `reqwest` | `0.12` (`default-features = false`, `features = ["json", "multipart", "gzip", "rustls-tls"]`) | `gantry-services`, `gantry-core::sinks` | Async HTTP client for CAPEv2, MetaDefender v4, VirusTotal v3, Sentinel DCR, Elastic `_bulk` |
| `tokio-rustls` + `webpki-roots` | `0.26` / `0.26` | `gantry-core::sinks` | Optional TLS transport for RFC 5424 Syslog & Logstash NDJSON |
| `hmac` + `sha2` | `0.12` / `0.10` | `gantry-core::sinks` | Optional webhook `X-Gantry-Signature` HMAC-SHA256 header |
| `hostname` | `0.4` | `gantry-core::sinks` | RFC 5424 syslog `HOSTNAME` field |

### 7.2 Configuration & Environment Matrix (`ServerConfig` & `EngineConfig`)

All ecosystem features remain **opt-in or zero-config safe** and configurable via CLI flags, env vars, or optional `--config gantry.toml`:

| Subsystem | Env Var / CLI Flag | Default | Notes |
|---|---|---|---|
| **CDR** | `GANTRY_CDR_MODE` | `auto` | `auto` \| `structural` \| `pixel` \| `disabled` |
| **CDR Pixel** | `GANTRY_CDR_PIXEL_RUNTIME` | *(unset)* | `docker` or `podman`; enables Tier-2 Dangerzone mode |
| **CDR Pixel** | `GANTRY_CDR_PIXEL_OCI_RUNTIME` | *(unset)* | e.g., `runsc` (gVisor) |
| **CDR Pixel** | `GANTRY_CDR_PIXEL_IMAGE` | `ghcr.io/jusso-dev/gantry-cdr-render:latest` | Hardened LibreOffice + Poppler converter image |
| **ICAP Ingress** | `GANTRY_ICAP_BIND` | *(unset)* | e.g., `0.0.0.0:1344`; unset disables ICAP listener |
| **Dir Watcher** | `GANTRY_WATCH_DIR`, `GANTRY_WATCH_MODE` | *(unset)* / `generic` | `generic` \| `zeek` \| `suricata` |
| **ClamAV** | `GANTRY_CLAMD_ADDR`, `GANTRY_CLAMD_MAX_BYTES` | *(unset)* / `26214400` | `tcp://host:3310` or `unix:///var/run/clamav/clamd.ctl` |
| **CAPEv2** | `GANTRY_CAPE_URL`, `GANTRY_CAPE_TOKEN`, `GANTRY_CAPE_INTERNAL` | *(unset)* / `true` | `GANTRY_CAPE_TOKEN` never written to DB or returned via API |
| **MetaDefender** | `GANTRY_METADEFENDER_APIKEY`, `GANTRY_METADEFENDER_URL` | *(unset)* / `https://api.metadefender.com/v4` | Hash-only lookup; TLP ceiling `TLP:AMBER` |
| **VirusTotal** | `GANTRY_VT_APIKEY`, `GANTRY_VT_RPM` | *(unset)* / `4` | Hash-only lookup; TLP ceiling `TLP:AMBER` |
| **CEF Syslog** | `GANTRY_SIEM_CEF_ADDR`, `GANTRY_SIEM_CEF_PROTO`, `GANTRY_SIEM_CEF_FRAMING` | *(unset)* / `tcp` / `lf` | `udp` \| `tcp` \| `tls`; `lf` \| `octet` |
| **Sentinel DCR** | `GANTRY_SENTINEL_DCE_URL`, `GANTRY_SENTINEL_DCR_ID`, `GANTRY_SENTINEL_STREAM`, `GANTRY_SENTINEL_TENANT_ID`, `GANTRY_SENTINEL_CLIENT_ID`, `GANTRY_SENTINEL_CLIENT_SECRET` | *(unset)* / `Custom-GantryAlerts_CL` | OAuth2 Client Credentials (`https://monitor.azure.com/.default`) |
| **Elastic ECS** | `GANTRY_ECS_FILE`, `GANTRY_ECS_BULK_URL`, `GANTRY_ECS_APIKEY`, `GANTRY_ECS_INDEX` | *(unset)* / `logs-gantry.triage-default` | Rolling NDJSON file and/or `_bulk` HTTP sink |
| **SIEM Ceiling** | `GANTRY_SIEM_MAX_TLP`, `GANTRY_SIEM_MIN_SCORE` | `TLP:AMBER` / `100` | Enforced via `gantry-markings::ClassificationEngine` |

### 7.3 New Routes & MCP Tools (`gantry-server`)

**New HTTP Routes in `crates/gantry-server/src/routes/mod.rs`:**
- `POST /api/v4/cdr/sanitize` — Synchronous DocBleach/Dangerzone CDR endpoint.
- `POST /api/v4/scan` — Synchronous Strelka-compatible fast-path scan.
- `POST /api/v4/scan/stream` — Chunked NDJSON streaming fast-path scan.
- `POST /api/v4/scan/batch` — Async bulk batch scan with webhook callback.
- `GET /api/v4/system/sinks` — Admin-only health & metrics view for configured SIEM sinks (`sent`, `failed`, `dlq_count`, `last_error`, `last_flush_ts`).

**New MCP JSON-RPC Tools in `crates/gantry-server/src/routes/mcp.rs`:**
- `sanitize_file` — Run CDR on a stored SHA-256 and return disarmed SHA-256 + threat report.
- `fast_scan` — Execute fast-path Strelka scan on a stored SHA-256 or inline base64 content.
- `sink_status` — Inspect SIEM sink delivery health and DLQ counts.

### 7.4 Phased Implementation & Verification Matrix

Build and verify in four independent, parallelizable increments (each 100% testable offline with zero external network access):

| Phase | Deliverables | Required Automated Tests |
|---|---|---|
| **Phase 1: Pure-Rust Structural CDR** | `gantry-identify` SVG detection; `gantry-services::cdr::{ooxml, pdf, html_svg, pixel_pdf}`; `CdrSanitizerService`; `POST /api/v4/cdr/sanitize` | Synthetic `.docm` with `vbaProject.bin` + `activeX1.bin` + `oleObject1.bin` + `attachedTemplate` External rel + `DDEAUTO` → verify all removed, `[Content_Types].xml` rewritten to `.docx` main type, valid ZIP; synthetic PDF with `/OpenAction`, `/#4Aava#53cript`, `/Launch`, `/EmbeddedFiles`, trailing polyglot bytes → verify post-parse asserts zero active keys; synthetic HTML smuggling + SVG `<script>`/`<foreignObject>`/`<!ENTITY>` → verify clean output; `pixels_to_pdf()` round-trip parsed back with `lopdf`. |
| **Phase 2: ClamAV + Strelka Fast-Path & ICAP** | `gantry-services::clamav` (`zINSTREAM\0`); `gantry-core::ingress::{mod, strelka, icap, watcher}`; `POST /api/v4/scan` & `/scan/stream`; `.eml` MIME extraction in `ExtractService` | Mock async TCP & Unix `clamd` server verifying exact `zINSTREAM\0` + `u32 BE` chunk framing + `00 00 00 00` terminator, EICAR `FOUND` → `CLAMAV_001` (1000), `OK` → 0, `INSTREAM size limit exceeded. ERROR` mid-write socket reset handling; E2E `POST /api/v4/scan` verifying `StrelkaScanEvent` JSON schema + `persist=never` leaves SQLite empty; live TCP ICAP `OPTIONS` + `RESPMOD` returning `204` (clean), `200` sanitized (CDR), and `200`/`403` block page (EICAR). |
| **Phase 3: Detonation & Multiscan Lookups** | `gantry-services::intel_common` (TLP guard, SQLite `intel_cache`, rate limiter); `cape.rs`; `metadefender.rs`; `virustotal.rs` | Wiremock / Axum mock HTTP servers testing: CAPEv2 `create/file` → `view` (`pending`→`running`→`reported`) → `get/report/json` (`malscore`, `CAPE.configs`, `processtree`, `signatures`); MetaDefender `200`, `404` (`404003`), `429` (`X-RateLimit-Reset-In`); VT v3 `200`, `404`, `429`; **TLP:RED guardrail test** proving zero outbound HTTP requests occur for `TLP:RED` files; secret redaction test on `GET /api/v4/service/{name}`. |
| **Phase 4: SIEM Sinks & Dangerzone Container** | `gantry-core::sinks::{mod, cef_syslog, sentinel_dcr, elastic_ecs}`; `gantry-services::cdr::pixel`; `/api/v4/system/sinks` | CEF escaping unit tests (`\|`, `\\`, `\=`, `\n`) + live local UDP & TCP RFC 6587 octet-counting receiver verifying exact RFC 5424 header + Sentinel `CommonSecurityLog` fields; mock Entra token + Sentinel DCR endpoint verifying gzipped JSON batching, 900 KiB chunk split, and `204` handling + DLQ write on `500`; Elastic ECS rolling NDJSON file + mock `_bulk` endpoint verifying `create` action & `related.*` fields; mock `GCDR`/`GPXL` binary pipe test for pixel CDR framing. |
