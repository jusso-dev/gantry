# Gantry Detection and Scoring Reference

Gantry is open source under the Apache-2.0 licence: <https://github.com/yumaitau/gantry>.

This document explains how Gantry analyses a file and arrives at a score and a verdict. It is written so that an analyst can explain any result without reading the source. The IDs, scores and thresholds below were taken from the code at commit `50c2488`, and updated where later changes are listed in `CHANGELOG.md`. Where the code's behaviour is unclear or looks unintended, this document says so rather than guessing.


## Contents

1. [Quick answers](#1-quick-answers)
2. [How a submission flows through the pipeline](#2-how-a-submission-flows-through-the-pipeline)
3. [How scores combine and how the verdict is chosen](#3-how-scores-combine-and-how-the-verdict-is-chosen)
4. [Worked examples](#4-worked-examples)
5. [Service reference](#5-service-reference)
6. [Heuristic reference](#6-heuristic-reference)
7. [Built-in YARA rules and the YARA engine](#7-built-in-yara-rules-and-the-yara-engine)
8. [Data loss prevention (DLP) rules and presets](#8-data-loss-prevention-dlp-rules-and-presets)
9. [Content disarm and reconstruction (CDR) catalogue and scoring](#9-content-disarm-and-reconstruction-cdr-catalogue-and-scoring)
10. [Safelist and badlist](#10-safelist-and-badlist)
11. [External engines](#11-external-engines)
12. [Classification (TLP / PSPF) and how it affects results](#12-classification-tlp--pspf-and-how-it-affects-results)
13. [Why did my file get this score?](#13-why-did-my-file-get-this-score)
14. [Source map](#14-source-map)

---

## 1. Quick answers

- **A file's score is the plain sum of every heuristic that fired on that file**, across every service. There is no weighting, no deduplication of overlapping evidence and no upper cap on the total.
- **A submission's score (`max_score`) is the highest file score in the submission**, not a sum. A container's score does not include its children's scores; each extracted file is scored on its own.
- **The verdict comes only from that number:**

  | Score | Verdict (`Verdict::from_score`) |
  | --- | --- |
  | `< 0` | `safe` |
  | `0` to `99` | `info` |
  | `100` to `499` | `suspicious` |
  | `500` to `999` | `malicious` |
  | `>= 1000` | `highly_malicious` |

- **Only a safelisted file hash (`SB-2`, -1000) can make a score negative.** Every other negative heuristic score is raised to 0.
- **Analyst verdict votes do not change the score or verdict.** They are stored alongside the submission (`verdict_votes`) and the alert.
- **An alert is raised when `max_score >= 500`** (the default `GANTRY_ALERT_THRESHOLD`), or when the submission asked for one.
- **External engines that are not configured do nothing and leave no trace.** A clean result does not mean ClamAV, VirusTotal or any other engine ran. Check for their result sections.

---

## 2. How a submission flows through the pipeline

Source: `crates/gantry-core/src/dispatcher.rs` (`dispatch_internal`, line 334).

### 2.1 Queueing

1. Root files are de-duplicated by lower-case SHA-256 and queued at depth 0.
2. Files are taken from a first-in, first-out queue. A file whose SHA-256 has already been analysed in this submission is skipped, so a file that appears more than once is scored once.
3. Before an extracted file (depth > 0) is analysed, its stored classification is checked against the submission's classification and the submitter's clearance. If it exceeds either, it is silently skipped.

### 2.2 Choosing services for a file

`build_stage_schedule` (dispatcher.rs line 1950) selects services for each file:

1. The service must be enabled and have a native or external handler.
2. The service's `default_result_classification` must be within the submission classification and the submitter's clearance.
3. If the submission lists `services.selected`, only services in `selected` or `rescan` (matched by name or category) run. Services in `services.excluded` never run.
4. The file type must match the service's `accepts` regex and must not match its `rejects` regex. For the root file, `params.filetype_override` replaces the detected type if set.
5. Services are grouped into five stages and sorted by name within each stage.

### 2.3 Stages

Stages run in this order: `FILTER`, `EXTRACT`, `CORE`, `SECONDARY`, `POST` (`ServiceStage::ALL`). All services in one stage run concurrently, up to `max_concurrent_services_per_file` (default 8). The next stage starts only when every service in the current stage has finished.

If a `FILTER`-stage service sets `drop_file` (only `SafelistBadlist` does, for safelisted hashes), the remaining stages are skipped for that file. This does not happen when the submission has `deep_scan` or `ignore_filtering` set.

### 2.4 Per-service execution

For each service and file (`run_or_fetch_service`, line 1257):

1. The file's classification is raised to at least the submission's classification.
2. Effective parameters are built from the service's declared parameters, then its admin `config`, then per-submission overrides. Per-submission overrides are only accepted for two keys: `SafelistBadlist.drop_safelisted` and `Extract.max_extracted` (`is_allowed_user_service_param`, line 2884). Anything else is ignored with a warning.
3. For `YaraScanner`, the deployed signature set is filtered to the rules the submission and submitter may see, and a fingerprint of that set becomes the service's `tool_version`.
4. **Result cache.** Unless `ignore_cache` is set or the service has `disable_cache` (only `SafelistBadlist` does), a previous result is reused when the key matches. The key covers the SHA-256, service name and version, and a hash of: effective parameters, `deep_scan`, submission classification, file name, the safelist/badlist generation fingerprint and (for YARA) the signature-set fingerprint. A cached result keeps the score it was given when it was first produced.
5. The service runs with its `timeout` (seconds). Timeouts are recorded as `SERVICE_BUSY` errors; other failures as `EXCEPTION` errors.

**Errors never add or remove score.** They appear in the submission's error list and `error_count`.

### 2.5 Post-processing of each result

Before a fresh result is stored (`post_process_sections`, line 2046), every section is processed:

1. **Heuristic definition lookup.** If the heuristic ID is registered in the datastore: an empty name is filled in, the definition's ATT&CK IDs are merged in, and the score is capped at the definition's `max_score`.
2. **Negative-score floor.** A negative score is raised to 0 unless the registered definition's own score is negative. Among built-in heuristics only `SB-2` has a negative definition score. If no definition exists, only the ID `SB-2` may stay negative.
3. **ATT&CK IDs** are normalised through the built-in ATT&CK table.
4. **Signature safelist.** If every key in the heuristic's `signatures` map has an enabled safelist entry of type `signature` with that exact name, and none of the keys starts with `badlist.`, the heuristic's score becomes 0.
5. **Tags against the badlist, then the safelist.** Each tag is checked against the badlist first (except for tags from `SafelistBadlist` itself and the `file.rule.badlist` / `file.rule.safelist` tag types). A badlisted tag is kept and recorded. Otherwise, a safelisted tag is moved to `safelisted_tags`.
6. If a section had tags and **every** tag was safelisted, a positive heuristic score on that section becomes 0.
7. If any tag matched the badlist, one extra section, "Badlisted IOC Tag Matched", is appended to that service's result with heuristic `BL-TAG` scoring **+1000**.

### 2.6 Extraction and recursion

Services can return extracted files (scanned recursively) and supplementary files (stored, never scanned). Only `Extract` and `FrankenStrings` return extracted files among the built-in services. `ProactiveDlp`, `VulnSbom` and `CdrSanitizer` return supplementary files (redacted copy, CycloneDX SBOM, sanitised copy).

| Limit | Default | Where set |
| --- | --- | --- |
| Maximum extraction depth | 5 (submission param `max_depth`; 0 means engine default 5; capped at 10) | `SubmissionParams`, `EngineConfig::default_max_extraction_depth` |
| Maximum extracted files per submission | 100 (`max_extracted`; 0 means engine default 100; capped at 2,000) | `SubmissionParams`, `EngineConfig::default_max_extracted` |
| Maximum supplementary files | 100 (capped at 500) | `SubmissionParams` |
| Maximum single extracted file | `max_file_size` (100 MiB) unless `ignore_size` | `EngineConfig` |
| Maximum total extracted bytes | `max(2 x max_file_size, 256 MiB)` | dispatcher.rs line 354 |

When a limit is hit the child is not analysed and an error (`MAX_DEPTH_REACHED` or `MAX_FILES_REACHED`) is recorded. A child that is the same file as its parent or any ancestor is skipped to prevent loops. Extracted children inherit a classification at least as high as the result that produced them.

### 2.7 Finalisation

After the queue empties (dispatcher.rs line 1204):

- `per_file_scores[sha256]` is the sum of the result scores for that file.
- `max_score = max(per_file_scores)`, or 0 if there are none.
- `verdict = Verdict::from_score(max_score)`.
- An alert is created if `generate_alert` was requested or `max_score >= alert_threshold` (default 500, `GANTRY_ALERT_THRESHOLD`).

---

## 3. How scores combine and how the verdict is chosen

### 3.1 The arithmetic

```
section score     = score of the section's heuristic (0 if none), after post-processing
result score      = sum of all section scores in one service's result, including subsections
file score        = sum of result scores of every service that ran on that file
submission score  = max over all files in the submission (root and extracted)
verdict           = Verdict::from_score(submission score)
```

All additions saturate at the 32-bit integer limits.

Important consequences:

- **Evidence is counted once per heuristic that sees it.** The same `/JS` bytes in a PDF can fire a YARA rule, `SCR-1` and a CDR heuristic. Gantry adds all three. Section 13.3 lists common overlaps.
- **A service can contribute more than one heuristic.** For example `ProactiveDlp` can emit `DLP-1`, `DLP-2` and `DLP-3` on one file (950 in total), and `CdrSanitizer` can emit `CDR-1`, `CDR-2` and `CDR-3` (550 in total).
- **Each built-in heuristic fires at most once per result**, except `YARA-1` (once per matching rule), `SB-1` (once for a hash match and once for a file-name match) and `BL-TAG` (once per service result that carried a badlisted tag).
- **The number of signatures or matches inside a heuristic does not change its score.** Ten embedded URLs score `FS-1` 150, the same as one.
- **Children do not add to parents.** A ZIP's score is what fired on the ZIP itself. If a child scores higher, the submission takes the child's score.

### 3.2 Per-heuristic verdict labels in the summary

The submission summary (`build_summary_from_loaded`, dispatcher.rs line 2572) groups heuristics by `Verdict::from_score` of the individual heuristic score. So `SCR-1` (350) is listed under "suspicious" even when the submission as a whole is "highly malicious". The summary keeps the highest score seen for each heuristic ID and a count of how many times it fired.

### 3.3 What can change a stored score later

- **Viewer clearance.** When a user without clearance to see every result opens a submission, the hidden results are removed and `max_score`, `per_file_scores` and `verdict` are recalculated from what that user can see (dispatcher.rs line 2387). Two users can see different scores for the same submission.
- **Nothing else.** Changing safelists, signatures or heuristic definitions does not re-score existing results. Scan the submission again (with `ignore_cache` if needed) to get a new score.

### 3.4 Where the score threshold is used

| Use | Threshold | Source |
| --- | --- | --- |
| Verdict bands | fixed: 0, 100, 500, 1000 | `crates/gantry-models/src/common.rs` line 42 |
| Automatic alert | `max_score >= 500` (`GANTRY_ALERT_THRESHOLD`) | `crates/gantry-server/src/config.rs` line 68 |
| Fast-path ingress `malicious` flag | `score >= alert_threshold` | `crates/gantry-core/src/ingress.rs` line 373 |
| Gatekeeper threat gate | `threat_score >= profile.max_threat_score`: `default` 500, `zero-trust` 300, `email-gateway` 500, `kiosk` 100 | `crates/gantry-models/src/gatekeeper.rs` |

---

## 4. Worked examples

### 4.1 Several heuristics on one file: they add up (illustrative)

A PDF has a JavaScript action that runs when it is opened, and links to a web page.

| Service | Heuristic | Score | Why |
| --- | --- | --- | --- |
| `YaraScanner` | `YARA-1` via rule `Suspicious_PDF_JavaScript` | 500 | `/JS` and `/OpenAction` are there, each followed by a value. |
| `ScriptDocAnalyzer` | `SCR-1` | 350 | The same names, as keys of the document. |
| `CdrSanitizer` | `CDR-3` | 200 | The script had to be removed. |
| `CdrSanitizer` | `CDR-1`, `CDR-2` | 200, 150 | So had the action and the link. |
| `FrankenStrings` | `FS-1` | 150 | The address of the web page. |
| **File score** | | **1550** | `highly_malicious`, because 1550 >= 1000. |

To tune this:

- If the document is trusted, add its SHA-256 to the safelist (`SB-2`, -1000, and the file is dropped from further analysis).
- To stop one cause for all files, add a `signature` safelist entry for its key, for example `gantry_builtin.Suspicious_PDF_JavaScript`. That is a global switch with a detection cost.

### 4.2 Container and child: maximum, not sum (illustrative)

A ZIP holds one Windows executable that imports `VirtualAllocEx`, `WriteProcessMemory` and `CreateRemoteThread`.

| File | Heuristics that fire (examples) | File score |
| --- | --- | --- |
| `invoice.zip` | `EXT-3` Executable Inside Archive 250 | 250 plus anything else that fires on the ZIP |
| `invoice.exe` (extracted, depth 1) | `BIN-2` Process Injection API Cluster 500, `YARA-1` `Suspicious_PE_Injection_Strings` 700 | 1200 plus anything else |
| **Submission** | | **max(250, 1200) = 1200**, `highly_malicious` |

The ZIP's own score is not increased by its child. The submission's verdict comes from the child.

### 4.3 Safelisted file

A file's SHA-256 is on the safelist and the submission does not set `deep_scan`.

- `SafelistBadlist` emits `SB-2` (-1000) and `drop_file`.
- The file skips the `EXTRACT`, `CORE`, `SECONDARY` and `POST` stages.
- File score -1000, verdict `safe`.

With `deep_scan`, the file is not dropped. Every other service still runs and its scores are added to -1000, so a file with, say, 1450 from other heuristics would end at 450 (`suspicious`). If the hash is also on the badlist, the safelist is not consulted at all: `SB-1` (+1000) applies and nothing is dropped.

---

## 5. Service reference

Source: `builtin_services()` in `crates/gantry-services/src/lib.rs` line 87, which returns **21** services, and each service's `spec()`.

All built-in services are native (in-process); none is an "external worker" in the Assemblyline sense. When the server runs with `GANTRY_CDR_SANDBOX=true` (the default), `Extract`, `BinaryInspector`, `ScriptDocAnalyzer`, `QrCodeReader`, `HiddenTextAnalyzer`, `ModelInspector`, `ProactiveDlp`, `VulnSbom` and `CdrSanitizer` are executed in a resource-limited child process. Their specs and scoring are unchanged.

| # | Service | Stage | Accepts (regex on file type) | Rejects | Timeout (s) | What it does | Can score | External dependency |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `SafelistBadlist` | FILTER | `.*` | `empty\|metadata/.*` | 15 (cache disabled) | Looks up SHA-256, SHA-1 and MD5 in the badlist and safelist, and the file name as a `file.name.extracted` badlist tag. | Yes: `SB-1` +1000, `SB-2` -1000 | None (local datastore) |
| 2 | `Extract` | EXTRACT | `archive/.*\|document/.*\|code/.*\|text/.*` | `empty\|metadata/.*` | 60 | Unpacks ZIP (including ZipCrypto with known passwords), 7z, ISO disk images, GZIP, BZIP2, XZ, ZSTD, TAR and TAR.GZ, emails, and what is attached to or embedded in PDFs, older Office files, OneNote notebooks, and RTF. In code/text files, decodes Base64 blobs that turn out to be executables, archives, PDFs or scripts. OOXML documents are ZIPs, so their parts are extracted as child files. | Yes: `EXT-1..4` | None |
| 3 | `Characterize` | CORE | `.*` | `empty\|metadata/.*` | 30 | Metadata, entropy histogram, byte distribution, extension-versus-type masquerading. | Yes: `CHAR-1`, `CHAR-2` | None |
| 4 | `BinaryInspector` | CORE | `executable/.*` | `empty\|metadata/.*` | 45 | Parses PE, ELF and Mach-O: sections, entropy, RWX, packer names, imports, exports, imphash. | Yes: `BIN-1..4` | None |
| 5 | `FrankenStrings` | CORE | `.*` | `empty\|metadata/.*` | 45 | Extracts ASCII and UTF-16LE strings, IOCs (URLs, public IPv4, domains, e-mails, registry keys, paths, wallets), PowerShell `-EncodedCommand` and Base64 payloads, single-byte XOR strings. | Yes: `FS-1..4` | None |
| 6 | `YaraScanner` | CORE | `.*` | `empty\|metadata/.*` | 30 | Pure-Rust YARA engine running every `DEPLOYED` YARA signature visible at the submission's classification. | Yes: `YARA-1` (rule score), `YARA-2` (0) | None |
| 7 | `ScriptDocAnalyzer` | CORE | `code/.*\|document/pdf\|document/office/.*\|document/odt/.*\|image/svg\|text/.*\|archive/apk\|archive/jar\|archive/zip` | `empty\|metadata/.*` | 45 | PDF active-content keywords, HTML/JavaScript obfuscation, script execution patterns, Office/ODF/RTF macro and DDE indicators. | Yes: `SCR-1..6` | None |
| 8 | `QrCodeReader` | CORE | `image/.*\|document/.*\|text/.*\|code/(html\|xml\|hta)\|meta/.*` | `empty\|metadata/.*` | 45 | Reads QR codes and reports where they lead. | Yes: `QR-1..3` | None |
| 9 | `HiddenTextAnalyzer` | CORE | `document/.*\|text/.*\|code/(html\|xml\|hta\|json)\|image/svg\|archive/zip` | `empty\|metadata/.*` | 45 | Finds text that nobody sees, and instructions for an AI. | Yes: `HID-1..3` | None |
| 10 | `ModelInspector` | CORE | `model/.*\|code/(json\|jinja)` | `empty\|metadata/.*` | 60 | Says what an AI model is, and whether it can run code or works against its user. | Yes: `MDL-1..4` | None |
| 11 | `ProactiveDlp` | CORE | `.*` | `empty\|image/.*\|audio/.*\|video/.*` | 15 | Secrets, financial identifiers, government IDs, PII and custom rules, with checksum and context validation. | Yes: `DLP-1..3` | None |
| 12 | `VulnSbom` | CORE | `.*` | `empty\|image/.*\|audio/.*\|video/.*` | 20 | Builds a CycloneDX 1.5 SBOM from manifests, archives and PE version info, and matches components to advisories. | Yes: `VULN-1`, `VULN-2`; `VULN-3` is 0 | Optional: `GANTRY_OSV_BUNDLE_PATH` (offline bundle), `GANTRY_OSV_ONLINE=true` (OSV.dev) |
| 13 | `ClamAV` | CORE | `.*` | `empty` | 30 | Streams the file to `clamd` over TCP (`zINSTREAM`). | Yes: `CLAMAV-1`, `CLAMAV-2` | `GANTRY_CLAMD_ADDR` or `CLAMD_ADDR` |
| 14 | `IcapMultiAv` | CORE | `.*` | `empty` | 45 | Sends the file to one or more RFC 3507 ICAP antivirus servers in parallel and applies a consensus quorum. | Yes: `ICAPAV-1..3` | `GANTRY_ICAP_AV_ENDPOINTS` |
| 15 | `MetaDefenderCore` | CORE | `.*` | `empty` | 45 | Submits the file to an on-premises OPSWAT MetaDefender Core and applies a consensus quorum. | Yes: `MDCORE-1..3` | `GANTRY_METADEFENDER_CORE_URL` |
| 16 | `MicrosoftDefender` | CORE | `.*` | `empty` | 45 | Runs the local Microsoft Defender command-line scanner (`mdatp` or `MpCmdRun`). | Yes: `MDE-1`, `MDE-2` | `GANTRY_MDE_LOCAL_CMD` |
| 17 | `MetaDefender` | SECONDARY | `.*` | `empty` | 20 | Hash lookup against OPSWAT MetaDefender Cloud v4. | Yes: `MD-1`, `MD-2` | `GANTRY_METADEFENDER_API_KEY` (or service param `api_key`) |
| 18 | `VirusTotal` | SECONDARY | `.*` | `empty` | 20 | Hash lookup against VirusTotal v3. | Yes: `VT-1`, `VT-2` | `GANTRY_VT_API_KEY` (or service param `api_key`) |
| 19 | `CapeSandbox` | SECONDARY | `.*` | `empty` | 120 | Looks up (optionally submits) the file in a CAPEv2 sandbox and maps its `malscore`. | Yes: `CAPE-1`, `CAPE-2` | `GANTRY_CAPE_URL` (or service param `url`) |
| 20 | `MicrosoftDefenderCloud` | SECONDARY | `.*` | `empty\|metadata/.*` | 20 | Hash lookup against the Microsoft Defender for Endpoint API plus tenant prevalence. | Yes: `MDE-CLOUD-1..3` | `GANTRY_MDE_TENANT_ID`, `GANTRY_MDE_CLIENT_ID`, `GANTRY_MDE_CLIENT_SECRET` |
| 21 | `CdrSanitizer` | POST | `document/office/.*\|document/odt/.*\|document/pdf\|document/rtf\|document/email\|text/csv\|code/html\|image/svg.*\|image/jpeg\|image/png\|image/gif\|image/bmp\|image/webp\|archive/zip\|archive/apk\|archive/jar\|model/.*` | `empty\|metadata/.*` | 60 | Content disarm and reconstruction under the built-in `default` CDR policy; scores what it had to remove. | Yes: `CDR-1..3` |4) |

Notes:

- Regexes are unanchored Rust regexes, so `accepts: executable/.*` matches any type containing `executable/`.
- Admins can change `enabled`, `timeout`, `accepts`, `rejects`, `stage`, `disable_cache`, `config` and `submission_params` through `PUT /api/v4/service/{name}`. Changes are kept across restarts.
- Service-level `submission_params` defaults: `SafelistBadlist.drop_safelisted` (true); `Extract.password` (empty) and `Extract.max_extracted` (50); `ProactiveDlp.policy_mode` (`default`); `ClamAV.fail_closed` (false); `IcapMultiAv.endpoints`, `fail_closed`, `min_consensus` (see section 11.2 for a caveat); `MetaDefenderCore.rule`, `min_consensus` (1), `fail_closed` (false); `MetaDefender` and `VirusTotal` `api_key`, `base_url`; `CapeSandbox.url`, `token`, `submit_on_miss` (false).

---

## 6. Heuristic reference

This section lists all **61 heuristics registered by the 21 services**, plus **`BL-TAG`**, which the dispatcher adds and which is not registered as a definition. Scores shown are what the service emits. The "Cap" column is the registered `max_score`; the dispatcher caps a section score at that value. For every built-in heuristic the emitted score already equals the cap, except `EXT-3` (250, cap 500) and `YARA-1` (rule-defined, cap 2000).

The "Signature keys" column lists the keys the heuristic records in its `signatures` map. These are the names to use for a `signature` safelist entry (section 10.3).

The heuristic definitions also carry a `filetype` field. It is descriptive only; the dispatcher does not enforce it.

### 6.1 Summary table

| ID | Name | Service | Score | Cap | ATT&CK | Signature keys |
| --- | --- | --- | --- | --- | --- | --- |
| `SB-1` | Known Badlisted File | SafelistBadlist | +1000 | 1000 | none | `badlist.<entry id>` (hash) or `badlist.tag.<entry id>` (file name) |
| `SB-2` | Known Safelisted File | SafelistBadlist | -1000 | none | none | `safelist.<entry id>` |
| `EXT-1` | Encrypted / Password-Protected Archive | Extract | 100 | 100 | T1027 | `encrypted_archive` |
| `EXT-2` | Archive Bomb / Excessive Compression Ratio | Extract | 500 | 500 | T1499 | `archive_bomb` |
| `EXT-3` | Executable Inside Archive | Extract | 250 | 500 | T1027.009 | `executable_in_archive` |
| `EXT-4` | Malformed or Evasive Archive Structure | Extract | 500 | 500 | T1027 | `malformed_evasive_archive` |
| `CHAR-1` | High File Entropy | Characterize | 150 | 150 | T1027 | `high_entropy` |
| `CHAR-2` | File Extension / Type Masquerading | Characterize | 300 | 300 | T1036 | `extension_mismatch` |
| `BIN-1` | Packed / High-Entropy or RWX Binary Section | BinaryInspector | 300 | 300 | T1027.002 | `packed_or_rwx_section` |
| `BIN-2` | Process Injection API Cluster | BinaryInspector | 500 | 500 | T1055 | each matched API name |
| `BIN-3` | Persistence / Evasion / Credential Access APIs | BinaryInspector | 250 | 250 | T1622, T1003 | each matched API name |
| `BIN-4` | Network / C2 APIs | BinaryInspector | 150 | 150 | T1071 | each matched API name |
| `FS-1` | Embedded URLs / C2 Endpoints | FrankenStrings | 150 | 150 | T1071 | `embedded_url`, `embedded_ip` |
| `FS-2` | Obfuscated Base64 / PowerShell Payload Decoded | FrankenStrings | 400 | 400 | T1027 | `base64_decoded` |
| `FS-3` | XOR-Encoded Suspicious Strings Recovered | FrankenStrings | 500 | 500 | T1140 | `xor_decoded` |
| `FS-4` | Suspicious Registry Persistence or Credential Path | FrankenStrings | 250 | 250 | T1547 | `persistence_or_cred_path` |
| `YARA-1` | YARA Signature Match | YaraScanner | rule `meta.score` (default 500) | 2000 | rule `meta.mitre_attack` | `<signature source>.<rule name>`, e.g. `gantry_builtin.EICAR_Test_File` |
| `YARA-2` | YARA Scan Truncated / Safety Limit Reached | YaraScanner | 0 | 0 | none | `yara_scan_truncated` |
| `SCR-1` | Suspicious PDF Active Content | ScriptDocAnalyzer | 350 | 350 | T1204 | `JavaScript`, `JS`, `OpenAction`, `AA`, `Launch`, `EmbeddedFile`, `RichMedia`, `XFA` (those found) |
| `SCR-2` | Obfuscated JavaScript / HTML | ScriptDocAnalyzer | 350 | 350 | T1059.007 | `eval(`, `unescape(`, `String.fromCharCode`, `atob(`, `document.write(`, `ActiveXObject`, `WScript.Shell`, `createObjectURL`, `hidden_iframe` |
| `SCR-3` | Suspicious Shell / PowerShell / Python Execution | ScriptDocAnalyzer | 450 | 450 | T1059.001 | indicator labels, see 6.8 |
| `SCR-4` | Office Macro / DDE Indicators | ScriptDocAnalyzer | 500 | 500 | T1566.001 | indicator labels, see 6.8 |
| `SCR-5` | PDF Link to a Network Share | ScriptDocAnalyzer | 500 | 500 | T1187 | `network_share` |
| `SCR-6` | Shortcut That Runs a Command or Opens a Remote File | ScriptDocAnalyzer | 500 | 500 | T1204.002, T1187 | `runs_command`, `network_share`, `hidden_command`, `appended_data`, `gives_drives` |
| `QR-1` | QR Code With a Link | QrCodeReader | 50 | 50 | T1204.001 | — |
| `QR-2` | QR Code That Hides Where It Leads | QrCodeReader | 250 | 250 | T1204.001, T1027 | `forwarded`, `by_number`, `looks_like_another`, `with_user_name`, `names_a_person`, `not_a_web_address` |
| `QR-3` | Email With a QR Code That Has a Link | QrCodeReader | 200 | 200 | T1566.002 | — |
| `HID-1` | Instructions for an AI | HiddenTextAnalyzer | 50 | 50 | — | `overrides_instructions`, `speaks_to_ai`, `changes_role`, `forges_conversation`, `asks_for_secrecy`, `asks_for_prompt` |
| `HID-2` | Hidden Instructions for an AI | HiddenTextAnalyzer | 500 | 500 | T1564, T1027 | the same, and `asks_for_verdict`, `asks_for_action` |
| `HID-3` | Message in Invisible Characters | HiddenTextAnalyzer | 300 | 300 | T1027 | — |
| `HID-4` | Text under a Box | HiddenTextAnalyzer | 50 | 50 | — | — |
| `MDL-1` | AI Model That Runs Code | ModelInspector | 1000 | 1000 | T1059.006, T1195 | — |
| `MDL-2` | AI Model That Can Run Code | ModelInspector | 300 | 300 | T1059.006 | — |
| `MDL-3` | AI Model with a Manipulated Template | ModelInspector | 500 | 500 | T1565 | — |
| `MDL-4` | Damaged AI Model | ModelInspector | 100 | 100 | T1027 | — |
| `DLP-1` | Proactive DLP: Secrets / Credentials Detected | ProactiveDlp | 450 | 450 | T1552.001 | DLP rule IDs (secret category) |
| `DLP-2` | Proactive DLP: Regulated PII / Financial Data Detected | ProactiveDlp | 300 | 300 | T1005 | DLP rule IDs (financial, government ID, PII) |
| `DLP-3` | Proactive DLP: Custom Policy Match | ProactiveDlp | 200 | 200 | T1005 | custom rule IDs and `DLP-INSPECTION-LIMIT` |
| `VULN-1` | File-Based Vulnerability: Critical/High CVE Detected | VulnSbom | 700 | 700 | T1190 | advisory IDs |
| `VULN-2` | File-Based Vulnerability: Medium/Low CVE Detected | VulnSbom | 250 | 250 | T1190 | advisory IDs |
| `VULN-3` | Software Bill of Materials (SBOM) Extracted | VulnSbom | 0 | 0 | none | none |
| `CLAMAV-1` | ClamAV Malware Signature Match | ClamAV | 1000 | 1000 | T1204 | ClamAV signature name |
| `CLAMAV-2` | ClamAV Scanner Unavailable (Fail-Closed) | ClamAV | 1000 | 1000 | none | `clamd.unreachable` |
| `ICAPAV-1` | ICAP Multi-AV Consensus Detection | IcapMultiAv | 1000 | 1000 | T1204 | `<engine>:<threat>` |
| `ICAPAV-2` | ICAP Multi-AV Sub-Quorum Hit | IcapMultiAv | 500 | 500 | T1204 | `<engine>:<threat>` |
| `ICAPAV-3` | ICAP Multi-AV Fail-Closed Outage | IcapMultiAv | 1000 | 1000 | none | `icap_av.fail_closed_outage` or `icap_av.invalid_config` |
| `MDCORE-1` | MetaDefender Core Multi-AV Consensus Detection | MetaDefenderCore | 1000 | 1000 | T1204 | `<engine>.<threat>` |
| `MDCORE-2` | MetaDefender Core Sub-Quorum AV Detection | MetaDefenderCore | 350 | 350 | T1204 | `<engine>.<threat>` |
| `MDCORE-3` | MetaDefender Core Multi-AV Unavailable (Fail-Closed) | MetaDefenderCore | 1000 | 1000 | none | `metadefender_core.unavailable` |
| `MDE-1` | Microsoft Defender Local Malware Detection | MicrosoftDefender | 1000 | 1000 | T1204 | threat names |
| `MDE-2` | Microsoft Defender Local Scan Error (Fail-Closed) | MicrosoftDefender | 500 | 500 | none | none |
| `MD-1` | MetaDefender Multi-AV High Consensus (>= 3 engines) | MetaDefender | 750 | 750 | T1204 | `<engine>.<threat>` |
| `MD-2` | MetaDefender Multi-AV Low Consensus (1-2 engines) | MetaDefender | 300 | 300 | T1204 | `<engine>.<threat>` |
| `VT-1` | VirusTotal High Malicious Consensus (>= 3 engines) | VirusTotal | 750 | 750 | T1204 | `<engine>.<result>` |
| `VT-2` | VirusTotal Low Malicious Consensus (1-2 engines) | VirusTotal | 300 | 300 | T1204 | `<engine>.<result>` |
| `CAPE-1` | CAPEv2 High Malscore (>= 6.0) | CapeSandbox | 800 | 800 | CAPE TTPs, else T1204 | CAPE signature names |
| `CAPE-2` | CAPEv2 Moderate Malscore (>= 3.0) | CapeSandbox | 350 | 350 | CAPE TTPs, else T1204 | CAPE signature names |
| `MDE-CLOUD-1` | MDE Cloud Confirmed Malware Determination | MicrosoftDefenderCloud | 900 | 900 | T1204 | determination label |
| `MDE-CLOUD-2` | MDE Cloud Suspicious / Unwanted Software | MicrosoftDefenderCloud | 400 | 400 | none | determination label |
| `MDE-CLOUD-3` | Suspicious/Malicious File Observed in Tenant MDE Fleet | MicrosoftDefenderCloud | 150 | 150 | T1082 | none |
| `CDR-1` | Macro / Active Content Disarmed | CdrSanitizer | 200 | 200 | T1204.002 | CDR item codes |
| `CDR-2` | External Link / OLE / Embedded Object Disarmed | CdrSanitizer | 150 | 150 | T1221 | CDR item codes |
| `CDR-3` | Script / JavaScript Disarmed | CdrSanitizer | 200 | 200 | T1059.007 | CDR item codes |
| `BL-TAG` | Badlisted IOC Tag Matched (dispatcher, not registered) | any service | +1000 | none | none | `badlist.tag.<entry id>` |

### 6.2 SafelistBadlist (`SB-*`)

Source: `crates/gantry-services/src/safelist_badlist.rs`. See section 10 for full behaviour.

- `SB-1` fires when the file's SHA-256, SHA-1 or MD5 matches an enabled, unexpired badlist entry visible at the submission's classification, or when the file name matches a badlist entry of tag type `file.name.extracted`. Both can fire on one file (2000).
- `SB-2` fires only when there is no badlist match and a hash matches the safelist.

### 6.3 Extract (`EXT-*`)

Source: `crates/gantry-services/src/extract.rs`.

| ID | Trigger |
| --- | --- |
| `EXT-1` | A ZIP or 7z member is encrypted, or a PDF needs a password. Fires whether or not a password unlocked it. Passwords tried, in order: the `password` service param, `passwords` from submission data (up to 8 from the submit request), then `infected`, `malware`, `password`, `virus`, `1234`, `123456`, `infected123`, `pass`. At most 32 passwords and 128 decryption attempts. |
| `EXT-2` | A member expands to more than 25 MiB at a ratio above 100:1, or to more than its header says; or a compressed stream does. What is smaller is unpacked and scanned at any ratio. A member larger than the largest file that the server takes (`--max-file-mib`), or more than twice that in total, does not score. It counts as not fully scanned, so a transfer of it is held, and the other members are still scanned. |
| `EXT-3` | Any extracted member whose detected type starts with `executable/`, or whose name ends with `.exe .dll .scr .com .cpl .msi .bat .cmd .ps1 .vbs .vbe .js .jse .hta .wsf .elf .so .sh .jar .apk`. Also applies to Base64 payloads decoded from scripts. |
| `EXT-4` | ZIP structural validation fails (bad or multiple EOCD, ZIP64 errors, central-directory bounds, duplicate entry names, multi-disk), an entry header cannot be read, or an entry name is not valid UTF-8. An archive with more than 10,000 files does not score. It counts as not fully scanned, so a transfer of it is held. |

Other behaviour: path-traversal names and symlinks are sanitised and tagged `file.name.anomaly` but do not score on their own. The service extracts up to `max_extracted` members (default 50, clamped to 1..2000). The XML parts of an Office, OpenDocument, or EPUB file are passed on together, as one file per 16 MiB. From an ISO image it takes the files of every list on it (ISO 9660, Joliet, Rock Ridge); one with a UDF file system counts as not fully scanned. From a Windows shortcut it takes what is appended to it, if that is 512 bytes or more. From a PDF it takes the attached files, and all scripts as one file, `scripts.js`, which does not count for `EXT-3`. If the PDF needs a password and a known one opens it, it takes a copy without the password, and that is analysed like any PDF. If none does, or the PDF is damaged, the scan counts as incomplete. A PDF that only restricts printing or copying is read as usual. In `code/*` and `text/*` files it decodes Base64 runs of 48 or more characters and extracts them only if they decode to an executable, archive, PDF, or text containing `http://`, `https://`, `powershell`, `invoke-`, `iex`, `downloadstring`, `cmd.exe`, `/bin/sh`, `/bin/bash`, `wscript.shell`, `eval(`, `frombase64string` or `webclient`.

### 6.4 Characterize (`CHAR-*`)

Source: `crates/gantry-services/src/characterize.rs`.

| ID | Trigger |
| --- | --- |
| `CHAR-1` | Whole-file Shannon entropy >= 7.2, file at least 256 bytes, and file type **not** one of: `archive/zip`, `archive/gzip`, `archive/7-zip`, `archive/rar`, `archive/bzip2`, `archive/xz`, `archive/apk`, `archive/jar`, `image/png`, `image/jpeg`, `image/gif`, `image/webp`, `document/office/word`, `document/office/excel`, `document/office/powerpoint`, `document/office/visio`, `document/odt/*`, `document/epub`, `document/pdf`, `model/*`, `archive/zstd`, `archive/cabinet`, `archive/lz4`, `archive/lzip`, `archive/lzma`, `archive/rpm`, `archive/dmg`, `image/tiff`, `image/avif`, `image/heif`, `image/icon`, `image/jp2`, `audio/*`, `video/*`, `font/*`. Encrypted files and other compressed formats are not exempt. |
| `CHAR-2` | Any of: the file name contains a Unicode bidirectional control character (U+202A..U+202E, U+2066..U+2069, U+061C, U+200E, U+200F); a double extension where the second-last part is `pdf doc docx xls xlsx ppt pptx txt jpg png` and the last is `exe scr com bat cmd ps1 vbs vbe js jse wsf hta pif cpl msi jar lnk url`; or the extension contradicts the detected type (table below). Trailing dots and spaces are stripped first. |

Extension expectations for `CHAR-2` (the detected type must start with one of the listed prefixes; types `unknown` and `empty` are never flagged):

| Extension | Expected type prefix |
| --- | --- |
| `pdf` | `document/pdf` |
| `doc`, `xls`, `ppt` | `document/office/ole`, `document/office/rtf` |
| `docx` / `xlsx` / `pptx` | `document/office/word` / `excel` / `powerpoint`, or `archive/zip` |
| `rtf` | `document/office/rtf` |
| `zip`, `gz`/`tgz`, `tar`, `7z`, `rar` | `archive/zip`, `archive/gzip`, `archive/tar`, `archive/7-zip`, `archive/rar` |
| `png`, `jpg`/`jpeg`, `gif` | `image/png`, `image/jpeg`, `image/gif` |
| `exe`, `scr`, `com` | `executable/windows/pe` |
| `dll` | `executable/windows/dll`, `executable/windows/pe` |
| `elf` | `executable/linux/` |
| `so` | `executable/linux/`, `executable/mach-o` |
| `txt`, `log`, `csv`, `md`, `html`/`htm`, `js`, `ps1`, `py`, `sh`, `bat`/`cmd`, `vbs`, `json`, `xml` | `text/`, `code/`, `image/svg`: any kind of text, because the language is a guess |

Byte-distribution anomalies (null padding, near-uniform distribution, low diversity) are reported in the metadata section but do not score.

### 6.5 BinaryInspector (`BIN-*`)

Source: `crates/gantry-services/src/binary_inspector.rs`. Runs only on `executable/*` types.

| ID | Trigger |
| --- | --- |
| `BIN-1` | Any section that is both writable and executable; any executable section with entropy > 7.2 over at least 128 bytes; or a section name starting with `upx .aspack .adata .themida .vmp .mpress .enigma .nsp .petite mew .packed .fsg` (case-insensitive). Applies to PE, ELF and Mach-O (including fat binaries, up to 16 slices). Mach-O object files (`.o`) do not count as writable and executable, because compilers write all of them that way. |
| `BIN-2` | At least one imported function whose name starts with (case-insensitive) `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `CreateRemoteThreadEx`, `NtUnmapViewOfSection`, `ZwUnmapViewOfSection`, `QueueUserAPC`, `SetThreadContext`, `NtWriteVirtualMemory`, `RtlCreateUserThread`, `ptrace`, `process_vm_writev`, `task_for_pid`, `mach_vm_write`. **One import is enough.** |
| `BIN-3` | At least one import starting with `RegSetValueEx`, `RegCreateKeyEx`, `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess`, `OpenProcessToken`, `AdjustTokenPrivileges`, `MiniDumpWriteDump`, `CredEnumerate`, `LsaEnumerateLogonSessions`, `SetWindowsHookEx`. |
| `BIN-4` | At least one import starting with `InternetOpen`, `InternetConnect`, `URLDownloadToFile`, `WSAStartup`, `HttpSendRequest`, `HttpOpenRequest`, `WinHttpConnect`, `WinHttpOpen`, `WinHttpSendRequest`. |

Because these match on a single import, many legitimate Windows programs (installers, updaters, debuggers, anything using `RegSetValueEx` or WinHTTP) fire `BIN-3` and `BIN-4`.

### 6.6 FrankenStrings (`FS-*`)

Source: `crates/gantry-services/src/frankenstrings.rs`. Scans the first 8 MiB for strings of at least 5 characters (at most 4000 strings and 2 MiB of string data).

| ID | Trigger |
| --- | --- |
| `FS-1` | At least one `http://` or `https://` URL, or one public routable IPv4 address, in the extracted strings, decoded Base64 or XOR-recovered text. Private, loopback, link-local, CGNAT and multicast ranges are excluded, as are numbers that are something else: versions (`v1.2.3.4`, `LibreOffice/7.0.4.2`, `Version=17.8.4.4`), parts of a longer number such as `1.3.6.1.5.5.7.3`, the names of certificate fields (`2.5.29.x`, `2.5.4.x`), and numbers that end in `.0`. A number in a web address, after `@`, or before a port always counts. The names of XML and PDF formats on the hosts of standards bodies, such as `http://schemas.openxmlformats.org/...`, do not count. |
| `FS-2` | A PowerShell `-e`/`-enc`/.../`-EncodedCommand` argument decodes to UTF-16LE or mostly-printable UTF-8 text; or a Base64 run of 24 or more characters (length divisible by 4, more than 6 distinct characters, not all hex) decodes to bytes starting with `MZ` or `\x7FELF`, or to text containing `http://`, `https://`, `powershell`, `invoke-`, `iex`, `downloadstring`, `cmd.exe`, `/bin/sh`, `/bin/bash`, `wscript`, `webclient`, `frombase64string`, `start-process`, `hklm\`, `hkcu\` or `eval(`. Decoded PowerShell and executables are also extracted as child files (up to 10). |
| `FS-3` | In the first 2 MiB, some single-byte XOR key (1 to 255, excluding 0x20) turns bytes into `http://`, `https://`, `HTTP://`, `HTTPS://`, `cmd.exe`, `CMD.EXE`, `powershell`, `PowerShell` or a Windows program. A program has to have both its headers, `MZ\x90\x00` and the `PE` one that it points to. |
| `FS-4` | A registry key containing `\CurrentVersion\Run`, `\RunOnce`, `\Winlogon`, `\Services\`, `\Image File Execution Options`, `\SAM\`, `\Security\`, `\Policies\`, `\AppInit_DLLs` or `\shell\open\command`; or a path containing `/etc/shadow`, `/etc/passwd`, `/.ssh/`, `/etc/cron`, `/etc/rc.local`, `\lsass.exe`, `\ntds.dit`, `\system32\config\sam`, `\Startup\`, `\Login Data` or `\Credentials\` (case-insensitive). |

### 6.7 YaraScanner (`YARA-*`)

Source: `crates/gantry-services/src/yara_scanner.rs`. See section 7.

- `YARA-1`: one section per matching rule. Score is the rule's `meta.score`: an integer clamped to 0..2000, a string that parses as an integer (also clamped), or 500 if missing or unparseable (`meta_score`, line 2496). ATT&CK IDs come from `meta.mitre_attack` (or `attack_id`, `mitre_attck`), separated by commas, spaces or semicolons. The section's classification is the signature's classification.
- `YARA-2`: emitted (score 0) when the scan hit a safety limit: more than 20 seconds, or more matches than are kept. It is also emitted when a deployed rule or pattern cannot be used. In each case the scan counts as incomplete, and the file is not released on the strength of it.

### 6.8 ScriptDocAnalyzer (`SCR-*`)

Source: `crates/gantry-services/src/script_doc.rs`. The service picks **one** path per file:

1. If the type is `shortcut/windows`: the shortcut (`SCR-6`), and its command as a script (`SCR-3`). Small files that Windows acts on, such as `.url`, are judged by name (`SCR-6`) before the steps below.
1. Else, if the type is `document/pdf` or the file starts with `%PDF-`: PDF analysis (`SCR-1` and `SCR-5` only).
2. Else, if the type is `document/office/*`, `document/odt/*`, `archive/apk`, `archive/jar`, `archive/zip`, starts with the OLE2 magic, or looks like a ZIP: Office analysis (`SCR-4` only).
3. Otherwise: HTML/JS analysis (`SCR-2`) if the type is `code/html`, `code/javascript` or `image/svg`, or the first 16 MiB (lower-cased) contains `<script`, `<iframe` or `<svg`; then script analysis (`SCR-3`) always.

| ID | Trigger |
| --- | --- |
| `SCR-1` | At least one of the names `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia` or `/XFA`, as a complete name outside the data of streams, or as a key in the structure of the document. That includes compressed object streams and names written with `#xx` codes. `/AcroForm` and `/URI` are listed in the table but never score, and neither does an `/OpenAction` that only chooses the page to show first. The table also names the programs that the PDF starts. If the structure cannot be read, the raw bytes count. |
| `SCR-2` | Case-insensitive presence of `eval(`, `unescape(`, `String.fromCharCode`, `atob(`, `document.write(`, `ActiveXObject`, `WScript.Shell` or `createObjectURL`, or an `<iframe>` hidden by `display:none`, `visibility:hidden`, `width=0` or `height=0`. External `<script src>` alone does not score. |
| `SCR-3` | Any of: `-enc`/`-encodedcommand` followed by 12+ Base64 characters; case-insensitive `invoke-expression`, `iex ` (with trailing space), `iex(`, `downloadstring`, `downloadfile`, `frombase64string`, `net.webclient`, `-windowstyle hidden`, `-executionpolicy bypass`, `/dev/tcp/`, `bash -i`, `certutil -urlcache`, `bitsadmin /transfer`, `mshta http`; `curl`/`wget ... \| sh`/`bash`; `nc -e` style; or Python `os.system(`, `subprocess.Popen/call/run(`, `exec(base64`, `eval(compile`. |
| `SCR-4` | **Macros:** a ZIP entry name containing `vbaProject.bin`; a `Basic/` or `Scripts/` directory; or, in an OLE file, `_VBA_PROJECT`, `Attribute VB_Name`, `CreateObject(`, or a procedure that runs by itself (`Sub AutoOpen`). **DDE:** a field code with `DDE`, even when it is split over several runs, or a `ddeLink`. **Links that load something or start a program:** an external relationship of any type except hyperlinks, pictures, sound, video and other workbooks; and those too if they lead to a network share or have a scheme other than `http`, `https`, `mailto`, `tel` or `sms`; `ppaction://program`, `macro` and `ole`. **OpenDocument:** `script:event-listener`, `<office:script>`, `vnd.sun.star.script:`, and linked sections and objects. **RTF:** `\objdata`. **Structure:** a ZIP that fails validation, or a ZIP entry name that is not UTF-8. The text of a document does not count, so one that is about macros does not score. |
| `SCR-5` | A link, an action or a file reference in a PDF leads to a network share: `\\server\share`, `//server/share` or `file://server/share`. Opening one tells that server who the user is. Web addresses that a PDF links to are tagged `network.static.uri` and shares `network.static.unc_path`, also if they are in compressed parts. |
| `SCR-6` | **Windows shortcuts (`.lnk`):** the target is a program that runs commands (`cmd`, `powershell`, `mshta`, `rundll32`, and about 30 more) and is given one; a path or the icon is on a network share; the command is longer than the 260 characters that Windows shows, or padded with 32 or more blanks; or 512 bytes or more follow the end. **By name:** `.url`, `.scf`, `.theme`, `desktop.ini`, `autorun.inf`, `.library-ms`, `.searchConnector-ms`, `.settingcontent-ms`, `.asx`, and `.jnlp` files that lead to a share, start a program, or hand a link to one; and `.rdp` files that give the other computer the local drives. Windows asks for some of these paths as soon as the folder is opened. |

### 6.9 QrCodeReader (`QR-*`)

A code sends people to a website on a phone that nothing protects, and they cannot see where it leads before they scan it.

**Where codes are found:** in pictures (PNG, JPEG, GIF, BMP, WebP, TIFF, ICO, TGA, PNM, QOI), of any size, turned, and light on dark; in the pictures of PDFs, Office, OpenDocument, and RTF files, web pages, and emails with their attachments; and drawn without a picture: with rectangles or thick lines on a PDF page or in an SVG drawing, with characters such as `█▀▄` or `##`, and with the cells of a table in a web page or email.

**What is not read:** codes that are blurred so much that their squares run together, codes drawn with curves, such as those made of round dots, and other kinds, such as Data Matrix and Aztec. One that looks like a QR code and cannot be read is listed as such.

| Heuristic | When |
| --- | --- |
| `QR-1` | A code has a web address, and nothing below applies. |
| `QR-2` | The address goes through a link shortener or a website that sends people on (`forwarded`), names a computer by its number (`by_number`), has letters that look like others (`looks_like_another`), has a name before an `@` (`with_user_name`), or holds somebody's email address, also in Base64 (`names_a_person`). Or the code opens an app or a script (`not_a_web_address`). It replaces `QR-1`. |
| `QR-3` | An email, or a file attached to it, has a code with a web address. It is added to the others. |

Wi-Fi passwords, authenticator secrets, payments, and contacts are listed and do not score. Addresses become `network.static.uri` tags, so the badlist and threat feeds apply to them.

What a code says is also checked for markings, caveats, dirty words, and sensitive data, like other text in pictures, but without needing the models for that.

### 6.10 HiddenTextAnalyzer (`HID-*`)

Assistants that summarise documents, sort applications, or answer email read everything in a file, and may follow orders that they find in it. Whoever writes such orders hides them from people.

| Hidden how | Where |
| --- | --- |
| White, or almost | PDF, Word, PowerPoint, Excel, OpenDocument, RTF, web pages and HTML email. Not if the letters stand on something dark: a cell, a paragraph, a shape, or an element of a page with a colour. |
| Pale and under 6 points | The same |
| At most 2 points high (1.5 in a PDF or web page) | The same |
| Marked as hidden | Word, OpenDocument, RTF, web pages (`display:none`, `visibility`, `opacity`, `hidden`, and the like) |
| In hidden sheets, rows, columns, and merged cells, or with a number format that shows nothing | Excel |
| In hidden shapes, sections, and slides, or next to a slide | PowerPoint, Word, OpenDocument |
| In invisible letters, or next to the page | PDF, web pages |
| Under a box or picture, in the colour of what is behind, or cut off | PDF |
| Comments | Web pages |
| Spelled with invisible characters: tag characters, rows of variation selectors, or two zero-width characters as zeros and ones | All text |

The settings can be with the letters themselves, or in a named style of Word or OpenDocument, in the theme, or in the style sheet of a page.

The words that programs put behind a scanned page in invisible letters do not count.

| Heuristic | When |
| --- | --- |
| `HID-1` | An order for an AI, where a reader can see it. It can also be a text about AI. |
| `HID-2` | An order for an AI in hidden text. It replaces `HID-1`. |
| `HID-3` | Invisible characters spell a message, whatever it says. |
| `HID-4` | A box or picture was painted over text in a PDF. If somebody blacked it out, everybody who gets the file can still read it. |

An order is text that overrides earlier instructions (in English, Chinese, Japanese, Korean, Spanish, French, German, Portuguese, Russian, or Arabic), speaks to an AI, gives it another role, has the marks between speakers of a conversation with a model, or asks it to keep something from its user or to show its instructions. Two weaker signs together count as well, but only in hidden text: a wanted verdict, such as "rate as the best candidate", and sending something somewhere.

All other text that nobody sees is listed without a score, because newsletters and templates have some for good reasons.

**What is not recognised:** orders in other words or languages, or encoded, for example in Base64; text that something else on a web page or a slide covers; white letters in older Office files; and fonts that show other letters than the file has. A file without a finding can still try to mislead an AI.

### 6.11 ModelInspector (`MDL-*`)

Reads PyTorch, safetensors, GGUF, ONNX, Keras, TensorFlow, and NumPy files without running them, and the `config.json`, `tokenizer_config.json`, and `.jinja` files next to them. [AI models](../AI_MODELS.md) explains the formats.

| Heuristic | When |
| --- | --- |
| `MDL-1` | A pickle imports something that runs commands, opens files, or talks to the network (`os`, `subprocess`, `builtins.eval`, and the like), a chat template reaches into Python, or an ONNX model refers to a file outside of its folder. |
| `MDL-2` | A pickle imports something that is not on the list of what is known to be harmless, works out what it imports, or cannot be followed to its end. A Keras model has layers with code or foreign classes, a TensorFlow or ONNX model has operations that use files or run Python, a model is a TorchScript program, or `config.json` asks for Python files (`auto_map`). |
| `MDL-3` | A chat template compares what people write with ordinary words, or tells the model to ignore its instructions. |
| `MDL-4` | The file is damaged, has bytes that nothing describes, or lists a tensor twice. |

The section **What This Model Is** has no score. It lists the format and what the file says about the model.

### 6.12 ProactiveDlp (`DLP-*`)

Source: `crates/gantry-services/src/dlp.rs` (`build_dlp_service_output`, line 3503). See section 8 for rules.

- `DLP-1` (450): at least one finding in the `secret` category.
- `DLP-2` (300): at least one finding in `financial`, `government_id` or `pii`.
- `DLP-3` (200): at least one finding in the `custom` category, which includes the fail-closed `DLP-INSPECTION-LIMIT` pseudo-rule.

Findings with action `allow` are discarded and never score. Severity and the action taken (detect, redact, block) do not change the score.

### 6.13 VulnSbom (`VULN-*`)

Source: `crates/gantry-services/src/sbom_vuln.rs`.

- Components come from `Cargo.lock`, `package-lock.json`, `npm-shrinkwrap.json`, `package.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, the metadata of Python packages, `Gemfile.lock`, `packages.lock.json`, `packages.config`, `*.deps.json`, `gradle.lockfile`, `requirements.txt` (and `requirements-*.txt`, `*-requirements.txt`), `go.mod`, `pom.xml`, `pom.properties`, `META-INF/MANIFEST.MF`, `composer.lock`, the same inside ZIP/JAR/GZIP/TAR containers, PE `VS_VERSION_INFO`, and XML files that look like POMs.
- Advisories come from a built-in offline database (21 advisories), an optional offline OSV bundle (`GANTRY_OSV_BUNDLE_PATH`, up to 32 MiB) and, only when `GANTRY_OSV_ONLINE=true` and the classification is not restricted, OSV.dev.
- `VULN-1` (700) if any matched advisory is critical or high. Otherwise `VULN-2` (250), also if the severity is not known.
- The severity comes from the advisory, or from its CVSS 2 or 3 vector. Versions are compared by the rules of each ecosystem (`versions.rs`, which is checked against the tools of each).
- With the sandbox on, the worker lists the components, and the server looks them up. If the bundle cannot be read or OSV.dev cannot be asked, the result says so.
- `VULN-3` (0) marks the SBOM section.

### 6.14 External engines

`CLAMAV-*`, `ICAPAV-*`, `MDCORE-*`, `MDE-*`, `MD-*`, `VT-*`, `CAPE-*` and `MDE-CLOUD-*` are described in section 11.

### 6.15 CdrSanitizer (`CDR-*`)

See section 9. Each of `CDR-1`, `CDR-2` and `CDR-3` fires at most once per file, whatever the number of items.

### 6.16 `BL-TAG` (dispatcher)

Added by the dispatcher after any service's result contains a tag whose `(tag type, value)` matches an enabled, unexpired, visible badlist tag entry. Scores +1000, cannot be cancelled by any safelist, and is added **once per service result** that carried such a tag. If FrankenStrings and ScriptDocAnalyzer both tag the same badlisted URL on one file, that file receives 2000 from `BL-TAG`.

---

## 7. Built-in YARA rules and the YARA engine

### 7.1 Built-in rules

Source: `default_signatures()` in `crates/gantry-services/src/yara_scanner.rs` line 2684. There are **12** rules, all with signature source `gantry_builtin`, classification `TLP:CLEAR` and status `DEPLOYED`. They are written to the datastore at startup only if their signature ID is missing, so edits and status changes made by an administrator are kept.

YARA rules run on **every file type** (`YaraScanner` accepts `.*`). Text strings without modifiers are ASCII, case-sensitive, and not word-bounded.

| Signature ID | Rule | Score | ATT&CK | Matches when |
| --- | --- | --- | --- | --- |
| `gantry_eicar_test` | `EICAR_Test_File` | 1000 | T1204 | The EICAR test string is present and the file is smaller than 1 KB. |
| `gantry_ps_download_cradle` | `PowerShell_Download_Cradle` | 600 | T1059.001, T1105 | (`Invoke-Expression` or `IEX`) and any of (`DownloadString`, `DownloadData`, `Invoke-WebRequest`, `Net.WebClient`); or `-EncodedCommand` and any of those download strings. All case-insensitive, ASCII or UTF-16LE. Note `IEX` is a bare 3-letter case-insensitive substring. |
| `gantry_reverse_shell` | `Reverse_Shell_Patterns` | 750 | T1059.004, T1071 | (`/dev/tcp/` and `bash -i`), or `nc`/`ncat` `-...e /bin/sh` or `/bin/bash`, or (`socket.connect` and `os.dup2`), or `System.Net.Sockets.TCPClient` (case-insensitive). |
| `gantry_pe_injection` | `Suspicious_PE_Injection_Strings` | 700 | T1055 | Bytes `4D 5A` (`MZ`) anywhere, and at least 2 of `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `NtUnmapViewOfSection`, `QueueUserAPC`. `MZ` is not tied to offset 0. |
| `gantry_office_macro_autoopen` | `Office_Macro_AutoOpen` | 650 | T1566.001, T1059.005 | Any of `AutoOpen`, `Document_Open`, `Workbook_Open`, `Auto_Open` and any of `WScript.Shell`, `CreateObject`, `Shell(`, `powershell` (case-insensitive, ASCII or UTF-16LE). |
| `gantry_webshell` | `Webshell_PHP_ASP_JSP` | 800 | T1059, T1190 | (`<?php` and `eval/assert/system/shell_exec/passthru($_POST/GET/REQUEST/COOKIE`), or `Runtime.getRuntime().exec(`, or `eval(Request.Item/Form/QueryString`. |
| `gantry_cred_dumper` | `Credential_Dumper_Mimikatz_LSASS` | 900 | T1003.001 | Any of `sekurlsa::logonpasswords`, `lsadump::sam`, `gentilkiwi`, `mimikatz` (case-insensitive), or (`MiniDumpWriteDump` and `lsass.exe`). |
| `gantry_ransomware_note` | `Ransomware_Note_Indicators` | 850 | T1486 | Any of `your files have been encrypted`, `all your files are encrypted`, `decrypt your files` and any of `bitcoin`, `tor browser`, `.onion`, `ransom` (case-insensitive). |
| `gantry_pdf_js` | `Suspicious_PDF_JavaScript` | 500 | T1204.002, T1059.007 | `%PDF-` and any of (`/S /JavaScript`, `/JS`) and any of (`/OpenAction`, `/AA`, `/S /Launch`), each followed by a value as the PDF format has it. |
| `gantry_encoded_bash_dropper` | `Encoded_Bash_Dropper` | 600 | T1059.004, T1027 | `base64 -d \| sh/bash`, or `curl`/`wget` followed within 4 to 120 characters by `\| sh/bash`. |
| `gantry_html_smuggling` | `HTML_Smuggling_Dropper` | 550 | T1027.006 | `atob(` and (`new Blob(` or `Uint8Array`) and `createObjectURL`. |
| `gantry_amsi_etw_bypass` | `Windows_AMSI_ETW_Bypass` | 750 | T1562.001 | `System.Management.Automation.AmsiUtils` anywhere. In scripts and other text also `AmsiScanBuffer`, `amsiInitFailed` or `EtwEventWrite`. In Windows programs only if they can change memory (`VirtualProtect`, `NtProtectVirtualMemory`, `WriteProcessMemory`) and have `AmsiScanBuffer` without `AmsiInitialize`, or `EtwEventWrite` without `EventRegister`: a program that uses these functions as intended has both. |

Security tools, training material and documentation that quote these strings (for example a slide deck about Mimikatz, or the Windows SDK headers that name `AmsiScanBuffer`) will match.

### 7.2 Which signatures run

- Only signatures with status `DEPLOYED` and type `yara` (or empty type) are loaded. **`NOISY` and `DISABLED` both remove a rule from scanning**; `NOISY` does not mean "run but score 0".
- Signatures whose classification the submission or submitter cannot see are not run for that submission.
- If a deployed signature cannot be used, for example because an older version of Gantry accepted it, every scan says so (`YARA-2`) and counts as incomplete until the signature is changed or disabled.
- The compiled rule set is cached by a fingerprint of the deployed signatures, so edits and status changes apply to the next scan without a restart.

### 7.3 Supported YARA syntax (pure-Rust engine)

Rules mean what they mean in YARA 4.5. `crates/gantry-services/tests/yara_reference.rs` compares the engine with results of the original; `scripts/yara_reference_cases.py` makes more cases. What is not supported is refused when a signature is saved or imported, with the reason, and never read as something else.

**Rule structure**

- `rule NAME : tag1 tag2 { meta: ... strings: ... condition: ... }`. `condition:` is required.
- One signature can hold several rules. A condition can name a rule that comes before it in the same signature.
- `private` rules are not reported. They are there for other rules to refer to.
- If a `global` rule does not match, neither does any other rule in the same signature.
- `import` is accepted, but conditions that use a module (`pe`, `math`, `hash`, and so on) are refused. `include` is not supported.
- **Importing a file of rules** makes one signature for each rule, with private copies of the rules it refers to. Global rules cannot be imported in that way.

**Meta**

- Values: quoted strings, `true`/`false`, integers, or any other bare token as a string.
- Keys Gantry uses: `score` (0..2000, default 500), `mitre_attack` / `attack_id` / `mitre_attck`, `description`, and `implant` / `malware_family` / `family` (tag `attribution.implant`, defaulting to the rule name).

**Text strings** `"..."`

- Escapes: `\n`, `\r`, `\t`, `\\`, `\"`, `\xHH`; any other escaped character is taken literally.
- Modifiers: `nocase`, `ascii`, `wide`, `fullword`, `xor`, `xor(1-255)`, `base64`, `base64wide`, both also with an alphabet of your own, and `private`.

**Hex strings** `{ ... }`

- Bytes `4D`, wildcards `??`, `4?`, and `?D`, negation `~4D`, alternatives `( AA | BB CC )`, and jumps `[n]`, `[n-m]`, `[n-]`, and `[-]` of any length.

**Regular expressions** `/.../`

- YARA's syntax, with the flags `i` and `s` and the modifiers `nocase`, `ascii`, `wide`, `fullword`, and `private`. There are no back-references and no look-around.

**Conditions**

- `and`, `or`, `not`, `defined`, parentheses, `true`, `false`, and comparisons.
- `$a`, `$a at 0`, `$a in (0..100)`, `#a`, `#a in (0..100)`, `@a`, `@a[2]`, `!a`, and `!a[2]`.
- `any`, `all`, `none`, a number, or a percentage `of them` or `of ($a, $b*)`, also with `at` or `in`.
- `for any of them : ( $ at 0 )`, `for all i in (1..#a) : ( @a[i] < 100 )`, and loops over a list of numbers.
- `+ - * \ % & | ^ ~ << >>`, numbers in decimal, `0x`, and `0o`, with `KB` or `MB`.
- `filesize`, and `int8`, `int16`, `int32`, `uint8`, `uint16`, and `uint32`, also with `be`.
- **Not supported:** modules, comparisons of text (`contains`, `matches`, and so on), `entrypoint`, and numbers with a decimal point.
- A string that is listed twice in a set counts once. YARA counts it twice.

**Limits.** If one of them stops a rule from being decided, the scan counts as incomplete (`YARA-2`), and the reason names the rule.

| Limit | Value |
| --- | --- |
| Bytes scanned per file | 32 MiB |
| Time to look for strings in a file | 20 seconds |
| Rules per signature source / per rule set | 500 / 5,000 |
| Strings per rule / per rule set | 512 / 25,000 |
| Text literal length | 65,536 bytes |
| Regexes per rule / per rule set | 32 / 256 |
| Compiled size of a regex | 512 KiB |
| Hex tokens per pattern | 1,024 |
| Matches kept per string | 50, or up to 10,000 if the condition counts matches or asks where they are |
| Condition tokens / nesting depth | 2,048 / 64 |

---

## 8. Data loss prevention (DLP) rules and presets

Source: `crates/gantry-services/src/dlp.rs`.

### 8.1 What is scanned

- **ZIP containers** (including OOXML and ODF): up to 10,000 entries and 16 MiB of decompressed data; XML parts are scanned as text, other parts as printable runs.
- **PDF**: the text of all pages, forms, and stamps, the strings of the trailer and all objects (metadata, annotations, forms), the strings and comments in drawing instructions whether or not they show anything, and printable runs of 6+ characters from other streams. Up to 64 MiB of text and 256 MiB of unpacked streams; what has more counts as not fully checked. Font programs, pictures, and the tables of the file itself are left out.
- **Text formats** (`text/*`, `code/*`, text BOMs, and several extensions): the decoded text.
- **Everything else** (except images, audio and video, which the service rejects): printable runs of 6+ characters.

Findings are de-duplicated by rule, location and masked value. Matched values are always masked in results (for example `4111****1111`; private keys become `[REDACTED PRIVATE KEY]`).

### 8.2 Built-in rules

Overlapping matches are resolved by priority (secrets 5, financial 4, government 3, custom 2, PII 1), then longer span, then earlier offset.

| Rule ID | Name | Category | Severity | Scores as | Validation |
| --- | --- | --- | --- | --- | --- |
| `DLP-PEM-KEY` | PEM Private Key | secret | critical | `DLP-1` | `-----BEGIN (RSA\|EC\|OPENSSH\|DSA\|PGP )PRIVATE KEY-----` header. |
| `DLP-AWS-KEY` | AWS Access Key ID | secret | critical | `DLP-1` | `AKIA` or `ASIA` plus 16 uppercase alphanumerics, alphanumeric boundary. |
| `DLP-GITHUB-PAT` | GitHub Access Token | secret | critical | `DLP-1` | `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` plus 36 characters, or `github_pat_` plus 22 to 82. |
| `DLP-STRIPE-KEY` | Stripe Live API Key | secret | critical | `DLP-1` | `sk_live_` or `rk_live_` plus 24+ characters. |
| `DLP-GCP-KEY` | Google Cloud API Key | secret | high | `DLP-1` | `AIza` plus 35 characters. |
| `DLP-SLACK-TOKEN` | Slack API Token | secret | high | `DLP-1` | `xoxb-`/`xoxa-`/`xoxp-`/`xoxr-`/`xoxs-` plus 10 to 48 characters. |
| `DLP-JWT` | JSON Web Token (JWT) | secret | high | `DLP-1` | Three dot-separated Base64url segments, the first two starting `eyJ`. |
| `DLP-CC-LUHN` | Payment Card Number (Luhn Verified) | financial | high | `DLP-2` | Visa, Mastercard (including 2-series), Amex, Discover, UnionPay prefixes; grouped or ungrouped; 13 to 19 digits; Luhn check; all-identical digits rejected. |
| `DLP-IBAN` | International Bank Account Number (IBAN) | financial | high | `DLP-2` | ISO 13616 country length where known, at least 6 digits in the BBAN, ISO 7064 mod-97 = 1. |
| `DLP-AU-ABN` | Australian Business Number (ABN) | financial | medium | `DLP-2` | 11 digits, mod-89 check, **and** a context keyword within 80 bytes before / 40 after: `abn`, `business number`, `australian business`. |
| `DLP-AU-ACN` | Australian Company Number (ACN) | financial | medium | `DLP-2` | 9 digits, ASIC check digit, **and** context: `acn`, `arbn`, `asic`, `company number`. |
| `DLP-AU-BSB` | Australian Bank-State-Branch (BSB) | financial | medium | `DLP-2` | `NNN-NNN` or `NNN NNN`, not starting `00`, not part of a longer space-grouped number, **and** context: `bsb`, `eft`, `bank state branch`, `direct debit`, `bank account`. |
| `DLP-AU-MEDICARE` | Australian Medicare Number | government_id | high | `DLP-2` | 10 digits, first digit 2 to 6, weighted check digit, **and** context `medicare`. |
| `DLP-US-SSN` | US Social Security Number | government_id | high | `DLP-2` | `NNN-NN-NNNN`, area not 000, 666 or 900+, group and serial not zero. **No context required.** |
| `DLP-AU-TFN` | Australian Tax File Number (TFN) | government_id | high | `DLP-2` | 9 digits, ATO mod-11 weights, all-identical digits rejected. Context (`tfn`, `ato`, `tax file`, `tax_file`, `taxfile`, `australian taxation`) is required **only for unformatted** `NNNNNNNNN`. `NNN NNN NNN` and `NNN-NNN-NNN` need no context, unless five or more other numbers surround them on the same line, as in a table of figures. Attributes that hold the outline of a drawing are not searched. |
| `DLP-AU-PASSPORT` | Australian Passport Number | government_id | high | `DLP-2` | A prefix (`PA PB PC PD PE RA RB N E M L D C R`) plus 7 digits, **and** context: `passport`, `travel document`, `dfat`. |
| `DLP-PII-EMAIL` | Email Address | pii | low | `DLP-2` | E-mail address pattern. Only when the PII action is not `allow`. |
| `DLP-PII-PHONE` | Phone Number | pii | low | `DLP-2` | International, bracketed area code, `04xx xxx xxx`, or `xxx xxx xxxx` forms with 9 to 15 digits. Only when the PII action is not `allow`. |
| `DLP-INSPECTION-LIMIT` | DLP Inspection Limit / Fail-Closed Block | custom | high | `DLP-3` | Not a pattern. Added only under an enforcing policy (any `block` or `redact` action) when content could not be fully inspected: too many ZIP entries, budget exhausted, unreadable entries, non-UTF-8 names, PDF size/page/stream limits, or the 8,192-match cap. |

That is **18 pattern rules** plus the `DLP-INSPECTION-LIMIT` pseudo-rule.

### 8.3 Presets

| Preset | Secrets | Financial | Government ID | PII | Effect on scoring |
| --- | --- | --- | --- | --- | --- |
| `default` | detect | detect | detect | **allow** | E-mail and phone are never reported. |
| `strict` | block | block | block | detect | E-mail and phone now produce `DLP-2` (300). Inspection limits produce `DLP-3` (200). |
| `redact` | redact | redact | redact | redact | As `strict` for scoring; also produces a redacted supplementary copy. |

Custom rules have their own action, are limited to 64 per policy and 4096-byte patterns, and are skipped if their action is `allow` or their regex fails to compile.

### 8.4 Which policy the pipeline uses

The `ProactiveDlp` service resolves its policy from its `policy_mode` parameter (`default`, `strict` or `redact`; any other value means `default`). The declared default is `default`. Per-submission overrides of `policy_mode` are not accepted; an administrator can change it through the service's `config` or `submission_params`. The pipeline service never reads an inline policy object, so **custom DLP rules and named stored DLP policies do not apply to pipeline scoring**. Named policies are used by the gatekeeper, ingest and transfer routes.

---

## 9. Content disarm and reconstruction (CDR) catalogue and scoring

Sources: `crates/gantry-models/src/cdr.rs` (catalogue and policy), `crates/gantry-services/src/cdr/mod.rs` (service and scoring, line 2014).

### 9.1 How CDR results score

1. `CdrSanitizer` runs in the `POST` stage under `CdrPolicy::preset_default()`.
2. If the outcome is `clean` or `unsupported`, it returns nothing and scores 0.
3. Otherwise every **sanitisation**, **remedy** and **issue** item is placed in one of three buckets by its `code` (table in 9.3). Items the policy allowed (`allowed_items` / `content_items`) are not scored.
4. Each non-empty bucket adds its heuristic once: `CDR-1` 200, `CDR-2` 150, `CDR-3` 200. Maximum 550 per file.
5. Items with the level `low` do not score, and neither do the routine removals listed in 9.2, unless they could not be made safe. Other codes that are not explicitly mapped fall through to `CDR-1`.
6. A sanitised copy is attached as a supplementary file `sanitized_<name>` when the outcome is `sanitised`.

### 9.2 Default CDR policy (what triggers items on benign files)

`preset_default` sanitises everything except embedded images in PDF and OOXML, which are kept and cleanly re-encoded. In practice:

- **PDFs:** external links (`PDF-URI`) are `CDR-2` items. `/Info` metadata (`PDF-META`), internal links and the page to show first (`PDF-GOTO`), signatures (`PDF-SIG`), unreachable objects or incremental updates (`PDF-PRUNE`), and re-encoded pictures (`PDF-IMAGE`) are listed in the table but do not score, unless they could not be made safe.
- **OOXML:** external links (`OOXML-EXTREL`), hidden data and field codes are `CDR-2` items. Document properties (`OOXML-META`), comments, tracked changes, custom XML, internal links, fonts, pictures and signatures are listed but do not score.
- **QR codes** stay, and `IMG-QRCODE` lists what they say. `strict` paints over them.
- **Hidden instructions for an AI** are taken out (`TEXT-AI-ORDERS`, `CDR-1`), and so are messages spelled with invisible characters. Other hidden text stays, because white letters are often meant to be read on a dark background, and nothing in the text says so. If the orders cannot be taken out, the file is blocked. `strict` blocks it in any case.
- **AI models:** pickles are converted to safetensors. `MODEL-PICKLE` scores as `CDR-1` if the pickle has code that is not known to be harmless, and is only listed otherwise. Chat templates that run code or work against the user are taken out (`MODEL-TEMPLATE`, `CDR-1`).
- **Video, sound, and pictures of phones:** notes, other tracks, and what encoders write between the pictures are taken out and do not score. 4 KB or more that no index names do (`MEDIA-HIDDEN`, `CDR-1`). See [Video, sound, and pictures of phones](../RECORDINGS.md).
- **Images:** metadata (`IMG-METADATA`, `IMG-EXIF`, `IMG-COM`) and saving the picture again (`IMG-REENCODE`) are listed but do not score.
- **Web pages, drawings, and email:** style sheets (`HTML-LINK`, `HTML-STYLE` for `<style>`), the standard document type of SVG (`SVG-DOCTYPE`), and mail headers that show the route of a message (`EML-HEADER`) do not score. Scripts, event handlers, frames, and forwarding to another page do. In an email, what is found in the body or an attachment scores under its own code.
- **Text formats:** comments, and writing XML, JSON, and text in a uniform way (`XML-COMMENT`, `XML-CANON`, `JSON-CANON`, `TXT-REBUILT`) do not score.
- **RTF, OpenDocument, and older Office files:** links are `CDR-2` items. Metadata, LibreOffice's toolbar settings (`ODF-SETTINGS`), and what Word adds to every RTF file (`RTF-META`) do not score.

Everything that is listed and does not score is `CDR-2` if it could not be made safe and the file was blocked.

Other presets (`strict`, `permissive`) exist, but the pipeline service always uses `default` (see 9.4).

**What a reader sees stays.** Pages keep their text, pictures, tables, and charts. What is removed on purpose:

- Drawings in WMF and EMF format, and in LibreOffice's own, cannot be rebuilt. A picture with the words "Drawing removed" stands in for each.
- A chart or table inside an OpenDocument file is rebuilt like the document around it. Other embedded objects are removed, and nothing in the document points to them any more.
- Fields, such as a page number, a date, or the title on a cover page, are kept as the text that they show. Fields that load something or start a program (`DDE`, `LINK`, `INCLUDETEXT`, `INCLUDEPICTURE`) are removed in RTF files together with their text.

### 9.3 Permanent catalogue (71 items)

The catalogue gives each finding a permanent numeric ID. The "Scores as" column shows how the code maps to a heuristic in the service.

| ID | Code | Category | Risk | Description | Scores as |
| --- | --- | --- | --- | --- | --- |
| 1001 | `PDF-JS` | pdf.javascript | high | PDF JavaScript action or script payload | CDR-3 |
| 1002 | `PDF-ACTION` | pdf.actions | high | Active PDF action (OpenAction, AA, Launch, SubmitForm, ImportData, RichMedia, GoToR) | CDR-2 |
| 1003 | `PDF-ACROFORM` | pdf.acroform | high | Interactive PDF AcroForm or dynamic XFA form | CDR-1 |
| 1004 | `PDF-EMBEDDED` | pdf.embedded_files | high | Embedded PDF file stream or file attachment | CDR-2 |
| 1005 | `PDF-URI` | pdf.external_links | medium | External PDF URI hyperlink action | CDR-2 |
| 1006 | `PDF-GOTO` | pdf.internal_hyperlinks | medium | Internal PDF GoTo hyperlink action | None; CDR-2 if it was blocked |
| 1007 | `PDF-META` | pdf.metadata | medium | PDF document metadata (/Info dictionary or /Metadata XMP stream) | None; CDR-2 if it was blocked |
| 1008 | `PDF-SIG` | pdf.digital_signatures | low | PDF digital signature (/Sig or /ByteRange) | None; CDR-2 if it was blocked |
| 1009 | `PDF-IMAGE` | pdf.embedded_images | medium | Embedded PDF image XObject | None; CDR-2 if it was blocked |
| 1010 | `PDF-PRUNE` | pdf.structure | low | Unreachable PDF objects or incremental updates stripped during rebuild | None; CDR-2 if it was blocked |
| 1011 | `PDF-ENCRYPTED` | pdf.structure | high | Encrypted or password-protected PDF blocked | CDR-1 |
| 1012 | `PDF-REPAIR` | pdf.structure | medium | Malformed PDF repaired via structural fallback | CDR-2; this code is never emitted |
| 1013 | `PDF-LIMIT` | pdf.value_outside_reasonable_limits | medium | PDF structural value outside reasonable limits | CDR-1 (fallback) |
| 2001 | `OOXML-VBA` | ooxml.macros | high | OOXML VBA macro project or Excel 4.0 XLM macro | CDR-1 |
| 2002 | `OOXML-ACTIVEX` | ooxml.activex | high | OOXML ActiveX control part or XML reference | CDR-1 |
| 2003 | `OOXML-OLE` | ooxml.embedded_files | high | OOXML embedded file or OLE object package | CDR-2 |
| 2004 | `OOXML-EXTREL` | ooxml.external_links | medium | OOXML external relationship, remote template, or external link | CDR-2 |
| 2005 | `OOXML-INTLINK` | ooxml.internal_hyperlinks | medium | OOXML internal hyperlink or bookmark reference | None; CDR-2 if it was blocked |
| 2006 | `OOXML-DDE` | ooxml.dde_connections | high | OOXML Dynamic Data Exchange (DDE) field or external data connection | CDR-1 |
| 2007 | `OOXML-META` | ooxml.metadata | medium | OOXML document metadata (docProps/core.xml, app.xml, custom.xml) | None; CDR-2 if it was blocked |
| 2008 | `OOXML-COMMENTS` | ooxml.review_comments | medium | OOXML document review comments | None; CDR-2 if it was blocked |
| 2009 | `OOXML-TRACKED` | ooxml.tracked_changes | medium | OOXML tracked changes accepted into final document text | None; CDR-2 if it was blocked |
| 2010 | `OOXML-HIDDEN` | ooxml.hidden_data | medium | OOXML hidden sheets, slides, or text unhidden | CDR-2 |
| 2011 | `OOXML-SIG` | ooxml.digital_signatures | low | OOXML digital signature part (_xmlsignatures) | None; CDR-2 if it was blocked |
| 2012 | `OOXML-FIELD` | ooxml.field_codes | medium | OOXML dynamic field code flattened to cached display text | CDR-2 |
| 2013 | `OOXML-FONT` | ooxml.embedded_fonts | low | OOXML embedded font resource part | None; CDR-2 if it was blocked |
| 2014 | `OOXML-IMAGE` | ooxml.embedded_images | medium | OOXML embedded media image part | None; CDR-2 if it was blocked |
| 2015 | `OOXML-NONSPEC` | ooxml.structure | medium | Non-ECMA-376 unrecognised OOXML package part dropped | CDR-2 |
| 2016 | `OOXML-EMBED-RECURSE` | ooxml.embedded_files | medium | Embedded OOXML package recursively sanitised | CDR-2 |
| 2017 | `OOXML-MAXDEPTH` | ooxml.structure | high | Maximum embedded OOXML recursion depth exceeded | CDR-1 (fallback) |
| 3001 | `HTML-SCRIPT` | html_svg.scripts | high | Executable &lt;script&gt; block in HTML or SVG | CDR-3 |
| 3002 | `HTML-EMBED` | html_svg.embedded_objects | high | Embedded active container (iframe, object, embed, applet, foreignObject) | CDR-2 |
| 3003 | `HTML-EVENT` | html_svg.event_handlers | high | Inline DOM on* event handler attribute | CDR-3 |
| 3004 | `HTML-URI` | html_svg.external_uris | high | Executable or unsafe URI scheme (javascript:, vbscript:, data:text/html) | CDR-3 |
| 3005 | `SVG-XXE` | html_svg.xml_entities | high | XML DTD or internal entity declaration | CDR-1 |
| 4001 | `IMG-METADATA` | image.metadata | medium | Image metadata (EXIF, XMP, IPTC, comments, or ancillary chunks) | None; CDR-2 if it was blocked |
| 4002 | `IMG-TRAILING` | image.trailing_data | high | Trailing polyglot data appended after image EOF or IEND marker | CDR-1; none if it is only zeros |
| 4003 | `IMG-REENCODE` | image.structure | low | Image pixel buffer decoded and cleanly re-encoded | None; CDR-2 if it was blocked |
| 4004 | `IMG-DIMLIMIT` | image.structure | high | A picture is over 52 megapixels or 16,384 pixels on a side, or its pixels take more than 200 MiB | CDR-1 |
| 4005 | `IMG-QRCODE` | image.qr_codes | medium | QR code in a picture, or drawn on a page | None |
| 5001 | `ARCH-ZIPSLIP-NORM` | archive.unsafe_entry_paths | high | Unsafe archive entry path (Zip Slip) normalised | CDR-1 |
| 5002 | `ARCH-ZIPSLIP-DENY` | archive.unsafe_entry_paths | high | Unsafe archive entry path (Zip Slip) disallowed | CDR-1 |
| 5003 | `ARCH-EXEC` | archive.strip_executables | high | Executable archive member stripped or blocked | CDR-1 |
| 5004 | `ARCH-PLACEHOLDER` | archive.on_disallowed_member | medium | Disallowed or failed archive member replaced with explanatory placeholder | CDR-1 |
| 5005 | `ARCH-LIMIT` | archive.structure | high | Archive recursion depth, file count, nested archive count, or size limit exceeded | CDR-2 |
| 5006 | `ARCH-MANIFEST` | archive.structure | low | Archive rebuild manifest.json written into reconstructed archive | CDR-2 |
| 6001 | `EML-HEADER` | email.headers | medium | Sensitive or tracking email header scrubbed (X-Originating-IP, X-Mailer, Received) | None; CDR-2 if it was blocked |
| 6002 | `EML-HTML` | email.html_body | high | Active content sanitized in HTML or SVG email body part | None; CDR-2 if it was blocked |
| 6003 | `EML-ATTACH` | email.attachments | high | Email attachment recursively disarmed or replaced with placeholder | CDR-1 (fallback) |
| 6004 | `EML-MALFORMED` | email.structure | high | Malformed or overly deep RFC 5322 MIME email container rejected | CDR-1 (fallback) |
| 6005 | `CSV-FORMULA` | csv.formula_injection | high | CSV spreadsheet formula or DDE injection cell neutralized | CDR-1 (fallback) |
| 6006 | `RTF-ACTIVE` | rtf.active_content | high | RTF embedded object, field, datastore, or active destination group stripped | CDR-1 (fallback) |
| 6007 | `RTF-MALFORMED` | rtf.structure | high | Malformed, unbalanced, or overly deep RTF document rejected | CDR-1 (fallback) |
| 6008 | `ODF-SCRIPT` | odf.scripts | high | OpenDocument Basic/Scripts part or XML script/event handler stripped | CDR-1 (fallback) |
| 6009 | `ODF-EXTLINK` | odf.external_links | medium | OpenDocument external link or DDE source stripped | CDR-2 |
| 6010 | `ODF-META` | odf.metadata | low | OpenDocument metadata (meta.xml) scrubbed | None; CDR-2 if it was blocked |
| 6011 | `ODF-IMAGE` | odf.embedded_images | medium | OpenDocument embedded image pixel-re-encoded | None; CDR-2 if it was blocked |
| 6012 | `ODF-MALFORMED` | odf.structure | high | Malformed OpenDocument archive or Zip Slip path rejected | CDR-1 (fallback) |
| 6013 | `CDR-WATERMARK` | cdr.watermark | low | Sanitization provenance watermark applied to reconstructed artifact | CDR-1 (fallback); this code is never emitted |
| 7001 | `TEXT-AI-ORDERS` | text.hidden_ai_instructions | high | Instructions for an AI in text that nobody sees | CDR-1 (fallback) |
| 7101 | `MODEL-PICKLE` | model.pickles | high | AI model in a format that can run code when it is opened | CDR-1 (fallback); none if nothing in it is unknown |
| 7102 | `MODEL-TEMPLATE` | model.chat_templates | high | Chat template of a language model that runs code or works against the user | CDR-1 (fallback) |
| 7103 | `MODEL-METADATA` | model.metadata | low | Notes on who made an AI model, and how | None |
| 7104 | `MODEL-MALFORMED` | model.structure | high | AI model that is damaged, or has something in it that nothing describes | CDR-1 (fallback) |
| 7105 | `MODEL-REBUILT` | model.structure | low | AI model written again, or converted to safetensors | None |
| 7201 | `MEDIA-METADATA` | media.metadata | low | Notes in a recording or picture on its place, time, device, or author | None |
| 7202 | `MEDIA-TRACKS` | media.other_tracks | low | Subtitles, places, time codes, or other pictures in a recording or picture | None |
| 7203 | `MEDIA-HIDDEN` | media.structure | medium | Data in a recording or picture that no player shows | CDR-1 (fallback) from 4 KB that no index names; none below |
| 7204 | `MEDIA-MALFORMED` | media.structure | high | Recording or picture that is damaged, or of a kind that cannot be cleaned | CDR-1 (fallback) |
| 7205 | `MEDIA-REBUILT` | media.structure | low | Recording or picture written again with nothing but its pictures and sound | None |
| 7206 | `MEDIA-EXTERNAL` | media.structure | high | Recording that opens another file | CDR-1 (fallback) |
| 7207 | `MEDIA-CUT` | media.structure | low | Part of a recording or picture that is cut away, and still in the file | None |
| 9001 | `SYS-TOOLARGE` | sys.limits | high | Input file exceeds maximum permitted byte size | CDR-1 (fallback) |
| 9002 | `SYS-ZEROBYTES` | sys.limits | medium | Input file is zero bytes | CDR-1 (fallback) |
| 9003 | `SYS-STREAMBOMB` | sys.limits | high | Decompression stream bomb or expansion ratio limit exceeded | CDR-1 (fallback) |
| 9004 | `SYS-OBJLIMIT` | sys.limits | high | Document structural object count limit exceeded | CDR-1 (fallback) |
| 9005 | `SYS-TIMEOUT` | sys.limits | high | Per-file CDR wall-clock timeout exceeded | CDR-1 (fallback) |
| 9006 | `SYS-UNSUPPORTED` | sys.filetype | low | Unsupported file type passed through unmodified | CDR-1 (fallback) |

### 9.4 Codes emitted outside the catalogue

The engines emit many item codes that are not in the catalogue. Each is recorded with a catalogue item ID, often a related one, and sometimes an ID that the catalogue assigns to a different code (for example `ICS-ATTACH` uses 6013, which the catalogue assigns to `CDR-WATERMARK`; `EPUB-MALFORMED` uses 2011, the catalogue's `OOXML-SIG`). Analysts should rely on the **code**, not the numeric ID, when reading a CDR table. The scoring map is keyed on the code.

Some engines (OLE2, EPUB, iCalendar, vCard, XML, JSON, plain text and Markdown) are reached in the pipeline only when the file type passes `CdrSanitizer`'s `accepts` regex (for example OLE2 Office files as `document/office/ole`, EPUB as `archive/zip`) or when the file is nested inside an archive or e-mail that CDR rebuilds recursively. A standalone `.ics`, `.json` or `.txt` file is not sent to `CdrSanitizer` at all.

| Code | Item ID(s) recorded | Scores as |
| --- | --- | --- |
| `ARCH-BOMB` | 9003 | CDR-1 (fallback) |
| `ARCH-CORRUPT` | 5005 | CDR-1 (fallback) |
| `ARCH-DECRYPTED` | 1011, 5005 | CDR-1 (fallback) |
| `ARCH-DEPTH` | 5005 | CDR-1 (fallback) |
| `ARCH-DISABLED` | 5005 | None; CDR-2 if it was blocked |
| `ARCH-DISALLOWED` | 5004 | CDR-1 |
| `ARCH-DUPENTRY` | 5001, 5005 | CDR-2 |
| `ARCH-ENCRYPTED` | 1011, 5005 | CDR-1 (fallback) |
| `ARCH-ENTRIES` | 9004 | CDR-1 (fallback) |
| `ARCH-MAXDEPTH` | 5005 | CDR-2 |
| `ARCH-MAXFILES` | 5005 | CDR-2 |
| `ARCH-MAXNESTED` | 5005 | CDR-1 (fallback) |
| `ARCH-MEMBER-ALLOWED` | 5004 | CDR-1 (fallback) |
| `ARCH-MEMBER-BLOCKED` | 5004 | CDR-1 (fallback) |
| `ARCH-MEMBER-DISALLOWED` | 5004 | CDR-1 (fallback) |
| `ARCH-MEMBER-DROPPED` | 5004 | CDR-1 |
| `ARCH-POLYGLOT` | 5001 | CDR-1 (fallback) |
| `ARCH-SUMMARY` | 5006 | None; CDR-2 if it was blocked |
| `ARCH-SYMLINK` | 5001, 5002 | CDR-1 (fallback) |
| `ARCH-TARMETA` | 5006 | None; CDR-2 if it was blocked |
| `ARCH-UNSUPPORTED` | 5004 | CDR-1 (fallback) |
| `ARCH-UNSUPPORTED-ALLOWED` | 5004 | CDR-1 (fallback) |
| `ARCH-UNSUPPORTED-DROPPED` | 5004 | CDR-1 (fallback) |
| `ARCH-ZIPBOMB` | 5005, 9003 | CDR-1 |
| `ARCH-ZIPSLIP` | 5001, 5002 | CDR-1 |
| `CSV-CTRL-BIDI` | 6005 | CDR-1 (fallback) |
| `CSV-ENCODING` | 6005 | CDR-1 (fallback) |
| `CSV-MALFORMED` | 6005 | CDR-1 (fallback) |
| `CSV-NUL` | 6005 | CDR-1 (fallback) |
| `EPUB-CHAPTER-BLOCKED` | 3001 | CDR-1 (fallback) |
| `EPUB-CSS-ACTIVE` | 3001 | CDR-1 (fallback) |
| `EPUB-DOCTYPE` | 3005 | CDR-1 (fallback) |
| `EPUB-ENCRYPTED` | 1011 | CDR-1 (fallback) |
| `EPUB-IMG-BLOCKED` | 4004 | CDR-1 (fallback) |
| `EPUB-MALFORMED` | 2011 | CDR-1 (fallback) |
| `EPUB-META` | 2007 | None; CDR-2 if it was blocked |
| `EPUB-REBUILD-FAIL` | 2011 | CDR-1 (fallback) |
| `EPUB-REBUILT` | 2015 | None; CDR-2 if it was blocked |
| `EPUB-SCRIPT-ASSET` | 3001 | CDR-1 (fallback) |
| `EPUB-TRAILING` | 5002 | CDR-1 (fallback) |
| `EPUB-ZIPSLIP` | 5002 | CDR-1 (fallback) |
| `HTML-APPLET` | 3002 | CDR-2 |
| `HTML-BASE` | 3004 | CDR-1 (fallback) |
| `HTML-CONTROL` | 3009 | CDR-1 (fallback) |
| `HTML-ENCODING` | 3005 | CDR-1 (fallback) |
| `HTML-IFRAME` | 3002 | CDR-2 |
| `HTML-LINK` | 3004 | None; CDR-2 if it was blocked |
| `HTML-META-REFRESH` | 3004 | CDR-1 (fallback) |
| `HTML-NESTING` | 3001 | CDR-1 (fallback) |
| `HTML-OBJECT` | 3002 | CDR-2 |
| `HTML-SRCDOC` | 3002 | CDR-1 (fallback) |
| `HTML-STYLE` | 3001 | None for a `<style>` block; CDR-1 for a `style` attribute that can run something |
| `ICS-ATTACH` | 6013 | CDR-1 (fallback) |
| `ICS-CTRL-BIDI` | 6011 | CDR-1 (fallback) |
| `ICS-EXEC-URI` | 6015 | CDR-1 (fallback) |
| `ICS-EXT-URI` | 6016 | CDR-1 (fallback) |
| `ICS-HTML-ALT` | 6014 | CDR-1 (fallback) |
| `ICS-MALFORMED` | 6010 | CDR-1 (fallback) |
| `ICS-VALARM-PROCEDURE` | 6012 | CDR-1 (fallback) |
| `ICS-XMETA` | 6017 | None; CDR-2 if it was blocked |
| `IMG-COM` | 4001 | None; CDR-2 if it was blocked |
| `IMG-CORRUPT` | 4004 | CDR-1 |
| `IMG-EXIF` | 4001 | None; CDR-2 if it was blocked |
| `IMG-JPEG-SOF` | 4003 | None; CDR-2 if it was blocked |
| `IMG-META` | 4001 | None; CDR-2 if it was blocked |
| `IMG-PNG-IHDR` | 4003 | None; CDR-2 if it was blocked |
| `JSON-CANON` | 6205 | None; CDR-2 if it was blocked |
| `JSON-INVALID-UTF8` | 6201 | CDR-1 (fallback) |
| `JSON-LIMIT` | 6203 | CDR-1 (fallback) |
| `JSON-MALFORMED` | 6202 | CDR-1 (fallback) |
| `JSON-REBUILD` | 6204 | CDR-1 (fallback) |
| `MD-ACTIVE-LINK` | 6034 | CDR-1 (fallback) |
| `MSG-ATTACH-DROPPED` | 5004 | CDR-1 (fallback) |
| `MSG-ATTACH-EXEC` | 5003 | CDR-1 (fallback) |
| `MSG-HTML-BLOCKED` | 3001 | CDR-1 (fallback) |
| `ODF-FONT` | 6012 | None; CDR-2 if it was blocked |
| `ODF-MIMETYPE-NORM` | 6012 | None; CDR-2 if it was blocked |
| `ODF-NONSPEC` | 6012 | CDR-1 (fallback) |
| `ODF-OBJECT` | 6008 | CDR-2 |
| `ODF-SETTINGS` | 6008, 6012 | None; CDR-2 if it was blocked |
| `ODF-NORM-PATH` | 6012 | CDR-1 (fallback) |
| `ODF-PARTS` | 6012 | None; CDR-2 if it was blocked |
| `ODF-POLYGLOT` | 6012 | CDR-1 (fallback) |
| `ODF-SIG` | 6012 | None; CDR-2 if it was blocked |
| `OLE2-EMBEDDED` | 2003 | CDR-1 (fallback) |
| `OLE2-ENCRYPTED` | 1011 | CDR-1 (fallback) |
| `OLE2-MALFORMED` | 2011 | CDR-1 (fallback) |
| `OLE2-META` | 2007 | None; CDR-2 if it was blocked |
| `OLE2-REBUILD-FAIL` | 2011 | CDR-1 (fallback) |
| `OLE2-REBUILT` | 2015 | None; CDR-2 if it was blocked |
| `OLE2-VBA` | 2001 | CDR-1 (fallback) |
| `OOXML-CONTENTTYPE` | 2001, 2015 | CDR-2 |
| `OOXML-CORRUPT` | 2015 | CDR-1 (fallback) |
| `OOXML-CUSTOMXML` | 2004 | None; CDR-2 if it was blocked |
| `OOXML-DUPENTRY` | 2015 | CDR-2 |
| `OOXML-ENCRYPTED` | 2015 | CDR-1 (fallback) |
| `OOXML-EXTLINK` | 2004 | CDR-2 |
| `OOXML-MALFORMED-XML` | 2015 | CDR-1 (fallback) |
| `OOXML-NORM-PATH` | 2015 | CDR-1 (fallback) |
| `OOXML-PARTS` | 2015 | None; CDR-2 if it was blocked |
| `OOXML-POLYGLOT` | 2015 | CDR-1 (fallback) |
| `OOXML-REL-STRIP` | 2015 | CDR-2 |
| `OOXML-SYMLINK` | 2015 | CDR-1 (fallback) |
| `OOXML-XLM` | 2001 | CDR-1 |
| `OOXML-XXE` | 2015 | CDR-1 (fallback) |
| `OOXML-ZIPBOMB` | 9003, 9004 | CDR-1 |
| `OOXML-ZIPSLIP` | 2015 | CDR-1 |
| `PDF-AA` | 1002 | CDR-1 |
| `PDF-DEPTH` | 1013 | CDR-1 (fallback) |
| `PDF-EXTSTREAM` | 1004 | CDR-1 (fallback) |
| `PDF-HEADER` | 1010 | None; CDR-2 if it was blocked |
| `PDF-HEXNAME` | none; listed in the scoring map but never emitted | CDR-3 |
| `PDF-LAUNCH` | 1002 | CDR-1 |
| `PDF-MALFORMED` | 1012 | CDR-1 (fallback) |
| `PDF-OPENACTION` | 1002 | CDR-1 |
| `PDF-POLYGLOT` | 1012 | CDR-2 |
| `PDF-RICHMEDIA` | 1002 | CDR-2 |
| `PDF-STREAMS` | 1010 | None; CDR-2 if it was blocked |
| `PDF-TRAILER` | 1010 | None; CDR-2 if it was blocked |
| `PDF-XFA` | 1003 | CDR-1 |
| `RTF-FIELD` | 6006 | None; CDR-2 if it was blocked |
| `RTF-LINK` | 6006 | CDR-2 |
| `RTF-META` | 6006 | None; CDR-2 if it was blocked |
| `RTF-GROUPS` | 6006 | None; CDR-2 if it was blocked |
| `RTF-HEADER` | 6007 | CDR-1 (fallback) |
| `SVG-ACTIVE` | 3002 | CDR-1 (fallback) |
| `SVG-DOCTYPE` | 3005 | None; CDR-2 if it was blocked |
| `SVG-FOREIGNOBJECT` | 3002 | CDR-1 |
| `SYS-POLYGLOT` | 9006 | CDR-1 (fallback) |
| `SYS-ZIP-LIMIT` | 9004 | CDR-1 (fallback) |
| `TXT-ANSI-ESCAPE` | 6033 | CDR-1 (fallback) |
| `TXT-BIDI-TROJAN` | 6031 | CDR-1 (fallback) |
| `TXT-ENCODING` | 6036 | None; the text was converted to UTF-8 |
| `TXT-INVALID-UTF8` | 6030 | CDR-1 (fallback) |
| `TXT-INVISIBLE-STEGO` | 6032 | CDR-1 (fallback) |
| `TXT-REBUILT` | 6035 | None; CDR-2 if it was blocked |
| `VCF-CTRL-BIDI` | 6021 | CDR-1 (fallback) |
| `VCF-EXEC-URI` | 6023 | CDR-1 (fallback) |
| `VCF-EXT-URI` | 6024 | CDR-1 (fallback) |
| `VCF-MALFORMED` | 6020 | CDR-1 (fallback) |
| `VCF-MEDIA` | 6022 | CDR-1 (fallback) |
| `VCF-XMETA` | 6025 | None; CDR-2 if it was blocked |
| `XML-ATTR-CANON` | 6111 | None; CDR-2 if it was blocked |
| `XML-BOM` | 6103 | None; CDR-2 if it was blocked |
| `XML-CANON` | 6112 | None; CDR-2 if it was blocked |
| `XML-CDATA` | 6110 | None; CDR-2 if it was blocked |
| `XML-COMMENT` | 6109 | None; CDR-2 if it was blocked |
| `XML-CUSTOM-ENTITY` | 6108 | CDR-1 (fallback) |
| `XML-EMPTY` | 6107 | None; CDR-2 if it was blocked |
| `XML-ENTITY` | 6107 | CDR-1 (fallback) |
| `XML-INVALID-UTF8` | 6101 | CDR-1 (fallback) |
| `XML-LIMIT` | 6106 | CDR-1 (fallback) |
| `XML-MALFORMED` | 6107 | CDR-1 (fallback) |
| `XML-PI` | 6105 | CDR-1 (fallback) |
| `XML-REBUILD` | 6104 | CDR-1 (fallback) |
| `XML-XXE-DTD` | 6102 | CDR-1 (fallback) |

---

## 10. Safelist and badlist

Sources: `crates/gantry-services/src/safelist_badlist.rs`, `crates/gantry-core/src/dispatcher.rs` (`post_process_section_recursive`, line 2127), `crates/gantry-store/src/datastore.rs`.

### 10.1 Entry types

Each list entry has a type: `file` (hashes), `tag` (`tag.type` and `tag.value`), or `signature` (`signature.name`). Every entry has a classification, an `enabled` flag and an optional `expiry_ts`. Disabled or expired entries never match, and entries above the submission's classification or the submitter's clearance are ignored for that submission.

### 10.2 File hash entries (`SB-1`, `SB-2`)

- Matching uses only **SHA-256, SHA-1 and MD5**. The API accepts `ssdeep` and `tlsh` values in file entries, but the lookup never uses them, so an entry with only a fuzzy hash never matches.
- The badlist is checked first (hash, then the file name as a `file.name.extracted` tag). If either matches, `SB-1` (+1000) is emitted and the safelist is not checked.
- Otherwise, a safelist hash match emits `SB-2` (-1000). The file is dropped (remaining stages skipped) unless the submission has `deep_scan`, or `drop_safelisted` is false, or the submission has `ignore_filtering`.
- `SafelistBadlist` disables caching, so list changes always apply to new submissions.

### 10.3 Signature entries (zero a heuristic)

A `signature` safelist entry zeroes a heuristic when **every** key in that heuristic's `signatures` map has a matching entry (exact, case-sensitive name) and none starts with `badlist.`. Signature keys for each heuristic are listed in section 6.1.

- This is global: the entry applies to any heuristic, from any service, on any file, that records the same key.
- A heuristic with several keys (for example `SCR-1` with both `JS` and `AA`) is only zeroed if all of its keys are safelisted.
- Useful keys: `gantry_builtin.<RuleName>` for a built-in YARA rule; `high_entropy` (`CHAR-1`); `embedded_url` / `embedded_ip` (`FS-1`); CDR item codes such as `PDF-META`; DLP rule IDs such as `DLP-AU-TFN`.
- Heuristics with no signature keys (`MDE-2`, `MDE-CLOUD-3`, `VULN-3`) cannot be zeroed this way.

### 10.4 Tag entries

- **Badlisted tags** produce `BL-TAG` (+1000) per service result. They are never suppressed by a safelist.
- **Safelisted tags** are moved to `safelisted_tags` and shown as safe. If every tag in a section is safelisted, that section's positive heuristic score becomes 0. Sections carry many tags (FrankenStrings' IOC section includes URLs, IPs, domains, e-mails, registry keys, paths and cmdlets), so one tag entry rarely zeroes a heuristic on its own.

### 10.5 Caching

The result cache key includes a fingerprint of all enabled, unexpired badlist and safelist entries. Any list change therefore forces services to re-run for new submissions. Existing results are not re-scored.

---

## 11. External engines

Sources: `clamav.rs`, `icap_av.rs`, `metadefender_core.rs`, `mde.rs`, `external_intel.rs` in `crates/gantry-services/src/`.

### 11.1 Behaviour common to all connectors

- **Not configured:** returns an empty result. No section, no score, no error. The result list simply has no entry for that engine.
- **Unreachable or HTTP error:** by default (fail-open) also an empty result, except where noted below.
- **Restricted classification:** cloud connectors (`MetaDefender`, `VirusTotal`, `MicrosoftDefenderCloud`) do not send anything when the file's classification is restricted for egress, and instead emit a section titled "... Outbound Lookup Blocked ..." with no score. Connectors to something that you run yourself (`ClamAV`, `IcapMultiAv`, `MetaDefenderCore`, `CapeSandbox`) do the same only when it is not on a private or loopback address. See section 12.2 for what "restricted" means.
- **Hash-only lookups** (`MetaDefender`, `VirusTotal`, `MicrosoftDefenderCloud`, `CapeSandbox` without `submit_on_miss`) return nothing for files the service has never seen.

### 11.2 Engine details

| Engine | Configuration | Scoring | Failure behaviour |
| --- | --- | --- | --- |
| `ClamAV` | `GANTRY_CLAMD_ADDR` or `CLAMD_ADDR` (TCP). `GANTRY_CLAMAV_FAIL_CLOSED`, or `fail_closed` param. | Any `FOUND` result: `CLAMAV-1` 1000, tag `av.virus_name`. ClamAV PUA and `Heuristics.*` detections score the same 1000. | Unreachable with fail-closed: `CLAMAV-2` 1000. Otherwise recorded as a service error. A `clamd` `ERROR` reply is recorded as a service error. Metadata and link-local targets are refused. |
| `IcapMultiAv` | `GANTRY_ICAP_AV_ENDPOINTS` (comma-separated, optional `name=` prefix), `GANTRY_ICAP_AV_FAIL_CLOSED`, `GANTRY_ICAP_AV_MIN_CONSENSUS` (default 1). | A response with `X-Infection-Found`, `X-Virus-ID`, `X-Threat-Name`, `X-AV-Threat`, `X-Virus-Name` or `X-Violations-Found`, **or any HTTP 403**, counts as infected. Clean needs a `204`, or a `200` with an encapsulated response in it; any other answer is an error of that engine. Infected engines >= quorum: `ICAPAV-1` 1000. Fewer, but at least one: `ICAPAV-2` 500. | All engines clean or errored with fail-closed and at least one error: `ICAPAV-3` 1000. Invalid endpoint configuration with fail-closed: `ICAPAV-3` 1000. Without fail-closed: a service error if no engine answered, or an incomplete scan if only some did. Restricted files are refused by non-private endpoints (counted as an error). |
| `MetaDefenderCore` | `GANTRY_METADEFENDER_CORE_URL`, `_API_KEY`, `_RULE`, `_MIN_CONSENSUS` (default 1), `_FAIL_CLOSED`. Polls up to 30 times at 250 ms. | Engines reporting `scan_result_i` 1 (infected) or 2 (suspicious) count. Detected >= quorum: `MDCORE-1` 1000. Otherwise `MDCORE-2` 350. | Any failure with fail-closed (connection, HTTP error, bad response, poll timeout): `MDCORE-3` 1000. Otherwise recorded as a service error. |
| `MicrosoftDefender` (local) | `GANTRY_MDE_LOCAL_CMD`, `GANTRY_MDE_LOCAL_FAIL_CLOSED`, `GANTRY_MDE_LOCAL_TIMEOUT_SECS` (5..300, default 30). | Any threat: `MDE-1` 1000. Clean needs the scanner to say that it scanned the file; an exit code of 0 is not enough. | Error or timeout with fail-closed: `MDE-2` 500. |
| `MetaDefender` (cloud) | `GANTRY_METADEFENDER_API_KEY` (or `_APIKEY`, or `api_key` param), `GANTRY_METADEFENDER_URL` (default `https://api.metadefender.com`). | Engines with `scan_result_i` 1 or 2, or any `threat_found`, count, as does `total_detected_avs` (the larger is used). >= 3: `MD-1` 750. 1 or 2: `MD-2` 300. | Always fail-open. |
| `VirusTotal` | `GANTRY_VT_API_KEY` (or `_APIKEY`, or `api_key` param), `GANTRY_VT_URL`. | Uses `last_analysis_stats.malicious`. >= 3: `VT-1` 750. 1 or 2: `VT-2` 300. `suspicious` engines are listed but do not score. | Always fail-open. |
| `CapeSandbox` | `GANTRY_CAPE_URL` (or `url` param), `GANTRY_CAPE_TOKEN`, `submit_on_miss` param (default false). | Searches for an existing task by SHA-256 and reads its report. `malscore >= 6.0`: `CAPE-1` 800. `>= 3.0`: `CAPE-2` 350. ATT&CK IDs from CAPE signatures. | Always fail-open. A newly submitted task scores nothing in the current submission. |
| `MicrosoftDefenderCloud` | `GANTRY_MDE_TENANT_ID`, `GANTRY_MDE_CLIENT_ID`, `GANTRY_MDE_CLIENT_SECRET` (all three required), `GANTRY_MDE_API_URL` (default `https://au.api.security.microsoft.com`), `GANTRY_MDE_TOKEN_URL`. | `determinationType` `Malware`, `Ransomware`, `Phishing`, `MultiStagedAttack` or `Malicious`: `MDE-CLOUD-1` 900. `UnwantedSoftware`, `PUA`, `Suspicious` or `SecurityTesting`: `MDE-CLOUD-2` 400. Either, plus tenant prevalence > 0: also `MDE-CLOUD-3` 150. | HTTP 404 is treated as unknown (empty). Other HTTP errors and token failures are recorded as service errors. |

`IcapMultiAv` takes `endpoints`, `fail_closed` and `min_consensus` from its service settings first. The environment variables fill in what is not set there.

**Fail-closed changes scores, not just availability.** With fail-closed enabled, an outage of `ClamAV`, `IcapMultiAv` or `MetaDefenderCore` adds 1000 to every file it should have scanned, making every such file `highly_malicious`. `MicrosoftDefender` adds 500.

---

## 12. Classification (TLP / PSPF) and how it affects results

Sources: `crates/gantry-markings`, `crates/gantry-services/src/external_intel.rs` (`is_tlp_red`, line 85), dispatcher.

### 12.1 Schemes

- **TLP 2.0** (default, `GANTRY_CLASSIFICATION_PRESET=tlp`): `TLP:CLEAR` 100, `TLP:GREEN` 110, `TLP:AMBER` 120, `TLP:AMBER+STRICT` 125, `TLP:RED` 130. The default classification of files and results is `TLP:CLEAR`.
- **AU PSPF/ISM** (`GANTRY_CLASSIFICATION_PRESET=au_pspf_ism`): `OFFICIAL` 100, `OFFICIAL: Sensitive` 110, `PROTECTED` 120, `SECRET` 130, `TOP SECRET` 140, with caveats (`CABINET`, `NATIONAL CABINET`, `LEGAL PRIVILEGE`, `PERSONAL PRIVACY`) and dissemination groups (`AUSTEO`, `AGAO`, and others).

### 12.2 Effects on detection and scoring

| Effect | Rule |
| --- | --- |
| Egress guardrail | A classification is "restricted" if it is at or above `TLP:AMBER+STRICT` (TLP) or `PROTECTED` (PSPF), carries any required caveat or group, or is empty or unparseable. Restricted files are not sent to cloud engines, remote `clamd`, public ICAP or public MetaDefender Core endpoints, or OSV.dev. The engine therefore contributes no score. |
| Signatures | YARA signatures whose classification the submission or submitter cannot see are not run. |
| Lists | Badlist and safelist entries (and their source attributions) above the submission or submitter are ignored. |
| Result classification | Each result is classified at the highest of: submission, file, the service's `default_result_classification`, any override from an external worker, and every section's classification (for example a YARA rule's classification). |
| Visible score | Users who cannot see some results get a `max_score` and verdict recalculated from the results they can see (section 3.3). |
| Cache | A result whose classification rose above the submission's classification is stored under a salted key and is not reused. |

### 12.3 Markings inside a file

Transfers, shared uploads, folder connectors, the email gateway, and checked ICAP uploads look for markings inside each file. The transfer is held if one is higher than the classification that was declared, or than the destination allows. Source: `crates/gantry-core/src/marking_detector.rs`.

**What is recognised**

| Kind | Examples |
| --- | --- |
| Australian markings | `PROTECTED`, `TOP SECRET`, `TOP-SECRET`, `OFFICIAL: Sensitive`, in capitals; `SEC=` fields in any case |
| TLP markings | `TLP:RED`, and `TLP-RED` or `TLP RED`, because Windows file names cannot have a colon |
| Email Protective Marking Standard | `SEC=`, `CAVEAT=` and `ACCESS=` in the `X-Protective-Marking` header, the subject, or the text |
| Caveats | `AUSTEO`, `AGAO`, `REL`, `CABINET`, `NATIONAL CABINET`, `EYES ONLY`, and the privacy, legal and legislative secrecy markers |
| Microsoft Purview labels | On Office files, PDFs, email and web pages. A label without a mapping in the policy (`mip_label_map`) or a name that says what it is holds the file |
| STANAG 4774 labels | In the parts of Office files that hold XML, the XML properties of PDFs and pictures, the `Binding-Data` header of an email, `.bdo` and `.xmp` files, and the manifest of files in the Trusted Data Format. A label whose policy is not Australian or TLP holds the file unless `mip_label_map` says which marking it stands for. Releasability counts as the caveat `REL TO`, and other categories that limit who may have the file hold it. See [Security labels](../SECURITY_LABELS.md) |

A releasability caveat that was not declared holds the file. So does a codeword, foreign government, or exclusive-for caveat, which cannot be declared.

**Where Gantry looks:** file names, text, headers and footers, comments, notes, properties, bullets, hidden and deleted text, attachments, embedded files, and archives up to three levels deep. Pictures and scanned pages are read if the text recognition models are installed. The rebuilt file is inspected as well, because that is the one that is released.

**What is held because it cannot be read:** encrypted files, encrypted messages in the text of an email or a file, damaged files, files over the limits (10,000 entries in an archive, 128 MiB unpacked, 32 MiB of text in a document, 128 MiB in a PDF), Office files that are not in UTF-8 or UTF-16, and these formats: RAR, CAB, ARJ, LHA, ACE, cpio, RPM, LZ4, `winmail.dat`, OneNote, Outlook data files, Access databases, compiled help, disk images, Git packs, and Parquet.

**What it does not do:** Gantry looks for the words of a marking. It does not judge whether unmarked content is sensitive, and it does not calculate formulas or run scripts to see what they would show. Somebody who sets out to hide a marking may find a way, so use review by a second person for transfers from high to low.


---

## 13. Why did my file get this score?

### 13.1 Step-by-step

1. **Find the file that set the score.** `max_score` is the highest file score. Open `GET /api/v4/submission/full/{sid}` (or the file tree in the UI) and look at `per_file_scores`. The responsible file may be an extracted child, not the file you submitted.
2. **List the heuristics on that file.** Each service result lists sections; each section may carry one heuristic with a score. The file score is the sum. The submission summary (`/api/v4/submission/summary/{sid}`) groups heuristics by their own verdict band and shows how many times each fired.
3. **For each heuristic, read its trigger in section 6** and the section body (tables show offsets, samples, counts and masked values).
4. **Look for double counting** of the same evidence (13.3).
5. **Check for absent engines.** If you expected an AV opinion and there is no result from that engine, it was probably not configured, or the classification blocked egress.
6. **Check for errors.** Timeouts and depth or file limits mean part of the file tree was not analysed. Errors do not change the score but explain gaps.
7. **Check fail-closed sections** (`CLAMAV-2`, `ICAPAV-3`, `MDCORE-3`, `MDE-2`). They indicate an outage, not malware.

### 13.2 Common false-positive sources

| Symptom | Likely cause | Evidence to look for |
| --- | --- | --- |
| Benign PDF is `suspicious` (150) | `CDR-2` from external links under the default CDR policy, or `FS-1` from the addresses themselves. | CDR table shows only `PDF-URI`. |
| Benign Office file has `SCR-4` (500) | It has macros, or it loads a template, an object or a picture from somewhere else. | The SCR-4 table names it. |
| Software or version strings produce `FS-1` | Dotted version numbers that nothing marks as versions, parsed as public IPv4 addresses. | `network.static.ip` values like `4.2.1.15`. |
| Any document has `DLP-2` (300) | `DLP-AU-TFN` on a space- or hyphen-separated 9-digit group; `DLP-US-SSN` on `NNN-NN-NNNN` patterns (dates, reference numbers). Neither needs a context keyword. | DLP table rule IDs and masked values. |
| Every document has `DLP-2` after a policy change | `ProactiveDlp` `policy_mode` set to `strict` or `redact`, which detects e-mail addresses and phone numbers. | Rule IDs `DLP-PII-EMAIL`, `DLP-PII-PHONE`. |
| Legitimate Windows software has `BIN-3`/`BIN-4` (250/150) or `BIN-2` (500) | A single matching import such as `RegSetValueEx`, `WinHttpOpen` or `WriteProcessMemory` (debuggers, installers). | Import names in the section. |
| High-entropy file has `CHAR-1` (150) | Encrypted, compressed or media content whose type is not in the exempt list (for example encrypted blobs, audio and video). | Entropy value in the section. |
| Security training material, scripts or documentation score highly | Built-in YARA rules and `SCR-3` match quoted strings (`mimikatz`, `IEX`, `AmsiScanBuffer`, `bash -i`, `AutoOpen` with `WScript.Shell`). | YARA match snippets in prose. |
| Everything is `highly_malicious` | An AV connector is down with fail-closed enabled; or an ICAP appliance returns 403 for a policy reason. | `CLAMAV-2`, `ICAPAV-3`, `MDCORE-3`; ICAP threat `ICAP-Blocked-403`. |
| Score dropped to -1000 / file skipped | File hash is safelisted. | `SB-2` section; no other services ran. |
| A colleague sees a different score | Clearance-based redaction recalculates the score from visible results. | Summary `filtered: true`. |

### 13.3 Same evidence, several heuristics

| Evidence | Heuristics that typically fire together | Combined |
| --- | --- | --- |
| PDF `/JS` + `/OpenAction` or `/AA` | `YARA-1` `Suspicious_PDF_JavaScript` 500, `SCR-1` 350, plus CDR: `PDF-JS` (`CDR-3` 200) and/or `PDF-OPENACTION`/`PDF-AA` (`CDR-1` 200) when the names are real PDF keys | up to 1250 |
| PE importing injection APIs | `YARA-1` `Suspicious_PE_Injection_Strings` 700, `BIN-2` 500 | 1200 |
| Office macro with auto-open | `YARA-1` `Office_Macro_AutoOpen` 650, `SCR-4` 500, `CDR-1` (`OOXML-VBA`) 200 | 1350 |
| PowerShell download cradle | `YARA-1` `PowerShell_Download_Cradle` 600, `SCR-3` 450, plus `FS-2` 400 if encoded | 1050 to 1450 |
| Reverse shell one-liner | `YARA-1` `Reverse_Shell_Patterns` 750, `SCR-3` 450 | 1200 |
| `curl ... \| sh` | `YARA-1` `Encoded_Bash_Dropper` 600, `SCR-3` 450 | 1050 |
| HTML smuggling | `YARA-1` `HTML_Smuggling_Dropper` 550, `SCR-2` 350, `CDR-3` (`HTML-SCRIPT`) 200 | 1100 |
| Credential dumper | `YARA-1` `Credential_Dumper_Mimikatz_LSASS` 900, `BIN-3` (`MiniDumpWriteDump`) 250, `FS-4` (`\lsass.exe` in a path) 250 | up to 1400 |
| Badlisted IOC tagged by two services | `BL-TAG` 1000 per service result | 2000 |

For true positives this stacking is harmless (the file is malicious either way). For false positives it is why a single chance match can cross several verdict bands.

### 13.4 How to tune

| Goal | Method | Scope and cost |
| --- | --- | --- |
| Trust one specific file | Add its SHA-256 (or SHA-1/MD5) to the safelist. `SB-2` -1000 and the file is dropped. | That exact file only. Use an expiry where possible. A badlist match on the same file wins. |
| Silence one built-in YARA rule | `PUT /api/v4/signature/change_status/{id}/NOISY` or `DISABLED` (admin). | All files. `NOISY` and `DISABLED` both stop the rule running. |
| Make a YARA rule stricter or score lower | Edit the signature (`PUT /api/v4/signature/{id}`): tighten the condition or lower `meta.score`. | All files. Built-in rules are not overwritten at restart once edited. |
| Zero a heuristic everywhere for a given cause | Add a `signature` safelist entry for each signature key (section 6.1), for example `high_entropy`, `gantry_builtin.Suspicious_PDF_JavaScript`, `DLP-AU-TFN`, `PDF-META`. | Global, for every heuristic that records that key. Weigh the detection you lose. |
| Ignore a known-good IOC | Add a `tag` safelist entry (for example `network.static.domain` = `schemas.openxmlformats.org`). | Moves the tag to safelisted. Only zeroes a heuristic when every tag in its section is safelisted. |
| Stop a service scoring a file type | `PUT /api/v4/service/{name}` with a new `rejects` regex (for example add `\|document/pdf` to `Characterize`), or disable the service. | All submissions. The service also stops producing its informational sections for that type. |
| Skip a service for one submission | Submit with `services.excluded` (or `selected`). | That submission only. |
| Change DLP sensitivity | Set `ProactiveDlp` `policy_mode` through the service's `config` or `submission_params` (`default` does not report e-mail or phone). | All submissions. Custom rules cannot be applied to pipeline scoring. |
| Change what raises an alert | `GANTRY_ALERT_THRESHOLD` (default 500). For gatekeeper flows, the profile's `max_threat_score`. | Alerting and gating only. Verdict bands are fixed. |
| Avoid outage-driven verdicts | Leave fail-closed off for AV connectors unless you want outages to block files. | All files scanned by that connector. |
| Re-score after a tuning change | Scan the submission again. List changes already invalidate the cache. Use `ignore_cache` for changes the cache key does not cover. | That submission. |

What you **cannot** do through the API:

- **Change a built-in heuristic's score.** Heuristic routes are read-only (`GET /api/v4/heuristic`, `GET /api/v4/heuristic/{id}`). Services emit hard-coded scores. The only stored values the dispatcher applies are the definition's `max_score` cap and whether its score is negative; there is no supported way to edit them.
- **Use `signature_score_map`.** It is stored on heuristic definitions but the dispatcher never reads it.
- **Change the CDR policy used for pipeline scoring.** `CdrSanitizer` always uses the built-in `default` policy. Stored CDR policies apply to ICAP, the CDR API, gatekeeper and transfer flows.

---

## 14. Source map

| Topic | File |
| --- | --- |
| Service list and order | `crates/gantry-services/src/lib.rs` (`builtin_services`, line 87) |
| SDK, heuristic and section builders | `crates/gantry-services/src/sdk.rs` |
| Pipeline, scoring, post-processing, summary | `crates/gantry-core/src/dispatcher.rs` |
| Engine defaults (alert threshold, depth, limits) | `crates/gantry-core/src/config.rs`, `crates/gantry-server/src/config.rs` |
| Verdict bands | `crates/gantry-models/src/common.rs` (`Verdict::from_score`, line 42) |
| Section and score model | `crates/gantry-models/src/result.rs` |
| Heuristic and signature models | `crates/gantry-models/src/detection.rs` |
| Registry bootstrap (heuristics, signatures) | `crates/gantry-core/src/registry.rs` |
| Service heuristics | `crates/gantry-services/src/{safelist_badlist,extract,characterize,binary_inspector,frankenstrings,yara_scanner,script_doc,dlp,sbom_vuln,clamav,icap_av,metadefender_core,mde,external_intel}.rs` |
| CDR service and scoring map | `crates/gantry-services/src/cdr/mod.rs` (line 2014) |
| CDR catalogue and policies | `crates/gantry-models/src/cdr.rs` |
| Classification engine and presets | `crates/gantry-markings/src/{engine,config,pspf}.rs` |
| List lookups | `crates/gantry-core/src/adapters.rs`, `crates/gantry-store/src/datastore.rs` |
| Gatekeeper profiles | `crates/gantry-models/src/gatekeeper.rs` |
