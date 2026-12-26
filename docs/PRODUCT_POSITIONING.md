# Gantry — Product Positioning, Integration Architecture & Buyer Assurance Guide

> **Audience:** Founders, Product Marketing, Sales Engineers, and Enterprise / Government CISOs.  
> **Purpose:** Make it unmistakably clear **what Gantry solves natively**, **where Gantry stands on the shoulders of third-party giants** (MetaDefender, Microsoft Defender, ClamAV, CAPEv2, SIEMs, IdPs), and **what concrete assurance buyers get when Gantry handles potentially malicious files**.

> **Open source:** Gantry is published under the Apache License 2.0 at [github.com/yumaitau/gantry](https://github.com/yumaitau/gantry). Buyers can audit the full source, build their own binaries and run every feature for free; Yuma IT sells optional support only. Lead with this in every buyer conversation. See [Open Source & Licensing](OPEN_SOURCE.md).

---

## 1. The One-Sentence Pitch

**Gantry is an open-source (Apache-2.0), sovereign, air-gap-ready File Security & Cross-Domain Control Plane — a single memory-safe Rust platform that inspects, disarms (Deep CDR), checks for sensitive data (DLP) and software vulnerabilities (SBOM/CVE), enforces security classifications (TLP 2.0 / AU PSPF), governs human-approved cross-domain file transfers, and orchestrates third-party security engines like Microsoft Defender, ClamAV, OPSWAT MetaDefender, and CAPEv2.**

### Why does Gantry exist?
Most organizations end up stitching together **5–7 disconnected tools** to safely move files across trust boundaries:
1. A web upload portal or managed file transfer (MFT) dropbox
2. A Content Disarm & Reconstruction (CDR) appliance
3. An AV / multi-AV scanner (Microsoft Defender, ClamAV, MetaDefender)
4. A DLP / secret scanner
5. A manual email/ticket approval workflow for cross-domain releases
6. A separate ICAP proxy filter
7. Scripts pushing alerts into Microsoft Sentinel / Splunk / Elastic

**Gantry unifies the control plane, policy engine, pure-Rust Deep CDR, DLP, SBOM gating, classification lattice, and human Separation-of-Duties approval workflow in one deployable binary — while cleanly plugging into the best specialized third-party engines where buyers already have licenses or mandate multi-vendor coverage.**

---

## 2. "Standing on the Shoulders of Giants" — Built-In vs. Pluggable

Use this table whenever explaining what Gantry **owns natively** vs. where Gantry **orchestrates third-party products**.

```mermaid
flowchart TB
  Ingress["Ingress: Web Console · REST API · RFC 3507 ICAP (:1344) · MCP · Watched Folders · External Dropboxes"]

  subgraph Core["Gantry Sovereign Control Plane (100% Built-In, Pure Rust, Offline/Air-Gap Ready)"]
    Classify["Classification Lattice (TLP 2.0 & AU PSPF/ISM) + File-Type & Polyglot Guard"]
    Sandbox["Kernel-Sandboxed Parsers (Linux seccomp-bpf + setrlimit + cleared env)\nDeep CDR · Proactive DLP · Offline SBOM/CVE · Archive Extract · Binary/Script Inspection"]
    Yara["Pure-Rust YARA Engine (Aho-Corasick) + Safelist / Badlist"]
    Guard["Gatekeeper Policy Engine + Directional Cross-Domain Rules + Separation-of-Duties Approval"]
  end

  subgraph Giants["Optional Pluggable 'Giants' (Bring Your Own Licenses / Existing Stack)"]
    AV["Local & Multi-AV:\nMicrosoft Defender (mdatp / MDE Cloud)\nClamAV (clamd)\nOPSWAT MetaDefender Core (20+ commercial AV)\nCustom AV Workers (/api/v1/service/*)"]
    Detonate["Dynamic Detonation:\nCAPEv2 Sandbox\n(Behavioral detonation)"]
    Intel["Cloud Threat Intel (TLP:RED Blocked):\nVirusTotal · MetaDefender Cloud\nMalwareBazaar · ThreatFox · OSV"]
    Ent["Enterprise Ecosystem:\nEntra ID / Okta / Keycloak (OIDC/PKCE)\nSentinel · Elastic · Splunk · Syslog CEF\nMDE Threat Indicators Push"]
  end

  Ingress --> Classify --> Sandbox --> Yara --> Guard
  Sandbox -. "Optional Enrichment / Multi-AV" .-> AV
  Yara -. "Optional Behavioral Detonation" .-> Detonate
  Yara -. "TLP:CLEAR/AMBER Only" .-> Intel
  Guard --> Ent
```

### Clear Capability Boundary Matrix

| Layer | Built Into Gantry Natively (Zero External Dependencies) | Where We Rely on Third-Party Giants (Optional / Pluggable) |
| :--- | :--- | :--- |
| **Ingress & Delivery** | Web UI, REST API v4, RFC 3507 ICAP (`:1344`), Strelka-compatible `/api/v4/ingest`, MCP Server (24 tools), watched local folders, write-only / read-only external share dropboxes | Upstream web proxy (Squid / Palo Alto / Blue Coat / F5 sending ICAP); future SFTP/SMTP/SharePoint connectors |
| **Deep CDR (Sanitization)** | Pure-Rust fail-closed structural rebuilders for **16 core formats**: PDF, OOXML (`.docx`/`.xlsx`/`.pptx`/macro variants), ODF, RTF, EML, CSV, HTML, SVG, JPEG/PNG/GIF/BMP/WebP (full pixel re-encode), MP4/MOV/MP3/WAV/HEIC/AVIF (written again without notes and hidden data), and recursive ZIP archives — all isolated in `seccomp-bpf` workers | **OPSWAT MetaDefender Core** if a customer requires 150+ niche/legacy formats (CAD/DWG, legacy binary `.doc`/`.xls`/`.ppt`, video that is compressed again) |
| **Malware Detection (Static & AV)** | Pure-Rust YARA engine, PE/ELF/Mach-O structural inspector (`goblin`), script/macro/PDF/HTML deobfuscation, entropy & `ssdeep` fuzzy hashing, SHA-256 badlist/safelist | **Microsoft Defender (`mdatp` local + MDE Cloud)**, **ClamAV (`clamd`)**, **OPSWAT MetaDefender Core** (when a Defence/Gov RFP mandates 8–30+ licensed commercial AV engines offline), or customer-licensed AV sidecars via `/api/v1/service/*` |
| **Dynamic Behavioral Analysis** | *(Intentionally not embedded — Gantry never executes untrusted code)* | **CAPEv2** sandbox integration for detonating suspicious executables/macros in isolated VMs |
| **DLP & Sensitive Data** | Built-in Proactive DLP + redaction (Australian TFN, ABN, Medicare, credit cards, API keys, private keys, custom regex policies) | Existing enterprise DLP tools (Microsoft Purview) via SIEM/webhook integration if desired |
| **SBOM & Vulnerability Gating** | Built-in CycloneDX 1.5 SBOM extraction + offline vulnerability DB matching (`package.json`, `Cargo.lock`, `requirements.txt`, JAR/APK, etc.) | Optional online **OSV.dev** lookup (strictly opt-in; blocked for `TLP:RED` / `PROTECTED+`) |
| **Cross-Domain & Governance** | TLP 2.0 & AU PSPF/ISM document-to-document classification lattice, directional policies (one-way low-to-high diode / controlled high-to-low), Separation-of-Duties quarantine review, immutable audit trail | External IdP (**Entra ID / Okta / Keycloak** via OIDC + PKCE) for enterprise SSO, and **Microsoft Sentinel / Elastic / Splunk / Syslog CEF** for SOC alerting & retention |

---

## 3. Three Clear Ways to Sell & Deploy Gantry

To avoid confusion in sales conversations, position Gantry in one of **three concrete buyer profiles**:

### Profile 1: Standalone Sovereign File Gateway *(Civilian Government, Regulated Enterprise, SMB/Mid-Market)*
- **Problem:** "External parties send us PDFs, Office docs, spreadsheets, images, and ZIPs. We need to disarm active content, block PII/secret leaks, enforce security markings, and require a second human approver before releasing files between zones — without sending classified files to a SaaS cloud."
- **What runs:** Gantry standalone (+ optional ClamAV and/or local Microsoft Defender `mdatp`).
- **Third-party reliance:** None required. Runs 100% air-gapped on a single VM or container.
- **Replaces:** Point CDR appliances, ad-hoc secure file sharing portals, manual quarantine/approval spreadsheets.

### Profile 2: High-Assurance Multi-Engine Guard *(Defence, Intelligence, Critical Infrastructure)*
- **Problem:** "Our tender / accreditation mandates multi-vendor commercial AV scanning (e.g., 10–20+ offline engines via MetaDefender Core) AND behavioral detonation (CAPEv2), PLUS sovereign Australian PSPF/ISM classification governance, Separation-of-Duties release control, and a second independent pure-Rust CDR layer."
- **What runs:** **Gantry as the Sovereign Control Plane & CDR/DLP/Classification Guard**, standing on the shoulders of **OPSWAT MetaDefender Core** (for multi-AV), **Microsoft Defender**, and/or **CAPEv2** (for detonation).
- **Why buyers love this:** You never ask Defence to rip out an accredited multi-AV engine — Gantry orchestrates it, wraps it with strict PSPF/TLP classification guardrails, adds a memory-safe Rust CDR + DLP + SBOM layer, enforces dual-person release, and streams unified telemetry to Sentinel/SIEM.

### Profile 3: Inline Proxy & AI/App Guard *(DevSecOps, Web Portals, AI Agent Pipelines)*
- **Problem:** "We want every file uploaded to our web apps, downloaded through our proxy, or ingested by internal AI agents to be scanned and disarmed automatically in milliseconds."
- **What runs:** Gantry RFC 3507 ICAP (`:1344`) behind Squid/NGINX/F5/Palo Alto, Strelka-compatible `/api/v4/ingest`, and Gantry’s built-in **MCP Server** for AI workflows.

---

## 4. Buyer & CISO Assurance Brief: "How Do I Know Gantry Can Safely Handle Malicious Files?"

When a buyer asks *"If we feed hostile nation-state or ransomware files into Gantry, how do you assure us Gantry itself won't be compromised or let malware through?"*, here are the **exact, verifiable controls** you can share — clearly distinguishing what is **enforced in code today** from **external accreditation milestones**.

### Verifiable Technical Assurances (Enforced Today)

1. **Memory-Safe Language Foundation (Pure Rust):**
   - Gantry’s HTTP/ICAP servers, file identifier, YARA engine, binary/archive/document parsers, and all 16 native CDR rebuilders are written in memory-safe Rust — eliminating buffer overflows, heap corruption, and use-after-free vulnerabilities that routinely compromise C/C++ AV/CDR gateways.
2. **Untrusted Files Are Never Executed:**
   - Gantry performs static analysis and structural reconstruction only. Uploaded files are stored content-addressed under their SHA-256 digest (`0600` file permissions, `0700` shard directories, zero execute bits, zero attacker-controlled filesystem paths).
3. **Kernel-Enforced Zero-Privilege Parser Sandbox (`--cdr-sandbox`, ON by Default):**
   - Both **Deep CDR** (`gantry --cdr-worker`) and all **8 untrusted file parsers** (`Extract`, `BinaryInspector`, `ScriptDocAnalyzer`, `QrCodeReader`, `HiddenTextAnalyzer`, `ModelInspector`, `ProactiveDlp`, `VulnSbom` via `gantry --parser-worker`) execute inside short-lived child processes ([cdr_sandbox.rs](../crates/gantry-server/src/cdr_sandbox.rs), [seccomp.rs](../crates/gantry-server/src/seccomp.rs)) with:
     - **Cleared environment:** Zero secrets, API keys, or tokens inherited from the server.
     - **OS Resource Caps (`setrlimit`):** `RLIMIT_CORE=0` (no core dumps leaking payloads), `RLIMIT_CPU`, `RLIMIT_NOFILE=64`, and Linux `RLIMIT_AS=512 MiB`, plus concurrency semaphores and parent wall-clock `kill_on_drop`.
     - **Linux `seccomp-bpf` Syscall Lockdown (`x86_64` & `aarch64`):** Installed *after* reading the payload from `stdin` and closing `stdin`, with `PR_SET_DUMPABLE=0` and `PR_SET_NO_NEW_PRIVS=1`. Any attempt to open a file (`open`/`openat`/`openat2`), open a network socket (`socket`/`connect`), spawn a process or thread (`execve`/`fork`/`clone`), or map executable memory (`mmap`/`mprotect` with `PROT_EXEC`) causes **immediate kernel termination (`SECCOMP_RET_KILL_PROCESS` / `SIGSYS`)**.
     - **Live self-test proof:** Operators can verify kernel enforcement directly inside any Linux deployment with `gantry --sandbox-selftest` and negative probes (`--sandbox-selftest-probe=open|socket|exec`).
4. **Fail-Closed CDR & Anti-Polyglot Architecture:**
   - Corrupt, encrypted, deeply nested, or unparseable documents and unsupported ICAP/Gatekeeper formats are **blocked (`Disallowed`)**, never passed through as "clean."
   - All 5 image formats undergo full pixel decode + re-encode (baking EXIF orientation upright before stripping polyglots, EXIF/GPS/XMP/ICC payloads, and trailing blobs so portrait smartphone photos never rotate sideways).
   - ZIP/OOXML containers enforce single-EOCD, bounded ZIP64, header-consistency, duplicate-entry rejection, and strict Zip-Slip blocking.
   - Verified by Pass-1 → Pass-2 strict idempotency tests ([cdr_idempotency.rs](../crates/gantry-services/tests/cdr_idempotency.rs)) and adversarial parser-differential regression tests ([security_hardening.rs](../crates/gantry-services/tests/security_hardening.rs)).
5. **Safe Analyst Handling (No Accidental Workstation Detonation):**
   - Non-image downloads force `application/octet-stream`, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: default-src 'none'; sandbox`.
   - Malware exports are neutered with ZipCrypto (`infected`) or CSE CaRT v1 framing so analysts cannot accidentally detonate a sample locally.
6. **Zero-Leakage Classification & Air-Gap Enforcement:**
   - `TLP:RED` / `PROTECTED+` samples are strictly blocked from all outbound cloud reputation/OSV/SIEM-payload exfiltration.
   - Zero external CDN/font dependencies; container runs non-root (`uid 65532`).
7. **Deep Audit, Automated Tests & Independent Real-World Verification Gauntlet:**
   - Audited using the full 10-step Cloudflare security audit methodology (358 findings & primitives remediated), backed by a living [THREAT_MODEL.md](../THREAT_MODEL.md) and **222+ automated unit, security hardening, idempotency, and end-to-end API tests**.
   - Includes a live 29-case verification harness ([scripts/cdr-gauntlet.py](../scripts/cdr-gauntlet.py)) that tests real LibreOffice/openpyxl/Pillow documents, weaponized canaries, fail-closed polyglots, RFC 3507 ICAP, and the full 16-service `seccomp-bpf` triage pipeline — verifying every rebuilt file with **independent third-party tools** (`soffice`, `pdfinfo`, `pdftoppm` visual similarity, `openpyxl`, `Pillow`, `unzip`) plus Pass-2 strict idempotency (`--corpus-dir` supported for customer file corpora).

### Roadmap for Formal Government Accreditation (Be Transparent With Buyers)
Engineering assurance gets you into technical evaluation and pilots; formal government procurement also looks for independent external artifacts:
1. **Continuous Fuzzing (`cargo-fuzz`)** — Automated 24/7 fuzz harnesses targeting every parser and CDR rebuilder with published corpus coverage.
2. **Independent Penetration Test** — CREST/CHECK-accredited third-party test with a customer-shareable attestation report.
3. **Signed Releases & Container SBOM** — Cosign-signed container images + CycloneDX release SBOM + Trivy/Grype zero-critical CI gate.
4. **Australian ISM / IRAP Control Matrix** — Formal mapping of Gantry controls against ASD Essential Eight, PSPF, and ISM requirements, followed by an IRAP assessment for PROTECTED deployments.
