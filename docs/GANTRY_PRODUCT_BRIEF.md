# Gantry by Yuma IT

**Sovereign File Security, Deep CDR & Cross-Domain Guard — Built in Australia**

*Customer Product Brief & Executive Overview*  
*Prepared by Yuma IT · Canberra, ACT · [yumait.com.au](https://yumait.com.au)*

---

## Executive Summary

Moving files across trust boundaries — from external citizens and contractors, between corporate and restricted networks, or into cloud and AI workflows — remains one of the highest-risk operations for Australian Government, Defence, and regulated enterprises.

Most organisations end up stitching together five to seven separate products to solve this problem: a Content Disarm & Reconstruction (CDR) appliance, a multi-AV scanner, a malware triage cluster, a DLP/secret scanner, an ICAP proxy filter, a managed file transfer portal, and manual email approval spreadsheets. That multi-vendor sprawl routinely costs **A$120,000–$350,000+ per year** in overlapping licenses and leaves brittle security gaps between tools.

**Gantry** replaces that fragmented stack with a **single, memory-safe, sovereign Rust platform** built in Canberra by **Yuma IT** (an Australian, majority Indigenous-owned, Supply Nation Certified Supplier). Gantry inspects, structurally disarms, checks for sensitive data and software vulnerabilities, enforces Australian PSPF/ISM protective markings, governs two-person release approvals, and orchestrates your existing antivirus, SIEM, and threat intelligence investments — all from one air-gap-ready binary.

---

## Why Organisations Choose Gantry

### 1. One Platform Instead of Five Separate Vendor SKUs
Legacy file-security vendors split every protocol and security control into separate paid modules — charging separately for core CDR, ICAP inspection, email gateway security, managed file transfer, sandboxing, and per-engine antivirus bundles.

Gantry delivers the complete file-security lifecycle in **one flat-licensed binary**:
- **Deep Structural CDR** across **81 file extensions** (PDF, Microsoft Office OOXML & templates, Visio, legacy binary `.doc`/`.xls`/`.ppt`, Outlook `.msg`, OpenDocument, RTF, EPUB, HTML/SVG, 10 raster image formats, iCalendar/vCard, JSON/XML/CSV/Text/Markdown, and recursive ZIP/TAR/7z/GZIP/BZIP2/XZ/ZSTD archives).
- **18-Service Static Malware Triage & YARA Engine** (built-in rules, PE/ELF/Mach-O binary inspection, script deobfuscation, entropy analysis, `ssdeep` fuzzy hashing, and CycloneDX 1.5 SBOM/CVE gating).
- **Native Ingress & Transport Channels:** Web Console, REST API v4, RFC 3507 ICAP Server (`:1344`), SMTP Email Gateway, S3/SharePoint Managed File Transfer connectors, watched folders, secure external dropboxes, MCP Server for AI agents, and UDP Forward-Error-Correction (FEC) data diode transport.
- **Australian Government Classification & DLP:** Native PSPF/ISM and TLP 2.0 classification lattice, automated marking detection, and Proactive DLP covering Australian TFN, ABN, ACN, Medicare, BSB, Passports, payment cards, and secrets.
- **Cross-Domain Governance & Audit Assurance:** Directional release rules, N-of-M multi-approver Separation of Duties with mandatory MFA, Ed25519 cryptographically signed release receipts, and tamper-evident hash-chained audit logs.
- **Enterprise SOC & Threat Intelligence Connectivity:** Durable SIEM shipping (Splunk HEC, Microsoft Sentinel, Elastic ECS, RFC 5425 TLS Syslog / CEF) with persistent SQLite dead-letter queue (DLQ) replay, plus bi-directional Threat Intelligence Platform (TIP) integration (STIX 2.1 / TAXII 2.1, OpenCTI, MISP).

### 2. Built for High Assurance: Memory-Safe Rust & Kernel Sandboxing
Traditional file gateways rely on decades-old C/C++ document parsers where a single crafted PDF or Office file can trigger memory corruption on a high-side appliance.

Gantry is engineered from the ground up in **memory-safe Rust**, with untrusted document parsing and CDR reconstruction isolated inside **ephemeral, OS-sandboxed worker processes** (`gantry --cdr-worker` and `--parser-worker`) locked down with cleared environments, strict CPU/memory/FD `setrlimit` caps, and Linux `seccomp-bpf` zero-network/zero-filesystem syscall confinement.

### 3. Proven CDR Fidelity Without Compromising Usability
Pixel-rasterisation tools flatten documents into bloated, uneditable image PDFs, while naive filters break tables, strip visible text, or miss obfuscated web payloads.

Gantry performs **structural Content Disarm & Reconstruction** — dismantling every file into its underlying specification graph, stripping active threats, macros, scripts, embedded executables, tracking links, and hidden metadata, and rebuilding a clean, editable, standards-compliant file from scratch.

#### Independent 23-Case Adversarial Benchmark Summary
*(Tested locally against an independent DOM/XML/PDF object-graph forensic harness covering malicious PDFs, VBA macros, obfuscated SVG/HTML XSS, RTF OLE/DDE, encrypted PDFs, nested zip-slip/executable archives, and EXIF/GPS metadata leaks)*

| Benchmark Metric | Gantry (Structural Rust CDR) | Typical Raster CDR |
| :--- | :---: | :---: |
| **Active Threats Surviving in Output** | **0 / 15** *(100% neutralised)* | 0 / 15 |
| **Residual Hygiene Findings** | **0** | N/A (rasterised) |
| **Hidden Metadata / PII Leaks** | **0** | 0 |
| **Mean Visual Layout Similarity** | **99.90%** | ~54–95% *(font/OCR drift)* |
| **Mean Searchable Text Recall** | **99.80%** | ~94–99% *(OCR dependent)* |
| **Editable Native Format Preserved** | **Yes** *(DOCX→DOCX, XLSX→XLSX, PDF→PDF)* | No *(flattened to PDF)* |
| **Pass-2 Strict Byte-Identical Idempotency** | **100%** | No |
| **Local Median Processing Time** | **~8.1 ms** | ~10,000+ ms *(VM + OCR)* |

> *Gantry also decrypts permissions-only (owner-password-only) PDFs to disarm hidden JavaScript inside while preserving 100% visual fidelity, and strictly fails closed on user-password-protected PDFs, encrypted Office containers, XXE payloads, and cross-format polyglots.*

### 4. Bring Your Own Antivirus — Zero Engine Lock-In
Most government agencies and enterprises already pay for Microsoft Defender, Sophos, ESET, Broadcom/Symantec, Trellix, or Trend Micro. Rather than forcing you to re-purchase 20–30 overlapping AV OEM licenses every year, Gantry orchestrates the engines you already own alongside built-in YARA and TIP intelligence:

- **Microsoft Defender for Endpoint (MDE):** Local `mdatp` scanning, cloud hash/reputation lookup, and automated indicator push (`mde_indicators` sink) directly into your MDE tenant.
- **ClamAV (`clamd`):** Air-gap-friendly native `zINSTREAM` scanning with signature-age monitoring and fail-closed outage enforcement.
- **Any RFC 3507 ICAP Commercial AV Appliance:** Parallel multi-engine consensus scanning across Sophos SAVDI, ESET, Broadcom/Symantec Protection Engine, Trellix, Trend Micro, or C-ICAP with live `OPTIONS`/ISTag health monitoring.
- **OPSWAT MetaDefender Core & Cloud (Optional):** Seamless REST v4 integration when a tender mandates an existing on-premises MetaDefender Core engine pool, with strict `TLP:RED` / `PROTECTED+` outbound egress guardrails.

### 5. Australian Sovereign & Indigenous Procurement Ready
Gantry is designed, engineered, and supported in **Canberra, ACT** by **Yuma IT**:
- **100% Australian sovereign codebase** — zero forced cloud dependencies, zero offshore telemetry, air-gap native.
- **Native AU PSPF & ISM alignment** — protective markings (`OFFICIAL` through `TOP SECRET`), Australian PII/tax/banking DLP, ISM-0421 passphrase rules, AES-256-GCM encryption at rest, and native TLS 1.3 / mTLS.
- **Supply Nation Certified Supplier** — majority Indigenous-owned and operated, supporting Commonwealth **Indigenous Procurement Policy (IPP)** targets directly through software licensing and professional services.

---

## Simple, Transparent Pricing (AUD)

No per-protocol SKU tax. No surprise AV engine multipliers. Unlimited file volume per node.

| Tier | Best For | Annual License (AUD, ex GST) | What's Included |
| :--- | :--- | :---: | :--- |
| **Team / Department** | Agencies, legal/finance teams, secure portals & AI pipelines | **A$15,000 / yr** | 1 production node · All 81 CDR formats · 18-service triage & YARA · Web, REST API, ICAP, SMTP & MCP · ClamAV + BYO AV connectors · SIEM & TIP integrations · Business-hours Canberra support |
| **Enterprise / Gov Node** | Regulated enterprises, state & federal departments (`OFFICIAL: Sensitive`+) | **A$35,000 / yr** | 1 production node + 1 non-prod/staging node · Everything in Team · AU PSPF/ISM markings & DLP · Dual-control N-of-M MFA approvals & Ed25519 receipts · Outbound ICAP Multi-AV + MDE + MetaDefender Core orchestration · Priority SLA & onboarding |
| **Defence / HA Site** | High-availability enclaves, cross-domain gateways & data diode deployments | **A$85,000 / yr** | Unlimited HA nodes per site (active/standby + staging) · Full cross-domain directional guard & UDP FEC diode transport · Dedicated Canberra engineering support, custom YARA/DLP policy packs & accreditation documentation pack |

### Total Cost of Ownership vs. Legacy Multi-SKU Stacks
For a typical 2-node HA government deployment needing CDR, Multi-AV, ICAP, Email, MFT, and DLP, legacy multi-SKU stacks commonly run **A$120,000–$350,000+ per year** (rising above **A$500,000/yr** with legacy cross-domain hardware). Gantry typically reduces annual licensing overhead by **60–75%** while consolidating administration into a single sovereign platform.

---

## Deployment Options

- **Single Container / VM Appliance:** Hardened, non-root LTS Docker image (`gantry --healthcheck`) or standalone static Linux binary — deployable in under 5 minutes.
- **Air-Gapped & Classified Enclaves:** Runs 100% offline with zero internet requirements; supports offline vulnerability databases, local YARA/STIX bundles, and UDP FEC transfer across physical one-way optical diodes.
- **Cloud-Native Sovereign Hosting:** Runs cleanly on AWS Sydney (`ap-southeast-2`), Azure Australia East, or sovereign Australian private clouds with native TLS 1.3 / mTLS and Prometheus `/metrics`.

---

## Start a 30-Day Guided Pilot

Put Gantry side-by-side against your real-world file traffic in your own environment:

1. **Week 1 — Deploy & Connect:** Stand up Gantry on-prem or in your Australian cloud VPC; wire in your SIEM, IdP (Entra ID / Okta), and existing AV engine(s).
2. **Week 2 — Shadow Mode & Tuning:** Mirror real ingress traffic through Gantry's CDR, DLP, and classification policies with zero disruption to users.
3. **Weeks 3–4 — Assurance Review:** Review visual fidelity, threat-removal audit logs, Ed25519 release receipts, and executive TCO report with Yuma IT's Canberra engineers.

**Contact Yuma IT**  
Website: [yumait.com.au](https://yumait.com.au)  
Email: [hello@yumait.com.au](mailto:hello@yumait.com.au)  
Location: Canberra, Australian Capital Territory

---

*Trademark Notice: Microsoft Defender for Endpoint, Microsoft Sentinel, Microsoft Entra ID, OPSWAT MetaDefender, Splunk, Elastic, Sophos, ESET, Broadcom/Symantec, Trellix, and Trend Micro are trademarks of their respective owners. Gantry is an independent sovereign product developed by Yuma IT and is not affiliated with, sponsored by, or endorsed by these vendors. Third-party integrations connect to customer-licensed instances via standard APIs and protocols.*
