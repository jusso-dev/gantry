export interface DocStep {
  title: string;
  body: string;
  actionLabel?: string;
  actionTo?: string;
  code?: {
    label?: string;
    language?: string;
    content: string;
  };
}

export interface DocTable {
  headers: string[];
  rows: Array<{
    cells: string[];
    actionLabel?: string;
    actionTo?: string;
  }>;
}

export interface DocCallout {
  tone: 'info' | 'warn' | 'tip';
  title: string;
  body: string;
}

export interface DocSection {
  id: string;
  heading: string;
  paragraphs?: string[];
  bullets?: string[];
  steps?: DocStep[];
  table?: DocTable;
  callout?: DocCallout;
  code?: {
    label?: string;
    language?: string;
    content: string;
  };
  diagram?: 'architecture' | 'verdicts';
}

export interface DocPage {
  slug: string;
  group: 'Start here' | 'How-to guides' | 'Administration & integrations' | 'Reference';
  title: string;
  summary: string;
  primaryAction?: {
    label: string;
    to: string;
  };
  sections: DocSection[];
}

export const DOC_GROUPS: Array<DocPage['group']> = [
  'Start here',
  'How-to guides',
  'Administration & integrations',
  'Reference',
];

export const DOC_PAGES: DocPage[] = [
  {
    slug: 'overview',
    group: 'Start here',
    title: 'What is Gantry?',
    summary:
      'Gantry is a self-contained file sanitization, malware triage, and cross-domain transfer platform built in Rust. It cleans untrusted files, inspects them for threats and sensitive data, and controls how files move between networks.',
    primaryAction: { label: 'Open Overview', to: '/' },
    sections: [
      {
        id: 'plain-english',
        heading: 'In plain English',
        paragraphs: [
          'Organizations constantly receive untrusted files — email attachments, vendor portals, USB media, external partner uploads, and cross-network transfers. Traditional antivirus tries to guess whether a file is bad. Gantry takes a stronger approach: it can structurally disarm and rebuild files (Content Disarm & Reconstruction, or CDR), scan them across 16 analysis engines, check for leaked secrets or PII (Proactive DLP), inspect software packages for known CVEs, and hold sensitive transfers for two-person human approval.',
          'Everything compiles into a single Rust binary with embedded SQLite storage and a self-hosted web console. It runs completely offline in air-gapped environments with zero external fonts, CDNs, Elasticsearch clusters, or Redis sidecars required.',
        ],
        callout: {
          tone: 'tip',
          title: 'Built for both everyday operators and high-assurance networks',
          body: 'You can use Gantry simply to clean a suspicious PDF or Office document in two clicks, or run it as an automated gateway with RFC 3507 ICAP, Microsoft Defender for Endpoint (MDE), TLP 2.0 / Australian PSPF/ISM classifications, and Separation-of-Duties quarantine approvals.',
        },
      },
      {
        id: 'which-tool',
        heading: 'Which page should I use?',
        paragraphs: [
          'Gantry groups its tools by what you are trying to accomplish. Start with the row that matches your task:',
        ],
        table: {
          headers: ['What you want to do', 'Use this page', 'When to pick it'],
          rows: [
            {
              cells: [
                'Get a safe, cleaned copy of an untrusted file',
                'Clean file',
                'You received a PDF, Word/Excel/PowerPoint, image, HTML, SVG, or ZIP and want active scripts, macros, and metadata stripped.',
              ],
              actionLabel: 'Open Clean file',
              actionTo: '/clean',
            },
            {
              cells: [
                'Investigate whether a file, URL, or hash is malicious',
                'Submit & Submissions',
                'You want a deep forensic verdict score, recursive archive tree, YARA/MITRE ATT&CK matches, Hex/Strings inspection, and IOC extraction.',
              ],
              actionLabel: 'Open Submit',
              actionTo: '/submit',
            },
            {
              cells: [
                'Screen a file through DLP, CDR, SBOM/CVE, and threat intel in one pass',
                'Gatekeeper',
                'You want to test or enforce a channel policy (email, web upload, USB kiosk) combining true-type checks, secret redaction, CDR, and CVE gates.',
              ],
              actionLabel: 'Open Gatekeeper',
              actionTo: '/gatekeeper',
            },
            {
              cells: [
                'Move files across security domains or run an external dropbox',
                'Transfers',
                'You need directional policies (low-to-high / high-to-low), two-person quarantine approval, watched folders, or time-limited external share links.',
              ],
              actionLabel: 'Open Transfers',
              actionTo: '/transfers',
            },
            {
              cells: [
                'Work through escalated high-severity detections',
                'Alerts',
                'Files scoring above your alert threshold (default 500) appear here for analyst triage, verdict voting, labels, and audit tracking.',
              ],
              actionLabel: 'Open Alerts',
              actionTo: '/alerts',
            },
            {
              cells: [
                'Look up a hash, filename, domain, or past scan',
                'Search (press /)',
                'Lucene-style search across submissions, files, alerts, signatures, heuristics, and lists.',
              ],
              actionLabel: 'Open Search',
              actionTo: '/search',
            },
          ],
        },
      },
      {
        id: 'first-login',
        heading: 'First-time sign-in & account setup',
        steps: [
          {
            title: 'Sign in with your operator account',
            body: 'On a fresh deployment, Gantry seeds an `admin` account using the `GANTRY_ADMIN_PASSWORD` environment variable. If two-factor authentication (TOTP) is enrolled on your account, you will be prompted for a 6-digit authenticator code (or a single-use recovery code).',
          },
          {
            title: 'Turn on two-factor authentication (recommended)',
            body: 'Go to Transfers → Folders & identity, click Enroll TOTP, scan the offline QR code or enter the Base32 secret into your authenticator app, verify a 6-digit code, and store the 8 single-use recovery codes safely offline.',
            actionLabel: 'Open Identity & MFA',
            actionTo: '/transfers',
          },
          {
            title: 'Generate a scoped API key for automation',
            body: 'Open Account to create read (R), write (W), or extended (E) API keys (`gnt_...`) for CI pipelines, curl scripts, ICAP/ingress integrations, or MCP agents.',
            actionLabel: 'Open Account',
            actionTo: '/account',
          },
        ],
      },
    ],
  },
  {
    slug: 'positioning',
    group: 'Start here',
    title: 'Positioning, integrations & assurance',
    summary:
      'What Gantry solves natively as a Sovereign File Security & Cross-Domain Control Plane, where it stands on the shoulders of third-party giants (MetaDefender, MDE, ClamAV, CAPEv2), and how malicious files are safely contained.',
    primaryAction: { label: 'View System & Sandbox Status', to: '/manage/status' },
    sections: [
      {
        id: 'elevator-pitch',
        heading: 'What Gantry solves natively vs. third-party giants',
        paragraphs: [
          'Gantry is a sovereign, air-gap-ready File Security & Cross-Domain Control Plane. Instead of stitching together separate upload portals, CDR appliances, DLP scanners, quarantine spreadsheets, and ICAP filters, Gantry unifies policy enforcement, pure-Rust Deep CDR, Proactive DLP, offline SBOM/CVE gating, TLP/PSPF classification enforcement, and Separation-of-Duties approval into one deployable binary.',
          'Where specialized commercial coverage is needed — such as 20+ offline commercial AV engines or live Windows VM detonation — Gantry stands on the shoulders of giants via built-in connectors and its External Worker SDK (`/api/v1/service/*`).',
        ],
        table: {
          headers: ['Layer', 'Built into Gantry natively (offline)', 'Optional third-party giants'],
          rows: [
            {
              cells: [
                'Deep CDR (Sanitization)',
                'Fail-closed pure-Rust rebuilders for 16 core formats (PDF, OOXML, ODF, RTF, EML, CSV, HTML, SVG, 5 image formats, ZIP) inside seccomp-bpf workers',
                'Dangerzone hook (pixel-flattened PDFs) or OPSWAT MetaDefender Core for niche/legacy formats (CAD/DWG, legacy .doc/.xls/.ppt)',
              ],
              actionLabel: 'Clean file',
              actionTo: '/clean',
            },
            {
              cells: [
                'Malware & AV Detection',
                'Pure-Rust YARA engine, PE/ELF/Mach-O inspector, script/macro deobfuscation, entropy & ssdeep, SHA-256 badlist/safelist',
                'Microsoft Defender (local mdatp + MDE Cloud), ClamAV (clamd), OPSWAT MetaDefender Core (20+ commercial AV engines), custom AV workers',
              ],
              actionLabel: 'Services',
              actionTo: '/manage/services',
            },
            {
              cells: [
                'Behavioral Detonation',
                'Intentionally never executes untrusted files inside Gantry',
                'CAPEv2 dynamic sandbox integration for VM behavioral detonation',
              ],
            },
            {
              cells: [
                'DLP & SBOM Gating',
                'Proactive DLP + redaction (AU TFN/ABN/Medicare, cards, secrets, custom rules) and CycloneDX 1.5 offline SBOM/CVE matching',
                'Opt-in online OSV.dev enrichment (strictly blocked for TLP:RED / PROTECTED+)',
              ],
              actionLabel: 'Gatekeeper',
              actionTo: '/gatekeeper',
            },
            {
              cells: [
                'Cross-Domain & Identity',
                'TLP 2.0 & AU PSPF/ISM lattice, directional policies, Separation-of-Duties quarantine, TOTP MFA, external dropboxes, audit log',
                'Entra ID / Okta / Keycloak (OIDC/PKCE) + Sentinel, Elastic, Splunk, Syslog CEF & MDE Indicator push',
              ],
              actionLabel: 'Transfers',
              actionTo: '/transfers',
            },
          ],
        },
      },
      {
        id: 'deployment-profiles',
        heading: 'Three standard deployment profiles',
        bullets: [
          'Standalone Sovereign File Gateway: Gantry standalone (+ optional ClamAV / local MDE) for civilian government and regulated enterprises needing air-gap CDR, DLP, SBOM gating, and dual-person release without SaaS egress.',
          'High-Assurance Multi-Engine Guard: Gantry as the sovereign PSPF/TLP control plane, pure-Rust CDR/DLP layer, and Separation-of-Duties gate orchestrating OPSWAT MetaDefender Core (multi-AV) and/or CAPEv2 (detonation).',
          'Inline Proxy & AI/App Guard: RFC 3507 ICAP (:1344) behind Squid/NGINX/F5/Palo Alto, Strelka-compatible /api/v4/ingest, and the built-in 23-tool MCP server for AI pipelines.',
        ],
      },
      {
        id: 'malicious-file-assurance',
        heading: 'How Gantry safely contains hostile files',
        paragraphs: [
          'Every untrusted document, image, archive, and binary parser runs in memory-safe Rust without ever executing uploaded files. On Linux, Gantry isolates Deep CDR (`--cdr-worker`) and all 5 untrusted triage parsers (`Extract`, `BinaryInspector`, `ScriptDocAnalyzer`, `ProactiveDlp`, `VulnSbom` via `--parser-worker`) inside ephemeral child processes locked down by the Linux kernel:',
        ],
        bullets: [
          'Cleared environment: Zero server secrets, API keys, or tokens are inherited by parser workers.',
          'OS resource caps (`setrlimit`): `RLIMIT_CORE=0`, bounded `RLIMIT_CPU`, `RLIMIT_NOFILE=64`, Linux `RLIMIT_AS=512 MiB`, bounded concurrency, and parent `kill_on_drop`.',
          'Linux `seccomp-bpf` syscall lockdown (`x86_64` & `aarch64`): `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`, and a strict BPF allowlist blocking `open`/`openat`, `socket`/`connect`, `execve`/`fork`/`clone`, and `PROT_EXEC` (`W^X`) with instant kernel termination (`SIGSYS`).',
          'Fail-closed outputs & safe analyst downloads: Corrupt/polyglot/unsupported files fail closed (`Disallowed`), images bake EXIF orientation upright before stripping GPS/EXIF metadata, raw downloads force `application/octet-stream` + `sandbox` CSP, and malware exports use ZipCrypto (`infected`) or CSE CaRT v1.',
        ],
        code: {
          label: 'Verify live Linux seccomp-bpf lockdown & run the 29-case real-world CDR gauntlet',
          language: 'bash',
          content: `# 1. Verify normal CDR passes under active seccomp-bpf + rlimits (expect exit 0)
docker exec gantry-homelab /usr/local/bin/gantry --sandbox-selftest

# 2. Verify forbidden syscalls are instantaneously killed by the Linux kernel (expect exit 159 / SIGSYS)
docker exec gantry-homelab /usr/local/bin/gantry --sandbox-selftest --sandbox-selftest-probe=open
docker exec gantry-homelab /usr/local/bin/gantry --sandbox-selftest --sandbox-selftest-probe=socket
docker exec gantry-homelab /usr/local/bin/gantry --sandbox-selftest --sandbox-selftest-probe=exec

# 3. Run the 29-case real-world CDR, visual fidelity, ICAP & seccomp gauntlet (add --corpus-dir for your own files)
GANTRY_API_KEY="gnt_..." python3 scripts/cdr-gauntlet.py --url https://gantry.example.org --icap-host gantry.example.org`,
        },
        callout: {
          tone: 'info',
          title: 'Live verification in the console',
          body: 'Open Manage → System status to confirm Parser sandbox reports SECCOMP-BPF (Linux) or RLIMITS (macOS) alongside live ICAP and SIEM sink telemetry.',
        },
      },
    ],
  },
  {
    slug: 'how-it-works',
    group: 'Start here',
    title: 'How Gantry works',
    summary:
      'Understand Gantry’s four processing paths — Structural CDR, the 5-Stage Malware Triage pipeline, Gatekeeper channel evaluation, and Cross-Domain Separation of Duties.',
    sections: [
      {
        id: 'pipeline-overview',
        heading: 'Four core workflows in one binary',
        paragraphs: [
          'Instead of bolting separate products together, Gantry shares a single content-addressed filestore, classification lattice, and pure-Rust analysis engine across four operational paths:',
        ],
        diagram: 'architecture',
      },
      {
        id: 'cdr-vs-av',
        heading: 'Why CDR + Multi-Engine AV together?',
        paragraphs: [
          'Antivirus signatures and heuristics detect known and suspicious threats, but zero-day weaponized documents can still slip past static scanners. Content Disarm & Reconstruction (CDR) assumes every incoming file is untrusted: it parses the file grammar (PDF object graphs, ECMA-376 OOXML XML parts, raw image pixels, HTML/SVG DOM trees, ZIP archives), discards active elements like macros, JavaScript, embedded OLE objects, DDE formulas, and hidden metadata, and rebuilds a clean, spec-compliant file.',
          'Pairing CDR with 16 built-in analyzers — including pure-Rust YARA, Proactive DLP, CycloneDX SBOM/CVE inspection, ClamAV, and Microsoft Defender for Endpoint (MDE) — gives you both forensic visibility and safe file delivery.',
        ],
      },
      {
        id: 'verdict-scale',
        heading: 'Understanding verdict scores',
        paragraphs: [
          'Every submission receives a numeric score aggregated from triggered heuristics across all extracted child files. Alerts are automatically created when a submission reaches or exceeds the alert threshold (default 500).',
        ],
        diagram: 'verdicts',
      },
      {
        id: 'classifications',
        heading: 'Classification & air-gap guardrails',
        paragraphs: [
          'Gantry enforces hierarchical classifications on every submission, file, alert, search query, and transfer. Out of the box it runs FIRST TLP 2.0 (`TLP:CLEAR` → `TLP:RED`), or switch to `--classification-preset au-pspf-ism` for Australian Government PSPF/ISM markings (`OFFICIAL`, `OFFICIAL: Sensitive`, `PROTECTED`, `SECRET`, `TOP SECRET`, plus `CABINET` / `AUSTEO` / `AGAO` / `REL FVEY`).',
          'Any file classified `TLP:AMBER+STRICT`, `TLP:RED`, `PROTECTED`, `SECRET`, `TOP SECRET`, or carrying caveats/dissemination groups is automatically blocked from outbound cloud lookups (MDE Cloud, VirusTotal, MetaDefender, CAPEv2) and external SIEM/indicator exports.',
        ],
      },
    ],
  },
  {
    slug: 'clean-a-file',
    group: 'How-to guides',
    title: 'Clean an untrusted file (CDR)',
    summary:
      'Step-by-step instructions for stripping macros, scripts, metadata, and hidden payloads from documents, images, and archives.',
    primaryAction: { label: 'Open Clean file', to: '/clean' },
    sections: [
      {
        id: 'supported-formats',
        heading: 'Supported CDR formats',
        bullets: [
          'PDF (`.pdf`) — reachable object-graph rebuild with fresh xref table; removes JavaScript, OpenAction/Launch actions, AcroForm/XFA, embedded files, and metadata; rejects encrypted PDFs under strict policy.',
          'Microsoft Office OOXML (`.docx`, `.docm`, `.xlsx`, `.xlsm`, `.pptx`, `.pptm`) — ECMA-376 allow-list rebuild; strips VBA macros (`.docm` → `.docx`), ActiveX, DDE, external templates, hidden sheets/slides, tracked changes, and document properties.',
          'OpenDocument, RTF, Email & CSV (`.odt`, `.ods`, `.odp`, `.rtf`, `.eml`, `.csv`) — strips scripts, embedded objects, formula injection (`=CMD|...`), and sensitive email headers.',
          'Images (`.jpg`, `.png`, `.gif`, `.bmp`, `.webp`) — full pixel decode and clean re-encode, eliminating EXIF/XMP/IPTC metadata and trailing polyglot payloads.',
          'Web markup (`.html`, `.htm`, `.svg`) — removes `<script>`, inline event handlers (`onload`, `onclick`), `javascript:` URIs, external iframes, and XXE entities.',
          'Archives (`.zip`) — recursive sanitization of every nested member, Zip Slip path normalization, `.txt` placeholders for disallowed members, and generated `manifest.json`.',
        ],
      },
      {
        id: 'ui-steps',
        heading: 'Clean a file in the web console',
        steps: [
          {
            title: 'Open Clean file',
            body: 'Click Sanitize & transfer → Clean file in the left sidebar.',
            actionLabel: 'Go to Clean file',
            actionTo: '/clean',
          },
          {
            title: 'Select a CDR policy',
            body: 'Choose `default` (balanced — sanitises active threats and metadata while preserving usability), `strict` (disallows macros, JavaScript, ActiveX, and risky embedded content outright), or `permissive` (retains benign metadata and hyperlinks). Click Inspect rules to review exact switches.',
          },
          {
            title: 'Drop or choose your file, then click Clean & rebuild',
            body: 'Gantry runs the 4-stage pipeline (Inspect → Sanitise → Rebuild → Deliver) in milliseconds.',
          },
          {
            title: 'Review the outcome and download the rebuilt file',
            body: 'Check the outcome banner: `Sanitised` (active threats removed & file rebuilt), `Clean` (verified structurally clean), `Disallowed` (blocked by policy), or `Unsupported`. Inspect exact removed items in the Summary, XML report, or JSON report tabs, then click Download clean file.',
          },
        ],
      },
      {
        id: 'api-cdr',
        heading: 'Clean a file via API (automation)',
        paragraphs: [
          'Call `POST /api/v4/cdr/protect/` synchronously from email gateways, upload handlers, or CI scripts. Pass `response_mode=binary` to stream back the clean file directly (with `X-Gantry-CDR-Outcome` and `X-Applied-Policy` headers), or `response_mode=json` for base64 output plus the full item-by-item report.',
        ],
        code: {
          label: 'Sanitize a macro-enabled document via curl',
          language: 'bash',
          content: `curl -sS -X POST "https://<gantry-host>/api/v4/cdr/protect/?policy=strict&response_mode=binary" \\
  -H "Authorization: Bearer $GANTRY_API_KEY" \\
  -F "bin=@./invoice.docm" \\
  -D - -o invoice-clean.docx`,
        },
      },
    ],
  },
  {
    slug: 'investigate-malware',
    group: 'How-to guides',
    title: 'Scan & investigate a suspicious file',
    summary:
      'Submit files, URLs, or hashes for full 5-stage analysis, navigate recursive file trees, and triage alerts.',
    primaryAction: { label: 'Open Submit', to: '/submit' },
    sections: [
      {
        id: 'submit-steps',
        heading: 'Submit a sample for full triage',
        steps: [
          {
            title: 'Open Submit (or drop directly onto Overview → Quick scan)',
            body: 'For quick triage with default settings, drag a file onto the Quick scan box on Overview. For custom classification, deep scanning, or URL/hash submission, open Triage → Submit.',
            actionLabel: 'Go to Submit',
            actionTo: '/submit',
          },
          {
            title: 'Set classification and scan options',
            body: 'Choose File upload or URL, hash, or text. Pick the appropriate classification marking (`TLP:CLEAR`..`TLP:RED` or PSPF level). Enable Deep scan to force full analysis even on safelisted hashes, or Generate alert to guarantee an alert entry.',
          },
          {
            title: 'Select services and click Start analysis',
            body: 'All enabled services are selected by default. Click Start analysis — Gantry immediately redirects to the live Submission Detail view and streams progress over WebSockets.',
          },
        ],
      },
      {
        id: 'read-results',
        heading: 'Read Submission Detail & File Inspector',
        steps: [
          {
            title: 'Start with Detection summary',
            body: 'Click any MITRE ATT&CK technique, heuristic pill, or extracted IOC at the top to highlight exactly which files in the recursive File tree triggered it.',
          },
          {
            title: 'Walk the recursive File tree',
            body: 'Archives, decoded Base64 payloads, and CDR-rebuilt artifacts appear nested beneath the parent file with individual scores. Click any node to inspect it on the right.',
          },
          {
            title: 'Inspect Analysis Results, Hex, and Strings',
            body: 'Expand service sections (`YaraScanner`, `FrankenStrings`, `BinaryInspector`, `ScriptDocAnalyzer`, `ProactiveDlp`, `VulnSbom`, `CdrSanitizer`, `MicrosoftDefender`). Switch to Hex Viewer or Strings Viewer for low-level inspection, or use the top action bar to download Raw / ZIP / CaRT / CDR Disarm copies or add the SHA-256 to your Badlist or Safelist.',
          },
        ],
      },
      {
        id: 'triage-alerts',
        heading: 'Triage escalated alerts',
        steps: [
          {
            title: 'Open Triage → Alerts',
            body: 'Submissions scoring ≥ 500 (configurable via `--alert-threshold`) automatically create alerts.',
            actionLabel: 'Go to Alerts',
            actionTo: '/alerts',
          },
          {
            title: 'Investigate in the slide-over drawer',
            body: 'Click any alert row to open the right-hand investigation drawer without losing your queue position. Claim ownership, update Status (`ASSESS`, `TRIAGE`, `MALICIOUS`, `NON-MALICIOUS`) and Priority, vote on verdict, add labels (e.g. `PHISHING`), or jump straight to the full Submission.',
          },
          {
            title: 'Search across everything with /',
            body: 'Press `/` anywhere in Gantry to jump to the command search bar. Use Lucene filters like `max_score:>=500 AND state:completed`, `al.yara:*`, or paste any SHA-256 hash.',
            actionLabel: 'Go to Search',
            actionTo: '/search',
          },
        ],
      },
    ],
  },
  {
    slug: 'gatekeeper-dlp-sbom',
    group: 'How-to guides',
    title: 'Use Gatekeeper, DLP & SBOM checks',
    summary:
      'Run unified channel gate policies combining true-type verification, secret/PII redaction, CDR watermarking, CVE gating, and offline threat feeds.',
    primaryAction: { label: 'Open Gatekeeper', to: '/gatekeeper' },
    sections: [
      {
        id: 'profiles-tab',
        heading: '1. Evaluate & customize Gatekeeper profiles',
        paragraphs: [
          'Gatekeeper combines five checks into one named profile per ingress channel (`default`, `email-gateway`, `kiosk`, `zero-trust`, or custom profiles): True-Type verification (detects spoofed extensions like `.exe` renamed to `.pdf`), Threat Score cap, Proactive DLP mode, CDR policy (+ optional visual watermark), and CVE severity + encrypted archive gates.',
        ],
        steps: [
          {
            title: 'Pick a channel profile',
            body: 'Open Sanitize & transfer → Gatekeeper → Profiles and click Use in test bench on any profile (e.g. `email-gateway` or `zero-trust`).',
            actionLabel: 'Open Gatekeeper',
            actionTo: '/gatekeeper',
          },
          {
            title: 'Run an evaluation',
            body: 'Upload a file or click a built-in preset (`Clean CSV`, `Formula + PII CSV`, `Spoofed .pdf`) and click Run evaluation. Review the final decision (`Allow`, `Sanitize`, `Quarantine`, or `Block`) and the stage-by-stage breakdown.',
          },
          {
            title: 'Create or edit profiles (Admin)',
            body: 'Click + New profile to tailor thresholds, DLP mode (`off`, `detect`, `redact`, `block`), CDR policy, watermarking, and encrypted archive disposition per business channel.',
          },
        ],
      },
      {
        id: 'dlp-tab',
        heading: '2. Scan & redact sensitive data (Proactive DLP)',
        paragraphs: [
          'Open the DLP tab to scan text, CSV, JSON, Office documents, or PDFs for AWS/GitHub/GCP/Stripe secrets, private keys, credit cards (Luhn-validated), IBANs, Australian TFNs & Medicare numbers (checksum-validated), and US SSNs — plus custom regex rules.',
        ],
        steps: [
          {
            title: 'Select a DLP policy',
            body: 'Pick `default` (detect), `strict` (block), or `redact` (inline masking with `[REDACTED]`), or add custom regex rules.',
          },
          {
            title: 'Scan and download redacted output',
            body: 'Run a scan to inspect masked matches, severity, and byte locations. Under `redact`, download the cleaned artifact directly.',
          },
        ],
      },
      {
        id: 'sbom-tab',
        heading: '3. Inspect SBOMs & CVEs offline',
        paragraphs: [
          'Open the SBOM & CVEs tab to upload `package-lock.json`, `Cargo.lock`, `requirements.txt`, `go.mod`, `pom.xml`, JAR/wheel archives, or ZIP bundles. Gantry extracts all software components, matches them offline against the built-in/bundled OSV advisory database, gates by severity (`critical` / `high` / `medium` / `low`), and lets you export a CycloneDX 1.5 JSON SBOM.',
        ],
      },
      {
        id: 'feeds-tab',
        heading: '4. Threat feeds & IOC lookups',
        paragraphs: [
          'Open the Threat feeds tab to check any SHA-256, domain, IP, or URL against local badlists, imported offline threat feeds (MalwareBazaar, ThreatFox, YARA bundles, OSV bundles), and optional cloud intel. If you mark a lookup `TLP:RED`, Gantry locks the query strictly to local offline stores.',
        ],
      },
    ],
  },
  {
    slug: 'cross-domain-transfers',
    group: 'How-to guides',
    title: 'Cross-domain transfers & external dropboxes',
    summary:
      'Enforce directional transfer rules, approve quarantined releases under two-person Separation of Duties, and share secure dropboxes with external partners.',
    primaryAction: { label: 'Open Transfers', to: '/transfers' },
    sections: [
      {
        id: 'submit-transfer',
        heading: '1. Submit a directional cross-domain transfer',
        steps: [
          {
            title: 'Open Transfers → Policies & submit',
            body: 'Review the active directional policies: `one-way-low-to-high` (blocks all high-to-low return traffic), `bidirectional-controlled` (allows controlled return only after CDR, DLP-clean verification, and human approval), and `external-exchange`.',
            actionLabel: 'Open Transfers',
            actionTo: '/transfers',
          },
          {
            title: 'Fill in transfer metadata and submit',
            body: 'Select the policy, Gatekeeper profile, source/target domains, source/target classifications, and file. Optionally supply an `Idempotency-Key` (safe retries for 24h) or mark Urgent for expedited review.',
          },
          {
            title: 'Check the outcome',
            body: 'Safe low-to-high transfers release immediately with a clean download. High-to-low releases, DLP holds, or encrypted archives automatically route to the Quarantine queue.',
          },
        ],
      },
      {
        id: 'quarantine-sod',
        heading: '2. Review quarantined files (Separation of Duties)',
        callout: {
          tone: 'warn',
          title: 'Two-person Separation of Duties is strictly enforced',
          body: 'The operator who submitted a transfer (or is named as its sponsor) can NEVER approve its release — even if they hold the admin role. A second account with the `approver` or `admin` role must review and record an audit justification.',
        },
        steps: [
          {
            title: 'Open Transfers → Quarantine',
            body: 'Filter by `Pending review` and click a held transfer to inspect its domains, classification change, SHA-256, and exact hold reasons.',
          },
          {
            title: 'Record an audit decision',
            body: 'Enter a mandatory Audit justification (e.g. declassification reference or manual verification notes), optionally flag Urgent / out-of-hours override, and click Approve & release, Mark remediated, or Reject. Every decision is written to the audit log.',
          },
        ],
      },
      {
        id: 'external-shares',
        heading: '3. Create & use external entity dropboxes',
        steps: [
          {
            title: 'Create a share link (Transfers → External shares)',
            body: 'Enter the external entity name (e.g. a regulated entity or vendor), choose the mode (`write_only` upload dropbox, `read_only` download link, or `read_write`), set expiry hours, max uses (1 = one-time link), optional passphrase, Gatekeeper profile, and retention purpose.',
          },
          {
            title: 'Copy the one-time share URL immediately',
            body: 'Gantry displays the full `/share/<token>` link once and stores only a cryptographic hash of the token and passphrase. Send the link to the external party (and the passphrase out-of-band).',
          },
          {
            title: 'What the external user sees',
            body: 'External senders open `/share/<token>` with zero Gantry account required, enter the passphrase if configured, upload their file, and receive a SHA-256 receipt. Every upload is automatically screened by your chosen Gatekeeper profile.',
          },
        ],
      },
      {
        id: 'folders-identity',
        heading: '4. Watched folders, TOTP MFA & OIDC/LDAPS',
        paragraphs: [
          'Under Transfers → Folders & identity, every operator can enroll RFC 6238 TOTP MFA and manage recovery codes. Administrators can also configure connectors that pick up files automatically from a local folder, S3, SharePoint, SFTP, or SMB (inbox → malware scan, Gatekeeper, and directional policy → outbox/quarantine under `<data-dir>/transfers/`) and configure OIDC / LDAPS identity providers.',
        ],
      },
    ],
  },
  {
    slug: 'admin-deployment',
    group: 'Administration & integrations',
    title: 'Admin & deployment runbook',
    summary:
      'Production security checklist, Docker & single-binary deployment, user/RBAC management, CDR policies, backups, and troubleshooting.',
    primaryAction: { label: 'Open System status', to: '/status' },
    sections: [
      {
        id: 'prod-checklist',
        heading: 'Production security checklist',
        bullets: [
          'Always set a strong `GANTRY_ADMIN_PASSWORD` before first boot and never enable `GANTRY_NO_AUTH=true` outside local development.',
          'Enable OS-rlimit CDR isolation with `--cdr-sandbox` / `GANTRY_CDR_SANDBOX=true` (on by default in `docker-compose.yml`).',
          'Terminate HTTPS via reverse proxy or Tailscale Serve and set `--cookie-secure` / `GANTRY_COOKIE_SECURE=true` (or forward `X-Forwarded-Proto: https`).',
          'Select your classification scheme at launch: default TLP 2.0 or `--classification-preset au-pspf-ism` for Australian Government markings.',
          'Configure `GANTRY_LOG_FORMAT=json` and at least one SIEM sink on `/status` for centralized security monitoring.',
        ],
      },
      {
        id: 'deploy-docker',
        heading: 'Deploy with Docker Compose',
        code: {
          label: 'Production Docker Compose launch',
          language: 'bash',
          content: `export GANTRY_ADMIN_PASSWORD="$(openssl rand -base64 24)"
export GANTRY_CDR_SANDBOX=true
export GANTRY_COOKIE_SECURE=true
export GANTRY_CLASSIFICATION_PRESET=au-pspf-ism   # optional: omit for TLP 2.0

docker compose up -d --build
curl -fsS http://127.0.0.1:8080/readyz`,
        },
      },
      {
        id: 'users-rbac',
        heading: 'Manage users, roles & CDR policies',
        steps: [
          {
            title: 'Create operator accounts (System → Users)',
            body: 'Assign each user their maximum classification clearance and role (`admin`, `approver`, `auditor`, `submitter`). Keep submitters and approvers separate to uphold two-person Separation of Duties.',
            actionLabel: 'Open Users',
            actionTo: '/admin/users',
          },
          {
            title: 'Tune CDR policies (Sanitize & transfer → Policies)',
            body: 'Customize `Allow`, `Sanitise`, or `Disallow` per threat class across PDF, Office, Images, HTML/SVG, and Archives, set engine resource limits (max file size, timeout, archive depth), or search the Permanent Item ID Catalogue (`1001..9006`).',
            actionLabel: 'Open CDR policies',
            actionTo: '/manage/policies',
          },
          {
            title: 'Monitor health & audit logs (System → Status)',
            body: 'Inspect `/healthz` (liveness), `/readyz` (datastore & filestore readiness), `/metrics` (Prometheus exposition), ICAP stats, SIEM sink delivery counters, and the security audit log.',
            actionLabel: 'Open System status',
            actionTo: '/status',
          },
        ],
      },
      {
        id: 'backups',
        heading: 'Backups & recovery',
        paragraphs: [
          'All persistent state lives under `--data-dir` (default `/data` in Docker): `gantry.db` (SQLite WAL mode) and `filestore/` (4-level hex-sharded blobs). Use SQLite online backup so you never copy a mid-write WAL file:',
        ],
        code: {
          label: 'Safe online backup of SQLite WAL + filestore',
          language: 'bash',
          content: `sqlite3 /data/gantry.db ".backup '/backups/gantry-$(date +%F).db'"
rsync -a /data/filestore/ /backups/filestore/`,
        },
      },
    ],
  },
  {
    slug: 'mde-and-integrations',
    group: 'Administration & integrations',
    title: 'Microsoft Defender (MDE), ICAP, API & MCP',
    summary:
      'Connect Gantry to Microsoft Defender for Endpoint (3 layers), ClamAV, RFC 3507 ICAP proxies, SIEM sinks, Strelka fast-path ingress, and AI/SOC MCP agents.',
    primaryAction: { label: 'Open Services', to: '/manage/services' },
    sections: [
      {
        id: 'mde-3-layers',
        heading: 'Microsoft Defender for Endpoint (MDE) — 3-layer integration',
        paragraphs: [
          'Gantry integrates directly with Microsoft Defender for Endpoint using your existing MDE license (zero third-party AV OEM license fees). Monitor all three layers live on System → Status (`/status`) or `GET /api/v4/system/mde`.',
        ],
        table: {
          headers: ['Layer', 'Component', 'How to enable', 'Air-gap / classification safety'],
          rows: [
            {
              cells: [
                '1 · Local AV engine',
                'MicrosoftDefender (CORE stage)',
                'Set GANTRY_MDE_LOCAL_CMD=/usr/bin/mdatp (or MpCmdRun.exe) and optional GANTRY_MDE_LOCAL_FAIL_CLOSED=true.',
                '100% local & air-gap safe; runs alongside ClamAV + YARA + CDR.',
              ],
            },
            {
              cells: [
                '2 · Cloud reputation & fleet',
                'MicrosoftDefenderCloud (SECONDARY stage)',
                'Set GANTRY_MDE_TENANT_ID, GANTRY_MDE_CLIENT_ID, GANTRY_MDE_CLIENT_SECRET (Entra permission: File.Read.All). Defaults to https://au.api.security.microsoft.com.',
                'Strictly blocks TLP:RED / PROTECTED+ / caveat hashes before any outbound call.',
              ],
            },
            {
              cells: [
                '3 · Closed-loop auto-block',
                'MDE Indicators output sink',
                'Add in Status → Add sink → MDE Indicators, or set GANTRY_MDE_INDICATOR_PUSH=true + GANTRY_MDE_INDICATOR_ACTION=Block (Entra permission: Ti.ReadWrite.All).',
                'Pushes malicious SHA-256 hashes to POST /api/indicators; blocks TLP:RED / PROTECTED+ export.',
              ],
            },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Local mdatp exclusion tip',
          body: 'When running Layer 1 on Linux or Windows, add Gantry’s working/temp directory to MDE real-time exclusions so MDE does not auto-quarantine a sample mid-scan before Gantry completes multi-engine triage.',
        },
      },
      {
        id: 'icap-gateway',
        heading: 'RFC 3507 ICAP gateway (proxies & mail relays)',
        paragraphs: [
          'ICAP traffic is malware-scanned as well as disarmed. If a configured antivirus engine is down, files are blocked rather than passed. A CDR policy can opt out of scanning under Engine resource limits.',
          'To stop marked or sensitive files leaving, also set `--icap-upload-policy <transfer-policy>` and `--icap-upload-classification <destination>`. Without them, uploads are only scanned and disarmed. For file transfer products that send outbound files as RESPMOD, add `outbound=true` to the service address.',
          'Enable Gantry’s pure-Rust ICAP CDR server with `--icap-bind 0.0.0.0:1344 --icap-policy default`. Point Squid, Envoy, F5, or your mail gateway at:',
        ],
        code: {
          label: 'ICAP RESPMOD / REQMOD URIs',
          language: 'text',
          content: `icap://<gantry-host>:1344/respmod?policy=strict
icap://<gantry-host>:1344/reqmod?policy=default`,
        },
      },
      {
        id: 'fast-path-ingress',
        heading: 'Strelka-style fast-path ingress & SIEM sinks',
        paragraphs: [
          'For high-throughput mail filters or network taps, submit synchronously to `POST /api/v4/ingest/?persist=malicious_only&cdr=true` to receive a flat JSON verdict (and optional sanitized copy) while only storing malicious files to disk.',
          'Configure CEF Syslog, Microsoft Sentinel DCR Webhooks, Elastic ECS 8.11, Generic Webhooks, or MDE Indicators under System → Status → Add sink.',
        ],
        code: {
          label: 'Synchronous fast-path scan with inline CDR',
          language: 'bash',
          content: `curl -sS -X POST "https://<gantry-host>/api/v4/ingest/?source=mail-gw&persist=malicious_only&cdr=true" \\
  -H "Authorization: Bearer $GANTRY_API_KEY" \\
  -F "bin=@./attachment.pdf"`,
        },
      },
      {
        id: 'mcp-server',
        heading: 'Built-in 23-tool MCP server for SOC & AI agents',
        paragraphs: [
          'Connect MCP-compatible agents to `POST /api/v4/mcp` using a scoped `Authorization: Bearer $GANTRY_API_KEY` header. All 23 tools enforce the key owner’s classification clearance and RBAC permissions.',
        ],
        code: {
          label: 'List available MCP tools',
          language: 'bash',
          content: `curl -sS -X POST "https://<gantry-host>/api/v4/mcp" \\
  -H "Content-Type: application/json" \\
  -H "Authorization: Bearer $GANTRY_API_KEY" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'`,
        },
      },
    ],
  },
  {
    slug: 'glossary',
    group: 'Reference',
    title: 'Glossary & shortcuts',
    summary:
      'Plain-English definitions of security terms used across Gantry, plus keyboard shortcuts and key environment variables.',
    sections: [
      {
        id: 'shortcuts',
        heading: 'Keyboard shortcuts',
        table: {
          headers: ['Key', 'Action'],
          rows: [
            { cells: ['/', 'Focus the top command search bar from any page'] },
            { cells: ['Esc', 'Close any open modal, slide-over drawer, or menu'] },
          ],
        },
      },
      {
        id: 'terms',
        heading: 'Plain-English glossary',
        table: {
          headers: ['Term', 'What it means in Gantry'],
          rows: [
            {
              cells: [
                'CDR (Content Disarm & Reconstruction)',
                'Stripping active threats (macros, JavaScript, embedded objects, metadata) from a file and rebuilding a clean, spec-compliant version.',
              ],
            },
            {
              cells: [
                'DLP (Proactive Data Loss Prevention)',
                'Scanning files for secrets, API keys, credit cards, and government IDs (e.g. AU TFN, Medicare) and detecting, redacting, or blocking them.',
              ],
            },
            {
              cells: [
                'SoD (Separation of Duties)',
                'Two-person control on quarantined transfers: the person who submits a file can never approve its release.',
              ],
            },
            {
              cells: [
                'TLP 2.0 / AU PSPF & ISM',
                'Hierarchical information classification frameworks controlling who can view files and whether cloud lookups or exports are permitted.',
              ],
            },
            {
              cells: [
                'SBOM / OSV',
                'Software Bill of Materials (CycloneDX 1.5) listing packages inside an artifact and matching them offline against Open Source Vulnerability (OSV) advisories.',
              ],
            },
            {
              cells: [
                'ICAP (RFC 3507)',
                'Standard network protocol allowing web proxies and email gateways to stream files through Gantry for inline CDR.',
              ],
            },
            {
              cells: [
                'MDE (Microsoft Defender for Endpoint)',
                'Microsoft’s endpoint security platform — integrated in Gantry as a local AV scanner (`mdatp`), cloud reputation lookup, and closed-loop indicator blocker.',
              ],
            },
            {
              cells: [
                'CaRT',
                'Compressed and RC4-encrypted archive wrapper used by SOC analysts to safely transport malware samples without triggering endpoint AV.',
              ],
            },
            {
              cells: [
                'YARA',
                'Pattern-matching rule language for identifying malware families, packers, and suspicious strings — evaluated natively in pure Rust inside Gantry.',
              ],
            },
          ],
        },
      },
    ],
  },
];

export function findDocPage(slug?: string): DocPage {
  if (!slug) return DOC_PAGES[0];
  return DOC_PAGES.find((p) => p.slug === slug) ?? DOC_PAGES[0];
}
