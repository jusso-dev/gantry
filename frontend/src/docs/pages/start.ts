import type { DocPage } from '../types';

export const GITHUB_URL = 'https://github.com/yumaitau/gantry';
const GITHUB_BLOB = `${GITHUB_URL}/blob/main`;

export const PAGES: DocPage[] = [
  {
    slug: 'overview',
    group: 'Start here',
    title: 'What is Gantry?',
    summary:
      'Gantry is an open-source, self-contained file sanitisation, malware triage and cross-domain transfer platform built in Rust. It cleans untrusted files, inspects them for threats and sensitive data, and controls how files move between networks.',
    primaryAction: { label: 'Open Overview', to: '/' },
    sections: [
      {
        id: 'open-source',
        heading: 'Free and open source',
        paragraphs: [
          'There is one edition of Gantry and every feature in it is free to use. There are no licence keys, paid tiers, or node, user or file-volume limits.',
        ],
        callout: {
          tone: 'info',
          title: 'Gantry is open source under the Apache License 2.0',
          body: 'The complete source code is published at https://github.com/yumaitau/gantry. You can use, audit, build, modify and redistribute it, including for commercial and government production use. See Open source & licensing for what the licence allows and asks of you.',
        },
        table: {
          headers: ['Topic', 'Where to read more'],
          rows: [
            {
              cells: ['Licence, redistribution, warranty and optional support', 'Open source & licensing'],
              actionLabel: 'Read',
              actionTo: '/docs/open-source',
            },
            {
              cells: ['Source code, issues and contributions', 'github.com/yumaitau/gantry'],
              actionLabel: 'GitHub',
              actionTo: GITHUB_URL,
            },
          ],
        },
      },
      {
        id: 'plain-english',
        heading: 'In plain English',
        paragraphs: [
          'Organisations constantly receive untrusted files: email attachments, vendor portal uploads, USB media, partner uploads and cross-network transfers. Antivirus tries to decide whether a file is bad. Gantry can also structurally disarm and rebuild files (Content Disarm and Reconstruction, or CDR), run them through 18 built-in analysis services, check for leaked secrets or personal information (Proactive DLP), match software packages against known CVEs, and hold sensitive transfers for two-person approval.',
          'Everything compiles into a single Rust binary with embedded SQLite storage and a self-hosted web console. It can run fully offline in air-gapped environments: no external fonts, CDNs, Elasticsearch clusters or Redis sidecars are needed.',
        ],
        callout: {
          tone: 'tip',
          title: 'For everyday operators and high-assurance networks',
          body: 'You can use Gantry simply to clean a suspicious PDF or Office document in two clicks, or run it as an automated gateway with RFC 3507 ICAP, Microsoft Defender for Endpoint (MDE), TLP 2.0 or Australian PSPF/ISM classifications, and Separation-of-Duties quarantine approvals.',
        },
      },
      {
        id: 'which-tool',
        heading: 'Which page should I use?',
        paragraphs: ['Gantry groups its tools by what you are trying to do. Start with the row that matches your task:'],
        table: {
          headers: ['What you want to do', 'Use this page', 'When to pick it'],
          rows: [
            {
              cells: [
                'Get a safe, cleaned copy of an untrusted file',
                'Clean file',
                'You received a PDF, Office document, image, HTML, SVG or archive and want active scripts, macros and metadata stripped. Nothing is stored as a submission.',
              ],
              actionLabel: 'Open Clean file',
              actionTo: '/clean',
            },
            {
              cells: [
                'Investigate whether a file is malicious',
                'Submit and Submissions',
                'You want a score and verdict, the recursive file tree, YARA and MITRE ATT&CK matches, hex and strings views, and extracted IOCs.',
              ],
              actionLabel: 'Open Submit',
              actionTo: '/submit',
            },
            {
              cells: [
                'Screen a file through DLP, CDR, SBOM/CVE and threat intel in one pass',
                'Gatekeeper',
                'You want to test or enforce a channel profile (email, web upload, USB kiosk) that combines true-type checks, secret redaction, CDR and CVE gates.',
              ],
              actionLabel: 'Open Gatekeeper',
              actionTo: '/gatekeeper',
            },
            {
              cells: [
                'Move files across security domains or run an external dropbox',
                'Transfers',
                'You need directional policies (low-to-high or high-to-low), two-person quarantine approval, watched folders, or time-limited external share links.',
              ],
              actionLabel: 'Open Transfers',
              actionTo: '/transfers',
            },
            {
              cells: [
                'Work through escalated detections',
                'Alerts',
                'An alert is created when a submission scores at or above the alert threshold (default 500), or when the submitter ticked Generate alert (on by default on Submit).',
              ],
              actionLabel: 'Open Alerts',
              actionTo: '/alerts',
            },
            {
              cells: [
                'Look up a hash, file name, domain or past scan',
                'Search (press /)',
                'Lucene-style search across submissions, files, results, alerts, signatures, heuristics, workflows, badlist and safelist.',
              ],
              actionLabel: 'Open Search',
              actionTo: '/search',
            },
            {
              cells: [
                'Find every control on a console screen',
                'Console reference',
                'One page per console screen listing every tab, control, default and flow.',
              ],
              actionLabel: 'Open reference',
              actionTo: '/docs/console-navigation',
            },
          ],
        },
      },
      {
        id: 'first-login',
        heading: 'First-time sign-in and account setup',
        steps: [
          {
            title: 'Find the first administrator password',
            body: 'On first start Gantry creates an `admin` account. If `GANTRY_ADMIN_PASSWORD` was set, that is the password. If it was not set and Gantry listens on a loopback address, a random password is written to `bootstrap-admin-password.txt` in the data directory. On any other bind address Gantry refuses to start until `GANTRY_ADMIN_PASSWORD` is set (unless it runs with `--no-auth`). There is no `gantry-admin` default, and `gantry-admin` is refused on non-loopback binds.',
            actionLabel: 'Bootstrap details',
            actionTo: '/docs/configuration',
          },
          {
            title: 'Sign in',
            body: 'Enter the username and password. If two-factor authentication (TOTP) is enabled on the account, you are then asked for a 6-digit authenticator code or a single-use recovery code. After signing in, change the bootstrap password on Account and delete `bootstrap-admin-password.txt`.',
            actionLabel: 'Sign-in reference',
            actionTo: '/docs/console-sign-in',
          },
          {
            title: 'Turn on two-factor authentication',
            body: 'Go to Transfers → Folders & identity, click `Enroll TOTP MFA`, scan the QR code or enter the Base32 secret into your authenticator app, verify a 6-digit code, and store the single-use recovery codes offline.',
            actionLabel: 'Open Transfers',
            actionTo: '/transfers',
          },
          {
            title: 'Create a scoped API key for automation',
            body: 'Open Account to create an API key (`gnt_...`) with read (`R`), write (`W`) or, for administrators, extended (`E`) permissions for CI pipelines, scripts, ingress integrations or MCP agents. The key is shown once.',
            actionLabel: 'Open Account',
            actionTo: '/account',
          },
        ],
        callout: {
          tone: 'warn',
          title: 'TOTP enrolment from the console currently fails when authentication is on',
          body: 'The Transfers page does not send the `current_password` the server requires, so `Enroll TOTP MFA` and disabling MFA fail on a normal (authenticated) deployment. See Cross-domain transfers & external dropboxes for details.',
        },
      },
    ],
  },
  {
    slug: 'open-source',
    group: 'Start here',
    title: 'Open source & licensing',
    summary:
      'Gantry is free, open-source software published under the Apache License 2.0. This page explains in plain English what that means for operators, administrators and organisations evaluating Gantry. It is a summary only; the LICENSE file is the legally binding text.',
    primaryAction: { label: 'View source on GitHub', to: GITHUB_URL },
    sections: [
      {
        id: 'what-is-free',
        heading: 'What is free',
        paragraphs: [
          'Everything. There is one edition of Gantry, and it is the open-source one. Copyright 2026 Justin Middler and the Gantry contributors (see the NOTICE file).',
        ],
        table: {
          headers: ['Question', 'Answer'],
          rows: [
            { cells: ['Do I need a licence key?', 'No. Gantry has no licence keys, activation or phone-home checks.'] },
            {
              cells: [
                'Is any feature locked behind a paid tier?',
                'No. CDR, all analysis services, DLP, SBOM/CVE gating, ICAP, SMTP, MCP, SIEM sinks, cross-domain transfers, diode transport and every other feature in the repository are included.',
              ],
            },
            { cells: ['Are there node, user or file-volume limits?', 'No. Run as many nodes, users and files as your hardware allows.'] },
            { cells: ['Can I use it in production, commercially or in government?', 'Yes. Apache-2.0 permits commercial and government use.'] },
            { cells: ['Do I have to contact Yuma IT?', 'No. You can download, build and run Gantry without contacting anyone.'] },
          ],
        },
      },
      {
        id: 'permissions',
        heading: 'What the Apache-2.0 licence lets you do',
        bullets: [
          'Use Gantry for any purpose, including commercial and government production use.',
          'Inspect and audit every line of source: parsers, CDR rules, YARA signatures, DLP patterns, scoring heuristics and the web console. The Detection & scoring page explains exactly how files are scored.',
          'Build your own binaries and container images from source, for example inside an air-gapped or accredited build environment.',
          'Modify Gantry and run your modified version.',
          'Redistribute Gantry, modified or unmodified, including inside your own products.',
          'Rely on the patent grant: each contributor grants you a licence to any of their patents that their contribution would otherwise infringe.',
        ],
      },
      {
        id: 'obligations',
        heading: 'What the licence asks of you',
        paragraphs: ['If you redistribute Gantry (or a modified version), you must:'],
        bullets: [
          'Include a copy of the Apache-2.0 licence.',
          'Keep the copyright, patent, trademark and attribution notices, including the NOTICE file.',
          'State clearly which files you changed, if you modified them.',
        ],
        callout: {
          tone: 'info',
          title: 'Internal use does not trigger these obligations',
          body: 'Running Gantry inside your own organisation without distributing it to others does not trigger the redistribution obligations. The licence does not grant rights to use the Gantry or Yuma IT names and logos as your own trademarks.',
        },
      },
      {
        id: 'no-warranty',
        heading: 'No warranty',
        paragraphs: [
          'Like all Apache-2.0 software, Gantry is provided "as is", without warranties or conditions of any kind (section 7 of the LICENSE). If your organisation needs contractual commitments such as response times or help with accreditation, see optional support below.',
        ],
        table: {
          headers: ['Document', 'What it contains'],
          rows: [
            { cells: ['LICENSE', 'The full Apache License, Version 2.0 text.'], actionLabel: 'Read', actionTo: `${GITHUB_BLOB}/LICENSE` },
            { cells: ['NOTICE', 'Copyright and attribution notices.'], actionLabel: 'Read', actionTo: `${GITHUB_BLOB}/NOTICE` },
          ],
        },
      },
      {
        id: 'support',
        heading: 'Optional commercial support from Yuma IT',
        paragraphs: [
          'Yuma IT (Canberra, ACT) maintains Gantry and offers optional support subscriptions and professional services. A subscription pays for people and assurance work, not for the right to use the software:',
        ],
        bullets: [
          'Support with response targets, and upgrade and configuration assistance.',
          'Onboarding, integration and policy tuning (PSPF/ISM markings, DLP, N-of-M approvals, AV and SIEM integrations).',
          'Custom YARA and DLP policy packs and accreditation documentation.',
          'Cross-domain and data-diode deployment assistance.',
        ],
        callout: {
          tone: 'tip',
          title: 'The software is the same with or without a subscription',
          body: 'You keep every right under the licence if you stop a subscription. Tiers and pricing are in the Product Brief in the repository (`docs/GANTRY_PRODUCT_BRIEF.md`).',
        },
      },
      {
        id: 'contributing',
        heading: 'Contributing and getting help',
        paragraphs: [
          'Gantry welcomes contributions through the public repository. Contributions are accepted under the same Apache-2.0 licence (section 5 of the LICENSE).',
        ],
        table: {
          headers: ['I want to', 'Read'],
          rows: [
            { cells: ['Ask a question or report a bug', 'SUPPORT.md'], actionLabel: 'Open', actionTo: `${GITHUB_BLOB}/SUPPORT.md` },
            { cells: ['Contribute code, docs or detection rules', 'CONTRIBUTING.md'], actionLabel: 'Open', actionTo: `${GITHUB_BLOB}/CONTRIBUTING.md` },
            { cells: ['Understand community expectations', 'CODE_OF_CONDUCT.md'], actionLabel: 'Open', actionTo: `${GITHUB_BLOB}/CODE_OF_CONDUCT.md` },
            {
              cells: ['Report a security vulnerability', 'SECURITY.md. Report privately; do not open a public issue.'],
              actionLabel: 'Open',
              actionTo: `${GITHUB_BLOB}/SECURITY.md`,
            },
            { cells: ['Browse the source', 'github.com/yumaitau/gantry'], actionLabel: 'GitHub', actionTo: GITHUB_URL },
          ],
        },
      },
      {
        id: 'third-party',
        heading: 'Third-party software and services',
        paragraphs: [
          'Gantry’s source is Apache-2.0. It depends on other open-source libraries under their own compatible licences (listed in `Cargo.lock` and `frontend/package-lock.json`).',
          'Optional integrations such as Microsoft Defender for Endpoint, OPSWAT MetaDefender, VirusTotal, Splunk or Microsoft Sentinel connect to products you licence separately from their vendors. Gantry does not include or resell those products.',
        ],
      },
      {
        id: 'acknowledgements',
        heading: 'Acknowledgements',
        paragraphs: [
          'Gantry’s domain model, REST API v4 contract, classification lattice and external worker protocol are inspired by Assemblyline 4 from the Canadian Centre for Cyber Security. The README lists the full acknowledgements.',
        ],
      },
    ],
  },
  {
    slug: 'positioning',
    group: 'Start here',
    title: 'Positioning, integrations & assurance',
    summary:
      'What Gantry does natively, where it connects to third-party engines you may already run (MetaDefender, MDE, ClamAV, CAPEv2), how hostile files are contained, and how the free software relates to optional paid support.',
    primaryAction: { label: 'View System & Sandbox Status', to: '/status' },
    sections: [
      {
        id: 'elevator-pitch',
        heading: 'What Gantry does natively and what it connects to',
        paragraphs: [
          'Gantry is an air-gap-ready file security and cross-domain control plane. Instead of separate upload portals, CDR appliances, DLP scanners, quarantine spreadsheets and ICAP filters, it combines policy enforcement, pure-Rust CDR, Proactive DLP, offline SBOM/CVE gating, TLP/PSPF classification enforcement and Separation-of-Duties approval in one binary.',
          'Where you need coverage Gantry does not build in, such as multiple commercial AV engines or Windows VM detonation, it connects to those products through built-in connectors and its external worker API (`/api/v1/service/*`).',
        ],
        table: {
          headers: ['Layer', 'Built into Gantry (offline)', 'Optional third-party products'],
          rows: [
            {
              cells: [
                'CDR (sanitisation)',
                'Fail-closed pure-Rust rebuilders for PDF, Office (OOXML, legacy OLE2, Visio), OpenDocument, RTF, email, CSV, HTML, SVG, images and archives, run in sandboxed worker processes',
                'None needed. (`GANTRY_DANGERZONE_CMD` exists as a setting but currently has no effect.)',
              ],
              actionLabel: 'Clean file',
              actionTo: '/clean',
            },
            {
              cells: [
                'Malware and AV detection',
                'Pure-Rust YARA engine, PE/ELF/Mach-O inspector, script and macro analysis, entropy and ssdeep, SHA-256 badlist and safelist',
                'Microsoft Defender (local `mdatp` and MDE cloud), ClamAV (`clamd`), ICAP AV servers, OPSWAT MetaDefender Core, custom external workers',
              ],
              actionLabel: 'Services',
              actionTo: '/manage/services',
            },
            {
              cells: [
                'Behavioural detonation',
                'Gantry never executes untrusted files',
                'CAPEv2 sandbox lookup and optional submission',
              ],
            },
            {
              cells: [
                'DLP and SBOM gating',
                'Proactive DLP and redaction (AU TFN, ABN, Medicare, cards, secrets, custom rules) and CycloneDX 1.5 offline SBOM/CVE matching',
                'Opt-in online OSV.dev enrichment (skipped for restricted classifications)',
              ],
              actionLabel: 'Gatekeeper',
              actionTo: '/gatekeeper',
            },
            {
              cells: [
                'Cross-domain and identity',
                'TLP 2.0 and AU PSPF/ISM lattice, directional policies, Separation-of-Duties quarantine, TOTP MFA, external dropboxes, hash-chained audit log',
                'Sentinel, Elastic, Splunk, Syslog CEF and MDE indicator sinks; OIDC/LDAPS provider configuration is stored but sign-in through it is not yet usable from the browser',
              ],
              actionLabel: 'Transfers',
              actionTo: '/transfers',
            },
          ],
        },
      },
      {
        id: 'licensing-and-support',
        heading: 'Licensing and support',
        paragraphs: [
          'Gantry itself is free and open source under the Apache License 2.0. Every feature in the table above is included at no cost, with no licence keys or usage limits.',
          'Yuma IT sells optional support subscriptions and professional services, not licences. Third-party products such as Microsoft Defender, MetaDefender or Splunk are licensed separately from their vendors; Gantry only connects to them.',
        ],
        table: {
          headers: ['Item', 'Cost'],
          rows: [
            { cells: ['Gantry software, all features', 'Free (Apache-2.0)'], actionLabel: 'Details', actionTo: '/docs/open-source' },
            { cells: ['Yuma IT support and services', 'Optional paid subscription'] },
            { cells: ['Third-party engines and SIEMs', 'Licensed by you from each vendor'] },
          ],
        },
      },
      {
        id: 'deployment-profiles',
        heading: 'Three common deployment profiles',
        bullets: [
          'Standalone file gateway: Gantry on its own (optionally with ClamAV or local MDE) for government and regulated organisations that need air-gapped CDR, DLP, SBOM gating and two-person release without SaaS egress.',
          'High-assurance multi-engine guard: Gantry as the PSPF/TLP control plane, CDR/DLP layer and Separation-of-Duties gate, calling OPSWAT MetaDefender Core (multiple AV engines) and/or CAPEv2 (detonation).',
          'Inline proxy and application guard: RFC 3507 ICAP behind Squid, NGINX, F5 or Palo Alto, the Strelka-style `/api/v4/ingest` fast path, and the built-in 23-tool MCP server for AI pipelines.',
        ],
      },
      {
        id: 'malicious-file-assurance',
        heading: 'How Gantry contains hostile files',
        paragraphs: [
          'Every document, image, archive and binary parser is written in memory-safe Rust and no uploaded file is ever executed. With the sandbox on (`GANTRY_CDR_SANDBOX=true`, the default), CDR (`--cdr-worker`) and the five untrusted parsers `Extract`, `BinaryInspector`, `ScriptDocAnalyzer`, `ProactiveDlp` and `VulnSbom` (`--parser-worker`) run in short-lived child processes:',
        ],
        bullets: [
          'Cleared environment: workers receive only `PATH`, temporary-directory variables and `RUST_LOG` (plus `GANTRY_VULN_DB_PATH` for `VulnSbom`). No server secrets, API keys or tokens are inherited.',
          'Resource limits (`setrlimit`): `RLIMIT_CORE=0`, a bounded `RLIMIT_CPU`, `RLIMIT_NOFILE=64` and, on Linux, `RLIMIT_AS` of 512 MiB. At most 8 CDR workers run at once; if none frees up in time the file fails closed with `SYS-SANDBOX-BUSY`.',
          'Linux seccomp-bpf (`x86_64` and `aarch64`): `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1` and a filter that kills the process (`SIGSYS`) on file open, socket creation, process spawning or executable memory (`PROT_EXEC`). Other platforms get the resource limits only.',
          'Fail-closed outputs and safe downloads: corrupt, polyglot or unsupported files are `Disallowed` or `Unsupported`, never passed through as clean. Raw downloads are served as `application/octet-stream`; malware exports use a ZIP with password `infected` or CaRT v1.',
        ],
        code: {
          label: 'Check the sandbox and run the CDR gauntlet',
          language: 'bash',
          content: `# 1. Normal CDR under the worker sandbox (expect exit 0)
docker exec gantry /usr/local/bin/gantry --sandbox-selftest

# 2. Forbidden actions must be killed by the kernel on Linux (the self-test fails if they are not)
docker exec gantry /usr/local/bin/gantry --sandbox-selftest --sandbox-selftest-probe=open
docker exec gantry /usr/local/bin/gantry --sandbox-selftest --sandbox-selftest-probe=socket
docker exec gantry /usr/local/bin/gantry --sandbox-selftest --sandbox-selftest-probe=exec

# 3. Real-world CDR, ICAP and sandbox gauntlet from the repository (add --corpus-dir for your own files)
GANTRY_API_KEY="gnt_..." python3 scripts/cdr-gauntlet.py --url https://gantry.example.org --icap-host gantry.example.org`,
        },
        callout: {
          tone: 'info',
          title: 'Check the sandbox in the console',
          body: 'Open System → Status. As an administrator, the Parser sandbox badge shows `SECCOMP-BPF` (Linux with the sandbox on), `RLIMITS` (other platforms) or `IN-PROCESS` (sandbox off). Non-administrators always see `IN-PROCESS` because the server hides the value from them.',
        },
      },
    ],
  },
  {
    slug: 'how-it-works',
    group: 'Start here',
    title: 'How Gantry works',
    summary:
      'Gantry’s four processing paths: structural CDR, the five-stage malware triage pipeline, Gatekeeper channel evaluation, and cross-domain transfers with Separation of Duties.',
    sections: [
      {
        id: 'pipeline-overview',
        heading: 'Four workflows in one binary',
        paragraphs: [
          'Gantry shares one content-addressed filestore, classification lattice and analysis engine across four paths:',
        ],
        diagram: 'architecture',
      },
      {
        id: 'cdr-vs-av',
        heading: 'Why CDR and multi-engine analysis together?',
        paragraphs: [
          'Antivirus signatures and heuristics detect known and suspicious threats, but new weaponised documents can still get past static scanners. CDR assumes every file is untrusted: it parses the file structure (PDF object graphs, OOXML parts, image pixels, HTML/SVG trees, archives), removes active content such as macros, JavaScript, embedded objects, DDE formulas and hidden metadata, and rebuilds a clean file.',
          'Pairing CDR with the 18 built-in analysis services (including pure-Rust YARA, Proactive DLP, CycloneDX SBOM/CVE inspection and connectors for ClamAV and Microsoft Defender) gives you both forensic visibility and a safe file to deliver. Connector services such as ClamAV or VirusTotal do nothing until configured, and leave no trace when they are not.',
        ],
        table: {
          headers: ['Stage', 'Services'],
          rows: [
            { cells: ['FILTER', '`SafelistBadlist`'] },
            { cells: ['EXTRACT', '`Extract`'] },
            {
              cells: [
                'CORE',
                '`Characterize`, `BinaryInspector`, `FrankenStrings`, `YaraScanner`, `ScriptDocAnalyzer`, `ProactiveDlp`, `VulnSbom`, `ClamAV`, `IcapMultiAv`, `MetaDefenderCore`, `MicrosoftDefender`',
              ],
            },
            { cells: ['SECONDARY', '`MetaDefender`, `VirusTotal`, `CapeSandbox`, `MicrosoftDefenderCloud`'] },
            { cells: ['POST', '`CdrSanitizer`'] },
          ],
        },
      },
      {
        id: 'verdict-scale',
        heading: 'Understanding verdict scores',
        paragraphs: [
          'A file’s score is the sum of every heuristic that fired on it. A submission’s score is the highest file score in it, not a sum. The verdict comes only from that number. An alert is created when the submission score reaches the alert threshold (default 500), or when the submitter asked for one. The API calls the top band `highly_malicious`; the console labels it Critical.',
        ],
        diagram: 'verdicts',
        callout: {
          tone: 'info',
          title: 'More on scoring',
          body: 'Most built-in YARA rules score 500 to 900 on their own, and nothing built in scores between 1 and 99. See Detection & scoring for every heuristic and how to tune false positives.',
        },
      },
      {
        id: 'classifications',
        heading: 'Classification and air-gap guardrails',
        paragraphs: [
          'Gantry applies a hierarchical classification to every submission, file, result, alert, search and transfer. By default it uses FIRST TLP 2.0 (`TLP:CLEAR` to `TLP:RED`). Set `GANTRY_CLASSIFICATION_PRESET=au_pspf_ism` for Australian Government PSPF/ISM markings (`OFFICIAL`, `OFFICIAL: Sensitive`, `PROTECTED`, `SECRET`, `TOP SECRET`, with caveats such as `CABINET` and dissemination groups such as `AUSTEO` and `AGAO`). Use the environment variable rather than the `--classification-preset` flag, because some components read only the variable.',
          'A classification is treated as restricted if it is `TLP:AMBER+STRICT` or above, `PROTECTED` or above, carries any caveat or dissemination group, or is empty or unparseable. Restricted files are not sent to cloud engines (MDE cloud, VirusTotal, MetaDefender Cloud, CAPEv2), remote `clamd`, public ICAP or MetaDefender Core endpoints, or OSV.dev, and restricted events are not exported to SIEM sinks unless `GANTRY_SIEM_ALLOW_RESTRICTED` is set.',
        ],
      },
    ],
  },
];
