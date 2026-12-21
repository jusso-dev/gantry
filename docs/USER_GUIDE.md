# Gantry User & Analyst Guide

> **Gantry is open-source software** (Apache License 2.0). The full source is public at [github.com/yumaitau/gantry](https://github.com/yumaitau/gantry), and every feature in this guide is free to use. See [Open Source & Licensing](OPEN_SOURCE.md).
>
> **Need every option?** This guide covers everyday workflows. For every page, control and flow in detail, see the [Console Reference](reference/README.md#console-reference).

Welcome to **Gantry**. This guide walks you step-by-step through every day-to-day workflow in the Gantry web console — whether you just need a safe copy of an untrusted attachment, are investigating a suspicious file, or need to move documents across security domains.

---

## Which page should I use?

If you are opening Gantry for the first time, start here. Pick what you are trying to do and go straight to that page in the left sidebar:

| What I want to do | Sidebar section → Page | Route |
| --- | --- | --- |
| "I just want a safe, cleaned copy of an untrusted file" | **Sanitize & transfer → Clean file** | `/clean` |
| "I want to investigate whether a file, URL, hash, or snippet is malicious" | **Triage → Submit** & **Submissions** | `/submit`, `/submissions` |
| "I want to screen a file through DLP + CDR + SBOM/CVE + Threat Intel in one pass" | **Sanitize & transfer → Gatekeeper** | `/gatekeeper` |
| "I need to move a file across security domains, approve a quarantined transfer, or send/receive via an external dropbox" | **Sanitize & transfer → Transfers** | `/transfers` |
| "I want to work through high-severity detections" | **Triage → Alerts** | `/alerts` |
| "I want to look up a hash, IOC, domain, or past scan" | **Triage → Search** (or press `/` anywhere) | `/search` |
| "I want a high-level view of recent activity and alerts" | **Triage → Overview** | `/` |

![Gantry Overview Dashboard](assets/screenshots/01-dashboard.png)

> **Tip — Navigating the layout**
> - The **left sidebar** groups pages into **Sanitize & transfer**, **Triage**, **Detection**, and **System**. You can click **Collapse** at the bottom of the sidebar for more screen space.
> - The **Live / Syncing / Offline** dot at the bottom of the sidebar shows whether Gantry's real-time event stream is connected.
> - Press `/` anywhere (when you are not typing in a form field) to jump directly into the top search bar.

---

## Step 1: Signing In & Securing Your Account

### 1.1 Signing in

![Gantry Sign In Screen](assets/screenshots/00-login.png)

1. Open Gantry in your browser. If you are not signed in, you will land on the **Sign in** screen.
2. Enter your **Username** and **Password**, then click **Sign in**.
3. If two-factor authentication (TOTP MFA) is enabled on your account, an **Authenticator code** box appears:
   - Open your authenticator app (e.g., 1Password, Authy, Google Authenticator, KeePassXC), type the current 6-digit code, and click **Verify and sign in**.
   - **Lost your phone?** Click **Use recovery code**, enter one of the single-use `XXXX-XXXX-XXXX` recovery codes you saved during enrollment, and click **Verify and sign in**.

> **Note:** On a brand-new install, the initial `admin` password comes from the `GANTRY_ADMIN_PASSWORD` environment variable. If that was not set on a local (loopback) install, Gantry generated a random password and saved it to `bootstrap-admin-password.txt` in the data directory. Change your password and enable MFA as soon as you sign in.

### 1.2 Enabling Two-Factor Authentication (TOTP 2FA)

We strongly recommend turning on TOTP 2FA — especially if you approve quarantined transfers or handle sensitive files.

> **Known issue:** when Gantry runs with authentication enabled (the normal case), **Enroll TOTP MFA** currently fails with the error `current_password is required to start MFA enrollment`, because the page does not send your current password. Ask your administrator to enrol you through the API until this is fixed. The steps below describe the intended flow.

1. In the left sidebar, go to **Sanitize & transfer → Transfers** (`/transfers`).
2. Click the **Folders & identity** tab at the top.
3. In the **Two-factor authentication (TOTP)** panel, click **Enroll TOTP MFA**.
4. Under **1. Save secret and recovery codes**:
   - Add the **Base32 secret** (click **Copy**) or **Provisioning URI** (`otpauth://...`, click **Copy URI**) into your authenticator app.
   - **Important:** Click **Copy all codes** and save the **8 single-use recovery codes** offline (in a password manager or printed in a locked safe). **They are shown only once.** If you lose your authenticator device and do not have a recovery code, an administrator will need to reset your MFA (this is done through the API; there is no button for it in the console).
5. Under **2. Verify 6-digit authenticator code**, enter the 6-digit code now showing in your authenticator app and click **Verify & activate**.
6. Your status will update to **TOTP enabled** · **Protected**, and Gantry will show how many recovery codes remain.

### 1.3 Account Settings, Theme, Password & API Keys

Go to **System → Account** (`/account`), or click your name in the top-right corner and choose **Account & API keys**.

- **Operator profile**: Check your username, display name, security clearance badge, and assigned roles (for example `user`, `approver`, or `admin`).
- **Switching light / dark theme**:
  - Click **Dark Console** or **Light Mode** in the **Console theme** panel, **or**
  - Click the **sun / moon icon** in the top-right bar from any page in Gantry.
- **Changing your password**:
  1. In the **Change password** panel, enter your **Current Password**, **New Password** (minimum 8 characters), and **Confirm New Password**.
  2. Click **Update password**. Despite the on-screen message, Gantry revokes **all** your sessions, including the one you are using, and **all** your API keys (it also revokes external shares you created and disables workflows you created). Reload the page, sign in with the new password, and create new API keys if you need them.
- **Creating an API key** (for CLI tools, CI/CD pipelines, or MCP clients):
  1. In the **API keys** panel, enter a descriptive **Key Name** (for example `ci_scanner` or `mcp_agent_key`).
  2. Toggle the **ACL Permissions** the key needs (`R` and `W` are on by default). Use a name that is not already in the table: reusing a name silently replaces the old key.
     - **R** — Read (view submissions, alerts, reports)
     - **W** — Write (submit files, clean files, update alerts)
     - **E** — Extended: allows every request type (read and write) and, for administrators only, admin endpoints. Only administrators can create keys with `E`.
  3. Click **Generate key**.
  4. In the **API Key Created — Copy Now** dialog, click **Copy** and store the key securely — **it is only displayed once**.
  5. Use the key in API requests with either `X-User` + `X-Apikey` headers or `Authorization: Bearer <key>`.
  6. To retire an old key, click **Revoke** next to it in the API keys table and confirm.

---

## Step 2: Cleaning an Untrusted File (CDR)

**When to use this:** You received a PDF, Office document, image, HTML/SVG file, or ZIP archive from outside and simply want a safe, working copy to open — without waiting for a full malware investigation.

**How it works:** **CDR (Content Disarm & Reconstruction)** does not try to guess whether a file is "good" or "bad." Instead, it takes the file apart, strips out active or risky elements (macros, embedded JavaScript, external links, hidden objects, dangerous metadata), and rebuilds a brand-new, clean file from scratch.

![Gantry Clean File (CDR) Page](assets/screenshots/03-cdr-disarm.png)

### Step-by-step

1. Open **Sanitize & transfer → Clean file** (`/clean`).
2. Select a **Policy** from the top-right dropdown of the **File sanitization** panel:
   - `default` — Balanced protection for everyday business files (strips macros, scripts, and active content while keeping normal layout and text).
   - `strict` — Maximum lockdown for high-risk or high-security environments (removes links, metadata, comments, and blocks risky structures).
   - `permissive` — Lighter touch when you need to preserve more document features while still disarming obvious executable payloads.
   - *(Optional)* Click **Inspect rules** (or **Manage policies** in the header) to see exactly what each policy removes, allows, or blocks.
3. Drag and drop your file onto the drop zone, or click it to browse.
   - **Supported formats:** PDF, Office documents (`.docx`, `.docm`, `.xlsx`, `.xlsm`, `.pptx`, `.pptm`, `.dotm`, `.xltm`, `.ppsm`), HTML (`.html`, `.htm`), SVG, images (`.jpg`, `.jpeg`, `.png`, `.gif`, `.bmp`, `.webp`), and ZIP archives (`.zip`).
4. Click **Clean & rebuild**.
5. Watch the 4-stage pipeline strip run across the bottom of the card: **Inspect → Sanitise → Rebuild → Deliver**.

### Understanding the 4 outcomes

Once finished, Gantry displays one of four outcomes at the top of the report:

| Outcome | What it means | Can I download a clean file? |
| --- | --- | --- |
| **Sanitised** | Active or risky elements were found, removed, and the file was rebuilt safely. | **Yes** — click **Download clean file**. |
| **Clean** | The file was verified structurally clean with no active threats needing removal. | **Yes** — click **Download clean file**. |
| **Disallowed** | The file violated a hard rule in the selected policy (for example a blocked format or forbidden embedded object). | **No** — blocked by policy; no output is emitted. |
| **Unsupported** | Gantry cannot structurally rebuild this file type (for example a compiled `.exe` binary). | **No** — use **Submit** (`/submit`) to analyze it instead. |

### Reading the report & downloading your clean file

- Click **Download clean file** to save the rebuilt copy. Notice the **Original SHA-256** and **Rebuilt SHA-256** cards: when a file is reconstructed, the SHA-256 changes because you are getting a freshly built file.
- Use the three tabs below the summary strip to inspect what changed:
  - **Summary**: Human-readable tables for **Sanitisation items** (macros, scripts, external references removed), **Allowed items** (constructs permitted by policy), **Remedy items** (structural repairs and metadata stripping), **Issue items** (policy violations or blocked elements), and **Content items** (structural elements inspected).
  - **XML report**: Full structured XML audit report (with **Copy XML** and top **XML report** download button).
  - **JSON report**: Full machine-readable JSON report (with **Copy JSON** and top **JSON report** download button).

### Working with recursive ZIP archives

When you upload a `.zip` file, Gantry unpacks it recursively (including nested ZIPs), runs CDR on every file inside, normalizes any unsafe paths (such as `../` path traversal attempts), and repacks a clean ZIP. The **Summary** tab adds two archive-specific panels:

- **Archive manifest**: Splits entries into **Rebuilt entries** (flagging any **Path normalised** renames) and **Failed or disallowed entries** (explaining why a member was blocked and whether a placeholder text note was written in its place).
- **Archive members**: A per-file table showing each member's path, engine/type, individual outcome, original → clean size, and sanitised/issues counts.

---

## Step 3: Submitting & Investigating a Suspicious File

**When to use this:** You suspect a file, link, hash, or script might be malicious and want deep multi-engine analysis (YARA, PE/ELF/Office inspection, archive extraction, heuristics, MITRE ATT&CK mapping, hex/strings inspection).

### 3.1 Submitting a target (`/submit`)

1. Open **Triage → Submit** (`/submit`).
2. Choose an input tab:
   - **File upload**: Drag and drop one or more files (binaries, documents, archives, scripts) or click **Choose files**. You can queue a multi-file batch and remove any item with the trash icon.
   - **URL, hash, or text**: Paste a URL (`https://...`), a 64-character SHA-256 hash, or a raw text/script snippet (such as suspicious PowerShell or JavaScript). Optionally give it an **Artifact filename** (e.g., `stage1.ps1`).
3. Fill in **Submission parameters**:
   - **Description**: Add a ticket ID, case number, or brief note so teammates know why this was scanned.
   - **Classification (TLP)**: Pick the handling level — `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, or `TLP:RED` (or your organization's PSPF levels if configured). **Keep `TLP:RED` for strictly confidential artifacts** so external enrichment stays disabled.
   - **Priority**: `Low (500)`, `Medium (1000)` (default), `High (1500)`, or `Critical (2000)`. The value is stored with the submission; the analysis engine does not currently use it to reorder the queue.
   - **TTL (days)**: How long Gantry retains the submission (`1–365`, default `30`).
   - **Max extraction depth**: How many layers deep Gantry unpacks nested archives and embedded objects (`1–10`, default `5`; the server raises `0` to `1`).
   - **Scan flags**:
     - **Deep scan**: Runs deeper, more thorough inspection passes (slightly slower, useful for evasive samples).
     - **Ignore cache**: Forces a fresh scan instead of reusing cached results for the same SHA-256 (tick this after adding new YARA rules or threat feeds).
     - **Generate alert**: When ticked (the default), Gantry creates an alert in **Alerts** (`/alerts`) for this submission **whatever its score**. When unticked, an alert is still created if the score reaches the alert threshold (default `500`).
4. Review **Service selection** on the right. All enabled analysis services are pre-selected and grouped by category. Click **All**, **None**, or click any category/service checkbox to tailor which engines run.
5. Click **Start analysis**. Gantry opens the live submission detail page (`/submission/:sid`) and streams results over WebSocket as each service finishes.

> **Finding past scans:** Go to **Triage → Submissions** (`/submissions`) to browse all historical scans, filter by filename/SID/hash/submitter or verdict buttons (`All`, `Malicious`, `Suspicious`, `Info`, `Safe`), or quickly **Resubmit** or **Delete** an entry. The verdict buttons filter only the rows on the current page; to filter the whole list, type a query such as `max_score:>=500`. Only an administrator or the person who made a submission can delete it.

### 3.2 Reading the investigation results (`/submission/:sid`)

![Gantry Submission Detail Page](assets/screenshots/02-submission-detail.png)

#### The 5-tier Verdict Score Scale

A file's score is the sum of every heuristic that fired on it, and the submission's score is the highest file score (see the [Detection & Scoring Reference](reference/DETECTION_REFERENCE.md) for details):

| Score range | Verdict badge | What it means |
| --- | --- | --- |
| `< 0` | **Safe** | Known benign or matched on your **Safelist**. |
| `0 – 99` | **Info** | Informational findings only; nothing malicious detected. |
| `100 – 499` | **Suspicious** | Unusual traits, anomalies, or low-confidence signals worth a closer look. |
| `500 – 999` | **Malicious** | Strong indicators of malicious intent (signature, YARA, or high-confidence heuristic hit). |
| `>= 1000` | **Highly malicious** (`highly_malicious`) | Severe or multi-engine confirmed threat. The submission header shows **HIGHLY MALICIOUS**; some badges elsewhere label this tier **Critical**. |

#### Navigating the submission workspace

1. **Header bar**: Shows the overall score block, classification badge, completion state, SID (with copy button), timestamps, and export actions (**Resubmit**, **JSON**, **Ontology**, **Delete**).
2. **Detection summary**: Lists all **MITRE ATT&CK** techniques, **Heuristics**, and **Extracted IOCs** discovered across the entire submission.
   - **Pro tip:** Click any MITRE ATT&CK chip, heuristic, or IOC in the summary strip to **highlight the exact file(s) in the File tree** that produced it. Click **Clear highlight** to reset.
3. **File tree** (left pane): Displays the submitted file and every child file extracted from archives, macros, or droppers, along with each file's type, size, and individual score. Click any file in the tree to inspect it on the right.
4. **File Inspector** (right pane):
   - **Hash & Entropy ledger**: Copy the `SHA256`, `SHA1`, `MD5`, or `SSDEEP` hash, and check the **Entropy** bar (very high entropy near 7.5–8.0 often signals encrypted or packed payloads).
   - **Quick actions** (top-right of the File Inspector):
     - **Raw** — Download the original bytes *(handle with extreme care on a sandboxed machine)*.
     - **ZIP** — Download inside a password-protected ZIP (password: `infected`) for safe transport.
     - **CaRT** — Download as a neutered `.cart` malware container that cannot accidentally execute.
     - **CDR Disarm** — Preview a CDR report and download a cleaned copy right from the investigation.
     - **Badlist** / **Safelist** — *(Administrators only; other users see the buttons but get `Administrator privileges required`.)* Click either button, type a short reason, and save to add the file's hashes to Gantry's **Badlist** (always flag as malicious in future scans) or **Safelist** (mark as trusted/benign).
   - **Four inspection tabs**:
     - **Analysis Results**: Collapsible cards for each service (sorted highest score first), including any **Extracted Files** (click a filename to jump straight to it) and **Supplementary Artifacts** you can download.
     - **Hex Viewer**: Inspect raw hexadecimal bytes and ASCII side-by-side in 2 KB chunks using **Previous 2 KB** and **Next 2 KB**.
     - **Strings Viewer**: Search extracted ASCII and UTF-16 strings using **Filter extracted strings…** and adjust **Min length** to cut down noise.
     - **Errors**: View any service timeouts or parser errors for the selected file.

---

## Step 4: Triaging Alerts

**When to use this:** Submissions that reach the alert threshold (default score `500`), and any submission made with **Generate alert** ticked (the default on **Submit**), generate alerts so your SOC or analyst team can review, prioritise, label, and close them systematically.

![Gantry Alerts Triage Page](assets/screenshots/04-alerts-triage.png)

### Step-by-step

1. Open **Triage → Alerts** (`/alerts`).
2. Check the top summary strip for counts by **Total**, **By status**, **By priority**, and **By verdict**.
3. Narrow the queue with the filter bar:
   - Type a filename, hash, IOC, or label into **Filter alerts (filename, hash, IOC, label)…** and press Enter.
   - Use the dropdowns for **All Statuses** (`ASSESS`, `TRIAGED`, `MALICIOUS`, `NON-MALICIOUS`), **All Priorities** (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), and **All Verdicts** (`Malicious`, `Suspicious`, `Info`, `Safe`). There is no verdict option for scores of `1000` or more (`highly_malicious`), and **Malicious** does not include them, so those alerts only appear under **All Verdicts**.
4. Click any row to open the **Alert Details slide-over drawer**:
   - Click **Submission** in the top-right of the drawer to open the full `/submission/:sid` analysis in one click.
   - Click **Claim ownership** so teammates know you are working the alert.
   - Set **Status** (for example move from `ASSESS` → `TRIAGED` → `MALICIOUS` or `NON-MALICIOUS`) and adjust **Priority** as needed.
   - Record your **Analyst verdict vote** by clicking **Malicious** or **Non-Malicious** (displays running team vote counts). Votes are recorded alongside the alert; they do not change its score or score-based verdict.
   - Add tracking tags under **Labels** (type a label like `PHISHING` or `RANSOMWARE` and click **Add**; click the `×` on any tag to remove it).
   - Inspect **File hashes & metadata**, **Indicators & detections** (Attribution, YARA, AV/Signatures, MITRE ATT&CK, Heuristics, Behaviors, Domains, IP Addresses, URLs/URIs), and the **Event audit log** at the bottom.

### Batch actions

Need to process a wave of related alerts at once?
1. Tick the checkboxes on the left of each alert row (or the top header checkbox to select all visible rows).
2. Use the inline blue batch bar that appears above the table to **Set Status…**, **Set Priority…**, **Add label…** + **Add**, or **Claim ownership** for all selected alerts in a single action. Click **Clear** to deselect.

---

## Step 5: Using Gatekeeper, DLP & SBOM Checks

**When to use this:** You want to run a file through Gantry's full multi-gate policy engine — verifying true file type, checking threat score, scanning/redacting sensitive data (DLP), disarming active content (CDR), checking software dependencies for known CVEs (SBOM), and checking indicator reputation — all from one place.

Open **Sanitize & transfer → Gatekeeper** (`/gatekeeper`). It is organized into **4 tabs**:

![Gantry Gatekeeper Workbench](assets/screenshots/08-gatekeeper.png)

### Tab 1: Profiles (All-in-one evaluation)

A **Gatekeeper profile** bundles all five checks for a specific channel (built-in profiles include `default`, `zero-trust`, `email-gateway`, and `kiosk`).

1. Browse the profile cards at the top to see each profile's rules (**File type**, **Score cap**, **DLP**, **CDR**, **CVE gate**, **Encrypted / Threat**).
2. Click **Use in test bench** on the profile you want to test (or pick it from the **Profile** dropdown in the **Evaluation test bench** below).
3. Choose **Upload file** (click **Select file**) or **Paste sample** (you can click one of the safe built-in **Presets** — `Clean CSV`, `Formula + PII CSV`, or `Spoofed .pdf` — to see how Gatekeeper reacts).
4. Click **Run evaluation**.
5. Read the results:
   - **Verdict banner**: Shows the final decision (`Allow`, `Sanitize`, `Quarantine`, or `Block`), detected true file type (flagging any extension mismatch), threat score, DLP match count, CVE count, and any blocked reasons.
   - If the file passed and was sanitized or redacted, click **Download clean output** (or **Download redacted output**).
   - **Stage results**: Inspect the 5-stage strip (**01 True file type → 02 Threat score → 03 DLP → 04 CDR → 05 SBOM & CVEs**) to see exactly what each gate did.

### Tab 2: DLP (Data Loss Prevention & Redaction)

Use the **DLP** tab to catch and scrub secrets, payment card numbers, government IDs (such as Australian TFN, Medicare numbers, and US SSNs), and PII before sharing a document.

1. Click a **DLP policy** card at the top (or select it in the **Policy** dropdown). Each card shows whether **Secrets**, **Financial**, **Gov IDs**, and **PII** are set to `Allow`, `Detect`, `Redact`, or `Block`. Policies cannot be created or edited on this page; administrators manage them through the API.
2. In **Scan and redact**, choose **Paste text** (click **Load sample** to test with safe synthetic data) or **Upload file** (supports `.txt`, `.csv`, `.html`, `.docx`, `.xlsx`, `.pdf`).
3. Tick **Inline redact** if you want Gantry to automatically replace sensitive values with the policy's redaction marker (for example `[REDACTED]`).
4. Click **Scan content** (or **Scan & redact**).
5. Review **Total matches**, **Highest severity**, **Enforcement** (`Permitted`, `Blocked`, or `Redacted`), and the **Masked findings** table (real secrets are masked in the table so they are not exposed on screen).
6. If redaction produced a clean file, click **Preview** to check the **Redacted UTF-8 preview** inline or **Download** to save the redacted copy.

### Tab 3: SBOM & CVEs (Software Supply-Chain Inspection)

Use the **SBOM & CVEs** tab to inspect third-party software packages, archives, or Windows binaries for known security vulnerabilities — completely offline using Gantry's local OSV advisory database.

1. Choose **Upload file** (drag & drop or click **Select file**) or **Paste manifest** (includes sample buttons for `package-lock.json`, `requirements.txt`, and `Cargo.lock`).
   - **Supported inputs:** `Cargo.lock`, `package-lock.json`, `requirements.txt`, `pom.xml`, `go.mod`, `composer.lock`, archives (`.zip`, `.jar`, `.tar.gz`), and Windows PE binaries (`.exe`, `.dll`).
2. Click **Assess SBOM & CVEs**.
3. Review the summary strip (**Components**, **Matched CVEs**, **Highest severity**, **Ecosystems**) and two tables:
   - **Vulnerabilities**: Shows each Advisory ID (CVE/GHSA), severity, package & ecosystem, **Installed** version (red) vs **Fixed** version (green), and a plain summary.
   - **Components**: Filterable list of every extracted dependency with its version, ecosystem, Package URL (**PURL**), and source path.
4. Click **CycloneDX 1.5 JSON** to download a standard `sbom.cdx.json` manifest for compliance or procurement records.

### Tab 4: Threat feeds (IOC Reputation Lookup)

1. The top **MetaDefender Cloud quota** strip shows whether optional cloud enrichment is configured. When unconfigured, Gantry runs 100% locally with zero outbound calls.
2. In **IOC reputation lookup** (bottom-right panel):
   - Select the **Indicator type**: `IP`, `DOMAIN`, `URL`, or `HASH` (MD5, SHA-1, or SHA-256).
   - Choose the **TLP classification** (`TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, or `TLP:RED`).
     > **Privacy guarantee:** When **TLP:RED** is selected, Gantry makes no external query at all and returns `Blocked Tlp` straight away. In this case it does **not** check your local badlist either, so to look up a TLP:RED indicator locally use **Search** instead.
   - Paste the indicator into **Indicator value** and click **Check reputation**.
   - Review the verdict, provider, detection ratio, and threat categories.
3. *(Administrators only)* The **Threat feed importer** on the bottom-left is meant to load offline MalwareBazaar, ThreatFox, YARA, and OSV bundles into Gantry's local datastore. **Known issue:** its **Import feed** button currently fails with `HTTP 422 Unprocessable Entity`; administrators should import feeds through the API (see the [Administrator Guide](ADMIN_GUIDE.md)).

---

## Step 6: Cross-Domain Transfers, Quarantine Approvals & External Dropboxes

**When to use this:** You need to move a file between security zones (for example from a corporate network into a restricted enclave, or out to an external partner), review a file held in quarantine, or set up a secure external link so someone without a Gantry account can upload or download a file.

Open **Sanitize & transfer → Transfers** (`/transfers`). It has **4 tabs**: **Quarantine**, **Policies & submit**, **External shares**, and **Folders & identity**.

![Gantry Transfers & Quarantine Page](assets/screenshots/09-transfers.png)

### 6.1 Submitting a directional transfer (**Policies & submit** tab)

Gantry enforces **directional policies** depending on where a file is coming from and where it is going:
- `low_to_high` (**Low → High**) — moving data into a higher-trust or higher-classification domain (typically sanitized via Deep CDR).
- `high_to_low` (**High → Low**) — moving data down to a lower-classification domain (strictly controlled; usually requires human approval and DLP clearance).
- `lateral` (**Lateral**) — moving between peer domains at the same level.
- `external_ingress` (**Ext → Internal**) — bringing files in from external entities.
- `external_egress` (**Internal → Ext**) — sending files out to external recipients.

**Step-by-step:**

1. Click the **Policies & submit** tab.
2. Review the **Directional policies** cards at the top (such as `one-way-low-to-high`, `bidirectional-controlled`, and `external-exchange`) and click **Use policy** on the one that matches your transfer. This fills in the policy's source and target domains (it does not change the classifications).
3. In the **Submit transfer** form:
   - Under **Transfer payload**, choose **Upload file** (click **Choose file**) or **Paste text**.
   - Confirm the **Directional policy** and **Gatekeeper profile**.
   - Verify **Source domain**, **Target domain**, **Source classification**, and **Target classification**.
   - *(Optional)* Click **UUID** next to **Idempotency-Key header** if you want Gantry to guarantee this submission cannot be accidentally duplicated on retry.
   - *(Optional)* Enter a **Callback URL** (for automated downstream notifications), fill in **Retention purpose**, and tick **Mark urgent** if the transfer is time-sensitive.
4. Click **Submit transfer**.
5. Inspect **Transfer outcome** on the right:
   - **Outcome: released** — Passed every directional and Gatekeeper check. Click **Download sanitized output** if a cleaned file was produced.
   - **Outcome: quarantined** — Held for human review (common for High → Low transfers, encrypted archives, or DLP matches). Click **Inspect queue →** to view it in the **Quarantine** tab.
   - **Outcome: blocked** — Rejected outright by policy; check **Reasons** and **Stage breakdown** to see why.

### 6.2 Reviewing & approving a quarantined item (**Quarantine** tab)

> **Why can't I approve my own file? (Separation of Duties)**
>
> Gantry strictly enforces **Separation of Duties (SoD)**: **the person who submitted a transfer can never approve, remediate, or reject their own release.**
>
> If you click a transfer you submitted, Gantry tags it with `(you)`, shows a red lock notice (*"Separation of duties: submitter cannot self-approve"*), and disables the approval buttons. Ask a **different** colleague who has the `approver` or `admin` role to review and release it. This guarantees two independent sets of eyes on every controlled cross-domain release.

**Step-by-step (for an `approver` or `admin` reviewing someone else's transfer):**

1. Click the **Quarantine** tab (the tab counter shows how many items are currently **Pending review**).
2. Use the status filter buttons (`All`, `Pending review`, `Approved & released`, `Rejected`, `Remediated`, `Expired`) or type in **Filter filename, submitter, domain, reason…** to find the transfer.
3. Click the item in the **Quarantine queue** to load it in the **Review decision** panel on the right.
4. Carefully inspect:
   - **Submitter**, **Direction**, **Domains** (`source → target`), and **Classification** (`source → target`)
   - **Policy / profile**, **SHA-256**, **Retention purpose**, and **Retention expiry**
   - **Hold reasons** (why Gantry stopped the transfer)
5. Type a clear **Audit justification** (required) documenting your verification, declassification authority, or reason for rejection.
6. *(Optional, administrators only)* Tick **Urgent / out-of-hours override** only when performing an emergency release outside normal approval windows — this flags the audit log for post-release security officer review. The box is also shown to non-admin approvers, but any review with it ticked by a non-admin fails with `403`.
7. Choose your decision:
   - **Approve & release** — Authorises release. Once approved, the **Download released file** (or **Download**) button becomes available. If the policy needs more than one approver, the item stays in **Pending review** until enough different approvers have approved, even though the success message says it was released.
   - **Mark remediated** — Marks the hold as resolved out-of-band without releasing the held payload.
   - **Reject** — Permanently denies the transfer.

### 6.3 Creating & using External Shares / Dropboxes (**External shares** tab & `/share/:token`)

External shares let vendors, partners, or regulated entities safely upload files into Gantry — or download an approved file — through a simple web page, **without needing a Gantry account**. Every uploaded file is automatically scanned by the Gatekeeper profile you assign.

#### Creating a share link (Gantry operator)

1. Click the **External shares** tab.
2. In the **Create share** form on the left:
   - **Entity name** *(required)*: Who this link is for (e.g., `ACME Regulated Entity`).
   - **Folder label**: Friendly label shown to the external user (e.g., `Q4 Compliance Submissions`).
   - **Access mode** (download modes need the `approver` or `admin` role):
     - `Upload dropbox (write_only)` — External party can upload files only.
     - `Download share (read_only)` — External party can download one specific file (enter its 64-character **File SHA-256**).
     - `Read / write (read_write)` — External party can both download and upload.
   - **Gatekeeper profile**: The profile that will automatically screen any uploaded file.
   - **Expires in (hours)** (default `24`, `1`–`8760`) and **Max uses (1 = one-time)** (default `1`): Limit how long and how many times the link works.
   - **Passphrase (optional, recommended)**: Set a passphrase and send it to the recipient over a **different channel** (for example SMS or phone call) than the link itself.
   - **Retention (days)** and **Retention purpose**: Set the compliance/audit retention period.
3. Click **Create share & generate token**.
4. **Copy the link right away!** A banner appears at the top with the **Share token** and **Public URL** (`/share/<token>`). The token is stored as a one-way hash and **shown only once** — click **Copy URL** (or **Copy token**) before dismissing the banner.
5. In the **External shares** list on the right, you can monitor active, expired, exhausted, and revoked shares, see usage counts (`Uses: 1 / 5`), view uploaded files and their Gatekeeper outcomes, or click **Revoke** at any time to disable a link immediately.

#### What the external sender or recipient sees (`/share/:token`)

When the external partner opens your link in their browser, they see the clean **Gantry / File exchange** page (no login needed):
- The page header displays the **Entity name**, **Folder**, access mode, **Expires** timestamp, and **Uses remaining**.
- If you configured a passphrase, they enter it in the **Passphrase** box first.
- **For download links:** They see the **Available file** name and click **Download**.
- **For upload dropboxes:** They click **Select file**, choose their file, and click **Upload file**. Gantry runs the Gatekeeper profile automatically and displays a receipt:
  - **Received and cleared** — Accepted and cleared automatically (shows filename, size, and SHA-256).
  - **Received — held for review** — Accepted and placed in your **Quarantine** queue for analyst approval (also shows the Quarantine **Receipt** ID so they can reference it if they contact you).

---

## Step 7: Searching Everything

**When to use this:** You need to find whether a SHA-256 hash, domain, IP, filename, YARA rule, or label has ever appeared anywhere in Gantry.

### Quick search from anywhere

Press `/` anywhere in Gantry (as long as your cursor is not inside an input box) to jump straight to the top search bar, type your query, and press **Enter**.

### Advanced search (`/search`)

Open **Triage → Search** (`/search`):

1. Enter a keyword or a **Lucene query** in the search bar and click **Search**.
2. Click the **`?` icon** inside the right side of the search bar to open the **Lucene query cheat-sheet** — clicking any example runs it immediately.
3. Use the **index tabs** under the search bar to scope results to a specific dataset:
   `All` · `Submissions` · `Files` · `Results` · `Alerts` · `Signatures` · `Heuristics` · `Badlist` · `Safelist` · `Workflows`
4. The **Facets** sidebar on the left is filled in only on the **All** tab, where it shows match counts per index. Clicking a facet there currently returns no results; use the index tabs instead to narrow to one dataset.

### Useful Lucene query examples

| Query | What it finds |
| --- | --- |
| `max_score:>=500` | Submissions with a Malicious or Critical score |
| `score:>=500` | Alerts or service results scoring 500 or higher |
| `state:completed` | Completed submissions |
| `file.sha256:e3b0c442*` | Alerts or records matching a SHA-256 prefix |
| `sha256:e3b0c442*` | Prefix hash lookup across all indexes |
| `al.yara:*` | Alerts that matched at least one YARA rule |
| `type:executable/*` | All executable file types (wildcards supported) |
| `labels:RANSOMWARE` | Alerts tagged with the `RANSOMWARE` label |
| `service_name:YaraScanner AND score:>100` | Combine conditions with `AND`, `OR`, and `NOT` |

---

## Glossary of Common Terms

| Term | Plain-English Meaning |
| --- | --- |
| **CDR** *(Content Disarm & Reconstruction)* | Taking a file apart, removing all potentially dangerous active content (macros, scripts, embedded objects, links), and rebuilding a brand-new safe file from the clean content. |
| **DLP** *(Data Loss Prevention)* | Automatically scanning files and text for sensitive information — such as API keys, credit card numbers, Tax File Numbers, Medicare numbers, SSNs, and PII — so it can be flagged, redacted, or blocked before leaving your network. |
| **SBOM** *(Software Bill of Materials)* | A complete ingredient list of every open-source library or software component inside a project, archive, or binary (exported by Gantry in standard **CycloneDX 1.5 JSON** format) so you can check for known CVEs. |
| **TLP / PSPF** *(Traffic Light Protocol / Protective Security Policy Framework)* | Sensitivity labels that govern who may see or share a file. TLP uses `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, and `TLP:RED`. Australian government deployments may use PSPF markings (`OFFICIAL`, `OFFICIAL:Sensitive`, `PROTECTED`, `SECRET`). `TLP:RED` keeps analysis strictly local. |
| **SoD** *(Separation of Duties)* | A security control ensuring no single person can both submit a cross-domain file transfer and approve its release. A second authorized `approver` or `admin` must always review quarantined transfers. |
| **ICAP** *(Internet Content Adaptation Protocol)* | A standard network protocol that lets web proxies, email gateways, and file servers automatically send files to Gantry for scanning or CDR cleaning in transit. |
| **YARA** | A pattern-matching language used by security analysts to write rules that identify specific malware families, suspicious strings, or byte sequences inside files. |
| **CaRT** *(Compressed and RC4 Transport)* | A neutered malware file wrapper that encrypts and compresses a suspicious sample so it cannot accidentally execute on an analyst's workstation while being shared or archived. |
| **IOC** *(Indicator of Compromise)* | An artifact left behind by an attack — such as a file hash (SHA-256), IP address, domain name, or URL — used to search for related threats. |
| **OSV** *(Open Source Vulnerabilities)* | An open database of security advisories (CVEs and GHSAs) across software ecosystems (npm, PyPI, Cargo, Maven, Go, Composer) that Gantry queries offline during SBOM checks. |
| **TOTP** *(Time-Based One-Time Password)* | The standard 6-digit rotating code generated every 30 seconds by authenticator apps for two-factor authentication (2FA). |
