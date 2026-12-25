# Gantry Integration Examples & Live Two-Domain Proof

This guide shows **exactly where Gantry sits** in real Australian government and enterprise environments, with working configuration patterns and live verification proof from [`scripts/integration-proof.py`](../scripts/integration-proof.py).

---

## Example 1: Scanning Email & Microsoft Exchange / M365 Attachments

### Where Gantry Sits
Gantry sits directly in the mail path (or right behind your existing Secure Email Gateway) so attachments are rebuilt clean and Australian privacy leaks (TFN, ABN, Medicare numbers, credentials) are stopped **before** emails reach staff mailboxes.

```
External Sender
      │
      ▼
Mail Gateway / Exchange Receive Connector (or M365 Power Automate)
      │  (1) Sends .eml / attachments to Gantry
      ▼
┌────────────────────────────────────────────────────────┐
│  Gantry (Email Gateway Profile + Deep CDR)             │
│  • Rebuilds PDF, Office, HTML, image & ZIP attachments │
│  • Strips hidden macros, JavaScript & tracking pixels  │
│  • Blocks AU TFN / Medicare / API key leaks (DLP)      │
└────────────────────────────────────────────────────────┘
      │
      ├──► Clean / Rebuilt Email ──► Microsoft Exchange / M365 Inbox
      └──► Blocked / Policy Breach ─► SMTP 550 Reject or Gantry Quarantine
```

### Three Ways to Connect Exchange & Email
1. **Exchange On-Premises / Exchange Online Smart-Host Relay (Postfix / Haraka / Python SMTP Bridge):**  
   Route inbound mail from your Exchange Online Partner Connector or on-premises Receive Connector through a lightweight SMTP relay bridge (working reference implementation included in `ExchangeGantryRelay` inside [`scripts/integration-proof.py`](../scripts/integration-proof.py)):
   - Calls `POST /api/v4/cdr/protect/?policy=default` on `.eml` and every attachment (the JSON response carries the rebuilt file as `sanitized_base64`; use `format=binary` to receive the bytes directly).
   - Evaluates rebuilt attachments against `POST /api/v4/gatekeeper/evaluate` (`profile: "email-gateway"`) and email text bodies against `POST /api/v4/dlp/scan`.
   - Rejects DLP/policy violations with `SMTP 550 5.7.1` before Exchange accepts the message, or delivers the clean rebuilt attachments into Exchange.
2. **Existing Secure Email Gateway with ICAP (Proofpoint, Clearswift, Cisco ESA, Squid/Proxy Mail Bridge):**  
   Enable Gantry's built-in RFC 3507 ICAP server (`GANTRY_ICAP_BIND=0.0.0.0:1344`) and point your gateway to:
   - `icap://<gantry-host>:1344/respmod?policy=strict`
3. **Microsoft 365 Shared Intake Mailboxes (`grants@`, `submissions@`, `enquiries@`):**  
   Use a **Power Automate** or **Azure Logic App** flow triggered on *"When a new email arrives in a shared mailbox"*:
   - HTTP POST each attachment to `POST https://<gantry>/api/v4/cdr/protect/?policy=default&format=binary` (or `POST /api/v4/transfer/submit` when two-person human approval is required).
   - Write the clean rebuilt attachment directly into SharePoint / Teams and log the Gantry audit ID.

---

## Example 2: Connecting SFTP & Managed File Transfer Tools

### Where Gantry Sits
You do **not** need to ask external suppliers or partner agencies to change their SFTP client. Partners keep using **OpenSSH `sftp`, WinSCP, FileZilla, SFTPGo, GoAnywhere, MOVEit, or AWS Transfer Family**. Gantry processes the SFTP landing folder using its built-in **Watched Folder Connector**. In this release a sweep runs only when triggered (**Sweep now** in the console, or `POST /api/v4/transfer/connectors/{id}/run` from a scheduler such as cron or a systemd timer); `poll_interval_secs` is stored but no scheduled polling task runs it.

```
External Partner (WinSCP / FileZilla / OpenSSH sftp / Partner Script)
      │  Uploads untrusted files via SFTP (port 22)
      ▼
SFTP Server Landing Directory  (/data/transfers/sftp-in)
      │  Gantry Watched Folder Connector sweep picks up & deletes dirty original
      ▼
┌────────────────────────────────────────────────────────────────┐
│  Gantry (Watched Folder Connector + Deep CDR + DLP)            │
│  • Inspects every file in isolated seccomp-bpf worker          │
│  • Clean files  ──► /data/transfers/sftp-clean (internal SFTP) │
│  • Threats / DLP ─► /data/transfers/sftp-quarantine + Queue    │
└────────────────────────────────────────────────────────────────┘
```

### Working Connector Configuration (`PUT /api/v4/transfer/connectors/sftp-intake`)
Mount your SFTP server's chroot intake directory to `/data/transfers/sftp-in` (keeping `/data` private to Gantry uid `65532`), then register the connector:

```json
{
  "id": "sftp-intake",
  "name": "External Partner SFTP Intake",
  "kind": "watched_folder",
  "enabled": true,
  "watch_subdir": "sftp-in",
  "output_subdir": "sftp-clean",
  "quarantine_subdir": "sftp-quarantine",
  "profile_name": "default",
  "directional_policy_name": "one-way-low-to-high",
  "classification": "OFFICIAL",
  "target_classification": "OFFICIAL",
  "poll_interval_secs": 30,
  "delete_source_after_ingest": true
}
```

- **Works with any SFTP server:** OpenSSH (`atmoz/sftp`, Linux `sshd`), SFTPGo, AWS Transfer Family (EFS mount), Azure Blob SFTP (blobfuse mount), or on-premises Windows/Linux MFT servers sharing an NFS/SMB mount.
- **Zero dirty leftovers:** `delete_source_after_ingest: true` removes the untrusted upload immediately after Gantry ingests it.
- **Triggering sweeps:** call `POST /api/v4/transfer/connectors/sftp-intake/run` (admin, up to 32 files per sweep) on a schedule; the proof script below does exactly this.

---

## Example 3: Two Separate Information Domains (`OFFICIAL` ↔ `PROTECTED`)

### Where Gantry Sits
For government, Defence, and critical infrastructure environments that separate networks by security classification (for example, an internet-facing `OFFICIAL` domain and an air-gapped `PROTECTED` domain), deploy **two completely independent Gantry instances** with separate databases, separate filestores, and separate user accounts:

```
┌─────────────────────────────────────────┐       ┌───────────────────────────────────────────────┐
│  DOMAIN A: OFFICIAL (Low-Side Network)  │       │  DOMAIN B: PROTECTED (Air-Gapped High-Side)   │
│  Instance 1  •  au_pspf_ism             │       │  Instance 2  •  au_pspf_ism  •  Zero Internet │
│                                         │       │                                               │
│  1. External SFTP / Exchange / Dropbox  │       │  4. Diode Connector sweeps clean input        │
│  2. seccomp-bpf Deep CDR strips threats │  ───► │  5. Independent Pass-2 zero-trust re-scan     │
│  3. Blocks TFN leaks & dirty originals  │ Diode │  6. Low→High auto-release OR High→Low SoD     │
│     Outputs clean file to diode-out     │ Bridge│     (Two-Person Approval: Submitter Blocked)  │
└─────────────────────────────────────────┘       └───────────────────────────────────────────────┘
```

### Why Two Separate Instances Matter for Government Buyers
- **No shared database or shared trust zone:** Domain B (`PROTECTED`) has zero internet connectivity and never trusts Domain A's verdict blindly — it independently re-verifies every file arriving over the staging bridge.
- **Australian PSPF/ISM markings enforced at both ends:** Both instances run `--classification-preset au_pspf_ism`. `PROTECTED+` files are hard-blocked from outbound cloud reputation or OSV lookups.
- **Mandatory Separation of Duties (SoD):** Controlled downgrades (`PROTECTED` → `OFFICIAL`) are automatically held in Domain B's Quarantine Queue. The person who submits a transfer receives `HTTP 403` if they attempt to approve it; an independent authorised reviewer must sign off before release.
- **Independent audit trail in each domain:** Auditors on both sides get a complete, tamper-evident log of SHA-256 digests, verdicts, and human approvals.

---

## Live Verification Proof (`16 / 16 PASSED`)

All three environments above were tested live on Linux (`gantry:latest`, `x86_64`) using [`scripts/integration-proof.py`](../scripts/integration-proof.py) against:
- Two completely separate live `gantry:latest` containers (`Domain A: OFFICIAL` on `:18091`, `Domain B: PROTECTED` on `:18092`, both running `--classification-preset au_pspf_ism` and verified Linux `seccomp-bpf`)
- A real OpenSSH SFTP server container (`atmoz/sftp:alpine` on `:18222`) using the real `/usr/bin/sftp` CLI client
- A real RFC 5321/5322 SMTP relay bridge accepting real `smtplib` emails with clean, weaponised, and Australian TFN-leaking attachments

### Captured Live Transcript

```text
=== LIVE SECCOMP-BPF SELF-TEST (BOTH DOMAINS) ===
{"cdr_outcome":"sanitised","sandbox_mode":"out-of-process (seccomp-bpf + setrlimit + cleared-env)","seccomp_supported":true,"status":"ok"}
{"cdr_outcome":"sanitised","sandbox_mode":"out-of-process (seccomp-bpf + setrlimit + cleared-env)","seccomp_supported":true,"status":"ok"}

=== RUNNING LIVE INTEGRATION & TWO-DOMAIN PROOF ===
[PASS] 0-Platform :: Domain-A (OFFICIAL) health & sandbox -- sandbox=out-of-process (seccomp-bpf + setrlimit + cleared-env)
[PASS] 0-Platform :: Domain-B (PROTECTED) health & sandbox -- sandbox=out-of-process (seccomp-bpf + setrlimit + cleared-env)
[PASS] 1-Exchange-SMTP :: Clean PDF email delivered -- 250 Delivered
[PASS] 1-Exchange-SMTP :: Weaponised PDF + HTML rebuilt clean before Exchange delivery -- pdf_sha ef83c65a0b0e->7ef35580b90a, html_sha b309461fcfea->9a1eac702eb5
[PASS] 1-Exchange-SMTP :: Australian TFN/secret leak email blocked before Exchange delivery -- 550 5.7.1 Blocked by Gantry email-gateway (block: payroll.csv)
[PASS] 2-SFTP-Tool :: Configure Domain-A SFTP watched-folder connector -- HTTP 200
[PASS] 2-SFTP-Tool :: Real OpenSSH `sftp` client upload (4 files) into Gantry intake folder -- sftp exit=0 (partner@127.0.0.1:18222/sftp-in)
[PASS] 2-SFTP-Tool :: Gantry swept SFTP intake: released clean files, quarantined weaponised PDF & TFN leak, deleted originals -- processed=4 clean=2 quarantined=2 weaponised_pdf=quarantined tfn_csv=quarantined remaining_in=0
[PASS] 2-SFTP-Tool :: Domain-A Deep CDR stripped /OpenAction /JavaScript from weaponised PDF -- HTTP 200 rebuilt_sha=cce9bc1b777d size=565B
[PASS] 3-Two-Domain :: Provision independent high-side reviewer on Domain-B (PROTECTED) -- HTTP 200
[PASS] 3-Two-Domain :: Configure Domain-B (PROTECTED) diode connector -- HTTP 200
[PASS] 3-Two-Domain :: Domain-B (PROTECTED) independently re-verified Domain-A clean PDF via diode and delivered to high-side -- status=released domain_a_sha=cce9bc1b777d high_side_sha=1ed92dbda1e1
[PASS] 3-Two-Domain :: Controlled high-to-low transfer (PROTECTED -> OFFICIAL) held in Domain-B Quarantine for SoD review -- HTTP 200 quarantine_id=tx-5b9146b766b84fb2 status=pending_review
[PASS] 3-Two-Domain :: Separation of Duties blocked submitter self-approval on Domain-B -- HTTP 403 (Separation of duties violation: submitter cannot review or approve their own transfer)
[PASS] 3-Two-Domain :: Independent reviewer approved and released controlled cross-domain transfer on Domain-B -- HTTP 200 status=approved_released target=OFFICIAL
[PASS] 3-Two-Domain :: Released cross-domain file downloaded intact and verified clean -- HTTP 200 sha=f5e0b9e1b19c size=857B

=== GANTRY INTEGRATION & TWO-DOMAIN PROOF SUMMARY: 16/16 PASSED ===
```

### Reproduce This Proof Yourself
Run [`scripts/integration-proof.py`](../scripts/integration-proof.py) against any two Gantry instances (Docker, Kubernetes, or separate VMs) and an OpenSSH SFTP server:

```bash
python3 scripts/integration-proof.py \
  --domain-a-url http://127.0.0.1:18091 \
  --domain-b-url http://127.0.0.1:18092 \
  --domain-a-data-dir /path/to/domain-a \
  --domain-b-data-dir /path/to/domain-b \
  --admin-user admin \
  --admin-pass "$ADMIN_PASS" \
  --sftp-host 127.0.0.1 \
  --sftp-port 18222 \
  --sftp-user partner \
  --sftp-key /path/to/sftp_key \
  --sftp-remote-dir sftp-in
```
