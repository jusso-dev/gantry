# Gantry Administrator & Deployment Guide

> **Gantry is open-source software** (Apache License 2.0). You may deploy, modify and redistribute it at no cost; source at [github.com/yumaitau/gantry](https://github.com/yumaitau/gantry). Optional Yuma IT support is described in [Open Source & Licensing](OPEN_SOURCE.md).
>
> **Need every option?** For every configuration flag and environment variable see the [Configuration Reference](reference/CONFIGURATION.md); for every endpoint see the [API Reference](reference/API_REFERENCE.md).

This guide is a step-by-step operational runbook for deploying, hardening, configuring, and maintaining **Gantry** from a fresh host to a production environment.

> **Looking for the analyst / operator guide?** If you only submit files, disarm documents, review alerts, or process quarantined transfers, see the [User Guide](USER_GUIDE.md).

---

## Table of Contents

1. [Before You Deploy: Production Security Checklist](#before-you-deploy-production-security-checklist)
2. [Step 1: Deploying Gantry (Docker Compose vs Single Binary)](#step-1-deploying-gantry-docker-compose-vs-single-binary)
3. [Step 2: Users, RBAC Roles & Authentication](#step-2-users-rbac-roles--authentication)
4. [Step 3: Configuring CDR Policies & Resource Limits](#step-3-configuring-cdr-policies--resource-limits)
5. [Step 4: Setting Up Gatekeeper Profiles, Proactive DLP & Offline Threat Feeds](#step-4-setting-up-gatekeeper-profiles-proactive-dlp--offline-threat-feeds)
6. [Step 5: Configuring Cross-Domain Transfers, Quarantine & Connectors](#step-5-configuring-cross-domain-transfers-quarantine--connectors)
7. [Step 6: Connecting External Scanners, ICAP Gateways, SIEM Sinks & MCP](#step-6-connecting-external-scanners-icap-gateways-siem-sinks--mcp)
8. [Step 7: Day-2 Operations, Backups & Troubleshooting](#step-7-day-2-operations-backups--troubleshooting)
9. [Quick Reference: CLI Flags & Environment Variables](#quick-reference-cli-flags--environment-variables)

---

## Before You Deploy: Production Security Checklist

Verify these five items before exposing Gantry to users or network traffic:

### 1. Set a Strong Bootstrap Admin Password (Disable Lab Mode)
- Set `GANTRY_ADMIN_PASSWORD` (or `--admin-password`) to a strong random password **before first boot**. There is no built-in default:
  - Unset on a loopback bind (such as the default `127.0.0.1:8080`): Gantry generates a random password and writes it to `bootstrap-admin-password.txt` (mode `0600`) in the data directory. Read it, sign in, and choose a new password. The file is then deleted.
  - Unset on a non-loopback bind (such as `0.0.0.0:8080`): Gantry refuses to start (unless `--no-auth` is set).
  - Set to `gantry-admin` on a non-loopback bind: Gantry refuses to start.
- **Never** set `GANTRY_NO_AUTH=true` (`--no-auth`) in production. `--no-auth` bypasses all authentication and grants every request full `admin` privileges.
- `GANTRY_ADMIN_PASSWORD` is only used on **first database initialisation** to seed the `admin` account. Changing it later has no effect and does not rotate an existing password.

### 2. Kernel-Enforced Parser & CDR Sandboxing (`seccomp-bpf` + `setrlimit`, On by Default)
- `--cdr-sandbox` (`GANTRY_CDR_SANDBOX=true`) is **enabled by default** in both `ServerConfig` and Docker.
- When enabled, Deep CDR (`gantry --cdr-worker`) **and** all 8 untrusted triage parsers (`Extract`, `BinaryInspector`, `ScriptDocAnalyzer`, `QrCodeReader`, `HiddenTextAnalyzer`, `ModelInspector`, `ProactiveDlp`, `VulnSbom` via `gantry --parser-worker`) run in short-lived child processes with:
  - **Cleared environment:** Zero secrets, API keys, or callback tokens inherited from the parent server.
  - **OS `setrlimit` caps:** `RLIMIT_CORE=0`, `RLIMIT_CPU = timeout_secs + 5s`, `RLIMIT_NOFILE=64`, Linux `RLIMIT_AS=512 MiB`, bounded concurrency semaphores, and strict parent wall-clock `kill_on_drop(true)`.
  - **Linux `seccomp-bpf` syscall lockdown (`x86_64` & `aarch64`):** `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`, and a strict BPF filter installed after stdin is closed — allowing only pure-compute heap allocation (with `W^X`, blocking `PROT_EXEC`) and already-open stdio writes, and killing the worker (`SECCOMP_RET_KILL_PROCESS` / `SIGSYS`) on any `open`/`openat`, `socket`/`connect`, or `execve`/`fork`/`clone` call.
- Verify live kernel enforcement inside any Linux deployment with:
  ```bash
  gantry --sandbox-selftest                                # expect exit 0 (seccomp_supported: true)
  gantry --sandbox-selftest --sandbox-selftest-probe=open  # expect exit 159 (SIGSYS)
  gantry --sandbox-selftest --sandbox-selftest-probe=socket
  gantry --sandbox-selftest --sandbox-selftest-probe=exec
  ```
- Run the end-to-end real-world CDR & sandbox verification gauntlet (`scripts/cdr-gauntlet.py`) against a live deployment (and optionally your own real-world document folder via `--corpus-dir`):
  ```bash
  GANTRY_API_KEY="gnt_..." python3 scripts/cdr-gauntlet.py \
    --url https://gantry.example.org \
    --icap-host gantry.example.org --icap-port 1344 \
    --corpus-dir ~/path/to/test-files
  ```
- If a malformed file triggers a crash, OOM, disallowed syscall, or timeout, the worker fails closed (`Disallowed`, Item ID `9006` for CDR) while the main Gantry server stays completely unaffected.

### 3. Terminate HTTPS & Enforce Secure Cookies
- By default Gantry serves plain HTTP on `--bind` (default `127.0.0.1:8080`). Terminate TLS in front of Gantry using Nginx, Caddy, Envoy, HAProxy, or **Tailscale Serve**, or enable native HTTPS with `--tls-cert` / `--tls-key` (rustls, TLS 1.2 and 1.3; optional mutual TLS with `--tls-client-ca`). See the [Configuration Reference](reference/CONFIGURATION.md).
- Pass `--cookie-secure` (`GANTRY_COOKIE_SECURE=true`) whenever Gantry is accessed over HTTPS, **and** ensure your reverse proxy sets `X-Forwarded-Proto: https` and preserves the original `Host` header.
  - Gantry automatically sets the `Secure` attribute on the `HttpOnly; SameSite=Lax` `gantry_session` cookie whenever `--cookie-secure` is true **or** `X-Forwarded-Proto: https` is present.
  - **Tailscale Serve note:** `tailscale serve --bg http://127.0.0.1:8080` automatically terminates TLS and forwards `X-Forwarded-Proto: https` and `Host`, so session cookies and CSRF origin checks work out of the box.
- Keep `GANTRY_BIND` bound to `127.0.0.1:8080` on single-host deployments so traffic cannot bypass your TLS proxy.

### 4. Choose Your Classification Scheme
Select your marking lattice **before** seeding users and ingesting files using `--classification-preset` / `GANTRY_CLASSIFICATION_PRESET`:

| Preset Value | Accepted Aliases | Levels | Caveats / Releasability |
| :--- | :--- | :--- | :--- |
| `tlp` *(default)* | `tlp2`, `default` | `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED` | Standard FIRST TLP 2.0 hierarchy |
| `au_pspf_ism` | `au-pspf-ism`, `pspf`, `ism`, `au` | `OFFICIAL` (`O`), `OFFICIAL: Sensitive` (`OS`), `PROTECTED` (`P`), `SECRET` (`S`), `TOP SECRET` (`TS`) | **Markers:** `CABINET` (`CAB`), `NATIONAL CABINET` (`NC`), `LEGAL PRIVILEGE` (`LP`), `PERSONAL PRIVACY` (`PP`)<br>**Groups:** `AUSTEO`, `AGAO`, `REL FVEY` |

> **Tip:** Under `au_pspf_ism`, legacy TLP strings are automatically normalized onto PSPF equivalents (`TLP:CLEAR` → `OFFICIAL`, `TLP:GREEN` → `OFFICIAL: Sensitive`, `TLP:AMBER` → `PROTECTED`, `TLP:AMBER+STRICT` / `TLP:RED` → `SECRET`), and `CABINET` / `NATIONAL CABINET` automatically elevate minimum classification to `PROTECTED`.

### 5. Air-Gap & Egress Safety Guarantees
Gantry is designed to operate in fully disconnected or high-assurance networks with zero external dependencies:
- **Zero external frontend calls:** The React SPA and fonts are compiled and embedded directly into the `gantry` binary (`rust-embed`), with strict CSP (`default-src 'self'`). No CDNs, telemetry, or external font fetches occur.
- **Self-contained local storage:** All metadata lives in a single SQLite WAL database (`<data_dir>/gantry.db`) and all samples/artifacts live in a 4-level sharded content-addressed directory (`<data_dir>/filestore/`).
- **Opt-in external engines with strict outbound guardrails:** `MetaDefender`, `VirusTotal`, `CapeSandbox`, and `GANTRY_OSV_ONLINE` are disabled unless explicitly configured, and automatically **block all outbound lookups** for `TLP:RED` files.
- **SIEM classification guardrail:** Outbound SIEM sinks automatically drop `TLP:AMBER+STRICT` / `TLP:RED` events (and under `au_pspf_ism`, `PROTECTED` and above or any caveat/group-marked events) unless you explicitly set `GANTRY_SIEM_ALLOW_RESTRICTED=true`.

---

## Step 1: Deploying Gantry (Docker Compose vs Single Binary)

### Option A: Docker Compose (Recommended)

The bundled [`docker-compose.yml`](../docker-compose.yml) already hardens the container (`no-new-privileges:true`, `cap_drop: [ALL]`, `init: true`, `GANTRY_CDR_SANDBOX=true`, and localhost port binding).

> **`GANTRY_ADMIN_PASSWORD` is required.** The compose file binds `0.0.0.0` inside the container and has no default password: without `GANTRY_ADMIN_PASSWORD`, `docker compose` refuses to start with `set a strong admin password in GANTRY_ADMIN_PASSWORD`. Set a strong value in `.env` (step 1 below); `gantry-admin` is refused on a fresh volume. The health check uses the binary's built-in probe (`gantry --healthcheck http://127.0.0.1:8080/readyz`).

1. Create a `.env` file alongside `docker-compose.yml` (keep permissions `chmod 600 .env`, never commit it):

```bash
cat <<'EOF' > .env
GANTRY_BIND_HOST=127.0.0.1
GANTRY_PORT=8080
GANTRY_ADMIN_PASSWORD=replace-with-32-char-random-password
GANTRY_NO_AUTH=false
GANTRY_CDR_SANDBOX=true
GANTRY_COOKIE_SECURE=true
GANTRY_CLASSIFICATION_PRESET=tlp
GANTRY_LOG_FORMAT=json
GANTRY_SERVICE_API_KEY=replace-with-worker-secret
EOF
chmod 600 .env
```

2. To pass extra production flags (such as `GANTRY_CLASSIFICATION_PRESET`, `GANTRY_COOKIE_SECURE`, or optional RFC 3507 ICAP on port `1344`), add a `docker-compose.override.yml`:

```yaml
services:
  gantry:
    ports:
      # Optional: expose RFC 3507 ICAP only on your internal proxy/mail VLAN
      - "127.0.0.1:1344:1344"
    environment:
      GANTRY_COOKIE_SECURE: "${GANTRY_COOKIE_SECURE:-true}"
      GANTRY_CLASSIFICATION_PRESET: "${GANTRY_CLASSIFICATION_PRESET:-tlp}"
      GANTRY_ICAP_BIND: "0.0.0.0:1344"
      GANTRY_ICAP_POLICY: "default"
      GANTRY_API_RATE_LIMIT_RPM: "600"
```

3. Build and start Gantry:

```bash
GANTRY_ADMIN_PASSWORD='choose-a-strong-password' docker compose up -d --build
```

Data persists in the named Docker volume `gantry_data` mounted at `/data` (`/data/gantry.db`, `/data/filestore/`, and `/data/transfers/`).

### Option B: Single Native Binary (Linux / macOS)

Build the frontend bundle first (so `rust-embed` packages `frontend/dist`), then compile the release binary:

```bash
cd frontend && npm ci && npm run build && cd ..
cargo build --release -p gantry-server --bin gantry
```

Run Gantry directly (or wrap in `systemd` under a dedicated unprivileged `gantry` service account):

```bash
GANTRY_ADMIN_PASSWORD="replace-with-32-char-random-password" \
GANTRY_CLASSIFICATION_PRESET="au_pspf_ism" \
GANTRY_CDR_SANDBOX=true \
GANTRY_COOKIE_SECURE=true \
GANTRY_LOG_FORMAT=json \
./target/release/gantry \
  --bind 127.0.0.1:8080 \
  --data-dir /var/lib/gantry \
  --icap-bind 127.0.0.1:1344 \
  --icap-policy default
```

### Verify Health & Readiness

Confirm both probes return HTTP `200`:

```bash
curl -fsS http://127.0.0.1:8080/healthz
# {"status":"ok","version":"..."}

curl -fsS http://127.0.0.1:8080/readyz
# {"datastore":"ok","filestore":"ok","status":"ready","version":"..."}
```

Open your browser to Gantry (`https://<your-host>` or `http://127.0.0.1:8080`) and sign in as `admin` with your `GANTRY_ADMIN_PASSWORD`.

![Gantry sign-in screen](assets/screenshots/00-login.png)

---

## Step 2: Users, RBAC Roles & Authentication

Gantry splits identity administration across three screens:
- **System → Users** (`/admin/users`) — Create, change, deactivate, and delete accounts.
- **Sanitize & transfer → Transfers → Folders & identity** (`/transfers`) — Configure TOTP MFA, watched folders, and single sign-on.
- **System → Account** (`/account`) — Rotate your own password and create/revoke personal API keys.

### 1. Creating Operator Accounts & Clearance Levels

1. Navigate to **System → Users** (`/admin/users`) and click **Create user**.
2. Fill in **Username**, **Full Name**, **Email**, **Initial Password**, and **Clearance** (sets the ceiling of submissions, files, and transfers the user can view).
3. Under **Roles**, tick **Approver** or **Auditor** for those who need it. Leave **Administrator** unticked for everybody else.

To change an account later, click the pencil on its row. There you can also deactivate it, set a new password, and reset the second factor of somebody who lost their device.

### 2. Separation of Duties (SoD) & Granular RBAC Roles

Gantry enforces role-based access control and **Separation of Duties** across cross-domain transfers:

| Role | Purpose | Capabilities |
| :--- | :--- | :--- |
| `is_admin: true` *(the `administration` role is a label only)* | Platform administrator | Full configuration, user management, SIEM sinks, threat feed imports, connectors, urgent overrides |
| `approver` | Cross-domain release officer | View held transfers and `approve` / `remediate` / `reject` quarantined transfers |
| `auditor` | Compliance & security auditor | Inspect compliance/quarantine records without release authority. With the highest clearance, also read, verify, and export the audit log |
| `submitter` | Transfer / file submitter | Label only; no handler checks it. Any signed-in user can submit files and initiate cross-domain transfers |
| `user` | Standard analyst | Triage submissions, alerts, Clean File CDR, and own items within clearance |

**SoD Enforcement Rule:** A reviewer can **never** approve, remediate, or reject a quarantined transfer if their username matches either the transfer `submitter` or `sponsor` (case-insensitive) — **even if they are an administrator**. Always maintain at least two distinct accounts (`submitter` vs `approver`) for high-to-low workflows.

**Assigning roles:** tick them in **System → Users**, or map groups of your identity provider with OIDC `role_mappings` (below). Taking away a role or administrator rights, lowering a clearance, deactivating an account, or setting a new password signs the user out everywhere and revokes their API keys and shares. With the API:

```bash
curl -fsS -X POST "http://127.0.0.1:8080/api/v4/user/bob" \
  -H "X-User: admin" -H "X-Apikey: $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{ "classification": "SECRET", "roles": ["approver", "user"] }'
```

### 3. Enforcing TOTP MFA & Recovery Codes

Each operator (especially `admin` and `approver` accounts) should enroll RFC 6238 TOTP MFA (compatible with 1Password, Microsoft Authenticator, Google Authenticator, and Authy):

1. Open **Transfers → Folders & identity** (`/transfers`) and locate the **Two-factor authentication** panel (or call `POST /api/v4/auth/mfa/enroll`).
2. Click **Set up**, confirm your current password, and click **Generate secret** to generate a Base32 TOTP secret, `otpauth://` URI, and 8 single-use recovery codes.
3. Scan or enter the secret in your authenticator app and store the **recovery codes** in a password manager / break-glass vault (they are only shown once).
4. Enter the 6-digit code and click **Verify & activate** (`POST /api/v4/auth/mfa/verify`).
5. Subsequent logins will return an MFA challenge requiring a 6-digit `totp_code` or single-use `recovery_code` (strictly rate-limited to 5 attempts per window).

With `GANTRY_REQUIRE_MFA=true`, a password is not enough for reviewing transfers, every change that only administrators may make, and creating API keys for administrators and approvers. Whoever signed in without a second factor can look, set up two-factor authentication, and change their own password, and the console tells them so. Set up the second factor of at least two administrators before you turn this on, so that one can help the other after losing a device.

People who use single sign-on do not get asked for a Gantry code, so for them the second factor is up to the identity provider. It counts if the provider's token says so (`mfa` in the `amr` claim), or if you tick **This provider always asks for a second factor** in its settings. Tick it only if the provider enforces that for everybody, because Gantry cannot check. Entra ID leaves `amr` out, so it needs the tick.

To reset a user's MFA (for example a lost device), an administrator opens **System → Users**, clicks the pencil on their row, and selects **Reset** next to **Two-factor authentication** (or calls `DELETE /api/v4/user/{username}/mfa`). It also signs the user out everywhere and revokes their API keys.

### 4. Configuring OIDC PKCE SSO Providers

Configure single sign-on (Entra ID / Azure AD, Okta, Keycloak, Authentik, PingFederate) with OIDC Authorization Code + PKCE (`S256`):

1. Export the client secret in Gantry's environment (never store raw secrets in SQLite), e.g. `GANTRY_OIDC_CLIENT_SECRET=...`.
2. Open **Transfers → Folders & identity** (`/transfers`) → **Single sign-on** (or `PUT /api/v4/auth/sso/providers/{id}`).
3. Fill in:
   - **Provider ID**: URL-safe identifier (e.g. `entra-prod` or `keycloak`)
   - **Display name**: e.g. `Corporate Entra ID`
   - **Provider protocol**: `OIDC (PKCE S256)`. SAML is not available.
   - **Issuer URL**: e.g. `https://login.microsoftonline.com/<tenant-id>/v2.0`
   - **Client ID**: Application client ID from your IdP
   - **Client secret variable**: `GANTRY_OIDC_CLIENT_SECRET` *(environment variable name, not the secret value)*
   - **Redirect URI (absolute)**: `https://<your-gantry-host>/api/v4/auth/oidc/callback`
   - **Scopes**: `openid`, `profile`, `email`. Some providers, such as Okta, also need `groups`. Entra ID rejects it; add a groups claim to the app registration instead.
   - **Group claim**: `groups`
   - **Group → role mappings**: map IdP group names/IDs to Gantry roles (e.g. `SG-Gantry-Approvers` → `approver`, `SG-Gantry-Auditors` → `auditor`, `SG-Gantry-Admins` → `admin`). Only a mapped role of `admin` or `administrator` grants administrator rights; `administration` does not.
   - **Group → clearance mappings**: map IdP groups to max classification (e.g. `SG-Clearance-NV1` → `SECRET`)
   - **This provider always asks for a second factor**: see [Enforcing TOTP MFA](#3-enforcing-totp-mfa--recovery-codes) above.
   - **Create an account when someone first signs in**: tick this unless everyone already has an account from this provider. While it is off, nobody new can sign in.
4. Save, sign out, and use the **Continue with …** button on the sign-in page. If it fails, the reason is in **Status → Security audit log** under `auth.oidc.authorize` if the provider's page never opened, and `auth.oidc.callback` if it did.

### 5. Active Directory

Gantry does not connect to Active Directory or LDAP itself. Use an OpenID Connect provider that does, such as Entra ID, AD FS, or Keycloak, and map its groups to roles and clearances as above. `PUT /api/v4/auth/directory` stores settings for a later release and refuses `enabled: true`.

### 6. Managing API Keys & External Worker Secrets

- **User API Keys (`/account` or `POST /api/v4/auth/apikey`):** Generate scoped `gnt_...` keys with explicit ACLs:
  - `R` — Read-only (`GET` / `HEAD`)
  - `W` — Write (`POST` / `PUT` / `DELETE` on standard user endpoints)
  - `E` — Extended/Admin: treated as allowing every method (`R` and `W` included); only administrators can create `E` keys, and an admin needs it to call admin endpoints with an API key (`C` is accepted as equivalent)
  - Authenticate with either `-H "X-User: <user>" -H "X-Apikey: <key>"` or `-H "Authorization: Bearer <key>"`.
- **External Service Worker Secret (`GANTRY_SERVICE_API_KEY`):** Dedicated shared secret for external containerized workers calling `/api/v1/service/*` (`register`, `task`, `file/{sha256}`). Workers authenticate with `-H "X-Service-Key: $GANTRY_SERVICE_API_KEY"` or `Authorization: Bearer $GANTRY_SERVICE_API_KEY`. When unset, `/api/v1/service/*` falls back to requiring an Admin API key with `E` ACL.

---

## Step 3: Configuring CDR Policies & Resource Limits

Open **Sanitize & transfer → Policies** (`/manage/policies`) to manage Content Disarm & Reconstruction (CDR) rules.

![CDR Policy Editor and Item ID Catalogue](assets/screenshots/07-cdr-policies.png)

### 1. Choosing or Creating a Policy

Gantry ships with three built-in policies (cannot be deleted, can be tuned and reset to defaults via **Reset** / `POST /api/v4/cdr/policy/{name}/reset`):
- **`default`**: Balanced sanitization — strips active content (macros, JS, links, metadata) and rebuilds clean output while preserving normal document usability.
- **`strict`**: Zero-trust high-assurance — sets active threats (PDF `javascript`, `actions`, `embedded_files`, `value_outside_reasonable_limits`; OOXML `macros`, `activex`, `embedded_files`, `dde`; HTML/SVG `scripts`, `embedded_objects`, `xml_entities`; image `trailing_data`; archive `executables` and `unsafe_entry_paths`) to **Disallow** (fail-closed rejection), and disallows the entire archive when a member violates policy. `field_codes` stays **Sanitise**. System limits are the same as the other presets (`100 MiB` max input, archive depth `3`, `max_files` `64`).
- **`permissive`**: Light sanitization for trusted internal flows where macros or external links may be permitted.

To create a custom policy (e.g. `partner-inbound` or `cabinet-strict`), click **New policy** (or `PUT /api/v4/cdr/policy/{name}`), pick a baseline to clone from, and customize per format.

### 2. Understanding Policy Actions (`Allow` / `Sanitise` / `Disallow`)

Every rule across all format groups accepts one of three dispositions:
- **`Allow`**: Pass the element through unchanged.
- **`Sanitise`**: Remove/neutralize the risky structure and rebuild a clean file from scratch (e.g. `.docm` → `.docx`, pixel re-encoding images, rewriting PDF/OOXML/HTML/SVG structures).
- **`Disallow`**: Reject the entire file (or archive member) and fail closed with `CdrOutcome::Disallowed`.

| Format Group | Key Controls |
| :--- | :--- |
| **PDF** | `javascript`, `actions` (`/OpenAction`, `/AA`, `/Launch`), `acroform` (AcroForm/XFA), `embedded_files`, `external_links`, `internal_hyperlinks`, `embedded_images`, `digital_signatures`, `value_outside_reasonable_limits`, `metadata` |
| **Office / OOXML** | `macros` (`vbaProject.bin`), `activex`, `embedded_files` (OLE), `external_links` (remote templates), `internal_hyperlinks`, `dde`, `field_codes`, `embedded_images`, `embedded_fonts`, `review_comments`, `tracked_changes`, `hidden_data`, `digital_signatures`, `metadata` |
| **Images** | `metadata` (EXIF/XMP/ICC/PNG text chunks), `trailing_data` (polyglot bytes past EOI/IEND), `qr_codes` (painted over with `sanitise`; also in PDFs, Office documents, and web pages) — full pixel decode & re-encode for JPEG, PNG, GIF, BMP, WebP |
| **HTML / SVG** | `scripts`, `embedded_objects` (`<iframe>`/`<object>`/`<embed>`), `event_handlers` (`onload`/`onerror`), `external_uris` (`javascript:`/`data:`), `xml_entities` (DOCTYPE/XXE) |
| **Text** | `hidden_ai_instructions` (white, tiny, or invisible text in PDFs, Office documents, web pages, and email that tells an AI what to do; `sanitise` takes it out, and blocks the file if that is not possible), `security_labels` (labels of Microsoft Purview and STANAG 4774 in Office files and PDFs; `allow` keeps them). See [Security labels](SECURITY_LABELS.md) |
| **AI models** | `pickles` (PyTorch models and other Python pickles, which can run code; `sanitise` converts the weights to safetensors, and blocks the file if that is not possible), `chat_templates` (templates that run code or work against the user), `metadata` (who made the model, and how). See [AI models](AI_MODELS.md). |
| **Video, sound, and pictures of phones** | `metadata` (place, time, device, author, and title), `other_tracks` (subtitles, chapters, places for each moment, time codes). MP4, MOV, M4A, 3GP, MP3, WAV, HEIC, and AVIF files are written again with nothing but their pictures and sound. See [Video, sound, and pictures of phones](RECORDINGS.md) |
| **Archives (ZIP)** | `recursive`, `max_depth`, `max_files`, `executables`, `unsafe_entry_paths` (Zip Slip), `on_disallowed_member` (`sanitise` = remove the member, `disallow` = reject the whole archive, `allow` = pass through), `max_uncompressed_bytes`, `max_nested_archives`, `write_manifest` (`manifest.json`), `write_placeholders` (`.txt` notices for removed members) |

### 3. Configuring System Resource Limits (`sys`)

Tune the **Engine resource limits** panel in each policy to protect against zip bombs, billion-laughs XML, and parser DoS. All three built-in presets ship with the same limits:
- `max_input_bytes` (**Max Input Size**): Default `100 MiB`, which stands for what `--max-file-mib` allows. Larger inputs are disallowed with item `9001 SYS-TOOLARGE`.
- `max_stream_bytes` (**Max Stream Size**): Default `50 MiB`.
- `max_object_count` (**Max Objects**): Default `100,000`.
- `max_expansion_ratio` (**Max Expansion Ratio**): Default `100`. What unpacks to more than this many times its size is refused, once it is over 16 MB: plain pictures and tables that repeat themselves reach high ratios in ordinary files.
- `timeout_secs` (**Wall-Clock Timeout**): Default `30` seconds (also drives `RLIMIT_CPU = timeout_secs + 5` in `--cdr-sandbox` mode).

### 4. Using the Permanent Item ID Catalogue (`1001..9006`)

Click **All codes** on `/manage/policies` (or `GET /api/v4/cdr/catalogue`) to search Gantry's 64 permanent, immutable numeric finding IDs:
- `1001..1013` — PDF findings (e.g. `1001` = `PDF-JS`)
- `2001..2017` — OOXML / Office findings
- `3001..3005` — HTML / SVG findings
- `4001..4004` — Image findings
- `5001..5006` — Archive findings
- `6001..6013` — Email, CSV, RTF, OpenDocument and watermark findings
- `9001..9006` — System limit and unsupported-type findings (e.g. `9005` = `SYS-TIMEOUT`, `9006` = `SYS-UNSUPPORTED`; sandbox worker failures are also reported under `9006` with codes such as `SYS-SANDBOX-CRASH`)

Use these stable numeric IDs in SIEM correlation rules and compliance reports — their meanings never change across upgrades.

---

## Step 4: Setting Up Gatekeeper Profiles, Proactive DLP & Offline Threat Feeds

Open **Sanitize & transfer → Gatekeeper** (`/gatekeeper`). The workbench has four tabs: **Profiles**, **Sensitive data**, **Vulnerabilities**, and **Threat feeds**.

![Gatekeeper Profiles, DLP, SBOM & Threat Feeds](assets/screenshots/08-gatekeeper.png)

### 1. Building Channel Gatekeeper Profiles (**Profiles** tab)

A **Gatekeeper Profile** chains five controls into a single deterministic verdict (`allow`, `sanitize`, `quarantine`, or `block`):
1. **True-Type Verification** (`verify_true_type`, `block_on_type_mismatch`) — detects extension spoofing against magic bytes (e.g. HTML or PE disguised as `.pdf`).
2. **Malware & Heuristic Score Gate** (`max_threat_score`, `on_threat_action`). A transfer above the cap is held. With `quarantine`, a reviewer gets the cleaned copy and can release that, such as a document without its macros. With `block`, only an administrator can release the file, as it was sent.
3. **Proactive DLP** (`dlp_mode`: `off` / `detect` / `redact` / `block`, referencing `dlp_policy_name`).
4. **Deep CDR** (`cdr_enabled`, `cdr_policy_name`, optional `cdr_watermark` stamping).
5. **SBOM / CVE Gate & Encrypted Archives** (`cve_gate`: `none` / `critical` / `high` / `medium` / `low`; `encrypted_archive_action`: `allow` / `quarantine` / `block`).

**Built-in presets:**

| Profile | Channel | Max Score | Type Mismatch | DLP Mode (Policy) | CDR Policy (Watermark) | CVE Gate | Encrypted Archives | On Threat |
| :--- | :--- | :---: | :---: | :--- | :--- | :---: | :---: | :---: |
| `default` | `general` | `500` | Warn | `detect` (`default`) | `default` (`false`) | `none` | `quarantine` | `block` |
| `zero-trust` | `web_upload` | `300` | Block | `redact` (`strict`) | `strict` (`true`) | `critical` | `block` | `block` |
| `email-gateway` | `email` | `500` | Block | `block` (`default`) | `default` (`false`) | `high` | `quarantine` | `quarantine` |
| `kiosk` | `kiosk` | `100` | Block | `block` (`strict`) | `strict` (`true`) | `high` | `block` | `block` |

Create custom channel profiles (e.g. `email`, `web`, `usb`, `api`, `cross_domain`) in the **Profiles** tab or via `PUT /api/v4/gatekeeper/profile/{name}`, then test them live against sample files using the built-in evaluator (`POST /api/v4/gatekeeper/evaluate`).

### 2. Configuring Proactive DLP Policies & Custom Regex Rules (**Sensitive data** tab)

Make and change policies under **Gatekeeper → Sensitive data**, or with `PUT` / `DELETE /api/v4/dlp/policy/{name}`. A policy counts where a Gatekeeper profile names it, and **the DLP setting of the profile comes first**:

| DLP setting of the profile | What happens |
| :--- | :--- |
| As the DLP policy says (`policy`) | Each kind and rule does what the policy says. The built-in `default` profile of new installations has this. |
| Report only (`detect`) | What the policy blocks is only reported |
| Redact everything (`redact`), Block everything (`block`) | Whatever the policy looks for is redacted or blocked |
| Off (`off`) | Nothing is looked for |

Transfer policies with **It has no sensitive data** hold a file for anything that is found, also if it is only reported.

Gantry ships with three built-in DLP policies (`GET /api/v4/dlp/policy`):
- **`default`**: `detect` secrets, financial numbers, and government IDs; `allow` generic PII.
- **`strict`**: `block` secrets, financial numbers, and government IDs; `detect` generic PII.
- **`redact`**: inline `[REDACTED]` replacement across all four categories (works across plaintext, CSV, OOXML XML parts, and PDF text streams).

To find your own patterns, such as docket numbers or project names, use **Add rule** in the form:

1. Give the rule a name, a pattern ([regular expression](https://docs.rs/regex/latest/regex/#syntax) in the syntax of Rust), an action, and a severity. A policy can have 64 rules.
2. Save. A pattern that cannot be used is refused, and the message says why.
3. Try the policy under **Look for sensitive data**, then choose it in a Gatekeeper profile.

A policy that an older version stored with a blocking or redacting rule that cannot be used now stops the files that it is for, and the message names the rule. Before, the rule was skipped.

> **Note:** custom DLP rules and named DLP policies apply to Gatekeeper, ingest and transfer evaluation. The pipeline `ProactiveDlp` service uses only the built-in `default`, `strict` or `redact` preset (its `policy_mode` parameter), so custom rules do not affect submission scores.

### 3. Importing Offline Open Threat Feeds & Air-Gap Bundles (**Threat feeds** tab)

In **Gatekeeper → Threat feeds** (admin-only, `POST /api/v4/feeds/import`), Gantry ingests open-source threat intelligence with **zero paid API keys** and full offline/air-gap support.

In the console, choose a **Format** under **Import a threat feed**, paste the feed under **Content** or click **Load from file**, then click **Import feed**. Through the API, send the feed text in `data` (see the example below).

| Feed Kind (`kind`) | What It Imports | Target Store | Air-Gap Workflow |
| :--- | :--- | :--- | :--- |
| `malware_bazaar_sha256` | Abuse.ch **MalwareBazaar** SHA-256 CSV/text lists (or any exported SHA-256 hash list) | Local Badlist | Download on internet-connected staging host → transfer via approved media → paste/upload or `POST /api/v4/feeds/import` |
| `threat_fox_ioc` | Abuse.ch **ThreatFox** JSON IOCs (domains, IPs, URLs, hashes). Also accepts normalized IOC JSON exported from **URLhaus**, **Feodo Tracker**, **OpenPhish**, or **CISA KEV** pipelines | Local Badlist | Stage JSON export → transfer across air gap → import via UI or API |
| `yara_ruleset` | Community or internal `.yar` rule bundles | Local YARA Signature Store | Import `.yar` bundle → immediately compiled by `YaraScanner` |
| `stix2` | **STIX 2.1** bundles (indicators with file hashes, IPs, domains, URLs) | Local Badlist | Export a bundle from your TIP → transfer via approved media → paste/upload or `POST /api/v4/feeds/import` |
| `osv_advisory_bundle` | **OSV** JSON vulnerability advisory bundles for CycloneDX SBOM/CVE gating | Validated via API; persisted via `GANTRY_OSV_BUNDLE_PATH` | Place JSON bundle on disk (e.g. `/data/osv-bundle.json`) and set `GANTRY_OSV_BUNDLE_PATH=/data/osv-bundle.json` |

> **Online OSV (Optional, Non-Air-Gapped):** Set `GANTRY_OSV_ONLINE=true` to allow `api.osv.dev` batch lookups for **Vulnerabilities** (off by default; automatically skips `TLP:RED` files).

**Example: Scripting an air-gap MalwareBazaar SHA-256 import:**

```bash
jq -Rs '{kind: "malware_bazaar_sha256", source: "malwarebazaar-2026-12", data: ., max_entries: 5000}' \
  < malwarebazaar_sha256.txt \
| curl -fsS -X POST "http://127.0.0.1:8080/api/v4/feeds/import" \
    -H "X-User: admin" -H "X-Apikey: $ADMIN_API_KEY" \
    -H "Content-Type: application/json" \
    --data-binary @-
```

---

## Step 5: Configuring Cross-Domain Transfers, Quarantine & Connectors

Open **Sanitize & transfer → Transfers** (`/transfers`). The workspace has four tabs: **Quarantine**, **Policies & submit**, **External shares**, and **Folders & identity**.

![Cross-Domain Transfers, Quarantine & External Shares](assets/screenshots/09-transfers.png)

### 1. Directional Transfer Policies (**Policies & submit** tab)

Transfer policies prevent unintended **high-to-low** data spills across security domains. Change them under **Transfers → Policies & submit**, or with `PUT /api/v4/transfer/policy/{name}`.

**Built-in policies:**

| Policy | Domains | Low → High | High → Low | Human Approval (High → Low) | CDR & DLP Required | Urgent Override |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `one-way-low-to-high` | `PROTECTED` → `SECRET` | Allowed | **Blocked** | N/A (blocked) | Yes (`require_cdr_before_release` + `require_dlp_clean`) | **No** |
| `bidirectional-controlled` | `PROTECTED` ↔ `SECRET` | Allowed | Allowed (held in quarantine) | **Mandatory (SoD)** | Yes | Yes (admin only) |
| `external-exchange` | `EXTERNAL` ↔ `INTERNAL` | Allowed | Allowed (held in quarantine) | **Mandatory (SoD)** | Yes | Yes (admin only) |

> **Fail-Closed Guarantees:**
> - When `require_cdr_before_release` is `true`, a file only auto-releases if CDR ran and returned `Clean` or `Sanitised` (unsupported formats hold for human review).
> - When `require_dlp_clean` is `true`, **any** DLP match (even in `detect`-only mode) or skipped DLP stage holds the transfer in quarantine.
> - Use `one-way-low-to-high` (with `allow_high_to_low: false` and `allow_urgent_override: false`) whenever you need a strict software diode posture that prohibits downward release.

### 2. Quarantine Retention & Two-Person Approval (**Quarantine** tab)

Transfers that require human review (e.g. high-to-low downgrade, DLP violation, CDR disallow, encrypted archive, or `urgent=true` manual hold) land in **Transfers → Quarantine** (`GET /api/v4/transfer/quarantine`).

- **Two-Person Separation of Duties (SoD):** Only an `approver` or `admin` whose username is **different** from both `submitter` and `sponsor` can review the item via `POST /api/v4/transfer/quarantine/{id}/review` (`approve`, `remediate`, or `reject` with written justification).
- **Hard-Block Safety:** Items held for `ThreatScoreExceeded`, `CdrDisallowed`, `DlpViolation`, `TypeMismatch`, or `DirectionalBlocked` cannot be approved by a standard approver — they require remediation, rejection, or an explicit administrator `urgent_override` (only when allowed by the directional policy).
- **Retention & Expiry:** Set `retention_purpose` and `expires_at` on submissions; background housekeeping expires overdue items automatically.

### 3. Creating External Entity Dropboxes (**External shares** tab)

External shares let external partners upload or collect sanitized files through a scoped public URL (`/share/:token`) without needing a Gantry account (`POST /api/v4/shares`, revoke via `DELETE /api/v4/shares/{id}`):

1. Open **Transfers → External shares**.
2. Under **Create share**, fill in:
   - **Who it is for** & **Title (optional)** (e.g. `Vendor-Acme`, `Q4-Audit-Evidence`)
   - **They can**: `send files` (`write_only`, inbound dropbox — recommended for untrusted intake), `download a file` (`read_only`, outbound collection of a specific `file_sha256`), or `do both` (`read_write`)
   - **Gatekeeper profile**: e.g. `zero-trust` or `kiosk`
   - **Passphrase (optional)**: Strongly recommended for all external shares (brute-force locked after 10 failed attempts; API clients supply it via `X-Share-Passphrase`)
   - **Limits**: **Hours until it expires** / `expires_in_hours` (form default `24`h; API default `72`h; `1`–`8760`h), **How often it can be used** / `max_uses` (form default `1`), **Days to keep files** / `retention_days`, and **Why they are kept** / `retention_purpose`
3. Click **Create share**. Copy the generated `/share/:token` link and deliver the passphrase out-of-band. Every uploaded file runs through the configured Gatekeeper profile before landing in quarantine or release.

### 4. Setting Up Transfer Connectors (**Folders & identity** tab)

Connectors pick up files automatically and put each one through decryption, marking checks, malware scanning, CDR, DLP, and directional policy. They read from a local folder or from S3, SharePoint, SFTP, or SMB. Configure them with `PUT /api/v4/transfer/connectors/{id}`:

1. Create subdirectories strictly inside `<GANTRY_DATA_DIR>/transfers/` (for example `/data/transfers/diode_in`, `/data/transfers/diode_out`, `/data/transfers/diode_quarantine`).
2. **Path confinement rules enforced by Gantry:**
   - `watch_subdir`, `output_subdir`, and `quarantine_subdir` must be **relative POSIX paths** (no leading `/`, no `..`, no symlinks).
   - All three directories must be **disjoint and non-nested** (you cannot nest `quarantine` inside `inbox`).
3. In **Transfers → Folders & identity → Watched folders**, create the connector:
   - `kind`: `watched_folder`, `s3`, `azure_blob`, `sharepoint`, `sftp`, or `smb`. Remote kinds also need `mft_config`, which is set through the API.
   - **Folder to watch** (`watch_subdir`), **Folder for released files** (`output_subdir`), **Folder for held files** (`quarantine_subdir`)
   - **Gatekeeper profile** (`profile_name`) & **Transfer policy** (`directional_policy_name`)
   - **Marking of the files** (`classification`) & **Marking where they go** (`target_classification`)
   - **Seconds between checks** (`poll_interval_secs`, e.g. `30`, minimum 10) and **Delete files that were taken** (`delete_source_after_ingest`)
4. Click **Run now** (`POST /api/v4/transfer/connectors/{id}/run`) to run it immediately (up to 32 files per run) and verify files land in the folder for released files or the folder for held files.

**How connectors run:**

- **Schedule:** Every enabled connector runs on its poll interval, starting when Gantry starts. Set `enabled: false` for connectors you only want to run by hand.
- **Failures:** The connector shows its latest problem, and the audit log records when it breaks and recovers. Failed connections are retried after 30 seconds, doubling up to 15 minutes.
- **Approvals:** The administrator who last saved a connector cannot approve transfers it submits on a schedule.
- **Unfinished files:** Scheduled runs skip local files changed in the last 5 seconds. SFTP and SMB files must keep the same size and time across the download, and names such as `.part`, `.filepart`, and `.tmp` are ignored. Uploaders should write to a temporary name and rename it when done.
- **Source files:** With `delete_source_after_ingest: true`, a remote file is deleted only after it is safely stored in Gantry, and only if it has not been replaced since. On SFTP and SMB servers, Gantry first renames the file to `<name>.<12 characters>.gantry-claim`, so the account needs permission to rename. A file with such a name was left by an interrupted run; the next run picks it up. With `false`, each version of a file is ingested once by scheduled runs; a manual run ingests everything again. Gantry never deletes from SharePoint, so files there are always ingested once.
- **SFTP and SMB:** These use the `sftp` and `smbclient` commands, which must be installed on the host. The container image does not include them. SFTP needs key authentication and a known host key. File names containing `"`, `\`, `/`, `;`, `*`, `?`, `[`, or `]` are reported and left in place.

### Files that turn out to be malicious later

Gantry remembers for a year what went out through transfers, mail, the web gateway, and shares. When a hash of such a file, or of a file in it, gets on the badlist, it shows up under **Look back** with everybody who got it, and approvers, auditors, and administrators get a mail (`GANTRY_NOTIFY_SMTP_ADDR`). The same page checks whether the files in an advisory went out. See [Look back](reference/console/look-back.md).

### Trying a rule on files that came before

A new YARA signature only looks at new files. **Hunt** runs a rule over the files of submissions and transfers that Gantry still has, and says which match, on what, and whether they went out. Use it before a rule is deployed too: it shows how many harmless files the rule would catch. How far back it can look depends on how long submissions are kept. See [Hunt](reference/console/hunt.md).

### Files from USB drives

Under **Drives**, somebody at a computer with Chrome or Edge can have every file on a USB drive checked, and copy the released ones to another drive with a signed list. Make a transfer policy for it, and prepare a computer that is used for nothing else. [Files from USB drives](DRIVES.md) says what a browser can see and what it cannot.

### Scanning storage in the cloud

Gantry can also scan the files in S3 buckets and Azure containers where they are, find malware and files that are marked too high for the store, and write the verdict on each as a tag. Open **Storage** and click **Add store**. [Scanning files where they are stored](STORAGE_SCANNING.md) has the permissions to set up in the cloud, and policies that let people read only clean files.

### Malware scanning before release

Transfers, external shares, connectors, the email gateway, diode ingest, and ICAP all scan files before release. A file is held or blocked unless every configured engine returned a verdict and all of its contents were inspected. That includes a deployed YARA rule that cannot run, which the reason names. External antivirus workers do not scan files on their way out, so files are held while one is enabled.

| Situation | Transfers, shares, connectors | Email gateway | Diode ingest | ICAP |
| :--- | :--- | :--- | :--- | :--- |
| ClamAV or Defender is configured but down | Held for review | `451`, so the sender retries | `503`; the bundle can be ingested again | Blocked (`ICAP-SCAN-INCOMPLETE`) |
| Archive that is locked, damaged, in an unsupported format, or nested beyond the limits | Held for review | Quarantined, `550` | Not accepted | Blocked |
| Malware or a high threat score | Quarantined or blocked by profile | Quarantined, `550` | Not accepted | Blocked (`ICAP-MALWARE`) |

- **Tested results** for every entry path are in the [assurance matrix](ASSURANCE_MATRIX.md), including what ICAP does not check.
- **Evidence:** Quarantine items list each engine's status under `gatekeeper_summary.malware_evidence`. Audit entries name the engines that completed, and ICAP responses carry `X-Gantry-Scan-Engines`.
- **Engines you have not configured** do not hold files. YARA and the hash lists always run.
- **Remote ClamAV:** Files above `TLP:AMBER` or at `PROTECTED` and higher are never sent to a ClamAV daemon at a public address, so they are held. Run `clamd` on the same host or a private network to scan them.
- **External workers** attached through `/api/v1/service/` do not take part in these scans.
- **Email attachments** are rebuilt wherever they sit in the message, including inside forwarded messages. Message text is scanned but not rebuilt. Everything Gantry does not rebuild is forwarded byte for byte. A message that cannot be decoded is quarantined.
- **Email and ICAP** use local engines only. Nothing is looked up in VirusTotal or MetaDefender Cloud.

### Restart behaviour

Submissions interrupted by a restart resume when Gantry starts. One that is interrupted repeatedly, or whose file can no longer be read, is marked as failed rather than clean.

### 5. Idempotency & Signed Status Webhook Callbacks

For automated pipeline callers invoking `POST /api/v4/transfer/submit`:

- **Idempotency (`Idempotency-Key`):** Send `-H "Idempotency-Key: <uuid>"` (up to 128 ASCII chars, 24h TTL). Retrying the identical request returns the cached result with `X-Idempotency-Replayed: true`; reusing the same key with a different payload returns `409 Conflict`.
- **Signed Webhook Callbacks (`callback_url`):**
  1. Set `GANTRY_CALLBACK_ALLOWED_HOSTS=soar.agency.gov.au,workflow.agency.gov.au` (required — callbacks **fail closed** if unset; only `https://` URLs are accepted; the hosts can be on your own network).
  2. Set `--callback-secret` / `GANTRY_CALLBACK_SECRET=<32+ byte random secret>`.
  3. Gantry signs every callback with two headers:
     - `X-Gantry-Timestamp`: Unix epoch seconds
     - `X-Gantry-Signature-256`: `sha256=<hex>` HMAC-SHA256 over `{timestamp}.{raw_body}`
  4. A callback has the transfer's ID, status, and direction, but not the file name, markings, or reasons. Fetch those with `GET /api/v4/transfer/status/{id}`.

---

## Step 6: Connecting External Scanners, ICAP Gateways, SIEM Sinks & MCP

### 1. Enabling External Scanners, Microsoft Defender for Endpoint (MDE) & Pixel CDR (`/manage/services`)

All 21 built-in services register automatically on startup. External connectors safely no-op until their environment variable is configured. Open **Detection → Services** (`/manage/services`) to toggle services, adjust timeouts/stages, or inspect parameters.

![Built-in and External Analysis Services](assets/screenshots/05-services.png)

| Service | Environment Variable(s) | Egress / `TLP:RED` Safety |
| :--- | :--- | :--- |
| **`ClamAV`** | `GANTRY_CLAMD_ADDR=127.0.0.1:3310` (alias `CLAMD_ADDR`) | TCP `zINSTREAM\0` (64 KiB chunks) — safe for air-gapped networks. Scans files of every classification when clamd is on this host or a private network address. A clamd on a public address never receives restricted files (`TLP:AMBER+STRICT`, `TLP:RED`, `PROTECTED` and above) |
| **`MicrosoftDefender`** | `GANTRY_MDE_LOCAL_CMD=/usr/bin/mdatp` (or `MpCmdRun.exe`), optional `GANTRY_MDE_LOCAL_FAIL_CLOSED=true` | On-prem local MDE AV engine alongside ClamAV + YARA — **air-gap safe** |
| **`MicrosoftDefenderCloud`** | `GANTRY_MDE_TENANT_ID`, `GANTRY_MDE_CLIENT_ID`, `GANTRY_MDE_CLIENT_SECRET`, optional `GANTRY_MDE_API_URL` (default `https://au.api.security.microsoft.com`) | Entra ID OAuth2 (`File.Read.All`) file reputation + fleet prevalence; **strictly blocks `TLP:RED` / `PROTECTED+`** |
| **`MDE Indicators` Sink** | `GANTRY_MDE_INDICATOR_PUSH=true`, `GANTRY_MDE_INDICATOR_ACTION=Block\|BlockAndRemediate\|Warn\|Audit` (or configure in **Status → Results go to → Add sink**) | Entra ID OAuth2 (`Ti.ReadWrite.All`) closed-loop SHA-256 push to `POST /api/indicators`, only for files that analysis found malicious; **strictly blocks `TLP:RED` / `PROTECTED+`** |
| **`MetaDefender`** | `GANTRY_METADEFENDER_API_KEY` (optional `GANTRY_METADEFENDER_URL`) | Hash lookup only; **strictly blocks `TLP:RED` / `PROTECTED+`** outbound queries |
| **`VirusTotal`** | `GANTRY_VT_API_KEY` (optional `GANTRY_VT_URL`) | Hash lookup only; **strictly blocks `TLP:RED` / `PROTECTED+`** outbound queries |
| **`CapeSandbox`** | `GANTRY_CAPE_URL` (optional `GANTRY_CAPE_TOKEN`) | On-prem/private sandbox; **strictly blocks `TLP:RED` / `PROTECTED+`** outbound queries |

On-premises multi-AV services `IcapMultiAv` (`GANTRY_ICAP_AV_ENDPOINTS`) and `MetaDefenderCore` (`GANTRY_METADEFENDER_CORE_URL`) are configured the same way; see the [Detection & Scoring Reference](reference/DETECTION_REFERENCE.md#11-external-engines) for every engine's variables and fail-closed scoring.

**MDE Setup Notes:**
- **Layer 1 (Local `mdatp`):** Install Microsoft Defender for Endpoint for Linux on the host, add Gantry's working directory to MDE real-time exclusions so scans do not race with quarantine, and set `GANTRY_MDE_LOCAL_CMD=/usr/bin/mdatp` (and `GANTRY_MDE_LOCAL_FAIL_CLOSED=true` for strict gateway enforcement). Health & definition versions appear on **System → Status** (`/status`) and `GET /api/v4/system/mde`.
- **Layers 2 & 3 (Cloud API & Indicator Push):** Register an Entra ID Application with WindowsDefenderATP application permissions **`File.Read.All`** (Layer 2 reputation & fleet prevalence) and **`Ti.ReadWrite.All`** (Layer 3 closed-loop SHA-256 indicator push). Keep the default Australian endpoint (`https://au.api.security.microsoft.com`) for AU data residency.

### 2. Enabling the RFC 3507 ICAP Gateway (Proxies & Mail Gateways)

Gantry includes a pure-Rust RFC 3507 ICAP CDR server supporting `OPTIONS`, `RESPMOD`, and `REQMOD` (100 concurrent connections, 60s idle read timeout):

1. Start Gantry with `--icap-bind 0.0.0.0:1344 --icap-policy default` (or `GANTRY_ICAP_BIND=0.0.0.0:1344`).
2. Point your web proxy (Squid, Envoy, F5, BlueCoat) or mail gateway at:
   - `icap://<gantry-host>:1344/respmod?policy=strict` *(web downloads / inbound attachments)*
   - `icap://<gantry-host>:1344/reqmod?policy=default` *(uploads / outbound traffic)*
   - *Note:* the URI path is ignored; only the ICAP method and `?policy=` matter.
   - *Note:* Passing an unknown `?policy=` name fails closed rather than silently falling back.
   - **To stop marked or sensitive files leaving,** add `--icap-upload-policy <transfer-policy>` and `--icap-upload-classification <destination>`. Without them, uploads are only scanned and rebuilt. See [Checking outbound files](ICAP_MFT_INTEROP.md#checking-outbound-files).
3. Gantry emits these ICAP response headers on every `RESPMOD`/`REQMOD` result (not on `OPTIONS` or ICAP error replies):
   - `X-Gantry-CDR-Outcome`: `clean` | `sanitised` | `disallowed`
   - `X-Gantry-CDR-Policy`, `X-Gantry-CDR-Engine`, `X-Gantry-Result-Code`, `X-Gantry-CDR-Sanitised-Count`
   - `X-Infection-Found: Type=0; Resolution=2; Threat=Gantry-Policy-Disallowed;` (when disallowed)
4. Monitor live ICAP counters on **System → Status** (`/status`) or `GET /api/v4/system/icap`.

### 3. Strelka-Style Fast-Path Ingress (`POST /api/v4/ingest/`)

For high-throughput email milters, proxy taps, or automated CI scanners that only want malicious files stored in SQLite:

```bash
curl -fsS -X POST "http://127.0.0.1:8080/api/v4/ingest/?source=postfix-milter&persist=malicious_only&cdr=true" \
  -H "X-User: admin" -H "X-Apikey: $GANTRY_API_KEY" \
  -F "bin=@./attachment.docm"
```

Returns a synchronous flat `StrelkaScanEvent` JSON verdict and an optional sanitized artifact without persisting clean files.

### 4. Configuring SIEM Output Sinks (`/status` or Environment Variables)

Open **System → Status** (`/status`) to add, test (`POST /api/v4/system/sinks/{id}/test`), and delete SIEM sinks live, or declare them statically via environment variables:

![System Status, ICAP Telemetry, SIEM Sinks & Audit Log](assets/screenshots/06-siem-status.png)

| Sink Type | Environment Variables | Notes |
| :--- | :--- | :--- |
| **CEF Syslog** | `GANTRY_SYSLOG_ADDR=udp://siem.internal:514` (also `tcp://`, `tls://` or bare `host:port` for UDP). `tls://` requires `GANTRY_SYSLOG_CA_PEM` (CA certificate PEM **text**, not a path) | RFC 5424 + CEF v0 (Sentinel, QRadar, Splunk) |
| **Microsoft Sentinel** | `GANTRY_SENTINEL_WEBHOOK_URL`, `GANTRY_SENTINEL_TOKEN` | Azure Monitor DCE/DCR JSON ingestion |
| **Elastic ECS 8.11** | `GANTRY_ELASTIC_URL`, `GANTRY_ELASTIC_INDEX` (default `logs-gantry.triage-default`), `GANTRY_ELASTIC_API_KEY`, `GANTRY_ELASTIC_NDJSON_PATH` | `_bulk` API and/or local NDJSON file for Filebeat/Vector |
| **Generic Webhook** | `GANTRY_WEBHOOK_URL`, `GANTRY_WEBHOOK_SECRET` | JSON POST for SOAR, Slack, Teams, or Logic Apps |
| **Filtering & Guardrail** | `GANTRY_SIEM_MIN_SCORE` (default `0`), `GANTRY_SIEM_AUDIT_EVENTS` (`false`, sends the audit log too), `GANTRY_SIEM_ALLOW_RESTRICTED` (`false`) | Cloud metadata IPs (`169.254.169.254`, etc.) are always blocked |

### 5. Connecting SOC & AI Agents to the Built-in 24-Tool MCP Server

Gantry exposes an authenticated JSON-RPC 2.0 Model Context Protocol (MCP) server at **`POST /api/v4/mcp`** with **24 built-in tools**:
- **Triage & Intel (13):** `search_submissions`, `search_alerts`, `get_submission`, `get_submission_summary`, `get_file_info`, `read_file_text`, `hash_lookup`, `submit_content`, `triage_alert`, `list_services`, `search_signatures`, `add_badlist`, `add_safelist`
- **CDR & Sinks (5):** `disarm_file`, `list_sinks`, `list_cdr_policies`, `get_cdr_catalogue`, `protect_file`
- **Gatekeeper, DLP, SBOM & Cross-Domain (6):** `list_gatekeeper_profiles`, `scan_dlp`, `assess_sbom`, `enrich_ioc`, `list_directional_policies`, `list_quarantine`

Create a dedicated API key and verify connectivity. `R` is enough for an agent that looks things up. Add `W` only if it should submit files (`submit_content`) or change alerts (`triage_alert`). `add_badlist`, `add_safelist` and `list_sinks` need an admin key with `E`.

```bash
curl -fsS -X POST "http://127.0.0.1:8080/api/v4/mcp" \
  -H "Authorization: Bearer $MCP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

The answer has the tools that this key may use. MCP clients need the address, the transport "Streamable HTTP", and the `Authorization` header. Many take this form:

```json
{
  "mcpServers": {
    "gantry": {
      "type": "http",
      "url": "https://gantry.example.gov.au/api/v4/mcp",
      "headers": { "Authorization": "Bearer <key>" }
    }
  }
}
```

**An agent reads what is in malicious files.** Names and text in the results can be written to mislead it. Gantry tells agents to treat them as data, but not every agent keeps to that. Give it a key with `R` only, from an account with no higher clearance than it needs.

### 6. Managing Detection Rules, Workflows & Hash Lists

Under the **Detection** section in the left rail:
- **Signatures (`/manage/signatures`)**: Add, edit, and promote YARA rules between `DEPLOYED`, `NOISY`, and `DISABLED` (changes invalidate the `YaraScanner` ruleset cache automatically).
- **Heuristics (`/manage/heuristics`)**: Inspect scoring weights and MITRE ATT&CK mappings across all registered analyzers.
- **Workflows (`/manage/workflows`)**: Create Lucene-based alert automation rules (auto-label, set priority/status, suppress false positives) and apply them to existing alerts with **Run on existing alerts** (`POST /api/v4/workflow/{id}/run`). This is not a dry run: it changes every matching alert, and it runs even when the workflow is paused.
- **Badlist (`/manage/badlist`) & Safelist (`/manage/safelist`)**: Override verdicts by SHA-256/SHA-1/MD5 hash or tag (`SafelistBadlist` executes in the `FILTER` stage).

---

## Step 7: Day-2 Operations, Backups & Troubleshooting

### 1. Health, Metrics, Structured Logs & Audit Trail

- **Liveness:** `GET /healthz` (unauthenticated — wire to container/Kubernetes liveness probe).
- **Readiness:** `GET /readyz` (unauthenticated — verifies SQLite datastore + filestore accessibility; wire to load balancer & readiness probe).
- **Prometheus Metrics:** `GET /metrics` — exposes `gantry_uptime_seconds`, `gantry_storage_bytes`, `gantry_queue_depth`, `gantry_active_submissions`, `gantry_external_queue_depth`, `gantry_live_ws_subscribers`, `gantry_audit_write_failures_total`, `gantry_records_total{collection=...}`, and `gantry_icap_*` counters. Requires admin auth by default; set `GANTRY_METRICS_PUBLIC=true` only if `/metrics` is restricted to an internal scrape network.
- **JSON Logging:** Set `GANTRY_LOG_FORMAT=json` and `GANTRY_LOG_LEVEL=info` (or fine-grained `RUST_LOG=info,gantry_server=debug`) for log shippers. `RUST_LOG` takes precedence when set, and the container image and compose file always set it, so in Docker change `RUST_LOG` rather than `GANTRY_LOG_LEVEL`.
- **Security Audit Log:** Inspect logins, MFA events, user/role changes, policy edits, quarantine decisions, and feed imports on **System → Status** (`/status`) or via `GET /api/v4/system/audit?limit=50&action=auth.login` (administrators, and auditors with the highest clearance).
- **When the audit log cannot be written to,** for example because the disk is full, downloads of released files, shared files, and files with a restricted marking are refused with `503`, and connectors and the email gateway stop delivering. This ends by itself once an entry can be written again; that entry is `audit.restored` and says how many are missing. Set an alert on `gantry_audit_write_failures_total`. The server log has the actor, action, and target of each missing entry.

### 2. Safe Backup & Restore

> **Full Runbook:** See the dedicated [Backup, Restore & Disaster Recovery Guide](BACKUP_AND_DR.md) for key escrow rules (`gantry.master.key`, `agency_signing_key.pem`), Docker backup commands, RPO/RTO targets, and post-restore verification.

Gantry uses SQLite in **WAL mode** (`gantry.db`, `gantry.db-wal`, `gantry.db-shm`). **Never** copy a live `gantry.db` with plain `cp` or `tar` — you can capture a torn/corrupt snapshot. Always sync `filestore/` **before** taking the atomic SQLite snapshot so every referenced blob is present.

**Back up while Gantry runs:**

```bash
gantry --data-dir /data --backup /backups            # makes /backups/gantry-<time>
gantry --verify-backup /backups/gantry-<time>        # exits 0 if it can be restored
```

The keys are not in the backup. Keep `gantry.master.key` and `agency_signing_key.pem` somewhere else, and copy the backup to another machine.

**Restore** into an empty data directory, with Gantry stopped:

```bash
gantry --data-dir /data --restore /backups/gantry-<time>
# Put the keys back, then:
gantry --data-dir /data --verify-audit-log
```

Schedules, Docker Compose, and the complete steps are in the [guide](BACKUP_AND_DR.md).

### 3. Removing a File That Should Not Be Here (Data Spill)

If somebody uploads a file to a Gantry that is not approved for its classification. [Look back](reference/console/look-back.md) keeps the names and hashes of files that went out, but no contents:

1. Work out the SHA-256 of the file (`shasum -a 256 <file>`). Do not submit the file again to find it.
2. Open **Search**, choose submissions, and search for the SHA-256. This also finds archives, emails, and documents that the file was unpacked from.
3. Delete each submission as an administrator. That removes its results, extracted text, alerts, and files. The message says how many files were kept because something else uses them.
4. Under **Transfers**, reject open transfers of the file and revoke external shares.
5. Check that nothing is left: `GET /api/v4/file/info/<sha256>` must answer 404. The content of a file that was uploaded in the last 15 minutes is removed from the disk by the first clean-up after that.
6. Remove it from places that Gantry cannot reach: [backups](BACKUP_AND_DR.md) made since the upload, computers of people who downloaded it, and, if file names are sensitive, your SIEM. The audit log keeps the name and SHA-256 of the file on purpose, so that you can show what happened.

Report the spill through your agency's incident process before you start. It may ask you to keep evidence first.

### 4. Troubleshooting Runbook

| Symptom | Root Cause | Resolution |
| :--- | :--- | :--- |
| **`403 Cross-origin state-changing request rejected by CSRF protection`** | Reverse proxy rewrites `Host` so it no longer matches the browser's `Origin` header on cookie-authenticated `POST`/`PUT`/`DELETE` requests. | Configure your proxy to forward the original `Host` header (e.g. `proxy_set_header Host $http_host;`), **or** explicitly whitelist the UI origin in `GANTRY_CORS_ORIGINS=https://gantry.example.org`. |
| **Login succeeds (`200`), then immediately redirects back to Login screen** | `GANTRY_COOKIE_SECURE=true` is set while accessing Gantry over plain `http://`, so the browser refuses to store/send the `Secure` `gantry_session` cookie. | Access Gantry via `https://` with your reverse proxy setting `X-Forwarded-Proto: https`, or set `GANTRY_COOKIE_SECURE=false` for local HTTP testing only. |
| **ICAP `Connection refused`, `503 Service Unavailable`, or unexpected blocks** | `--icap-bind` not enabled, >100 concurrent ICAP connections, or proxy passed an unknown `?policy=<name>` (which fails closed). | Verify `GANTRY_ICAP_BIND=0.0.0.0:1344` and firewall/port mapping; check `GET /api/v4/system/icap`; verify the `?policy=` name exists under `/manage/policies`. |
| **`403 Separation of duties violation: reviewer cannot approve or review their own transfer`** | The logged-in reviewer matches the transfer's `submitter` or `sponsor` (blocked even for admins), or the user lacks the `approver` role. | Have a **different** operator with the `approver` or `admin` role review the item in **Transfers → Quarantine**. |
| **CDR rejects large/complex documents with Item ID `9006` under `--cdr-sandbox`** | The isolated `gantry --cdr-worker` hit the Linux 512 MiB `RLIMIT_AS` memory cap or `timeout_secs + 5s` CPU cap and failed closed. | Raise `sys.timeout_secs` / `sys.max_input_bytes` / `sys.max_stream_bytes` in the CDR policy (`/manage/policies`), or inspect worker logs with `RUST_LOG=gantry_server::cdr_sandbox=debug`. |
| **`500` errors or missing files after somebody submits malware** | Antivirus software on the host quarantines or blocks the samples that Gantry stores in its data folder. | Exclude the data folder (`--data-dir`) from real-time and scheduled scans on the host, or set `GANTRY_ENCRYPT_AT_REST=true`, so that files stored from then on are not recognised. |
| **`429 API rate limit exceeded`** | A single client IP exceeded `GANTRY_API_RATE_LIMIT_RPM` (default `600` req/min). Behind a reverse proxy, every client shares one budget unless `GANTRY_TRUSTED_PROXIES` names the proxy. | Check `X-RateLimit-Remaining` and `Retry-After` headers; raise `--api-rate-limit-rpm` (or set `0` to disable and rate limit at the proxy) for high-volume ingest gateways. |
| **Transfer webhook callbacks fail with `GANTRY_CALLBACK_ALLOWED_HOSTS` error** | Outbound callbacks fail closed unless the target host is listed and uses `https://`. If its certificate is from your own authority, set `GANTRY_EXTRA_CA_FILE` too. | Set `GANTRY_CALLBACK_ALLOWED_HOSTS=host1.example.org,host2.example.org` and `GANTRY_CALLBACK_SECRET=<secret>` in Gantry's environment. |
| **Locked-out `admin` account (lost password or lost MFA device)** | `GANTRY_ADMIN_PASSWORD` only seeds a brand-new database; it does not overwrite an existing `admin` row. | 1. Make a backup (`--backup`) and stop Gantry.<br>2. Start Gantry briefly bound **only to `127.0.0.1:8080`** with `GANTRY_NO_AUTH=true` (never on `0.0.0.0`!).<br>3. Rotate the `admin` password via `POST /api/v4/user/admin` (and reset MFA via `DELETE /api/v4/user/admin/mfa` if locked out of TOTP).<br>4. Immediately restart Gantry with `GANTRY_NO_AUTH=false` and verify normal login. |

---

## Quick Reference: CLI Flags & Environment Variables

| CLI Flag | Environment Variable | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `--bind` | `GANTRY_BIND` | `127.0.0.1:8080` | HTTP / WebSocket bind address (`0.0.0.0:8080` in Docker) |
| `--data-dir` | `GANTRY_DATA_DIR` | `./data` | Storage directory for `gantry.db`, `filestore/`, and `transfers/` |
| `--admin-password` | `GANTRY_ADMIN_PASSWORD` | *(unset)* | Seeds the `admin` user on an empty datastore only. Unset on loopback: random password in `<data_dir>/bootstrap-admin-password.txt`. Unset or `gantry-admin` on a non-loopback bind: start-up refused |
| `--smtp-allowed-domains` | `GANTRY_SMTP_ALLOWED_DOMAINS` | *(any)* | Comma-separated recipient domains the SMTP gateway accepts. Set it unless only trusted hosts can reach the listener |
| `--smtp-classification` | `GANTRY_SMTP_CLASSIFICATION` | *(lowest level)* | Highest classification of mail that the mail system behind the gateway may get. Mail that is marked higher is held |
| `--smtp-upstream-tls` | `GANTRY_SMTP_UPSTREAM_TLS` | `false` | Pass mail on only encrypted, to a server with a trusted certificate. For incoming mail, see `--smtp-tls-cert` in the [configuration reference](reference/CONFIGURATION.md#10-built-in-smtp-email-gateway) |
| `--no-auth` | `GANTRY_NO_AUTH` | `false` | Local single-user lab mode (**never enable in production**) |
| `--classification-preset` | `GANTRY_CLASSIFICATION_PRESET` | `tlp` | Classification scheme: `tlp` (TLP 2.0) or `au_pspf_ism` (`au-pspf-ism`) |
| `--cdr-sandbox` | `GANTRY_CDR_SANDBOX` | `true` | Isolate Deep CDR (`--cdr-worker`) and all 8 untrusted triage parsers (`--parser-worker`) with Linux `seccomp-bpf` + `setrlimit` + cleared env |
| `--cookie-secure` | `GANTRY_COOKIE_SECURE` | `false` | Force `Secure` flag on `gantry_session` cookie (auto-on under `X-Forwarded-Proto: https`) |
| `--cors-origins` | `GANTRY_CORS_ORIGINS` | *(same-origin)* | Comma-separated allowed CORS / CSRF origins |
| `--service-api-key` | `GANTRY_SERVICE_API_KEY` | *(admin only)* | Shared secret for external workers calling `/api/v1/service/*` |
| `--icap-bind` | `GANTRY_ICAP_BIND` | *(disabled)* | Optional RFC 3507 ICAP TCP bind address (e.g. `0.0.0.0:1344`) |
| `--icap-policy` | `GANTRY_ICAP_POLICY` | `default` | Default CDR policy for ICAP requests without `?policy=` |
| `--icap-upload-policy` | `GANTRY_ICAP_UPLOAD_POLICY` | *(not checked)* | Transfer policy whose markings, caveats, dirty words, and DLP rules apply to files leaving through ICAP |
| `--icap-upload-classification` | `GANTRY_ICAP_UPLOAD_CLASSIFICATION` | *(lowest level)* | Classification of where ICAP uploads go; files marked higher are blocked |
| `--alert-threshold` | `GANTRY_ALERT_THRESHOLD` | `500` | Minimum submission score that auto-generates an alert |
| `--api-rate-limit-rpm` | `GANTRY_API_RATE_LIMIT_RPM` | `600` | API requests per minute per client address (`0` disables). Behind a proxy, also set `--trusted-proxies` |
| `--callback-secret` | `GANTRY_CALLBACK_SECRET` | *(unsigned)* | HMAC-SHA256 signing secret for transfer status webhooks |
| *(env only)* | `GANTRY_CALLBACK_ALLOWED_HOSTS` | *(none — fails closed)* | Comma-separated HTTPS host allowlist for transfer status callbacks |
| `--metrics-public` | `GANTRY_METRICS_PUBLIC` | `false` | Expose Prometheus `/metrics` without admin authentication |
| `--log-level` | `GANTRY_LOG_LEVEL` | `info` | Base log level, used only when `RUST_LOG` is unset or invalid (so ignored in the container, which sets `RUST_LOG`) |
| `--log-format` | `GANTRY_LOG_FORMAT` | `pretty` | Log format: `pretty` or `json` |
| `--static-dir` | `GANTRY_STATIC_DIR` | *(embedded)* | Override embedded React SPA with a local directory |
| *(env only)* | `GANTRY_OSV_BUNDLE_PATH` / `GANTRY_OSV_ONLINE` | *(unset / `false`)* | Offline OSV JSON advisory bundle path / opt-in online OSV.dev lookup |
| *(env only)* | `GANTRY_SIEM_ALLOW_RESTRICTED` | `false` | Permit SIEM export of `TLP:AMBER+STRICT`/`TLP:RED` or AU PSPF `PROTECTED`+ events |
| `--trusted-proxies` | `GANTRY_TRUSTED_PROXIES` | *(none)* | Addresses of the load balancers or reverse proxies in front of Gantry. Set this if there are any, or everybody shares one sign-in limit |
| `--session-idle-minutes` | `GANTRY_SESSION_IDLE_MINUTES` | `15` | Minutes without activity before a person is signed out (`0` disables) |
| `--max-file-mib` | `GANTRY_MAX_FILE_MIB` | `100` | Largest file that is taken, in MiB (up to 2048). A server needs about twelve times this in memory for each video |
| `--look-back-days` | `GANTRY_LOOK_BACK_DAYS` | `365` | Days to remember which files went out, to tell people if one turns out to be malicious (`0` remembers nothing) |
| `--ocr-models` | `GANTRY_OCR_MODELS` | *(off; on in the container)* | Folder with the text recognition models, which turns on reading of pictures and scanned pages |
| `--ocr-seconds` | `GANTRY_OCR_SECONDS` | `30` | Seconds allowed for reading the pictures in one file; a file that needs longer is held |
| `--require-mfa` | `GANTRY_REQUIRE_MFA` | `false` | Require a second factor for reviewing transfers and for changes by administrators |

This table is a selection. For every flag and environment variable, see the [Configuration Reference](reference/CONFIGURATION.md).
