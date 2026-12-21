import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  {
    slug: 'admin-deployment',
    group: 'Administration & integrations',
    title: 'Admin & deployment runbook',
    summary:
      'Production security checklist, first boot, Docker and single-binary deployment, users and roles, CDR policies, monitoring, backups and recovery.',
    primaryAction: { label: 'Open System status', to: '/status' },
    sections: [
      {
        id: 'prod-checklist',
        heading: 'Production security checklist',
        bullets: [
          'Set a strong `GANTRY_ADMIN_PASSWORD` before first boot. On a non-loopback bind Gantry refuses to start without one, and it rejects `gantry-admin`. Never enable `GANTRY_NO_AUTH=true` outside a local lab.',
          'Leave the parser sandbox on (`GANTRY_CDR_SANDBOX=true`, the default). It cannot be switched off from the command line; only `GANTRY_CDR_SANDBOX=false` does that.',
          'Terminate HTTPS at a reverse proxy (which must send `X-Forwarded-Proto: https` and keep the original `Host`) or use native TLS (`GANTRY_TLS_CERT`, `GANTRY_TLS_KEY`). Set `GANTRY_COOKIE_SECURE=true` to always mark the session cookie `Secure` and send HSTS.',
          'Choose the classification scheme before first boot with the environment variable `GANTRY_CLASSIFICATION_PRESET` (`tlp` or `au_pspf_ism`). It cannot be changed once classified data exists.',
          'Consider `GANTRY_REQUIRE_MFA=true`, `GANTRY_ISM_PASSWORD_POLICY=true` and `GANTRY_ENCRYPT_AT_REST=true`, and keep the master key and signing key outside the data volume.',
          'Set `GANTRY_LOG_FORMAT=json` and configure at least one SIEM sink on System → Status.',
        ],
        callout: {
          tone: 'info',
          title: 'Every option with its default',
          body: 'The Configuration reference lists every flag and environment variable, grouped by subsystem, with defaults and constraints.',
        },
      },
      {
        id: 'first-boot',
        heading: 'First boot and the admin account',
        paragraphs: [
          'On every start Gantry checks whether a user named `admin` exists. If not, it creates one:',
        ],
        table: {
          headers: ['`GANTRY_ADMIN_PASSWORD`', 'Bind address', 'Result'],
          rows: [
            { cells: ['Set (not `gantry-admin`)', 'Any', '`admin` is created with that password.'] },
            { cells: ['`gantry-admin`', 'Loopback', '`admin` is created with `gantry-admin` and a warning is logged. Change it immediately.'] },
            { cells: ['`gantry-admin`', 'Non-loopback', 'Start-up refused (factory default password).'] },
            {
              cells: [
                'Unset or empty',
                'Loopback',
                'A random 32-character password is written to `<data-dir>/bootstrap-admin-password.txt` (mode `0600`) and the path is logged.',
              ],
            },
            {
              cells: [
                'Unset or empty',
                'Non-loopback',
                'Start-up refused, unless `--no-auth` is on, in which case the random password file is generated as above.',
              ],
            },
          ],
        },
        callout: {
          tone: 'tip',
          title: 'After first sign-in',
          body: 'Change the bootstrap password on Account, then delete `bootstrap-admin-password.txt`. Gantry never deletes it for you. If `admin` already exists, `GANTRY_ADMIN_PASSWORD` is ignored.',
        },
      },
      {
        id: 'deploy-docker',
        heading: 'Deploy with Docker Compose',
        paragraphs: [
          'The shipped `docker-compose.yml` publishes the port on `127.0.0.1:8080` by default (`GANTRY_BIND_HOST`, `GANTRY_PORT`) and binds Gantry to `0.0.0.0:8080` inside the container, so the non-loopback first-boot rules apply. Put the settings in a `.env` file (mode `0600`) and an override file.',
        ],
        code: {
          label: 'Minimal production .env and override (from the Configuration reference)',
          language: 'bash',
          content: `# .env
GANTRY_BIND_HOST=127.0.0.1
GANTRY_PORT=8080
GANTRY_ADMIN_PASSWORD=replace-with-a-long-random-passphrase
GANTRY_NO_AUTH=false
GANTRY_CDR_SANDBOX=true
GANTRY_LOG_FORMAT=json

# docker-compose.override.yml
services:
  gantry:
    environment:
      GANTRY_CLASSIFICATION_PRESET: "tlp"   # or au_pspf_ism
      GANTRY_COOKIE_SECURE: "true"
    healthcheck:
      test: ["CMD", "/usr/local/bin/gantry", "--healthcheck"]
      interval: 30s
      timeout: 5s
      start_period: 10s
      retries: 3

# then
docker compose up -d --build
docker exec gantry /usr/local/bin/gantry --healthcheck`,
        },
        callout: {
          tone: 'warn',
          title: 'Known problems with the shipped docker-compose.yml',
          body: 'With no `.env`, a fresh volume does not start: the compose file defaults `GANTRY_ADMIN_PASSWORD` to `gantry-admin` while binding `0.0.0.0`, which Gantry refuses. Its health check calls `curl`, which the runtime image does not contain, so it always fails; override it with `gantry --healthcheck` as above. `RUST_LOG` is always set, so `GANTRY_LOG_LEVEL` has no effect in the container.',
        },
      },
      {
        id: 'users-rbac',
        heading: 'Manage users, roles and CDR policies',
        steps: [
          {
            title: 'Create operator accounts (System → Users)',
            body: 'Set each user’s username, display name, email, password and maximum classification clearance, and tick `Grant Administrator privileges` only for administrators. The page assigns only `admin`/`user`; the `approver` and `auditor` roles used by cross-domain transfers must be added through the API (`POST /api/v4/user/{username}` with `roles`). Keep submitters and approvers separate.',
            actionLabel: 'Open Users',
            actionTo: '/admin/users',
          },
          {
            title: 'Check the username is new before clicking Create user',
            body: 'Creating a user with an existing username silently overwrites that account (name, email, password, clearance and roles) and revokes its sessions and API keys. The page still shows `Created user {username}`.',
          },
          {
            title: 'Tune CDR policies (Sanitize & transfer → Policies)',
            body: 'Administrators set `Allow`, `Sanitise` or `Disallow` per threat class for PDF, Office, HTML/SVG, images and archives, set resource limits (maximum file size, timeout, archive depth), and browse the CDR Item ID Catalogue.',
            actionLabel: 'Open Policies',
            actionTo: '/manage/policies',
          },
          {
            title: 'Monitor health and the audit log (System → Status)',
            body: '`/healthz` is liveness. `/readyz` returns 200 when the database answers and the filestore exists, otherwise 503 (it is rate limited). `/metrics` is Prometheus exposition and needs authentication unless `GANTRY_METRICS_PUBLIC=true`. Status also shows ICAP counters, MDE status, SIEM sinks and, for administrators, the hash-chained security audit log.',
            actionLabel: 'Open System status',
            actionTo: '/status',
          },
        ],
      },
      {
        id: 'backups',
        heading: 'Backups and recovery',
        paragraphs: [
          'All persistent state lives under `--data-dir` (`./data` by default, `/data` in the container): `gantry.db` (SQLite in WAL mode) and `filestore/`. Back them up together using an online SQLite backup so you never copy a half-written WAL file. Store `gantry.master.key` and `agency_signing_key.pem` separately from the data backups. The full procedure is in `docs/BACKUP_AND_DR.md` in the repository.',
        ],
        code: {
          label: 'Online backup of the database and filestore',
          language: 'bash',
          content: `sqlite3 /data/gantry.db "PRAGMA busy_timeout=15000; .backup '/backups/gantry-$(date +%F).db'"
sqlite3 /backups/gantry-$(date +%F).db "PRAGMA quick_check;"   # expect: ok
rsync -a /data/filestore/ /backups/filestore/

# Verify the audit log hash chain (read-only)
gantry --data-dir /data --verify-audit-log`,
        },
        callout: {
          tone: 'warn',
          title: 'Encryption keys cannot be recovered',
          body: 'With encryption at rest on, losing `gantry.master.key` makes encrypted secrets and filestore blobs unreadable. Back the key up separately and securely.',
        },
      },
    ],
  },
  {
    slug: 'mde-and-integrations',
    group: 'Administration & integrations',
    title: 'Microsoft Defender (MDE), ICAP, API & MCP',
    summary:
      'Connect Gantry to Microsoft Defender for Endpoint (three layers), RFC 3507 ICAP proxies, SIEM sinks, the Strelka-style fast-path ingest API, and MCP agents.',
    primaryAction: { label: 'Open Services', to: '/manage/services' },
    sections: [
      {
        id: 'mde-3-layers',
        heading: 'Microsoft Defender for Endpoint: three layers',
        paragraphs: [
          'Gantry can use your organisation’s existing Microsoft Defender for Endpoint licence. MDE is a separately licensed Microsoft product; Gantry only connects to it. Administrators can see the status of all three layers on System → Status or with `GET /api/v4/system/mde` (non-administrators always see MDE as not configured).',
        ],
        table: {
          headers: ['Layer', 'Component', 'How to enable', 'Classification safety'],
          rows: [
            {
              cells: [
                '1 · Local AV engine',
                '`MicrosoftDefender` (CORE stage)',
                'Set `GANTRY_MDE_LOCAL_CMD=/usr/bin/mdatp` (or the path to `MpCmdRun.exe`). Optional: `GANTRY_MDE_LOCAL_FAIL_CLOSED=true`, `GANTRY_MDE_LOCAL_TIMEOUT_SECS` (default `30`, clamped 5 to 300).',
                'Runs locally; nothing leaves the host.',
              ],
            },
            {
              cells: [
                '2 · Cloud reputation',
                '`MicrosoftDefenderCloud` (SECONDARY stage)',
                'Set `GANTRY_MDE_TENANT_ID`, `GANTRY_MDE_CLIENT_ID` and `GANTRY_MDE_CLIENT_SECRET`. `GANTRY_MDE_API_URL` defaults to `https://au.api.security.microsoft.com`.',
                'Hash lookups only; skipped for restricted classifications.',
              ],
            },
            {
              cells: [
                '3 · Closed-loop indicators',
                'MDE indicator sink',
                'Add in Status → Add sink → `MDE Indicators`, or set `GANTRY_MDE_INDICATOR_PUSH=true` with the tenant variables. `GANTRY_MDE_INDICATOR_ACTION` defaults to `Block`; minimum score defaults to `500`; indicators expire after `90` days.',
                'Pushes SHA-256 indicators to `POST /api/indicators`; restricted events are not exported unless `GANTRY_SIEM_ALLOW_RESTRICTED` is set.',
              ],
              actionLabel: 'Status',
              actionTo: '/status',
            },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Local mdatp exclusion tip',
          body: 'When running layer 1, add Gantry’s working and temporary directories to MDE real-time exclusions so Defender does not quarantine a sample mid-scan before Gantry finishes analysis.',
        },
      },
      {
        id: 'icap-gateway',
        heading: 'RFC 3507 ICAP gateway (proxies and mail relays)',
        paragraphs: [
          'The ICAP server is off unless `--icap-bind` / `GANTRY_ICAP_BIND` is set; there is no default port. `--icap-policy` / `GANTRY_ICAP_POLICY` (default `default`) sets the CDR policy for requests without `?policy=`, and must name an existing policy or start-up stops. The service path is ignored: the method (REQMOD or RESPMOD) and the `policy` query parameter decide what happens.',
        ],
        code: {
          label: 'Example ICAP configuration and URIs',
          language: 'text',
          content: `GANTRY_ICAP_BIND=0.0.0.0:1344
GANTRY_ICAP_POLICY=default

icap://<gantry-host>:1344/respmod?policy=strict
icap://<gantry-host>:1344/reqmod?policy=default`,
        },
      },
      {
        id: 'fast-path-ingress',
        heading: 'Fast-path ingest and SIEM sinks',
        paragraphs: [
          'For mail filters or network taps, `POST /api/v4/ingest` scans one file within a timeout (default 30 seconds, clamped 1 to 300) and returns a flat Strelka-style JSON event. `persist` defaults to `malicious_only` (also `always` or `never`); `cdr=true` runs CDR as well; `profile` applies a Gatekeeper profile.',
          'Administrators configure CEF Syslog, Sentinel webhook, Elastic ECS, generic webhook and MDE indicator sinks under System → Status → Add sink, or with environment variables (Splunk HEC is environment or API only).',
        ],
        code: {
          label: 'Synchronous fast-path scan with inline CDR',
          language: 'bash',
          content: `curl -sS -X POST "https://<gantry-host>/api/v4/ingest?source=mail-gw&persist=malicious_only&cdr=true" \\
  -H "Authorization: Bearer $GANTRY_API_KEY" \\
  -F "bin=@./attachment.pdf"`,
        },
      },
      {
        id: 'mcp-server',
        heading: 'Built-in 23-tool MCP server',
        paragraphs: [
          'Connect MCP-compatible agents to `POST /api/v4/mcp` with a session or an `Authorization: Bearer` API key. Each tool checks the caller’s API key permissions and classification clearance. See the API overview for the tool list.',
        ],
        code: {
          label: 'List available MCP tools',
          language: 'bash',
          content: `curl -sS -X POST "https://<gantry-host>/api/v4/mcp" \\
  -H "Content-Type: application/json" \\
  -H "Authorization: Bearer $GANTRY_API_KEY" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'`,
        },
        table: {
          headers: ['Reference', 'Covers'],
          rows: [
            { cells: ['API overview', 'Authentication, conventions, endpoint groups, MCP tools, WebSockets, ICAP and SMTP.'], actionLabel: 'Open', actionTo: '/docs/api' },
            {
              cells: ['Configuration: integrations & sinks', 'Every ICAP, SMTP, AV engine, cloud intelligence and SIEM sink option.'],
              actionLabel: 'Open',
              actionTo: '/docs/configuration-integrations',
            },
          ],
        },
      },
    ],
  },
];
