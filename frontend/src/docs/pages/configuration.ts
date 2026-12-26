import type { DocPage, DocTable } from '../types';

const CONFIG_MD = 'https://github.com/yumaitau/gantry/blob/main/docs/reference/CONFIGURATION.md';

/** Build a table from plain string rows. */
function t(headers: string[], rows: string[][]): DocTable {
  return { headers, rows: rows.map((cells) => ({ cells })) };
}

const FLAG_HEADERS = ['Flag', 'Environment variable', 'Type / accepted values', 'Default', 'What it does'];
const ENV_HEADERS = ['Environment variable', 'Type / accepted values', 'Default', 'What it does'];

export const PAGES: DocPage[] = [
  {
    slug: 'configuration',
    group: 'Reference',
    title: 'Configuration reference',
    summary:
      'Every server flag and environment variable for the core server: binding, first boot and the `admin` account, HTTPS and mutual TLS, authentication, encryption at rest, the parser sandbox, one-shot modes, data-directory files, the container image, and example production and air-gapped configurations. Integrations (ICAP, SMTP, antivirus, cloud intelligence, SIEM sinks) are on the next page.',
    primaryAction: { label: 'Open System status', to: '/status' },
    sections: [
      {
        id: 'how-config-is-read',
        heading: 'How configuration is read',
        paragraphs: [
          'Gantry has five configuration layers. Server flags and environment variables are read when the process starts, so changing them needs a restart. Settings stored in the database are changed from the console or the API and apply straight away.',
        ],
        table: t(
          ['Layer', 'Where', 'When read', 'How to change'],
          [
            ['Server flags', '`crates/gantry-server/src/config.rs` (clap `ServerConfig`)', 'Once, at process start', 'Command-line flag or the matching `GANTRY_*` environment variable; restart required'],
            ['Integration environment variables', '`std::env::var` calls across `crates/`', 'Varies: some at start-up, most each time the integration runs', 'Set in the process environment; restart the process to change them'],
            ['Files in the data directory', '`--data-dir`', 'At start-up', 'Replace the file and restart'],
            ['Database settings', '`gantry.db`', 'Live', 'Console or REST API; no restart'],
            ['Container settings', '`Dockerfile`, `docker-compose.yml`', 'Container start', 'Compose file, `.env`, or override file'],
          ],
        ),
      },
      {
        id: 'precedence-and-values',
        heading: 'Precedence, booleans and empty values',
        bullets: [
          'Precedence for every server flag: the command-line flag if given, then the environment variable if set and not empty, then the default in `config.rs`.',
          'Write switches such as `--require-mfa` as `--require-mfa` or `--require-mfa=true` to turn them on, and as `--cdr-sandbox=false` to turn them off. The `=` is needed. Environment variables take `true` or `false`; `1`, `yes`, `on`, `0`, `no`, and `off` work too, in any case. Anything else stops Gantry at start-up, so that a typing mistake does not leave a protection off.',
          'An empty `GANTRY_*` variable counts as not set, because Compose files and orchestrators pass on unset variables that way.',
          'Integration variables (not server flags) are almost all trimmed, and an empty value counts as unset. Their switches, such as `GANTRY_CLAMAV_FAIL_CLOSED`, take the same values, and Gantry does not start if one of them says anything else.',
        ],
      },
      {
        id: 'core-server',
        heading: 'Core server options',
        table: t(FLAG_HEADERS, [
          ['`--bind`', '`GANTRY_BIND`', 'Socket address `host:port`', '`127.0.0.1:8080`', 'HTTP/WebSocket listen address (HTTPS when native TLS is configured).'],
          ['`--data-dir`', '`GANTRY_DATA_DIR`', 'Directory path', '`./data`', 'Root for `gantry.db`, `filestore/`, keys and transfer folders. Created if missing, mode `0700` on Unix.'],
          ['`--admin-password`', '`GANTRY_ADMIN_PASSWORD`', 'String', 'Unset', 'Password for the `admin` account when it is created (see First boot below).'],
          ['`--no-auth`', '`GANTRY_NO_AUTH`', 'Flag / `true`, `false`', '`false`', 'Disables authentication. Every request is treated as `admin`, including `/metrics` and `/api/v1/service/*`.'],
          ['`--static-dir`', '`GANTRY_STATIC_DIR`', 'Directory path', 'Unset (embedded bundle)', 'Serve the React console from disk instead of the copy embedded in the binary.'],
          ['`--alert-threshold`', '`GANTRY_ALERT_THRESHOLD`', 'Signed 32-bit integer', '`500`', 'Minimum submission `max_score` that automatically creates an alert. Submissions can also request an alert with `params.generate_alert = true`.'],
          ['`--log-level`', '`GANTRY_LOG_LEVEL`', '`tracing` filter directive', '`info`', 'Log filter used only when `RUST_LOG` is unset or invalid.'],
          ['`--log-format`', '`GANTRY_LOG_FORMAT`', '`pretty` or `json`', '`pretty`', 'Log output format. `json` writes JSON lines. Any other value stops start-up.'],
          ['`--extra-ca-file`', '`GANTRY_EXTRA_CA_FILE`', 'Path to PEM', 'Unset (public authorities only)', 'PEM file with certificate authorities to trust as well as the public ones, wherever Gantry connects to with TLS. Set this if servers in your organisation have certificates from your own authority.'],
          ['`--outbound-proxy`', '`GANTRY_OUTBOUND_PROXY`', '`http://[user:password@]host:port`', 'Unset (direct)', 'Web proxy for connections to the outside.'],
          ['`--outbound-proxy-except`', '`GANTRY_OUTBOUND_PROXY_EXCEPT`', 'Hosts, domains, and networks, comma-separated', 'Unset', 'What to connect to without the proxy, for example `.agency.gov.au,203.0.113.0/24`.'],
          ['`--classification-preset`', '`GANTRY_CLASSIFICATION_PRESET`', '`tlp`, `tlp2`, `default`, `au_pspf_ism`, `au-pspf-ism`, `pspf`, `ism`, `au` (case-insensitive)', '`tlp`', 'Classification marking scheme: FIRST TLP 2.0 (`tlp`, `tlp2`, `default`) or Australian Government PSPF/ISM (the others).'],
        ]),
      },
      {
        id: 'core-server-notes',
        heading: 'Core server option details',
        bullets: [
          '`--bind`: Gantry treats the address as loopback if it parses as a loopback IP, or starts with `localhost:`, `127.` or `[::1]:`. `0.0.0.0` and `[::]` are not loopback. Non-loopback binds change the first-boot rules and trigger a start-up warning with `--no-auth`. The container image sets `GANTRY_BIND=0.0.0.0:8080`. On a single host behind a reverse proxy, keep the loopback default so traffic cannot bypass the proxy.',
          '`--no-auth` on a non-loopback address logs `SECURITY WARNING: --no-auth is enabled on a non-loopback address; all network callers have full administrator privileges!` and still starts. With `--require-mfa`, the MFA check on transfer reviews is skipped. Never use it on a network-reachable address.',
          '`--outbound-proxy`: set it if servers in your network cannot reach the internet directly. List your own servers in `--outbound-proxy-except` if you connect to them by name: a name counts as outside unless it is listed. Private and loopback addresses given as numbers are always connected to directly. What is reached through the proxy counts as outside, so files with restricted markings are not sent there. SFTP, SMB, mail, syslog, ClamAV, and ICAP do not use it.',
          '`--static-dir`: paths containing `..` or absolute components are rejected. Unknown paths not starting with `assets/` fall back to `index.html`; missing `assets/...` files return 404. If `index.html` is missing, requests return `Gantry frontend index.html not found in --static-dir`.',
          '`--log-level` and `RUST_LOG`: if `RUST_LOG` is set and valid, `GANTRY_LOG_LEVEL` is ignored. An invalid `GANTRY_LOG_LEVEL` stops start-up. The container image and `docker-compose.yml` set `RUST_LOG`, so `GANTRY_LOG_LEVEL` has no effect there unless you change that.',
          '`--classification-preset`: an unknown value stops start-up with `unknown GANTRY_CLASSIFICATION_PRESET \'<value>\'; expected one of: tlp, au_pspf_ism`. The scheme is stored on first start. If a later start names the other one and classified rows exist, Gantry refuses to start (`classification preset mismatch: ...`). All spellings of a scheme count as the same.',
        ],
      },
      {
        id: 'first-boot',
        heading: 'First boot and the admin account',
        paragraphs: [
          'On every start, after opening the database, Gantry checks whether a user named `admin` exists. If it does, nothing happens and `GANTRY_ADMIN_PASSWORD` is ignored; changing it later does not change the existing password. If it does not exist, Gantry creates it according to this table. There is no `gantry-admin` default in current code.',
        ],
        table: t(
          ['`GANTRY_ADMIN_PASSWORD`', 'Bind address', '`--no-auth`', 'Result'],
          [
            ['Set, not `gantry-admin`', 'Any', 'Any', '`admin` created with that password. Log: `seeded administrator account from GANTRY_ADMIN_PASSWORD`.'],
            ['`gantry-admin`', 'Loopback', 'Any', '`admin` created with `gantry-admin`. Warning logged: change it immediately.'],
            ['`gantry-admin`', 'Non-loopback', 'Any', 'Start-up refused: `Refusing to initialize administrator account with factory default password on non-loopback bind address \'<bind>\'; set a strong GANTRY_ADMIN_PASSWORD`.'],
            ['Unset or empty', 'Loopback', 'Any', 'Random password generated (24 bytes from the OS RNG, URL-safe base64, 32 characters) and written to `<data-dir>/bootstrap-admin-password.txt` with mode `0600`. Warning logged with the file path.'],
            ['Unset or empty', 'Non-loopback', '`false`', 'Start-up refused: `GANTRY_ADMIN_PASSWORD must be set when initializing a new datastore on non-loopback bind address \'<bind>\'`.'],
            ['Unset or empty', 'Non-loopback', '`true`', 'Random password generated and written to the file, as above.'],
          ],
        ),
      },
      {
        id: 'first-boot-notes',
        heading: 'What else happens on first boot',
        bullets: [
          'The `admin` account gets the `administration` role and a full set of view/manage roles, `is_admin = true`, group `ADMINS`, email `admin@gantry.local`, and clearance at the highest marking of the active classification preset.',
          'The check is "no `admin` user exists", not "the database is empty". If `admin` is later deleted, the next start creates it again with the current `GANTRY_ADMIN_PASSWORD` (or a generated one).',
          'Read `bootstrap-admin-password.txt`, sign in, and choose a new password. The file is then deleted.',
          'The value is trimmed and an empty value counts as unset. `--ism-password-policy` is not applied to it. Passing it with `--admin-password` exposes it in the process list; prefer the environment variable or a secrets mechanism.',
          'Built-in CDR policies (`default`, `strict`, `permissive`), Gatekeeper profiles (`default`, `zero-trust`, `email-gateway`, `kiosk`) and directional transfer policies (`one-way-low-to-high`, `bidirectional-controlled`, `external-exchange`) are inserted on every start if missing. Existing rows with the same name are not overwritten.',
          'The classification preset is recorded, and the agency signing key and (if enabled) the master key are generated if not supplied.',
        ],
      },
      {
        id: 'tls',
        heading: 'Native HTTPS and mutual TLS',
        table: t(FLAG_HEADERS, [
          ['`--tls-cert`', '`GANTRY_TLS_CERT`', 'Path to PEM file', 'Unset', 'Server certificate chain. Enables HTTPS on `--bind`.'],
          ['`--tls-key`', '`GANTRY_TLS_KEY`', 'Path to PEM file', 'Unset', 'Private key for `--tls-cert`.'],
          ['`--tls-client-ca`', '`GANTRY_TLS_CLIENT_CA`', 'Path to PEM file', 'Unset', 'CA bundle. When set with cert and key, every client must present a certificate signed by one of these CAs.'],
        ]),
        bullets: [
          '`--tls-cert` and `--tls-key` must be set together, otherwise start-up stops: `Both --tls-cert and --tls-key must be provided together`. When both are set the main listener serves HTTPS only; there is no plain-HTTP listener alongside it.',
          'TLS uses rustls with the `aws-lc-rs` provider and its safe default protocol versions (TLS 1.3 and TLS 1.2). The flag help text says "TLS 1.3"; the code does not restrict to TLS 1.3 only. ALPN advertises `http/1.1` only. Handshakes time out after 10 seconds.',
          'Native TLS turns on `Secure` session cookies and `Strict-Transport-Security: max-age=31536000; includeSubDomains`, as if `--cookie-secure` were set.',
          'Client certificates are mandatory once `--tls-client-ca` is enabled, but their identity is not used for Gantry authorisation. Users and API clients still authenticate with a session, API key or bearer token. The file must contain at least one PEM certificate (`No PEM CA certificates found in \'<path>\'`).',
          '`gantry --healthcheck` and the health check of the container work with TLS and with client certificates.',
        ],
        code: {
          label: 'Native HTTPS with client certificates',
          language: 'bash',
          content: `GANTRY_BIND=0.0.0.0:8443 \\
GANTRY_TLS_CERT=/etc/gantry/tls/fullchain.pem \\
GANTRY_TLS_KEY=/etc/gantry/tls/privkey.pem \\
GANTRY_TLS_CLIENT_CA=/etc/gantry/tls/client-ca.pem \\
gantry`,
        },
      },
      {
        id: 'auth-http',
        heading: 'Authentication, sessions and HTTP security',
        table: t(FLAG_HEADERS, [
          ['`--cors-origins`', '`GANTRY_CORS_ORIGINS`', 'Comma-separated origins', 'Unset (same-origin only)', 'Extra origins allowed for CORS, CSRF checks and WebSocket origin checks.'],
          ['`--service-api-key`', '`GANTRY_SERVICE_API_KEY`', 'String', 'Unset', 'Shared secret for external workers on `/api/v1/service/*`.'],
          ['`--cookie-secure`', '`GANTRY_COOKIE_SECURE`', 'Flag / `true`, `false`', '`false`', 'Always mark the `gantry_session` cookie `Secure` and send HSTS.'],
          ['`--metrics-public`', '`GANTRY_METRICS_PUBLIC`', 'Flag / `true`, `false`', '`false`', 'Allow unauthenticated `GET /metrics`.'],
          ['`--api-rate-limit-rpm`', '`GANTRY_API_RATE_LIMIT_RPM`', 'Unsigned 32-bit integer', '`600`', 'Requests per minute per client IP. `0` disables rate limiting.'],
          ['`--require-mfa`', '`GANTRY_REQUIRE_MFA`', 'Flag / `true`, `false`', '`false`', 'Require a second factor for reviewing transfers and for changes by administrators.'],
          ['`--trusted-proxies`', '`GANTRY_TRUSTED_PROXIES`', 'Addresses and CIDR ranges', 'Unset', 'Load balancers and reverse proxies in front of Gantry. Set this if there are any. Otherwise everybody shares one limit on sign-in attempts and requests.'],
          ['`--session-idle-minutes`', '`GANTRY_SESSION_IDLE_MINUTES`', 'Minutes', '`15`', 'Sign people out after this long without activity. A page refreshing itself does not count. `0` sets no limit.'],
                    ['`--max-file-mib`', '`GANTRY_MAX_FILE_MIB`', 'MiB, 1 to 2048', '`100`', 'Largest file that is taken. A server needs about twelve times this in memory for each video that it checks, so 12 GB for one of 1 GB. A proxy in front needs the same limit.'],
          ['`--look-back-days`', '`GANTRY_LOOK_BACK_DAYS`', 'Days', '`365`', 'Remember this long which files went out, to tell people if one turns out to be malicious. `0` remembers nothing.'],
          ['`--ocr-models`', '`GANTRY_OCR_MODELS`', 'Folder', 'Unset (set in the container image)', 'Read the text in pictures and scanned pages for the marking and DLP checks.'],
          ['`--ocr-seconds`', '`GANTRY_OCR_SECONDS`', 'Seconds', '`30`', 'Time allowed for the pictures in one file. A file that needs longer is held.'],
          ['`--ism-password-policy`', '`GANTRY_ISM_PASSWORD_POLICY`', 'Flag / `true`, `false`', '`false`', 'Enforce ISM-0421 password complexity on user passwords.'],
        ]),
      },
      {
        id: 'auth-http-notes',
        heading: 'Authentication option details',
        bullets: [
          '`--cors-origins`: entries are trimmed and a trailing `/` removed. When the list is not empty, those origins are allowed with credentials, methods `GET POST PUT DELETE PATCH OPTIONS`, and headers `Content-Type`, `Authorization`, `X-User`, `X-Apikey`, `X-Service-Key`, `X-XSRF-Token`, `X-Filename`, `X-File-Name`, `X-Gantry-Policy-Json`, `Idempotency-Key`, `X-Share-Passphrase`. An origin equal to `http://<Host>` or `https://<Host>` of the request is always accepted. Use this when a reverse proxy rewrites the `Host` header and CSRF checks fail.',
          '`--service-api-key`: workers send it as `X-Service-Key: <key>` or `Authorization: Bearer <key>` (constant-time comparison). A wrong `X-Service-Key` is rejected (`Invalid X-Service-Key credential`). A non-matching bearer token falls through to admin API key authentication (admin user with the `E` ACL). When unset, only admin API keys with the `E` ACL can use `/api/v1/service/*`. Treat this key like an admin credential.',
          '`--cookie-secure`: when off, the login handler still sets `Secure` if the first `X-Forwarded-Proto` value is `https`, but HSTS is not sent. If on while browsing over plain HTTP, the browser will not return the cookie and sign-in appears to loop.',
          '`--metrics-public`: when off, `GET /metrics` requires an administrator (unless `--no-auth`). Metrics expose counts, storage size and queue depth; enable only on an internal scrape network.',
          '`--api-rate-limit-rpm`: applies to `/api/*` (except `/api/v4/ws/*`), `/metrics` and `/readyz` with a fixed 60-second window. Over-limit requests get HTTP 429 with `X-RateLimit-Limit`, `X-RateLimit-Remaining: 0`, `X-RateLimit-Reset` and `Retry-After`. `/healthz` is not rate limited; `/readyz` is.',
          '`--require-mfa`: Enforced only on `POST /api/v4/transfer/quarantine/{id}/review`; a reviewer who signed in without a second factor gets HTTP 403 and the audit event `transfer.mfa_required_blocked`. The flag help text also mentions "admin policy mutations"; no such check exists. Not enforced with `--no-auth`.',
          '`--ism-password-policy`: Applies when creating a user and changing a password through the user API: at least 14 characters of any kind, or at least 10 characters with at least 3 of 4 classes (lower case, upper case, digit, symbol). Does not apply to `GANTRY_ADMIN_PASSWORD` or the generated bootstrap password.',
          'Always sent and not configurable: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a `Permissions-Policy` and a `Content-Security-Policy`.',
        ],
        callout: {
          tone: 'warn',
          title: 'Requests are counted for each client address',
          body: 'It does not matter who is signed in. Behind a reverse proxy that is the proxy’s address, so every client shares one budget, unless `GANTRY_TRUSTED_PROXIES` names the proxy.',
        },
      },
      {
        id: 'encryption',
        heading: 'Encryption at rest and signing keys',
        table: t(FLAG_HEADERS, [
          ['`--encrypt-at-rest`', '`GANTRY_ENCRYPT_AT_REST`', 'Flag / `true`, `false`', '`false`', 'Create a master key if none is found, enabling AES-256-GCM encryption of selected database secrets and filestore blobs.'],
          ['`--accept-new-master-key`', '`GANTRY_ACCEPT_NEW_MASTER_KEY`', 'Flag / `true`, `false`', '`false`', 'Start although the data is encrypted with another master key, or with one that is missing. Only for when that key is lost for good.'],
          ['(none)', '`GANTRY_MASTER_KEY`', '64 hex characters, or standard base64 of 32 bytes', 'Unset', 'Master key value.'],
          ['(none)', '`GANTRY_MASTER_KEY_FILE`', 'Path to a file containing the key in either format', 'Unset', 'Master key file.'],
          ['(none)', '`GANTRY_SIGNING_KEY_PEM`', 'Ed25519 private key, PKCS#8 PEM text', 'Unset', 'Agency signing key value.'],
          ['(none)', '`GANTRY_SIGNING_KEY_FILE`', 'Path to a PKCS#8 PEM file', 'Unset', 'Agency signing key file.'],
        ]),
        code: {
          label: 'Enable encryption at rest with an external key file',
          language: 'bash',
          content: `GANTRY_ENCRYPT_AT_REST=true
GANTRY_MASTER_KEY_FILE=/run/secrets/gantry_master_key`,
        },
      },
      {
        id: 'master-key',
        heading: 'Master key resolution and what is encrypted',
        steps: [
          { title: '`GANTRY_MASTER_KEY`', body: 'Used if non-empty after trimming.' },
          { title: '`GANTRY_MASTER_KEY_FILE`', body: 'Used if non-empty. Read errors stop start-up.' },
          { title: '`<data-dir>/gantry.master.key`', body: 'Used if the file exists.' },
          {
            title: 'Generate a new key',
            body: 'Only if `--encrypt-at-rest` (or `GANTRY_ENCRYPT_AT_REST=true`) is on: a random 256-bit key is written to `<data-dir>/gantry.master.key` as hex, mode `0600`, via a temporary file `.gantry.master.key.<uuid>.tmp`. If the data is already encrypted with a key, start-up stops instead.',
          },
          { title: 'Otherwise, encryption is off', body: 'No key was found and generation was not requested.' },
        ],
        bullets: [
          'Encrypted when a key is active: TOTP MFA secrets (`user_mfa`), SSO/OIDC provider records (`sso_providers`), SIEM sink configurations (`siem_sinks`), threat intelligence platform connectors (`tip_connectors`), API keys and other secrets of services, passwords for locked files in transfer policies, and file content in `filestore/` (`GNTE1` envelope bound to the file’s SHA-256).',
          'What was stored before encryption was turned on stays readable. Secrets of services and transfer policies are encrypted at the next start; `gantry --change-master-key` encrypts everything else.',
          'To change the master key, stop Gantry and run `gantry --change-master-key <FILE>`. The file has the new key; if there is none, Gantry makes one. Everything is encrypted again. If that is interrupted, run the same command again. Keep the previous key as long as you keep backups from its time, but not on this machine.',
          'Gantry does not start if the data is encrypted with another key, or with one that is missing. The message names the key it needs. If that key is lost for good, start once with `--accept-new-master-key` (`GANTRY_ACCEPT_NEW_MASTER_KEY=true`); what was encrypted with it stays unreadable.',
          'An invalid key stops start-up with `failed initializing AES-256-GCM at-rest encryption key`. When enabled, the start-up log shows `key_id=<16 hex chars>`, a non-secret fingerprint.',
        ],
        callout: {
          tone: 'warn',
          title: 'Encryption is on whenever a key is found, and a lost key is not recoverable',
          body: 'Removing `--encrypt-at-rest` does not turn encryption off while `gantry.master.key` is in the data directory. Without the original key, reads fail with `encrypted secret column (...) cannot be read without master key`, `encrypted GNTE1 blob cannot be read without master key`, or `at-rest key_id mismatch`. Keep the key separate from database and filestore backups.',
        },
      },
      {
        id: 'signing-key',
        heading: 'Agency signing key',
        paragraphs: [
          'The Ed25519 agency signing key signs release receipts, transfer bundles and other signatures. Gantry resolves it at start-up in this order, and any failure aborts start-up:',
        ],
        steps: [
          { title: '`GANTRY_SIGNING_KEY_PEM`', body: 'Used if non-empty.' },
          { title: '`GANTRY_SIGNING_KEY_FILE`', body: 'Used if non-empty. Read errors stop start-up. No permission check is applied to this file.' },
          {
            title: '`<data-dir>/agency_signing_key.pem`',
            body: 'Used if it exists. On Unix, Gantry refuses to load it if group or other permission bits are set (`expected 0600`).',
          },
          { title: 'Generate a new key', body: 'A new Ed25519 key is written to `<data-dir>/agency_signing_key.pem` with mode `0600`.' },
        ],
        callout: {
          tone: 'info',
          title: 'Losing the signing key',
          body: 'Gantry generates a new key on the next start. Existing signatures remain verifiable only with the old public key, so give anyone who verifies Gantry signatures the new public key.',
        },
      },
      {
        id: 'sandbox',
        heading: 'Parser and CDR sandbox',
        table: t(FLAG_HEADERS, [
          ['`--cdr-sandbox`', '`GANTRY_CDR_SANDBOX`', 'Flag / `true`, `false`', '`true`', 'Run CDR and untrusted parsers in short-lived child processes.'],
          ['`--cdr-worker` (hidden)', '(none)', 'Flag', '`false`', 'Internal: run one CDR job over stdin/stdout and exit.'],
          ['`--parser-worker` (hidden)', '(none)', 'Flag', '`false`', 'Internal: run one parser job over stdin/stdout and exit.'],
          ['`--sandbox-selftest` (hidden)', '(none)', 'Flag', '`false`', 'Check the sandbox and exit (see One-shot modes).'],
          ['`--sandbox-selftest-probe` (hidden)', '(none)', '`open`, `socket` or `exec`', 'Unset', 'Forbidden action to attempt during the self-test.'],
        ]),
        bullets: [
          'On (default): CDR (`gantry --cdr-worker`) and the `Extract`, `BinaryInspector`, `ScriptDocAnalyzer`, `QrCodeReader`, `HiddenTextAnalyzer`, `ModelInspector`, `ProactiveDlp` and `VulnSbom` services (`gantry --parser-worker`) run in child processes of the same binary. On Linux x86_64 and aarch64 the children apply `setrlimit` limits and a seccomp-bpf filter; on other platforms only the resource limits apply. The start-up log field `sandbox_mode` reports which.',
          'Off: parsing runs inside the server process (`sandbox_mode="disabled (in-process)"`). Use `GANTRY_CDR_SANDBOX=false`, for development only.',
          'The setting also covers CDR in the ICAP server, the SMTP gateway, Gatekeeper evaluation, the `/api/v4/file/disarm` routes and MCP tools.',
          'Up to 8 CDR workers run at once. If none frees up within `min(timeout, 10)` seconds, the file fails closed with item `SYS-SANDBOX-BUSY`.',
          'CDR workers receive only `PATH`, `TMPDIR`, `TEMP`, `TMP` and `RUST_LOG`. Parser workers receive only `PATH` and `RUST_LOG`. Everything else is cleared.',
        ],
      },
      {
        id: 'one-shot',
        heading: 'One-shot command-line modes',
        paragraphs: [
          'These flags run a task and exit instead of starting the server. They have no environment variables. Gantry checks them in this order: `--cdr-worker`, `--parser-worker`, `--sandbox-selftest`, `--verify-audit-log`, `--backup`, `--check-model`, `--check-drive`, `--convert-model`, `--verify-backup`, `--restore`, `--change-master-key`, `--healthcheck`.',
        ],
        table: t(
          ['Flag', 'Value', 'Exit codes', 'What it does'],
          [
            ['`--healthcheck [URL]`', 'Optional URL', '`0` ready; `1` otherwise', 'Without a URL, asks the Gantry that uses the same `--data-dir`, through the socket `health.sock` in it. That works with any address, certificate, or client certificates. With a URL, HTTP GET with a 5-second timeout and no redirects. Used by the container `HEALTHCHECK`; needs no `curl`.'],
            ['`--verify-audit-log`', '(none)', '`0` chain valid; `1` tampered; `2` could not open or query', 'Opens `<data-dir>/gantry.db` read-only, verifies the SHA-256 hash chain over `audit_log`, prints a JSON report. Does not migrate or modify the database.'],
            ['`--backup <DIRECTORY>`', 'Directory for backups', '`0` complete; `1` failed', 'Backs up `--data-dir` into a new directory under this one while Gantry runs, and prints what is in it as JSON. The keys are not included. See `docs/BACKUP_AND_DR.md`.'],
            ['`--verify-backup <BACKUP>`', 'One backup', '`0` can be restored; `1` cannot', 'Compares every file of the backup with its digest, and checks its database and audit log. Changes nothing.'],
            ['`--restore <BACKUP>`', 'One backup', '`0` restored; `1` failed', 'Checks the backup and restores it into `--data-dir`, which must be empty except for the two key files.'],
            ['`--check-model <PATH>`', 'An AI model, or a folder', '`0` nothing found; `2` something found, or a file could not be checked', 'Says what each AI model is and what it can do, without running it. There is no limit on the size.'],
            ['`--check-drive <FOLDER>`', 'A drive', '`0` everything is as Gantry released it; `2` something was changed, added, or taken away, or there is no valid list', 'Compares a drive with the signed lists that Gantry put on it. Needs `--public-key`, and no server.'],
            ['`--public-key <FILE>`', 'A PEM file', '', 'Only for `--check-drive`: the public key of the Gantry that released the files.'],
            ['`--convert-model <FILE>`', 'A PyTorch model', '`0` converted; `1` failed', 'Writes the weights next to the model as `.safetensors`, which cannot hold code. Does not replace a file.'],
            ['`--change-master-key <FILE>`', 'File with the new key', '`0` done; `1` failed', 'Encrypts everything in `--data-dir` with another master key. Gantry must be stopped.'],
            ['`--sandbox-selftest`', '(none)', '`0` on success; non-zero on failure', 'Applies the worker sandbox and runs a small CDR job. With `--sandbox-selftest-probe=<open|socket|exec>` it then attempts that forbidden action; on Linux with seccomp the process is expected to be killed. Fails if the probe was not killed.'],
            ['`--help`, `-h`', '(none)', '`0`', 'Built-in help. Hidden flags are not listed.'],
            ['`--version`, `-V`', '(none)', '`0`', 'Built-in version.'],
          ],
        ),
        code: {
          label: 'One-shot examples',
          language: 'bash',
          content: `gantry --healthcheck
gantry --healthcheck https://gantry.example.gov.au:8443/readyz
gantry --data-dir /data --verify-audit-log
gantry --data-dir /data --backup /backups
gantry --sandbox-selftest --sandbox-selftest-probe=socket`,
        },
        callout: {
          tone: 'info',
          title: '`/readyz` and `/healthz`',
          body: '`/readyz` returns 200 when the database answers `SELECT 1` and the filestore directory exists, otherwise 503. `/healthz` is a liveness check.',
        },
      },
      {
        id: 'data-dir-files',
        heading: 'Files in the data directory',
        paragraphs: [
          '`<data-dir>` is `--data-dir` (`./data` by default, `/data` in the container). Back up `gantry.db` (online SQLite backup) and `filestore/` together. Store `gantry.master.key` and `agency_signing_key.pem` separately.',
        ],
        table: t(
          ['Path', 'Created by', 'Purpose', 'Permissions', 'If lost'],
          [
            ['`<data-dir>/`', 'Server start', 'Root', '`0700` (Unix)', 'Recreated empty.'],
            ['`gantry.db`', 'Server start (SQLite, WAL mode)', 'All records: users, submissions, results, alerts, policies, settings, audit log', '`0600`', 'All state is lost. Restore from backup.'],
            ['`gantry.db-wal`, `gantry.db-shm`', 'SQLite', 'Write-ahead log and shared memory', '`0600`', 'Do not delete while running. Remove only with the server stopped and when restoring a backup.'],
            ['`filestore/`', 'Server start', 'Content-addressed file blobs, sharded as `filestore/a/b/c/d/<sha256>`', 'Inherits', 'Files cannot be downloaded, re-analysed or released. Metadata in `gantry.db` remains.'],
            ['`transfers/`', 'Admin, when creating watched folder connectors', 'Connector watch, output and quarantine subfolders. All connector paths are confined under this folder.', 'Inherits', 'Pending files in those folders are lost.'],
            ['`sinks/`', 'API, when an NDJSON sink is given a bare file name', 'Elastic NDJSON output', 'Inherits', 'Log output only.'],
            ['`health.sock`', 'Server start', 'Socket for `gantry --healthcheck`', '`0600`', 'Made again at the next start.'],
            ['`gantry.lock`', 'Server start', 'Shows that a Gantry is running, so that the master key is not changed at the same time', '`0600`', 'Made again at the next start.'],
            ['`gantry.master.key`', 'Server, with `--encrypt-at-rest` and no other key source', 'AES-256-GCM master key (hex)', '`0600`', 'Not recoverable. Encrypted secrets and blobs are unreadable.'],
            ['`.gantry.master.key.<uuid>.tmp`', 'Server, transient', 'Atomic key creation', '`0600`', 'Safe to delete when the server is stopped.'],
            ['`agency_signing_key.pem`', 'Server, if no other signing key source', 'Ed25519 signing key (PKCS#8 PEM)', '`0600` (enforced on load)', 'A new key is generated on next start; distribute the new public key.'],
            ['`bootstrap-admin-password.txt`', 'Server, first boot without `GANTRY_ADMIN_PASSWORD`', 'Generated admin password', '`0600`', 'Deleted when the password is changed.'],
          ],
        ),
      },
      {
        id: 'dockerfile',
        heading: 'Container image (Dockerfile)',
        table: t(
          ['Setting', 'Value'],
          [
            ['Runtime image', 'Distroless (`gcr.io/distroless/cc-debian13:nonroot`): no shell, no package manager, no `curl`'],
            ['User', '`65532:65532`'],
            ['Working directory', '`/data`'],
            ['Volume', '`/data`'],
            ['Exposed ports', '`8080` (HTTP), `1344` (ICAP), `2525` (mail gateway)'],
            ['Environment', '`GANTRY_BIND=0.0.0.0:8080`, `GANTRY_DATA_DIR=/data`, `GANTRY_CDR_SANDBOX=true`, `RUST_LOG=info,gantry=info`'],
            ['Health check', '`gantry --healthcheck`, every 30 s, timeout 5 s, start period 10 s, 3 retries'],
            ['Entrypoint', '`/usr/local/bin/gantry` (arguments after the image name become flags)'],
          ],
        ),
        callout: {
          tone: 'info',
          title: 'The container binds a non-loopback address',
          body: 'Because `GANTRY_BIND` is `0.0.0.0:8080`, the non-loopback first-boot rules apply: `GANTRY_ADMIN_PASSWORD` must be set to something other than `gantry-admin`, unless `GANTRY_NO_AUTH=true` (in which case a password file is generated).',
        },
      },
      {
        id: 'docker-compose',
        heading: 'Docker Compose (docker-compose.yml)',
        table: t(
          ['Setting', 'Value'],
          [
            ['`restart`', '`unless-stopped`'],
            ['`init`', '`true`'],
            ['`security_opt`', '`no-new-privileges:true`'],
            ['`cap_drop`', '`ALL`'],
            ['`ports`', '`${GANTRY_BIND_HOST:-127.0.0.1}:${GANTRY_PORT:-8080}:8080`'],
            ['`volumes`', 'Named volume `gantry_data` mounted at `/data`'],
            ['`environment`', '`GANTRY_BIND=0.0.0.0:8080`, `GANTRY_DATA_DIR=/data`, `GANTRY_ADMIN_PASSWORD=${GANTRY_ADMIN_PASSWORD:?set a strong admin password in GANTRY_ADMIN_PASSWORD}` (required), `GANTRY_NO_AUTH=${GANTRY_NO_AUTH:-false}`, `GANTRY_SERVICE_API_KEY=${GANTRY_SERVICE_API_KEY:-}`, `GANTRY_CORS_ORIGINS=${GANTRY_CORS_ORIGINS:-}`, `GANTRY_CDR_SANDBOX=${GANTRY_CDR_SANDBOX:-true}`, `GANTRY_LOG_FORMAT=${GANTRY_LOG_FORMAT:-pretty}`, `GANTRY_METRICS_PUBLIC=${GANTRY_METRICS_PUBLIC:-false}`, `RUST_LOG=${RUST_LOG:-info,gantry=info}`'],
            ['`healthcheck`', '`["CMD", "/usr/local/bin/gantry", "--healthcheck"]`, the same check as the image'],
            ['`GANTRY_BIND_HOST` (Compose interpolation only)', 'Default `127.0.0.1`. Host interface for the published port.'],
            ['`GANTRY_PORT` (Compose interpolation only)', 'Default `8080`. Host port.'],
          ],
        ),
        bullets: [
          'The commented `worker-example` service uses its own variables (`SERVICE_API_HOST`, `SERVICE_API_KEY`, `SERVICE_NAME`, `CONTAINER_MODE`). These belong to the example worker image, not to Gantry.',
        ],
        callout: {
          tone: 'info',
          title: 'Notes on the shipped compose file',
          body: '1. `GANTRY_ADMIN_PASSWORD` must be set (for example in `.env`); without it `docker compose` stops with `set a strong admin password in GANTRY_ADMIN_PASSWORD`. This applies with `GANTRY_NO_AUTH=true` too. Do not use `gantry-admin`: on the container\'s `0.0.0.0` bind Gantry refuses it on a new volume. 2. `RUST_LOG` is always set, so `GANTRY_LOG_LEVEL` is ignored.',
        },
      },
      {
        id: 'database-settings',
        heading: 'Settings stored in the database',
        paragraphs: [
          'These are changed at run time from the console or API, take effect without a restart, and are covered on the console reference pages. Most changes are written to the audit log. Read-only views of the effective configuration: `GET /api/v4/help/configuration`, `GET /api/v4/system/status`, `GET /api/v4/system/icap`, `GET /api/v4/system/mde`, `GET /api/v4/system/classification`, `GET /api/v4/av/health`.',
        ],
        table: {
          headers: ['Area', 'Console location', 'API', 'Notes'],
          rows: [
            { cells: ['CDR policies', 'Policies', '`/api/v4/cdr/policy`, `/api/v4/cdr/policy/{name}`, `.../reset`', 'Built-ins `default`, `strict`, `permissive`. Used by ICAP (`--icap-policy`), Gatekeeper profiles and transfers.'], actionLabel: 'Policies', actionTo: '/manage/policies' },
            { cells: ['Gatekeeper profiles', 'Gatekeeper → Profiles', '`/api/v4/gatekeeper/profile/{name}`', 'Built-ins `default`, `zero-trust`, `email-gateway`, `kiosk`.'], actionLabel: 'Gatekeeper', actionTo: '/gatekeeper' },
            { cells: ['DLP policies', 'Gatekeeper → Sensitive data', '`/api/v4/dlp/policy/{name}`', ''], actionLabel: 'Gatekeeper', actionTo: '/gatekeeper' },
            { cells: ['SBOM and CVE gating', 'Gatekeeper → Vulnerabilities', '', 'Offline bundle from `GANTRY_OSV_BUNDLE_PATH`.'], actionLabel: 'Gatekeeper', actionTo: '/gatekeeper' },
            { cells: ['Threat feeds', 'Gatekeeper → Threat feeds', '`POST /api/v4/feeds/import`', ''], actionLabel: 'Gatekeeper', actionTo: '/gatekeeper' },
            { cells: ['Transfer policies', 'Transfers → Policies', '`/api/v4/transfer/policy/{name}`', 'Used by `--smtp-policy`.'], actionLabel: 'Transfers', actionTo: '/transfers' },
            { cells: ['Quarantine review', 'Transfers → Quarantine', '`/api/v4/transfer/quarantine/...`', '`--require-mfa` applies here.'], actionLabel: 'Transfers', actionTo: '/transfers' },
            { cells: ['External shares', 'Transfers → External shares', '`/api/v4/shares`', ''], actionLabel: 'Transfers', actionTo: '/transfers' },
            { cells: ['Connectors (watched folders, SFTP, SMB, S3, Azure Blob, SharePoint)', 'Transfers → Watched folders (new ones on servers and in the cloud only through the API)', '`/api/v4/transfer/connectors/{id}`', 'Paths confined under `<data-dir>/transfers/`; secrets via `GANTRY_MFT_*`.'], actionLabel: 'Transfers', actionTo: '/transfers' },
            { cells: ['OIDC/SSO providers', 'Users → Single sign-on', '`/api/v4/auth/sso/providers/{id}`', 'Secrets via `GANTRY_OIDC_*`. Encrypted at rest when enabled.'], actionLabel: 'Users', actionTo: '/admin/users?tab=sign-on' },
            { cells: ['TOTP MFA (own account)', 'Account', '`/api/v4/auth/mfa/enroll`, `/verify`, `/disable`', 'Admin reset: `DELETE /api/v4/user/{username}/mfa`.'], actionLabel: 'Account', actionTo: '/account' },
            { cells: ['Services', 'Services', '`PUT /api/v4/service/{name}`', 'Fields: `enabled`, `timeout`, `accepts`, `rejects`, `disable_cache`, `default_result_classification`, `description`, `category`, `stage`, `config`, `submission_params`. Submitters may override only `SafelistBadlist.drop_safelisted` and `Extract.max_extracted`.'], actionLabel: 'Services', actionTo: '/manage/services' },
            { cells: ['Signatures, heuristics, workflows', 'Signatures, Heuristics, Workflows', '`/api/v4/signature`, `/api/v4/heuristic`, `/api/v4/workflow`', ''], actionLabel: 'Signatures', actionTo: '/manage/signatures' },
            { cells: ['Badlist and safelist', 'Badlist, Safelist', '`/api/v4/badlist`, `/api/v4/safelist`', ''], actionLabel: 'Badlist', actionTo: '/manage/badlist' },
            { cells: ['Users and roles', 'Users (admin only)', '`/api/v4/user/{username}`', '`--ism-password-policy` applies.'], actionLabel: 'Users', actionTo: '/admin/users' },
            { cells: ['User settings and API keys', 'Account', '`/api/v4/user/settings/{username}`, `/api/v4/auth/apikey`', ''], actionLabel: 'Account', actionTo: '/account' },
            { cells: ['SIEM sinks', 'Status → Connections', '`/api/v4/system/sinks`', 'Encrypted at rest when enabled.'], actionLabel: 'Status', actionTo: '/status' },
            { cells: ['Threat intelligence platforms (OpenCTI, MISP, TAXII 2.1)', 'Gatekeeper → Threat feeds', '`/api/v4/intel/tip`, `/api/v4/intel/tip/{id}`', 'Encrypted at rest when enabled.'] },
            { cells: ['Data diode channels', '', '`GET /api/v4/diode/channels`', ''] },
          ],
        },
      },
      {
        id: 'fixed-values',
        heading: 'Fixed values that are not configurable',
        paragraphs: ['Listed so you do not look for options that do not exist.'],
        table: t(
          ['Value', 'Setting', 'Source'],
          [
            ['Alert retention', '90 days', '`crates/gantry-core/src/config.rs`'],
            ['Default submission retention', '30 days', 'same'],
            
            ['Concurrent submissions', '16', 'same'],
            ['Concurrent services per file', '8', 'same'],
            ['Housekeeping interval', '60 s', 'same'],
            ['Heartbeat interval', '5 s', 'same'],
            ['Default extraction depth / files', '5 / 100', 'same'],
            ['Session lifetime', '86,400 s (24 h)', '`crates/gantry-server/src/state.rs`'],
            ['Concurrent Argon2 jobs / WebSocket connections / packing jobs', '8 / 128 / 4', 'same'],
            ['API request body limit, except for files', '1 MiB', '`crates/gantry-server/src/lib.rs`'],
            ['Concurrent CDR workers', '8', '`crates/gantry-server/src/cdr_sandbox.rs`'],
            ['Memory of a sandbox worker (Linux)', '512 MiB, or 256 MiB and four times the file if that is more', 'same'],
            ['ICAP connections', '100', '`crates/gantry-server/src/icap.rs`'],
            ['SMTP gateway Gatekeeper profile', '`email-gateway`', '`crates/gantry-server/src/main.rs`'],
            ['Rate-limit window', '60 s', '`crates/gantry-server/src/enterprise_auth.rs`'],
          ],
        ),
      },
      {
        id: 'example-production-env',
        heading: 'Example: minimal production configuration (.env)',
        paragraphs: [
          'Single host, TLS terminated by a reverse proxy on the same host, Docker Compose. Keep `.env` out of version control with mode `0600`. The reverse proxy must send `X-Forwarded-Proto: https` and keep the original `Host` header.',
        ],
        code: {
          label: '.env',
          language: 'dotenv',
          content: `# Published port stays on loopback; the reverse proxy connects to it.
GANTRY_BIND_HOST=127.0.0.1
GANTRY_PORT=8080

# First boot: required because the container binds 0.0.0.0.
GANTRY_ADMIN_PASSWORD=replace-with-a-long-random-passphrase
GANTRY_NO_AUTH=false

GANTRY_CDR_SANDBOX=true
GANTRY_LOG_FORMAT=json
GANTRY_METRICS_PUBLIC=false
GANTRY_SERVICE_API_KEY=replace-with-random-hex
# Only needed if the proxy rewrites the Host header.
GANTRY_CORS_ORIGINS=https://gantry.example.gov.au`,
        },
      },
      {
        id: 'example-production-override',
        heading: 'Example: minimal production configuration (override file)',
        bullets: [
          'Choose `GANTRY_CLASSIFICATION_PRESET` before first boot; it cannot be changed once classified data exists.',
          'To create the master key: `openssl rand -hex 32 > /etc/gantry/secrets/master.key`.',
          'If you prefer native TLS instead of a proxy, set `GANTRY_TLS_CERT` and `GANTRY_TLS_KEY` and change the health check to an `https://` URL that matches the certificate.',
        ],
        code: {
          label: 'docker-compose.override.yml',
          language: 'yaml',
          content: `services:
  gantry:
    environment:
      GANTRY_CLASSIFICATION_PRESET: "tlp"
      GANTRY_COOKIE_SECURE: "true"
      GANTRY_ISM_PASSWORD_POLICY: "true"
      GANTRY_REQUIRE_MFA: "true"
      GANTRY_ENCRYPT_AT_REST: "true"
      GANTRY_MASTER_KEY_FILE: "/run/secrets/gantry_master_key"
      GANTRY_SIGNING_KEY_FILE: "/run/secrets/gantry_signing_key"
      # Every client shares the proxy's IP; rate limit at the proxy instead.
      GANTRY_API_RATE_LIMIT_RPM: "0"
    secrets:
      - gantry_master_key
      - gantry_signing_key

secrets:
  gantry_master_key:
    file: /etc/gantry/secrets/master.key       # 64 hex characters
  gantry_signing_key:
    file: /etc/gantry/secrets/signing_key.pem  # Ed25519 PKCS#8 PEM`,
        },
      },
      {
        id: 'example-air-gapped',
        heading: 'Example: air-gapped configuration',
        paragraphs: [
          'No outbound internet. Australian PSPF/ISM markings. Local ClamAV, on-premises MetaDefender Core, local Defender, internal SIEM over TLS, offline OSV bundle. Single native binary under a service manager.',
        ],
        bullets: [
          'Deliberately not set, because they reach the internet: `GANTRY_OSV_ONLINE`, `GANTRY_METADEFENDER_API_KEY`, `GANTRY_VT_API_KEY`, `GANTRY_MDE_TENANT_ID` / `GANTRY_MDE_CLIENT_ID` / `GANTRY_MDE_CLIENT_SECRET`, `GANTRY_MDE_INDICATOR_PUSH`. `GANTRY_CAPE_URL` may be set if CAPE runs inside the enclave.',
          '`GANTRY_SIEM_ALLOW_RESTRICTED` is left unset; under `au_pspf_ism`, `PROTECTED` and above are not exported. Set it only if the SIEM is accredited for that data.',
          'A multi-line PEM value needs a service manager or `.env` loader that supports multi-line values.',
        ],
        code: {
          label: 'Air-gapped environment file',
          language: 'dotenv',
          content: `# Core
GANTRY_BIND=0.0.0.0:8443
GANTRY_DATA_DIR=/var/lib/gantry
GANTRY_ADMIN_PASSWORD=replace-with-a-long-random-passphrase
GANTRY_CLASSIFICATION_PRESET=au_pspf_ism
GANTRY_LOG_FORMAT=json
GANTRY_LOG_LEVEL=info

# Native HTTPS with client certificates
GANTRY_TLS_CERT=/etc/gantry/tls/fullchain.pem
GANTRY_TLS_KEY=/etc/gantry/tls/privkey.pem
GANTRY_TLS_CLIENT_CA=/etc/gantry/tls/client-ca.pem

# Authentication and passwords
GANTRY_REQUIRE_MFA=true
GANTRY_ISM_PASSWORD_POLICY=true
GANTRY_SERVICE_API_KEY=replace-with-random-hex

# Keys held outside the data directory
GANTRY_ENCRYPT_AT_REST=true
GANTRY_MASTER_KEY_FILE=/etc/gantry/keys/master.key
GANTRY_SIGNING_KEY_FILE=/etc/gantry/keys/agency_signing_key.pem

# Sandbox (default, stated explicitly)
GANTRY_CDR_SANDBOX=true

# ICAP CDR for the web proxy, over TLS
GANTRY_ICAP_BIND=0.0.0.0:11344
GANTRY_ICAP_POLICY=strict
GANTRY_ICAP_TLS_CERT=/etc/gantry/tls/icaps-fullchain.pem
GANTRY_ICAP_TLS_KEY=/etc/gantry/tls/icaps-privkey.pem

# Local and on-premises antivirus, failing closed
GANTRY_CLAMD_ADDR=127.0.0.1:3310
GANTRY_CLAMAV_FAIL_CLOSED=true
GANTRY_METADEFENDER_CORE_URL=http://10.20.0.15:8008
GANTRY_METADEFENDER_CORE_API_KEY=replace-me
GANTRY_METADEFENDER_CORE_MIN_CONSENSUS=2
GANTRY_METADEFENDER_CORE_FAIL_CLOSED=true
GANTRY_MDE_LOCAL_CMD=/usr/bin/mdatp
GANTRY_MDE_LOCAL_FAIL_CLOSED=true

# Offline vulnerability data (see the sandbox limitation)
GANTRY_OSV_BUNDLE_PATH=/var/lib/gantry/osv-bundle.json

# Internal SIEM over TLS syslog
GANTRY_SYSLOG_ADDR=tls://siem.agency.internal:6514
GANTRY_SYSLOG_CA_PEM="-----BEGIN CERTIFICATE-----
...
-----END CERTIFICATE-----"
GANTRY_SINK_HOSTNAME=gantry-01`,
        },
      },
      {
        id: 'full-reference',
        heading: 'Full Markdown reference',
        paragraphs: [
          'This page and Configuration: integrations & sinks summarise `docs/reference/CONFIGURATION.md`, which also cites the source file for each behaviour and includes an option index.',
        ],
        table: {
          headers: ['Document', 'What it adds'],
          rows: [
            {
              cells: ['`docs/reference/CONFIGURATION.md` on GitHub', 'Source-code references for every option, and the complete option index.'],
              actionLabel: 'Open on GitHub',
              actionTo: CONFIG_MD,
            },
            {
              cells: ['Configuration: integrations & sinks', 'ICAP, SMTP, callbacks, antivirus engines, cloud intelligence, SBOM extras, SIEM sinks and named secrets.'],
              actionLabel: 'Next page',
              actionTo: '/docs/configuration-integrations',
            },
          ],
        },
      },
    ],
  },
  {
    slug: 'configuration-integrations',
    group: 'Reference',
    title: 'Configuration: integrations & sinks',
    summary:
      'Every option for the built-in ICAP server and SMTP gateway, transfer callbacks and notifications, local and on-premises antivirus engines, cloud intelligence services, SBOM and vulnerability extras, SIEM output sinks, secrets referenced by name, and standard environment variables.',
    primaryAction: { label: 'Open Services', to: '/manage/services' },
    sections: [
      {
        id: 'icap-server',
        heading: 'Built-in ICAP CDR server',
        table: t(FLAG_HEADERS, [
          ['`--icap-bind`', '`GANTRY_ICAP_BIND`', 'Socket address', 'Unset (ICAP off)', 'Address for the RFC 3507 ICAP server.'],
          ['`--icap-policy`', '`GANTRY_ICAP_POLICY`', 'CDR policy name', '`default`', 'Policy for requests without `?policy=<name>`.'],
          ['`--icap-upload-policy`', '`GANTRY_ICAP_UPLOAD_POLICY`', 'Transfer policy name', 'Unset (uploads are not checked)', 'Policy whose markings, caveats, dirty words, and DLP rules apply to files that leave through ICAP. Without it, uploads are only scanned for malware and rebuilt.'],
          ['`--icap-upload-classification`', '`GANTRY_ICAP_UPLOAD_CLASSIFICATION`', 'Classification', 'Lowest level', 'Classification of where uploads go. Files that are marked higher are blocked.'],
          ['`--icap-tls-cert`', '`GANTRY_ICAP_TLS_CERT`', 'Path to PEM', 'Unset', 'Certificate chain for ICAPS (ICAP over TLS).'],
          ['`--icap-tls-key`', '`GANTRY_ICAP_TLS_KEY`', 'Path to PEM', 'Unset', 'Private key for ICAPS.'],
        ]),
        bullets: [
          'ICAP starts only if `--icap-bind` is non-empty after trimming.',
          'At start-up `--icap-policy` must name a CDR policy that exists, otherwise start-up stops: `configured --icap-policy \'<name>\' does not exist in datastore; refusing to start ICAP server with fallback policy`. Built-ins are `default`, `strict` and `permissive`; others are created under Policies.',
          'At request time, an unknown explicit `?policy=` returns ICAP `404 Service Not Found`; a database error returns `500`.',
          '`--icap-tls-cert` and `--icap-tls-key` must be set together (`Both --icap-tls-cert and --icap-tls-key must be provided together`). When set, the ICAP port speaks TLS only. They are ignored if `--icap-bind` is unset. Client certificates are not requested.',
          'The ICAP listener does not authenticate clients; restrict it with network controls. At most 100 concurrent connections: over the limit, plain ICAP clients get `503 Service Unavailable` and TLS clients are dropped.',
          'To stop marked or sensitive files leaving, set `--icap-upload-policy`. It has to name an existing transfer policy, or Gantry does not start. Without it, Gantry logs a warning.',
          'CDR runs under `--cdr-sandbox`. Status: `GET /api/v4/system/icap`.',
        ],
        code: {
          label: 'ICAPS on a non-default port with the strict policy',
          language: 'bash',
          content: `GANTRY_ICAP_BIND=0.0.0.0:11344
GANTRY_ICAP_POLICY=strict
GANTRY_ICAP_TLS_CERT=/etc/gantry/tls/icaps-fullchain.pem
GANTRY_ICAP_TLS_KEY=/etc/gantry/tls/icaps-privkey.pem`,
        },
      },
      {
        id: 'smtp-gateway',
        heading: 'Built-in SMTP email gateway',
        table: t(FLAG_HEADERS, [
          ['`--smtp-bind`', '`GANTRY_SMTP_BIND`', 'Socket address', 'Unset (gateway off)', 'Address for the SMTP relay listener.'],
          ['`--smtp-upstream`', '`GANTRY_SMTP_UPSTREAM`', '`host:port`', 'Unset', 'Smart host to which clean or rebuilt messages are forwarded.'],
          ['`--smtp-policy`', '`GANTRY_SMTP_POLICY`', 'Directional transfer policy name', '`external-exchange`', 'Directional policy applied to each message.'],
          ['`--smtp-allowed-domains`', '`GANTRY_SMTP_ALLOWED_DOMAINS`', 'Comma-separated domains', '(any)', 'Recipient domains the gateway accepts.'],
          ['`--smtp-classification`', '`GANTRY_SMTP_CLASSIFICATION`', 'Classification', 'Lowest level', 'Highest classification of mail that the mail server may get. Mail and attachments that are marked higher are held.'],
          ['`--smtp-upstream-tls`', '`GANTRY_SMTP_UPSTREAM_TLS`', 'Boolean', '`false`', 'Pass mail on only encrypted (STARTTLS), and only if the mail server shows a certificate for its host name from a trusted authority.'],
          ['`--smtp-upstream-ca`', '`GANTRY_SMTP_UPSTREAM_CA`', 'Path to PEM', 'Public authorities', 'Authorities to trust for `--smtp-upstream-tls`, instead of the public ones.'],
          ['`--smtp-tls-cert`', '`GANTRY_SMTP_TLS_CERT`', 'Path to PEM', 'Unset (no encryption offered)', 'Certificate chain with which the gateway offers STARTTLS to senders.'],
          ['`--smtp-tls-key`', '`GANTRY_SMTP_TLS_KEY`', 'Path to PEM', 'Unset', 'Private key for `--smtp-tls-cert`.'],
          ['`--smtp-require-tls`', '`GANTRY_SMTP_REQUIRE_TLS`', 'Boolean', '`false`', 'Refuse mail on connections that are not encrypted (`530 5.7.0`). Needs `--smtp-tls-cert`.'],
        ]),
        bullets: [
          'The gateway starts only if `--smtp-bind` is non-empty. Each message and attachment goes through decryption, marking detection, Deep CDR and the Gatekeeper DLP pipeline. Messages that fail policy are quarantined in the transfer queue, audited, and rejected with `550 5.7.1`.',
          '`--smtp-upstream` is required with `--smtp-bind`; Gantry refuses to start without it.',
          'Set `--smtp-allowed-domains` (`GANTRY_SMTP_ALLOWED_DOMAINS`) to the recipient domains you accept mail for. When unset, the gateway relays to any domain.',
          'Set `--smtp-classification` to what your mail system is approved for, for example `PROTECTED`. Without it, everything that is marked higher than the lowest level is held, which includes `OFFICIAL: Sensitive`. Caveats that the transfer policy blocks are held in any case.',
          'With a certificate, senders can use STARTTLS; with `--smtp-require-tls` they have to. With `--smtp-upstream-tls`, mail is only passed on encrypted. If the mail server does not offer STARTTLS or its certificate is not right, senders get `451` and try again later: mail is never sent unencrypted instead. There is no SMTPS (port 465) and no SMTP AUTH. Certificates are read at start-up.',
          'Each message gets a `Received` header with the name and address of the sender\'s server. A message that has passed through more than 50 mail servers is refused with `554 5.4.6`, because it is going in circles.',
          'The Gatekeeper profile is fixed to `email-gateway`. If it is missing from the database the built-in profile is used; its CDR policy is the profile’s `cdr_policy_name`.',
          'Fixed limits: 64 concurrent connections, 25 MiB per message, 100 recipients, 60-second I/O timeout, 10 minutes for one message to arrive, and 300 commands without a message. CDR runs under `--cdr-sandbox`. The container image exposes port `2525` for it.',
        ],
        callout: {
          tone: 'warn',
          title: '`--smtp-policy` must exist',
          body: 'Gantry looks for the name in the database, then in the built-in policies (`one-way-low-to-high`, `bidirectional-controlled`, `external-exchange`). If neither has it, all mail is deferred with `451` until the policy exists.',
        },
        code: {
          label: 'SMTP gateway relaying to an internal smart host',
          language: 'bash',
          content: `GANTRY_SMTP_BIND=0.0.0.0:2525
GANTRY_SMTP_UPSTREAM=exchange-relay.corp.internal:25
GANTRY_SMTP_UPSTREAM_TLS=true
GANTRY_SMTP_UPSTREAM_CA=/etc/gantry/tls/agency-ca.pem
GANTRY_SMTP_TLS_CERT=/etc/gantry/tls/mail-fullchain.pem
GANTRY_SMTP_TLS_KEY=/etc/gantry/tls/mail-privkey.pem
GANTRY_SMTP_ALLOWED_DOMAINS=agency.gov.au
GANTRY_SMTP_CLASSIFICATION=PROTECTED`,
        },
      },
      {
        id: 'callbacks',
        heading: 'Transfer callbacks and notifications',
        table: t(FLAG_HEADERS, [
          ['`--callback-secret`', '`GANTRY_CALLBACK_SECRET`', 'String', 'Unset (callbacks unsigned)', 'HMAC-SHA256 key for signing transfer status webhooks.'],
          ['(none)', '`GANTRY_CALLBACK_ALLOWED_HOSTS`', 'Comma-separated host names', 'Unset (all callbacks rejected)', 'Host allowlist for transfer callbacks and notification webhooks.'],
          ['(none)', '`GANTRY_NOTIFY_WEBHOOK_URL`', 'HTTPS URL', 'Unset', 'Extra webhook that receives every transfer notification.'],
          ['(none)', '`GANTRY_NOTIFY_SMTP_ADDR`', '`host:port`', 'Unset', 'SMTP server for transfer notification emails.'],
          ['(none)', '`GANTRY_NOTIFY_SMTP_FROM`', 'Email address', '`gantry-notifications@localhost`', 'Sender address for notification emails.'],
          ['(none)', '`GANTRY_NOTIFY_SMTP_TLS`', 'Boolean', '`false`', 'Send notification emails only encrypted (STARTTLS), and only if the server shows a certificate for its host name from a trusted authority.'],
          ['(none)', '`GANTRY_NOTIFY_SMTP_CA`', 'Path to PEM', 'Public authorities', 'Authorities to trust for `GANTRY_NOTIFY_SMTP_TLS`, instead of the public ones.'],
        ]),
        bullets: [
          '`GANTRY_CALLBACK_SECRET`: when set, each webhook carries `X-Gantry-Timestamp` and `X-Gantry-Signature-256`, an HMAC-SHA256 over `<timestamp>.<body>`. Applies to per-transfer `callback_url` values and to `GANTRY_NOTIFY_WEBHOOK_URL`.',
          '`GANTRY_CALLBACK_ALLOWED_HOSTS`: read each time a callback URL is validated. Entries are trimmed, lower-cased and stripped of a trailing dot; the URL host must match one exactly (no wildcards). If unset or empty, every callback fails: `transfer callbacks require GANTRY_CALLBACK_ALLOWED_HOSTS to be configured by an administrator`.',
          'Other callback checks always apply: `https://` only, no credentials or trailing-dot host, and not to this machine or a cloud metadata service. Hosts on private networks are fine, because an administrator has to list each one. Delivery pins the resolved addresses, ignores proxy variables and does not follow redirects.',
          '`GANTRY_NOTIFY_WEBHOOK_URL`: read each time a notification is sent (on submission and on quarantine review). Its host must be in `GANTRY_CALLBACK_ALLOWED_HOSTS`. Invalid URLs are dropped silently (a delivery failure is logged as a warning).',
          '`GANTRY_NOTIFY_SMTP_ADDR` / `GANTRY_NOTIFY_SMTP_FROM`: email is sent only if the address is set and the recipient has an email address (the submitter on submission; the original submitter on review). The email names the file and its marking, so set `GANTRY_NOTIFY_SMTP_TLS=true` unless the network to the mail server is protected. There is no SMTP AUTH.',
        ],
        code: {
          label: 'Signed callbacks to an internal SOAR platform',
          language: 'bash',
          content: `GANTRY_CALLBACK_SECRET=$(openssl rand -hex 32)
GANTRY_CALLBACK_ALLOWED_HOSTS=soar.agency.gov.au,workflow.agency.gov.au
GANTRY_NOTIFY_WEBHOOK_URL=https://soar.agency.gov.au/hooks/gantry
GANTRY_NOTIFY_SMTP_ADDR=mailrelay.corp.internal:25
GANTRY_NOTIFY_SMTP_FROM=gantry@agency.gov.au`,
        },
      },
      {
        id: 'av-overview',
        heading: 'Local and on-premises antivirus engines',
        paragraphs: [
          'Each engine is a Gantry service. Service-level settings (enabled, timeout, `fail_closed` and other parameters) can also be set under Services or with `PUT /api/v4/service/{name}`. Unless noted, environment variables are read each time a file is scanned. `GET /api/v4/av/health` reports ClamAV, MetaDefender Core and ICAP multi-AV status; `GET /api/v4/system/mde` reports Microsoft Defender.',
          'Restricted classifications: when a file is restricted for egress (TLP: `TLP:AMBER+STRICT` and above or any caveat; PSPF: `PROTECTED` and above or any caveat or group; empty or unparseable markings count as restricted), these engines skip scanning on non-local endpoints, as noted per engine.',
        ],
      },
      {
        id: 'clamav',
        heading: 'ClamAV (`ClamAV`)',
        table: t(ENV_HEADERS, [
          ['`GANTRY_CLAMD_ADDR`', '`host:port`, optionally prefixed `tcp://` or `clamd://`', 'Unset (service does nothing)', '`clamd` TCP address.'],
          ['`CLAMD_ADDR`', 'Same', 'Unset', 'Alias, used only if `GANTRY_CLAMD_ADDR` is unset or empty.'],
          ['`GANTRY_CLAMAV_FAIL_CLOSED`', '`true` or `false`', 'Unset', 'Treat an unreachable `clamd` as a blocking detection (`CLAMAV-2`).'],
        ]),
        bullets: [
          'The environment variable can only switch fail-closed on. Any other value falls through to the service parameter `fail_closed` (default `false`).',
          'Cloud metadata hosts and link-local IPs are refused. Restricted files are not sent to a non-loopback `clamd`.',
          'Example: `GANTRY_CLAMD_ADDR=127.0.0.1:3310`, `GANTRY_CLAMAV_FAIL_CLOSED=true`.',
        ],
      },
      {
        id: 'metadefender-core',
        heading: 'OPSWAT MetaDefender Core, on-premises (`MetaDefenderCore`)',
        table: t(ENV_HEADERS, [
          ['`GANTRY_METADEFENDER_CORE_URL`', '`http://` or `https://` base URL', 'Unset (service does nothing)', 'MetaDefender Core v4 REST API.'],
          ['`GANTRY_METADEFENDER_CORE_API_KEY`', 'String', 'Unset', 'API key.'],
          ['`GANTRY_METADEFENDER_CORE_RULE`', 'Workflow rule name', 'Unset', 'Workflow rule sent with scans.'],
          ['`GANTRY_METADEFENDER_CORE_MIN_CONSENSUS`', 'Unsigned integer, minimum 1', '`1`', 'Number of engines that must detect for a blocking result (`MDCORE-1`).'],
          ['`GANTRY_METADEFENDER_CORE_FAIL_CLOSED`', '`true` or `false`', 'Unset', 'Treat an unreachable appliance as blocking (`MDCORE-3`).'],
        ]),
        bullets: [
          'Precedence: environment variable first, then the service parameter (`rule`, `min_consensus`, `fail_closed`). Unlike ClamAV, `GANTRY_METADEFENDER_CORE_FAIL_CLOSED=false` overrides a service parameter of `true`. An unparseable `MIN_CONSENSUS` falls through to the service parameter.',
          'Cloud metadata hosts and link-local IPs are refused (the scan errors). Restricted files are not sent if any resolved address is outside RFC 1918 or loopback.',
          'Fixed limits: 20-second HTTP timeout, 30 polls at 250 ms, 8 MiB response cap.',
          'Example: `GANTRY_METADEFENDER_CORE_URL=http://10.20.0.15:8008`, `GANTRY_METADEFENDER_CORE_MIN_CONSENSUS=2`.',
        ],
      },
      {
        id: 'icap-av',
        heading: 'Commercial ICAP antivirus appliances (`IcapMultiAv`)',
        table: t(ENV_HEADERS, [
          ['`GANTRY_ICAP_AV_ENDPOINTS`', 'Comma-separated endpoints', 'Unset (service does nothing)', 'ICAP AV servers scanned in parallel.'],
          ['`GANTRY_ICAP_AV_FAIL_CLOSED`', '`true` or `false`', 'Unset', 'Any unreachable engine, or invalid configuration, produces a blocking result (`ICAPAV-3`).'],
          ['`GANTRY_ICAP_AV_MIN_CONSENSUS`', 'Unsigned integer, minimum 1', '`1`', 'Engines that must detect for a blocking result (`ICAPAV-1`).'],
        ]),
        bullets: [
          'Endpoint formats: `name=icap://host:port/path`, `icap://host:port/path`, or `host:port/path`. The port defaults to `1344` and the path to `/avscan`. Unnamed entries are called `icap-av-1`, `icap-av-2`, and so on. IPv6 uses `[addr]:port`. Entries containing `@` or `\\` are rejected.',
          'Precedence is the reverse of the other engines: the service parameters (`endpoints`, `fail_closed`, `min_consensus` under Services) are used first, and the environment variables only fill gaps.',
          'Restricted files are not sent to endpoints that resolve outside RFC 1918 or loopback.',
          'Example: `GANTRY_ICAP_AV_ENDPOINTS=sophos=icap://10.0.0.10:1344/avscan,eset=icap://10.0.0.11:1344/scan`.',
        ],
      },
      {
        id: 'mde-local',
        heading: 'Microsoft Defender for Endpoint, local (`MicrosoftDefender`)',
        table: t(ENV_HEADERS, [
          ['`GANTRY_MDE_LOCAL_CMD`', 'Path to `mdatp`, or to `MpCmdRun.exe`', 'Unset (service does nothing)', 'Local Defender command line.'],
          ['`GANTRY_MDE_LOCAL_FAIL_CLOSED`', '`true` or `false`', 'Unset (`false`)', 'Treat a failed scan as blocking.'],
          ['`GANTRY_MDE_LOCAL_TIMEOUT_SECS`', 'Unsigned integer, clamped to 5 to 300', '`30`', 'Scan timeout.'],
        ]),
        bullets: [
          'Configured only from these environment variables, never from per-submission parameters.',
          'Health (`mdatp health --output json`, 5-second timeout) is cached for 30 seconds. For `MpCmdRun`, health only checks that the file exists.',
          'Example: `GANTRY_MDE_LOCAL_CMD=/usr/bin/mdatp`, `GANTRY_MDE_LOCAL_FAIL_CLOSED=true`.',
        ],
      },
      {
        id: 'mde-cloud',
        heading: 'Microsoft Defender for Endpoint cloud reputation (`MicrosoftDefenderCloud`)',
        paragraphs: [
          'Cloud and external intelligence services send data (hashes, or for CAPE possibly files) to external endpoints. All of them skip restricted classifications and use DNS-pinned HTTP clients that ignore proxy environment variables and refuse redirects. Variables are read each time the service runs.',
        ],
        table: t(ENV_HEADERS, [
          ['`GANTRY_MDE_TENANT_ID`', 'Entra ID tenant ID', 'Unset', 'Required.'],
          ['`GANTRY_MDE_CLIENT_ID`', 'App registration client ID', 'Unset', 'Required.'],
          ['`GANTRY_MDE_CLIENT_SECRET`', 'Client secret', 'Unset', 'Required.'],
          ['`GANTRY_MDE_API_URL`', 'HTTPS URL', '`https://au.api.security.microsoft.com`', 'Defender API base.'],
          ['`GANTRY_MDE_TOKEN_URL`', 'HTTPS URL', '`https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token`', 'OAuth2 token endpoint.'],
        ]),
        bullets: [
          'The service is active only when tenant, client ID and secret are all set. Endpoints must be `https://` and resolve to public IPs.',
          'The same tenant, client and URL variables are used by the MDE indicator sink.',
        ],
      },
      {
        id: 'metadefender-cloud',
        heading: 'OPSWAT MetaDefender Cloud (`MetaDefender`)',
        table: t(ENV_HEADERS, [
          ['`GANTRY_METADEFENDER_API_KEY`', 'String', 'Unset (service does nothing)', 'API key.'],
          ['`GANTRY_METADEFENDER_APIKEY`', 'String', 'Unset', 'Alias, used if the first is unset.'],
          ['`GANTRY_METADEFENDER_URL`', 'URL', '`https://api.metadefender.com`', 'API base.'],
        ]),
        bullets: [
          'Also used by `POST /api/v4/intel/ioc` (IOC lookups, rate limited per user) and `GET /api/v4/intel/metadefender/status`.',
          'Precedence: environment variable, then the service parameter `api_key`. The service parameter `base_url` is used only when no key is configured in the environment.',
        ],
      },
      {
        id: 'virustotal',
        heading: 'VirusTotal (`VirusTotal`)',
        table: t(ENV_HEADERS, [
          ['`GANTRY_VT_API_KEY`', 'String', 'Unset (service does nothing)', 'API key.'],
          ['`GANTRY_VT_APIKEY`', 'String', 'Unset', 'Alias.'],
          ['`GANTRY_VT_URL`', 'URL', '`https://www.virustotal.com`', 'API base.'],
        ]),
        bullets: ['Same precedence rules as MetaDefender Cloud (`api_key`, `base_url` service parameters).'],
      },
      {
        id: 'cape',
        heading: 'CAPEv2 sandbox (`CapeSandbox`)',
        table: t(ENV_HEADERS, [
          ['`GANTRY_CAPE_URL`', 'URL', 'Unset (service does nothing unless the `url` service parameter is set)', 'CAPE REST API base.'],
          ['`GANTRY_CAPE_TOKEN`', 'String', 'Unset', 'API token.'],
        ]),
        bullets: [
          'Precedence: environment variable, then service parameter (`url`, `token`). The `url` parameter is used only when no token is configured in the environment. `submit_on_miss` is a service parameter only (default `false`).',
          'Your own CAPE server can be on a private network. Then it also gets files with restricted markings, because they do not leave the organisation. A file that it is still running is shown as such; submit it again later to see the report.',
          'If one of these services cannot be asked, does not accept the key, or has reached its limit, the submission shows an error for it. "Nothing found" means that it was asked and does not know the file.',
          'Example: `GANTRY_CAPE_URL=http://127.0.0.1:8000`, `GANTRY_CAPE_TOKEN=...`.',
        ],
      },
      {
        id: 'sbom-extras',
        heading: 'SBOM and vulnerability extras',
        table: t(ENV_HEADERS, [
          ['`GANTRY_OSV_BUNDLE_PATH`', 'Path to an OSV JSON file (object or array)', 'Unset', 'Offline vulnerability advisories.'],
          ['`GANTRY_OSV_ONLINE`', '`true` or `false`', 'Unset (`false`)', 'Allow online lookups to `https://api.osv.dev/v1/querybatch`.'],
        ]),
        bullets: [
          '`GANTRY_OSV_BUNDLE_PATH`: files over 32 MiB are ignored with a warning. The parsed bundle is cached by path, modification time and size. Used by the Gatekeeper SBOM stage, Gatekeeper API routes and the MCP server. The `VulnSbom` service uses it too: with the sandbox on, the worker lists the components and the server looks them up.',
          '`GANTRY_OSV_ONLINE`: up to 100 components per lookup, ecosystems `cargo`, `npm`, `pypi`, `golang`, `maven`, `composer`. Skipped for restricted classifications. Runs in the server process, outside the sandbox. Do not set in air-gapped deployments.',
        ],
      },
      {
        id: 'sinks-overview',
        heading: 'SIEM and telemetry output sinks: shared settings',
        paragraphs: [
          'Sinks can be created from environment variables (read once at start-up; each creates an in-memory sink with a fixed ID, which is not registered if a sink with that ID is already stored in the database) or from Status → Connections → Add destination / `POST /api/v4/system/sinks` (stored in `siem_sinks`, encrypted when a master key is active). Environment sink IDs: `env-cef-syslog`, `env-splunk-hec`, `env-sentinel-webhook`, `env-elastic-ecs`, `env-generic-webhook`, `env-mde-indicators`.',
          'Delivery limits for all sinks (fixed): 256-event queue per sink, 2 retries, 15-second HTTP timeout. Failed events go to a dead-letter queue viewable at `GET /api/v4/system/sinks/{id}/dlq`.',
        ],
        table: t(ENV_HEADERS, [
          ['`GANTRY_SIEM_MIN_SCORE`', 'Signed integer', '`0`', 'Minimum score for events from environment sinks.'],
          ['`GANTRY_SIEM_AUDIT_EVENTS`', '`true` or `false`', 'Unset (`false`)', 'Also send audit log entries to environment sinks, except Defender, whatever their score. File names are not sent.'],
          ['`GANTRY_SIEM_ALLOW_RESTRICTED`', '`true` or `false`', 'Unset (`false`)', 'Allow export of restricted classifications. Read for every event. By default events are dropped if their classification is empty, unparseable, or restricted (TLP: `TLP:AMBER+STRICT` and above; PSPF: `PROTECTED` and above, or any caveat or dissemination group).'],
          ['`GANTRY_SINK_HOSTNAME`', 'String', 'Falls back to `HOSTNAME`, then `gantry`', 'Source host name in events. Non-printable characters removed, maximum 255 characters. In containers `HOSTNAME` is usually the container ID, so set this for a stable name.'],
        ]),
      },
      {
        id: 'sink-syslog',
        heading: 'CEF syslog sink',
        table: t(ENV_HEADERS, [
          ['`GANTRY_SYSLOG_ADDR`', '`udp://host:port`, `tcp://host:port`, `tls://host:port`, or `host:port` (UDP)', 'Unset', 'Enables the sink. The port is required. Invalid values log a warning and are skipped.'],
          ['`GANTRY_SYSLOG_CA_PEM`', 'PEM text (not a file path)', 'Unset', 'CA certificates for `tls://`. Required for `tls://`; without it every send fails.'],
          ['`GANTRY_SYSLOG_TLS_SERVER_NAME`', 'Host name', 'The host from `GANTRY_SYSLOG_ADDR`', 'TLS server name (SNI and verification).'],
        ]),
        code: {
          label: 'CEF over TLS syslog',
          language: 'bash',
          content: `GANTRY_SYSLOG_ADDR=tls://siem.corp.internal:6514
GANTRY_SYSLOG_CA_PEM="$(cat /etc/gantry/siem-ca.pem)"`,
        },
      },
      {
        id: 'sink-splunk',
        heading: 'Splunk HTTP Event Collector sink',
        table: t(ENV_HEADERS, [
          ['`GANTRY_SPLUNK_HEC_URL`', 'URL', 'Unset', 'Enables the sink.'],
          ['`GANTRY_SPLUNK_HEC_TOKEN`', 'String', 'Unset', 'HEC token.'],
          ['`GANTRY_SPLUNK_HEC_INDEX`', 'String', 'Unset', 'Target index.'],
          ['`GANTRY_SPLUNK_HEC_SOURCETYPE`', 'String', '`gantry:security`', 'Sourcetype. The `source` field is fixed to `gantry`.'],
        ]),
      },
      {
        id: 'sink-sentinel',
        heading: 'Microsoft Sentinel / Azure Monitor sink',
        table: t(ENV_HEADERS, [
          ['`GANTRY_SENTINEL_WEBHOOK_URL`', 'HTTPS URL', 'Unset', 'Enables the sink (Data Collection Endpoint/Rule URL).'],
          ['`GANTRY_SENTINEL_TOKEN`', 'String', 'Unset', 'Bearer token.'],
        ]),
      },
      {
        id: 'sink-elastic',
        heading: 'Elastic Common Schema sink',
        table: t(ENV_HEADERS, [
          ['`GANTRY_ELASTIC_URL`', 'URL', 'Unset', 'Elasticsearch/OpenSearch base. Events go to `<url>/_bulk`.'],
          ['`GANTRY_ELASTIC_NDJSON_PATH`', 'File path', 'Unset', 'Append ECS documents as NDJSON.'],
          ['`GANTRY_ELASTIC_INDEX`', 'String', '`logs-gantry.triage-default`', 'Index name.'],
          ['`GANTRY_ELASTIC_API_KEY`', 'String', 'Unset', 'API key.'],
        ]),
        bullets: ['The sink is created if either the URL or the NDJSON path is set; both can be used together.'],
        callout: {
          tone: 'warn',
          title: 'NDJSON paths from the environment are not confined',
          body: 'NDJSON paths given through the API are confined to the data directory (bare file names go under `<data-dir>/sinks/`). Paths given through `GANTRY_ELASTIC_NDJSON_PATH` are not. Make sure the path is not inside `gantry.db` or `filestore/`.',
        },
      },
      {
        id: 'sink-webhook',
        heading: 'Generic webhook sink',
        table: t(ENV_HEADERS, [
          ['`GANTRY_WEBHOOK_URL`', 'URL', 'Unset', 'Enables the sink. JSON `POST`.'],
          ['`GANTRY_WEBHOOK_SECRET`', '`Header-Name: value`, or a plain value', 'Unset', 'If it contains `:`, sent as that header; otherwise sent as `X-Gantry-Secret: <value>`.'],
        ]),
      },
      {
        id: 'sink-mde-indicators',
        heading: 'Microsoft Defender for Endpoint indicators sink',
        paragraphs: ['Pushes SHA-256 indicators to Defender for files that meet the minimum score.'],
        table: t(ENV_HEADERS, [
          ['`GANTRY_MDE_INDICATOR_PUSH`', '`true` or `false`', 'Unset (`false`)', 'Enables the sink.'],
          ['`GANTRY_MDE_TENANT_ID`, `GANTRY_MDE_CLIENT_ID`', 'See MDE cloud reputation', 'Unset', 'Required. If missing, a warning is logged and the sink is not created.'],
          ['`GANTRY_MDE_CLIENT_SECRET`', 'See MDE cloud reputation', 'Unset', 'Read when sending, not at start-up.'],
          ['`GANTRY_MDE_API_URL`, `GANTRY_MDE_TOKEN_URL`', 'See MDE cloud reputation', 'See MDE cloud reputation', 'API and token endpoints.'],
          ['`GANTRY_MDE_INDICATOR_ACTION`', '`Audit`, `Warn`, `Block`, `BlockAndRemediate` (case, `_`, `-` and spaces ignored)', '`Block`', 'Indicator action. Invalid values log a warning and use `Block`.'],
          ['`GANTRY_MDE_INDICATOR_EXPIRATION_DAYS`', 'Unsigned integer', '`90`', 'Indicator lifetime.'],
          ['`GANTRY_MDE_INDICATOR_MIN_SCORE`', 'Signed integer', '`GANTRY_SIEM_MIN_SCORE` if set, else `500`', 'Minimum score to push.'],
        ]),
      },
      {
        id: 'named-secrets',
        heading: 'Secrets referenced by name (`*_env` fields)',
        paragraphs: [
          'Some database settings hold the name of an environment variable rather than the secret itself. The variable must be set in the Gantry process environment, and the name must match the pattern below or the setting is rejected when saved. The prefixes stop a stored setting from reading unrelated secrets such as `GANTRY_ADMIN_PASSWORD`. Examples: `GANTRY_OIDC_CLIENT_SECRET=...`, `GANTRY_MFT_S3_SECRET=...`, `GANTRY_MDE_PROD_SECRET=...`.',
        ],
        table: {
          headers: ['Setting', 'Field', 'Allowed variable names', 'Where configured', 'Read when'],
          rows: [
            {
              cells: ['OIDC/SSO provider client secret', '`client_secret_env`', '`GANTRY_OIDC_` followed by at least one of `A-Z 0-9 _`; at most 128 characters', 'Users → Single sign-on, or `PUT /api/v4/auth/sso/providers/{id}`', 'Each OIDC callback. Missing or empty: no `client_secret` is sent.'],
              actionLabel: 'Transfers',
              actionTo: '/transfers',
            },
            {
              cells: ['MFT connector secret (SFTP, SMB, S3, SharePoint)', '`mft_config.secret_env`', '`GANTRY_MFT_` followed by at least one of `A-Z 0-9 _`; at most 128 characters', '`PUT /api/v4/transfer/connectors/{id}`', 'Each connector run. Missing: run fails with `Required MFT secret environment variable \'<name>\' is not set`.'],
              actionLabel: 'Transfers',
              actionTo: '/transfers',
            },
            {
              cells: ['MDE indicator sink (API-created)', '`client_secret_env`', '`GANTRY_MDE_` followed by at least one of `A-Z 0-9 _`; at most 64 characters. Default `GANTRY_MDE_CLIENT_SECRET`', 'Status → Connections → Add destination, or `POST /api/v4/system/sinks`', 'Each push. When a sink reads its secret from the environment, its `token_url` must be `https://`.'],
              actionLabel: 'Status',
              actionTo: '/status',
            },
          ],
        },
      },
      {
        id: 'standard-env',
        heading: 'Standard and third-party environment variables',
        table: t(
          ['Variable', 'Read by', 'Effect'],
          [
            ['`RUST_LOG`', 'Server log set-up; passed to sandbox workers', 'Overrides `GANTRY_LOG_LEVEL` when valid.'],
            ['`HOSTNAME`', 'SIEM sinks', 'Fallback for `GANTRY_SINK_HOSTNAME`.'],
            ['`PATH`', 'Tools for connectors (`sftp`, `smbclient`) and Defender; passed to sandbox workers', 'Normal search path.'],
            ['`TMPDIR`, `TEMP`, `TMP`', 'Standard library temporary directory; passed to CDR workers', 'Location of temporary files (for example SMB connector credential files and CDR work directories).'],
          ],
        ),
        bullets: [
          '`HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` are not dependable: some connections use them and others ignore them on purpose. Set `GANTRY_OUTBOUND_PROXY` instead; then all of them are ignored.',
        ],
      },
      {
        id: 'tooling-env',
        heading: 'Developer and test tooling variables',
        paragraphs: [
          'These are not read by the Gantry server. The Vite development server (`frontend/vite.config.ts`) listens on port `5173` and proxies `/api` (including WebSockets) to `http://127.0.0.1:8080`; these values are fixed in the file.',
        ],
        table: t(
          ['Variable', 'Used by', 'Default', 'Purpose'],
          [
            ['`GANTRY_USER`', '`scripts/cdr-gauntlet.py`', '`admin`', 'Username when `--user` is not given.'],
            ['`GANTRY_PASSWORD`', '`scripts/cdr-gauntlet.py`', 'Empty', 'Password when `--password` is not given.'],
            ['`GANTRY_API_KEY`', '`scripts/cdr-gauntlet.py`; examples in `README.md`', 'Unset', 'Bearer API key (`--api-key` default).'],
            ['`GANTRY_BENCH_PYPDF_MEM_MB`', '`scripts/benchmark-suite.py`', '`1024`', 'Memory guard for the pypdf comparison.'],
            ['`GANTRY_BENCH_PYPDF_TIMEOUT_S`', '`scripts/benchmark-suite.py`', '`120`', 'Timeout for the pypdf comparison.'],
            ['`GANTRY_E2E_BASE_URL`', '`frontend/playwright.config.ts`', '`http://127.0.0.1:18095`', 'Base URL for browser tests.'],
            ['`PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH`', '`frontend/playwright.config.ts`', 'Unset', 'Chromium binary for tests.'],
            ['`CI`', '`frontend/playwright.config.ts`', 'Unset', 'When set, one retry per test.'],
          ],
        ),
      },
      {
        id: 'full-reference-integrations',
        heading: 'Full Markdown reference',
        table: {
          headers: ['Document', 'What it adds'],
          rows: [
            {
              cells: ['`docs/reference/CONFIGURATION.md` on GitHub', 'Source-code references for every option, and the complete option index.'],
              actionLabel: 'Open on GitHub',
              actionTo: CONFIG_MD,
            },
            {
              cells: ['Configuration reference', 'Core server, first boot, TLS, authentication, encryption, sandbox, data directory, container and example configurations.'],
              actionLabel: 'Previous page',
              actionTo: '/docs/configuration',
            },
          ],
        },
      },
    ],
  },
];
