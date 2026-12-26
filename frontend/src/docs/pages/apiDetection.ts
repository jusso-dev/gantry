import type { DocPage } from '../types';

const GITHUB_API_REFERENCE =
  'https://github.com/yumaitau/gantry/blob/main/docs/reference/API_REFERENCE.md';
const GITHUB_DETECTION_REFERENCE =
  'https://github.com/yumaitau/gantry/blob/main/docs/reference/DETECTION_REFERENCE.md';
const GITHUB_CONFIGURATION_REFERENCE =
  'https://github.com/yumaitau/gantry/blob/main/docs/reference/CONFIGURATION.md';

export const PAGES: DocPage[] = [
  {
    slug: 'api',
    group: 'Reference',
    title: 'API overview',
    summary:
      'How to authenticate to the Gantry API, the conventions every endpoint follows, and the key endpoints in each group. Gantry exposes 169 method and path pairs; the full Markdown reference on GitHub documents every one.',
    sections: [
      {
        id: 'interfaces',
        heading: 'Network interfaces',
        paragraphs: [
          'The Gantry server exposes the REST API, the WebSocket streams and the embedded web console on one HTTP listener. The ICAP server and the SMTP email gateway listen on their own sockets and are off unless configured.',
        ],
        table: {
          headers: ['Interface', 'Configured by', 'Default', 'Notes'],
          rows: [
            {
              cells: [
                'HTTP API, WebSockets, web console',
                '`--bind` / `GANTRY_BIND`',
                '`127.0.0.1:8080`',
                'Plain HTTP unless TLS is configured.',
              ],
            },
            {
              cells: [
                'HTTPS on the same bind',
                '`GANTRY_TLS_CERT` + `GANTRY_TLS_KEY`',
                'off',
                'PEM files. TLS 1.2 and 1.3.',
              ],
            },
            {
              cells: [
                'Mutual TLS',
                '`GANTRY_TLS_CLIENT_CA`',
                'off',
                'Requires a client certificate signed by this CA. The certificate is not mapped to a Gantry user; normal API authentication still applies.',
              ],
            },
            {
              cells: [
                'ICAP / ICAPS',
                '`GANTRY_ICAP_BIND` (+ `GANTRY_ICAP_TLS_CERT` / `GANTRY_ICAP_TLS_KEY`)',
                'off',
                'No default port. 1344 and 11344 appear only as examples.',
              ],
            },
            {
              cells: ['SMTP gateway', '`GANTRY_SMTP_BIND`', 'off', 'No default port.'],
            },
          ],
        },
      },
      {
        id: 'path-families',
        heading: 'Path families',
        table: {
          headers: ['Prefix', 'Purpose', 'Auth model'],
          rows: [
            {
              cells: [
                '`/api/v4/*`',
                'Main REST API (Assemblyline v4-compatible envelope)',
                'Session cookie or API key; a few routes are public',
              ],
            },
            {
              cells: [
                '`/api/v4/public/share/{token}*`',
                'External share links and dropboxes',
                'Share token, plus passphrase if one is set',
              ],
            },
            {
              cells: [
                '`/api/v1/service/*`',
                'External analysis service workers',
                'Worker service key or an admin API key with `E`',
              ],
            },
            {
              cells: ['`/api/v4/mcp`', 'MCP JSON-RPC 2.0 server', 'Session cookie or API key'],
            },
            {
              cells: [
                '`/api/v4/ws/*`',
                'WebSocket streams',
                'Session cookie or API key, plus an Origin check',
              ],
            },
            {
              cells: [
                '`/healthz`, `/readyz`, `/metrics`',
                'Probes and Prometheus metrics',
                'None (`/metrics` is admin-only by default)',
              ],
            },
            {
              cells: ['Anything else', 'Embedded web console (single-page app)', 'None'],
            },
          ],
        },
      },
      {
        id: 'credentials',
        heading: 'Authentication: credential types',
        paragraphs: [
          'Sessions last 24 hours with no sliding renewal. The cookie is `gantry_session=<token>; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400`, with `Secure` added when `GANTRY_COOKIE_SECURE=true` or the request carries `X-Forwarded-Proto: https`. Only a SHA-256 hash of the token is stored.',
          'API keys are `gnt_` followed by 48 hex characters. Each key belongs to one user and carries an ACL list. The raw key is shown once when it is created and cannot be retrieved later. Keys created through the API do not expire. Only a SHA-256 hash is stored.',
        ],
        table: {
          headers: ['Credential', 'How to send it', 'Obtained from'],
          rows: [
            {
              cells: [
                'Session cookie',
                '`Cookie: gantry_session=<token>`',
                '`POST /api/v4/auth/login` (or the OIDC callback, or MFA verify, which rotates it)',
              ],
            },
            {
              cells: [
                'API key with username',
                '`X-User: <username>` and `X-Apikey: <key>`',
                '`POST /api/v4/auth/apikey`, or Account → API keys in the console',
              ],
              actionLabel: 'Account',
              actionTo: '/account',
            },
            {
              cells: [
                'API key as bearer token',
                '`Authorization: Bearer <key>`',
                '`POST /api/v4/auth/apikey`, or Account → API keys in the console',
              ],
            },
            {
              cells: [
                'Worker service key',
                '`X-Service-Key: <secret>` or `Authorization: Bearer <secret>`',
                '`GANTRY_SERVICE_API_KEY` in the server configuration. Worker endpoints only.',
              ],
            },
          ],
        },
      },
      {
        id: 'resolution-order',
        heading: 'How the caller is identified',
        paragraphs: [
          'The server checks credentials in this order. The first matching branch decides the outcome; later branches are never tried, so a bad API key header is not rescued by a valid cookie.',
        ],
        bullets: [
          'No-auth mode (`--no-auth` / `GANTRY_NO_AUTH=true`): every request is the `admin` user. For local development only.',
          '`X-User` or `X-Apikey` present: both must be present and valid for an active user, otherwise `401 Invalid X-User / X-Apikey credentials`.',
          '`Authorization` present: it must be `Bearer <key>` for a valid key of an active user, otherwise `401 Invalid Authorization credential`. `Basic` and other schemes fail.',
          '`X-Service-Key` present on a user endpoint: `401 X-Service-Key cannot be used for user authentication`.',
          '`gantry_session` cookie: the session must exist and be unexpired. A disabled user gets `401 User account is disabled`.',
          'Nothing matched: `401 Authentication required`.',
        ],
      },
      {
        id: 'api-key-acls',
        heading: 'API key ACLs',
        paragraphs: [
          'The ACL check runs before the handler, based on the HTTP method. Session-cookie and no-auth callers have no ACL restrictions.',
        ],
        table: {
          headers: ['ACL', 'Meaning'],
          rows: [
            { cells: ['`R`', 'Read. Required for `GET`, `HEAD` and `OPTIONS` requests.'] },
            {
              cells: [
                '`W`',
                'Write. Required for `POST`, `PUT`, `DELETE` and `PATCH`. `W` does not imply `R`: a key with only `W` cannot make `GET` requests.',
              ],
            },
            {
              cells: [
                '`E`',
                'Extended (administrator). Satisfies `R` and `W`. Required, together with an admin account, for any admin endpoint called with an API key.',
              ],
            },
            {
              cells: [
                '`C`',
                'Treated exactly like `E` everywhere in the code. Its intended meaning is not evident from the code.',
              ],
            },
          ],
        },
        callout: {
          tone: 'tip',
          title: 'Failure messages',
          body: 'A missing ACL gives `403 API key \'<name>\' lacks required \'<R|W>\' ACL for <METHOD> requests`. An admin endpoint called with a key that lacks `E` gives `403 API key lacks required \'E\' (extended/admin) ACL`. An empty ACL list allows nothing.',
        },
      },
      {
        id: 'access-levels',
        heading: 'Access levels and roles',
        paragraphs: [
          'Each endpoint in the tables below states its access level. Roles are free-form strings on the user record; only `approver` and `auditor` are checked by the code. Admin rights come from the account’s administrator flag, not from a role.',
        ],
        table: {
          headers: ['Access level', 'Who passes'],
          rows: [
            {
              cells: [
                'User',
                'Any signed-in active user, with the method ACL check for API keys. Some handlers add owner, role or classification checks.',
              ],
            },
            {
              cells: [
                'Admin',
                'A user with the administrator flag. An API-key caller must also hold `E` or `C`. Failure: `403 Administrator privileges required`.',
              ],
            },
            {
              cells: [
                'Worker',
                'No-auth mode; `X-Service-Key` (or Bearer) equal to `GANTRY_SERVICE_API_KEY`; or an admin API key with `E`. Never a session cookie.',
              ],
            },
            { cells: ['None', 'No authentication required.'] },
            {
              cells: [
                'Role `approver`',
                'May review (approve, reject, remediate) quarantined transfers and see all quarantine items.',
              ],
            },
            {
              cells: [
                'Role `auditor`',
                'May see all quarantine items and all shares. With the highest clearance, may also read, verify and export the audit log.',
              ],
            },
          ],
        },
      },
      {
        id: 'mfa-bootstrap',
        heading: 'MFA, password policy, bootstrap admin and login throttling',
        bullets: [
          'TOTP MFA is per user. When it is on, `POST /api/v4/auth/login` needs `totp_code` or `recovery_code`. Enrolment endpoints accept the session cookie only; API keys are rejected.',
          'With `GANTRY_REQUIRE_MFA=true`, a second factor is needed for reviewing transfers, every change that only administrators may make, and creating API keys for administrators and approvers. With single sign-on, it counts if the provider says so in its token (`amr`) or has `enforces_mfa` on. For an API key, its owner must have two-factor authentication. No code is asked for at the time of the change.',
          '`GANTRY_ISM_PASSWORD_POLICY=true` enforces ISM-0421 passphrase complexity (14 or more characters, or 10 or more with three of the four character classes) when a password is set.',
          'Bootstrap administrator: on a new datastore the server creates `admin`. If `GANTRY_ADMIN_PASSWORD` is set it is used (on a non-loopback bind the value `gantry-admin` is refused). If it is unset on a loopback bind, a random password is written once to `bootstrap-admin-password.txt` in the data directory. If it is unset on any other bind, the server refuses to start.',
          'Login throttling, per 5-minute window: 60 failed attempts per IP (1,000 with the right ones), 15 per IP and username, and 5 MFA code attempts per IP and username. Throttled logins return `401 Too many failed login attempts; please wait before retrying` (401, not 429).',
        ],
        code: {
          label: 'Authenticate with a session cookie or an API key',
          language: 'bash',
          content: `# Session login (stores the cookie in a jar)
curl -sS -c jar.txt -H 'Content-Type: application/json' \\
  -d '{"user":"alice","password":"<password>"}' "$GANTRY/api/v4/auth/login"
curl -sS -b jar.txt "$GANTRY/api/v4/user/whoami"

# API key with username
curl -sS -H "X-User: $GANTRY_USER" -H "X-Apikey: $GANTRY_APIKEY" "$GANTRY/api/v4/submission?rows=10"

# API key as bearer token
curl -sS -H "Authorization: Bearer $GANTRY_APIKEY" "$GANTRY/api/v4/alert?rows=10"`,
        },
      },
      {
        id: 'envelope',
        heading: 'Response envelope',
        paragraphs: [
          'Almost every JSON endpoint wraps its result in the Assemblyline v4 envelope. `api_status_code` repeats the HTTP status and `api_error_message` is empty on success.',
          'Not enveloped: `/healthz`, `/readyz`, `/metrics`, `/api/v4/openapi.json`, `/api/v4/mcp` (JSON-RPC objects), WebSocket frames, every binary download (file, disarm, CDR binary output, quarantine and share downloads, worker file download, CSV and NDJSON exports) and OIDC redirects.',
        ],
        code: {
          label: 'Envelope shape',
          language: 'json',
          content: `{
  "api_response": <payload>,
  "api_error_message": "",
  "api_server_version": "0.1.0",
  "api_status_code": 200
}`,
        },
      },
      {
        id: 'errors',
        heading: 'Errors',
        paragraphs: [
          'Handler errors use the same envelope with `api_response: null`. For any 5xx the message is replaced with `Internal server error`; the real message is only logged. Queue-full and scan timeouts also surface as 500.',
          'A setting that Gantry does not know, in a body, a form, or the address, is refused with 400, and so is a value that it cannot read. The message names it: `There is no setting called clasification here. Nothing was done.` Fields that Gantry fills in itself, such as `id` or `updated`, are accepted and ignored, so what a `GET` returned can be changed and sent back.',
          'Requests that cannot be read get the envelope too: 415 when `Content-Type` is not `application/json`, 413 when the body is over the route limit, and otherwise 400. Only the external worker API answers in plain text, with 422 for a body of the wrong shape.',
        ],
        table: {
          headers: ['Status', 'Typical cause'],
          rows: [
            { cells: ['400', 'Bad request, invalid query, invalid classification, invalid JSON payload'] },
            { cells: ['401', 'Missing or invalid credentials, disabled account, login throttled'] },
            {
              cells: [
                '403',
                'Missing ACL or admin rights, `Insufficient classification clearance`, CSRF rejection',
              ],
            },
            {
              cells: [
                '404',
                'Not found. Some lookups return 404 for objects above your clearance so you cannot tell hidden from missing.',
              ],
            },
            { cells: ['408', '`Request timed out`'] },
            { cells: ['409', 'Conflict, for example creating a signature or workflow whose ID already exists'] },
            { cells: ['413', 'Payload too large, including files over the engine `max_file_size`'] },
            { cells: ['429', 'API rate limit, or too many WebSocket connections'] },
            { cells: ['500', 'Internal error (message hidden)'] },
          ],
        },
      },
      {
        id: 'limits',
        heading: 'Request limits and timeouts',
        table: {
          headers: ['Limit', 'Value', 'Applies to'],
          rows: [
            { cells: ['Default request body', '1 MiB', 'Every route not listed below'] },
            {
              cells: [
                'Upload routes',
                '100 MiB',
                '`/submit`, `/ingest`, `/cdr/protect`, `/gatekeeper/evaluate`, `/dlp/scan`, `/sbom/assess`, `/feeds/import`, `/transfer/submit`, `/diode/ingest`, `/gatekeeper/structured/*`, public share upload, worker file routes',
              ],
            },
            { cells: ['Login body', '8 KiB', '`POST /api/v4/auth/login`'] },
            { cells: ['Request time', '15 s', 'Paths starting `/api/v4/auth/` or `/api/v4/user/`'] },
            { cells: ['Request time', '275 s, and more if `--max-file-mib` is larger', 'All other `/api/` paths'] },
            {
              cells: [
                'Request time',
                'none',
                '`/api/v4/ws/*`, `/healthz`, `/readyz`, `/metrics`, static files',
              ],
            },
          ],
        },
      },
      {
        id: 'rate-limit-csrf',
        heading: 'Rate limiting, CSRF, CORS and security headers',
        bullets: [
          'Rate limit: `GANTRY_API_RATE_LIMIT_RPM` requests per 60 seconds for each client address (default `600`; `0` disables it). It covers `/api/*` except `/api/v4/ws/*`, plus `/metrics` and `/readyz`. Behind a reverse proxy, all clients share one limit unless `GANTRY_TRUSTED_PROXIES` names the proxy. Responses carry `X-RateLimit-Limit`, `X-RateLimit-Remaining` and `X-RateLimit-Reset`; over the limit you get 429 with `Retry-After`.',
          'CSRF: a state-changing request that uses the session cookie (or no-auth mode) and no explicit token must have an `Origin` equal to the server’s own host or listed in `GANTRY_CORS_ORIGINS`. Otherwise: `403 Cross-origin state-changing request rejected by CSRF protection`. Requests with no `Origin` header are not rejected. API-key and Bearer requests are exempt.',
          'CORS: `GANTRY_CORS_ORIGINS` is a comma-separated allowlist. Empty (the default) means same-origin only. Headers outside the allowed list, such as `X-File-Password`, cannot be sent cross-origin from a browser.',
          'Every response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a restrictive `Permissions-Policy` and a `Content-Security-Policy`. `Strict-Transport-Security` is added only when `GANTRY_COOKIE_SECURE=true`.',
          'Trailing slashes are trimmed before routing, so `/api/v4/submit` and `/api/v4/submit/` are the same. An unknown path under `/api` returns an enveloped `404 API endpoint not found: <path>`.',
        ],
      },
      {
        id: 'pagination',
        heading: 'Pagination, search and timestamps',
        paragraphs: [
          'Search and list endpoints return a `SearchResult`. `offset` (default 0) and `rows` set the window; defaults and caps differ per endpoint, and values above the cap are clamped rather than rejected. `query` (or `q` where accepted) uses the Lucene-like query language; `sort` takes `field asc|desc` clauses. Rows above your clearance are removed and `total` counts only visible rows.',
          'Some admin lists (Gatekeeper profiles, DLP policies, quarantine, shares) return `{ "items": [...], "total": n }` without paging. Timestamps are RFC 3339 strings in UTC.',
        ],
        code: {
          label: 'SearchResult shape',
          language: 'json',
          content: `{ "items": [ ... ], "total": 123, "offset": 0, "rows": 25, "facets": { "<field>": { "<value>": 4 } } }`,
        },
      },
      {
        id: 'classification',
        heading: 'Classification enforcement',
        bullets: [
          '`GANTRY_CLASSIFICATION_PRESET` selects the marking scheme: `tlp` (default: `TLP:CLEAR` to `TLP:RED`) or `au_pspf_ism` (aliases `au-pspf-ism`, `pspf`, `ism`, `au`). The preset is fixed per datastore. `GET /api/v4/system/classification` returns the active definition.',
          'Lists and searches silently drop items above your clearance. Point lookups return either `403 Insufficient classification clearance` or a uniform 404, depending on the endpoint.',
          'Writes that accept a `classification` normalise it: empty means the unrestricted level, an invalid marking gives 400, and a marking above your clearance gives 403.',
          'Restricted markings are never sent to external services (MetaDefender, VirusTotal, CAPE, TIP connectors, and SIEM sinks unless `GANTRY_SIEM_ALLOW_RESTRICTED=true`). Restricted means empty or unparsable, at or above `TLP:AMBER+STRICT` or `PROTECTED`, or carrying any caveat or group.',
          'Only `POST /api/v4/transfer/submit` honours `Idempotency-Key` (24-hour retention). No other endpoint deduplicates retries.',
          'Security-relevant actions are written to a SHA-256 hash-chained audit log, readable through `/api/v4/system/audit*`.',
        ],
      },
      {
        id: 'ep-auth',
        heading: 'Endpoints: sign-in, sessions, API keys and MFA',
        table: {
          headers: ['Method', 'Path', 'What it does', 'Access'],
          rows: [
            {
              cells: [
                'GET',
                '`/api/v4/user/whoami`',
                'Current user, classification definition and UI constants. The console calls this on start-up.',
                'User',
              ],
            },
            {
              cells: [
                'POST',
                '`/api/v4/auth/login`',
                'Verifies username and password (and TOTP or recovery code when MFA is on), creates a session and sets the cookie.',
                'None',
              ],
            },
            { cells: ['POST', '`/api/v4/auth/logout`', 'Deletes the session and clears the cookie.', 'None'] },
            {
              cells: [
                'POST',
                '`/api/v4/auth/apikey`',
                'Creates an API key for the caller. The raw key is returned once. A name already in use returns 409.',
                'User',
              ],
            },
            { cells: ['DELETE', '`/api/v4/auth/apikey/{name}`', 'Revokes one of the caller’s keys.', 'User'] },
            { cells: ['GET', '`/api/v4/auth/mfa/status`', 'Caller’s MFA enrolment status (`enabled`, `pending`, `enrolled_at`, `recovery_codes_remaining`).', 'User'] },
            {
              cells: [
                'POST',
                '`/api/v4/auth/mfa/enroll`',
                'Starts enrolment: new secret and 8 recovery codes, MFA stays off until verified.',
                'User (session cookie only)',
              ],
            },
            {
              cells: [
                'POST',
                '`/api/v4/auth/mfa/verify`',
                'Confirms enrolment with a TOTP code, switches MFA on and rotates the session cookie.',
                'User (session cookie only)',
              ],
            },
            {
              cells: [
                'POST',
                '`/api/v4/auth/mfa/disable`',
                'Turns MFA off (password plus a TOTP or recovery code), or deletes a pending enrolment.',
                'User (session cookie only)',
              ],
            },
          ],
        },
      },
      {
        id: 'ep-users',
        heading: 'Endpoints: users',
        table: {
          headers: ['Method', 'Path', 'What it does', 'Access'],
          rows: [
            { cells: ['GET', '`/api/v4/user/list`', 'List all users.', 'Admin'] },
            { cells: ['GET', '`/api/v4/user/{username}`', 'Fetch one user.', 'Self or admin'] },
            {
              cells: [
                'POST',
                '`/api/v4/user/{username}`',
                'Create a user (admin only) or update an existing user. With `create_only: true`, an existing name returns 409 instead of updating. With `must_change_password: true`, the user has to choose a new password before anything else.',
                'Self or admin',
              ],
            },
            { cells: ['DELETE', '`/api/v4/user/{username}`', 'Delete a user permanently.', 'Admin'] },
            {
              cells: [
                'DELETE',
                '`/api/v4/user/{username}/mfa`',
                'Reset a locked-out user’s TOTP enrolment.',
                'Admin',
              ],
            },
            {
              cells: [
                'GET / POST',
                '`/api/v4/user/settings/{username}`',
                'Read or replace a user’s settings.',
                'Self or admin',
              ],
            },
          ],
        },
      },
      {
        id: 'ep-submit',
        heading: 'Endpoints: submit, ingest and submissions',
        table: {
          headers: ['Method', 'Path', 'What it does', 'Access'],
          rows: [
            {
              cells: [
                'POST',
                '`/api/v4/submit`',
                'Asynchronous analysis of uploaded files, a stored file by SHA-256, inline text or a URL. Returns at once with `state: "submitted"`.',
                'User',
              ],
            },
            {
              cells: [
                'POST',
                '`/api/v4/ingest`',
                'Synchronous fast-path scan for gateways. Returns a flat Strelka-style event; can run CDR or a Gatekeeper profile.',
                'User',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/submission`',
                'Search and page through submissions (default 25 rows, cap 500).',
                'User',
              ],
            },
            { cells: ['GET', '`/api/v4/submission/{sid}`', 'One submission.', 'User'] },
            {
              cells: [
                'GET',
                '`/api/v4/submission/full/{sid}`',
                'Full report: files, results, errors, tree and summary.',
                'User',
              ],
            },
            { cells: ['GET', '`/api/v4/submission/tree/{sid}`', 'Extraction tree.', 'User'] },
            {
              cells: [
                'GET',
                '`/api/v4/submission/summary/{sid}`',
                'Aggregated heuristics, ATT&CK matrix and tags.',
                'User',
              ],
            },
            {
              cells: [
                'POST',
                '`/api/v4/submission/{sid}/resubmit`',
                'New submission for the same root files, linked to the original.',
                'User',
              ],
            },
            {
              cells: [
                'DELETE',
                '`/api/v4/submission/{sid}`',
                'Cancels any in-flight analysis and deletes the submission. Results, file rows and blobs are kept.',
                'Owner or admin',
              ],
            },
          ],
        },
      },
      {
        id: 'ep-files',
        heading: 'Endpoints: files and results',
        table: {
          headers: ['Method', 'Path', 'What it does', 'Access'],
          rows: [
            { cells: ['GET', '`/api/v4/file/info/{sha256}`', 'File metadata and hashes.', 'User'] },
            {
              cells: [
                'GET',
                '`/api/v4/file/result/{sha256}`',
                'All analysis for one file across every submission.',
                'User',
              ],
            },
            { cells: ['GET', '`/api/v4/file/hex/{sha256}`', 'Hex view (up to 65,536 bytes per call).', 'User'] },
            { cells: ['GET', '`/api/v4/file/strings/{sha256}`', 'Extracted strings (scans up to 4 MiB).', 'User'] },
            {
              cells: [
                'GET',
                '`/api/v4/file/download/{sha256}`',
                'Download the raw file, or a ZIP or CaRT wrapper.',
                'User',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/file/disarm/{sha256}/info`',
                'Run CDR on a stored file and return the report only.',
                'User',
              ],
            },
            { cells: ['GET', '`/api/v4/file/disarm/{sha256}`', 'Download the sanitised file.', 'User'] },
            { cells: ['GET', '`/api/v4/result/{key}`', 'One service result.', 'User'] },
            { cells: ['GET', '`/api/v4/error/{key}`', 'One service error.', 'User'] },
            {
              cells: [
                'GET',
                '`/api/v4/hash_search/{hash}`',
                'Look up a hash across files, badlist, safelist and submissions.',
                'User',
              ],
            },
            { cells: ['GET', '`/api/v4/ontology/submission/{sid}`', 'Ontology export for a submission.', 'User'] },
          ],
        },
      },
      {
        id: 'ep-alerts',
        heading: 'Endpoints: alerts and workflows',
        table: {
          headers: ['Method', 'Path', 'What it does', 'Access'],
          rows: [
            { cells: ['GET', '`/api/v4/alert`', 'Search alerts with a query and convenience filters.', 'User'] },
            { cells: ['GET', '`/api/v4/alert/statistics`', 'Dashboard counts over visible alerts.', 'User'] },
            { cells: ['GET', '`/api/v4/alert/{alert_id}`', 'One alert.', 'User'] },
            {
              cells: [
                'POST',
                '`/api/v4/alert/status/{alert_id}`, `/alert/priority/{alert_id}`, `/alert/ownership/{alert_id}`',
                'Set triage status, set priority, or claim ownership.',
                'User',
              ],
            },
            {
              cells: [
                'POST / DELETE',
                '`/api/v4/alert/label/{alert_id}`, `/alert/label/{alert_id}/{label}`',
                'Add or remove labels.',
                'User',
              ],
            },
            {
              cells: [
                'PUT / POST',
                '`/api/v4/alert/verdict/{alert_id}/{verdict}`',
                'Record your verdict vote on the alert and its submission. Votes do not change the score.',
                'User',
              ],
            },
            {
              cells: [
                'POST',
                '`/api/v4/alert/batch`',
                'Apply one action to up to 200 alerts.',
                'User',
              ],
            },
            { cells: ['GET', '`/api/v4/workflow`, `/api/v4/workflow/{id}`', 'List, search or fetch workflows.', 'User'] },
            {
              cells: [
                'POST / PUT / DELETE',
                '`/api/v4/workflow`, `/api/v4/workflow/{id}`',
                'Create, partly update or delete a workflow.',
                'Admin',
              ],
            },
            {
              cells: [
                'POST',
                '`/api/v4/workflow/{id}/run`',
                'Run a workflow retroactively against existing alerts (ignores `enabled`).',
                'Admin',
              ],
            },
          ],
        },
      },
      {
        id: 'ep-detection',
        heading: 'Endpoints: search, services, signatures, heuristics, badlist and safelist',
        table: {
          headers: ['Method', 'Path', 'What it does', 'Access'],
          rows: [
            { cells: ['GET', '`/api/v4/search/fields`', 'Searchable fields of every index.', 'User'] },
            {
              cells: [
                'GET',
                '`/api/v4/search/{index}`',
                'Lucene search of one index (`alert`, `badlist`, `error`, `file`, `heuristic`, `result`, `safelist`, `signature`, `submission`, `workflow`) or `all`. `all` swallows per-index query errors and returns zero results.',
                'User',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/service/all`, `/service/{name}`, `/service/constants`',
                'Service specs and UI picker constants.',
                'User',
              ],
            },
            {
              cells: [
                'PUT',
                '`/api/v4/service/{name}`',
                'Change `enabled`, `timeout`, `accepts`, `rejects`, `stage`, `disable_cache`, `config` or `submission_params`. Kept across restarts.',
                'Admin',
              ],
            },
            { cells: ['GET', '`/api/v4/signature`, `/signature/{id}`', 'Search or fetch signatures.', 'User'] },
            {
              cells: [
                'POST',
                '`/api/v4/signature`',
                'Create a signature (create only; 409 if the ID exists).',
                'Admin',
              ],
            },
            {
              cells: [
                'PUT / DELETE',
                '`/api/v4/signature/{id}`, `/signature/change_status/{id}/{status}`',
                'Edit, change status (`DEPLOYED`, `NOISY`, `DISABLED`) or delete a signature.',
                'Admin',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/heuristic`, `/heuristic/{id}`',
                'Search or fetch heuristics. Read-only; there is no endpoint to change a heuristic.',
                'User',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/badlist`, `/badlist/{id}`, `/safelist`, `/safelist/{id}`',
                'Search or fetch list entries.',
                'User',
              ],
            },
            {
              cells: [
                'POST / PUT / DELETE',
                '`/api/v4/badlist`, `/badlist/enable/{id}`, `/badlist/{id}` (and the same under `/safelist`)',
                'Add or merge an entry, turn it on or off, or delete it.',
                'Admin',
              ],
            },
          ],
        },
      },
      {
        id: 'ep-cdr-gatekeeper',
        heading: 'Endpoints: CDR, Gatekeeper, DLP and SBOM',
        table: {
          headers: ['Method', 'Path', 'What it does', 'Access'],
          rows: [
            {
              cells: [
                'GET',
                '`/api/v4/cdr/catalogue`',
                'The fixed catalogue of numeric CDR item IDs.',
                'User',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/cdr/policy`, `/cdr/policy/{name}`',
                'List or fetch CDR policies (built-ins `default`, `strict`, `permissive`).',
                'User',
              ],
            },
            {
              cells: [
                'PUT / DELETE / POST',
                '`/api/v4/cdr/policy/{name}`, `/cdr/policy/{name}/reset`',
                'Create or partly update, delete a custom policy, or reset a built-in to its factory preset.',
                'Admin',
              ],
            },
            {
              cells: [
                'POST',
                '`/api/v4/cdr/protect`',
                'Synchronous CDR of one file. Returns a JSON report, an XML report, or the sanitised file (`response_mode=binary`).',
                'User',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/gatekeeper/profile`, `/gatekeeper/profile/{name}`',
                'List or fetch Gatekeeper profiles.',
                'User',
              ],
            },
            {
              cells: [
                'PUT / DELETE',
                '`/api/v4/gatekeeper/profile/{name}`',
                'Create, partly update or delete a profile.',
                'Admin',
              ],
            },
            {
              cells: [
                'POST',
                '`/api/v4/gatekeeper/evaluate`',
                'Run a file through the five-stage Gatekeeper pipeline and return `allow`, `sanitize`, `quarantine` or `block`.',
                'User',
              ],
            },
            {
              cells: [
                'GET / PUT / DELETE',
                '`/api/v4/dlp/policy`, `/dlp/policy/{name}`',
                'List DLP presets and stored policies; create or fully replace, or delete, a policy (writes are admin-only).',
                'User / Admin',
              ],
            },
            { cells: ['POST', '`/api/v4/dlp/scan`', 'On-demand DLP scan with optional redaction.', 'User'] },
            {
              cells: [
                'POST',
                '`/api/v4/sbom/assess`',
                'Build a CycloneDX 1.5 SBOM and match components against offline vulnerability data.',
                'User',
              ],
            },
            {
              cells: [
                'POST',
                '`/api/v4/gatekeeper/structured/validate`, `/gatekeeper/structured/sanitize`',
                'Validate (and optionally rebuild canonically) an XML, JSON or fixed-layout CSV payload against an allow-list rule.',
                'User',
              ],
            },
          ],
        },
      },
      {
        id: 'ep-intel',
        heading: 'Endpoints: feeds, threat intelligence, TIP and STIX',
        table: {
          headers: ['Method', 'Path', 'What it does', 'Access'],
          rows: [
            {
              cells: [
                'POST',
                '`/api/v4/feeds/import`',
                'Import a feed you supply in the body (`kind`: `malware_bazaar_sha256`, `threat_fox_ioc`, `yara_ruleset`, `osv_advisory_bundle`, `stix2`; text in `data`). OSV bundles are validated only, not stored.',
                'Admin',
              ],
            },
            {
              cells: [
                'POST',
                '`/api/v4/intel/ioc`',
                'Reputation of an IP, domain, URL or hash: local badlist, cache, TIP connectors, then MetaDefender Cloud, with egress guardrails.',
                'User',
              ],
            },
            { cells: ['GET', '`/api/v4/intel/metadefender/status`', 'MetaDefender Cloud licence and quota telemetry.', 'User'] },
            {
              cells: [
                'GET',
                '`/api/v4/av/health`',
                'Health and definition freshness for ClamAV, MetaDefender Core and ICAP multi-AV engines.',
                'User',
              ],
            },
            { cells: ['GET', '`/api/v4/intel/tip`', 'List OpenCTI, MISP and TAXII 2.1 connectors (secrets redacted).', 'User'] },
            {
              cells: [
                'POST / DELETE',
                '`/api/v4/intel/tip`, `/intel/tip/{id}`, `/intel/tip/{id}/test`, `/intel/tip/{id}/sync`, `/intel/tip/{id}/push/{sid}`',
                'Create or update, delete, test, pull IOCs from, or push a submission to a connector.',
                'Admin',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/intel/stix/submission/{sid}`, `/intel/stix/alert/{id}`',
                'Export a submission or alert as a STIX 2.1 bundle.',
                'User',
              ],
            },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Feed text goes in `data`',
          body: 'Send the feed text in the `data` field. For compatibility with older console builds, `content` is accepted as an alias for `data`.',
        },
      },
      {
        id: 'ep-transfers',
        heading: 'Endpoints: cross-domain transfers, quarantine and receipts',
        table: {
          headers: ['Method', 'Path', 'What it does', 'Access'],
          rows: [
            {
              cells: [
                'GET / PUT / DELETE',
                '`/api/v4/transfer/policy`, `/transfer/policy/{name}`',
                'List directional policies; create, replace or delete one (writes are admin-only).',
                'User / Admin',
              ],
            },
            {
              cells: [
                'POST',
                '`/api/v4/transfer/submit`',
                'Submit a file for transfer: decryption, marking and keyword inspection, malware scan, Gatekeeper, then release or quarantine. Honours `Idempotency-Key`.',
                'User',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/transfer/quarantine`, `/transfer/quarantine/{id}`',
                'List or fetch transfer records. Approvers, auditors and admins see all; others see their own.',
                'User',
              ],
            },
            {
              cells: [
                'POST',
                '`/api/v4/transfer/quarantine/{id}/review`',
                'Approve, reject or remediate a held transfer. Approvals count towards an N-of-M quorum; the submitter cannot approve their own transfer.',
                'Role `approver` or admin',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/transfer/quarantine/{id}/download`',
                'Download a released artefact, preferring the CDR-clean copy.',
                'Approver, auditor or submitter',
              ],
            },
            {
              cells: [
                'GET / POST',
                '`/api/v4/transfer/quarantine/{id}/receipt`, `/transfer/receipt/verify`',
                'Issue a signed Ed25519 release receipt, or verify one against a trusted public key.',
                'User',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/transfer/status/{id}`',
                'Transfer status, hold reasons and remediation steps.',
                'Submitter or admin',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/transfer/report/monthly`',
                'ISM-1586 / ISM-1294 / ISM-0660 transfer log report as JSON or CSV, optionally signed.',
                'Admin, or auditor with the highest clearance',
              ],
            },
          ],
        },
      },
      {
        id: 'ep-shares',
        heading: 'Endpoints: shares, connectors and diodes',
        table: {
          headers: ['Method', 'Path', 'What it does', 'Access'],
          rows: [
            {
              cells: [
                'GET / POST',
                '`/api/v4/shares`',
                'List shares (admins and auditors see all), or create a time-limited share link or dropbox.',
                'User',
              ],
            },
            { cells: ['DELETE', '`/api/v4/shares/{id}`', 'Revoke a share.', 'Creator or admin'] },
            {
              cells: [
                'GET',
                '`/api/v4/public/share/{token}`',
                'Landing-page metadata for a share. Does not use up a use.',
                'None (token)',
              ],
            },
            {
              cells: [
                'POST',
                '`/api/v4/public/share/{token}/upload`',
                'External upload into a dropbox, screened under the `external-exchange` policy. The share is revoked after 10 wrong passphrases.',
                'None (token and passphrase)',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/public/share/{token}/download`',
                'External download from a read-capable share.',
                'None (token and passphrase)',
              ],
            },
            {
              cells: [
                'GET / PUT / DELETE / POST',
                '`/api/v4/transfer/connectors`, `/transfer/connectors/{id}`, `/transfer/connectors/{id}/run`',
                'Manage watched-folder, S3 and SharePoint connectors, and run one sweep now.',
                'Admin',
              ],
            },
            {
              cells: [
                'POST / GET',
                '`/api/v4/diode/package`, `/diode/ingest`, `/diode/channels`',
                'Package a released transfer into a signed, sequenced diode bundle; ingest one on the high side; view channel state. Nothing is transmitted by Gantry.',
                'Admin',
              ],
            },
          ],
        },
      },
      {
        id: 'ep-sso',
        heading: 'Endpoints: single sign-on',
        table: {
          headers: ['Method', 'Path', 'What it does', 'Access'],
          rows: [
            {
              cells: [
                'GET',
                '`/api/v4/auth/sso/providers`',
                'SSO providers for the sign-in page; admins see the full configuration.',
                'None',
              ],
            },
            {
              cells: [
                'PUT / DELETE',
                '`/api/v4/auth/sso/providers/{id}`',
                'Create, replace or delete an SSO provider.',
                'Admin',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/auth/oidc/{id}/authorize`',
                'Starts an OIDC Authorisation Code + PKCE flow. Returns `authorize_url` as JSON and sets a binding cookie. The sign-in page then opens that address.',
                'None',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/auth/oidc/callback`, `/auth/sso/callback`',
                'Completes the OIDC login, maps groups to roles and clearance, provisions the user and issues a session. If it fails in a browser, it returns to the sign-in page.',
                'None (OIDC state and binding cookie)',
              ],
            },
            {
              cells: [
                'GET / PUT',
                '`/api/v4/auth/directory`',
                'Read or save LDAP directory settings for a later release. Synchronisation cannot be turned on.',
                'Admin',
              ],
            },
          ],
        },
      },
      {
        id: 'ep-system',
        heading: 'Endpoints: system, audit log, SIEM sinks, health and metrics',
        table: {
          headers: ['Method', 'Path', 'What it does', 'Access'],
          rows: [
            { cells: ['GET', '`/healthz`', 'Liveness probe.', 'None'] },
            {
              cells: [
                'GET',
                '`/readyz`',
                'Readiness probe: the SQLite datastore answers and the filestore directory exists.',
                'None',
              ],
            },
            {
              cells: [
                'GET',
                '`/metrics`',
                'Prometheus scrape endpoint.',
                'Admin, unless `GANTRY_METRICS_PUBLIC=true` or no-auth mode',
              ],
            },
            { cells: ['GET', '`/api/v4/system/status`', 'Server status, service summary and record counts.', 'User'] },
            { cells: ['GET', '`/api/v4/system/icap`', 'ICAP gateway status and counters.', 'User'] },
            { cells: ['GET', '`/api/v4/system/smtp`', 'Mail gateway status and counters.', 'User'] },
            {
              cells: [
                'GET',
                '`/api/v4/system/mde`',
                'Status of the three Microsoft Defender for Endpoint layers.',
                'Admin',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/system/classification`, `/api/v4/help/configuration`',
                'Active marking scheme; system configuration and UI constants.',
                'User',
              ],
            },
            {
              cells: [
                'GET',
                '`/api/v4/system/audit`, `/system/audit/verify`, `/system/audit/export`',
                'Page through the audit log, verify the hash chain, or export as JSON or CSV with an optional Ed25519 signature.',
                'Admin, or auditor with the highest clearance',
              ],
            },
            {
              cells: [
                'GET / POST / DELETE',
                '`/api/v4/system/sinks`, `/system/sinks/{id}`',
                'List, create or replace, or remove SIEM output sinks.',
                'Admin',
              ],
            },
            {
              cells: [
                'POST / GET',
                '`/api/v4/system/sinks/{id}/test`, `/system/sinks/{id}/dlq`, `/system/sinks/{id}/dlq/replay`',
                'Send a test event, inspect dead-lettered events, or replay up to 200 of them.',
                'Admin',
              ],
            },
          ],
        },
      },
      {
        id: 'ep-worker',
        heading: 'External service worker API',
        paragraphs: [
          'External analysis services register with Gantry and pull work over `/api/v1/service/*`. All worker endpoints need the worker service key (`GANTRY_SERVICE_API_KEY`) or an admin API key with `E`. Task leases live in server memory for 900 seconds and are not persisted across restarts.',
        ],
        table: {
          headers: ['Method', 'Path', 'What it does', 'Access'],
          rows: [
            {
              cells: [
                'PUT',
                '`/api/v1/service/register`',
                'Register or update a service manifest (`ServiceSpec`).',
                'Worker',
              ],
            },
            {
              cells: [
                'GET / POST',
                '`/api/v1/service/task`, `/api/v1/service/task/poll`',
                'Long-poll for the next queued task (parameters are read from the query string), or submit a result or error for a task.',
                'Worker',
              ],
            },
            {
              cells: [
                'GET / PUT',
                '`/api/v1/service/file/{sha256}`',
                'Download a file for an active task, or upload an extracted or supplementary artefact.',
                'Worker',
              ],
            },
          ],
        },
      },
      {
        id: 'mcp',
        heading: 'MCP server (24 tools)',
        paragraphs: [
          '`POST /api/v4/mcp` is a Model Context Protocol server (Streamable HTTP, protocol versions 2025-06-18 and 2024-11-05). Every answer is one JSON object; there is no event stream. `tools/list` returns the tools that the caller may use and says which of them change something. It authenticates like the rest of the API. An API key with `R` can use the tools that look things up; the others say below what they need.',
          'Every tool runs as the calling user and respects their classification clearance.',
        ],
        table: {
          headers: ['Tool', 'What it does', 'Needs'],
          rows: [
            { cells: ['`search_submissions`', 'Search submissions with Lucene syntax.', '`R`'] },
            { cells: ['`search_alerts`', 'Search alerts with Lucene syntax.', '`R`'] },
            { cells: ['`get_submission`', 'Full details for a submission ID.', '`R`'] },
            { cells: ['`get_submission_summary`', 'Heuristics, ATT&CK matrix and tags for a submission.', '`R`'] },
            { cells: ['`get_file_info`', 'Metadata, hashes, entropy and results for a SHA-256.', '`R`'] },
            { cells: ['`read_file_text`', 'The text of a file as a person sees it, without hidden text and sensitive data.', '`R`'] },
            { cells: ['`hash_lookup`', 'Look up a hash across files, lists and submissions.', '`R`'] },
            { cells: ['`submit_content`', 'Submit raw text or script content for analysis.', '`W`'] },
            { cells: ['`triage_alert`', 'Update an alert’s status, priority, labels, verdict or owner.', '`W`'] },
            { cells: ['`list_services`', 'List analysis services and their status.', '`R`'] },
            { cells: ['`search_signatures`', 'Search YARA and other signatures.', '`R`'] },
            { cells: ['`add_badlist`', 'Add a hash or IOC tag to the badlist.', 'Admin with `E`'] },
            { cells: ['`add_safelist`', 'Add a hash, IOC tag or signature name to the safelist.', 'Admin with `E`'] },
            { cells: ['`disarm_file`', 'Run CDR on a stored file and return the report.', '`R`'] },
            { cells: ['`list_sinks`', 'List SIEM output sinks and delivery counters.', 'Admin with `E`'] },
            { cells: ['`list_cdr_policies`', 'List CDR policies.', '`R`'] },
            { cells: ['`get_cdr_catalogue`', 'Return the CDR item catalogue (1001..9006).', '`R`'] },
            { cells: ['`protect_file`', 'Run CDR on a stored file under a named policy.', '`R`'] },
            { cells: ['`list_gatekeeper_profiles`', 'List Gatekeeper profiles.', '`R`'] },
            { cells: ['`scan_dlp`', 'Run DLP on a stored file or raw text (masked findings only).', '`R`'] },
            { cells: ['`assess_sbom`', 'Build an SBOM and match CVEs for a stored file.', '`R`'] },
            { cells: ['`enrich_ioc`', 'IP, domain, URL or hash reputation with egress guardrails.', '`R`'] },
            { cells: ['`list_directional_policies`', 'List cross-domain directional policies.', '`R`'] },
            { cells: ['`list_quarantine`', 'List held transfers visible to the caller.', '`R`'] },
          ],
        },
        code: {
          label: 'List the MCP tools',
          language: 'bash',
          content: `curl -sS -X POST "$GANTRY/api/v4/mcp" \\
  -H "Content-Type: application/json" \\
  -H "Authorization: Bearer $GANTRY_APIKEY" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'`,
        },
      },
      {
        id: 'websockets',
        heading: 'WebSocket streams',
        paragraphs: [
          'Both streams authenticate like the HTTP API (API keys need `R`). There is no query-string token, so browsers use the session cookie. If an `Origin` header is present it must match the server or `GANTRY_CORS_ORIGINS`. The server re-checks the credential every 5 seconds and closes the socket if the session ends or the user is disabled. Frames are JSON text, one event per frame; client messages are ignored. Slow clients silently miss events.',
          'Limits: 128 concurrent connections in total and 16 per user; over either limit the upgrade fails with 429.',
        ],
        table: {
          headers: ['Stream', 'What it carries'],
          rows: [
            {
              cells: [
                '`GET /api/v4/ws/events`',
                'Global live stream: `submission_created`, `submission_completed`, `alert_created`, `alert_updated` (filtered to your clearance) and a `heartbeat` every 5 seconds. Non-admins receive a reduced heartbeat.',
              ],
            },
            {
              cells: [
                '`GET /api/v4/ws/submission/{sid}`',
                'Real-time progress events for one submission. No heartbeat.',
              ],
            },
          ],
        },
      },
      {
        id: 'openapi',
        heading: 'OpenAPI document',
        paragraphs: [
          '`GET /api/v4/openapi.json` returns a hand-built OpenAPI 3.1.0 document without authentication. It declares the `BearerAuth`, `ApiKeyUser` + `ApiKeySecret` and `SessionCookie` security schemes and the Apache-2.0 licence. It has 95 path keys against 138 router paths: TIP and STIX routes, API-key management, user management, per-alert and per-ID routes, sink dead-letter routes and both WebSocket routes are among those missing. Treat the Markdown reference as authoritative.',
        ],
      },
      {
        id: 'icap',
        heading: 'ICAP server (RFC 3507)',
        paragraphs: [
          'Set `GANTRY_ICAP_BIND` (for example `0.0.0.0:1344`) to start the ICAP listener. `GANTRY_ICAP_POLICY` (default `default`) names the CDR policy used when a request has no `?policy=` parameter; it must already exist or the server refuses to start. Setting both `GANTRY_ICAP_TLS_CERT` and `GANTRY_ICAP_TLS_KEY` makes the listener ICAPS only.',
        ],
        bullets: [
          'Methods: `OPTIONS`, `REQMOD` and `RESPMOD`. Up to 100 simultaneous connections; further connections get `503` and are closed.',
          'Clean content returns `204 No Modifications Needed` (or `200` with the original body when 204 is not allowed). Sanitised content returns `200` with the rebuilt body and `X-Gantry-CDR-Outcome: sanitised`.',
          'Disallowed content returns ICAP `200` wrapping an HTTP `403 Forbidden` with a JSON body and `X-Infection-Found: Type=0; Resolution=2; Threat=Gantry-Policy-Disallowed;`.',
          'Bodies are buffered in memory up to 100 MiB. Idle, read and processing timeouts are 60 seconds each.',
          'ICAP has no client authentication of any kind. Restrict access at the network layer.',
        ],
        code: {
          label: 'ICAP service URIs',
          language: 'text',
          content: `icap://<gantry-host>:1344/respmod?policy=strict
icap://<gantry-host>:1344/reqmod?policy=default`,
        },
      },
      {
        id: 'smtp',
        heading: 'SMTP email gateway',
        paragraphs: [
          'Set `GANTRY_SMTP_BIND` (for example `0.0.0.0:2525`) to start the gateway and `GANTRY_SMTP_UPSTREAM` (`host:port`) to name the smart host that receives clean or rebuilt mail. `GANTRY_SMTP_POLICY` names the transfer policy (default `external-exchange`). The Gatekeeper profile is fixed at `email-gateway`.',
        ],
        bullets: [
          'The headers and text are first checked for protective markings, dirty words and caveats. A hit holds the whole message, and the reply is `550`.',
          'Then every part at any depth is decrypted where possible, checked for markings, scanned for malware, and run through Gatekeeper with CDR. The first part that is not allowed is held and the message is refused with `550`. Otherwise parts are replaced with their clean versions and the message is stamped `X-Gantry-Gateway: scanned; ...`.',
          'Mail that is marked higher than `GANTRY_SMTP_CLASSIFICATION` (default: the lowest level) is held.',
          'Senders can encrypt with STARTTLS if the gateway has a certificate (`GANTRY_SMTP_TLS_CERT`, `GANTRY_SMTP_TLS_KEY`). `GANTRY_SMTP_UPSTREAM_TLS=true` passes mail on only encrypted. There is no SMTPS and no AUTH.',
          'Limits: 64 concurrent connections, 25 MiB per message, 100 recipients, 60-second I/O timeout, 10 minutes for one message to arrive, and 300 commands without a message.',
          'Held messages and attachments appear in Transfers → Quarantine with source domain `SMTP:<sender>`.',
        ],
        callout: {
          tone: 'warn',
          title: 'Say who may use it',
          body: 'Without `GANTRY_SMTP_ALLOWED_DOMAINS`, the gateway takes mail for every domain from everybody who can reach it.',
        },
      },
      {
        id: 'full-reference',
        heading: 'Full API reference',
        paragraphs: [
          'This page lists the key endpoints in each group. The full Markdown reference documents all 169 method and path pairs with every parameter, response field, error message and the discrepancies found between the code and older documentation.',
        ],
        table: {
          headers: ['Document', 'What it covers'],
          rows: [
            {
              cells: [
                'API Reference',
                'Every HTTP endpoint, MCP tool, WebSocket stream, the OpenAPI document, ICAP and SMTP.',
              ],
              actionLabel: 'Open on GitHub',
              actionTo: GITHUB_API_REFERENCE,
            },
            {
              cells: [
                'Configuration Reference',
                'Every command-line flag and environment variable mentioned on this page.',
              ],
              actionLabel: 'Open on GitHub',
              actionTo: GITHUB_CONFIGURATION_REFERENCE,
            },
          ],
        },
      },
    ],
  },
  {
    slug: 'detection-scoring',
    group: 'Reference',
    title: 'Detection & scoring',
    summary:
      'How Gantry analyses a file and arrives at a score and verdict: the pipeline, the 21 built-in services, every heuristic and its score, the built-in YARA and DLP rules, CDR scoring, and how to diagnose and tune false positives.',
    primaryAction: { label: 'Open Heuristics', to: '/manage/heuristics' },
    sections: [
      {
        id: 'quick-answers',
        heading: 'Quick answers',
        bullets: [
          'A file’s score is the plain sum of every heuristic that fired on that file, across every service. There is no weighting, no deduplication of overlapping evidence and no upper cap.',
          'A submission’s score (`max_score`) is the highest file score in the submission, not a sum. A container’s score does not include its children’s scores.',
          'The verdict comes only from that number (table below).',
          'Only a safelisted file hash (`SB-2`, -1000) can make a score negative. Every other negative score is raised to 0.',
          'Analyst verdict votes do not change the score or verdict.',
          'An alert is raised when `max_score` is at least 500 (`GANTRY_ALERT_THRESHOLD`), or when the submission asked for one.',
          'External engines that are not configured do nothing and leave no trace. A clean result does not mean ClamAV, VirusTotal or any other engine ran; check for its result section.',
        ],
      },
      {
        id: 'verdict-bands',
        heading: 'Verdict bands',
        paragraphs: [
          'The bands are fixed in code and cannot be configured. The same thresholds are returned in `system_config.verdict_thresholds` by `GET /api/v4/user/whoami`. The console labels the top band “Critical”; the API value is `highly_malicious`.',
        ],
        table: {
          headers: ['Score', 'Verdict', 'Notes'],
          rows: [
            { cells: ['`< 0`', '`safe`', 'In practice only reached through a safelisted hash (`SB-2`).'] },
            { cells: ['`0` to `99`', '`info`', 'No scoring heuristic fired, or only zero-score ones.'] },
            {
              cells: [
                '`100` to `499`',
                '`suspicious`',
                'A single `CDR-2` (150) on a benign PDF, Office file or photo lands here.',
              ],
            },
            { cells: ['`500` to `999`', '`malicious`', 'An alert is raised at the default threshold of 500.'] },
            {
              cells: [
                '`>= 1000`',
                '`highly_malicious`',
                'Any AV detection, badlist hit or fail-closed outage on its own reaches this band.',
              ],
            },
          ],
        },
      },
      {
        id: 'thresholds',
        heading: 'Where score thresholds are used',
        table: {
          headers: ['Use', 'Threshold', 'Configurable?'],
          rows: [
            { cells: ['Verdict bands', 'Fixed: 0, 100, 500, 1000', 'No'] },
            { cells: ['Automatic alert', '`max_score >= 500`', '`GANTRY_ALERT_THRESHOLD`'] },
            { cells: ['Fast-path ingest `malicious` flag', '`score >= alert threshold`', '`GANTRY_ALERT_THRESHOLD`'] },
            {
              cells: [
                'Gatekeeper threat gate',
                '`threat_score >= max_threat_score`: `default` 500, `zero-trust` 300, `email-gateway` 500, `kiosk` 100',
                'Per Gatekeeper profile',
              ],
              actionLabel: 'Gatekeeper',
              actionTo: '/gatekeeper',
            },
          ],
        },
      },
      {
        id: 'arithmetic',
        heading: 'How scores add up',
        code: {
          label: 'Score arithmetic',
          language: 'text',
          content: `section score     = score of the section's heuristic (0 if none), after post-processing
result score      = sum of all section scores in one service's result, including subsections
file score        = sum of result scores of every service that ran on that file
submission score  = max over all files in the submission (root and extracted)
verdict           = band of the submission score`,
        },
        bullets: [
          'Evidence is counted once per heuristic that sees it. The same `/JS` bytes in a PDF can fire a YARA rule, `SCR-1` and a CDR heuristic, and all three are added.',
          'A service can contribute more than one heuristic: `ProactiveDlp` can emit `DLP-1`, `DLP-2` and `DLP-3` on one file (950), and `CdrSanitizer` can emit `CDR-1`, `CDR-2` and `CDR-3` (550).',
          'Each built-in heuristic fires at most once per result, except `YARA-1` (once per matching rule), `SB-1` (once for a hash match and once for a file-name match) and `BL-TAG` (once per service result carrying a badlisted tag).',
          'The number of matches inside a heuristic does not change its score. Ten embedded URLs score `FS-1` 150, the same as one.',
          'Children do not add to parents. If a child scores higher than the archive it came from, the submission takes the child’s score.',
          'Errors (timeouts, depth or file limits) never add or remove score; they appear in the error list.',
          'A user without clearance to see every result gets a `max_score` and verdict recalculated from what they can see, so two users can see different scores for one submission.',
          'Changing safelists, signatures or services does not re-score existing results. Scan the submission again to get a new score.',
        ],
      },
      {
        id: 'pipeline',
        heading: 'How a submission flows through the pipeline',
        steps: [
          {
            title: 'Queue the files',
            body: 'Root files are de-duplicated by SHA-256 and queued. A file already analysed in this submission is skipped. An extracted file whose classification exceeds the submission’s classification or the submitter’s clearance is silently skipped.',
          },
          {
            title: 'Choose services for each file',
            body: 'A service runs when it is enabled, its result classification is within the submission and submitter clearance, it is not excluded by the submission’s service selection, and the file type matches its `accepts` regex but not its `rejects` regex.',
          },
          {
            title: 'Run the five stages in order',
            body: 'Stages run as `FILTER`, `EXTRACT`, `CORE`, `SECONDARY`, `POST`. Services in one stage run concurrently (up to 8 per file); the next stage starts when the current one finishes. If `SafelistBadlist` drops a safelisted file in `FILTER`, the remaining stages are skipped unless the submission set `deep_scan` or `ignore_filtering`.',
          },
          {
            title: 'Reuse or run each service',
            body: 'A previous result is reused when the cache key matches (file, service version, parameters, `deep_scan`, classification, file name, list fingerprint and YARA signature-set fingerprint) unless `ignore_cache` is set. A cached result keeps the score it was first given.',
          },
          {
            title: 'Post-process each result',
            body: 'Scores are capped at the heuristic’s registered maximum, negative scores are raised to 0 (except `SB-2`), signature safelist entries zero matching heuristics, safelisted tags are moved aside, and a badlisted tag adds a `BL-TAG` section worth +1000.',
          },
          {
            title: 'Recurse into extracted files',
            body: '`Extract` and `FrankenStrings` return child files, which are queued and scored on their own. `ProactiveDlp`, `VulnSbom` and `CdrSanitizer` return supplementary files (redacted copy, SBOM, sanitised copy) that are stored but not scanned.',
          },
          {
            title: 'Finalise',
            body: 'Per-file scores are summed, `max_score` is the highest of them, the verdict is taken from the band, and an alert is created if requested or if `max_score` reaches the alert threshold.',
          },
        ],
      },
      {
        id: 'extraction-limits',
        heading: 'Extraction limits',
        paragraphs: [
          'When a limit is hit, the child is not analysed and an error (`MAX_DEPTH_REACHED` or `MAX_FILES_REACHED`) is recorded. A child identical to its parent or any ancestor is skipped to prevent loops.',
        ],
        table: {
          headers: ['Limit', 'Default'],
          rows: [
            { cells: ['Maximum extraction depth', '5 (submission `max_depth`; 0 means 5; capped at 10)'] },
            { cells: ['Maximum extracted files per submission', '100 (`max_extracted`; 0 means 100; capped at 2,000)'] },
            { cells: ['Maximum supplementary files', '100 (capped at 500)'] },
            { cells: ['Maximum single extracted file', '`max_file_size` (100 MiB) unless `ignore_size`'] },
            { cells: ['Maximum total extracted bytes', 'The larger of 2 × `max_file_size` and 256 MiB'] },
          ],
        },
      },
      {
        id: 'services',
        heading: 'The 21 built-in services',
        paragraphs: [
          'All built-in services run in-process. With `GANTRY_CDR_SANDBOX=true` (the default), `Extract`, `BinaryInspector`, `ScriptDocAnalyzer`, `QrCodeReader`, `HiddenTextAnalyzer`, `ModelInspector`, `ProactiveDlp`, `VulnSbom` and `CdrSanitizer` run in a resource-limited child process; their scoring is unchanged. Administrators can change `enabled`, `timeout`, `accepts`, `rejects`, `stage`, `disable_cache`, `config` and `submission_params` on the Services page.',
        ],
        table: {
          headers: ['Service', 'Stage', 'What it does', 'Heuristics', 'Needs'],
          rows: [
            {
              cells: [
                '`SafelistBadlist`',
                'FILTER',
                'Looks up SHA-256, SHA-1 and MD5 in the badlist and safelist, and the file name as a badlist tag. Cache disabled.',
                '`SB-1`, `SB-2`',
                'Nothing',
              ],
            },
            {
              cells: [
                '`Extract`',
                'EXTRACT',
                'Unpacks archives (ZIP, 7z, ISO, GZIP, BZIP2, XZ, ZSTD, TAR), OOXML parts, emails, files and scripts in PDFs, embedded files in older Office documents, OneNote, and RTF, and Base64 payloads in code or text.',
                '`EXT-1..4`',
                'Nothing',
              ],
            },
            {
              cells: [
                '`Characterize`',
                'CORE',
                'Metadata, entropy, byte distribution, extension versus type masquerading.',
                '`CHAR-1`, `CHAR-2`',
                'Nothing',
              ],
            },
            {
              cells: [
                '`BinaryInspector`',
                'CORE',
                'PE, ELF and Mach-O: sections, entropy, RWX, packers, imports, exports, imphash.',
                '`BIN-1..4`',
                'Nothing',
              ],
            },
            {
              cells: [
                '`FrankenStrings`',
                'CORE',
                'Strings, IOCs, PowerShell `-EncodedCommand`, Base64 payloads, single-byte XOR strings.',
                '`FS-1..4`',
                'Nothing',
              ],
            },
            {
              cells: [
                '`YaraScanner`',
                'CORE',
                'Pure-Rust YARA engine running every `DEPLOYED` signature visible at the submission’s classification.',
                '`YARA-1`, `YARA-2`',
                'Nothing',
              ],
            },
            {
              cells: [
                '`ScriptDocAnalyzer`',
                'CORE',
                'PDF active content, HTML and JavaScript obfuscation, script execution, Office and ODF macro and DDE indicators.',
                '`SCR-1..6`',
                'Nothing',
              ],
            },
            {
              cells: [
                '`QrCodeReader`',
                'CORE',
                'QR codes in pictures, PDFs, Office files, web pages, and emails, and those drawn with rectangles, characters, or table cells, and where they lead.',
                '`QR-1..3`',
                'Nothing',
              ],
            },
            {
              cells: [
                '`HiddenTextAnalyzer`',
                'CORE',
                'Text that nobody sees (white, tiny, invisible, or spelled with invisible characters), and instructions in it for an AI that reads the file.',
                '`HID-1..3`',
                'Nothing',
              ],
            },
            {
              cells: [
                '`ModelInspector`',
                'CORE',
                'What an AI model is, and whether it can run code when it is opened or works against its user.',
                '`MDL-1..4`',
                'Nothing',
              ],
            },
            {
              cells: [
                '`ProactiveDlp`',
                'CORE',
                'Secrets, financial identifiers, government IDs and PII with checksum and context validation.',
                '`DLP-1..3`',
                'Nothing',
              ],
            },
            {
              cells: [
                '`VulnSbom`',
                'CORE',
                'Builds a CycloneDX 1.5 SBOM and matches components to advisories.',
                '`VULN-1..3`',
                'Optional `GANTRY_OSV_BUNDLE_PATH`, `GANTRY_OSV_ONLINE=true`',
              ],
            },
            { cells: ['`ClamAV`', 'CORE', 'Streams the file to `clamd`.', '`CLAMAV-1`, `CLAMAV-2`', '`GANTRY_CLAMD_ADDR`'] },
            {
              cells: [
                '`IcapMultiAv`',
                'CORE',
                'Sends the file to one or more ICAP antivirus servers and applies a consensus quorum.',
                '`ICAPAV-1..3`',
                '`GANTRY_ICAP_AV_ENDPOINTS`',
              ],
            },
            {
              cells: [
                '`MetaDefenderCore`',
                'CORE',
                'Submits the file to on-premises OPSWAT MetaDefender Core and applies a consensus quorum.',
                '`MDCORE-1..3`',
                '`GANTRY_METADEFENDER_CORE_URL`',
              ],
            },
            {
              cells: [
                '`MicrosoftDefender`',
                'CORE',
                'Runs the local Microsoft Defender scanner (`mdatp` or `MpCmdRun`).',
                '`MDE-1`, `MDE-2`',
                '`GANTRY_MDE_LOCAL_CMD`',
              ],
            },
            {
              cells: [
                '`MetaDefender`',
                'SECONDARY',
                'Hash lookup against MetaDefender Cloud v4.',
                '`MD-1`, `MD-2`',
                '`GANTRY_METADEFENDER_API_KEY`',
              ],
            },
            {
              cells: ['`VirusTotal`', 'SECONDARY', 'Hash lookup against VirusTotal v3.', '`VT-1`, `VT-2`', '`GANTRY_VT_API_KEY`'],
            },
            {
              cells: [
                '`CapeSandbox`',
                'SECONDARY',
                'Looks up (optionally submits) the file in a CAPEv2 sandbox and maps its `malscore`.',
                '`CAPE-1`, `CAPE-2`',
                '`GANTRY_CAPE_URL`',
              ],
            },
            {
              cells: [
                '`MicrosoftDefenderCloud`',
                'SECONDARY',
                'Hash lookup against the Microsoft Defender for Endpoint API plus tenant prevalence.',
                '`MDE-CLOUD-1..3`',
                '`GANTRY_MDE_TENANT_ID`, `GANTRY_MDE_CLIENT_ID`, `GANTRY_MDE_CLIENT_SECRET`',
              ],
            },
            {
              cells: [
                '`CdrSanitizer`',
                'POST',
                'Content disarm and reconstruction under the built-in `default` CDR policy; scores what it had to remove.',
                '`CDR-1..3`',
                'Nothing',
              ],
            },
          ],
        },
      },
      {
        id: 'external-engines',
        heading: 'External engines: scoring and failure behaviour',
        paragraphs: [
          'Not configured means an empty result: no section, no score, no error. Unreachable engines are also silent by default (fail-open) unless fail-closed is turned on. Cloud engines send nothing for restricted classifications and show an “Outbound Lookup Blocked” section with no score. Hash-only lookups return nothing for files the service has never seen.',
        ],
        table: {
          headers: ['Engine', 'Scoring', 'Failure behaviour'],
          rows: [
            {
              cells: [
                '`ClamAV`',
                'Any detection (including PUA and `Heuristics.*`): `CLAMAV-1` 1000.',
                'Unreachable with `GANTRY_CLAMAV_FAIL_CLOSED`: `CLAMAV-2` 1000.',
              ],
            },
            {
              cells: [
                '`IcapMultiAv`',
                'Infected engines at or above quorum (`GANTRY_ICAP_AV_MIN_CONSENSUS`, default 1): `ICAPAV-1` 1000. Fewer but at least one: `ICAPAV-2` 500. Any HTTP 403 counts as infected.',
                'With `GANTRY_ICAP_AV_FAIL_CLOSED` and any engine error, or invalid configuration: `ICAPAV-3` 1000.',
              ],
            },
            {
              cells: [
                '`MetaDefenderCore`',
                'Detections at or above quorum (default 1): `MDCORE-1` 1000. Otherwise `MDCORE-2` 350.',
                'Any failure with fail-closed: `MDCORE-3` 1000.',
              ],
            },
            {
              cells: [
                '`MicrosoftDefender` (local)',
                'Any threat: `MDE-1` 1000.',
                'Error or timeout with `GANTRY_MDE_LOCAL_FAIL_CLOSED`: `MDE-2` 500.',
              ],
            },
            {
              cells: ['`MetaDefender` (cloud)', '3 or more engines: `MD-1` 750. 1 or 2: `MD-2` 300.', 'Always fail-open.'],
            },
            {
              cells: [
                '`VirusTotal`',
                '3 or more malicious engines: `VT-1` 750. 1 or 2: `VT-2` 300. Suspicious engines do not score.',
                'Always fail-open.',
              ],
            },
            {
              cells: [
                '`CapeSandbox`',
                '`malscore` 6.0 or more: `CAPE-1` 800. 3.0 or more: `CAPE-2` 350.',
                'Always fail-open. A newly submitted task scores nothing in the current submission.',
              ],
            },
            {
              cells: [
                '`MicrosoftDefenderCloud`',
                'Malware, ransomware, phishing or malicious determination: `MDE-CLOUD-1` 900. Unwanted, PUA, suspicious or security testing: `MDE-CLOUD-2` 400. Either plus tenant prevalence: also `MDE-CLOUD-3` 150.',
                'HTTP 404 is treated as unknown. Other errors are recorded as service errors.',
              ],
            },
          ],
        },
        callout: {
          tone: 'warn',
          title: 'Fail-closed changes scores, not just availability',
          body: 'With fail-closed on, an outage of `ClamAV`, `IcapMultiAv` or `MetaDefenderCore` adds 1000 to every file it should have scanned, so every such file becomes `highly_malicious`. `MicrosoftDefender` adds 500. These sections indicate an outage, not malware.',
        },
      },
      {
        id: 'heuristics',
        heading: 'Heuristic reference',
        paragraphs: [
          'The 20 services register 56 heuristics. The dispatcher adds `BL-TAG`, which is not registered. Scores are what the service emits; the registered cap equals the score for every built-in heuristic except `EXT-3` (cap 500) and `YARA-1` (cap 2000). The signature keys are the names to use for a `signature` safelist entry.',
        ],
        table: {
          headers: ['ID', 'Name', 'Service', 'Score', 'ATT&CK', 'Signature keys'],
          rows: [
            { cells: ['`SB-1`', 'Known Badlisted File', 'SafelistBadlist', '+1000', '—', '`badlist.<entry id>` or `badlist.tag.<entry id>`'] },
            { cells: ['`SB-2`', 'Known Safelisted File', 'SafelistBadlist', '-1000', '—', '`safelist.<entry id>`'] },
            { cells: ['`EXT-1`', 'Encrypted / Password-Protected Archive', 'Extract', '100', 'T1027', '`encrypted_archive`'] },
            { cells: ['`EXT-2`', 'Archive Bomb / Excessive Compression Ratio', 'Extract', '500', 'T1499', '`archive_bomb`'] },
            { cells: ['`EXT-3`', 'Executable Inside Archive', 'Extract', '250', 'T1027.009', '`executable_in_archive`'] },
            { cells: ['`EXT-4`', 'Malformed or Evasive Archive Structure', 'Extract', '500', 'T1027', '`malformed_evasive_archive`'] },
            { cells: ['`CHAR-1`', 'High File Entropy', 'Characterize', '150', 'T1027', '`high_entropy`'] },
            { cells: ['`CHAR-2`', 'File Extension / Type Masquerading', 'Characterize', '300', 'T1036', '`extension_mismatch`'] },
            { cells: ['`BIN-1`', 'Packed / High-Entropy or RWX Binary Section', 'BinaryInspector', '300', 'T1027.002', '`packed_or_rwx_section`'] },
            { cells: ['`BIN-2`', 'Process Injection API Cluster', 'BinaryInspector', '500', 'T1055', 'each matched API name'] },
            { cells: ['`BIN-3`', 'Persistence / Evasion / Credential Access APIs', 'BinaryInspector', '250', 'T1622, T1003', 'each matched API name'] },
            { cells: ['`BIN-4`', 'Network / C2 APIs', 'BinaryInspector', '150', 'T1071', 'each matched API name'] },
            { cells: ['`FS-1`', 'Embedded URLs / C2 Endpoints', 'FrankenStrings', '150', 'T1071', '`embedded_url`, `embedded_ip`'] },
            { cells: ['`FS-2`', 'Obfuscated Base64 / PowerShell Payload Decoded', 'FrankenStrings', '400', 'T1027', '`base64_decoded`'] },
            { cells: ['`FS-3`', 'XOR-Encoded Suspicious Strings Recovered', 'FrankenStrings', '500', 'T1140', '`xor_decoded`'] },
            { cells: ['`FS-4`', 'Suspicious Registry Persistence or Credential Path', 'FrankenStrings', '250', 'T1547', '`persistence_or_cred_path`'] },
            { cells: ['`YARA-1`', 'YARA Signature Match', 'YaraScanner', 'rule `meta.score` (default 500)', 'rule `meta.mitre_attack`', '`<source>.<rule name>`, e.g. `gantry_builtin.EICAR_Test_File`'] },
            { cells: ['`YARA-2`', 'YARA Scan Truncated / Safety Limit Reached', 'YaraScanner', '0', '—', '`yara_scan_truncated`'] },
            { cells: ['`SCR-1`', 'Suspicious PDF Active Content', 'ScriptDocAnalyzer', '350', 'T1204', '`JavaScript`, `JS`, `OpenAction`, `AA`, `Launch`, `EmbeddedFile`, `RichMedia`, `XFA` (those found)'] },
            { cells: ['`SCR-2`', 'Obfuscated JavaScript / HTML', 'ScriptDocAnalyzer', '350', 'T1059.007', '`eval(`, `unescape(`, `String.fromCharCode`, `atob(`, `document.write(`, `ActiveXObject`, `WScript.Shell`, `createObjectURL`, `hidden_iframe`'] },
            { cells: ['`SCR-3`', 'Suspicious Shell / PowerShell / Python Execution', 'ScriptDocAnalyzer', '450', 'T1059.001', 'indicator labels'] },
            { cells: ['`SCR-4`', 'Office Macro / DDE Indicators', 'ScriptDocAnalyzer', '500', 'T1566.001', 'indicator labels'] },
            { cells: ['`SCR-5`', 'PDF Link to a Network Share', 'ScriptDocAnalyzer', '500', 'T1187', '`network_share`'] },
            { cells: ['`SCR-6`', 'Shortcut That Runs a Command or Opens a Remote File', 'ScriptDocAnalyzer', '500', 'T1204.002, T1187', '`runs_command`, `network_share`, `hidden_command`, `appended_data`, `gives_drives`'] },
            { cells: ['`QR-1`', 'QR Code With a Link', 'QrCodeReader', '50', 'T1204.001', '—'] },
            { cells: ['`QR-2`', 'QR Code That Hides Where It Leads', 'QrCodeReader', '250', 'T1204.001, T1027', '`forwarded`, `by_number`, `looks_like_another`, `with_user_name`, `names_a_person`, `not_a_web_address`'] },
            { cells: ['`QR-3`', 'Email With a QR Code That Has a Link', 'QrCodeReader', '200', 'T1566.002', '—'] },
            { cells: ['`HID-1`', 'Instructions for an AI', 'HiddenTextAnalyzer', '50', '—', '`overrides_instructions`, `speaks_to_ai`, `changes_role`, `forges_conversation`, `asks_for_secrecy`, `asks_for_prompt`'] },
            { cells: ['`HID-2`', 'Hidden Instructions for an AI', 'HiddenTextAnalyzer', '500', 'T1564, T1027', 'the same, and `asks_for_verdict`, `asks_for_action`'] },
            { cells: ['`HID-3`', 'Message in Invisible Characters', 'HiddenTextAnalyzer', '300', 'T1027', '—'] },
            { cells: ['`HID-4`', 'Text under a Box', 'HiddenTextAnalyzer', '50', '—', '—'] },
            { cells: ['`MDL-1`', 'AI Model That Runs Code', 'ModelInspector', '1000', 'T1059.006, T1195', '—'] },
            { cells: ['`MDL-2`', 'AI Model That Can Run Code', 'ModelInspector', '300', 'T1059.006', '—'] },
            { cells: ['`MDL-3`', 'AI Model with a Manipulated Template', 'ModelInspector', '500', 'T1565', '—'] },
            { cells: ['`MDL-4`', 'Damaged AI Model', 'ModelInspector', '100', 'T1027', '—'] },
            { cells: ['`DLP-1`', 'Proactive DLP: Secrets / Credentials Detected', 'ProactiveDlp', '450', 'T1552.001', 'DLP rule IDs (secret category)'] },
            { cells: ['`DLP-2`', 'Proactive DLP: Regulated PII / Financial Data Detected', 'ProactiveDlp', '300', 'T1005', 'DLP rule IDs (financial, government ID, PII)'] },
            { cells: ['`DLP-3`', 'Proactive DLP: Custom Policy Match', 'ProactiveDlp', '200', 'T1005', 'custom rule IDs and `DLP-INSPECTION-LIMIT`'] },
            { cells: ['`VULN-1`', 'File-Based Vulnerability: Critical/High CVE Detected', 'VulnSbom', '700', 'T1190', 'advisory IDs'] },
            { cells: ['`VULN-2`', 'File-Based Vulnerability: Medium/Low CVE Detected', 'VulnSbom', '250', 'T1190', 'advisory IDs'] },
            { cells: ['`VULN-3`', 'Software Bill of Materials (SBOM) Extracted', 'VulnSbom', '0', '—', 'none'] },
            { cells: ['`CLAMAV-1`', 'ClamAV Malware Signature Match', 'ClamAV', '1000', 'T1204', 'ClamAV signature name'] },
            { cells: ['`CLAMAV-2`', 'ClamAV Scanner Unavailable (Fail-Closed)', 'ClamAV', '1000', '—', '`clamd.unreachable`'] },
            { cells: ['`ICAPAV-1`', 'ICAP Multi-AV Consensus Detection', 'IcapMultiAv', '1000', 'T1204', '`<engine>:<threat>`'] },
            { cells: ['`ICAPAV-2`', 'ICAP Multi-AV Sub-Quorum Hit', 'IcapMultiAv', '500', 'T1204', '`<engine>:<threat>`'] },
            { cells: ['`ICAPAV-3`', 'ICAP Multi-AV Fail-Closed Outage', 'IcapMultiAv', '1000', '—', '`icap_av.fail_closed_outage` or `icap_av.invalid_config`'] },
            { cells: ['`MDCORE-1`', 'MetaDefender Core Multi-AV Consensus Detection', 'MetaDefenderCore', '1000', 'T1204', '`<engine>.<threat>`'] },
            { cells: ['`MDCORE-2`', 'MetaDefender Core Sub-Quorum AV Detection', 'MetaDefenderCore', '350', 'T1204', '`<engine>.<threat>`'] },
            { cells: ['`MDCORE-3`', 'MetaDefender Core Multi-AV Unavailable (Fail-Closed)', 'MetaDefenderCore', '1000', '—', '`metadefender_core.unavailable`'] },
            { cells: ['`MDE-1`', 'Microsoft Defender Local Malware Detection', 'MicrosoftDefender', '1000', 'T1204', 'threat names'] },
            { cells: ['`MDE-2`', 'Microsoft Defender Local Scan Error (Fail-Closed)', 'MicrosoftDefender', '500', '—', 'none'] },
            { cells: ['`MD-1`', 'MetaDefender Multi-AV High Consensus (>= 3 engines)', 'MetaDefender', '750', 'T1204', '`<engine>.<threat>`'] },
            { cells: ['`MD-2`', 'MetaDefender Multi-AV Low Consensus (1-2 engines)', 'MetaDefender', '300', 'T1204', '`<engine>.<threat>`'] },
            { cells: ['`VT-1`', 'VirusTotal High Malicious Consensus (>= 3 engines)', 'VirusTotal', '750', 'T1204', '`<engine>.<result>`'] },
            { cells: ['`VT-2`', 'VirusTotal Low Malicious Consensus (1-2 engines)', 'VirusTotal', '300', 'T1204', '`<engine>.<result>`'] },
            { cells: ['`CAPE-1`', 'CAPEv2 High Malscore (>= 6.0)', 'CapeSandbox', '800', 'CAPE TTPs, else T1204', 'CAPE signature names'] },
            { cells: ['`CAPE-2`', 'CAPEv2 Moderate Malscore (>= 3.0)', 'CapeSandbox', '350', 'CAPE TTPs, else T1204', 'CAPE signature names'] },
            { cells: ['`MDE-CLOUD-1`', 'MDE Cloud Confirmed Malware Determination', 'MicrosoftDefenderCloud', '900', 'T1204', 'determination label'] },
            { cells: ['`MDE-CLOUD-2`', 'MDE Cloud Suspicious / Unwanted Software', 'MicrosoftDefenderCloud', '400', '—', 'determination label'] },
            { cells: ['`MDE-CLOUD-3`', 'Suspicious/Malicious File Observed in Tenant MDE Fleet', 'MicrosoftDefenderCloud', '150', 'T1082', 'none'] },
            { cells: ['`CDR-1`', 'Macro / Active Content Disarmed', 'CdrSanitizer', '200', 'T1204.002', 'CDR item codes'] },
            { cells: ['`CDR-2`', 'External Link / OLE / Embedded Object Disarmed', 'CdrSanitizer', '150', 'T1221', 'CDR item codes'] },
            { cells: ['`CDR-3`', 'Script / JavaScript Disarmed', 'CdrSanitizer', '200', 'T1059.007', 'CDR item codes'] },
            { cells: ['`BL-TAG`', 'Badlisted IOC Tag Matched (dispatcher, not registered)', 'any service', '+1000', '—', '`badlist.tag.<entry id>`'] },
          ],
        },
      },
      {
        id: 'heuristic-triggers',
        heading: 'Triggers that commonly surprise analysts',
        bullets: [
          '`SCR-1` looks for names such as `/JS` and `/OpenAction` as keys of the document, including in compressed object streams. If the structure of a PDF cannot be read, the raw bytes count. An `/OpenAction` that only chooses the page to show first does not score.',
          '`SCR-4` looks for macros where macros are kept, for DDE field codes, and for links that load a template or an object, start a program, or lead to a network share. Links to web pages and email addresses do not count, and neither does text about macros.',
          '`SCR-6` looks at Windows shortcuts and at small files that Windows acts on, such as `.url`, `.library-ms`, and `.rdp`. An ordinary shortcut to a program or a document does not score.',
          '`QR-2` means that a code goes through a link shortener or another website, names a computer by its number, looks like another address, or holds somebody’s email address. `QR-3` is for codes in an email or in what is attached to it. A CDR policy can paint over QR codes.',
          '`HID-2` means that a file tells an AI what to do in text that no person sees, for example in white letters. `HID-1` is for the same in plain view, which can also be a text about AI. Other hidden text is listed without a score.',
          '`FS-1` fires on any `http://` or `https://` URL or public IPv4 address. Version numbers, object identifiers, and the names of XML and PDF formats, such as `http://schemas.openxmlformats.org/...`, do not count.',
          '`FS-3` tries every single-byte XOR key over the first 2 MiB, and looks for web addresses, shells, and Windows programs.',
          '`CHAR-1` fires at entropy 7.2 or more for files of 256 bytes or more, unless the type is a common compressed format (ZIP, GZIP, 7-Zip, RAR, PNG, JPEG, GIF, WebP, OOXML and a few others). OLE Office files and encrypted files are not exempt.',
          '`BIN-2`, `BIN-3` and `BIN-4` fire on a single matching import, so installers, updaters and debuggers often trigger them.',
          '`EXT-1` fires for any encrypted ZIP member and any PDF that needs a password, whether or not a password unlocked it. Passwords tried include those supplied with the submission and common ones such as `infected`.',
          '`VULN-1` fires when any matched advisory is critical or high; `VULN-2` for medium, low, or unknown severity.',
          '`BL-TAG` is added once per service result that carries a badlisted tag, so two services tagging the same badlisted URL give 2000. It cannot be cancelled by any safelist.',
        ],
      },
      {
        id: 'yara-rules',
        heading: 'Built-in YARA rules',
        paragraphs: [
          'Twelve rules ship with source `gantry_builtin`, classification `TLP:CLEAR` and status `DEPLOYED`. They are written at start-up only if missing, so your edits and status changes are kept. YARA runs on every file type. Security tools, training material and documentation that quote these strings will match.',
        ],
        table: {
          headers: ['Rule', 'Score', 'Matches when'],
          rows: [
            { cells: ['`EICAR_Test_File`', '1000', 'The EICAR test string is present and the file is under 1 KB.'] },
            { cells: ['`PowerShell_Download_Cradle`', '600', '`Invoke-Expression` or `IEX` (or `-EncodedCommand`) with a download string such as `DownloadString` or `Net.WebClient`. `IEX` is a bare case-insensitive substring.'] },
            { cells: ['`Reverse_Shell_Patterns`', '750', '`/dev/tcp/` with `bash -i`, `nc -e /bin/sh` style, `socket.connect` with `os.dup2`, or `System.Net.Sockets.TCPClient`.'] },
            { cells: ['`Suspicious_PE_Injection_Strings`', '700', '`MZ` anywhere plus at least 2 injection API names.'] },
            { cells: ['`Office_Macro_AutoOpen`', '650', 'An auto-open macro name plus `WScript.Shell`, `CreateObject`, `Shell(` or `powershell`.'] },
            { cells: ['`Webshell_PHP_ASP_JSP`', '800', 'PHP `eval`/`system` on request input, `Runtime.getRuntime().exec(`, or ASP `eval(Request...`.'] },
            { cells: ['`Credential_Dumper_Mimikatz_LSASS`', '900', '`sekurlsa::logonpasswords`, `lsadump::sam`, `gentilkiwi`, `mimikatz`, or `MiniDumpWriteDump` with `lsass.exe`.'] },
            { cells: ['`Ransomware_Note_Indicators`', '850', 'A ransom phrase such as `your files have been encrypted` plus `bitcoin`, `tor browser`, `.onion` or `ransom`.'] },
            { cells: ['`Suspicious_PDF_JavaScript`', '500', '`%PDF-` plus `/JavaScript` or `/JS` plus `/OpenAction`, `/AA` or `/Launch`, as bytes anywhere in the file.'] },
            { cells: ['`Encoded_Bash_Dropper`', '600', '`base64 -d | sh`, or `curl`/`wget` followed shortly by `| sh` or `| bash`.'] },
            { cells: ['`HTML_Smuggling_Dropper`', '550', '`atob(` plus `new Blob(` or `Uint8Array` plus `createObjectURL`.'] },
            { cells: ['`Windows_AMSI_ETW_Bypass`', '750', '`System.Management.Automation.AmsiUtils`; `AmsiScanBuffer`, `amsiInitFailed` or `EtwEventWrite` in scripts; or programs that can change memory and name one of these functions without using it as intended.'] },
          ],
        },
      },
      {
        id: 'yara-engine',
        heading: 'Which signatures run, and YARA syntax support',
        bullets: [
          'Only `DEPLOYED` signatures of type `yara` run. `NOISY` and `DISABLED` both stop a rule running; `NOISY` does not mean “run but score 0”.',
          'Signatures above the submission’s classification or the submitter’s clearance are not run for that submission.',
          'If a deployed signature cannot be used, every scan says so (`YARA-2`) and counts as incomplete until it is changed or disabled. Changes apply to the next scan without a restart.',
          'Score comes from `meta.score` (0 to 2000, default 500); ATT&CK IDs from `meta.mitre_attack`.',
          'Rules mean what they mean in YARA 4.5: all string modifiers, hex strings with alternatives and jumps of any length, regular expressions, `for` loops, `at` and `in`, percentages, arithmetic, `private` and `global` rules, and references to earlier rules in the same signature.',
          'Not supported: modules such as `pe` and `math`, comparisons of text, `entrypoint`, and `include`. Such a rule is refused when it is saved or imported, with the reason.',
          'Importing a file of rules makes one signature for each rule, with private copies of the rules it refers to. Private rules are not reported on their own.',
          'Limits: 32 MiB and 20 seconds per file, 500 rules per signature source, and 50 matches kept per string, or up to 10,000 if the condition counts them or asks where they are.',
        ],
      },
      {
        id: 'dlp-rules',
        heading: 'DLP rules',
        paragraphs: [
          'There are 18 pattern rules plus the `DLP-INSPECTION-LIMIT` pseudo-rule. Matched values are always masked in results. PDF scanning includes printable runs from every decompressed stream, including font glyph-width arrays, which is a known source of false number matches.',
        ],
        table: {
          headers: ['Rule ID', 'Category', 'Scores as', 'Validation'],
          rows: [
            { cells: ['`DLP-PEM-KEY`', 'secret', '`DLP-1`', 'PEM private key header.'] },
            { cells: ['`DLP-AWS-KEY`', 'secret', '`DLP-1`', '`AKIA` or `ASIA` plus 16 uppercase alphanumerics.'] },
            { cells: ['`DLP-GITHUB-PAT`', 'secret', '`DLP-1`', '`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` or `github_pat_` tokens.'] },
            { cells: ['`DLP-STRIPE-KEY`', 'secret', '`DLP-1`', '`sk_live_` or `rk_live_` plus 24 or more characters.'] },
            { cells: ['`DLP-GCP-KEY`', 'secret', '`DLP-1`', '`AIza` plus 35 characters.'] },
            { cells: ['`DLP-SLACK-TOKEN`', 'secret', '`DLP-1`', '`xoxb-`, `xoxa-`, `xoxp-`, `xoxr-` or `xoxs-` tokens.'] },
            { cells: ['`DLP-JWT`', 'secret', '`DLP-1`', 'Three Base64url segments, the first two starting `eyJ`.'] },
            { cells: ['`DLP-CC-LUHN`', 'financial', '`DLP-2`', 'Card prefixes, 13 to 19 digits, Luhn check.'] },
            { cells: ['`DLP-IBAN`', 'financial', '`DLP-2`', 'Country length and ISO 7064 mod-97 check.'] },
            { cells: ['`DLP-AU-ABN`', 'financial', '`DLP-2`', '11 digits, mod-89 check, and a nearby keyword such as `abn`.'] },
            { cells: ['`DLP-AU-ACN`', 'financial', '`DLP-2`', '9 digits, ASIC check digit, and a nearby keyword such as `acn`.'] },
            { cells: ['`DLP-AU-BSB`', 'financial', '`DLP-2`', '`NNN-NNN` or `NNN NNN` and a nearby keyword such as `bsb`.'] },
            { cells: ['`DLP-AU-MEDICARE`', 'government_id', '`DLP-2`', '10 digits, check digit, and the keyword `medicare`.'] },
            { cells: ['`DLP-US-SSN`', 'government_id', '`DLP-2`', '`NNN-NN-NNNN` with valid area, group and serial. No keyword needed.'] },
            { cells: ['`DLP-AU-TFN`', 'government_id', '`DLP-2`', '9 digits, ATO mod-11 check. A keyword is needed only for unformatted digits; `NNN NNN NNN` and `NNN-NNN-NNN` need none.'] },
            { cells: ['`DLP-AU-PASSPORT`', 'government_id', '`DLP-2`', 'Passport prefix plus 7 digits and a keyword such as `passport`.'] },
            { cells: ['`DLP-PII-EMAIL`', 'pii', '`DLP-2`', 'Email address. Only when the PII action is not `allow`.'] },
            { cells: ['`DLP-PII-PHONE`', 'pii', '`DLP-2`', 'Phone number forms with 9 to 15 digits. Only when the PII action is not `allow`.'] },
            { cells: ['`DLP-INSPECTION-LIMIT`', 'custom', '`DLP-3`', 'Not a pattern. Added under an enforcing policy when content could not be fully inspected.'] },
          ],
        },
      },
      {
        id: 'dlp-presets',
        heading: 'DLP presets and which policy the pipeline uses',
        table: {
          headers: ['Preset', 'Secrets', 'Financial', 'Government ID', 'PII', 'Effect on scoring'],
          rows: [
            { cells: ['`default`', 'detect', 'detect', 'detect', 'allow', 'Email and phone are never reported.'] },
            { cells: ['`strict`', 'block', 'block', 'block', 'detect', 'Email and phone produce `DLP-2` (300); inspection limits produce `DLP-3` (200).'] },
            { cells: ['`redact`', 'redact', 'redact', 'redact', 'redact', 'As `strict`, plus a redacted supplementary copy.'] },
          ],
        },
        callout: {
          tone: 'warn',
          title: 'Custom DLP rules do not affect pipeline scores',
          body: 'The `ProactiveDlp` service uses only its `policy_mode` parameter (`default`, `strict` or `redact`), which an administrator can change on the Services page. Custom rules and named DLP policies apply to Gatekeeper, ingest and transfers, but not to submission scoring.',
        },
      },
      {
        id: 'cdr-scoring',
        heading: 'How CDR results score',
        paragraphs: [
          '`CdrSanitizer` runs in the `POST` stage under the built-in `default` CDR policy. Stored CDR policies you edit on the Policies page apply to ICAP, the CDR API, Gatekeeper and transfers, not to submission scoring. A `clean` or `unsupported` outcome scores 0. Otherwise each removed or remedied item is placed in one of three buckets by its code, and each non-empty bucket adds its heuristic once: `CDR-1` 200, `CDR-2` 150, `CDR-3` 200, at most 550 per file.',
          'Under the default policy, most real PDFs, Office documents and photos have at least one `CDR-2` item (metadata, links, signatures, image re-encoding), so they score 150 and are `suspicious` on that alone.',
        ],
        table: {
          headers: ['ID range', 'Family', 'Examples and bucket'],
          rows: [
            {
              cells: [
                '1001–1013',
                'PDF',
                '`PDF-JS` → `CDR-3`; `PDF-ACROFORM`, `PDF-ENCRYPTED` → `CDR-1`; `PDF-ACTION`, `PDF-EMBEDDED`, `PDF-URI`, `PDF-GOTO`, `PDF-META`, `PDF-SIG`, `PDF-IMAGE`, `PDF-PRUNE` → `CDR-2`',
              ],
            },
            {
              cells: [
                '2001–2017',
                'OOXML',
                '`OOXML-VBA`, `OOXML-ACTIVEX`, `OOXML-DDE` → `CDR-1`; `OOXML-OLE`, `OOXML-EXTREL`, `OOXML-META`, comments, tracked changes, hidden data, fields, fonts, images → `CDR-2`',
              ],
            },
            {
              cells: [
                '3001–3005',
                'HTML and SVG',
                '`HTML-SCRIPT`, `HTML-EVENT`, `HTML-URI` → `CDR-3`; `HTML-EMBED` → `CDR-2`; `SVG-XXE` → `CDR-1`',
              ],
            },
            {
              cells: [
                '4001–4004',
                'Images',
                '`IMG-METADATA`, `IMG-REENCODE` → `CDR-2`; `IMG-TRAILING`, `IMG-DIMLIMIT` → `CDR-1`',
              ],
            },
            {
              cells: [
                '5001–5006',
                'Archives',
                'Zip Slip, executable members and placeholders → `CDR-1`; `ARCH-LIMIT`, `ARCH-MANIFEST` → `CDR-2`',
              ],
            },
            {
              cells: [
                '6001–6013',
                'Email, CSV, RTF, ODF, watermark',
                'All fall through to `CDR-1`.',
              ],
            },
            {
              cells: ['9001–9006', 'System limits', 'Size, zero bytes, stream bomb, object count, timeout, unsupported → `CDR-1`.'],
            },
          ],
        },
        callout: {
          tone: 'tip',
          title: 'Read the code, not the numeric ID',
          body: 'Engines emit some item codes outside the 64-item catalogue and record them against a related, sometimes reused, numeric ID. Scoring is keyed on the code, so read the code column of a CDR table.',
        },
      },
      {
        id: 'lists',
        heading: 'Safelist and badlist behaviour',
        bullets: [
          'Entry types: `file` (hashes), `tag` (tag type and value) and `signature` (signature name). Disabled, expired or over-classified entries never match.',
          'File entries match on SHA-256, SHA-1 and MD5 only. `ssdeep` and `tlsh` values are accepted but never used for matching.',
          'The badlist is checked first. A badlist hit gives `SB-1` (+1000) and the safelist is not consulted. Otherwise a safelist hash gives `SB-2` (-1000) and the file is dropped from later stages, unless the submission used `deep_scan` or `ignore_filtering`.',
          'A `signature` safelist entry zeroes a heuristic, on any file, when every one of its signature keys has a matching entry. A heuristic with several keys (for example `SCR-1` with `JS` and `AA`) needs all of them. `MDE-2`, `MDE-CLOUD-3` and `VULN-3` have no keys and cannot be zeroed this way.',
          'A safelisted tag is moved aside; a section’s score becomes 0 only if every tag in it is safelisted. Badlisted tags always add `BL-TAG` (+1000).',
          'List changes invalidate the result cache for new submissions; existing results are not re-scored.',
        ],
      },
      {
        id: 'classification-effects',
        heading: 'How classification affects detection',
        table: {
          headers: ['Effect', 'Rule'],
          rows: [
            {
              cells: [
                'Egress guardrail',
                'Restricted files (at or above `TLP:AMBER+STRICT` or `PROTECTED`, any caveat or group, or an empty marking) are not sent to cloud engines, remote `clamd`, public ICAP or MetaDefender Core endpoints, or OSV.dev, so those engines contribute no score.',
              ],
            },
            { cells: ['Signatures', 'YARA signatures the submission or submitter cannot see are not run.'] },
            { cells: ['Lists', 'List entries above the submission or submitter are ignored.'] },
            {
              cells: [
                'Result classification',
                'Each result takes the highest of the submission, file, service default and section classifications.',
              ],
            },
            {
              cells: ['Visible score', 'Users who cannot see some results get a recalculated `max_score` and verdict.'],
            },
          ],
        },
      },
      {
        id: 'worked-example',
        heading: 'Worked example: scores add up',
        paragraphs: [
          'A PDF has a JavaScript action that runs when it is opened, and links to a web page. It scores 1550 (`highly_malicious`), because each heuristic that fires on a file adds its score:',
        ],
        table: {
          headers: ['Heuristic', 'Score', 'Why it fires'],
          rows: [
            {
              cells: [
                '`YARA-1` `Suspicious_PDF_JavaScript`',
                '500',
                '`/JS` and `/OpenAction` are there, each followed by a value.',
              ],
            },
            { cells: ['`SCR-1`', '350', 'The same names, as keys of the document.'] },
            { cells: ['`CDR-3`', '200', 'The script had to be removed.'] },
            { cells: ['`CDR-1` and `CDR-2`', '350', 'So had the action and the link.'] },
            { cells: ['`FS-1`', '150', 'The address of the web page.'] },
          ],
        },
      },
      {
        id: 'overlaps',
        heading: 'Same evidence, several heuristics',
        paragraphs: [
          'For true positives this stacking is harmless. For false positives it is why a single chance match can cross several verdict bands.',
        ],
        table: {
          headers: ['Evidence', 'Heuristics that typically fire together', 'Combined'],
          rows: [
            { cells: ['PDF `/JS` with `/OpenAction` or `/AA`', '`YARA-1` 500, `SCR-1` 350, plus CDR items when the names are real PDF keys', 'up to 1250'] },
            { cells: ['PE importing injection APIs', '`YARA-1` 700, `BIN-2` 500', '1200'] },
            { cells: ['Office macro with auto-open', '`YARA-1` 650, `SCR-4` 500, `CDR-1` 200', '1350'] },
            { cells: ['PowerShell download cradle', '`YARA-1` 600, `SCR-3` 450, plus `FS-2` 400 if encoded', '1050 to 1450'] },
            { cells: ['Reverse shell one-liner', '`YARA-1` 750, `SCR-3` 450', '1200'] },
            { cells: ['`curl ... | sh`', '`YARA-1` 600, `SCR-3` 450', '1050'] },
            { cells: ['HTML smuggling', '`YARA-1` 550, `SCR-2` 350, `CDR-3` 200', '1100'] },
            { cells: ['Credential dumper', '`YARA-1` 900, `BIN-3` 250, `FS-4` 250', 'up to 1400'] },
            { cells: ['Badlisted IOC tagged by two services', '`BL-TAG` 1000 per service result', '2000'] },
          ],
        },
      },
      {
        id: 'diagnose',
        heading: 'Diagnose a score',
        steps: [
          {
            title: 'Find the file that set the score',
            body: '`max_score` is the highest file score. Open the submission and look at the file tree, or `per_file_scores` in `GET /api/v4/submission/full/{sid}`. The responsible file may be an extracted child, not the file you submitted.',
            actionLabel: 'Open Submissions',
            actionTo: '/submissions',
          },
          {
            title: 'List the heuristics on that file',
            body: 'Each service result lists sections, and each section may carry one heuristic with a score. The file score is their sum. The Detection summary groups heuristics by their own score band, so `SCR-1` (350) shows as suspicious even on a highly malicious submission.',
          },
          {
            title: 'Read each trigger and its evidence',
            body: 'Compare each heuristic with its trigger on this page. Section tables show offsets, samples, counts and masked values; binary noise around a match usually means a chance match.',
            actionLabel: 'Open Heuristics',
            actionTo: '/manage/heuristics',
          },
          {
            title: 'Look for double counting',
            body: 'Check whether several heuristics are scoring the same evidence (see the table above).',
          },
          {
            title: 'Check for absent engines and errors',
            body: 'If you expected an antivirus opinion and there is no section from that engine, it was probably not configured, or the classification blocked egress. Timeouts and depth or file limits mean part of the tree was not analysed; errors do not change the score.',
            actionLabel: 'Open Services',
            actionTo: '/manage/services',
          },
          {
            title: 'Check for fail-closed sections',
            body: '`CLAMAV-2`, `ICAPAV-3`, `MDCORE-3` and `MDE-2` mean an engine outage, not malware.',
            actionLabel: 'Open Status',
            actionTo: '/status',
          },
        ],
      },
      {
        id: 'false-positives',
        heading: 'Common false-positive sources',
        table: {
          headers: ['Symptom', 'Likely cause', 'Evidence to look for'],
          rows: [
            { cells: ['Benign PDF is `suspicious` (150)', '`CDR-2` from external links under the default CDR policy, or `FS-1` from the addresses themselves.', 'CDR table shows only `PDF-URI`.'] },
            { cells: ['Benign Office file has `SCR-4` (500)', 'It has macros, or it loads a template, an object or a picture from somewhere else.', 'The SCR-4 table names it.'] },
            { cells: ['Version strings produce `FS-1`', 'Dotted version numbers parsed as public IPv4 addresses.', '`network.static.ip` values like `4.2.1.15`.'] },
            { cells: ['Any document has `DLP-2` (300)', '`DLP-AU-TFN` on a spaced or hyphenated 9-digit group, or `DLP-US-SSN` on a `NNN-NN-NNNN` pattern. Neither needs a keyword.', 'DLP table rule IDs and masked values.'] },
            { cells: ['Every document has `DLP-2` after a change', '`ProactiveDlp` `policy_mode` set to `strict` or `redact`, which reports email and phone numbers.', 'Rule IDs `DLP-PII-EMAIL`, `DLP-PII-PHONE`.'] },
            { cells: ['Legitimate Windows software has `BIN-2`, `BIN-3` or `BIN-4`', 'A single matching import such as `RegSetValueEx` or `WriteProcessMemory`.', 'Import names in the section.'] },
            { cells: ['Security training material scores highly', 'Built-in YARA rules and `SCR-3` match quoted strings such as `mimikatz` or `IEX`.', 'YARA match snippets in prose.'] },
            { cells: ['Everything is `highly_malicious`', 'An AV connector is down with fail-closed on, or an ICAP appliance returns 403 for a policy reason.', '`CLAMAV-2`, `ICAPAV-3`, `MDCORE-3`; ICAP threat `ICAP-Blocked-403`.'] },
            { cells: ['A colleague sees a different score', 'Clearance-based redaction recalculates the score.', 'Summary shows `filtered: true`.'] },
          ],
        },
      },
      {
        id: 'tune',
        heading: 'Tune detection',
        table: {
          headers: ['Goal', 'Method', 'Scope and cost'],
          rows: [
            {
              cells: [
                'Trust one specific file',
                'Add its SHA-256 (or SHA-1 or MD5) to the safelist. `SB-2` -1000 and the file is dropped.',
                'That exact file only. Use an expiry where possible. A badlist match on the same file wins.',
              ],
              actionLabel: 'Safelist',
              actionTo: '/manage/safelist',
            },
            {
              cells: [
                'Silence one YARA rule',
                'Set the signature’s status to `NOISY` or `DISABLED`.',
                'All files. Both statuses stop the rule running.',
              ],
              actionLabel: 'Signatures',
              actionTo: '/manage/signatures',
            },
            {
              cells: [
                'Make a YARA rule stricter or score lower',
                'Edit the signature: tighten the condition or lower `meta.score`.',
                'All files. Edited built-in rules are not overwritten at restart.',
              ],
              actionLabel: 'Signatures',
              actionTo: '/manage/signatures',
            },
            {
              cells: [
                'Zero a heuristic everywhere for one cause',
                'Add a `signature` safelist entry for each signature key, for example `high_entropy`, `gantry_builtin.Suspicious_PDF_JavaScript`, `DLP-AU-TFN` or `PDF-META`.',
                'Global, for every heuristic that records that key. Weigh the detection you lose.',
              ],
              actionLabel: 'Safelist',
              actionTo: '/manage/safelist',
            },
            {
              cells: [
                'Ignore a known-good IOC',
                'Add a `tag` safelist entry, for example `network.static.domain` = `schemas.openxmlformats.org`.',
                'Zeroes a heuristic only when every tag in its section is safelisted.',
              ],
              actionLabel: 'Safelist',
              actionTo: '/manage/safelist',
            },
            {
              cells: [
                'Stop a service scoring a file type',
                'Add the type to the service’s `rejects` regex (for example `|document/pdf` on `Characterize`), or disable the service.',
                'All submissions. The service also stops producing its informational sections for that type.',
              ],
              actionLabel: 'Services',
              actionTo: '/manage/services',
            },
            {
              cells: [
                'Skip a service for one submission',
                'Deselect it on the Submit page, or use `services.excluded` in the API.',
                'That submission only.',
              ],
              actionLabel: 'Submit',
              actionTo: '/submit',
            },
            {
              cells: [
                'Change DLP sensitivity',
                'Set `ProactiveDlp` `policy_mode` in the service’s `config` or `submission_params`.',
                'All submissions. Custom rules cannot be applied to pipeline scoring.',
              ],
              actionLabel: 'Services',
              actionTo: '/manage/services',
            },
            {
              cells: [
                'Change what raises an alert',
                '`GANTRY_ALERT_THRESHOLD` (default 500). For Gatekeeper flows, the profile’s `max_threat_score`.',
                'Alerting and gating only. Verdict bands are fixed.',
              ],
            },
            {
              cells: [
                'Avoid outage-driven verdicts',
                'Leave fail-closed off for AV connectors unless you want outages to block files.',
                'All files scanned by that connector.',
              ],
            },
            {
              cells: [
                'Re-score after a tuning change',
                'Scan the submission again. List changes already invalidate the cache; use `ignore_cache` for other changes.',
                'That submission.',
              ],
            },
          ],
        },
      },
      {
        id: 'cannot-tune',
        heading: 'What you cannot change',
        bullets: [
          'A built-in heuristic’s score. Heuristic endpoints and the Heuristics page are read-only, and services emit fixed scores.',
          '`signature_score_map` on heuristic definitions. It is stored but never read.',
          'The CDR policy used for submission scoring. `CdrSanitizer` always uses the built-in `default` policy.',
          'The verdict bands (0, 100, 500, 1000).',
        ],
      },
      {
        id: 'full-reference',
        heading: 'Full detection reference',
        paragraphs: [
          'The Markdown reference includes every trigger in full, the complete 64-item CDR catalogue and codes emitted outside it, all YARA engine limits, external engine configuration and a source map.',
        ],
        table: {
          headers: ['Document', 'What it covers'],
          rows: [
            {
              cells: [
                'Detection and Scoring Reference',
                'Pipeline, services, heuristics, YARA, DLP, CDR catalogue, lists, external engines, classification and tuning.',
              ],
              actionLabel: 'Open on GitHub',
              actionTo: GITHUB_DETECTION_REFERENCE,
            },
          ],
        },
      },
    ],
  },
];
