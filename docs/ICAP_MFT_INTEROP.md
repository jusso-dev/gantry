# ICAP & ICAPS (TLS) Interoperability Guide for MFT and Web Proxies

Gantry includes a built-in pure-Rust **RFC 3507 ICAP / ICAPS (TLS)** Content Disarm & Reconstruction (CDR) server designed to integrate directly with Managed File Transfer (MFT) platforms, reverse proxies, and secure web gateways.

## 1. Enabling ICAP or ICAPS (TLS)

### Plaintext ICAP (Trusted Private Segment — Port 1344)
```bash
gantry \
  --bind 0.0.0.0:8080 \
  --icap-bind 0.0.0.0:1344 \
  --icap-policy strict
```

### Encrypted ICAPS over TLS (Recommended for Production — Port 11344)
```bash
gantry \
  --bind 0.0.0.0:8080 \
  --icap-bind 0.0.0.0:11344 \
  --icap-tls-cert /etc/gantry/tls/icaps-fullchain.pem \
  --icap-tls-key /etc/gantry/tls/icaps-privkey.pem \
  --icap-policy strict
```

Environment variable equivalents:
- `GANTRY_ICAP_BIND=0.0.0.0:11344`
- `GANTRY_ICAP_POLICY=strict`
- `GANTRY_ICAP_TLS_CERT=/etc/gantry/tls/icaps-fullchain.pem`
- `GANTRY_ICAP_TLS_KEY=/etc/gantry/tls/icaps-privkey.pem`

### Supported ICAP Services & Response Semantics

The service path in the URI (`/respmod`, `/reqmod`) is not used by Gantry: only the ICAP method and the optional `?policy=` parameter matter. The paths below are conventions that most clients expect.

| URI | Method | Behaviour |
| --- | --- | --- |
| `icap://<host>:1344/respmod` (or `?policy=strict`) | `RESPMOD` | Inspects & CDR-rebuilds response file bodies. Returns `204 No Modifications Needed` (when `Allow: 204` is sent and file is unmodified clean), `200 OK` with updated `Content-Length` and the **sanitised file bytes** when rebuilt, or `200 OK` with `X-Infection-Found` + encapsulated `HTTP/1.1 403 Forbidden` JSON report when blocked by policy. |
| `icap://<host>:1344/reqmod` (or `?policy=strict`) | `REQMOD` | Strips `Range` / `If-Range` headers (prevents byte-range evasion), inspects & CDR-rebuilds uploaded bodies and `multipart/form-data` file parts. |
| `icap://<host>:1344/respmod` | `OPTIONS` | Advertises `Methods: RESPMOD, REQMOD`, `Allow: 204`, `Preview: 0`, `ISTag`, and `Max-Connections: 100`. |

### Checking outbound files

By default ICAP scans and rebuilds files in both directions but does not look at what they say. To stop marked or sensitive files leaving, name a transfer policy and the classification of the destination:

```bash
gantry \
  --icap-bind 0.0.0.0:1344 \
  --icap-upload-policy web-uploads \
  --icap-upload-classification OFFICIAL
```

- **What is checked:** Every upload (`REQMOD`), including text typed into a form. A file is blocked if it is marked above the destination, or contains a caveat or dirty word from the policy. If the policy requires clean DLP, sensitive data also blocks it.
- **Destination:** Defaults to the lowest classification, which is the strictest.
- **Products that send outbound files as `RESPMOD`,** as the GoAnywhere and MOVEit setups below do, must add `outbound=true` to the service address, for example `respmod?policy=strict&outbound=true`. Otherwise Gantry treats the file as a download. If no upload policy is set, Gantry refuses these requests.
- **Blocked files are not held for approval,** because the sender is waiting for an answer. The response gives the reason (`ICAP-UPLOAD-POLICY`), and the audit log records it as `icap.upload` with the client address, user, and destination if the proxy sends them (`X-Client-IP`, and `X-Authenticated-User` or `X-Client-Username`).
- **Not checked:** the page address and headers of a request, and ordinary downloads.
- **Your proxy must inspect HTTPS.** Uploads it cannot decrypt never reach Gantry.

**Hardening guarantees:**
- HTTP `206 Partial Content` / `Content-Range` responses in `RESPMOD` fail closed (ICAP `200 OK` carrying an encapsulated HTTP `403 Forbidden`) to prevent fragmenting malicious payloads across range requests.
- Untrusted document reconstruction executes inside Gantry's isolated `--cdr-worker` sandbox (`GANTRY_CDR_SANDBOX=true`).
- Files are malware-scanned with Gantry's local engines (hash lists, YARA, and ClamAV or Defender if configured) as well as rebuilt. Known malware is always blocked. A file that only looks suspicious is delivered if its rebuilt copy scans clean.
- If a configured engine is down or a file cannot be fully inspected, the file is blocked. Alert on `scan_incomplete_count`, or `gantry_icap_scan_blocks_total{cause="scan_incomplete"}` in Prometheus: a rising count usually means antivirus is unavailable.
- To skip scanning because another product already does it, set `sys.icap_malware_scan` to `false` on a custom CDR policy and select it with `?policy=`. Files are still rebuilt.
- Scanned files carry `X-Gantry-Scan-Engines`, naming the engines that cleared them. Log it at the proxy as evidence.
- Every `RESPMOD`/`REQMOD` result emits `X-Gantry-CDR-Outcome` (`clean`, `sanitised`, `disallowed`), `X-Gantry-CDR-Policy`, `X-Applied-Policy`, and `X-Gantry-Result-Code`. `OPTIONS` replies and ICAP error replies (`400`/`404`/`405`/`408`/`500`/`503`) carry none of these headers.

---

## 2. Fortra GoAnywhere MFT Integration

GoAnywhere MFT natively calls ICAP/ICAPS servers from **Resources → ICAP Servers** inside Workflows and Triggers.

1. In GoAnywhere Admin, navigate to **Resources → ICAP Servers → Add ICAP Server**.
2. Set:
   - **Host:** `<gantry-host>`
   - **Port:** `11344` (with **Use SSL/TLS** enabled) or `1344` (plaintext internal VLAN)
   - **Service Name:** `respmod?policy=strict` for incoming files, or `respmod?policy=strict&outbound=true` for files being sent out ([why](#checking-outbound-files))
   - **Mode:** `RESPMOD`
   - **Allow 204:** Checked
3. In your inbound/outbound **Workflow** (e.g. after SFTP/HTTPS upload trigger):
   - Add an **ICAP** task targeting the Gantry ICAP Server resource.
   - Set **Input File** to `${uploadedFile}` and **Output File** to `${sanitisedFile}` so GoAnywhere captures the CDR-rebuilt bytes returned by Gantry's `200 OK` RESPMOD response.
   - Configure **On Error / Virus Found** (`X-Infection-Found` header) to quarantine the upload and notify the security team.
   - Continue delivery using `${sanitisedFile}` (never the original uploaded file).

---

## 3. Progress MOVEit Transfer Integration

Progress MOVEit Transfer supports Content Scanning via ICAP/ICAPS (**Settings → System → Content Scanning**).

1. Navigate to **Settings → System → Content Scanning → Add Scanner**.
2. Set:
   - **Scanner Type:** `ICAP (Content Disarm / AV)`
   - **URL:** `icaps://<gantry-host>:11344/respmod?policy=strict` (or `icap://<gantry-host>:1344/respmod?policy=strict`). For files being sent out, add `&outbound=true` ([why](#checking-outbound-files))
   - **Allow 204:** Enabled
   - **Block on Scanner Error:** **Enabled (Fail Closed)**
   - **Replace File with Cleaned Content:** **Enabled** (so MOVEit stores Gantry's CDR-rebuilt bytes returned in `RESPMOD`)
3. Click **Test Connection** — MOVEit sends an `OPTIONS` probe and validates `ISTag` and `Methods: RESPMOD, REQMOD`.

---

## 4. Squid Web Proxy Integration

Add the following to `squid.conf` to sanitise web downloads (`RESPMOD`) and file uploads (`REQMOD`) through Gantry:

```squid
icap_enable on
icap_send_client_ip on
icap_send_client_username on
icap_preview_enable off
icap_service_failure_limit -1

# Gantry cannot inspect compressed pages, so ask web sites not to compress them.
request_header_access Accept-Encoding deny all

# Use icaps://...:11344/respmod?policy=strict when TLS is enabled
icap_service gantry_resp respmod_precache bypass=0 icap://127.0.0.1:1344/respmod?policy=strict
icap_service gantry_req  reqmod_precache  bypass=0 icap://127.0.0.1:1344/reqmod?policy=strict

adaptation_access gantry_resp allow all
adaptation_access gantry_req  allow all
```

Setting `bypass=0` guarantees Squid fails closed if the CDR gateway is unreachable.

This is the strictest setup, meant for fetching documents rather than browsing. The `strict` policy blocks any page that contains a script, and Gantry blocks every download it cannot rebuild, including style sheets, scripts and fonts. Most web sites will not work.

### If people need to browse normal web sites

1. Change `policy=strict` to `policy=default` on the `gantry_resp` line. Gantry then removes scripts from pages instead of blocking the page.
2. Let the parts of a page skip Gantry by putting these lines **before** `adaptation_access gantry_resp allow all`:

```squid
# squid-browsing
acl page_part rep_mime_type -i ^text/css ^(text|application)/(x-)?javascript ^application/json ^font/ ^application/(x-)?font
acl saved_file rep_header Content-Disposition -i attachment
adaptation_access gantry_resp deny page_part !saved_file
reply_header_add X-Content-Type-Options nosniff page_part
```

Pages still lose the scripts written inside them, so sites that depend on those will not work fully.

**This is a trade-off.** Page parts are not scanned, and a hostile site chooses the type it declares. `nosniff` stops browsers treating them as anything else, but use this only where browsers are isolated or patched promptly. Files sent as downloads still go through Gantry.

### What happens to uploads

- **Forms and JSON:** Typed text is passed on unchanged once checked. This includes percent-encoded, JSON-escaped and Base64 text. A file inside the text, such as a Base64 document in JSON, is passed on only if it needs no rebuilding.
- **Other request types** are blocked if Gantry cannot rebuild them.
- **Encrypted or otherwise encoded text** cannot be read, so it is not caught.

---

## 5. Verification

Probe a running ICAPS instance with `openssl s_client` (or plaintext ICAP with `nc`):

```bash
# ICAPS TLS OPTIONS probe
printf 'OPTIONS icaps://127.0.0.1:11344/respmod ICAP/1.0\r\nHost: 127.0.0.1:11344\r\nEncapsulated: null-body=0\r\n\r\n' \
  | openssl s_client -connect 127.0.0.1:11344 -quiet
```

Check live metrics (`requests_total`, `clean_count`, `sanitised_count`, `disallowed_count`, `malware_blocked_count`, `scan_incomplete_count`, `upload_blocked_count`, `errors_count`) via `GET /api/v4/system/icap/` or Prometheus `/metrics` (admin-only unless `GANTRY_METRICS_PUBLIC=true`).
