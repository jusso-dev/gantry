# System status

> Route: `/status` (tabs: `?tab=connections`, `?tab=audit`) · Source: `frontend/src/pages/StatusPage.tsx`, `frontend/src/components/AuditLog.tsx` · Access: any signed-in user; destinations for results and tests are for administrators, the audit log for administrators and auditors

![System status](../../assets/screenshots/06-siem-status.png)

## Purpose and access

See whether Gantry and its scanners work, what other systems it is connected to, and who did what. It is under **System → Status**. **Not updating** at the bottom of the side list also leads here.

| Tab | What it has | Who |
| --- | --- | --- |
| **Health** | The server, antivirus engines, and threat intelligence | Everybody. Administrators also see storage, waiting files, the sandbox, and details of the engines, and can test them. |
| **Connections** | The web and mail gateways, where results go, and addresses for programs | Everybody. **Results go to** is for administrators. |
| **Audit log** | Who did what | Administrators, and auditors with the highest clearance |

**Health** and **Connections** reload every 10 seconds.

If entries are missing from the audit log, an alert at the top says how many. The server log says what is missing. "The audit log cannot be written to, so no files are released." most often means that the disk of the server is full.

## Health

| Field | Meaning |
| --- | --- |
| **Version**, **Running for**, **Storage** | The server, and how much its stored files take up |
| **Files waiting** | Only there when files wait to be scanned |
| **Sandbox** | **On**, or in red **Off: files are opened in the server itself** |

**Antivirus and threat intelligence** has a row for each engine that is set up, with its version and the age of its definitions if they are known.

- **Does not answer** means that Gantry cannot reach it. **Does not answer, so files are held** means that nothing is let through until it does.
- **Test** tries it, and says how long it took and what it answered.

**Not set up** opens a list of the others, for administrators with the environment variables that they need:

| Engine | Settings |
| --- | --- |
| ClamAV | `GANTRY_CLAMD_ADDR` (and `GANTRY_CLAMAV_FAIL_CLOSED=true` to hold files when it does not answer) |
| Microsoft Defender on this server | `GANTRY_MDE_LOCAL_CMD` (and `GANTRY_MDE_LOCAL_FAIL_CLOSED=true`) |
| Microsoft Defender in the cloud | `GANTRY_MDE_TENANT_ID`, `GANTRY_MDE_CLIENT_ID`, `GANTRY_MDE_CLIENT_SECRET` |
| OPSWAT MetaDefender Core | `GANTRY_METADEFENDER_CORE_URL` (and `GANTRY_METADEFENDER_CORE_API_KEY`) |
| Antivirus products that speak ICAP | `GANTRY_ICAP_AV_ENDPOINTS`, for example `eset=icap://host:1344/avscan` |
| OPSWAT MetaDefender Cloud | `GANTRY_METADEFENDER_API_KEY` |
| VirusTotal | `GANTRY_VT_API_KEY` |

The YARA scanner is built in and always on. [Services](services.md) says how often each service ran and failed.

## Connections

### Web gateway (ICAP)

Only there if the gateway runs (`GANTRY_ICAP_BIND`). It is set up with environment variables, not here.

The first line says whether uploads are checked for markings, words, and sensitive data. If it is red, marked files can leave over the web. Set `--icap-upload-policy` to check them.

Below are the address, the CDR policy, and how many requests came in, were cleaned, and were blocked. **Not scanned** and **Errors** are only there if there are any. Files count as not scanned when an antivirus engine did not answer.

### Mail gateway

Only there if the gateway runs (`--smtp-bind`). It says where mail goes, whether it arrives and leaves encrypted, and how many messages were delivered unchanged, delivered with something removed, and held since the last start.

### Results go to

Send verdicts, alerts, and the audit log to a SIEM such as Sentinel, Splunk, or Elastic. For administrators.

| Column | Content |
| --- | --- |
| **Name** | And the kind, **Paused** if it is off, and the last error |
| **Address** | Secrets are left out |
| **What is sent** | From which score on, and whether the audit log is sent too |
| **Sent** | How many events. Below it, those that failed, those that are **waiting** to be sent again, and those that were **kept back for their marking**. |

**Add a destination**

1. Click **Add destination** and choose the **Kind**.
2. Enter a **Name**.
3. Choose which results are sent. **Results from a score of** 500, the value at first, sends malicious files only, and 0 sends everything.
4. Tick **Also send the audit log** if you want that. It sends every entry, whatever the score, with account names and the addresses that people sign in from, but without file names.
5. Fill in the fields of the kind:

   | Kind | What it needs |
   | --- | --- |
   | **CEF Syslog** | **Protocol**, **Syslog Host / IP**, and **Port** (6514 for TLS, otherwise 514). TLS also needs the **CA Certificate (PEM)** of the authority that issued the certificate of your syslog server. TCP and UDP are not encrypted, and UDP does not say whether an event arrived. |
   | **Splunk** | **Splunk URL**, such as `https://splunk.internal:8088`, and the **HEC Token**. Without an **Index (optional)**, the default index of the token is used. |
   | **Microsoft Sentinel** | **Target Webhook URL**: the address of the data collection rule in Azure Monitor. **Bearer Token (optional)**. |
   | **Elasticsearch** | The URL of the cluster, or a file name that ends with `.ndjson`, `.jsonl`, or `.log`, which Gantry writes in its data folder. **Index / Data Stream Name** is `gantry-events` at first. **Elastic API Key (optional)**. |
   | **Webhook (JSON)** | **Target Webhook URL**. The **Secret Header Value (optional)** is sent as `X-Gantry-Secret`, so that the receiver can check who is calling. |
   | **Microsoft Defender: block malicious files** | See below |

6. Click **Add destination**, and then **Test** in its row.

A destination cannot be changed. Delete it and add it again. **Delete** asks first. Events that still wait for it are lost, and its secret cannot be shown again. One that comes from an environment variable is back when Gantry restarts.

**Block malicious files in Microsoft Defender.** This tells Defender for Endpoint the hashes of files that Gantry found malicious.

| Field | What to enter |
| --- | --- |
| **MDE Geo Endpoint** | The region of your tenant. Australia at first. |
| **Entra ID Tenant ID**, **App Registration Client ID** | The app registration needs the permission `Ti.ReadWrite.All` |
| **Client Secret Env Var (recommended)** | The variable of the server with the secret. Its name has to start with `GANTRY_MDE_`. |
| **Inline Client Secret (optional)** | The secret itself, if you do not use a variable |
| **Indicator Action** | Block, block and quarantine, warn, or only log |
| **Expiration (days)** | How long Defender keeps each hash. 90 at first. |

Only files that analysis found malicious are sent. A transfer that a reviewer rejects, a file that a cleaning policy does not allow, a file on the safelist, and one whose alert was marked as not malicious are not.

**What is kept back.** Whatever the kind, events with a high marking are not sent: `TLP:AMBER+STRICT` and `TLP:RED`, or `PROTECTED` and above. `GANTRY_SIEM_ALLOW_RESTRICTED=true` changes that.

**If a destination does not answer,** Gantry keeps its newest 5,000 events, also across a restart, and sends them again, every 30 seconds at first and every 15 minutes at most. `GET /api/v4/system/sinks/{id}/dlq` lists them, and `POST …/dlq/replay` sends them at once.

### Addresses for programs

Each with a button to copy it:

| Text | Address | Sign-in |
| --- | --- | --- |
| **Scan a file and wait for the verdict** | `/api/v4/ingest/` | API key |
| **Tools for an AI assistant (MCP)** | `/api/v4/mcp` | API key |
| **Description of the API (OpenAPI)** | `/api/v4/openapi.json` | None |
| **Metrics (Prometheus)** | `/metrics` | Administrator, unless `GANTRY_METRICS_PUBLIC=true` |
| **Whether the server is ready** | `/readyz` | None |

## Audit log

Newest first. An auditor needs the highest clearance too, because entries can name files of any classification.

- Type the start of an action to find it, such as `auth` for everything about signing in, or `user.update`.
- Click a row for its details: the exact time with the time zone, the number of the entry, and what else was recorded. For a changed setting, it has each field with its value before and after. That a secret changed is shown, but not what it was.
- What was refused or went wrong is red.
- **Load older entries** goes further back. Entries that are written in the meantime wait behind **Show … new entries**, so that rows stay in place while you read.

To check that nobody altered the log, or to export it, use `GET /api/v4/system/audit/verify` and `GET /api/v4/system/audit/export?format=json`.

## API

- `GET /api/v4/system/status`, `/api/v4/system/icap`, `/api/v4/system/smtp`, `/api/v4/av/health`: for everybody, with less for those who are not administrators
- `POST /api/v4/av/test`: test an engine
- `GET`, `POST /api/v4/system/sinks`, `DELETE /api/v4/system/sinks/{id}`, `POST /api/v4/system/sinks/{id}/test`: destinations. The API also takes `sourcetype` and `source` for Splunk, and `token_url` for Defender.
- `GET /api/v4/system/audit?limit=&offset=&action=`: the audit log
