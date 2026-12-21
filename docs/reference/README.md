# Gantry Reference Manual

> **Gantry is open-source software** under the [Apache License 2.0](../../LICENSE). Source: [github.com/yumaitau/gantry](https://github.com/yumaitau/gantry). Every feature documented here is free to use. See [Open Source & Licensing](../OPEN_SOURCE.md).

This manual is the exhaustive reference for Gantry: every configuration option, every API endpoint, every console page with all of its controls and step-by-step user flows, and exactly how files are scored. It is written from the source code. Where the code's behaviour is unclear or looks like a defect, the page says so instead of guessing.

For guided, task-based walkthroughs start with the [User & Analyst Guide](../USER_GUIDE.md) or the [Administrator & Deployment Guide](../ADMIN_GUIDE.md). Come here when you need the full detail.

## Deployment and integration

| Reference | What it covers |
| --- | --- |
| [Configuration Reference](CONFIGURATION.md) | Every command-line flag and environment variable (server, TLS/mTLS, auth, encryption, sandbox, ICAP, SMTP, AV engines, cloud intelligence, SIEM sinks), defaults and constraints, data-directory files, and example production and air-gapped configurations. |
| [API Reference](API_REFERENCE.md) | Every HTTP endpoint (168 method and path pairs), authentication and role requirements, parameters, responses and errors, plus the MCP tools, WebSocket streams, OpenAPI document, ICAP server and SMTP gateway. |
| [Detection and Scoring Reference](DETECTION_REFERENCE.md) | The analysis pipeline, every service and heuristic with its score, built-in YARA rules, DLP rules and presets, the CDR item catalogue, how scores add up to a verdict, and how to diagnose and tune false positives. |

## Console reference

One page per screen in the web console. Each lists who can use it, the layout, every control with its options and defaults, numbered user flows including failure paths, and the API endpoints behind it.

| Area | Page | Route |
| --- | --- | --- |
| Getting around | [Navigation and app shell](console/navigation.md) | all |
| | [Sign in](console/login.md) | `/login` |
| | [Overview (dashboard)](console/dashboard.md) | `/` |
| | [Knowledge Centre](console/docs-page.md) | `/docs` |
| Clean and analyse | [Clean file](console/clean-file.md) | `/clean` |
| | [Submit](console/submit.md) | `/submit` |
| | [Submissions](console/submissions.md) | `/submissions` |
| | [Submission detail](console/submission-detail.md) | `/submission/:sid` |
| | [Gatekeeper](console/gatekeeper.md) | `/gatekeeper` |
| Triage | [Alerts](console/alerts.md) | `/alerts` |
| | [Search](console/search.md) | `/search` |
| | [Workflows](console/workflows.md) | `/manage/workflows` |
| Transfers | [Transfers](console/transfers.md) | `/transfers` |
| | [External share recipient page](console/public-share.md) | `/share/:token` |
| Detection management | [Signatures (YARA)](console/signatures.md) | `/manage/signatures` |
| | [Heuristics](console/heuristics.md) | `/manage/heuristics` |
| | [Badlist and Safelist](console/lists.md) | `/manage/badlist`, `/manage/safelist` |
| | [Services](console/services.md) | `/manage/services` |
| Administration | [Policies (CDR policies)](console/policies.md) | `/manage/policies` |
| | [Users](console/users.md) | `/admin/users` |
| | [System status](console/status.md) | `/status` |
| | [Account and API keys](console/account.md) | `/account` |

Exact routes for every page are listed in [Navigation and app shell](console/navigation.md).

## Known issues found while writing this manual

Writing every flow from the code surfaced behaviour that contradicts the console labels or the guides. Each reference page notes the issues for its area. The most significant are tracked here so they can be fixed in code:

- **Threat feed import fails from the console:** Gatekeeper sends the feed as `content`, but the API requires `data` (`GatekeeperPage.tsx` vs `routes/gatekeeper.rs`).
- **TOTP enrol and disable fail from the Transfers page when authentication is on:** the page does not send the required `current_password`.
- **Changing your password signs you out everywhere:** it revokes all your sessions, including the current one, and all your API keys, although the message says only other sessions are revoked.
- **Creating a user or API key with an existing name silently replaces it.**
- **The shipped `docker-compose.yml` refuses to start on a fresh volume**, because it defaults the admin password to `gantry-admin` while binding `0.0.0.0`. Its health check also calls `curl`, which the runtime image does not contain.
- **`GANTRY_ADMIN_PASSWORD` has no `gantry-admin` default in current code:** if unset on a loopback bind, a random password is written to `bootstrap-admin-password.txt` in the data directory; on any other bind Gantry refuses to start. Older text describing a `gantry-admin` default is out of date.
- **Admin-only controls are shown to non-admin users** on Services, Signatures, Workflows and Badlist/Safelist; they fail with `Administrator privileges required`.
- **SSO cannot be started from the browser:** the sign-in page has no SSO button, and the authorise endpoint returns JSON instead of redirecting.

See each page for the full list and source references.
