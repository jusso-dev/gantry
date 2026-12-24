# Enterprise and government readiness

What a security or procurement team would find missing in Gantry today, and what they would find in place. Every line was checked against the code on 24 December 2026.

This is the project's own assessment. It is not an accreditation, and nobody outside the project has reviewed it.

## Summary

Gantry can be evaluated and piloted now, on a single server. These four things stand between it and a production purchase by a government agency or a large enterprise:

1. **No independent assurance.** There has been no outside penetration test and no IRAP assessment.
2. **No high availability.** It runs as one server, with SQLite and local disk.
3. **No SAML, and no direct Active Directory connection.** Sign-in uses OpenID Connect.
4. **No packaging for Kubernetes or for offline installation.** There is a container image and a binary.

## Gaps

### Must be closed for most production purchases

| Gap | Detail |
| :--- | :--- |
| Penetration test and IRAP assessment | Both need accredited assessors. The [ISM controls matrix](ISM_CONTROLS_MATRIX.md) and `scripts/generate-assurance-bundle.sh` give them a starting point. |
| High availability | One SQLite writer and one local file store (`LocalFileStore` is the only `BlobStore`). Live events, rate limits, and sign-in throttling are held in memory. Several servers would need a shared database, shared storage, and a shared queue. |
| Recovery is manual | [Backup and restore](BACKUP_AND_DR.md) are documented scripts. There is no built-in backup command. |

### Likely to be raised

| Gap | Detail |
| :--- | :--- |
| SAML and LDAP | Not available. An identity provider that speaks OpenID Connect can stand in front of either. |
| Phishing-resistant MFA | Local accounts use TOTP codes. There are no passkeys or smart cards. Single sign-on can require them at the identity provider. |
| MFA and single sign-on | `GANTRY_REQUIRE_MFA` asks reviewers for a Gantry TOTP code. Enrolling needs a Gantry password, which people who use single sign-on do not have, so they cannot review transfers while it is on. |
| Auditors cannot read the audit log | The log, its verification, and its export need an administrator. The `auditor` role covers transfers only. |
| Audit events in SIEM | Alerts, scan results, separation-of-duties refusals, and threat-intelligence changes are forwarded. Other audit events, such as sign-ins and policy changes, stay in Gantry's own log. |
| Bootstrap password | Nothing forces the first administrator to change it. |
| Content security policy | It still allows inline scripts. |
| Sandbox | File parsers run with system call filtering (seccomp) and resource limits, but without Landlock or a separate network namespace. Text recognition and the marking and DLP checks run in the main process. |
| Kubernetes and offline installation | No Helm chart, signed offline bundle, or systemd unit. |
| Vulnerability data | The offline OSV file is not signature-checked and there is no screen to upload it. |

### Limits of the content checks

[The assurance matrix](ASSURANCE_MATRIX.md) lists these. The main ones:

- Text recognition reads printed English. It misses some words and does not read handwriting.
- Malware detection is only as good as the engines and rules you connect.
- ICAP checks what files say only on uploads, and only if you name an upload policy.

## In place

| Area | What exists | Turned on by default |
| :--- | :--- | :--- |
| Sign-in | OpenID Connect with PKCE for Entra ID, Okta, Keycloak, and others; TOTP with recovery codes; sessions that end after 15 minutes without activity | Yes |
| Encryption in transit | TLS 1.3 for the console, API, and ICAP; client certificates; syslog over TLS | When you supply certificates |
| Encryption at rest | AES-256-GCM for stored files and secrets; optional FIPS 140-3 build | No: `--encrypt-at-rest` |
| Audit log | Hash-chained, protected from changes by database triggers, verifiable offline, and exported with a signature | Yes |
| Recovery from crashes | Interrupted scans resume at start-up; SIEM events are retried and kept if they cannot be delivered | Yes |
| Failing safely | Files are held if an antivirus engine, rule, or content check cannot finish | Yes |
| Separation of duties | Nobody can approve their own transfer; up to 10 approvers can be required | Yes |
| Australian content | PSPF and ISM markings and caveats; ABN, ACN, BSB, TFN, Medicare, and passport numbers | Markings: `--classification-preset au-pspf-ism` |
| Supply chain | Image scanning, component list, and build provenance in CI; pinned actions; licence and advisory checks | Yes |
| Evidence | Formal proofs of the core rules, fuzzing of the file parsers, and tests of every release path | — |
