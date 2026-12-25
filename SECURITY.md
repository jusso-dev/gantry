# Security Policy

Gantry processes actively hostile, untrusted files (malware samples, exploit documents, polyglots, archive bombs) alongside sensitive threat intelligence marked up to `TLP:RED`. We take security vulnerabilities in Gantry seriously and appreciate responsible, coordinated disclosure.

---

## Supported Versions

Gantry is currently in pre-1.0 development (`0.1.x`). Security fixes are applied to the `main` branch and included in the latest release.

| Version | Supported |
| :--- | :---: |
| `main` / latest `0.1.x` | Yes |
| Older commits / snapshots | No |

---

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

### Preferred Channel: GitHub Private Vulnerability Reporting

Submit a private report directly through GitHub Security Advisories:

- **URL:** <https://github.com/yumaitau/gantry/security/advisories/new>

This creates an encrypted, private discussion with the maintainers where we can triage, collaborate on a fix, and request a CVE if warranted.

### Fallback Channel: Direct Maintainer Email

If you are unable to use GitHub Security Advisories, email the maintainer directly:

- **Email:** `justin@yumait.com.au`
- **Subject prefix:** `[SECURITY][Gantry]`

### What to Include in Your Report

To help us reproduce and remediate the issue quickly, please include:

1. **Affected component:** Crate, endpoint, CDR rebuilder (PDF / OOXML / Image / HTML / SVG / ZIP), ICAP handler, MCP tool, YARA engine, or frontend view.
2. **Version / commit:** Output of `gantry --version` or the exact Git commit SHA.
3. **Impact assessment:** What an attacker can achieve (e.g., CDR active-content bypass, `TLP:RED` clearance leakage, RBAC/API-key bypass, parser DoS, SSRF, XSS, RCE).
4. **Reproduction steps / minimal PoC:** Commands, HTTP/ICAP/MCP requests, or synthetic proof-of-concept file.
5. **Configuration context:** Relevant flags or environment variables (e.g., `--cdr-sandbox`, `--no-auth`, custom CDR policy, reverse proxy headers).

### Safe Handling of Proof-of-Concept Malware or Exploit Samples

- **Do not attach live, unencrypted malware** to public issues or unencrypted emails.
- Prefer minimal, benign synthetic PoCs (e.g., a harmless PDF with `/JavaScript` or an OOXML file with a benign macro stream) that demonstrate the bypass or parser bug without weaponized payloads.
- If a malicious sample is necessary to reproduce a CDR or parser vulnerability, package it in a **ZipCrypto-encrypted ZIP using the standard password `infected`** or CSE **CaRT v1** format and attach it only via the private GitHub Security Advisory (or request a secure transfer method by email).

---

## Response & Coordinated Disclosure Timeline

We aim to meet the following response targets:

| Milestone | Target |
| :--- | :--- |
| Initial acknowledgement | Within **48 hours** |
| Triage & severity assessment | Within **5 business days** |
| Status updates during remediation | At least every **7 days** |
| Coordinated disclosure window | **90 days** from report (or earlier once a fix is released and agreed upon) |

For Critical vulnerabilities (e.g., remote code execution, CDR fail-open bypass, authentication/RBAC bypass, or `TLP:RED` data exfiltration), we prioritize an expedited patch and advisory release.

With your permission, we will credit you in the GitHub Security Advisory and `CHANGELOG.md`.

---

## Security Scope

### In Scope

Vulnerabilities in Gantry's codebase or default container packaging, including:

- **CDR sanitization bypasses:** Active content, scripts, macros, embedded objects, XXE, external links, or polyglot payloads surviving CDR and returned as "clean" under `Disallow` / `Sanitise` policy rules.
- **Classification & clearance bypasses:** Any path allowing a lower-clearance user (e.g., `TLP:CLEAR`) to read, infer, search, stream via WebSocket/MCP, or trigger workflows on higher-clearance data (`TLP:AMBER+STRICT`, `TLP:RED`), or outbound leakage of `TLP:RED` samples/hashes to external connectors.
- **Authentication, session, and RBAC flaws:** Bypassing Argon2id login, session cookies, API key ACLs (`R`/`W`/`E`), `WorkerAuth` (`/api/v1/service/*`), or admin-only routes (`/api/v4/system/*`, `/metrics`).
- **Web & protocol security:** CSRF, stored/reflected XSS, CSP violations, unsafe inline rendering of untrusted samples, RFC 3507 ICAP request/response smuggling.
- **Host & network isolation:** Arbitrary file read/write, Zip Slip / symlink traversal, SSRF to cloud metadata or internal services via SIEM sinks or external connectors.
- **Denial of Service bypassing documented limits:** Memory/CPU exhaustion escaping `--cdr-sandbox` / `SysPolicyLimits`, unbounded Lucene/YARA backtracking, or slow-sink stalls affecting the main pipeline.

### Out of Scope / Operator Responsibilities

The following are considered deployment misconfigurations rather than vulnerabilities in Gantry itself:

- Exposing `--no-auth` / `GANTRY_NO_AUTH=true` to untrusted networks.
- Running in production with a weak or well-known `GANTRY_ADMIN_PASSWORD` (for example `gantry-admin`, which Gantry already refuses on non-loopback binds), or leaving a generated `bootstrap-admin-password.txt` unrotated in the data directory.
- Running without TLS termination on untrusted networks (or without `GANTRY_COOKIE_SECURE=true` / `X-Forwarded-Proto: https`).
- Disabling `--cdr-sandbox` when processing untrusted files at scale, or relaxing `SysPolicyLimits` to unsafe values.
- Exposing `/metrics` via `--metrics-public` on public networks.
- Compromised administrator credentials or intentionally configured malicious external workers / SIEM endpoints (except where Gantry's documented path-confinement or SSRF controls should block them).

---

## Security Architecture & Hardening Resources

- [**Living Threat Model**](THREAT_MODEL.md) — Assets, actors, trust boundaries, top 10 abuse cases, and STRIDE posture.
- [**Full STRIDE Audit & Remediation Ledger**](docs/THREAT_MODEL.md) — Detailed threat register and historical security remediations.
- [**Hardened Container Deployment**](docker-compose.yml) — Non-root user (`uid 65532`), `cap_drop: ALL`, `no-new-privileges:true`, and `GANTRY_CDR_SANDBOX=true` enabled by default.
- **Automated Supply-Chain Checks:** CI continuously runs `cargo audit --deny warnings`, `npm audit --audit-level=high`, strict air-gap font verification, and live container security-header smoke tests (see [.github/workflows/ci.yml](.github/workflows/ci.yml)).
