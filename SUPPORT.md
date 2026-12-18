# Getting Support

Thank you for using **Gantry**. Here is the best place to go depending on what you need:

## Documentation First

Before opening a question or issue, check the built-in documentation:

- [**README.md**](README.md) — Quickstart, CLI flags, environment variables, built-in services, and API/MCP examples.
- [**docs/ARCHITECTURE.md**](docs/ARCHITECTURE.md) — 7-crate workspace architecture, pipeline stages, storage layout, and ecosystem parity.
- [**docs/api-contract.md**](docs/api-contract.md) — Complete REST v4, WebSocket, external worker (`/api/v1/service/`), and MCP (`/api/v4/mcp`) contracts.
- [**THREAT_MODEL.md**](THREAT_MODEL.md) — Security posture, trust boundaries, and deployment hardening invariants.
- [**CONTRIBUTING.md**](CONTRIBUTING.md) — Local development setup, writing native or external services, and running CI checks.
- **Live OpenAPI 3.1.0 Spec:** Available from any running Gantry server at `GET /api/v4/openapi.json`.

## Questions & Usage Help

- **General questions, deployment advice, or integration patterns:** Open a thread in [GitHub Discussions](https://github.com/jusso-dev/gantry/discussions) (or a feature/question issue if Discussions is not enabled).
- **Bug reports:** Use the [Bug Report](https://github.com/jusso-dev/gantry/issues/new?template=bug_report.yml) issue form and include Gantry version/commit, OS/Docker details, configuration flags (with secrets redacted), and reproduction steps.
- **CDR format compatibility or false positives:** Use the [CDR Parser / Format Issue](https://github.com/jusso-dev/gantry/issues/new?template=cdr_parser_issue.yml) form. **Never attach live malware or confidential (`TLP:AMBER`/`TLP:RED`) files to public issues.**
- **Feature requests & RFCs:** Use the [Feature Request](https://github.com/jusso-dev/gantry/issues/new?template=feature_request.yml) form.

## Security Vulnerabilities

**Do not open a public GitHub issue for security vulnerabilities.**

Follow the private disclosure process in [SECURITY.md](SECURITY.md) or submit a report directly via [GitHub Private Vulnerability Reporting](https://github.com/jusso-dev/gantry/security/advisories/new).
