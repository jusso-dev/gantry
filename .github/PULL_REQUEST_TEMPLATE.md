## Summary

<!-- Briefly describe what this pull request changes and why. -->

Fixes #<!-- issue number if applicable -->

## Type of Change

- [ ] Bug fix (non-breaking change fixing an issue)
- [ ] New feature / enhancement
- [ ] Security hardening (non-sensitive; do not disclose unpatched vulnerabilities publicly)
- [ ] CDR parser / rebuilder / policy update
- [ ] Documentation / build / CI update

## Verification

<!-- Summarize the tests and checks you ran locally. -->

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace` (including new unit/integration or CDR idempotency tests)
- [ ] `npm run typecheck && npm run build` in `frontend/` (if UI changed; zero external CDN/font references)
- [ ] `cargo audit` / `npm audit --audit-level=high` (if dependencies changed)

## Security & Architecture Checklist

- [ ] REST API endpoints follow the Assemblyline v4 JSON envelope, update `openapi.rs`, and enforce `gantry-markings` clearance checks.
- [ ] Outbound connectors/sinks enforce `TLP:RED` egress guardrails and SSRF/path-confinement protections.
- [ ] [THREAT_MODEL.md](THREAT_MODEL.md) reviewed and updated if this PR affects auth, RBAC, markings, CDR rebuilders, storage, external connectors, ICAP/REST/MCP/WS endpoints, or container defaults.
- [ ] No secrets, tokens, `.env` files, or live malware samples committed; no C/Python FFI added to core crates without prior discussion.
- [ ] [CHANGELOG.md](CHANGELOG.md) (`[Unreleased]`) updated if user-facing behavior changed.

## Licensing

By submitting this pull request, I confirm that my contribution is licensed under the [Apache License 2.0](LICENSE) (Section 5).
