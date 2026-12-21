# Open Source & Licensing

**Gantry is free, open-source software.** The complete source code is published at [github.com/yumaitau/gantry](https://github.com/yumaitau/gantry) under the [Apache License, Version 2.0](../LICENSE). Copyright 2026 Justin Middler and the Gantry contributors (see [NOTICE](../NOTICE)).

This page explains in plain English what that means for you, whether you are an operator, an administrator, or an organisation evaluating Gantry. It is a summary only; the [LICENSE](../LICENSE) file is the legally binding text.

---

## What is free

Everything. There is one edition of Gantry, and it is the open-source one.

| Question | Answer |
| --- | --- |
| Do I need a licence key? | No. Gantry has no licence keys, activation or phone-home checks. |
| Is any feature locked behind a paid tier? | No. CDR, all analysis services, DLP, SBOM/CVE gating, ICAP, SMTP, MCP, SIEM sinks, cross-domain transfers, diode transport and every other feature in this repository are included. |
| Are there node, user or file-volume limits? | No. Run as many nodes, users and files as your hardware allows. |
| Can I use it in production, commercially or in government? | Yes. Apache-2.0 permits commercial and government use. |
| Do I have to contact Yuma IT? | No. You can download, build and run Gantry without contacting anyone. |

## What the Apache-2.0 licence lets you do

- **Use** Gantry for any purpose, including commercial and government production use.
- **Inspect and audit** every line of source: parsers, CDR rules, YARA signatures, DLP patterns, scoring heuristics and the web console. The [Detection Reference](reference/DETECTION_REFERENCE.md) explains exactly how files are scored.
- **Build** your own binaries and container images from source, for example inside an air-gapped or accredited build environment.
- **Modify** Gantry and run your modified version.
- **Redistribute** Gantry, modified or unmodified, including inside your own products.
- **Rely on the patent grant**: each contributor grants you a licence to any of their patents that their contribution would otherwise infringe.

## What the licence asks of you

If you **redistribute** Gantry (or a modified version), you must:

1. Include a copy of the Apache-2.0 licence.
2. Keep the copyright, patent, trademark and attribution notices, including the [NOTICE](../NOTICE) file.
3. State clearly which files you changed, if you modified them.

Running Gantry inside your own organisation without distributing it to others does not trigger these obligations. The licence does not grant rights to use the Gantry or Yuma IT names and logos as your own trademarks.

## No warranty

Like all Apache-2.0 software, Gantry is provided "as is", without warranties or conditions of any kind (see section 7 of the [LICENSE](../LICENSE)). If your organisation needs contractual commitments such as response times or assistance with accreditation, see optional support below.

## Optional commercial support from Yuma IT

[Yuma IT](https://yumait.com.au) (Canberra, ACT) maintains Gantry and offers **optional** support subscriptions and professional services. A subscription pays for people and assurance work, **not** for the right to use the software:

- Support with response targets, upgrade and configuration assistance.
- Onboarding, integration and policy tuning (PSPF/ISM markings, DLP, N-of-M approvals, AV and SIEM integrations).
- Custom YARA/DLP policy packs and accreditation documentation.
- Cross-domain and data-diode deployment assistance.

The software is identical with or without a subscription, and you keep every right under the licence if you stop. Tiers and pricing are in the [Product Brief](GANTRY_PRODUCT_BRIEF.md).

## Contributing

Gantry welcomes contributions through the public repository:

- **Questions and bug reports:** see [SUPPORT.md](../SUPPORT.md).
- **Code, docs and detection rules:** see [CONTRIBUTING.md](../CONTRIBUTING.md) and the [Code of Conduct](../CODE_OF_CONDUCT.md).
- **Security vulnerabilities:** report privately as described in [SECURITY.md](../SECURITY.md); do not open a public issue.

Contributions are accepted under the same Apache-2.0 licence (section 5 of the [LICENSE](../LICENSE)).

## Third-party software and services

Gantry's source is Apache-2.0, and it depends on other open-source libraries under their own compatible licences (listed in `Cargo.lock` and `frontend/package-lock.json`). Optional integrations such as Microsoft Defender for Endpoint, OPSWAT MetaDefender, VirusTotal, Splunk or Microsoft Sentinel connect to products you license separately from their vendors; Gantry does not include or resell those products.

## Acknowledgements

Gantry's domain model, REST API v4 contract, classification lattice and external worker protocol are inspired by [Assemblyline 4](https://github.com/CybercentreCanada/assemblyline) from the Canadian Centre for Cyber Security. See the [README](../README.md#license--acknowledgments) for the full list.
