import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  {
    slug: 'glossary',
    group: 'Reference',
    title: 'Glossary & shortcuts',
    summary: 'Plain-English definitions of security terms used across Gantry, plus keyboard shortcuts.',
    sections: [
      {
        id: 'shortcuts',
        heading: 'Keyboard shortcuts',
        table: {
          headers: ['Key', 'Action'],
          rows: [
            {
              cells: [
                '/',
                'Focus the global search field in the console top bar. Ignored while you are typing in a field or holding Ctrl, Cmd or Alt.',
              ],
            },
            { cells: ['Enter (in global search)', 'Open Search with the query on the All tab.'] },
            {
              cells: [
                'Esc',
                'Close the user menu, the mobile navigation drawer, or an open dialog (except a confirmation dialog whose action is in progress).',
              ],
            },
          ],
        },
      },
      {
        id: 'terms',
        heading: 'Plain-English glossary',
        table: {
          headers: ['Term', 'What it means in Gantry'],
          rows: [
            {
              cells: [
                'Apache-2.0',
                'The open-source licence Gantry is published under. It allows use, modification and redistribution, including commercially, with attribution.',
              ],
              actionLabel: 'Details',
              actionTo: '/docs/open-source',
            },
            {
              cells: [
                'CDR (Content Disarm and Reconstruction)',
                'Removing active content (macros, JavaScript, embedded objects, metadata) from a file and rebuilding a clean, spec-compliant version.',
              ],
            },
            {
              cells: [
                'DLP (Proactive Data Loss Prevention)',
                'Scanning files for secrets, API keys, card numbers and government identifiers (for example AU TFN and Medicare) and detecting, redacting or blocking them.',
              ],
            },
            {
              cells: [
                'Heuristic',
                'A named detection (for example `SCR-1` or `FS-1`) with a fixed score. A file’s score is the sum of the heuristics that fired on it.',
              ],
              actionLabel: 'Heuristics',
              actionTo: '/docs/detection-scoring',
            },
            {
              cells: [
                'SoD (Separation of Duties)',
                'Two-person control on quarantined transfers: the submitter or sponsor of a transfer can never approve its release.',
              ],
            },
            {
              cells: [
                'TLP 2.0 / AU PSPF and ISM',
                'Hierarchical classification schemes that control who can see files and whether cloud lookups or exports are allowed.',
              ],
            },
            {
              cells: [
                'SBOM / OSV',
                'Software Bill of Materials (CycloneDX 1.5) listing the packages in an artefact, matched offline against Open Source Vulnerability (OSV) advisories.',
              ],
            },
            {
              cells: [
                'ICAP (RFC 3507)',
                'A protocol that lets web proxies and mail gateways pass files through Gantry for inline CDR.',
              ],
            },
            {
              cells: [
                'MCP (Model Context Protocol)',
                'A JSON-RPC protocol for AI agents. Gantry’s built-in server at `/api/v4/mcp` exposes 24 tools.',
              ],
            },
            {
              cells: [
                'MDE (Microsoft Defender for Endpoint)',
                'Microsoft’s endpoint security product, licensed separately from Microsoft. Gantry can use it as a local scanner (`mdatp`), a cloud reputation lookup and an indicator sink.',
              ],
            },
            {
              cells: [
                'CaRT',
                'A compressed and RC4-encrypted wrapper used to move malware samples safely without triggering endpoint antivirus.',
              ],
            },
            {
              cells: [
                'YARA',
                'A pattern-matching rule language for identifying malware families, packers and suspicious strings. Gantry evaluates it with a built-in pure-Rust engine.',
              ],
            },
          ],
        },
      },
    ],
  },
];
