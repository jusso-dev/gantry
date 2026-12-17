# Design — Gantry

A locked Hallmark design system for Gantry (file triage, CDR sanitization, and malware analysis workbench). Every page and component reads this file before emitting code. Do not regenerate per page — extend or amend this file when the system needs to grow.

## Inspiration & Design Position
- **Assemblyline 4** (CybercentreCanada): High-density, utilitarian CERT analyst workbench — neutral charcoal/warm-alabaster surfaces, crisp hairline divisions, split-pane recursive file tree + collapsible result sections, muted chrome so threat scores carry the only strong chromatic signal.
- **Dangerzone** (Freedom of the Press): Calm, trustworthy, zero-gimmick Content Disarm & Reconstruction (CDR) flow — clear before/after reconstruction ledger, plain-spoken security copy, no neon alarm boxes.
- **CAPEv2 / Strelka / MetaDefender**: High-density telemetry strips, right-aligned `tabular-nums`, staged pipeline tables instead of floating icon-card grids.

## Genre
`modern-minimal` (utilitarian security instrument / analyst workbench)

## Macrostructure family
- App pages: `Workbench` — fixed side-rail (`N3`) + hairline command bar with inline search, full-bleed hairline-divided ledgers, split-pane file/triage inspection canvas, zero decorative hero fluff, zero card-in-card nesting.
- Auth page: Minimal left-biased operator sign-in frame on warm carbon paper.

## Theme (Custom OKLCH — Warm Iron-Charcoal Dark & Warm Alabaster Paper Light, Hue 45°)

### Dark Mode (default)
- `--color-paper`       `oklch(14% 0.008 45)`
- `--color-paper-2`     `oklch(17.5% 0.009 45)`
- `--color-paper-3`     `oklch(21% 0.010 45)`
- `--color-rule`        `oklch(26% 0.009 45)`
- `--color-rule-strong` `oklch(34% 0.010 45)`
- `--color-ink`         `oklch(93.5% 0.006 60)`
- `--color-ink-2`       `oklch(73% 0.008 50)`
- `--color-muted`       `oklch(58% 0.008 48)`
- `--color-accent`      `oklch(68% 0.165 42)` *(Signal Rust-Orange — ≤ 3% per viewport)*
- `--color-accent-ink`  `oklch(14% 0.012 42)`
- `--color-focus`       `oklch(74% 0.165 42)`

### Light Mode (Warm Archival Paper)
- `--color-paper`       `oklch(97% 0.008 75)`
- `--color-paper-2`     `oklch(94.5% 0.010 75)`
- `--color-paper-3`     `oklch(91% 0.011 75)`
- `--color-rule`        `oklch(84% 0.010 70)`
- `--color-rule-strong` `oklch(72% 0.010 65)`
- `--color-ink`         `oklch(18% 0.010 50)`
- `--color-ink-2`       `oklch(38% 0.010 50)`
- `--color-muted`       `oklch(48% 0.009 50)`
- `--color-accent`      `oklch(56% 0.180 38)`
- `--color-accent-ink`  `oklch(98% 0.005 75)`
- `--color-focus`       `oklch(56% 0.180 38)`

### Semantic Threat Verdicts (Restrained Instrument Palette)
- Safe:       dark `oklch(70% 0.13 152)` / light `oklch(44% 0.13 152)`
- Info:       dark `oklch(68% 0.06 235)` / light `oklch(45% 0.07 235)`
- Suspicious: dark `oklch(76% 0.14 75)`  / light `oklch(50% 0.14 70)`
- Malicious:  dark `oklch(65% 0.18 25)`  / light `oklch(48% 0.18 25)`
- Critical:   dark `oklch(60% 0.21 20)`  / light `oklch(44% 0.20 20)`

## Typography (2+1 Rule — Zero Inter, Zero Italic Headers)
- Display: `Space Grotesk`, weights 500 & 700, `font-style: normal`, tracking `-0.025em`
- Body:    `IBM Plex Sans`, weights 400, 500, 600, line-height `1.5`
- Mono:    `IBM Plex Mono`, weights 400, 500, 600 (hashes, scores, hex dumps, YARA, Lucene queries, tabular numerals)
- All data tables, KPI strips, timestamps, and score cells enforce `font-variant-numeric: tabular-nums`.

## Spacing & Geometry
- 4-pt named scale (`--space-3xs: 0.25rem` through `--space-xl: 3rem`).
- Tight architectural radii: `--radius-xs: 2px`, `--radius-sm: 4px`, `--radius-md: 6px` (never bubbly `rounded-2xl` SaaS boxes).
- Elevation on dark surfaces uses lightness stepping (`paper → paper-2 → paper-3`) + 1px hairline `var(--color-rule)` borders, never coloured shadow-glows.

## Motion & Microinteractions
- Easing: `--ease-out: cubic-bezier(0.16, 1, 0.3, 1)`, duration `--dur-short: 140ms`.
- Never use `transition-all`. Specify explicit properties (`background-color`, `border-color`, `color`).
- Focus rings appear instantly (`outline: 2px solid var(--color-focus); outline-offset: 1px;`) with zero transition.
- Hover affords one subtle signal (`background-color` shift to `--color-paper-3` or `border-color` shift to `--color-rule-strong`), never `hover:scale-105`.
- Respect `@media (prefers-reduced-motion: reduce)`.

## CTA Voice
- Primary CTA: solid `--color-accent` fill with `--color-accent-ink` text, `4px` radius, `white-space: nowrap`, concrete verb (`Submit file`, `Download clean copy`, `Create workflow`).
- Secondary CTA: `1px solid var(--color-rule-strong)` on transparent/paper-2 fill, `--color-ink` text, `4px` radius.
- Destructive CTA: `1px solid var(--color-verdict-critical)` outline, subtle tint on hover.

## What Pages MUST Share
- Warm carbon / warm alabaster OKLCH surfaces (`tokens.css`) — zero Tailwind `slate-*` or `sky-*` defaults.
- Hairline-divided flat ledgers — zero card-in-card nesting, zero 3-column icon-above-heading feature grids.
- Restrained Signal Rust-Orange accent (≤ 3% viewport).
- Single Lucide icon set (`1.5px–1.75px` stroke), zero decorative emojis.
- Mobile-safe `overflow-x: clip` on `html` and `body`, single-line clickable buttons/links.
