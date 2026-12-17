# Design — Gantry

A locked Hallmark design system for Gantry (enterprise Content Disarm & Reconstruction, file triage, and malware analysis platform). Every page and component reads this file before emitting code. Do not regenerate per page — extend or amend this file when the system needs to grow.

## Inspiration & Design Position
- **Glasswall Halo & `docs.glasswall.com`**: Clean, sleek, authoritative enterprise CDR portal — Light-first executive alabaster surfaces, deep marine navy navigation rail (`#041B2D`) with precision teal (`#43C2DA` / `#199CB4`) active accents, Glasswall Enterprise Marine Blue (`#02548A`) primary actions, and a toggleable Midnight Marine dark workbench (`#030C16` / `#0D1622` / `#43C2DA`).
- **Assemblyline 4** (CybercentreCanada): High-density, utilitarian CERT analyst workbench — crisp hairline divisions, split-pane recursive file tree + collapsible result sections, restrained chrome so threat verdicts carry immediate signal.
- **CAPEv2 / Strelka / MetaDefender**: High-density telemetry strips, right-aligned `tabular-nums`, staged pipeline tables instead of floating icon-card grids.

## Genre
`modern-minimal` (enterprise CDR portal & utilitarian security workbench)

## Macrostructure family
- App pages: `Workbench` — fixed deep-marine side-rail (`N3`) + flush hairline command bar with inline search (no top TLP banner), full-bleed hairline-divided ledgers, Zero-Trust Clean File workbench, Content Management Policy matrix, and split-pane file/triage inspection canvas. Zero decorative hero fluff, zero card-in-card nesting.
- Auth page: Crisp executive sign-in panel with deep marine brand header on cool alabaster paper (or midnight marine in dark mode).

## Theme (Custom OKLCH — Glasswall Enterprise Light Executive Default & Midnight Marine Dark, Hue 238°–240° / 205°)

### Light Executive Mode (default)
- `--color-paper`       `oklch(97.6% 0.004 240)` (`#F6F8FB` crisp cool alabaster)
- `--color-paper-2`     `oklch(99.6% 0.002 240)` (`#FEFEFF` clean elevated white surface)
- `--color-paper-3`     `oklch(94.8% 0.008 238)` (`#ECF1F6` subtle cool hover/active surface)
- `--color-paper-inset` `oklch(95.8% 0.006 238)` (`#F0F4F8` crisp input/code well)
- `--color-rule`        `oklch(89.5% 0.010 236)` (`#DCE3EC` sharp hairline divider)
- `--color-rule-strong` `oklch(80% 0.014 236)`   (`#BFCAD8` crisp input/button border)
- `--color-ink`         `oklch(17% 0.025 238)`   (`#091624` Glasswall deep marine navy ink)
- `--color-ink-2`       `oklch(38% 0.020 238)`   (`#3D4E61` crisp slate-navy secondary)
- `--color-muted`       `oklch(52% 0.016 236)`   (`#647487` clear captions — WCAG ≥ 4.5:1)
- `--color-accent`      `oklch(43% 0.115 240)`   (`#02548A` Glasswall Enterprise Marine Blue)
- `--color-accent-hover` `oklch(37% 0.118 240)`  (`#00406C`)
- `--color-accent-soft` `oklch(43% 0.115 240 / 0.08)`
- `--color-accent-ink`  `oklch(99% 0.002 240)`
- `--color-focus`       `oklch(46% 0.120 240)`
- `--color-teal`        `oklch(62% 0.115 205)`   (`#199CB4` CDR Reconstructed / Safe precision highlight)

### Deep Marine Navigation Rail (`N3`)
- `--color-rail-bg`      `oklch(18% 0.042 238)` (`#041B2D`)
- `--color-rail-surface` `oklch(23% 0.044 238)` (active / hover nav fill)
- `--color-rail-rule`    `oklch(27% 0.040 238)` (subtle dark marine divider)
- `--color-rail-ink`     `oklch(96% 0.006 230)` (high-contrast crisp light nav ink)
- `--color-rail-muted`   `oklch(69% 0.018 232)` (section headings & secondary rail ink)
- `--color-rail-accent`  `oklch(76% 0.115 205)` (`#43C2DA` precision teal active bar)

### Midnight Marine Dark Mode (toggleable — matching `docs.glasswall.com` dark theme)
- `--color-paper`       `oklch(13% 0.022 238)`   (`#030C16`)
- `--color-paper-2`     `oklch(17.5% 0.024 238)` (`#0D1622`)
- `--color-paper-3`     `oklch(22% 0.024 238)`   (`#162230`)
- `--color-paper-inset` `oklch(11.5% 0.020 238)` (`#020911`)
- `--color-rule`        `oklch(26.5% 0.022 238)` (`#1E2D3D`)
- `--color-rule-strong` `oklch(35% 0.024 238)`   (`#2E4156`)
- `--color-ink`         `oklch(95% 0.006 230)`
- `--color-ink-2`       `oklch(74% 0.014 236)`
- `--color-muted`       `oklch(60% 0.015 236)`
- `--color-accent`      `oklch(75% 0.118 205)`   (`#43C2DA` Glasswall Precision Teal)
- `--color-accent-hover` `oklch(80% 0.112 205)`
- `--color-accent-soft` `oklch(75% 0.118 205 / 0.12)`
- `--color-accent-ink`  `oklch(14% 0.028 238)`   (`#020B15`)
- `--color-focus`       `oklch(75% 0.118 205)`
- `--color-teal`        `oklch(75% 0.118 205)`
- `--color-rail-bg`     `oklch(15% 0.026 238)`

### Semantic Threat Verdicts (Restrained Instrument Palette)
- Safe:       light `oklch(42% 0.130 152)` / dark `oklch(72% 0.130 152)`
- Info:       light `oklch(44% 0.095 235)` / dark `oklch(72% 0.085 225)`
- Suspicious: light `oklch(49% 0.145 70)`  / dark `oklch(78% 0.145 75)`
- Malicious:  light `oklch(47% 0.180 26)`  / dark `oklch(68% 0.180 26)`
- Critical:   light `oklch(43% 0.200 20)`  / dark `oklch(64% 0.205 20)`

## Typography (Consistent `Geist` UI + Strict `Geist Mono` Data Slots — Zero Inter, Zero Italic Headers)
- Display: `Geist`, weights 600 & 700, `font-style: normal`, tracking `-0.02em`
- Body & UI Chrome: `Geist`, weights 400, 500, 600, line-height `1.5` — used consistently across EVERY UI element: page titles, panel headers, section headings, uppercase labels, table column headers, badges, verdict pills, risk pills, TLP pills, navigation items, buttons, tabs, form labels, policy names, timestamps, file sizes, counts, and scores.
- Mono: `Geist Mono`, weights 400, 500, 600 — reserved STRICTLY for actual code & raw machine data: cryptographic hashes (`SHA256`, `SHA1`, `MD5`, `SSDEEP`), copyable Submission IDs (`SID`), hex viewer offsets/bytes/ASCII, extracted strings values, YARA rule code editor (`<textarea>`), raw XML / JSON `<pre>` blocks, API endpoint URLs / `curl` commands / env vars, Lucene query strings, and raw regex patterns (`accepts` / `rejects`).
- All data tables, KPI strips, timestamps, byte deltas, and score cells enforce `font-variant-numeric: tabular-nums` in `Geist`.

## Spacing & Geometry
- 4-pt named scale (`--space-3xs: 0.25rem` through `--space-xl: 3rem`).
- Tight architectural radii: `--radius-xs: 2px`, `--radius-sm: 4px`, `--radius-md: 6px` (never bubbly `rounded-2xl` SaaS boxes).
- Elevation uses subtle lightness stepping (`paper → paper-2 → paper-3`) + 1px hairline `var(--color-rule)` borders, never coloured shadow-glows.

## Motion & Microinteractions
- Easing: `--ease-out: cubic-bezier(0.16, 1, 0.3, 1)`, duration `--dur-short: 140ms`.
- Never use `transition-all`. Specify explicit properties (`background-color`, `border-color`, `color`).
- Focus rings appear instantly (`outline: 2px solid var(--color-focus); outline-offset: 1px;`) with zero transition.
- Hover affords one subtle signal (`background-color` shift to `--color-paper-3` or `border-color` shift to `--color-rule-strong`), never `hover:scale-105`.
- Respect `@media (prefers-reduced-motion: reduce)`.

## CTA Voice
- Primary CTA: solid `--color-accent` fill with `--color-accent-ink` text, `4px` radius, `white-space: nowrap`, concrete verb (`Clean & Rebuild`, `Download Clean File`, `Save Policy`, `Submit file`).
- Secondary CTA: `1px solid var(--color-rule-strong)` on transparent/paper-2 fill, `--color-ink` text, `4px` radius.
- Destructive CTA: `1px solid var(--verdict-critical-rule)` outline, subtle tint on hover.

## What Pages MUST Share
- Glasswall-inspired OKLCH surfaces & deep marine rail (`tokens.css`) — zero Tailwind `slate-*`, `sky-*`, `indigo-*`, or `purple-*` defaults.
- Hairline-divided flat ledgers — zero card-in-card nesting, zero 3-column icon-above-heading feature grids.
- Precision Enterprise Marine Blue / Teal accent discipline.
- Single Lucide icon set (`1.5px–1.75px` stroke), zero decorative emojis.
- Mobile-safe `overflow-x: clip` on `html` and `body`, single-line clickable buttons/links.
