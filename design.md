# Design — Gantry

A locked design system for the Gantry file sanitization, malware triage, and cross-domain transfer workbench. Every page reads this file before emitting code.

## Aesthetic Direction
**Clean Neutral Workbench** — inspired by Tailscale Admin, Linear, and Stripe Dashboard. Warm stone/off-white paper surfaces, unified neutral sidebar rail on the same tonal plane as the workspace (no dark-navy header/rail clash), hairline borders instead of nested cards, IBM Plex Sans + IBM Plex Mono typography, crisp dark-ink primary buttons, underline tabs, and terse operator copy with zero marketing pills or buzzword taglines.

## Genre
`modern-minimal` (Swiss neutral workbench)

## Macrostructure Family
- **App pages:** `Workbench` — full-height unified left rail + minimal workspace top bar + hairline-divided flat sections, underline tabs, and compact tabular ledgers.
- **Auth & external share pages (`LoginPage`, `PublicSharePage`):** Minimal off-white paper sheet, single-column focused form, zero dark banner headers or decorative accent stripes.

## Theme

### Light Mode (Default — Warm Stone Paper)
- `--color-paper`       `oklch(97.4% 0.004 80)` (`#F7F6F3`)
- `--color-paper-2`     `oklch(99.6% 0.002 80)` (`#FDFDFC`)
- `--color-paper-3`     `oklch(94.6% 0.006 80)` (`#EFECE6`)
- `--color-paper-inset` `oklch(95.9% 0.005 80)` (`#F3F1EC`)
- `--color-rule`        `oklch(89.5% 0.007 80)` (`#E2DFD9`)
- `--color-rule-strong` `oklch(81.5% 0.009 80)` (`#CCC7BE`)
- `--color-ink`         `oklch(18.5% 0.008 75)` (`#171614`)
- `--color-ink-2`       `oklch(38.0% 0.008 75)` (`#484540`)
- `--color-muted`       `oklch(52.5% 0.007 75)` (`#706C65`)
- `--color-rail-bg`     `oklch(96.2% 0.005 80)` (`#F4F2EE`)
- `--color-rail-surface``oklch(92.2% 0.007 80)` (`#E8E5DE`)
- `--color-accent`      `oklch(22.0% 0.010 75)` (primary ink button)
- `--color-accent-hover``oklch(30.0% 0.010 75)`
- `--color-accent-ink`  `oklch(99.0% 0.002 80)`
- `--color-focus`       `oklch(48.0% 0.130 252)` (restrained steel cobalt focus/link accent)
- `--color-teal`        `oklch(43.0% 0.095 168)` (restrained pine-teal for CDR reconstructed state)

### Dark Mode (Warm Matte Graphite)
- `--color-paper`       `oklch(14.5% 0.004 75)`
- `--color-paper-2`     `oklch(18.2% 0.005 75)`
- `--color-paper-3`     `oklch(22.5% 0.005 75)`
- `--color-paper-inset` `oklch(12.8% 0.004 75)`
- `--color-rule`        `oklch(26.5% 0.005 75)`
- `--color-rule-strong` `oklch(34.5% 0.006 75)`
- `--color-ink`         `oklch(94.5% 0.004 80)`
- `--color-ink-2`       `oklch(75.5% 0.006 80)`
- `--color-muted`       `oklch(60.5% 0.006 80)`
- `--color-rail-bg`     `oklch(13.2% 0.004 75)`
- `--color-rail-surface``oklch(21.5% 0.005 75)`
- `--color-accent`      `oklch(93.5% 0.004 80)`
- `--color-accent-hover``oklch(86.5% 0.005 80)`
- `--color-accent-ink`  `oklch(14.5% 0.004 75)`
- `--color-focus`       `oklch(69.0% 0.120 250)`
- `--color-teal`        `oklch(72.0% 0.095 168)`

## Typography
Self-hosted air-gap bundles only (`@fontsource/ibm-plex-sans`, `@fontsource/ibm-plex-mono` — zero external CDN links).
- Display / UI: `"IBM Plex Sans", ui-sans-serif, system-ui, sans-serif` (weights 400, 500, 600, 700)
- Mono: `"IBM Plex Mono", ui-monospace, SFMono-Regular, monospace` (weights 400, 500, 600)
- Page titles: `1.25rem` (`20px`), `font-semibold`, `tracking-[-0.02em]`, sentence case, no pill tags next to `<h1>`.
- Section headings: `0.8125rem` (`13px`), `font-semibold`, sentence case, no icon-prefix + uppercase kicker bars.
- Tabular figures (`tabular-nums`) required on every metric, score, size, timestamp, and counter.

## Component Rules (Anti-Slop Rails)
1. **No marketing badges or buzzword taglines** next to page headings (`5-STAGE AIR-GAP PIPELINE`, `CROSS-DOMAIN GUARD`, `Pure-Rust Local Enforcement`, `Air-Gap Safe · Two-Person Audit`, `CDR` next to logo).
2. **No card-in-card nesting**: Use flat hairline dividers (`border-b border-[var(--color-rule)]`), clean `.g-surface` containers, and whitespace instead of stacking `.g-surface-inset` cards inside `.g-surface` panels.
3. **No tinted panel header bars everywhere**: `.g-panel-header` sits on the same plane as `.g-surface` (`bg-transparent`), separated only by a 1px bottom rule.
4. **Underline tabs (`.g-tabs` / `.g-tab`)** for multi-view pages (`Gatekeeper`, `Transfers`, `Clean File`, `Status`) instead of solid-fill button rows.
5. **Dot + text status indicators** over heavy bordered pill stacks in tables.
6. **Terse human operator copy**: Short titles and concise 1-line descriptions only when genuinely needed.
