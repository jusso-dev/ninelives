# Design — NineLives Cyber SOAR

A locked Hallmark design system aligned to the NineLives hero banner and nine-ember shield logo.

## Genre
`atmospheric` (Cyber-Retro Tactical Workbench)

## Macrostructure family
- App / Console pages: `Workbench` (sticky left tactical rail navigation + structured command decks + live tabular telemetry + inline Ft2 footer)
- Auth Gate: Asymmetric split command deck fitting above the fold at `1280x800` and collapsing cleanly to single column at `320px–768px`.

## Theme (Banner-Aligned OKLCH Tokens)
- `--color-paper`:      `oklch(15.5% 0.022 258)`
- `--color-paper-2`:    `oklch(19.5% 0.026 256)`
- `--color-paper-3`:    `oklch(23.5% 0.030 254)`
- `--color-ink`:        `oklch(93.5% 0.012 240)`
- `--color-ink-2`:      `oklch(76.5% 0.024 245)`
- `--color-muted`:      `oklch(67.5% 0.022 248)`
- `--color-rule`:       `oklch(31.5% 0.034 252)`
- `--color-rule-strong`:`oklch(44.5% 0.062 244)`
- `--color-accent`:     `oklch(77.5% 0.145 224)` (Banner Electric Cyan)
- `--color-accent-ink`: `oklch(14.0% 0.024 258)`
- `--color-indigo`:     `oklch(62.5% 0.185 274)` (Banner Shield Indigo)
- `--color-ember`:      `oklch(69.5% 0.185 45)`  (Logo Nine-Slash Ember)
- `--color-ember-ink`:  `oklch(15.0% 0.020 35)`
- `--color-ok`:         `oklch(74.0% 0.165 152)`
- `--color-danger`:     `oklch(64.5% 0.215 24)`
- `--color-focus`:      `oklch(83.0% 0.140 218)`

## Typography (2+1 Rule — Zero External CDN Calls / CSP `font-src 'self'`)
- Display: `"Space Grotesk", "DIN Alternate", "Avenir Next", "Segoe UI", sans-serif`, weight `700`, style `normal` (roman only — italic headers forbidden)
- Body: `"IBM Plex Sans", "Avenir Next", "Segoe UI", sans-serif`, weight `400`
- Mono (outlier — wordmark accent, telemetry, hashes, IDs): `"JetBrains Mono", "Berkeley Mono", "SFMono-Regular", Menlo, Consolas, monospace`, weight `500`

## Spacing & Geometry
- Strict 4-point named spacing scale (`--space-3xs: 0.25rem` through `--space-3xl: 4rem`).
- Shared 44px minimum height across inputs, selects, and buttons (`border-width: 1px` constant across all states).
- Instant `2px` `:focus-visible` outline (`outline-offset: 2px`, zero focus transition).

## Motion & Microinteractions
- Explicit property transitions (`--dur-short: 160ms`, `--ease-out: cubic-bezier(0.16, 1, 0.3, 1)`), never `transition: all`.
- Full `@media (prefers-reduced-motion: reduce)` fallback.
- Silent success for inline state updates; explicit error messaging only.
