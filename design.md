# Design of the NineLives console

The console is a tool for people who work through a queue for eight hours. It shows what needs a decision, says why, and gets out of the way. Every change to the interface follows this file. When the system has to grow, change this file first.

## Brand

- **Mark:** a shield whose top edge is a pair of ears, with a nine cut out of it. `docs/assets/ninelives-mark.svg` is cobalt. On the dark bar the mark is white.
- **Wordmark:** outlines of Schibsted Grotesk Bold (SIL Open Font License). Use the files `ninelives-logo.svg` and `ninelives-logo-inverse.svg`, and never set the name in another typeface next to the mark.
- **Slogan:** "Burn a life, not an endpoint." belongs to the README and to pages about NineLives, not into the console.

## Shell

- A dark bar at the top with the logo, the search (`⌘K`) and the account. It shows a warning only when something is wrong, such as a ledger that was changed.
- A white rail with one entry for each workspace. An entry opens a workspace. It does not scroll a page.
- Each workspace has one title, its actions at the top right, and one main thing below.
- A case opens in a drawer on the right, on top of the workspace that it was opened from.
- The address names the workspace, its filters, the open case and its tab. "Back", a reload and a link to a colleague all lead to the same view.

## Text

- Delete what nobody needs in order to act. A title needs no sentence that explains it.
- One word for one thing: case, chamber, indicator, assignee, audit ledger. Exact names such as `chamber.quarantine` or `SocAnalyst` appear only where somebody has to use them exactly.
- Buttons name the action in Title Case ("Check File", "Verify Ledger"). Headings and labels are in sentence case.
- No capitals for whole words, no labels above headings, no slogans, and no character between two facts. A gap separates them (`.facts`).
- An input has one label. The placeholder is an example, and an error stands below, in our own words.
- A reported email is its subject. That it is an email stands next to its ID, and not in front of every title.
- Say each fact once on a page.

## Colour

All colours are tokens in `styles.css`, in OKLCH.

| Token | Use |
| :--- | :--- |
| `--color-canvas`, `--color-surface`, `--color-surface-subtle` | Background, panels, table heads |
| `--color-ink`, `--color-ink-secondary`, `--color-muted` | Text, by importance |
| `--color-border`, `--color-border-strong` | Lines between things, edges of inputs |
| `--color-accent` | What can be clicked, and the one main button |
| `--color-danger`, `--color-warn`, `--color-ok` | Malicious, suspicious, and only for a confirmation |
| `--color-chrome` and its family | The bar at the top and the sign-in page |

- Colour means something. Red is for malicious, failed and destructive, and for nothing else.
- Only an exception gets a filled badge: malicious, suspicious, quarantined, failed. Benign, unknown, open and successful are words.
- A score without a verdict is a dash, because a zero reads as safe.
- No gradients, glows, coloured stripes, or icons as decoration.

### Light and dark

`theme.js` sets `data-theme` on the page before it is drawn: as the system says, or as somebody has chosen in the account menu. Only the values of the tokens differ, so a new component works in both when it uses tokens and nothing else.

- In the dark, `--color-accent` and `--color-danger` are lighter than the surface, and `--color-accent-ink` and `--color-danger-ink` on top of them are dark. Never write white on a filled button by hand.
- The bar at the top stays darker than the page in both.
- Paper is always white.
- Journey 16 measures the contrast of every workspace in both.

## Type and space

- System fonts, because the content policy allows no foreign server: `--font-sans`, and `--font-mono` for hashes, addresses, exact names and code only. The number of a case is in the normal font, because people read it aloud.
- Six sizes: 12, 13, 14, 16, 20 and 24 px (`--text-xs` to `--text-2xl`). Nothing is smaller than 12 px.
- Space in steps of 4 px (`--space-*`). The content of every panel starts 16 px from its edge.
- Panels are flat, with one line around them and a radius of 4 px. A box never contains another box, except for a notice, and a form or a question that opens where it belongs. What lies on top of the page has a shadow: a case, a short message, the account menu, the search and the tip of a chart.
- Numbers and times have digits of the same width, and numbers are aligned to the right.

## Behaviour

- One filled button for each task: one next to the title of a workspace, and one in each form. The last step of something that nobody can take back is filled in red.
- A short message at the lower right says what the page does not show. When the result is on the page, there is no message, and only a screen reader hears it.
- Whoever acts on others gives a reason, sees what will happen and whom it concerns, and confirms in a place of its own. That button is never focused by itself.
- After an action, the keyboard is where one goes on: at the result, at the field with the error, or at the button that was pressed.
- A row that opens something has a blue title, so that it can be recognised without a mouse.
- Long lists show the beginning and a button for the rest.
- Selecting never moves anything: no other weight, no other size.
- CI exercises keyboard navigation and automated axe checks on the overview, case drawer, queue and other console views. It checks dark-theme contrast. Human screen-reader testing and a complete WCAG 2.2 AA assessment are still outstanding.
- In the contrast themes of Windows, only the colours of the system are used (`forced-colors` in `styles.css`). What only a colour says, such as the current page, needs one of them there. An outline that is transparent becomes visible.
- No motion except a short fade of colours, and none at all with `prefers-reduced-motion`.
