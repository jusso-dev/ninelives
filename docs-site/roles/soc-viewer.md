# SocViewer

<RoleBadges
  :roles="['SocViewer']"
  :permissions="['audit:export', 'audit:read', 'cases:read', 'chambers:read']"
  label="Role:"
/>

For managers, auditors and new colleagues, who have to see what happens and must not change anything.

<ScreenshotFigure
  src="/screenshots/09-role-soc-viewer.png"
  alt="The console of a SocViewer"
  title="The console of a SocViewer"
  caption="The menu has the overview, the cases, the chambers, the reports and the audit ledger. Everything that changes something is left out."
  :roles="['SocViewer']"
/>

## What you can do

- **Read cases.** Filter [the queue](/actions/investigation-cases) by status, person, verdict or date, search in it, and open a case with its evidence and its whole history. You can also save a case as a report or as a STIX bundle, and the queue as a table.
- **See the numbers.** [Reports](/actions/reports) says what became of the cases of a month, and prints on two pages.
- **See the chambers.** The list says which browsers run, who has started and opened them, and for which case. You cannot open one.
- **Check the audit ledger.** [Search it](/actions/audit-and-compliance), open an entry to see its details and hashes, and choose **Verify Ledger** to check that nobody has changed one. **Download CSV** saves what the filters show, and **Export CEF** all of it.

A case and its exports can contain personal data, such as names in a reported email. The ledger records who has exported something.

## What you cannot do

Everything that changes something: create or change a case, look up an indicator, open a link, start or burn a chamber. Ask for [SocAnalyst](/roles/soc-analyst) if you need one of these. Who has which role, which keys and tokens exist (**Access control**), and the **System** tab (including **Background jobs** and **Secrets and credentials** on `GET /api/v1/system`) are restricted to [PlatformAdmin](/roles/platform-admin) (`403 Forbidden` for `SocViewer` sessions and API keys). For an access or configuration review, look at them together.
