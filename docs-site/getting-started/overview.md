# What NineLives does

NineLives is for security teams that have to decide, many times a day, whether an email, a file or a link is dangerous. It checks them, says in plain words what speaks against them, opens suspicious pages in a disposable browser, and keeps a record that holds up later. It runs on your own server and works with Microsoft Sentinel, Microsoft Defender and Entra ID.

## From a report to a decision

1. **It comes in.** Somebody reports an email in Outlook, Sentinel raises an incident, or an analyst enters a link or uploads a file. Each becomes a [case](/actions/investigation-cases).
2. **NineLives checks it.** It reads the [email or file](/actions/artifact-analysis) without running anything, follows [links](/actions/phishing-triage) from the server, and asks [threat intelligence](/actions/live-threat-intel). The case gets a verdict with its reasons, and a list of what nobody has checked.
3. **An analyst decides.** They see what became of similar cases, who else had [contact](/integrations/defender) with it, and what a colleague has already done.
4. **Somebody looks at the page, if it has to be seen.** A [chamber](/actions/detonation-chambers) is a browser on another machine that is destroyed afterwards. A password or a download in it harms nobody.
5. **The result goes where it is needed.** Into the Sentinel incident, into Defender as a block, to the person who reported it as an answer, and into a report for those without access.

Everything that somebody does is in the [audit ledger](/actions/audit-and-compliance). [Reports](/actions/reports) shows what became of the cases of a month.

## What it is not

- **It does not run files.** It reads them. For the behaviour of a program, you need a sandbox that runs it. NineLives says so in the case when it could not read something.
- **It does not replace Sentinel or Defender.** It takes work from them and gives results back.
- **It runs once.** There is one server with one database, and no cluster. See [operations](/getting-started/operations).

## How good are the verdicts?

Nobody can tell for your mail before you have used it. This was measured on 27 December 2026:

| Checked | Result |
| :--- | :--- |
| 45 ordinary emails that were written like real ones: newsletters, orders, invitations, sign-in alerts and scans. Their links counted as harmless. | None was called Suspicious or Malicious. 40 were Benign and 5 Unknown, for example a scan without readable text. |
| 1,343 PDF files and web pages that come with ordinary software | 1 was called Suspicious. 1,315 were Benign and 27 Unknown. |
| Real phishing | **Not measured.** The rules were tested with samples made for them, so it is not known how much is missed. |

**Benign means that everything was read and nothing was found.** It is not a promise. **Unknown** is no failure either: the case says what could not be read or opened, so that somebody can look at just that.

Measure it with your own mail. Have your analysts decide as before for a few weeks, and look at **Automated verdict and decision** in [Reports](/actions/reports): it shows how often the verdict and the decision differed, and how many confirmed threats NineLives had called Benign or Unknown.

## What it is made of

| Part | Task |
| :--- | :--- |
| NineLives | The console, the API and the checks: one program with an SQLite database, in a container without a shell |
| [Cyberbro](/actions/live-threat-intel) | Asks threat intelligence services. Only NineLives can reach it. |
| Kasm Workspaces | Runs the disposable browsers, on a server of its own |
| Caddy and Squid | What comes in, and what goes out |

[Architecture](/architecture/overview) shows how they are connected, and the [threat model](/architecture/threat-model) what can go wrong and what stops it.

## Next

- [Install it](/getting-started/quickstart), on your computer first
- [Set up the sign-in](/getting-started/authentication) and decide [who gets which role](/roles/)
- [Find your way in the console](/actions/navigation-and-workspace)
