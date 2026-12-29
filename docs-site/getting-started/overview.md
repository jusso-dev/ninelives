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

## Known limits

- **Static file analysis only:** NineLives reads emails, documents, archives, scripts and QR codes in memory and never executes files. Unknown file types, unreadable or password-protected content without a known password, and binaries without matching rules are marked **Unknown** rather than Benign.
- **Single-node deployment:** One API process owns the SQLite database, session revocation cache and webhook replay cache. Running multiple API replicas against a shared database or network filesystem (NFS/SMB/Azure Files) is unsupported.
- **Kasm egress isolation:** NineLives validates URLs before launching a chamber, but once a browser is running in Kasm, egress isolation depends on your firewall rules around the Kasm host.
- **External threat intelligence:** Cyberbro has no built-in authentication and must remain on the internal Docker network. Free API keys for upstream providers (such as VirusTotal) are generally limited to non-commercial use.
- **Commercial Kasm licensing:** Kasm Workspaces Community Edition is free for evaluation and non-commercial use; commercial SOC operations require a paid Kasm licence (everything except browser chambers works without Kasm).

## How good are the verdicts?

Nobody can tell for your mail before you have used it. Measured against automated test corpora:

| Checked | Result |
| :--- | :--- |
| 191 ordinary business texts (plain-text emails, HTML emails and Word documents) covering newsletters, invoices, IT notices, Adobe Sign, bank details and security tips | No false Malicious or Suspicious verdicts; 2 emails remain Unknown because they instruct the reader to run a terminal command. |
| 1,343 PDF files and web pages that come with ordinary software | 1 was called Suspicious, 1,315 Benign and 27 Unknown. |
| Real phishing | **Not measured.** The rules were tested with synthetic samples made for them, so real-world miss rates are unknown. |

See [Verification evidence](/getting-started/evidence) for the full list of what was tested end-to-end and what remains untested.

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
