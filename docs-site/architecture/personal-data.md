# Personal data

Reported emails are about people: who wrote to whom, and what somebody did with a link. This page is for whoever has to approve NineLives, or answer a request about personal data. It says what is kept, where it goes and how it is deleted. It is not legal advice.

## What NineLives keeps

| What | Contains | How long |
| :--- | :--- | :--- |
| **Cases** | The sender, the recipients, the subject and the beginning of an email, who has reported it and what they have written with it. Text that somebody has pasted, as a whole. Links, addresses, names and hashes of files. Notes and conclusions of your team. With Defender: devices and accounts that met an indicator, and who got the same email. | For ever, until you [set a limit](/getting-started/operations#deleting-old-cases) |
| **The audit ledger** | Who signed in, from which address, and what they did. Titles of cases, which have the subject of the email, notes and closing comments, names of files, links, and the recipients of emails that were removed. | For ever. Its entries prove each other, so none can be taken out. |
| **Sessions** | Who is signed in, and from which address | Until the session ends |
| **Threat intelligence** | Cyberbro keeps the links, domains, addresses and hashes that were looked up, without the case or a person | Until you delete the volume `cyberbro_data` |
| **Logs** | The reverse proxy has the address of everybody who opens the console, and Squid the sites that were visited | Until they [rotate](/getting-started/operations) |

**Emails and files are not kept.** NineLives reads them in memory and stores what it has found. For the original, look in the mailbox.

## Where it goes

Nothing goes to the authors of NineLives. The rest depends on what you turn on:

| To | What |
| :--- | :--- |
| **The site behind a link** | A visit from your server, with the whole link. A link in an email can name its recipient, so the sender can learn that it was opened. [How links are judged](/actions/phishing-triage) says which are visited. |
| **Threat intelligence services** | Links without what follows a `?`, domains, public addresses and hashes. Never email addresses. VirusTotal and the others then know them. Leave an [engine](/reference/configuration) out when it must not. |
| **Microsoft Sentinel** | The findings of a case as a comment, indicators, and a copy of the ledger, in your own workspace |
| **Microsoft Defender** | Searches and blocks, in your own tenant |
| **Microsoft Teams** | The title of a case, the name of the reporter and what they wrote, to everybody in the channel |
| **Kasm** | The link that a chamber opens |

## Who can see it

Everybody with a role can read all cases and the whole ledger, also a `SocViewer`. There is no way to hide a single case. Reading leaves no entry in the ledger, but exports do.

## Somebody asks for their data, or to be forgotten

1. Search for the address or name in **Cases** and in the **Audit ledger**. Both find it in notes, too.
2. Download what you need: a case as a [report](/actions/investigation-cases), the entries of the ledger as a table.
3. A `PlatformAdmin` can [delete a case](/actions/investigation-cases) with a reason. The ledger keeps that there was one, with its title and what was written in its notes.
4. Remember your backups, and what has gone to Sentinel and Teams.

So **do not write into a note what must be deleted one day.** The ledger is there to prove what a security team has done, and that is usually a good reason to keep it. Decide that with your data protection officer before you start, and not when the first request arrives.

## Before you start

- Set `STORAGE_DELETE_CLOSED_CASES_AFTER_DAYS`, for example to 365.
- Decide how long the table `NineLivesAudit_CL` in Sentinel and your backups are kept.
- Tell people in the message of your report button that security staff read what they report, and that the links in it are opened.
