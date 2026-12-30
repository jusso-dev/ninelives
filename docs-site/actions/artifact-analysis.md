# Emails and files

<RoleBadges
  :roles="['SocAnalyst', 'DetonationOperator', 'SoarAutomation', 'PlatformAdmin']"
  :permissions="['artifacts:analyze']"
/>

**Email or file** in **Triage** reads a file and says what speaks against it. It does not run it, keeps it in memory only, and forgets it afterwards. What stays is the [case](/actions/investigation-cases) with the findings, the hashes and the text of an email.

<ScreenshotFigure
  src="/screenshots/15-phishing-and-artifact-triage.png"
  alt="Result for a reported phishing email"
  title="A reported email, and why it is malicious"
  caption="The verdict, the strongest reasons in plain words, and the way to the case."
  :roles="['SocAnalyst', 'DetonationOperator', 'PlatformAdmin']"
/>

## Check a file

1. Choose **Check Email or File** on the overview, or open **Triage**. Choose a file of up to **25 MiB**, or drop it anywhere on the page.
2. **Look up in threat intelligence** asks others whether they know the hash of the file, or the links and attachments of an email. The file itself is never sent.
3. **Open the links** requests the links of an email, a document, a shortcut or a QR code from the server. A link can contain a code for its recipient, so whoever sent it can see that somebody has opened it. Turn it off when the sender must not notice. An email, a shortcut or a QR code is then **Unknown** unless something else is suspicious. For a document, the case lists the links that were not opened under **Not checked**.
4. **Check File** shows the verdict, the strongest reasons and what was not checked. **Open Case** has the rest.

## Reported emails

Upload a reported email as an **`.eml`** file, which new Outlook, Outlook on the web, Gmail and Apple Mail save, or as an **`.msg`** file from classic Outlook. The files that Apple Mail keeps (`.emlx`) and mailbox files (`.mbox`, from Thunderbird or a Gmail export) are read as well. Each email in a mailbox file or MIME digest (`multipart/digest`) gets a verdict of its own, and the file has that of the worst. When a user forwarded the original as an attachment — including `"Reported Phishing:"`, `"Reported Junk:"`, `"Reported Spam:"`, or `"Reported:"` wrappers and multi-level nested forwarded `.eml` attachments — upload the forwarded email: NineLives analyses the original inside it while preserving reporter linkage. PGP-encrypted emails and files are marked **Unknown** (never Benign), and UTF-16 bodies and AMP/watch HTML parts are decoded cleanly.

::: tip Ask for the original as an attachment
When a user simply forwards an email, the sender checks are about that user and always pass. NineLives notices this in the languages it knows, names the sender whom the text quotes, and rates the email **Unknown** at best. Ask your users to forward suspicious emails as an attachment, or to use the report button of Outlook.
:::

When several people report the same email, each report is a case of its own. **Group identical reports** in the [queue](/actions/investigation-cases#campaign-grouping-in-the-queue) collapses identical untouched or jointly handed-over reports into one row so you can hand them over or close them together while keeping individual replies for each reporter, and closing one case from its drawer also offers to close the other identical reports with it.

NineLives reads the email the way its recipient sees it:

- **Text and links** are decoded first, so a Base64 or quoted-printable body hides nothing. Links rewritten by Microsoft Safe Links, Proofpoint, Barracuda, Cisco, Sophos, Trend Micro or Trellix are turned back into the original address; for Mimecast (`mimecastprotect.com` / `mimecast.com`), NineLives records the Mimecast link and inspects its `?domain=` parameter during link-mismatch checks (`NL-MAIL-003`) rather than recovering the full original URL. Addresses are read as a browser reads them, so `https:\\host`, letters written as numbers and dots or letters in other forms lead to the same indicator.
- **Contradictions** are not resolved by a guess. When an email describes one of its parts in two ways, mail programs show different things, so all of them are read and the email is **Unknown** at best.
- **The sender checks of an attached email** only count when one of your people has attached it, or reported it with the button. Anyone else can have written them.
- **Links are inspected** like those of a [phishing triage](/actions/phishing-triage), up to 10 per email. Links to different, little-known sites come first. One page stands for its site, except at hosters such as `storage.googleapis.com` and for short links such as `bit.ly`, where every page can belong to somebody else. When one of the sites was not seen, the email is **Unknown** instead of Benign. The same goes for a shortcut, such as a `.url`, `.webloc` or `.desktop` file.
- **The text** is kept with the case as its reader saw it, up to 4,000 characters and without what a style hides. Read it under **Evidence** → **Text of the Email**, where nothing can be clicked.
- **Attachments** are analysed as files of their own, up to 50 per email, and listed in the case with their hashes. That includes emails attached to the email, and web pages that imitate a sign-in form. An email with more than that is at least `Suspicious`, because something may have been missed.
- **Requests** are looked for in emails, invitations and files alike, because fraudsters put them into an attached letter: to call a number about a payment, to use another bank account, to send a password or a code, to enter a code for another device, to give an application access, and to paste something into the window for commands. A file has no sender whose checks could help, so it is **Unknown** then, and the finding says what to do. The text is searched as a reader sees it: across the ends of lines and cells, without hidden words, and with ordinary letters for those that only look like them.
- **Indicators** leave out the recipients, your own mail servers, and the sender's address when it was forged, because a forged address belongs to another victim.

| Rule ID | Rule Name | Severity | Weight | What It Means |
| :--- | :--- | :---: | :---: | :--- |
| `NL-MAIL-001` | `Email_Sender_Forged` | **High** | +25 | DMARC or Microsoft's composite authentication failed. A failed SPF check without the others is `Email_Sender_Not_Confirmed` (**Medium**, +15). |
| `NL-MAIL-002` | `Email_Sender_Imitates_Someone` | **High** / **Medium** | +25 / +15 | The display name or domain names a brand, or shows another address, that the message does not come from, or the domain differs from yours in one letter or has all of it in front of another (`contoso.com.garden.example`). A display name with the name of your organisation, alone or with a department (“Contoso IT Support”), from somewhere else leaves the email **Unknown**, because surveys and payroll services write like that, too. When it only differs from a brand in one letter or contains the name of your organisation (`contoso-portal.com`), it is `Email_Sender_Resembles_Someone` (**Medium**). For a service that writes for somebody (“ana@example.org via Surveys”) and passes DMARC, the result is Unknown instead, or nothing when it is a well-known one, unless the address is one of yours or of a known brand. Not for your own teams either, when the email passes DMARC, is signed by your domain, or is marked by your Exchange as sent inside the organisation. This needs your domains in `Defender__ProtectedDomains`. |
| `NL-MAIL-003` | `Email_Link_Shows_Another_Site` | **High** / **Medium** | +25 / +15 | The link text shows one site but opens another. High when the named site is a well-known platform or a page of your organisation (`Defender__ProtectedDomains` or the domain of the recipients). Your home page alone is Medium, because signatures name it. So are your own emails that pass DMARC and your own sites on platforms such as SharePoint. For a link that Mimecast has replaced, the result is Unknown, because it tells only the domain behind it. A link through a service that counts clicks, such as those of Mailchimp and SendGrid, is Medium, because newsletters replace every link. Where it leads is up to whoever pays for the service, so the result is Unknown when it names a well-known platform or a page of yours, unless the email comes from there. Profiles on LinkedIn, YouTube and the like are left out, because every newsletter has them. Links in rich text documents are checked, too. |
| `NL-MAIL-004` | `Email_Replies_Go_Elsewhere` | **Low** | +5 | Replies go to another domain. An answer goes to every address in **Reply-To**, so all of them count. Not for a known service that passes DMARC, such as DocuSign, where answers go to the person who sent the document. |
| `NL-MAIL-005` | `Email_Attaches_Script_Or_Shortcut` | **High** | +25 | An attachment is a script, shortcut, HTML application or settings file that does something as soon as it is opened, also on a Mac or a phone (`.command`, `.terminal`, `.mobileconfig`) |
| `NL-MAIL-006` | `Email_Attaches_Program` | **Medium** | +15 | An attachment is a program, installer, application for a phone or disk image, or a database or project that can start programs (`.accdb`, `.odb`, `.csproj`, `.oxt`) |
| `NL-MAIL-007` | `Email_Asks_To_Scan_A_Code` | **Medium** | +15 | The text asks to scan a code, and the email has a picture, a drawing or an attachment that can show one |
| `NL-MAIL-008` | `Email_Reminder_Loads_A_Sound_From_A_Server` | **High** | +25 | An Outlook message or appointment names a sound on another computer for its reminder, which gives that computer the user's password hash (CVE-2023-23397) |
| `NL-MAIL-009` | `Email_Links_To_A_File_On_A_Server` | **High** | +25 | A link or picture opens a file on a computer outside your organisation (`file:`, `\\server\share`), which also gives that computer the password hash |
| `NL-MAIL-010` | `Email_Asks_For_A_Password` | **High** | +25 | The email itself contains a field for a password. No genuine service asks for one that way. |
| `NL-MAIL-011` | `Email_Asks_For_A_Device_Code` | **High** | +25 | The email leads to the page of a provider where a code signs in another device, such as `microsoft.com/devicelogin`, and gives a code or tells to enter one. Whoever sent the code gets into the account. |
| `NL-MAIL-012` | `Email_Asks_For_Access_To_An_Account` | **High** | +25 | A link to Microsoft's or Google's own sign-in page gives an application access to emails, files or a whole organisation, or sends the answer to the reader's own computer, from where it is to be copied. |
| `NL-MAIL-013` | `Email_Asks_To_Call_About_A_Payment` | **High** | +25 | A private mailbox announces that a subscription is charged, and gives a telephone number to cancel it. From any other sender outside your organisation, the email is **Unknown** when the number is for those who did not authorise the payment: fraudsters write it into the note of a real invoice, contract or appointment, which PayPal, Docusign or Google then send for them. The same goes for files. |
| `NL-MAIL-014` | `Email_Asks_For_Money` | **High** | +25 | The email asks for the codes of gift cards from a private mailbox, says that the sender has a new bank account and names it, or wants the salary to go to another account. Not for emails of your own domain that pass DMARC. In other words or languages, a new bank account together with its number makes the result Unknown. |
| `NL-MAIL-015` | `Email_Attaches_A_Redirect` | **High** | +25 | An attached web page has no content and only sends its reader on to another site. |
| `NL-MAIL-016` | `Email_Shows_A_Code_For_Another_Site` | **Medium** | +15 | A QR code in the email or in an attachment opens a site that does not belong to the sender, to your organisation or to a well-known service, or a short link, a file host or a service that counts clicks. A short link, a file host, and a form or shared file on a large platform (`forms.office.com`, `docs.google.com`) also make the result Unknown at best, unless a colleague has sent the email, because anyone can put something there. |
| `NL-MAIL-017` | `Email_Uses_Direction_Override` | **High** | +25 | The email (`.eml` or `.msg`) uses suspicious Unicode bidirectional controls (`T1036.002`): explicit direction overrides (`U+202D` LRO, `U+202E` RLO, including HTML numeric entities), any override/embedding/isolate (`U+202A`–`U+202E`, `U+2066`–`U+2069`) inside an attachment filename or URL, unbalanced embeddings or isolates that can bleed direction across fields, or isolates/embeddings in text with no right-to-left script. Honest Arabic, Hebrew, Persian, and Urdu emails using balanced isolates/embeddings, directional marks (`LRM`/`RLM`/`ALM`), and orthographic joiners (`ZWNJ`/`ZWJ`) are permitted without false alarms and stay readable in cases, reports, and exports. |

The text of an Outlook message without HTML is a rich text document, so fields, templates and objects in it count like those of a Word document. An attachment that is only a reference, to a file share or to the cloud, is listed as **Not Checked**, whatever else is stored with it.

### QR codes

A phone opens the link in a QR code outside the protection of the computer, so attackers put it where filters do not look. NineLives reads QR codes in:

- **pictures** that are attached, embedded or uploaded (PNG, JPEG, GIF and BMP), also turned, stretched, coloured, light on dark, with a logo in the middle or photographed at an angle. When a picture shows several codes, all of them are read.
- **PDF, Office and RTF documents**, as a picture and, in PDF files, drawn with shapes and lines
- **the page itself**, when it is put together from block letters, table cells, boxes, shadows or an SVG drawing

The link counts like any other in the email: it is an indicator, NineLives visits it, and the case names it under **Evidence**. A code without a link, such as the payment details on an invoice, is only mentioned. One that adds another device to an account, as Signal, Telegram and Discord show them, is rated like a [device code](#reported-emails). One that makes a phone do something else, such as join a network or call a number, leaves the email **Unknown**.

A picture that shows only a part of a code, that is too large, or that is of a kind that is not read (WebP, TIFF, HEIC and animated PNG) leaves the email or document **Unknown**, and so does an email that asks to scan a code that NineLives does not find. Text in pictures is not read, so an email that is little more than a picture, and a PDF that consists of pictures only, are **Unknown** at best. Look at it in the original.

Not noticed at all: pictures that an email loads from a server, and codes that a Word document draws with the cells of a table.

Two high results together add another **+15**. Each has an innocent explanation, such as a mailing list or a click counter, but both at once do not. An email is rated at least as high as its worst attachment.

Only the topmost `Authentication-Results` header counts. Your mail server writes it, while the sender can add others below it. In it, a check counts as passed only where the server has written that, and not inside of an address that it repeats, and only for the domain that it names. An email with two senders is never confirmed, because mail programs differ in which one they show. A mailing list behind your mail server that puts its own address into **From** makes an email Unknown for the same reason. Messages sent inside your organisation have no such header, and neither do messages that a user copied into a new one. Exchange marks its internal messages, and the finding then says that it did.

An email from outside with an address of your own organisation in **From** is **Unknown** when no check has confirmed your domain. This happens to forged senders when your domain has no DMARC, and also to a service that writes in your name without being set up for it. Give it a DKIM key of your domain, or let it use an address of its own.

::: warning Does your mail server write this header?
Exchange Online, Google and most gateways do, and they take out what a sender has put there in their name. If yours does neither, a sender can write the header, and NineLives believes it. To find out, open the source of an email that came from outside: the topmost `Authentication-Results` must be the work of your own server.
:::

::: warning Does another gateway stand in front of Exchange Online?
Then Exchange checks the address of that gateway, and nearly every email from outside looks forged, in NineLives as in Defender. Turn on [enhanced filtering for the connector](https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/use-connectors-to-configure-mail-flow/enhanced-filtering-for-connectors), so that Exchange looks behind the gateway. A gateway that also changes emails, such as their links, breaks their signatures. If it seals them, name it as a [trusted ARC sealer](https://learn.microsoft.com/en-us/defender-office-365/email-authentication-arc-configure). Exchange then writes `compauth=pass reason=130`, and NineLives does not call the sender forged. Such an email is **Unknown** at best, because the original checks are not in it.
:::

The rules about commands (such as `NL-YARA-001` for PowerShell) only count in the text of an email or an invitation (`.ics`) that asks its reader to run something, for example “press Win+R and paste”. Newsletters and code reviews name the same commands, and nothing in the text of an email runs by itself. A command that is ready to use, alone in its line or with something to work on, leaves the email **Unknown** when no request was recognised, because the request can be in a picture or in another language. So does a request to open the Windows Run box or a terminal and paste something. An invitation with an alarm that starts a program, or with a command in a link, is **Suspicious**. In attachments, these rules always count.

## What `StaticArtifactAnalyzer` Computes

Every upload passes through five deterministic in-memory analysis stages:

1. **Cryptographic Fingerprints**: Computes lowercase `SHA-256`, `SHA-1`, and `MD5` digests.
2. **Magic-Byte File Type & Masquerading Detection**:
   - Inspects file headers (`4D 5A`/PE, `7F 45 4C 46` ELF, Mach-O, `%PDF`, Windows `.LNK`, OLE2/MSI, RTF, ZIP / OOXML `.docx`/`.xlsx`/`.pptx`, GZIP, RAR, 7-Zip, Cabinet, uuencoded files, ISO images, OneNote, Java classes, common images, audio and video, plus HTML/PowerShell/Batch/VBScript/Shell script heuristics).
   - Lists ZIP files and Office documents (including binary Excel workbooks `.xlsb`, Power BI `.pbix`, and password-protected files), and reads external links, templates, macros, DDE links, and embedded objects across Microsoft Office, LibreOffice / OpenOffice (`.odt`, `.ods`, `.odp`, OpenOffice 1), and flat OpenDocument files (`.fodt`, `.fods`, `.fodp`). Links in field codes, formulas (including concatenated `HYPERLINK` formulas in `.xlsx`, `.ods`, `.csv`, and `.slk`), compressed draw.io diagrams (including inside SVG/PNG), compressed PNG text notes, and text files inside Office containers are read too, up to 16 MB of content.
   - Analyses the files inside ZIP, 7-Zip, GZIP and TAR archives, cabinets (`.cab`), disk images (`.iso`, `.img`), `winmail.dat` and those embedded in Office documents and OneNote sections (`.one`) like email attachments, in memory and up to three levels deep. A ZIP file is found behind something else, too, such as a picture, a text or another ZIP file. Files that start something are read first. One upload may contain up to 500 files and 32 MB of unpacked and decoded content. The ten riskiest become evidence of their own, and the case says how many were left out. Of a RAR archive, only files that are stored without compression can be read, but all of its files are listed, so a script or program in it is found by its name. 7-Zip and RAR archives are found behind something else, too, as these programs do.
   - Reads the source code of macros, which Office compresses, and the files that are packed into old Office documents (`.doc`, `.xls`, `.ppt`). Macro sheets of Excel 4.0 are found in old workbooks, too.
   - Reads RTF documents the way Word does: links, commands and remote templates in any spelling, and embedded objects, which are analysed as files of their own. An object whose data is interrupted by commands makes the document **Suspicious**, because Office never writes one like that. Documents in the XML format of Word 2003 and in one flat XML file are read, too.
   - Opens workbooks that are encrypted with the password that is built into Excel. Excel opens them without asking, so malware uses this to hide from scanners, and it makes the file **Suspicious**.
   - Opens ZIP and 7-Zip archives, Office documents and PDF files that ask for a password when it is not a secret: it tries what the email with the file calls a password or code, and then `infected`, `malware`, `virus`, `1234`, `12345`, `123456` and `password`. A finding names the password that fitted. For another one, use the field **File password**. It is not stored. To analyse a sample from a colleague, upload the ZIP file with `infected` as it is. A file with another password is **Unknown**.
   - Reads the objects and visual layout of a PDF the way a PDF reader does, reconstructing split words and links by font and page position, including compressed object streams, escaped names such as `/J#61vaScript` and encoded addresses. A PDF that is encrypted but opens without a password, such as one that may not be printed, is decrypted first. One that asks for an unknown password cannot be read, and the case says so under **Not Checked**.
   - Opens the wrapper that Office puts around macros and objects in web archives and XML files, and reads the parts of a web archive (`.mht`, or a `.doc` that is one) like attachments. In presentations (`.ppt`), it reads the macros and objects that PowerPoint compresses.
   - Reads Windows shortcuts (`.lnk`): the program in every place where it can be, what it is told to do, the icon, and the name of the computer on which the shortcut was made. A shortcut that hides its command behind blanks, or carries more data behind its end, is **Suspicious**. One that starts a program is at least **Unknown**, because the program is not part of it.
   - Reads files that start something on a Mac, a phone or Linux: settings of Terminal (`.terminal`), saved addresses (`.webloc`, `.inetloc`, `.fileloc`), configuration profiles (`.mobileconfig`, also signed ones), AppleScript, steps of Automator and `.desktop` files. Property lists are read in all three forms, also the binary one, and so are the files in them, such as a page that Safari saved (`.webarchive`).
   - Reads which commands a software project runs when someone opens, installs or builds it: tasks of Visual Studio Code that start with the folder (`tasks.json`), scripts of npm and Composer (`package.json`, `composer.json`) and packages from another address, and the steps of an MSBuild project (`.csproj`, `.vcxproj`, `.targets`). Such a project is at least **Unknown**, and a finding shows the first command.
   - Reads digital signatures (`.p7s`, `.p7m`) and certificates. The signature of an ordinary signed email is **Benign**. A message or document inside a signature is analysed like an attachment, because Outlook shows it whoever signed it.
   - Reads a file as everything that it is. One can be a rich text document and a PDF, or a picture and a ZIP file, and then the program that opens it decides what happens. That makes it **Suspicious**.
   - Goes by the extension for scripts, settings and tables, as Windows and Excel do, whatever the file begins with or mentions.
   - Reads web pages in any XML file, with any prefix and with the abbreviations (entities) that the file defines, as a browser does.
   - Flags **extension masquerading** (+25 risk points) when a filename's extension contradicts its magic bytes (e.g., a Windows PE executable named `statement.pdf`).
3. **Shannon Entropy Scoring**:
   - Calculates byte-frequency Shannon entropy (`0.0` to `8.0` bits/byte).
   - Scores **`>= 7.2`** (`isHighEntropy: true`) add **+15 risk points** and flag potential packing, obfuscation, or encrypted payloads. Formats that are compressed by design, such as PDF, ZIP, images and video, are exempt.
4. **Printable String & IoC Carving**:
   - Scans the first 3 MiB and the last 1 MiB of a file (all of it up to 4 MiB) for ASCII and UTF-16 strings and runs `IocExtractor` to carve embedded URLs, IPs, domains, hashes, emails, and CVEs.
   - Decodes text that scripts hide in Base64, escapes or character codes, up to four layers deep, without running anything. A web page, SVG picture or script that hides a page or an address this way gets **+20 risk points**, and what was hidden is analysed like the rest.
   - Puts words together that scripts and macros break up: carets and variables in batch files, backticks, joined texts and character codes in PowerShell and VBScript. A rule that only matches afterwards adds **+15 risk points**, because the word was meant to stay unnoticed. Long commands in several lines and whole words in variables are only tidy, and add nothing.
   - Keeps up to 2,000 indicators of each type and 10,000 for one upload. The case says so when there were more.
   - In compressed data, such as archives and pictures, only complete URLs count, because random bytes often look like a short domain.
   - Carved network indicators (URLs or IP addresses) add **+10 risk points**. XML schemas and certificate authorities, which almost every file names, are left out.
5. **29 Built-In YARA-Style Heuristic Rules**: Evaluates all rules below and sums severity weights (`Critical: +35`, `High: +25`, `Medium: +15`, `Low: +5`), clamped to `0–100`. The case lists every rule and every other reason that counted under **Why This Verdict**. An address in a file adds 10 points, which says little on its own, so it is only listed next to another reason.

::: info Benign means that everything was read
A file that could only be read in part is **Unknown**, not Benign, unless what was read is already suspicious. That applies to encrypted files, damaged archives, text files above 4 MB and anything beyond the limits above. It also applies to files that are not opened, such as compressed files in RAR archives, disk images in the UDF format and OneNote sections from the web, to file types that are not known, and to programs, which are only searched for known patterns. Scripts in Python, PHP and other languages than those of Windows and the Unix shell count as programs. A script that uses a file on another computer, arranges a later start or runs a program from a temporary folder is **Unknown**, too, because that is not in the file. The case lists the reason under **Not Checked**, and does not become Benign because of another file or a lookup.
:::

## Complete Built-In YARA-Style Rule Pack (`NL-YARA-001` – `NL-YARA-029`)

| Rule ID | Rule Name | Severity | Weight | Detection Scope |
| :--- | :--- | :---: | :---: | :--- |
| `NL-YARA-001` | `PowerShell_Encoded_Or_DownloadCradle` | **High** | +25 | `-EncodedCommand`, `-enc` with a command, `DownloadString`, `DownloadFile`, `Invoke-WebRequest`, `IEX(`, `FromBase64String`, `-ExecutionPolicy Bypass`, `Net.WebClient`, `-w hidden`. The names of functions do not count in compiled programs, because many ordinary ones use them. |
| `NL-YARA-002` | `LOLBin_Proxy_Execution` | **High** | +25 | `mshta.exe`, `certutil.exe`, `bitsadmin.exe`, `rundll32.exe`, `regsvr32 /s /n /u`, `wmic process call create` |
| `NL-YARA-003` | `Office_VBA_Macro_AutoExecution` | **High** | +25 | Macros that run by themselves (`AutoOpen`, `Document_Open`, `Workbook_Open`, `AutoExec`), `WScript.Shell`, `CreateObject("WScript` |
| `NL-YARA-004` | `Credential_Stealer_LSASS_Mimikatz` | **Critical** | +35 | `mimikatz`, `sekurlsa`, `logonpasswords`, `lsass.exe`, `comsvcs.dll`, `ntds.dit`, and `procdump` or `MiniDump` when they are used on `lsass` |
| `NL-YARA-005` | `C2_Framework_CobaltStrike_Meterpreter` | **Critical** | +35 | `ReflectiveLoader`, `beacon.dll`, `beacon.x64.dll`, `meterpreter`, `metasploit`, `metsrv`, `spawnto_x64` |
| `NL-YARA-006` | `Ransomware_Recovery_Inhibition` | **Critical** | +35 | `vssadmin delete shadows`, `wbadmin delete catalog`, `wmic shadowcopy delete`, `bcdedit /set`, `recoveryenabled no` |
| `NL-YARA-007` | `HTML_Smuggling_Dropper` | **High** | +25 | Web pages and SVG pictures with ≥2 matches of `atob(`, `Blob(`, `createObjectURL`, `msSaveOrOpenBlob`, `Uint8Array` |
| `NL-YARA-008` | `PE_Process_Injection_APIs` | **High** | +25 | ≥2 matches of `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `NtUnmapViewOfSection`, `QueueUserAPC`, `SetThreadContext`, one of which writes into the other program or starts code there |
| `NL-YARA-009` | `Reverse_Shell_Payload` | **Critical** | +35 | `/dev/tcp/`, `bash -i >&`, `mkfifo /tmp/`, `socat exec:`, `nc` or `ncat` with `-e` or `-c` and a command line, and a `Sockets.TCPClient` whose input is run |
| `NL-YARA-010` | `Double_Extension_Lure_Filename` | **High** | +25 | Filename regex matching deceptive double extensions (e.g., `.pdf.exe`, `.docx.lnk`, `.jpg.scr`, `.xlsx.hta`, `.txt.ps1`, `.png.iso`) |
| `NL-YARA-011` | `Defense_Evasion_AMSI_ETW_Tampering` | **Critical** | +35 | `AmsiScanBuffer`, `amsiInitFailed`, `EtwEventWrite`, `DisableRealtimeMonitoring`, `Set-MpPreference`, `Add-MpPreference` |
| `NL-YARA-012` | `Persistence_ScheduledTask_Or_RunKey` | **Medium** | +15 | `schtasks /create`, `CurrentVersion\Run`, `New-ScheduledTask`, `CurrentVersion\RunOnce` |
| `NL-YARA-013` | `PDF_Active_Content` | **Medium** | +15 | PDF files with `/JavaScript`, `/JS (`, `/Launch` or `/EmbeddedFile` |
| `NL-YARA-014` | `Office_Macro_Project` | **High** | +25 | VBA projects in current and legacy Office files, and Excel 4.0 macro sheets |
| `NL-YARA-015` | `Office_Equation_Editor_Object` | **High** | +25 | Equation Editor objects (CVE-2017-11882, CVE-2018-0802) |
| `NL-YARA-016` | `Office_Remote_Template_Or_Object` | **High** | +25 | Office files that load a template, object or frame from another server, Excel queries (`.iqy`, `.odc`), and functions such as `WEBSERVICE` in a text file for Excel (`.csv`). Queries that SharePoint and Power BI write are **Unknown**. |
| `NL-YARA-017` | `Archive_Contains_Script_Or_Shortcut` | **High** | +25 | ZIP files with `.js`, `.vbs`, `.wsf`, `.hta`, `.lnk`, `.ps1`, `.bat`, `.scr`, `.chm`, `.rdp`, `.reg`, `.msc`, `.library-ms` and similar |
| `NL-YARA-018` | `Archive_Contains_Program` | **Medium** | +15 | ZIP files with `.exe`, `.dll`, `.msi`, `.jar`, `.iso`, `.vhd`, `.xll`, `.one` and similar |
| `NL-YARA-019` | `Archive_Password_Protected` | **Medium** | +15 | ZIP files with encrypted entries, also when they could be opened |
| `NL-YARA-020` | `Office_DDE_Command` | **High** | +25 | Office fields, formulas and links that start another program (`DDE`, `DDEAUTO`), in current and old documents and in text files for Excel (`.csv`, `.slk`) |
| `NL-YARA-021` | `SVG_Active_Content` | **High** | +25 | SVG pictures with a script, an event handler or a `javascript:` address |
| `NL-YARA-022` | `Shortcut_To_File_Share` | **High** | +25 | Shortcuts, web pages, documents, invitations, scripts and settings (`.url`, `.lnk`, `.html`, `.docx`, `.rtf`, `.ics`, `.wsf`, `.library-ms`, `.scf`, `.theme`) that load a file on a computer outside your organisation (`file:`, `\\server\share`). A name without a dot, a private address, names such as `nas.local` and everything in `Defender:ProtectedDomains` belong to your organisation. A link that needs a click, or a formula before which Excel asks, only counts when that list has an entry. Without one, the file is **Unknown**. |
| `NL-YARA-023` | `Shortcut_Starts_A_Command` | **High** | +25 | `.lnk` files that tell a program of Windows, such as `cmd.exe`, `powershell.exe` or `mshta.exe`, what to do, settings files with such a command, `.terminal` and `.desktop` files that run one, and saved addresses that open a program on a Mac |
| `NL-YARA-024` | `Remote_Desktop_Gets_The_Drives` | **High** | +25 | `.rdp` files that connect to a computer outside your organisation and share the drives with it |
| `NL-YARA-025` | `Registry_File_Starts_A_Program` | **High** | +25 | `.reg` files that start a program, for example after a restart, or switch off a protection |
| `NL-YARA-026` | `Link_Starts_A_Tool_Of_Windows` | **High** | +25 | Links with `search-ms:`, `ms-msdt:`, `ms-officecmd:` or `ms-appinstaller:` |
| `NL-YARA-027` | `Script_Loads_And_Starts` | **High** / **Medium** | +25 / +15 | Scripts (`.bat`, `.ps1`, `.vbs`, `.js`, `.wsf`, `.hta`, `.sh`, macros, AppleScript, projects) that fetch something and start it, such as `irm … \| iex` or `curl -o a.exe … && a.exe`, give a web address to a tool such as `regsvr32` or `msiexec`, contain a command in Base64, or start something with `forfiles`, `conhost` or WMI. Medium when `NL-YARA-001` or `NL-YARA-002` already counts for it. |
| `NL-YARA-028` | `PDF_Starts_A_Program` | **High** | +25 | PDF files whose `/Launch` action names a program or script |
| `NL-YARA-029` | `Profile_Takes_Over_A_Device` | **High** | +25 | Configuration profiles (`.mobileconfig`) that let a server manage an iPhone, an iPad or a Mac, or send its traffic through a VPN, a proxy, a filter or another name server. Those that only name servers in `Defender:ProtectedDomains` are **Unknown**. |

## Verdict Thresholds

| Composite Risk Score | Verdict | Visual Indicator |
| :---: | :---: | :--- |
| **60 – 100** | **`Malicious`** | Red badge & red risk progress bar |
| **25 – 59** | **`Suspicious`** | Amber badge & amber risk progress bar |
| **0 – 24** | **`Benign`** | Green badge & neutral risk progress bar |

Every static analysis is audited as `sample.analyze` with SHA-256 resource ID and attached to the associated `InvestigationCase` so you can inspect all matched rules under the **Evidence** tab of the **[Case Inspector Drawer](/actions/investigation-cases)**.
