# The film

[![What phishing triage should have been: play the film](cover.png)](https://films.middler.io/ninelives)

[Play the film at films.middler.io/ninelives](https://films.middler.io/ninelives) (or download [ninelives.mp4](ninelives.mp4) from this repository). It is 51 seconds long, with music and no speech. It shows triaging a reported phishing email
with plain-English reasons, grouping identical campaign reports while keeping a reporter who clicked separate, closing
a wave together, launching and burning a disposable browser chamber, checking indicator exposure and mailbox copies,
verifying the SHA-256 audit ledger, and viewing monthly reports.

## What is real and what is made up

| Part | What is real | What is made up |
|---|---|---|
| Triage, Cases, Detonation chambers, Audit ledger and Reports | Real off-screen captures of the running NineLives `v1.2.6` console, step by step as buttons are clicked. The film adds the pointer, spotlights, camera moves and cuts between pictures — it is not a recording of a desktop window. | All people, email addresses, domains (`contoso.example`, `evil-payroll.example`, `payroll-verify.example`) and reported payroll phishing emails are synthetic. The console chamber launch and burn frames run against NineLives' built-in Neko dry-run mode. |
| The disposable browser session | A real capture of an isolated Firefox session streamed from Kasm Workspaces ([07-live-kasm-firefox-workspace.png](../../docs-site/public/screenshots/07-live-kasm-firefox-workspace.png)), showing the **MITRE ATT&CK** website (`attack.mitre.org`, Technique T1566 Phishing). | Only the camera moves. MITRE has nothing to do with NineLives. |
| Exposure and mailbox copies | A real capture of the console's Response drawer ([21-exposure-and-response.png](../../docs-site/public/screenshots/21-exposure-and-response.png)). Only the camera and spotlight move. | The users, devices, domains (`contoso.com`, `paypal-login.invalid`) and Defender response rows shown are synthetic demo data. |

## Credit

Music: [Drift Phonk Beat By JH](https://freesound.org/people/Johnnie_Holiday/sounds/704714/) by **Johnnie_Holiday**,
licensed under [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/)
(confirmed on the artist's Freesound page on 30 December 2026). For this film, the track was loudness-normalized with a
short fade-in and fade-out. **The MIT licence of this repository does not cover the music.**

Anyone showing the film must include attribution per CC BY 4.0, for example:

```text
Drift Phonk Beat By JH by Johnnie_Holiday
https://freesound.org/people/Johnnie_Holiday/sounds/704714/
Licensed under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/)
Changes: loudness normalized, fade-in and fade-out applied
```

The film was rendered off-screen with [Bloodshot](https://github.com/anomalyco/bloodshot).

NineLives is not affiliated with Microsoft or MITRE. Microsoft, Microsoft Sentinel and Microsoft Defender are trademarks
of Microsoft. MITRE ATT&CK is a trademark of The MITRE Corporation, which has nothing to do with this project.
