# Messages to Microsoft Teams

Your playbooks bring reported emails and incidents into NineLives at any hour. When one of them is dangerous and nobody has it yet, NineLives can write to a channel of Teams, so that whoever is on call knows without watching the queue.

## What it writes about

A message goes out within about half a minute after the automated checks of a case have finished, when all of this is true:

- A playbook or an API key has created the case, or an incident of Sentinel. Whoever uploads a file themselves sees the result.
- It is **Open** and nobody has it.
- Its verdict is **Malicious**. Or a colleague has written something with their report, for example that they have entered their password, and the email is not Benign.

The message has the title of the case, the verdict with its most important reasons or, when there is none, what could not be checked, who has reported the email and what they have written, and a button that opens the case. It has no files, no notes and no links to the site of the attacker.

**A campaign is one message.** When forty people report the same email, the channel gets one message that says so, and at most one more every hour while the reports go on. You still hear within the minute when a colleague has written something, or when a verdict is worse than the message said. The same subject is not enough: emails count as the same only with the same text, sender and result of the checks. Incidents of Sentinel are never grouped.

**A flood is added up.** At most five messages go out at once and twenty in an hour. The other cases are one message with their number, every ten minutes at most. What a colleague has written is never only a number.

## 1. Make a workflow

In Teams, open the menu **More options (…)** of the channel, choose **Workflows**, and search for a template such as **Send webhook alerts to a channel**. Save it, and copy the address that it shows. Microsoft [describes the steps](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook#create-an-incoming-webhook-from-a-template) with pictures.

::: warning The workflow belongs to a person
It stops when the account of its owner is gone. Give it a second owner in Power Automate, or make it with an account that stays.
:::

An address of the older *Office 365 connectors* does not work any more. Microsoft has retired them in May 2026.

## 2. Tell NineLives

```dotenv
# Keep the single quotes
NOTIFICATIONS_WEBHOOK_URL='https://…'
# Suspicious for both Malicious and Suspicious
NOTIFICATIONS_MINIMUM_VERDICT=Malicious
```

**Treat the address as a password.** Whoever has it can write to your channel. NineLives never shows it, and neither its log nor the ledger has more of it than the name of the host. If it gets out, delete the workflow and make a new one.

The button in the message leads to `SENTINEL_PUBLIC_PORTAL_BASE_URL`, which is `https://NINELIVES_DOMAIN` when you leave it empty. Your firewall has to let NineLives reach the host in the address on port 443.

## 3. Try it

This was not tried with a real channel yet, so this step matters.

Open **System** as a `PlatformAdmin` and choose **Send Test Message**. The workflow answers before it has written to the channel, so look into the channel, too.

If nothing arrives although NineLives says that the workflow has taken the message, open the workflow in Power Automate. Its history says what went wrong, for example that it may not write to a private channel.

## When Teams does not answer

NineLives tries again every 30 seconds, and forgets a case only when it is older than a day or when somebody has taken it. **System** shows **Microsoft Teams** as failing with the reason, and the [metric](/getting-started/operations#monitoring) `ninelives_connection_failing` does the same for your monitoring. A restart loses no message, but a campaign that goes on can be told once more.

Every message has an entry `notification.send` in the [audit ledger](/actions/audit-and-compliance), with the case and the number of cases that it was about.

::: tip Do not rely on it alone
A message can be overlooked, and Teams can be down. The queue shows the same cases at the top, and the number in the menu counts those that nobody has.
:::
