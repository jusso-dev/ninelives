# Quarantine a chamber

<RoleBadges
  :roles="['PlatformAdmin']"
  :permissions="['chambers:quarantine']"
  label="Exclusive Role:"
/>

A quarantine locks a running browser without destroying it. Use it when a chamber behaves strangely, for example when the firewall reports connections that nobody expects, or when it has to be kept as evidence.

<ScreenshotFigure
  src="/screenshots/03-kasm-chambers-and-cases.png"
  alt="Detonation chambers with the controls for a quarantine"
  title="Quarantine one chamber, or all that run"
  caption="Only a PlatformAdmin sees these buttons. Both ask for a reason first."
  :roles="['PlatformAdmin']"
/>

## Lock it

1. Open **Detonation chambers** and choose **Quarantine** in the row of the chamber, or **Quarantine All Running…**.
2. The question says whose chambers they are and how many. Enter a reason and confirm. Everybody who sees the chamber sees the reason, and it is part of the ledger and of the history of the case.

From then on, nobody can open it:

| Where | What happens | Ledger |
| :--- | :--- | :--- |
| **Open Chamber** | The button is gone, for administrators too. The API answers `423 Locked`. | `chamber.access_token.denied` |
| A tab that is already open | Kasm gets a new link for the session, which makes the old one invalid. For the Neko backend, the proxy asks NineLives for each request and gets `403 Forbidden`. | `chamber.authorize.denied` (Neko) |
| `/metrics` | `ninelives_quarantined_chambers` counts it. | |

::: tip What quarantine cuts off
Kasm streams directly between the analyst's browser and the Kasm server. Quarantine blocks new access through NineLives and asks Kasm for a new session link, which per Kasm's API documentation invalidates links handed out earlier. To be certain an open stream has ended, also terminate the upstream session [as well](#end-the-session-too).
:::

::: warning A quarantined session is kept for 24 hours
Its own time stands still, so evidence is not destroyed when the 15 minutes of the chamber are over. After 24 hours, NineLives burns it. Change this with `KASM_QUARANTINE_HOLD_HOURS`. The session takes one of the [places](/reference/configuration), so burn it as soon as you have what you need.

Kasm ends a session to which nobody is connected after an hour. NineLives tells Kasm every five minutes that it is still needed. It cannot do that when the group setting `session_time_limit` is set in Kasm, because this one counts however long the session is needed.
:::

## Release or burn it

- **Release** resumes the workspace timer. The owner still needs workspace permission to open it in NineLives. A hold cancels any pending removal due to a role change. Releasing the workspace leaves that old request cancelled. Confirm the investigation permits release first.
- **Burn Life** destroys it. Everybody with `chambers:burn` can do that, because something can be too dangerous to keep. The console asks first, and the ledger entry has the name and the reason of the person who wanted to keep it.

## End the session, too

The API can lock the chamber and end its session in Kasm at the same time. Then nothing is left to look at, but the record stays under quarantine. A script needs a key with the role `PlatformAdmin`, which you can [limit](/getting-started/operations#a-second-api-key) to the permission `chambers:quarantine`:

```bash
curl -sS -X POST "https://soar.example.com/api/v1/chambers/chm-3459ebcb8a10/quarantine" \
  -H "X-Api-Key: $NINELIVES_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "reason": "Confirmed C2 staging detected — upstream session terminated",
    "terminateUpstreamSession": true
  }' | jq
```

`upstreamTerminated: true` in the answer means that Kasm has confirmed it. You can also send this for a chamber that is already quarantined. It cannot be released any more, only burned.

## When Kasm does not answer

If Kasm or Docker does not confirm the hold, nobody can open the chamber through NineLives, but the session itself may go on. The row then has a red warning, and the ledger has the outcome `Degraded`. NineLives retries an unconfirmed hold automatically every 30 seconds. Leave it quarantined, refresh the row and verify the hold with the provider. The warning clears on confirmation. If it persists, escalate to the provider administrator and preserve the evidence. A confirmed hold with a failed request to terminate the session requires separate follow-up under [End the session too](#end-the-session-too).

If Kasm does not confirm that a session was destroyed, the API answers `502`, and the chamber stays **Terminating**. It is never shown as burned while it may still run.
