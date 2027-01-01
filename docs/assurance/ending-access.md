# Ending access

## Access design

The identity provider authenticates people. NineLives receives a signed SAML identity and roles. It never sees failed passwords. The agency owns sign-in throttling, account locks, recovery and credential changes. Never lock a named person on the strength of an unsigned or invalid assertion. Keep the existing address limits. No local password or new authentication protocol.

The server checks each human session against its original expiry, last reported interaction, individual revocation and the person's durable cutoff. New databases use 15 minutes idle and 12 hours absolute. Remember whether a database predates this change, keep earlier defaults on upgrade and honour explicit installation settings. Only deliberate interaction in the console reports activity. Refuse late activity. Do not extend expiry for polling, exports or other tabs simply being open. Keep integration identities independent.

An administrator disables access at the identity provider first, then ends sessions by person even if the active list is empty. This explicit cutoff invalidates earlier NineLives links and requests destruction of every active workspace the person launched or opened. A verified role change revokes prior sessions and NineLives links. Only loss of workspace permission queues removal of the person's own active workspaces. The sign-in request never waits on provider teardown. Check the signed assertion time against prior cutoffs before comparing roles. Check the requesting session after storing a launch and again after startup. Treat an unconfirmed stream as still open until the operator verifies it with the provider. There is no directory change feed. The administrator remains responsible for signalling changes immediately.

Use one named, normally disabled emergency SAML identity. Do not grant roles through the emergency setting. Log each successful emergency sign-in separately and show the oldest outstanding use and the count to administrators. Record each acknowledgement by a different administrator against its original ledger ID. The agency owns custody, activation, password rotation and retesting.

Measure from the administrator's request to denial of both browsers, a bearer session and a previously issued workspace link. Observe the workspace provider separately. Check another user, the ledger and a restart. Report measured times and untested paths separately. A local rehearsal cannot establish a tenant-wide upper bound.

## Responsibility and limits

These are engineering checks against the shared requirements, without an accreditation claim.

| Control | Coverage | Evidence or remaining operator duty |
| --- | --- | --- |
| ISM-0428 | Partly supports | The API enforces both limits and records activity through restart. The browser reports trusted input. A client reporting activity cannot establish human presence. Deadlines cover NineLives tokens and new Neko proxy requests. Kasm direct links and established streams can outlive them. Expiry leaves the workspace running. Verify device locking and provider timeouts separately. |
| ISM-1403 | Provider dependent | The identity administrator must verify five failures, 15-minute release, monitored emergency throttling and manual unlock. No local password, SCIM or password failure feed exists. The API separately limits requests. |
| ISM-2049 | Partly supports | A verified sign-in with a different role set ends earlier sessions. End Sessions handles account, group and credential changes that the service cannot observe. Requests check permissions and chamber state. There is no team or individual case ACL yet. A future case restriction must be checked on each request and open connection without terminating unrelated sessions. |
| ISM-2067 | SAML only | Use configured SAML logout. There is no OIDC integration. A local logout alone leaves provider sessions active. |
| ISM-1611 to 1615 | Partly supports | One named SAML identity, disabled by default when reserved. The API records each admission and counts uses on System until a second administrator acknowledges each one. Agency staff control access to the identity, rotate its password and rehearse recovery. An identity provider outage requires agency recovery. |

## Measuring the cutoff

Run the three Ending access Playwright scenarios with a synthetic identity provider and dry-run chambers. Run EndingAccessTests for restart, deadlines and the in-progress CEF check. The browser timer starts when Playwright observes the POST. It includes confirmation, then independent first probes. The stream test starts a separate monotonic timer before the POST while the first write is held and releases it on confirmation. Do not equate request denial with erasure of data already received.

For acceptance, repeat with an approved test tenant and an isolated, authorised workspace provider. Record directory disablement, NineLives cutoff, final successful request, first denial for each client, last frame received and provider-side termination. Fail the exercise if a stream remains open or its state cannot be verified. Record any gap between disabling the directory account and the administrative cutoff separately. Neither a dry run nor a failed provider call supplies an upper bound on that gap.
