---
aside: false
---

# Roles

Five roles decide who may do what. They combine **22 granular permissions**. The console only shows what your role can use, and the server checks every request again, so a hidden button is a convenience and not the protection.

## Which role does somebody need?

| Role | App role in Entra ID | Suggested group | Permissions | For |
| :--- | :--- | :--- | :---: | :--- |
| **[SocViewer](/roles/soc-viewer)** | `NineLives.SocViewer` | `SG-NineLives-SocViewer` | **3** | Managers and auditors, who read cases, chambers and the audit ledger. |
| **[SocAnalyst](/roles/soc-analyst)** | `NineLives.SocAnalyst` | `SG-NineLives-SocAnalyst` | **11** | Analysts, who check emails, files and links, and decide cases. |
| **[DetonationOperator](/roles/detonation-operator)** | `NineLives.DetonationOperator` | `SG-NineLives-DetonationOperator` | **14** | Analysts who also open links in disposable browsers. |
| **[SoarAutomation](/roles/soar-automation)** | `NineLives.SoarAutomation` | *API key* | **13** | Playbooks and scripts. It can start a browser, but not look into one. |
| **[PlatformAdmin](/roles/platform-admin)** | `NineLives.PlatformAdmin` | `SG-NineLives-PlatformAdmin` | **22** | Whoever runs NineLives, or has to stop something for everybody. |

Somebody with several roles has the permissions of all of them.

## What each role may do

Search for a permission or an endpoint, or choose a role to see only its permissions.

<RolePermissionMatrix />

## How somebody gets a role

At the sign-in, NineLives reads the groups and roles that Entra ID sends (`Saml2:RoleAttributeNames`) and accepts any of these:

1. **A group that you have mapped.** `Saml2:GroupToRoleMap` leads from the object ID or the name of a group to a role.
2. **An app role of the enterprise application.** `NineLives.SocAnalyst` gives the role `SocAnalyst`. The prefix is `Saml2:AppRolePrefix`.
3. **The name of a role itself,** such as `SocAnalyst`.

Somebody with none of these is refused. Only for local development, `Saml2:RequireMappedRole=false` gives them `Saml2:DefaultRole` instead, which is `SocViewer`.

A session keeps its roles until it ends. When somebody loses a role or leaves, [end their sessions](/roles/platform-admin#when-somebody-leaves-or-loses-a-role).

## When something is refused

The answer is `403 Forbidden` and names the permission that is missing, for example `Insufficient permissions for role 'SocAnalyst'. Required permission: 'chambers:launch'`. The audit ledger has an entry `auth.permission.denied`.
