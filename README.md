<p align="center">
  <a href="https://nineliveszerotrust.com/"><img src="https://raw.githubusercontent.com/j-dahl7/j-dahl7/7f740e91fb563554111dc37f13e59f8d0e969581/assets/nine-lives-banner.png" width="100%" alt="Nine Lives, Zero Trust — Curiosity Verified." /></a>
</p>

# Entra Device Code Phishing Detection Lab

This is the companion lab for:

`Block Device Code Phishing in Entra Without Breaking Legit Workflows`

Blog: https://nineliveszerotrust.com/blog/entra-device-code-phishing-sentinel/

The lab provides two Microsoft Sentinel analytics rules, three Defender XDR
hunts, a synthetic replay, and an optional no-secret public client that creates
lab-owned sign-in telemetry. It does not provide phishing infrastructure,
capture credentials, access mail, or use issued tokens against a workload.

## Validation boundary

The July 25, 2026 hardening revision was validated offline:

- both Bicep templates compiled with Bicep 0.45.6;
- every PowerShell entry point parsed under PowerShell 7;
- the offline safety suite exercised foreign-rule and foreign-Graph-object
  collisions and confirmed that they fail before mutation;
- the canonical and bundled lab copies were reconciled byte for byte; and
- the Sentinel template now loads the tracked KQL files directly.

No tenant object was created or deleted, no device code was approved, and no
live Entra, Sentinel, Log Analytics, or Defender query was run during that
validation.

The November 13, 2026 revision adds the dedicated lab user's delegated
permission grant and its cleanup. It passed offline checks only: both Bicep
templates compiled with Bicep 0.45.6 without diagnostics, every PowerShell
entry point parsed under PowerShell 7, and the offline safety suite passed
against mocked Microsoft Graph responses. The workflow's Kusto.Language
analysis passed in this revision's pull-request CI; it was not run locally,
and this revision changes no KQL. The grant was
not created in a tenant, the device-code sign-in was not repeated, and the new
cleanup path did not run against Microsoft Graph. That the grant lets the lab
user finish the sign-in is what Microsoft's documentation describes, not a
result observed here.

## Safety model

The lifecycle intentionally fails closed:

- Sentinel rules use two fixed GUID resource IDs.
- Sentinel deployment and removal require
  `scripts/manage-sentinel-rules.ps1`.
- Existing rule IDs are never adopted without the exact local provenance
  manifest and ownership suffix.
- A different rule using either display name blocks all mutations.
- Rules deploy disabled unless `-EnableRules` is explicitly supplied.
- Entra cleanup requires tenant ID, client ID, application object ID, service
  principal object ID, and the deployment-specific Graph `uniqueName`, plus the
  delegated permission grant ID and dedicated user object ID that the deployment returns.
- Entra cleanup validates every object and ownership tag before the first
  delete. Display names are informational only.
- The delegated grant carries no tags. Cleanup accepts it only by its exact ID
  and only as the template creates it: the verified service principal as
  client, `Principal` consent, Microsoft Graph as resource, and exactly
  `openid profile`. Any other delegated grant on that service principal stops
  cleanup.
- No script deletes users. The template does not create a user, so it cannot
  prove ownership of one.
- Native-command, REST, parsing, deployment, verification, and delete failures
  are fatal. Expected OAuth polling states are retryable; cleanup accepts a definitive already-absent Graph object only with explicit `-ResumePartial` and alternate-key verification.

## Prerequisites and permissions

- PowerShell 7 or newer. The shared transport invokes native Azure CLI with argument boundaries preserved; the Windows MSI installation must include its adjacent bundled `python.exe`.
- Azure CLI, the Azure CLI `log-analytics` extension for the checker, and Bicep
  0.36.1 or newer.
- A Sentinel-enabled Log Analytics workspace receiving both Entra
  [SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
  and [AADNonInteractiveUserSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs).
  Verify access to both tables before testing Rule 1.
- Permission such as Microsoft Sentinel Contributor on the target workspace
  resource group.
- For the optional app, permission to create an application and service
  principal, such as `Application.ReadWrite.All` in a dedicated lab tenant,
  `AppRoleAssignment.ReadWrite.All` for the dedicated-user assignment,
  `DelegatedPermissionGrant.ReadWrite.All` for that user's consent grant, and
  an appropriate directory role, plus permission to run an Azure
  subscription-scope deployment. Microsoft's
  [single-user consent procedure](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/grant-consent-single-user)
  names Cloud Application Administrator, Application Administrator, or
  Privileged Role Administrator.
- Azure CLI access to Microsoft Graph for exact object reads, the active-role
  safety check, and optional cleanup. Cleanup deletes the consent grant, so the
  signed-in administrator needs `DelegatedPermissionGrant.ReadWrite.All` and a
  role that Microsoft lists for
  [deleting a delegated permission grant](https://learn.microsoft.com/en-us/graph/api/oauth2permissiongrant-delete?view=graph-rest-1.0),
  such as Cloud Application Administrator or Application Administrator.
- Microsoft Entra ID P2 for `EntraIdSignInEvents` and the applicable Defender
  products/connectors for `UrlClickEvents` and `CloudAppEvents`.
  Run the hunts in [Defender advanced hunting with the Sentinel workspace onboarded](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-microsoft-defender).
  Standalone XDR data lacks the sign-in protocol evidence required by these hunts.

The Microsoft Graph Bicep v1.0 extension pinned in `infra/bicepconfig.json`
has been generally available since July 2025 and requires Bicep 0.36.1 or
newer. This does not change the support boundary of separate beta Graph APIs.
Review the current Microsoft APIs terms of use before using it outside a
disposable lab tenant:
https://learn.microsoft.com/graph/templates/bicep/whats-new

## What is included

| Surface | Files | Result |
|---|---|---|
| Sentinel | `infra/sentinel-rules.bicep` and `kql/sentinel/*.kql` | Two scheduled rules, disabled by default |
| Entra | `infra/lab-app.bicep` | Optional single-tenant public client and service principal with no credentials, plus one `openid profile` consent grant for the dedicated lab user |
| Telemetry | `scripts/run-device-code-telemetry-test.ps1` | One lab-user device-code ceremony; issued tokens are identity-checked and discarded |
| Verification | `scripts/check-device-code-telemetry.ps1` | Exact app/user-scoped `SigninLogs` and rule previews |
| Cleanup | `scripts/manage-sentinel-rules.ps1` and `scripts/cleanup-device-code-lab-artifacts.ps1` | Exact, owner-verified cleanup only |
| Defender XDR | `kql/defender-xdr/*.kql` | URL-click, mailbox-abuse, and device-registration hunts |
| Replay | `kql/sample-data/device-code-phishing-replay.kql` | Neutral synthetic rows for query inspection |

## Detection accuracy guardrails

- Rule 1 requires `AuthenticationProtocol` equal to `deviceCode` on both
  the 50199 interrupt and the success. It combines interactive and
  non-interactive records and accepts numeric zero or the explicit
  `Success` result. The tenant, user object, client and correlation IDs
  must all match within five minutes. A session mismatch excludes the pair
  when both records supply a session ID. This establishes a protocol
  correlation. A legitimate device sign-in can also match.
- Application display names are attacker-controlled. Azure CLI and Azure
  PowerShell are public clients, not default detection exceptions. Rule 1 keeps
  every matching 50199-to-success correlation regardless of application ID.
- Rule 2 starts with an empty `ApprovedDeviceCodeContexts` table. A reviewed
  exception must match an exact application ID, immutable user object ID, and
  source IP together. App IDs alone, UPNs, and display names never suppress a row.
  Even a matching tuple stays visible when risk is present or unavailable:
  suppression requires both recorded risk levels to be `none` and a cleared
  risk state. Low/medium/high, hidden, missing, and unknown risk remain visible.
- Inventory legitimate clients and expected workflows before adding those
  exceptions. Shared egress and a familiar user/client tuple are not proof of
  safety; keep exceptions narrow, review device/tenant context separately, and
  use Conditional Access to constrain allowed device-code workflows. Neither
  rule establishes compromise from this correlation alone.
- Microsoft Authentication Broker is not a default exception. Require a
  documented broker/device-registration use case and compensating controls.
- Rule 1 requires an immutable user ID. Rule 2 remains a broader inventory
  signal and can use a UPN fallback for correlation. Review its matches
  separately before attributing a protocol.
- The [XDR sign-in schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidsigninevents-table)
  does not document `AuthenticationProtocol`. Each XDR hunt corroborates
  both sign-in events with matching Sentinel protocol records by tenant,
  user, client, correlation ID and result within two minutes of each event.
  Both XDR records require the same nonempty session ID. Missing protocol
  evidence, conflicting sessions, delayed data or mismatched identifiers
  can remove a match. An empty query result cannot establish absence.
- The mailbox hunt joins `EntraIdSignInEvents.AccountObjectId` to
  `CloudAppEvents.AccountObjectId`. It does not assume that
  `CloudAppEvents.AccountId` is a UPN.
- `UrlClickEvents` exposes an account UPN rather than an Entra object ID, so the
  URL-click hunt must retain a UPN join. Validate aliases and guest identities.
- Device-registration raw fields vary by tenant and connector. The hunt uses
  Microsoft's documented `Add registered owner to device.` event shape:
  `RawEventData.ObjectId` is the user UPN, while `RawEventData.Target[1].ID`
  supplies the registering user's Entra object ID. It requires the exact action
  and a nonempty, nonzero, complete GUID before the identity join. Other shapes
  are not inferred. Validate the target array against retained tenant events before
  operationalizing that hunt.

The registration mapping follows Microsoft's [published risky-sign-in/device-registration hunt](https://github.com/Azure/Azure-Sentinel/blob/master/Hunting%20Queries/Microsoft%20365%20Defender/Persistence/riskySignInToDeviceRegistration.yaml).
The September 26 correction adds ten positive/negative event-shape fixtures
and Microsoft Kusto.Language semantic analysis of the actual hunt alongside
the two deployed rules. These checks validate the documented mapping and query
syntax/types offline; they do not establish that every tenant emits that shape
or that a new device registration was observed.

## Report-only Conditional Access example

[Review the pilot policy](examples/device-code-report-only.json) in a private
copy. The placeholders deliberately prevent direct use. No script deploys this
policy. It models the impact of blocking device code across applications only
for one reviewed pilot group. Keep the state
`enabledForReportingButNotEnforced` and examine the report-only results.

Have the identity owner verify the pilot group, all emergency access accounts,
and any dedicated exception group by immutable object ID. Replace both emergency
account placeholders and include every additional recovery account. Confirm the
recovery path independently. If there are no approved exceptions, use an empty
`excludeGroups` array. Otherwise record a named owner, business reason and
review date for each exception, and an expiry for temporary ones. Microsoft
recommends a [persistent exception group](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-teams-devices-device-code-flow)
for Teams device accounts. Review nested membership, and recheck before every
assessment. Avoid broad user, client or administrative exclusions. Keep tenant
identifiers out of this repository.

Compare expected pilot activity and legitimate device workflows with actual
report-only outcomes. Missing evidence or unclear recovery access requires
review. Enforcement is outside this example. See Microsoft's
[device code guidance](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows),
[policy states](https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccesspolicy?view=graph-rest-1.0)
and [authentication flow schema](https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessauthenticationflows?view=graph-rest-1.0).

## Queries

### Sentinel

| File | Purpose |
|---|---|
| `kql/sentinel/01-device-code-50199-to-success.kql` | Device code on both sides of a tenant, user, client and correlation ID match |
| `kql/sentinel/02-unapproved-device-code-client.kql` | Unapproved exact app/user/IP contexts, plus approved contexts with risk or unavailable risk data |
| `kql/sentinel/05-device-code-inventory.kql` | 30-day inventory that separates device-code records from tracked sessions and weaker clues |

### Defender XDR

| File | Purpose |
|---|---|
| `kql/defender-xdr/01-url-click-to-device-code-auth.kql` | URL click, interrupt, and later success in bounded windows |
| `kql/defender-xdr/02-post-token-mailbox-abuse.kql` | Object-ID correlation to Exchange activity: rule and mailbox changes for 24 hours after the sign-in, mail access for one hour |
| `kql/defender-xdr/03-device-registration-after-device-code.kql` | Object-ID correlation to tenant-validated registration fields |

### Synthetic replay

Run `kql/sample-data/device-code-phishing-replay.kql` in a KQL-capable editor.
The replay contains documentation-only IP ranges, `contoso.com` identities, and
non-production GUIDs. It does not write data.

## Sentinel rule identities

| Rule | Immutable resource ID | Default |
|---|---|---|
| LAB - Device Code - 50199 Followed by Success | `45543375-c81a-56ab-b020-b3cc3bcf652e` | Disabled |
| LAB - Device Code - Unapproved Client | `0d879be9-2084-5bee-bf5b-8effbf4d8c64` | Disabled |

These GUIDs are scoped under the selected workspace. Do not change them to make
a collision disappear. A collision means the lifecycle script must stop so an
operator can investigate.

## Deploy Sentinel rules safely

Set the exact target:

```powershell
$env:AZURE_SUBSCRIPTION_ID = "<subscription-guid>"
$env:SENTINEL_RESOURCE_GROUP = "rg-device-code-lab"
$env:SENTINEL_WORKSPACE_NAME = "law-device-code-lab"
```

Run a read-only ownership and collision preflight:

```powershell
./scripts/manage-sentinel-rules.ps1
```

The first preflight must find neither deterministic rule ID nor either display
name. It does not create the provenance manifest.

Deploy both rules in the safe disabled state:

```powershell
./scripts/manage-sentinel-rules.ps1 -Execute -Confirm
```

The script writes `.device-code-sentinel-state.json` before the first cloud
write, deploys the two rules, then rereads Sentinel and verifies ID, kind,
display name, ownership suffix, and disabled state. Keep that file. It is the
local proof that permits an owned rerun and partial-cleanup recovery. Do not
copy it to another subscription, tenant, resource group, or workspace.

After validating both Entra sign-in tables, running both KQL files manually,
and tuning exact app/user/IP context exceptions, explicitly enable the rules:

```powershell
./scripts/manage-sentinel-rules.ps1 -EnableRules -Execute -Confirm
```

Omitting `-EnableRules` on a later deployment returns both rules to the safe
disabled state. `-WhatIf` can be combined with `-Execute` to exercise
ShouldProcess without writing.

Direct deployment of `infra/sentinel-rules.bicep` is unsupported because Bicep
alone cannot distinguish an owned resource from a foreign object already using
the same GUID. The lifecycle script supplies the deployment identity only after
the manifest and collision checks pass.

## Remove Sentinel rules safely

Preview exact cleanup:

```powershell
./scripts/manage-sentinel-rules.ps1 -Action Remove
```

Remove only the two manifest-owned IDs:

```powershell
./scripts/manage-sentinel-rules.ps1 -Action Remove -Execute -Confirm
```

Every existing target is validated before the first delete. Missing owned IDs
are treated as already removed so a partial prior failure can be recovered.
Foreign IDs, names, kinds, or ownership suffixes stop the entire preflight.
After cleanup, the manifest is retained with `status: removed` as an audit and
recovery record.

## Optional Entra telemetry app

### 1. Create a deployment-specific alternate key

Microsoft Graph Bicep applications are upserted by `uniqueName`. Never use a
shared static value. Generate a fresh GUID-suffixed value and retain it:

```powershell
$appDeploymentId = [guid]::NewGuid()
$labUniqueName = "nine-lives-device-code-telemetry-lab-$appDeploymentId"
$deploymentName = "nlzt-device-code-app-$($appDeploymentId.ToString('N').Substring(0, 8))"
```

### 2. Deploy and capture every immutable output

This operation writes to the tenant. Confirm the subscription and tenant IDs
against independent lab records. The optional app uses the active Azure CLI
identity, which must have the deployment and Graph permissions listed above.
Stop on a mismatch or a failed lookup.

```powershell
& {
  $expectedTenantId = "<verified-lab-tenant-guid>"
  if (-not $env:AZURE_SUBSCRIPTION_ID) { throw "Set the reviewed subscription ID first." }
  $target = az account show --subscription $env:AZURE_SUBSCRIPTION_ID --only-show-errors -o json | ConvertFrom-Json -ErrorAction Stop
  if ($LASTEXITCODE -ne 0 -or $target.id -ne $env:AZURE_SUBSCRIPTION_ID -or $target.tenantId -ne $expectedTenantId) {
    throw "Unverified subscription or tenant. No deployment attempted."
  }

  $deployment = az deployment sub create `
    --subscription $env:AZURE_SUBSCRIPTION_ID `
    --name $deploymentName `
    --location eastus `
    --template-file ./infra/lab-app.bicep `
    --parameters uniqueName=$labUniqueName labUserObjectId="<dedicated-existing-lab-user-object-guid>" `
    --only-show-errors `
    -o json | ConvertFrom-Json -ErrorAction Stop

  if ($LASTEXITCODE -ne 0) {
    throw "The Graph Bicep deployment failed."
  }

  $outputs = $deployment.properties.outputs
  if ($outputs.deploymentTenantId.value -ne $expectedTenantId -or -not $outputs.clientId.value) {
    throw "Review the deployment outputs before continuing."
  }
  $env:DEVICE_CODE_LAB_CLIENT_ID = $outputs.clientId.value
  $env:DEVICE_CODE_LAB_APP_OBJECT_ID = $outputs.applicationObjectId.value
  $env:DEVICE_CODE_LAB_SP_OBJECT_ID = $outputs.servicePrincipalId.value
  $env:DEVICE_CODE_LAB_UNIQUE_NAME = $outputs.uniqueName.value
  $env:DEVICE_CODE_LAB_GRANT_ID = $outputs.delegatedPermissionGrantId.value
  $env:AZURE_TENANT_ID = $outputs.deploymentTenantId.value
  $env:DEVICE_CODE_LAB_USER_OBJECT_ID = $outputs.expectedLabUserObjectId.value
  $env:DEVICE_CODE_LAB_RECEIPT = Join-Path $PWD ".device-code-app-$($outputs.clientId.value).json"
  $outputs | ConvertTo-Json -Depth 10 | Out-File -FilePath $env:DEVICE_CODE_LAB_RECEIPT -NoClobber -Encoding utf8NoBOM -ErrorAction Stop
  $env:DEVICE_CODE_LAB_RECEIPT_HASH = (Get-FileHash -LiteralPath $env:DEVICE_CODE_LAB_RECEIPT -Algorithm SHA256).Hash
}
```

Prefer synthetic replay. For optional live validation, retain the private deployment outputs and a separate trusted copy of their digest through cleanup. The verifier checks tenant, client, dedicated signed-in user and owner before authorization. A hash only detects edits if the reference digest is protected separately. Retain the deployment name and all identifiers.
They are identifiers, not credentials, but they are required to prevent
name-based selection. The template stamps both Graph objects with the fixed
owner tag and the deployment-specific `uniqueName` tag. The consent grant
cannot carry tags, so its recorded ID is the only handle cleanup accepts for
it.

The template creates:

- one `AzureADMyOrg` application;
- no public-client redirect URI (the device-code flow does not need one);
- one service principal with assignment required, plus a default app-role assignment for the supplied dedicated lab user;
- one delegated permission grant for that same user only (`consentType` `Principal`),
  covering `openid profile` on Microsoft Graph, the two scopes the generator
  requests; and
- no password credential, certificate credential, application permission,
  tenant-wide (`AllPrincipals`) consent, or any other delegated scope.

Microsoft Entra ID requires administrator consent for an application that
requires user assignment, even where users may otherwise consent for
themselves ([Configure how users consent to applications](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-user-consent)).
Without consent, the non-admin lab user is expected to stop at an
admin-approval page and never finish the device-code sign-in. The grant follows
Microsoft's procedure for [granting consent on behalf of a single user](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/grant-consent-single-user):
a `Principal` grant for one user plus the default app-role assignment. It is
not tenant-wide consent, so no other user gains consent or assignment. This
sign-in path has not been tested in a tenant; see the validation boundary.

### 3. Generate lab-owned telemetry

Sign Azure CLI in as the same dedicated non-admin user that will approve the
browser code:

```powershell
az login --tenant $env:AZURE_TENANT_ID --allow-no-subscriptions
./scripts/run-device-code-telemetry-test.ps1 -Confirm
```

The generator:

1. verifies the active Azure CLI tenant and Graph user;
2. enumerates the current user's transitive group memberships, then checks active directory-role assignments for the user and those groups (including scoped/custom assignments); unreadable or incomplete responses fail closed unless the operator explicitly uses `-SkipPrivilegedRoleCheck` after independent administrator review;
3. requests only `openid profile`;
4. polls only through the expected `authorization_pending` and `slow_down`
   states;
5. decodes the issued ID token only to compare tenant and user object ID with
   the already verified Azure CLI lab user; and
6. clears the token response without calling mail, Graph, or another workload.

The active-role preflight requires consented `RoleManagement.Read.Directory` plus the delegated caller privileges documented for [role assignment enumeration](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleassignments?view=graph-rest-1.0). Do not assign an admin role to the lab user just to make the check pass. If a normal lab user cannot enumerate, have an administrator independently review effective roles and use the explicit skip switch. The preflight cannot prove absence of inactive PIM eligibility, hidden-membership visibility gaps, or changes after enumeration. The post-issuance identity comparison also cannot stop a wrong
person from entering the code; it makes that mismatch fatal and discards the
response. Use a boring, dedicated lab account.

### 4. Check ingestion

Switch back to an operator with workspace query access, such as Log Analytics
Reader, before using the checker. The dedicated test user needs no workspace
role. For incident lookup the operator also needs permission to read Sentinel
incidents. Set the exact workspace, app, and user scope:

```powershell
$env:SENTINEL_WORKSPACE_ID = "<log-analytics-workspace-guid>"
$env:DEVICE_CODE_LAB_USER = "device-code-lab-user@contoso.com"

./scripts/check-device-code-telemetry.ps1 `
  -RunId "<run-id>" `
  -LookbackHours 2
```

The checker refuses a tenant-wide fallback. It requires the client ID and user
UPN, preserves KQL line breaks so `//` comments cannot break the query, derives
both previews from the tracked Sentinel KQL, and optionally lists incidents
whose `relatedAnalyticRuleIds` include either of the two exact rule resource IDs.
Provide the expected subscription and tenant IDs, resource group and workspace name to enable incident lookup. This verifies the workspace customer ID against the full resource ID in the tenant. Rule-linked incidents can include other identities. Both historical previews apply `-LookbackHours` to event time and ingestion freshness. These broader previews can include evidence outside an individual scheduled run. The deployment keeps its 15-minute freshness gate. An optional run marker further restricts the app/user pair. Marker-only mismatches appear as a separate unverified count.

Empty results are not command success failures. Ingestion and scheduled-rule
execution can lag, and disabled rules never create incidents.

## Remove the optional Entra app

The dedicated lab user that ran the generator is not an administrator and does
not own these objects. Sign Azure CLI back in as the deploying administrator
before cleanup.

The cleanup helper never searches by display name, UPN, or collection filter.
It reads the exact object IDs, validates all fixed and deployment-specific
tags, validates the app/client relationship, and rejects objects containing
credentials the template never creates.

The delegated grant is read by the exact `DEVICE_CODE_LAB_GRANT_ID` value. It
must name the verified service principal as its client, be `Principal`
consent, target Microsoft Graph, and carry exactly `openid profile`. The helper
also reads that service principal's own delegated-grant list and stops if
anything other than the recorded grant is attached. The list never supplies a
deletion target. Cleanup also compares the grant principal and sole default assignment to the dedicated user ID from deployment, checks service-principal credentials, and refuses unexpected role assignments. This identifier is for comparison only. No user is selected for deletion.

Preview:

```powershell
./scripts/cleanup-device-code-lab-artifacts.ps1
```

Execute after reviewing every ID:

```powershell
./scripts/cleanup-device-code-lab-artifacts.ps1 -Execute -Confirm
```

The exact delegated grant is deleted first, then the exact service principal,
then the application. A failed delete is fatal, is reported without being
converted into success, and leaves the later objects untouched. Microsoft Graph
[stops issuing new tokens for a deleted grant](https://learn.microsoft.com/en-us/graph/api/oauth2permissiongrant-delete?view=graph-rest-1.0),
while access tokens that were already issued stay valid until they expire. The
generator discards the tokens it receives.

A deployment made from a revision before November 13, 2026 has no grant and
returned no grant ID. Leave `DEVICE_CODE_LAB_GRANT_ID` unset for it. Cleanup
then requires that service principal to hold no delegated grant at all. If an
administrator granted the lab user's `openid profile` consent by hand for such
a deployment, supply that grant's exact ID instead. It must pass the same
checks.

User cleanup is deliberately outside this script. If you created a disposable
user or Temporary Access Pass provisioner manually, review and remove it
manually by immutable object ID in the correct tenant. The lab cannot attach
credible provenance to an object it did not create.

## Suggested MITRE mapping

| Rule | Severity | Techniques on the rule | Closest sub-techniques |
|---|---|---|---|
| 50199 followed by success | High | T1566, T1550 | T1566.002 (Spearphishing Link), T1550.001 (Application Access Token) |
| Unapproved device-code client | Medium | T1078, T1550 | T1550.001 (Application Access Token) |

The rules carry parent technique IDs. They are created with Sentinel API
version 2024-03-01, which has no `subTechniques` property, and Sentinel has
rejected a dotted ID in `techniques` with "The expected format is 'T####'".
Use the sub-technique column when you map an incident by hand.

## Response checklist

1. Revoke the user's sessions.
2. Review Entra risk, Conditional Access results, and authentication details.
3. Review inbox rules, forwarding, delegates, transport rules, and mail access.
4. Review new devices, OAuth grants, app consent, and authentication methods.
5. Search finance, payroll, HR, file, and SaaS events after the sign-in.
6. Record verified false positives as exact app/user/IP contexts with an
   owner, reason, and review date.

## Cost and licensing

The app registration has no direct compute charge. Costs come from existing Log
Analytics/Sentinel ingestion and retention, plus the Defender and Entra
licenses needed for optional advanced-hunting tables. Run the inventory query
before enabling scheduled rules and confirm the expected query volume.

## Local validation

```powershell
az bicep build --file ./infra/lab-app.bicep --stdout | Out-Null
az bicep build --file ./infra/sentinel-rules.bicep --stdout | Out-Null
python -m unittest discover -s tests -v
```

The repository workflow performs both Bicep builds, parses every PowerShell
script, and runs the offline safety suite. The suite has no third-party Python
dependency.

The client-context fixtures exercise expected decision boundaries and bind them
to the tracked query clauses: familiar CLI/PowerShell clients remain visible,
app-only or display-name matches cannot suppress events, and an exact approved
tuple cannot suppress elevated or unavailable risk. These offline fixtures do
not execute KQL in Sentinel or establish live detection results. The original
April tenant evidence remains historical and does not validate the new query
revision. Consult the [SigninLogs schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
for risk-field availability (`hidden` can reflect missing Identity Protection
licensing) and Microsoft's [device-code Conditional Access guidance](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows)
before enabling either rule. Rule names/IDs and disabled deployment defaults
remain unchanged for lifecycle ownership compatibility.

## Troubleshooting

- **Graph extension restore fails:** verify Bicep 0.36.1 or newer and access to
  `mcr.microsoft.com`.
- **App deployment reports a `uniqueName` conflict:** stop. Generate a new
  GUID-suffixed value for a new lab deployment; do not adopt the existing app.
- **App deployment fails on the consent grant:** the deploying identity lacks
  `DelegatedPermissionGrant.ReadWrite.All` or a directory role that may create
  delegated grants. Do not work around it with tenant-wide consent. The
  application, service principal, and assignment can already exist, and a
  failed deployment returns no outputs. Either fix the permission and rerun the
  same command with the same `$labUniqueName` and lab user (Microsoft documents
  that Graph Bicep matches the application by `uniqueName`, the service
  principal by `appId`, and the assignment and grant by their property values;
  see [uniquely named resources](https://learn.microsoft.com/en-us/graph/templates/bicep/concept-uniquely-named-resources)),
  or read the client ID and both object IDs in the Microsoft Entra admin center
  and run cleanup with the retained `uniqueName` and `DEVICE_CODE_LAB_GRANT_ID`
  unset. Neither recovery path was tested here.
- **Approval stops at an admin-approval page** (Microsoft documents
  `AADSTS90094`, administrator consent is required): confirm that the approving
  account's object ID is the `labUserObjectId` that was deployed and that the
  deployment returned `delegatedPermissionGrantId`. Do not grant consent for
  all users to get past it.
- **Cleanup stops on a delegated grant:** the service principal holds consent
  other than the recorded grant, for example a second grant left by
  redeploying the same `uniqueName` for a different user, or the recorded grant
  no longer has the shape the template creates. Review it before removing
  anything by hand.
- **Sentinel preflight reports an ID or display-name collision:** stop and
  inspect the foreign rule. Do not change the owned GUIDs to bypass the check.
- **Provenance manifest is missing:** deploy can proceed only when neither rule
  ID nor display name exists. Removal requires the exact manifest.
- **Role check fails:** restore Microsoft Graph read access or independently
  verify a dedicated non-admin user before explicitly using the bypass.
- **No `50199` row:** the poll-first sequence improves observability but cannot
  guarantee a particular tenant error code.
- **No incident:** rules are disabled by default. First verify both `SigninLogs` and `AADNonInteractiveUserSignInLogs`,
  then the scoped query previews, then explicit rule enablement and scheduling.
- **Defender hunt has no rows:** verify that the named product, license,
  connector, and table are present before treating an empty result as evidence.

## Source review changes (September 2026)

Both disabled-by-default Sentinel rules now run every 15 minutes without rule-wide suppression. Rule 1 retains its 30-minute correlation history and Rule 2 retains one hour; a 15-minute ingestion-freshness gate emits newly arrived evidence (falling back to event time when ingestion time is unavailable). The gate accepts a newly ingested side of a correlated pair, including an older interrupt arriving after its success, while still requiring the original event-time relationship. Events older than the source lookback remain outside the query. This is not an exactly-once guarantee; scheduler delays, reingestion and incident grouping require tenant validation. Per-result alerts and entity-based incident grouping replace global pauses; Rule 2 now returns app/user/IP groups and maps account and IP entities.

The checker preserves the full scoped query and an explicit timespan. UPN values use KQL verbatim literals. It requests recent incidents using the server filter and order, checks exact full rule resource IDs and UTC time locally and refuses incomplete pagination.

Creating the optional app now needs `AppRoleAssignment.ReadWrite.All` and application read/write privileges plus an appropriate deploying directory role; see [Graph Bicep app-role assignment permissions](https://learn.microsoft.com/en-us/graph/templates/bicep/reference/approleassignedto?view=graph-bicep-1.0). The supplied user must already exist. No workload permission, user account, password or redirect URI is created. Assignment-required limits ordinary sign-ins to assigned users; it is not a defense against administrators changing the app, preexisting tokens or consent to other resources. Validate the desired sign-in experience in a disposable tenant before use.

After a partial Graph deletion, explicitly rerun cleanup with `-ResumePartial` and the same immutable IDs. It accepts only a structured Graph 404/known absence code and also verifies absence by client ID. Authorization failures, transport errors or a replacement object fail before every delete. The surviving object still requires all ownership checks. Cleanup accepts the previous exact localhost redirect as a legacy shape, but no additional redirects. Deleting the service principal removes its app assignments; the existing lab user is never selected for deletion.

## Source review changes (November 2026)

November 13, 2026, offline checks only. The optional app requires user assignment, and Microsoft Entra ID requires an administrator to consent to the permissions of such an app ([Configure how users consent to applications](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-user-consent)). Earlier revisions granted no consent, so the non-admin lab user is expected to have stopped at an admin-approval page instead of consenting to the generator's `openid profile` request. The template now creates one `Principal` delegated grant for the supplied lab user, limited to `openid profile` on Microsoft Graph, and returns its ID as `delegatedPermissionGrantId`. Creating it needs `DelegatedPermissionGrant.ReadWrite.All`; see [Graph Bicep delegated permission grant permissions](https://learn.microsoft.com/en-us/graph/templates/bicep/reference/oauth2permissiongrants?view=graph-bicep-1.0). No tenant-wide consent and no other scope is granted.

Cleanup takes the recorded grant ID, checks the grant against the verified service principal and the template's exact shape, refuses any other delegated grant on that service principal, and deletes the grant before the service principal and the application. `-ResumePartial` accepts an already-absent grant only when that service principal holds no other grant. Deployments from before this revision have no grant ID and can still be removed.

The response checklist now records false positives as exact app/user/IP contexts, matching Rule 2, which never suppresses on an application ID alone.

None of this was exercised in a tenant. No grant was created, no device code was approved, and cleanup ran only against mocked Microsoft Graph responses.
