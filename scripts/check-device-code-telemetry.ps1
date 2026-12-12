#requires -Version 7.0

<#
.SYNOPSIS
  Checks Log Analytics and optional Sentinel incidents for one lab identity.

.DESCRIPTION
  Runs a raw SigninLogs summary plus scoped previews derived from the exact
  tracked Sentinel KQL files. The checker requires the immutable lab client ID
  and the lab user UPN, so it never falls back to an unscoped tenant-wide hunt.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $false)]
  [string]$WorkspaceId = $env:SENTINEL_WORKSPACE_ID,

  [Parameter(Mandatory = $false)]
  [string]$ResourceGroup = $env:SENTINEL_RESOURCE_GROUP,

  [Parameter(Mandatory = $false)]
  [string]$WorkspaceName = $env:SENTINEL_WORKSPACE_NAME,

  [string]$TenantId = $env:AZURE_TENANT_ID,
  [string]$SubscriptionId = $env:AZURE_SUBSCRIPTION_ID,

  [Parameter(Mandatory = $false)]
  [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$')]
  [string]$RunId,

  [Parameter(Mandatory = $false)]
  [string]$ClientId = $env:DEVICE_CODE_LAB_CLIENT_ID,

  [Parameter(Mandatory = $false)]
  [ValidatePattern('^[^\r\n]{3,320}$')]
  [string]$UserPrincipalName = $env:DEVICE_CODE_LAB_USER,

  [Parameter(Mandatory = $false)]
  [ValidateRange(1, 48)]
  [int]$LookbackHours = 2
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
. (Join-Path $PSScriptRoot 'AzureCli.ps1')
$ruleIds = @(
  '45543375-c81a-56ab-b020-b3cc3bcf652e',
  '0d879be9-2084-5bee-bf5b-8effbf4d8c64'
)
$labRoot = Split-Path -Parent $PSScriptRoot

function Assert-GuidValue {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Name,

    [Parameter(Mandatory = $false)]
    [string]$Value
  )

  if ([string]::IsNullOrWhiteSpace($Value)) {
    throw ('{0} is required.' -f $Name)
  }
  $parsed = [guid]::Empty
  if (-not [guid]::TryParse($Value, [ref]$parsed) -or $parsed -eq [guid]::Empty) {
    throw ('{0} must be a non-empty GUID; received "{1}".' -f $Name, $Value)
  }
  return $parsed.ToString()
}

function Escape-KqlString {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Value
  )
  return "@'" + $Value.Replace("'", "''") + "'"
}

function Invoke-LogAnalyticsTable {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Query
  )

  # Keep line breaks intact: the tracked KQL contains // comments, which would
  # comment out the rest of a query if mechanically flattened to one line.
  $arguments = @(
    'monitor', 'log-analytics', 'query',
    '--workspace', $WorkspaceId,
    '--analytics-query', $Query,
    '--timespan', ('PT{0}H' -f $LookbackHours),
    '--only-show-errors',
    '-o', 'table'
  )
  if ($SubscriptionId) { $arguments += @('--subscription', $SubscriptionId) }
  $text = Invoke-AzCli -Arguments $arguments
  if (-not [string]::IsNullOrWhiteSpace($text)) {
    Write-Host $text
  }
}

function Get-ScopedRuleQuery {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,

    [Parameter(Mandatory = $true)]
    [string]$ScopePredicate
  )

  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    throw ('Tracked Sentinel KQL file not found: {0}' -f $Path)
  }
  $source = Get-Content -LiteralPath $Path -Raw
  # Expand both time gates only in memory. Historical previews must not
  # silently inherit the deployed rules' 15-minute ingestion window.
  foreach ($name in 'Lookback', 'Freshness') {
    $pattern = '(?m)^let ' + $name + ' = [1-9][0-9]*[mh];\r?$'
    $declarations = [regex]::Matches($source, ('(?m)^[ \t]*let[ \t]+' + $name + '\b'))
    if ($declarations.Count -ne 1 -or [regex]::Matches($source, $pattern).Count -ne 1) {
      throw ('Expected exactly one supported {0} declaration in {1}.' -f $name, $Path)
    }
    $source = [regex]::Replace($source, $pattern, ('let {0} = {1}h;' -f $name, $LookbackHours))
  }
  $source = [regex]::Replace($source, '\bSigninLogs\b', 'ScopedSigninLogs')
  $prefix = @(
    'let ScopedSigninLogs = SigninLogs',
    ('| where TimeGenerated > ago({0}h)' -f $LookbackHours),
    ('| where {0};' -f $ScopePredicate)
  ) -join [Environment]::NewLine
  if ($source -match '\bAADNonInteractiveUserSignInLogs\b') {
    $source = [regex]::Replace($source, '\bAADNonInteractiveUserSignInLogs\b', 'ScopedNonInteractive')
    $prefix += [Environment]::NewLine + (@(
      'let ScopedNonInteractive = AADNonInteractiveUserSignInLogs',
      ('| where TimeGenerated > ago({0}h)' -f $LookbackHours),
      ('| where {0};' -f $ScopePredicate)
    ) -join [Environment]::NewLine)
  }
  return $prefix + [Environment]::NewLine + $source
}

function Get-AllIncidentPages {
  param([Parameter(Mandatory)][string]$InitialUrl)
  return Get-VerifiedPagedValues -InitialUrl $InitialUrl
}

if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
  throw 'Azure CLI was not found.'
}

$WorkspaceId = Assert-GuidValue -Name 'WorkspaceId' -Value $WorkspaceId
$ClientId = Assert-GuidValue -Name 'ClientId' -Value $ClientId
if ([string]::IsNullOrWhiteSpace($UserPrincipalName)) {
  throw 'UserPrincipalName is required. Set DEVICE_CODE_LAB_USER or pass the exact lab user UPN.'
}
if ($UserPrincipalName -notmatch '^[^\r\n]{3,320}$') { throw 'UserPrincipalName must contain 3-320 characters without newlines.' }
if ($RunId -and $RunId -notmatch '^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$') { throw 'Invalid RunId.' }
if (($ResourceGroup -and -not $WorkspaceName) -or ($WorkspaceName -and -not $ResourceGroup)) {
  throw 'ResourceGroup and WorkspaceName must be supplied together for exact incident lookup.'
}

if ($ResourceGroup -and $WorkspaceName) {
  $SubscriptionId = Assert-GuidValue 'SubscriptionId' $SubscriptionId
  $TenantId = Assert-GuidValue 'TenantId' $TenantId
  if ($ResourceGroup -notmatch '^[A-Za-z0-9_()-][A-Za-z0-9_.()-]{0,89}$' -or $WorkspaceName -notmatch '^[A-Za-z0-9][A-Za-z0-9-]{2,62}$') { throw 'Invalid workspace path.' }
  $context = Invoke-AzCliJson -Arguments @('account','show','--subscription',$SubscriptionId,'--only-show-errors','-o','json')
  $workspaceArmId = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.OperationalInsights/workspaces/$WorkspaceName"
  $workspace = Invoke-AzCliJson -Arguments @('monitor','log-analytics','workspace','show','--subscription',$SubscriptionId,'--resource-group',$ResourceGroup,'--workspace-name',$WorkspaceName,'-o','json')
  if ($context.tenantId -ne $TenantId -or $context.id -ne $SubscriptionId -or $workspace.id -ne $workspaceArmId -or
      $workspace.customerId -ne $WorkspaceId -or ($workspace.tenantId -and $workspace.tenantId -ne $TenantId)) {
    throw 'Workspace, subscription or tenant mismatch. No telemetry or incidents were read.'
  }
}

$escapedClientId = Escape-KqlString -Value $ClientId
$escapedUserPrincipalName = Escape-KqlString -Value $UserPrincipalName
$identityPredicate = "(AppId == $escapedClientId and UserPrincipalName =~ $escapedUserPrincipalName)"
$scopePredicate = $identityPredicate
if ($RunId) {
  $escapedRunId = Escape-KqlString -Value ('NineLivesLab/1.0 (run:{0})' -f $RunId)
  $scopePredicate = "($identityPredicate and UserAgent contains_cs $escapedRunId)"
}

Write-Host ''
Write-Host '=== Query scope ===' -ForegroundColor Cyan
Write-Host ('Workspace ID: {0}' -f $WorkspaceId)
Write-Host ('Lab identity: AppId="{0}", UserPrincipalName="{1}"' -f $ClientId, $UserPrincipalName)
if ($RunId) {
  Write-Host ('Required run marker within the exact identity pair: {0}' -f $RunId)
}

$signinQuery = @(
  'SigninLogs',
  ('| where TimeGenerated > ago({0}h)' -f $LookbackHours),
  ('| where {0}' -f $scopePredicate),
  '| extend AuthProtocol = tostring(column_ifexists("AuthenticationProtocol", ""))',
  '| extend Result = tostring(ResultType)',
  '| where AuthProtocol =~ "deviceCode" or ResultDescription has "device code" or Result in ("50199", "0")',
  '| summarize Events=count(), Results=make_set(ResultType), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),',
  '    Apps=make_set(AppDisplayName, 10), AppIds=make_set(AppId, 10),',
  '    Users=make_set(UserPrincipalName, 10), IPs=make_set(IPAddress, 10),',
  '    UserAgents=make_set(UserAgent, 5)',
  '    by CorrelationId',
  '| order by LastSeen desc'
) -join [Environment]::NewLine

Write-Host ''
Write-Host '=== SigninLogs telemetry ===' -ForegroundColor Cyan
Invoke-LogAnalyticsTable -Query $signinQuery

if ($RunId) {
  Write-Host '=== Unverified marker-only diagnostics, excluded from previews ===' -ForegroundColor Yellow
  $diagnostic = "SigninLogs | where TimeGenerated > ago($($LookbackHours)h) | where UserAgent contains_cs $escapedRunId and not($identityPredicate) | summarize UnverifiedRows=count()"
  Invoke-LogAnalyticsTable -Query $diagnostic
}
Write-Host ('Both historical previews use {0}h for event time and ingestion freshness. Scheduled rules are unchanged.' -f $LookbackHours)

$rule1Path = Join-Path $labRoot 'kql/sentinel/01-device-code-50199-to-success.kql'
$rule1Query = Get-ScopedRuleQuery -Path $rule1Path -ScopePredicate $scopePredicate
Write-Host ''
Write-Host '=== Historical Rule 1 preview, scoped to the specified identity and optional marker ===' -ForegroundColor Cyan
Invoke-LogAnalyticsTable -Query $rule1Query

$rule2Path = Join-Path $labRoot 'kql/sentinel/02-unapproved-device-code-client.kql'
$rule2Query = Get-ScopedRuleQuery -Path $rule2Path -ScopePredicate $scopePredicate
Write-Host ''
Write-Host '=== Historical Rule 2 preview, scoped to the specified identity and optional marker ===' -ForegroundColor Cyan
Invoke-LogAnalyticsTable -Query $rule2Query

if ($ResourceGroup -and $WorkspaceName) {
  $incidentsUrl = "https://management.azure.com$workspaceArmId/providers/Microsoft.SecurityInsights/incidents?api-version=2024-09-01"
  $incidentCutoff = (Get-Date).ToUniversalTime().AddHours(-1 * $LookbackHours)
  $filter = [uri]::EscapeDataString(('properties/createdTimeUtc ge {0}' -f $incidentCutoff.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)))
  $incidentsUrl += '&$filter=' + $filter + '&$orderby=properties%2FcreatedTimeUtc%20desc&$top=100'
  $incidents = @(Get-AllIncidentPages -InitialUrl $incidentsUrl)
  $matchingIncidents = @(
    $incidents | Where-Object {
      $created = ConvertTo-UtcIncidentTime -Value $_.properties.createdTimeUtc
      $relatedIds = @($_.properties.relatedAnalyticRuleIds)
      $related = @($relatedIds | Where-Object {
        $candidate = [string]$_
        @($ruleIds | Where-Object {
          $candidate -eq "$workspaceArmId/providers/Microsoft.SecurityInsights/alertRules/$_"
        }).Count -gt 0
      }).Count -gt 0
      $created -ge $incidentCutoff -and $related
    }
  )

  Write-Host ''
  Write-Host '=== Incidents linked to the exact deterministic rule IDs ===' -ForegroundColor Cyan
  if ($matchingIncidents.Count -eq 0) {
    Write-Host 'No related incidents returned yet. Empty incident output does not invalidate raw telemetry or preview hits.' -ForegroundColor Yellow
  }
  else {
    $matchingIncidents | ForEach-Object {
      [pscustomobject]@{
        IncidentNumber = $_.properties.incidentNumber
        Title          = $_.properties.title
        Severity       = $_.properties.severity
        Status         = $_.properties.status
        CreatedTimeUtc = $_.properties.createdTimeUtc
      }
    } | Format-Table -AutoSize
  }
}
else {
  Write-Host ''
  Write-Host 'Exact incident lookup skipped. Supply both ResourceGroup and WorkspaceName to enable it.' -ForegroundColor Yellow
}
