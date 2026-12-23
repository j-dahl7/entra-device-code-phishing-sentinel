[CmdletBinding()]
param([Parameter(Mandatory)][string]$KustoAssembly)
$ErrorActionPreference = 'Stop'
Add-Type -Path $KustoAssembly
$schema = '(TimeGenerated:datetime,CreatedDateTime:datetime,AADTenantId:string,UserPrincipalName:string,UserId:string,IPAddress:string,AppDisplayName:string,AppId:string,UserAgent:string,CorrelationId:string,SessionId:string,ResultType:string,ResultDescription:string,AuthenticationProtocol:string,RiskLevelDuringSignIn:string,RiskLevelAggregated:string,RiskState:string)'
$table = [Kusto.Language.Symbols.TableSymbol]::new('SigninLogs', $schema, 'Synthetic documented SigninLogs schema')
$noninteractive = [Kusto.Language.Symbols.TableSymbol]::new('AADNonInteractiveUserSignInLogs', $schema, 'Synthetic non-interactive sign-ins')
$clicks = [Kusto.Language.Symbols.TableSymbol]::new('UrlClickEvents', '(Timestamp:datetime,Url:string,ActionType:string,AccountUpn:string,UrlChain:string,NetworkMessageId:string,IsClickedThrough:bool)', 'Documented URL click columns')
$signins = [Kusto.Language.Symbols.TableSymbol]::new('EntraIdSignInEvents', '(Timestamp:datetime,TenantId:string,CorrelationId:string,ErrorCode:int,RiskLevelAggregated:int,AccountObjectId:string,AccountUpn:string,SessionId:string,IPAddress:string,Application:string,ApplicationId:string)', 'Documented XDR sign-in columns')
$events = [Kusto.Language.Symbols.TableSymbol]::new('CloudAppEvents', '(Timestamp:datetime,AccountObjectId:string,Application:string,ApplicationId:int,UserAgent:string,AccountDisplayName:string,ActionType:string,RawEventData:dynamic,IPAddress:string,ObjectName:string,ObjectId:string)', 'Documented XDR cloud-event columns')
$database = [Kusto.Language.Symbols.DatabaseSymbol]::new('OfflineValidation', [Kusto.Language.Symbols.Symbol[]]@($table, $noninteractive, $clicks, $signins, $events))
$state = [Kusto.Language.GlobalState]::Default.WithDatabase($database)
foreach ($name in @('01-device-code-50199-to-success.kql', '02-unapproved-device-code-client.kql')) {
  $file = Get-Item (Join-Path $PSScriptRoot "../kql/sentinel/$name")
  $query = Get-Content -LiteralPath $file.FullName -Raw
  $code = [Kusto.Language.KustoCode]::ParseAndAnalyze($query, $state, [Kusto.Language.Utils.CancellationToken]::new())
  $diagnostics = @($code.GetDiagnostics())
  if ($diagnostics.Count) {
    $diagnostics | Select-Object Code, Severity, Message | Format-Table
    throw "Deployed query $($file.Name) failed offline semantic analysis."
  }
  foreach ($column in @('AppDisplayName', 'AccountName', 'AccountUPNSuffix')) {
    if ($column -notin $code.ResultType.Columns.Name) { throw "Entity mapping column $column is missing in $($file.Name)." }
  }
}
# Validate the checker's verbatim-literal boundary independently of SQL syntax.
$literal = [Kusto.Language.KustoCode]::ParseAndAnalyze("print upn = @'o''brien\demo@example.com'", $state, [Kusto.Language.Utils.CancellationToken]::new())
if (@($literal.GetDiagnostics()).Count) { throw 'Checker literal failed semantic analysis.' }
$files = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '../kql/defender-xdr') -Filter '*.kql')
if ($files.Count -ne 3) { throw 'Expected all three Defender hunts.' }
$files += Get-Item (Join-Path $PSScriptRoot '../kql/sample-data/device-code-phishing-replay.kql')
$files += Get-Item (Join-Path $PSScriptRoot '../kql/sentinel/05-device-code-inventory.kql')
foreach ($file in $files) {
  $query = Get-Content -LiteralPath $file.FullName -Raw
  $code = [Kusto.Language.KustoCode]::ParseAndAnalyze($query, $state, [Kusto.Language.Utils.CancellationToken]::new())
  if (@($code.GetDiagnostics()).Count) {
    $code.GetDiagnostics() | Select-Object Code, Severity, Message | Format-Table
    throw "Offline binding failed for $($file.Name)."
  }
  if ($file.Name -like '03-*' -and 'UserAccountObjectId' -notin $code.ResultType.Columns.Name) {
    throw 'The registration hunt omitted its immutable user identity.'
  }
}
Write-Host 'PASS: two deployed rules, three hunts, the inventory query, the synthetic replay and checker literal bind offline.'
