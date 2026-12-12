import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / 'scripts/check-device-code-telemetry.ps1'


@unittest.skipUnless(shutil.which('pwsh'), 'PowerShell 7 is required')
class CheckerQueryTests(unittest.TestCase):
    def invoke(self, script, **extra_env):
        result = subprocess.run(['pwsh', '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script],
                                env={**os.environ, 'CHECKER_PATH': str(CHECKER), 'LAB_ROOT': str(ROOT), **extra_env},
                                capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        return result.stdout

    def test_actual_tracked_rules_scope_successfully_and_bad_declarations_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            self.invoke(r'''
                $ErrorActionPreference = 'Stop'
                $tokens=$null; $errors=$null
                $ast=[System.Management.Automation.Language.Parser]::ParseFile($env:CHECKER_PATH,[ref]$tokens,[ref]$errors)
                if ($errors.Count) { throw 'Checker did not parse' }
                $definition=$ast.Find({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-ScopedRuleQuery'},$true)
                Invoke-Expression $definition.Extent.Text
                $LookbackHours=2
                $scope="AppId == '33333333-3333-4333-8333-333333333333'"
                foreach($name in @('01-device-code-50199-to-success.kql','02-unapproved-device-code-client.kql')) {
                    $query=Get-ScopedRuleQuery -Path (Join-Path $env:LAB_ROOT "kql/sentinel/$name") -ScopePredicate $scope
                    if ([regex]::Matches($query,'(?m)^let Lookback = 2h;\r?$').Count -ne 1) { throw "Bad replacement: $name" }
                    if ([regex]::Matches($query,'(?m)^let Freshness = 2h;\r?$').Count -ne 1) { throw "Freshness mismatch: $name" }
                    if (-not $query.StartsWith('let ScopedSigninLogs = SigninLogs')) { throw "Missing scoped source: $name" }
                    if (-not $query.Contains("| where $scope;")) { throw "Missing immutable scope: $name" }
                    if (-not $query.Contains('ScopedSigninLogs')) { throw "Unscoped rule: $name" }
                    if ($name -like '01-*' -and
                        ([regex]::Matches($query,[regex]::Escape("| where $scope;")).Count -ne 2 -or
                         [regex]::Matches($query,'\bAADNonInteractiveUserSignInLogs\b').Count -ne 1 -or
                         $query -notmatch 'ScopedNonInteractive \| extend')) {
                        throw 'Rule 1 must scope both inputs before correlation'
                    }
                }
                foreach($source in @('SigninLogs', 'let Lookback = 0m;', 'let Lookback = -1h;', 'let Lookback = 1d;', "let Lookback = 30m;`nlet Lookback = 1h;")) {
                    $path=Join-Path $env:QUERY_TEST_DIR 'invalid.kql'
                    [IO.File]::WriteAllText($path,$source)
                    $failure=''
                    try { Get-ScopedRuleQuery -Path $path -ScopePredicate $scope | Out-Null } catch { $failure=$_.Exception.Message }
                    if ($failure -notmatch 'Expected exactly one supported Lookback') { throw 'Invalid declaration was not rejected' }
                }
                foreach ($freshness in @('', 'let Freshness = 0m;', 'let Freshness = 1d;', "let Freshness = 15m;`nlet Freshness = 30m;", "let Freshness = 15m;`n let Freshness = 0m;")) {
                    [IO.File]::WriteAllText($path,"let Lookback = 30m;`n$freshness")
                    $failure=''
                    try { Get-ScopedRuleQuery -Path $path -ScopePredicate $scope | Out-Null } catch { $failure=$_.Exception.Message }
                    if ($failure -notmatch 'Expected exactly one supported Freshness') { throw 'Invalid freshness accepted' }
                }
                'OK'
            ''', QUERY_TEST_DIR=directory)

    def test_checker_reaches_both_previews_and_incident_lookup_without_cloud_calls(self):
        output = self.invoke(r'''
            $ErrorActionPreference='Stop'
            $global:queries=@(); $global:incidentReads=0
            function global:az {
                $global:LASTEXITCODE=0
                $request=$args -join ' '
                if ($request -match '^monitor log-analytics query') {
                    $index=[array]::IndexOf($args,'--analytics-query')
                    $global:queries += [string]$args[$index+1]
                    return 'No rows'
                }
                if ($request -match '^account show') { return '{"id":"66666666-6666-4666-8666-666666666666","tenantId":"22222222-2222-4222-8222-222222222222"}' }
                if ($request -match '^monitor log-analytics workspace show') {
                    return '{"id":"/subscriptions/66666666-6666-4666-8666-666666666666/resourceGroups/lab-rg/providers/Microsoft.OperationalInsights/workspaces/lab-law","customerId":"11111111-1111-4111-8111-111111111111"}'
                }
                if ($request -match '^rest --method GET' -and $request -match '/incidents\?') {
                    $global:incidentReads++
                    return '{"value":[]}'
                }
                throw 'Unexpected mock command; no real Azure call allowed'
            }
            $env:AZURE_TENANT_ID='22222222-2222-4222-8222-222222222222'
            $env:AZURE_SUBSCRIPTION_ID='66666666-6666-4666-8666-666666666666'
            $blocked=$false
            try { & $env:CHECKER_PATH -WorkspaceId '99999999-9999-4999-8999-999999999999' -ClientId '33333333-3333-4333-8333-333333333333' -UserPrincipalName 'lab@example.com' -ResourceGroup 'lab-rg' -WorkspaceName 'lab-law' } catch { $blocked=$_.Exception.Message -match 'mismatch' }
            if (-not $blocked -or $global:queries.Count -or $global:incidentReads) { throw 'Mismatched workspace was queried' }
            & $env:CHECKER_PATH -WorkspaceId '11111111-1111-4111-8111-111111111111' -ClientId '33333333-3333-4333-8333-333333333333' -UserPrincipalName 'lab@example.com' -ResourceGroup 'lab-rg' -WorkspaceName 'lab-law'
            if ($global:queries.Count -ne 3 -or $global:incidentReads -ne 1) { throw 'Checker did not complete all read phases' }
            foreach($query in $global:queries) {
                if (-not $query.Contains('33333333-3333-4333-8333-333333333333') -or -not $query.Contains('lab@example.com')) { throw 'Missing lab identity scope' }
            }
            'OK'
        ''')
        self.assertIn('Historical Rule 1 preview', output)
        self.assertIn('Historical Rule 2 preview', output)
        self.assertIn('Incidents linked to the exact deterministic rule IDs', output)


if __name__ == '__main__':
    unittest.main()
