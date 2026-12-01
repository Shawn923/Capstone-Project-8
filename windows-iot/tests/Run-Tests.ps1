#requires -Version 5.1
# Dependency-free regression suite. All configuration reads/writes in engine tests are mocked.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$modulePath=Join-Path $root 'modules/Hardening.Core.psm1'
$script:passed=0
function Assert($Condition,[string]$Message) { if (-not $Condition) { throw $Message } }
function Test-Case([string]$Name,[scriptblock]$Body) {
    Remove-Module Hardening.Core -ErrorAction SilentlyContinue
    $module=Import-Module $modulePath -Force -DisableNameChecking -PassThru
    & $Body $module
    $script:passed++
    Write-Host "PASS $Name"
}
function Initialize-Engine($Module) {
    & $Module {
        $script:state=@{UAC=0;WDigest=0}
        $script:writes=0
        $script:fail=$false
        function script:Read-IoTControl($Control) { [pscustomobject]@{Value=$script:state[$Control.Id]} }
        function script:Test-IoTControlState($Control,$State) { $State.Value -eq 1 }
        function script:Get-IoTDesiredState($Control,$Before) { [pscustomobject]@{Value=1} }
        function script:Set-IoTControlState($Control,$State,$Current) {
            $script:writes++
            $script:state[$Control.Id]=$State.Value
            if ($script:fail) { throw 'Simulated partial write failure' }
        }
        function script:Save-IoTJournal($Journal,$Directory) {}
        function script:Test-IoTEffectiveControl($Control) { [pscustomobject]@{Status='Verified';Detail='Mock'} }
    }
}
function New-Journal {
    [pscustomobject]@{Status='Prepared';Entries=@(foreach ($id in @('UAC','WDigest')) {
        [pscustomobject]@{Id=$id;Before=[pscustomobject]@{Value=0};After=$null;Attempted=$false;Status='Pending';Error='';RollbackStatus='NotRequested'}
    })}
}

Test-Case 'PowerShell source parses' {
    param($module)
    foreach ($file in Get-ChildItem -LiteralPath @($root,$PSScriptRoot,(Join-Path $root 'scripts'),(Join-Path $root 'modules')) -File | Where-Object Extension -in @('.ps1','.psm1')) {
        $tokens=$null; $errors=$null
        $null=[Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$errors)
        Assert ($errors.Count -eq 0) "Parse errors in $($file.Name): $errors"
    }
}
Test-Case 'Partial write stops later controls and retains recovery state' {
    param($module)
    Initialize-Engine $module
    & $module { $script:fail=$true }
    $journal=New-Journal
    $failed=$false
    try { Invoke-IoTApplyEngine (Get-IoTHardeningControls) $journal 'unused' } catch { $failed=$true }
    Assert $failed 'Expected failure'
    Assert ($journal.Status -eq 'Failed' -and $journal.Entries[0].After.Value -eq 1) 'Missing partial-write evidence'
    Assert (-not $journal.Entries[1].Attempted) 'Later control was attempted'
}
Test-Case 'Compliant controls are not rewritten' {
    param($module)
    Initialize-Engine $module
    $journal=New-Journal
    foreach ($entry in $journal.Entries) { $entry.Before.Value=1 }
    & $module { $script:state.UAC=1; $script:state.WDigest=1 }
    Invoke-IoTApplyEngine (Get-IoTHardeningControls) $journal 'unused'
    Assert ((& $module { $script:writes }) -eq 0) 'Compliant settings were rewritten'
    Assert (@($journal.Entries | Where-Object Status -ne 'AlreadyCompliant').Count -eq 0) 'Incorrect compliant result'
}
Test-Case 'Plan comparison survives JSON serialization and detects changed values' {
    param($module)
    $original=@{Profile=@{ReviewedBy='Operator'};Entries=@(@{Id='UAC';Before=@{Value=0};Desired=@{Value=1}})}
    $saved=$original | ConvertTo-Json -Depth 30 | ConvertFrom-Json
    Assert (Test-IoTStateEqual $original $saved) 'JSON round trip broke plan comparison'
    $saved.Entries[0].Before.Value=2
    Assert (-not (Test-IoTStateEqual $original $saved)) 'Changed plan value was accepted'
}
Test-Case 'Stale state is rejected before writing' {
    param($module)
    Initialize-Engine $module
    & $module { $script:state.UAC=2 }
    $journal=New-Journal
    try { Invoke-IoTApplyEngine (Get-IoTHardeningControls) $journal 'unused' } catch {}
    Assert ($journal.Status -eq 'Failed' -and -not $journal.Entries[0].Attempted) 'Stale state was accepted'
    Assert ((& $module { $script:writes }) -eq 0) 'Stale state caused a write'
}
Test-Case 'Rollback refuses intervening changes' {
    param($module)
    Initialize-Engine $module
    $journal=New-Journal
    $journal.Entries[0].Attempted=$true
    $journal.Entries[0].After=[pscustomobject]@{Value=1}
    & $module { $script:state.UAC=2 }
    $result=@(Invoke-IoTRollbackEngine (Get-IoTHardeningControls) $journal 'unused' -Execute)
    Assert ($result[0].Status -eq 'Conflict') 'Expected conflict'
    Assert ((& $module { $script:writes }) -eq 0) 'Rollback overwrote intervening state'
}
Test-Case 'Rollback restores in reverse order' {
    param($module)
    Initialize-Engine $module
    $journal=New-Journal
    Invoke-IoTApplyEngine (Get-IoTHardeningControls) $journal 'unused'
    $result=@(Invoke-IoTRollbackEngine (Get-IoTHardeningControls) $journal 'unused' -Execute)
    Assert (($result.Id -join ',') -eq 'WDigest,UAC') 'Wrong rollback order'
    Assert (@($result | Where-Object Status -ne 'Restored').Count -eq 0) 'Restoration failed'
}
Test-Case 'Preflight collects multiple blockers without setters' {
    param($module)
    & $module {
        function script:Get-CimInstance { throw 'Unavailable CIM' }
        function script:Get-WindowsOptionalFeature { throw 'Unavailable UWF' }
        function script:Get-IoTHardeningPlan { [pscustomobject]@{Id='UAC';Status='Unknown';Issues=@('Read unavailable')} }
        function script:Set-IoTControlState { throw 'Preflight must never call a setter' }
    }
    $rows=@(Get-IoTHardeningPreflight (Get-IoTHardeningControls) @('UAC'))
    Assert (@($rows | Where-Object Status -eq 'Blocked').Count -ge 2) 'Blockers were hidden'
    Assert ('UAC' -in $rows.Check -and 'MaintenanceApproval' -in $rows.Check) 'Preflight stopped early'
}
Test-Case 'HTML escapes evidence and refuses overwrite' {
    param($module)
    $path=Join-Path ([IO.Path]::GetTempPath()) ('iot-report-test-'+[guid]::NewGuid().ToString('N')+'.html')
    $plan=[pscustomobject]@{SchemaVersion=2;Computer='<script>alert(1)</script>';Created='test';Entries=@(
        [pscustomobject]@{Id='UAC';Status='Blocked';Before=@{Value=0};Desired=@{Value=1};Issues=@('<unsafe>');Rollback='Automatic'}
    )}
    try {
        Export-IoTHardeningHtml $plan -OutputPath $path
        $html=Get-Content -LiteralPath $path -Raw
        Assert ($html.Contains('&lt;script&gt;') -and -not $html.Contains('<script>')) 'HTML injection'
        $failed=$false
        try { Export-IoTHardeningHtml $plan -OutputPath $path } catch { $failed=$true }
        Assert $failed 'Existing report overwritten'
    } finally { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path } }
}
Test-Case 'Validation rejects missing reboot and failed workflows' {
    param($module)
    $controls=@([pscustomobject]@{Status='Verified'})
    $workflow=@(foreach ($id in @('effective-policy','application-startup','file-transfer')) { [pscustomobject]@{Id=$id;Status='Passed'} })
    Assert (Test-IoTValidationAcceptance $true 'AppliedPendingRebootValidation' $controls $workflow) 'Valid fixture rejected'
    Assert (-not (Test-IoTValidationAcceptance $false 'AppliedPendingRebootValidation' $controls $workflow)) 'Missing reboot accepted'
    $workflow[0].Status='Failed'
    Assert (-not (Test-IoTValidationAcceptance $true 'AppliedPendingRebootValidation' $controls $workflow)) 'Failed workflow accepted'
}
Test-Case 'Menu cancellation prevents apply' {
    param($module)
    $menuPath=Join-Path $root 'Start-IoTMenu.ps1'
    $source=(Get-Content -LiteralPath $menuPath -Raw).Replace('& $Path @Arguments | & $display | Out-Host', 'throw "Unexpected script execution"').Replace('param()', 'param(); $PSScriptRoot = Split-Path -Parent $menuPath')
    $script:answers=New-Object 'Collections.Generic.Queue[string]'
    $fixture=Join-Path $root 'templates/OT-DependencyProfile.example.json'
    foreach ($answer in @('2','3',$fixture,'','2','3',$fixture,'n','2','3',$fixture,'invalid','0')) { $script:answers.Enqueue($answer) }
    $script:unexpected=$false
    function Read-Host { param($Prompt) if (-not $script:answers.Count) { throw 'Unexpected prompt' }; $script:answers.Dequeue() }
    function Write-Host { param($Object,$ForegroundColor) if ([string]$Object -like '*Unexpected script execution*') { $script:unexpected=$true } }
    & ([scriptblock]::Create($source))
    Assert (-not $script:unexpected -and $script:answers.Count -eq 0) 'Cancellation executed a script'
}
. (Join-Path $PSScriptRoot 'Safety.Tests.ps1')
. (Join-Path $PSScriptRoot 'Apply.Tests.ps1')
Remove-Module Hardening.Core -ErrorAction SilentlyContinue
Write-Host "$script:passed regression tests passed. No machine settings were changed."
