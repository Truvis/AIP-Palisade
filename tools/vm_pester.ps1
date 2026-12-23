<#
.SYNOPSIS
    Runs Palisade's Pester suites and writes a summary. Run by tools/vm_test.ps1 -Pester in each PowerShell of the
    test kit, and by .github/workflows/windows.yml on the machines of GitHub. Exit code 1 when a test failed, when a
    test file did not run or when no test ran.
.PARAMETER Repo
    The copy of the repository.
.PARAMETER Modules
    The folder of the kit that holds Pester. Without it, the Pester of the machine is used.
.PARAMETER Out
    The summary file to write.
.PARAMETER Suite
    Only these suites, by the name of their file without .Tests.ps1, separated by commas.
.PARAMETER Except
    Every suite but these.
#>
param([string]$Repo, [string]$Modules = '', [string]$Out, [string]$Suite = '', [string]$Except = '')
if ($Modules) { $env:PSModulePath = $Modules + ';' + $env:PSModulePath }
Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999 -ErrorAction Stop
Set-Location -LiteralPath $Repo
$cfg = New-PesterConfiguration
$files = @(Get-ChildItem -LiteralPath (Join-Path $Repo 'tests') -Filter '*.Tests.ps1' -File)
$names = @($files | ForEach-Object { $_.Name -replace '\.Tests\.ps1$', '' })
$only = @($Suite -split ',' | Where-Object { $_ })
$not = @($Except -split ',' | Where-Object { $_ })
foreach ($n in $only + $not) { if ($names -notcontains $n) { throw ('There is no suite named ' + $n) } }
$run = @($files | Where-Object { $n = $_.Name -replace '\.Tests\.ps1$', ''; ($only.Count -eq 0 -or $only -contains $n) -and $not -notcontains $n })
$cfg.Run.Path = @($run | ForEach-Object { $_.FullName })
$cfg.Run.PassThru = $true
$cfg.Output.Verbosity = 'Normal'
$r = Invoke-Pester -Configuration $cfg
$lines = @()
$lines += ('PS {0} {1}: total {2}, passed {3}, failed {4}, skipped {5}, not run {6}, {7:N0} s' -f $PSVersionTable.PSVersion, $PSVersionTable.PSEdition, $r.TotalCount, $r.PassedCount, $r.FailedCount, $r.SkippedCount, $r.NotRunCount, $r.Duration.TotalSeconds)
foreach ($c in $r.Containers) { $lines += ('  {0}: {1} tests, {2} failed, result {3}' -f (Split-Path $c.Item -Leaf), $c.TotalCount, $c.FailedCount, $c.Result) }
foreach ($t in $r.Skipped) { $lines += ('SKIPPED: {0}' -f $t.ExpandedPath) }
foreach ($t in $r.Failed) { $lines += ('FAILED: {0}' -f $t.ExpandedPath); $lines += ('  ' + (($t.ErrorRecord | Select-Object -First 1) -replace "`r?`n", ' | ')) }
[IO.File]::WriteAllText($Out, ($lines -join "`r`n"), (New-Object Text.UTF8Encoding($false)))
Write-Host ($lines -join "`r`n")
if ($env:GITHUB_ACTIONS -eq 'true') {
    # Each failed test as an annotation of the run, and the summary on its page.
    foreach ($t in $r.Failed) {
        $text = ($t.ExpandedPath + "`n" + (($t.ErrorRecord | Select-Object -First 1) | Out-String)) -replace '%', '%25' -replace "`r", '' -replace "`n", '%0A'
        Write-Host ('::error title=Pester::' + $text)
    }
    [IO.File]::AppendAllText($env:GITHUB_STEP_SUMMARY, ("```````n" + (@($lines | Where-Object { $_ -notlike 'SKIPPED: *' }) -join "`n") + "`n```````n"), (New-Object Text.UTF8Encoding($false)))
}
if ($r.FailedCount -gt 0 -or $r.PassedCount -eq 0 -or @($r.Containers | Where-Object { [string]$_.Result -eq 'Failed' }).Count -gt 0) { exit 1 }
exit 0
