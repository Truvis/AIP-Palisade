<#
.SYNOPSIS
    Runs Palisade's Pester suites on a test VM with the Pester module the kit carries, and writes a summary.
    Run by tools/vm_test.ps1 -Pester in each PowerShell of the kit.
.PARAMETER Repo
    The copy of the repository in the kit.
.PARAMETER Modules
    The folder of the kit that holds Pester.
.PARAMETER Out
    The summary file to write.
#>
param([string]$Repo, [string]$Modules, [string]$Out)
$env:PSModulePath = $Modules + ';' + $env:PSModulePath
Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999 -ErrorAction Stop
Set-Location -LiteralPath $Repo
$cfg = New-PesterConfiguration
$cfg.Run.Path = (Join-Path $Repo 'tests')
$cfg.Run.PassThru = $true
$cfg.Output.Verbosity = 'Normal'
$r = Invoke-Pester -Configuration $cfg
$lines = @()
$lines += ('PS {0} {1}: total {2}, passed {3}, failed {4}, skipped {5}, not run {6}, {7:N0} s' -f $PSVersionTable.PSVersion, $PSVersionTable.PSEdition, $r.TotalCount, $r.PassedCount, $r.FailedCount, $r.SkippedCount, $r.NotRunCount, $r.Duration.TotalSeconds)
foreach ($c in $r.Containers) { $lines += ('  {0}: {1} tests, {2} failed, result {3}' -f (Split-Path $c.Item -Leaf), $c.TotalCount, $c.FailedCount, $c.Result) }
foreach ($t in $r.Skipped) { $lines += ('SKIPPED: {0}' -f $t.ExpandedPath) }
foreach ($t in $r.Failed) { $lines += ('FAILED: {0}' -f $t.ExpandedPath); $lines += ('  ' + (($t.ErrorRecord | Select-Object -First 1) -replace "`r?`n", ' | ')) }
[IO.File]::WriteAllText($Out, ($lines -join "`r`n"), (New-Object Text.UTF8Encoding($false)))
