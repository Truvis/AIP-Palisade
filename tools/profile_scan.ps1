<#
.SYNOPSIS
    Shows where a full scan spends its time: by step, by check, by function and by line. Changes nothing.
.DESCRIPTION
    Loads dist\Palisade.Source.ps1 with -EngineOnly, runs a full scan and writes its reports to a folder, while a
    second thread reads the call stack of the first every few milliseconds, as Get-PSCallStack does. A function's
    own time is the share of the samples in which it was at the top of the stack; its whole time counts what it
    calls too. A cmdlet or a .NET method has no frame of its own, so its time is that of the line that calls it.
    The scan runs at its usual speed, unlike with a stopwatch in every function.

    Run it twice, or give -Warm, and read the second result: the first scan of a PC reads everything from the disk.

        powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\profile_scan.ps1 -Warm
.PARAMETER Script
    The build to profile; dist\Palisade.Source.ps1 of this copy by default.
.PARAMETER Warm
    Run one scan first and do not count it.
.PARAMETER Every
    Milliseconds between two samples.
.PARAMETER Top
    How many rows each table has.
.PARAMETER Check
    Only these checks, without the inventory unless one of them reads it.
#>
param([string]$Script = '', [switch]$Warm, [ValidateRange(1, 1000)][int]$Every = 5, [ValidateRange(1, 1000)][int]$Top = 40, [string[]]$Check = @())
$ErrorActionPreference = 'Stop'
if (-not $Script) { $Script = Join-Path (Split-Path -Parent $PSScriptRoot) 'dist/Palisade.Source.ps1' }
$prof = @{ Script = (Resolve-Path -LiteralPath $Script).ProviderPath; Warm = [bool]$Warm; Every = $Every; Top = $Top; Check = @($Check) }
$prof.Out = Join-Path ([IO.Path]::GetTempPath()) ('palisade-profile-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $prof.Out | Out-Null

$prof.Clock = [Diagnostics.Stopwatch]::StartNew()
. $prof.Script -EngineOnly
Initialize-PlState
$prof.Load = $prof.Clock.Elapsed.TotalSeconds
if ($script:Pl.IsWindows) { $script:Pl.TargetUserSid = Get-PlConsoleUserSid }

$sampler = {
    param($Debugger, $Shared, [int]$Every)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $last = 0.0
    while (-not $Shared.Stop) {
        [Threading.Thread]::Sleep($Every)
        # The stack changes while it is read: a sample that fails is dropped, and the next one takes its time.
        try { $frames = @($Debugger.GetCallStack()) } catch { continue }
        $now = $clock.Elapsed.TotalMilliseconds
        $ms = $now - $last
        $last = $now
        $seen = @{}
        $top = $true
        $Shared.Samples++
        foreach ($f in $frames) {
            if ($null -eq $f) { continue }
            try { $name = [string]$f.FunctionName; $line = [int]$f.ScriptLineNumber } catch { continue }
            if ($top) {
                $Shared.Self[$name] = [double]$Shared.Self[$name] + $ms
                $Shared.Line[$line] = [double]$Shared.Line[$line] + $ms
                $top = $false
            }
            if (-not $seen.ContainsKey($name)) { $seen[$name] = 1; $Shared.Whole[$name] = [double]$Shared.Whole[$name] + $ms }
            if (-not $seen.ContainsKey($line)) { $seen[$line] = 1; $Shared.WholeLine[$line] = [double]$Shared.WholeLine[$line] + $ms }
        }
    }
}

# The steps of a scan report themselves (Send-PlMessage): the time to the next message belongs to the last one.
$prof.Steps = New-Object System.Collections.Generic.List[object]
function Send-PlMessage {
    param([string]$Type, $Data)
    if ($Type -eq 'Progress') { $prof.Steps.Add([pscustomobject]@{ At = $prof.Clock.Elapsed.TotalMilliseconds; Text = [string]$Data.Text }) }
}

if ($prof.Warm) {
    $prof.Clock.Restart()
    if ($prof.Check.Count) { $null = Invoke-PlScan -CheckIds $prof.Check } else { $null = Invoke-PlScan }
    Write-Host ('First scan, not counted: {0:N1} s' -f $prof.Clock.Elapsed.TotalSeconds)
    $prof.Steps.Clear()
    # A scan in a new process knows no signature yet.
    $script:Pl.SigCache.Clear()
}

$shared = [hashtable]::Synchronized(@{ Stop = $false; Samples = 0; Self = @{}; Whole = @{}; Line = @{}; WholeLine = @{} })
$ps = [PowerShell]::Create()
[void]$ps.AddScript($sampler.ToString()).AddArgument([Management.Automation.Runspaces.Runspace]::DefaultRunspace.Debugger).AddArgument($shared).AddArgument($prof.Every)
$prof.Clock.Restart()
$handle = $ps.BeginInvoke()
if ($prof.Check.Count) { $scan = Invoke-PlScan -CheckIds $prof.Check } else { $scan = Invoke-PlScan }
$prof.Scan = $prof.Clock.Elapsed.TotalSeconds
$prof.Steps.Add([pscustomobject]@{ At = $prof.Clock.Elapsed.TotalMilliseconds; Text = 'Reports' })
$null = Export-PlReport -Scan $scan -BasePath (Join-Path $prof.Out 'r') -Formats @('Html', 'Markdown', 'Text', 'Csv', 'Json') -Scope (Resolve-PlReportScope -Names @())
$prof.Total = $prof.Clock.Elapsed.TotalSeconds
$prof.Steps.Add([pscustomobject]@{ At = $prof.Clock.Elapsed.TotalMilliseconds; Text = '' })
$shared.Stop = $true
$null = $ps.EndInvoke($handle)
$ps.Dispose()
Remove-Item -LiteralPath $prof.Out -Recurse -Force

$text = [IO.File]::ReadAllLines($prof.Script)
Write-Host ('PowerShell {0}: load {1:N1} s, scan {2:N1} s, reports {3:N1} s, {4} samples' -f $PSVersionTable.PSVersion, $prof.Load, $prof.Scan, ($prof.Total - $prof.Scan), $shared.Samples)
$steps = for ($i = 0; $i -lt $prof.Steps.Count - 1; $i++) { [pscustomobject]@{ Ms = $prof.Steps[$i + 1].At - $prof.Steps[$i].At; Text = $prof.Steps[$i].Text } }
function Show-Table {
    param([string]$Title, [object[]]$Rows)
    Write-Host ''
    Write-Host ('== ' + $Title)
    foreach ($r in $Rows) { Write-Host ('{0,9:N0} ms  {1}' -f $r.Ms, $r.Text) }
}
$checks = @($steps | Where-Object { $_.Text -like 'Checking *' })
Show-Table 'Parts' (@([pscustomobject]@{ Ms = ($checks | Measure-Object -Property Ms -Sum).Sum; Text = ('{0} checks' -f $checks.Count) }) + @($steps | Where-Object { $_.Text -notlike 'Checking *' }))
Show-Table 'Checks, the slowest' @($checks | Sort-Object -Property Ms -Descending | Select-Object -First $prof.Top)
Show-Table 'Functions by their own time' @($shared.Self.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First $prof.Top | ForEach-Object { [pscustomobject]@{ Ms = $_.Value; Text = $_.Key } })
Show-Table 'Functions with what they call' @($shared.Whole.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First ($prof.Top * 2) | ForEach-Object { [pscustomobject]@{ Ms = $_.Value; Text = $_.Key } })
$show = { param($n) if ($n -ge 1 -and $n -le $text.Count) { $t = $text[$n - 1].Trim(); if ($t.Length -gt 150) { $t = $t.Substring(0, 150) }; '{0}: {1}' -f $n, $t } else { [string]$n } }
Show-Table 'Lines by their own time, with the cmdlets and methods they call' @($shared.Line.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First ($prof.Top * 2) | ForEach-Object { [pscustomobject]@{ Ms = $_.Value; Text = (& $show $_.Key) } })
