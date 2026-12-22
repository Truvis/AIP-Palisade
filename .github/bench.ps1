# Temporary, with .github/workflows/profile.yml: the parts of a scan of two builds, in turn on the same machine.
param([string]$One = '', [string]$Out = '', [string]$Old = '', [string]$New = '', [int]$Rounds = 4, [string]$Shell = '')
$ErrorActionPreference = 'Stop'
if ($One) {
    $b = @{ Clock = [Diagnostics.Stopwatch]::StartNew(); Steps = New-Object System.Collections.Generic.List[object]; T = [ordered]@{} }
    . $One -EngineOnly
    $b.T['load: script'] = $b.Clock.Elapsed.TotalMilliseconds; $b.Clock.Restart()
    Initialize-PlState
    $b.T['load: state'] = $b.Clock.Elapsed.TotalMilliseconds; $b.Clock.Restart()
    $script:Pl.TargetUserSid = Get-PlConsoleUserSid
    $b.T['load: user'] = $b.Clock.Elapsed.TotalMilliseconds; $b.Clock.Restart()
    $null = Get-PlCatalog
    $b.T['load: catalog'] = $b.Clock.Elapsed.TotalMilliseconds; $b.Clock.Restart()
    $null = Get-PlRules
    $b.T['load: rules'] = $b.Clock.Elapsed.TotalMilliseconds
    function Send-PlMessage { param([string]$Type, $Data) if ($Type -eq 'Progress') { $b.Steps.Add(@($b.Clock.Elapsed.TotalMilliseconds, [string]$Data.Text)) } }
    $b.Clock.Restart()
    $scan = Invoke-PlScan
    $b.T['scan'] = $b.Clock.Elapsed.TotalMilliseconds
    $b.Steps.Add(@($b.Clock.Elapsed.TotalMilliseconds, ''))
    $b.Clock.Restart()
    $d = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N')); $null = New-Item -ItemType Directory -Path $d
    $null = Export-PlReport -Scan $scan -BasePath (Join-Path $d 'r') -Formats @('Html', 'Markdown', 'Text', 'Csv', 'Json') -Scope (Resolve-PlReportScope -Names @())
    $b.T['reports'] = $b.Clock.Elapsed.TotalMilliseconds
    Remove-Item -LiteralPath $d -Recurse -Force
    for ($i = 0; $i -lt $b.Steps.Count - 1; $i++) {
        $t = $b.Steps[$i][1]; $ms = $b.Steps[$i + 1][0] - $b.Steps[$i][0]
        if ($t -like 'Checking *') { $k = 'checks'; if ($ms -gt 250) { $c = 'check ' + $t.Substring(9).Split(':')[0]; $b.T[$c] = [double]$b.T[$c] + $ms } }
        else { $k = 'part ' + (($t -replace '^Inventory: ', '') -replace ':.*$', '') -replace 'Scheduled tasks', 'Tasks' }
        $b.T[$k] = [double]$b.T[$k] + $ms
    }
    [IO.File]::WriteAllText($Out, ($b.T | ConvertTo-Json))
    return
}
if ($PSVersionTable.PSEdition -eq 'Core') {
    foreach ($m in 'ConfigDefender', 'Defender', 'NetSecurity', 'ScheduledTasks', 'SmbShare', 'NetTCPIP', 'AppLocker', 'NoSuchModule') {
        $sw = [Diagnostics.Stopwatch]::StartNew(); $l = @(Get-Module -ListAvailable -Name $m -SkipEditionCheck); $a = $sw.Elapsed.TotalMilliseconds; $sw.Restart()
        $dirs = @(foreach ($p in ($env:PSModulePath -split ';')) { if ($p -and [IO.Directory]::Exists([IO.Path]::Combine($p, $m))) { [IO.Path]::Combine($p, $m) } }); $b = $sw.Elapsed.TotalMilliseconds; $sw.Restart()
        $e = ''; $i = $null; try { $i = Import-Module -Name $m -ErrorAction Stop -WarningAction SilentlyContinue -SkipEditionCheck -PassThru } catch { $e = $_.FullyQualifiedErrorId }
        Write-Host ('{0,-15} list {1,6:N0} ms ({2}: {3}), folders {4,4:N1} ms ({5}), import {6,6:N0} ms {7} {8}' -f $m, $a, $l.Count, ($l | Select-Object -First 1).ModuleBase, $b, ($dirs -join ' '), $sw.Elapsed.TotalMilliseconds, $i.ModuleBase, $e)
    }
    Write-Host $env:PSModulePath
}
$all = @{ old = @(); new = @() }
$tmp = Join-Path ([IO.Path]::GetTempPath()) 'bench.json'
for ($r = 0; $r -le $Rounds; $r++) {
    $order = @('old', 'new'); if ($r % 2) { $order = @('new', 'old') }
    foreach ($w in $order) {
        $file = $Old; if ($w -eq 'new') { $file = $New }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        & $Shell -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath -One $file -Out $tmp | Out-Null
        $j = [IO.File]::ReadAllText($tmp) | ConvertFrom-Json
        $j | Add-Member -NotePropertyName 'whole process' -NotePropertyValue $sw.Elapsed.TotalMilliseconds
        Write-Host ('round {0} {1}: scan {2:N1} s, process {3:N1} s' -f $r, $w, ($j.scan / 1000), $sw.Elapsed.TotalSeconds)
        if ($r -gt 0) { $all[$w] += $j }
    }
}
$med = { param($w, $n) $v = @($all[$w] | ForEach-Object { [double]$_.$n } | Sort-Object); if ($v.Count -eq 0) { 0 } elseif ($v.Count % 2) { $v[($v.Count - 1) / 2] } else { ($v[$v.Count / 2] + $v[$v.Count / 2 - 1]) / 2 } }
$names = @($all.old + $all.new | ForEach-Object { $_.PSObject.Properties.Name } | Select-Object -Unique)
Write-Host '== median of old, new, difference (ms)'
foreach ($n in $names) { $o = & $med 'old' $n; $e = & $med 'new' $n; Write-Host ('{0,9:N0} {1,9:N0} {2,9:N0}  {3}' -f $o, $e, ($e - $o), $n) }
