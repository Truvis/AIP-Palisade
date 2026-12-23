# Temporary, with .github/workflows/profile.yml: the parts of a scan of two builds, in turn on the same machine.
param([string]$One = '', [string]$Out = '', [string]$Old = '', [string]$Mid = '', [string]$New = '', [string]$Var = '', [int]$Cores = 0, [int]$Rounds = 3, [string]$Shell = '')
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
    $a = @($scan.Results | ForEach-Object { 'check {0} {1}' -f $_.Id, $_.Status }) + @($scan.Inventory | ForEach-Object { 'item {0}|{1}|{2}|{3}|{4}|{5}' -f $_.Kind, $_.Name, $_.Path, $_.Severity, (@($_.Findings) -join ','), (@($_.Reasons) -join '; ') } | Sort-Object -Unique)
    [IO.File]::WriteAllLines(($Out + '.txt'), [string[]]$a)
    return
}
if ($Cores) { [Diagnostics.Process]::GetCurrentProcess().ProcessorAffinity = [IntPtr][int]([Math]::Pow(2, $Cores) - 1) }
Write-Host ('processors {0}, affinity {1}' -f [Environment]::ProcessorCount, [Diagnostics.Process]::GetCurrentProcess().ProcessorAffinity)
$all = @{ old = @(); mid = @(); new = @(); var = @() }
$ans = @{}
$tmp = Join-Path ([IO.Path]::GetTempPath()) 'bench.json'
for ($r = 0; $r -le $Rounds; $r++) {
    $order = @('old', 'mid', 'new', 'var'); if ($r % 2) { $order = @('var', 'new', 'mid', 'old') }
    foreach ($w in $order) {
        $file = @{ old = $Old; mid = $Mid; new = $New; var = $Var }[$w]
        $sw = [Diagnostics.Stopwatch]::StartNew()
        & $Shell -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath -One $file -Out $tmp | Out-Null
        $j = [IO.File]::ReadAllText($tmp) | ConvertFrom-Json
        $j | Add-Member -NotePropertyName 'whole process' -NotePropertyValue $sw.Elapsed.TotalMilliseconds
        Write-Host ('round {0} {1}: scan {2:N1} s, process {3:N1} s' -f $r, $w, ($j.scan / 1000), $sw.Elapsed.TotalSeconds)
        $ans[$w] = [IO.File]::ReadAllLines($tmp + '.txt')
        if ($r -gt 0) { $all[$w] += $j }
    }
}
Write-Host ('== answers of the last round: old {0}, new {1}; what only one of them has' -f $ans.old.Count, $ans.new.Count)
Compare-Object $ans.old $ans.new | ForEach-Object { Write-Host ($_.SideIndicator + ' ' + $_.InputObject) }
$med = { param($w, $n) $v = @($all[$w] | ForEach-Object { [double]$_.$n } | Sort-Object); if ($v.Count -eq 0) { 0 } elseif ($v.Count % 2) { $v[($v.Count - 1) / 2] } else { ($v[$v.Count / 2] + $v[$v.Count / 2 - 1]) / 2 } }
$names = @($all.old + $all.mid + $all.new + $all.var | ForEach-Object { $_.PSObject.Properties.Name } | Select-Object -Unique)
Write-Host '== median of old, mid, new, var (ms)'
foreach ($n in $names) { $o = & $med 'old' $n; $m = & $med 'mid' $n; $e = & $med 'new' $n; $v = & $med 'var' $n; Write-Host ('{0,9:N0} {1,9:N0} {2,9:N0} {3,9:N0}  {4}' -f $o, $m, $e, $v, $n) }
