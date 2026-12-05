#region ---------------------------------------------------------------- Scan orchestration
# A scan runs the settings checks first, then the inventory collectors, then the checks that read
# the inventory. The same functions serve the GUI worker and the -NoGui mode.

function Invoke-PlScan {
    <#
    .SYNOPSIS
        Runs a scan: settings checks, then the inventory, then the checks fed by the inventory.
    .DESCRIPTION
        Settings checks, then the inventory, then the checks that are fed by the inventory.
    .PARAMETER SkipInventory
        Skip the running and persistence inventory.
    .PARAMETER CheckIds
        Ids of the checks to run; all when empty.
    #>
    param([switch]$SkipInventory, [string[]]$CheckIds)
    $started = Get-Date
    Clear-PlCache
    $script:Pl.Os = $null
    $os = Get-PlOsInfo
    $checks = @((Get-PlCatalog).checks)
    if ($CheckIds) { $checks = @($checks | Where-Object { $CheckIds -contains [string]$_.id }) }
    $pre = @($checks | Where-Object { [string](Get-PlField $_ 'stage' '') -ne 'Post' })
    $post = @($checks | Where-Object { [string](Get-PlField $_ 'stage' '') -eq 'Post' })
    $results = New-Object System.Collections.Generic.List[object]
    $total = $checks.Count
    if ($script:Pl.IsAdmin -and @($checks | Where-Object { @(Get-PlList (Get-PlField $_ 'targets')) | Where-Object { [string](Get-PlField $_ 'kind') -eq 'Feature' } }).Count -gt 0) {
        # One DISM enumeration instead of one Get-WindowsOptionalFeature call per feature target.
        Send-PlMessage -Type 'Progress' -Data @{ Phase = 'Checks'; Done = 0; Total = $total; Text = 'Reading optional features...' }
        try { Initialize-PlFeatureCache } catch { Write-PlLog ('Optional feature list unavailable, falling back to per-feature queries: ' + $_.Exception.Message) 'Warn' }
    }
    $done = 0
    Write-PlLog ('Scan started: {0} checks on {1} ({2} build {3}.{4}, {5}), elevated: {6}' -f $total, $os.ComputerName, $os.EditionId, $os.Build, $os.Ubr, $os.PSEdition, $script:Pl.IsAdmin)
    foreach ($c in $pre) {
        $done++
        Send-PlMessage -Type 'Progress' -Data @{ Phase = 'Checks'; Done = $done; Total = $total; Text = ('Checking {0}: {1}' -f $c.id, $c.title) }
        $r = Invoke-PlCheck -Check $c -Inventory $null
        $results.Add($r)
        Send-PlMessage -Type 'CheckResult' -Data $r
    }
    $inv = $null
    if (-not $SkipInventory -and $post.Count -gt 0) {
        $inv = @(Get-PlInventory)
        Send-PlMessage -Type 'Inventory' -Data $inv
    }
    foreach ($c in $post) {
        $done++
        Send-PlMessage -Type 'Progress' -Data @{ Phase = 'Checks'; Done = $done; Total = $total; Text = ('Checking {0}: {1}' -f $c.id, $c.title) }
        $r = Invoke-PlCheck -Check $c -Inventory $inv
        $results.Add($r)
        Send-PlMessage -Type 'CheckResult' -Data $r
    }
    $arr = $results.ToArray()
    $scan = [pscustomobject]@{
        Started   = $started
        Finished  = (Get-Date)
        Os        = $os
        IsAdmin   = $script:Pl.IsAdmin
        Results   = $arr
        Inventory = $inv
        Score     = (Get-PlPostureScore -Results $arr)
    }
    $counts = Get-PlScanCounts -Results $arr
    Write-PlLog ('Scan finished in {0:N0}s: {1} fail, {2} warn, {3} pass, score {4}' -f ($scan.Finished - $started).TotalSeconds, $counts['Fail'], $counts['Warn'], $counts['Pass'], $scan.Score)
    return $scan
}

function Invoke-PlHeadless {
    <#
    .SYNOPSIS
        Runs a scan without the GUI and writes the reports (the -NoGui mode).
    .PARAMETER OutputPath
        Folder for the reports.
    .PARAMETER SkipInventory
        Skip the running and persistence inventory.
    .PARAMETER CheckIds
        Scan only these checks (all when empty).
    #>
    param([string]$OutputPath, [switch]$SkipInventory, [string[]]$CheckIds)
    if (-not $script:Pl.IsAdmin) { Write-Warning 'Not elevated: admin-only checks will show NeedsAdmin and the inventory will be partial.' }
    $ids = @($CheckIds | Where-Object { $_ } | ForEach-Object { [string](Get-PlCheckById $_).id })
    if ($ids.Count -gt 0) { $scan = Invoke-PlScan -SkipInventory:$SkipInventory -CheckIds $ids }
    else { $scan = Invoke-PlScan -SkipInventory:$SkipInventory }
    $dir = $OutputPath
    if (-not $dir) { $dir = $script:Pl.ReportDir }
    if (-not $dir) { $dir = (Get-Location).Path }
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $base = Join-Path $dir ('Palisade-{0}-{1}' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    Export-PlScanReport -Scan $scan -Path ($base + '.html') -Format Html
    Export-PlScanReport -Scan $scan -Path ($base + '.csv') -Format Csv
    Export-PlScanReport -Scan $scan -Path ($base + '.json') -Format Json
    $c = Get-PlScanCounts -Results $scan.Results
    Write-Host ('Palisade {0}: score {1}; {2} fail, {3} warn, {4} pass, {5} need admin.' -f $script:PlVersion, $scan.Score, $c['Fail'], $c['Warn'], $c['Pass'], $c['NeedsAdmin'])
    $bl = Get-PlBaselineCompliance -Results $scan.Results
    if ($null -ne $bl -and $null -ne $bl.Percent) { Write-Host ('{0}: {1}% ({2} of {3} evaluated settings compliant).' -f $bl.Name, $bl.Percent, $bl.Pass, $bl.Total) }
    Write-Host ('Reports: {0}.html / .csv / .json' -f $base)
    $top = @($scan.Results | Where-Object { $_.Status -eq 'Fail' -and [string]$_.Category -ne 'MSB' } | Sort-Object -Property @{ Expression = 'SevRank'; Descending = $true } | Select-Object -First 15)
    foreach ($r in $top) { Write-Host ('  [{0}] {1} {2}: {3}' -f $r.Severity, $r.Id, $r.Title, $r.Current) }
    return $scan
}
#endregion
