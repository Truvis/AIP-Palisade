#region ---------------------------------------------------------------- Scan orchestration
# A scan runs the settings checks first, then the inventory collectors, then the checks that read
# the inventory. The same functions serve the GUI worker and the -NoGui mode.

function Start-PlScanAhead {
    <#
    .SYNOPSIS
        Starts what a scan always waits for while its first checks run: the lists of dism.exe, the Store packages,
        the installed updates, and the signatures of what processes, services and drivers run (1.32.0).
    .DESCRIPTION
        Only what the checks and parts of this scan read, and only reads. The step that needs an answer takes it, or
        waits for what is left of it; what failed is read there as before. Stop-PlScanAhead ends what is left over.
    .PARAMETER Checks
        The checks this scan runs.
    .PARAMETER Areas
        The parts of the inventory this scan reads; none when empty.
    #>
    param([object[]]$Checks, [string[]]$Areas)
    $script:Pl.Cache['Ahead'] = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
    if ($Areas -contains 'StoreApps') { Read-PlAppxPackages -Ahead }
    foreach ($c in $Checks) {
        if ([string]$c.eval -eq 'Test-PlPatchRecency') { Start-PlHotFixAhead }
        elseif ([string]$c.eval -eq 'Test-PlAppControl') {
            $ci = Get-PlSystemTool 'CiTool.exe'
            if ($ci -and (Test-Path -LiteralPath $ci)) { Start-PlAhead -FilePath $ci -Arguments @('--list-policies', '--json') }
        }
        if (-not $script:Pl.IsAdmin) { continue }
        foreach ($t in @(Get-PlList $c.targets)) {
            if ([string]$t.kind -eq 'Appx') { Invoke-PlWinPS -Command (Get-PlAppxStateCommand -Name ([string]$t.name)) -Ahead }
        }
    }
    Start-PlSignatureAhead -Areas $Areas
}

function Stop-PlScanAhead {
    <#
    .SYNOPSIS
        Ends what Start-PlScanAhead started and no step of the scan asked for (a scan stopped in the window).
    #>
    $ahead = $script:Pl.Cache['Ahead']
    $script:Pl.Cache.Remove('Ahead')
    if ($null -ne $ahead) {
        foreach ($r in @($ahead.Values)) {
            try { if (-not $r.Process.HasExited) { $r.Process.Kill() } } catch { }
            try { $r.Process.Dispose() } catch { }
        }
    }
    $hf = $script:Pl.Cache['AheadHotFix']
    $script:Pl.Cache.Remove('AheadHotFix')
    if ($null -ne $hf) { try { if ($hf.Handle.IsCompleted) { $hf.PS.Dispose() } else { [void]$hf.PS.BeginStop($null, $null) } } catch { } }
    Stop-PlSignatureAhead
}

function Invoke-PlScan {
    <#
    .SYNOPSIS
        Runs a scan: settings checks, then the inventory, then the checks fed by the inventory.
    .DESCRIPTION
        Settings checks, then the inventory, then the checks that are fed by the inventory. The checks that need the
        list of Windows features wait until the inventory is read (1.32.0): dism.exe takes 4 to 6 seconds for the list
        on Windows 11, 50 when it is the first call since the start of Windows, and 53 to 62 on Windows Server 2025, and
        at its place in the catalog the first of them stopped the scan for most of that. The check of the installed
        updates, which Windows takes a second to list, waits with them. The results are in the order of the catalog
        either way.
        InventoryErrors of the scan holds what of the inventory could not be read (1.33.0): the name of the
        collector ($script:PlInvFeeds) and why, as one line of text. It is empty when all of it was read, and when
        there was no inventory.
    .PARAMETER SkipInventory
        Skip the running and persistence inventory.
    .PARAMETER CheckIds
        Ids of the checks to run; all when empty.
    .PARAMETER Collectors
        When given, the inventory collectors to run (Get-PlInventory -Only), whether or not a check reads the
        inventory; none when empty. Without it the whole inventory runs when a check reads it.
    .PARAMETER NoChecks
        Runs no check: for a report of inventory areas only.
    #>
    param([switch]$SkipInventory, [string[]]$CheckIds, [string[]]$Collectors, [switch]$NoChecks)
    $started = Get-Date
    Clear-PlCache
    # A file whose signature was not verified in time (Invoke-PlSignaturePrefetch) is tried again.
    $sc = $script:Pl.SigCache
    foreach ($k in @($sc.Keys)) { if ([string]$sc[$k].Status -eq 'TimedOut') { $sc.Remove($k) } }
    $script:Pl.Os = $null
    $os = Get-PlOsInfo
    $checks = @((Get-PlCatalog).checks)
    if ($NoChecks) { $checks = @() }
    elseif ($CheckIds) { $checks = @($checks | Where-Object { $CheckIds -contains [string]$_.id }) }
    # The checks in the order of their results: those of the inventory last.
    $order = @($checks | Where-Object { [string](Get-PlField $_ 'stage' '') -ne 'Post' })
    $firstPost = $order.Length
    $order += @($checks | Where-Object { [string](Get-PlField $_ 'stage' '') -eq 'Post' })
    $total = $order.Length
    $arr = New-Object object[] $total
    # Where in that order the checks sit that wait for a list of DISM, or for the installed updates.
    $late = (New-PlMap)
    for ($i = 0; $i -lt $total; $i++) { if ([string]$order[$i].eval -eq 'Test-PlPatchRecency') { $late[$i] = $true } }
    if (-not (Test-PlStopRequested) -and $script:Pl.IsAdmin) {
        # One DISM list of each kind instead of one query per feature target, read by processes of their own while the
        # first checks run (Start-PlDismPrefetch): the first check that reads a feature waits for what is left.
        $lists = (New-PlMap)
        for ($i = 0; $i -lt $total; $i++) {
            foreach ($t in @(Get-PlList $order[$i].targets)) {
                if ([string]$t.kind -ne 'Feature') { continue }
                if (Test-PlCapabilityName ([string]$t.name)) { $lists['Capabilities'] = $true } else { $lists['Features'] = $true }
                $late[$i] = $true
            }
        }
        if ($lists.Count -gt 0) { Start-PlDismPrefetch -Kinds @($lists.Keys) }
        if ($lists.ContainsKey('Features')) {
            # The checks of Recall look in the same list whether this PC has it (Test-PlRecallInstalled).
            for ($i = 0; $i -lt $total; $i++) { if ([string](Get-PlField $order[$i].applies 'requiresFn' '') -eq 'Test-PlRecallInstalled') { $late[$i] = $true } }
        }
    }
    $done = 0
    Write-PlLog ('Scan started: {0} checks on {1} ({2} build {3}.{4}, {5}), elevated: {6}' -f $total, $os.ComputerName, $os.EditionId, $os.Build, $os.Ubr, $os.PSEdition, $script:Pl.IsAdmin)
    # 1.29.0: whose per-user settings the checks judge besides those Palisade reads as HKCU.
    $others = @(Get-PlOtherUserSids)
    if ($others.Count -gt 0) { Write-PlLog ('Per-user settings are also judged for the people signed in in other sessions: ' + (@($others | ForEach-Object { Get-PlSidAccountName -Sid $_ }) -join ', ')) }
    # Stop in the window ends the scan between two checks or two parts of the inventory. A scan stopped part-way
    # returns nothing: a part of a scan is not a scan, and the window keeps the last whole one.
    $stopped = $false
    $inv = $null
    $script:Pl.InvPartErrors = (New-PlMap)
    $some = $PSBoundParameters.ContainsKey('Collectors')
    $runInv = ($firstPost -lt $total)
    if ($some) { $runInv = (@($Collectors | Where-Object { $_ }).Count -gt 0) }
    $steps = @(
        @(for ($i = 0; $i -lt $firstPost; $i++) { if (-not $late.ContainsKey($i)) { $i } })
        'Inventory'
        @(for ($i = 0; $i -lt $firstPost; $i++) { if ($late.ContainsKey($i)) { $i } })
        @(for ($i = $firstPost; $i -lt $total; $i++) { $i })
    )
    $areas = @()
    if ($runInv -and -not $SkipInventory) { $areas = @($script:PlInvFeeds.Keys); if ($some) { $areas = @($Collectors | Where-Object { $_ }) } }
    try {
        if (-not (Test-PlStopRequested)) {
            try { Start-PlScanAhead -Checks $order -Areas $areas }
            catch { Write-PlLog ('Not all of the scan could be started ahead: ' + $_.Exception.Message) }
        }
        foreach ($i in $steps) {
            if ($i -is [string]) {
                if ($SkipInventory -or -not $runInv) { continue }
                if (Test-PlStopRequested) { $stopped = $true; break }
                if ($some) { $inv = @(Get-PlInventory -Only @($Collectors | Where-Object { $_ })) }
                else { $inv = @(Get-PlInventory) }
                if (Test-PlStopRequested) { $stopped = $true; break }
                Send-PlMessage -Type 'Inventory' -Data $inv
                continue
            }
            if (Test-PlStopRequested) { $stopped = $true; break }
            $c = $order[$i]
            $done++
            Send-PlMessage -Type 'Progress' -Data @{ Phase = 'Checks'; Done = $done; Total = $total; Text = ('Checking {0}: {1}' -f $c.id, $c.title) }
            $feed = $null
            if ($i -ge $firstPost) { $feed = $inv }
            $r = Invoke-PlCheck -Check $c -Inventory $feed
            $arr[$i] = $r
            Send-PlMessage -Type 'CheckResult' -Data $r
        }
    }
    finally { Stop-PlScanAhead }
    if ($stopped) {
        Write-PlLog ('Scan stopped in the window after {0} of {1} checks; nothing was changed' -f $done, $total) 'Warn'
        return $null
    }
    $scan = [pscustomobject]@{
        Started   = $started
        Finished  = (Get-Date)
        Os        = $os
        IsAdmin   = $script:Pl.IsAdmin
        Results   = $arr
        Inventory = $inv
        InventoryErrors = $script:Pl.InvPartErrors
        Score     = (Get-PlPostureScore -Results $arr)
    }
    $counts = Get-PlScanCounts -Results $arr
    $secs = ($scan.Finished - $started).TotalSeconds
    if (@($scan.Results).Count -eq 0) { Write-PlLog ('Scan finished in {0:N0}s: no checks, {1} inventory items' -f $secs, @(@($scan.Inventory) | Where-Object { $null -ne $_ }).Count) }
    else { Write-PlLog ('Scan finished in {0:N0}s: {1} fail, {2} warn, {3} pass, score {4}' -f $secs, $counts['Fail'], $counts['Warn'], $counts['Pass'], $scan.Score) }
    return $scan
}

function Get-PlFailOnSummary {
    <#
    .SYNOPSIS
        Counts the failed checks of a severity or above, for -FailOn, and words the line a management tool shows
        (1.28.0).
    .DESCRIPTION
        Pure. An Intune remediation runs its fix when the detection script ends with exit code 1, and keeps up
        to 2,048 characters of what the script wrote. Palisade's own 1 means a usage error, so -FailOn ends with
        4, which the detection script in deploy/DEPLOY.md turns into its 1, after writing this line, the last
        Palisade writes. A check that was not
        evaluated (NeedsAdmin, Error) is counted apart: it did not fail, and it did not pass either.
        Returns @{ Count; Ids; Unknown; Line }.
    .PARAMETER Results
        The check results of the scan.
    .PARAMETER FailOn
        Critical, High, Medium, Low or Any.
    #>
    param([object[]]$Results, [string]$FailOn)
    $rank = @{ Info = 0; Low = 1; Medium = 2; High = 3; Critical = 4 }
    $min = 0
    if ($rank.ContainsKey($FailOn)) { $min = [int]$rank[$FailOn] }
    $hit = @($Results | Where-Object { $null -ne $_ -and [string]$_.Status -eq 'Fail' -and $rank.ContainsKey([string]$_.Severity) -and [int]$rank[[string]$_.Severity] -ge $min } |
            Sort-Object -Property @{ Expression = { [int]$rank[[string]$_.Severity] }; Descending = $true }, @{ Expression = { [string]$_.Id } })
    $unknown = @($Results | Where-Object { $null -ne $_ -and [string]$_.Status -in @('NeedsAdmin', 'Error') }).Count
    $what = 'of {0} severity or above' -f $FailOn
    if ($FailOn -eq 'Any') { $what = 'of any severity' }
    $n = @($Results).Count
    $scanned = ('{0} {1} scanned' -f $n, $(if ($n -eq 1) { 'check' } else { 'checks' }))
    if ($hit.Count -eq 0) { $line = ('Palisade {0}: no check {1} fails ({2}' -f $script:PlVersion, $what, $scanned) }
    else {
        $ids = @($hit | Select-Object -First 25 | ForEach-Object { '{0} ({1})' -f [string]$_.Id, [string]$_.Severity })
        $more = ''
        if ($hit.Count -gt 25) { $more = (', and {0} more' -f ($hit.Count - 25)) }
        $line = ('Palisade {0}: {1} {2} {3} fail{4}: {5}{6} ({7}' -f $script:PlVersion, $hit.Count, $(if ($hit.Count -eq 1) { 'check' } else { 'checks' }), $what, $(if ($hit.Count -eq 1) { 's' } else { '' }), ($ids -join ', '), $more, $scanned)
    }
    if ($unknown -gt 0) { $line += ('; {0} not evaluated' -f $unknown) }
    $line += ').'
    return @{ Count = $hit.Count; Ids = @($hit | ForEach-Object { [string]$_.Id }); Unknown = $unknown; Line = $line }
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
    .PARAMETER Formats
        Report formats ($script:PlReportFormats); Html, Csv and Json when none is given.
    .PARAMETER Scope
        The parts of the report, from Resolve-PlReportScope; the full report when not given. For some parts only
        the checks of those parts run, and only the inventory collectors they need (Get-PlReportScanPlan).
    #>
    param([string]$OutputPath, [switch]$SkipInventory, [string[]]$CheckIds, [string[]]$Formats, $Scope)
    if ($null -eq $Scope) { $Scope = Resolve-PlReportScope -Names @() }
    $ids = @($CheckIds | Where-Object { $_ } | ForEach-Object { [string](Get-PlCheckById $_).id })
    $plan = Get-PlReportScanPlan -Scope $Scope -CheckIds $ids
    $scanArgs = @{ SkipInventory = [bool]$SkipInventory }
    if ($Scope.Full) {
        if ($ids.Count -gt 0) { $scanArgs['CheckIds'] = $ids }
    }
    else {
        $cols = @($plan.Collectors)
        if ($SkipInventory) {
            $cols = @()
            if (@($Scope.Areas).Count -gt 0) { Write-Warning ('-SkipInventory leaves these parts out of the report: ' + (@($Scope.Areas | ForEach-Object { $script:PlReportAreas[$_] }) -join ', ') + '.') }
        }
        if (@($plan.CheckIds).Count -eq 0 -and $cols.Count -eq 0) {
            if ($ids.Count -gt 0 -and @($Scope.Categories).Count -gt 0) { throw 'None of the checks given with -Check is in the parts given with -ReportSection, so there is nothing to scan.' }
            throw 'There is nothing to scan: -SkipInventory leaves out every part given with -ReportSection.'
        }
        $scanArgs['Collectors'] = $cols
        if (@($plan.CheckIds).Count -gt 0) { $scanArgs['CheckIds'] = @($plan.CheckIds) } else { $scanArgs['NoChecks'] = $true }
    }
    if (-not $script:Pl.IsAdmin) { Write-Warning 'Not elevated: admin-only checks will show NeedsAdmin and the inventory will be partial.' }
    $scan = Invoke-PlScan @scanArgs
    $dir = $OutputPath
    if (-not $dir) { $dir = $script:Pl.ReportDir }
    if (-not $dir) { $dir = (Get-Location).Path }
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $base = Join-Path $dir ('Palisade-{0}-{1}' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $written = @(Export-PlReport -Scan $scan -BasePath $base -Formats $Formats -Scope $Scope)
    $msb = (-not $Scope.Full -and @($Scope.Categories) -contains 'MSB')
    $c = Get-PlScanCounts -Results $scan.Results -IncludeBaseline:$msb
    if (@($scan.Results).Count -eq 0) { Write-Host ('Palisade {0}: {1} inventory items read; no check is in this report.' -f $script:PlVersion, @($scan.Inventory | Where-Object { $null -ne $_ }).Count) }
    else { Write-Host ('Palisade {0}: score {1}; {2} fail, {3} warn, {4} pass, {5} need admin.' -f $script:PlVersion, $scan.Score, $c['Fail'], $c['Warn'], $c['Pass'], $c['NeedsAdmin']) }
    $bl = Get-PlReportBaseline -Full ([bool]$Scope.Full) -Results $scan.Results
    if ($null -ne $bl -and $null -ne $bl.Percent) { Write-Host ('{0}: {1}% ({2} of {3} evaluated settings compliant).' -f $bl.Name, $bl.Percent, $bl.Pass, $bl.Total) }
    if (-not $Scope.Full) { Write-Host ('The report holds ' + ($Scope.Label -replace '^Parts: ', '') + '.') }
    Write-Host ('Reports in {0}: {1}' -f $dir, (@($written | ForEach-Object { [System.IO.Path]::GetFileName($_) }) -join ', '))
    $top = @($scan.Results | Where-Object { $_.Status -eq 'Fail' -and ($msb -or [string]$_.Category -ne 'MSB') } | Sort-Object -Property @{ Expression = 'SevRank'; Descending = $true } | Select-Object -First 15)
    foreach ($r in $top) { Write-Host ('  [{0}] {1} {2}: {3}' -f $r.Severity, $r.Id, $r.Title, $r.Current) }
    return $scan
}
#endregion
