#region ---------------------------------------------------------------- Background jobs
# The GUI never touches the system directly: scans, plans and changes run in a fresh runspace
# that dot-sources this script with -EngineOnly and reports back through the message queue.
# Only data crosses runspaces (no script blocks), so nothing executes in the wrong runspace.

function Invoke-PlWorkerJob {
    <#
    .SYNOPSIS
        Runs one GUI task (scan, apply, restore, snapshot and others) inside the background runspace.
    .PARAMETER Job
        Name of the task.
    .PARAMETER JobArgs
        Arguments of the task.
    #>
    param([string]$Job, [hashtable]$JobArgs)
    $a = $JobArgs
    if ($null -eq $a) { $a = (New-PlMap) }
    if ($Job -eq 'Scan') {
        $s = Invoke-PlScan -SkipInventory:([bool]$a['SkipInventory'])
        if ($null -eq $s) {
            Send-PlMessage -Type 'Stopped' -Data @{ Job = 'Scan'; Text = 'Scan stopped. Nothing was changed; the window shows the last complete scan, if there was one.' }
            return
        }
        Send-PlMessage -Type 'ScanDone' -Data $s
        return
    }
    if ($Job -eq 'Recheck') {
        $checks = @(@($a['CheckIds']) | ForEach-Object { Get-PlCheckById ([string]$_) } | Where-Object { $null -ne $_ })
        # Checks fed by the inventory are re-checked against a fresh read of the parts that feed them. Before
        # 1.3.2 they were evaluated against the inventory of the last scan, so "Re-check" repeated the old answer.
        $post = @($checks | Where-Object { [string](Get-PlField $_ 'stage' '') -eq 'Post' })
        $fresh = $null
        if ($post.Count -gt 0) {
            $need = @(Get-PlInvCollectorsFor -CheckIds @($post | ForEach-Object { [string]$_.id }))
            # A check no collector is listed for would get an answer from nothing: read everything instead.
            if ($need.Count -eq 0) { $need = @($script:PlInvFeeds.Keys | ForEach-Object { [string]$_ }) }
            $fresh = @(Get-PlInventory -Only $need)
            # Stopped while the inventory was read: what was read is only a part, so nothing is replaced.
            if (Test-PlStopRequested) {
                Send-PlMessage -Type 'Stopped' -Data @{ Job = 'Recheck'; Text = 'Re-check stopped while the inventory was read. Nothing was changed, and every check keeps its earlier answer.' }
                return
            }
            # InventoryErrors: what of these parts could not be read this time, as Invoke-PlScan returns it. The
            # window puts it in the place of what the scan had for them, or its reports would name an old reason.
            Send-PlMessage -Type 'InventoryPart' -Data @{ Collectors = $need; Items = $fresh; InventoryErrors = (Get-PlField $script:Pl 'InvPartErrors' (New-PlMap)) }
        }
        $res = New-Object System.Collections.Generic.List[object]
        foreach ($c in $checks) {
            if (Test-PlStopRequested) { break }
            if ([string](Get-PlField $c 'stage' '') -eq 'Post') { $res.Add((Invoke-PlCheck -Check $c -Inventory $fresh)) }
            else { $res.Add((Invoke-PlCheck -Check $c -Inventory $null)) }
        }
        Send-PlMessage -Type 'Rechecked' -Data $res.ToArray()
        if ($res.Count -lt $checks.Count) {
            Send-PlMessage -Type 'Stopped' -Data @{ Job = 'Recheck'; Text = ('Re-check stopped after {0} of {1} checks. Nothing was changed; the others keep their earlier answers.' -f $res.Count, $checks.Count) }
        }
        return
    }
    if ($Job -eq 'Apply') {
        $sum = Invoke-PlPlan -Items @($a['Items']) -RestorePoint:([bool]$a['RestorePoint']) -Label ([string]$a['Label'])
        # Quick: the label of a change that was started from one row; the window then reports in place.
        Send-PlMessage -Type 'ApplyDone' -Data @{ Summary = $sum; RecheckIds = @($a['RecheckIds']); Items = @($a['Items']); Quick = [string]$a['Quick'] }
        return
    }
    if ($Job -eq 'Snapshot') {
        $r = Save-PlSnapshot -Path ([string]$a['Path'])
        Send-PlMessage -Type 'SnapshotSaved' -Data $r
        return
    }
    if ($Job -eq 'CompareSnapshot') {
        $ref = Read-PlSnapshot -Path ([string]$a['Path'])
        $cur = @(Get-PlSnapshotEntries)
        $unread = @(Get-PlSnapshotUnread)
        $rows = @(Compare-PlSnapshot -Reference $ref -Entries $cur -Unread $unread)
        Send-PlMessage -Type 'DriftReady' -Data @{ Rows = $rows; Summary = (Get-PlDriftSummary -Reference $ref -Rows $rows -Unread $unread); Path = [string]$a['Path'] }
        return
    }
    $items = @()
    if ($Job -eq 'PlanChecks') { $items = @(New-PlPlan -CheckIds @($a['CheckIds']) -Mode ([string]$a['Mode']) -Source ([string]$a['Source'])) }
    elseif ($Job -eq 'PlanTicks') {
        # The ticked Hardened boxes: one group of checks per mode, planned as one review and one batch.
        $items = @(foreach ($g in @($a['Groups'])) { New-PlPlan -CheckIds @($g['CheckIds']) -Mode ([string]$g['Mode']) -Source ([string]$g['Source']) })
    }
    elseif ($Job -eq 'PlanProfile') { $items = @(New-PlProfilePlan -Profile $a['Profile']) }
    elseif ($Job -eq 'PlanActions') { $items = @(New-PlActionPlan -Actions @($a['Actions']) -Source ([string]$a['Source'])) }
    elseif ($Job -eq 'PlanJournal') { $items = @(New-PlPlanFromJournal -Records @($a['Records']) -Mode ([string]$a['Mode']) -AllowUntrusted:([bool]$a['AllowUntrusted']) -SourceFile ([string]$a['SourceFile'])) }
    else { throw "Unknown job '$Job'." }
    $ids = Get-PlUniqueStrings @($items | Where-Object { $_.CheckId } | ForEach-Object { $_.CheckId })
    # CheckIds: what a plan of checks was asked for, so an empty plan can still say which row to read again.
    Send-PlMessage -Type 'PlanReady' -Data @{ Items = $items; Title = [string]$a['Title']; Label = [string]$a['Label']; RecheckIds = $ids; Quick = [string]$a['Quick']; CheckIds = @($a['CheckIds'] | Where-Object { $_ }); Ticked = [bool]$a['Ticked'] }
}
#endregion
