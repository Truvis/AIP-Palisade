#region ---------------------------------------------------------------- Reports & exports
# HTML, CSV and JSON scan reports, the change report written after every batch, posture score and
# baseline compliance, and the risk catalog export (-ListChecks). Reports are read-only views of data
# the engine already holds; every value written to HTML is escaped.

function ConvertTo-PlHtml {
    <#
    .SYNOPSIS
        Escapes text for safe use in HTML reports.
    .PARAMETER Text
        Text to escape.
    #>
    param($Text)
    if ($null -eq $Text) { return '' }
    return [System.Net.WebUtility]::HtmlEncode((ConvertTo-PlVisibleText -Text ([string]$Text) -KeepLines)).Replace("`r`n", '<br>').Replace("`n", '<br>')
}

function Get-PlReportCss {
    <#
    .SYNOPSIS
        Returns the style sheet shared by the HTML reports.
    #>
    return @'
body{font-family:Arial,Helvetica,sans-serif;font-size:13px;color:#222;margin:0;background:#fafafa}
header{background:#E87024;color:#fff;padding:16px 24px}
header h1{margin:0;font-size:22px}
header div{opacity:.95;margin-top:4px}
main{padding:16px 24px}
h2{color:#3a3a3a;border-bottom:2px solid #E87024;padding-bottom:4px;margin-top:28px}
h3{color:#3a3a3a}
table{border-collapse:collapse;width:100%;background:#fff;margin:8px 0 16px}
th{background:#3a3a3a;color:#fff;text-align:left;padding:6px;font-weight:bold;position:sticky;top:0}
td{border-bottom:1px solid #e3e3e3;padding:5px 6px;vertical-align:top}
tr:nth-child(even) td{background:#f6f6f6}
.pill{display:inline-block;padding:1px 8px;border-radius:9px;font-size:11px;font-weight:bold;color:#fff}
.Fail,.Critical{background:#b71c1c}.High{background:#d84315}.Warn,.Medium{background:#ef8f00}
.Low{background:#7a8b99}.Pass{background:#2e7d32}.Info{background:#546e7a}.NA{background:#9e9e9e}
.NeedsAdmin{background:#6a1b9a}.Error{background:#4e342e}
.Applied{background:#2e7d32}.NotEffective{background:#ef8f00}.Failed{background:#b71c1c}
.cards{display:flex;flex-wrap:wrap;gap:10px}
.card{background:#fff;border:1px solid #e3e3e3;border-left:4px solid #E87024;padding:10px 14px;min-width:120px}
.card b{display:block;font-size:22px}
.mono{font-family:Consolas,monospace;font-size:12px;word-break:break-all}
.muted{color:#666}
details{margin:6px 0}
summary{cursor:pointer;font-weight:bold;color:#3a3a3a}
'@
}

function Get-PlPill {
    <#
    .SYNOPSIS
        Returns a colored HTML label for a status or severity.
    .PARAMETER Text
        Status or severity name.
    #>
    param([string]$Text)
    $cls = $Text -replace '[^A-Za-z]', ''
    if ($Text -eq 'N/A') { $cls = 'NA' }
    return ('<span class="pill ' + $cls + '">' + (ConvertTo-PlHtml $Text) + '</span>')
}

function Get-PlPostureScore {
    <#
    .SYNOPSIS
        Computes the posture score: the severity-weighted share of evaluated checks that pass.
    .DESCRIPTION
        Severity-weighted share of evaluated checks that pass (Warn counts half). Info/N/A/NeedsAdmin/Error
        are excluded.
    .PARAMETER Results
        Check results from a scan.
    #>
    param([object[]]$Results)
    $w = @{ Critical = 10; High = 6; Medium = 3; Low = 1; Info = 0 }
    $total = 0.0; $got = 0.0
    foreach ($r in @($Results)) {
        if ($r.Status -notin @('Pass', 'Fail', 'Warn')) { continue }
        if ([string]$r.Category -eq 'MSB') { continue }
        $x = 0; if ($w.ContainsKey([string]$r.Severity)) { $x = $w[[string]$r.Severity] }
        $total += $x
        if ($r.Status -eq 'Pass') { $got += $x } elseif ($r.Status -eq 'Warn') { $got += ($x / 2.0) }
    }
    if ($total -le 0) { return $null }
    return [int][Math]::Round(100.0 * $got / $total)
}

function Get-PlScanCounts {
    <#
    .SYNOPSIS
        Counts results by status, for the curated checks or including the baseline checks.
    .DESCRIPTION
        Status counts for the curated checks; -IncludeBaseline adds the generated Microsoft baseline checks.
    .PARAMETER Results
        Check results from a scan.
    .PARAMETER IncludeBaseline
        Also count the generated Microsoft baseline checks.
    #>
    param([object[]]$Results, [switch]$IncludeBaseline)
    $h = [ordered]@{ Fail = 0; Warn = 0; Pass = 0; Info = 0; 'N/A' = 0; NeedsAdmin = 0; Error = 0 }
    foreach ($r in @($Results)) {
        if (-not $IncludeBaseline -and [string]$r.Category -eq 'MSB') { continue }
        if ($h.Contains([string]$r.Status)) { $h[[string]$r.Status]++ }
    }
    return $h
}

function Get-PlBaselineCompliance {
    <#
    .SYNOPSIS
        Computes compliance with the Microsoft Security Baseline across curated and generated checks.
    .DESCRIPTION
        Microsoft Security Baseline compliance: every baseline setting Palisade implements, whether through
        a curated check target or a generated MSB check, counted once. Unevaluated settings are excluded.
    .PARAMETER Results
        Check results from a scan.
    #>
    param([object[]]$Results)
    $cat = Get-PlCatalog
    $b = Get-PlField $cat 'baseline'
    if ($null -eq $b) { return $null }
    $keys = (New-PlMap)
    foreach ($k in @(Get-PlList (Get-PlField $b 'keys'))) { $keys[[string]$k] = $null }
    $pass = 0; $total = 0
    foreach ($r in @($Results)) {
        foreach ($row in @($r.Targets)) {
            $k = [string](Get-PlField $row 'Key')
            if (-not $k -or -not $keys.ContainsKey($k) -or $null -ne $keys[$k]) { continue }
            $keys[$k] = [string](Get-PlField $row 'Status')
        }
    }
    foreach ($k in @($keys.Keys)) {
        $st = $keys[$k]
        if ($st -in @('Pass', 'Fail', 'Warn')) { $total++; if ($st -eq 'Pass') { $pass++ } }
    }
    $evalIds = @(Get-PlList (Get-PlField $b 'evalChecks'))
    foreach ($r in @($Results)) {
        if ($evalIds -notcontains [string]$r.Id) { continue }
        if ($r.Status -in @('Pass', 'Fail', 'Warn')) { $total++; if ($r.Status -eq 'Pass') { $pass++ } }
    }
    $pct = $null
    if ($total -gt 0) { $pct = [int][Math]::Round(100.0 * $pass / $total) }
    return [pscustomobject]@{ Name = [string](Get-PlField $b 'name'); Pass = $pass; Total = $total; Percent = $pct; Settings = [int](Get-PlField $b 'items' 0) }
}

function Export-PlScanReport {
    <#
    .SYNOPSIS
        Writes a scan as an HTML, CSV or JSON report.
    .PARAMETER Scan
        The scan to report.
    .PARAMETER Path
        Report file to write.
    .PARAMETER Format
        Html, Csv or Json.
    #>
    param($Scan, [string]$Path, [ValidateSet('Html', 'Csv', 'Json')][string]$Format = 'Html')
    $results = @($Scan.Results | Sort-Object -Property 'StatusRank', @{ Expression = 'SevRank'; Descending = $true }, 'Id')
    if ($Format -eq 'Csv') {
        $cols = @('Status', 'Severity', 'Id', 'CategoryName', 'Title', 'Current', 'Recommended', 'Default', 'DefaultState', 'Impact', 'Reboot', 'Profiles', 'Toggle', 'Attack', 'Risk', 'Does', 'SideEffects', 'EffBasis', 'Detail', 'Basis', 'References')
        $rows = @($results | Select-Object -Property Status, Severity, Id, CategoryName, Title, Current, Recommended, Default, DefaultState, Impact, Reboot, Profiles, Toggle, Attack, Risk, Does, SideEffects, EffBasis, Detail, Basis, @{ n = 'References'; e = { @($_.Refs) -join ' ' } })
        Export-PlCsv -Rows $rows -Columns $cols -Path $Path
        $inv = @($Scan.Inventory)
        if ($inv.Count -gt 0) {
            $invPath = [System.IO.Path]::ChangeExtension($Path, $null).TrimEnd('.') + '-inventory.csv'
            $invCols = @('Severity', 'Score', 'Kind', 'Name', 'Origin', 'Publisher', 'Company', 'PathClass', 'NonDefault', 'State', 'User', 'Path', 'Command', 'Payload', 'Location', 'Reasons', 'FindingText', 'Detail')
            Export-PlCsv -Rows @($inv | Sort-Object -Property @{ Expression = 'SevRank'; Descending = $true }, 'Kind', 'Name') -Columns $invCols -Path $invPath
        }
        return
    }
    if ($Format -eq 'Json') {
        # Copy the OS record with LastBoot as an ISO-8601 UTC string (5.1 would emit \/Date(...)\/).
        $osDoc = (New-PlOrderedMap)
        if ($null -ne $Scan.Os) { foreach ($pp in $Scan.Os.PSObject.Properties) { $osDoc[$pp.Name] = $pp.Value } }
        if ($osDoc.Contains('LastBoot')) { $osDoc['LastBoot'] = ConvertTo-PlIsoTime $osDoc['LastBoot'] }
        # Set when checks were read again after the scan (in the window, after a change or with Re-check).
        $rechecked = $null
        $rc = Get-PlField $Scan 'Rechecked'
        if ($null -ne $rc) { $rechecked = ([datetime]$rc).ToUniversalTime().ToString('o') }
        $doc = [ordered]@{
            tool      = ('Palisade ' + $script:PlVersion)
            started   = ([datetime]$Scan.Started).ToUniversalTime().ToString('o')
            finished  = ([datetime]$Scan.Finished).ToUniversalTime().ToString('o')
            rechecked = $rechecked
            elevated  = [bool]$Scan.IsAdmin
            os        = $osDoc
            score     = $Scan.Score
            attack    = ('Enterprise ATT&CK v' + [string](Get-PlCatalog).attackVersion)
            counts    = (Get-PlScanCounts -Results $results)
            baseline  = (Get-PlBaselineCompliance -Results $results)
            results   = @($results | Select-Object Id, Category, Title, Severity, Status, Current, Recommended, Default, DefaultState, Impact, Reboot, Profiles, Toggle, AttackIds, Risk, Does, SideEffects, EffBasis, EffRefs, Detail, Basis, Refs, Targets)
            inventory = @(@($Scan.Inventory) | Select-Object Kind, Name, Severity, Score, Origin, Publisher, Company, PathClass, NonDefault, State, User, ProcessId, Path, Command, Payload, Location, Detail, ReasonList, Findings, Collector, Raw)
        }
        [System.IO.File]::WriteAllText($Path, (ConvertTo-PlJson -InputObject $doc), $script:Pl.Utf8NoBom)
        return
    }
    $os = $Scan.Os
    $counts = Get-PlScanCounts -Results $results
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<!DOCTYPE html><html><head><meta charset="utf-8"><title>Palisade report - ' + (ConvertTo-PlHtml $os.ComputerName) + '</title><style>' + (Get-PlReportCss) + '</style></head><body>')
    [void]$sb.Append('<header><h1>Palisade security posture report</h1><div>' + (ConvertTo-PlHtml ('{0} | {1} {2} build {3}.{4} | {5} | scanned {6:yyyy-MM-dd HH:mm} | Palisade {7}' -f $os.ComputerName, $os.Caption, $os.DisplayVersion, $os.Build, $os.Ubr, $os.CurrentUser, $Scan.Started, $script:PlVersion)) + '</div></header><main>')
    if (-not $Scan.IsAdmin) { [void]$sb.Append('<p><b>Note:</b> this scan ran without elevation; checks marked NeedsAdmin were not evaluated and the inventory is partial.</p>') }
    $rc = Get-PlField $Scan 'Rechecked'
    if ($null -ne $rc) { [void]$sb.Append('<p><b>Note:</b> some checks were read again after the scan, last at ' + (ConvertTo-PlHtml ('{0:yyyy-MM-dd HH:mm}' -f [datetime]$rc)) + '; their rows show that later state.</p>') }
    [void]$sb.Append('<div class="cards">')
    $scoreText = 'n/a'; if ($null -ne $Scan.Score) { $scoreText = [string]$Scan.Score }
    [void]$sb.Append('<div class="card"><b>' + $scoreText + '</b>Posture score</div>')
    $bl = Get-PlBaselineCompliance -Results $results
    if ($null -ne $bl -and $null -ne $bl.Percent) { [void]$sb.Append('<div class="card"><b>' + $bl.Percent + '%</b>MS baseline (' + $bl.Pass + ' of ' + $bl.Total + ')</div>') }
    foreach ($k in $counts.Keys) { [void]$sb.Append('<div class="card"><b>' + $counts[$k] + '</b>' + (ConvertTo-PlHtml $k) + '</div>') }
    $flagged = @(@($Scan.Inventory) | Where-Object { $_.SevRank -ge 3 })
    [void]$sb.Append('<div class="card"><b>' + $flagged.Count + '</b>Flagged items (Medium+)</div></div>')
    [void]$sb.Append('<p class="muted">Posture score = severity-weighted share of evaluated checks that pass (Warn counts half; Info, N/A and unevaluated checks are excluded). It is a prioritization aid, not a compliance measurement.</p>')

    $fails = @($results | Where-Object { $_.Status -in @('Fail', 'Warn', 'Error') -and [string]$_.Category -ne 'MSB' })
    [void]$sb.Append('<h2>Findings to act on (' + $fails.Count + ')</h2><table><tr><th>Status</th><th>Severity</th><th>Check</th><th>Current</th><th>Recommended</th><th>Why it matters</th><th>ATT&amp;CK</th></tr>')
    foreach ($r in $fails) {
        [void]$sb.Append('<tr><td>' + (Get-PlPill $r.Status) + '</td><td>' + (Get-PlPill $r.Severity) + '</td><td><b>' + (ConvertTo-PlHtml $r.Id) + '</b><br>' + (ConvertTo-PlHtml $r.Title) + '</td><td>' + (ConvertTo-PlHtml $r.Current))
        if ($r.Detail) { [void]$sb.Append('<details><summary>Detail</summary><div class="mono">' + (ConvertTo-PlHtml $r.Detail) + '</div></details>') }
        [void]$sb.Append('</td><td>' + (ConvertTo-PlHtml $r.Recommended) + '</td><td>' + (ConvertTo-PlHtml $r.Risk))
        if ($r.ImpactNote) { [void]$sb.Append('<br><span class="muted">Impact (' + (ConvertTo-PlHtml $r.Impact) + '): ' + (ConvertTo-PlHtml $r.ImpactNote) + '</span>') }
        if ($r.SideEffects) { [void]$sb.Append('<br><span class="muted">Side effects of fixing: ' + (ConvertTo-PlHtml $r.SideEffects) + '</span>') }
        [void]$sb.Append('</td><td>' + (ConvertTo-PlHtml $r.Attack) + '</td></tr>')
    }
    [void]$sb.Append('</table>')

    if ($flagged.Count -gt 0) {
        [void]$sb.Append('<h2>Running and persistence items flagged Medium or higher (' + $flagged.Count + ')</h2><table><tr><th>Severity</th><th>Kind</th><th>Name</th><th>Origin</th><th>Path / command</th><th>Reasons</th></tr>')
        foreach ($i in @($flagged | Sort-Object -Property @{ Expression = 'SevRank'; Descending = $true }, 'Kind', 'Name')) {
            $pc = $i.Path; if ($i.Command) { $pc = $i.Command }
            [void]$sb.Append('<tr><td>' + (Get-PlPill $i.Severity) + '</td><td>' + (ConvertTo-PlHtml $i.Kind) + '</td><td>' + (ConvertTo-PlHtml $i.Name) + '<br><span class="muted">' + (ConvertTo-PlHtml $i.Location) + '</span></td><td>' + (ConvertTo-PlHtml $i.Origin) + '<br><span class="muted">' + (ConvertTo-PlHtml $i.Publisher) + '</span></td><td class="mono">' + (ConvertTo-PlHtml $pc) + '</td><td>' + (ConvertTo-PlHtml $i.Reasons) + '</td></tr>')
        }
        [void]$sb.Append('</table>')
    }

    [void]$sb.Append('<h2>All checks (' + $results.Count + ')</h2>')
    foreach ($g in @($results | Group-Object -Property CategoryName)) {
        [void]$sb.Append('<details><summary>' + (ConvertTo-PlHtml $g.Name) + ' (' + $g.Count + ')</summary><table><tr><th>Status</th><th>Sev</th><th>ID</th><th>Title</th><th>Current</th><th>Recommended</th><th>Windows default</th><th>Vs default</th></tr>')
        foreach ($r in $g.Group) {
            [void]$sb.Append('<tr><td>' + (Get-PlPill $r.Status) + '</td><td>' + (ConvertTo-PlHtml $r.Severity) + '</td><td>' + (ConvertTo-PlHtml $r.Id) + '</td><td>' + (ConvertTo-PlHtml $r.Title) + '</td><td>' + (ConvertTo-PlHtml $r.Current) + '</td><td>' + (ConvertTo-PlHtml $r.Recommended) + '</td><td>' + (ConvertTo-PlHtml $r.Default) + '</td><td>' + (ConvertTo-PlHtml $r.DefaultState) + '</td></tr>')
        }
        [void]$sb.Append('</table></details>')
    }

    $nd = @(@($Scan.Inventory) | Where-Object { $_.NonDefault })
    if ($nd.Count -gt 0) {
        [void]$sb.Append('<h2>Not default Windows (' + $nd.Count + ' items)</h2>')
        foreach ($g in @($nd | Group-Object -Property Kind | Sort-Object -Property Name)) {
            [void]$sb.Append('<details><summary>' + (ConvertTo-PlHtml $g.Name) + ' (' + $g.Count + ')</summary><table><tr><th>Severity</th><th>Name</th><th>Origin</th><th>Publisher</th><th>State</th><th>Path</th></tr>')
            foreach ($i in @($g.Group | Sort-Object -Property @{ Expression = 'SevRank'; Descending = $true }, 'Name')) {
                [void]$sb.Append('<tr><td>' + (ConvertTo-PlHtml $i.Severity) + '</td><td>' + (ConvertTo-PlHtml $i.Name) + '</td><td>' + (ConvertTo-PlHtml $i.Origin) + '</td><td>' + (ConvertTo-PlHtml (($i.Publisher + ' ' + $i.Company).Trim())) + '</td><td>' + (ConvertTo-PlHtml $i.State) + '</td><td class="mono">' + (ConvertTo-PlHtml $i.Path) + '</td></tr>')
            }
            [void]$sb.Append('</table></details>')
        }
    }
    [void]$sb.Append('<p class="muted">Generated by Palisade ' + $script:PlVersion + '. Results reflect local configuration at scan time; domain or MDM policy may change effective settings later.</p></main></body></html>')
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), $script:Pl.Utf8NoBom)
}

function New-PlChangeReport {
    <#
    .SYNOPSIS
        Writes the HTML report of a batch of applied changes with before and after values.
    .PARAMETER Records
        Journal records as returned by Read-PlJournal.
    .PARAMETER Path
        Report file to write.
    .PARAMETER Title
        Report title.
    #>
    param([object[]]$Records, [string]$Path, [string]$Title = 'Palisade change report')
    $sb = New-Object System.Text.StringBuilder
    $first = $null
    if (@($Records).Count -gt 0) { $first = $Records[0].Entry }
    $sub = ''
    if ($null -ne $first) { $sub = '{0} | {1} | batch {2} | {3}' -f $first.computer, $first.user, $first.batch, $first.tool }
    [void]$sb.Append('<!DOCTYPE html><html><head><meta charset="utf-8"><title>' + (ConvertTo-PlHtml $Title) + '</title><style>' + (Get-PlReportCss) + '</style></head><body>')
    [void]$sb.Append('<header><h1>' + (ConvertTo-PlHtml $Title) + '</h1><div>' + (ConvertTo-PlHtml $sub) + '</div></header><main>')
    [void]$sb.Append('<table><tr><th>Time</th><th>Action</th><th>Check</th><th>Setting</th><th>Before</th><th>Requested</th><th>Read back</th><th>Result</th><th>Notes</th></tr>')
    foreach ($r in @($Records)) {
        $e = $r.Entry
        $t = [string]$e.time
        try { $t = ([datetime]::Parse([string]$e.time, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') } catch { }
        $notes = [string]$e.message
        if (-not [bool]$e.reversible) { $notes = ('Not reversible. ' + $notes).Trim() }
        if ([bool]$e.reboot) { $notes = ($notes + ' Restart required.').Trim() }
        [void]$sb.Append('<tr><td>' + (ConvertTo-PlHtml $t) + '</td><td>' + (ConvertTo-PlHtml $e.action) + '<br><span class="muted">' + (ConvertTo-PlHtml $e.source) + '</span></td><td>' + (ConvertTo-PlHtml $e.checkId) + '<br>' + (ConvertTo-PlHtml $e.title) + '</td><td class="mono">' + (ConvertTo-PlHtml $e.location) + '</td><td class="mono">' + (ConvertTo-PlHtml $e.beforeText) + '</td><td class="mono">' + (ConvertTo-PlHtml $e.afterText) + '</td><td class="mono">' + (ConvertTo-PlHtml $e.verifiedText) + '</td><td>' + (Get-PlPill ([string]$e.result)) + '</td><td>' + (ConvertTo-PlHtml $notes) + '</td></tr>')
    }
    [void]$sb.Append('</table><p class="muted">Every row is also in the hash-chained journal (%ProgramData%\Palisade\changes.jsonl) and in the .jsonl file saved next to this report. To roll back, open Palisade, go to Changes, select this batch and choose Restore, or load the .jsonl file with "Open change file".</p></main></body></html>')
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), $script:Pl.Utf8NoBom)
}

function Export-PlChangeCsv {
    <#
    .SYNOPSIS
        Writes applied changes as CSV.
    .PARAMETER Records
        Journal records as returned by Read-PlJournal.
    .PARAMETER Path
        CSV file to write.
    #>
    param([object[]]$Records, [string]$Path)
    $cols = @('TimeUtc', 'Computer', 'User', 'Batch', 'Action', 'Source', 'CheckId', 'Title', 'Kind', 'Setting', 'Before', 'Requested', 'ReadBack', 'Result', 'Message', 'Reboot', 'Reversible', 'EntryId')
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Records)) {
        if ($null -eq $r) { continue }
        $e = $r.Entry
        $rows.Add([pscustomobject]@{
                TimeUtc = $e.time; Computer = $e.computer; User = $e.user; Batch = $e.batch; Action = $e.action; Source = $e.source
                CheckId = $e.checkId; Title = $e.title; Kind = $e.kind; Setting = $e.location; Before = $e.beforeText; Requested = $e.afterText
                ReadBack = $e.verifiedText; Result = $e.result; Message = $e.message; Reboot = $e.reboot; Reversible = $e.reversible; EntryId = $e.id
            })
    }
    Export-PlCsv -Rows $rows.ToArray() -Columns $cols -Path $Path
}

function ConvertTo-PlMdCell {
    <#
    .SYNOPSIS
        Escapes text for a Markdown table cell.
    .PARAMETER Text
        Text to escape.
    #>
    param($Text)
    return (([string]$Text) -replace '\|', '\|' -replace "`r?`n", '<br>')
}

function Export-PlCatalog {
    <#
    .SYNOPSIS
        Writes the risk catalog (every check with risk, recommendation, side effects and sources) as
        Markdown, CSV or JSON.
    .DESCRIPTION
        The risk catalog: every check with risk, recommendation, default, impact, ATT&CK mapping and
        sources.
    .PARAMETER Format
        Markdown, Csv or Json.
    .PARAMETER Path
        File to write; the text is returned when empty.
    #>
    param([ValidateSet('Markdown', 'Csv', 'Json')][string]$Format = 'Markdown', [string]$Path)
    $cat = Get-PlCatalog
    $checks = @($cat.checks)
    $names = (New-PlMap); foreach ($c in @($cat.categories)) { $names[[string]$c.id] = [string]$c.name }
    if ($Format -eq 'Json') {
        $text = $script:PlCatalogJson.Trim()
        if ($Path) { [System.IO.File]::WriteAllText($Path, $text, (New-Object System.Text.UTF8Encoding($false))) } else { $text }
        return
    }
    if ($Format -eq 'Csv') {
        $rows = foreach ($c in $checks) {
            [pscustomobject]@{
                Id = $c.id; Category = $names[[string]$c.cat]; Title = $c.title; Severity = $c.sev
                Attack = (@(Get-PlList (Get-PlField $c 'attack')) -join ' '); Risk = $c.risk; Recommendation = $c.recText; WindowsDefault = $c.defText
                Impact = (Get-PlField $c 'impact' ''); ImpactNote = (Get-PlField $c 'impactNote' ''); Profiles = (@(Get-PlList (Get-PlField $c 'profiles')) -join ' ')
                QuickToggle = (Get-PlField $c 'toggle' ''); RestartRequired = [bool](Get-PlField $c 'reboot' $false); Basis = (Get-PlField $c 'basis' '')
                References = (@(Get-PlList (Get-PlField $c 'refs')) -join ' ')
                Does = (Get-PlField $c 'does' ''); SideEffects = (Get-PlField $c 'effects' ''); SideEffectBasis = (Get-PlField $c 'effBasis' '')
                SideEffectSources = (@(Get-PlList (Get-PlField $c 'effRefs')) -join ' ')
            }
        }
        $cols = @('Id', 'Category', 'Title', 'Severity', 'Attack', 'Risk', 'Recommendation', 'WindowsDefault', 'Impact', 'ImpactNote', 'Profiles', 'QuickToggle', 'RestartRequired', 'Basis', 'References', 'Does', 'SideEffects', 'SideEffectBasis', 'SideEffectSources')
        Export-PlCsv -Rows @($rows) -Columns $cols -Path $Path
        return
    }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('# Palisade risk catalog')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine(('Palisade {0}. {1} checks across {2} categories. Severity reflects the risk of the insecure state; Impact reflects the likelihood that the recommended setting breaks something. Technique IDs are validated against MITRE Enterprise ATT&CK v{3}.' -f $script:PlVersion, $checks.Count, @($cat.categories).Count, [string]$cat.attackVersion))
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| Category | Checks |')
    [void]$sb.AppendLine('|---|---|')
    foreach ($c in @($cat.categories)) { [void]$sb.AppendLine(('| {0} | {1} |' -f $c.name, @($checks | Where-Object { $_.cat -eq $c.id }).Count)) }
    foreach ($c in @($cat.categories)) {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('## ' + $c.name)
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |')
        [void]$sb.AppendLine('|---|---|---|---|---|---|---|---|')
        $group = @($checks | Where-Object { $_.cat -eq $c.id })
        foreach ($k in $group) {
            [void]$sb.AppendLine(('| {0} | {1} | {2} | {3} | {4} | {5} | {6} | {7} |' -f $k.id, $k.sev, (ConvertTo-PlMdCell $k.title), (@(Get-PlList (Get-PlField $k 'attack')) -join ', '), (ConvertTo-PlMdCell $k.recText), (ConvertTo-PlMdCell $k.defText), (Get-PlField $k 'impact' ''), (@(Get-PlList (Get-PlField $k 'profiles')) -join ', ')))
        }
        foreach ($k in $group) {
            [void]$sb.AppendLine('')
            [void]$sb.AppendLine(('### {0} - {1}' -f $k.id, $k.title))
            [void]$sb.AppendLine('')
            [void]$sb.AppendLine('**Risk.** ' + $k.risk)
            [void]$sb.AppendLine('')
            $does = [string](Get-PlField $k 'does' '')
            if ($does) { [void]$sb.AppendLine('**What it does.** ' + $does); [void]$sb.AppendLine('') }
            $eff = [string](Get-PlField $k 'effects' '')
            if ($eff) {
                $how = @{ VERIFIED = 'verified'; INFERENCE = 'inferred' }[[string](Get-PlField $k 'effBasis' '')]
                [void]$sb.AppendLine(('**Side effects ({0}).** {1}' -f $how, $eff)); [void]$sb.AppendLine('')
                foreach ($u in @(Get-PlList (Get-PlField $k 'effRefs'))) { [void]$sb.AppendLine('- ' + $u) }
                if (@(Get-PlList (Get-PlField $k 'effRefs')).Count -gt 0) { [void]$sb.AppendLine('') }
            }
            $imp = [string](Get-PlField $k 'impactNote' '')
            if ($imp) { [void]$sb.AppendLine(('**Impact ({0}).** {1}' -f (Get-PlField $k 'impact' ''), $imp)); [void]$sb.AppendLine('') }
            $tg = [string](Get-PlField $k 'toggle' '')
            if ($tg) { [void]$sb.AppendLine('**Quick toggle:** ' + $tg); [void]$sb.AppendLine('') }
            $att = @(@(Get-PlList (Get-PlField $k 'attack')) | ForEach-Object { $_ + ' ' + [string](Get-PlField $cat.attackNames $_ '') })
            if ($att.Count -gt 0) { [void]$sb.AppendLine('**ATT&CK:** ' + ($att -join '; ')); [void]$sb.AppendLine('') }
            [void]$sb.AppendLine(('**Basis:** {0}' -f (Get-PlField $k 'basis' '')))
            foreach ($u in @(Get-PlList (Get-PlField $k 'refs'))) { [void]$sb.AppendLine('- ' + $u) }
        }
    }
    if ($Path) { [System.IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false))) } else { $sb.ToString() }
}
#endregion

#region ---------------------------------------------------------------- About
# What this copy of Palisade is and where it runs: the About window and -About show the same facts. Reads only.

# What the script carries from others. The full notices are in docs/THIRD-PARTY-NOTICES.md of the source package.
$script:PlAboutNotices = @(
    'The baseline checks follow the Microsoft Security Baseline named above, transcribed from the HardeningKitty finding lists (https://github.com/scipag/HardeningKitty, MIT licence, copyright (c) 2020 scip ag).'
    'Technique ids and names are from MITRE ATT&CK. ATT&CK is a registered trademark of The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation, under the ATT&CK Terms of Use (https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).'
    'The icons are characters of Segoe Fluent Icons and Segoe MDL2 Assets, fonts that are part of Windows. Palisade holds their code points only.'
    'Palisade is not a product of Microsoft or of The MITRE Corporation, and neither endorses it.'
)

# The everyday command lines the About window lists. Args is what follows the script file. tools/doccheck.py
# checks that every parameter named here is a parameter of the script.
$script:PlAboutCommands = @(
    [pscustomobject]@{ What = 'Open the window'; Args = '' }
    [pscustomobject]@{ What = 'Scan and write reports; changes nothing'; Args = '-NoGui -OutputPath C:\Reports' }
    [pscustomobject]@{ What = 'List the profiles'; Args = '-ListProfiles' }
    [pscustomobject]@{ What = 'Preview a profile: every change, before and after'; Args = '-Profile home' }
    [pscustomobject]@{ What = 'Apply it after a restore point; asks first'; Args = '-Profile home -Apply -RestorePoint' }
    [pscustomobject]@{ What = 'Put back what the last batch of changes replaced'; Args = '-Restore -Batch last -Apply' }
    [pscustomobject]@{ What = 'List the change journal'; Args = '-Journal' }
    [pscustomobject]@{ What = 'Print these facts'; Args = '-About' }
)

function Get-PlAboutInfo {
    <#
    .SYNOPSIS
        Returns what this copy of Palisade is and where it runs: version, build, the script file and its
        SHA-256, PowerShell, Windows, elevation, what is inside, and where the data is kept.
    .DESCRIPTION
        Reads only and creates nothing. Sha256 is the hash of the script file taken when Palisade started
        (StartSha256) or, without one, taken now; FileNote says so when the file on disk no longer has that
        hash, because the facts then describe the copy that is running and not the file. The data folder is
        the one in use, or the one that would be used when none was prepared yet. Nothing here names the
        computer or the user, apart from what the paths hold, so the result can go into a bug report. On
        another operating system than Windows the Windows line says so and the data lines stay empty.
    .PARAMETER ScriptPath
        The script file. Default: the file Palisade was started from.
    .PARAMETER StartSha256
        The SHA-256 of the script file when Palisade started. Default: the one recorded for the window.
    #>
    param([string]$ScriptPath = $script:PlScriptPath, [string]$StartSha256 = $script:PlSelfSha256)
    # The commented build keeps this function's help block in its text; the production build has no comments.
    $build = 'production build (comments removed)'
    if (([string]$MyInvocation.MyCommand.ScriptBlock).IndexOf('<' + '#', [StringComparison]::Ordinal) -ge 0) { $build = 'commented source build' }
    $sha = $StartSha256
    $note = ''
    if (-not $ScriptPath) { $note = 'Not started from a file, so there is no file to name or hash.' }
    else {
        $now = ''
        try {
            if (Test-Path -LiteralPath $ScriptPath -PathType Leaf) { $now = Get-PlFileSha256 -Path $ScriptPath }
        }
        catch { $note = 'The file could not be read: ' + $_.Exception.Message }
        if (-not $sha) { $sha = $now }
        if (-not $note) {
            if (-not $now) { $note = 'The file is no longer at this path.' }
            elseif (-not [string]::Equals($now, $sha, [StringComparison]::OrdinalIgnoreCase)) { $note = ('The file on disk has changed since Palisade started; it now has SHA-256 {0}.' -f $now) }
        }
    }
    $bits = '32-bit'
    if ([Environment]::Is64BitProcess) { $bits = '64-bit' }
    $windows = ('Not Windows ({0}). Palisade scans Windows 10 and 11; here it only lists what it holds.' -f [Environment]::OSVersion.VersionString)
    if ($script:Pl.IsWindows) {
        $os = Get-PlOsInfo
        $windows = ('{0} {1}, build {2}.{3} ({4}, {5})' -f $os.Caption, $os.DisplayVersion, $os.Build, $os.Ubr, $os.EditionId, $os.Arch)
    }
    $cat = Get-PlCatalog
    $checks = @($cat.checks)
    $baseline = @($checks | Where-Object { ([string]$_.id).StartsWith('MSB-', [StringComparison]::Ordinal) }).Count
    $root = [string]$script:Pl.DataDir
    $journal = [string]$script:Pl.JournalPath
    $reports = [string]$script:Pl.ReportDir
    if (-not $root) {
        # No data folder was prepared (-About prepares none): name the one this session would use.
        $root = [string](Get-PlDataRoot)
        if ($root) {
            $journal = Join-Path $root 'changes.jsonl'
            $reports = Join-Path $root 'Reports'
        }
    }
    return [pscustomobject]@{
        Name         = $script:PlToolName
        Version      = $script:PlVersion
        Build        = $build
        File         = (ConvertTo-PlVisibleText -Text ([string]$ScriptPath))
        Sha256       = [string]$sha
        FileNote     = $note
        PowerShell   = ('{0} ({1}), {2}' -f $PSVersionTable.PSVersion, $PSVersionTable.PSEdition, $bits)
        Edition      = [string]$PSVersionTable.PSEdition
        Windows      = (ConvertTo-PlVisibleText -Text $windows)
        Elevated     = [bool]$script:Pl.IsAdmin
        Theme        = (Get-PlThemeLabel)
        Checks       = $checks.Count
        Curated      = ($checks.Count - $baseline)
        Baseline     = $baseline
        BaselineName = [string](Get-PlField (Get-PlField $cat 'baseline') 'name' '')
        Toggles      = @($checks | Where-Object { [string](Get-PlField $_ 'toggle' '') }).Count
        Profiles     = @(Get-PlBuiltinProfiles).Count
        Attack       = ('Enterprise v' + [string](Get-PlField $cat 'attackVersion' ''))
        DataFolder   = (ConvertTo-PlVisibleText -Text $root)
        Journal      = (ConvertTo-PlVisibleText -Text $journal)
        Reports      = (ConvertTo-PlVisibleText -Text $reports)
        Log          = (ConvertTo-PlVisibleText -Text ([string]$script:Pl.LogPath))
        Notices      = @($script:PlAboutNotices)
    }
}

function Get-PlAboutText {
    <#
    .SYNOPSIS
        Returns the text of the About window: the facts of Get-PlAboutInfo, the everyday command lines for this
        file, and the notices.
    .DESCRIPTION
        Pure. The command lines name the PowerShell that is running and the script file as it is shown, so a
        path with a hidden character reads <U+XXXX> there and cannot be run by mistake.
    .PARAMETER Info
        The facts, from Get-PlAboutInfo.
    #>
    param($Info)
    $session = 'Not elevated: a partial, read-only scan; nothing can be applied'
    if ($Info.Elevated) { $session = 'Elevated (administrator)' }
    $facts = @(
        [pscustomobject]@{ K = 'File'; V = [string]$Info.File }
        [pscustomobject]@{ K = 'SHA-256'; V = [string]$Info.Sha256 }
        [pscustomobject]@{ K = 'Note'; V = [string]$Info.FileNote }
        [pscustomobject]@{ K = 'PowerShell'; V = [string]$Info.PowerShell }
        [pscustomobject]@{ K = 'Windows'; V = [string]$Info.Windows }
        [pscustomobject]@{ K = 'Session'; V = $session }
        [pscustomobject]@{ K = 'Theme'; V = [string]$Info.Theme }
        [pscustomobject]@{ K = 'Inside'; V = ('{0} checks: {1} curated and {2} from the {3}' -f $Info.Checks, $Info.Curated, $Info.Baseline, $Info.BaselineName) }
        [pscustomobject]@{ K = ''; V = ('{0} quick toggles, {1} built-in profiles, MITRE ATT&CK {2} technique names' -f $Info.Toggles, $Info.Profiles, $Info.Attack) }
        [pscustomobject]@{ K = 'Data folder'; V = [string]$Info.DataFolder }
        [pscustomobject]@{ K = 'Journal'; V = [string]$Info.Journal }
        [pscustomobject]@{ K = 'Reports'; V = [string]$Info.Reports }
        [pscustomobject]@{ K = 'Log'; V = [string]$Info.Log }
    )
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine(('{0} {1}, {2}' -f $Info.Name, $Info.Version, $Info.Build))
    [void]$sb.AppendLine('Windows 10 and 11 security posture scanner, hardening console and change journal.')
    [void]$sb.AppendLine('')
    foreach ($f in $facts) {
        if ($f.V) { [void]$sb.AppendLine(('{0,-12} {1}' -f $f.K, $f.V)) }
    }
    $file = [string]$Info.File
    if (-not $file) { $file = '.\Palisade.ps1' }
    $exe = 'powershell.exe'
    if ([string]$Info.Edition -eq 'Core') { $exe = 'pwsh.exe' }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('COMMAND LINE')
    [void]$sb.AppendLine('Everything the window does has a command-line form. These are the everyday ones; nothing changes without -Apply.')
    foreach ($c in @($script:PlAboutCommands)) {
        [void]$sb.AppendLine('  ' + [string]$c.What)
        [void]$sb.AppendLine(('    {0} -NoProfile -ExecutionPolicy Bypass -File "{1}" {2}' -f $exe, $file, $c.Args).TrimEnd())
    }
    [void]$sb.AppendLine('  Every parameter, with examples')
    [void]$sb.AppendLine(('    {0} -NoProfile -Command "Get-Help ''{1}'' -Full"' -f $exe, $file.Replace("'", "''")))
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('NOTICES')
    foreach ($n in @($Info.Notices)) { [void]$sb.AppendLine('  ' + [string]$n) }
    return $sb.ToString().TrimEnd()
}
#endregion
