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
    $t = [string]$Text
    # Asked here, not in ConvertTo-PlVisibleText: a report has some ten thousand cells and next to none has any.
    if ($script:PlHiddenTextRe.IsMatch($t)) { $t = ConvertTo-PlVisibleText -Text $t -KeepLines }
    return [System.Net.WebUtility]::HtmlEncode($t).Replace("`r`n", '<br>').Replace("`n", '<br>').Replace("`r", '<br>')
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
            $k = [string]$row.Key
            if (-not $k -or -not $keys.ContainsKey($k) -or $null -ne $keys[$k]) { continue }
            $keys[$k] = [string]$row.Status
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

# The parts a report can hold besides the check categories of the catalog: the areas of the running and
# persistence inventory, named by the collector that reads each (Get-PlInventory). The audit policy is one.
$script:PlReportAreas = [ordered]@{
    Processes   = 'Running processes'
    Services    = 'Services'
    Drivers     = 'Drivers'
    Tasks       = 'Scheduled tasks'
    Autoruns    = 'Run keys and Startup folders'
    Persistence = 'Other persistence points'
    Policies    = 'Policy values'
    Network     = 'Network exposure and firewall rules'
    Software    = 'Installed programs'
    StoreApps   = 'Store apps'
    EventLogs   = 'Event logs'
    Hiding      = 'Hiding places'
    AuditPolicy = 'Audit policy'
}
# The formats of a report, each with the extension of its file, and the ones written when none is named.
$script:PlReportFormats = [ordered]@{ Html = '.html'; Markdown = '.md'; Text = '.txt'; Csv = '.csv'; Json = '.json' }
$script:PlReportDefaultFormats = @('Html', 'Csv', 'Json')

function Get-PlReportParts {
    <#
    .SYNOPSIS
        Lists what a report can hold: each check category of the catalog and each area of the inventory.
    .DESCRIPTION
        Pure. Each part has Id (the category id, or the collector's name), Name and Group: Checks or Inventory.
    #>
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($c in @((Get-PlCatalog).categories)) { $out.Add([pscustomobject]@{ Id = [string]$c.id; Name = [string]$c.name; Group = 'Checks' }) }
    foreach ($k in $script:PlReportAreas.Keys) { $out.Add([pscustomobject]@{ Id = [string]$k; Name = [string]$script:PlReportAreas[$k]; Group = 'Inventory' }) }
    return $out.ToArray()
}

function ConvertTo-PlReportKey {
    <#
    .SYNOPSIS
        Returns a name of a report part as it is compared: letters and digits only, in capitals.
    .PARAMETER Text
        The name.
    #>
    param([string]$Text)
    return ([regex]::Replace([string]$Text, '[^A-Za-z0-9]', '')).ToUpperInvariant()
}

function Resolve-PlReportScope {
    <#
    .SYNOPSIS
        Works out which parts a report holds from the names given on the command line or picked in the window.
    .DESCRIPTION
        Pure. No name, All or Full gives the full report. Checks (or Settings) stands for every check category,
        Inventory for every area of the inventory; any other name is the id or the name of one part of
        Get-PlReportParts, compared on letters and digits without regard to case (CRED, "Credential
        Protection", AuditPolicy, "audit policy"). A name may hold several, separated by commas (powershell.exe
        -File passes CRED,FW as one text); a name that is a part as a whole is taken as it is. Names that fit no
        part are returned in Unknown, for the caller to refuse. The parts keep the order of Get-PlReportParts.
    .PARAMETER Names
        The names.
    #>
    param([string[]]$Names)
    $parts = @(Get-PlReportParts)
    $keys = (New-PlMap)
    foreach ($p in $parts) { $keys[(ConvertTo-PlReportKey -Text $p.Id)] = $true; $keys[(ConvertTo-PlReportKey -Text $p.Name)] = $true }
    $flat = [System.Collections.Generic.List[string]]::new()
    foreach ($n in @($Names)) {
        $whole = ([string]$n).Trim()
        if (-not $whole) { continue }
        if ($keys.ContainsKey((ConvertTo-PlReportKey -Text $whole))) { $flat.Add($whole); continue }
        foreach ($piece in $whole.Split(',')) { if ($piece.Trim()) { $flat.Add($piece.Trim()) } }
    }
    $want = (New-PlMap)
    $unknown = [System.Collections.Generic.List[string]]::new()
    $full = ($flat.Count -eq 0)
    foreach ($n in $flat) {
        $k = ConvertTo-PlReportKey -Text $n
        if ($k -in @('ALL', 'FULL')) { $full = $true; continue }
        $group = ''
        if ($k -in @('CHECKS', 'SETTINGS', 'SECURITYSETTINGS')) { $group = 'Checks' }
        if ($k -in @('INVENTORY', 'RUNNINGPERSISTENCE', 'RUNNINGANDPERSISTENCE')) { $group = 'Inventory' }
        if ($group) {
            foreach ($p in $parts) { if ($p.Group -eq $group) { $want[$p.Group + '|' + $p.Id] = $true } }
            continue
        }
        $hit = $null
        foreach ($p in $parts) {
            if ((ConvertTo-PlReportKey -Text $p.Id) -eq $k -or (ConvertTo-PlReportKey -Text $p.Name) -eq $k) { $hit = $p; break }
        }
        if ($null -eq $hit) { $unknown.Add($n); continue }
        $want[$hit.Group + '|' + $hit.Id] = $true
    }
    $cats = [System.Collections.Generic.List[string]]::new()
    $areas = [System.Collections.Generic.List[string]]::new()
    $shown = [System.Collections.Generic.List[string]]::new()
    foreach ($p in $parts) {
        if (-not $full -and -not $want.ContainsKey($p.Group + '|' + $p.Id)) { continue }
        if ($p.Group -eq 'Checks') { $cats.Add($p.Id) } else { $areas.Add($p.Id) }
        $shown.Add($p.Name)
    }
    $label = 'Full report'
    if (-not $full) { $label = 'Parts: ' + ($shown -join ', ') }
    return [pscustomobject]@{ Full = $full; Categories = $cats.ToArray(); Areas = $areas.ToArray(); Unknown = $unknown.ToArray(); Label = $label }
}

function Resolve-PlReportFormats {
    <#
    .SYNOPSIS
        Works out the report formats from the names given on the command line.
    .DESCRIPTION
        Pure. Each name is a format of $script:PlReportFormats, without regard to case, or Htm, Md or Txt; a
        name may hold several, separated by commas (powershell.exe -File passes Html,Csv as one text). No name
        gives Html, Csv and Json. Formats keeps the order of $script:PlReportFormats; names that are no format
        are returned in Unknown, for the caller to refuse.
    .PARAMETER Names
        The names.
    #>
    param([string[]]$Names)
    $alias = @{ HTM = 'Html'; MD = 'Markdown'; TXT = 'Text' }
    $want = (New-PlMap)
    $unknown = [System.Collections.Generic.List[string]]::new()
    $any = $false
    foreach ($n in @($Names)) {
        foreach ($piece in ([string]$n).Split(',')) {
            $t = $piece.Trim()
            if (-not $t) { continue }
            $any = $true
            $k = $t.ToUpperInvariant()
            $hit = ''
            foreach ($f in $script:PlReportFormats.Keys) { if ([string]$f -eq $t) { $hit = [string]$f } }
            if (-not $hit -and $alias.ContainsKey($k)) { $hit = $alias[$k] }
            if ($hit) { $want[$hit] = $true } else { $unknown.Add($t) }
        }
    }
    $out = [System.Collections.Generic.List[string]]::new()
    if (-not $any) { foreach ($f in $script:PlReportDefaultFormats) { $out.Add([string]$f) } }
    else { foreach ($f in $script:PlReportFormats.Keys) { if ($want.ContainsKey([string]$f)) { $out.Add([string]$f) } } }
    return [pscustomobject]@{ Formats = $out.ToArray(); Unknown = $unknown.ToArray() }
}

function Get-PlReportScanPlan {
    <#
    .SYNOPSIS
        Returns the checks and inventory collectors a scan needs for a report of some parts only.
    .DESCRIPTION
        Pure. For the full report: the checks named (all when none) and every collector ($null). For some
        parts: the checks of the chosen categories (of those named, when checks are named), and the chosen
        areas together with every collector that feeds one of those checks ($script:PlInvFeeds), so that a
        check fed by the inventory is judged on all it reads.
    .PARAMETER Scope
        From Resolve-PlReportScope.
    .PARAMETER CheckIds
        The checks named on the command line; all when empty.
    #>
    param($Scope, [string[]]$CheckIds)
    $named = @($CheckIds | Where-Object { $_ })
    if ($Scope.Full) { return [pscustomobject]@{ CheckIds = $named; Collectors = $null } }
    $ids = [System.Collections.Generic.List[string]]::new()
    foreach ($c in @((Get-PlCatalog).checks)) {
        if (@($Scope.Categories) -notcontains [string]$c.cat) { continue }
        if ($named.Count -gt 0 -and $named -notcontains [string]$c.id) { continue }
        $ids.Add([string]$c.id)
    }
    $cols = [System.Collections.Generic.List[string]]::new()
    foreach ($k in $script:PlInvFeeds.Keys) {
        $feeds = $false
        foreach ($id in @($script:PlInvFeeds[$k])) { if ($ids.Contains([string]$id)) { $feeds = $true; break } }
        if ($feeds -or @($Scope.Areas) -contains [string]$k) { $cols.Add([string]$k) }
    }
    return [pscustomobject]@{ CheckIds = $ids.ToArray(); Collectors = $cols.ToArray() }
}

function Select-PlReportScan {
    <#
    .SYNOPSIS
        Returns a copy of a scan that holds only the parts of a report: the results of the chosen categories,
        the inventory items of the chosen areas, what of those areas could not be read, and the score of those
        results.
    .DESCRIPTION
        Pure. The scan itself is not changed. The copy carries the scope in Scope.
    .PARAMETER Scan
        The scan.
    .PARAMETER Scope
        From Resolve-PlReportScope.
    #>
    param($Scan, $Scope)
    # A copy of the object holds the same results and items; only the properties set here differ.
    $copy = $Scan.PSObject.Copy()
    Add-Member -InputObject $copy -NotePropertyName 'Scope' -NotePropertyValue $Scope -Force
    if (-not $Scope.Full) {
        $res = @(foreach ($r in @($Scan.Results)) { if ($null -ne $r -and @($Scope.Categories) -contains [string]$r.Category) { $r } })
        Add-Member -InputObject $copy -NotePropertyName 'Results' -NotePropertyValue $res -Force
        Add-Member -InputObject $copy -NotePropertyName 'Score' -NotePropertyValue (Get-PlPostureScore -Results $res) -Force
        if ($null -ne $Scan.Inventory) {
            $inv = @(foreach ($i in @($Scan.Inventory)) { if ($null -ne $i -and @($Scope.Areas) -contains [string](Get-PlField $i 'Collector' '')) { $i } })
            Add-Member -InputObject $copy -NotePropertyName 'Inventory' -NotePropertyValue $inv -Force
        }
        $errs = (New-PlMap)
        $had = Get-PlField $Scan 'InventoryErrors'
        if ($null -ne $had) { foreach ($k in @($had.Keys)) { if (@($Scope.Areas) -contains [string]$k) { $errs[$k] = $had[$k] } } }
        Add-Member -InputObject $copy -NotePropertyName 'InventoryErrors' -NotePropertyValue $errs -Force
    }
    return $copy
}

function Get-PlReportAuditRows {
    <#
    .SYNOPSIS
        Returns the audit policy rows of an inventory as a report lists them: category, subcategory, what it
        records, its GUID, its event ids and the check that judges it.
    .PARAMETER Inventory
        Inventory items; the audit policy rows among them are used.
    #>
    param($Inventory)
    $byName = (New-PlMap)
    foreach ($s in @(Get-PlAuditCatalog)) { $byName[[string]$s.Name] = $s }
    foreach ($i in @($Inventory)) {
        if ($null -eq $i -or [string]$i.Kind -ne 'Audit') { continue }
        $s = $byName[[string]$i.Name]
        $cat = ([string]$i.Location) -replace '^Audit policy\\', ''
        $guid = ''; $events = @()
        if ($null -ne $s) { $cat = [string]$s.Category; $guid = [string]$s.Guid; $events = @($s.Events) }
        $ids = [System.Collections.Generic.List[string]]::new()
        foreach ($e in $events) { $ids.Add([string]$e.Id) }
        [pscustomobject]@{
            Category    = $cat
            Subcategory = [string]$i.Name
            Setting     = [string]$i.State
            Guid        = $guid
            EventIds    = ($ids -join ', ')
            Events      = $events
            Check       = [string](Get-PlField $i 'Related' '')
        }
    }
}

function Get-PlReportBaseline {
    <#
    .SYNOPSIS
        Returns the baseline compliance a report shows: of the whole scan for the full report, and named as the
        settings of those parts only for a report of some parts.
    .PARAMETER Full
        The report is the full report.
    .PARAMETER Results
        The results in the report.
    #>
    param([bool]$Full, [object[]]$Results)
    $bl = Get-PlBaselineCompliance -Results $Results
    if ($Full -or $null -eq $bl) { return $bl }
    return [pscustomobject]@{ Name = ([string]$bl.Name + ', the settings of these parts only'); Pass = $bl.Pass; Total = $bl.Total; Percent = $bl.Percent; Settings = $bl.Settings }
}

# Said in every format when the scan had no inventory.
$script:PlInvNotRead = 'The running and persistence inventory was not read in this scan, so this report says nothing about it.'

function Get-PlReportFacts {
    <#
    .SYNOPSIS
        Returns the facts every report starts with: computer, Windows, when it was scanned, elevation, version,
        what the report holds, its score and what of the inventory could not be read.
    .PARAMETER Scan
        The scan, as Select-PlReportScan returns it.
    #>
    param($Scan)
    $os = $Scan.Os
    $scope = Get-PlField $Scan 'Scope'
    $full = ($null -eq $scope -or [bool]$scope.Full)
    $label = 'Full report'; if (-not $full) { $label = [string]$scope.Label }
    $cats = @(); $areas = @()
    if ($null -ne $scope) { $cats = @($scope.Categories); $areas = @($scope.Areas) }
    $scoreName = 'Posture score'; if (-not $full) { $scoreName = 'Posture score of these parts' }
    $score = 'n/a'; if ($null -ne $Scan.Score) { $score = [string]$Scan.Score }
    $rc = Get-PlField $Scan 'Rechecked'
    $rcText = ''; if ($null -ne $rc) { $rcText = '{0:yyyy-MM-dd HH:mm}' -f [datetime]$rc }
    $msbNote = ''
    if ($full) {
        $msb = @($Scan.Results | Where-Object { $null -ne $_ -and [string]$_.Category -eq 'MSB' }).Count
        if ($msb -gt 0) { $msbNote = ('The score, the counts and the findings to act on are those of the checks of Palisade. The {0} checks of the Microsoft Security Baseline are in the list of all checks and in the baseline figure.' -f $msb) }
    }
    # In the order of the parts, by the name of the collector.
    $unread = (New-PlOrderedMap)
    $errs = Get-PlField $Scan 'InventoryErrors'
    if ($null -ne $errs) { foreach ($k in $script:PlReportAreas.Keys) { if ($errs.ContainsKey($k)) { $unread[$k] = [string]$errs[$k] } } }
    return [pscustomobject]@{
        Computer   = [string]$os.ComputerName
        Windows    = ('{0} {1} build {2}.{3}' -f $os.Caption, $os.DisplayVersion, $os.Build, $os.Ubr)
        Scanned    = ('{0:yyyy-MM-dd HH:mm}' -f [datetime]$Scan.Started)
        Rechecked  = $rcText
        Elevated   = [bool]$Scan.IsAdmin
        Version    = [string]$script:PlVersion
        Full       = $full
        Scope      = $label
        Categories = $cats
        Areas      = $areas
        ScoreName  = $scoreName
        Score      = $score
        # The counts and the findings are those of the curated checks. A report of parts that has the baseline among
        # them counts it too: a report of the baseline alone said "Findings to act on (0)" above failed rows (1.34.0).
        WithBaseline = (-not $full -and $cats -contains 'MSB')
        BaselineNote = $msbNote
        # A scan of the settings alone has no inventory: "none flagged" would be untrue in its report.
        InvRead    = ($null -ne $Scan.Inventory)
        Unread     = $unread
        # The same as lines of text, for the head of the report.
        UnreadText = @(foreach ($k in $unread.Keys) { '{0}: {1}' -f $script:PlReportAreas[$k], $unread[$k] })
        # A report of some parts has a section for each, the audit policy too when there is nothing to list in it.
        AuditAsked = (-not $full -and $areas -contains 'AuditPolicy')
    }
}

function Get-PlReportGroups {
    <#
    .SYNOPSIS
        Groups the rows of a report by a property, in the order in which the groups first come: Name, Count, Group.
    .DESCRIPTION
        Pure. Group-Object keeps that order in Windows PowerShell and sorts by name in PowerShell 7, so the sections of
        the same scan came in another order (1.34.0). Checks are put in the order of the catalog, whatever the order
        of the results.
    .PARAMETER Rows
        The rows.
    .PARAMETER Property
        The property to group by.
    #>
    param([object[]]$Rows, [string]$Property)
    $by = New-PlOrderedMap
    if ($Property -eq 'CategoryName') {
        foreach ($n in @((Get-PlCatalog).categories | ForEach-Object { [string](Get-PlField $_ 'name' '') })) { if ($n) { $by[$n] = [System.Collections.Generic.List[object]]::new() } }
    }
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $k = [string]$r.$Property
        if (-not $by.Contains($k)) { $by[$k] = [System.Collections.Generic.List[object]]::new() }
        $by[$k].Add($r)
    }
    foreach ($k in $by.Keys) { if ($by[$k].Count -gt 0) { [pscustomobject]@{ Name = $k; Count = $by[$k].Count; Group = $by[$k].ToArray() } } }
}

function Get-PlReportAreaNote {
    <#
    .SYNOPSIS
        Returns what a report of some parts says about an area besides its items: that it was not read, or not in
        full and why, or that nothing was listed; '' when there is nothing to say.
    .DESCRIPTION
        Pure. An area that could not be read must not look like an area with nothing in it (1.33.0).
    .PARAMETER Facts
        From Get-PlReportFacts.
    .PARAMETER Area
        The area: a name of $script:PlReportAreas.
    .PARAMETER Count
        How many items of it the report lists.
    #>
    param($Facts, [string]$Area, [int]$Count)
    if (-not $Facts.InvRead) { return 'Not read in this scan.' }
    if ($Facts.Unread.Contains($Area)) {
        if ($Count -eq 0) { return ('Could not be read: ' + $Facts.Unread[$Area]) }
        return ('Not read in full: ' + $Facts.Unread[$Area])
    }
    if ($Count -eq 0) { return 'Nothing was listed.' }
    return ''
}

# Any character or text that ConvertTo-PlMdText changes.
$script:PlMdSpecialRe = [regex]::new(('[&<>\\`*_\[\]|#!~@\r\n]|://|(?i:www)\.|' + $script:PlHiddenTextRe.ToString()), [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)

function ConvertTo-PlMdText {
    <#
    .SYNOPSIS
        Escapes text for Markdown, in a table cell or a line.
    .DESCRIPTION
        Names and command lines come from the PC, and anyone who can create a task or a file chooses them. Here
        they cannot become a link, an image, HTML, a table column or emphasis: < > & are written as entities,
        the characters Markdown acts on are escaped with a backslash, characters that cannot be seen are
        written out (ConvertTo-PlVisibleText), and a line break becomes <br>.
    .PARAMETER Text
        Text to escape.
    #>
    param($Text)
    if ($null -eq $Text) { return '' }
    $t = [string]$Text
    # Most cells need nothing: one test here instead of a call and five replacements for each of some ten thousand.
    if (-not $script:PlMdSpecialRe.IsMatch($t)) { return $t }
    $t = ConvertTo-PlVisibleText -Text $t -KeepLines
    $t = $t.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;')
    $t = [regex]::Replace($t, '([\\`*_\[\]|#!~])', '\$1')
    # An address in a value becomes a link by itself in many viewers, and a command line in a report may name the
    # server of an attacker: written as an entity, the same text is shown and nothing can be clicked. A mail address
    # becomes one too (1.34.0).
    $t = [regex]::Replace($t.Replace('://', '&#58;//').Replace('@', '&#64;'), '(?i)\b(www)\.', '$1&#46;')
    # A lone CR ends a line in Markdown too, and with it the row of the table.
    return [regex]::Replace($t, '\r\n?|\n', '<br>')
}

function Get-PlReportItemPlace {
    <#
    .SYNOPSIS
        Returns what a report shows of where an inventory item runs from: its command line, or its path.
    .PARAMETER Item
        The inventory item.
    #>
    param($Item)
    if ($Item.Command) { return [string]$Item.Command }
    return [string]$Item.Path
}

function ConvertTo-PlReportMarkdown {
    <#
    .SYNOPSIS
        Writes a scan as a Markdown report: the facts, the findings, every check by category, flagged and
        non-default inventory items or every item of the chosen areas, and the audit policy.
    .PARAMETER Scan
        The scan, as Select-PlReportScan returns it.
    #>
    param($Scan)
    $f = Get-PlReportFacts -Scan $Scan
    $results = @($Scan.Results | Sort-Object -Property 'StatusRank', @{ Expression = 'SevRank'; Descending = $true }, 'Id')
    $inv = @($Scan.Inventory | Where-Object { $null -ne $_ })
    $L = [System.Collections.Generic.List[string]]::new()
    $L.Add('# Palisade security report: ' + (ConvertTo-PlMdText $f.Computer)); $L.Add('')
    $L.Add('| | |'); $L.Add('|---|---|')
    $L.Add('| Computer | ' + (ConvertTo-PlMdText $f.Computer) + ' |')
    $L.Add('| Windows | ' + (ConvertTo-PlMdText $f.Windows) + ' |')
    $how = ' (elevated)'; if (-not $f.Elevated) { $how = ' (not elevated: checks that need it were not evaluated)' }
    $L.Add('| Scanned | ' + $f.Scanned + $how + ' |')
    if ($f.Rechecked) { $L.Add('| Read again | ' + $f.Rechecked + ' (some rows show that later state) |') }
    $L.Add('| Palisade | ' + $f.Version + ' |')
    $L.Add('| Holds | ' + (ConvertTo-PlMdText $f.Scope) + ' |')
    if (-not $f.InvRead) { $L.Add('| Not read | ' + $script:PlInvNotRead + ' |') }
    foreach ($u in $f.UnreadText) { $L.Add('| Not read in full | ' + (ConvertTo-PlMdText $u) + ' |') }
    $L.Add('')
    $c = Get-PlScanCounts -Results $results -IncludeBaseline:$f.WithBaseline
    $L.Add('## Summary'); $L.Add('')
    if ($results.Count -gt 0) {
        $L.Add('| ' + (ConvertTo-PlMdText $f.ScoreName) + ' | ' + (@($c.Keys) -join ' | ') + ' |')
        $L.Add('|---' + ('|---' * @($c.Keys).Count) + '|')
        $vals = [System.Collections.Generic.List[string]]::new()
        foreach ($k in $c.Keys) { $vals.Add([string]$c[$k]) }
        $L.Add('| ' + $f.Score + ' | ' + ($vals -join ' | ') + ' |'); $L.Add('')
    }
    else { $L.Add(('No check is in this report. It lists {0} inventory items.' -f $inv.Count)); $L.Add('') }
    $bl = Get-PlReportBaseline -Full $f.Full -Results $results
    if ($null -ne $bl -and $null -ne $bl.Percent) { $L.Add(('{0}: {1}% ({2} of {3} evaluated settings compliant).' -f (ConvertTo-PlMdText $bl.Name), $bl.Percent, $bl.Pass, $bl.Total)); $L.Add('') }
    if ($f.BaselineNote) { $L.Add((ConvertTo-PlMdText $f.BaselineNote)); $L.Add('') }
    if ($results.Count -gt 0) {
        $fails = @($results | Where-Object { $_.Status -in @('Fail', 'Warn', 'Error') -and ($f.WithBaseline -or [string]$_.Category -ne 'MSB') })
        $L.Add(('## Findings to act on ({0})' -f $fails.Count)); $L.Add('')
        if ($fails.Count -gt 0) {
            $L.Add('| Status | Severity | Check | Current | Recommended | Why it matters |'); $L.Add('|---|---|---|---|---|---|')
            foreach ($r in $fails) {
                $L.Add('| ' + $r.Status + ' | ' + $r.Severity + ' | **' + (ConvertTo-PlMdText $r.Id) + '** ' + (ConvertTo-PlMdText $r.Title) + ' | ' + (ConvertTo-PlMdText $r.Current) + ' | ' + (ConvertTo-PlMdText $r.Recommended) + ' | ' + (ConvertTo-PlMdText $r.Risk) + ' |')
            }
            $L.Add('')
        }
        $L.Add(('## All checks ({0})' -f $results.Count)); $L.Add('')
        foreach ($g in @(Get-PlReportGroups -Rows $results -Property 'CategoryName')) {
            $L.Add(('### {0} ({1})' -f (ConvertTo-PlMdText $g.Name), $g.Count)); $L.Add('')
            $L.Add('| Status | Severity | ID | Check | Current | Recommended | Windows default |'); $L.Add('|---|---|---|---|---|---|---|')
            foreach ($r in $g.Group) {
                $L.Add('| ' + $r.Status + ' | ' + $r.Severity + ' | ' + (ConvertTo-PlMdText $r.Id) + ' | ' + (ConvertTo-PlMdText $r.Title) + ' | ' + (ConvertTo-PlMdText $r.Current) + ' | ' + (ConvertTo-PlMdText $r.Recommended) + ' | ' + (ConvertTo-PlMdText $r.Default) + ' |')
            }
            $L.Add('')
        }
    }
    $flagged = @($inv | Where-Object { $_.SevRank -ge 3 } | Sort-Object -Property @{ Expression = 'SevRank'; Descending = $true }, 'Kind', 'Name')
    if ($flagged.Count -gt 0) {
        $L.Add(('## Running and persistence items flagged Medium or higher ({0})' -f $flagged.Count)); $L.Add('')
        $L.Add('| Severity | Kind | Name | Origin | Path or command | Reasons |'); $L.Add('|---|---|---|---|---|---|')
        foreach ($i in $flagged) {
            $L.Add('| ' + $i.Severity + ' | ' + (ConvertTo-PlMdText $i.Kind) + ' | ' + (ConvertTo-PlMdText $i.Name) + ' | ' + (ConvertTo-PlMdText $i.Origin) + ' | ' + (ConvertTo-PlMdText (Get-PlReportItemPlace -Item $i)) + ' | ' + (ConvertTo-PlMdText $i.Reasons) + ' |')
        }
        $L.Add('')
    }
    if ($f.Full) {
        $nd = @($inv | Where-Object { $_.NonDefault })
        if ($nd.Count -gt 0) {
            $L.Add(('## Not default Windows ({0} items)' -f $nd.Count)); $L.Add('')
            foreach ($g in @($nd | Group-Object -Property Kind | Sort-Object -Property Name)) {
                $L.Add(('### {0} ({1})' -f (ConvertTo-PlMdText $g.Name), $g.Count)); $L.Add('')
                $L.Add('| Severity | Name | Origin | Publisher | State | Path |'); $L.Add('|---|---|---|---|---|---|')
                foreach ($i in @($g.Group | Sort-Object -Property @{ Expression = 'SevRank'; Descending = $true }, 'Name')) {
                    $L.Add('| ' + $i.Severity + ' | ' + (ConvertTo-PlMdText $i.Name) + ' | ' + (ConvertTo-PlMdText $i.Origin) + ' | ' + (ConvertTo-PlMdText (([string]$i.Publisher + ' ' + [string]$i.Company).Trim())) + ' | ' + (ConvertTo-PlMdText $i.State) + ' | ' + (ConvertTo-PlMdText $i.Path) + ' |')
                }
                $L.Add('')
            }
        }
    }
    else {
        foreach ($area in @($f.Areas)) {
            if ($area -eq 'AuditPolicy') { continue }
            $items = @($inv | Where-Object { [string](Get-PlField $_ 'Collector' '') -eq $area } | Sort-Object -Property @{ Expression = 'SevRank'; Descending = $true }, 'Kind', 'Name')
            $L.Add(('## {0} ({1} items)' -f (ConvertTo-PlMdText $script:PlReportAreas[$area]), $items.Count)); $L.Add('')
            $note = Get-PlReportAreaNote -Facts $f -Area $area -Count $items.Count
            if ($note) { $L.Add((ConvertTo-PlMdText $note)); $L.Add('') }
            if ($items.Count -eq 0) { continue }
            $L.Add('| Severity | Kind | Name | State | Origin | Path or command | Reasons |'); $L.Add('|---|---|---|---|---|---|---|')
            foreach ($i in $items) {
                $L.Add('| ' + $i.Severity + ' | ' + (ConvertTo-PlMdText $i.Kind) + ' | ' + (ConvertTo-PlMdText $i.Name) + ' | ' + (ConvertTo-PlMdText $i.State) + ' | ' + (ConvertTo-PlMdText $i.Origin) + ' | ' + (ConvertTo-PlMdText (Get-PlReportItemPlace -Item $i)) + ' | ' + (ConvertTo-PlMdText $i.Reasons) + ' |')
            }
            $L.Add('')
        }
    }
    $audit = @(Get-PlReportAuditRows -Inventory $inv)
    if ($audit.Count -gt 0 -or $f.AuditAsked) {
        $L.Add(('## Audit policy ({0} subcategories)' -f $audit.Count)); $L.Add('')
        $note = Get-PlReportAreaNote -Facts $f -Area 'AuditPolicy' -Count $audit.Count
        if ($note) { $L.Add((ConvertTo-PlMdText $note)); $L.Add('') }
        foreach ($g in @(Get-PlReportGroups -Rows $audit -Property 'Category')) {
            $L.Add('### ' + (ConvertTo-PlMdText $g.Name)); $L.Add('')
            $L.Add('| Subcategory | Records | Security log events | Check |'); $L.Add('|---|---|---|---|')
            foreach ($a in $g.Group) { $L.Add('| ' + (ConvertTo-PlMdText $a.Subcategory) + ' | ' + (ConvertTo-PlMdText $a.Setting) + ' | ' + (ConvertTo-PlMdText $a.EventIds) + ' | ' + (ConvertTo-PlMdText $a.Check) + ' |') }
            $L.Add('')
        }
    }
    $L.Add(('Generated by Palisade {0}. Results reflect local configuration at scan time; domain or MDM policy may change effective settings later.' -f $f.Version))
    return (($L -join "`n") + "`n")
}

function ConvertTo-PlReportText {
    <#
    .SYNOPSIS
        Writes a scan as a plain-text report, for an e-mail or a ticket: the facts, the findings with what to
        set, every check by category, flagged inventory items, every item of the chosen areas and the audit
        policy.
    .DESCRIPTION
        Characters that cannot be seen, line breaks inside a name and the control characters a terminal acts
        on are written out (ConvertTo-PlVisibleText), so the text shows what the PC holds and cannot rewrite a
        terminal it is printed in.
    .PARAMETER Scan
        The scan, as Select-PlReportScan returns it.
    #>
    param($Scan)
    $f = Get-PlReportFacts -Scan $Scan
    $results = @($Scan.Results | Sort-Object -Property 'StatusRank', @{ Expression = 'SevRank'; Descending = $true }, 'Id')
    $inv = @($Scan.Inventory | Where-Object { $null -ne $_ })
    $L = [System.Collections.Generic.List[string]]::new()
    $title = 'PALISADE SECURITY REPORT'
    $L.Add($title); $L.Add(('=' * $title.Length))
    $L.Add('Computer:   ' + (ConvertTo-PlVisibleText -Text $f.Computer))
    $L.Add('Windows:    ' + (ConvertTo-PlVisibleText -Text $f.Windows))
    $how = ' (elevated)'; if (-not $f.Elevated) { $how = ' (not elevated: checks that need it were not evaluated)' }
    $L.Add('Scanned:    ' + $f.Scanned + $how)
    if ($f.Rechecked) { $L.Add('Read again: ' + $f.Rechecked + ' (some rows show that later state)') }
    $L.Add('Palisade:   ' + $f.Version)
    $L.Add('Holds:      ' + $f.Scope)
    if (-not $f.InvRead) { $L.Add('Not read:   ' + $script:PlInvNotRead) }
    foreach ($u in $f.UnreadText) { $L.Add('Incomplete: ' + (ConvertTo-PlVisibleText -Text $u)) }
    $L.Add('')
    $c = Get-PlScanCounts -Results $results -IncludeBaseline:$f.WithBaseline
    $L.Add('SUMMARY'); $L.Add('-------')
    if ($results.Count -gt 0) {
        $L.Add(('{0}: {1}' -f $f.ScoreName, $f.Score))
        $vals = [System.Collections.Generic.List[string]]::new()
        foreach ($k in $c.Keys) { $vals.Add(('{0} {1}' -f $k, $c[$k])) }
        $L.Add(($vals -join ' | '))
    }
    else { $L.Add(('No check is in this report. It lists {0} inventory items.' -f $inv.Count)) }
    $bl = Get-PlReportBaseline -Full $f.Full -Results $results
    if ($null -ne $bl -and $null -ne $bl.Percent) { $L.Add(('{0}: {1}% ({2} of {3} evaluated settings compliant)' -f $bl.Name, $bl.Percent, $bl.Pass, $bl.Total)) }
    if ($f.BaselineNote) { $L.Add($f.BaselineNote) }
    $L.Add('')
    if ($results.Count -gt 0) {
        $fails = @($results | Where-Object { $_.Status -in @('Fail', 'Warn', 'Error') -and ($f.WithBaseline -or [string]$_.Category -ne 'MSB') })
        $h = ('FINDINGS TO ACT ON ({0})' -f $fails.Count); $L.Add($h); $L.Add(('-' * $h.Length))
        foreach ($r in $fails) {
            $L.Add(('[{0}] [{1}] {2}  {3}' -f $r.Status, $r.Severity, $r.Id, (ConvertTo-PlVisibleText -Text ([string]$r.Title))))
            $L.Add('    Current:     ' + (ConvertTo-PlVisibleText -Text ([string]$r.Current)))
            if ($r.Recommended) { $L.Add('    Recommended: ' + (ConvertTo-PlVisibleText -Text ([string]$r.Recommended))) }
            if ($r.Risk) { $L.Add('    Why:         ' + (ConvertTo-PlVisibleText -Text ([string]$r.Risk))) }
        }
        if ($fails.Count -eq 0) { $L.Add('None.') }
        $L.Add('')
        $h = ('ALL CHECKS ({0})' -f $results.Count); $L.Add($h); $L.Add(('-' * $h.Length))
        foreach ($g in @(Get-PlReportGroups -Rows $results -Property 'CategoryName')) {
            $L.Add(('{0} ({1})' -f $g.Name, $g.Count))
            foreach ($r in $g.Group) {
                $L.Add(('  {0,-10} {1,-9} {2,-16} {3}: {4}' -f $r.Status, $r.Severity, $r.Id, (ConvertTo-PlVisibleText -Text ([string]$r.Title)), (ConvertTo-PlVisibleText -Text ([string]$r.Current))))
            }
            $L.Add('')
        }
    }
    $flagged = @($inv | Where-Object { $_.SevRank -ge 3 } | Sort-Object -Property @{ Expression = 'SevRank'; Descending = $true }, 'Kind', 'Name')
    if ($flagged.Count -gt 0) {
        $h = ('RUNNING AND PERSISTENCE ITEMS FLAGGED MEDIUM OR HIGHER ({0})' -f $flagged.Count); $L.Add($h); $L.Add(('-' * $h.Length))
        foreach ($i in $flagged) {
            $L.Add(('[{0}] {1}: {2}' -f $i.Severity, $i.Kind, (ConvertTo-PlVisibleText -Text ([string]$i.Name))))
            $pc = Get-PlReportItemPlace -Item $i
            if ($pc) { $L.Add('    ' + (ConvertTo-PlVisibleText -Text $pc)) }
            if ($i.Reasons) { $L.Add('    Why: ' + (ConvertTo-PlVisibleText -Text ([string]$i.Reasons))) }
        }
        $L.Add('')
    }
    if (-not $f.Full) {
        foreach ($area in @($f.Areas)) {
            if ($area -eq 'AuditPolicy') { continue }
            $items = @($inv | Where-Object { [string](Get-PlField $_ 'Collector' '') -eq $area } | Sort-Object -Property @{ Expression = 'SevRank'; Descending = $true }, 'Kind', 'Name')
            $h = ('{0} ({1} ITEMS)' -f ([string]$script:PlReportAreas[$area]).ToUpperInvariant(), $items.Count); $L.Add($h); $L.Add(('-' * $h.Length))
            foreach ($i in $items) {
                $line = ('  {0,-8} {1}: {2}' -f $i.Severity, $i.Kind, (ConvertTo-PlVisibleText -Text ([string]$i.Name)))
                if ($i.State) { $line += ' [' + (ConvertTo-PlVisibleText -Text ([string]$i.State)) + ']' }
                $L.Add($line)
                $pc = Get-PlReportItemPlace -Item $i
                if ($pc) { $L.Add('           ' + (ConvertTo-PlVisibleText -Text $pc)) }
            }
            $note = Get-PlReportAreaNote -Facts $f -Area $area -Count $items.Count
            if ($note) { $L.Add((ConvertTo-PlVisibleText -Text $note)) }
            $L.Add('')
        }
    }
    $audit = @(Get-PlReportAuditRows -Inventory $inv)
    if ($audit.Count -gt 0 -or $f.AuditAsked) {
        $h = ('AUDIT POLICY ({0} SUBCATEGORIES)' -f $audit.Count); $L.Add($h); $L.Add(('-' * $h.Length))
        $note = Get-PlReportAreaNote -Facts $f -Area 'AuditPolicy' -Count $audit.Count
        if ($note) { $L.Add((ConvertTo-PlVisibleText -Text $note)); $L.Add('') }
        foreach ($g in @(Get-PlReportGroups -Rows $audit -Property 'Category')) {
            $L.Add($g.Name)
            foreach ($a in $g.Group) {
                $ev = $a.EventIds; if (-not $ev) { $ev = '(no events listed by Microsoft)' }
                $L.Add(('  {0,-42} {1,-20} {2}' -f $a.Subcategory, $a.Setting, $ev))
            }
            $L.Add('')
        }
    }
    $L.Add(('Generated by Palisade {0}. Results reflect local configuration at scan time; domain or MDM policy may change effective settings later.' -f $f.Version))
    return (($L -join "`r`n") + "`r`n")
}

function Export-PlReport {
    <#
    .SYNOPSIS
        Writes a report of a scan in one or more formats and returns the paths of the files written.
    .DESCRIPTION
        One file per format, named BasePath plus the extension of the format ($script:PlReportFormats). CSV
        also writes the inventory (-inventory.csv) and the audit policy (-auditpolicy.csv) when the report
        holds them. Only the parts of Scope go in (Select-PlReportScan): the full report when it is not given.
    .PARAMETER Scan
        The scan.
    .PARAMETER BasePath
        Path of the files without the extension.
    .PARAMETER Formats
        Names of $script:PlReportFormats; Html, Csv and Json when none is given.
    .PARAMETER Scope
        From Resolve-PlReportScope.
    #>
    param($Scan, [string]$BasePath, [string[]]$Formats, $Scope)
    if ($null -eq $Scope) { $Scope = Resolve-PlReportScope -Names @() }
    $fmts = @($Formats | Where-Object { $_ })
    if ($fmts.Count -eq 0) { $fmts = $script:PlReportDefaultFormats }
    $sel = Select-PlReportScan -Scan $Scan -Scope $Scope
    $written = [System.Collections.Generic.List[string]]::new()
    foreach ($k in $script:PlReportFormats.Keys) {
        $asked = $false
        foreach ($x in $fmts) { if ([string]::Equals([string]$x, [string]$k, [StringComparison]::OrdinalIgnoreCase)) { $asked = $true } }
        if (-not $asked) { continue }
        foreach ($w in @(Export-PlScanReport -Scan $sel -Path ($BasePath + $script:PlReportFormats[$k]) -Format $k)) { $written.Add([string]$w) }
    }
    return $written.ToArray()
}

function Export-PlScanReport {
    <#
    .SYNOPSIS
        Writes a scan as an HTML, Markdown, text, CSV or JSON report and returns the paths of the files written.
    .PARAMETER Scan
        The scan to report.
    .PARAMETER Path
        Report file to write.
    .PARAMETER Format
        Html, Markdown, Text, Csv or Json. Csv writes the inventory and the audit policy to files of their own.
    #>
    param($Scan, [string]$Path, [ValidateSet('Html', 'Markdown', 'Text', 'Csv', 'Json')][string]$Format = 'Html')
    $results = @($Scan.Results | Sort-Object -Property 'StatusRank', @{ Expression = 'SevRank'; Descending = $true }, 'Id')
    $audit = @(Get-PlReportAuditRows -Inventory @($Scan.Inventory))
    if ($Format -eq 'Markdown') {
        [System.IO.File]::WriteAllText($Path, (ConvertTo-PlReportMarkdown -Scan $Scan), $script:Pl.Utf8NoBom)
        return $Path
    }
    if ($Format -eq 'Text') {
        # With a byte order mark, so Notepad and a mail program read the names of the PC as UTF-8.
        [System.IO.File]::WriteAllText($Path, (ConvertTo-PlReportText -Scan $Scan), (New-Object System.Text.UTF8Encoding($true)))
        return $Path
    }
    if ($Format -eq 'Csv') {
        $Path
        $cols = @('Status', 'Severity', 'Id', 'CategoryName', 'Title', 'Current', 'Recommended', 'Default', 'DefaultState', 'Impact', 'Reboot', 'Profiles', 'Toggle', 'Attack', 'Risk', 'Does', 'SideEffects', 'EffBasis', 'Detail', 'Basis', 'References')
        $rows = @($results | Select-Object -Property Status, Severity, Id, CategoryName, Title, Current, Recommended, Default, DefaultState, Impact, Reboot, Profiles, Toggle, Attack, Risk, Does, SideEffects, EffBasis, Detail, Basis, @{ n = 'References'; e = { @($_.Refs) -join ' ' } })
        Export-PlCsv -Rows $rows -Columns $cols -Path $Path
        $inv = @(@($Scan.Inventory) | Where-Object { $null -ne $_ })
        if ($inv.Count -gt 0) {
            $invPath = [System.IO.Path]::ChangeExtension($Path, $null).TrimEnd('.') + '-inventory.csv'
            $invCols = @('Severity', 'Score', 'Kind', 'Name', 'Origin', 'Publisher', 'Company', 'PathClass', 'NonDefault', 'State', 'User', 'Path', 'Command', 'Payload', 'Location', 'Reasons', 'FindingText', 'Detail')
            Export-PlCsv -Rows @($inv | Sort-Object -Property @{ Expression = 'SevRank'; Descending = $true }, 'Kind', 'Name') -Columns $invCols -Path $invPath
            $invPath
        }
        if ($audit.Count -gt 0) {
            $audPath = [System.IO.Path]::ChangeExtension($Path, $null).TrimEnd('.') + '-auditpolicy.csv'
            Export-PlCsv -Rows $audit -Columns @('Category', 'Subcategory', 'Setting', 'EventIds', 'Guid', 'Check') -Path $audPath
            $audPath
        }
        return
    }
    $facts = Get-PlReportFacts -Scan $Scan
    $showChecks = ($results.Count -gt 0 -or $facts.Full)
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
            counts    = (Get-PlScanCounts -Results $results -IncludeBaseline:$facts.WithBaseline)
            baseline  = (Get-PlReportBaseline -Full $facts.Full -Results $results)
            scope     = [ordered]@{ full = [bool]$facts.Full; label = [string]$facts.Scope; categories = @($facts.Categories); areas = @($facts.Areas) }
            auditPolicy = @(foreach ($a in $audit) { [ordered]@{ category = $a.Category; subcategory = $a.Subcategory; setting = $a.Setting; guid = $a.Guid; check = $a.Check; events = @(foreach ($e in @($a.Events)) { [ordered]@{ id = [int]$e.Id; type = [string]$e.Type; title = [string]$e.Title } }) } })
            results   = @($results | Select-Object Id, Category, Title, Severity, Status, Current, Recommended, Default, DefaultState, Impact, Reboot, Profiles, Toggle, AttackIds, Risk, Does, SideEffects, EffBasis, EffRefs, Detail, Basis, Refs, Targets)
            inventoryRead = [bool]$facts.InvRead
            inventoryErrors = $facts.Unread
            inventory = @(@($Scan.Inventory) | Where-Object { $null -ne $_ } | Select-Object Kind, Name, Severity, Score, Origin, Publisher, Company, PathClass, NonDefault, State, User, ProcessId, Path, Command, Payload, Location, Detail, ReasonList, Findings, Collector, Raw)
        }
        [System.IO.File]::WriteAllText($Path, (ConvertTo-PlJson -InputObject $doc), $script:Pl.Utf8NoBom)
        return $Path
    }
    $os = $Scan.Os
    $counts = Get-PlScanCounts -Results $results -IncludeBaseline:$facts.WithBaseline
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append('<!DOCTYPE html><html><head><meta charset="utf-8"><title>Palisade report - ' + (ConvertTo-PlHtml $os.ComputerName) + '</title><style>' + (Get-PlReportCss) + '</style></head><body>')
    [void]$sb.Append('<header><h1>Palisade security posture report</h1><div>' + (ConvertTo-PlHtml ('{0} | {1} {2} build {3}.{4} | {5} | scanned {6:yyyy-MM-dd HH:mm} | Palisade {7}' -f $os.ComputerName, $os.Caption, $os.DisplayVersion, $os.Build, $os.Ubr, $os.CurrentUser, $Scan.Started, $script:PlVersion)) + '</div></header><main>')
    if (-not $Scan.IsAdmin) { [void]$sb.Append('<p><b>Note:</b> this scan ran without elevation; checks marked NeedsAdmin were not evaluated and the inventory is partial.</p>') }
    if (-not $facts.Full) { [void]$sb.Append('<p><b>This report holds some parts of the scan only:</b> ' + (ConvertTo-PlHtml ($facts.Scope -replace '^Parts: ', '')) + '. The score and the counts are those of these parts.</p>') }
    $rc = Get-PlField $Scan 'Rechecked'
    if ($null -ne $rc) { [void]$sb.Append('<p><b>Note:</b> some checks were read again after the scan, last at ' + (ConvertTo-PlHtml ('{0:yyyy-MM-dd HH:mm}' -f [datetime]$rc)) + '; their rows show that later state.</p>') }
    [void]$sb.Append('<div class="cards">')
    $scoreText = 'n/a'; if ($null -ne $Scan.Score) { $scoreText = [string]$Scan.Score }
    if ($showChecks) { [void]$sb.Append('<div class="card"><b>' + $scoreText + '</b>' + (ConvertTo-PlHtml $facts.ScoreName) + '</div>') }
    $bl = Get-PlReportBaseline -Full $facts.Full -Results $results
    $blName = 'MS baseline'; if (-not $facts.Full) { $blName = 'MS baseline, these parts' }
    if ($null -ne $bl -and $null -ne $bl.Percent) { [void]$sb.Append('<div class="card"><b>' + $bl.Percent + '%</b>' + $blName + ' (' + $bl.Pass + ' of ' + $bl.Total + ')</div>') }
    if ($showChecks) { foreach ($k in $counts.Keys) { [void]$sb.Append('<div class="card"><b>' + $counts[$k] + '</b>' + (ConvertTo-PlHtml $k) + '</div>') } }
    if ($facts.InvRead -and -not $facts.Full -and @($facts.Areas).Count -gt 0) { [void]$sb.Append('<div class="card"><b>' + @(@($Scan.Inventory) | Where-Object { $null -ne $_ }).Count + '</b>Inventory items in these parts</div>') }
    $flagged = @(@($Scan.Inventory) | Where-Object { $_.SevRank -ge 3 })
    $flaggedText = 'not read'; if ($facts.InvRead) { $flaggedText = [string]$flagged.Count }
    [void]$sb.Append('<div class="card"><b>' + $flaggedText + '</b>Flagged items (Medium+)</div></div>')
    if (-not $facts.InvRead) { [void]$sb.Append('<p><b>Note:</b> ' + (ConvertTo-PlHtml $script:PlInvNotRead) + '</p>') }
    foreach ($u in $facts.UnreadText) { [void]$sb.Append('<p><b>Not read in full:</b> ' + (ConvertTo-PlHtml $u) + '</p>') }
    if ($showChecks) { [void]$sb.Append('<p class="muted">Posture score = severity-weighted share of evaluated checks that pass (Warn counts half; Info, N/A and unevaluated checks are excluded). It is a prioritization aid, not a compliance measurement.</p>') }
    if ($facts.BaselineNote) { [void]$sb.Append('<p class="muted">' + (ConvertTo-PlHtml $facts.BaselineNote) + '</p>') }

    $fails = @($results | Where-Object { $_.Status -in @('Fail', 'Warn', 'Error') -and ($facts.WithBaseline -or [string]$_.Category -ne 'MSB') })
    if ($showChecks) { [void]$sb.Append('<h2>Findings to act on (' + $fails.Count + ')</h2><table><tr><th>Status</th><th>Severity</th><th>Check</th><th>Current</th><th>Recommended</th><th>Why it matters</th><th>ATT&amp;CK</th></tr>') }
    foreach ($r in $fails) {
        [void]$sb.Append('<tr><td>' + (Get-PlPill $r.Status) + '</td><td>' + (Get-PlPill $r.Severity) + '</td><td><b>' + (ConvertTo-PlHtml $r.Id) + '</b><br>' + (ConvertTo-PlHtml $r.Title) + '</td><td>' + (ConvertTo-PlHtml $r.Current))
        if ($r.Detail) { [void]$sb.Append('<details><summary>Detail</summary><div class="mono">' + (ConvertTo-PlHtml $r.Detail) + '</div></details>') }
        [void]$sb.Append('</td><td>' + (ConvertTo-PlHtml $r.Recommended) + '</td><td>' + (ConvertTo-PlHtml $r.Risk))
        if ($r.ImpactNote) { [void]$sb.Append('<br><span class="muted">Impact (' + (ConvertTo-PlHtml $r.Impact) + '): ' + (ConvertTo-PlHtml $r.ImpactNote) + '</span>') }
        if ($r.SideEffects) { [void]$sb.Append('<br><span class="muted">Side effects of fixing: ' + (ConvertTo-PlHtml $r.SideEffects) + '</span>') }
        [void]$sb.Append('</td><td>' + (ConvertTo-PlHtml $r.Attack) + '</td></tr>')
    }
    if ($showChecks) { [void]$sb.Append('</table>') }

    if ($flagged.Count -gt 0) {
        [void]$sb.Append('<h2>Running and persistence items flagged Medium or higher (' + $flagged.Count + ')</h2><table><tr><th>Severity</th><th>Kind</th><th>Name</th><th>Origin</th><th>Path / command</th><th>Reasons</th></tr>')
        foreach ($i in @($flagged | Sort-Object -Property @{ Expression = 'SevRank'; Descending = $true }, 'Kind', 'Name')) {
            $pc = $i.Path; if ($i.Command) { $pc = $i.Command }
            [void]$sb.Append('<tr><td>' + (Get-PlPill $i.Severity) + '</td><td>' + (ConvertTo-PlHtml $i.Kind) + '</td><td>' + (ConvertTo-PlHtml $i.Name) + '<br><span class="muted">' + (ConvertTo-PlHtml $i.Location) + '</span></td><td>' + (ConvertTo-PlHtml $i.Origin) + '<br><span class="muted">' + (ConvertTo-PlHtml $i.Publisher) + '</span></td><td class="mono">' + (ConvertTo-PlHtml $pc) + '</td><td>' + (ConvertTo-PlHtml $i.Reasons) + '</td></tr>')
        }
        [void]$sb.Append('</table>')
    }

    if ($showChecks) { [void]$sb.Append('<h2>All checks (' + $results.Count + ')</h2>') }
    foreach ($g in @(Get-PlReportGroups -Rows $results -Property 'CategoryName')) {
        [void]$sb.Append('<details><summary>' + (ConvertTo-PlHtml $g.Name) + ' (' + $g.Count + ')</summary><table><tr><th>Status</th><th>Sev</th><th>ID</th><th>Title</th><th>Current</th><th>Recommended</th><th>Windows default</th><th>Vs default</th></tr>')
        foreach ($r in $g.Group) {
            [void]$sb.Append('<tr><td>' + (Get-PlPill $r.Status) + '</td><td>' + (ConvertTo-PlHtml $r.Severity) + '</td><td>' + (ConvertTo-PlHtml $r.Id) + '</td><td>' + (ConvertTo-PlHtml $r.Title) + '</td><td>' + (ConvertTo-PlHtml $r.Current) + '</td><td>' + (ConvertTo-PlHtml $r.Recommended) + '</td><td>' + (ConvertTo-PlHtml $r.Default) + '</td><td>' + (ConvertTo-PlHtml $r.DefaultState) + '</td></tr>')
        }
        [void]$sb.Append('</table></details>')
    }

    $nd = @(@($Scan.Inventory) | Where-Object { $null -ne $_ -and $_.NonDefault })
    if (-not $facts.Full) {
        # A report of some areas lists every item of each, not only those that are not default Windows.
        $nd = @()
        foreach ($area in @($facts.Areas)) {
            if ($area -eq 'AuditPolicy') { continue }
            $items = @(@($Scan.Inventory) | Where-Object { $null -ne $_ -and [string](Get-PlField $_ 'Collector' '') -eq $area } | Sort-Object -Property @{ Expression = 'SevRank'; Descending = $true }, 'Kind', 'Name')
            [void]$sb.Append('<h2>' + (ConvertTo-PlHtml $script:PlReportAreas[$area]) + ' (' + $items.Count + ' items)</h2>')
            $note = Get-PlReportAreaNote -Facts $facts -Area $area -Count $items.Count
            if ($note) { [void]$sb.Append('<p class="muted">' + (ConvertTo-PlHtml $note) + '</p>') }
            if ($items.Count -eq 0) { continue }
            [void]$sb.Append('<table><tr><th>Severity</th><th>Kind</th><th>Name</th><th>State</th><th>Origin</th><th>Path / command</th><th>Reasons</th></tr>')
            foreach ($i in $items) {
                $pc = $i.Path; if ($i.Command) { $pc = $i.Command }
                [void]$sb.Append('<tr><td>' + (Get-PlPill $i.Severity) + '</td><td>' + (ConvertTo-PlHtml $i.Kind) + '</td><td>' + (ConvertTo-PlHtml $i.Name) + '<br><span class="muted">' + (ConvertTo-PlHtml $i.Location) + '</span></td><td>' + (ConvertTo-PlHtml $i.State) + '</td><td>' + (ConvertTo-PlHtml $i.Origin) + '</td><td class="mono">' + (ConvertTo-PlHtml $pc) + '</td><td>' + (ConvertTo-PlHtml $i.Reasons) + '</td></tr>')
            }
            [void]$sb.Append('</table>')
        }
    }
    if ($audit.Count -gt 0 -or $facts.AuditAsked) {
        [void]$sb.Append('<h2>Audit policy (' + $audit.Count + ' subcategories)</h2>')
        $note = Get-PlReportAreaNote -Facts $facts -Area 'AuditPolicy' -Count $audit.Count
        if ($note) { [void]$sb.Append('<p class="muted">' + (ConvertTo-PlHtml $note) + '</p>') }
        if ($audit.Count -gt 0) { [void]$sb.Append('<p class="muted">What each subcategory records now, and the events it writes to the Security log.</p>') }
        foreach ($g in @(Get-PlReportGroups -Rows $audit -Property 'Category')) {
            [void]$sb.Append('<details open><summary>' + (ConvertTo-PlHtml $g.Name) + '</summary><table><tr><th>Subcategory</th><th>Records</th><th>Security log events</th><th>Check</th></tr>')
            foreach ($a in $g.Group) { [void]$sb.Append('<tr><td>' + (ConvertTo-PlHtml $a.Subcategory) + '</td><td>' + (ConvertTo-PlHtml $a.Setting) + '</td><td>' + (ConvertTo-PlHtml $a.EventIds) + '</td><td>' + (ConvertTo-PlHtml $a.Check) + '</td></tr>') }
            [void]$sb.Append('</table></details>')
        }
    }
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
    return $Path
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
    $sb = [System.Text.StringBuilder]::new()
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
    [void]$sb.Append('</table><p class="muted">Every row whose message does not say otherwise is also in the hash-chained journal of the PC it was made on (%ProgramData%\Palisade\changes.jsonl there) and in the .jsonl file saved next to this report. To roll back, open Palisade, go to Changes, select this batch and choose Restore, or load the .jsonl file with "Open change file".</p></main></body></html>')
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
    $rows = [System.Collections.Generic.List[object]]::new()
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
    $sb = [System.Text.StringBuilder]::new()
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
        Returns what this copy of Palisade is and where it runs: version, build, copyright, license, website,
        contact, where to send feedback and GitHub, the script file and its SHA-256, PowerShell, Windows,
        elevation, what is inside, and where the data is kept.
    .DESCRIPTION
        Reads only and creates nothing. Sha256 is the hash of the script file taken when Palisade started
        (StartSha256) or, without one, taken now; FileNote says so when the file on disk no longer has that
        hash, because the facts then describe the copy that is running and not the file. A file signed for the
        AllSigned execution policy has another hash than the release: UnsignedSha256 is the hash without the
        signature block, the one in SHA256SUMS, and Signature says who signed it and whether Windows trusts it. The data folder is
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
    $unsigned = ''
    $signature = ''
    if (-not $ScriptPath) { $note = 'Not started from a file, so there is no file to name or hash.' }
    else {
        $now = ''
        try {
            if (Test-Path -LiteralPath $ScriptPath -PathType Leaf) {
                $now = Get-PlFileSha256 -Path $ScriptPath
                $unsigned = Get-PlUnsignedScriptSha256 -Path $ScriptPath
            }
        }
        catch { $note = 'The file could not be read: ' + $_.Exception.Message }
        if ($unsigned -and $script:Pl.IsWindows) {
            try {
                $s = Get-AuthenticodeSignature -LiteralPath $ScriptPath -ErrorAction Stop
                $who = 'no signer'
                if ($s.SignerCertificate) { $who = [string]$s.SignerCertificate.Subject }
                $signature = ('{0}, {1}' -f $s.Status, (ConvertTo-PlVisibleText -Text $who))
            }
            catch { $signature = 'could not be read: ' + $_.Exception.Message }
        }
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
    $log = [string]$script:Pl.LogPath
    if (-not $root) {
        # No data folder was prepared (-About prepares none): name the one this session would use, and the log
        # a session started today writes (Initialize-PlDataDir), even when neither exists yet.
        $root = [string](Get-PlDataRoot)
        if ($root) {
            $journal = Join-Path $root 'changes.jsonl'
            $reports = Join-Path $root 'Reports'
            $log = Join-Path (Join-Path $root 'Logs') ('palisade-' + (Get-Date -Format 'yyyyMMdd') + '.log')
        }
    }
    return [pscustomobject]@{
        Name         = $script:PlToolName
        Version      = $script:PlVersion
        Build        = $build
        Copyright    = ('(c) {0} {1}' -f $script:PlCopyrightYear, $script:PlCompany)
        License      = $script:PlLicense
        Website      = $script:PlWebsite
        Contact      = $script:PlContact
        Feedback     = $script:PlFeedback
        GitHub       = $script:PlRepository
        File         = (ConvertTo-PlVisibleText -Text ([string]$ScriptPath))
        Sha256       = [string]$sha
        FileNote     = $note
        UnsignedSha256 = $unsigned
        Signature    = $signature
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
        Log          = (ConvertTo-PlVisibleText -Text $log)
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
    $release = ''
    if ([string]$Info.UnsignedSha256) { $release = ('Without the signature block the file has SHA-256 {0}, to compare with the release' -f $Info.UnsignedSha256) }
    # Copyright, license, and where to find the company, write to it and find the project come first, in the order and words of the
    # About of the AIP Linux Control Panel.
    $facts = @(
        [pscustomobject]@{ K = 'Copyright'; V = [string]$Info.Copyright }
        [pscustomobject]@{ K = 'License'; V = [string]$Info.License }
        [pscustomobject]@{ K = 'Website'; V = [string]$Info.Website }
        [pscustomobject]@{ K = 'Contact'; V = [string]$Info.Contact }
        [pscustomobject]@{ K = 'Feedback'; V = [string]$Info.Feedback }
        [pscustomobject]@{ K = 'GitHub'; V = [string]$Info.GitHub }
        [pscustomobject]@{ K = 'File'; V = [string]$Info.File }
        [pscustomobject]@{ K = 'SHA-256'; V = [string]$Info.Sha256 }
        [pscustomobject]@{ K = 'Note'; V = [string]$Info.FileNote }
        [pscustomobject]@{ K = 'Signature'; V = [string]$Info.Signature }
        [pscustomobject]@{ K = ''; V = $release }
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
    $sb = [System.Text.StringBuilder]::new()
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
