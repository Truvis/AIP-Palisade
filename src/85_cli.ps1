#region ---------------------------------------------------------------- Command line
# Everything the window can do has a command-line form. Changes always follow the same path as in the
# window: build a plan, show the preview (before -> after, side effects, notes), then apply only with
# -Apply after confirmation, verify each change by reading it back, and journal every attempt.
#
#   Window                                   Command line
#   Scan / Export report                     -NoGui (alias -Scan) [-OutputPath] [-SkipInventory] [-Check ids]
#                                            [-ReportFormat formats] [-ReportSection parts]
#   Profile list, Preview changes            -ListProfiles, -Profile <name | id | file.json> [-Apply]
#   Load profile file                        -Profile C:\path\file.json
#   Harden selected / Revert to defaults     -Check <ids> [-Mode Recommended | Default | Off] [-Apply]
#   Hardened boxes, Review and apply         -Check <ids> [-Mode Recommended | Default | Off] [-Apply], one run per mode
#   Save selection as profile                -SaveProfile <file.json> -Check <ids> [-Mode] [-ProfileName] [-ProfileDescription]
#   Quick hardening switches                 -ListToggles, -Toggle <label> / -ToggleOff <label> [-Apply]
#   Running & persistence actions            -ListInventory, -InventoryAction 'key=action' [-Apply]
#   Change journal, restore, replay          -Journal, -Restore / -Replay [-Batch ids | last | all] [-JournalPath] [-Apply]
#   Export selected entries                  -ExportJournal <file.jsonl> [-Batch] [-JournalPath]
#   Allow untrusted entries                  -AllowUntrusted
#   Ticking and unticking in the review      -Include / -Exclude <check ids | plan keys | *>
#   System Restore point option              -RestorePoint
#   Snapshots                                -Snapshot <file>, -CompareTo <file> [-OutputPath]
#   Catalog export                           -ListChecks [-Format] [-OutputPath]
#   About                                    -About

function Write-PlCliError {
    <#
    .SYNOPSIS
        Writes a command-line error to the error stream of the console without stopping the script.
    .PARAMETER Message
        Error text.
    #>
    param([string]$Message)
    # An error can quote a name from a profile, a change file or the system.
    $Host.UI.WriteErrorLine('Palisade: ' + (ConvertTo-PlVisibleText -Text $Message -KeepLines))
}

function ConvertTo-PlPsLiteral {
    <#
    .SYNOPSIS
        Writes a parameter value as PowerShell source that gives the same value back.
    .DESCRIPTION
        Pure. A switch or a boolean becomes $true or $false, a whole number stays a number, a list becomes
        @(...), and anything else a single-quoted string. PowerShell takes the typographic single quotes
        (U+2018 to U+201B) for quotes as well, so each is doubled like the ASCII one.
    .PARAMETER Value
        The value, as $PSBoundParameters holds it.
    #>
    param($Value)
    if ($null -eq $Value) { return '$null' }
    if ($Value -is [System.Management.Automation.SwitchParameter]) { $Value = $Value.IsPresent }
    if ($Value -is [bool]) {
        if ($Value) { return '$true' }
        return '$false'
    }
    if ($Value -is [int] -or $Value -is [long]) { return ([string]$Value) }
    if ($Value -is [array]) { return ('@(' + ((@($Value) | ForEach-Object { ConvertTo-PlPsLiteral -Value $_ }) -join ', ') + ')') }
    $quotes = '[''' + [char]0x2018 + [char]0x2019 + [char]0x201A + [char]0x201B + ']'
    return ("'" + [regex]::Replace([string]$Value, $quotes, '$0$0') + "'")
}

function Get-PlRelaunchCommand {
    <#
    .SYNOPSIS
        Returns the PowerShell command that runs a script file again with the same parameters and ends with
        its exit code.
    .DESCRIPTION
        Pure. For the restart of the command-line modes in the 64-bit PowerShell: given as -Command, each value
        reaches the script as it was bound, which a -File command line does not promise (quotes, and
        -Confirm:$false, which Windows PowerShell 5.1 cannot take after -File). Common parameters such as
        -WhatIf and -Confirm are passed on too.
    .PARAMETER Path
        The script file.
    .PARAMETER Bound
        The parameters it was given ($PSBoundParameters).
    #>
    param([string]$Path, [hashtable]$Bound)
    $pairs = @(@($Bound.Keys) | Sort-Object | ForEach-Object { '{0} = {1}' -f (ConvertTo-PlPsLiteral -Value ([string]$_)), (ConvertTo-PlPsLiteral -Value $Bound[$_]) })
    return ('$p = @{ ' + ($pairs -join '; ') + ' }; & ' + (ConvertTo-PlPsLiteral -Value $Path) + ' @p; exit $LASTEXITCODE')
}

function ConvertTo-PlCommandLineArgument {
    <#
    .SYNOPSIS
        Quotes one argument for a Windows command line, so that the program reads it back exactly.
    .DESCRIPTION
        Pure. The rules of CommandLineToArgvW, which .NET and PowerShell follow: inside double quotes a quote
        is written \", and backslashes are doubled only where a quote follows them, the closing one included.
        An argument with no space, tab or quote is left as it is.
    .PARAMETER Text
        The argument.
    #>
    param([string]$Text)
    if ($Text -ne '' -and $Text -notmatch '[\s"]') { return $Text }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $bs = 0
    foreach ($c in $Text.ToCharArray()) {
        if ($c -eq [char]92) { $bs++; continue }
        if ($c -eq [char]34) { [void]$sb.Append(('\' * (2 * $bs + 1)) + '"'); $bs = 0; continue }
        if ($bs -gt 0) { [void]$sb.Append('\' * $bs); $bs = 0 }
        [void]$sb.Append($c)
    }
    [void]$sb.Append(('\' * (2 * $bs)) + '"')
    return $sb.ToString()
}

function Invoke-PlPowerShellCommand {
    <#
    .SYNOPSIS
        Runs a command in another PowerShell, with this process's console and streams, and returns its exit
        code.
    .DESCRIPTION
        The command goes as -Command, quoted as one argument. -EncodedCommand would keep it out of the command
        line too, but Windows PowerShell then writes its error and progress streams as CLIXML wherever they are
        redirected, as a management tool does. The process is started directly: Windows PowerShell 5.1 does not
        quote a double quote inside an argument it passes to a program.
    .PARAMETER Exe
        The PowerShell to start.
    .PARAMETER Command
        The command.
    .PARAMETER NonInteractive
        Start it with -NonInteractive, as this PowerShell was: a question then ends with an error and does not wait
        for an answer nobody gives.
    #>
    param([string]$Exe, [string]$Command, [switch]$NonInteractive)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = '-NoProfile -ExecutionPolicy Bypass '
    if ($NonInteractive) { $psi.Arguments += '-NonInteractive ' }
    $psi.Arguments += ('-Command ' + (ConvertTo-PlCommandLineArgument -Text $Command))
    $psi.UseShellExecute = $false
    $p = [System.Diagnostics.Process]::Start($psi)
    try {
        $p.WaitForExit()
        return $p.ExitCode
    }
    finally { $p.Dispose() }
}

function Find-PlByKey {
    <#
    .SYNOPSIS
        Returns the rows a key names: the rows with exactly that key, or, for a key copied from a list where
        hidden characters are written out (<U+202E>), the rows whose key is shown that way.
    .DESCRIPTION
        Pure. Lists and CSV files show keys with hidden characters written out, and that text is what gets
        copied to the command line. Two different keys can read alike there (one holds the character, another
        the nine letters "<U+202E>"); the text then does not say which is meant, and nothing is returned,
        also when one of the two matches it letter for letter. Rows are written to the output one by one:
        wrap the call in @( ).
    .PARAMETER Rows
        Objects with a Key property: plan items or inventory action rows.
    .PARAMETER Text
        The key as typed.
    #>
    param([object[]]$Rows, [string]$Text)
    $exact = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Rows)) {
        if ($null -ne $r -and [string]::Equals([string]$r.Key, $Text, [StringComparison]::OrdinalIgnoreCase)) { $exact.Add($r) }
    }
    if (-not $Text -or $Text.IndexOf('<U+', [StringComparison]::OrdinalIgnoreCase) -lt 0) { return $exact.ToArray() }
    $shown = New-Object System.Collections.Generic.List[object]
    $keys = (New-PlMap)
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $k = [string]$r.Key
        if ([string]::Equals($k, $Text, [StringComparison]::OrdinalIgnoreCase)) { continue }
        if ([string]::Equals((ConvertTo-PlVisibleText -Text $k), $Text, [StringComparison]::OrdinalIgnoreCase)) { $shown.Add($r); $keys[$k.ToUpperInvariant()] = $true }
    }
    if ($shown.Count -eq 0) { return $exact.ToArray() }
    if ($exact.Count -gt 0 -or $keys.Count -ne 1) { return }
    return $shown.ToArray()
}

function Select-PlPlanItems {
    <#
    .SYNOPSIS
        Applies -Include and -Exclude to plan items the way ticking and unticking works in the review.
    .DESCRIPTION
        Pure. Entries match a plan item's check id or its key (case-insensitive), or '*' for every item. A key
        with hidden characters can also be given the way it is shown (<U+202E>), as long as that names one
        setting only (Find-PlByKey).
        General before specific, in four steps: -Exclude * unticks everything (Select none); -Include * ticks
        what Select all ticks (Test-PlItemBulkSelectable: rows held back for safety stay unticked); names in
        -Include tick their rows like a tick in the window, unless the plan ruled the row out
        (Test-PlItemApplicable), which is reported as refused; names in -Exclude untick their rows and so
        always win. '-Exclude * -Include A,B' therefore selects exactly A and B. An entry that fits no row as it is
        and holds commas is taken for a list: powershell.exe -File hands over A,B as one text (1.34.0). Returns
        Unmatched (names that fit nothing), Refused, and Unknown: the names in -Exclude that fit nothing and are
        neither a check nor a key, so what they were to keep out cannot be known.
    .PARAMETER Items
        Plan items.
    .PARAMETER Include
        Check ids, plan keys or '*' to tick.
    .PARAMETER Exclude
        Check ids, plan keys or '*' to untick.
    #>
    param([object[]]$Items, [string[]]$Include, [string[]]$Exclude)
    $unmatched = New-Object System.Collections.Generic.List[string]
    $refused = New-Object System.Collections.Generic.List[string]
    $unknown = New-Object System.Collections.Generic.List[string]
    $all = @($Items)
    $rowsOf = {
        param([string]$Name)
        foreach ($it in $all) { if ([string]::Equals([string]$it.CheckId, $Name, [StringComparison]::OrdinalIgnoreCase)) { $it } }
        Find-PlByKey -Rows $all -Text $Name
    }
    $names = {
        param([string[]]$List)
        foreach ($e in @($List)) {
            if ([string]$e -eq '') { continue }
            if ($e.IndexOf(',', [StringComparison]::Ordinal) -lt 0 -or @(& $rowsOf $e).Count -gt 0) { $e; continue }
            $e.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }
        }
    }
    $inc = @(& $names $Include)
    $exc = @(& $names $Exclude)
    if ($exc -contains '*') { foreach ($it in $all) { $it.Include = $false } }
    if ($inc -contains '*') { foreach ($it in $all) { if (Test-PlItemBulkSelectable $it) { $it.Include = $true } } }
    foreach ($pass in @(@{ List = $inc; Value = $true }, @{ List = $exc; Value = $false })) {
        foreach ($sel in $pass.List) {
            if ($sel -eq '*') { continue }
            $m = @(& $rowsOf ([string]$sel))
            if ($m.Count -eq 0) {
                $unmatched.Add([string]$sel)
                if (-not $pass.Value -and ([string]$sel).IndexOf('|', [StringComparison]::Ordinal) -lt 0 -and $null -eq (Get-PlCheckById ([string]$sel))) { $unknown.Add([string]$sel) }
                continue
            }
            foreach ($it in $m) {
                if ($pass.Value -and -not (Test-PlItemApplicable $it)) {
                    if (-not $refused.Contains([string]$sel)) { $refused.Add([string]$sel) }
                    continue
                }
                $it.Include = $pass.Value
            }
        }
    }
    return [pscustomobject]@{ Unmatched = $unmatched.ToArray(); Refused = $refused.ToArray(); Unknown = $unknown.ToArray() }
}

function Write-PlPlanPreview {
    <#
    .SYNOPSIS
        Prints a plan the way the review window shows it: ticked state, location, before -> after, notes and
        side effects of every ticked item.
    .PARAMETER Items
        Plan items.
    .PARAMETER Title
        Heading of the preview.
    #>
    param([object[]]$Items, [string]$Title)
    $on = @($Items | Where-Object { $_.Include })
    Write-Host ''
    Write-Host ('{0}: {1} change(s) planned, {2} ticked.' -f $Title, @($Items).Count, $on.Count)
    $shown = (New-PlMap)
    foreach ($it in @($Items)) {
        # [-] is a change the plan ruled out: it cannot be ticked, like the disabled box in the review window.
        $box = '[ ]'; if ($it.Include) { $box = '[x]' } elseif (-not (Test-PlItemApplicable $it)) { $box = '[-]' }
        $flags = @()
        if ($it.Reboot) { $flags += 'restart' }
        if (-not $it.Reversible) { $flags += 'not reversible' }
        if ([string]$it.Impact -and [string]$it.Impact -ne 'None') { $flags += ('impact ' + [string]$it.Impact) }
        $f = ''; if ($flags.Count) { $f = '  (' + ($flags -join ', ') + ')' }
        Write-Host (ConvertTo-PlVisibleText -Text ('{0} {1,-22} {2}' -f $box, [string]$it.CheckId, [string]$it.Location))
        Write-Host (ConvertTo-PlVisibleText -Text ('      {0} -> {1}{2}' -f [string]$it.BeforeText, [string]$it.AfterText, $f) -KeepLines)
        if ($it.Note) { Write-Host ('      Note: ' + (ConvertTo-PlVisibleText -Text ([string]$it.Note))) }
        if ($it.Include -and $it.SideEffects -and -not $shown.ContainsKey([string]$it.CheckId)) {
            $shown[[string]$it.CheckId] = $true
            Write-Host ('      Side effects: ' + (ConvertTo-PlVisibleText -Text ([string]$it.SideEffects)))
        }
    }
}

function Export-PlPlanCsv {
    <#
    .SYNOPSIS
        Saves a plan preview as CSV (one row per planned change) for review outside Palisade.
    .PARAMETER Items
        Plan items.
    .PARAMETER Path
        CSV file to write.
    #>
    param([object[]]$Items, [string]$Path)
    $cols = @('Include', 'Applicable', 'CheckId', 'Title', 'Action', 'Location', 'Before', 'After', 'Impact', 'Restart', 'Reversible', 'Note', 'SideEffects', 'Source', 'Key')
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($it in @($Items)) {
        if ($null -eq $it) { continue }
        $rows.Add([pscustomobject]@{
                Include = [bool]$it.Include; Applicable = [bool](Test-PlItemApplicable $it); CheckId = $it.CheckId; Title = $it.Title; Action = $it.Action
                Location = $it.Location; Before = $it.BeforeText; After = $it.AfterText; Impact = $it.Impact; Restart = [bool]$it.Reboot
                Reversible = [bool]$it.Reversible; Note = $it.Note; SideEffects = $it.SideEffects; Source = $it.Source; Key = $it.Key
            })
    }
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    # An empty plan (everything already passes) still gets a file with the header row: Export-PlCsv writes it.
    Export-PlCsv -Rows $rows.ToArray() -Columns $cols -Path $Path
}

function Select-PlJournalRecords {
    <#
    .SYNOPSIS
        Picks journal records by batch id, entry id, 'last' or 'all' (the -Batch parameter).
    .DESCRIPTION
        Pure. An id matches a batch or an entry when it equals it or is a prefix of 8 or more characters;
        a prefix that fits more than one batch or entry is an error, as is an id that fits nothing.
    .PARAMETER Records
        Journal records as returned by Read-PlJournal.
    .PARAMETER Batch
        Batch ids, entry ids, 'last' or 'all'. Empty means 'last'.
    #>
    param([object[]]$Records, [string[]]$Batch)
    $sel = @($Batch | Where-Object { [string]$_ -ne '' } | ForEach-Object { ([string]$_).Split(',') } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($sel.Count -eq 0) { $sel = @('last') }
    $recs = @($Records)
    $picked = New-Object System.Collections.Generic.List[object]
    $have = (New-PlMap)
    $allBatches = $null
    foreach ($s in $sel) {
        $found = @()
        if ($s -eq 'all') { $found = $recs }
        elseif ($s -eq 'last') {
            $latest = @(Get-PlJournalBatches -Records $recs) | Select-Object -First 1
            if ($null -eq $latest) { throw 'The journal has no entries.' }
            $found = @($latest.Records)
        }
        else {
            if ($s.Length -lt 8) { throw "'$s' is too short: give at least 8 characters of a batch or entry id." }
            # The distinct batch ids are listed once, in linear time, whatever the number of selectors.
            if ($null -eq $allBatches) { $allBatches = Get-PlUniqueStrings @(foreach ($r in $recs) { [string]$r.Entry.batch }) }
            $batches = @($allBatches | Where-Object { $_.StartsWith($s, [StringComparison]::OrdinalIgnoreCase) })
            $entries = @($recs | Where-Object { ([string]$_.Entry.id).StartsWith($s, [StringComparison]::OrdinalIgnoreCase) })
            # Batch and entry ids are separate GUIDs, so a prefix can fit a batch and an entry of another batch.
            if (($batches.Count + $entries.Count) -gt 1) { throw "'$s' matches more than one batch or entry; give more characters." }
            if ($batches.Count -eq 1) { $found = @($recs | Where-Object { [string]$_.Entry.batch -eq $batches[0] }) }
            elseif ($entries.Count -eq 1) { $found = $entries }
            else { throw "No journal batch or entry starts with '$s'." }
        }
        foreach ($r in $found) {
            $k = [string]$r.Entry.id
            if ($have.ContainsKey($k)) { continue }
            $have[$k] = $true
            $picked.Add($r)
        }
    }
    return $picked.ToArray()
}

function Get-PlInventoryActionRows {
    <#
    .SYNOPSIS
        Lists every inventory item action with the stable 'key=action' string -InventoryAction accepts.
    .DESCRIPTION
        Pure. The key is the target key of the setting the action changes (for example Service|SPOOLER or
        Registry|HKLM\...\RUN|NAME), so it stays the same from one scan to the next. Spec is the text to
        show and to copy: hidden characters in a name are written out, and Resolve-PlInventoryActionSpec
        accepts it that way.
    .PARAMETER Inventory
        Inventory items from Get-PlInventory.
    #>
    param([object[]]$Inventory)
    $rows = foreach ($i in @($Inventory)) {
        foreach ($a in @($i.Actions)) {
            if ($null -eq $a -or $null -eq $a.Target) { continue }
            $key = Get-PlTargetKey $a.Target
            [pscustomobject]@{
                Severity = [string]$i.Severity; SevRank = [int]$i.SevRank; Kind = [string]$i.Kind; Name = [string]$i.Name
                Action = [string]$a.Label; Key = $key; Spec = (ConvertTo-PlVisibleText -Text ($key + '=' + [string]$a.Label)); NonDefault = [bool]$i.NonDefault
                Reasons = [string]$i.Reasons; ActionObject = $a
            }
        }
    }
    return @($rows | Sort-Object -Property @{ Expression = 'SevRank'; Descending = $true }, 'Kind', 'Name', 'Action')
}

function Get-PlOverwriteProblem {
    <#
    .SYNOPSIS
        Says which file a run would write over although it reads it, or returns an empty text.
    .DESCRIPTION
        Pure. -Profile mine.json -OutputPath mine.json replaced the profile with the table of its plan, and with
        -JournalPath the change file that a restore was to be made from (1.35.0, R-521). The export of a journal
        has a check of its own that also sees through links (Export-PlJournalSlice).
    .PARAMETER Write
        The files that are written: parameter name to full path.
    .PARAMETER Read
        The files that are read, in the same form. A value that is no full path (the name of a profile) is left out.
    #>
    param($Write, $Read)
    foreach ($w in @($Write.Keys | Sort-Object)) {
        foreach ($r in @($Read.Keys | Sort-Object)) {
            if (-not [System.IO.Path]::IsPathRooted([string]$Read[$r])) { continue }
            if ([string]::Equals([System.IO.Path]::GetFullPath([string]$Write[$w]), [System.IO.Path]::GetFullPath([string]$Read[$r]), [StringComparison]::OrdinalIgnoreCase)) {
                return ('{0} and {1} are the same file, {2}: it would be replaced. Give another file to write.' -f $w, $r, $Write[$w])
            }
        }
    }
    return ''
}

function Test-PlOutputPlace {
    <#
    .SYNOPSIS
        Tries whether a file or folder can be written, and returns why not, or an empty text.
    .DESCRIPTION
        Makes the folder when it is missing. A file that exists is opened for writing and left as it is; for a new
        one, and for a folder, a file is made that Windows deletes when it is closed (FileOptions.DeleteOnClose).
        Trying is the only sure answer: rights, a read-only share, controlled folder access and an open file all count.
    .PARAMETER Path
        Full path of the file or folder.
    .PARAMETER Folder
        The path is a folder that files are written to.
    #>
    param([string]$Path, [switch]$Folder)
    try {
        $dir = $Path
        if (-not $Folder) { $dir = [System.IO.Path]::GetDirectoryName($Path) }
        if ($dir -and -not (Test-Path -LiteralPath $dir -PathType Container)) { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null }
        $file = $Path
        if ($Folder) { $file = Join-Path $Path ('palisade-' + [guid]::NewGuid().ToString('N') + '.tmp') }
        if ([System.IO.File]::Exists($file)) { [System.IO.File]::Open($file, 'Open', 'Write', 'ReadWrite, Delete').Dispose() }
        else { [System.IO.FileStream]::new($file, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None, 16, [System.IO.FileOptions]::DeleteOnClose).Dispose() }
        return ''
    }
    catch { return [string]$_.Exception.GetBaseException().Message }
}

function Resolve-PlInventoryActionSpec {
    <#
    .SYNOPSIS
        Turns 'key=action' strings into inventory actions; the action may be left out when only one exists.
    .DESCRIPTION
        powershell.exe -File hands a list over as one text, 'A=x,B=y' (about_PowerShell_exe: with -File, arguments
        are strings). The other lists of Palisade are split at each comma; a key can hold one, so this text is only
        split where the next key begins, "Kind|", and only when it is no key as a whole (1.35.0, R-525).
    .PARAMETER Specs
        Strings such as 'Service|FOOSVC=Stop and disable service'.
    .PARAMETER Rows
        Rows from Get-PlInventoryActionRows.
    #>
    param([string[]]$Specs, [object[]]$Rows)
    $acts = New-Object System.Collections.Generic.List[object]
    $list = foreach ($s in @($Specs | Where-Object { [string]$_ -ne '' })) {
        $parts = @([regex]::Split($s, ',\s*(?=[A-Za-z]+\|)') | Where-Object { $_ })
        if ($parts.Count -gt 1 -and @(Find-PlByKey -Rows $Rows -Text $s).Count -eq 0) { $parts } else { $s }
    }
    foreach ($spec in @($list)) {
        $key = $spec; $label = ''
        # A key can contain '=' (a Run value named A=B), so the whole string is tried as a key first.
        $exact = @(Find-PlByKey -Rows $Rows -Text $spec)
        if ($exact.Count -eq 0) {
            $eq = $spec.LastIndexOf('=', [StringComparison]::Ordinal)
            if ($eq -gt 0) { $key = $spec.Substring(0, $eq); $label = $spec.Substring($eq + 1) }
        }
        # The key as it is, or as -ListInventory shows it (hidden characters written out).
        $m = @(Find-PlByKey -Rows $Rows -Text $key)
        if ($m.Count -eq 0) {
            $hint = ''
            if ($key.IndexOf('<U+', [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hint = ' If two items show this same key, their names differ in characters that are not visible: use the window for them.' }
            throw "No inventory item has the key '$key' (see -ListInventory).$hint"
        }
        if ($label) { $m = @($m | Where-Object { [string]::Equals($_.Action, $label, [StringComparison]::OrdinalIgnoreCase) }) }
        $labels = @($m | ForEach-Object { $_.Action } | Select-Object -Unique)
        if ($m.Count -eq 0) { throw "'$key' has no action '$label' (see -ListInventory)." }
        if ($labels.Count -gt 1) { throw ("'{0}' has several actions; add one: {1}" -f $key, ($labels -join ', ')) }
        $acts.Add($m[0].ActionObject)
    }
    return $acts.ToArray()
}

function Invoke-PlCliList {
    <#
    .SYNOPSIS
        -ListProfiles and -ListToggles: emits one object per profile or toggle.
    .PARAMETER Profiles
        List the profiles.
    .PARAMETER Toggles
        List the quick toggles.
    #>
    param([switch]$Profiles, [switch]$Toggles)
    if ($Profiles) {
        foreach ($p in @(Get-PlProfiles)) {
            # A profile file can come from somebody else: hidden characters in its texts are written out.
            $see = { param($x) ConvertTo-PlVisibleText -Text ([string]$x) }
            [pscustomobject]@{ Id = (& $see $p.Id); Name = (& $see $p.Name); Checks = $p.CheckCount; Source = (& $see $p.Source); Valid = $p.Valid; Description = (& $see $p.Description); Errors = (& $see (@($p.Errors) -join ' ')) }
        }
    }
    if ($Toggles) {
        $other = New-Object System.Collections.Generic.List[string]
        foreach ($c in @((Get-PlCatalog).checks | Where-Object { [string](Get-PlField $_ 'toggle' '') })) {
            # Windows 10 only: a switch of another Windows could do nothing here (1.36.0).
            if (Test-PlOtherWindows -Check $c) { $other.Add(('{0} ({1})' -f [string]$c.toggle, [string]$c.id)); continue }
            [pscustomobject]@{ Toggle = [string]$c.toggle; CheckId = [string]$c.id; Title = [string]$c.title; SideEffects = [string](Get-PlField $c 'effects' '') }
        }
        if ($other.Count -gt 0) { Write-Host ('Not listed, because this version of Windows does not have the setting: {0}.' -f ($other -join ', ')) }
    }
}

function Write-PlCliOtherWindows {
    <#
    .SYNOPSIS
        On Windows 10, warns about each check asked for by name whose setting only another Windows has (1.36.0).
    .DESCRIPTION
        The plan leaves such a check out, and without this "Nothing to apply" read as if the setting were in place.
    .PARAMETER Ids
        Check ids.
    #>
    param([string[]]$Ids)
    foreach ($id in $Ids) {
        $chk = Get-PlCheckById $id
        if (Test-PlOtherWindows -Check $chk) { Write-Warning ('{0} is left out. {1}' -f $id, [string](Test-PlApplies -Check $chk).Reason) }
    }
}

function Invoke-PlCliJournal {
    <#
    .SYNOPSIS
        -Journal lists batches; -ExportJournal writes the selected entries to a change file with reports.
    .PARAMETER JournalPath
        Change file to read instead of this PC's journal.
    .PARAMETER ExportPath
        Change file (.jsonl) to write; HTML and CSV reports are written next to it.
    .PARAMETER Batch
        Batch or entry ids, 'last' or 'all' (default all for an export).
    #>
    param([string]$JournalPath, [string]$ExportPath, [string[]]$Batch)
    # The reports of an export stand next to it, with the endings .html and .csv, and would replace it.
    if ($ExportPath -and @('.html', '.csv') -contains [System.IO.Path]::GetExtension($ExportPath).ToLowerInvariant()) {
        throw ('{0}: an export is a change file (.jsonl). Its report (.html) and table (.csv) are written next to it under the same name.' -f $ExportPath)
    }
    $j = Read-PlJournal -Path $JournalPath
    if (-not $j.Exists) {
        if ($ExportPath) { throw ('No journal at ' + $j.Path + ': nothing was exported.') }
        # A file that was named and is not there is a wrong name, not an empty journal: exit code 1, as for every
        # other input that is missing (1.35.0, R-526). A PC on which nothing was changed yet has no journal, and that
        # is no error.
        if ($JournalPath) { throw ('There is no change file at ' + $j.Path + '.') }
        Write-Warning ('No journal at ' + $j.Path)
        return
    }
    $integrity = 'intact'
    if (-not $j.ChainOk) { $integrity = ('HASH CHAIN BROKEN at line {0}: entries from that line on are untrusted' -f $j.FirstBadLine) }
    if (-not $j.OwnerTrusted) { $integrity += ('; its entries are untrusted, because ' + [string](Get-PlField $j 'Doubt' 'the file is not owned by Administrators or SYSTEM')) }
    $marked = @($j.Records | Where-Object { [string](Get-PlField $_.Entry 'untrustedSource' '') }).Count
    if ($marked) { $integrity += ('; {0} entries were exported from untrusted entries and stay untrusted' -f $marked) }
    Write-Host ('{0}: {1} entries, chain {2}.' -f $j.Path, $j.Count, $integrity)
    if ($ExportPath) {
        $sel = @($Batch | Where-Object { [string]$_ -ne '' })
        if ($sel.Count -eq 0) { $sel = @('all') }
        $recs = @(Select-PlJournalRecords -Records @($j.Records) -Batch $sel)
        Export-PlJournalSlice -Records $recs -Path $ExportPath
        $base = [System.IO.Path]::ChangeExtension($ExportPath, $null).TrimEnd('.')
        New-PlChangeReport -Records $recs -Path ($base + '.html') -Title 'Palisade change report (export)'
        Export-PlChangeCsv -Records $recs -Path ($base + '.csv')
        Write-Host ('Exported {0} entries to {1} (reports: {2}.html / .csv).' -f $recs.Count, $ExportPath, $base)
        return
    }
    foreach ($b in @(Get-PlJournalBatches -Records @($j.Records))) {
        [pscustomobject]@{
            Time = $b.Time; Batch = $b.Batch; Source = $b.Source; Action = $b.Action; Entries = $b.Count; Applied = $b.Applied
            NotEffective = $b.NotEffective; Failed = $b.Failed; Trusted = $b.Trusted; Computer = $b.Computer; User = $b.User
        }
    }
}

function New-PlCliPlan {
    <#
    .SYNOPSIS
        Builds the plan for the change the command line asked for (profile, checks, toggle, inventory
        actions, restore or replay) and returns it with a title and journal label.
    .PARAMETER Bound
        The script's bound parameters.
    #>
    param([hashtable]$Bound)
    $g = { param($n) $Bound[$n] }
    if (& $g 'Profile') {
        $rec = Find-PlProfile -Name ([string](& $g 'Profile'))
        if (-not $rec.Valid) { throw ("Profile '{0}' cannot be used: {1}" -f $rec.Name, (@($rec.Errors) -join ' ')) }
        if ($rec.Caution) { Write-Warning (ConvertTo-PlVisibleText -Text ([string]$rec.Caution)) }
        Write-Host (ConvertTo-PlVisibleText -Text ('Profile {0} ({1}): {2} checks. {3}' -f $rec.Name, $rec.Source, $rec.CheckCount, $rec.Description))
        return @{ Items = @(New-PlProfilePlan -Profile $rec); Title = ('Profile: ' + $rec.Name); Label = ($rec.Name + ' profile') }
    }
    if (& $g 'Check') {
        $ids = @(@(& $g 'Check') | ForEach-Object { ([string]$_).Split(',') } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $bad = @($ids | Where-Object { $null -eq (Get-PlCheckById $_) })
        if ($bad.Count) { throw ('Unknown check id(s): ' + ($bad -join ', ') + '. -ListChecks lists them.') }
        $mode = [string](& $g 'Mode'); if (-not $mode) { $mode = 'Recommended' }
        $ids = @($ids | ForEach-Object { [string](Get-PlCheckById $_).id })
        Write-PlCliOtherWindows -Ids $ids
        $label = @{ Recommended = 'Harden selected'; Default = 'Revert to defaults'; Off = 'Turn off' }[$mode]
        return @{ Items = @(New-PlPlan -CheckIds $ids -Mode $mode -Source ('Command line: ' + $label)); Title = $label; Label = $label }
    }
    foreach ($n in @('Toggle', 'ToggleOff')) {
        $t = [string](& $g $n)
        if (-not $t) { continue }
        $chk = @((Get-PlCatalog).checks | Where-Object { [string]::Equals([string](Get-PlField $_ 'toggle' ''), $t, [StringComparison]::OrdinalIgnoreCase) }) | Select-Object -First 1
        if ($null -eq $chk) { throw "Unknown toggle '$t'. -ListToggles lists them." }
        Write-PlCliOtherWindows -Ids @([string]$chk.id)
        $on = ($n -eq 'Toggle')
        $verb = 'off'; if ($on) { $verb = 'on' }
        return @{ Items = @(New-PlTogglePlan -Toggle ([string]$chk.toggle) -On $on); Title = ('Turn {0}: {1}' -f $verb, $chk.toggle); Label = ('Toggle ' + $verb + ': ' + $chk.toggle) }
    }
    if (& $g 'InventoryAction') {
        Write-Host 'Collecting the Running & persistence inventory...'
        $rows = @(Get-PlInventoryActionRows -Inventory @(Get-PlInventory))
        $acts = @(Resolve-PlInventoryActionSpec -Specs @(& $g 'InventoryAction') -Rows $rows)
        $label = (@($acts | ForEach-Object { $_.Label } | Select-Object -Unique) -join ', ')
        return @{ Items = @(New-PlActionPlan -Actions $acts -Source ('Inventory: ' + $label)); Title = ('Review: ' + $label); Label = $label }
    }
    foreach ($n in @('Restore', 'Replay')) {
        if (-not (& $g $n)) { continue }
        $j = Read-PlJournal -Path ([string](& $g 'JournalPath'))
        if (-not $j.Exists) { throw ('No journal at ' + $j.Path) }
        if (@($j.Records).Count -eq 0) { throw ('{0} holds no change Palisade can read: it is no change journal or change file, or an empty one.' -f $j.Path) }
        $recs = @(Select-PlJournalRecords -Records @($j.Records) -Batch @(& $g 'Batch'))
        $src = ''; if (& $g 'JournalPath') { $src = $j.Path }
        $items = @(New-PlPlanFromJournal -Records $recs -Mode $n -AllowUntrusted:([bool](& $g 'AllowUntrusted')) -SourceFile $src)
        $title = @{ Restore = 'Restore previous values'; Replay = 'Replay recorded changes' }[$n]
        return @{ Items = $items; Title = ('{0} ({1} journal entries)' -f $title, $recs.Count); Label = $n }
    }
    throw 'Nothing to plan.'
}

function Invoke-PlCliApply {
    <#
    .SYNOPSIS
        Applies the ticked plan items and prints each result; returns the exit code: 0, or 2 when a change
        failed, did not take effect, was skipped or could not be written to the journal.
    .PARAMETER Items
        Plan items.
    .PARAMETER Label
        Name of the batch in the journal and the change report.
    .PARAMETER RestorePoint
        Create a System Restore point first.
    #>
    param([object[]]$Items, [string]$Label, [switch]$RestorePoint)
    # What is applied now goes into the same journal. Said here, because the entries after a break cannot be undone
    # without -AllowUntrusted, and until 1.34.0 only -Journal and the window said so.
    $j = Read-PlJournal
    if ($j.Exists -and (-not $j.ChainOk -or -not $j.OwnerTrusted)) {
        $what = 'its hash chain is broken at line ' + $j.FirstBadLine
        if ($j.ChainOk) { $what = [string]$j.Doubt }
        Write-Warning ('The change journal {0} cannot be relied on: {1}. The changes made now are recorded, but -Restore counts them as untrusted.' -f $j.Path, $what)
    }
    $sum = Invoke-PlPlan -Items $Items -RestorePoint:$RestorePoint -Label $Label
    foreach ($it in @($Items | Where-Object { $_.Include })) {
        Write-Host (ConvertTo-PlVisibleText -Text ('  {0,-13} {1,-22} {2}: {3}' -f [string]$it.Status, [string]$it.CheckId, [string]$it.Location, [string]$it.VerifiedText) -KeepLines)
        if ([string]$it.Message) { Write-Host ('                ' + (ConvertTo-PlVisibleText -Text ([string]$it.Message) -KeepLines)) }
    }
    Write-Host ('Applied {0}, not effective {1}, failed {2}, already set {3}, skipped {4} (batch {5}).' -f $sum.Applied, $sum.NotEffective, $sum.Failed, $sum.NoChange, $sum.Skipped, $sum.Batch)
    if ($sum.ReportPath) { Write-Host ('Change report: ' + $sum.ReportPath) }
    $why = [string](Get-PlField $sum 'ReportNote' '')
    if ($why) { Write-Host $why }
    if ($sum.Reboot) { Write-Warning 'Restart Windows to finish some of these changes.' }
    if ($sum.JournalFailed) { Write-PlCliError 'The change journal could not be written; the batch stopped at that change.' }
    if ($sum.Failed -gt 0 -or $sum.NotEffective -gt 0 -or $sum.Skipped -gt 0 -or $sum.JournalFailed) { return 2 }
    return 0
}
#endregion
