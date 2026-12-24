#region ---------------------------------------------------------------- Reference snapshots
# A snapshot records every setting Palisade can read on this computer. Saved on a freshly installed
# Windows of the same build and edition, it is the exact "Windows default" to compare other machines
# with. Microsoft does not publish a complete list of defaults (service start types, policy values,
# audit and security policy all vary by build and edition), so a reference snapshot is the only way to
# list every setting that differs from stock. Volatile runtime state (service status, PIDs) is left out.

$script:PlSnapshotFormat = 1
# Every area a snapshot of this version holds. A reference saved by a version that did not record an area lists
# its own areas (or none, before 1.10.0): an area it lacks is left out of a comparison, not read as "all removed".
$script:PlSnapshotBaseAreas = @('Setting', 'Policy', 'Service', 'Audit', 'SecPol', 'Defender', 'Firewall', 'FirewallRule', 'Feature', 'Task')
$script:PlSnapshotAreas = @($script:PlSnapshotBaseAreas) + @('StartupKey', 'StartupItem', 'EventLog')
# Keys of the WOW6432Node paths of the two shared policy keys, which Palisade recorded up to 1.10.1. They hold
# the very values of HKLM\SOFTWARE\Policies and CurrentVersion\Policies, which are still compared, so a reference
# entry under them is set aside instead of being reported as only in the reference.
$script:PlSnapshotMirrorRe = '(?i)^REGISTRY\|HKLM\\SOFTWARE\\WOW6432NODE\\(?:MICROSOFT\\WINDOWS\\CURRENTVERSION\\)?POLICIES[\\|]'
# A snapshot of a busy computer is about 1 MB. A file somebody hands over is read into memory whole.
$script:PlMaxSnapshotBytes = 67108864
$script:PlMaxPolicyKeys = 5000

function Add-PlSnapshotUnread {
    <#
    .SYNOPSIS
        Records that an area of the settings could not be read for the snapshot being taken.
    .DESCRIPTION
        An area that is missing must not look like an area with nothing in it: compared with a reference, every
        one of its settings would show as removed, or, when the reference could not read it either, the
        comparison would say "no differences" about something nobody looked at. Compare-PlSnapshot leaves such
        areas out and Get-PlDriftSummary names them.
        With -Key only that key (or check) of the area was not read. The rest of the area is still compared: one
        key that denies reading, which any program can make in the keys of its own user, must not end the
        comparison of a whole area.
    .PARAMETER Area
        Area name as used in snapshot entries (Service, Audit, SecPol, Defender, Firewall, FirewallRule,
        Feature, Task, Policy).
    .PARAMETER Why
        The reason, shown in the comparison summary.
    .PARAMETER Key
        The registry key, or for the Setting area the check id, when only that was not read.
    #>
    param([string]$Area, [string]$Why, [string]$Key = '')
    if ($null -eq $script:Pl.SnapshotUnread) { $script:Pl.SnapshotUnread = (New-PlMap) }
    if ($Key) {
        $script:Pl.SnapshotUnread[($Area + '|' + $Key)] = [ordered]@{ area = $Area; key = $Key; why = (ConvertTo-PlVisibleText -Text $Why) }
        Write-PlLog ('Snapshot: {0} in the {1} area was not read: {2}' -f $Key, $Area, $Why) 'Warn'
        return
    }
    $script:Pl.SnapshotUnread[$Area] = (ConvertTo-PlVisibleText -Text $Why)
    Write-PlLog ('Snapshot: the {0} area was not read: {1}' -f $Area, $Why) 'Warn'
}

function Add-PlSnapshotUnreadKeys {
    <#
    .SYNOPSIS
        Records the registry keys that could not be read since a count, for one area of the snapshot.
    .DESCRIPTION
        The helpers that list a key answer a key that denies reading as an empty one, and note it
        (Add-PlRegUnread). The last 200 notes are kept; when there were more, their number is recorded.
    .PARAMETER Area
        Area name as used in snapshot entries.
    .PARAMETER Since
        $script:Pl.RegUnreadCount as it was before the area was read.
    #>
    param([string]$Area, [int]$Since)
    $total = [int]$script:Pl.RegUnreadCount - $Since
    if ($total -le 0) { return }
    $kept = 0
    foreach ($e in @($script:Pl.RegUnread | Where-Object { [int]$_.N -gt $Since })) {
        $kept++
        $path = [string]$e.Path
        if ($script:Pl.SnapshotUnread.ContainsKey(($Area + '|' + $path))) { continue }
        $why = [string]$e.Text
        if ($why.StartsWith($path + ': ', [StringComparison]::Ordinal)) { $why = $why.Substring($path.Length + 2) }
        Add-PlSnapshotUnread -Area $Area -Key $path -Why $why
    }
    if ($total -gt $kept) { Add-PlSnapshotUnread -Area $Area -Key '(more keys)' -Why ('{0} more reads failed' -f ($total - $kept)) }
}

function Get-PlSnapshotUnread {
    <#
    .SYNOPSIS
        Returns the areas the last Get-PlSnapshotEntries call could not read, as area and reason pairs. A pair
        with a "key" is about that key of the area only.
    .DESCRIPTION
        The pairs are written to the output one by one: wrap the call in @( ).
    #>
    $out = New-Object System.Collections.Generic.List[object]
    if ($null -ne $script:Pl.SnapshotUnread) {
        foreach ($k in @($script:Pl.SnapshotUnread.Keys | Sort-Object)) {
            $v = $script:Pl.SnapshotUnread[$k]
            if ($v -is [string]) { $out.Add([ordered]@{ area = [string]$k; why = $v }) } else { $out.Add($v) }
        }
    }
    return $out.ToArray()
}

function ConvertTo-PlProfileNeutral {
    <#
    .SYNOPSIS
        Replaces the profile folder of the signed-in user in a text with %USERPROFILE%.
    .DESCRIPTION
        A reference snapshot is compared across computers and accounts. A path into the profile would differ by
        the account name alone and show as a change; with the variable in its place it compares equal.
    .PARAMETER Text
        Text that may hold the profile path.
    .PARAMETER ProfilePath
        Profile folder of the signed-in user ('' leaves the text as it is).
    #>
    param([string]$Text, [string]$ProfilePath)
    if (-not $Text -or -not $ProfilePath -or $ProfilePath.Length -lt 4) { return $Text }
    $out = $Text
    $at = $out.IndexOf($ProfilePath, [StringComparison]::OrdinalIgnoreCase)
    $guard = 0
    while ($at -ge 0 -and $guard -lt 64) {
        $out = $out.Substring(0, $at) + '%USERPROFILE%' + $out.Substring($at + $ProfilePath.Length)
        $at = $out.IndexOf($ProfilePath, ($at + 13), [StringComparison]::OrdinalIgnoreCase)
        $guard++
    }
    return $out
}

function ConvertTo-PlStartupText {
    <#
    .SYNOPSIS
        Returns the content of a startup location as one line of text for a snapshot entry.
    .PARAMETER Type
        Registry type of the value.
    .PARAMETER Data
        Content from Get-PlWatchedContent.
    #>
    param([string]$Type, $Data)
    if ($null -eq $Data) { return '' }
    if ($Type -eq 'Binary' -or $Type -eq 'None' -or $Type -eq 'Unknown') {
        $t = [string]$Data
        # A packed catalog entry arrives decoded, as a path. Other binary data is recorded by its size only.
        if ($t -match '^(?:%[A-Za-z]{1,32}%|[A-Za-z]:)\\') { return $t }
        if (-not $t) { return '' }
        return ('(binary, {0} characters of base64)' -f $t.Length.ToString('N0', [System.Globalization.CultureInfo]::InvariantCulture))
    }
    $text = ((@($Data) | ForEach-Object { [string]$_ }) -join ' | ').Trim()
    return (Limit-PlText -Text $text -Max 1024)
}

function Get-PlStartupEntries {
    <#
    .SYNOPSIS
        Lists the raw content of every startup and load location Palisade knows, for reference snapshots.
    .DESCRIPTION
        One entry for each value, or registered subkey, that a row of the "asep" and "asepExtra" rules reads,
        what ships with Windows included: @{ Key; Label; Value }. Nothing is judged here. Compared with the
        snapshot of a clean installation, the entries show what was added to, removed from or changed in these
        places. A row read by code of its own is recorded as the plain value it names. Returns @{ Entries; Over }
        where Over names the keys that hold more entries than are read.
    #>
    $rules = Get-PlRules
    $limit = 2000
    $profileDir = ([string](Get-PlRegValue -Path 'HKCU\Volatile Environment' -Name 'USERPROFILE' -Default '')).TrimEnd('\')
    $entries = New-Object System.Collections.Generic.List[object]
    $over = New-Object System.Collections.Generic.List[string]
    foreach ($row in @(@($rules.asep) + @(Get-PlList (Get-PlField $rules 'asepExtra')))) {
        if ($null -eq $row) { continue }
        $e = $row
        if ([string]$row.mode -eq 'special') { $e = [pscustomobject]@{ id = $row.id; label = $row.label; keys = $row.keys; mode = 'value'; names = $row.names } }
        $spec = Get-PlWatchedSpec -Entry $e
        foreach ($key in @($e.keys)) {
            $pl = Get-PlWatchedPlaces -Entry $e -Key ([string]$key) -Limit $limit
            if ([bool]$pl.Over) { $over.Add([string]$key) }
            $n = 0
            foreach ($p in $pl.Places) {
                foreach ($c in @(Get-PlWatchedContent -Entry $e -Path ([string]$p[0]) -Tail ([string]$p[1]) -Spec $spec)) {
                    $n++
                    if ($n -gt $limit) { break }
                    $text = ConvertTo-PlStartupText -Type ([string]$c.Type) -Data $c.Data
                    if (-not $text) { continue }
                    $shown = [string]$c.Name
                    if (-not $shown) { $shown = '(default)' }
                    $entries.Add([pscustomobject]@{
                            Key   = ('StartupKey|' + [string]$c.Key + '|' + [string]$c.Name)
                            Label = ([string]$e.label + ': ' + [string]$c.Key + ' [' + $shown + ']')
                            Value = (ConvertTo-PlProfileNeutral -Text $text -ProfilePath $profileDir)
                        })
                }
                if ($n -gt $limit) { if (-not $over.Contains([string]$key)) { $over.Add([string]$key) }; break }
            }
        }
    }
    return [pscustomobject]@{ Entries = $entries; Over = $over }
}

function Get-PlStartupItemEntries {
    <#
    .SYNOPSIS
        Lists the program behind every service, driver, scheduled task, WMI subscription and Startup folder
        file, for reference snapshots.
    .DESCRIPTION
        These are the startup places that are not one registry value each. The inventory collectors read them;
        an entry holds the command or file and how the file is signed: @{ Key; Label; Value }. A collector that
        fails is returned in Failed with its reason, so the area is marked as not read instead of looking empty.
        Returns @{ Entries; Failed }.
    #>
    $profileDir = ([string](Get-PlRegValue -Path 'HKCU\Volatile Environment' -Name 'USERPROFILE' -Default '')).TrimEnd('\')
    if ($null -eq $script:Pl.InvErrors) { $script:Pl.InvErrors = (New-PlMap) }
    $entries = New-Object System.Collections.Generic.List[object]
    $failed = New-Object System.Collections.Generic.List[string]
    $kinds = @('Service', 'Driver', 'Task', 'WMI')
    $seen = (New-PlMap)
    foreach ($fn in @('Get-PlInvServices', 'Get-PlInvDrivers', 'Get-PlInvTasks', 'Get-PlInvAutoruns', 'Get-PlInvPersistence')) {
        try {
            & $fn | ForEach-Object {
                $it = $_
                if ($null -eq $it -or $null -eq $it.PSObject.Properties['Kind']) { return }
                $kind = [string]$it.Kind
                $keep = ($kinds -contains $kind) -or ($kind -eq 'Autorun' -and [string]$it.State -eq 'Startup folder')
                if (-not $keep) { return }
                $where = ConvertTo-PlProfileNeutral -Text ([string]$it.Location) -ProfilePath $profileDir
                $name = [string]$it.Name
                if ($kind -eq 'Service' -or $kind -eq 'Driver') {
                    # The instance of a per-user service carries a suffix that differs at every sign-in.
                    $where = [regex]::Replace($where, '_[0-9a-f]{4,8}$', '_*')
                    $name = ''
                }
                elseif ($kind -eq 'Task') { $name = '' }
                $what = [string]$it.Command
                if (-not $what) { $what = [string]$it.Path }
                elseif ([string]$it.Path -and $kind -eq 'Service') { $what = $what + ' -> ' + [string]$it.Path }
                $value = (ConvertTo-PlProfileNeutral -Text (Limit-PlText -Text $what -Max 1024) -ProfilePath $profileDir) + ' [' + [string]$it.Origin + ']'
                # A task with several actions gives several items of one name: each keeps its own entry.
                $key = ('StartupItem|' + $kind + '|' + $where + '|' + $name)
                $nth = 1 + [int]$seen[$key.ToUpperInvariant()]
                $seen[$key.ToUpperInvariant()] = $nth
                if ($nth -gt 1) { $key += ('|#' + $nth) }
                $entries.Add([pscustomobject]@{
                        Key   = $key
                        Label = ($kind + ' ' + (ConvertTo-PlProfileNeutral -Text ([string]$it.Name) -ProfilePath $profileDir))
                        Value = $value
                    })
            }
        }
        catch { $failed.Add(($fn + ': ' + $_.Exception.Message)) }
    }
    return [pscustomobject]@{ Entries = $entries; Failed = $failed }
}

function Get-PlSnapshotEntries {
    <#
    .SYNOPSIS
        Flattens this PC's settings into area, key, label and value entries for snapshots.
    .DESCRIPTION
        Flattened settings: @{ Area; Key; Label; Value; CheckId }. Keys are upper-case and unique. Areas that
        could not be read are recorded with Add-PlSnapshotUnread; Get-PlSnapshotUnread returns them.
    #>
    $script:Pl.SnapshotUnread = (New-PlMap)
    $list = New-Object System.Collections.Generic.List[object]
    $seen = (New-PlMap)
    $add = {
        param([string]$Area, [string]$Key, $Value, [string]$Label, [string]$CheckId)
        $k = $Key.ToUpperInvariant()
        if ($seen.ContainsKey($k)) { return }
        $seen[$k] = $true
        $list.Add([pscustomobject]@{ Area = $Area; Key = $k; Label = $Label; Value = [string]$Value; CheckId = $CheckId })
    }

    Send-PlMessage -Type 'Progress' -Data @{ Text = 'Snapshot: catalog settings...' }
    foreach ($c in @((Get-PlCatalog).checks)) {
        $targets = @()
        try { $targets = @(Get-PlCheckTargets -Check $c -NoOtherUsers) }
        catch {
            # Without a note, the settings of this check would look removed next to a reference that has them.
            Add-PlSnapshotUnread -Area 'Setting' -Key ([string]$c.id) -Why $_.Exception.Message
            continue
        }
        foreach ($t in $targets) {
            $kind = [string](Get-PlField $t 'kind')
            $v = '(unreadable)'
            try {
                $s = Get-PlTargetState $t
                if ($kind -eq 'Service') {
                    $v = '(not installed)'
                    if ([bool](Get-PlField $s 'Exists' $false)) { $v = [string](Get-PlField $s 'Start') }
                }
                # -Plain: the text 1.10.0 recorded, so a reference saved with it still compares equal.
                else { $v = Format-PlState -Target $t -State $s -Plain }
            }
            catch { Write-PlLog ('Snapshot: {0} could not be read: {1}' -f (Get-PlTargetLabel $t), $_.Exception.Message) }
            & $add 'Setting' (Get-PlTargetKey $t) $v (Get-PlTargetLabel $t) ([string]$c.id)
        }
    }

    Send-PlMessage -Type 'Progress' -Data @{ Text = 'Snapshot: policy values...' }
    $queue = New-Object System.Collections.Generic.Queue[object]
    # The CurrentVersion\Policies keys hold Windows defaults (UAC, Explorer), so the inventory does not list
    # them as configured; against a reference snapshot their defaults cancel out, so they are compared here.
    # Their WOW6432Node paths are not read: both keys are shared between the 64-bit and 32-bit views ("one
    # physical copy of the key is mapped into each logical view", Registry Keys Affected by WOW64, Microsoft
    # Learn), so every value would be recorded twice. See $script:PlSnapshotMirrorRe for older references.
    $roots = @('HKLM\SOFTWARE\Policies', 'HKCU\SOFTWARE\Policies',
        'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies')
    foreach ($r in $roots) { $queue.Enqueue(@($r, 0)) }
    $keysSeen = 0; $deep = 0
    $was = [int]$script:Pl.RegUnreadCount
    while ($queue.Count -gt 0 -and $keysSeen -lt $script:PlMaxPolicyKeys) {
        $cur = $queue.Dequeue()
        $path = [string]$cur[0]; $depth = [int]$cur[1]
        $keysSeen++
        foreach ($v in @(Get-PlRegValues -Path $path)) {
            $state = [pscustomobject]@{ Exists = $true; Type = [string]$v.Type; Data = $v.Data }
            # A value named like a secret (password, token, key) is recorded as set, not with what it holds: a
            # snapshot is a file that gets copied to other computers and attached to tickets.
            & $add 'Policy' ('Registry|' + $path + '|' + [string]$v.Name) (Format-PlRegState -State $state -Sensitive:(Test-PlSecretName -Name ([string]$v.Name) -Type ([string]$v.Type))) ($path + '\' + [string]$v.Name) ''
        }
        foreach ($s in @(Get-PlRegSubKeyNames -Path $path)) {
            if ($depth -lt 8) { $queue.Enqueue(@(($path + '\' + $s), ($depth + 1))); continue }
            $deep++
            if ($deep -le 20) { Add-PlSnapshotUnread -Area 'Policy' -Key ($path + '\' + $s) -Why 'deeper than the levels that are read' }
        }
    }
    Add-PlSnapshotUnreadKeys -Area 'Policy' -Since $was
    if ($queue.Count -gt 0) { Add-PlSnapshotUnread -Area 'Policy' -Why ('more than {0:N0} policy keys; the rest was not read' -f $script:PlMaxPolicyKeys) }

    Send-PlMessage -Type 'Progress' -Data @{ Text = 'Snapshot: services, audit and security policy...' }
    try { foreach ($s in @((Get-PlServiceTable).Values)) { & $add 'Service' ('Service|' + [string]$s.Name) (ConvertTo-PlStartType -Service $s) ('Service ' + [string]$s.Name + ' start type') '' } } catch { Add-PlSnapshotUnread -Area 'Service' -Why $_.Exception.Message }
    try {
        $at = Get-PlAuditTable
        foreach ($g in @($at.Keys)) { & $add 'Audit' ('Audit|' + [string]$g) (Format-PlAuditValue $at[$g]) ('Audit subcategory ' + [string]$g) '' }
    }
    catch { Add-PlSnapshotUnread -Area 'Audit' -Why $_.Exception.Message }
    try {
        $sp = Get-PlSecPolTable
        foreach ($sec in @('System Access', 'Privilege Rights', 'Event Audit')) {
            $h = $sp[$sec]
            if ($null -eq $h) { continue }
            foreach ($k in @($h.Keys)) { & $add 'SecPol' ('SecPol|' + $sec + '|' + [string]$k) ([string]$h[$k]) ($sec + ': ' + [string]$k) '' }
        }
    }
    catch { Add-PlSnapshotUnread -Area 'SecPol' -Why $_.Exception.Message }

    Send-PlMessage -Type 'Progress' -Data @{ Text = 'Snapshot: Defender, firewall, features and tasks...' }
    try {
        $mp = Get-PlMpPreference
        foreach ($pp in $mp.PSObject.Properties) {
            if ($pp.Name -match '^(?:PSComputerName|CimClass|CimInstanceProperties|CimSystemProperties|ComputerID)$') { continue }
            $val = ConvertTo-PlPlainValue $pp.Value
            & $add 'Defender' ('MpPref|' + $pp.Name) (@($val) -join ', ') ('Defender ' + $pp.Name) ''
        }
    }
    catch { Add-PlSnapshotUnread -Area 'Defender' -Why $_.Exception.Message }
    try {
        $props = @('Enabled', 'DefaultInboundAction', 'DefaultOutboundAction', 'AllowInboundRules', 'AllowLocalFirewallRules', 'AllowLocalIPsecRules',
            'AllowUnicastResponseToMulticast', 'NotifyOnListen', 'LogAllowed', 'LogBlocked', 'LogIgnored', 'LogMaxSizeKilobytes', 'LogFileName')
        foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
            foreach ($prop in $props) { & $add 'Firewall' ('FwProfile|' + [string]$p.Name + '|' + $prop) (ConvertTo-PlFwText -Prop $prop -Value $p.$prop) ('Firewall ' + [string]$p.Name + ' ' + $prop) '' }
        }
    }
    catch { Add-PlSnapshotUnread -Area 'Firewall' -Why $_.Exception.Message }
    try {
        foreach ($r in @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop)) {
            $v = '{0} {1} {2}' -f (ConvertTo-PlFwText -Rule -Prop 'Enabled' -Value $r.Enabled), (ConvertTo-PlFwText -Rule -Prop 'Direction' -Value $r.Direction), (ConvertTo-PlFwText -Rule -Prop 'Action' -Value $r.Action)
            & $add 'FirewallRule' ('FwRule|' + [string]$r.Name) $v ('Firewall rule ' + [string]$r.DisplayName) ''
        }
    }
    catch { Add-PlSnapshotUnread -Area 'FirewallRule' -Why $_.Exception.Message }
    if (-not $script:Pl.IsAdmin) { Add-PlSnapshotUnread -Area 'Feature' -Why 'optional features can only be listed by an administrator' }
    else {
        try {
            if (-not $script:Pl.Cache.ContainsKey('Features')) { Initialize-PlFeatureCache }
            $ft = $script:Pl.Cache['Features']
            foreach ($n in @($ft.Keys)) { & $add 'Feature' ('Feature|' + [string]$n) (ConvertTo-PlFeatureState ([string]$ft[$n])) ('Optional feature ' + [string]$n) '' }
        }
        catch { Add-PlSnapshotUnread -Area 'Feature' -Why $_.Exception.Message }
    }
    try {
        foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
            $st = 'Enabled'; if ([string]$t.State -eq 'Disabled') { $st = 'Disabled' }
            & $add 'Task' ('Task|' + [string]$t.TaskPath + [string]$t.TaskName) $st ('Scheduled task ' + [string]$t.TaskPath + [string]$t.TaskName) ''
        }
    }
    catch { Add-PlSnapshotUnread -Area 'Task' -Why $_.Exception.Message }
    # Whether each event log records. The logs a check names are already recorded above, under Setting, with the
    # same key; $add keeps the first. A reference saved before 1.11.0 has no EventLog area, and the comparison
    # then leaves this area out and says so (Get-PlSnapshotSkip).
    try {
        foreach ($l in @(Get-PlEventLogTable)) {
            $st = '(unreadable)'
            if (-not $l.Error) { $st = 'Disabled'; if ($l.Enabled) { $st = 'Enabled' } }
            & $add 'EventLog' ('EventLog|' + [string]$l.Name + '|Enabled') $st ('Event log enabled ' + [string]$l.Name) ''
        }
    }
    catch { Add-PlSnapshotUnread -Area 'EventLog' -Why $_.Exception.Message }

    Send-PlMessage -Type 'Progress' -Data @{ Text = 'Snapshot: startup and load locations...' }
    try {
        $was = [int]$script:Pl.RegUnreadCount
        $sk = Get-PlStartupEntries
        Add-PlSnapshotUnreadKeys -Area 'StartupKey' -Since $was
        foreach ($en in $sk.Entries) { & $add 'StartupKey' ([string]$en.Key) ([string]$en.Value) ([string]$en.Label) '' }
        if ($sk.Over.Count -gt 0) { Add-PlSnapshotUnread -Area 'StartupKey' -Why ('more entries than are read under ' + (@($sk.Over) -join ', ')) }
    }
    catch { Add-PlSnapshotUnread -Area 'StartupKey' -Why $_.Exception.Message }
    Send-PlMessage -Type 'Progress' -Data @{ Text = 'Snapshot: programs behind services, drivers, tasks and startup files...' }
    try {
        $si = Get-PlStartupItemEntries
        foreach ($en in $si.Entries) { & $add 'StartupItem' ([string]$en.Key) ([string]$en.Value) ([string]$en.Label) '' }
        if ($si.Failed.Count -gt 0) { Add-PlSnapshotUnread -Area 'StartupItem' -Why (@($si.Failed) -join '; ') }
    }
    catch { Add-PlSnapshotUnread -Area 'StartupItem' -Why $_.Exception.Message }
    return $list.ToArray()
}

function New-PlSnapshot {
    <#
    .SYNOPSIS
        Creates a snapshot of this PC's settings and inventory.
    #>
    $os = Get-PlOsInfo
    $entries = @(Get-PlSnapshotEntries)
    return [ordered]@{
        format   = $script:PlSnapshotFormat
        tool     = ('Palisade ' + $script:PlVersion)
        created  = [DateTime]::UtcNow.ToString('o')
        computer = $os.ComputerName
        elevated = [bool]$script:Pl.IsAdmin
        os       = [ordered]@{ Caption = $os.Caption; EditionId = $os.EditionId; Family = $os.Family; DisplayVersion = $os.DisplayVersion; Build = $os.Build; Ubr = $os.Ubr }
        unread   = @(Get-PlSnapshotUnread)
        areas    = @($script:PlSnapshotAreas)
        entries  = $entries
    }
}

function Save-PlSnapshot {
    <#
    .SYNOPSIS
        Saves a snapshot to a JSON file.
    .PARAMETER Path
        Snapshot file to write.
    #>
    param([string]$Path)
    $snap = New-PlSnapshot
    [System.IO.File]::WriteAllText($Path, (ConvertTo-PlJson -InputObject $snap), $script:Pl.Utf8NoBom)
    $areas = @($snap.unread | Where-Object { -not (Get-PlField $_ 'key') } | ForEach-Object { [string]$_.area })
    $keys = @($snap.unread | Where-Object { Get-PlField $_ 'key' }).Count
    if ($keys -gt 0) { $areas += ('{0} single key(s)' -f $keys) }
    return [pscustomobject]@{ Path = $Path; Count = @($snap.entries).Count; Elevated = $snap.elevated; Unread = $areas }
}

function Read-PlSnapshot {
    <#
    .SYNOPSIS
        Reads a snapshot file for comparison.
    .DESCRIPTION
        Reads a snapshot file. It is only compared, never applied, so it needs no integrity chain.
    .PARAMETER Path
        Snapshot file to read.
    #>
    param([string]$Path)
    $size = (New-Object System.IO.FileInfo($Path)).Length
    if ($size -gt $script:PlMaxSnapshotBytes) { throw ('{0} is {1:N0} bytes; a reference snapshot is at most {2:N0}.' -f $Path, $size, $script:PlMaxSnapshotBytes) }
    $o = ConvertFrom-PlJson -Json ([System.IO.File]::ReadAllText($Path))
    # Get-PlJsonField: through Get-PlField's pipeline an empty "entries" list would arrive as $null.
    if ([int](Get-PlField $o 'format' 0) -ne $script:PlSnapshotFormat -or $null -eq (Get-PlJsonField $o 'entries')) {
        throw ('{0} is not a Palisade reference snapshot (format {1}).' -f $Path, $script:PlSnapshotFormat)
    }
    return $o
}

function Get-PlSnapshotSkip {
    <#
    .SYNOPSIS
        Returns the areas a comparison leaves out, each with the reason: unread in the reference, unread now,
        or both.
    .PARAMETER Reference
        The reference snapshot.
    .PARAMETER Unread
        Areas that could not be read now, from Get-PlSnapshotUnread.
    #>
    param($Reference, [object[]]$Unread)
    $skip = (New-PlMap)
    foreach ($u in @(Get-PlList (Get-PlField $Reference 'unread'))) {
        $a = [string](Get-PlField $u 'area' '')
        if ($a -and -not (Get-PlField $u 'key')) { $skip[$a] = ('not read when the reference was saved: ' + [string](Get-PlField $u 'why' '')) }
    }
    foreach ($u in @($Unread)) {
        $a = [string](Get-PlField $u 'area' '')
        if (-not $a -or (Get-PlField $u 'key')) { continue }
        $now = ('not read now: ' + [string](Get-PlField $u 'why' ''))
        if ($skip.ContainsKey($a)) { $skip[$a] = ($skip[$a] + '; ' + $now) } else { $skip[$a] = $now }
    }
    # An area this version records and the reference does not hold: the reference was saved by an older Palisade.
    $has = @(Get-PlList (Get-PlField $Reference 'areas') | ForEach-Object { [string]$_ })
    foreach ($a in @($script:PlSnapshotAreas)) {
        if ($script:PlSnapshotBaseAreas -contains $a -or $has -contains $a -or $skip.ContainsKey($a)) { continue }
        $skip[$a] = 'not recorded in the reference: an older Palisade saved it, so save a new one to compare this area'
    }
    return $skip
}

function Get-PlSnapshotClosed {
    <#
    .SYNOPSIS
        Returns the single keys of a list of unread areas as a table: area and key, with the reason.
    .PARAMETER Unread
        The "unread" list of a reference, or the output of Get-PlSnapshotUnread.
    #>
    param([object[]]$Unread)
    $map = (New-PlMap)
    foreach ($u in @($Unread)) {
        $k = [string](Get-PlField $u 'key' '')
        if ($k) { $map[([string](Get-PlField $u 'area' '') + '|' + $k)] = [string](Get-PlField $u 'why' '') }
    }
    return $map
}

function Test-PlSnapshotClosed {
    <#
    .SYNOPSIS
        Returns $true when an entry belongs to a key, or to a check, that the other side could not read.
    .PARAMETER Closed
        Table from Get-PlSnapshotClosed.
    .PARAMETER Entry
        The snapshot entry.
    #>
    param([hashtable]$Closed, $Entry)
    if ($Closed.Count -eq 0) { return $false }
    $area = [string](Get-PlField $Entry 'Area' '')
    $id = [string](Get-PlField $Entry 'CheckId' '')
    if ($id -and $Closed.ContainsKey(($area + '|' + $id))) { return $true }
    # Kind|key path|value name: the key itself, then every key above it.
    $parts = ([string](Get-PlField $Entry 'Key' '')).Split('|')
    if ($parts.Count -lt 2) { return $false }
    $p = $parts[1]
    while ($p) {
        if ($Closed.ContainsKey(($area + '|' + $p))) { return $true }
        $i = $p.LastIndexOf([char]'\')
        if ($i -lt 1) { break }
        $p = $p.Substring(0, $i)
    }
    return $false
}

function Compare-PlSnapshot {
    <#
    .SYNOPSIS
        Lists every setting that differs from a reference, exists only here, or exists only in the
        reference.
    .DESCRIPTION
        Rows for every setting whose value differs, exists only here, or exists only in the reference. A setting
        that one of the two sides could not read has the change "Not compared": it is no difference, and it is not
        known to be equal either.
    .PARAMETER Reference
        The reference snapshot.
    .PARAMETER Entries
        Current snapshot entries from Get-PlSnapshotEntries.
    .PARAMETER Unread
        Areas that could not be read now, from Get-PlSnapshotUnread. These, and the areas the reference lists
        as unread, are left out of the comparison: a missing area is not an area whose settings were removed.
    #>
    param($Reference, [object[]]$Entries, [object[]]$Unread)
    $skip = Get-PlSnapshotSkip -Reference $Reference -Unread $Unread
    $closedRef = Get-PlSnapshotClosed -Unread @(Get-PlList (Get-PlField $Reference 'unread'))
    $closedNow = Get-PlSnapshotClosed -Unread $Unread
    # The areas that write this text for a setting they could not read. In any other area it is data.
    $blind = { param($Entry) ([string]$Entry.Value -eq '(unreadable)' -and @('Setting', 'EventLog') -contains [string]$Entry.Area) }
    $ref = (New-PlMap)
    foreach ($e in @(Get-PlList (Get-PlField $Reference 'entries'))) {
        if ($null -eq $e -or $skip.ContainsKey([string](Get-PlField $e 'Area' ''))) { continue }
        if ([string](Get-PlField $e 'Area' '') -eq 'Policy' -and (Test-PlRegex -Text ([string]$e.Key) -Pattern $script:PlSnapshotMirrorRe)) { continue }
        $ref[[string]$e.Key] = $e
    }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($e in @($Entries)) {
        if ($null -eq $e -or $skip.ContainsKey([string]$e.Area)) { continue }
        $k = [string]$e.Key
        if ($ref.ContainsKey($k)) {
            $r = $ref[$k]
            $ref.Remove($k)
            $same = [string]::Equals([string]$r.Value, [string]$e.Value, [StringComparison]::Ordinal)
            $change = 'Changed'
            if ([string]$e.Value -eq '(unreadable)' -or [string]$r.Value -eq '(unreadable)') {
                if ((& $blind $e) -or (& $blind $r)) { $change = 'Not compared'; $same = $false }
            }
            if (-not $same) {
                $rows.Add([pscustomobject]@{ Change = $change; Area = $e.Area; Setting = $e.Label; Reference = [string]$r.Value; Current = [string]$e.Value; CheckId = $e.CheckId; Key = $k })
            }
        }
        else {
            $change = 'Only here'; $other = '(not present)'
            if (Test-PlSnapshotClosed -Closed $closedRef -Entry $e) { $change = 'Not compared'; $other = '(not read)' }
            elseif (& $blind $e) { $change = 'Not compared' }
            $rows.Add([pscustomobject]@{ Change = $change; Area = $e.Area; Setting = $e.Label; Reference = $other; Current = [string]$e.Value; CheckId = $e.CheckId; Key = $k })
        }
    }
    foreach ($k in @($ref.Keys)) {
        $r = $ref[$k]
        $change = 'Only in reference'; $other = '(not present)'
        if (Test-PlSnapshotClosed -Closed $closedNow -Entry $r) { $change = 'Not compared'; $other = '(not read)' }
        elseif (& $blind $r) { $change = 'Not compared' }
        $rows.Add([pscustomobject]@{ Change = $change; Area = [string]$r.Area; Setting = [string]$r.Label; Reference = [string]$r.Value; Current = $other; CheckId = [string]$r.CheckId; Key = $k })
    }
    # Rows are for reading: a reference snapshot is a file somebody else may have written, and its labels and
    # values go to a grid and a report. Key stays as it is; it is what the comparison matched on.
    foreach ($row in $rows) {
        $row.Area = ConvertTo-PlVisibleText -Text ([string]$row.Area)
        $row.Setting = ConvertTo-PlVisibleText -Text ([string]$row.Setting)
        $row.Reference = ConvertTo-PlVisibleText -Text ([string]$row.Reference) -KeepLines
        $row.Current = ConvertTo-PlVisibleText -Text ([string]$row.Current) -KeepLines
        $row.CheckId = ConvertTo-PlVisibleText -Text ([string]$row.CheckId)
    }
    $order = @{ 'Changed' = 0; 'Only here' = 1; 'Only in reference' = 2; 'Not compared' = 3 }
    return @($rows | Sort-Object -Property @{ Expression = { $order[$_.Change] } }, 'Area', 'Setting')
}

function Get-PlDriftSummary {
    <#
    .SYNOPSIS
        Summarizes a snapshot comparison by area and change type.
    .PARAMETER Reference
        The reference snapshot.
    .PARAMETER Rows
        Difference rows from Compare-PlSnapshot.
    .PARAMETER Unread
        Areas that could not be read now, from Get-PlSnapshotUnread.
    #>
    param($Reference, [object[]]$Rows, [object[]]$Unread)
    $os = Get-PlOsInfo
    $rOs = Get-PlField $Reference 'os'
    $notes = New-Object System.Collections.Generic.List[string]
    # A reference is a file somebody else may have written: a build that is no number, or hidden characters in a
    # name, must not stop the comparison or change what its summary says.
    $said = (New-PlMap)
    foreach ($n in @('Caption', 'DisplayVersion', 'Build', 'EditionId')) { $said[$n] = ConvertTo-PlVisibleText -Text ([string](Get-PlField $rOs $n '')) }
    $who = ConvertTo-PlVisibleText -Text ([string](Get-PlField $Reference 'computer' ''))
    $when = ConvertTo-PlVisibleText -Text ([string](Get-PlField $Reference 'created' ''))
    if ([string]($said['Build'] -as [int]) -ne [string][int]$os.Build) { $notes.Add(('Reference is build {0}, this computer is build {1}: some differences come from the Windows version.' -f $said['Build'], $os.Build)) }
    if ([string](Get-PlField $rOs 'EditionId' '') -ne [string]$os.EditionId) { $notes.Add(('Reference edition {0}, this computer {1}.' -f $said['EditionId'], $os.EditionId)) }
    if ([bool](Get-PlField $Reference 'elevated' $true) -ne [bool]$script:Pl.IsAdmin) { $notes.Add('One of the two snapshots was taken without elevation, so admin-only areas differ.') }
    $skip = Get-PlSnapshotSkip -Reference $Reference -Unread $Unread
    $areas = @($skip.Keys | Sort-Object)
    if ($areas.Count -gt 0) {
        $notes.Add(('NOT COMPARED: ' + (($areas | ForEach-Object { '{0} ({1})' -f $_, (ConvertTo-PlVisibleText -Text ([string]$skip[$_])) }) -join '; ') + '. Differences in these areas are not listed.'))
    }
    $by = (New-PlMap)
    foreach ($r in @($Rows)) { $by[$r.Change] = 1 + [int]$by[$r.Change] }
    foreach ($side in @(@('now', @($Unread)), @('when the reference was saved', @(Get-PlList (Get-PlField $Reference 'unread'))))) {
        $closed = Get-PlSnapshotClosed -Unread $side[1]
        $names = @($closed.Keys | Sort-Object)
        if ($names.Count -eq 0) { continue }
        $first = [string]$names[0]
        $notes.Add(('{0} single key(s) could not be read {1}, for example {2} ({3}).' -f $names.Count, $side[0], (ConvertTo-PlVisibleText -Text $first.Substring($first.IndexOf([char]'|') + 1)), (ConvertTo-PlVisibleText -Text ([string]$closed[$first]))))
    }
    if ([int]$by['Not compared'] -gt 0) { $notes.Add(('{0} setting(s) are listed as "Not compared", because one of the two sides could not read them.' -f [int]$by['Not compared'])) }
    $text = ('Compared with {0} ({1}, {2} build {3}, saved {4}): {5} changed, {6} only on this computer, {7} only in the reference.' -f
        $who, $said['Caption'], $said['DisplayVersion'], $said['Build'], $when,
        [int]$by['Changed'], [int]$by['Only here'], [int]$by['Only in reference'])
    if ($notes.Count -gt 0) { $text += ' ' + ($notes -join ' ') }
    return $text
}

function Export-PlDriftReport {
    <#
    .SYNOPSIS
        Writes the snapshot differences as CSV and HTML.
    .PARAMETER Rows
        Difference rows.
    .PARAMETER Summary
        The summary built by Get-PlDriftSummary.
    .PARAMETER BasePath
        Output path without extension; .csv and .html are added.
    #>
    param([object[]]$Rows, [string]$Summary, [string]$BasePath)
    Export-PlCsv -Rows @($Rows) -Columns @('Change', 'Area', 'Setting', 'Reference', 'Current', 'CheckId', 'Key') -Path ($BasePath + '.csv')
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<!DOCTYPE html><html><head><meta charset="utf-8"><title>Palisade reference comparison</title><style>' + (Get-PlReportCss) + '</style></head><body>')
    [void]$sb.Append('<header><h1>Palisade: differences from the reference snapshot</h1><div>' + (ConvertTo-PlHtml $Summary) + '</div></header><main>')
    foreach ($g in @($Rows | Group-Object -Property Area)) {
        [void]$sb.Append('<details open><summary>' + (ConvertTo-PlHtml $g.Name) + ' (' + $g.Count + ')</summary><table><tr><th>Change</th><th>Setting</th><th>Reference</th><th>This computer</th><th>Check</th></tr>')
        foreach ($r in $g.Group) {
            [void]$sb.Append('<tr><td>' + (ConvertTo-PlHtml $r.Change) + '</td><td>' + (ConvertTo-PlHtml $r.Setting) + '</td><td class="mono">' + (ConvertTo-PlHtml $r.Reference) + '</td><td class="mono">' + (ConvertTo-PlHtml $r.Current) + '</td><td>' + (ConvertTo-PlHtml $r.CheckId) + '</td></tr>')
        }
        [void]$sb.Append('</table></details>')
    }
    [void]$sb.Append('</main></body></html>')
    [System.IO.File]::WriteAllText($BasePath + '.html', $sb.ToString(), $script:Pl.Utf8NoBom)
}
#endregion
