#region ---------------------------------------------------------------- Commands of a listed row
# What can be done with one row of a list. Pure functions: a row and three facts about the session go in (IsAdmin,
# Busy and $script:PlAbsentRoutes), command objects come out. Nothing here reads or changes the system. The window (80_gui.ps1) shows the commands in the
# row's details window and in its context menu, and runs a chosen one through the same background jobs as the
# toolbar buttons. tests/item_harness.py is the Python port with the invariants; tests/Items.Tests.ps1 replays
# its corpus against these functions.
#
# Rules kept here:
#   - a command that never applies to this kind of row is left out; one that applies but cannot run now is listed
#     with Enabled = $false and the reason in Why (the details window shows the reason, a context menu, following
#     the Windows guidance for context menus, leaves the command out);
#   - a command that writes a check is enabled exactly when its plan would hold at least one change: the ToRec,
#     ToDef and ToOff flags of a check result's settings are judged the way New-PlPlan judges;
#   - every row gets at least one way to change it, or a sentence that says who changes it and why Palisade does not;
#   - a setting has a switch when one command flips it: the recommended value when it is off, and when it is on the
#     one command after which the check no longer passes. The Hardened tick box of its row ticks that command for
#     Review and apply; the details window (a double-click or Enter) offers every command;
#   - a command that takes the user somewhere is enabled only when there is something to show there.
#
# Tier says what a command does to this PC:
#   Journal  Palisade writes it after a review; the change is journaled and can be restored
#   Once     Palisade does it after a review, and it cannot be undone from the journal
#   Windows  opens the Windows page or console where the change is made; Palisade changes nothing
#   Read     reads or shows something; changes nothing
#   None     nothing to run: Why says where the change is made instead

$script:PlBusyWhy = 'Another task is running. Wait for it to finish.'
# The route targets this PC does not have (Home leaves Local Security Policy out, an older release lacks a Settings
# page), each with the sentence that says so. The window fills it once at start (Get-PlAbsentRoutes, 80_gui.ps1):
# the third fact about the session, beside IsAdmin and Busy.
$script:PlAbsentRoutes = (New-PlMap)
$script:PlTierNotes = @{
    Journal = 'A review opens first; what you apply is journaled and can be restored.'
    Once    = 'A review opens first. This cannot be undone from Palisade.'
    Windows = 'Opens Windows; Palisade changes nothing.'
}
# What gets a thing back that Palisade cannot bring back, by the kind of what was changed ($script:PlOnceKinds).
$script:PlOnceNotes = @{
    Appx    = 'A removed app is reinstalled from the Microsoft Store.'
    Process = 'Start the program again to get it back.'
    WmiSub  = 'The journal entry keeps its definition, so an administrator can register it again by hand.'
    Share   = 'The journal entry keeps the folder and the permissions, so it can be shared again by hand.'
}
# The three ways Palisade writes a check. Flag: the property of a setting row that says a plan would write it.
$script:PlWriteModes = @{
    Rec = @{ Id = 'Harden'; Label = 'Set to the recommended value...'; Icon = 'E72E'; Flag = 'ToRec'; Value = 'Recommended'; Can = 'CanHarden'; What = 'the recommended value'; Tail = '' }
    Def = @{ Id = 'Default'; Label = 'Set to the Windows default...'; Icon = 'E777'; Flag = 'ToDef'; Value = 'Default'; Can = 'CanDefault'; What = 'the Windows default'; Tail = ' This usually lowers protection.' }
    Off = @{ Id = 'Off'; Label = 'Switch this protection off...'; Icon = 'E8AB'; Flag = 'ToOff'; Value = 'Off'; Can = 'CanOff'; What = 'the off value'; Tail = ' This lowers protection.' }
}
# What the Hardened tick box of a setting says: what a click does, or why a click cannot flip it.
$script:PlSwitchText = @{
    ReadOnly      = 'Palisade reads this check and does not write it. Open the row to see where it is changed.'
    Review        = 'This check is shown for information and has no on or off position. Open the row to see its values.'
    NotAdmin      = 'Palisade is not running as administrator, so it cannot switch settings. Use Restart as administrator.'
    Pending       = 'Every setting of this check has the recommended value; the status comes from what is running right now (see Detail), and a restart may be pending.'
    Once          = 'Switching this off cannot be undone from the journal, so it is not offered as a switch. Open the row to read what it does.'
    Two           = 'There are two ways to switch this off: the Windows default, and off. Open the row to choose.'
    Unknown       = 'Palisade could not work out where switching this off would end, so it is not offered as a switch. Open the row to see its values.'
    NoOff         = 'The Windows default also meets this recommendation, so there is no off position. Open the row to see its values or to return it to the default.'
    AtDefault     = 'This is what Windows does by default, and it meets the recommendation, so there is nothing to switch off.'
    NoDefault     = 'Windows has no documented default for this setting, so there is nothing to switch back to. A change Palisade made is undone on the Changes tab.'
    TickRec       = 'Tick it, then Review and apply, to set the recommended value.'
    UntickDefault = 'Untick it, then Review and apply, to go back to the Windows default.'
    UntickOff     = 'Untick it, then Review and apply, to switch this protection off.'
    TickedHarden  = 'Ticked: set to the recommended value when you click Review and apply. Click again to leave it as it is.'
    TickedDefault = 'Unticked: back to the Windows default when you click Review and apply. Click again to leave it as it is.'
    TickedOff     = 'Unticked: switched off when you click Review and apply. Click again to leave it as it is.'
}
# Why "Show the flagged items" has nothing to show, by the status of the check. Other: any status not named here.
$script:PlNoItemsWhy = @{
    Pass       = 'The last scan flagged nothing for this check, so there is no item to show.'
    Info       = 'Nothing was flagged in what this session could read. Restart as administrator and scan again for a complete answer.'
    Error      = 'This check could not be evaluated (see Detail), so there is no list of items. Use Check again.'
    NeedsAdmin = 'Reading this needs administrator rights. Use Restart as administrator, then scan again.'
    Other      = 'The last scan did not read the inventory. Untick "Settings only (skip inventory)" and scan again.'
}
# Where each kind of inventory item is changed when Palisade has no action of its own for it, or for anything
# beyond its actions. t: a target Start-PlRoute opens; none: nothing to open.
$script:PlKindRoutes = @{
    Process      = @{ l = 'Open Task Manager'; t = 'taskmgr.exe'; x = 'Task Manager ends a whole process tree, and the processes Palisade does not offer to end (the PID is on its Details tab). A process that comes back is stopped at what starts it: a service, a task or a startup entry.' }
    Service      = @{ l = 'Open Services'; t = 'services.msc'; x = 'Start or stop the service, or choose another start type, in the Services console.' }
    Driver       = @{ l = 'Open Device Manager'; t = 'devmgmt.msc'; x = 'A driver is updated, rolled back or uninstalled with its device. Palisade does not disable drivers: a wrong one can stop Windows from starting.' }
    Task         = @{ l = 'Open Task Scheduler'; t = 'taskschd.msc'; x = 'Edit the task, change what it runs, or delete it in Task Scheduler.' }
    Autorun      = @{ l = 'Open Startup apps in Settings'; t = 'ms-settings:startupapps'; x = 'Windows can switch a startup entry off there without removing it.' }
    Persistence  = @{ l = 'Open Registry Editor'; t = 'regedit.exe'; x = 'Go to the key shown under Location to inspect or change this entry by hand. Export the key first.' }
    WMI          = @{ l = 'Not editable in a Windows console'; t = 'none'; x = 'Windows has no console for WMI subscriptions. To change what one runs, instead of removing it, an administrator uses PowerShell: Get-CimInstance in the namespace root\subscription, then Set-CimInstance.' }
    Certificate  = @{ l = 'Open the computer certificate store'; t = 'certlm.msc'; x = 'The certificate is under Trusted Root Certification Authorities, Certificates. Delete it there only when you know nothing needs it.' }
    Policy       = @{ l = 'Open Registry Editor'; t = 'regedit.exe'; x = 'A policy value returns when Group Policy or MDM sets it, so change it at that source. When a check is listed above, that check writes this value. Otherwise edit it by hand at the key under Location.' }
    Listener     = @{ l = 'Open Resource Monitor'; t = 'resmon.exe'; x = 'The Network tab lists listening ports with their process. A listener that belongs to a service is stopped with that service, and any listener can be blocked with a firewall rule.' }
    Share        = @{ l = 'Open Shared Folders'; t = 'fsmgmt.msc'; x = 'Change who may connect to a share, or see who is connected, under Shares and Sessions. Administrative shares such as C$ come back after a restart.' }
    FirewallRule = @{ l = 'Open Windows Defender Firewall'; t = 'wf.msc'; x = 'Edit the ports, programs and addresses of the rule, or delete it, under Inbound Rules.' }
    StoreApp     = @{ l = 'Open Installed apps in Settings'; t = 'ms-settings:appsfeatures'; x = 'Windows uninstalls an app for the signed-in user there, and Advanced options can reset it. An app that is part of Windows has no Uninstall entry.' }
    Audit        = @{ l = 'Open Local Security Policy'; t = 'secpol.msc'; x = 'Every subcategory is under Advanced Audit Policy Configuration, System Audit Policies. A domain Group Policy that sets the audit policy wins over a local change at its next refresh. Event Viewer shows the events under Windows Logs, Security.' }
    EventLog     = @{ l = 'Open Event Viewer'; t = 'eventvwr.msc'; x = 'Event Viewer shows what the log holds and, under Properties, its maximum size and what happens when it is full. Most logs are under Applications and Services Logs. Palisade does not switch the classic logs (Application, System, Security and the like) off.' }
    Software     = @{ l = 'Open Installed apps in Settings'; t = 'ms-settings:appsfeatures'; x = 'Uninstall the program there. Palisade does not run uninstallers: an uninstall command is text from the registry that would run as administrator.' }
}

function Get-PlSentence {
    <#
    .SYNOPSIS
        Returns a text trimmed and closed with a full stop, so it can be joined to other sentences.
    .PARAMETER Text
        The text; an empty text stays empty.
    #>
    param([string]$Text)
    $t = ([string]$Text).Trim()
    if (-not $t) { return '' }
    if ($t.EndsWith('.', [StringComparison]::Ordinal) -or $t.EndsWith('!', [StringComparison]::Ordinal) -or $t.EndsWith('?', [StringComparison]::Ordinal)) { return $t }
    return ($t + '.')
}

function New-PlCommand {
    <#
    .SYNOPSIS
        Creates one command of a listed row.
    .PARAMETER Id
        What the window runs: Harden, Default, Off, Recheck, Action, Restore, Replay, Route, ShowItems, ShowCheck,
        OpenLoc, Report or None.
    .PARAMETER Label
        Button and menu text: an imperative verb phrase, with "..." when a review follows.
    .PARAMETER Explain
        What the command does, in full sentences, naming the values it writes where it writes any.
    .PARAMETER Icon
        Code point of the button's icon as four hexadecimal digits (one of the glyphs pslint has verified).
    .PARAMETER Tier
        Journal, Once, Windows, Read or None.
    .PARAMETER Why
        Why the command cannot run now; a command with a reason is not enabled.
    .PARAMETER Arg
        What the command needs to run (a route target, an inventory action, journal records, a check id).
    #>
    param([string]$Id, [string]$Label, [string]$Explain, [string]$Icon, [string]$Tier, [string]$Why = '', [hashtable]$Arg = (New-PlMap))
    return [pscustomobject]@{ Id = $Id; Label = $Label; Explain = $Explain; Icon = $Icon; Tier = $Tier; Enabled = (-not $Why); Why = $Why; Arg = $Arg }
}

function New-PlRouteCommand {
    <#
    .SYNOPSIS
        Turns a route (label, target, explanation) into a command: a page to open, a list to show, or a sentence
        that says where the change is made.
    .PARAMETER Route
        The route: l (label), t (target) and x (explanation).
    .PARAMETER CheckId
        The check whose items "tab:inventory" lists.
    .PARAMETER Status
        The status of that check in the last scan. Its items can be shown when it is Fail or Warn: only then
        did the scan flag any. Empty: not known, the command stays enabled.
    #>
    param($Route, [string]$CheckId = '', [string]$Status = '')
    $label = [string](Get-PlField $Route 'l' '')
    $target = [string](Get-PlField $Route 't' '')
    $text = [string](Get-PlField $Route 'x' '')
    # A console or Settings page this edition or release of Windows does not have is listed, not enabled, with why.
    $absent = [string]$script:PlAbsentRoutes[$target]
    if ($absent) { return (New-PlCommand -Id 'Route' -Label $label -Explain ($text + ' ' + $script:PlTierNotes['Windows']) -Icon 'E8E5' -Tier 'Windows' -Why $absent -Arg @{ Target = $target }) }
    if ($target -eq 'none') { return (New-PlCommand -Id 'None' -Label $label -Explain $text -Icon 'E711' -Tier 'None' -Why $text) }
    if ($target -eq 'tab:inventory') {
        $why = ''
        if ($Status -and @('Fail', 'Warn') -notcontains $Status) {
            $why = [string]$script:PlNoItemsWhy[$Status]
            if (-not $why) { $why = [string]$script:PlNoItemsWhy['Other'] }
        }
        return (New-PlCommand -Id 'ShowItems' -Label $label -Explain ($text + ' Changes nothing.') -Icon 'E8FD' -Tier 'Read' -Why $why -Arg @{ CheckId = $CheckId })
    }
    return (New-PlCommand -Id 'Route' -Label $label -Explain ($text + ' ' + $script:PlTierNotes['Windows']) -Icon 'E8E5' -Tier 'Windows' -Arg @{ Target = $target })
}

function New-PlWriteCommand {
    <#
    .SYNOPSIS
        Builds the command that writes a check's recommended, default or off value, enabled when a plan in that
        mode would change at least one setting, and otherwise with the reason.
    .PARAMETER Row
        The check result.
    .PARAMETER Rows
        The settings of the check that Palisade can write.
    .PARAMETER Mode
        Rec, Def or Off.
    .PARAMETER Block
        A reason that stops every write of this check now (not applicable, not readable, another task running).
    .PARAMETER IsAdmin
        Whether Palisade runs as administrator; without it a review is a preview.
    #>
    param($Row, [object[]]$Rows, [string]$Mode, [string]$Block = '', [bool]$IsAdmin = $true)
    $spec = $script:PlWriteModes[$Mode]
    $flag = [string]$spec.Flag
    $todo = New-Object System.Collections.Generic.List[object]
    $unread = 0
    foreach ($t in @($Rows)) {
        if ([string](Get-PlField $t 'Status' '') -eq 'Error') { $unread++; continue }
        $v = Get-PlField $t $flag $false
        # $null: the flag could not be worked out when the check was read; the plan decides.
        if ($null -eq $v -or [bool]$v) { $todo.Add($t) }
    }
    $why = $Block
    if (-not $why -and $todo.Count -eq 0) {
        if ($unread -gt 0) { $why = ('{0} setting(s) of this check could not be read (see Detail). Use Check again first.' -f $unread) }
        elseif (-not [bool](Get-PlField $Row ([string]$spec.Can) $false)) {
            if ($Mode -eq 'Def') { $why = 'Windows has no documented default for this setting, so there is nothing to go back to.' }
            else { $why = 'No such value is defined for this setting on this version of Windows.' }
        }
        elseif ($Mode -eq 'Rec' -and [string]$Row.Status -ne 'Pass') { $why = 'Every setting of this check already has the recommended value. The status comes from what is running right now (see Detail); a restart may be pending.' }
        elseif ($Mode -eq 'Rec') { $why = 'Already at the recommended value.' }
        elseif ($Mode -eq 'Def') { $why = 'Already at the Windows default.' }
        else { $why = 'Already switched off.' }
    }
    $total = @($Rows).Count
    $text = ''
    if ($todo.Count -eq 1 -and $total -eq 1) {
        $one = $todo[0]
        $val = Limit-PlText -Text ([string](Get-PlField $one ([string]$spec.Value) '')) -Max 160
        if (-not $val) { $val = [string]$spec.What }
        $text = ('Writes {0} to {1}. Now: {2}.' -f $val, [string](Get-PlField $one 'Location' ''), (Limit-PlText -Text ([string](Get-PlField $one 'Current' '')) -Max 160))
    }
    elseif ($todo.Count -gt 0 -and $todo.Count -eq $total) { $text = ('Writes {0} to all {1} settings of this check.' -f [string]$spec.What, $total) }
    elseif ($todo.Count -gt 0) { $text = ('Writes {0} to {1} of the {2} settings of this check; the others already have it.' -f [string]$spec.What, $todo.Count, $total) }
    else { $text = ('Writes {0} of this check.' -f [string]$spec.What) }
    $text += [string]$spec.Tail
    $tier = 'Journal'
    $onceKind = ''
    foreach ($t in $todo) {
        $tk = [string](Get-PlField $t 'Kind' '')
        if ($script:PlOnceKinds -contains $tk) { $tier = 'Once'; $onceKind = $tk }
    }
    $text += ' ' + $script:PlTierNotes[$tier]
    if ($onceKind) { $text += ' ' + [string]$script:PlOnceNotes[$onceKind] }
    if (-not $IsAdmin) { $text += ' Palisade is not running as administrator, so the review is a preview only.' }
    return (New-PlCommand -Id ([string]$spec.Id) -Label ([string]$spec.Label) -Explain $text -Icon ([string]$spec.Icon) -Tier $tier -Why $why -Arg @{ CheckId = [string]$Row.Id })
}

function Get-PlCheckCommands {
    <#
    .SYNOPSIS
        Returns the commands of a check result: write its recommended, default or off value, read it again, or,
        for a check Palisade only reads, where it is changed.
    .PARAMETER Row
        The check result, as shown on the Security settings tab.
    .PARAMETER IsAdmin
        Whether Palisade runs as administrator.
    .PARAMETER Busy
        Whether a background task is running.
    .PARAMETER From
        The list the row was opened from. Anything but Checks adds "Show in Security settings".
    #>
    param($Row, [bool]$IsAdmin = $true, [bool]$Busy = $false, [string]$From = 'Checks')
    if ($null -eq $Row) { return @() }
    $list = New-Object System.Collections.Generic.List[object]
    $id = [string]$Row.Id
    $chk = Get-PlCheckById $id
    $status = [string]$Row.Status
    if ($null -ne $chk -and (Test-PlCheckChangeable -Check $chk)) {
        $rows = @(@($Row.Targets) | Where-Object { $null -ne $_ -and -not [bool](Get-PlField $_ 'Readonly' $false) })
        $block = ''
        if ($status -eq 'N/A') { $block = 'Does not apply to this PC: ' + (Get-PlSentence -Text ([string]$Row.Current)) }
        elseif ($rows.Count -eq 0 -and $status -eq 'Pass') { $block = 'Nothing to change: ' + (Get-PlSentence -Text ([string]$Row.Current)) }
        elseif ($status -eq 'NeedsAdmin') { $block = 'Reading this setting needs administrator rights. Use Restart as administrator, then scan again.' }
        elseif ($rows.Count -eq 0) { $block = 'This check could not be read: ' + (Get-PlSentence -Text ([string]$Row.Current)) + ' Use Check again first.' }
        elseif ($Busy) { $block = $script:PlBusyWhy }
        $list.Add((New-PlWriteCommand -Row $Row -Rows $rows -Mode 'Rec' -Block $block -IsAdmin $IsAdmin))
        $list.Add((New-PlWriteCommand -Row $Row -Rows $rows -Mode 'Def' -Block $block -IsAdmin $IsAdmin))
        # Only four checks have an explicit off value; for the rest the command would never apply.
        if ([bool](Get-PlField $Row 'CanOff' $false)) { $list.Add((New-PlWriteCommand -Row $Row -Rows $rows -Mode 'Off' -Block $block -IsAdmin $IsAdmin)) }
    }
    else {
        foreach ($r in @(Get-PlList (Get-PlField $chk 'routes'))) { $list.Add((New-PlRouteCommand -Route $r -CheckId $id -Status $status)) }
        if ($list.Count -eq 0) { $list.Add((New-PlCommand -Id 'None' -Label 'Not changed by Palisade' -Explain 'Palisade reads this check and does not write it.' -Icon 'E711' -Tier 'None' -Why 'Palisade reads this check and does not write it.')) }
    }
    $busyWhy = ''
    if ($Busy) { $busyWhy = $script:PlBusyWhy }
    $list.Add((New-PlCommand -Id 'Recheck' -Label 'Check again' -Explain 'Reads this check again without a full scan. Changes nothing.' -Icon 'E72C' -Tier 'Read' -Why $busyWhy -Arg @{ CheckId = $id }))
    if ($From -ne 'Checks') { $list.Add((New-PlCommand -Id 'ShowCheck' -Label 'Show in Security settings' -Explain 'Selects this check on the Security settings tab, next to the value of each of its settings. Changes nothing.' -Icon 'E8FD' -Tier 'Read' -Arg @{ CheckId = $id })) }
    return $list.ToArray()
}

function Get-PlInvCommands {
    <#
    .SYNOPSIS
        Returns the commands of an inventory item: its own actions (disable, enable, remove, reset), the checks
        that own or report it, its file location, and the Windows console where anything else about it is changed.
    .PARAMETER Item
        The inventory item, as shown on the Running & persistence tab.
    .PARAMETER IsAdmin
        Whether Palisade runs as administrator.
    .PARAMETER Busy
        Whether a background task is running.
    #>
    param($Item, [bool]$IsAdmin = $true, [bool]$Busy = $false)
    if ($null -eq $Item) { return @() }
    $list = New-Object System.Collections.Generic.List[object]
    $busyWhy = ''
    if ($Busy) { $busyWhy = $script:PlBusyWhy }
    foreach ($a in @($Item.Actions)) {
        if ($null -eq $a) { continue }
        $label = [string](Get-PlField $a 'Label' '')
        $text = Get-PlActionEffects -Label $label
        $note = [string](Get-PlField $a 'Note' '')
        if ($note) { $text += ' ' + (Get-PlSentence -Text $note) }
        # What the journal cannot undo is known by the kind of the target (Test-PlReversible, $script:PlOnceKinds).
        $tier = 'Journal'
        $tk = [string](Get-PlField (Get-PlField $a 'Target') 'kind' '')
        if ($script:PlOnceKinds -contains $tk) { $tier = 'Once' }
        $text += ' ' + $script:PlTierNotes[$tier]
        if ($tier -eq 'Once') { $text += ' ' + [string]$script:PlOnceNotes[$tk] }
        if (-not $IsAdmin) { $text += ' Palisade is not running as administrator, so the review is a preview only.' }
        $icon = 'E72E'
        if ($label -like 'Enable*') { $icon = 'E8AB' }
        $list.Add((New-PlCommand -Id 'Action' -Label ($label + '...') -Explain $text -Icon $icon -Tier $tier -Why $busyWhy -Arg @{ Action = $a }))
    }
    # Checks that own this setting (Related) or report this item (Findings): their window has the other commands.
    $ids = New-Object System.Collections.Generic.List[string]
    foreach ($src in @([string](Get-PlField $Item 'Related' ''), [string](Get-PlField $Item 'FindingText' ''))) {
        foreach ($c in @($src -split ',')) {
            $cid = ([string]$c).Trim()
            if ($cid -and -not $ids.Contains($cid) -and $null -ne (Get-PlCheckById $cid)) { $ids.Add($cid) }
        }
    }
    foreach ($cid in @($ids | Select-Object -First 2)) {
        $list.Add((New-PlCommand -Id 'ShowCheck' -Label ('Show check ' + $cid) -Explain ('Selects {0} on the Security settings tab; its own window has the commands for that check. Changes nothing.' -f $cid) -Icon 'E8FD' -Tier 'Read' -Arg @{ CheckId = $cid }))
    }
    $path = [string](Get-PlField $Item 'Path' '')
    if ($path -and $path.Contains('\')) {
        $list.Add((New-PlCommand -Id 'OpenLoc' -Label 'Open file location' -Explain 'Opens the folder of this file in File Explorer. Changes nothing.' -Icon 'E838' -Tier 'Read'))
    }
    $route = $script:PlKindRoutes[[string]$Item.Kind]
    if ($null -ne $route) { $list.Add((New-PlRouteCommand -Route $route)) }
    if ($list.Count -eq 0) { $list.Add((New-PlCommand -Id 'None' -Label 'Not changed by Palisade' -Explain 'Palisade lists this item and has no action for it.' -Icon 'E711' -Tier 'None' -Why 'Palisade lists this item and has no action for it.')) }
    return $list.ToArray()
}

function Get-PlEntryCommands {
    <#
    .SYNOPSIS
        Returns the commands of one recorded change: restore the value from before it, or apply it again.
    .DESCRIPTION
        The reasons mirror the entry-only rules of New-PlPlanFromJournal, in its order: not reversible, the
        original change failed, the value was redacted. Rules that need the current state stay with the plan.
    .PARAMETER Row
        The row of the entries list (it keeps the journal record in Record).
    .PARAMETER IsAdmin
        Whether Palisade runs as administrator.
    .PARAMETER Busy
        Whether a background task is running.
    #>
    param($Row, [bool]$IsAdmin = $true, [bool]$Busy = $false)
    if ($null -eq $Row) { return @() }
    $list = New-Object System.Collections.Generic.List[object]
    $rec = Get-PlField $Row 'Record'
    $e = Get-PlField $rec 'Entry'
    $tail = ' ' + $script:PlTierNotes['Journal']
    if (-not [bool](Get-PlField $Row 'Trusted' $true)) { $tail += ' This entry fails the integrity check: it starts unticked in the review and needs the option that allows such entries.' }
    if (-not $IsAdmin) { $tail += ' Palisade is not running as administrator, so the review is a preview only.' }
    $why = ''
    if (-not [bool](Get-PlField $e 'reversible' $true)) { $why = 'This change cannot be undone from the journal (a removed app, for example, has to be reinstalled).' }
    elseif ([string](Get-PlField $e 'result' '') -eq 'Failed' -and -not [bool](Get-PlField $e 'changed' $false)) { $why = 'The original change failed, so there is nothing to restore.' }
    elseif ([string](Get-PlField (Get-PlField $e 'before') 'Data' '') -eq '<redacted>') { $why = 'The value was hidden in the journal because its name looked like a secret, so it cannot be written back.' }
    elseif ($Busy) { $why = $script:PlBusyWhy }
    $before = Limit-PlText -Text ([string](Get-PlField $Row 'Before' '')) -Max 160
    $after = Limit-PlText -Text ([string](Get-PlField $Row 'After' '')) -Max 160
    $loc = [string](Get-PlField $Row 'Location' '')
    # Only a change that hardened protected against something; undoing a Default, Off, restore or replay lifts nothing.
    $undo = 'Whatever the change protected against applies again.'
    if ([string](Get-PlField $e 'action' '') -in @('Default', 'Off', 'Restore', 'Replay')) { $undo = 'That undoes the change.' }
    $list.Add((New-PlCommand -Id 'Restore' -Label 'Restore the value from before this change...' -Explain (('Writes back {0} to {1}. {2}' -f $before, $loc, $undo) + $tail) -Icon 'E7A7' -Tier 'Journal' -Why $why -Arg @{ Records = @($rec) }))
    $why2 = ''
    if ([string](Get-PlField (Get-PlField $e 'after') 'Data' '') -eq '<redacted>') { $why2 = 'The value was hidden in the journal because its name looked like a secret, so it cannot be written again.' }
    elseif ($Busy) { $why2 = $script:PlBusyWhy }
    $list.Add((New-PlCommand -Id 'Replay' -Label 'Apply this change again...' -Explain (('Writes {0} to {1} again, with the side effects the change had.' -f $after, $loc) + $tail) -Icon 'E7A6' -Tier 'Journal' -Why $why2 -Arg @{ Records = @($rec) }))
    $cid = [string](Get-PlField $Row 'CheckId' '')
    if ($cid -and $null -ne (Get-PlCheckById $cid)) {
        $list.Add((New-PlCommand -Id 'ShowCheck' -Label ('Show check ' + $cid) -Explain ('Selects {0} on the Security settings tab with its value as of the last scan. Changes nothing.' -f $cid) -Icon 'E8FD' -Tier 'Read' -Arg @{ CheckId = $cid }))
    }
    return $list.ToArray()
}

function Get-PlBatchCommands {
    <#
    .SYNOPSIS
        Returns the commands of one batch of recorded changes: restore all of it, apply all of it again, or open
        its report.
    .PARAMETER Row
        The row of the batches list (it keeps the journal records in Records).
    .PARAMETER IsAdmin
        Whether Palisade runs as administrator.
    .PARAMETER Busy
        Whether a background task is running.
    #>
    param($Row, [bool]$IsAdmin = $true, [bool]$Busy = $false)
    if ($null -eq $Row) { return @() }
    $list = New-Object System.Collections.Generic.List[object]
    $recs = @(@(Get-PlField $Row 'Records') | Where-Object { $null -ne $_ })
    $why = ''
    if ($recs.Count -eq 0) { $why = 'This batch holds no changes.' }
    elseif ($Busy) { $why = $script:PlBusyWhy }
    $tail = ' ' + $script:PlTierNotes['Journal']
    if (-not $IsAdmin) { $tail += ' Palisade is not running as administrator, so the review is a preview only.' }
    $list.Add((New-PlCommand -Id 'Restore' -Label 'Restore everything this batch changed...' -Explain (('Plans the value from before each of the {0} change(s) of this batch; the review lists them and you choose.' -f $recs.Count) + $tail) -Icon 'E7A7' -Tier 'Journal' -Why $why -Arg @{ Records = $recs }))
    $list.Add((New-PlCommand -Id 'Replay' -Label 'Apply this batch again...' -Explain (('Plans the recorded value of each of the {0} change(s) of this batch again; the review lists them and you choose.' -f $recs.Count) + $tail) -Icon 'E7A6' -Tier 'Journal' -Why $why -Arg @{ Records = $recs }))
    $why3 = ''
    if ($recs.Count -eq 0) { $why3 = 'This batch holds no changes.' }
    $list.Add((New-PlCommand -Id 'Report' -Label 'Open the change report' -Explain 'Opens the HTML report of this batch, with the value before and after each change. Changes nothing.' -Icon 'E9F9' -Tier 'Read' -Why $why3))
    return $list.ToArray()
}

function Get-PlDriftCommands {
    <#
    .SYNOPSIS
        Returns the commands of one difference from a reference snapshot: the check that writes the setting,
        when Palisade has one.
    .PARAMETER Row
        The row of the differences list.
    #>
    param($Row)
    if ($null -eq $Row) { return @() }
    $cid = [string](Get-PlField $Row 'CheckId' '')
    if ($cid -and $null -ne (Get-PlCheckById $cid)) {
        return @((New-PlCommand -Id 'ShowCheck' -Label ('Show check ' + $cid) -Explain ('Selects {0} on the Security settings tab; its own window has the commands that write this setting. Changes nothing.' -f $cid) -Icon 'E8FD' -Tier 'Read' -Arg @{ CheckId = $cid }))
    }
    $text = 'No check of Palisade writes this setting. Change it where it lives; the Setting column says where.'
    return @((New-PlCommand -Id 'None' -Label 'Not changed by Palisade' -Explain $text -Icon 'E711' -Tier 'None' -Why $text))
}

function Get-PlSwitchEnd {
    <#
    .SYNOPSIS
        Says where a check would end if its Windows default, or its off value, were written now.
    .DESCRIPTION
        Pure. Flips: at least one setting would be written and is expected not to pass afterwards, so the check
        stops passing. Stays: settings would be written and every one of them still passes. None: nothing would
        be written. Unknown: a setting that would be written could not be judged. Read from the ToDef / ToOff and
        DefStatus / OffStatus fields that Invoke-PlCheck gives each setting of a check result.
    .PARAMETER Row
        The check result.
    .PARAMETER Mode
        Def (the Windows default) or Off (the off value): a key of $script:PlWriteModes.
    #>
    param($Row, [string]$Mode)
    $flag = [string]$script:PlWriteModes[$Mode].Flag
    $after = 'DefStatus'
    if ($Mode -eq 'Off') { $after = 'OffStatus' }
    $writes = 0
    $flips = $false
    $unknown = $false
    foreach ($t in @(Get-PlField $Row 'Targets' @())) {
        if ($null -eq $t -or [bool](Get-PlField $t 'Readonly' $false)) { continue }
        $v = Get-PlField $t $flag $false
        if ($null -eq $v) { $unknown = $true; continue }
        if (-not [bool]$v) { continue }
        $writes++
        $s = [string](Get-PlField $t $after '')
        if (-not $s) { $unknown = $true }
        elseif ($s -ne 'Pass') { $flips = $true }
    }
    if ($flips) { return 'Flips' }
    if ($unknown) { return 'Unknown' }
    if ($writes -gt 0) { return 'Stays' }
    return 'None'
}

function Get-PlRowSwitch {
    <#
    .SYNOPSIS
        Says what the Hardened tick box of a setting can be ticked to: the one command that flips the setting,
        or the reason there is none. A click ticks that command; Review and apply plans every ticked one.
    .DESCRIPTION
        Pure. On: every setting of the check has a value that passes (the status can still say otherwise while a
        restart is pending). A flip is the recommended value when the check is off, and, when it is on, the one
        command after which it no longer passes: the off value, or the Windows default where that default does
        not itself meet the recommendation. A check Palisade only reads, one shown for information, a session
        without administrator rights, two ways to switch off and a switch-off the journal cannot undo have no
        switch: Tip says why, and the row is opened instead. tests/item_harness.py holds that a flip ends in
        the other position for every check; tests/Combinations.Tests.ps1 holds it for the real engine.
    .PARAMETER Row
        The check result.
    .PARAMETER IsAdmin
        Whether Palisade runs as administrator.
    #>
    param($Row, [bool]$IsAdmin = $true)
    # Judged with no task running: a running task blocks the click when it happens, not the position of the switch.
    $cmds = @(Get-PlCheckCommands -Row $Row -IsAdmin $IsAdmin -Busy $false -From 'Checks')
    $writes = @($cmds | Where-Object { $null -ne $_ -and @('Harden', 'Default', 'Off') -contains [string]$_.Id })
    $status = [string](Get-PlField $Row 'Status' '')
    $sw = [pscustomobject]@{ Has = ($writes.Count -gt 0); On = ($status -eq 'Pass'); Can = $false; Id = ''; Command = $null; Tip = '' }
    if ($writes.Count -eq 0) { $sw.Tip = [string]$script:PlSwitchText['ReadOnly']; return $sw }
    $chk = Get-PlCheckById ([string](Get-PlField $Row 'Id' ''))
    if ([bool](Get-PlField $chk 'info' $false)) { $sw.On = $false; $sw.Tip = [string]$script:PlSwitchText['Review']; return $sw }
    if (@('Pass', 'Fail', 'Warn', 'Info') -notcontains $status) {
        $sw.Tip = [string]$writes[0].Why
        if (-not $sw.Tip) { $sw.Tip = [string]$script:PlSwitchText['Review'] }
        return $sw
    }
    # Set as recommended although the status says otherwise: what is running has not caught up with the settings.
    $rows = @(@(Get-PlField $Row 'Targets' @()) | Where-Object { $null -ne $_ })
    $lead = ''
    if (-not $sw.On -and $rows.Count -gt 0 -and @($rows | Where-Object { [string](Get-PlField $_ 'Status' '') -ne 'Pass' }).Count -eq 0) {
        $sw.On = $true
        $lead = [string]$script:PlSwitchText['Pending'] + ' '
    }
    if (-not $IsAdmin) { $sw.Tip = [string]$script:PlSwitchText['NotAdmin']; return $sw }
    if (-not $sw.On) {
        $h = @($writes | Where-Object { [string]$_.Id -eq 'Harden' }) | Select-Object -First 1
        if ($null -eq $h) { $sw.Tip = [string]$script:PlSwitchText['Review'] }
        elseif (-not $h.Enabled) { $sw.Tip = [string]$h.Why }
        else { $sw.Can = $true; $sw.Id = 'Harden'; $sw.Command = $h; $sw.Tip = ([string]$script:PlSwitchText['TickRec'] + ' ' + [string]$h.Explain) }
        return $sw
    }
    $ends = @{ Default = (Get-PlSwitchEnd -Row $Row -Mode 'Def'); Off = (Get-PlSwitchEnd -Row $Row -Mode 'Off') }
    $live = @($writes | Where-Object { [string]$_.Id -ne 'Harden' -and $_.Enabled })
    $cands = @($live | Where-Object { [string]$ends[[string]$_.Id] -eq 'Flips' })
    if ($cands.Count -eq 1 -and [string]$cands[0].Tier -eq 'Journal') {
        $sw.Can = $true
        $sw.Id = [string]$cands[0].Id
        $sw.Command = $cands[0]
        $sw.Tip = ($lead + [string]$script:PlSwitchText[('Untick' + [string]$cands[0].Id)] + ' ' + [string]$cands[0].Explain)
    }
    elseif ($cands.Count -eq 1) { $sw.Tip = $lead + [string]$script:PlSwitchText['Once'] }
    elseif ($cands.Count -gt 1) { $sw.Tip = $lead + [string]$script:PlSwitchText['Two'] }
    elseif (@($live | Where-Object { [string]$ends[[string]$_.Id] -eq 'Unknown' }).Count -gt 0) { $sw.Tip = $lead + [string]$script:PlSwitchText['Unknown'] }
    elseif ($live.Count -gt 0) { $sw.Tip = $lead + [string]$script:PlSwitchText['NoOff'] }
    elseif (-not [bool](Get-PlField $Row 'CanDefault' $false) -and -not [bool](Get-PlField $Row 'CanOff' $false)) { $sw.Tip = $lead + [string]$script:PlSwitchText['NoDefault'] }
    else { $sw.Tip = $lead + [string]$script:PlSwitchText['AtDefault'] }
    return $sw
}

function Get-PlRowCommands {
    <#
    .SYNOPSIS
        Returns the commands of a row of any list, by the kind of row.
    .PARAMETER Kind
        Check, Inventory, Entry, Batch or Drift.
    .PARAMETER Row
        The row.
    .PARAMETER IsAdmin
        Whether Palisade runs as administrator.
    .PARAMETER Busy
        Whether a background task is running.
    .PARAMETER From
        For a check: the list the row was opened from.
    #>
    param([string]$Kind, $Row, [bool]$IsAdmin = $true, [bool]$Busy = $false, [string]$From = 'Checks')
    if ($Kind -eq 'Check') { return @(Get-PlCheckCommands -Row $Row -IsAdmin $IsAdmin -Busy $Busy -From $From) }
    if ($Kind -eq 'Inventory') { return @(Get-PlInvCommands -Item $Row -IsAdmin $IsAdmin -Busy $Busy) }
    if ($Kind -eq 'Entry') { return @(Get-PlEntryCommands -Row $Row -IsAdmin $IsAdmin -Busy $Busy) }
    if ($Kind -eq 'Batch') { return @(Get-PlBatchCommands -Row $Row -IsAdmin $IsAdmin -Busy $Busy) }
    if ($Kind -eq 'Drift') { return @(Get-PlDriftCommands -Row $Row) }
    return @()
}
#endregion
