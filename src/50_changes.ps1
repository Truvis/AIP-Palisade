#region ---------------------------------------------------------------- Change engine
# Every change follows the same path: plan (before/after preview) -> review -> apply -> read back
# (verify) -> append to the hash-chained journal -> change report. Restore re-applies BEFORE values
# from journal entries; replay re-applies AFTER values (e.g. on another machine).

$script:PlZeroHash = ('0' * 64)
$script:PlJournalLineRe = '^\{"hash":"([0-9a-f]{64})","prev":"([0-9a-f]{64})","entry":(.*)\}$'
$script:PlKnownKinds = @('Registry', 'Service', 'MpPref', 'MpAsr', 'FwProfile', 'FwRule', 'Smb', 'NetProto', 'Feature', 'Audit', 'SecPol', 'EventLog', 'LocalUser', 'Appx', 'Task', 'Process', 'WmiSub', 'Share', 'StartupFile')
# Kinds whose change the journal cannot undo: what was removed is not something Palisade creates.
$script:PlOnceKinds = @('Appx', 'Process', 'WmiSub', 'Share')
$script:PlRegTypes = @('DWord', 'QWord', 'String', 'ExpandString', 'MultiString', 'Binary')

function Get-PlCatalogTargetIndex {
    <#
    .SYNOPSIS
        Indexes every static catalog target by its key, once per runspace, for restore and replay
        allowlisting.
    .DESCRIPTION
        Upper-cased target key -> @{ Target; CheckId } for every static catalog target. Built once per
        runspace, like the parsed catalog it is derived from.
    #>
    if ($null -eq $script:PlStatic['TargetIndex']) {
        $idx = (New-PlMap)
        foreach ($c in @((Get-PlCatalog).checks)) {
            foreach ($t in @(Get-PlList (Get-PlField $c 'targets'))) {
                $k = Get-PlTargetKey $t
                if (-not $idx.ContainsKey($k)) { $idx[$k] = @{ Target = $t; CheckId = [string]$c.id } }
            }
        }
        $script:PlStatic['TargetIndex'] = $idx
    }
    return $script:PlStatic['TargetIndex']
}

function Get-PlCatalogTargetEntry {
    <#
    .SYNOPSIS
        Returns @{ Target; CheckId } of the catalog setting a target is, or $null when it is none.
    .DESCRIPTION
        Since 1.29.0 the setting of a person signed in in another session is a copy of a per-user catalog setting
        under HKU\<SID> (New-PlUserTargetCopy). It is found by its HKCU form, and the target returned is the
        catalog definition copied to that person, so catalog flags cannot be overridden by an edited journal.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    #>
    param($Target)
    $idx = Get-PlCatalogTargetIndex
    $key = Get-PlTargetKey $Target
    if ($idx.ContainsKey($key)) { return @{ Target = $idx[$key].Target; CheckId = [string]$idx[$key].CheckId } }
    $twin = Get-PlHkcuTwin -Target $Target
    if ($null -eq $twin) { return $null }
    $tk = Get-PlTargetKey $twin
    if (-not $idx.ContainsKey($tk)) { return $null }
    return @{ Target = (New-PlUserTargetCopy -Target $idx[$tk].Target -Sid (Get-PlUserTargetSid -Target $Target)); CheckId = [string]$idx[$tk].CheckId }
}

function Get-PlDynAllowRules {
    <#
    .SYNOPSIS
        Lists the per-interface registry settings checks may change (path pattern, value name, check id), once
        per runspace.
    .DESCRIPTION
        Test-PlTargetAllowed asked every check for this list for each registry value outside the catalog: about
        550 lookups per entry of a change file, which a file with thousands of inventory actions turned into
        minutes. The catalog does not change while Palisade runs, so the list is built once.
    #>
    if ($null -eq $script:PlStatic['DynAllow']) {
        $rules = New-Object System.Collections.Generic.List[object]
        foreach ($c in @((Get-PlCatalog).checks)) {
            foreach ($d in @(Get-PlList (Get-PlField $c 'dynAllow'))) {
                if ([string](Get-PlField $d 'kind') -ne 'Registry') { continue }
                $rules.Add([pscustomobject]@{ PathRe = [string]$d.pathRe; Name = [string]$d.name; CheckId = [string]$c.id })
            }
        }
        $script:PlStatic['DynAllow'] = $rules.ToArray()
    }
    return $script:PlStatic['DynAllow']
}

function Get-PlDynAllowCheckId {
    <#
    .SYNOPSIS
        Returns the id of the check whose targets of a kind and property depend on the PC (dynAllow), or ''.
    .DESCRIPTION
        ACCT-PWREQ (1.31.0) lists a target for each enabled local account, so its targets are not in the
        catalog; its dynAllow entry names the kind and the property it may change.
    .PARAMETER Kind
        The target kind, such as LocalUser.
    .PARAMETER Prop
        The property of that kind, such as PasswordRequired.
    #>
    param([string]$Kind, [string]$Prop)
    foreach ($c in @((Get-PlCatalog).checks)) {
        foreach ($d in @(Get-PlList (Get-PlField $c 'dynAllow'))) {
            if ([string](Get-PlField $d 'kind') -eq $Kind -and [string](Get-PlField $d 'prop') -eq $Prop) { return [string]$c.id }
        }
    }
    return ''
}

function Test-PlTargetAllowed {
    <#
    .SYNOPSIS
        Decides whether a target from a change file may be applied: only catalog targets and known inventory
        actions pass.
    .DESCRIPTION
        Allowlist for targets that come from files (restore/replay). Returns @{ Allowed; Reason; Target;
        CheckId }. The returned Target is the catalog definition when one matches, so catalog flags
        (readonly, sensitive, reversible) cannot be overridden by an edited journal.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    #>
    param($Target)
    $kind = [string](Get-PlField $Target 'kind')
    if ($script:PlKnownKinds -notcontains $kind) { return @{ Allowed = $false; Reason = "Unknown target kind '$kind'"; Target = $Target; CheckId = '' } }
    try { $key = Get-PlTargetKey $Target } catch { return @{ Allowed = $false; Reason = $_.Exception.Message; Target = $Target; CheckId = '' } }
    $ce = Get-PlCatalogTargetEntry -Target $Target
    if ($null -ne $ce) {
        $why = 'Catalog setting'
        if (Get-PlUserTargetSid -Target $Target) { $why = 'Catalog setting of a person signed in in another session' }
        return @{ Allowed = $true; Reason = $why; Target = $ce.Target; CheckId = $ce.CheckId }
    }
    if ($kind -eq 'Registry') {
        $path = [string](Get-PlField $Target 'path')
        $name = [string](Get-PlField $Target 'name')
        $type = [string](Get-PlField $Target 'type' 'DWord')
        if ($path -notmatch '^(?i:HKLM|HKCU)\\') { return @{ Allowed = $false; Reason = 'Only HKLM and HKCU paths can be restored or replayed'; Target = $Target; CheckId = '' } }
        foreach ($d in @(Get-PlDynAllowRules)) {
            if ((Test-PlRegex -Text $path -Pattern $d.PathRe) -and [string]::Equals($name, $d.Name, [StringComparison]::OrdinalIgnoreCase)) {
                return @{ Allowed = $true; Reason = 'Per-interface setting of ' + $d.CheckId; Target = $Target; CheckId = $d.CheckId }
            }
        }
        foreach ($a in @((Get-PlRules).invAllow)) {
            if ((Test-PlRegex -Text $path -Pattern ([string]$a.pathRe)) -and (Test-PlRegex -Text $name -Pattern ([string]$a.nameRe))) {
                if ($script:PlRegTypes -notcontains $type) { return @{ Allowed = $false; Reason = "Unsupported registry type '$type'"; Target = $Target; CheckId = '' } }
                return @{ Allowed = $true; Reason = 'Persistence location (inventory action)'; Target = $Target; CheckId = '' }
            }
        }
        return @{ Allowed = $false; Reason = 'Registry value is not a Palisade-managed setting'; Target = $Target; CheckId = '' }
    }
    if ($kind -eq 'Service' -or $kind -eq 'Task' -or $kind -eq 'FwRule') {
        # These providers can only change start type / enabled state of objects that already exist.
        try { $s = Get-PlTargetState $Target } catch { return @{ Allowed = $false; Reason = $_.Exception.Message; Target = $Target; CheckId = '' } }
        if ([bool](Get-PlField $s 'Exists' $false)) { return @{ Allowed = $true; Reason = "Existing $kind (state change only)"; Target = $Target; CheckId = '' } }
        return @{ Allowed = $false; Reason = "$kind does not exist on this system"; Target = $Target; CheckId = '' }
    }
    if ($kind -eq 'StartupFile') {
        # A file is moved between a Startup folder of this PC and the quarantine folder, and nowhere else.
        $why = Get-PlStartupFileRefusal -Path ([string](Get-PlField $Target 'path'))
        if ($why) { return @{ Allowed = $false; Reason = $why; Target = $Target; CheckId = '' } }
        return @{ Allowed = $true; Reason = 'File in a Startup folder (moved to or from quarantine)'; Target = $Target; CheckId = '' }
    }
    if ($kind -eq 'Process' -or $kind -eq 'WmiSub' -or $kind -eq 'Share') {
        return @{ Allowed = $false; Reason = 'A process, a WMI subscription or a file share is only changed from the Running & persistence list, where Palisade has just read it'; Target = $Target; CheckId = '' }
    }
    if ($kind -eq 'EventLog' -and [string](Get-PlField $Target 'prop') -eq 'Enabled') {
        # Every log but the classic ones can be switched on or off from its row (Get-PlInvEventLogs), so a restore
        # or replay may do the same. Its size stays limited to the logs the catalog names (above). The target is
        # rebuilt from its three fields, so nothing else an edited journal adds to it is used.
        $log = [string](Get-PlField $Target 'log')
        $clean = [pscustomobject]@{ kind = 'EventLog'; log = $log; prop = 'Enabled' }
        try { $s = Get-PlTargetState $clean } catch { return @{ Allowed = $false; Reason = $_.Exception.Message; Target = $Target; CheckId = '' } }
        if (-not [bool](Get-PlField $s 'Exists' $false)) { return @{ Allowed = $false; Reason = "Event log '$log' does not exist on this system"; Target = $Target; CheckId = '' } }
        if (Test-PlClassicEventLog -Log $log) { return @{ Allowed = $false; Reason = 'Palisade does not switch the classic logs (Application, System, Security and the like) on or off'; Target = $Target; CheckId = '' } }
        return @{ Allowed = $true; Reason = 'Existing event log (switched on or off only)'; Target = $clean; CheckId = '' }
    }
    if ($kind -eq 'LocalUser' -and [string](Get-PlField $Target 'prop') -eq 'PasswordRequired') {
        # ACCT-PWREQ (1.31.0) has a target for each enabled local account, so a restore or replay may set whether an
        # account that exists must have a password, and nothing else. The target is rebuilt from the RID, so nothing
        # else an edited journal adds to it is used.
        $rid = 0
        if (-not [int]::TryParse([string](Get-PlField $Target 'rid'), [ref]$rid) -or $rid -lt 500) { return @{ Allowed = $false; Reason = 'Not the RID of a local account'; Target = $Target; CheckId = '' } }
        $clean = [pscustomobject]@{ kind = 'LocalUser'; rid = $rid; prop = 'PasswordRequired'; account = ''; rec = $true; def = $true; cmp = 'eq' }
        try { $s = Get-PlTargetState $clean } catch { return @{ Allowed = $false; Reason = $_.Exception.Message; Target = $Target; CheckId = '' } }
        if (-not [bool](Get-PlField $s 'Exists' $false)) { return @{ Allowed = $false; Reason = "No local account with RID $rid on this system"; Target = $Target; CheckId = '' } }
        $clean.account = [string](Get-PlField $s 'Name' '')
        return @{ Allowed = $true; Reason = 'Existing local account (whether it must have a password only)'; Target = $clean; CheckId = (Get-PlDynAllowCheckId -Kind 'LocalUser' -Prop 'PasswordRequired') }
    }
    if ($kind -eq 'Audit') {
        # Every subcategory of the audit policy can be set from its row (Get-PlInvAuditPolicy), so a restore or
        # replay may do the same. The target is rebuilt from the table: only a subcategory Palisade knows is set,
        # and nothing else an edited journal adds to it is used.
        $g = ([string](Get-PlField $Target 'guid')).ToUpperInvariant()
        $known = @(Get-PlAuditCatalog | Where-Object { $_.Guid -eq $g })
        if ($known.Count -eq 0) { return @{ Allowed = $false; Reason = "'$g' is not an audit policy subcategory Palisade knows"; Target = $Target; CheckId = '' } }
        return @{ Allowed = $true; Reason = 'Audit policy subcategory'; Target = [pscustomobject]@{ kind = 'Audit'; guid = $known[0].Guid; sub = $known[0].Name }; CheckId = '' }
    }
    return @{ Allowed = $false; Reason = "$kind targets must match a catalog setting"; Target = $Target; CheckId = '' }
}

function Test-PlReversible {
    <#
    .SYNOPSIS
        Returns $true when the change to a target can be undone from the journal.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    .PARAMETER Before
        The state now, which an undo has to write.
    #>
    param($Target, $Desired, $Before)
    $kind = [string](Get-PlField $Target 'kind')
    # A registry type that .NET has no name for can be read and deleted, and not written.
    if ($kind -eq 'Registry' -and [string](Get-PlField $Before 'Type') -eq 'Unknown') { return $false }
    if ($script:PlOnceKinds -contains $kind) { return $false }
    if (-not [bool](Get-PlField $Target 'reversible' $true)) { return $false }
    if ([bool](Get-PlField $Target 'sensitive' $false)) { return $false }
    if ($kind -eq 'Feature' -and [string](Get-PlField $Desired 'State') -eq 'DisabledWithPayloadRemoved') { return $false }
    return $true
}

function Get-PlPlanNote {
    <#
    .SYNOPSIS
        Builds the review note for one planned change: restart needs, sensitive values, special handling.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param($Check, $Target, $Desired)
    $notes = New-Object System.Collections.Generic.List[string]
    $kind = [string](Get-PlField $Target 'kind')
    if ($kind -eq 'Service' -and $null -ne $Desired -and [string](Get-PlField $Desired 'Status') -eq 'Stopped') {
        $deps = @(Get-PlRunningDependents -Name ([string](Get-PlField $Target 'name')))
        if ($deps.Count -gt 0) { $notes.Add('Stopping it also stops running dependent service(s): ' + ($deps -join ', ') + '.') }
    }
    $os = Get-PlOsInfo
    if ($kind -eq 'Registry') {
        $p = [string](Get-PlField $Target 'path')
        if ($p -match '(?i)\\Policies\\' -and ($os.DomainJoined -or $os.MdmEnrolled)) { $notes.Add('Policy key on a managed device: Group Policy or MDM may overwrite this at the next refresh.') }
        if ($p -match '^(?i)HKCU\\') {
            # 1.28.0: named, not the SID of the console user or "the current user".
            $who = Get-PlSidAccountName -Sid (Get-PlUserHiveSid)
            if (-not $who) { $who = 'the current user' }
            $notes.Add('Per-user setting, applied to the settings of ' + $who + '.')
        }
        $us = Get-PlUserTargetSid -Target $Target
        if ($us) { $notes.Add('Per-user setting, applied to the settings of ' + (Get-PlSidAccountName -Sid $us) + ', who is signed in in another session.') }
    }
    if ($kind -eq 'MpPref' -or $kind -eq 'MpAsr') { $notes.Add('Tamper Protection or Intune/GPO can silently reject local Defender changes; the result is verified after applying.') }
    if ($kind -eq 'Share' -and $null -ne $Desired -and [string](Get-PlField $Desired 'State') -eq 'Absent') {
        $open = Get-PlShareOpenFileCount -Name ([string](Get-PlField $Target 'name'))
        if ($open -gt 0) { $notes.Add(('{0} file(s) in this folder are open over the network right now; they are closed without saving.' -f $open)) }
    }
    if ($null -ne $Check) {
        $imp = [string](Get-PlField $Check 'impactNote' '')
        if ($imp) { $notes.Add($imp) }
    }
    return ($notes -join ' ')
}

function Get-PlPlanGuard {
    <#
    .SYNOPSIS
        Returns a warning when a change could lock out the person running Palisade, so the item starts
        unticked.
    .DESCRIPTION
        Non-empty when applying Desired could cut off the person running Palisade. Such items start unticked
        in the review dialog; the warning is shown in their note.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param($Target, $Desired)
    if ($null -eq $Desired) { return '' }
    $os = Get-PlOsInfo
    $kind = [string](Get-PlField $Target 'kind')
    if ($kind -eq 'Registry' -and $os.RemoteDesktop) {
        $path = [string](Get-PlField $Target 'path')
        $name = [string](Get-PlField $Target 'name')
        $data = ConvertTo-PlNumber (Get-PlField $Desired 'Data')
        # Without the policy value the local one decides (field local of the target).
        if ($null -ne $Target.local -and -not [bool](Get-PlField $Desired 'Exists' $true)) { $data = ConvertTo-PlNumber (Get-PlEffectiveValue -Target $Target -State $Desired) }
        if ($path -match '(?i)\\Terminal Serv(?:er|ices)$' -and $name -eq 'fDenyTSConnections' -and $data -eq 1) {
            return 'You are connected over Remote Desktop: this disconnects you and blocks reconnecting.'
        }
    }
    # A firewall profile that ignores its allow rules (shields up, or a policy that drops the local rules) also
    # drops the rule a remote session came in on, whenever the connection runs over a network of that profile.
    $ssh = [bool](Get-PlField $os 'RemoteSSH' $false)
    if ($os.RemoteDesktop -or $os.RemotePS -or $ssh) {
        $shield = ''
        if ($kind -eq 'FwProfile' -and [string](Get-PlField $Target 'prop') -eq 'AllowInboundRules' -and [string](Get-PlField $Desired 'Local') -eq 'False') {
            $shield = [string](Get-PlField $Target 'profile')
        }
        if ($kind -eq 'Registry' -and [string](Get-PlField $Target 'path') -match '(?i)\\Policies\\Microsoft\\WindowsFirewall\\(Domain|Private|Public|Standard)Profile$') {
            $fwProfile = $Matches[1]
            $name = [string](Get-PlField $Target 'name')
            $data = ConvertTo-PlNumber (Get-PlField $Desired 'Data')
            if (($name -eq 'AllowLocalPolicyMerge' -and $data -eq 0) -or ($name -eq 'DoNotAllowExceptions' -and $data -eq 1)) { $shield = $fwProfile }
        }
        if ($shield) {
            $how = 'over Remote Desktop'
            if (-not $os.RemoteDesktop) { $how = 'over PowerShell remoting'; if ($ssh) { $how = 'over SSH' } }
            return ('You are connected {0}: on a network of the {1} profile Windows then ignores the rule that lets your connection in, which ends the session and blocks reconnecting.' -f $how, $shield)
        }
    }
    if ($kind -eq 'FwRule' -and ($os.RemoteDesktop -or $os.RemotePS -or $ssh)) {
        # The rule the session came in through (1.35.0, R-506): by its port, not its name, as the ports can be others.
        $r = $null; $pf = $null
        try { $r = Get-PlExactFwRule -Name ([string](Get-PlField $Target 'name')); if ($null -ne $r) { $pf = $r | Get-NetFirewallPortFilter -ErrorAction Stop } } catch { }
        $in = @()
        if ($os.RemoteDesktop) { $in += [string](Get-PlRegValue -Path 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'PortNumber' -Default 3389) }
        if ($os.RemotePS) { $in += '5985'; $in += '5986' }
        if ($ssh) { $in += '22' }
        $hit = $false
        if ($null -ne $pf) { foreach ($lp in @($pf.LocalPort)) { if ([string]$lp -eq 'Any' -or $in -contains [string]$lp) { $hit = $true } } }
        $allow = ((ConvertTo-PlFwText -Rule -Prop 'Action' -Value (Get-PlField $r 'Action')) -ne 'Block')
        $on = ConvertTo-PlBool (Get-PlField $Desired 'Enabled')
        if ($hit -and (ConvertTo-PlFwText -Rule -Prop 'Direction' -Value (Get-PlField $r 'Direction')) -eq 'Inbound' -and $on -ne $allow) {
            return 'You are connected from another computer, and this firewall rule decides about the port of your connection: the change can end the session and block reconnecting.'
        }
    }
    if ($kind -eq 'Service') {
        $n = [string](Get-PlField $Target 'name')
        $stopping = ([string](Get-PlField $Desired 'Status') -eq 'Stopped' -or [string](Get-PlField $Desired 'Start') -eq 'Disabled')
        if ($stopping -and $os.RemoteDesktop -and $n -in @('TermService', 'UmRdpService', 'SessionEnv')) { return 'You are connected over Remote Desktop: stopping this service ends your session.' }
        if ($stopping -and $os.RemotePS -and $n -eq 'WinRM') { return 'This session runs over PowerShell remoting: stopping WinRM ends it.' }
        if ($stopping -and $ssh -and $n -eq 'sshd') { return 'You are connected over SSH: once this service is stopped you cannot connect again.' }
    }
    if ($kind -eq 'LocalUser' -and -not [string](Get-PlField $Target 'prop') -and -not (ConvertTo-PlBool (Get-PlField $Desired 'Enabled'))) {
        $u = $null
        try { $u = Get-PlLocalUserState -Rid ([int](Get-PlField $Target 'rid')) } catch { }
        if ($null -ne $u -and $u.Exists -and $os.CurrentUserSid -and $u.Sid -eq $os.CurrentUserSid) {
            return 'You are signed in with this account: disabling it can lock you out once you sign off.'
        }
        if ($null -ne $u -and $u.Exists -and [bool]$u.Enabled -and [string](Get-PlField $Target 'rid') -eq '500') {
            $other = Test-PlOtherAdmin
            if ($null -eq $other) { return 'Palisade could not read whether another administrator account is left. Without one, nobody can administer this PC any more.' }
            if (-not $other) { return 'No other enabled account is in the Administrators group: nobody could administer this PC any more. Make another administrator first.' }
        }
    }
    return ''
}

function Get-PlConfiguredNote {
    <#
    .SYNOPSIS
        Returns a note when hardening a baseline setting would overwrite a value someone deliberately
        configured.
    .DESCRIPTION
        Non-empty when hardening a generated baseline setting would overwrite a value that someone set: the
        value exists and is not the Windows default. It may be stricter than the baseline (for example from
        CIS or a STIG), and a Group Policy or Intune value is reapplied anyway. The right data stored with another
        registry type than the setting has is no such choice: Palisade wrote 40 of them so up to 1.32.0.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER Before
        State read before the change.
    .PARAMETER Mode
        Plan mode; only Recommended plans get the note.
    #>
    param($Check, $Target, $Before, [string]$Mode)
    if ($Mode -ne 'Recommended' -or $null -eq $Before) { return '' }
    if ([string](Get-PlField $Check 'cat') -ne 'MSB' -or [string](Get-PlField $Target 'kind') -ne 'Registry') { return '' }
    if (-not [bool](Get-PlField $Before 'Exists' $false)) { return '' }
    $def = Get-PlDefaultEffective $Target
    if ($null -ne $def -and (Test-PlValueEqual (Get-PlField $Before 'Data') $def)) { return '' }
    if (-not (Test-PlRegTypeFits -Target $Target -State $Before) -and (Test-PlTargetPass -Target $Target -State $Before) -eq 'Warn') { return '' }
    return 'This value was set by an administrator, a script, Group Policy or Intune, and it may be stricter than the baseline value.'
}

function Get-PlStateForEval {
    <#
    .SYNOPSIS
        Returns the state a target will have after a change, in the shape Test-PlTargetPass reads.
    .DESCRIPTION
        The state a target will be in after Desired is applied, in the shape Test-PlTargetPass reads. A
        service change with no Status keeps the current status (Set-PlServiceState leaves it alone).
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER Before
        State read before the change.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param($Target, $Before, $Desired)
    if ([string](Get-PlField $Target 'kind') -eq 'Service' -and -not [string](Get-PlField $Desired 'Status')) {
        return [pscustomobject]@{ Exists = [bool](Get-PlField $Desired 'Exists' $true); Start = (Get-PlField $Desired 'Start'); Status = (Get-PlField $Before 'Status') }
    }
    return $Desired
}

function Get-PlWeakeningNote {
    <#
    .SYNOPSIS
        Returns a warning when a restore or replay would lower protection compared with now.
    .DESCRIPTION
        Non-empty when an item would lower protection: a catalog setting that passes now would fail, or a
        removed/disabled autostart entry, service, task or firewall rule comes back.
        With FromFile also when the result does not pass, whatever the setting is now, when a service or task
        that runs now would be switched off, when a value Windows needs would be deleted, and when a value would be
        written with another registry type than the setting has. Those are choices the user of this PC made when they
        come from its own list or journal, and somebody else's when they come from a file.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER Before
        Current state of the target.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    .PARAMETER CheckId
        Catalog check of the journal entry, when known.
    .PARAMETER FromFile
        The change comes from a change file or from a profile file, not from this PC.
    #>
    param($Target, $Before, $Desired, [string]$CheckId, [switch]$FromFile)
    if ($null -eq $Before -or $null -eq $Desired) { return '' }
    $kind = [string](Get-PlField $Target 'kind')
    $tk = Get-PlTargetKey $Target
    $ref = $null
    $ce = Get-PlCatalogTargetEntry -Target $Target
    if ($null -ne $ce) {
        $ref = $Target
        if (-not $CheckId) { $CheckId = [string]$ce.CheckId }
    }
    elseif ($kind -eq 'Registry') {
        # A per-interface setting (NET-NETBT) is not in the static index: its check lists a target for each
        # interface there is now, and the one with this key says what passes. The check is found by the path,
        # and the target taken from the check, not from the entry, which a change file could have written.
        $path = [string](Get-PlField $Target 'path'); $name = [string](Get-PlField $Target 'name')
        foreach ($d in @(Get-PlDynAllowRules)) {
            if (-not (Test-PlRegex -Text $path -Pattern $d.PathRe) -or -not [string]::Equals($name, $d.Name, [StringComparison]::OrdinalIgnoreCase)) { continue }
            $chk = Get-PlCheckById $d.CheckId
            if ($null -eq $chk) { continue }
            foreach ($ct in @(Get-PlCheckTargets -Check $chk)) {
                if ((Get-PlTargetKey $ct) -eq $tk) { $ref = $ct; $CheckId = [string]$d.CheckId; break }
            }
            if ($null -ne $ref) { break }
        }
    }
    elseif ($kind -eq 'LocalUser' -and [string](Get-PlField $Target 'prop') -eq 'PasswordRequired') {
        # ACCT-PWREQ (1.31.0) lists a target for each enabled local account; the one with this key says what passes.
        $cid = Get-PlDynAllowCheckId -Kind 'LocalUser' -Prop 'PasswordRequired'
        $chk = $null
        if ($cid) { $chk = Get-PlCheckById $cid }
        if ($null -ne $chk) {
            foreach ($ct in @(Get-PlCheckTargets -Check $chk)) {
                if ((Get-PlTargetKey $ct) -eq $tk) { $ref = $ct; $CheckId = $cid; break }
            }
        }
    }
    if ($null -ne $ref) {
        $now = Test-PlTargetPass -Target $ref -State $Before
        $then = Test-PlTargetPass -Target $ref -State (Get-PlStateForEval -Target $ref -Before $Before -Desired $Desired)
        if ($FromFile) { $typeNote = Get-PlFileTypeNote -Target $ref -Desired $Desired; if ($typeNote) { return $typeNote } }
        if ($now -eq 'Pass' -and $then -ne 'Pass') { return ($CheckId + ' passes now and would not afterwards.') }
        if ($FromFile -and $then -ne 'Pass') { return ($CheckId + ' would not pass after this change.') }
        return ''
    }
    $eb = [bool](Get-PlField $Before 'Exists' $false)
    $ed = [bool](Get-PlField $Desired 'Exists' $true)
    if ($kind -eq 'Registry') {
        if (-not $ed) {
            # Deleting an autostart entry lowers nothing. These four are values Windows has and works with: without
            # Shell and Userinit nobody gets a desktop, and the other two say where the Startup folders are.
            if ($FromFile -and $eb -and (Test-PlRegex -Text ([string](Get-PlField $Target 'path') + '\' + [string](Get-PlField $Target 'name')) -Pattern $script:PlNeededValueRe)) { return 'Deletes a value that Windows needs when somebody signs in.' }
            return ''
        }
        # Values outside the catalog are either persistence locations (Run keys, Winlogon, IFEO, AppInit and so
        # on), where the data is a command, or per-interface settings. Writing a command is flagged whether it
        # creates the value or replaces one: a change file could otherwise point an existing autostart entry at
        # another program in a row that starts ticked.
        $persist = Test-PlInvAllowed -Path ([string](Get-PlField $Target 'path')) -Name ([string](Get-PlField $Target 'name'))
        if ($persist) {
            if (-not $eb) { return 'Re-creates an autostart or persistence entry that was removed.' }
            if (-not (Test-PlStateEqual -Target $Target -A $Before -B $Desired)) { return 'Changes what an existing autostart or persistence entry runs.' }
            return ''
        }
        if (-not $eb) { return 'Creates a registry value that is not there now.' }
        return ''
    }
    if ($kind -eq 'Service' -and $eb) {
        $sb = [string](Get-PlField $Before 'Start'); $sd = [string](Get-PlField $Desired 'Start')
        if ($sb -eq 'Disabled' -and $sd -and $sd -ne 'Disabled') { return 'Re-enables a service that was disabled.' }
        if ($FromFile) {
            # A change file that stops the security software or the logging of a PC looks like hardening of a service.
            if ($sd -eq 'Disabled' -and $sb -ne 'Disabled') { return 'Disables a service that is enabled now.' }
            # And one that starts what was not running, Remote Registry for example, opens it (1.35.0, R-512).
            if ($sd -like 'Automatic*' -and $sb -and $sb -notlike 'Automatic*') { return 'Makes a service start with Windows that did not.' }
            if ([string](Get-PlField $Desired 'Status') -eq 'Running' -and [string](Get-PlField $Before 'Status') -eq 'Stopped') { return 'Starts a service that is not running now.' }
            if ($sd -eq 'Manual' -and $sb -and $sb -ne 'Manual') { return 'Stops a service from starting with Windows.' }
            if ([string](Get-PlField $Desired 'Status') -eq 'Stopped' -and [string](Get-PlField $Before 'Status') -eq 'Running') { return 'Stops a service that is running now.' }
        }
    }
    if ($kind -eq 'StartupFile' -and [string](Get-PlField $Desired 'State') -eq 'Present' -and [string](Get-PlField $Before 'State') -ne 'Present') {
        return 'Puts a file back into a Startup folder, where Windows starts it at every sign-in.'
    }
    if (($kind -eq 'Task' -or $kind -eq 'FwRule') -and $eb) {
        $on = ConvertTo-PlBool (Get-PlField $Before 'Enabled')
        $to = ConvertTo-PlBool (Get-PlField $Desired 'Enabled')
        if ($kind -eq 'Task') {
            if (-not $on -and $to) { return 'Re-enables a scheduled task that was disabled.' }
            if ($FromFile -and $on -and -not $to) { return 'Disables a scheduled task that is enabled now.' }
            return ''
        }
        if ($on -eq $to) { return '' }
        # 1.32.0: a rule that blocks protects while it is on, so for one the direction is the other way round.
        $blocks = Test-PlFwRuleBlocks -Name ([string](Get-PlField $Target 'name'))
        if ($to -and -not $blocks) { return 'Re-enables a firewall rule that was disabled.' }
        if ($on -and $blocks) { return 'Switches off a firewall rule that blocks connections.' }
        return ''
    }
    # 1.32.0: what the PC records. A change file that switches a log or auditing off hides what comes after it
    # (ATT&CK T1685.001), and until then its row started ticked, without a word.
    if ($kind -eq 'EventLog' -and [string](Get-PlField $Target 'prop') -eq 'Enabled') {
        if ((ConvertTo-PlBool (Get-PlField $Before 'Value')) -and -not (ConvertTo-PlBool (Get-PlField $Desired 'Value'))) { return 'Switches off an event log that records now.' }
    }
    if ($kind -eq 'Audit') {
        $lost = @(Get-PlAuditLost -Before (Get-PlField $Before 'Value') -Desired (Get-PlField $Desired 'Value'))
        if ($lost.Count -gt 0) { return ('Stops auditing the ' + ($lost -join ' and ') + ' events of this subcategory.') }
    }
    return ''
}

# Winlogon starts these two when somebody signs in, and the two shell folders are the Startup folders. In HKCU only the
# Startup folder of the user is one that Windows itself writes.
$script:PlNeededValueRe = '(?i)^(?:HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\(?:Shell|Userinit)|HK(?:LM|CU)\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders\\(?:Common )?Startup)$'

function Get-PlFileTypeNote {
    <#
    .SYNOPSIS
        Returns a warning when a file would write a registry setting with another value type than the setting has.
    .DESCRIPTION
        Windows can ignore a value whose type it does not expect (RegGetValue with a type restriction fails for it),
        and the check reads the number in it all the same (Test-PlRegTypeFits). A file that names no type is no
        better.
    .PARAMETER Target
        The catalog target.
    .PARAMETER Desired
        The state the file asks for.
    #>
    param($Target, $Desired)
    if ([string](Get-PlField $Target 'kind') -ne 'Registry' -or -not [bool](Get-PlField $Desired 'Exists' $true)) { return '' }
    $got = [string](Get-PlField $Desired 'Type' '')
    if ($got -and (Test-PlRegTypeFits -Target $Target -State $Desired)) { return '' }
    if (-not $got) { $got = 'none' }
    return ('The file writes this setting with the registry type {0}, and its type is {1}, so Windows may ignore the value.' -f $got, [string](Get-PlField $Target 'type' 'DWord'))
}

function Test-PlFwRuleBlocks {
    <#
    .SYNOPSIS
        Returns $true when a firewall rule blocks connections. A rule that cannot be read counts as one that allows.
    .PARAMETER Name
        Firewall rule name (not the display name).
    #>
    param([string]$Name)
    try {
        $r = Get-PlExactFwRule -Name $Name
        # As a number where the firewall module runs in the compatibility layer of PowerShell 7.
        return ($null -ne $r -and (ConvertTo-PlFwText -Prop 'Action' -Value $r.Action -Rule) -eq 'Block')
    }
    catch { return $false }
}

function Get-PlAuditLost {
    <#
    .SYNOPSIS
        Names the events (success, failure) that an audit subcategory records before a change and not after it.
    .PARAMETER Before
        The setting now: 0 none, 1 success, 2 failure, 3 both.
    .PARAMETER Desired
        The setting the change writes, in the same numbers.
    #>
    param($Before, $Desired)
    $was = ConvertTo-PlNumber $Before
    $new = ConvertTo-PlNumber $Desired
    if ($null -eq $was) { return }
    # A change without a number is refused when it is applied; until then it is read as the worst it can be (R-509).
    if ($null -eq $new) { $new = 0 }
    if (([int]$was -band 1) -and -not ([int]$new -band 1)) { 'success' }
    if (([int]$was -band 2) -and -not ([int]$new -band 2)) { 'failure' }
}

function New-PlPlanItem {
    <#
    .SYNOPSIS
        Creates one planned change with its before and after values, side effects and review flags.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER Before
        State read before the change; $null when it could not be read.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    .PARAMETER Action
        Harden, Default, Off, Restore, Replay or Inventory.
    .PARAMETER CheckId
        Id of the catalog check this belongs to.
    .PARAMETER Title
        Title of the check or action.
    .PARAMETER Source
        Where the change came from, shown in the review dialog and recorded in the journal.
    .PARAMETER Note
        Review note shown next to the change.
    .PARAMETER Impact
        Impact level of the change (None, Low, Medium, High or Review).
    .PARAMETER Reboot
        Whether the change needs a restart.
    .PARAMETER Does
        What the check or action does, in one or two sentences.
    .PARAMETER SideEffects
        The side effects people may notice after the change.
    .PARAMETER Advice
        The catalog advice to read before applying (impactNote); left out when it repeats the side effects.
    #>
    param($Target, $Before, $Desired, [string]$Action, [string]$CheckId = '', [string]$Title = '', [string]$Source = '', [string]$Note = '', [string]$Impact = '', [bool]$Reboot = $false,
          [string]$Does = '', [string]$SideEffects = '', [string]$Advice = '')
    $kind = [string](Get-PlField $Target 'kind')
    $beforeText = '(unreadable)'
    if ($null -ne $Before) { $beforeText = Format-PlState -Target $Target -State $Before }
    return [pscustomobject]@{
        PlanId       = [guid]::NewGuid().ToString()
        Include      = $true
        Action       = $Action
        CheckId      = $CheckId
        Title        = (ConvertTo-PlVisibleText -Text $Title)
        Kind         = $kind
        Key          = (Get-PlTargetKey $Target)
        Location     = (Get-PlTargetLabel $Target)
        Target       = $Target
        Before       = $Before
        BeforeText   = $beforeText
        After        = $Desired
        AfterText    = (Format-PlState -Target $Target -State $Desired)
        Impact       = $Impact
        Reboot       = $Reboot
        Reversible   = (Test-PlReversible -Target $Target -Desired $Desired -Before $Before)
        Sensitive    = [bool](Get-PlField $Target 'sensitive' $false)
        Source       = $Source
        Note         = $Note
        Does         = $Does
        SideEffects  = $SideEffects
        Tip          = (Join-PlTip -Does $Does -SideEffects $SideEffects -Advice $Advice)
        Trusted      = $true
        CanApply     = $true
        Blocked      = $false
        Override     = $false
        Status       = 'Pending'
        VerifiedText = ''
        Message      = ''
        EntryId      = ''
    }
}

# Notes of items that start unticked for safety; Select all and -Include * leave them alone.
$script:PlSafetyNoteRe = '^(?:Blocked|Journal integrity|OVERRIDE|LOCKOUT RISK|LOWERS PROTECTION, not selected|ALREADY CONFIGURED|Current state unreadable)'

function Test-PlItemBlocked {
    <#
    .SYNOPSIS
        True when a plan item failed the change-file allowlist or integrity check.
    .PARAMETER Item
        A plan item.
    #>
    param($Item)
    return ([bool](Get-PlField $Item 'Blocked' $false) -or ([string](Get-PlField $Item 'Note' '') -match '^(?:Blocked|Journal integrity)'))
}

function Test-PlItemApplicable {
    <#
    .SYNOPSIS
        True when a plan item may be applied if ticked: the plan did not rule it out, and a Blocked item has an
        explicit override (the untrusted prompt in the window, -AllowUntrusted on the command line).
    .DESCRIPTION
        Invoke-PlPlan applies only items that pass this, whatever their Include says, so no caller can apply a
        redacted value, an allowlist failure or anything else the plan marked as not applicable.
    .PARAMETER Item
        A plan item.
    #>
    param($Item)
    if (-not [bool](Get-PlField $Item 'CanApply' $true)) { return $false }
    if (Test-PlItemBlocked $Item) { return [bool](Get-PlField $Item 'Override' $false) }
    return $true
}

function Test-PlItemBulkSelectable {
    <#
    .SYNOPSIS
        True when Select all (window) and -Include * (command line) may tick a plan item.
    .PARAMETER Item
        A plan item.
    #>
    param($Item)
    if (-not [bool](Get-PlField $Item 'CanApply' $true)) { return $false }
    if (Test-PlItemBlocked $Item) { return $false }
    return ([string](Get-PlField $Item 'Note' '') -notmatch $script:PlSafetyNoteRe)
}

function New-PlPlan {
    <#
    .SYNOPSIS
        Plans the changes for a set of checks in Recommended, Default or Off mode, one item per setting that
        would change.
    .DESCRIPTION
        Plan for catalog checks. Recommended: targets that do not pass. Default/Off: targets that differ
        from that state.
    .PARAMETER CheckIds
        Ids of the checks to plan.
    .PARAMETER Mode
        Recommended, Default or Off.
    .PARAMETER Source
        Where the change came from, shown in the review dialog and recorded in the journal.
    .PARAMETER Considered
        Optional hashtable that receives the key of every setting these checks own, including the ones left
        out because they already pass, so a caller can keep later plans off them.
    .PARAMETER FromFile
        The checks and the mode come from a profile file that does not ship with Palisade: a row that lowers
        protection starts unticked. Otherwise the user asked for exactly that, and the row only says so.
    #>
    param(
        [string[]]$CheckIds,
        [ValidateSet('Recommended', 'Default', 'Off')]
        [string]$Mode = 'Recommended',
        [string]$Source = 'Manual',
        [hashtable]$Considered,
        [switch]$FromFile
    )
    $harden = ($Mode -eq 'Recommended')
    $items = New-Object System.Collections.Generic.List[object]
    $action = @{ Recommended = 'Harden'; Default = 'Default'; Off = 'Off' }[$Mode]
    $planned = (New-PlMap)
    foreach ($id in (Get-PlUniqueStrings $CheckIds)) {
        $chk = Get-PlCheckById $id
        if ($null -eq $chk) { continue }
        if (-not (Test-PlApplies -Check $chk).Applies) { continue }
        $title = [string]$chk.title
        $impact = [string](Get-PlField $chk 'impact' 'None')
        $reboot = [bool](Get-PlField $chk 'reboot' $false)
        foreach ($t in @(Get-PlCheckTargets -Check $chk)) {
            if ([bool](Get-PlField $t 'readonly' $false)) { continue }
            $desired = Get-PlDesiredState -Target $t -Mode $Mode
            if ($null -eq $desired) { continue }
            # Checks can share a setting (for example VBS for both HVCI and Credential Guard): plan it once.
            $tk = Get-PlTargetKey $t
            if ($null -ne $Considered) { $Considered[$tk] = $true }
            if ($planned.ContainsKey($tk)) { continue }
            $planned[$tk] = $true
            $before = $null; $err = ''
            try { $before = Get-PlTargetState $t } catch { $err = $_.Exception.Message }
            # The type is that of the catalog. A text value that is expandable now stays so.
            $desired = Resolve-PlDesiredType -Target $t -Before $before -Desired $desired
            # A service that is not installed is left as it is in every mode: Palisade does not install services, so
            # a plan to give it a start type (RA-SSHD at the Windows default without OpenSSH Server) could only fail.
            if ([string](Get-PlField $t 'kind') -eq 'Service' -and $null -ne $before -and -not [bool](Get-PlField $before 'Exists' $true)) { continue }
            if ($null -ne $before) {
                if ($Mode -eq 'Recommended') { if ((Test-PlTargetPass -Target $t -State $before) -eq 'Pass') { continue } }
                elseif (Test-PlStateEqual -Target $t -A $before -B $desired) { continue }
            }
            # The note, the side effects and the advice of a check describe its recommended setting ("Remote Desktop
            # into this PC stops working"). On a row that takes that setting back they would say the opposite.
            $of = $null; $effects = ''; $advice = ''
            if ($harden) { $of = $chk; $effects = [string](Get-PlField $chk 'effects' ''); $advice = Get-PlCheckAdvice -Check $chk }
            else {
                $effects = 'Puts the Windows default back.'
                if ($Mode -eq 'Off') { $effects = 'Sets the state this check has for "off".' }
                if ((Test-PlTargetPass -Target $t -State (Get-PlStateForEval -Target $t -Before $before -Desired $desired)) -ne 'Pass') { $effects += ' What the recommended setting protects against applies again, and its side effects go away.' }
            }
            $item = New-PlPlanItem -Target $t -Before $before -Desired $desired -Action $action -CheckId $id -Title $title -Source $Source -Note (Get-PlPlanNote -Check $of -Target $t -Desired $desired) -Impact $impact -Reboot $reboot -Does ([string](Get-PlField $chk 'does' '')) -SideEffects $effects -Advice $advice
            if ($err) { $item.Include = $false; $item.Note = 'Current state unreadable: ' + $err }
            else {
                $g = Get-PlPlanGuard -Target $t -Desired $desired
                $cfg = Get-PlConfiguredNote -Check $chk -Target $t -Before $before -Mode $Mode
                $w = ''
                if (-not $harden) { $w = Get-PlWeakeningNote -Target $t -Before $before -Desired $desired -CheckId $id -FromFile:$FromFile }
                if ($g) { $item.Include = $false; $item.Note = ('LOCKOUT RISK, not selected: ' + $g + ' ' + $item.Note).Trim() }
                elseif ($cfg) { $item.Include = $false; $item.Note = ('ALREADY CONFIGURED, not selected: ' + $cfg + ' Tick it to apply anyway. ' + $item.Note).Trim() }
                elseif ($w -and $FromFile) { $item.Include = $false; $item.Note = ('LOWERS PROTECTION, not selected: ' + $w + ' Tick it to apply anyway. ' + $item.Note).Trim() }
                elseif ($w) { $item.Note = ('LOWERS PROTECTION: ' + $w + ' ' + $item.Note).Trim() }
            }
            $items.Add($item)
        }
    }
    return $items.ToArray()
}

function New-PlTogglePlan {
    <#
    .SYNOPSIS
        Plans a quick toggle switched on (recommended value) or off (its off state, or the Windows default).
    .DESCRIPTION
        Quick toggle: On applies the recommendation; Off uses the check's explicit 'off' state when defined
        (e.g. re-enable Remote Desktop), otherwise returns the setting to the Windows default.
    .PARAMETER Toggle
        Label of the quick toggle.
    .PARAMETER On
        Switch the toggle on (recommended value) rather than off.
    #>
    param([string]$Toggle, [bool]$On)
    $chk = @((Get-PlCatalog).checks | Where-Object { [string](Get-PlField $_ 'toggle' '') -eq $Toggle }) | Select-Object -First 1
    if ($null -eq $chk) { throw "Unknown toggle '$Toggle'." }
    if ($On) { return (New-PlPlan -CheckIds @([string]$chk.id) -Mode Recommended -Source ('Toggle on: ' + $Toggle)) }
    $hasOff = $false
    foreach ($t in @(Get-PlCheckTargets -Check $chk)) { if ($null -ne (Get-PlDesiredState -Target $t -Mode Off)) { $hasOff = $true } }
    $mode = 'Default'; if ($hasOff) { $mode = 'Off' }
    return (New-PlPlan -CheckIds @([string]$chk.id) -Mode $mode -Source ('Toggle off: ' + $Toggle))
}

# What people notice after each Running & persistence action (keys are the action labels).
$script:PlActionEffects = @{
    'Stop and disable service'  = 'The service stops now and no longer starts with Windows; programs and features that depend on it stop working until it is re-enabled.'
    'Set service to Manual'     = 'The service no longer starts with Windows, but Windows or an app can still start it on demand.'
    'Disable task'              = 'The task no longer runs on its schedule or triggers; updates or maintenance it performs stop until it is enabled again.'
    'Set auditing to success and failure' = 'Windows writes the events of this audit subcategory to the Security log both when the action succeeds and when it fails. More events fill the Security log sooner, so it reaches less far back at the same size.'
    'Set auditing to success only' = 'Windows writes the events of this audit subcategory to the Security log when the action succeeds, and not when it fails.'
    'Set auditing to failure only' = 'Windows writes the events of this audit subcategory to the Security log when the action fails, and not when it succeeds.'
    'Switch auditing off' = 'Windows stops writing the events of this audit subcategory to the Security log; whoever looks for them there finds nothing new. Group Policy from a domain can set the subcategory again at its next refresh.'
    'Enable service (Manual start)' = 'The service can run again: Windows or a program starts it when it is needed. Nothing starts now, and whatever disabling it had closed is open again.'
    'Enable task'               = 'The task runs again on its schedule and triggers, with the program and the account shown in its details.'
    'Disable firewall rule'     = 'Connections that this rule allowed are blocked unless another rule allows them, so the program may stop accepting network connections.'
    'Remove value'              = 'The program or DLL this value launched no longer starts; if it belongs to legitimate software, that software loses this function.'
    'Clear AppInit_DLLs'        = 'The listed DLLs stop loading into every process; legacy software that relied on AppInit hooks loses them.'
    'Set LoadAppInit_DLLs to 0' = 'AppInit DLLs stop loading into every process; legacy software that relied on AppInit hooks loses them.'
    'Reset to explorer.exe'     = 'Sign-in starts the normal Windows shell again; kiosk setups that replaced the shell on purpose lose their custom shell.'
    'Reset to userinit.exe'     = 'Only the standard userinit.exe runs at sign-in; anything appended to it no longer starts.'
    'Remove app'                = 'The app is removed for every user of this PC, with the data it keeps for them, and is no longer installed for new users.'
    'Reset to the default folder' = 'Windows uses its own Startup folder again; shortcuts and programs in the folder the value pointed to no longer start at sign-in.'
    'End process'               = 'The program stops at once and loses whatever it had not saved. Its memory is discarded, so capture it first if this may be an incident. Processes it started keep running, and whatever launched it (a service, a task, a startup entry) can start it again.'
    'Remove WMI subscription'   = 'The command or script this subscription runs no longer starts when its event occurs. Management software that registered it for its own work loses that function.'
    'Stop sharing'              = 'The folder is no longer reachable over the network. Everyone connected to it is disconnected at once, and files they have open can lose changes that were not saved. The folder and its files stay on this PC.'
    'Disable log'               = 'The log stops recording at once. What it already holds stays until it is cleared, but nothing new is written, so whatever reads this log, a person or a monitoring tool, sees nothing more from it.'
    'Enable log'                = 'The log starts recording at once, fills up to its maximum size and then overwrites its oldest events. It can hold names, addresses or documents from what it records.'
    'Move to quarantine'        = 'The file no longer starts at sign-in. A program it has already started keeps running until it is ended or the user signs out.'
}

function Get-PlActionEffects {
    <#
    .SYNOPSIS
        Returns the side-effect text of an inventory action such as disabling a service or task.
    .DESCRIPTION
        Side-effect text for an inventory action label; unknown labels get a cautious generic sentence.
    .PARAMETER Label
        Label of the inventory action.
    #>
    param([string]$Label)
    $t = $script:PlActionEffects[$Label]
    if ($t) { return [string]$t }
    # An action offered on a process row for what starts it names that after ': ' (Add-PlStarterActions):
    # 'Stop and disable service: Spooler' has the effects of 'Stop and disable service'.
    $cut = ([string]$Label).IndexOf(': ', [StringComparison]::Ordinal)
    if ($cut -gt 0) {
        $t = $script:PlActionEffects[$Label.Substring(0, $cut)]
        if ($t) { return [string]$t }
    }
    return 'Whatever this entry starts or allows stops; if it belongs to legitimate software, that software loses this function.'
}

function New-PlActionPlan {
    <#
    .SYNOPSIS
        Plans inventory actions (disable a service, task, autostart entry or firewall rule) for review.
    .DESCRIPTION
        Plan for inventory actions: each action is @{ Label; Target; Desired; CheckId; Title }.
    .PARAMETER Actions
        Inventory actions: Label, Target, Desired, CheckId, Title and Note.
    .PARAMETER Source
        Where the change came from, shown in the review dialog and recorded in the journal.
    #>
    param([object[]]$Actions, [string]$Source = 'Inventory')
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($a in @($Actions)) {
        $t = Get-PlField $a 'Target'
        $d = Get-PlField $a 'Desired'
        $before = $null; $err = ''
        try { $before = Get-PlTargetState $t } catch { $err = $_.Exception.Message }
        $note = ([string](Get-PlField $a 'Note' '') + ' ' + (Get-PlPlanNote -Check $null -Target $t -Desired $d)).Trim()
        $item = New-PlPlanItem -Target $t -Before $before -Desired $d -Action 'Inventory' -CheckId ([string](Get-PlField $a 'CheckId' '')) -Title ([string](Get-PlField $a 'Title' (Get-PlField $a 'Label' ''))) -Source $Source -Note $note -Impact 'Review' -Does ([string](Get-PlField $a 'Title' (Get-PlField $a 'Label' ''))) -SideEffects (Get-PlActionEffects -Label ([string](Get-PlField $a 'Label' '')))
        $g = Get-PlPlanGuard -Target $t -Desired $d
        if ($err) { $item.Include = $false; $item.Note = 'Current state unreadable: ' + $err }
        elseif (Test-PlStateEqual -Target $t -A $before -B $d) { $item.Include = $false; $item.Note = 'Already in the requested state' }
        elseif ($g) { $item.Include = $false; $item.Note = ('LOCKOUT RISK, not selected: ' + $g + ' ' + $item.Note).Trim() }
        $items.Add($item)
    }
    return $items.ToArray()
}

function Get-PlNotEffectiveHint {
    <#
    .SYNOPSIS
        Explains why a change that was written did not take effect (Tamper Protection, policy, third-party
        AV).
    .PARAMETER Kind
        Target kind.
    #>
    param([string]$Kind)
    if ($Kind -eq 'MpPref' -or $Kind -eq 'MpAsr') { return 'Defender did not keep the new value. Tamper Protection, Intune/Group Policy, or a third-party AV (Defender passive) can block local changes.' }
    if ($Kind -eq 'FwProfile') { return 'Local value changed but Group Policy firewall settings may take precedence.' }
    if ($Kind -eq 'Service') { return 'Start type changed but the service did not reach the requested status (dependent services, or the service is protected).' }
    if ($Kind -eq 'SecPol') { return 'secedit did not apply the value; a domain policy may define it.' }
    if ($Kind -eq 'Feature') { return 'Feature state did not change; a restart or servicing operation may be pending.' }
    if ($Kind -eq 'Process') { return 'The process is still running five seconds after Windows was told to end it; it may be protected or stuck in a driver.' }
    if ($Kind -eq 'WmiSub') { return 'The subscription is still registered; another program may have registered it again at once.' }
    if ($Kind -eq 'Share') { return 'The folder is still shared; another program may have shared it again at once.' }
    if ($Kind -eq 'StartupFile') { return 'The file is not where the change should have left it; another program may have written it again.' }
    return 'The setting was written but reads back differently.'
}

function Get-PlRegKeyOwner {
    <#
    .SYNOPSIS
        Returns the nearest key on a registry path that exists, with its owner: Path, Sid and Name.
    .DESCRIPTION
        A write that would make a key is refused at its parent, so the nearest key that exists is the one that
        refused it. Returns $null when the owner of no key on the path can be read.
    .PARAMETER Path
        Registry key path.
    #>
    param([string]$Path)
    $p = ([string]$Path).TrimEnd('\')
    while ($p) {
        $h = $null
        try {
            $h = Open-PlRegKey -Path $p
            if ($null -ne $h.Key) {
                $sid = $h.Key.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Owner).GetOwner([System.Security.Principal.SecurityIdentifier])
                $name = [string]$sid.Value
                try { $name = [string]$sid.Translate([System.Security.Principal.NTAccount]).Value } catch { }
                return [pscustomobject]@{ Path = $p; Sid = [string]$sid.Value; Name = $name }
            }
        }
        catch { return $null }
        finally { Close-PlRegKey -Handle $h }
        $cut = $p.LastIndexOf('\', [StringComparison]::Ordinal)
        if ($cut -lt 0) { break }
        $p = $p.Substring(0, $cut)
    }
    return $null
}

function Get-PlRegRefusedHint {
    <#
    .SYNOPSIS
        Explains a registry change that Windows refused: who owns the key, and whether Group Policy can still
        set it.
    .DESCRIPTION
        Windows makes some keys with permissions that let administrators only read them. Seen on Windows 11
        26H2: HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\DriverRanking belongs to SYSTEM and gives
        Administrators read access only, so Palisade cannot change NET-WPRANK there. Group Policy is applied
        by a service that runs as SYSTEM, so a policy value in a key of SYSTEM can still be set that way.
        Returns '' when the owner cannot be read.
    .PARAMETER Path
        Registry key path of the target.
    #>
    param([string]$Path)
    $o = Get-PlRegKeyOwner -Path $Path
    if ($null -eq $o) { return '' }
    $text = ('Windows refused it: {0} belongs to {1}, and its permissions do not let this account change it.' -f $o.Path, $o.Name)
    if ([string]::Equals([string]$o.Sid, 'S-1-5-18', [StringComparison]::Ordinal) -and ([string]$o.Path).IndexOf('\Policies\', [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $text += ' Group Policy can still set it, as Windows applies Group Policy as SYSTEM.'
    }
    return $text
}

function Get-PlJournalPath {
    <#
    .SYNOPSIS
        Returns the path of the change journal file.
    #>
    if ($script:Pl.JournalPath) { return $script:Pl.JournalPath }
    throw 'No change journal path (Palisade data directory not initialized).'
}

function Get-PlJournalTailFromStream {
    <#
    .SYNOPSIS
        Returns the hash of the last journal line of an open journal stream: the zero hash for an empty journal,
        $null when the last line is not a whole journal line whose hash fits its text.
    .DESCRIPTION
        Reads backwards from the end instead of the whole file: every append needs only the last line, and a
        full read made a batch of n changes cost n reads of a journal that only grows. The window grows until
        it holds the start of the last non-blank line (or the whole file). A line-feed byte never occurs inside
        a UTF-8 sequence, so decoding from an arbitrary offset cannot shift the last line.
    .PARAMETER Stream
        A readable, seekable stream on the journal.
    #>
    param([System.IO.Stream]$Stream)
    $len = $Stream.Length
    $window = [long]8192
    while ($true) {
        $start = [Math]::Max([long]0, $len - $window)
        $count = [int]($len - $start)
        $buf = New-Object byte[] $count
        [void]$Stream.Seek($start, [System.IO.SeekOrigin]::Begin)
        $got = 0
        while ($got -lt $count) {
            $n = $Stream.Read($buf, $got, $count - $got)
            if ($n -le 0) { break }
            $got += $n
        }
        $text = [System.Text.Encoding]::UTF8.GetString($buf, 0, $got)
        # ReadLines dropped a byte order mark (a journal saved by an editor); String.Trim does not.
        if ($start -eq 0) { $text = $text.TrimStart([char]0xFEFF) }
        $text = $text.TrimEnd()
        $nl = $text.LastIndexOf([char]10)
        if ($text.Length -gt 0 -and ($nl -ge 0 -or $start -eq 0)) {
            $last = $text.Substring($nl + 1).Trim()
            # A line cut short (the PC lost power while it was written) still starts with its hash. An entry that
            # continued from it would be read as untrusted, and so would every entry after it.
            $m = [regex]::Match($last, $script:PlJournalLineRe)
            if ($m.Success -and (Get-PlSha256Hex -Text ($m.Groups[2].Value + $m.Groups[3].Value)) -eq $m.Groups[1].Value) { return $m.Groups[1].Value }
            return $null
        }
        if ($start -eq 0) { return $script:PlZeroHash }
        $window = $window * 4
    }
}

function Open-PlJournalStream {
    <#
    .SYNOPSIS
        Opens the journal for an append as the only writer, waiting while another program has it open.
    .DESCRIPTION
        The open handle is the lock: it allows readers and refuses other writers, so two Palisade processes
        cannot read the same last line and both append to it. Nothing outside the journal's own, admin-only
        folder is involved (a named mutex, used before 1.3.2, can be taken and held by any user). A program
        that has the file open without sharing makes the open fail with a sharing violation; that is retried
        until the timeout, because giving up there would leave a change that was just made unrecorded.
    .PARAMETER Path
        Journal file path.
    .PARAMETER TimeoutSeconds
        How long to wait for the file to become free.
    #>
    param([string]$Path, [int]$TimeoutSeconds = 15)
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ($true) {
        try { return [System.IO.File]::Open($Path, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::Read) }
        catch [System.IO.DirectoryNotFoundException] { throw }
        catch [System.IO.IOException] {
            if ([DateTime]::UtcNow -ge $deadline) { throw ('The change journal is in use by another program and stayed locked for {0} seconds ({1}).' -f $TimeoutSeconds, $_.Exception.Message) }
            Start-Sleep -Milliseconds 50
        }
    }
}

$script:PlMaxJournalBytes = 268435456

function Read-PlSharedLines {
    <#
    .SYNOPSIS
        Reads the lines of a text file without blocking a program that is appending to it.
    .DESCRIPTION
        File.ReadAllLines opens the file so that no writer can open it meanwhile; a journal read in the window
        while the worker appended a change made that append fail. This read shares the file for writing.
    .PARAMETER Path
        File to read (UTF-8, with or without a byte order mark).
    .PARAMETER About
        Optional hashtable that receives, as Security, the owner and the permissions of the file. They are read
        through the handle the lines come from: a second look by path could find another file there.
    #>
    param([string]$Path, [hashtable]$About)
    $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
    try {
        # Read into memory whole, and a change file comes from somebody else: 170,000 entries fit in the limit.
        if ($fs.Length -gt $script:PlMaxJournalBytes) { throw ('{0} is {1:N0} bytes; Palisade reads journals and change files up to {2:N0}.' -f $Path, $fs.Length, $script:PlMaxJournalBytes) }
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8, $true)
        $list = New-Object System.Collections.Generic.List[string]
        while ($true) {
            $line = $sr.ReadLine()
            if ($null -eq $line) { break }
            $list.Add($line)
        }
        if ($null -ne $About) { $About['Security'] = Get-PlStreamSecurity -Stream $fs }
        return , $list.ToArray()
    }
    finally { $fs.Dispose() }
}

function Get-PlStreamSecurity {
    <#
    .SYNOPSIS
        Returns the owner and the permissions of the file behind an open stream, or $null when they cannot be read.
    .PARAMETER Stream
        The open file.
    #>
    param([System.IO.FileStream]$Stream)
    if (-not $script:Pl.IsWindows) { return $null }
    try {
        if ([string]$PSVersionTable.PSEdition -eq 'Core') { return [System.IO.FileSystemAclExtensions]::GetAccessControl($Stream) }
        return $Stream.GetAccessControl()
    }
    catch {
        Write-PlLog ('The permissions of {0} could not be read: {1}' -f $Stream.Name, $_.Exception.GetBaseException().Message)
        return $null
    }
}

# What lets an account change the content of a file, or give itself that right: WriteData, AppendData,
# ChangePermissions, TakeOwnership, GENERIC_ALL, GENERIC_WRITE (the rights Test-PlUserWritable looks for).
$script:PlFileWriteMask = 0x2 -bor 0x4 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000

function Get-PlForeignWriter {
    <#
    .SYNOPSIS
        Names the first account that may change a file and is neither an administrator nor Windows; '' when there
        is none.
    .DESCRIPTION
        Accepts Administrators, SYSTEM and TrustedInstaller, the rights of the owner (the caller checks who that
        is), and Domain Admins and Enterprise Admins, which a domain puts into the Administrators group. Everyone
        else counts, the account that runs Palisade too: what runs as that person without elevation has the
        rights of that account and could change the file.
    .PARAMETER Security
        Permissions as Get-PlStreamSecurity returns them.
    .PARAMETER OwnRules
        Look only at the permissions set on the file itself, not at those it takes over from its folder.
    #>
    param($Security, [switch]$OwnRules)
    $ok = Get-PlTrustedOwnerSids
    foreach ($r in @($Security.GetAccessRules($true, (-not $OwnRules), [System.Security.Principal.SecurityIdentifier]))) {
        if ($null -eq $r -or [string]$r.AccessControlType -ne 'Allow') { continue }
        if (([int]$r.FileSystemRights -band $script:PlFileWriteMask) -eq 0) { continue }
        # A rule that only files below would take over does not apply to the file itself.
        if (([int]$r.PropagationFlags -band [int][System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
        $sid = [string]$r.IdentityReference.Value
        if ($ok -contains $sid -or $sid -eq 'S-1-3-4' -or $sid -match '^S-1-5-21-\d+-\d+-\d+-(?:512|519)$') { continue }
        return (Get-PlSidAccountName -Sid $sid)
    }
    return ''
}

function Get-PlJournalDoubt {
    <#
    .SYNOPSIS
        Says why the entries of a journal or change file cannot be trusted because of who owns the file or may
        change it; '' when only administrators and Windows can.
    .DESCRIPTION
        The hash chain has no key, so whoever can write the file can write a chain that fits. The owner alone does
        not tell: a change file an elevated Palisade saves on the desktop belongs to Administrators, and every
        program of that user can change it.
        The journal itself lies in the data folder, whose permissions Palisade sets at every start. For it, only
        permissions set on the file count on top of the owner, and permissions that cannot be read are no doubt.
    .PARAMETER Path
        The file.
    .PARAMETER Security
        Its owner and permissions, read through the handle its lines came from; $null when they cannot be read.
    .PARAMETER Own
        The file is this computer's own journal.
    #>
    param([string]$Path, $Security, [switch]$Own)
    $owner = 'the file is not owned by Administrators, SYSTEM or TrustedInstaller'
    try {
        if ($Own) { if (-not (Test-PlTrustedOwner -Path $Path)) { return $owner } }
        elseif ($null -eq $Security) { return 'the owner and the permissions of the file cannot be read' }
        elseif ((Get-PlTrustedOwnerSids) -notcontains [string]$Security.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) { return $owner }
        if ($null -eq $Security) { return '' }
        $who = Get-PlForeignWriter -Security $Security -OwnRules:$Own
        if ($who) { return ('{0} can change the file, not only administrators' -f $who) }
        return ''
    }
    catch { return ('the permissions of the file cannot be read (' + $_.Exception.GetBaseException().Message + ')') }
}

function Add-PlJournalEntry {
    <#
    .SYNOPSIS
        Appends one hash-chained entry to the change journal.
    .DESCRIPTION
        Appends one entry: {"hash":H,"prev":P,"entry":E} where H = SHA-256(P + E). The journal is opened once,
        as the only writer: the last line is read and the new line written through the same handle, then
        flushed to disk.
    .PARAMETER Entry
        The journal entry to append (an ordered hashtable).
    .PARAMETER Path
        Journal file path; the default journal when empty.
    .PARAMETER TimeoutSeconds
        How long to wait when another program has the journal open.
    #>
    param([System.Collections.IDictionary]$Entry, [string]$Path, [int]$TimeoutSeconds = 15)
    if (-not $Path) { $Path = Get-PlJournalPath }
    $json = ConvertTo-PlJson -InputObject $Entry -Compress
    $fs = Open-PlJournalStream -Path $Path -TimeoutSeconds $TimeoutSeconds
    try {
        $prev = Get-PlJournalTailFromStream -Stream $fs
        if ($null -eq $prev) {
            # The last line is not a whole journal line. Keep the file as evidence and start a new chain.
            # Copied and emptied through the open handle, which keeps other writers out (R-507): with the file closed for the
            # move, a second Palisade could start the new journal in between, and its entry was moved aside as well.
            $aside = $Path + '.corrupt-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
            # Never over a file kept earlier: two Palisade processes can come here in the same second.
            if (Test-Path -LiteralPath $aside) { $aside += '-' + [guid]::NewGuid().ToString('N').Substring(0, 8) }
            $copy = [System.IO.File]::Open($aside, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
            try { [void]$fs.Seek(0, [System.IO.SeekOrigin]::Begin); $fs.CopyTo($copy); $copy.Flush($true) } finally { $copy.Dispose() }
            $fs.SetLength(0)
            Write-PlLog ('Change journal tail was malformed; moved to ' + $aside + ' and started a new journal. "Open change file" on the Changes tab, or -JournalPath, still reads the entries in it.') 'Warn'
            $prev = $script:PlZeroHash
        }
        $hash = Get-PlSha256Hex -Text ($prev + $json)
        $text = '{"hash":"' + $hash + '","prev":"' + $prev + '","entry":' + $json + "}`n"
        if ($fs.Length -gt 0) {
            # A journal whose last line has no line break (edited by hand) must not get this entry glued to it.
            [void]$fs.Seek(-1, [System.IO.SeekOrigin]::End)
            if ($fs.ReadByte() -ne 10) { $text = "`n" + $text }
        }
        $bytes = $script:Pl.Utf8NoBom.GetBytes($text)
        [void]$fs.Seek(0, [System.IO.SeekOrigin]::End)
        # All of the line or nothing: a disk that fills up half way left a piece of one, and the next change then moved the
        # whole journal aside as damaged (1.35.0, R-507).
        $end = $fs.Length
        try { $fs.Write($bytes, 0, $bytes.Length); $fs.Flush($true) }
        catch { try { $fs.SetLength($end); $fs.Flush($true) } catch { }; throw }
        return $hash
    }
    finally { if ($null -ne $fs) { $fs.Dispose() } }
}

function ConvertFrom-PlJournalBlock {
    <#
    .SYNOPSIS
        Parses the entries of some journal lines with one call of the parser; returns one object per entry, or
        $null when they have to be read one by one.
    .DESCRIPTION
        Pure (1.33.0). A call for each entry was most of the time a journal takes to read. Here the entries stand in
        one JSON array, each followed by a text made up for this call, and the answer counts only when every one of
        these texts is at its place: an entry that is not one whole object by itself (two objects, an open string, a
        comment that goes on) moves or swallows one of them, and nobody can write one that looks right. The parser
        is ConvertFrom-PlJson, as for a single entry, so the values are the same.
    .PARAMETER Entries
        The JSON text of each entry, as the hash of its line covers it.
    #>
    param([string[]]$Entries)
    $mark = [guid]::NewGuid().ToString('N')
    $n = $Entries.Length
    $parts = New-Object string[] (2 * $n)
    for ($i = 0; $i -lt $n; $i++) {
        # An array or a single value may not come out of a list as it comes alone.
        if ($Entries[$i].Length -eq 0 -or [int]$Entries[$i][0] -ne 0x7B) { return $null }
        $parts[2 * $i] = $Entries[$i]
        $parts[2 * $i + 1] = '"' + $mark + $i + '"'
    }
    try { $all = @(ConvertFrom-PlJson -Json ('[' + [string]::Join(',', $parts) + ']')) } catch { return $null }
    if ($all.Length -ne 2 * $n) { return $null }
    $out = New-Object object[] $n
    for ($i = 0; $i -lt $n; $i++) {
        $m = $all[2 * $i + 1]
        if ($m -isnot [string] -or -not [string]::Equals($m, $mark + $i, [StringComparison]::Ordinal)) { return $null }
        $out[$i] = $all[2 * $i]
    }
    return , $out
}

function Test-PlJournalText {
    <#
    .SYNOPSIS
        Verifies the hash chain of journal lines and returns each record with its trust status.
    .DESCRIPTION
        Pure: verifies a sequence of journal lines. Returns records @{ Line; Trusted; Entry; Hash; File; Seq;
        Doubt } plus chain status. Seq orders the records of a journal, which only grows at its end; it is 0 for a
        change file, whose lines can stand in any order. The hash of each line is
        taken over the text of that line. The entries are parsed a hundred at a time (ConvertFrom-PlJournalBlock), and
        one by one where that has no answer, so one bad line leaves the others as they are.
    .PARAMETER Lines
        Text lines to parse.
    .PARAMETER File
        Path of the file the lines came from, kept in each record.
    .PARAMETER InOrder
        The lines stand in the order they were written, as in the journal.
    #>
    param([string[]]$Lines, [string]$File = '', [switch]$InOrder)
    $records = New-Object System.Collections.Generic.List[object]
    $prev = $script:PlZeroHash
    $broken = $false
    $firstBad = 0
    $n = 0
    $rx = New-Object System.Text.RegularExpressions.Regex($script:PlJournalLineRe)
    # As Get-PlSha256Hex does it, without a call for each line.
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $utf8 = [System.Text.Encoding]::UTF8
    # Of each line that is not empty: its number, whether its hash holds, that hash, and the text of its entry
    # ($null when it is not a journal line).
    $rows = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($raw in $Lines) {
            $n++
            $line = ([string]$raw).Trim()
            if (-not $line) { continue }
            $m = $rx.Match($line)
            if (-not $m.Success) { $rows.Add(@($n, $false, '', $null)); continue }
            $h = $m.Groups[1].Value; $p = $m.Groups[2].Value; $ej = $m.Groups[3].Value
            $ok = ($p -eq $prev) -and ([System.BitConverter]::ToString($sha.ComputeHash($utf8.GetBytes($p + $ej))).Replace('-', '') -eq $h)
            $rows.Add(@($n, $ok, $h, $ej))
            $prev = $h
        }
    }
    finally { $sha.Dispose() }
    $texts = New-Object System.Collections.Generic.List[string]
    for ($from = 0; $from -lt $rows.Count; $from += 100) {
        $to = [Math]::Min($from + 100, $rows.Count)
        $texts.Clear()
        for ($i = $from; $i -lt $to; $i++) { if ($null -ne $rows[$i][3]) { $texts.Add([string]$rows[$i][3]) } }
        $entries = $null
        if ($texts.Count -gt 0) { $entries = ConvertFrom-PlJournalBlock -Entries $texts.ToArray() }
        $k = 0
        for ($i = $from; $i -lt $to; $i++) {
            $n, $ok, $h, $ej = $rows[$i]
            if (-not $ok -and -not $broken) { $broken = $true; $firstBad = $n }
            if ($null -eq $ej) { continue }
            $e = $null
            if ($null -ne $entries) { $e = $entries[$k]; $k++ }
            else { try { $e = ConvertFrom-PlJson -Json $ej } catch { if (-not $broken) { $broken = $true; $firstBad = $n }; continue } }
            # An entry exported from an untrusted record stays untrusted, whatever its new chain and file owner say.
            $marked = $false
            if ($null -ne $e) { $u = $e.PSObject.Properties['untrustedSource']; if ($null -ne $u) { $marked = [bool][string]$u.Value } }
            $seq = 0; if ($InOrder) { $seq = $n }
            $records.Add([pscustomobject]@{ Line = $n; Trusted = ((-not $broken) -and -not $marked); Entry = $e; Hash = $h; File = $File; Seq = $seq; Doubt = '' })
        }
    }
    return [pscustomobject]@{ Records = $records.ToArray(); ChainOk = (-not $broken); FirstBadLine = $firstBad; Count = $records.Count }
}

function Read-PlJournal {
    <#
    .SYNOPSIS
        Reads and verifies the change journal (or a change file).
    .DESCRIPTION
        OwnerTrusted is $false, and no record is trusted, when somebody else than an administrator or Windows owns
        the file or may change it; Doubt then says who (Get-PlJournalDoubt).
    .PARAMETER Path
        Journal or change file path; the default journal when empty.
    #>
    param([string]$Path)
    if (-not $Path) { $Path = Get-PlJournalPath }
    if (-not (Test-Path -LiteralPath $Path)) { return [pscustomobject]@{ Path = $Path; Records = @(); ChainOk = $true; FirstBadLine = 0; Count = 0; OwnerTrusted = $true; Doubt = ''; Exists = $false } }
    $own = Test-PlOwnJournal -Path $Path
    $about = (New-PlMap)
    $res = Test-PlJournalText -Lines (Read-PlSharedLines -Path $Path -About $about) -File $Path -InOrder:$own
    $doubt = Get-PlJournalDoubt -Path $Path -Security $about['Security'] -Own:$own
    if ($doubt) { foreach ($r in $res.Records) { $r.Trusted = $false; $r.Doubt = $doubt } }
    return [pscustomobject]@{ Path = $Path; Records = $res.Records; ChainOk = $res.ChainOk; FirstBadLine = $res.FirstBadLine; Count = $res.Count; OwnerTrusted = (-not $doubt); Doubt = $doubt; Exists = $true }
}

function Export-PlJournalSlice {
    <#
    .SYNOPSIS
        Writes selected entries to a new, independently chained change file for replay elsewhere.
    .DESCRIPTION
        Writes selected entries to a new, independently chained JSONL file (portable for replay elsewhere). It is
        written to a temporary file next to the target, which takes its place when it is complete. The journal of
        this computer and the file the entries were read from are refused as the target: the export would leave
        only the selected entries there, in a chain that looks intact.
    .PARAMETER Records
        Journal records as returned by Read-PlJournal.
    .PARAMETER Path
        Path of the change file to create.
    #>
    param([object[]]$Records, [string]$Path)
    if (-not $Path) { throw 'No file to export to.' }
    $Path = [System.IO.Path]::GetFullPath($Path)
    if (Test-PlOwnJournal -Path $Path) { throw ('{0} is the change journal of this PC. Choose another file: the export would replace the whole journal with the selected entries.' -f $Path) }
    $sources = (New-PlMap)
    foreach ($r in @($Records)) { $f = [string](Get-PlField $r 'File' ''); if ($f) { $sources[$f] = $true } }
    foreach ($f in @($sources.Keys)) {
        if ([string]::Equals([System.IO.Path]::GetFullPath($f), $Path, [StringComparison]::OrdinalIgnoreCase)) { throw ('{0} is the file these entries were read from. Choose another file: the export would replace it with the selected entries.' -f $Path) }
    }
    $prev = $script:PlZeroHash
    $sb = New-Object System.Text.StringBuilder
    foreach ($r in @($Records)) {
        $entry = $r.Entry
        if (-not [bool](Get-PlField $r 'Trusted' $true) -and -not [string](Get-PlField $entry 'untrustedSource' '')) {
            # The fresh chain would make an entry that failed the integrity or owner check look trusted when the
            # file is read back (an elevated export is owned by Administrators). The marker sits inside the
            # hashed entry, and Test-PlJournalText never trusts an entry that carries it.
            $entry = $entry.PSObject.Copy()
            $entry | Add-Member -NotePropertyName 'untrustedSource' -NotePropertyValue 'Exported from a journal entry that failed the integrity or owner check' -Force
        }
        $json = ConvertTo-PlJson -InputObject $entry -Compress
        $hash = Get-PlSha256Hex -Text ($prev + $json)
        [void]$sb.Append('{"hash":"' + $hash + '","prev":"' + $prev + '","entry":' + $json + "}`n")
        $prev = $hash
    }
    $temp = $Path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    $guards = New-Object System.Collections.Generic.List[object]
    try {
        [System.IO.File]::WriteAllText($temp, $sb.ToString(), $script:Pl.Utf8NoBom)
        if (Test-Path -LiteralPath $Path) {
            # Another spelling of the same file (a junction, a short name, a share) passes the comparison above.
            # Windows does not delete a file that is open without FileShare.Delete, whatever path names it.
            foreach ($f in (@($sources.Keys) + @([string]$script:Pl.JournalPath))) {
                if ($f -and [System.IO.File]::Exists($f)) { $guards.Add([System.IO.File]::Open($f, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)) }
            }
            Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
        }
        [System.IO.File]::Move($temp, $Path)
    }
    finally {
        foreach ($g in $guards) { $g.Dispose() }
        if ([System.IO.File]::Exists($temp)) { try { [System.IO.File]::Delete($temp) } catch { } }
    }
}

function Get-PlJournalBatches {
    <#
    .SYNOPSIS
        Groups journal records by batch for the Changes tab.
    .DESCRIPTION
        Groups journal records by batch for the Changes tab.
    .PARAMETER Records
        Journal records as returned by Read-PlJournal.
    #>
    param([object[]]$Records)
    # Grouped in one pass with a dictionary: Group-Object searches its groups one by one in Windows PowerShell
    # 5.1, which is slow for a journal with many batches. Same grouping: case-insensitive, first-seen order.
    $map = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase)
    $order = New-Object System.Collections.Generic.List[string]
    foreach ($r in @($Records)) {
        if ($null -eq $r) { continue }
        $b = [string]$r.Entry.batch
        $list = $null
        if (-not $map.TryGetValue($b, [ref]$list)) {
            $list = New-Object System.Collections.Generic.List[object]
            $map[$b] = $list
            $order.Add($b)
        }
        $list.Add($r)
    }
    $out = foreach ($name in $order) {
        $members = $map[$name].ToArray()
        $g = [pscustomobject]@{ Name = $name; Group = $members; Count = $members.Count }
        $first = $g.Group[0].Entry
        $res = @($g.Group | ForEach-Object { [string]$_.Entry.result })
        $notEffective = @($res | Where-Object { $_ -eq 'NotEffective' }).Count
        $failed = @($res | Where-Object { $_ -eq 'Failed' }).Count
        # The row style of the batch list reads Result, as it does for one change: a batch reads as failed when
        # a change in it failed, and as not effective when one did not take effect.
        $worst = 'Applied'
        if ($failed -gt 0) { $worst = 'Failed' } elseif ($notEffective -gt 0) { $worst = 'NotEffective' }
        [pscustomobject]@{
            Seq          = [int](Get-PlField $g.Group[0] 'Seq' 0)
            # Shown text: a change file is written by somebody else. Records keeps the entries as they are.
            Batch        = (ConvertTo-PlVisibleText -Text ([string]$g.Name))
            Time         = (ConvertTo-PlVisibleText -Text ([string]$first.time))
            Computer     = (ConvertTo-PlVisibleText -Text ([string]$first.computer))
            User         = (ConvertTo-PlVisibleText -Text ([string]$first.user))
            Source       = (ConvertTo-PlVisibleText -Text ([string]$first.source))
            Action       = (ConvertTo-PlVisibleText -Text ([string]$first.action))
            Count        = $g.Count
            Applied      = @($res | Where-Object { $_ -eq 'Applied' }).Count
            NotEffective = $notEffective
            Failed       = $failed
            Result       = $worst
            Trusted      = (@($g.Group | Where-Object { -not $_.Trusted }).Count -eq 0)
            Records      = $g.Group
        }
    }
    # Newest first: by the place in the journal, and by time for a change file (New-PlPlanFromJournal says why).
    return @($out | Sort-Object -Property Seq, Time -Descending)
}

function Test-PlOwnJournal {
    <#
    .SYNOPSIS
        Returns $true when a journal path is empty or names this computer's own change journal.
    .PARAMETER Path
        Journal or change file path; empty means the journal itself.
    #>
    param([string]$Path)
    if (-not $Path) { return $true }
    $mine = [string]$script:Pl.JournalPath
    if (-not $mine) { return $false }
    try { return [string]::Equals([System.IO.Path]::GetFullPath($Path), [System.IO.Path]::GetFullPath($mine), [StringComparison]::OrdinalIgnoreCase) }
    catch { return $false }
}

function Test-PlEntryWithoutEffect {
    <#
    .SYNOPSIS
        Returns $true for a journal entry of a change that failed and left the setting as it was.
    .PARAMETER Entry
        The entry of a journal record.
    #>
    param($Entry)
    return ([string](Get-PlField $Entry 'result' '') -eq 'Failed' -and -not [bool](Get-PlField $Entry 'changed' $false))
}

function New-PlPlanFromJournal {
    <#
    .SYNOPSIS
        Plans a restore (back to the before values) or a replay (the after values again) of journal entries.
    .DESCRIPTION
        Restore: return each target to the BEFORE state of the earliest selected entry that changed it. Replay:
        apply the AFTER state of the latest selected entry. Rows that would lower protection keep a warning; they start
        ticked for trusted entries of this computer's own journal (SourceFile empty or the journal itself) and
        unticked for a change file.
    .PARAMETER Records
        Journal records as returned by Read-PlJournal.
    .PARAMETER Mode
        Restore or Replay.
    .PARAMETER AllowUntrusted
        Mark entries that fail the integrity or allowlist check as overridden, so an explicit tick can apply
        them. They still start unticked; without this switch they cannot be applied from the command line, and
        the window asks before applying them.
    .PARAMETER SourceFile
        The change file the records came from, shown as the source; empty (or the path of this computer's
        journal) when they come from the journal itself.
    #>
    param(
        [object[]]$Records,
        [ValidateSet('Restore', 'Replay')]
        [string]$Mode = 'Restore',
        [switch]$AllowUntrusted,
        [string]$SourceFile = ''
    )
    # The journal only grows at its end, so its lines are in order whatever the clock said when they were written: a
    # clock set back made a later entry the "earliest", and a restore then wrote back the wrong value. The lines of a
    # change file can stand in the order somebody selected them, so there the time decides (Seq is 0).
    $ordered = @($Records | Sort-Object -Property 'Seq', @{ Expression = { [string]$_.Entry.time } }, 'Line')
    $byKey = (New-PlOrderedMap)
    foreach ($r in $ordered) {
        $k = [string]$r.Entry.key
        if (-not $k) { continue }
        # 1.28.0: a per-user setting is a setting of each user it was changed for, so each keeps its own entry.
        $us = [string](Get-PlField $r.Entry 'userSid' '')
        if ($us) {
            # The same value stands as HKCU\... when its owner was at the console and as HKU\<SID>\... when they were
            # signed in elsewhere. As two rows, "restore everything" undid the change under one name and then wrote the state
            # between two changes under the other: the setting ended hardened again (1.35.0, R-502).
            $k = [regex]::Replace($k, '(?i)HKU\\' + [regex]::Escape($us) + '\\', 'HKCU\')
            $k += '|' + $us.ToUpperInvariant()
        }
        if ($Mode -eq 'Restore') {
            # An attempt that failed and changed nothing has nothing to restore, so it gives way to the first entry
            # that did change the setting. It stays when there is no other, and its row says why.
            if (-not $byKey.Contains($k) -or ((Test-PlEntryWithoutEffect -Entry $byKey[$k].Entry) -and -not (Test-PlEntryWithoutEffect -Entry $r.Entry))) { $byKey[$k] = $r }
        }
        else { $byKey[$k] = $r }
    }
    $fileName = ''
    if ($SourceFile) { $fileName = [System.IO.Path]::GetFileName($SourceFile) }
    $own = Test-PlOwnJournal -Path $SourceFile
    $hiveSid = ''
    if (-not (Test-PlNoUser)) { $hiveSid = Get-PlUserHiveSid }
    $left = 0
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($k in $byKey.Keys) {
        $r = $byKey[$k]
        $e = $r.Entry
        $jt = Get-PlField $e 'target'
        $desired = Get-PlField $e 'before'
        if ($Mode -eq 'Replay') { $desired = Get-PlField $e 'after' }
        $shortId = [string](Get-PlField $e 'id' '')
        if ($shortId.Length -gt 8) { $shortId = $shortId.Substring(0, 8) }
        $src = '{0} of entry {1} ({2}, {3})' -f $Mode, $shortId, [string](Get-PlField $e 'computer' ''), [string](Get-PlField $e 'time' '')
        if ($fileName) { $src += ' from ' + $fileName }
        $src = ConvertTo-PlVisibleText -Text $src
        # An intact entry of this computer's own journal: what Palisade itself recorded here.
        $ownEntry = ($own -and [bool]$r.Trusted -and [string]::Equals([string](Get-PlField $e 'computer' ''), [string](Get-PlOsInfo).ComputerName, [StringComparison]::OrdinalIgnoreCase))
        $block = ''
        $allowed = @{ Allowed = $false; Reason = 'Entry has no target definition'; Target = $jt; CheckId = '' }
        if ($null -ne $jt) { $allowed = Test-PlTargetAllowed -Target $jt }
        $t = $allowed.Target
        if ($null -eq $t) { $left++; continue }
        # 1.29.0: a per-user setting of another person goes back into their hive while they are signed in, in any
        # session, when Palisade runs elevated; before, only while they were the user Palisade read as HKCU.
        $us = [string](Get-PlField $e 'userSid' '')
        if ($Mode -eq 'Restore' -and $allowed.Allowed -and $us -and (Test-PlUserTarget -Target $t) -and -not [string]::Equals($us, $hiveSid, [StringComparison]::OrdinalIgnoreCase) -and
            $script:Pl.IsAdmin -and (Test-PlPersonSid -Sid $us) -and (Test-PlUserHiveLoaded -Sid $us)) {
            $t = New-PlUserTargetCopy -Target $t -Sid $us
        }
        if (-not $allowed.Allowed) { $block = 'Blocked: ' + $allowed.Reason }
        elseif (-not $r.Trusted) {
            $block = 'Journal integrity check failed at or before this line'
            $doubt = [string](Get-PlField $r 'Doubt' '')
            if ($doubt) { $block = 'Journal integrity cannot be relied on: ' + $doubt }
            if ([string](Get-PlField $e 'untrustedSource' '')) { $block = 'Journal integrity check failed before this entry was exported' }
        }
        $before = $null
        try { $before = Get-PlTargetState $t } catch { if (-not $block) { $block = 'Current state unreadable: ' + $_.Exception.Message } }
        $item = $null
        try {
            if ($null -eq $desired) { $desired = [pscustomobject]@{ Exists = $false } }
            # The check id picks rows (-Include on the command line) and names the row. In a file it is text somebody
            # else wrote: it counts when that check has this very setting, and otherwise the setting says which it is.
            $jid = [string]$allowed.CheckId
            $said = [string](Get-PlField $e 'checkId' '')
            if ($ownEntry -and $said) { $jid = $said }
            elseif ($said -and $said -ne $jid) {
                $jc = Get-PlCheckById $said
                if ($null -ne $jc -and @(Get-PlCheckTargets -Check $jc | Where-Object { (Get-PlTargetKey $_) -eq (Get-PlTargetKey $t) }).Count -gt 0) { $jid = [string]$jc.id }
            }
            $jchk = $null; if ($jid) { $jchk = Get-PlCheckById $jid }
            $jtitle = [string](Get-PlField $e 'title' '')
            if (-not $ownEntry -and $null -ne $jchk) { $jtitle = [string]$jchk.title }
            # The effects of a check describe its hardened setting, so they are quoted as the effects of the change
            # only for a change that hardened. Restoring a Default, Off, restore or replay entry lifts no protection,
            # and replaying one does not bring those effects.
            $protective = ([string](Get-PlField $e 'action' '') -notin @('Default', 'Off', 'Restore', 'Replay'))
            $jeff = 'Writes back the value recorded before the change, so whatever that change protected against applies again.'
            if (-not $protective) { $jeff = 'Writes back the value recorded before the change, which undoes it.' }
            if ($Mode -eq 'Replay') { $jeff = 'Applies the recorded change again.' }
            if ($null -ne $jchk -and [string](Get-PlField $jchk 'effects' '')) {
                if (-not $protective) { $jeff += ' Side effects of this setting when hardened: ' + [string]$jchk.effects }
                elseif ($Mode -eq 'Replay') { $jeff += ' Its side effects: ' + [string]$jchk.effects }
                else { $jeff += ' The original change''s side effects go away: ' + [string]$jchk.effects }
            }
            $item = New-PlPlanItem -Target $t -Before $before -Desired $desired -Action $Mode -CheckId $jid -Title $jtitle -Source $src -Does ([string](Get-PlField $jchk 'does' '')) -SideEffects $jeff
        }
        catch { $left++; continue }
        $item.EntryId = [string]$e.id
        $item.Trusted = [bool]$r.Trusted
        $kind = [string](Get-PlField $t 'kind')
        $skip = ''
        $tus = Get-PlUserTargetSid -Target $t
        if ($Mode -eq 'Restore' -and $us -and (Test-PlUserTarget -Target $t) -and -not [string]::Equals($us, $hiveSid, [StringComparison]::OrdinalIgnoreCase)) {
            # 1.28.0: written back only into the hive it was taken from, never into the settings of whoever is signed in now.
            $nowName = 'nobody, as nobody is signed in at the console'
            if ($hiveSid) { $nowName = Get-PlSidAccountName -Sid $hiveSid }
            $skip = ('A per-user setting of {0}. Palisade now reads and writes those of {1}. Restore it while {0} is signed in, with Palisade run elevated, or in the session of {0}' -f (Get-PlSidAccountName -Sid $us), $nowName)
        }
        elseif ($tus -and -not (Test-PlUserHiveLoaded -Sid $tus)) {
            # The hive of a person who is not signed in is not loaded: Palisade does not load it.
            $skip = ('A per-user setting of {0}, who is not signed in on this PC now. Palisade changes it only while {0} is signed in' -f (Get-PlSidAccountName -Sid $tus))
        }
        elseif ($tus -and -not $script:Pl.IsAdmin -and -not [string]::Equals($tus, [string](Get-PlOsInfo).CurrentUserSid, [StringComparison]::OrdinalIgnoreCase)) {
            $skip = ('A per-user setting of {0}. Run Palisade elevated to change the settings of another person' -f (Get-PlSidAccountName -Sid $tus))
        }
        elseif ($Mode -eq 'Restore' -and -not [bool](Get-PlField $e 'reversible' $true)) { $skip = 'Original change is not reversible' }
        elseif ($Mode -eq 'Restore' -and (Test-PlEntryWithoutEffect -Entry $e)) { $skip = 'Original change failed; nothing to restore' }
        elseif ([string](Get-PlField $desired 'Data') -eq '<redacted>') { $skip = 'Value was redacted in the journal' }
        elseif (($kind -in @('Service', 'Task', 'FwRule', 'LocalUser', 'Feature')) -and -not [bool](Get-PlField $desired 'Exists' $true)) { $skip = "Palisade cannot create or delete a $kind" }
        elseif (($script:PlScalarKinds -contains $kind) -and -not [bool](Get-PlField $desired 'Exists' $true)) { $skip = "The recorded state is 'not set', which Palisade cannot write back for a $kind setting; use Default or set it manually" }
        elseif ($kind -eq 'Appx' -and [string](Get-PlField $desired 'State') -ne 'Absent') { $skip = 'App packages cannot be reinstalled by Palisade (reinstall from the Microsoft Store)' }
        elseif ($kind -eq 'Process') { $skip = 'A process is ended from the Running & persistence list, where Palisade has just read it; a journal entry cannot end or start one' }
        elseif ($kind -eq 'WmiSub' -and [string](Get-PlField $desired 'State') -ne 'Absent') { $skip = 'Palisade does not create WMI subscriptions; the journal entry holds the definition to create it again by hand' }
        elseif ($kind -eq 'Share' -and [string](Get-PlField $desired 'State') -ne 'Absent') { $skip = 'Palisade does not create file shares; the journal entry holds the folder and the permissions to share it again by hand' }
        elseif ($kind -eq 'StartupFile' -and [string](Get-PlField $desired 'State') -eq 'Present' -and -not $ownEntry) { $skip = 'A quarantined file is only put back from an intact entry of this computer''s own journal' }
        elseif ($null -ne $before -and (Test-PlStateEqual -Target $t -A $before -B $desired)) { $skip = 'Already in this state' }
        # Blocked items always start unticked; ticking one needs an override (the untrusted prompt in the window,
        # -AllowUntrusted plus an explicit -Include on the command line). Skipped items can never be applied.
        if ($block) { $item.Blocked = $true; $item.Include = $false }
        if ($skip) { $item.CanApply = $false; $item.Include = $false }
        if ($block -and -not $AllowUntrusted) { $item.Note = (@($block, $skip) | Where-Object { $_ }) -join '. ' }
        elseif ($skip) { $item.Note = $skip }
        else {
            $item.Note = (Get-PlPlanNote -Check $null -Target $t -Desired $desired)
            if ($block) { $item.Override = $true; $item.Note = ('OVERRIDE: ' + $block + '. ' + $item.Note).Trim() }
            $g = Get-PlPlanGuard -Target $t -Desired $desired
            $w = Get-PlWeakeningNote -Target $t -Before $before -Desired $desired -CheckId $item.CheckId -FromFile:(-not $ownEntry)
            if ($g) { $item.Include = $false; $item.Note = ('LOCKOUT RISK, not selected: ' + $g + ' ' + $item.Note).Trim() }
            elseif ($w) {
                # Undoing or redoing a change of this computer's own, trusted journal lowers protection by design:
                # the row stays ticked and keeps the warning, and applying still asks once. From a change file the
                # same row starts unticked, because the file decides what "before" was.
                if ($ownEntry -and -not $block) { $item.Note = ('LOWERS PROTECTION: ' + $w + ' ' + $item.Note).Trim() }
                else { $item.Include = $false; $item.Note = ('LOWERS PROTECTION, not selected: ' + $w + ' Tick it to apply anyway. ' + $item.Note).Trim() }
            }
        }
        $items.Add($item)
    }
    if ($left -gt 0) { Write-PlLog ('{0} of the selected journal entries are not in the plan: they have no usable target or their recorded values cannot be read.' -f $left) 'Warn' }
    return $items.ToArray()
}

function Test-PlJournalWritable {
    <#
    .SYNOPSIS
        Throws unless the change journal can be appended to; called before any change is made.
    .DESCRIPTION
        Throws unless the change journal can be appended to. Called before a batch changes anything.
    .PARAMETER Path
        Journal file path; the default journal when empty.
    #>
    param([string]$Path)
    if (-not $Path) { $Path = Get-PlJournalPath }
    $dir = Split-Path -Path $Path -Parent
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { throw "Journal folder does not exist: $dir" }
    # The same open the append uses, so a journal another program keeps locked is found before any change is
    # made, not after the first one.
    $fs = Open-PlJournalStream -Path $Path -TimeoutSeconds 5
    $fs.Dispose()
}

function New-PlRestorePoint {
    <#
    .SYNOPSIS
        Creates a System Restore point, reporting rather than failing when Windows refuses.
    .PARAMETER Description
        Description of the restore point.
    #>
    param([string]$Description = 'Palisade change')
    try {
        $args2 = @{ Description = $Description; RestorePointType = [uint32]12; EventType = [uint32]100 }
        $r = Invoke-CimMethod -Namespace 'root/default' -ClassName 'SystemRestore' -MethodName 'CreateRestorePoint' -Arguments $args2 -OperationTimeoutSec $script:PlRestorePointTimeoutSec -ErrorAction Stop
        $rv = [int]$r.ReturnValue
        if ($rv -eq 0) {
            Write-PlLog ('System restore point requested: "' + $Description + '". Windows skips creation if one was made in the last 24 hours.')
            return $true
        }
        Write-PlLog ('System restore point was not created (return code {0}). System Protection may be off for the system drive.' -f $rv) 'Warn'
    }
    catch { Write-PlLog ('System restore point failed: ' + $_.Exception.Message) 'Warn' }
    return $false
}

function Get-PlLockoutMinutes {
    <#
    .SYNOPSIS
        Returns an account lockout duration as a number that orders correctly, or $null when it is not a number.
    .DESCRIPTION
        0 (and the -1 some tools write) means the account stays locked until an administrator unlocks it, the
        longest duration there is, so it is returned as 100000: Windows allows at most 99,999 minutes.
    .PARAMETER Value
        The LockoutDuration value of a security policy state.
    #>
    param($Value)
    $n = [long]0
    if ($null -eq $Value -or -not [long]::TryParse([string]$Value, [ref]$n)) { return $null }
    if ($n -le 0) { return [long]100000 }
    return $n
}

function Get-PlStoredLockoutDuration {
    <#
    .SYNOPSIS
        Returns the account lockout duration Windows holds, in minutes, also while the lockout threshold is 0.
    .DESCRIPTION
        secedit leaves the duration and the reset window out while accounts are never locked. net accounts shows
        them: nine lines with a colon and a value in every language, the seventh of which is the duration (a word for
        "never" when it has no end). 30, the default of Windows before 11 22H2, when that cannot be read.
    #>
    try {
        $r = Invoke-PlNative -FilePath (Get-PlSystemTool 'net.exe') -Arguments @('accounts')
        $n = @($r.Output | Where-Object { [string]$_ -match ':\s*\S' })
        if ($r.ExitCode -eq 0 -and $n.Count -eq 9) {
            if ([string]$n[6] -match '(\d+)\s*$') { return [long]$Matches[1] }
            return [long]100000
        }
    }
    catch { Write-PlLog ('The account lockout duration could not be read: ' + $_.Exception.Message) }
    return [long]30
}

function Set-PlApplyOrder {
    <#
    .SYNOPSIS
        Puts the plan items to apply in an order Windows accepts: as planned, except for the account lockout values
        and services that need each other.
    .DESCRIPTION
        Windows refuses a lockout duration shorter than the current "Reset account lockout counter after" window,
        and a window longer than the current duration. So a lower duration is written after the window, and a
        higher one before it. For any start and end where the window fits the duration, that order always works;
        in catalog order a lower duration (Default mode after hardening, or hardening from 30 minutes to 15) was
        refused and read back unchanged. With a threshold of 0 the plan does not know the duration there is, so it
        is read here, and a threshold that goes to 0 is written last, because it hides the other two, and any other
        threshold first, because Windows does not take them before it (1.34.0).
        Services: see Set-PlServiceOrder. Defender: see Set-PlDefenderOrder. The list is changed in place; nothing
        else moves.
    .PARAMETER Items
        The plan items to apply, in plan order.
    #>
    param([System.Collections.Generic.List[object]]$Items)
    Set-PlDefenderOrder -Items $Items
    Set-PlServiceOrder -Items $Items
    $at = @{ LockoutBadCount = -1; LockoutDuration = -1; ResetLockoutCount = -1 }
    $n = @($Items).Count
    for ($i = 0; $i -lt $n; $i++) {
        if ([string]$Items[$i].Kind -ne 'SecPol') { continue }
        $k = [string](Get-PlField $Items[$i].Target 'key' '')
        if ($at.ContainsKey($k)) { $at[$k] = $i }
    }
    $dur = $at['LockoutDuration']; $rst = $at['ResetLockoutCount']; $bad = $at['LockoutBadCount']
    if ($dur -ge 0 -and $rst -ge 0) {
        $to = Get-PlLockoutMinutes -Value (Get-PlField $Items[$dur].After 'Value')
        $from = Get-PlLockoutMinutes -Value (Get-PlField $Items[$dur].Before 'Value')
        if ($null -ne $to -and $null -eq $from) { $from = Get-PlStoredLockoutDuration }
        if ($null -ne $to -and $from -ne $to -and ($to -lt $from) -ne ($rst -lt $dur)) {
            $swap = $Items[$dur]
            $Items[$dur] = $Items[$rst]
            $Items[$rst] = $swap
        }
    }
    if ($bad -lt 0 -or ($dur -lt 0 -and $rst -lt 0)) { return }
    # Where the threshold belongs: behind the other two when it goes to 0, before them when it does not.
    $to = $bad
    if ([string](Get-PlField $Items[$bad].After 'Value' '') -eq '0') { $to = [Math]::Max($bad, [Math]::Max($dur, $rst)) }
    else { foreach ($i in @($dur, $rst)) { if ($i -ge 0 -and $i -lt $to) { $to = $i } } }
    if ($to -ne $bad) {
        $it = $Items[$bad]
        $Items.RemoveAt($bad)
        $Items.Insert($to, $it)
    }
}

function Set-PlDefenderOrder {
    <#
    .SYNOPSIS
        Moves the rows that take a Defender policy away before the rows that write a preference of Defender.
    .DESCRIPTION
        While a policy is set, Defender uses and reports its value, whatever the preference says. Undoing a batch
        that had set both wrote the preferences first, read the policy back and reported 21 changes as not
        effective that were (1.34.0). Defender follows a policy value within a second. A policy that is written
        stays behind the preferences, for the same reason. A value that has a second row in the plan is not moved:
        the order of the two decides what is left.
    .PARAMETER Items
        The plan items to apply, in plan order.
    #>
    param([System.Collections.Generic.List[object]]$Items)
    $at = -1
    $n = @($Items).Count
    for ($i = 0; $i -lt $n; $i++) { if (@('MpPref', 'MpAsr') -contains [string]$Items[$i].Kind) { $at = $i; break } }
    if ($at -lt 0) { return }
    for ($i = $at + 1; $i -lt $n; $i++) {
        $it = $Items[$i]
        if ([string]$it.Kind -ne 'Registry' -or [bool](Get-PlField $it.After 'Exists' $true)) { continue }
        if ([string](Get-PlField $it.Target 'path' '') -notmatch '(?i)^HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender(\\|$)') { continue }
        $key = [string](Get-PlField $it 'Key' '')
        if (@($Items | Where-Object { [string](Get-PlField $_ 'Key' '') -eq $key }).Count -gt 1) { continue }
        $Items.RemoveAt($i)
        $Items.Insert($at, $it)
        $at++
    }
}

function Set-PlServiceOrder {
    <#
    .SYNOPSIS
        Orders the services of a plan by what they need: stopped before the service they need, started after it.
    .DESCRIPTION
        Stopping a service stops the ones that need it. When one of those came later in the same plan, its row found
        it stopped and the journal said it had been so, and undoing the batch left it stopped (UPnP Device Host after
        SSDP Discovery, 1.34.0). The other way round, Windows cannot start a service while one it needs is disabled.
        The services change places among themselves; everything else stays where it is.
    .PARAMETER Items
        The plan items to apply, in plan order.
    #>
    param([System.Collections.Generic.List[object]]$Items)
    $slots = [System.Collections.Generic.List[int]]::new()
    $byName = New-PlMap
    for ($i = 0; $i -lt @($Items).Count; $i++) {
        if ([string]$Items[$i].Kind -ne 'Service') { continue }
        $slots.Add($i)
        $byName[([string](Get-PlField $Items[$i].Target 'name' '')).ToUpperInvariant()] = $i
    }
    if ($slots.Count -lt 2) { return }
    # For each service of the plan, the services of the plan whose rows come first.
    $first = [System.Collections.Generic.Dictionary[int, object]]::new()
    foreach ($i in $slots) {
        $first[$i] = @()
        $st = [string](Get-PlField $Items[$i].After 'Status' '')
        if ($st -ne 'Stopped' -and $st -ne 'Running') { continue }
        $name = [string](Get-PlField $Items[$i].Target 'name' '')
        $first[$i] = @(Get-PlServiceLinks -Name $name -Needs:($st -eq 'Running') | ForEach-Object { $byName[([string]$_).ToUpperInvariant()] } | Where-Object { $null -ne $_ -and $_ -ne $i })
    }
    $left = [System.Collections.Generic.List[int]]::new($slots)
    $order = [System.Collections.Generic.List[object]]::new()
    while ($left.Count -gt 0) {
        $next = $left[0]
        foreach ($i in $left) {
            if (@($first[$i] | Where-Object { $left.Contains([int]$_) }).Count -eq 0) { $next = $i; break }
        }
        $order.Add($Items[$next])
        [void]$left.Remove($next)
    }
    for ($i = 0; $i -lt $slots.Count; $i++) { $Items[$slots[$i]] = $order[$i] }
}

function Write-PlBatchReport {
    <#
    .SYNOPSIS
        Writes the report (HTML), the table (CSV) and the change file (JSONL) of a batch that was just applied.
    .DESCRIPTION
        Each file is written on its own, so one that cannot be written does not cost the others. Sets ReportPath,
        SlicePath and ReportNote of the summary. ReportNote stays empty when all three were written.
    .PARAMETER Summary
        The summary object of Invoke-PlPlan, with its Records.
    .PARAMETER Label
        Name of the batch, used in the title of the report.
    #>
    param($Summary, [string]$Label)
    if (@($Summary.Records).Count -eq 0) {
        # Only NoChange and Skipped rows: nothing was written to the PC, and nothing to the journal.
        $why = 'nothing was changed; the result of each row says why.'
        if ($Summary.NoChange -gt 0 -and ($Summary.NoChange -eq $Summary.Total)) { $why = 'every selected setting already had the requested value, so nothing had to be changed.' }
        $Summary.ReportNote = 'There is no change report for this batch: ' + $why
        return
    }
    $lost = New-Object System.Collections.Generic.List[string]
    if (-not $script:Pl.ReportDir) { $lost.Add('the change report, because this session has no folder for reports') }
    else {
        $base = Join-Path $script:Pl.ReportDir ('changes-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + ([string]$Summary.Batch).Substring(0, 8))
        try {
            New-PlChangeReport -Records $Summary.Records -Path ($base + '.html') -Title ($Label + ' - change report')
            $Summary.ReportPath = $base + '.html'
        }
        catch { $lost.Add('the change report ' + $base + '.html (' + $_.Exception.GetBaseException().Message + ')') }
        try { Export-PlChangeCsv -Records $Summary.Records -Path ($base + '.csv') }
        catch { $lost.Add('the table ' + $base + '.csv (' + $_.Exception.GetBaseException().Message + ')') }
        try {
            Export-PlJournalSlice -Records $Summary.Records -Path ($base + '.jsonl')
            $Summary.SlicePath = $base + '.jsonl'
        }
        catch { $lost.Add('the change file ' + $base + '.jsonl (' + $_.Exception.GetBaseException().Message + ')') }
    }
    if ($lost.Count -eq 0) { return }
    $Summary.ReportNote = 'Palisade could not write ' + ($lost -join ', and ') + '.'
    if (-not $Summary.JournalFailed) { $Summary.ReportNote += ' The changes themselves are in the change journal.' }
    # The command line prints the note itself; a warning in the log would show it there a second time.
    $lvl = 'Info'; if ($null -ne $script:Pl.Sync) { $lvl = 'Warn' }
    Write-PlLog $Summary.ReportNote $lvl
}

function New-PlJournalRecord {
    <#
    .SYNOPSIS
        Builds the journal entry of one change, ready for Add-PlJournalEntry.
    .PARAMETER Item
        The plan item that was applied.
    .PARAMETER Batch
        Id of the batch.
    .PARAMETER User
        Account that made the change.
    .PARAMETER Before
        State read right before the change.
    .PARAMETER After
        State read back after it; $null when it could not be read.
    .PARAMETER Result
        Applied, NotEffective or Failed.
    .PARAMETER Changed
        Whether the setting is another one now, or may be.
    .PARAMETER Message
        What there is to say about it.
    #>
    param($Item, [string]$Batch, [string]$User, $Before, $After, [string]$Result, [bool]$Changed, [string]$Message)
    $os = Get-PlOsInfo
    $t = $Item.Target
    $entry = [ordered]@{
        v            = 1
        id           = [guid]::NewGuid().ToString()
        batch        = $Batch
        session      = $script:Pl.SessionId
        time         = [DateTime]::UtcNow.ToString('o')
        computer     = $os.ComputerName
        user         = $User
        tool         = ('Palisade ' + $script:PlVersion)
        os           = ('{0} build {1}.{2}' -f $os.EditionId, $os.Build, $os.Ubr)
        action       = $Item.Action
        source       = $Item.Source
        checkId      = $Item.CheckId
        title        = $Item.Title
        kind         = [string]$Item.Kind
        key          = $Item.Key
        location     = $Item.Location
        target       = $t
        before       = $Before
        after        = $Item.After
        verified     = $After
        beforeText   = $Item.BeforeText
        afterText    = $Item.AfterText
        verifiedText = $Item.VerifiedText
        result       = $Result
        changed      = $Changed
        message      = $Message
        reboot       = [bool]$Item.Reboot
        reversible   = [bool]$Item.Reversible
        sensitive    = [bool]$Item.Sensitive
        trusted      = [bool]$Item.Trusted
        restoredFrom = $Item.EntryId
    }
    # 1.28.0: whose per-user setting this is. HKCU in the target is the hive of the console user, or of the
    # account Palisade ran as, so the journal alone did not say whose setting a restore would write back.
    if (Test-PlUserTarget -Target $t) { $entry['userSid'] = Get-PlUserHiveSid }
    elseif (Get-PlUserTargetSid -Target $t) { $entry['userSid'] = Get-PlUserTargetSid -Target $t }
    return $entry
}

function Add-PlStoppedDependents {
    <#
    .SYNOPSIS
        Journals the services Windows stopped together with one that was changed, an entry for each.
    .DESCRIPTION
        Stop-Service -Force stops what needs the service as well. The log named them, the journal did not, so a restore
        started the service and left the others stopped (1.35.0, R-503). The entry of the service stands before theirs:
        a restore starts it first, and Windows starts nothing whose service it needs is disabled.
    .PARAMETER Before
        State of each service that ran before the change, by name.
    .PARAMETER Item
        The plan item of the service that was changed.
    .PARAMETER Batch
        Id of the batch.
    .PARAMETER User
        Account that made the change.
    .PARAMETER Records
        List the entries are added to, for the report.
    #>
    param([System.Collections.IDictionary]$Before, $Item, [string]$Batch, [string]$User, [System.Collections.Generic.List[object]]$Records)
    $names = @()
    foreach ($n in @($Before.Keys)) {
        $dt = [pscustomobject]@{ kind = 'Service'; name = [string]$n }
        $now = $null
        try { $now = Get-PlTargetState $dt } catch { }
        if ($null -eq $now -or [string](Get-PlField $now 'Status') -eq 'Running') { continue }
        $d = New-PlPlanItem -Target $dt -Before $Before[$n] -Desired $now -Action ([string]$Item.Action) -CheckId ([string]$Item.CheckId) -Title ([string]$Item.Title) -Source ([string]$Item.Source) -Does '' -SideEffects ''
        $d.Status = 'Applied'
        $d.VerifiedText = Format-PlState -Target $dt -State $now
        $d.Message = 'Windows stopped this service together with ' + [string](Get-PlField $Item.Target 'name') + ', which it needs.'
        $e = New-PlJournalRecord -Item $d -Batch $Batch -User $User -Before $Before[$n] -After $now -Result 'Applied' -Changed $true -Message $d.Message
        $h = Add-PlJournalEntry -Entry $e
        $Records.Add([pscustomobject]@{ Line = 0; Trusted = $true; Entry = (ConvertFrom-PlJson -Json (ConvertTo-PlJson -InputObject $e -Compress)); Hash = $h })
        $names += [string]$n
    }
    return $names
}

function Invoke-PlPlan {
    <#
    .SYNOPSIS
        Applies the selected plan items, verifies each by reading it back and journals every attempt.
    .DESCRIPTION
        Applies included plan items, verifies each by reading it back, journals every attempt and writes a
        per-batch change report. Returns a summary object. Its ReportNote is empty when the report, the table and
        the change file of the batch were all written, and otherwise says in one sentence why not. The window
        stops a batch between two changes by setting StopApply in $script:Pl.Sync: what is left is Skipped, and
        the journal, the report and the summary are written as for any batch.
    .PARAMETER Items
        Plan items; only those with Include set are applied.
    .PARAMETER RestorePoint
        Create a System Restore point before applying.
    .PARAMETER Label
        Name of the batch in the journal and the change report.
    #>
    param(
        [object[]]$Items,
        [switch]$RestorePoint,
        [string]$Label = 'Palisade change'
    )
    if (-not $script:Pl.IsAdmin) { throw 'Applying changes requires an elevated Palisade session.' }
    $ticked = @($Items | Where-Object { $_.Include })
    $batch = [guid]::NewGuid().ToString()
    $summary = [pscustomobject]@{ Batch = $batch; Total = $ticked.Count; Applied = 0; NotEffective = 0; Failed = 0; NoChange = 0; Skipped = 0; JournalFailed = $false; Reboot = $false; ReportPath = ''; SlicePath = ''; ReportNote = ''; Records = @() }
    # Enforced here, not only in the review window and the command line: an item the plan ruled out (a redacted
    # value, an allowlist or integrity failure without an override) is never applied, however it got ticked.
    $todo = New-Object System.Collections.Generic.List[object]
    foreach ($it in $ticked) {
        if (Test-PlItemApplicable $it) { $todo.Add($it); continue }
        $it.Status = 'Skipped'
        $it.Message = ('Not applied: ' + [string]$it.Note).Trim()
        $summary.Skipped++
        Write-PlLog ('Not applied (ruled out by the plan): {0} | {1}' -f $it.Location, $it.Note) 'Warn'
        Send-PlMessage -Type 'ApplyResult' -Data $it
    }
    if ($todo.Count -eq 0) {
        $summary.ReportNote = 'There is no change report for this batch: nothing was selected that could be applied, so nothing was changed.'
        return $summary
    }
    Set-PlApplyOrder -Items $todo
    try { Test-PlJournalWritable }
    catch { throw ('The change journal cannot be written, so nothing was changed: ' + $_.Exception.Message) }
    if ($RestorePoint) {
        Send-PlMessage -Type 'Progress' -Data @{ Text = 'Creating a system restore point (this can take a minute)...' }
        [void](New-PlRestorePoint -Description ($Label + ' ' + (Get-Date -Format 'yyyy-MM-dd HH:mm')))
    }
    $journalFailed = $false
    $user = [Environment]::UserDomainName + '\' + [Environment]::UserName
    $records = New-Object System.Collections.Generic.List[object]
    $featuresWere = $null
    $i = 0
    # What was read for the plan can be minutes old: a review stays open, and a command line waits at its question. The
    # journal records what is there now, so nothing of that is used again (1.35.0, R-504).
    foreach ($k in @($todo | ForEach-Object { [string]$_.Kind } | Select-Object -Unique)) { Clear-PlCache -Kind $k }
    # The change that was handed to Windows and is not in the journal yet. Ctrl+C ends a command line anywhere, also
    # between the two, and the change then stood in no journal: the finally block, which Ctrl+C runs, records it (R-505).
    $open = $null
    try {
        foreach ($it in $todo) {
            # Closing the window ends the batch here, between two changes. Stopping the task instead could end it after a
            # setting was written and before its journal entry was.
            if ($null -ne $script:Pl.Sync -and $true -eq $script:Pl.Sync['StopApply']) {
                foreach ($rest in @($todo | Select-Object -Skip $i)) {
                    $rest.Status = 'Skipped'
                    $rest.Message = 'Not applied: Palisade was closed before this change was made.'
                    $summary.Skipped++
                    Send-PlMessage -Type 'ApplyResult' -Data $rest
                }
                Write-PlLog ('The batch was stopped before change {0} of {1}, as Palisade was closed.' -f ($i + 1), $todo.Count) 'Warn'
                break
            }
            $i++
            Send-PlMessage -Type 'Progress' -Data @{ Done = $i; Total = $todo.Count; Text = ('Applying {0} of {1}: {2}' -f $i, $todo.Count, $it.Location) }
            $t = $it.Target
            $kind = [string]$it.Kind
            $before = $null; $after = $null; $result = 'Failed'; $msg = ''
            try { $before = Get-PlTargetState $t } catch { $msg = 'Could not read current state: ' + $_.Exception.Message }
            # Windows can switch a feature together with another one. A feature that is in the requested state only since
            # this batch changed another feature is a change of this batch: without an entry of its own in the journal,
            # a restore of the batch left it as it was. What it was before the batch is what the entry records.
            $withOther = $false
            if ($kind -eq 'Feature' -and $null -ne $before -and $null -ne $featuresWere) {
                $had = $featuresWere[[string]$it.Key]
                if ($null -ne $had -and (Test-PlStateEqual -Target $t -A $before -B $it.After) -and -not (Test-PlStateEqual -Target $t -A $had -B $it.After)) {
                    $withOther = $true; $after = $before; $before = $had
                }
            }
            # A review can stay open for minutes, and a command-line run waits at its confirmation. The journal gets
            # what is there now (before, and now its text too), and the result says that it differs from the plan.
            $drift = ''
            if ($null -ne $before -and ($null -eq $it.Before -or -not (Test-PlStateEqual -Target $t -A $before -B $it.Before))) {
                $was = [string]$it.BeforeText
                $nowText = Format-PlState -Target $t -State $before
                if ($was -ne $nowText) {
                    $drift = ('The setting changed after the plan was made: it was {0} then and {1} when the change was applied.' -f $was, $nowText)
                    $it.BeforeText = $nowText
                    # Reviewed without a warning, but against what is there now the change would lower protection:
                    # that is not the change that was approved, so it is not made.
                    $lowers = ''
                    if ([string]$it.Note -notlike 'LOWERS PROTECTION*') { $lowers = Get-PlWeakeningNote -Target $t -Before $before -Desired $it.After -CheckId ([string]$it.CheckId) }
                    if ($lowers) {
                        $it.Status = 'Skipped'
                        $it.Message = ('Not applied: the setting changed after the plan was made ({0} then, {1} now), and the change would now lower protection. {2} Plan it again to review it.' -f $was, $nowText, $lowers)
                        $it.VerifiedText = $nowText
                        $summary.Skipped++
                        Write-PlLog ('{0}: {1}' -f $it.Location, $it.Message) 'Warn'
                        Send-PlMessage -Type 'ApplyResult' -Data $it
                        continue
                    }
                }
            }
            if ($null -ne $before -and (Test-PlStateEqual -Target $t -A $before -B $it.After)) {
                $result = 'NoChange'; $after = $before; $msg = 'Already in the requested state'
            }
            elseif ($kind -eq 'SecPol' -and [string]$it.Action -eq 'Harden' -and $null -ne $before -and [bool](Get-PlField $before 'Exists') -and $null -ne $it.Before -and -not [bool](Get-PlField $it.Before 'Exists' $true) -and (Test-PlTargetPass -Target $t -State $before) -eq 'Pass') {
                # The lockout duration that a threshold of 0 kept out of sight, 30 minutes on many PCs, came back with the new
                # threshold. It meets the recommendation, and writing the recommended 15 would shorten it.
                $result = 'NoChange'; $after = $before; $msg = 'What Windows had stored for this setting meets the recommendation, so it was left as it is.'
            }
            elseif ($withOther) { $result = 'Applied'; $msg = 'Windows made this change together with that of another feature in this batch.' }
            elseif ($null -ne $before) {
                if ($kind -eq 'Feature' -and $null -eq $featuresWere) {
                    $featuresWere = (New-PlMap)
                    foreach ($f in $todo) { if ([string]$f.Kind -eq 'Feature') { try { $featuresWere[[string]$f.Key] = Get-PlTargetState $f.Target } catch { } } }
                }
                $written = $false
                $deps = (New-PlOrderedMap)
                if ($kind -eq 'Service' -and [string](Get-PlField $it.After 'Status') -eq 'Stopped' -and [string](Get-PlField $before 'Status') -eq 'Running') {
                    foreach ($dn in @(Get-PlRunningDependents -Name ([string](Get-PlField $t 'name')))) { try { $deps[$dn] = Get-PlTargetState ([pscustomobject]@{ kind = 'Service'; name = $dn }) } catch { } }
                }
                try {
                    $open = @{ Item = $it; Before = $before }
                    Set-PlTargetState -Target $t -Desired $it.After
                    $written = $true
                    Clear-PlCacheAfter -Target $t
                    $after = Get-PlTargetState $t
                    if (Test-PlStateEqual -Target $t -A $after -B $it.After) {
                        $result = 'Applied'
                        # NotConfigured was asked for and the local store holds the documented default instead (see
                        # Set-PlFwProfileState): the same setting, but the journal should say what was written.
                        $wrote = [string](Get-PlField $after 'Local')
                        if ($kind -eq 'FwProfile' -and -not [string]::Equals($wrote, [string](Get-PlField $it.After 'Local'), [StringComparison]::OrdinalIgnoreCase)) {
                            $msg = ('Written as {0}, the value Windows documents as the default for a computer, which is what NotConfigured stands for.' -f $wrote)
                        }
                    }
                    else { $result = 'NotEffective'; $msg = Get-PlNotEffectiveHint -Kind $kind }
                }
                catch {
                    $result = 'Failed'; $msg = $_.Exception.Message
                    if ($written) { $msg = 'Windows accepted the change, but the setting could not be read back: ' + $msg }
                    $root = $_.Exception.GetBaseException()
                    if ($kind -eq 'Registry' -and ($root -is [System.Security.SecurityException] -or $root -is [System.UnauthorizedAccessException])) {
                        $why = Get-PlRegRefusedHint -Path ([string](Get-PlField $t 'path'))
                        if ($why) { $msg = ($msg + ' ' + $why).Trim() }
                    }
                    try { Clear-PlCacheAfter -Target $t; $after = Get-PlTargetState $t } catch { }
                }
            }
            # A firewall profile value is written to the local store; Group Policy is merged over it. When the
            # value in force is another one, the change is reported as not effective, whether or not the local
            # value had to be written.
            $overruled = ($kind -eq 'FwProfile' -and $result -in @('Applied', 'NoChange') -and $null -ne $after -and -not (Test-PlFwProfileEffective -Target $t -State $after -Desired $it.After))
            if ($overruled -and $result -eq 'Applied') { $result = 'NotEffective'; $msg = Get-PlNotEffectiveHint -Kind $kind }
            if ($drift) { $msg = ($msg + ' ' + $drift).Trim() }
            $it.Status = $result
            $it.Message = $msg
            $it.VerifiedText = ''
            if ($null -ne $after) { $it.VerifiedText = Format-PlState -Target $t -State $after }
            if ($result -eq 'NoChange') {
                if ($overruled) {
                    # Nothing was written, so there is nothing to journal, but "already compliant" would be wrong.
                    $it.Status = 'NotEffective'
                    $it.Message = 'The local value is already the requested one; Group Policy firewall settings apply another.'
                    $summary.NotEffective++
                    Write-PlLog ('Not effective: {0} is locally {1}, read back {2}. {3}' -f $it.Location, $it.AfterText, $it.VerifiedText, $it.Message) 'Warn'
                    Send-PlMessage -Type 'ApplyResult' -Data $it
                    continue
                }
                $summary.NoChange++
                Write-PlLog ('No change needed: {0} is already {1}' -f $it.Location, $it.AfterText)
                Send-PlMessage -Type 'ApplyResult' -Data $it
                continue
            }
            # A setting that could not be read back may have been written. It counts as changed, so that a restore offers
            # it; if it was not written after all, the restore finds it in that state already and does nothing.
            $changed = ($null -ne $before)
            if ($null -ne $before -and $null -ne $after) { $changed = -not (Test-PlStateEqual -Target $t -A $after -B $before) }
            $entry = New-PlJournalRecord -Item $it -Batch $batch -User $user -Before $before -After $after -Result $result -Changed $changed -Message $msg
            try {
                $h = Add-PlJournalEntry -Entry $entry
                $open = $null
                $records.Add([pscustomobject]@{ Line = 0; Trusted = $true; Entry = (ConvertFrom-PlJson -Json (ConvertTo-PlJson -InputObject $entry -Compress)); Hash = $h })
                if ($kind -eq 'Service' -and $null -ne $deps -and $deps.Count -gt 0) {
                    $also = @(Add-PlStoppedDependents -Before $deps -Item $it -Batch $batch -User $user -Records $records)
                    if ($also.Count -gt 0) { $it.Message = ($it.Message + ' Windows also stopped ' + ($also -join ', ') + ', which need it; each has its own entry in the journal, so a restore starts them again.').Trim() }
                }
                $deps = $null
            }
            catch {
                $open = $null
                $it.Message = ($it.Message + ' JOURNAL WRITE FAILED: ' + $_.Exception.Message).Trim()
                Write-PlLog ('Journal write failed for ' + $it.Location + ': ' + $_.Exception.Message + ' The batch stops here so that no change goes unrecorded.') 'Error'
                # The report and the change file are then the only record of this change, so it is in them, and says so.
                $entry['message'] = ('NOT IN THE CHANGE JOURNAL, only in this report and its change file. ' + $it.Message).Trim()
                $records.Add([pscustomobject]@{ Line = 0; Trusted = $true; Entry = [pscustomobject]$entry; Hash = '' })
                $journalFailed = $true
                $summary.JournalFailed = $true
            }
            if ($result -eq 'Applied') { $summary.Applied++; if ($it.Reboot) { $summary.Reboot = $true } }
            elseif ($result -eq 'NotEffective') { $summary.NotEffective++ }
            else { $summary.Failed++ }
            $lvl = 'Change'; if ($result -eq 'Failed') { $lvl = 'Error' } elseif ($result -eq 'NotEffective') { $lvl = 'Warn' }
            Write-PlLog ('{0}: {1} | before: {2} | after: {3} | read back: {4} {5}' -f $result, $it.Location, $it.BeforeText, $it.AfterText, $it.VerifiedText, $msg).Trim() $lvl
            Send-PlMessage -Type 'ApplyResult' -Data $it
            if ($journalFailed) {
                foreach ($rest in @($todo | Select-Object -Skip $i)) {
                    $rest.Status = 'Skipped'
                    $rest.Message = 'Not applied: the change journal could not be written.'
                    $summary.Skipped++
                    Send-PlMessage -Type 'ApplyResult' -Data $rest
                }
                break
            }
        }
    }
    finally {
        if ($null -ne $open) {
            $now = $null
            try { Clear-PlCacheAfter -Target $open.Item.Target; $now = Get-PlTargetState $open.Item.Target } catch { }
            $msg = 'Palisade was stopped while it made this change, before it could check the result.'
            $was = $true
            if ($null -ne $now) { $was = -not (Test-PlStateEqual -Target $open.Item.Target -A $now -B $open.Before) }
            if ($was) {
                try { [void](Add-PlJournalEntry -Entry (New-PlJournalRecord -Item $open.Item -Batch $batch -User $user -Before $open.Before -After $now -Result 'Failed' -Changed $true -Message $msg)) }
                catch { Write-PlLog ('A change was interrupted and could not be journaled: ' + $open.Item.Location + ' was ' + $open.Item.BeforeText + '. ' + $_.Exception.Message) 'Error' }
            }
        }
    }
    $summary.Records = $records.ToArray()
    Write-PlBatchReport -Summary $summary -Label $Label
    Write-PlLog ('Batch {0}: {1} applied, {2} not effective, {3} failed, {4} already compliant, {5} skipped.' -f $batch.Substring(0, 8), $summary.Applied, $summary.NotEffective, $summary.Failed, $summary.NoChange, $summary.Skipped)
    return $summary
}
#endregion
