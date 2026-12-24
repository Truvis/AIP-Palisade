#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0'; MaximumVersion = '5.999.999' }
<#
    Every catalog check and quick toggle through the real plan -> apply -> verify -> journal ->
    restore -> replay code, against an in-memory provider. Only the per-kind Get-/Set- provider
    functions are mocked, so dispatch, comparison, journaling, the restore allowlist, weakening
    flags and lockout guards all run as shipped. Nothing on the machine is read or changed, so the
    suite runs on Windows PowerShell 5.1 and on PowerShell 7 on any OS.

        python3 tools/build.py
        Invoke-Pester -Path ./tests/Combinations.Tests.ps1 -Output Detailed

    The Python harness tests/combo_harness.py checks the same invariants over 192 OS variants.
#>

BeforeDiscovery {
    $root = Split-Path -Parent $PSScriptRoot
    $cat = Get-Content -Raw -LiteralPath (Join-Path $root 'gen/catalog.json') | ConvertFrom-Json
    $script:CheckCases = @($cat.checks | Where-Object { @($_.targets).Count -gt 0 } | ForEach-Object { @{ Id = [string]$_.id } })
    $script:ToggleCases = @($cat.checks | Where-Object { $_.toggle } | ForEach-Object { @{ Id = [string]$_.id; Toggle = [string]$_.toggle } })
}

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:RepoRoot 'dist/Palisade.ps1') -EngineOnly

    function Reset-TestEnv {
        param([string]$Name = 'run')
        Initialize-PlState
        $script:Pl.IsAdmin = $true
        $script:Pl.ReportDir = $null
        $script:Pl.JournalPath = Join-Path $TestDrive ($Name + '-' + [guid]::NewGuid().ToString('N') + '.jsonl')
        $script:Pl.Os = [pscustomobject]@{
            ComputerName = 'TESTPC'; Build = 26100; Ubr = 5000; DisplayVersion = '24H2'; EditionId = 'Enterprise'; Family = 'Enterprise'
            Caption = 'Test'; ProductType = 1; Arch = 'AMD64'; DomainJoined = $true; Domain = 'contoso.test'; EntraJoined = $false
            MdmEnrolled = $false; ConsoleUser = ''; CurrentUser = 'TESTPC\admin'; CurrentUserSid = 'S-1-5-21-11-22-33-1001'
            RemoteDesktop = $false; RemotePS = $false; IsAdmin = $true; PSVersion = '5.1'; PSEdition = 'Desktop'; LastBoot = $null; Release = $null
        }
        $script:Store = @{}
    }

    function Use-TestOsFor {
        <#
            Keeps the test OS when the check applies to it. Otherwise moves the test PC to the newest revision of
            its build, then to Windows 10 22H2, so a check made for one release (EXEC-IE11 for Windows 10, a
            baseline setting that came with a monthly update) still runs through every step. $false when none fits.
        #>
        param($Check)
        if ((Test-PlApplies -Check $Check).Applies) { return $true }
        $script:Pl.Os.Ubr = 99999
        if ((Test-PlApplies -Check $Check).Applies) { return $true }
        $script:Pl.Os.Build = 19045; $script:Pl.Os.DisplayVersion = '22H2'
        if ((Test-PlApplies -Check $Check).Applies) { return $true }
        return $false
    }

    function Get-TestFailingValue {
        <# A value that does not satisfy the target's recommendation, so hardening has work to do. #>
        param($Target)
        $rec = Get-PlField $Target 'rec'
        if ($rec -is [bool]) { return (-not $rec) }
        $n = ConvertTo-PlNumber $rec
        if ($null -ne $n) { if ($n -eq 0) { return 1 }; return 0 }
        return $null
    }

    function Get-TestInitial {
        param([string]$Kind, $Target, [string]$Prop = '')
        switch ($Kind) {
            'Registry' { return [pscustomobject]@{ Exists = $false; KeyExists = $false; Type = $null; Data = $null } }
            'Service' { return [pscustomobject]@{ Exists = $true; Start = 'Automatic'; Status = 'Running' } }
            'MpAsr' { return [pscustomobject]@{ Exists = $false; Action = $null } }
            'FwProfile' {
                $local = @{ Enabled = 'False'; DefaultInboundAction = 'Allow'; LogBlocked = 'False'; LogMaxSizeKilobytes = '4096' }[$Prop]
                if (-not $local) { $local = 'NotConfigured' }
                return [pscustomobject]@{ Exists = $true; Local = $local; Effective = (Resolve-PlFwEffective -Prop $Prop -Value $local) }
            }
            'Feature' { return [pscustomobject]@{ Exists = $true; State = 'Enabled' } }
            'LocalUser' { return $null }
            # What Windows comes with (Get-NetIPv4Protocol and Get-NetIPv6Protocol on Windows 11 26H2).
            'NetProto' { return [pscustomobject]@{ Exists = $true; Value = $(if ([string]$Target.prop -eq 'IcmpRedirects') { 'Enabled' } else { 'DontForward' }) } }
            'Appx' { return [pscustomobject]@{ Exists = $true; State = 'Present' } }
            default { return [pscustomobject]@{ Exists = $true; Value = (Get-TestFailingValue -Target $Target) } }
        }
    }

    function Find-TestTarget {
        <# The catalog target that a provider call refers to (for initial failing values). #>
        param([string]$Key)
        $idx = Get-PlCatalogTargetIndex
        if ($idx.ContainsKey($Key)) { return $idx[$Key].Target }
        return $null
    }

    function Read-TestState {
        param([string]$Key, [string]$Kind, [string]$Prop = '')
        $k = $Key.ToUpperInvariant()
        if (-not $script:Store.ContainsKey($k)) { $script:Store[$k] = Get-TestInitial -Kind $Kind -Target (Find-TestTarget -Key $k) -Prop $Prop }
        return $script:Store[$k]
    }

    function Write-TestState {
        param([string]$Key, $State)
        $script:Store[$Key.ToUpperInvariant()] = $State
    }
}

Describe 'Every catalog check through plan, apply, verify, journal, restore and replay' {
    BeforeAll {
        # The journal of a test lives in the test folder and belongs to whoever runs the suite; on a real system
        # it must belong to Administrators or SYSTEM to be trusted. Without this, every restore row is an
        # untrusted one unless the suite runs elevated on Windows.
        Mock Test-PlTrustedOwner { $true }
        Mock Get-PlThirdPartyAv { $null }
        Mock Get-PlThirdPartyFirewall { $null }
        # Real-time protection runs when the stand-in preference allows it, as on a PC without tampering. Without
        # RealTimeProtectionEnabled the runtime half of AV-RTP (Get-PlRtpRuntime) read it as off whatever was set.
        Mock Get-PlMpStatus {
            $off = Get-PlField (Read-TestState -Key 'MpPref|DisableRealtimeMonitoring' -Kind 'MpPref') 'Value'
            [pscustomobject]@{ AMRunningMode = 'Normal'; RealTimeProtectionEnabled = (-not [bool]$off) }
        }
        # The programs and services a check needs are taken as installed, and the Defender of the test PC as having
        # every setting: this suite is about writing and restoring, and Palisade.Tests.ps1 covers the conditions.
        foreach ($fn in @('Test-PlOfficeInstalled', 'Test-PlPwsh7Installed', 'Test-PlEdgeInstalled', 'Test-PlWslStoreInstalled', 'Test-PlMdeOnboarded', 'Test-PlServiceInstalled', 'Test-PlRecallInstalled', 'Test-PlChromeInstalled', 'Test-PlIntelAmtPresent')) { Mock $fn { $true } }
        Mock Get-PlMissingMpPrefs { @() }
        Mock Get-PlRunningDependents { @() }
        Mock Test-PlOtherAdmin { $true }
        Mock Get-PlDeviceGuard { [pscustomobject]@{ SecurityServicesRunning = @(1, 2); VirtualizationBasedSecurityStatus = 2 } }
        # Nothing listens on the Intel AMT ports (PLAT-AMT), whatever runs on the test PC.
        Mock Get-PlAmtListeners { [pscustomobject]@{ Lines = @() } }

        Mock Get-PlRegState { Read-TestState -Key ('Registry|' + $Path + '|' + $Name) -Kind 'Registry' }
        Mock Set-PlRegState {
            $k = 'Registry|' + $Path + '|' + $Name
            if (-not [bool](Get-PlField $Desired 'Exists' $true)) { Write-TestState $k ([pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null }); return }
            $type = [string](Get-PlField $Desired 'Type')
            $raw = ConvertFrom-PlRegData -Type $type -Data (Get-PlField $Desired 'Data')
            Write-TestState $k ([pscustomobject]@{ Exists = $true; KeyExists = $true; Type = $type; Data = (ConvertTo-PlRegData -Type $type -Data $raw) })
        }
        Mock Get-PlServiceState { Read-TestState -Key ('Service|' + $Name) -Kind 'Service' }
        Mock Set-PlServiceState {
            $prior = Read-TestState -Key ('Service|' + $Name) -Kind 'Service'
            $start = [string](Get-PlField $Desired 'Start'); if (-not $start) { $start = $prior.Start }
            $status = [string](Get-PlField $Desired 'Status'); if (-not $status) { $status = $prior.Status }
            Write-TestState ('Service|' + $Name) ([pscustomobject]@{ Exists = $true; Start = $start; Status = $status })
        }
        Mock Get-PlMpPrefState { Read-TestState -Key ('MpPref|' + $Name) -Kind 'MpPref' }
        Mock Set-PlMpPrefState { Write-TestState ('MpPref|' + $Name) ([pscustomobject]@{ Exists = $true; Value = (Get-PlField $Desired 'Value') }) }
        Mock Get-PlAsrState { Read-TestState -Key ('MpAsr|' + $Id) -Kind 'MpAsr' }
        Mock Set-PlAsrState {
            if (-not [bool](Get-PlField $Desired 'Exists' $true)) { Write-TestState ('MpAsr|' + $Id) ([pscustomobject]@{ Exists = $false; Action = $null }); return }
            Write-TestState ('MpAsr|' + $Id) ([pscustomobject]@{ Exists = $true; Action = [int](Get-PlField $Desired 'Action') })
        }
        Mock Get-PlFwProfileState { Read-TestState -Key ('FwProfile|' + $Profile + '|' + $Prop) -Kind 'FwProfile' -Prop $Prop }
        Mock Set-PlFwProfileState {
            $l = [string](Get-PlField $Desired 'Local')
            Write-TestState ('FwProfile|' + $Profile + '|' + $Prop) ([pscustomobject]@{ Exists = $true; Local = $l; Effective = (Resolve-PlFwEffective -Prop $Prop -Value $l) })
        }
        Mock Get-PlSmbState { Read-TestState -Key ('Smb|' + $Side + '|' + $Prop) -Kind 'Smb' }
        Mock Set-PlSmbState { Write-TestState ('Smb|' + $Side + '|' + $Prop) ([pscustomobject]@{ Exists = $true; Value = (Get-PlField $Desired 'Value') }) }
        Mock Get-PlNetProtoState { Read-TestState -Key ('NetProto|' + $Family + '|' + $Prop) -Kind 'NetProto' }
        Mock Set-PlNetProtoState { Write-TestState ('NetProto|' + $Family + '|' + $Prop) ([pscustomobject]@{ Exists = $true; Value = [string](Get-PlField $Desired 'Value') }) }
        Mock Get-PlFeatureState { Read-TestState -Key ('Feature|' + $Name) -Kind 'Feature' }
        Mock Set-PlFeatureState { Write-TestState ('Feature|' + $Name) ([pscustomobject]@{ Exists = $true; State = [string](Get-PlField $Desired 'State') }) }
        Mock Get-PlAuditState { Read-TestState -Key ('Audit|' + $Guid) -Kind 'Audit' }
        Mock Set-PlAuditState { Write-TestState ('Audit|' + $Guid) ([pscustomobject]@{ Exists = $true; Value = [int](Get-PlField $Desired 'Value') }) }
        Mock Get-PlSecPolState { Read-TestState -Key ('SecPol|' + $Key) -Kind 'SecPol' }
        Mock Set-PlSecPolState { Write-TestState ('SecPol|' + $Key) ([pscustomobject]@{ Exists = $true; Value = [int](Get-PlField $Desired 'Value') }) }
        # Keyed like Get-PlTargetKey, the property included, so that the first read finds the catalog target and
        # starts from a failing value; Enabled (LOG-TASKSCHED) is a switch, the size a number of bytes.
        Mock Get-PlEventLogState { $k = 'EventLog|' + $Log; if ($Prop) { $k += '|' + $Prop }; Read-TestState -Key $k -Kind 'EventLog' }
        Mock Set-PlEventLogState {
            $k = 'EventLog|' + $Log; if ($Prop) { $k += '|' + $Prop }
            $v = Get-PlField $Desired 'Value'
            if ($Prop -eq 'Enabled') { $v = [bool]$v } else { $v = [long]$v }
            Write-TestState $k ([pscustomobject]@{ Exists = $true; Value = $v })
        }
        # ACCT-PWREQ (1.31.0) has a target for each enabled local account: one made-up account, not those of the test PC.
        Mock Get-PlLocalUserTable { [pscustomobject]@{ Name = 'user1001'; SID = 'S-1-5-21-11-22-33-1001'; Disabled = $false; PasswordRequired = $false } }
        Mock Get-PlLocalUserState {
            $k = ('LocalUser|' + $Rid).ToUpperInvariant()
            if (-not $script:Store.ContainsKey($k)) { $script:Store[$k] = [pscustomobject]@{ Exists = $true; Enabled = $true; Name = ('user' + $Rid); Sid = ('S-1-5-21-11-22-33-' + $Rid); PasswordRequired = $false } }
            return $script:Store[$k]
        }
        Mock Set-PlLocalUserState {
            $cur = Get-PlLocalUserState -Rid $Rid
            # 1.31.0: -Prop PasswordRequired sets whether the account must have a password and leaves it enabled.
            if ($Prop -eq 'PasswordRequired') {
                Write-TestState ('LocalUser|' + $Rid) ([pscustomobject]@{ Exists = $true; Enabled = $cur.Enabled; Name = $cur.Name; Sid = $cur.Sid; PasswordRequired = (ConvertTo-PlBool (Get-PlField $Desired 'PasswordRequired')) })
                return
            }
            Write-TestState ('LocalUser|' + $Rid) ([pscustomobject]@{ Exists = $true; Enabled = (ConvertTo-PlBool (Get-PlField $Desired 'Enabled')); Name = $cur.Name; Sid = $cur.Sid; PasswordRequired = $cur.PasswordRequired })
        }
        Mock Get-PlAppxState { Read-TestState -Key ('Appx|' + $Name) -Kind 'Appx' }
        Mock Set-PlAppxState {
            if ([string](Get-PlField $Desired 'State') -ne 'Absent') { throw 'cannot reinstall' }
            Write-TestState ('Appx|' + $Name) ([pscustomobject]@{ Exists = $true; State = 'Absent' })
        }
    }

    It '<Id>: hardening applies, verifies and is journaled; restore and replay round-trip' -ForEach $script:CheckCases {
        Reset-TestEnv -Name $Id
        $chk = Get-PlCheckById $Id
        if (-not (Use-TestOsFor -Check $chk)) { Set-ItResult -Skipped -Because 'applies to none of the test OS versions'; return }
        $targets = @(Get-PlCheckTargets -Check $chk | Where-Object { -not [bool](Get-PlField $_ 'readonly' $false) -and $null -ne (Get-PlDesiredState -Target $_ -Mode Recommended) })
        $original = @{}
        foreach ($t in $targets) { $original[(Get-PlTargetKey $t)] = Get-PlTargetState $t }

        $plan = @(New-PlPlan -CheckIds @($Id) -Mode Recommended)
        @($plan | Where-Object { -not $_.Include }).Count | Should -Be 0 -Because 'nothing in a plain hardening plan should start unticked here'
        $sum = Invoke-PlPlan -Items $plan -Label 'test'
        $sum.Failed | Should -Be 0
        $sum.NotEffective | Should -Be 0 -Because 'a provider read-back must equal the requested state'
        $sum.Skipped | Should -Be 0
        foreach ($t in $targets) { Test-PlTargetPass -Target $t -State (Get-PlTargetState $t) | Should -Be 'Pass' -Because (Get-PlTargetLabel $t) }

        $j = Read-PlJournal -Path $script:Pl.JournalPath
        if ($sum.Applied -eq 0) { $j.Exists | Should -BeFalse; return }
        $j.ChainOk | Should -BeTrue
        $j.Count | Should -Be $sum.Applied

        # Restoring this computer's own journal lowers protection, and that is what was asked for: the rows that
        # can be applied start ticked and carry the warning (1.3.1 left them unticked, where Select all and
        # -Include * then passed them by). Rows that cannot be applied start unticked.
        $restore = @(New-PlPlanFromJournal -Records $j.Records -Mode Restore)
        $restore.Count | Should -Be $sum.Applied
        # A value that passes without being there takes no protection away when it goes, and its row says nothing: DisabledByDefault
        # of a TLS version that Enabled = 0 switches off (1.35.0, R-469). The row of Enabled has the warning.
        $plain = @($restore | Where-Object { -not $_.Note -and (Test-PlTargetPass -Target $_.Target -State $_.After) -eq 'Pass' } | ForEach-Object { $_.Key })
        if ($Id -ne 'NET-TLSLEGACY') { $plain.Count | Should -Be 0 }
        foreach ($it in @($restore | Where-Object { $plain -notcontains $_.Key })) {
            $it.Note | Should -Match '^(LOWERS PROTECTION: |Original change is not reversible|Value was redacted)' -Because $it.Location
            [bool]$it.Include | Should -Be ([bool]($it.Note -like 'LOWERS PROTECTION: *')) -Because ('restore of ' + $it.Location + ': ' + $it.Note)
        }
        # The same entries read as a change file from somewhere else: nothing that lowers protection starts ticked.
        $asFile = @(New-PlPlanFromJournal -Records $j.Records -Mode Restore -SourceFile (Join-Path $TestDrive 'from-elsewhere.jsonl'))
        @($asFile | Where-Object { $_.Include -and $plain -notcontains $_.Key }).Count | Should -Be 0 -Because 'a change file decides what "before" was'
        foreach ($it in @($asFile | Where-Object { $plain -notcontains $_.Key })) { $it.Note | Should -Match '^(LOWERS PROTECTION, not selected: |Original change is not reversible|Value was redacted)' -Because $it.Location }
        $chosen = @($restore | Where-Object { $_.Note -like 'LOWERS PROTECTION: *' })
        if ($chosen.Count -gt 0) {
            $rs = Invoke-PlPlan -Items $restore -Label 'restore'
            $rs.Failed | Should -Be 0
            $rs.NotEffective | Should -Be 0
            foreach ($it in $chosen) {
                Test-PlStateEqual -Target $it.Target -A (Get-PlTargetState $it.Target) -B $original[$it.Key] | Should -BeTrue -Because ('restored ' + $it.Location)
            }
            # Replay the hardening batch: AFTER values come back and pass, and replay is not flagged.
            $hardening = @((Read-PlJournal -Path $script:Pl.JournalPath).Records | Where-Object { [string]$_.Entry.action -eq 'Harden' })
            $replay = @(New-PlPlanFromJournal -Records $hardening -Mode Replay)
            foreach ($it in $replay) { $it.Note | Should -Not -Match '^(LOWERS PROTECTION|LOCKOUT RISK)' }
            $rp = Invoke-PlPlan -Items $replay -Label 'replay'
            $rp.Failed | Should -Be 0
            foreach ($it in @($replay | Where-Object { $_.Include })) { Test-PlTargetPass -Target $it.Target -State (Get-PlTargetState $it.Target) | Should -Be 'Pass' }
        }
    }

    It '<Id>: Default and Off plans apply without failures' -ForEach $script:CheckCases {
        Reset-TestEnv -Name ($Id + '-modes')
        $chk = Get-PlCheckById $Id
        if (-not (Use-TestOsFor -Check $chk)) { Set-ItResult -Skipped -Because 'applies to none of the test OS versions'; return }
        [void](Invoke-PlPlan -Items @(New-PlPlan -CheckIds @($Id) -Mode Recommended) -Label 'harden')
        foreach ($mode in @('Default', 'Off')) {
            $p = @(New-PlPlan -CheckIds @($Id) -Mode $mode)
            if ($p.Count -eq 0) { continue }
            $s = Invoke-PlPlan -Items $p -Label $mode
            $s.Failed | Should -Be 0 -Because $mode
            $s.NotEffective | Should -Be 0 -Because $mode
            foreach ($it in @($p | Where-Object { $_.Include })) { Test-PlStateEqual -Target $it.Target -A (Get-PlTargetState $it.Target) -B $it.After | Should -BeTrue -Because ($mode + ' ' + $it.Location) }
        }
    }

    It '<Id>: the commands of its row are enabled exactly when their plan would change something' -ForEach $script:CheckCases {
        # tests/item_harness.py holds this (J1) for its Python port; here the real check result, the real commands
        # and the real planner must agree, from the first read, after hardening and after returning to defaults.
        Reset-TestEnv -Name ($Id + '-commands')
        $chk = Get-PlCheckById $Id
        if (-not (Use-TestOsFor -Check $chk)) { Set-ItResult -Skipped -Because 'applies to none of the test OS versions'; return }
        foreach ($phase in @('as found', 'hardened', 'back to defaults')) {
            if ($phase -eq 'hardened') { [void](Invoke-PlPlan -Items @(New-PlPlan -CheckIds @($Id) -Mode Recommended) -Label 'harden') }
            if ($phase -eq 'back to defaults') { [void](Invoke-PlPlan -Items @(New-PlPlan -CheckIds @($Id) -Mode Default) -Label 'default') }
            $row = Invoke-PlCheck -Check $chk -Inventory $null
            $cmds = @(Get-PlCheckCommands -Row $row)
            foreach ($m in @(@{ Id = 'Harden'; Mode = 'Recommended' }, @{ Id = 'Default'; Mode = 'Default' }, @{ Id = 'Off'; Mode = 'Off' })) {
                $planned = @(New-PlPlan -CheckIds @($Id) -Mode $m.Mode).Count
                $c = @($cmds | Where-Object { $_.Id -eq $m.Id })
                if ($c.Count -eq 0) {
                    if (Test-PlCheckChangeable -Check $chk) { $m.Id | Should -Be 'Off' -Because 'only the off command may be left out of a check Palisade writes' }
                    $planned | Should -Be 0 -Because ($phase + ': no ' + $m.Id + ' command, so its plan must be empty')
                    continue
                }
                [bool]$c[0].Enabled | Should -Be ($planned -gt 0) -Because ('{0}: {1} with {2} planned change(s); reason given: {3}' -f $phase, $m.Id, $planned, [string]$c[0].Why)
            }
        }
    }

    It '<Id>: the switch of its row ends in the other position, in both directions, or says why it cannot be clicked' -ForEach $script:CheckCases {
        # tests/item_harness.py holds this (J12) for its Python port over twelve Windows variants. Here the real
        # engine reads the check, the real switch names a command, the real planner and the real apply run it,
        # and the check is read again: the tick box must have changed sides. Up to three flips per check, so a
        # check that can be ticked is also unticked when it has an off position, and ticked once more.
        Reset-TestEnv -Name ($Id + '-switch')
        $chk = Get-PlCheckById $Id
        if (-not (Use-TestOsFor -Check $chk)) { Set-ItResult -Skipped -Because 'applies to none of the test OS versions'; return }
        $modes = @{ Harden = 'Recommended'; Default = 'Default'; Off = 'Off' }
        $flips = 0
        for ($step = 1; $step -le 3; $step++) {
            $row = Invoke-PlCheck -Check $chk -Inventory $null
            $sw = Get-PlRowSwitch -Row $row -IsAdmin $true
            [string]$sw.Tip | Should -Match '\.$' -Because ('step {0}: a tick box always says what a click does, or why it cannot be clicked' -f $step)
            foreach ($t in @($row.Targets)) {
                # What the row promises about the default must be what the default then turns out to be.
                if ([string]$t.DefStatus) { [string]$t.DefStatus | Should -BeIn @('Pass', 'Fail', 'Warn', 'Info') -Because ($Id + ' ' + [string]$t.Location) }
            }
            if (-not $sw.Can) {
                $sw.Command | Should -BeNullOrEmpty -Because 'a box that cannot be clicked carries no command'
                break
            }
            [string]$sw.Command.Id | Should -Be ([string]$sw.Id)
            [bool]$sw.Command.Enabled | Should -BeTrue
            $plan = @(New-PlPlan -CheckIds @($Id) -Mode $modes[[string]$sw.Id])
            $plan.Count | Should -BeGreaterThan 0 -Because ('step {0}: the switch runs {1}, so its plan must hold a change' -f $step, $sw.Id)
            # Changes that start unticked for safety (a lockout guard, a value someone configured) are the person's
            # call in the review; ticked here, as "apply anyway" would.
            foreach ($it in $plan) { if (Test-PlItemApplicable $it) { $it.Include = $true } }
            $s = Invoke-PlPlan -Items $plan -Label ('switch ' + $sw.Id)
            $s.Failed | Should -Be 0 -Because ('step {0}: {1}' -f $step, $sw.Id)
            $after = Get-PlRowSwitch -Row (Invoke-PlCheck -Check $chk -Inventory $null) -IsAdmin $true
            [bool]$after.On | Should -Be (-not [bool]$sw.On) -Because ('step {0}: {1} was run from a box that was {2}; the tip was: {3}' -f $step, $sw.Id, $(if ($sw.On) { 'ticked' } else { 'not ticked' }), $sw.Tip)
            $flips++
        }
        if ($flips -eq 0 -and (Test-PlCheckChangeable -Check $chk)) {
            # Never flipped: then it was not a failing check with a way to harden it.
            $last = Invoke-PlCheck -Check $chk -Inventory $null
            if ([string]$last.Status -in @('Fail', 'Warn')) {
                $h = @(Get-PlCheckCommands -Row $last | Where-Object { $_.Id -eq 'Harden' }) | Select-Object -First 1
                [bool]$h.Enabled | Should -BeFalse -Because 'a check that does not pass and can be hardened has a switch'
            }
        }
    }

    It 'without administrator rights no row has a switch, and the tick box says to restart elevated' {
        Reset-TestEnv -Name 'switch-not-admin'
        $n = 0
        foreach ($c in @((Get-PlCatalog).checks | Where-Object { @($_.targets).Count -gt 0 } | Select-Object -First 40)) {
            if (-not (Test-PlApplies -Check $c).Applies) { continue }
            $row = Invoke-PlCheck -Check $c -Inventory $null
            $sw = Get-PlRowSwitch -Row $row -IsAdmin $false
            [bool]$sw.Can | Should -BeFalse -Because ([string]$c.id)
            if ($sw.Has -and [string]$row.Status -in @('Pass', 'Fail', 'Warn')) { [string]$sw.Tip | Should -Be ([string]$script:PlSwitchText['NotAdmin']); $n++ }
        }
        $n | Should -BeGreaterThan 20
    }

    It 'toggle "<Toggle>" ticks from the Quick hardening list, and unticks when it has an off position' -ForEach $script:ToggleCases {
        # Before 1.9.0 this test asked for "not Pass" after the off plan of New-PlTogglePlan, which three toggles
        # never met: WinRM off, WDigest cleartext caching off and Remote UAC filtering pass with the Windows
        # default too. The Quick hardening list now uses the switch of the check, and so does this test.
        Reset-TestEnv -Name ($Id + '-toggle')
        $chk = Get-PlCheckById $Id
        if (-not (Use-TestOsFor -Check $chk)) { Set-ItResult -Skipped -Because 'applies to none of the test OS versions'; return }
        $row = Invoke-PlCheck -Check $chk -Inventory $null
        $sw = Get-PlRowSwitch -Row $row -IsAdmin $true
        if (-not $sw.On) {
            [bool]$sw.Can | Should -BeTrue -Because ('a toggle that is off can be ticked; the tip was: ' + [string]$sw.Tip)
            [string]$sw.Id | Should -Be 'Harden'
            $on = Invoke-PlPlan -Items @(New-PlPlan -CheckIds @($Id) -Mode Recommended) -Label 'on'
            $on.Failed | Should -Be 0
            $row = Invoke-PlCheck -Check $chk -Inventory $null
            $sw = Get-PlRowSwitch -Row $row -IsAdmin $true
        }
        [bool]$sw.On | Should -BeTrue -Because 'the toggle was ticked'
        $row.Status | Should -BeIn @('Pass', 'Warn') -Because 'runtime checks may still warn before a restart'
        if (-not $sw.Can) {
            # No off position: the tick box says why, and the command line's -ToggleOff still plans the default.
            [string]$sw.Tip | Should -Match '(Windows default also meets|what Windows does by default|no documented default|cannot be undone)' -Because 'a toggle that cannot be unticked says why'
            return
        }
        [string]$sw.Id | Should -BeIn @('Default', 'Off')
        $off = @(New-PlPlan -CheckIds @($Id) -Mode $(if ([string]$sw.Id -eq 'Off') { 'Off' } else { 'Default' }))
        $off.Count | Should -BeGreaterThan 0
        foreach ($it in $off) { if (Test-PlItemApplicable $it) { $it.Include = $true } }
        $s = Invoke-PlPlan -Items $off -Label 'off'
        $s.Failed | Should -Be 0
        (Get-PlRowSwitch -Row (Invoke-PlCheck -Check $chk -Inventory $null) -IsAdmin $true).On | Should -BeFalse -Because 'unticking ends with the box not ticked'
    }

    It 'the command line still plans the off value or the Windows default for -ToggleOff "<Toggle>"' -ForEach $script:ToggleCases {
        Reset-TestEnv -Name ($Id + '-toggleoff')
        $chk = Get-PlCheckById $Id
        if (-not (Use-TestOsFor -Check $chk)) { Set-ItResult -Skipped -Because 'applies to none of the test OS versions'; return }
        $on = Invoke-PlPlan -Items @(New-PlTogglePlan -Toggle $Toggle -On $true) -Label 'on'
        $on.Failed | Should -Be 0
        $off = @(New-PlTogglePlan -Toggle $Toggle -On $false)
        if ($off.Count -eq 0) { return }
        $s = Invoke-PlPlan -Items $off -Label 'off'
        $s.Failed | Should -Be 0
        foreach ($it in @($off | Where-Object { $_.Include })) { Test-PlStateEqual -Target $it.Target -A (Get-PlTargetState $it.Target) -B $it.After | Should -BeTrue -Because ([string]$it.Location) }
    }

    It 'builds the Microsoft baseline profile with one item per setting' {
        Reset-TestEnv -Name 'baseline'
        $p = @(New-PlProfilePlan -Profile Baseline)
        $p.Count | Should -BeGreaterThan 250
        @($p | Group-Object -Property Key | Where-Object { $_.Count -gt 1 }).Count | Should -Be 0
        @($p | Where-Object { $_.CheckId -like 'MSB-*' }).Count | Should -BeGreaterThan 200
    }

    It 'does not let the baseline lower a stricter value set by another benchmark' {
        Reset-TestEnv -Name 'stricter'
        # CIS and STIG values that are stricter than the Microsoft baseline must pass and plan nothing.
        foreach ($case in @(@{ Id = 'MSB-10716'; Data = 785 }, @{ Id = 'MSB-10725'; Data = 785 }, @{ Id = 'MSB-10726'; Data = 1 }, @{ Id = 'MSB-11001'; Data = 0 })) {
            $t = @(Get-PlCheckTargets -Check (Get-PlCheckById $case.Id))[0]
            Write-TestState ('Registry|' + $t.path + '|' + $t.name) ([pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = $case.Data })
            Test-PlTargetPass -Target $t -State (Get-PlTargetState $t) | Should -Be 'Pass' -Because $case.Id
            @(New-PlPlan -CheckIds @($case.Id) -Mode Recommended).Count | Should -Be 0 -Because $case.Id
        }
    }

    It 'leaves a configured value that differs from the baseline unticked' {
        Reset-TestEnv -Name 'configured'
        # CIS sets NetBIOS to "disable on public networks" (2); the 25H2 baseline disables it everywhere (0).
        $t = @(Get-PlCheckTargets -Check (Get-PlCheckById 'MSB-10657'))[0]
        Write-TestState ('Registry|' + $t.path + '|' + $t.name) ([pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 2 })
        $p = @(New-PlPlan -CheckIds @('MSB-10657') -Mode Recommended)
        $p.Count | Should -Be 1
        $p[0].Include | Should -BeFalse
        $p[0].Note | Should -Match '^ALREADY CONFIGURED'
        # A value that is still the Windows default is not "configured": Ink Workspace at 2 is selected.
        $ink = @(Get-PlCheckTargets -Check (Get-PlCheckById 'MSB-11001'))[0]
        Write-TestState ('Registry|' + $ink.path + '|' + $ink.name) ([pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 2 })
        $q = @(New-PlPlan -CheckIds @('MSB-11001') -Mode Recommended)
        $q.Count | Should -Be 1
        $q[0].Include | Should -BeTrue
    }

    It 'fails a generated baseline setting that is not set, whatever the transcribed default says' {
        Reset-TestEnv -Name 'requireset'
        $t = @(Get-PlCheckTargets -Check (Get-PlCheckById 'MSB-10202'))[0]
        [bool](Get-PlField $t 'requireSet' $false) | Should -BeTrue
        Test-PlTargetPass -Target $t -State ([pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null }) | Should -Be 'Fail'
        Test-PlTargetPass -Target $t -State ([pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 1 }) | Should -Be 'Pass'
    }

    It 'does not pass a value stored with another registry type, and hardening writes the right one: <Id>' -TestCases @(
        @{ Id = 'NET-LLMNR'; Name = 'EnableMulticast'; Have = 'String'; Data = '0'; Want = 'DWord'; Says = 'REG_DWORD' }
        @{ Id = 'MSB-10202'; Name = ''; Have = 'String'; Data = '1'; Want = 'DWord'; Says = 'REG_DWORD' }
        @{ Id = 'MSB-10978'; Name = ''; Have = 'DWord'; Data = 1; Want = 'String'; Says = 'REG_SZ' }
        @{ Id = 'MSB-10908'; Name = ''; Have = 'DWord'; Data = 1; Want = 'String'; Says = 'REG_SZ' }
    ) {
        param($Id, $Name, $Have, $Data, $Want, $Says)
        Reset-TestEnv -Name 'regtype'
        $chk = Get-PlCheckById $Id
        $t = @(Get-PlCheckTargets -Check $chk | Where-Object { -not $Name -or $_.name -eq $Name })[0]
        $key = 'Registry|' + $t.path + '|' + $t.name
        Write-TestState $key ([pscustomobject]@{ Exists = $true; KeyExists = $true; Type = $Have; Data = $Data })
        Test-PlTargetPass -Target $t -State (Get-PlTargetState $t) | Should -Be 'Warn' -Because 'a program that asks for one type gets an error for another'
        $row = @((Invoke-PlCheck -Check $chk -Inventory $null).Targets | Where-Object { $_.Key -eq (Get-PlTargetKey $t) })[0]
        $row.Status | Should -Be 'Warn'
        $row.Current | Should -Match ('stored with another type than the ' + $Says + ' this setting is')
        $plan = @(New-PlPlan -CheckIds @($Id) -Mode Recommended | Where-Object { $_.Key -eq (Get-PlTargetKey $t) })
        $plan.Count | Should -Be 1
        $plan[0].Include | Should -BeTrue -Because 'the right data in the wrong type is no choice somebody made'
        $s = Invoke-PlPlan -Items $plan -Label 'type'
        $s.Applied | Should -Be 1
        (Get-PlTargetState $t).Type | Should -Be $Want
        Test-PlTargetPass -Target $t -State (Get-PlTargetState $t) | Should -Be 'Pass'
        # Undo puts the value back with the type it had.
        $undo = @(New-PlPlanFromJournal -Records (Read-PlJournal -Path $script:Pl.JournalPath).Records -Mode Restore)
        foreach ($i in $undo) { $i.Include = $true }
        (Invoke-PlPlan -Items $undo -Label 'undo').Failed | Should -Be 0
        (Get-PlTargetState $t).Type | Should -Be $Have
    }

    Context 'a setting with a policy value and a local one: Windows takes the policy when it is set (1.33.0)' {
        BeforeAll {
            function Set-TestReg {
                param($Target, $Value)
                $s = [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null }
                if ($null -ne $Value) { $s = [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = $Value } }
                Write-TestState (Get-PlTargetKey $Target) $s
            }
            function Get-TestPair {
                param([string]$Id)
                $ts = @((Get-PlCheckById $Id).targets)
                foreach ($l in $ts) {
                    if ($null -eq (Get-PlField $l 'policy')) { continue }
                    $p = @($ts | Where-Object { $null -ne (Get-PlField $_ 'local') -and $_.path -eq $l.policy.path -and $_.name -eq $l.policy.name })[0]
                    return @{ Local = $l; Policy = $p }
                }
            }
        }

        It '<Id>: a weak policy fails the check whatever the local setting says, one row corrects it, and undo brings it back' -ForEach @(
            @{ Id = 'RA-RDP' }, @{ Id = 'RA-RDPNLA' }, @{ Id = 'RA-ASSIST' }, @{ Id = 'NET-NBTNS' }) {
            Reset-TestEnv -Name ($Id + '-policy-weak')
            $chk = Get-PlCheckById $Id
            $pair = Get-TestPair -Id $Id
            $good = [int]$pair.Local.rec
            Set-TestReg $pair.Local $good
            Set-TestReg $pair.Policy (1 - $good)
            (Invoke-PlCheck -Check $chk -Inventory $null).Status | Should -Not -Be 'Pass' -Because 'Windows follows the policy, and the policy is weak'
            $plan = @(New-PlPlan -CheckIds @($Id) -Mode Recommended | Where-Object { $_.Target.kind -eq 'Registry' })
            $rows = @($plan | Where-Object { $_.Key -in @((Get-PlTargetKey $pair.Local), (Get-PlTargetKey $pair.Policy)) })
            $rows.Count | Should -Be 1 -Because 'a row for the local value would change nothing'
            $rows[0].Key | Should -Be (Get-PlTargetKey $pair.Policy)
            $sum = Invoke-PlPlan -Items $plan -Label 'policy'
            $sum.Failed + $sum.NotEffective | Should -Be 0
            [int](Get-PlTargetState $pair.Policy).Data | Should -Be $good
            (Invoke-PlCheck -Check $chk -Inventory $null).Status | Should -Be 'Pass'
            $back = @(New-PlPlanFromJournal -Records (Read-PlJournal -Path $script:Pl.JournalPath).Records -Mode Restore | Where-Object { $_.Key -eq (Get-PlTargetKey $pair.Policy) })
            $back.Count | Should -Be 1
            $back[0].Note | Should -Match '^LOWERS PROTECTION: '
            (Invoke-PlPlan -Items $back -Label 'undo').NotEffective | Should -Be 0
            [int](Get-PlTargetState $pair.Policy).Data | Should -Be (1 - $good)
        }

        It '<Id>: a policy that is right passes the check with a weak local setting, and nothing is planned' -ForEach @(
            @{ Id = 'RA-RDP' }, @{ Id = 'RA-RDPNLA' }, @{ Id = 'RA-ASSIST' }, @{ Id = 'NET-NBTNS' }) {
            Reset-TestEnv -Name ($Id + '-policy-good')
            $chk = Get-PlCheckById $Id
            $pair = Get-TestPair -Id $Id
            foreach ($t in @($chk.targets)) { Set-TestReg $t ([int]$t.rec) }
            Set-TestReg $pair.Local (1 - [int]$pair.Local.rec)
            Set-TestReg $pair.Policy ([int]$pair.Local.rec)
            $row = Invoke-PlCheck -Check $chk -Inventory $null
            $row.Status | Should -Be 'Pass'
            @($row.Targets | Where-Object { $_.Current -match 'a policy decides instead' }).Count | Should -Be 1 -Because 'the local row says why its value is no failure'
            @(New-PlPlan -CheckIds @($Id) -Mode Recommended).Count | Should -Be 0
        }

        It '<Id>: without the policy only the local setting is judged and written, and the policy is never added' -ForEach @(
            @{ Id = 'RA-RDP' }, @{ Id = 'RA-RDPNLA' }, @{ Id = 'RA-ASSIST' }, @{ Id = 'NET-NBTNS' }) {
            Reset-TestEnv -Name ($Id + '-policy-none')
            $chk = Get-PlCheckById $Id
            $pair = Get-TestPair -Id $Id
            Set-TestReg $pair.Local (1 - [int]$pair.Local.rec)
            Set-TestReg $pair.Policy $null
            (Invoke-PlCheck -Check $chk -Inventory $null).Status | Should -Not -Be 'Pass'
            $plan = @(New-PlPlan -CheckIds @($Id) -Mode Recommended)
            @($plan | Where-Object { $_.Key -eq (Get-PlTargetKey $pair.Local) }).Count | Should -Be 1
            @($plan | Where-Object { $_.Key -eq (Get-PlTargetKey $pair.Policy) }).Count | Should -Be 0
            [void](Invoke-PlPlan -Items $plan -Label 'local')
            (Invoke-PlCheck -Check $chk -Inventory $null).Status | Should -Be 'Pass'
            [bool](Get-PlTargetState $pair.Policy).Exists | Should -BeFalse
        }

        It 'RA-RDP: over Remote Desktop, removing the policy that allows it starts unticked when the local setting is off' {
            Reset-TestEnv -Name 'rdp-default'
            $script:Pl.Os.RemoteDesktop = $true
            $pair = Get-TestPair -Id 'RA-RDP'
            Set-TestReg $pair.Policy 0
            foreach ($case in @(@{ Local = 1; Include = $false }, @{ Local = 0; Include = $true })) {
                Set-TestReg $pair.Local $case.Local
                $row = @(New-PlPlan -CheckIds @('RA-RDP') -Mode Default | Where-Object { $_.Key -eq (Get-PlTargetKey $pair.Policy) })
                $row.Count | Should -Be 1
                [bool]$row[0].Include | Should -Be $case.Include -Because ('without the policy the local value {0} decides' -f $case.Local)
                if (-not $case.Include) { $row[0].Note | Should -Match '^LOCKOUT RISK, not selected: You are connected over Remote Desktop' }
            }
        }

        It 'RA-RDP: a weak policy over a weak local setting gets both corrected' {
            Reset-TestEnv -Name 'rdp-both-weak'
            $pair = Get-TestPair -Id 'RA-RDP'
            Set-TestReg $pair.Local 0
            Set-TestReg $pair.Policy 0
            $plan = @(New-PlPlan -CheckIds @('RA-RDP') -Mode Recommended)
            $plan.Count | Should -Be 2
            foreach ($it in $plan) { $it.Include = $true }
            [void](Invoke-PlPlan -Items $plan -Label 'both')
            (Invoke-PlCheck -Check (Get-PlCheckById 'RA-RDP') -Inventory $null).Status | Should -Be 'Pass'
        }
    }

    It 'reads REG_SZ and REG_EXPAND_SZ alike, and keeps a wrong value a failure whatever its type' {
        $text = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\X'; name = 'V'; type = 'String'; rec = '1'; cmp = 'eq' }
        Test-PlTargetPass -Target $text -State ([pscustomobject]@{ Exists = $true; Type = 'ExpandString'; Data = '1' }) | Should -Be 'Pass'
        $num = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\X'; name = 'V'; type = 'DWord'; rec = 1; cmp = 'eq' }
        Test-PlTargetPass -Target $num -State ([pscustomobject]@{ Exists = $true; Type = 'String'; Data = '0' }) | Should -Be 'Fail'
        Test-PlTargetPass -Target $num -State ([pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 1 }) | Should -Be 'Pass'
        # A text value keeps its REG_EXPAND_SZ when a REG_SZ is written over it; nothing else keeps a wrong type.
        (Resolve-PlDesiredType -Target $text -Before ([pscustomobject]@{ Exists = $true; Type = 'ExpandString'; Data = '0' }) -Desired ([pscustomobject]@{ Exists = $true; Type = 'String'; Data = '1' })).Type | Should -Be 'ExpandString'
        (Resolve-PlDesiredType -Target $num -Before ([pscustomobject]@{ Exists = $true; Type = 'String'; Data = '0' }) -Desired ([pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 1 })).Type | Should -Be 'DWord'
    }

    It 'keeps the operator connected: disabling Remote Desktop from an RDP session starts unticked' {
        Reset-TestEnv -Name 'rdp'
        $script:Pl.Os.RemoteDesktop = $true
        Write-TestState 'Registry|HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections' ([pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 0 })
        $p = @(New-PlPlan -CheckIds @('RA-RDP') -Mode Recommended)
        $deny = @($p | Where-Object { $_.Key -like '*FDENYTSCONNECTIONS' })
        $deny.Count | Should -BeGreaterThan 0
        foreach ($it in $deny) { $it.Include | Should -BeFalse; $it.Note | Should -Match '^LOCKOUT RISK' }
    }

    It 'keeps the operator connected: a firewall profile that ignores its allow rules starts unticked in a remote session' {
        Reset-TestEnv -Name 'shield'
        $script:Pl.Os.RemoteDesktop = $true
        $p = @(New-PlPlan -CheckIds @('FW-PUBLICSHIELD', 'MSB-10537') -Mode Recommended)
        # Four rows since 1.35.0 (R-443): that the firewall is on and blocks by default belongs to it. These two leave the rule
        # of the session in force, so they start ticked; the two that ignore the rules do not.
        $p.Count | Should -Be 4
        $keep = @($p | Where-Object { $_.Location -match 'DefaultInboundAction|\bEnabled\b' })
        $keep.Count | Should -Be 2
        foreach ($it in $keep) { $it.Include | Should -BeTrue -Because $it.Location }
        foreach ($it in @($p | Where-Object { $keep -notcontains $_ })) { $it.Include | Should -BeFalse -Because $it.Location; $it.Note | Should -Match '^LOCKOUT RISK, not selected: You are connected over Remote Desktop: on a network of the Public profile' }
        # The same plan at the console starts ticked.
        Reset-TestEnv -Name 'shield-console'
        $q = @(New-PlPlan -CheckIds @('FW-PUBLICSHIELD', 'MSB-10537') -Mode Recommended)
        $q.Count | Should -Be 4
        foreach ($it in $q) { $it.Include | Should -BeTrue -Because $it.Location }
    }

    It 'keeps the operator signed in: disabling the account in use starts unticked' {
        Reset-TestEnv -Name 'rid500'
        $script:Pl.Os.CurrentUserSid = 'S-1-5-21-11-22-33-500'
        $p = @(New-PlPlan -CheckIds @('ACCT-ADMIN500') -Mode Recommended)
        $p.Count | Should -Be 1
        $p[0].Include | Should -BeFalse
        $p[0].Note | Should -Match '^LOCKOUT RISK'
    }

    It 'writes a lower lockout duration after the reset window and a higher one before it, as Windows requires (<Mode> from <From>)' -ForEach @(
        @{ Mode = 'Default'; From = @(10, 15, 15); Want = @(10, 10, 10) }
        @{ Mode = 'Default'; From = @(5, 30, 30); Want = @(10, 10, 10) }
        @{ Mode = 'Recommended'; From = @(999, 1, 1); Want = @(10, 15, 15) }
        @{ Mode = 'Recommended'; From = @(10, 10, 5); Want = @(10, 15, 15) }
    ) {
        Reset-TestEnv -Name 'lockout'
        # Windows refuses a lockout duration shorter than the reset window and a window longer than the duration
        # (0 is "until an administrator unlocks it"); secedit reports success and the value stays as it was.
        Mock Set-PlSecPolState {
            $v = [int](Get-PlField $Desired 'Value')
            $d = [int](Read-TestState -Key 'SecPol|LockoutDuration' -Kind 'SecPol').Value
            $r = [int](Read-TestState -Key 'SecPol|ResetLockoutCount' -Kind 'SecPol').Value
            if ($Key -eq 'LockoutDuration' -and $v -gt 0 -and $v -lt $r) { return }
            if ($Key -eq 'ResetLockoutCount' -and $d -gt 0 -and $v -gt $d) { return }
            Write-TestState ('SecPol|' + $Key) ([pscustomobject]@{ Exists = $true; Value = $v })
        }
        $keys = @('LockoutBadCount', 'LockoutDuration', 'ResetLockoutCount')
        for ($i = 0; $i -lt 3; $i++) { Write-TestState ('SecPol|' + $keys[$i]) ([pscustomobject]@{ Exists = $true; Value = $From[$i] }) }
        $p = @(New-PlPlan -CheckIds @('ACCT-LOCKOUT') -Mode $Mode)
        $s = Invoke-PlPlan -Items $p -Label 'lockout'
        $s.Failed | Should -Be 0
        $s.NotEffective | Should -Be 0
        for ($i = 0; $i -lt 3; $i++) { [int](Read-TestState -Key ('SecPol|' + $keys[$i]) -Kind 'SecPol').Value | Should -Be $Want[$i] -Because $keys[$i] }
        # The restore of that batch goes back the other way.
        $j = Read-PlJournal -Path $script:Pl.JournalPath
        $r = @(New-PlPlanFromJournal -Records $j.Records -Mode Restore)
        foreach ($it in $r) { $it.Include = $true }
        $rs = Invoke-PlPlan -Items $r -Label 'restore'
        $rs.Failed | Should -Be 0
        $rs.NotEffective | Should -Be 0
        for ($i = 0; $i -lt 3; $i++) { [int](Read-TestState -Key ('SecPol|' + $keys[$i]) -Kind 'SecPol').Value | Should -Be $From[$i] -Because ('restored ' + $keys[$i]) }
    }

    It 'puts a lockout back and forth from a threshold of 0, and leaves a stored duration that is long enough (1.34.0)' {
        Reset-TestEnv -Name 'lockout0'
        # What Windows does: with a threshold of 0 the other two are neither shown nor taken, and stay stored.
        Mock Get-PlSecPolState {
            if ($Key -like 'Lockout[DR]*' -or $Key -eq 'ResetLockoutCount') { if ([int](Read-TestState -Key 'SecPol|LockoutBadCount' -Kind 'SecPol').Value -eq 0) { return [pscustomobject]@{ Exists = $false; Value = $null } } }
            Read-TestState -Key ('SecPol|' + $Key) -Kind 'SecPol'
        }
        Mock Set-PlSecPolState {
            $v = [int](Get-PlField $Desired 'Value')
            if ($Key -ne 'LockoutBadCount') {
                if ([int](Read-TestState -Key 'SecPol|LockoutBadCount' -Kind 'SecPol').Value -eq 0) { return }
                $d = [int](Read-TestState -Key 'SecPol|LockoutDuration' -Kind 'SecPol').Value
                $r = [int](Read-TestState -Key 'SecPol|ResetLockoutCount' -Kind 'SecPol').Value
                if ($Key -eq 'LockoutDuration' -and $v -lt $r) { return }
                if ($Key -eq 'ResetLockoutCount' -and $v -gt $d) { return }
            }
            Write-TestState ('SecPol|' + $Key) ([pscustomobject]@{ Exists = $true; Value = $v })
        }
        $keys = @('LockoutBadCount', 'LockoutDuration', 'ResetLockoutCount')
        function script:Set-TestLockout([int[]]$To) { for ($i = 0; $i -lt 3; $i++) { Write-TestState ('SecPol|' + $keys[$i]) ([pscustomobject]@{ Exists = $true; Value = $To[$i] }) } }
        function script:Get-TestLockout { (@($keys | ForEach-Object { [int](Read-TestState -Key ('SecPol|' + $_) -Kind 'SecPol').Value }) -join ',') }
        # 30 minutes stored: hardening turns the lockout on and does not shorten it to 15.
        Set-TestLockout @(0, 30, 30)
        Mock Get-PlStoredLockoutDuration { [long]30 }
        $s = Invoke-PlPlan -Items @(New-PlPlan -CheckIds @('ACCT-LOCKOUT') -Mode Recommended) -Label 'harden'
        $s.Failed + $s.NotEffective | Should -Be 0
        Get-TestLockout | Should -BeExactly '10,30,30'
        # 5 minutes stored: raised, turned off again by the restore, and on again by the restore of that.
        Reset-TestEnv -Name 'lockout5'
        Set-TestLockout @(0, 5, 5)
        Mock Get-PlStoredLockoutDuration { [long]5 }
        $s = Invoke-PlPlan -Items @(New-PlPlan -CheckIds @('ACCT-LOCKOUT') -Mode Recommended) -Label 'harden'
        $s.Failed + $s.NotEffective | Should -Be 0
        Get-TestLockout | Should -BeExactly '10,15,15'
        foreach ($want in @('0,5,5', '10,15,15')) {
            $j = Read-PlJournal -Path $script:Pl.JournalPath
            $r = @(New-PlPlanFromJournal -Records @(Select-PlJournalRecords -Records $j.Records -Batch @('last')) -Mode Restore)
            foreach ($it in $r) { $it.Include = $true }
            $s = Invoke-PlPlan -Items $r -Label 'restore'
            $s.Failed + $s.NotEffective | Should -Be 0
            Get-TestLockout | Should -BeExactly $want
        }
    }

    It 'refuses to start a batch when the journal cannot be written, and changes nothing' {
        Reset-TestEnv -Name 'nojournal'
        $script:Pl.JournalPath = Join-Path $TestDrive 'missing-folder/changes.jsonl'
        $p = @(New-PlPlan -CheckIds @('CRED-WDIGEST', 'EXEC-AUTORUN') -Mode Recommended)
        $before = $script:Store.Clone()
        { Invoke-PlPlan -Items $p -Label 'x' } | Should -Throw '*journal*'
        $script:Store.Count | Should -Be $before.Count
        Should -Invoke Set-PlRegState -Times 0 -Exactly -Scope It
    }

    It 'stops the batch after the first change whose journal entry cannot be written' {
        Reset-TestEnv -Name 'journalfail'
        Mock Add-PlJournalEntry { throw 'disk full' }
        $p = @(New-PlPlan -CheckIds @('EXEC-AUTORUN', 'CRED-WDIGEST', 'PRIV-AIE') -Mode Recommended)
        $p.Count | Should -BeGreaterThan 1
        $s = Invoke-PlPlan -Items $p -Label 'x'
        ($s.Applied + $s.NotEffective + $s.Failed) | Should -Be 1
        $s.Skipped | Should -Be ($p.Count - 1)
        @($p | Where-Object { $_.Status -eq 'Skipped' }).Count | Should -Be ($p.Count - 1)
    }
}

Describe 'State handling details found in the 1.1 review' {
    BeforeAll { Initialize-PlState }
    It 'JSON parsing keeps ISO-8601 strings as strings (PowerShell 7 would make them DateTime)' {
        $o = ConvertFrom-PlJson -Json '{"t":"2026-12-02T10:00:00.0000000Z","d":"2026-01-01","n":5,"a":["x","2026-01-02T00:00:00Z"],"o":{"b":true}}'
        $o.t | Should -BeOfType [string]
        $o.t | Should -Be '2026-12-02T10:00:00.0000000Z'
        $o.d | Should -Be '2026-01-01'
        $o.a[1] | Should -BeOfType [string]
        $o.n | Should -Be 5
        $o.o.b | Should -BeTrue
    }
    It 'binary registry data compares case-sensitively (base64)' {
        $t = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\X'; name = 'B'; type = 'Binary' }
        $a = [pscustomobject]@{ Exists = $true; Type = 'Binary'; Data = 'QUJD' }
        $b = [pscustomobject]@{ Exists = $true; Type = 'Binary'; Data = 'qUJD' }
        Test-PlStateEqual -Target $t -A $a -B $b | Should -BeFalse
        Test-PlStateEqual -Target $t -A $a -B $a | Should -BeTrue
    }
    It 'refuses to write "not set" to a scalar setting instead of writing 0' {
        { Set-PlTargetState -Target ([pscustomobject]@{ kind = 'SecPol'; key = 'MinimumPasswordLength' }) -Desired ([pscustomobject]@{ Exists = $false }) } | Should -Throw '*not set*'
    }
    It 'reports a Windows-default firewall profile and an unconfigured ASR rule as Default' {
        $fwT = [pscustomobject]@{ kind = 'FwProfile'; profile = 'Public'; prop = 'Enabled'; def = 'NotConfigured' }
        Get-PlDefaultEffective -Target $fwT | Should -Be 'True'
        $asrT = [pscustomobject]@{ kind = 'MpAsr'; id = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'; eff = 0; def = $null }
        Get-PlDefaultEffective -Target $asrT | Should -Be 0
    }
    It 'evaluates a planned firewall state without its Effective value' {
        $t = [pscustomobject]@{ kind = 'FwProfile'; profile = 'Public'; prop = 'Enabled'; rec = 'True'; cmp = 'in'; ok = @('True') }
        Test-PlTargetPass -Target $t -State ([pscustomobject]@{ Exists = $true; Local = 'True'; Effective = $null }) | Should -Be 'Pass'
        Test-PlTargetPass -Target $t -State ([pscustomobject]@{ Exists = $true; Local = 'NotConfigured'; Effective = $null }) | Should -Be 'Pass'
        Test-PlTargetPass -Target $t -State ([pscustomobject]@{ Exists = $true; Local = 'False'; Effective = $null }) | Should -Be 'Fail'
    }
    It 'classifies Authenticode results without touching the file system' {
        (ConvertTo-PlSignatureInfo -Status 'Valid' -Subject 'CN=Microsoft Windows, O=Microsoft Corporation' -IsOs $true -Company 'Microsoft' -Failed $false).Origin | Should -Be 'Windows'
        (ConvertTo-PlSignatureInfo -Status 'Valid' -Subject 'CN=Contoso Ltd, O=Contoso Ltd' -IsOs $false -Company 'Contoso' -Failed $false).Origin | Should -Be 'ThirdParty'
        (ConvertTo-PlSignatureInfo -Status 'NotSigned' -Subject '' -IsOs $false -Company '' -Failed $false).Origin | Should -Be 'Unsigned'
        (ConvertTo-PlSignatureInfo -Status 'HashMismatch' -Subject 'CN=X' -IsOs $false -Company '' -Failed $false).Origin | Should -Be 'Invalid'
        (ConvertTo-PlSignatureInfo -Status '' -Subject '' -IsOs $false -Company '' -Failed $true).Status | Should -Be 'Error'
    }
    It 'compares a reference snapshot: changed, only here, only in the reference' {
        $ref = [pscustomobject]@{ format = 1; computer = 'REF'; created = '2026-12-01T00:00:00Z'; elevated = $true
            os = [pscustomobject]@{ Caption = 'Windows 11 Pro'; EditionId = 'Professional'; Build = 26200; DisplayVersion = '25H2' }
            entries = @(
                [pscustomobject]@{ Area = 'Policy'; Key = 'A'; Label = 'a'; Value = '1'; CheckId = '' },
                [pscustomobject]@{ Area = 'Service'; Key = 'B'; Label = 'b'; Value = 'Manual'; CheckId = '' },
                [pscustomobject]@{ Area = 'Task'; Key = 'C'; Label = 'c'; Value = 'Enabled'; CheckId = '' }) }
        $cur = @(
            [pscustomobject]@{ Area = 'Policy'; Key = 'A'; Label = 'a'; Value = '1'; CheckId = '' },
            [pscustomobject]@{ Area = 'Service'; Key = 'B'; Label = 'b'; Value = 'Disabled'; CheckId = 'X-1' },
            [pscustomobject]@{ Area = 'Policy'; Key = 'D'; Label = 'd'; Value = '0'; CheckId = '' })
        $rows = @(Compare-PlSnapshot -Reference $ref -Entries $cur)
        $rows.Count | Should -Be 3
        ($rows | Where-Object Key -eq 'B').Change | Should -Be 'Changed'
        ($rows | Where-Object Key -eq 'D').Change | Should -Be 'Only here'
        ($rows | Where-Object Key -eq 'C').Change | Should -Be 'Only in reference'
        $rows[0].Change | Should -Be 'Changed'
    }
    It 'counts Microsoft baseline compliance once per setting across curated and generated checks' {
        $b = (Get-PlCatalog).baseline
        @($b.keys).Count | Should -BeGreaterThan 300
        $k1 = [string]@($b.keys)[0]; $k2 = [string]@($b.keys)[1]
        $results = @(
            [pscustomobject]@{ Id = 'X'; Category = 'NET'; Status = 'Fail'; Targets = @([pscustomobject]@{ Key = $k1; Status = 'Pass' }, [pscustomobject]@{ Key = $k2; Status = 'Fail' }) },
            [pscustomobject]@{ Id = 'Y'; Category = 'MSB'; Status = 'Pass'; Targets = @([pscustomobject]@{ Key = $k1; Status = 'Pass' }) })
        $c = Get-PlBaselineCompliance -Results $results
        $c.Total | Should -Be 2
        $c.Pass | Should -Be 1
        $c.Percent | Should -Be 50
    }
    It 'keeps the generated baseline pack out of the posture score and the default counts' {
        $results = @(
            [pscustomobject]@{ Id = 'A'; Category = 'NET'; Severity = 'High'; Status = 'Pass' },
            [pscustomobject]@{ Id = 'MSB-1'; Category = 'MSB'; Severity = 'High'; Status = 'Fail' })
        Get-PlPostureScore -Results $results | Should -Be 100
        (Get-PlScanCounts -Results $results)['Fail'] | Should -Be 0
        (Get-PlScanCounts -Results $results -IncludeBaseline)['Fail'] | Should -Be 1
    }
    It 'evaluates a baseline user right by SID, including localized well-known groups' {
        Mock Get-PlSecPolTable { @{ 'Privilege Rights' = @{ 'SeDebugPrivilege' = '*S-1-5-32-544'; 'SeBackupPrivilege' = '*S-1-5-32-544,*S-1-5-32-551' } } }
        $ok = Test-PlUserRightBaseline -Check ([pscustomobject]@{ data = [pscustomobject]@{ priv = 'SeDebugPrivilege'; expected = @('BUILTIN\Administrators'); default = @('BUILTIN\Administrators') } }) -Inventory $null
        $ok.Status | Should -Be 'Pass'
        $ok.DefaultState | Should -Be 'Default'
        $bad = Test-PlUserRightBaseline -Check ([pscustomobject]@{ data = [pscustomobject]@{ priv = 'SeBackupPrivilege'; expected = @('BUILTIN\Administrators'); default = @('BUILTIN\Administrators', 'BUILTIN\Backup Operators') } }) -Inventory $null
        $bad.Status | Should -Be 'Fail'
        $bad.Detail | Should -Match 'S-1-5-32-551'
        $none = Test-PlUserRightBaseline -Check ([pscustomobject]@{ data = [pscustomobject]@{ priv = 'SeTcbPrivilege'; expected = @(); default = @() } }) -Inventory $null
        $none.Status | Should -Be 'Pass'
        $none.Current | Should -Be 'No one'
    }
    It 'catalog ATT&CK IDs carry names from the pinned Enterprise ATT&CK version' {
        $c = Get-PlCatalog
        [string]$c.attackVersion | Should -Match '^\d+\.\d+$'
        foreach ($chk in @($c.checks)) { foreach ($a in @($chk.attack)) { [string](Get-PlField $c.attackNames $a '') | Should -Not -BeNullOrEmpty -Because ($chk.id + ' ' + $a) } }
    }
}
