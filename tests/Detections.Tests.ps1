#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0'; MaximumVersion = '5.999.999' }
<#
    The detections added in 1.14.0 (docs/RESEARCH-1.14.md, section 11): Restricted Admin logons, dumps of LSASS
    through crash reporting, accounts hidden from the sign-in screen, port forwarding rules, Remote Desktop
    shadowing, drift of the settings Palisade applied, services that start in Safe Mode and BITS jobs that
    start a program.

    The registry, the local accounts, the services and the change journal are mocked: everything here runs on
    Windows PowerShell 5.1 and PowerShell 7 and changes nothing on the PC. The same conditions were also made
    for real on the test PC and scanned (docs/REVIEW.md, 1.14.0).

        python3 tools/build.py
        Invoke-Pester -Path ./tests/Detections.Tests.ps1 -Output Detailed
#>

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:RepoRoot 'dist/Palisade.ps1') -EngineOnly
    Initialize-PlState

    function Set-TestOs {
        <# A fixed computer: Windows 10 22H2 Pro outside a domain. #>
        Initialize-PlState
        $script:Pl.IsAdmin = $true
        $script:Pl.Os = [pscustomobject]@{
            ComputerName = 'TESTPC'; Build = 19045; Ubr = 6466; DisplayVersion = '22H2'; EditionId = 'Professional'; Family = 'Pro'
            Caption = 'Test'; ProductType = 1; Arch = 'AMD64'; DomainJoined = $false; Domain = ''; EntraJoined = $false
            MdmEnrolled = $false; ConsoleUser = ''; CurrentUser = 'TESTPC\admin'; CurrentUserSid = 'S-1-5-21-11-22-33-1001'
            RemoteDesktop = $false; RemotePS = $false; IsAdmin = $true; PSVersion = '5.1'; PSEdition = 'Desktop'; LastBoot = $null
            Release = (Get-PlReleaseInfo -Build 19045)
        }
    }

    function New-TestRegState {
        <# A registry state as Get-PlRegState returns it. #>
        param($Data, [string]$Type = 'DWord')
        if ($null -eq $Data) { return [pscustomobject]@{ Exists = $false; KeyExists = $false; Type = $null; Data = $null } }
        return [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = $Type; Data = $Data }
    }

    # Values by "path|name"; Get-PlRegState answers from it.
    $script:Reg = @{}
    $script:Keys = @{}
}

Describe 'Restricted Admin and Remote Credential Guard logons to this PC' {
    BeforeAll {
        Mock Get-PlRegState { New-TestRegState $script:Reg[$Path + '|' + $Name] }
    }
    BeforeEach { Set-TestOs; $script:Reg = @{} }

    It 'passes when nothing is set (the Windows default)' {
        $r = Test-PlRestrictedAdmin -Check $null -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.DefaultState | Should -Be 'Default'
    }

    It 'fails when DisableRestrictedAdmin is 0 and Remote Desktop is on' {
        $script:Reg['HKLM\SYSTEM\CurrentControlSet\Control\Lsa|DisableRestrictedAdmin'] = 0
        $script:Reg['HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections'] = 0
        $r = Test-PlRestrictedAdmin -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -Match 'DisableRestrictedAdmin = 0'
        $r.Detail | Should -Match 'Remote Credential Guard needs the same setting'
    }

    It 'warns when DisableRestrictedAdmin is 0 and Remote Desktop is off' {
        $script:Reg['HKLM\SYSTEM\CurrentControlSet\Control\Lsa|DisableRestrictedAdmin'] = 0
        $r = Test-PlRestrictedAdmin -Check $null -Inventory $null
        $r.Status | Should -Be 'Warn'
        $r.Detail | Should -Match 'as soon as Remote Desktop is turned on'
    }

    It 'lets the Remote Desktop policy win over the local setting' {
        $script:Reg['HKLM\SYSTEM\CurrentControlSet\Control\Lsa|DisableRestrictedAdmin'] = 0
        $script:Reg['HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections'] = 0
        $script:Reg['HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|fDenyTSConnections'] = 1
        (Test-PlRestrictedAdmin -Check $null -Inventory $null).Status | Should -Be 'Warn'
    }

    It 'passes for DisableRestrictedAdmin 1' {
        $script:Reg['HKLM\SYSTEM\CurrentControlSet\Control\Lsa|DisableRestrictedAdmin'] = 1
        $r = Test-PlRestrictedAdmin -Check $null -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.DefaultState | Should -Be 'Changed'
    }

    It 'lets the AllowProtectedCreds policy decide over the Lsa value' {
        $script:Reg['HKLM\SYSTEM\CurrentControlSet\Control\Lsa|DisableRestrictedAdmin'] = 0
        $script:Reg['HKLM\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation|AllowProtectedCreds'] = 0
        (Test-PlRestrictedAdmin -Check $null -Inventory $null).Status | Should -Be 'Pass'
        $script:Reg = @{ 'HKLM\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation|AllowProtectedCreds' = 1; 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections' = 0 }
        $r = Test-PlRestrictedAdmin -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -Match 'AllowProtectedCreds = 1'
    }
}

Describe 'Dumps of LSASS through crash reporting' {
    BeforeAll {
        Mock Get-PlRegState { New-TestRegState $script:Reg[$Path + '|' + $Name] }
        Mock Test-PlRegKey { [bool]$script:Keys[$Path] }
        Mock Find-PlLsassDumpFile { @($script:Files[$Folder]) | Where-Object { $_ } }
    }
    BeforeEach { Set-TestOs; $script:Reg = @{}; $script:Keys = @{}; $script:Files = @{} }

    It 'passes when nothing is set up' {
        $r = Test-PlLsassDumpConfig -Check $null -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.DefaultState | Should -Be 'Default'
    }

    It 'fails for a LocalDumps key of lsass.exe' {
        $k = 'HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\lsass.exe'
        $script:Keys[$k] = $true
        $script:Reg[$k + '|DumpType'] = 2
        $r = Test-PlLsassDumpConfig -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Detail | Should -Match 'LocalDumps\\lsass\.exe \(DumpType 2\)'
    }

    It 'warns for full dumps of every program (what LSASS Shtinkering needs)' {
        $script:Reg['HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps|DumpType'] = 2
        $r = Test-PlLsassDumpConfig -Check $null -Inventory $null
        $r.Status | Should -Be 'Warn'
        $r.Detail | Should -Match 'Shtinkering'
    }

    It 'does not warn for mini dumps of every program' {
        $script:Reg['HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps|DumpType'] = 1
        (Test-PlLsassDumpConfig -Check $null -Inventory $null).Status | Should -Be 'Pass'
    }

    It 'fails for a silent process exit dump of lsass.exe, and reads GlobalFlag written as text' {
        $nt = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $script:Reg[$nt + '\SilentProcessExit\lsass.exe|ReportingMode'] = 2
        $script:Reg[$nt + '\SilentProcessExit\lsass.exe|LocalDumpFolder'] = 'C:\Temp\d'
        $script:Reg[$nt + '\Image File Execution Options\lsass.exe|GlobalFlag'] = '0x200'
        $r = Test-PlLsassDumpConfig -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Detail | Should -Match 'silent process exit monitor writes a dump of lsass\.exe'
        $r.Detail | Should -Match 'GlobalFlag 0x200'
    }

    It 'leaves a silent process exit monitor without local dumps to PERS-IFEO' {
        $script:Reg['HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\lsass.exe|ReportingMode'] = 1
        (Test-PlLsassDumpConfig -Check $null -Inventory $null).Status | Should -Be 'Pass'
    }

    It 'fails for an lsass dump file in the system profile' {
        $f = Join-Path $env:SystemRoot 'System32\config\systemprofile\AppData\Local\CrashDumps'
        $script:Files[$f] = @('C:\x\lsass.exe.624.dmp')
        $r = Test-PlLsassDumpConfig -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Detail | Should -Match 'Dump file of lsass\.exe: C:\\x\\lsass\.exe\.624\.dmp'
    }
}

Describe 'Accounts hidden from the sign-in screen' {
    BeforeAll {
        Mock Get-PlRegValues { @($script:Values) }
        Mock Get-PlLocalUserTable {
            [pscustomobject]@{ Name = 'support'; SID = 'S-1-5-21-1-2-3-1005'; Disabled = $false }
            [pscustomobject]@{ Name = 'Guest'; SID = 'S-1-5-21-1-2-3-501'; Disabled = $true }
            [pscustomobject]@{ Name = 'kiosk'; SID = 'S-1-5-21-1-2-3-1006'; Disabled = $false }
        }
        Mock Get-PlAdminGroupMembers { [pscustomobject]@{ Name = 'support'; Path = 'WinNT://WORKGROUP/TESTPC/support' } }
    }
    BeforeEach { Set-TestOs; $script:Values = @() }

    It 'passes with no UserList values' {
        (Test-PlHiddenAccounts -Check $null -Inventory $null).Status | Should -Be 'Pass'
    }

    It 'ignores accounts that are listed with 1 (shown)' {
        $script:Values = @([pscustomobject]@{ Name = 'support'; Type = 'DWord'; Data = 1 })
        (Test-PlHiddenAccounts -Check $null -Inventory $null).Status | Should -Be 'Pass'
    }

    It 'fails for an enabled hidden account and says it is an administrator' {
        $script:Values = @([pscustomobject]@{ Name = 'support'; Type = 'DWord'; Data = 0 })
        $r = Test-PlHiddenAccounts -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Detail | Should -Match 'support \(S-1-5-21-1-2-3-1005, enabled\), member of Administrators'
    }

    It 'fails for an enabled hidden account that is not an administrator' {
        $script:Values = @([pscustomobject]@{ Name = 'KIOSK'; Type = 'DWord'; Data = 0 })
        $r = Test-PlHiddenAccounts -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Detail | Should -Not -Match 'Administrators'
    }

    It 'warns for a disabled account and for a name that is no local account' {
        $script:Values = @([pscustomobject]@{ Name = 'Guest'; Type = 'DWord'; Data = 0 }, [pscustomobject]@{ Name = 'ghost'; Type = 'DWord'; Data = 0 })
        $r = Test-PlHiddenAccounts -Check $null -Inventory $null
        $r.Status | Should -Be 'Warn'
        $r.Current | Should -Be '2 hidden account(s), none enabled'
        $r.Detail | Should -Match 'ghost: hidden, but no local account has this name'
    }
}

Describe 'Port forwarding rules' {
    BeforeAll {
        Mock Get-PlRegValues { @($script:Rules[$Path]) | Where-Object { $_ } }
        Mock Get-PlServiceState { [pscustomobject]@{ Exists = $true; Start = 'Automatic'; Status = $script:IpHelper } }
    }
    BeforeEach { Set-TestOs; $script:Rules = @{}; $script:IpHelper = 'Running' }

    It 'passes with no rules' {
        (Test-PlPortProxy -Check $null -Inventory $null).Status | Should -Be 'Pass'
    }

    It 'warns for each rule and names the listen and forward addresses' {
        $script:Rules['HKLM\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp'] = @([pscustomobject]@{ Name = '127.0.0.1/50999'; Type = 'String'; Data = '127.0.0.1/80' })
        $script:Rules['HKLM\SYSTEM\CurrentControlSet\Services\PortProxy\v6tov4\tcp'] = @([pscustomobject]@{ Name = '::/3389'; Type = 'String'; Data = '10.0.0.5/3389' })
        $r = Test-PlPortProxy -Check $null -Inventory $null
        $r.Status | Should -Be 'Warn'
        $r.Current | Should -Be '2 port forwarding rule(s)'
        $r.Detail | Should -Match 'v4tov4: listens on 127\.0\.0\.1/50999, forwards to 127\.0\.0\.1/80'
        $r.Detail | Should -Match 'v6tov4: listens on ::/3389'
        $r.Detail | Should -Match 'Running, start type Automatic'
    }

    It 'says when IP Helper is stopped' {
        $script:Rules['HKLM\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp'] = @([pscustomobject]@{ Name = '0.0.0.0/8080'; Type = 'String'; Data = '10.0.0.5/80' })
        $script:IpHelper = 'Stopped'
        (Test-PlPortProxy -Check $null -Inventory $null).Detail | Should -Match 'not applied while it is stopped'
    }
}

Describe 'Remote Desktop shadowing' {
    BeforeAll {
        Mock Get-PlRegState { New-TestRegState $script:Reg[$Path + '|' + $Name] }
        $script:Pol = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|Shadow'
        $script:UserPol = 'HKCU\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|Shadow'
        $script:Tcp = 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp|Shadow'
    }
    BeforeEach { Set-TestOs; $script:Reg = @{} }

    It 'passes with the Windows default (full control with permission)' {
        $script:Reg[$script:Tcp] = 1
        $r = Test-PlRdpShadow -Check $null -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.Current | Should -Be "1 (full control with the user's permission, from the RDP-Tcp connection setting)"
        $r.DefaultState | Should -Be 'Default'
    }

    It 'fails for shadowing without permission set by policy' -ForEach @(@{ v = 2 }, @{ v = 4 }) {
        $script:Reg[$script:Tcp] = 1
        $script:Reg[$script:Pol] = $v
        $r = Test-PlRdpShadow -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -Match ('^{0} \(.*without the user''s permission, from the computer policy\)$' -f $v)
    }

    It 'fails for shadowing without permission in the user policy when no computer policy is set' {
        $script:Reg[$script:UserPol] = 4
        (Test-PlRdpShadow -Check $null -Inventory $null).Current | Should -Match 'from the user policy'
        (Test-PlRdpShadow -Check $null -Inventory $null).Status | Should -Be 'Fail'
    }

    It 'lets the computer policy win, and warns about the value under it' {
        $script:Reg[$script:Pol] = 0
        $script:Reg[$script:Tcp] = 2
        $r = Test-PlRdpShadow -Check $null -Inventory $null
        $r.Status | Should -Be 'Warn'
        $r.Current | Should -Match '^0 \(no remote control, from the computer policy\)$'
        $r.Detail | Should -Match 'the RDP-Tcp connection setting allows shadowing without permission'
    }

    It 'passes for view with permission' {
        $script:Reg[$script:Pol] = 3
        $r = Test-PlRdpShadow -Check $null -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.DefaultState | Should -Be 'Changed'
    }
}

Describe 'Drift of the settings Palisade applied' {
    BeforeAll {
        $script:SmbGuest = @((Get-PlCheckById 'NET-SMBGUEST').targets)[0]
        $script:SmbSpn = @((Get-PlCheckById 'NET-SMBSPN').targets)[0]

        function New-TestRecord {
            <# A journal record as Read-PlJournal returns it. #>
            param($Target, $Verified, [string]$Time, [int]$Line, [string]$Computer = 'TESTPC', [string]$Result = 'Applied', [bool]$Trusted = $true, [string]$Kind = 'Registry', [string]$CheckId = '')
            $e = [pscustomobject]@{
                id = ('{0:D8}-0000-0000-0000-000000000000' -f $Line); time = $Time; computer = $Computer; user = 'TESTPC\admin'; action = 'Harden'
                checkId = $CheckId; title = 'Test setting'; kind = $Kind; key = (Get-PlTargetKey $Target); location = ([string]$Target.path + '\' + [string]$Target.name)
                target = $Target; before = (New-TestRegState $null); after = $Verified; verified = $Verified; result = $Result; changed = $true
            }
            return [pscustomobject]@{ Entry = $e; Trusted = $Trusted; Line = $Line }
        }

        Mock Get-PlTargetState {
            $v = $script:Now[[string]$Target.name]
            if ($v -is [System.Management.Automation.PSCustomObject]) { return $v }
            New-TestRegState $v
        }
        $script:RunValue = [pscustomobject]@{ kind = 'Registry'; path = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; name = 'PalisadeTest'; type = 'String' }
        Mock Read-PlJournal { [pscustomobject]@{ Path = 'C:\ProgramData\Palisade\changes.jsonl'; Records = @($script:Records); ChainOk = $script:ChainOk; FirstBadLine = 0; Count = @($script:Records).Count; OwnerTrusted = $true; Exists = $script:JournalExists } }
    }
    BeforeEach { Set-TestOs; $script:Records = @(); $script:Now = @{}; $script:ChainOk = $true; $script:JournalExists = $true }

    It 'is not applicable when there is no journal' {
        $script:JournalExists = $false
        (Test-PlJournalDrift -Check $null -Inventory $null).Status | Should -Be 'N/A'
    }

    It 'passes when every setting still holds' {
        $script:Records = @(
            (New-TestRecord -Target $script:SmbGuest -Verified (New-TestRegState 0) -Time '2026-12-03T20:24:04Z' -Line 1 -CheckId 'NET-SMBGUEST'),
            (New-TestRecord -Target $script:SmbSpn -Verified (New-TestRegState 1) -Time '2026-12-03T20:24:05Z' -Line 2 -CheckId 'NET-SMBSPN'))
        $script:Now = @{ AllowInsecureGuestAuth = 0; SMBServerNameHardeningLevel = 1 }
        $r = Test-PlJournalDrift -Check $null -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.Current | Should -Be 'All 2 settings Palisade changed still hold'
    }

    It 'fails when a setting changed back to a weaker value, and names what Palisade left and when' {
        $script:Records = @((New-TestRecord -Target $script:SmbGuest -Verified (New-TestRegState 0) -Time '2026-12-03T20:24:04Z' -Line 1 -CheckId 'NET-SMBGUEST'))
        $script:Now = @{ AllowInsecureGuestAuth = 1 }
        $r = Test-PlJournalDrift -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -Be '1 of 1 settings changed since Palisade set them; 1 now protect less'
        $r.Detail | Should -Match 'NET-SMBGUEST Test setting \(.*AllowInsecureGuestAuth\): Palisade left .*0.* on 2026-12-03, now .*1.*\. Lowers protection\.'
    }

    It 'fails when a value Palisade wrote was deleted' {
        $script:Records = @((New-TestRecord -Target $script:SmbSpn -Verified (New-TestRegState 1) -Time '2026-12-03T20:24:05Z' -Line 1 -CheckId 'NET-SMBSPN'))
        (Test-PlJournalDrift -Check $null -Inventory $null).Status | Should -Be 'Fail'
    }

    It 'warns when a setting changed but still passes' {
        $script:Records = @((New-TestRecord -Target $script:SmbSpn -Verified (New-TestRegState 1) -Time '2026-12-03T20:24:05Z' -Line 1 -CheckId 'NET-SMBSPN'))
        $script:Now = @{ SMBServerNameHardeningLevel = 2 }
        $r = Test-PlJournalDrift -Check $null -Inventory $null
        $r.Status | Should -Be 'Warn'
        $r.Detail | Should -Not -Match 'Lowers protection'
    }

    It 'compares with the latest entry of a setting only' {
        $script:Records = @(
            (New-TestRecord -Target $script:SmbGuest -Verified (New-TestRegState 0) -Time '2026-12-03T20:24:04Z' -Line 1 -CheckId 'NET-SMBGUEST'),
            (New-TestRecord -Target $script:SmbGuest -Verified (New-TestRegState 1) -Time '2026-12-05T09:00:00Z' -Line 2 -CheckId 'NET-SMBGUEST'))
        $script:Now = @{ AllowInsecureGuestAuth = 1 }
        (Test-PlJournalDrift -Check $null -Inventory $null).Status | Should -Be 'Pass'
    }

    It 'does not compare a setting whose latest entry fails the integrity check, and warns about the journal' {
        $script:Records = @(
            (New-TestRecord -Target $script:SmbGuest -Verified (New-TestRegState 0) -Time '2026-12-03T20:24:04Z' -Line 1 -CheckId 'NET-SMBGUEST'),
            (New-TestRecord -Target $script:SmbGuest -Verified (New-TestRegState 1) -Time '2026-12-05T09:00:00Z' -Line 2 -Trusted $false -CheckId 'NET-SMBGUEST'))
        $script:ChainOk = $false
        $script:Now = @{ AllowInsecureGuestAuth = 1 }
        $r = Test-PlJournalDrift -Check $null -Inventory $null
        $r.Status | Should -Be 'Warn'
        $r.Detail | Should -Match '1 setting\(s\) not compared: their latest entry fails the integrity check'
    }

    It 'fails when an autostart entry Palisade removed is back' {
        $script:Records = @((New-TestRecord -Target $script:RunValue -Verified (New-TestRegState $null) -Time '2026-12-10T10:00:00Z' -Line 1 -CheckId 'PERS-RUNKEYS'))
        $script:Now = @{ PalisadeTest = (New-TestRegState 'C:\Users\Public\x.exe' 'String') }
        $r = Test-PlJournalDrift -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Detail | Should -Match 'PERS-RUNKEYS .*Lowers protection\.'
    }

    It 'does not list an autostart entry Palisade put back that is gone again' {
        $script:Records = @(
            (New-TestRecord -Target $script:RunValue -Verified (New-TestRegState 'C:\Users\Public\x.exe' 'String') -Time '2026-12-10T10:00:00Z' -Line 1 -CheckId 'PERS-RUNKEYS'),
            (New-TestRecord -Target $script:SmbGuest -Verified (New-TestRegState 0) -Time '2026-12-03T20:24:04Z' -Line 2 -CheckId 'NET-SMBGUEST'))
        $script:Now = @{ AllowInsecureGuestAuth = 0 }
        $r = Test-PlJournalDrift -Check $null -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.Detail | Should -Match '1 Running & persistence item\(s\) changed since Palisade acted on them without lowering protection'
    }

    It 'leaves out failed changes, other computers and process entries' {
        $script:Records = @(
            (New-TestRecord -Target $script:SmbGuest -Verified (New-TestRegState 0) -Time '2026-12-03T20:24:04Z' -Line 1 -Result 'Failed' -CheckId 'NET-SMBGUEST'),
            (New-TestRecord -Target $script:SmbSpn -Verified (New-TestRegState 1) -Time '2026-12-03T20:24:05Z' -Line 2 -Computer 'OTHERPC' -CheckId 'NET-SMBSPN'),
            (New-TestRecord -Target $script:SmbSpn -Verified (New-TestRegState 1) -Time '2026-12-03T20:24:06Z' -Line 3 -Kind 'Process'))
        $script:Now = @{ AllowInsecureGuestAuth = 1 }
        $r = Test-PlJournalDrift -Check $null -Inventory $null
        $r.Status | Should -Be 'N/A'
        $r.Detail | Should -Match 'not compared: their latest change failed'
        $r.Detail | Should -Match '1 journal entries of other computers'
    }
}

Describe 'Programs that start in Safe Mode' {
    BeforeAll {
        Mock Invoke-PlSignaturePrefetch { $null }
        Mock Get-PlSignatureInfo { $script:Sig[[string]$Path] }
    }
    BeforeEach {
        Set-TestOs
        $script:Sig = @{
            'C:\Windows\system32\svchost.exe' = [pscustomobject]@{ Origin = 'Windows'; Signer = 'Microsoft Windows'; Status = 'Valid' }
            'C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe' = [pscustomobject]@{ Origin = 'Microsoft'; Signer = 'Microsoft Corporation'; Status = 'Valid' }
            'C:\Users\Public\locker.exe' = [pscustomobject]@{ Origin = 'Unsigned'; Signer = ''; Status = 'NotSigned' }
            'C:\Program Files\Vendor\av.exe' = [pscustomobject]@{ Origin = 'ThirdParty'; Signer = 'Vendor Ltd'; Status = 'Valid' }
            'C:\Windows\Temp\gone.exe' = [pscustomobject]@{ Origin = 'Missing'; Signer = ''; Status = 'Missing' }
        }
    }

    It 'passes when every program is part of Windows or signed by Microsoft' {
        Mock Get-PlSafeBootEntries { @(
            [pscustomobject]@{ Name = 'EventLog'; Lists = 'Minimal, Network'; Key = 'k'; File = 'C:\Windows\system32\svchost.exe' },
            [pscustomobject]@{ Name = 'WinDefend'; Lists = 'Minimal'; Key = 'k'; File = 'C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe' }) }
        $r = Test-PlSafeBootServices -Check $null -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.Current | Should -Be 'All 2 programs in the Safe Mode lists are part of Windows'
    }

    It 'fails for an unsigned program and lists the other ones to review' {
        Mock Get-PlSafeBootEntries { @(
            [pscustomobject]@{ Name = 'Locker'; Lists = 'Network'; Key = 'k'; File = 'C:\Users\Public\locker.exe' },
            [pscustomobject]@{ Name = 'VendorAV'; Lists = 'Minimal, Network'; Key = 'k'; File = 'C:\Program Files\Vendor\av.exe' },
            [pscustomobject]@{ Name = 'EventLog'; Lists = 'Minimal'; Key = 'k'; File = 'C:\Windows\system32\svchost.exe' }) }
        $r = Test-PlSafeBootServices -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -Be '2 program(s) that are not part of Windows start in Safe Mode, 1 of them unsigned or badly signed'
        $r.Detail | Should -Match 'Locker \(Safe Mode list Network\): C:\\Users\\Public\\locker\.exe - not signed'
        $r.Detail | Should -Match 'VendorAV \(Safe Mode list Minimal, Network\).* - signed by Vendor Ltd'
        $r.Detail | Should -Not -Match 'EventLog'
    }

    It 'warns for security software and for a program that is gone' {
        Mock Get-PlSafeBootEntries { @(
            [pscustomobject]@{ Name = 'VendorAV'; Lists = 'Minimal'; Key = 'k'; File = 'C:\Program Files\Vendor\av.exe' },
            [pscustomobject]@{ Name = 'Gone'; Lists = 'Minimal'; Key = 'k'; File = 'C:\Windows\Temp\gone.exe' }) }
        $r = Test-PlSafeBootServices -Check $null -Inventory $null
        $r.Status | Should -Be 'Warn'
        $r.Detail | Should -Match 'Gone .* - the program is not on disk'
    }

    It 'reads services and drivers with a program, merges the two lists and skips the rest' {
        $root = 'HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot'
        $svc = 'HKLM\SYSTEM\CurrentControlSet\Services'
        Mock Get-PlRegSubKeyNames { @{ ($root + '\Minimal') = @('EventLog', '{4D36E967-E325-11CE-BFC1-08002BE10318}', 'Base', 'NTDS'); ($root + '\Network') = @('eventlog', 'Locker') }[$Path] }
        Mock Test-PlRegKey { $Path -in @(($svc + '\EventLog'), ($svc + '\eventlog'), ($svc + '\NTDS'), ($svc + '\Locker')) }
        Mock Get-PlRegValue {
            @{ ($svc + '\EventLog|ImagePath') = '%SystemRoot%\System32\svchost.exe -k LocalServiceNetworkRestricted -p'
                ($svc + '\EventLog\Parameters|ServiceDll') = '%SystemRoot%\System32\wevtsvc.dll'
                ($svc + '\Locker|ImagePath') = '"C:\Users\Public\locker.exe" -svc' }[($Path + '|' + $Name)]
        }
        $e = @(Get-PlSafeBootEntries)
        $e.Count | Should -Be 2
        $e[0].Name | Should -Be 'EventLog'
        $e[0].Lists | Should -Be 'Minimal, Network'
        $e[0].File | Should -Match '(?i)\\System32\\wevtsvc\.dll$'
        $e[1].Name | Should -Be 'Locker'
        $e[1].File | Should -Be 'C:\Users\Public\locker.exe'
    }
}

Describe 'BITS jobs that start a program' {
    BeforeEach { Set-TestOs }

    It 'passes when no job has a command' {
        Mock Get-PlBitsJobList { @([pscustomobject]@{ Name = 'Push Notification Platform Job: 1'; Id = 'a'; Owner = 'NT AUTHORITY\SYSTEM'; State = 'Suspended'; Command = ''; FileCount = 1; FirstFile = 'x -> y' }) }
        $r = Test-PlBitsJobs -Check $null -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.Current | Should -Be 'No BITS job starts a program (1 job(s))'
    }

    It 'fails for a job with a command and names its owner, command and files' {
        Mock Get-PlBitsJobList { @(
            [pscustomobject]@{ Name = 'updater'; Id = '{11111111-2222-3333-4444-555555555555}'; Owner = 'TESTPC\admin'; State = 'Suspended'; Command = 'C:\Windows\System32\cmd.exe /c start C:\Users\Public\x.exe'; FileCount = 1; FirstFile = 'http://198.51.100.7/x.exe -> C:\Users\Public\x.exe' },
            [pscustomobject]@{ Name = 'other'; Id = 'b'; Owner = 'NT AUTHORITY\SYSTEM'; State = 'Transferred'; Command = ''; FileCount = 0; FirstFile = '' }) }
        $r = Test-PlBitsJobs -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -Be '1 BITS job(s) start a program, of 2 job(s)'
        $r.Detail | Should -Match 'updater \(\{11111111-2222-3333-4444-555555555555\}\), owner TESTPC\\admin, Suspended: runs C:\\Windows\\System32\\cmd\.exe /c start'
        $r.Detail | Should -Match '1 file\(s\), first http://198\.51\.100\.7/x\.exe'
        $r.Detail | Should -Match 'Remove-BitsTransfer'
    }

    It 'says so when the jobs cannot be read' {
        Mock Get-PlBitsJobList { throw 'The service cannot be started' }
        $r = Test-PlBitsJobs -Check $null -Inventory $null
        $r.Status | Should -Be 'Error'
        $r.Detail | Should -Match 'cannot be started'
    }
}

Describe 'The 1.14.0 checks in the catalog' {
    It '<id> has an evaluator, a side-effect note and a way to change it' -ForEach @(
        @{ id = 'CRED-RESTRICTEDADMIN' }, @{ id = 'CRED-LSADUMP' }, @{ id = 'ACCT-HIDDEN' }, @{ id = 'NET-PORTPROXY' }, @{ id = 'RA-SHADOW' }, @{ id = 'PERS-DRIFT' },
        @{ id = 'PERS-SAFEBOOT' }, @{ id = 'PERS-BITS' }) {
        $c = Get-PlCheckById $id
        $c | Should -Not -BeNullOrEmpty
        Get-Command -Name ([string]$c.eval) -CommandType Function | Should -Not -BeNullOrEmpty
        [string]$c.effects | Should -Not -BeNullOrEmpty
        @($c.routes).Count | Should -BeGreaterThan 0
    }

    It '<id> writes a value' -ForEach @(
        @{ id = 'NET-SMBSPN' }, @{ id = 'NET-NULLPIPES' }, @{ id = 'NET-FORCEGUEST' }, @{ id = 'CRED-PKU2U' }, @{ id = 'ACCT-CAD' }, @{ id = 'LOG-PSTRANSCRIPT' },
        @{ id = 'AV-EMAILSCAN' }, @{ id = 'NET-RRAS' }, @{ id = 'EXEC-IE11' }, @{ id = 'EXEC-EXPLORERPROT' }, @{ id = 'PRIV-SECLOGON' }) {
        $c = Get-PlCheckById $id
        $c | Should -Not -BeNullOrEmpty
        Test-PlCheckChangeable -Check $c | Should -BeTrue
    }

    It 'keeps PowerShell transcription out of the profiles, which turn on controlled folder access' {
        # Found on the test PC: with AV-CFA on, transcripts to Documents are blocked (event 1123) and none is kept.
        $c = Get-PlCheckById 'LOG-PSTRANSCRIPT'
        @($c.profiles).Count | Should -Be 0
        [string]$c.impactNote | Should -Match 'Controlled folder access'
        @((Get-PlCheckById 'AV-CFA').profiles) | Should -Contain 'Strict'
    }

    It 'offers Secondary Logon only one check at a time: it breaks Run as different user' {
        $c = Get-PlCheckById 'PRIV-SECLOGON'
        @($c.profiles).Count | Should -Be 0
        $t = @($c.targets)[0]
        Test-PlTargetPass -Target $t -State ([pscustomobject]@{ Exists = $true; Start = 'Manual'; Status = 'Stopped' }) | Should -Be 'Fail'
        Test-PlTargetPass -Target $t -State ([pscustomobject]@{ Exists = $true; Start = 'Disabled'; Status = 'Stopped' }) | Should -Be 'Pass'
    }

    It 'accepts safe samples (1) on Windows 10 for the baseline setting that asks for all samples (3)' {
        $t = @((Get-PlCheckById 'MSB-10974').targets)[0]
        Set-TestOs
        Test-PlTargetPass -Target $t -State (New-TestRegState 1) | Should -Be 'Pass'
        Test-PlTargetPass -Target $t -State (New-TestRegState 3) | Should -Be 'Pass'
        Test-PlTargetPass -Target $t -State (New-TestRegState 2) | Should -Be 'Fail'
        $script:Pl.Os.Build = 26100
        $script:Pl.Os.Release = (Get-PlReleaseInfo -Build 26100)
        Test-PlTargetPass -Target $t -State (New-TestRegState 1) | Should -Be 'Fail'
    }
}
