#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0'; MaximumVersion = '5.999.999' }
<#
    The detections added in 1.20.0 (docs/RESEARCH-1.20.md, section 11): Restricted Admin logons, dumps of LSASS
    through crash reporting and drift of the settings Palisade applied. Hidden accounts, port forwarding, Remote
    Desktop shadowing, Safe Mode services and BITS jobs are the hiding places of 1.15.0 (tests/Hiding.Tests.ps1).

    The registry, the services and the change journal are mocked: everything here runs on Windows PowerShell 5.1
    and PowerShell 7 and changes nothing on the PC. The same conditions were also made for real on the test PC
    and scanned (docs/REVIEW.md, 1.20.0).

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
        $r.Status | Should -Be 'Info'
        $r.Current | Should -Match 'AllowProtectedCreds = 1'
        $r.Current | Should -Match 'MSB-10671'
    }

    It 'does not fail on a PC set to the Microsoft Security Baseline (1.24.0)' {
        # MSB-10671 recommends AllowProtectedCreds = 1: the Baseline profile writes it, so the check must not judge it.
        $rec = @((Get-PlCheckById 'MSB-10671').targets)[0]
        $rec.name | Should -Be 'AllowProtectedCreds'
        $script:Reg = @{ 'HKLM\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation|AllowProtectedCreds' = [int]$rec.rec; 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server|fDenyTSConnections' = 0 }
        (Test-PlRestrictedAdmin -Check $null -Inventory $null).Status | Should -Not -BeIn @('Fail', 'Warn')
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

Describe 'The 1.20.0 checks in the catalog' {
    It '<id> has an evaluator, a side-effect note and a way to change it' -ForEach @(
        @{ id = 'CRED-RESTRICTEDADMIN' }, @{ id = 'CRED-LSADUMP' }, @{ id = 'PERS-DRIFT' }) {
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

Describe 'A program signed as part of Windows is part of Windows only where Windows installs it (1.26.4)' {
    BeforeAll {
        $script:CopyWhy = 'Windows program outside the folders Windows installs it to (a moved or renamed copy) [+15]'
        function New-MeasuredItem {
            <# An item of a Windows-signed program at a path, scored as the inventory scores it. #>
            param([string]$Path, [string]$Origin = 'Windows')
            # The body is built as text: a mock does not see the variables of the function that makes it.
            Mock Get-PlSignatureInfo ([scriptblock]::Create("[pscustomobject]@{ Origin = '$Origin'; Signer = 'Microsoft Windows'; Company = 'Microsoft Corporation' }"))
            $it = New-PlInvItem -Kind 'Process' -Name (Split-Path -Leaf $Path) -Path $Path
            Measure-PlInvItem -Item $it
            return $it
        }
    }
    BeforeEach { Set-TestOs }

    It 'counts a Windows program in the Windows folder, Program Files or the Defender platform as default Windows' {
        foreach ($p in @('C:\Windows\System32\svchost.exe', 'C:\Windows\explorer.exe', 'C:\Program Files\Windows Media Player\wmpnetwk.exe',
                         'C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0\MsMpEng.exe')) {
            $it = New-MeasuredItem -Path $p
            Test-PlDefaultWindows -Item $it | Should -BeTrue -Because $p
            @($it.ReasonList) | Should -Not -Contain $script:CopyWhy -Because $p
        }
    }

    It 'counts a copy anywhere else as not default, with the weight of a moved or renamed copy' {
        $it = New-MeasuredItem -Path 'C:\ProgramData\SysCache\svchost.exe'
        Test-PlDefaultWindows -Item $it | Should -BeFalse
        @($it.ReasonList) | Should -Contain $script:CopyWhy
        $it.Score | Should -Be 25 -Because 'ProgramData weighs 10 and the copy 15'
        foreach ($p in @('C:\Windows\Temp\rundll32.exe', 'C:\Users\Public\certutil.exe', 'C:\Users\amy\AppData\Local\Temp\cmd.exe', 'D:\tools\ping.exe')) {
            $c = New-MeasuredItem -Path $p
            Test-PlDefaultWindows -Item $c | Should -BeFalse -Because $p
            @($c.ReasonList) | Should -Contain $script:CopyWhy -Because $p
        }
    }

    It 'leaves programs of other signers and items without a path as they were' {
        $od = New-MeasuredItem -Path 'C:\Users\amy\AppData\Local\Microsoft\OneDrive\OneDrive.exe' -Origin 'Microsoft'
        Test-PlDefaultWindows -Item $od | Should -BeFalse
        @($od.ReasonList) | Should -Not -Contain $script:CopyWhy
        $tp = New-MeasuredItem -Path 'C:\ProgramData\Contoso\agent.exe' -Origin 'ThirdParty'
        @($tp.ReasonList) | Should -Not -Contain $script:CopyWhy
        $bare = New-PlInvItem -Kind 'Persistence' -Name 'x'
        $bare.Origin = 'Windows'
        Test-PlDefaultWindows -Item $bare | Should -BeTrue
    }

    It 'lists a Run value that starts a renamed copy as not default Windows, and as a finding of PERS-RUNKEYS' {
        $run = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
        $cmd = '"C:\ProgramData\SysCache\svchost.exe" -k netsvcs'
        Mock Get-PlRegValues { @([pscustomobject]@{ Name = 'SysCache'; Type = 'String'; Data = $cmd; Expanded = $cmd }) } -ParameterFilter { $Path -eq $run }
        Mock Get-PlRegValues { @() } -ParameterFilter { $Path -ne $run }
        Mock Get-PlStartupApproved { New-PlMap }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Windows'; Signer = 'Microsoft Windows'; Company = 'Microsoft Corporation' } }
        $it = @(Get-PlInvAutoruns | Where-Object { $_.Name -eq 'SysCache' })
        $it.Count | Should -Be 1
        $it[0].NonDefault | Should -BeTrue
        @($it[0].Findings) | Should -Contain 'PERS-RUNKEYS'
        $it[0].Reasons | Should -Match 'moved or renamed copy'
    }

    It 'keeps a Run value that starts the program of Windows itself default and no finding' {
        $run = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
        $cmd = 'C:\Windows\System32\SecurityHealthSystray.exe'
        Mock Get-PlRegValues { @([pscustomobject]@{ Name = 'SecurityHealth'; Type = 'ExpandString'; Data = $cmd; Expanded = $cmd }) } -ParameterFilter { $Path -eq $run }
        Mock Get-PlRegValues { @() } -ParameterFilter { $Path -ne $run }
        Mock Get-PlStartupApproved { New-PlMap }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Windows'; Signer = 'Microsoft Windows'; Company = 'Microsoft Corporation' } }
        $it = @(Get-PlInvAutoruns | Where-Object { $_.Name -eq 'SecurityHealth' })
        $it.Count | Should -Be 1
        $it[0].NonDefault | Should -BeFalse
        @($it[0].Findings).Count | Should -Be 0
    }
}
