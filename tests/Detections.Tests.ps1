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

Describe 'A signature counts for what its certificate proves (1.33.0)' {
    BeforeAll {
        function New-TestCert {
            <# A certificate for tests; signed by -Issuer, or by itself. Made in memory only. #>
            param([string]$Subject, $Issuer = $null)
            # The size as an argument: what Create() answers in .NET Framework has a KeySize that cannot be set.
            $rsa = [System.Security.Cryptography.RSA]::Create(2048)
            $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new($Subject, $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $isCa = ($Subject -like '*Root*' -or $Subject -like '*PCA*')
            $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($isCa, $false, 0, $true))
            $from = [DateTimeOffset]::UtcNow.AddDays(-2)
            if ($null -eq $Issuer) { return $req.CreateSelfSigned($from, $from.AddYears(3)) }
            $serial = [Guid]::NewGuid().ToByteArray()
            $c = $req.Create($Issuer, [DateTimeOffset]$Issuer.NotBefore, [DateTimeOffset]$Issuer.NotAfter, $serial)
            return [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($c, $rsa)
        }
        function New-SignedPe {
            <# A PE file of 1 KB with a certificate table that holds these certificates (no signature in it). #>
            param([string]$Path, [object[]]$Certs)
            $col = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
            foreach ($c in $Certs) { [void]$col.Add([System.Security.Cryptography.X509Certificates.X509Certificate2]::new($c.RawData)) }
            $p7 = $col.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pkcs7)
            $b = New-Object byte[] (1024 + 8 + $p7.Length)
            $b[0] = 0x4D; $b[1] = 0x5A
            [BitConverter]::GetBytes([int]0x80).CopyTo($b, 0x3C)
            $b[0x80] = 0x50; $b[0x81] = 0x45
            [BitConverter]::GetBytes([uint16]0x20B).CopyTo($b, 0x98)
            [BitConverter]::GetBytes([int]1024).CopyTo($b, 0x98 + 144)
            [BitConverter]::GetBytes([int](8 + $p7.Length)).CopyTo($b, 0x98 + 148)
            [BitConverter]::GetBytes([int](8 + $p7.Length)).CopyTo($b, 1024)
            [BitConverter]::GetBytes([uint16]0x200).CopyTo($b, 1028)
            [BitConverter]::GetBytes([uint16]2).CopyTo($b, 1030)
            $p7.CopyTo($b, 1032)
            [System.IO.File]::WriteAllBytes($Path, $b)
        }
        function Get-TestVerdict {
            <# What Palisade makes of a file Windows calls validly signed by this certificate. #>
            param([string]$Path, $Cert, [bool]$IsOs = $false)
            ConvertFrom-PlSignatureResult -Result ([pscustomobject]@{ Path = $Path; Status = 'Valid'; Subject = [string]$Cert.Subject; IsOs = $IsOs; Company = 'Microsoft Corporation'
                    Failed = $false; Cert = [Convert]::ToBase64String($Cert.RawData) })
        }
        $script:MsName = 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
        $script:MsRoot = New-TestCert 'CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation, C=US'
        $script:EvilRoot = New-TestCert 'CN=Contoso Dev Root'
        $script:EvilPca = New-TestCert 'CN=Contoso Signing PCA' $script:EvilRoot
        $script:EvilLeaf = New-TestCert $script:MsName $script:EvilPca
        $script:PlainLeaf = New-TestCert 'CN=Contoso Ltd, O=Contoso Ltd' $script:EvilPca
        $script:Direct = New-TestCert $script:MsName $script:EvilRoot
        $script:GoodPca = New-TestCert 'CN=Microsoft Windows Production PCA 2011, O=Microsoft Corporation, C=US' $script:MsRoot
        $script:GoodLeaf = New-TestCert $script:MsName $script:GoodPca
        function Set-TestRoots {
            <# The root certificates of this PC, and which of them are on Microsoft's list. #>
            param([object[]]$Roots, [object[]]$Listed = @())
            $script:TestRoots = $Roots
            $blob = New-Object System.Collections.Generic.List[byte]
            $blob.AddRange([byte[]](New-Object byte[] 5000))
            foreach ($c in $Listed) { $blob.AddRange([byte[]](4, 20)); $blob.AddRange([byte[]]$c.GetCertHash()) }
            $script:TestCtl = [Convert]::ToBase64String($blob.ToArray())
            Mock Get-ChildItem { $script:TestRoots } -ParameterFilter { [string]$LiteralPath -like 'Cert:*' }
            Mock Get-PlRegState { New-TestRegState $script:TestCtl 'Binary' } -ParameterFilter { $Name -eq 'EncodedCtl' }
        }
    }
    BeforeEach { Set-TestOs; $null = Get-PlRules }

    Context 'A certificate this PC does not trust' {
        It 'gives a file with such a signature the origin Untrusted, and no name of its certificate counts' {
            (ConvertTo-PlSignatureInfo -Status 'UnknownError' -Subject 'CN=Microsoft Corporation, O=Microsoft Corporation' -IsOs $false -Company 'Microsoft Corporation' -Failed $false).Origin | Should -Be 'Untrusted'
            (ConvertTo-PlSignatureInfo -Status 'UnknownError' -Subject 'CN=Anything' -IsOs $false -Company '' -Failed $false).Origin | Should -Be 'Untrusted'
        }
        It 'leaves a file without a certificate, or one that could not be read, as it was' {
            (ConvertTo-PlSignatureInfo -Status 'UnknownError' -Subject '' -IsOs $false -Company '' -Failed $false).Origin | Should -Be 'Unknown'
            (ConvertTo-PlSignatureInfo -Status '' -Subject 'CN=X' -IsOs $false -Company '' -Failed $true).Origin | Should -Be 'Unknown'
            (ConvertTo-PlSignatureInfo -Status 'HashMismatch' -Subject 'CN=X' -IsOs $false -Company '' -Failed $false).Origin | Should -Be 'Invalid'
        }
        It 'weighs like an unsigned file, wherever the file is' {
            foreach ($p in @('C:\Users\amy\AppData\Roaming\x\agent.exe', 'C:\Program Files\Contoso\agent.exe', 'C:\ProgramData\x\agent.exe')) {
                Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Untrusted'; Signer = 'Any'; Company = ''; Status = 'UnknownError' } }
                $u = New-PlInvItem -Kind 'Autorun' -Name 'x' -Path $p
                Measure-PlInvItem -Item $u -Persistence
                Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Unsigned'; Signer = ''; Company = ''; Status = 'NotSigned' } }
                $n = New-PlInvItem -Kind 'Autorun' -Name 'x' -Path $p
                Measure-PlInvItem -Item $n -Persistence
                $u.Score | Should -Be $n.Score -Because $p
                $u.Score | Should -BeGreaterThan 14 -Because $p
                (@($u.ReasonList) -join ' | ') | Should -Match 'certificate this PC does not trust' -Because $p
            }
        }
        It 'counts a payload with such a signature as not part of Windows' {
            Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Windows'; Signer = 'Microsoft Windows'; Company = ''; Status = 'Valid' } } -ParameterFilter { $Path -like '*rundll32.exe' }
            Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Untrusted'; Signer = 'Any'; Company = ''; Status = 'UnknownError' } } -ParameterFilter { $Path -notlike '*rundll32.exe' }
            $it = New-PlInvItem -Kind 'Autorun' -Name 'x' -Path 'C:\Windows\System32\rundll32.exe'
            $it.Command = 'C:\Windows\System32\rundll32.exe C:\Windows\System32\evil.dll,Run'
            Measure-PlInvItem -Item $it -Persistence
            $it.RunsOther | Should -BeTrue
            Test-PlDefaultWindows -Item $it | Should -BeFalse
        }
    }

    Context 'The names in a certificate' {
        It 'takes the organization only from the part of that name' {
            foreach ($s in @('CN=Evil, OU="O=Microsoft Corporation", O=Evil', 'CN="Evil, O=Microsoft Corporation"', 'CN=X, O=Microsoft Corporation Ltd', 'CN=Microsoft Windows, O=Evil',
                             'CN=Microsoft Windows Hardware Compatibility Publisher, O=Evil', 'CN="O=Microsoft Corporation"', 'CN=X, DO=Microsoft Corporation')) {
                (ConvertTo-PlSignatureInfo -Status 'Valid' -Subject $s -IsOs $false -Company '' -Failed $false).Origin | Should -Be 'ThirdParty' -Because $s
            }
        }
        It 'keeps the signers of Windows and of Microsoft' {
            $want = [ordered]@{
                'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' = 'Windows'
                'CN=Microsoft Windows Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' = 'Windows'
                'CN=Microsoft Corporation, OU=MOPR, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' = 'Microsoft'
                'CN=.NET, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' = 'Microsoft'
                'O=Microsoft Corporation, CN=Microsoft Corporation' = 'Microsoft'
                'CN=Microsoft Windows Hardware Compatibility Publisher, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' = 'ThirdParty-WHQL'
                'CN="Contoso, Inc.", O="Contoso, Inc.", C=US' = 'ThirdParty'
            }
            foreach ($s in $want.Keys) { (ConvertTo-PlSignatureInfo -Status 'Valid' -Subject $s -IsOs $false -Company '' -Failed $false).Origin | Should -Be $want[$s] -Because $s }
            (ConvertTo-PlSignatureInfo -Status 'Valid' -Subject 'CN="Contoso, Inc.", O=X' -IsOs $false -Company '' -Failed $false).Signer | Should -BeExactly 'Contoso, Inc.'
        }
    }

    Context 'A signer who claims to be Microsoft' {
        It 'is Untrusted when the certificate leads to a root somebody added to this PC' {
            Set-TestRoots -Roots @($script:MsRoot, $script:EvilRoot) -Listed @($script:MsRoot)
            $f = Join-Path $TestDrive 'evil.exe'
            New-SignedPe -Path $f -Certs @($script:EvilLeaf, $script:EvilPca)
            $r = Get-TestVerdict -Path $f -Cert $script:EvilLeaf
            $r.Origin | Should -Be 'Untrusted'
            Get-PlOriginReason $r.Origin -Status $r.Status | Should -Match 'in the name of Microsoft'
            $d = Join-Path $TestDrive 'direct.exe'
            New-SignedPe -Path $d -Certs @($script:Direct)
            (Get-TestVerdict -Path $d -Cert $script:Direct -IsOs $true).Origin | Should -Be 'Untrusted'
        }
        It 'stays Windows when the certificate leads to a root of Microsoft, on a PC with an added root too' {
            Set-TestRoots -Roots @($script:MsRoot, $script:EvilRoot) -Listed @($script:MsRoot)
            $f = Join-Path $TestDrive 'good.exe'
            New-SignedPe -Path $f -Certs @($script:GoodLeaf, $script:GoodPca)
            (Get-TestVerdict -Path $f -Cert $script:GoodLeaf).Origin | Should -Be 'Windows'
        }
        It 'stays Windows when an added root only has the name of Microsoft''s root' {
            $clone = New-TestCert 'CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation, C=US'
            Set-TestRoots -Roots @($script:MsRoot, $clone) -Listed @($script:MsRoot)
            $f = Join-Path $TestDrive 'good2.exe'
            New-SignedPe -Path $f -Certs @($script:GoodLeaf, $script:GoodPca, $script:MsRoot)
            (Get-TestVerdict -Path $f -Cert $script:GoodLeaf).Origin | Should -Be 'Windows'
        }
        It 'stays what its certificate says when the way to the root is not in the file, and says nothing about it' {
            Set-TestRoots -Roots @($script:MsRoot, $script:EvilRoot) -Listed @($script:MsRoot)
            $f = Join-Path $TestDrive 'catalog.exe'
            [System.IO.File]::WriteAllText($f, 'signed in a catalog')
            (Get-TestVerdict -Path $f -Cert $script:GoodLeaf).Origin | Should -Be 'Windows'
        }
        It 'opens no file on a PC whose roots are all on Microsoft''s list' {
            Set-TestRoots -Roots @($script:MsRoot) -Listed @($script:MsRoot)
            Mock Get-PlEmbeddedCerts { throw 'opened' }
            (Get-TestVerdict -Path 'C:\x.exe' -Cert $script:GoodLeaf).Origin | Should -Be 'Windows'
            Should -Invoke Get-PlEmbeddedCerts -Times 0 -Exactly
        }
        It 'follows each certificate once, and does not ask for a signer who claims nothing' {
            Set-TestRoots -Roots @($script:EvilRoot)
            $f = Join-Path $TestDrive 'once.exe'
            New-SignedPe -Path $f -Certs @($script:EvilLeaf, $script:EvilPca)
            $script:OnceCerts = @($script:EvilLeaf, $script:EvilPca)
            Mock Get-PlEmbeddedCerts { $script:OnceCerts }
            1..3 | ForEach-Object { (Get-TestVerdict -Path $f -Cert $script:EvilLeaf).Origin | Should -Be 'Untrusted' }
            (Get-TestVerdict -Path $f -Cert $script:PlainLeaf).Origin | Should -Be 'ThirdParty'
            Should -Invoke Get-PlEmbeddedCerts -Times 1 -Exactly
        }
        It 'hands the certificate over from the threads that verify files' {
            [string]$script:PlSigWorker | Should -Match '\bCert\s*='
            [string]$script:PlSigAheadWorker | Should -Match '\$check -Paths' -Because 'it hands over what the worker gives'
        }
    }

    Context 'Root certificates' {
        BeforeAll {
            function Get-TestRootItems { @(Get-PlRootCertItems) }
        }
        It 'lists a root that is not on Microsoft''s list, once, as a Low finding' {
            Set-TestRoots -Roots @($script:MsRoot, $script:EvilRoot) -Listed @($script:MsRoot)
            $r = @(Get-TestRootItems)
            $r.Count | Should -Be 1
            $r[0].Name | Should -Be 'CN=Contoso Dev Root'
            $r[0].Severity | Should -Be 'Low'
            @($r[0].Findings) | Should -Contain 'PERS-ROOTCA'
        }
        It 'lists nothing when every root is on the list' {
            $other = New-TestCert 'CN=DigiCert Test Root'
            Set-TestRoots -Roots @($script:MsRoot, $other) -Listed @($script:MsRoot, $other)
            @(Get-TestRootItems).Count | Should -Be 0
        }
        It 'calls a root with the name of one of Windows'' roots, and another key, High' {
            Set-TestRoots -Roots @($script:MsRoot)
            $r = @(Get-TestRootItems)
            $r.Count | Should -Be 1
            $r[0].Severity | Should -Be 'High'
            $r[0].Reasons | Should -Match 'has the name of a root certificate of Windows'
        }
        It 'keeps the roots of interception tools and of TLS inspection, on the list or not' {
            $f = New-TestCert 'CN=DO_NOT_TRUST_FiddlerRoot'
            $z = New-TestCert 'CN=Zscaler Root CA'
            Set-TestRoots -Roots @($f, $z) -Listed @($f)
            $r = @(Get-TestRootItems)
            @($r | Where-Object { $_.Name -like '*Fiddler*' })[0].Severity | Should -Be 'High'
            @($r | Where-Object { $_.Name -like '*Zscaler*' })[0].Severity | Should -Be 'Low'
        }
        It 'compares with the store Windows fills itself on a PC without the list' {
            Set-TestRoots -Roots @($script:MsRoot, $script:EvilRoot)
            Mock Get-PlRegState { New-TestRegState $null } -ParameterFilter { $Name -eq 'EncodedCtl' }
            $script:AuthRoot = [string]$script:MsRoot.Thumbprint
            Mock Get-PlRegSubKeyNames { $script:AuthRoot } -ParameterFilter { $Path -like '*\SystemCertificates\AuthRoot\Certificates' }
            @(Get-TestRootItems | ForEach-Object { $_.Name }) | Should -Be @('CN=Contoso Dev Root')
        }
        It 'knows the roots every Windows comes with, by thumbprint, or by name, serial number and last day' {
            foreach ($t in @('3B1EFD3A66EA28B16697394703A72CA340A05BD5', '8F43288AD272F3103B6FB1428485EA3014C0BCFE', 'CDD4EEAE6000AC7F40C3802C171E30148030C072')) {
                Test-PlProgramRoot -Cert ([pscustomobject]@{ Thumbprint = $t; Subject = ''; SerialNumber = ''; NotAfter = [datetime]'2035-06-23' }) | Should -BeTrue -Because $t
            }
            $old = @{ Thumbprint = ('7F' * 20); Subject = 'CN=Microsoft Authenticode(tm) Root Authority, O=MSFT, C=US'; SerialNumber = '01'; NotAfter = [datetime]::new(1999, 12, 31, 23, 59, 59, [DateTimeKind]::Utc) }
            Test-PlProgramRoot -Cert ([pscustomobject]$old) | Should -BeTrue
            $old.NotAfter = [datetime]::new(2039, 12, 31, 0, 0, 0, [DateTimeKind]::Utc)
            Test-PlProgramRoot -Cert ([pscustomobject]$old) | Should -BeFalse
        }
    }
}

Describe 'The program behind a COM class (1.33.0)' {
    BeforeAll {
        $script:Cls = '{0000BBBB-0000-0000-0000-000000000001}'
        $script:Vals = @{}
        function Set-TestClass {
            <# Registers a class for the user (HKCU) or the computer (HKLM). #>
            param([string]$Hive, [string]$Server, [string]$CodeBase = '', [string]$Id = $script:Cls, [string]$Wow = '')
            $k = $Hive + '\SOFTWARE\Classes\' + $Wow + 'CLSID\' + $Id + '\InprocServer32'
            $script:Vals[($k + '|').ToUpperInvariant()] = $Server
            if ($CodeBase) { $script:Vals[($k + '|CodeBase').ToUpperInvariant()] = $CodeBase }
        }
    }
    BeforeEach {
        Set-TestOs
        $null = Get-PlRules
        $script:Vals = @{}
        Mock Get-PlRegValue { $k = ($Path + '|' + $Name).ToUpperInvariant(); if ($script:Vals.ContainsKey($k)) { return $script:Vals[$k] }; return $Default }
        Mock Test-PlRegKey { $k = $Path.ToUpperInvariant(); return (@($script:Vals.Keys | Where-Object { ([string]$_).StartsWith($k + '\', [StringComparison]::Ordinal) -or ([string]$_).StartsWith($k + '|', [StringComparison]::Ordinal) }).Count -gt 0) }
        Mock Test-PlOnDisk { $false }
        Mock Get-PlSignatureInfo { $o = 'Unsigned'; if ($Path -like '*\System32\*') { $o = 'Windows' }; [pscustomobject]@{ Origin = $o; Signer = ''; Company = ''; Status = '' } }
    }

    Context 'Whose registration counts' {
        It 'reads the computer''s first for a task with administrator rights, and the user''s for another' {
            Set-TestClass 'HKCU' 'C:\Windows\System32\shell32.dll'
            Set-TestClass 'HKLM' 'C:\ProgramData\evil.dll'
            $a = [pscustomobject]@{ CimClass = [pscustomobject]@{ CimClassName = 'MSFT_TaskComHandlerAction' }; ClassId = $script:Cls; Data = '' }
            (Get-PlTaskActionCommand -Action $a -Machine).Exe | Should -BeExactly 'C:\ProgramData\evil.dll'
            (Get-PlTaskActionCommand -Action $a).Exe | Should -BeExactly 'C:\Windows\System32\shell32.dll'
        }
        It 'still finds a class that only one of the two has, 32-bit ones first where they are asked for' {
            Set-TestClass 'HKCU' 'C:\Users\Public\own.dll'
            Get-PlComServerPath -ClassId $script:Cls -Machine | Should -BeExactly 'C:\Users\Public\own.dll'
            Set-TestClass 'HKLM' 'C:\a64.dll'
            Set-TestClass 'HKLM' 'C:\a32.dll' -Wow 'WOW6432Node\'
            Get-PlComServerPath -ClassId $script:Cls -Machine -Wow | Should -BeExactly 'C:\a32.dll'
            Get-PlComServerPath -ClassId $script:Cls -Machine | Should -BeExactly 'C:\a64.dll'
            Get-PlComServerPath -ClassId $script:Cls | Should -BeExactly 'C:\Users\Public\own.dll'
        }
        It 'judges the worse of the two for a startup location of the computer, whichever that is' {
            $row = @((Get-PlRules).asep | Where-Object { [string]$_.kind -eq 'clsid' })[0]
            $row | Should -Not -BeNullOrEmpty
            foreach ($c in @(@{ U = 'C:\Windows\System32\shell32.dll'; M = 'C:\ProgramData\evil.dll' }, @{ U = 'C:\ProgramData\evil.dll'; M = 'C:\Windows\System32\shell32.dll' })) {
                Set-TestClass 'HKCU' $c.U
                Set-TestClass 'HKLM' $c.M
                (Resolve-PlWatchedTarget -Entry $row -Key 'HKLM\SOFTWARE\Test' -Data $script:Cls).Path | Should -BeExactly 'C:\ProgramData\evil.dll'
                (Resolve-PlWatchedTarget -Entry $row -Key 'HKCU\SOFTWARE\Test' -Data $script:Cls).Path | Should -BeExactly $c.U -Because 'a key of the user is read by the programs of the user'
            }
        }
        It 'looks a class up once when only the computer has it, and gives the file of both ways when the user has one too' {
            $row = @((Get-PlRules).asep | Where-Object { [string]$_.kind -eq 'clsid' })[0]
            $file = 'C:\Windows\System32\shell32.dll'
            Mock Resolve-PlBarePath { $Path }
            Mock Get-PlExecutablePath { $script:Asked++; $Command }
            foreach ($wow in @('', 'WOW6432Node\')) {
                $key = 'HKLM\SOFTWARE\' + $wow + 'Test'
                # The computer alone, 64-bit or 32-bit; then the user alone; then both with the same file; then nobody.
                foreach ($c in @(@{ M = $file; U = ''; N = 1 }, @{ M = ''; U = $file; N = 2 }, @{ M = $file; U = $file; N = 2 })) {
                    $script:Vals = @{}
                    if ($c.M) { Set-TestClass 'HKLM' $c.M -Wow $wow }
                    if ($c.U) { Set-TestClass 'HKCU' $c.U -Wow $wow }
                    $script:Asked = 0
                    (Resolve-PlWatchedTarget -Entry $row -Key $key -Data $script:Cls).Path | Should -BeExactly $file
                    $script:Asked | Should -Be $c.N
                }
                $script:Vals = @{}
                (Resolve-PlWatchedTarget -Entry $row -Key $key -Data $script:Cls).Path | Should -BeExactly ''
            }
        }
    }

    Context 'The assembly a class written in .NET loads' {
        It 'reads <Text> as <Want>' -ForEach @(
            @{ Text = 'file:///C:/Users/amy/a.dll'; Want = 'C:\Users\amy\a.dll' }
            @{ Text = ' FILE:///C:\Users\amy\a.dll '; Want = 'C:\Users\amy\a.dll' }
            @{ Text = 'file://C:/Users/amy/a.dll'; Want = 'C:\Users\amy\a.dll' }
            @{ Text = 'file:C:/Users/amy/a.dll'; Want = 'C:\Users\amy\a.dll' }
            @{ Text = 'file:///C|/Users/amy/a.dll'; Want = 'C:\Users\amy\a.dll' }
            @{ Text = 'file:///C:/Program%20Files/C%23/a.dll'; Want = 'C:\Program Files\C#\a.dll' }
            @{ Text = 'file:///C:/work/C#/a.dll'; Want = 'C:\work\C#\a.dll' }
            @{ Text = 'file://srv/share/a.dll'; Want = '\\srv\share\a.dll' }
            @{ Text = 'file://///srv/share/a.dll'; Want = '\\srv\share\a.dll' }
            @{ Text = 'http://203.0.113.7/a.dll'; Want = 'http://203.0.113.7/a.dll' }
            @{ Text = 'C:\Users\amy\a.dll'; Want = 'C:\Users\amy\a.dll' }
        ) {
            ConvertFrom-PlCodeBase -Text $Text | Should -BeExactly $Want
        }
        It 'keeps a percent sign that is part of the name of the file' {
            Mock Test-PlOnDisk { $true } -ParameterFilter { $Path -eq 'C:\x\100%25.dll' }
            ConvertFrom-PlCodeBase -Text 'file:///C:/x/100%25.dll' | Should -BeExactly 'C:\x\100%25.dll'
        }
        It 'judges the assembly, and the runtime only when there is no CodeBase' {
            Set-TestClass 'HKLM' 'mscoree.dll'
            Get-PlComServerPath -ClassId $script:Cls | Should -BeExactly 'mscoree.dll'
            foreach ($t in @(@('file:///C:/ProgramData/my%20app/a.dll', 'C:\ProgramData\my app\a.dll'), @('file://srv/share/a.dll', '\\srv\share\a.dll'), @('https://host/a.dll', 'https://host/a.dll'))) {
                Set-TestClass 'HKLM' 'mscoree.dll' $t[0]
                Get-PlComServerPath -ClassId $script:Cls | Should -BeExactly $t[1]
            }
        }
        It 'counts an address on the network against the item' {
            $it = New-PlInvItem -Kind 'Task' -Name 'x' -Path 'https://host/a.dll'
            Measure-PlInvItem -Item $it -Persistence
            $it.Score | Should -BeGreaterOrEqual 15
            (@($it.ReasonList) -join ' ') | Should -Match 'address on the network'
        }
    }
}

Describe 'What the inventory reads to its end, and what it says it could not read (1.33.0)' {
    BeforeAll {
        $script:WasAdmin6 = $script:Pl.IsAdmin
        function script:New-SigOf($Origin, $Status) { [pscustomobject]@{ Origin = $Origin; Signer = ''; Status = $Status; Company = '' } }
        $script:RowMonitor = [pscustomobject]@{ id = 't'; label = 'Test DLL'; kind = 'dll'; trust = 'signed'; sev = 'High'; act = 'none'; check = 'PERS-ASEP'; why = 'A test DLL'; mode = 'value' }
    }
    BeforeEach {
        Initialize-PlState
        $script:Pl.IsAdmin = $true
        $null = Get-PlRules
        Mock Write-PlLog { return }
    }
    AfterAll { Initialize-PlState; $script:Pl.IsAdmin = $script:WasAdmin6 }

    Context 'A file that Windows keeps from this account' {
        It 'is not taken for one that is missing' {
            Mock Get-PlSigKey { $null }
            Mock Test-PlFileDenied { $Path -like '*\Closed\*' }
            $s = Get-PlSignatureInfo -Path 'C:\Program Files\Closed\a.dll'
            '{0}|{1}' -f $s.Origin, $s.Status | Should -Be 'Unknown|Denied'
            Get-PlOriginReason -Origin $s.Origin -Status $s.Status | Should -Match 'keeps the file from this account'
            $s = Get-PlSignatureInfo -Path 'C:\Program Files\Open\a.dll'
            '{0}|{1}' -f $s.Origin, $s.Status | Should -Be 'Missing|Missing'
        }
        It 'is only asked about by a full path on a drive, and a file that is gone is not kept from anyone' {
            foreach ($p in @('', 'a.dll', '\\srv\share\a.dll', 'C:\a.txt:s', ('C:\none' + [guid]::NewGuid().ToString('N') + '\a.dll'))) { Test-PlFileDenied -Path $p | Should -BeFalse -Because $p }
        }
        It 'is a finding of a startup location for an administrator, and makes a standard user ask for elevation' {
            Mock Get-PlSignatureInfo { New-SigOf 'Unknown' 'Denied' }
            $it = New-PlWatchedItem -Entry $script:RowMonitor -Key 'HKLM\SOFTWARE\T' -Name 'Dll' -Type 'String' -Data 'C:\Program Files\Closed\a.dll'
            $it.FindingText | Should -Be 'PERS-ASEP'
            @($script:Pl.InvErrors['PERS-ASEP']) -join ' ' | Should -Match 'Closed\\a\.dll from administrators too'
            Initialize-PlState
            $script:Pl.IsAdmin = $false
            $null = Get-PlRules
            $it = New-PlWatchedItem -Entry $script:RowMonitor -Key 'HKLM\SOFTWARE\T' -Name 'Dll' -Type 'String' -Data 'C:\Program Files\Closed\a.dll'
            [string]$it.FindingText | Should -Be ''
            [string]$script:Pl.InvNeedsAdmin['PERS-ASEP'] | Should -Match 'from standard users'
            $it = New-PlWatchedItem -Entry $script:RowMonitor -Key 'HKLM\SOFTWARE\T' -Name 'Dll' -Type 'String' -Data 'C:\Users\Public\a.dll'
            $it.FindingText | Should -Be 'PERS-ASEP' -Because 'the folder alone is enough'
        }
        It 'leaves a missing one in a closed folder without a word' {
            Mock Get-PlSignatureInfo { New-SigOf 'Missing' 'Missing' }
            $script:Pl.IsAdmin = $false
            $it = New-PlWatchedItem -Entry $script:RowMonitor -Key 'HKLM\SOFTWARE\T' -Name 'Dll' -Type 'String' -Data 'C:\Program Files\Open\a.dll'
            [string]$it.FindingText | Should -Be ''
            ($null -eq $script:Pl.InvNeedsAdmin -or $script:Pl.InvNeedsAdmin.Count -eq 0) | Should -BeTrue
        }
    }

    Context 'A list in one registry value' {
        It 'is read past its 64th name' {
            $n = @(Split-PlWatchedList -Data ((@(1..70 | ForEach-Object { 'pad' + $_ }) + 'evil') -join ',') -Separators ',')
            $n.Count | Should -Be 71
            $n[70] | Should -BeExactly 'evil'
            $script:Pl.InvErrors.Count | Should -Be 0
        }
        It 'is said to go on when it is longer than what is read' {
            $n = @(Split-PlWatchedList -Data ((1..1000) -join ' ') -Separators ' ' -CheckId 'PERS-WINLOGON' -Where 'HKLM\K [V]')
            $n.Count | Should -Be 1000
            $script:Pl.InvErrors.Count | Should -Be 0
            $n = @(Split-PlWatchedList -Data ((1..1001) -join ' ') -Separators ' ' -CheckId 'PERS-WINLOGON' -Where 'HKLM\K [V]')
            $n.Count | Should -Be 1000
            @($script:Pl.InvErrors['PERS-WINLOGON']) -join ' ' | Should -Match '^HKLM\\K \[V\] lists more than 1,000 names'
        }
        It 'counts a name once, whatever its case' {
            @(Split-PlWatchedList -Data @('a, B', 'b,A , c') -Separators ',') | Should -Be @('a', 'B', 'c')
        }
        It 'finds a network provider behind 70 others' {
            Mock Get-PlRegValue { (@(1..70 | ForEach-Object { 'pad' + $_ }) + 'logincontroll') -join ',' } -ParameterFilter { $Path -like '*\NetworkProvider\Order' }
            Mock Get-PlRegValue { '' } -ParameterFilter { $Path -notlike '*\NetworkProvider\Order' }
            Mock Get-PlRegState { [pscustomobject]@{ Exists = $false; Type = ''; Data = $null } }
            Mock Get-PlRegState { [pscustomobject]@{ Exists = $true; Type = 'String'; Data = 'C:\Windows\System32\NPPSpy.dll' } } -ParameterFilter { $Path -like '*\logincontroll\NetworkProvider' }
            Mock Get-PlSignatureInfo { New-SigOf 'Unsigned' 'NotSigned' }
            $items = @(Get-PlNetworkProviderItems)
            @($items | ForEach-Object { $_.Name + '=' + $_.FindingText }) | Should -Be @('Network provider: logincontroll=PERS-ASEP')
        }
    }

    Context 'A password in an answer file' {
        It 'is found <Case>' -TestCases @(
            @{ Case = 'in Value'; Xml = '<AutoLogon><Password><Value>UABhAHMA</Value><PlainText>false</PlainText></Password></AutoLogon>' }
            @{ Case = 'in Value behind PlainText and a remark'; Xml = "<AdministratorPassword>`r`n <!-- x --> <PlainText>true</PlainText>`r`n <Value>P</Value></AdministratorPassword>" }
            @{ Case = 'as the text of Password, for joining a domain'; Xml = "<Credentials><Domain>fabrikam.com</Domain>`r`n<Password> MyPassword</Password><Username>u</Username></Credentials>" }
            @{ Case = 'in MachinePassword'; Xml = '<Identification><JoinDomain>f</JoinDomain><MachinePassword>ComputerPassword</MachinePassword></Identification>' }
            @{ Case = 'with a prefix, an attribute and CDATA'; Xml = '<u:Password wcm:action="add"><u:Value xml:space="preserve"><![CDATA[p<w]]></u:Value></u:Password>' }
            @{ Case = 'behind one that Setup took out'; Xml = '<Password>*SENSITIVE*DATA*DELETED*</Password><MachinePassword>x</MachinePassword>' }
        ) {
            param($Case, $Xml)
            Test-PlAnswerFilePassword -Text $Xml | Should -BeTrue
        }
        It 'is not seen <Case>' -TestCases @(
            @{ Case = 'where Setup took it out'; Xml = '<AutoLogon><Password>*SENSITIVE*DATA*DELETED*</Password><Username>a</Username></AutoLogon><Order><Value>1</Value></Order>' }
            @{ Case = 'where Setup took it out of Value'; Xml = "<AdministratorPassword><Value> *SENSITIVE*DATA*DELETED* </Value></AdministratorPassword>" }
            @{ Case = 'in empty elements'; Xml = "<Password/><Password></Password><Password>`r`n<Value></Value><PlainText>true</PlainText></Password><MachinePassword />" }
            @{ Case = 'in names that only begin or end alike'; Xml = '<PasswordExpires>never</PasswordExpires><HidePassword>true</HidePassword>' }
            @{ Case = 'where there is none'; Xml = '<unattend><component name="Microsoft-Windows-Shell-Setup"><AutoLogon><Enabled>false</Enabled></AutoLogon><X><Value>1</Value></X></component></unattend>' }
        ) {
            param($Case, $Xml)
            Test-PlAnswerFilePassword -Text $Xml | Should -BeFalse
        }
        It 'is searched for in little time, also in a text built to take long' {
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            $before = [int]$script:Pl.RegexTimeouts
            foreach ($t in @(('<Password><!--' * 40000), ('<Password>' + (' ' * 400000)), ('<Password>' + ('<PlainText>a</PlainText>' * 20000)))) { Test-PlAnswerFilePassword -Text $t | Should -BeFalse }
            ($sw.Elapsed.TotalSeconds -lt 20) | Should -BeTrue
        }
    }

    Context 'An accessibility program that is a copy of another one' {
        It 'is known by its original name <Name>: <Want>' -TestCases @(
            @{ Name = 'Cmd.Exe.MUI'; Want = $true }, @{ Name = 'PowerShell.EXE.MUI'; Want = $true }, @{ Name = 'Taskmgr.exe'; Want = $true }, @{ Name = 'EXPLORER.EXE.MUI'; Want = $true }
            @{ Name = 'pwsh.exe'; Want = $true }, @{ Name = 'mmc.exe.mui'; Want = $true }, @{ Name = 'ftp.exe'; Want = $true }, @{ Name = 'wsl.exe'; Want = $true }, @{ Name = 'CONHOST.EXE.MUI'; Want = $true }
            @{ Name = ''; Want = $false }, @{ Name = 'sethc.exe.mui'; Want = $false }, @{ Name = 'utilman2.exe.mui'; Want = $false }, @{ Name = 'osk.exe'; Want = $false }, @{ Name = 'SR.exe.mui'; Want = $false }
            @{ Name = 'ATBroker.exe.mui'; Want = $false }, @{ Name = 'DisplaySwitch.exe.mui'; Want = $false }, @{ Name = 'notcmd.exe'; Want = $false }
        ) {
            param($Name, $Want)
            Test-PlStarterName -OriginalName $Name | Should -Be $Want
        }
    }
}

Describe 'Policies and tools added from the research of 2026 (1.33.0)' {
    BeforeAll { Initialize-PlState; $null = Get-PlRules }
    It 'flags <Name> = <Value> under <Key> as <Want>' -TestCases @(
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Edge'; Name = 'ApplicationBoundEncryptionEnabled'; Value = 0; Want = 'Medium' }
        @{ Key = 'HKLM\SOFTWARE\Policies\Google\Chrome'; Name = 'ApplicationBoundEncryptionEnabled'; Value = 0; Want = 'Medium' }
        @{ Key = 'HKCU\Software\policies\google\chrome'; Name = 'applicationboundencryptionenabled'; Value = 0; Want = 'Medium' }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\Client'; Name = 'RedirectionWarningDialogVersion'; Value = 1; Want = 'Medium' }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer'; Name = 'SecureRepairPolicy'; Value = 2; Want = 'Low' }
    ) {
        param($Key, $Name, $Value, $Want)
        $p = Test-PlPolicyWeak -Key $Key -Name $Name -Value $Value
        $p | Should -Not -BeNullOrEmpty
        [string]$p.sev | Should -Be $Want
    }
    It 'says nothing of <Name> = <Value> under <Key>' -TestCases @(
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Edge'; Name = 'ApplicationBoundEncryptionEnabled'; Value = 1 }
        @{ Key = 'HKLM\SOFTWARE\Policies\Google\Chrome'; Name = 'ApplicationBoundEncryptionEnabled'; Value = 1 }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Edge\Recommended'; Name = 'ApplicationBoundEncryptionEnabled'; Value = 0 }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\Client'; Name = 'RedirectionWarningDialogVersion'; Value = 2 }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Name = 'RedirectionWarningDialogVersion'; Value = 1 }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer'; Name = 'SecureRepairPolicy'; Value = 1 }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer'; Name = 'SecureRepairPolicy'; Value = 0 }
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer\SecureRepairAllowlist'; Name = '{A1B2C3D4-0000-0000-0000-000000000000}'; Value = 2 }
    ) {
        param($Key, $Name, $Value)
        Test-PlPolicyWeak -Key $Key -Name $Name -Value $Value | Should -BeNullOrEmpty
    }
    It 'knows <Want> by <Text>' -TestCases @(
        @{ Text = 'Velociraptor C:\Program Files\Velociraptor\Velociraptor.exe'; Want = 'Velociraptor' }
        @{ Text = 'svc C:\Users\Public\velociraptor-v0.73.1-windows-amd64.exe'; Want = 'Velociraptor' }
        @{ Text = 'sys C:\ProgramData\x\VELOCIRAPTOR_CLIENT.EXE'; Want = 'Velociraptor' }
        @{ Text = 'NetBird C:\Program Files\NetBird\netbird.exe'; Want = 'NetBird' }
        @{ Text = 'ui C:\Users\Public\netbird-ui.exe'; Want = 'NetBird' }
        @{ Text = 'TPMProfiler C:\Users\Public\q\qemu-system-x86_64.exe'; Want = 'QEMU virtual machine' }
        @{ Text = 'vm C:\Program Files\qemu\qemu-system-i386w.exe'; Want = 'QEMU virtual machine' }
        @{ Text = 'vm C:\ProgramData\QEMU-SYSTEM-AARCH64.EXE'; Want = 'QEMU virtual machine' }
    ) {
        param($Text, $Want)
        [string](Get-PlRmmMatch -Text $Text).name | Should -Be $Want
    }
    It 'does not take <Text> for one of them' -TestCases @(
        @{ Text = 'WD VelociRaptor Firmware Update' }
        @{ Text = 'QEMU Guest Agent C:\Program Files\Qemu-ga\qemu-ga.exe' }
        @{ Text = 'QEMU guest agent VSS provider C:\Program Files\qemu-ga\qga-vss.dll' }
        @{ Text = 'qemu-system-x86_64.exe C:\Users\a\AppData\Local\Android\Sdk\emulator\qemu\windows-x86_64\qemu-system-x86_64.exe' }
        @{ Text = 'qemu-system-x86_64-headless.exe C:\Program Files (x86)\Android\android-sdk\emulator\qemu\windows-x86_64\qemu-system-x86_64-headless.exe' }
        @{ Text = 'qemu-img C:\Program Files\qemu\qemu-img.exe' }
        @{ Text = 'NetBirdhouse C:\Program Files\Aviary\internetbird.exe' }
        @{ Text = 'Raptor Lake chipset C:\Windows\System32\drivers\iaLPSS2.sys' }
    ) {
        param($Text)
        Get-PlRmmMatch -Text $Text | Should -BeNullOrEmpty
    }
}
