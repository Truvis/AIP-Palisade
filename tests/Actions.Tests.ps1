#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0'; MaximumVersion = '5.999.999' }
<#
    The four things Palisade ends, removes or moves: a running process, a WMI event subscription, a file share
    and a file in a Startup folder. And two comparisons that decide what counts as part of Windows.

    tests/action_harness.py is the Python port of the rules. Every case of its corpus carries an answer that
    was labelled by hand; this suite replays the corpus (tests/action_corpus.json) against the real functions.
    The cmdlets that change the system sit behind one-line functions, which are replaced here: nothing on the
    PC that runs the tests is ended, unshared or unregistered. Two groups do touch real things, and only things
    the tests create themselves:

      - files in a temporary folder that stands in for a Startup folder (moved, hashed, moved back)
      - tag Live: one ping.exe that the test starts and then ends through Stop-PlProcessExact, which is the
        only way to see the handle, the start time and the end of a process work together

    Paths in the corpus are written for C:\Windows, so the groups that judge paths set SystemRoot to that for
    their duration and run on Windows only. Everything else runs on Windows PowerShell 5.1 and PowerShell 7.

        python3 tools/build.py
        Invoke-Pester -Path ./tests/Actions.Tests.ps1 -Output Detailed
        Invoke-Pester -Path ./tests/Actions.Tests.ps1 -ExcludeTag Live     # without starting a process
#>

BeforeDiscovery {
    $c = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'action_corpus.json') | ConvertFrom-Json
    $n = 0
    $script:ProcCases = @($c.processes | ForEach-Object { @{ i = $n; cls = [string]$_.cls; label = [string]$_.label }; $n++ })
    $n = 0
    $script:IdentityCases = @($c.identities | ForEach-Object { @{ i = $n; cls = [string]$_.cls; label = [string]$_.label }; $n++ })
    $n = 0
    $script:ChainCases = @($c.chains | ForEach-Object { @{ i = $n; label = [string]$_.label }; $n++ })
    $n = 0
    $script:HostCases = @($c.hosts | ForEach-Object { @{ i = $n; cls = [string]$_.cls; label = [string]$_.label }; $n++ })
    $n = 0
    $script:ShareCases = @($c.shares | ForEach-Object { @{ i = $n; cls = [string]$_.cls; label = [string]$_.label }; $n++ })
    $n = 0
    $script:FindCases = @($c.finds | ForEach-Object { @{ i = $n; label = [string]$_.label }; $n++ })
    $n = 0
    $script:StartupCases = @($c.startup | ForEach-Object { @{ i = $n; cls = [string]$_.cls; label = [string]$_.label }; $n++ })
    $n = 0
    $script:WmiCases = @($c.subscriptions | ForEach-Object { @{ i = $n; cls = [string]$_.cls; label = [string]$_.label }; $n++ })
    $n = 0
    $script:ExactCases = @($c.exact | ForEach-Object { @{ i = $n; cls = [string]$_.cls; label = [string]$_.label }; $n++ })
    $n = 0
    $script:EqualCases = @($c.equal | ForEach-Object { @{ i = $n; kind = [string]$_.kind }; $n++ })
}

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:RepoRoot 'dist/Palisade.ps1') -EngineOnly
    Initialize-PlState
    $script:Corpus = ConvertFrom-PlJson -Json (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'action_corpus.json'))
    $script:SelfIds = @($script:Corpus.self | ForEach-Object { [int]$_ })
    $script:RealRoot = $env:SystemRoot
    $script:T0 = [long]639000000000000000

    function Reset-TestEnv {
        <# A fixed, elevated computer with its journal in the test folder. #>
        param([string]$Name = 'run')
        Initialize-PlState
        $script:Pl.IsAdmin = $true
        $script:Pl.ReportDir = $null
        $script:Pl.JournalPath = Join-Path $TestDrive ($Name + '-' + [guid]::NewGuid().ToString('N') + '.jsonl')
        $script:Pl.Os = [pscustomobject]@{
            ComputerName = 'TESTPC'; Build = 26100; Ubr = 1000; DisplayVersion = '24H2'; EditionId = 'Enterprise'; Family = 'Enterprise'
            Caption = 'Test'; ProductType = 1; Arch = 'AMD64'; DomainJoined = $false; Domain = ''; EntraJoined = $false
            MdmEnrolled = $false; ConsoleUser = ''; CurrentUser = 'TESTPC\admin'; CurrentUserSid = 'S-1-5-21-11-22-33-1001'
            RemoteDesktop = $false; RemotePS = $false; IsAdmin = $true; PSVersion = '5.1'; PSEdition = 'Desktop'; LastBoot = $null; Release = $null
        }
        $script:Rows = @{}
        $script:Stopped = New-Object System.Collections.Generic.List[string]
        $script:Shares = New-Object System.Collections.Generic.List[object]
        $script:Removed = New-Object System.Collections.Generic.List[string]
    }

    function New-FakeProc {
        <# A process as Win32_Process reports it; a start of -1 stands for "not reported". #>
        param([int]$Id, [string]$Name = 'x.exe', [string]$Path = '', [long]$Ticks = 0, [int]$Parent = 0, [string]$Command = '')
        $when = $null
        if ($Ticks -ge 0) { $when = New-Object System.DateTime -ArgumentList @($Ticks, [System.DateTimeKind]::Utc) }
        return [pscustomobject]@{ ProcessId = $Id; Name = $Name; ExecutablePath = $Path; CommandLine = $Command; CreationDate = $when; ParentProcessId = $Parent }
    }

    function Set-FakeTable {
        <# Fills the process table from the rows of a corpus case. #>
        param($Table)
        $script:Rows = @{}
        foreach ($r in @($Table)) {
            $script:Rows[[int]$r.pid] = New-FakeProc -Id ([int]$r.pid) -Ticks ([long]::Parse([string]$r.start)) -Parent ([int](Get-PlField $r 'parent' 0))
        }
    }

    function New-FakeRef {
        <# What a binding points to: an object with the key and the class, an object without a class, or an object path. #>
        param($Ref)
        if ($Ref -is [string]) { return $Ref }
        $o = [ordered]@{ Name = [string](Get-PlField $Ref 'name' '') }
        $cls = [string](Get-PlField $Ref 'class' '')
        if ($cls) { $o['CimSystemProperties'] = [pscustomobject]@{ ClassName = $cls } }
        return [pscustomobject]$o
    }

    function Set-FakeWmi {
        <# Builds the consumers, bindings and filters of a corpus world. #>
        param($World)
        $script:Removed = New-Object System.Collections.Generic.List[string]
        $cons = New-Object System.Collections.Generic.List[object]
        foreach ($c in @($World.consumers)) {
            $o = [ordered]@{ CimSystemProperties = [pscustomobject]@{ ClassName = [string]$c.class }; Name = [string]$c.name; Part = 'consumer' }
            foreach ($p in $c.PSObject.Properties) { if ($p.Name -ne 'class' -and $p.Name -ne 'name') { $o[$p.Name] = $p.Value } }
            $cons.Add([pscustomobject]$o)
        }
        $binds = New-Object System.Collections.Generic.List[object]
        $i = 0
        foreach ($b in @($World.bindings)) {
            $binds.Add([pscustomobject]@{ Part = 'binding'; Index = $i; Consumer = (New-FakeRef -Ref $b.consumer); Filter = (New-FakeRef -Ref $b.filter) })
            $i++
        }
        $filters = New-Object System.Collections.Generic.List[object]
        foreach ($f in @($World.filters)) {
            $filters.Add([pscustomobject]@{ CimSystemProperties = [pscustomobject]@{ ClassName = '__EventFilter' }; Name = [string]$f.name; Part = 'filter'; Query = 'SELECT * FROM __InstanceModificationEvent WITHIN 60' })
        }
        $script:Parts = [pscustomobject]@{ Consumers = $cons.ToArray(); Bindings = $binds.ToArray(); Filters = $filters.ToArray() }
    }

    function ConvertTo-RemovedText {
        <# The removed parts of a corpus case in the form the Remove-PlCimObject mock records them. #>
        param($Expect)
        return @(@($Expect) | ForEach-Object { (@($_) | ForEach-Object { [string]$_ }) -join '|' })
    }
}

AfterAll {
    if ($script:RealRoot) { $env:SystemRoot = $script:RealRoot }
}

Describe 'Which processes Palisade ends agrees with the model' {
    BeforeAll { $env:SystemRoot = [string]$script:Corpus.systemRoot }
    AfterAll { $env:SystemRoot = $script:RealRoot }

    It '<cls>: <label>' -ForEach $script:ProcCases {
        $c = $script:Corpus.processes[$i]
        $why = Get-PlProcessRefusal -ProcessId ([int]$c.pid) -Name ([string]$c.name) -Path ([string]$c.path) -ParentId ([int]$c.parent) -SelfIds $script:SelfIds
        [string]$why | Should -BeExactly ([string]$c.why)
        if ([string]$c.expect) { [string]$why | Should -Not -BeNullOrEmpty }
    }

    It 'gives every row of the table of protected processes a case' {
        $ids = @($script:Corpus.processes | ForEach-Object { [string]$_.expect } | Where-Object { $_ } | Sort-Object -Unique)
        foreach ($r in @((Get-PlRules).procProtected)) { $ids | Should -Contain ([string]$r.id) }
    }

    It 'offers no action, and says why, for a process it does not end' {
        $row = New-FakeProc -Id 700 -Name 'lsass.exe' -Path 'C:\Windows\System32\lsass.exe' -Ticks $script:T0 -Parent 500
        $r = New-PlEndProcessAction -Row $row -SelfIds $script:SelfIds
        $r.Action | Should -BeNullOrEmpty
        $r.Why | Should -Match 'blue screen'
    }

    It 'offers no action for a process whose start time Windows does not report' {
        $row = New-FakeProc -Id 700 -Name 'updater.exe' -Path 'C:\Users\u\updater.exe' -Ticks -1
        $r = New-PlEndProcessAction -Row $row -SelfIds $script:SelfIds
        $r.Action | Should -BeNullOrEmpty
        $r.Why | Should -Match 'when it started'
    }

    It 'names the process in the action by its id and its start time' {
        $row = New-FakeProc -Id 5000 -Name 'updater.exe' -Path 'C:\Users\u\updater.exe' -Ticks $script:T0 -Parent 600
        $a = (New-PlEndProcessAction -Row $row -SelfIds $script:SelfIds -CheckId 'PERS-LISTENERS').Action
        $a.Label | Should -BeExactly 'End process'
        $a.Target.kind | Should -BeExactly 'Process'
        [int]$a.Target.pid | Should -Be 5000
        [string]$a.Target.started | Should -BeExactly ([string]$script:T0)
        $a.Desired.State | Should -BeExactly 'Ended'
        Get-PlTargetKey $a.Target | Should -BeExactly ('Process|5000|' + [string]$script:T0)
        Get-PlTargetLabel $a.Target | Should -BeExactly 'Process updater.exe (PID 5000)'
    }
}

Describe 'A process is the listed one only by its id and its start time' {
    BeforeAll {
        Mock Get-PlProcessRow { $script:Rows[[int]$ProcessId] }
        Mock Stop-PlProcessExact { $script:Stopped.Add(([string]$ProcessId + '|' + [string]$StartTicks)); $script:Rows.Remove([int]$ProcessId) }
    }

    It '<cls>: <label>' -ForEach $script:IdentityCases {
        Reset-TestEnv
        $c = $script:Corpus.identities[$i]
        Set-FakeTable -Table $c.table
        if ([string]$c.expect -eq 'error') { { Get-PlProcessState -ProcessId ([int]$c.pid) -Started ([string]$c.started) } | Should -Throw; return }
        (Get-PlProcessState -ProcessId ([int]$c.pid) -Started ([string]$c.started)).State | Should -BeExactly ([string]$c.expect)
    }

    It 'chain: <label>' -ForEach $script:ChainCases {
        Reset-TestEnv
        $c = $script:Corpus.chains[$i]
        Set-FakeTable -Table $c.table
        $got = @(Get-PlSelfProcessIds -StartId ([int]$c.pid))
        ($got -join ',') | Should -BeExactly ((@($c.expect) | ForEach-Object { [string]$_ }) -join ',')
    }

    It 'begins its own chain with its own process id and keeps the answer for the scan' {
        Reset-TestEnv
        $script:Rows[[int]$PID] = New-FakeProc -Id $PID -Ticks 300 -Parent 8000
        $script:Rows[8000] = New-FakeProc -Id 8000 -Ticks 200 -Parent 0
        $first = @(Get-PlSelfProcessIds)
        $first[0] | Should -Be $PID
        $first | Should -Contain 8000
        $script:Rows = @{}
        (@(Get-PlSelfProcessIds) -join ',') | Should -BeExactly ($first -join ',')
    }

    It 'reads a process id and a start time from a journal as text, and refuses what is neither' {
        ConvertTo-PlProcessId 5000 | Should -Be 5000
        ConvertTo-PlProcessId '5000' | Should -Be 5000
        ConvertTo-PlProcessId '5000; x' | Should -Be 0
        ConvertTo-PlProcessId $null | Should -Be 0
        ConvertTo-PlTicks -Text ([string]$script:T0) | Should -Be $script:T0
        ConvertTo-PlTicks -Text '6.39E+17' | Should -Be -1
        ConvertTo-PlTicks -Text '' | Should -Be -1
    }

    It 'ends the process through the review, reads back that it is gone and journals what it was' {
        Reset-TestEnv -Name 'endproc'
        $script:Rows[5000] = New-FakeProc -Id 5000 -Name 'updater.exe' -Path 'C:\Users\u\AppData\Local\Temp\updater.exe' -Ticks $script:T0 -Parent 600 -Command 'updater.exe --silent'
        $a = (New-PlEndProcessAction -Row $script:Rows[5000] -SelfIds @(1)).Action
        $plan = @(New-PlActionPlan -Actions @($a))
        $plan.Count | Should -Be 1
        $plan[0].Include | Should -BeTrue
        $plan[0].Reversible | Should -BeFalse
        $plan[0].BeforeText | Should -BeExactly 'Running (updater.exe)'
        $plan[0].AfterText | Should -BeExactly 'Ended'
        $plan[0].SideEffects | Should -Match 'memory is discarded'
        $s = Invoke-PlPlan -Items $plan -Label 'end'
        $s.Applied | Should -Be 1
        $script:Stopped.Count | Should -Be 1
        $script:Stopped[0] | Should -BeExactly ('5000|' + [string]$script:T0)
        $e = (Read-PlJournal -Path $script:Pl.JournalPath).Records[0].Entry
        $e.kind | Should -BeExactly 'Process'
        [bool]$e.reversible | Should -BeFalse
        $e.before.Command | Should -BeExactly 'updater.exe --silent'
        $e.verifiedText | Should -BeExactly 'Ended'
    }

    It 'does not end a process that got the listed id after the review was opened' {
        Reset-TestEnv -Name 'reuse'
        $script:Rows[5000] = New-FakeProc -Id 5000 -Name 'updater.exe' -Path 'C:\Users\u\updater.exe' -Ticks $script:T0
        $plan = @(New-PlActionPlan -Actions @((New-PlEndProcessAction -Row $script:Rows[5000] -SelfIds @(1)).Action))
        $script:Rows[5000] = New-FakeProc -Id 5000 -Name 'winword.exe' -Path 'C:\Program Files\Office\winword.exe' -Ticks ($script:T0 + 50000000)
        $s = Invoke-PlPlan -Items $plan -Label 'end'
        $s.Applied | Should -Be 0
        $s.NoChange | Should -Be 1
        $script:Stopped.Count | Should -Be 0
        $script:Rows.ContainsKey(5000) | Should -BeTrue
    }

    It 'reports a process that survives as not effective' {
        Reset-TestEnv -Name 'survives'
        Mock Stop-PlProcessExact { $script:Stopped.Add('tried') }
        $script:Rows[5000] = New-FakeProc -Id 5000 -Name 'updater.exe' -Path 'C:\Users\u\updater.exe' -Ticks $script:T0
        $plan = @(New-PlActionPlan -Actions @((New-PlEndProcessAction -Row $script:Rows[5000] -SelfIds @(1)).Action))
        $s = Invoke-PlPlan -Items $plan -Label 'end'
        $s.NotEffective | Should -Be 1
        $plan[0].Message | Should -Match 'still running'
    }

    It 'never starts a process: any state but Ended is refused' {
        Reset-TestEnv
        { Set-PlProcessState -ProcessId 5000 -Started ([string]$script:T0) -Desired ([pscustomobject]@{ Exists = $true; State = 'Running' }) } | Should -Throw '*does not start processes*'
    }
}

Describe 'A protected process is refused again when the change is applied' {
    BeforeAll {
        $env:SystemRoot = [string]$script:Corpus.systemRoot
        Mock Get-PlProcessRow { $script:Rows[[int]$ProcessId] }
        Mock Stop-PlProcessExact { $script:Stopped.Add('stopped') }
    }
    AfterAll { $env:SystemRoot = $script:RealRoot }

    It 'refuses a hand-made action against the credential store, and ends nothing' {
        Reset-TestEnv -Name 'protected'
        $script:Rows[700] = New-FakeProc -Id 700 -Name 'lsass.exe' -Path 'C:\Windows\System32\lsass.exe' -Ticks $script:T0 -Parent 500
        $made = [pscustomobject]@{
            Label = 'End process'; Target = (Get-PlProcessTarget -Row $script:Rows[700]); Desired = [pscustomobject]@{ Exists = $true; State = 'Ended' }
            CheckId = ''; Title = 'End lsass'; Note = ''
        }
        $plan = @(New-PlActionPlan -Actions @($made))
        $s = Invoke-PlPlan -Items $plan -Label 'end'
        $s.Failed | Should -Be 1
        $plan[0].Message | Should -Match 'does not end this process'
        $script:Stopped.Count | Should -Be 0
    }

    It 'refuses to end the process the tests run in' {
        Reset-TestEnv -Name 'self'
        $script:Rows[[int]$PID] = New-FakeProc -Id $PID -Name 'pwsh.exe' -Path 'C:\Program Files\PowerShell\7\pwsh.exe' -Ticks $script:T0 -Parent 0
        { Set-PlProcessState -ProcessId $PID -Started ([string]$script:T0) -Desired ([pscustomobject]@{ Exists = $true; State = 'Ended' }) } | Should -Throw '*Palisade itself*'
        $script:Stopped.Count | Should -Be 0
    }
}

Describe 'Stop-PlProcessExact on a process the test starts' -Tag 'Windows', 'Live' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeAll {
        function Start-TestPing {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = Join-Path $script:RealRoot 'System32\ping.exe'
            $psi.Arguments = '-n 120 127.0.0.1'
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            return [System.Diagnostics.Process]::Start($psi)
        }
    }

    It 'reads the same start time from Windows management and from the process handle' {
        $p = Start-TestPing
        try {
            $row = Get-PlProcessRow -ProcessId $p.Id
            $row | Should -Not -BeNullOrEmpty
            $wmi = Get-PlProcessStartTicks -Row $row
            $handle = [long]$p.StartTime.ToUniversalTime().Ticks
            [Math]::Abs($wmi - $handle) | Should -BeLessOrEqual $script:PlProcStartSlack -Because 'the identity of a process rests on these two clocks agreeing to a microsecond'
        }
        finally { if (-not $p.HasExited) { $p.Kill() }; $p.Dispose() }
    }

    It 'ends the process when the start time is the recorded one' {
        $p = Start-TestPing
        try {
            $ticks = [long]$p.StartTime.ToUniversalTime().Ticks
            Stop-PlProcessExact -ProcessId $p.Id -StartTicks $ticks
            $p.WaitForExit(5000) | Should -BeTrue
        }
        finally { if (-not $p.HasExited) { $p.Kill() }; $p.Dispose() }
    }

    It 'ends nothing when the start time is another one' {
        $p = Start-TestPing
        try {
            $ticks = [long]$p.StartTime.ToUniversalTime().Ticks + 10000000
            { Stop-PlProcessExact -ProcessId $p.Id -StartTicks $ticks } | Should -Throw '*not the process that was listed*'
            $p.HasExited | Should -BeFalse
        }
        finally { if (-not $p.HasExited) { $p.Kill() }; $p.Dispose() }
    }

    It 'does nothing for a process id that no longer exists' {
        $p = Start-TestPing
        $id = $p.Id
        $p.Kill()
        [void]$p.WaitForExit(5000)
        $p.Dispose()
        # Windows may already have given the id to another process; then the start time stops it.
        $said = ''
        try { Stop-PlProcessExact -ProcessId $id -StartTicks 1 } catch { $said = [string]$_.Exception.Message }
        if ($said) { $said | Should -Match 'not the process that was listed|refused to open' }
    }

    It 'reads the whole process through the provider: running, then ended' {
        $p = Start-TestPing
        try {
            $t = Get-PlProcessTarget -Row (Get-PlProcessRow -ProcessId $p.Id)
            (Get-PlTargetState $t).State | Should -BeExactly 'Running'
            $p.Kill()
            [void]$p.WaitForExit(5000)
            (Get-PlTargetState $t).State | Should -BeExactly 'Ended'
        }
        finally { if (-not $p.HasExited) { $p.Kill() }; $p.Dispose() }
    }
}

Describe 'Which program is the Windows service host agrees with the model' {
    BeforeAll { $env:SystemRoot = [string]$script:Corpus.systemRoot }
    AfterAll { $env:SystemRoot = $script:RealRoot }

    It '<cls>: <label>' -ForEach $script:HostCases {
        $c = $script:Corpus.hosts[$i]
        Test-PlServiceHostImage -Path ([string]$c.path) | Should -Be ([bool]$c.expect)
    }
}

Describe 'Only the real service host is rated by the DLL it loads' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeAll { $env:SystemRoot = [string]$script:Corpus.systemRoot }
    AfterAll { $env:SystemRoot = $script:RealRoot }

    It 'rates a program called svchost.exe in another folder as itself, whatever its ServiceDll says' {
        Reset-TestEnv
        Mock Get-PlServiceTable {
            @{
                FAKE = [pscustomobject]@{ Name = 'Fake'; DisplayName = 'Windows Update Helper'; PathName = 'C:\ProgramData\svchost.exe -k netsvcs'; StartMode = 'Auto'; State = 'Running'; StartName = 'LocalSystem'; ProcessId = 0 }
                REAL = [pscustomobject]@{ Name = 'Appinfo'; DisplayName = 'Application Information'; PathName = 'C:\Windows\system32\svchost.exe -k netsvcs -p'; StartMode = 'Manual'; State = 'Running'; StartName = 'LocalSystem'; ProcessId = 0 }
            }
        }
        Mock Get-PlServiceDll { 'C:\Windows\System32\appinfo.dll' }
        Mock Get-PlUnlistedServices { return }
        Mock Invoke-PlSignaturePrefetch { return }
        Mock Add-PlWritableChecks { return }
        Mock Get-PlSignatureInfo {
            if ($Path -like 'C:\Windows\System32\*') { return [pscustomobject]@{ Origin = 'Windows'; Signer = 'Microsoft Windows'; Status = 'Valid'; Company = 'Microsoft Corporation' } }
            return [pscustomobject]@{ Origin = 'Unsigned'; Signer = ''; Status = 'NotSigned'; Company = '' }
        }
        $items = @(Get-PlInvServices)
        $fake = @($items | Where-Object { $_.Name -like '*(Fake)' })[0]
        $real = @($items | Where-Object { $_.Name -like '*(Appinfo)' })[0]
        $fake.Path | Should -BeExactly 'C:\ProgramData\svchost.exe'
        $fake.Origin | Should -BeExactly 'Unsigned'
        $fake.Reasons | Should -Match 'is not the Windows service host'
        $fake.NonDefault | Should -BeTrue
        $fake.FindingText | Should -Match 'PERS-SERVICES'
        $real.Path | Should -BeExactly 'C:\Windows\System32\appinfo.dll'
        $real.NonDefault | Should -BeFalse
        $real.FindingText | Should -Not -Match 'PERS-SERVICES'
    }
}

Describe 'A file share is found by its exact name and only removed' {
    BeforeAll {
        Mock Get-PlShareList { $script:Shares.ToArray() }
        Mock Get-PlShareAccessList { @([pscustomobject]@{ AccountName = 'Everyone'; AccessControlType = 'Allow'; AccessRight = 'Full' }) }
        Mock Get-PlShareOpenFileCount { 0 }
        Mock Remove-PlShareObject {
            $script:Removed.Add([string]$Share.Name)
            [void]$script:Shares.Remove($Share)
        }
    }

    It '<cls>: <label>' -ForEach $script:ShareCases {
        $c = $script:Corpus.shares[$i]
        [string](Get-PlShareRefusal -Name ([string]$c.name) -Special ([bool]$c.special)) | Should -BeExactly ([string]$c.why)
        if ([string]$c.expect) { [string]$c.why | Should -Not -BeNullOrEmpty }
    }

    It 'lookup: <label>' -ForEach $script:FindCases {
        Reset-TestEnv
        $c = $script:Corpus.finds[$i]
        foreach ($n in @($script:Corpus.shareList)) { $script:Shares.Add([pscustomobject]@{ Name = [string]$n; Path = 'C:\Share'; Description = ''; Special = $false }) }
        $got = @(Find-PlExactShare -Name ([string]$c.name) | ForEach-Object { [string]$_.Name })
        ($got -join '|') | Should -BeExactly ((@($c.expect) | ForEach-Object { [string]$_ }) -join '|')
    }

    It 'stops sharing through the review, and keeps the folder and the permissions in the journal' {
        Reset-TestEnv -Name 'share'
        $script:Shares.Add([pscustomobject]@{ Name = 'Public'; Path = 'C:\Share'; Description = 'Team files'; Special = $false; SecurityDescriptor = 'O:BAG:DUD:(A;;FA;;;WD)' })
        $script:Shares.Add([pscustomobject]@{ Name = 'Publications'; Path = 'C:\Pub'; Description = ''; Special = $false })
        $act = New-PlRemovalAction -Label 'Stop sharing' -Target ([pscustomobject]@{ kind = 'Share'; name = 'Public' }) -CheckId 'NET-SHARES' -Title 'Stop sharing Public'
        $plan = @(New-PlActionPlan -Actions @($act))
        $plan[0].Reversible | Should -BeFalse
        $plan[0].BeforeText | Should -BeExactly 'Shared: C:\Share (Everyone: Allow Full)'
        $plan[0].AfterText | Should -BeExactly 'Not shared'
        $s = Invoke-PlPlan -Items $plan -Label 'unshare'
        $s.Applied | Should -Be 1
        ($script:Removed -join ',') | Should -BeExactly 'Public'
        @($script:Shares | ForEach-Object { $_.Name }) | Should -Be @('Publications')
        $e = (Read-PlJournal -Path $script:Pl.JournalPath).Records[0].Entry
        $e.before.Path | Should -BeExactly 'C:\Share'
        $e.before.Sddl | Should -BeExactly 'O:BAG:DUD:(A;;FA;;;WD)'
        @($e.before.Access)[0] | Should -BeExactly 'Everyone: Allow Full'
    }

    It 'says in the review how many files are open on the share' {
        Reset-TestEnv -Name 'open'
        Mock Get-PlShareOpenFileCount { 3 }
        $script:Shares.Add([pscustomobject]@{ Name = 'Public'; Path = 'C:\Share'; Description = ''; Special = $false })
        $act = New-PlRemovalAction -Label 'Stop sharing' -Target ([pscustomobject]@{ kind = 'Share'; name = 'Public' }) -CheckId 'NET-SHARES' -Title 'Stop sharing Public'
        (@(New-PlActionPlan -Actions @($act)))[0].Note | Should -Match '3 file\(s\) in this folder are open over the network'
    }

    It 'refuses the shares Windows makes itself when the change is applied, and creates none' {
        Reset-TestEnv -Name 'admin'
        $script:Shares.Add([pscustomobject]@{ Name = 'ADMIN$'; Path = 'C:\Windows'; Description = 'Remote Admin'; Special = $true })
        { Set-PlShareState -Name 'ADMIN$' -Desired ([pscustomobject]@{ Exists = $true; State = 'Absent' }) } | Should -Throw '*does not remove this share*'
        { Set-PlShareState -Name 'New' -Desired ([pscustomobject]@{ Exists = $true; State = 'Shared'; Path = 'C:\' }) } | Should -Throw '*does not create file shares*'
        $script:Removed.Count | Should -Be 0
    }

    It 'refuses when two shares have the name (cluster scopes)' {
        Reset-TestEnv -Name 'scopes'
        $script:Shares.Add([pscustomobject]@{ Name = 'Data'; Path = 'C:\A'; Special = $false })
        $script:Shares.Add([pscustomobject]@{ Name = 'data'; Path = 'C:\B'; Special = $false })
        { Get-PlShareState -Name 'Data' } | Should -Throw '*More than one share*'
        { Set-PlShareState -Name 'Data' -Desired ([pscustomobject]@{ Exists = $true; State = 'Absent' }) } | Should -Throw '*More than one share*'
        $script:Removed.Count | Should -Be 0
    }
}

Describe 'A WMI subscription is removed with what belongs to it, and nothing else' {
    BeforeAll {
        Mock Get-PlWmiSubParts { $script:Parts }
        Mock Remove-PlCimObject {
            $part = [string]$Instance.Part
            if ($part -eq 'binding') { $script:Removed.Add('binding|' + [string]$Instance.Index) }
            elseif ($part -eq 'consumer') { $script:Removed.Add('consumer|' + [string]$Instance.CimSystemProperties.ClassName + '|' + [string]$Instance.Name) }
            else { $script:Removed.Add('filter|' + [string]$Instance.Name) }
        }
        $script:Gone = [pscustomobject]@{ Exists = $true; State = 'Absent' }
    }

    It '<cls>: <label>' -ForEach $script:WmiCases {
        Reset-TestEnv
        $c = $script:Corpus.subscriptions[$i]
        Set-FakeWmi -World $c.world
        if ($c.expect -is [string]) {
            { Set-PlWmiSubState -Class ([string]$c.class) -Name ([string]$c.name) -Desired $script:Gone } | Should -Throw
            $script:Removed.Count | Should -Be 0 -Because 'a refusal comes before the first removal'
            return
        }
        Set-PlWmiSubState -Class ([string]$c.class) -Name ([string]$c.name) -Desired $script:Gone
        ($script:Removed -join ' ; ') | Should -BeExactly ((ConvertTo-RemovedText -Expect $c.expect) -join ' ; ')
    }

    It 'reads the object path of a binding, with the quotes and backslashes of a name undone' {
        $r = Get-PlWmiRef -Ref '\\PC\ROOT\subscription:CommandLineEventConsumer.Name="a\"b\\c"'
        $r.Class | Should -BeExactly 'CommandLineEventConsumer'
        $r.Name | Should -BeExactly 'a"b\c'
        (Get-PlWmiRef -Ref 'no path at all').Class | Should -BeNullOrEmpty
        (Get-PlWmiRef -Ref $null).Name | Should -BeNullOrEmpty
    }

    It 'removes through the review and keeps the whole definition in the journal' {
        Reset-TestEnv -Name 'wmi'
        $c = $script:Corpus.subscriptions[0]
        Set-FakeWmi -World $c.world
        $act = New-PlRemovalAction -Label 'Remove WMI subscription' -Target ([pscustomobject]@{ kind = 'WmiSub'; class = [string]$c.class; name = [string]$c.name }) -CheckId 'PERS-WMI' -Title 'Remove'
        $plan = @(New-PlActionPlan -Actions @($act))
        $plan[0].Reversible | Should -BeFalse
        $plan[0].BeforeText | Should -BeExactly 'Registered, runs: powershell -enc AAAA'
        $plan[0].AfterText | Should -BeExactly 'Removed'
        Mock Get-PlWmiSubParts {
            if ($script:Removed.Count -gt 0) { return [pscustomobject]@{ Consumers = @(); Bindings = @(); Filters = @() } }
            return $script:Parts
        }
        $s = Invoke-PlPlan -Items $plan -Label 'wmi'
        $s.Applied | Should -Be 1
        $e = (Read-PlJournal -Path $script:Pl.JournalPath).Records[0].Entry
        [bool]$e.reversible | Should -BeFalse
        $e.before.Consumer.Class | Should -BeExactly 'CommandLineEventConsumer'
        $e.before.Consumer.CommandLineTemplate | Should -BeExactly 'powershell -enc AAAA'
        @($e.before.Filters)[0].Name | Should -BeExactly 'UpdFilter'
        @($e.before.Filters)[0].Query | Should -Match '^SELECT'
        @($e.before.Bindings).Count | Should -Be 1
    }

    It 'never creates a subscription' {
        Reset-TestEnv
        { Set-PlWmiSubState -Class 'CommandLineEventConsumer' -Name 'x' -Desired ([pscustomobject]@{ Exists = $true; State = 'Present' }) } | Should -Throw '*does not create WMI subscriptions*'
    }

    It 'leaves a filter that cannot be removed, and still reports the subscription as gone' {
        Reset-TestEnv
        Set-FakeWmi -World $script:Corpus.subscriptions[0].world
        Mock Remove-PlCimObject {
            if ([string]$Instance.Part -eq 'filter') { throw 'access denied' }
            $script:Removed.Add([string]$Instance.Part)
        }
        { Set-PlWmiSubState -Class 'CommandLineEventConsumer' -Name 'Updater' -Desired $script:Gone } | Should -Not -Throw
        ($script:Removed -join ',') | Should -BeExactly 'binding,consumer'
    }

    It 'removes a subscription of root\default from what it read in root\default, each part of it' {
        Reset-TestEnv
        Set-FakeWmi -World $script:Corpus.subscriptions[0].world
        Set-PlWmiSubState -Class 'CommandLineEventConsumer' -Name 'Updater' -Desired $script:Gone -Namespace 'root\default'
        Should -Invoke Get-PlWmiSubParts -Times 1 -Exactly -ParameterFilter { $Namespace -eq 'root\default' }
        ($script:Removed -join ' ; ') | Should -BeExactly ((ConvertTo-RemovedText -Expect $script:Corpus.subscriptions[0].expect) -join ' ; ')
    }

    It 'deletes a binding in the namespace the binding itself names: <Says>' -ForEach @(
        @{ Says = 'root/default'; Want = 'root\default' }
        @{ Says = 'ROOT/subscription'; Want = 'root\subscription' }
        @{ Says = ''; Want = 'root\subscription' }
    ) {
        $o = [pscustomobject]@{ CimSystemProperties = [pscustomobject]@{ Namespace = $Says; ClassName = '__FilterToConsumerBinding' } }
        Get-PlCimObjectNamespace -Instance $o | Should -BeExactly $Want
    }

    It 'deletes no binding that names another namespace' {
        $o = [pscustomobject]@{ CimSystemProperties = [pscustomobject]@{ Namespace = 'root/cimv2'; ClassName = '__FilterToConsumerBinding' } }
        { Get-PlCimObjectNamespace -Instance $o } | Should -Throw '*root\subscription and root\default only*'
    }

    It 'takes root\subscription, also for a target that names no namespace, and root\default, and no other namespace' {
        Get-PlWmiSubNamespace -Namespace '' | Should -BeExactly 'root\subscription'
        Get-PlWmiSubNamespace -Namespace 'ROOT/Subscription' | Should -BeExactly 'root\subscription'
        Get-PlWmiSubNamespace -Namespace 'Root\Default' | Should -BeExactly 'root\default'
        { Get-PlWmiSubNamespace -Namespace 'root\cimv2' } | Should -Throw '*root\subscription and root\default only*'
        Reset-TestEnv
        { Set-PlWmiSubState -Class 'CommandLineEventConsumer' -Name 'Updater' -Desired $script:Gone -Namespace 'root\cimv2' } | Should -Throw
        $script:Removed.Count | Should -Be 0
    }

    It 'keeps the key of a subscription in root\subscription as it was before 1.27.0, and names root\default in its key and label' {
        $old = [pscustomobject]@{ kind = 'WmiSub'; class = 'CommandLineEventConsumer'; name = 'Updater' }
        $sub = [pscustomobject]@{ kind = 'WmiSub'; class = 'CommandLineEventConsumer'; name = 'Updater'; namespace = 'root\subscription' }
        $def = [pscustomobject]@{ kind = 'WmiSub'; class = 'CommandLineEventConsumer'; name = 'Updater'; namespace = 'root\default' }
        Get-PlTargetKey -Target $old | Should -BeExactly 'WmiSub|COMMANDLINEEVENTCONSUMER|UPDATER'
        Get-PlTargetKey -Target $sub | Should -BeExactly 'WmiSub|COMMANDLINEEVENTCONSUMER|UPDATER'
        Get-PlTargetKey -Target $def | Should -BeExactly 'WmiSub|COMMANDLINEEVENTCONSUMER|UPDATER|ROOT\DEFAULT'
        Get-PlTargetLabel -Target $old | Should -BeExactly 'WMI subscription CommandLineEventConsumer Updater'
        Get-PlTargetLabel -Target $def | Should -BeExactly 'WMI subscription CommandLineEventConsumer Updater in root\default'
    }
}

Describe 'Which files in a Startup folder Palisade moves agrees with the model' {
    BeforeAll { Mock Get-PlStartupFolders { @($script:Folders) } }

    It '<cls>: <label>' -ForEach $script:StartupCases {
        $c = $script:Corpus.startup[$i]
        $script:Folders = @($c.folders | ForEach-Object { [string]$_ })
        [string](Get-PlStartupFileRefusal -Path ([string]$c.path)) | Should -BeExactly ([string]$c.why)
        if ([string]$c.expect) { [string]$c.why | Should -Not -BeNullOrEmpty }
    }
}

Describe 'A file in a Startup folder is moved, kept and put back' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeAll {
        Mock Get-PlStartupFolders { @($script:StartDir) }
        Mock Get-PlQuarantineDir { $script:QDir }
        Mock Test-PlTrustedOwner { $true }

        function New-StartupFile {
            param([string]$Name = 'updater.cmd', [string]$Text = '@echo off')
            $p = Join-Path $script:StartDir $Name
            [System.IO.File]::WriteAllText($p, $Text)
            return $p
        }
        function New-QuarantinePlan {
            param([string]$Path)
            $act = New-PlRemovalAction -Label 'Move to quarantine' -Target ([pscustomobject]@{ kind = 'StartupFile'; path = $Path }) -CheckId 'PERS-RUNKEYS' -Title 'Move'
            return @(New-PlActionPlan -Actions @($act))
        }
    }
    BeforeEach {
        Reset-TestEnv -Name 'startup'
        $script:StartDir = Join-Path $TestDrive ('Startup-' + [guid]::NewGuid().ToString('N'))
        $script:QDir = Join-Path $TestDrive ('Quarantine-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $script:StartDir | Out-Null
    }

    It 'moves the file out under the name of its SHA-256 and deletes nothing' {
        $p = New-StartupFile -Text 'start calc.exe'
        $hash = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
        $plan = New-QuarantinePlan -Path $p
        $plan[0].Reversible | Should -BeTrue
        $plan[0].BeforeText | Should -Match ('^In the Startup folder \(14 bytes, SHA-256 ' + $hash.Substring(0, 12) + '\.\.\.\)$')
        $plan[0].AfterText | Should -BeExactly 'Not in the Startup folder'
        $s = Invoke-PlPlan -Items $plan -Label 'quarantine'
        $s.Applied | Should -Be 1
        Test-Path -LiteralPath $p | Should -BeFalse
        $kept = Join-Path $script:QDir ($hash + '.quarantine')
        Test-Path -LiteralPath $kept | Should -BeTrue
        [System.IO.File]::ReadAllText($kept) | Should -BeExactly 'start calc.exe'
        $e = (Read-PlJournal -Path $script:Pl.JournalPath).Records[0].Entry
        $e.kind | Should -BeExactly 'StartupFile'
        [bool]$e.reversible | Should -BeTrue
        $e.before.Sha256 | Should -BeExactly $hash
    }

    It 'puts the file back from this computer''s own journal, after a warning, with the same content' {
        $p = New-StartupFile -Text 'start calc.exe'
        [void](Invoke-PlPlan -Items (New-QuarantinePlan -Path $p) -Label 'quarantine')
        $j = Read-PlJournal -Path $script:Pl.JournalPath
        $back = @(New-PlPlanFromJournal -Records $j.Records -Mode Restore)
        $back.Count | Should -Be 1
        $back[0].Note | Should -Match '^LOWERS PROTECTION: Puts a file back into a Startup folder'
        $back[0].Include | Should -BeTrue
        $s = Invoke-PlPlan -Items $back -Label 'restore'
        $s.Applied | Should -Be 1
        [System.IO.File]::ReadAllText($p) | Should -BeExactly 'start calc.exe'
        @(Get-ChildItem -LiteralPath $script:QDir -File).Count | Should -Be 0
    }

    It 'does not put a file back on the word of a change file from elsewhere' {
        $p = New-StartupFile
        [void](Invoke-PlPlan -Items (New-QuarantinePlan -Path $p) -Label 'quarantine')
        $j = Read-PlJournal -Path $script:Pl.JournalPath
        $foreign = @(New-PlPlanFromJournal -Records $j.Records -Mode Restore -SourceFile (Join-Path $TestDrive 'elsewhere.jsonl') -AllowUntrusted)
        $foreign[0].CanApply | Should -BeFalse
        $foreign[0].Note | Should -Match 'only put back from an intact entry'
        $foreign[0].Include = $true
        $s = Invoke-PlPlan -Items $foreign -Label 'restore'
        $s.Applied | Should -Be 0
        Test-Path -LiteralPath $p | Should -BeFalse
    }

    It 'does not put back a quarantined file whose content was changed' {
        $p = New-StartupFile -Text 'start calc.exe'
        [void](Invoke-PlPlan -Items (New-QuarantinePlan -Path $p) -Label 'quarantine')
        $kept = @(Get-ChildItem -LiteralPath $script:QDir -File)[0].FullName
        [System.IO.File]::WriteAllText($kept, 'start evil.exe')
        $back = @(New-PlPlanFromJournal -Records (Read-PlJournal -Path $script:Pl.JournalPath).Records -Mode Restore)
        $s = Invoke-PlPlan -Items $back -Label 'restore'
        $s.Failed | Should -Be 1
        $back[0].Message | Should -Match 'content has changed'
        Test-Path -LiteralPath $p | Should -BeFalse
    }

    It 'does not overwrite a file that has taken the place in the Startup folder' {
        $p = New-StartupFile -Text 'first'
        [void](Invoke-PlPlan -Items (New-QuarantinePlan -Path $p) -Label 'quarantine')
        [System.IO.File]::WriteAllText($p, 'second')
        $back = @(New-PlPlanFromJournal -Records (Read-PlJournal -Path $script:Pl.JournalPath).Records -Mode Restore)
        $s = Invoke-PlPlan -Items $back -Label 'restore'
        $s.Failed | Should -Be 1
        $back[0].Message | Should -Match 'is in the Startup folder now'
        [System.IO.File]::ReadAllText($p) | Should -BeExactly 'second'
    }

    It 'keeps both when two files with the same content are moved' {
        $a = New-StartupFile -Name 'a.cmd' -Text 'same'
        $b = New-StartupFile -Name 'b.cmd' -Text 'same'
        (Invoke-PlPlan -Items (New-QuarantinePlan -Path $a) -Label 'q1').Applied | Should -Be 1
        (Invoke-PlPlan -Items (New-QuarantinePlan -Path $b) -Label 'q2').Applied | Should -Be 1
        @(Get-ChildItem -LiteralPath $script:QDir -File).Count | Should -Be 2
        @(Get-ChildItem -LiteralPath $script:StartDir -File).Count | Should -Be 0
    }

    It 'moves a hidden, read-only file' {
        $p = New-StartupFile -Name 'hidden.vbs' -Text 'x'
        (Get-Item -LiteralPath $p -Force).Attributes = [System.IO.FileAttributes]'Hidden, ReadOnly'
        (Invoke-PlPlan -Items (New-QuarantinePlan -Path $p) -Label 'q').Applied | Should -Be 1
        Test-Path -LiteralPath $p | Should -BeFalse
    }

    It 'leaves a file alone while another program has it open for writing' {
        $p = New-StartupFile -Text 'busy'
        $w = [System.IO.File]::Open($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]'ReadWrite, Delete')
        try {
            $plan = New-QuarantinePlan -Path $p
            $s = Invoke-PlPlan -Items $plan -Label 'q'
            $s.Failed | Should -Be 1
            Test-Path -LiteralPath $p | Should -BeTrue
        }
        finally { $w.Dispose() }
    }

    It 'reports the change of a file between the review and the move' {
        $p = New-StartupFile -Text 'reviewed'
        $plan = New-QuarantinePlan -Path $p
        [System.IO.File]::WriteAllText($p, 'swapped afterwards')
        $s = Invoke-PlPlan -Items $plan -Label 'q'
        $s.Applied | Should -Be 1
        $plan[0].Message | Should -Match 'changed after the plan was made'
        $e = (Read-PlJournal -Path $script:Pl.JournalPath).Records[0].Entry
        $e.before.Sha256 | Should -BeExactly ((Get-FileHash -LiteralPath (@(Get-ChildItem -LiteralPath $script:QDir -File)[0].FullName) -Algorithm SHA256).Hash.ToLowerInvariant())
    }

    It 'takes a file outside the Startup folder neither from the list nor from a journal entry' {
        $other = Join-Path $TestDrive 'elsewhere.cmd'
        [System.IO.File]::WriteAllText($other, 'x')
        { Get-PlTargetState ([pscustomobject]@{ kind = 'StartupFile'; path = $other }) } | Should -Throw '*not directly inside a Startup folder*'
        (Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'StartupFile'; path = $other })).Allowed | Should -BeFalse
        (Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'StartupFile'; path = (Join-Path $script:StartDir 'x.cmd') })).Allowed | Should -BeTrue
        Test-Path -LiteralPath $other | Should -BeTrue
    }
}

Describe 'What a journal entry or a change file may do with the four kinds' {
    BeforeAll {
        Mock Test-PlTrustedOwner { $true }
        Mock Get-PlProcessRow { $script:Rows[[int]$ProcessId] }
        Mock Stop-PlProcessExact { $script:Rows.Remove([int]$ProcessId) }
        Mock Get-PlShareList { $script:Shares.ToArray() }
        Mock Get-PlShareAccessList { @() }
        Mock Get-PlShareOpenFileCount { 0 }
        Mock Remove-PlShareObject { [void]$script:Shares.Remove($Share) }

        function Get-EditedRecords {
            <# The records of the journal with one field of every entry changed, marked as passing the integrity check. #>
            param([string]$Field, $Value)
            $out = New-Object System.Collections.Generic.List[object]
            foreach ($r in @((Read-PlJournal -Path $script:Pl.JournalPath).Records)) {
                $e = ConvertFrom-PlJson -Json (ConvertTo-PlJson -InputObject $r.Entry -Compress)
                $e.$Field = $Value
                $out.Add([pscustomobject]@{ Line = $r.Line; Trusted = $true; Entry = $e; Hash = $r.Hash })
            }
            return $out.ToArray()
        }
    }

    It 'never ends or starts a process from a journal entry, with or without the override' {
        Reset-TestEnv -Name 'jproc'
        $script:Rows[5000] = New-FakeProc -Id 5000 -Name 'updater.exe' -Path 'C:\Users\u\updater.exe' -Ticks $script:T0
        [void](Invoke-PlPlan -Items @(New-PlActionPlan -Actions @((New-PlEndProcessAction -Row $script:Rows[5000] -SelfIds @(1)).Action)) -Label 'end')
        $script:Rows[5000] = New-FakeProc -Id 5000 -Name 'updater.exe' -Path 'C:\Users\u\updater.exe' -Ticks $script:T0
        $records = (Read-PlJournal -Path $script:Pl.JournalPath).Records
        foreach ($mode in @('Restore', 'Replay')) {
            foreach ($set in @(@{ r = $records }, @{ r = (Get-EditedRecords -Field 'reversible' -Value $true) })) {
                $plan = @(New-PlPlanFromJournal -Records $set.r -Mode $mode -AllowUntrusted)
                $plan.Count | Should -Be 1
                $plan[0].CanApply | Should -BeFalse -Because $mode
                $plan[0].Include = $true
                (Invoke-PlPlan -Items $plan -Label $mode).Applied | Should -Be 0
            }
        }
        $script:Rows.ContainsKey(5000) | Should -BeTrue
    }

    It 'never creates a share from a journal entry, and removes one again only with the override' {
        Reset-TestEnv -Name 'jshare'
        $script:Shares.Add([pscustomobject]@{ Name = 'Public'; Path = 'C:\Share'; Description = ''; Special = $false })
        $act = New-PlRemovalAction -Label 'Stop sharing' -Target ([pscustomobject]@{ kind = 'Share'; name = 'Public' }) -CheckId 'NET-SHARES' -Title 'Stop sharing Public'
        [void](Invoke-PlPlan -Items @(New-PlActionPlan -Actions @($act)) -Label 'unshare')
        $records = (Read-PlJournal -Path $script:Pl.JournalPath).Records
        @(New-PlPlanFromJournal -Records $records -Mode Restore)[0].Note | Should -Match 'not reversible'
        $forged = @(New-PlPlanFromJournal -Records (Get-EditedRecords -Field 'reversible' -Value $true) -Mode Restore -AllowUntrusted)
        $forged[0].CanApply | Should -BeFalse
        $forged[0].Note | Should -Match 'does not create file shares'
        $script:Shares.Add([pscustomobject]@{ Name = 'Public'; Path = 'C:\Share'; Description = ''; Special = $false })
        $again = @(New-PlPlanFromJournal -Records $records -Mode Replay)
        $again[0].Blocked | Should -BeTrue
        $again[0].Include | Should -BeFalse
        $again[0].Note | Should -Match '^Blocked: A process, a WMI subscription or a file share is only changed from'
        (Test-PlItemApplicable $again[0]) | Should -BeFalse
    }

    It 'refuses the three kinds from a change file and knows all four' {
        foreach ($t in @(@{ kind = 'Process'; pid = 5000; started = '1' }, @{ kind = 'WmiSub'; class = 'CommandLineEventConsumer'; name = 'x' }, @{ kind = 'Share'; name = 'Public' })) {
            $r = Test-PlTargetAllowed -Target ([pscustomobject]$t)
            $r.Allowed | Should -BeFalse
            $r.Reason | Should -Match 'only changed from the Running & persistence list'
        }
        foreach ($k in @('Process', 'WmiSub', 'Share', 'StartupFile')) { $script:PlKnownKinds | Should -Contain $k }
        foreach ($k in @('Process', 'WmiSub', 'Share')) {
            Test-PlReversible -Target ([pscustomobject]@{ kind = $k }) -Desired $null | Should -BeFalse
            $script:PlOnceNotes[$k] | Should -Not -BeNullOrEmpty
        }
        Test-PlReversible -Target ([pscustomobject]@{ kind = 'StartupFile'; path = 'x' }) -Desired $null | Should -BeTrue
    }

    It 'state <kind> case <i> compares as the model says' -ForEach $script:EqualCases {
        $c = $script:Corpus.equal[$i]
        Test-PlStateEqual -Target ([pscustomobject]@{ kind = [string]$c.kind }) -A $c.a -B $c.b | Should -Be ([bool]$c.expect)
    }
}

Describe 'A name is on a list only character for character' {
    It '<cls>: <label>' -ForEach $script:ExactCases {
        $c = $script:Corpus.exact[$i]
        $known = @($script:Corpus.knownLsa | ForEach-Object { [string]$_ })
        Test-PlExactIn -Text ([string]$c.text).ToLowerInvariant() -List $known | Should -Be ([bool]$c.expect)
    }

    It 'differs there from -contains, which skips characters that have no weight in a language' {
        $soft = 'msv1' + [string][char]0xAD + '_0'
        if (-not (@('msv1_0') -contains $soft)) { Set-ItResult -Skipped -Because 'this PowerShell compares the two as different'; return }
        (@('msv1_0') -contains $soft) | Should -BeTrue
        Test-PlExactIn -Text $soft -List @('msv1_0') | Should -BeFalse
        Test-PlExactIn -Text 'MSV1_0' -List @('msv1_0') | Should -BeFalse
        Test-PlExactIn -Text 'MSV1_0' -List @('msv1_0') -IgnoreCase | Should -BeTrue
    }

    It 'matches without regard to case under a Turkish culture once the engine has started' {
        $thread = [System.Threading.Thread]::CurrentThread
        $was = $thread.CurrentCulture
        try {
            $thread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo('tr-TR')
            # Patterns no other test has used: PowerShell keeps the patterns it has built, with their culture.
            $broken = -not ('WINLOGON.EXE tr1' -match 'winlogon\.exe tr1')
            Set-PlSafeCulture | Should -BeExactly 'tr-TR'
            [System.Threading.Thread]::CurrentThread.CurrentCulture.Name | Should -BeNullOrEmpty
            ('WINLOGON.EXE tr2' -match 'winlogon\.exe tr2') | Should -BeTrue
            ('API_KEY tr3' -match '(?i)api_?key tr3') | Should -BeTrue
            if (-not $broken) { Set-ItResult -Inconclusive -Because 'this PowerShell matched I and i under tr-TR even before the switch' }
        }
        finally { $thread.CurrentCulture = $was }
    }

    It 'leaves every other culture as it is' {
        $thread = [System.Threading.Thread]::CurrentThread
        $was = $thread.CurrentCulture
        try {
            $thread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo('de-DE')
            Set-PlSafeCulture | Should -BeNullOrEmpty
            [System.Threading.Thread]::CurrentThread.CurrentCulture.Name | Should -BeExactly 'de-DE'
        }
        finally { $thread.CurrentCulture = $was }
    }

    It 'keeps two names apart in a map when they differ only in a character without weight' {
        $soft = 'Spoo' + [string][char]0xAD + 'ler'
        $m = New-PlMap
        $m['Spooler'] = 1
        $m[$soft] = 2
        $m.Count | Should -Be 2
        $m['SPOOLER'] | Should -Be 1
        $m.ContainsKey($soft) | Should -BeTrue
        $m -is [hashtable] | Should -BeTrue
        $o = New-PlOrderedMap
        $o['a'] = 1
        $o['A'] = 2
        $o['a' + [string][char]0x200B] = 3
        $o.Count | Should -Be 2
        # The first position, in either spelling: the indexer of OrderedDictionary stores the key as last written.
        @($o.Keys)[0] | Should -Be 'a'
        $o['a'] | Should -Be 2
    }

    It 'finds a key in a map without regard to case under a Turkish culture' {
        $thread = [System.Threading.Thread]::CurrentThread
        $was = $thread.CurrentCulture
        try {
            $thread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo('tr-TR')
            $m = New-PlMap
            $m['WINLOGON'] = 1
            $m['winlogon'] | Should -Be 1
            $m.ContainsKey('Winlogon') | Should -BeTrue
        }
        finally { $thread.CurrentCulture = $was }
    }

    It 'lists both of two services whose names differ only in a soft hyphen' -Skip:($env:OS -ne 'Windows_NT') {
        Reset-TestEnv
        $script:SoftName = 'Spoo' + [string][char]0xAD + 'ler'
        Mock Get-CimInstance {
            @([pscustomobject]@{ Name = 'Spooler'; DisplayName = 'Print Spooler' }, [pscustomobject]@{ Name = $script:SoftName; DisplayName = 'Print Spooler' })
        } -ParameterFilter { $ClassName -eq 'Win32_Service' }
        $t = Get-PlServiceTable
        $t.Count | Should -Be 2
        $t.ContainsKey('SPOOLER') | Should -BeTrue
        $t.ContainsKey($script:SoftName.ToUpperInvariant()) | Should -BeTrue
    }

    It 'splits a path at its last separator whatever follows it' {
        $mark = [string][char]0x301
        $script:Folders = @('C:\Start')
        Mock Get-PlStartupFolders { @($script:Folders) }
        Get-PlStartupFileRefusal -Path ('C:\Start\' + $mark + 'x.lnk') | Should -BeNullOrEmpty
        Get-PlStartupFileRefusal -Path ('C:\Start\sub\' + $mark + 'x.lnk') | Should -Match 'not directly inside a Startup folder'
        $r = Resolve-PlRegPath -Path ('HKLM\' + $mark + 'Key\Sub')
        $r.Hive | Should -BeExactly 'HKLM'
        $r.SubKey | Should -BeExactly ($mark + 'Key\Sub')
    }

    It 'does not take a consumer for one of Windows because its name reads the same' {
        Test-PlWmiBenign -Class 'NTEventLogEventConsumer' -Name 'SCM Event Log Consumer' | Should -BeTrue
        Test-PlWmiBenign -Class 'ntEventLogEventConsumer' -Name 'scm event log consumer' | Should -BeTrue
        Test-PlWmiBenign -Class 'NTEventLogEventConsumer' -Name ('SCM Event' + [string][char]0xAD + ' Log Consumer') | Should -BeFalse
        Test-PlWmiBenign -Class 'CommandLineEventConsumer' -Name 'SCM Event Log Consumer' | Should -BeFalse
        Test-PlWmiBenign -Class 'NTEventLogEventConsumer' -Name 'SCM Event Log Consumer' -Namespace 'root\default' | Should -BeFalse -Because 'Windows registers it in root\subscription only'
    }
}

Describe 'A registry change that Windows refuses says whose key it is (1.24.0)' {
    BeforeAll {
        # A key of the tests under HKCU whose permissions let this account only read it, as Windows makes
        # Printers\DriverRanking for Administrators on Windows 11 26H2. The owner is this account, so the tests
        # can give the permissions back and remove the key.
        $script:RefusedSub = 'Software\PalisadeTest-' + [guid]::NewGuid().ToString('N')
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($script:RefusedSub)
        $k.SetValue('Value', 0, [Microsoft.Win32.RegistryValueKind]::DWord)
        $acl = New-Object System.Security.AccessControl.RegistrySecurity
        $acl.SetOwner($me)
        $acl.SetAccessRuleProtection($true, $false)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($me, [System.Security.AccessControl.RegistryRights]::ReadKey, [System.Security.AccessControl.AccessControlType]::Allow)))
        $k.SetAccessControl($acl)
        $k.Close()
        $script:RefusedOwner = $me.Translate([System.Security.Principal.NTAccount]).Value
    }
    AfterAll {
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($script:RefusedSub, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::ChangePermissions)
        if ($null -ne $k) {
            $acl = New-Object System.Security.AccessControl.RegistrySecurity
            $acl.SetAccessRuleProtection($true, $false)
            $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($me, [System.Security.AccessControl.RegistryRights]::FullControl, [System.Security.AccessControl.InheritanceFlags]::ContainerInherit, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow)))
            $k.SetAccessControl($acl)
            $k.Close()
            [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($script:RefusedSub, $false)
        }
    }

    It 'fails the change, names the key and its owner, and leaves the value as it was' {
        Reset-TestEnv -Name 'refused'
        $path = 'HKCU\' + $script:RefusedSub
        $target = [pscustomobject]@{ kind = 'Registry'; path = $path; name = 'Value'; type = 'DWord' }
        $before = Get-PlTargetState $target
        $before.Data | Should -Be 0
        $item = New-PlPlanItem -Target $target -Before $before -Desired ([pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 1 }) -Action 'Harden' -CheckId 'NET-WPRANK' -Title 'A refused change' -Source 'test'
        $s = Invoke-PlPlan -Items @($item) -Label 'refused'
        $s.Failed | Should -Be 1
        $item.Status | Should -BeExactly 'Failed'
        $item.Message | Should -BeLike ('*Windows refused it: {0} belongs to {1}, and its permissions do not let this account change it.' -f $path, $script:RefusedOwner)
        $item.Message | Should -Not -BeLike '*Group Policy*' -Because 'the key is not a policy key of SYSTEM'
        (Get-PlTargetState $target).Data | Should -Be 0
    }

    It 'names the key a new subkey would be made in, as the write is refused there' {
        $o = Get-PlRegKeyOwner -Path ('HKCU\' + $script:RefusedSub + '\NoSuchKey\Deeper')
        $o.Path | Should -BeExactly ('HKCU\' + $script:RefusedSub)
        $o.Name | Should -BeExactly $script:RefusedOwner
        $o.Sid | Should -BeExactly ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    }

    It 'says that Group Policy can still set a policy value in a key of SYSTEM, and only then' {
        $k = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\DriverRanking'
        Mock Get-PlRegKeyOwner { [pscustomobject]@{ Path = $k; Sid = 'S-1-5-18'; Name = 'NT AUTHORITY\SYSTEM' } }
        Get-PlRegRefusedHint -Path $k | Should -BeExactly ('Windows refused it: {0} belongs to NT AUTHORITY\SYSTEM, and its permissions do not let this account change it. Group Policy can still set it, as Windows applies Group Policy as SYSTEM.' -f $k)
        Mock Get-PlRegKeyOwner { [pscustomobject]@{ Path = $k; Sid = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'; Name = 'NT SERVICE\TrustedInstaller' } }
        Get-PlRegRefusedHint -Path $k | Should -Not -BeLike '*Group Policy*'
        Mock Get-PlRegKeyOwner { $null }
        Get-PlRegRefusedHint -Path $k | Should -BeExactly ''
    }

    It 'adds nothing to a failure that is not a refusal' {
        Reset-TestEnv -Name 'other'
        $target = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\PalisadeTest'; name = 'Value'; type = 'DWord' }
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 0 } }
        Mock Set-PlTargetState { throw 'The disk is full.' }
        Mock Get-PlRegRefusedHint { 'must not be asked' }
        $item = New-PlPlanItem -Target $target -Before ([pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 0 }) -Desired ([pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 1 }) -Action 'Harden' -CheckId 'NET-WPRANK' -Title 'x' -Source 'test'
        $s = Invoke-PlPlan -Items @($item) -Label 'other'
        $s.Failed | Should -Be 1
        $item.Message | Should -BeExactly 'The disk is full.'
        Should -Invoke Get-PlRegRefusedHint -Times 0 -Exactly
    }
}