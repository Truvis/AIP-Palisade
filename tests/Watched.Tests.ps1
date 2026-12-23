#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0'; MaximumVersion = '5.999.999' }
<#
    Startup locations that a stock Windows leaves empty or with one known content, network providers, and
    scheduled tasks hidden from Task Scheduler (src/60_inventory.ps1: Get-PlWatchedItems,
    Get-PlNetworkProviderItems, Get-PlHiddenTaskItems).

    tests/asep_harness.py is the Python port of these collectors. It runs them over a corpus of small
    registries whose verdicts were labelled by hand (positives of the kind the cited reporting describes,
    what a stock Windows and ordinary software leave behind, and the same written in other ways), and writes
    tests/asep_corpus.json with every item the port produced. The first part of this suite replays each case
    against the real collectors: the registry and the signatures are the ones of the case, everything else
    is the engine. It compares the items field for field, the score included.

    The second part holds what the corpus cannot: the paths with characters that no file name can have
    (R-77: on Windows PowerShell one such autostart value stopped the collector that read it), the task
    definition reader, and the plan of the two actions.

        python3 tools/build.py
        Invoke-Pester -Path ./tests/Watched.Tests.ps1 -Output Detailed
#>

BeforeDiscovery {
    $script:WatchedCases = @((Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'asep_corpus.json') | ConvertFrom-Json).cases | ForEach-Object { @{ label = [string]$_.label; cls = [string]$_.cls } })
}

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:RepoRoot 'dist/Palisade.ps1') -EngineOnly
    Initialize-PlState
    $script:Corpus = ConvertFrom-PlJson -Json (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'asep_corpus.json'))
    $script:FakeKeys = @()
    $script:FakeSigs = $null
    $script:FakeTasks = @{}

    function Set-TestOs {
        <# A fixed computer, so planning reads nothing from the machine the tests run on. #>
        Initialize-PlState
        $script:Pl.IsAdmin = $true
        $script:Pl.Os = [pscustomobject]@{
            ComputerName = 'TESTPC'; Build = 26100; Ubr = 1000; DisplayVersion = '24H2'; EditionId = 'Enterprise'; Family = 'Enterprise'
            Caption = 'Test'; ProductType = 1; Arch = 'AMD64'; DomainJoined = $false; Domain = ''; EntraJoined = $false
            MdmEnrolled = $false; ConsoleUser = ''; CurrentUser = 'TESTPC\admin'; CurrentUserSid = 'S-1-5-21-11-22-33-1001'
            RemoteDesktop = $false; RemotePS = $false; IsAdmin = $true; PSVersion = '5.1'; PSEdition = 'Desktop'; LastBoot = $null; Release = $null
        }
    }

    function Set-FakeWorld {
        <# Loads the registry, signatures and task definitions of one corpus case. #>
        param($Case)
        $keys = New-Object System.Collections.Generic.List[object]
        foreach ($k in @($Case.reg) + @(Get-PlField $Case 'regExtra' @())) {
            if ($null -eq $k) { continue }
            $vals = New-Object System.Collections.Generic.List[object]
            foreach ($v in @($k.values)) {
                # The readers this stands for end a text at its first NUL (1.33.0).
                $data = $v[2]
                if ($data -is [string]) { $data = $data.Split([char]0)[0] }
                $vals.Add([pscustomobject]@{ Name = [string]$v[0]; Type = [string]$v[1]; Data = $data })
            }
            $keys.Add([pscustomobject]@{ Key = [string]$k.key; Values = $vals })
        }
        $gen = Get-PlField $Case 'gen'
        if ($null -ne $gen) {
            $vals = New-Object System.Collections.Generic.List[object]
            for ($i = 0; $i -lt [int]$gen.count; $i++) { $vals.Add([pscustomobject]@{ Name = ('v{0:D4}' -f $i); Type = 'String'; Data = [string]$gen.data }) }
            $keys.Add([pscustomobject]@{ Key = [string]$gen.key; Values = $vals })
        }
        $script:FakeKeys = $keys.ToArray()
        $script:FakeSigs = $Case.sigs
        $script:FakeTasks = @{}
        foreach ($t in @($Case.tasks)) { $script:FakeTasks[[string]$t[0]] = [string]$t[1] }
        Initialize-PlState
        $script:Pl.IsAdmin = [bool]$Case.admin
        $script:Pl.InvErrors = @{}
    }

    function Get-FakeValues {
        param([string]$Path)
        foreach ($k in $script:FakeKeys) {
            if ([string]::Equals($k.Key, $Path, [StringComparison]::OrdinalIgnoreCase)) { foreach ($v in $k.Values) { $v } }
        }
    }

    function Get-FakeSubKeys {
        param([string]$Path)
        $prefix = $Path + '\'
        $seen = @{}
        foreach ($k in $script:FakeKeys) {
            if ($k.Key.Length -gt $prefix.Length -and $k.Key.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
                $seg = $k.Key.Substring($prefix.Length).Split('\')[0]
                if (-not $seen.ContainsKey($seg.ToLowerInvariant())) { $seen[$seg.ToLowerInvariant()] = $true; $seg }
            }
        }
    }

    function Test-FakeKey {
        param([string]$Path)
        foreach ($k in $script:FakeKeys) {
            if ([string]::Equals($k.Key, $Path, [StringComparison]::OrdinalIgnoreCase) -or $k.Key.StartsWith($Path + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
        }
        return $false
    }

    function Get-FakeState {
        param([string]$Path, [string]$Name)
        foreach ($v in @(Get-FakeValues -Path $Path)) {
            if ([string]::Equals([string]$v.Name, $Name, [StringComparison]::OrdinalIgnoreCase)) { return [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = $v.Type; Data = $v.Data } }
        }
        return [pscustomobject]@{ Exists = $false; KeyExists = (Test-FakeKey -Path $Path); Type = $null; Data = $null }
    }

    function Get-FakeValue {
        param([string]$Path, [string]$Name, $Default)
        $st = Get-FakeState -Path $Path -Name $Name
        if (-not $st.Exists) { return $Default }
        if ($st.Type -eq 'ExpandString') { return (Expand-PlEnv ([string]$st.Data)) }
        return $st.Data
    }

    function Get-FakeSig {
        param([string]$Path)
        $none = [pscustomobject]@{ Origin = 'Missing'; Signer = ''; Status = 'Missing'; Company = '' }
        # A file on another computer is not opened, so nothing is known about it.
        if (Test-PlNetworkPath -Path $Path) { return [pscustomobject]@{ Origin = 'Unknown'; Signer = ''; Status = 'NotOpened'; Company = '' } }
        if (-not (Test-PlPathChars -Path $Path) -or $Path -notmatch '^(?:[A-Za-z]:|[\\/])') { return $none }
        # Get-PlSignatureInfo does not open a file on another computer, and says so.
        if (Test-PlNetworkPath -Path $Path) { return [pscustomobject]@{ Origin = 'Unknown'; Signer = ''; Status = 'NotOpened'; Company = '' } }
        $s = Get-PlField $script:FakeSigs (Get-PlLeafName -Path $Path).ToLowerInvariant()
        if ($null -eq $s) { return $none }
        return [pscustomobject]@{ Origin = [string]$s[0]; Signer = [string]$s[1]; Status = 'Valid'; Company = [string]$s[2] }
    }

    function Get-WatchedDiff {
        <# The differences between the items the collectors produced and the items of the corpus case, as text. #>
        param($Got, $Want)
        $bad = New-Object System.Collections.Generic.List[string]
        $g = @($Got); $w = @($Want)
        if ($g.Count -ne $w.Count) { $bad.Add(('{0} items, the model has {1}: [{2}] against [{3}]' -f $g.Count, $w.Count, (($g | ForEach-Object { $_.Name }) -join '; '), (($w | ForEach-Object { $_.Name }) -join '; '))); return $bad }
        for ($i = 0; $i -lt $w.Count; $i++) {
            foreach ($f in @('Kind', 'Name', 'Location', 'Command', 'State', 'Severity', 'FindingText', 'ActionText', 'Origin', 'PathClass')) {
                if ([string]$g[$i].$f -cne [string]$w[$i].$f) { $bad.Add(('{0}: {1} is [{2}], the model has [{3}]' -f $w[$i].Name, $f, [string]$g[$i].$f, [string]$w[$i].$f)) }
            }
            if ([int]$g[$i].Score -ne [int]$w[$i].Score) { $bad.Add(('{0}: score {1}, the model has {2} (reasons: {3})' -f $w[$i].Name, $g[$i].Score, $w[$i].Score, $g[$i].Reasons)) }
            if ([bool]$g[$i].NonDefault -ne [bool]$w[$i].NonDefault) { $bad.Add(('{0}: NonDefault {1}, the model has {2}' -f $w[$i].Name, $g[$i].NonDefault, $w[$i].NonDefault)) }
            $wa = $w[$i].Action
            $ga = @($g[$i].Actions)
            if ($null -eq $wa) { if ($ga.Count -ne 0) { $bad.Add(('{0}: offers an action, the model has none' -f $w[$i].Name)) } }
            elseif ($ga.Count -ne 1) { $bad.Add(('{0}: {1} actions, the model has 1' -f $w[$i].Name, $ga.Count)) }
            else {
                $a = $ga[0]
                if ([string]$a.Target.path -cne [string]$wa.Path -or [string]$a.Target.name -cne [string]$wa.Name) { $bad.Add(('{0}: the action is on {1} [{2}], the model has {3} [{4}]' -f $w[$i].Name, $a.Target.path, $a.Target.name, $wa.Path, $wa.Name)) }
                if ([bool]$a.Desired.Exists -ne [bool]$wa.Exists) { $bad.Add(('{0}: the action leaves the value existing = {1}, the model has {2}' -f $w[$i].Name, [bool]$a.Desired.Exists, [bool]$wa.Exists)) }
                if ([bool]$wa.Exists -and [string]$a.Desired.Data -cne [string]$wa.Data) { $bad.Add(('{0}: the action writes [{1}], the model has [{2}]' -f $w[$i].Name, $a.Desired.Data, $wa.Data)) }
                if ([string]$a.CheckId -cne [string]$wa.CheckId) { $bad.Add(('{0}: the action is recorded under {1}, the model has {2}' -f $w[$i].Name, $a.CheckId, $wa.CheckId)) }
                if (-not (Test-PlInvAllowed -Path ([string]$a.Target.path) -Name ([string]$a.Target.name))) { $bad.Add(('{0}: the journal allowlist refuses its action' -f $w[$i].Name)) }
            }
        }
        return $bad
    }
}

Describe 'Watched startup locations agree with the model, item for item' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeEach {
        Mock Get-PlRegValues { Get-FakeValues -Path $Path }
        Mock Get-PlRegSubKeyNames { Get-FakeSubKeys -Path $Path }
        Mock Get-PlRegState { Get-FakeState -Path $Path -Name $Name }
        Mock Get-PlRegValue { Get-FakeValue -Path $Path -Name $Name -Default $Default }
        Mock Test-PlRegKey { Test-FakeKey -Path $Path }
        Mock Get-PlSignatureInfo { Get-FakeSig -Path $Path }
        # The corpus names files that exist on any Windows: their real signatures are not wanted here.
        Mock Invoke-PlSignaturePrefetch { return }
        Mock Get-PlTaskFileCommand { [string]$script:FakeTasks[$TaskPath] }
    }

    It 'has the corpus the harness wrote' {
        @($script:Corpus.cases).Count | Should -BeGreaterThan 80
        @($script:Corpus.cases | Where-Object { $_.cls -eq 'positive' }).Count | Should -BeGreaterThan 25
        @($script:Corpus.cases | Where-Object { $_.cls -eq 'negative' }).Count | Should -BeGreaterThan 25
    }

    It '<cls>: <label>' -ForEach $script:WatchedCases {
        $case = @($script:Corpus.cases | Where-Object { [string]$_.label -ceq $label })[0]
        $case | Should -Not -BeNullOrEmpty
        Set-FakeWorld -Case $case
        $got = @(Get-PlWatchedItems) + @(Get-PlNetworkProviderItems) + @(Get-PlHiddenTaskItems)
        $errs = @($script:Pl.InvErrors.Keys | Sort-Object)
        ($errs -join ',') | Should -Be (@($case.errors) -join ',') -Because 'a part that was not read marks its checks'
        if ($null -ne (Get-PlField $case 'gen')) {
            $got.Count | Should -Be ([int]$case.count) -Because 'no more than the limit is read'
            @($got | Where-Object { $_.FindingText -ne 'PERS-ASEP' -or $_.Severity -ne 'Medium' }).Count | Should -Be 0
            return
        }
        $bad = @(Get-WatchedDiff -Got $got -Want $case.items)
        ($bad -join "`n") | Should -BeNullOrEmpty
    }

    It 'flags every positive case and no negative one' {
        # Independent of the item comparison: read from the labels of the corpus alone.
        foreach ($case in @($script:Corpus.cases)) {
            if ($null -ne (Get-PlField $case 'gen')) { continue }
            $flagged = @($case.items | Where-Object { [string]$_.FindingText })
            if ([string]$case.cls -eq 'positive') { $flagged.Count | Should -BeGreaterThan 0 -Because $case.label }
            if ([string]$case.cls -in @('negative', 'gap')) { $flagged.Count | Should -Be 0 -Because $case.label }
        }
    }
}

Describe 'The rule of a watched location' {
    BeforeAll {
        $script:Rows = @{}
        foreach ($e in @((Get-PlRules).asep)) { $script:Rows[[string]$e.id] = $e }
    }

    It 'trust "<Id>": origin <Origin>, score <Score>, class <Class> gives <Sev>' -ForEach @(
        @{ Id = 'logonscript'; Origin = 'Windows'; Score = 0; Class = 'System'; Sev = 'High' }
        @{ Id = 'screensaver'; Origin = 'Windows'; Score = 0; Class = 'System'; Sev = '' }
        @{ Id = 'screensaver'; Origin = 'Windows'; Score = 15; Class = 'System'; Sev = 'Medium' }
        @{ Id = 'screensaver'; Origin = 'ThirdParty'; Score = 0; Class = 'ProgramFiles'; Sev = 'Medium' }
        @{ Id = 'screensaver'; Origin = 'Unsigned'; Score = 40; Class = 'UserAppData'; Sev = 'High' }
        @{ Id = 'screensaver'; Origin = 'Missing'; Score = 10; Class = 'System'; Sev = '' }
        @{ Id = 'screensaver'; Origin = 'Missing'; Score = 10; Class = 'Other'; Sev = 'Medium' }
        @{ Id = 'activesetup'; Origin = 'ThirdParty'; Score = 0; Class = 'ProgramFiles'; Sev = '' }
        @{ Id = 'activesetup'; Origin = 'ThirdParty'; Score = 14; Class = 'ProgramFiles'; Sev = '' }
        @{ Id = 'activesetup'; Origin = 'Unknown'; Score = 0; Class = 'Unknown'; Sev = 'Medium' }
        @{ Id = 'dotnetprofiler'; Origin = 'ThirdParty'; Score = 0; Class = 'ProgramFiles'; Sev = 'Low' }
        @{ Id = 'dotnetprofiler'; Origin = 'Windows'; Score = 0; Class = 'System'; Sev = '' }
        @{ Id = 'dotnetprofiler'; Origin = 'Unsigned'; Score = 25; Class = 'ProgramFiles'; Sev = 'High' }
        @{ Id = 'netprovider'; Origin = 'Windows'; Score = 0; Class = 'System'; Sev = '' }
        @{ Id = 'netprovider'; Origin = 'Invalid'; Score = 50; Class = 'System'; Sev = 'High' }
    ) {
        $writable = (@((Get-PlRules).userWritableClasses) -contains $Class)
        $v = Get-PlWatchedVerdict -Entry $script:Rows[$Id] -Origin $Origin -Score $Score -PathClass $Class -Writable $writable
        [bool]$v.Flag | Should -Be ([bool]$Sev)
        [string]$v.Severity | Should -Be $Sev
    }

    It 'does not accept a Windows program that loads an unsigned file' {
        $row = $script:Rows['activesetup']
        (Get-PlWatchedVerdict -Entry $row -Origin 'Windows' -Score 10 -PathClass 'System' -PayloadOrigin 'Windows' -PayloadClass 'System').Flag | Should -BeFalse
        (Get-PlWatchedVerdict -Entry $row -Origin 'Windows' -Score 10 -PathClass 'System' -PayloadOrigin 'Unsigned' -PayloadClass 'ProgramFiles').Flag | Should -BeTrue
        (Get-PlWatchedVerdict -Entry $row -Origin 'Windows' -Score 10 -PathClass 'System' -PayloadOrigin 'Missing' -PayloadClass 'ProgramFiles').Flag | Should -BeFalse
        (Get-PlWatchedVerdict -Entry $row -Origin 'Windows' -Score 10 -PathClass 'System' -PayloadOrigin 'Missing' -PayloadClass 'UserPublic').Flag | Should -BeTrue
        (Get-PlWatchedVerdict -Entry $script:Rows['screensaver'] -Origin 'Windows' -Score 10 -PathClass 'System' -PayloadOrigin 'ThirdParty' -PayloadClass 'ProgramFiles').Flag | Should -BeTrue
    }

    It 'lists a profiler class that is not registered without flagging it' {
        $v = Get-PlWatchedVerdict -Entry $script:Rows['dotnetprofilerclass'] -HasTarget $false
        $v.Flag | Should -BeFalse
        $v.Why | Should -Match 'not registered'
    }

    It 'every value a row can change is one the journal allowlist accepts, and the others are not' {
        foreach ($e in @((Get-PlRules).asep)) {
            if ([string]$e.act -notin @('remove', 'reset')) { continue }
            foreach ($key in @($e.keys)) {
                $path = [string]$key
                if ([string]$e.mode -in @('subkeys', 'subvalues')) { $path += '\Sample' }
                if ([string]$e.mode -eq 'subsubkeys') {
                    $path += '\Sample'
                    if ([string](Get-PlField $e 'mid' '')) { $path += '\' + [string]$e.mid }
                    $path += '\Sample2'
                }
                $names = @($e.names | ForEach-Object { [string]$_ })
                if ($names.Count -eq 0) { $names = @('Sample') }
                foreach ($n in $names) { Test-PlInvAllowed -Path $path -Name $n | Should -BeTrue -Because ('{0} [{1}]' -f $path, $n) }
            }
        }
        Test-PlInvAllowed -Path 'HKCU\Environment' -Name 'Path' | Should -BeFalse
        Test-PlInvAllowed -Path 'HKCU\Environment' -Name 'TEMP' | Should -BeFalse
        Test-PlInvAllowed -Path 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name 'UserInitMprLogonScript' | Should -BeFalse
        Test-PlInvAllowed -Path 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name 'Desktop' | Should -BeFalse
        Test-PlInvAllowed -Path 'HKCU\Control Panel\Desktop' -Name 'Wallpaper' | Should -BeFalse
        Test-PlInvAllowed -Path 'HKCU\Software\Classes\txtfile\shell\open\command' -Name '' | Should -BeFalse
        Test-PlInvAllowed -Path 'HKCU\Software\Classes\ActivatableClasses\Package\P\Server\App' -Name 'DebugPath' | Should -BeFalse
    }

    It 'is fed to the checks that report it' {
        @($script:PlInvFeeds['Persistence']) | Should -Contain 'PERS-ASEP'
        @($script:PlInvFeeds['Persistence']) | Should -Contain 'PERS-WINLOGON'
        @($script:PlInvFeeds['Tasks']) | Should -Contain 'PERS-TASKS'
        $c = Get-PlCheckById 'PERS-ASEP'
        $c | Should -Not -BeNullOrEmpty
        [string]$c.eval | Should -Be 'Test-PlInventoryFinding'
        [string]$c.stage | Should -Be 'Post'
        (Get-PlActionEffects -Label 'Reset to the default folder') | Should -Match 'Startup folder'
    }

    It 'resolves a class id, a class id without braces and a ProgID, and nothing else' {
        Mock Get-PlRegValue {
            if ($Path -eq 'HKCU\Software\Classes\My.Profiler\CLSID') { return '{11111111-2222-3333-4444-555555555555}' }
            if ($Path -eq 'HKLM\SOFTWARE\Classes\Bad.Profiler\CLSID') { return 'not a class id' }
            return $Default
        }
        Resolve-PlClassId -Text '{09108e71-974c-4010-89cb-acf471ae9e2c}' | Should -Be '{09108e71-974c-4010-89cb-acf471ae9e2c}'
        Resolve-PlClassId -Text ' "09108e71-974c-4010-89cb-acf471ae9e2c" ' | Should -Be '09108e71-974c-4010-89cb-acf471ae9e2c'
        Resolve-PlClassId -Text 'My.Profiler' | Should -Be '{11111111-2222-3333-4444-555555555555}'
        Resolve-PlClassId -Text 'Bad.Profiler' | Should -Be ''
        Resolve-PlClassId -Text 'Unknown.Profiler' | Should -Be ''
        Resolve-PlClassId -Text 'CLSID\{x}\..\..' | Should -Be '' -Because 'a name with a backslash would read another key'
        Resolve-PlClassId -Text '' | Should -Be ''
    }
}

Describe 'Paths with characters that no file name can have (R-77)' {
    It 'tells such a path from an ordinary one: <Path>' -ForEach @(
        @{ Path = 'C:\Windows\System32\cmd.exe'; Ok = $true }
        @{ Path = 'C:\Program Files (x86)\a b\c.exe'; Ok = $true }
        @{ Path = 'C:\Users\Public\a|b.exe'; Ok = $false }
        @{ Path = 'C:\Users\Public\a<b>.exe'; Ok = $false }
        @{ Path = '"C:\Program Files\x"'; Ok = $false }
        @{ Path = ''; Ok = $false }
    ) {
        Test-PlPathChars -Path $Path | Should -Be $Ok
    }

    It 'does not accept a control character either' {
        Test-PlPathChars -Path ('C:\a' + [char]9 + 'b.exe') | Should -BeFalse
        Test-PlPathChars -Path ('C:\a' + [char]0 + 'b.exe') | Should -BeFalse
        Test-PlPathChars -Path ('C:\a' + [char]31 + 'b.exe') | Should -BeFalse
        Test-PlPathChars -Path ('C:\a' + [char]32 + 'b.exe') | Should -BeTrue
    }

    It 'takes the file name of any path without throwing' {
        Get-PlLeafName -Path 'C:\Windows\System32\cmd.exe' | Should -Be 'cmd.exe'
        Get-PlLeafName -Path 'C:/x/y.dll' | Should -Be 'y.dll'
        Get-PlLeafName -Path 'C:y.exe' | Should -Be 'y.exe'
        Get-PlLeafName -Path 'cmd.exe|more.com' | Should -Be 'cmd.exe|more.com'
        Get-PlLeafName -Path 'C:\Users\Public\a|b<c>".exe' | Should -Be 'a|b<c>".exe'
        Get-PlLeafName -Path 'C:\folder\' | Should -Be ''
        Get-PlLeafName -Path '' | Should -Be ''
    }

    It 'answers "not on disk" for such a path instead of stopping' {
        { Test-PlOnDisk -Path 'C:\Users\Public\a|b.exe' } | Should -Not -Throw
        Test-PlOnDisk -Path 'C:\Users\Public\a|b.exe' | Should -BeFalse
        Test-PlOnDisk -Path '"C:\Windows"' -Container | Should -BeFalse
        Test-PlOnDisk -Path '' | Should -BeFalse
        Test-PlOnDisk -Path $PSCommandPath | Should -BeTrue
        Test-PlOnDisk -Path $PSScriptRoot -Container | Should -BeTrue
        Test-PlOnDisk -Path $PSScriptRoot | Should -BeFalse -Because 'a folder is not a file'
    }

    It 'gives <Path> no signature key and no resolved path, without throwing' -ForEach @(
        @{ Path = 'C:\Users\Public\a|b.exe' }
        @{ Path = 'C:\Users\Public\a<b>.exe' }
        @{ Path = 'cmd.exe|more.com' }
        @{ Path = 'C:\a"b.exe' }
    ) {
        { Get-PlSigKey -Path $Path } | Should -Not -Throw
        Get-PlSigKey -Path $Path | Should -BeNullOrEmpty
        (Get-PlSignatureInfo -Path $Path).Origin | Should -BeIn @('Missing', 'Unknown')
        { Resolve-PlBarePath -Path $Path } | Should -Not -Throw
        Resolve-PlBarePath -Path $Path | Should -Be $Path
    }

    It 'scores an autostart entry whose command is <Command> instead of stopping the collector' -Skip:($env:OS -ne 'Windows_NT') -ForEach @(
        @{ Command = 'C:\Users\Public\a|b.exe' }
        @{ Command = 'cmd.exe|more.com /x' }
        @{ Command = 'C:\Users\Public\a<b>.exe -run' }
        @{ Command = 'rundll32.exe "C:\Users\Public\x|y.dll",Start' }
        @{ Command = 'C:\Program Files\My App\a|b.exe -k' }
    ) {
        $exe = Resolve-PlBarePath (Get-PlExecutablePath -Command $Command)
        $it = New-PlInvItem -Kind 'Autorun' -Name 'hostile' -Path $exe -Command $Command -Location 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
        { Measure-PlInvItem -Item $it -Persistence } | Should -Not -Throw
        { Add-PlWritableChecks -Item $it -Exe $exe -CheckId 'PRIV-TASKACL' -What 'Privileged task' } | Should -Not -Throw
        { [void](Complete-PlInvItem $it) } | Should -Not -Throw
        $it.Severity | Should -Not -BeNullOrEmpty
    }

    It 'still knows a program in System32 by its bare name' -Skip:($env:OS -ne 'Windows_NT') {
        Resolve-PlBarePath -Path 'cmd.exe' | Should -Match '(?i)\\system32\\cmd\.exe$'
        Resolve-PlBarePath -Path 'cmd' | Should -Match '(?i)\\system32\\cmd\.exe$'
        Resolve-PlBarePath -Path 'no-such-program-xyz.exe' | Should -Be 'no-such-program-xyz.exe'
    }
}

Describe 'Tasks hidden from Task Scheduler' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    It 'reads the program and the arguments of a task definition file' {
        $root = Join-Path ([System.IO.Path]::GetTempPath()) ('pl-tasks-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $root 'Vendor') -Force | Out-Null
        try {
            $xml = '<?xml version="1.0" encoding="UTF-16"?><Task><Actions Context="Author"><Exec><Command>C:\Windows\Temp\upd.exe</Command><Arguments>-s &quot;a b&quot; &amp; more</Arguments></Exec></Actions></Task>'
            [System.IO.File]::WriteAllText((Join-Path $root 'WinUpdate'), $xml, [System.Text.Encoding]::Unicode)
            [System.IO.File]::WriteAllText((Join-Path $root 'Vendor/NoArgs'), '<Task><Actions><Exec><Command>"C:\Program Files\V\v.exe"</Command></Exec></Actions></Task>', [System.Text.Encoding]::Unicode)
            [System.IO.File]::WriteAllText((Join-Path $root 'ComOnly'), '<Task><Actions><ComHandler><ClassId>{A}</ClassId></ComHandler></Actions></Task>', [System.Text.Encoding]::Unicode)
            Get-PlTaskFileCommand -TaskPath '\WinUpdate' -Root $root | Should -Be '"C:\Windows\Temp\upd.exe" -s "a b" & more'
            Get-PlTaskFileCommand -TaskPath '\Vendor\NoArgs' -Root $root | Should -Be '"C:\Program Files\V\v.exe"'
            Get-PlTaskFileCommand -TaskPath '\ComOnly' -Root $root | Should -Be ''
            Get-PlTaskFileCommand -TaskPath '\Missing' -Root $root | Should -Be ''
        }
        finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'does not leave the task folder for <TaskPath>' -ForEach @(
        @{ TaskPath = '\..\..\win.ini' }
        @{ TaskPath = '\Vendor\..\..\x' }
        @{ TaskPath = '\a|b' }
        @{ TaskPath = '\C:\x' }
        @{ TaskPath = '\.\x' }
    ) {
        Mock Join-Path { throw 'the path must be refused before it is built' }
        Get-PlTaskFileCommand -TaskPath $TaskPath -Root 'C:\Windows\System32\Tasks' | Should -Be ''
    }
}

Describe 'The actions of a watched item' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeEach {
        Set-TestOs
        $script:State = @{}
        Mock Get-PlRegState {
            $k = ($Path + '|' + $Name).ToLowerInvariant()
            if ($script:State.ContainsKey($k)) { return $script:State[$k] }
            return [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null }
        }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Unsigned'; Signer = ''; Status = 'NotSigned'; Company = '' } }
    }

    It 'plans the removal of a logon script value, with the value saved for a restore' {
        $row = @((Get-PlRules).asep | Where-Object { $_.id -eq 'logonscript' })[0]
        $data = 'C:\Users\Public\l.bat'
        $script:State['hkcu\environment|userinitmprlogonscript'] = [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'String'; Data = $data }
        $it = New-PlWatchedItem -Entry $row -Key 'HKCU\Environment' -Name 'UserInitMprLogonScript' -Type 'String' -Data $data
        $it.FindingText | Should -Be 'PERS-ASEP'
        $it.ActionText | Should -Be 'Remove value'
        $plan = @(New-PlActionPlan -Actions @($it.Actions) -Source 'Inventory')
        $plan.Count | Should -Be 1
        $plan[0].Include | Should -BeTrue
        [bool]$plan[0].After.Exists | Should -BeFalse
        [string]$plan[0].Before.Data | Should -Be $data
        [bool]$plan[0].Reversible | Should -BeTrue
        $plan[0].SideEffects | Should -Be (Get-PlActionEffects -Label 'Remove value')
    }

    It 'plans the reset of a moved Startup folder to the value Windows ships' {
        $row = @((Get-PlRules).asep | Where-Object { $_.id -eq 'userstartup' })[0]
        $key = [string]@($row.keys)[0]
        $script:State[($key + '|startup').ToLowerInvariant()] = [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'ExpandString'; Data = 'C:\Users\Public\Startup' }
        $it = New-PlWatchedItem -Entry $row -Key $key -Name 'Startup' -Type 'ExpandString' -Data 'C:\Users\Public\Startup'
        $it.ActionText | Should -Be 'Reset to the default folder'
        $plan = @(New-PlActionPlan -Actions @($it.Actions) -Source 'Inventory')
        $plan[0].Include | Should -BeTrue
        [string]$plan[0].After.Type | Should -Be 'ExpandString'
        [string]$plan[0].After.Data | Should -Be '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
        # What the reset writes is content the same row reads as the default.
        New-PlWatchedItem -Entry $row -Key $key -Name 'Startup' -Type 'ExpandString' -Data ([string]$plan[0].After.Data) | Should -BeNullOrEmpty
    }

    It 'offers no action where the row says how the entry is removed instead' {
        foreach ($id in @('appshim', 'winlogonnotify', 'netprovider', 'userstartuplegacy')) {
            $row = @((Get-PlRules).asep | Where-Object { $_.id -eq $id })[0]
            $key = [string]@($row.keys)[0] + '\Sample'
            $it = New-PlWatchedItem -Entry $row -Key $key -Name ([string]@($row.names)[0]) -Type 'String' -Data 'C:\Users\Public\x.dll' -Suffix 'Sample'
            @($it.Actions).Count | Should -Be 0 -Because $id
            $it.Detail | Should -Be ([string]$row.note) -Because $id
        }
    }
}

Describe 'The readers behind the rows added in 1.10.0' {
    It 'takes the DLL path out of a Winsock catalog entry, and nothing out of other data' {
        $bytes = [byte[]](@([System.Text.Encoding]::ASCII.GetBytes('%SystemRoot%\system32\mswsock.dll')) + @(0, 1, 2, 3, 0, 0))
        ConvertFrom-PlPackedPath -Type 'Binary' -Data ([Convert]::ToBase64String($bytes)) | Should -Be '%SystemRoot%\system32\mswsock.dll'
        ConvertFrom-PlPackedPath -Type 'Binary' -Data ([Convert]::ToBase64String([byte[]](1..40))) | Should -Be '' -Because 'data that does not begin with a path is not judged on a guess'
        ConvertFrom-PlPackedPath -Type 'String' -Data 'C:\x.dll' | Should -Be ''
        ConvertFrom-PlPackedPath -Type 'Binary' -Data 'not base64 !!' | Should -Be ''
        ConvertFrom-PlPackedPath -Type 'Binary' -Data '' | Should -Be ''
    }

    It 'splits a list value into its elements, each once, and no more than 1,000' {
        (@(Split-PlWatchedList -Data 'credssp.dll, evil.dll,CREDSSP.DLL, ' -Separators ', ') -join '|') | Should -Be 'credssp.dll|evil.dll'
        (@(Split-PlWatchedList -Data @('a.dll', 'b.dll,c.dll') -Separators ',') -join '|') | Should -Be 'a.dll|b.dll|c.dll'
        @(Split-PlWatchedList -Data '' -Separators ',').Count | Should -Be 0
        @(Split-PlWatchedList -Data ((1..100 | ForEach-Object { 'd{0}.dll' -f $_ }) -join ',') -Separators ',').Count | Should -Be 100
        @(Split-PlWatchedList -Data ((1..1100 | ForEach-Object { 'd{0}.dll' -f $_ }) -join ',') -Separators ',').Count | Should -Be 1000
    }

    It 'does not flag a Microsoft-signed program in the user profile on where it lies alone' {
        $w = Get-PlPathWeight -Class 'UserAppData'
        $w | Should -BeGreaterThan 0
        Test-PlStockUserProgram -Item ([pscustomobject]@{ PathClass = 'UserAppData'; Origin = 'Microsoft'; Score = $w }) | Should -BeTrue
        Test-PlStockUserProgram -Item ([pscustomobject]@{ PathClass = 'UserAppData'; Origin = 'Windows'; Score = $w }) | Should -BeTrue
        Test-PlStockUserProgram -Item ([pscustomobject]@{ PathClass = 'UserAppData'; Origin = 'ThirdParty'; Score = $w }) | Should -BeFalse -Because 'software of other publishers stays a review item'
        Test-PlStockUserProgram -Item ([pscustomobject]@{ PathClass = 'UserAppData'; Origin = 'Microsoft'; Score = ($w + 10) }) | Should -BeFalse -Because 'a second reason, such as a script host, keeps the flag'
        Test-PlStockUserProgram -Item ([pscustomobject]@{ PathClass = 'UserPublic'; Origin = 'Microsoft'; Score = 25 }) | Should -BeFalse
        Test-PlStockUserProgram -Item ([pscustomobject]@{ PathClass = 'UserAppData'; Origin = 'Unsigned'; Score = 40 }) | Should -BeFalse
    }

    It 'has a row for every category that Autoruns lists, and no two rows that read one value' {
        $ids = @((Get-PlRules).asep | ForEach-Object { [string]$_.id })
        foreach ($id in @('gpscripts', 'shellhandlers', 'bootverify', 'classcmd-machine', 'knowndlls', 'credprovider', 'servicefailure', 'winsocklsp', 'winsocknsp',
                'printprovider', 'lsaextension', 'securityproviders', 'drivers32', 'officeaddins', 'sipdll')) { $ids | Should -Contain $id }
        $ids.Count | Should -Be @($ids | Select-Object -Unique).Count
        @((Get-PlRules).asepExtra).Count | Should -BeGreaterThan 10
    }
}

Describe 'Reading the new kinds of location' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeEach {
        Mock Get-PlRegValues { Get-FakeValues -Path $Path }
        Mock Get-PlRegSubKeyNames { Get-FakeSubKeys -Path $Path }
        Mock Get-PlRegState { Get-FakeState -Path $Path -Name $Name }
        Mock Get-PlRegValue { Get-FakeValue -Path $Path -Name $Name -Default $Default }
        Mock Test-PlRegKey { Test-FakeKey -Path $Path }
        Mock Get-PlSignatureInfo { Get-FakeSig -Path $Path }
        # The corpus names files that exist on any Windows: their real signatures are not wanted here.
        Mock Invoke-PlSignaturePrefetch { return }
    }

    It 'reads the scripts of every policy object: two levels below the key' {
        $case = ConvertFrom-PlJson -Json '{"admin":true,"sigs":{},"tasks":[],"reg":[
            {"key":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\Scripts\\Startup\\0","values":[["GPO-ID","String","LocalGPO"]]},
            {"key":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\Scripts\\Startup\\0\\0","values":[["Script","String","a.cmd"]]},
            {"key":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\Scripts\\Startup\\0\\1","values":[["Script","String","b.cmd"]]},
            {"key":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\Scripts\\Startup\\1\\0","values":[["Script","String","c.cmd"]]}]}'
        Set-FakeWorld -Case $case
        $row = @((Get-PlRules).asep | Where-Object { [string]$_.id -eq 'gpscripts' })[0]
        $pl = Get-PlWatchedPlaces -Entry $row -Key 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\Startup'
        [bool]$pl.Over | Should -BeFalse
        (@($pl.Places | ForEach-Object { [string]$_[1] }) -join '|') | Should -Be '0\0|0\1|1\0'
        $got = @(Get-PlWatchedItems | Where-Object { $_.Name -like 'Group Policy script*' })
        $got.Count | Should -Be 3
        @($got | Where-Object { $_.FindingText -ne 'PERS-ASEP' }).Count | Should -Be 0
    }

    It 'names a shell handler by its default value when that is a class id, and by the name of its key when not' {
        $case = ConvertFrom-PlJson -Json '{"admin":true,"sigs":{},"tasks":[],"reg":[
            {"key":"HKLM\\SOFTWARE\\Classes\\Drive\\shellex\\ContextMenuHandlers\\ByValue","values":[["","String","{11111111-2222-3333-4444-555555555501}"]]},
            {"key":"HKLM\\SOFTWARE\\Classes\\Drive\\shellex\\ContextMenuHandlers\\{11111111-2222-3333-4444-555555555502}","values":[["","String","a text"]]}]}'
        Set-FakeWorld -Case $case
        $row = @((Get-PlRules).asep | Where-Object { [string]$_.id -eq 'shellhandlers' })[0]
        $base = 'HKLM\SOFTWARE\Classes\Drive\shellex\ContextMenuHandlers'
        $a = @(Get-PlWatchedContent -Entry $row -Path ($base + '\ByValue') -Tail 'ByValue')
        $a.Count | Should -Be 1
        [string]$a[0].Data | Should -Be '{11111111-2222-3333-4444-555555555501}'
        $b = @(Get-PlWatchedContent -Entry $row -Path ($base + '\{11111111-2222-3333-4444-555555555502}') -Tail '{11111111-2222-3333-4444-555555555502}')
        [string]$b[0].Data | Should -Be '{11111111-2222-3333-4444-555555555502}'
        [string]$b[0].Suffix | Should -Be '{11111111-2222-3333-4444-555555555502}'
    }

    It 'records the raw content of the startup locations for a snapshot, what ships with Windows included' {
        $case = ConvertFrom-PlJson -Json '{"admin":true,"sigs":{},"tasks":[],"reg":[
            {"key":"HKCU\\Volatile Environment","values":[["USERPROFILE","String","C:\\Users\\alice"]]},
            {"key":"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon","values":[["Shell","String","explorer.exe"],["Userinit","String","C:\\Windows\\system32\\userinit.exe,"],["AutoRestartShell","DWord",1]]},
            {"key":"HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run","values":[["OneDrive","String","\"C:\\Users\\Alice\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe\" /background"]]},
            {"key":"HKLM\\SYSTEM\\CurrentControlSet\\Control\\NetworkProvider\\Order","values":[["ProviderOrder","String","RDPNP,LanmanWorkstation,webclient"]]},
            {"key":"HKLM\\SYSTEM\\CurrentControlSet\\Control\\SafeBoot","values":[["AlternateShell","String","cmd.exe"]]},
            {"key":"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs","values":[["kernel32","String","kernel32.dll"],["DllDirectory","ExpandString","%SystemRoot%\\system32"]]}]}'
        Set-FakeWorld -Case $case
        $r = Get-PlStartupEntries
        $by = @{}
        foreach ($e in $r.Entries) { $by[[string]$e.Key] = [string]$e.Value }
        $by['StartupKey|HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|Shell'] | Should -Be 'explorer.exe'
        $by['StartupKey|HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|Userinit'] | Should -Be 'C:\Windows\system32\userinit.exe,'
        $by.ContainsKey('StartupKey|HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|AutoRestartShell') | Should -BeFalse -Because 'only the values that start something are recorded'
        $by['StartupKey|HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run|OneDrive'] | Should -Be '"%USERPROFILE%\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background'
        $by['StartupKey|HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order|ProviderOrder'] | Should -Be 'RDPNP,LanmanWorkstation,webclient'
        $by['StartupKey|HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot|AlternateShell'] | Should -Be 'cmd.exe' -Because 'a default value is content of the baseline too'
        $by['StartupKey|HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs|kernel32'] | Should -Be 'kernel32.dll'
        $by.ContainsKey('StartupKey|HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs|DllDirectory') | Should -BeFalse
        $r.Over.Count | Should -Be 0
    }
}

Describe 'Startup areas of a reference snapshot' {
    It 'writes the profile folder as a variable, wherever and however it is spelled' {
        ConvertTo-PlProfileNeutral -Text '"C:\Users\Alice\a.exe" c:\users\alice\b' -ProfilePath 'C:\Users\alice' | Should -Be '"%USERPROFILE%\a.exe" %USERPROFILE%\b'
        ConvertTo-PlProfileNeutral -Text 'C:\Users\alice\a.exe' -ProfilePath '' | Should -Be 'C:\Users\alice\a.exe'
        ConvertTo-PlProfileNeutral -Text 'C:\x' -ProfilePath 'C:\' | Should -Be 'C:\x' -Because 'a path that short is not a profile folder'
        ConvertTo-PlProfileNeutral -Text '' -ProfilePath 'C:\Users\alice' | Should -Be ''
    }

    It 'writes a value as one line, and binary data by its size only' {
        ConvertTo-PlStartupText -Type 'MultiString' -Data @('a.dll', 'b.dll') | Should -Be 'a.dll | b.dll'
        ConvertTo-PlStartupText -Type 'DWord' -Data 1 | Should -Be '1'
        ConvertTo-PlStartupText -Type 'Binary' -Data 'AAECAwQF' | Should -Match '^\(binary, '
        ConvertTo-PlStartupText -Type 'Binary' -Data '%SystemRoot%\system32\mswsock.dll' | Should -Be '%SystemRoot%\system32\mswsock.dll' -Because 'a catalog entry arrives decoded'
        ConvertTo-PlStartupText -Type 'String' -Data $null | Should -Be ''
    }

    It 'leaves the startup areas out of a comparison with a reference that an older version saved' {
        $old = [pscustomobject]@{ format = 1; entries = @() }
        $skip = Get-PlSnapshotSkip -Reference $old -Unread @()
        $skip.ContainsKey('StartupKey') | Should -BeTrue
        $skip.ContainsKey('StartupItem') | Should -BeTrue
        [string]$skip['StartupKey'] | Should -Match 'older Palisade'
        $skip.ContainsKey('Service') | Should -BeFalse -Because 'every snapshot holds the areas of the first format'
        $new = [pscustomobject]@{ format = 1; areas = @($script:PlSnapshotAreas); entries = @() }
        (Get-PlSnapshotSkip -Reference $new -Unread @()).Count | Should -Be 0
        # An entry of a startup area that only this PC has is a difference against a new reference and no row against an old one.
        $cur = @([pscustomobject]@{ Area = 'StartupKey'; Key = 'STARTUPKEY|HKCU\X|RUN'; Label = 'Run key'; Value = 'C:\Users\Public\a.exe'; CheckId = '' })
        @(Compare-PlSnapshot -Reference $new -Entries $cur).Count | Should -Be 1
        @(Compare-PlSnapshot -Reference $old -Entries $cur).Count | Should -Be 0
        # The EventLog area of 1.11.0 is missing from such a reference too, and comes first in the list.
        (Get-PlDriftSummary -Reference $old -Rows @()) | Should -Match 'NOT COMPARED: EventLog \(not recorded in the reference[^;)]*\); StartupItem \(not recorded in the reference'
    }

    It 'keeps one entry for each action of a task, makes a per-user service name neutral, and reports a collector that fails' {
        Initialize-PlState
        Mock Get-PlRegValue { 'C:\Users\alice' } -ParameterFilter { $Path -eq 'HKCU\Volatile Environment' }
        Mock Get-PlInvServices { [pscustomobject]@{ Kind = 'Service'; Name = 'Sync (OneSyncSvc_1a2b3)'; Location = 'HKLM\SYSTEM\CurrentControlSet\Services\OneSyncSvc_1a2b3'; Command = 'C:\Windows\system32\svchost.exe -k UnistackSvcGroup'; Path = 'C:\Windows\System32\APHostService.dll'; Origin = 'Windows'; State = 'Auto / Running' } }
        Mock Get-PlInvDrivers { throw 'driver list not available' }
        Mock Get-PlInvTasks {
            [pscustomobject]@{ Kind = 'Task'; Name = '\Vendor\Update'; Location = '\Vendor\Update'; Command = 'C:\Program Files\Vendor\u.exe /a'; Path = 'C:\Program Files\Vendor\u.exe'; Origin = 'ThirdParty'; State = 'Ready' }
            [pscustomobject]@{ Kind = 'Task'; Name = '\Vendor\Update'; Location = '\Vendor\Update'; Command = 'C:\Program Files\Vendor\u.exe /b'; Path = 'C:\Program Files\Vendor\u.exe'; Origin = 'ThirdParty'; State = 'Ready' }
        }
        Mock Get-PlInvAutoruns {
            [pscustomobject]@{ Kind = 'Autorun'; Name = 'OneDrive'; Location = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Command = 'x'; Path = 'x'; Origin = 'Microsoft'; State = 'Enabled' }
            [pscustomobject]@{ Kind = 'Autorun'; Name = 'tool.lnk'; Location = 'C:\Users\alice\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'; Command = '"C:\Users\alice\tool.exe"'; Path = 'C:\Users\alice\tool.exe'; Origin = 'Unsigned'; State = 'Startup folder' }
        }
        Mock Get-PlInvPersistence {
            [pscustomobject]@{ Kind = 'WMI'; Name = 'CommandLineEventConsumer Upd'; Location = 'root\subscription'; Command = 'cmd.exe /c x'; Path = ''; Origin = ''; State = '' }
            [pscustomobject]@{ Kind = 'Persistence'; Name = 'Logon script'; Location = 'HKCU\Environment [UserInitMprLogonScript]'; Command = 'a.bat'; Path = 'a.bat'; Origin = 'Unknown'; State = '' }
        }
        $r = Get-PlStartupItemEntries
        $keys = @($r.Entries | ForEach-Object { [string]$_.Key })
        $keys | Should -Contain 'StartupItem|Service|HKLM\SYSTEM\CurrentControlSet\Services\OneSyncSvc_*|'
        $keys | Should -Contain 'StartupItem|Task|\Vendor\Update|'
        $keys | Should -Contain 'StartupItem|Task|\Vendor\Update||#2'
        $keys | Should -Contain 'StartupItem|Autorun|%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup|tool.lnk'
        $keys | Should -Contain 'StartupItem|WMI|root\subscription|CommandLineEventConsumer Upd'
        $keys.Count | Should -Be 5 -Because 'a Run value and a watched registry value are recorded as registry content, not here'
        [string](@($r.Entries | Where-Object { $_.Key -like '*tool.lnk' })[0].Value) | Should -Be '"%USERPROFILE%\tool.exe" [Unsigned]'
        [string](@($r.Entries | Where-Object { $_.Key -like '*OneSyncSvc*' })[0].Value) | Should -Be 'C:\Windows\system32\svchost.exe -k UnistackSvcGroup -> C:\Windows\System32\APHostService.dll [Windows]'
        @($r.Failed).Count | Should -Be 1
        [string]$r.Failed[0] | Should -Match '^Get-PlInvDrivers: driver list not available'
    }
}
