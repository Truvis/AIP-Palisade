#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0'; MaximumVersion = '5.999.999' }
<#
    Pester 5 tests for Palisade's engine. Build first (python3 tools/build.py), then:
        Invoke-Pester -Path ./tests/Palisade.Tests.ps1 -Output Detailed
    Pure tests run anywhere PowerShell runs (Windows PowerShell 5.1, pwsh on Windows/Linux/macOS).
    Tests tagged 'Windows' read live system state (read-only) and are skipped elsewhere.
    No test changes system settings.
#>

# Pester 5 evaluates -ForEach data during discovery, before any BeforeAll runs, so the corpus
# must be loaded here as well (in 1.0 it was only loaded in BeforeAll and the corpus tests
# silently expanded to zero cases).
BeforeDiscovery {
    $script:Corpus = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'corpus.json') | ConvertFrom-Json
    $script:Elevated = ($env:OS -eq 'Windows_NT') -and ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:RepoRoot 'dist/Palisade.ps1') -EngineOnly
    Initialize-PlState
    $script:Corpus = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'corpus.json') | ConvertFrom-Json
    $script:OnWindows = ($env:OS -eq 'Windows_NT')
    # Windows-only cmdlets do not exist in PowerShell 7 on Linux or macOS, and Pester can only mock commands that
    # exist: stand-ins let the mocked tests run there too (they throw if a test forgets its mock).
    if (-not (Get-Command -Name 'Get-WinEvent' -ErrorAction SilentlyContinue)) {
        function script:Get-WinEvent {
            [CmdletBinding()]
            param([string[]]$ListLog)
            throw 'Get-WinEvent is Windows only.'
        }
    }
    if (-not (Get-Command -Name 'Get-CimInstance' -ErrorAction SilentlyContinue)) {
        function script:Get-CimInstance {
            [CmdletBinding()]
            param([string]$Namespace, [string]$ClassName, [string]$Filter, [uint32]$OperationTimeoutSec)
            throw 'CIM is Windows only.'
        }
    }
    if (-not (Get-Command -Name 'Invoke-CimMethod' -ErrorAction SilentlyContinue)) {
        function script:Invoke-CimMethod {
            [CmdletBinding()]
            param($InputObject, [string]$Namespace, [string]$ClassName, [string]$MethodName, [hashtable]$Arguments, [uint32]$OperationTimeoutSec)
            throw 'CIM is Windows only.'
        }
    }
}

Describe 'Catalog' {
    It 'loads and has unique check ids' {
        $c = Get-PlCatalog
        @($c.checks).Count | Should -BeGreaterThan 150
        $ids = @($c.checks | ForEach-Object { $_.id })
        ($ids | Select-Object -Unique).Count | Should -Be $ids.Count
    }
    It 'every evaluator / hook function it names exists' {
        $names = foreach ($c in @((Get-PlCatalog).checks)) {
            foreach ($k in @('eval', 'runtimeFn', 'targetsFn')) { if ($c.$k) { $c.$k } }
            if ($c.applies -and $c.applies.requiresFn) { $c.applies.requiresFn }
            foreach ($t in @($c.targets)) { if ($t -and $t.fn) { $t.fn }; if ($t -and $t.unsetFn) { $t.unsetFn } }
        }
        foreach ($n in @($names | Select-Object -Unique)) { Get-Command -Name $n -CommandType Function -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty -Because $n }
    }
    It 'every check maps to ATT&CK and has a recommendation and references' {
        foreach ($c in @((Get-PlCatalog).checks)) {
            $c.recText | Should -Not -BeNullOrEmpty -Because $c.id
            @($c.refs).Count | Should -BeGreaterThan 0 -Because $c.id
            foreach ($a in @($c.attack)) { $a | Should -Match '^T\d{4}(\.\d{3})?$' -Because $c.id }
        }
    }
    It 'exports the risk catalog as Markdown and CSV' {
        $md = Export-PlCatalog -Format Markdown
        foreach ($c in @((Get-PlCatalog).checks)) { $md | Should -Match ([regex]::Escape('### ' + $c.id + ' ')) }
        $csv = Join-Path $TestDrive 'cat.csv'
        Export-PlCatalog -Format Csv -Path $csv
        @(Import-Csv -LiteralPath $csv).Count | Should -Be @((Get-PlCatalog).checks).Count
    }
}

Describe 'Heuristics corpus (same cases as tests/test_rules.py)' {
    It 'loaded every corpus case at discovery time' {
        @($script:Corpus.commands).Count | Should -BeGreaterThan 40
        @($script:Corpus.paths).Count | Should -BeGreaterThan 10
    }
    It 'command line: <label>' -ForEach @($script:Corpus.commands | ForEach-Object { @{ label = $_.label; cmd = $_.cmd; expect = @($_.expect) } }) {
        $hits = @(Get-PlArgHits -Command $cmd | ForEach-Object { $_.id } | Sort-Object)
        ($hits -join ',') | Should -Be ((@($expect) | Sort-Object) -join ',')
    }
    It 'path class: <path>' -ForEach @($script:Corpus.paths | ForEach-Object { @{ path = $_.path; cls = $_.cls } }) {
        Get-PlPathClass -Path $path | Should -Be $cls
    }
    It 'remote access tool: <text>' -ForEach @($script:Corpus.rmm | ForEach-Object { @{ text = $_.text; expect = $_.expect } }) {
        $m = Get-PlRmmMatch -Text $text
        if ($null -eq $expect) { $m | Should -BeNullOrEmpty } else { $m.name | Should -Be $expect }
    }
    It 'weak policy: <key>\<name>' -ForEach @($script:Corpus.policies | ForEach-Object { @{ key = $_.key; name = $_.name; value = $_.value; expect = [bool]$_.expect } }) {
        ($null -ne (Test-PlPolicyWeak -Key $key -Name $name -Value $value)) | Should -Be $expect
    }
    It 'inventory action allowlist: <path> [<name>]' -ForEach @($script:Corpus.invAllow | ForEach-Object { @{ path = $_.path; name = $_.name; expect = [bool]$_.expect } }) {
        Test-PlInvAllowed -Path $path -Name $name | Should -Be $expect
    }
    It 'obfuscated variant: <label>' -ForEach @($script:Corpus.variants | ForEach-Object { @{ label = $_.label; cmd = $_.cmd; expect = @($_.expect); mode = [string]$_.mode } }) {
        # Generated by tests/make_variants.py: a variant fires every rule its original fires (exact for clean cases).
        $hits = @(Get-PlArgHits -Command $cmd | ForEach-Object { $_.id } | Sort-Object -Unique)
        if ($mode -eq 'exact') { ($hits -join ',') | Should -Be ((@($expect) | Sort-Object) -join ',') }
        else { foreach ($e in @($expect)) { $hits | Should -Contain $e } }
    }
    It 'normalizes Unicode dashes, carets and empty quotes' {
        $cmd = 'p^ow^er^shell ' + [char]0x2013 + 'e""nc AAAA'
        ConvertTo-PlNormalizedCommand -Text $cmd | Should -Be 'powershell -enc AAAA'
    }
}

Describe 'Command line parsing' {
    It 'executable of <cmd>' -ForEach @(
        @{ cmd = '"C:\Program Files\App\app.exe" --x'; exp = 'C:\Program Files\App\app.exe' }
        @{ cmd = 'C:\Program Files\My App\svc.exe -k'; exp = 'C:\Program Files\My App\svc.exe' }
        @{ cmd = 'rundll32.exe C:\Users\a\x.dll,Start'; exp = 'rundll32.exe' }
        @{ cmd = '\??\C:\drv\x.sys'; exp = 'C:\drv\x.sys' }
        @{ cmd = 'C:\WINDOWS\system32\svchost.exe -k netsvcs -p'; exp = 'C:\WINDOWS\system32\svchost.exe' }
    ) {
        Get-PlExecutablePath -Command $cmd | Should -Be $exp
    }
    It 'unquoted service path detection' {
        Test-PlUnquotedPath -ImagePath 'C:\Program Files\My App\svc.exe -k' | Should -BeTrue
        Test-PlUnquotedPath -ImagePath '"C:\Program Files\My App\svc.exe" -k' | Should -BeFalse
        Test-PlUnquotedPath -ImagePath 'C:\WINDOWS\system32\svchost.exe -k netsvcs' | Should -BeFalse
    }
    It 'finds the payload of a LOLBin command line' {
        Get-PlPayloadPath -Command 'rundll32.exe C:\Users\a\AppData\Local\Temp\x.dll,Start' | Should -Be 'C:\Users\a\AppData\Local\Temp\x.dll'
        Get-PlPayloadPath -Command 'mshta.exe "C:\Users\Public\a b.hta"' | Should -Be 'C:\Users\Public\a b.hta'
        Get-PlPayloadPath -Command 'cmd.exe /c echo hi' | Should -Be ''
    }
}

Describe 'Scoring' {
    It 'maps scores to severity bands' {
        Get-PlSeverityFromScore -Score 0 | Should -Be 'Info'
        Get-PlSeverityFromScore -Score 15 | Should -Be 'Low'
        Get-PlSeverityFromScore -Score 35 | Should -Be 'Medium'
        Get-PlSeverityFromScore -Score 60 | Should -Be 'High'
    }
    It 'a minimum severity wins over a low score' {
        $i = New-PlInvItem -Kind 'Test' -Name 'x'
        Add-PlReason $i 5 'minor'
        Set-PlInvMinSeverity $i 'High' 'explicit'
        [void](Complete-PlInvItem $i)
        $i.Severity | Should -Be 'High'
        $i.Reasons | Should -Match 'minor \[\+5\]; explicit'
    }
    It 'posture score weights severity and counts Warn as half' {
        $r = @(
            [pscustomobject]@{ Status = 'Pass'; Severity = 'High' },
            [pscustomobject]@{ Status = 'Fail'; Severity = 'High' },
            [pscustomobject]@{ Status = 'Warn'; Severity = 'Low' },
            [pscustomobject]@{ Status = 'N/A'; Severity = 'Critical' }
        )
        Get-PlPostureScore -Results $r | Should -Be ([int][Math]::Round(100 * 6.5 / 13))
    }
}

Describe 'Parsers' {
    It 'auditpol backup CSV' {
        $lines = @(
            'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value',
            'PC,System,Process Creation,{0cce922b-69ae-11d9-bed3-505054503030},Success,,1',
            'PC,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3',
            'PC,,Option:CrashOnAuditFail,,Disabled,,0'
        )
        $t = ConvertFrom-PlAuditCsv -Lines $lines
        $t['{0CCE922B-69AE-11D9-BED3-505054503030}'] | Should -Be 1
        $t['{0CCE9215-69AE-11D9-BED3-505054503030}'] | Should -Be 3
        $t.Count | Should -Be 2
    }
    It 'secedit INF export' {
        $t = ConvertFrom-PlInf -Lines @('[Unicode]', 'Unicode=yes', '[System Access]', 'LSAAnonymousNameLookup = 0', '; comment', '[Privilege Rights]', 'SeDebugPrivilege = *S-1-5-32-544')
        $t['System Access']['LSAAnonymousNameLookup'] | Should -Be '0'
        $t['Privilege Rights']['SeDebugPrivilege'] | Should -Be '*S-1-5-32-544'
    }
    It 'hosts file entries' {
        $e = @(ConvertFrom-PlHosts -Lines @('# comment', '127.0.0.1 localhost', '0.0.0.0 update.microsoft.com # blocked', ''))
        $e.Count | Should -Be 2
        $e[1].Address | Should -Be '0.0.0.0'
        $e[1].Names | Should -Contain 'update.microsoft.com'
    }
    It 'privilege lists keep SIDs' {
        @(ConvertFrom-PlPrivilegeList -Value '*S-1-5-32-544,*S-1-5-19') | Should -Be @('S-1-5-32-544', 'S-1-5-19')
    }
    It 'Kerberos AES-only encryption mask' {
        Test-PlKerbAesOnly -Value 24 | Should -BeTrue
        Test-PlKerbAesOnly -Value 2147483640 | Should -BeTrue
        Test-PlKerbAesOnly -Value 28 | Should -BeFalse
        Test-PlKerbAesOnly -Value 0 | Should -BeFalse
    }
}

Describe 'State comparison and desired state' {
    It 'DWORD values compare as unsigned 32-bit' {
        $t = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\X'; name = 'V'; type = 'DWord' }
        $a = [pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = -1 }
        $b = [pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 4294967295 }
        Test-PlStateEqual -Target $t -A $a -B $b | Should -BeTrue
    }
    It 'string values compare case-sensitively; absent equals absent' {
        $t = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\X'; name = 'V'; type = 'String' }
        Test-PlStateEqual -Target $t -A ([pscustomobject]@{ Exists = $true; Type = 'String'; Data = 'A' }) -B ([pscustomobject]@{ Exists = $true; Type = 'String'; Data = 'a' }) | Should -BeFalse
        Test-PlStateEqual -Target $t -A ([pscustomobject]@{ Exists = $false }) -B ([pscustomobject]@{ Exists = $false }) | Should -BeTrue
    }
    It 'Windows default for a policy value with no default is "not set"' {
        $t = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\Policies\X'; name = 'V'; type = 'DWord'; rec = 1; def = $null; eff = 0; cmp = 'eq' }
        $d = Get-PlDesiredState -Target $t -Mode Default
        $d.Exists | Should -BeFalse
        (Get-PlDesiredState -Target $t -Mode Recommended).Data | Should -Be 1
        Get-PlDesiredState -Target $t -Mode Off | Should -BeNullOrEmpty
    }
    It 'pass/fail uses the effective value when the policy is absent' {
        $t = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\Policies\X'; name = 'V'; type = 'DWord'; rec = 1; def = $null; eff = 0; cmp = 'eq' }
        Test-PlTargetPass -Target $t -State ([pscustomobject]@{ Exists = $false }) | Should -Be 'Fail'
        Test-PlTargetPass -Target $t -State ([pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 1 }) | Should -Be 'Pass'
        $t2 = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\Policies\X'; name = 'V'; type = 'DWord'; rec = 1; eff = 1; cmp = 'eq' }
        Test-PlTargetPass -Target $t2 -State ([pscustomobject]@{ Exists = $false }) | Should -Be 'Pass'
    }
}

Describe 'Change journal' {
    BeforeAll {
        function New-TestEntry {
            param([int]$N)
            [ordered]@{ v = 1; id = ('{0:D8}-0000-0000-0000-000000000000' -f $N); batch = 'b1'; time = ('2026-01-01T00:00:{0:D2}Z' -f $N); kind = 'Registry'; key = 'K'; result = 'Applied'; before = @{ Exists = $false }; after = @{ Exists = $true; Type = 'DWord'; Data = $N } }
        }
    }
    It 'chains entries with SHA-256 and verifies them' {
        $p = Join-Path $TestDrive 'j1.jsonl'
        1..3 | ForEach-Object { [void](Add-PlJournalEntry -Entry (New-TestEntry $_) -Path $p) }
        $r = Test-PlJournalText -Lines (Get-Content -LiteralPath $p)
        $r.ChainOk | Should -BeTrue
        $r.Count | Should -Be 3
        @($r.Records | Where-Object { -not $_.Trusted }).Count | Should -Be 0
    }
    It 'detects an edited entry and distrusts everything from that line on' {
        $p = Join-Path $TestDrive 'j2.jsonl'
        1..4 | ForEach-Object { [void](Add-PlJournalEntry -Entry (New-TestEntry $_) -Path $p) }
        $lines = Get-Content -LiteralPath $p
        $lines[1] = $lines[1].Replace('"Data":2', '"Data":7')
        $r = Test-PlJournalText -Lines $lines
        $r.ChainOk | Should -BeFalse
        $r.FirstBadLine | Should -Be 2
        @($r.Records | Where-Object { $_.Trusted }).Count | Should -Be 1
    }
    It 'detects a deleted line' {
        $p = Join-Path $TestDrive 'j3.jsonl'
        1..3 | ForEach-Object { [void](Add-PlJournalEntry -Entry (New-TestEntry $_) -Path $p) }
        $lines = @(Get-Content -LiteralPath $p)
        $r = Test-PlJournalText -Lines @($lines[0], $lines[2])
        $r.ChainOk | Should -BeFalse
        $r.FirstBadLine | Should -Be 2
    }
    It 'exports a slice as a new, valid chain' {
        $p = Join-Path $TestDrive 'j4.jsonl'
        1..5 | ForEach-Object { [void](Add-PlJournalEntry -Entry (New-TestEntry $_) -Path $p) }
        $all = Test-PlJournalText -Lines (Get-Content -LiteralPath $p)
        $slice = Join-Path $TestDrive 'slice.jsonl'
        Export-PlJournalSlice -Records @($all.Records[2], $all.Records[4]) -Path $slice
        $r = Test-PlJournalText -Lines (Get-Content -LiteralPath $slice)
        $r.ChainOk | Should -BeTrue
        $r.Count | Should -Be 2
    }
    It 'detects reordered lines' {
        $p = Join-Path $TestDrive 'j6.jsonl'
        1..3 | ForEach-Object { [void](Add-PlJournalEntry -Entry (New-TestEntry $_) -Path $p) }
        $lines = @(Get-Content -LiteralPath $p)
        $r = Test-PlJournalText -Lines @($lines[0], $lines[2], $lines[1])
        $r.ChainOk | Should -BeFalse
        $r.FirstBadLine | Should -Be 2
    }
    It 'detects an inserted line that copies a valid entry but not the chain' {
        $p = Join-Path $TestDrive 'j7.jsonl'
        1..3 | ForEach-Object { [void](Add-PlJournalEntry -Entry (New-TestEntry $_) -Path $p) }
        $lines = @(Get-Content -LiteralPath $p)
        $r = Test-PlJournalText -Lines @($lines[0], $lines[1], $lines[1], $lines[2])
        $r.ChainOk | Should -BeFalse
        $r.FirstBadLine | Should -Be 3
        @($r.Records | Where-Object { $_.Trusted }).Count | Should -Be 2
    }
    It 'treats a garbage line as a break but keeps blank lines harmless' {
        $p = Join-Path $TestDrive 'j8.jsonl'
        1..2 | ForEach-Object { [void](Add-PlJournalEntry -Entry (New-TestEntry $_) -Path $p) }
        $lines = @(Get-Content -LiteralPath $p)
        (Test-PlJournalText -Lines @('', $lines[0], '   ', $lines[1], '')).ChainOk | Should -BeTrue
        $r = Test-PlJournalText -Lines @($lines[0], 'not json', $lines[1])
        $r.ChainOk | Should -BeFalse
        $r.FirstBadLine | Should -Be 2
    }
    It 'cannot detect a removed tail (documented limit of a hash chain without a signature)' {
        $p = Join-Path $TestDrive 'j9.jsonl'
        1..3 | ForEach-Object { [void](Add-PlJournalEntry -Entry (New-TestEntry $_) -Path $p) }
        $lines = @(Get-Content -LiteralPath $p)
        $r = Test-PlJournalText -Lines @($lines[0], $lines[1])
        $r.ChainOk | Should -BeTrue
        $r.Count | Should -Be 2
    }
    It 'keeps entry field order (ordered dictionary is not flattened)' {
        $p = Join-Path $TestDrive 'j5.jsonl'
        [void](Add-PlJournalEntry -Entry (New-TestEntry 1) -Path $p)
        (Get-Content -LiteralPath $p -First 1) | Should -Match '"entry":\{"v":1,"id":'
    }
}

Describe 'Restore / replay plans from journal files' {
    BeforeAll {
        $script:CatTarget = @((Get-PlCatalog).checks | ForEach-Object { @($_.targets) } | Where-Object { $_ -and $_.kind -eq 'Registry' -and -not $_.readonly -and -not $_.sensitive -and $_.path -like 'HKLM\*' }) | Select-Object -First 1
        function New-Rec {
            param($Target, $Before, $After, [bool]$Trusted = $true, [bool]$Reversible = $true, [string]$Result = 'Applied', [string]$Action = 'Harden')
            $e = [ordered]@{ v = 1; id = [guid]::NewGuid().ToString(); batch = 'b'; time = '2026-01-01T00:00:00Z'; computer = 'PC1'; action = $Action; kind = 'Registry'; key = (Get-PlTargetKey $Target); location = 'x'; target = $Target; before = $Before; after = $After; result = $Result; reversible = $Reversible; changed = $true }
            $json = ConvertTo-Json -InputObject $e -Depth 8 -Compress
            [pscustomobject]@{ Line = 1; Trusted = $Trusted; Entry = (ConvertFrom-Json -InputObject $json); Hash = '' }
        }
    }
    BeforeEach {
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 5 } }
    }
    It 'restores a catalog setting to its BEFORE value' {
        $rec = New-Rec -Target $script:CatTarget -Before @{ Exists = $true; Type = 'DWord'; Data = 0 } -After @{ Exists = $true; Type = 'DWord'; Data = 1 }
        $p = @(New-PlPlanFromJournal -Records @($rec) -Mode Restore)
        $p.Count | Should -Be 1
        $p[0].Include | Should -BeTrue
        $p[0].After.Data | Should -Be 0
    }
    It 'says a restore lifts what a hardening protected against, and only undoes a change that hardened nothing' {
        $b = @{ Exists = $true; Type = 'DWord'; Data = 0 }; $a = @{ Exists = $true; Type = 'DWord'; Data = 1 }
        $h = @(New-PlPlanFromJournal -Records @((New-Rec -Target $script:CatTarget -Before $b -After $a)) -Mode Restore)[0]
        $h.SideEffects | Should -BeLike 'Writes back the value recorded before the change, so whatever that change protected against applies again.*'
        foreach ($act in @('Default', 'Off', 'Restore', 'Replay')) {
            $rec = New-Rec -Target $script:CatTarget -Before $b -After $a -Action $act
            $d = @(New-PlPlanFromJournal -Records @($rec) -Mode Restore)[0]
            $d.SideEffects | Should -BeLike 'Writes back the value recorded before the change, which undoes it.*' -Because $act
            $d.SideEffects | Should -Not -BeLike '*side effects go away*' -Because $act
            $row = [pscustomobject]@{ Record = $rec; Trusted = $true; Before = '0'; After = '1'; Location = 'x' }
            (@(Get-PlEntryCommands -Row $row) | Where-Object { $_.Id -eq 'Restore' }).Explain | Should -BeLike 'Writes back 0 to x. That undoes the change.*' -Because $act
        }
        $row = [pscustomobject]@{ Record = (New-Rec -Target $script:CatTarget -Before $b -After $a); Trusted = $true; Before = '0'; After = '1'; Location = 'x' }
        (@(Get-PlEntryCommands -Row $row) | Where-Object { $_.Id -eq 'Restore' }).Explain | Should -BeLike 'Writes back 0 to x. Whatever the change protected against applies again.*'
    }
    It 'replays the AFTER value' {
        $rec = New-Rec -Target $script:CatTarget -Before @{ Exists = $true; Type = 'DWord'; Data = 0 } -After @{ Exists = $true; Type = 'DWord'; Data = 1 }
        $p = @(New-PlPlanFromJournal -Records @($rec) -Mode Replay)
        $p[0].After.Data | Should -Be 1
    }
    It 'blocks registry values that Palisade does not manage unless overridden' {
        $evil = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; name = 'Notify'; type = 'String' }
        $rec = New-Rec -Target $evil -Before @{ Exists = $true; Type = 'String'; Data = 'evil.dll' } -After @{ Exists = $false }
        $p = @(New-PlPlanFromJournal -Records @($rec) -Mode Restore)
        $p[0].Include | Should -BeFalse
        $p[0].Note | Should -Match '^Blocked'
        $p[0].Blocked | Should -BeTrue
        Test-PlItemApplicable $p[0] | Should -BeFalse
        # -AllowUntrusted marks the override but the entry still starts unticked, as documented (R-38)
        $o = @(New-PlPlanFromJournal -Records @($rec) -Mode Restore -AllowUntrusted)
        $o[0].Include | Should -BeFalse
        $o[0].Override | Should -BeTrue
        $o[0].Note | Should -Match '^OVERRIDE'
        Test-PlItemApplicable $o[0] | Should -BeTrue
        Test-PlItemBulkSelectable $o[0] | Should -BeFalse
    }
    It 'marks redacted and unwritable entries as not applicable, so nothing can tick or apply them (R-37)' {
        $rec = New-Rec -Target $script:CatTarget -Before @{ Exists = $true; Type = 'DWord'; Data = '<redacted>' } -After @{ Exists = $true; Type = 'DWord'; Data = 1 }
        $p = @(New-PlPlanFromJournal -Records @($rec) -Mode Restore)
        $p[0].Note | Should -Be 'Value was redacted in the journal'
        $p[0].CanApply | Should -BeFalse
        Test-PlItemApplicable $p[0] | Should -BeFalse
        Test-PlItemBulkSelectable $p[0] | Should -BeFalse
        $sel = Select-PlPlanItems -Items $p -Include @('*', [string]$p[0].Key)
        $p[0].Include | Should -BeFalse
        @($sel.Refused) | Should -Be @([string]$p[0].Key)
        $svc = [pscustomobject]@{ kind = 'Service'; name = 'Spooler' }
        $r2 = New-Rec -Target $svc -Before @{ Exists = $false } -After @{ Exists = $true; Start = 'Disabled' }
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $true; Start = 'Automatic'; Status = 'Running' } }
        $q = @(New-PlPlanFromJournal -Records @($r2) -Mode Restore -AllowUntrusted)
        $q[0].CanApply | Should -BeFalse
        Test-PlItemApplicable $q[0] | Should -BeFalse
    }
    It 'allows autorun values through the inventory allowlist, flagged when a command comes back or changes' {
        $run = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; name = 'Updater'; type = 'String' }
        $rec = New-Rec -Target $run -Before @{ Exists = $true; Type = 'String'; Data = 'C:\x.exe' } -After @{ Exists = $false }
        # The value exists with other data (the mock above): restoring would change what the entry runs. Until
        # 1.3.2 only a value that did not exist was flagged, so this row started ticked.
        $p = @(New-PlPlanFromJournal -Records @($rec) -Mode Restore)
        $p[0].Blocked | Should -BeFalse -Because 'Run keys are on the inventory allowlist'
        Test-PlItemApplicable $p[0] | Should -BeTrue
        $p[0].Include | Should -BeFalse -Because 'the entry was recorded on another computer (PC1)'
        $p[0].Note | Should -Match '^LOWERS PROTECTION, not selected: Changes what an existing autostart'
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null } }
        $q = @(New-PlPlanFromJournal -Records @($rec) -Mode Restore)
        $q[0].Include | Should -BeFalse
        $q[0].Note | Should -Match '^LOWERS PROTECTION, not selected: Re-creates an autostart'
        # The value is already what the entry recorded: nothing to do.
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $true; Type = 'String'; Data = 'C:\x.exe' } }
        @(New-PlPlanFromJournal -Records @($rec) -Mode Restore)[0].Note | Should -Be 'Already in this state'
    }
    It 'ticks a row that lowers protection only for a trusted entry of this computer in its own journal' {
        $t = @(Get-PlCheckTargets -Check (Get-PlCheckById 'NET-LLMNR'))[0]
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 0 } }
        $rec = New-Rec -Target $t -Before @{ Exists = $true; Type = 'DWord'; Data = 1 } -After @{ Exists = $true; Type = 'DWord'; Data = 0 }
        # Recorded on another computer (PC1): unticked, as from a change file.
        $other = @(New-PlPlanFromJournal -Records @($rec) -Mode Restore)
        $other[0].Include | Should -BeFalse
        $other[0].Note | Should -Match '^LOWERS PROTECTION, not selected: NET-LLMNR passes now'
        # Recorded here, read from the own journal: ticked, with the warning.
        $rec.Entry.computer = [string](Get-PlOsInfo).ComputerName
        $own = @(New-PlPlanFromJournal -Records @($rec) -Mode Restore)
        $own[0].Include | Should -BeTrue
        $own[0].Note | Should -Match '^LOWERS PROTECTION: NET-LLMNR passes now'
        Test-PlItemBulkSelectable $own[0] | Should -BeTrue
        # The same entry from a change file, or with a broken chain: unticked.
        @(New-PlPlanFromJournal -Records @($rec) -Mode Restore -SourceFile 'C:\Temp\other.jsonl')[0].Include | Should -BeFalse
        $rec.Trusted = $false
        $bad = @(New-PlPlanFromJournal -Records @($rec) -Mode Restore)
        $bad[0].Include | Should -BeFalse
        $bad[0].Note | Should -Match 'integrity'
    }
    It 'distrusts entries after a broken hash chain' {
        $rec = New-Rec -Target $script:CatTarget -Before @{ Exists = $true; Type = 'DWord'; Data = 0 } -After @{ Exists = $true; Type = 'DWord'; Data = 1 } -Trusted $false
        $p = @(New-PlPlanFromJournal -Records @($rec) -Mode Restore)
        $p[0].Include | Should -BeFalse
        $p[0].Note | Should -Match 'integrity'
    }
    It 'skips non-reversible and already-satisfied entries' {
        $r1 = New-Rec -Target $script:CatTarget -Before @{ Exists = $true; Type = 'DWord'; Data = 0 } -After @{ Exists = $true; Type = 'DWord'; Data = 1 } -Reversible $false
        @(New-PlPlanFromJournal -Records @($r1) -Mode Restore)[0].Include | Should -BeFalse
        $r2 = New-Rec -Target $script:CatTarget -Before @{ Exists = $true; Type = 'DWord'; Data = 5 } -After @{ Exists = $true; Type = 'DWord'; Data = 1 }
        $p = @(New-PlPlanFromJournal -Records @($r2) -Mode Restore)
        $p[0].Include | Should -BeFalse
        $p[0].Note | Should -Be 'Already in this state'
    }
    It 'restores to the earliest BEFORE when several entries touch one setting' {
        $a = New-Rec -Target $script:CatTarget -Before @{ Exists = $true; Type = 'DWord'; Data = 0 } -After @{ Exists = $true; Type = 'DWord'; Data = 1 }
        $b = New-Rec -Target $script:CatTarget -Before @{ Exists = $true; Type = 'DWord'; Data = 1 } -After @{ Exists = $true; Type = 'DWord'; Data = 2 }
        $b.Entry.time = '2026-01-02T00:00:00Z'
        $p = @(New-PlPlanFromJournal -Records @($b, $a) -Mode Restore)
        $p.Count | Should -Be 1
        $p[0].After.Data | Should -Be 0
    }
}

Describe 'Command-line modes (every combination of parameters)' {
    BeforeDiscovery {
        $names = @('NoGui', 'OutputPath', 'ListChecks', 'Format', 'SkipInventory', 'NoElevate', 'Snapshot', 'CompareTo')
        $script:ModeCases = foreach ($mask in 0..255) {
            $b = @{}
            for ($i = 0; $i -lt $names.Count; $i++) {
                if (($mask -band (1 -shl $i)) -eq 0) { continue }
                $n = $names[$i]
                if ($n -in @('OutputPath', 'Snapshot', 'CompareTo')) { $b[$n] = 'C:\x' } elseif ($n -eq 'Format') { $b[$n] = 'Csv' } else { $b[$n] = [switch]$true }
            }
            @{ Bound = $b; Label = (@($b.Keys | Sort-Object) -join ' ') }
        }
    }
    It 'selects one mode and names the ignored parameters: [<Label>]' -ForEach $script:ModeCases {
        $r = Get-PlRunMode -Bound $Bound
        # Independent statement of the rules in README "Run it": -ListChecks first, then snapshots, then -NoGui, else the window.
        if ($Bound.ContainsKey('ListChecks')) { $mode = 'ListChecks'; $uses = @('ListChecks', 'Format', 'OutputPath') }
        elseif ($Bound.ContainsKey('Snapshot') -or $Bound.ContainsKey('CompareTo')) { $mode = 'Snapshot'; $uses = @('Snapshot', 'CompareTo') + @(if ($Bound.ContainsKey('CompareTo')) { 'OutputPath' }) }
        elseif ($Bound.ContainsKey('NoGui')) { $mode = 'Headless'; $uses = @('NoGui', 'OutputPath', 'SkipInventory') }
        else { $mode = 'Gui'; $uses = @('NoElevate') }
        $r.Mode | Should -Be $mode
        (@($r.Ignored | Sort-Object) -join ',') | Should -Be (@($Bound.Keys | Where-Object { $uses -notcontains $_ } | Sort-Object) -join ',')
    }
    It 'treats -Switch:$false and empty strings as not given' {
        (Get-PlRunMode -Bound @{ ListChecks = [switch]$false; NoGui = [switch]$true; OutputPath = '' }).Mode | Should -Be 'Headless'
        @((Get-PlRunMode -Bound @{ NoGui = [switch]$true; OutputPath = '' }).Ignored).Count | Should -Be 0
    }
}

Describe 'Profiles (palisade.profile/1 files)' {
    BeforeAll {
        $script:Shipped = Get-Content -Raw -LiteralPath (Join-Path $script:RepoRoot 'gen/profiles.json') | ConvertFrom-Json
        function New-ProfileData {
            param([hashtable]$Extra)
            $h = [ordered]@{ format = 'palisade.profile/1'; name = 'T'; description = 'Test profile.' }
            foreach ($k in $Extra.Keys) { $h[$k] = $Extra[$k] }
            return $h
        }
    }
    It 'ships nine valid built-in profiles, in display order' {
        $b = @(Get-PlBuiltinProfiles)
        (@($b | ForEach-Object { $_.Id }) -join ',') | Should -Be 'essential,strict,baseline,home,gaming,developer,small-office,travel,high-security'
        foreach ($p in $b) { $p.Valid | Should -BeTrue -Because ($p.Id + ': ' + (@($p.Errors) -join ' ')) }
    }
    It 'resolves Essential and Strict to exactly the catalog tags' {
        $cat = @((Get-PlCatalog).checks)
        $ess = @($cat | Where-Object { @($_.profiles) -contains 'Essential' } | ForEach-Object { [string]$_.id })
        $str = @($cat | Where-Object { @($_.profiles) -contains 'Strict' } | ForEach-Object { [string]$_.id })
        (@((Find-PlProfile -Name 'Essential').Checks | ForEach-Object { $_.Id }) -join ',') | Should -Be ($ess -join ',')
        (@((Find-PlProfile -Name 'strict').Checks | ForEach-Object { $_.Id }) -join ',') | Should -Be ($str -join ',')
    }
    It 'applies checks after basedOn and exclude last, in catalog order' {
        $g = Find-PlProfile -Name 'gaming'
        @($g.Checks | ForEach-Object { $_.Id }) | Should -Not -Contain 'PLAT-VDB'
        @($g.Checks | ForEach-Object { $_.Id }) | Should -Contain 'ASR-EMAILEXE'
        $d = ConvertTo-PlProfileRecord -Data (New-ProfileData @{ checks = @([ordered]@{ id = 'RA-RDP'; mode = 'Off' }, 'NET-LLMNR'); exclude = @() }) -Id 't' -Source 'x'
        $d.Valid | Should -BeTrue
        (@($d.Checks | ForEach-Object { $_.Id + '=' + $_.Mode }) -join ',') | Should -Be 'NET-LLMNR=Recommended,RA-RDP=Off'
    }
    It 'rejects <Label>' -ForEach @(
        @{ Label = 'an unknown field'; Extra = @{ basedOn = @('Essential'); extra = 1 }; Match = "Unknown field 'extra'" }
        @{ Label = 'a lower-case tag'; Extra = @{ basedOn = @('essential') }; Match = 'basedOn' }
        @{ Label = 'an unknown check'; Extra = @{ checks = @('NOPE-1') }; Match = 'no such check' }
        @{ Label = 'a read-only check'; Extra = @{ checks = @('PLAT-BLPIN') }; Match = 'read-only' }
        @{ Label = 'a mode the check lacks'; Extra = @{ checks = @(@{ id = 'NET-LLMNR'; mode = 'Off' }) }; Match = 'has no Off state' }
        @{ Label = 'a duplicate'; Extra = @{ checks = @('NET-LLMNR', 'net-llmnr') }; Match = 'more than once' }
        @{ Label = 'a check also excluded'; Extra = @{ checks = @('NET-LLMNR'); exclude = @('NET-LLMNR') }; Match = 'both in checks and in exclude' }
        @{ Label = 'an empty selection'; Extra = @{}; Match = 'selects nothing' }
    ) {
        $errs = @(Test-PlProfileData -Data (New-ProfileData $Extra))
        ($errs -join ' ') | Should -Match $Match
    }
    It 'rejects a wrong format and a missing name' {
        $h = New-ProfileData @{ basedOn = @('Strict') }; $h.format = 'palisade.profile/2'; $h.name = ''
        $e = @(Test-PlProfileData -Data $h) -join ' '
        $e | Should -Match 'format must be'
        $e | Should -Match 'name must be'
    }
    It 'saves a selection as a profile and reads it back identically' {
        $path = Join-Path $TestDrive 'mine.json'
        $rec = Save-PlProfile -Data (New-PlProfileData -Name 'Mine' -Description 'Two checks.' -CheckIds @('NET-LLMNR', 'net-llmnr', 'RA-RDP') -Mode Recommended) -Path $path
        $rec.Valid | Should -BeTrue
        (@($rec.Checks | ForEach-Object { $_.Id }) -join ',') | Should -Be 'NET-LLMNR,RA-RDP'
        (Read-PlProfileFile -Path $path).Name | Should -Be 'Mine'
        [System.IO.File]::ReadAllBytes($path)[0] | Should -Not -Be 0xEF
    }
    It 'refuses to save an invalid profile and lists invalid files with their errors' {
        { Save-PlProfile -Data (New-PlProfileData -Name 'Bad' -Description 'x' -CheckIds @('PLAT-BLPIN')) -Path (Join-Path $TestDrive 'bad.json') } | Should -Throw '*read-only*'
        Set-Content -LiteralPath (Join-Path $TestDrive 'broken.json') -Value '{ not json' -Encoding ASCII
        $r = Read-PlProfileFile -Path (Join-Path $TestDrive 'broken.json')
        $r.Valid | Should -BeFalse
        (@($r.Errors) -join ' ') | Should -Match 'Not valid JSON'
    }
    It 'finds profiles by id, name or path, and plans with the profile as the source' {
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $false; KeyExists = $false; Type = $null; Data = $null } }
        (Find-PlProfile -Name 'Home PC').Id | Should -Be 'home'
        { Find-PlProfile -Name 'no-such-profile' } | Should -Throw '*Known profiles*'
        $rec = ConvertTo-PlProfileRecord -Data (New-ProfileData @{ checks = @('NET-LLMNR') }) -Id 't' -Source 'x'
        $items = @(New-PlProfilePlan -Profile $rec)
        $items.Count | Should -Be 1
        $items[0].Source | Should -Be 'Profile: T'
    }
    It 'counts not-passing checks from the last scan without reading the system' {
        $rec = ConvertTo-PlProfileRecord -Data (New-ProfileData @{ checks = @('NET-LLMNR', 'RA-RDP', [ordered]@{ id = 'NET-MDNS'; mode = 'Default' }) }) -Id 't' -Source 'x'
        $st = Get-PlProfileStatus -Profile $rec -Results @([pscustomobject]@{ Id = 'NET-LLMNR'; Status = 'Fail' }, [pscustomobject]@{ Id = 'RA-RDP'; Status = 'Pass' })
        $st.NotPassing | Should -Be 1
        $st.OtherMode | Should -Be 1
        (Get-PlProfileStatus -Profile $rec -Results @()).Scanned | Should -BeFalse
    }
}

Describe 'Command line (every window action has a command-line form)' {
    BeforeDiscovery {
        $names = @('ListChecks', 'ListProfiles', 'Snapshot', 'Journal', 'SaveProfile', 'ListInventory', 'Profile', 'Check', 'Toggle', 'Restore', 'NoGui')
        $script:CliCases = foreach ($mask in 0..2047) {
            $b = @{}
            for ($i = 0; $i -lt $names.Count; $i++) {
                if (($mask -band (1 -shl $i)) -eq 0) { continue }
                $n = $names[$i]
                if ($n -in @('Snapshot', 'SaveProfile', 'Profile', 'Toggle')) { $b[$n] = 'x' } elseif ($n -eq 'Check') { $b[$n] = @('NET-LLMNR') } else { $b[$n] = [switch]$true }
            }
            @{ Bound = $b; Label = (@($b.Keys | Sort-Object) -join ' ') }
        }
    }
    It 'picks one mode by the documented precedence: [<Label>]' -ForEach $script:CliCases {
        $r = Get-PlRunMode -Bound $Bound
        $k = { param($n) $Bound.ContainsKey($n) }
        $src = @(@('Profile', 'Toggle', 'Restore') | Where-Object { & $k $_ })
        if ((& $k 'Check') -and -not (& $k 'NoGui') -and -not (& $k 'SaveProfile')) { $src += 'Check' }
        if (& $k 'ListChecks') { $m = 'ListChecks' }
        elseif (& $k 'ListProfiles') { $m = 'List' }
        elseif (& $k 'Snapshot') { $m = 'Snapshot' }
        elseif (& $k 'Journal') { $m = 'Journal' }
        elseif (& $k 'SaveProfile') { $m = 'SaveProfile' }
        elseif (& $k 'ListInventory') { $m = 'Inventory' }
        elseif ($src.Count -gt 0) { $m = 'Change' }
        elseif (& $k 'NoGui') { $m = 'Headless' }
        else { $m = 'Gui' }
        $r.Mode | Should -Be $m
        $wantErr = ($m -eq 'Change' -and $src.Count -gt 1) -or ($m -eq 'SaveProfile' -and -not (& $k 'Check'))
        [bool]$r.Error | Should -Be $wantErr
    }
    It 'puts -About before every other mode, with no usage error, and reports everything else as ignored' {
        $names = @('ListChecks', 'ListProfiles', 'Snapshot', 'Journal', 'SaveProfile', 'ListInventory', 'Profile', 'Check', 'Toggle', 'Restore', 'NoGui', 'Apply', 'OutputPath')
        $bad = New-Object System.Collections.Generic.List[string]
        foreach ($mask in 0..8191) {
            $b = @{ About = [switch]$true }
            for ($i = 0; $i -lt $names.Count; $i++) {
                if (($mask -band (1 -shl $i)) -eq 0) { continue }
                $n = $names[$i]
                if ($n -in @('Snapshot', 'SaveProfile', 'Profile', 'Toggle', 'OutputPath')) { $b[$n] = 'x' } elseif ($n -eq 'Check') { $b[$n] = @('NET-LLMNR') } else { $b[$n] = [switch]$true }
            }
            $r = Get-PlRunMode -Bound $b
            $others = @($b.Keys | Where-Object { $_ -ne 'About' } | Sort-Object)
            if ([string]$r.Mode -ne 'About' -or [string]$r.Error -ne '' -or ((@($r.Ignored | Sort-Object) -join ',') -cne ($others -join ','))) { $bad.Add((@($b.Keys | Sort-Object) -join ' ')) }
        }
        $bad.Count | Should -Be 0 -Because ('first of them: ' + [string]($bad | Select-Object -First 1))
        (Get-PlRunMode -Bound @{ About = [switch]$false; NoGui = [switch]$true }).Mode | Should -Be 'Headless'
    }
    It 'ticks and unticks plan items like the review window' {
        $items = @(
            [pscustomobject]@{ CheckId = 'A-1'; Key = 'Registry|K|A'; Include = $true; Note = '' }
            [pscustomobject]@{ CheckId = 'B-2'; Key = 'Registry|K|B'; Include = $false; Note = 'ALREADY CONFIGURED, not selected: x' }
            [pscustomobject]@{ CheckId = 'C-3'; Key = 'Registry|K|C'; Include = $false; Note = 'Blocked: untrusted' }
        )
        $u = Select-PlPlanItems -Items $items -Include @('b-2', 'C-3', 'Z-9') -Exclude @('registry|k|a')
        (@($items | ForEach-Object { [bool]$_.Include }) -join ',') | Should -Be 'False,True,False'
        @($u.Unmatched) | Should -Be @('Z-9')
        @($u.Refused) | Should -Be @('C-3')
        $null = Select-PlPlanItems -Items $items -Include @('*') -Exclude @()
        (@($items | ForEach-Object { [bool]$_.Include }) -join ',') | Should -Be 'True,True,False'
        # '*' is Select all: it leaves items that start unticked for safety alone (R-39)
        $items[1].Include = $false
        $null = Select-PlPlanItems -Items $items -Include @('*') -Exclude @()
        [bool]$items[1].Include | Should -BeFalse
    }
    It 'selects journal entries by last, all, batch or entry prefix' {
        $mk = { param($id, $b, $t) [pscustomobject]@{ Line = 1; Trusted = $true; Entry = [pscustomobject]@{ id = $id; batch = $b; time = $t; result = 'Applied'; source = 's'; action = 'Harden'; computer = 'PC'; user = 'u' } } }
        $recs = @((& $mk 'aaaa1111-e1' 'bbbb2222-old' '2026-01-01T00:00:00Z'), (& $mk 'aaaa1111-e2' 'bbbb3333-new' '2026-02-01T00:00:00Z'), (& $mk 'cccc4444-e3' 'bbbb3333-new' '2026-02-01T00:00:01Z'))
        @(Select-PlJournalRecords -Records $recs -Batch @()).Count | Should -Be 2
        @(Select-PlJournalRecords -Records $recs -Batch @('all')).Count | Should -Be 3
        @(Select-PlJournalRecords -Records $recs -Batch @('bbbb2222')).Count | Should -Be 1
        @(Select-PlJournalRecords -Records $recs -Batch @('cccc4444-e3')).Count | Should -Be 1
        { Select-PlJournalRecords -Records $recs -Batch @('aaaa1111') } | Should -Throw '*more than one*'
        { Select-PlJournalRecords -Records $recs -Batch @('bbbb') } | Should -Throw '*too short*'
        { Select-PlJournalRecords -Records $recs -Batch @('dddd5555') } | Should -Throw '*No journal*'
    }
    It 'turns key=action strings into inventory actions' {
        $act1 = [pscustomobject]@{ Label = 'Stop and disable service'; Target = [pscustomobject]@{ kind = 'Service'; name = 'FooSvc' } }
        $act2 = [pscustomobject]@{ Label = 'Set service to Manual'; Target = [pscustomobject]@{ kind = 'Service'; name = 'FooSvc' } }
        $act3 = [pscustomobject]@{ Label = 'Disable task'; Target = [pscustomobject]@{ kind = 'Task'; path = '\X\'; name = 'T' } }
        $inv = @([pscustomobject]@{ Severity = 'High'; SevRank = 4; Kind = 'Service'; Name = 'Foo'; NonDefault = $true; Reasons = ''; Actions = @($act1, $act2) },
            [pscustomobject]@{ Severity = 'Low'; SevRank = 2; Kind = 'Task'; Name = 'T'; NonDefault = $true; Reasons = ''; Actions = @($act3) })
        $rows = @(Get-PlInventoryActionRows -Inventory $inv)
        $rows.Count | Should -Be 3
        $rows[0].Spec | Should -Match '^Service\|FOOSVC='
        @(Resolve-PlInventoryActionSpec -Specs @('task|\X\T') -Rows $rows)[0].Label | Should -Be 'Disable task'
        @(Resolve-PlInventoryActionSpec -Specs @('Service|FOOSVC=set service to manual') -Rows $rows)[0].Label | Should -Be 'Set service to Manual'
        { Resolve-PlInventoryActionSpec -Specs @('Service|FOOSVC') -Rows $rows } | Should -Throw '*several actions*'
        { Resolve-PlInventoryActionSpec -Specs @('Service|NOPE') -Rows $rows } | Should -Throw '*No inventory item*'
    }
}

Describe 'Providers added in 1.3 (features on demand, event log enablement, TPM+PIN)' {
    It 'tells features on demand from optional features and maps their states' {
        Test-PlCapabilityName 'VBSCRIPT~~~~' | Should -BeTrue
        Test-PlCapabilityName 'SMB1Protocol' | Should -BeFalse
        foreach ($s in @('Installed', 'InstallPending', 'PartiallyInstalled')) { ConvertTo-PlCapabilityState $s | Should -Be 'Enabled' }
        foreach ($s in @('NotPresent', 'UninstallPending', 'Staged', 'Removed', 'Superseded')) { ConvertTo-PlCapabilityState $s | Should -Be 'Disabled' }
        Get-PlTargetLabel ([pscustomobject]@{ kind = 'Feature'; name = 'VBSCRIPT~~~~' }) | Should -Be 'Feature on demand VBSCRIPT~~~~'
    }
    It 'matches a capability by prefix, whatever version Windows reports' {
        $script:Pl.Cache['Capabilities'] = @{ 'VBSCRIPT~~~~0.0.1.0' = [pscustomobject]@{ Name = 'VBScript~~~~0.0.1.0'; State = 'Installed' } }
        try { (Get-PlCapabilityState -Name 'VBSCRIPT~~~~').State | Should -Be 'Enabled' }
        finally { $script:Pl.Cache.Remove('Capabilities') }
    }
    It 'reads the feature tables of dism.exe, with each state spelled as the DISM cmdlets spell it' {
        # The rows as dism.exe 10.0.19041 writes them, under its banner, header and rows of dashes.
        Mock Invoke-PlNative {
            $rows = @('', 'Deployment Image Servicing and Management tool', 'Version: 10.0.19041.3636', '', '------------- | ------',
                'Feature Name  | State', '------------- | ------', 'TFTP          | Disabled', 'SMB1Protocol  | Disabled with Payload Removed',
                'NetFx3        | Enable Pending', 'Capability Identity | State', 'SNMP.Client~~~~0.0.1.0 | Not Present', '', 'The operation completed successfully.')
            [pscustomobject]@{ ExitCode = 0; Output = $rows }
        }
        $l = @(Get-PlDismList -Kind Features)
        ($l | ForEach-Object { $_.Name + '=' + $_.State }) -join ',' | Should -Be 'TFTP=Disabled,SMB1Protocol=DisabledWithPayloadRemoved,NetFx3=EnablePending,SNMP.Client~~~~0.0.1.0=NotPresent'
        Mock Invoke-PlNative { [pscustomobject]@{ ExitCode = 740; Output = @('Error: 740', 'Elevated permissions are required to run DISM.') } }
        { Get-PlDismList -Kind Capabilities } | Should -Throw '*exit code 740*'
    }
    It 'lists the optional features with the cmdlet in Windows PowerShell, and with dism.exe when that fails or without elevation (1.34.0)' {
        $admin = $script:Pl.IsAdmin
        try {
            $script:Pl.IsAdmin = $true
            $script:CmdletCode = 0
            Mock Get-PlSystemTool { $Name }
            Mock Invoke-PlNative { if ($FilePath -like '*powershell.exe') { [pscustomobject]@{ ExitCode = $script:CmdletCode; Output = @('Recall | DisabledWithPayloadRemoved', 'TFTP | Disabled') } } else { [pscustomobject]@{ ExitCode = 0; Output = @('TFTP | Disabled') } } }
            (@(Get-PlDismList -Kind Features) | ForEach-Object { $_.Name + '=' + $_.State }) -join ',' | Should -BeExactly 'Recall=DisabledWithPayloadRemoved,TFTP=Disabled'
            Should -Invoke Invoke-PlNative -Times 1 -Exactly
            $script:CmdletCode = 1
            (@(Get-PlDismList -Kind Features) | ForEach-Object { $_.Name + '=' + $_.State }) -join ',' | Should -BeExactly 'TFTP=Disabled'
            $script:Pl.IsAdmin = $false
            $null = Get-PlDismList -Kind Features
            Should -Invoke Invoke-PlNative -Times 2 -Exactly -ParameterFilter { $FilePath -like '*powershell.exe' }
            Should -Invoke Invoke-PlNative -Times 2 -Exactly -ParameterFilter { $FilePath -eq 'dism.exe' }
        }
        finally { $script:Pl.IsAdmin = $admin }
    }
    It 'reads a feature with dism.exe when the DISM cmdlets fail elevated, and does not call it absent' {
        # Seen with PowerShell 7.7 from the Microsoft Store: every cmdlet failed with "Class not registered".
        $admin = $script:Pl.IsAdmin
        try {
            $script:Pl.IsAdmin = $true; $script:Pl.Remove('DismFailed'); Clear-PlCache -Kind Feature
            Mock Test-PlDismModuleUsable { -not $script:Pl.ContainsKey('DismFailed') }
            Mock Get-WindowsOptionalFeature { throw (New-Object System.Runtime.InteropServices.COMException('Class not registered')) }
            Mock Invoke-PlNative { [pscustomobject]@{ ExitCode = 0; Output = @('Feature Name | State', 'MicrosoftWindowsPowerShellV2Root | Enabled') } }
            $s = Get-PlFeatureState -Name 'MicrosoftWindowsPowerShellV2Root'
            $s.Exists | Should -BeTrue
            $s.State | Should -Be 'Enabled'
            $script:Pl.ContainsKey('DismFailed') | Should -BeTrue
            (Get-PlFeatureState -Name 'TelnetClient').Exists | Should -BeFalse
        }
        finally { $script:Pl.IsAdmin = $admin; $script:Pl.Remove('DismFailed'); Clear-PlCache -Kind Feature }
    }
    It 'changes features and features on demand with dism.exe once the DISM cmdlets have failed' {
        $script:DismArgs = New-Object System.Collections.Generic.List[string]
        try {
            $script:Pl['DismFailed'] = 'test'
            Mock Invoke-PlNative { $script:DismArgs.Add(($Arguments -join ' ')); [pscustomobject]@{ ExitCode = 3010; Output = @() } }
            Mock Find-PlCapability { [pscustomobject]@{ Name = 'SNMP.Client~~~~0.0.1.0'; State = 'Installed' } }
            Set-PlFeatureState -Name 'TFTP' -Desired ([pscustomobject]@{ Exists = $true; State = 'Disabled' })
            Set-PlFeatureState -Name 'SMB1Protocol' -Desired ([pscustomobject]@{ Exists = $true; State = 'DisabledWithPayloadRemoved' })
            Set-PlFeatureState -Name 'TelnetClient' -Desired ([pscustomobject]@{ Exists = $true; State = 'Enabled' })
            Set-PlFeatureState -Name 'SNMP.Client~~~~' -Desired ([pscustomobject]@{ Exists = $true; State = 'Disabled' })
            (@($script:DismArgs) -join ' | ') | Should -Be ((@('/English /Online /Disable-Feature /FeatureName:TFTP /NoRestart',
                '/English /Online /Disable-Feature /FeatureName:SMB1Protocol /Remove /NoRestart',
                '/English /Online /Enable-Feature /FeatureName:TelnetClient /All /NoRestart',
                '/English /Online /Remove-Capability /CapabilityName:SNMP.Client~~~~0.0.1.0 /NoRestart')) -join ' | ')
            Mock Invoke-PlNative { [pscustomobject]@{ ExitCode = 87; Output = @('Error: 87') } }
            { Set-PlFeatureState -Name 'TFTP' -Desired ([pscustomobject]@{ Exists = $true; State = 'Disabled' }) } | Should -Throw '*exit code 87*'
        }
        finally { $script:Pl.Remove('DismFailed') }
    }
    It 'keys, labels and formats event log enablement apart from its size' {
        $e = [pscustomobject]@{ kind = 'EventLog'; log = 'Microsoft-Windows-TaskScheduler/Operational'; prop = 'Enabled' }
        $z = [pscustomobject]@{ kind = 'EventLog'; log = 'Security' }
        Get-PlTargetKey $e | Should -Be 'EventLog|MICROSOFT-WINDOWS-TASKSCHEDULER/OPERATIONAL|ENABLED'
        Get-PlTargetKey $z | Should -Be 'EventLog|SECURITY'
        Get-PlTargetLabel $e | Should -Match '^Event log enabled '
        Format-PlState -Target $e -State ([pscustomobject]@{ Exists = $true; Value = $false }) | Should -Be 'Disabled'
        Format-PlState -Target $z -State ([pscustomobject]@{ Exists = $true; Value = 20971520 }) | Should -Match 'KB$'
    }
    It 'says whether a Defender switch named Disable... is on or off, not only True or False' {
        $rtp = [pscustomobject]@{ kind = 'MpPref'; name = 'DisableRealtimeMonitoring' }
        Format-PlState -Target $rtp -State ([pscustomobject]@{ Exists = $true; Value = $true }) | Should -BeExactly 'Off (DisableRealtimeMonitoring True)'
        Format-PlState -Target $rtp -State ([pscustomobject]@{ Exists = $true; Value = $false }) | Should -BeExactly 'On (DisableRealtimeMonitoring False)'
        Format-PlState -Target $rtp -State ([pscustomobject]@{ Exists = $true; Value = 'True' }) | Should -BeExactly 'Off (DisableRealtimeMonitoring True)'
        Format-PlMpValue -Name 'MAPSReporting' -Value 2 | Should -BeExactly 'Advanced (2)'
        Format-PlMpValue -Name 'DisableRealtimeMonitoring' -Value $null | Should -BeExactly '(not set)'
        Format-PlState -Target $rtp -State ([pscustomobject]@{ Exists = $true; Value = $true }) -Plain | Should -BeExactly 'True'
    }
    It 'records a Defender switch in a snapshot as 1.10.0 did, so a reference saved with it compares equal' {
        # Everything else the snapshot reads is left out: an empty policy tree, and every other area unread.
        Mock Get-PlCatalog { [pscustomobject]@{ checks = @([pscustomobject]@{ id = 'AV-RTP'; title = 't'; targets = @([pscustomobject]@{ kind = 'MpPref'; name = 'DisableRealtimeMonitoring' }) }) } }
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $true; Value = $true } }
        Mock Get-PlRegValues { @() }
        Mock Get-PlRegSubKeyNames { @() }
        foreach ($c in @('Get-PlServiceTable', 'Get-PlAuditTable', 'Get-PlSecPolTable', 'Get-PlMpPreference', 'Get-NetFirewallProfile', 'Get-NetFirewallRule',
                'Initialize-PlFeatureCache', 'Get-ScheduledTask', 'Get-PlStartupEntries', 'Get-PlStartupItemEntries', 'Get-PlEventLogTable')) {
            Mock -CommandName $c -MockWith { throw 'not read in this test' }
        }
        $e = @(Get-PlSnapshotEntries | Where-Object { $_.Key -eq 'MPPREF|DISABLEREALTIMEMONITORING' })
        $e.Count | Should -Be 1
        $e[0].Value | Should -BeExactly 'True'
        $ref = [pscustomobject]@{ format = 1; computer = 'REF'; created = '2026-12-01T00:00:00Z'; elevated = $true; os = [pscustomobject]@{ Build = 19045 }
            entries = @([pscustomobject]@{ Area = 'Setting'; Key = 'MPPREF|DISABLEREALTIMEMONITORING'; Label = 'x'; Value = 'True'; CheckId = 'AV-RTP' }) }
        @(Compare-PlSnapshot -Reference $ref -Entries $e).Count | Should -Be 0
    }
    It 'passes TPM+PIN only with a PIN protector, and is N/A without BitLocker' {
        Mock Get-CimInstance { @([pscustomobject]@{ ProtectionStatus = 1 }) }
        Mock Invoke-CimMethod { if ($Arguments.KeyProtectorType -eq 1) { [pscustomobject]@{ VolumeKeyProtectorID = @('{1}') } } else { [pscustomobject]@{ VolumeKeyProtectorID = $null } } } -RemoveParameterType 'InputObject'
        (Test-PlBitLockerPin -Check $null -Inventory $null).Status | Should -Be 'Warn'
        Mock Invoke-CimMethod { if ($Arguments.KeyProtectorType -eq 4) { [pscustomobject]@{ VolumeKeyProtectorID = @('{4}') } } else { [pscustomobject]@{ VolumeKeyProtectorID = @() } } } -RemoveParameterType 'InputObject'
        (Test-PlBitLockerPin -Check $null -Inventory $null).Status | Should -Be 'Pass'
        Mock Get-CimInstance { @([pscustomobject]@{ ProtectionStatus = 0 }) }
        (Test-PlBitLockerPin -Check $null -Inventory $null).Status | Should -Be 'N/A'
    }
}

Describe 'Event logs (1.11.0): every log listed, switched on or off, and restored' {
    BeforeAll {
        # Since 1.15.0 the collector also lists each time a log was cleared, read from the real logs.
        Mock Get-PlLogClearedItems { return }
        # Rows as Get-PlEventLogTable returns them, one of each kind of log the collector treats differently.
        function script:New-TestLog([string]$Name, $Enabled, [string]$Type = 'Operational', [bool]$Classic = $false, [string]$Err = '') {
            [pscustomobject]@{ Name = $Name; Enabled = $Enabled; Type = $Type; Classic = $Classic; Mode = 'Circular'; MaxBytes = 1052672
                Records = 12; FileBytes = 69632; LastWrite = [datetime]'2026-12-01T10:00:00'; File = '%SystemRoot%\System32\Winevt\Logs\x.evtx'; Provider = 'P'; Error = $Err }
        }
    }
    It 'lists each log with its state and the one action that switches it' {
        Mock Get-PlEventLogTable {
            New-TestLog 'Microsoft-Windows-PowerShell/Operational' $true
            New-TestLog 'Microsoft-Windows-WMI-Activity/Operational' $false
            New-TestLog 'Microsoft-Windows-DNS-Client/Operational' $false
            New-TestLog 'Security' $true 'Administrative' $true
            New-TestLog 'Microsoft-Windows-Foo/Analytic' $true 'Analytical'
            New-TestLog 'Microsoft-Windows-Bar/Debug' $false 'Debug'
            New-TestLog 'Microsoft-Windows-Broken/Operational' $null 'Operational' $false 'access denied'
        }
        $items = @(Get-PlInvEventLogs)
        $items.Count | Should -Be 7
        $by = @{}; foreach ($i in $items) { $by[$i.Name] = $i }
        foreach ($i in $items) { $i.Kind | Should -Be 'EventLog' }

        $ps = $by['Microsoft-Windows-PowerShell/Operational']
        $ps.State | Should -Be 'Enabled'
        $ps.Severity | Should -Be 'Info'
        @($ps.Actions).Count | Should -Be 1
        $ps.Actions[0].Label | Should -Be 'Disable log'
        $ps.Actions[0].Note | Should -Match '^LOWERS PROTECTION: '
        $ps.Actions[0].Desired.Value | Should -BeFalse
        Get-PlTargetKey $ps.Actions[0].Target | Should -Be 'EventLog|MICROSOFT-WINDOWS-POWERSHELL/OPERATIONAL|ENABLED'
        $ps.Detail | Should -Match 'records: 12; file 0\.1 MB of at most 1\.0 MB; when full: Circular'

        $wmi = $by['Microsoft-Windows-WMI-Activity/Operational']
        $wmi.FindingText | Should -Be 'LOG-CHANNELS'
        $wmi.Severity | Should -Be 'Medium'
        $wmi.NonDefault | Should -BeTrue
        $wmi.Actions[0].Label | Should -Be 'Enable log'
        $wmi.Actions[0].Desired.Value | Should -BeTrue

        $dns = $by['Microsoft-Windows-DNS-Client/Operational']
        $dns.FindingText | Should -Be ''
        $dns.Related | Should -Be 'LOG-DNSCLIENT'
        $dns.Actions[0].CheckId | Should -Be 'LOG-DNSCLIENT'
        $wmi.Actions[0].CheckId | Should -Be 'LOG-CHANNELS'
        $dns.NonDefault | Should -BeFalse

        @($by['Security'].Actions).Count | Should -Be 0
        $by['Security'].Reasons | Should -Match 'Classic log'
        $by['Security'].Location | Should -Be 'HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Security'

        $on = $by['Microsoft-Windows-Foo/Analytic']
        $on.NonDefault | Should -BeTrue
        $on.Actions[0].Label | Should -Be 'Disable log'
        $on.Actions[0].Note | Should -Be ''
        $by['Microsoft-Windows-Bar/Debug'].Actions[0].Note | Should -Match 'clears the events it holds'

        $broken = $by['Microsoft-Windows-Broken/Operational']
        $broken.State | Should -Be 'Unreadable'
        @($broken.Actions).Count | Should -Be 0
        $broken.Detail | Should -Match 'access denied'
    }
    It 'points every log that a check turns on at that check, and that check at that log' {
        $t = Get-PlWatchedLogTable
        foreach ($name in @($t.Keys)) {
            $w = $t[$name]
            $w.Why | Should -Match '\.$' -Because $name
            if ($w.Tier -eq 'Keep') { $w.Check | Should -Be ''; continue }
            $w.Tier | Should -Be 'Check'
            $chk = Get-PlCheckById $w.Check
            $chk | Should -Not -BeNullOrEmpty -Because $w.Check
            $tg = @($chk.targets)[0]
            $tg.kind | Should -Be 'EventLog'
            $tg.log | Should -Be $name
            $tg.prop | Should -Be 'Enabled'
        }
        # The inventory check the Keep logs report to is fed by the event log collector.
        $script:PlInvFeeds['EventLogs'] | Should -Contain 'LOG-CHANNELS'
    }
    It 'lets a change file switch an existing log on or off, and nothing more' {
        Mock Test-PlClassicEventLog { $false }
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $true; Value = $false } }
        $r = Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'EventLog'; log = 'Microsoft-Windows-Foo/Operational'; prop = 'Enabled'; readonly = $false; reversible = $false })
        $r.Allowed | Should -BeTrue
        (@($r.Target.PSObject.Properties.Name) -join ',') | Should -Be 'kind,log,prop'
        # Its size stays with the logs the catalog names.
        $size = Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'EventLog'; log = 'Microsoft-Windows-Foo/Operational' })
        $size.Allowed | Should -BeFalse
        $size.Reason | Should -Match 'must match a catalog setting'
        Mock Test-PlClassicEventLog { $true }
        $classic = Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'EventLog'; log = 'Application'; prop = 'Enabled' })
        $classic.Allowed | Should -BeFalse
        $classic.Reason | Should -Match 'classic logs'
        Mock Test-PlClassicEventLog { $false }
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $false; Value = $null } }
        (Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'EventLog'; log = 'Microsoft-Windows-Nope/Operational'; prop = 'Enabled' })).Reason | Should -Match 'does not exist'
    }
    It 'switches a log with wevtutil, and never a classic one' {
        $script:EvArgs = New-Object System.Collections.Generic.List[string]
        Mock Invoke-PlNative { $script:EvArgs.Add(($Arguments -join ' ')); [pscustomobject]@{ ExitCode = 0; Output = @() } }
        Mock Test-PlClassicEventLog { $false }
        Set-PlEventLogState -Log 'Microsoft-Windows-DNS-Client/Operational' -Desired ([pscustomobject]@{ Exists = $true; Value = $true }) -Prop 'Enabled'
        Set-PlEventLogState -Log 'Microsoft-Windows-Foo/Analytic' -Desired ([pscustomobject]@{ Exists = $true; Value = $false }) -Prop 'Enabled'
        (@($script:EvArgs) -join ' | ') | Should -Be 'sl Microsoft-Windows-DNS-Client/Operational /e:true /q:true | sl Microsoft-Windows-Foo/Analytic /e:false /q:true'
        Mock Test-PlClassicEventLog { $true }
        { Set-PlEventLogState -Log 'Security' -Desired ([pscustomobject]@{ Exists = $true; Value = $false }) -Prop 'Enabled' } | Should -Throw '*classic log*'
        $script:EvArgs.Count | Should -Be 2
    }
    It 'says what switching a log on or off does' {
        foreach ($l in @('Disable log', 'Enable log')) { (Get-PlActionEffects -Label $l).Length | Should -BeGreaterThan 40 -Because $l }
    }
    It 'records whether each log is on in a snapshot, once, and leaves the area out against an older reference' {
        Mock Get-PlCatalog { [pscustomobject]@{ checks = @([pscustomobject]@{ id = 'LOG-DNSCLIENT'; title = 't'; targets = @([pscustomobject]@{ kind = 'EventLog'; log = 'Microsoft-Windows-DNS-Client/Operational'; prop = 'Enabled' }) }) } }
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $true; Value = $false } }
        Mock Get-PlRegValues { @() }
        Mock Get-PlRegSubKeyNames { @() }
        foreach ($c in @('Get-PlServiceTable', 'Get-PlAuditTable', 'Get-PlSecPolTable', 'Get-PlMpPreference', 'Get-NetFirewallProfile', 'Get-NetFirewallRule',
                'Initialize-PlFeatureCache', 'Get-ScheduledTask', 'Get-PlStartupEntries', 'Get-PlStartupItemEntries')) {
            Mock -CommandName $c -MockWith { throw 'not read in this test' }
        }
        Mock Get-PlEventLogTable {
            New-TestLog 'Microsoft-Windows-DNS-Client/Operational' $true
            New-TestLog 'Microsoft-Windows-Foo/Operational' $true
            New-TestLog 'Microsoft-Windows-Broken/Operational' $null 'Operational' $false 'access denied'
        }
        $e = @(Get-PlSnapshotEntries | Where-Object { $_.Key -like 'EVENTLOG|*' })
        ($e | ForEach-Object { $_.Area + ' ' + $_.Key + '=' + $_.Value }) -join ' | ' | Should -Be ('Setting EVENTLOG|MICROSOFT-WINDOWS-DNS-CLIENT/OPERATIONAL|ENABLED=Disabled | ' +
            'EventLog EVENTLOG|MICROSOFT-WINDOWS-FOO/OPERATIONAL|ENABLED=Enabled | EventLog EVENTLOG|MICROSOFT-WINDOWS-BROKEN/OPERATIONAL|ENABLED=(unreadable)')
        $old = [pscustomobject]@{ areas = @('Setting', 'Policy', 'Service', 'Audit', 'SecPol', 'Defender', 'Firewall', 'FirewallRule', 'Feature', 'Task', 'StartupKey', 'StartupItem'); entries = @() }
        (Get-PlSnapshotSkip -Reference $old -Unread @())['EventLog'] | Should -Match 'older Palisade'
    }
    It 'does not let LOG-CHANNELS pass on a watched log it could not read (1.13.0)' {
        Mock Get-PlEventLogTable {
            New-TestLog 'Microsoft-Windows-WMI-Activity/Operational' $null 'Operational' $false 'Access is denied.'
            New-TestLog 'Microsoft-Windows-Broken/Operational' $null 'Operational' $false 'access denied'
        }
        $script:Pl.InvErrors = New-PlMap
        $null = @(Get-PlInvEventLogs)
        @($script:Pl.InvErrors['LOG-CHANNELS']) | Should -Be @('The log Microsoft-Windows-WMI-Activity/Operational could not be read: Access is denied.')
    }
}

Describe 'Audit policy: every subcategory, its events and its setting (1.12.0)' {
    BeforeAll {
        $script:LogonGuid = '{0CCE9215-69AE-11D9-BED3-505054503030}'
        $script:ProcGuid = '{0CCE922B-69AE-11D9-BED3-505054503030}'
        $script:StagingGuid = '{0CCE9246-69AE-11D9-BED3-505054503030}'
    }
    It 'knows the 60 subcategories once each, with the events Microsoft lists for them' {
        $cat = @(Get-PlAuditCatalog)
        $cat.Count | Should -Be 60
        @($cat.Guid | Sort-Object -Unique).Count | Should -Be 60
        @($cat.Name | Sort-Object -Unique).Count | Should -Be 60
        foreach ($s in $cat) { $s.Guid | Should -Match '^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$' }
        @($cat | ForEach-Object { $_.Events.Count } | Measure-Object -Sum).Sum | Should -Be 405
        (@(($cat | Where-Object Name -eq 'Logon').Events.Id) -join ',') | Should -BeExactly '4624,4625,4648,4675'
        (@(($cat | Where-Object Name -eq 'Process Creation').Events.Id) -join ',') | Should -BeExactly '4688,4696'
        @(($cat | Where-Object Name -eq 'Other Account Logon Events').Events).Count | Should -Be 0
        foreach ($e in @($cat | ForEach-Object { $_.Events })) { $e.Type | Should -BeIn @('S', 'F', 'SF', '') }
        # Every row of the event table names a subcategory of the other table (Get-PlAuditCatalog throws otherwise).
        foreach ($row in $script:PlAuditEvents) {
            $sub = ([string]$row).Split('|')[0]
            @($cat.Name) | Should -Contain $sub
        }
    }
    It 'shows each setting as auditpol reports it, the event ids to search for, and the other three settings as actions' {
        Mock Get-PlAuditTable { $t = New-PlMap; $t[$script:LogonGuid] = 3; $t[$script:ProcGuid] = 1; $t[$script:StagingGuid] = 0; return $t }
        $items = @(Get-PlInvAuditPolicy)
        $items.Count | Should -Be 60
        foreach ($i in $items) { $i.Kind | Should -Be 'Audit'; $i.Origin | Should -Be 'Windows'; $i.Severity | Should -Be 'Info'; @($i.Findings).Count | Should -Be 0 }
        $logon = $items | Where-Object Name -eq 'Logon'
        $logon.State | Should -Be 'Success and Failure'
        $logon.Location | Should -Be 'Audit policy\Logon/Logoff'
        $logon.Reasons | Should -Match 'Events 4624, 4625, 4648, 4675'
        $logon.Detail | Should -Match '4625 \(failure\): '
        $logon.Related | Should -Be ((Get-PlCatalogTargetIndex)['Audit|' + $script:LogonGuid].CheckId)
        (@($logon.Actions.Label) -join '|') | Should -BeExactly 'Set auditing to success only|Set auditing to failure only|Switch auditing off'
        foreach ($a in $logon.Actions) {
            $a.Target.kind | Should -Be 'Audit'
            $a.Target.guid | Should -Be $script:LogonGuid
            $a.CheckId | Should -Be $logon.Related
            $a.Note | Should -BeLike 'LOWERS PROTECTION: *'
            Get-PlActionEffects -Label $a.Label | Should -Not -BeNullOrEmpty
        }
        (@($logon.Actions | ForEach-Object { $_.Desired.Value }) -join ',') | Should -BeExactly '1,2,0'
        $proc = $items | Where-Object Name -eq 'Process Creation'
        $proc.State | Should -Be 'Success'
        # Adding failure loses nothing; failure only and off stop the success events.
        ($proc.Actions | Where-Object Label -eq 'Set auditing to success and failure').Note | Should -Be ''
        ($proc.Actions | Where-Object Label -eq 'Switch auditing off').Note | Should -Match 'stops writing the success events of Process Creation'
        $staging = $items | Where-Object Name -eq 'Central Policy Staging'
        $staging.State | Should -Be 'No auditing'
        $staging.Related | Should -Be ''
        @($staging.Actions | Where-Object { $_.Note }).Count | Should -Be 0
        # A subcategory auditpol did not report is not known: it says so and offers no change (1.13.0).
        $missing = $items | Where-Object Name -eq 'Security State Change'
        $missing.State | Should -Be 'Not reported'
        $missing.Reasons | Should -Match 'Not in what auditpol reported'
        @($missing.Actions).Count | Should -Be 0
        ($items | Where-Object Name -eq 'Other Account Logon Events').Reasons | Should -Match 'Microsoft lists no events'
    }
    It 'lets a change file set any known subcategory, with the target rebuilt from the table, and no other' {
        $r = Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'Audit'; guid = $script:StagingGuid.ToLowerInvariant(); sub = 'edited'; extra = 'x' })
        $r.Allowed | Should -BeTrue
        $r.Target.guid | Should -BeExactly $script:StagingGuid
        $r.Target.sub | Should -BeExactly 'Central Policy Staging'
        $r.Target.PSObject.Properties['extra'] | Should -BeNullOrEmpty
        (Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'Audit'; guid = '{00000000-0000-0000-0000-000000000000}' })).Allowed | Should -BeFalse
        (Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'Audit'; guid = 'not a guid' })).Allowed | Should -BeFalse
        # A subcategory a catalog check sets keeps the catalog definition.
        (Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'Audit'; guid = $script:LogonGuid })).Reason | Should -Be 'Catalog setting'
        Test-PlReversible -Target ([pscustomobject]@{ kind = 'Audit'; guid = $script:StagingGuid }) -Desired ([pscustomobject]@{ Exists = $true; Value = 1 }) | Should -BeTrue
    }
    It 'is read with the rest of the inventory, and its failure leaves no check without an answer' {
        $script:PlInvFeeds.Contains('AuditPolicy') | Should -BeTrue
        @($script:PlInvFeeds['AuditPolicy']).Count | Should -Be 0
        $script:PlKindRoutes['Audit'].t | Should -Be 'secpol.msc'
        $script:PlRouteTools | Should -Contain 'secpol.msc'
    }
}

Describe 'What starts a process can be disabled from the process row (1.12.0)' {
    BeforeAll {
        # Items as the collectors make them, with the actions of each kind.
        function script:New-TestProc([string]$Path, [string]$Command, [int]$ProcessId) {
            $i = New-PlInvItem -Kind 'Process' -Name (Split-Path -Leaf $Path) -Path $Path -Command $Command
            $i | Add-Member -NotePropertyName ProcessId -NotePropertyValue $ProcessId -Force
            $i.Actions = @([pscustomobject]@{ Label = 'End process'; Target = [pscustomobject]@{ Type = 'Process'; Id = $ProcessId }; Desired = $null; CheckId = 'RA-RMM'; Title = 'End'; Note = '' })
            return $i
        }
        function script:New-TestSvc([string]$Name, [int]$ProcessId) {
            $i = New-PlInvItem -Kind 'Service' -Name $Name -Path 'C:\Windows\System32\svchost.exe' -Command 'C:\Windows\System32\svchost.exe -k netsvcs'
            $i | Add-Member -NotePropertyName ProcessId -NotePropertyValue $ProcessId -Force
            $t = [pscustomobject]@{ Type = 'Service'; name = $Name }
            $i.Actions = @([pscustomobject]@{ Label = 'Stop and disable service'; Target = $t; Desired = [pscustomobject]@{ Exists = $true; Start = 'Disabled'; Status = 'Stopped' }; CheckId = 'PERS-SERVICES'; Title = 'Disable'; Note = 'own note' })
            return $i
        }
        function script:New-TestEntry([string]$Kind, [string]$Name, [string]$Path, [string]$Command, [string]$Label) {
            $i = New-PlInvItem -Kind $Kind -Name $Name -Path $Path -Command $Command -Location 'HKCU Run'
            $i.Actions = @([pscustomobject]@{ Label = $Label; Target = [pscustomobject]@{ Type = 'Registry'; Path = 'HKCU\Run'; Name = $Name }; Desired = [pscustomobject]@{ Exists = $false }; CheckId = 'PERS-RUNKEYS'; Title = $Label; Note = '' })
            return $i
        }
    }
    It 'offers the service that runs in the process, named, with the same target and effect, and keeps End process' {
        $p = New-TestProc 'C:\Windows\System32\svchost.exe' 'C:\Windows\System32\svchost.exe -k netsvcs' 812
        $s = New-TestSvc 'Spooler' 812
        $other = New-TestSvc 'BITS' 900
        Add-PlStarterActions -Items @($p, $s, $other)
        @($p.Actions.Label) -join '|' | Should -BeExactly 'End process|Stop and disable service: Spooler'
        $a = $p.Actions[1]
        $a.Starter | Should -BeTrue
        $a.Target | Should -Be $s.Actions[0].Target
        $a.Desired | Should -Be $s.Actions[0].Desired
        $a.Note | Should -BeLike 'The service Spooler runs in this process.*own note'
        # The row of the service keeps its own action as it was.
        $s.Actions[0].Label | Should -BeExactly 'Stop and disable service'
        @($s.Actions[0].PSObject.Properties.Name) | Should -Not -Contain 'Starter'
        Get-PlActionEffects -Label $a.Label | Should -BeExactly (Get-PlActionEffects -Label 'Stop and disable service')
    }
    It 'offers a startup entry or task that runs the program of the process, and one only by its whole command for a shared program' {
        $app = New-TestProc 'C:\Tools\agent.exe' '"C:\Tools\agent.exe" --tray' 1200
        $run = New-TestEntry 'Autorun' 'Agent' 'C:\Tools\agent.exe' '"C:\Tools\agent.exe" --tray' 'Remove value'
        $task = New-TestEntry 'Task' '\Agent update' 'C:\Tools\agent.exe' 'C:\Tools\agent.exe --update' 'Disable task'
        $r32 = New-TestProc 'C:\Windows\System32\rundll32.exe' '"C:\Windows\System32\rundll32.exe"  shell32.dll,Control_RunDLL' 1300
        $same = New-TestEntry 'Autorun' 'Panel' 'C:\Windows\System32\rundll32.exe' 'C:\Windows\System32\rundll32.exe shell32.dll,Control_RunDLL' 'Remove value'
        $diff = New-TestEntry 'Autorun' 'Other' 'C:\Windows\System32\rundll32.exe' 'C:\Windows\System32\rundll32.exe other.dll,Start' 'Remove value'
        Add-PlStarterActions -Items @($app, $run, $task, $r32, $same, $diff)
        # The entry matches by program and by command; it is offered once.
        @($app.Actions.Label) -join '|' | Should -BeExactly 'End process|Remove value: Agent|Disable task: \Agent update'
        $app.Actions[1].Note | Should -BeLike 'The startup entry Agent in HKCU Run starts this program.*'
        $app.Actions[2].Note | Should -BeLike 'The scheduled task \Agent update starts this program.*'
        @($r32.Actions.Label) -join '|' | Should -BeExactly 'End process|Remove value: Panel'
    }
    It 'gives the same actions when it runs again, and follows a change of what starts the process' {
        $p = New-TestProc 'C:\Windows\System32\svchost.exe' 'svchost.exe -k LocalService' 640
        $s = New-TestSvc 'W32Time' 640
        Add-PlStarterActions -Items @($p, $s)
        $first = @($p.Actions.Label) -join '|'
        Add-PlStarterActions -Items @($p, $s)
        @($p.Actions.Label) -join '|' | Should -BeExactly $first
        # Disabled since: the service row now offers to enable it, and so does the process row.
        $s.Actions = @([pscustomobject]@{ Label = 'Enable service (Manual start)'; Target = $s.Actions[0].Target; Desired = [pscustomobject]@{ Exists = $true; Start = 'Manual'; Status = $null }; CheckId = 'PERS-SERVICES'; Title = 'Enable'; Note = '' })
        Add-PlStarterActions -Items @($p, $s)
        @($p.Actions.Label) -join '|' | Should -BeExactly 'End process|Enable service (Manual start): W32Time'
        # Nothing starts it any more: only its own action is left.
        Add-PlStarterActions -Items @($p)
        @($p.Actions.Label) -join '|' | Should -BeExactly 'End process'
    }
    It 'changes nothing without processes, and reads a command the same way however it is spelled' {
        { Add-PlStarterActions -Items @() } | Should -Not -Throw
        { Add-PlStarterActions -Items @($null) } | Should -Not -Throw
        ConvertTo-PlCommandKey -Command '"C:\Tools\A B.exe"   /run' | Should -BeExactly 'c:\tools\a b.exe /run'
        ConvertTo-PlCommandKey -Command '%SystemRoot%\x.exe' | Should -BeExactly ((Expand-PlEnv '%SystemRoot%\x.exe').ToLowerInvariant())
        ConvertTo-PlCommandKey -Command '' | Should -BeExactly ''
    }
}

Describe 'Snapshots read each shared policy key once (1.11.0)' {
    It 'does not read the WOW6432Node paths of the shared policy keys' {
        $script:ReadPaths = New-Object System.Collections.Generic.List[string]
        Mock Get-PlCatalog { [pscustomobject]@{ checks = @() } }
        Mock Get-PlRegValues { $script:ReadPaths.Add($Path); @() }
        Mock Get-PlRegSubKeyNames { @() }
        foreach ($c in @('Get-PlServiceTable', 'Get-PlAuditTable', 'Get-PlSecPolTable', 'Get-PlMpPreference', 'Get-NetFirewallProfile', 'Get-NetFirewallRule',
                'Initialize-PlFeatureCache', 'Get-ScheduledTask', 'Get-PlStartupEntries', 'Get-PlStartupItemEntries', 'Get-PlEventLogTable')) {
            Mock -CommandName $c -MockWith { throw 'not read in this test' }
        }
        $null = @(Get-PlSnapshotEntries)
        @($script:ReadPaths | Where-Object { $_ -match 'WOW6432Node' }).Count | Should -Be 0
        $script:ReadPaths | Should -Contain 'HKLM\SOFTWARE\Policies'
        $script:ReadPaths | Should -Contain 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies'
    }
    It 'sets aside what an older reference recorded under them, and still compares the shared key' {
        $e = [pscustomobject]@{ Area = 'Policy'; Key = 'REGISTRY|HKLM\SOFTWARE\POLICIES\MICROSOFT\WINDOWS\SYSTEM|ENABLESMARTSCREEN'; Label = 'x'; Value = 'REG_DWORD 0 (0x0)'; CheckId = '' }
        $mk = { param($k, $v) [pscustomobject]@{ Area = 'Policy'; Key = $k; Label = 'x'; Value = $v; CheckId = '' } }
        $ref = [pscustomobject]@{ format = 1; areas = @('Policy'); entries = @(
            (& $mk 'REGISTRY|HKLM\SOFTWARE\POLICIES\MICROSOFT\WINDOWS\SYSTEM|ENABLESMARTSCREEN' 'REG_DWORD 1 (0x1)'),
            (& $mk 'REGISTRY|HKLM\SOFTWARE\WOW6432NODE\POLICIES\MICROSOFT\WINDOWS\SYSTEM|ENABLESMARTSCREEN' 'REG_DWORD 1 (0x1)'),
            (& $mk 'REGISTRY|HKLM\SOFTWARE\WOW6432NODE\POLICIES|TOPVALUE' 'REG_DWORD 1 (0x1)'),
            (& $mk 'REGISTRY|HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Policies\System|EnableLUA' 'REG_DWORD 1 (0x1)'),
            (& $mk 'REGISTRY|HKLM\SOFTWARE\WOW6432NODE\POLICYSTORE|X' 'REG_DWORD 1 (0x1)')) }
        $rows = @(Compare-PlSnapshot -Reference $ref -Entries @($e) -Unread @())
        ($rows | ForEach-Object { $_.Change + ' ' + $_.Key }) -join ' | ' | Should -Be ('Changed REGISTRY|HKLM\SOFTWARE\POLICIES\MICROSOFT\WINDOWS\SYSTEM|ENABLESMARTSCREEN | ' +
            'Only in reference REGISTRY|HKLM\SOFTWARE\WOW6432NODE\POLICYSTORE|X')
    }
}

Describe 'The data folder stays where it is unless its owner was read (1.11.0)' {
    It 'leaves the module folders of PowerShell 7 out of the module path of Windows PowerShell' {
        # The module path as Windows PowerShell 5.1 had it when PowerShell 7 from the Microsoft Store started it with Start-Process.
        $seen = 'C:\Users\u\Documents\PowerShell\Modules;C:\Program Files\PowerShell\Modules;c:\program files\windowsapps\microsoft.powershell_7.7.1.0_x64__8wekyb3d8bbwe\Modules;' +
            'C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules'
        $ps51 = 'C:\Windows\System32\WindowsPowerShell\v1.0'
        Get-PlDesktopModulePath -Path $seen -ShellHome $ps51 | Should -Be 'C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules'
        $plain = 'C:\Users\u\Documents\WindowsPowerShell\Modules;C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules'
        Get-PlDesktopModulePath -Path $plain -ShellHome $ps51 | Should -Be $plain
        Get-PlDesktopModulePath -Path 'C:\Program Files\PowerShell\7\Modules;;D:\Mods;d:\mods\' -ShellHome $ps51 | Should -Be 'D:\Mods;C:\Windows\System32\WindowsPowerShell\v1.0\Modules'
    }
    It 'moves the data folder aside only for an owner it read and does not trust' {
        $saved = @{}; foreach ($k in @('IsWindows', 'IsAdmin', 'DataDir', 'ReportDir', 'LogDir', 'TempDir', 'LogPath', 'JournalPath')) { $saved[$k] = $script:Pl[$k] }
        $root = Join-Path $TestDrive 'Palisade'
        $null = New-Item -ItemType Directory -Path $root -Force
        $programData = $env:ProgramData
        try {
            $env:ProgramData = [string]$TestDrive
            $script:Pl.IsWindows = $true; $script:Pl.IsAdmin = $true
            Mock Get-PlDataRoot { $root }
            Mock Protect-PlDirectory { $null }
            Mock New-PlProtectedDirectory { $null = New-Item -ItemType Directory -Path $Path }
            Mock Write-PlLog { $null }
            Mock Rename-Item { [System.IO.Directory]::Move($LiteralPath, (Join-Path (Split-Path -Parent $LiteralPath) $NewName)) }
            Mock Get-PlOwnerSid { throw "The 'Get-Acl' command was found in the module 'Microsoft.PowerShell.Security', but the module could not be loaded." }
            { Initialize-PlDataDir } | Should -Throw '*could not read who owns*left as it is*'
            Should -Invoke Rename-Item -Times 0 -Exactly
            # The folder that is there belongs to a user; the one Palisade makes in its place does not.
            $theirs = Join-Path $root 'theirs.txt'
            Set-Content -LiteralPath $theirs -Value 'x'
            Mock Get-PlOwnerSid { if (Test-Path -LiteralPath $theirs) { 'S-1-5-21-1-2-3-1001' } else { 'S-1-5-32-544' } }
            Initialize-PlDataDir
            Should -Invoke Rename-Item -Times 1 -Exactly -ParameterFilter { $NewName -like 'Palisade.untrusted-*' }
            Mock Get-PlOwnerSid { 'S-1-5-32-544' }
            Initialize-PlDataDir
            Should -Invoke Rename-Item -Times 1 -Exactly
        }
        finally { $env:ProgramData = $programData; foreach ($k in @($saved.Keys)) { $script:Pl[$k] = $saved[$k] } }
    }
    It 'reads owners in a Windows PowerShell that was given the module path of PowerShell 7' -Tag 'Windows' -Skip:(($env:OS -ne 'Windows_NT') -or -not (Get-Command pwsh.exe -ErrorAction SilentlyContinue)) {
        # Start-Process from PowerShell 7 passes its module path on; a process started with an explicit environment
        # gets the same, from either edition (PowerShell 7 cleans the path only when it runs powershell.exe itself).
        $ps7Path = (& pwsh.exe -NoProfile -Command '$env:PSModulePath' | Select-Object -First 1).Trim()
        $script:Ps7Path = $ps7Path
        function script:Invoke-Ps51([string]$Command) {
            $si = New-Object System.Diagnostics.ProcessStartInfo
            $si.FileName = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $si.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Command))
            $si.UseShellExecute = $false; $si.RedirectStandardOutput = $true; $si.RedirectStandardError = $true; $si.CreateNoWindow = $true
            $si.EnvironmentVariables['PSModulePath'] = $script:Ps7Path
            $pr = [System.Diagnostics.Process]::Start($si)
            $o = $pr.StandardOutput.ReadToEnd(); $null = $pr.StandardError.ReadToEnd(); $pr.WaitForExit()
            return $o.Trim()
        }
        # Without Palisade the condition is there: Get-Acl cannot be loaded. Not with every PowerShell 7: the Security
        # module of 7.2 loads in Windows PowerShell, so there either answer is the condition's.
        $pre = Invoke-Ps51 "try { (Get-Acl -LiteralPath `$env:SystemRoot -ErrorAction Stop).Owner } catch { 'failed' }"
        if ($PSVersionTable.PSVersion -ge [version]'7.3') { $pre | Should -Be 'failed' } else { $pre | Should -BeIn @('failed', 'NT SERVICE\TrustedInstaller') }
        $dist = Join-Path $script:RepoRoot 'dist/Palisade.ps1'
        Invoke-Ps51 ". '$dist' -EngineOnly; Get-PlOwnerSid -Path `$env:SystemRoot" | Should -Be 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    }
}

Describe 'Engine caches' {
    It 'parses the catalog and rules once per runspace, across state resets' {
        $a = Get-PlCatalog; $ra = Get-PlRules
        Initialize-PlState
        [object]::ReferenceEquals($a, (Get-PlCatalog)) | Should -BeTrue
        [object]::ReferenceEquals($ra, (Get-PlRules)) | Should -BeTrue
        (Get-PlCheckById 'NET-LLMNR') | Should -Not -BeNullOrEmpty
        (Get-PlCatalogTargetIndex).Count | Should -BeGreaterThan 400
    }
    It 'caches a failing provider once and lets Clear-PlCache retry it' {
        Initialize-PlState
        $script:calls = 0
        $fetch = { $script:calls++; throw 'component missing' }
        { Get-PlCachedValue -Key 'MpPref' -Fetch $fetch } | Should -Throw '*component missing*'
        { Get-PlCachedValue -Key 'MpPref' -Fetch $fetch } | Should -Throw '*component missing*'
        $script:calls | Should -Be 1
        Clear-PlCache -Kind MpPref
        Get-PlCachedValue -Key 'MpPref' -Fetch { 'ok' } | Should -Be 'ok'
        Get-PlCachedValue -Key 'MpPref' -Fetch { 'again' } | Should -Be 'ok'
    }
}

Describe 'Side effects (what each option does and may change)' {
    It 'every check says what it does and what people may notice, with a basis' {
        foreach ($c in @((Get-PlCatalog).checks)) {
            [string]$c.does | Should -Not -BeNullOrEmpty -Because $c.id
            ([string]$c.effects).Length | Should -BeGreaterThan 14 -Because $c.id
            $c.effBasis | Should -BeIn @('VERIFIED', 'INFERENCE') -Because $c.id
            if ($c.effBasis -eq 'VERIFIED') { @($c.effRefs).Count | Should -BeGreaterThan 0 -Because $c.id }
            foreach ($u in @($c.effRefs)) { $u | Should -Match '^https://' }
        }
    }
    It 'results carry the text and a tooltip that leads with what the check does' {
        $chk = Get-PlCheckById 'NET-SMBSIGNCLI'
        $r = New-PlResult -Check $chk
        $r.Does | Should -Be $chk.does
        $r.SideEffects | Should -Be $chk.effects
        $r.EffBasis | Should -Be 'VERIFIED'
        $r.Tip | Should -BeLike ('What it does: ' + $chk.does + '*')
        $r.Tip | Should -Match 'Side effects: '
    }
    It 'leaves out catalog advice that only repeats the side effects' {
        $q = @((Get-PlCatalog).checks | Where-Object { $_.quietNote }) | Select-Object -First 1
        $q | Should -Not -BeNullOrEmpty
        (New-PlResult -Check $q).Advice | Should -Be ''
        (New-PlResult -Check $q).Tip | Should -Not -Match 'Before you apply'
        $n = @((Get-PlCatalog).checks | Where-Object { -not $_.quietNote -and $_.impactNote }) | Select-Object -First 1
        (New-PlResult -Check $n).Advice | Should -Be $n.impactNote
    }
    It 'tooltips skip empty parts and advice that repeats the side effects' {
        Join-PlTip -Does '' -SideEffects 'X happens.' | Should -Be 'Side effects: X happens.'
        Join-PlTip -Does 'Does Y.' -SideEffects 'X happens.' -Advice 'X happens.' | Should -Be ("What it does: Does Y.`r`n`r`nSide effects: X happens.")
        Join-PlTip -Does '' -SideEffects '' | Should -Be ''
    }
    It 'planned changes carry the side effects into the review dialog' {
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $false; KeyExists = $false; Type = $null; Data = $null } }
        # LLMNR is on when the policy value is absent, so the recommended value (0) is planned.
        $items = @(New-PlPlan -CheckIds @('NET-LLMNR') -Mode Recommended)
        $items.Count | Should -Be 1
        $items[0].SideEffects | Should -Be (Get-PlCheckById 'NET-LLMNR').effects
        $items[0].Tip | Should -Match '^What it does: '
    }
    It 'inventory actions explain what disabling or removing an entry stops' {
        foreach ($l in @('Stop and disable service', 'Set service to Manual', 'Disable task', 'Disable firewall rule', 'Remove value', 'Clear AppInit_DLLs', 'Set LoadAppInit_DLLs to 0', 'Reset to explorer.exe', 'Reset to userinit.exe', 'Enable service (Manual start)', 'Enable task')) {
            (Get-PlActionEffects -Label $l).Length | Should -BeGreaterThan 40 -Because $l
        }
        Get-PlActionEffects -Label 'Something new' | Should -Match 'stops'
    }
    It 'the risk catalog export includes what each check does and its side effects' {
        $csv = @(Export-PlCatalog -Format Csv | ConvertFrom-Csv)
        $csv[0].PSObject.Properties.Name | Should -Contain 'SideEffects'
        @($csv | Where-Object { -not $_.SideEffects }).Count | Should -Be 0
        (Export-PlCatalog -Format Markdown) | Should -Match '\*\*Side effects \((verified|inferred)\)\.\*\*'
    }
}

Describe 'About: what this copy is and where it runs' {
    BeforeAll {
        $script:AboutFile = Join-Path $script:RepoRoot 'dist/Palisade.ps1'
        $script:AboutHash = (Get-FileHash -LiteralPath $script:AboutFile -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    It 'names the file with its SHA-256, the version and what the catalog holds' {
        $i = Get-PlAboutInfo -ScriptPath $script:AboutFile -StartSha256 ''
        $i.Name | Should -Be 'Palisade'
        $i.Version | Should -Be $script:PlVersion
        $i.Sha256 | Should -BeExactly $script:AboutHash
        $i.FileNote | Should -Be ''
        $i.File | Should -Be $script:AboutFile
        $cat = Get-PlCatalog
        $i.Checks | Should -Be @($cat.checks).Count
        ($i.Curated + $i.Baseline) | Should -Be $i.Checks
        $i.Baseline | Should -Be @($cat.checks | Where-Object { ([string]$_.id) -clike 'MSB-*' }).Count
        # What the file holds: on Windows 10 -ListToggles leaves out the switches of Windows 11 (1.36.0).
        $i.Toggles | Should -Be @($cat.checks | Where-Object { [string](Get-PlField $_ 'toggle' '') }).Count
        $i.Profiles | Should -Be @(Get-PlBuiltinProfiles).Count
        $i.BaselineName | Should -BeLike 'Microsoft Security Baseline*'
        $i.Attack | Should -Match '^Enterprise v\d+(\.\d+)*$'
        @($i.Notices).Count | Should -Be 4
        $i.PowerShell | Should -BeLike ('{0} (*' -f $PSVersionTable.PSVersion)
    }
    It 'says which build it is: the production build has no comments, the source build has' {
        (Get-PlAboutInfo -ScriptPath $script:AboutFile).Build | Should -BeLike 'production build*'
        $ps = [powershell]::Create()
        try {
            [void]$ps.AddScript({ param($Path) . $Path -EngineOnly; Initialize-PlState; (Get-PlAboutInfo -ScriptPath $Path).Build }).AddArgument((Join-Path $script:RepoRoot 'dist/Palisade.Source.ps1'))
            $out = @($ps.Invoke())
            @($ps.Streams.Error) | Should -BeNullOrEmpty
            [string]$out[-1] | Should -Be 'commented source build'
        }
        finally { $ps.Dispose() }
    }
    It 'keeps the hash taken at the start and says when the file on disk has another one, is gone, or was never there' {
        $old = '0' * 64
        $i = Get-PlAboutInfo -ScriptPath $script:AboutFile -StartSha256 $old
        $i.Sha256 | Should -Be $old
        $i.FileNote | Should -BeLike ('*has changed since Palisade started*' + $script:AboutHash + '*')
        $gone = Get-PlAboutInfo -ScriptPath (Join-Path $script:RepoRoot 'dist/NoSuchFile.ps1') -StartSha256 $old
        $gone.Sha256 | Should -Be $old
        $gone.FileNote | Should -BeLike '*no longer at this path*'
        $none = Get-PlAboutInfo -ScriptPath '' -StartSha256 ''
        $none.Sha256 | Should -Be ''
        $none.File | Should -Be ''
        $none.FileNote | Should -BeLike 'Not started from a file*'
    }
    It 'names the data folder without creating one, and the one in use when there is one' {
        $keep = @{}
        foreach ($k in @('DataDir', 'JournalPath', 'ReportDir', 'LogPath')) { $keep[$k] = $script:Pl[$k] }
        try {
            foreach ($k in @('DataDir', 'JournalPath', 'ReportDir', 'LogPath')) { $script:Pl[$k] = $null }
            $i = Get-PlAboutInfo -ScriptPath $script:AboutFile
            $root = [string](Get-PlDataRoot)
            $i.DataFolder | Should -Be $root
            if ($root) {
                $root | Should -BeLike '*Palisade'
                $i.Journal | Should -Be (Join-Path $root 'changes.jsonl')
                $i.Reports | Should -Be (Join-Path $root 'Reports')
                $i.Log | Should -Be (Join-Path (Join-Path $root 'Logs') ('palisade-' + (Get-Date -Format 'yyyyMMdd') + '.log'))
            }
            else { $i.Journal | Should -Be ''; $i.Log | Should -Be '' }
            $script:Pl.DataDir = 'X:\Data'; $script:Pl.JournalPath = 'X:\Data\changes.jsonl'; $script:Pl.ReportDir = 'X:\Data\Reports'; $script:Pl.LogPath = 'X:\Data\Logs\p.log'
            $j = Get-PlAboutInfo -ScriptPath $script:AboutFile
            $j.DataFolder | Should -Be 'X:\Data'
            $j.Journal | Should -Be 'X:\Data\changes.jsonl'
            $j.Log | Should -Be 'X:\Data\Logs\p.log'
        }
        finally { foreach ($k in @($keep.Keys)) { $script:Pl[$k] = $keep[$k] } }
    }
    It 'writes the facts, a command line for each everyday task, and the notices' {
        $i = Get-PlAboutInfo -ScriptPath $script:AboutFile
        $t = [string](Get-PlAboutText -Info $i)
        $lines = @($t -split "`r?`n")
        $lines[0] | Should -Be ('Palisade {0}, {1}' -f $script:PlVersion, $i.Build)
        # Copyright, license, website, contact and GitHub, as the AIP Linux Control Panel says them.
        $lines | Should -Contain 'Copyright    (c) 2026 TRUValue Information Security'
        $lines | Should -Contain 'License      MIT License'
        $lines | Should -Contain 'Website      https://truv.is'
        $lines | Should -Contain 'Contact      truvis.thornton@truv.is'
        # Where to send bugs, feedback, comments and questions, right under the contact (1.26.1).
        [array]::IndexOf($lines, 'Feedback     Send all bugs, feedback, comments and questions to truvis.thornton@truv.is.') | Should -Be (1 + [array]::IndexOf($lines, 'Contact      truvis.thornton@truv.is'))
        $lines | Should -Contain 'GitHub       https://github.com/Truvis/AIP-Palisade'
        [array]::IndexOf($lines, 'Copyright    (c) 2026 TRUValue Information Security') | Should -BeLessThan ([array]::IndexOf($lines, ($lines | Where-Object { $_ -clike 'SHA-256 *' } | Select-Object -First 1)))
        ($lines | Where-Object { $_ -clike 'SHA-256 *' }) | Should -BeLike ('*' + $script:AboutHash)
        $exe = 'powershell.exe'
        if ([string]$PSVersionTable.PSEdition -eq 'Core') { $exe = 'pwsh.exe' }
        @($script:PlAboutCommands).Count | Should -BeGreaterThan 5
        foreach ($c in @($script:PlAboutCommands)) {
            $want = ('    {0} -NoProfile -ExecutionPolicy Bypass -File "{1}" {2}' -f $exe, $script:AboutFile, $c.Args).TrimEnd()
            $lines | Should -Contain $want
        }
        foreach ($n in @($i.Notices)) { $lines | Should -Contain ('  ' + [string]$n) }
        $t | Should -Not -Match "`t"
    }
    It 'names only parameters of the script in its command lines' {
        $params = @((Get-Command -Name (Join-Path $script:RepoRoot 'dist/Palisade.ps1')).Parameters.Keys)
        foreach ($c in @($script:PlAboutCommands)) {
            foreach ($m in [regex]::Matches([string]$c.Args, '(?<![\w-])-([A-Za-z]+)')) { $params | Should -Contain $m.Groups[1].Value }
        }
    }
    It 'writes a hidden character in the path out, so a command line with it cannot be run by mistake' {
        $rlo = [string][char]0x202E
        $i = Get-PlAboutInfo -ScriptPath ('C:\Tools\Pal' + $rlo + 'cod.ps1') -StartSha256 ('a' * 64)
        $i.File | Should -Be 'C:\Tools\Pal<U+202E>cod.ps1'
        $t = [string](Get-PlAboutText -Info $i)
        $t.IndexOf($rlo, [StringComparison]::Ordinal) | Should -Be -1
        $t | Should -BeLike '*-File "C:\Tools\Pal<U+202E>cod.ps1" -About*'
    }
    It 'says why it cannot run in a constrained language mode, and nothing in the full language' {
        Get-PlLanguageModeRefusal -Mode 'FullLanguage' | Should -Be ''
        foreach ($m in @('ConstrainedLanguage', 'RestrictedLanguage', 'NoLanguage', '')) {
            $r = [string](Get-PlLanguageModeRefusal -Mode $m)
            $r | Should -BeLike 'Palisade cannot run here*'
            $r | Should -BeLike '*application control policy*'
            $r | Should -BeLike '*Nothing was read or changed.'
        }
        (Get-PlLanguageModeRefusal -Mode 'ConstrainedLanguage') | Should -BeLike '*ConstrainedLanguage mode*'
        (Get-PlLanguageModeRefusal -Mode 'ConstrainedLanguage') | Should -BeLike '*Have the script allowed by the policy*'
        # The engine loaded on its own, as the window does for background tasks: the file may be allowed, the text is not.
        $e = [string](Get-PlLanguageModeRefusal -Mode 'ConstrainedLanguage' -Engine)
        $e | Should -BeLike '*background tasks*'
        $e | Should -BeLike '*Try the command line*'
        $e | Should -Not -BeLike '*Have the script allowed*'
        Get-PlLanguageModeRefusal -Mode 'FullLanguage' -Engine | Should -Be ''
    }
}

Describe 'Batch rows of the change journal' {
    It 'reads as failed when a change in it failed, as not effective when one did not take effect, and as applied otherwise' {
        $mk = { param($b, $res) [pscustomobject]@{ Line = 1; Trusted = $true; Entry = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); batch = $b; time = '2026-01-01T00:00:00Z'; result = $res; source = 's'; action = 'Harden'; computer = 'PC'; user = 'u' } } }
        $recs = @((& $mk 'b-ok' 'Applied'), (& $mk 'b-ok' 'Applied'), (& $mk 'b-ne' 'Applied'), (& $mk 'b-ne' 'NotEffective'), (& $mk 'b-bad' 'NotEffective'), (& $mk 'b-bad' 'Failed'), (& $mk 'b-bad' 'Applied'))
        $rows = @(Get-PlJournalBatches -Records $recs)
        $rows.Count | Should -Be 3
        ($rows | Where-Object { $_.Batch -eq 'b-ok' }).Result | Should -Be 'Applied'
        ($rows | Where-Object { $_.Batch -eq 'b-ne' }).Result | Should -Be 'NotEffective'
        ($rows | Where-Object { $_.Batch -eq 'b-bad' }).Result | Should -Be 'Failed'
        # The row style of the list reads these two: a row without them is a binding error WPF does not show.
        foreach ($r in $rows) { @($r.PSObject.Properties.Name) | Should -Contain 'Result'; @($r.PSObject.Properties.Name) | Should -Contain 'Trusted' }
    }
}

Describe 'Themes: named colours, the choice of theme and the window as assembled' {
    BeforeAll {
        function script:Get-TestLuminance {
            param([string]$Hex)
            $h = $Hex.TrimStart('#')
            $h = $h.Substring($h.Length - 6)
            $lum = 0.0
            $weights = @(0.2126, 0.7152, 0.0722)
            for ($i = 0; $i -lt 3; $i++) {
                $c = [Convert]::ToInt32($h.Substring(2 * $i, 2), 16) / 255.0
                if ($c -le 0.04045) { $lin = $c / 12.92 } else { $lin = [Math]::Pow(($c + 0.055) / 1.055, 2.4) }
                $lum += $weights[$i] * $lin
            }
            return $lum
        }
        function script:Get-TestContrast {
            param([string]$A, [string]$B)
            $la = Get-TestLuminance -Hex $A
            $lb = Get-TestLuminance -Hex $B
            return ([Math]::Max($la, $lb) + 0.05) / ([Math]::Min($la, $lb) + 0.05)
        }
        $script:WindowDefs = [ordered]@{ PlMainXaml = $script:PlMainXaml; PlReviewXaml = $script:PlReviewXaml; PlItemXaml = $script:PlItemXaml; PlAboutXaml = $script:PlAboutXaml }
    }
    It 'takes the theme that was asked for, and otherwise follows Windows: contrast theme, then the app mode, then Light' {
        foreach ($hc in @($true, $false)) {
            foreach ($apps in @($null, $true, $false, 1, 0)) {
                foreach ($req in @('Auto', 'auto', '', 'Follow Windows', 'Contrast', 'light ', 'Light', 'LIGHT', 'graphite', 'Graphite', 'classic', 'Classic', 'sand', 'OCEAN', 'Midnight', 'forest', 'cyberpunk', 'STARSHIP', 'Phosphor', 'Neon')) {
                    $want = 'Light'
                    if ($hc) { $want = 'Contrast' }
                    elseif ($null -ne $apps -and -not $apps) { $want = 'Graphite' }
                    $low = $req.ToLowerInvariant()
                    foreach ($named in @('Light', 'Graphite', 'Classic', 'Sand', 'Ocean', 'Midnight', 'Forest', 'Cyberpunk', 'Starship', 'Phosphor')) { if ($low -eq $named.ToLowerInvariant()) { $want = $named } }
                    Resolve-PlTheme -Requested $req -HighContrast $hc -AppsUseLight $apps | Should -BeExactly $want -Because ("requested '{0}', contrast theme {1}, apps use light {2}" -f $req, $hc, $apps)
                }
            }
        }
        Resolve-PlTheme | Should -BeExactly 'Light'
    }
    It 'draws its nine themes with its own controls and leaves Classic and a contrast theme to the Windows controls' {
        foreach ($t in @('Light', 'Graphite', 'Sand', 'Ocean', 'Midnight', 'Forest', 'Cyberpunk', 'Starship', 'Phosphor')) { Get-PlThemeVariant -Theme $t | Should -Be 'Own' -Because $t }
        Get-PlThemeVariant -Theme 'Neon' | Should -Be 'Stock'
        Get-PlThemeVariant -Theme 'Classic' | Should -Be 'Stock'
        Get-PlThemeVariant -Theme 'Contrast' | Should -Be 'Stock'
        Get-PlThemeVariant -Theme '' | Should -Be 'Stock'
    }
    It 'has every colour name once, with a colour in every theme and a Windows system colour' {
        $names = @($script:PlThemeTable | ForEach-Object { ([string]$_).Split('|')[0] })
        $names.Count | Should -BeGreaterThan 30
        @($names | Sort-Object -Unique).Count | Should -Be $names.Count
        @($script:PlThemeNames)[-1] | Should -Be 'Contrast'
        foreach ($t in @($script:PlThemeNames | Where-Object { $_ -ne 'Contrast' })) {
            $c = Get-PlThemeColors -Theme $t
            (@($c.Keys) -join ',') | Should -BeExactly ($names -join ',')
            foreach ($k in @($c.Keys)) { [string]$c[$k] | Should -Match '^#(?:[0-9A-F]{6}|[0-9A-F]{8})$' -Because "$t $k" }
        }
        $sys = Get-PlThemeColors -Theme 'Contrast'
        foreach ($k in @($sys.Keys)) { [string]$sys[$k] | Should -BeIn @('Window', 'WindowText', 'Control', 'ControlText', 'Highlight', 'HighlightText', 'HotTrack', 'GrayText', 'Transparent') -Because $k }
        { Get-PlThemeColors -Theme 'Neon' } | Should -Throw '*Unknown theme*'
        { Get-PlThemeColors -Theme 'light' } | Should -Throw '*Unknown theme*'
    }
    It 'keeps text readable in every theme but Classic: <Fg> on <Bg> reaches <Need> to 1' -ForEach @(
        @{ Fg = 'Text'; Bg = 'Surface'; Need = 4.5 }, @{ Fg = 'Text'; Bg = 'Alt'; Need = 4.5 }, @{ Fg = 'Muted'; Bg = 'Win'; Need = 4.5 }, @{ Fg = 'HeaderFg'; Bg = 'Header'; Need = 4.5 }
        @{ Fg = 'PrimaryFg'; Bg = 'PrimaryBg'; Need = 4.5 }, @{ Fg = 'BtnFg'; Bg = 'BtnBg'; Need = 4.5 }, @{ Fg = 'SelFg'; Bg = 'Sel'; Need = 4.5 }, @{ Fg = 'NA'; Bg = 'Alt'; Need = 4.5 }
        @{ Fg = 'Fail'; Bg = 'Alt'; Need = 4.5 }, @{ Fg = 'Warn'; Bg = 'Untrusted'; Need = 4.5 }, @{ Fg = 'Pass'; Bg = 'Alt'; Need = 4.5 }, @{ Fg = 'Accent'; Bg = 'Win'; Need = 3.0 }
        @{ Fg = 'Thumb'; Bg = 'Alt'; Need = 3.0 }, @{ Fg = 'BtnBorder'; Bg = 'Win'; Need = 3.0 }
    ) {
        foreach ($t in @($script:PlThemeNames | Where-Object { $_ -ne 'Contrast' -and $_ -ne 'Classic' })) {
            $c = Get-PlThemeColors -Theme $t
            Get-TestContrast -A ([string]$c[$Fg]) -B ([string]$c[$Bg]) | Should -BeGreaterOrEqual $Need -Because ('{0}: {1} on {2}' -f $t, $c[$Fg], $c[$Bg])
        }
    }
    It 'measures contrast as WCAG does (black on white is 21 to 1, #767676 on white passes 4.5 and #777777 does not)' {
        [Math]::Round((Get-TestContrast -A '#000000' -B '#FFFFFF'), 6) | Should -Be 21
        Get-TestContrast -A '#767676' -B '#FFFFFF' | Should -BeGreaterOrEqual 4.5
        Get-TestContrast -A '#777777' -B '#FFFFFF' | Should -BeLessThan 4.5
    }
    It 'reads the Windows app mode: light, dark, the taskbar mode as fallback, and nothing when Windows does not say' {
        $script:ThemeReg = @{ AppsUseLightTheme = 0; SystemUsesLightTheme = 1 }
        Mock Get-PlRegValue { return $script:ThemeReg[[string]$Name] } -ParameterFilter { [string]$Path -like '*\Themes\Personalize' }
        Get-PlAppsUseLight | Should -BeFalse
        $script:ThemeReg = @{ AppsUseLightTheme = 1; SystemUsesLightTheme = 0 }
        Get-PlAppsUseLight | Should -BeTrue
        $script:ThemeReg = @{ SystemUsesLightTheme = 0 }
        Get-PlAppsUseLight | Should -BeFalse
        $script:ThemeReg = @{ AppsUseLightTheme = 'not a number'; SystemUsesLightTheme = 1 }
        Get-PlAppsUseLight | Should -BeTrue
        $script:ThemeReg = @{}
        Get-PlAppsUseLight | Should -Be $null
    }
    It 'carries a theme to a restarted Palisade as one of the fixed theme names, and nothing else' {
        (@(Get-PlThemeArguments -Requested 'graphite') -join ' ') | Should -BeExactly '-Theme Graphite'
        (@(Get-PlThemeArguments -Requested 'midnight') -join ' ') | Should -BeExactly '-Theme Midnight'
        (@(Get-PlThemeArguments -Requested 'Sand') -join ' ') | Should -BeExactly '-Theme Sand'
        (@(Get-PlThemeArguments -Requested 'LIGHT') -join ' ') | Should -BeExactly '-Theme Light'
        (@(Get-PlThemeArguments -Requested 'Classic') -join ' ') | Should -BeExactly '-Theme Classic'
        foreach ($bad in @('Auto', '', 'Light -Apply', 'Graphite"', 'Light;calc', '-Theme', 'Contrast', 'Neon', 'Ocean2')) { @(Get-PlThemeArguments -Requested $bad).Count | Should -Be 0 -Because $bad }
    }
    It 'gives -Theme to the window and reports it as ignored by every mode without one' {
        (Get-PlRunMode -Bound @{ Theme = 'Graphite' }).Mode | Should -Be 'Gui'
        @((Get-PlRunMode -Bound @{ Theme = 'Graphite'; NoElevate = [switch]$true }).Ignored).Count | Should -Be 0
        foreach ($other in @(@{ NoGui = [switch]$true }, @{ About = [switch]$true }, @{ ListChecks = [switch]$true }, @{ Snapshot = 'C:\x.json' }, @{ Profile = 'Baseline' }, @{ Journal = [switch]$true })) {
            $b = @{ Theme = 'Light' }
            foreach ($k in @($other.Keys)) { $b[$k] = $other[$k] }
            $r = Get-PlRunMode -Bound $b
            $r.Mode | Should -Not -Be 'Gui'
            @($r.Ignored) | Should -Contain 'Theme'
        }
    }
    It 'accepts only Auto and the theme names on the command line' {
        $p = (Get-Command -Name (Join-Path $script:RepoRoot 'dist/Palisade.ps1')).Parameters['Theme']
        $set = @($p.Attributes | Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] })[0]
        (@($set.ValidValues) -join ',') | Should -BeExactly 'Auto,Light,Graphite,Sand,Ocean,Midnight,Forest,Cyberpunk,Starship,Phosphor,Classic'
        # The command line takes exactly what can be asked for (Get-PlThemeChoices), and Auto.
        (@($set.ValidValues | Where-Object { $_ -ne 'Auto' } | Sort-Object) -join ',') | Should -BeExactly (@(Get-PlThemeChoices | Sort-Object) -join ',')
        (@(Get-PlThemeChoices -Picked) -join ',') | Should -BeExactly 'Light,Graphite,Sand,Ocean,Midnight,Forest,Cyberpunk,Starship,Phosphor'
        foreach ($t in @('Graphite', 'Midnight', 'Forest', 'Cyberpunk', 'Starship', 'Phosphor')) { Test-PlThemeDark -Theme $t | Should -BeTrue -Because $t }
        foreach ($t in @('Light', 'Sand', 'Ocean', 'Classic', 'Contrast', '', 'Neon')) { Test-PlThemeDark -Theme $t | Should -BeFalse -Because $t }
    }
    It 'assembles <_> with the own templates and the title bar, or with the stock styles and no frame, as well-formed XML' -ForEach @('PlMainXaml', 'PlReviewXaml', 'PlItemXaml', 'PlAboutXaml') {
        $x = [string]$script:WindowDefs[$_]
        $own = Get-PlWindowXaml -Xaml $x -Own $true
        $stock = Get-PlWindowXaml -Xaml $x -Own $false
        foreach ($t in @($own, $stock)) {
            $t | Should -Not -Match 'PL-(?:BASE-STYLES|FRAME-HEAD|FRAME-TAIL)'
            { [xml]$t } | Should -Not -Throw
            ([xml]$t).DocumentElement.LocalName | Should -Be 'Window'
            # One content element besides the resources: the frame, or the content of the window itself.
            @(([xml]$t).DocumentElement.ChildNodes | Where-Object { $_.NodeType -eq 'Element' -and $_.LocalName -ne 'Window.Resources' }).Count | Should -Be 1
        }
        $own | Should -Match 'x:Name="PlChromeBar"'
        $own | Should -Match 'x:Name="PART_ContentHost"'
        $stock | Should -Not -Match 'PlChrome'
        # The stock styles keep the look of the Windows controls. Two templates there are not a control's look: the mark
        # of a column that only reports (PlGridCheck, a CheckBox drawn as a check mark or nothing) and a grid cell with
        # room around its text (the stock cell ignores Padding).
        (@([regex]::Matches($stock, '<ControlTemplate TargetType="([^"]+)"') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique) -join ',') | Should -BeExactly 'CheckBox,DataGridCell'
        foreach ($key in @('PlButton', 'PlDataGrid', 'PlToolTip', 'PlGridCheck')) {
            $own | Should -Match ('<Style x:Key="{0}" ' -f $key)
            $stock | Should -Match ('<Style x:Key="{0}" ' -f $key)
        }
    }
    It 'refuses a window definition that lacks one of its markers' {
        $x = [string]$script:WindowDefs['PlAboutXaml']
        { Get-PlWindowXaml -Xaml $x.Replace('<!--PL-FRAME-TAIL-->', '') -Own $true } | Should -Throw '*lacks the marker*'
        { Get-PlWindowXaml -Xaml $x.Replace('<!--PL-BASE-STYLES-->', '') -Own $false } | Should -Throw '*lacks the marker*'
    }
    It 'takes every colour of a window by name: no fixed colour is left in a window definition, and every name is in the table' {
        $names = @($script:PlThemeTable | ForEach-Object { ([string]$_).Split('|')[0] })
        foreach ($k in @($script:WindowDefs.Keys)) {
            $x = [string]$script:WindowDefs[$k]
            [regex]::Matches($x, '="#[0-9A-Fa-f]{3,8}"').Count | Should -Be 0 -Because $k
            foreach ($m in [regex]::Matches($x, '\{DynamicResource Pl\.(\w+)\}')) { $names | Should -Contain $m.Groups[1].Value -Because $k }
        }
        foreach ($m in [regex]::Matches(($script:PlStylesOwn + $script:PlChromeHead), '\{DynamicResource Pl\.(\w+)\}')) { $names | Should -Contain $m.Groups[1].Value }
        [regex]::Matches($script:PlStylesOwn, '="#[0-9A-Fa-f]{3,8}"').Count | Should -Be 0
    }
    It 'says in the About text which theme is in use' {
        $keepT = $script:PlTheme; $keepR = $script:PlThemeRequested
        try {
            $script:PlTheme = ''; $script:PlThemeRequested = 'Auto'
            Get-PlThemeLabel | Should -BeLike 'set when the window opens*'
            $script:PlTheme = 'Graphite'
            Get-PlThemeLabel | Should -Be 'Graphite (follows the Windows app mode)'
            $script:PlThemeRequested = 'Graphite'
            Get-PlThemeLabel | Should -Be 'Graphite (chosen with -Theme or in the window)'
            $script:PlTheme = 'Contrast'; $script:PlThemeRequested = 'Auto'
            Get-PlThemeLabel | Should -BeLike 'the Windows contrast theme*'
            $script:PlTheme = 'Light'
            $i = Get-PlAboutInfo -ScriptPath (Join-Path $script:RepoRoot 'dist/Palisade.ps1')
            $i.Theme | Should -Be 'Light (follows the Windows app mode)'
            @((Get-PlAboutText -Info $i) -split "`r?`n") | Should -Contain ('{0,-12} {1}' -f 'Theme', $i.Theme)
        }
        finally { $script:PlTheme = $keepT; $script:PlThemeRequested = $keepR }
    }
}

Describe 'Builds (commented source and compact production)' {
    BeforeAll {
        $script:SrcBuild = Join-Path $script:RepoRoot 'dist/Palisade.Source.ps1'
        $script:ProdBuild = Join-Path $script:RepoRoot 'dist/Palisade.ps1'
        function Get-Tokens {
            param([string]$Path)
            $t = $null; $e = $null
            [void][System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$t, [ref]$e)
            @($e).Count | Should -Be 0 -Because ('{0} must parse without errors' -f $Path)
            return $t
        }
    }
    It 'both builds exist and the production build is smaller' {
        (Get-Item -LiteralPath $script:SrcBuild).Length | Should -BeGreaterThan (Get-Item -LiteralPath $script:ProdBuild).Length
    }
    It 'PowerShell tokenizes both builds to the same code (comments and line breaks aside)' {
        $skip = @('Comment', 'NewLine', 'EndOfInput')
        $a = @(Get-Tokens -Path $script:SrcBuild | Where-Object { $skip -notcontains [string]$_.Kind } | ForEach-Object { [string]$_.Kind + ':' + $_.Text })
        $b = @(Get-Tokens -Path $script:ProdBuild | Where-Object { $skip -notcontains [string]$_.Kind } | ForEach-Object { [string]$_.Kind + ':' + $_.Text })
        $a.Count | Should -Be $b.Count
        ($a -join "`n") -ceq ($b -join "`n") | Should -BeTrue
    }
    It 'the production build keeps only the script help block and the build notice as comments' {
        $c = @(Get-Tokens -Path $script:ProdBuild | Where-Object { [string]$_.Kind -eq 'Comment' })
        $c.Count | Should -Be 2
        $c[0].Text | Should -Match '\.SYNOPSIS'
        $c[1].Text | Should -BeLike '# Production build:*'
    }
    It 'every function in the source build has comment-based help with a synopsis' {
        $t = $null; $e = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:SrcBuild, [ref]$t, [ref]$e)
        $fns = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | Where-Object { $_.Name -like '*-Pl*' })
        $fns.Count | Should -BeGreaterThan 250
        foreach ($f in $fns) { $f.GetHelpContent().Synopsis | Should -Not -BeNullOrEmpty -Because $f.Name }
    }
}

Describe 'Window definitions' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeAll {
        function script:Invoke-ThemeSta {
            <# Runs a script text on an STA thread (WPF needs one; Pester may run on an MTA thread in PowerShell 7) with the built script loaded. #>
            param([string]$Body)
            $rs = [runspacefactory]::CreateRunspace()
            $rs.ApartmentState = [System.Threading.ApartmentState]::STA
            $rs.Open()
            try {
                $ps = [powershell]::Create()
                $ps.Runspace = $rs
                $head = "param(`$ScriptPath)`n`$ErrorActionPreference = 'Stop'`n. `$ScriptPath -EngineOnly`nInitialize-PlState`nInitialize-PlWpf`n"
                [void]$ps.AddScript($head + $Body, $false).AddArgument((Join-Path $script:RepoRoot 'dist/Palisade.ps1'))
                $out = @($ps.Invoke())
                $err = @($ps.Streams.Error | ForEach-Object { 'ERROR ' + [string]$_ + ' ' + $_.InvocationInfo.PositionMessage })
                $ps.Dispose()
                return @($out + $err)
            }
            finally { $rs.Dispose() }
        }
    }
    It 'builds every window in every theme, with every control the code uses, each button and tab with an icon and a tooltip, and a brush for every colour name' {
        $out = Invoke-ThemeSta -Body @'
$defs = [ordered]@{ PlMainXaml = $script:PlMainXaml; PlReviewXaml = $script:PlReviewXaml; PlItemXaml = $script:PlItemXaml; PlAboutXaml = $script:PlAboutXaml }
if ($defs.Count -ne 4) { 'expected the main window, the review dialog, the details window and the About window' }
# Not $theme: names are not case-sensitive, and Palisade's -Theme parameter only takes the names of the command line.
foreach ($themeName in @($script:PlThemeNames)) {
    $script:PlTheme = $themeName
    $own = ((Get-PlThemeVariant -Theme $themeName) -eq 'Own')
    $colors = Get-PlThemeColors -Theme $themeName
    foreach ($name in @($defs.Keys)) {
        $x = [string]$defs[$name]
        $tag = $themeName + ' ' + $name + ': '
        $w = New-PlWindow -Xaml $x
        $win = $w.Window
        foreach ($m in [regex]::Matches($x, 'x:Name="([^"]+)"')) { if ($null -eq $w.C[$m.Groups[1].Value]) { $tag + 'missing ' + $m.Groups[1].Value } }
        # Not \b: it would also count each <TabItem.Header> property element as a tab.
        $n = [regex]::Matches($x, '<(?:Button|TabItem)[\s/>]').Count
        $icons = [regex]::Matches($x, 'Style="\{StaticResource (?:Tab)?Icon\}"').Count
        if ($icons -lt $n) { $tag + "only $icons icons for $n buttons and tabs" }
        foreach ($m in [regex]::Matches($x, '<(?:Button|CheckBox|ComboBox) x:Name="([^"]+)"')) {
            $el = $win.FindName($m.Groups[1].Value)
            if ($null -ne $el -and [string]::IsNullOrWhiteSpace([string]$el.ToolTip)) { $tag + 'no tooltip on ' + $m.Groups[1].Value }
        }
        foreach ($k in @($colors.Keys)) { if ($win.Resources[('Pl.' + [string]$k)] -isnot [System.Windows.Media.Brush]) { $tag + 'no brush for ' + $k } }
        if ($win.Background -isnot [System.Windows.Media.SolidColorBrush]) { $tag + 'the window has no background brush' }
        elseif ($themeName -ne 'Contrast' -and [string]$win.Background.Color -ne ('#FF' + ([string]$colors['Win']).Substring(1))) { $tag + 'the background is ' + [string]$win.Background.Color }
        if ($win.Foreground -isnot [System.Windows.Media.SolidColorBrush]) { $tag + 'the window has no text brush' }
        $bar = $win.FindName('PlChromeBar')
        $chrome = [System.Windows.Shell.WindowChrome]::GetWindowChrome($win)
        if ($own -ne ($null -ne $bar)) { $tag + 'title bar frame present: ' + ($null -ne $bar) }
        $dark = Test-PlThemeDark -Theme $themeName
        if ($dark -ne ($null -ne $chrome)) { $tag + 'own title bar attached: ' + ($null -ne $chrome) }
        if ($own) {
            if (($bar.Visibility -eq [System.Windows.Visibility]::Visible) -ne $dark) { $tag + 'title bar shown: ' + [string]$bar.Visibility }
            foreach ($b in @('BtnChromeMin', 'BtnChromeMax', 'BtnChromeClose', 'TxtChromeTitle', 'PlChromeFrame', 'ImgChromeLogo')) { if ($null -eq $win.FindName($b)) { $tag + 'missing ' + $b } }
        }
        # The icon comes from the icon file, which WPF uses as it is (see Get-PlLogoIcon), and each logo shape has the outline.
        if ($win.Icon -isnot [System.Windows.Media.Imaging.BitmapFrame] -or $win.Icon.Decoder -isnot [System.Windows.Media.Imaging.IconBitmapDecoder]) { $tag + 'no icon from the icon file' }
        if (@('PlMainXaml', 'PlAboutXaml') -contains $name -and $null -eq $win.FindName('ImgLogo')) { $tag + 'no logo' }
        foreach ($logo in @('ImgLogo', 'ImgChromeLogo')) {
            $shape = $win.FindName($logo)
            if ($null -ne $shape -and ($null -eq $shape.Data -or $shape.Data.Bounds.Width -ne 17 -or $shape.Data.Bounds.Height -ne 21)) { $tag + 'no outline in ' + $logo }
            if ($null -ne $shape -and $shape.Fill -isnot [System.Windows.Media.SolidColorBrush]) { $tag + 'no fill in ' + $logo }
        }
        $win.Close()
    }
}
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }
    It 'shows a column that only reports as a mark that cannot be clicked, with an explanation, in every theme' {
        $out = Invoke-ThemeSta -Body @'
$seen = 0
foreach ($themeName in @('Classic', 'Light', 'Midnight')) {
    $script:PlTheme = $themeName
    foreach ($def in @($script:PlMainXaml, $script:PlReviewXaml)) {
        $w = New-PlWindow -Xaml ([string]$def)
        foreach ($m in [regex]::Matches([string]$def, '<DataGrid x:Name="([^"]+)"')) {
            $g = $w.Window.FindName($m.Groups[1].Value)
            foreach ($col in @($g.Columns | Where-Object { $_ -is [System.Windows.Controls.DataGridCheckBoxColumn] })) {
                $seen++
                $tag = $themeName + ' ' + $m.Groups[1].Value + ' ' + [string]$col.Header + ': '
                if (-not $col.IsReadOnly) { $tag + 'can be edited' }
                if ([string]::IsNullOrWhiteSpace([string][System.Windows.Controls.ToolTipService]::GetToolTip($col))) { $tag + 'no explanation' }
                $hit = @($col.ElementStyle.Setters | Where-Object { $_.Property.Name -eq 'IsHitTestVisible' })
                if ($hit.Count -ne 1 -or [bool]$hit[0].Value) { $tag + 'reacts to the pointer' }
                if ($null -eq $col.CellStyle) { $tag + 'no cell style for the explanation' }
                # The mark: the check mark glyph when true, nothing when false, never a box.
                $cb = New-Object System.Windows.Controls.CheckBox
                $cb.Style = $col.ElementStyle
                foreach ($state in @($true, $false)) {
                    $cb.IsChecked = $state
                    [void]$cb.ApplyTemplate()
                    $mark = $cb.Template.FindName('Mark', $cb)
                    $want = if ($state) { [string][char]0xE73E } else { '' }
                    if ($null -eq $mark) { $tag + 'no mark in the template' } elseif ([string]$mark.Text -ne $want) { $tag + 'shows ' + [string]$mark.Text + ' for ' + $state }
                }
            }
        }
        $w.Window.Close()
    }
}
if ($seen -lt 18) { 'only ' + $seen + ' mark columns were found' }
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }
    It 'switches an open window between Light and Graphite: the colours and the title bar follow at once, and back' {
        $out = Invoke-ThemeSta -Body @'
$script:PlTheme = 'Light'
$w = New-PlWindow -Xaml $script:PlAboutXaml
$win = $w.Window
$light = [string]$win.Background.Color
Set-PlWindowTheme -Window $win -Theme 'Graphite'
$dark = [string]$win.Background.Color
if ($dark -eq $light) { 'the background did not change' }
if ($dark -ne ('#FF' + ([string](Get-PlThemeColors -Theme 'Graphite')['Win']).Substring(1))) { 'the background is ' + $dark }
if ($null -eq [System.Windows.Shell.WindowChrome]::GetWindowChrome($win)) { 'no own title bar in Graphite' }
if ($win.FindName('PlChromeBar').Visibility -ne [System.Windows.Visibility]::Visible) { 'the title bar is hidden in Graphite' }
if ($win.FindName('PlChromeFrame').BorderThickness.Left -ne 1) { 'no edge around the window in Graphite' }
Set-PlWindowTheme -Window $win -Theme 'Light'
if ([string]$win.Background.Color -ne $light) { 'the background did not come back' }
if ($null -ne [System.Windows.Shell.WindowChrome]::GetWindowChrome($win)) { 'the own title bar stayed in Light' }
if ($win.FindName('PlChromeBar').Visibility -ne [System.Windows.Visibility]::Collapsed) { 'the title bar stayed visible in Light' }
if ($win.FindName('PlChromeFrame').BorderThickness.Left -ne 0) { 'the edge stayed in Light' }
$win.Close()
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }
    It 'offers the theme choice in the main window for its own themes only, and applies a choice' {
        $out = Invoke-ThemeSta -Body @'
$script:PlThemeRequested = 'Graphite'
New-PlMainWindow
$c = $script:Ui.C
if ($script:PlTheme -ne 'Graphite') { 'the theme is ' + $script:PlTheme }
if ($c.CmbTheme.Visibility -ne [System.Windows.Visibility]::Visible) { 'the theme choice is hidden' }
if ([int]$c.CmbTheme.SelectedIndex -ne 2) { 'the choice shows ' + [string]$c.CmbTheme.SelectedItem }
if ((@($c.CmbTheme.ItemsSource) -join ',') -ne 'Follow Windows,Light,Graphite,Sand,Ocean,Midnight,Forest,Cyberpunk,Starship,Phosphor') { 'the list is ' + (@($c.CmbTheme.ItemsSource) -join ',') }
$c.CmbTheme.SelectedIndex = 1
if ($script:PlTheme -ne 'Light' -or $script:PlThemeRequested -ne 'Light') { 'choosing Light gave ' + $script:PlTheme }
if ($null -ne [System.Windows.Shell.WindowChrome]::GetWindowChrome($script:Ui.Window)) { 'the own title bar stayed after choosing Light' }
# Each further theme: its colours at once, and the own title bar exactly for the dark ones.
foreach ($pick in @('Sand', 'Ocean', 'Midnight', 'Forest', 'Cyberpunk', 'Starship', 'Phosphor')) {
    $c.CmbTheme.SelectedIndex = [Array]::IndexOf([string[]]@($c.CmbTheme.ItemsSource), $pick)
    if ($script:PlTheme -ne $pick) { 'choosing ' + $pick + ' gave ' + $script:PlTheme }
    $want = '#FF' + ([string](Get-PlThemeColors -Theme $pick)['Win']).Substring(1)
    if ([string]$script:Ui.Window.Background.Color -ne $want) { $pick + ': the background is ' + [string]$script:Ui.Window.Background.Color }
    $hasBar = ($null -ne [System.Windows.Shell.WindowChrome]::GetWindowChrome($script:Ui.Window))
    if ($hasBar -ne (Test-PlThemeDark -Theme $pick)) { $pick + ': own title bar ' + $hasBar }
}
$script:Ui.Window.Close()
$script:PlTheme = ''
$script:PlThemeRequested = 'Classic'
New-PlMainWindow
if ($script:PlTheme -ne 'Classic') { 'the theme is ' + $script:PlTheme }
if ($script:Ui.C.CmbTheme.Visibility -ne [System.Windows.Visibility]::Collapsed -or $script:Ui.C.TxtTheme.Visibility -ne [System.Windows.Visibility]::Collapsed) { 'the theme choice shows in Classic' }
$script:Ui.Window.Close()
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }
    It 'sets a progress bar at once and never leaves it animated: the value read back is the value set' {
        $out = Invoke-ThemeSta -Body @'
$bar = New-Object System.Windows.Controls.ProgressBar
Set-PlProgress -Bar $bar -Value 40
Set-PlProgress -Bar $bar -Value 10
$bar.BeginAnimation([System.Windows.Controls.Primitives.RangeBase]::ValueProperty, $null)
if ([double]$bar.Value -ne 10) { 'the bar holds ' + [string]$bar.Value }
Set-PlProgress -Bar $bar -Value 0
if ([double]$bar.Value -ne 0) { 'a reset left ' + [string]$bar.Value }
Set-PlProgress -Bar $null -Value 5
Start-PlEntrance -Element $null
Start-PlEntrance -Element 'not an element'
if ((Test-PlMotion) -isnot [bool]) { 'Test-PlMotion does not answer yes or no' }
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }
    It 'draws the logo from one outline: in the window, in the icon and in the picture for the README' {
        $out = Invoke-ThemeSta -Body @'
$root = Split-Path -Parent (Split-Path -Parent $ScriptPath)
$logo = Get-Content -Raw -LiteralPath (Join-Path $root 'gen/logo.json') | ConvertFrom-Json
if ($script:PlLogoPath -cne $logo.path) { 'the script has another outline than gen/logo.json' }
if ($script:PlLogoIco -cne $logo.ico) { 'the script has another icon than gen/logo.json' }
$g = [System.Windows.Media.Geometry]::Parse($script:PlLogoPath)
$b = $g.Bounds
if ($b.Left -lt 0 -or $b.Top -lt 0 -or $b.Right -gt 24 -or $b.Bottom -gt 24) { 'the outline leaves its 24 x 24 box: ' + $b }
if ([string]$g.FillRule -ne 'Nonzero') { 'fill rule ' + $g.FillRule }
# One figure: the rail joins the stakes, so the shape fills the same under either fill rule.
$figures = [System.Windows.Media.PathGeometry]::CreateFromGeometry($g).Figures.Count
if ($figures -ne 1) { "$figures figures" }
$share = $g.GetArea() / 576
$icon = Get-PlLogoIcon
if ($null -eq $icon) { 'no icon' }
else {
    $sizes = @($icon.Decoder.Frames | ForEach-Object { $_.PixelWidth })
    if (($sizes -join ',') -ne (@($logo.sizes) -join ',')) { 'icon sizes ' + ($sizes -join ',') }
    foreach ($f in $icon.Decoder.Frames) {
        $px = New-Object byte[] ($f.PixelWidth * $f.PixelHeight * 4)
        $f.CopyPixels($px, $f.PixelWidth * 4, 0)
        $ink = 0.0; $wrong = 0
        for ($i = 0; $i -lt $px.Length; $i += 4) {
            $ink += $px[$i + 3] / 255.0
            if ($px[$i + 3] -gt 0 -and ($px[$i] -ne 0x24 -or $px[$i + 1] -ne 0x70 -or $px[$i + 2] -ne 0xE8)) { $wrong++ }
        }
        # Each frame covers as much of its square as the outline covers of its box.
        $got = $ink / ($f.PixelWidth * $f.PixelHeight)
        if ([Math]::Abs($got - $share) -gt 0.01) { '{0} px: {1:N3} of the square drawn, the outline covers {2:N3}' -f $f.PixelWidth, $got, $share }
        if ($wrong) { '{0} px: {1} pixels not in the brand colour' -f $f.PixelWidth, $wrong }
    }
}
$svg = Get-Content -Raw -LiteralPath (Join-Path $root 'docs/screens/logo.svg')
$m = [regex]::Match($svg, ' d="M([^"]+) Z"')
if (-not $m.Success -or ('F1 M' + $m.Groups[1].Value + ' Z') -cne $script:PlLogoPath) { 'docs/screens/logo.svg has another outline' }
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }
}

Describe 'Tools Palisade runs: quoted, timed and read in full (1.13.0)' {
    BeforeAll {
        # The parser every console program built with the C runtime uses for its arguments.
        if ($env:OS -eq 'Windows_NT' -and -not ('PlTestArgv.Native' -as [type])) {
            Add-Type -Namespace PlTestArgv -Name Native -MemberDefinition @'
[DllImport("shell32.dll", SetLastError = true)] public static extern IntPtr CommandLineToArgvW([MarshalAs(UnmanagedType.LPWStr)] string lpCmdLine, out int pNumArgs);
[DllImport("kernel32.dll")] public static extern IntPtr LocalFree(IntPtr hMem);
public static string[] Split(string line) {
    int n; IntPtr p = CommandLineToArgvW(line, out n);
    if (p == IntPtr.Zero) { throw new System.ComponentModel.Win32Exception(); }
    try {
        string[] a = new string[n];
        for (int i = 0; i < n; i++) { a[i] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(p, i * IntPtr.Size)); }
        return a;
    } finally { LocalFree(p); }
}
'@
        }
    }
    It 'quotes only what needs quotes, and doubles the backslashes before a quote' {
        ConvertTo-PlNativeArgument -Text 'abc' | Should -BeExactly 'abc'
        ConvertTo-PlNativeArgument -Text 'C:\path\' | Should -BeExactly 'C:\path\'
        ConvertTo-PlNativeArgument -Text '\\server\share' | Should -BeExactly '\\server\share'
        ConvertTo-PlNativeArgument -Text '' | Should -BeExactly '""'
        ConvertTo-PlNativeArgument -Text $null | Should -BeExactly '""'
        ConvertTo-PlNativeArgument -Text 'a b' | Should -BeExactly '"a b"'
        ConvertTo-PlNativeArgument -Text 'C:\Program Files\x\' | Should -BeExactly '"C:\Program Files\x\\"'
        ConvertTo-PlNativeArgument -Text 'say "hi"' | Should -BeExactly '"say \"hi\""'
        ConvertTo-PlNativeArgument -Text 'a\"b' | Should -BeExactly '"a\\\"b"'
        ConvertTo-PlNativeArgument -Text ('tab' + [char]9 + 'x') | Should -BeExactly ('"tab' + [char]9 + 'x"')
    }
    It 'gives Windows back every argument unchanged, as the C runtime splits a command line' -Skip:($env:OS -ne 'Windows_NT') {
        $cases = @('abc', '', 'a b', 'C:\Program Files\x\', 'C:\path\', 'say "hi"', 'a\"b', 'a\\\"b', '\\server\share\', 'end\\', '"', '\', ' ', 'x y\\', ('tab' + [char]9 + 'x'),
            'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion', '/enum', '{current}', 'C:\Windows\Temp\pl 1.inf', ('two' + [char]10 + 'lines'))
        $line = 'tool.exe ' + (@($cases | ForEach-Object { ConvertTo-PlNativeArgument -Text $_ }) -join ' ')
        $back = @([PlTestArgv.Native]::Split($line))
        $back.Count | Should -Be ($cases.Count + 1)
        for ($i = 0; $i -lt $cases.Count; $i++) { $back[$i + 1] | Should -BeExactly $cases[$i] -Because ('argument ' + $i) }
    }
    It 'splits what a tool wrote into the lines PowerShell would give' {
        @(ConvertTo-PlOutputLines -Text '').Count | Should -Be 0
        @(ConvertTo-PlOutputLines -Text $null).Count | Should -Be 0
        (@(ConvertTo-PlOutputLines -Text "a`r`nb`r`n") -join '|') | Should -BeExactly 'a|b'
        (@(ConvertTo-PlOutputLines -Text "a`nb") -join '|') | Should -BeExactly 'a|b'
        (@(ConvertTo-PlOutputLines -Text "a`n`nb`n") -join '|') | Should -BeExactly 'a||b'
        @(ConvertTo-PlOutputLines -Text "`n").Count | Should -Be 1
    }
    It 'returns the exit code and the output, then the errors, of a tool' -Skip:($env:OS -ne 'Windows_NT') {
        $cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
        $r = Invoke-PlNative -FilePath $cmd -Arguments @('/d', '/c', 'echo one& echo two>&2& echo three& exit /b 3')
        $r.ExitCode | Should -Be 3
        (@($r.Output) -join '|') | Should -BeExactly 'one|three|two'
        $r.Output.GetType() | Should -Be ([string[]])
        $r = Invoke-PlNative -FilePath $cmd -Arguments @('/d', '/c', 'exit /b 0')
        $r.ExitCode | Should -Be 0
        @($r.Output).Count | Should -Be 0
    }
    It 'stops a tool that does not finish in time and says so' -Skip:($env:OS -ne 'Windows_NT') {
        $ping = Join-Path $env:SystemRoot 'System32\PING.EXE'
        $before = @(Get-Process -Name 'PING' -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        { Invoke-PlNative -FilePath $ping -Arguments @('-n', '30', '127.0.0.1') -TimeoutSec 1 } | Should -Throw '*PING.EXE did not finish within 1 s and was stopped.*'
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 15
        $left = @(Get-Process -Name 'PING' -ErrorAction SilentlyContinue | Where-Object { $before -notcontains $_.Id })
        $left.Count | Should -Be 0 -Because 'the tool that ran out of time was stopped'
    }
    It 'throws for a tool that is not there' -Skip:($env:OS -ne 'Windows_NT') {
        { Invoke-PlNative -FilePath (Join-Path $env:SystemRoot 'System32\no-such-tool-pl.exe') -Arguments @() } | Should -Throw
    }
}

Describe 'Reads that fail are said, never taken as safe (1.13.0)' {
    BeforeEach {
        Initialize-PlState
        Mock Write-PlLog { return }
    }
    It 'notes a registry key that denied reading, and gives the notes made since a count' {
        $n0 = [int]$script:Pl.RegUnreadCount
        Get-PlRegUnreadSince -Since $n0 | Should -BeExactly ''
        foreach ($k in 1..4) { Add-PlRegUnread -Path ('HKLM\SOFTWARE\K' + $k) -ErrorRecord $null }
        Get-PlRegUnreadSince -Since $n0 | Should -BeExactly '4 registry key(s) could not be read, for example HKLM\SOFTWARE\K1: error; HKLM\SOFTWARE\K2: error; HKLM\SOFTWARE\K3: error'
        Get-PlRegUnreadSince -Since ($n0 + 2) | Should -BeExactly '2 registry key(s) could not be read, for example HKLM\SOFTWARE\K3: error; HKLM\SOFTWARE\K4: error'
        Get-PlRegUnreadSince -Since ($n0 + 4) | Should -BeExactly ''
    }
    It 'keeps the last 200 notes, so a scan late in a long session still names its keys' {
        foreach ($k in 1..450) { Add-PlRegUnread -Path ('HKLM\SOFTWARE\K' + $k) -ErrorRecord $null }
        $script:Pl.RegUnread.Count | Should -Be 200
        $script:Pl.RegUnreadCount | Should -Be 450
        Get-PlRegUnreadSince -Since 449 | Should -BeExactly '1 registry key(s) could not be read, for example HKLM\SOFTWARE\K450: error'
        # Notes older than the 200 kept are still counted, without examples.
        Get-PlRegUnreadSince -Since 0 | Should -BeLike '450 registry key(s) could not be read, for example HKLM\SOFTWARE\K251: error;*'
    }
    It 'counts a key that denies reading, and not a key that is not there' -Skip:($env:OS -ne 'Windows_NT') {
        $n0 = [int]$script:Pl.RegUnreadCount
        Get-PlRegValue -Path 'HKLM\SOFTWARE\Palisade-NoSuchKey-1F3A' -Name 'x' | Should -BeNullOrEmpty
        $script:Pl.RegUnreadCount | Should -Be $n0
        # HKLM\SECURITY\Policy is readable by SYSTEM only, also from an elevated PowerShell.
        Get-PlRegValue -Path 'HKLM\SECURITY\Policy\PolAdtEv' -Name '' | Should -BeNullOrEmpty
        $script:Pl.RegUnreadCount | Should -Be ($n0 + 1)
        Get-PlRegUnreadSince -Since $n0 | Should -BeLike '1 registry key(s) could not be read, for example HKLM\SECURITY\Policy\PolAdtEv: *'
    }
    It 'turns the pass of a check whose evaluator met an unreadable key into Not evaluated, and leaves a fail as it is' {
        function script:Test-FakeEvalUnread {
            param($Check, $Inventory)
            Add-PlRegUnread -Path 'HKLM\SOFTWARE\Denied' -ErrorRecord $null
            New-PlEval 'Pass' 'Nothing set' 'Read from the key.' 'Default'
        }
        function script:Test-FakeEvalUnreadFail {
            param($Check, $Inventory)
            Add-PlRegUnread -Path 'HKLM\SOFTWARE\Denied' -ErrorRecord $null
            New-PlEval 'Fail' 'Weak' '' 'Changed'
        }
        function script:Test-FakeEvalClean {
            param($Check, $Inventory)
            New-PlEval 'Pass' 'Nothing set' '' 'Default'
        }
        $script:Pl.IsAdmin = $true
        $base = Get-PlCheckById 'PLAT-BCD'
        $c = $base.PSObject.Copy(); $c.eval = 'Test-FakeEvalUnread'
        $r = Invoke-PlCheck -Check $c -Inventory $null
        $r.Status | Should -Be 'Error'
        $r.Current | Should -BeExactly 'Not evaluated: 1 registry key(s) could not be read, for example HKLM\SOFTWARE\Denied: error'
        $r.Detail | Should -BeLike 'It would pass on what was read: Nothing set. Read from the key.'
        $c.eval = 'Test-FakeEvalUnreadFail'
        (Invoke-PlCheck -Check $c -Inventory $null).Status | Should -Be 'Fail'
        $c.eval = 'Test-FakeEvalClean'
        (Invoke-PlCheck -Check $c -Inventory $null).Status | Should -Be 'Pass' -Because 'a note made before the check is not the check''s'
    }
    It 'marks the checks a part of the inventory feeds when a key it read denied reading' {
        # Elevated: without elevation RA-RMM names such a key in its answer instead (1.24.2), and this test
        # must not depend on how the suites are started.
        $script:Pl.IsAdmin = $true
        Mock Get-PlInvPolicies { Add-PlRegUnread -Path 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender' -ErrorRecord $null; New-PlInvItem -Kind 'Policy' -Name 'x = 1' }
        Mock Get-PlInvSoftware { Add-PlRegUnread -Path 'HKLM\SOFTWARE\Denied' -ErrorRecord $null; New-PlInvItem -Kind 'Software' -Name 'Tool' }
        Mock Get-PlInvNetwork { New-PlInvItem -Kind 'Share' -Name 'S' }
        $items = @(Get-PlInventory -Only @('Policies', 'Software', 'Network'))
        $items.Count | Should -Be 3
        @($script:Pl.InvErrors['PERS-POLICY']) | Should -Be @('The Policies part of the inventory: 1 registry key(s) could not be read, for example HKLM\SOFTWARE\Policies\Microsoft\Windows Defender: error.')
        @($script:Pl.InvErrors['UPD-EOLSOFT']) | Should -Be @('The Software part of the inventory: 1 registry key(s) could not be read, for example HKLM\SOFTWARE\Denied: error.')
        @($script:Pl.InvErrors['RA-RMM']) | Should -Be @('The Software part of the inventory: 1 registry key(s) could not be read, for example HKLM\SOFTWARE\Denied: error.')
        $script:Pl.InvErrors.ContainsKey('FW-RULES') | Should -BeFalse -Because 'the part that read every key it opened is complete'
        $script:Pl.InvNotes.Count | Should -Be 0
        Should -Invoke Write-PlLog -ParameterFilter { $Message -like 'Inventory Policies: 1 registry key*' }
    }
    It 'counts a key that was read twice once, and splits the keys by whether they matter (1.24.1)' {
        function script:Test-FakeMatters {
            param([string]$Path)
            $Path -notlike '*\Aside*'
        }
        $n0 = [int]$script:Pl.RegUnreadCount
        foreach ($k in @('HKLM\SOFTWARE\A', 'HKLM\SOFTWARE\A', 'HKLM\SOFTWARE\Aside1', 'HKLM\SOFTWARE\Aside1', 'HKLM\SOFTWARE\Aside2')) { Add-PlRegUnread -Path $k -ErrorRecord $null }
        Get-PlRegUnreadSince -Since $n0 | Should -BeExactly '3 registry key(s) could not be read, for example HKLM\SOFTWARE\A: error; HKLM\SOFTWARE\Aside1: error; HKLM\SOFTWARE\Aside2: error'
        Get-PlRegUnreadSince -Since $n0 -Matters 'Test-FakeMatters' | Should -BeExactly '1 registry key(s) could not be read, for example HKLM\SOFTWARE\A: error'
        Get-PlRegUnreadSince -Since $n0 -Matters 'Test-FakeMatters' -Aside | Should -BeExactly '2 registry key(s) could not be read, for example HKLM\SOFTWARE\Aside1: error; HKLM\SOFTWARE\Aside2: error'
        $n1 = [int]$script:Pl.RegUnreadCount
        Add-PlRegUnread -Path 'HKLM\SOFTWARE\Aside3' -ErrorRecord $null
        Get-PlRegUnreadSince -Since $n1 -Matters 'Test-FakeMatters' | Should -BeExactly ''
        Get-PlRegUnreadSince -Since $n1 -Matters 'Test-FakeMatters' -Aside | Should -BeExactly '1 registry key(s) could not be read, for example HKLM\SOFTWARE\Aside3: error'
        # Notes no longer kept cannot be judged: they count as keys that matter, and never as keys set aside.
        foreach ($k in 1..250) { Add-PlRegUnread -Path ('HKLM\SOFTWARE\Aside-' + $k) -ErrorRecord $null }
        Get-PlRegUnreadSince -Since $n1 -Matters 'Test-FakeMatters' | Should -BeExactly '51 registry key(s) could not be read'
        Get-PlRegUnreadSince -Since $n1 -Matters 'Test-FakeMatters' -Aside | Should -BeLike '200 registry key(s) could not be read, for example HKLM\SOFTWARE\Aside-51: error;*'
    }
    It 'charges a key read for some checks to those checks alone (1.24.1)' {
        $n0 = [int]$script:Pl.RegUnreadCount
        $script:Pl.ReadFor = @('PERS-ASEP')
        Add-PlRegUnread -Path 'HKLM\SOFTWARE\ForAsep' -ErrorRecord $null
        $script:Pl.ReadFor = $null
        Add-PlRegUnread -Path 'HKLM\SOFTWARE\ForAll' -ErrorRecord $null
        Get-PlRegUnreadSince -Since $n0 | Should -BeExactly '2 registry key(s) could not be read, for example HKLM\SOFTWARE\ForAsep: error; HKLM\SOFTWARE\ForAll: error'
        Get-PlRegUnreadSince -Since $n0 -CheckId 'PERS-ASEP' | Should -BeExactly '2 registry key(s) could not be read, for example HKLM\SOFTWARE\ForAsep: error; HKLM\SOFTWARE\ForAll: error'
        Get-PlRegUnreadSince -Since $n0 -CheckId 'PERS-WINLOGON' | Should -BeExactly '1 registry key(s) could not be read, for example HKLM\SOFTWARE\ForAll: error'
        $n1 = [int]$script:Pl.RegUnreadCount
        Mock Get-PlInvPersistence {
            $script:Pl.ReadFor = @('PERS-ASEP')
            Add-PlRegUnread -Path 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\DefenderAgentScan.exe' -ErrorRecord $null
            New-PlInvItem -Kind 'Persistence' -Name 'x'
        }
        # The note on the other profiles of the PC has its own tests (1.28.0); here it would depend on the test PC,
        # which may have another profile, such as the ADMIN_ account of Administrator protection (1.30.0).
        Mock Add-PlOtherUsersNote { return }
        $null = @(Get-PlInventory -Only @('Persistence'))
        $script:Pl.ReadFor | Should -BeNullOrEmpty -Because 'the inventory sets it back after each part'
        @($script:Pl.InvErrors.Keys) | Should -Be @('PERS-ASEP')
        @($script:Pl.InvErrors['PERS-ASEP']) | Should -Be @('The Persistence part of the inventory: 1 registry key(s) could not be read, for example HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\DefenderAgentScan.exe: error.')
        $script:Pl.InvNotes.Count | Should -Be 0 -Because 'a check that never read the key need not name it'
        Should -Invoke Write-PlLog -ParameterFilter { $Message -like 'Inventory Persistence: 1 registry key*' -and $Level -eq 'Warn' }
    }
    It 'reads each watched place for the check of its row (1.24.1)' {
        Mock Get-PlWatchedPlaces { [pscustomobject]@{ Over = $false; Places = @(, @(([string]$Key + '\Probe.exe'), 'Probe.exe')) } }
        Mock Get-PlWatchedContent { $script:SeenFor += , @([string]$Entry.id, (@($script:Pl.ReadFor) -join ',')); if ([string]$Entry.id -eq 'ifeoverifier') { Add-PlRegUnread -Path $Path -ErrorRecord $null } }
        $script:SeenFor = @()
        $script:Pl.ReadFor = @('BEFORE')
        $null = @(Get-PlWatchedItems)
        $script:Pl.ReadFor | Should -Be @('BEFORE') -Because 'the caller gets its own back'
        $rows = @((Get-PlRules).asep | Where-Object { [string]$_.mode -ne 'special' })
        @($script:SeenFor).Count | Should -BeGreaterThan 0
        foreach ($s in $script:SeenFor) {
            $row = @($rows | Where-Object { [string]$_.id -eq $s[0] })[0]
            $s[1] | Should -BeExactly ([string]$row.check) -Because $s[0]
        }
        $ver = @($script:Pl.RegUnread | Where-Object { [string]$_.Path -like '*\Image File Execution Options\Probe.exe' })
        $ver.Count | Should -Be 2
        foreach ($v in $ver) { @($v.For) | Should -Be @('PERS-ASEP') }
    }
    It 'reads the start of a key pattern that every match has: <Pattern>' -TestCases @(
        @{ Pattern = '(?i)\\policies\\microsoft\\windows defender$'; Want = '\policies\microsoft\windows defender' }
        @{ Pattern = '(?i)\\policies\\microsoft\\windows defender\\exclusions\\'; Want = '\policies\microsoft\windows defender\exclusions\' }
        @{ Pattern = '(?i)\\policies\\microsoft\\windowsfirewall\\(?:domainprofile|privateprofile)$'; Want = '\policies\microsoft\windowsfirewall\' }
        @{ Pattern = 'Abc\.D'; Want = 'abc.d' }
        @{ Pattern = 'ab*c'; Want = 'a' }
        @{ Pattern = 'ab?c'; Want = 'a' }
        @{ Pattern = 'ab{2}c'; Want = 'a' }
        @{ Pattern = 'ab+c'; Want = 'a' }
        @{ Pattern = 'abc|xyz'; Want = '' }
        @{ Pattern = '(?:a|b)c'; Want = '' }
        @{ Pattern = 'ab[|]c'; Want = 'ab' }
        @{ Pattern = '\dabc'; Want = '' }
        @{ Pattern = '\\dabc'; Want = '\dabc' }
        @{ Pattern = '.abc'; Want = '' }
        @{ Pattern = '^abc'; Want = '' }
        @{ Pattern = ''; Want = '' }
    ) {
        param($Pattern, $Want)
        Get-PlRegexLiteralPrefix -Pattern $Pattern | Should -BeExactly $Want
    }
    It 'takes a policy key that could not be read as judged when a rule looks at it, above it or below it: <Path> <Want>' -TestCases @(
        @{ Path = 'HKLM\SOFTWARE\Policies'; Want = $true }
        @{ Path = 'HKCU\SOFTWARE\Policies\Microsoft'; Want = $true }
        @{ Path = 'HKLM\SOFTWARE\Policies\Microsoft\Windows'; Want = $true }
        @{ Path = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender'; Want = $true }
        @{ Path = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions'; Want = $true }
        @{ Path = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths'; Want = $true }
        @{ Path = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging'; Want = $true }
        @{ Path = 'hklm\software\policies\microsoft\windows\windowsupdate\au'; Want = $true }
        @{ Path = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet'; Want = $true }
        # Below a key a rule names to its end, and a name that only starts like one: the rule fits neither. Up to
        # 1.33.0 both were taken as judged; Defender locks Policy Manager for administrators as well (1.34.0).
        @{ Path = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager'; Want = $false }
        @{ Path = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet\Sub'; Want = $false }
        @{ Path = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender Security Center'; Want = $false }
        # Outside the two roots the walk reads.
        @{ Path = 'HKLM\SOFTWARE\WOW6432Node\Policies\Vendor'; Want = $true }
        @{ Path = 'HKLM\SOFTWARE\PoliciesX\Vendor'; Want = $true }
        @{ Path = 'HKU\S-1-5-21-1\SOFTWARE\Policies\Vendor'; Want = $true }
        # Keys none of the rules looks at.
        @{ Path = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection\Task'; Want = $false }
        @{ Path = 'hklm\software\policies\microsoft\windows advanced threat protection\task'; Want = $false }
        @{ Path = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection'; Want = $false }
        @{ Path = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsStore'; Want = $false }
        @{ Path = 'HKCU\SOFTWARE\Policies\Mozilla\Firefox'; Want = $false }
        # App-Bound Encryption of the browser has a rule since 1.33.0.
        @{ Path = 'HKCU\SOFTWARE\Policies\Google\Chrome'; Want = $true }
    ) {
        param($Path, $Want)
        Test-PlPolicyKeyJudged -Path $Path | Should -Be $Want
    }
    It 'takes every policy key as judged when a rule pattern does not start at \Policies\' {
        $real = Get-PlRules
        @($real.policyWeak).Count | Should -BeGreaterThan 20
        foreach ($p in @($real.policyWeak)) { Get-PlRegexLiteralPrefix -Pattern ([string]$p.keyRe) | Should -BeLike '\policies\*' -Because ([string]$p.keyRe) }
        Mock Get-PlRules { [pscustomobject]@{ policyWeak = @([pscustomobject]@{ keyRe = '(?i)\\policies\\vendor$' }, [pscustomobject]@{ keyRe = '(?i)(?:\\policies)\\other$' }) } }
        Test-PlPolicyKeyJudged -Path 'HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection\Task' | Should -BeTrue
        Mock Get-PlRules { [pscustomobject]@{ policyWeak = @([pscustomobject]@{ keyRe = '(?i)\\policies\\vendor$' }) } }
        Test-PlPolicyKeyJudged -Path 'HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection\Task' | Should -BeFalse
        Test-PlPolicyKeyJudged -Path 'HKLM\SOFTWARE\Policies\Vendor' | Should -BeTrue
        Test-PlPolicyKeyJudged -Path 'HKLM\SOFTWARE\Policies\Vendor\Sub' | Should -BeFalse
        # A pattern that does not end there fits the keys below: without an end, with one more part, with \$ as a letter.
        foreach ($c in @(@('(?i)\\policies\\vendor', 'Vendor\Sub'), @('(?i)\\policies\\vendor\\', 'Vendor\Sub'), @('(?i)\\policies\\vendor(\\sub)?$', 'Vendor\Sub'), @('(?i)\\policies\\vendor\$', 'Vendor$\Sub'))) {
            $script:OneRule = $c[0]
            Mock Get-PlRules { [pscustomobject]@{ policyWeak = @([pscustomobject]@{ keyRe = $script:OneRule }) } }
            Test-PlPolicyKeyJudged -Path ('HKLM\SOFTWARE\Policies\' + $c[1]) | Should -BeTrue -Because $c[0]
        }
    }
    It 'passes PERS-POLICY with a note when the only key it could not read is one no rule looks at (1.24.1)' {
        $task = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection\Task'
        $script:TaskKey = $task
        $script:Denied = New-Object System.Management.Automation.ErrorRecord((New-Object System.Security.SecurityException('Requested registry access is not allowed.')), 'Denied', 'PermissionDenied', $null)
        # The walk reads a key twice, its values and then its subkeys: one key.
        Mock Get-PlInvPolicies { Add-PlRegUnread -Path $script:TaskKey -ErrorRecord $script:Denied; Add-PlRegUnread -Path $script:TaskKey -ErrorRecord $script:Denied }
        $items = @(Get-PlInventory -Only @('Policies'))
        $script:Pl.InvErrors.ContainsKey('PERS-POLICY') | Should -BeFalse
        # Windows ends its message with a full stop; the sentence does not add a second one.
        $note = 'The Policies part of the inventory: 1 registry key(s) could not be read, for example ' + $task + ': Requested registry access is not allowed. No policy this check judges is read from these keys or from keys below them.'
        @($script:Pl.InvNotes['PERS-POLICY']) | Should -Be @($note)
        Should -Invoke Write-PlLog -ParameterFilter { $Message -like 'Inventory Policies: 1 registry key*where no rule looks' }
        Should -Invoke Write-PlLog -Exactly -Times 0 -ParameterFilter { $Level -eq 'Warn' }
        $chk = Get-PlCheckById 'PERS-POLICY'
        $r = Test-PlInventoryFinding -Check $chk -Inventory $items
        $r.Status | Should -Be 'Pass'
        $r.Current | Should -BeExactly 'No findings'
        $r.Detail | Should -BeExactly $note
        # With a finding, the note follows the list.
        $hit = New-PlInvItem -Kind 'Policy' -Name 'EnableFirewall = 0' -Location 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile'
        Set-PlInvMinSeverity $hit 'Critical' 'Firewall profile disabled by policy'
        Add-PlFinding $hit 'PERS-POLICY'
        Complete-PlInvItem $hit
        $script:Pl.Cache.Remove('FindingIndex')
        $r = Test-PlInventoryFinding -Check $chk -Inventory @($hit)
        $r.Status | Should -Be 'Fail'
        $r.Detail | Should -BeLike ('*Firewall profile disabled by policy*' + "`r`n" + $note)
        # A key a rule looks at, next to it: Error, and the note is still said.
        $script:Pl.Cache.Remove('FindingIndex')
        Mock Get-PlInvPolicies { Add-PlRegUnread -Path $script:TaskKey -ErrorRecord $script:Denied; Add-PlRegUnread -Path 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths' -ErrorRecord $script:Denied }
        $items = @(Get-PlInventory -Only @('Policies'))
        $r = Test-PlInventoryFinding -Check $chk -Inventory $items
        $r.Status | Should -Be 'Error'
        $r.Detail | Should -BeExactly ('The Policies part of the inventory: 1 registry key(s) could not be read, for example HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths: Requested registry access is not allowed.' + "`r`n" + $note)
    }
    It 'refuses a security policy export that failed or holds no password policy or rights' {
        Mock Get-PlSystemTool { 'secedit.exe' }
        Mock Invoke-PlNative { [System.IO.File]::WriteAllText([string]$Arguments[2], "[Unicode]`r`nUnicode=yes`r`n[System Access]`r`nMinimumPasswordLength = 8`r`n", [System.Text.Encoding]::Unicode); [pscustomobject]@{ ExitCode = 0; Output = [string[]]@() } }
        Clear-PlCache
        { Get-PlSecPolTable } | Should -Throw '*wrote no `[Privilege Rights`] section*'
        Mock Invoke-PlNative { [System.IO.File]::WriteAllText([string]$Arguments[2], "[System Access]`r`n[Privilege Rights]`r`n", [System.Text.Encoding]::Unicode); [pscustomobject]@{ ExitCode = 5; Output = [string[]]@('Access is denied.') } }
        Clear-PlCache
        { Get-PlSecPolTable } | Should -Throw '*secedit /export failed (5): Access is denied.*'
        Mock Invoke-PlNative { [System.IO.File]::WriteAllText([string]$Arguments[2], "[System Access]`r`nMinimumPasswordLength = 8`r`n[Privilege Rights]`r`nSeDebugPrivilege = *S-1-5-32-544`r`n", [System.Text.Encoding]::Unicode); [pscustomobject]@{ ExitCode = 0; Output = [string[]]@() } }
        Clear-PlCache
        $t = Get-PlSecPolTable
        $t['System Access']['MinimumPasswordLength'] | Should -Be '8'
    }
    It 'reads the boot options by number from the boot store of the entry bcdedit names' {
        $guid = '{ab273281-f6d2-11ee-a660-b758ee04c5a4}'
        $lines = @('Windows Boot Loader', '-------------------', ('identifier              ' + $guid), 'device                  partition=C:')
        Mock Test-PlRegKey { $Path -eq ('HKLM\BCD00000000\Objects\' + $guid + '\Elements') }
        Mock Get-PlRegValue {
            switch -Wildcard ($Path) {
                '*\16000049' { return , [byte[]]@(1) }
                '*\16000009' { return , [byte[]]@(0) }
                '*\250000e0' { return , [byte[]]@(1, 0, 0, 0, 0, 0, 0, 0) }
                default { return $null }
            }
        }
        $el = Get-PlBcdElements -Lines $lines
        $el['testsigning'] | Should -BeTrue
        $el['recoveryenabled'] | Should -BeFalse
        $el['bootstatuspolicy'] | Should -Be 1
        $el.ContainsKey('debug') | Should -BeFalse -Because 'an option the entry does not set is left out, as bcdedit leaves it out'
        Get-PlBcdElements -Lines @('no entry here') | Should -BeNullOrEmpty
        Get-PlBcdElements -Lines @('identifier {00000000-0000-0000-0000-000000000000}') | Should -BeNullOrEmpty -Because 'the store has no such entry'
    }
    It 'judges the boot options by number in any language, and by the words of the languages it knows otherwise' {
        Mock Get-PlSystemTool { 'bcdedit.exe' }
        Mock Invoke-PlNative { [pscustomobject]@{ ExitCode = 0; Output = [string[]]@('identifier {x}') } }
        $script:BcdMap = New-PlMap; $script:BcdMap['testsigning'] = $false; $script:BcdMap['recoveryenabled'] = $true; $script:BcdMap['bootstatuspolicy'] = [long]0
        Mock Get-PlBcdElements { $script:BcdMap }
        $r = Test-PlBcd -Check $null -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.Detail | Should -BeLike 'Read by number from the boot store*'
        $script:BcdMap['testsigning'] = $true; $script:BcdMap['recoveryenabled'] = $false; $script:BcdMap['bootstatuspolicy'] = [long]1
        $r = Test-PlBcd -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -BeExactly 'testsigning = Yes; recoveryenabled = No (T1490); bootstatuspolicy = IgnoreAllFailures (T1490)'
        $r.DefaultState | Should -Be 'Changed'
        # The text of a German and of a Turkish Windows, when the store cannot be read by number.
        Mock Get-PlBcdElements { $null }
        Mock Invoke-PlNative { [pscustomobject]@{ ExitCode = 0; Output = [string[]]@('testsigning             Ja', 'debug                   Nein', 'recoveryenabled         Nein', ('bootdebug               Hay' + [char]0x0131 + 'r'), 'bootstatuspolicy        IgnoreAllFailures') } }
        $r = Test-PlBcd -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -BeExactly 'testsigning = Ja; recoveryenabled = Nein (T1490); bootstatuspolicy = IgnoreAllFailures (T1490)'
        $r.Detail | Should -BeLike '*Read from the text of bcdedit*'
        Mock Invoke-PlNative { [pscustomobject]@{ ExitCode = 0; Output = [string[]]@('testsigning             Non', 'recoveryenabled         Oui') } }
        (Test-PlBcd -Check $null -Inventory $null).Status | Should -Be 'Pass'
    }
    It 'agrees with what bcdedit prints on this PC' -Skip:(-not $script:Elevated) {
        $r = Invoke-PlNative -FilePath (Get-PlSystemTool 'bcdedit.exe') -Arguments @('/enum', '{current}', '/v')
        $r.ExitCode | Should -Be 0
        $el = Get-PlBcdElements -Lines $r.Output
        $el | Should -Not -BeNullOrEmpty -Because 'the boot store is loaded as HKLM\BCD00000000'
        foreach ($n in @('testsigning', 'recoveryenabled')) {
            $line = @($r.Output | Where-Object { $_ -match ('^\s*' + $n + '\s+') })
            if ($line.Count -eq 0) { $el.ContainsKey($n) | Should -BeFalse -Because ($n + ' is not set'); continue }
            $yes = ($line[0] -match '\s(Yes|Ja|Oui|S.)\s*$')
            [bool]$el[$n] | Should -Be $yes -Because $line[0]
        }
    }
    It 'stops a check whose own path could not be judged, and marks an inventory check instead' {
        Mock Test-PlUserWritableCore { throw 'The permissions of C:\X could not be read: Access is denied.' }
        Clear-PlCache
        { Test-PlUserWritable -Path 'C:\X' } | Should -Throw '*could not be read*'
        Test-PlUserWritable -Path 'C:\X' -CheckIds @('PERS-SERVICES') | Should -BeFalse
        @($script:Pl.InvErrors['PERS-SERVICES']) | Should -Be @('The permissions of C:\X could not be read: Access is denied.')
        Should -Invoke Test-PlUserWritableCore -Times 1 -Exactly -Because 'the answer is kept for the scan, also when it is an error'
    }
    It 'treats a path whose permissions cannot be read as unknown, and a path that is not there as not writable' -Skip:($env:OS -ne 'Windows_NT') {
        Mock Get-Acl { throw 'Access is denied.' }
        { Test-PlUserWritableCore -Path $env:SystemRoot -Directory } | Should -Throw ('The permissions of ' + $env:SystemRoot + ' could not be read: *')
        Test-PlUserWritableCore -Path (Join-Path $env:SystemRoot 'no-such-folder-pl-1F3A') -Directory | Should -BeFalse
    }
    It 'says a domain-only check does not apply when whether the PC is joined could not be read, and why' {
        Mock Get-PlOsInfo { [pscustomobject]@{ Build = 19045; Family = 'Professional'; DomainJoined = $null; FactErrors = 'Win32_ComputerSystem could not be read: RPC server unavailable' } }
        $a = Test-PlApplies -Check (Get-PlCheckById 'NET-LDAPSIGN')
        $a.Applies | Should -BeFalse
        $a.Reason | Should -BeExactly 'For domain-joined devices; whether this one is could not be read (Win32_ComputerSystem could not be read: RPC server unavailable)'
        Mock Get-PlOsInfo { [pscustomobject]@{ Build = 19045; Family = 'Professional'; DomainJoined = $false; FactErrors = '' } }
        (Test-PlApplies -Check (Get-PlCheckById 'NET-LDAPSIGN')).Reason | Should -BeExactly 'Domain-joined devices only'
    }
    It 'applies LAPS to a device joined to a domain or to Microsoft Entra ID, and to nothing else' -TestCases @(
        @{ Ad = $true; Entra = $false; Applies = $true; Reason = '' }
        @{ Ad = $false; Entra = $true; Applies = $true; Reason = '' }
        @{ Ad = $true; Entra = $true; Applies = $true; Reason = '' }
        @{ Ad = $false; Entra = $false; Applies = $false; Reason = 'Devices joined to a domain or to Microsoft Entra ID only' }
        @{ Ad = $null; Entra = $true; Applies = $true; Reason = '' }
        @{ Ad = $null; Entra = $false; Applies = $false; Reason = 'For devices joined to a domain or to Microsoft Entra ID; whether this one is joined to a domain could not be read (WMI down)' }
    ) {
        param($Ad, $Entra, $Applies, $Reason)
        $script:JoinOs = [pscustomobject]@{ Build = 26100; Family = 'Enterprise'; DomainJoined = $Ad; EntraJoined = $Entra; FactErrors = 'WMI down' }
        Mock Get-PlOsInfo { $script:JoinOs }
        $a = Test-PlApplies -Check (Get-PlCheckById 'CRED-LAPS')
        $a.Applies | Should -Be $Applies
        $a.Reason | Should -BeExactly $Reason
    }
    It 'passes LAPS only where the policy in force backs the password up as this device can: <Case>' -TestCases @(
        @{ Case = 'no policy'; Roots = @{}; Ad = $true; Entra = $false; Status = 'Warn'; Text = '^No LAPS policy found$' }
        @{ Case = 'Group Policy, Active Directory'; Roots = @{ GPO = @{ BackupDirectory = 2 } }; Ad = $true; Entra = $false; Status = 'Pass'; Text = '^Windows LAPS \(Group Policy\): the password is backed up to Active Directory \(BackupDirectory 2\)\.$' }
        @{ Case = 'Group Policy, Active Directory, not joined'; Roots = @{ GPO = @{ BackupDirectory = 2 } }; Ad = $false; Entra = $true; Status = 'Warn'; Text = 'not joined to a domain' }
        @{ Case = 'CSP, Entra ID'; Roots = @{ CSP = @{ BackupDirectory = 1 } }; Ad = $false; Entra = $true; Status = 'Pass'; Text = 'Microsoft Entra ID \(BackupDirectory 1\)' }
        @{ Case = 'CSP, Entra ID, not joined'; Roots = @{ CSP = @{ BackupDirectory = 1 } }; Ad = $true; Entra = $false; Status = 'Warn'; Text = 'not joined to Microsoft Entra ID' }
        @{ Case = 'BackupDirectory 0'; Roots = @{ GPO = @{ BackupDirectory = 0; PasswordLength = 20 } }; Ad = $true; Entra = $false; Status = 'Warn'; Text = 'BackupDirectory is 0 \(Disabled\)' }
        @{ Case = 'BackupDirectory not set'; Roots = @{ GPO = @{ PasswordLength = 20 } }; Ad = $true; Entra = $false; Status = 'Warn'; Text = 'BackupDirectory is not set \(Disabled\)' }
        @{ Case = 'an unknown BackupDirectory'; Roots = @{ GPO = @{ BackupDirectory = 7 } }; Ad = $true; Entra = $false; Status = 'Warn'; Text = 'BackupDirectory 7 is not one of the values' }
        @{ Case = 'CSP wins over Group Policy'; Roots = @{ CSP = @{ PasswordLength = 20 }; GPO = @{ BackupDirectory = 2 } }; Ad = $true; Entra = $false; Status = 'Warn'; Text = '^Windows LAPS \(MDM/CSP\): BackupDirectory is not set.*Also set, and ignored while this one is: Windows LAPS \(Group Policy\)\.$' }
        @{ Case = 'local configuration'; Roots = @{ Local = @{ BackupDirectory = 2 } }; Ad = $true; Entra = $false; Status = 'Pass'; Text = '^Windows LAPS \(local configuration\)' }
        @{ Case = 'Windows LAPS wins over legacy'; Roots = @{ GPO = @{ BackupDirectory = 0 }; Legacy = @{ AdmPwdEnabled = 1 } }; Ad = $true; Entra = $false; Status = 'Warn'; Text = 'ignored while this one is: Legacy Microsoft LAPS' }
        @{ Case = 'legacy, on'; Roots = @{ Legacy = @{ AdmPwdEnabled = 1 } }; Ad = $true; Entra = $false; Status = 'Pass'; Text = '^Legacy Microsoft LAPS: password management on' }
        @{ Case = 'legacy, off'; Roots = @{ Legacy = @{ PasswordLength = 14 } }; Ad = $true; Entra = $false; Status = 'Warn'; Text = 'AdmPwdEnabled is not set' }
        @{ Case = 'legacy, not joined to a domain'; Roots = @{ Legacy = @{ AdmPwdEnabled = 1 } }; Ad = $false; Entra = $true; Status = 'Warn'; Text = 'Active Directory only' }
        @{ Case = 'Windows LAPS policy without laps.dll'; Roots = @{ GPO = @{ BackupDirectory = 2 } }; Ad = $true; Entra = $false; WinLaps = $false; LegacyCse = $false; Status = 'Warn'; Text = '^Policy present but nothing on this PC applies it: Windows LAPS \(Group Policy\)$' }
        @{ Case = 'legacy policy without either client'; Roots = @{ Legacy = @{ AdmPwdEnabled = 1 } }; Ad = $true; Entra = $false; WinLaps = $false; LegacyCse = $false; Status = 'Warn'; Text = 'nothing on this PC applies it: Legacy Microsoft LAPS$' }
        @{ Case = 'legacy policy with the legacy client only'; Roots = @{ Legacy = @{ AdmPwdEnabled = 1 } }; Ad = $true; Entra = $false; WinLaps = $false; LegacyCse = $true; Status = 'Pass'; Text = '^Legacy Microsoft LAPS: password management on' }
        @{ Case = 'legacy in force where Windows LAPS is missing'; Roots = @{ GPO = @{ BackupDirectory = 2 }; Legacy = @{ AdmPwdEnabled = 1 } }; Ad = $true; Entra = $false; WinLaps = $false; LegacyCse = $true; Status = 'Pass'; Text = '^Legacy Microsoft LAPS: .*Also set, and applied by nothing on this PC: Windows LAPS \(Group Policy\)\.$' }
        @{ Case = 'every root after the one in force is ignored, in order'; Roots = @{ CSP = @{ BackupDirectory = 2 }; Local = @{ BackupDirectory = 1 }; Legacy = @{ AdmPwdEnabled = 1 } }; Ad = $true; Entra = $false; WinLaps = $true; LegacyCse = $false; Status = 'Pass'; Text = 'ignored while this one is: Windows LAPS \(local configuration\), Legacy Microsoft LAPS\.$' }
    ) {
        param($Case, $Roots, $Ad, $Entra, $Status, $Text, $WinLaps, $LegacyCse)
        # Which LAPS clients the PC has: Windows LAPS and not the legacy client, unless the case says otherwise.
        $script:LapsClient = @{ WinLaps = $(if ($null -eq $WinLaps) { $true } else { [bool]$WinLaps }); LegacyCse = [bool]$LegacyCse }
        Mock Get-PlLapsClient { $script:LapsClient }
        $paths = @{ CSP = 'HKLM\SOFTWARE\Microsoft\Policies\LAPS'; GPO = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'
            Local = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config'; Legacy = 'HKLM\SOFTWARE\Policies\Microsoft Services\AdmPwd' }
        $script:LapsReg = @{}
        foreach ($k in $Roots.Keys) { $script:LapsReg[$paths[$k]] = $Roots[$k] }
        $script:JoinOs = [pscustomobject]@{ Build = 26100; Family = 'Enterprise'; DomainJoined = $Ad; EntraJoined = $Entra; FactErrors = '' }
        Mock Get-PlOsInfo { $script:JoinOs }
        Mock Get-PlRegValues { $v = $script:LapsReg[$Path]; if ($null -eq $v) { return }; foreach ($n in $v.Keys) { [pscustomobject]@{ Name = $n; Type = 'DWord'; Data = $v[$n] } } }
        Mock Get-PlRegValue { $v = $script:LapsReg[$Path]; if ($null -ne $v -and $v.ContainsKey($Name)) { return $v[$Name] }; return $Default }
        $r = Test-PlLaps -Check (Get-PlCheckById 'CRED-LAPS') -Inventory $null
        $r.Status | Should -Be $Status
        $r.Current | Should -Match $Text
    }
    It 'names the architecture of Windows, not that of the PowerShell it runs in' {
        Mock Get-PlRegValue { if ($Name -eq 'PROCESSOR_ARCHITECTURE' -and $Path -like '*\Session Manager\Environment') { 'ARM64' } else { $Default } }
        Get-PlOsArch | Should -BeExactly 'ARM64'
        Mock Get-PlRegValue { throw 'denied' }
        Get-PlOsArch | Should -BeExactly $(if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { [string]$env:PROCESSOR_ARCHITECTURE })
    }
    It 'applies a setting that came with an update only from that update on: build <Build>.<Ubr> is <Applies>' -TestCases @(
        @{ Build = 22631; Ubr = 9000; Applies = $false; Reason = 'Requires Windows 11 24H2 / LTSC 2024 (build 26100) or later; this PC runs build 22631.' }
        @{ Build = 26100; Ubr = 4769; Applies = $false; Reason = 'Requires build 26100.4770 or later, an update of Windows 11 24H2 / LTSC 2024; this PC runs build 26100.4769.' }
        @{ Build = 26100; Ubr = 4770; Applies = $true; Reason = '' }
        @{ Build = 26200; Ubr = 100; Applies = $true; Reason = '' }
        @{ Build = 28000; Ubr = 1; Applies = $true; Reason = '' }
    ) {
        param($Build, $Ubr, $Applies, $Reason)
        $script:UbrOs = [pscustomobject]@{ Build = $Build; Ubr = $Ubr; Family = 'Enterprise'; DomainJoined = $false; EntraJoined = $false; FactErrors = '' }
        Mock Get-PlOsInfo { $script:UbrOs }
        $check = Get-PlCheckById 'NET-IPPS'
        $check.applies.minUbr | Should -Be 4770
        $ap = Test-PlApplies -Check $check
        $ap.Applies | Should -Be $Applies
        if ($Reason) { $ap.Reason | Should -BeExactly $Reason }
    }
    It 'reads RequireIpps and PreventDeviceEncryption as their pages state: <Id> <Value> is <Status>' -TestCases @(
        @{ Id = 'NET-IPPS'; Value = $null; Status = 'NotPass' }
        @{ Id = 'NET-IPPS'; Value = 0; Status = 'NotPass' }
        @{ Id = 'NET-IPPS'; Value = 1; Status = 'Pass' }
        @{ Id = 'DATA-DEVENC'; Value = $null; Status = 'Pass' }
        @{ Id = 'DATA-DEVENC'; Value = 0; Status = 'Pass' }
        @{ Id = 'DATA-DEVENC'; Value = 1; Status = 'NotPass' }
    ) {
        param($Id, $Value, $Status)
        $script:NewVal = $Value
        $script:NewOs = [pscustomobject]@{ Build = 26100; Ubr = 4946; Family = 'Enterprise'; EditionId = 'Enterprise'; DomainJoined = $false; EntraJoined = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1; IsVirtualMachine = $false }
        Mock Get-PlOsInfo { $script:NewOs }
        Mock Get-PlRegState { if ($null -eq $script:NewVal) { return [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null } }; [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = $script:NewVal } }
        $r = Invoke-PlCheck -Check (Get-PlCheckById $Id) -Inventory $null
        if ($Status -eq 'NotPass') { $r.Status | Should -BeIn @('Warn', 'Fail') } else { $r.Status | Should -Be $Status }
        @((Get-PlCheckById $Id).refs) | Should -Not -BeNullOrEmpty
    }
    It 'reads the 1.19 registry settings as their pages state: <Id> <Value> is <Status>' -TestCases @(
        @{ Id = 'PRIV-UIADESKTOP'; Value = $null; Status = 'Pass' }
        @{ Id = 'PRIV-UIADESKTOP'; Value = 0; Status = 'Pass' }
        @{ Id = 'PRIV-UIADESKTOP'; Value = 1; Status = 'NotPass' }
        @{ Id = 'NET-TLSKEYMIN'; Value = $null; Status = 'NotPass' }
        @{ Id = 'NET-TLSKEYMIN'; Value = 1024; Status = 'NotPass' }
        @{ Id = 'NET-TLSKEYMIN'; Value = 2048; Status = 'Pass' }
        @{ Id = 'NET-TLSKEYMIN'; Value = 3072; Status = 'Pass' }
        @{ Id = 'DATA-BLPINEXCEPT'; Value = $null; Status = 'Pass' }
        @{ Id = 'DATA-BLPINEXCEPT'; Value = 1; Status = 'NotPass' }
        @{ Id = 'DATA-RECALLEXPORT'; Value = $null; Status = 'Pass' }
        @{ Id = 'DATA-RECALLEXPORT'; Value = 1; Status = 'NotPass' }
        @{ Id = 'EXEC-EDGESSFILES'; Value = $null; Status = 'NotPass' }
        @{ Id = 'EXEC-EDGESSFILES'; Value = 1; Status = 'Pass' }
        @{ Id = 'EXEC-EDGEPUA'; Value = $null; Status = 'NotPass' }
        @{ Id = 'EXEC-EDGEPUA'; Value = 1; Status = 'Pass' }
        @{ Id = 'RA-RDPLOCKDISC'; Value = $null; Status = 'NotPass' }
        @{ Id = 'RA-RDPLOCKDISC'; Value = 1; Status = 'Pass' }
        # Before the update of October 13, 2026, as the PC of this test: audit only while it is not set (1.33.0).
        @{ Id = 'NET-NTLMV1SSO'; Value = $null; Status = 'Warn' }
        @{ Id = 'NET-NTLMV1SSO'; Value = 0; Status = 'NotPass' }
        @{ Id = 'NET-NTLMV1SSO'; Value = 1; Status = 'Pass' }
        @{ Id = 'LOG-AUTOLOGGER'; Value = 1; Status = 'Pass' }
        @{ Id = 'LOG-AUTOLOGGER'; Value = 0; Status = 'NotPass' }
    ) {
        param($Id, $Value, $Status)
        $script:NewVal = $Value
        # Enrolled in MDM with Edge installed, where Edge enforces its SmartScreen policies (1.23.0).
        $script:NewOs = [pscustomobject]@{ Build = 26100; Ubr = 4946; Family = 'Enterprise'; EditionId = 'Enterprise'; DomainJoined = $false; EntraJoined = $false; MdmEnrolled = $true; FactErrors = ''; IsAdmin = $true; ProductType = 1; IsVirtualMachine = $false }
        # LOG-AUTOLOGGER needs elevation; the reads are mocked, so the test runs without it too (1.24.1).
        $script:Pl.IsAdmin = $true
        Mock Get-PlOsInfo { $script:NewOs }
        Mock Test-PlEdgeInstalled { $true }
        Mock Test-PlRecallInstalled { $true }
        Mock Get-PlRegState { if ($null -eq $script:NewVal) { return [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null } }; [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = $script:NewVal } }
        $r = Invoke-PlCheck -Check (Get-PlCheckById $Id) -Inventory $null
        if ($Status -eq 'NotPass') { $r.Status | Should -BeIn @('Warn', 'Fail') } else { $r.Status | Should -Be $Status }
        @((Get-PlCheckById $Id).refs) | Should -Not -BeNullOrEmpty
    }
    It 'fails LOG-AUTOLOGGER when only a Defender autologger session is switched off' {
        $script:Pl.IsAdmin = $true
        $script:NewOs = [pscustomobject]@{ Build = 26100; Ubr = 4946; Family = 'Enterprise'; EditionId = 'Enterprise'; DomainJoined = $false; EntraJoined = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1; IsVirtualMachine = $false }
        Mock Get-PlOsInfo { $script:NewOs }
        Mock Get-PlRegState { $d = 1; if ($Path -like '*\DefenderAuditLogger') { $d = 0 }; [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = $d } }
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'LOG-AUTOLOGGER') -Inventory $null
        $r.Status | Should -BeIn @('Warn', 'Fail')
        @((Get-PlCheckById 'LOG-AUTOLOGGER').targets | Where-Object { $_.path -like '*\Defender*Logger' }).Count | Should -Be 2
    }
    It 'reads the Defender network blocks and parsers: <Id> <Value> is <Status>' -TestCases @(
        @{ Id = 'AV-BRUTEFORCE'; Prop = 'BruteForceProtectionConfiguredState'; Value = 0; Status = 'Pass' }
        @{ Id = 'AV-BRUTEFORCE'; Prop = 'BruteForceProtectionConfiguredState'; Value = 1; Status = 'Pass' }
        @{ Id = 'AV-BRUTEFORCE'; Prop = 'BruteForceProtectionConfiguredState'; Value = 2; Status = 'Pass' }
        @{ Id = 'AV-BRUTEFORCE'; Prop = 'BruteForceProtectionConfiguredState'; Value = 4; Status = 'NotPass' }
        @{ Id = 'AV-REMOTEENC'; Prop = 'RemoteEncryptionProtectionConfiguredState'; Value = 0; Status = 'Pass' }
        @{ Id = 'AV-REMOTEENC'; Prop = 'RemoteEncryptionProtectionConfiguredState'; Value = 4; Status = 'NotPass' }
        @{ Id = 'AV-NISPARSERS'; Prop = ''; Value = $false; Status = 'Pass' }
        @{ Id = 'AV-NISPARSERS'; Prop = 'DisableTlsParsing'; Value = $true; Status = 'NotPass' }
        @{ Id = 'AV-NISPARSERS'; Prop = 'DisableDatagramProcessing'; Value = $true; Status = 'NotPass' }
    ) {
        param($Id, $Prop, $Value, $Status)
        $script:NewOs = [pscustomobject]@{ Build = 26100; Ubr = 4946; Family = 'Enterprise'; EditionId = 'Enterprise'; DomainJoined = $false; EntraJoined = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1; IsVirtualMachine = $false }
        Mock Get-PlOsInfo { $script:NewOs }
        Mock Get-PlThirdPartyAv { return $null }
        Mock Get-PlMpStatus { [pscustomobject]@{ AMRunningMode = 'Normal' } }
        $h = [ordered]@{ BruteForceProtectionConfiguredState = 0; RemoteEncryptionProtectionConfiguredState = 0 }
        foreach ($n in @('DisableTlsParsing', 'DisableHttpParsing', 'DisableDnsParsing', 'DisableDnsOverTcpParsing', 'DisableSshParsing', 'DisableRdpParsing', 'DisableFtpParsing', 'DisableSmtpParsing', 'DisableDatagramProcessing', 'DisableInboundConnectionFiltering')) { $h[$n] = $false }
        if ($Prop) { $h[$Prop] = $Value }
        $script:NewMp = [pscustomobject]$h
        Mock Get-PlMpPreference { $script:NewMp }
        $r = Invoke-PlCheck -Check (Get-PlCheckById $Id) -Inventory $null
        if ($Status -eq 'NotPass') { $r.Status | Should -BeIn @('Warn', 'Fail') } else { $r.Status | Should -Be $Status }
    }
    It 'reads the 1.20 registry settings as their pages state: <Id> <Value> is <Status>' -TestCases @(
        @{ Id = 'CRED-RESTRICTDELEG'; Value = $null; Status = 'NotPass' }
        @{ Id = 'CRED-RESTRICTDELEG'; Value = 0; Status = 'NotPass' }
        @{ Id = 'CRED-RESTRICTDELEG'; Value = 1; Status = 'Pass' }
        @{ Id = 'NET-KERBARMOR'; Value = $null; Status = 'NotPass' }
        @{ Id = 'NET-KERBARMOR'; Value = 1; Status = 'Pass' }
        @{ Id = 'EXEC-WSLKERNEL'; Value = $null; Status = 'NotPass' }
        @{ Id = 'EXEC-WSLKERNEL'; Value = 1; Status = 'NotPass' }
        @{ Id = 'EXEC-WSLKERNEL'; Value = 0; Status = 'Pass' }
        @{ Id = 'EXEC-SANDBOXVGPU'; Value = $null; Status = 'NotPass' }
        @{ Id = 'EXEC-SANDBOXVGPU'; Value = 1; Status = 'NotPass' }
        @{ Id = 'EXEC-SANDBOXVGPU'; Value = 0; Status = 'Pass' }
    ) {
        param($Id, $Value, $Status)
        $script:NewVal = $Value
        $script:NewOs = [pscustomobject]@{ Build = 26100; Ubr = 4946; Family = 'Enterprise'; EditionId = 'Enterprise'; DomainJoined = $true; EntraJoined = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1; IsVirtualMachine = $false }
        Mock Get-PlOsInfo { $script:NewOs }
        Mock Test-PlWslStoreInstalled { $true }
        Mock Get-PlRegState { if ($null -eq $script:NewVal) { return [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null } }; [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = $script:NewVal } }
        $r = Invoke-PlCheck -Check (Get-PlCheckById $Id) -Inventory $null
        if ($Status -eq 'NotPass') { $r.Status | Should -BeIn @('Warn', 'Fail') } else { $r.Status | Should -Be $Status }
        @((Get-PlCheckById $Id).refs) | Should -Not -BeNullOrEmpty
    }
    It 'fails EXEC-WSLKERNEL while one of its four values still allows' {
        $script:NewOs = [pscustomobject]@{ Build = 26100; Ubr = 4946; Family = 'Enterprise'; EditionId = 'Enterprise'; DomainJoined = $false; EntraJoined = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1; IsVirtualMachine = $false }
        Mock Get-PlOsInfo { $script:NewOs }
        Mock Test-PlWslStoreInstalled { $true }
        Mock Get-PlRegState { $d = 0; if ($Name -eq 'AllowDebugShell') { $d = 1 }; [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = $d } }
        (Invoke-PlCheck -Check (Get-PlCheckById 'EXEC-WSLKERNEL') -Inventory $null).Status | Should -BeIn @('Warn', 'Fail')
        @((Get-PlCheckById 'EXEC-WSLKERNEL').targets).Count | Should -Be 4
        @((Get-PlCheckById 'EXEC-WSLKERNEL').targets | Where-Object { $_.path -ne 'HKLM\SOFTWARE\Policies\WSL' }).Count | Should -Be 0
    }
    It 'applies the 1.20 checks where their pages say: <Id> on <Family> <Build> is <Applies>' -TestCases @(
        @{ Id = 'CRED-RESTRICTDELEG'; Family = 'Home'; Build = 26100; Domain = $false; Applies = $false }
        @{ Id = 'CRED-RESTRICTDELEG'; Family = 'Professional'; Build = 22631; Domain = $false; Applies = $true }
        @{ Id = 'EXEC-SANDBOXVGPU'; Family = 'Home'; Build = 26100; Domain = $false; Applies = $false }
        @{ Id = 'EXEC-SANDBOXVGPU'; Family = 'Enterprise'; Build = 19045; Domain = $false; Applies = $false }
        @{ Id = 'EXEC-SANDBOXVGPU'; Family = 'Education'; Build = 22000; Domain = $false; Applies = $true }
        @{ Id = 'NET-KERBARMOR'; Family = 'Enterprise'; Build = 26100; Domain = $false; Applies = $false }
        @{ Id = 'NET-KERBARMOR'; Family = 'Enterprise'; Build = 26100; Domain = $true; Applies = $true }
        @{ Id = 'EXEC-WSLKERNEL'; Family = 'Home'; Build = 26100; Domain = $false; Applies = $true }
    ) {
        param($Id, $Family, $Build, $Domain, $Applies)
        $script:NewOs = [pscustomobject]@{ Build = $Build; Ubr = 1; Family = $Family; EditionId = $Family; DomainJoined = $Domain; EntraJoined = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1; IsVirtualMachine = $false }
        Mock Get-PlOsInfo { $script:NewOs }
        Mock Test-PlWslStoreInstalled { $true }
        (Test-PlApplies -Check (Get-PlCheckById $Id)).Applies | Should -Be $Applies
    }
    It 'reads the default threat actions of Defender: <Case> is <Status>' -TestCases @(
        @{ Case = 'nothing set'; Sev = @{}; Ids = @(); Acts = @(); Status = 'Pass' }
        @{ Case = 'severe threats quarantined'; Sev = @{ Severe = 2 }; Ids = @(); Acts = @(); Status = 'Pass' }
        @{ Case = 'high threats allowed'; Sev = @{ High = 6 }; Ids = @(); Acts = @(); Status = 'Fail' }
        @{ Case = 'low threats left alone'; Sev = @{ Low = 9 }; Ids = @(); Acts = @(); Status = 'Fail' }
        @{ Case = 'unknown threats given None'; Sev = @{ Unknown = 11 }; Ids = @(); Acts = @(); Status = 'Fail' }
        @{ Case = 'one threat allowed on this device'; Sev = @{}; Ids = @(2147519003); Acts = @(6); Status = 'Warn' }
        @{ Case = 'one threat removed'; Sev = @{}; Ids = @(2147519003); Acts = @(3); Status = 'Pass' }
    ) {
        param($Case, $Sev, $Ids, $Acts, $Status)
        $h = [ordered]@{ LowThreatDefaultAction = 0; ModerateThreatDefaultAction = 0; HighThreatDefaultAction = 0; SevereThreatDefaultAction = 0; UnknownThreatDefaultAction = 0; ThreatIDDefaultAction_Ids = $Ids; ThreatIDDefaultAction_Actions = $Acts }
        foreach ($k in $Sev.Keys) { $h[$k + 'ThreatDefaultAction'] = $Sev[$k] }
        $script:NewMp = [pscustomobject]$h
        Mock Get-PlMpPreference { $script:NewMp }
        $r = Test-PlThreatActions -Check (Get-PlCheckById 'AV-THREATACTIONS') -Inventory $null
        $r.Status | Should -Be $Status
        if ($Status -eq 'Fail') { $r.Detail | Should -Match '^\[HIGH\]' }
    }
    It 'passes AV-THREATACTIONS on a Defender platform that has no such properties' {
        $script:NewMp = [pscustomobject]@{ ExclusionPath = $null }
        Mock Get-PlMpPreference { $script:NewMp }
        (Test-PlThreatActions -Check (Get-PlCheckById 'AV-THREATACTIONS') -Inventory $null).Status | Should -Be 'Pass'
    }
    It 'compares the VBS services configured with those running: <Case> is <Status>' -TestCases @(
        @{ Case = 'none configured'; Conf = @(0); Run = @(0); Status = 'Pass'; Count = '' }
        @{ Case = 'only Credential Guard and memory integrity'; Conf = @(1, 2); Run = @(); Status = 'Pass'; Count = '' }
        @{ Case = 'Secure Launch running'; Conf = @(3); Run = @(2, 3); Status = 'Pass'; Count = '1 configured' }
        @{ Case = 'Secure Launch not running'; Conf = @(1, 3); Run = @(1); Status = 'Warn'; Count = '1 of 1' }
        @{ Case = 'stack protection in audit mode only'; Conf = @(5, 7); Run = @(6, 7); Status = 'Warn'; Count = '1 of 2' }
    ) {
        param($Case, $Conf, $Run, $Status, $Count)
        $script:NewDg = [pscustomobject]@{ SecurityServicesConfigured = $Conf; SecurityServicesRunning = $Run; VirtualizationBasedSecurityStatus = 2 }
        Mock Get-PlDeviceGuard { $script:NewDg }
        $r = Test-PlSecurityServices -Check (Get-PlCheckById 'PLAT-SECSVC') -Inventory $null
        $r.Status | Should -Be $Status
        if ($Count) { $r.Current | Should -BeLike ($Count + '*') }
    }
    It 'reviews the exclusions of attack surface reduction, controlled folder access and the network protections: <Prop> <Value> is <Status>' -TestCases @(
        @{ Prop = 'AttackSurfaceReductionOnlyExclusions'; Value = 'C:\Program Files\Vendor\app.exe'; Status = 'Warn' }
        @{ Prop = 'AttackSurfaceReductionOnlyExclusions'; Value = 'C:\Users\Public\x'; Status = 'Fail' }
        @{ Prop = 'AttackSurfaceReductionRules_RuleSpecificExclusions'; Value = 'C:\*'; Status = 'Fail' }
        @{ Prop = 'ControlledFolderAccessAllowedApplications'; Value = 'C:\Program Files\Backup\agent.exe'; Status = 'Warn' }
        @{ Prop = 'ControlledFolderAccessAllowedApplications'; Value = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; Status = 'Fail' }
        @{ Prop = 'BruteForceProtectionExclusions'; Value = '10.0.0.5'; Status = 'Warn' }
        @{ Prop = 'RemoteEncryptionProtectionExclusions'; Value = '10.0.0.0/24'; Status = 'Warn' }
    ) {
        param($Prop, $Value, $Status)
        $h = [ordered]@{ ExclusionPath = $null; ExclusionExtension = $null; ExclusionProcess = $null; ExclusionIpAddress = $null; AttackSurfaceReductionOnlyExclusions = $null
            AttackSurfaceReductionRules_RuleSpecificExclusions = $null; ControlledFolderAccessAllowedApplications = $null; BruteForceProtectionExclusions = $null; RemoteEncryptionProtectionExclusions = $null }
        $h[$Prop] = @($Value)
        $script:NewMp = [pscustomobject]$h
        Mock Get-PlMpPreference { $script:NewMp }
        $r = Test-PlDefenderExclusions -Check (Get-PlCheckById 'AV-EXCL') -Inventory $null
        $r.Status | Should -Be $Status
        $r.Detail | Should -Match ([regex]::Escape($Prop))
    }
    It 'fails PLAT-MITIGATIONS when heap validation is switched off system-wide' {
        Mock Get-ProcessMitigation { [pscustomobject]@{ DEP = [pscustomobject]@{ Enable = 'NOTSET' }; ASLR = [pscustomobject]@{ BottomUp = 'NOTSET'; HighEntropy = 'NOTSET' }; SEHOP = [pscustomobject]@{ Enable = 'NOTSET' }; CFG = [pscustomobject]@{ Enable = 'NOTSET' }; Heap = [pscustomobject]@{ TerminateOnError = 'OFF' } } }
        $r = Test-PlSystemMitigations -Check (Get-PlCheckById 'PLAT-MITIGATIONS') -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -Match 'Heap validation'
        Mock Get-ProcessMitigation { [pscustomobject]@{ DEP = [pscustomobject]@{ Enable = 'ON' }; ASLR = [pscustomobject]@{ BottomUp = 'NOTSET'; HighEntropy = 'NOTSET' }; SEHOP = [pscustomobject]@{ Enable = 'NOTSET' }; CFG = [pscustomobject]@{ Enable = 'NOTSET' }; Heap = [pscustomobject]@{ TerminateOnError = 'NOTSET' } } }
        (Test-PlSystemMitigations -Check (Get-PlCheckById 'PLAT-MITIGATIONS') -Inventory $null).Status | Should -Be 'Pass'
    }
    It 'applies the ASR rules on Windows 11 Home, where Microsoft Defender Antivirus runs them' {
        $script:NewOs = [pscustomobject]@{ Build = 26100; Ubr = 4946; Family = 'Home'; EditionId = 'Core'; DomainJoined = $false; EntraJoined = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1; IsVirtualMachine = $false }
        Mock Get-PlOsInfo { $script:NewOs }
        Mock Get-PlThirdPartyAv { return $null }
        Mock Get-PlMpStatus { [pscustomobject]@{ AMRunningMode = 'Normal' } }
        foreach ($c in @((Get-PlCatalog).checks | Where-Object { $_.cat -eq 'ASR' })) { (Test-PlApplies -Check $c).Applies | Should -BeTrue -Because $c.id }
    }
    It 'takes the 26H2 baseline values: credentials for Administrator protection, TLS 1.2 and 1.3' {
        $t = @((Get-PlCheckById 'MSB-10232').targets)[0]
        $t.rec | Should -Be 1
        $t.cmp | Should -BeExactly 'eq' -Because '2 asks for consent only, and no baseline of Microsoft has it (1.35.0)'
        $t = @((Get-PlCheckById 'MSB-10815').targets)[0]
        @($t.ok) | Should -Be @(2560, 10240)
        @($t.recRules)[0].minBuild | Should -Be 22000
        @($t.recRules)[0].rec | Should -Be 10240
    }
    It 'watches the Defender operational log among the logs that must stay on' {
        $row = (Get-PlWatchedLogTable)['Microsoft-Windows-Windows Defender/Operational']
        $row.Tier | Should -BeExactly 'Keep'
    }
    It 'writes the Filtering Platform Connection subcategory for failures only' {
        $t = @((Get-PlCheckById 'LOG-AUD-WFP').targets)[0]
        $t.guid | Should -BeExactly '{0CCE9226-69AE-11D9-BED3-505054503030}'
        $t.rec | Should -Be 2
    }
    It 'tells a virtual machine from its maker and model: <Mk> <Md> is <Vm>' -TestCases @(
        @{ Mk = 'Microsoft Corporation'; Md = 'Virtual Machine'; Vm = $true }
        @{ Mk = 'Microsoft Corporation'; Md = 'Surface Laptop 7'; Vm = $false }
        @{ Mk = 'VMware, Inc.'; Md = 'VMware20,1'; Vm = $true }
        @{ Mk = 'innotek GmbH'; Md = 'VirtualBox'; Vm = $true }
        @{ Mk = 'QEMU'; Md = 'Standard PC (i440FX + PIIX, 1996)'; Vm = $true }
        @{ Mk = 'Red Hat'; Md = 'KVM'; Vm = $true }
        @{ Mk = 'Xen'; Md = 'HVM domU'; Vm = $true }
        @{ Mk = 'Parallels International GmbH.'; Md = 'Parallels ARM Virtual Machine'; Vm = $true }
        @{ Mk = 'Amazon EC2'; Md = 'm5.large'; Vm = $true }
        @{ Mk = 'Google'; Md = 'Google Compute Engine'; Vm = $true }
        @{ Mk = 'Dell Inc.'; Md = 'Latitude 7450'; Vm = $false }
        @{ Mk = 'LENOVO'; Md = '21KCS0A900'; Vm = $false }
    ) {
        param($Mk, $Md, $Vm)
        Test-PlVirtualModel -Manufacturer $Mk -Model $Md | Should -Be $Vm
    }
    It 'adds the note for a virtual machine to a check that fails there, and nowhere else' {
        $check = Get-PlCheckById 'PLAT-VBS'
        $check.vmNote | Should -Match '^VBS in a virtual machine depends on what its host gives it'
        Mock Get-PlDeviceGuard { [pscustomobject]@{ SecurityServicesRunning = @(0); VirtualizationBasedSecurityStatus = 0 } }
        foreach ($vm in @($true, $false)) {
            $script:VmOs = [pscustomobject]@{ Build = 26100; Ubr = 1000; Family = 'Enterprise'; EditionId = 'Enterprise'; DomainJoined = $false; EntraJoined = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1; IsVirtualMachine = $vm }
            Mock Get-PlOsInfo { $script:VmOs }
            $r = Invoke-PlCheck -Check $check -Inventory $null
            $r.Status | Should -Be 'Fail'
            ($r.Detail -match 'On a virtual machine: VBS in a virtual machine') | Should -Be $vm
        }
        Mock Get-PlDeviceGuard { [pscustomobject]@{ SecurityServicesRunning = @(2); VirtualizationBasedSecurityStatus = 2 } }
        $script:VmOs.IsVirtualMachine = $true
        (Invoke-PlCheck -Check $check -Inventory $null).Detail | Should -Not -Match 'On a virtual machine'
    }
    It 'names every VBS service Microsoft documents, 1 to 7' {
        Mock Get-PlDeviceGuard { [pscustomobject]@{ SecurityServicesRunning = @(1, 2, 5, 7, 9); VirtualizationBasedSecurityStatus = 2 } }
        $r = Test-PlVbs -Check $null -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.Detail | Should -BeExactly 'Running VBS services: Credential Guard, Memory integrity (HVCI), Kernel-mode hardware-enforced stack protection, Hypervisor-enforced paging translation, Service 9'
    }
    It 'passes Credential Guard that Windows runs by default with its values not set, and only then: <Case>' -TestCases @(
        @{ Case = 'not set, running'; Lsa = $null; Vbs = $null; Running = @(1); Status = 'Pass'; Current = 'Not set, and running: on by default' }
        @{ Case = 'not set, not running'; Lsa = $null; Vbs = $null; Running = @(); Status = 'NotPass'; Current = '' }
        @{ Case = 'switched off, still running until the restart'; Lsa = 0; Vbs = $null; Running = @(1); Status = 'NotPass'; Current = '' }
        @{ Case = 'set, running'; Lsa = 2; Vbs = 1; Running = @(1); Status = 'Pass'; Current = '2 of 2 settings compliant' }
        @{ Case = 'set, not running'; Lsa = 2; Vbs = 1; Running = @(); Status = 'Warn'; Current = '2 of 2 settings compliant' }
    ) {
        param($Case, $Lsa, $Vbs, $Running, $Status, $Current)
        $script:CgReg = @{ 'LsaCfgFlags' = $Lsa; 'EnableVirtualizationBasedSecurity' = $Vbs }
        $script:CgRun = $Running
        $script:JoinOs = [pscustomobject]@{ Build = 26100; Ubr = 1000; Family = 'Enterprise'; EditionId = 'Enterprise'; DomainJoined = $true; EntraJoined = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1 }
        Mock Get-PlOsInfo { $script:JoinOs }
        Mock Get-PlRegState { $v = $script:CgReg[$Name]; if ($null -eq $v) { return [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null } }; [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = $v } }
        Mock Get-PlDeviceGuard { [pscustomobject]@{ SecurityServicesRunning = $script:CgRun; VirtualizationBasedSecurityStatus = 2 } }
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'PLAT-CG') -Inventory $null
        if ($Status -eq 'NotPass') { $r.Status | Should -BeIn @('Warn', 'Fail') } else { $r.Status | Should -Be $Status }
        if ($Current) { $r.Current | Should -BeExactly $Current }
    }
    It 'names the user of a Remote Desktop session by the owner of its Explorer' {
        $script:TestSid = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
        Mock Get-CimInstance { [pscustomobject]@{ SessionId = [uint32]($script:TestSid + 1); Name = 'explorer.exe' }; [pscustomobject]@{ SessionId = [uint32]$script:TestSid; Name = 'explorer.exe' } }
        Mock Invoke-CimMethod { [pscustomobject]@{ ReturnValue = [uint32]0; Domain = 'PC1'; User = 'alex' } } -RemoveParameterType 'InputObject'
        Get-PlSessionUser | Should -BeExactly 'PC1\alex'
        Should -Invoke Invoke-CimMethod -Times 1 -Exactly -Because 'the Explorer of another session is not asked'
        Mock Get-CimInstance { [pscustomobject]@{ SessionId = [uint32]($script:TestSid + 1); Name = 'explorer.exe' } }
        Get-PlSessionUser | Should -BeExactly ''
        Mock Get-CimInstance { throw 'WMI is not running' }
        Get-PlSessionUser | Should -BeExactly ''
    }
    It 'goes on past an Image File Execution Options key it may not read, and leaves only the checks of that key unanswered (1.24.1)' -Skip:($env:OS -ne 'Windows_NT') {
        $script:IfeoSubs = @('DefenderAgentScan.exe', 'sethc.exe', 'notepad.exe')
        Mock Get-PlRegSubKeyNames { $script:IfeoSubs } -ParameterFilter { $Path -like '*\Image File Execution Options' }
        Mock Get-PlRegSubKeyNames { @('DefenderAgentScan.exe') } -ParameterFilter { $Path -like '*\SilentProcessExit' }
        Mock Get-PlRegState { throw (New-Object System.Security.SecurityException('Requested registry access is not allowed.')) } -ParameterFilter { $Path -like '*\DefenderAgentScan.exe' -or $Path -like '*\sethc.exe' }
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'String'; Data = 'C:\Users\Public\x.exe' } } -ParameterFilter { $Path -like '*\notepad.exe' -and $Name -eq 'Debugger' }
        $items = @(Get-PlInvPersistence)
        @($items | Where-Object { $_.Name -eq 'IFEO debugger for notepad.exe' }).Count | Should -Be 1
        @($items | Where-Object { $_.Name -like 'Accessibility binary *' }).Count | Should -BeGreaterThan 0 -Because 'the part goes on past the key'
        $ifeo = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
        @($script:Pl.InvErrors['PERS-IFEO']) | Should -Contain ('The key ' + $ifeo + '\DefenderAgentScan.exe could not be read: Requested registry access is not allowed.')
        @($script:Pl.InvErrors['PERS-IFEO']) | Should -Contain ('The key HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\DefenderAgentScan.exe could not be read: Requested registry access is not allowed.')
        @($script:Pl.InvErrors['PERS-ACCESSIBILITY']) | Should -Be @(('The key ' + $ifeo + '\sethc.exe could not be read: Requested registry access is not allowed.'), ('The key HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe could not be read: Requested registry access is not allowed.'))
        foreach ($id in @('PERS-WINLOGON', 'PERS-APPINIT')) { $script:Pl.InvErrors.ContainsKey($id) | Should -BeFalse -Because $id }
    }
    It 'takes a per-user COM server for the machine one only when the program and its arguments are the same: <Case> (1.28.2)' -TestCases @(
        @{ Case = 'the same'; User = '"C:\Program Files\HandBrake\HandBrake.exe" -ToastActivated'; Machine = '"C:\Program Files\HandBrake\HandBrake.exe" -ToastActivated'; Want = $true }
        @{ Case = 'other case and blanks'; User = ' "c:\program files\handbrake\HANDBRAKE.EXE" -toastactivated'; Machine = '"C:\Program Files\HandBrake\HandBrake.exe" -ToastActivated '; Want = $true }
        @{ Case = 'one as stored with a variable'; User = 'C:\Program Files\App\app.dll'; Machine = '%ProgramFiles%\App\app.dll'; Want = $true }
        @{ Case = 'another program'; User = 'C:\Users\Public\app.dll'; Machine = 'C:\Program Files\App\app.dll'; Want = $false }
        @{ Case = 'other arguments'; User = 'C:\Windows\System32\rundll32.exe C:\Users\Public\x.dll,Run'; Machine = 'C:\Windows\System32\rundll32.exe C:\Program Files\App\app.dll,Run'; Want = $false }
        @{ Case = 'no machine server'; User = 'C:\Program Files\App\app.dll'; Machine = ''; Want = $false }
    ) {
        param($Case, $User, $Machine, $Want)
        $User = $User.Replace('C:\Program Files', $env:ProgramFiles)
        $Machine = $Machine.Replace('C:\Program Files', $env:ProgramFiles)
        Test-PlSameComServer -User $User -Machine $Machine | Should -Be $Want
    }
    It 'lists a per-user COM class that names another server than the machine, and not one that names the same (1.28.2)' -Skip:($env:OS -ne 'Windows_NT') {
        $script:ComSame = '{0000AAAA-0000-0000-0000-000000000001}'
        $script:ComOther = '{0000AAAA-0000-0000-0000-000000000002}'
        $script:ComValues = @{
            ('HKCU\Software\Classes\CLSID\' + $script:ComSame + '\LocalServer32') = '"C:\Program Files\HandBrake\HandBrake.exe" -ToastActivated'
            ('HKLM\SOFTWARE\Classes\CLSID\' + $script:ComSame + '\LocalServer32') = '"C:\Program Files\HandBrake\HandBrake.exe" -ToastActivated'
            ('HKCU\Software\Classes\CLSID\' + $script:ComOther + '\InprocServer32') = 'C:\Users\Public\hook.dll'
            ('HKLM\SOFTWARE\Classes\CLSID\' + $script:ComOther + '\InprocServer32') = 'C:\Program Files\App\app.dll'
        }
        Mock Get-PlRegSubKeyNames { @($script:ComSame, $script:ComOther) } -ParameterFilter { $Path -eq 'HKCU\Software\Classes\CLSID' }
        Mock Get-PlRegValue { $script:ComValues[$Path] } -ParameterFilter { $Path -like 'HK*\Classes\CLSID\{0000AAAA-*' }
        Mock Test-PlRegKey { $true } -ParameterFilter { $Path -like 'HKLM\SOFTWARE\Classes\CLSID\{0000AAAA-*' }
        $items = @(@(Get-PlInvPersistence) | Where-Object { $_.Name -like 'Per-user COM * {0000AAAA-*' })
        @($items.Name) | Should -Be @('Per-user COM override ' + $script:ComOther)
        $items[0].Severity | Should -Be 'High'
        (@($items[0].ReasonList) -join ' | ') | Should -Match 'Per-user registration hijacks a machine COM class'
        $items[0].Path | Should -BeExactly 'C:\Users\Public\hook.dll'
    }
    It 'lists no root certificate store as searched when it could not be read' -Skip:($env:OS -ne 'Windows_NT') {
        Mock Get-ChildItem { throw 'The store is locked.' } -ParameterFilter { [string]$LiteralPath -like 'Cert:*' }
        $null = @(Get-PlInvPersistence)
        @($script:Pl.InvErrors['PERS-ROOTCA']).Count | Should -BeGreaterThan 0
        @($script:Pl.InvErrors['PERS-ROOTCA'])[0] | Should -BeLike 'The certificate store Cert:*could not be read: The store is locked.'
    }
    It 'counts the union of a list of rules as the rules one by one, for every command line and name of the corpus' {
        $rules = Get-PlRules
        $texts = @(@($script:Corpus.commands | ForEach-Object { [string]$_.cmd }) + @($script:Corpus.variants | ForEach-Object { [string]$_.cmd }) + @($script:Corpus.rmm | ForEach-Object { [string]$_.text }) + @('', 'notepad.exe C:\notes.txt'))
        $n = 0
        foreach ($name in @('argRules', 'rmm')) {
            foreach ($t in $texts) {
                if (-not $t -and $name -eq 'rmm') { continue }
                $one = $false
                foreach ($r in @($rules.$name)) { if (Test-PlRegex -Text $t -Pattern ([string]$r.re)) { $one = $true; break } }
                Test-PlRuleUnion -Name $name -Text $t | Should -Be $one -Because ($name + ': ' + $t)
                $n++
            }
        }
        $n | Should -BeGreaterThan 300
    }
    It 'answers that a rule may match when the union cannot be built or runs out of time, so the rules are tried one by one' {
        $script:Pl.Cache['RuleUnion|argRules'] = '(?<'
        Test-PlRuleUnion -Name 'argRules' -Text 'notepad.exe' | Should -BeTrue
        $script:Pl.Cache['RuleUnion|argRules'] = '^(a+)+$'
        Test-PlRuleUnion -Name 'argRules' -Text (('a' * 40) + '!') | Should -BeTrue
        $script:Pl.Cache['RuleUnion|argRules'] = ''
        Test-PlRuleUnion -Name 'argRules' -Text 'anything' | Should -BeFalse -Because 'an empty list has no rule that could match'
    }
    It 'classifies a path as the rules one by one would' {
        $paths = New-Object System.Collections.Generic.List[string]
        foreach ($p in @($script:Corpus.paths)) {
            $x = [string]$p.path
            foreach ($v in @($x, $x.ToUpperInvariant(), $x.ToLowerInvariant(), $x.Replace('\', '/'), ('\\?\' + $x), ('"' + $x + '"'), ($x + ' -arg'))) { $paths.Add($v) }
        }
        foreach ($x in @('C:\Users\Public\x.exe', 'D:\x.exe', 'C:\x.exe', 'C:\ProgramData\x\y.exe', 'C:\Windows\Temp\a.exe', '%TEMP%\a.exe', 'C:\Program Files (x86)\A\b.exe')) { $paths.Add($x) }
        foreach ($x in $paths) {
            $want = 'Other'
            foreach ($r in @((Get-PlRules).pathRules)) { if (Test-PlRegex -Text $x -Pattern ([string]$r.re)) { $want = [string]$r.cls; break } }
            Get-PlPathClass -Path $x | Should -BeExactly $want -Because $x
        }
        Get-PlPathClass -Path '' | Should -BeExactly 'Unknown'
    }
}

Describe 'A key a part could not read leaves only the checks it was read for (1.24.2)' {
    BeforeAll {
        $script:Denied = New-Object System.Management.Automation.ErrorRecord((New-Object System.Security.SecurityException('Requested registry access is not allowed.')), 'Denied', 'PermissionDenied', $null)
        $script:HideParts = @('Get-PlHideBits', 'Get-PlHidePsProfiles', 'Get-PlHideShortcuts', 'Get-PlHideBrowserExt', 'Get-PlHidePortProxy', 'Get-PlHideAccounts',
            'Get-PlHideRemote', 'Get-PlHideStreams', 'Get-PlHideOffice', 'Get-PlHideEarlyBoot', 'Get-PlHideEvasion', 'Get-PlHidePhantomDlls', 'Get-PlHidePipes',
            'Get-PlHideRegistry', 'Get-PlHideRootkit')
        $script:Seen = 'Without elevation, scheduled tasks, program files and command lines of other accounts are not visible. Run Palisade as administrator for a complete answer.'
    }
    BeforeEach {
        Initialize-PlState
        Mock Write-PlLog { return }
    }
    It 'reads a block for some checks and sets back what was set before, also when the block fails' {
        $script:Pl.ReadFor = @('BEFORE')
        $got = @(Invoke-PlReadFor -CheckIds @('PERS-ADS', 'RA-RMM') -Body { (@($script:Pl.ReadFor) -join ','); 'second' })
        $got | Should -Be @('PERS-ADS,RA-RMM', 'second')
        $script:Pl.ReadFor | Should -Be @('BEFORE')
        { Invoke-PlReadFor -CheckIds @('PERS-ADS') -Body { throw 'read failed' } } | Should -Throw 'read failed'
        $script:Pl.ReadFor | Should -Be @('BEFORE')
    }
    It 'marks the checks of the Hiding place that could not read a key, and not those of the other places' {
        foreach ($f in $script:HideParts) { Mock $f { return } }
        Mock Get-PlHideEarlyBoot { Add-PlRegUnread -Path 'HKLM\SYSTEM\CurrentControlSet\Services\LmHosts\Parameters' -ErrorRecord $script:Denied }
        $said = 'The Hiding part of the inventory: 1 registry key(s) could not be read, for example HKLM\SYSTEM\CurrentControlSet\Services\LmHosts\Parameters: Requested registry access is not allowed.'
        $script:Pl.IsAdmin = $true
        $null = @(Get-PlInventory -Only @('Hiding'))
        @($script:Pl.InvErrors.Keys | Sort-Object) | Should -Be @('PERS-EARLYBOOT', 'RA-RMM')
        @($script:Pl.InvErrors['PERS-EARLYBOOT']) | Should -Be @($said)
        # Without elevation RA-RMM answers about what a standard user can see, and names the key in that answer.
        $script:Pl.IsAdmin = $false
        $null = @(Get-PlInventory -Only @('Hiding'))
        @($script:Pl.InvErrors.Keys) | Should -Be @('PERS-EARLYBOOT')
        @($script:Pl.InvNotes['RA-RMM']) | Should -Be @($said)
        $r = Test-PlInventoryFinding -Check (Get-PlCheckById 'RA-RMM') -Inventory @()
        $r.Status | Should -Be 'Info'
        $r.Detail | Should -BeExactly ($script:Seen + "`r`n" + $said)
        # A place that fails marks every check it can tag, RA-RMM among them (tools/pslint.py keeps the lists).
        Mock Get-PlHideEarlyBoot { throw 'The boot configuration could not be read.' }
        $script:Pl.IsAdmin = $true
        $null = @(Get-PlInventory -Only @('Hiding'))
        @($script:Pl.InvErrors.Keys | Sort-Object) | Should -Be @('PERS-EARLYBOOT', 'RA-RMM')
    }
    It 'leaves PRIV-UNQUOTED answered when the DLL of a hosted service could not be read, and PRIV-SVCACL when it does not check the service (1.25.0)' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
        $script:SvcHostCmd = ([string]$env:SystemRoot).TrimEnd('\') + '\system32\svchost.exe -k LocalService -p'
        Mock Get-PlServiceTable { $t = New-PlMap; $t['NSI'] = [pscustomobject]@{ Name = 'nsi'; DisplayName = 'Network Store Interface Service'; PathName = $script:SvcHostCmd; StartMode = 'Auto'; State = 'Running'; StartName = 'NT Authority\LocalService'; ProcessId = 0 }; return $t }
        Mock Get-PlUnlistedServices { return }
        Mock Get-PlRegValue { if ($Path -like '*\Parameters') { Add-PlRegUnread -Path $Path -ErrorRecord $script:Denied }; return $Default }
        Mock Invoke-PlSignaturePrefetch { return }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Windows'; Signer = 'Microsoft Windows'; Status = 'Valid'; Company = 'Microsoft Corporation' } }
        Mock Add-PlWritableChecks { return }
        $said = 'The Services part of the inventory: 1 registry key(s) could not be read, for example HKLM\SYSTEM\CurrentControlSet\Services\nsi\Parameters: Requested registry access is not allowed.'
        $script:Pl.IsAdmin = $true
        $items = @(Get-PlInventory -Only @('Services'))
        $items.Count | Should -Be 1
        # nsi runs as LocalService and starts: PRIV-SVCACL checks the DLL it runs (1.25.0).
        @($script:Pl.InvErrors.Keys | Sort-Object) | Should -Be @('PERS-SERVICES', 'PRIV-SVCACL', 'RA-RMM')
        @($script:Pl.InvErrors['PERS-SERVICES']) | Should -Be @($said) -Because 'read once for the signatures and once for the item: one key'
        $script:Pl.ReadFor | Should -BeNullOrEmpty
        # Disabled, it is not checked for PRIV-SVCACL, and its DLL is read for the rating alone.
        Mock Get-PlServiceTable { $t = New-PlMap; $t['NSI'] = [pscustomobject]@{ Name = 'nsi'; DisplayName = 'Network Store Interface Service'; PathName = $script:SvcHostCmd; StartMode = 'Disabled'; State = 'Stopped'; StartName = 'NT Authority\LocalService'; ProcessId = 0 }; return $t }
        $null = @(Get-PlInventory -Only @('Services'))
        @($script:Pl.InvErrors.Keys | Sort-Object) | Should -Be @('PERS-SERVICES', 'RA-RMM')
        # A key read for the whole part still marks every check of the part.
        Mock Get-PlUnlistedServices { Add-PlRegUnread -Path 'HKLM\SYSTEM\CurrentControlSet\Services\Other' -ErrorRecord $script:Denied }
        $null = @(Get-PlInventory -Only @('Services'))
        @($script:Pl.InvErrors.Keys | Sort-Object) | Should -Be @('PERS-SERVICES', 'PRIV-SVCACL', 'PRIV-UNQUOTED', 'RA-RMM')
        @($script:Pl.InvErrors['PRIV-UNQUOTED'])[0] | Should -BeLike '*1 registry key(s)*Services\Other:*'
    }
    It 'names the task registrations in the answer of PERS-TASKS without elevation, and leaves PRIV-TASKACL answered elevated' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
        Mock Get-ScheduledTask { @() }
        Mock Invoke-PlSignaturePrefetch { return }
        Mock Test-PlRegKey { Add-PlRegUnread -Path $Path -ErrorRecord $script:Denied; $false }
        $tree = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
        $said = 'The Tasks part of the inventory: 1 registry key(s) could not be read, for example ' + $tree + ': Requested registry access is not allowed.'
        $script:Pl.IsAdmin = $false
        $items = @(Get-PlInventory -Only @('Tasks'))
        $script:Pl.InvErrors.Count | Should -Be 0
        @($script:Pl.InvNotes['PERS-TASKS']) | Should -Be @($said)
        @($script:Pl.InvNotes['RA-RMM']) | Should -Be @($said)
        $script:Pl.InvNotes.ContainsKey('PRIV-TASKACL') | Should -BeFalse
        $r = Test-PlInventoryFinding -Check (Get-PlCheckById 'PERS-TASKS') -Inventory $items
        $r.Status | Should -Be 'Info'
        $r.Current | Should -BeExactly 'No findings in what a standard user can see'
        $r.Detail | Should -BeExactly ($script:Seen + "`r`n" + $said)
        # Elevated, the tree is one an administrator reads: not reading it leaves the checks it is read for unanswered.
        $script:Pl.IsAdmin = $true
        $script:Pl.Cache.Remove('FindingIndex')
        $items = @(Get-PlInventory -Only @('Tasks'))
        @($script:Pl.InvErrors.Keys | Sort-Object) | Should -Be @('PERS-TASKS', 'RA-RMM')
        $script:Pl.InvNotes.Count | Should -Be 0
        (Test-PlInventoryFinding -Check (Get-PlCheckById 'PERS-TASKS') -Inventory $items).Status | Should -Be 'Error'
    }
    It 'says the keys the registry walk could not open: unread without elevation, named elevated' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
        # A key of the tests under HKCU that only SYSTEM may open. The owner is this account, so the test can
        # give the permissions back and remove the key.
        $sub = 'Software\PalisadeTest-' + [guid]::NewGuid().ToString('N')
        $path = 'HKCU\' + $sub
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
        $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($sub)
        try {
            $acl = New-Object System.Security.AccessControl.RegistrySecurity
            $acl.SetOwner($me)
            $acl.SetAccessRuleProtection($true, $false)
            $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($system, [System.Security.AccessControl.RegistryRights]::FullControl, [System.Security.AccessControl.AccessControlType]::Allow)))
            $k.SetAccessControl($acl)
            $k.Close()
            foreach ($f in $script:HideParts) { if ($f -ne 'Get-PlHideRegistry') { Mock $f { return } } }
            $script:Pl.IsAdmin = $false
            $null = @(Get-PlInventory -Only @('Hiding'))
            $mine = @($script:Pl.RegUnread | Where-Object { [string]$_.Path -eq $path })
            $mine.Count | Should -Be 1
            @($mine[0].For) | Should -Be @('PERS-REGHIDE')
            $script:Pl.InvErrors.ContainsKey('PERS-REGHIDE') | Should -BeTrue
            $script:Pl.InvNotes.ContainsKey('PERS-REGHIDE') | Should -BeFalse
            $script:Pl.IsAdmin = $true
            $n0 = [int]$script:Pl.RegUnreadCount
            $null = @(Get-PlInventory -Only @('Hiding'))
            @($script:Pl.RegUnread | Where-Object { [int]$_.N -gt $n0 -and [string]$_.Path -eq $path }).Count | Should -Be 0
            $script:Pl.InvErrors.ContainsKey('PERS-REGHIDE') | Should -BeFalse
            $note = @($script:Pl.InvNotes['PERS-REGHIDE'])
            $note.Count | Should -Be 1
            $note[0] | Should -Match ('^The registry walk could not open \d+ key\(s\) that administrators may not open, so what they hold was not looked at, for example .*' + [regex]::Escape($path))
        }
        finally {
            $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($sub, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::ChangePermissions)
            if ($null -ne $k) {
                $acl = New-Object System.Security.AccessControl.RegistrySecurity
                $acl.SetAccessRuleProtection($true, $false)
                $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($me, [System.Security.AccessControl.RegistryRights]::FullControl, [System.Security.AccessControl.InheritanceFlags]::ContainerInherit, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow)))
                $k.SetAccessControl($acl)
                $k.Close()
                [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($sub, $false)
            }
        }
        [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($sub) | Should -BeNullOrEmpty -Because 'the test leaves nothing behind'
    }
}

Describe 'PRIV-SVCACL checks the DLL the service host runs for a service (1.25.0)' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeAll {
        $script:SvcHostImage = ([string]$env:SystemRoot).TrimEnd('\') + '\system32\svchost.exe'
    }
    BeforeEach {
        Initialize-PlState
        Mock Write-PlLog { return }
        Mock Get-PlUnlistedServices { return }
        Mock Invoke-PlSignaturePrefetch { return }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'ThirdParty'; Signer = 'Vendor'; Status = 'Valid'; Company = 'Vendor' } }
        Mock Get-PlServiceDll { $script:Dll }
        Mock Test-PlOnDisk { $script:OnDisk -contains $Path }
        Mock Test-PlUserWritable { $script:Writable -contains $Path }
    }
    It '<What>' -TestCases @(
        @{ What = 'flags a DLL standard users can change, as High'; Dll = 'C:\ProgramData\Vendor\svc.dll'; OnDisk = @('C:\ProgramData\Vendor\svc.dll', 'C:\ProgramData\Vendor'); Writable = @('C:\ProgramData\Vendor\svc.dll'); Sev = 'High'; Why = 'Service DLL file is writable by standard users (privilege escalation)' }
        @{ What = 'flags a DLL in a folder standard users can write to, as Medium'; Dll = 'C:\ProgramData\Vendor\svc.dll'; OnDisk = @('C:\ProgramData\Vendor\svc.dll', 'C:\ProgramData\Vendor'); Writable = @('C:\ProgramData\Vendor'); Sev = 'Medium'; Why = 'Service DLL folder is writable by standard users (binary replacement / DLL planting): C:\ProgramData\Vendor' }
        @{ What = 'flags a missing DLL whose folder standard users can write to, as High'; Dll = 'C:\ProgramData\Vendor\svc.dll'; OnDisk = @('C:\ProgramData\Vendor'); Writable = @('C:\ProgramData\Vendor'); Sev = 'High'; Why = 'Service DLL folder is writable by standard users (binary replacement / DLL planting): C:\ProgramData\Vendor' }
        @{ What = 'passes a DLL standard users cannot change'; Dll = 'C:\Program Files\Vendor\svc.dll'; OnDisk = @('C:\Program Files\Vendor\svc.dll', 'C:\Program Files\Vendor'); Writable = @(); Sev = ''; Why = '' }
    ) {
        param($What, $Dll, $OnDisk, $Writable, $Sev, $Why)
        $script:Dll = $Dll; $script:OnDisk = $OnDisk; $script:Writable = $Writable
        $script:Row = [pscustomobject]@{ Name = 'VendorSvc'; DisplayName = 'Vendor service'; PathName = ($script:SvcHostImage + ' -k VendorGroup'); StartMode = 'Auto'; State = 'Running'; StartName = 'LocalSystem'; ProcessId = 0 }
        Mock Get-PlServiceTable { $t = New-PlMap; $t['VENDORSVC'] = $script:Row; return $t }
        $it = @(Get-PlInvServices)[0]
        $it.Path | Should -BeExactly $Dll
        if ($Sev) {
            [string]$it.FindingText | Should -Match 'PRIV-SVCACL'
            $it.Severity | Should -Be $Sev
            @($it.ReasonList) | Should -Contain $Why
        }
        else { [string]$it.FindingText | Should -Not -Match 'PRIV-SVCACL' }
        # The service host itself is part of Windows and is not looked at.
        Should -Invoke Test-PlUserWritable -Exactly -Times 0 -ParameterFilter { $Path -like '*\svchost.exe' -or $Path -like '*\system32' }
    }
    It 'leaves unchecked a service whose DLL is <Dll>, started <Start>, run as <Account>' -TestCases @(
        @{ Dll = 'C:\Windows\System32\vendorsvc.dll'; Start = 'Auto'; Account = 'LocalSystem' }
        @{ Dll = 'C:\ProgramData\Vendor\svc.dll'; Start = 'Disabled'; Account = 'LocalSystem' }
        @{ Dll = 'C:\ProgramData\Vendor\svc.dll'; Start = 'Auto'; Account = '.\svcuser' }
    ) {
        param($Dll, $Start, $Account)
        $script:Dll = $Dll; $script:OnDisk = @($Dll, (Split-Path -Path $Dll -Parent)); $script:Writable = @($Dll, (Split-Path -Path $Dll -Parent))
        $script:Row = [pscustomobject]@{ Name = 'VendorSvc'; DisplayName = 'Vendor service'; PathName = ($script:SvcHostImage + ' -k VendorGroup'); StartMode = $Start; State = 'Stopped'; StartName = $Account; ProcessId = 0 }
        Mock Get-PlServiceTable { $t = New-PlMap; $t['VENDORSVC'] = $script:Row; return $t }
        $it = @(Get-PlInvServices)[0]
        [string]$it.FindingText | Should -Not -Match 'PRIV-SVCACL'
        Should -Invoke Test-PlUserWritable -Exactly -Times 0
    }
    It 'still checks the program of a service that runs its own, and not as a DLL' {
        $script:Dll = ''; $script:OnDisk = @('C:\ProgramData\Vendor\svc.exe', 'C:\ProgramData\Vendor'); $script:Writable = @('C:\ProgramData\Vendor\svc.exe')
        $script:Row = [pscustomobject]@{ Name = 'VendorSvc'; DisplayName = 'Vendor service'; PathName = 'C:\ProgramData\Vendor\svc.exe'; StartMode = 'Auto'; State = 'Running'; StartName = 'LocalSystem'; ProcessId = 0 }
        Mock Get-PlServiceTable { $t = New-PlMap; $t['VENDORSVC'] = $script:Row; return $t }
        $it = @(Get-PlInvServices)[0]
        @($it.ReasonList) | Should -Contain 'Service binary is writable by standard users (privilege escalation)'
        Should -Invoke Get-PlServiceDll -Exactly -Times 0
    }
}

Describe 'Live read-only checks' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    It 'reads OS information' {
        $os = Get-PlOsInfo
        $os.Build | Should -BeGreaterThan 10000
        $os.Family | Should -Not -BeNullOrEmpty
    }
    It 'classifies notepad.exe as a Windows binary' {
        (Get-PlSignatureInfo -Path (Join-Path $env:SystemRoot 'System32\notepad.exe')).Origin | Should -BeIn @('Windows', 'Microsoft')
    }
    It 'evaluates every non-inventory check without throwing' {
        foreach ($c in @((Get-PlCatalog).checks | Where-Object { $_.stage -ne 'Post' })) {
            $r = Invoke-PlCheck -Check $c -Inventory $null
            $r.Status | Should -BeIn @('Pass', 'Fail', 'Warn', 'Info', 'N/A', 'NeedsAdmin', 'Error') -Because $c.id
            if ($r.Status -eq 'Error') { Write-Warning ('{0}: {1}' -f $c.id, $r.Current) }
        }
    }
    It 'builds (but does not apply) the Essential plan' {
        $items = @(New-PlProfilePlan -Profile Essential)
        foreach ($i in $items) { $i.Status | Should -Be 'Pending' }
    }
}

Describe 'Reads that hang have a limit, a read that failed is read once, and a scan can be stopped (1.13.0)' {
    BeforeEach {
        Initialize-PlState
        Mock Write-PlLog { return }
    }
    It 'gives every WMI call of the script a time limit' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:RepoRoot 'dist/Palisade.ps1'), [ref]$null, [ref]$null)
        $calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and @('Get-CimInstance', 'Invoke-CimMethod', 'Remove-CimInstance') -contains $n.GetCommandName() }, $true))
        $calls.Count | Should -BeGreaterThan 20
        foreach ($c in $calls) {
            $named = @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } | ForEach-Object { $_.ParameterName })
            $named | Should -Contain 'OperationTimeoutSec' -Because $c.Extent.Text
        }
        $script:PlCimTimeoutSec | Should -Be 60
        $script:PlRestorePointTimeoutSec | Should -BeGreaterThan $script:PlCimTimeoutSec
    }
    It 'reads the local accounts and Device Guard once per scan, also when the read fails, and with the time limit' {
        Mock Get-CimInstance { throw 'WMI is not answering.' }
        Clear-PlCache
        foreach ($i in 1..3) {
            { Get-PlLocalUserTable } | Should -Throw '*WMI is not answering.*'
            { Get-PlDeviceGuard } | Should -Throw '*WMI is not answering.*'
        }
        Should -Invoke Get-CimInstance -Times 2 -Exactly -Because 'a failed read is kept for the scan, as one that worked is'
        Should -Invoke Get-CimInstance -Times 2 -Exactly -ParameterFilter { $OperationTimeoutSec -eq 60 }
        # A PC with one local account keeps a list of one.
        Mock Get-CimInstance { [pscustomobject]@{ Name = 'alex' } }
        Clear-PlCache
        @(Get-PlLocalUserTable).Count | Should -Be 1
        $script:Pl.Cache['LocalUsers'] -is [array] | Should -BeTrue
        @(Get-PlLocalUserTable)[0].Name | Should -BeExactly 'alex'
        Mock Get-CimInstance { return }
        Clear-PlCache
        @(Get-PlLocalUserTable).Count | Should -Be 0
        $script:Pl.Cache.ContainsKey('LocalUsers') | Should -BeTrue -Because 'no accounts is an answer too'
    }
    It 'reads the firewall profiles and the SMB configuration once per scan, also when the read fails' -Skip:($env:OS -ne 'Windows_NT') {
        Mock Get-NetFirewallProfile { throw 'The firewall service is not running.' }
        Mock Get-SmbServerConfiguration { throw 'The Server service is not running.' }
        Clear-PlCache
        foreach ($i in 1..3) {
            { Get-PlFwProfileTable -Store Active } | Should -Throw '*firewall service is not running*'
            { Get-PlSmbConfig -Side Server } | Should -Throw '*Server service is not running*'
        }
        Should -Invoke Get-NetFirewallProfile -Times 1 -Exactly
        Should -Invoke Get-SmbServerConfiguration -Times 1 -Exactly
        # After a change to the firewall its profiles are read again, the failure included.
        Clear-PlCache -Kind 'FwProfile'
        { Get-PlFwProfileTable -Store Active } | Should -Throw
        Should -Invoke Get-NetFirewallProfile -Times 2 -Exactly
        Mock Get-NetFirewallProfile { [pscustomobject]@{ Name = 'Domain' }; [pscustomobject]@{ Name = 'Private' } }
        Clear-PlCache
        (((Get-PlFwProfileTable -Store Local).Keys | Sort-Object) -join ',') | Should -BeExactly 'Domain,Private'
        Should -Invoke Get-NetFirewallProfile -Times 1 -Exactly -ParameterFilter { $PolicyStore -eq 'PersistentStore' }
    }
    It 'reads a subcategory auditpol did not report as not known: no change is offered, and its check says Error' {
        $logon = '{0CCE9215-69AE-11D9-BED3-505054503030}'
        $proc = '{0CCE922B-69AE-11D9-BED3-505054503030}'
        Mock Get-PlAuditTable { $t = New-PlMap; $t['{0CCE9215-69AE-11D9-BED3-505054503030}'] = 3; return $t }
        (Get-PlAuditState -Guid $logon).Value | Should -Be 3
        { Get-PlAuditState -Guid $proc } | Should -Throw ('auditpol did not report the audit subcategory ' + $proc + ', so what it records is not known')
        $row = @(Get-PlInvAuditPolicy) | Where-Object Name -eq 'Process Creation'
        $row.State | Should -BeExactly 'Not reported'
        @($row.Actions).Count | Should -Be 0
        $row.Detail | Should -Match 'Records now: Not reported\.'
        $row.Reasons | Should -Match 'Not in what auditpol reported: what it records is not known'
        $script:Pl.IsAdmin = $true
        $cid = [string](Get-PlCatalogTargetIndex)['Audit|' + $proc].CheckId
        $cid | Should -Not -BeNullOrEmpty
        $r = Invoke-PlCheck -Check (Get-PlCheckById $cid) -Inventory $null
        $r.Status | Should -Be 'Error' -Because 'a value nobody read is not "no auditing"'
    }
    It 'says in the detail of a WMI subscription that its bindings could not be read, and still finds it' -Skip:($env:OS -ne 'Windows_NT') {
        Mock Get-CimInstance { [pscustomobject]@{ Name = 'Updater'; CommandLineTemplate = 'C:\Users\Public\u.exe -q'; ExecutablePath = ''; CimClass = [pscustomobject]@{ CimClassName = 'CommandLineEventConsumer' } } } -ParameterFilter { $ClassName -eq '__EventConsumer' -and $Namespace -eq 'root/subscription' }
        Mock Get-CimInstance { @() } -ParameterFilter { $ClassName -eq '__EventConsumer' -and $Namespace -eq 'root/default' }
        Mock Get-CimInstance { throw 'Access denied' } -ParameterFilter { $ClassName -in @('__FilterToConsumerBinding', '__EventFilter') }
        $w = @(@(Get-PlInvPersistence) | Where-Object Kind -eq 'WMI')
        $w.Count | Should -Be 1
        $w[0].Detail | Should -BeExactly 'Bound filters: not read (Access denied)'
        $w[0].FindingText | Should -Match 'PERS-WMI'
        $script:Pl.InvErrors.ContainsKey('PERS-WMI') | Should -BeFalse -Because 'the consumer was read: which filter starts it is detail'
        Should -Invoke Write-PlLog -ParameterFilter { $Message -eq 'WMI subscription bindings or filters could not be read: Access denied' }
    }
    It 'lists a WMI subscription in root\default with its namespace, and takes no name of Windows there for Windows own' -Skip:($env:OS -ne 'Windows_NT') {
        Mock Get-CimInstance {
            [pscustomobject]@{ Name = 'Updater'; CommandLineTemplate = 'C:\Users\Public\u.exe -q'; ExecutablePath = ''; CimClass = [pscustomobject]@{ CimClassName = 'CommandLineEventConsumer' } }
            [pscustomobject]@{ Name = 'SCM Event Log Consumer'; CimClass = [pscustomobject]@{ CimClassName = 'NTEventLogEventConsumer' } }
        } -ParameterFilter { $ClassName -eq '__EventConsumer' -and $Namespace -eq 'root/default' }
        Mock Get-CimInstance { @() } -ParameterFilter { $ClassName -eq '__EventConsumer' -and $Namespace -eq 'root/subscription' }
        Mock Get-CimInstance { @() } -ParameterFilter { $ClassName -in @('__FilterToConsumerBinding', '__EventFilter') }
        $w = @(@(Get-PlInvPersistence) | Where-Object Kind -eq 'WMI')
        $w.Count | Should -Be 2
        (@($w.Location | Select-Object -Unique) -join ',') | Should -BeExactly 'root\default'
        $u = @($w | Where-Object Name -eq 'CommandLineEventConsumer Updater')
        $u[0].Severity | Should -BeExactly 'High'
        $u[0].FindingText | Should -Match 'PERS-WMI'
        $u[0].Actions[0].Target.namespace | Should -BeExactly 'root\default'
        Get-PlTargetKey -Target $u[0].Actions[0].Target | Should -BeExactly 'WmiSub|COMMANDLINEEVENTCONSUMER|UPDATER|ROOT\DEFAULT'
        Should -Invoke Get-CimInstance -Times 0 -Exactly -ParameterFilter { $Namespace -eq 'root/subscription' -and $ClassName -ne '__EventConsumer' } -Because 'a namespace without consumers has nothing bound to read'
    }
    It 'lists the services of programs the registry holds and the service manager does not list' {
        Mock Get-PlRegSubKeyNames { @('Known', 'Hidden', 'Driver', 'UserTemplate', 'UserCopy_1a2b', 'NoImage', 'NoType', 'Shared') } -ParameterFilter { $Path -eq 'HKLM\SYSTEM\CurrentControlSet\Services' }
        Mock Get-PlRegValue {
            $svc = @{
                Known         = @{ Type = 16; ImagePath = 'C:\k.exe'; Start = 2 }
                Hidden        = @{ Type = 16; ImagePath = 'C:\ProgramData\h.exe -s'; Start = 2 }
                Driver        = @{ Type = 1; ImagePath = 'system32\drivers\d.sys'; Start = 3 }
                UserTemplate  = @{ Type = 96; ImagePath = 'C:\Windows\system32\svchost.exe -k UnistackSvcGroup'; Start = 3 }
                UserCopy_1a2b = @{ Type = 224; ImagePath = 'C:\Windows\system32\svchost.exe -k UnistackSvcGroup'; Start = 3 }
                NoImage       = @{ Type = 16; Start = 3 }
                NoType        = @{ ImagePath = 'C:\n.exe' }
                Shared        = @{ Type = 288; ImagePath = 'C:\Windows\system32\svchost.exe -k netsvcs'; Start = 4 }
            }
            $n = $Path.Substring($Path.LastIndexOf('\') + 1)
            return $svc[$n][$Name]
        }
        $known = New-PlMap
        $known['KNOWN'] = [pscustomobject]@{ Name = 'Known' }
        $u = @(Get-PlUnlistedServices -Known $known)
        (@($u.Name) -join ',') | Should -BeExactly 'Hidden,Shared'
        (@($u.Start) -join ',') | Should -BeExactly 'Auto,Disabled'
        $u[0].Key | Should -BeExactly 'HKLM\SYSTEM\CurrentControlSet\Services\Hidden'
        $u[0].Image | Should -BeExactly 'C:\ProgramData\h.exe -s'
    }
    It 'rates a service the service manager does not list as High, under PERS-SERVICES, and says how to look at it' {
        Mock Get-PlServiceTable { $t = New-PlMap; $t['KNOWN'] = [pscustomobject]@{ Name = 'Known'; DisplayName = 'Known'; PathName = 'C:\k.exe'; StartMode = 'Manual'; State = 'Stopped'; StartName = 'NT AUTHORITY\LocalService'; ProcessId = 0 }; return $t }
        Mock Get-PlUnlistedServices { [pscustomobject]@{ Name = 'Hidden'; Key = 'HKLM\SYSTEM\CurrentControlSet\Services\Hidden'; Image = 'C:\ProgramData\h.exe -s'; Type = 16; Start = 'Auto' } }
        Mock Invoke-PlSignaturePrefetch { return }
        Mock Add-PlWritableChecks { return }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Unsigned'; Signer = ''; Status = 'NotSigned'; Company = '' } }
        Mock Get-PlServiceManagerState { 'Unknown' }
        $items = @(Get-PlInvServices)
        $items.Count | Should -Be 2
        $h = $items | Where-Object Name -eq 'Hidden (not listed by the service manager)'
        $h.Severity | Should -Be 'High'
        $h.State | Should -BeExactly 'Auto / not listed'
        $h.Path | Should -BeExactly 'C:\ProgramData\h.exe'
        $h.Location | Should -BeExactly 'HKLM\SYSTEM\CurrentControlSet\Services\Hidden'
        $h.FindingText | Should -Match 'PERS-SERVICES'
        $h.Detail | Should -Match 'sc\.exe sdshow Hidden'
        $h.NonDefault | Should -BeTrue
        @($h.Actions).Count | Should -Be 0 -Because 'the service manager that would change it does not list it'
    }
    It 'tells a service hidden by its permissions from one written into the registry directly, and leaves a Windows service that its own permissions hide as Info' -TestCases @(
        @{ Scm = 'NotInstalled'; Origin = 'Unsigned'; Sev = 'High'; Finding = $true; Why = 'written into the registry directly'; Detail = 'sc\.exe query Hidden answers 1060' }
        @{ Scm = 'Known'; Origin = 'Unsigned'; Sev = 'High'; Finding = $true; Why = 'hides from this account by its permissions'; Detail = 'the service manager knows it' }
        @{ Scm = 'Known'; Origin = 'Windows'; Sev = 'Info'; Finding = $false; Why = 'Windows service that its own permissions keep from this account'; Detail = 'Its program is part of Windows' }
        @{ Scm = 'NotInstalled'; Origin = 'Windows'; Sev = 'High'; Finding = $true; Why = 'written into the registry directly'; Detail = 'answers 1060' }
    ) {
        param($Scm, $Origin, $Sev, $Finding, $Why, $Detail)
        Mock Get-PlServiceTable { $t = New-PlMap; return $t }
        Mock Get-PlUnlistedServices { [pscustomobject]@{ Name = 'Hidden'; Key = 'HKLM\SYSTEM\CurrentControlSet\Services\Hidden'; Image = 'C:\Windows\system32\svchost.exe -k hidden -p'; Type = 16; Start = 'Manual' } }
        Mock Get-PlServiceDll { 'C:\Windows\System32\hidden.dll' }
        Mock Invoke-PlSignaturePrefetch { return }
        Mock Add-PlWritableChecks { return }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = $Origin; Signer = $(if ($Origin -eq 'Windows') { 'Microsoft Windows' } else { '' }); Status = $(if ($Origin -eq 'Windows') { 'Valid' } else { 'NotSigned' }); Company = '' } }
        Mock Get-PlServiceManagerState { $Scm }
        $h = @(Get-PlInvServices) | Where-Object Name -eq 'Hidden (not listed by the service manager)'
        $h.Path | Should -BeExactly 'C:\Windows\System32\hidden.dll'
        $h.Severity | Should -Be $Sev
        ([string]$h.FindingText -match 'PERS-SERVICES') | Should -Be $Finding
        $h.NonDefault | Should -Be $Finding
        (@($h.ReasonList) -join ' | ') | Should -Match ([regex]::Escape($Why))
        $h.Detail | Should -Match $Detail
    }
    It 'keeps a hidden service High when <What>, though its program is part of Windows' -TestCases @(
        @{ What = 'it runs a Windows program with a payload'; Image = 'C:\Windows\System32\cmd.exe /c C:\ProgramData\p.exe'; Dll = ''; Path = 'C:\Windows\System32\cmd.exe' }
        @{ What = 'the service host loads its DLL from a folder users write to'; Image = 'C:\Windows\system32\svchost.exe -k hidden -p'; Dll = 'C:\Users\Public\hidden.dll'; Path = 'C:\Users\Public\hidden.dll' }
        @{ What = 'the service host has no DLL to judge'; Image = 'C:\Windows\system32\svchost.exe -k hidden -p'; Dll = ''; Path = 'C:\Windows\system32\svchost.exe' }
    ) {
        param($What, $Image, $Dll, $Path)
        $script:HiddenImage = $Image; $script:HiddenDll = $Dll
        Mock Get-PlServiceTable { $t = New-PlMap; return $t }
        Mock Get-PlUnlistedServices { [pscustomobject]@{ Name = 'Hidden'; Key = 'HKLM\SYSTEM\CurrentControlSet\Services\Hidden'; Image = $script:HiddenImage; Type = 16; Start = 'Auto' } }
        Mock Get-PlServiceDll { $script:HiddenDll }
        Mock Invoke-PlSignaturePrefetch { return }
        Mock Add-PlWritableChecks { return }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Windows'; Signer = 'Microsoft Windows'; Status = 'Valid'; Company = 'Microsoft Corporation' } }
        Mock Get-PlServiceManagerState { 'Known' }
        $h = @(Get-PlInvServices) | Where-Object Name -eq 'Hidden (not listed by the service manager)'
        $h.Path | Should -Be $Path
        $h.Severity | Should -Be 'High'
        [string]$h.FindingText | Should -Match 'PERS-SERVICES'
        (@($h.ReasonList) -join ' | ') | Should -Match 'hides from this account by its permissions'
    }
    It 'does not judge a hidden service whose DLL this account may not read, and leaves PERS-SERVICES unanswered (1.34.0): <What>' -TestCases @(
        @{ What = 'as a standard user'; Admin = $false; Scm = 'Known'; Denied = $true; Sev = 'Info'; Finding = $false }
        @{ What = 'as an administrator it stays High'; Admin = $true; Scm = 'Known'; Denied = $true; Sev = 'High'; Finding = $true }
        @{ What = 'one the service manager does not know stays High'; Admin = $false; Scm = 'NotInstalled'; Denied = $true; Sev = 'High'; Finding = $true }
        @{ What = 'one that was read and names no DLL stays High'; Admin = $false; Scm = 'Known'; Denied = $false; Sev = 'High'; Finding = $true }
    ) {
        param($What, $Admin, $Scm, $Denied, $Sev, $Finding)
        $script:DllDenied = $Denied
        $script:Pl.IsAdmin = $Admin
        Mock Get-PlServiceTable { $t = New-PlMap; return $t }
        Mock Get-PlUnlistedServices { [pscustomobject]@{ Name = 'Hidden'; Key = 'HKLM\SYSTEM\CurrentControlSet\Services\Hidden'; Image = 'C:\Windows\system32\svchost.exe -k hidden -p'; Type = 16; Start = 'Manual' } }
        Mock Get-PlServiceDll { if ($script:DllDenied) { Add-PlRegUnread -Path 'HKLM\SYSTEM\CurrentControlSet\Services\Hidden\Parameters' -ErrorRecord $null }; return '' }
        Mock Invoke-PlSignaturePrefetch { return }
        Mock Add-PlWritableChecks { return }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Windows'; Signer = 'Microsoft Windows'; Status = 'Valid'; Company = 'Microsoft Corporation' } }
        Mock Get-PlServiceManagerState { $Scm }
        $inv = @(Get-PlInventory -Only 'Services')
        $h = $inv | Where-Object Name -eq 'Hidden (not listed by the service manager)'
        $h.Severity | Should -Be $Sev
        ([string]$h.FindingText -match 'PERS-SERVICES') | Should -Be $Finding
        if (-not $Finding) { $h.Detail | Should -Match 'run Palisade as administrator' }
        # Never a Pass: with no finding the check says that it could not be answered.
        $r = Test-PlInventoryFinding -Check (Get-PlCheckById 'PERS-SERVICES') -Inventory $inv
        $r.Status | Should -Be $(if ($Finding) { 'Fail' } else { 'Error' })
    }
    It 'asks sc.exe and reads its exit code: 0 a service the service manager shows, 5 one it knows and hides, 1060 one it does not know, anything else unknown' -TestCases @(
        @{ Code = 0; Want = 'Shown' }, @{ Code = 5; Want = 'Known' }, @{ Code = 1060; Want = 'NotInstalled' }, @{ Code = 1722; Want = 'Unknown' }
    ) {
        param($Code, $Want)
        Mock Invoke-PlNative { [pscustomobject]@{ ExitCode = $Code; Output = [string[]]@() } }
        Get-PlServiceManagerState -Name 'Svc' | Should -BeExactly $Want
        Should -Invoke Invoke-PlNative -Times 1 -Exactly -ParameterFilter { $FilePath -like '*\sc.exe' -and ($Arguments -join ' ') -eq 'query Svc' }
    }
    It 'takes a firewall rule an app package declares for that package, not for any program' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
        Mock Get-CimInstance { @() }
        Mock Get-PlSelfProcessIds { @() }
        Mock Get-NetTCPConnection { @() }
        Mock Get-SmbShare { @() }
        Mock Invoke-PlSignaturePrefetch { return }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Unsigned'; Signer = ''; Status = 'NotSigned'; Company = '' } }
        Mock Get-NetFirewallRule {
            [pscustomobject]@{ Name = 'Microsoft.WindowsStore_8wekyb3d8bbwe-In-Allow-ServerCapability'; InstanceID = 'Pkg'; DisplayName = 'Microsoft Store'; Group = 'Microsoft Store'; Profile = 'Any'; PackageFamilyName = 'Microsoft.WindowsStore_8wekyb3d8bbwe' }
            [pscustomobject]@{ Name = 'Open'; InstanceID = 'Open'; DisplayName = 'Open rule'; Group = ''; Profile = 'Any'; PackageFamilyName = '' }
        }
        Mock Get-NetFirewallApplicationFilter { [pscustomobject]@{ InstanceID = 'Pkg'; Program = 'Any' }; [pscustomobject]@{ InstanceID = 'Open'; Program = 'Any' } }
        Mock Get-NetFirewallPortFilter { [pscustomobject]@{ InstanceID = 'Pkg'; LocalPort = 'Any'; Protocol = 'Any' }; [pscustomobject]@{ InstanceID = 'Open'; LocalPort = 'Any'; Protocol = 'Any' } }
        Mock Get-NetFirewallAddressFilter { [pscustomobject]@{ InstanceID = 'Pkg'; RemoteAddress = 'Any' }; [pscustomobject]@{ InstanceID = 'Open'; RemoteAddress = 'Any' } }
        $items = @(Get-PlInvNetwork | Where-Object Kind -eq 'FirewallRule')
        $items.Count | Should -Be 2
        $pkg = $items | Where-Object Name -eq 'Microsoft Store'
        $pkg.Detail | Should -Match 'program App package Microsoft\.WindowsStore_8wekyb3d8bbwe'
        $pkg.Path | Should -BeNullOrEmpty
        (@($pkg.ReasonList) -join ' | ') | Should -Not -Match 'Allows any program'
        $pkg.Findings | Should -Not -Contain 'FW-RULES'
        $open = $items | Where-Object Name -eq 'Open rule'
        (@($open.ReasonList) -join ' | ') | Should -Match 'Allows any program on any port from any address'
        $open.Findings | Should -Contain 'FW-RULES'
    }
    It 'leaves out a service installed after the service table was read, and says so on PERS-SERVICES (1.28.1)' {
        Mock Get-PlServiceTable { $t = New-PlMap; return $t }
        Mock Get-PlUnlistedServices {
            [pscustomobject]@{ Name = 'Late'; Key = 'HKLM\SYSTEM\CurrentControlSet\Services\Late'; Image = '"C:\Program Files\Late\late.exe" -svc'; Type = 16; Start = 'Auto' }
            [pscustomobject]@{ Name = 'Hidden'; Key = 'HKLM\SYSTEM\CurrentControlSet\Services\Hidden'; Image = 'C:\ProgramData\h.exe'; Type = 16; Start = 'Auto' }
        }
        Mock Invoke-PlSignaturePrefetch { return }
        Mock Add-PlWritableChecks { return }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Unsigned'; Signer = ''; Status = 'NotSigned'; Company = '' } }
        Mock Get-PlServiceManagerState { 'Shown' }
        Mock Test-PlServiceListedNow { $Name -eq 'Late' }
        $script:Pl.InvNotes = (New-PlMap)
        $items = @(Get-PlInvServices)
        @($items | Where-Object Name -like 'Late*').Count | Should -Be 0
        $h = $items | Where-Object Name -eq 'Hidden (not listed by the service manager)'
        $h.Severity | Should -Be 'High' -Because 'sc.exe shows it and Win32_Service still does not list it'
        (@($h.ReasonList) -join ' | ') | Should -Match 'hides from this account by its permissions'
        [string]$h.FindingText | Should -Match 'PERS-SERVICES'
        @($script:Pl.InvNotes['PERS-SERVICES']) | Should -Be @('Installed while Palisade read the services, after it had read the list of the service manager, so judged at the next scan: Late.')
        Should -Invoke Test-PlServiceListedNow -Times 2 -Exactly
    }
    It 'asks Win32_Service again only for a service the service manager shows, not for one it hides or does not know' -TestCases @(
        @{ Scm = 'Known' }, @{ Scm = 'NotInstalled' }, @{ Scm = 'Unknown' }
    ) {
        param($Scm)
        Mock Get-PlServiceTable { $t = New-PlMap; return $t }
        Mock Get-PlUnlistedServices { [pscustomobject]@{ Name = 'Hidden'; Key = 'HKLM\SYSTEM\CurrentControlSet\Services\Hidden'; Image = 'C:\ProgramData\h.exe'; Type = 16; Start = 'Auto' } }
        Mock Invoke-PlSignaturePrefetch { return }
        Mock Add-PlWritableChecks { return }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'Unsigned'; Signer = ''; Status = 'NotSigned'; Company = '' } }
        Mock Get-PlServiceManagerState { $Scm }
        Mock Test-PlServiceListedNow { $true }
        $script:Pl.InvNotes = (New-PlMap)
        $h = @(Get-PlInvServices) | Where-Object Name -eq 'Hidden (not listed by the service manager)'
        $h.Severity | Should -Be 'High'
        Should -Invoke Test-PlServiceListedNow -Times 0 -Exactly
        $script:Pl.InvNotes.ContainsKey('PERS-SERVICES') | Should -BeFalse
    }
    It 'asks Win32_Service for the one service by its name, quoted for WQL, and answers no when the query fails' {
        $script:Seen = @()
        Mock Get-CimInstance { $script:Seen += $Filter; if ($Filter -eq "Name='Late'") { [pscustomobject]@{ Name = 'Late' } } } -ParameterFilter { $ClassName -eq 'Win32_Service' }
        Test-PlServiceListedNow -Name 'Late' | Should -BeTrue
        Test-PlServiceListedNow -Name "O'Brien" | Should -BeFalse
        $script:Seen[1] | Should -BeExactly "Name='O\'Brien'"
        Mock Get-CimInstance { throw 'RPC server unavailable' } -ParameterFilter { $ClassName -eq 'Win32_Service' }
        Mock Write-PlLog { return }
        Test-PlServiceListedNow -Name 'Late' | Should -BeFalse
        Should -Invoke Write-PlLog -Times 1 -Exactly
    }
    It 'says Unknown and logs when sc.exe cannot be run' {
        Mock Invoke-PlNative { throw 'Tool not found' }
        Mock Write-PlLog { return }
        Get-PlServiceManagerState -Name 'Svc' | Should -BeExactly 'Unknown'
        Should -Invoke Write-PlLog -Times 1 -Exactly
    }
    It 'stops the parallel signature check at its time limit, keeps what was verified, and marks the rest as not verified until the next scan' {
        $dir = Join-Path $TestDrive 'sig'
        $null = New-Item -ItemType Directory -Path $dir
        $paths = New-Object System.Collections.Generic.List[string]
        foreach ($i in 1..29) { $p = Join-Path $dir ('f{0:D2}.bin' -f $i); [System.IO.File]::WriteAllText($p, 'x'); $paths.Add($p) }
        $slow = Join-Path $dir 'slow.bin'
        [System.IO.File]::WriteAllText($slow, 'x')
        $paths.Insert(10, $slow)
        $worker = $script:PlSigWorker
        $limit = $script:PlSigTimeoutSec
        try {
            $script:PlSigWorker = @'
param([string[]]$Paths)
foreach ($p in $Paths) {
    if ($p -like '*slow*') { Start-Sleep -Seconds 120 }
    [pscustomobject]@{ Path = $p; Status = 'Valid'; Subject = 'CN=Test Signer'; IsOs = $false; Company = 'Test'; Failed = $false }
}
'@
            $script:PlSigTimeoutSec = 2
            $t = Measure-Command { Invoke-PlSignaturePrefetch -Paths $paths.ToArray() }
            $t.TotalSeconds | Should -BeLessThan 30 -Because 'the file that hangs is waited for no longer than the limit'
            foreach ($p in $paths) { $script:Pl.SigCache.ContainsKey((Get-PlSigKey -Path $p)) | Should -BeTrue -Because $p }
            $s = $script:Pl.SigCache[(Get-PlSigKey -Path $slow)]
            $s.Status | Should -BeExactly 'TimedOut'
            $s.Origin | Should -BeExactly 'Unknown'
            Get-PlOriginReason -Origin $s.Origin | Should -BeExactly 'Signature could not be verified'
            @($script:Pl.SigCache.Values | Where-Object { $_.Status -eq 'Valid' }).Count | Should -BeGreaterOrEqual 20
            Should -Invoke Write-PlLog -ParameterFilter { $Message -like 'Signatures: * file(s) were not verified within 2 s and are shown as not verified (*slow.bin*); the next scan tries them again' }
            # The next scan tries the late file again, and keeps the files that were verified.
            Mock Get-PlOsInfo { [pscustomobject]@{ ComputerName = 'TESTPC'; EditionId = 'Professional'; Build = 26100; Ubr = 1; PSEdition = 'Desktop' } }
            $null = Invoke-PlScan -NoChecks -Collectors @()
            $script:Pl.SigCache.ContainsKey((Get-PlSigKey -Path $slow)) | Should -BeFalse
            $script:Pl.SigCache.ContainsKey((Get-PlSigKey -Path $paths[0])) | Should -BeTrue
            # A stop asked for in the window ends the wait at once and marks nothing.
            $script:Pl.SigCache.Clear()
            $script:Pl.Sync = @{ Cancel = $true }
            $t = Measure-Command { Invoke-PlSignaturePrefetch -Paths $paths.ToArray() }
            $t.TotalSeconds | Should -BeLessThan 10
            @($script:Pl.SigCache.Values | Where-Object { $_.Status -eq 'TimedOut' }).Count | Should -Be 0
        }
        finally {
            $script:PlSigWorker = $worker
            $script:PlSigTimeoutSec = $limit
            $script:Pl.Sync = $null
        }
    }
    It 'stops a scan between two checks when the window asks, and returns no scan' {
        Mock Get-PlOsInfo { [pscustomobject]@{ ComputerName = 'TESTPC'; EditionId = 'Professional'; Build = 26100; Ubr = 1; PSEdition = 'Desktop' } }
        $script:Pl.IsAdmin = $false
        $script:Pl.Sync = [hashtable]::Synchronized(@{ Cancel = $false; Queue = (New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]') })
        $ids = @(@((Get-PlCatalog).checks | Where-Object { [string](Get-PlField $_ 'stage' '') -ne 'Post' }) | Select-Object -First 6 | ForEach-Object { [string]$_.id })
        $script:N = 0
        Mock Invoke-PlCheck {
            $script:N++
            if ($script:N -eq 3) { $script:Pl.Sync['Cancel'] = $true }
            New-PlResult -Check $Check
        }
        try {
            Invoke-PlScan -CheckIds $ids | Should -BeNullOrEmpty
            Should -Invoke Invoke-PlCheck -Times 3 -Exactly
            Should -Invoke Write-PlLog -ParameterFilter { $Message -eq 'Scan stopped in the window after 3 of 6 checks; nothing was changed' }
            # Without a stop it runs to its end.
            $script:Pl.Sync['Cancel'] = $false
            $script:N = -100
            @((Invoke-PlScan -CheckIds $ids).Results).Count | Should -Be 6
            # Stopped while the inventory is read: no inventory is sent, and no check fed by it runs.
            $post = [string]@((Get-PlCatalog).checks | Where-Object { [string](Get-PlField $_ 'stage' '') -eq 'Post' })[0].id
            Mock Get-PlInventory {
                $script:Pl.Sync['Cancel'] = $true
                New-PlInvItem -Kind 'Service' -Name 'x'
            }
            $q = $script:Pl.Sync['Queue']
            $m = $null
            while ($q.TryDequeue([ref]$m)) { $m = $null }
            Invoke-PlScan -CheckIds @($post) | Should -BeNullOrEmpty
            Should -Invoke Get-PlInventory -Times 1 -Exactly
            Should -Invoke Invoke-PlCheck -Times 9 -Exactly -Because 'the check fed by the inventory did not run'
            $types = New-Object System.Collections.Generic.List[string]
            while ($q.TryDequeue([ref]$m)) { $types.Add([string]$m.Type) }
            $types | Should -Not -Contain 'Inventory'
        }
        finally { $script:Pl.Sync = $null }
    }
    It 'stops the inventory between two parts' {
        $script:Pl.Sync = @{ Cancel = $false }
        Mock Get-PlInvPolicies {
            $script:Pl.Sync['Cancel'] = $true
            New-PlInvItem -Kind 'Policy' -Name 'x = 1'
        }
        Mock Get-PlInvSoftware { New-PlInvItem -Kind 'Software' -Name 'Tool' }
        try {
            $items = @(Get-PlInventory -Only @('Policies', 'Software'))
            $items.Count | Should -Be 1
            Should -Invoke Get-PlInvSoftware -Times 0 -Exactly
            Should -Invoke Write-PlLog -ParameterFilter { $Message -eq 'Inventory stopped in the window before Software' }
        }
        finally { $script:Pl.Sync = $null }
    }
    It 'tells the window that a scan or a re-check stopped, and keeps the re-checked answers it has' {
        $script:Pl.Sync = [hashtable]::Synchronized(@{ Cancel = $false; Queue = (New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]') })
        $q = $script:Pl.Sync['Queue']
        try {
            Mock Invoke-PlScan { return $null }
            Invoke-PlWorkerJob -Job 'Scan' -JobArgs @{ SkipInventory = $false }
            $m = $null
            $q.TryDequeue([ref]$m) | Should -BeTrue
            $m.Type | Should -BeExactly 'Stopped'
            $m.Data.Job | Should -BeExactly 'Scan'
            $m.Data.Text | Should -BeExactly 'Scan stopped. Nothing was changed; the window shows the last complete scan, if there was one.'
            $q.IsEmpty | Should -BeTrue -Because 'a stopped scan sends no ScanDone'
            $script:N = 0
            Mock Invoke-PlCheck {
                $script:N++
                $script:Pl.Sync['Cancel'] = $true
                New-PlResult -Check $Check
            }
            $three = @(@((Get-PlCatalog).checks | Where-Object { [string](Get-PlField $_ 'stage' '') -ne 'Post' }) | Select-Object -First 3 | ForEach-Object { [string]$_.id })
            Invoke-PlWorkerJob -Job 'Recheck' -JobArgs @{ CheckIds = $three }
            $types = New-Object System.Collections.Generic.List[object]
            while ($q.TryDequeue([ref]$m)) { $types.Add($m) }
            (@($types | ForEach-Object { $_.Type }) -join ',') | Should -BeExactly 'Rechecked,Stopped'
            @($types[0].Data).Count | Should -Be 1
            $types[1].Data.Text | Should -BeExactly 'Re-check stopped after 1 of 3 checks. Nothing was changed; the others keep their earlier answers.'
        }
        finally { $script:Pl.Sync = $null }
    }
}

Describe 'What a check needs that this Windows 10 may not have: N/A with the reason (1.23.0)' {
    BeforeAll {
        $script:W10 = @(14393, 15063, 16299, 17134, 17763, 18362, 18363, 19041, 19042, 19043, 19044, 19045)
        $script:Ltsc = @(14393, 17763, 19044)
        $script:Fams = @{ Home = 'Core'; Pro = 'Professional'; Enterprise = 'Enterprise'; Education = 'Education'; LTSC = 'EnterpriseS' }
    }
    It 'says why on every release and edition of Windows 10 where a check does not apply' {
        Mock Get-PlThirdPartyAv { $null }
        Mock Get-PlThirdPartyFirewall { $null }
        Mock Get-PlMpStatus { [pscustomobject]@{ AMRunningMode = 'Normal' } }
        Mock Get-PlMissingMpPrefs { @() }
        Mock Test-PlServiceInstalled { $true }
        foreach ($fn in @('Test-PlOfficeInstalled', 'Test-PlPwsh7Installed', 'Test-PlEdgeInstalled', 'Test-PlMdeOnboarded', 'Test-PlWslStoreInstalled', 'Test-PlChromeInstalled', 'Test-PlIntelAmtPresent')) { Mock $fn { $true } }
        $checks = @((Get-PlCatalog).checks)
        $na = 0
        foreach ($b in $script:W10) {
            foreach ($f in $script:Fams.Keys) {
                if ($f -eq 'LTSC' -and $script:Ltsc -notcontains $b) { continue }
                $script:NewOs = [pscustomobject]@{ Build = $b; Ubr = 99999; Family = $f; EditionId = $script:Fams[$f]; DomainJoined = $false; EntraJoined = $false; MdmEnrolled = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1 }
                Mock Get-PlOsInfo { $script:NewOs }
                foreach ($c in $checks) {
                    $ap = Test-PlApplies -Check $c
                    if ($ap.Applies) { continue }
                    $na++
                    [string]$ap.Reason | Should -Not -BeNullOrEmpty -Because ('{0} on {1} {2}' -f $c.id, $f, $b)
                    # On Windows 10 its own entry stands for the conditions on the release, where there is one (1.36.0).
                    $cond = Get-PlField $c 'applies'
                    if ($null -ne (Get-PlField $cond 'win10')) { $cond = Get-PlField $cond 'win10' }
                    $mb = Get-PlField $cond 'minBuild'
                    if ($null -ne $mb -and $b -lt [int]$mb) { [string]$ap.Reason | Should -Match ('this PC runs build ' + $b) -Because $c.id }
                }
            }
        }
        $na | Should -BeGreaterThan 1000
    }
    It 'names what is missing: <Id> without <Fn>' -TestCases @(
        @{ Id = 'EXEC-OFFICEMACRO'; Fn = 'Test-PlOfficePolicies'; Text = 'Microsoft Office (2016 or later) is not installed on this PC, or it is Microsoft 365 Apps for business*' }
        @{ Id = 'LOG-PS7SBL'; Fn = 'Test-PlPwsh7Installed'; Text = 'PowerShell 7 (pwsh.exe) is not installed on this PC.' }
        @{ Id = 'EXEC-EDGESSFILES'; Fn = 'Test-PlEdgeInstalled'; Text = 'Microsoft Edge is not installed on this PC*' }
        @{ Id = 'EXEC-EDGEPUA'; Fn = 'Test-PlEdgeInstalled'; Text = 'Microsoft Edge is not installed on this PC*' }
        @{ Id = 'SVC-SENSE'; Fn = 'Test-PlMdeOnboarded'; Text = 'This PC is not onboarded to Microsoft Defender for Endpoint*' }
        @{ Id = 'EXEC-WSLKERNEL'; Fn = 'Test-PlWslStoreInstalled'; Text = 'WSL from the Microsoft Store is not installed on this PC*' }
        @{ Id = 'EXEC-WSLLEGACY'; Fn = 'Test-PlWslAny'; Text = 'The Windows Subsystem for Linux is not installed on this PC*' }
        @{ Id = 'EXEC-EDGEEXT'; Fn = 'Test-PlEdgeInstalled'; Text = 'Microsoft Edge is not installed on this PC*' }
        @{ Id = 'EXEC-CHROMEEXT'; Fn = 'Test-PlChromeInstalled'; Text = 'Google Chrome is not installed on this PC.' }
        @{ Id = 'PLAT-AMT'; Fn = 'Test-PlIntelAmtPresent'; Text = 'This PC has no Intel Management Engine Interface device, no LMS service and nothing listening on the Intel AMT ports*' }
    ) {
        param($Id, $Fn, $Text)
        $script:NewOs = [pscustomobject]@{ Build = 19045; Ubr = 6466; Family = 'Enterprise'; EditionId = 'Enterprise'; DomainJoined = $true; EntraJoined = $false; MdmEnrolled = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1 }
        Mock Get-PlOsInfo { $script:NewOs }
        Mock $Fn { $false }
        $r = Invoke-PlCheck -Check (Get-PlCheckById $Id) -Inventory $null
        $r.Status | Should -Be 'N/A'
        $r.Current | Should -BeLike $Text
        Mock $Fn { $true }
        (Test-PlApplies -Check (Get-PlCheckById $Id)).Applies | Should -BeTrue
    }
    It 'finds Google Chrome by its App Paths entry, also one for the user alone, or in a Program Files folder' {
        $exe = Join-Path $TestDrive 'chrome.exe'
        Set-Content -LiteralPath $exe -Value 'x'
        $script:ChromeExe = $exe
        Mock Get-PlRegValue { if ($Path -like 'HKCU\*') { return ('"' + $script:ChromeExe + '"') }; return '' } -ParameterFilter { $Path -like '*\App Paths\chrome.exe' }
        Test-PlChromeInstalled | Should -BeTrue
        Mock Get-PlRegValue { '' } -ParameterFilter { $Path -like '*\App Paths\chrome.exe' }
        $pf = $env:ProgramFiles
        $pf86 = ${env:ProgramFiles(x86)}
        try {
            $env:ProgramFiles = Join-Path $TestDrive 'pf'
            ${env:ProgramFiles(x86)} = Join-Path $TestDrive 'pf86'
            Test-PlChromeInstalled | Should -BeFalse
            $dir = Join-Path $TestDrive 'pf86\Google\Chrome\Application'
            New-Item -ItemType Directory -Force -Path $dir | Out-Null
            Set-Content -LiteralPath (Join-Path $dir 'chrome.exe') -Value 'x'
            Test-PlChromeInstalled | Should -BeTrue
        }
        finally {
            $env:ProgramFiles = $pf
            ${env:ProgramFiles(x86)} = $pf86
        }
    }
    It 'keeps the Edge checks N/A on a PC that is not managed, whether or not Edge is there' {
        $script:NewOs = [pscustomobject]@{ Build = 19045; Ubr = 6466; Family = 'Pro'; EditionId = 'Professional'; DomainJoined = $false; EntraJoined = $false; MdmEnrolled = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1 }
        Mock Get-PlOsInfo { $script:NewOs }
        Mock Test-PlEdgeInstalled { $true }
        foreach ($id in @('EXEC-EDGESS', 'EXEC-EDGESSFILES', 'EXEC-EDGEPUA')) { (Test-PlApplies -Check (Get-PlCheckById $id)).Reason | Should -BeLike 'Enforced only on PCs joined to a domain*' -Because $id }
    }
    It 'judges a baseline service that is not installed: <Id> is <Status>' -TestCases @(
        # A risk that is not there passes; anything else is N/A, so an audit does not count it as compliant.
        @{ Id = 'MSB-10621'; Svc = 'MrxSmb10'; Status = 'Pass'; Text = 'The SMB 1.0 client (the MrxSmb10 driver) is not installed on this PC, so there is nothing to switch off.' }
        @{ Id = 'MSB-11050'; Svc = 'XboxGipSvc'; Status = 'N/A'; Text = 'The Xbox Accessory Management service (XboxGipSvc) is not installed on this PC, so there is nothing to switch off.' }
        @{ Id = 'MSB-11051'; Svc = 'XboxGipSvc'; Status = 'N/A'; Text = 'The Xbox Accessory Management service (XboxGipSvc) is not installed on this PC, so there is nothing to switch off.' }
        @{ Id = 'MSB-11056'; Svc = 'XboxNetApiSvc'; Status = 'N/A'; Text = 'The Xbox Live Networking service (XboxNetApiSvc) is not installed on this PC, so there is nothing to switch off.' }
        @{ Id = 'MSB-11057'; Svc = 'XboxNetApiSvc'; Status = 'N/A'; Text = 'The Xbox Live Networking service (XboxNetApiSvc) is not installed on this PC, so there is nothing to switch off.' }
    ) {
        param($Id, $Svc, $Status, $Text)
        $script:NewOs = [pscustomobject]@{ Build = 19045; Ubr = 6466; Family = 'LTSC'; EditionId = 'EnterpriseS'; DomainJoined = $false; EntraJoined = $false; MdmEnrolled = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1 }
        Mock Get-PlOsInfo { $script:NewOs }
        $script:SvcName = $Svc
        # The key may be there and empty (a value written and removed again); without Type it is no service.
        Mock Get-PlRegValue { $null } -ParameterFilter { $Path -eq ('HKLM\SYSTEM\CurrentControlSet\Services\' + $script:SvcName) -and $Name -eq 'Type' }
        $a = Test-PlApplies -Check (Get-PlCheckById $Id)
        $a.Applies | Should -BeFalse
        $a.Reason | Should -BeExactly $Text
        $r = Invoke-PlCheck -Check (Get-PlCheckById $Id) -Inventory $null
        $r.Status | Should -Be $Status
        $r.Current | Should -BeExactly $Text
        # Nothing is offered to write, whichever the status.
        foreach ($cmd in @(Get-PlCheckCommands -Row $r | Where-Object { $_.Id -in @('Harden', 'Default') })) {
            [bool]$cmd.Enabled | Should -BeFalse
            if ($Status -eq 'Pass') { [string]$cmd.Why | Should -BeExactly ('Nothing to change: ' + $Text) } else { [string]$cmd.Why | Should -BeLike 'Does not apply to this PC: *' }
        }
        @(New-PlPlan -CheckIds @($Id) -Mode Recommended).Count | Should -Be 0
        Mock Get-PlRegValue { 1 } -ParameterFilter { $Path -eq ('HKLM\SYSTEM\CurrentControlSet\Services\' + $script:SvcName) -and $Name -eq 'Type' }
        (Test-PlApplies -Check (Get-PlCheckById $Id)).Applies | Should -BeTrue
    }
    It 'fails SVC-SENSE on an onboarded PC whose sensor is not installed' {
        Mock Test-PlMdeOnboarded { $true }
        Mock Get-PlServiceTable { @{} }
        (Invoke-PlCheck -Check (Get-PlCheckById 'SVC-SENSE') -Inventory $null).Status | Should -Be 'Fail'
    }
    It 'keeps Pass "(not installed)" for a check that switches off something risky: <_>' -ForEach @('NET-SMB1FEAT', 'NET-WEBCLIENT', 'NET-IIS', 'RA-SSHD', 'RA-REMREG', 'EXEC-PSV2', 'NET-LEGACYFEAT') {
        foreach ($t in @((Get-PlCheckById $_).targets)) { [bool]$t.absentOk | Should -BeTrue -Because $_ }
    }
    It 'gives the baseline its first builds: <Id> from <Build>' -TestCases @(
        @{ Id = 'MSB-10977'; Build = 16299 }
        @{ Id = 'MSB-10993'; Build = 16299 }
        @{ Id = 'MSB-10671'; Build = 15063 }
        @{ Id = 'MSB-10756'; Build = 15063 }
        @{ Id = 'MSB-10987'; Build = 17134 }
        @{ Id = 'MSB-10992'; Build = 18362 }
        @{ Id = 'MSB-10991'; Build = 17763 }
        @{ Id = 'DATA-BLPINEXCEPT'; Build = 15063 }
    ) {
        param($Id, $Build)
        [int](Get-PlCheckById $Id).applies.minBuild | Should -Be $Build
        $script:NewOs = [pscustomobject]@{ Build = 14393; Ubr = 9999; Family = 'LTSC'; EditionId = 'EnterpriseS'; DomainJoined = $false; EntraJoined = $false; MdmEnrolled = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1 }
        Mock Get-PlOsInfo { $script:NewOs }
        Mock Get-PlThirdPartyAv { $null }
        Mock Get-PlMpStatus { [pscustomobject]@{ AMRunningMode = 'Normal' } }
        (Test-PlApplies -Check (Get-PlCheckById $Id)).Reason | Should -BeLike '*this PC runs build 14393.*'
    }
    It 'gives every baseline ASR rule the first build of the curated check of the same rule' {
        $curated = @{}
        foreach ($c in @((Get-PlCatalog).checks | Where-Object { $_.cat -eq 'ASR' })) { $curated[([string]@($c.targets)[0].id).ToLowerInvariant()] = [int]$c.applies.minBuild }
        $n = 0
        foreach ($c in @((Get-PlCatalog).checks | Where-Object { $_.id -like 'MSB-*' })) {
            foreach ($t in @($c.targets)) {
                if ([string]$t.kind -ne 'Registry' -or [string]$t.path -notmatch '(?i)\\ASR\\rules$') { continue }
                [int]$c.applies.minBuild | Should -Be $curated[([string]$t.name).ToLowerInvariant()] -Because $c.id
                $n++
            }
        }
        $n | Should -BeGreaterThan 10
    }
    It 'leaves a Defender setting this Defender platform does not have: <Case>' -TestCases @(
        @{ Case = 'none of them'; Props = @{ ExclusionPath = $null }; Id = 'AV-BRUTEFORCE'; Applies = $false }
        @{ Case = 'the setting is there'; Props = @{ BruteForceProtectionConfiguredState = 0 }; Id = 'AV-BRUTEFORCE'; Applies = $true }
        @{ Case = 'some of ten parsers'; Props = @{ DisableTlsParsing = $false }; Id = 'AV-NISPARSERS'; Applies = $true }
    ) {
        param($Case, $Props, $Id, $Applies)
        $script:NewOs = [pscustomobject]@{ Build = 19045; Ubr = 6466; Family = 'Pro'; EditionId = 'Professional'; DomainJoined = $false; EntraJoined = $false; MdmEnrolled = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1 }
        Mock Get-PlOsInfo { $script:NewOs }
        Mock Get-PlThirdPartyAv { $null }
        Mock Get-PlMpStatus { [pscustomobject]@{ AMRunningMode = 'Normal' } }
        $script:NewMp = [pscustomobject]$Props
        Mock Get-PlMpPreference { $script:NewMp }
        $a = Test-PlApplies -Check (Get-PlCheckById $Id)
        $a.Applies | Should -Be $Applies
        if (-not $Applies) { $a.Reason | Should -BeLike 'Microsoft Defender on this PC does not have the setting BruteForceProtectionConfiguredState; a newer Defender platform*' }
        Mock Get-PlMpPreference { throw 'Defender is not running' }
        (Test-PlApplies -Check (Get-PlCheckById $Id)).Applies | Should -BeTrue -Because 'a Defender that cannot be read is said by the check itself'
    }
    It 'says N/A for Tamper Protection when this Defender does not report it' {
        Mock Get-PlMpStatus { [pscustomobject]@{ AMRunningMode = 'Normal' } }
        $r = Test-PlTamperProtection -Check (Get-PlCheckById 'AV-TAMPER') -Inventory $null
        $r.Status | Should -Be 'N/A'
        $r.Current | Should -BeLike 'Microsoft Defender on this PC does not report Tamper Protection; it needs Defender platform 4.18.1906.3*'
        Mock Get-PlMpStatus { [pscustomobject]@{ AMRunningMode = 'Normal'; IsTamperProtected = $false; TamperProtectionSource = '' } }
        (Test-PlTamperProtection -Check (Get-PlCheckById 'AV-TAMPER') -Inventory $null).Status | Should -Be 'Fail'
    }
    It 'tells an installed service by its Type value' {
        Mock Get-PlRegValue { 2 } -ParameterFilter { $Name -eq 'Type' }
        Test-PlServiceInstalled -Name 'MrxSmb10' | Should -BeTrue
        Mock Get-PlRegValue { $null } -ParameterFilter { $Name -eq 'Type' }
        Test-PlServiceInstalled -Name 'MrxSmb10' | Should -BeFalse
    }
    It 'greys a route to a console or Settings page this PC does not have, with the reason' {
        $script:NewOs = [pscustomobject]@{ Build = 14393; Ubr = 9999; Family = 'Home'; EditionId = 'Core'; DomainJoined = $false; EntraJoined = $false; MdmEnrolled = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1 }
        Mock Get-PlOsInfo { $script:NewOs }
        Mock Test-Path { $false } -ParameterFilter { $LiteralPath -like '*\secpol.msc' -or $LiteralPath -like '*\gpedit.msc' }
        $abs = Get-PlAbsentRoutes
        $abs['secpol.msc'] | Should -BeLike 'This edition of Windows (Core) does not have secpol.msc.*'
        $abs['gpedit.msc'] | Should -Not -BeNullOrEmpty
        $abs['control:Microsoft.BitLockerDriveEncryption'] | Should -BeLike '*does not have BitLocker Drive Encryption*'
        $abs['ms-settings:startupapps'] | Should -BeLike 'This Settings page came with Windows 10 1803 (build 17134); this PC runs build 14393*'
        $abs.ContainsKey('services.msc') | Should -BeFalse
        $keep = $script:PlAbsentRoutes
        try {
            $script:PlAbsentRoutes = $abs
            $cmd = New-PlRouteCommand -Route @{ l = 'Open Local Security Policy'; t = 'secpol.msc'; x = 'Change it there.' }
            $cmd.Enabled | Should -BeFalse
            $cmd.Why | Should -BeExactly $abs['secpol.msc']
            (New-PlRouteCommand -Route @{ l = 'Open Services'; t = 'services.msc'; x = 'Change it there.' }).Enabled | Should -BeTrue
        }
        finally { $script:PlAbsentRoutes = $keep }
    }
}

Describe 'What a check needs that this Windows 11 may not have: N/A with the reason (1.24.0)' {
    BeforeAll {
        $script:W11 = @(22000, 22621, 22631, 26100, 26200, 26300)
        $script:Fams11 = @{ Home = 'Core'; Pro = 'Professional'; Enterprise = 'Enterprise'; Education = 'Education'; LTSC = 'EnterpriseS' }
        function script:New-TestW11 ([int]$Build, [int]$Ubr = 99999, [string]$Family = 'Enterprise', [string]$EditionId = 'Enterprise') {
            [pscustomobject]@{ Build = $Build; Ubr = $Ubr; Family = $Family; EditionId = $EditionId; DomainJoined = $false; EntraJoined = $false; MdmEnrolled = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1 }
        }
    }
    It 'says why on every release and edition of Windows 11 where a check does not apply' {
        Mock Get-PlThirdPartyAv { $null }
        Mock Get-PlThirdPartyFirewall { $null }
        Mock Get-PlMpStatus { [pscustomobject]@{ AMRunningMode = 'Normal' } }
        Mock Get-PlMissingMpPrefs { @() }
        Mock Test-PlServiceInstalled { $true }
        foreach ($fn in @('Test-PlOfficeInstalled', 'Test-PlPwsh7Installed', 'Test-PlEdgeInstalled', 'Test-PlMdeOnboarded', 'Test-PlWslStoreInstalled', 'Test-PlRecallInstalled', 'Test-PlChromeInstalled', 'Test-PlIntelAmtPresent')) { Mock $fn { $true } }
        $checks = @((Get-PlCatalog).checks)
        $na = 0
        $seen = @{}
        foreach ($b in $script:W11) {
            foreach ($f in $script:Fams11.Keys) {
                # Windows 11 has one LTSC release, 24H2 (Enterprise LTSC 2024 and IoT Enterprise LTSC 2024).
                if ($f -eq 'LTSC' -and $b -ne 26100) { continue }
                $script:NewOs = New-TestW11 -Build $b -Family $f -EditionId $script:Fams11[$f]
                Mock Get-PlOsInfo { $script:NewOs }
                $n = 0
                foreach ($c in $checks) {
                    $ap = Test-PlApplies -Check $c
                    if ($ap.Applies) { $n++; continue }
                    $na++
                    [string]$ap.Reason | Should -Not -BeNullOrEmpty -Because ('{0} on {1} {2}' -f $c.id, $f, $b)
                    $mb = Get-PlField (Get-PlField $c 'applies') 'minBuild'
                    if ($null -ne $mb -and $b -lt [int]$mb) { [string]$ap.Reason | Should -Match ('this PC runs build ' + $b) -Because $c.id }
                }
                $seen[('{0}|{1}' -f $b, $f)] = $n
            }
        }
        $na | Should -BeGreaterThan 1000
        # A newer release never has fewer checks than the one before it, on the same edition.
        foreach ($f in @('Home', 'Pro', 'Enterprise', 'Education')) {
            for ($i = 1; $i -lt $script:W11.Count; $i++) { $seen[('{0}|{1}' -f $script:W11[$i], $f)] | Should -BeGreaterOrEqual $seen[('{0}|{1}' -f $script:W11[$i - 1], $f)] -Because ('{0} {1}' -f $f, $script:W11[$i]) }
        }
    }
    It 'counts Windows 11 SE as Pro, IoT Enterprise as Enterprise and the LTSC editions as LTSC: <Id> is <Family>' -TestCases @(
        @{ Id = 'CloudEdition'; Family = 'Pro' }
        @{ Id = 'CloudEditionN'; Family = 'Pro' }
        @{ Id = 'IoTEnterprise'; Family = 'Enterprise' }
        @{ Id = 'IoTEnterpriseS'; Family = 'LTSC' }
        @{ Id = 'EnterpriseS'; Family = 'LTSC' }
        @{ Id = 'EnterpriseSN'; Family = 'LTSC' }
        @{ Id = 'CoreSingleLanguage'; Family = 'Home' }
        @{ Id = 'ProfessionalWorkstation'; Family = 'Pro' }
        @{ Id = 'ProfessionalEducation'; Family = 'Pro' }
        @{ Id = 'EducationN'; Family = 'Education' }
    ) {
        param($Id, $Family)
        Get-PlEditionFamily -EditionId $Id | Should -Be $Family
    }
    It 'gives Administrator protection its update: <Build>.<Ubr> applies <Applies>' -TestCases @(
        @{ Build = 22631; Ubr = 99999; Applies = $false; Like = 'Requires Windows 11 24H2 / LTSC 2024 (build 26100) or later; this PC runs build 22631.*' }
        @{ Build = 26100; Ubr = 9277; Applies = $false; Like = '*26100.9278*' }
        @{ Build = 26100; Ubr = 9278; Applies = $true; Like = '' }
        @{ Build = 26200; Ubr = 8000; Applies = $false; Like = '*26200.9278*' }
        @{ Build = 26200; Ubr = 9300; Applies = $true; Like = '' }
        @{ Build = 26300; Ubr = 9457; Applies = $true; Like = '' }
    ) {
        param($Build, $Ubr, $Applies, $Like)
        $script:NewOs = New-TestW11 -Build $Build -Ubr $Ubr -Family 'Home' -EditionId 'Core'
        Mock Get-PlOsInfo { $script:NewOs }
        $ap = Test-PlApplies -Check (Get-PlCheckById 'PRIV-ADMINPROT')
        $ap.Applies | Should -Be $Applies
        if ($Like) { [string]$ap.Reason | Should -BeLike $Like }
    }
    It 'gives the Remote Desktop lock its update on each release: <Build>.<Ubr> applies <Applies>' -TestCases @(
        # 1.35.0 (R-459): Windows 10 has it too, from KB5039211 (19045.4529) on
        @{ Build = 19045; Ubr = 4528; Applies = $false }
        @{ Build = 19045; Ubr = 6466; Applies = $true }
        @{ Build = 22000; Ubr = 2959; Applies = $false }
        @{ Build = 22000; Ubr = 2960; Applies = $true }
        @{ Build = 22621; Ubr = 3592; Applies = $false }
        @{ Build = 22631; Ubr = 3593; Applies = $true }
        @{ Build = 26100; Ubr = 1; Applies = $true }
    ) {
        param($Build, $Ubr, $Applies)
        $script:NewOs = New-TestW11 -Build $Build -Ubr $Ubr
        Mock Get-PlOsInfo { $script:NewOs }
        (Test-PlApplies -Check (Get-PlCheckById 'RA-RDPLOCKDISC')).Applies | Should -Be $Applies
    }
    It 'passes <Id> "(not installed)" on a PC without Recall, and writes nothing' -TestCases @(
        @{ Id = 'DATA-RECALL' }
        @{ Id = 'DATA-RECALLEXPORT' }
    ) {
        param($Id)
        $script:NewOs = New-TestW11 -Build 26100 -Ubr 9278
        Mock Get-PlOsInfo { $script:NewOs }
        Mock Test-PlRecallInstalled { $false }
        $r = Invoke-PlCheck -Check (Get-PlCheckById $Id) -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.Current | Should -BeExactly 'Recall is not on this PC (Windows offers it on Copilot+ PCs only), so there is nothing to switch off.'
        @(New-PlPlan -CheckIds @($Id) -Mode Recommended).Count | Should -Be 0
        Mock Test-PlRecallInstalled { $true }
        (Test-PlApplies -Check (Get-PlCheckById $Id)).Applies | Should -BeTrue
    }
    It 'reads Recall through WMI once and judges the policies when it cannot' {
        # Without the list of optional features of an elevated scan (1.26.0), which answers without WMI.
        Clear-PlCache -Kind Feature
        [void]$script:Pl.Cache.Remove('RecallFeature')
        Mock Get-PlRegValue { $Default }
        Mock Get-PlRegSubKeyNames { @() }
        Mock Get-CimInstance { @() } -ParameterFilter { $ClassName -eq 'Win32_OptionalFeature' }
        Test-PlRecallInstalled | Should -BeFalse
        Test-PlRecallInstalled | Should -BeFalse
        Should -Invoke Get-CimInstance -Times 1 -Exactly -ParameterFilter { $ClassName -eq 'Win32_OptionalFeature' }
        [void]$script:Pl.Cache.Remove('RecallFeature')
        Mock Get-CimInstance { @([pscustomobject]@{ Name = 'Recall'; InstallState = 2 }) } -ParameterFilter { $ClassName -eq 'Win32_OptionalFeature' }
        Test-PlRecallInstalled | Should -BeTrue
        [void]$script:Pl.Cache.Remove('RecallFeature')
        Mock Get-CimInstance { throw 'WMI is broken' } -ParameterFilter { $ClassName -eq 'Win32_OptionalFeature' }
        Test-PlRecallInstalled | Should -BeTrue
        [void]$script:Pl.Cache.Remove('RecallFeature')
    }
    It 'takes Recall for not installed only when that is known: <Case> (1.34.0)' -TestCases @(
        @{ Case = 'listed, files removed'; List = 'DisabledWithPayloadRemoved'; Noted = ''; Npu = $true; Want = $false }
        @{ Case = 'listed and off'; List = 'Disabled'; Noted = ''; Npu = $false; Want = $true }
        @{ Case = 'not in a list that is complete'; List = '-'; Noted = ''; Npu = $true; Want = $false }
        @{ Case = 'not in the list of dism.exe, a neural processor'; List = '?'; Noted = ''; Npu = $true; Want = $true }
        @{ Case = 'without elevation, a neural processor'; List = ''; Noted = ''; Npu = $true; Want = $true }
        @{ Case = 'without elevation, noted as turned on'; List = ''; Noted = 'Selection'; Npu = $false; Want = $true }
        @{ Case = 'without elevation, noted as removed'; List = ''; Noted = 'Removed'; Npu = $true; Want = $false }
        @{ Case = 'without elevation, nothing known'; List = ''; Noted = ''; Npu = $false; Want = $false }
    ) {
        param($Case, $List, $Noted, $Npu, $Want)
        Clear-PlCache -Kind Feature
        [void]$script:Pl.Cache.Remove('RecallFeature')
        $script:Noted = $Noted; $script:Npu = $Npu
        Mock Get-CimInstance { @() } -ParameterFilter { $ClassName -eq 'Win32_OptionalFeature' }
        Mock Get-PlRegValue { if ($Name -eq $script:Noted) { return 1 }; return $Default }
        Mock Get-PlRegSubKeyNames { if ($script:Npu) { '0000' }; 'Properties' }
        try {
            if ($List -in @('-', '?')) { $script:Pl.Cache['Features'] = @{ TFTP = 'Disabled' } }
            elseif ($List) { $script:Pl.Cache['Features'] = @{ RECALL = $List } }
            if ($List -eq '?') { $script:Pl.Cache['FeaturesIncomplete'] = $true }
            Test-PlRecallInstalled | Should -Be $Want
        }
        finally { Clear-PlCache -Kind Feature; [void]$script:Pl.Cache.Remove('RecallFeature') }
    }
    It 'says what an older Windows 11 does instead: <Id> on <Build>' -TestCases @(
        @{ Id = 'EXEC-VBSCRIPT'; Build = 22631; Like = '*VBScript is part of Windows and cannot be removed*' }
        @{ Id = 'EXEC-WMIC'; Build = 22000; Like = '*wmic.exe is part of Windows and cannot be removed*' }
    ) {
        param($Id, $Build, $Like)
        $script:NewOs = New-TestW11 -Build $Build
        Mock Get-PlOsInfo { $script:NewOs }
        $ap = Test-PlApplies -Check (Get-PlCheckById $Id)
        $ap.Applies | Should -BeFalse
        $ap.Reason | Should -BeLike $Like
    }
    It 'judges WMIC from 22H2, where it is a feature on demand' {
        $script:NewOs = New-TestW11 -Build 22621
        Mock Get-PlOsInfo { $script:NewOs }
        (Test-PlApplies -Check (Get-PlCheckById 'EXEC-WMIC')).Applies | Should -BeTrue
    }
}

Describe 'PowerShell 7 reads the Windows modules itself, not through the compatibility layer (1.23.0)' {
    It 'leaves out the module folder of a PowerShell 7 unpacked from its ZIP file, wherever it is' {
        $home7 = Join-Path ([System.IO.Path]::GetTempPath()) ('pl-pwsh-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $home7 'Modules') -Force | Out-Null
        try {
            [System.IO.File]::WriteAllText((Join-Path $home7 'pwsh.exe'), '')
            $other = 'C:\Tools\Modules'
            $r = Get-PlDesktopModulePath -Path ((Join-Path $home7 'Modules') + ';' + $other + ';C:\Windows\system32\WindowsPowerShell\v1.0\Modules') -ShellHome 'C:\Windows\system32\WindowsPowerShell\v1.0'
            $r | Should -Be ($other + ';C:\Windows\system32\WindowsPowerShell\v1.0\Modules')
            Get-PlDesktopModulePath -Path 'C:\a<b\Modules' -ShellHome 'C:\W' | Should -Be 'C:\a<b\Modules;C:\W\Modules'
        }
        finally { Remove-Item -LiteralPath $home7 -Recurse -Force -ErrorAction SilentlyContinue }
    }
    It 'reads a firewall value that came as a number as its name: <Prop> <Value> is <Want>' -ForEach @(
        @{ Prop = 'Enabled'; Value = 1; Rule = $false; Want = 'True' }
        @{ Prop = 'Enabled'; Value = 0; Rule = $false; Want = 'False' }
        @{ Prop = 'LogBlocked'; Value = 2; Rule = $false; Want = 'NotConfigured' }
        @{ Prop = 'DefaultInboundAction'; Value = 4; Rule = $false; Want = 'Block' }
        @{ Prop = 'DefaultOutboundAction'; Value = 2; Rule = $false; Want = 'Allow' }
        @{ Prop = 'DefaultInboundAction'; Value = 0; Rule = $false; Want = 'NotConfigured' }
        @{ Prop = 'LogMaxSizeKilobytes'; Value = 4096; Rule = $false; Want = '4096' }
        @{ Prop = 'Enabled'; Value = 'True'; Rule = $false; Want = 'True' }
        @{ Prop = 'Enabled'; Value = 2; Rule = $true; Want = 'False' }
        @{ Prop = 'Direction'; Value = 1; Rule = $true; Want = 'Inbound' }
        @{ Prop = 'Action'; Value = 4; Rule = $true; Want = 'Block' }
    ) {
        ConvertTo-PlFwText -Prop $Prop -Value $Value -Rule:$Rule | Should -Be $Want
    }
    It 'judges a firewall profile read through the compatibility layer as a native one' {
        $script:Pl.Cache['FwActive'] = @{ Public = [pscustomobject]@{ Enabled = [uint16]1; DefaultInboundAction = [uint16]4 } }
        $script:Pl.Cache['FwLocal'] = @{ Public = [pscustomobject]@{ Enabled = [uint16]2; DefaultInboundAction = [uint16]0 } }
        Mock Get-PlFwProfileTable { if ($Store -eq 'Active') { $script:Pl.Cache['FwActive'] } else { $script:Pl.Cache['FwLocal'] } }
        $s = Get-PlFwProfileState -Profile 'Public' -Prop 'Enabled'
        $s.Local | Should -Be 'NotConfigured'
        $s.Effective | Should -Be 'True'
        (Get-PlFwProfileState -Profile 'Public' -Prop 'DefaultInboundAction').Effective | Should -Be 'Block'
    }
    It 'reads the system mitigations with Windows PowerShell when PowerShell 7 cannot load the module' -Skip:($PSVersionTable.PSEdition -ne 'Core') {
        Mock Get-ProcessMitigation { throw 'Failed to generate proxies for remote module ''ProcessMitigations''.' }
        Mock Invoke-PlWinPS { [pscustomobject]@{ ExitCode = 0; Output = @('DEP=NOTSET', 'BottomUp=NOTSET', 'HighEntropy=NOTSET', 'SEHOP=NOTSET', 'CFG=OFF', 'Heap=NOTSET') } }
        $r = Test-PlSystemMitigations -Check (Get-PlCheckById 'PLAT-MITIGATIONS') -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -Match 'CFG'
        Should -Invoke Invoke-PlWinPS -Times 1 -Exactly -ParameterFilter { $Command -match 'Get-ProcessMitigation -System' }
        Mock Invoke-PlWinPS { [pscustomobject]@{ ExitCode = 1; Output = @('Get-ProcessMitigation : The term is not recognized') } }
        (Test-PlSystemMitigations -Check (Get-PlCheckById 'PLAT-MITIGATIONS') -Inventory $null).Status | Should -Be 'Info'
    }
    It 'leaves a failed read of the system mitigations to the error path in Windows PowerShell' -Skip:($PSVersionTable.PSEdition -eq 'Core') {
        Mock Get-ProcessMitigation { throw 'boom' }
        Mock Invoke-PlWinPS { throw 'not called' }
        { Get-PlSystemMitigation } | Should -Throw '*boom*'
    }
    It 'loads the Windows CDXML modules natively in PowerShell 7, and nothing in Windows PowerShell' {
        Mock Import-Module { $null }
        Mock Get-Module { if ($ListAvailable) { [pscustomobject]@{ Name = $Name } } }
        Import-PlNativeModule
        if ($PSVersionTable.PSEdition -eq 'Core') {
            foreach ($n in @('ConfigDefender', 'NetSecurity', 'ScheduledTasks', 'SmbShare', 'NetTCPIP', 'AppLocker')) {
                Should -Invoke Import-Module -Times 1 -Exactly -ParameterFilter { $Name -eq $n -and $SkipEditionCheck }
            }
            Should -Invoke Import-Module -Times 0 -Exactly -ParameterFilter { $Name -in @('ProcessMitigations', 'BitsTransfer', 'Dism') }
        }
        else { Should -Invoke Import-Module -Times 0 -Exactly }
    }
    It 'loads no CDXML module through a compatibility session in this PowerShell' -Skip:($PSVersionTable.PSEdition -ne 'Core' -or $env:OS -ne 'Windows_NT') {
        Import-PlNativeModule
        foreach ($n in @('ConfigDefender', 'NetSecurity')) { (Get-Module -Name $n).Path | Should -Match '\\System32\\WindowsPowerShell\\v1\.0\\Modules\\' }
        (Get-Command -Name 'Get-NetFirewallProfile').Module.ModuleType | Should -Not -Be 'Script'
    }
}

Describe 'A scan does less work for the same answers (1.26.0)' {
    BeforeEach { Mock Write-PlLog { return } }
    It 'reads every field of an object at once as Get-PlField reads each' {
        $m = Get-PlFieldMap ([pscustomobject]@{ Alpha = 1; beta = $null; Gamma = @('a', 'b') })
        $m['ALPHA'] | Should -Be 1
        $m.ContainsKey('Beta') | Should -BeTrue -Because 'a field that holds nothing is there'
        $null -eq $m['beta'] | Should -BeTrue
        $m.ContainsKey('Delta') | Should -BeFalse
        $null -eq $m['Delta'] | Should -BeTrue
        @($m['gamma']) | Should -Be @('a', 'b')
        (Get-PlFieldMap @{ alpha = 2 })['Alpha'] | Should -Be 2
        (Get-PlFieldMap $null).Count | Should -Be 0
    }
    It 'builds the result of every check with what the readers of single fields give' {
        $bad = New-Object System.Collections.Generic.List[string]
        foreach ($c in @((Get-PlCatalog).checks)) {
            $want = @([string]$c.id, [string]$c.cat, [string]$c.title, [string]$c.sev, [string](Get-PlSeverityRank ([string]$c.sev)),
                [string](Get-PlField $c 'recText' ''), [string](Get-PlField $c 'defText' ''), [string](Get-PlField $c 'impact' 'None'),
                [string](Get-PlField $c 'impactNote' ''), [string](Get-PlField $c 'does' ''), [string](Get-PlField $c 'effects' ''),
                [string](Get-PlField $c 'effBasis' ''), (@(Get-PlList (Get-PlField $c 'effRefs')) -join '|'), (Get-PlCheckAdvice -Check $c),
                (Join-PlTip -Does ([string](Get-PlField $c 'does' '')) -SideEffects ([string](Get-PlField $c 'effects' '')) -Advice (Get-PlCheckAdvice -Check $c)), [string][bool](Get-PlField $c 'reboot' $false), (@(Get-PlList (Get-PlField $c 'profiles')) -join ', '),
                [string](Get-PlField $c 'toggle' ''), (@(Get-PlList (Get-PlField $c 'attack')) -join ', '), [string](Get-PlField $c 'risk' ''),
                [string](Get-PlField $c 'basis' ''), (@(Get-PlList (Get-PlField $c 'refs')) -join '|'), [string]([string](Get-PlField $c 'stage' '') -eq 'Post')) -join "`n"
            $r = New-PlResult -Check $c
            $got = @($r.Id, $r.Category, $r.Title, $r.Severity, [string]$r.SevRank, $r.Recommended, $r.Default, $r.Impact, $r.ImpactNote, $r.Does,
                $r.SideEffects, $r.EffBasis, (@($r.EffRefs) -join '|'), $r.Advice, $r.Tip, [string]$r.Reboot, $r.Profiles, $r.Toggle, $r.Attack,
                $r.Risk, $r.Basis, (@($r.Refs) -join '|'), [string]$r.IsPost) -join "`n"
            if ($got -cne $want) { $bad.Add([string]$c.id) }
            if (@($r.AttackIds).Count -ne @(Get-PlList (Get-PlField $c 'attack')).Count) { $bad.Add([string]$c.id + ' AttackIds') }
        }
        @($bad) | Should -BeNullOrEmpty
        # A field that is there with nothing in it is not the default, as Get-PlField reads it.
        (New-PlResult -Check @{ id = 'X'; impact = $null }).Impact | Should -BeExactly ''
        (New-PlResult -Check @{ id = 'X' }).Impact | Should -BeExactly 'None'
        (New-PlResult -Check @{ id = 'X'; impactNote = 'Read this.'; quietNote = $true }).Advice | Should -BeExactly ''
    }
    It 'gives a check that does not apply the status its conditions name, N/A when they name none' {
        Mock Test-PlServiceInstalled { $false }
        Mock Test-PlRecallInstalled { $false }
        (Test-PlApplies -Check ([pscustomobject]@{ applies = [pscustomobject]@{ service = 'NoSuchSvc' } })).Status | Should -BeExactly 'N/A'
        (Test-PlApplies -Check ([pscustomobject]@{ applies = [pscustomobject]@{ service = 'NoSuchSvc'; serviceAbsent = 'Pass' } })).Status | Should -BeExactly 'Pass'
        (Test-PlApplies -Check @{ applies = @{ requiresFn = 'Test-PlRecallInstalled' } }).Status | Should -BeExactly 'N/A'
        $a = Test-PlApplies -Check @{ applies = @{ requiresFn = 'Test-PlRecallInstalled'; requiresAbsent = 'Pass'; requiresText = 'No Recall here.' } }
        $a.Status | Should -BeExactly 'Pass'
        $a.Reason | Should -BeExactly 'No Recall here.'
        (Test-PlApplies -Check @{ applies = @{ minBuild = 99999; why = 'It came later.' } }).Reason | Should -BeLike '*; this PC runs build *. It came later.'
    }
    It 'judges a check from the result of its own evaluator as before, a missing status being an error' {
        function script:Test-PlPerfEval {
            param($Check, $Inventory)
            return @{ Current = 'read'; Detail = 'more' }
        }
        try {
            $r = Invoke-PlCheck -Check ([pscustomobject]@{ id = 'X-EVAL'; cat = 'NET'; title = 't'; sev = 'Low'; eval = 'Test-PlPerfEval' }) -Inventory $null
            $r.Status | Should -BeExactly 'Error'
            $r.Current | Should -BeExactly 'read'
            $r.Detail | Should -BeExactly 'more'
            $r.DefaultState | Should -BeExactly 'Unknown'
        }
        finally { Remove-Item -LiteralPath function:Test-PlPerfEval -ErrorAction SilentlyContinue }
    }
    It 'reads the feature lists that dism.exe started with the scan, and reads a list again the usual way when that failed' {
        $admin = $script:Pl.IsAdmin
        try {
            $script:Pl.IsAdmin = $true; [void]$script:Pl.Remove('DismFailed'); Clear-PlCache -Kind Feature
            Mock Start-PlNative { [pscustomobject]@{ Process = $null; Out = $null; Err = $null; FilePath = $FilePath; Line = ($Arguments -join ' ') } }
            Mock Wait-PlNative {
                if ([string]$Run.Line -like '*Get-WindowsOptionalFeature*') { [pscustomobject]@{ ExitCode = 0; Output = @('Feature Name | State', 'TelnetClient | Enabled', 'Recall | Disabled') } }
                else { [pscustomobject]@{ ExitCode = 0; Output = @('Capability Identity | State', 'SNMP.Client~~~~0.0.1.0 | Installed') } }
            }
            Mock Invoke-PlNative { throw 'not called' }
            Mock Get-WindowsOptionalFeature { throw 'not called' }
            Mock Get-WindowsCapability { throw 'not called' }
            Start-PlDismPrefetch -Kinds @('Features', 'Capabilities')
            Should -Invoke Start-PlNative -Times 2 -Exactly -ParameterFilter { ($Arguments -join ' ') -match '^/English /Online /Get-Capabilities /Format:Table$|^-NoProfile .*Modules''; .*Get-WindowsOptionalFeature -Online \|' }
            (Get-PlFeatureState -Name 'TelnetClient').State | Should -BeExactly 'Enabled'
            (Get-PlFeatureState -Name 'SMB1Protocol').Exists | Should -BeFalse
            (Get-PlFeatureState -Name 'SNMP.Client~~~~').State | Should -BeExactly 'Enabled'
            Should -Invoke Wait-PlNative -Times 2 -Exactly
            # Started once: the lists are cached, and a second start starts nothing.
            Start-PlDismPrefetch -Kinds @('Features', 'Capabilities')
            Should -Invoke Start-PlNative -Times 2 -Exactly
            # Recall is answered from the list of an elevated scan, without WMI.
            [void]$script:Pl.Cache.Remove('RecallFeature')
            Mock Get-CimInstance { throw 'not called' } -ParameterFilter { $ClassName -eq 'Win32_OptionalFeature' }
            Test-PlRecallInstalled | Should -BeTrue
            # A list that failed is read again the usual way, and said in the log.
            Clear-PlCache -Kind Feature
            Mock Wait-PlNative { [pscustomobject]@{ ExitCode = 740; Output = @('Error: 740') } }
            Mock Test-PlDismModuleUsable { $true }
            Mock Get-WindowsOptionalFeature { @([pscustomobject]@{ FeatureName = 'TelnetClient'; State = 'Disabled' }) }
            Start-PlDismPrefetch -Kinds @('Features')
            (Get-PlFeatureState -Name 'TelnetClient').State | Should -BeExactly 'Disabled'
            Should -Invoke Write-PlLog -ParameterFilter { $Message -like 'The optional features listed for this scan could not be read, so they are read again: *exit code 740*' }
            # A kind it does not know starts nothing.
            Start-PlDismPrefetch -Kinds @('Packages')
            Should -Invoke Start-PlNative -Times 3 -Exactly
        }
        finally { $script:Pl.IsAdmin = $admin; [void]$script:Pl.Remove('DismFailed'); Clear-PlCache -Kind Feature }
    }
    It 'starts dism.exe with an elevated scan for the kinds of feature its checks read, and not without elevation' {
        Mock Get-PlOsInfo { [pscustomobject]@{ ComputerName = 'TESTPC'; EditionId = 'Professional'; Build = 26100; Ubr = 1; PSEdition = 'Desktop' } }
        Mock Start-PlDismPrefetch { return }
        Mock Invoke-PlCheck { New-PlResult -Check $Check }
        $admin = $script:Pl.IsAdmin
        try {
            $script:Pl.IsAdmin = $true
            $null = Invoke-PlScan -CheckIds @('NET-SMB1FEAT') -Collectors @()
            Should -Invoke Start-PlDismPrefetch -Times 1 -Exactly -ParameterFilter { (@($Kinds) -join ',') -eq 'Features' }
            $null = Invoke-PlScan -CheckIds @('NET-SNMPFEAT', 'NET-SMB1FEAT') -Collectors @()
            Should -Invoke Start-PlDismPrefetch -Times 1 -Exactly -ParameterFilter { ((@($Kinds) | Sort-Object) -join ',') -eq 'Capabilities,Features' }
            $null = Invoke-PlScan -CheckIds @('CRED-LSAPPL') -Collectors @()
            $script:Pl.IsAdmin = $false
            $null = Invoke-PlScan -CheckIds @('NET-SMB1FEAT') -Collectors @()
            Should -Invoke Start-PlDismPrefetch -Times 2 -Exactly
        }
        finally { $script:Pl.IsAdmin = $admin }
    }
    It 'sorts the features on demand once for the list it has, and again for a new list' {
        try {
            $script:Pl.Cache['Capabilities'] = @{
                'B~~~~1' = [pscustomobject]@{ Name = 'B~~~~1'; State = 'Installed' }
                'A~~~~2' = [pscustomobject]@{ Name = 'A~~~~2'; State = 'NotPresent' }
                'A~~~~1' = [pscustomobject]@{ Name = 'A~~~~1'; State = 'Installed' }
            }
            (Find-PlCapability -Name 'a~~~~').Name | Should -BeExactly 'A~~~~1'
            (Find-PlCapability -Name 'B~~~~').Name | Should -BeExactly 'B~~~~1'
            $script:Pl.Cache['Capabilities'] = @{ 'A~~~~3' = [pscustomobject]@{ Name = 'A~~~~3'; State = 'Installed' } }
            (Find-PlCapability -Name 'A~~~~').Name | Should -BeExactly 'A~~~~3'
            Find-PlCapability -Name 'B~~~~' | Should -BeNullOrEmpty
        }
        finally { Clear-PlCache -Kind Feature }
    }
    It 'reads what a row of the startup places names once for all its keys' {
        $s = Get-PlWatchedSpec -Entry ([pscustomobject]@{ mode = 'subkeys'; names = @('StubPath', 'Version'); skipNameRe = '^x'; packed = $true })
        $s.Mode | Should -BeExactly 'subkeys'
        $s.Datum | Should -BeExactly 'data'
        @($s.Names) | Should -Be @('StubPath', 'Version')
        $s.SkipName | Should -BeExactly '^x'
        $s.Packed | Should -BeTrue
        $s.OnlyNamed | Should -BeTrue
        $s.NameSuffix | Should -BeTrue
        $v = Get-PlWatchedSpec -Entry ([pscustomobject]@{ mode = 'values'; datum = 'name' })
        $v.OnlyNamed | Should -BeFalse
        $v.NameSuffix | Should -BeTrue
        $v.Datum | Should -BeExactly 'name'
        $one = Get-PlWatchedSpec -Entry ([pscustomobject]@{ mode = 'value'; names = @('Load') })
        $one.OnlyNamed | Should -BeTrue
        $one.NameSuffix | Should -BeFalse
    }
    It 'verifies the signatures of the files the startup places name together, then builds the items in the order read' {
        $script:Row = @((Get-PlRules).asep | Where-Object { [string]$_.id -eq 'runservices' })[0]
        Mock Get-PlWatchedPlaces { [pscustomobject]@{ Over = $false; Places = @(, @([string]$Key, '')) } }
        Mock Get-PlWatchedContent {
            if ([string]$Entry.id -eq 'runservices') {
                [pscustomobject]@{ Key = $Path; Name = 'Probe'; Type = 'String'; Data = 'C:\Users\Public\probe-a.exe /x'; Suffix = 'Probe' }
                [pscustomobject]@{ Key = $Path; Name = 'Empty'; Type = 'String'; Data = ''; Suffix = 'Empty' }
            }
        }
        $script:Order = New-Object System.Collections.Generic.List[string]
        Mock Invoke-PlSignaturePrefetch { $script:Order.Add('verify ' + (@($Paths) -join ',')) }
        Mock New-PlWatchedItem { $script:Order.Add('item ' + [string]$Resolved.Path + ' for ' + (@($script:Pl.ReadFor) -join ',')) }
        $script:Pl.ReadFor = @('BEFORE')
        $null = @(Get-PlWatchedItems)
        $script:Pl.ReadFor | Should -Be @('BEFORE')
        $keys = @($script:Row.keys).Count
        $script:Order.Count | Should -Be (1 + $keys) -Because 'an empty value makes no item'
        $script:Order[0] | Should -BeExactly ('verify ' + ((1..$keys | ForEach-Object { 'C:\Users\Public\probe-a.exe' }) -join ','))
        foreach ($i in 1..$keys) { $script:Order[$i] | Should -BeExactly ('item C:\Users\Public\probe-a.exe for ' + [string]$script:Row.check) }
    }
    It 'converts every kind of registry value as ConvertTo-PlRegData converts it' -Skip:($env:OS -ne 'Windows_NT') {
        $sub = 'Software\PalisadeTest-' + [guid]::NewGuid().ToString('N')
        $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($sub)
        try {
            $k.SetValue('S', 'text', [Microsoft.Win32.RegistryValueKind]::String)
            $k.SetValue('E', '%SystemRoot%\x', [Microsoft.Win32.RegistryValueKind]::ExpandString)
            $k.SetValue('D', -5, [Microsoft.Win32.RegistryValueKind]::DWord)
            $k.SetValue('Q', [long]5000000000, [Microsoft.Win32.RegistryValueKind]::QWord)
            $k.SetValue('M', [string[]]@('a', 'b'), [Microsoft.Win32.RegistryValueKind]::MultiString)
            $k.SetValue('B', [byte[]]@(1, 2, 3), [Microsoft.Win32.RegistryValueKind]::Binary)
            $k.SetValue('', 'default', [Microsoft.Win32.RegistryValueKind]::String)
            $vals = @(Get-PlRegValues -Path ('HKCU\' + $sub))
            $vals.Count | Should -Be 7
            foreach ($v in $vals) {
                $raw = $k.GetValue([string]$v.Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $want = ConvertTo-PlRegData -Type ([string]$v.Type) -Data $raw
                ($v.Data | ConvertTo-Json -Compress) | Should -BeExactly ($want | ConvertTo-Json -Compress) -Because ([string]$v.Name)
                if ($null -ne $want) { ($v.Data.GetType().FullName) | Should -BeExactly ($want.GetType().FullName) -Because ([string]$v.Name) }
            }
            [string]@($vals | Where-Object { $_.Name -eq 'E' })[0].Data | Should -BeExactly '%SystemRoot%\x'
        }
        finally { $k.Close(); [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($sub, $false) }
    }
    It 'splits running a console tool into a start and a wait, with the same answer' -Skip:($env:OS -ne 'Windows_NT') {
        $cmd = Join-Path ([Environment]::GetFolderPath('System')) 'cmd.exe'
        $a = Invoke-PlNative -FilePath $cmd -Arguments @('/c', 'echo one& echo two 1>&2& exit 3')
        $run = Start-PlNative -FilePath $cmd -Arguments @('/c', 'echo one& echo two 1>&2& exit 3')
        $b = Wait-PlNative -Run $run
        $b.ExitCode | Should -Be 3
        $a.ExitCode | Should -Be 3
        (@($b.Output) -join '|') | Should -BeExactly (@($a.Output) -join '|')
        (@($b.Output) -join '|') | Should -BeLike 'one*|two*'
        { Start-PlNative -FilePath 'C:\NoSuchFolder\none.exe' -Arguments @() } | Should -Throw 'Tool not found*'
    }
}

Describe 'Firewall rules that Windows 10 keeps from standard users: NeedsAdmin, not Error (1.26.2)' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeAll {
        $script:WasAdmin = $script:Pl.IsAdmin
        # The refusal as Windows 10 gives it to a standard user: a CimException with the CIM status ACCESS_DENIED (2).
        $err = New-CimInstance -ClassName MSFT_WmiError -Namespace root/cimv2 -ClientOnly -Property @{ CIMStatusCode = [uint32]2; Message = 'Access is denied. ' }
        $script:CimDenied = New-Object Microsoft.Management.Infrastructure.CimException($err)
        $other = New-CimInstance -ClassName MSFT_WmiError -Namespace root/cimv2 -ClientOnly -Property @{ CIMStatusCode = [uint32]3; Message = 'Invalid namespace ' }
        $script:CimOther = New-Object Microsoft.Management.Infrastructure.CimException($other)
    }
    AfterAll { $script:Pl.IsAdmin = $script:WasAdmin }
    It 'knows a CIM refusal for lack of rights, also inside another exception, and nothing else' {
        Test-PlCimAccessDenied -Exception $script:CimDenied | Should -BeTrue
        Test-PlCimAccessDenied -Exception (New-Object System.InvalidOperationException('wrapped', $script:CimDenied)) | Should -BeTrue
        Test-PlCimAccessDenied -Exception $script:CimOther | Should -BeFalse
        Test-PlCimAccessDenied -Exception (New-Object System.UnauthorizedAccessException('Access is denied.')) | Should -BeFalse
        Test-PlCimAccessDenied -Exception $null | Should -BeFalse
    }
    It 'answers FW-RULES <Want> when the rules are refused <How>' -ForEach @(
        @{ How = 'to a standard user'; Admin = $false; Denied = $true; Want = 'NeedsAdmin' }
        @{ How = 'to an administrator'; Admin = $true; Denied = $true; Want = 'Error' }
        @{ How = 'for another reason, to a standard user'; Admin = $false; Denied = $false; Want = 'Error' }
    ) {
        $script:Pl.IsAdmin = $Admin
        $script:Throw = $(if ($Denied) { $script:CimDenied } else { $script:CimOther })
        Mock Get-NetFirewallRule { throw $script:Throw }
        $items = @(Get-PlInventory -Only @('Network'))
        $script:Pl.Cache.Remove('FindingIndex')
        $r = Test-PlInventoryFinding -Check (Get-PlCheckById 'FW-RULES') -Inventory $items
        $r.Status | Should -Be $Want
        if ($Want -eq 'NeedsAdmin') {
            $r.Current | Should -BeExactly 'Run Palisade elevated to evaluate this check'
            $r.Detail | Should -BeExactly 'Windows lets only administrators read the firewall rules on this PC: Access is denied.'
            $script:Pl.InvErrors.ContainsKey('FW-RULES') | Should -BeFalse
        }
        else {
            $r.Current | Should -BeExactly 'Not evaluated: part of the inventory could not be read'
            $r.Detail | Should -BeLike 'Firewall rules could not be read: *'
        }
    }
}

Describe 'Signed copies, the 64-bit restart and application control (1.26.5)' {
    BeforeAll {
        $script:Crlf = "`r`n"
        $script:SigOpen = '# SIG' + ' # Begin signature block'
        $script:SigClose = '# SIG' + ' # End signature block'
        $script:Block = $script:Crlf + $script:SigOpen + $script:Crlf + '# MIIFpAYJKoZIhvcNAQcCoIIFlTCCBZEC' + $script:Crlf + '# AQExDzANBglghkgBZQMEAgEFADB5Bgor+/=' + $script:Crlf + $script:SigClose + $script:Crlf
        $script:Ascii = [System.Text.Encoding]::ASCII
        function script:Get-TestSha256 {
            param([byte[]]$Bytes)
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try { return ([System.BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() }
            finally { $sha.Dispose() }
        }
    }
    It 'finds the signature block Set-AuthenticodeSignature appends, after a file that ends with <How>' -ForEach @(
        @{ How = 'CR LF'; Body = "Write-Output 1`r`n" }
        @{ How = 'LF'; Body = "Write-Output 1`n" }
        @{ How = 'no line end'; Body = 'Write-Output 1' }
    ) {
        $b = $script:Ascii.GetBytes($Body + $script:Block)
        Get-PlSignatureBlockStart -Bytes $b | Should -Be $Body.Length
        $f = Join-Path ([System.IO.Path]::GetTempPath()) ('pl-sig-' + [guid]::NewGuid().ToString('N') + '.ps1')
        try {
            [System.IO.File]::WriteAllBytes($f, $b)
            Get-PlUnsignedScriptSha256 -Path $f | Should -BeExactly (Get-TestSha256 -Bytes $script:Ascii.GetBytes($Body))
        }
        finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    }
    It 'takes nothing for a signature block that is not one: <How>' -ForEach @(
        @{ How = 'no block'; Lines = @('Write-Output 1'); Nl = 'CRLF' }
        @{ How = 'a command after the block'; Lines = @('Write-Output 1', 'BEGIN', 'B64', 'END', 'Start-Process calc'); Nl = 'CRLF' }
        @{ How = 'a command inside the block'; Lines = @('Write-Output 1', 'BEGIN', 'B64', 'Start-Process calc', 'END'); Nl = 'CRLF' }
        @{ How = 'a line of the block that is not Base64'; Lines = @('Write-Output 1', 'BEGIN', 'B64; calc', 'END'); Nl = 'CRLF' }
        @{ How = 'LF line ends'; Lines = @('Write-Output 1', 'BEGIN', 'B64', 'END'); Nl = 'LF' }
        @{ How = 'no end line'; Lines = @('Write-Output 1', 'BEGIN', 'B64'); Nl = 'CRLF' }
    ) {
        $nl = [string][char]10
        if ($Nl -eq 'CRLF') { $nl = [string][char]13 + [char]10 }
        $map = @{ BEGIN = $script:SigOpen; END = $script:SigClose; B64 = ([string][char]35 + ' MIIF') }
        $text = (@($Lines | ForEach-Object { if ($map.ContainsKey($_)) { $map[$_] } elseif ($_ -like 'B64*') { [string][char]35 + ' MIIF' + $_.Substring(3) } else { $_ } }) -join $nl) + $nl
        Get-PlSignatureBlockStart -Bytes ([System.Text.Encoding]::ASCII.GetBytes($text)) | Should -Be -1
        $f = Join-Path ([System.IO.Path]::GetTempPath()) ('pl-sig-' + [guid]::NewGuid().ToString('N') + '.ps1')
        try {
            [System.IO.File]::WriteAllText($f, $text)
            Get-PlUnsignedScriptSha256 -Path $f | Should -BeExactly ''
        }
        finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    }
    It 'gives the hash of the release for a signed copy in About, and who signed it' {
        $src = Join-Path $script:RepoRoot 'dist/Palisade.ps1'
        $release = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash.ToLowerInvariant()
        $plain = Get-PlAboutInfo -ScriptPath $src -StartSha256 ''
        $plain.UnsignedSha256 | Should -BeExactly ''
        $plain.Signature | Should -BeExactly ''
        $f = Join-Path ([System.IO.Path]::GetTempPath()) ('pl-signed-' + [guid]::NewGuid().ToString('N') + '.ps1')
        try {
            [System.IO.File]::Copy($src, $f)
            $tail = $script:Ascii.GetBytes($script:Block)
            $fs = [System.IO.File]::Open($f, [System.IO.FileMode]::Append)
            try { $fs.Write($tail, 0, $tail.Length) } finally { $fs.Dispose() }
            $i = Get-PlAboutInfo -ScriptPath $f -StartSha256 ''
            $i.Sha256 | Should -Not -Be $release
            $i.UnsignedSha256 | Should -BeExactly $release
            if ($script:OnWindows) { $i.Signature | Should -Not -BeNullOrEmpty }
            $lines = @([string](Get-PlAboutText -Info $i) -split "`r?`n")
            $lines | Should -Contain ('             Without the signature block the file has SHA-256 {0}, to compare with the release' -f $release)
        }
        finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    }
    It 'writes each parameter as source that gives the same value back, for the 64-bit restart' {
        $f = Join-Path ([System.IO.Path]::GetTempPath()) ('pl-relaunch-' + [guid]::NewGuid().ToString('N') + '.ps1')
        [System.IO.File]::WriteAllText($f, 'param([string]$S, [string[]]$L, [switch]$On, [switch]$Off, [string]$E) [pscustomobject]@{ S = $S; L = ($L -join ''|''); N = @($L).Count; On = $On.IsPresent; OffGiven = $PSBoundParameters.ContainsKey(''Off''); Off = $Off.IsPresent; E = $E }')
        try {
            $q = [string][char]0x2018 + [char]0x2019 + [char]0x201A + [char]0x201B
            $s = "it's " + $q + ' $HOME "q" ' + [char]96 + 't $(exit 5); exit 6'
            $bound = @{ S = $s; L = @('a b', "c'd", ''); On = [switch]$true; Off = [switch]$false; E = '' }
            $cmd = Get-PlRelaunchCommand -Path $f -Bound $bound
            $cmd | Should -BeLike '*; exit $LASTEXITCODE'
            $r = & ([scriptblock]::Create($cmd.Replace('; exit $LASTEXITCODE', '')))
            $r.S | Should -BeExactly $s
            $r.L | Should -BeExactly ("a b|c'd|")
            $r.N | Should -Be 3
            $r.On | Should -BeTrue
            $r.OffGiven | Should -BeTrue
            $r.Off | Should -BeFalse
            $r.E | Should -BeExactly ''
        }
        finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    }
    It 'quotes one argument for a Windows command line: <Text>' -ForEach @(
        @{ Text = 'plain'; Want = 'plain' }
        @{ Text = ''; Want = '""' }
        @{ Text = 'a b'; Want = '"a b"' }
        @{ Text = 'a"b'; Want = '"a\"b"' }
        @{ Text = 'C:\x\y'; Want = 'C:\x\y' }
        @{ Text = 'C:\x y\'; Want = '"C:\x y\\"' }
        @{ Text = 'x\"y'; Want = '"x\\\"y"' }
    ) {
        ConvertTo-PlCommandLineArgument -Text $Text | Should -BeExactly $Want
    }
    It 'runs the restart as one quoted -Command, with every value as it was bound, and ends with its exit code' -Skip:($env:OS -ne 'Windows_NT') {
        $f = Join-Path ([System.IO.Path]::GetTempPath()) ('pl-relaunch-' + [guid]::NewGuid().ToString('N') + '.ps1')
        $out = $f + '.txt'
        [System.IO.File]::WriteAllText($f, 'param([string]$S, [string]$Code, [switch]$Confirm, [string]$Out) [System.IO.File]::WriteAllText($Out, $S); if (-not $PSBoundParameters.ContainsKey(''Confirm'') -or $Confirm) { exit 9 }; exit ([int]$Code)')
        try {
            $s = 'a "quoted" word, \" and a trailing \ ' + [char]0x2019 + " it's " + [char]96 + '$HOME $(exit 5) \'
            $cmd = Get-PlRelaunchCommand -Path $f -Bound @{ S = $s; Code = '7'; Confirm = [switch]$false; Out = $out }
            $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            Invoke-PlPowerShellCommand -Exe $ps -Command $cmd | Should -Be 7
            [System.IO.File]::ReadAllText($out) | Should -BeExactly $s
        }
        finally { Remove-Item -LiteralPath $f, $out -Force -ErrorAction SilentlyContinue }
    }
    It 'goes on where an application control policy only audits, and stops where it enforces' {
        Get-PlLanguageModeRefusal -Mode 'ConstrainedLanguage' -Lockdown 'Audit' | Should -Be ''
        Get-PlLanguageModeRefusal -Mode 'ConstrainedLanguage' -Lockdown 'Audit' -Engine | Should -Be ''
        foreach ($l in @('Enforce', 'None', '')) {
            [string](Get-PlLanguageModeRefusal -Mode 'ConstrainedLanguage' -Lockdown $l) | Should -BeLike 'Palisade cannot run here*'
        }
        Get-PlLanguageModeRefusal -Mode 'FullLanguage' -Lockdown 'Enforce' | Should -Be ''
    }
    It 'tells App Control policies in audit mode from enforced ones, and AppLocker rules that are not applied' -Skip:($env:OS -ne 'Windows_NT') {
        Mock Get-PlSystemTool { 'C:\Windows\System32\CiTool.exe' } -ParameterFilter { $Name -eq 'CiTool.exe' }
        Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like '*CiTool.exe' }
        Mock Invoke-PlNative { [pscustomobject]@{ ExitCode = 0; Output = @(
                    '{"Policies":[{"FriendlyName":"VerifiedAndReputableDesktopEvaluation","IsEnforced":true,"IsSystemPolicy":true,"PolicyOptions":["Enabled:UMCI","Enabled:Audit Mode"]},',
                    '{"FriendlyName":"Contoso drivers","IsEnforced":true,"IsSystemPolicy":false,"PolicyOptions":["Enabled:Advanced Boot Options Menu"]},',
                    '{"FriendlyName":"Contoso apps","IsEnforced":true,"IsSystemPolicy":false,"PolicyOptions":["Enabled:UMCI","Disabled:Script Enforcement"]},',
                    '{"FriendlyName":"Contoso pilot","IsEnforced":true,"IsSystemPolicy":false,"PolicyOptions":["Enabled:UMCI","Enabled:Audit Mode"]},',
                    '{"FriendlyName":"","PolicyID":"{AB}","IsEnforced":true,"IsSystemPolicy":false,"PolicyOptions":null},',
                    '{"FriendlyName":"Contoso old","IsEnforced":false,"IsSystemPolicy":false,"PolicyOptions":["Enabled:UMCI"]}]}') } }
        Mock Get-AppLockerPolicy { '<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="Enabled" /><RuleCollection Type="Script" EnforcementMode="AuditOnly" /><RuleCollection Type="Msi" EnforcementMode="NotConfigured" /></AppLockerPolicy>' }
        Mock Get-PlServiceState { [pscustomobject]@{ Exists = $true; Start = 'Manual'; Status = 'Stopped' } }
        $r = Test-PlAppControl -Check $null -Inventory $null
        $r.Status | Should -Be 'Info'
        $r.Current | Should -BeExactly 'App Control: 3 enforced and 1 audit-mode policy(ies) beyond those of Windows, of 6 that CiTool lists; AppLocker: Exe=Enabled, Script=AuditOnly (the Application Identity service is not running, so Windows does not apply these rules)'
        $d = @([string]$r.Detail -split "`r`n")
        $d | Should -Contain 'App Control policy Contoso drivers: enforced; drivers only'
        $d | Should -Contain 'App Control policy Contoso apps: enforced; drivers and programs, not scripts'
        $d | Should -Contain 'App Control policy Contoso pilot: audit mode, logs only; drivers and programs, scripts too'
        $d | Should -Contain 'App Control policy {AB}: enforced; drivers only'
        @($d | Where-Object { $_ -like '*VerifiedAndReputable*' -or $_ -like '*Contoso old*' }).Count | Should -Be 0
        Mock Get-PlServiceState { [pscustomobject]@{ Exists = $true; Start = 'Manual'; Status = 'Running' } }
        (Test-PlAppControl -Check $null -Inventory $null).Current | Should -BeLike '*AppLocker: Exe=Enabled, Script=AuditOnly'
    }
}
Describe 'The user whose settings Palisade reads and changes, and -FailOn (1.28.0)' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeAll {
        $script:SavedTarget = $script:Pl.TargetUserSid
        $script:SavedAdmin = $script:Pl.IsAdmin
        $script:SavedJournal = $script:Pl.JournalPath
        function Set-TestUser {
            <# The account Palisade runs as, and the console user when that is another account. #>
            param([string]$Running = 'S-1-5-21-11-22-33-1001', [string]$Target = $null)
            $script:Pl.TargetUserSid = $Target
            $script:PlUserFolders = $null
            $script:TestOs = [pscustomobject]@{
                ComputerName = 'TESTPC'; Build = 22631; Ubr = 6936; DisplayVersion = '23H2'; EditionId = 'Enterprise'; Family = 'Enterprise'   # LOCK-SHELLEXT ends with 23H2 (1.35.0)
                Caption = 'Test'; ProductType = 1; Arch = 'AMD64'; DomainJoined = $false; Domain = ''; EntraJoined = $false; MdmEnrolled = $false
                ConsoleUser = ''; CurrentUser = 'TESTPC\admin'; CurrentUserSid = $Running; RemoteDesktop = $false; RemotePS = $false
                IsAdmin = $true; PSVersion = '5.1'; PSEdition = 'Desktop'; LastBoot = $null; Release = $null; FactErrors = ''; IsVirtualMachine = $false
            }
        }
        function Get-UserRow {
            param([object[]]$Items, [switch]$Machine)
            if ($Machine) { return @($Items | Where-Object { [string](Get-PlField $_.Target 'path') -like 'HKLM\*' }) }
            return @($Items | Where-Object { [string](Get-PlField $_.Target 'path') -like 'HKCU\*' })
        }
    }
    BeforeEach {
        Set-TestUser
        Mock Get-PlOsInfo { $script:TestOs }
        # 1.29.0: nobody else signed in, whoever runs the tests.
        Mock Get-PlOtherUserSids { return @() }
    }
    AfterAll {
        $script:Pl.TargetUserSid = $script:SavedTarget
        $script:Pl.IsAdmin = $script:SavedAdmin
        $script:Pl.JournalPath = $script:SavedJournal
        $script:PlUserFolders = $null
    }

    It 'has no user to read as SYSTEM, LOCAL SERVICE or NETWORK SERVICE with nobody at the console, and one in every other case' {
        foreach ($sid in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')) {
            Set-TestUser -Running $sid
            Test-PlNoUser | Should -BeTrue -Because $sid
            Get-PlUserFolder -Name ApplicationData | Should -BeExactly '' -Because $sid
            Set-TestUser -Running $sid -Target 'S-1-5-21-11-22-33-1002'
            Test-PlNoUser | Should -BeFalse -Because ($sid + ' with someone at the console')
            Get-PlUserHiveSid | Should -BeExactly 'S-1-5-21-11-22-33-1002'
        }
        Set-TestUser
        Test-PlNoUser | Should -BeFalse
        Get-PlUserHiveSid | Should -BeExactly 'S-1-5-21-11-22-33-1001'
        Test-PlServiceAccountSid -Sid 'S-1-5-21-18' | Should -BeFalse
        Test-PlServiceAccountSid -Sid 'S-1-5-180' | Should -BeFalse
    }

    It 'takes the folders of the account Palisade runs as from Windows when that account is the user' {
        Get-PlUserFolder -Name ApplicationData | Should -BeExactly ([Environment]::GetFolderPath('ApplicationData').TrimEnd('\'))
        # DoNotVerify: where the folder belongs, whether it is there or not. A new account has no Startup folder yet.
        Get-PlUserFolder -Name Startup | Should -BeExactly ([Environment]::GetFolderPath('Startup', 'DoNotVerify').TrimEnd('\'))
        Expand-PlUserEnv -Text '%APPDATA%\x.exe' | Should -BeExactly '%APPDATA%\x.exe'
        Expand-PlEnv '%APPDATA%\x.exe' | Should -BeExactly ([Environment]::ExpandEnvironmentVariables('%APPDATA%\x.exe'))
    }

    It 'reads the folders of the console user from their own hive, not those of the account Palisade runs as' {
        Set-TestUser -Target 'S-1-5-21-11-22-33-1002'
        $usf = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
        $sf = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders'
        $script:Reg = @{
            'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-11-22-33-1002|ProfileImagePath' = '%SystemDrive%\Users\alice'
            ($usf + '|AppData') = '%USERPROFILE%\AppData\Roaming'
            ($usf + '|Local AppData') = '%userprofile%\AppData\Local'
            ($usf + '|Startup') = '%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup'
            ($usf + '|Personal') = '%HOMEDRIVE%%HOMEPATH%\Documents'
            ($sf + '|Personal') = 'D:\Docs\alice'
            ($usf + '|Desktop') = 'E:\Desktops\alice\'
        }
        Mock Get-PlRegValue { if ($script:Reg.ContainsKey($Path + '|' + $Name)) { $script:Reg[$Path + '|' + $Name] } else { $Default } }
        $prof = [Environment]::ExpandEnvironmentVariables('%SystemDrive%') + '\Users\alice'
        Get-PlUserFolder -Name UserProfile | Should -BeExactly $prof
        Get-PlUserFolder -Name ApplicationData | Should -BeExactly ($prof + '\AppData\Roaming')
        Get-PlUserFolder -Name LocalApplicationData | Should -BeExactly ($prof + '\AppData\Local')
        Get-PlUserFolder -Name Startup | Should -BeExactly ($prof + '\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')
        # A variable of whoever runs Palisade (%HOMEPATH%) is not that user's: the path Explorer keeps for them instead
        Get-PlUserFolder -Name MyDocuments | Should -BeExactly 'D:\Docs\alice'
        Get-PlUserFolder -Name Desktop | Should -BeExactly 'E:\Desktops\alice'
        # Set nowhere: where Windows puts it
        Get-PlUserFolder -Name Programs | Should -BeExactly ($prof + '\AppData\Roaming\Microsoft\Windows\Start Menu\Programs')
        # A command in that user's Run key runs from their folders
        Expand-PlEnv '"%LOCALAPPDATA%\Temp\x.exe" /s %SystemRoot%' | Should -BeExactly ('"' + $prof + '\AppData\Local\Temp\x.exe" /s ' + $env:SystemRoot)
        Expand-PlEnv '%TEMP%\y.cmd' | Should -BeExactly ($prof + '\AppData\Local\Temp\y.cmd')
        Expand-PlEnv '%UserProfile%\z.exe' | Should -BeExactly ($prof + '\z.exe')
        # A SID without a profile: no folder, rather than one of somebody else
        Set-TestUser -Target 'S-1-5-21-11-22-33-1003'
        Get-PlUserFolder -Name ApplicationData | Should -BeExactly ''
        Expand-PlEnv '%APPDATA%\w.exe' | Should -BeExactly ([Environment]::ExpandEnvironmentVariables('%APPDATA%\w.exe'))
    }

    It 'neither judges nor changes a per-user setting with nobody at the console, and says why' {
        Set-TestUser -Running 'S-1-5-18'
        Mock Get-PlRegState { [pscustomobject]@{ Exists = $false; KeyExists = $false; Type = $null; Data = $null } }
        Mock Get-PlSidAccountName { 'NT AUTHORITY\SYSTEM' } -ParameterFilter { $Sid -eq 'S-1-5-18' }
        foreach ($id in @('LOCK-SHELLEXT', 'MSB-U10000')) {
            $a = Test-PlApplies -Check (Get-PlCheckById $id)
            $a.Applies | Should -BeFalse -Because $id
            $a.Reason | Should -BeLike 'Palisade runs as NT AUTHORITY\SYSTEM and nobody is signed in at the console, so there is no user whose per-user settings it could read*' -Because $id
        }
        # A check with settings of the PC too is judged and changed on those
        $m = Get-PlCheckById 'LOCK-RUNLIST'
        (Test-PlApplies -Check $m).Applies | Should -BeTrue
        $ts = @(Get-PlCheckTargets -Check $m)
        $ts.Count | Should -Be 1
        [string]$ts[0].path | Should -BeLike 'HKLM\*'
        $plan = @(New-PlPlan -CheckIds @('LOCK-RUNLIST', 'LOCK-SHELLEXT') -Mode Recommended)
        @(Get-UserRow -Items $plan).Count | Should -Be 0
        @(Get-UserRow -Items $plan -Machine).Count | Should -Be 1
        # Someone at the console: their settings
        Set-TestUser -Running 'S-1-5-18' -Target 'S-1-5-21-11-22-33-1002'
        (Test-PlApplies -Check (Get-PlCheckById 'LOCK-SHELLEXT')).Applies | Should -BeTrue
        @(Get-PlCheckTargets -Check $m).Count | Should -Be 2
    }

    It 'records whose per-user setting a change was, and restores it only into the settings of that user' {
        Set-TestUser -Target 'S-1-5-21-11-22-33-1002'
        $script:Pl.IsAdmin = $true
        $script:Pl.JournalPath = Join-Path $TestDrive ('user-' + [guid]::NewGuid().ToString('N') + '.jsonl')
        Mock Test-PlTrustedOwner { $true }
        Mock Get-PlSidAccountName { 'TESTPC\u' + $Sid.Split('-')[-1] }
        $script:Store = @{}
        Mock Get-PlRegState { $k = $Path + '|' + $Name; if ($script:Store.ContainsKey($k)) { $script:Store[$k] } else { [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null } } }
        Mock Set-PlRegState {
            $k = $Path + '|' + $Name
            if (-not [bool](Get-PlField $Desired 'Exists' $true)) { $script:Store[$k] = [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null }; return }
            $script:Store[$k] = [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = [string](Get-PlField $Desired 'Type'); Data = (Get-PlField $Desired 'Data') }
        }
        $plan = @(New-PlPlan -CheckIds @('LOCK-RUNLIST') -Mode Recommended)
        $plan.Count | Should -Be 2
        (Get-UserRow -Items $plan)[0].Note | Should -BeLike '*Per-user setting, applied to the settings of TESTPC\u1002.*'
        (Invoke-PlPlan -Items $plan -Label 'u1002').Applied | Should -Be 2
        # The same per-user setting for the next user at the console (the stand-in registry has one HKCU)
        Set-TestUser -Target 'S-1-5-21-11-22-33-1004'
        $script:Store.Remove('HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer|DisableCurrentUserRun')
        $p2 = @(New-PlPlan -CheckIds @('LOCK-RUNLIST') -Mode Recommended | Where-Object { $_.CanApply -and $_.Include })
        (Invoke-PlPlan -Items $p2 -Label 'u1004').Applied | Should -Be 1
        $recs = @((Read-PlJournal -Path $script:Pl.JournalPath).Records)
        $recs.Count | Should -Be 3
        @($recs | Where-Object { [string]$_.Entry.target.path -like 'HKCU\*' } | ForEach-Object { [string]$_.Entry.userSid }) | Should -Be @('S-1-5-21-11-22-33-1002', 'S-1-5-21-11-22-33-1004')
        @($recs | Where-Object { [string]$_.Entry.target.path -like 'HKLM\*' -and $null -ne $_.Entry.PSObject.Properties['userSid'] }).Count | Should -Be 0
        # Each user's change is restored into that user's settings, and only while that user is the one Palisade reads
        $r = @(New-PlPlanFromJournal -Records $recs -Mode Restore)
        $r.Count | Should -Be 3
        $u = @(Get-UserRow -Items $r)
        $u.Count | Should -Be 2
        $other = @($u | Where-Object { -not $_.CanApply })
        $other.Count | Should -Be 1
        $other[0].Note | Should -BeExactly 'A per-user setting of TESTPC\u1002. Palisade now reads and writes those of TESTPC\u1004. Restore it while TESTPC\u1002 is signed in, with Palisade run elevated, or in the session of TESTPC\u1002'
        @($u | Where-Object { $_.CanApply }).Count | Should -Be 1
        (Get-UserRow -Items $r -Machine)[0].CanApply | Should -BeTrue
        Set-TestUser -Target 'S-1-5-21-11-22-33-1002'
        @(Get-UserRow -Items @(New-PlPlanFromJournal -Records $recs -Mode Restore) | Where-Object { -not $_.CanApply }).Count | Should -Be 1
        Set-TestUser -Running 'S-1-5-18'
        $s = @(Get-UserRow -Items @(New-PlPlanFromJournal -Records $recs -Mode Restore))
        @($s | Where-Object { -not $_.CanApply }).Count | Should -Be 2
        $s[0].Note | Should -BeLike '*Palisade now reads and writes those of nobody, as nobody is signed in at the console.*'
        # A replay is a deliberate change of the settings Palisade reads now, as it was before 1.28.0
        Set-TestUser -Target 'S-1-5-21-11-22-33-1004'
        @(Get-UserRow -Items @(New-PlPlanFromJournal -Records $recs -Mode Replay) | Where-Object { $_.Note -like 'A per-user setting of*' }).Count | Should -Be 0
    }

    It 'restores an entry written before 1.28.0, which names no user, as it did' {
        Set-TestUser -Target 'S-1-5-21-11-22-33-1004'
        Mock Test-PlTrustedOwner { $true }
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 1 } }
        $t = [pscustomobject]@{ kind = 'Registry'; path = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'; name = 'DisableCurrentUserRun'; type = 'DWord' }
        $e = [ordered]@{ v = 1; id = [guid]::NewGuid().ToString(); batch = 'b'; time = '2026-01-01T00:00:00Z'; computer = 'TESTPC'; action = 'Harden'; kind = 'Registry'; key = (Get-PlTargetKey $t); location = 'x'; target = $t; before = @{ Exists = $false }; after = @{ Exists = $true; Type = 'DWord'; Data = 1 }; result = 'Applied'; changed = $true; reversible = $true; checkId = 'LOCK-RUNLIST' }
        $rec = [pscustomobject]@{ Line = 1; Trusted = $true; Entry = (ConvertFrom-Json -InputObject (ConvertTo-Json -InputObject $e -Depth 8 -Compress)); Hash = '' }
        $p = @(New-PlPlanFromJournal -Records @($rec) -Mode Restore)
        $p.Count | Should -Be 1
        $p[0].CanApply | Should -BeTrue
    }

    It 'names on the checks of per-user startup places the people whose registry was not read' {
        Set-TestUser -Target 'S-1-5-21-11-22-33-1002'
        $script:Pl.IsAdmin = $true
        Mock Get-PlRegSubKeyNames { @('S-1-5-18', 'S-1-5-21-11-22-33-1002', 'S-1-5-21-11-22-33-1003', 'S-1-5-21-11-22-33-1004', 'S-1-5-21-11-22-33-1005.bak', 'S-1-12-1-5-6-7-8') } -ParameterFilter { $Path -like '*\ProfileList' }
        Mock Get-PlRegSubKeyNames { @('.DEFAULT', 'S-1-5-18', 'S-1-5-21-11-22-33-1002', 'S-1-5-21-11-22-33-1004', 'S-1-5-21-11-22-33-1004_Classes') } -ParameterFilter { $Path -eq 'HKU\' }
        Mock Get-PlSidAccountName { 'TESTPC\u' + $Sid.Split('-')[-1] }
        $script:Pl.InvNotes = (New-PlMap)
        Add-PlOtherUsersNote
        foreach ($id in @('PERS-RUNKEYS', 'PERS-ASEP', 'PERS-COM')) {
            $n = @($script:Pl.InvNotes[$id])
            $n.Count | Should -Be 1 -Because $id
            $n[0] | Should -BeExactly 'The per-user places in the registry were read for TESTPC\u1002. Not read: those of TESTPC\u1003 (not signed in), TESTPC\u1004 (signed in in another session), TESTPC\u8 (not signed in). Palisade reads the registry of one user, and Windows loads the registry of a person only while they are signed in. The Startup folders of every profile were read.' -Because $id
        }
        $script:Pl.IsAdmin = $false
        $script:Pl.InvNotes = (New-PlMap)
        Add-PlOtherUsersNote
        @($script:Pl.InvNotes['PERS-RUNKEYS'])[0] | Should -BeLike '*Run Palisade elevated to read the Startup folders of every profile too.'
        # The only person with a profile: nothing to say
        Mock Get-PlRegSubKeyNames { @('S-1-5-18', 'S-1-5-21-11-22-33-1002') } -ParameterFilter { $Path -like '*\ProfileList' }
        $script:Pl.InvNotes = (New-PlMap)
        Add-PlOtherUsersNote
        $script:Pl.InvNotes.ContainsKey('PERS-RUNKEYS') | Should -BeFalse
        # Nobody at the console: whose registry was read is said even then
        Set-TestUser -Running 'S-1-5-18'
        Mock Get-PlSidAccountName { 'NT AUTHORITY\SYSTEM' } -ParameterFilter { $Sid -eq 'S-1-5-18' }
        $script:Pl.InvNotes = (New-PlMap)
        Add-PlOtherUsersNote
        @($script:Pl.InvNotes['PERS-RUNKEYS'])[0] | Should -BeLike 'Nobody is signed in at the console, so the per-user places read in the registry are those of NT AUTHORITY\SYSTEM, an account no person signs in with. Not read: those of TESTPC\u1002 (signed in in another session).*'
    }

    It 'reads the Startup folder of every profile, and moves a file only out of one of those' {
        $a = Join-Path $TestDrive 'Users\a'
        $b = Join-Path $TestDrive 'Users\b'
        $sa = Join-Path $a 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
        New-Item -ItemType Directory -Path $sa -Force | Out-Null
        New-Item -ItemType Directory -Path $b -Force | Out-Null
        Mock Get-PlProfileDirs { @($a, $b) }
        $f = @(Get-PlStartupFolders)
        $f | Should -Contain $sa
        $f | Should -Contain ([Environment]::GetFolderPath('CommonStartup').TrimEnd('\'))
        @($f | Where-Object { $_ -like ($b + '\*') }).Count | Should -Be 0
        Get-PlStartupFileRefusal -Path (Join-Path $sa 'x.cmd') | Should -BeExactly ''
        Get-PlStartupFileRefusal -Path (Join-Path $b 'x.cmd') | Should -BeExactly 'The file is not directly inside a Startup folder of this PC or of a person with a profile on it.'
    }

    It 'takes -FailOn with -NoGui only' {
        $r = Get-PlRunMode -Bound @{ NoGui = [switch]$true; FailOn = 'High' }
        $r.Mode | Should -Be 'Headless'
        @($r.Ignored).Count | Should -Be 0
        @((Get-PlRunMode -Bound @{ FailOn = 'High' }).Ignored) | Should -Be @('FailOn')
        @((Get-PlRunMode -Bound @{ Profile = 'essential'; FailOn = 'High' }).Ignored) | Should -Be @('FailOn')
    }

    It 'ends a scan with -FailOn on a last line that names the failed checks of that severity or above' {
        $res = @(
            [pscustomobject]@{ Id = 'B-1'; Status = 'Fail'; Severity = 'Medium' }
            [pscustomobject]@{ Id = 'A-1'; Status = 'Fail'; Severity = 'Critical' }
            [pscustomobject]@{ Id = 'C-1'; Status = 'Pass'; Severity = 'Critical' }
            [pscustomobject]@{ Id = 'D-1'; Status = 'NeedsAdmin'; Severity = 'High' }
            [pscustomobject]@{ Id = 'E-1'; Status = 'Fail'; Severity = 'Info' }
        )
        $h = Get-PlFailOnSummary -Results $res -FailOn High
        $h.Count | Should -Be 1
        $h.Line | Should -BeExactly ('Palisade {0}: 1 check of High severity or above fails: A-1 (Critical) (5 checks scanned; 1 not evaluated).' -f $script:PlVersion)
        (@((Get-PlFailOnSummary -Results $res -FailOn Medium).Ids) -join ',') | Should -BeExactly 'A-1,B-1'
        (Get-PlFailOnSummary -Results $res -FailOn Low).Count | Should -Be 2
        $any = Get-PlFailOnSummary -Results $res -FailOn Any
        $any.Count | Should -Be 3
        $any.Line | Should -BeExactly ('Palisade {0}: 3 checks of any severity fail: A-1 (Critical), B-1 (Medium), E-1 (Info) (5 checks scanned; 1 not evaluated).' -f $script:PlVersion)
        $none = Get-PlFailOnSummary -Results @($res[2]) -FailOn Critical
        $none.Count | Should -Be 0
        $none.Line | Should -BeExactly ('Palisade {0}: no check of Critical severity or above fails (1 check scanned).' -f $script:PlVersion)
        $many = Get-PlFailOnSummary -Results @(1..30 | ForEach-Object { [pscustomobject]@{ Id = ('X-{0:D2}' -f $_); Status = 'Fail'; Severity = 'High' } }) -FailOn High
        $many.Count | Should -Be 30
        $many.Line | Should -BeLike '*X-25 (High), and 5 more (30 checks scanned).'
        $many.Line.Length | Should -BeLessThan 2048
    }
}
Describe 'Searching for several checks at once (1.29.1)' {
    It 'splits a list of ids on commas, semicolons, tabs, line breaks, and on spaces when every word is an id' {
        @(Get-PlSearchTerms -Query 'LOG-SBL, NET-LLMNR;LOG-CMDLINE') | Should -Be @('LOG-SBL', 'NET-LLMNR', 'LOG-CMDLINE')
        @(Get-PlSearchTerms -Query "LOG-SBL`tNET-LLMNR`r`nACCT-INACTIVITY`n") | Should -Be @('LOG-SBL', 'NET-LLMNR', 'ACCT-INACTIVITY')
        @(Get-PlSearchTerms -Query '  LOG-SBL   NET-LLMNR msb-u10000 ') | Should -Be @('LOG-SBL', 'NET-LLMNR', 'msb-u10000')
        @(Get-PlSearchTerms -Query 'LOG-AUD-TRACKING NET-') | Should -Be @('LOG-AUD-TRACKING NET-')
    }
    It 'keeps words that are not all ids as one phrase, and a term given twice once' {
        @(Get-PlSearchTerms -Query 'screen lock') | Should -Be @('screen lock')
        @(Get-PlSearchTerms -Query 'LOG-SBL script block') | Should -Be @('LOG-SBL script block')
        @(Get-PlSearchTerms -Query 'screen lock, LOG-SBL') | Should -Be @('screen lock', 'LOG-SBL')
        @(Get-PlSearchTerms -Query 'LOG-SBL, log-sbl,LOG-SBL') | Should -Be @('LOG-SBL')
        @(Get-PlSearchTerms -Query 'e-mail') | Should -Be @('e-mail')
    }
    It 'gives no terms for an empty search, or one of separators only' {
        foreach ($q in @($null, '', '   ', ', ;', "`r`n`t")) { @(Get-PlSearchTerms -Query $q).Count | Should -Be 0 }
    }
    It 'matches a row that holds any term, as a part of its text, ignoring case, and every row with no terms' {
        $t = 'NET-LLMNR LLMNR (multicast name resolution) disabled EnableMulticast = 1 T1557.001 Network'
        Test-PlSearchMatch -Text $t -Terms @() | Should -BeTrue
        Test-PlSearchMatch -Text $t -Terms @('LOG-SBL', 'net-llmnr') | Should -BeTrue
        Test-PlSearchMatch -Text $t -Terms @('NET-') | Should -BeTrue
        Test-PlSearchMatch -Text $t -Terms @('multicast name') | Should -BeTrue
        Test-PlSearchMatch -Text $t -Terms @('LOG-SBL', 'ACCT-INACTIVITY') | Should -BeFalse
        Test-PlSearchMatch -Text $null -Terms @('LOG-SBL') | Should -BeFalse
    }
    It 'finds every Windows item of a risk register, pasted as one list, in the catalog' {
        $ids = 'LOG-SIZESEC, LOG-AUD-TRACKING, LOG-CMDLINE, LOG-SBL, LOG-PS7SBL, EXEC-OFFICEMACRO, EXEC-OFFICEVBA, NET-LLMNR, NET-NBTNS, NET-NETBT, ACCT-INACTIVITY'
        $terms = @(Get-PlSearchTerms -Query $ids)
        $terms.Count | Should -Be 11
        $found = @(@((Get-PlCatalog).checks) | Where-Object { Test-PlSearchMatch -Text ([string]$_.id) -Terms $terms } | ForEach-Object { [string]$_.id } | Sort-Object)
        $found | Should -Be @($terms | Sort-Object)
    }
}
Describe 'Intel AMT and its local management service, LMS (1.30.0)' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeEach {
        Clear-PlCache
        Mock Write-PlLog { return }
    }
    AfterAll { Clear-PlCache }
    It 'is N/A, and says why, on a PC without the Intel Management Engine software' {
        Mock Test-PlIntelAmtPresent { $false }
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'PLAT-AMT') -Inventory $null
        $r.Status | Should -Be 'N/A'
        $r.Current | Should -BeLike 'This PC has no Intel Management Engine Interface device, no LMS service and nothing listening on the Intel AMT ports*'
    }
    It 'fails while LMS starts automatically and runs, and offers to disable and stop it' {
        Mock Test-PlIntelAmtPresent { $true }
        Mock Get-PlServiceState { [pscustomobject]@{ Exists = $true; Start = 'Automatic'; Status = 'Running' } }
        Mock Get-PlAmtListeners { [pscustomobject]@{ Lines = @('TCP 16992 on 127.0.0.1 (LMS, PID 4242)') } }
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'PLAT-AMT') -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -BeExactly 'Automatic / Running'
        $r.CanHarden | Should -BeTrue
        @($r.Targets)[0].Recommended | Should -BeExactly 'Disabled / Stopped'
        @($r.Targets)[0].ToRec | Should -BeTrue
    }
    It 'passes once LMS is disabled and nothing listens on the AMT ports, and says that provisioning cannot be seen from Windows' {
        Mock Test-PlIntelAmtPresent { $true }
        Mock Get-PlServiceState { [pscustomobject]@{ Exists = $true; Start = 'Disabled'; Status = 'Stopped' } }
        Mock Get-PlAmtListeners { [pscustomobject]@{ Lines = @() } }
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'PLAT-AMT') -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.Detail | Should -BeLike '*Runtime: Nothing listens on the Intel AMT ports (TCP and UDP 16992 to 16995, 623 and 664).*'
        $r.Detail | Should -BeLike '*Whether Intel AMT is provisioned in the firmware cannot be read from Windows*'
    }
    It 'fails when LMS is disabled but a program still listens on an AMT port, and names it' {
        Mock Test-PlIntelAmtPresent { $true }
        Mock Get-PlServiceState { [pscustomobject]@{ Exists = $true; Start = 'Disabled'; Status = 'Stopped' } }
        Mock Get-PlAmtListeners { [pscustomobject]@{ Lines = @('TCP 16992 on 127.0.0.1 (MeshAgent, PID 77)', 'TCP 16993 on 127.0.0.1 (MeshAgent, PID 77)') } }
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'PLAT-AMT') -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Detail | Should -BeLike '*Listening on an Intel AMT port: TCP 16992 on 127.0.0.1 (MeshAgent, PID 77); TCP 16993 on 127.0.0.1 (MeshAgent, PID 77).*'
    }
    It 'passes without LMS when nothing listens, and is an error when the ports cannot be read' {
        Mock Test-PlIntelAmtPresent { $true }
        Mock Get-PlServiceState { [pscustomobject]@{ Exists = $false; Start = $null; Status = $null } }
        Mock Get-PlAmtListeners { [pscustomobject]@{ Lines = @() } }
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'PLAT-AMT') -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.Current | Should -BeExactly '(not installed)'
        Mock Get-PlAmtListeners { throw 'Access is denied.' }
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'PLAT-AMT') -Inventory $null
        $r.Status | Should -Be 'Error'
        $r.Detail | Should -BeLike '*The listening ports could not be read: Access is denied. Whether Intel AMT is provisioned*'
    }
    It 'finds the Intel software through the LMS service, the MEI device or a listener, and checks what it could not read' {
        # Each mock reads a variable, as a mock with a parameter filter would win over a later one without.
        $script:AmtLms = $true; $script:AmtMei = 'throw'; $script:AmtPorts = @()
        Mock Test-PlServiceInstalled { $script:AmtLms } -ParameterFilter { $Name -eq 'LMS' }
        Mock Get-CimInstance {
            if ($script:AmtMei -eq 'throw') { throw 'The RPC server is unavailable.' }
            if ($script:AmtMei -eq 'one') { [pscustomobject]@{ Name = 'Intel(R) Management Engine Interface #1' } }
        } -ParameterFilter { $ClassName -eq 'Win32_PnPEntity' -and $Filter -eq "Name LIKE '%Management Engine Interface%'" }
        Mock Get-PlAmtListeners {
            if ($script:AmtPorts -eq 'throw') { throw 'Access is denied.' }
            [pscustomobject]@{ Lines = @($script:AmtPorts) }
        }
        Test-PlIntelAmtPresent | Should -BeTrue
        Should -Invoke Get-CimInstance -Times 0 -Exactly
        $script:AmtLms = $false; $script:AmtMei = 'one'
        Test-PlIntelAmtPresent | Should -BeTrue
        Clear-PlCache
        $script:AmtMei = 'none'
        Test-PlIntelAmtPresent | Should -BeFalse
        $script:AmtPorts = @('TCP 16992 on 0.0.0.0 (MeshAgent, PID 77)')
        Test-PlIntelAmtPresent | Should -BeTrue
        Clear-PlCache
        $script:AmtMei = 'throw'; $script:AmtPorts = @()
        Test-PlIntelAmtPresent | Should -BeFalse -Because 'the ports were read, and nothing listens'
        $script:AmtPorts = 'throw'
        Test-PlIntelAmtPresent | Should -BeTrue -Because 'what could not be read is shown by the check, not hidden as N/A'
        Should -Invoke Write-PlLog -ParameterFilter { $Message -like '*Management Engine Interface device could not be looked for: The RPC server is unavailable.' }
    }
    It 'lists what listens on the AMT ports once per scan, one line per port, protocol and process, in port order' {
        Mock Get-NetTCPConnection { @(
                [pscustomobject]@{ LocalAddress = '127.0.0.1'; LocalPort = 16992; OwningProcess = 4242 }
                [pscustomobject]@{ LocalAddress = '::1'; LocalPort = 16992; OwningProcess = 4242 }
                [pscustomobject]@{ LocalAddress = '127.0.0.1'; LocalPort = 16993; OwningProcess = 4242 }
                [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 445; OwningProcess = 4 }) }
        Mock Get-NetUDPEndpoint { @(
                [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 623; OwningProcess = 900 }
                [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 5353; OwningProcess = 900 }) }
        Mock Get-Process { [pscustomobject]@{ ProcessName = 'LMS' } } -ParameterFilter { $Id -contains 4242 }
        Mock Get-Process { return } -ParameterFilter { $Id -contains 900 }
        @((Get-PlAmtListeners).Lines) | Should -Be @('UDP 623 on 0.0.0.0 (process, PID 900)', 'TCP 16992 on 127.0.0.1, ::1 (LMS, PID 4242)', 'TCP 16993 on 127.0.0.1 (LMS, PID 4242)')
        Should -Invoke Get-NetTCPConnection -Times 1 -Exactly -ParameterFilter { $State -contains 'Listen' }
        $null = Get-PlAmtListeners
        Should -Invoke Get-NetTCPConnection -Times 1 -Exactly
        Should -Invoke Get-NetUDPEndpoint -Times 1 -Exactly
    }
}

Describe 'The per-user settings of every person signed in (1.29.0)' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeAll {
        $script:SavedTarget = $script:Pl.TargetUserSid
        $script:SavedAdmin = $script:Pl.IsAdmin
        $script:SavedJournal = $script:Pl.JournalPath
        $script:A = 'S-1-5-21-11-22-33-1002'
        $script:B = 'S-1-5-21-11-22-33-1004'
        $script:E = 'S-1-12-1-5-6-7-8'
        function Set-TestUser {
            <# The account Palisade runs as, and the console user when that is another account. #>
            param([string]$Running = 'S-1-5-21-11-22-33-1001', [string]$Target = $null)
            $script:Pl.TargetUserSid = $Target
            $script:PlUserFolders = $null
            $script:TestOs = [pscustomobject]@{
                ComputerName = 'TESTPC'; Build = 22631; Ubr = 6936; DisplayVersion = '23H2'; EditionId = 'Enterprise'; Family = 'Enterprise'   # LOCK-SHELLEXT ends with 23H2 (1.35.0)
                Caption = 'Test'; ProductType = 1; Arch = 'AMD64'; DomainJoined = $false; Domain = ''; EntraJoined = $false; MdmEnrolled = $false
                ConsoleUser = ''; CurrentUser = 'TESTPC\admin'; CurrentUserSid = $Running; RemoteDesktop = $false; RemotePS = $false
                IsAdmin = $true; PSVersion = '5.1'; PSEdition = 'Desktop'; LastBoot = $null; Release = $null; FactErrors = ''; IsVirtualMachine = $false
            }
        }
        function Set-TestStore {
            <# A stand-in registry: one value per path and name, under HKCU, HKLM and HKU alike. #>
            $script:Store = @{}
            Mock Get-PlRegState { $k = $Path + '|' + $Name; if ($script:Store.ContainsKey($k)) { $script:Store[$k] } else { [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null } } }
            Mock Set-PlRegState {
                $k = $Path + '|' + $Name
                if (-not [bool](Get-PlField $Desired 'Exists' $true)) { $script:Store[$k] = [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null }; return }
                $script:Store[$k] = [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = [string](Get-PlField $Desired 'Type'); Data = (Get-PlField $Desired 'Data') }
            }
        }
    }
    BeforeEach {
        Set-TestUser
        $script:Pl.IsAdmin = $true
        Mock Get-PlOsInfo { $script:TestOs }
        Mock Get-PlSidAccountName { 'TESTPC\u' + $Sid.Split('-')[-1] }
        Mock Get-PlRegSubKeyNames { @('.DEFAULT', 'S-1-5-18', 'S-1-5-21-11-22-33-1001', $script:A, ($script:A + '_Classes'), $script:B) } -ParameterFilter { $Path -eq 'HKU\' }
    }
    AfterAll {
        $script:Pl.TargetUserSid = $script:SavedTarget
        $script:Pl.IsAdmin = $script:SavedAdmin
        $script:Pl.JournalPath = $script:SavedJournal
        $script:PlUserFolders = $null
        Clear-PlCache
    }

    It 'tells the hive of a person from any other registry path' {
        $t = [pscustomobject]@{ kind = 'Registry'; path = 'HKCU\SOFTWARE\X'; name = 'V'; type = 'DWord'; rec = 1 }
        Get-PlUserTargetSid -Target $t | Should -BeExactly ''
        foreach ($p in @('HKU\S-1-5-18\SOFTWARE\X', 'HKU\.DEFAULT\SOFTWARE\X', ('HKU\' + $script:A + '_Classes\X'), 'HKLM\SOFTWARE\X', ('HKU\' + $script:A))) {
            Get-PlUserTargetSid -Target ([pscustomobject]@{ kind = 'Registry'; path = $p; name = 'V' }) | Should -BeExactly '' -Because $p
        }
        Get-PlUserTargetSid -Target ([pscustomobject]@{ kind = 'Service'; path = ('HKU\' + $script:A + '\X'); name = 'V' }) | Should -BeExactly ''
        Get-PlUserTargetSid -Target ([pscustomobject]@{ kind = 'Registry'; path = ('hkey_users\' + $script:E.ToLowerInvariant() + '\Software\X'); name = 'V' }) | Should -BeExactly $script:E
        Test-PlPersonSid -Sid $script:A | Should -BeTrue
        Test-PlPersonSid -Sid $script:E | Should -BeTrue
        foreach ($sid in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-80-1-2-3-4-5', ($script:A + '_Classes'), '.DEFAULT', '')) { Test-PlPersonSid -Sid $sid | Should -BeFalse -Because $sid }
        $c = New-PlUserTargetCopy -Target $t -Sid $script:B.ToLowerInvariant()
        [string]$c.path | Should -BeExactly ('HKU\' + $script:B + '\SOFTWARE\X')
        [string]$c.userSid | Should -BeExactly $script:B
        $c.rec | Should -Be 1
        [string]$t.path | Should -BeExactly 'HKCU\SOFTWARE\X'
        Get-PlUserTargetSid -Target $c | Should -BeExactly $script:B
        (Get-PlTargetKey $c) | Should -Not -Be (Get-PlTargetKey $t)
        (Get-PlTargetKey (Get-PlHkcuTwin -Target $c)) | Should -BeExactly (Get-PlTargetKey $t)
        Get-PlHkcuTwin -Target $t | Should -BeNullOrEmpty
        Get-PlTargetLabel $c | Should -BeExactly ('HKU\' + $script:B + '\SOFTWARE\X\V (settings of TESTPC\u1004)')
    }

    It 'counts as signed in the people Explorer runs as, whose hive is loaded, apart from the user read as HKCU' {
        Clear-PlCache
        Set-TestUser -Running 'S-1-5-18' -Target $script:A
        Mock Get-PlShellOwnerSids { @($script:A, $script:B.ToLowerInvariant(), $script:B, 'S-1-5-21-11-22-33-1009', 'S-1-5-18', 'S-1-5-90-0-2', '') }
        @(Get-PlOtherUserSids) | Should -Be @($script:B)
        Should -Invoke Get-PlShellOwnerSids -Times 1 -Exactly
        # Read once per scan
        @(Get-PlOtherUserSids) | Should -Be @($script:B)
        Should -Invoke Get-PlShellOwnerSids -Times 1 -Exactly
        # Run as SYSTEM with nobody at the console: everyone signed in
        Clear-PlCache
        Set-TestUser -Running 'S-1-5-18'
        @(Get-PlOtherUserSids) | Should -Be @($script:A, $script:B)
        # Run as one of them: the others
        Clear-PlCache
        Set-TestUser -Running $script:B
        @(Get-PlOtherUserSids) | Should -Be @($script:A)
        # Without elevation the hives of others cannot be opened
        Clear-PlCache
        $script:Pl.IsAdmin = $false
        @(Get-PlOtherUserSids).Count | Should -Be 0
        $script:Pl.IsAdmin = $true
        # The processes cannot be listed: nobody else, said once
        Clear-PlCache
        Mock Get-PlShellOwnerSids { throw 'WMI is broken' }
        Mock Write-PlLog { return }
        @(Get-PlOtherUserSids).Count | Should -Be 0
        @(Get-PlOtherUserSids).Count | Should -Be 0
        Should -Invoke Write-PlLog -Times 1 -Exactly -ParameterFilter { $Message -like 'The people signed in in other sessions could not be read: *' }
        Clear-PlCache
    }

    It 'judges a per-user setting for everyone signed in, and leaves it out of a reference snapshot' {
        Set-TestUser -Target $script:A
        Set-TestStore
        Mock Get-PlOtherUserSids { return @($script:B) }
        $chk = Get-PlCheckById 'LOCK-SHELLEXT'
        $ts = @(Get-PlCheckTargets -Check $chk)
        $ts.Count | Should -Be 2
        [string]$ts[0].path | Should -BeLike 'HKCU\*'
        [string]$ts[1].path | Should -BeExactly ('HKU\' + $script:B + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer')
        @(Get-PlCheckTargets -Check $chk -NoOtherUsers).Count | Should -Be 1
        # A check of the PC alone is not copied
        @(Get-PlCheckTargets -Check (Get-PlCheckById 'NET-LLMNR')).Count | Should -Be @(Get-PlList (Get-PlCheckById 'NET-LLMNR').targets).Count
        $script:Store['HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|EnforceShellExtensionSecurity'] = [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 1 }
        $script:Store[('HKU\' + $script:B + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|EnforceShellExtensionSecurity')] = [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 0 }
        $r = Invoke-PlCheck -Check $chk -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -BeExactly '1 of 2 settings compliant'
        @($r.Targets).Count | Should -Be 2
        $r.Targets[1].Location | Should -BeLike '*\EnforceShellExtensionSecurity (settings of TESTPC\u1004)'
        $r.Targets[1].Status | Should -Be 'Fail'
        $r.Targets[1].ToRec | Should -BeTrue
        # Both pass: the check passes
        $script:Store[('HKU\' + $script:B + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|EnforceShellExtensionSecurity')].Data = 1
        (Invoke-PlCheck -Check $chk -Inventory $null).Status | Should -Be 'Pass'
    }

    It 'judges the settings of the people signed in over Remote Desktop when run as SYSTEM with nobody at the console' {
        Set-TestUser -Running 'S-1-5-18'
        Set-TestStore
        Mock Get-PlOtherUserSids { return @($script:A, $script:B) }
        $chk = Get-PlCheckById 'LOCK-SHELLEXT'
        (Test-PlApplies -Check $chk).Applies | Should -BeTrue
        $ts = @(Get-PlCheckTargets -Check $chk)
        $ts.Count | Should -Be 2
        @($ts | ForEach-Object { Get-PlUserTargetSid -Target $_ }) | Should -Be @($script:A, $script:B)
        # A check with a setting of the PC: that one, and a copy of the per-user one for each of them; never SYSTEM's own
        $m = @(Get-PlCheckTargets -Check (Get-PlCheckById 'LOCK-RUNLIST'))
        $m.Count | Should -Be 3
        [string]$m[0].path | Should -BeLike 'HKLM\*'
        @($m | Where-Object { [string]$_.path -like 'HKCU\*' }).Count | Should -Be 0
        # Nobody signed in at all: as before
        Mock Get-PlOtherUserSids { return @() }
        (Test-PlApplies -Check $chk).Applies | Should -BeFalse
    }

    It 'plans, applies and journals the change of each person in their own hive, and restores it there' {
        Set-TestUser -Target $script:A
        Set-TestStore
        Mock Get-PlOtherUserSids { return @($script:B) }
        Mock Test-PlTrustedOwner { $true }
        $script:Pl.JournalPath = Join-Path $TestDrive ('all-' + [guid]::NewGuid().ToString('N') + '.jsonl')
        $plan = @(New-PlPlan -CheckIds @('LOCK-SHELLEXT') -Mode Recommended)
        $plan.Count | Should -Be 2
        $plan[1].Location | Should -BeLike '*(settings of TESTPC\u1004)'
        $plan[1].Note | Should -BeLike '*Per-user setting, applied to the settings of TESTPC\u1004, who is signed in in another session.*'
        $plan[0].Note | Should -BeLike '*Per-user setting, applied to the settings of TESTPC\u1002.*'
        (Invoke-PlPlan -Items $plan -Label 'all').Applied | Should -Be 2
        $script:Store[('HKU\' + $script:B + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|EnforceShellExtensionSecurity')].Data | Should -Be 1
        $script:Store['HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|EnforceShellExtensionSecurity'].Data | Should -Be 1
        $recs = @((Read-PlJournal -Path $script:Pl.JournalPath).Records)
        $recs.Count | Should -Be 2
        @($recs | ForEach-Object { [string]$_.Entry.userSid }) | Should -Be @($script:A, $script:B)
        [string]$recs[1].Entry.checkId | Should -BeExactly 'LOCK-SHELLEXT'
        # The catalog knows the copy, so a restore takes the definition from the catalog, not from the journal
        $a = Test-PlTargetAllowed -Target $recs[1].Entry.target
        $a.Allowed | Should -BeTrue
        $a.CheckId | Should -BeExactly 'LOCK-SHELLEXT'
        [string]$a.Target.path | Should -BeLike ('HKU\' + $script:B + '\*')
        Test-PlDriftSetting -Target $recs[1].Entry.target -Index (Get-PlCatalogTargetIndex) | Should -BeTrue
        # Restore: each into the hive it came from, with the warning that protection goes down
        $r = @(New-PlPlanFromJournal -Records $recs -Mode Restore)
        $r.Count | Should -Be 2
        @($r | Where-Object { $_.CanApply }).Count | Should -Be 2
        $r[1].Note | Should -BeLike 'LOWERS PROTECTION: LOCK-SHELLEXT passes now and would not afterwards.*'
        (Invoke-PlPlan -Items $r -Label 'undo').Applied | Should -Be 2
        $script:Store[('HKU\' + $script:B + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|EnforceShellExtensionSecurity')].Exists | Should -BeFalse
        # Signed out since: not written, and said why
        Mock Get-PlRegSubKeyNames { @('.DEFAULT', 'S-1-5-18', $script:A) } -ParameterFilter { $Path -eq 'HKU\' }
        $x = @(New-PlPlanFromJournal -Records $recs -Mode Restore | Where-Object { Get-PlUserTargetSid -Target $_.Target })
        $x.Count | Should -Be 1
        $x[0].CanApply | Should -BeFalse
        $x[0].Note | Should -BeExactly 'A per-user setting of TESTPC\u1004, who is not signed in on this PC now. Palisade changes it only while TESTPC\u1004 is signed in'
        # Signed in, but Palisade not elevated
        Mock Get-PlRegSubKeyNames { @('.DEFAULT', 'S-1-5-18', $script:A, $script:B) } -ParameterFilter { $Path -eq 'HKU\' }
        $script:Pl.IsAdmin = $false
        $y = @(New-PlPlanFromJournal -Records $recs -Mode Restore | Where-Object { Get-PlUserTargetSid -Target $_.Target })
        $y[0].CanApply | Should -BeFalse
        $y[0].Note | Should -BeExactly 'A per-user setting of TESTPC\u1004. Run Palisade elevated to change the settings of another person'
    }

    It 'restores a change made for the console user into their hive while they are signed in in another session' {
        Set-TestUser -Target $script:A
        Set-TestStore
        Mock Get-PlOtherUserSids { return @() }
        Mock Test-PlTrustedOwner { $true }
        $script:Pl.JournalPath = Join-Path $TestDrive ('move-' + [guid]::NewGuid().ToString('N') + '.jsonl')
        (Invoke-PlPlan -Items @(New-PlPlan -CheckIds @('LOCK-SHELLEXT') -Mode Recommended) -Label 'a').Applied | Should -Be 1
        $recs = @((Read-PlJournal -Path $script:Pl.JournalPath).Records)
        [string]$recs[0].Entry.userSid | Should -BeExactly $script:A
        # The next person at the console is B; A is still signed in, in another session
        Set-TestUser -Target $script:B
        $script:Store[('HKU\' + $script:A + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|EnforceShellExtensionSecurity')] = [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 1 }
        $r = @(New-PlPlanFromJournal -Records $recs -Mode Restore)
        $r.Count | Should -Be 1
        $r[0].CanApply | Should -BeTrue
        [string]$r[0].Target.path | Should -BeLike ('HKU\' + $script:A + '\*')
        $r[0].Location | Should -BeLike '*(settings of TESTPC\u1002)'
        (Invoke-PlPlan -Items $r -Label 'undo').Applied | Should -Be 1
        $script:Store[('HKU\' + $script:A + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|EnforceShellExtensionSecurity')].Exists | Should -BeFalse
        # Signed out: as in 1.28.0
        Mock Get-PlRegSubKeyNames { @('.DEFAULT', 'S-1-5-18', $script:B) } -ParameterFilter { $Path -eq 'HKU\' }
        $s = @(New-PlPlanFromJournal -Records $recs -Mode Restore)
        $s[0].CanApply | Should -BeFalse
        $s[0].Note | Should -BeLike 'A per-user setting of TESTPC\u1002. Palisade now reads and writes those of TESTPC\u1004. Restore it while*'
    }

    It 'compares a setting of another person in the drift check only while they are signed in' {
        Set-TestUser -Target $script:A
        Set-TestStore
        Mock Get-PlOtherUserSids { return @($script:B) }
        Mock Test-PlTrustedOwner { $true }
        $script:Pl.JournalPath = Join-Path $TestDrive ('drift-' + [guid]::NewGuid().ToString('N') + '.jsonl')
        # The journal records the account that ran Palisade; the drift check compares its HKCU entries only when that is the same.
        $script:TestOs.CurrentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        (Invoke-PlPlan -Items @(New-PlPlan -CheckIds @('LOCK-SHELLEXT') -Mode Recommended) -Label 'a').Applied | Should -Be 2
        $d = Get-PlCheckById 'PERS-DRIFT'
        (Test-PlJournalDrift -Check $d -Inventory $null).Status | Should -Be 'Pass'
        $script:Store[('HKU\' + $script:B + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|EnforceShellExtensionSecurity')].Data = 0
        $f = Test-PlJournalDrift -Check $d -Inventory $null
        $f.Status | Should -Be 'Fail'
        $f.Detail | Should -BeLike '*(settings of TESTPC\u1004)*'
        Mock Get-PlRegSubKeyNames { @('.DEFAULT', 'S-1-5-18', $script:A) } -ParameterFilter { $Path -eq 'HKU\' }
        $g = Test-PlJournalDrift -Check $d -Inventory $null
        $g.Status | Should -Be 'Pass'
        $g.Detail | Should -BeLike '*1 per-user setting(s) of another user not compared.*'
    }

    It 'never creates the hive of a person who is not signed in' {
        $sid = 'S-1-5-21-0-0-0-' + (Get-Random -Minimum 100000 -Maximum 999999)
        { Open-PlRegKey -Path ('HKU\' + $sid + '\Software\Palisade-test') -Create } | Should -Throw ('HKU\' + $sid + ' is not loaded: the person it belongs to is not signed in now.')
    }

    It 'reads the account of every Explorer on this PC, this one included' {
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value.ToUpperInvariant()
        $o = @(Get-PlShellOwnerSids)
        # Started as another account than the one signed in, this account has no Explorer: it may not open that one.
        $mine = @(Get-Process -Name explorer -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq (Get-Process -Id $PID).SessionId } | Where-Object { try { [int64]$_.Handle -ne 0 } catch { $false } })
        if ($mine.Count -eq 0) { Set-ItResult -Skipped -Because 'no Explorer of this account runs in this session'; return }
        $o | Should -Contain $me
    }
}

Describe 'The root store of the console user, read from their hive (1.28.0)' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeAll {
        # A certificate made in memory, never put in a store.
        $rsa = [System.Security.Cryptography.RSA]::Create(2048)
        $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest -ArgumentList @('CN=Palisade test root', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $script:TestCert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1))
        function New-TestBlob {
            <# Properties as Windows writes them: id, reserved 1, length, data. #>
            param([object[]]$Props)
            $ms = New-Object System.IO.MemoryStream
            foreach ($p in $Props) {
                $d = [byte[]]$p[1]
                foreach ($n in @([uint32]$p[0], [uint32]1, [uint32]$d.Length)) { $b = [BitConverter]::GetBytes($n); $ms.Write($b, 0, 4) }
                $ms.Write($d, 0, $d.Length)
            }
            return , $ms.ToArray()
        }
    }
    It 'takes the certificate from property 32 of the blob, after the properties before it' {
        $der = $script:TestCert.RawData
        $blob = New-TestBlob -Props @(@(3, [byte[]](1..20)), @(15, [byte[]](1..16)), @(32, $der))
        $c = ConvertFrom-PlCertBlob -Blob $blob
        $c.Thumbprint | Should -BeExactly $script:TestCert.Thumbprint
        $c.Subject | Should -BeExactly 'CN=Palisade test root'
    }
    It 'returns nothing for a blob without a certificate, a cut one, or none' {
        ConvertFrom-PlCertBlob -Blob (New-TestBlob -Props (, @(3, [byte[]](1..20)))) | Should -BeNullOrEmpty
        $cut = New-TestBlob -Props (, @(32, $script:TestCert.RawData))
        ConvertFrom-PlCertBlob -Blob ([byte[]]$cut[0..($cut.Length - 10)]) | Should -BeNullOrEmpty
        ConvertFrom-PlCertBlob -Blob ([byte[]](New-TestBlob -Props (, @(32, [byte[]](1..40))))) | Should -BeNullOrEmpty
        ConvertFrom-PlCertBlob -Blob $null | Should -BeNullOrEmpty
    }
    It 'reads every certificate of the store under its key, and says which blob held none' {
        $script:Blobs = @{ 'AAAA' = (New-TestBlob -Props (, @(32, $script:TestCert.RawData))); 'BBBB' = (New-TestBlob -Props (, @(3, [byte[]](1..20)))) }
        $k = 'HKCU\Software\Microsoft\SystemCertificates\Root\Certificates'
        Mock Get-PlRegSubKeyNames { @('AAAA', 'BBBB') } -ParameterFilter { $Path -eq 'HKCU\Software\Microsoft\SystemCertificates\Root\Certificates' }
        Mock Get-PlRegValue { $script:Blobs[$Path.Split('\')[-1]] } -ParameterFilter { $Name -eq 'Blob' }
        Mock Write-PlLog { return }
        $c = @(Get-PlRegCertificates -Path $k)
        $c.Count | Should -Be 1
        $c[0].Thumbprint | Should -BeExactly $script:TestCert.Thumbprint
        Should -Invoke Write-PlLog -Times 1 -Exactly -ParameterFilter { $Message -like '*\BBBB: no certificate could be read from its Blob value' }
    }
}

Describe 'ACCT-PWREQ sets the password-required flag of each enabled local account (1.31.0)' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeEach {
        Clear-PlCache
        Mock Write-PlLog { return }
        $script:PwUsers = @(
            [pscustomobject]@{ Name = 'kim'; SID = 'S-1-5-21-11-22-33-1002'; Disabled = $false; PasswordRequired = $true },
            [pscustomobject]@{ Name = 'alex'; SID = 'S-1-5-21-11-22-33-1001'; Disabled = $false; PasswordRequired = $false },
            [pscustomobject]@{ Name = 'Guest'; SID = 'S-1-5-21-11-22-33-501'; Disabled = $true; PasswordRequired = $false })
        Mock Get-PlLocalUserTable { $script:PwUsers }
    }
    AfterAll { Clear-PlCache }
    It 'lists one target per enabled account, by RID, and leaves disabled accounts out' {
        $ts = @(Get-PlCheckTargets -Check (Get-PlCheckById 'ACCT-PWREQ'))
        $ts.Count | Should -Be 2
        @($ts | ForEach-Object { $_.rid }) | Should -Be @(1001, 1002)
        Get-PlTargetKey $ts[0] | Should -BeExactly 'LocalUser|1001|PASSWORDREQUIRED'
        Get-PlTargetLabel $ts[0] | Should -BeExactly 'Password required, local account alex'
    }
    It 'fails for the account without the flag, names it, and offers to set it' {
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'ACCT-PWREQ') -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -BeExactly '1 of 2 settings compliant'
        $r.CanHarden | Should -BeTrue
        $r.Detail.Contains('[Fail] Password required, local account alex: Not required (alex)') | Should -BeTrue -Because $r.Detail
        $r.Detail.Contains('[Pass] Password required, local account kim: Required (kim)') | Should -BeTrue -Because $r.Detail
        $rows = @($r.Targets)
        $rows[0].Recommended | Should -BeExactly 'Required'
        [bool]$rows[0].ToRec | Should -BeTrue
        [bool]$rows[1].ToRec | Should -BeFalse
    }
    It 'passes once every enabled account requires a password' {
        $script:PwUsers[1].PasswordRequired = $true
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'ACCT-PWREQ') -Inventory $null
        $r.Status | Should -Be 'Pass'
    }
    It 'writes the flag with net user /passwordreq and still enables and disables accounts with /active' {
        $script:NetArgs = $null
        Mock Get-PlSystemTool { 'C:\Windows\System32\net.exe' }
        Mock Invoke-PlNative { $script:NetArgs = $Arguments; [pscustomobject]@{ ExitCode = 0; Output = @() } }
        Set-PlLocalUserState -Rid 1001 -Prop 'PasswordRequired' -Desired ([pscustomobject]@{ Exists = $true; PasswordRequired = $true })
        $script:NetArgs | Should -Be @('user', 'alex', '/passwordreq:yes')
        Set-PlLocalUserState -Rid 1001 -Prop 'PasswordRequired' -Desired ([pscustomobject]@{ Exists = $true; PasswordRequired = $false })
        $script:NetArgs | Should -Be @('user', 'alex', '/passwordreq:no')
        Set-PlLocalUserState -Rid 1001 -Desired ([pscustomobject]@{ Exists = $true; Enabled = $false })
        $script:NetArgs | Should -Be @('user', 'alex', '/active:no')
        { Set-PlLocalUserState -Rid 1001 -Prop 'FullName' -Desired ([pscustomobject]@{ Exists = $true }) } | Should -Throw "*Unknown local account setting 'FullName'*"
    }
    It 'lets a journal entry set the flag of an existing account back, rebuilt from its RID alone' {
        $a = Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'LocalUser'; rid = '1001'; prop = 'PasswordRequired'; account = 'someone else'; readonly = $false; reversible = $true })
        $a.Allowed | Should -BeTrue
        $a.CheckId | Should -BeExactly 'ACCT-PWREQ'
        $a.Target.account | Should -BeExactly 'alex'
        @($a.Target.PSObject.Properties.Name) | Should -Be @('kind', 'rid', 'prop', 'account', 'rec', 'def', 'cmp')
        (Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'LocalUser'; rid = '4242'; prop = 'PasswordRequired' })).Allowed | Should -BeFalse
        (Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'LocalUser'; rid = '12'; prop = 'PasswordRequired' })).Allowed | Should -BeFalse
        (Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'LocalUser'; rid = 'x'; prop = 'PasswordRequired' })).Allowed | Should -BeFalse
        (Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'LocalUser'; rid = '1001' })).Allowed | Should -BeFalse -Because 'enabling or disabling an account stays limited to the catalog'
    }
    It 'says that clearing the flag lowers protection, and gives no lock-out warning for the signed-in account' {
        $t = @(Get-PlCheckTargets -Check (Get-PlCheckById 'ACCT-PWREQ'))[1]
        $before = [pscustomobject]@{ Exists = $true; Enabled = $true; Name = 'kim'; Sid = 'S-1-5-21-11-22-33-1002'; PasswordRequired = $true }
        Get-PlWeakeningNote -Target $t -Before $before -Desired ([pscustomobject]@{ Exists = $true; PasswordRequired = $false }) | Should -BeExactly 'ACCT-PWREQ passes now and would not afterwards.'
        Get-PlWeakeningNote -Target $t -Before $before -Desired ([pscustomobject]@{ Exists = $true; PasswordRequired = $true }) | Should -BeExactly ''
        Mock Get-PlOsInfo { [pscustomobject]@{ CurrentUserSid = 'S-1-5-21-11-22-33-1002'; RemoteDesktop = $false; RemotePS = $false } }
        Get-PlPlanGuard -Target $t -Desired ([pscustomobject]@{ Exists = $true; PasswordRequired = $true }) | Should -BeExactly ''
    }
    It 'plans, applies and journals the change of each account, and restores it from the journal' {
        Mock Test-PlTrustedOwner { $true }
        Mock Set-PlLocalUserState {
            foreach ($u in $script:PwUsers) { if ([string]$u.SID -like ('*-' + $Rid)) { $u.PasswordRequired = (ConvertTo-PlBool (Get-PlField $Desired 'PasswordRequired')) } }
        }
        $savedJournal = $script:Pl.JournalPath; $savedAdmin = $script:Pl.IsAdmin
        $script:Pl.JournalPath = Join-Path $TestDrive ('pwreq-' + [guid]::NewGuid().ToString('N') + '.jsonl')
        $script:Pl.IsAdmin = $true
        try {
            $plan = @(New-PlPlan -CheckIds @('ACCT-PWREQ') -Mode Recommended)
            $plan.Count | Should -Be 1 -Because 'kim requires a password already'
            $plan[0].Location | Should -BeExactly 'Password required, local account alex'
            [bool]$plan[0].Include | Should -BeTrue
            $sum = Invoke-PlPlan -Items $plan -Label 'pwreq'
            $sum.Applied | Should -Be 1
            $sum.NotEffective | Should -Be 0
            $script:PwUsers[1].PasswordRequired | Should -BeTrue
            $recs = @((Read-PlJournal -Path $script:Pl.JournalPath).Records)
            $recs.Count | Should -Be 1
            [string]$recs[0].Entry.checkId | Should -BeExactly 'ACCT-PWREQ'
            $r = @(New-PlPlanFromJournal -Records $recs -Mode Restore)
            $r.Count | Should -Be 1
            [bool]$r[0].CanApply | Should -BeTrue
            $r[0].Note | Should -BeLike 'LOWERS PROTECTION: ACCT-PWREQ passes now and would not afterwards.*'
            (Invoke-PlPlan -Items $r -Label 'undo').Applied | Should -Be 1
            $script:PwUsers[1].PasswordRequired | Should -BeFalse
            $script:PwUsers[0].PasswordRequired | Should -BeTrue -Because 'the other account was not changed'
        }
        finally { $script:Pl.JournalPath = $savedJournal; $script:Pl.IsAdmin = $savedAdmin }
    }
}

Describe 'Checks judge what Windows really does (1.33.0)' {
    BeforeAll {
        $script:SavedOs = $script:Pl.Os
        function Set-TestOs {
            param([int]$Build = 26100, [int]$Ubr = 4946, [string]$Family = 'Pro')
            $script:TruthOs = [pscustomobject]@{ Build = $Build; Ubr = $Ubr; Family = $Family; EditionId = $Family; DomainJoined = $false; EntraJoined = $false; MdmEnrolled = $false; FactErrors = ''; IsAdmin = $true; ProductType = 1; IsVirtualMachine = $false }
        }
    }
    BeforeEach {
        Clear-PlCache
        $script:Pl.IsAdmin = $true
        Mock Write-PlLog { return }
        Set-TestOs
        Mock Get-PlOsInfo { $script:TruthOs }
        # 'path|name' or the name alone -> data; what is not listed is not set. Text is REG_SZ, a number REG_DWORD.
        $script:TruthReg = @{}
        Mock Get-PlRegState {
            $v = $null
            if ($script:TruthReg.ContainsKey($Path + '|' + $Name)) { $v = $script:TruthReg[$Path + '|' + $Name] }
            elseif ($script:TruthReg.ContainsKey($Name)) { $v = $script:TruthReg[$Name] }
            if ($null -eq $v) { return [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null } }
            [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = $(if ($v -is [string]) { 'String' } else { 'DWord' }); Data = $v }
        }
    }
    AfterAll { $script:Pl.Os = $script:SavedOs; Clear-PlCache }

    It 'AV-EXCL does not call hidden exclusions none: <Case>' -TestCases @(
        @{ Case = 'hidden, nothing else'; Asr = $null; Hidden = $true; Status = 'Warn'; Current = 'Not checked: the exclusions are hidden from administrators' }
        @{ Case = 'hidden, and a broad one that is shown'; Asr = 'C:\*'; Hidden = $true; Status = 'Fail'; Current = '1 exclusion(s)' }
        @{ Case = 'shown, none'; Asr = $null; Hidden = $false; Status = 'Pass'; Current = 'No exclusions' }
    ) {
        param($Case, $Asr, $Hidden, $Status, $Current)
        $x = $null; if ($Hidden) { $x = @('N/A: Administrators are not allowed to view exclusions') }
        $script:TruthMp = [pscustomobject]@{ ExclusionPath = $x; ExclusionExtension = $x; ExclusionProcess = $x; ExclusionIpAddress = $x; AttackSurfaceReductionOnlyExclusions = $Asr }
        Mock Get-PlMpPreference { $script:TruthMp }
        $r = Test-PlDefenderExclusions -Check (Get-PlCheckById 'AV-EXCL') -Inventory $null
        $r.Status | Should -Be $Status
        $r.Current | Should -BeExactly $Current
        if ($Hidden) { $r.Detail | Should -Match 'MpCmdRun\.exe -CheckExclusion' }
    }

    It 'PLAT-SBCERT goes by UEFICA2023Status, not by the value kept for reference: <Case>' -TestCases @(
        @{ Case = 'Updated, nothing else'; State = 'Updated'; Err = $null; Capable = $null; Status = 'Pass' }
        @{ Case = 'Updated, capable 1'; State = 'Updated'; Err = 0; Capable = 1; Status = 'Pass' }
        @{ Case = 'Updated, capable 2'; State = 'Updated'; Err = 0; Capable = 2; Status = 'Pass' }
        @{ Case = 'Updated, with an error'; State = 'Updated'; Err = 5; Capable = 2; Status = 'Fail' }
        @{ Case = 'in progress'; State = 'InProgress'; Err = 0; Capable = 1; Status = 'Warn' }
        @{ Case = 'no status, capable 2'; State = $null; Err = $null; Capable = 2; Status = 'Warn' }
        @{ Case = 'not started'; State = 'NotStarted'; Err = 0; Capable = 0; Status = 'Fail' }
    ) {
        param($Case, $State, $Err, $Capable, $Status)
        $script:TruthSb = @{ UEFISecureBootEnabled = 1; UEFICA2023Status = $State; UEFICA2023Error = $Err; WindowsUEFICA2023Capable = $Capable }
        Mock Get-PlRegValue { $v = $script:TruthSb[$Name]; if ($null -eq $v) { return $Default }; $v }
        (Test-PlSecureBootCerts -Check (Get-PlCheckById 'PLAT-SBCERT') -Inventory $null).Status | Should -Be $Status
    }

    It 'passes a protection that runs without its value, and only then: <Id>, <Case>' -TestCases @(
        @{ Id = 'PLAT-HVCI'; Case = 'not set, running'; Reg = @{}; Runs = $true; Status = 'Pass' }
        @{ Id = 'PLAT-HVCI'; Case = 'set by the maker of the PC without the VBS value, running'; Reg = @{ Enabled = 1 }; Runs = $true; Status = 'Pass' }
        @{ Id = 'PLAT-HVCI'; Case = 'not set, not running'; Reg = @{}; Runs = $false; Status = 'NotPass' }
        @{ Id = 'PLAT-HVCI'; Case = 'switched off, running until the restart'; Reg = @{ Enabled = 0 }; Runs = $true; Status = 'NotPass' }
        @{ Id = 'CRED-LSAPPL'; Case = 'not set, running'; Reg = @{}; Runs = $true; Status = 'Pass' }
        @{ Id = 'CRED-LSAPPL'; Case = 'not set, not running'; Reg = @{}; Runs = $false; Status = 'NotPass' }
        @{ Id = 'CRED-LSAPPL'; Case = 'switched off, running until the restart'; Reg = @{ RunAsPPL = 0 }; Runs = $true; Status = 'NotPass' }
    ) {
        param($Id, $Case, $Reg, $Runs, $Status)
        $script:TruthReg = $Reg
        $script:TruthRuns = $Runs
        Mock Get-PlDeviceGuard { [pscustomobject]@{ SecurityServicesRunning = @(if ($script:TruthRuns) { 2 }); VirtualizationBasedSecurityStatus = 2 } }
        Mock Get-PlLsaPplRuntime { if ($script:TruthRuns) { return @{ Status = 'Pass'; Detail = 'LSASS runs as a protected process.' } }; @{ Status = 'Fail'; Detail = 'LSASS does not run as a protected process.' } }
        $r = Invoke-PlCheck -Check (Get-PlCheckById $Id) -Inventory $null
        if ($Status -eq 'NotPass') { $r.Status | Should -BeIn @('Warn', 'Fail') } else { $r.Status | Should -Be $Status; $r.Detail | Should -Match 'or the maker of the PC or a policy did' }
    }

    It 'judges the Defender settings when Defender is the one that runs: mode <Mode>, another antivirus <Other>' -TestCases @(
        @{ Mode = 'Normal'; Other = 'Norton 360'; Applies = $true }
        @{ Mode = 'Normal'; Other = $null; Applies = $true }
        @{ Mode = 'Passive Mode'; Other = 'Norton 360'; Applies = $false }
        @{ Mode = 'Passive Mode'; Other = $null; Applies = $false }
        @{ Mode = 'throw'; Other = 'Norton 360'; Applies = $false }
        @{ Mode = 'throw'; Other = $null; Applies = $true }
    ) {
        param($Mode, $Other, $Applies)
        $script:TruthMode = $Mode; $script:TruthAv = $Other
        Mock Get-PlThirdPartyAv { $script:TruthAv }
        Mock Get-PlMissingMpPrefs { @() }
        Mock Get-PlMpStatus { if ($script:TruthMode -eq 'throw') { throw 'The service cannot be started' }; [pscustomobject]@{ AMRunningMode = $script:TruthMode } }
        (Test-PlApplies -Check (Get-PlCheckById 'AV-RTP')).Applies | Should -Be $Applies
    }

    It 'passes a value the vendor describes as at least as strict as the baseline: <Id> <Value>' -TestCases @(
        @{ Id = 'MSB-11044'; Value = '1'; Status = 'Pass' }
        @{ Id = 'MSB-11044'; Value = '2'; Status = 'Pass' }
        @{ Id = 'MSB-11044'; Value = '0'; Status = 'NotPass' }
        @{ Id = 'MSB-10697'; Value = 2; Status = 'Pass' }
        @{ Id = 'MSB-10697'; Value = 0; Status = 'NotPass' }
        @{ Id = 'MSB-10675'; Value = 3; Status = 'Pass' }
        @{ Id = 'MSB-10675'; Value = 0; Status = 'NotPass' }
        @{ Id = 'MSB-10667'; Value = 0; Status = 'Pass' }
        @{ Id = 'MSB-10667'; Value = 2; Status = 'NotPass' }
        @{ Id = 'MSB-10664'; Value = 1; Status = 'Pass' }
        @{ Id = 'MSB-10209'; Value = '2'; Status = 'Pass' }
        @{ Id = 'MSB-10209'; Value = '0'; Status = 'NotPass' }
        @{ Id = 'MSB-10717'; Value = 5000; Status = 'Pass' }
        @{ Id = 'MSB-10717'; Value = 1000; Status = 'NotPass' }
        @{ Id = 'MSB-10759'; Value = 1; Status = 'Pass' }
        @{ Id = 'MSB-10680'; Value = 1; Status = 'Pass' }
        @{ Id = 'MSB-10680'; Value = 8; Status = 'Pass' }
        @{ Id = 'MSB-10680'; Value = 7; Status = 'NotPass' }
    ) {
        param($Id, $Value, $Status)
        $t = @((Get-PlCheckById $Id).targets)[0]
        $s = Test-PlTargetPass -Target $t -State ([pscustomobject]@{ Exists = $true; KeyExists = $true; Type = $(if ($Value -is [string]) { 'String' } else { 'DWord' }); Data = $Value })
        if ($Status -eq 'NotPass') { $s | Should -Not -Be 'Pass' } else { $s | Should -Be 'Pass' }
    }

    It 'EXEC-SMARTSCREEN counts the switch in Windows Security while no policy is set: policy <Policy>, switch <Switch>' -TestCases @(
        @{ Policy = $null; Switch = 'Off'; Status = 'NotPass' }
        @{ Policy = $null; Switch = 'Warn'; Status = 'Pass' }
        @{ Policy = $null; Switch = $null; Status = 'Pass' }
        @{ Policy = 1; Switch = 'Off'; Status = 'Pass' }
        @{ Policy = 0; Switch = 'Warn'; Status = 'NotPass' }
    ) {
        param($Policy, $Switch, $Status)
        $script:TruthReg = @{ EnableSmartScreen = $Policy; SmartScreenEnabled = $Switch }
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'EXEC-SMARTSCREEN') -Inventory $null
        if ($Status -eq 'NotPass') { $r.Status | Should -BeIn @('Warn', 'Fail') } else { $r.Status | Should -Be $Status }
    }

    It 'NET-SMBGUEST counts the setting of the SMB client while no policy is set: policy <Policy>, client <Client>' -TestCases @(
        @{ Policy = $null; Client = $true; Family = 'Pro'; Status = 'NotPass' }
        @{ Policy = $null; Client = $false; Family = 'Pro'; Status = 'Pass' }
        @{ Policy = $null; Client = 'throw'; Family = 'Pro'; Status = 'Pass' }
        @{ Policy = $null; Client = $true; Family = 'Home'; Status = 'NotPass' }
        @{ Policy = 0; Client = $true; Family = 'Pro'; Status = 'Pass' }
        @{ Policy = 1; Client = $false; Family = 'Pro'; Status = 'NotPass' }
    ) {
        param($Policy, $Client, $Family, $Status)
        Set-TestOs -Family $Family
        $script:TruthReg = @{ AllowInsecureGuestAuth = $Policy }
        $script:TruthSmb = $Client
        Mock Get-PlSmbState { if ([string]$script:TruthSmb -eq 'throw') { throw 'The service is stopped' }; [pscustomobject]@{ Exists = $true; Value = $script:TruthSmb } }
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'NET-SMBGUEST') -Inventory $null
        if ($Status -eq 'NotPass') { $r.Status | Should -BeIn @('Warn', 'Fail') } else { $r.Status | Should -Be $Status }
    }

    It 'AV-CFA passes only the mode that protects the folders: <Value>' -TestCases @(
        @{ Value = 0; Status = 'NotPass' }, @{ Value = 1; Status = 'Pass' }, @{ Value = 2; Status = 'NotPass' }, @{ Value = 3; Status = 'NotPass' }, @{ Value = 4; Status = 'NotPass' }
    ) {
        param($Value, $Status)
        $t = @((Get-PlCheckById 'AV-CFA').targets)[0]
        $s = Test-PlTargetPass -Target $t -State ([pscustomobject]@{ Exists = $true; Value = $Value })
        if ($Status -eq 'NotPass') { $s | Should -Not -Be 'Pass' } else { $s | Should -Be 'Pass' }
    }

    It 'reads values of Windows as their pages state: <Id> <Name> <Value> on <Build>.<Ubr> is <Status>' -TestCases @(
        @{ Id = 'UPD-POLICY'; Name = 'AUOptions'; Value = 1; Build = 26100; Ubr = 4946; Status = 'NotPass' }
        @{ Id = 'UPD-POLICY'; Name = 'AUOptions'; Value = 2; Build = 26100; Ubr = 4946; Status = 'Pass' }
        @{ Id = 'UPD-POLICY'; Name = 'AUOptions'; Value = 4; Build = 26100; Ubr = 4946; Status = 'Pass' }
        @{ Id = 'UPD-POLICY'; Name = 'AUOptions'; Value = $null; Build = 26100; Ubr = 4946; Status = 'Pass' }
        @{ Id = 'NET-NTLMV1SSO'; Name = 'BlockNtlmv1SSO'; Value = $null; Build = 26200; Ubr = 9710; Status = 'Warn' }
        @{ Id = 'NET-NTLMV1SSO'; Name = 'BlockNtlmv1SSO'; Value = $null; Build = 26200; Ubr = 9711; Status = 'Pass' }
        @{ Id = 'NET-NTLMV1SSO'; Name = 'BlockNtlmv1SSO'; Value = 0; Build = 26200; Ubr = 9711; Status = 'NotPass' }
        @{ Id = 'NET-NTLMSIGN'; Name = 'ClientAllowUnsignedNtlm'; Value = $null; Build = 26200; Ubr = 9973; Status = 'N/A' }
        @{ Id = 'NET-NTLMSIGN'; Name = 'ClientAllowUnsignedNtlm'; Value = $null; Build = 26200; Ubr = 9974; Status = 'Pass' }
        @{ Id = 'NET-NTLMSIGN'; Name = 'ClientAllowUnsignedNtlm'; Value = 0; Build = 19045; Ubr = 7846; Status = 'Pass' }
        @{ Id = 'NET-NTLMSIGN'; Name = 'ClientAllowUnsignedNtlm'; Value = 1; Build = 19045; Ubr = 7846; Status = 'NotPass' }
        @{ Id = 'NET-NTLMSIGNSRV'; Name = 'ServerRequireNtlmSign'; Value = $null; Build = 28000; Ubr = 3501; Status = 'NotPass' }
        @{ Id = 'NET-NTLMSIGNSRV'; Name = 'ServerRequireNtlmSign'; Value = 1; Build = 28000; Ubr = 3501; Status = 'Pass' }
        @{ Id = 'NET-NTLMSIGNSRV'; Name = 'ServerRequireNtlmSign'; Value = 1; Build = 28000; Ubr = 3500; Status = 'N/A' }
        @{ Id = 'PLAT-REFSREMOVABLE'; Name = 'HKLM\SYSTEM\CurrentControlSet\Control\FileSystem|RefsRemovableDeviceMountPolicy'; Value = $null; Build = 26100; Ubr = 9711; Status = 'Info' }
        @{ Id = 'PLAT-REFSREMOVABLE'; Name = 'HKLM\SYSTEM\CurrentControlSet\Control\FileSystem|RefsRemovableDeviceMountPolicy'; Value = 2; Build = 26100; Ubr = 9711; Status = 'Pass' }
        @{ Id = 'PLAT-REFSREMOVABLE'; Name = 'HKLM\SYSTEM\CurrentControlSet\Control\FileSystem|RefsRemovableDeviceMountPolicy'; Value = 1; Build = 26100; Ubr = 9711; Status = 'NotPass' }
        @{ Id = 'PLAT-REFSREMOVABLE'; Name = 'HKLM\SYSTEM\CurrentControlSet\Policies|RefsRemovableDeviceMountPolicy'; Value = 2; Build = 26100; Ubr = 9711; Status = 'Pass' }
        @{ Id = 'PLAT-REFSREMOVABLE'; Name = 'HKLM\SYSTEM\CurrentControlSet\Policies|RefsRemovableDeviceMountPolicy'; Value = 0; Build = 26100; Ubr = 9711; Status = 'NotPass' }
        @{ Id = 'PLAT-REFSREMOVABLE'; Name = 'HKLM\SYSTEM\CurrentControlSet\Control\FileSystem|RefsRemovableDeviceMountPolicy'; Value = 2; Build = 22621; Ubr = 6060; Status = 'N/A' }
        @{ Id = 'PERS-USERTOOLS'; Name = 'DisableTaskMgr'; Value = $null; Build = 26100; Ubr = 4946; Status = 'Pass' }
        @{ Id = 'PERS-USERTOOLS'; Name = 'DisableTaskMgr'; Value = 0; Build = 26100; Ubr = 4946; Status = 'Pass' }
        @{ Id = 'PERS-USERTOOLS'; Name = 'DisableTaskMgr'; Value = 1; Build = 26100; Ubr = 4946; Status = 'NotPass' }
        @{ Id = 'PERS-USERTOOLS'; Name = 'DisableRegistryTools'; Value = 2; Build = 26100; Ubr = 4946; Status = 'NotPass' }
    ) {
        param($Id, $Name, $Value, $Build, $Ubr, $Status)
        Set-TestOs -Build $Build -Ubr $Ubr
        $script:TruthReg = @{ $Name = $Value }
        $r = Invoke-PlCheck -Check (Get-PlCheckById $Id) -Inventory $null
        if ($Status -eq 'NotPass') { $r.Status | Should -BeIn @('Warn', 'Fail') } else { $r.Status | Should -Be $Status }
        @((Get-PlCheckById $Id).refs) | Should -Not -BeNullOrEmpty
    }

    It 'AV-PRIMARY does not take a product without a program of its own for an antivirus: <Case>' -TestCases @(
        @{ Case = 'a signed program of its maker'; File = 'C:\Program Files\Norton\nav.exe'; Origin = 'ThirdParty'; Status = 'Pass'; Match = '' }
        @{ Case = 'signed by Microsoft for its maker'; File = 'C:\Program Files\Norton\nav.exe'; Origin = 'Microsoft'; Status = 'Pass'; Match = '' }
        @{ Case = 'signed as Windows, in the folder of its maker'; File = 'C:\Program Files\Norton\nav.exe'; Origin = 'Windows'; Status = 'Pass'; Match = '' }
        @{ Case = 'the file is not there'; File = '%ProgramFiles%\Gone\av.exe'; Origin = 'Missing'; Status = 'Warn'; Match = 'its program is not there' }
        @{ Case = 'not signed'; File = 'C:\Users\Public\av.exe'; Origin = 'Unsigned'; Status = 'Warn'; Match = 'its program is not signed' }
        @{ Case = 'a program of Windows'; File = 'C:\Windows\System32\Taskmgr.exe'; Origin = 'Windows'; Status = 'Warn'; Match = 'its program is part of Windows' }
        @{ Case = 'could not be verified'; File = 'C:\Program Files\Norton\nav.exe'; Origin = 'Unknown'; Status = 'Pass'; Match = '' }
        @{ Case = 'names no path'; File = 'nav.exe'; Origin = 'Missing'; Status = 'Pass'; Match = '' }
    ) {
        param($Case, $File, $Origin, $Status, $Match)
        $script:TruthOrigin = $Origin
        $script:TruthProds = @([pscustomobject]@{ displayName = 'Norton 360'; productState = 0x061000; pathToSignedProductExe = $File },
            [pscustomobject]@{ displayName = 'Windows Defender'; productState = 0x060100; pathToSignedProductExe = 'windowsdefender://' })
        Mock Get-CimInstance { $script:TruthProds }
        Mock Expand-PlEnv { $Text -replace '%ProgramFiles%', 'C:\Program Files' }
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = $script:TruthOrigin; Signer = ''; Status = ''; Company = '' } }
        $r = Test-PlAvProducts -Check (Get-PlCheckById 'AV-PRIMARY') -Inventory $null
        $r.Status | Should -Be $Status
        if ($Match) { $r.Detail | Should -Match ('Norton 360: ' + $Match) }
    }
    It 'AV-PRIMARY does not ask a product that is off, nor Microsoft Defender, for its program' {
        Mock Get-CimInstance { [pscustomobject]@{ displayName = 'Old AV'; productState = 0x060100; pathToSignedProductExe = 'C:\Gone\av.exe' }; [pscustomobject]@{ displayName = 'Windows Defender'; productState = 0x061100; pathToSignedProductExe = 'windowsdefender://' } }
        Mock Get-PlSignatureInfo { throw 'not asked' }
        (Test-PlAvProducts -Check (Get-PlCheckById 'AV-PRIMARY') -Inventory $null).Status | Should -Be 'Pass'
    }
}

Describe 'AV-DEFACTIVE: another antivirus in place of Microsoft Defender (1.31.0)' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeEach {
        Clear-PlCache
        Mock Write-PlLog { return }
        # productState: the second byte 0x10 or 0x11 is on, 0x01 off (as AV-PRIMARY reads it).
        $script:AvProds = @([pscustomobject]@{ displayName = 'Windows Defender'; productState = 0x061100 })
        $script:AvMode = 'Normal'
        Mock Get-CimInstance { $script:AvProds } -ParameterFilter { $Namespace -eq 'root/SecurityCenter2' }
        Mock Get-PlMpStatus { if ($script:AvMode -eq 'throw') { throw 'The service cannot be started' }; [pscustomobject]@{ AMRunningMode = $script:AvMode } }
    }
    AfterAll { Clear-PlCache }
    It 'passes while Defender is active' {
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'AV-DEFACTIVE') -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.Current | Should -BeExactly 'Microsoft Defender Antivirus is active (running mode Normal)'
    }
    It 'passes while Defender is active, and names another antivirus that is also on' {
        $script:AvProds += [pscustomobject]@{ displayName = 'Norton 360'; productState = 0x061000 }
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'AV-DEFACTIVE') -Inventory $null
        $r.Status | Should -Be 'Pass'
        $r.Current | Should -BeLike '*; also registered as on: Norton 360'
    }
    It 'warns when another antivirus has replaced Defender, and says what no longer runs' {
        $script:AvProds = @([pscustomobject]@{ displayName = 'Norton 360'; productState = 0x061000 }, [pscustomobject]@{ displayName = 'Windows Defender'; productState = 0x060100 })
        $script:AvMode = 'Passive'
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'AV-DEFACTIVE') -Inventory $null
        $r.Status | Should -Be 'Warn'
        $r.Current | Should -BeExactly 'Norton 360 is the active antivirus; Microsoft Defender Antivirus running mode: Passive'
        $r.Detail | Should -BeLike '*attack surface reduction rules, network protection, controlled folder access, cloud-delivered protection and PUA protection do not run*'
        $r.Detail | Should -BeLike '*Check that Norton 360 covers what they do, behavior-based blocking (EDR) above all*'
    }
    It 'warns when another antivirus is on and Defender does not answer' {
        $script:AvProds = @([pscustomobject]@{ displayName = 'Norton 360'; productState = 0x061000 })
        $script:AvMode = 'throw'
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'AV-DEFACTIVE') -Inventory $null
        $r.Status | Should -Be 'Warn'
        $r.Current | Should -BeLike 'Norton 360 is the active antivirus; Microsoft Defender Antivirus is not running or cannot be read (*The service cannot be started*)'
    }
    It 'warns when Defender is passive with no other antivirus on, and ignores one that is off' {
        $script:AvProds += [pscustomobject]@{ displayName = 'Old AV'; productState = 0x060100 }
        $script:AvMode = 'EDR Block Mode'
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'AV-DEFACTIVE') -Inventory $null
        $r.Status | Should -Be 'Warn'
        $r.Current | Should -BeExactly 'Microsoft Defender Antivirus running mode: EDR Block Mode'
        $r.Detail | Should -BeLike '*No other antivirus is registered as on*'
    }
    It 'is informational when neither Security Center nor Defender can be read' {
        $script:AvMode = 'throw'
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'AV-DEFACTIVE') -Inventory $null
        $r.Status | Should -Be 'Info'
        Mock Get-CimInstance { throw 'Invalid namespace' } -ParameterFilter { $Namespace -eq 'root/SecurityCenter2' }
        Clear-PlCache
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'AV-DEFACTIVE') -Inventory $null
        $r.Status | Should -Be 'Info'
        $r.Current | Should -BeLike 'Security Center is not available*'
    }
}
