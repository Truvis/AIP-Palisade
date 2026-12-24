#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0'; MaximumVersion = '5.999.999' }
<#
    Differential tests: the command-line and profile logic in PowerShell must give exactly the answers of
    the Python model in tests/cli_harness.py, which checks its invariants over millions of combinations.
    tests/cli_corpus.json holds the inputs and the model's answers (python3 tests/cli_harness.py
    --write-corpus regenerates it; tools/build.py does that on every build).

        python3 tools/build.py
        Invoke-Pester -Path ./tests/Cli.Tests.ps1 -Output Detailed

    Pure: nothing on the machine is read or changed, so it runs on Windows PowerShell 5.1 and on
    PowerShell 7 on any OS. Each test reports every disagreeing case at once.
#>

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:RepoRoot 'dist/Palisade.ps1') -EngineOnly
    Initialize-PlState
    # ConvertFrom-PlJson keeps the journal times as text: PowerShell 7 would turn them into DateTime and lose the ticks.
    $script:C = ConvertFrom-PlJson -Json (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'cli_corpus.json'))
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

    function New-TestItems {
        foreach ($i in @($script:C.selectItems)) {
            [pscustomobject]@{
                CheckId = [string]$i.CheckId; Key = [string]$i.Key; Note = [string]$i.Note; Include = [bool]$i.Include
                CanApply = [bool]$i.CanApply; Blocked = [bool]$i.Blocked; Override = [bool]$i.Override; Trusted = [bool]$i.Trusted
            }
        }
    }

    function Get-TestErrorKind {
        param([string]$Message)
        $map = [ordered]@{
            'The journal has no entries*' = 'empty'; '*too short*' = 'short'; '*more than one*' = 'ambiguous'; 'No journal batch or entry starts with*' = 'none'
            'No inventory item has the key*' = 'no key'; '*has no action*' = 'no action'; '*several actions*' = 'several'
        }
        foreach ($k in $map.Keys) { if ($Message -like $k) { return $map[$k] } }
        return ('unexpected: ' + $Message)
    }
}

Describe 'Command-line model (differential corpus from tests/cli_harness.py)' {
    It 'has a corpus in the expected format' {
        $script:C.format | Should -Be 'palisade.clicorpus/1'
        @($script:C.runMode).Count | Should -BeGreaterThan 500
    }

    It 'decides the mode, the ignored parameters and usage errors like the model' {
        $fails = foreach ($k in @($script:C.runMode)) {
            $b = @{}
            foreach ($p in @($k[0])) {
                if ($p[1] -eq 'w') { $b[[string]$p[0]] = [System.Management.Automation.SwitchParameter]::new([bool]$p[2]) }
                elseif ($p[1] -eq 'a') { $b[[string]$p[0]] = [string[]]@($p[2]) }
                else { $b[[string]$p[0]] = [string]$p[2] }
            }
            $r = Get-PlRunMode -Bound $b
            $got = '{0}|{1}|{2}' -f $r.Mode, (@($r.Ignored) -join ','), [bool]$r.Error
            $want = '{0}|{1}|{2}' -f $k[1], $k[2], [bool]$k[3]
            if ($got -cne $want) { '{0} => {1}, model {2}' -f ((@($k[0]) | ForEach-Object { '-{0}:{1}' -f $_[0], (@($_[2]) -join ';') }) -join ' '), $got, $want }
        }
        (@($fails) -join "`n") | Should -Be ''
    }

    It 'flags plan items as blocked, applicable and bulk-selectable like the model' {
        $items = @(New-TestItems)
        $fails = foreach ($f in @($script:C.itemFlags)) {
            $it = $items[[int]$f.index]
            $it.Override = [bool]$f.override
            $got = '{0}{1}{2}' -f [int](Test-PlItemBlocked $it), [int](Test-PlItemApplicable $it), [int](Test-PlItemBulkSelectable $it)
            $want = '{0}{1}{2}' -f [int][bool]$f.blocked, [int][bool]$f.applicable, [int][bool]$f.bulk
            if ($got -ne $want) { '{0} (Override {1}): blocked/applicable/bulk {2}, model {3}' -f $it.Note, $it.Override, $got, $want }
        }
        (@($fails) -join "`n") | Should -Be ''
    }

    It 'ticks plan items with -Include and -Exclude like the model' {
        $fails = foreach ($k in @($script:C.select)) {
            $items = @(New-TestItems)
            $r = Select-PlPlanItems -Items $items -Include ([string[]]@($k[0])) -Exclude ([string[]]@($k[1]))
            $bits = -join @($items | ForEach-Object { if ($_.Include) { '1' } else { '0' } })
            $got = '{0}|{1}|{2}' -f $bits, (@($r.Unmatched) -join ','), (@($r.Refused) -join ',')
            $want = '{0}|{1}|{2}' -f $k[2], (@($k[3]) -join ','), (@($k[4]) -join ',')
            if ($got -cne $want) { 'Include {0} Exclude {1} => {2}, model {3}' -f (@($k[0]) -join ','), (@($k[1]) -join ','), $got, $want }
        }
        (@($fails) -join "`n") | Should -Be ''
    }

    It 'selects journal records by last, all, batch and entry prefixes like the model' {
        $fails = foreach ($k in @($script:C.journal)) {
            $n = 0
            $recs = @(foreach ($r in @($k.records)) {
                    $n++
                    [pscustomobject]@{ Line = $n; Trusted = $true; Entry = [pscustomobject]@{ id = [string]$r[0]; batch = [string]$r[1]; time = [string]$r[2]; result = 'Applied'; source = 's'; action = 'Harden'; computer = 'PC'; user = 'u' } }
                })
            try { $got = (@(Select-PlJournalRecords -Records $recs -Batch ([string[]]@($k.batch)) | ForEach-Object { $_.Entry.id }) -join ',') }
            catch { $got = 'error ' + (Get-TestErrorKind $_.Exception.Message) }
            if ($k.PSObject.Properties['error']) { $want = 'error ' + [string]$k.error } else { $want = (@($k.ids) -join ',') }
            if ($got -cne $want) { 'Batch {0} over {1} records => {2}, model {3}' -f (@($k.batch) -join ','), $recs.Count, $got, $want }
        }
        (@($fails) -join "`n") | Should -Be ''
    }

    It 'resolves key=action specs like the model, keys containing = included' {
        $i = -1
        $rows = @(foreach ($r in @($script:C.specRows)) { $i++; [pscustomobject]@{ Key = [string]$r.Key; Action = [string]$r.Action; ActionObject = [pscustomobject]@{ Idx = $i } } })
        $fails = foreach ($k in @($script:C.specs)) {
            try { $got = (@(Resolve-PlInventoryActionSpec -Specs @([string]$k.spec) -Rows $rows) | ForEach-Object { $_.Idx }) -join ',' }
            catch { $got = 'error ' + (Get-TestErrorKind $_.Exception.Message) }
            if ($k.PSObject.Properties['error']) { $want = 'error ' + [string]$k.error } else { $want = [string]$k.index }
            if ($got -cne $want) { '{0} => {1}, model {2}' -f $k.spec, $got, $want }
        }
        (@($fails) -join "`n") | Should -Be ''
    }

    It 'validates and resolves fuzzed and type-confused profiles like the model' {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $fails = foreach ($k in @($script:C.profiles)) {
            $valid = $false; $res = ''
            try {
                $d = ConvertFrom-PlJson -Json ([string]$k.json)
                $valid = (@(Test-PlProfileData -Data $d).Count -eq 0)
                if ($valid) {
                    $text = (@(Resolve-PlProfileChecks -Data $d) | ForEach-Object { '{0}:{1}' -f $_.Id, $_.Mode }) -join ','
                    $hash = -join @($sha.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($text)) | ForEach-Object { $_.ToString('x2') })
                    $res = '{0} {1}' -f @($text.Split(',') | Where-Object { $_ }).Count, $hash
                }
            }
            catch { $valid = $false }
            $want = ''
            if ([bool]$k.valid) { $want = '{0} {1}' -f [int]$k.count, [string]$k.sha256 }
            if ($valid -ne [bool]$k.valid -or $res -cne $want) { '{0} => valid {1} {2}, model valid {3} {4}' -f ([string]$k.json).Substring(0, [Math]::Min(140, ([string]$k.json).Length)), $valid, $res, [bool]$k.valid, $want }
        }
        (@($fails) -join "`n") | Should -Be ''
    }
}

Describe 'Plan items the plan ruled out (1.3.1)' {
    BeforeAll {
        $script:Pl.IsAdmin = $true
        $script:Pl.ReportDir = $null
        $script:Pl.JournalPath = Join-Path $TestDrive 'ruled-out.jsonl'
        $script:Pl.Os = [pscustomobject]@{
            ComputerName = 'TESTPC'; Build = 26100; Ubr = 1000; DisplayVersion = '24H2'; EditionId = 'Enterprise'; Family = 'Enterprise'
            Caption = 'Test'; ProductType = 1; Arch = 'AMD64'; DomainJoined = $false; Domain = ''; EntraJoined = $false
            MdmEnrolled = $false; ConsoleUser = ''; CurrentUser = 'TESTPC\admin'; CurrentUserSid = 'S-1-5-21-11-22-33-1001'
            RemoteDesktop = $false; RemotePS = $false; IsAdmin = $true; PSVersion = '5.1'; PSEdition = 'Desktop'; LastBoot = $null; Release = $null
        }
    }
    It 'Invoke-PlPlan skips ticked items that cannot be applied, without touching their targets' {
        Mock Set-PlTargetState { throw 'must not be called' }
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $true; Type = 'String'; Data = 'secret' } }
        $t = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\Palisade-Test'; name = 'V'; type = 'String' }
        $items = @(
            (New-PlPlanItem -Target $t -Before $null -Desired ([pscustomobject]@{ Exists = $true; Type = 'String'; Data = '<redacted>' }) -Action 'Restore')
            (New-PlPlanItem -Target $t -Before $null -Desired ([pscustomobject]@{ Exists = $true; Type = 'String'; Data = 'x' }) -Action 'Restore')
        )
        $items[0].CanApply = $false; $items[0].Note = 'Value was redacted in the journal'
        $items[1].Blocked = $true; $items[1].Note = 'Blocked: Registry value is not a Palisade-managed setting'
        foreach ($i in $items) { $i.Include = $true }
        $sum = Invoke-PlPlan -Items $items -Label 'test'
        $sum.Skipped | Should -Be 2
        $sum.Applied | Should -Be 0
        @($items | ForEach-Object { $_.Status }) -join ',' | Should -Be 'Skipped,Skipped'
        Should -Invoke Set-PlTargetState -Times 0
    }
    It 'Invoke-PlPlan applies a Blocked item once it carries an override' {
        $script:Applied = 0
        Mock Set-PlTargetState { $script:Applied++ }
        Mock Get-PlTargetState { if ($script:Applied) { [pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 1 } } else { [pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 0 } } }
        Mock Add-PlJournalEntry { 'hash' }
        $t = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\Palisade-Test'; name = 'V'; type = 'DWord' }
        $it = New-PlPlanItem -Target $t -Before ([pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 0 }) -Desired ([pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 1 }) -Action 'Replay'
        $it.Blocked = $true; $it.Override = $true; $it.Note = 'OVERRIDE: Blocked: test.'
        $sum = Invoke-PlPlan -Items @($it) -Label 'test'
        $sum.Applied | Should -Be 1
        $sum.Skipped | Should -Be 0
    }
}

Describe 'Regressions fixed in 1.3.1 (docs/REVIEW.md R-34 onward)' {
    It 'R-34: takes an inventory key that contains = as a whole key before splitting off an action' {
        $run = 'Registry|HKCU\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\RUN|A=B'
        $rows = @([pscustomobject]@{ Key = $run; Action = 'Remove value'; ActionObject = [pscustomobject]@{ Label = 'Remove value' } })
        @(Resolve-PlInventoryActionSpec -Specs @($run) -Rows $rows)[0].Label | Should -Be 'Remove value'
        @(Resolve-PlInventoryActionSpec -Specs @($run + '=Remove value') -Rows $rows)[0].Label | Should -Be 'Remove value'
    }
    It "R-35: counts a text parameter whose value is 'False' as given" {
        (Get-PlRunMode -Bound @{ Profile = 'False' }).Mode | Should -Be 'Change'
        # 1.3.0 dropped 'False' as not given, so this -ProfileName was neither used nor warned about
        @((Get-PlRunMode -Bound @{ ListToggles = [System.Management.Automation.SwitchParameter]::new($true); ProfileName = 'False' }).Ignored) | Should -Be @('ProfileName')
        (Get-PlRunMode -Bound @{ Apply = [System.Management.Automation.SwitchParameter]::new($false); Profile = 'x' }).Ignored | Should -BeNullOrEmpty
        (Get-PlRunMode -Bound @{ Check = [string[]]@('', '') }).Mode | Should -Be 'Gui'
        # The mode says what is not given; since 1.35.0 the run ends there, with an error (R-519).
        (Get-PlRunMode -Bound @{ Check = [string[]]@('', '') }).Error | Should -Match '-Check'
    }
    It "R-39: '*' ticks what Select all ticks, never items that start unticked for safety" {
        $mk = { param($n, $note) [pscustomobject]@{ CheckId = $n; Key = 'K|' + $n; Note = $note; Include = $false; CanApply = $true; Blocked = $false; Override = $false; Trusted = $true } }
        $items = @((& $mk 'A' ''), (& $mk 'B' 'LOCKOUT RISK, not selected: x'), (& $mk 'C' 'LOWERS PROTECTION, not selected: x'),
            (& $mk 'D' 'ALREADY CONFIGURED, not selected: x'), (& $mk 'E' 'Current state unreadable: x'), (& $mk 'F' 'OVERRIDE: Blocked: x'))
        $items[5].Blocked = $true; $items[5].Override = $true
        $null = Select-PlPlanItems -Items $items -Include @('*')
        (-join @($items | ForEach-Object { [int]$_.Include })) | Should -Be '100000'
        $null = Select-PlPlanItems -Items $items -Include @('B', 'F')
        (-join @($items | ForEach-Object { [int]$_.Include })) | Should -Be '110001'
    }
    It 'R-41: refuses a prefix that fits a batch and an entry of another batch' {
        $mk = { param($id, $b, $t) [pscustomobject]@{ Line = 1; Trusted = $true; Entry = [pscustomobject]@{ id = $id; batch = $b; time = $t; result = 'Applied'; source = 's'; action = 'Harden'; computer = 'PC'; user = 'u' } } }
        $recs = @((& $mk 'aaaa1111-e1' 'cccc3333-b1' '2026-01-01T00:00:00Z'), (& $mk 'cccc3333-e2' 'dddd4444-b2' '2026-02-01T00:00:00Z'))
        { Select-PlJournalRecords -Records $recs -Batch @('cccc3333') } | Should -Throw '*more than one*'
        @(Select-PlJournalRecords -Records $recs -Batch @('cccc3333-b')).Count | Should -Be 1
    }
    It 'R-43: an export keeps entries that failed the integrity or owner check untrusted' {
        $mk = { param($id, $trusted) [pscustomobject]@{ Line = 1; Trusted = $trusted; Entry = [pscustomobject]@{ id = $id; batch = 'b1'; time = '2026-01-01T00:00:00Z'; result = 'Applied' }; Hash = '' } }
        $path = Join-Path $TestDrive 'slice.jsonl'
        Export-PlJournalSlice -Records @((& $mk 'e1' $true), (& $mk 'e2' $false), (& $mk 'e3' $true)) -Path $path
        $r = Test-PlJournalText -Lines ([System.IO.File]::ReadAllLines($path))
        $r.ChainOk | Should -BeTrue
        (-join @($r.Records | ForEach-Object { [int]$_.Trusted })) | Should -Be '101'
        # exporting the exported file again does not wash the marker out
        $path2 = Join-Path $TestDrive 'slice2.jsonl'
        Export-PlJournalSlice -Records $r.Records -Path $path2
        (-join @((Test-PlJournalText -Lines ([System.IO.File]::ReadAllLines($path2))).Records | ForEach-Object { [int]$_.Trusted })) | Should -Be '101'
    }
    It 'R-44: -ExportJournal without a journal is an error, not a silent success' {
        { Invoke-PlCliJournal -JournalPath (Join-Path $TestDrive 'none.jsonl') -ExportPath (Join-Path $TestDrive 'out.jsonl') } | Should -Throw '*nothing was exported*'
    }
    It 'R-45: a name that fits a built-in profile and a changed file is an error that names both' {
        $dir = Join-Path $TestDrive 'app'
        $null = New-Item -ItemType Directory -Path (Join-Path $dir 'profiles') -Force
        $old = $script:PlScriptPath
        try {
            $script:PlScriptPath = Join-Path $dir 'Palisade.ps1'
            $file = Join-Path (Join-Path $dir 'profiles') 'strict.json'
            [System.IO.File]::WriteAllText($file, '{"format":"palisade.profile/1","name":"Strict","description":"Changed copy.","basedOn":["Essential"]}')
            { Find-PlProfile -Name 'strict' } | Should -Throw '*fits 2 profiles*'
            (Find-PlProfile -Name $file).Source | Should -Match 'strict\.json$'
            $same = ConvertTo-PlProfileJson -Data (@(Get-PlBuiltinProfiles) | Where-Object { $_.Id -eq 'strict' }).Data
            [System.IO.File]::WriteAllText($file, $same)
            (Find-PlProfile -Name 'strict').BuiltIn | Should -BeTrue
        }
        finally { $script:PlScriptPath = $old }
    }
    It 'R-47: an event log that exists but cannot be read is an error, not a missing log' {
        Mock Get-WinEvent { throw 'Attempted to perform an unauthorized operation.' }
        Mock Test-PlEventLogRegistered { $true }
        { Get-PlEventLogState -Log 'Microsoft-Windows-TaskScheduler/Operational' -Prop 'Enabled' } | Should -Throw '*unauthorized*'
        Mock Test-PlEventLogRegistered { $false }
        (Get-PlEventLogState -Log 'Microsoft-Windows-Nope/Operational' -Prop 'Enabled').Exists | Should -BeFalse
    }
    It 'R-48: a failing GetKeyProtectors call is an error, not a missing PIN' {
        Mock Get-CimInstance { @([pscustomobject]@{ ProtectionStatus = 1 }) }
        Mock Invoke-CimMethod { [pscustomobject]@{ ReturnValue = [uint32]2147942405; VolumeKeyProtectorID = $null } } -RemoveParameterType 'InputObject'
        { Test-PlBitLockerPin -Check $null -Inventory $null } | Should -Throw '*0x80070005*'
    }
    It 'R-50: saves an empty plan as a CSV with the header row instead of failing' {
        $path = Join-Path $TestDrive 'empty-plan.csv'
        Export-PlPlanCsv -Items @() -Path $path
        (Get-Content -LiteralPath $path -TotalCount 1) | Should -Match '^"Include","Applicable","CheckId"'
        @(Import-Csv -LiteralPath $path).Count | Should -Be 0
    }
    It 'R-42: returns exit code 2 when the journal could not be written or items were skipped' {
        Mock Invoke-PlPlan { [pscustomobject]@{ Batch = 'b'; Total = 1; Applied = 1; NotEffective = 0; Failed = 0; NoChange = 0; Skipped = 0; JournalFailed = $true; Reboot = $false; ReportPath = ''; SlicePath = ''; Records = @() } }
        Invoke-PlCliApply -Items @() -Label 't' 2>$null | Select-Object -Last 1 | Should -Be 2
        Mock Invoke-PlPlan { [pscustomobject]@{ Batch = 'b'; Total = 2; Applied = 1; NotEffective = 0; Failed = 0; NoChange = 0; Skipped = 1; JournalFailed = $false; Reboot = $false; ReportPath = ''; SlicePath = ''; Records = @() } }
        Invoke-PlCliApply -Items @() -Label 't' | Select-Object -Last 1 | Should -Be 2
        Mock Invoke-PlPlan { [pscustomobject]@{ Batch = 'b'; Total = 1; Applied = 1; NotEffective = 0; Failed = 0; NoChange = 0; Skipped = 0; JournalFailed = $false; Reboot = $false; ReportPath = ''; SlicePath = ''; Records = @() } }
        Invoke-PlCliApply -Items @() -Label 't' | Select-Object -Last 1 | Should -Be 0
    }
}

Describe 'Command-line exit codes (runs the built script; read-only)' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeAll {
        $script:Exe = (Get-Process -Id $PID).Path
        $script:Script = Join-Path $script:RepoRoot 'dist/Palisade.ps1'
        $script:AuditId = [string](@((Get-PlCatalog).checks | Where-Object { @($_.targets | Where-Object { $_ -and $_.kind -eq 'Audit' }).Count -gt 0 }) | Select-Object -First 1).id
    }
    It 'R-36: -Apply without elevation exits 3 even when every planned change is unreadable (unticked)' {
        if (Test-PlAdmin) { Set-ItResult -Skipped -Because 'it runs only unelevated, so -Apply cannot change anything'; return }
        $ErrorActionPreference = 'Continue'   # stderr of a child process is not a test failure in Windows PowerShell 5.1
        $null = & $script:Exe -NoProfile -ExecutionPolicy Bypass -File $script:Script -Check $script:AuditId -Apply 2>&1
        $LASTEXITCODE | Should -Be 3
    }
    It 'R-40: reports a snapshot error through the command-line error path with exit code 1' {
        $ErrorActionPreference = 'Continue'
        $out = & $script:Exe -NoProfile -ExecutionPolicy Bypass -File $script:Script -CompareTo (Join-Path $TestDrive 'missing.json') 2>&1
        $LASTEXITCODE | Should -Be 1
        (@($out | ForEach-Object { [string]$_ }) -join "`n") | Should -Match 'Palisade: '
    }
    It 'R-40: list modes end with exit code 0' {
        $ErrorActionPreference = 'Continue'
        $null = & $script:Exe -NoProfile -ExecutionPolicy Bypass -File $script:Script -ListToggles 2>&1
        $LASTEXITCODE | Should -Be 0
    }
    It 'prints the rows of a list mode started with -File: <Mode> (1.34.0)' -ForEach @(@{ Mode = '-ListToggles'; Want = 'CRED-LSAPPL' }, @{ Mode = '-ListProfiles'; Want = 'gaming' }) {
        $ErrorActionPreference = 'Continue'
        $out = & $script:Exe -NoProfile -ExecutionPolicy Bypass -File $script:Script $Mode 2>&1
        $LASTEXITCODE | Should -Be 0
        (@($out | ForEach-Object { [string]$_ }) -join "`n") | Should -Match $Want
    }
    It 'previews with -WhatIf without a "What if" line of its own (1.34.0)' {
        $ErrorActionPreference = 'Continue'
        $out = & $script:Exe -NoProfile -ExecutionPolicy Bypass -File $script:Script -Check EXEC-WSH -WhatIf 2>&1
        $LASTEXITCODE | Should -Be 0
        (@($out | ForEach-Object { [string]$_ }) -join "`n") | Should -Not -Match 'What if:.*Alias'
    }
    It 'refuses before it scans: <Case> (1.34.0)' -ForEach @(
        @{ Case = 'a journal export that its own report would replace'; Line = @('-ExportJournal', '{0}\x.html'); Want = 'an export is a change file' }
        @{ Case = 'a snapshot over the one to compare with'; Line = @('-Snapshot', '{0}\s.json', '-CompareTo', '{0}\S.json'); Want = 'name the same file' }
        @{ Case = 'a change file without a change'; Line = @('-Restore', '-JournalPath', '{0}\empty.jsonl', '-Batch', 'all'); Want = 'holds no change' }
        @{ Case = 'a drive that is not there'; Line = @('-Snapshot', 'NoSuchDrive:\s.json'); Want = 'NoSuchDrive' }
        @{ Case = 'a value without a name'; Line = @('CRED-LSAPPL'); Want = 'positional parameter' }
    ) {
        $ErrorActionPreference = 'Continue'
        [System.IO.File]::WriteAllText((Join-Path $TestDrive 'empty.jsonl'), 'no change' + "`n")
        $folder = (Get-Item -LiteralPath $TestDrive).FullName
        $a = @($Line | ForEach-Object { $_.Replace('{0}', $folder) })
        $out = & $script:Exe -NoProfile -ExecutionPolicy Bypass -File $script:Script @a 2>&1
        $LASTEXITCODE | Should -Be 1
        ((@($out | ForEach-Object { [string]$_ }) -join ' ') -replace '\s+', ' ') | Should -Match $Want
        Test-Path -LiteralPath (Join-Path $TestDrive 'x.html') | Should -BeFalse
    }
}

Describe 'R-46: profile mode precedence holds over settings that already pass' {
    BeforeAll { Initialize-PlState }
    AfterAll { Initialize-PlState }
    It 'never lets a Default-mode check revert a setting a Recommended check owns' {
        Mock Get-PlTargetState { [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = 1 } }
        Mock Test-PlApplies { [pscustomobject]@{ Applies = $true; Reason = '' } }
        Mock Get-PlConfiguredNote { '' }
        $t = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\Palisade-Test'; name = 'Shared'; type = 'DWord'; rec = 1; def = 0; cmp = 'eq' }
        $a = [pscustomobject]@{ id = 'T-A'; title = 'A'; targets = @($t) }
        $b = [pscustomobject]@{ id = 'T-B'; title = 'B'; targets = @($t) }
        try {
            $script:Pl.Catalog = [pscustomobject]@{ checks = @($a, $b); categories = @() }
            $script:Pl.CheckIndex = @{ 'T-A' = $a; 'T-B' = $b }
            $rec = [pscustomobject]@{ Valid = $true; Name = 'T'; Checks = @([pscustomobject]@{ Id = 'T-A'; Mode = 'Recommended' }, [pscustomobject]@{ Id = 'T-B'; Mode = 'Default' }) }
            @(New-PlProfilePlan -Profile $rec).Count | Should -Be 0
            $rec.Checks = @([pscustomobject]@{ Id = 'T-B'; Mode = 'Default' })
            @(New-PlProfilePlan -Profile $rec).Count | Should -Be 1
        }
        finally { Initialize-PlState }
    }
}

Describe 'Performance changes keep behavior (1.3.1)' {
    BeforeAll { Initialize-PlState }
    It 'reads the journal tail from the end with the same answer as reading every line' {
        # The hash of a line has to fit its text: a last line whose hash does not is one that was cut short.
        $z = '0' * 64
        $hash = { param($pad) Get-PlSha256Hex -Text ($z + '{"t":"' + $pad + '"}') }
        $line = { param($h, $pad) '{"hash":"' + $h + '","prev":"' + $z + '","entry":{"t":"' + $pad + '"}}' }
        $h1 = & $hash ''; $h2 = & $hash 'b'; $long = 'x' * 50000; $h3 = & $hash $long
        $cases = @(
            @{ Text = ''; Want = $z }
            @{ Text = " `n`t`r`n"; Want = $z }
            @{ Text = (& $line $h1 ''); Want = $h1 }
            @{ Text = ([char]0xFEFF + (& $line $h1 '') + "`n"); Want = $h1 }
            @{ Text = ((& $line $h1 '') + "`r`n" + (& $line $h2 'b') + "`r`n`r`n  `n"); Want = $h2 }
            @{ Text = ((& $line $h1 '') + "`n" + (& $line $h3 $long) + "`n"); Want = $h3 }
            @{ Text = ((& $line $h1 '') + "`n" + ' ' * 30000 + "`n"); Want = $h1 }
            @{ Text = ((& $line $h1 '') + "`n" + 'not a journal line'); Want = $null }
            @{ Text = ('   ' + (& $line $h2 'b') + "`n"); Want = $h2 }
            @{ Text = ((& $line $h1 '') + "`n" + (& $line $h1 'b') + "`n"); Want = $null }
            @{ Text = ((& $line $h1 '') + "`n" + (& $line $h2 'b').Substring(0, 150)); Want = $null }
        )
        $i = 0
        foreach ($c in $cases) {
            $i++
            $path = Join-Path $TestDrive ('tail-' + $i + '.jsonl')
            [System.IO.File]::WriteAllText($path, $c.Text, (New-Object System.Text.UTF8Encoding($false)))
            $fs = [System.IO.File]::OpenRead($path)
            try { $got = Get-PlJournalTailFromStream -Stream $fs } finally { $fs.Dispose() }
            $got | Should -Be $c.Want -Because ('case ' + $i)
        }
    }
    It 'groups journal batches exactly like Group-Object did' {
        $rnd = New-Object System.Random 7
        $ids = @('aaaa0001-x', 'AAAA0001-X', 'bbbb0002-y', 'cccc0003-z', '')
        $recs = @(for ($n = 0; $n -lt 200; $n++) {
                $b = $ids[$rnd.Next($ids.Count)]
                [pscustomobject]@{ Line = $n; Trusted = ($rnd.Next(5) -gt 0); Entry = [pscustomobject]@{ id = ('e' + $n); batch = $b; time = ('2026-01-{0:00}T00:00:00Z' -f (1 + [array]::IndexOf($ids, $b))); result = @('Applied', 'Failed', 'NotEffective')[$rnd.Next(3)] } }
            })
        $old = @($recs | Group-Object -Property { [string]$_.Entry.batch } | ForEach-Object {
                '{0}|{1}|{2}|{3}' -f $_.Name, $_.Count, @($_.Group | Where-Object { $_.Entry.result -eq 'Applied' }).Count, (@($_.Group | Where-Object { -not $_.Trusted }).Count -eq 0)
            })
        $new = @(Get-PlJournalBatches -Records $recs | Sort-Object -Property Time | ForEach-Object { '{0}|{1}|{2}|{3}' -f $_.Batch, $_.Count, $_.Applied, $_.Trusted })
        ($new -join "`n") | Should -Be ((@($old | Sort-Object { [array]::IndexOf($ids, ($_ -split '\|')[0]) }) -join "`n"))
    }
    It 'keeps the distinct strings Select-Object -Unique keeps, in the same order' {
        $vals = @('b', 'a', 'B', 'a', '', 'c', 'b', 'A', '', 'c')
        (Get-PlUniqueStrings $vals) -join ',' | Should -Be ((@($vals | Select-Object -Unique)) -join ',')
        # Not wrapped in @( ): the function hands back its array as one object, and @( ) around that is an array
        # of one array (count 1 whatever is in it).
        (Get-PlUniqueStrings @()).Count | Should -Be 0
        (Get-PlUniqueStrings @('x')).Count | Should -Be 1
        (Get-PlUniqueStrings @('x', 'y', 'x')).Count | Should -Be 2
    }
    It 'hashes with a reused SHA-256 instance like a fresh one' {
        Get-PlSha256Hex -Text 'abc' | Should -Be 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
        Get-PlSha256Hex -Text 'abc' | Should -Be 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
        Get-PlSha256Hex -Text '' | Should -Be 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    }
}
