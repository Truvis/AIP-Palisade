#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0'; MaximumVersion = '5.999.999' }
<#
    The change engine with its operations in every order: several batches on the same setting, a restore of
    a batch that is not the last one, a restore of a restore, a replay after a restore, the same restore
    twice, a setting changed outside Palisade between two batches, and a setting changed between the
    review and the apply.

    tests/seq_harness.py runs a port of the planning and apply logic over every sequence of three (or four)
    operations and writes a sample to tests/seq_corpus.json with the state, the results and the review rows
    it expects after every step. This suite replays that sample on the real New-PlPlan, Invoke-PlPlan and
    New-PlPlanFromJournal, against an in-memory registry, and then checks on its own, without the port's
    expectations, that restoring everything returns every setting to its value before the first batch that
    touched it. Nothing on the machine is read or changed.

        python3 tools/build.py
        Invoke-Pester -Path ./tests/Sequences.Tests.ps1 -Output Detailed

    A step that fails with "port expects" means the real engine and the Python port disagree: one of the
    two is wrong, and the message names the step and the setting.
#>

BeforeDiscovery {
    $root = Split-Path -Parent $PSScriptRoot
    $corpus = Get-Content -Raw -LiteralPath (Join-Path $root 'tests/seq_corpus.json') | ConvertFrom-Json
    $script:SeqCases = @($corpus.cases | ForEach-Object { @{ Name = [string]$_.name; Case = $_ } })
}

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:RepoRoot 'dist/Palisade.ps1') -EngineOnly
    $script:SeqCorpus = Get-Content -Raw -LiteralPath (Join-Path $script:RepoRoot 'tests/seq_corpus.json') | ConvertFrom-Json

    function Reset-SeqEnv {
        Initialize-PlState
        $script:Pl.IsAdmin = $true
        $script:Pl.ReportDir = $null
        $script:Pl.JournalPath = Join-Path $TestDrive ('seq-' + [guid]::NewGuid().ToString('N') + '.jsonl')
        $script:Pl.Os = [pscustomobject]@{
            ComputerName = 'TESTPC'; Build = 26100; Ubr = 1000; DisplayVersion = '24H2'; EditionId = 'Enterprise'; Family = 'Enterprise'
            Caption = 'Test'; ProductType = 1; Arch = 'AMD64'; DomainJoined = $true; Domain = 'contoso.test'; EntraJoined = $false
            MdmEnrolled = $false; ConsoleUser = ''; CurrentUser = 'TESTPC\admin'; CurrentUserSid = 'S-1-5-21-11-22-33-1001'
            RemoteDesktop = $false; RemotePS = $false; IsAdmin = $true; PSVersion = '5.1'; PSEdition = 'Desktop'; LastBoot = $null; Release = $null
        }
        $script:Store = @{}
        $script:SeqBatches = New-Object System.Collections.Generic.List[string]
    }

    function Get-SeqAbsent {
        return [pscustomobject]@{ Exists = $false; KeyExists = $false; Type = $null; Data = $null }
    }

    function Get-SeqState {
        param([string]$Key)
        $k = $Key.ToUpperInvariant()
        if (-not $script:Store.ContainsKey($k)) { $script:Store[$k] = Get-SeqAbsent }
        return $script:Store[$k]
    }

    function Set-SeqValue {
        <# Writes a DWORD, or removes the value when $Value is $null: a change made outside Palisade. #>
        param([string]$Key, $Value)
        if ($null -eq $Value) { $script:Store[$Key.ToUpperInvariant()] = [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null }; return }
        $script:Store[$Key.ToUpperInvariant()] = [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = 'DWord'; Data = [int]$Value }
    }

    function Get-SeqValue {
        <# $null for a value that is not there, otherwise its number. #>
        param([string]$Key)
        $s = Get-SeqState -Key $Key
        if (-not [bool]$s.Exists) { return $null }
        return [long]$s.Data
    }

    function Get-SeqRecords {
        <# Journal records of the batch that many batches back (1 is the last one that wrote anything). #>
        param([int]$Back)
        if ($script:SeqBatches.Count -lt $Back) { return @() }
        $id = $script:SeqBatches[$script:SeqBatches.Count - $Back]
        return @((Read-PlJournal -Path $script:Pl.JournalPath).Records | Where-Object { [string]$_.Entry.batch -eq $id })
    }

    function Invoke-SeqStep {
        <# Runs one corpus step on the real engine and returns the plan items and the apply summary. #>
        param($Step)
        $op = [string]$Step.op
        if ($op -eq 'drift') { Set-SeqValue -Key ([string]$Step.key) -Value $Step.value; return [pscustomobject]@{ Items = @(); Summary = $null } }
        $items = @()
        if ($op -eq 'harden' -or $op -eq 'harden-drift') { $items = @(New-PlPlan -CheckIds @($Step.ids) -Mode Recommended) }
        elseif ($op -eq 'default') { $items = @(New-PlPlan -CheckIds @($Step.ids) -Mode Default) }
        elseif ($op -eq 'restore' -or $op -eq 'restore-drift') { $items = @(New-PlPlanFromJournal -Records (Get-SeqRecords -Back ([int]$Step.back)) -Mode Restore) }
        elseif ($op -eq 'replay') { $items = @(New-PlPlanFromJournal -Records (Get-SeqRecords -Back ([int]$Step.back)) -Mode Replay) }
        elseif ($op -eq 'restore-all') { $items = @(New-PlPlanFromJournal -Records @((Read-PlJournal -Path $script:Pl.JournalPath).Records) -Mode Restore) }
        else { throw "Unknown corpus operation '$op'." }
        # The setting changes after the plan was made and before it is applied.
        if ($op -eq 'harden-drift' -or $op -eq 'restore-drift') { Set-SeqValue -Key ([string]$Step.key) -Value $Step.value }
        $rowsBefore = @($items | ForEach-Object { [pscustomobject]@{ Key = [string]$_.Key; Include = [bool]$_.Include; CanApply = [bool](Test-PlItemApplicable $_); Note = [string]$_.Note } })
        $before = 0
        $j = Read-PlJournal -Path $script:Pl.JournalPath
        if ($j.Exists) { $before = [int]$j.Count }
        $sum = Invoke-PlPlan -Items $items -Label $op
        $after = [int](Read-PlJournal -Path $script:Pl.JournalPath).Count
        if ($after -gt $before) { $script:SeqBatches.Add([string]$sum.Batch) }
        return [pscustomobject]@{ Items = $items; Rows = $rowsBefore; Summary = $sum }
    }
}

Describe 'Operations in every order, replayed from the sequence corpus' {
    BeforeAll {
        Mock Test-PlTrustedOwner { $true }
        Mock Get-PlRegState { Get-SeqState -Key ('Registry|' + $Path + '|' + $Name) }
        Mock Set-PlRegState {
            $k = ('Registry|' + $Path + '|' + $Name).ToUpperInvariant()
            if (-not [bool](Get-PlField $Desired 'Exists' $true)) { $script:Store[$k] = [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null }; return }
            $type = [string](Get-PlField $Desired 'Type')
            $raw = ConvertFrom-PlRegData -Type $type -Data (Get-PlField $Desired 'Data')
            $script:Store[$k] = [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = $type; Data = (ConvertTo-PlRegData -Type $type -Data $raw) }
        }
    }

    It 'the corpus was written for this catalog' {
        Reset-SeqEnv
        foreach ($id in @($script:SeqCorpus.checks)) {
            $chk = Get-PlCheckById ([string]$id)
            $chk | Should -Not -BeNullOrEmpty -Because $id
            foreach ($t in @(Get-PlCheckTargets -Check $chk)) { @($script:SeqCorpus.keys) | Should -Contain (Get-PlTargetKey $t) -Because 'run python3 tools/build.py to rewrite tests/seq_corpus.json' }
        }
    }

    It '<Name>' -ForEach $script:SeqCases {
        Reset-SeqEnv
        foreach ($p in $Case.start.PSObject.Properties) { Set-SeqValue -Key $p.Name -Value $p.Value }
        $n = 0
        foreach ($step in @($Case.steps)) {
            $n++
            $what = ('step {0} ({1})' -f $n, [string]$step.op)
            $r = Invoke-SeqStep -Step $step
            if ($null -ne $r.Summary) {
                foreach ($c in @('Applied', 'NoChange', 'NotEffective', 'Failed', 'Skipped')) {
                    [int]$r.Summary.$c | Should -Be ([int]$step.counts.$c) -Because ($what + ': port expects ' + $c + ' = ' + [int]$step.counts.$c)
                }
                $wantRows = @($step.rows | Where-Object { $null -ne $_ })
                @($r.Rows).Count | Should -Be $wantRows.Count -Because ($what + ': port expects that many review rows')
                foreach ($row in $wantRows) {
                    $got = @($r.Rows | Where-Object { $_.Key -eq [string]$row.key })
                    $got.Count | Should -Be 1 -Because ($what + ': one review row for ' + $row.key)
                    $got[0].Include | Should -Be ([bool]$row.include) -Because ($what + ': port expects the tick of ' + $row.key + ' (note: ' + $got[0].Note + ')')
                    if ([string]$row.cls -eq 'SKIP') { $got[0].CanApply | Should -BeFalse -Because ($what + ': ' + $row.key + ' cannot be applied') }
                    elseif ([string]$row.cls -eq 'LOWERS') { $got[0].Note | Should -Match '^LOWERS PROTECTION: ' -Because ($what + ': ' + $row.key + ' lowers protection and says so') }
                    else { $got[0].Note | Should -Not -Match '^LOWERS PROTECTION' -Because ($what + ': ' + $row.key) }
                }
            }
            foreach ($p in $step.state.PSObject.Properties) {
                $have = Get-SeqValue -Key $p.Name
                if ($null -eq $p.Value) { $have | Should -BeNullOrEmpty -Because ($what + ': port expects ' + $p.Name + ' not to be set') }
                else { $have | Should -Be ([long]$p.Value) -Because ($what + ': port expects ' + $p.Name) }
            }
            $j = Read-PlJournal -Path $script:Pl.JournalPath
            $count = 0
            if ($j.Exists) { $count = [int]$j.Count; $j.ChainOk | Should -BeTrue -Because ($what + ': the journal chain') }
            $count | Should -Be ([int]$step.entries) -Because ($what + ': port expects that many journal entries')
        }

        # Without the port: restoring everything returns each setting to its value before the first batch that
        # touched it, and doing it again changes nothing.
        $j = Read-PlJournal -Path $script:Pl.JournalPath
        if (-not $j.Exists -or $j.Count -eq 0) { return }
        $first = @{}
        foreach ($rec in @($j.Records)) { $k = [string]$rec.Entry.key; if (-not $first.ContainsKey($k)) { $first[$k] = $rec.Entry } }
        $plan = @(New-PlPlanFromJournal -Records @($j.Records) -Mode Restore)
        foreach ($it in $plan) { if (Test-PlItemApplicable $it) { $it.Include | Should -BeTrue -Because ('restore of the own journal: ' + $it.Location + ' can be applied and must start ticked (' + $it.Note + ')') } }
        $s = Invoke-PlPlan -Items $plan -Label 'restore everything'
        $s.Failed | Should -Be 0
        $s.NotEffective | Should -Be 0
        foreach ($k in @($first.Keys)) {
            $e = $first[$k]
            $t = (Test-PlTargetAllowed -Target $e.target).Target
            Test-PlStateEqual -Target $t -A (Get-PlTargetState $t) -B $e.before | Should -BeTrue -Because ('after restoring everything, ' + $k + ' is what it was before the first batch')
        }
        $again = @(New-PlPlanFromJournal -Records @($j.Records) -Mode Restore)
        @($again | Where-Object { $_.Include }).Count | Should -Be 0 -Because 'a second restore of the same entries has nothing left to do'
    }

    It 'a change file gets the same rows unticked where they lower protection' {
        Reset-SeqEnv
        foreach ($k in @($script:SeqCorpus.keys)) { Set-SeqValue -Key ([string]$k) -Value 0 }
        Set-SeqValue -Key 'Registry|HKLM\SOFTWARE\POLICIES\MICROSOFT\WINDOWS NT\DNSCLIENT|ENABLEMULTICAST' -Value 1
        $sum = Invoke-PlPlan -Items @(New-PlPlan -CheckIds @('NET-LLMNR') -Mode Recommended) -Label 'harden'
        $sum.Applied | Should -Be 1
        $recs = @((Read-PlJournal -Path $script:Pl.JournalPath).Records)
        $own = @(New-PlPlanFromJournal -Records $recs -Mode Restore)
        $own.Count | Should -Be 1
        $own[0].Include | Should -BeTrue
        $own[0].Note | Should -Match '^LOWERS PROTECTION: NET-LLMNR passes now'
        Test-PlItemBulkSelectable $own[0] | Should -BeTrue -Because 'Select all and -Include * keep a row of the own journal'
        $asFile = @(New-PlPlanFromJournal -Records $recs -Mode Restore -SourceFile (Join-Path $TestDrive 'from-elsewhere.jsonl'))
        $asFile[0].Include | Should -BeFalse
        $asFile[0].Note | Should -Match '^LOWERS PROTECTION, not selected: '
        Test-PlItemBulkSelectable $asFile[0] | Should -BeFalse -Because 'Select all leaves it for a deliberate tick'
        # The journal path itself, as the window passes it, is the own journal.
        $asOwnPath = @(New-PlPlanFromJournal -Records $recs -Mode Restore -SourceFile $script:Pl.JournalPath)
        $asOwnPath[0].Include | Should -BeTrue
        # An entry of the own journal that was recorded on another computer is not "ours".
        $script:Pl.Os.ComputerName = 'OTHERPC'
        $moved = @(New-PlPlanFromJournal -Records $recs -Mode Restore)
        $moved[0].Include | Should -BeFalse
    }

    It 'a restore that drift turned into lowering protection is not applied, and says why' {
        Reset-SeqEnv
        $key = 'Registry|HKLM\SOFTWARE\POLICIES\MICROSOFT\WINDOWS NT\DNSCLIENT|ENABLEMULTICAST'
        Set-SeqValue -Key $key -Value 1
        [void](Invoke-PlPlan -Items @(New-PlPlan -CheckIds @('NET-LLMNR') -Mode Recommended) -Label 'harden')
        $script:SeqBatches.Clear()
        $first = @((Read-PlJournal -Path $script:Pl.JournalPath).Records)
        [void](Invoke-PlPlan -Items @(New-PlPlan -CheckIds @('NET-LLMNR') -Mode Default) -Label 'default')
        Get-SeqValue -Key $key | Should -BeNullOrEmpty
        # Not set fails the check, and the recorded value 1 fails it too: the restore row carries no warning.
        $plan = @(New-PlPlanFromJournal -Records $first -Mode Restore)
        $plan.Count | Should -Be 1
        $plan[0].Include | Should -BeTrue
        $plan[0].Note | Should -Not -Match '^LOWERS PROTECTION'
        # Somebody hardens the setting while the review is open.
        Set-SeqValue -Key $key -Value 0
        $s = Invoke-PlPlan -Items $plan -Label 'restore'
        $s.Applied | Should -Be 0
        $s.Skipped | Should -Be 1
        $plan[0].Status | Should -Be 'Skipped'
        $plan[0].Message | Should -Match 'changed after the plan was made'
        Get-SeqValue -Key $key | Should -Be 0 -Because 'the hardened value stays'
    }

    It 'the journal records what was there when the change was made, text included' {
        Reset-SeqEnv
        $key = 'Registry|HKLM\SOFTWARE\POLICIES\MICROSOFT\WINDOWS NT\DNSCLIENT|ENABLEMULTICAST'
        $plan = @(New-PlPlan -CheckIds @('NET-LLMNR') -Mode Recommended)
        $plan[0].BeforeText | Should -Be '(not set)'
        Set-SeqValue -Key $key -Value 1
        $s = Invoke-PlPlan -Items $plan -Label 'harden'
        $s.Applied | Should -Be 1
        $e = @((Read-PlJournal -Path $script:Pl.JournalPath).Records)[0].Entry
        [bool]$e.before.Exists | Should -BeTrue
        [int]$e.before.Data | Should -Be 1
        [string]$e.beforeText | Should -Match 'REG_DWORD 1 ' -Because 'the text must describe the same state as the recorded value'
        [string]$e.message | Should -Match 'changed after the plan was made'
        # Restoring it returns the value that was really there, not the one the plan showed.
        $r = @(New-PlPlanFromJournal -Records @((Read-PlJournal -Path $script:Pl.JournalPath).Records) -Mode Restore)
        [void](Invoke-PlPlan -Items $r -Label 'restore')
        Get-SeqValue -Key $key | Should -Be 1
    }
}
