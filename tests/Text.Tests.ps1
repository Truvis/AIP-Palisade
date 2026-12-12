#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0'; MaximumVersion = '5.999.999' }
<#
    What Palisade does with text it did not write, and the other findings of the 1.3.2 review.

    Names, command lines and registry data come from the system; change files and snapshots come from other
    people. This suite replays tests/text_corpus.json (written by tests/text_harness.py, whose ports read the
    patterns and character lists from the source) against the real functions, and then tests, one finding at
    a time, what 1.3.2 changed: hidden characters, spreadsheet formulas, long and slow command lines, parts of
    the inventory or of a snapshot that could not be read, journal file handling, exact task and firewall
    rule names, firewall changes that Group Policy overrules.

        python3 tools/build.py
        Invoke-Pester -Path ./tests/Text.Tests.ps1 -Output Detailed

    Nothing on the machine is changed. The tests tagged Windows need Windows cmdlets and are skipped
    elsewhere; the rest runs on Windows PowerShell 5.1 and on PowerShell 7 on any OS.
#>

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:RepoRoot 'dist/Palisade.ps1') -EngineOnly
    Initialize-PlState
    $script:T = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'text_corpus.json') | ConvertFrom-Json
    $script:Rlo = [string][char]0x202E

    function Show-TestText {
        <# Text with everything outside printable ASCII written as \uXXXX, for failure messages. #>
        param([string]$Text)
        $sb = New-Object System.Text.StringBuilder
        foreach ($ch in $Text.ToCharArray()) {
            $c = [int]$ch
            if ($c -ge 32 -and $c -lt 127) { [void]$sb.Append($ch) } else { [void]$sb.AppendFormat('\u{0:X4}', $c) }
        }
        return $sb.ToString()
    }

    function Set-TestOs {
        $script:Pl.IsAdmin = $true
        $script:Pl.ReportDir = $null
        $script:Pl.Os = [pscustomobject]@{
            ComputerName = 'TESTPC'; Build = 26100; Ubr = 1000; DisplayVersion = '24H2'; EditionId = 'Enterprise'; Family = 'Enterprise'
            Caption = 'Test'; ProductType = 1; Arch = 'AMD64'; DomainJoined = $true; Domain = 'contoso.test'; EntraJoined = $false
            MdmEnrolled = $false; ConsoleUser = ''; CurrentUser = 'TESTPC\admin'; CurrentUserSid = 'S-1-5-21-11-22-33-1001'
            RemoteDesktop = $false; RemotePS = $false; IsAdmin = $true; PSVersion = '5.1'; PSEdition = 'Desktop'; LastBoot = $null; Release = $null
        }
    }
}

Describe 'Text from outside, replayed from the text corpus' {
    It 'writes out hidden characters like the model, in names and in text with several lines' {
        $fails = foreach ($k in @($script:T.visible)) {
            $line = ConvertTo-PlVisibleText -Text ([string]$k.text)
            $lines = ConvertTo-PlVisibleText -Text ([string]$k.text) -KeepLines
            if ([string]$line -cne [string]$k.line) { 'name    {0} => {1}, model {2}' -f (Show-TestText $k.text), (Show-TestText $line), (Show-TestText $k.line) }
            if ([string]$lines -cne [string]$k.lines) { 'lines   {0} => {1}, model {2}' -f (Show-TestText $k.text), (Show-TestText $lines), (Show-TestText $k.lines) }
        }
        (@($fails) -join "`n") | Should -Be ''
    }

    It 'makes spreadsheet formulas inert like the model and leaves other cells alone' {
        $fails = foreach ($k in @($script:T.csv)) {
            $cell = ConvertTo-PlCsvCell -Value ([string]$k.value)
            if ([string]$cell -cne [string]$k.cell) { '{0} => {1}, model {2}' -f (Show-TestText $k.value), (Show-TestText $cell), (Show-TestText $k.cell) }
        }
        (@($fails) -join "`n") | Should -Be ''
    }

    It 'leaves numbers, true/false and nothing as they are, and joins a list before judging it' {
        ConvertTo-PlCsvCell -Value $null | Should -BeNullOrEmpty
        ConvertTo-PlCsvCell -Value (-5) | Should -Be (-5)
        (ConvertTo-PlCsvCell -Value (-5)) | Should -BeOfType [int]
        ConvertTo-PlCsvCell -Value $true | Should -BeTrue
        ConvertTo-PlCsvCell -Value '-5' | Should -Be '-5'
        ConvertTo-PlCsvCell -Value @('=a', 'b') | Should -Be "'=a, b"
    }

    It 'writes rows that a CSV reader gets back cell for cell, in a UTF-8 file with a byte order mark' {
        $n = 0
        $fails = foreach ($k in @($script:T.csvRows)) {
            $n++
            $cols = @(for ($i = 0; $i -lt @($k.cells).Count; $i++) { 'C' + $i })
            $o = [ordered]@{}
            for ($i = 0; $i -lt $cols.Count; $i++) { $o[$cols[$i]] = [string]@($k.cells)[$i] }
            $path = Join-Path $TestDrive ('row-' + $n + '.csv')
            Export-PlCsv -Rows @([pscustomobject]$o) -Columns $cols -Path $path
            $bytes = [System.IO.File]::ReadAllBytes($path)
            if ($bytes.Length -lt 3 -or $bytes[0] -ne 0xEF -or $bytes[1] -ne 0xBB -or $bytes[2] -ne 0xBF) { 'row {0}: no byte order mark' -f $n }
            $back = @(Import-Csv -LiteralPath $path)
            if ($back.Count -ne 1) { 'row {0}: {1} rows read back' -f $n, $back.Count; continue }
            for ($i = 0; $i -lt $cols.Count; $i++) {
                $want = [string]@($k.safe)[$i]
                $got = [string]$back[0].($cols[$i])
                if ($got -cne $want) { 'row {0} cell {1}: {2}, model {3}' -f $n, $i, (Show-TestText $got), (Show-TestText $want) }
            }
        }
        (@($fails) -join "`n") | Should -Be ''
    }

    It 'writes the header row also when there are no rows, and returns lines when no file is named' {
        $path = Join-Path $TestDrive 'empty.csv'
        Export-PlCsv -Rows @() -Columns @('A', 'B "x"') -Path $path
        $text = [System.IO.File]::ReadAllText($path)
        $text.TrimStart([char]0xFEFF) | Should -Be ('"A","B ""x"""' + "`r`n")
        @(Import-Csv -LiteralPath $path).Count | Should -Be 0
        $lines = @(Export-PlCsv -Rows @([pscustomobject]@{ A = '=1+1'; B = 2 }) -Columns @('A', 'B'))
        $lines.Count | Should -Be 2
        $lines[0] | Should -Be '"A","B"'
        $lines[1] | Should -Be ('"' + "'=1+1" + '","2"')
        # A column the rows do not have is written empty instead of failing.
        @(Export-PlCsv -Rows @([pscustomobject]@{ A = 'x' }) -Columns @('A', 'Missing')).Count | Should -Be 2
    }

    It 'treats a value as a secret by its name only when it holds text or bytes' {
        $fails = foreach ($k in @($script:T.secret)) {
            $got = [bool](Test-PlSecretName -Name ([string]$k.name) -Type ([string]$k.type))
            if ($got -ne [bool]$k.expect) { '{0} ({1}) => {2}, model {3}' -f $k.name, $k.type, $got, $k.expect }
        }
        (@($fails) -join "`n") | Should -Be ''
        Format-PlRegState -State ([pscustomobject]@{ Exists = $true; Type = 'String'; Data = 'hunter2' }) -Sensitive:(Test-PlSecretName -Name 'DefaultPassword' -Type 'String') | Should -Be '(set - value hidden)'
        Format-PlRegState -State ([pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 1 }) -Sensitive:(Test-PlSecretName -Name 'fPromptForPassword' -Type 'DWord') | Should -Match '^REG_DWORD 1 '
    }

    It 'finds text direction controls and nothing else (ATT&CK T1036.002)' {
        $re = [string](Get-PlRules).bidi.re
        $re | Should -Not -BeNullOrEmpty
        $fails = foreach ($k in @($script:T.bidi)) {
            $got = [bool](Test-PlRegex -Text ([string]$k.text) -Pattern $re)
            if ($got -ne [bool]$k.expect) { '{0}: {1} => {2}, expected {3}' -f $k.why, (Show-TestText $k.text), $got, $k.expect }
        }
        (@($fails) -join "`n") | Should -Be ''
    }

    It 'finds the payload of a command line like the model' {
        if ($env:OS -ne 'Windows_NT') { Set-ItResult -Skipped -Because 'file names in a command line are split the Windows way'; return }
        $fails = foreach ($k in @($script:T.payload)) {
            $got = [string](Get-PlPayloadPath -Command ([string]$k.cmd))
            if ($got -cne [string]$k.expect) { '{0} => {1}, model {2}' -f $k.cmd, $got, $k.expect }
        }
        (@($fails) -join "`n") | Should -Be ''
    }

    It 'cuts long text and says how much is missing' {
        $fails = foreach ($k in @($script:T.limit)) {
            $got = [string](Limit-PlText -Text ([string]$k.text) -Max ([int]$k.max))
            if ($got -cne [string]$k.expect) { 'length {0} max {1} => length {2}, model length {3}' -f ([string]$k.text).Length, $k.max, $got.Length, ([string]$k.expect).Length }
        }
        (@($fails) -join "`n") | Should -Be ''
    }

    It 'finds a setting by its key as typed or as a list shows it, and refuses a text that fits two keys' {
        $fails = foreach ($k in @($script:T.keyText)) {
            $rows = @(foreach ($key in @($k.keys)) { [pscustomobject]@{ Key = [string]$key } })
            $got = @(Find-PlByKey -Rows $rows -Text ([string]$k.text) | ForEach-Object { [string]$_.Key })
            $want = @($k.expect | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
            if (($got -join "`n") -cne ($want -join "`n")) { '{0} over {1} keys => {2} found, model {3}' -f (Show-TestText $k.text), $rows.Count, $got.Count, $want.Count }
        }
        (@($fails) -join "`n") | Should -Be ''
    }
}

Describe 'Keys with hidden characters on the command line' {
    BeforeAll {
        $script:Run = 'REGISTRY|HKCU\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\RUN'
        function New-KeyItem {
            param([string]$Id, [string]$Key)
            return [pscustomobject]@{ CheckId = $Id; Key = $Key; Note = ''; Include = $false; CanApply = $true; Blocked = $false; Override = $false; Trusted = $true }
        }
    }

    It 'ticks the row whose key was copied from a list' {
        $items = @((New-KeyItem 'A' ($script:Run + '|E' + $script:Rlo + 'F')), (New-KeyItem 'B' 'SERVICE|SPOOLER'))
        $r = Select-PlPlanItems -Items $items -Include @($script:Run + '|E<U+202E>F')
        @($r.Unmatched).Count | Should -Be 0
        $items[0].Include | Should -BeTrue
        $items[1].Include | Should -BeFalse
    }

    It 'ticks nothing when the copied text fits two different keys' {
        $items = @((New-KeyItem 'A' ($script:Run + '|G' + $script:Rlo + 'H')), (New-KeyItem 'B' ($script:Run + '|G<U+202E>H')))
        $r = Select-PlPlanItems -Items $items -Include @($script:Run + '|G<U+202E>H')
        @($r.Unmatched) | Should -Be @($script:Run + '|G<U+202E>H')
        @($items | Where-Object { $_.Include }).Count | Should -Be 0
        # The check id still names each row.
        $null = Select-PlPlanItems -Items $items -Include @('A')
        $items[0].Include | Should -BeTrue
        $items[1].Include | Should -BeFalse
    }

    It 'shows inventory specs with hidden characters written out and takes them back that way' {
        $target = [pscustomobject]@{ kind = 'Registry'; path = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run'; name = ('E' + $script:Rlo + 'F'); type = 'String' }
        $inv = @([pscustomobject]@{ Severity = 'High'; SevRank = 4; Kind = 'Autorun'; Name = 'E<U+202E>F'; NonDefault = $true; Reasons = 'x'
                Actions = @([pscustomobject]@{ Label = 'Remove autostart value'; Target = $target; Desired = [pscustomobject]@{ Exists = $false } }) })
        $rows = @(Get-PlInventoryActionRows -Inventory $inv)
        $rows.Count | Should -Be 1
        $rows[0].Key | Should -Be (Get-PlTargetKey $target) -Because 'the key stays what the setting is'
        $rows[0].Spec | Should -Be ((ConvertTo-PlVisibleText -Text (Get-PlTargetKey $target)) + '=Remove autostart value')
        $rows[0].Spec | Should -Not -Match $script:Rlo
        @(Resolve-PlInventoryActionSpec -Specs @([string]$rows[0].Spec) -Rows $rows).Count | Should -Be 1
        @(Resolve-PlInventoryActionSpec -Specs @([string]$rows[0].Key) -Rows $rows).Count | Should -Be 1
        { Resolve-PlInventoryActionSpec -Specs @('Registry|NOPE|<U+202E>') -Rows $rows } | Should -Throw '*No inventory item has the key*'
    }
}

Describe 'Hostile text in the inventory' {
    BeforeEach {
        Initialize-PlState
        $script:Pl.IsAdmin = $true
    }

    It 'shows hidden characters in every text field of an item and keeps what was read' {
        $path = 'C:\Users\Public\photo_high_re' + $script:Rlo + 'gnp.js'
        $it = New-PlInvItem -Kind 'Autorun' -Name ('upd' + [char]0x200B + 'ate' + "`r`n" + 'Signer: Microsoft') -Path $path -Command ('wscript.exe "' + $path + '"' + "`r`n" + 'second line') -Location 'HKCU\...\Run'
        $it.Reasons = 'r'
        $out = Set-PlInvItemVisible -Item $it
        $out.Path | Should -Be 'C:\Users\Public\photo_high_re<U+202E>gnp.js'
        $out.Raw.Path | Should -Be $path -Because 'Open location needs the path as it is'
        $out.Name | Should -Be 'upd<U+200B>ate<U+000D><U+000A>Signer: Microsoft' -Because 'a name has one line'
        $out.Command | Should -Match '<U\+202E>gnp\.js'
        $out.Command | Should -Match "`r`nsecond line" -Because 'a command or a script may have several lines'
        $clean = New-PlInvItem -Kind 'Service' -Name 'Spooler' -Path 'C:\Windows\System32\spoolsv.exe' -Command 'C:\Windows\System32\spoolsv.exe'
        $same = Set-PlInvItemVisible -Item $clean
        $same.Raw | Should -BeNullOrEmpty
        $same.Path | Should -Be 'C:\Windows\System32\spoolsv.exe'
    }

    It 'scores a text direction control once, wherever it sits' {
        Mock Get-PlSignatureInfo { [pscustomobject]@{ Origin = 'ThirdParty'; Signer = 'Contoso'; Company = 'Contoso' } }
        $path = 'C:\Program Files\Contoso\invoice' + $script:Rlo + 'fdp.exe'
        $it = New-PlInvItem -Kind 'Autorun' -Name ('Contoso' + $script:Rlo) -Path $path -Command ('"' + $path + '" /background')
        Measure-PlInvItem -Item $it -Persistence
        @($it.ReasonList | Where-Object { $_ -like 'Text direction control*' }).Count | Should -Be 1
        $it.Score | Should -BeGreaterOrEqual 35
        $plain = New-PlInvItem -Kind 'Autorun' -Name 'Contoso' -Path 'C:\Program Files\Contoso\app.exe' -Command '"C:\Program Files\Contoso\app.exe" /background'
        Measure-PlInvItem -Item $plain -Persistence
        @($plain.ReasonList | Where-Object { $_ -like 'Text direction control*' }).Count | Should -Be 0
    }

    It 'flags a command line longer than Windows can start and looks at the part that could run' {
        $cmd = 'powershell.exe -nop -enc ' + ('QUJD' * 20) + ' ' + ('x' * 40000)
        $ids = @(Get-PlArgHits -Command $cmd | ForEach-Object { [string]$_.id })
        $ids | Should -Contain 'toolong'
        $ids | Should -Contain 'enc'
        $late = ('x ' * 20000) + 'powershell.exe -nop -enc ' + ('QUJD' * 20)
        $ids2 = @(Get-PlArgHits -Command $late | ForEach-Object { [string]$_.id })
        $ids2 | Should -Contain 'toolong'
        $ids2 | Should -Not -Contain 'enc' -Because 'what lies past 32,767 characters cannot be started'
    }

    It 'gives up on a pattern that takes too long, counts it, and answers "no match"' {
        # The textbook pattern that needs exponential time on text that almost matches (OWASP, ReDoS).
        $evil = '^(([a-z])+.)+[A-Z]([a-z])+$'
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        Test-PlRegex -Text (('a' * 40) + '!') -Pattern $evil | Should -BeFalse
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 10 -Because 'a match may take half a second, not minutes'
        # Either the match ran into the timeout and was counted, or this regex engine was simply quick.
        ([int]$script:Pl.RegexTimeouts -eq 1 -or $sw.Elapsed.TotalMilliseconds -lt 400) | Should -BeTrue
        Test-PlRegex -Text 'aaaBaaa' -Pattern $evil | Should -BeTrue
        { Test-PlRegex -Text 'x' -Pattern '(' } | Should -Throw -Because 'a broken pattern is an error, not a slow one'
    }

    It 'stays within its time budget on text built to keep the rules busy, and says so on the item' {
        $text = ('certutil ' * 4000)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $ids = @(Get-PlArgHits -Command $text | ForEach-Object { [string]$_.id })
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 20 -Because 'one command line may cost about a second, whatever it holds'
        $ids | Should -Contain 'toolong'
        $sw.Restart()
        Get-PlPayloadPath -Command ('\\' * 16000) | Should -Be ''
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 20
        $sw.Restart()
        Get-PlExecutablePath -Command (('a.exe' * 8000) + '!') | Should -Not -BeNullOrEmpty
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 20
    }

    It 'looks only at the start of long command lines once a scan has lost enough time to slow ones' {
        $script:Pl.SlowMatchMs = 600000
        $late = ('x ' * 1500) + 'powershell.exe -nop -enc ' + ('QUJD' * 20)
        $ids = @(Get-PlArgHits -Command $late | ForEach-Object { [string]$_.id })
        $ids | Should -Contain 'cutshort'
        $ids | Should -Not -Contain 'enc'
        $early = 'powershell.exe -nop -enc ' + ('QUJD' * 20) + ' ' + ('x ' * 1500)
        @(Get-PlArgHits -Command $early | ForEach-Object { [string]$_.id }) | Should -Contain 'enc'
        # A short command line is checked in full as always.
        @(Get-PlArgHits -Command 'powershell.exe -nop -enc QUJDQUJDQUJDQUJDQUJD' | ForEach-Object { [string]$_.id }) | Should -Not -Contain 'cutshort'
        $script:Pl.SlowMatchMs = 0
        @(Get-PlArgHits -Command $late | ForEach-Object { [string]$_.id }) | Should -Contain 'enc'
    }

    It 'does not let an inventory check pass on a part that could not be read' {
        $wmi = Get-PlCheckById 'PERS-WMI'
        (Test-PlInventoryFinding -Check $wmi -Inventory $null).Status | Should -Be 'N/A'
        (Test-PlInventoryFinding -Check $wmi -Inventory @()).Status | Should -Be 'Pass'
        Add-PlInvError -CheckIds @('PERS-WMI') -Message 'WMI event subscriptions could not be read: access denied'
        $r = Test-PlInventoryFinding -Check $wmi -Inventory @()
        $r.Status | Should -Be 'Error'
        $r.Detail | Should -Match 'access denied'
        # Findings from the part that was read are still reported, with the gap named.
        $hit = New-PlInvItem -Kind 'Persistence' -Name 'consumer' -Command 'cmd /c x'
        Set-PlInvMinSeverity $hit 'High' 'WMI consumer'
        Add-PlFinding $hit 'PERS-WMI'
        [void](Complete-PlInvItem $hit)
        $r2 = Test-PlInventoryFinding -Check $wmi -Inventory @($hit)
        $r2.Status | Should -Be 'Fail'
        $r2.Detail | Should -Match 'may be incomplete'
        # Other checks are not affected by this error.
        (Test-PlInventoryFinding -Check (Get-PlCheckById 'PERS-IFEO') -Inventory @($hit)).Status | Should -Be 'Pass'
    }

    It 'answers "no findings in what you can see" for tasks and remote access tools when not elevated' {
        $script:Pl.IsAdmin = $false
        (Test-PlInventoryFinding -Check (Get-PlCheckById 'PERS-TASKS') -Inventory @()).Status | Should -Be 'Info'
        (Test-PlInventoryFinding -Check (Get-PlCheckById 'RA-RMM') -Inventory @()).Status | Should -Be 'Info'
        (Test-PlInventoryFinding -Check (Get-PlCheckById 'PERS-IFEO') -Inventory @()).Status | Should -Be 'Pass'
    }

    It 'keeps what a collector produced before it failed and marks the checks it feeds' {
        # A stand-in for the collector, not a mock: what it writes before it fails must arrive, and how a mock
        # hands over output is Pester's business. Defined in this test's scope: Get-PlInventory calls the
        # collector by name from here, and a script: function would come after the real one, which the
        # BeforeAll that loads Palisade defines in a scope nearer to this test.
        function Get-PlInvTasks {
            New-PlInvItem -Kind 'Task' -Name 'T1' -Command 'x.exe'
            throw 'boom'
        }
        $items = @(Get-PlInventory -Only @('Tasks'))
        $items.Count | Should -Be 1
        $items[0].Collector | Should -Be 'Tasks'
        foreach ($id in @('PERS-TASKS', 'PRIV-TASKACL', 'RA-RMM')) { $script:Pl.InvErrors.ContainsKey($id) | Should -BeTrue -Because $id }
        $script:Pl.InvErrors.ContainsKey('PERS-WMI') | Should -BeFalse
        (Test-PlInventoryFinding -Check (Get-PlCheckById 'PERS-TASKS') -Inventory $items).Status | Should -Be 'Error'
    }

    It 'names the collectors a check needs, as a flat list' {
        $one = @(Get-PlInvCollectorsFor -CheckIds @('PERS-WMI'))
        $one.Count | Should -Be 1
        $one[0] | Should -Be 'Persistence'
        $rmm = @(Get-PlInvCollectorsFor -CheckIds @('RA-RMM'))
        # Ten parts score their items with Measure-PlInvItem, which tags remote-access tools; Hiding places since 1.15.0.
        $rmm.Count | Should -Be 10
        $rmm | Should -Contain 'Hiding'
        $rmm | Should -Not -Contain 'Policies'
        @(Get-PlInvCollectorsFor -CheckIds @('NO-SUCH')).Count | Should -Be 0
        @(Get-PlInvCollectorsFor -CheckIds @('FW-RULES', 'PERS-TASKS')) | Should -Be @('Tasks', 'Network')
    }

    It 're-checks an inventory check against a fresh read of the parts that feed it' {
        Mock Get-PlInventory { return }
        Mock Send-PlMessage { return }
        Invoke-PlWorkerJob -Job 'Recheck' -JobArgs @{ CheckIds = @('PERS-WMI') }
        Should -Invoke Get-PlInventory -Times 1 -Exactly -ParameterFilter { @($Only).Count -eq 1 -and [string]@($Only)[0] -eq 'Persistence' }
        Should -Invoke Send-PlMessage -Times 1 -Exactly -ParameterFilter { $Type -eq 'InventoryPart' -and @($Data.Collectors).Count -eq 1 -and [string]@($Data.Collectors)[0] -eq 'Persistence' }
        Should -Invoke Send-PlMessage -Times 1 -Exactly -ParameterFilter { $Type -eq 'Rechecked' -and @($Data).Count -eq 1 -and [string]@($Data)[0].Id -eq 'PERS-WMI' -and [string]@($Data)[0].Status -eq 'Pass' }
    }

    It 'uses one index of the inventory for all checks' {
        $a = New-PlInvItem -Kind 'Task' -Name 'a'
        Add-PlFinding $a 'PERS-TASKS'
        Add-PlFinding $a 'RA-RMM'
        $b = New-PlInvItem -Kind 'Service' -Name 'b'
        Add-PlFinding $b 'RA-RMM'
        $inv = @($a, $b, (New-PlInvItem -Kind 'Service' -Name 'c'))
        $map = Get-PlFindingIndex -Inventory $inv
        # .Count of the list itself, not @(...).Count: the lists come from New-Object, which wraps them in a
        # PSObject, and @() of a wrapped List[object] throws "Argument types do not match" (Windows PowerShell
        # 5.1 and PowerShell 7.7 alike). Palisade pipes them instead.
        $map['RA-RMM'].Count | Should -Be 2
        $map['PERS-TASKS'].Count | Should -Be 1
        $map.ContainsKey('PERS-WMI') | Should -BeFalse
        # Another inventory gets another index.
        (Get-PlFindingIndex -Inventory @($b))['RA-RMM'].Count | Should -Be 1
    }
}

Describe 'Text on its way to screens and reports' {
    BeforeEach { Initialize-PlState }

    It 'shows hidden characters in labels, values, results and HTML, and leaves keys alone' {
        $t = [pscustomobject]@{ kind = 'Registry'; path = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run'; name = ('E' + $script:Rlo + 'F'); type = 'String' }
        Get-PlTargetLabel $t | Should -Be 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run\E<U+202E>F'
        Get-PlTargetKey $t | Should -Be ('REGISTRY|HKCU\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\RUN|E' + $script:Rlo + 'F')
        Format-PlState -Target $t -State ([pscustomobject]@{ Exists = $true; Type = 'String'; Data = ('C:\a' + $script:Rlo + 'b.exe') }) | Should -Be 'REG_SZ "C:\a<U+202E>b.exe"'
        Format-PlState -Target $t -State ([pscustomobject]@{ Exists = $true; Type = 'String'; Data = 'C:\plain.exe' }) | Should -Be 'REG_SZ "C:\plain.exe"'
        $e = New-PlEval 'Fail' ('value ' + $script:Rlo) ("line1`r`nline2" + [char]0x1B + '[2J')
        $e.Current | Should -Be 'value <U+202E>'
        $e.Detail | Should -Be "line1`r`nline2<U+001B>[2J"
        ConvertTo-PlHtml ('<b>' + $script:Rlo + "x`r`ny") | Should -Be '&lt;b&gt;&lt;U+202E&gt;x<br>y'
        (New-PlPlanItem -Target $t -Before $null -Desired ([pscustomobject]@{ Exists = $false }) -Action 'Inventory' -Title ('Remove ' + $script:Rlo + 'x')).Title | Should -Be 'Remove <U+202E>x'
    }

    It 'writes a change report as CSV that a spreadsheet will not run' {
        $entry = [pscustomobject]@{ time = '2026-12-01T00:00:00Z'; computer = 'PC'; user = 'u'; batch = 'b'; action = 'Restore'; source = 's'; checkId = ''
            title = "=cmd|' /C calc'!A0"; kind = 'Registry'; location = '+HKCU\x'; beforeText = '-1'; afterText = '@SUM(A1)'; verifiedText = 'ok'; result = 'Applied'
            message = ''; reboot = $false; reversible = $true; id = 'e1' }
        $path = Join-Path $TestDrive 'changes.csv'
        Export-PlChangeCsv -Records @([pscustomobject]@{ Entry = $entry }) -Path $path
        $row = @(Import-Csv -LiteralPath $path)[0]
        $row.Title | Should -Be "'=cmd|' /C calc'!A0"
        $row.Setting | Should -Be "'+HKCU\x"
        $row.Before | Should -Be '-1' -Because 'a plain number cannot carry a formula'
        $row.Requested | Should -Be "'@SUM(A1)"
        $row.Reversible | Should -Be 'True'
        Export-PlChangeCsv -Records @() -Path $path
        @(Import-Csv -LiteralPath $path).Count | Should -Be 0
        ([System.IO.File]::ReadAllText($path)) | Should -Match '"TimeUtc","Computer"'
    }

    It 'groups journal batches for display without touching the entries' {
        $mk = { param($batch, $user) [pscustomobject]@{ Line = 1; Trusted = $true; Entry = [pscustomobject]@{ id = [guid]::NewGuid().ToString(); batch = $batch; time = '2026-12-01T00:00:00Z'; result = 'Applied'; source = 's'; action = 'Harden'; computer = 'PC'; user = $user } } }
        $evil = 'b' + $script:Rlo + '1'
        $rows = @(Get-PlJournalBatches -Records @((& $mk $evil ('adm' + $script:Rlo + 'in'))))
        $rows.Count | Should -Be 1
        $rows[0].Batch | Should -Be 'b<U+202E>1'
        $rows[0].User | Should -Be 'adm<U+202E>in'
        [string]$rows[0].Records[0].Entry.batch | Should -Be $evil -Because 'the entry itself is what a restore reads'
    }
}

Describe 'Reference snapshots: an area that was not read' {
    BeforeEach {
        Initialize-PlState
        Set-TestOs
    }

    It 'leaves out areas that could not be read now or when the reference was saved, and says so' {
        $ref = [pscustomobject]@{ format = 1; computer = 'REF'; created = '2026-12-01T00:00:00Z'; elevated = $true
            os = [pscustomobject]@{ Caption = 'Test'; EditionId = 'Enterprise'; Build = 26100; DisplayVersion = '24H2' }
            areas = @($script:PlSnapshotAreas)
            unread = @([pscustomobject]@{ area = 'Task'; why = 'Task Scheduler service not running' })
            entries = @(
                [pscustomobject]@{ Area = 'Service'; Key = 'S1'; Label = 's1'; Value = 'Manual'; CheckId = '' },
                [pscustomobject]@{ Area = 'FirewallRule'; Key = 'F1'; Label = 'f1'; Value = 'True Inbound Allow'; CheckId = '' },
                [pscustomobject]@{ Area = 'Policy'; Key = 'P1'; Label = 'p1'; Value = '1'; CheckId = '' }) }
        $cur = @(
            [pscustomobject]@{ Area = 'Service'; Key = 'S1'; Label = 's1'; Value = 'Disabled'; CheckId = '' },
            [pscustomobject]@{ Area = 'Task'; Key = 'T1'; Label = 't1'; Value = 'Enabled'; CheckId = '' },
            [pscustomobject]@{ Area = 'Policy'; Key = 'P1'; Label = 'p1'; Value = '1'; CheckId = '' })
        $unread = @([ordered]@{ area = 'FirewallRule'; why = 'access denied' })
        $rows = @(Compare-PlSnapshot -Reference $ref -Entries $cur -Unread $unread)
        $rows.Count | Should -Be 1 -Because 'only the service differs among the areas both sides read'
        $rows[0].Key | Should -Be 'S1'
        @($rows | Where-Object { $_.Area -in @('Task', 'FirewallRule') }).Count | Should -Be 0
        $sum = Get-PlDriftSummary -Reference $ref -Rows $rows -Unread $unread
        $sum | Should -Match 'NOT COMPARED: FirewallRule \(not read now: access denied\); Task \(not read when the reference was saved: Task Scheduler service not running\)'
        # Without the lists, everything is compared as before (a snapshot saved by 1.3.1 has no "unread").
        $old = [pscustomobject]@{ format = 1; computer = 'REF'; created = '2026-12-01T00:00:00Z'; elevated = $true; os = $ref.os; entries = $ref.entries }
        @(Compare-PlSnapshot -Reference $old -Entries $cur).Count | Should -Be 3
        # Such a reference holds no startup areas (1.10.0) and no event logs (1.11.0): those three are named as not compared, and nothing else is.
        (Get-PlDriftSummary -Reference $old -Rows @()) | Should -Match 'NOT COMPARED: EventLog \(not recorded in the reference[^;)]*\); StartupItem \(not recorded in the reference[^;)]*\); StartupKey \(not recorded in the reference[^;)]*\)\. Differences'
    }

    It 'records unread areas as a flat list of area and reason' {
        Add-PlSnapshotUnread -Area 'Audit' -Why 'auditpol /backup failed (5)'
        Add-PlSnapshotUnread -Area 'Feature' -Why 'needs an administrator'
        $u = @(Get-PlSnapshotUnread)
        $u.Count | Should -Be 2
        [string]$u[0].area | Should -Be 'Audit'
        [string]$u[1].why | Should -Be 'needs an administrator'
        $json = ConvertTo-PlJson -InputObject ([ordered]@{ unread = $u })
        @((ConvertFrom-PlJson -Json $json).unread).Count | Should -Be 2
    }

    It 'refuses a snapshot file far larger than any snapshot, and shows rows with nothing hidden' {
        $path = Join-Path $TestDrive 'big.json'
        [System.IO.File]::WriteAllText($path, '{"format":1,"entries":[]}')
        $keep = $script:PlMaxSnapshotBytes
        try {
            $script:PlMaxSnapshotBytes = 10
            { Read-PlSnapshot -Path $path } | Should -Throw '*at most*'
        }
        finally { $script:PlMaxSnapshotBytes = $keep }
        (Read-PlSnapshot -Path $path).format | Should -Be 1
        $ref = [pscustomobject]@{ format = 1; entries = @([pscustomobject]@{ Area = 'Policy'; Key = 'K'; Label = ('l' + $script:Rlo); Value = ('v' + $script:Rlo); CheckId = '' }) }
        $rows = @(Compare-PlSnapshot -Reference $ref -Entries @())
        $rows[0].Setting | Should -Be 'l<U+202E>'
        $rows[0].Reference | Should -Be 'v<U+202E>'
    }
}

Describe 'Journal file handling' {
    BeforeEach { Initialize-PlState }

    It 'gives an entry its own line when the last line has no line break, and keeps the chain' {
        $p = Join-Path $TestDrive ('nl-' + [guid]::NewGuid().ToString('N') + '.jsonl')
        [void](Add-PlJournalEntry -Entry ([ordered]@{ v = 1; id = 'a'; batch = 'b'; time = '2026-12-01T00:00:00Z' }) -Path $p)
        $bytes = [System.IO.File]::ReadAllBytes($p)
        [System.IO.File]::WriteAllBytes($p, [byte[]]@($bytes | Select-Object -First ($bytes.Length - 1)))
        [void](Add-PlJournalEntry -Entry ([ordered]@{ v = 1; id = 'c'; batch = 'b'; time = '2026-12-01T00:00:01Z' }) -Path $p)
        # Not wrapped in @( ): Read-PlSharedLines hands back its array as one object.
        $lines = Read-PlSharedLines -Path $p
        $lines.Count | Should -Be 2
        $r = Test-PlJournalText -Lines $lines
        $r.ChainOk | Should -BeTrue
        $r.Count | Should -Be 2
    }

    It 'fails at once when the journal folder is missing, instead of waiting for a lock' {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        { Open-PlJournalStream -Path (Join-Path $TestDrive 'no-such-folder/changes.jsonl') -TimeoutSeconds 15 } | Should -Throw
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 8
    }

    It 'refuses to read a journal or change file beyond the size limit' {
        $p = Join-Path $TestDrive 'big.jsonl'
        [System.IO.File]::WriteAllText($p, ('x' * 100))
        $keep = $script:PlMaxJournalBytes
        try {
            $script:PlMaxJournalBytes = 10
            { Read-PlSharedLines -Path $p } | Should -Throw '*reads journals and change files up to*'
        }
        finally { $script:PlMaxJournalBytes = $keep }
        (Read-PlSharedLines -Path $p).Count | Should -Be 1
    }

    It 'knows its own journal from a change file' {
        $script:Pl.JournalPath = Join-Path $TestDrive 'changes.jsonl'
        Test-PlOwnJournal -Path '' | Should -BeTrue
        Test-PlOwnJournal -Path $script:Pl.JournalPath | Should -BeTrue
        Test-PlOwnJournal -Path (Join-Path $TestDrive 'CHANGES.JSONL') | Should -BeTrue -Because 'Windows paths ignore case'
        Test-PlOwnJournal -Path (Join-Path $TestDrive 'other.jsonl') | Should -BeFalse
        $script:Pl.JournalPath = $null
        Test-PlOwnJournal -Path (Join-Path $TestDrive 'other.jsonl') | Should -BeFalse
    }
}

Describe 'Journal file locking' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeEach { Initialize-PlState }

    It 'lets readers in while the journal is open for an append, and makes a second writer wait' {
        $p = Join-Path $TestDrive ('lock-' + [guid]::NewGuid().ToString('N') + '.jsonl')
        [void](Add-PlJournalEntry -Entry ([ordered]@{ v = 1; id = 'a'; batch = 'b'; time = '2026-12-01T00:00:00Z' }) -Path $p)
        $writer = Open-PlJournalStream -Path $p -TimeoutSeconds 5
        try {
            (Read-PlSharedLines -Path $p).Count | Should -Be 1 -Because 'the window reads the journal while the worker writes'
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            { Open-PlJournalStream -Path $p -TimeoutSeconds 1 } | Should -Throw '*in use by another program*'
            $sw.Elapsed.TotalSeconds | Should -BeGreaterThan 0.8
            { Add-PlJournalEntry -Entry ([ordered]@{ v = 1; id = 'x'; batch = 'b'; time = '2026-12-01T00:00:02Z' }) -Path $p -TimeoutSeconds 1 } | Should -Throw '*in use by another program*'
        }
        finally { $writer.Dispose() }
        [void](Add-PlJournalEntry -Entry ([ordered]@{ v = 1; id = 'c'; batch = 'b'; time = '2026-12-01T00:00:03Z' }) -Path $p)
        (Read-PlJournal -Path $p).Count | Should -Be 2
        # A reader that holds the file open does not stop the append.
        $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        $reader = [System.IO.File]::Open($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
        try { [void](Add-PlJournalEntry -Entry ([ordered]@{ v = 1; id = 'd'; batch = 'b'; time = '2026-12-01T00:00:04Z' }) -Path $p -TimeoutSeconds 2) }
        finally { $reader.Dispose() }
        (Read-PlJournal -Path $p).Count | Should -Be 3
        (Read-PlJournal -Path $p).ChainOk | Should -BeTrue
    }
}

Describe 'Exact names for scheduled tasks and firewall rules' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeAll {
        function New-TestTask {
            param([string]$Path, [string]$Name)
            return New-CimInstance -ClassName 'MSFT_ScheduledTask' -Namespace 'Root/Microsoft/Windows/TaskScheduler' -ClientOnly -Property @{ TaskName = $Name; TaskPath = $Path }
        }
    }

    It 'never treats a task name as a pattern' {
        $all = @((New-TestTask '\' 'A1'), (New-TestTask '\' 'A[1]'), (New-TestTask '\Vendor\' 'Update'))
        Mock Get-ScheduledTask {
            if ($TaskName) { return @($all | Where-Object { $_.TaskName -like $TaskName -and $_.TaskPath -like $TaskPath }) }
            return $all
        }
        Mock Disable-ScheduledTask { return }
        Mock Enable-ScheduledTask { return }
        Get-PlExactTask -TaskPath '\' -TaskName '*' | Should -BeNullOrEmpty -Because 'no task is called *'
        (Get-PlExactTask -TaskPath '\' -TaskName 'A[1]').TaskName | Should -Be 'A[1]' -Because 'as a pattern, A[1] means A1'
        (Get-PlExactTask -TaskPath '\vendor\' -TaskName 'update').TaskName | Should -Be 'Update'
        Get-PlExactTask -TaskPath '\*\' -TaskName 'Update' | Should -BeNullOrEmpty
        (Get-PlTaskState -TaskPath '\' -TaskName '*').Exists | Should -BeFalse
        { Set-PlTaskState -TaskPath '\' -TaskName '*' -Desired ([pscustomobject]@{ Exists = $true; Enabled = $false }) } | Should -Throw '*was not found*'
        Should -Invoke Disable-ScheduledTask -Times 0 -Exactly
        Set-PlTaskState -TaskPath '\' -TaskName 'A[1]' -Desired ([pscustomobject]@{ Exists = $true; Enabled = $false })
        Should -Invoke Disable-ScheduledTask -Times 1 -Exactly -ParameterFilter { $null -ne $InputObject -and [string]@($InputObject)[0].TaskName -eq 'A[1]' -and -not $TaskName }
    }

    It 'never treats a firewall rule name as a pattern' {
        # Not $all: the mock body sees the parameters of the command it stands in for, and Get-NetFirewallRule has
        # an -All switch, so there $all is that switch.
        $rules = @([pscustomobject]@{ Name = 'Rule1' }, [pscustomobject]@{ Name = 'Rule[1]' }, [pscustomobject]@{ Name = '{GUID}' })
        Mock Get-NetFirewallRule {
            if ($Name) { return @($rules | Where-Object { $_.Name -like $Name[0] }) }
            return $rules
        }
        Mock Disable-NetFirewallRule { return }
        Get-PlExactFwRule -Name '*' | Should -BeNullOrEmpty
        (Get-PlExactFwRule -Name 'Rule[1]').Name | Should -Be 'Rule[1]'
        (Get-PlExactFwRule -Name 'rule1').Name | Should -Be 'Rule1'
        (Get-PlFwRuleState -Name '*').Exists | Should -BeFalse
        { Set-PlFwRuleState -Name '*' -Desired ([pscustomobject]@{ Exists = $true; Enabled = $false }) } | Should -Throw '*was not found*'
        Should -Invoke Disable-NetFirewallRule -Times 0 -Exactly
    }
}

Describe 'Firewall profile values the local store can hold' {
    BeforeAll {
        # Set-NetFirewallProfile exists on Windows only, and Pester can only mock commands that exist. The tests
        # write to a profile called PalisadeTest, which no computer has: even a call that reached the real
        # cmdlet would change nothing.
        if (-not (Get-Command -Name 'Set-NetFirewallProfile' -ErrorAction SilentlyContinue)) {
            function script:Set-NetFirewallProfile {
                [CmdletBinding()]
                param([Alias('Profile')][string[]]$Name, $Enabled, $DefaultInboundAction, $AllowInboundRules, $LogBlocked, $LogMaxSizeKilobytes)
                throw 'Set-NetFirewallProfile is Windows only.'
            }
        }
        $script:FwProps = @('Enabled', 'DefaultInboundAction', 'AllowInboundRules', 'LogBlocked', 'LogMaxSizeKilobytes')
        function New-FwState {
            param([string]$Local)
            return [pscustomobject]@{ Exists = $true; Local = $Local; Effective = $null }
        }
        function New-FwTarget {
            param([string]$Prop)
            return [pscustomobject]@{ kind = 'FwProfile'; profile = 'PalisadeTest'; prop = $Prop }
        }
    }
    BeforeEach {
        Initialize-PlState
        Set-TestOs
        $script:Pl.JournalPath = Join-Path $TestDrive ('fwp-' + [guid]::NewGuid().ToString('N') + '.jsonl')
        $script:FwCalls = New-Object System.Collections.Generic.List[object]
        $script:FwRefuses = $false
        $script:FwStore = @{}
        Mock Set-NetFirewallProfile {
            # A param block of its own: without one, Pester 5.9 hands the body its parameters as variables and in
            # $args, and leaves $PSBoundParameters empty (Windows PowerShell 5.1 and PowerShell 7 alike).
            [CmdletBinding()]
            param([Alias('Profile')][string[]]$Name, $Enabled, $DefaultInboundAction, $AllowInboundRules, $LogBlocked, $LogMaxSizeKilobytes)
            foreach ($p in $script:FwProps) {
                if (-not $PSBoundParameters.ContainsKey($p)) { continue }
                $val = $PSBoundParameters[$p]
                $script:FwCalls.Add([pscustomobject]@{ Prop = $p; Value = [string]$val; Type = $val.GetType().Name })
                if ($script:FwRefuses -and [string]$val -eq 'NotConfigured') { throw 'NotConfigured is valid only when configuring a Group Policy object.' }
                $script:FwStore[$p] = [string]$val
            }
        }
    }

    It 'gives every firewall setting of the catalog a Windows default that can be written' {
        $seen = 0
        foreach ($c in @((Get-PlCatalog).checks)) {
            # The targets as the catalog lists them: checks whose targets depend on the machine are not asked.
            foreach ($t in @(Get-PlList (Get-PlField $c 'targets'))) {
                if ([string](Get-PlField $t 'kind') -ne 'FwProfile' -or [bool](Get-PlField $t 'readonly' $false)) { continue }
                $seen++
                $setting = [string]$t.prop
                $script:PlFwComputerDefaults.ContainsKey($setting) | Should -BeTrue -Because ($setting + ' needs a documented default for NotConfigured to stand for')
                $d = Get-PlDesiredState -Target $t -Mode Default
                $d | Should -Not -BeNullOrEmpty -Because $setting
                if ($setting -eq 'LogMaxSizeKilobytes') {
                    $n = [uint64]0
                    [uint64]::TryParse([string]$d.Local, [ref]$n) | Should -BeTrue -Because 'the cmdlet takes a number; 1.3.1 planned the text NotConfigured here, which no cast accepts'
                    $n | Should -Be 4096
                }
                if ($setting -eq 'Enabled') { [string]$d.Local | Should -Be 'True' -Because 'the firewall switch is never left to how a missing value is read' }
            }
        }
        $seen | Should -BeGreaterThan 10
    }

    It 'writes the documented default for the log size when NotConfigured is asked for' {
        Set-PlFwProfileState -Profile 'PalisadeTest' -Prop 'LogMaxSizeKilobytes' -Desired (New-FwState 'NotConfigured')
        $script:FwCalls.Count | Should -Be 1
        $script:FwCalls[0].Value | Should -Be '4096'
        $script:FwCalls[0].Type | Should -Be 'UInt64'
        Set-PlFwProfileState -Profile 'PalisadeTest' -Prop 'LogMaxSizeKilobytes' -Desired (New-FwState '16384')
        $script:FwCalls[1].Value | Should -Be '16384'
        $script:FwCalls[1].Type | Should -Be 'UInt64'
    }

    It 'refuses a log size that is not a number of kilobytes before it reaches the cmdlet' {
        foreach ($bad in @('', 'abc', '0', '-1', '16 MB')) {
            { Set-PlFwProfileState -Profile 'PalisadeTest' -Prop 'LogMaxSizeKilobytes' -Desired (New-FwState $bad) } | Should -Throw '*number of kilobytes*' -Because ("'" + $bad + "'")
        }
        $script:FwCalls.Count | Should -Be 0
        { Set-PlFwProfileState -Profile 'PalisadeTest' -Prop 'LogBlocked' -Desired (New-FwState '') } | Should -Throw '*no value to write*'
        $script:FwCalls.Count | Should -Be 0
    }

    It 'writes True for the firewall switch when NotConfigured is asked for' {
        Set-PlFwProfileState -Profile 'PalisadeTest' -Prop 'Enabled' -Desired (New-FwState 'NotConfigured')
        $script:FwCalls.Count | Should -Be 1
        $script:FwCalls[0].Value | Should -Be 'True'
    }

    It 'tries NotConfigured first and writes the documented default only when the local store refuses it' {
        Set-PlFwProfileState -Profile 'PalisadeTest' -Prop 'DefaultInboundAction' -Desired (New-FwState 'NotConfigured')
        (@($script:FwCalls | ForEach-Object { $_.Value }) -join ',') | Should -Be 'NotConfigured' -Because 'a restore puts back exactly what was there when Windows allows it'
        $script:FwCalls.Clear()
        $script:FwRefuses = $true
        Set-PlFwProfileState -Profile 'PalisadeTest' -Prop 'DefaultInboundAction' -Desired (New-FwState 'NotConfigured')
        (@($script:FwCalls | ForEach-Object { $_.Value }) -join ',') | Should -Be 'NotConfigured,Block'
        $script:FwCalls.Clear()
        Set-PlFwProfileState -Profile 'PalisadeTest' -Prop 'LogBlocked' -Desired (New-FwState 'NotConfigured')
        (@($script:FwCalls | ForEach-Object { $_.Value }) -join ',') | Should -Be 'NotConfigured,False'
        $script:FwCalls.Clear()
        Set-PlFwProfileState -Profile 'PalisadeTest' -Prop 'AllowInboundRules' -Desired (New-FwState 'NotConfigured')
        (@($script:FwCalls | ForEach-Object { $_.Value }) -join ',') | Should -Be 'NotConfigured,True'
    }

    It 'does not retry an explicit value that the cmdlet refuses' {
        Mock Set-NetFirewallProfile { throw 'Access is denied.' }
        { Set-PlFwProfileState -Profile 'PalisadeTest' -Prop 'LogBlocked' -Desired (New-FwState 'True') } | Should -Throw '*Access is denied*'
        Should -Invoke Set-NetFirewallProfile -Times 1 -Exactly
        { Set-PlFwProfileState -Profile 'PalisadeTest' -Prop 'LogBlocked' -Desired (New-FwState 'NotConfigured') } | Should -Throw '*Access is denied*' -Because 'when the documented default is refused too, the error is reported'
        Should -Invoke Set-NetFirewallProfile -Times 3 -Exactly
    }

    It 'takes the documented default for NotConfigured, and never the other way round' {
        $cases = @(
            @{ Prop = 'DefaultInboundAction'; A = 'Block'; B = 'NotConfigured'; Same = $true }
            @{ Prop = 'DefaultInboundAction'; A = 'Allow'; B = 'NotConfigured'; Same = $false }
            @{ Prop = 'DefaultInboundAction'; A = 'NotConfigured'; B = 'Block'; Same = $false }
            @{ Prop = 'DefaultInboundAction'; A = 'NotConfigured'; B = 'NotConfigured'; Same = $true }
            @{ Prop = 'DefaultInboundAction'; A = 'block'; B = 'Block'; Same = $true }
            @{ Prop = 'Enabled'; A = 'True'; B = 'NotConfigured'; Same = $true }
            @{ Prop = 'Enabled'; A = 'False'; B = 'NotConfigured'; Same = $false }
            @{ Prop = 'Enabled'; A = 'NotConfigured'; B = 'True'; Same = $false }
            @{ Prop = 'LogBlocked'; A = 'False'; B = 'NotConfigured'; Same = $true }
            @{ Prop = 'AllowInboundRules'; A = 'True'; B = 'NotConfigured'; Same = $true }
            @{ Prop = 'LogMaxSizeKilobytes'; A = '4096'; B = 'NotConfigured'; Same = $true }
            @{ Prop = 'LogMaxSizeKilobytes'; A = '16384'; B = 'NotConfigured'; Same = $false }
            @{ Prop = 'LogMaxSizeKilobytes'; A = '16384'; B = '4096'; Same = $false }
            @{ Prop = 'NotifyOnListen'; A = 'True'; B = 'NotConfigured'; Same = $false }
        )
        foreach ($k in $cases) {
            Test-PlStateEqual -Target (New-FwTarget $k.Prop) -A (New-FwState $k.A) -B (New-FwState $k.B) | Should -Be $k.Same -Because ('{0}: {1} against a requested {2}' -f $k.Prop, $k.A, $k.B)
        }
    }

    It 'applies a recorded NotConfigured through the real setter, whether or not the local store takes it' {
        foreach ($refuses in @($false, $true)) {
            foreach ($case in @(@{ Prop = 'LogMaxSizeKilobytes'; Now = '16384'; Lands = '4096' }, @{ Prop = 'LogBlocked'; Now = 'True'; Lands = 'False' }, @{ Prop = 'Enabled'; Now = 'False'; Lands = 'True' })) {
                $script:FwRefuses = $refuses
                $setting = [string]$case.Prop
                $script:FwStore = @{}
                $script:FwStore[$setting] = [string]$case.Now
                Mock Get-PlFwProfileState { $l = [string]$script:FwStore[$Prop]; [pscustomobject]@{ Exists = $true; Local = $l; Effective = (Resolve-PlFwEffective -Prop $Prop -Value $l) } }
                $t = New-FwTarget $setting
                $item = New-PlPlanItem -Target $t -Before (Get-PlTargetState $t) -Desired (New-FwState 'NotConfigured') -Action 'Restore' -CheckId 'FW-TEST' -Title 'Firewall setting'
                $s = Invoke-PlPlan -Items @($item) -Label 'fw'
                $store = 'takes'; if ($refuses) { $store = 'refuses' }
                $why = '{0}, local store {1} NotConfigured' -f $setting, $store
                $s.Failed | Should -Be 0 -Because $why
                $s.NotEffective | Should -Be 0 -Because $why
                $s.Applied | Should -Be 1 -Because $why
                $wrote = [string]$script:FwStore[$setting]
                if ($wrote -ne 'NotConfigured') {
                    $wrote | Should -Be $case.Lands -Because $why
                    $item.Message | Should -Match 'documents as the default' -Because 'the journal says what was written'
                }
                (Resolve-PlFwEffective -Prop $setting -Value $wrote) | Should -Be $case.Lands -Because $why
            }
        }
    }

    It 'plans nothing for the firewall checks when Revert to defaults meets a clean local store' {
        Mock Get-PlThirdPartyFirewall { $null }
        # Published Get-NetFirewallProfile output of clean installs shows the switch and the log size written
        # out and the other settings as NotConfigured; a store that has the documented defaults written out is
        # the same configuration and must plan nothing either.
        foreach ($written in @($false, $true)) {
            $script:FwWritten = $written
            Mock Get-PlFwProfileState {
                $l = 'NotConfigured'
                if ($Prop -eq 'Enabled') { $l = 'True' } elseif ($Prop -eq 'LogMaxSizeKilobytes') { $l = '4096' } elseif ($script:FwWritten) { $l = [string]$script:PlFwComputerDefaults[$Prop] }
                [pscustomobject]@{ Exists = $true; Local = $l; Effective = (Resolve-PlFwEffective -Prop $Prop -Value $l) }
            }
            foreach ($id in @('FW-ENABLED', 'FW-INBOUND', 'FW-LOGDROP', 'FW-PUBLICSHIELD')) {
                (Test-PlApplies -Check (Get-PlCheckById $id)).Applies | Should -BeTrue -Because ($id + ' must be planned here, or this test proves nothing')
                $plan = @(New-PlPlan -CheckIds @($id) -Mode Default)
                (@($plan | ForEach-Object { $_.Location + ': ' + $_.BeforeText + ' -> ' + $_.AfterText }) -join '; ') | Should -Be '' -Because ($id + ' on a clean install')
            }
        }
        # The same plan from a hardened store has work to do, and asks for a number where the log size goes.
        Mock Get-PlFwProfileState {
            $l = 'True'; if ($Prop -eq 'LogMaxSizeKilobytes') { $l = '16384' }
            [pscustomobject]@{ Exists = $true; Local = $l; Effective = $l }
        }
        $plan = @(New-PlPlan -CheckIds @('FW-LOGDROP') -Mode Default)
        $plan.Count | Should -Be 6 -Because 'three profiles, logging and log size'
        $sizes = @($plan | Where-Object { [string]$_.Target.prop -eq 'LogMaxSizeKilobytes' })
        $sizes.Count | Should -Be 3
        foreach ($it in $sizes) { [string]$it.After.Local | Should -Be '4096' }
        Should -Invoke Set-NetFirewallProfile -Times 0 -Exactly
    }
}

Describe 'Results that say what happened' {
    BeforeAll {
        $script:FwTarget = [pscustomobject]@{ kind = 'FwProfile'; profile = 'Public'; prop = 'Enabled'; rec = 'True'; cmp = 'in'; ok = @('True') }
        function New-FwItem {
            $before = Get-PlTargetState $script:FwTarget
            return New-PlPlanItem -Target $script:FwTarget -Before $before -Desired ([pscustomobject]@{ Exists = $true; Local = 'True'; Effective = $null }) -Action 'Harden' -CheckId 'FW-TEST' -Title 'Firewall on'
        }
    }
    BeforeEach {
        Initialize-PlState
        Set-TestOs
        $script:Pl.JournalPath = Join-Path $TestDrive ('fw-' + [guid]::NewGuid().ToString('N') + '.jsonl')
        $script:Fw = @{ Local = 'False'; Effective = 'False'; Policy = '' }
        Mock Get-PlFwProfileState { [pscustomobject]@{ Exists = $true; Local = $script:Fw.Local; Effective = $script:Fw.Effective } }
        Mock Set-PlFwProfileState {
            $script:Fw.Local = [string](Get-PlField $Desired 'Local')
            # Group Policy, when it sets the value, decides what is in force; otherwise the local value does.
            if ($script:Fw.Policy) { $script:Fw.Effective = $script:Fw.Policy } else { $script:Fw.Effective = $script:Fw.Local }
        }
    }

    It 'reports a firewall change as applied when the value in force follows' {
        $it = New-FwItem
        $s = Invoke-PlPlan -Items @($it) -Label 'fw'
        $s.Applied | Should -Be 1
        $s.NotEffective | Should -Be 0
        $it.Status | Should -Be 'Applied'
    }

    It 'reports a firewall change that Group Policy overrules as not effective, and journals it' {
        $script:Fw.Policy = 'False'
        $it = New-FwItem
        $s = Invoke-PlPlan -Items @($it) -Label 'fw'
        $s.Applied | Should -Be 0
        $s.NotEffective | Should -Be 1
        $it.Status | Should -Be 'NotEffective'
        $it.Message | Should -Match 'Group Policy'
        $script:Fw.Local | Should -Be 'True' -Because 'the local value was written'
        $j = Read-PlJournal -Path $script:Pl.JournalPath
        $j.Count | Should -Be 1
        [string]$j.Records[0].Entry.result | Should -Be 'NotEffective'
    }

    It 'does not call a setting "already compliant" when the local value is set and policy applies another' {
        $script:Fw = @{ Local = 'True'; Effective = 'False'; Policy = 'False' }
        $it = New-FwItem
        $s = Invoke-PlPlan -Items @($it) -Label 'fw'
        $s.NoChange | Should -Be 0
        $s.NotEffective | Should -Be 1
        $it.Status | Should -Be 'NotEffective'
        $it.Message | Should -Match 'Group Policy'
        (Read-PlJournal -Path $script:Pl.JournalPath).Count | Should -Be 0 -Because 'nothing was written, so there is nothing to undo'
    }

    It 'reads a signature age that does not fit a signed number' {
        Mock Get-PlMpStatus { [pscustomobject]@{ AntivirusSignatureAge = [uint32]::MaxValue; AntivirusSignatureLastUpdated = $null; AMEngineVersion = '0'; AMProductVersion = '0' } }
        $r = Test-PlSignatureAge -Check $null -Inventory $null
        $r.Status | Should -Be 'Fail'
        $r.Current | Should -Match 'signature age of [\d\W]+ days'
        Mock Get-PlMpStatus { [pscustomobject]@{ AntivirusSignatureAge = [uint32]2; AntivirusSignatureLastUpdated = (Get-Date); AMEngineVersion = '1'; AMProductVersion = '4' } }
        (Test-PlSignatureAge -Check $null -Inventory $null).Status | Should -Be 'Pass'
        Mock Get-PlMpStatus { [pscustomobject]@{ AntivirusSignatureAge = $null } }
        (Test-PlSignatureAge -Check $null -Inventory $null).Status | Should -Be 'Error'
    }

    It 'stops a missing tool from reading as a success' {
        { Invoke-PlNative -FilePath (Join-Path $TestDrive 'no-such-tool.exe') -Arguments @('/x') } | Should -Throw '*Tool not found*'
    }

    It 'flags a change file that points an existing autostart value at another program' {
        $run = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; name = 'Updater'; type = 'String' }
        $now = [pscustomobject]@{ Exists = $true; Type = 'String'; Data = 'C:\Program Files\App\updater.exe' }
        $other = [pscustomobject]@{ Exists = $true; Type = 'String'; Data = 'C:\Users\Public\evil.exe' }
        Get-PlWeakeningNote -Target $run -Before $now -Desired $other -CheckId '' | Should -Match '^Changes what an existing autostart'
        Get-PlWeakeningNote -Target $run -Before ([pscustomobject]@{ Exists = $false }) -Desired $other -CheckId '' | Should -Match '^Re-creates an autostart'
        Get-PlWeakeningNote -Target $run -Before $now -Desired $now -CheckId '' | Should -Be ''
        Get-PlWeakeningNote -Target $run -Before $now -Desired ([pscustomobject]@{ Exists = $false }) -CheckId '' | Should -Be '' -Because 'removing an autostart entry lowers nothing'
    }

    It 'keeps the system audit setting when the backup also holds a row for one user' {
        $lines = @(
            'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value',
            'PC,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3',
            'PC,S-1-5-21-11-22-33-1001,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success,,1'
        )
        $t = ConvertFrom-PlAuditCsv -Lines $lines
        $t['{0CCE9215-69AE-11D9-BED3-505054503030}'] | Should -Be 3 -Because 'the row of one user is not the setting of the computer'
        $t.Count | Should -Be 1
    }

    It 'allows a per-interface NetBIOS setting from a change file whatever the case of its path' {
        $guid = '{11111111-2222-3333-4444-555555555555}'
        $tail = '\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_' + $guid
        foreach ($path in @(('HKLM' + $tail), ('hklm' + $tail.ToLowerInvariant()), ('HKLM' + $tail.ToUpperInvariant()))) {
            $r = Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'Registry'; path = $path; name = 'NetbiosOptions'; type = 'DWord' })
            $r.Allowed | Should -BeTrue -Because $path
            $r.CheckId | Should -Be 'NET-NETBT'
        }
        $other = Test-PlTargetAllowed -Target ([pscustomobject]@{ kind = 'Registry'; path = ('HKLM' + $tail + '\Sub'); name = 'NetbiosOptions'; type = 'DWord' })
        $other.Allowed | Should -BeFalse -Because 'only the interface keys themselves are on the list'
    }
}
