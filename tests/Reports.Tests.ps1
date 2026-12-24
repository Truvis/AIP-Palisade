#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0'; MaximumVersion = '5.999.999' }
<#
    Reports of a scan (src/70_report.ps1): the parts a report holds, the scan a report of some parts needs, and
    the five formats with the text of the PC escaped for each. The scans here are made up, so the tests are
    pure and run on Windows PowerShell 5.1 and PowerShell 7 on any OS; the last part, tagged Windows, runs the
    built script from the command line.

        python3 tools/build.py
        Invoke-Pester -Path ./tests/Reports.Tests.ps1 -Output Detailed
#>

BeforeDiscovery {
    $script:Elevated = ($env:OS -eq 'Windows_NT') -and ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:ScriptPath = Join-Path $script:RepoRoot 'dist/Palisade.ps1'
    . $script:ScriptPath -EngineOnly
    Initialize-PlState

    function script:New-TestItem([string]$Kind, [string]$Name, [string]$Collector, [string]$Severity = 'Info', [string]$Path = '', [string]$Command = '', [bool]$NonDefault = $false) {
        $i = New-PlInvItem -Kind $Kind -Name $Name -Path $Path -Command $Command -Location ('Test\' + $Kind)
        $i.Collector = $Collector
        $i.Severity = $Severity
        $i.SevRank = Get-PlSeverityRank $Severity
        $i.Reasons = 'Reason of ' + $Kind
        $i.NonDefault = $NonDefault
        $i.Origin = 'Third-party'
        return $i
    }

    # A made-up scan: five checks of four categories, items of four parts of the inventory with names that try
    # to break each format, and the 60 rows of the audit policy.
    function script:New-TestScan {
        $results = New-Object System.Collections.Generic.List[object]
        foreach ($p in @(@('CRED-LSAPPL', 'Warn'), @('CRED-NETCREDS', 'Fail'), @('ACCT-PWREQ', 'Pass'), @('FW-PUBLICSHIELD', 'Fail'), @('AV-RTP', 'Pass'))) {
            $r = New-PlResult -Check (Get-PlCheckById $p[0])
            Set-PlResultStatus $r $p[1]
            $r.Current = 'Current of ' + $p[0]
            $results.Add($r)
        }
        $items = New-Object System.Collections.Generic.List[object]
        $items.Add((New-TestItem 'Process' '<script>alert(1)</script>|x [a](http://e) *b* `c`' 'Processes' 'High' 'C:\Users\Public\evil.exe' '' $true))
        $items.Add((New-TestItem 'Service' ('Svc' + [char]0x202E + 'gnp.exe') 'Services' 'Info' '' ("first`nsecond") $true))
        $items.Add((New-TestItem 'Task' "=cmd|' /C calc'!A0" 'Tasks' 'Medium' 'C:\Tools\t.exe'))
        $items.Add((New-TestItem 'Autorun' ([string][char]0x1B + '[2Jcleared') 'Autoruns' 'Low' 'C:\x.exe'))
        # auditpol lists every subcategory, with 0 for no auditing.
        Mock Get-PlAuditTable {
            $t = New-PlMap
            foreach ($s in @(Get-PlAuditCatalog)) { $t[$s.Guid] = 0 }
            $t['{0CCE9215-69AE-11D9-BED3-505054503030}'] = 3
            return $t
        }
        foreach ($a in @(Get-PlInvAuditPolicy)) { $a.Collector = 'AuditPolicy'; $items.Add($a) }
        $arr = $results.ToArray()
        return [pscustomobject]@{
            Started   = [datetime]'2026-12-01T10:00:00'
            Finished  = [datetime]'2026-12-01T10:01:00'
            Os        = [pscustomobject]@{ ComputerName = 'TESTPC'; Caption = 'Microsoft Windows 11 Pro'; DisplayVersion = '24H2'; Build = 26100; Ubr = 1000; CurrentUser = 'TESTPC\alex'; LastBoot = [datetime]'2026-12-01T08:00:00' }
            IsAdmin   = $true
            Results   = $arr
            Inventory = $items.ToArray()
            Score     = (Get-PlPostureScore -Results $arr)
        }
    }

    function script:Get-TestPipes([string]$Line) {
        <# The columns a Markdown table row has: its pipes that are not escaped, less one. #>
        return ([regex]::Matches($Line, '(?<!\\)\|').Count - 1)
    }
}

Describe 'The parts of a report' {
    It 'is the full report when no part, All or Full is named' {
        foreach ($names in @(@(), @(''), @('All'), @('full'), @('CRED', 'all'))) {
            $s = Resolve-PlReportScope -Names $names
            $s.Full | Should -BeTrue -Because ($names -join ',')
            @($s.Categories).Count | Should -Be @((Get-PlCatalog).categories).Count
            @($s.Areas).Count | Should -Be $script:PlReportAreas.Count
            $s.Label | Should -BeExactly 'Full report'
        }
    }
    It 'knows every part by its id and by its name, in any case and with any spacing' {
        foreach ($p in @(Get-PlReportParts)) {
            foreach ($n in @($p.Id, $p.Name, $p.Id.ToLowerInvariant(), $p.Name.ToUpperInvariant(), ($p.Name -replace '[^A-Za-z0-9]', ''))) {
                $s = Resolve-PlReportScope -Names @($n)
                $s.Full | Should -BeFalse -Because $n
                @($s.Unknown).Count | Should -Be 0 -Because $n
                if ($p.Group -eq 'Checks') { @($s.Categories) | Should -Be @($p.Id) -Because $n; @($s.Areas).Count | Should -Be 0 }
                else { @($s.Areas) | Should -Be @($p.Id) -Because $n; @($s.Categories).Count | Should -Be 0 }
            }
        }
    }
    It 'takes a name with a comma in it as a whole when it is one' {
        $script:PlReportAreas['Network'] = 'Network: listeners, shares'
        try {
            @((Resolve-PlReportScope -Names @('Network: listeners, shares')).Areas) | Should -Be @('Network')
            @((Resolve-PlReportScope -Names @('Network: listeners, shares')).Unknown).Count | Should -Be 0
        }
        finally { $script:PlReportAreas['Network'] = 'Network exposure and firewall rules' }
    }
    It 'takes several parts in one text or several, keeps the order of the list, and names them' {
        $s = Resolve-PlReportScope -Names @('acct,CRED', 'audit policy', 'Processes')
        @($s.Categories) | Should -Be @('CRED', 'ACCT')
        @($s.Areas) | Should -Be @('Processes', 'AuditPolicy')
        $s.Label | Should -BeExactly 'Parts: Credential Protection, Local Accounts & Password Policy, Running processes, Audit policy'
    }
    It 'has a word for every check category and one for every part of the inventory' {
        $c = Resolve-PlReportScope -Names @('Checks')
        @($c.Categories).Count | Should -Be @((Get-PlCatalog).categories).Count
        @($c.Areas).Count | Should -Be 0
        $i = Resolve-PlReportScope -Names @('Inventory')
        @($i.Areas) | Should -Be @($script:PlReportAreas.Keys)
        @($i.Categories).Count | Should -Be 0
    }
    It 'returns names that are no part, for the caller to refuse' {
        $s = Resolve-PlReportScope -Names @('CRED,Nope', 'Credential Protectionx')
        @($s.Unknown) | Should -Be @('Nope', 'Credential Protectionx')
        @($s.Categories) | Should -Be @('CRED')
    }
    It 'works out the formats, with the three of a scan when none is named' {
        ((Resolve-PlReportFormats -Names @()).Formats -join ',') | Should -BeExactly 'Html,Csv,Json'
        ((Resolve-PlReportFormats -Names @('json,MD', 'txt', 'html', 'Html')).Formats -join ',') | Should -BeExactly 'Html,Markdown,Text,Json'
        $f = Resolve-PlReportFormats -Names @('Pdf,csv')
        @($f.Unknown) | Should -Be @('Pdf')
        @($f.Formats) | Should -Be @('Csv')
    }
}

Describe 'The scan a report of some parts needs' {
    It 'is the whole scan, of the checks named, for the full report' {
        $p = Get-PlReportScanPlan -Scope (Resolve-PlReportScope -Names @()) -CheckIds @('AV-RTP')
        @($p.CheckIds) | Should -Be @('AV-RTP')
        $p.Collectors | Should -BeNullOrEmpty
    }
    It 'runs the checks of the chosen categories and the parts of the inventory those checks read' {
        foreach ($cat in @((Get-PlCatalog).categories)) {
            $p = Get-PlReportScanPlan -Scope (Resolve-PlReportScope -Names @([string]$cat.id)) -CheckIds @()
            $want = @(@((Get-PlCatalog).checks) | Where-Object { [string]$_.cat -eq [string]$cat.id } | ForEach-Object { [string]$_.id })
            @($p.CheckIds) | Should -Be $want -Because $cat.id
            (@($p.Collectors) -join ',') | Should -BeExactly (@(Get-PlInvCollectorsFor -CheckIds $want) -join ',') -Because $cat.id
        }
        $pers = Get-PlReportScanPlan -Scope (Resolve-PlReportScope -Names @('PERS')) -CheckIds @()
        @($pers.Collectors) | Should -Contain 'Persistence'
        @($pers.Collectors) | Should -Contain 'Services'
    }
    It 'runs only a part of the inventory, and no check, for that part alone' {
        $p = Get-PlReportScanPlan -Scope (Resolve-PlReportScope -Names @('AuditPolicy')) -CheckIds @()
        @($p.CheckIds).Count | Should -Be 0
        @($p.Collectors) | Should -Be @('AuditPolicy')
    }
    It 'keeps of the checks named only those in the chosen parts' {
        $p = Get-PlReportScanPlan -Scope (Resolve-PlReportScope -Names @('CRED')) -CheckIds @('CRED-LSAPPL', 'AV-RTP')
        @($p.CheckIds) | Should -Be @('CRED-LSAPPL')
        $p = Get-PlReportScanPlan -Scope (Resolve-PlReportScope -Names @('CRED')) -CheckIds @('AV-RTP')
        @($p.CheckIds).Count | Should -Be 0
    }
    It 'gives the scan the parts of the inventory to run, or none, and runs no check when told' {
        Mock Get-PlOsInfo { [pscustomobject]@{ ComputerName = 'TESTPC'; EditionId = 'Professional'; Build = 26100; Ubr = 1; PSEdition = 'Desktop' } }
        Mock Get-PlInventory { @() }
        Mock Invoke-PlCheck { $r = New-PlResult -Check $Check; Set-PlResultStatus $r 'Pass'; $r }
        Mock Write-PlLog { return }
        $script:Pl.IsAdmin = $false
        $s = Invoke-PlScan -NoChecks -Collectors @('AuditPolicy')
        @($s.Results).Count | Should -Be 0
        Should -Invoke Invoke-PlCheck -Times 0 -Exactly
        Should -Invoke Get-PlInventory -Times 1 -Exactly -ParameterFilter { (@($Only) -join ',') -eq 'AuditPolicy' }
        Should -Invoke Write-PlLog -Times 1 -Exactly -ParameterFilter { $Message -like 'Scan finished in *s: no checks, 0 inventory items' }
        $s = Invoke-PlScan -CheckIds @('CRED-LSAPPL') -Collectors @()
        @($s.Results).Count | Should -Be 1
        Should -Invoke Write-PlLog -Times 1 -Exactly -ParameterFilter { $Message -like 'Scan finished in *s: 0 fail, 0 warn, 1 pass, score *' }
        Should -Invoke Get-PlInventory -Times 1 -Exactly -Because 'no part of the inventory was asked for'
        $null = Invoke-PlScan -CheckIds @('PERS-SERVICES')
        Should -Invoke Get-PlInventory -Times 1 -Exactly -ParameterFilter { -not $Only } -Because 'a check that reads the inventory runs all of it when no part is named'
        $null = Invoke-PlScan -CheckIds @('PERS-SERVICES') -Collectors @('Services') -SkipInventory
        Should -Invoke Get-PlInventory -Times 2 -Exactly -Because '-SkipInventory runs no part'
    }
    It 'scans for the report what its parts need, and refuses a scan with nothing in it' {
        Mock Write-Host { return }
        Mock Write-Warning { return }
        $script:HScan = New-TestScan
        Mock Invoke-PlScan { $script:HScan }
        $script:Pl.IsAdmin = $true
        $null = Invoke-PlHeadless -OutputPath $TestDrive -Formats @('Markdown') -Scope (Resolve-PlReportScope -Names @('CRED', 'AuditPolicy'))
        Should -Invoke Invoke-PlScan -Times 1 -Exactly -ParameterFilter { (@($CheckIds) -join ',') -eq (@(@((Get-PlCatalog).checks) | Where-Object { $_.cat -eq 'CRED' } | ForEach-Object { $_.id }) -join ',') -and (@($Collectors) -join ',') -eq ((@(Get-PlInvCollectorsFor -CheckIds @(@((Get-PlCatalog).checks) | Where-Object { $_.cat -eq 'CRED' } | ForEach-Object { $_.id })) + @('AuditPolicy')) -join ',') -and -not $NoChecks }
        $null = Invoke-PlHeadless -OutputPath $TestDrive -Formats @('Text') -Scope (Resolve-PlReportScope -Names @('AuditPolicy'))
        Should -Invoke Invoke-PlScan -Times 1 -Exactly -ParameterFilter { $NoChecks -and (@($Collectors) -join ',') -eq 'AuditPolicy' }
        $null = Invoke-PlHeadless -OutputPath $TestDrive -Formats @('Json') -CheckIds @('AV-RTP')
        Should -Invoke Invoke-PlScan -Times 1 -Exactly -ParameterFilter { (@($CheckIds) -join ',') -eq 'AV-RTP' -and $null -eq $Collectors }
        { Invoke-PlHeadless -OutputPath $TestDrive -CheckIds @('AV-RTP') -Scope (Resolve-PlReportScope -Names @('CRED')) } | Should -Throw 'None of the checks given with -Check is in the parts given with -ReportSection*'
        { Invoke-PlHeadless -OutputPath $TestDrive -SkipInventory -Scope (Resolve-PlReportScope -Names @('AuditPolicy')) } | Should -Throw 'There is nothing to scan: -SkipInventory leaves out every part*'
        Should -Invoke Write-Warning -ParameterFilter { $Message -eq '-SkipInventory leaves these parts out of the report: Audit policy.' }
        Should -Invoke Write-Host -ParameterFilter { [string]$Object -like 'Reports in *: Palisade-*.txt' }
    }
}

Describe 'A report of some parts holds those parts only' {
    BeforeAll { $script:Scan = New-TestScan }
    It 'copies the results of the chosen categories, scores them, and leaves the scan as it was' {
        $sel = Select-PlReportScan -Scan $script:Scan -Scope (Resolve-PlReportScope -Names @('CRED', 'Processes'))
        @($sel.Results | ForEach-Object { $_.Id }) | Should -Be @('CRED-LSAPPL', 'CRED-NETCREDS')
        $sel.Score | Should -Be (Get-PlPostureScore -Results @($sel.Results))
        @($sel.Inventory).Count | Should -Be 1
        @($sel.Inventory)[0].Collector | Should -Be 'Processes'
        $sel.Scope.Full | Should -BeFalse
        @($script:Scan.Results).Count | Should -Be 5 -Because 'the scan itself is not changed'
        @($script:Scan.Inventory).Count | Should -Be 64
        $null -eq $script:Scan.PSObject.Properties['Scope'] | Should -BeTrue
        $full = Select-PlReportScan -Scan $script:Scan -Scope (Resolve-PlReportScope -Names @())
        @($full.Results).Count | Should -Be 5
        @($full.Inventory).Count | Should -Be 64
    }
    It 'lists the audit policy with each subcategory''s GUID, events and check' {
        $rows = @(Get-PlReportAuditRows -Inventory $script:Scan.Inventory)
        $rows.Count | Should -Be 60
        $logon = $rows | Where-Object Subcategory -eq 'Logon'
        $logon.Category | Should -Be 'Logon/Logoff'
        $logon.Setting | Should -Be 'Success and Failure'
        $logon.Guid | Should -Be '{0CCE9215-69AE-11D9-BED3-505054503030}'
        $logon.EventIds | Should -BeExactly '4624, 4625, 4648, 4675'
        $logon.Check | Should -Not -BeNullOrEmpty
        ($rows | Where-Object Subcategory -eq 'Other Account Logon Events').EventIds | Should -BeExactly ''
        ($rows | Where-Object Subcategory -eq 'Process Creation').Setting | Should -Be 'No auditing'
    }
    It 'escapes text for Markdown so that it cannot become a link, HTML, emphasis or a column' {
        ConvertTo-PlMdText 'a|b [x](http://e) <img src=x> *b* _i_ `c` # ! ~ \' | Should -BeExactly 'a\|b \[x\](http&#58;//e) &lt;img src=x&gt; \*b\* \_i\_ \`c\` \# \! \~ \\'
        ConvertTo-PlMdText "one`r`ntwo" | Should -BeExactly 'one<br>two'
        ConvertTo-PlMdText "one`rtwo`nthree" | Should -BeExactly 'one<br>two<br>three'
        ConvertTo-PlMdText 'see WWW.evil.example or https://evil.example/a' | Should -BeExactly 'see WWW&#46;evil.example or https&#58;//evil.example/a'
        ConvertTo-PlMdText ('a' + [char]0x202E + 'b') | Should -BeExactly 'a&lt;U+202E&gt;b'
        ConvertTo-PlMdText $null | Should -BeExactly ''
        ConvertTo-PlMdText 'AT&T' | Should -BeExactly 'AT&amp;T'
    }
}

Describe 'The five formats' {
    BeforeAll {
        $script:Scan = New-TestScan
        $script:Dir = Join-Path $TestDrive 'r'
        New-Item -ItemType Directory -Path $script:Dir -Force | Out-Null
    }
    It 'writes one file per format, the inventory and the audit policy as CSV files of their own, and returns them' {
        $base = Join-Path $script:Dir 'full'
        $w = @(Export-PlReport -Scan $script:Scan -BasePath $base -Formats @('Json', 'Text', 'Markdown', 'Csv', 'Html'))
        (($w | ForEach-Object { [System.IO.Path]::GetFileName($_) }) -join ',') | Should -BeExactly 'full.html,full.md,full.txt,full.csv,full-inventory.csv,full-auditpolicy.csv,full.json'
        foreach ($f in $w) { Test-Path -LiteralPath $f | Should -BeTrue }
        $d = @(Export-PlReport -Scan $script:Scan -BasePath (Join-Path $script:Dir 'default'))
        (($d | ForEach-Object { [System.IO.Path]::GetFileName($_) }) -join ',') | Should -BeExactly 'default.html,default.csv,default-inventory.csv,default-auditpolicy.csv,default.json'
    }
    It 'writes HTML with the text of the PC escaped, the audit policy, and what a report of some parts holds' {
        $f = @(Export-PlReport -Scan $script:Scan -BasePath (Join-Path $script:Dir 'h') -Formats @('Html') -Scope (Resolve-PlReportScope -Names @('CRED', 'Processes', 'AuditPolicy')))[0]
        $h = [System.IO.File]::ReadAllText($f)
        $h | Should -Not -Match '<script>alert'
        $h | Should -Match '&lt;script&gt;alert\(1\)&lt;/script&gt;'
        $h | Should -Match '<b>This report holds some parts of the scan only:</b> Credential Protection, Running processes, Audit policy\.'
        $h | Should -Match '<h2>Running processes \(1 items\)</h2>'
        $h | Should -Match '<h2>Audit policy \(60 subcategories\)</h2>'
        $h | Should -Match 'Posture score of these parts'
        $h | Should -Not -Match 'FW-PUBLICSHIELD'
        $full = [System.IO.File]::ReadAllText(@(Export-PlReport -Scan $script:Scan -BasePath (Join-Path $script:Dir 'hf') -Formats @('Html'))[0])
        $full | Should -Match '<h2>Not default Windows \(2 items\)</h2>'
        $full | Should -Match 'FW-PUBLICSHIELD'
        $full | Should -Not -Match 'This report holds some parts'
    }
    It 'writes Markdown whose tables keep their columns, whatever the names hold' {
        $f = @(Export-PlReport -Scan $script:Scan -BasePath (Join-Path $script:Dir 'm') -Formats @('Markdown') -Scope (Resolve-PlReportScope -Names @('CRED', 'Inventory')))[0]
        $lines = @([System.IO.File]::ReadAllLines($f))
        $cols = -1
        foreach ($l in $lines) {
            if (-not $l.StartsWith('|')) { $cols = -1; continue }
            if ($cols -lt 0) { $cols = Get-TestPipes $l; continue }
            Get-TestPipes $l | Should -Be $cols -Because $l
        }
        $t = [System.IO.File]::ReadAllText($f)
        $t | Should -Not -Match '<script>'
        $t | Should -Not -Match '(?<!\\)\[a\]\(http'
        $t | Should -Match '\\\*b\\\*'
        $t | Should -Match 'Svc&lt;U\+202E&gt;gnp\.exe'
        $t | Should -Match 'first<br>second'
        $t | Should -Match '(?m)^## Audit policy \(60 subcategories\)$'
        $t | Should -Match '(?m)^## Running processes \(1 items\)$'
        $t | Should -Match '(?m)^\| Holds \| Parts: Credential Protection, Running processes'
        $t | Should -Match '(?m)^## Findings to act on \(2\)$'
        foreach ($l in @($lines | Where-Object { $_ -match '% \(\d+ of \d+ evaluated settings compliant\)' })) { $l | Should -Match ', the settings of these parts only: ' }
    }
    It 'writes plain text with the characters a terminal acts on written out' {
        $f = @(Export-PlReport -Scan $script:Scan -BasePath (Join-Path $script:Dir 't') -Formats @('Text') -Scope (Resolve-PlReportScope -Names @('CRED,Autoruns', 'AuditPolicy')))[0]
        $bytes = [System.IO.File]::ReadAllBytes($f)
        (($bytes[0], $bytes[1], $bytes[2]) -join ',') | Should -BeExactly '239,187,191' -Because 'Notepad and mail programs read it as UTF-8'
        $t = [System.IO.File]::ReadAllText($f)
        $t.IndexOf([char]0x1B) | Should -Be -1
        $t.IndexOf([char]0x202E) | Should -Be -1
        $t | Should -Match '<U\+001B>\[2Jcleared'
        $t | Should -Match 'PALISADE SECURITY REPORT'
        $t | Should -Match '(?m)^\[Fail\] \[Medium\] CRED-NETCREDS  '
        $t | Should -Match '(?m)^AUDIT POLICY \(60 SUBCATEGORIES\)\r$'
        $t | Should -Match '  Logon\s+Success and Failure\s+4624, 4625, 4648, 4675'
    }
    It 'writes CSV that a spreadsheet does not run as a formula' {
        $w = @(Export-PlReport -Scan $script:Scan -BasePath (Join-Path $script:Dir 'c') -Formats @('Csv'))
        $inv = @(Import-Csv -LiteralPath ($w | Where-Object { $_ -like '*-inventory.csv' }))
        ($inv | Where-Object Kind -eq 'Task').Name | Should -BeExactly "'=cmd|' /C calc'!A0"
        $aud = @(Import-Csv -LiteralPath ($w | Where-Object { $_ -like '*-auditpolicy.csv' }))
        $aud.Count | Should -Be 60
        (@($aud[0].PSObject.Properties.Name) -join ',') | Should -BeExactly 'Category,Subcategory,Setting,EventIds,Guid,Check'
        ($aud | Where-Object Subcategory -eq 'Logon').EventIds | Should -BeExactly '4624, 4625, 4648, 4675'
        @(Import-Csv -LiteralPath ($w | Where-Object { $_ -like '*c.csv' })).Count | Should -Be 5
    }
    It 'writes JSON with what the report holds, its score and the audit policy events' {
        $f = @(Export-PlReport -Scan $script:Scan -BasePath (Join-Path $script:Dir 'j') -Formats @('Json') -Scope (Resolve-PlReportScope -Names @('CRED', 'AuditPolicy')))[0]
        $d = [System.IO.File]::ReadAllText($f) | ConvertFrom-Json
        $d.scope.full | Should -BeFalse
        @($d.scope.categories) | Should -Be @('CRED')
        @($d.scope.areas) | Should -Be @('AuditPolicy')
        @($d.results).Count | Should -Be 2
        $d.score | Should -Be (Get-PlPostureScore -Results @($script:Scan.Results | Where-Object Category -eq 'CRED'))
        @($d.auditPolicy).Count | Should -Be 60
        $logon = @($d.auditPolicy | Where-Object subcategory -eq 'Logon')[0]
        (@($logon.events | ForEach-Object { $_.id }) -join ',') | Should -BeExactly '4624,4625,4648,4675'
        @($d.inventory).Count | Should -Be 60
        $f2 = @(Export-PlReport -Scan $script:Scan -BasePath (Join-Path $script:Dir 'j2') -Formats @('Json'))[0]
        ([System.IO.File]::ReadAllText($f2) | ConvertFrom-Json).scope.full | Should -BeTrue
    }
    It 'says a report without checks has none, instead of a score of nothing' {
        $sc = Resolve-PlReportScope -Names @('Tasks')
        $md = [System.IO.File]::ReadAllText(@(Export-PlReport -Scan $script:Scan -BasePath (Join-Path $script:Dir 'n') -Formats @('Markdown') -Scope $sc)[0])
        $md | Should -Match 'No check is in this report\. It lists 1 inventory items\.'
        $md | Should -Not -Match 'Findings to act on'
        $md | Should -Not -Match 'Posture score'
        $tx = [System.IO.File]::ReadAllText(@(Export-PlReport -Scan $script:Scan -BasePath (Join-Path $script:Dir 'n') -Formats @('Text') -Scope $sc)[0])
        $tx | Should -Match 'No check is in this report\. It lists 1 inventory items\.'
        $tx | Should -Not -Match 'FINDINGS TO ACT ON'
        $ht = [System.IO.File]::ReadAllText(@(Export-PlReport -Scan $script:Scan -BasePath (Join-Path $script:Dir 'n') -Formats @('Html') -Scope $sc)[0])
        $ht | Should -Not -Match 'Findings to act on'
        $ht | Should -Not -Match 'Posture score'
        $ht | Should -Match '<b>1</b>Inventory items in these parts'
    }
    It 'names the baseline share of a report of some parts as that of those parts' {
        $id = [string]@(Get-PlList (Get-PlField (Get-PlCatalog).baseline 'evalChecks'))[0]
        $r = New-PlResult -Check (Get-PlCheckById $id)
        Set-PlResultStatus $r 'Pass'
        $bl = Get-PlReportBaseline -Full $false -Results @($r)
        $bl.Name | Should -BeLike '*, the settings of these parts only'
        (($bl.Pass, $bl.Total, $bl.Percent) -join ',') | Should -BeExactly '1,1,100'
        $full = Get-PlReportBaseline -Full $true -Results @($r)
        $full.Name | Should -Not -BeLike '*these parts*'
        $full.Name | Should -BeExactly ([string](Get-PlCatalog).baseline.name)
        (($full.Pass, $full.Total) -join ',') | Should -BeExactly '1,1'
    }
}

Describe 'A report names what of the inventory could not be read (1.33.0)' {
    BeforeAll {
        # Every format of one scan and scope, as text; the CSV files hold rows only.
        function script:Get-TestReports($Scan, $Scope) {
            $base = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
            $r = @{}
            foreach ($f in @(Export-PlReport -Scan $Scan -BasePath $base -Formats @('Html', 'Markdown', 'Text', 'Json') -Scope $Scope)) { $r[[System.IO.Path]::GetExtension($f)] = [System.IO.File]::ReadAllText($f) }
            return $r
        }
        # The test scan without the items of some parts, and with the reasons they are missing for.
        function script:New-TestUnreadScan([hashtable]$Errors, [string[]]$Gone) {
            $s = New-TestScan
            $s.Inventory = @($s.Inventory | Where-Object { $Gone -notcontains [string]$_.Collector })
            Add-Member -InputObject $s -NotePropertyName 'InventoryErrors' -NotePropertyValue $Errors
            return $s
        }
        $script:Services = 'It stopped with an error: <b>Access</b> | denied.'
        $script:Audit = 'It stopped with an error: auditpol /backup failed (1314).'
        $script:Broken = New-TestUnreadScan -Errors @{ AuditPolicy = $script:Audit; Services = $script:Services } -Gone @('Services', 'AuditPolicy')
    }
    It 'keeps the reasons by the name of the collector, also for a part no check reads' {
        Mock Write-PlLog { return }
        Mock Add-PlOtherUsersNote { return }
        Mock Get-PlInvServices { New-PlInvItem -Kind 'Service' -Name 'first'; throw "Access is`r`ndenied" }
        Mock Get-PlInvAuditPolicy { throw 'auditpol /backup failed (1314)' }
        Mock Get-PlInvSoftware { Add-PlRegUnread -Path 'HKLM\SOFTWARE\Denied' -ErrorRecord $null; New-PlInvItem -Kind 'Software' -Name 'Tool' }
        Mock Get-PlInvNetwork { Add-PlInvError -CheckIds @('FW-RULES') -Message 'Firewall rules could not be read: no'; Add-PlInvNeedsAdmin -CheckIds @('NET-SHARES') -Message 'Only administrators may.' }
        Mock Get-PlInvTasks { New-PlInvItem -Kind 'Task' -Name 'T' }
        $items = @(Get-PlInventory -Only @('Services', 'AuditPolicy', 'Software', 'Network', 'Tasks'))
        (@($items | ForEach-Object { $_.Name }) -join ',') | Should -BeExactly 'first,T,Tool' -Because 'what a part listed before it stopped is kept'
        $e = $script:Pl.InvPartErrors
        (@($e.Keys | Sort-Object) -join ',') | Should -BeExactly 'AuditPolicy,Network,Services,Software'
        $e['Services'] | Should -BeExactly 'It stopped with an error: Access is denied.'
        $e['AuditPolicy'] | Should -BeExactly 'It stopped with an error: auditpol /backup failed (1314).'
        $e['Software'] | Should -BeExactly '1 registry key(s) could not be read, for example HKLM\SOFTWARE\Denied: error.'
        $e['Network'] | Should -BeExactly 'Firewall rules could not be read: no. Only administrators may.'
        # Every name is a part a report can hold, and the names of the parts are those of the collectors.
        (@($script:PlInvFeeds.Keys) -join ',') | Should -BeExactly (@($script:PlReportAreas.Keys) -join ',')
        Mock Get-PlInvServices { New-PlInvItem -Kind 'Service' -Name 'first' }
        $null = @(Get-PlInventory -Only @('Services'))
        $script:Pl.InvPartErrors.Count | Should -Be 0 -Because 'a new read starts anew'
    }
    It 'gives them to the scan, and to the window with the parts of a re-check' {
        Mock Get-PlOsInfo { [pscustomobject]@{ ComputerName = 'TESTPC'; EditionId = 'Professional'; Build = 26100; Ubr = 1; PSEdition = 'Desktop' } }
        Mock Write-PlLog { return }
        Mock Get-PlInvAuditPolicy { throw 'no auditpol' }
        $s = Invoke-PlScan -NoChecks -Collectors @('AuditPolicy')
        $s.InventoryErrors['AuditPolicy'] | Should -BeExactly 'It stopped with an error: no auditpol.'
        $s = Invoke-PlScan -NoChecks -Collectors @()
        $null -eq $s.Inventory | Should -BeTrue
        $s.InventoryErrors.Count | Should -Be 0 -Because 'an earlier scan is not this one'
        Mock Send-PlMessage { return }
        Mock Add-PlOtherUsersNote { return }
        Mock Get-PlInvPersistence { throw 'no WMI' }
        Invoke-PlWorkerJob -Job 'Recheck' -JobArgs @{ CheckIds = @('PERS-WMI') }
        Should -Invoke Send-PlMessage -Times 1 -Exactly -ParameterFilter { $Type -eq 'InventoryPart' -and [string]$Data.InventoryErrors['Persistence'] -ceq 'It stopped with an error: no WMI.' }
    }
    It 'says it at the head and in the section of the part, in every format' {
        $r = Get-TestReports $script:Broken (Resolve-PlReportScope -Names @('Services', 'Tasks', 'AuditPolicy'))
        $r['.html'] | Should -Match '<b>Not read in full:</b> Services: It stopped with an error: &lt;b&gt;Access&lt;/b&gt; \| denied\.</p>'
        $r['.html'] | Should -Match '<h2>Services \(0 items\)</h2><p class="muted">Could not be read: It stopped with an error: &lt;b&gt;'
        $r['.html'] | Should -Match '<h2>Audit policy \(0 subcategories\)</h2><p class="muted">Could not be read: It stopped with an error: auditpol /backup failed \(1314\)\.</p>'
        $r['.md'] | Should -Match '(?m)^\| Not read in full \| Services: It stopped with an error: &lt;b&gt;Access&lt;/b&gt; \\\| denied\. \|$'
        $r['.md'] | Should -Match '(?m)^## Services \(0 items\)\n\nCould not be read: It stopped'
        $r['.md'] | Should -Match '(?m)^## Audit policy \(0 subcategories\)\n\nCould not be read: It stopped with an error: auditpol'
        $r['.txt'] | Should -Match '(?m)^Incomplete: Services: It stopped with an error: <b>Access</b> \| denied\.\r$'
        $r['.txt'] | Should -Match '(?m)^SERVICES \(0 ITEMS\)\r\n-+\r\nCould not be read: It stopped'
        $r['.txt'] | Should -Match '(?m)^AUDIT POLICY \(0 SUBCATEGORIES\)\r\n-+\r\nCould not be read: It stopped with an error: auditpol'
        $j = $r['.json'] | ConvertFrom-Json
        (@($j.inventoryErrors.PSObject.Properties.Name) -join ',') | Should -BeExactly 'Services,AuditPolicy'
        $j.inventoryErrors.Services | Should -BeExactly $script:Services
        foreach ($k in @('.html', '.md', '.txt')) { $r[$k] | Should -Not -Match 'Nothing was listed\.' -Because $k }
    }
    It 'says it in the full report, and not in a report of other parts' {
        $r = Get-TestReports $script:Broken (Resolve-PlReportScope -Names @())
        foreach ($k in @('.html', '.md', '.txt', '.json')) { $r[$k] | Should -Match 'auditpol /backup failed \(1314\)' -Because $k }
        $r['.html'] | Should -Not -Match '<h2>Audit policy' -Because 'the full report has no section for a part with nothing in it'
        $r = Get-TestReports $script:Broken (Resolve-PlReportScope -Names @('Tasks', 'CRED'))
        foreach ($k in @('.html', '.md', '.txt', '.json')) { $r[$k] | Should -Not -Match 'It stopped with an error' -Because $k }
    }
    It 'says of a part with items that it was not read in full, and of one without either that nothing was listed' {
        $s = New-TestUnreadScan -Errors @{ Tasks = '3 task registration(s) could not be read.' } -Gone @('Services')
        $r = Get-TestReports $s (Resolve-PlReportScope -Names @('Services', 'Tasks'))
        foreach ($k in @('.html', '.md', '.txt')) {
            $r[$k] | Should -Match 'Not read in full: 3 task registration\(s\) could not be read\.' -Because $k
            $r[$k] | Should -Match 'Nothing was listed\.' -Because $k
        }
    }
    It 'says in every format that the inventory was not part of the scan, also in the sections' {
        $s = New-TestScan; $s.Inventory = $null
        $r = Get-TestReports $s (Resolve-PlReportScope -Names @('CRED', 'Services', 'AuditPolicy'))
        foreach ($k in @('.html', '.md', '.txt')) {
            @([regex]::Matches($r[$k], 'Not read in this scan\.')).Count | Should -Be 2 -Because $k
            $r[$k] | Should -Not -Match 'Nothing was listed\.' -Because $k
        }
        ($r['.json'] | ConvertFrom-Json).inventoryRead | Should -BeFalse
    }
}

Describe 'Which file of a report the window opens' {
    It 'opens the HTML report, else the text, else the Markdown, else the first file' {
        Get-PlReportToOpen -Paths @('C:\r\a.csv', 'C:\r\a.txt', 'C:\r\a.html') | Should -BeExactly 'C:\r\a.html'
        Get-PlReportToOpen -Paths @('C:\r\a.md', 'C:\r\a.txt', 'C:\r\a.json') | Should -BeExactly 'C:\r\a.txt'
        Get-PlReportToOpen -Paths @('C:\r\a.json', 'C:\r\a.md') | Should -BeExactly 'C:\r\a.md'
        Get-PlReportToOpen -Paths @('C:\r\a.csv', 'C:\r\a-inventory.csv') | Should -BeExactly 'C:\r\a.csv'
        Get-PlReportToOpen -Paths @() | Should -BeExactly ''
    }
}

Describe 'Reports from the command line' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeAll {
        function script:Invoke-TestCli([string[]]$Arguments) {
            $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $out = & $exe -NoProfile -ExecutionPolicy Bypass -File $script:ScriptPath @Arguments 2>&1
            return [pscustomobject]@{ Code = $LASTEXITCODE; Text = (@($out | ForEach-Object { [string]$_ }) -join "`n") }
        }
    }
    It 'refuses a part or a format it does not know, before it scans' {
        $r = Invoke-TestCli @('-NoGui', '-ReportSection', 'CRED,Nope', '-OutputPath', (Join-Path $TestDrive 'bad'))
        $r.Code | Should -Be 1
        $r.Text | Should -Match 'Unknown report section\(s\): Nope\. Give All, Checks, Inventory'
        $r = Invoke-TestCli @('-NoGui', '-ReportFormat', 'Html,Pdf', '-OutputPath', (Join-Path $TestDrive 'bad'))
        $r.Code | Should -Be 1
        $r.Text | Should -Match 'Unknown report format\(s\): Pdf\.'
        Test-Path -LiteralPath (Join-Path $TestDrive 'bad') | Should -BeFalse
    }
    It 'writes a report of the audit policy alone, as Markdown and text given as one text' -Skip:(-not $script:Elevated) {
        $dir = Join-Path $TestDrive 'audit'
        $r = Invoke-TestCli @('-NoGui', '-ReportSection', 'AuditPolicy', '-ReportFormat', 'Markdown,Text', '-OutputPath', $dir)
        $r.Code | Should -Be 0 -Because $r.Text
        $r.Text | Should -Match 'inventory items read; no check is in this report\.'
        $r.Text | Should -Match 'The report holds Audit policy\.'
        $files = @(Get-ChildItem -LiteralPath $dir | ForEach-Object { $_.Extension })
        (($files | Sort-Object) -join ',') | Should -BeExactly '.md,.txt'
        $md = [System.IO.File]::ReadAllText((Get-ChildItem -LiteralPath $dir -Filter '*.md').FullName)
        $md | Should -Match '(?m)^## Audit policy \(60 subcategories\)$'
        $md | Should -Match '\| Logon \| (Success|Failure|Success and Failure|No auditing) \| 4624, 4625, 4648, 4675 \|'
    }
}
