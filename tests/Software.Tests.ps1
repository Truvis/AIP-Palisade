#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0'; MaximumVersion = '5.999.999' }
<#
    Software past its end of support, Store packages, and the Windows releases Palisade knows.

    tests/soft_harness.py is the Python port of Get-PlEolFinding and New-PlStoreAppItem. It runs them over a
    corpus of installed program names and packages whose verdicts were labelled by hand, judged by a fixed
    day, and writes tests/soft_corpus.json. The first part of this suite replays the corpus against the real
    functions. The rest covers the two collectors with the registry and the package list mocked, the plan of
    "Remove app" (the one inventory action the journal cannot undo), and the support dates of Windows
    releases with the clock mocked.

    Everything here is pure or mocked and runs on Windows PowerShell 5.1 and PowerShell 7 on any OS.

        python3 tools/build.py
        Invoke-Pester -Path ./tests/Software.Tests.ps1 -Output Detailed
#>

BeforeDiscovery {
    $c = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'soft_corpus.json') | ConvertFrom-Json
    $script:ProgramCases = @($c.programs | ForEach-Object { @{ name = [string]$_.name; cls = [string]$_.cls; severity = [string]$_.severity; why = [string]$_.why } })
    $script:PackageCases = @($c.packages | ForEach-Object { @{ label = [string]$_.label; cls = [string]$_.cls } })
}

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:RepoRoot 'dist/Palisade.ps1') -EngineOnly
    Initialize-PlState
    $script:Corpus = ConvertFrom-PlJson -Json (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'soft_corpus.json'))
    $script:Day = [datetime]::ParseExact([string]$script:Corpus.today, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)

    function Set-TestOs {
        <# A fixed computer: Windows 11 24H2 Enterprise unless the test says otherwise. #>
        param([int]$Build = 26100, [string]$Family = 'Enterprise', [string]$EditionId = 'Enterprise', [int]$ProductType = 1)
        Initialize-PlState
        $script:Pl.IsAdmin = $true
        $script:Pl.Os = [pscustomobject]@{
            ComputerName = 'TESTPC'; Build = $Build; Ubr = 1000; DisplayVersion = ''; EditionId = $EditionId; Family = $Family
            Caption = 'Test'; ProductType = $ProductType; Arch = 'AMD64'; DomainJoined = $false; Domain = ''; EntraJoined = $false
            MdmEnrolled = $false; ConsoleUser = ''; CurrentUser = 'TESTPC\admin'; CurrentUserSid = 'S-1-5-21-11-22-33-1001'
            RemoteDesktop = $false; RemotePS = $false; IsAdmin = $true; PSVersion = '5.1'; PSEdition = 'Desktop'; LastBoot = $null
            Release = (Get-PlReleaseInfo -Build $Build)
        }
    }
}

Describe 'Software past its end of support agrees with the model' {
    It '<cls>: <name>' -ForEach $script:ProgramCases {
        $f = Get-PlEolFinding -Kind 'program' -Name $name -Today $script:Day
        if (-not $severity) { $f | Should -BeNullOrEmpty; return }
        $f | Should -Not -BeNullOrEmpty
        [string]$f.Severity | Should -Be $severity
        [string]$f.Why | Should -Be $why
    }

    It 'reports nothing before the day updates end, Low for a year after it and Medium from then on' {
        $end = [datetime]'2026-11-10'
        Get-PlEolFinding -Kind 'program' -Name 'Microsoft .NET Runtime - 8.0.11 (x64)' -Today $end | Should -BeNullOrEmpty
        (Get-PlEolFinding -Kind 'program' -Name 'Microsoft .NET Runtime - 8.0.11 (x64)' -Today $end.AddDays(1)).Severity | Should -Be 'Low'
        (Get-PlEolFinding -Kind 'program' -Name 'Microsoft .NET Runtime - 8.0.11 (x64)' -Today $end.AddDays(365)).Severity | Should -Be 'Low'
        (Get-PlEolFinding -Kind 'program' -Name 'Microsoft .NET Runtime - 8.0.11 (x64)' -Today $end.AddDays(366)).Severity | Should -Be 'Medium'
    }

    It 'keeps programs and packages apart' {
        Get-PlEolFinding -Kind 'appx' -Name 'Adobe Flash Player 32 NPAPI' -Today $script:Day | Should -BeNullOrEmpty
        Get-PlEolFinding -Kind 'program' -Name 'Microsoft.MSPaint' -Today $script:Day | Should -BeNullOrEmpty
    }

    It 'has a date that parses for every rule and every version' {
        foreach ($e in @((Get-PlRules).eol)) {
            $dates = @()
            if (Get-PlField $e 'end' '') { $dates += [string]$e.end }
            $ends = Get-PlField $e 'ends'
            if ($null -ne $ends) { $dates += @($ends.PSObject.Properties | ForEach-Object { [string]$_.Value }) }
            $dates.Count | Should -BeGreaterThan 0 -Because $e.id
            foreach ($d in $dates) { { [datetime]::ParseExact($d, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } | Should -Not -Throw -Because ($e.id + ' ' + $d) }
        }
    }
}

Describe 'Store packages agree with the model' {
    It '<cls>: <label>' -ForEach $script:PackageCases {
        $case = @($script:Corpus.packages | Where-Object { [string]$_.label -ceq $label })[0]
        $case | Should -Not -BeNullOrEmpty
        $it = New-PlStoreAppItem -Package $case.pkg -Today $script:Day
        if (-not [bool]$case.listed) { $it | Should -BeNullOrEmpty; return }
        $it | Should -Not -BeNullOrEmpty
        foreach ($f in @('Kind', 'Name', 'Location', 'State', 'Publisher', 'Severity', 'FindingText', 'ActionText')) {
            [string]$it.$f | Should -BeExactly ([string]$case.item.$f) -Because $f
        }
        [bool]$it.NonDefault | Should -Be ([bool]$case.item.NonDefault)
        @($it.ReasonList).Count | Should -Be @($case.item.Reasons).Count
    }

    It 'offers removal as the one command that cannot be undone, and only where Windows allows it' {
        $pkg = [pscustomobject]@{ Name = 'RandoSoftware.PdfTools'; PackageFullName = 'RandoSoftware.PdfTools_1.0.0.0_x64__abc'; Publisher = 'CN=Rando Software LLC, O=Rando Software LLC, C=US'; Version = '1.0.0.0'; SignatureKind = 'Developer'; IsFramework = $false; IsResourcePackage = $false; NonRemovable = $false; IsDevelopmentMode = $false; InstallLocation = '' }
        $it = New-PlStoreAppItem -Package $pkg -Today $script:Day
        $a = @($it.Actions)[0]
        [string]$a.Target.kind | Should -Be 'Appx'
        [string]$a.Target.name | Should -Be 'RandoSoftware.PdfTools'
        [string]$a.Desired.State | Should -Be 'Absent'
        Test-PlReversible -Target $a.Target -Desired $a.Desired | Should -BeFalse
        $cmds = @(Get-PlInvCommands -Item $it -IsAdmin $true -Busy $false)
        $remove = @($cmds | Where-Object { $_.Id -eq 'Action' })[0]
        $remove.Label | Should -Be 'Remove app...'
        $remove.Tier | Should -Be 'Once'
        $remove.Explain | Should -Match 'cannot be undone'
        $remove.Explain | Should -Match ([regex]::Escape((Get-PlActionEffects -Label 'Remove app')))
        @($cmds | Where-Object { $_.Tier -eq 'Windows' }).Count | Should -Be 1 -Because 'Settings uninstalls an app for one user'
        # A name the package provider would refuse gets no action instead of a failing one.
        $odd = $pkg.PSObject.Copy(); $odd.Name = 'Odd Name; calc'
        @((New-PlStoreAppItem -Package $odd -Today $script:Day).Actions).Count | Should -Be 0
    }

    It 'plans the removal as a change that is applied once and cannot be restored' {
        Set-TestOs
        Mock Get-PlTargetState { return [pscustomobject]@{ Exists = $true; State = 'Present' } }
        $act = [pscustomobject]@{ Label = 'Remove app'; Target = [pscustomobject]@{ kind = 'Appx'; name = 'RandoSoftware.PdfTools' }; Desired = [pscustomobject]@{ Exists = $true; State = 'Absent' }; CheckId = 'EXEC-STOREAPPS'; Title = 'Remove the app RandoSoftware.PdfTools'; Note = 'Removes the app for every user of this PC and from the image for new users.' }
        $plan = @(New-PlActionPlan -Actions @($act) -Source 'Inventory: test')
        $plan.Count | Should -Be 1
        [bool]$plan[0].Include | Should -BeTrue
        [bool]$plan[0].Reversible | Should -BeFalse
        $plan[0].SideEffects | Should -Be (Get-PlActionEffects -Label 'Remove app')
        # Applied from the list on this PC; a change file cannot ask for the removal of any package it names.
        (Test-PlTargetAllowed -Target $act.Target).Allowed | Should -BeFalse
    }

    It 'lists each package once from the output of the package cmdlets, whatever characters a publisher has' {
        Set-TestOs
        $script:PkgJson = '[{"Name":"Microsoft.WindowsCalculator","PackageFullName":"Microsoft.WindowsCalculator_11.0_x64__8wekyb3d8bbwe","Publisher":"CN=Microsoft Corporation, O=Microsoft Corporation, C=US","Version":"11.0","SignatureKind":"Store","IsFramework":false,"IsResourcePackage":false,"NonRemovable":false,"IsDevelopmentMode":false,"InstallLocation":"C:\\Program Files\\WindowsApps\\x"},' +
        '{"Name":"Microsoft.WindowsCalculator","PackageFullName":"Microsoft.WindowsCalculator_11.0_x64__8wekyb3d8bbwe","Publisher":"CN=Microsoft Corporation, O=Microsoft Corporation, C=US","Version":"11.0","SignatureKind":"Store","IsFramework":false,"IsResourcePackage":false,"NonRemovable":false,"IsDevelopmentMode":false,"InstallLocation":""},' +
        '{"Name":"Muller.Werkzeug","PackageFullName":"Muller.Werkzeug_1.0_x64__abc","Publisher":"CN=M\u00fcller GmbH, O=M\u00fcller GmbH, C=DE","Version":"1.0","SignatureKind":"Developer","IsFramework":false,"IsResourcePackage":false,"NonRemovable":false,"IsDevelopmentMode":false,"InstallLocation":""},' +
        '{"Name":"Microsoft.VCLibs.140.00","PackageFullName":"Microsoft.VCLibs.140.00_14.0_x64__8wekyb3d8bbwe","Publisher":"CN=Microsoft Corporation, O=Microsoft Corporation, C=US","Version":"14.0","SignatureKind":"Store","IsFramework":true,"IsResourcePackage":false,"NonRemovable":false,"IsDevelopmentMode":false,"InstallLocation":""}]'
        Mock Invoke-PlWinPS { [pscustomobject]@{ ExitCode = 0; Output = @('', $script:PkgJson, '') } }
        $items = @(Get-PlInvStoreApps)
        $items.Count | Should -Be 2
        ($items | ForEach-Object { $_.Name }) -join ',' | Should -Be 'Microsoft.WindowsCalculator,Muller.Werkzeug'
        $items[1].Publisher | Should -Be ('M' + [char]0xFC + 'ller GmbH')
        $items[1].FindingText | Should -Be 'EXEC-STOREAPPS'
        $items[1].Severity | Should -Be 'Low'
        Should -Invoke Invoke-PlWinPS -Times 1 -Exactly -ParameterFilter { $Command -match 'Get-AppxPackage -AllUsers ' -and $Command -notmatch '"' }
    }

    It 'lists the packages of this user only when not elevated, and stops with the reason when the cmdlet fails' {
        Set-TestOs
        $script:Pl.IsAdmin = $false
        Mock Invoke-PlWinPS { [pscustomobject]@{ ExitCode = 0; Output = @('[]') } }
        @(Get-PlInvStoreApps).Count | Should -Be 0
        Should -Invoke Invoke-PlWinPS -Times 1 -Exactly -ParameterFilter { $Command -notmatch '-AllUsers' }
        Mock Invoke-PlWinPS { [pscustomobject]@{ ExitCode = 1; Output = @('Get-AppxPackage : The service cannot be started') } }
        { Get-PlInvStoreApps } | Should -Throw -ExpectedMessage '*Get-AppxPackage failed*'
    }

    It 'takes the package list this scan already read for a packaged file instead of listing the packages again' {
        Set-TestOs
        $script:Pl.Cache['AppxPackages'] = [pscustomobject]@{ Error = ''; Packages = @([pscustomobject]@{ Name = 'Microsoft.WindowsCalculator'; PackageFullName = 'Microsoft.WindowsCalculator_11.0_x64__8wekyb3d8bbwe'; Publisher = 'CN=Microsoft Corporation, O=Microsoft Corporation, C=US'; Version = '11.0'; SignatureKind = 'Store'; IsFramework = $false; IsResourcePackage = $false; NonRemovable = $false; IsDevelopmentMode = $false; InstallLocation = 'C:\Program Files\WindowsApps\Microsoft.WindowsCalculator_11.0_x64__8wekyb3d8bbwe' }) }
        Mock Invoke-PlWinPS { throw 'not called' }
        @(Get-PlInvStoreApps).Name | Should -Be 'Microsoft.WindowsCalculator'
        Should -Invoke Invoke-PlWinPS -Times 0 -Exactly
        # A list that could not be read is read again here, where a failure stops the collector with its reason.
        $script:Pl.Cache['AppxPackages'] = [pscustomobject]@{ Error = 'refused'; Packages = $null }
        Mock Invoke-PlWinPS { [pscustomobject]@{ ExitCode = 0; Output = @('[]') } }
        @(Get-PlInvStoreApps).Count | Should -Be 0
        Should -Invoke Invoke-PlWinPS -Times 1 -Exactly
    }

    It 'is a collector of its own that feeds the three checks it can tag' {
        @($script:PlInvFeeds['StoreApps']) | Should -Be @('RA-RMM', 'UPD-EOLSOFT', 'EXEC-STOREAPPS')
        @($script:PlInvFeeds['Software']) | Should -Contain 'UPD-EOLSOFT'
        foreach ($id in @('UPD-EOLSOFT', 'EXEC-STOREAPPS')) {
            $c = Get-PlCheckById $id
            $c | Should -Not -BeNullOrEmpty -Because $id
            [string]$c.eval | Should -Be 'Test-PlInventoryFinding'
        }
        $script:PlKindRoutes.ContainsKey('StoreApp') | Should -BeTrue
        @(Get-PlInvCollectorsFor -CheckIds @('EXEC-STOREAPPS')) | Should -Be @('StoreApps')
        @(Get-PlInvCollectorsFor -CheckIds @('UPD-EOLSOFT')) | Should -Be @('Software', 'StoreApps')
    }
}

Describe 'A file of an app package without a signature of its own' {
    BeforeEach {
        Set-TestOs
        $script:WA = 'C:\Program Files\WindowsApps\'
        function New-TestPackage {
            param([string]$Folder, [string]$Kind, [string]$Publisher = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US', [bool]$Dev = $false, [string]$Root = '')
            if (-not $Root) { $Root = $script:WA + $Folder }
            [pscustomobject]@{ Name = $Folder; PackageFullName = $Folder; Publisher = $Publisher; SignatureKind = $Kind; IsDevelopmentMode = $Dev; InstallLocation = $Root }
        }
        $script:Packages = @(
            (New-TestPackage 'Microsoft.WidgetsPlatformRuntime_1.6.19.0_x64__8wekyb3d8bbwe' 'Store'),
            (New-TestPackage 'MicrosoftWindows.Client.CBS_1000.26100.0_x64__cw5n1h2txyewy' 'System' 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'),
            (New-TestPackage 'Vendor.App_1.0.0.0_x64__abcdefghjkmnp' 'Store' 'CN=1A2B3C4D-0000-1111-2222-333344445555'),
            (New-TestPackage 'Contoso.Line_1.0.0.0_x64__qrstvwxyz0123' 'Enterprise' 'CN=Contoso Ltd, O=Contoso Ltd, C=US'),
            (New-TestPackage 'Fake.App_1.0.0.0_x64__fake00000fake0' 'None' 'CN=Fake'),
            (New-TestPackage 'Dev.App_1.0.0.0_x64__dev0000000dev0' 'Developer' 'CN=Dev' $true ($env:TEMP + '\Dev.App')))
        Mock Read-PlAppxPackages { $script:Packages }
        Mock Write-PlLog { return }
    }

    It '<Path> takes origin <Origin>' -ForEach @(
        @{ Path = 'Microsoft.WidgetsPlatformRuntime_1.6.19.0_x64__8wekyb3d8bbwe\WidgetService\WidgetService.exe'; Origin = 'Microsoft'; Signer = 'Microsoft Corporation' }
        @{ Path = 'MicrosoftWindows.Client.CBS_1000.26100.0_x64__cw5n1h2txyewy\a.exe'; Origin = 'Windows'; Signer = 'Microsoft Windows' }
        @{ Path = 'Vendor.App_1.0.0.0_x64__abcdefghjkmnp\app.exe'; Origin = 'ThirdParty'; Signer = '1A2B3C4D-0000-1111-2222-333344445555' }
        @{ Path = 'Contoso.Line_1.0.0.0_x64__qrstvwxyz0123\line.exe'; Origin = 'ThirdParty'; Signer = 'Contoso Ltd' }
        @{ Path = 'Fake.App_1.0.0.0_x64__fake00000fake0\fake.exe'; Origin = ''; Signer = '' }
        @{ Path = 'Microsoft.WidgetsPlatformRuntime_1.6.19.0_x64__8wekyb3d8bbweX\x.exe'; Origin = ''; Signer = '' }
    ) {
        $info = Get-PlPackageSignatureInfo -Path ($script:WA + $Path)
        if (-not $Origin) { $info | Should -BeNullOrEmpty; return }
        $info.Origin | Should -Be $Origin
        $info.Signer | Should -Be $Signer
        $info.Status | Should -Be 'PackageSigned'
    }

    It 'leaves a file outside WindowsApps and a package in development mode alone, and lists the packages once' {
        Get-PlPackageSignatureInfo -Path 'C:\Program Files\Vendor\WindowsApps.exe' | Should -BeNullOrEmpty
        Get-PlPackageSignatureInfo -Path 'C:\Users\u\AppData\Local\Temp\WindowsApps\x\y.exe' | Should -BeNullOrEmpty
        Should -Invoke Read-PlAppxPackages -Times 1 -Exactly
        Get-PlPackageSignatureInfo -Path ($env:TEMP + '\Dev.App\dev.exe') | Should -BeNullOrEmpty
        (Get-PlPackageSignatureInfo -Path ($script:WA + 'Vendor.App_1.0.0.0_x64__abcdefghjkmnp\b.dll')).Origin | Should -Be 'ThirdParty'
        Should -Invoke Read-PlAppxPackages -Times 1 -Exactly
    }

    It 'keeps a packaged file unsigned when the packages cannot be listed, and tries once a scan' {
        Mock Read-PlAppxPackages { throw 'Get-AppxPackage failed (1): denied' }
        Get-PlPackageSignatureInfo -Path ($script:WA + 'Vendor.App_1.0.0.0_x64__abcdefghjkmnp\app.exe') | Should -BeNullOrEmpty
        Get-PlPackageSignatureInfo -Path ($script:WA + 'Vendor.App_1.0.0.0_x64__abcdefghjkmnp\b.exe') | Should -BeNullOrEmpty
        Should -Invoke Read-PlAppxPackages -Times 1 -Exactly
        Should -Invoke Write-PlLog -Times 1 -Exactly -ParameterFilter { $Message -match 'denied' }
    }

    It 'gives an unsigned packaged file the package signature, also when the prefetch cached it, and keeps its company' {
        $file = $script:WA + 'Microsoft.WidgetsPlatformRuntime_1.6.19.0_x64__8wekyb3d8bbwe\WidgetService\WidgetService.exe'
        Mock Get-PlSigKey { 'KEY|' + $Path }
        $script:Pl.SigCache['KEY|' + $file] = [pscustomobject]@{ Origin = 'Unsigned'; Signer = ''; Status = 'NotSigned'; Company = 'Microsoft Corporation' }
        $info = Get-PlSignatureInfo -Path $file
        $info.Origin | Should -Be 'Microsoft'
        $info.Company | Should -Be 'Microsoft Corporation'
        $script:Pl.SigCache['KEY|' + $file].Status | Should -Be 'PackageSigned'
        # An unsigned file anywhere else stays unsigned.
        $script:Pl.SigCache['KEY|C:\Tools\x.exe'] = [pscustomobject]@{ Origin = 'Unsigned'; Signer = ''; Status = 'NotSigned'; Company = '' }
        (Get-PlSignatureInfo -Path 'C:\Tools\x.exe').Origin | Should -Be 'Unsigned'
    }
}

Describe 'Installed programs past their end of support' {
    It 'tags a program from the uninstall keys and leaves a supported one alone' {
        Set-TestOs
        Mock Get-PlRegSubKeyNames { if ($Path -eq 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall') { @('{FLASH}', '{NET10}', '{OFFICE}') } }
        Mock Get-PlRegValues {
            $root = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
            $rows = @{
                ($root + '\{FLASH}')  = @{ DisplayName = 'Adobe Flash Player 32 NPAPI'; DisplayVersion = '32.0.0.465'; Publisher = 'Adobe' }
                ($root + '\{NET10}')  = @{ DisplayName = 'Microsoft .NET Runtime - 10.0.1 (x64)'; DisplayVersion = '10.0.1.35710'; Publisher = 'Microsoft Corporation' }
                ($root + '\{OFFICE}') = @{ DisplayName = 'Microsoft Office Professional Plus 2016'; DisplayVersion = '16.0.4266.1001'; Publisher = 'Microsoft Corporation' }
            }
            $row = $rows[$Path]
            if ($null -ne $row) { foreach ($k in $row.Keys) { [pscustomobject]@{ Name = $k; Type = 'String'; Data = $row[$k]; Expanded = $row[$k] } } }
        }
        Mock Get-Date { [datetime]'2026-12-03' }
        $items = @(Get-PlInvSoftware)
        $items.Count | Should -Be 3
        $flash = @($items | Where-Object { $_.Name -like 'Adobe Flash*' })[0]
        $flash.FindingText | Should -Be 'UPD-EOLSOFT'
        $flash.Severity | Should -Be 'Medium'
        $flash.Reasons | Should -Match 'no security updates since 2020-12-31'
        @($items | Where-Object { $_.Name -like 'Microsoft .NET Runtime*' })[0].FindingText | Should -Be ''
        @($items | Where-Object { $_.Name -like 'Microsoft Office*' })[0].Severity | Should -Be 'Medium'
        @($flash.Actions).Count | Should -Be 0 -Because 'a program is uninstalled in Windows Settings'
        @(Get-PlInvCommands -Item $flash -IsAdmin $true -Busy $false | Where-Object { $_.Tier -eq 'Windows' }).Count | Should -Be 1
    }
}

Describe 'Windows releases and their end of security updates' {
    BeforeEach { Mock Get-Date { [datetime]'2026-12-03T10:00:00' } }

    It 'knows every row: a name, dates that parse, builds listed once' {
        $rows = @($script:PlReleaseTable)
        $rows.Count | Should -BeGreaterThan 19
        @($rows | ForEach-Object { [int]$_.Build } | Sort-Object -Unique).Count | Should -Be $rows.Count
        foreach ($r in $rows) {
            [string]$r.Name | Should -Not -BeNullOrEmpty
            foreach ($col in @('HomePro', 'EntEdu', 'Ltsc', 'IotLtsc')) {
                $d = [string]$r[$col]
                if ($d) { { [datetime]::ParseExact($d, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } | Should -Not -Throw -Because ('{0} {1}' -f $r.Build, $col) }
            }
        }
    }

    It 'build <Build> <Family> (<EditionId>) is <Status>: <Match>' -ForEach @(
        @{ Build = 26200; Family = 'Pro'; EditionId = 'Professional'; Status = 'Pass'; Match = 'supported until 2027-10-12' }
        @{ Build = 26100; Family = 'Pro'; EditionId = 'Professional'; Status = 'Fail'; Match = 'unsupported since 2026-10-13' }
        @{ Build = 26100; Family = 'Enterprise'; EditionId = 'Enterprise'; Status = 'Pass'; Match = 'supported until 2027-10-12' }
        @{ Build = 26100; Family = 'LTSC'; EditionId = 'EnterpriseS'; Status = 'Pass'; Match = 'supported until 2029-10-09' }
        @{ Build = 26100; Family = 'LTSC'; EditionId = 'IoTEnterpriseS'; Status = 'Pass'; Match = 'supported until 2034-10-10' }
        @{ Build = 19044; Family = 'LTSC'; EditionId = 'EnterpriseS'; Status = 'Warn'; Match = 'support ends 2027-01-12 \(40 days\)' }
        @{ Build = 19044; Family = 'LTSC'; EditionId = 'IoTEnterpriseS'; Status = 'Pass'; Match = 'supported until 2032-01-13' }
        @{ Build = 19044; Family = 'LTSC'; EditionId = 'IoTEnterpriseSK'; Status = 'Pass'; Match = 'supported until 2032-01-13' }
        @{ Build = 19045; Family = 'Pro'; EditionId = 'Professional'; Status = 'Fail'; Match = 'unsupported since 2025-10-14' }
        @{ Build = 18363; Family = 'Home'; EditionId = 'Core'; Status = 'Fail'; Match = 'Windows 10 1909.*unsupported since 2021-05-11' }
        @{ Build = 18363; Family = 'Enterprise'; EditionId = 'Enterprise'; Status = 'Fail'; Match = 'unsupported since 2022-05-10' }
        @{ Build = 10240; Family = 'LTSC'; EditionId = 'EnterpriseS'; Status = 'Fail'; Match = 'unsupported since 2025-10-14' }
        @{ Build = 22631; Family = 'Education'; EditionId = 'Education'; Status = 'Fail'; Match = 'unsupported since 2026-11-10' }
        @{ Build = 28000; Family = 'Pro'; EditionId = 'Professional'; Status = 'Pass'; Match = 'supported until 2028-03-14' }
        @{ Build = 26300; Family = 'Home'; EditionId = 'Core'; Status = 'Pass'; Match = 'supported until 2028-10-10' }
    ) {
        Set-TestOs -Build $Build -Family $Family -EditionId $EditionId
        $r = Test-PlOsSupport -Check $null -Inventory $null
        $r.Status | Should -Be $Status
        $r.Current | Should -Match $Match
    }

    It 'names the extended updates for Windows 10 22H2 without claiming the PC has them' {
        Set-TestOs -Build 19045 -Family 'Pro' -EditionId 'Professional'
        $r = Test-PlOsSupport -Check $null -Inventory $null
        $r.Detail | Should -Match 'ESU through 2027-10-12'
        $r.Detail | Should -Match 'cannot verify'
    }

    It 'says a build above the newest release is newer than it knows, and another unknown build is not a release' {
        Set-TestOs -Build 27900 -Family 'Pro' -EditionId 'Professional'
        $r = Test-PlOsSupport -Check $null -Inventory $null
        $r.Status | Should -Be 'Warn'
        $r.Detail | Should -Match 'newer than the releases'
        Set-TestOs -Build 12345 -Family 'Pro' -EditionId 'Professional'
        $r = Test-PlOsSupport -Check $null -Inventory $null
        $r.Status | Should -Be 'Warn'
        $r.Detail | Should -Match 'not a released version'
    }

    It 'does not judge a server by the client table' {
        Set-TestOs -Build 26100 -Family 'Server' -EditionId 'ServerStandard' -ProductType 3
        (Test-PlOsSupport -Check $null -Inventory $null).Status | Should -Be 'Info'
    }

    It 'warns about an edition whose servicing it does not know instead of taking the dates of Home and Pro for it' {
        Set-TestOs -Build 26100 -Family 'Other' -EditionId 'PPIPro'
        $r = Test-PlOsSupport -Check $null -Inventory $null
        $r.Status | Should -Be 'Warn'
        $r.Current | Should -Match 'edition PPIPro is not one whose servicing Palisade knows'
        $r.Detail | Should -Match '^Home and Pro of this release get security updates until \d{4}-\d{2}-\d{2}\.'
    }

    It 'judges Windows Enterprise multi-session, which reports product type 3, by the Enterprise column' {
        Set-TestOs -Build 26100 -Family 'Enterprise' -EditionId 'ServerRdsh' -ProductType 3
        $r = Test-PlOsSupport -Check $null -Inventory $null
        $r.Status | Should -Not -Be 'Info'
        $r.Current | Should -Match '\(Enterprise\), build 26100'
    }
}

Describe 'A check for a setting that only newer Windows has does not apply to older Windows' {
    It '<Id> on build <Build>: applies = <Applies>' -ForEach @(
        @{ Id = 'MSB-10713'; Build = 19045; Applies = $false; Match = 'Requires Windows 11 24H2 / LTSC 2024 \(build 26100\) or later; this PC runs build 19045' }
        @{ Id = 'MSB-10713'; Build = 22631; Applies = $false; Match = 'build 26100' }
        @{ Id = 'MSB-10713'; Build = 26100; Applies = $true; Match = '' }
        @{ Id = 'MSB-10713'; Build = 26200; Applies = $true; Match = '' }
        @{ Id = 'MSB-11034'; Build = 22000; Applies = $false; Match = 'Requires Windows 11 22H2 \(build 22621\) or later' }
        @{ Id = 'MSB-11034'; Build = 22621; Applies = $true; Match = '' }
        @{ Id = 'MSB-10735'; Build = 19045; Applies = $false; Match = 'build 22621' }
        @{ Id = 'MSB-10657'; Build = 19045; Applies = $false; Match = 'Requires Windows 11 21H2 \(build 22000\) or later' }
        @{ Id = 'MSB-10701'; Build = 17134; Applies = $false; Match = 'Requires Windows 10 1809 / LTSC 2019 \(build 17763\) or later' }
        @{ Id = 'MSB-10701'; Build = 19045; Applies = $true; Match = '' }
        @{ Id = 'ASR-WMIPERSIST'; Build = 17763; Applies = $false; Match = 'Requires Windows 10 1903 \(build 18362\) or later; this PC runs build 17763' }
        @{ Id = 'ASR-WMIPERSIST'; Build = 19044; Applies = $true; Match = '' }
        @{ Id = 'ASR-ADOBECHILD'; Build = 17134; Applies = $false; Match = 'build 17763' }
        @{ Id = 'ASR-LSASS'; Build = 16299; Applies = $false; Match = 'build 17134' }
        @{ Id = 'ASR-OFFICECHILD'; Build = 16299; Applies = $true; Match = '' }
        @{ Id = 'ASR-OFFICECHILD'; Build = 15063; Applies = $false; Match = 'Requires Windows 10 1709 \(build 16299\) or later' }
    ) {
        Set-TestOs -Build $Build
        $r = Test-PlApplies -Check (Get-PlCheckById $Id)
        if ($Applies) {
            # Other conditions (Defender, the firewall) are not what this test is about: only the build must not refuse.
            [string]$r.Reason | Should -Not -Match 'Requires .* or later'
        }
        else {
            $r.Applies | Should -BeFalse
            [string]$r.Reason | Should -Match $Match
        }
    }

    It 'gives every setting of the first-build table a check that carries the condition' {
        $want = @{ 22000 = 2; 22621 = 23; 26100 = 25 }
        foreach ($b in $want.Keys) {
            @((Get-PlCatalog).checks | Where-Object { [int](Get-PlField (Get-PlField $_ 'applies') 'minBuild' 0) -eq $b }).Count | Should -Be $want[$b] -Because ('build ' + $b)
        }
    }

    It 'keeps the checks every supported Windows has free of a build condition' {
        foreach ($id in @('NET-LLMNR', 'CRED-WDIGEST', 'PRIV-UAC', 'MSB-10202', 'LOG-SBL', 'NET-SMB1SRV')) {
            $chk = Get-PlCheckById $id
            $chk | Should -Not -BeNullOrEmpty -Because ($id + ' is a check of the catalog')
            Get-PlField (Get-PlField $chk 'applies') 'minBuild' | Should -BeNullOrEmpty -Because $id
        }
    }
}
