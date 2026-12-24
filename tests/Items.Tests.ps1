#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0'; MaximumVersion = '5.999.999' }
<#
    The commands of a listed row (src/77_commands.ps1) and the windows that show them.

    A row of a list is opened by a double-click or Enter (the details window) or a right-click (the same
    commands as a menu); a click on a Hardened box only ticks it. What a row offers comes from
    pure functions: a row in, command objects out. tests/item_harness.py is their Python port; it checks its
    rules over every catalog check in every state it can simulate and writes tests/item_corpus.json. The first
    part of this suite replays that corpus against the real functions and compares every label, explanation
    and reason text for text. It is pure and runs on Windows PowerShell 5.1 and PowerShell 7 on any OS.

    The parts tagged Windows build the real windows in WPF without showing them: the main window with its
    wiring, the details window for rows of every kind, and the context menu. They are the first place the new
    XAML and the event wiring meet WPF, so run them before trusting the window.

        python3 tools/build.py
        Invoke-Pester -Path ./tests/Items.Tests.ps1 -Output Detailed
#>

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:RepoRoot 'dist/Palisade.ps1') -EngineOnly
    Initialize-PlState
    $script:Corpus = ConvertFrom-PlJson -Json (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'item_corpus.json'))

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

    function Invoke-InSta {
        <# Runs a script text on an STA thread with the built script loaded, and returns what it writes. #>
        param([string]$Body, [hashtable]$Named = @{})
        $rs = [runspacefactory]::CreateRunspace()
        $rs.ApartmentState = [System.Threading.ApartmentState]::STA
        $rs.Open()
        try {
            $ps = [powershell]::Create()
            $ps.Runspace = $rs
            $head = "param(`$ScriptPath, `$CorpusPath)`n`$ErrorActionPreference = 'Stop'`n. `$ScriptPath -EngineOnly`nInitialize-PlState`nInitialize-PlWpf`n`$corpus = ConvertFrom-PlJson -Json (Get-Content -Raw -LiteralPath `$CorpusPath)`n"
            [void]$ps.AddScript($head + $Body, $false).AddArgument((Join-Path $script:RepoRoot 'dist/Palisade.ps1')).AddArgument((Join-Path $PSScriptRoot 'item_corpus.json'))
            $out = @($ps.Invoke())
            $err = @($ps.Streams.Error | ForEach-Object { 'ERROR ' + [string]$_ + ' ' + $_.InvocationInfo.PositionMessage })
            $ps.Dispose()
            return @($out + $err)
        }
        finally { $rs.Dispose() }
    }
}

Describe 'Commands of a listed row agree with the model, text for text' {
    It 'gives every <_> row of the corpus the commands the Python port computed' -ForEach @('Check', 'Inventory', 'Entry', 'Batch', 'Drift') {
        $kind = [string]$_
        $bad = New-Object System.Collections.Generic.List[string]
        $n = 0
        foreach ($case in @($script:Corpus.cases | Where-Object { [string]$_.Kind -eq $kind })) {
            $n++
            $got = @(Get-PlRowCommands -Kind $kind -Row $case.Row -IsAdmin ([bool]$case.IsAdmin) -Busy ([bool]$case.Busy) -From ([string]$case.From))
            $want = @($case.Expect)
            $name = ('{0} #{1} ({2})' -f $kind, $n, [string](Get-PlField $case.Row 'Id' (Get-PlField $case.Row 'Name' (Get-PlField $case.Row 'Location' ''))))
            if ($got.Count -ne $want.Count) { $bad.Add(('{0}: {1} commands, the model has {2}' -f $name, $got.Count, $want.Count)); continue }
            for ($i = 0; $i -lt $want.Count; $i++) {
                foreach ($f in @('Id', 'Label', 'Explain', 'Icon', 'Tier', 'Why')) {
                    if ([string]$got[$i].$f -cne [string]$want[$i].$f) { $bad.Add(('{0}: {1} of command {2} is [{3}], the model has [{4}]' -f $name, $f, $i, [string]$got[$i].$f, [string]$want[$i].$f)) }
                }
                if ([bool]$got[$i].Enabled -ne [bool]$want[$i].Enabled) { $bad.Add(('{0}: command {1} enabled {2}, the model has {3}' -f $name, [string]$got[$i].Id, [bool]$got[$i].Enabled, [bool]$want[$i].Enabled)) }
                $keys = (@($got[$i].Arg.Keys | Sort-Object) -join ',')
                if ($keys -cne (@($want[$i].ArgKeys) -join ',')) { $bad.Add(('{0}: command {1} carries [{2}], the model has [{3}]' -f $name, [string]$got[$i].Id, $keys, (@($want[$i].ArgKeys) -join ','))) }
            }
        }
        $n | Should -BeGreaterThan 0 -Because 'the corpus has rows of this kind'
        (@($bad | Select-Object -First 8) -join "`n") | Should -BeNullOrEmpty
    }

    It 'gives every check row of the corpus the switch the Python port computed: position, whether it can be clicked, the command and the sentence' {
        # tests/item_harness.py (rule J12) holds that a flip ends in the other position; here the real function
        # must agree with that port for every outcome the corpus holds.
        $bad = New-Object System.Collections.Generic.List[string]
        $n = 0
        $can = 0
        $said = @{}
        foreach ($case in @($script:Corpus.cases | Where-Object { [string]$_.Kind -eq 'Check' })) {
            $n++
            $want = $case.Switch
            $got = Get-PlRowSwitch -Row $case.Row -IsAdmin ([bool]$case.IsAdmin)
            $name = ('Check #{0} ({1}, status {2})' -f $n, [string](Get-PlField $case.Row 'Id' ''), [string](Get-PlField $case.Row 'Status' ''))
            foreach ($f in @('Has', 'On', 'Can')) {
                if ([bool]$got.$f -ne [bool]$want.$f) { $bad.Add(('{0}: {1} is {2}, the model has {3}' -f $name, $f, [bool]$got.$f, [bool]$want.$f)) }
            }
            foreach ($f in @('Id', 'Tip')) {
                if ([string]$got.$f -cne [string]$want.$f) { $bad.Add(('{0}: {1} is [{2}], the model has [{3}]' -f $name, $f, [string]$got.$f, [string]$want.$f)) }
            }
            if ([bool]$got.Can) {
                $can++
                if ($null -eq $got.Command -or [string]$got.Command.Id -cne [string]$got.Id -or -not [bool]$got.Command.Enabled) { $bad.Add(($name + ': the switch can be clicked but carries no enabled command of that name')) }
            }
            elseif ($null -ne $got.Command) { $bad.Add(($name + ': a switch that cannot be clicked carries a command')) }
            if ([string]$got.Tip -notmatch '\.$') { $bad.Add(($name + ': the switch does not say a full sentence')) }
            $said[[string]$got.Tip.Substring(0, [Math]::Min(24, $got.Tip.Length))] = $true
        }
        $n | Should -BeGreaterThan 200 -Because 'the corpus has a check row for every outcome of the commands and of the switch'
        $can | Should -BeGreaterThan 50 -Because 'most rows that fail can be ticked'
        $said.Count | Should -BeGreaterThan 10 -Because 'the corpus holds the reasons a box cannot be clicked, next to the three ways it can'
        (@($bad | Select-Object -First 8) -join "`n") | Should -BeNullOrEmpty
    }

    It 'says where the Windows default or the off value would leave a check: flips, stays, nothing to write, or unknown' {
        $t = { param($ToDef, $DefStatus) [pscustomobject]@{ Readonly = $false; ToDef = $ToDef; DefStatus = $DefStatus; ToOff = $false; OffStatus = '' } }
        Get-PlSwitchEnd -Row ([pscustomobject]@{ Targets = @((& $t $true 'Fail')) }) -Mode 'Def' | Should -Be 'Flips'
        Get-PlSwitchEnd -Row ([pscustomobject]@{ Targets = @((& $t $true 'Pass'), (& $t $true 'Warn')) }) -Mode 'Def' | Should -Be 'Flips' -Because 'one setting that stops passing is enough'
        Get-PlSwitchEnd -Row ([pscustomobject]@{ Targets = @((& $t $true 'Pass')) }) -Mode 'Def' | Should -Be 'Stays'
        Get-PlSwitchEnd -Row ([pscustomobject]@{ Targets = @((& $t $false 'Fail')) }) -Mode 'Def' | Should -Be 'None' -Because 'a setting that would not be written does not count'
        Get-PlSwitchEnd -Row ([pscustomobject]@{ Targets = @((& $t $true '')) }) -Mode 'Def' | Should -Be 'Unknown'
        Get-PlSwitchEnd -Row ([pscustomobject]@{ Targets = @((& $t $null 'Fail')) }) -Mode 'Def' | Should -Be 'Unknown' -Because 'a flag that could not be worked out is not a yes'
        Get-PlSwitchEnd -Row ([pscustomobject]@{ Targets = @((& $t $true 'Pass')) }) -Mode 'Off' | Should -Be 'None' -Because 'the off value is judged by its own fields'
        $ro = & $t $true 'Fail'
        $ro.Readonly = $true
        Get-PlSwitchEnd -Row ([pscustomobject]@{ Targets = @($ro) }) -Mode 'Def' | Should -Be 'None' -Because 'a setting Palisade only reads is never written'
        Get-PlSwitchEnd -Row ([pscustomobject]@{ Targets = @() }) -Mode 'Def' | Should -Be 'None'
    }

    It 'expects a service to keep what a wanted state does not name, and a setting of another kind to read back as asked' {
        $svc = [pscustomobject]@{ kind = 'Service'; name = 'PalisadeTestSvc' }
        $now = [pscustomobject]@{ Exists = $true; Start = 'Disabled'; Status = 'Stopped' }
        $e = Get-PlExpectedState -Target $svc -Before $now -Desired ([pscustomobject]@{ Exists = $true; Start = 'Manual'; Status = $null })
        [string]$e.Start | Should -Be 'Manual'
        [string]$e.Status | Should -Be 'Stopped' -Because 'a start type is written without starting or stopping the service'
        $e = Get-PlExpectedState -Target $svc -Before $now -Desired ([pscustomobject]@{ Exists = $true; Start = 'Automatic'; Status = 'Running' })
        [string]$e.Status | Should -Be 'Running'
        $gone = [pscustomobject]@{ Exists = $false; Start = $null; Status = $null }
        (Get-PlExpectedState -Target $svc -Before $gone -Desired ([pscustomobject]@{ Exists = $true; Start = 'Manual'; Status = $null })).Exists | Should -BeFalse -Because 'a write does not install a service'
        $reg = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM:\SOFTWARE\PalisadeTest'; name = 'V' }
        $want = [pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 1 }
        [object]::ReferenceEquals((Get-PlExpectedState -Target $reg -Before ([pscustomobject]@{ Exists = $false }) -Desired $want), $want) | Should -BeTrue
        [object]::ReferenceEquals((Get-PlExpectedState -Target $reg -Before $now -Desired $null), $now) | Should -BeTrue -Because 'nothing asked for means nothing changes'
    }

    It 'has as many command slots in the details window as the model allows commands per row' {
        [int]$script:PlItemSlots | Should -Be ([int]$script:Corpus.slots)
        foreach ($case in @($script:Corpus.cases)) { @($case.Expect).Count | Should -BeLessOrEqual $script:PlItemSlots }
    }

    It 'returns nothing for no row, and for a kind of row it does not know' {
        @(Get-PlRowCommands -Kind 'Check' -Row $null).Count | Should -Be 0
        @(Get-PlRowCommands -Kind 'Inventory' -Row $null).Count | Should -Be 0
        @(Get-PlRowCommands -Kind 'Nonsense' -Row ([pscustomobject]@{ Id = 'X' })).Count | Should -Be 0
    }
}

Describe 'Every listed row can be changed, or says who changes it' {
    It 'every check Palisade only reads has a route, and every check it writes has none' {
        foreach ($c in @((Get-PlCatalog).checks)) {
            $routes = @(Get-PlList (Get-PlField $c 'routes'))
            if (Test-PlCheckChangeable -Check $c) { $routes.Count | Should -Be 0 -Because ([string]$c.id + ' is written by Palisade') }
            else { $routes.Count | Should -BeGreaterThan 0 -Because ([string]$c.id + ' is only read, so its row must say where it is changed') }
        }
    }

    It 'every inventory action has its own side-effect text, and enabling is reviewed as lowering protection' {
        foreach ($l in @($script:PlActionEffects.Keys)) { (Get-PlActionEffects -Label ([string]$l)).Length | Should -BeGreaterThan 40 -Because $l }
        foreach ($l in @('Enable service (Manual start)', 'Enable task')) { $script:PlActionEffects.ContainsKey($l) | Should -BeTrue -Because $l }
        Set-TestOs
        $svc = [pscustomobject]@{ kind = 'Service'; name = 'PalisadeTestSvc' }
        Mock Get-PlTargetState { return [pscustomobject]@{ Exists = $true; Start = 'Disabled'; Status = 'Stopped' } }
        $act = [pscustomobject]@{ Label = 'Enable service (Manual start)'; Target = $svc; Desired = [pscustomobject]@{ Exists = $true; Start = 'Manual'; Status = $null }; CheckId = 'PERS-SERVICES'; Title = 'Enable service PalisadeTestSvc (Manual start)'; Note = 'LOWERS PROTECTION: Re-enables a service that was disabled.' }
        $plan = @(New-PlActionPlan -Actions @($act) -Source 'Inventory: test')
        $plan.Count | Should -Be 1
        $plan[0].Note | Should -Match '^LOWERS PROTECTION: Re-enables a service'
        [bool]$plan[0].Include | Should -BeTrue -Because 'the person chose it; the second confirmation is the safeguard'
        $plan[0].SideEffects | Should -Be (Get-PlActionEffects -Label 'Enable service (Manual start)')
    }

    It 'plans nothing new for a service that is already enabled' {
        Set-TestOs
        $svc = [pscustomobject]@{ kind = 'Service'; name = 'PalisadeTestSvc' }
        Mock Get-PlTargetState { return [pscustomobject]@{ Exists = $true; Start = 'Manual'; Status = 'Stopped' } }
        $act = [pscustomobject]@{ Label = 'Enable service (Manual start)'; Target = $svc; Desired = [pscustomobject]@{ Exists = $true; Start = 'Manual'; Status = $null }; CheckId = 'PERS-SERVICES'; Title = 'x'; Note = 'LOWERS PROTECTION: Re-enables a service that was disabled.' }
        $plan = @(New-PlActionPlan -Actions @($act) -Source 'Inventory: test')
        [bool]$plan[0].Include | Should -BeFalse
        $plan[0].Note | Should -Be 'Already in the requested state'
    }

    It 'names the check that writes a policy value, so a policy row leads to its commands' {
        $llmnr = Get-PlCheckById 'NET-LLMNR'
        $t = @(Get-PlCheckTargets -Check $llmnr)[0]
        $own = (Get-PlCatalogTargetIndex)[(Get-PlTargetKey ([pscustomobject]@{ kind = 'Registry'; path = [string]$t.path; name = [string]$t.name }))]
        [string]$own.CheckId | Should -Be 'NET-LLMNR'
        $item = [pscustomobject]@{ Kind = 'Policy'; Name = 'EnableMulticast = 1'; Path = ''; Actions = @(); FindingText = ''; Related = 'NET-LLMNR' }
        $cmds = @(Get-PlInvCommands -Item $item)
        @($cmds | Where-Object { $_.Id -eq 'ShowCheck' -and $_.Arg.CheckId -eq 'NET-LLMNR' }).Count | Should -Be 1
    }

    It 'refuses a route that is not one of the fixed forms or names a tool that is not on the list' {
        Mock Start-Process { return }
        Mock Start-PlTool { return }
        Mock Open-PlOnDesktop { return $true }
        Mock Write-PlLog { return }
        foreach ($bad in @('cmd.exe', 'powershell.exe', 'calc.exe /c x', 'ms-settings:x y', 'C:\Windows\System32\cmd.exe', 'control:evil', 'control:Microsoft.X /page y', 'http://example.com', '..\..\x.msc', 'evil.msc', 'sysdir:..\..', 'MS-SETTINGS:windowsupdate', 'none', 'tab:inventory', '')) {
            { Start-PlRoute -Target $bad } | Should -Throw -Because ('[' + $bad + '] must not be opened')
        }
        foreach ($c in @('Start-Process', 'Start-PlTool', 'Open-PlOnDesktop')) { Should -Invoke $c -Times 0 -Exactly }
    }

    It 'opens every route of the catalog and of the inventory kinds without an error' -Skip:($env:OS -ne 'Windows_NT') {
        $script:Begun = 0
        Mock Start-Process { $script:Begun++ }
        Mock Start-PlTool { $script:Begun++ }
        Mock Open-PlOnDesktop { $script:Begun++; return $true }
        Mock Show-PlMessage { return 'OK' }
        Mock Write-PlLog { return }
        $targets = @(@((Get-PlCatalog).checks) | ForEach-Object { @(Get-PlList (Get-PlField $_ 'routes')) | ForEach-Object { [string]$_.t } }) + @($script:PlKindRoutes.Values | ForEach-Object { [string]$_.t })
        $open = @($targets | Sort-Object -Unique | Where-Object { $_ -ne 'none' -and $_ -ne 'tab:inventory' })
        $open.Count | Should -BeGreaterThan 15
        foreach ($t in $open) { { Start-PlRoute -Target $t } | Should -Not -Throw -Because $t }
        # Each target either started something or said that this edition of Windows lacks it.
        $script:Begun | Should -BeGreaterThan 0 -Because 'at least the Settings pages open on every edition'
    }
}

Describe 'The windows, built in WPF without being shown' -Tag 'Windows' -Skip:($env:OS -ne 'Windows_NT') {
    It 'builds and wires the main window: every control the wiring names exists and every event is one the control has' {
        $out = Invoke-InSta -Body @'
New-PlMainWindow
$c = $script:Ui.C
foreach ($n in @($script:PlGridKinds.Keys)) {
    if ($null -eq $c[$n]) { 'missing list ' + $n; continue }
    if ($null -eq $c[$n].ContextMenu) { 'no context menu on ' + $n }
}
foreach ($n in @('BtnCheckItem', 'BtnInvItem', 'BtnEntryItem', 'BtnAbout')) { if ($null -eq $script:Ui.Actions[$n]) { 'no action for ' + $n } }
$script:Ui.Window.Close()
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }

    It 'builds the About window: the facts, a command line for this file and the notices, with Close as the default button' {
        $out = Invoke-InSta -Body @'
$script:Ui = @{ AboutText = ''; AboutOpen = $false; Window = $null; C = @{} }
$script:PlScriptPath = $ScriptPath
$w = New-PlAboutWindow
$t = [string]$w.C.TxtAbout.Text
if ($t -cne [string]$script:Ui.AboutText) { 'the window does not show the text that Copy copies' }
foreach ($need in @(('Palisade ' + $script:PlVersion), 'SHA-256', 'COMMAND LINE', 'NOTICES', ('-File "' + $ScriptPath + '" -About'))) {
    if ($t.IndexOf([string]$need, [StringComparison]::Ordinal) -lt 0) { 'the text lacks ' + $need }
}
if ([string]$w.C.TxtAboutSub.Text -notlike ('Version ' + $script:PlVersion + ',*')) { 'no version under the title' }
if ([string]$w.C.TxtAboutCopyright.Text -cne ('Copyright ' + [char]0xA9 + ' 2026 TRUValue Information Security') -or $w.C.TxtAboutCopyright.FontWeight -ne [System.Windows.FontWeights]::Bold) { 'the copyright line is [' + $w.C.TxtAboutCopyright.Text + ']' }
if ([string]$w.C.TxtAboutLicense.Text -cne 'Released under the MIT License') { 'the license line is [' + $w.C.TxtAboutLicense.Text + ']' }
if ([string]$w.C.TxtAboutFeedback.Text -cne 'Send all bugs, feedback, comments and questions to truvis.thornton@truv.is.') { 'the feedback line is [' + $w.C.TxtAboutFeedback.Text + ']' }
if (-not $w.C.BtnAboutClose.IsCancel -or -not $w.C.BtnAboutClose.IsDefault) { 'Close is not the default and cancel button' }
if (-not $w.C.TxtAbout.IsReadOnly) { 'the text can be edited' }
if ([string]$w.Info.Sha256 -cne (Get-FileHash -LiteralPath $ScriptPath -Algorithm SHA256).Hash.ToLowerInvariant()) { 'the hash is not the hash of the file' }
$w.Window.Close()
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }

    It 'builds the Export report window: the full report as HTML, CSV and JSON first, parts of the scan that can be ticked, and the choice it reads' {
        $out = Invoke-InSta -Body @'
$script:Ui = @{ ReportLast = $null; ReportC = $null; ReportOpen = $false; ReportBase = ''; Window = $null; C = @{}; LastScan = $null }
$script:HandlerErrors = New-Object System.Collections.Generic.List[string]
function Show-PlError { param($ErrorRecord) $script:HandlerErrors.Add([string]$ErrorRecord) }
$results = @(foreach ($id in @('CRED-LSAPPL', 'AV-RTP')) { $r = New-PlResult -Check (Get-PlCheckById $id); Set-PlResultStatus $r 'Pass'; $r })
$it = New-PlInvItem -Kind 'Service' -Name 'x'; $it.Collector = 'Services'
$scan = [pscustomobject]@{ Started = [datetime]'2026-12-01T10:00:00'; Results = $results; Inventory = @($it) }
$w = New-PlReportWindow -Scan $scan
$c = $w.C
$click = { param($b) $b.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) }
if (-not $c.ChkReportFull.IsChecked) { 'the full report is not the first choice' }
$f = @(Get-PlReportFormatBoxes | Where-Object { $c[$_.Box].IsChecked } | ForEach-Object { $_.Format }) -join ','
if ($f -ne 'Html,Csv,Json') { 'first formats ' + $f }
if (-not $c.ChkReportOpen.IsChecked) { 'Open is not ticked at first' }
if ($c.PnlReportChecks.Children.Count -ne @((Get-PlCatalog).categories).Count) { 'category boxes: ' + $c.PnlReportChecks.Children.Count }
if ($c.PnlReportInv.Children.Count -ne $script:PlReportAreas.Count) { 'inventory boxes: ' + $c.PnlReportInv.Children.Count }
$byId = @{}
foreach ($b in @($c.PnlReportChecks.Children) + @($c.PnlReportInv.Children)) { $byId[[string]$b.Tag.Id] = $b }
if (-not $byId['CRED'].IsEnabled -or -not $byId['AV'].IsEnabled) { 'a category of the scan cannot be ticked' }
if ($byId['FW'].IsEnabled) { 'a category the scan did not check can be ticked' }
if (-not $byId['Tasks'].IsEnabled) { 'a part of the inventory of a scan with the inventory cannot be ticked' }
if ([string]$byId['CRED'].Content -cne 'CRED  Credential Protection (1 checks)') { 'label ' + $byId['CRED'].Content }
if ([string]$byId['Services'].Content -cne 'Services (1 items)') { 'label ' + $byId['Services'].Content }
if ([string]$byId['AuditPolicy'].Content -cne 'Audit policy (0 subcategories)') { 'label ' + $byId['AuditPolicy'].Content }
if ($c.GrdReportParts.IsEnabled) { 'the parts can be ticked while the full report is' }
if ([string]$c.TxtReportHint.Text -cne 'The full report, as Html, Csv, Json.') { 'hint ' + $c.TxtReportHint.Text }
if (-not $c.BtnReportSave.IsDefault -or -not $c.BtnReportCancel.IsCancel) { 'Save is not the default button or Cancel not the cancel button' }
$c.ChkReportFull.IsChecked = $false
Update-PlReportWindowState -C $c
if ($c.BtnReportSave.IsEnabled) { 'Save can be clicked with no part ticked' }
if ([string]$c.TxtReportHint.Text -cne 'Tick at least one part, or the full report.') { 'hint ' + $c.TxtReportHint.Text }
if (-not $c.GrdReportParts.IsEnabled) { 'the parts cannot be ticked without the full report' }
& $click $c.BtnReportAll
$ch = Get-PlReportWindowChoice -C $c
$want = (@('AV', 'CRED') + @($script:PlReportAreas.Keys)) -join ','
if ((@($ch.Names) -join ',') -cne $want) { 'Tick all ticked ' + (@($ch.Names) -join ',') }
if ($byId['FW'].IsChecked) { 'Tick all ticked a part the scan does not hold' }
& $click $c.BtnReportNone
$byId['CRED'].IsChecked = $true
$c.ChkReportMd.IsChecked = $true; $c.ChkReportHtml.IsChecked = $false; $c.ChkReportCsv.IsChecked = $false; $c.ChkReportJson.IsChecked = $false
$c.ChkReportOpen.IsChecked = $false
Update-PlReportWindowState -C $c
$ch = Get-PlReportWindowChoice -C $c
if ($ch.Error) { 'error ' + $ch.Error }
if ((@($ch.Formats) -join ',') -cne 'Markdown') { 'formats ' + (@($ch.Formats) -join ',') }
if ([string]$ch.Scope.Label -cne 'Parts: Credential Protection') { 'scope ' + $ch.Scope.Label }
if ($ch.Open) { 'Open read as ticked' }
if ([string]$c.TxtReportHint.Text -cne '1 part(s), as Markdown.') { 'hint ' + $c.TxtReportHint.Text }
$c.ChkReportMd.IsChecked = $false
if ((Get-PlReportWindowChoice -C $c).Error -cne 'Tick at least one format.') { 'no format is not refused' }
$c.ChkReportMd.IsChecked = $true
$script:Ui.ReportLast = Get-PlReportWindowChoice -C $c
$w.Window.Close()
$w2 = New-PlReportWindow -Scan $scan
if ($w2.C.ChkReportFull.IsChecked) { 'the last choice of parts is not kept' }
if (-not $w2.C.ChkReportMd.IsChecked -or $w2.C.ChkReportHtml.IsChecked) { 'the last formats are not kept' }
$kept = @(@($w2.C.PnlReportChecks.Children) | Where-Object { $_.IsChecked } | ForEach-Object { $_.Tag.Id })
if (($kept -join ',') -cne 'CRED') { 'kept parts ' + ($kept -join ',') }
$w2.Window.Close()
$noInv = [pscustomobject]@{ Started = [datetime]'2026-12-01T10:00:00'; Results = $results; Inventory = $null }
$w3 = New-PlReportWindow -Scan $noInv
$inv = @(@($w3.C.PnlReportInv.Children) | Where-Object { $_.IsEnabled })
if ($inv.Count -ne 0) { 'a scan without the inventory offers its parts' }
if ([string]$w3.C.TxtReportSub.Text -notlike '*The inventory was not part of this scan.') { 'sub ' + $w3.C.TxtReportSub.Text }
$w3.Window.Close()
foreach ($e in $script:HandlerErrors) { 'handler error ' + $e }
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }

    It 'fills the details window for rows of every kind: one visible slot per command, labelled and enabled as the command says' {
        $out = Invoke-InSta -Body @'
$script:Ui = @{ Busy = $false; ItemText = ''; ItemChoice = $null; ItemOpen = $false; C = @{} }
$script:Pl.IsAdmin = $true
$seen = @{}
$built = 0
foreach ($case in @($corpus.cases)) {
    if ([bool]$case.Busy -or -not [bool]$case.IsAdmin) { continue }
    $sig = [string]$case.Kind + '|' + (@($case.Expect | ForEach-Object { [string]$_.Id + [string]$_.Enabled }) -join ',')
    if ($seen.ContainsKey($sig)) { continue }
    $seen[$sig] = $true
    $w = New-PlItemWindow -Kind ([string]$case.Kind) -Row $case.Row -From ([string]$case.From)
    $built++
    $want = @($case.Expect)
    if (@($w.Commands).Count -ne $want.Count) { $sig + ': ' + @($w.Commands).Count + ' commands, expected ' + $want.Count }
    for ($n = 1; $n -le $script:PlItemSlots; $n++) {
        $btn = $w.C[('BtnItemAct' + $n)]
        $vis = ($btn.Visibility -eq [System.Windows.Visibility]::Visible)
        if ($vis -ne ($n -le $want.Count)) { $sig + ': slot ' + $n + ' visible ' + $vis; continue }
        if (-not $vis) { continue }
        $e = $want[$n - 1]
        if ([string]$w.C[('TxtItemLabel' + $n)].Text -cne [string]$e.Label) { $sig + ': slot ' + $n + ' label ' + $w.C[('TxtItemLabel' + $n)].Text }
        if ([bool]$btn.IsEnabled -ne [bool]$e.Enabled) { $sig + ': slot ' + $n + ' enabled ' + $btn.IsEnabled }
        if ([string]::IsNullOrWhiteSpace([string]$w.C[('TxtItemWhy' + $n)].Text)) { $sig + ': slot ' + $n + ' has no explanation' }
        if ([string]$w.C[('TxtItemIcon' + $n)].Text.Length -ne 1) { $sig + ': slot ' + $n + ' has no icon' }
        if ([System.Windows.Automation.AutomationProperties]::GetName($btn) -cne [string]$e.Label) { $sig + ': slot ' + $n + ' has no accessible name' }
        if (-not [bool]$e.Enabled -and [string]$w.C[('TxtItemWhy' + $n)].Text -notlike ('*' + [string]$e.Why.Substring(0, 12) + '*')) { $sig + ': slot ' + $n + ' does not show its reason' }
    }
    if ([string]::IsNullOrWhiteSpace([string]$w.C.TxtItemTitle.Text)) { $sig + ': no title' }
    if (-not $w.C.BtnItemClose.IsCancel -or -not $w.C.BtnItemClose.IsDefault) { $sig + ': Close is not the default and cancel button' }
    if ([string]::IsNullOrWhiteSpace([string]$script:Ui.ItemText)) { $sig + ': nothing to copy' }
    $w.Window.Close()
}
if ($built -lt 20) { 'only ' + $built + ' windows built' }
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }

    It 'gives every result its switch as it arrives, and shows it as the first column of the three lists of settings' {
        $out = Invoke-InSta -Body @'
New-PlMainWindow
$script:Pl.IsAdmin = $true
$c = $script:Ui.C
$want = New-Object System.Collections.Generic.List[object]
foreach ($case in @($corpus.cases)) {
    if ([string]$case.Kind -ne 'Check' -or -not [bool]$case.IsAdmin -or [bool]$case.Busy -or [string]$case.From -ne 'Checks') { continue }
    $chk = Get-PlCheckById ([string]$case.Row.Id)
    if ($null -eq $chk) { continue }
    $r = New-PlResult -Check $chk
    foreach ($f in @('Status', 'Current', 'CanHarden', 'CanDefault', 'CanOff', 'DefaultState', 'Targets')) { $r.$f = $case.Row.$f }
    $want.Add($case.Switch)
    Invoke-PlUiMessage -Message ([pscustomobject]@{ Type = 'CheckResult'; Data = $r })
}
if ($script:Ui.Results.Count -ne $want.Count -or $want.Count -lt 100) { 'results in the window: ' + $script:Ui.Results.Count + ', sent: ' + $want.Count }
for ($i = 0; $i -lt $want.Count; $i++) {
    $row = $script:Ui.Results[$i]
    foreach ($f in @('SwitchOn', 'SwitchCan', 'SwitchTip', 'SwitchShow', 'SwitchEdge', 'SwitchHint')) { if ($null -eq $row.PSObject.Properties[$f]) { [string]$row.Id + ' has no ' + $f } }
    # Nothing is ticked yet: the box shows what was read, without a frame, with the tooltip of the switch.
    if ([bool]$row.SwitchShow -ne [bool]$row.SwitchOn -or [string]$row.SwitchEdge -cne '0' -or [string]$row.SwitchHint -cne [string]$row.SwitchTip) { 'row ' + $i + ' (' + $row.Id + ') shows a tick that nobody gave' }
    if ([bool]$row.SwitchOn -ne [bool]$want[$i].On -or [bool]$row.SwitchCan -ne [bool]$want[$i].Can -or [string]$row.SwitchTip -cne [string]$want[$i].Tip) { 'row ' + $i + ' (' + $row.Id + ', ' + $row.Status + ') shows another switch than the model' }
}
Update-PlOverview
Update-PlToggles
foreach ($g in @('GridChecks', 'GridTop', 'GridToggles')) {
    $col = $c[$g].Columns[0]
    if ([string]$col.Header -cne 'Hardened' -or $col -isnot [System.Windows.Controls.DataGridTemplateColumn] -or $null -eq $col.CellTemplate) { $g + ': the first column is not the Hardened box'; continue }
    $edge = $col.CellTemplate.LoadContent()
    $cb = $edge.Child
    if ($edge -isnot [System.Windows.Controls.Border] -or $cb -isnot [System.Windows.Controls.CheckBox]) { $g + ': the Hardened cell is not a tick box in a frame'; continue }
    $b = [System.Windows.Data.BindingOperations]::GetBinding($edge, [System.Windows.Controls.Border]::BorderThicknessProperty)
    if ($null -eq $b -or [string]$b.Path.Path -cne 'SwitchEdge' -or $b.Mode -ne [System.Windows.Data.BindingMode]::OneWay) { $g + ': the frame of a tick is not bound to SwitchEdge, one way' }
    if (-not [System.Windows.Controls.ToolTipService]::GetShowOnDisabled($cb)) { $g + ': a box that cannot be clicked would not show its reason' }
    $paths = @{ IsChecked = [System.Windows.Controls.Primitives.ToggleButton]::IsCheckedProperty; IsEnabled = [System.Windows.UIElement]::IsEnabledProperty; ToolTip = [System.Windows.FrameworkElement]::ToolTipProperty }
    $bound = @{ IsChecked = 'SwitchShow'; IsEnabled = 'SwitchCan'; ToolTip = 'SwitchHint' }
    foreach ($k in @($paths.Keys)) {
        $b = [System.Windows.Data.BindingOperations]::GetBinding($cb, $paths[$k])
        if ($null -eq $b -or [string]$b.Path.Path -cne [string]$bound[$k]) { $g + ': ' + $k + ' of the box is not bound to ' + $bound[$k] }
        elseif ($k -ne 'ToolTip' -and $b.Mode -ne [System.Windows.Data.BindingMode]::OneWay) { $g + ': ' + $k + ' of the box writes back to the row' }
    }
}
$tg = @($c.GridToggles.ItemsSource)
if ($tg.Count -lt 1) { 'no Quick hardening rows' }
foreach ($t in $tg) {
    # The corpus holds a check in several states, so the row is matched by its state as well as by its id.
    $same = @($script:Ui.Results | Where-Object { [string]$_.Id -eq [string]$t.CheckId -and [bool]$_.SwitchOn -eq [bool]$t.SwitchOn -and [bool]$_.SwitchCan -eq [bool]$t.SwitchCan -and [string]$_.SwitchTip -ceq [string]$t.SwitchTip })
    if ($same.Count -lt 1) { 'Quick hardening shows a switch for ' + $t.CheckId + ' that no row of Security settings has' }
}
$script:Ui.Window.Close()
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }

    It 'ticks a setting from its Hardened box and starts nothing, counts the ticks in the bar, plans every tick in one review, and opens the details window on a double-click' {
        $out = Invoke-InSta -Body @'
$script:Seen = New-Object System.Collections.Generic.List[string]
$script:Jobs = New-Object System.Collections.Generic.List[object]
function Start-PlJob { param([string]$Job, [hashtable]$JobArgs, [string]$Status = '') $script:Seen.Add('job ' + $Job); $script:Jobs.Add(@{ Job = $Job; Args = $JobArgs; Status = $Status }) }
function Show-PlItemWindow { param([string]$Kind, $Row, [string]$From = 'Checks') $script:Seen.Add(('details {0} {1}' -f $Kind, [string](Get-PlField $Row 'Id' ''))) }
function Show-PlMessage { param([string]$Text, [string]$Title = 'Palisade', [string]$Buttons = 'OK', [string]$Icon = 'Information', [string]$Default = '') $script:Seen.Add('message ' + $Text); return 'OK' }
New-PlMainWindow
$script:Pl.IsAdmin = $true
$c = $script:Ui.C
# The corpus has rows of Windows 11, which the list leaves out on Windows 10 (1.36.0); there is no such box on Windows 11.
$c.ChkOtherWin.IsChecked = $true
$modes = @{ Harden = 'Recommended'; Default = 'Default'; Off = 'Off' }
function Invoke-TestClick {
    param($Grid, $Row)
    # As in the list: the cell template inside a presenter whose content is the row.
    $cp = New-Object System.Windows.Controls.ContentPresenter
    $cp.Content = $Row
    $cp.ContentTemplate = $Grid.Columns[0].CellTemplate
    $cp.Measure((New-Object System.Windows.Size(100, 40)))
    $root = [System.Windows.Media.VisualTreeHelper]::GetChild($cp, 0)
    $cb = $root.Child
    $cb.IsChecked = -not [bool]$Row.SwitchShow
    $ev = [pscustomobject]@{ OriginalSource = $cb; Handled = $false }
    Invoke-PlSwitchClick -Grid $Grid -EventArgs $ev
    return @{ Root = $root; Box = $cb; Event = $ev }
}
# Two rows of every kind of switch the corpus knows (to harden, back to the default, off, none), each of another check.
$rows = New-Object System.Collections.Generic.List[object]
$kinds = @{}
foreach ($case in @($corpus.cases)) {
    if ([string]$case.Kind -ne 'Check' -or -not [bool]$case.IsAdmin -or [bool]$case.Busy -or [string]$case.From -ne 'Checks') { continue }
    $chk = Get-PlCheckById ([string]$case.Row.Id)
    $sig = [string]$case.Switch.Can + '|' + [string]$case.Switch.Id + '|' + [string]$case.Switch.On
    if ($null -eq $chk -or [int]$kinds[$sig] -ge 2 -or @($rows | Where-Object { [string]$_.Id -eq [string]$case.Row.Id }).Count -gt 0) { continue }
    $kinds[$sig] = 1 + [int]$kinds[$sig]
    $r = New-PlResult -Check $chk
    foreach ($f in @('Status', 'Current', 'CanHarden', 'CanDefault', 'CanOff', 'DefaultState', 'Targets')) { $r.$f = $case.Row.$f }
    $rows.Add($r)
}
Set-PlResultsView -Items $rows.ToArray()
$switchable = New-Object System.Collections.Generic.List[object]
foreach ($r in $rows) {
    $id = [string]$r.Id
    $sw = Get-PlRowSwitch -Row $r -IsAdmin $true
    # 1. a double-click or Enter: the details window, whatever the row offers
    $script:Seen.Clear()
    Open-PlRowItem -GridName 'GridChecks' -Row $r
    if ($script:Seen.Count -ne 1 -or $script:Seen[0] -cne ('details Check ' + $id)) { $id + ': a double-click ran [' + ($script:Seen -join '; ') + ']' }
    # 2. a click on the box: a tick, nothing started, and the box shows the ticked position in a frame
    $script:Seen.Clear()
    $k = Invoke-TestClick -Grid $c.GridChecks -Row $r
    if ($script:Seen.Count -ne 0) { $id + ': a click on the box ran [' + ($script:Seen -join '; ') + ']' }
    if (-not $k.Event.Handled) { $id + ': the click was not marked as handled' }
    $b = [System.Windows.Data.BindingOperations]::GetBinding($k.Box, [System.Windows.Controls.Primitives.ToggleButton]::IsCheckedProperty)
    if ($null -eq $b -or [string]$b.Path.Path -cne 'SwitchShow') { $id + ': after a click the box no longer follows its row' }
    if ($null -eq $c.GridChecks.SelectedItem -or [string]$c.GridChecks.SelectedItem.Id -cne $id) { $id + ': the clicked row is not selected' }
    if ($sw.Can) {
        $switchable.Add($r)
        $t = $script:Ui.Ticks[$id]
        if ($null -eq $t -or [bool]$t.Want -ne (-not [bool]$sw.On) -or [string]$t.Id -cne [string]$sw.Id) { $id + ': the tick is not the switch of the row' }
        if ([bool]$r.SwitchShow -ne (-not [bool]$sw.On) -or -not [bool]$r.SwitchMark -or [string]$r.SwitchEdge -cne '2') { $id + ': the row shows ' + $r.SwitchShow + ', marked ' + $r.SwitchMark + ', edge ' + $r.SwitchEdge }
        if ([string]$r.SwitchHint -cne [string]$script:PlSwitchText[('Ticked' + [string]$sw.Id)]) { $id + ': the tooltip of a ticked box says [' + $r.SwitchHint + ']' }
        if ([bool]$k.Box.IsChecked -ne (-not [bool]$sw.On)) { $id + ': the box shows ' + $k.Box.IsChecked + ' after the tick' }
        if ([string]$k.Root.BorderThickness -notlike '2*') { $id + ': the frame of the tick is ' + $k.Root.BorderThickness }
    }
    else {
        if ($script:Ui.Ticks.Contains($id)) { $id + ': a row without a switch was ticked' }
        if ([string]$c.TxtStatus.Text -cne ('Not ticked: ' + [string]$sw.Tip)) { $id + ': a row without a switch said [' + $c.TxtStatus.Text + ']' }
        if ([bool]$k.Box.IsChecked -ne [bool]$r.SwitchOn -or [string]$k.Root.BorderThickness -notlike '0*') { $id + ': a box without a switch shows ' + $k.Box.IsChecked + ' in a frame of ' + $k.Root.BorderThickness }
    }
}
$n = $switchable.Count
if ($n -lt 6 -or $rows.Count -lt 10) { 'only ' + $n + ' rows with a switch of ' + $rows.Count + ' rows were tried' }
# 3. the bar counts the ticks
if ($c.BarTicks.Visibility -ne [System.Windows.Visibility]::Visible -or [string]$c.TxtTicks.Text -notlike ('{0} change(s) ticked: *Nothing is written until you apply them in the review.' -f $n)) { 'the bar says [' + $c.TxtTicks.Text + '] and is ' + $c.BarTicks.Visibility }
# 4. a second click takes the tick away and the box shows what was read; a third one ticks it again, also while a task runs
$first = $switchable[0]
$fid = [string]$first.Id
$k = Invoke-TestClick -Grid $c.GridChecks -Row $first
if ($script:Ui.Ticks.Contains($fid) -or [bool]$first.SwitchShow -ne [bool]$first.SwitchOn -or [string]$first.SwitchEdge -cne '0' -or [string]$first.SwitchHint -cne [string]$first.SwitchTip -or [bool]$k.Box.IsChecked -ne [bool]$first.SwitchOn) { 'a second click did not take the tick away' }
if ([string]$c.TxtTicks.Text -notlike ('{0} change(s) ticked:*' -f ($n - 1))) { 'after a tick was taken away the bar says [' + $c.TxtTicks.Text + ']' }
$script:Ui.Busy = $true
$script:Seen.Clear()
$k = Invoke-TestClick -Grid $c.GridChecks -Row $first
$script:Ui.Busy = $false
if (-not $script:Ui.Ticks.Contains($fid) -or $script:Seen.Count -ne 0) { 'while a task runs a click did not tick, or ran [' + ($script:Seen -join '; ') + ']' }
Set-PlBusy -Busy $true
if ($c.BtnTickReview.IsEnabled) { 'Review and apply can be clicked while a task runs' }
Set-PlBusy -Busy $false
if (-not $c.BtnTickReview.IsEnabled) { 'Review and apply stays off after the task' }
# 5. Quick hardening: its row of a check changes the tick of that check, and both lists show the same tick
Update-PlToggles
$trows = @(@($c.GridToggles.ItemsSource) | Where-Object { [bool]$_.SwitchCan })
if ($trows.Count -lt 1) { 'Quick hardening lists no row with a switch' }
else {
    $trow = $trows[0]
    $tid = [string]$trow.CheckId
    $tr = @($script:Ui.Results | Where-Object { [string]$_.Id -eq $tid })[0]
    $was = $script:Ui.Ticks.Contains($tid)
    if ([string]$trow.SwitchEdge -cne [string]$tr.SwitchEdge -or [bool]$trow.SwitchShow -ne [bool]$tr.SwitchShow) { 'Quick hardening does not show the tick of ' + $tid }
    $script:Seen.Clear()
    $k = Invoke-TestClick -Grid $c.GridToggles -Row $trow
    if ($script:Ui.Ticks.Contains($tid) -eq $was -or [string]$trow.SwitchEdge -cne [string]$tr.SwitchEdge -or [bool]$trow.SwitchShow -ne [bool]$tr.SwitchShow) { 'Quick hardening: a click did not change the tick of ' + $tid + ' in both lists' }
    if ($script:Seen.Count -ne 0) { 'Quick hardening: a click ran [' + ($script:Seen -join '; ') + ']' }
    $k = Invoke-TestClick -Grid $c.GridToggles -Row $trow
    if ($script:Ui.Ticks.Contains($tid) -ne $was) { 'Quick hardening: a second click did not give the tick of ' + $tid + ' back' }
    Update-PlToggles
    if ([string]@(@($c.GridToggles.ItemsSource) | Where-Object { [string]$_.CheckId -eq $tid })[0].SwitchEdge -cne [string]$tr.SwitchEdge) { 'Quick hardening: the tick of ' + $tid + ' is lost when the tab is filled again' }
}
# 6. Review and apply: one plan of every tick by mode; a tick whose check is not listed any more goes, and the status says so
$expected = @{}
foreach ($key in @($script:Ui.Ticks.Keys)) { $expected[[string]$key] = $modes[[string]$script:Ui.Ticks[$key].Id] }
$script:Ui.Ticks['NO-SUCH-CHECK'] = @{ Want = $true; Id = 'Harden' }
$script:Seen.Clear()
$script:Jobs.Clear()
Start-PlTickReview
if ($script:Jobs.Count -ne 1 -or [string]$script:Jobs[0].Job -cne 'PlanTicks') { 'Review and apply ran [' + ($script:Seen -join '; ') + ']' }
else {
    $a = $script:Jobs[0].Args
    $got = @{}
    foreach ($g in @($a.Groups)) { foreach ($i in @($g.CheckIds)) { $got[[string]$i] = [string]$g.Mode } }
    if ($got.Count -ne $expected.Count -or @($expected.Keys | Where-Object { $got[$_] -cne $expected[$_] }).Count -ne 0) { 'the plan has [' + (($got.Keys | Sort-Object | ForEach-Object { $_ + '=' + $got[$_] }) -join ', ') + '], the ticks are [' + (($expected.Keys | Sort-Object | ForEach-Object { $_ + '=' + $expected[$_] }) -join ', ') + ']' }
    if ((@(@($a.Groups) | ForEach-Object { [string]$_.Mode } | Sort-Object) -join ',') -cne 'Default,Off,Recommended') { 'the plan is not one group per mode: [' + (@(@($a.Groups) | ForEach-Object { [string]$_.Mode }) -join ',') + ']' }
    if (-not [bool]$a.Ticked -or @($a.CheckIds).Count -ne $expected.Count -or [string]$a.Quick -cne ('{0} ticked settings' -f $expected.Count)) { 'the plan is not marked as the ticks: ticked ' + $a.Ticked + ', ' + @($a.CheckIds).Count + ' ids, quick [' + $a.Quick + ']' }
    if ([string]$script:Jobs[0].Status -notlike '*1 tick(s) were taken away*') { 'the tick of a check that is not listed went without a word: [' + $script:Jobs[0].Status + ']' }
}
if ($script:Ui.Ticks.Contains('NO-SUCH-CHECK') -or $script:Ui.Ticks.Count -ne $expected.Count) { 'Review and apply took away the wrong ticks' }
# 7. the review of the ticks: Cancel keeps them, Apply takes the ticks of the plan away
function New-PlReviewWindow {
    param($Plan)
    $win = [pscustomobject]@{ Owner = $null } | Add-Member -MemberType ScriptMethod -Name ShowDialog -Value { $script:Answer } -PassThru
    return @{ Window = $win; C = @{ ChkRestorePoint = [pscustomobject]@{ IsChecked = $false } }; Items = @($Plan.Items); Title = [string]$Plan.Title; Quick = [string]$Plan.Quick }
}
$target = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM:\SOFTWARE\PalisadeTest'; name = 'Value'; type = 'DWord' }
$before = [pscustomobject]@{ Exists = $false; KeyExists = $false; Type = $null; Data = $null }
$after = [pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 1 }
$item = New-PlPlanItem -Target $target -Before $before -Desired $after -Action 'Harden' -CheckId $fid -Title 'A ticked change' -Source 'Ticked to harden'
$plan = @{ Items = @($item); Title = 'Review the ticked changes'; Label = 'Ticked changes'; RecheckIds = @(); Quick = 'x'; CheckIds = @($expected.Keys); Ticked = $true }
$script:Answer = $false
$script:Jobs.Clear()
Show-PlReview -Plan $plan
if ($script:Ui.Ticks.Count -ne $expected.Count -or $script:Jobs.Count -ne 0) { 'Cancel in the review took ticks away or started [' + ($script:Seen -join '; ') + ']' }
$script:Answer = $true
Show-PlReview -Plan $plan
if ($script:Jobs.Count -ne 1 -or [string]$script:Jobs[0].Job -cne 'Apply') { 'Apply in the review started [' + ($script:Seen -join '; ') + ']' }
if ($script:Ui.Ticks.Count -ne 0 -or $c.BarTicks.Visibility -ne [System.Windows.Visibility]::Collapsed) { 'Apply in the review left ' + $script:Ui.Ticks.Count + ' tick(s)' }
if ([string]$first.SwitchEdge -cne '0' -or [bool]$first.SwitchShow -ne [bool]$first.SwitchOn) { 'after Apply a row still shows its tick' }
# A plan of ticks that turned out empty (the settings changed after they were read): the ticks go, the rows are read again.
foreach ($r in @($switchable[3], $switchable[4])) { [void](Switch-PlTick -Row $r) }
$both = @([string]$switchable[3].Id, [string]$switchable[4].Id)
$script:Ui.PendingJobs.Clear()
Show-PlReview -Plan @{ Items = @(); Title = 'x'; Label = 'x'; RecheckIds = @(); Quick = '2 ticked settings'; CheckIds = $both; Ticked = $true }
if ($script:Ui.Ticks.Count -ne 0 -or $script:Ui.PendingJobs.Count -ne 1 -or [string]$script:Ui.QuickNote -cne ('Nothing to change for {0}: they are already in that state. The rows were read again.' -f ($both -join ', '))) { 'an empty plan of two ticks left ' + $script:Ui.Ticks.Count + ' tick(s) and said [' + $script:Ui.QuickNote + ']' }
# 8. a tick the next reading makes pointless goes: the setting is already there, or the row has no switch now
$r2 = $switchable[1]
$id2 = [string]$r2.Id
$script:Ui.Ticks[$id2] = @{ Want = [bool]$r2.SwitchOn; Id = 'Harden' }
Set-PlRowSwitch -Row $r2
if ($script:Ui.Ticks.Contains($id2)) { 'a tick of the position the setting already has was kept' }
[void](Switch-PlTick -Row $r2)
if (-not $script:Ui.Ticks.Contains($id2)) { 'Switch-PlTick did not tick a row with a switch' }
$script:Pl.IsAdmin = $false
Set-PlRowSwitch -Row $r2
$script:Pl.IsAdmin = $true
if ($script:Ui.Ticks.Contains($id2) -or [bool]$r2.SwitchMark) { 'a tick was kept on a row that has no switch now' }
# 9. Clear ticks takes every tick away and says so
foreach ($r in @($switchable[0], $switchable[2])) { [void](Switch-PlTick -Row $r) }
Invoke-PlUiAction -Name 'BtnTickClear'
if ($script:Ui.Ticks.Count -ne 0 -or $c.BarTicks.Visibility -ne [System.Windows.Visibility]::Collapsed -or [string]$c.TxtStatus.Text -notlike 'Took away 2 tick(s).*') { 'Clear ticks left ' + $script:Ui.Ticks.Count + ' and said [' + $c.TxtStatus.Text + ']' }
# 10. a click that is not on a tick box (a column header is a button too) ticks nothing
$script:Seen.Clear()
Invoke-PlSwitchClick -Grid $c.GridChecks -EventArgs ([pscustomobject]@{ OriginalSource = (New-Object System.Windows.Controls.Button); Handled = $false })
if ($script:Seen.Count -ne 0 -or $script:Ui.Ticks.Count -ne 0) { 'a click that is not on a tick box did something' }
$script:Ui.Window.Close()
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }

    It 'lands where a command takes the user: the flagged items of a finding are listed, selected and counted, and a finding without items says so instead' {
        $out = Invoke-InSta -Body @'
$script:Seen = New-Object System.Collections.Generic.List[string]
function Show-PlMessage { param([string]$Text, [string]$Title = 'Palisade', [string]$Buttons = 'OK', [string]$Icon = 'Information', [string]$Default = '') $script:Seen.Add('message ' + $Text); return 'OK' }
New-PlMainWindow
$script:Pl.IsAdmin = $true
$c = $script:Ui.C
$items = New-Object System.Collections.Generic.List[object]
foreach ($n in 1..3) {
    $it = New-PlInvItem -Kind 'Persistence' -Name ('flagged ' + $n) -Location 'HKLM\SOFTWARE\PalisadeTest'
    Add-PlFinding $it 'PERS-ASEP'
    [void](Complete-PlInvItem $it)
    $items.Add($it)
}
foreach ($n in 1..6) {
    $it = New-PlInvItem -Kind 'Service' -Name ('plain ' + $n)
    if ($n -eq 1) { Add-PlFinding $it 'PERS-SERVICES' }
    [void](Complete-PlInvItem $it)
    $items.Add($it)
}
Set-PlInventoryView -Items $items.ToArray()
# Filters that hide all three, and another tab in front.
$c.ChkFlagged.IsChecked = $true
$c.ChkNonDefault.IsChecked = $true
$c.TxtInvSearch.Text = 'nothing has this name'
$script:Ui.InvView.Refresh()
if (@($c.GridInv.Items).Count -ne 0) { 'the filters of the test hide nothing' }
$c.Tabs.SelectedIndex = 1
$row = New-PlResult -Check (Get-PlCheckById 'PERS-ASEP')
Set-PlResultStatus $row 'Warn'
$cmd = @(Get-PlRowCommands -Kind 'Check' -Row $row -IsAdmin $true -Busy $false -From 'Checks' | Where-Object { $_.Id -eq 'ShowItems' }) | Select-Object -First 1
if ($null -eq $cmd -or -not $cmd.Enabled) { 'a finding with flagged items does not offer to show them' }
Invoke-PlItemCommand -Command $cmd -Row $row
if ([int]$c.Tabs.SelectedIndex -ne 3) { 'the Running & persistence tab is not in front' }
$shown = @($c.GridInv.Items)
$sel = @($c.GridInv.SelectedItems)
if ($shown.Count -ne 3) { 'the list shows ' + $shown.Count + ' items, 3 are flagged' }
if ($sel.Count -ne 3 -or @($sel | Where-Object { @($_.Findings) -notcontains 'PERS-ASEP' }).Count -ne 0) { $sel.Count.ToString() + ' items are selected; the 3 flagged ones should be' }
if ([string]$c.TxtStatus.Text -notlike 'Showing the 3 item(s) flagged by PERS-ASEP, selected.*') { 'the status bar says [' + $c.TxtStatus.Text + ']' }
if ($script:Seen.Count -ne 0) { 'a message box opened: ' + ($script:Seen -join '; ') }
# The same while a task runs: showing the items changes nothing, so it is not held back.
Set-PlResultsView -Items @($row)
$c.Tabs.SelectedIndex = 1
$c.GridInv.UnselectAll()
$c.TxtInvSearch.Text = ''
$c.TxtStatus.Text = ''
$script:Ui.Busy = $true
Invoke-PlItemCommand -Command $cmd -Row $row
$script:Ui.Busy = $false
if ([int]$c.Tabs.SelectedIndex -ne 3 -or @($c.GridInv.SelectedItems).Count -ne 3 -or [string]$c.TxtStatus.Text -notlike 'Showing the 3 item(s) flagged by PERS-ASEP, selected.*') { 'while a task runs, Show the flagged items did not land on them: tab ' + $c.Tabs.SelectedIndex + ', ' + @($c.GridInv.SelectedItems).Count + ' selected, status [' + $c.TxtStatus.Text + ']' }
if ($script:Seen.Count -ne 0) { 'while a task runs, Show the flagged items opened: ' + ($script:Seen -join '; ') }
# Nothing flagged: the command is listed with the reason and cannot run.
foreach ($st in @('Pass', 'Info', 'Error', 'N/A')) {
    Set-PlResultStatus $row $st
    $off = @(Get-PlRowCommands -Kind 'Check' -Row $row -IsAdmin $true -Busy $false -From 'Checks' | Where-Object { $_.Id -eq 'ShowItems' }) | Select-Object -First 1
    if ($null -eq $off -or $off.Enabled -or [string]$off.Why -notmatch '\.$') { 'status ' + $st + ': Show the flagged items is offered, or gives no reason' }
}
# Run for a finding whose items are gone (a stale row): the window stays where it is and says so.
$c.Tabs.SelectedIndex = 1
$c.TxtInvSearch.Text = 'kept'
$script:Seen.Clear()
Show-PlFindingItems -CheckId 'PERS-BOOTEXEC'
if ([int]$c.Tabs.SelectedIndex -ne 1 -or [string]$c.TxtInvSearch.Text -cne 'kept') { 'with nothing to show, the window moved or changed its filters' }
if ($script:Seen.Count -ne 1 -or $script:Seen[0] -notlike 'message No item of the inventory is flagged by PERS-BOOTEXEC*') { 'with nothing to show it said [' + ($script:Seen -join '; ') + ']' }
# Show in Security settings: filters that hide the check are cleared, and the check is the selected row.
$r1 = New-PlResult -Check (Get-PlCheckById 'NET-LLMNR')
$r2 = New-PlResult -Check (Get-PlCheckById 'PERS-ASEP')
Set-PlResultStatus $r1 'Fail'
Set-PlResultStatus $r2 'Pass'
Set-PlResultsView -Items @($r1, $r2)
$c.TxtCheckSearch.Text = 'PERS-ASEP'
$script:Ui.CheckView.Refresh()
$c.Tabs.SelectedIndex = 3
$script:Seen.Clear()
Select-PlCheckRow -Id 'NET-LLMNR'
if ([int]$c.Tabs.SelectedIndex -ne 1 -or $null -eq $c.GridChecks.SelectedItem -or [string]$c.GridChecks.SelectedItem.Id -cne 'NET-LLMNR') { 'Show in Security settings did not select the check' }
if ([string]$c.TxtStatus.Text -cne 'Selected NET-LLMNR on the Security settings tab.') { 'after selecting a check the status bar says [' + $c.TxtStatus.Text + ']' }
Select-PlCheckRow -Id 'NOT-A-CHECK'
if ($script:Seen.Count -ne 1 -or $script:Seen[0] -notlike 'message NOT-A-CHECK is not in the last scan*') { 'a check that is not in the scan: [' + ($script:Seen -join '; ') + ']' }
# A category from the Overview: listed, first row selected, counted.
$c.Tabs.SelectedIndex = 0
Show-PlCategory -Name ([string]$r1.CategoryName)
if ([int]$c.Tabs.SelectedIndex -ne 1 -or $null -eq $c.GridChecks.SelectedItem -or [string]$c.GridChecks.SelectedItem.CategoryName -cne [string]$r1.CategoryName) { 'a category was not listed with its first row selected' }
if ([string]$c.TxtStatus.Text -notlike ('Showing the 1 check(s) of ' + [string]$r1.CategoryName + '.*')) { 'after a category the status bar says [' + $c.TxtStatus.Text + ']' }
$script:Ui.Window.Close()
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }

    It 'leaves the settings of another Windows out of the lists on Windows 10 until they are asked for, and changes nothing on Windows 11 (1.36.0)' {
        $out = Invoke-InSta -Body @'
function Show-PlMessage { param([string]$Text) return 'OK' }
function Read-PlPolicyFile { param([string]$File) return '<policyDefinitions />' }
$ids = @('NET-LLMNR', 'PLAT-VDB', 'NET-NBTNS', 'DATA-RECALL', 'LOCK-SHELLEXT')
function Get-Shown { param($Grid, [string]$Field) return ((@($Grid.Items) | ForEach-Object { [string]$_.$Field } | Sort-Object) -join ',') }
foreach ($build in @(19045, 22000, 26200)) {
    Initialize-PlState
    $script:Pl.Os = [pscustomobject]@{ ComputerName = 'T'; Build = $build; Ubr = 6466; DisplayVersion = ''; EditionId = 'Professional'; Family = 'Pro'; Caption = 'T'; ProductType = 1; Arch = 'AMD64'; DomainJoined = $false; Domain = ''; EntraJoined = $false; MdmEnrolled = $false; ConsoleUser = ''; CurrentUser = 'T\a'; CurrentUserSid = 'S-1-5-21-1-2-3-1001'; RemoteDesktop = $false; RemotePS = $false; IsAdmin = $true; PSVersion = '5.1'; PSEdition = 'Desktop'; LastBoot = $null; FactErrors = ''; Release = (Get-PlReleaseInfo -Build $build) }
    New-PlMainWindow
    $c = $script:Ui.C
    $rows = foreach ($id in $ids) { $r = New-PlResult -Check (Get-PlCheckById $id); Set-PlResultStatus $r $(if ($id -eq 'NET-LLMNR') { 'Fail' } else { 'N/A' }); $r }
    Set-PlResultsView -Items @($rows)
    Update-PlToggles
    $all = (@($ids | Sort-Object) -join ',')
    $sw = 'NET-LLMNR,NET-NBTNS,PLAT-VDB'
    $seen = [string]$c.ChkOtherWin.Visibility + '/' + [string]$c.ChkToggleOther.Visibility
    if ($build -ge 22000) {
        if ($script:Ui.OtherIds.Count -ne 0) { '{0}: {1} checks count as those of another Windows' -f $build, $script:Ui.OtherIds.Count }
        if ($seen -ne 'Collapsed/Collapsed') { '{0}: the boxes are {1}' -f $build, $seen }
        if ((Get-Shown $c.GridChecks 'Id') -ne $all) { '{0}: the list shows {1}' -f $build, (Get-Shown $c.GridChecks 'Id') }
        if ((Get-Shown $c.GridToggles 'CheckId') -ne $sw) { '{0}: the switches are {1}' -f $build, (Get-Shown $c.GridToggles 'CheckId') }
        $script:Ui.Window.Close()
        continue
    }
    if ($seen -ne 'Visible/Visible') { 'the boxes are ' + $seen }
    if ([string]$c.ChkOtherWin.Content -ne ('Other Windows versions ({0})' -f $script:Ui.OtherIds.Count) -or [string]$c.ChkToggleOther.Content -ne 'Other Windows versions (2)') { 'the boxes say {0} and {1}' -f $c.ChkOtherWin.Content, $c.ChkToggleOther.Content }
    if ((Get-Shown $c.GridChecks 'Id') -ne 'NET-LLMNR') { 'the list shows ' + (Get-Shown $c.GridChecks 'Id') }
    if ((Get-Shown $c.GridToggles 'CheckId') -ne 'NET-LLMNR') { 'the switches are ' + (Get-Shown $c.GridToggles 'CheckId') }
    # Every row stays in the results, which is what a report and the score are made of.
    if (@($script:Ui.Results).Count -ne $ids.Count) { 'rows were lost' }
    $c.CmbStatus.SelectedItem = 'N/A'
    if ((Get-Shown $c.GridChecks 'Id') -ne (@($ids | Where-Object { $_ -ne 'NET-LLMNR' } | Sort-Object) -join ',')) { 'the status N/A shows ' + (Get-Shown $c.GridChecks 'Id') }
    $c.CmbStatus.SelectedIndex = 0
    $c.TxtCheckSearch.Text = 'PLAT-VDB'
    $script:Ui.CheckView.Refresh()
    if ((Get-Shown $c.GridChecks 'Id') -ne 'PLAT-VDB') { 'a search finds ' + (Get-Shown $c.GridChecks 'Id') }
    $c.TxtToggleSearch.Text = 'blocklist'
    if ((Get-Shown $c.GridToggles 'CheckId') -ne 'PLAT-VDB') { 'a search of the switches finds ' + (Get-Shown $c.GridToggles 'CheckId') }
    $c.TxtToggleSearch.Text = ''
    $c.TxtCheckSearch.Text = ''
    $script:Ui.CheckView.Refresh()
    if ((Get-Shown $c.GridChecks 'Id') -ne 'NET-LLMNR') { 'after the search the list shows ' + (Get-Shown $c.GridChecks 'Id') }
    $c.ChkOtherWin.IsChecked = $true
    if ((Get-Shown $c.GridChecks 'Id') -ne $all) { 'with the box ticked the list shows ' + (Get-Shown $c.GridChecks 'Id') }
    $c.ChkToggleOther.IsChecked = $true
    if ((Get-Shown $c.GridToggles 'CheckId') -ne $sw) { 'with the box ticked the switches are ' + (Get-Shown $c.GridToggles 'CheckId') }
    # Show in Security settings: a check the list leaves out is shown and selected all the same.
    $c.ChkOtherWin.IsChecked = $false
    Select-PlCheckRow -Id 'PLAT-VDB'
    if ($null -eq $c.GridChecks.SelectedItem -or [string]$c.GridChecks.SelectedItem.Id -ne 'PLAT-VDB') { 'Show in Security settings did not select a check the list leaves out' }
    $script:Ui.Window.Close()
}
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }

    It 'does something that can be seen for every command of every row of the corpus, and starts exactly one task for a command that changes or reads' {
        $out = Invoke-InSta -Body @'
$script:Seen = New-Object System.Collections.Generic.List[string]
function Start-PlJob { param([string]$Job, [hashtable]$JobArgs, [string]$Status = '') $script:Seen.Add(('job {0} quick={1}' -f $Job, [string]$JobArgs['Quick'])) }
function Start-PlRoute { param([string]$Target) $script:Seen.Add('route ' + $Target) }
function Start-Process { param([string]$FilePath, $ArgumentList) $script:Seen.Add('process ' + $FilePath) }
function Start-PlTool { param([string]$FilePath, [string]$Arguments = '') $script:Seen.Add('process ' + $FilePath) }
function Open-PlOnDesktop { param([string]$File, [string]$Arguments = '') $script:Seen.Add('process ' + $File); return $true }
function Select-PlFileToOpen { param([string]$Path, [string]$Title) $script:Seen.Add('dialog ' + $Path); return '' }
function Show-PlMessage { param([string]$Text, [string]$Title = 'Palisade', [string]$Buttons = 'OK', [string]$Icon = 'Information', [string]$Default = '') $script:Seen.Add(('message [{0}] {1}' -f $Title, $Text)); return 'OK' }
function New-PlChangeReport { param([object[]]$Records, [string]$Path, [string]$Title) $script:Seen.Add('report ' + $Path) }
New-PlMainWindow
$script:Pl.IsAdmin = $true
$script:Pl.ReportDir = Join-Path ([System.IO.Path]::GetTempPath()) ('PalisadeTest-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $script:Pl.ReportDir -Force)
$c = $script:Ui.C
$tasks = @('Harden', 'Default', 'Off', 'Recheck', 'Action', 'Restore', 'Replay')
$tried = 0
$met = @{}
foreach ($case in @($corpus.cases)) {
    if ([bool]$case.Busy -or -not [bool]$case.IsAdmin) { continue }
    $kind = [string]$case.Kind
    $name = $kind + ' ' + [string](Get-PlField $case.Row 'Id' (Get-PlField $case.Row 'Name' (Get-PlField $case.Row 'Location' '')))
    foreach ($cmd in @(Get-PlRowCommands -Kind $kind -Row $case.Row -IsAdmin $true -Busy $false -From ([string]$case.From))) {
        $script:Seen.Clear()
        $c.TxtStatus.Text = 'before'
        $c.Tabs.SelectedIndex = 0
        Invoke-PlItemCommand -Command $cmd -Row $case.Row
        $tried++
        $met[($kind + '/' + [string]$cmd.Id + '/' + [string]$cmd.Enabled)] = $true
        # Not $seen: names are not case-sensitive, and at the top of this runspace that is $script:Seen itself.
        $visible = ($script:Seen.Count -gt 0 -or [int]$c.Tabs.SelectedIndex -ne 0 -or [string]$c.TxtStatus.Text -cne 'before')
        if (-not $visible) { $name + ': ' + $cmd.Id + ' (enabled: ' + $cmd.Enabled + ') did nothing that can be seen' }
        if (@($script:Seen | Where-Object { $_ -like 'message `[Palisade error`]*' }).Count -gt 0) { $name + ': ' + $cmd.Id + ' ended in an error: ' + ($script:Seen -join '; ') }
        $jobs = @($script:Seen | Where-Object { $_ -like 'job *' })
        if ($cmd.Enabled -and $tasks -contains [string]$cmd.Id) {
            if ($jobs.Count -ne 1) { $name + ': ' + $cmd.Id + ' started ' + $jobs.Count + ' tasks' }
            elseif ([string]$cmd.Id -ne 'Recheck' -and $jobs[0] -like '* quick=') { $name + ': ' + $cmd.Id + ' was not started as a change of one row' }
        }
        elseif ($jobs.Count -ne 0) { $name + ': ' + $cmd.Id + ' started a task it should not' }
        if (-not $cmd.Enabled -and ($script:Seen.Count -ne 0 -or [string]$c.TxtStatus.Text -notlike 'Not available now: *')) { $name + ': ' + $cmd.Id + ' cannot run, and the window did not say why' }
    }
}
if ($tried -lt 400) { 'only ' + $tried + ' commands were run' }
foreach ($need in @('Check/Harden/True', 'Check/Default/True', 'Check/Off/True', 'Check/Recheck/True', 'Check/Route/True', 'Check/ShowItems/True', 'Check/ShowItems/False', 'Inventory/Action/True', 'Inventory/OpenLoc/True', 'Entry/Restore/True', 'Batch/Report/True')) {
    if (-not $met.ContainsKey($need)) { 'the corpus has no ' + $need + ' to run' }
}
# A command nothing stands behind is an error, not a click without an answer.
$threw = $false
try { Invoke-PlItemCommand -Command ([pscustomobject]@{ Id = 'Imagined'; Enabled = $true; Why = ''; Arg = @{} }) -Row $null } catch { $threw = $true }
if (-not $threw) { 'a command without a branch ran in silence' }
Remove-Item -LiteralPath $script:Pl.ReportDir -Recurse -Force -ErrorAction SilentlyContinue
$script:Ui.Window.Close()
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }

    It 'reports a change made from one row in place, keeps the row selected when it is read again, and takes every other change to the Changes tab with its batch selected' {
        $out = Invoke-InSta -Body @'
$script:Seen = New-Object System.Collections.Generic.List[string]
function Show-PlMessage { param([string]$Text, [string]$Title = 'Palisade', [string]$Buttons = 'OK', [string]$Icon = 'Information', [string]$Default = '') $script:Seen.Add(('message [{0}] {1}' -f $Title, $Text)); return 'OK' }
function Start-PlJob { param([string]$Job, [hashtable]$JobArgs, [string]$Status = '') $script:Seen.Add('job ' + $Job) }
function Update-PlJournalView {
    param([string]$Path)
    $script:Ui.C.GridBatches.ItemsSource = @(
        [pscustomobject]@{ Batch = 'batch-old'; Time = ''; Computer = ''; User = ''; Source = ''; Action = ''; Count = 2; Applied = 2; NotEffective = 0; Failed = 0; Result = 'Applied'; Trusted = $true; Records = @() },
        [pscustomobject]@{ Batch = 'batch-new'; Time = ''; Computer = ''; User = ''; Source = ''; Action = ''; Count = 1; Applied = 1; NotEffective = 0; Failed = 0; Result = 'Applied'; Trusted = $true; Records = @() })
}
New-PlMainWindow
$script:Pl.IsAdmin = $true
$c = $script:Ui.C
$chk = Get-PlCheckById 'NET-LLMNR'
$old = New-PlResult -Check $chk
Set-PlResultStatus $old 'Fail'
$other = New-PlResult -Check (Get-PlCheckById 'PERS-ASEP')
Set-PlResultsView -Items @($old, $other)
$c.Tabs.SelectedIndex = 1
$c.GridChecks.SelectedItem = $old
$sum = [pscustomobject]@{ Batch = 'batch-new'; Total = 1; Applied = 1; NotEffective = 0; Failed = 0; NoChange = 0; Skipped = 0; JournalFailed = $false; Reboot = $false; ReportPath = '' }
# 1. started from the row, applied cleanly: no box, no other tab, a note that says what was written
Complete-PlApplyView -Data @{ Summary = $sum; RecheckIds = @('NET-LLMNR'); Items = @(); Quick = 'NET-LLMNR' }
if ($script:Seen.Count -ne 0) { 'a clean change from one row opened: ' + ($script:Seen -join '; ') }
if ([int]$c.Tabs.SelectedIndex -ne 1) { 'a clean change from one row left its tab' }
if ([string]$script:Ui.QuickNote -notlike 'Applied and verified: 1 change(s), NET-LLMNR.*' -or [string]$c.TxtStatus.Text -cne [string]$script:Ui.QuickNote) { 'the note is [' + $script:Ui.QuickNote + '] and the status bar says [' + $c.TxtStatus.Text + ']' }
if ($script:Ui.PendingJobs.Count -ne 1 -or [string]$script:Ui.PendingJobs[0].Job -cne 'Recheck' -or @($script:Ui.PendingJobs[0].Args.CheckIds) -notcontains 'NET-LLMNR') { 'the changed check is not queued to be read again' }
# 2. the row is read again: the new row takes its place, is selected, and has its switch
$new = New-PlResult -Check $chk
Set-PlResultStatus $new 'Pass'
$new.Current = 'read again'
Update-PlResults -Results @($new)
$selected = $c.GridChecks.SelectedItem
if ($null -eq $selected -or [string]$selected.Id -cne 'NET-LLMNR' -or [string]$selected.Current -cne 'read again') { 'after the re-check the row is no longer the selected one' }
if ($null -eq $new.PSObject.Properties['SwitchTip'] -or -not [string]$new.SwitchTip) { 'the re-checked row has no switch' }
if (@($script:Ui.Results | Where-Object { [string]$_.Id -eq 'NET-LLMNR' }).Count -ne 1) { 'the re-checked row was added instead of replacing the old one' }
# 3. the note outlives the re-check: it is what the status bar says when the task is done
$script:Ui.PendingJobs.Clear()
$ps = [powershell]::Create()
[void]$ps.AddScript('1')
$h = $ps.BeginInvoke()
[void]$h.AsyncWaitHandle.WaitOne(10000)
$script:Ui.Job = @{ Name = 'Recheck'; PS = $ps; Handle = $h; Runspace = $null; Started = (Get-Date) }
Complete-PlJob
if ([string]$c.TxtStatus.Text -notlike 'Applied and verified: 1 change(s), NET-LLMNR.*') { 'when the re-check was done the status bar said [' + $c.TxtStatus.Text + ']' }
if ([string]$script:Ui.QuickNote) { 'the note was not cleared after it was shown' }
if ($script:Ui.Busy) { 'the window still counts as busy' }
# 4. a restart is named in the note; nothing written is said plainly
$sum.Reboot = $true
Complete-PlApplyView -Data @{ Summary = $sum; RecheckIds = @(); Items = @(); Quick = 'PLAT-HVCI' }
if ([string]$script:Ui.QuickNote -notlike '*Restart Windows to finish.') { 'a change that needs a restart does not say so: [' + $script:Ui.QuickNote + ']' }
# a change the journal cannot undo does not promise a restore
$sum.Reboot = $false
$gone = [pscustomobject]@{ Action = 'Inventory'; Status = 'Applied'; Reversible = $false; Key = 'Process|1|x'; VerifiedText = ''; Message = '' }
Complete-PlApplyView -Data @{ Summary = $sum; RecheckIds = @(); Items = @($gone); Quick = 'End process' }
if ([string]$script:Ui.QuickNote -notlike '*cannot be restored from there.' -or [string]$script:Ui.QuickNote -like '*can restore it*') { 'a change that cannot be undone says [' + $script:Ui.QuickNote + ']' }
$sum.Applied = 0; $sum.NoChange = 1
Complete-PlApplyView -Data @{ Summary = $sum; RecheckIds = @(); Items = @(); Quick = 'NET-LLMNR' }
if ([string]$script:Ui.QuickNote -notlike 'Nothing was written for NET-LLMNR*') { 'a change that wrote nothing says [' + $script:Ui.QuickNote + ']' }
$script:Ui.QuickNote = ''
# 5. started from the row but something failed: the summary box, then the Changes tab with the batch selected
$sum.Applied = 0; $sum.NoChange = 0; $sum.Failed = 1
$c.Tabs.SelectedIndex = 1
$script:Seen.Clear()
Complete-PlApplyView -Data @{ Summary = $sum; RecheckIds = @(); Items = @(); Quick = 'NET-LLMNR' }
if (@($script:Seen | Where-Object { $_ -like 'message `[Changes applied`]*Failed: 1*' }).Count -ne 1) { 'a failed change from one row showed: ' + ($script:Seen -join '; ') }
if ([int]$c.Tabs.SelectedIndex -ne 4 -or $null -eq $c.GridBatches.SelectedItem -or [string]$c.GridBatches.SelectedItem.Batch -cne 'batch-new') { 'after a failed change the Changes tab does not show its batch selected' }
if ([string]$script:Ui.QuickNote) { 'a failed change left a note that says it was applied' }
# 6. a change of several rows: the summary box, the Changes tab, the new batch selected
$sum.Applied = 3; $sum.Failed = 0
$c.Tabs.SelectedIndex = 1
$c.GridBatches.SelectedItem = $null
$script:Seen.Clear()
Complete-PlApplyView -Data @{ Summary = $sum; RecheckIds = @(); Items = @(); Quick = '' }
if (@($script:Seen | Where-Object { $_ -like 'message `[Changes applied`]*Applied: 3*' }).Count -ne 1) { 'a change of several rows showed: ' + ($script:Seen -join '; ') }
if ([int]$c.Tabs.SelectedIndex -ne 4 -or $null -eq $c.GridBatches.SelectedItem -or [string]$c.GridBatches.SelectedItem.Batch -cne 'batch-new') { 'after a change of several rows the new batch is not selected on the Changes tab' }
if ([string]$c.TxtStatus.Text -notlike 'The new batch is selected on the Changes tab: 1 change(s).*') { 'after a change of several rows the status bar says [' + $c.TxtStatus.Text + ']' }
# 7. a plan that turned out empty for a change from one row: the row is read again, and the status bar says why nothing opened
$script:Ui.PendingJobs.Clear()
$script:Seen.Clear()
Show-PlReview -Plan @{ Items = @(); Title = 'Set to the recommended value: NET-LLMNR'; Label = 'x'; RecheckIds = @(); Quick = 'NET-LLMNR'; CheckIds = @('NET-LLMNR') }
if ($script:Seen.Count -ne 0 -or $script:Ui.PendingJobs.Count -ne 1 -or [string]$script:Ui.QuickNote -notlike 'Nothing to change for NET-LLMNR*') { 'an empty plan for one row: [' + ($script:Seen -join '; ') + '], note [' + $script:Ui.QuickNote + ']' }
$script:Ui.PendingJobs.Clear()
Show-PlReview -Plan @{ Items = @(); Title = 'Harden selected settings'; Label = 'x'; RecheckIds = @(); Quick = ''; CheckIds = @('NET-LLMNR') }
if (@($script:Seen | Where-Object { $_ -like 'message `[Review changes`] Nothing to change*' }).Count -ne 1) { 'an empty plan for several rows said: ' + ($script:Seen -join '; ') }
$script:Ui.Window.Close()
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }

    It 'finds several checks from one search, names a term that found none, and searches the Quick hardening switches without losing a tick (1.29.1)' {
        $out = Invoke-InSta -Body @'
New-PlMainWindow
$script:Pl.IsAdmin = $true
$c = $script:Ui.C
$rows = foreach ($id in @('LOG-SBL', 'NET-LLMNR', 'LOG-CMDLINE', 'ACCT-INACTIVITY', 'PRIV-UAC', 'EXEC-OFFICEMACRO')) {
    $r = New-PlResult -Check (Get-PlCheckById $id)
    Set-PlResultStatus $r 'Fail'
    $r
}
Set-PlResultsView -Items @($rows)
function Get-Shown { param($Grid, [string]$Field) @(@($Grid.Items) | ForEach-Object { [string]$_.$Field } | Sort-Object) -join ',' }
# Security settings: ids separated by a comma and by a space, one of them in no check.
$barBefore = [string]$c.TxtStatus.Text
$c.TxtCheckSearch.Text = 'NET-LLMNR, LOG-SBL NOPE-XYZ'
# The window has no timers until it is shown: the delayed refresh of the search box is done here.
$script:Ui.CheckView.Refresh()
Update-PlSearchStatus -Grid 'GridChecks'
if ((Get-Shown $c.GridChecks 'Id') -cne 'LOG-SBL,NET-LLMNR') { 'Security settings shows [' + (Get-Shown $c.GridChecks 'Id') + '] for three ids' }
$st = [string]$c.TxtStatus.Text
if ($st -notlike 'Showing 2 checks for 3 search terms.*') { 'the status bar does not count the search: ' + $st }
if ($st -notlike '*Ctrl+A*') { 'the status bar does not say how to select them all: ' + $st }
if ($st -notlike '*Nothing matches: NOPE-XYZ.') { 'the status bar does not name the id that matched nothing: ' + $st }
$c.GridChecks.SelectAll()
if (@($c.GridChecks.SelectedItems).Count -ne 2) { 'Ctrl+A selects ' + @($c.GridChecks.SelectedItems).Count + ' rows, not the 2 shown' }
# Another search and then none: the bar shows again what it showed before the first (1.34.0).
$c.TxtCheckSearch.Text = 'NET-LLMNR LOG-SBL'
$script:Ui.CheckView.Refresh()
Update-PlSearchStatus -Grid 'GridChecks'
$c.TxtCheckSearch.Text = ''
$script:Ui.CheckView.Refresh()
Update-PlSearchStatus -Grid 'GridChecks'
if ([string]$c.TxtStatus.Text -cne $barBefore) { 'after the search was cleared the status bar says: ' + $c.TxtStatus.Text }
# Something reported during a search stays when the search is cleared.
$c.TxtCheckSearch.Text = 'NET-LLMNR LOG-SBL'
$script:Ui.CheckView.Refresh()
Update-PlSearchStatus -Grid 'GridChecks'
$c.TxtStatus.Text = 'something newer'
$c.TxtCheckSearch.Text = ''
$script:Ui.CheckView.Refresh()
Update-PlSearchStatus -Grid 'GridChecks'
if ([string]$c.TxtStatus.Text -cne 'something newer') { 'clearing a search took a newer message away: ' + $c.TxtStatus.Text }
# One phrase is still one term, and says nothing in the status bar.
$c.TxtStatus.Text = 'before'
$c.TxtCheckSearch.Text = 'script block'
$script:Ui.CheckView.Refresh()
Update-PlSearchStatus -Grid 'GridChecks'
if ((Get-Shown $c.GridChecks 'Id') -cne 'LOG-SBL') { 'a phrase shows [' + (Get-Shown $c.GridChecks 'Id') + ']' }
if ([string]$c.TxtStatus.Text -cne 'before') { 'a search of one term changed the status bar' }
$c.TxtCheckSearch.Text = ''
$script:Ui.CheckView.Refresh()
if (@($c.GridChecks.Items).Count -ne 6) { 'an empty search shows ' + @($c.GridChecks.Items).Count + ' checks, not 6' }
# Quick hardening: the box filters at once, by check id or name.
Update-PlToggles
$all = @($script:Ui.ToggleRows).Count
if ($all -lt 3) { 'only ' + $all + ' Quick hardening rows for the test' }
$c.TxtToggleSearch.Text = 'NET-LLMNR'
if ((Get-Shown $c.GridToggles 'CheckId') -cne 'NET-LLMNR') { 'Quick hardening shows [' + (Get-Shown $c.GridToggles 'CheckId') + '] for NET-LLMNR' }
$c.TxtToggleSearch.Text = 'NET-LLMNR LOG-SBL'
if ((Get-Shown $c.GridToggles 'CheckId') -cne 'LOG-SBL,NET-LLMNR') { 'Quick hardening shows [' + (Get-Shown $c.GridToggles 'CheckId') + '] for two ids' }
if ([string]$c.TxtStatus.Text -notlike 'Showing 2 switches for 2 search terms.*') { 'the Quick hardening search is not counted: ' + $c.TxtStatus.Text }
$c.TxtToggleSearch.Text = 'NET-LLMNR'
# A tick given on Security settings reaches the switch that the search hides.
$hidden = @($script:Ui.ToggleRows | Where-Object { [string]$_.CheckId -eq 'LOG-SBL' })[0]
$res = $script:Ui.Results | Where-Object { [string]$_.Id -eq 'LOG-SBL' } | Select-Object -First 1
# A made-up result has no targets to harden, so the tick is given as Switch-PlTick gives it, then shown.
(Get-PlTicks)['LOG-SBL'] = @{ Want = $true; Id = 'Harden' }
Update-PlTickRows -Id 'LOG-SBL'
if ([string]$hidden.SwitchEdge -ceq '0') { 'the hidden switch of LOG-SBL shows no tick' }
if ([string]$hidden.SwitchEdge -cne [string]$res.SwitchEdge -or [bool]$hidden.SwitchShow -ne [bool]$res.SwitchShow) { 'the hidden switch of LOG-SBL did not get the tick' }
$c.TxtToggleSearch.Text = ''
if (@($c.GridToggles.Items).Count -ne $all) { 'an empty search shows ' + @($c.GridToggles.Items).Count + ' switches, not ' + $all }
$script:Ui.Window.Close()
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }
    It 'builds the review dialog: one change shows its note at once, and Apply with nothing ticked says so and stays open' {
        $out = Invoke-InSta -Body @'
$script:Ui = @{ Window = $null; C = @{}; Busy = $false }
$script:Pl.IsAdmin = $true
$target = [pscustomobject]@{ kind = 'Registry'; path = 'HKLM:\SOFTWARE\PalisadeTest'; name = 'Value'; type = 'DWord' }
$before = [pscustomobject]@{ Exists = $false; KeyExists = $false; Type = $null; Data = $null }
$after = [pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 1 }
$one = New-PlPlanItem -Target $target -Before $before -Desired $after -Action 'Harden' -CheckId 'NET-LLMNR' -Title 'The title of the one change' -Source 'Harden selected' -Note 'A note for the reviewer.' -Impact 'Low'
$w = New-PlReviewWindow -Plan @{ Items = @($one); Title = 'Set to the recommended value: NET-LLMNR'; RecheckIds = @('NET-LLMNR'); Quick = 'NET-LLMNR' }
if ([string]$w.Window.Title -cne 'Set to the recommended value: NET-LLMNR' -or [string]$w.C.TxtReviewTitle.Text -cne [string]$w.Window.Title) { 'the dialog is titled [' + $w.Window.Title + '], and its title line says [' + $w.C.TxtReviewTitle.Text + ']' }
if ([int]$w.C.GridPlan.SelectedIndex -ne 0) { 'the one change of the plan is not selected' }
if ([string]$w.C.TxtReviewNote.Text -notlike '*The title of the one change*A note for the reviewer.*') { 'the note of the one change is not shown: [' + $w.C.TxtReviewNote.Text + ']' }
if ($null -eq $one.PSObject.Properties['CanTick']) { 'the change does not say whether it can be ticked' }
if (-not $w.C.BtnApply.IsEnabled) { 'Apply is not available to an administrator' }
if ($w.C.BtnApply.IsDefault) { 'Apply is the default button, so Enter anywhere in the dialog would apply' }
if (-not $w.C.BtnCancel.IsCancel) { 'Esc does not cancel' }
$one.Include = $false
$w.C.BtnApply.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
if ([string]$w.C.TxtReviewNote.Text -notlike 'Nothing is ticked*') { 'Apply with nothing ticked said [' + $w.C.TxtReviewNote.Text + ']' }
$w.Window.Close()
# several changes: none is preselected, and the hint asks to select one
$two = New-PlPlanItem -Target $target -Before $before -Desired $after -Action 'Harden' -CheckId 'NET-NBTNS' -Title 'Another change' -Source 'Harden selected'
$one.Include = $true
$w = New-PlReviewWindow -Plan @{ Items = @($one, $two); Title = ''; RecheckIds = @(); Quick = '' }
if ([string]$w.Window.Title -cne 'Review changes') { 'a plan without a title is titled [' + $w.Window.Title + ']' }
if ([int]$w.C.GridPlan.SelectedIndex -ne -1 -or [string]$w.C.TxtReviewNote.Text -notlike 'Select a change*') { 'a plan of several changes starts with one selected' }
if ([string]$w.C.TxtReviewHead.Text -notlike '2 change(s) proposed, 2 selected.*') { 'the head line says [' + $w.C.TxtReviewHead.Text + ']' }
$w.Window.Close()
# not elevated: a preview, Apply is off
$script:Pl.IsAdmin = $false
$w = New-PlReviewWindow -Plan @{ Items = @($one); Title = 'x'; RecheckIds = @(); Quick = 'NET-LLMNR' }
if ($w.C.BtnApply.IsEnabled -or [string]$w.C.TxtReviewHead.Text -notlike '*preview only*') { 'without administrator rights the review can apply, or does not say it is a preview' }
$w.Window.Close()
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }

    It 'answers every button of the main window when nothing is selected: a message, a status line, a task or a window, never silence' {
        $out = Invoke-InSta -Body @'
$script:Seen = New-Object System.Collections.Generic.List[string]
function Start-PlJob { param([string]$Job, [hashtable]$JobArgs, [string]$Status = '') $script:Seen.Add('job ' + $Job) }
function Start-Process { param([string]$FilePath, $ArgumentList) $script:Seen.Add('process ' + $FilePath) }
function Start-PlTool { param([string]$FilePath, [string]$Arguments = '') $script:Seen.Add('process ' + $FilePath) }
function Open-PlOnDesktop { param([string]$File, [string]$Arguments = '') $script:Seen.Add('process ' + $File); return $true }
function Select-PlFileToOpen { param([string]$Path, [string]$Title) $script:Seen.Add('dialog ' + $Path); return '' }
function Show-PlMessage { param([string]$Text, [string]$Title = 'Palisade', [string]$Buttons = 'OK', [string]$Icon = 'Information', [string]$Default = '') $script:Seen.Add(('message [{0}] {1}' -f $Title, $Text)); return 'OK' }
function Show-PlAboutWindow { $script:Seen.Add('window About') }
function Show-PlItemWindow { param([string]$Kind, $Row, [string]$From = 'Checks') $script:Seen.Add('window details') }
function Start-PlElevated { param([string[]]$Arguments) $script:Seen.Add('elevate'); return $false }
function Set-PlClipboard { param([string]$Text) $script:Seen.Add('clipboard') }
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('PalisadeTest-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $tmp -Force)
$script:Pl.DataDir = $tmp
$script:Pl.ReportDir = $tmp
$script:Pl.JournalPath = Join-Path $tmp 'journal.jsonl'
$script:Pl.LogPath = Join-Path $tmp 'not-written.log'
New-PlMainWindow
$script:Pl.IsAdmin = $true
$c = $script:Ui.C
foreach ($g in @('GridChecks', 'GridInv', 'GridBatches', 'GridEntries', 'GridProfiles')) { $c[$g].SelectedItem = $null }
# These open a file dialog of Windows first, which is their answer; a test cannot click in it.
$dialogs = @('BtnProfileOpen', 'BtnSnapSave', 'BtnSnapCompare', 'BtnJrnOpen')
$names = @($script:Ui.Actions.Keys | Sort-Object)
if ($names.Count -lt 25) { 'only ' + $names.Count + ' buttons have an action' }
foreach ($n in $names) {
    if ($dialogs -contains $n) {
        if ([string]$script:Ui.Actions[$n] -notmatch 'FileDialog' -or [string]$script:Ui.Actions[$n] -notmatch '\.ShowDialog\(\)') { $n + ' is listed as opening a file dialog and does not' }
        continue
    }
    $script:Seen.Clear()
    $c.TxtStatus.Text = 'before'
    $tab = [int]$c.Tabs.SelectedIndex
    Invoke-PlUiAction -Name $n
    if (@($script:Seen | Where-Object { $_ -like 'message `[Palisade error`]*' }).Count -gt 0) { $n + ' ended in an error: ' + ($script:Seen -join '; ') }
    elseif ($script:Seen.Count -eq 0 -and [int]$c.Tabs.SelectedIndex -eq $tab -and [string]$c.TxtStatus.Text -ceq 'before') { $n + ' did nothing that can be seen' }
}
# With a task running, a second Scan and a profile preview say why they wait.
$script:Ui.Busy = $true
foreach ($n in @('BtnScan', 'BtnProfilePreview')) {
    if ($n -eq 'BtnProfilePreview') { $c.GridProfiles.SelectedIndex = 0 }
    $script:Seen.Clear()
    $c.TxtStatus.Text = 'before'
    Invoke-PlUiAction -Name $n
    if (@($script:Seen | Where-Object { $_ -like 'job *' }).Count -ne 0 -or [string]$c.TxtStatus.Text -cne [string]$script:PlBusyWhy) { $n + ' with a task running: [' + ($script:Seen -join '; ') + '], status [' + $c.TxtStatus.Text + ']' }
}
$script:Ui.Busy = $false
Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
$script:Ui.Window.Close()
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }

    It 'stops a scan from the Stop button: a real scan in the background runspace ends at its next check, nothing is shown from it, and a change is never stopped' {
        $out = Invoke-InSta -Body @'
$script:Seen = New-Object System.Collections.Generic.List[string]
function Show-PlMessage { param([string]$Text, [string]$Title = 'Palisade', [string]$Buttons = 'OK', [string]$Icon = 'Information', [string]$Default = '') $script:Seen.Add(('message [{0}] {1}' -f $Title, $Text)); return 'OK' }
function Show-PlError { param($ErrorRecord) $script:Seen.Add('error ' + [string]$ErrorRecord) }
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('PalisadeTest-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $tmp -Force)
$script:Pl.DataDir = $tmp
$script:Pl.ReportDir = $tmp
$script:Pl.LogDir = $tmp
$script:Pl.JournalPath = Join-Path $tmp 'journal.jsonl'
$script:Pl.LogPath = Join-Path $tmp 'test.log'
$script:PlSelfSource = [System.IO.File]::ReadAllText($ScriptPath)
New-PlMainWindow
$c = $script:Ui.C
if ([string]$c.BtnStop.Visibility -ne 'Collapsed') { 'the Stop button shows with no task running' }
$c.TxtStatus.Text = 'before'
Invoke-PlUiAction -Name 'BtnStop'
if ([string]$c.TxtStatus.Text -notlike 'Nothing to stop: *') { 'Stop with no task said [' + $c.TxtStatus.Text + ']' }
Start-PlJob -Job 'Scan' -JobArgs @{ SkipInventory = $true } -Status 'Scanning...'
if ([string]$c.BtnStop.Visibility -ne 'Visible' -or -not $c.BtnStop.IsEnabled) { 'the Stop button is not offered while a scan runs' }
if ($c.BtnScan.IsEnabled) { 'Scan can be started twice' }
Invoke-PlUiAction -Name 'BtnStop'
if (-not [bool]$script:Ui.Sync['Cancel'] -or $c.BtnStop.IsEnabled -or [string]$c.TxtStatus.Text -cne 'Stopping after the check being read now...') { 'Stop did not ask the scan to stop: [' + $c.TxtStatus.Text + ']' }
$deadline = (Get-Date).AddSeconds(240)
while ($null -ne $script:Ui.Job -and (Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 200
    Invoke-PlUiTick
}
if ($null -ne $script:Ui.Job) { 'the stopped scan did not end within 240 s' }
$want = 'Scan stopped. Nothing was changed; the window shows the last complete scan, if there was one.'
if ([string]$c.TxtStatus.Text -cne $want) { 'after the stop the status bar said [' + $c.TxtStatus.Text + ']' }
if ([string]$c.BtnStop.Visibility -ne 'Collapsed') { 'the Stop button stayed after the task' }
if ($script:Ui.Results.Count -ne 0 -or $null -ne $script:Ui.LastScan) { 'a stopped first scan left ' + $script:Ui.Results.Count + ' results' }
if ($script:Ui.Busy -or -not $c.BtnScan.IsEnabled) { 'the window is still busy' }
if ($script:Seen.Count -gt 0) { 'messages: ' + ($script:Seen -join '; ') }
# With a whole scan before it, a stopped scan shows that scan again.
$prev = @(foreach ($id in @('CRED-LSAPPL', 'AV-RTP')) { $r = New-PlResult -Check (Get-PlCheckById $id); Set-PlResultStatus $r 'Pass'; $r })
$script:Ui.LastScan = [pscustomobject]@{ Started = (Get-Date); Finished = (Get-Date); Os = (Get-PlOsInfo); IsAdmin = $true; Results = $prev; Inventory = $null; Score = (Get-PlPostureScore -Results $prev) }
Set-PlResultsView -Items @()
Invoke-PlUiMessage -Message ([pscustomobject]@{ Type = 'Stopped'; Data = @{ Job = 'Scan'; Text = $want } })
if ($script:Ui.Results.Count -ne 2) { 'the last complete scan was not shown again: ' + $script:Ui.Results.Count + ' results' }
if ([string]$c.TxtStatus.Text -cne $want -or [string]$script:Ui.QuickNote -cne $want) { 'the stop was not said: [' + $c.TxtStatus.Text + ']' }
# A re-check that stopped keeps every row and says how far it got.
Invoke-PlUiMessage -Message ([pscustomobject]@{ Type = 'Stopped'; Data = @{ Job = 'Recheck'; Text = 'Re-check stopped after 1 of 3 checks.' } })
if ($script:Ui.Results.Count -ne 2 -or [string]$c.TxtStatus.Text -cne 'Re-check stopped after 1 of 3 checks.') { 'a stopped re-check: ' + $script:Ui.Results.Count + ' rows, [' + $c.TxtStatus.Text + ']' }
# A task that changes the system is never stopped part-way.
$script:Ui.Job = @{ Name = 'Apply'; PS = $null; Handle = $null; Runspace = $null; Started = (Get-Date) }
$script:Ui.Sync['Cancel'] = $false
Invoke-PlUiAction -Name 'BtnStop'
if ([bool]$script:Ui.Sync['Cancel']) { 'Stop asked a change to stop' }
$script:Ui.Job = $null
Reset-PlWorkerRunspace
$script:Ui.Window.Close()
Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }

    It 'builds the context menu of a row: first and in bold what a double-click does (the details window), then only commands that can run, each with a tooltip' {
        $out = Invoke-InSta -Body @'
$script:Ui = @{ Busy = $false; ItemText = ''; ItemChoice = $null; ItemOpen = $false; C = @{}; Results = @() }
$script:Pl.IsAdmin = $true
$grids = @{ Check = 'GridChecks'; Inventory = 'GridInv'; Entry = 'GridEntries'; Batch = 'GridBatches'; Drift = 'GridDrift' }
$seen = @{}
$menus = 0
foreach ($case in @($corpus.cases)) {
    if ([bool]$case.Busy -or -not [bool]$case.IsAdmin -or [string]$case.From -notin @('', 'Checks')) { continue }
    $sig = [string]$case.Kind + '|' + (@($case.Expect | ForEach-Object { [string]$_.Id + [string]$_.Enabled }) -join ',')
    if ($seen.ContainsKey($sig)) { continue }
    $seen[$sig] = $true
    $g = New-Object System.Windows.Controls.DataGrid
    $g.Name = $grids[[string]$case.Kind]
    $g.ContextMenu = New-Object System.Windows.Controls.ContextMenu
    $g.ItemsSource = @($case.Row)
    $g.SelectedItem = $case.Row
    if (-not (Show-PlRowMenu -Grid $g -Row $case.Row)) { $sig + ': no menu'; continue }
    $menus++
    $items = @($g.ContextMenu.Items | Where-Object { $_ -is [System.Windows.Controls.MenuItem] })
    $can = @($case.Expect | Where-Object { [bool]$_.Enabled })
    if ($items.Count -ne ($can.Count + 1)) { $sig + ': ' + $items.Count + ' menu items for ' + $can.Count + ' commands that can run'; continue }
    $heads = New-Object System.Collections.Generic.List[string]
    $heads.Add('Details and actions')
    foreach ($e in $can) { $heads.Add(([string]$e.Label).Replace('_', '__')) }
    for ($i = 0; $i -lt $heads.Count; $i++) {
        if ([string]$items[$i].Header -cne $heads[$i]) { $sig + ': item ' + $i + ' is [' + $items[$i].Header + '], expected [' + $heads[$i] + ']' }
        if ([string]::IsNullOrWhiteSpace([string]$items[$i].ToolTip)) { $sig + ': item ' + $i + ' has no tooltip' }
        if (($items[$i].FontWeight -eq [System.Windows.FontWeights]::Bold) -ne ($i -eq 0)) { $sig + ': item ' + $i + ' bold: ' + ($items[$i].FontWeight -eq [System.Windows.FontWeights]::Bold) + ' (only the first item, what a double-click does, is bold)' }
    }
    if ([string]$items[0].ToolTip -notlike '*The same as a double-click or Enter.') { $sig + ': Details and actions does not say it is what a double-click does' }
}
if (-not $seen.Keys.Where({ $_ -like '*ShowItemsTrue*' })) { 'no menu of a finding with flagged items was built' }
if (-not $seen.Keys.Where({ $_ -like 'Check|*HardenTrue*' })) { 'no menu of a setting that can be hardened was built' }
$g = New-Object System.Windows.Controls.DataGrid
$g.Name = 'GridChecks'
$g.ContextMenu = New-Object System.Windows.Controls.ContextMenu
if (Show-PlRowMenu -Grid $g -Row $null) { 'a menu without a row' }
if ($menus -lt 15) { 'only ' + $menus + ' menus built' }
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }

    It 'keeps every window inside the screen, and holds a review back while a box is open (1.34.0)' {
        $out = Invoke-InSta -Body @'
function Show-PlMessage { param([string]$Text, [string]$Title = 'Palisade', [string]$Buttons = 'OK', [string]$Icon = 'Information', [string]$Default = '') return 'OK' }
New-PlMainWindow
$w = $script:Ui.Window
Limit-PlWindowSize -Window $w -Width 700 -Height 420
if ($w.Width -gt 700 -or $w.Height -gt 420 -or $w.MinWidth -gt 700 -or $w.MinHeight -gt 420) { 'on a screen of 700 x 420 the window is {0} x {1}, at least {2} x {3}' -f $w.Width, $w.Height, $w.MinWidth, $w.MinHeight }
Limit-PlWindowSize -Window $w -Width 0 -Height 0
if ($w.Width -ne 700) { 'a screen without a size changed the window to ' + $w.Width }
Limit-PlWindowSize -Window $w -Width 5000 -Height 3000
if ($w.Width -ne 700 -or $w.Height -ne 420) { 'a large screen made the window larger' }
# The timer opens a review only when no box is open.
$script:Shown = 0
$script:Ui.Timer = New-Object System.Windows.Threading.DispatcherTimer
function Show-PlReview { param($Plan) $script:Shown++ }
$script:Ui.Busy = $false
Add-PlBoxOpen 1
Add-PlBoxOpen 1
$script:Ui.PendingPlan = @{ Items = @() }
Invoke-PlUiTick
Add-PlBoxOpen -1
Invoke-PlUiTick
if ($script:Shown -ne 0 -or $null -eq $script:Ui.PendingPlan) { 'a review was opened over a box' }
Add-PlBoxOpen -1
Invoke-PlUiTick
if ($script:Shown -ne 1 -or $null -ne $script:Ui.PendingPlan) { 'the review did not open after the last box was closed' }
Add-PlBoxOpen -1
if ([int]$script:Ui.BoxOpen -ne 0) { 'the count of open boxes fell below zero' }
# The action of a button counts as a box while it runs, also when it ends in an error.
$script:Ui.Actions['BtnTest'] = { $script:During = [int]$script:Ui.BoxOpen; throw 'x' }
Invoke-PlUiAction -Name 'BtnTest'
if ($script:During -ne 1 -or [int]$script:Ui.BoxOpen -ne 0) { 'during an action ' + $script:During + ' boxes were counted, after it ' + $script:Ui.BoxOpen }
$script:Ui.Timer.Stop()
$w.Close()
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }

    It 'selects a row again after its list was filled again, says why nothing was ticked, and names rows and boxes for a screen reader (1.34.0)' {
        $out = Invoke-InSta -Body @'
function Show-PlMessage { param([string]$Text, [string]$Title = 'Palisade', [string]$Buttons = 'OK', [string]$Icon = 'Information', [string]$Default = '') return 'OK' }
New-PlMainWindow
$script:Pl.IsAdmin = $true
$c = $script:Ui.C
$g = $c.GridCats
$g.ItemsSource = @([pscustomobject]@{ Name = 'a' }, [pscustomobject]@{ Name = 'A' }, [pscustomobject]@{ Name = 'b' })
Select-PlRowAgain -Grid $g -Field 'Name' -Value 'A'
if ($null -eq $g.SelectedItem -or [string]$g.SelectedItem.Name -cne 'A') { 'the row was not selected again: [' + $g.SelectedItem.Name + ']' }
Select-PlRowAgain -Grid $g -Field 'Name' -Value 'gone'
if ([string]$g.SelectedItem.Name -cne 'A') { 'a row that is gone changed the selection' }
# A row of Quick hardening whose check has no result yet: a scan is running.
$row = [pscustomobject]@{ Id = 'CRED-LSAPPL'; CheckId = 'CRED-LSAPPL'; SwitchShow = $false }
$cb = New-Object System.Windows.Controls.CheckBox
$cb.DataContext = $row
$border = New-Object System.Windows.Controls.Border
$border.Child = $cb
$c.GridToggles.ItemsSource = @($row)
$ev = [pscustomobject]@{ OriginalSource = $cb; Handled = $false }
Invoke-PlSwitchClick -Grid $c.GridToggles -EventArgs $ev
if (-not $ev.Handled -or [string]$c.TxtStatus.Text -notlike 'Not ticked:*' -or $script:Ui.Ticks.Count -ne 0) { 'a click without a result said [' + $c.TxtStatus.Text + ']' }
# What Ctrl+C copies: a cell that a spreadsheet would run is text, and neither a tab nor a line break splits it.
$col = $c.GridChecks.Columns[1]
$list = New-Object 'System.Collections.Generic.List[System.Windows.Controls.DataGridClipboardCellContent]'
foreach ($v in @('=1+1', "a`tb", "fine`r`n=1+1", 'plain', 5)) { $list.Add([System.Windows.Controls.DataGridClipboardCellContent]::new($row, $col, $v)) }
Protect-PlCopiedRow -EventArgs ([pscustomobject]@{ ClipboardRowContent = $list })
$got = @($list | ForEach-Object { [string]$_.Content }) -join '|'
if ($got -cne "'=1+1|a    b|fine =1+1|plain|5") { 'copied cells: [' + $got + ']' }
# Set-PlRowFields sets what is there and adds what is not.
$o = [pscustomobject]@{ A = 1 }
Set-PlRowFields -Row $o -Fields @{ A = 2; B = 3 }
if ($o.A -ne 2 -or $o.B -ne 3 -or @($o.PSObject.Properties).Count -ne 2) { 'Set-PlRowFields left ' + ($o | Out-String) }
# Every control a person can use has a name for a screen reader: its text, or AutomationProperties.Name.
foreach ($n in @($c.Keys | Sort-Object)) {
    $e = $c[$n]
    if (-not ($e -is [System.Windows.Controls.TextBox] -or $e -is [System.Windows.Controls.ComboBox] -or $e -is [System.Windows.Controls.DataGrid] -or $e -is [System.Windows.Controls.Button])) { continue }
    if ($e -is [System.Windows.Controls.Button] -and $e.Content -is [string]) { continue }
    if (-not [System.Windows.Automation.AutomationProperties]::GetName($e) -and $null -eq [System.Windows.Automation.AutomationProperties]::GetLabeledBy($e)) { $n + ' has no accessible name' }
}
$script:Ui.Window.Close()
'done'
'@
        ($out -join "`n") | Should -Be 'done'
    }
}

Describe 'How a change is undone, for a check that read no rows (1.24.0)' {
    BeforeEach { Set-TestOs }
    It 'says there is nothing to change on this PC when a check passes because what it switches off is not there' {
        Mock Test-PlRecallInstalled { $false }
        # The policies came with 26100.3915 (1.35.0, R-461); without that update the check is N/A before it asks for Recall.
        $script:Pl.Os.Ubr = 5000
        $r = Invoke-PlCheck -Check (Get-PlCheckById 'DATA-RECALL') -Inventory $null
        [string]$r.Status | Should -BeExactly 'Pass'
        $t = Get-PlUndoText -R $r
        $t | Should -Match '^Nothing to change or undo on this PC: Recall is not on this PC'
        $t | Should -Not -Match 'only reads'
    }
    It 'gives the journal sentence for a check Palisade writes that was not read without elevation' {
        $script:Pl.IsAdmin = $false
        $c = @((Get-PlCatalog).checks | Where-Object { [bool](Get-PlField $_ 'admin' $false) -and @(@(Get-PlField $_ 'targets' @()) | Where-Object { -not [bool](Get-PlField $_ 'readonly' $false) }).Count -gt 0 -and (Test-PlApplies -Check $_).Applies } | Select-Object -First 1)[0]
        $r = Invoke-PlCheck -Check $c -Inventory $null
        [string]$r.Status | Should -BeExactly 'NeedsAdmin'
        Get-PlUndoText -R $r | Should -Match '^Every change is recorded with its before value' -Because $c.id
    }
    It 'still says Palisade only reads a check that has no target it writes' {
        $r = New-PlResult -Check (Get-PlCheckById 'AV-AMSIPROV')
        Get-PlUndoText -R $r | Should -BeExactly 'Nothing to undo: Palisade only reads this check.'
    }
}
