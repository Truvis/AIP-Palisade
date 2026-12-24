#region ---------------------------------------------------------------- Entry point
# Picks the mode from the command line (Get-PlRunMode), relaunches elevated and 64-bit when the GUI
# needs it, and starts the GUI, a headless scan, a snapshot or the catalog export.

function Start-PlElevated {
    <#
    .SYNOPSIS
        Relaunches Palisade elevated with the same PowerShell host.
    .DESCRIPTION
        Relaunches Palisade elevated with the same PowerShell host. Returns $true when a new process
        started.
    .PARAMETER Arguments
        Parameters for the new Palisade (from Get-PlThemeArguments). Each must be a plain word, with or
        without a leading dash: the list becomes part of the command line of an elevated process.
    #>
    param([string[]]$Arguments = @())
    if (-not $script:PlScriptPath) {
        Write-PlLog 'Start Palisade from its .ps1 file to relaunch elevated.' 'Warn'
        return $false
    }
    $exe = (Get-Process -Id $PID).Path
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', ('"' + $script:PlScriptPath + '"'))
    foreach ($a in @($Arguments)) {
        if ([string]$a -notmatch '^-?[A-Za-z]+$') {
            Write-PlLog ('Not restarting: the argument "{0}" is not a plain word.' -f $a) 'Warn'
            return $false
        }
        $argList += [string]$a
    }
    try {
        Start-Process -FilePath $exe -ArgumentList $argList -Verb RunAs | Out-Null
        return $true
    }
    catch {
        Write-PlLog ('Elevation was cancelled or failed: ' + $_.Exception.Message) 'Warn'
        return $false
    }
}

$ErrorActionPreference = 'Stop'
# -WhatIf and -Confirm decide only whether planned changes are applied (the ShouldProcess call below);
# Palisade's own housekeeping (data folder, journal, reports) runs with the normal preferences. Set before anything
# else runs: PowerShell 7 loads modules at the start, and each alias in them printed a "What if" line (1.34.0).
$cliWhatIf = [bool]$WhatIfPreference
$WhatIfPreference = $false
$ConfirmPreference = 'High'
$run = Get-PlRunMode -Bound $PSBoundParameters
Initialize-PlState -NoModules:(@('About', 'ListChecks', 'List') -contains $run.Mode)

$modeName = @{
    About = '-About'; ListChecks = '-ListChecks'; List = '-ListProfiles and -ListToggles'; Snapshot = 'the snapshot modes (-Snapshot, -CompareTo)'
    Journal = '-Journal and -ExportJournal'; SaveProfile = '-SaveProfile'; Inventory = '-ListInventory'; Change = 'planning a change'
    Headless = '-NoGui'; Gui = 'the window'
}[$run.Mode]
foreach ($n in $run.Ignored) { Write-Warning ('-{0} does not apply to {1} and is ignored.' -f $n, $modeName) }
if ($run.Error) { Write-PlCliError $run.Error; exit 1 }

# Relative paths are resolved against the PowerShell location, not the process working folder.
foreach ($pn in @('OutputPath', 'Snapshot', 'CompareTo', 'JournalPath', 'ExportJournal', 'SaveProfile', 'Profile')) {
    $pv = Get-Variable -Name $pn -ValueOnly
    if (-not $pv) { continue }
    if ($pn -eq 'Profile' -and -not ($pv -match '[\\/]' -or $pv -like '*.json')) { continue }
    # A drive that does not exist, for example.
    try { $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($pv) }
    catch { Write-PlCliError ('-{0} {1}: {2}' -f $pn, $pv, $_.Exception.Message); exit 1 }
    Set-Variable -Name $pn -Value $full
    if ($PSBoundParameters.ContainsKey($pn)) { $PSBoundParameters[$pn] = $full }
}

if ($Snapshot -and $CompareTo -and [string]::Equals([System.IO.Path]::GetFullPath($Snapshot), [System.IO.Path]::GetFullPath($CompareTo), [StringComparison]::OrdinalIgnoreCase)) {
    Write-PlCliError '-Snapshot and -CompareTo name the same file: the new snapshot would replace the one to compare with. Compare first, then save, or save to another file.'
    exit 1
}
$script:PlScriptPath = $PSCommandPath
if (-not $script:PlScriptPath) { $script:PlScriptPath = $MyInvocation.MyCommand.Path }

# What this run writes, by the parameter that names it. -OutputPath is a file in three modes, a folder in two.
$toWrite = (New-PlMap)
if ($run.Mode -eq 'Snapshot' -and $Snapshot) { $toWrite['-Snapshot'] = $Snapshot }
if ($run.Mode -eq 'Journal' -and $ExportJournal) { $toWrite['-ExportJournal'] = $ExportJournal }
if ($run.Mode -eq 'SaveProfile') { $toWrite['-SaveProfile'] = $SaveProfile }
if ($OutputPath -and @('ListChecks', 'Inventory', 'Change') -contains $run.Mode) { $toWrite['-OutputPath'] = $OutputPath }
$toRead = (New-PlMap)
if ($Profile) { $toRead['-Profile'] = $Profile }
if ($JournalPath) { $toRead['-JournalPath'] = $JournalPath }
if ($CompareTo) { $toRead['-CompareTo'] = $CompareTo }
if ($script:PlScriptPath) { $toRead['Palisade itself'] = $script:PlScriptPath }
if ($script:Pl.IsWindows) { $toRead['the change journal of this PC'] = Join-Path (Get-PlDataRoot) 'changes.jsonl' }
$clash = Get-PlOverwriteProblem -Write $toWrite -Read $toRead
if ($clash) { Write-PlCliError $clash; exit 1 }

# With -WhatIf nothing is written: the rule of every PowerShell command (about_CommonParameters: "displays a message
# that describes the effect of the command, instead of executing the command"). Until 1.34.0 these three wrote their
# file (1.35.0, R-524). A scan, a comparison and a plan are what -WhatIf asks for, and their reports are written.
if ($cliWhatIf) {
    foreach ($n in @('-Snapshot', '-ExportJournal', '-SaveProfile')) {
        if (-not $toWrite.ContainsKey($n)) { continue }
        $WhatIfPreference = $true
        [void]$PSCmdlet.ShouldProcess($toWrite[$n], ('Write the file of ' + $n))
        exit 0
    }
}
# The names a scan is given are looked at first: a slip in one ended the run after the next step had made the folder for the
# report, which stayed behind empty (1.35.0, R-523; found by the suites).
if ($run.Mode -eq 'Headless') {
    try {
        $ids = @($Check | ForEach-Object { ([string]$_).Split(',') } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $bad = @($ids | Where-Object { $null -eq (Get-PlCheckById $_) })
        if ($bad.Count) { Write-PlCliError ('Unknown check id(s): ' + ($bad -join ', ')); exit 1 }
        $fmt = Resolve-PlReportFormats -Names $ReportFormat
        if (@($fmt.Unknown).Count) { Write-PlCliError ('Unknown report format(s): {0}. Give one or more of {1}.' -f (@($fmt.Unknown) -join ', '), (@($script:PlReportFormats.Keys) -join ', ')); exit 1 }
        $scope = Resolve-PlReportScope -Names $ReportSection
        if (@($scope.Unknown).Count) {
            $parts = @(Get-PlReportParts)
            Write-PlCliError ('Unknown report section(s): {0}. Give All, Checks, Inventory, a check category ({1}) or a part of the inventory ({2}).' -f (@($scope.Unknown) -join ', '), (@($parts | Where-Object { $_.Group -eq 'Checks' } | ForEach-Object { $_.Id }) -join ', '), (@($parts | Where-Object { $_.Group -eq 'Inventory' } | ForEach-Object { $_.Id }) -join ', '))
            exit 1
        }
    }
    catch { Write-PlCliError $_.Exception.Message; exit 1 }
}
# Whether the place can be written is found out now, not after a scan of minutes: the report of a scan that took
# four was lost to a folder without the right to write in it (1.35.0, R-523).
$places = @($toWrite.Keys | Sort-Object | ForEach-Object { [pscustomobject]@{ Name = $_; Path = [string]$toWrite[$_]; Folder = $false } })
if ($OutputPath -and ($run.Mode -eq 'Headless' -or ($run.Mode -eq 'Snapshot' -and $CompareTo))) { $places += [pscustomobject]@{ Name = '-OutputPath'; Path = $OutputPath; Folder = $true } }
foreach ($t in $places) {
    $why = Test-PlOutputPlace -Path $t.Path -Folder:$t.Folder
    if ($why) { Write-PlCliError ('{0} {1} cannot be written: {2}' -f $t.Name, $t.Path, $why); exit 1 }
}

# A 32-bit PowerShell on 64-bit Windows, which Intune and other management tools start by default, sees
# SysWOW64 where System32 is and lacks 64-bit cmdlets and tools: a scan there finds backdoors that are not
# there and cannot read others. The modes that read or change Windows start again in the 64-bit Windows
# PowerShell, as the window does, and end with its exit code.
if (@('About', 'ListChecks', 'List', 'Gui') -notcontains $run.Mode -and [Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = Join-Path $env:SystemRoot 'sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if ($script:PlScriptPath -and (Test-Path -LiteralPath $ps64)) {
        Write-Warning 'This PowerShell is 32-bit, and reads only part of a 64-bit Windows: Palisade runs again in the 64-bit Windows PowerShell.'
        $quiet = (@([Environment]::GetCommandLineArgs() | Where-Object { $_ -match '^[-/]noni' }).Count -gt 0)
        exit (Invoke-PlPowerShellCommand -Exe $ps64 -Command (Get-PlRelaunchCommand -Path $script:PlScriptPath -Bound $PSBoundParameters) -NonInteractive:$quiet)
    }
    Write-Warning 'This PowerShell is 32-bit, and reads only part of a 64-bit Windows: some answers will be wrong. Run Palisade in the 64-bit PowerShell.'
}

# Every command-line mode reports errors the same way (Write-PlCliError, exit 1) and ends with an explicit
# exit code, so a caller never sees a raw exception or a stale $LASTEXITCODE. The modes that write objects end with
# return: PowerShell holds back the first rows of a table to fit its columns, and exit threw them away, so that
# powershell.exe -File Palisade.ps1 -ListToggles printed nothing (1.34.0).
if ($run.Mode -eq 'About') {
    # Reads only: no data folder is prepared, and it works on any operating system.
    try { Get-PlAboutInfo }
    catch { Write-PlCliError $_.Exception.Message; exit 1 }
    $global:LASTEXITCODE = 0
    return
}

if ($run.Mode -eq 'ListChecks') {
    try {
        if ($OutputPath) {
            Export-PlCatalog -Format $Format -Path $OutputPath
            Write-Host ('Palisade catalog ({0}) written to {1}' -f $Format, $OutputPath)
        }
        else { Export-PlCatalog -Format $Format }
    }
    catch { Write-PlCliError $_.Exception.Message; exit 1 }
    exit 0
}

if ($run.Mode -eq 'List') {
    if ($script:Pl.IsWindows) { try { Initialize-PlDataDir } catch { Write-Warning ('Data folder unavailable: ' + $_.Exception.Message) } }
    try { Invoke-PlCliList -Profiles:$ListProfiles -Toggles:$ListToggles }
    catch { Write-PlCliError $_.Exception.Message; exit 1 }
    $global:LASTEXITCODE = 0
    return
}

if (-not $script:Pl.IsWindows) {
    Write-PlCliError 'Palisade scans Windows 10/11. On other operating systems only -About, -ListChecks, -ListProfiles and -ListToggles are available.'
    exit 1
}

$script:PlSelfSource = $null
$script:PlSelfSha256 = ''
if ($script:PlScriptPath -and (Test-Path -LiteralPath $script:PlScriptPath)) {
    $script:PlSelfSource = [System.IO.File]::ReadAllText($script:PlScriptPath)
    # The hash of the file as it was started, for About: the window keeps running the text read here.
    try { $script:PlSelfSha256 = Get-PlFileSha256 -Path $script:PlScriptPath } catch { $script:PlSelfSha256 = '' }
}

if ($run.Mode -eq 'Snapshot') {
    try {
        Initialize-PlDataDir
        $script:Pl.TargetUserSid = Get-PlConsoleUserSid
        if (-not $script:Pl.IsAdmin) { Write-Warning 'Not elevated: audit policy, security policy, optional features and some keys are missing from the snapshot.' }
        if ($Snapshot) {
            $r = Save-PlSnapshot -Path $Snapshot
            Write-Host ('Reference snapshot saved: {0} ({1} settings).' -f $r.Path, $r.Count)
            if (@($r.Unread).Count -gt 0) { Write-Warning ('Not read: {0}. A comparison with this snapshot leaves these areas out.' -f (@($r.Unread) -join ', ')) }
        }
        if ($CompareTo) {
            $ref = Read-PlSnapshot -Path $CompareTo
            $cur = @(Get-PlSnapshotEntries)
            $unread = @(Get-PlSnapshotUnread)
            $rows = @(Compare-PlSnapshot -Reference $ref -Entries $cur -Unread $unread)
            $summary = Get-PlDriftSummary -Reference $ref -Rows $rows -Unread $unread
            $dir = $OutputPath
            if (-not $dir) { $dir = $script:Pl.ReportDir }
            if (-not $dir) { $dir = (Get-Location).Path }
            if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            $base = Join-Path $dir ('Palisade-drift-{0}-{1}' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
            Export-PlDriftReport -Rows $rows -Summary $summary -BasePath $base
            Write-Host $summary
            Write-Host ('Differences: {0}.html / .csv' -f $base)
        }
    }
    catch { Write-PlCliError $_.Exception.Message; exit 1 }
    exit 0
}

if ($run.Mode -ne 'Gui') {
    try {
        Initialize-PlDataDir
        $script:Pl.TargetUserSid = Get-PlConsoleUserSid
        if ($run.Mode -eq 'Headless') {
            $scan = Invoke-PlHeadless -OutputPath $OutputPath -SkipInventory:$SkipInventory -CheckIds $ids -Formats $fmt.Formats -Scope $scope
            # 1.28.0: -FailOn ends with 4 when a check of that severity or above failed, after a last line that says which.
            if ($FailOn) {
                $fo = Get-PlFailOnSummary -Results @($scan.Results) -FailOn $FailOn
                Write-Host $fo.Line
                if ($fo.Count -gt 0) { exit 4 }
            }
            exit 0
        }
        if ($run.Mode -eq 'Journal') {
            Invoke-PlCliJournal -JournalPath $JournalPath -ExportPath $ExportJournal -Batch $Batch
            $global:LASTEXITCODE = 0
            return
        }
        if ($run.Mode -eq 'SaveProfile') {
            $ids = @($Check | ForEach-Object { ([string]$_).Split(',') } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $name = $ProfileName
            if (-not $name) { $name = [System.IO.Path]::GetFileNameWithoutExtension($SaveProfile) }
            $data = New-PlProfileData -Name $name -Description $ProfileDescription -CheckIds $ids -Mode $Mode
            # Counted from the profile, not from -Check: one check given twice (NET-LLMNR,net-llmnr) is listed once.
            if (-not $data.description) { $data.description = ('{0} checks saved from {1} on {2}.' -f @($data.checks).Count, $env:COMPUTERNAME, (Get-Date -Format 'yyyy-MM-dd')) }
            $rec = Save-PlProfile -Data $data -Path $SaveProfile
            Write-Host ('Saved profile {0} ({1} checks) to {2}' -f $rec.Name, $rec.CheckCount, $rec.Source)
            exit 0
        }
        if ($run.Mode -eq 'Inventory') {
            if (-not $script:Pl.IsAdmin) { Write-Warning 'Not elevated: the inventory is partial.' }
            $rows = @(Get-PlInventoryActionRows -Inventory @(Get-PlInventory))
            if ($OutputPath) {
                Export-PlCsv -Rows $rows -Columns @('Severity', 'Kind', 'Name', 'Action', 'Spec', 'NonDefault', 'Reasons') -Path $OutputPath
                Write-Host ('{0} actions written to {1}' -f $rows.Count, $OutputPath)
            }
            $rows | Select-Object -Property Severity, Kind, Name, Action, Spec
            $global:LASTEXITCODE = 0
            return
        }
        # Change: plan, preview, then apply only with -Apply after confirmation.
        $plan = New-PlCliPlan -Bound $PSBoundParameters
        $sel = Select-PlPlanItems -Items $plan.Items -Include $Include -Exclude $Exclude
        foreach ($u in @($sel.Unmatched)) { Write-Warning ("-Include/-Exclude: '{0}' matches no planned change." -f $u) }
        foreach ($u in @($sel.Refused)) { Write-Warning ("-Include: '{0}' cannot be applied (see its note in the preview); it stays unticked." -f $u) }
        # A name to leave out that is no check and no key is a slip, and what it was to keep out would be applied.
        if ($Apply -and @($sel.Unknown).Count -gt 0) { Write-PlCliError ('-Exclude: {0} is no check, no key and no planned change. Nothing was changed: correct the name or leave it out.' -f (@($sel.Unknown) -join ', ')); exit 1 }
        Write-PlPlanPreview -Items $plan.Items -Title $plan.Title
        if ($OutputPath) {
            Export-PlPlanCsv -Items $plan.Items -Path $OutputPath
            Write-Host ('Plan saved to ' + $OutputPath)
        }
        $todo = @($plan.Items | Where-Object { $_.Include })
        # The window asks again before risky or untrusted changes; here, naming them in -Include is that choice.
        $flagged = @($todo | Where-Object { [string]$_.Note -match '^(?:LOCKOUT RISK|LOWERS PROTECTION|ALREADY CONFIGURED|OVERRIDE)' -or -not $_.Trusted })
        $what = ('Apply {0} change(s): {1}' -f $todo.Count, $plan.Title)
        if ($flagged.Count) {
            $what += (' ({0} flagged: lockout risk, lowers protection, already configured or untrusted)' -f $flagged.Count)
            Write-Warning ('{0} ticked change(s) are flagged as lockout risk, lowering protection, replacing a configured value or untrusted; read their notes above.' -f $flagged.Count)
        }
        if (-not $Apply) {
            if ($todo.Count -eq 0) { Write-Host 'Nothing to apply.' } else { Write-Host 'Preview only: nothing was changed. Add -Apply to make the ticked changes.' }
            exit 0
        }
        if ($cliWhatIf) {
            # The preference is off since the start (above). Given with -WhatIf, ShouldProcess knows it all the same; set
            # with $WhatIfPreference in the session, it did not, and asked for confirmation instead of only saying what
            # it would do, or failed where nobody can answer (1.35.0, R-522, proven in both shells).
            $WhatIfPreference = $true
            if ($todo.Count -eq 0) { Write-Host 'Nothing to apply.' } else { [void]$PSCmdlet.ShouldProcess($env:COMPUTERNAME, $what) }
            exit 0
        }
        # Checked before "nothing to apply": unelevated, some settings read as unreadable and start unticked.
        if (-not $script:Pl.IsAdmin) { Write-PlCliError 'Applying changes needs an elevated PowerShell (Run as administrator). Nothing was changed.'; exit 3 }
        if ($todo.Count -eq 0) { Write-Host 'Nothing to apply.'; exit 0 }
        if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, $what)) { Write-Host 'Nothing was changed.'; exit 0 }
        exit (Invoke-PlCliApply -Items $plan.Items -Label $plan.Label -RestorePoint:$RestorePoint)
    }
    catch {
        Write-PlCliError $_.Exception.Message
        exit 1
    }
}

# The GUI needs a 64-bit process (registry views, Defender/firewall cmdlets) and an STA thread (WPF).
$passThru = @()
if ($NoElevate) { $passThru += '-NoElevate' }
$themeArgs = @(Get-PlThemeArguments -Requested $Theme)
$passThru += $themeArgs
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = Join-Path $env:SystemRoot 'sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if ($script:PlScriptPath -and (Test-Path -LiteralPath $ps64)) {
        & $ps64 -NoProfile -ExecutionPolicy Bypass -STA -File $script:PlScriptPath @passThru
        return
    }
    Write-Warning 'Running in a 32-bit PowerShell; some checks will be incomplete. Use the 64-bit PowerShell.'
}
if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne [System.Threading.ApartmentState]::STA) {
    if (-not $script:PlScriptPath) { throw 'The Palisade window needs an STA thread. Run: powershell.exe -STA -File .\Palisade.ps1' }
    $exe = (Get-Process -Id $PID).Path
    & $exe -NoProfile -ExecutionPolicy Bypass -STA -File $script:PlScriptPath @passThru
    return
}
if (-not $script:Pl.IsAdmin -and -not $NoElevate) {
    Initialize-PlWpf
    $msg = "Palisade is not running as administrator.`r`n`r`nWithout elevation it shows a partial, read-only scan: many checks report NeedsAdmin and no changes can be applied.`r`n`r`nRestart Palisade as administrator?"
    $ans = [System.Windows.MessageBox]::Show($msg, 'Palisade', [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Question)
    if ($ans -eq [System.Windows.MessageBoxResult]::Yes) {
        if (Start-PlElevated -Arguments $themeArgs) { return }
    }
}
Initialize-PlDataDir
$script:Pl.TargetUserSid = Get-PlConsoleUserSid
# The theme is settled when the first window is built (New-PlWindow), after the user whose desktop this is is known.
$script:PlThemeRequested = [string]$Theme
Start-PlGui
#endregion
