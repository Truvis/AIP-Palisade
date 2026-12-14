<#
.SYNOPSIS
    Draws the README pictures (docs/screens) from Palisade's real windows after a real read-only scan of this PC.
.DESCRIPTION
    Each window is built as Palisade builds it, shown off screen and drawn to a PNG file; a dialog is shown
    without being modal and closed again, so no button in it is pressed and nothing is planned for writing,
    applied or saved. The names of the PC and of the signed-in user, and the SIDs of this PC's accounts, are
    written as PC-01, user and S-1-5-21-0-0-0 in every text drawn.

    The pictures and what each shows:
      1  Overview, with the Essential profile selected
      2  Security settings, with -CheckId selected
      3  Quick hardening, with the -Toggles boxes ticked (the ticks are cleared after the picture)
      4  Running & persistence, flagged items only, with the -InventoryName autorun selected
      5  Changes, with the newest batch whose source matches -BatchSource selected (the newest batch when none does)
      6  The review of the Essential profile
      7  Compare with reference (see below)
      8  The review of the Microsoft Security Baseline, with MSB-10537 selected
      9  The details window of -DetailsCheckId
      10 About
      11, 13, 14 The Overview in Graphite, Cyberpunk and Starship; 15 Security settings in Phosphor
      12 Export report, set up for an audit report: two categories and the audit policy, in all five formats

    Picture 7 is the one that changes this PC, for a moment: it saves a reference snapshot, sets two policy
    values (EnableMulticast = 0 under HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient, and
    AllowCrossDeviceClipboard = 0 under HKLM\SOFTWARE\Policies\Microsoft\Windows\System), draws the comparison
    and removes both values again, with the DNSClient key when it made it, in a finally block. It needs
    elevation, and it is skipped when either value is already set, so a value someone configured is never
    touched. Leave 7 out of -Picture to change nothing at all.

    Windows draws nothing while the desktop session is disconnected: run this while connected (a Remote
    Desktop window may be minimized). The script checks that first and stops if it cannot draw. Run it in
    Windows PowerShell 5.1, elevated for the same answers as the README; it needs a single-threaded apartment,
    which powershell.exe has by default (PowerShell 7: pwsh -STA).
.PARAMETER Palisade
    The build to draw; dist/Palisade.ps1 of this repository by default.
.PARAMETER Out
    The folder to write the pictures to; docs/screens of this repository by default, so git shows what
    changed.
.PARAMETER Picture
    The numbers of the pictures to draw, as one list such as 6,8,9 or 1-5,10; all of them by default. The scan
    runs only when one needs it. An unknown number stops the script.
.PARAMETER Scale
    Pixels per window pixel in the pictures; 1, as the README pictures.
.PARAMETER Width
    The width of the main window and of the review dialogs, in window pixels; 1920, a full HD screen, so the
    lists show their texts whole.
.PARAMETER Height
    The height of the main window and of the review dialogs, in window pixels; 1080.
.PARAMETER CheckId
    The check selected in picture 2.
.PARAMETER Toggles
    The Quick hardening boxes ticked in picture 3, by their labels.
.PARAMETER InventoryName
    The name of the autorun selected in picture 4.
.PARAMETER DetailsCheckId
    The check whose details window is picture 9.
.PARAMETER BatchSource
    The source of the journal batch selected in picture 5, as a wildcard: by default the newest restore.
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\screens.ps1
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\screens.ps1 -Picture 6,8,9,10,12 -Out C:\Temp\screens
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$Palisade = '',
    [string]$Out = '',
    [string[]]$Picture = @('1-15'),
    [double]$Scale = 1,
    [int]$Width = 1920,
    [int]$Height = 1080,
    [string]$CheckId = 'EXEC-CERTPAD',
    [string[]]$Toggles = @('LLMNR off', 'Clipboard sync across devices off'),
    [string]$InventoryName = 'OneDrive',
    [string]$DetailsCheckId = 'NET-LLMNR',
    [string]$BatchSource = 'Restore of entry *'
)
$ErrorActionPreference = 'Stop'
# With [CmdletBinding()], Windows PowerShell leaves $PSScriptRoot empty in the defaults of the parameters.
if (-not $Palisade) { $Palisade = Join-Path $PSScriptRoot '..\dist\Palisade.ps1' }
if (-not $Out) { $Out = Join-Path $PSScriptRoot '..\docs\screens' }
if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') { throw 'WPF needs a single-threaded apartment: run this in powershell.exe, or in pwsh -STA.' }
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
# Started with -File, Windows PowerShell hands 6,8,9 over as one text and would read it as the number 689 for a
# list of numbers, so the list is read here, and an unknown number stops the script instead of drawing nothing.
$wanted = New-Object System.Collections.Generic.List[int]
foreach ($part in (($Picture -join ',') -split '[,\s]+')) {
    if (-not $part) { continue }
    if ($part -match '^(\d+)-(\d+)$') {
        foreach ($n in ([int]$Matches[1])..([int]$Matches[2])) { $wanted.Add($n) }
    }
    elseif ($part -match '^\d+$') { $wanted.Add([int]$part) }
    else { throw ('-Picture: ' + $part + ' is not a picture number.') }
}
foreach ($n in $wanted) {
    if ($n -lt 1 -or $n -gt 15) { throw ('-Picture: there is no picture ' + $n + '; the pictures are 1 to 15.') }
}

function Get-OpaqueCount([System.Windows.Media.Imaging.BitmapSource]$Bitmap) {
    $w = $Bitmap.PixelWidth; $h = $Bitmap.PixelHeight
    $px = New-Object byte[] ($w * $h * 4)
    $Bitmap.CopyPixels($px, $w * 4, 0)
    $n = 0
    for ($i = 3; $i -lt $px.Length; $i += 400) { if ($px[$i] -ne 0) { $n++ } }
    return $n
}
# Without a display Windows draws nothing: every pixel stays transparent.
$probe = New-Object System.Windows.Controls.Border
$probe.Background = [System.Windows.Media.Brushes]::Black
$probe.Measure([System.Windows.Size]::new(20, 20)); $probe.Arrange([System.Windows.Rect]::new(0, 0, 20, 20))
$probeBmp = New-Object System.Windows.Media.Imaging.RenderTargetBitmap 20, 20, 96, 96, ([System.Windows.Media.PixelFormats]::Pbgra32)
$probeBmp.Render($probe)
if ((Get-OpaqueCount $probeBmp) -eq 0) { throw 'Windows draws nothing in this session: connect to its desktop first.' }

$Palisade = (Resolve-Path -LiteralPath $Palisade).Path
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Out = (Resolve-Path -LiteralPath $Out).Path
. $Palisade -EngineOnly
Initialize-PlState
Initialize-PlDataDir
$script:Pl.TargetUserSid = Get-PlConsoleUserSid
# As when Palisade starts from its file: jobs can start, and About names the file and its SHA-256.
$script:PlSelfSource = [System.IO.File]::ReadAllText($Palisade)
$script:PlScriptPath = $Palisade
$script:PlSelfSha256 = Get-PlFileSha256 -Path $Palisade
# No message box may reach the screen: a message is written to the console instead.
function Show-PlMessage {
    param([string]$Text, [string]$Title = 'Palisade', [string]$Buttons = 'OK', [string]$Icon = 'Information', [string]$Default = '')
    Write-Host ('MESSAGE ' + $Title + ': ' + $Text)
    return 'OK'
}
function Show-PlError {
    param($ErrorRecord)
    Write-Host ('ERROR ' + [string]$ErrorRecord)
}
$script:PlThemeRequested = 'Light'
New-PlMainWindow
# The window must not start its own scan when it is shown.
$script:Ui.Started = $true
$c = $script:Ui.C
$win = $script:Ui.Window
$win.WindowStartupLocation = [System.Windows.WindowStartupLocation]::Manual
$win.Left = -30000; $win.Top = 0; $win.ShowActivated = $false; $win.ShowInTaskbar = $false
$win.Width = $Width; $win.Height = $Height

$masks = @(
    @{ Re = [regex]::Escape($env:COMPUTERNAME); To = 'PC-01' },
    @{ Re = '(?<![A-Za-z0-9])' + [regex]::Escape($env:USERNAME) + '(?![A-Za-z0-9])'; To = 'user' },
    @{ Re = 'S-1-5-21-\d+-\d+-\d+'; To = 'S-1-5-21-0-0-0' }
)
function Hide-Names([string]$Text) {
    if (-not $Text) { return $Text }
    foreach ($k in $masks) { $Text = [regex]::Replace($Text, $k.Re, $k.To, 'IgnoreCase') }
    return $Text
}
function Hide-NamesInTree($Node) {
    if ($null -eq $Node) { return }
    if ($Node -is [System.Windows.Controls.TextBlock] -or $Node -is [System.Windows.Controls.TextBox]) {
        $t = $Node.Text; $n = Hide-Names $t
        if ($n -ne $t) { $Node.Text = $n }
    }
    $count = 0
    try { $count = [System.Windows.Media.VisualTreeHelper]::GetChildrenCount($Node) } catch { $count = 0 }
    for ($i = 0; $i -lt $count; $i++) { Hide-NamesInTree ([System.Windows.Media.VisualTreeHelper]::GetChild($Node, $i)) }
}
function Wait-Ui([int]$Ms = 500) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    do {
        $script:Frame = New-Object System.Windows.Threading.DispatcherFrame
        [void][System.Windows.Threading.Dispatcher]::CurrentDispatcher.BeginInvoke([System.Windows.Threading.DispatcherPriority]::Background, [Action]{ $script:Frame.Continue = $false })
        [System.Windows.Threading.Dispatcher]::PushFrame($script:Frame)
        Start-Sleep -Milliseconds 20
    } while ($sw.ElapsedMilliseconds -lt $Ms)
}
function Save-Window($Window, [string]$Name) {
    Wait-Ui
    Hide-NamesInTree $Window
    Wait-Ui 300
    $root = $Window.Content
    $w = [int]$root.ActualWidth; $h = [int]$root.ActualHeight
    $rtb = New-Object System.Windows.Media.Imaging.RenderTargetBitmap ([int]($w * $Scale)), ([int]($h * $Scale)), (96 * $Scale), (96 * $Scale), ([System.Windows.Media.PixelFormats]::Pbgra32)
    # The window itself, cut to its client area: it paints the background its content leaves transparent.
    $rtb.Render($Window)
    if ((Get-OpaqueCount $rtb) -eq 0) { throw ($Name + ' came out blank: was the desktop session disconnected?') }
    $enc = New-Object System.Windows.Media.Imaging.PngBitmapEncoder
    $enc.Frames.Add([System.Windows.Media.Imaging.BitmapFrame]::Create($rtb))
    $path = Join-Path $Out $Name
    $fs = [System.IO.File]::Create($path)
    try { $enc.Save($fs) } finally { $fs.Close() }
    $path
}
function Select-Row($Grid, [scriptblock]$Where) {
    foreach ($r in @($Grid.Items)) {
        if (& $Where $r) { $Grid.SelectedItem = $r; $Grid.ScrollIntoView($r); return $r }
    }
    Write-Warning ('No row found in ' + $Grid.Name + '; the first row is selected.')
    if ($Grid.Items.Count -gt 0) { $Grid.SelectedIndex = 0; return $Grid.SelectedItem }
}
function Open-Dialog($Built, [int]$Width, [int]$Height) {
    $d = $Built.Window
    $d.Owner = $win
    $d.WindowStartupLocation = [System.Windows.WindowStartupLocation]::Manual
    $d.Left = -30000; $d.Top = 0; $d.ShowActivated = $false; $d.ShowInTaskbar = $false
    $d.Width = $Width; $d.Height = $Height
    $d.Show()
    Wait-Ui 800
    return $d
}
function New-ProfileReview([string]$Name) {
    $rec = Find-PlProfile -Name $Name
    $items = @(New-PlProfilePlan -Profile $rec)
    $plan = @{ Items = $items; Title = ('Profile: ' + [string]$rec.Name); Label = ([string]$rec.Name + ' profile'); RecheckIds = @(); Quick = ''; CheckIds = @() }
    Write-Host ('{0}: {1} changes, {2} selected' -f $rec.Name, $items.Count, @($items | Where-Object { $_.Include }).Count)
    return (New-PlReviewWindow -Plan $plan)
}
function Test-Wanted([int[]]$Numbers) { return (@($Numbers | Where-Object { $wanted.Contains([int]$_) }).Count -gt 0) }

$scan = $null
if (Test-Wanted @(1, 2, 3, 4, 5, 7, 9, 11, 12, 13, 14, 15)) {
    Write-Host 'Scanning (read-only)...'
    $scan = Invoke-PlScan
    $q = $script:Ui.Sync['Queue']; $m = $null; while ($q.TryDequeue([ref]$m)) { $m = $null }
    Complete-PlScanView -Scan $scan
}
$names = @()
$win.Show()
Wait-Ui 800

if (Test-Wanted @(1)) {
    $c.Tabs.SelectedIndex = 0
    [void](Select-Row $c.GridProfiles { param($r) [string]$r.Name -eq 'Essential' })
    $names += Save-Window $win 'Palisade-1-overview.png'
}
if (Test-Wanted @(2)) {
    $c.Tabs.SelectedIndex = 1
    Wait-Ui
    [void](Select-Row $c.GridChecks { param($r) [string]$r.Id -eq $CheckId })
    $names += Save-Window $win 'Palisade-2-security-settings.png'
}
if (Test-Wanted @(3)) {
    $c.Tabs.SelectedIndex = 2
    Wait-Ui
    foreach ($label in $Toggles) {
        $row = $null
        foreach ($r in @($c.GridToggles.Items)) { if ([string]$r.Label -eq $label) { $row = $r } }
        if ($null -eq $row) { Write-Warning ('No Quick hardening box ' + $label); continue }
        $ctx = Get-PlItemContext -GridName 'GridToggles' -Row $row
        Write-Host ('Ticked ' + $label + ': ' + (Switch-PlTick -Row $ctx.Row))
    }
    $c.GridToggles.Items.Refresh()
    $c.GridToggles.SelectedItem = $null
    if ($c.GridToggles.Items.Count -gt 0) { $c.GridToggles.ScrollIntoView(@($c.GridToggles.Items)[0]) }
    try { $names += Save-Window $win 'Palisade-3-quick-hardening.png' }
    finally { [void](Clear-PlTicks -All) }
}
if (Test-Wanted @(4)) {
    $c.Tabs.SelectedIndex = 3
    Wait-Ui
    $c.ChkFlagged.IsChecked = $true
    Wait-Ui 800
    [void](Select-Row $c.GridInv { param($r) [string]$r.Kind -eq 'Autorun' -and [string]$r.Name -eq $InventoryName })
    $names += Save-Window $win 'Palisade-4-running-persistence.png'
}
if (Test-Wanted @(5)) {
    $c.Tabs.SelectedIndex = 4
    Wait-Ui
    $batches = @($c.GridBatches.Items | Sort-Object { [string]$_.Time } -Descending)
    $pick = @($batches | Where-Object { [string]$_.Source -like $BatchSource -and [int]$_.Count -gt 0 }) + $batches | Select-Object -First 1
    if ($null -ne $pick) { $c.GridBatches.SelectedItem = $pick; $c.GridBatches.ScrollIntoView($pick) }
    else { Write-Warning 'The journal has no batch to show.' }
    $names += Save-Window $win 'Palisade-5-changes-journal.png'
}
if (Test-Wanted @(7)) {
    $k1 = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
    $k2 = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
    $set1 = ($null -ne (Get-ItemProperty -Path $k1 -Name 'EnableMulticast' -ErrorAction SilentlyContinue))
    $set2 = ($null -ne (Get-ItemProperty -Path $k2 -Name 'AllowCrossDeviceClipboard' -ErrorAction SilentlyContinue))
    if (-not $script:Pl.IsAdmin) { Write-Warning 'Picture 7 skipped: it sets two policy values for a moment, which needs elevation.' }
    elseif ($set1 -or $set2) { Write-Warning 'Picture 7 skipped: EnableMulticast or AllowCrossDeviceClipboard is already set here, and this script does not touch a value someone configured.' }
    else {
        $snap = Join-Path ([System.IO.Path]::GetTempPath()) ('palisade-reference-' + [guid]::NewGuid().ToString('N') + '.json')
        $made1 = -not (Test-Path -LiteralPath $k1)
        $made2 = -not (Test-Path -LiteralPath $k2)
        try {
            $null = Save-PlSnapshot -Path $snap
            if ($made1) { New-Item -Path $k1 -Force | Out-Null }
            if ($made2) { New-Item -Path $k2 -Force | Out-Null }
            New-ItemProperty -Path $k1 -Name 'EnableMulticast' -PropertyType DWord -Value 0 -Force | Out-Null
            New-ItemProperty -Path $k2 -Name 'AllowCrossDeviceClipboard' -PropertyType DWord -Value 0 -Force | Out-Null
            $ref = Read-PlSnapshot -Path $snap
            $rows = @(Compare-PlSnapshot -Reference $ref -Entries @(Get-PlSnapshotEntries) -Unread @(Get-PlSnapshotUnread))
            Set-PlDriftView -Rows $rows -Summary (Get-PlDriftSummary -Reference $ref -Rows $rows -Unread @(Get-PlSnapshotUnread))
            Write-Host ('Differences: ' + $rows.Count)
        }
        finally {
            Remove-ItemProperty -Path $k1 -Name 'EnableMulticast' -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $k2 -Name 'AllowCrossDeviceClipboard' -ErrorAction SilentlyContinue
            foreach ($k in @(@($k1, $made1), @($k2, $made2))) {
                if ($k[1] -and (Test-Path -LiteralPath $k[0])) {
                    $key = Get-Item -LiteralPath $k[0]
                    if ($key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0) { Remove-Item -LiteralPath $k[0] }
                }
            }
            Remove-Item -LiteralPath $snap -ErrorAction SilentlyContinue
        }
        $c.Tabs.SelectedIndex = 5
        Wait-Ui
        $names += Save-Window $win 'Palisade-7-compare-with-reference.png'
    }
}
if (Test-Wanted @(6)) {
    $r = New-ProfileReview 'Essential'
    $d = Open-Dialog $r $Width $Height
    $r.C.GridPlan.SelectedIndex = 0
    try { $names += Save-Window $d 'Palisade-6-review-dialog.png' } finally { $d.Close() }
}
if (Test-Wanted @(8)) {
    $r = New-ProfileReview 'Microsoft Security Baseline'
    $d = Open-Dialog $r $Width $Height
    [void](Select-Row $r.C.GridPlan { param($x) [string]$x.CheckId -eq 'MSB-10537' })
    try { $names += Save-Window $d 'Palisade-8-baseline-review.png' } finally { $d.Close() }
}
if (Test-Wanted @(9)) {
    $row = $null
    foreach ($x in @($c.GridChecks.Items)) { if ([string]$x.Id -eq $DetailsCheckId) { $row = $x } }
    if ($null -eq $row) { Write-Warning ('Picture 9 skipped: no check ' + $DetailsCheckId) }
    else {
        $d = Open-Dialog (New-PlItemWindow -Kind 'Check' -Row $row -From 'Checks') 866 700
        try { $names += Save-Window $d 'Palisade-9-details-window.png' } finally { $d.Close() }
    }
}
if (Test-Wanted @(10)) {
    $d = Open-Dialog (New-PlAboutWindow) 866 740
    try { $names += Save-Window $d 'Palisade-10-about.png' } finally { $d.Close() }
}
if (Test-Wanted @(12)) {
    $script:Ui.ReportLast = $null
    $r = New-PlReportWindow -Scan $scan
    $r.C.ChkReportFull.IsChecked = $false
    foreach ($panel in @($r.C.PnlReportChecks, $r.C.PnlReportInv)) {
        foreach ($b in @($panel.Children)) { if ($b.IsEnabled) { $b.IsChecked = (@('CRED', 'ACCT', 'AuditPolicy') -contains [string]$b.Tag.Id) } }
    }
    foreach ($f in @(Get-PlReportFormatBoxes)) { $r.C[$f.Box].IsChecked = $true }
    Update-PlReportWindowState -C $r.C
    $d = Open-Dialog $r 866 740
    try { $names += Save-Window $d 'Palisade-12-export-report.png' } finally { $d.Close() }
}
if (Test-Wanted @(11, 13, 14, 15)) {
    # The status bar as after a scan, not the last message of a picture before.
    $cnt = Get-PlScanCounts -Results $scan.Results
    $c.TxtStatus.Text = ('Scan complete: {0} fail, {1} warn, {2} pass. Posture score {3}.' -f $cnt['Fail'], $cnt['Warn'], $cnt['Pass'], $scan.Score)
    $choices = @($c.CmbTheme.ItemsSource)
    foreach ($t in @(@(11, 'Graphite', 0, 'Palisade-11-graphite-overview.png'), @(13, 'Cyberpunk', 0, 'Palisade-13-cyberpunk-overview.png'), @(14, 'Starship', 0, 'Palisade-14-starship-overview.png'), @(15, 'Phosphor', 1, 'Palisade-15-phosphor-security-settings.png'))) {
        if (-not $wanted.Contains([int]$t[0])) { continue }
        $c.CmbTheme.SelectedIndex = [Array]::IndexOf([string[]]$choices, [string]$t[1])
        $c.Tabs.SelectedIndex = $t[2]
        Wait-Ui 800
        $names += Save-Window $win $t[3]
    }
}
$win.Close()
$names
