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
      16 Running & persistence after a scan with eight backdoors planted (see below), the sticky keys one selected
      17 The Overview of that scan

    Pictures 7, 16 and 17 change this PC for a moment, need elevation and are skipped without it. Leave them
    out of -Picture to change nothing at all.

    Picture 7 switches on ten protections this PC may not have (the values of $DriftValues below), saves a
    reference snapshot, puts every value back as it was, and compares: the ten show as drift from that
    reference. The PC is only ever more protected than before, and each value, and each key the script made, is
    put back in a finally block. A protection that is already on is left alone and not drawn.

    Pictures 16 and 17 plant harmless stand-ins for eight backdoors, scan, draw, and remove them in a finally
    block: a debugger on sethc.exe (the sticky keys backdoor), a WMI event subscription, the default named pipe
    of Cobalt Strike, a process named svchost.exe that runs from ProgramData, a service and a Run value that
    start it, a task that runs hidden encoded PowerShell, and a program kept in the registry. None can run
    code of an attacker: the debugger and the WMI subscription point at a file that does not exist, in a folder
    only administrators and SYSTEM may write to; the svchost.exe is a copy of ping.exe that pings this PC and
    ends by itself after 15 minutes, as does the PowerShell that holds the pipe; the service starts only by
    hand; the task's only trigger is in 2099 and its code is "exit"; the program in the registry is 4 KB of
    headers and zeros. A run that stopped half way is cleaned up by the next one, which removes what it finds
    of these names first. They are skipped when sethc.exe already has a key of Image File Execution Options.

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
    [string[]]$Picture = @('1-17'),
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
    if ($n -lt 1 -or $n -gt 17) { throw ('-Picture: there is no picture ' + $n + '; the pictures are 1 to 17.') }
}

# Picture 7: ten protections, each a value of the catalog check named, at its recommended setting.
$DriftValues = @(
    @{ Check = 'NET-LLMNR'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'; Name = 'EnableMulticast'; Value = 0 },
    @{ Check = 'NET-WPAD'; Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp'; Name = 'DisableWpad'; Value = 1 },
    @{ Check = 'NET-MDNS'; Key = 'HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'; Name = 'EnableMDNS'; Value = 0 },
    @{ Check = 'LOG-SBL'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging'; Value = 1 },
    @{ Check = 'LOG-CMDLINE'; Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name = 'ProcessCreationIncludeCmdLine_Enabled'; Value = 1 },
    @{ Check = 'EXEC-WSH'; Key = 'HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings'; Name = 'Enabled'; Value = 0 },
    @{ Check = 'EXEC-AUTORUN'; Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; Name = 'NoDriveTypeAutoRun'; Value = 255 },
    @{ Check = 'PRIV-UACADMIN'; Key = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'ConsentPromptBehaviorAdmin'; Value = 2 },
    @{ Check = 'RA-ASSIST'; Key = 'HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance'; Name = 'fAllowToGetHelp'; Value = 0 },
    @{ Check = 'DATA-CLIPSYNC'; Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System'; Name = 'AllowCrossDeviceClipboard'; Value = 0 }
)
# Pictures 16 and 17: the names of the stand-ins, so a run that stopped half way can be cleaned up by name.
$Plant = @{
    Dir = (Join-Path $env:ProgramData 'SysCache'); Ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe'
    Run = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; RunName = 'SysCache'; Blob = 'HKLM\SOFTWARE\SysCache'; Task = 'SysCacheUpdate'
    Service = 'SysCacheSvc'; Pipe = 'MSSE-4567-server'; Wmi = 'SysCacheBoot'
}

function Remove-Plants {
    <# Removes every stand-in of pictures 16 and 17 that is there, by its name. #>
    foreach ($p in @(Get-CimInstance -ClassName Win32_Process | Where-Object { [string]$_.ExecutablePath -like ($Plant.Dir + '\*') -or ([string]$_.Name -eq 'powershell.exe' -and [string]$_.CommandLine -like ('*' + $Plant.Pipe + '*')) })) {
        Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
    }
    if (Get-ScheduledTask -TaskName $Plant.Task -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $Plant.Task -Confirm:$false }
    if (Get-Service -Name $Plant.Service -ErrorAction SilentlyContinue) { & sc.exe delete $Plant.Service | Out-Null }
    foreach ($b in @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue | Where-Object { [string]$_.Filter -match $Plant.Wmi -or [string]$_.Consumer -match $Plant.Wmi })) { $b | Remove-CimInstance }
    foreach ($cls in @('CommandLineEventConsumer', '__EventFilter')) {
        foreach ($x in @(Get-CimInstance -Namespace root/subscription -ClassName $cls -Filter ("Name='" + $Plant.Wmi + "'") -ErrorAction SilentlyContinue)) { $x | Remove-CimInstance }
    }
    Remove-ItemProperty -Path $Plant.Run -Name $Plant.RunName -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $Plant.Ifeo) {
        Remove-ItemProperty -Path $Plant.Ifeo -Name 'Debugger' -ErrorAction SilentlyContinue
        $k = Get-Item -LiteralPath $Plant.Ifeo
        if ($k.ValueCount -eq 0 -and $k.SubKeyCount -eq 0) { Remove-Item -LiteralPath $Plant.Ifeo }
    }
    # reg.exe, as .NET may not open HKLM\SOFTWARE itself for writing (Windows 11 26H2 on the test PC).
    if (Test-Path -LiteralPath ('Registry::' + $Plant.Blob)) { & reg.exe delete $Plant.Blob /f | Out-Null }
    if (Test-Path -LiteralPath $Plant.Dir) { Remove-Item -LiteralPath $Plant.Dir -Recurse -Force }
}

function Add-Plants {
    <# Plants the eight stand-ins described in the help; Remove-Plants takes them away. #>
    $d = $Plant.Dir
    New-Item -ItemType Directory -Path $d | Out-Null
    # Only administrators and SYSTEM may write here, so no standard user can put a program where a plant points.
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-32-544', 'S-1-5-18') {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
    Set-Acl -LiteralPath $d -AclObject $acl
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    # The sticky keys backdoor: a debugger on sethc.exe, a file that does not exist.
    New-Item -Path $Plant.Ifeo | Out-Null
    New-ItemProperty -Path $Plant.Ifeo -Name 'Debugger' -Value (Join-Path $d 'conhost.exe') -PropertyType String | Out-Null
    # A WMI event subscription that would start that missing file four minutes after Windows starts.
    $f = New-CimInstance -Namespace root/subscription -ClassName __EventFilter -Property @{ Name = $Plant.Wmi; EventNamespace = 'root/cimv2'; QueryLanguage = 'WQL'; Query = "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System' AND TargetInstance.SystemUpTime >= 240 AND TargetInstance.SystemUpTime < 325" }
    $co = New-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -Property @{ Name = $Plant.Wmi; CommandLineTemplate = ((Join-Path $d 'conhost.exe') + ' -boot') }
    New-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -Property @{ Filter = [ref]$f; Consumer = [ref]$co } | Out-Null
    # The default named pipe of Cobalt Strike, held open by a PowerShell that ends after 15 minutes.
    Start-Process -FilePath $ps -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command', ("`$s = New-Object System.IO.Pipes.NamedPipeServerStream('" + $Plant.Pipe + "'); Start-Sleep -Seconds 900; `$s.Dispose()") | Out-Null
    # svchost.exe in ProgramData: a copy of ping.exe that pings this PC for 15 minutes.
    $fake = Join-Path $d 'svchost.exe'
    Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\PING.EXE') -Destination $fake
    Start-Process -FilePath $fake -ArgumentList '-n', '900', '127.0.0.1' -WindowStyle Hidden | Out-Null
    # A service and a Run value for every user that start it; the service starts only by hand.
    New-Service -Name $Plant.Service -BinaryPathName ('"' + $fake + '" -k netsvcs') -DisplayName 'System Cache Service' -StartupType Manual | Out-Null
    New-ItemProperty -Path $Plant.Run -Name $Plant.RunName -Value ('"' + $fake + '" -k netsvcs') -PropertyType String | Out-Null
    # A task that runs hidden, encoded PowerShell as SYSTEM: its only trigger is in 2099, and the code is "exit".
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('exit'))
    $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand ' + $enc)
    Register-ScheduledTask -TaskName $Plant.Task -Action $a -Trigger (New-ScheduledTaskTrigger -Once -At ([datetime]'2099-12-31T03:00:00')) -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    # A program kept in the registry: 4 KB that begin as a Windows program does (MZ and PE headers), then zeros.
    $bytes = New-Object byte[] 4096
    $bytes[0] = 0x4D; $bytes[1] = 0x5A; $bytes[0x3C] = 0x80; $bytes[0x80] = 0x50; $bytes[0x81] = 0x45
    & reg.exe add $Plant.Blob /f | Out-Null
    New-ItemProperty -LiteralPath ('Registry::' + $Plant.Blob) -Name 'Cache' -Value $bytes -PropertyType Binary | Out-Null
    Start-Sleep -Seconds 2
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
    if (-not $script:Pl.IsAdmin) { Write-Warning 'Picture 7 skipped: it switches protections on for a moment, which needs elevation.' }
    else {
        # Each value as it was: whether its key and its value existed, and the value's kind and data.
        $before = @()
        foreach ($v in $DriftValues) {
            $k = 'Registry::' + $v.Key
            $was = [ordered]@{ V = $v; KeyMade = $false; Exists = $false; Kind = $null; Data = $null }
            if (Test-Path -LiteralPath $k) {
                $key = Get-Item -LiteralPath $k
                if (@($key.GetValueNames()) -contains $v.Name) {
                    $was.Exists = $true; $was.Kind = $key.GetValueKind($v.Name); $was.Data = $key.GetValue($v.Name, $null, 'DoNotExpandEnvironmentNames')
                }
            }
            if ($was.Exists -and [string]$was.Data -eq [string]$v.Value) { Write-Host ('Already on, left out: ' + $v.Name); continue }
            $before += [pscustomobject]$was
        }
        $snap = Join-Path ([System.IO.Path]::GetTempPath()) ('palisade-reference-' + [guid]::NewGuid().ToString('N') + '.json')
        try {
            foreach ($b in $before) {
                $k = 'Registry::' + $b.V.Key
                if (-not (Test-Path -LiteralPath $k)) { New-Item -Path $k -Force | Out-Null; $b.KeyMade = $true }
                New-ItemProperty -LiteralPath $k -Name $b.V.Name -PropertyType DWord -Value ([int]$b.V.Value) -Force | Out-Null
            }
            $null = Save-PlSnapshot -Path $snap
        }
        finally {
            # Back as it was, the last value first, so a key the script made is empty when its value is gone.
            [array]::Reverse($before)
            foreach ($b in $before) {
                $k = 'Registry::' + $b.V.Key
                if ($b.Exists) { New-ItemProperty -LiteralPath $k -Name $b.V.Name -PropertyType $b.Kind -Value $b.Data -Force | Out-Null }
                else { Remove-ItemProperty -LiteralPath $k -Name $b.V.Name -ErrorAction SilentlyContinue }
                if ($b.KeyMade -and (Test-Path -LiteralPath $k)) {
                    $key = Get-Item -LiteralPath $k
                    if ($key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0) { Remove-Item -LiteralPath $k }
                }
            }
        }
        try {
            $ref = Read-PlSnapshot -Path $snap
            $rows = @(Compare-PlSnapshot -Reference $ref -Entries @(Get-PlSnapshotEntries) -Unread @(Get-PlSnapshotUnread))
            Set-PlDriftView -Rows $rows -Summary (Get-PlDriftSummary -Reference $ref -Rows $rows -Unread @(Get-PlSnapshotUnread))
            Write-Host ('Differences: ' + $rows.Count)
        }
        finally { Remove-Item -LiteralPath $snap -ErrorAction SilentlyContinue }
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
if (Test-Wanted @(16, 17)) {
    if (-not $script:Pl.IsAdmin) { Write-Warning 'Pictures 16 and 17 skipped: planting the stand-ins needs elevation.' }
    elseif (Test-Path -LiteralPath $Plant.Ifeo) { Write-Warning 'Pictures 16 and 17 skipped: sethc.exe already has a key of Image File Execution Options here, and this script does not touch it.' }
    else {
        $c.CmbTheme.SelectedIndex = [Array]::IndexOf([string[]]@($c.CmbTheme.ItemsSource), 'Light')
        Remove-Plants
        try {
            Add-Plants
            Write-Host 'Scanning with the stand-ins planted (read-only)...'
            $scan2 = Invoke-PlScan
            $q = $script:Ui.Sync['Queue']; $m = $null; while ($q.TryDequeue([ref]$m)) { $m = $null }
            Complete-PlScanView -Scan $scan2
            Wait-Ui 800
            foreach ($id in @('PERS-ACCESSIBILITY', 'PERS-IFEO', 'PERS-PIPES', 'PERS-WMI', 'PERS-MASQUERADE', 'PERS-SERVICES', 'PERS-RUNKEYS', 'PERS-TASKS', 'PERS-REGHIDE')) {
                $r = @($scan2.Results | Where-Object { $_.Id -eq $id })[0]
                Write-Host ('{0}: {1}, {2}' -f $id, $r.Status, $r.Current)
            }
            if (Test-Wanted @(16)) {
                $c.Tabs.SelectedIndex = 3
                Wait-Ui
                $c.ChkFlagged.IsChecked = $true
                Wait-Ui 800
                [void](Select-Row $c.GridInv { param($r) [string]$r.Name -eq 'IFEO debugger for sethc.exe' })
                if ($c.GridInv.Items.Count -gt 0) { $c.GridInv.ScrollIntoView(@($c.GridInv.Items)[0]) }
                $names += Save-Window $win 'Palisade-16-backdoors-found.png'
            }
            if (Test-Wanted @(17)) {
                $c.Tabs.SelectedIndex = 0
                Wait-Ui
                [void](Select-Row $c.GridProfiles { param($r) [string]$r.Name -eq 'Essential' })
                $names += Save-Window $win 'Palisade-17-backdoors-overview.png'
            }
        }
        finally { Remove-Plants }
    }
}
$win.Close()
$names
