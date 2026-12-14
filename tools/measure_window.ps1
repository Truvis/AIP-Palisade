<#
.SYNOPSIS
    Measures the lists of Palisade's main window at several sizes after a real read-only scan: how many rows of
    each list are wholly in view, and which columns are narrower than their width. Optionally draws each tab.
.DESCRIPTION
    Changes nothing on the PC. The window is built as Palisade builds it and shown off screen at each size in
    turn; for every list on each tab one line says its size, its rows, the rows wholly in view, the height it
    got, the columns WPF made narrower than their set width (a cut heading) and the width of each column that
    takes a share of what is left. Run it before and after a change to the layout, with the old build as
    -Palisade the first time, and compare the lines.

    The measuring needs no display, so it works while the desktop session is disconnected. -DrawTo also draws
    every tab at every size to PNG files; Windows draws nothing without a display, so that part needs the
    session connected and stops when the first picture comes out blank. It needs a single-threaded apartment,
    which powershell.exe has by default (PowerShell 7: pwsh -STA).
.PARAMETER Palisade
    The build to measure; dist/Palisade.ps1 of this repository by default.
.PARAMETER Sizes
    Window sizes as width,height pairs in one list, such as 1100,720,1920,1080: by default the default size, a
    common laptop size and the minimum.
.PARAMETER NoScan
    Measure the empty window, without a scan.
.PARAMETER SkipInventory
    Scan the settings only, so the Running & persistence list is empty.
.PARAMETER DrawTo
    A folder to draw each tab to, as <width>x<height>-<tab number>-<tab name>.png.
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\measure_window.ps1
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools\measure_window.ps1 -Sizes 1100,720 -DrawTo C:\Temp\tabs
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$Palisade = '',
    [string[]]$Sizes = @('1340,860,1100,720,1000,640'),
    [switch]$NoScan,
    [switch]$SkipInventory,
    [string]$DrawTo = ''
)
$ErrorActionPreference = 'Stop'
# With [CmdletBinding()], Windows PowerShell leaves $PSScriptRoot empty in the defaults of the parameters.
if (-not $Palisade) { $Palisade = Join-Path $PSScriptRoot '..\dist\Palisade.ps1' }
if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') { throw 'WPF needs a single-threaded apartment: run this in powershell.exe, or in pwsh -STA.' }
# Started with -File, Windows PowerShell hands 1100,720 over as one text and would read it as the number 1100720
# for a list of numbers, so the list is read here.
$parts = @((($Sizes -join ',') -split '[,\s]+') | Where-Object { $_ })
foreach ($part in $parts) { if ($part -notmatch '^\d+$') { throw ('-Sizes: ' + $part + ' is not a number of pixels.') } }
$pairs = [int[]]$parts
if ($pairs.Count -eq 0 -or $pairs.Count % 2 -ne 0) { throw '-Sizes takes width,height pairs.' }
$Palisade = (Resolve-Path -LiteralPath $Palisade).Path
if ($DrawTo) { New-Item -ItemType Directory -Force -Path $DrawTo | Out-Null }
. $Palisade -EngineOnly
Initialize-PlState
$script:PlSelfSource = [System.IO.File]::ReadAllText($Palisade)
# No message box may reach the screen: a message is written to the console instead.
function Show-PlMessage {
    param($Text, $Title, $Buttons, $Icon, $Default)
    Write-Host ('MESSAGE ' + $Title + ': ' + $Text)
    return 'OK'
}
function Show-PlError {
    param($ErrorRecord)
    Write-Host ('ERROR ' + [string]$ErrorRecord)
}
New-PlMainWindow
# The window must not start its own scan when it is shown.
$script:Ui.Started = $true
if (-not $NoScan) {
    $scan = Invoke-PlScan -SkipInventory:$SkipInventory
    $q = $script:Ui.Sync['Queue']; $m = $null; while ($q.TryDequeue([ref]$m)) { $m = $null }
    Complete-PlScanView -Scan $scan
}
$win = $script:Ui.Window
$win.WindowStartupLocation = [System.Windows.WindowStartupLocation]::Manual
$win.Left = -30000; $win.Top = 0
$win.ShowActivated = $false; $win.ShowInTaskbar = $false

function Wait-Ui([int]$Ms = 400) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    do {
        $script:Frame = New-Object System.Windows.Threading.DispatcherFrame
        [void][System.Windows.Threading.Dispatcher]::CurrentDispatcher.BeginInvoke([System.Windows.Threading.DispatcherPriority]::Background, [Action]{ $script:Frame.Continue = $false })
        [System.Windows.Threading.Dispatcher]::PushFrame($script:Frame)
        Start-Sleep -Milliseconds 20
    } while ($sw.ElapsedMilliseconds -lt $Ms)
}
function Get-Descendants($Node) {
    $n = [System.Windows.Media.VisualTreeHelper]::GetChildrenCount($Node)
    for ($i = 0; $i -lt $n; $i++) {
        $child = [System.Windows.Media.VisualTreeHelper]::GetChild($Node, $i)
        $child
        Get-Descendants $child
    }
}
function Save-Tab([string]$Path) {
    $w = [int]$win.ActualWidth; $h = [int]$win.ActualHeight
    $rtb = New-Object System.Windows.Media.Imaging.RenderTargetBitmap $w, $h, 96, 96, ([System.Windows.Media.PixelFormats]::Pbgra32)
    $rtb.Render($win)
    $px = New-Object byte[] ($w * $h * 4); $rtb.CopyPixels($px, $w * 4, 0)
    $opaque = 0; for ($i = 3; $i -lt $px.Length; $i += 400) { if ($px[$i] -ne 0) { $opaque++ } }
    if ($opaque -eq 0) { throw ('Windows drew nothing for ' + $Path + ': connect to the desktop session to draw.') }
    $enc = New-Object System.Windows.Media.Imaging.PngBitmapEncoder
    $enc.Frames.Add([System.Windows.Media.Imaging.BitmapFrame]::Create($rtb))
    $fs = [System.IO.File]::Create($Path)
    try { $enc.Save($fs) } finally { $fs.Close() }
}

$win.Width = $pairs[0]; $win.Height = $pairs[1]
$win.Show()
Wait-Ui
try {
    for ($s = 0; $s -lt $pairs.Count; $s += 2) {
        $win.Width = $pairs[$s]; $win.Height = $pairs[$s + 1]
        Wait-Ui
        $tabs = $script:Ui.C.Tabs
        for ($i = 0; $i -lt $tabs.Items.Count; $i++) {
            $tabs.SelectedIndex = $i
            Wait-Ui
            $tabName = [string]$tabs.Items[$i].GetValue([System.Windows.Automation.AutomationProperties]::NameProperty)
            foreach ($g in @(Get-Descendants $win | Where-Object { $_ -is [System.Windows.Controls.DataGrid] -and $_.IsVisible })) {
                $inView = 0
                foreach ($r in @(Get-Descendants $g | Where-Object { $_ -is [System.Windows.Controls.DataGridRow] })) {
                    $p = $r.TranslatePoint([System.Windows.Point]::new(0, 0), $g)
                    if ($p.Y -ge 0 -and ($p.Y + $r.ActualHeight) -le ($g.ActualHeight + 0.5)) { $inView++ }
                }
                $cut = @($g.Columns | Where-Object { $_.Width.IsAbsolute -and $_.ActualWidth -lt ($_.Width.Value - 0.5) } | ForEach-Object { '{0} {1:N0}<{2:N0}' -f $_.Header, $_.ActualWidth, $_.Width.Value })
                $star = @($g.Columns | Where-Object { $_.Width.IsStar } | ForEach-Object { '{0} {1:N0}' -f $_.Header, $_.ActualWidth })
                '{0}x{1} | {2} | {3} | rows {4} | in view {5} | height {6:N0} | cut: {7} | shares: {8}' -f $pairs[$s], $pairs[$s + 1], $tabName, $g.Name, $g.Items.Count, $inView, $g.ActualHeight, ($cut -join '; '), ($star -join '; ')
            }
            if ($DrawTo) { Save-Tab (Join-Path $DrawTo ('{0}x{1}-{2}-{3}.png' -f $pairs[$s], $pairs[$s + 1], $i, ($tabName -replace '[^A-Za-z]+', '-'))) }
        }
    }
}
finally { $win.Close() }
