<#
.SYNOPSIS
    Removes Palisade that Install-Palisade.ps1 installed.
.DESCRIPTION
    Removes the installed folder, the Start menu shortcut and the entry in Settings > Apps > Installed apps.
    Profiles somebody put in the profiles folder of the install are moved to %ProgramData%\Palisade\Profiles.

    What Palisade changed on this PC stays as it is: to put a change back, use Restore in Palisade's Changes
    tab, or -Restore, before uninstalling. The data folder %ProgramData%\Palisade stays too, with the journal
    that Restore needs, the reports and the logs, unless -RemoveData is given.

    Started without administrator rights, as Settings > Apps does, it asks to restart elevated (a UAC prompt).

    Exit codes: 0 removed, or nothing was installed; 1 the installed folder is not one Install-Palisade.ps1
    made (nothing is removed then), or a file in it could not be deleted (run it again when nothing has the file
    open); 3 not run as an administrator. A program that has the folder open, such as a PowerShell window that is
    in it, keeps Windows from deleting the folder itself: it is then left empty, and the output says so.
.PARAMETER RemoveData
    Also deletes %ProgramData%\Palisade: the journal, the reports and logs, the profiles saved there and the
    Quarantine folder, which holds the files that Palisade moved out of the way. Without the journal, the changes
    Palisade made can no longer be put back from it, nor can a file in quarantine. The folders that runs without elevation keep under each user's
    %LOCALAPPDATA%\Palisade are left as they are.
.PARAMETER NoElevate
    Exits with code 3 instead of asking to restart elevated.
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\Palisade\Uninstall-Palisade.ps1"
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [switch]$RemoveData,
    [switch]$NoElevate
)
$ErrorActionPreference = 'Stop'
# Modules of Windows only: the module folder of a user comes first in this path, and this script runs elevated.
$env:PSModulePath = $PSHOME + '\Modules;' + [Environment]::GetFolderPath('System') + '\WindowsPowerShell\v1.0\Modules'
# A user can set these variables too, and this script starts and removes files below them: they are set to what Windows answers.
$env:SystemRoot = [Environment]::GetFolderPath('Windows')
$env:windir = $env:SystemRoot
$env:ProgramFiles = [Environment]::GetFolderPath('ProgramFiles')

function Remove-Tree {
    # Deletes a folder. A junction or a symbolic link is deleted itself, never what it points at: any user can put
    # one under %ProgramData%.
    param([string]$Path)
    if (([int][IO.File]::GetAttributes($Path) -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) { [IO.Directory]::Delete($Path, $false) }
    else { Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop }
}

function Copy-OwnProfile {
    # Copies the profiles somebody made in the profiles folder of an install, and returns their names. Palisade lists
    # the files of that folder (README, "Profiles"), so it is a place to keep them, and until 1.34.0 an update and an
    # uninstall deleted them with the folder (R-515).
    # An own profile is a .json file there that the SHA256SUMS of that install does not list, or lists with another
    # hash. A file of the same name in the new place is never replaced: the copy gets a number. A link is left out.
    # The same function is in Install-Palisade.ps1 and Uninstall-Palisade.ps1, as each runs without the other.
    param([string]$From, [string]$To)
    $dir = Join-Path $From 'profiles'
    $sums = Join-Path $From 'SHA256SUMS'
    if (-not (Test-Path -LiteralPath $dir -PathType Container) -or -not (Test-Path -LiteralPath $sums -PathType Leaf)) { return }
    if (([int][IO.File]::GetAttributes($dir) -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) { return }
    $listed = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($line in [IO.File]::ReadAllLines($sums)) {
        if ($line -match '^([0-9a-fA-F]{64}) [ *](.+)$') { $listed[($Matches[2] -replace '/', '\')] = $Matches[1] }
    }
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter '*.json' -File -Force)) {
        if (([int]$f.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
        $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
        $was = ''
        if ($listed.TryGetValue(('profiles\' + $f.Name), [ref]$was) -and $was -eq $hash) { continue }
        New-Item -ItemType Directory -Force -Path $To | Out-Null
        $name = $f.Name
        $n = 1
        $same = $false
        while (Test-Path -LiteralPath (Join-Path $To $name)) {
            if ((Get-FileHash -LiteralPath (Join-Path $To $name) -Algorithm SHA256).Hash -eq $hash) { $same = $true; break }
            $n++
            $name = $f.BaseName + '-' + $n + '.json'
        }
        if (-not $same) { Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $To $name) }
        $name
    }
}

function Get-LastFile {
    # The files deleted last: what tells the installed folder from any other, and the uninstaller Settings starts.
    return @('Palisade.ps1', 'SHA256SUMS', 'Uninstall-Palisade.ps1')
}

function Test-InstalledFolder {
    # Whether the folder may be removed: Install-Palisade.ps1 filled it, or an uninstall that could not finish left
    # no file in it but those deleted last. Never a drive or Program Files itself.
    param([string]$Path)
    $p = $Path.TrimEnd('\')
    if ($p -eq ([IO.Path]::GetPathRoot($Path)).TrimEnd('\') -or $p -eq ([string]$env:ProgramFiles).TrimEnd('\')) { return $false }
    if ((Test-Path -LiteralPath (Join-Path $Path 'Palisade.ps1')) -and (Test-Path -LiteralPath (Join-Path $Path 'SHA256SUMS'))) { return $true }
    $last = Get-LastFile
    return (@(Get-ChildItem -LiteralPath $Path -Recurse -File -Force | Where-Object { $last -notcontains $_.Name }).Count -eq 0)
}

function Remove-InstalledFolder {
    # Deletes the installed folder. $true when it is gone, $false when every file is deleted and only the folder is
    # left: Windows does not delete the current folder of a running program. A file that cannot be deleted is an
    # error, and the files deleted last are then still there, so that the uninstaller can be run again. An antivirus
    # or the search indexer holds a file for a moment, so it is tried again for some seconds.
    param([string]$Path, [int]$Tries = 5, [int]$WaitMs = 1000)
    if (([int][IO.File]::GetAttributes($Path) -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) { Remove-Tree -Path $Path; return $true }
    $last = Get-LastFile
    for ($i = 1; $true; $i++) {
        $why = 'a program writes to it.'
        try {
            foreach ($e in @(Get-ChildItem -LiteralPath $Path -Force | Where-Object { $last -notcontains $_.Name })) {
                try { Remove-Tree -Path $e.FullName } catch { $why = $_ }
            }
            if (@(Get-ChildItem -LiteralPath $Path -Recurse -File -Force | Where-Object { $last -notcontains $_.Name }).Count -eq 0) {
                foreach ($n in $last) { $f = Join-Path $Path $n; if (Test-Path -LiteralPath $f) { Remove-Tree -Path $f } }
                Remove-Tree -Path $Path
                return $true
            }
        }
        catch { $why = $_ }
        if ($i -ge $Tries) {
            if (@(Get-ChildItem -LiteralPath $Path -Recurse -File -Force).Count -eq 0) { return $false }
            throw $why
        }
        Start-Sleep -Milliseconds $WaitMs
    }
}

function Stop-Uninstall {
    param([int]$Code, [string]$Message)
    [Console]::Error.WriteLine($Message)
    exit $Code
}

# A 32-bit PowerShell on 64-bit Windows would look in the 32-bit view of the registry: start the 64-bit one.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $native = Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    if ($RemoveData) { $argList += '-RemoveData' }
    if ($NoElevate) { $argList += '-NoElevate' }
    & $native @argList
    exit $LASTEXITCODE
}

# This script may run from the installed folder, and so may the one that waits for its elevated copy: both leave it,
# or Windows would not delete it. Set-Location alone does not change the current folder of the process.
Set-Location -LiteralPath $env:SystemRoot
[Environment]::CurrentDirectory = $env:SystemRoot

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    if ($NoElevate -or -not [Environment]::UserInteractive) { Stop-Uninstall 3 'Removing Palisade needs an elevated PowerShell: run it as an administrator.' }
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'), '-NoElevate')
    if ($RemoveData) { $argList += '-RemoveData' }
    try {
        $p = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList $argList -Verb RunAs -Wait -PassThru
        exit $p.ExitCode
    }
    catch {
        Stop-Uninstall 3 'Removing Palisade needs administrator rights, and the request for them was declined.'
    }
}

# The installed folder: the one Settings > Apps names, else the default. Never the folder of this script as
# such: run from the package, it would take the package for the install.
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Palisade'
$location = ''
if (Test-Path -LiteralPath $key) { $location = [string](Get-ItemProperty -LiteralPath $key).InstallLocation }
if (-not $location) { $location = Join-Path $env:ProgramFiles 'Palisade' }
$location = [IO.Path]::GetFullPath($location)

$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Palisade'
$removed = New-Object System.Collections.Generic.List[string]
$own = @()
$left = $false
if (Test-Path -LiteralPath $location -PathType Container) {
    if (-not (Test-InstalledFolder -Path $location)) { Stop-Uninstall 1 ($location + ' is not a folder that Install-Palisade.ps1 made. Nothing was removed.') }
    # The profiles somebody made go where Palisade keeps those saved in the window, before anything is deleted
    # (R-515). With -RemoveData they are deleted with that folder, as asked.
    if (-not $RemoveData) {
        $keep = Join-Path $data 'Profiles'
        try {
            foreach ($d in @($data, $keep)) {
                if ((Test-Path -LiteralPath $d) -and ([int][IO.File]::GetAttributes($d) -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) { throw ($d + ' is a link to another place.') }
            }
            $own = @(Copy-OwnProfile -From $location -To $keep)
        }
        catch { Stop-Uninstall 1 ('Your own profiles in ' + $location + '\profiles could not be copied to ' + $keep + ': ' + $_.Exception.Message + ' Nothing was removed. Move them away, or uninstall with -RemoveData.') }
    }
    try { $left = -not (Remove-InstalledFolder -Path $location) }
    catch { Stop-Uninstall 1 ('Not every file in ' + $location + ' could be deleted (is one open?): ' + $_.Exception.Message + ' The Start menu shortcut and the entry in Settings > Apps are kept: run the uninstaller again.') }
    if ($left) { $removed.Add('the files in ' + $location) } else { $removed.Add($location) }
}
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Palisade.lnk'
if (Test-Path -LiteralPath $shortcut) {
    Remove-Item -LiteralPath $shortcut -Force
    $removed.Add('the Start menu shortcut')
}
if (Test-Path -LiteralPath $key) {
    Remove-Item -LiteralPath $key -Recurse -Force
    $removed.Add('the entry in Settings > Apps')
}
if ($RemoveData -and (Test-Path -LiteralPath $data)) {
    Remove-Tree -Path $data
    $removed.Add($data + ', the journal included')
}

if ($removed.Count -eq 0) { Write-Output 'Palisade was not installed here: nothing to remove.' }
else { Write-Output ('Removed: ' + ($removed -join '; ') + '.') }
if ($left) { Write-Output ('Left: the empty folder ' + $location + '. A program has it open, such as a Palisade window or a PowerShell prompt that is in it. Delete the folder when that program is closed.') }
if ($own.Count) { Write-Output ('Kept: your own profiles (' + ($own -join ', ') + ') in ' + $data + '\Profiles.') }
if (-not $RemoveData -and (Test-Path -LiteralPath $data)) {
    Write-Output ('Kept: ' + $data + ', with the journal that Restore needs, the reports and the logs.')
}
Write-Output 'What Palisade changed on this PC stays as it is.'
exit 0
