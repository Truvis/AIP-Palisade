<#
.SYNOPSIS
    Removes Palisade that Install-Palisade.ps1 installed.
.DESCRIPTION
    Removes the installed folder, the Start menu shortcut and the entry in Settings > Apps > Installed apps.

    What Palisade changed on this PC stays as it is: to put a change back, use Restore in Palisade's Changes
    tab, or -Restore, before uninstalling. The data folder %ProgramData%\Palisade stays too, with the journal
    that Restore needs, the reports and the logs, unless -RemoveData is given.

    Started without administrator rights, as Settings > Apps does, it asks to restart elevated (a UAC prompt).

    Exit codes: 0 removed, or nothing was installed; 1 the installed folder is not one Install-Palisade.ps1
    made (nothing is removed then); 3 not run as an administrator.
.PARAMETER RemoveData
    Also deletes %ProgramData%\Palisade, the journal included. Without the journal, the changes Palisade made
    can no longer be put back from it. The folders that runs without elevation keep under each user's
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

function Remove-Tree {
    # Deletes a folder. A junction or a symbolic link is deleted itself, never what it points at: any user can put
    # one under %ProgramData%.
    param([string]$Path)
    if (([int][IO.File]::GetAttributes($Path) -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) { [IO.Directory]::Delete($Path, $false) }
    else { Remove-Item -LiteralPath $Path -Recurse -Force }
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

$removed = New-Object System.Collections.Generic.List[string]
if (Test-Path -LiteralPath $location -PathType Container) {
    # Only a folder that Install-Palisade.ps1 filled is removed, never a drive or Program Files itself.
    $ours = (Test-Path -LiteralPath (Join-Path $location 'Palisade.ps1')) -and (Test-Path -LiteralPath (Join-Path $location 'SHA256SUMS'))
    $tooHigh = ($location.TrimEnd('\') -eq ([IO.Path]::GetPathRoot($location)).TrimEnd('\')) -or ($location.TrimEnd('\') -eq $env:ProgramFiles.TrimEnd('\'))
    if (-not $ours -or $tooHigh) { Stop-Uninstall 1 ($location + ' is not a folder that Install-Palisade.ps1 made. Nothing was removed.') }
    # This script may run from that folder: leave it before removing it.
    Set-Location -LiteralPath $env:SystemRoot
    Remove-Tree -Path $location
    $removed.Add($location)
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
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Palisade'
if ($RemoveData -and (Test-Path -LiteralPath $data)) {
    Remove-Tree -Path $data
    $removed.Add($data + ', the journal included')
}

if ($removed.Count -eq 0) { Write-Output 'Palisade was not installed here: nothing to remove.' }
else { Write-Output ('Removed: ' + ($removed -join '; ') + '.') }
if (-not $RemoveData -and (Test-Path -LiteralPath $data)) {
    Write-Output ('Kept: ' + $data + ', with the journal that Restore needs, the reports and the logs.')
}
Write-Output 'What Palisade changed on this PC stays as it is.'
exit 0
