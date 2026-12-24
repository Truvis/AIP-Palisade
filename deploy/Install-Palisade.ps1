<#
.SYNOPSIS
    Installs Palisade for every user of this PC, from the folder of this package.
.DESCRIPTION
    Checks every file of the package against SHA256SUMS, then copies the package to %ProgramFiles%\Palisade,
    where only administrators can change it, adds a Start menu shortcut for every user, and adds Palisade to
    Settings > Apps > Installed apps with its version and its uninstaller.

    A script an organization signed for the AllSigned execution policy (Set-AuthenticodeSignature) matches
    SHA256SUMS without its signature block, and only comment lines may follow the bytes that are compared:
    the installer accepts it and says who signed it.

    An installed copy is replaced once the new one is complete: the files are copied to a folder next to it and
    checked there first, so an install that fails leaves the earlier one as it was. Run from the installed folder
    itself, it checks the files and puts the permissions, the shortcut and the entry in Settings right. Palisade's
    data folder, %ProgramData%\Palisade (its journal, reports and logs), is not touched. Installing changes no setting of Windows, and Palisade itself changes nothing until
    a change is approved in it.

    Run it as an administrator, or as SYSTEM from a deployment tool. A 32-bit PowerShell on 64-bit Windows
    hands the work to the 64-bit one, so Palisade lands in the 64-bit Program Files either way.

    Exit codes: 0 installed; 1 the package lacks a file, a file does not match SHA256SUMS, or the destination
    is a folder that holds something else (nothing is installed then), or the entry in Settings could not be
    written (the message then says that the files are in place); 3 not run as an administrator. A shortcut that
    could not be made is a warning: Palisade is installed without it.
.PARAMETER Destination
    The folder to install to; %ProgramFiles%\Palisade by default. Another folder must be one that only
    administrators can change, because Palisade runs elevated.
.PARAMETER NoShortcut
    Adds no Start menu shortcut, and removes the one an earlier install added.
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-Palisade.ps1
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$Destination = '',
    [switch]$NoShortcut
)
$ErrorActionPreference = 'Stop'
# Modules of Windows only: the module folder of a user comes first in this path, and this script runs elevated.
$env:PSModulePath = $PSHOME + '\Modules;' + [Environment]::GetFolderPath('System') + '\WindowsPowerShell\v1.0\Modules'
# A user can set these variables too, and this script starts and installs files below them: they are set to what Windows answers.
$env:SystemRoot = [Environment]::GetFolderPath('Windows')
$env:windir = $env:SystemRoot
$env:ProgramFiles = [Environment]::GetFolderPath('ProgramFiles')

function Stop-Install {
    param([int]$Code, [string]$Message)
    [Console]::Error.WriteLine($Message)
    exit $Code
}

function Get-UnsignedHash {
    # The SHA-256 of a PowerShell script without the signature block that Set-AuthenticodeSignature appends to
    # the file as it was: CR LF, the begin line, lines of "# " and Base64, and the end line. Empty when the file
    # has no such block, or when anything but those comment lines follows the bytes that are hashed.
    param([string]$Path)
    $b = [IO.File]::ReadAllBytes($Path)
    $t = [Text.Encoding]::ASCII.GetString($b)
    $sig = '# SIG' + ' # '
    $k = $t.LastIndexOf("`r`n" + $sig + "Begin signature block`r`n", [StringComparison]::Ordinal)
    if ($k -lt 0) { return '' }
    if ($t.Substring($k + 2) -cnotmatch ('\A' + $sig + 'Begin signature block\r\n(?:# [A-Za-z0-9+/=]+\r\n)+' + $sig + 'End signature block(?:\r\n)?\z')) { return '' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($b, 0, $k))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Test-PackageFile {
    # 'file' when the file has the hash SHA256SUMS gives, 'signed' when a script has it without its signature
    # block, and an empty text otherwise.
    param([string]$Path, $Entry)
    $got = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($got -eq $Entry.Hash) { return 'file' }
    if ($Entry.Name -like '*.ps1' -and (Get-UnsignedHash -Path $Path) -eq $Entry.Hash) { return 'signed' }
    return ''
}

function Test-LinkedFolder {
    # A junction or a symbolic link: its files are somewhere else, and so are the permissions set on it.
    param([string]$Path)
    return (([int][IO.File]::GetAttributes($Path) -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)
}

function New-InstallAcl {
    # Only administrators and SYSTEM may change the folder; users may read and run it. Inherited from Program Files,
    # the folder would also let the account that made it change it, in its sessions that are not elevated too, and
    # Palisade runs elevated. The files copied into it take these rights from the folder.
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $none = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $rights = @(
        @{ Sid = 'S-1-5-32-544'; Rights = $full }, @{ Sid = 'S-1-5-18'; Rights = $full },
        @{ Sid = 'S-1-5-32-545'; Rights = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute }
    )
    foreach ($r in $rights) {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($r.Sid)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $r.Rights, $inherit, $none, $allow)))
    }
    $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    return $acl
}

function Copy-Package {
    # Copies the files SHA256SUMS lists, and SHA256SUMS, and checks every copy against its hash.
    param([string]$From, [string]$To, [object[]]$Files)
    foreach ($name in @($Files | ForEach-Object { $_.Path }) + 'SHA256SUMS') {
        $target = Join-Path $To $name
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
        Copy-Item -LiteralPath (Join-Path $From $name) -Destination $target -Force
        # A copy keeps the mark of a download that the ZIP may have carried.
        Unblock-File -LiteralPath $target
    }
    foreach ($f in $Files) {
        if (-not (Test-PackageFile -Path (Join-Path $To $f.Path) -Entry $f)) { throw ('the copy of ' + $f.Name + ' does not match SHA256SUMS.') }
    }
}

function Move-Folder {
    # Renames a folder. An antivirus or the search indexer holds a new file open for a moment, and Windows does not
    # rename a folder with an open file in it, so it is tried again for some seconds.
    param([string]$From, [string]$To, [int]$Tries = 8, [int]$WaitMs = 1000)
    for ($i = 1; $true; $i++) {
        try { [IO.Directory]::Move($From, $To); return }
        catch {
            if ($i -ge $Tries -or -not (Test-Path -LiteralPath $From -PathType Container)) { throw }
            Start-Sleep -Milliseconds $WaitMs
        }
    }
}

function Switch-InstallFolder {
    # Puts the finished copy where the install belongs. The earlier one is moved out of the way first and put back
    # when the new one cannot take its place; it is deleted last.
    param([string]$Stage, [string]$Destination, [string]$Aside)
    $had = Test-Path -LiteralPath $Destination -PathType Container
    if ($had) { Move-Folder -From $Destination -To $Aside }
    try { Move-Folder -From $Stage -To $Destination }
    catch {
        $why = $_.Exception.Message
        if ($had) {
            try { Move-Folder -From $Aside -To $Destination }
            catch { throw ($why + ' The earlier install could not be put back either: it is in ' + $Aside + '. Rename that folder to ' + $Destination + '.') }
        }
        throw
    }
    if ($had) {
        try { Remove-Item -LiteralPath $Aside -Recurse -Force -ErrorAction Stop }
        catch { Write-Warning ('The earlier install could not be deleted; remove ' + $Aside + ' by hand: ' + $_.Exception.Message) }
    }
}

function Get-InstallDate {
    # Today as Settings > Apps and every other installer write it: yyyyMMdd in the Gregorian calendar. Get-Date
    # -Format takes the calendar of the user's region, which is another one in Thailand, Saudi Arabia and Iran.
    return [DateTime]::Now.ToString('yyyyMMdd', [Globalization.CultureInfo]::InvariantCulture)
}

function Set-StartShortcut {
    # Makes the Start menu shortcut, or removes it (-Remove). Returns why it could not, or an empty text: the files
    # and the entry in Settings are in place by then, and Palisade starts without a shortcut too.
    param([string]$Path, [string]$PowerShell, [string]$Destination, [switch]$Remove)
    try {
        if ($Remove) {
            if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force -ErrorAction Stop }
            return ''
        }
        $shell = New-Object -ComObject WScript.Shell
        $lnk = $shell.CreateShortcut($Path)
        $lnk.TargetPath = $PowerShell
        $lnk.Arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $Destination 'Palisade.ps1') + '"'
        # Not the installed folder: Windows does not rename or delete the current folder of a running program, so an
        # open Palisade kept an update and the uninstaller from replacing or removing it.
        $lnk.WorkingDirectory = [Environment]::GetFolderPath('System')
        $lnk.IconLocation = (Join-Path $Destination 'Palisade.ico') + ',0'
        $lnk.Description = 'Palisade: Windows security posture scanner, hardening console and change journal'
        # The console window starts minimized; the Palisade window is the one to use.
        $lnk.WindowStyle = 7
        [void]$lnk.Save()
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
        return ''
    }
    catch { return $_.Exception.Message }
}

# A 32-bit PowerShell on 64-bit Windows would install under Program Files (x86) and register in the 32-bit
# view of the registry: start the 64-bit Windows PowerShell with the same parameters instead.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $native = Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    if ($Destination) { $argList += @('-Destination', $Destination) }
    if ($NoShortcut) { $argList += '-NoShortcut' }
    & $native @argList
    exit $LASTEXITCODE
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Stop-Install 3 'Installing Palisade needs an elevated PowerShell: run it as an administrator.'
}

# Every file the package lists, checked against its hash before anything is copied.
$source = $PSScriptRoot
$sumsPath = Join-Path $source 'SHA256SUMS'
if (-not (Test-Path -LiteralPath $sumsPath -PathType Leaf)) { Stop-Install 1 ('SHA256SUMS is missing from ' + $source + '.') }
$files = New-Object System.Collections.Generic.List[object]
foreach ($line in [IO.File]::ReadAllLines($sumsPath)) {
    if (-not $line.Trim()) { continue }
    if ($line -notmatch '^([0-9a-fA-F]{64}) [ *](.+)$') { Stop-Install 1 ('SHA256SUMS has a line that is not a hash and a file name: ' + $line) }
    $hash = $Matches[1].ToLowerInvariant()
    $name = $Matches[2]
    # A name may not leave the package folder.
    if ($name -match '(^|[\\/])\.\.([\\/]|$)' -or $name -match '^[\\/]' -or $name.Contains(':')) {
        Stop-Install 1 ('SHA256SUMS names a file outside the package: ' + $name)
    }
    $files.Add([pscustomobject]@{ Name = $name; Hash = $hash; Path = ($name -replace '/', '\') })
}
foreach ($need in @('Palisade.ps1', 'Uninstall-Palisade.ps1', 'Palisade.ico')) {
    if (@($files | Where-Object { $_.Name -eq $need }).Count -eq 0) { Stop-Install 1 ('SHA256SUMS does not list ' + $need + '.') }
}
$signed = New-Object System.Collections.Generic.List[object]
foreach ($f in $files) {
    $path = Join-Path $source $f.Path
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Stop-Install 1 ('The package lacks ' + $f.Name + '. Nothing was installed.') }
    $how = Test-PackageFile -Path $path -Entry $f
    if (-not $how) { Stop-Install 1 ($f.Name + ' does not match SHA256SUMS: the package was changed or damaged. Nothing was installed.') }
    if ($how -eq 'signed') { $signed.Add($f) }
}
$scriptHash = ($files | Where-Object { $_.Name -eq 'Palisade.ps1' }).Hash
$text = [IO.File]::ReadAllText((Join-Path $source 'Palisade.ps1'))
$m = [regex]::Match($text, '\$script:PlVersion = ''([0-9]+(?:\.[0-9]+)+)''')
if (-not $m.Success) { Stop-Install 1 'Palisade.ps1 does not say its version.' }
$version = $m.Groups[1].Value

# The destination: replaced when it holds an earlier install, refused when it holds anything else or is a link.
if (-not $Destination) { $Destination = Join-Path $env:ProgramFiles 'Palisade' }
# A relative folder is one of this PowerShell session. .NET would take it from the folder the process started in.
$Destination = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination))
$inPlace = [string]::Equals($Destination.TrimEnd('\'), ([IO.Path]::GetFullPath($source)).TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)
$earlier = $false
if (Test-Path -LiteralPath $Destination -PathType Container) {
    if (Test-LinkedFolder -Path $Destination) { Stop-Install 1 ($Destination + ' is a link to another folder: choose a folder of its own with -Destination. Nothing was installed.') }
    $earlier = (Test-Path -LiteralPath (Join-Path $Destination 'Palisade.ps1')) -and (Test-Path -LiteralPath (Join-Path $Destination 'SHA256SUMS'))
    $empty = @(Get-ChildItem -LiteralPath $Destination -Force).Count -eq 0
    if (-not $earlier -and -not $empty) { Stop-Install 1 ($Destination + ' holds other files: choose an empty folder with -Destination. Nothing was installed.') }
}
if ($inPlace) {
    # Run from the installed folder: its files were checked above. Until 1.32.0 this deleted them, the source of
    # the copy with them.
    Set-Acl -LiteralPath $Destination -AclObject (New-InstallAcl)
}
else {
    $stage = $Destination.TrimEnd('\') + '.new-' + [guid]::NewGuid().ToString('N')
    $before = $Destination.TrimEnd('\') + '.old-' + [guid]::NewGuid().ToString('N')
    try {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $stage) | Out-Null
        # Created with its permissions, so nobody can put a file in it before it has them.
        if ([string]$PSVersionTable.PSEdition -eq 'Core') { [IO.FileSystemAclExtensions]::Create((New-Object IO.DirectoryInfo($stage)), (New-InstallAcl)) }
        else { [void][IO.Directory]::CreateDirectory($stage, (New-InstallAcl)) }
        Copy-Package -From $source -To $stage -Files $files
    }
    catch {
        if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
        Stop-Install 1 ('The files could not be copied to ' + $stage + ': ' + $_.Exception.Message + ' Nothing was installed, and an earlier install is as it was.')
    }
    try { Switch-InstallFolder -Stage $stage -Destination $Destination -Aside $before }
    catch {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
        Stop-Install 1 ($Destination + ' could not be replaced (is Palisade, a file or a prompt open in it?): ' + $_.Exception.Message + ' Nothing was installed.')
    }
}

$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$installed = Join-Path $Destination 'Palisade.ps1'

# Settings > Apps > Installed apps, with the uninstaller. Before the shortcut: without this entry nobody could
# remove what is installed from Settings, and a management tool would not see it.
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Palisade'
$uninstall = '"' + $powershell + '" -NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $Destination 'Uninstall-Palisade.ps1') + '"'
$bytes = (Get-ChildItem -LiteralPath $Destination -Recurse -File | Measure-Object -Property Length -Sum).Sum
$size = [int][Math]::Ceiling($bytes / 1024)
$strings = [ordered]@{
    DisplayName          = 'Palisade'
    DisplayVersion       = $version
    Publisher            = 'TRUValue Information Security'
    DisplayIcon          = (Join-Path $Destination 'Palisade.ico')
    InstallLocation      = $Destination
    InstallDate          = (Get-InstallDate)
    UninstallString      = $uninstall
    QuietUninstallString = $uninstall
    URLInfoAbout         = 'https://github.com/Truvis/AIP-Palisade'
    Contact              = 'truvis.thornton@truv.is'
}
try {
    New-Item -Path $key -Force | Out-Null
    foreach ($k in $strings.Keys) { New-ItemProperty -Path $key -Name $k -Value $strings[$k] -PropertyType String -Force | Out-Null }
    foreach ($k in @('NoModify', 'NoRepair')) { New-ItemProperty -Path $key -Name $k -Value 1 -PropertyType DWord -Force | Out-Null }
    New-ItemProperty -Path $key -Name 'EstimatedSize' -Value $size -PropertyType DWord -Force | Out-Null
}
catch { Stop-Install 1 ('Palisade ' + $version + ' is in ' + $Destination + ', but its entry in Settings > Apps could not be written: ' + $_.Exception.Message + ' Run the installer again.') }

# The Start menu shortcut, for every user. Palisade asks to restart elevated when it is started without.
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Palisade.lnk'
$noLink = Set-StartShortcut -Path $shortcut -PowerShell $powershell -Destination $Destination -Remove:$NoShortcut

Write-Output ('Palisade ' + $version + ' installed in ' + $Destination)
$without = ''
if (@($signed | Where-Object { $_.Name -eq 'Palisade.ps1' }).Count) { $without = ' without its signature block' }
Write-Output ('  Palisade.ps1 SHA-256' + $without + ' ' + $scriptHash + ': compare it with the release notes.')
foreach ($f in $signed) {
    $s = Get-AuthenticodeSignature -LiteralPath (Join-Path $Destination $f.Path)
    $who = 'no signer'
    if ($s.SignerCertificate) { $who = $s.SignerCertificate.Subject }
    Write-Output ('  ' + $f.Name + ' is signed by ' + $who + ': ' + $s.Status + '. Without the signature it matches SHA256SUMS.')
    if ([string]$s.Status -ne 'Valid') { Write-Warning ($f.Name + ': Windows does not trust this signature here (' + $s.Status + '). Where the execution policy is AllSigned, PowerShell will not run the file until the signer is trusted.') }
}
if ($noLink) { Write-Warning ('The Start menu shortcut ' + $shortcut + ' could not be made or removed: ' + $noLink + ' Palisade is installed all the same.') }
elseif (-not $NoShortcut) { Write-Output '  Start menu: Palisade' }
Write-Output ('  Settings > Apps > Installed apps: Palisade ' + $version)
Write-Output ('  Start it: powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + $installed + '"')
exit 0
