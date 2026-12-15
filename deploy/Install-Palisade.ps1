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

    An installed copy is replaced. Palisade's data folder, %ProgramData%\Palisade (its journal, reports and
    logs), is not touched. Installing changes no setting of Windows, and Palisade itself changes nothing until
    a change is approved in it.

    Run it as an administrator, or as SYSTEM from a deployment tool. A 32-bit PowerShell on 64-bit Windows
    hands the work to the 64-bit one, so Palisade lands in the 64-bit Program Files either way.

    Exit codes: 0 installed; 1 the package lacks a file, a file does not match SHA256SUMS, or the destination
    is a folder that holds something else (nothing is installed then); 3 not run as an administrator.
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

# The destination: replaced when it holds an earlier install, refused when it holds anything else.
if (-not $Destination) { $Destination = Join-Path $env:ProgramFiles 'Palisade' }
$Destination = [IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $Destination -PathType Container) {
    $earlier = (Test-Path -LiteralPath (Join-Path $Destination 'Palisade.ps1')) -and (Test-Path -LiteralPath (Join-Path $Destination 'SHA256SUMS'))
    $empty = @(Get-ChildItem -LiteralPath $Destination -Force).Count -eq 0
    if (-not $earlier -and -not $empty) { Stop-Install 1 ($Destination + ' holds other files: choose an empty folder with -Destination. Nothing was installed.') }
    if ($earlier) { Remove-Item -LiteralPath $Destination -Recurse -Force }
}
New-Item -ItemType Directory -Force -Path $Destination | Out-Null
# Only administrators and SYSTEM may change the folder; users may read and run it. Inherited from Program Files,
# the folder would also let the account that made it change it, in its sessions that are not elevated too, and
# Palisade runs elevated. The files copied below take these rights from the folder.
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
$admins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
$inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
$none = [System.Security.AccessControl.PropagationFlags]::None
$allow = [System.Security.AccessControl.AccessControlType]::Allow
$rights = @(
    @{ Sid = 'S-1-5-32-544'; Rights = [System.Security.AccessControl.FileSystemRights]::FullControl },
    @{ Sid = 'S-1-5-18'; Rights = [System.Security.AccessControl.FileSystemRights]::FullControl },
    @{ Sid = 'S-1-5-32-545'; Rights = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute }
)
foreach ($r in $rights) {
    $sid = New-Object System.Security.Principal.SecurityIdentifier($r.Sid)
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, $r.Rights, $inherit, $none, $allow)))
}
$acl.SetOwner($admins)
Set-Acl -LiteralPath $Destination -AclObject $acl
foreach ($name in @($files | ForEach-Object { $_.Path }) + 'SHA256SUMS') {
    $to = Join-Path $Destination $name
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $to) | Out-Null
    Copy-Item -LiteralPath (Join-Path $source $name) -Destination $to -Force
    # A copy keeps the mark of a download that the ZIP may have carried.
    Unblock-File -LiteralPath $to
}
foreach ($f in $files) {
    if (-not (Test-PackageFile -Path (Join-Path $Destination $f.Path) -Entry $f)) { Stop-Install 1 ('The copy of ' + $f.Name + ' in ' + $Destination + ' does not match SHA256SUMS.') }
}

# The Start menu shortcut, for every user. Palisade asks to restart elevated when it is started without.
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$installed = Join-Path $Destination 'Palisade.ps1'
$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Palisade.lnk'
if ($NoShortcut) {
    if (Test-Path -LiteralPath $shortcut) { Remove-Item -LiteralPath $shortcut -Force }
}
else {
    $shell = New-Object -ComObject WScript.Shell
    $lnk = $shell.CreateShortcut($shortcut)
    $lnk.TargetPath = $powershell
    $lnk.Arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $installed + '"'
    $lnk.WorkingDirectory = $Destination
    $lnk.IconLocation = (Join-Path $Destination 'Palisade.ico') + ',0'
    $lnk.Description = 'Palisade: Windows security posture scanner, hardening console and change journal'
    # The console window starts minimized; the Palisade window is the one to use.
    $lnk.WindowStyle = 7
    $lnk.Save()
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
}

# Settings > Apps > Installed apps, with the uninstaller.
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Palisade'
$uninstall = '"' + $powershell + '" -NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $Destination 'Uninstall-Palisade.ps1') + '"'
$bytes = (Get-ChildItem -LiteralPath $Destination -Recurse -File | Measure-Object -Property Length -Sum).Sum
$size = [int][Math]::Ceiling($bytes / 1024)
New-Item -Path $key -Force | Out-Null
$strings = [ordered]@{
    DisplayName          = 'Palisade'
    DisplayVersion       = $version
    Publisher            = 'TRUValue Information Security'
    DisplayIcon          = (Join-Path $Destination 'Palisade.ico')
    InstallLocation      = $Destination
    InstallDate          = (Get-Date -Format 'yyyyMMdd')
    UninstallString      = $uninstall
    QuietUninstallString = $uninstall
    URLInfoAbout         = 'https://github.com/Truvis/AIP-Palisade'
    Contact              = 'truvis.thornton@truv.is'
}
foreach ($k in $strings.Keys) { New-ItemProperty -Path $key -Name $k -Value $strings[$k] -PropertyType String -Force | Out-Null }
foreach ($k in @('NoModify', 'NoRepair')) { New-ItemProperty -Path $key -Name $k -Value 1 -PropertyType DWord -Force | Out-Null }
New-ItemProperty -Path $key -Name 'EstimatedSize' -Value $size -PropertyType DWord -Force | Out-Null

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
if (-not $NoShortcut) { Write-Output '  Start menu: Palisade' }
Write-Output ('  Settings > Apps > Installed apps: Palisade ' + $version)
Write-Output ('  Start it: powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + $installed + '"')
exit 0
