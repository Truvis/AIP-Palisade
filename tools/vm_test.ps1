#Requires -Version 5.1
<#
.SYNOPSIS
    Tests Palisade on a Windows 10 VM from the test kit that tools/make_vmkit.py builds, and packs the results.
.DESCRIPTION
    Run it as an administrator inside the VM, from the unpacked kit:

        powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\vm_test.ps1

    It only reads, except where a switch says otherwise: nothing on the VM is changed by Palisade (every scan is
    -NoGui without a change source). In order:
      1. The facts of the VM: Windows release, edition, .NET Framework, Defender platform, and every Windows
         module Palisade reads, with the PowerShell editions it declares.
      2. The PowerShell 7 ZIP files of the kit, checked against their SHA-256 and unpacked beside them.
      3. A full read-only scan in Windows PowerShell 5.1 and in each PowerShell 7.
      4. Probes in each PowerShell: how each module loads by itself and after Palisade starts, the firewall
         values both ways, compatibility sessions, the system mitigations and the BITS jobs.
      5. With -Pester, the fourteen Pester suites in each PowerShell (about 40 minutes in 5.1).
    The results go to one ZIP file on the desktop; copy it back and read it with tools/compare_vm.py.
.PARAMETER Kit
    The unpacked kit; by default the folder of this script.
.PARAMETER Out
    Where the results go; by default a new folder on the desktop.
.PARAMETER Pester
    Also run the Pester suites, with the Pester module the kit carries.
.PARAMETER BitsJob
    Make a suspended BITS job of the current user for the probes to read, and remove it after: a VM with no
    BITS job cannot show whether one survives the compatibility layer. Nothing is transferred.
#>
[CmdletBinding()]
param(
    [string]$Kit = '',
    [string]$Out = '',
    [switch]$Pester,
    [switch]$BitsJob
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
# Not as the default of the parameter: Windows PowerShell 5.1 runs the defaults of an advanced script started
# with -File before it sets $PSScriptRoot, so the kit would be an empty path there.
if (-not $Kit) { $Kit = $PSScriptRoot }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Run vm_test.ps1 as an administrator: Palisade reads most settings only elevated.' }
if ($PSVersionTable.PSEdition -eq 'Core') { throw 'Run vm_test.ps1 in Windows PowerShell (powershell.exe); it starts each PowerShell 7 of the kit itself.' }
$repo = Join-Path $Kit 'repo'
$palisade = Join-Path $repo 'dist\Palisade.ps1'
if (-not (Test-Path -LiteralPath $palisade)) { throw "No Palisade in the kit: $palisade" }

$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build = [string]$cv.CurrentBuildNumber
if (-not $Out) {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $Out = Join-Path ([Environment]::GetFolderPath('Desktop')) ('palisade-vmtest-{0}-{1}-{2}' -f $env:COMPUTERNAME, $build, $stamp)
}
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$log = Join-Path $Out 'vm_test.log'
function Write-Step([string]$Text) {
    $line = '{0:HH:mm:ss} {1}' -f (Get-Date), $Text
    Write-Host $line
    Add-Content -LiteralPath $log -Value $line -Encoding UTF8
}
function Save-Json($Object, [string]$Name) {
    $json = ConvertTo-Json -InputObject $Object -Depth 6
    [IO.File]::WriteAllText((Join-Path $Out $Name), $json, (New-Object Text.UTF8Encoding($false)))
}

# The modules Palisade reads, CDXML and binary alike.
$modules = @('ConfigDefender', 'Defender', 'NetSecurity', 'ScheduledTasks', 'SmbShare', 'NetTCPIP', 'AppLocker', 'ProcessMitigations', 'BitsTransfer', 'Dism', 'Microsoft.PowerShell.LocalAccounts')

# ---- 1. Facts of the VM
Write-Step ('Facts of {0}' -f $env:COMPUTERNAME)
$net = $null
try { $net = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release } catch { }
$mp = $null
try { $s = Get-MpComputerStatus; $mp = [ordered]@{ AMProductVersion = [string]$s.AMProductVersion; AMEngineVersion = [string]$s.AMEngineVersion; AntivirusEnabled = [string]$s.AntivirusEnabled; IsTamperProtected = [string]$(if ($s.PSObject.Properties['IsTamperProtected']) { $s.IsTamperProtected } else { '(no such property)' }) } } catch { $mp = 'not read: ' + $_.Exception.Message }
$mods = @(foreach ($n in $modules) {
        $m = @(Get-Module -ListAvailable -Name $n | Sort-Object Version -Descending | Select-Object -First 1)
        if ($m.Count -eq 0) { [ordered]@{ Name = $n; Present = $false }; continue }
        # CompatiblePSEditions of the manifest; empty when the module declares none (PowerShell 7 then uses the layer).
        $editions = (@($m[0].CompatiblePSEditions) -join ',')
        [ordered]@{ Name = $n; Present = $true; Version = [string]$m[0].Version; Type = [string]$m[0].ModuleType; Path = $m[0].Path; CompatiblePSEditions = $editions }
    })
$facts = [ordered]@{
    Computer = $env:COMPUTERNAME; Caption = (Get-CimInstance Win32_OperatingSystem).Caption; EditionID = [string]$cv.EditionID
    Build = $build; Ubr = [string]$cv.UBR; ReleaseId = [string]$cv.ReleaseId; DisplayVersion = [string]$(if ($cv.PSObject.Properties['DisplayVersion']) { $cv.DisplayVersion } else { '' })
    NetFrameworkRelease = $net; WindowsPowerShell = $PSVersionTable.PSVersion.ToString(); Defender = $mp; Modules = $mods
    Kit = (Get-Content -Raw -LiteralPath (Join-Path $Kit 'kit.json') -ErrorAction SilentlyContinue)
}
Save-Json -Object $facts -Name 'facts.json'

# ---- 2. PowerShell 7 from the kit
$shells = New-Object System.Collections.Generic.List[object]
$shells.Add([pscustomobject]@{ Label = 'ps51'; Exe = (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') })
$hashFile = Join-Path $Kit 'pwsh\SHA256SUMS'
foreach ($zip in @(Get-ChildItem -LiteralPath (Join-Path $Kit 'pwsh') -Filter 'PowerShell-*-win-x64.zip' -ErrorAction SilentlyContinue | Sort-Object Name)) {
    $ver = $zip.Name -replace '^PowerShell-(.+)-win-x64\.zip$', '$1'
    $want = ''
    foreach ($l in @(Get-Content -LiteralPath $hashFile)) { if ($l -match ('^([0-9a-fA-F]{64})\s+\*?' + [regex]::Escape($zip.Name) + '$')) { $want = $Matches[1] } }
    $got = (Get-FileHash -LiteralPath $zip.FullName -Algorithm SHA256).Hash
    if (-not $want -or $got -ne $want.ToUpperInvariant()) { Write-Step ('SKIPPED PowerShell {0}: its SHA-256 does not match the kit ({1})' -f $ver, $got); continue }
    $dir = Join-Path $Kit ('pwsh\' + $ver)
    if (-not (Test-Path -LiteralPath (Join-Path $dir 'pwsh.exe'))) { Write-Step ('Unpacking PowerShell {0}' -f $ver); Expand-Archive -LiteralPath $zip.FullName -DestinationPath $dir -Force }
    $sig = Get-AuthenticodeSignature -LiteralPath (Join-Path $dir 'pwsh.exe')
    if ($sig.Status -ne 'Valid') { Write-Step ('SKIPPED PowerShell {0}: pwsh.exe signature {1}' -f $ver, $sig.Status); continue }
    $shells.Add([pscustomobject]@{ Label = ('ps' + $ver); Exe = (Join-Path $dir 'pwsh.exe') })
}
Write-Step ('PowerShells: ' + (($shells | ForEach-Object { $_.Label }) -join ', '))

function Invoke-Shell([string]$Exe, [string[]]$Arguments, [string]$LogName) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath $Exe -ArgumentList $Arguments -NoNewWindow -Wait -PassThru -RedirectStandardOutput (Join-Path $Out ($LogName + '.out.txt')) -RedirectStandardError (Join-Path $Out ($LogName + '.err.txt'))
    return [pscustomobject]@{ ExitCode = $p.ExitCode; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) }
}

# ---- Optional BITS job for the probes
$bitsName = 'PalisadeVmTest-' + [guid]::NewGuid().ToString('N')
if ($BitsJob) {
    Import-Module BitsTransfer
    $null = Start-BitsTransfer -Source 'https://go.microsoft.com/fwlink/?LinkID=2195167' -Destination (Join-Path $env:TEMP ($bitsName + '.bin')) -DisplayName $bitsName -Asynchronous -Suspended
    Write-Step ('Made the suspended BITS job ' + $bitsName)
}
try {
    # ---- 3. Read-only scans
    $runs = New-Object System.Collections.Generic.List[object]
    foreach ($sh in $shells) {
        $dir = Join-Path $Out ('scan-' + $sh.Label)
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Write-Step ('Scan in ' + $sh.Label)
        $r = Invoke-Shell $sh.Exe @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $palisade + '"'), '-NoGui', '-OutputPath', ('"' + $dir + '"'), '-ReportFormat', 'Json') ('scan-' + $sh.Label)
        Write-Step ('  exit {0} after {1} s' -f $r.ExitCode, $r.Seconds)
        $runs.Add([ordered]@{ Shell = $sh.Label; ExitCode = $r.ExitCode; Seconds = $r.Seconds })
    }
    Save-Json -Object $runs.ToArray() -Name 'scans.json'

    # ---- 4. Probes
    $probe = Join-Path $repo 'tools\vm_probe.ps1'
    foreach ($sh in $shells) {
        Write-Step ('Probes in ' + $sh.Label)
        $file = Join-Path $Out ('probe-' + $sh.Label + '.json')
        $r = Invoke-Shell $sh.Exe @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $probe + '"'), '-Palisade', ('"' + $palisade + '"'), '-Out', ('"' + $file + '"')) ('probe-' + $sh.Label)
        Write-Step ('  exit {0} after {1} s' -f $r.ExitCode, $r.Seconds)
    }

    # ---- 5. Pester
    if ($Pester) {
        $pesterBase = Join-Path $Kit 'Modules'
        foreach ($sh in $shells) {
            Write-Step ('Pester in ' + $sh.Label + ' (long)')
            $file = Join-Path $Out ('pester-' + $sh.Label + '.txt')
            $r = Invoke-Shell $sh.Exe @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + (Join-Path $repo 'tools\vm_pester.ps1') + '"'), '-Repo', ('"' + $repo + '"'), '-Modules', ('"' + $pesterBase + '"'), '-Out', ('"' + $file + '"')) ('pester-' + $sh.Label)
            Write-Step ('  exit {0} after {1} s' -f $r.ExitCode, $r.Seconds)
        }
    }
}
finally {
    if ($BitsJob) {
        foreach ($j in @(Get-BitsTransfer -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq $bitsName })) { Remove-BitsTransfer -BitsJob $j }
        Write-Step ('Removed the BITS job ' + $bitsName)
    }
}

# ---- Pack
$zipOut = $Out.TrimEnd('\') + '.zip'
Write-Step ('Packing ' + $zipOut)
Compress-Archive -Path (Join-Path $Out '*') -DestinationPath $zipOut -Force
Write-Host ''
Write-Host ('Done. Copy this file back: ' + $zipOut)
