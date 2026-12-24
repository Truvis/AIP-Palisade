<#
.SYNOPSIS
    What .github/workflows/windows.yml tests on a Windows machine of GitHub beside the Pester suites.
.DESCRIPTION
    Installs and removes Palisade, puts links in the place of folders of Windows and moves a Startup folder, so it
    runs only on a machine of GitHub Actions, which is thrown away afterwards. In the PowerShell that runs it:

      Scan     a full read-only scan with the version before the change, with this one, and with the one before
               again: the first scan of a machine reads everything from the disk, so only the last two are compared
               in time, and an answer that differs between the two scans of one version is not the change's doing.
               Fails when a scan does not end well, when a report is missing, or when a check that had an answer now
               ends in an error. The checks and findings that changed are listed.
      Links    the data folder as a link to somebody else's folder, its permissions, and a Startup folder that is a
               link to System32.
      Report   a report in the data folder, which a standard user, who stands for a browser, may read once it is
               opened and not before, and the next start, which closes the folder again.
      Install  the version before, this one over it, this one from its installed folder, an upgrade while a file is
               open, a destination that is a link, a shortcut that cannot be made, a variable of the user that names
               another Program Files, and the uninstaller: alone, while a file of the install is open, and while a
               program runs in its folder.
      Suites   every Pester suite but Combinations, which asks nothing of Windows. Only with -StandardUser: the jobs
               of the workflow run them all as an administrator. -Suite and -Except take a part of them, so the
               parts can run at the same time (1.35.1).
.PARAMETER Part
    Scan, Links, Report, Install or Suites.
.PARAMETER Now
    The folder tools/make_package.py wrote the package of this version to.
.PARAMETER Before
    The same for the version to compare with. Not needed for Links and Report.
.PARAMETER Work
    A folder for the results; it is made. With -StandardUser it also holds the copies that user runs, so it is one
    outside the folders of the administrator.
.PARAMETER StandardUser
    Run the part, Scan or Suites, as a standard user made for it. Somebody else is signed in at the console then, so
    the scan meets keys and files this user may not read.
.PARAMETER UserShell
    With -StandardUser, the PowerShell to run the part in, powershell or pwsh.
.PARAMETER Suite
    With -Part Suites, only these suites, as tools/vm_pester.ps1 takes them.
.PARAMETER Except
    With -Part Suites, every suite but these and Combinations.
#>
param(
    [Parameter(Mandatory = $true)][ValidateSet('Scan', 'Links', 'Report', 'Install', 'Suites')][string]$Part,
    [string]$Now = '',
    [string]$Before = '',
    [Parameter(Mandatory = $true)][string]$Work,
    [switch]$StandardUser,
    [ValidateSet('powershell', 'pwsh')][string]$UserShell = 'powershell',
    [string]$Suite = '',
    [string]$Except = ''
)
$ErrorActionPreference = 'Stop'
if (($Suite -or $Except) -and $Part -ne 'Suites') { throw '-Suite and -Except go with -Part Suites.' }
if ($Suite -and $Except) { throw 'Give -Suite or -Except, not both.' }
if ($StandardUser -ne ($Part -eq 'Suites') -and $Part -ne 'Scan') { throw '-Part Suites goes with -StandardUser, and -StandardUser with Scan or Suites.' }
# Started by this script as the standard user: the variables of the administrator who started it may have come along.
$script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($StandardUser -and -not $script:IsAdmin) {
    $own = [Environment]::GetFolderPath('UserProfile')
    $env:USERPROFILE = $own; $env:HOMEPATH = $own.Substring(2); $env:USERNAME = [Environment]::UserName
    $env:APPDATA = [Environment]::GetFolderPath('ApplicationData'); $env:LOCALAPPDATA = [Environment]::GetFolderPath('LocalApplicationData')
    $env:TEMP = Join-Path $env:LOCALAPPDATA 'Temp'; $env:TMP = $env:TEMP
    New-Item -ItemType Directory -Path $env:TEMP -Force | Out-Null
    $env:GITHUB_ACTIONS = 'true'; $env:GITHUB_STEP_SUMMARY = Join-Path $Work 'summary.txt'
}
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'This script installs and removes Palisade and changes folders of Windows. It runs only on GitHub Actions.' }

$script:Failed = 0
$script:Lines = New-Object System.Collections.Generic.List[string]
$script:Shell = (Get-Process -Id $PID).Path
New-Item -ItemType Directory -Path $Work -Force | Out-Null

function Add-Line {
    # One line of the log, and of the summary GitHub shows with the run.
    param([string]$Text)
    Write-Host $Text
    $script:Lines.Add($Text)
}

function Test-That {
    # Notes whether something holds. The next checks run in any case.
    param([string]$What, [bool]$Holds, [string]$Seen = '')
    if ($Holds) { Add-Line ('- passed: ' + $What); return }
    $script:Failed++
    Add-Line ('- **FAILED**: ' + $What + ' ' + $Seen)
    Write-Host ('::error title=' + $Part + '::' + (($What + ' ' + $Seen) -replace '%', '%25' -replace "`r", '' -replace "`n", '%0A'))
}

function Invoke-Script {
    # Runs a script in a process of its own, as a person does, and returns its exit code and what it wrote.
    param([string]$File, [string[]]$Arguments = @(), [string]$Folder = '')
    $n = [guid]::NewGuid().ToString('N')
    $out = Join-Path $Work ($n + '.out.txt'); $err = Join-Path $Work ($n + '.err.txt')
    $list = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $File + '"')) + $Arguments
    if (-not $Folder) { $Folder = $Work }
    $p = Start-Process -FilePath $script:Shell -ArgumentList $list -WorkingDirectory $Folder -Wait -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError $err
    $text = ([IO.File]::ReadAllText($out) + [IO.File]::ReadAllText($err)).Trim()
    Write-Host ('::group::exit ' + $p.ExitCode + ' ' + (Split-Path -Leaf $File) + ' ' + ($Arguments -join ' '))
    Write-Host $text
    Write-Host '::endgroup::'
    return [pscustomobject]@{ Code = $p.ExitCode; Text = $text }
}

function Get-PackageFolder {
    # The one folder make_package.py made in a folder.
    param([string]$Path)
    $d = @(Get-ChildItem -LiteralPath $Path -Directory)
    if ($d.Count -ne 1) { throw ($Path + ' does not hold one package.') }
    return $d[0].FullName
}

function Get-Writer {
    # Who may change a file or folder, beside SYSTEM, Administrators and TrustedInstaller.
    param([string]$Path)
    $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    # Write data, append, write attributes, delete, delete children, change permissions, take ownership, generic write and all.
    $mask = 0x2 -bor 0x4 -bor 0x10 -bor 0x100 -bor 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    foreach ($item in @(Get-Item -LiteralPath $Path -Force) + @(Get-ChildItem -LiteralPath $Path -Recurse -Force)) {
        $acl = Get-Acl -LiteralPath $item.FullName
        foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ([string]$r.AccessControlType -ne 'Allow' -or $trusted -contains $r.IdentityReference.Value) { continue }
            # Only for what is made below it later, not for the folder itself.
            if (([int]$r.PropagationFlags -band [int][Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
            if (([long]$r.FileSystemRights -band $mask) -ne 0) { '{0} may change {1} ({2})' -f $r.IdentityReference.Value, $item.FullName, $r.FileSystemRights }
        }
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($trusted -notcontains $owner) { '{0} owns {1}' -f $owner, $item.FullName }
    }
}

function Test-Link {
    param([string]$Path)
    return (([int][IO.File]::GetAttributes($Path) -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Read-ScanLog {
    # The lines of the logs of today, from both places: an elevated scan writes to ProgramData, another one to the profile.
    foreach ($d in @($env:ProgramData, $env:LOCALAPPDATA)) {
        if (-not $d) { continue }
        foreach ($f in @(Get-ChildItem -Path (Join-Path $d 'Palisade\Logs\palisade-*.log') -ErrorAction SilentlyContinue | Sort-Object -Property Name)) { [IO.File]::ReadAllLines($f.FullName) }
    }
}

function Get-PartTimes {
    # How many seconds each part of the inventory took, and each hiding place that took two or more, by its log.
    param([string[]]$Lines)
    $times = [ordered]@{}
    foreach ($l in @($Lines)) {
        if ($l -match '\] Inventory (\w+): done in ([\d.,]+)s$' -or $l -match '\] Hiding places, ([^:]+): ([\d.,]+)s$') {
            $times[$Matches[1]] = [double]::Parse($Matches[2].Replace(',', '.'), [Globalization.CultureInfo]::InvariantCulture)
        }
    }
    return $times
}

function Invoke-Scan {
    # A full scan with one version; returns its JSON report, how many seconds it took, and how long its parts took.
    param([string]$Package, [string]$Out)
    New-Item -ItemType Directory -Path $Out -Force | Out-Null
    $had = @(Read-ScanLog).Count
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-Script -File (Join-Path $Package 'Palisade.ps1') -Arguments @('-NoGui', '-ReportFormat', 'Html,Markdown,Text,Csv,Json', '-OutputPath', ('"' + $Out + '"'))
    $seconds = [int]$sw.Elapsed.TotalSeconds
    $parts = Get-PartTimes -Lines @(Read-ScanLog | Select-Object -Skip $had)
    $name = Split-Path -Leaf $Package
    Test-That ('the scan of {0} ends with exit code 0 ({1} s)' -f $name, $seconds) ($r.Code -eq 0) ('exit code ' + $r.Code)
    $have = @(Get-ChildItem -LiteralPath $Out -File | Where-Object { $_.Length -gt 0 } | ForEach-Object { $_.Extension })
    $lack = @(@('.html', '.md', '.txt', '.csv', '.json') | Where-Object { $have -notcontains $_ })
    Test-That ($name + ' writes its report in all five formats') ($lack.Count -eq 0) ('missing: ' + ($lack -join ', '))
    $json = @(Get-ChildItem -LiteralPath $Out -File -Filter '*.json')
    if ($json.Count -eq 0) { return $null }
    return [pscustomobject]@{ Report = (ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($json[0].FullName))); Seconds = $seconds; Parts = $parts }
}

function Compare-Scan {
    # What is in one report and not in the other: the checks with another answer, and the findings by check and item.
    param([object]$Was, [object]$Is)
    $old = @{}; foreach ($r in @($Was.results)) { $old[[string]$r.Id] = $r }
    foreach ($r in @($Is.results)) {
        $o = $old[[string]$r.Id]
        if ($null -eq $o -or [string]$o.Status -ceq [string]$r.Status) { continue }
        [pscustomobject]@{ Key = [string]$r.Id; What = 'check'; Broke = ([string]$r.Status -eq 'Error'); Text = ('{0} was {1} and is {2}: {3} {4}' -f $r.Id, $o.Status, $r.Status, $r.Current, $r.Detail) }
    }
    $key = { param($i) '{0} | {1} | {2} | {3}' -f ($i.Findings -join ' '), $i.Kind, $i.Name, $i.Location }
    $a = @(@($Was.inventory) | Where-Object { @($_.Findings).Count -gt 0 } | ForEach-Object { & $key $_ })
    $b = @(@($Is.inventory) | Where-Object { @($_.Findings).Count -gt 0 } | ForEach-Object { & $key $_ })
    foreach ($x in $b) { if ($a -notcontains $x) { [pscustomobject]@{ Key = $x; What = 'finding'; Broke = $false; Text = ('new finding: ' + $x) } } }
    foreach ($x in $a) { if ($b -notcontains $x) { [pscustomobject]@{ Key = $x; What = 'finding'; Broke = $false; Text = ('no longer a finding: ' + $x) } } }
}

function Test-Scan {
    $old = Get-PackageFolder $Before
    $first = Invoke-Scan -Package $old -Out (Join-Path $Work 'before')
    $is = Invoke-Scan -Package (Get-PackageFolder $Now) -Out (Join-Path $Work 'now')
    $again = Invoke-Scan -Package $old -Out (Join-Path $Work 'again')
    if ($null -eq $first -or $null -eq $is -or $null -eq $again) { return }
    $checks = @((ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path (Split-Path -Parent $PSScriptRoot) 'gen/catalog.json')))).checks).Count
    Test-That ('the report answers all {0} checks' -f $checks) (@($is.Report.results).Count -eq $checks) ('it has ' + @($is.Report.results).Count)
    Test-That ('the inventory was read, {0} items' -f @($is.Report.inventory).Count) (@($is.Report.inventory).Count -gt 50)
    if ($StandardUser) { Test-That 'the scan ran without elevation' (-not [bool]$is.Report.elevated) }
    else { Test-That 'the scan ran elevated' ([bool]$is.Report.elevated) }
    # What changed against both scans of the version before; what those two disagree about is the machine's doing.
    $noise = @(Compare-Scan -Was $first.Report -Is $again.Report | ForEach-Object { $_.Key })
    $all = @(Compare-Scan -Was $again.Report -Is $is.Report)
    $changed = @($all | Where-Object { $noise -notcontains $_.Key })
    # An error counts however much the check varies otherwise, unless the version before had one too.
    $fresh = @(Compare-Scan -Was $first.Report -Is $is.Report | Where-Object { $_.Broke } | ForEach-Object { $_.Key })
    $broke = @($all | Where-Object { $_.Broke -and $fresh -contains $_.Key } | ForEach-Object { $_.Text })
    Test-That 'no check that had an answer now ends in an error' ($broke.Count -eq 0) ($broke -join "`n")
    Add-Line ''
    Add-Line ('Scan time: {0} s before, {1} s now. Status: {2}.' -f $again.Seconds, $is.Seconds, (@($is.Report.results | Group-Object -Property Status | Sort-Object -Property Name | ForEach-Object { $_.Name + ' ' + $_.Count }) -join ', '))
    Add-Line ('Seconds for each part, before and now: ' + (@(foreach ($k in $is.Parts.Keys) { $was = '-'; if ($again.Parts.Contains($k)) { $was = '{0:N1}' -f $again.Parts[$k] }; '{0} {1} and {2:N1}' -f $k, $was, $is.Parts[$k] }) -join '; '))
    foreach ($r in @($is.Report.results | Where-Object { [string]$_.Status -eq 'Error' })) { Add-Line ('- error in {0}: {1}' -f $r.Id, (([string]$r.Detail) -replace '[\r\n]+', ' ')) }
    if ($changed.Count -eq 0) { Add-Line 'Every check and every finding is the same as before the change.' }
    foreach ($c in $changed) { Add-Line ('- changed: ' + ($c.Text -replace '[\r\n]+', ' ')) }
    if ($noise.Count) { Add-Line ('Left out, because two scans of the version before disagree too: ' + ($noise -join '; ')) }
}

function Test-Suites {
    $which = if ($Suite) { @('-Suite', $Suite) } else { @('-Except', ((@('Combinations') + @($Except -split ',' | Where-Object { $_ })) -join ',')) }
    $r = Invoke-Script -File (Join-Path $PSScriptRoot 'vm_pester.ps1') -Arguments (@('-Repo', ('"' + (Split-Path -Parent $PSScriptRoot) + '"'), '-Out', ('"' + (Join-Path $Work 'pester.txt') + '"')) + $which)
    Test-That 'the suites pass' ($r.Code -eq 0) ('exit code ' + $r.Code)
}

function New-StandardUser {
    # Makes a standard user with a password nobody has to know, and returns its name, SID and credential.
    $b = New-Object byte[] 24
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($b) } finally { $rng.Dispose() }
    $password = ConvertTo-SecureString -String ([Convert]::ToBase64String($b) + 'aA1!') -AsPlainText -Force
    $name = 'standard' + (Get-Random -Maximum 100000)
    $u = New-LocalUser -Name $name -Password $password
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $name
    return [pscustomobject]@{ Name = $name; Sid = [string]$u.SID.Value; Credential = (New-Object Management.Automation.PSCredential(($env:COMPUTERNAME + '\' + $name), $password)) }
}

function Start-AsStandardUser {
    # Makes a standard user and runs this part as that user, from copies the user can read.
    foreach ($x in @(@($Before, 'before'), @($Now, 'now'))) { if ($x[0]) { Copy-Item -LiteralPath $x[0] -Destination (Join-Path $Work $x[1]) -Recurse } }
    $repo = Join-Path $Work 'repo'
    Copy-Item -LiteralPath (Split-Path -Parent $PSScriptRoot) -Destination $repo -Recurse
    $user = New-StandardUser
    $name = $user.Name
    & "$env:SystemRoot\System32\icacls.exe" $Work /grant ($name + ':(OI)(CI)M') /T /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw ('icacls ended with ' + $LASTEXITCODE) }
    $list = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}\tools\ci_windows.ps1" -Part {1} -StandardUser -Work "{2}"' -f $repo, $Part, $Work
    if ($Part -eq 'Scan') { $list += ' -Before "{0}\before" -Now "{0}\now"' -f $Work }
    if ($Suite) { $list += ' -Suite "{0}"' -f $Suite }
    if ($Except) { $list += ' -Except "{0}"' -f $Except }
    $out = Join-Path $Work 'user.out.txt'; $err = Join-Path $Work 'user.err.txt'
    $p = Start-Process -FilePath (Get-Command -Name $UserShell -CommandType Application | Select-Object -First 1).Source -ArgumentList $list -WorkingDirectory $Work -PassThru -LoadUserProfile -RedirectStandardOutput $out -RedirectStandardError $err -Credential $user.Credential
    $null = $p.Handle
    $p.WaitForExit()
    Write-Host ([IO.File]::ReadAllText($out) + [IO.File]::ReadAllText($err))
    $said = Join-Path $Work 'summary.txt'
    if (Test-Path -LiteralPath $said) { $script:Lines.Add([IO.File]::ReadAllText($said)) }
    Test-That ('the part ends well as the standard user ' + $name) ($p.ExitCode -eq 0) ('exit code ' + $p.ExitCode)
}

function Test-Links {
    $palisade = Join-Path (Get-PackageFolder $Now) 'Palisade.ps1'
    $data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Palisade'
    $scan = @('-NoGui', '-ReportSection', 'ACCT', '-ReportFormat', 'Json')

    # The data folder as a junction to a folder of somebody else, with a journal in it.
    if (Test-Path -LiteralPath $data) { Remove-Item -LiteralPath $data -Recurse -Force }
    $theirs = Join-Path $Work 'theirs'
    New-Item -ItemType Directory -Path $theirs -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $theirs 'changes.jsonl'), 'theirs')
    New-Item -ItemType Junction -Path $data -Target $theirs | Out-Null
    $r = Invoke-Script -File $palisade -Arguments $scan
    Test-That 'a scan runs where the data folder was a link' ($r.Code -eq 0) ('exit code ' + $r.Code)
    Test-That 'the data folder is a folder of its own now' ((Test-Path -LiteralPath $data) -and -not (Test-Link $data))
    Test-That 'the link was moved aside' (@(Get-ChildItem -LiteralPath (Split-Path -Parent $data) -Force | Where-Object { $_.Name -like 'Palisade.untrusted-*' }).Count -eq 1)
    $in = @(Get-ChildItem -LiteralPath $theirs -Recurse -Force)
    Test-That 'nothing was written through the link' ($in.Count -eq 1 -and [IO.File]::ReadAllText((Join-Path $theirs 'changes.jsonl')) -eq 'theirs') ($in.Name -join ', ')
    $w = @(Get-Writer -Path $data)
    Test-That 'only administrators can change the data folder' ($w.Count -eq 0) ($w -join "`n")
    Test-That 'the data folder inherits nothing' ((Get-Acl -LiteralPath $data).AreAccessRulesProtected)
    # Used again as it is: a folder Palisade made is not moved aside by the next run.
    $r = Invoke-Script -File $palisade -Arguments $scan
    Test-That 'the next scan keeps its data folder' ($r.Code -eq 0 -and @(Get-ChildItem -LiteralPath (Split-Path -Parent $data) -Force | Where-Object { $_.Name -like 'Palisade.untrusted-*' }).Count -eq 1)

    # A Startup folder that is a junction to System32. The functions are loaded, nothing is moved.
    . $palisade -EngineOnly
    Initialize-PlState
    $startup = [Environment]::GetFolderPath('Startup')
    New-Item -ItemType Directory -Path $startup -Force | Out-Null
    $file = Join-Path $startup 'x.cmd'
    $why = [string](Get-PlStartupFileRefusal -Path $file)
    Test-That 'a file in a Startup folder of its own can be moved' ($why -eq '') $why
    $aside = $startup + '.aside'
    [IO.Directory]::Move($startup, $aside)
    try {
        New-Item -ItemType Junction -Path $startup -Target ([Environment]::GetFolderPath('System')) | Out-Null
        $why = [string](Get-PlStartupFileRefusal -Path $file)
        Test-That 'a Startup folder that is a link to System32 is refused' ($why -like '*is a link to another folder*') $why
    }
    finally {
        if ((Test-Path -LiteralPath $startup) -and (Test-Link $startup)) { [IO.Directory]::Delete($startup, $false) }
        [IO.Directory]::Move($aside, $startup)
    }
    $alias = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Microsoft\WindowsApps\winget.exe'
    if (Test-Path -LiteralPath $alias) { Test-That 'the alias of a Store app is seen as one' (Test-PlAppAlias -Path $alias) }
    else { Add-Line '- not tested: no alias of a Store app on this machine' }
}

function Test-Report {
    # A report in the data folder and the person who has to read it. A browser runs without administrator rights, with
    # the access of a standard user, so a standard user stands for it here.
    . (Join-Path (Get-PackageFolder $Now) 'Palisade.ps1') -EngineOnly
    Initialize-PlState
    Initialize-PlDataDir
    $user = New-StandardUser
    $place = Join-Path $Work 'reader'
    New-Item -ItemType Directory -Path $place -Force | Out-Null
    & "$env:SystemRoot\System32\icacls.exe" $place /grant ($user.Name + ':(OI)(CI)M') /Q | Out-Null
    $child = Join-Path $place 'read.ps1'
    [IO.File]::WriteAllText($child, @'
param([string]$File, [string]$Out)
$can = @()
try { if ([IO.File]::ReadAllText($File).Contains('REPORT-FOR-THE-READER')) { $can += 'read' } } catch { }
try { $s = [IO.File]::Open($File, 'Open', 'Write', 'ReadWrite'); $s.Dispose(); $can += 'write' } catch { }
try { $null = [IO.Directory]::GetFiles([IO.Path]::GetDirectoryName($File)); $can += 'list' } catch { }
try { [IO.File]::WriteAllText(([IO.Path]::GetDirectoryName($File) + '\new.txt'), 'x'); $can += 'create' } catch { }
[IO.File]::WriteAllText($Out, ('can: ' + ($can -join ',')))
'@)
    $try = {
        param([string]$File)
        $out = Join-Path $place ([guid]::NewGuid().ToString('N') + '.txt')
        $p = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -WorkingDirectory $place -Credential $user.Credential -LoadUserProfile -PassThru -ArgumentList ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" "{1}" "{2}"' -f $child, $File, $out)
        $null = $p.Handle
        if (-not $p.WaitForExit(60000)) { $p.Kill(); return 'no answer in a minute' }
        if (Test-Path -LiteralPath $out) { return [IO.File]::ReadAllText($out) }
        return ('exit code ' + $p.ExitCode)
    }
    $report = Join-Path $script:Pl.ReportDir 'changes-20260102-030405-abcdef12.html'
    $other = Join-Path $script:Pl.ReportDir 'changes-20260102-030406-abcdef13.html'
    foreach ($f in @($report, $other)) { New-PlChangeReport -Records @() -Path $f -Title 'REPORT-FOR-THE-READER' }
    $a = & $try $report
    Test-That 'a report is closed to a program without administrator rights' ($a -ceq 'can: ') $a
    Grant-PlFileRead -Path $report -Sids @($user.Sid)
    $a = & $try $report
    Test-That 'a report that is opened can be read, and not changed, and its folder stays closed' ($a -ceq 'can: read') $a
    $a = & $try $other
    Test-That 'the report next to it stays closed' ($a -ceq 'can: ') $a

    # What "Continue" in File Explorer does: Full Control for the account, on the folder and what is in it.
    $data = [string]$script:Pl.DataDir
    [IO.File]::WriteAllText([string]$script:Pl.JournalPath, '')
    foreach ($x in @($data, [string]$script:Pl.ReportDir, $other)) { & "$env:SystemRoot\System32\icacls.exe" $x /grant $(if ($x -eq $other) { $user.Name + ':F' } else { $user.Name + ':(OI)(CI)F' }) /Q | Out-Null }
    $a = & $try $other
    Test-That 'the test opens the folder as File Explorer does' ($a -ceq 'can: read,write,list,create') $a
    Remove-Item -LiteralPath (Join-Path $script:Pl.ReportDir 'new.txt') -Force -ErrorAction SilentlyContinue
    $script:Pl.StartupNotes.Clear()
    Initialize-PlDataDir
    foreach ($f in @($report, $other)) { $a = & $try $f; Test-That ('the next start closes it again: ' + (Split-Path -Leaf $f)) ($a -ceq 'can: ') $a }
    $w = @(Get-Writer -Path $data)
    Test-That 'only administrators can change the data folder after that' ($w.Count -eq 0) ($w -join "`n")
    Test-That 'and the log says who could' (@($script:Pl.StartupNotes | Where-Object { $_ -like ('*' + $user.Name + '*could change the files*') }).Count -eq 1) ($script:Pl.StartupNotes -join "`n")
    Remove-Item -LiteralPath $report, $other -Force
}

function Test-Installed {
    # What has to hold after every install: the files of the package, all of them and no other, and who may change them.
    param([string]$When, [string]$Folder, [string]$Package)
    $rel = { param($root) @(Get-ChildItem -LiteralPath $root -Recurse -File -Force | ForEach-Object { $_.FullName.Substring($root.Length + 1) + ' ' + (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash } | Sort-Object) -join "`n" }
    if (-not (Test-Path -LiteralPath $Folder)) { Test-That ($When + ': the folder is there') $false; return }
    Test-That ($When + ': the folder holds the files of the package and no other') ((& $rel $Folder) -eq (& $rel $Package)) (& $rel $Folder)
    $w = @(Get-Writer -Path $Folder)
    Test-That ($When + ': only administrators can change the files') ($w.Count -eq 0) ($w -join "`n")
    $left = @(Get-ChildItem -LiteralPath (Split-Path -Parent $Folder) -Directory -Force | Where-Object { $_.Name -like 'Palisade.new-*' -or $_.Name -like 'Palisade.old-*' })
    Test-That ($When + ': no folder is left beside it') ($left.Count -eq 0) ($left.Name -join ', ')
}

function Test-Install {
    $old = Get-PackageFolder $Before; $new = Get-PackageFolder $Now
    $folder = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Palisade'
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Palisade'
    $link = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Palisade.lnk'
    $version = (Split-Path -Leaf $new) -replace '^Palisade-', ''

    $r = Invoke-Script -File (Join-Path $old 'Install-Palisade.ps1') -Folder $old
    Test-That 'the version before installs' ($r.Code -eq 0) ('exit code ' + $r.Code)
    [IO.File]::WriteAllText((Join-Path $folder 'gone.txt'), 'a file the new version does not have')

    $r = Invoke-Script -File (Join-Path $new 'Install-Palisade.ps1') -Folder $new
    Test-That 'this version installs over it' ($r.Code -eq 0) ('exit code ' + $r.Code)
    Test-Installed -When 'after the upgrade' -Folder $folder -Package $new
    Test-That 'Settings names this version' ([string](Get-ItemProperty -LiteralPath $key).DisplayVersion -eq $version)
    Test-That 'the shortcut is there' (Test-Path -LiteralPath $link)
    # The day by the calendar every other installer uses; the test may run over midnight.
    $day = [string](Get-ItemProperty -LiteralPath $key).InstallDate
    $days = @(@(0, -1) | ForEach-Object { [DateTime]::Now.AddDays($_).ToString('yyyyMMdd', [Globalization.CultureInfo]::InvariantCulture) })
    Test-That 'Settings has the day of the install' ($days -contains $day) $day
    $system = [Environment]::GetFolderPath('System')
    $powershell = Join-Path $system 'WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $link) {
        $lnk = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
        Test-That 'the shortcut starts the Windows PowerShell of this PC' ($lnk.TargetPath -eq $powershell) $lnk.TargetPath
        Test-That 'the shortcut does not start in the installed folder' ($lnk.WorkingDirectory -eq $system) $lnk.WorkingDirectory
    }

    # A variable the user can set does not say where Program Files is.
    $programs = $env:ProgramFiles; $other = Join-Path $Work 'other'
    try { $env:ProgramFiles = $other; $r = Invoke-Script -File (Join-Path $new 'Install-Palisade.ps1') -Folder $new }
    finally { $env:ProgramFiles = $programs }
    Test-That 'the installer does not take Program Files from a variable' ($r.Code -eq 0 -and -not (Test-Path -LiteralPath $other)) ('exit code ' + $r.Code)
    Test-Installed -When 'after that install' -Folder $folder -Package $new

    # A folder where the shortcut belongs: it cannot be made, and Palisade is installed and in Settings all the same.
    if (Test-Path -LiteralPath $link) { Remove-Item -LiteralPath $link -Force }
    Remove-Item -LiteralPath $key -Recurse -Force
    New-Item -ItemType Directory -Path $link | Out-Null
    try { $r = Invoke-Script -File (Join-Path $new 'Install-Palisade.ps1') -Folder $new }
    finally { Remove-Item -LiteralPath $link -Recurse -Force }
    Test-That 'an install whose shortcut cannot be made ends with exit code 0 and says so' ($r.Code -eq 0 -and $r.Text -like '*could not be made*') ('exit code ' + $r.Code)
    Test-That 'and is in Settings' ((Test-Path -LiteralPath $key) -and [string](Get-ItemProperty -LiteralPath $key).DisplayVersion -eq $version)

    $r = Invoke-Script -File (Join-Path $folder 'Install-Palisade.ps1') -Folder $folder
    Test-That 'the installer runs from the installed folder' ($r.Code -eq 0) ('exit code ' + $r.Code)
    Test-Installed -When 'after the repair' -Folder $folder -Package $new

    $open = [IO.File]::Open((Join-Path $folder 'Palisade.ps1'), 'Open', 'Read', 'Read')
    try { $r = Invoke-Script -File (Join-Path $new 'Install-Palisade.ps1') -Folder $new }
    finally { $open.Dispose() }
    Test-That 'an install over a file that is open fails with exit code 1' ($r.Code -eq 1) ('exit code ' + $r.Code)
    Test-Installed -When 'after the install that failed' -Folder $folder -Package $new

    $real = Join-Path $Work 'real'; $to = Join-Path $Work 'to'
    New-Item -ItemType Directory -Path $real -Force | Out-Null
    New-Item -ItemType Junction -Path $to -Target $real | Out-Null
    $r = Invoke-Script -File (Join-Path $new 'Install-Palisade.ps1') -Arguments @('-Destination', ('"' + $to + '"')) -Folder $new
    Test-That 'a destination that is a link is refused' ($r.Code -eq 1 -and @(Get-ChildItem -LiteralPath $real -Force).Count -eq 0) ('exit code ' + $r.Code)

    $r = Invoke-Script -File (Join-Path $folder 'Palisade.ps1') -Arguments @('-About')
    Test-That 'the installed copy says its version' ($r.Code -eq 0 -and $r.Text.Contains($version)) ('exit code ' + $r.Code)

    $r = Invoke-Script -File (Join-Path $folder 'Uninstall-Palisade.ps1')
    Test-That 'the uninstaller ends with exit code 0' ($r.Code -eq 0) ('exit code ' + $r.Code)
    foreach ($p in @($folder, $key, $link)) { Test-That ('the uninstaller removed ' + $p) (-not (Test-Path -LiteralPath $p)) }

    # An uninstall that cannot finish: with a file of it open it can be run again, and with a program in its folder
    # only the empty folder is left.
    $r = Invoke-Script -File (Join-Path $new 'Install-Palisade.ps1') -Folder $new
    Test-That 'it installs again' ($r.Code -eq 0) ('exit code ' + $r.Code)
    $open = [IO.File]::Open((Join-Path $folder 'Palisade.ico'), 'Open', 'Read', 'Read')
    try { $r = Invoke-Script -File (Join-Path $folder 'Uninstall-Palisade.ps1') }
    finally { $open.Dispose() }
    Test-That 'the uninstaller ends with exit code 1 while a file is open' ($r.Code -eq 1) ('exit code ' + $r.Code)
    foreach ($p in @((Join-Path $folder 'Uninstall-Palisade.ps1'), $key, $link)) { Test-That ('it kept ' + $p) (Test-Path -LiteralPath $p) }
    $inside = Start-Process -FilePath $script:Shell -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', '"Start-Sleep -Seconds 600"') -WorkingDirectory $folder -PassThru -WindowStyle Hidden
    try {
        $r = Invoke-Script -File (Join-Path $folder 'Uninstall-Palisade.ps1')
        Test-That 'the uninstaller ends with exit code 0 while a program runs in the folder, and says that it is left' ($r.Code -eq 0 -and $r.Text -like '*Left: the empty folder*') ('exit code ' + $r.Code)
        Test-That 'no file is left in the folder' (@(Get-ChildItem -LiteralPath $folder -Recurse -File -Force -ErrorAction SilentlyContinue).Count -eq 0)
        foreach ($p in @($key, $link)) { Test-That ('the uninstaller removed ' + $p + ' while a program runs in the folder') (-not (Test-Path -LiteralPath $p)) }
    }
    finally { Stop-Process -Id $inside.Id -Force; $inside.WaitForExit() }
    $r = Invoke-Script -File (Join-Path $new 'Uninstall-Palisade.ps1') -Folder $new
    Test-That 'a second run removes the empty folder' ($r.Code -eq 0 -and -not (Test-Path -LiteralPath $folder)) ('exit code ' + $r.Code)
}

$os = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Add-Line ('### {0}: PowerShell {1}, {2} build {3}.{4}, {5}, {6}' -f $Part, $PSVersionTable.PSVersion, $os.EditionID, $os.CurrentBuildNumber, $os.UBR, $env:PROCESSOR_ARCHITECTURE, @('standard user', 'administrator')[[int]$script:IsAdmin])
Add-Line ''
try {
    if ($StandardUser -and $script:IsAdmin) { Start-AsStandardUser }
    elseif ($Part -eq 'Scan') { Test-Scan }
    elseif ($Part -eq 'Suites') { Test-Suites }
    elseif ($Part -eq 'Links') { Test-Links }
    elseif ($Part -eq 'Report') { Test-Report }
    else { Test-Install }
}
catch { Test-That 'the test ran to its end' $false (($_ | Out-String) + $_.ScriptStackTrace) }
if ($env:GITHUB_STEP_SUMMARY) { [IO.File]::AppendAllText($env:GITHUB_STEP_SUMMARY, (($script:Lines -join "`n") + "`n`n"), (New-Object Text.UTF8Encoding($false))) }
if ($script:Failed -gt 0) { Write-Host ('{0} failed' -f $script:Failed); exit 1 }
exit 0
