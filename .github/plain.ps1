# Temporary, with .github/workflows/profile.yml: what a standard user gets, on a machine that is thrown away.
param([string]$Shell, [string]$Part, [string]$Before = '', [string]$Now = '', [switch]$Child, [string]$Work = 'C:\plain')
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -and -not $Child) { throw 'GitHub Actions only.' }
if ($Child) {
    # Runs as the standard user. The environment came from the administrator: point it at this profile.
    $up = [Environment]::GetFolderPath('UserProfile')
    $env:USERPROFILE = $up; $env:HOMEPATH = $up.Substring(2); $env:USERNAME = [Environment]::UserName
    $env:APPDATA = [Environment]::GetFolderPath('ApplicationData'); $env:LOCALAPPDATA = [Environment]::GetFolderPath('LocalApplicationData')
    $env:TEMP = Join-Path $env:LOCALAPPDATA 'Temp'; $env:TMP = $env:TEMP
    if (-not (Test-Path -LiteralPath $env:TEMP)) { $null = New-Item -ItemType Directory -Path $env:TEMP }
    Remove-Item Env:GITHUB_ACTIONS -ErrorAction SilentlyContinue
    $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    'user {0}, administrator {1}, PowerShell {2}' -f $me.Identity.Name, $me.IsInRole('Administrators'), $PSVersionTable.PSVersion
    $exe = (Get-Process -Id $PID).Path
    if ($Part -eq 'Pester') { & $exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Work 'repo\tools\vm_pester.ps1') -Repo (Join-Path $Work 'repo') -Out (Join-Path $Work 'pester.txt') -Except Combinations; exit $LASTEXITCODE }
    foreach ($n in 'first', 'now', 'again') {
        $d = Join-Path $Work $n; $sw = [Diagnostics.Stopwatch]::StartNew()
        $f = Join-Path $Work 'before\Palisade.ps1'; if ($n -eq 'now') { $f = Join-Path $Work 'now\Palisade.ps1' }
        & $exe -NoProfile -ExecutionPolicy Bypass -File $f -NoGui -ReportFormat 'Json,Html' -OutputPath (Join-Path $Work ('out-' + $n))
        'scan {0}: exit code {1}, {2:N1} s' -f $n, $LASTEXITCODE, $sw.Elapsed.TotalSeconds
    }
    exit 0
}
$null = New-Item -ItemType Directory -Path $Work
if ($Part -eq 'Pester') { Copy-Item -Path (Get-Location).Path -Destination (Join-Path $Work 'repo') -Recurse }
else {
    foreach ($x in @(@($Before, 'before'), @($Now, 'now'))) { Copy-Item -LiteralPath (Get-ChildItem -LiteralPath $x[0] -Directory | Select-Object -First 1).FullName -Destination (Join-Path $Work $x[1]) -Recurse }
}
Copy-Item -LiteralPath $PSCommandPath -Destination $Work
$b = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
$pw = ConvertTo-SecureString -String ([Convert]::ToBase64String($b) + 'aA1!') -AsPlainText -Force
$null = New-LocalUser -Name 'plain' -Password $pw
Add-LocalGroupMember -SID 'S-1-5-32-545' -Member 'plain'
& icacls.exe $Work /grant 'plain:(OI)(CI)M' /T /Q | Out-Null
$cred = New-Object Management.Automation.PSCredential("$env:COMPUTERNAME\plain", $pw)
$exe = (Get-Command $Shell -CommandType Application | Select-Object -First 1).Source
$p = Start-Process -FilePath $exe -Credential $cred -LoadUserProfile -WorkingDirectory $Work -PassThru -RedirectStandardOutput (Join-Path $Work 'o.txt') -RedirectStandardError (Join-Path $Work 'e.txt') -ArgumentList ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File {0}\plain.ps1 -Child -Shell {1} -Part {2}' -f $Work, $Shell, $Part)
$null = $p.Handle; $p.WaitForExit()
Get-Content -LiteralPath (Join-Path $Work 'o.txt'); Write-Host '-- errors'; Get-Content -LiteralPath (Join-Path $Work 'e.txt')
Write-Host ('exit code {0}' -f $p.ExitCode)
if ($Part -eq 'Pester') { exit $p.ExitCode }
$j = @{}; foreach ($n in 'first', 'now', 'again') { $j[$n] = [IO.File]::ReadAllText((Get-ChildItem -LiteralPath (Join-Path $Work ('out-' + $n)) -Filter '*.json').FullName) | ConvertFrom-Json }
$ans = { param($r) foreach ($c in $r.results) { 'check {0} {1} {2}' -f $c.Id, $c.Status, $c.Current }; foreach ($i in $r.inventory) { 'item {0}|{1}|{2}|{3}|{4}' -f $i.Kind, $i.Name, $i.Path, $i.Severity, (@($i.Findings) -join ',') } }
foreach ($x in @(@('first', 'again'), @('again', 'now'))) {
    Write-Host ('== {0} against {1}: elevated {2} and {3}, checks {4} and {5}, items {6} and {7}' -f $x[0], $x[1], $j[$x[0]].elevated, $j[$x[1]].elevated, $j[$x[0]].results.Count, $j[$x[1]].results.Count, $j[$x[0]].inventory.Count, $j[$x[1]].inventory.Count)
    Compare-Object @(& $ans $j[$x[0]] | Sort-Object -Unique) @(& $ans $j[$x[1]] | Sort-Object -Unique) | ForEach-Object { Write-Host ($_.SideIndicator + ' ' + $_.InputObject) }
}
Write-Host ('Status now: ' + (@($j.now.results | Group-Object Status | ForEach-Object { $_.Name + ' ' + $_.Count }) -join ', '))
