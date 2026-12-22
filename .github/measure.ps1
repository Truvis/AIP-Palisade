# Temporary, with .github/workflows/profile.yml: what the calls of a scan cost.
function T($n, [scriptblock]$b) { $sw = [Diagnostics.Stopwatch]::StartNew(); $r = $null; try { $r = & $b } catch { $r = 'ERR ' + $_.Exception.Message }; '{0,8:N0} ms  {1}  -> {2}' -f $sw.Elapsed.TotalMilliseconds, $n, ((@($r) -join ' ') -replace '\s+', ' ') }
$d = "$env:SystemRoot\System32\dism.exe"
function Go([string]$a) { $i = New-Object Diagnostics.ProcessStartInfo($d, ('/English /Online ' + $a)); $i.UseShellExecute = $false; $i.CreateNoWindow = $true; $i.RedirectStandardOutput = $true; $p = [Diagnostics.Process]::Start($i); @{ P = $p; O = $p.StandardOutput.ReadToEndAsync() } }
function Got($r) { $r.P.WaitForExit(); $t = $r.O.Result; $s = ''; if ($t -match '(?m)^State : (.+?)\s*$') { $s = $Matches[1] }; $e = ''; if ($t -match '(?m)^Error: .*$') { $e = $Matches[0].Trim() }; "[$s] exit $($r.P.ExitCode) $e" }
$names = 'SMB1Protocol', 'TelnetClient', 'TFTP', 'SimpleTCP', 'Printing-Foundation-LPDPrintService', 'Printing-Foundation-LPRPortMonitor', 'MicrosoftWindowsPowerShellV2Root', 'MicrosoftWindowsPowerShellV2', 'Recall'
"cores $env:NUMBER_OF_PROCESSORS"
foreach ($n in $names + 'NoSuchFeature') { T $n { Got (Go "/Get-FeatureInfo /FeatureName:$n") } }
foreach ($k in 9, 4, 3, 2, 1) {
  T "$k at a time, with the capabilities list" {
    $c = Go '/Get-Capabilities /Format:Table'; $q = [Collections.Queue]::new($names); $run = @(); $sw = [Diagnostics.Stopwatch]::StartNew(); $capAt = 0
    while ($q.Count -or $run.Count) { while ($run.Count -lt $k -and $q.Count) { $run += , (Go "/Get-FeatureInfo /FeatureName:$($q.Dequeue())") }; $run = @($run | Where-Object { -not $_.P.HasExited }); if (-not $capAt -and $c.P.HasExited) { $capAt = $sw.ElapsedMilliseconds }; Start-Sleep -Milliseconds 20 }
    "features $($sw.ElapsedMilliseconds), "; $c.P.WaitForExit(); "capabilities $(if ($capAt) { $capAt } else { $sw.ElapsedMilliseconds }) exit $($c.P.ExitCode)"
  }
}
"== the same answers as the list"
$l = @{}; $x = Go '/Get-Features /Format:Table'; $x.P.WaitForExit(); foreach ($line in $x.O.Result -split "`r?`n") { $p = $line.Split('|'); if ($p.Length -eq 2 -and $p[0].Trim() -and $p[1].Trim() -ne 'State') { $l[$p[0].Trim()] = $p[1].Trim() } }
"$($l.Count) in the list: $(($l.Values | Group-Object | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', ')"
$try = @($names) + @($l.Keys | Group-Object { $l[$_] } | ForEach-Object { $_.Group | Get-Random -Count 12 -ErrorAction SilentlyContinue }) + 'smb1protocol'
foreach ($n in $try) { $a = Got (Go "/Get-FeatureInfo /FeatureName:$n"); $b = $l[$n]; $same = ($a -like "[[]$b[]] *"); if (-not $same -or $n -in $names) { "$n  list=[$b]  one=$a  same=$same" } }
"tried $($try.Count)"
"== event logs"
$session = [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
$dir = "$env:SystemRoot\System32\winevt\Logs\"; $files = @{}; foreach ($f in [IO.Directory]::GetFiles($dir)) { $files[$f] = 1 }
$n1 = 0; $skip = 0; $wrong = @(); $t1 = 0.0; $t2 = 0.0; $t3 = 0.0
foreach ($n in @($session.GetLogNames())) {
  $n1++; $sw = [Diagnostics.Stopwatch]::StartNew(); $f = ''
  try { $c = [Diagnostics.Eventing.Reader.EventLogConfiguration]::new([string]$n, $session); $f = [Environment]::ExpandEnvironmentVariables([string]$c.LogFilePath); $null = $c.IsEnabled, $c.LogType, $c.IsClassicLog, $c.LogMode, $c.MaximumSizeInBytes, $c.OwningProviderName; $c.Dispose() } catch { }
  $t1 += $sw.Elapsed.TotalMilliseconds; $sw.Restart(); $i = $null
  try { $i = $session.GetLogInformation([string]$n, 'LogName'); $null = $i.RecordCount, $i.FileSize, $i.LastWriteTime } catch { }
  $e = $sw.Elapsed.TotalMilliseconds; $t2 += $e
  if ($f.StartsWith($dir, 'OrdinalIgnoreCase') -and -not $files.ContainsKey($f)) { $skip++; $t3 += $e; if ($null -ne $i -and ($null -ne $i.RecordCount -or $null -ne $i.FileSize -or $null -ne $i.LastWriteTime)) { $wrong += "$n [$($i.RecordCount) $($i.FileSize) $($i.LastWriteTime)] $f" } }
}
"$n1 logs, $($files.Count) files, settings $([int]$t1) ms, state $([int]$t2) ms, of it $skip without a file $([int]$t3) ms; wrong: $($wrong.Count) $($wrong | Select-Object -First 5)"
"== rule unions"
$r = Get-Content gen\rules.json -Raw | ConvertFrom-Json
$cmds = @(Get-CimInstance Win32_Service | ForEach-Object { [string]$_.PathName }) + @(Get-CimInstance Win32_Process | ForEach-Object { [string]$_.CommandLine }) + @([IO.Directory]::GetFiles("$env:SystemRoot\System32", '*.dll') | Select-Object -First 1500)
foreach ($u in 'rmm', 'argRules') {
  $p = @(foreach ($x in $r.$u) { '(?:' + $x.re + ')' }) -join '|'
  foreach ($o in 'CultureInvariant', 'CultureInvariant, Compiled') {
    $sw = [Diagnostics.Stopwatch]::StartNew(); $re = [regex]::new($p, [Text.RegularExpressions.RegexOptions]$o, [TimeSpan]::FromMilliseconds(500)); $null = $re.IsMatch('x'); $b = $sw.Elapsed.TotalMilliseconds; $sw.Restart(); $h = 0; foreach ($c in $cmds) { if ($re.IsMatch($c)) { $h++ } }
    '{0} {1}: built in {2:N0} ms, {3} texts in {4:N0} ms, {5} match' -f $u, $o, $b, $cmds.Count, $sw.Elapsed.TotalMilliseconds, $h
  }
}
"== others"
T 'a runspace that runs Get-HotFix, started' { $script:ps = [powershell]::Create(); $null = $script:ps.AddScript('@(Get-HotFix)'); $script:h = $script:ps.BeginInvoke() }
T 'and waited for' { $script:ps.EndInvoke($script:h).Count }
$file = "$PWD\dist\Palisade.ps1"
T 'read the script' { $script:txt = [IO.File]::ReadAllText($file); $script:txt.Length }
T 'parse it' { $a = $null; $b = $null; $null = [Management.Automation.Language.Parser]::ParseInput($script:txt, [ref]$a, [ref]$b); $a.Count }
T 'parse it again' { $a = $null; $b = $null; $null = [Management.Automation.Language.Parser]::ParseInput($script:txt, [ref]$a, [ref]$b); $a.Count }
T 'make a script block' { $script:sb = [scriptblock]::Create($script:txt) }
T 'dot-source it' { . $file -EngineOnly }
T 'dot-source it again' { . $file -EngineOnly }
