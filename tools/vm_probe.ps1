<#
.SYNOPSIS
    Probes one PowerShell on a test VM: how the Windows modules Palisade reads load, and what Palisade reads
    through them. Run by tools/vm_test.ps1 in each PowerShell of the kit; writes one JSON file.
.DESCRIPTION
    Only reads. Part 1 is PowerShell as it is: each module imported the default way, so in PowerShell 7 a
    module that does not declare Core goes through the Windows PowerShell compatibility layer. Part 2 loads
    the Palisade engine, which loads the CDXML modules itself (Import-PlNativeModule), and reads the same
    values the checks read. Each part runs in a child process of its own, so the first cannot load a module
    for the second.
.PARAMETER Palisade
    dist/Palisade.ps1 of the kit.
.PARAMETER Out
    The JSON file to write.
.PARAMETER Part
    Internal: Default or Engine, the part a child process runs.
#>
param([string]$Palisade, [string]$Out, [string]$Part = '')
$ErrorActionPreference = 'Continue'

function Get-ProbeError($e) { return ('{0}: {1}' -f $e.Exception.GetType().Name, $e.Exception.Message) }
function Get-CompatSessionCount { return @(Get-PSSession -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'WinPSCompatSession*' }).Count }
function Get-ValueInfo($v) {
    if ($null -eq $v) { return '(null)' }
    return ('{0} [{1}]' -f [string]$v, $v.GetType().FullName)
}

if ($Part -eq 'Default') {
    $r = [ordered]@{}
    foreach ($n in @('ConfigDefender', 'NetSecurity', 'ScheduledTasks', 'SmbShare', 'NetTCPIP', 'AppLocker', 'ProcessMitigations', 'BitsTransfer')) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $o = [ordered]@{}
        try {
            Import-Module -Name $n -ErrorAction Stop -WarningAction SilentlyContinue
            $m = Get-Module -Name $n | Select-Object -First 1
            $o.Loaded = $true; $o.ModuleType = [string]$m.ModuleType; $o.Path = [string]$m.Path
            $o.ThroughCompatLayer = ([string]$m.Path -like '*remoteIpMoProxy*' -or [string]$m.ModuleType -eq 'Script')
        }
        catch { $o.Loaded = $false; $o.Error = Get-ProbeError $_ }
        $o.Ms = $sw.ElapsedMilliseconds
        $r[$n] = $o
    }
    try { $p = Get-NetFirewallProfile -PolicyStore ActiveStore -Name Public -ErrorAction Stop; $r.FirewallPublic = [ordered]@{ Enabled = Get-ValueInfo $p.Enabled; DefaultInboundAction = Get-ValueInfo $p.DefaultInboundAction; LogBlocked = Get-ValueInfo $p.LogBlocked } }
    catch { $r.FirewallPublic = Get-ProbeError $_ }
    try { $mp = Get-MpPreference -ErrorAction Stop; $r.MpPreference = [ordered]@{ EnableNetworkProtection = Get-ValueInfo $mp.EnableNetworkProtection; PUAProtection = Get-ValueInfo $mp.PUAProtection } }
    catch { $r.MpPreference = Get-ProbeError $_ }
    try { $m = Get-ProcessMitigation -System -ErrorAction Stop; $r.Mitigation = [ordered]@{ DEP = [string]$m.DEP.Enable; CFG = [string]$m.CFG.Enable; SEHOP = [string]$m.SEHOP.Enable } }
    catch { $r.Mitigation = Get-ProbeError $_ }
    try {
        $jobs = @(Get-BitsTransfer -AllUsers -ErrorAction Stop)
        $r.Bits = [ordered]@{ Jobs = $jobs.Count; First = @($jobs | Select-Object -First 3 | ForEach-Object { [ordered]@{ DisplayName = [string]$_.DisplayName; Owner = [string]$_.OwnerAccount; Files = @($_.FileList | ForEach-Object { '{0} -> {1}' -f $_.RemoteName, $_.LocalName }); Notify = [string]$_.NotifyCmdLine } }) }
    }
    catch { $r.Bits = Get-ProbeError $_ }
    $r.CompatSessions = Get-CompatSessionCount
    ConvertTo-Json -InputObject $r -Depth 6
    return
}

if ($Part -eq 'Engine') {
    $r = [ordered]@{}
    try {
        . $Palisade -EngineOnly
        Initialize-PlState
        $r.Modules = [ordered]@{}
        foreach ($n in @('ConfigDefender', 'Defender', 'NetSecurity', 'ScheduledTasks', 'SmbShare', 'NetTCPIP', 'AppLocker')) {
            $m = Get-Module -Name $n | Select-Object -First 1
            if ($null -eq $m) { $r.Modules[$n] = '(not loaded)' } else { $r.Modules[$n] = ('{0} {1}' -f $m.ModuleType, $m.Path) }
        }
        foreach ($prop in @('Enabled', 'DefaultInboundAction', 'LogBlocked')) {
            try { $s = Get-PlFwProfileState -Profile 'Public' -Prop $prop; $r[('Fw' + $prop)] = ('local {0}; effective {1}' -f $s.Local, $s.Effective) } catch { $r[('Fw' + $prop)] = Get-ProbeError $_ }
        }
        try {
            $m = Get-PlSystemMitigation
            if ($null -eq $m) { $r.Mitigation = '(null: not available)' }
            else { $r.Mitigation = [ordered]@{ DEP = [string](Get-PlField (Get-PlField $m 'DEP') 'Enable'); CFG = [string](Get-PlField (Get-PlField $m 'CFG') 'Enable'); SEHOP = [string](Get-PlField (Get-PlField $m 'SEHOP') 'Enable') } }
        }
        catch { $r.Mitigation = Get-ProbeError $_ }
        try { $e = Test-PlSystemMitigations -Check (Get-PlCheckById 'PLAT-MITIGATIONS') -Inventory $null; $r.MitigationCheck = ('{0} {1}' -f $(if ($null -eq $e) { 'Pass' } else { $e.Status }), $(if ($null -eq $e) { '' } else { $e.Current })) } catch { $r.MitigationCheck = Get-ProbeError $_ }
        try { $h = @(Get-PlHideBits); $r.BitsRows = $h.Count; $r.BitsFirst = @($h | Select-Object -First 3 | ForEach-Object { '{0} | {1}' -f $_.Name, $_.Detail }) } catch { $r.BitsRows = Get-ProbeError $_ }
    }
    catch { $r.EngineError = Get-ProbeError $_ }
    $r.CompatSessions = Get-CompatSessionCount
    ConvertTo-Json -InputObject $r -Depth 6
    return
}

# Parent: one child process per part, in this same PowerShell.
$exe = (Get-Process -Id $PID).Path
$result = [ordered]@{ PowerShell = $PSVersionTable.PSVersion.ToString(); Edition = [string]$PSVersionTable.PSEdition; Exe = $exe }
foreach ($part in @('Default', 'Engine')) {
    $text = & $exe -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath -Palisade $Palisade -Part $part 2>&1 | Out-String
    $i = $text.IndexOf('{')
    try { $result[$part] = ConvertFrom-Json -InputObject $text.Substring($i) } catch { $result[$part] = ('not parsed: ' + $text) }
}
[IO.File]::WriteAllText($Out, (ConvertTo-Json -InputObject $result -Depth 8), (New-Object Text.UTF8Encoding($false)))
