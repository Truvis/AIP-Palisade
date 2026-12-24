#region ---------------------------------------------------------------- Change providers
# Every changeable setting is a "target" of one kind. Each kind implements:
#   Get state -> Set state -> Format state -> Effective value -> Equality
# so that plan/preview/apply/verify/journal/rollback/replay is identical for every kind.

function Clear-PlCache {
    <#
    .SYNOPSIS
        Forgets cached reads (all of them, or one kind) so the next read goes to the system again.
    .PARAMETER Kind
        Cache kind to clear; all when empty.
    #>
    param([string]$Kind)
    if (-not $Kind) { $script:Pl.Cache = (New-PlMap); return }
    $map = @{
        MpPref = @('MpPref', 'MpStatus'); MpAsr = @('MpPref', 'MpStatus'); FwProfile = @('FwActive', 'FwLocal')
        Smb = @('SmbServer', 'SmbClient'); NetProto = @('NetProtoIPv4', 'NetProtoIPv6'); Feature = @('Features', 'FeaturesIncomplete', 'Capabilities', 'CapabilityOrder', 'DismRun:Features', 'DismRun:Capabilities')
        Audit = @('Audit'); SecPol = @('SecPol'); FwRule = @('FwRules')
        Service = @('Services'); LocalUser = @('LocalUsers')
    }
    if ($Kind -eq 'Appx') {
        foreach ($k in @($script:Pl.Cache.Keys)) { if ($k -like 'Appx:*') { $script:Pl.Cache.Remove($k) } }
        return
    }
    if ($map.ContainsKey($Kind)) { foreach ($k in $map[$Kind]) { $script:Pl.Cache.Remove($k); $script:Pl.Cache.Remove($k + '!error') } }
}

function Clear-PlCacheAfter {
    <#
    .SYNOPSIS
        Forgets the cached reads a change to a setting can have made wrong.
    .DESCRIPTION
        Those of its own kind, and for a registry value those of the part of Windows that reads the value: a policy
        of Defender or the firewall, the parameters of SMB or a service are also read with cmdlets, whose answer from
        before the change was taken for the state of the next setting of the batch (1.35.0, R-504).
    .PARAMETER Target
        The target that was written.
    #>
    param($Target)
    $kind = [string](Get-PlField $Target 'kind')
    Clear-PlCache -Kind $kind
    if ($kind -ne 'Registry') { return }
    $path = [string](Get-PlField $Target 'path')
    if ($path -match '(?i)\\Windows Defender(?:\\|$)|\\Microsoft Antimalware(?:\\|$)') { Clear-PlCache -Kind 'MpPref' }
    if ($path -match '(?i)\\WindowsFirewall(?:\\|$)|\\FirewallPolicy(?:\\|$)') { Clear-PlCache -Kind 'FwProfile'; Clear-PlCache -Kind 'FwRule' }
    if ($path -match '(?i)\\Lanman(?:Server|Workstation)(?:\\|$)') { Clear-PlCache -Kind 'Smb' }
    if ($path -match '(?i)\\Services\\') { Clear-PlCache -Kind 'Service' }
}

function Get-PlCachedValue {
    <#
    .SYNOPSIS
        Returns a cached value, computing it once with a script block; failures are cached and rethrown too.
    .DESCRIPTION
        The cached value for Key, computed once with Fetch. A failure is cached too, so a missing or broken
        component (Defender removed or its service stopped, auditpol or secedit refused) costs one attempt
        per scan instead of one per setting; every later call fails fast with the same message.
        Clear-PlCache removes both. Fetch must not use the names $Key or $Fetch.
    .PARAMETER Key
        Cache key.
    .PARAMETER Fetch
        Script block that computes the value on first use.
    #>
    param([string]$Key, [scriptblock]$Fetch)
    $c = $script:Pl.Cache
    if ($c.ContainsKey($Key)) { return $c[$Key] }
    $ek = $Key + '!error'
    if ($c.ContainsKey($ek)) { throw $c[$ek] }
    try { $v = & $Fetch }
    catch { $c[$ek] = $_.Exception.Message; throw }
    $c[$Key] = $v
    return $v
}

function ConvertTo-PlPlainValue {
    <#
    .SYNOPSIS
        Converts CIM, enum and array values into plain strings, numbers and arrays for comparison and JSON.
    .PARAMETER Value
        Value to convert.
    #>
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [bool]) { return $Value }
    if ($Value -is [enum]) { return [long]$Value }
    if ($Value -is [byte] -or $Value -is [int16] -or $Value -is [uint16] -or $Value -is [int] -or $Value -is [uint32] -or $Value -is [long] -or $Value -is [uint64]) { return [long]$Value }
    if ($Value -is [array]) { return , @($Value | ForEach-Object { [string]$_ }) }
    return $Value
}

function ConvertTo-PlBool {
    <#
    .SYNOPSIS
        Interprets booleans, numbers and strings such as 'True' or '1' as a boolean.
    .PARAMETER Value
        Value to interpret.
    #>
    param($Value)
    if ($Value -is [bool]) { return $Value }
    if ($null -eq $Value) { return $false }
    $s = ([string]$Value).Trim()
    if ($s -match '^(?i:true|1|yes|on|enabled)$') { return $true }
    return $false
}

function ConvertTo-PlNumber {
    <#
    .SYNOPSIS
        Parses a value as a number with the invariant culture, or returns $null.
    .DESCRIPTION
        Returns [double] or $null. Strings are parsed with the invariant culture.
    .PARAMETER Value
        Value to parse.
    #>
    param($Value)
    if ($null -eq $Value -or $Value -is [bool]) { return $null }
    if ($Value -is [string]) {
        $d = 0.0
        if ([double]::TryParse($Value.Trim(), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $d }
        return $null
    }
    try { return [double]$Value } catch { return $null }
}

function Test-PlValueEqual {
    <#
    .SYNOPSIS
        Compares two setting values the way checks need: numbers numerically, text case-insensitively,
        arrays element by element.
    .PARAMETER A
        First value.
    .PARAMETER B
        Second value.
    #>
    param($A, $B)
    if ($null -eq $A -and $null -eq $B) { return $true }
    if ($null -eq $A -or $null -eq $B) { return $false }
    if ($A -is [int] -and $B -is [int]) { return ($A -eq $B) }
    if ($A -is [bool] -or $B -is [bool]) { return ((ConvertTo-PlBool $A) -eq (ConvertTo-PlBool $B)) }
    if (($A -is [array]) -or ($B -is [array])) {
        return [string]::Equals((@($A) -join "`n"), (@($B) -join "`n"), [StringComparison]::OrdinalIgnoreCase)
    }
    $na = ConvertTo-PlNumber $A
    $nb = ConvertTo-PlNumber $B
    if ($null -ne $na -and $null -ne $nb) { return ($na -eq $nb) }
    return [string]::Equals([string]$A, [string]$B, [StringComparison]::OrdinalIgnoreCase)
}

function ConvertTo-PlUInt32Long {
    <#
    .SYNOPSIS
        Converts a possibly negative 32-bit value into its unsigned equivalent as a long.
    .PARAMETER Value
        Value to convert.
    #>
    param($Value)
    $n = ConvertTo-PlNumber $Value
    if ($null -eq $n) { return $Value }
    $l = [long]$n
    if ($l -lt 0 -and $l -ge [int]::MinValue) { $l += 4294967296 }
    return $l
}

#region ---- Defender
function Get-PlMpPreference {
    <#
    .SYNOPSIS
        Reads Get-MpPreference once per scan and caches the result.
    #>
    return (Get-PlCachedValue -Key 'MpPref' -Fetch {
            if (-not (Get-Command -Name 'Get-MpPreference' -ErrorAction SilentlyContinue)) { throw 'The Microsoft Defender PowerShell module is not available on this system.' }
            Get-MpPreference -ErrorAction Stop
        })
}

function Get-PlMpStatus {
    <#
    .SYNOPSIS
        Reads Get-MpComputerStatus once per scan and caches the result.
    #>
    return (Get-PlCachedValue -Key 'MpStatus' -Fetch {
            if (-not (Get-Command -Name 'Get-MpComputerStatus' -ErrorAction SilentlyContinue)) { throw 'The Microsoft Defender PowerShell module is not available on this system.' }
            Get-MpComputerStatus -ErrorAction Stop
        })
}

function Get-PlMpPrefState {
    <#
    .SYNOPSIS
        Reads one Defender preference as a state object.
    .PARAMETER Name
        Defender preference name as in Get-MpPreference.
    #>
    param([string]$Name)
    $p = Get-PlMpPreference
    $prop = $p.PSObject.Properties[$Name]
    if ($null -eq $prop) { return [pscustomobject]@{ Exists = $false; Value = $null } }
    return [pscustomobject]@{ Exists = $true; Value = (ConvertTo-PlPlainValue $prop.Value) }
}

function Set-PlMpPrefState {
    <#
    .SYNOPSIS
        Sets one Defender preference with Set-MpPreference.
    .PARAMETER Name
        Defender preference name as in Set-MpPreference.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param([string]$Name, $Desired)
    $splat = @{ ErrorAction = 'Stop' }
    $splat[$Name] = Get-PlField $Desired 'Value'
    Set-MpPreference @splat
}

function Get-PlAsrState {
    <#
    .SYNOPSIS
        Reads the configured action of one attack surface reduction rule.
    .PARAMETER Id
        ASR rule GUID.
    #>
    param([string]$Id)
    $p = Get-PlMpPreference
    $ids = @(Get-PlList $p.AttackSurfaceReductionRules_Ids)
    $acts = @(Get-PlList $p.AttackSurfaceReductionRules_Actions)
    for ($i = 0; $i -lt $ids.Count; $i++) {
        if ([string]::Equals([string]$ids[$i], $Id, [StringComparison]::OrdinalIgnoreCase)) {
            $a = 0
            if ($i -lt $acts.Count) { $a = [int]$acts[$i] }
            return [pscustomobject]@{ Exists = $true; Action = $a }
        }
    }
    return [pscustomobject]@{ Exists = $false; Action = $null }
}

function Set-PlAsrState {
    <#
    .SYNOPSIS
        Sets or removes the action of one attack surface reduction rule.
    .PARAMETER Id
        ASR rule GUID.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param([string]$Id, $Desired)
    if (-not [bool](Get-PlField $Desired 'Exists' $true)) {
        Remove-MpPreference -AttackSurfaceReductionRules_Ids $Id -ErrorAction Stop
        return
    }
    $action = [int](Get-PlField $Desired 'Action')
    # 5 is the state of a rule that a tool set to "Not configured". Without it that state could not be put back.
    $names = @{ 0 = 'Disabled'; 1 = 'Enabled'; 2 = 'AuditMode'; 5 = 'NotConfigured'; 6 = 'Warn' }
    if (-not $names.ContainsKey($action)) { throw "Unsupported ASR action value $action." }
    Add-MpPreference -AttackSurfaceReductionRules_Ids $Id -AttackSurfaceReductionRules_Actions $names[$action] -ErrorAction Stop
}

function Format-PlAsrAction {
    <#
    .SYNOPSIS
        Turns an ASR action number into text (Off, Block, Audit, Warn).
    .PARAMETER Action
        ASR action number.
    #>
    param($Action)
    if ($null -eq $Action) { return 'Not configured' }
    $names = @{ 0 = 'Off (0)'; 1 = 'Block (1)'; 2 = 'Audit (2)'; 5 = 'Not configured (5)'; 6 = 'Warn (6)' }
    $a = [int]$Action
    if ($names.ContainsKey($a)) { return $names[$a] }
    return [string]$a
}

function Format-PlMpValue {
    <#
    .SYNOPSIS
        Formats a Defender preference value for display, naming enumerations where known.
    .PARAMETER Name
        Defender preference name.
    .PARAMETER Value
        The preference value.
    .PARAMETER Plain
        Leaves a switch named Disable... as True or False, the text 1.10.0 wrote, which reference snapshots
        hold and compare.
    #>
    param([string]$Name, $Value, [switch]$Plain)
    if ($null -eq $Value) { return '(not set)' }
    $enums = @{
        MAPSReporting                = @{ 0 = 'Disabled'; 1 = 'Basic'; 2 = 'Advanced' }
        SubmitSamplesConsent         = @{ 0 = 'Always prompt'; 1 = 'Send safe samples'; 2 = 'Never send'; 3 = 'Send all samples' }
        CloudBlockLevel              = @{ 0 = 'Default'; 1 = 'Moderate'; 2 = 'High'; 4 = 'High+'; 6 = 'Zero tolerance' }
        PUAProtection                = @{ 0 = 'Disabled'; 1 = 'Enabled'; 2 = 'Audit' }
        EnableNetworkProtection      = @{ 0 = 'Disabled'; 1 = 'Enabled (block)'; 2 = 'Audit' }
        EnableControlledFolderAccess = @{ 0 = 'Disabled'; 1 = 'Enabled'; 2 = 'Audit'; 3 = 'Block disk modification'; 4 = 'Audit disk modification' }
    }
    if ($enums.ContainsKey($Name)) {
        $n = ConvertTo-PlNumber $Value
        if ($null -ne $n -and $enums[$Name].ContainsKey([int]$n)) { return ('{0} ({1})' -f $enums[$Name][[int]$n], [int]$n) }
    }
    # A bare True for DisableRealtimeMonitoring reads as "protection: True": say what it means, then the value.
    if (-not $Plain -and $Name -like 'Disable*' -and ($Value -is [bool] -or [string]$Value -eq 'True' -or [string]$Value -eq 'False')) {
        if ([string]$Value -eq 'True') { return ('Off ({0} True)' -f $Name) }
        return ('On ({0} False)' -f $Name)
    }
    return [string]$Value
}
#endregion

#region ---- Services
function Get-PlServiceTable {
    <#
    .SYNOPSIS
        Reads every service (start mode, state, path, account) once per scan and caches it.
    .DESCRIPTION
        A service that lets this account see its state but not its configuration comes without a program, start mode
        and account (LSM without elevation, for example). Those are then read from its registry key (1.34.0).
    #>
    return (Get-PlCachedValue -Key 'Services' -Fetch {
            $t = (New-PlMap)
            foreach ($s in @(Get-CimInstance -ClassName Win32_Service -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)) {
                if (-not [string]$s.PathName) { $s = ConvertTo-PlServiceRow -Service $s }
                $t[([string]$s.Name).ToUpperInvariant()] = $s
            }
            $t
        })
}

function ConvertTo-PlServiceRow {
    <#
    .SYNOPSIS
        Returns a service row whose program, start mode and account come from the registry.
    .DESCRIPTION
        The fields Palisade reads of a Win32_Service object. What the registry does not give either stays as it was.
    .PARAMETER Service
        Win32_Service object that came without its configuration.
    #>
    param($Service)
    $key = 'HKLM\SYSTEM\CurrentControlSet\Services\' + [string]$Service.Name
    $row = [pscustomobject]@{
        Name = [string]$Service.Name; DisplayName = [string]$Service.DisplayName; State = [string]$Service.State; ProcessId = $Service.ProcessId
        PathName = [string]$Service.PathName; StartMode = [string]$Service.StartMode; StartName = [string]$Service.StartName
        DelayedAutoStart = [bool]$Service.DelayedAutoStart; ServiceType = [string]$Service.ServiceType; Description = [string]$Service.Description
    }
    $image = [string](Get-PlRegValue -Path $key -Name 'ImagePath' -Default '')
    if (-not $image) { return $row }
    $row.PathName = Expand-PlEnv $image
    $modes = @('Boot', 'System', 'Auto', 'Manual', 'Disabled')
    $start = Get-PlRegValue -Path $key -Name 'Start'
    if ($start -is [int] -and $start -ge 0 -and $start -lt $modes.Count) { $row.StartMode = $modes[$start] }
    $row.DelayedAutoStart = ([string](Get-PlRegValue -Path $key -Name 'DelayedAutostart' -Default 0) -eq '1')
    if (-not $row.StartName) { $row.StartName = [string](Get-PlRegValue -Path $key -Name 'ObjectName' -Default '') }
    return $row
}

function ConvertTo-PlStartType {
    <#
    .SYNOPSIS
        Maps a service's WMI start mode and delayed-start flag to Automatic, AutomaticDelayed, Manual or
        Disabled.
    .PARAMETER Service
        Win32_Service object.
    #>
    param($Service)
    $mode = [string]$Service.StartMode
    $delayed = $false
    try { $delayed = [bool]$Service.DelayedAutoStart } catch { }
    $result = $mode
    if ($mode -eq 'Auto') { if ($delayed) { $result = 'AutomaticDelayed' } else { $result = 'Automatic' } }
    return $result
}

function Get-PlServiceState {
    <#
    .SYNOPSIS
        Reads one service as a state object: Exists, Start and Status.
    .PARAMETER Name
        Service name.
    #>
    param([string]$Name)
    $t = Get-PlServiceTable
    $s = $t[$Name.ToUpperInvariant()]
    if ($null -eq $s) { return [pscustomobject]@{ Exists = $false; Start = $null; Status = $null } }
    return [pscustomobject]@{ Exists = $true; Start = (ConvertTo-PlStartType -Service $s); Status = [string]$s.State }
}

function Get-PlRunningDependents {
    <#
    .SYNOPSIS
        Lists running services that depend on a service, which stopping it would also stop.
    .DESCRIPTION
        Names of running services that depend on this one (Stop-Service -Force stops them too).
    .PARAMETER Name
        Service name.
    #>
    param([string]$Name)
    try {
        $svc = Get-Service -Name $Name -ErrorAction Stop
        return @($svc.DependentServices | Where-Object { [string]$_.Status -eq 'Running' } | ForEach-Object { [string]$_.Name })
    }
    catch { return @() }
}

function Get-PlServiceLinks {
    <#
    .SYNOPSIS
        Lists the services that need a service, or the services it needs, whether they run or not.
    .PARAMETER Name
        Service name.
    .PARAMETER Needs
        List the services it needs; without it, those that need it.
    #>
    param([string]$Name, [switch]$Needs)
    try {
        $svc = Get-Service -Name $Name -ErrorAction Stop
        $of = $svc.DependentServices
        if ($Needs) { $of = $svc.ServicesDependedOn }
        return @($of | ForEach-Object { [string]$_.Name })
    }
    catch { return @() }
}

function Set-PlServiceState {
    <#
    .SYNOPSIS
        Changes a service's start type and running state, logging any dependent services it stops.
    .DESCRIPTION
        The start type is written before the service is stopped, so one that refuses to stop does not start with the
        next Windows. Windows starts no disabled service: one that has to run and be disabled (a restore of that
        state) is set to manual for the start (1.34.0; before, the first stayed enabled and the second failed).
    .PARAMETER Name
        Service name.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param([string]$Name, $Desired)
    # Windows allows every character but the two slashes in the name of a service (CreateService), 256 at most. Refused
    # besides them (1.35.0, R-511; before, "Intel(R) TPM Provisioning Service" was refused too): quotes and control
    # characters, which do not belong on a command line, and * ? [ ] `, which Stop-Service takes for a pattern.
    if ($Name -notmatch '^[^\\/"\x00-\x1F*?\[\]`]{1,256}$') { throw "Refusing unusual service name '$Name'." }
    $map = @{ Automatic = 'auto'; AutomaticDelayed = 'delayed-auto'; Manual = 'demand'; Disabled = 'disabled'; Boot = 'boot'; System = 'system' }
    $start = [string](Get-PlField $Desired 'Start')
    $status = [string](Get-PlField $Desired 'Status')
    if ($start -and -not $map.ContainsKey($start)) { throw "Unsupported start type '$start'." }
    $config = {
        param([string]$To)
        $r = Invoke-PlNative -FilePath (Get-PlSystemTool 'sc.exe') -Arguments @('config', $Name, 'start=', $map[$To])
        if ($r.ExitCode -ne 0) { throw ('sc.exe config failed with exit code {0}: {1}' -f $r.ExitCode, (($r.Output | Where-Object { $_ }) -join ' ')) }
    }
    if ($status -eq 'Running' -and $start -eq 'Disabled') {
        & $config 'Manual'
        try { Start-Service -Name $Name -ErrorAction Stop } finally { & $config 'Disabled' }
        return
    }
    if ($start) { & $config $start }
    if ($status -eq 'Stopped') {
        $deps = @(Get-PlRunningDependents -Name $Name)
        if ($deps.Count -gt 0) { Write-PlLog ('Stopping {0} also stops dependent service(s): {1}' -f $Name, ($deps -join ', ')) 'Warn' }
        Stop-Service -Name $Name -Force -ErrorAction Stop
    }
    if ($status -eq 'Running') { Start-Service -Name $Name -ErrorAction Stop }
}
#endregion

#region ---- Firewall
function Get-PlFwProfileTable {
    <#
    .SYNOPSIS
        Reads the firewall profiles of the active or the policy store once per scan.
    .PARAMETER Store
        Active (effective) or Local (local store) firewall settings.
    #>
    param([ValidateSet('Active', 'Local')][string]$Store)
    $ps = 'PersistentStore'
    if ($Store -eq 'Active') { $ps = 'ActiveStore' }
    # A read that failed is kept as a failure too (Get-PlCachedValue): before 1.13.0 each firewall check read
    # the store again and waited for the same error.
    return (Get-PlCachedValue -Key ('Fw' + $Store) -Fetch {
            $t = (New-PlMap)
            foreach ($p in @(Get-NetFirewallProfile -PolicyStore $ps -ErrorAction Stop)) { $t[[string]$p.Name] = $p }
            $t
        })
}

function ConvertTo-PlFwText {
    <#
    .SYNOPSIS
        Gives a firewall value as the name NetSecurity shows (True, Block), also when it came as a number.
    .DESCRIPTION
        NetSecurity loaded through the Windows PowerShell compatibility layer of PowerShell 7 returns its enums
        deserialized as numbers (Enabled 1, DefaultInboundAction 4). Import-PlNativeModule avoids that; this
        reads them right if the module was still loaded that way. The numbers are the enums of NetSecurity:
        GpoBoolean 0 False, 1 True, 2 NotConfigured; Action 0 NotConfigured, 2 Allow, 4 Block; a rule's Enabled
        1 True, 2 False; Direction 1 Inbound, 2 Outbound.
    .PARAMETER Prop
        Property name of the firewall profile or rule.
    .PARAMETER Value
        The value read.
    .PARAMETER Rule
        The value is a firewall rule's, not a profile's.
    #>
    param([string]$Prop, $Value, [switch]$Rule)
    $v = [string]$Value
    if ($v -notmatch '^\d+$' -or $Prop -in @('LogMaxSizeKilobytes', 'LogFileName', 'Name', 'DisplayName')) { return $v }
    $n = [int]$v
    $map = $null
    if ($Prop -in @('DefaultInboundAction', 'DefaultOutboundAction', 'Action')) { $map = @{ 0 = 'NotConfigured'; 2 = 'Allow'; 4 = 'Block' } }
    elseif ($Prop -eq 'Direction') { $map = @{ 1 = 'Inbound'; 2 = 'Outbound' } }
    elseif ($Rule -and $Prop -eq 'Enabled') { $map = @{ 1 = 'True'; 2 = 'False' } }
    elseif (-not $Rule) { $map = @{ 0 = 'False'; 1 = 'True'; 2 = 'NotConfigured' } }
    if ($null -ne $map -and $map.ContainsKey($n)) { return $map[$n] }
    return $v
}

# The value Microsoft documents as the default "when managing a computer" for each firewall profile setting
# Palisade changes (Set-NetFirewallProfile on Microsoft Learn). NotConfigured in the local store stands for it.
$script:PlFwComputerDefaults = @{ Enabled = 'True'; DefaultInboundAction = 'Block'; AllowInboundRules = 'True'; LogBlocked = 'False'; LogMaxSizeKilobytes = '4096' }

function Resolve-PlFwEffective {
    <#
    .SYNOPSIS
        Turns a firewall profile value that is NotConfigured into the value Windows actually applies.
    .PARAMETER Prop
        Property name of the firewall profile or SMB configuration.
    .PARAMETER Value
        Value from the firewall profile.
    #>
    param([string]$Prop, $Value)
    $v = [string]$Value
    if ($v -and $v -ne 'NotConfigured') { return $v }
    $d = @{ Enabled = 'True'; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow'; AllowInboundRules = 'True'; LogBlocked = 'False'; LogAllowed = 'False'; LogMaxSizeKilobytes = '4096'; NotifyOnListen = 'True' }
    if ($d.ContainsKey($Prop)) { return $d[$Prop] }
    return $v
}

function Get-PlFwProfileState {
    <#
    .SYNOPSIS
        Reads one firewall profile property, both the local and the effective value.
    .PARAMETER Profile
        Domain, Private or Public.
    .PARAMETER Prop
        Property name of the firewall profile or SMB configuration.
    #>
    param([string]$Profile, [string]$Prop)
    $a = (Get-PlFwProfileTable -Store Active)[$Profile]
    $l = (Get-PlFwProfileTable -Store Local)[$Profile]
    $local = $null
    if ($null -ne $l) { $local = ConvertTo-PlFwText -Prop $Prop -Value $l.$Prop }
    $eff = $local
    if ($null -ne $a) { $eff = ConvertTo-PlFwText -Prop $Prop -Value $a.$Prop }
    return [pscustomobject]@{ Exists = $true; Local = $local; Effective = (Resolve-PlFwEffective -Prop $Prop -Value $eff) }
}

function Test-PlFwProfileEffective {
    <#
    .SYNOPSIS
        Returns $false when the firewall profile value Windows applies differs from the requested one.
    .DESCRIPTION
        Palisade writes the local firewall store. Group Policy settings are merged over it, so the local value
        can read back as requested while the value in force is another one; a change like that took no effect.
        $true when the value in force is unknown (the active store could not be read).
    .PARAMETER Target
        The firewall profile target (profile and prop).
    .PARAMETER State
        State read back from Get-PlFwProfileState.
    .PARAMETER Desired
        The requested state (Local).
    #>
    param($Target, $State, $Desired)
    $prop = [string](Get-PlField $Target 'prop')
    $e = [string](Get-PlField $State 'Effective')
    if (-not $e) { return $true }
    $want = [string](Resolve-PlFwEffective -Prop $prop -Value (Get-PlField $Desired 'Local'))
    return [string]::Equals([string](Resolve-PlFwEffective -Prop $prop -Value $e), $want, [StringComparison]::OrdinalIgnoreCase)
}

function Set-PlFwProfileState {
    <#
    .SYNOPSIS
        Sets one firewall profile property in the local store.
    .DESCRIPTION
        NotConfigured is what a local setting says before anyone sets it, but Microsoft documents writing it
        for Group Policy objects only. It is tried first, so that a restore puts back exactly what was there;
        if the local store refuses it, the value documented as the default for a computer is written instead,
        which Test-PlStateEqual accepts as the same setting. Two settings always get that value written out:
        the log size, which is a number and has no such state (anything that is not a number of kilobytes is
        refused here with a plain message), and the firewall switch, which is never left to how a missing
        value is read.
    .PARAMETER Profile
        Domain, Private or Public.
    .PARAMETER Prop
        Property name of the firewall profile or SMB configuration.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param([string]$Profile, [string]$Prop, $Desired)
    $v = [string](Get-PlField $Desired 'Local')
    $default = ''
    if ($v -eq 'NotConfigured' -and $script:PlFwComputerDefaults.ContainsKey($Prop)) { $default = [string]$script:PlFwComputerDefaults[$Prop] }
    if ($default -and ($Prop -eq 'Enabled' -or $Prop -eq 'LogMaxSizeKilobytes')) {
        Write-PlLog ('Firewall {0} {1}: NotConfigured is written as {2}, the value Windows documents as the default for a computer.' -f $Profile, $Prop, $default)
        $v = $default
        $default = ''
    }
    $splat = @{ Profile = $Profile; ErrorAction = 'Stop' }
    if ($Prop -eq 'LogMaxSizeKilobytes') {
        $n = [uint64]0
        if (-not [uint64]::TryParse($v, [ref]$n) -or $n -lt 1) { throw "The firewall log size is a number of kilobytes; '$v' is not one." }
        $splat[$Prop] = $n
        Set-NetFirewallProfile @splat
        return
    }
    if (-not $v) { throw "There is no value to write for the firewall setting $Prop." }
    $splat[$Prop] = $v
    if (-not $default) { Set-NetFirewallProfile @splat; return }
    try { Set-NetFirewallProfile @splat }
    catch {
        Write-PlLog ('The local firewall store did not take NotConfigured for {0} {1} ({2}). Writing {3}, the value Windows documents as the default for a computer.' -f $Profile, $Prop, $_.Exception.Message, $default) 'Warn'
        $splat[$Prop] = $default
        Set-NetFirewallProfile @splat
    }
}

function Get-PlFwRuleState {
    <#
    .SYNOPSIS
        Reads whether one firewall rule exists and is enabled.
    .PARAMETER Name
        Firewall rule name (not the display name).
    #>
    param([string]$Name)
    $r = Get-PlExactFwRule -Name $Name
    if ($null -eq $r) { return [pscustomobject]@{ Exists = $false; Enabled = $null } }
    # As text or as the number behind it (1 is True), which the compatibility layer of PowerShell 7 hands over.
    return [pscustomobject]@{ Exists = $true; Enabled = ((ConvertTo-PlFwText -Rule -Prop 'Enabled' -Value $r.Enabled) -eq 'True') }
}

function Get-PlExactFwRule {
    <#
    .SYNOPSIS
        Returns the one firewall rule whose name is exactly the given text, or $null.
    .DESCRIPTION
        Get-NetFirewallRule -Name takes a wildcard pattern, so a name from a change file such as * would
        select every rule, and a name with [ ] other rules than the one meant. The result is filtered by exact
        comparison; a name that contains wildcard characters is looked up in the full rule list instead.
        One lookup takes nearly a second and the whole list about two (measured on Windows 11 26H2), so from the third
        rule on they come from the list, which a change makes Palisade read again (1.35.0, R-508). Only the answer
        "not found" means there is no such rule: with the firewall service stopped every rule was missing before.
    .PARAMETER Name
        Firewall rule name (not the display name).
    #>
    param([string]$Name)
    if (-not $Name) { return $null }
    $c = $script:Pl.Cache
    $c['FwRuleReads'] = 1 + [int]$c['FwRuleReads']
    if ($Name -match '[*?`\[\]]' -or $c.ContainsKey('FwRules') -or [int]$c['FwRuleReads'] -gt 2) {
        $found = @((Get-PlCachedValue -Key 'FwRules' -Fetch {
                    $m = (New-PlMap)
                    foreach ($r in @(Get-NetFirewallRule -ErrorAction Stop)) { $k = ([string]$r.Name).ToUpperInvariant(); if ($m.ContainsKey($k)) { $m[$k] = @($m[$k]) + $r } else { $m[$k] = $r } }
                    $m
                })[$Name.ToUpperInvariant()] | Where-Object { $null -ne $_ })
    }
    else {
        try { $found = @(Get-NetFirewallRule -Name $Name -ErrorAction Stop) }
        catch { if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound) { throw }; $found = @() }
    }
    $exact = @($found | Where-Object { [string]::Equals([string]$_.Name, $Name, [StringComparison]::OrdinalIgnoreCase) })
    if ($exact.Count -eq 1) { return $exact[0] }
    return $null
}

function Set-PlFwRuleState {
    <#
    .SYNOPSIS
        Enables or disables one firewall rule.
    .PARAMETER Name
        Firewall rule name (not the display name).
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param([string]$Name, $Desired)
    # The rule object is piped in, never the name: -Name is a wildcard pattern (see Get-PlExactFwRule).
    $r = Get-PlExactFwRule -Name $Name
    if ($null -eq $r) { throw "Firewall rule '$Name' was not found." }
    if (ConvertTo-PlBool (Get-PlField $Desired 'Enabled')) { $r | Enable-NetFirewallRule -ErrorAction Stop }
    else { $r | Disable-NetFirewallRule -ErrorAction Stop }
}
#endregion

#region ---- SMB
function Get-PlSmbConfig {
    <#
    .SYNOPSIS
        Reads the SMB server or client configuration once per scan.
    .PARAMETER Side
        Server or Client.
    #>
    param([ValidateSet('Server', 'Client')][string]$Side)
    return (Get-PlCachedValue -Key ('Smb' + $Side) -Fetch {
            if ($Side -eq 'Server') { Get-SmbServerConfiguration -ErrorAction Stop }
            else { Get-SmbClientConfiguration -ErrorAction Stop }
        })
}

function Get-PlSmbState {
    <#
    .SYNOPSIS
        Reads one SMB server or client property as a state object.
    .PARAMETER Side
        Server or Client.
    .PARAMETER Prop
        Property name of the firewall profile or SMB configuration.
    #>
    param([string]$Side, [string]$Prop)
    $c = Get-PlSmbConfig -Side $Side
    $pp = $c.PSObject.Properties[$Prop]
    if ($null -eq $pp) { return [pscustomobject]@{ Exists = $false; Value = $null } }
    return [pscustomobject]@{ Exists = $true; Value = (ConvertTo-PlPlainValue $pp.Value) }
}

function Set-PlSmbState {
    <#
    .SYNOPSIS
        Sets one SMB server or client property.
    .PARAMETER Side
        Server or Client.
    .PARAMETER Prop
        Property name of the firewall profile or SMB configuration.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param([string]$Side, [string]$Prop, $Desired)
    $splat = @{ Force = $true; Confirm = $false; ErrorAction = 'Stop' }
    $splat[$Prop] = Get-PlField $Desired 'Value'
    if ($Side -eq 'Server') { Set-SmbServerConfiguration @splat } else { Set-SmbClientConfiguration @splat }
}
#endregion

#region ---- IP protocol
# Source routing and redirects of IPv4 and IPv6 (1.35.0, R-470 and R-564). Windows has a running and a stored setting of each
# (netsh interface ipv4 set global, Microsoft Learn: store=active lasts until the next boot, store=persistent is kept).
# Seen on Windows 11 26H2, 26300.10251:
# - IPv4: the stored setting is DisableIPSourceRouting and EnableICMPRedirect under Tcpip\Parameters, the values the baselines
#   name: written by hand, "netsh interface ipv4 show global store=persistent" shows them, and the running setting stays.
# - IPv6: the stored setting is a binary value under Control\Nsi, which Set-NetIPv6Protocol writes. DisableIPSourceRouting
#   under Tcpip6\Parameters changes neither setting; it stays for the tools that audit it.
# So a check that reads the registry alone passes while Windows goes on accepting such packets until a restart.
$script:PlTcpKey = 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
# What Set-NetIPv4Protocol was seen to write there: the two stored settings, and two texts that hold no address.
$script:PlTcpStored = @('DisableIPSourceRouting', 'EnableICMPRedirect', 'IPAutoconfigurationMask', 'IPAutoconfigurationSubnet')

function Get-PlNetProtoState {
    <#
    .SYNOPSIS
        Reads one global setting of IPv4 or IPv6 as a state object.
    .PARAMETER Family
        IPv4 or IPv6.
    .PARAMETER Prop
        Property of Get-NetIPv4Protocol or Get-NetIPv6Protocol: SourceRoutingBehavior or IcmpRedirects.
    #>
    param([ValidateSet('IPv4', 'IPv6')][string]$Family, [string]$Prop)
    $c = Get-PlCachedValue -Key ('NetProto' + $Family) -Fetch {
        if ($Family -eq 'IPv4') { Get-NetIPv4Protocol -ErrorAction Stop } else { Get-NetIPv6Protocol -ErrorAction Stop }
    }
    $pp = $c.PSObject.Properties[$Prop]
    if ($null -eq $pp) { return [pscustomobject]@{ Exists = $false; Value = $null } }
    return [pscustomobject]@{ Exists = $true; Value = [string]$pp.Value }
}

function Set-PlNetProtoState {
    <#
    .SYNOPSIS
        Sets one global setting of IPv4 or IPv6 in the running network stack.
    .DESCRIPTION
        IPv6: Set-NetIPv6Protocol changes the running and the stored setting, and nothing else has the stored one.
        IPv4: only the running setting is changed here, as the stored one is a registry value with a row and a journal
        entry of its own. Set-NetIPv4Protocol writes both, and that broke the undo (R-564, found by applying and undoing
        on a real PC): the row of the registry value found it written already, so the journal did not have it, and the
        undo left the value behind. It also adds two texts without a meaning, and it fails with "Element not found" where
        no setting is stored. So a stored setting is there while it runs, and afterwards each value is what it was.
        Not netsh with store=active, which does the same in one step: netsh loads the helper DLLs registered on the PC
        (ATT&CK T1546.007, PERS-NETSH), and Palisade would start them as administrator.
    .PARAMETER Family
        IPv4 or IPv6.
    .PARAMETER Prop
        SourceRoutingBehavior or IcmpRedirects.
    .PARAMETER Desired
        The state to apply: Value holds Forward, DontForward or Drop, or Enabled or Disabled.
    #>
    param([string]$Family, [string]$Prop, $Desired)
    # The settings, their documented values, and the number of each in the stored setting of IPv4.
    $allowed = @{ SourceRoutingBehavior = @{ Forward = 0; DontForward = 1; Drop = 2 }; IcmpRedirects = @{ Disabled = 0; Enabled = 1 } }
    $v = [string](Get-PlField $Desired 'Value')
    # A change file can name anything: only these two settings and their documented values reach the cmdlet.
    if (-not $allowed.ContainsKey($Prop) -or -not $allowed[$Prop].ContainsKey($v)) { throw ("'{0}' is not a value of {1} {2} that Palisade sets." -f $v, $Family, $Prop) }
    $splat = @{ Confirm = $false; ErrorAction = 'Stop' }
    $splat[$Prop] = $v
    if ($Family -eq 'IPv6') { Set-NetIPv6Protocol @splat; return }
    if ($Family -ne 'IPv4') { throw ("'{0}' is no IP protocol." -f $Family) }
    $stored = 'EnableICMPRedirect'
    if ($Prop -eq 'SourceRoutingBehavior') { $stored = 'DisableIPSourceRouting' }
    $was = (New-PlOrderedMap)
    foreach ($n in $script:PlTcpStored) { $was[$n] = Get-PlRegState -Path $script:PlTcpKey -Name $n }
    try {
        Set-PlRegState -Path $script:PlTcpKey -Name $stored -Desired ([pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = $allowed[$Prop][$v] })
        Set-NetIPv4Protocol @splat
    }
    finally {
        # Also after an error and Ctrl+C. Taking the values away does not change the running setting (26H2).
        foreach ($n in $script:PlTcpStored) { Set-PlRegState -Path $script:PlTcpKey -Name $n -Desired $was[$n] }
    }
}
#endregion

#region ---- Optional features
function Test-PlDismModuleUsable {
    <#
    .SYNOPSIS
        Returns $false when the DISM cmdlets cannot work in this PowerShell, so features are read and changed
        with dism.exe instead.
    .DESCRIPTION
        In PowerShell 7.7 installed from the Microsoft Store (a packaged app, under WindowsApps), every DISM
        cmdlet failed with "Class not registered" after about 133 seconds on Windows 10 22H2, while dism.exe
        answered in under a second. Packaged PowerShell goes to dism.exe at once; elsewhere a cmdlet that has
        failed once in this process is not tried again.
    #>
    if ($script:Pl.ContainsKey('DismFailed')) { return $false }
    return (-not (Test-PlPackagedShell))
}

function Test-PlPackagedShell {
    <#
    .SYNOPSIS
        Says whether this PowerShell is the packaged app from the Microsoft Store (its folder under WindowsApps).
    .DESCRIPTION
        Two reads fail there that work in the same PowerShell installed from a ZIP or an MSI: the DISM cmdlets
        (Test-PlDismModuleUsable) and the BITS jobs, which Get-BitsTransfer does not list (Test-PlBitsNative).
    #>
    return (([string]$PSHOME).IndexOf('\WindowsApps\', [StringComparison]::OrdinalIgnoreCase) -ge 0)
}

function Set-PlDismFailed {
    <#
    .SYNOPSIS
        Notes that a DISM cmdlet failed in this process, so the rest of it uses dism.exe.
    .PARAMETER Message
        The error of the cmdlet, for the log.
    #>
    param([string]$Message)
    if ($script:Pl.ContainsKey('DismFailed')) { return }
    $script:Pl['DismFailed'] = $Message
    Write-PlLog ('The DISM cmdlets failed ({0}); optional features are read and changed with dism.exe.' -f $Message) 'Warn'
}

function Get-PlDismListCommand {
    <#
    .SYNOPSIS
        Returns the command that lists every optional feature or feature on demand as rows "name | state":
        @{ Name; FilePath; Arguments }.
    .DESCRIPTION
        The features on demand come from dism.exe. The optional features come from the DISM cmdlet in a Windows
        PowerShell 5.1 of their own, where it works whatever PowerShell runs Palisade: "dism.exe /Get-Features" leaves
        out features that Windows has. On Windows 11 26H2 it did not list Remote Desktop Connection, which was on, and
        Recall, so the checks of Recall could take it for not installed (1.34.0). It takes about 3 seconds longer, in
        the background.
    .PARAMETER Kind
        Features or Capabilities.
    .PARAMETER Tool
        Use dism.exe for the optional features too: for when the cmdlet failed.
    #>
    param([ValidateSet('Features', 'Capabilities')][string]$Kind, [switch]$Tool)
    if ($Kind -eq 'Features' -and -not $Tool) {
        $c = Get-PlWinPSLine -Command "`$ErrorActionPreference='Stop'; Get-WindowsOptionalFeature -Online | ForEach-Object { `$_.FeatureName + ' | ' + `$_.State }"
        return @{ Name = 'Get-WindowsOptionalFeature'; FilePath = $c.FilePath; Arguments = $c.Arguments }
    }
    return @{ Name = ('dism.exe /Get-' + $Kind); FilePath = (Get-PlSystemTool 'dism.exe'); Arguments = [string[]]@('/English', '/Online', ('/Get-' + $Kind), '/Format:Table') }
}

function Start-PlDismPrefetch {
    <#
    .SYNOPSIS
        Starts listing the optional features or the features on demand (Get-PlDismListCommand), so the list is ready
        when the first check of the scan that reads one comes.
    .DESCRIPTION
        Each list takes 5 to 10 seconds, which a scan used to wait before its first check (Windows 11
        26H2 in a VM, 1.26.0). Started here, the list is read while the checks before the first feature check run,
        and that check waits only for what is left (Initialize-PlFeatureCache, Initialize-PlCapabilityCache).
        In processes of their own: a DISM cmdlet in this process would hold the scan. Both lists can be read at
        once: two dism.exe started together each ended with exit code 0, in 6.6 s for both. A list that cannot
        be started, or fails, is read again the usual way when it is needed; a list no check waited for (a scan
        stopped early) is left to finish on its own. Elevated only: without elevation DISM refuses.
    .PARAMETER Kinds
        Features, Capabilities or both.
    #>
    param([string[]]$Kinds)
    foreach ($k in @($Kinds)) {
        if ($k -notin @('Features', 'Capabilities')) { continue }
        $key = 'DismRun:' + $k
        if ($script:Pl.Cache.ContainsKey($k) -or $script:Pl.Cache.ContainsKey($key)) { continue }
        $c = Get-PlDismListCommand -Kind $k
        try { $script:Pl.Cache[$key] = Start-PlNative -FilePath $c.FilePath -Arguments $c.Arguments }
        catch { Write-PlLog ('{0} could not be started with the scan: {1}' -f $c.Name, $_.Exception.Message) 'Warn' }
    }
}

function Receive-PlDismPrefetch {
    <#
    .SYNOPSIS
        Hands over the process that Start-PlDismPrefetch started for a list, once, or returns $null.
    .PARAMETER Kind
        Features or Capabilities.
    #>
    param([string]$Kind)
    $key = 'DismRun:' + $Kind
    if (-not $script:Pl.Cache.ContainsKey($key)) { return $null }
    $run = $script:Pl.Cache[$key]
    [void]$script:Pl.Cache.Remove($key)
    return $run
}

function Get-PlDismList {
    <#
    .SYNOPSIS
        Lists every optional feature or feature on demand with a process of its own (Get-PlDismListCommand):
        @{ Name; State }, the state spelled as the DISM cmdlets spell it.
    .DESCRIPTION
        One row "name | state" each. The table of dism.exe has a header row and rows of dashes around them, and spells
        two states in words: "Disabled with Payload Removed" becomes DisabledWithPayloadRemoved and "Not Present"
        NotPresent, the names of the cmdlets' states.
    .PARAMETER Kind
        Features or Capabilities.
    .PARAMETER Run
        The process that Start-PlDismPrefetch started for this list, to wait for instead of starting one.
    #>
    param([ValidateSet('Features', 'Capabilities')][string]$Kind, $Run)
    $c = Get-PlDismListCommand -Kind $Kind -Tool:(-not $script:Pl.IsAdmin)
    if ($null -ne $Run) { $r = Wait-PlNative -Run $Run -TimeoutSec 600 }
    else {
        $r = Invoke-PlNative -FilePath $c.FilePath -Arguments $c.Arguments -TimeoutSec 600
        if ($r.ExitCode -ne 0 -and $Kind -eq 'Features' -and $script:Pl.IsAdmin) {
            Write-PlLog ('{0} failed with exit code {1}, so dism.exe lists the optional features, without those it leaves out: {2}' -f $c.Name, $r.ExitCode, ((@($r.Output) | Where-Object { $_ }) -join ' ')) 'Warn'
            $c = Get-PlDismListCommand -Kind $Kind -Tool
            $r = Invoke-PlNative -FilePath $c.FilePath -Arguments $c.Arguments -TimeoutSec 600
            $script:Pl.Cache['FeaturesIncomplete'] = $true
        }
    }
    if ($r.ExitCode -ne 0) { throw ('{0} failed with exit code {1}: {2}' -f $c.Name, $r.ExitCode, ((@($r.Output) | Where-Object { $_ }) -join ' ')) }
    $n = 0
    foreach ($line in @($r.Output)) {
        $parts = ([string]$line).Split('|')
        if ($parts.Length -ne 2) { continue }
        $name = $parts[0].Trim(); $state = $parts[1].Trim()
        if (-not $name -or -not $state -or $name.Trim('-') -eq '' -or $state -eq 'State') { continue }
        $words = @($state -split ' ' | Where-Object { $_ } | ForEach-Object { $_.Substring(0, 1).ToUpperInvariant() + $_.Substring(1) })
        $n++
        [pscustomobject]@{ Name = $name; State = ($words -join '') }
    }
    if ($n -eq 0) { throw ($c.Name + ' listed nothing.') }
}

function Invoke-PlDismChange {
    <#
    .SYNOPSIS
        Runs one change of dism.exe on the running Windows without restarting; exit code 3010 (restart needed)
        is success.
    .PARAMETER Arguments
        The command and its options after /Online, for example /Disable-Feature /FeatureName:TFTP.
    #>
    param([string[]]$Arguments)
    # Adding or removing a feature can take many minutes on a slow disk or with servicing pending.
    $r = Invoke-PlNative -FilePath (Get-PlSystemTool 'dism.exe') -Arguments (@('/English', '/Online') + $Arguments + @('/NoRestart')) -TimeoutSec 3600
    if ($r.ExitCode -ne 0 -and $r.ExitCode -ne 3010) { throw ('dism.exe {0} failed with exit code {1}: {2}' -f ($Arguments -join ' '), $r.ExitCode, ((@($r.Output) | Where-Object { $_ }) -join ' ')) }
}

function Initialize-PlFeatureCache {
    <#
    .SYNOPSIS
        Reads the state of all Windows optional features in one call and caches it.
    .DESCRIPTION
        From the list that the scan started (Start-PlDismPrefetch) when there is one; else with the DISM cmdlets
        where they work in this process (Test-PlDismModuleUsable), else with a process of its own (Get-PlDismList).
        Without elevation all refuse, and the error is thrown.
    #>
    $t = (New-PlMap)
    $run = Receive-PlDismPrefetch -Kind Features
    if ($null -ne $run) {
        try {
            foreach ($f in @(Get-PlDismList -Kind Features -Run $run)) { $t[([string]$f.Name).ToUpperInvariant()] = [string]$f.State }
            $script:Pl.Cache['Features'] = $t
            return
        }
        catch {
            Write-PlLog ('The optional features listed for this scan could not be read, so they are read again: ' + $_.Exception.Message) 'Warn'
            $t = (New-PlMap)
        }
    }
    if (Test-PlDismModuleUsable) {
        try {
            foreach ($f in @(Invoke-PlInProtectedTemp { Get-WindowsOptionalFeature -Online -ErrorAction Stop })) { $t[([string]$f.FeatureName).ToUpperInvariant()] = [string]$f.State }
            $script:Pl.Cache['Features'] = $t
            return
        }
        catch {
            if (-not $script:Pl.IsAdmin) { throw }
            Set-PlDismFailed -Message $_.Exception.Message
        }
    }
    foreach ($f in @(Get-PlDismList -Kind Features)) { $t[([string]$f.Name).ToUpperInvariant()] = [string]$f.State }
    $script:Pl.Cache['Features'] = $t
}

function ConvertTo-PlFeatureState {
    <#
    .SYNOPSIS
        Normalizes optional feature states (pending states count as their target state).
    .PARAMETER State
        Feature state reported by Windows.
    #>
    param([string]$State)
    if ($State -eq 'DisablePending') { return 'Disabled' }
    if ($State -eq 'EnablePending') { return 'Enabled' }
    return $State
}

function Test-PlCapabilityName {
    <#
    .SYNOPSIS
        Returns $true when a Feature target names a feature on demand (capability) rather than an optional feature.
    .DESCRIPTION
        Capability identities contain tildes (VBSCRIPT~~~~, Browser.InternetExplorer~~~~0.0.11.0); optional
        feature names never do.
    .PARAMETER Name
        Feature or capability name from the catalog.
    #>
    param([string]$Name)
    return ($Name.IndexOf('~', [StringComparison]::Ordinal) -ge 0)
}

function ConvertTo-PlCapabilityState {
    <#
    .SYNOPSIS
        Maps a DISM capability state to the Enabled or Disabled state used by Feature targets.
    .PARAMETER State
        Capability state reported by Get-WindowsCapability (Installed, NotPresent, InstallPending and so on).
    #>
    param([string]$State)
    if ($State -in @('Installed', 'InstallPending', 'PartiallyInstalled')) { return 'Enabled' }
    return 'Disabled'
}

function Initialize-PlCapabilityCache {
    <#
    .SYNOPSIS
        Reads all features on demand in one call and caches name and state by upper-case identity.
    .DESCRIPTION
        From the list that the scan started (Start-PlDismPrefetch) when there is one; else as optional
        features are read (Initialize-PlFeatureCache).
    #>
    $t = (New-PlMap)
    $list = $null
    $run = Receive-PlDismPrefetch -Kind Capabilities
    if ($null -ne $run) {
        try { $list = @(Get-PlDismList -Kind Capabilities -Run $run) }
        catch {
            Write-PlLog ('The features on demand dism.exe listed for this scan could not be read, so they are read again: ' + $_.Exception.Message) 'Warn'
            $list = $null
        }
    }
    if ($null -eq $list -and (Test-PlDismModuleUsable)) {
        try { $list = @(Invoke-PlInProtectedTemp { Get-WindowsCapability -Online -ErrorAction Stop }) }
        catch {
            if (-not $script:Pl.IsAdmin) { throw }
            Set-PlDismFailed -Message $_.Exception.Message
        }
    }
    if ($null -eq $list) { $list = @(Get-PlDismList -Kind Capabilities) }
    foreach ($c in $list) {
        $t[([string]$c.Name).ToUpperInvariant()] = [pscustomobject]@{ Name = [string]$c.Name; State = [string]$c.State }
    }
    $script:Pl.Cache['Capabilities'] = $t
}

function Find-PlCapability {
    <#
    .SYNOPSIS
        Returns the cached capability (Name, State) whose identity starts with a catalog name, or $null.
    .DESCRIPTION
        The catalog stores the stable prefix (VBSCRIPT~~~~); Windows reports the full identity, which can carry a
        version (VBScript~~~~0.0.1.0). Matching is case-insensitive and picks the first identity in sorted order.
        Errors (DISM unavailable, not elevated) are thrown, never reported as "not present". The identities are
        sorted once for the table that is cached, not once per call.
    .PARAMETER Name
        Capability name prefix from the catalog.
    #>
    param([string]$Name)
    if (-not $script:Pl.Cache.ContainsKey('Capabilities')) { Initialize-PlCapabilityCache }
    $table = $script:Pl.Cache['Capabilities']
    $order = $script:Pl.Cache['CapabilityOrder']
    if ($null -eq $order -or -not [object]::ReferenceEquals($order.Table, $table)) {
        $order = [pscustomobject]@{ Table = $table; Keys = [string[]]@($table.Keys | Sort-Object) }
        $script:Pl.Cache['CapabilityOrder'] = $order
    }
    $prefix = $Name.ToUpperInvariant()
    foreach ($k in $order.Keys) {
        if (([string]$k).StartsWith($prefix, [StringComparison]::Ordinal)) { return $table[$k] }
    }
    return $null
}

function Get-PlCapabilityState {
    <#
    .SYNOPSIS
        Reads the state of one feature on demand (Windows capability).
    .PARAMETER Name
        Capability name prefix from the catalog.
    #>
    param([string]$Name)
    $c = Find-PlCapability -Name $Name
    if ($null -eq $c) { return [pscustomobject]@{ Exists = $false; State = $null } }
    return [pscustomobject]@{ Exists = $true; State = (ConvertTo-PlCapabilityState ([string]$c.State)) }
}

function Set-PlCapabilityState {
    <#
    .SYNOPSIS
        Adds or removes one feature on demand; adding it back downloads it from Windows Update or the configured source.
    .PARAMETER Name
        Capability name prefix from the catalog.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param([string]$Name, $Desired)
    $script:Pl.Cache.Remove('Capabilities')
    $c = Find-PlCapability -Name $Name
    $script:Pl.Cache.Remove('Capabilities')
    if ($null -eq $c) { throw "Feature on demand '$Name' is not offered on this PC." }
    $add = ([string](Get-PlField $Desired 'State') -eq 'Enabled')
    if (-not (Test-PlDismModuleUsable)) {
        if ($add) { Invoke-PlDismChange -Arguments @('/Add-Capability', ('/CapabilityName:' + [string]$c.Name)) }
        else { Invoke-PlDismChange -Arguments @('/Remove-Capability', ('/CapabilityName:' + [string]$c.Name)) }
        return
    }
    if ($add) { Invoke-PlInProtectedTemp { Add-WindowsCapability -Online -Name ([string]$c.Name) -ErrorAction Stop } | Out-Null }
    else { Invoke-PlInProtectedTemp { Remove-WindowsCapability -Online -Name ([string]$c.Name) -ErrorAction Stop } | Out-Null }
}

function Get-PlFeatureState {
    <#
    .SYNOPSIS
        Reads the state of one Windows optional feature or feature on demand.
    .PARAMETER Name
        Optional feature name, or a capability name containing tildes.
    #>
    param([string]$Name)
    if (Test-PlCapabilityName $Name) { return (Get-PlCapabilityState -Name $Name) }
    if (-not $script:Pl.Cache.ContainsKey('Features') -and $script:Pl.Cache.ContainsKey('DismRun:Features')) {
        # The first feature this scan reads: the list started with the scan (Start-PlDismPrefetch).
        try { Initialize-PlFeatureCache } catch { Write-PlLog ('Optional feature list unavailable, falling back to per-feature queries: ' + $_.Exception.Message) 'Warn' }
    }
    if (-not $script:Pl.Cache.ContainsKey('Features') -and -not (Test-PlDismModuleUsable)) { Initialize-PlFeatureCache }
    if ($script:Pl.Cache.ContainsKey('Features')) {
        $t = $script:Pl.Cache['Features']
        $k = $Name.ToUpperInvariant()
        if ($t.ContainsKey($k)) { return [pscustomobject]@{ Exists = $true; State = (ConvertTo-PlFeatureState $t[$k]) } }
        return [pscustomobject]@{ Exists = $false; State = $null }
    }
    try { $f = Invoke-PlInProtectedTemp { Get-WindowsOptionalFeature -Online -FeatureName $Name -ErrorAction Stop } }
    catch {
        if (-not $script:Pl.IsAdmin) { throw }
        # Elevated, the cmdlet fails only when DISM cannot be used (a name it does not know gives nothing):
        # answering "not present" would pass a check unread. dism.exe gives the answer, or its own error.
        Set-PlDismFailed -Message $_.Exception.Message
        return (Get-PlFeatureState -Name $Name)
    }
    if ($null -eq $f) { return [pscustomobject]@{ Exists = $false; State = $null } }
    return [pscustomobject]@{ Exists = $true; State = (ConvertTo-PlFeatureState ([string]$f.State)) }
}

function Set-PlFeatureState {
    <#
    .SYNOPSIS
        Enables or disables one Windows optional feature without restarting.
    .PARAMETER Name
        Optional feature name.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param([string]$Name, $Desired)
    if (Test-PlCapabilityName $Name) { Set-PlCapabilityState -Name $Name -Desired $Desired; return }
    $state = [string](Get-PlField $Desired 'State')
    if (-not (Test-PlDismModuleUsable)) {
        if ($state -eq 'Enabled') { Invoke-PlDismChange -Arguments @('/Enable-Feature', ('/FeatureName:' + $Name), '/All') }
        elseif ($state -eq 'DisabledWithPayloadRemoved') { Invoke-PlDismChange -Arguments @('/Disable-Feature', ('/FeatureName:' + $Name), '/Remove') }
        else { Invoke-PlDismChange -Arguments @('/Disable-Feature', ('/FeatureName:' + $Name)) }
        return
    }
    if ($state -eq 'Enabled') { Invoke-PlInProtectedTemp { Enable-WindowsOptionalFeature -Online -FeatureName $Name -All -NoRestart -ErrorAction Stop } | Out-Null }
    elseif ($state -eq 'DisabledWithPayloadRemoved') { Invoke-PlInProtectedTemp { Disable-WindowsOptionalFeature -Online -FeatureName $Name -Remove -NoRestart -ErrorAction Stop } | Out-Null }
    else { Invoke-PlInProtectedTemp { Disable-WindowsOptionalFeature -Online -FeatureName $Name -NoRestart -ErrorAction Stop } | Out-Null }
}
#endregion

#region ---- Audit policy (auditpol, keyed by subcategory GUID so output localization does not matter)
function ConvertFrom-PlAuditCsv {
    <#
    .SYNOPSIS
        Parses auditpol /backup CSV output into a table of subcategory GUID to setting value.
    .DESCRIPTION
        Pure: parses auditpol /backup CSV lines into @{ '{GUID}' = SettingValue(0-3) }.
    .PARAMETER Lines
        Text lines to parse.
    #>
    param([string[]]$Lines)
    $t = (New-PlMap)
    foreach ($line in $Lines) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $fields = $line.Split(',')
        # A row for one user (per-user audit policy) names a SID as its policy target; the system setting of the
        # same subcategory must not be replaced by it.
        if ($fields.Length -gt 1 -and $fields[1].Trim() -match '^S-1-') { continue }
        $guid = $null
        foreach ($f in $fields) { if ($f.Trim() -match '^\{[0-9A-Fa-f-]{36}\}$') { $guid = $f.Trim().ToUpperInvariant(); break } }
        if (-not $guid) { continue }
        $n = 0
        if ([int]::TryParse($fields[$fields.Length - 1].Trim(), [ref]$n)) { $t[$guid] = $n }
    }
    return $t
}

function Get-PlAuditTable {
    <#
    .SYNOPSIS
        Reads the advanced audit policy once per scan.
    #>
    return (Get-PlCachedValue -Key 'Audit' -Fetch {
            $file = New-PlTempPath -Extension '.csv'
            try {
                $r = Invoke-PlNative -FilePath (Get-PlSystemTool 'auditpol.exe') -Arguments @('/backup', ('/file:' + $file))
                if ($r.ExitCode -ne 0) { throw ('auditpol /backup failed ({0}): {1}' -f $r.ExitCode, ($r.Output -join ' ')) }
                ConvertFrom-PlAuditCsv -Lines @(Get-Content -LiteralPath $file -ErrorAction Stop)
            }
            finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
        })
}

function Get-PlAuditState {
    <#
    .SYNOPSIS
        Reads the setting of one audit subcategory.
    .PARAMETER Guid
        Audit subcategory GUID in braces.
    #>
    param([string]$Guid)
    $t = Get-PlAuditTable
    $k = $Guid.ToUpperInvariant()
    if ($t.ContainsKey($k)) { return [pscustomobject]@{ Exists = $true; Value = [int]$t[$k] } }
    # auditpol /backup lists every subcategory, with 0 for no auditing. Before 1.13.0 one it left out was read as
    # no auditing, so its check failed, and a change was planned, on a value nobody had read.
    throw ('auditpol did not report the audit subcategory {0}, so what it records is not known' -f $k)
}

function Set-PlAuditState {
    <#
    .SYNOPSIS
        Sets one audit subcategory with auditpol.
    .PARAMETER Guid
        Audit subcategory GUID in braces.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param([string]$Guid, $Desired)
    if ($Guid -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { throw "Invalid audit subcategory GUID '$Guid'." }
    # 0 switches auditing off, and a change file without a number read as 0 (1.35.0, R-509).
    $v = ConvertTo-PlNumber (Get-PlField $Desired 'Value')
    if ($null -eq $v -or @(0, 1, 2, 3) -notcontains [int]$v) { throw ("The audit setting is a number from 0 to 3; '{0}' is not one." -f [string](Get-PlField $Desired 'Value')) }
    $v = [int]$v
    $succ = 'disable'; if (($v -band 1) -ne 0) { $succ = 'enable' }
    $fail = 'disable'; if (($v -band 2) -ne 0) { $fail = 'enable' }
    $r = Invoke-PlNative -FilePath (Get-PlSystemTool 'auditpol.exe') -Arguments @('/set', ('/subcategory:' + $Guid), ('/success:' + $succ), ('/failure:' + $fail))
    if ($r.ExitCode -ne 0) { throw ('auditpol /set failed ({0}): {1}' -f $r.ExitCode, ($r.Output -join ' ')) }
}

function Format-PlAuditValue {
    <#
    .SYNOPSIS
        Turns an audit setting number into text (No auditing, Success, Failure, Success and Failure).
    .PARAMETER Value
        Audit setting number 0 to 3.
    #>
    param($Value)
    $names = @{ 0 = 'No auditing'; 1 = 'Success'; 2 = 'Failure'; 3 = 'Success and Failure' }
    if ($null -eq $Value) { return '(unknown)' }
    $v = [int]$Value
    if ($names.ContainsKey($v)) { return ('{0} ({1})' -f $names[$v], $v) }
    return [string]$v
}
#endregion

#region ---- Local security policy (secedit)
function ConvertFrom-PlInf {
    <#
    .SYNOPSIS
        Parses a secedit INF export into sections of key and raw value.
    .DESCRIPTION
        Pure: INI-style secedit export -> @{ Section = @{ Key = 'raw value' } }
    .PARAMETER Lines
        Text lines to parse.
    #>
    param([string[]]$Lines)
    $t = (New-PlMap)
    $section = ''
    foreach ($raw in $Lines) {
        $line = $raw.Trim()
        if ($line.Length -eq 0 -or $line.StartsWith(';', [StringComparison]::Ordinal)) { continue }
        if ($line -match '^\[(.+)\]$') { $section = $Matches[1]; if (-not $t.ContainsKey($section)) { $t[$section] = (New-PlMap) }; continue }
        $eq = $line.IndexOf('=', [StringComparison]::Ordinal)
        if ($eq -lt 1 -or -not $section) { continue }
        $t[$section][$line.Substring(0, $eq).Trim()] = $line.Substring($eq + 1).Trim()
    }
    return $t
}

function Get-PlSecPolTable {
    <#
    .SYNOPSIS
        Exports the local security policy with secedit once per scan.
    #>
    return (Get-PlCachedValue -Key 'SecPol' -Fetch {
            $file = New-PlTempPath -Extension '.inf'
            try {
                $r = Invoke-PlNative -FilePath (Get-PlSystemTool 'secedit.exe') -Arguments @('/export', '/cfg', $file, '/areas', 'SECURITYPOLICY', 'USER_RIGHTS', '/quiet')
                if (-not (Test-Path -LiteralPath $file)) { throw ('secedit /export produced no output ({0}): {1}' -f $r.ExitCode, ($r.Output -join ' ')) }
                # A file can be left behind by an export that failed half way. Every Windows has a password policy
                # and rights given to someone, so a missing section is a failed export, never "no one holds this".
                if ($r.ExitCode -ne 0) { throw ('secedit /export failed ({0}): {1}' -f $r.ExitCode, ($r.Output -join ' ')) }
                $t = ConvertFrom-PlInf -Lines @(Get-Content -LiteralPath $file -ErrorAction Stop)
                foreach ($sec in @('System Access', 'Privilege Rights')) {
                    if ($null -eq $t[$sec]) { throw ('secedit /export wrote no [{0}] section: the security policy was not read.' -f $sec) }
                }
                $t
            }
            finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
        })
}

function Get-PlSecPolState {
    <#
    .SYNOPSIS
        Reads one security policy value (password, lockout or similar).
    .PARAMETER Key
        Security policy key, for example MinimumPasswordLength.
    #>
    param([string]$Key)
    $t = Get-PlSecPolTable
    $sa = $t['System Access']
    if ($null -eq $sa -or -not $sa.ContainsKey($Key)) { return [pscustomobject]@{ Exists = $false; Value = $null } }
    $n = 0
    if ([int]::TryParse($sa[$Key], [ref]$n)) { return [pscustomobject]@{ Exists = $true; Value = $n } }
    return [pscustomobject]@{ Exists = $true; Value = $sa[$Key] }
}

function Set-PlSecPolState {
    <#
    .SYNOPSIS
        Changes one security policy value by importing a small secedit template.
    .PARAMETER Key
        Security policy key, for example MinimumPasswordLength.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param([string]$Key, $Desired)
    if ($Key -notmatch '^[A-Za-z]+$') { throw "Invalid security policy key '$Key'." }
    $v = [int](Get-PlField $Desired 'Value')
    $inf = New-PlTempPath -Extension '.inf'
    $db = New-PlTempPath -Extension '.sdb'
    $log = New-PlTempPath -Extension '.log'
    $content = '[Unicode]' + "`r`n" + 'Unicode=yes' + "`r`n" + '[Version]' + "`r`n" + 'signature="$CHICAGO$"' + "`r`n" + 'Revision=1' + "`r`n" + '[System Access]' + "`r`n" + $Key + ' = ' + $v + "`r`n"
    [System.IO.File]::WriteAllText($inf, $content, [System.Text.Encoding]::Unicode)
    try {
        $r = Invoke-PlNative -FilePath (Get-PlSystemTool 'secedit.exe') -Arguments @('/configure', '/db', $db, '/cfg', $inf, '/areas', 'SECURITYPOLICY', '/log', $log, '/quiet') -TimeoutSec 600
        if ($r.ExitCode -ne 0) { Write-PlLog -Level Warn -Message ('secedit /configure returned {0} for {1}; verification will confirm the result.' -f $r.ExitCode, $Key) }
    }
    finally {
        # secedit also leaves the flush map of its database (.jfm, named after the .sdb) behind.
        foreach ($f in @($inf, $db, $log, [System.IO.Path]::ChangeExtension($db, '.jfm'))) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    }
}
#endregion

#region ---- Event logs: size, on or off, and the list of every log
function Get-PlEventLogState {
    <#
    .SYNOPSIS
        Reads the maximum size of one event log, or whether it is enabled.
    .PARAMETER Log
        Event log name, for example Security.
    .PARAMETER Prop
        Enabled to read whether the log records events; empty to read its maximum size in bytes.
    #>
    param([string]$Log, [string]$Prop = '')
    try {
        $l = Get-WinEvent -ListLog $Log -ErrorAction Stop
        if ($Prop -eq 'Enabled') { return [pscustomobject]@{ Exists = $true; Value = [bool]$l.IsEnabled } }
        return [pscustomobject]@{ Exists = $true; Value = [long]$l.MaximumSizeInBytes }
    }
    catch {
        # Only a log Windows does not have is "not present". Anything else (access denied without elevation,
        # a broken channel) is shown as an error instead of being scored as a missing log.
        if (-not (Test-PlEventLogRegistered -Log $Log)) { return [pscustomobject]@{ Exists = $false; Value = $null } }
        throw
    }
}
function Test-PlEventLogRegistered {
    <#
    .SYNOPSIS
        Returns $true when the Event Log service has a log (channel) of this name; the name list is read once.
    .PARAMETER Log
        Event log name, for example Microsoft-Windows-TaskScheduler/Operational.
    #>
    param([string]$Log)
    if (-not $script:Pl.Cache.ContainsKey('EventLogNames')) {
        $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($n in [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogNames()) { [void]$set.Add([string]$n) }
        $script:Pl.Cache['EventLogNames'] = $set
    }
    return $script:Pl.Cache['EventLogNames'].Contains($Log)
}

function Set-PlEventLogState {
    <#
    .SYNOPSIS
        Sets the maximum size of one event log, or enables or disables it.
    .PARAMETER Log
        Event log name, for example Security.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    .PARAMETER Prop
        Enabled to switch the log on or off; empty to set its maximum size in bytes.
    #>
    param([string]$Log, $Desired, [string]$Prop = '')
    if ($Log -notmatch '^[A-Za-z0-9 \-_/.]+$') { throw "Invalid event log name '$Log'." }
    if ($Prop -eq 'Enabled') {
        if (Test-PlClassicEventLog -Log $Log) { throw "Palisade does not switch the classic log '$Log' on or off." }
        $e = 'false'; if (ConvertTo-PlBool (Get-PlField $Desired 'Value')) { $e = 'true' }
        $r = Invoke-PlNative -FilePath (Get-PlSystemTool 'wevtutil.exe') -Arguments @('sl', $Log, ('/e:' + $e), '/q:true')
        if ($r.ExitCode -ne 0) { throw ('wevtutil sl failed ({0}): {1}' -f $r.ExitCode, ($r.Output -join ' ')) }
        return
    }
    $v = [long](Get-PlField $Desired 'Value')
    $r = Invoke-PlNative -FilePath (Get-PlSystemTool 'wevtutil.exe') -Arguments @('sl', $Log, ('/ms:' + $v))
    if ($r.ExitCode -ne 0) { throw ('wevtutil sl failed ({0}): {1}' -f $r.ExitCode, ($r.Output -join ' ')) }
}

function Test-PlClassicEventLog {
    <#
    .SYNOPSIS
        Returns $true for a classic log (Application, System, Security and the others that are older than the
        event log channels of Windows Vista), which Palisade does not switch on or off.
    .PARAMETER Log
        Event log name, for example Application.
    #>
    param([string]$Log)
    $c = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration -ArgumentList $Log
    try { return [bool]$c.IsClassicLog }
    finally { $c.Dispose() }
}

function Get-PlEventLogTable {
    <#
    .SYNOPSIS
        Reads every event log (channel) the Event Log service has: whether it records, its type, size and file.
    .DESCRIPTION
        One read per log through the classes Get-WinEvent -ListLog uses, about 3 seconds for the 1,171 logs of
        a Windows 10 22H2 PC. A log whose settings cannot be read is still returned, with the reason in Error
        and Enabled $null, so the list never silently drops one. Records, FileBytes and LastWrite stay $null
        for a log that has no file yet. Rows are written to the output one by one: wrap the call in @( ).
        Most logs are switched off and have no file. The files in the folder of the logs are listed once, and how full
        such a log is is not asked: the answer was an error for each, more than half the time of this part (1.32.0). A
        log that is switched on is always asked, for the service then makes the file it lacks and says 0 records.
        When the folder cannot be listed, every log is asked.
    #>
    $session = [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
    $dir = (Join-Path ([Environment]::GetFolderPath('System')) 'winevt\Logs') + '\'
    $files = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    try { foreach ($x in [System.IO.Directory]::GetFiles($dir)) { $files[$x] = $true } } catch { $files.Clear() }
    foreach ($n in @($session.GetLogNames())) {
        $row = [pscustomobject]@{
            Name = [string]$n; Enabled = $null; Type = ''; Classic = $false; Mode = ''; MaxBytes = $null
            Records = $null; FileBytes = $null; LastWrite = $null; File = ''; Provider = ''; Error = ''
        }
        try {
            $c = [System.Diagnostics.Eventing.Reader.EventLogConfiguration]::new([string]$n, $session)
            try {
                $row.Enabled = [bool]$c.IsEnabled
                $row.Type = [string]$c.LogType          # Administrative, Operational, Analytical or Debug
                $row.Classic = [bool]$c.IsClassicLog    # Application, System, Security and the other pre-Vista logs
                $row.Mode = [string]$c.LogMode          # Circular, AutoBackup or Retain
                $row.MaxBytes = [long]$c.MaximumSizeInBytes
                $row.File = [string]$c.LogFilePath
                $row.Provider = [string]$c.OwningProviderName
            }
            finally { $c.Dispose() }
        }
        catch { $row.Error = $_.Exception.Message }
        # How full the log is. A log that has never been written has no file, which is not an error.
        if ($false -eq $row.Enabled -and $files.Count -gt 0 -and $row.File) {
            $x = [Environment]::ExpandEnvironmentVariables($row.File)
            if ($x.StartsWith($dir, [StringComparison]::OrdinalIgnoreCase) -and -not $files.ContainsKey($x)) { $row; continue }
        }
        try {
            $i = $session.GetLogInformation([string]$n, [System.Diagnostics.Eventing.Reader.PathType]::LogName)
            $row.Records = $i.RecordCount
            $row.FileBytes = $i.FileSize
            $row.LastWrite = $i.LastWriteTime
        }
        catch { }
        $row
    }
}
#endregion

#region ---- Local users
function Get-PlLocalUserTable {
    <#
    .SYNOPSIS
        Reads the local user accounts once per scan.
    #>
    # The comma keeps the list one value, so a PC with one local account caches a list of one.
    return (Get-PlCachedValue -Key 'LocalUsers' -Fetch { , @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop) })
}

function Get-PlLocalUserState {
    <#
    .SYNOPSIS
        Reads whether the local account with a given RID exists, is enabled and must have a password.
    .PARAMETER Rid
        Relative ID of the local account (500 Administrator, 501 Guest).
    #>
    param([int]$Rid)
    foreach ($u in @(Get-PlLocalUserTable)) {
        if ([string]$u.SID -match ('-' + $Rid + '$')) {
            return [pscustomobject]@{ Exists = $true; Enabled = (-not [bool]$u.Disabled); Name = [string]$u.Name; Sid = [string]$u.SID; PasswordRequired = [bool]$u.PasswordRequired }
        }
    }
    return [pscustomobject]@{ Exists = $false; Enabled = $null; Name = $null; Sid = $null; PasswordRequired = $null }
}

function Set-PlLocalUserState {
    <#
    .SYNOPSIS
        Enables or disables the local account with a given RID, or sets whether it must have a password.
    .DESCRIPTION
        With Prop PasswordRequired (1.31.0) this sets the account's "password required" flag, as
        net user /passwordreq does, and leaves its password as it is.
    .PARAMETER Rid
        Relative ID of the local account (500 Administrator, 501 Guest).
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    .PARAMETER Prop
        Empty to enable or disable the account; PasswordRequired to set whether it must have a password.
    #>
    param([int]$Rid, $Desired, [string]$Prop = '')
    $cur = Get-PlLocalUserState -Rid $Rid
    if (-not $cur.Exists) { throw "No local account with RID $Rid." }
    $field = 'Enabled'; $switch = '/active:'
    if ($Prop -eq 'PasswordRequired') { $field = 'PasswordRequired'; $switch = '/passwordreq:' }
    elseif ($Prop) { throw "Unknown local account setting '$Prop'." }
    $flag = 'no'
    if (ConvertTo-PlBool (Get-PlField $Desired $field)) { $flag = 'yes' }
    $r = Invoke-PlNative -FilePath (Get-PlSystemTool 'net.exe') -Arguments @('user', $cur.Name, ($switch + $flag))
    if ($r.ExitCode -ne 0) { throw ('net user failed ({0}): {1}' -f $r.ExitCode, ($r.Output -join ' ')) }
}
#endregion

#region ---- App packages (Quick Assist)
# The Appx cmdlets are not native to PowerShell 7, so a Windows PowerShell child process runs them.
function Get-PlWinPSLine {
    <#
    .SYNOPSIS
        Returns the program and the arguments that run a short command in a Windows PowerShell 5.1 of its own:
        @{ FilePath; Arguments }.
    .DESCRIPTION
        The command loads modules only from the Windows folder. A new Windows PowerShell puts the modules folder in
        the Documents of the user first on its module path whenever it is started with the path of the computer, which
        is what Palisade runs with (Get-PlProtectedModulePath). A program without rights could put a module Appx
        there, and an elevated Palisade ran it (1.34.0). The caller checks every name that goes into the command.
    .PARAMETER Command
        PowerShell command text.
    #>
    param([string]$Command)
    $modules = ([Environment]::GetFolderPath('System') + '\WindowsPowerShell\v1.0\Modules').Replace("'", "''")
    return @{
        FilePath  = (Get-PlSystemTool 'WindowsPowerShell\v1.0\powershell.exe')
        Arguments = [string[]]@('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', ("`$env:PSModulePath = '" + $modules + "'; " + $Command))
    }
}

function Invoke-PlWinPS {
    <#
    .SYNOPSIS
        Runs a short command in a Windows PowerShell 5.1 child process (for modules that only exist there).
    .PARAMETER Command
        PowerShell command text (Get-PlWinPSLine).
    .PARAMETER Ahead
        Only start it, for the call without -Ahead that comes later in the scan (Start-PlAhead).
    #>
    param([string]$Command, [switch]$Ahead)
    $c = Get-PlWinPSLine -Command $Command
    if ($Ahead) { Start-PlAhead -FilePath $c.FilePath -Arguments $c.Arguments; return }
    # Listing the packages of every user, or removing one, can take minutes on a PC with many profiles.
    return (Invoke-PlNative -FilePath $c.FilePath -Arguments $c.Arguments -TimeoutSec 900)
}

function Get-PlAppxStateCommand {
    <#
    .SYNOPSIS
        Returns the Windows PowerShell command that says whether an app package is installed for any user.
    .PARAMETER Name
        App package name, letters, digits, dots and hyphens only.
    #>
    param([string]$Name)
    if ($Name -notmatch '^[A-Za-z0-9.\-]+$') { throw "Invalid package name '$Name'." }
    return ("`$ErrorActionPreference='Stop'; Get-AppxPackage -AllUsers -Name '" + $Name + "' | Select-Object -First 1 -ExpandProperty PackageFullName")
}

function Get-PlAppxState {
    <#
    .SYNOPSIS
        Reads whether an app package is installed for any user.
    .PARAMETER Name
        App package name.
    #>
    param([string]$Name)
    if ($Name -notmatch '^[A-Za-z0-9.\-]+$') { throw "Invalid package name '$Name'." }
    $key = 'Appx:' + $Name
    if (-not $script:Pl.Cache.ContainsKey($key)) {
        if (-not $script:Pl.IsAdmin) { throw 'Listing app packages for all users requires elevation.' }
        $r = Invoke-PlWinPS -Command (Get-PlAppxStateCommand -Name $Name)
        if ($r.ExitCode -ne 0) { throw ('Get-AppxPackage failed ({0}): {1}' -f $r.ExitCode, (($r.Output | Where-Object { $_ }) -join ' ')) }
        $rx = '^' + [regex]::Escape($Name) + '_'
        $present = (@($r.Output | Where-Object { $_ -match $rx }).Count -gt 0)
        $state = 'Absent'
        if ($present) { $state = 'Present' }
        $script:Pl.Cache[$key] = [pscustomobject]@{ Exists = $true; State = $state }
    }
    return $script:Pl.Cache[$key]
}

function Set-PlAppxState {
    <#
    .SYNOPSIS
        Removes an app package for all users and from the provisioned image.
    .PARAMETER Name
        App package name.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param([string]$Name, $Desired)
    if ($Name -notmatch '^[A-Za-z0-9.\-]+$') { throw "Invalid package name '$Name'." }
    $state = [string](Get-PlField $Desired 'State')
    if ($state -ne 'Absent') { throw "Palisade cannot reinstall '$Name'. Install it again from the Microsoft Store." }
    $cmd = "`$ErrorActionPreference='Stop'; Get-AppxPackage -AllUsers -Name '" + $Name + "' | Remove-AppxPackage -AllUsers; " +
    "Get-AppxProvisionedPackage -Online | Where-Object { `$_.DisplayName -eq '" + $Name + "' } | Remove-AppxProvisionedPackage -Online | Out-Null"
    $r = Invoke-PlWinPS -Command $cmd
    if ($r.ExitCode -ne 0) { throw ('Package removal failed ({0}): {1}' -f $r.ExitCode, ($r.Output -join ' ')) }
}
#endregion

#region ---- Scheduled tasks (inventory actions)
function Get-PlTaskState {
    <#
    .SYNOPSIS
        Reads whether a scheduled task exists and is enabled.
    .PARAMETER TaskPath
        Folder of the scheduled task, for example \Microsoft\Windows\.
    .PARAMETER TaskName
        Name of the scheduled task.
    #>
    param([string]$TaskPath, [string]$TaskName)
    $t = Get-PlExactTask -TaskPath $TaskPath -TaskName $TaskName
    if ($null -eq $t) { return [pscustomobject]@{ Exists = $false; Enabled = $null } }
    return [pscustomobject]@{ Exists = $true; Enabled = ([string]$t.State -ne 'Disabled') }
}

function Get-PlExactTask {
    <#
    .SYNOPSIS
        Returns the one scheduled task with exactly the given folder and name, or $null.
    .DESCRIPTION
        Get-ScheduledTask -TaskPath and -TaskName take wildcard patterns: * from a change file would select
        every task, and a task whose name contains [ ] would select other tasks instead of itself. The result
        is filtered by exact comparison; names with wildcard characters are looked up in the full task list.
    .PARAMETER TaskPath
        Folder of the scheduled task, for example \Microsoft\Windows\.
    .PARAMETER TaskName
        Name of the scheduled task.
    #>
    param([string]$TaskPath, [string]$TaskName)
    if (-not $TaskName -or -not $TaskPath) { return $null }
    if (($TaskPath + $TaskName) -match '[*?`\[\]]') { $found = @(Get-ScheduledTask -ErrorAction SilentlyContinue) }
    else {
        # As for the firewall rules: any other error is not "there is no such task" (1.35.0, R-508).
        try { $found = @(Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction Stop) }
        catch { if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound) { throw }; $found = @() }
    }
    $exact = @($found | Where-Object {
            [string]::Equals([string]$_.TaskName, $TaskName, [StringComparison]::OrdinalIgnoreCase) -and [string]::Equals([string]$_.TaskPath, $TaskPath, [StringComparison]::OrdinalIgnoreCase)
        })
    if ($exact.Count -eq 1) { return $exact[0] }
    return $null
}

function Set-PlTaskState {
    <#
    .SYNOPSIS
        Enables or disables a scheduled task.
    .PARAMETER TaskPath
        Folder of the scheduled task, for example \Microsoft\Windows\.
    .PARAMETER TaskName
        Name of the scheduled task.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param([string]$TaskPath, [string]$TaskName, $Desired)
    # The task object is piped in, never its name: the name parameters are wildcard patterns (see Get-PlExactTask).
    $t = Get-PlExactTask -TaskPath $TaskPath -TaskName $TaskName
    if ($null -eq $t) { throw "Scheduled task '$TaskPath$TaskName' was not found." }
    if (ConvertTo-PlBool (Get-PlField $Desired 'Enabled')) { $t | Enable-ScheduledTask -ErrorAction Stop | Out-Null }
    else { $t | Disable-ScheduledTask -ErrorAction Stop | Out-Null }
}
#endregion

#region ---- Things that are ended, removed or moved (inventory actions)
# A running process, a WMI event subscription, a file share and a file in a Startup folder are not settings: each
# is there or it is not. Palisade takes one away after a review, and puts only a Startup file back. The other
# three are never created from a journal entry or a change file: that would be Palisade starting a program,
# registering a code trigger or opening a network share on the word of a file. What was removed is kept in the
# journal entry instead, so that an administrator can put it back by hand.
# All four find their object by exact comparison in code and hand the object itself to whatever changes it: a
# name never reaches a parameter that could read it as a pattern or a query. The cmdlets that change the system
# sit in one-line functions of their own (Stop-PlProcessExact, Remove-PlShareObject, Remove-PlCimObject), which
# tests/Actions.Tests.ps1 replaces. tests/action_harness.py is the Python port of the rules.

# WMI reports a start time to the microsecond and the kernel to a tenth of that: 10 ticks is one microsecond.
$script:PlProcStartSlack = 10

function ConvertTo-PlProcessId {
    <#
    .SYNOPSIS
        Reads a process id from a target (a number, or digits as text from a journal); 0 when it is neither.
    .PARAMETER Value
        The process id as stored in the target.
    #>
    param($Value)
    $n = 0
    if ([string]$Value -match '^[0-9]{1,9}$' -and [int]::TryParse([string]$Value, [ref]$n)) { return $n }
    return 0
}

function ConvertTo-PlTicks {
    <#
    .SYNOPSIS
        Reads a start time written as ticks (a whole number as text); -1 when the text is not one.
    .PARAMETER Text
        The ticks as text.
    #>
    param([string]$Text)
    $n = [long]0
    if ($Text -match '^[0-9]{1,18}$' -and [long]::TryParse($Text, [ref]$n)) { return $n }
    return [long]-1
}

function Get-PlProcessRow {
    <#
    .SYNOPSIS
        Returns what Windows reports about one process id (name, program file, command line, start time and
        parent), or $null when no process has that id.
    .PARAMETER ProcessId
        The process id.
    #>
    param([int]$ProcessId)
    if ($ProcessId -le 0) { return $null }
    $rows = @(Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = ' + $ProcessId) -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)
    if ($rows.Count -eq 0) { return $null }
    return $rows[0]
}

function Get-PlProcessStartTicks {
    <#
    .SYNOPSIS
        Returns the start time of a process row as UTC ticks; -1 when Windows did not report one.
    .PARAMETER Row
        A process as Windows reports it (Win32_Process).
    #>
    param($Row)
    $d = Get-PlField $Row 'CreationDate'
    if ($d -is [datetime]) { return [long]$d.ToUniversalTime().Ticks }
    return [long]-1
}

function Get-PlProcessTarget {
    <#
    .SYNOPSIS
        Builds the target of a running process: its process id and its start time.
    .DESCRIPTION
        Windows hands a process id to another process once its owner has ended, so the id alone does not name a
        process. The id together with the start time does, for as long as Windows runs. $null when Windows does
        not report the start time.
    .PARAMETER Row
        A process as Windows reports it (Win32_Process).
    #>
    param($Row)
    $id = [int](Get-PlField $Row 'ProcessId' 0)
    $ticks = Get-PlProcessStartTicks -Row $Row
    if ($id -le 4 -or $ticks -lt 0) { return $null }
    return [pscustomobject]@{ kind = 'Process'; pid = $id; started = ([string]$ticks); name = [string](Get-PlField $Row 'Name' '') }
}

function Get-PlSelfProcessIds {
    <#
    .SYNOPSIS
        Lists the process ids Palisade must not end: its own first, then each process it was started from.
    .DESCRIPTION
        Ending any of them closes Palisade before the change is read back and journaled. The chain follows the
        parent id and stops where a parent started after its child: that id has passed to another process.
    .PARAMETER StartId
        The process id to start from; Palisade's own when 0. The answer for Palisade itself is kept for the scan.
    #>
    param([int]$StartId = 0)
    $c = $script:Pl.Cache
    $mine = ($StartId -le 0)
    if ($mine -and $c.ContainsKey('SelfChain')) { return $c['SelfChain'] }
    $ids = [System.Collections.Generic.List[int]]::new()
    $id = [int]$PID
    if (-not $mine) { $id = $StartId }
    $first = $id
    $last = [long]0
    for ($i = 0; $i -lt 16; $i++) {
        if ($id -le 4 -or $ids.Contains($id)) { break }
        $row = $null
        try { $row = Get-PlProcessRow -ProcessId $id } catch { break }
        if ($null -eq $row) { break }
        $t = Get-PlProcessStartTicks -Row $row
        if ($i -gt 0 -and ($t -lt 0 -or $t -gt $last)) { break }
        $ids.Add($id)
        $last = $t
        $id = [int](Get-PlField $row 'ParentProcessId' 0)
    }
    if ($ids.Count -eq 0) { $ids.Add($first) }
    if (-not $mine) { return $ids.ToArray() }
    $c['SelfChain'] = $ids.ToArray()
    return $c['SelfChain']
}

function Get-PlProcessRefusal {
    <#
    .SYNOPSIS
        Returns the reason Palisade does not end a process, or an empty text when it may.
    .DESCRIPTION
        Refused: Palisade itself and the processes it was started from, the console host of any of those, and the
        rows of the procProtected rule table (the processes Windows cannot run without, service hosts, Microsoft
        Defender), each only where Windows keeps that program. A program with such a name in another folder is a
        look-alike and may be ended. A path Windows reports in a form other than a drive path counts as not
        reported, so that an unusual spelling cannot make a protected process look like a look-alike.
    .PARAMETER ProcessId
        The process id.
    .PARAMETER Name
        Image name of the process, for example svchost.exe.
    .PARAMETER Path
        Program file of the process as Windows reports it; empty when it reports none.
    .PARAMETER ParentId
        Process id of the parent.
    .PARAMETER SelfIds
        Palisade's own process id first, then those it was started from (Get-PlSelfProcessIds).
    #>
    param([int]$ProcessId, [string]$Name, [string]$Path = '', [int]$ParentId = 0, [int[]]$SelfIds = @())
    if ($ProcessId -le 4) { return 'It is the Windows kernel itself.' }
    $own = @($SelfIds)
    if ($own.Count -gt 0 -and $own[0] -eq $ProcessId) { return 'It is Palisade itself. Close its window instead.' }
    if ($own -contains $ProcessId) { return 'Palisade was started from it: ending it would close Palisade before the change is recorded.' }
    $n = ([string]$Name).Trim().ToLowerInvariant()
    if ((Test-PlExactIn -Text $n -List @('conhost.exe', 'openconsole.exe')) -and $own -contains $ParentId) { return 'It draws the console window that Palisade runs in.' }
    # Text only, no file system: the Windows folder, without a trailing backslash.
    $root = ([string]$env:SystemRoot).TrimEnd('\')
    if (-not $root) { $root = 'C:\Windows' }
    $p = ([string]$Path).Trim()
    if ($p.StartsWith('\??\', [StringComparison]::Ordinal) -or $p.StartsWith('\\?\', [StringComparison]::Ordinal)) { $p = $p.Substring(4) }
    if ($p -match '^(?i)\\SystemRoot\\') { $p = $root + '\' + $p.Substring(12) }
    # Known: a plain path on a drive or on a share of another computer. Anything else (no path, a device path,
    # forward slashes, . or .. steps) could be another spelling of a system folder, and counts as not reported.
    $known = (($p -match '^[A-Za-z]:\\[^\\]' -or $p -match '^\\\\[^\\?.][^\\]*\\[^\\]') -and -not $p.Contains('/') -and $p -notmatch '\\\.{1,2}(?:\\|$)')
    $dir = ''
    if ($known) { $dir = $p.Substring(0, $p.LastIndexOf('\', [StringComparison]::Ordinal)).TrimEnd('\').ToLowerInvariant() }
    $sys = @(($root + '\System32').ToLowerInvariant(), ($root + '\SysWOW64').ToLowerInvariant())
    $rules = Get-PlRules
    foreach ($r in @($rules.procProtected)) {
        if (-not (Test-PlExactIn -Text $n -List @($r.names))) { continue }
        $where = [string]$r.where
        $inSys = (Test-PlExactIn -Text $dir -List $sys)
        $hit = $false
        if ($where -eq 'nopath') { $hit = (-not $p) }
        elseif ($where -eq 'system') { $hit = (-not $known -or $inSys) }
        elseif ($where -eq 'defender') { $hit = (-not $known -or $inSys -or (Test-PlRegex -Text $p -Pattern ([string]$rules.procDefenderRe))) }
        if ($hit) { return [string]$r.why }
    }
    return ''
}

function Get-PlProcessState {
    <#
    .SYNOPSIS
        Reads whether the process with this id and start time is still running.
    .DESCRIPTION
        Running only when the process id exists and its start time is the recorded one. An id that has passed to
        another process reads as Ended: the process that was listed is gone.
    .PARAMETER ProcessId
        The process id.
    .PARAMETER Started
        Start time of the process as UTC ticks, in text.
    #>
    param([int]$ProcessId, [string]$Started)
    $want = ConvertTo-PlTicks -Text $Started
    if ($ProcessId -le 4 -or $want -lt 0) { throw 'This entry does not name a process by process id and start time, so Palisade cannot tell which process is meant.' }
    $row = Get-PlProcessRow -ProcessId $ProcessId
    if ($null -eq $row) { return [pscustomobject]@{ Exists = $true; State = 'Ended' } }
    $have = Get-PlProcessStartTicks -Row $row
    if ($have -lt 0) { throw ('Windows does not report when PID {0} started, so Palisade cannot tell whether it is still the same process.' -f $ProcessId) }
    if ([Math]::Abs($have - $want) -gt $script:PlProcStartSlack) { return [pscustomobject]@{ Exists = $true; State = 'Ended' } }
    return [pscustomobject]@{
        Exists = $true; State = 'Running'; Name = [string](Get-PlField $row 'Name' ''); Path = [string](Get-PlField $row 'ExecutablePath' '')
        Command = (Limit-PlText -Text ([string](Get-PlField $row 'CommandLine' '')) -Max 2000); Parent = [int](Get-PlField $row 'ParentProcessId' 0)
    }
}

function Stop-PlProcessExact {
    <#
    .SYNOPSIS
        Ends one process after binding to it, so that a process id that has changed hands is never ended.
    .DESCRIPTION
        A handle to the process is opened first. While it is open Windows cannot give the id to another process.
        The start time is then read through that handle and compared, and the same handle ends the process. A
        process Windows protects (anti-malware, the credential store) refuses the handle, and is reported so.
    .PARAMETER ProcessId
        The process id.
    .PARAMETER StartTicks
        Start time of the process as UTC ticks.
    #>
    param([int]$ProcessId, [long]$StartTicks)
    # Another user's process is only open to an administrator whose debug privilege is switched on.
    try { [System.Diagnostics.Process]::EnterDebugMode() } catch { }
    $p = $null
    try {
        try { $p = [System.Diagnostics.Process]::GetProcessById($ProcessId) }
        catch [System.ArgumentException] { return }
        try { $null = $p.Handle }
        catch {
            # Kept before the next try: its catch would put its own error in $_.
            $said = [string]$_.Exception.Message
            $gone = $false
            try { $gone = [bool]$p.HasExited } catch { $gone = $false }
            if ($gone) { return }
            throw ('Windows refused to open PID {0}: {1} A process that Windows or security software protects cannot be ended this way.' -f $ProcessId, $said)
        }
        $have = [long]$p.StartTime.ToUniversalTime().Ticks
        if ([Math]::Abs($have - $StartTicks) -gt $script:PlProcStartSlack) {
            throw ('PID {0} is not the process that was listed: it started at another time. Nothing was ended. Scan again.' -f $ProcessId)
        }
        try { $p.Kill() }
        catch {
            $failed = $_
            $gone = $false
            try { $gone = [bool]$p.HasExited } catch { $gone = $false }
            if (-not $gone) { throw $failed }
        }
        [void]$p.WaitForExit(5000)
    }
    finally { if ($null -ne $p) { $p.Dispose() } }
}

function Set-PlProcessState {
    <#
    .SYNOPSIS
        Ends a process; any other state is refused.
    .PARAMETER ProcessId
        The process id.
    .PARAMETER Started
        Start time of the process as UTC ticks, in text.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param([int]$ProcessId, [string]$Started, $Desired)
    if ([string](Get-PlField $Desired 'State') -ne 'Ended') { throw 'Palisade does not start processes. Start the program again yourself.' }
    $now = Get-PlProcessState -ProcessId $ProcessId -Started $Started
    if ([string]$now.State -ne 'Running') { return }
    $why = Get-PlProcessRefusal -ProcessId $ProcessId -Name ([string]$now.Name) -Path ([string]$now.Path) -ParentId ([int]$now.Parent) -SelfIds @(Get-PlSelfProcessIds)
    if ($why) { throw ('Palisade does not end this process. ' + $why) }
    Stop-PlProcessExact -ProcessId $ProcessId -StartTicks (ConvertTo-PlTicks -Text $Started)
}

function Get-PlShareList {
    <#
    .SYNOPSIS
        Lists the file shares of this PC as Windows reports them.
    #>
    return @(Get-SmbShare -ErrorAction Stop)
}

function Get-PlShareAccessList {
    <#
    .SYNOPSIS
        Lists who may connect to a share and with which right.
    .PARAMETER Share
        The share, as Find-PlExactShare returned it.
    #>
    param($Share)
    return @($Share | Get-SmbShareAccess -ErrorAction Stop)
}

function Find-PlExactShare {
    <#
    .SYNOPSIS
        Returns the shares with exactly this name: one, none, or one per cluster scope.
    .PARAMETER Name
        Name of the share.
    #>
    param([string]$Name)
    if (-not $Name) { return @() }
    return @(Get-PlShareList | Where-Object { [string]::Equals([string]$_.Name, $Name, [StringComparison]::OrdinalIgnoreCase) })
}

function Get-PlShareRefusal {
    <#
    .SYNOPSIS
        Returns the reason Palisade does not remove a share, or an empty text when it may.
    .PARAMETER Name
        Name of the share.
    .PARAMETER Special
        Whether Windows marks the share as one of its own (ADMIN$, C$, IPC$).
    #>
    param([string]$Name, [bool]$Special = $false)
    if (-not $Name -or $Name.Length -gt 80 -or $Name -match '[\x00-\x1F]') { return 'This is not a share name.' }
    if ($Special -or (Test-PlRegex -Text $Name -Pattern ([string](Get-PlRules).keepSharesRe))) {
        return 'Windows creates this share itself and creates it again when the Server service starts.'
    }
    return ''
}

function Get-PlShareState {
    <#
    .SYNOPSIS
        Reads whether a folder is shared under this name, with the folder, the description and who has access.
    .PARAMETER Name
        Name of the share.
    #>
    param([string]$Name)
    if (-not $Name -or $Name.Length -gt 80 -or $Name -match '[\x00-\x1F]') { throw 'This entry does not name a file share.' }
    $found = @(Find-PlExactShare -Name $Name)
    if ($found.Count -eq 0) { return [pscustomobject]@{ Exists = $true; State = 'Absent' } }
    if ($found.Count -gt 1) { throw "More than one share is called '$Name' (one per cluster scope). Remove it in Failover Cluster Manager." }
    $s = $found[0]
    $acc = [System.Collections.Generic.List[string]]::new()
    try { foreach ($a in @(Get-PlShareAccessList -Share $s)) { $acc.Add(('{0}: {1} {2}' -f $a.AccountName, $a.AccessControlType, $a.AccessRight)) } } catch { }
    return [pscustomobject]@{
        Exists = $true; State = 'Shared'; Path = [string](Get-PlField $s 'Path' ''); Description = [string](Get-PlField $s 'Description' '')
        Special = [bool](Get-PlField $s 'Special' $false); Access = $acc.ToArray(); Sddl = [string](Get-PlField $s 'SecurityDescriptor' '')
        Caching = [string](Get-PlField $s 'CachingMode' ''); Encrypted = [string](Get-PlField $s 'EncryptData' '')
        Enumeration = [string](Get-PlField $s 'FolderEnumerationMode' ''); UserLimit = [string](Get-PlField $s 'ConcurrentUserLimit' '')
    }
}

function Remove-PlShareObject {
    <#
    .SYNOPSIS
        Stops sharing one folder; the share object itself is passed on, never its name.
    .PARAMETER Share
        The share, as Find-PlExactShare returned it.
    #>
    param($Share)
    $Share | Remove-SmbShare -Force -Confirm:$false -ErrorAction Stop | Out-Null
}

function Set-PlShareState {
    <#
    .SYNOPSIS
        Stops sharing a folder; any other state is refused.
    .PARAMETER Name
        Name of the share.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param([string]$Name, $Desired)
    if ([string](Get-PlField $Desired 'State') -ne 'Absent') {
        throw 'Palisade does not create file shares. The journal entry holds the folder and the permissions, so the folder can be shared again by hand.'
    }
    $found = @(Find-PlExactShare -Name $Name)
    if ($found.Count -eq 0) { return }
    if ($found.Count -gt 1) { throw "More than one share is called '$Name' (one per cluster scope). Remove it in Failover Cluster Manager." }
    $why = Get-PlShareRefusal -Name $Name -Special ([bool](Get-PlField $found[0] 'Special' $false))
    if ($why) { throw ('Palisade does not remove this share. ' + $why) }
    Remove-PlShareObject -Share $found[0]
}

function Get-PlShareOpenFileCount {
    <#
    .SYNOPSIS
        Counts the files other computers have open under a shared folder right now; 0 when that cannot be told.
    .PARAMETER Name
        Name of the share.
    #>
    param([string]$Name)
    try {
        $found = @(Find-PlExactShare -Name $Name)
        if ($found.Count -ne 1) { return 0 }
        $root = ([string](Get-PlField $found[0] 'Path' '')).TrimEnd('\')
        if (-not $root) { return 0 }
        $n = 0
        foreach ($f in @(Get-SmbOpenFile -ErrorAction Stop)) {
            $fp = [string](Get-PlField $f 'Path' '')
            if (-not $fp.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { continue }
            if ($fp.Length -eq $root.Length -or $fp.Substring($root.Length, 1) -eq '\') { $n++ }
        }
        return $n
    }
    catch { return 0 }
}

function Get-PlWmiSubNamespace {
    <#
    .SYNOPSIS
        Returns the namespace of a WMI subscription as Palisade writes it: root\subscription, also for a target
        that names none (every target before 1.27.0), or root\default.
    .DESCRIPTION
        A stock Windows registers the standard command and script consumers in these two namespaces, so a
        subscription there needs nothing else to run code. A target that names another namespace is refused.
    .PARAMETER Namespace
        The namespace as the target holds it, with \ or / between its parts.
    #>
    param([string]$Namespace)
    if (-not $Namespace) { return 'root\subscription' }
    foreach ($n in @('root\subscription', 'root\default')) {
        if ([string]::Equals($n, $Namespace.Replace('/', '\'), [StringComparison]::OrdinalIgnoreCase)) { return $n }
    }
    throw "Palisade reads WMI subscriptions in root\subscription and root\default only, not in '$Namespace'."
}

function Get-PlCimObjectNamespace {
    <#
    .SYNOPSIS
        Returns the namespace a WMI object of a subscription was read from, as Get-PlWmiSubNamespace writes it.
    .DESCRIPTION
        The object says it itself (CimSystemProperties.Namespace), so what deletes it is handed the object and
        never a namespace to look in. An object that names none is taken as one of root\subscription.
    .PARAMETER Instance
        The WMI object.
    #>
    param($Instance)
    return (Get-PlWmiSubNamespace -Namespace ([string](Get-PlField (Get-PlField $Instance 'CimSystemProperties') 'Namespace' '')))
}

function Get-PlWmiSubParts {
    <#
    .SYNOPSIS
        Reads the three parts of the permanent WMI event subscriptions in one namespace: consumers, the
        filters that trigger them, and the bindings that tie one to the other.
    .PARAMETER Namespace
        root\subscription (when none is given) or root\default.
    #>
    param([string]$Namespace = 'root\subscription')
    $ns = (Get-PlWmiSubNamespace -Namespace $Namespace).Replace('\', '/')
    return [pscustomobject]@{
        Consumers = @(Get-CimInstance -Namespace $ns -ClassName '__EventConsumer' -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)
        Bindings  = @(Get-CimInstance -Namespace $ns -ClassName '__FilterToConsumerBinding' -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)
        Filters   = @(Get-CimInstance -Namespace $ns -ClassName '__EventFilter' -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)
    }
}

function Get-PlCimClassName {
    <#
    .SYNOPSIS
        Returns the class name of a WMI object, or an empty text when it does not carry one.
    .PARAMETER Instance
        The WMI object.
    #>
    param($Instance)
    if ($null -eq $Instance) { return '' }
    $n = [string](Get-PlField (Get-PlField $Instance 'CimSystemProperties') 'ClassName' '')
    if (-not $n) { $n = [string](Get-PlField (Get-PlField $Instance 'CimClass') 'CimClassName' '') }
    return $n
}

function Get-PlWmiRef {
    <#
    .SYNOPSIS
        Returns the class and the name a binding points to, from a reference object or from an object path.
    .DESCRIPTION
        A reference arrives as an object with the key (Name) and the class, or as an object path such as
        CommandLineEventConsumer.Name="x". Class is empty when it cannot be told.
    .PARAMETER Ref
        The Consumer or Filter property of a binding.
    #>
    param($Ref)
    if ($Ref -is [string]) {
        if ($Ref -match '(?s)([A-Za-z_][A-Za-z0-9_]*)\.Name="(.*)"\s*$') {
            $name = $Matches[2].Replace('\"', '"').Replace('\\', '\')
            return [pscustomobject]@{ Class = $Matches[1]; Name = $name }
        }
        return [pscustomobject]@{ Class = ''; Name = [string]$Ref }
    }
    return [pscustomobject]@{ Class = (Get-PlCimClassName -Instance $Ref); Name = [string](Get-PlField $Ref 'Name' '') }
}

function Test-PlWmiBenign {
    <#
    .SYNOPSIS
        True for the event consumers Windows itself installs (the wmiBenign rule table), in root\subscription.
    .DESCRIPTION
        Windows registers them in root\subscription only. A consumer of the same class and name in another
        namespace is not one of them.
    .PARAMETER Class
        Class of the consumer.
    .PARAMETER Name
        Name of the consumer.
    .PARAMETER Command
        Command line template of the consumer, for rows that also fix what it runs.
    .PARAMETER Namespace
        The namespace of the consumer; root\subscription when none is given.
    #>
    param([string]$Class, [string]$Name, [string]$Command = '', [string]$Namespace = 'root\subscription')
    if ((Get-PlWmiSubNamespace -Namespace $Namespace) -ne 'root\subscription') { return $false }
    foreach ($b in @((Get-PlRules).wmiBenign)) {
        if (-not [string]::Equals([string]$b.name, $Name, [StringComparison]::OrdinalIgnoreCase) -or -not [string]::Equals([string]$b.class, $Class, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $cre = [string](Get-PlField $b 'cmdRe' '')
        if (-not $cre -or (Test-PlRegex -Text $Command -Pattern $cre)) { return $true }
    }
    return $false
}

function ConvertTo-PlCimRecord {
    <#
    .SYNOPSIS
        Copies the properties of a WMI object that hold a value into a table of texts, for the journal.
    .PARAMETER Instance
        The WMI object.
    #>
    param($Instance)
    $out = [ordered]@{ Class = (Get-PlCimClassName -Instance $Instance) }
    $props = Get-PlField $Instance 'CimInstanceProperties'
    if ($null -eq $props) { $props = @($Instance.PSObject.Properties | Where-Object { $_.MemberType -eq 'NoteProperty' -and $_.Name -notlike 'Cim*' -and $_.Name -ne 'PSComputerName' }) }
    foreach ($p in @($props)) {
        $v = $p.Value
        if ($null -eq $v) { continue }
        $text = ''
        if ($v -is [byte[]]) {
            try { $text = (New-Object System.Security.Principal.SecurityIdentifier($v, 0)).Value }
            catch { $text = ([System.BitConverter]::ToString($v)) }
        }
        elseif ($v -is [string]) { $text = $v }
        elseif ($null -ne (Get-PlField $v 'CimSystemProperties')) {
            $r = Get-PlWmiRef -Ref $v
            $text = ('{0} {1}' -f $r.Class, $r.Name).Trim()
        }
        elseif ($v -is [System.Collections.IEnumerable]) { $text = (@($v) -join ', ') }
        else { $text = [string]$v }
        if ($text -eq '') { continue }
        $out[[string]$p.Name] = (Limit-PlText -Text $text -Max 16384)
    }
    return $out
}

function Select-PlWmiBindings {
    <#
    .SYNOPSIS
        Returns the bindings that belong to one consumer, matched by class and by name.
    .DESCRIPTION
        Two consumers of different classes may have the same name. A binding that names this consumer's name
        without a class stops the caller: guessing could take the trigger away from another subscription.
    .PARAMETER Parts
        The consumers, filters and bindings (Get-PlWmiSubParts).
    .PARAMETER Class
        Class of the consumer.
    .PARAMETER Name
        Name of the consumer.
    #>
    param($Parts, [string]$Class, [string]$Name)
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($b in @($Parts.Bindings)) {
        $r = Get-PlWmiRef -Ref (Get-PlField $b 'Consumer')
        if (-not [string]::Equals([string]$r.Name, $Name, [StringComparison]::OrdinalIgnoreCase)) { continue }
        if (-not $r.Class) { throw "A binding points to a consumer called '$Name' without saying which class it is, so Palisade cannot tell which subscription it belongs to." }
        if ([string]::Equals([string]$r.Class, $Class, [StringComparison]::OrdinalIgnoreCase)) { $out.Add($b) }
    }
    return $out.ToArray()
}

function Get-PlWmiSubState {
    <#
    .SYNOPSIS
        Reads whether a WMI event consumer exists, with its full definition, its bindings and their filters.
    .PARAMETER Class
        Class of the consumer, for example CommandLineEventConsumer.
    .PARAMETER Name
        Name of the consumer.
    .PARAMETER Namespace
        The namespace of the consumer; root\subscription when none is given.
    #>
    param([string]$Class, [string]$Name, [string]$Namespace = 'root\subscription')
    if ($Class -notmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}$' -or -not $Name) { throw 'This entry does not name a WMI event consumer by class and name.' }
    $parts = Get-PlWmiSubParts -Namespace $Namespace
    $mine = @(@($parts.Consumers) | Where-Object {
            [string]::Equals((Get-PlCimClassName -Instance $_), $Class, [StringComparison]::OrdinalIgnoreCase) -and [string]::Equals([string](Get-PlField $_ 'Name' ''), $Name, [StringComparison]::OrdinalIgnoreCase)
        })
    if ($mine.Count -eq 0) { return [pscustomobject]@{ Exists = $true; State = 'Absent' } }
    if ($mine.Count -gt 1) { throw "Windows lists more than one $Class called '$Name'." }
    $c = $mine[0]
    $bound = @(Select-PlWmiBindings -Parts $parts -Class $Class -Name $Name)
    $bindings = [System.Collections.Generic.List[object]]::new()
    $filters = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.List[string]]::new()
    foreach ($b in $bound) {
        $bindings.Add((ConvertTo-PlCimRecord -Instance $b))
        $fn = [string](Get-PlWmiRef -Ref (Get-PlField $b 'Filter')).Name
        if (-not $fn -or $seen.Contains($fn.ToUpperInvariant())) { continue }
        $seen.Add($fn.ToUpperInvariant())
        foreach ($f in @($parts.Filters)) {
            if ([string]::Equals([string](Get-PlField $f 'Name' ''), $fn, [StringComparison]::OrdinalIgnoreCase)) { $filters.Add((ConvertTo-PlCimRecord -Instance $f)) }
        }
    }
    $runs = [string](Get-PlField $c 'CommandLineTemplate' '')
    if (-not $runs) { $runs = ('{0} {1} {2}' -f (Get-PlField $c 'ScriptingEngine' ''), (Get-PlField $c 'ScriptFileName' ''), (Get-PlField $c 'ScriptText' '')).Trim() }
    return [pscustomobject]@{
        Exists = $true; State = 'Present'; Runs = (Limit-PlText -Text $runs -Max 300); Consumer = (ConvertTo-PlCimRecord -Instance $c)
        Bindings = $bindings.ToArray(); Filters = $filters.ToArray()
    }
}

function Remove-PlCimObject {
    <#
    .SYNOPSIS
        Deletes one WMI object; the object itself is passed on, never a query.
    .DESCRIPTION
        A filter-to-consumer binding goes through Remove-PlWmiBindingObject, because CIM cannot delete one.
    .PARAMETER Instance
        The WMI object.
    #>
    param($Instance)
    if ((Get-PlCimClassName -Instance $Instance) -eq '__FilterToConsumerBinding') { Remove-PlWmiBindingObject -Binding $Instance; return }
    Remove-CimInstance -InputObject $Instance -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop
}

function Remove-PlWmiBindingObject {
    <#
    .SYNOPSIS
        Deletes one WMI filter-to-consumer binding through the WMI COM interface.
    .DESCRIPTION
        CIM does not find a binding again by its own keys: on Windows 10 22H2 Remove-CimInstance and
        Get-CimInstance -InputObject answer "Not found" for every binding, the one Windows installs itself
        included, so Remove-CimInstance never removed a subscription (the batch failed at its first step and
        changed nothing). The WMI COM interface (System.Management) reads the same bindings with the paths WMI
        stored. Its bindings are listed, the one whose filter and consumer (the two keys of a binding) are
        those of this binding is found by exact comparison, and that object is deleted.
    .PARAMETER Binding
        The binding as Get-PlWmiSubParts read it. The namespace it was read from is its own.
    #>
    param($Binding)
    $f = Get-PlWmiRef -Ref (Get-PlField $Binding 'Filter')
    $c = Get-PlWmiRef -Ref (Get-PlField $Binding 'Consumer')
    if (-not $f.Name -or -not $c.Name) { throw 'This binding does not name its event filter and consumer.' }
    Add-Type -AssemblyName System.Management
    $cls = New-Object System.Management.ManagementClass('\\.\' + (Get-PlCimObjectNamespace -Instance $Binding) + ':__FilterToConsumerBinding')
    $hits = [System.Collections.Generic.List[object]]::new()
    foreach ($o in $cls.GetInstances()) {
        $of = Get-PlWmiRef -Ref ([string]$o['Filter'])
        $oc = Get-PlWmiRef -Ref ([string]$o['Consumer'])
        if (-not [string]::Equals([string]$of.Name, [string]$f.Name, [StringComparison]::OrdinalIgnoreCase)) { continue }
        if (-not [string]::Equals([string]$oc.Name, [string]$c.Name, [StringComparison]::OrdinalIgnoreCase)) { continue }
        if ($oc.Class -and $c.Class -and -not [string]::Equals([string]$oc.Class, [string]$c.Class, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $hits.Add($o)
    }
    # Gone already: there is nothing left to delete, and the read-back says what the subscription is now.
    if ($hits.Count -eq 0) { return }
    if ($hits.Count -gt 1) { throw ("WMI lists more than one binding of the filter '{0}' to the consumer '{1}'." -f $f.Name, $c.Name) }
    $hits[0].Delete()
}

function Set-PlWmiSubState {
    <#
    .SYNOPSIS
        Removes a WMI event subscription: its bindings, the consumer, and the filters nothing else uses.
    .DESCRIPTION
        The bindings go first, so that the subscription stops firing even when a later step fails. A filter
        that another consumer is bound to stays. A filter that cannot be removed afterwards is logged and left:
        without a binding it triggers nothing.
    .PARAMETER Class
        Class of the consumer, for example CommandLineEventConsumer.
    .PARAMETER Name
        Name of the consumer.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    .PARAMETER Namespace
        The namespace of the consumer; root\subscription when none is given.
    #>
    param([string]$Class, [string]$Name, $Desired, [string]$Namespace = 'root\subscription')
    if ([string](Get-PlField $Desired 'State') -ne 'Absent') {
        throw 'Palisade does not create WMI subscriptions. The journal entry holds the full definition, so an administrator can create it again by hand.'
    }
    if ($Class -notmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}$' -or -not $Name) { throw 'This entry does not name a WMI event consumer by class and name.' }
    $parts = Get-PlWmiSubParts -Namespace $Namespace
    $mine = @(@($parts.Consumers) | Where-Object {
            [string]::Equals((Get-PlCimClassName -Instance $_), $Class, [StringComparison]::OrdinalIgnoreCase) -and [string]::Equals([string](Get-PlField $_ 'Name' ''), $Name, [StringComparison]::OrdinalIgnoreCase)
        })
    if ($mine.Count -eq 0) { return }
    if ($mine.Count -gt 1) { throw "Windows lists more than one $Class called '$Name'." }
    if (Test-PlWmiBenign -Class $Class -Name $Name -Command ([string](Get-PlField $mine[0] 'CommandLineTemplate' '')) -Namespace $Namespace) {
        throw 'Palisade does not remove this subscription. Windows installs it itself.'
    }
    $drop = @(Select-PlWmiBindings -Parts $parts -Class $Class -Name $Name)
    $freed = [System.Collections.Generic.List[string]]::new()
    foreach ($b in $drop) {
        $fn = [string](Get-PlWmiRef -Ref (Get-PlField $b 'Filter')).Name
        if ($fn -and -not $freed.Contains($fn.ToUpperInvariant())) { $freed.Add($fn.ToUpperInvariant()) }
    }
    foreach ($b in $drop) { Remove-PlCimObject -Instance $b }
    Remove-PlCimObject -Instance $mine[0]
    # A filter stays when the binding of another consumer still points to it.
    $used = [System.Collections.Generic.List[string]]::new()
    foreach ($b in @($parts.Bindings)) {
        $r = Get-PlWmiRef -Ref (Get-PlField $b 'Consumer')
        if ([string]::Equals([string]$r.Name, $Name, [StringComparison]::OrdinalIgnoreCase) -and [string]::Equals([string]$r.Class, $Class, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $used.Add(([string](Get-PlWmiRef -Ref (Get-PlField $b 'Filter')).Name).ToUpperInvariant())
    }
    foreach ($f in @($parts.Filters)) {
        $fn = ([string](Get-PlField $f 'Name' '')).ToUpperInvariant()
        if (-not $freed.Contains($fn) -or $used.Contains($fn)) { continue }
        try { Remove-PlCimObject -Instance $f }
        catch { Write-PlLog ('The event filter {0} of the removed subscription could not be removed: {1} Without a binding it triggers nothing.' -f $fn, $_.Exception.Message) 'Warn' }
    }
}

function Get-PlStartupFolders {
    <#
    .SYNOPSIS
        Lists the Startup folders Palisade reads: the one for all users, that of the user whose settings Palisade
        reads, and, elevated, the default one of every other person with a profile on this PC.
    .DESCRIPTION
        Windows runs what is in a person's Startup folder when that person signs in. Before 1.28.0 only the
        folder of one user was read; a file in the folder of someone else was missed until that person was the
        one at the console.
    #>
    $out = [System.Collections.Generic.List[string]]::new()
    $cands = [System.Collections.Generic.List[string]]::new()
    $cands.Add([string][Environment]::GetFolderPath('CommonStartup'))
    $cands.Add([string](Get-PlUserFolder -Name Startup))
    foreach ($pd in @(Get-PlProfileDirs)) { $cands.Add((Join-Path $pd 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')) }
    foreach ($f in $cands) {
        $p = ([string]$f).TrimEnd('\')
        # The root of a drive keeps its backslash: without it the text would mean the current folder of that drive.
        if ($p -match '^[A-Za-z]:$') { $p += '\' }
        if (-not $p -or -not (Test-PlOnDisk -Path $p -Container)) { continue }
        $dup = $false
        foreach ($o in $out.ToArray()) { if ([string]::Equals($o, $p, [StringComparison]::OrdinalIgnoreCase)) { $dup = $true } }
        if (-not $dup) { $out.Add($p) }
    }
    return $out.ToArray()
}

function Get-PlQuarantineDir {
    <#
    .SYNOPSIS
        Returns the folder that keeps files moved out of a Startup folder (inside Palisade's data folder, which
        only administrators can open).
    #>
    if (-not $script:Pl.DataDir) { throw 'Palisade has no data folder in this session, so there is nowhere to keep the file.' }
    return (Join-Path $script:Pl.DataDir 'Quarantine')
}

function Get-PlStreamSha256 {
    <#
    .SYNOPSIS
        Returns the SHA-256 of everything an open stream still holds, as 64 lower-case hexadecimal digits.
    .PARAMETER Stream
        The open stream.
    #>
    param([System.IO.Stream]$Stream)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([System.BitConverter]::ToString($sha.ComputeHash($Stream))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Get-PlFileSha256 {
    <#
    .SYNOPSIS
        Returns the SHA-256 of a file as 64 lower-case hexadecimal digits.
    .PARAMETER Path
        The file.
    #>
    param([string]$Path)
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete')
    try { return (Get-PlStreamSha256 -Stream $fs) }
    finally { $fs.Dispose() }
}

function Get-PlSignatureBlockStart {
    <#
    .SYNOPSIS
        Returns where the Authenticode signature block of a PowerShell script begins, or -1 when it has none.
    .DESCRIPTION
        Pure. Set-AuthenticodeSignature leaves the file as it was and appends CR LF and the block:
        "# SIG # Begin signature block", lines of "# " and Base64, and "# SIG # End signature block" with CR LF.
        The bytes before that CR LF are the file that was signed, whether it ended with CR LF, LF or no line
        end. A tail that holds anything else, a command for one, is not a signature block, and the answer is
        -1: only comment lines may follow the bytes that are compared with a release.
    .PARAMETER Bytes
        The content of the file.
    #>
    param([byte[]]$Bytes)
    # One character per byte, so a position in the text is the same position in the file. The marker is put
    # together here so that no line of Palisade itself reads like the start of a signature block.
    $t = [System.Text.Encoding]::ASCII.GetString($Bytes)
    $sig = '# SIG' + ' # '
    $k = $t.LastIndexOf("`r`n" + $sig + "Begin signature block`r`n", [StringComparison]::Ordinal)
    if ($k -lt 0) { return -1 }
    if ($t.Substring($k + 2) -cnotmatch ('\A' + $sig + 'Begin signature block\r\n(?:# [A-Za-z0-9+/=]+\r\n)+' + $sig + 'End signature block(?:\r\n)?\z')) { return -1 }
    return $k
}

function Get-PlUnsignedScriptSha256 {
    <#
    .SYNOPSIS
        Returns the SHA-256 of a signed PowerShell script without its signature block, or an empty text when
        the file carries none.
    .DESCRIPTION
        An organization that signs Palisade for the AllSigned execution policy changes the file and its hash.
        The bytes before the signature block are the file it signed, so their hash can still be compared with
        SHA256SUMS and the release notes.
    .PARAMETER Path
        The script file.
    #>
    param([string]$Path)
    $b = [System.IO.File]::ReadAllBytes($Path)
    $k = Get-PlSignatureBlockStart -Bytes $b
    if ($k -lt 0) { return '' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([System.BitConverter]::ToString($sha.ComputeHash($b, 0, $k))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Get-PlStartupFileRefusal {
    <#
    .SYNOPSIS
        Returns the reason Palisade does not move a file out of, or back into, a Startup folder, or an empty text
        when it may.
    .DESCRIPTION
        The path has to name a file directly inside one of the Startup folders of this PC, on a local drive, with
        a name Windows addresses in the normal way. A name with a colon (a second data stream) or one that ends
        in a dot or a space would make the move act on another file than the one that was listed.
    .PARAMETER Path
        Full path of the file.
    #>
    param([string]$Path)
    # A forward slash separates folders too: with one in the last part, the file would be in a folder below.
    if (-not (Test-PlPathChars -Path $Path) -or $Path.Contains('/')) { return 'This is not a usable file path.' }
    if ($Path -notmatch '^[A-Za-z]:\\') { return 'The file is not on a local drive. Remove it where its Startup folder is kept.' }
    $cut = $Path.LastIndexOf('\', [StringComparison]::Ordinal)
    $dir = $Path.Substring(0, $cut)
    $leaf = $Path.Substring($cut + 1)
    if (-not $leaf -or $leaf -match '[:*?]' -or $leaf -match '[. ]$') { return 'Windows cannot address a file of this name in the normal way, so Palisade leaves it alone. Remove it by hand.' }
    if ([string]::Equals($leaf, 'desktop.ini', [StringComparison]::OrdinalIgnoreCase)) { return 'desktop.ini only describes the folder; Windows does not start it.' }
    foreach ($f in @(Get-PlStartupFolders)) { if ([string]::Equals([string]$f, $dir, [StringComparison]::OrdinalIgnoreCase)) { return (Get-PlFolderLinkRefusal -Folder $dir) } }
    return 'The file is not directly inside a Startup folder of this PC or of a person with a profile on it.'
}

function Test-PlAdminPlace {
    <#
    .SYNOPSIS
        Whether only administrators can put a folder, or a link in its place, at a path (1.32.0).
    .DESCRIPTION
        $false for a profile folder and everything in it: its owner may be SYSTEM, and the person it belongs to can
        change it all the same. Elsewhere the folder above has to belong to Windows or an administrator, and
        standard users may not write in it. Throws when the permissions of that folder cannot be read.
    .PARAMETER Path
        Full path, on a local drive.
    #>
    param([string]$Path)
    foreach ($pd in @(Get-PlProfileDirs)) {
        $p = ([string]$pd).TrimEnd('\')
        if ($p -and ($Path.TrimEnd('\') + '\').StartsWith($p + '\', [StringComparison]::OrdinalIgnoreCase)) { return $false }
    }
    $cut = $Path.TrimEnd('\').LastIndexOf('\', [StringComparison]::Ordinal)
    if ($cut -lt 2) { return $false }
    $up = $Path.Substring(0, $cut)
    if ($up.Length -eq 2) { $up += '\' }
    return ((Test-PlTrustedOwner -Path $up) -and -not (Test-PlUserWritable -Path $up -Directory))
}

function Get-PlFolderLinkRefusal {
    <#
    .SYNOPSIS
        Returns the reason Palisade does not move a file into or out of a folder that is reached through a link, or
        an empty text when no such link is in the way.
    .DESCRIPTION
        The folders on the way to a person's Startup folder belong to that person, who can replace any of them with
        a junction to a folder only administrators may write to. An elevated move would follow it: putting a file
        back from quarantine would place that person's file there (1.32.0). Who made a link cannot be read here, as
        Windows answers with the owner of the folder it points at, so where it is decides: a link in a place that
        only administrators can change is followed as always, for example C:\Users moved to another drive.
    .PARAMETER Folder
        Full path of the folder, on a local drive.
    #>
    param([string]$Folder)
    $at = ([string]$Folder).TrimEnd('\')
    while ($at.Length -gt 3) {
        $bad = $false
        try { $bad = ((Test-PlLinkedFolder -Path $at) -and -not (Test-PlAdminPlace -Path $at)) }
        catch { return ('Palisade could not tell whether {0} is a link to another folder, so it leaves the file alone.' -f $at) }
        if ($bad) { return ('{0} is a link to another folder, in a place where not only administrators can put one, so Palisade does not move files through it. Move the file by hand.' -f $at) }
        $cut = $at.LastIndexOf('\', [StringComparison]::Ordinal)
        if ($cut -lt 3) { break }
        $at = $at.Substring(0, $cut)
    }
    return ''
}

function Get-PlStartupFileState {
    <#
    .SYNOPSIS
        Reads whether a file is in its Startup folder, with its SHA-256, size and dates.
    .PARAMETER Path
        Full path of the file.
    #>
    param([string]$Path)
    $why = Get-PlStartupFileRefusal -Path $Path
    if ($why) { throw $why }
    if (-not (Test-PlOnDisk -Path $Path)) { return [pscustomobject]@{ Exists = $true; State = 'Absent' } }
    $fi = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    return [pscustomobject]@{
        Exists = $true; State = 'Present'; Sha256 = (Get-PlFileSha256 -Path $Path); Length = [long]$fi.Length
        Modified = $fi.LastWriteTimeUtc.ToString('o'); Created = $fi.CreationTimeUtc.ToString('o'); Attributes = [string]$fi.Attributes
    }
}

function Set-PlStartupFileState {
    <#
    .SYNOPSIS
        Moves a file out of its Startup folder into quarantine, or back from quarantine.
    .DESCRIPTION
        Out: the file is opened so that no program can write to it, hashed through that handle, and moved under
        the name of its hash; what arrived is hashed again. Nothing is deleted. Back: only the quarantined file
        whose content has the recorded hash is moved, and only when the place in the Startup folder is free.
    .PARAMETER Path
        Full path of the file in the Startup folder.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param([string]$Path, $Desired)
    $why = Get-PlStartupFileRefusal -Path $Path
    if ($why) { throw $why }
    $want = [string](Get-PlField $Desired 'State')
    $dir = Get-PlQuarantineDir
    if ($want -eq 'Absent') {
        if (-not (Test-PlOnDisk -Path $Path)) { return }
        $fi = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (([int]$fi.Attributes -band 1024) -ne 0) { throw 'This entry is a link to a file somewhere else. Palisade moves only real files; remove the link by hand.' }
        if (-not (Test-PlOnDisk -Path $dir -Container)) { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null }
        $hash = ''
        $dest = ''
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'Read, Delete')
        try {
            $hash = Get-PlStreamSha256 -Stream $fs
            $dest = Join-Path $dir ($hash + '.quarantine')
            if (Test-PlOnDisk -Path $dest) {
                $tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
                $dest = Join-Path $dir ($hash + '-' + $tag + '.quarantine')
            }
            # Looked at again while the file is open: Windows does not rename a folder that holds an open file.
            $why = Get-PlStartupFileRefusal -Path $Path
            if ($why) { throw $why }
            [System.IO.File]::Move($Path, $dest)
        }
        finally { $fs.Dispose() }
        $got = Get-PlFileSha256 -Path $dest
        if ($got -ne $hash) { throw ('The file changed while it was being moved. It is in quarantine as {0}, and its content is not what was recorded.' -f $dest) }
        return
    }
    if ($want -ne 'Present') { throw "A Startup file is in its folder or it is not; '$want' is neither." }
    $hash = [string](Get-PlField $Desired 'Sha256' '')
    if ($hash -notmatch '^[0-9a-f]{64}$') { throw 'The journal entry does not record which file was moved, so it cannot be put back.' }
    if (Test-PlOnDisk -Path $Path) { throw 'A file of this name is in the Startup folder now. Move it away first.' }
    $src = ''
    if (Test-PlOnDisk -Path $dir -Container) {
        foreach ($c in @(Get-ChildItem -LiteralPath $dir -File -Force -Filter ($hash + '*.quarantine') -ErrorAction Stop | Sort-Object -Property Name)) {
            if ((Get-PlFileSha256 -Path $c.FullName) -eq $hash) { $src = [string]$c.FullName; break }
        }
    }
    if (-not $src) { throw 'The file is not in quarantine any more, or its content has changed since it was moved there.' }
    # Looked at again right before the move: hashing the quarantined files above takes time.
    $why = Get-PlStartupFileRefusal -Path $Path
    if ($why) { throw $why }
    [System.IO.File]::Move($src, $Path)
}
#endregion

#region ---- Dispatch
function Get-PlTargetKey {
    <#
    .SYNOPSIS
        Builds the unique key of a target (kind plus location), used to plan each setting once.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    #>
    param($Target)
    $kind = [string]$Target.kind
    # Without the block below: most settings are registry values, and every scan and plan comes here for each.
    if ($kind -eq 'Registry') { return ('Registry|' + ([string]$Target.path).ToUpperInvariant() + '|' + ([string]$Target.name).ToUpperInvariant()) }
    $f = { param($n) ([string](Get-PlField $Target $n)).ToUpperInvariant() }
    if ($kind -eq 'Service') { return ('Service|' + (& $f 'name')) }
    if ($kind -eq 'MpPref') { return ('MpPref|' + (& $f 'name')) }
    if ($kind -eq 'MpAsr') { return ('MpAsr|' + (& $f 'id')) }
    if ($kind -eq 'FwProfile') { return ('FwProfile|' + (& $f 'profile') + '|' + (& $f 'prop')) }
    if ($kind -eq 'FwRule') { return ('FwRule|' + (& $f 'name')) }
    if ($kind -eq 'Smb') { return ('Smb|' + (& $f 'side') + '|' + (& $f 'prop')) }
    if ($kind -eq 'NetProto') { return ('NetProto|' + (& $f 'family') + '|' + (& $f 'prop')) }
    if ($kind -eq 'Feature') { return ('Feature|' + (& $f 'name')) }
    if ($kind -eq 'Audit') { return ('Audit|' + (& $f 'guid')) }
    if ($kind -eq 'SecPol') { return ('SecPol|' + (& $f 'key')) }
    if ($kind -eq 'EventLog') {
        $p = & $f 'prop'
        if ($p) { return ('EventLog|' + (& $f 'log') + '|' + $p) }
        return ('EventLog|' + (& $f 'log'))
    }
    if ($kind -eq 'LocalUser') {
        $p = & $f 'prop'
        if ($p) { return ('LocalUser|' + (& $f 'rid') + '|' + $p) }
        return ('LocalUser|' + (& $f 'rid'))
    }
    if ($kind -eq 'Appx') { return ('Appx|' + (& $f 'name')) }
    if ($kind -eq 'Task') { return ('Task|' + (& $f 'path') + (& $f 'name')) }
    if ($kind -eq 'Process') { return ('Process|' + (& $f 'pid') + '|' + (& $f 'started')) }
    if ($kind -eq 'WmiSub') {
        # A subscription in root\subscription keeps the key of the releases before 1.27.0, which named no namespace.
        $k = 'WmiSub|' + (& $f 'class') + '|' + (& $f 'name')
        $ns = [string](& $f 'namespace')
        if ($ns -and -not [string]::Equals($ns.Replace('/', '\'), 'root\subscription', [StringComparison]::OrdinalIgnoreCase)) { $k += '|' + $ns.Replace('/', '\') }
        return $k
    }
    if ($kind -eq 'Share') { return ('Share|' + (& $f 'name')) }
    if ($kind -eq 'StartupFile') { return ('StartupFile|' + (& $f 'path')) }
    throw "Unknown target kind '$kind'."
}

function Get-PlTargetLabel {
    <#
    .SYNOPSIS
        Builds the human-readable location of a target, such as a registry path or service name, ready to show.
    .DESCRIPTION
        For display only (grids, reports, the journal's location text): hidden characters in a name are written
        out as <U+XXXX>. What is acted on is the target itself, and what is matched is Get-PlTargetKey.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    #>
    param($Target)
    $label = [string](Get-PlTargetLabelText $Target)
    if ($script:PlHiddenLineRe.IsMatch($label)) { return (ConvertTo-PlVisibleText -Text $label) }
    return $label
}

function Get-PlTargetLabelText {
    <#
    .SYNOPSIS
        Builds the location text of a target from its fields as they are; Get-PlTargetLabel makes it showable.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    #>
    param($Target)
    $kind = [string]$Target.kind
    if ($kind -eq 'Registry') {
        $path = [string]$Target.path
        $n = [string]$Target.name
        if ($n -eq '') { $n = '(Default)' }
        # 1.29.0: the setting of a person signed in in another session names them.
        $us = ''
        if (-not $path.StartsWith('HKLM\', [StringComparison]::Ordinal)) { $us = Get-PlUserTargetSid -Target $Target }
        if ($us) { return ($path + '\' + $n + ' (settings of ' + (Get-PlSidAccountName -Sid $us) + ')') }
        return ($path + '\' + $n)
    }
    $g = { param($n) [string](Get-PlField $Target $n) }
    if ($kind -eq 'Service') { return ('Service ' + (& $g 'name')) }
    if ($kind -eq 'MpPref') { return ('Defender ' + (& $g 'name')) }
    if ($kind -eq 'MpAsr') { return ('ASR rule ' + (& $g 'id')) }
    if ($kind -eq 'FwProfile') { return ('Firewall ' + (& $g 'profile') + ' profile ' + (& $g 'prop')) }
    if ($kind -eq 'FwRule') { return ('Firewall rule ' + (& $g 'name')) }
    if ($kind -eq 'Smb') { return ('SMB ' + (& $g 'side') + ' ' + (& $g 'prop')) }
    if ($kind -eq 'NetProto') { return ((& $g 'family') + ' protocol ' + (& $g 'prop')) }
    if ($kind -eq 'Feature') {
        if (Test-PlCapabilityName (& $g 'name')) { return ('Feature on demand ' + (& $g 'name')) }
        return ('Optional feature ' + (& $g 'name'))
    }
    if ($kind -eq 'Audit') { return ('Audit ' + (& $g 'sub') + ' ' + (& $g 'guid')) }
    if ($kind -eq 'SecPol') { return ('Security policy ' + (& $g 'key')) }
    if ($kind -eq 'EventLog') {
        if ((& $g 'prop') -eq 'Enabled') { return ('Event log enabled ' + (& $g 'log')) }
        return ('Event log size ' + (& $g 'log'))
    }
    if ($kind -eq 'LocalUser') {
        if ([string](& $g 'prop') -eq 'PasswordRequired') {
            $n = [string](& $g 'account')
            if ($n) { return ('Password required, local account ' + $n) }
            return ('Password required, local account RID ' + (& $g 'rid'))
        }
        return ('Local account RID ' + (& $g 'rid'))
    }
    if ($kind -eq 'Appx') { return ('App package ' + (& $g 'name')) }
    if ($kind -eq 'Task') { return ('Scheduled task ' + (& $g 'path') + (& $g 'name')) }
    if ($kind -eq 'Process') { return (('Process ' + (& $g 'name')).Trim() + ' (PID ' + (& $g 'pid') + ')') }
    if ($kind -eq 'WmiSub') {
        $ns = [string](& $g 'namespace')
        if ($ns -and -not [string]::Equals($ns.Replace('/', '\'), 'root\subscription', [StringComparison]::OrdinalIgnoreCase)) { return ('WMI subscription ' + (& $g 'class') + ' ' + (& $g 'name') + ' in ' + $ns) }
        return ('WMI subscription ' + (& $g 'class') + ' ' + (& $g 'name'))
    }
    if ($kind -eq 'Share') { return ('File share ' + (& $g 'name')) }
    if ($kind -eq 'StartupFile') { return ('Startup file ' + (& $g 'path')) }
    return $kind
}

function Get-PlTargetState {
    <#
    .SYNOPSIS
        Reads the current state of any target by dispatching on its kind.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    #>
    param($Target)
    # Read straight from the object where a missing field and an empty one mean the same: a scan comes here once
    # per setting, and in Windows PowerShell 5.1 each function call costs about 0.15 ms (1.32.0).
    $kind = [string]$Target.kind
    $g = { param($n) Get-PlField $Target $n }
    if ($kind -eq 'Registry') {
        $s = Get-PlRegState -Path ([string]$Target.path) -Name ([string]$Target.name)
        if ([bool]$Target.sensitive -and $s.Exists) { $s.Data = '<redacted>' }
        return $s
    }
    if ($kind -eq 'Service') { return (Get-PlServiceState -Name (& $g 'name')) }
    if ($kind -eq 'MpPref') { return (Get-PlMpPrefState -Name (& $g 'name')) }
    if ($kind -eq 'MpAsr') { return (Get-PlAsrState -Id (& $g 'id')) }
    if ($kind -eq 'FwProfile') { return (Get-PlFwProfileState -Profile (& $g 'profile') -Prop (& $g 'prop')) }
    if ($kind -eq 'FwRule') { return (Get-PlFwRuleState -Name (& $g 'name')) }
    if ($kind -eq 'Smb') { return (Get-PlSmbState -Side (& $g 'side') -Prop (& $g 'prop')) }
    if ($kind -eq 'NetProto') { return (Get-PlNetProtoState -Family (& $g 'family') -Prop (& $g 'prop')) }
    if ($kind -eq 'Feature') { return (Get-PlFeatureState -Name (& $g 'name')) }
    if ($kind -eq 'Audit') { return (Get-PlAuditState -Guid (& $g 'guid')) }
    if ($kind -eq 'SecPol') { return (Get-PlSecPolState -Key (& $g 'key')) }
    if ($kind -eq 'EventLog') { return (Get-PlEventLogState -Log (& $g 'log') -Prop ([string](& $g 'prop'))) }
    if ($kind -eq 'LocalUser') { return (Get-PlLocalUserState -Rid ([int](& $g 'rid'))) }
    if ($kind -eq 'Appx') { return (Get-PlAppxState -Name (& $g 'name')) }
    if ($kind -eq 'Task') { return (Get-PlTaskState -TaskPath (& $g 'path') -TaskName (& $g 'name')) }
    if ($kind -eq 'Process') { return (Get-PlProcessState -ProcessId (ConvertTo-PlProcessId (& $g 'pid')) -Started ([string](& $g 'started'))) }
    if ($kind -eq 'WmiSub') { return (Get-PlWmiSubState -Class ([string](& $g 'class')) -Name ([string](& $g 'name')) -Namespace ([string](& $g 'namespace'))) }
    if ($kind -eq 'Share') { return (Get-PlShareState -Name ([string](& $g 'name'))) }
    if ($kind -eq 'StartupFile') { return (Get-PlStartupFileState -Path ([string](& $g 'path'))) }
    throw "Unknown target kind '$kind'."
}

$script:PlScalarKinds = @('MpPref', 'Smb', 'NetProto', 'SecPol', 'EventLog', 'Audit', 'FwProfile')

function Set-PlTargetState {
    <#
    .SYNOPSIS
        Writes a desired state to any target by dispatching on its kind; read-only targets refuse.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param($Target, $Desired)
    if ([bool](Get-PlField $Target 'readonly' $false)) { throw 'This target is read-only in Palisade.' }
    $kind = [string](Get-PlField $Target 'kind')
    if ($script:PlScalarKinds -contains $kind -and -not [bool](Get-PlField $Desired 'Exists' $true)) {
        throw "A $kind setting cannot be returned to 'not set' by Palisade; choose an explicit value instead."
    }
    $g = { param($n) Get-PlField $Target $n }
    if ($kind -eq 'Registry') {
        if ([string](Get-PlField $Desired 'Data') -eq '<redacted>') { throw 'Cannot write a redacted value.' }
        Set-PlRegState -Path (& $g 'path') -Name ([string](& $g 'name')) -Desired $Desired; return
    }
    if ($kind -eq 'Service') { Set-PlServiceState -Name (& $g 'name') -Desired $Desired; return }
    if ($kind -eq 'MpPref') { Set-PlMpPrefState -Name (& $g 'name') -Desired $Desired; return }
    if ($kind -eq 'MpAsr') { Set-PlAsrState -Id (& $g 'id') -Desired $Desired; return }
    if ($kind -eq 'FwProfile') { Set-PlFwProfileState -Profile (& $g 'profile') -Prop (& $g 'prop') -Desired $Desired; return }
    if ($kind -eq 'FwRule') { Set-PlFwRuleState -Name (& $g 'name') -Desired $Desired; return }
    if ($kind -eq 'Smb') { Set-PlSmbState -Side (& $g 'side') -Prop (& $g 'prop') -Desired $Desired; return }
    if ($kind -eq 'NetProto') { Set-PlNetProtoState -Family (& $g 'family') -Prop (& $g 'prop') -Desired $Desired; return }
    if ($kind -eq 'Feature') { Set-PlFeatureState -Name (& $g 'name') -Desired $Desired; return }
    if ($kind -eq 'Audit') { Set-PlAuditState -Guid (& $g 'guid') -Desired $Desired; return }
    if ($kind -eq 'SecPol') { Set-PlSecPolState -Key (& $g 'key') -Desired $Desired; return }
    if ($kind -eq 'EventLog') { Set-PlEventLogState -Log (& $g 'log') -Desired $Desired -Prop ([string](& $g 'prop')); return }
    if ($kind -eq 'LocalUser') { Set-PlLocalUserState -Rid ([int](& $g 'rid')) -Desired $Desired -Prop ([string](& $g 'prop')); return }
    if ($kind -eq 'Appx') { Set-PlAppxState -Name (& $g 'name') -Desired $Desired; return }
    if ($kind -eq 'Task') { Set-PlTaskState -TaskPath (& $g 'path') -TaskName (& $g 'name') -Desired $Desired; return }
    if ($kind -eq 'Process') { Set-PlProcessState -ProcessId (ConvertTo-PlProcessId (& $g 'pid')) -Started ([string](& $g 'started')) -Desired $Desired; return }
    if ($kind -eq 'WmiSub') { Set-PlWmiSubState -Class ([string](& $g 'class')) -Name ([string](& $g 'name')) -Desired $Desired -Namespace ([string](& $g 'namespace')); return }
    if ($kind -eq 'Share') { Set-PlShareState -Name ([string](& $g 'name')) -Desired $Desired; return }
    if ($kind -eq 'StartupFile') { Set-PlStartupFileState -Path ([string](& $g 'path')) -Desired $Desired; return }
    throw "Unknown target kind '$kind'."
}

function Format-PlState {
    <#
    .SYNOPSIS
        Formats a target state for display in grids, reports and the journal.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER State
        State of the target.
    .PARAMETER Plain
        The text a reference snapshot records, which must not change between versions: a Defender switch stays
        True or False (Format-PlMpValue).
    #>
    param($Target, $State, [switch]$Plain)
    if ($null -eq $State) { return '(unknown)' }
    $kind = [string]$Target.kind
    $exists = $State.Exists
    if ($null -eq $exists) { $exists = Get-PlField $State 'Exists' $true }
    $exists = [bool]$exists
    # Registry data is the one state text that holds whatever was written there: hidden characters are shown.
    if ($kind -eq 'Registry') {
        $rt = [string](Format-PlRegState -State $State -Sensitive:([bool]$Target.sensitive))
        if ($script:PlHiddenTextRe.IsMatch($rt)) { return (ConvertTo-PlVisibleText -Text $rt -KeepLines) }
        return $rt
    }
    if ($kind -eq 'Service') {
        if (-not $exists) { return '(not installed)' }
        $s = [string](Get-PlField $State 'Start')
        $st = [string](Get-PlField $State 'Status')
        if ($st) { return ($s + ' / ' + $st) }
        return $s
    }
    if ($kind -eq 'MpPref') { return (Format-PlMpValue -Name ([string](Get-PlField $Target 'name')) -Value (Get-PlField $State 'Value') -Plain:$Plain) }
    if ($kind -eq 'MpAsr') { if (-not $exists) { return 'Not configured' }; return (Format-PlAsrAction (Get-PlField $State 'Action')) }
    if ($kind -eq 'FwProfile') {
        $l = [string](Get-PlField $State 'Local')
        $e = [string](Get-PlField $State 'Effective')
        if ($e -and $e -ne $l) { return ('{0} (effective {1})' -f $l, $e) }
        return $l
    }
    if ($kind -eq 'Feature') { if (-not $exists) { return '(not present)' }; return [string](Get-PlField $State 'State') }
    if ($kind -eq 'Audit') { return (Format-PlAuditValue (Get-PlField $State 'Value')) }
    if ($kind -eq 'EventLog') {
        if (-not $exists) { return '(log not found)' }
        if ([string](Get-PlField $Target 'prop') -eq 'Enabled') {
            if (ConvertTo-PlBool (Get-PlField $State 'Value')) { return 'Enabled' }
            return 'Disabled'
        }
        # Written alike in every language of Windows (1.35.0): a snapshot compares this text, and 20.480 is not 20,480.
        return (([long](Get-PlField $State 'Value') / 1024).ToString('N0', [System.Globalization.CultureInfo]::InvariantCulture) + ' KB')
    }
    if ($kind -eq 'LocalUser') {
        if (-not $exists) { return '(no such account)' }
        $n = ConvertTo-PlVisibleText -Text ([string](Get-PlField $State 'Name'))
        $e = 'Disabled'; if (ConvertTo-PlBool (Get-PlField $State 'Enabled')) { $e = 'Enabled' }
        if ([string](Get-PlField $Target 'prop') -eq 'PasswordRequired') {
            $e = 'Not required'; if (ConvertTo-PlBool (Get-PlField $State 'PasswordRequired')) { $e = 'Required' }
        }
        if ($n) { return ($e + ' (' + $n + ')') }
        return $e
    }
    if ($kind -eq 'Task' -or $kind -eq 'FwRule') {
        if (-not $exists) { return '(not found)' }
        if (ConvertTo-PlBool (Get-PlField $State 'Enabled')) { return 'Enabled' }
        return 'Disabled'
    }
    if ($kind -eq 'Appx') { return [string](Get-PlField $State 'State') }
    if ($kind -eq 'Process') {
        if ([string](Get-PlField $State 'State') -ne 'Running') { return 'Ended' }
        $n = ConvertTo-PlVisibleText -Text ([string](Get-PlField $State 'Name' ''))
        if ($n) { return ('Running (' + $n + ')') }
        return 'Running'
    }
    if ($kind -eq 'WmiSub') {
        if ([string](Get-PlField $State 'State') -ne 'Present') { return 'Removed' }
        $runs = ConvertTo-PlVisibleText -Text (Limit-PlText -Text ([string](Get-PlField $State 'Runs' '')) -Max 120)
        if ($runs) { return ('Registered, runs: ' + $runs) }
        return 'Registered'
    }
    if ($kind -eq 'Share') {
        if ([string](Get-PlField $State 'State') -ne 'Shared') { return 'Not shared' }
        $where = ConvertTo-PlVisibleText -Text ([string](Get-PlField $State 'Path' ''))
        $who = ConvertTo-PlVisibleText -Text (Limit-PlText -Text (@(Get-PlField $State 'Access') -join '; ') -Max 160)
        $text = 'Shared'
        if ($where) { $text += ': ' + $where }
        if ($who) { $text += ' (' + $who + ')' }
        return $text
    }
    if ($kind -eq 'StartupFile') {
        if ([string](Get-PlField $State 'State') -ne 'Present') { return 'Not in the Startup folder' }
        $h = [string](Get-PlField $State 'Sha256' '')
        if ($h.Length -ge 12) { return ('In the Startup folder ({0} bytes, SHA-256 {1}...)' -f ([long](Get-PlField $State 'Length' 0)).ToString('N0', [System.Globalization.CultureInfo]::InvariantCulture), $h.Substring(0, 12)) }
        return 'In the Startup folder'
    }
    if (-not $exists) { return '(not set)' }
    return [string](Get-PlField $State 'Value')
}

function Select-PlRule {
    <#
    .SYNOPSIS
        Returns the first rule that matches this OS build, update revision and edition family, or $null.
    .DESCRIPTION
        A rule may name minBuild, maxBuild, families, notFamilies and minUpdate (see Test-PlMinUpdate);
        a rule that names none matches every PC.
    .PARAMETER Rules
        Rules with build and edition conditions (defRules, effRules or recRules of a target).
    #>
    param($Rules)
    $os = Get-PlOsInfo
    foreach ($r in @(Get-PlList $Rules)) {
        $min = Get-PlField $r 'minBuild'
        $max = Get-PlField $r 'maxBuild'
        if ($null -ne $min -and $os.Build -lt [int]$min) { continue }
        if ($null -ne $max -and $os.Build -gt [int]$max) { continue }
        $fams = @(Get-PlList (Get-PlField $r 'families'))
        if ($fams.Count -gt 0 -and $fams -notcontains $os.Family) { continue }
        $nf = @(Get-PlList (Get-PlField $r 'notFamilies'))
        if ($nf -contains $os.Family) { continue }
        $mu = Get-PlField $r 'minUpdate'
        if ($null -ne $mu -and -not (Test-PlMinUpdate -Condition $mu -Build ([int]$os.Build) -Ubr ([int]$os.Ubr)).Ok) { continue }
        return $r
    }
    return $null
}

function Select-PlRuleValue {
    <#
    .SYNOPSIS
        Picks the value of the first rule that matches this OS build and edition family.
    .DESCRIPTION
        First rule matching this OS (build window, update revision and edition family) wins.
    .PARAMETER Rules
        Rules with build and edition conditions (defRules or effRules of a target).
    .PARAMETER Field
        Name of the rule field to return.
    .PARAMETER Fallback
        Value returned when no rule matches.
    #>
    param($Rules, [string]$Field, $Fallback)
    $r = Select-PlRule -Rules $Rules
    if ($null -eq $r) { return $Fallback }
    return (Get-PlField $r $Field)
}

function Get-PlTargetRec {
    <#
    .SYNOPSIS
        Returns the recommended value of a target for this OS.
    .DESCRIPTION
        A target whose recommended value depends on the release carries recRules: the first rule that matches
        this PC gives rec (and ok, see Get-PlTargetOk). LSA protection, for example, is recommended as 2 (no
        UEFI lock) on Windows 11 22H2 and later and as 1 before, because Windows 10 does not enforce 2.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    #>
    param($Target)
    $rules = $Target.recRules
    if ($null -ne $rules) {
        $r = Select-PlRule -Rules $rules
        if ($null -ne $r) { return (Get-PlField $r 'rec') }
    }
    return $Target.rec
}

function Get-PlTargetOk {
    <#
    .SYNOPSIS
        Returns the list of accepted values of a target for this OS (see Get-PlTargetRec).
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    #>
    param($Target)
    $rules = $Target.recRules
    if ($null -ne $rules) {
        $r = Select-PlRule -Rules $rules
        if ($null -ne $r) { return @(Get-PlList (Get-PlField $r 'ok')) }
    }
    $ok = $Target.ok
    if ($null -eq $ok) { return @() }
    return @($ok)
}

function Get-PlTargetDefault {
    <#
    .SYNOPSIS
        Returns the Windows default state of a target for this OS.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    #>
    param($Target)
    $rules = $Target.defRules
    if ($null -ne $rules) { return (Select-PlRuleValue -Rules $rules -Field 'def' -Fallback (Get-PlField $Target 'def')) }
    $def = $Target.def
    if ($null -eq $def) { return $null }
    return $def
}

function Get-PlTargetEff {
    <#
    .SYNOPSIS
        Returns the effective value Windows uses when the target is not set, for this OS.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    #>
    param($Target)
    $rules = $Target.effRules
    if ($null -ne $rules) { return (Select-PlRuleValue -Rules $rules -Field 'eff' -Fallback (Get-PlField $Target 'eff')) }
    $eff = $Target.eff
    if ($null -eq $eff) { return $null }
    return $eff
}

function Get-PlDefaultEffective {
    <#
    .SYNOPSIS
        Returns the effective value a target has at its Windows default, or $null when unknown.
    .DESCRIPTION
        Effective value the target would have at its Windows default; $null when unknown.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    #>
    param($Target)
    $kind = [string]$Target.kind
    $def = Get-PlTargetDefault $Target
    if ($kind -eq 'Registry') { if ($null -eq $def) { return (Get-PlTargetEff $Target) }; return $def }
    if ($kind -eq 'Service') { if ($null -eq $def) { return $null }; return (Get-PlField $def 'start') }
    if ($kind -eq 'MpAsr') { return [int](Get-PlField $Target 'eff' 0) }
    if ($kind -eq 'FwProfile') { return (Resolve-PlFwEffective -Prop ([string](Get-PlField $Target 'prop')) -Value $def) }
    return $def
}

function Get-PlEffectiveValue {
    <#
    .SYNOPSIS
        Returns the value Windows actually applies for a target, given its current state.
    .DESCRIPTION
        A registry value that is not set takes its effective value from what the catalog names, in this order: the
        local value that counts while a policy value is not set (local, see Get-PlPolicyOver), the value of another
        program that does (unset, for example what winrm set wrote; 1.34.0), what a function
        reads where Windows keeps the same setting elsewhere (unsetFn, for example the SmartScreen switch of
        Windows Security), and the value Windows uses when nothing is set (eff).
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER State
        Current state of the target.
    #>
    param($Target, $State)
    $kind = [string]$Target.kind
    $exists = [bool]$State.Exists
    if ($kind -eq 'Registry') {
        if ($exists) { return $State.Data }
        if ($null -ne $Target.local) {
            $here = Get-PlTargetState ([pscustomobject]@{ kind = 'Registry'; path = [string]$Target.local.path; name = [string]$Target.local.name })
            if ([bool]$here.Exists) { return $here.Data }
        }
        if ($null -ne $Target.unset) {
            $there = $null
            try { $there = Get-PlTargetState ([pscustomobject]@{ kind = 'Registry'; path = [string]$Target.unset.path; name = [string]$Target.unset.name }) }
            catch {
                # Windows keeps the settings of the WinRM service from standard users. What counts is then not known,
                # and the default is not taken for it.
                Add-PlRegUnread -Path ([string]$Target.unset.path) -ErrorRecord $_
                return $null
            }
            if ([bool]$there.Exists) { return $there.Data }
        }
        $fn = [string]$Target.unsetFn
        if ($fn) {
            $v = & $fn -Target $Target
            if ($null -ne $v) { return $v }
        }
        return (Get-PlTargetEff $Target)
    }
    if ($kind -eq 'Service') { if ($exists) { return (Get-PlField $State 'Start') }; return $null }
    if ($kind -eq 'MpAsr') { if ($exists) { return [int](Get-PlField $State 'Action') }; return [int](Get-PlField $Target 'eff' 0) }
    if ($kind -eq 'FwProfile') {
        $e = Get-PlField $State 'Effective'
        if ($null -eq $e) { $e = Resolve-PlFwEffective -Prop ([string](Get-PlField $Target 'prop')) -Value (Get-PlField $State 'Local') }
        return $e
    }
    if ($kind -eq 'Feature' -or $kind -eq 'Appx') { if ($exists) { return (Get-PlField $State 'State') }; return $null }
    if ($kind -eq 'LocalUser' -and [string](Get-PlField $Target 'prop') -eq 'PasswordRequired') { if ($exists) { return (Get-PlField $State 'PasswordRequired') }; return $null }
    if ($kind -eq 'LocalUser' -or $kind -eq 'Task' -or $kind -eq 'FwRule') { if ($exists) { return (Get-PlField $State 'Enabled') }; return $null }
    return (Get-PlField $State 'Value')
}

function Test-PlFlagListMeets {
    <#
    .SYNOPSIS
        Returns $true when a list of name=value flags holds every flag that is wanted, in any order.
    .DESCRIPTION
        Hardened UNC paths are such a list: "RequireMutualAuthentication=1, RequireIntegrity=1". Each flag asks for
        something of its own, so one more (RequirePrivacy=1, encryption) makes the entry stricter, not wrong. Before
        1.32.0 the text was compared whole: the stricter entry failed, and the recommended value took the third
        flag away. A name that is given twice counts only when all its values are the wanted one. $false when what
        is wanted is not such a list.
    .PARAMETER Value
        The value found.
    .PARAMETER Wanted
        The flags it has to hold.
    #>
    param([string]$Value, [string]$Wanted)
    $have = (New-PlMap)
    foreach ($part in $Value.Split(',')) {
        $f = $part.Split('=')
        if ($f.Count -ne 2) { if ($part.Trim()) { return $false }; continue }
        $k = $f[0].Trim(); $v = $f[1].Trim()
        if ($have.ContainsKey($k) -and [string]$have[$k] -ne $v) { return $false }
        $have[$k] = $v
    }
    foreach ($part in $Wanted.Split(',')) {
        if ($part -notmatch '^\s*([A-Za-z]+)\s*=\s*([0-9]+)\s*$') { return $false }
        if (-not $have.ContainsKey($Matches[1]) -or [string]$have[$Matches[1]] -ne $Matches[2]) { return $false }
    }
    return $true
}

function Test-PlRegTypeFits {
    <#
    .SYNOPSIS
        Returns $true when a registry value is stored with the type its setting has, or when that is not known.
    .DESCRIPTION
        A program that asks for a REG_DWORD gets an error for a value of another type (RegGetValue with
        RRF_RT_REG_DWORD, Microsoft Learn), so EnableMulticast as REG_SZ "0" may switch nothing off. REG_SZ and
        REG_EXPAND_SZ are both read as text and count as one type. A state without a type (a wanted state that
        names none) is not judged.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER State
        Current state of the target.
    #>
    param($Target, $State)
    if ([string]$Target.kind -ne 'Registry' -or -not [bool]$State.Exists) { return $true }
    # anyType (1.35.0): Microsoft says of this setting that the type does not matter (EXEC-CERTPAD).
    if ([bool](Get-PlField $Target 'anyType' $false)) { return $true }
    $have = [string]$State.Type
    if (-not $have) { return $true }
    $want = [string]$Target.type
    if (-not $want) { $want = 'DWord' }
    if ($have -eq $want) { return $true }
    return ($have -in @('String', 'ExpandString') -and $want -in @('String', 'ExpandString'))
}

function Get-PlLogSizePolicy {
    <#
    .SYNOPSIS
        Returns the size in KB that a policy sets for an event log, or $null when none does.
    .DESCRIPTION
        The policy "Specify the maximum log file size (KB)" exists for the Application, Security, Setup and System log.
        Windows takes it over the size set on the PC (EventLog.adml), but the running service goes on reporting its own
        until it starts again (docs/REVIEW.md, R-537).
    .PARAMETER Log
        Event log name.
    #>
    param([string]$Log)
    if (@('Application', 'Security', 'Setup', 'System') -notcontains $Log) { return $null }
    $v = Get-PlRegValue -Path ('HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\' + $Log) -Name 'MaxSize' -Default $null
    $kb = [long]0
    if ($null -eq $v -or -not [long]::TryParse([string]$v, [ref]$kb) -or $kb -le 0) { return $null }
    return $kb
}

function Get-PlPolicyOver {
    <#
    .SYNOPSIS
        Returns the state of a policy value that decides instead of a local registry value and meets the
        recommendation, or $null.
    .DESCRIPTION
        For some settings Windows reads a Group Policy value first, and the local value only while that is not set.
        The catalog names the policy value in the field policy of the local target (1.33.0). A policy that meets
        the recommendation makes the setting pass, whatever the local value says. One that does not is judged on a
        target of its own in the same check (Get-PlCheckTargets), so what is wrong is named, and changed, where it
        is, and no plan holds a row for a local value that is right already.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    #>
    param($Target)
    if ($null -eq $Target.policy) { return $null }
    # The recommendation per release goes along (1.35.0, R-543): LSA protection with the value 2 means nothing before Windows
    # 11 22H2, by policy as little as by the local value.
    $own = [pscustomobject]@{ kind = 'Registry'; path = [string]$Target.policy.path; name = [string]$Target.policy.name
        type = $Target.type; rec = $Target.rec; cmp = $Target.cmp; ok = $Target.ok; recRules = $Target.recRules }
    $state = Get-PlTargetState $own
    if ([bool]$state.Exists -and (Test-PlTargetPass -Target $own -State $state) -eq 'Pass') { return $state }
    return $null
}

function Test-PlTargetPass {
    <#
    .SYNOPSIS
        Decides whether one target passes, fails, warns or is informational in its current state.
    .DESCRIPTION
        Returns Pass, Fail, Warn or Info for one target given its current state. A registry value that holds
        the right data under another type than the setting has gets Warn, not Pass: Windows may not read it
        (Test-PlRegTypeFits), and hardening writes it with the right type.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER State
        Current state of the target.
    #>
    param($Target, $State)
    $kind = [string]$Target.kind
    $exists = [bool]$State.Exists
    if ($kind -eq 'Service' -or $kind -eq 'Feature') {
        if (-not $exists) { if ([bool]$Target.absentOk) { return 'Pass' }; return 'Fail' }
        $okList = @(Get-PlTargetOk $Target)
        if ($kind -eq 'Feature') {
            if ($okList -contains [string](Get-PlField $State 'State')) { return 'Pass' }
            return 'Fail'
        }
        if ($okList -notcontains [string](Get-PlField $State 'Start')) { return 'Fail' }
        $okStatus = @(Get-PlList (Get-PlField $Target 'okStatus'))
        if ($okStatus.Count -gt 0 -and $okStatus -notcontains [string](Get-PlField $State 'Status')) { return 'Fail' }
        return 'Pass'
    }
    $cmp = $Target.cmp
    if ($null -eq $cmp) { $cmp = Get-PlField $Target 'cmp' 'eq' }
    $cmp = [string]$cmp
    if ($cmp -eq 'absent') { if ($exists) { return 'Fail' }; return 'Pass' }
    if ($null -ne $Target.policy -and $null -ne (Get-PlPolicyOver -Target $Target)) { return 'Pass' }
    # Generated baseline settings must be set; their transcribed defaults are not trusted to pass.
    if ($kind -eq 'Registry' -and -not $exists -and [bool]$Target.requireSet) { return [string](Get-PlField $Target 'absentStatus' 'Fail') }
    $value = Get-PlEffectiveValue -Target $Target -State $State
    if ($cmp -eq 'empty') {
        if ($null -eq $value) { return 'Pass' }
        if ((@($value) -join '').Trim().Length -eq 0) { return 'Pass' }
        return 'Fail'
    }
    if ($null -eq $value) { return [string](Get-PlField $Target 'absentStatus' 'Warn') }
    $rec = Get-PlTargetRec $Target
    $ok = @(Get-PlTargetOk $Target)
    $pass = $false
    if ($cmp -eq 'eq') { $pass = Test-PlValueEqual $value $rec }
    elseif ($cmp -eq 'in') { foreach ($o in $ok) { if (Test-PlValueEqual $value $o) { $pass = $true; break } } }
    elseif ($cmp -eq 'eqns') {
        $a = ([string]$value -replace '\s', '')
        $b = ([string]$rec -replace '\s', '')
        $pass = [string]::Equals($a, $b, [StringComparison]::OrdinalIgnoreCase)
        if (-not $pass) { $pass = Test-PlFlagListMeets -Value $a -Wanted $b }
    }
    elseif ($cmp -eq 'ge' -or $cmp -eq 'le' -or $cmp -eq 'range') {
        $n = ConvertTo-PlNumber $value
        # A DWORD of 0x80000000 or more arrives as a negative number, which would be below every limit (1.34.0).
        if ($null -ne $n -and $kind -eq 'Registry' -and $exists -and [string]$State.Type -eq 'DWord') { $n = [double](ConvertTo-PlUInt32Long $value) }
        if ($null -ne $n) {
            if ($cmp -eq 'ge') {
                $limit = $rec; if ($ok.Count -gt 0) { $limit = $ok[0] }
                # 0 and -1 keep an account locked until an administrator unlocks it, the longest duration there is.
                if ($kind -eq 'SecPol' -and [string](Get-PlField $Target 'key') -eq 'LockoutDuration') { $n = Get-PlLockoutMinutes -Value $value }
                $pass = ($n -ge (ConvertTo-PlNumber $limit))
            }
            elseif ($cmp -eq 'le') { $limit = $rec; if ($ok.Count -gt 0) { $limit = $ok[0] }; $pass = ($n -le (ConvertTo-PlNumber $limit)) }
            else { $pass = ($n -ge (ConvertTo-PlNumber $ok[0]) -and $n -le (ConvertTo-PlNumber $ok[1])) }
        }
    }
    elseif ($cmp -eq 'bits') {
        $v = [long](ConvertTo-PlUInt32Long $value)
        $r = [long]$rec
        $pass = (($v -band $r) -eq $r)
    }
    elseif ($cmp -eq 'fn') {
        $fn = [string](Get-PlField $Target 'fn')
        $pass = [bool](& $fn -Value $value)
    }
    if (-not $pass) { return 'Fail' }
    if ($exists -and $kind -eq 'Registry' -and -not (Test-PlRegTypeFits -Target $Target -State $State)) { return 'Warn' }
    return 'Pass'
}

function Get-PlDesiredState {
    <#
    .SYNOPSIS
        Returns the state a target should have for the Recommended, Default or Off mode, or $null.
    .DESCRIPTION
        Desired state for Mode Recommended, Default or Off. $null means "no defined value for this mode".
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER Mode
        Recommended, Default or Off.
    #>
    param($Target, [ValidateSet('Recommended', 'Default', 'Off')][string]$Mode)
    $kind = [string]$Target.kind
    if ([bool]$Target.readonly) { return $null }
    if ($Mode -eq 'Recommended') { $val = Get-PlTargetRec $Target }
    elseif ($Mode -eq 'Off') {
        if ($null -eq $Target.PSObject.Properties['off'] -and -not ($Target -is [System.Collections.IDictionary] -and $Target.Contains('off'))) { return $null }
        $val = Get-PlField $Target 'off'
    }
    else {
        if ([bool]$Target.noDefault) { return $null }
        $val = Get-PlTargetDefault $Target
        if ($null -eq $val -and $kind -notin @('Registry', 'MpAsr')) { return $null }
    }
    if ($kind -eq 'Registry') {
        if ($null -eq $val) { return [pscustomobject]@{ Exists = $false; Type = $null; Data = $null } }
        $type = $Target.type
        if ($null -eq $type) { $type = Get-PlField $Target 'type' 'DWord' }
        return [pscustomobject]@{ Exists = $true; Type = [string]$type; Data = $val }
    }
    if ($kind -eq 'Service') {
        if ($null -eq $val) { return $null }
        return [pscustomobject]@{ Exists = $true; Start = (Get-PlField $val 'start'); Status = (Get-PlField $val 'status') }
    }
    if ($kind -eq 'MpAsr') {
        if ($null -eq $val) { return [pscustomobject]@{ Exists = $false; Action = $null } }
        return [pscustomobject]@{ Exists = $true; Action = [int]$val }
    }
    if ($kind -eq 'FwProfile') { return [pscustomobject]@{ Exists = $true; Local = [string]$val; Effective = $null } }
    if ($kind -eq 'Feature' -or $kind -eq 'Appx') { return [pscustomobject]@{ Exists = $true; State = [string]$val } }
    if ($kind -eq 'LocalUser' -and [string](Get-PlField $Target 'prop') -eq 'PasswordRequired') { return [pscustomobject]@{ Exists = $true; PasswordRequired = (ConvertTo-PlBool $val) } }
    if ($kind -eq 'LocalUser' -or $kind -eq 'Task' -or $kind -eq 'FwRule') { return [pscustomobject]@{ Exists = $true; Enabled = (ConvertTo-PlBool $val) } }
    return [pscustomobject]@{ Exists = $true; Value = $val }
}

function Resolve-PlDesiredType {
    <#
    .SYNOPSIS
        Fits the state to apply to what is there: the type of expandable text, and the flags that are set already.
    .DESCRIPTION
        A text value that is stored as REG_EXPAND_SZ keeps that type when a REG_SZ is written over it.
        Both are read as text, so the type alone is no reason to write a value again. Every other value gets the
        type of the catalog: until 1.32.0 a baseline setting took the type of the value found, so a REG_DWORD
        setting that was stored as REG_SZ stayed one after hardening. A plan and the "would this change anything"
        flags of a check result both go through here, so they cannot disagree.
        Where a check asks for flags (cmp bits: audit subcategories, NTLM session security), more flags than it asks
        for pass it. So the recommended value adds what is missing and takes nothing away: until 1.34.0 hardening
        "Failure" switched off the auditing of successes that was on.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER Before
        Current state of the target, or $null when it could not be read.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param($Target, $Before, $Desired)
    if ($null -ne $Before -and $null -ne $Desired -and [string](Get-PlField $Target 'cmp' '') -eq 'bits' -and [bool](Get-PlField $Before 'Exists' $false)) {
        $field = 'Value'
        if ([string]$Target.kind -eq 'Registry') { $field = 'Data' }
        $rec = Get-PlTargetRec $Target
        $have = ConvertTo-PlUInt32Long (Get-PlField $Before $field)
        if ($have -is [long] -and (Test-PlValueEqual (Get-PlField $Desired $field) $rec)) {
            $all = $have -bor [long]$rec
            if ($all -ne [long]$rec) {
                if ($field -eq 'Data') { return [pscustomobject]@{ Exists = $true; Type = $Desired.Type; Data = $all } }
                return [pscustomobject]@{ Exists = $true; Value = [int]$all }
            }
        }
    }
    if ($null -ne $Before -and $null -ne $Desired -and [string]$Target.kind -eq 'Registry' -and [bool]$Before.Exists -and [bool]$Desired.Exists -and
        [string]$Before.Type -eq 'ExpandString' -and [string]$Desired.Type -eq 'String') {
        return [pscustomobject]@{ Exists = $true; Type = 'ExpandString'; Data = $Desired.Data }
    }
    return $Desired
}

function Get-PlExpectedState {
    <#
    .SYNOPSIS
        Returns the state a setting is expected to read back as once a wanted state has been written.
    .DESCRIPTION
        A wanted state names only what a write changes. For a service that is the start type and, where the catalog
        names one, whether it runs; the rest stays as it was, and a service that is not installed is not created.
        The other kinds read back as what was asked for. Nothing is read here and no policy is taken into account:
        this answers "would this check still pass afterwards" before a change, and the verification after an apply
        remains the judge of what happened.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER Before
        Current state of the target, or $null when it could not be read.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param($Target, $Before, $Desired)
    if ($null -eq $Desired) { return $Before }
    if ([string]$Target.kind -ne 'Service') { return $Desired }
    if ($null -eq $Before -or -not [bool](Get-PlField $Before 'Exists' $false)) { return $Before }
    $start = [string](Get-PlField $Desired 'Start')
    if (-not $start) { $start = [string](Get-PlField $Before 'Start') }
    $status = [string](Get-PlField $Desired 'Status')
    if (-not $status) { $status = [string](Get-PlField $Before 'Status') }
    return [pscustomobject]@{ Exists = $true; Start = $start; Status = $status }
}

function Test-PlStateEqual {
    <#
    .SYNOPSIS
        Returns $true when one state already satisfies another (used for plans and post-apply verification).
    .DESCRIPTION
        True when state A already satisfies desired state B (used for plan diffs and post-apply
        verification).
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER A
        Current state.
    .PARAMETER B
        Desired state.
    #>
    param($Target, $A, $B)
    if ($null -eq $A -or $null -eq $B) { return $false }
    # Fields read straight from the objects where a missing one and an empty one mean the same (see Get-PlTargetState).
    $kind = [string]$Target.kind
    $ea = [bool]$A.Exists
    $eb = $B.Exists
    if ($null -eq $eb) { $eb = Get-PlField $B 'Exists' $true }
    $eb = [bool]$eb
    if ($kind -eq 'Registry') {
        if (-not $ea -and -not $eb) { return $true }
        if ($ea -ne $eb) { return $false }
        $ta = [string]$A.Type; $tb = [string]$B.Type
        if (-not [string]::Equals($ta, $tb, [StringComparison]::OrdinalIgnoreCase)) { return $false }
        $da = $A.Data; $db = $B.Data
        if ($da -is [int] -and $db -is [int]) { return ($da -eq $db) }
        if ($ta -eq 'DWord') { $da = ConvertTo-PlUInt32Long $da; $db = ConvertTo-PlUInt32Long $db }
        # Compared as text below: a binary value of any type, and a QWORD, which as a double loses its last digits.
        if ($ta -eq 'String' -or $ta -eq 'ExpandString' -or $ta -eq 'Binary' -or $ta -eq 'None' -or $ta -eq 'QWord') { return [string]::Equals([string]$da, [string]$db, [StringComparison]::Ordinal) }
        if ($ta -eq 'MultiString') { return [string]::Equals((@($da) -join "`n"), (@($db) -join "`n"), [StringComparison]::Ordinal) }
        return (Test-PlValueEqual $da $db)
    }
    if ($kind -eq 'Service') {
        if (-not $ea) { return $false }
        $sb = [string](Get-PlField $B 'Start'); $stb = [string](Get-PlField $B 'Status')
        if ($sb -and $sb -ne [string](Get-PlField $A 'Start')) { return $false }
        if ($stb -and $stb -ne [string](Get-PlField $A 'Status')) { return $false }
        return $true
    }
    if ($kind -eq 'MpAsr') {
        if ($ea -ne $eb) { return $false }
        if (-not $ea) { return $true }
        return ([int](Get-PlField $A 'Action') -eq [int](Get-PlField $B 'Action'))
    }
    if ($kind -eq 'FwProfile') {
        $la = [string](Get-PlField $A 'Local'); $lb = [string](Get-PlField $B 'Local')
        if ([string]::Equals($la, $lb, [StringComparison]::OrdinalIgnoreCase)) { return $true }
        # NotConfigured was asked for and the local value is the one Windows documents as the default for a
        # computer: the same setting, and what Set-PlFwProfileState writes where the local store refuses
        # NotConfigured. Not the other way round: an explicit value that was asked for is always written.
        $prop = [string](Get-PlField $Target 'prop')
        return ($lb -eq 'NotConfigured' -and $script:PlFwComputerDefaults.ContainsKey($prop) -and [string]::Equals($la, [string]$script:PlFwComputerDefaults[$prop], [StringComparison]::OrdinalIgnoreCase))
    }
    if ($kind -eq 'Feature') {
        $sa = [string](Get-PlField $A 'State'); $sb = [string](Get-PlField $B 'State')
        if ($sa -eq 'DisabledWithPayloadRemoved') { $sa = 'Disabled' }
        if ($sb -eq 'DisabledWithPayloadRemoved') { $sb = 'Disabled' }
        return ($sa -eq $sb)
    }
    if ($kind -eq 'Appx' -or $kind -eq 'Process' -or $kind -eq 'WmiSub' -or $kind -eq 'Share') { return ([string](Get-PlField $A 'State') -eq [string](Get-PlField $B 'State')) }
    if ($kind -eq 'StartupFile') {
        if ([string](Get-PlField $A 'State') -ne [string](Get-PlField $B 'State')) { return $false }
        # Two files in the same place are the same state only when they are the same file. A state without a hash
        # (the "not there" a quarantine asks for) is compared by presence alone.
        $ha = [string](Get-PlField $A 'Sha256' ''); $hb = [string](Get-PlField $B 'Sha256' '')
        if ($ha -and $hb) { return [string]::Equals($ha, $hb, [StringComparison]::OrdinalIgnoreCase) }
        return $true
    }
    if ($kind -eq 'LocalUser' -and [string](Get-PlField $Target 'prop') -eq 'PasswordRequired') {
        if (-not $ea) { return $false }
        return ((ConvertTo-PlBool (Get-PlField $A 'PasswordRequired')) -eq (ConvertTo-PlBool (Get-PlField $B 'PasswordRequired')))
    }
    if ($kind -eq 'LocalUser' -or $kind -eq 'Task' -or $kind -eq 'FwRule') {
        if (-not $ea) { return $false }
        return ((ConvertTo-PlBool (Get-PlField $A 'Enabled')) -eq (ConvertTo-PlBool (Get-PlField $B 'Enabled')))
    }
    return (Test-PlValueEqual (Get-PlField $A 'Value') (Get-PlField $B 'Value'))
}
#endregion
#endregion
