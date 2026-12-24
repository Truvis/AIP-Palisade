#region ---------------------------------------------------------------- Registry provider
# Uses Microsoft.Win32 directly (not the registry PSProvider) so that:
#  - the 64-bit view is used even from a 32-bit host,
#  - REG_EXPAND_SZ is read unexpanded (journals restore the exact original string),
#  - value kinds round-trip exactly (DWORD/QWORD/SZ/EXPAND_SZ/MULTI_SZ/BINARY),
#  - HKCU can be redirected to the console user's hive (HKU\<SID>) when elevated as another account.

function Resolve-PlRegPath {
    <#
    .SYNOPSIS
        Splits a registry path such as HKLM\SOFTWARE\X into hive and subkey, accepting the common hive
        spellings.
    .PARAMETER Path
        Registry path such as HKLM\SOFTWARE\Policies\X.
    #>
    param([string]$Path)
    # Not at the end: a key can be called "Run ", and it is another key than "Run" (1.35.0, R-510).
    $p = "$Path".TrimStart()
    $idx = $p.IndexOf('\', [StringComparison]::Ordinal)
    if ($idx -lt 0) { $hive = $p; $sub = '' }
    else { $hive = $p.Substring(0, $idx); $sub = $p.Substring($idx + 1) }
    $hive = $hive.ToUpperInvariant().TrimEnd(':')
    if ($hive -eq 'HKEY_LOCAL_MACHINE') { $hive = 'HKLM' }
    elseif ($hive -eq 'HKEY_CURRENT_USER') { $hive = 'HKCU' }
    elseif ($hive -eq 'HKEY_USERS') { $hive = 'HKU' }
    elseif ($hive -eq 'HKEY_CLASSES_ROOT') { $hive = 'HKCR' }
    $sub = $sub.Trim('\')
    if ($hive -eq 'HKCU' -and $script:Pl.TargetUserSid) {
        $hive = 'HKU'
        if ($sub) { $sub = $script:Pl.TargetUserSid + '\' + $sub } else { $sub = $script:Pl.TargetUserSid }
    }
    return [pscustomobject]@{ Hive = $hive; SubKey = $sub }
}

function Open-PlRegBase {
    <#
    .SYNOPSIS
        Opens a registry hive in the native (64-bit) view.
    .PARAMETER Hive
        Registry hive name (HKLM, HKCU, HKU, HKCR).
    #>
    param([string]$Hive)
    $view = [Microsoft.Win32.RegistryView]::Default
    if ([Environment]::Is64BitOperatingSystem) { $view = [Microsoft.Win32.RegistryView]::Registry64 }
    if ($Hive -eq 'HKLM') { return [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view) }
    if ($Hive -eq 'HKCU') { return [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser, $view) }
    if ($Hive -eq 'HKU') { return [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::Users, $view) }
    if ($Hive -eq 'HKCR') { return [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::ClassesRoot, $view) }
    throw "Unsupported registry hive '$Hive'."
}

# The hives opened so far. A hive is one of the handles Windows keeps for every process (OpenBaseKey opens nothing,
# and closing it does nothing), so one object per hive serves every read of a scan, some 10,000 of them (1.32.0).
$script:PlRegBases = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)

function Open-PlRegKey {
    <#
    .SYNOPSIS
        Opens a registry key for reading or writing, optionally creating it.
    .DESCRIPTION
        Returns @{ Base; Key; Own }. Key is $null when the subkey does not exist (and -Create not given). A path
        written HKLM\... or HKCU\..., as nearly every one is, is taken apart here as Resolve-PlRegPath does it: three
        function calls per read were a tenth of the time of a scan in Windows PowerShell 5.1 (1.32.0).
    .PARAMETER Path
        Registry key path.
    .PARAMETER Writable
        Open the key for writing.
    .PARAMETER Create
        Create the key when it is missing.
    #>
    param([string]$Path, [switch]$Writable, [switch]$Create)
    if ($Path.StartsWith('HKLM\', [StringComparison]::Ordinal)) { $hive = 'HKLM'; $sub = $Path.Substring(5).Trim('\') }
    elseif (-not $script:Pl.TargetUserSid -and $Path.StartsWith('HKCU\', [StringComparison]::Ordinal)) { $hive = 'HKCU'; $sub = $Path.Substring(5).Trim('\') }
    else {
        $r = Resolve-PlRegPath -Path $Path
        $hive = [string]$r.Hive; $sub = [string]$r.SubKey
    }
    $base = $script:PlRegBases[$hive]
    if ($null -eq $base) {
        $base = Open-PlRegBase -Hive $hive
        $script:PlRegBases[$hive] = $base
    }
    if ($sub.Length -eq 0) { return @{ Base = $base; Key = $base; Own = $false } }
    if ($Create -and $hive -eq 'HKU') {
        # 1.29.0: the hive of a person is there only while they are signed in. Palisade never creates one.
        $top = $sub.Split('\')[0]
        $hk = $null
        try { $hk = $base.OpenSubKey($top) } catch { $hk = $null }
        if ($null -eq $hk) { throw ('HKU\{0} is not loaded: the person it belongs to is not signed in now.' -f $top) }
        $hk.Close()
    }
    if ($Create) { $key = $base.CreateSubKey($sub) }
    else { $key = $base.OpenSubKey($sub, [bool]$Writable) }
    return @{ Base = $base; Key = $key; Own = $true }
}

function Close-PlRegKey {
    <#
    .SYNOPSIS
        Closes the key that Open-PlRegKey returned. The hive stays open for the next read.
    .DESCRIPTION
        The functions that read run thousands of times per scan and close the key themselves, in the same way.
    .PARAMETER Handle
        The object Open-PlRegKey returned.
    #>
    param([hashtable]$Handle)
    if ($null -eq $Handle) { return }
    if ($Handle.Own -and $null -ne $Handle.Key) { $Handle.Key.Close() }
}

function ConvertTo-PlRegData {
    <#
    .SYNOPSIS
        Converts a .NET registry value into a JSON-safe value (numbers, strings, string arrays, hex for
        binary).
    .DESCRIPTION
        A .NET registry value -> a JSON-safe value. (No line of the help starts with ".NET": the help parser
        takes it for a keyword it does not know and drops the whole block.)
    .PARAMETER Type
        Registry value type name.
    .PARAMETER Data
        The .NET value read from the registry.
    #>
    param([string]$Type, $Data)
    if ($Type -eq 'Binary' -or $Type -eq 'None' -or $Type -eq 'Unknown') {
        if ($null -eq $Data) { return '' }
        return [Convert]::ToBase64String([byte[]]$Data)
    }
    if ($Type -eq 'MultiString') { return , ([string[]]@($Data)) }
    if ($Type -eq 'DWord') { return [int]$Data }
    if ($Type -eq 'QWord') { return [long]$Data }
    return [string]$Data
}

function ConvertFrom-PlRegData {
    <#
    .SYNOPSIS
        Converts a JSON value back into the .NET object RegistryKey.SetValue expects for a value type.
    .DESCRIPTION
        JSON value -> .NET object for RegistryKey.SetValue. DWORD accepts 0..0xFFFFFFFF and negatives (two's
        complement). REG_BINARY and REG_NONE are bytes, and go out as one byte array: PowerShell takes an array apart
        when a function returns it, and SetValue refuses what is left (an array of objects, one byte, or nothing).
        A type .NET has no name for reads as Unknown; it cannot be written back (Test-PlReversible).
    .PARAMETER Type
        Registry value type name.
    .PARAMETER Data
        JSON value to write.
    #>
    param([string]$Type, $Data)
    if ($Type -eq 'DWord') {
        $n = [long]0
        if ($Data -is [string]) { $n = [long]::Parse($Data, [Globalization.CultureInfo]::InvariantCulture) } else { $n = [long]$Data }
        if ($n -gt [int]::MaxValue -and $n -le 4294967295) { $n = $n - 4294967296 }
        if ($n -lt [int]::MinValue -or $n -gt [int]::MaxValue) { throw "DWORD value out of range: $Data" }
        return [int]$n
    }
    if ($Type -eq 'QWord') { return [long]$Data }
    if ($Type -eq 'MultiString') {
        if ($null -eq $Data) { return , ([string[]]@()) }
        return , ([string[]]@($Data | ForEach-Object { [string]$_ }))
    }
    if ($Type -eq 'Binary' -or $Type -eq 'None') { return , ([byte[]][Convert]::FromBase64String([string]$Data)) }
    if ($Type -eq 'String' -or $Type -eq 'ExpandString') { return [string]$Data }
    throw "Unsupported registry value type '$Type'."
}

function Get-PlRegState {
    <#
    .SYNOPSIS
        Reads one registry value as a state object: Exists, KeyExists, Type and raw Data.
    .DESCRIPTION
        @{ Exists; KeyExists; Type; Data } with raw (unexpanded) data.
    .PARAMETER Path
        Registry key path.
    .PARAMETER Name
        Registry value name.
    #>
    param([string]$Path, [string]$Name)
    $h = Open-PlRegKey -Path $Path
    $key = $h.Key
    try {
        if ($null -eq $key) { return [pscustomobject]@{ Exists = $false; KeyExists = $false; Type = $null; Data = $null } }
        $found = $false
        foreach ($n in $key.GetValueNames()) { if ([string]::Equals($n, $Name, [StringComparison]::OrdinalIgnoreCase)) { $found = $true; break } }
        if (-not $found) { return [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null } }
        $kind = $key.GetValueKind($Name).ToString()
        $raw = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        return [pscustomobject]@{ Exists = $true; KeyExists = $true; Type = $kind; Data = (ConvertTo-PlRegData -Type $kind -Data $raw) }
    }
    finally { if ($h.Own -and $null -ne $key) { $key.Close() } }
}

function Set-PlRegState {
    <#
    .SYNOPSIS
        Writes or deletes one registry value to match a desired state, creating keys as needed.
    .DESCRIPTION
        Desired: @{ Exists = $false } deletes the value; @{ Exists = $true; Type; Data } writes it (creating
        keys).
    .PARAMETER Path
        Registry key path.
    .PARAMETER Name
        Registry value name.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    #>
    param([string]$Path, [string]$Name, $Desired)
    $exists = [bool](Get-PlField $Desired 'Exists' $true)
    if (-not $exists) {
        $h = Open-PlRegKey -Path $Path -Writable
        try {
            if ($null -ne $h.Key) {
                foreach ($n in $h.Key.GetValueNames()) {
                    if ([string]::Equals($n, $Name, [StringComparison]::OrdinalIgnoreCase)) { $h.Key.DeleteValue($n, $false); break }
                }
            }
        }
        finally { Close-PlRegKey -Handle $h }
        return
    }
    $type = [string](Get-PlField $Desired 'Type')
    $value = ConvertFrom-PlRegData -Type $type -Data (Get-PlField $Desired 'Data')
    $kind = [Microsoft.Win32.RegistryValueKind]$type
    $h = Open-PlRegKey -Path $Path -Create
    try { $h.Key.SetValue($Name, $value, $kind) }
    finally { Close-PlRegKey -Handle $h }
}

function Add-PlRegUnread {
    <#
    .SYNOPSIS
        Notes a registry key that is there but could not be read (access denied, for example).
    .DESCRIPTION
        The read helpers below answer such a key as a missing one, which is what their callers expect. The
        note lets the check or the inventory collector that read it say that it was not fully read, instead of
        passing on what a key that denies reading hid (Invoke-PlCheck, Get-PlInventory). A key that does not
        exist is not noted: opening it gives nothing and no error. The last 200 notes are kept, each with its
        number and the reason, and the checks a collector was reading for when it set $script:Pl.ReadFor
        (1.24.1).
    .PARAMETER Path
        Registry key path.
    .PARAMETER ErrorRecord
        The error of the read.
    #>
    param([string]$Path, $ErrorRecord)
    if ($null -eq $script:Pl) { return }
    $script:Pl.RegUnreadCount = 1 + [int]$script:Pl.RegUnreadCount
    $why = 'error'
    if ($null -ne $ErrorRecord) { $why = $ErrorRecord.Exception.GetBaseException().Message }
    $for = [string[]]@(@($script:Pl.ReadFor) | Where-Object { $_ })
    $script:Pl.RegUnread.Add([pscustomobject]@{ N = [int]$script:Pl.RegUnreadCount; Path = $Path; For = $for; Text = ('{0}: {1}' -f $Path, $why) })
    if ($script:Pl.RegUnread.Count -gt 200) { $script:Pl.RegUnread.RemoveAt(0) }
}

function Get-PlRegUnreadSince {
    <#
    .SYNOPSIS
        Returns the keys noted as unreadable since a count taken with $script:Pl.RegUnreadCount, as one text, or
        '' when there are none.
    .DESCRIPTION
        A key that was read twice, its values and then its subkeys, is counted once (1.24.1). With -CheckId, a
        note made while a collector read for other checks only ($script:Pl.ReadFor) is left out. With -Matters,
        only the keys for which that function returns $true; the notes no longer kept (the last 200 are) count
        among them, as their keys cannot be judged. With -Matters and -Aside, only the kept keys for which it
        returns $false.
    .PARAMETER Since
        The count taken before the reads.
    .PARAMETER CheckId
        The check the notes are for.
    .PARAMETER Matters
        Name of a function that takes -Path and says whether a key that could not be read matters to the caller.
    .PARAMETER Aside
        Return the keys that do not matter instead of those that do.
    #>
    param([int]$Since, [string]$CheckId = '', [string]$Matters = '', [switch]$Aside)
    $total = [int]$script:Pl.RegUnreadCount - $Since
    if ($total -le 0) { return '' }
    $keys = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
    $shown = [System.Collections.Generic.List[string]]::new()
    $kept = 0
    foreach ($e in $script:Pl.RegUnread) {
        if ([int]$e.N -le $Since) { continue }
        $kept++
        $path = [string]$e.Path
        $for = @($e.For | Where-Object { $_ })
        if ($CheckId -and $for.Count -gt 0 -and $for -notcontains $CheckId) { continue }
        if ($Matters -and ([bool](& $Matters -Path $path)) -eq [bool]$Aside) { continue }
        if (-not $keys.Add($path)) { continue }
        if ($shown.Count -lt 3) { $shown.Add([string]$e.Text) }
    }
    $n = $keys.Count
    if (-not $Aside) { $n += $total - $kept }
    if ($n -le 0) { return '' }
    $text = ('{0} registry key(s) could not be read' -f $n)
    if ($shown.Count -gt 0) { $text += ', for example ' + ($shown -join '; ') }
    return $text
}

function Get-PlRegValue {
    <#
    .SYNOPSIS
        Reads one registry value with a default, expanding REG_EXPAND_SZ unless -Raw is given.
    .DESCRIPTION
        Convenience read with default. Expands REG_EXPAND_SZ unless -Raw. A text ends at its first NUL, as it does
        for the program that reads the value (1.33.0): what follows was read as part of a path before, and a file of
        that name does not exist.
    .PARAMETER Path
        Registry key path.
    .PARAMETER Name
        Registry value name.
    .PARAMETER Default
        Value returned when the field or value is missing.
    .PARAMETER Raw
        Return REG_EXPAND_SZ data without expanding it.
    #>
    param([string]$Path, [string]$Name, $Default = $null, [switch]$Raw)
    try {
        $h = Open-PlRegKey -Path $Path
        $key = $h.Key
        if ($null -eq $key) { return $Default }
        try {
            $opt = [Microsoft.Win32.RegistryValueOptions]::None
            if ($Raw) { $opt = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames }
            $v = $key.GetValue($Name, $null, $opt)
            if ($null -eq $v) { return $Default }
            if ($v -is [string]) { $nul = $v.IndexOf([char]0); if ($nul -ge 0) { return $v.Substring(0, $nul) } }
            return $v
        }
        finally { if ($h.Own) { $key.Close() } }
    }
    catch { Add-PlRegUnread -Path $Path -ErrorRecord $_; return $Default }
}

function Read-PlRegState {
    <#
    .SYNOPSIS
        Reads one registry value as Get-PlRegState does, and answers a key that denies reading as a missing one, with
        a note (Add-PlRegUnread).
    .DESCRIPTION
        1.32.0. For the parts of the inventory that read many keys: Get-PlRegState throws for a key it may not open,
        which ended the part and lost what the rest of it would have found. Any program can deny reading a key of its
        own user, and a standard user meets such keys when somebody else is signed in.
    .PARAMETER Path
        Registry key path.
    .PARAMETER Name
        Registry value name.
    #>
    param([string]$Path, [string]$Name)
    try { return (Get-PlRegState -Path $Path -Name $Name) }
    catch {
        Add-PlRegUnread -Path $Path -ErrorRecord $_
        return [pscustomobject]@{ Exists = $false; KeyExists = $true; Type = $null; Data = $null }
    }
}

function Get-PlRegSubKeyNames {
    <#
    .SYNOPSIS
        Lists the subkey names of a registry key, or nothing when the key is missing.
    .PARAMETER Path
        Registry key path.
    #>
    param([string]$Path)
    try {
        $h = Open-PlRegKey -Path $Path
        $key = $h.Key
        if ($null -eq $key) { return }
        try { foreach ($n in $key.GetSubKeyNames()) { $n } }
        finally { if ($h.Own) { $key.Close() } }
    }
    catch { Add-PlRegUnread -Path $Path -ErrorRecord $_; return }
}

function Get-PlRegValues {
    <#
    .SYNOPSIS
        Lists every value under a registry key with its type, raw data and expanded data.
    .DESCRIPTION
        Emits @{ Name; Type; Data (raw); Expanded } for every value under a key. Text and DWORD values, most of
        what a key holds, are converted here as ConvertTo-PlRegData converts them, without a call for each: the
        Persistence part reads some 16,000 values, and a call costs about 0.1 ms in Windows PowerShell 5.1.
        A value whose data does not fit its type (a REG_DWORD of three bytes, which any program can write in a key
        of its own user) is listed as Unknown with its bytes, and the values after it are read as always. Before
        1.32.0 it ended the list, so one such value hid every later entry of a Run key.
        With -Names only those values are read, and a value under another name does not make the key count as not
        fully read (1.32.0): a startup location is one value in a key that can hold twenty others, as the key of a
        service does.
        A text ends at its first NUL, as in Get-PlRegValue. A value whose name has a NUL in it cannot be read by its
        name: the key then counts as not fully read, and the values after it are listed (1.33.0). Before, such a
        name ended the list, or showed the data of the default value under it.
    .PARAMETER Path
        Registry key path.
    .PARAMETER Names
        Names of the values to read, compared as -contains compares them; every value when it is not given.
    #>
    param([string]$Path, [string[]]$Names)
    $all = -not $PSBoundParameters.ContainsKey('Names')
    try {
        $h = Open-PlRegKey -Path $Path
        $key = $h.Key
        if ($null -eq $key) { return }
        try {
            foreach ($n in $key.GetValueNames()) {
                if (-not $all -and $Names -notcontains $n) { continue }
                # Windows PowerShell 5.1 reads the name up to its NUL, and then finds no value of that name.
                $kind = $null
                if ($n.IndexOf([char]0) -lt 0) { try { $kind = $key.GetValueKind($n).ToString() } catch { $kind = $null } }
                if ($null -eq $kind) {
                    Add-PlRegUnread -Path $Path -ErrorRecord ([pscustomobject]@{ Exception = [System.IO.IOException]::new('it holds a value that Windows lists and cannot read by its name; a name with a NUL in it is hidden from regedit') })
                    continue
                }
                $raw = $key.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                # Windows expands the data of a REG_EXPAND_SZ value only.
                $exp = $raw
                if ($kind -eq 'ExpandString') { $exp = $key.GetValue($n, $null) }
                if ($kind -eq 'String' -or $kind -eq 'ExpandString') {
                    $data = [string]$raw
                    $nul = $data.IndexOf([char]0)
                    if ($nul -ge 0) {
                        $data = $data.Substring(0, $nul)
                        $exp = $data
                        if ($kind -eq 'ExpandString') { $exp = [Environment]::ExpandEnvironmentVariables($data) }
                    }
                }
                elseif ($kind -eq 'DWord' -and $raw -is [int]) { $data = $raw }
                else {
                    try { $data = ConvertTo-PlRegData -Type $kind -Data $raw }
                    catch {
                        # The key counts as not fully read, so a check that found nothing in it does not pass.
                        Add-PlRegUnread -Path $Path -ErrorRecord $_
                        $kind = 'Unknown'
                        if ($raw -is [byte[]]) { $data = [Convert]::ToBase64String($raw) } else { $data = [string]$raw }
                        $exp = $data
                    }
                }
                [pscustomobject]@{ Name = $n; Type = $kind; Data = $data; Expanded = $exp }
            }
        }
        finally { if ($h.Own) { $key.Close() } }
    }
    catch { Add-PlRegUnread -Path $Path -ErrorRecord $_; return }
}

function Test-PlRegKey {
    <#
    .SYNOPSIS
        Returns $true when a registry key exists.
    .PARAMETER Path
        Registry key path.
    #>
    param([string]$Path)
    try {
        $h = Open-PlRegKey -Path $Path
        $key = $h.Key
        try { return ($null -ne $key) }
        finally { if ($h.Own -and $null -ne $key) { $key.Close() } }
    }
    catch { Add-PlRegUnread -Path $Path -ErrorRecord $_; return $false }
}

function Format-PlRegState {
    <#
    .SYNOPSIS
        Formats a registry state for display, hiding the data of sensitive values.
    .PARAMETER State
        Registry state from Get-PlRegState.
    .PARAMETER Sensitive
        Hide the data, for values such as passwords.
    #>
    param($State, [switch]$Sensitive)
    if ($null -eq $State -or -not [bool]$State.Exists) { return '(not set)' }
    if ($Sensitive) { return '(set - value hidden)' }
    $type = [string]$State.Type
    $data = Get-PlField $State 'Data'
    # A sensitive value as the journal holds it: [long] would throw, and the restore plan then dropped the row
    # that says why it cannot be applied (R-37).
    if ($data -is [string] -and $data -eq '<redacted>') { return '(set - value hidden)' }
    if ($type -eq 'DWord') {
        $u = [long]$data; if ($u -lt 0) { $u += 4294967296 }
        return ('REG_DWORD {0} (0x{1:X})' -f $u, $u)
    }
    if ($type -eq 'QWord') { return ('REG_QWORD {0}' -f $data) }
    if ($type -eq 'MultiString') { return ('REG_MULTI_SZ [' + ((@($data) | ForEach-Object { '"' + $_ + '"' }) -join ', ') + ']') }
    if ($type -eq 'Binary') { $len = 0; try { $len = ([Convert]::FromBase64String([string]$data)).Length } catch { }; return ('REG_BINARY ({0} bytes)' -f $len) }
    if ($type -eq 'ExpandString') { return ('REG_EXPAND_SZ "' + $data + '"') }
    # The bytes of these two are kept as base64. Shown as REG_SZ they looked like a text value.
    if ($type -eq 'None') { return ('REG_NONE (base64 "' + $data + '")') }
    if ($type -eq 'Unknown') { return ('unknown registry type (base64 "' + $data + '")') }
    return ('REG_SZ "' + $data + '"')
}
#endregion
