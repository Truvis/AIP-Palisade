#region ---------------------------------------------------------------- Profiles
# A profile is a JSON file (format palisade.profile/1) that picks catalog checks and the mode to apply
# each one in. Profiles are data only: every entry must name a check in the catalog, so a profile file
# cannot make Palisade write anything the catalog does not describe, and every change still goes through
# the same review, apply, verify and journal path as a manual change.
#
#   {
#     "format": "palisade.profile/1",
#     "name": "Home PC",
#     "description": "What it is for, in one or two sentences.",
#     "caution": "Optional warning shown before the plan is built.",
#     "basedOn": ["Essential"],                       catalog tags: Essential, Strict, Baseline
#     "checks": ["ASR-USB", {"id": "FW-PUBLICSHIELD", "mode": "Recommended"}],
#     "exclude": ["PLAT-VDB"]                           left exactly as they are
#   }
#
# Resolution: every check tagged with a basedOn tag (Recommended), then the checks list (its mode wins),
# then exclude removes checks. The result is in catalog order. The shipped profiles are embedded in the
# script; *.json files in the profiles folder next to the script and in the data folder's Profiles
# folder are loaded too.

$script:PlProfileFormat = 'palisade.profile/1'
$script:PlProfileTags = @('Essential', 'Strict', 'Baseline')
$script:PlProfileModes = @('Recommended', 'Default', 'Off')
$script:PlProfileFields = @('format', 'name', 'description', 'caution', 'basedOn', 'checks', 'exclude')

function Get-PlJsonFieldNames {
    <#
    .SYNOPSIS
        Returns the field names of a parsed JSON object (or hashtable) with their original case.
    .PARAMETER Object
        Parsed JSON object or hashtable.
    #>
    param($Object)
    if ($Object -is [System.Collections.IDictionary]) { return @($Object.Keys | ForEach-Object { [string]$_ }) }
    return @($Object.PSObject.Properties | ForEach-Object { [string]$_.Name })
}

function Get-PlJsonArray {
    <#
    .SYNOPSIS
        Returns a parsed JSON value as an array without flattening nested arrays: nothing for $null, one
        element for a single value.
    .DESCRIPTION
        Get-PlList writes elements to the pipeline, which unrolls a nested array ([["Strict"]] would read as
        "Strict"); the profile validator must see the nesting to reject it.
    .PARAMETER Value
        Parsed JSON value.
    #>
    param($Value)
    if ($null -eq $Value) { return , ([object[]]@()) }
    if ($Value -is [array]) { return , ([object[]]$Value) }
    return , ([object[]]@(, $Value))
}

function Test-PlJsonObject {
    <#
    .SYNOPSIS
        Returns $true when a parsed JSON value is an object (not a string, number, array or $null).
    .PARAMETER Value
        Parsed JSON value.
    #>
    param($Value)
    return ($Value -is [System.Management.Automation.PSCustomObject] -or $Value -is [System.Collections.IDictionary])
}

function Test-PlCheckChangeable {
    <#
    .SYNOPSIS
        Returns $true when Palisade can change at least one setting of a check (it is not read-only).
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    #>
    param($Check)
    if ([string](Get-PlField $Check 'targetsFn' '')) { return $true }
    foreach ($t in @(Get-PlList (Get-PlField $Check 'targets'))) { if (-not [bool](Get-PlField $t 'readonly' $false)) { return $true } }
    return $false
}

function Test-PlCheckSupportsMode {
    <#
    .SYNOPSIS
        Returns $true when a check has a defined state for a mode (Recommended, Default or Off).
    .DESCRIPTION
        Pure: looks only at the catalog. Checks whose targets depend on the machine (targetsFn) support
        Recommended and Default.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Mode
        Recommended, Default or Off.
    #>
    param($Check, [string]$Mode)
    if (-not (Test-PlCheckChangeable -Check $Check)) { return $false }
    if ([string](Get-PlField $Check 'targetsFn' '')) { return ($Mode -ne 'Off') }
    foreach ($t in @(Get-PlList (Get-PlField $Check 'targets'))) {
        if ([bool](Get-PlField $t 'readonly' $false)) { continue }
        if ($null -ne (Get-PlDesiredState -Target $t -Mode $Mode)) { return $true }
    }
    return $false
}

function Test-PlProfileData {
    <#
    .SYNOPSIS
        Validates a parsed profile against the palisade.profile/1 format and the catalog; returns the errors.
    .DESCRIPTION
        Strict on purpose: unknown fields, unknown tags, unknown or read-only check ids, modes a check does
        not support and duplicates are all errors, so a typo never silently changes what a profile applies.
    .PARAMETER Data
        Parsed profile JSON.
    #>
    param($Data)
    $errs = New-Object System.Collections.Generic.List[string]
    if (-not (Test-PlJsonObject $Data)) { $errs.Add('The profile is not a JSON object.'); return $errs.ToArray() }
    foreach ($n in @(Get-PlJsonFieldNames $Data)) { if ($script:PlProfileFields -cnotcontains $n) { $errs.Add("Unknown field '$n'.") } }
    # Get-PlJsonField, not Get-PlField: the pipeline would unroll ["T"] to "T" and [null] to nothing.
    $fmt = Get-PlJsonField $Data 'format'
    if ($fmt -isnot [string] -or $fmt -cne $script:PlProfileFormat) { $errs.Add("format must be '$($script:PlProfileFormat)'.") }
    $name = Get-PlJsonField $Data 'name'
    if ($name -isnot [string] -or $name.Trim().Length -eq 0 -or $name.Length -gt 60) { $errs.Add('name must be text of 1 to 60 characters.') }
    foreach ($f in @('description', 'caution')) {
        $v = Get-PlJsonField $Data $f
        if ($null -ne $v -and ($v -isnot [string] -or $v.Length -gt 600)) { $errs.Add("$f must be text of at most 600 characters.") }
    }
    if ([string](Get-PlField $Data 'description' '') -eq '') { $errs.Add('description is required.') }
    $tags = Get-PlJsonArray (Get-PlJsonField $Data 'basedOn')
    foreach ($tg in $tags) { if ($tg -isnot [string] -or $script:PlProfileTags -cnotcontains $tg) { $errs.Add("basedOn: '$tg' is not one of $($script:PlProfileTags -join ', ').") } }
    $seen = (New-PlMap)
    $entries = Get-PlJsonArray (Get-PlJsonField $Data 'checks')
    foreach ($e in $entries) {
        $id = $null; $mode = 'Recommended'
        if ($e -is [string]) { $id = $e }
        elseif (Test-PlJsonObject $e) {
            foreach ($n in @(Get-PlJsonFieldNames $e)) { if (@('id', 'mode') -cnotcontains $n) { $errs.Add("checks: unknown field '$n'.") } }
            $id = Get-PlJsonField $e 'id'
            $m = Get-PlJsonField $e 'mode'
            if ($null -ne $m) { $mode = $m }
        }
        if ($id -isnot [string] -or $id.Length -eq 0) { $errs.Add('checks: every entry needs a check id.'); continue }
        if ($mode -isnot [string] -or $script:PlProfileModes -cnotcontains $mode) { $errs.Add("$($id): mode '$mode' is not one of $($script:PlProfileModes -join ', ')."); continue }
        $chk = Get-PlCheckById $id
        if ($null -eq $chk) { $errs.Add("$($id): no such check in this version of Palisade."); continue }
        if ($seen.ContainsKey([string]$chk.id)) { $errs.Add("$($id): listed more than once."); continue }
        $seen[[string]$chk.id] = $true
        if (-not (Test-PlCheckChangeable -Check $chk)) { $errs.Add("$($id): read-only check, nothing to apply.") }
        elseif (-not (Test-PlCheckSupportsMode -Check $chk -Mode $mode)) { $errs.Add("$($id): has no $mode state.") }
    }
    $xseen = (New-PlMap)
    foreach ($x in (Get-PlJsonArray (Get-PlJsonField $Data 'exclude'))) {
        if ($x -isnot [string]) { $errs.Add('exclude: entries must be check ids.'); continue }
        $chk = Get-PlCheckById $x
        if ($null -eq $chk) { $errs.Add("exclude: $($x): no such check in this version of Palisade."); continue }
        if ($xseen.ContainsKey([string]$chk.id)) { $errs.Add("exclude: $($x): listed more than once."); continue }
        $xseen[[string]$chk.id] = $true
        if ($seen.ContainsKey([string]$chk.id)) { $errs.Add("$($x): both in checks and in exclude.") }
    }
    if ($errs.Count -eq 0 -and $tags.Count -eq 0 -and $entries.Count -eq 0) { $errs.Add('The profile selects nothing: give basedOn or checks.') }
    return $errs.ToArray()
}

function Resolve-PlProfileChecks {
    <#
    .SYNOPSIS
        Turns a valid profile into its ordered list of checks and modes.
    .DESCRIPTION
        basedOn tags first (Recommended), then the checks list (its mode wins), then exclude; the result is
        in catalog order. Pure: reads only the catalog.
    .PARAMETER Data
        Parsed profile JSON that passed Test-PlProfileData.
    #>
    param($Data)
    $tags = @(Get-PlList (Get-PlField $Data 'basedOn'))
    $sel = (New-PlMap)
    foreach ($c in @((Get-PlCatalog).checks)) {
        $cp = @(Get-PlList (Get-PlField $c 'profiles'))
        foreach ($tg in $tags) { if ($cp -ccontains $tg) { $sel[[string]$c.id] = 'Recommended'; break } }
    }
    foreach ($e in @(Get-PlList (Get-PlField $Data 'checks'))) {
        if ($e -is [string]) { $id = $e; $mode = 'Recommended' }
        else {
            $id = [string](Get-PlField $e 'id')
            # "mode": null is the default mode, as Test-PlProfileData reads it, not an empty one.
            $mode = [string](Get-PlField $e 'mode')
            if (-not $mode) { $mode = 'Recommended' }
        }
        $chk = Get-PlCheckById $id
        if ($null -ne $chk) { $sel[[string]$chk.id] = $mode }
    }
    foreach ($x in @(Get-PlList (Get-PlField $Data 'exclude'))) {
        $chk = Get-PlCheckById ([string]$x)
        if ($null -ne $chk) { $sel.Remove([string]$chk.id) }
    }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($c in @((Get-PlCatalog).checks)) {
        $id = [string]$c.id
        if ($sel.ContainsKey($id)) { $out.Add([pscustomobject]@{ Id = $id; Mode = [string]$sel[$id] }) }
    }
    return $out.ToArray()
}

function ConvertTo-PlProfileRecord {
    <#
    .SYNOPSIS
        Validates parsed profile data and returns the record the GUI and command line use.
    .DESCRIPTION
        The record carries Id, Name, Description, Caution, Source ('Built-in' or the file path), the resolved
        Checks and any Errors. A record with errors is listed but cannot be planned.
    .PARAMETER Data
        Parsed profile JSON, or $null when the file could not be parsed.
    .PARAMETER Id
        Short id: the file name without .json.
    .PARAMETER Source
        'Built-in' or the full path of the file.
    .PARAMETER ParseError
        Why the file could not be read or parsed, if it could not.
    #>
    param($Data, [string]$Id, [string]$Source, [string]$ParseError = '')
    $errs = @()
    if ($ParseError) { $errs = @($ParseError) } else { $errs = @(Test-PlProfileData -Data $Data) }
    $rec = [pscustomobject]@{
        Id = $Id; Name = $Id; Description = ''; Caution = ''; Source = $Source; BuiltIn = ($Source -eq 'Built-in')
        Checks = @(); CheckCount = 0; Errors = $errs; Valid = ($errs.Count -eq 0); Data = $Data
    }
    if (Test-PlJsonObject $Data) {
        $n = Get-PlField $Data 'name'
        if ($n -is [string] -and $n.Trim()) { $rec.Name = $n.Trim() }
        $rec.Description = [string](Get-PlField $Data 'description' '')
        $rec.Caution = [string](Get-PlField $Data 'caution' '')
    }
    if ($rec.Valid) {
        $rec.Checks = @(Resolve-PlProfileChecks -Data $Data)
        $rec.CheckCount = $rec.Checks.Count
    }
    return $rec
}

function Read-PlProfileFile {
    <#
    .SYNOPSIS
        Reads one profile file and returns its record (invalid files return a record with Errors).
    .PARAMETER Path
        Path of the .json profile file.
    .PARAMETER Known
        The built-in profiles as compact JSON (Get-PlProfiles). A file with exactly that content gives no record:
        it is valid, as they are, and checking each of the nine shipped examples again took 2 s of -ListProfiles
        in Windows PowerShell 5.1 (1.35.0, R-518).
    #>
    param([string]$Path, $Known)
    $full = $Path
    try { $full = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath } catch { }
    $id = [System.IO.Path]::GetFileNameWithoutExtension($full)
    try {
        $fi = Get-Item -LiteralPath $full -ErrorAction Stop
        if ($fi.Length -gt 1048576) { return (ConvertTo-PlProfileRecord -Data $null -Id $id -Source $full -ParseError 'The file is larger than 1 MB.') }
        $text = [System.IO.File]::ReadAllText($fi.FullName)
    }
    catch { return (ConvertTo-PlProfileRecord -Data $null -Id $id -Source $full -ParseError ('Cannot read the file: ' + $_.Exception.Message)) }
    try { $data = ConvertFrom-PlJson -Json $text }
    catch { return (ConvertTo-PlProfileRecord -Data $null -Id $id -Source $full -ParseError ('Not valid JSON: ' + $_.Exception.Message)) }
    if ($null -ne $Known -and $Known.ContainsKey((ConvertTo-PlJson -InputObject $data -Compress))) { return }
    return (ConvertTo-PlProfileRecord -Data $data -Id $id -Source $full)
}

function Get-PlBuiltinProfiles {
    <#
    .SYNOPSIS
        Returns the records of the profiles shipped inside the script (parsed once per process).
    #>
    if ($null -eq $script:PlStatic['Profiles']) {
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($p in (ConvertFrom-PlJson -Json $script:PlProfilesJson)) { $list.Add((ConvertTo-PlProfileRecord -Data $p.profile -Id ([string]$p.id) -Source 'Built-in')) }
        $script:PlStatic['Profiles'] = $list.ToArray()
    }
    return $script:PlStatic['Profiles']
}

function Get-PlProfileFolders {
    <#
    .SYNOPSIS
        Returns the folders searched for profile files: the profiles folder next to the script, then the
        Profiles folder in the data folder.
    #>
    $dirs = New-Object System.Collections.Generic.List[string]
    if ($script:PlScriptPath) { $dirs.Add((Join-Path (Split-Path -Parent $script:PlScriptPath) 'profiles')) }
    if ($script:Pl.DataDir) { $dirs.Add((Join-Path $script:Pl.DataDir 'Profiles')) }
    return $dirs.ToArray()
}

function Get-PlProfiles {
    <#
    .SYNOPSIS
        Lists every profile: the built-in ones, then *.json files in the profile folders.
    .DESCRIPTION
        A file whose content is identical to a built-in profile (the shipped examples next to the script) is
        not listed twice. Invalid files are listed with their errors so they can be fixed.
    #>
    $out = New-Object System.Collections.Generic.List[object]
    $builtin = @(Get-PlBuiltinProfiles)
    foreach ($b in $builtin) { $out.Add($b) }
    # The canonical text of the built-in profiles never changes within a process; build it once.
    if ($null -eq $script:PlStatic['ProfileTexts']) {
        $t = (New-PlMap)
        # As they are, and in the one spelling a profile is saved in: a copy of an example that was saved again in
        # Palisade has its fields in another order, and is no other profile.
        $raw = (New-PlMap)
        foreach ($b in $builtin) { $t[(ConvertTo-PlProfileJson -Data $b.Data)] = $true; $raw[(ConvertTo-PlJson -InputObject $b.Data -Compress)] = $true }
        $script:PlStatic['ProfileRaw'] = $raw
        $script:PlStatic['ProfileTexts'] = $t
    }
    $known = $script:PlStatic['ProfileTexts']
    foreach ($dir in @(Get-PlProfileFolders)) {
        if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter '*.json' -File -ErrorAction SilentlyContinue | Sort-Object -Property Name)) {
            $rec = Read-PlProfileFile -Path $f.FullName -Known $script:PlStatic['ProfileRaw']
            if ($null -eq $rec) { continue }
            if ($rec.Valid -and $known.ContainsKey((ConvertTo-PlProfileJson -Data $rec.Data))) { continue }
            $out.Add($rec)
        }
    }
    return $out.ToArray()
}

function Find-PlProfile {
    <#
    .SYNOPSIS
        Finds a profile by file path, id or name (case-insensitive). An id that fits one profile wins; then a
        name. A name or id that fits several profiles (a changed copy of a built-in next to the script, say) is
        an error that lists their sources, so a file never silently stands in for a built-in profile or the
        other way round.
    .PARAMETER Name
        A path to a .json file, or the id or name of a listed profile.
    #>
    param([string]$Name)
    if (-not $Name) { throw 'Give a profile name, id or file path.' }
    if ($Name -match '[\\/]' -or $Name -like '*.json') {
        if (-not (Test-Path -LiteralPath $Name -PathType Leaf)) { throw "Profile file not found: $Name" }
        return (Read-PlProfileFile -Path $Name)
    }
    $all = @(Get-PlProfiles)
    foreach ($field in @('Id', 'Name')) {
        $hits = @($all | Where-Object { [string]::Equals([string]$_.$field, $Name, [StringComparison]::OrdinalIgnoreCase) })
        if ($hits.Count -eq 1) { return $hits[0] }
        if ($hits.Count -gt 1) {
            throw ("'{0}' fits {1} profiles: {2}. Give the path of the file you mean, or rename one of them." -f $Name, $hits.Count, ((@($hits | ForEach-Object { '{0} ({1})' -f $_.Name, $_.Source })) -join '; '))
        }
    }
    throw ("No profile named '{0}'. Known profiles: {1}" -f $Name, ((@($all | ForEach-Object { $_.Id }) | Select-Object -Unique) -join ', '))
}

function ConvertTo-PlProfileJson {
    <#
    .SYNOPSIS
        Serializes profile data as indented JSON in a fixed field order (used to save and to compare).
    .PARAMETER Data
        Profile data (parsed JSON or an ordered hashtable).
    #>
    param($Data)
    $o = [ordered]@{ format = $script:PlProfileFormat; name = [string](Get-PlField $Data 'name' '') }
    $o['description'] = [string](Get-PlField $Data 'description' '')
    $c = [string](Get-PlField $Data 'caution' '')
    if ($c) { $o['caution'] = $c }
    $tags = @(Get-PlList (Get-PlField $Data 'basedOn') | ForEach-Object { [string]$_ })
    if ($tags.Count -gt 0) { $o['basedOn'] = $tags }
    $checks = New-Object System.Collections.Generic.List[object]
    foreach ($e in @(Get-PlList (Get-PlField $Data 'checks'))) {
        if ($e -is [string]) { $checks.Add($e); continue }
        $m = [string](Get-PlField $e 'mode' 'Recommended')
        if (-not $m -or $m -eq 'Recommended') { $checks.Add([string](Get-PlField $e 'id')) }
        else { $checks.Add([ordered]@{ id = [string](Get-PlField $e 'id'); mode = $m }) }
    }
    if ($checks.Count -gt 0) { $o['checks'] = $checks.ToArray() }
    $ex = @(Get-PlList (Get-PlField $Data 'exclude') | ForEach-Object { [string]$_ })
    if ($ex.Count -gt 0) { $o['exclude'] = $ex }
    return (ConvertTo-PlJson -InputObject $o)
}

function New-PlProfileData {
    <#
    .SYNOPSIS
        Builds profile data from a list of check ids (the "Save selection as profile" action).
    .PARAMETER Name
        Profile name.
    .PARAMETER Description
        What the profile is for.
    .PARAMETER CheckIds
        Ids of the checks to include.
    .PARAMETER Mode
        Mode every listed check is applied in.
    #>
    param([string]$Name, [string]$Description, [string[]]$CheckIds, [ValidateSet('Recommended', 'Default', 'Off')][string]$Mode = 'Recommended')
    $checks = New-Object System.Collections.Generic.List[object]
    # A check is listed once, as the catalog spells it: ids are matched without regard to case, so NET-LLMNR and
    # net-llmnr are one check, and a profile that lists a check twice is refused.
    $listed = (New-PlMap)
    foreach ($id in (Get-PlUniqueStrings $CheckIds)) {
        $chk = Get-PlCheckById $id
        $cid = [string]$id; if ($null -ne $chk) { $cid = [string]$chk.id }
        if ($listed.ContainsKey($cid)) { continue }
        $listed[$cid] = $true
        if ($Mode -eq 'Recommended') { $checks.Add($cid) } else { $checks.Add([ordered]@{ id = $cid; mode = $Mode }) }
    }
    return [ordered]@{ format = $script:PlProfileFormat; name = $Name; description = $Description; checks = $checks.ToArray() }
}

function Save-PlProfile {
    <#
    .SYNOPSIS
        Validates profile data and writes it as a UTF-8 JSON file; returns the saved record.
    .PARAMETER Data
        Profile data, for example from New-PlProfileData.
    .PARAMETER Path
        Where to write the .json file.
    #>
    param($Data, [string]$Path)
    $text = ConvertTo-PlProfileJson -Data $Data
    $check = ConvertTo-PlProfileRecord -Data (ConvertFrom-PlJson -Json $text) -Id ([System.IO.Path]::GetFileNameWithoutExtension($Path)) -Source $Path
    if (-not $check.Valid) { throw ('The profile is not valid: ' + ($check.Errors -join ' ')) }
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [System.IO.File]::WriteAllText($Path, ($text -replace "`r?`n", "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
    return (Read-PlProfileFile -Path $Path)
}

function New-PlProfilePlan {
    <#
    .SYNOPSIS
        Plans every change of a profile: a profile record, or the name, id or path of one.
    .DESCRIPTION
        Groups the resolved checks by mode and plans each group; a setting that two checks share is planned
        once (Recommended first, then Off, then Default). The precedence also holds when the earlier check
        already passes and so plans nothing: a later mode never reverts a setting an earlier one owns. The
        plan source is "Profile: <name>". In a profile that is not one of the built-in ones, a row in Off or
        Default mode that lowers protection starts unticked: a profile file can come from anybody.
    .PARAMETER Profile
        A profile record (Get-PlProfiles, Read-PlProfileFile) or a name, id or path for Find-PlProfile.
    #>
    param($Profile)
    $rec = $Profile
    if ($Profile -is [string]) { $rec = Find-PlProfile -Name $Profile }
    if (-not [bool](Get-PlField $rec 'Valid' $false)) { throw ("Profile '{0}' is not valid: {1}" -f [string](Get-PlField $rec 'Name'), (@(Get-PlList (Get-PlField $rec 'Errors')) -join ' ')) }
    $source = 'Profile: ' + [string]$rec.Name
    $items = New-Object System.Collections.Generic.List[object]
    $owned = (New-PlMap)
    $foreign = -not [bool](Get-PlField $rec 'BuiltIn' $false)
    foreach ($mode in @('Recommended', 'Off', 'Default')) {
        $ids = @(@(Get-PlList $rec.Checks) | Where-Object { [string]$_.Mode -eq $mode } | ForEach-Object { [string]$_.Id })
        if ($ids.Count -eq 0) { continue }
        $seen = (New-PlMap)
        foreach ($it in @(New-PlPlan -CheckIds $ids -Mode $mode -Source $source -Considered $seen -FromFile:$foreign)) {
            if ($owned.ContainsKey([string]$it.Key)) { continue }
            $items.Add($it)
        }
        foreach ($k in @($seen.Keys)) { $owned[$k] = $true }
    }
    return $items.ToArray()
}

function Get-PlProfileStatus {
    <#
    .SYNOPSIS
        Counts, from the last scan, how many checks of a profile do not pass yet (for the profile list).
    .DESCRIPTION
        Pure: uses scan results already in memory, so the list does not read the system. Checks in Default
        or Off mode cannot be judged from scan results and are counted separately.
    .PARAMETER Profile
        A profile record.
    .PARAMETER Results
        Scan results (Id and Status), or nothing before the first scan.
    #>
    param($Profile, [object[]]$Results)
    $status = (New-PlMap)
    foreach ($r in @($Results)) { if ($null -ne $r) { $status[[string]$r.Id] = [string]$r.Status } }
    $notPassing = 0; $otherMode = 0; $na = 0
    foreach ($c in @(Get-PlList (Get-PlField $Profile 'Checks'))) {
        if ([string]$c.Mode -ne 'Recommended') { $otherMode++; continue }
        $s = $status[[string]$c.Id]
        if ($s -in @('Fail', 'Warn')) { $notPassing++ }
        elseif ($s -eq 'N/A') { $na++ }
    }
    return [pscustomobject]@{ NotPassing = $notPassing; OtherMode = $otherMode; NotApplicable = $na; Scanned = ($status.Count -gt 0) }
}
#endregion
