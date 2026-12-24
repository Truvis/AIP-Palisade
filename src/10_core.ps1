#region ---------------------------------------------------------------- Core state & helpers
# Engine state and the small helpers everything else uses: null-safe field access, regex and JSON
# wrappers that behave the same in PowerShell 5.1 and 7, logging, the data folder and its ACL, and the
# OS facts (build, edition, release lifecycle) that decide which checks apply.

function New-PlMap {
    <#
    .SYNOPSIS
        Returns an empty hashtable whose keys are compared character by character, without regard to case.
    .DESCRIPTION
        A hashtable written as @{} compares its keys by the rules of a language in Windows PowerShell 5.1, and by
        those of the language the process started in: two names that differ only in a character without weight
        (a soft hyphen, a zero-width space) are one key, and in Turkish I and i are not the same letter. A map
        that is filled with names from the system (services, registry values, files) would then keep one of two
        such entries and never list the other. PowerShell 7 already compares the way this map does.
    #>
    # ::new(), not New-Object: 0.08 ms against 0.5 ms in Windows PowerShell 5.1, and a scan makes thousands (1.32.0).
    return [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
}

function New-PlOrderedMap {
    <#
    .SYNOPSIS
        Returns an empty ordered dictionary whose keys are compared character by character, without regard to
        case (see New-PlMap); the counterpart of [ordered]@{}.
    #>
    return [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::OrdinalIgnoreCase)
}

function Set-PlSafeCulture {
    <#
    .SYNOPSIS
        Switches this thread to the invariant culture where the current one would break matching without regard
        to case; returns the name of the culture it replaced, or an empty text.
    .DESCRIPTION
        A pattern that ignores case follows the casing rules of the current culture, and in Turkish and
        Azerbaijani the capital of i is not I: there 'WINLOGON' does not match 'winlogon', a value called API_KEY
        is not taken for a secret, and a process called WSCRIPT.EXE is not taken for a script host. In those two
        languages, and only there, this thread compares and formats by the invariant culture from here on.
        The rule patterns are not affected either way: Get-PlRegex builds them culture-invariant.
        1.32.0: where the calendar of the culture is not the Gregorian one (Thai, Persian, Arabic in Saudi Arabia),
        dates are written as in the invariant culture. File names, reports and the log would otherwise say 2569 or
        1405 for 2026. Matching, numbers and the name of the culture stay, and nothing is returned for this.
    #>
    try {
        $cur = [System.Globalization.CultureInfo]::CurrentCulture
        $lang = [string]$cur.TwoLetterISOLanguageName
        if ([string]::Equals($lang, 'tr', [StringComparison]::Ordinal) -or [string]::Equals($lang, 'az', [StringComparison]::Ordinal)) {
            [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::InvariantCulture
            return [string]$cur.Name
        }
        if ($cur.DateTimeFormat.Calendar -isnot [System.Globalization.GregorianCalendar]) {
            $own = [System.Globalization.CultureInfo]$cur.Clone()
            $own.DateTimeFormat = [System.Globalization.DateTimeFormatInfo][System.Globalization.DateTimeFormatInfo]::InvariantInfo.Clone()
            [System.Threading.Thread]::CurrentThread.CurrentCulture = $own
        }
    }
    catch { return '' }
    return ''
}

function Initialize-PlState {
    <#
    .SYNOPSIS
        Creates the engine state ($script:Pl) for this runspace: paths, OS facts, caches and the parsed
        catalog.
    .DESCRIPTION
        Creates the engine state. Safe to call in the GUI runspace, worker runspaces and headless mode.
    .PARAMETER Shared
        Data-only state from the GUI runspace (Get-PlSharedState), or $null.
    .PARAMETER Sync
        The synchronized message queue of the GUI, or $null in headless mode.
    .PARAMETER NoModules
        Leaves out the Windows modules PowerShell 7 loads at the start (Import-PlNativeModule): for the modes that
        read nothing from Windows. Loading them took 3 of the 6.6 s of -ListToggles (1.35.0, R-520). A cmdlet that is
        used all the same is still loaded by PowerShell itself.
    #>
    [CmdletBinding()]
    param(
        [hashtable]$Shared,
        [hashtable]$Sync,
        [switch]$NoModules
    )
    $isWin = ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT)
    [void](Set-PlSafeCulture)
    $script:Pl = @{
        Version       = $script:PlVersion
        IsWindows     = $isWin
        IsAdmin       = $false
        Os            = $null
        DataDir       = $null
        TempDir       = $null
        ReportDir     = $null
        LogDir        = $null
        LogPath       = $null
        JournalPath   = $null
        SessionId     = [guid]::NewGuid().ToString()
        TargetUserSid = $null
        Sync          = $Sync
        Cache         = (New-PlMap)
        SigCache      = (New-PlMap)
        Catalog       = $null
        Rules         = $null
        # Patterns are told apart by case: \s and \S are two patterns, and until 1.32.0 the second got the regex of the first.
        RegexCache    = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
        RegexTimeouts = 0
        RegUnreadCount = 0
        RegUnread     = ([System.Collections.Generic.List[object]]::new())
        ReadFor       = $null
        SlowMatchMs   = 0
        InvErrors     = (New-PlMap)
        InvNotes      = (New-PlMap)
        InvNeedsAdmin = (New-PlMap)
        SnapshotUnread = (New-PlMap)
        StartupNotes  = ([System.Collections.Generic.List[string]]::new())
        Utf8NoBom     = (New-Object System.Text.UTF8Encoding($false))
    }
    if ($isWin) { $script:Pl.IsAdmin = Test-PlAdmin }
    # Windows PowerShell 5.1: the System.Array type data makes ConvertTo-Json emit {"value":[...],"Count":n}
    # for wrapped arrays, which would corrupt journal entries. Removing it is session-local, so it is done under
    # -WhatIf too: otherwise -WhatIf only prints "What if: ... Remove TypeData" and the type data stays.
    if ([string]$PSVersionTable.PSEdition -ne 'Core') { Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue -WhatIf:$false -Confirm:$false }
    if ($null -ne $Sync -and $Sync.ContainsKey('SigCache')) { $script:Pl.SigCache = $Sync['SigCache'] }
    if ($null -ne $Shared) {
        foreach ($k in @('DataDir', 'TempDir', 'ReportDir', 'LogDir', 'LogPath', 'JournalPath', 'SessionId', 'TargetUserSid')) {
            if ($Shared.ContainsKey($k)) { $script:Pl[$k] = $Shared[$k] }
        }
    }
    # After the log path of a background runspace is known; the first runspace logs the notes later.
    if ($isWin -and -not $NoModules) { Import-PlNativeModule }
}

# The Windows modules Palisade reads that PowerShell 7 would otherwise load through its Windows PowerShell
# compatibility layer: ConfigDefender declares no edition on Windows 10 22H2, and on releases before 1809 the
# others do not declare Core either. Through the layer each one starts a hidden powershell.exe, writes proxy
# modules under %TEMP% and returns deserialized objects: NetSecurity's firewall values came back as numbers
# (Enabled 1, DefaultInboundAction 4) and were misread. All of them are CDXML modules over CIM, which
# PowerShell 7 runs itself with -SkipEditionCheck (tested on 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1).
# Binary modules (ProcessMitigations, BitsTransfer, Dism) are not in the list: they are .NET Framework code.
# The oldest PowerShell 7 Microsoft still supports: 7.6 LTS, to November 2028; support for 7.4 LTS and 7.5
# ended in November 2026 (PowerShell Support Lifecycle on Microsoft Learn). Palisade runs on 7.2 and later
# (tested on 7.2.24, 7.4.22, 7.5.13, 7.6.11, 7.7.1) and says when the PowerShell is older than this.
$script:PlPwshSupported = [version]'7.6'

$script:PlNativeModules = @('ConfigDefender', 'Defender', 'NetSecurity', 'ScheduledTasks', 'SmbShare', 'NetTCPIP', 'AppLocker')

function Test-PlModuleFolder {
    <#
    .SYNOPSIS
        Returns $true when a folder of a module's name is on the module path.
    .PARAMETER Name
        Name of the module.
    #>
    param([string]$Name)
    foreach ($d in ([string]$env:PSModulePath).Split([System.IO.Path]::PathSeparator)) {
        if (-not $d) { continue }
        try { if ([System.IO.Directory]::Exists([System.IO.Path]::Combine($d, $Name))) { return $true } } catch { continue }
    }
    return $false
}

function Import-PlNativeModule {
    <#
    .SYNOPSIS
        In PowerShell 7, loads the Windows CDXML modules Palisade reads in this process, not through the
        Windows PowerShell compatibility layer.
    .DESCRIPTION
        Runs in each runspace (Initialize-PlState), as modules are loaded per runspace. A module this Windows
        does not have, or one that refuses to load, is left to autoloading as before and logged. In Windows
        PowerShell 5.1 nothing is done. ConfigDefender comes before Defender: where both exist, Defender only
        nests ConfigDefender, and importing it after makes no difference. Get-Module -ListAvailable is asked only
        about a module without a folder of its name on the module path: it takes 35 to 170 ms for each one, half a
        second for the seven (Windows 11 on ARM, 1.32.0).
    #>
    if ([string]$PSVersionTable.PSEdition -ne 'Core') { return }
    # -SkipEditionCheck is a parameter of PowerShell 7 only (cmdletcheck reads 5.1), so it is splatted.
    $core = @{ SkipEditionCheck = $true }
    foreach ($n in $script:PlNativeModules) {
        if (Get-Module -Name $n) { continue }
        $folder = Test-PlModuleFolder -Name $n
        if (-not $folder -and -not (Get-Module -ListAvailable -Name $n @core)) { continue }
        try { Import-Module -Name $n -ErrorAction Stop -WarningAction SilentlyContinue -Verbose:$false @core }
        catch {
            # A folder of that name without a module in it is no module that refused to load.
            $why = $_.Exception.Message
            if ($folder -and -not (Get-Module -ListAvailable -Name $n @core)) { continue }
            $note = ('The {0} module did not load in this PowerShell ({1}); it loads through the Windows PowerShell compatibility layer when used.' -f $n, $why)
            if ($script:Pl.LogPath) { Write-PlLog $note 'Warn' } else { $script:Pl.StartupNotes.Add($note) }
        }
    }
}

function Get-PlSharedState {
    <#
    .SYNOPSIS
        Returns the data-only part of the engine state that is safe to hand to a background runspace.
    .DESCRIPTION
        Data-only subset of state handed to background runspaces.
    #>
    $h = (New-PlMap)
    foreach ($k in @('DataDir', 'TempDir', 'ReportDir', 'LogDir', 'LogPath', 'JournalPath', 'SessionId', 'TargetUserSid')) { $h[$k] = $script:Pl[$k] }
    return $h
}

function Get-PlRunMode {
    <#
    .SYNOPSIS
        Decides which command-line mode runs and which given parameters that mode ignores.
    .DESCRIPTION
        Pure, so every combination is tested. Precedence: -About; -ListChecks; -ListProfiles / -ListToggles;
        -Snapshot / -CompareTo; -Journal / -ExportJournal; -SaveProfile; -ListInventory; a change source
        (-Profile, -Toggle, -ToggleOff, -InventoryAction, -Restore, -Replay, or -Check without -NoGui);
        -NoGui; the window (the only mode that uses -NoElevate and -Theme). A switch passed as -Name:$false
        and an empty string count as not given.
        Error is set (and the mode should not run) when two change sources are given, -SaveProfile has no
        -Check, -Apply has nothing to apply, or a parameter that says what to do or which file to read was
        named without a value ($needs).
        Finding (1.35.0, R-519): an empty value counted as not given there too, and Palisade did something else
        than the line said. A script whose variable was empty got the journal of this PC for -Restore
        -JournalPath '' -Apply, and undid its last batch; the window, on a desktop nobody sees, for -Profile ''
        -Apply; and a scan of every check for -NoGui -Check ','. -NoGui -Check X -Apply scanned, changed nothing
        and ended with 0. Decision: these end with 1 and a line that says why. -OutputPath, -Include, -Exclude and
        the texts of a profile stay as they were: an empty one there is a value that means none.
    .PARAMETER Bound
        The parameters given on the command line ($PSBoundParameters).
    #>
    param([hashtable]$Bound)
    $given = (New-PlMap)
    $needs = @('Profile', 'Check', 'Toggle', 'ToggleOff', 'InventoryAction', 'Batch', 'JournalPath', 'Snapshot', 'CompareTo', 'ExportJournal', 'SaveProfile')
    $blank = @()
    foreach ($k in @($Bound.Keys | Sort-Object)) {
        $v = $Bound[$k]
        if ($needs -contains $k -and @(@($v) | ForEach-Object { ([string]$_).Split(',') } | Where-Object { $_.Trim() }).Count -eq 0) { $blank += ('-' + $k) }
        if ($v -is [System.Management.Automation.SwitchParameter]) { $v = $v.IsPresent }
        if ($null -eq $v) { continue }
        # Booleans by value; never "$v -ne $false" on a string, which compares it with 'False' and drops -Profile False.
        if ($v -is [bool]) { $on = $v }
        elseif ($v -is [array]) { $on = (@($v | Where-Object { [string]$_ -ne '' }).Count -gt 0) }
        else { $on = ([string]$v -ne '') }
        if ($on) { $given[[string]$k] = $true }
    }
    $err = ''
    $sources = @(@('Profile', 'Toggle', 'ToggleOff', 'InventoryAction', 'Restore', 'Replay') | Where-Object { $given[$_] })
    if ($given['Check'] -and -not $given['NoGui'] -and -not $given['SaveProfile']) { $sources += 'Check' }
    if ($given['About']) { $mode = 'About'; $uses = @('About') }
    elseif ($given['ListChecks']) { $mode = 'ListChecks'; $uses = @('ListChecks', 'Format', 'OutputPath') }
    elseif ($given['ListProfiles'] -or $given['ListToggles']) { $mode = 'List'; $uses = @('ListProfiles', 'ListToggles') }
    elseif ($given['Snapshot'] -or $given['CompareTo']) {
        $mode = 'Snapshot'; $uses = @('Snapshot', 'CompareTo')
        if ($given['CompareTo']) { $uses += 'OutputPath' }
    }
    elseif ($given['Journal'] -or $given['ExportJournal']) { $mode = 'Journal'; $uses = @('Journal', 'ExportJournal', 'JournalPath', 'Batch') }
    elseif ($given['SaveProfile']) {
        $mode = 'SaveProfile'; $uses = @('SaveProfile', 'Check', 'Mode', 'ProfileName', 'ProfileDescription')
        if (-not $given['Check']) { $err = '-SaveProfile needs -Check with the check ids to save.' }
    }
    elseif ($given['ListInventory']) { $mode = 'Inventory'; $uses = @('ListInventory', 'OutputPath') }
    elseif ($sources.Count -gt 0) {
        $mode = 'Change'; $uses = @($sources) + @('Include', 'Exclude', 'Apply', 'RestorePoint', 'OutputPath')
        if ($sources -contains 'Check') { $uses += 'Mode' }
        if ($given['Restore'] -or $given['Replay']) { $uses += @('Batch', 'JournalPath', 'AllowUntrusted') }
        if ($sources.Count -gt 1) { $err = ('Give one change at a time: {0} were all given.' -f (@($sources | ForEach-Object { '-' + $_ }) -join ', ')) }
    }
    elseif ($given['NoGui']) { $mode = 'Headless'; $uses = @('NoGui', 'OutputPath', 'SkipInventory', 'Check', 'ReportFormat', 'ReportSection', 'FailOn') }
    else { $mode = 'Gui'; $uses = @('NoElevate', 'Theme') }
    $all = @('NoGui', 'OutputPath', 'ListChecks', 'Format', 'SkipInventory', 'NoElevate', 'Snapshot', 'CompareTo', 'Profile', 'Check', 'Mode',
        'Toggle', 'ToggleOff', 'InventoryAction', 'Restore', 'Replay', 'Batch', 'JournalPath', 'AllowUntrusted', 'Include', 'Exclude', 'Apply',
        'RestorePoint', 'ListProfiles', 'ListToggles', 'ListInventory', 'Journal', 'ExportJournal', 'SaveProfile', 'ProfileName', 'ProfileDescription', 'About', 'Theme',
        'ReportFormat', 'ReportSection', 'FailOn')
    $ignored = @($all | Where-Object { $given[$_] -and $uses -notcontains $_ })
    if (-not $err -and $given['Apply'] -and $mode -ne 'Change' -and $mode -ne 'About') {
        $err = '-Apply needs a change to apply: give -Profile, -Check, -Toggle, -ToggleOff, -InventoryAction, -Restore or -Replay, and no parameter that only reads, such as -NoGui.'
    }
    if ($blank.Count -gt 0 -and $mode -ne 'About') { $err = ('No value was given for {0}. Nothing was read or changed.' -f ($blank -join ', ')) }
    return [pscustomobject]@{ Mode = $mode; Ignored = $ignored; Error = $err }
}

function Test-PlAdmin {
    <#
    .SYNOPSIS
        Returns $true when the current process runs elevated (member of BUILTIN\Administrators with an admin
        token).
    #>
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { return $false }
}

function Get-PlField {
    <#
    .SYNOPSIS
        Reads a property or hashtable key without failing on $null objects or missing names.
    .DESCRIPTION
        Null-safe property/key read for JSON-derived objects and hashtables.
    .PARAMETER Object
        The object or hashtable to read from; $null is allowed.
    .PARAMETER Name
        Property or key name.
    .PARAMETER Default
        Value returned when the field or value is missing.
    #>
    param($Object, [string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $Default
    }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $Default }
    return $p.Value
}

function Get-PlFieldMap {
    <#
    .SYNOPSIS
        Returns every field of an object or hashtable in one map, for code that reads many fields of one object.
    .DESCRIPTION
        One call instead of one Get-PlField per field. A function call costs about 0.15 ms in Windows PowerShell
        5.1, and a check read some 30 fields of its catalog entry each time it was evaluated (1.26.0). Names are
        compared as Get-PlField compares them, without regard to case. A missing name reads as $null, and
        ContainsKey tells it from a field that holds $null, where Get-PlField would give its default. $null
        gives an empty map.
    .PARAMETER Object
        The object or hashtable to read; $null is allowed.
    #>
    param($Object)
    $m = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $Object) { return $m }
    if ($Object -is [System.Collections.IDictionary]) {
        foreach ($k in $Object.Keys) { $m[[string]$k] = $Object[$k] }
        return $m
    }
    foreach ($p in $Object.PSObject.Properties) { $m[$p.Name] = $p.Value }
    return $m
}

function Get-PlJsonField {
    <#
    .SYNOPSIS
        Reads a field of parsed JSON exactly as it was parsed: an array stays an array, whatever it holds.
    .DESCRIPTION
        Get-PlField hands its value to the pipeline, which unrolls an array: ["T"] arrives as "T", [null] as
        $null and [["x"]] as ["x"], so a test for text passes a list. Validation of files from elsewhere reads
        with this instead. Assign the result; wrapping the call in @( ) would unroll it again.
    .PARAMETER Object
        The object or hashtable to read from; $null is allowed.
    .PARAMETER Name
        Property or key name.
    #>
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return , $Object[$Name] }
        return $null
    }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return , $p.Value
}

function Get-PlUniqueStrings {
    <#
    .SYNOPSIS
        Returns the distinct strings of a list in first-seen order, compared like Select-Object -Unique
        (case-sensitive), in linear time.
    .DESCRIPTION
        Select-Object -Unique compares every new item with every kept one, which is quadratic; journal batch
        lists and profile check lists are long enough for that to show.
    .PARAMETER Values
        The values; each is converted to text.
    #>
    param([object[]]$Values)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($v in @($Values)) {
        $t = [string]$v
        if ($seen.Add($t)) { $out.Add($t) }
    }
    return , $out.ToArray()
}

function Get-PlList {
    <#
    .SYNOPSIS
        Emits the elements of a value one by one, and nothing for $null.
    .DESCRIPTION
        Emits the elements of a value; nothing for $null. Wrap calls in @() to get an array.
    .PARAMETER Value
        A single value, an array or $null.
    #>
    param($Value)
    if ($null -eq $Value) { return }
    foreach ($v in @($Value)) { $v }
}

# One rule match may take this long. Rules run on text other people control (command lines, registry data, a
# change file's paths); a pattern with ".*" in the middle needs time that grows with the square of the text
# length on text built for it, and .NET has no limit unless one is given.
$script:PlRegexTimeout = [TimeSpan]::FromMilliseconds(500)

function Get-PlRegex {
    <#
    .SYNOPSIS
        Returns the regex object for a rule pattern, built once per pattern, with a match timeout.
    .DESCRIPTION
        Patterns are used as written: rules that ignore case say so with (?i). Every object carries the match
        timeout $script:PlRegexTimeout.
    .PARAMETER Pattern
        Regular expression pattern.
    #>
    param([string]$Pattern)
    if (-not $script:Pl.RegexCache.ContainsKey($Pattern)) {
        $script:Pl.RegexCache[$Pattern] = New-Object System.Text.RegularExpressions.Regex($Pattern, [System.Text.RegularExpressions.RegexOptions]::CultureInvariant, $script:PlRegexTimeout)
    }
    return $script:Pl.RegexCache[$Pattern]
}
function Test-PlRegex {
    <#
    .SYNOPSIS
        Tests text against a cached pattern, treating $null text as an empty string; a match that runs into the
        timeout counts as no match and is counted in $script:Pl.RegexTimeouts.
    .DESCRIPTION
        Callers that must not miss a match on such text compare the counter before and after (Get-PlArgHits
        flags the command line). For allowlists "no match" is the safe answer.
    .PARAMETER Text
        Text to test.
    .PARAMETER Pattern
        Regular expression pattern.
    #>
    param([string]$Text, [string]$Pattern)
    if ($null -eq $Text) { $Text = '' }
    try {
        # The pattern is looked up here: a call of Get-PlRegex costs more than the match, and a scan asks some 15,000 times.
        $re = $script:Pl.RegexCache[$Pattern]
        if ($null -eq $re) { $re = Get-PlRegex -Pattern $Pattern }
        return $re.IsMatch($Text)
    }
    catch {
        if ($_.Exception.GetBaseException() -is [System.Text.RegularExpressions.RegexMatchTimeoutException]) {
            $script:Pl.RegexTimeouts = 1 + [int]$script:Pl.RegexTimeouts
            return $false
        }
        throw
    }
}
# Characters that cannot be seen, that break a line, or that change the direction text is drawn in. Names and
# command lines read from the system can hold them, and so can a change file or a snapshot somebody else wrote:
# U+202E (right-to-left override, ATT&CK T1036.002) makes "gnp.js" read "sj.png", and a line break followed by
# "Signer: Microsoft" reads as a line Palisade wrote. Shown as <U+202E> they cannot rearrange what is on screen.
# On the list: control characters, line and paragraph separators, the direction embeddings, overrides and
# isolates, and what is invisible without any script needing it in a name (zero-width space, word joiner,
# invisible operators, deprecated format characters, byte order mark, interlinear annotation, the blank
# Hangul fillers U+3164 and U+FFA0). Left alone on purpose, because ordinary text in some scripts needs them:
# the joiners U+200C and U+200D, the direction marks U+200E, U+200F and U+061C, the soft hyphen, variation
# selectors, conjoining Hangul fillers and the Mongolian separators. Look-alike letters are not marked either.
$script:PlLineCodes = @(9, 10, 13)
$script:PlHiddenCodes = @(0..8) + @(11, 12) + @(14..31) + @(127..159) + @(0x200B) + @(0x2028..0x202E) + @(0x2060..0x206F) + @(0x3164) + @(0xFEFF) + @(0xFFA0) + @(0xFFF9..0xFFFB)
$script:PlHiddenTextRe = New-Object System.Text.RegularExpressions.Regex('[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u200B\u2028-\u202E\u2060-\u206F\u3164\uFEFF\uFFA0\uFFF9-\uFFFB]', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:PlHiddenLineRe = New-Object System.Text.RegularExpressions.Regex('[\u0000-\u001F\u007F-\u009F\u200B\u2028-\u202E\u2060-\u206F\u3164\uFEFF\uFFA0\uFFF9-\uFFFB]', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)

function ConvertTo-PlVisibleText {
    <#
    .SYNOPSIS
        Returns text with control characters, zero-width characters and text direction controls written out as
        <U+XXXX>, so that what is shown or exported is what the text holds.
    .DESCRIPTION
        For text people read: grids, detail panes, reports, the log. The data used to act on something (a
        target's path or name) is never passed through here. Text without such characters is returned as it is,
        which is the normal case and costs one scan of the text.
    .PARAMETER Text
        Text to show.
    .PARAMETER KeepLines
        Keeps tabs and line breaks, for text that may have several lines (a script, a detail text). Without it
        they are written out too, as in a name or a path.
    #>
    param([string]$Text, [switch]$KeepLines)
    if (-not $Text) { return $Text }
    $re = $script:PlHiddenLineRe
    if ($KeepLines) { $re = $script:PlHiddenTextRe }
    if (-not $re.IsMatch($Text)) { return $Text }
    $codes = $script:PlHiddenCodes
    if (-not $KeepLines) { $codes = @($script:PlHiddenCodes) + @($script:PlLineCodes) }
    $t = $Text
    foreach ($code in $codes) {
        $ch = [char][int]$code
        if ($t.IndexOf([char]$ch) -ge 0) { $t = $t.Replace([string]$ch, ('<U+{0:X4}>' -f [int]$code)) }
    }
    return $t
}

# A spreadsheet runs a cell that starts with one of these as a formula (OWASP, CSV Injection; CWE-1236). Blanks
# in front are skipped because some importers trim them; a cell that starts with a tab or a line break counts
# whatever follows, as in the OWASP list.
$script:PlCsvFormulaRe = New-Object System.Text.RegularExpressions.Regex('^(?:[\t\r\n]|[ \u00A0\u1680\u2000-\u200A\u202F\u205F\u3000]*[=+\-@\uFF1D\uFF0B\uFF0D\uFF20])', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:PlCsvNumberRe = New-Object System.Text.RegularExpressions.Regex('^[ \u00A0]*[+\-]?[0-9]+(?:[.,][0-9]+)?[ \u00A0]*$', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)

function ConvertTo-PlCsvCell {
    <#
    .SYNOPSIS
        Returns a value ready for a CSV cell: hidden characters written out, and text a spreadsheet would run as
        a formula given a leading apostrophe.
    .DESCRIPTION
        Cells hold names, command lines and registry data that a standard user or the author of a change file
        chooses. "=cmd|' /C calc'!A0" in a Run value must not become a formula on the administrator's desk. A
        plain number such as -1 is left alone: it cannot carry a formula. Values that are not text (numbers,
        true/false, dates) are returned unchanged; a list becomes its items joined by ", ".
    .PARAMETER Value
        The value of one cell.
    #>
    param($Value)
    if ($null -eq $Value) { return $Value }
    if ($Value -isnot [string]) {
        if ($Value -is [System.Collections.IEnumerable]) { $Value = (@($Value) | ForEach-Object { [string]$_ }) -join ', ' }
        else { return $Value }
    }
    if ($Value.Length -eq 0) { return $Value }
    $t = ConvertTo-PlVisibleText -Text $Value -KeepLines
    if ($script:PlCsvFormulaRe.IsMatch($t) -and -not $script:PlCsvNumberRe.IsMatch($t)) { return ("'" + $t) }
    return $t
}

function Export-PlCsv {
    <#
    .SYNOPSIS
        Writes rows as CSV, to a file or as text lines, with every cell made safe to open in a spreadsheet.
    .DESCRIPTION
        The only place that writes CSV (tools/pslint.py checks that). Every cell goes through
        ConvertTo-PlCsvCell. A file is UTF-8 with a byte order mark, without which Excel does not read it as
        UTF-8, and always has the header row, also when there are no rows.
    .PARAMETER Rows
        Objects to write.
    .PARAMETER Columns
        Property names to write, in column order.
    .PARAMETER Path
        File to write; the lines are returned when empty.
    #>
    param([object[]]$Rows, [string[]]$Columns, [string]$Path)
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add((@($Columns | ForEach-Object { '"' + ([string]$_).Replace('"', '""') + '"' }) -join ','))
    $safe = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $o = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::OrdinalIgnoreCase)
        $dict = ($r -is [System.Collections.IDictionary])
        foreach ($c in $Columns) {
            $v = $null
            if ($dict) { if ($r.Contains($c)) { $v = $r[$c] } }
            else {
                $p = $r.PSObject.Properties[$c]
                if ($null -ne $p) { $v = $p.Value }
            }
            # An inventory export has tens of thousands of cells and nearly all need nothing: the two tests are
            # made here, and ConvertTo-PlCsvCell is called only for a cell that needs it.
            if ($v -is [string]) {
                if ($v.Length -gt 0 -and ($script:PlCsvFormulaRe.IsMatch($v) -or $script:PlHiddenTextRe.IsMatch($v))) { $v = ConvertTo-PlCsvCell -Value $v }
            }
            elseif ($null -ne $v -and $v -is [System.Collections.IEnumerable]) { $v = ConvertTo-PlCsvCell -Value $v }
            $o[$c] = $v
        }
        $safe.Add([pscustomobject]$o)
    }
    if ($safe.Count -gt 0) {
        # PowerShell 6 and later write no type line anyway, and recent releases warn that -NoTypeInformation is obsolete.
        $csvArgs = (New-PlMap)
        if ($PSVersionTable.PSVersion.Major -lt 6) { $csvArgs['NoTypeInformation'] = $true }
        $body = @($safe | ConvertTo-Csv @csvArgs)
        for ($i = 1; $i -lt $body.Count; $i++) { $lines.Add([string]$body[$i]) }
    }
    if (-not $Path) {
        foreach ($l in $lines) { $l }
        return
    }
    [System.IO.File]::WriteAllText($Path, (($lines -join "`r`n") + "`r`n"), (New-Object System.Text.UTF8Encoding($true)))
}

# Every WMI (CIM) read and call has a time limit. Without one, a WMI provider that stops answering (a broken
# antivirus product registered in SecurityCenter2, a stuck BitLocker or TPM provider) held the scan for good,
# with no message. A read that runs out fails like any other read, so its check says Error and why. Creating a
# restore point can take minutes, so it has a limit of its own.
$script:PlCimTimeoutSec = 60
$script:PlRestorePointTimeoutSec = 600

function Test-PlStopRequested {
    <#
    .SYNOPSIS
        Returns $true when the window asked the running scan or re-check to stop.
    .DESCRIPTION
        The window's Stop button sets Cancel in the table it shares with the background task. A scan or a
        re-check asks between two checks, between two parts of the inventory and while it waits for signatures,
        and stops there. Nothing sets it outside the window, so a scan from the command line runs to its end.
    #>
    $sync = $script:Pl.Sync
    if ($null -eq $sync -or -not $sync.ContainsKey('Cancel')) { return $false }
    return [bool]$sync['Cancel']
}

function Send-PlMessage {
    <#
    .SYNOPSIS
        Queues a message (log line, progress, result) for the GUI thread; does nothing in headless mode.
    .DESCRIPTION
        Posts a message to the UI thread queue when running under the GUI; no-op otherwise.
    .PARAMETER Type
        Message type the GUI handles (Log, Progress, ScanDone and others).
    .PARAMETER Data
        Message payload (data only).
    #>
    param([string]$Type, $Data)
    $sync = $script:Pl.Sync
    if ($null -ne $sync -and $sync.ContainsKey('Queue')) {
        $sync['Queue'].Enqueue([pscustomobject]@{ Type = $Type; Data = $Data; Time = [DateTime]::Now })
    }
}

function Write-PlLog {
    <#
    .SYNOPSIS
        Writes a timestamped line to the log file and, under the GUI, to the log view; without the GUI,
        warnings and errors also go to the warning stream so command-line runs show them.
    .PARAMETER Message
        Text to log.
    .PARAMETER Level
        Log level label, for example INFO or WARN.
    #>
    param(
        [string]$Message,
        [ValidateSet('Info', 'Warn', 'Error', 'Change')]
        [string]$Level = 'Info'
    )
    # One line per entry: names read from the system (a registry value name, say) can contain line breaks, and a
    # break followed by text shaped like a log line would read as an entry Palisade never wrote.
    $text = ConvertTo-PlVisibleText -Text (([string]$Message) -replace '[\r\n]+', ' ') -KeepLines
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level.ToUpperInvariant(), $text
    if ($script:Pl.LogPath) {
        # Two Palisade processes share the log, and one that found it open lost its line (1.35.0, R-513). It is open for a
        # moment only, so a few more tries are enough; a log that cannot be written never stops the work.
        for ($try = 0; $try -lt 6; $try++) {
            try { [System.IO.File]::AppendAllText($script:Pl.LogPath, $line + "`r`n", $script:Pl.Utf8NoBom); break }
            catch { if ($_.Exception.GetBaseException() -isnot [System.IO.IOException] -or $_.Exception.GetBaseException() -is [System.IO.DirectoryNotFoundException]) { break }; Start-Sleep -Milliseconds 15 }
        }
    }
    if ($null -ne $script:Pl.Sync) { Send-PlMessage -Type 'Log' -Data $line }
    elseif ($Level -eq 'Warn' -or $Level -eq 'Error') { Write-Warning $text }
    else { Write-Verbose $line }
}

function Get-PlSha256Hex {
    <#
    .SYNOPSIS
        Returns the SHA-256 hash of a string (UTF-8) as lowercase hex.
    .PARAMETER Text
        Text to hash.
    #>
    param([string]$Text)
    # One hasher per runspace (each runspace has its own script scope): reading a journal hashes every line.
    if ($null -eq $script:PlSha256) { $script:PlSha256 = [System.Security.Cryptography.SHA256]::Create() }
    $bytes = $script:PlSha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))
    return ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
}

function ConvertTo-PlJson {
    <#
    .SYNOPSIS
        Serializes an object to JSON with a fixed depth, the same way in PowerShell 5.1 and 7.
    .PARAMETER InputObject
        The object to serialize.
    .PARAMETER Compress
        Write JSON without indentation.
    #>
    param($InputObject, [switch]$Compress)
    if ($Compress) { return (ConvertTo-Json -InputObject $InputObject -Depth 12 -Compress) }
    return (ConvertTo-Json -InputObject $InputObject -Depth 12)
}

function ConvertFrom-PlJToken {
    <#
    .SYNOPSIS
        Converts a Newtonsoft JToken into the same shapes ConvertFrom-Json produces.
    .DESCRIPTION
        Newtonsoft JToken -> the same shapes ConvertFrom-Json produces (PSCustomObject, object[], scalars). The single
        values of an object, most of what there is, are taken without a call of their own (1.33.0).
    .PARAMETER Token
        The Newtonsoft JToken to convert.
    #>
    param($Token)
    if ($null -eq $Token) { return $null }
    # Type tests instead of $Token.Type: JObject is a dictionary, so member access could hit a key named 'Type'.
    if ($Token -is [Newtonsoft.Json.Linq.JObject]) {
        $o = (New-PlOrderedMap)
        foreach ($p in $Token.Properties()) {
            $t = $p.Value
            if ($t -is [Newtonsoft.Json.Linq.JValue]) {
                $v = $t.Value
                if ($v -is [long] -and $v -ge [int]::MinValue -and $v -le [int]::MaxValue) { $v = [int]$v }
                $o[$p.Name] = $v
            }
            else { $o[$p.Name] = ConvertFrom-PlJToken -Token $t }
        }
        return [pscustomobject]$o
    }
    if ($Token -is [Newtonsoft.Json.Linq.JArray]) {
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($i in $Token) { $list.Add((ConvertFrom-PlJToken -Token $i)) }
        return , $list.ToArray()
    }
    if ($Token -is [Newtonsoft.Json.Linq.JValue]) {
        $v = $Token.Value
        if ($v -is [long] -and $v -ge [int]::MinValue -and $v -le [int]::MaxValue) { return [int]$v }
        return $v
    }
    return [string]$Token
}

function ConvertFrom-PlJson {
    <#
    .SYNOPSIS
        Parses JSON without turning ISO-8601 strings into DateTime values.
    .DESCRIPTION
        ConvertFrom-Json that never turns ISO-8601 strings into DateTime. PowerShell 7 does that by default,
        which breaks text sorting of journal times and silently changes string values that look like dates
        when they are restored. Windows PowerShell 5.1 keeps strings as they are.
    .PARAMETER Json
        JSON text.
    #>
    param([string]$Json)
    if ($PSVersionTable.PSVersion.Major -lt 6) { return (ConvertFrom-Json -InputObject $Json) }
    if ($null -eq $script:PlJsonHasDateKind) { $script:PlJsonHasDateKind = (Get-Command -Name 'ConvertFrom-Json').Parameters.ContainsKey('DateKind') }
    if ($script:PlJsonHasDateKind) { return (ConvertFrom-Json -InputObject $Json -DateKind String) }
    $settings = New-Object Newtonsoft.Json.JsonSerializerSettings
    $settings.DateParseHandling = [Newtonsoft.Json.DateParseHandling]::None
    $token = [Newtonsoft.Json.JsonConvert]::DeserializeObject($Json, [Newtonsoft.Json.Linq.JToken], $settings)
    return (ConvertFrom-PlJToken -Token $token)
}

function ConvertTo-PlIsoTime {
    <#
    .SYNOPSIS
        Formats a DateTime as a round-trip UTC string; other values are returned as text.
    .DESCRIPTION
        DateTime -> round-trip UTC string; anything else is returned as text (or $null).
    .PARAMETER Value
        DateTime or text.
    #>
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('o') }
    return [string]$Value
}

function Test-PlRemoteDesktopSession {
    <#
    .SYNOPSIS
        Returns $true when Palisade runs inside a Remote Desktop session.
    .DESCRIPTION
        True when this process runs in a Remote Desktop session (used to avoid cutting off the operator).
    #>
    if ([string]$env:SESSIONNAME -like 'RDP-*') { return $true }
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        return [bool][System.Windows.Forms.SystemInformation]::TerminalServerSession
    }
    catch { return $false }
}

function Expand-PlEnv {
    <#
    .SYNOPSIS
        Expands %VARIABLE% references in a string.
    .PARAMETER Text
        Text with %VARIABLE% references.
    #>
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text) -or $Text.IndexOf('%', [StringComparison]::Ordinal) -lt 0) { return $Text }
    # 1.28.0: the folders of the user whose settings Palisade reads, not those of the account it runs as.
    return [Environment]::ExpandEnvironmentVariables((Expand-PlUserEnv -Text $Text))
}

function Test-PlExactIn {
    <#
    .SYNOPSIS
        Returns $true when a text is one of the texts of a list, character for character.
    .DESCRIPTION
        The comparison operators of PowerShell (-eq, -contains, -in) compare text by the rules of a language:
        characters that have no weight there, such as a soft hyphen or a NUL, are skipped, so a name with one of
        them inside equals the name without. Wherever "is on the list of known names" lowers a rating or allows a
        change, the comparison is made here, by code point.
    .PARAMETER Text
        The text to look for.
    .PARAMETER List
        The texts it may equal.
    .PARAMETER IgnoreCase
        Compare without regard to case (ordinal, not by language).
    #>
    param([string]$Text, [string[]]$List, [switch]$IgnoreCase)
    $how = [StringComparison]::Ordinal
    if ($IgnoreCase) { $how = [StringComparison]::OrdinalIgnoreCase }
    foreach ($x in @($List)) { if ([string]::Equals([string]$x, $Text, $how)) { return $true } }
    return $false
}

function Test-PlPathChars {
    <#
    .SYNOPSIS
        Returns $true when a path has none of the characters that no Windows file name can hold.
    .DESCRIPTION
        A quote, <, >, | or a control character. On Windows PowerShell the .NET Framework path methods
        (GetFileName, IsPathRooted) and Test-Path stop with "Illegal characters in path" when given one, so a
        path read from the registry, a task or a service is checked here before it reaches them. Without the
        check, one autostart value written by a standard user stopped the collector that read it.
    .PARAMETER Path
        The path, as read from the machine.
    #>
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return $false }
    return ($Path -notmatch '[\x00-\x1F"<>|]')
}

function Get-PlLeafName {
    <#
    .SYNOPSIS
        Returns the file name part of a path without validating the path (so it never throws).
    .PARAMETER Path
        The path, as read from the machine.
    #>
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return '' }
    $i = $Path.LastIndexOfAny([char[]]@([char]92, [char]47, [char]58))
    if ($i -lt 0) { return $Path }
    return $Path.Substring($i + 1)
}

function Test-PlOnDisk {
    <#
    .SYNOPSIS
        Returns $true when a file (or, with -Container, a folder) exists; $false for a path that cannot exist, and
        for one on another computer.
    .DESCRIPTION
        Asking a server whether a file is there signs in to it with the account of the scan (Test-PlNetworkPath), so
        such a path is not asked for (1.33.0). A caller that has to say so tests for it (Test-PlFolderAway).
    .PARAMETER Path
        The path, as read from the machine.
    .PARAMETER Container
        Test for a folder instead of a file.
    #>
    param([string]$Path, [switch]$Container)
    if ([string]::IsNullOrEmpty($Path) -or $Path -match '[\x00-\x1F"<>|]') { return $false }
    # A file .NET finds is one Test-Path finds, at a third of the time (1.32.0). The other way round is not certain
    # (a file that Windows holds open, a name with a stream), so a file it does not find is asked for as before.
    if ($Path -match '^[A-Za-z]:\\[^:]*$') {
        if ($Container) { if ([System.IO.Directory]::Exists($Path)) { return $true } }
        elseif ([System.IO.File]::Exists($Path)) { return $true }
    }
    if (Test-PlNetworkPath -Path $Path) { return $false }
    $type = 'Leaf'
    if ($Container) { $type = 'Container' }
    try { return [bool](Test-Path -LiteralPath $Path -PathType $type -ErrorAction Stop) } catch { return $false }
}

function Get-PlSystemTool {
    <#
    .SYNOPSIS
        Returns the absolute System32 path of a Windows tool, so PATH cannot redirect Palisade's own calls.
    .DESCRIPTION
        Absolute path to a System32 tool, so PATH hijacking cannot redirect Palisade's own calls.
    .PARAMETER Name
        File name of the tool, for example auditpol.exe.
    #>
    param([string]$Name)
    return (Join-Path ([Environment]::GetFolderPath('System')) $Name)
}

function ConvertTo-PlNativeArgument {
    <#
    .SYNOPSIS
        Quotes one argument for a Windows command line, so that the program reads it back unchanged.
    .DESCRIPTION
        Pure. The rules of CommandLineToArgvW, which the C runtime of the console tools follows: an argument
        that is empty or holds a space, a tab, a line break or a double quote is put in double quotes; a double
        quote in it is written as \", and the backslashes right before a double quote, or before the closing
        quote, are doubled. Backslashes anywhere else stay as they are.
    .PARAMETER Text
        The argument.
    #>
    param([string]$Text)
    if ($null -eq $Text) { $Text = '' }
    if ($Text.Length -gt 0 -and $Text.IndexOfAny([char[]]@([char]' ', [char]9, [char]10, [char]11, [char]13, [char]'"')) -lt 0) { return $Text }
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append([char]'"')
    $slashes = 0
    foreach ($ch in $Text.ToCharArray()) {
        if ($ch -eq [char]'\') { $slashes++; continue }
        if ($ch -eq [char]'"') { [void]$sb.Append([char]'\', 2 * $slashes + 1) }
        elseif ($slashes -gt 0) { [void]$sb.Append([char]'\', $slashes) }
        [void]$sb.Append($ch)
        $slashes = 0
    }
    if ($slashes -gt 0) { [void]$sb.Append([char]'\', 2 * $slashes) }
    [void]$sb.Append([char]'"')
    return $sb.ToString()
}

function ConvertTo-PlOutputLines {
    <#
    .SYNOPSIS
        Splits what a tool wrote into lines, as PowerShell splits the output of a tool it runs.
    .DESCRIPTION
        Pure. Lines end at CR LF or LF; the empty piece after the last line break is not a line, and empty
        text gives no line.
    .PARAMETER Text
        What the tool wrote.
    #>
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return }
    $parts = $Text -split "\r?\n"
    $n = $parts.Length
    if ($parts[$n - 1] -eq '') { $n-- }
    for ($i = 0; $i -lt $n; $i++) { $parts[$i] }
}

function Get-PlProtectedTemp {
    <#
    .SYNOPSIS
        Returns the Temp folder for the tools an elevated Palisade starts, the one in its data folder, or '' when it
        is not elevated or has none (1.33.0).
    .DESCRIPTION
        Every program of the user can write to the Temp folder of the user. DISM copies a part of itself, with its
        DLLs, to a folder there and runs it, so on a release that does, such a program could put a DLL of its own in
        its place (ATT&CK T1574). Only administrators can write to this one. The variable of Palisade itself stays as
        it is: a Run entry with %TEMP% in it means the folder of the user.
    #>
    $t = [string]$script:Pl.TempDir
    if (-not $script:Pl.IsAdmin -or -not $t -or -not [System.IO.Directory]::Exists($t)) { return '' }
    return $t
}

function Invoke-PlInProtectedTemp {
    <#
    .SYNOPSIS
        Runs a cmdlet of DISM, which works inside this process, with the Temp folder of Get-PlProtectedTemp, and puts
        the variables back (1.33.0).
    .PARAMETER Call
        The call.
    #>
    param([scriptblock]$Call)
    $plTemp = Get-PlProtectedTemp
    if (-not $plTemp) { return (& $Call) }
    $plWas = @($env:TEMP, $env:TMP)
    try {
        $env:TEMP = $plTemp; $env:TMP = $plTemp
        return (& $Call)
    }
    finally { $env:TEMP = $plWas[0]; $env:TMP = $plWas[1] }
}

function Get-PlToolEncoding {
    <#
    .SYNOPSIS
        Returns the encoding a console tool without a window writes in: the OEM code page of this Windows.
    .DESCRIPTION
        Such a tool gets a console of its own, which starts with the OEM code page whatever the console of Palisade is
        set to. Read with the encoding of that one, letters outside ASCII came out wrong in a terminal set to UTF-8
        (1.34.0). Where the user chose another code page for every console (CodePage under HKCU\Console), chcp.com is
        asked, as it is started the same way. The encoding of the console when the code page cannot be read.
    #>
    if ($null -eq $script:PlToolEncoding) {
        $script:PlToolEncoding = [Console]::OutputEncoding
        try {
            $cp = 0
            if ([int]::TryParse([string](Get-PlRegValue -Path 'HKLM\SYSTEM\CurrentControlSet\Control\Nls\CodePage' -Name 'OEMCP' -Default ''), [ref]$cp) -and $cp -gt 0) { $script:PlToolEncoding = [System.Text.Encoding]::GetEncoding($cp) }
            if ($null -ne [Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Console', 'CodePage', $null)) {
                $r = Invoke-PlNative -FilePath (Get-PlSystemTool 'chcp.com') -Arguments @() -TimeoutSec 20
                if ($r.ExitCode -eq 0 -and (@($r.Output) -join ' ') -match '(\d{3,5})\D*$') { $script:PlToolEncoding = [System.Text.Encoding]::GetEncoding([int]$Matches[1]) }
            }
        }
        catch { Write-PlLog ('The code page of the console tools could not be read: ' + $_.Exception.Message) }
    }
    return $script:PlToolEncoding
}

function Start-PlNative {
    <#
    .SYNOPSIS
        Starts a console tool by absolute path, without a window, and starts reading what it writes; Wait-PlNative
        collects the result.
    .DESCRIPTION
        The first half of Invoke-PlNative, apart for a tool that runs while Palisade does other work (the lists of
        dism.exe at the start of a scan, Start-PlDismPrefetch). What the tool writes to its output and to its errors
        is read while it runs: a tool that fills one of the two pipes while the other is waited for would wait for
        ever. Each argument is quoted by ConvertTo-PlNativeArgument, so a path with spaces or a command text reaches
        the tool as one argument, unchanged.
    .PARAMETER FilePath
        Absolute path of the console tool.
    .PARAMETER Arguments
        Command-line arguments passed to the tool.
    .PARAMETER Encoding
        How the tool writes, when that is not the code page of its console (Get-PlToolEncoding).
    #>
    param([string]$FilePath, [string[]]$Arguments, [System.Text.Encoding]$Encoding)
    # A missing tool must stop here with a clear error, not fail to start further down.
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) { throw "Tool not found: $FilePath" }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $quoted = [System.Collections.Generic.List[string]]::new()
    foreach ($a in @($Arguments)) { $quoted.Add((ConvertTo-PlNativeArgument -Text ([string]$a))) }
    $psi.Arguments = ($quoted -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $enc = $Encoding
    if ($null -eq $enc) { $enc = Get-PlToolEncoding }
    $psi.StandardOutputEncoding = $enc
    $psi.StandardErrorEncoding = $enc
    $temp = Get-PlProtectedTemp
    if ($temp) {
        try { foreach ($n in @('TEMP', 'TMP')) { $psi.EnvironmentVariables[$n] = $temp } }
        catch { Write-PlLog ('{0} uses the Temp folder of the user: {1}' -f [System.IO.Path]::GetFileName($FilePath), $_.Exception.GetBaseException().Message) 'Warn' }
    }
    $p = [System.Diagnostics.Process]::Start($psi)
    try {
        $out = $p.StandardOutput.ReadToEndAsync()
        $err = $p.StandardError.ReadToEndAsync()
    }
    catch { $p.Dispose(); throw }
    return [pscustomobject]@{ Process = $p; Out = $out; Err = $err; FilePath = $FilePath }
}

function Wait-PlNative {
    <#
    .SYNOPSIS
        Waits for a tool that Start-PlNative started and returns its exit code and output lines; a tool that does
        not finish in time is stopped and the call throws.
    .DESCRIPTION
        What the tool wrote is decoded with the console's code page, as PowerShell decodes a tool it runs, and
        returned as lines: the output first, then the errors. A tool that has not ended TimeoutSec seconds after
        this call is stopped, and the call throws: a check then shows an error and a change fails, instead of a
        scan or an apply that never ends. A stuck WMI provider, a component store locked by servicing or a hung
        service can hold a tool for ever. The limit covers its output too (1.33.0): a program the tool started can
        outlive it and keep the pipes open, and the output then has no end as long as that program runs.
    .PARAMETER Run
        What Start-PlNative returned.
    .PARAMETER TimeoutSec
        Seconds to wait for the tool and for the end of its output. A tool that ended late still gets five
        seconds for the output, which is in the pipes by then.
    #>
    param($Run, [int]$TimeoutSec = 120)
    $p = $Run.Process
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        if (-not $p.WaitForExit($TimeoutSec * 1000)) {
            try { $p.Kill() } catch { }
            [void]$p.WaitForExit(5000)
            throw ('{0} did not finish within {1} s and was stopped.' -f [System.IO.Path]::GetFileName([string]$Run.FilePath), $TimeoutSec)
        }
        # The pipes end when every program that holds them has ended, not when the tool has.
        $left = [int][Math]::Max(5000, ($TimeoutSec * 1000) - $clock.ElapsedMilliseconds)
        if (-not [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($Run.Out, $Run.Err), $left)) {
            throw ('{0} ended with exit code {1}, but a program it started kept its output open, so what it wrote could not be read within {2} s.' -f [System.IO.Path]::GetFileName([string]$Run.FilePath), $p.ExitCode, $TimeoutSec)
        }
        $lines = @(ConvertTo-PlOutputLines -Text $Run.Out.Result) + @(ConvertTo-PlOutputLines -Text $Run.Err.Result)
        return [pscustomobject]@{ ExitCode = $p.ExitCode; Output = [string[]]$lines }
    }
    finally { $p.Dispose() }
}

function Get-PlAheadKey {
    <#
    .SYNOPSIS
        Returns the text that names a command: the tool and each of its arguments.
    .PARAMETER FilePath
        Absolute path of the console tool.
    .PARAMETER Arguments
        Command-line arguments passed to the tool.
    #>
    param([string]$FilePath, [string[]]$Arguments)
    return ($FilePath + "`n" + (@($Arguments) -join "`n"))
}

function Start-PlAhead {
    <#
    .SYNOPSIS
        Starts a tool whose answer the running scan will need, so that it works while the first checks run.
    .DESCRIPTION
        Invoke-PlNative hands the answer to the first caller that asks for the same tool with the same arguments,
        and waits for what is left. Only a tool that reads is started here, and only by a scan (Start-PlScanAhead),
        which stops what nobody asked for (Stop-PlScanAhead). One that cannot be started or fails is run when it
        is needed, as before.
    .PARAMETER FilePath
        Absolute path of the console tool.
    .PARAMETER Arguments
        Command-line arguments passed to the tool.
    #>
    param([string]$FilePath, [string[]]$Arguments)
    $ahead = $script:Pl.Cache['Ahead']
    if ($null -eq $ahead) { return }
    $key = Get-PlAheadKey -FilePath $FilePath -Arguments $Arguments
    if ($ahead.ContainsKey($key)) { return }
    try { $ahead[$key] = Start-PlNative -FilePath $FilePath -Arguments $Arguments }
    catch { Write-PlLog ('{0} could not be started with the scan: {1}' -f [System.IO.Path]::GetFileName($FilePath), $_.Exception.Message) }
}

function Invoke-PlNative {
    <#
    .SYNOPSIS
        Runs a console tool by absolute path and returns its exit code and output lines; a tool that does not
        finish in time is stopped and the call throws.
    .DESCRIPTION
        Start-PlNative and Wait-PlNative in one: the tool runs without a window, both of its pipes are read while
        it runs, and its output and errors come back as lines, the output first. A tool that has not ended after
        TimeoutSec seconds is stopped and the call throws.
    .PARAMETER FilePath
        Absolute path of the console tool.
    .PARAMETER Arguments
        Command-line arguments passed to the tool.
    .PARAMETER TimeoutSec
        Seconds to wait for the tool. Reads and quick changes keep the default; a change that can take long
        (a Windows feature, the security policy) passes more.
    #>
    param([string]$FilePath, [string[]]$Arguments, [int]$TimeoutSec = 120)
    # The scan may have started this very command already (Start-PlAhead).
    $ahead = $script:Pl.Cache['Ahead']
    if ($null -ne $ahead) {
        $key = Get-PlAheadKey -FilePath $FilePath -Arguments $Arguments
        $run = $ahead[$key]
        if ($null -ne $run) {
            $ahead.Remove($key)
            $r = Wait-PlNative -Run $run -TimeoutSec $TimeoutSec
            if ($r.ExitCode -eq 0) { return $r }
            Write-PlLog ('{0}, started with the scan, ended with exit code {1}; it is run again.' -f [System.IO.Path]::GetFileName($FilePath), $r.ExitCode)
        }
    }
    return (Wait-PlNative -Run (Start-PlNative -FilePath $FilePath -Arguments $Arguments) -TimeoutSec $TimeoutSec)
}

function Get-PlTrustedOwnerSids {
    <#
    .SYNOPSIS
        Lists the SIDs that may own Palisade's data folder and the files it trusts (Administrators, SYSTEM,
        TrustedInstaller).
    #>
    return @('S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
}

function Get-PlOwnerSid {
    <#
    .SYNOPSIS
        Returns the SID of the owner of a file or folder; throws when the owner cannot be read.
    .PARAMETER Path
        File or folder to read.
    #>
    param([string]$Path)
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    return [string]$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
}

function Test-PlTrustedOwner {
    <#
    .SYNOPSIS
        Returns $true when a file or folder is owned by one of the trusted SIDs.
    .DESCRIPTION
        An owner that cannot be read counts as not trusted: a journal or change file is then read as untrusted,
        which only takes away what it may do. Moving the data folder aside is the opposite case, and
        Initialize-PlDataDir reads the owner itself.
    .PARAMETER Path
        File or folder to check.
    #>
    param([string]$Path)
    try { return ((Get-PlTrustedOwnerSids) -contains (Get-PlOwnerSid -Path $Path)) }
    catch { return $false }
}

function Test-PlOwnerToMoveAside {
    <#
    .SYNOPSIS
        Returns $true when the data folder or the journal has an owner Palisade does not trust, so it is to be
        moved aside; throws, and nothing is moved, when the owner cannot be read.
    .DESCRIPTION
        Only an owner that was read and is not trusted moves Palisade's data. An error while reading is not an
        answer: in a Windows PowerShell started from PowerShell 7 with PowerShell 7's module folders (see
        Get-PlDesktopModulePath) Get-Acl fails for every path, and the data folder, journal included, was moved
        aside on the Windows 10 test VM, so the window opened with an empty journal.
    .PARAMETER Path
        The data folder or the journal.
    #>
    param([string]$Path)
    try { $owner = Get-PlOwnerSid -Path $Path }
    catch { throw ('Palisade could not read who owns {0}, so it was left as it is: {1}' -f $Path, $_.Exception.Message) }
    return ((Get-PlTrustedOwnerSids) -notcontains $owner)
}

function Test-PlLinkedFolder {
    <#
    .SYNOPSIS
        Returns $true when a path is a junction, a mount point or a symbolic link, and not a folder of its own.
    .DESCRIPTION
        Any user may create a folder, and so a junction, under %ProgramData%. Its owner and its permissions read and
        write through to the folder it points at, so a junction to a folder of Windows passes the owner check, and
        whoever made it can point it at a folder of their own afterwards. The attributes are those of the link.
    .PARAMETER Path
        The folder to look at. One that does not exist is no link.
    #>
    param([string]$Path)
    try { return (([int][System.IO.File]::GetAttributes($Path) -band [int][System.IO.FileAttributes]::ReparsePoint) -ne 0) }
    catch {
        $root = $_.Exception.GetBaseException()
        if ($root -is [System.IO.FileNotFoundException] -or $root -is [System.IO.DirectoryNotFoundException]) { return $false }
        throw ('Palisade could not read what {0} is, so it was left as it is: {1}' -f $Path, $root.Message)
    }
}

function Test-PlFolderToMoveAside {
    <#
    .SYNOPSIS
        Returns $true for the data folder, or something in it, that Palisade must not use: a link, or what somebody
        who is neither an administrator nor Windows owns.
    .PARAMETER Path
        The folder or file; it exists.
    #>
    param([string]$Path)
    if (Test-PlLinkedFolder -Path $Path) { return $true }
    return (Test-PlOwnerToMoveAside -Path $Path)
}

function Get-PlAdminOnlyAcl {
    <#
    .SYNOPSIS
        Returns the permissions of the data folder: SYSTEM and Administrators only, nothing inherited, owned by
        Administrators.
    #>
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    foreach ($sidText in @('S-1-5-18', 'S-1-5-32-544')) {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($sidText)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, [System.Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    try { $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544'))) } catch { }
    return $acl
}

function Protect-PlDirectory {
    <#
    .SYNOPSIS
        Restricts a folder to SYSTEM and Administrators and turns inheritance off.
    .DESCRIPTION
        Only SYSTEM and Administrators may read or change the data directory (journal integrity, and
        reports can contain sensitive inventory).
    .PARAMETER Path
        Folder to protect.
    #>
    param([string]$Path)
    Set-Acl -LiteralPath $Path -AclObject (Get-PlAdminOnlyAcl) -ErrorAction Stop
}

function New-PlProtectedDirectory {
    <#
    .SYNOPSIS
        Creates a folder that only SYSTEM and Administrators can use, with its permissions from the first moment.
    .DESCRIPTION
        A folder created first and protected after it has the permissions of %ProgramData% in between, which let any
        user create a folder or a junction inside it. Windows creates this one with its permissions. When somebody
        else made the folder first, Windows leaves theirs as it is, so the caller has to look at what is there.
    .PARAMETER Path
        The folder to create.
    #>
    param([string]$Path)
    $acl = Get-PlAdminOnlyAcl
    if ([string]$PSVersionTable.PSEdition -eq 'Core') { [System.IO.FileSystemAclExtensions]::Create((New-Object System.IO.DirectoryInfo($Path)), $acl) }
    else { [void][System.IO.Directory]::CreateDirectory($Path, $acl) }
}

function Get-PlFileAccess {
    <#
    .SYNOPSIS
        Returns the permissions of a file or folder (the access part only), as .NET gives them (1.33.0).
    .DESCRIPTION
        Get-Acl reads the owner and the group as well and takes far longer for a folder with many files.
    .PARAMETER Path
        The file or folder.
    #>
    param([string]$Path)
    $part = [System.Security.AccessControl.AccessControlSections]::Access
    $core = ([string]$PSVersionTable.PSEdition -eq 'Core')
    if ([System.IO.Directory]::Exists($Path)) {
        if ($core) { return [System.IO.FileSystemAclExtensions]::GetAccessControl((New-Object System.IO.DirectoryInfo($Path)), $part) }
        return [System.IO.Directory]::GetAccessControl($Path, $part)
    }
    if ($core) { return [System.IO.FileSystemAclExtensions]::GetAccessControl((New-Object System.IO.FileInfo($Path)), $part) }
    return [System.IO.File]::GetAccessControl($Path, $part)
}

function Set-PlFileAccess {
    <#
    .SYNOPSIS
        Writes permissions read with Get-PlFileAccess back to a file or folder (1.33.0).
    .PARAMETER Path
        The file or folder.
    .PARAMETER Acl
        The changed permissions.
    #>
    param([string]$Path, $Acl)
    $core = ([string]$PSVersionTable.PSEdition -eq 'Core')
    if ([System.IO.Directory]::Exists($Path)) {
        if ($core) { [System.IO.FileSystemAclExtensions]::SetAccessControl((New-Object System.IO.DirectoryInfo($Path)), $Acl) }
        else { [System.IO.Directory]::SetAccessControl($Path, $Acl) }
        return
    }
    if ($core) { [System.IO.FileSystemAclExtensions]::SetAccessControl((New-Object System.IO.FileInfo($Path)), $Acl) }
    else { [System.IO.File]::SetAccessControl($Path, $Acl) }
}

function Get-PlForeignRules {
    <#
    .SYNOPSIS
        Returns the entries that let somebody other than SYSTEM, Administrators and TrustedInstaller into a file or
        folder: for each the SID, whether it lets them change something, and whether it is inherited (1.33.0).
    .PARAMETER Acl
        Permissions from Get-PlFileAccess.
    #>
    param($Acl)
    $trusted = @(Get-PlTrustedOwnerSids)
    # WriteData, AppendData, WriteExtendedAttributes, DeleteSubdirectoriesAndFiles, WriteAttributes, Delete,
    # ChangePermissions, TakeOwnership, and the generic rights GENERIC_ALL and GENERIC_WRITE.
    $write = 0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    foreach ($r in @($Acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        if ([string]$r.AccessControlType -ne 'Allow') { continue }
        $sid = [string]$r.IdentityReference.Value
        # Domain Admins and Enterprise Admins are administrators: a domain puts them into the Administrators group.
        if ($trusted -contains $sid -or $sid -match '^S-1-5-21-\d+-\d+-\d+-(?:512|519)$') { continue }
        [pscustomobject]@{ Sid = $sid; Write = (([int]$r.FileSystemRights -band $write) -ne 0); Inherited = [bool]$r.IsInherited }
    }
}

function Repair-PlDataAccess {
    <#
    .SYNOPSIS
        Takes away what lets somebody other than an administrator into the parts of the data folder, and returns the
        accounts that could change something (1.33.0).
    .DESCRIPTION
        File Explorer runs without administrator rights. Opened on this folder it offers "Continue", and that gives
        the account of the user Full Control of the folder and everything in it, for good, so every program of that
        user could then change the journal and the files an elevated Palisade reads. The permissions of the data
        folder are written at each start, but an entry on a folder or file inside it stayed.
        A folder keeps an entry that only lets somebody read: an administrator can have added it on purpose. A file
        loses that as well, as Palisade adds one to a report it opens in the browser (Grant-PlFileRead), which is
        meant for that time only. The files in Quarantine keep theirs: they are put back with them.
        On a file only the entries of a person's account go, and a link is left alone: a file put here while the
        folder was open can be a second name of a file of Windows, whose entries for Users have to stay.
    .PARAMETER Root
        The data folder.
    .PARAMETER Before
        The entries of the data folder itself, read before its permissions were written.
    #>
    param([string]$Root, [object[]]$Before = @())
    $who = New-Object System.Collections.Generic.List[string]
    foreach ($r in @($Before)) { if ($null -ne $r -and $r.Write -and -not $who.Contains([string]$r.Sid)) { $who.Add([string]$r.Sid) } }
    $todo = New-Object System.Collections.Generic.List[string]
    foreach ($sub in @('Reports', 'Logs', 'Temp', 'Quarantine', 'Profiles')) {
        $dir = Join-Path $Root $sub
        if (-not [System.IO.Directory]::Exists($dir)) { continue }
        $todo.Add($dir)
        if ($sub -ne 'Quarantine') { foreach ($f in [System.IO.Directory]::GetFiles($dir)) { $todo.Add($f) } }
    }
    foreach ($f in [System.IO.Directory]::GetFiles($Root)) { $todo.Add($f) }
    foreach ($p in $todo) {
        try {
            if (([int][System.IO.File]::GetAttributes($p) -band [int][System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            $acl = Get-PlFileAccess -Path $p
            $own = @(Get-PlForeignRules -Acl $acl | Where-Object { -not $_.Inherited })
            if ([System.IO.Directory]::Exists($p)) { $own = @($own | Where-Object { $_.Write }) }
            else { $own = @($own | Where-Object { Test-PlPersonSid -Sid $_.Sid }) }
            if ($own.Count -eq 0) { continue }
            foreach ($r in $own) { if ($r.Write -and -not $who.Contains([string]$r.Sid)) { $who.Add([string]$r.Sid) } }
            foreach ($r in $own) { $acl.PurgeAccessRules((New-Object System.Security.Principal.SecurityIdentifier([string]$r.Sid))) }
            Set-PlFileAccess -Path $p -Acl $acl
        }
        catch { $script:Pl.StartupNotes.Add(('The permissions of {0} could not be checked: {1}' -f $p, $_.Exception.GetBaseException().Message)) }
    }
    return $who.ToArray()
}

function Get-PlDataRoot {
    <#
    .SYNOPSIS
        Returns the data folder of this session: under ProgramData when elevated, under the user's LocalAppData
        otherwise, and an empty text on another operating system than Windows.
    .DESCRIPTION
        Names the folder only. Initialize-PlDataDir creates and protects it; -About names it without creating it.
    #>
    if (-not $script:Pl.IsWindows) { return '' }
    if ($script:Pl.IsAdmin) { return (Join-Path $env:ProgramData 'Palisade') }
    return (Join-Path $env:LOCALAPPDATA 'Palisade')
}

function Initialize-PlDataDir {
    <#
    .SYNOPSIS
        Chooses and prepares the data folder: ProgramData when elevated, LocalAppData (read-only mode)
        otherwise.
    .DESCRIPTION
        %ProgramData%\Palisade when elevated (ACL-hardened); %LOCALAPPDATA%\Palisade read-only mode
        otherwise.
    #>
    if (-not $script:Pl.IsWindows) { return }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $root = Get-PlDataRoot
    if ($script:Pl.IsAdmin) {
        if ((Test-Path -LiteralPath $root) -and (Test-PlFolderToMoveAside -Path $root)) {
            $aside = 'Palisade.untrusted-' + $stamp
            Rename-Item -LiteralPath $root -NewName $aside -ErrorAction Stop
            Write-Warning "Existing $root was a link or was not owned by Administrators/SYSTEM and was moved aside to $aside."
        }
        if (-not (Test-Path -LiteralPath $root)) { New-PlProtectedDirectory -Path $root }
        # Read again: between the lines above another program can have put a folder of its own in this place.
        if (Test-PlFolderToMoveAside -Path $root) { throw ('Another program put a folder of its own at {0} while Palisade was creating it. Nothing was read or changed. Start Palisade again.' -f $root) }
        $foreign = @()
        try { $foreign = @(Get-PlForeignRules -Acl (Get-PlFileAccess -Path $root)) } catch { $script:Pl.StartupNotes.Add('The permissions of the data folder could not be read before they were written: ' + $_.Exception.GetBaseException().Message) }
        Protect-PlDirectory -Path $root
        # The permissions of the data folder do not reach a folder somebody made inside it before: its owner keeps
        # it, and can change the policy templates and reports an elevated Palisade writes there.
        foreach ($sub in @('Reports', 'Logs', 'Temp', 'Quarantine', 'Profiles')) {
            $p = Join-Path $root $sub
            if (-not (Test-Path -LiteralPath $p) -or -not (Test-PlFolderToMoveAside -Path $p)) { continue }
            Rename-Item -LiteralPath $p -NewName ($sub + '.untrusted-' + $stamp) -ErrorAction Stop
            Write-Warning ('{0} was a link or was not owned by Administrators/SYSTEM and was moved aside to {1}.untrusted-{2}.' -f $p, $sub, $stamp)
        }
        $journal = Join-Path $root 'changes.jsonl'
        if ((Test-Path -LiteralPath $journal) -and (Test-PlFolderToMoveAside -Path $journal)) {
            Rename-Item -LiteralPath $journal -NewName ('changes.untrusted-' + $stamp + '.jsonl')
            Write-Warning 'Existing change journal was a link or had an untrusted owner and was moved aside.'
        }
        $who = @(Repair-PlDataAccess -Root $root -Before $foreign)
        if ($who.Count -gt 0) {
            $script:Pl.StartupNotes.Add(('Programs of {0} without administrator rights could change the files in {1} until now: File Explorer gives an account that right when "Continue" is clicked on a folder it may not open. The permissions were put back. If nobody did that, look at the journal before restoring anything from it.' -f ((@($who | ForEach-Object { Get-PlSidAccountName -Sid $_ })) -join ', '), $root))
        }
        # Palisade was called Bulwark before 1.1. Carry an existing journal over once (a byte-for-byte copy,
        # so its hash chain stays valid) so changes made under the old name can still be restored.
        $legacyJournal = Join-Path (Join-Path $env:ProgramData 'Bulwark') 'changes.jsonl'
        if (-not (Test-Path -LiteralPath $journal) -and (Test-Path -LiteralPath $legacyJournal) -and (Test-PlTrustedOwner -Path $legacyJournal)) {
            Copy-Item -LiteralPath $legacyJournal -Destination $journal -ErrorAction Stop
            $script:Pl.StartupNotes.Add('Copied the change journal from ' + $legacyJournal + ' (the tool was renamed from Bulwark to Palisade). Old reports stay in that folder.')
        }
    }
    elseif (-not (Test-Path -LiteralPath $root)) { New-Item -ItemType Directory -Path $root -Force | Out-Null }
    foreach ($sub in @('Reports', 'Logs', 'Temp')) {
        $p = Join-Path $root $sub
        if (-not (Test-Path -LiteralPath $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
    }
    $script:Pl.DataDir = $root
    $script:Pl.ReportDir = Join-Path $root 'Reports'
    $script:Pl.LogDir = Join-Path $root 'Logs'
    $script:Pl.TempDir = Join-Path $root 'Temp'
    $script:Pl.LogPath = Join-Path $script:Pl.LogDir ('palisade-' + (Get-Date -Format 'yyyyMMdd') + '.log')
    $script:Pl.JournalPath = Join-Path $root 'changes.jsonl'
    foreach ($n in @($script:Pl.StartupNotes)) { Write-PlLog $n 'Warn' }
    if ([string]$PSVersionTable.PSEdition -eq 'Core' -and [version]('{0}.{1}' -f $PSVersionTable.PSVersion.Major, $PSVersionTable.PSVersion.Minor) -lt $script:PlPwshSupported) {
        Write-PlLog ('PowerShell {0} is no longer supported by Microsoft and gets no security updates; use PowerShell {1} or later, or Windows PowerShell 5.1.' -f $PSVersionTable.PSVersion, $script:PlPwshSupported) 'Warn'
    }
    if ($script:PlModulePathWas) {
        Write-PlLog ('Windows PowerShell was started with the module folders of PowerShell 7; they were left out of the module path of this process. It was: ' + $script:PlModulePathWas) 'Info'
    }
}

function New-PlTempPath {
    <#
    .SYNOPSIS
        Returns a new, unique file path in Palisade's temp folder.
    .PARAMETER Extension
        File extension of the temporary file, with the dot.
    #>
    param([string]$Extension = '.tmp')
    $dir = $script:Pl.TempDir
    if (-not $dir) { $dir = [System.IO.Path]::GetTempPath() }
    return (Join-Path $dir ('bw-' + [guid]::NewGuid().ToString('N') + $Extension))
}

function Test-PlVirtualModel {
    <#
    .SYNOPSIS
        Tells from the maker and model Windows reports (Win32_ComputerSystem) whether this is a virtual machine.
    .DESCRIPTION
        HypervisorPresent does not tell: it is also true on a physical PC that runs Hyper-V or virtualization-based
        security. The names are those Hyper-V and Azure, VMware, VirtualBox, QEMU and KVM, Xen, Parallels, Amazon EC2
        and Google Compute Engine give their machines.
    .PARAMETER Manufacturer
        Win32_ComputerSystem.Manufacturer.
    .PARAMETER Model
        Win32_ComputerSystem.Model.
    #>
    param([string]$Manufacturer, [string]$Model)
    $mk = ([string]$Manufacturer).Trim(); $md = ([string]$Model).Trim()
    if ($mk -eq 'Microsoft Corporation' -and $md -eq 'Virtual Machine') { return $true }
    if ($mk -match '(?i)^(?:VMware|QEMU|Xen|Parallels|innotek|Amazon EC2|Google)\b') { return $true }
    if ($md -match '(?i)^(?:VMware|VirtualBox|KVM|HVM domU|Parallels|Google Compute Engine)\b|^Standard PC \((?:i440FX|Q35)\b') { return $true }
    return $false
}

function Get-PlOsArch {
    <#
    .SYNOPSIS
        Returns the processor architecture of Windows (AMD64, ARM64, x86), not that of this PowerShell.
    .DESCRIPTION
        PROCESSOR_ARCHITECTURE of a process names the architecture it runs as: x86 in a 32-bit PowerShell on 64-bit
        Windows, AMD64 in an x64 PowerShell emulated on Arm. The system environment holds the one of Windows; the
        SYSTEM hive is not redirected for 32-bit processes.
    #>
    $v = ''
    try { $v = [string](Get-PlRegValue -Path 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name 'PROCESSOR_ARCHITECTURE' -Default '') } catch { }
    if ($v) { return $v.Trim() }
    if ($env:PROCESSOR_ARCHITEW6432) { return [string]$env:PROCESSOR_ARCHITEW6432 }
    return [string]$env:PROCESSOR_ARCHITECTURE
}

function Get-PlEditionFamily {
    <#
    .SYNOPSIS
        Maps a Windows EditionID to its servicing family: LTSC, Home, Pro, Enterprise, Education, Server or Other.
    .PARAMETER EditionId
        Windows EditionID from the registry.
    #>
    param([string]$EditionId)
    $e = "$EditionId"
    if ($e -match '^(?:EnterpriseS|IoTEnterpriseS)') { return 'LTSC' }
    if ($e -match '^Core') { return 'Home' }
    if ($e -match '^Professional') { return 'Pro' }
    if ($e -match '^(?:Enterprise|IoTEnterprise|ServerRdsh)') { return 'Enterprise' }
    if ($e -match '^Education') { return 'Education' }
    if ($e -match '^Server') { return 'Server' }
    # Windows 10 S (Cloud, CloudN) and Windows 11 SE (CloudEdition) are built on Pro.
    if ($e -match '^Cloud') { return 'Pro' }
    return 'Other'
}

function Get-PlReleaseInfo {
    <#
    .SYNOPSIS
        Looks up a Windows build in the release table.
    .PARAMETER Build
        Windows build number.
    #>
    param([int]$Build)
    foreach ($r in $script:PlReleaseTable) { if ($r.Build -eq $Build) { return $r } }
    return $null
}

function Test-PlMinUpdate {
    <#
    .SYNOPSIS
        Tells whether this Windows has the monthly update that brought a setting, by build and update revision.
    .DESCRIPTION
        Windows 10 got some settings (Windows LAPS, the lockout of the Administrator account) through a monthly
        cumulative update, not a feature release, so the build number alone does not tell. The condition lists,
        for each build that received the update, the first update revision (UBR) that has it. A listed build
        needs at least that revision. A build that is not listed and is older than the newest listed one never
        received the update (it was out of support by then). A newer build has it.
    .PARAMETER Condition
        The minUpdate condition: date (yyyy-MM-dd of the update) and builds, a list of build, ubr and kb.
    .PARAMETER Build
        Windows build number.
    .PARAMETER Ubr
        Update revision of that build (the fourth part of the version).
    #>
    param($Condition, [int]$Build, [int]$Ubr)
    $date = [string](Get-PlField $Condition 'date' '')
    $newest = 0
    $entry = $null
    foreach ($e in @(Get-PlList (Get-PlField $Condition 'builds'))) {
        $b = [int](Get-PlField $e 'build' 0)
        if ($b -gt $newest) { $newest = $b }
        if ($b -eq $Build) { $entry = $e }
    }
    if ($Build -gt $newest) { return @{ Ok = $true; Reason = '' } }
    if ($null -eq $entry) {
        return @{ Ok = $false; Reason = ('Build {0} never received the update of {1} that brought this setting' -f $Build, $date) }
    }
    $need = [int](Get-PlField $entry 'ubr' 0)
    if ($Ubr -ge $need) { return @{ Ok = $true; Reason = '' } }
    # A release that got the change later than the others names its own day (Windows 10 in RA-RDPLOCKDISC, 1.35.0).
    $date = [string](Get-PlField $entry 'date' $date)
    $kb = [string](Get-PlField $entry 'kb' '')
    $what = '{0}.{1}' -f $Build, $need
    if ($kb) { $what += ', ' + $kb }
    return @{ Ok = $false; Reason = ('Requires the update of {0} ({1}) or later; this PC runs {2}.{3}' -f $date, $what, $Build, $Ubr) }
}

# The first build of Windows 11. Everything below it is Windows 10 (or a Windows Server of its time).
$script:PlFirstWindows11 = 22000

function Get-PlBuildNumber {
    <#
    .SYNOPSIS
        Returns the build number of the running Windows, or 0 on another operating system.
    .DESCRIPTION
        One registry value: -ListToggles needs no more, and the facts of Get-PlOsInfo take WMI questions.
    #>
    if ($null -ne $script:Pl.Os) { return [int]$script:Pl.Os.Build }
    if (-not $script:Pl.IsWindows) { return 0 }
    $build = 0
    [void][int]::TryParse([string](Get-PlRegValue -Path 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name 'CurrentBuildNumber' -Default '0'), [ref]$build)
    return $build
}

function Get-PlOsInfo {
    <#
    .SYNOPSIS
        Reads and caches facts about the running Windows: build, edition, domain join, Defender and firewall
        state.
    #>
    if ($null -ne $script:Pl.Os) { return $script:Pl.Os }
    $cv = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = 0
    [void][int]::TryParse([string](Get-PlRegValue -Path $cv -Name 'CurrentBuildNumber' -Default '0'), [ref]$build)
    $edition = [string](Get-PlRegValue -Path $cv -Name 'EditionID' -Default '')
    $info = [ordered]@{
        ComputerName   = $env:COMPUTERNAME
        Build          = $build
        Ubr            = [int](Get-PlRegValue -Path $cv -Name 'UBR' -Default 0)
        DisplayVersion = [string](Get-PlRegValue -Path $cv -Name 'DisplayVersion' -Default '')
        EditionId      = $edition
        Family         = (Get-PlEditionFamily -EditionId $edition)
        Caption        = ''
        ProductType    = 1
        Arch           = (Get-PlOsArch)
        DomainJoined   = $false
        FactErrors     = ''
        IsVirtualMachine = $false
        Domain         = ''
        EntraJoined    = $false
        MdmEnrolled    = $false
        ConsoleUser    = ''
        CurrentUser    = ([Environment]::UserDomainName + '\' + [Environment]::UserName)
        CurrentUserSid = ''
        RemoteDesktop  = $false
        RemotePS       = ($null -ne (Get-Variable -Name PSSenderInfo -ValueOnly -ErrorAction SilentlyContinue))
        # OpenSSH sets this for every session, also one that carries PowerShell remoting.
        RemoteSSH      = [bool]$env:SSH_CONNECTION
        IsAdmin        = $script:Pl.IsAdmin
        PSVersion      = $PSVersionTable.PSVersion.ToString()
        PSEdition      = [string]$PSVersionTable.PSEdition
        LastBoot       = $null
        Release        = $null
    }
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop
        $info.Caption = [string]$os.Caption
        $info.ProductType = [int]$os.ProductType
        $info.LastBoot = $os.LastBootUpTime
    }
    catch { }
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop
        $info.DomainJoined = [bool]$cs.PartOfDomain
        $info.IsVirtualMachine = Test-PlVirtualModel -Manufacturer ([string]$cs.Manufacturer) -Model ([string]$cs.Model)
        $info.Domain = [string]$cs.Domain
        $info.ConsoleUser = [string]$cs.UserName
    }
    catch {
        # Not "not in a domain": the checks for domain members then say why they were not evaluated.
        $info.DomainJoined = $null
        $info.FactErrors = 'Win32_ComputerSystem could not be read: ' + $_.Exception.Message
        Write-PlLog $info.FactErrors 'Warn'
    }
    # Win32_ComputerSystem names the user of the console session only; in a Remote Desktop session it is empty.
    # The user of the session Palisade runs in is then the owner of Explorer in that session.
    if (-not $info.ConsoleUser) { $info.ConsoleUser = Get-PlSessionUser }
    try { $info.EntraJoined = (@(Get-PlRegSubKeyNames -Path 'HKLM\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo').Count -gt 0) } catch { }
    try {
        foreach ($sub in @(Get-PlRegSubKeyNames -Path 'HKLM\SOFTWARE\Microsoft\Enrollments')) {
            $prov = Get-PlRegValue -Path ('HKLM\SOFTWARE\Microsoft\Enrollments\' + $sub) -Name 'ProviderID' -Default ''
            $st = Get-PlRegValue -Path ('HKLM\SOFTWARE\Microsoft\Enrollments\' + $sub) -Name 'EnrollmentState' -Default 0
            if ($prov -eq 'MS DM Server' -and $st -eq 1) { $info.MdmEnrolled = $true }
        }
    }
    catch { }
    try { $info.CurrentUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch { }
    $info.RemoteDesktop = Test-PlRemoteDesktopSession
    $info.Release = Get-PlReleaseInfo -Build $build
    $script:Pl.Os = [pscustomobject]$info
    return $script:Pl.Os
}

function Get-PlSessionUser {
    <#
    .SYNOPSIS
        Returns DOMAIN\user of the owner of Explorer in the session Palisade runs in, or '' when there is none.
    .DESCRIPTION
        For a Remote Desktop session, where Win32_ComputerSystem names no user. Explorer runs as the user who
        signed in to the session, also when Palisade itself was started elevated as another account.
    #>
    try {
        $sid = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
        foreach ($p in @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'explorer.exe'" -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)) {
            if ([int]$p.SessionId -ne $sid) { continue }
            $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop
            if ([int]$o.ReturnValue -eq 0 -and $o.User) { return ('{0}\{1}' -f $o.Domain, $o.User) }
        }
    }
    catch { Write-PlLog ('The user of this session could not be read: ' + $_.Exception.Message) 'Warn' }
    return ''
}

function Get-PlConsoleUserSid {
    <#
    .SYNOPSIS
        Returns the SID of the interactive console user when it differs from the elevated account.
    .DESCRIPTION
        SID of the interactive console user when it differs from the elevated account (UAC
        over-the-shoulder).
    #>
    $os = Get-PlOsInfo
    if ([string]::IsNullOrEmpty($os.ConsoleUser)) { return $null }
    if ($os.ConsoleUser -eq $os.CurrentUser) { return $null }
    try {
        $sid = (New-Object System.Security.Principal.NTAccount($os.ConsoleUser)).Translate([System.Security.Principal.SecurityIdentifier]).Value
        if (@(Get-PlRegSubKeyNames -Path 'HKU\').Count -gt 0) {
            if ((@(Get-PlRegSubKeyNames -Path 'HKU\') -contains $sid)) { return $sid }
        }
    }
    catch { }
    return $null
}

function Test-PlServiceAccountSid {
    <#
    .SYNOPSIS
        Returns $true for the SIDs of SYSTEM, LOCAL SERVICE and NETWORK SERVICE.
    .PARAMETER Sid
        A SID in its text form.
    #>
    param([string]$Sid)
    return ($Sid -match '^S-1-5-(?:18|19|20)$')
}

function Test-PlNoUser {
    <#
    .SYNOPSIS
        Returns $true when there is no user whose per-user settings Palisade could read (1.28.0).
    .DESCRIPTION
        Run as SYSTEM or another service account with nobody signed in at the console (a person signed in over
        Remote Desktop does not count), HKCU is the hive of that account. Its settings protect no person, and
        before 1.28.0 a profile applied then set them for SYSTEM alone. The per-user settings of the checks are
        then neither read nor changed.
    #>
    if ($script:Pl.TargetUserSid) { return $false }
    return (Test-PlServiceAccountSid -Sid ([string](Get-PlOsInfo).CurrentUserSid))
}

function Get-PlUserHiveSid {
    <#
    .SYNOPSIS
        Returns the SID of the hive Palisade reads and writes as HKCU: the console user's when Palisade runs as
        another account, else the account's own.
    #>
    if ($script:Pl.TargetUserSid) { return [string]$script:Pl.TargetUserSid }
    return [string](Get-PlOsInfo).CurrentUserSid
}

function Get-PlSidAccountName {
    <#
    .SYNOPSIS
        Returns DOMAIN\name of a SID, or the SID itself when Windows cannot name it.
    .PARAMETER Sid
        A SID in its text form.
    #>
    param([string]$Sid)
    if (-not $Sid) { return '' }
    try { return [string](New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value }
    catch { return $Sid }
}

function Get-PlProfilePath {
    <#
    .SYNOPSIS
        Returns the profile folder of an account from the profile list of Windows, or '' when it has none.
    .PARAMETER Sid
        The SID of the account.
    #>
    param([string]$Sid)
    if (-not $Sid) { return '' }
    $p = [string](Get-PlRegValue -Path ('HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $Sid) -Name 'ProfileImagePath' -Default '')
    if (-not $p) { return '' }
    return ([Environment]::ExpandEnvironmentVariables($p)).TrimEnd('\')
}

# Folders of the user whose settings Palisade reads, per SID and folder name (Get-PlUserFolder).
$script:PlUserFolders = $null

function Get-PlUserFolder {
    <#
    .SYNOPSIS
        Returns a folder of the user whose per-user settings Palisade reads, or '' when there is no such user.
    .DESCRIPTION
        [Environment]::GetFolderPath gives the folders of the account Palisade runs as. Started with the account
        of another person (UAC over-the-shoulder), under Administrator protection (a separate hidden account),
        or as SYSTEM with someone at the console, that account is not the user whose registry Palisade reads,
        and before 1.28.0 the files of one account were read with the registry of another. The folders of that
        user come from the User Shell Folders key of their hive, read unexpanded with %USERPROFILE% their profile folder, then
        from the Shell Folders key Explorer keeps for them, then from where Windows puts them by default.
        A folder named with a variable of another account (%HOMEPATH%, %OneDrive%) is taken from Shell Folders.
        The folder may not exist, and may be on another computer: neither is asked here, because that would open it
        (DoNotVerify since 1.33.0, https://learn.microsoft.com/en-us/dotnet/api/system.environment.specialfolderoption).
        Kept for the session, per user.
    .PARAMETER Name
        ApplicationData, LocalApplicationData, Desktop, Programs, MyDocuments, Startup or UserProfile.
    #>
    param([ValidateSet('ApplicationData', 'LocalApplicationData', 'Desktop', 'Programs', 'MyDocuments', 'Startup', 'UserProfile')][string]$Name)
    if (Test-PlNoUser) { return '' }
    $sid = [string]$script:Pl.TargetUserSid
    if (-not $sid) { return ([string][Environment]::GetFolderPath($Name, 'DoNotVerify')).TrimEnd('\') }
    if ($null -eq $script:PlUserFolders) { $script:PlUserFolders = (New-PlMap) }
    $ck = $sid + '|' + $Name
    if ($script:PlUserFolders.ContainsKey($ck)) { return $script:PlUserFolders[$ck] }
    $out = ''
    $prof = Get-PlProfilePath -Sid $sid
    if ($prof -and $Name -eq 'UserProfile') { $out = $prof }
    elseif ($prof) {
        $map = @{
            ApplicationData = @('AppData', 'AppData\Roaming'); LocalApplicationData = @('Local AppData', 'AppData\Local')
            Desktop = @('Desktop', 'Desktop'); MyDocuments = @('Personal', 'Documents')
            Programs = @('Programs', 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs')
            Startup = @('Startup', 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')
        }
        $sf = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\'
        # Raw: Windows would expand %USERPROFILE% with the variables of the account Palisade runs as.
        $t = [string](Get-PlRegValue -Path ($sf + 'User Shell Folders') -Name $map[$Name][0] -Default '' -Raw)
        if ($t) {
            $t = [regex]::Replace($t, '%USERPROFILE%', $prof.Replace('$', '$$'), 'IgnoreCase')
            foreach ($v in @(@('APPDATA', 'ApplicationData'), @('LOCALAPPDATA', 'LocalApplicationData'))) {
                if ($Name -eq $v[1] -or $t.IndexOf('%' + $v[0] + '%', [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
                $t = [regex]::Replace($t, '%' + $v[0] + '%', (Get-PlUserFolder -Name $v[1]).Replace('$', '$$'), 'IgnoreCase')
            }
            $machine = @('SystemDrive', 'SystemRoot', 'windir', 'ProgramData', 'PUBLIC', 'ALLUSERSPROFILE')
            $other = @([regex]::Matches($t, '%([^%]+)%') | ForEach-Object { $_.Groups[1].Value } | Where-Object { $machine -notcontains $_ })
            if ($other.Count -gt 0) { $t = '' } else { $t = [Environment]::ExpandEnvironmentVariables($t) }
        }
        if (-not $t) { $t = [string](Get-PlRegValue -Path ($sf + 'Shell Folders') -Name $map[$Name][0] -Default '') }
        if (-not $t) { $t = Join-Path $prof $map[$Name][1] }
        $out = $t.TrimEnd('\')
    }
    $script:PlUserFolders[$ck] = $out
    return $out
}

function Expand-PlUserEnv {
    <#
    .SYNOPSIS
        Puts the folders of the user whose settings Palisade reads in place of %USERPROFILE%, %APPDATA%,
        %LOCALAPPDATA%, %TEMP% and %TMP%, when that user is not the account Palisade runs as (1.28.0).
    .DESCRIPTION
        A command in that user's Run key that names %APPDATA% runs from their folder, not from the folder of the
        account that scans. Other variables are left as they are.
    .PARAMETER Text
        Text with %VARIABLE% references.
    #>
    param([string]$Text)
    if (-not $script:Pl.TargetUserSid -or [string]::IsNullOrEmpty($Text) -or $Text.IndexOf('%', [StringComparison]::Ordinal) -lt 0) { return $Text }
    foreach ($v in @(@('USERPROFILE', 'UserProfile', ''), @('APPDATA', 'ApplicationData', ''), @('LOCALAPPDATA', 'LocalApplicationData', ''),
            @('TEMP', 'LocalApplicationData', '\Temp'), @('TMP', 'LocalApplicationData', '\Temp'))) {
        if ($Text.IndexOf('%' + $v[0] + '%', [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        $f = Get-PlUserFolder -Name $v[1]
        if (-not $f) { continue }
        $Text = [regex]::Replace($Text, '%' + $v[0] + '%', ($f + $v[2]).Replace('$', '$$'), 'IgnoreCase')
    }
    return $Text
}

function Test-PlUserTarget {
    <#
    .SYNOPSIS
        Returns $true for a registry target in HKCU: a per-user setting, which is the setting of one user.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    #>
    param($Target)
    if ($null -eq $Target -or [string]$Target.kind -ne 'Registry') { return $false }
    return ([string]$Target.path -match '^(?i)(?:HKCU|HKEY_CURRENT_USER):?\\')
}

function Get-PlSearchTerms {
    <#
    .SYNOPSIS
        Splits what was typed in a search box into the terms to look for: one phrase, or several check ids.
    .DESCRIPTION
        Commas, semicolons, tabs and line breaks always separate terms, so a list of check ids pasted from a
        spreadsheet, a report or a risk register finds each of them. Spaces separate terms only when every
        word looks like a check id (letters and digits joined by hyphens, as in "LOG-SBL NET-LLMNR"); otherwise
        the words stay one phrase, so "screen lock" still looks for that phrase. Terms are trimmed, and a term
        given twice, in any case, is kept once.
    .PARAMETER Query
        What was typed.
    #>
    param([string]$Query)
    $terms = [System.Collections.Generic.List[string]]::new()
    if ([string]::IsNullOrWhiteSpace($Query)) { return [string[]]@() }
    foreach ($part in ($Query -split '[,;\t\r\n]+')) {
        $p = $part.Trim()
        if (-not $p) { continue }
        $words = @($p -split '\s+')
        $ids = @($words | Where-Object { $_ -match '^(?i)[a-z0-9]+(?:-[a-z0-9]+)+$' })
        $add = @($p)
        if ($words.Count -gt 1 -and $ids.Count -eq $words.Count) { $add = $words }
        foreach ($t in $add) { if ($terms -notcontains $t) { $terms.Add($t) } }
    }
    return [string[]]$terms.ToArray()
}

function Test-PlSearchMatch {
    <#
    .SYNOPSIS
        Says whether a row's search text holds any of the terms of a search, ignoring case.
    .DESCRIPTION
        No terms match every row. Each term is looked for as it is, anywhere in the text, so a part of an id
        ("NET-") finds every check whose id starts with it.
    .PARAMETER Text
        The search text of the row.
    .PARAMETER Terms
        The terms, from Get-PlSearchTerms.
    #>
    param([string]$Text, [string[]]$Terms)
    if (@($Terms).Count -eq 0) { return $true }
    foreach ($t in @($Terms)) { if ($Text.IndexOf([string]$t, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
    return $false
}

function Get-PlUserTargetSid {
    <#
    .SYNOPSIS
        Returns the SID of the person a registry target under HKU\<SID> belongs to, or '' for any other target
        (1.29.0).
    .DESCRIPTION
        Such a target is the copy of a per-user setting for a person signed in in another session
        (New-PlUserTargetCopy). Only the hives of people count: SIDs of local and domain accounts (S-1-5-21) and
        of Microsoft Entra ID accounts (S-1-12-1), not their _Classes hives and not the service accounts.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    #>
    param($Target)
    if ($null -eq $Target -or [string]$Target.kind -ne 'Registry') { return '' }
    $m = [regex]::Match([string]$Target.path, '^(?i)(?:HKU|HKEY_USERS):?\\(S-1-(?:5-21|12-1)(?:-\d+)+)\\')
    if ($m.Success) { return $m.Groups[1].Value.ToUpperInvariant() }
    return ''
}

function Test-PlPersonSid {
    <#
    .SYNOPSIS
        Returns $true for the SID of a person's account: local or domain (S-1-5-21) or Microsoft Entra ID (S-1-12-1).
    .PARAMETER Sid
        A SID in its text form.
    #>
    param([string]$Sid)
    return ($Sid -match '^(?i)S-1-(?:5-21|12-1)(?:-\d+)+$')
}

function New-PlUserTargetCopy {
    <#
    .SYNOPSIS
        Returns a copy of a per-user registry target that points at the hive of one person, HKU\<SID> (1.29.0).
    .DESCRIPTION
        The copy keeps every field of the catalog target; its path names the hive of that person instead of
        HKCU, and userSid says whose it is. Reads and writes then go to that hive whoever Palisade runs as, and the
        key of the copy (Get-PlTargetKey) differs from the key of the setting under HKCU.
    .PARAMETER Target
        A registry target under HKCU.
    .PARAMETER Sid
        The SID of the person.
    #>
    param($Target, [string]$Sid)
    $sub = ([string](Get-PlField $Target 'path')) -replace '^(?i)(?:HKCU|HKEY_CURRENT_USER):?\\', ''
    $h = (New-PlOrderedMap)
    if ($Target -is [System.Collections.IDictionary]) { foreach ($k in @($Target.Keys)) { $h[[string]$k] = $Target[$k] } }
    else { foreach ($pr in $Target.PSObject.Properties) { $h[$pr.Name] = $pr.Value } }
    $h['path'] = 'HKU\' + $Sid.ToUpperInvariant() + '\' + $sub
    $h['userSid'] = $Sid.ToUpperInvariant()
    return [pscustomobject]$h
}

function Get-PlHkcuTwin {
    <#
    .SYNOPSIS
        Returns the HKCU form of a per-user target under HKU\<SID>, for finding the catalog setting it copies, or
        $null for any other target (1.29.0).
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    #>
    param($Target)
    $sid = Get-PlUserTargetSid -Target $Target
    if (-not $sid) { return $null }
    $sub = ([string](Get-PlField $Target 'path')) -replace '^(?i)(?:HKU|HKEY_USERS):?\\[^\\]+\\', ''
    return [pscustomobject]@{ kind = 'Registry'; path = ('HKCU\' + $sub); name = [string](Get-PlField $Target 'name') }
}

function Test-PlUserHiveLoaded {
    <#
    .SYNOPSIS
        Returns $true when the registry hive of an account is loaded under HKU, as it is while that person is
        signed in.
    .PARAMETER Sid
        A SID in its text form.
    #>
    param([string]$Sid)
    if (-not $Sid) { return $false }
    foreach ($n in @(Get-PlRegSubKeyNames -Path 'HKU\')) { if ([string]::Equals([string]$n, $Sid, [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}

function Get-PlShellOwnerSids {
    <#
    .SYNOPSIS
        Returns the SID of the account of each Explorer process, in every session (1.29.0).
    .DESCRIPTION
        Throws when the processes cannot be listed. A process that ends while it is asked, or whose account
        cannot be read, is left out.
    #>
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($p in @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'explorer.exe'" -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)) {
        $o = $null
        try { $o = Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop } catch { continue }
        if ([int]$o.ReturnValue -eq 0 -and $o.Sid) { $out.Add(([string]$o.Sid).ToUpperInvariant()) }
    }
    return $out.ToArray()
}

function Get-PlDesktopUserSids {
    <#
    .SYNOPSIS
        Returns the SID of the person whose desktop this is: the account Explorer runs as in the session Palisade
        runs in, or the account of Palisade itself when there is no Explorer (1.33.0).
    .DESCRIPTION
        That is the account a browser runs as. It differs from the account of Palisade when another administrator
        typed a password into the elevation prompt, and with Administrator protection, which elevates to an account
        of its own. Only accounts of people are returned, never a service account or a group.
    #>
    $out = New-Object System.Collections.Generic.List[string]
    try {
        $here = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
        foreach ($p in @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'explorer.exe'" -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)) {
            if ([int]$p.SessionId -ne $here) { continue }
            $o = $null
            try { $o = Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop } catch { continue }
            if ([int]$o.ReturnValue -eq 0 -and $o.Sid -and -not $out.Contains([string]$o.Sid)) { $out.Add([string]$o.Sid) }
        }
    }
    catch { Write-PlLog ('The user of this desktop could not be read: ' + $_.Exception.Message) 'Warn' }
    if ($out.Count -eq 0) { $out.Add([string](Get-PlOsInfo).CurrentUserSid) }
    return @($out | Where-Object { Test-PlPersonSid -Sid $_ })
}

function Test-PlInDataDir {
    <#
    .SYNOPSIS
        Returns $true for a file or folder inside Palisade's data folder, and for that folder itself (1.33.0).
    .PARAMETER Path
        The full path.
    #>
    param([string]$Path)
    if (-not $Path -or -not $script:Pl.DataDir) { return $false }
    try {
        $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
        $root = [System.IO.Path]::GetFullPath([string]$script:Pl.DataDir).TrimEnd('\', '/')
    }
    catch { return $false }
    if ([string]::Equals($full, $root, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    return $full.StartsWith($root + [System.IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)
}

function Grant-PlFileRead {
    <#
    .SYNOPSIS
        Lets the given accounts read one file of the data folder, and nothing else (1.33.0).
    .DESCRIPTION
        Only administrators may use the data folder, and a browser does not run as one: Edge and Chrome start
        themselves again without administrator rights, and a page they may not read is reported as not found. Reading
        needs an entry on the file alone, as Windows does not check the folders above it for a user who has the
        right to bypass traverse checking, which everybody has unless a policy took it away. The folder still cannot
        be listed and the file still cannot be changed. The next start takes the entry away (Repair-PlDataAccess).
    .PARAMETER Path
        The file, in the data folder.
    .PARAMETER Sids
        The accounts, as SIDs.
    #>
    param([string]$Path, [string[]]$Sids)
    if (-not (Test-PlInDataDir -Path $Path) -or -not [System.IO.File]::Exists($Path)) { throw ('Not a file of the data folder: ' + $Path) }
    $acl = Get-PlFileAccess -Path $Path
    foreach ($s in @($Sids)) {
        if (-not (Test-PlPersonSid -Sid $s)) { continue }
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($s)), [System.Security.AccessControl.FileSystemRights]::Read, [System.Security.AccessControl.AccessControlType]::Allow)))
    }
    Set-PlFileAccess -Path $Path -Acl $acl
}

function Get-PlDesktopShell {
    <#
    .SYNOPSIS
        Returns the object through which the Explorer that shows the desktop starts a program, or $null when there is
        no desktop (1.33.0).
    .DESCRIPTION
        What Explorer starts runs as the person at the desktop, without administrator rights, as Raymond Chen
        describes it: https://devblogs.microsoft.com/oldnewthing/20131118-00/?p=2643. 8 is SWC_DESKTOP, the desktop
        window, and 1 is SWFO_NEEDDISPATCH, which asks for its object.
    #>
    $h = 0
    $w = (New-Object -ComObject Shell.Application).Windows().FindWindowSW(0, 0, 8, [ref]$h, 1)
    if ($null -eq $w) { return $null }
    return $w.Document.Application
}

function Open-PlOnDesktop {
    <#
    .SYNOPSIS
        Lets the desktop open a file, a program or a Settings page; returns $false when it could not be asked (1.33.0).
    .DESCRIPTION
        Two reasons not to open them from here when Palisade is elevated. Which program opens a file or a link is
        looked up in the registry of the user, which every program of that user can write, and that program would run
        with administrator rights (ATT&CK T1548.002). And a browser gives those rights up, so it runs as the person at
        the desktop anyway. There is no way back to opening it elevated: the caller says what was not opened.
    .PARAMETER File
        What to open: the full path of a file or program, or an ms-settings: link.
    .PARAMETER Arguments
        Arguments for a program.
    #>
    param([string]$File, [string]$Arguments = '')
    try {
        $shell = Get-PlDesktopShell
        if ($null -eq $shell) { Write-PlLog ('Not opened, as this session has no desktop: ' + $File) 'Warn'; return $false }
        if ($Arguments) { [void]$shell.ShellExecute($File, $Arguments) } else { [void]$shell.ShellExecute($File) }
        return $true
    }
    catch { Write-PlLog ('The desktop did not open {0}: {1}' -f $File, $_.Exception.Message) 'Warn'; return $false }
}

function Start-PlTool {
    <#
    .SYNOPSIS
        Starts a program of Windows with a window, by its full path (1.33.0).
    .DESCRIPTION
        Start-Process asks the shell to start it, and the shell looks in the registry of the user first for how a
        program is started. An elevated Palisade starts the file itself. Without administrator rights the shell is
        asked, as it is what shows the elevation prompt of a program that needs one.
    .PARAMETER FilePath
        Full path of the program.
    .PARAMETER Arguments
        Its command line, quoted by the caller.
    #>
    param([string]$FilePath, [string]$Arguments = '')
    if (-not $script:Pl.IsAdmin) {
        if ($Arguments) { Start-Process -FilePath $FilePath -ArgumentList $Arguments } else { Start-Process -FilePath $FilePath }
        return
    }
    $i = New-Object System.Diagnostics.ProcessStartInfo
    $i.FileName = $FilePath
    $i.Arguments = $Arguments
    $i.UseShellExecute = $false
    $i.WorkingDirectory = [Environment]::GetFolderPath('System')
    $p = [System.Diagnostics.Process]::Start($i)
    if ($null -ne $p) { $p.Dispose() }
}

function Get-PlOtherUserSids {
    <#
    .SYNOPSIS
        Returns the SIDs of the other people signed in on the PC, whose per-user settings Palisade judges and
        changes besides those of the user it reads as HKCU (1.29.0).
    .DESCRIPTION
        A person counts as signed in while Explorer runs as them in a session (at the console, over Remote
        Desktop, or switched away from) and their hive is loaded under HKU. Not counted: the user whose settings
        Palisade reads as HKCU (Get-PlUserHiveSid), service accounts, and people with a shell other than Explorer.
        Without elevation the hives of other people cannot be opened, so the list is empty. Read once per scan,
        and once per task of the window, which starts with empty caches.
    #>
    if (-not $script:Pl.IsAdmin) { return @() }
    $r = $null
    try {
        $r = Get-PlCachedValue -Key 'OtherUsers' -Fetch {
            $mine = ''
            if (-not (Test-PlNoUser)) { $mine = Get-PlUserHiveSid }
            $loaded = (New-PlMap)
            foreach ($n in @(Get-PlRegSubKeyNames -Path 'HKU\')) { $loaded[[string]$n] = $true }
            $found = [System.Collections.Generic.List[string]]::new()
            $owners = @()
            # Logged once: the list is kept, empty, for the rest of the scan.
            try { $owners = @(Get-PlShellOwnerSids) }
            catch { Write-PlLog ('The people signed in in other sessions could not be read: ' + $_.Exception.Message) 'Warn' }
            foreach ($sid in $owners) {
                $sid = ([string]$sid).ToUpperInvariant()
                if (-not (Test-PlPersonSid -Sid $sid) -or -not $loaded.ContainsKey($sid)) { continue }
                if ([string]::Equals($sid, $mine, [StringComparison]::OrdinalIgnoreCase) -or $found.Contains($sid)) { continue }
                $found.Add($sid)
            }
            @{ Sids = [string[]]@($found | Sort-Object) }
        }
    }
    catch {
        Write-PlLog ('The people signed in in other sessions could not be read: ' + $_.Exception.Message) 'Warn'
        return @()
    }
    return @($r.Sids)
}

function Get-PlNoUserText {
    <#
    .SYNOPSIS
        Says why a per-user setting is not read: Palisade runs as a service account with nobody at the console.
    #>
    return ('Palisade runs as {0} and nobody is signed in at the console, so there is no user whose per-user settings it could read: those of {0} protect nobody. Run it while the user is signed in at the console, or in the session of that user.' -f (Get-PlSidAccountName -Sid ([string](Get-PlOsInfo).CurrentUserSid)))
}
#endregion
