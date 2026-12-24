#region ---------------------------------------------------------------- Catalog & evaluation

# The catalog and the inventory rules are read-only data. They are parsed once per runspace and kept here,
# outside $script:Pl, because Initialize-PlState (run by the GUI worker before every task, and by every test)
# would otherwise parse ~700 KB of JSON again each time. Nothing may modify the parsed objects.
if ($null -eq $script:PlStatic) { $script:PlStatic = (New-PlMap) }

function Get-PlCatalog {
    <#
    .SYNOPSIS
        Parses the embedded check catalog once per process and returns it.
    #>
    if ($null -eq $script:Pl.Catalog) {
        if ($null -eq $script:PlStatic['Catalog']) {
            $cat = ConvertFrom-PlJson -Json $script:PlCatalogJson
            $idx = (New-PlMap)
            foreach ($c in @($cat.checks)) { $idx[[string]$c.id] = $c }
            $cats = (New-PlMap)
            foreach ($c in @($cat.categories)) { $cats[[string]$c.id] = [string]$c.name }
            $script:PlStatic['CheckIndex'] = $idx
            $script:PlStatic['CategoryNames'] = $cats
            $script:PlStatic['Catalog'] = $cat
        }
        $script:Pl.CheckIndex = $script:PlStatic['CheckIndex']
        $script:Pl.CategoryNames = $script:PlStatic['CategoryNames']
        $script:Pl.Catalog = $script:PlStatic['Catalog']
    }
    return $script:Pl.Catalog
}

function Get-PlRules {
    <#
    .SYNOPSIS
        Parses the embedded inventory heuristics once per process and returns them.
    #>
    if ($null -eq $script:Pl.Rules) {
        if ($null -eq $script:PlStatic['Rules']) { $script:PlStatic['Rules'] = ConvertFrom-PlJson -Json $script:PlRulesJson }
        $script:Pl.Rules = $script:PlStatic['Rules']
    }
    return $script:Pl.Rules
}

function Test-PlRuleUnion {
    <#
    .SYNOPSIS
        Returns $false only when no pattern of a list of rules can match the text, and $true when one may.
    .DESCRIPTION
        One pattern made of every pattern of the list, each in a group of its own, answers in one test what
        the patterns answer one by one, because none of them refers back to a group (tests/test_rules.py
        holds that). Nearly every name, path and command line matches no rule, and calling a function costs
        far more than the match, so callers test the union first and the rules one by one only when it
        matches. A union that runs into the match timeout, or that cannot be built, answers $true: the rules
        are then tested one by one as before, each with its own timeout, and nothing is counted here.
    .PARAMETER Name
        The list of the rules (rmm, argRules).
    .PARAMETER Text
        Text to test.
    #>
    param([string]$Name, [string]$Text)
    $key = 'RuleUnion|' + $Name
    $u = $script:Pl.Cache[$key]
    if ($null -eq $u) {
        $parts = foreach ($r in @((Get-PlRules).$Name)) {
            $re = [string](Get-PlField $r 're' '')
            if ($re) { '(?:' + $re + ')' }
        }
        $u = (@($parts) -join '|')
        $script:Pl.Cache[$key] = $u
    }
    if (-not $u) { return $false }
    try {
        $re = $script:Pl.RegexCache[$u]
        if ($null -eq $re) { $re = Get-PlRegex -Pattern $u }
        return $re.IsMatch($Text)
    }
    catch { return $true }
}

function Get-PlCheckById {
    <#
    .SYNOPSIS
        Finds a catalog check by its id.
    .PARAMETER Id
        Check id.
    #>
    param([string]$Id)
    [void](Get-PlCatalog)
    if ($script:Pl.CheckIndex.ContainsKey($Id)) { return $script:Pl.CheckIndex[$Id] }
    return $null
}

# The sort order of severities and statuses, built once rather than at each call (Get-PlSeverityRank, Get-PlStatusRank).
# Names compare without regard to case, as the @{} each call used to build compared them.
$script:PlSeverityRanks = @{ Critical = 5; High = 4; Medium = 3; Low = 2; Info = 1; None = 0 }
$script:PlStatusRanks = @{ Fail = 1; Error = 2; Warn = 3; NeedsAdmin = 4; Info = 5; Pass = 6; 'N/A' = 7 }

function Get-PlSeverityRank {
    <#
    .SYNOPSIS
        Turns a severity name into a number for sorting.
    .PARAMETER Severity
        Severity name.
    #>
    param([string]$Severity)
    if ($script:PlSeverityRanks.ContainsKey($Severity)) { return $script:PlSeverityRanks[$Severity] }
    return 0
}

function Get-PlStatusRank {
    <#
    .SYNOPSIS
        Turns a status name into a number for sorting (failures first).
    .PARAMETER Status
        Status name.
    #>
    param([string]$Status)
    if ($script:PlStatusRanks.ContainsKey($Status)) { return $script:PlStatusRanks[$Status] }
    return 8
}

function Get-PlThirdPartyAv {
    <#
    .SYNOPSIS
        Returns the name of an enabled non-Microsoft antivirus registered in Security Center, or $null.
    .DESCRIPTION
        Name of an enabled non-Microsoft AV registered in Security Center, or $null.
    #>
    if (-not $script:Pl.Cache.ContainsKey('ThirdPartyAv')) {
        $name = $null
        try {
            foreach ($p in @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'AntiVirusProduct' -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)) {
                $dn = [string]$p.displayName
                if ($dn -match '(?i)windows defender|microsoft defender') { continue }
                $hex = '{0:X6}' -f [int]$p.productState
                if ($hex.Substring(2, 2) -eq '10' -or $hex.Substring(2, 2) -eq '11') { $name = $dn; break }
            }
        }
        catch { }
        $script:Pl.Cache['ThirdPartyAv'] = $name
    }
    return $script:Pl.Cache['ThirdPartyAv']
}

function Get-PlThirdPartyFirewall {
    <#
    .SYNOPSIS
        Returns the name of an enabled non-Microsoft firewall registered in Security Center, or $null.
    .DESCRIPTION
        Name of an enabled non-Microsoft firewall registered in Security Center, or $null. productState is
        an undocumented bit field; byte 2 = 0x10/0x11 means enabled (same decoding as AV).
    #>
    if (-not $script:Pl.Cache.ContainsKey('ThirdPartyFw')) {
        $name = $null
        try {
            foreach ($p in @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'FirewallProduct' -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)) {
                $dn = [string]$p.displayName
                if ($dn -match '(?i)windows (defender )?firewall|microsoft defender') { continue }
                $hex = '{0:X6}' -f [int]$p.productState
                if ($hex.Substring(2, 2) -eq '10' -or $hex.Substring(2, 2) -eq '11') { $name = $dn; break }
            }
        }
        catch { }
        $script:Pl.Cache['ThirdPartyFw'] = $name
    }
    return $script:Pl.Cache['ThirdPartyFw']
}

function Get-PlMissingMpPrefs {
    <#
    .SYNOPSIS
        Returns the Defender preferences a check reads when this Defender has none of them, and nothing otherwise.
    .DESCRIPTION
        Get-MpPreference lists every setting the installed Defender platform knows. A check whose settings are all
        missing from it judges a feature this Defender does not have. When only some are missing the check is
        judged on the rest, and when Get-MpPreference cannot be read nothing is decided here: the check then says
        what went wrong.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    #>
    param($Check)
    $names = @(@(Get-PlList (Get-PlField $Check 'targets')) | Where-Object { [string](Get-PlField $_ 'kind') -eq 'MpPref' } | ForEach-Object { [string](Get-PlField $_ 'name') })
    if ($names.Count -eq 0) { return @() }
    try { $p = Get-PlMpPreference } catch { return @() }
    if ($null -eq $p) { return @() }
    $gone = @($names | Where-Object { $null -eq $p.PSObject.Properties[$_] })
    if ($gone.Count -lt $names.Count) { return @() }
    return $gone
}

function Test-PlPolicyKnown {
    <#
    .SYNOPSIS
        Tells whether a policy file of this PC (an ADMX file under Windows\PolicyDefinitions) names a value (1.36.0).
    .DESCRIPTION
        Monthly updates bring new policies together with their ADMX files, so the file tells whether this Windows
        has one without a list of revisions. A file that is missing or cannot be read says nothing: the answer is
        then yes, and the check is judged as before. Kept for the scan.
    .PARAMETER File
        Name of the ADMX file.
    .PARAMETER Name
        Name of the registry value the policy writes.
    #>
    param([string]$File, [string]$Name)
    try {
        $text = Get-PlCachedValue -Key ('Admx:' + $File) -Fetch { Read-PlPolicyFile -File $File }
    }
    catch {
        Write-PlLog ('The policy file {0} could not be read: {1}' -f $File, $_.Exception.GetBaseException().Message) 'Info'
        return $true
    }
    if (-not $text) { return $true }
    return ($text.IndexOf(('"' + $Name + '"'), [StringComparison]::OrdinalIgnoreCase) -ge 0)
}

function Read-PlPolicyFile {
    <#
    .SYNOPSIS
        Returns the text of an ADMX file of this PC.
    .PARAMETER File
        Name of the file under Windows\PolicyDefinitions.
    #>
    param([string]$File)
    return [System.IO.File]::ReadAllText((Join-Path (Join-Path $env:SystemRoot 'PolicyDefinitions') $File))
}

function Test-PlOtherWindows {
    <#
    .SYNOPSIS
        Tells on Windows 10 whether a check is about a setting that only another version of Windows has (1.36.0).
    .DESCRIPTION
        Such a check shows N/A whatever is done on the PC, so the lists of the window leave it out until it is
        asked for, and -ListToggles does not offer it. A setting that an update of this release brings is not
        meant: that the update is missing is worth knowing. On Windows 11 the answer is always no.
    .PARAMETER Check
        The catalog check.
    .PARAMETER Build
        Windows build number; that of this PC when left out.
    #>
    param($Check, [int]$Build = 0)
    if ($Build -eq 0) { $Build = Get-PlBuildNumber }
    if ($Build -eq 0 -or $Build -ge $script:PlFirstWindows11) { return $false }
    $applies = Get-PlField $Check 'applies'
    if ($null -eq $applies) { return $false }
    $r = Get-PlFieldMap $applies
    if ($null -ne $r['win10']) { $r = Get-PlFieldMap $r['win10'] }
    if ($null -ne $r['minBuild'] -and $Build -lt [int]$r['minBuild']) { return $true }
    if ($null -ne $r['maxBuild'] -and $Build -gt [int]$r['maxBuild']) { return $true }
    if ($null -ne $r['minUpdate']) {
        $has = @(Get-PlList (Get-PlField $r['minUpdate'] 'builds') | ForEach-Object { [int](Get-PlField $_ 'build' 0) })
        if ($has -notcontains $Build -and $Build -lt ($has | Measure-Object -Maximum).Maximum) { return $true }
    }
    $pf = $r['policy']
    return ($null -ne $pf -and -not (Test-PlPolicyKnown -File ([string](Get-PlField $pf 'file')) -Name ([string](Get-PlField $pf 'name'))))
}

function Test-PlApplies {
    <#
    .SYNOPSIS
        Decides whether a check applies to this PC (build, edition, domain join, Defender or firewall in
        use).
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    #>
    param($Check)
    $applies = Get-PlField $Check 'applies'
    if ($null -eq $applies) { return (Test-PlUserApplies -Check $Check) }
    # Every condition read at once (Get-PlFieldMap): a missing one reads as $null.
    $a = Get-PlFieldMap $applies
    $os = Get-PlOsInfo
    # A setting can come to Windows 10 with another update than to Windows 11, or not at all, while the check names the
    # release of Windows 11 it was made for. Its win10 entry then stands for the conditions on the release (minBuild,
    # maxBuild, minUpdate, why) on every build before Windows 11, which never reads it (1.36.0).
    $r = $a
    if ($null -ne $a['win10'] -and $os.Build -lt $script:PlFirstWindows11) { $r = Get-PlFieldMap $a['win10'] }
    # What this release or edition does instead, said after the reason (WMIC is part of Windows 10, for example).
    $why = [string]$r['why']
    if ($why) { $why = ' ' + $why }
    $min = $r['minBuild']
    if ($null -ne $min -and $os.Build -lt [int]$min) {
        # Named as the release people know, with the build this PC runs: "Requires build 22621" alone says little.
        $rel = Get-PlReleaseInfo -Build ([int]$min)
        $what = 'build ' + [string]$min
        if ($null -ne $rel) { $what = ('{0} (build {1})' -f [string]$rel.Name, $min) }
        return @{ Applies = $false; Reason = ('Requires {0} or later; this PC runs build {1}.{2}' -f $what, $os.Build, $why) }
    }
    # minUbr: the setting came with a cumulative update of the release minBuild names; later builds have it.
    $mu = $r['minUbr']
    if ($null -ne $mu -and $null -ne $min -and $os.Build -eq [int]$min -and [int]$os.Ubr -lt [int]$mu) {
        $rel = Get-PlReleaseInfo -Build ([int]$min)
        $what = ''
        if ($null -ne $rel) { $what = ', an update of ' + [string]$rel.Name }
        return @{ Applies = $false; Reason = ('Requires build {0}.{1} or later{2}; this PC runs build {0}.{3}.{4}' -f $min, $mu, $what, $os.Ubr, $why) }
    }
    $max = $r['maxBuild']
    if ($null -ne $max -and $os.Build -gt [int]$max) {
        $rel = Get-PlReleaseInfo -Build ([int]$max)
        $what = 'build ' + [string]$max
        if ($null -ne $rel) { $what = ('{0} (build {1})' -f [string]$rel.Name, $max) }
        return @{ Applies = $false; Reason = ('Applies up to {0}; this PC runs build {1}.{2}' -f $what, $os.Build, $why) }
    }
    $mu = $r['minUpdate']
    if ($null -ne $mu) {
        $u = Test-PlMinUpdate -Condition $mu -Build ([int]$os.Build) -Ubr ([int]$os.Ubr)
        if (-not $u.Ok) { return @{ Applies = $false; Reason = ([string]$u.Reason + '.' + $why) } }
    }
    $pf = $r['policy']
    if ($null -ne $pf -and -not (Test-PlPolicyKnown -File ([string](Get-PlField $pf 'file')) -Name ([string](Get-PlField $pf 'name')))) {
        return @{ Applies = $false; Reason = ('Windows 10 on this PC does not have this policy: {0} is not in its policy file {1}. The check applies once a Windows update brings it.{2}' -f (Get-PlField $pf 'name'), (Get-PlField $pf 'file'), $why) }
    }
    $fams = @(Get-PlList $a['families'])
    if ($fams.Count -gt 0 -and $fams -notcontains $os.Family) { return @{ Applies = $false; Reason = ('Applies to ' + ($fams -join '/') + ' editions only; this PC runs ' + [string]$os.EditionId + '.' + $why) } }
    $nf = @(Get-PlList $a['notFamilies'])
    if ($nf -contains $os.Family) { return @{ Applies = $false; Reason = ('Not supported on ' + $os.Family + ' edition.' + $why) } }
    $dj = $a['domainJoined']
    if ($null -ne $dj -and [bool]$dj) {
        if ($null -eq $os.DomainJoined) { return @{ Applies = $false; Reason = ('For domain-joined devices; whether this one is could not be read (' + [string]$os.FactErrors + ')') } }
        if (-not $os.DomainJoined) { return @{ Applies = $false; Reason = 'Domain-joined devices only' } }
    }
    # Some programs apply a policy only on a managed PC (Microsoft Edge, for SmartScreen): elsewhere the value
    # is written and read back, and nothing enforces it.
    if ([bool]$a['managed'] -and -not [bool]$os.MdmEnrolled -and -not [bool]$os.EntraJoined -and $os.DomainJoined -ne $true) {
        if ($null -eq $os.DomainJoined) { return @{ Applies = $false; Reason = ('Enforced only on PCs joined to a domain or to Microsoft Entra ID, or enrolled in device management (MDM); whether this one is joined could not be read (' + [string]$os.FactErrors + ')') } }
        return @{ Applies = $false; Reason = ('Enforced only on PCs joined to a domain or to Microsoft Entra ID, or enrolled in device management (MDM); this PC is none of these.' + $why) }
    }
    # Joined to Active Directory or to Microsoft Entra ID (Windows LAPS backs up to either).
    $jn = $a['joined']
    if ($null -ne $jn -and [bool]$jn -and -not [bool]$os.EntraJoined) {
        if ($null -eq $os.DomainJoined) { return @{ Applies = $false; Reason = ('For devices joined to a domain or to Microsoft Entra ID; whether this one is joined to a domain could not be read (' + [string]$os.FactErrors + ')') } }
        if (-not $os.DomainJoined) { return @{ Applies = $false; Reason = 'Devices joined to a domain or to Microsoft Entra ID only' } }
    }
    if ([bool]$a['defender']) {
        # What Defender says of itself comes first, as in AV-DEFACTIVE: with the running mode Normal it protects the
        # PC, and its settings count, whatever else is registered as on (1.33.0).
        $mode = ''
        try { $mode = [string](Get-PlMpStatus).AMRunningMode } catch { }
        if ($mode -ne 'Normal') {
            $av = Get-PlThirdPartyAv
            if ($av) { return @{ Applies = $false; Reason = "Third-party antivirus is primary ($av); Windows switched Defender off or made it passive" } }
            if ($mode -match '(?i)passive') { return @{ Applies = $false; Reason = "Defender running mode: $mode" } }
        }
        # A setting that this Defender does not have yet: Defender's platform is updated apart from Windows, and the
        # newer settings (brute-force protection, the network inspection parsers) come with a platform update.
        $gone = @(Get-PlMissingMpPrefs -Check $Check)
        if ($gone.Count -gt 0) {
            return @{ Applies = $false; Reason = ('Microsoft Defender on this PC does not have {0} {1}; a newer Defender platform, which Windows Update installs, brings it.' -f $(if ($gone.Count -eq 1) { 'the setting' } else { 'the settings' }), ($gone -join ', ')) }
        }
    }
    if ([bool]$a['windowsFirewall']) {
        $fw = Get-PlThirdPartyFirewall
        if ($fw) { return @{ Applies = $false; Reason = "Third-party firewall is registered and enabled ($fw)" } }
    }
    # What is missing is named (requiresText), so a check that does not apply says which program, service or
    # enrolment it needs, as the conditions above name the release or the edition. The sentence is the whole reason:
    # why says what a release or an edition does instead, which is not what a missing program is about.
    $need = [string]$a['requiresText']
    $svc = [string]$a['service']
    if ($svc -and -not (Test-PlServiceInstalled -Name $svc)) {
        if (-not $need) { $need = ('The {0} service is not installed on this PC.' -f $svc) }
        # Status: Pass when the check switches off something risky that is not there (serviceAbsent), N/A otherwise.
        return @{ Applies = $false; Reason = $need; Status = $(if ($a.ContainsKey('serviceAbsent')) { [string]$a['serviceAbsent'] } else { 'N/A' }) }
    }
    $fn = [string]$a['requiresFn']
    if ($fn) {
        if (-not [bool](& $fn)) {
            if (-not $need) { $need = 'A program this check needs is not installed on this PC.' }
            # As for a service: Pass when what is missing is the risk the check switches off (requiresAbsent, 1.24.0).
            return @{ Applies = $false; Reason = $need; Status = $(if ($a.ContainsKey('requiresAbsent')) { [string]$a['requiresAbsent'] } else { 'N/A' }) }
        }
    }
    return (Test-PlUserApplies -Check $Check)
}

function Test-PlUserApplies {
    <#
    .SYNOPSIS
        Decides whether a check of per-user settings applies: not when Palisade runs as a service account with
        nobody at the console (1.28.0).
    .DESCRIPTION
        A check whose every target is a per-user setting does not apply then, and says why. A check that also
        has settings of the PC is judged on those (Get-PlCheckTargets leaves the per-user ones out). Since 1.29.0
        a check of per-user settings applies when someone is signed in in another session, as it is judged on
        their settings (Get-PlOtherUserSids).
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    #>
    param($Check)
    if (Test-PlNoUser) {
        $ts = @(Get-PlList (Get-PlField $Check 'targets'))
        # 1.29.0: the people signed in over Remote Desktop still have settings to judge.
        if ($ts.Count -gt 0 -and @($ts | Where-Object { -not (Test-PlUserTarget -Target $_) }).Count -eq 0 -and @(Get-PlOtherUserSids).Count -eq 0) {
            return @{ Applies = $false; Reason = (Get-PlNoUserText) }
        }
    }
    return @{ Applies = $true; Reason = '' }
}

function Get-PlCheckTargets {
    <#
    .SYNOPSIS
        Returns a check's targets, computing them for checks whose targets depend on the machine.
    .DESCRIPTION
        A per-user setting (HKCU) is the setting of the user Palisade reads as HKCU. Since 1.29.0, run elevated, it
        is followed by a copy for each other person signed in (Get-PlOtherUserSids, New-PlUserTargetCopy), so a
        check is judged, and a profile applied, for everyone signed in on the PC.
        A policy value that decides instead of a local value (field local, 1.33.0) is a target only while it is
        set: a PC without the policy has nothing there to judge, and Palisade does not add one.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER NoOtherUsers
        Leave out the copies for other people, and keep the policy values that are not set: for what describes the
        PC, such as a reference snapshot, where a value that appears later has to show.
    #>
    param($Check, [switch]$NoOtherUsers)
    $fn = [string]$Check.targetsFn
    if ($fn) { return @(& $fn) }
    $ts = @(Get-PlList $Check.targets)
    if ($ts.Count -eq 0) { return $ts }
    if (-not $NoOtherUsers -and @($ts | Where-Object { $null -ne $_.local }).Count -gt 0) {
        $ts = @(foreach ($t in $ts) {
                if ($null -ne $t.local) {
                    # A value that cannot be read stays a target: its row says so.
                    try { if (-not [bool](Get-PlTargetState $t).Exists) { continue } } catch { }
                }
                $t
            })
    }
    # A path under HKLM is no setting of a user: most settings are told without a call.
    $users = @(foreach ($t in $ts) { if (-not ([string]$t.path).StartsWith('HKLM\', [StringComparison]::Ordinal) -and (Test-PlUserTarget -Target $t)) { $t } })
    if ($users.Count -eq 0) { return $ts }
    $others = @()
    if (-not $NoOtherUsers) { $others = @(Get-PlOtherUserSids) }
    # 1.28.0: run as a service account with nobody at the console, HKCU is that account's hive; its per-user
    # settings are neither judged nor changed (Test-PlNoUser).
    $noUser = Test-PlNoUser
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($t in $ts) { if (-not $noUser -or -not (Test-PlUserTarget -Target $t)) { $out.Add($t) } }
    foreach ($sid in $others) { foreach ($t in $users) { $out.Add((New-PlUserTargetCopy -Target $t -Sid $sid)) } }
    return $out.ToArray()
}

function Join-PlTip {
    <#
    .SYNOPSIS
        Joins the What it does, Side effects and Before you apply parts of a tooltip, skipping empty ones.
    .DESCRIPTION
        Joins the labeled tooltip parts, skipping empty ones and advice that repeats the side effects.
    .PARAMETER Does
        What the check or action does, in one or two sentences.
    .PARAMETER SideEffects
        The side effects people may notice after the change.
    .PARAMETER Advice
        The catalog advice to read before applying (impactNote); left out when it repeats the side effects.
    #>
    param([string]$Does, [string]$SideEffects, [string]$Advice = '')
    $parts = [System.Collections.Generic.List[string]]::new()
    if ($Does) { $parts.Add('What it does: ' + $Does) }
    if ($SideEffects) { $parts.Add('Side effects: ' + $SideEffects) }
    if ($Advice -and $Advice -ne $SideEffects) { $parts.Add('Before you apply: ' + $Advice) }
    return ($parts -join "`r`n`r`n")
}

function Get-PlCheckAdvice {
    <#
    .SYNOPSIS
        Returns the catalog advice to read before applying a check, or nothing when it would only repeat
        the side effects.
    .DESCRIPTION
        The advice is the check's impactNote. The catalog marks notes that are generic or say nothing the
        side-effect text does not already say with quietNote, and those are left out.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    #>
    param($Check)
    if ([bool](Get-PlField $Check 'quietNote' $false)) { return '' }
    return [string](Get-PlField $Check 'impactNote' '')
}

function New-PlResult {
    <#
    .SYNOPSIS
        Creates the result object of a check with everything the GUI, reports and plans need.
    .DESCRIPTION
        The fields of the check are read at once (Get-PlFieldMap). Advice is what Get-PlCheckAdvice gives; Tip, the
        tooltip of the check, joins what it does, its side effects and that advice (Join-PlTip).
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Fields
        The fields of the check as Get-PlFieldMap gives them, when the caller has them already.
    #>
    param($Check, $Fields)
    [void](Get-PlCatalog)
    $f = $Fields
    if ($null -eq $f) { $f = Get-PlFieldMap $Check }
    $cat = [string]$f['cat']
    # Lists as Get-PlList gives them, without a call for each of the four.
    $attack = @(); if ($null -ne $f['attack']) { $attack = @($f['attack']) }
    $profiles = @(); if ($null -ne $f['profiles']) { $profiles = @($f['profiles']) }
    $effRefs = @(); if ($null -ne $f['effRefs']) { $effRefs = @($f['effRefs']) }
    $refs = @(); if ($null -ne $f['refs']) { $refs = @($f['refs']) }
    $advice = ''
    if (-not [bool]$f['quietNote']) { $advice = [string]$f['impactNote'] }
    return [pscustomobject]@{
        Id           = [string]$f['id']
        Category     = $cat
        CategoryName = [string]$script:Pl.CategoryNames[$cat]
        Title        = [string]$f['title']
        Severity     = [string]$f['sev']
        SevRank      = (Get-PlSeverityRank ([string]$f['sev']))
        Status       = 'Error'
        StatusRank   = 2
        Current      = ''
        Recommended  = [string]$f['recText']
        Default      = [string]$f['defText']
        DefaultState = 'Unknown'
        Impact       = $(if ($f.ContainsKey('impact')) { [string]$f['impact'] } else { 'None' })
        ImpactNote   = [string]$f['impactNote']
        Does         = [string]$f['does']
        SideEffects  = [string]$f['effects']
        EffBasis     = [string]$f['effBasis']
        EffRefs      = $effRefs
        Advice       = $advice
        Tip          = (Join-PlTip -Does ([string]$f['does']) -SideEffects ([string]$f['effects']) -Advice $advice)
        Reboot       = [bool]$f['reboot']
        Profiles     = ($profiles -join ', ')
        Toggle       = [string]$f['toggle']
        Attack       = ($attack -join ', ')
        AttackIds    = $attack
        Risk         = [string]$f['risk']
        Detail       = ''
        Basis        = [string]$f['basis']
        Refs         = $refs
        Targets      = @()
        CanHarden    = $false
        CanDefault   = $false
        CanOff       = $false
        IsPost       = ([string]$f['stage'] -eq 'Post')
        Evaluated    = (Get-Date)
    }
}

function Set-PlResultStatus {
    <#
    .SYNOPSIS
        Sets a result's status and the matching sort rank.
    .PARAMETER Result
        The check result to update.
    .PARAMETER Status
        New status.
    #>
    param($Result, [string]$Status)
    $Result.Status = $Status
    $Result.StatusRank = Get-PlStatusRank $Status
}

# The names of the registry value types in Windows, by the names of .NET that the catalog uses.
$script:PlRegTypeNames = @{ DWord = 'REG_DWORD'; QWord = 'REG_QWORD'; String = 'REG_SZ'; ExpandString = 'REG_EXPAND_SZ'; MultiString = 'REG_MULTI_SZ'; Binary = 'REG_BINARY' }

function Invoke-PlCheck {
    <#
    .SYNOPSIS
        Evaluates one check: applicability, every target or the check's own evaluator, and the overall
        status.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    # The fields of the check, read once for the result and for the steps below (Get-PlFieldMap).
    $cf = Get-PlFieldMap $Check
    $res = New-PlResult -Check $Check -Fields $cf
    $rows = $null; $unset = $false
    try {
        $ap = Test-PlApplies -Check $Check
        if (-not $ap.Applies) {
            # A check that does not apply is N/A, or Pass when what it switches off is not installed (Test-PlApplies).
            $st = 'N/A'
            if ($ap.ContainsKey('Status') -and [string]$ap.Status) { $st = [string]$ap.Status }
            Set-PlResultStatus $res $st; $res.Current = $ap.Reason; return $res
        }
        if ([bool]$cf['admin'] -and -not $script:Pl.IsAdmin) {
            Set-PlResultStatus $res 'NeedsAdmin'; $res.Current = 'Run Palisade elevated to evaluate this check'; return $res
        }
        $evalFn = [string]$cf['eval']
        if ($evalFn) {
            $unread = [int]$script:Pl.RegUnreadCount
            $r = Get-PlFieldMap (& $evalFn -Check $Check -Inventory $Inventory)
            Set-PlResultStatus $res $(if ($r.ContainsKey('Status')) { [string]$r['Status'] } else { 'Error' })
            $res.Current = [string]$r['Current']
            $res.Detail = [string]$r['Detail']
            $res.DefaultState = $(if ($r.ContainsKey('DefaultState')) { [string]$r['DefaultState'] } else { 'Unknown' })
            # The registry helpers answer a key that denies reading as a missing one. A pass built on that is no
            # pass: what the key holds was not seen (Add-PlRegUnread).
            $miss = Get-PlRegUnreadSince -Since $unread
            if ($miss -and [string]$res.Status -eq 'Pass') {
                Set-PlResultStatus $res 'Error'
                $res.Detail = ('It would pass on what was read: {0}. {1}' -f $res.Current, $res.Detail).Trim()
                $res.Current = 'Not evaluated: ' + $miss
            }
        }
        else {
            $targets = @(Get-PlCheckTargets -Check $Check)
            if ($targets.Count -eq 0) { Set-PlResultStatus $res 'N/A'; $res.Current = 'No applicable targets on this system'; return $res }
            $rows = [System.Collections.Generic.List[object]]::new()
            $worst = 'Pass'
            $changed = $false; $unknown = $false
            $passCount = 0
            # Why a target fails on this release when its rule for the release says so (recRules why).
            $relNotes = [System.Collections.Generic.List[string]]::new()
            # Whether every setting that does not pass is simply not set (runtimeDefault below).
            $unset = $true
            foreach ($t in $targets) {
                # ToRec, ToDef and ToOff: would a plan in that mode write this setting now? $null when that could not be worked
                # out. They are judged exactly as New-PlPlan judges, so the commands of a row never offer a change that the
                # plan then finds empty.
                # DefStatus and OffStatus: the status this setting is expected to have once its Windows default, or its off
                # value, has been written; empty when that is not known. The switch of a row (Get-PlRowSwitch) offers
                # "untick" only for a change after which the check no longer passes.
                $tf = Get-PlFieldMap $t
                $row = [pscustomobject]@{ Key = ''; Kind = [string]$tf['kind']; Location = ''; Current = ''; Recommended = ''; Default = ''; Off = ''; Status = 'Error'; DefaultState = 'Unknown'; Readonly = [bool]$tf['readonly']; ToRec = $false; ToDef = $false; ToOff = $false; DefStatus = ''; OffStatus = '' }
                try {
                    $row.Key = Get-PlTargetKey $t
                    $row.Location = Get-PlTargetLabel $t
                    $state = Get-PlTargetState $t
                    $row.Current = Format-PlState -Target $t -State $state
                    $recState = Get-PlDesiredState -Target $t -Mode Recommended
                    if ($null -ne $recState) { $row.Recommended = Format-PlState -Target $t -State $recState }
                    $defState = Get-PlDesiredState -Target $t -Mode Default
                    if ($null -ne $defState) {
                        $row.Default = Format-PlState -Target $t -State $defState
                        if ($null -ne $recState) { $res.CanDefault = $true }
                    }
                    if ($null -ne $recState) { $res.CanHarden = $true }
                    $offState = Get-PlDesiredState -Target $t -Mode Off
                    if ($null -ne $offState) { $res.CanOff = $true }
                    $unread = [int]$script:Pl.RegUnreadCount
                    $row.Status = Test-PlTargetPass -Target $t -State $state
                    if ($null -ne $tf['unset'] -and -not [bool](Get-PlField $state 'Exists' $true)) {
                        $miss = Get-PlRegUnreadSince -Since $unread
                        if ($miss) {
                            # The policy is not set, and the setting that counts then could not be read (Get-PlEffectiveValue).
                            $row.Status = 'Error'
                            if (-not $script:Pl.IsAdmin) { $row.Status = 'NeedsAdmin' }
                            $row.Current = $row.Current + ' (not set by policy, and the setting that counts then could not be read: ' + $miss + ')'
                        }
                    }
                    if ($null -ne $tf['policy']) {
                        $over = Get-PlPolicyOver -Target $t
                        if ($null -ne $over) { $row.Current = $row.Current + (' (a policy decides instead: ' + (Format-PlState -Target $t -State $over) + ')') }
                    }
                    if ([string]$row.Status -ne 'Pass' -and [bool](Get-PlField $state 'Exists' $true)) { $unset = $false }
                    if ([string]$row.Status -ne 'Pass' -and -not (Test-PlRegTypeFits -Target $t -State $state)) {
                        $row.Current = $row.Current + ' (stored with another type than the ' + $script:PlRegTypeNames[[string](Get-PlField $t 'type' 'DWord')] + ' this setting is, so Windows may not read it)'
                    }
                    $row.ToRec = ($null -ne $recState -and [string]$row.Status -ne 'Pass')
                    $rr = $tf['recRules']
                    if ($null -ne $rr -and [string]$row.Status -ne 'Pass') {
                        $sel = Select-PlRule -Rules $rr
                        $w = ''
                        if ($null -ne $sel) { $w = [string](Get-PlField $sel 'why' '') }
                        if ($w -and -not $relNotes.Contains($w)) { $relNotes.Add($w) }
                    }
                    if ([string]$tf['kind'] -eq 'EventLog' -and -not [string]$tf['prop']) {
                        # The size of a log that a policy sets is taken at the next start of the service (1.35.0, R-537).
                        $byPolicy = Get-PlLogSizePolicy -Log ([string]$tf['log'])
                        if ($null -ne $byPolicy) {
                            $row.Current = $row.Current + (' (a policy sets {0:N0} KB, which Windows takes when the Event Log service starts)' -f $byPolicy)
                            if ([string]$row.Status -eq 'Pass' -and ($byPolicy * 1024) -lt [long]$tf['rec']) { $row.Status = 'Warn' }
                        }
                    }
                    # A failure here must not turn a setting that was read into an error row: the flag stays unknown.
                    if ($null -ne $defState) {
                        $defTyped = $null
                        try {
                            $defTyped = Resolve-PlDesiredType -Target $t -Before $state -Desired $defState
                            $row.ToDef = -not [bool](Test-PlStateEqual -Target $t -A $state -B $defTyped)
                        }
                        catch { $row.ToDef = $null }
                        try { if ($null -ne $defTyped) { $row.DefStatus = [string](Test-PlTargetPass -Target $t -State (Get-PlExpectedState -Target $t -Before $state -Desired $defTyped)) } }
                        catch { $row.DefStatus = '' }
                    }
                    if ($null -ne $offState) {
                        $offTyped = $null
                        try {
                            $row.Off = Format-PlState -Target $t -State $offState
                            $offTyped = Resolve-PlDesiredType -Target $t -Before $state -Desired $offState
                            $row.ToOff = -not [bool](Test-PlStateEqual -Target $t -A $state -B $offTyped)
                        }
                        catch { $row.ToOff = $null }
                        try { if ($null -ne $offTyped) { $row.OffStatus = [string](Test-PlTargetPass -Target $t -State (Get-PlExpectedState -Target $t -Before $state -Desired $offTyped)) } }
                        catch { $row.OffStatus = '' }
                    }
                    # Default state: compare the effective current value with the effective Windows default
                    $cur = Get-PlEffectiveValue -Target $t -State $state
                    $defVal = Get-PlDefaultEffective $t
                    if ($null -eq $defVal -or $null -eq $cur) { $row.DefaultState = 'Unknown' }
                    elseif (Test-PlValueEqual $cur $defVal) { $row.DefaultState = 'Default' }
                    # Windows Setup writes the settings of the Remote Desktop listener itself, and Microsoft does not say which.
                    elseif ([bool](Get-PlField $tf['unset'] 'setup' $false) -and -not [bool](Get-PlField $state 'Exists' $true)) { $row.DefaultState = 'Unknown' }
                    else { $row.DefaultState = 'Changed' }
                }
                catch { $row.Status = 'Error'; $row.Current = $_.Exception.Message; $unset = $false }
                if ($row.DefaultState -eq 'Changed') { $changed = $true }
                if ($row.DefaultState -eq 'Unknown') { $unknown = $true }
                if ($row.Status -eq 'Pass') { $passCount++ }
                if ([string]$row.Status -ne $worst -and (Get-PlStatusRank $row.Status) -lt (Get-PlStatusRank $worst)) { $worst = $row.Status }
                $rows.Add($row)
            }
            $res.Targets = $rows.ToArray()
            Set-PlResultStatus $res $worst
            if ($rows.Count -eq 1) { $res.Current = $rows[0].Current }
            else { $res.Current = ('{0} of {1} settings compliant' -f $passCount, $rows.Count) }
            if ($changed) { $res.DefaultState = 'Changed' } elseif ($unknown) { $res.DefaultState = 'Unknown' } else { $res.DefaultState = 'Default' }
            $lines = foreach ($x in $rows) { '[{0}] {1}: {2}' -f $x.Status, $x.Location, $x.Current }
            $res.Detail = ($lines -join "`r`n")
            if ($relNotes.Count -gt 0) { $res.Detail = $res.Detail + "`r`n" + ($relNotes -join "`r`n") }
        }
        $rtFn = [string]$cf['runtimeFn']
        if ($rtFn -and $res.Status -eq 'Pass') {
            $rt = & $rtFn -Check $Check
            $rs = [string](Get-PlField $rt 'Status' 'Pass')
            if ($rs -ne 'Pass') { Set-PlResultStatus $res $rs }
            $d = [string](Get-PlField $rt 'Detail' '')
            if ($d) { $res.Detail = ($res.Detail + "`r`nRuntime: " + $d).Trim() }
        }
        elseif ($rtFn -and [bool]$cf['runtimeDefault'] -and $null -ne $rows -and $unset -and $res.Status -in @('Warn', 'Fail')) {
            # Windows turns some protections on by default on hardware that qualifies without writing the values
            # the check reads (Credential Guard on Windows 11 22H2 and later); the maker of the PC or a policy that
            # writes to another key does it as well (memory integrity, LSA protection). Not set, and running, is a
            # pass; a value that is set to something else is not, as it takes effect at the next restart.
            $rt = & $rtFn -Check $Check
            if ([string](Get-PlField $rt 'Status' '') -eq 'Pass') {
                Set-PlResultStatus $res 'Pass'
                $res.Current = 'Not set, and running: on by default'
                $res.Detail = ($res.Detail + "`r`nRuntime: " + [string](Get-PlField $rt 'Detail' '') + ' What does not pass above is only not set: Windows turned it on by default, or the maker of the PC or a policy did.').Trim()
            }
        }
        if ([bool]$cf['info'] -and ($res.Status -eq 'Pass' -or $res.Status -eq 'Fail')) { Set-PlResultStatus $res 'Info' }
        # On a virtual machine the firmware, the TPM and VBS are settings of the machine on its host.
        $vmNote = [string]$cf['vmNote']
        if ($vmNote -and $res.Status -in @('Fail', 'Warn') -and [bool](Get-PlField (Get-PlOsInfo) 'IsVirtualMachine' $false)) {
            $res.Detail = ($res.Detail + "`r`nOn a virtual machine: " + $vmNote).Trim()
        }
    }
    catch {
        Set-PlResultStatus $res 'Error'
        $res.Current = $_.Exception.Message
    }
    return $res
}

function New-PlEval {
    <#
    .SYNOPSIS
        Creates the small status object that evaluator functions return.
    .PARAMETER Status
        Status: Pass, Fail, Warn, Info, N/A, NeedsAdmin or Error.
    .PARAMETER Current
        Text describing the current value.
    .PARAMETER Detail
        Detail text shown in the detail pane.
    .PARAMETER DefaultState
        Whether the current value is the Windows default (Default, Changed or Unknown).
    #>
    param([string]$Status, [string]$Current, [string]$Detail = '', [string]$DefaultState = 'Unknown')
    # Current and Detail quote what was read from the system (a value, a list of flagged items): shown as it is.
    if ($Current -and $script:PlHiddenTextRe.IsMatch($Current)) { $Current = ConvertTo-PlVisibleText -Text $Current -KeepLines }
    if ($Detail -and $script:PlHiddenTextRe.IsMatch($Detail)) { $Detail = ConvertTo-PlVisibleText -Text $Detail -KeepLines }
    return @{ Status = $Status; Current = $Current; Detail = $Detail; DefaultState = $DefaultState }
}
#endregion

#region ---------------------------------------------------------------- Settings Windows keeps in a second place
# Named by the field unsetFn of a target (Get-PlEffectiveValue): each returns the value that counts while the policy
# value of the target is not set, or $null when it does not say.

function Get-PlSmartScreenLocal {
    <#
    .SYNOPSIS
        Returns 0 when "Check apps and files" is off in Windows Security, and $null otherwise.
    .DESCRIPTION
        While the policy EnableSmartScreen is not configured, users decide (Microsoft Learn, available SmartScreen
        settings). Windows Security keeps their choice in SmartScreenEnabled; Off is the only value that switches
        SmartScreen off (INFERENCE: no Microsoft page names the value).
    .PARAMETER Target
        The target whose value is not set; not needed here.
    #>
    param($Target)
    $s = Get-PlRegState -Path 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -Name 'SmartScreenEnabled'
    if ([bool]$s.Exists -and [string]$s.Data -eq 'Off') { return 0 }
    return $null
}

function Get-PlSmbGuestLocal {
    <#
    .SYNOPSIS
        Returns 1 when the SMB client is set to allow insecure guest logons, and $null otherwise.
    .DESCRIPTION
        Set-SmbClientConfiguration -EnableInsecureGuestLogons $true turns them on without the policy
        AllowInsecureGuestAuth. The default of the release and edition (effRules of NET-SMBGUEST) stays the answer
        when the client does not say that they are on, or cannot be read.
    .PARAMETER Target
        The target whose value is not set; not needed here.
    #>
    param($Target)
    try { $s = Get-PlSmbState -Side 'Client' -Prop 'EnableInsecureGuestLogons' } catch { return $null }
    if ([bool](Get-PlField $s 'Exists' $false) -and (ConvertTo-PlBool (Get-PlField $s 'Value'))) { return 1 }
    # Pro for Workstations blocks them since Windows 10 1709 (build 16299), unlike Pro, whose family it shares (1.35.0).
    $os = Get-PlOsInfo
    if ([string]$os.EditionId -match '^ProfessionalWorkstation' -and [int]$os.Build -ge 16299) { return 0 }
    return $null
}

function Get-PlProtocolOff {
    <#
    .SYNOPSIS
        Returns 1 for DisabledByDefault of a TLS version whose key switches it off with Enabled = 0, else $null.
    .DESCRIPTION
        A version that is switched off is not offered by default either, so a missing DisabledByDefault takes
        nothing away there (NET-TLSLEGACY, 1.35.0, R-469).
    .PARAMETER Target
        The target of DisabledByDefault: Enabled is read from the same key.
    #>
    param($Target)
    $s = Get-PlRegState -Path ([string]$Target.path) -Name 'Enabled'
    if ([bool]$s.Exists -and [string]$s.Data -eq '0') { return 1 }
    return $null
}

function Get-PlTeredoLocal {
    <#
    .SYNOPSIS
        Returns what the local Teredo setting says, as a value of the policy Teredo_State, and $null when it is not set.
    .DESCRIPTION
        netsh and programs write HKLM\SYSTEM\CurrentControlSet\Services\iphlpsvc\Teredo, Type. 4 is off: seen on
        Windows 11 26H2 by comparing the registry before and after "netsh interface teredo set state type=disabled"
        (1.35.0, R-444). INFERENCE: every other number names a kind of client or server, so it counts as on.
    .PARAMETER Target
        The target whose value is not set; not needed here.
    #>
    param($Target)
    $s = Get-PlRegState -Path 'HKLM\SYSTEM\CurrentControlSet\Services\iphlpsvc\Teredo' -Name 'Type'
    if (-not [bool]$s.Exists) { return $null }
    if ([string]$s.Data -eq '4') { return 'Disabled' }
    return 'Client'
}
#endregion

#region ---------------------------------------------------------------- Custom evaluators
# Every evaluator accepts -Check and -Inventory and returns New-PlEval output.

function Test-PlOsSupport {
    <#
    .SYNOPSIS
        Evaluates whether this Windows release still receives security updates.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $os = Get-PlOsInfo
    # Windows Enterprise multi-session (edition ServerRdsh) reports product type 3 like Windows Server
    # (Windows Enterprise multi-session FAQ, Microsoft Learn) and is serviced as Windows Enterprise.
    if ($os.ProductType -ne 1 -and [string]$os.EditionId -ne 'ServerRdsh') { return (New-PlEval 'Info' ('Server SKU build {0}; client lifecycle table not applicable' -f $os.Build)) }
    $rel = $os.Release
    $label = 'Build {0}.{1} {2}' -f $os.Build, $os.Ubr, $os.EditionId
    if ($null -eq $rel) {
        # Every released build is in the table, so an unknown one is newer than this version of Palisade (or an
        # Insider build), or something that never shipped.
        $newest = 0
        foreach ($r in $script:PlReleaseTable) { if ([int]$r.Build -gt $newest -and [int]$r.Build -lt 28000) { $newest = [int]$r.Build } }
        $why = 'This build is not a released version of Windows 10 or 11 that Palisade knows.'
        if ($os.Build -gt $newest) { $why = 'This build is newer than the releases this version of Palisade knows (or it is an Insider build).' }
        return (New-PlEval 'Warn' $label ($why + ' Check the Microsoft lifecycle pages; the table is $script:PlReleaseTable.'))
    }
    $col = 'HomePro'
    if ($os.Family -eq 'Enterprise' -or $os.Family -eq 'Education') { $col = 'EntEdu' }
    if ($os.Family -eq 'LTSC') {
        $col = 'Ltsc'
        # IoT Enterprise LTSC is serviced for ten years where Enterprise LTSC of the same build gets five.
        if ([string]$os.EditionId -match '^IoTEnterpriseS' -and $rel['IotLtsc']) { $col = 'IotLtsc' }
        elseif (-not $rel['Ltsc']) { $col = 'EntEdu' }
    }
    $date = [string]$rel[$col]
    $name = '{0} ({1}), build {2}.{3}' -f $rel.Name, $os.Family, $os.Build, $os.Ubr
    if (-not $date) { return (New-PlEval 'Warn' $name 'No end-of-servicing date is recorded for this release/edition.') }
    if ($os.Family -eq 'Other') {
        # Surface Hub, HoloLens, IoT Core and other editions the table has no column for.
        return (New-PlEval 'Warn' ('{0}: edition {1} is not one whose servicing Palisade knows' -f $name, $os.EditionId) ('Home and Pro of this release get security updates until ' + $date + '. Check the Microsoft lifecycle page of this edition.'))
    }
    $end = [datetime]::ParseExact($date, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    $today = (Get-Date).Date
    $days = ($end - $today).Days
    if ($days -lt 0) {
        $d = "Security updates for this release/edition ended $date."
        $esuEnd = ''
        # The LTSC ESU offer covers LTSB 2016 with its IoT edition, and LTSC 2021 without it (LtscEsuIot, 1.34.0).
        if ($col -eq 'Ltsc') { if ([string]$os.EditionId -notmatch '^IoT' -or [bool]$rel['LtscEsuIot']) { $esuEnd = [string]$rel['LtscEsuEnd'] } }
        elseif ($col -ne 'IotLtsc') { $esuEnd = [string]$rel['EsuEnd'] }
        if (-not $esuEnd) { return (New-PlEval 'Fail' ($name + ': unsupported since ' + $date) $d) }
        $esuLast = [datetime]::ParseExact($esuEnd, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        $ev = Get-PlEsuEvidence -Release $rel -Ltsc:($col -eq 'Ltsc')
        $d += (' Microsoft sells Extended Security Updates (ESU) for it until {0}.' -f $esuEnd)
        if ($ev.Notes.Count -gt 0) { $d += "`r`n" + ($ev.Notes -join "`r`n") }
        if ($today -gt $esuLast) { return (New-PlEval 'Fail' ($name + ': unsupported since ' + $date + '; ESU ended ' + $esuEnd) $d) }
        $cover = $esuLast
        if ($null -ne $ev.End) { $cover = [datetime]$ev.End }
        $left = ($cover - $today).Days
        if ($ev.Updates) {
            if ($left -lt 0) { return (New-PlEval 'Fail' ($name + (': ESU updates installed, but the ESU coverage found ended {0:yyyy-MM-dd}' -f $cover)) $d) }
            $cur = $name + ': covered by Extended Security Updates'
            if ($null -ne $ev.End) { $cur += (' until {0:yyyy-MM-dd} ({1} days)' -f $cover, $left) }
            if ($left -le 90) { return (New-PlEval 'Warn' $cur ($d + "`r`nRenew ESU or plan the upgrade now.")) }
            return (New-PlEval 'Pass' $cur $d)
        }
        if ($ev.Enrolled -and $left -ge 0) {
            return (New-PlEval 'Warn' ($name + ': enrolled in ESU, but no ESU update is installed yet') ($d + "`r`nRun Windows Update until an update later than the last one for devices without ESU is installed."))
        }
        $cur = $name + ': unsupported since ' + $date + '; not enrolled in ESU'
        if ($ev.Eligible) { $cur += ' (eligible)' }
        return (New-PlEval 'Fail' $cur $d)
    }
    if ($days -le 90) { return (New-PlEval 'Warn' ($name + ': support ends ' + $date + " ($days days)") 'Plan the feature update now.') }
    return (New-PlEval 'Pass' ($name + ': supported until ' + $date + " ($days days)"))
}

function Get-PlEsuEvidence {
    <#
    .SYNOPSIS
        Collects what shows that this PC takes part in Extended Security Updates (ESU).
    .DESCRIPTION
        Three sources, read without network access:
        - the update revision: higher than the last revision Microsoft released to devices without ESU
          (EsuAfterUbr or LtscEsuAfterUbr of the release table) means ESU updates are installed. Only this sets
          Updates, the evidence a passing result needs;
        - an activated ESU license (SoftwareLicensingProduct; the commercial MAK keys are named ESU-Year1 to
          ESU-Year3, those of the LTSC editions "Win10 2016 LTSB ESU Year1", and each year has its own end);
        - what Windows keeps about consumer ESU for the people signed in (ConsumerESU\ESUEligibility: 2 eligible,
          3 enrolled for the device, 5 enrolled with a Microsoft account; these meanings come from public analyses,
          not from Microsoft) and Windows 365 eligibility. It is kept per person, so it is read for everybody signed
          in: as SYSTEM, only the hive of SYSTEM was read before 1.36.0, which nobody enrolls.
        Returns Updates, Enrolled and Eligible (booleans), End (the last day the coverage found lasts, or $null)
        and Notes (sentences for the detail).
    .PARAMETER Release
        The release table row of this build.
    .PARAMETER Ltsc
        Use the LTSC columns of the row.
    #>
    param($Release, [switch]$Ltsc)
    $os = Get-PlOsInfo
    $notes = [System.Collections.Generic.List[string]]::new()
    $res = @{ Updates = $false; Enrolled = $false; Eligible = $false; End = $null; Notes = $notes }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $col = 'EsuAfterUbr'
    if ($Ltsc) { $col = 'LtscEsuAfterUbr' }
    $after = $Release[$col]
    if ($null -ne $after) {
        if ([int]$os.Ubr -gt [int]$after) {
            $res.Updates = $true
            $res.Enrolled = $true
            $notes.Add(('Revision {0}.{1} is later than {0}.{2}, the last update for devices without ESU: ESU updates are installed.' -f $os.Build, $os.Ubr, $after))
        }
        elseif ([int]$os.Ubr -eq [int]$after) { $notes.Add(('Revision {0}.{1} is the last update for devices without ESU; no ESU update is installed.' -f $os.Build, $os.Ubr)) }
        else { $notes.Add(('Revision {0}.{1} is older than {0}.{2}, the last update for devices without ESU; no ESU update is installed.' -f $os.Build, $os.Ubr, $after)) }
    }
    $yearsOf = 'EsuYears'
    if ($Ltsc) { $yearsOf = 'LtscEsuYears' }
    $years = @(([string]$Release[$yearsOf]).Split(',') | Where-Object { $_ })
    $ends = [System.Collections.Generic.List[datetime]]::new()
    try {
        # Filtered on the Windows application and an installed key: the unfiltered class takes seconds to list.
        $lic = @(Get-CimInstance -ClassName SoftwareLicensingProduct -Filter "ApplicationID = '55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)
        foreach ($l in $lic) {
            $n = [string]$l.Name
            if ($n -notmatch '(?i)\bESU\b|-ESU-') { continue }
            if ([int]$l.LicenseStatus -ne 1) { $notes.Add(('ESU key installed but not activated: {0} (license status {1}).' -f $n, $l.LicenseStatus)); continue }
            $res.Enrolled = $true
            $e = ''
            if ($n -match '(?i)ESU[- ]Year\s?(\d+)') {
                $y = [int]$Matches[1]
                if ($y -ge 1 -and $y -le $years.Count) { $e = $years[$y - 1] }
            }
            if ($e) {
                $ends.Add([datetime]::ParseExact($e, 'yyyy-MM-dd', $inv))
                $notes.Add(('Activated ESU license: {0}, which covers updates until {1}.' -f $n, $e))
            }
            else { $notes.Add(('Activated ESU license: {0}.' -f $n)) }
        }
    }
    catch { $notes.Add('The ESU licenses could not be read: ' + $_.Exception.Message) }
    if (-not $Ltsc) {
        $key = '\Software\Microsoft\Windows NT\CurrentVersion\Windows\ConsumerESU'
        $cEnd = [string]$Release['EsuConsumerEnd']
        $people = @(@{ Hive = 'HKCU'; Who = '' }) + @(Get-PlOtherUserSids | ForEach-Object { @{ Hive = 'HKU\' + [string]$_; Who = [string]$_ } })
        foreach ($p in $people) {
            $ce = Get-PlRegValue -Path ($p.Hive + $key) -Name 'ESUEligibility'
            if ($null -eq $ce) { continue }
            $v = [int]$ce
            $who = ''
            if ($p.Who) { $who = ' for ' + (Get-PlSidAccountName -Sid $p.Who) }
            if ($v -eq 3 -or $v -eq 5) {
                $res.Enrolled = $true
                if ($cEnd) { $ends.Add([datetime]::ParseExact($cEnd, 'yyyy-MM-dd', $inv)) }
                $notes.Add(('Consumer ESU{0}: enrolled (ESUEligibility {1}); consumer ESU covers updates until {2}.' -f $who, $v, $cEnd))
            }
            elseif ($v -eq 2) {
                $res.Eligible = $true
                $notes.Add(('Consumer ESU{0}: eligible but not enrolled (ESUEligibility 2). Enroll in Settings > Update & Security > Windows Update.' -f $who))
            }
            else { $notes.Add(('Consumer ESU state{0}: ESUEligibility {1}.' -f $(if ($who) { $who } else { ' for the signed-in user' }), $v)) }
        }
        $w365 = Get-PlRegValue -Path 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform\ESU' -Name 'Win10CommercialW365ESUEligible'
        if ($null -ne $w365 -and [int]$w365 -eq 1) {
            $res.Eligible = $true
            $notes.Add('Windows 365: this PC is eligible for ESU through a Windows 365 license (Win10CommercialW365ESUEligible 1).')
        }
    }
    if ($ends.Count -gt 0) { $res.End = ($ends | Sort-Object | Select-Object -Last 1) }
    return $res
}

function Get-PlLastCumulativeUpdate {
    <#
    .SYNOPSIS
        Returns the newest installed cumulative update from the servicing store, or $null.
    .DESCRIPTION
        Component Based Servicing keeps one Package_for_RollupFix package per installed cumulative update;
        CurrentState 112 is installed. The package version is the servicing build and revision (19041.6466 on
        Windows 10 22H2), InstallTimeHigh and InstallTimeLow the time it was installed (a FILETIME, UTC), and
        InstallLocation names the KB. Get-HotFix shows a later date for any small package (a servicing stack or
        licensing update), which says nothing about the cumulative update.
    #>
    $root = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
    $best = $null
    foreach ($n in @(Get-PlRegSubKeyNames -Path $root)) {
        if ([string]$n -notlike 'Package_for_RollupFix~*') { continue }
        $p = $root + '\' + $n
        if ([int](Get-PlRegValue -Path $p -Name 'CurrentState' -Default 0) -ne 112) { continue }
        $hi = ConvertTo-PlUInt32Long (Get-PlRegValue -Path $p -Name 'InstallTimeHigh')
        $lo = ConvertTo-PlUInt32Long (Get-PlRegValue -Path $p -Name 'InstallTimeLow')
        if ($null -eq $hi -or $null -eq $lo) { continue }
        $ft = ([long]$hi * 4294967296) + [long]$lo
        $when = [datetime]::FromFileTimeUtc($ft).ToLocalTime()
        $kb = ''
        if ([string](Get-PlRegValue -Path $p -Name 'InstallLocation' -Default '') -match '(?i)\b(KB\d{6,7})\b') { $kb = $Matches[1].ToUpperInvariant() }
        $ver = ''
        if ([string]$n -match '~(\d+\.\d+)\.\d+\.\d+$') { $ver = $Matches[1] }
        if ($null -eq $best -or $when -gt $best.Installed) { $best = [pscustomobject]@{ Installed = $when; Kb = $kb; Version = $ver; Package = [string]$n } }
    }
    return $best
}

function Start-PlHotFixAhead {
    <#
    .SYNOPSIS
        Starts reading the installed updates in a second runspace, for Get-PlHotFixes later in the scan: Windows
        takes a second to list them.
    .DESCRIPTION
        The class that Get-HotFix reads, with a time limit, which Get-HotFix does not have: Palisade gave up waiting,
        but its process could not end before Windows answered. A little longer than Get-PlHotFixes waits, so that one
        gives up first and does not start over.
    #>
    $ps = $null
    try {
        $ps = [powershell]::Create()
        [void]$ps.AddScript('param([int]$Limit) Get-CimInstance -ClassName Win32_QuickFixEngineering -OperationTimeoutSec $Limit -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ HotFixID = $_.HotFixID; InstalledOn = $_.InstalledOn; Description = $_.Description } }').AddParameter('Limit', $script:PlCimTimeoutSec + 5)
        $script:Pl.Cache['AheadHotFix'] = @{ PS = $ps; Handle = $ps.BeginInvoke() }
    }
    catch { if ($null -ne $ps) { $ps.Dispose() } }
}

function Get-PlHotFixes {
    <#
    .SYNOPSIS
        Returns the installed updates, as Get-HotFix lists them: HotFixID, InstalledOn and Description.
    .DESCRIPTION
        From the read that the scan started (Start-PlHotFixAhead) when there is one; when there is none, or it
        failed, it is started here. Always in a second runspace, so that Stop is noticed while Windows makes the list:
        a WMI service that does not answer held the scan for good (1.34.0). The caller handles the error.
    #>
    $why = 'no second runspace'
    for ($try = 0; $try -lt 2; $try++) {
        if ($null -eq $script:Pl.Cache['AheadHotFix']) { Start-PlHotFixAhead }
        $run = $script:Pl.Cache['AheadHotFix']
        if ($null -eq $run) { break }
        $script:Pl.Cache.Remove('AheadHotFix')
        $until = [DateTime]::UtcNow.AddSeconds($script:PlCimTimeoutSec)
        while (-not $run.Handle.AsyncWaitHandle.WaitOne(250)) {
            $stop = Test-PlStopRequested
            if (-not $stop -and [DateTime]::UtcNow -lt $until) { continue }
            # Only asked to stop: to dispose of it, or to read again, would wait for the same answer.
            [void]$run.PS.BeginStop($null, $null)
            if ($stop) { throw 'The list of the installed updates was not waited for: the scan was stopped.' }
            throw ('Windows did not list the installed updates within {0} seconds.' -f $script:PlCimTimeoutSec)
        }
        try { return @($run.PS.EndInvoke($run.Handle)) }
        catch {
            $why = $_.Exception.GetBaseException().Message
            Write-PlLog ('The installed updates could not be read: ' + $why)
        }
        finally { $run.PS.Dispose() }
    }
    throw ('The installed updates could not be read: ' + $why)
}

function Test-PlUpdatePause {
    <#
    .SYNOPSIS
        Evaluates whether Windows updates are paused now, in Settings or by policy.
    .DESCRIPTION
        PausedQualityStatus and PausedFeatureStatus under UpdatePolicy\Settings: 0 not paused, 1 paused, 2 resumed by
        itself (Microsoft Learn, Configure Windows Update client policies). A pause made in Settings also has its end,
        as a UTC time, in PauseUpdatesExpiryTime under UX\Settings.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $wu = 'HKLM\SOFTWARE\Microsoft\WindowsUpdate\'
    $what = [System.Collections.Generic.List[string]]::new()
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($p in @(@{ Name = 'PausedQualityStatus'; Text = 'quality updates' }, @{ Name = 'PausedFeatureStatus'; Text = 'feature updates' })) {
        if ([string](Get-PlRegValue -Path ($wu + 'UpdatePolicy\Settings') -Name $p.Name -Default '') -ne '1') { continue }
        $what.Add($p.Text)
        $lines.Add(('{0}UpdatePolicy\Settings [{1}] = 1' -f $wu, $p.Name))
    }
    $until = ''
    $end = [string](Get-PlRegValue -Path ($wu + 'UX\Settings') -Name 'PauseUpdatesExpiryTime' -Default '')
    $when = [datetime]::MinValue
    $utc = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    if ($end -and [datetime]::TryParse($end, [Globalization.CultureInfo]::InvariantCulture, $utc, [ref]$when) -and $when -gt [DateTime]::UtcNow) {
        $until = (' until {0:yyyy-MM-dd}' -f $when.ToLocalTime())
        $lines.Add(('{0}UX\Settings [PauseUpdatesExpiryTime] = {1}' -f $wu, $end))
        if ($what.Count -eq 0) { $what.Add('updates') }
    }
    if ($what.Count -eq 0) { return (New-PlEval 'Pass' 'Not paused' '' 'Default') }
    $lines.Add('Resume updates in Settings, Windows Update. A pause set by Group Policy or by a management service ends there.')
    return (New-PlEval 'Warn' ('Paused: ' + ($what -join ' and ') + $until) ($lines -join "`r`n") 'Changed')
}

function Test-PlPatchRecency {
    <#
    .SYNOPSIS
        Evaluates how recently a quality update was installed.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $lcu = $null
    try { $lcu = Get-PlLastCumulativeUpdate } catch { $lcu = $null }
    $hf = @()
    try { $hf = @(Get-PlHotFixes | Where-Object { $null -ne $_.InstalledOn } | Sort-Object -Property InstalledOn -Descending) }
    catch { if ($null -eq $lcu) { throw } }
    $lines = @($hf | Select-Object -First 8 | ForEach-Object { '{0}  {1:yyyy-MM-dd}  {2}' -f $_.HotFixID, [datetime]$_.InstalledOn, $_.Description })
    if ($null -ne $lcu) {
        # The cumulative update is what carries the security fixes; a later small package does not make it newer.
        $age = ((Get-Date) - $lcu.Installed).Days
        $id = 'Cumulative update'
        if ($lcu.Kb) { $id = $lcu.Kb }
        $cur = '{0} (cumulative update {1}) installed {2:yyyy-MM-dd} ({3} days ago)' -f $id, $lcu.Version, $lcu.Installed, $age
        $detail = 'Newest installed cumulative update (servicing store): ' + $lcu.Package
        if ($lines.Count -gt 0) { $detail += "`r`nUpdates by install date (Get-HotFix):`r`n" + ($lines -join "`r`n") }
    }
    else {
        if ($hf.Count -eq 0) { return (New-PlEval 'Warn' 'No dated update records found') }
        $last = $hf[0]
        $age = ((Get-Date) - [datetime]$last.InstalledOn).Days
        $cur = '{0} installed {1:yyyy-MM-dd} ({2} days ago)' -f $last.HotFixID, [datetime]$last.InstalledOn, $age
        $detail = 'No cumulative update package was found in the servicing store, so the newest update of any kind is used.' + "`r`n" + ($lines -join "`r`n")
    }
    if ($age -le 45) { return (New-PlEval 'Pass' $cur $detail) }
    if ($age -le 75) { return (New-PlEval 'Warn' $cur $detail) }
    return (New-PlEval 'Fail' $cur $detail)
}

function Test-PlPendingReboot {
    <#
    .SYNOPSIS
        Evaluates whether servicing is waiting for a restart.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $why = [System.Collections.Generic.List[string]]::new()
    if (Test-PlRegKey 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $why.Add('Component servicing') }
    if (Test-PlRegKey 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $why.Add('Windows Update') }
    if ($null -ne (Get-PlRegValue -Path 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations')) { $why.Add('Pending file rename operations') }
    if ($why.Count -gt 0) { return (New-PlEval 'Warn' ('Restart pending: ' + ($why -join ', '))) }
    return (New-PlEval 'Pass' 'No restart pending')
}

function Test-PlAvProducts {
    <#
    .SYNOPSIS
        Evaluates the antivirus products registered in Security Center.
    .DESCRIPTION
        Security Center believes what a product says of itself, and a tool such as defendnot registers a product
        that does not exist, which makes Windows switch Defender off. A product of another maker that reports itself
        on is therefore asked for its program (Get-PlAvProgramProblem, 1.33.0): without one of its own the check
        warns.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    try { $prods = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'AntiVirusProduct' -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop) }
    catch { return (New-PlEval 'Info' 'Security Center is not available (server SKU or service stopped)') }
    if ($prods.Count -eq 0) { return (New-PlEval 'Fail' 'No antivirus product is registered with Security Center') }
    $lines = [System.Collections.Generic.List[string]]::new()
    $doubt = [System.Collections.Generic.List[string]]::new()
    $good = $false; $on = $false
    foreach ($p in $prods) {
        $hex = '{0:X6}' -f [int]$p.productState
        $isOn = ($hex.Substring(2, 2) -eq '10' -or $hex.Substring(2, 2) -eq '11')
        $fresh = ($hex.Substring(4, 2) -eq '00')
        if ($isOn) { $on = $true }
        if ($isOn -and $fresh) { $good = $true }
        $a = 'off'; if ($isOn) { $a = 'on' }
        $b = 'out of date'; if ($fresh) { $b = 'up to date' }
        $lines.Add(('{0}: {1}, {2} (productState 0x{3})' -f $p.displayName, $a, $b, $hex))
        if ($isOn -and [string]$p.displayName -notmatch '(?i)windows defender|microsoft defender') {
            $why = Get-PlAvProgramProblem -Path ([string](Get-PlField $p 'pathToSignedProductExe' ''))
            if ($why) { $doubt.Add(('{0}: {1}' -f $p.displayName, $why)) }
        }
    }
    $cur = $lines -join '; '
    if ($doubt.Count -gt 0) {
        return (New-PlEval 'Warn' ('Registered as on, without a program of its own: ' + $cur) (($doubt -join "`r`n") + "`r`nMalware registers an antivirus that does not exist so that Windows switches Defender off; what is left of an antivirus that was removed looks the same. Remove or repair the product, and check that Defender is on."))
    }
    if ($good) { return (New-PlEval 'Pass' $cur) }
    if ($on) { return (New-PlEval 'Warn' $cur 'An AV product is on but reports out-of-date definitions.') }
    return (New-PlEval 'Fail' $cur 'No registered AV product reports real-time protection on.')
}

function Get-PlAvProgramProblem {
    <#
    .SYNOPSIS
        Says what is wrong with the program a registered antivirus names as its own, or returns ''.
    .DESCRIPTION
        INFERENCE: Microsoft does not document pathToSignedProductExe of the WMI class AntiVirusProduct. Products
        write the full path of a program of theirs there. A program that is not there, is not signed, or is part of
        Windows is no program of an antivirus maker. A name without a drive path, and a file that cannot be read or
        verified, is no evidence of anything and is not reported.
    .PARAMETER Path
        What the product names.
    #>
    param([string]$Path)
    $x = (Expand-PlEnv $Path).Trim().Trim('"')
    if ($x -notmatch '^[A-Za-z]:\\') { return '' }
    $shown = ConvertTo-PlVisibleText -Text $x
    $sig = Get-PlSignatureInfo -Path $x
    if ($sig.Origin -eq 'Missing') { return ('its program is not there: ' + $shown) }
    if ($sig.Origin -eq 'Unsigned') { return ('its program is not signed: ' + $shown) }
    if ($sig.Origin -eq 'Invalid') { return ('the signature of its program is not valid: ' + $shown) }
    # In the Windows folder only: Microsoft also signs components of antivirus makers, with a name that starts alike.
    if ($sig.Origin -eq 'Windows' -and (Get-PlPathClass -Path $x) -in @('System', 'Windows')) { return ('its program is part of Windows: ' + $shown) }
    return ''
}

function Test-PlDefenderActive {
    <#
    .SYNOPSIS
        Evaluates whether Microsoft Defender Antivirus is the active antivirus, or another one has replaced it.
    .DESCRIPTION
        1.31.0. With another antivirus on, Defender is disabled, or passive on a PC onboarded to Microsoft Defender
        for Endpoint, and attack surface reduction rules, network protection, controlled folder access,
        cloud-delivered protection and PUA protection do not run. Every Defender check is then N/A, so this check
        says so in one place. It passes when Defender reports the Normal running mode (active), whatever else is
        registered; it warns when another antivirus is on or Defender is not active.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    try { $prods = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'AntiVirusProduct' -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop) }
    catch { return (New-PlEval 'Info' 'Security Center is not available (server SKU or service stopped), so the active antivirus cannot be read') }
    $others = [System.Collections.Generic.List[string]]::new()
    foreach ($p in $prods) {
        $dn = [string]$p.displayName
        if ($dn -match '(?i)windows defender|microsoft defender') { continue }
        $hex = '{0:X6}' -f [int]$p.productState
        if ($hex.Substring(2, 2) -eq '10' -or $hex.Substring(2, 2) -eq '11') { $others.Add((ConvertTo-PlVisibleText -Text $dn)) }
    }
    $mode = ''; $modeErr = ''; $runs = $false
    try {
        $st = Get-PlMpStatus
        $mode = [string]$st.AMRunningMode
        # A Defender platform that does not report a running mode still says whether it protects now (1.32.0).
        $runs = (-not $mode -and $true -eq $st.AntivirusEnabled -and $true -eq $st.RealTimeProtectionEnabled)
    }
    catch { $modeErr = $_.Exception.Message }
    if ($mode -eq 'Normal' -or $runs) {
        $cur = 'Microsoft Defender Antivirus is active (running mode Normal)'
        if ($runs) { $cur = 'Microsoft Defender Antivirus is active (it reports real-time protection on, and no running mode)' }
        if ($others.Count -gt 0) { $cur += '; also registered as on: ' + ($others -join ', ') }
        return (New-PlEval 'Pass' $cur)
    }
    $what = 'Microsoft Defender Antivirus is not running'
    if ($mode) { $what = 'Microsoft Defender Antivirus running mode: ' + $mode }
    elseif ($modeErr) { $what = 'Microsoft Defender Antivirus is not running or cannot be read (' + $modeErr + ')' }
    $lost = 'Without Defender active, its attack surface reduction rules, network protection, controlled folder access, cloud-delivered protection and PUA protection do not run, and the Defender checks of Palisade are N/A.'
    if ($others.Count -gt 0) {
        $cur = ($others -join ', ') + ' is the active antivirus; ' + $what
        return (New-PlEval 'Warn' $cur ($lost + ' Check that ' + ($others -join ', ') + ' covers what they do, behavior-based blocking (EDR) above all, or remove it so that Defender takes over.') 'Changed')
    }
    if (-not $mode -and $modeErr) { return (New-PlEval 'Info' $what 'No other antivirus is registered as on; AV-PRIMARY says whether any antivirus is.') }
    return (New-PlEval 'Warn' $what ($lost + ' No other antivirus is registered as on: Defender may be passive by policy (ForceDefenderPassiveMode) or for Microsoft Defender for Endpoint.') 'Changed')
}

function Get-PlRtpRuntime {
    <#
    .SYNOPSIS
        Reads whether Defender real-time protection is actually running right now.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    #>
    param($Check)
    $s = Get-PlMpStatus
    if ([bool]$s.RealTimeProtectionEnabled) { return @{ Status = 'Pass'; Detail = 'Defender reports real-time protection running.' } }
    return @{ Status = 'Fail'; Detail = ('Preference allows real-time protection but Defender reports it OFF (AMRunningMode: {0}).' -f $s.AMRunningMode) }
}

function Test-PlTamperProtection {
    <#
    .SYNOPSIS
        Evaluates whether Defender Tamper Protection is on.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $s = Get-PlMpStatus
    # An older Defender does not report the property at all: it has no Tamper Protection to turn on.
    if ($null -ne $s -and $null -eq $s.PSObject.Properties['IsTamperProtected']) {
        return (New-PlEval 'N/A' 'Microsoft Defender on this PC does not report Tamper Protection; it needs Defender platform 4.18.1906.3 or later, which Windows Update installs.')
    }
    $src = [string](Get-PlField $s 'TamperProtectionSource' '')
    if ([bool](Get-PlField $s 'IsTamperProtected' $false)) { return (New-PlEval 'Pass' ('On' + $(if ($src) { " (source: $src)" } else { '' }))) }
    # Configuration protection (Defender for Endpoint, preview since June 2026) locks the settings from the service and turns
    # Tamper Protection off while it is on (Microsoft Learn), so "Off" was a false alarm (1.35.0, R-479). Microsoft names the
    # property but not its values, so what Defender reports is shown and not judged.
    $cc = [string](Get-PlField $s 'ControlledConfigurationState' '')
    if ($cc -and $cc -notmatch '^(?i)(?:0|off|disabled|not\s*configured|none|false)$') {
        return (New-PlEval 'Info' ('Off; Defender reports configuration protection: ' + $cc) 'Configuration protection of Microsoft Defender for Endpoint takes the place of Tamper Protection. Defender settings then come from the service only: changes by Palisade, scripts and Group Policy have no effect.')
    }
    return (New-PlEval 'Fail' 'Off' 'Turn on in Windows Security > Virus & threat protection settings > Tamper Protection, or through Intune.')
}

function Test-PlSignatureAge {
    <#
    .SYNOPSIS
        Evaluates the age of Defender's security intelligence.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $s = Get-PlMpStatus
    # The property is an unsigned 32-bit number: a value above Int32.MaxValue (4294967295 is what a Defender
    # without usable signatures is seen to report) made [int] throw and the check end as Error.
    $raw = [long]0
    if (-not [long]::TryParse([string]$s.AntivirusSignatureAge, [ref]$raw)) { return (New-PlEval 'Error' 'Signature age not reported by Defender') }
    if ($raw -gt 36500) {
        return (New-PlEval 'Fail' ('Defender reports a signature age of {0:N0} days' -f $raw) 'A value this large means Defender has no usable security intelligence or cannot tell its age. Run a definition update (Update-MpSignature) and check the Defender service.')
    }
    $age = [int]$raw
    $cur = 'Signature age {0} day(s); last updated {1}; engine {2}; platform {3}' -f $age, $s.AntivirusSignatureLastUpdated, $s.AMEngineVersion, $s.AMProductVersion
    if ($age -le 3) { return (New-PlEval 'Pass' $cur) }
    if ($age -le 7) { return (New-PlEval 'Warn' $cur) }
    return (New-PlEval 'Fail' $cur 'Signatures are stale. Check Windows Update / Defender update sources and network blocks.')
}

function Test-PlBroadExclusion {
    <#
    .SYNOPSIS
        Whether an exclusion of Microsoft Defender opens a place, a file type or a program that malware uses.
    .DESCRIPTION
        By Microsoft's list of exclusions to avoid (rules, exclusionRisk) and by who can write to the place. Until 1.35.0 (R-483)
        C:\Users\Public and C:\Windows\Temp themselves were for review only, because the folder rules ask for something
        below the folder, and so were C:/, \\?\C:\, every process ("*") and patterns such as "ex?".
    .PARAMETER Kind
        Path, Extension or Process.
    .PARAMETER Value
        The exclusion, as Defender lists it.
    #>
    param([string]$Kind, [string]$Value)
    $rules = Get-PlRules
    $risk = $rules.exclusionRisk
    # A pattern of Defender (* and ?) as a pattern of .NET, to ask what of a list it takes in.
    $like = { param([string]$Glob) '^(?i)' + [regex]::Escape($Glob).Replace('\*', '.*').Replace('\?', '.') + '$' }
    if ($Kind -eq 'Extension') {
        $ext = $Value.Trim().TrimStart('.')
        $re = & $like $ext
        return (@($risk.ext | Where-Object { $_ -match $re }).Count -gt 0)
    }
    $x = (ConvertTo-PlPlainPath -Path (Expand-PlEnv $Value)).TrimEnd('\')
    $where = $x
    $leaf = ''
    if ($Kind -eq 'Process') {
        $cut = $x.LastIndexOf('\', [StringComparison]::Ordinal)
        $where = ''; $leaf = $x
        if ($cut -ge 0) { $where = $x.Substring(0, $cut); $leaf = $x.Substring($cut + 1) }
        $re = & $like $leaf
        $tool = (@(@($rules.lolbins) + @($risk.proc) | Where-Object { $_ -match $re }).Count -gt 0)
        # Named alone it counts wherever it runs from. With its folder it is that one file: a tool of Windows in the
        # Windows folders, or any program where users can put one of their own.
        if (-not $where) { return $tool }
        if ($tool -and @('System', 'Windows') -contains (Get-PlPathClass -Path ($where + '\x'))) { return $true }
        return ($where -match '[*?]' -or $where -match '^[A-Za-z]:$' -or @($rules.userWritableClasses) -contains (Get-PlPathClass -Path ($where + '\x')))
    }
    if ($Value -match '%' -or $x -match '[*?]' -or $x -match '^[A-Za-z]:$' -or (Test-PlRegex -Text $x -Pattern ([string]$risk.pathRe))) { return $true }
    foreach ($p in @($x, ($x + '\x'))) { if (@($rules.userWritableClasses) -contains (Get-PlPathClass -Path $p)) { return $true } }
    return $false
}

function Test-PlDefenderExclusions {
    <#
    .SYNOPSIS
        Evaluates Defender exclusions for broad or suspicious entries.
    .DESCRIPTION
        A policy can hide the exclusions from administrators (HideExclusionsFromLocalAdmins, part of the Microsoft
        baseline as MSB-11059). They still apply, and Get-MpPreference answers "N/A: ..." in their place. A list
        that was not shown is no empty list, so the check then warns instead of passing (1.33.0).
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $p = Get-PlMpPreference
    $rules = Get-PlRules
    $found = [System.Collections.Generic.List[string]]::new()
    $high = $false
    $hidden = $false
    # 1.21.0: the exclusions of attack surface reduction (all rules, and per rule), the programs allowed through
    # controlled folder access, and the exclusions of brute-force and remote encryption protection.
    $pathProps = @('ExclusionPath', 'AttackSurfaceReductionOnlyExclusions', 'AttackSurfaceReductionRules_RuleSpecificExclusions')
    foreach ($prop in @('ExclusionPath', 'ExclusionExtension', 'ExclusionProcess', 'ExclusionIpAddress', 'AttackSurfaceReductionOnlyExclusions',
            'AttackSurfaceReductionRules_RuleSpecificExclusions', 'ControlledFolderAccessAllowedApplications', 'BruteForceProtectionExclusions',
            'RemoteEncryptionProtectionExclusions')) {
        if ($p.PSObject.Properties.Name -notcontains $prop) { continue }
        foreach ($v in @(Get-PlList $p.$prop)) {
            $s = [string]$v
            if (-not $s) { continue }
            if ($s -match '^N/A') { $hidden = $true; continue }
            $sev = 'Review'
            if ($pathProps -contains $prop) { if (Test-PlBroadExclusion -Kind 'Path' -Value $s) { $sev = 'HIGH' } }
            elseif ($prop -eq 'ExclusionExtension') { if (Test-PlBroadExclusion -Kind 'Extension' -Value $s) { $sev = 'HIGH' } }
            elseif ($prop -eq 'ExclusionProcess') { if (Test-PlBroadExclusion -Kind 'Process' -Value $s) { $sev = 'HIGH' } }
            elseif ($prop -eq 'ControlledFolderAccessAllowedApplications') {
                # A program allowed to change protected folders is a way round them when it is a Windows tool that
                # runs any script, or a file in a folder users can write, which anyone can replace.
                $x = ConvertTo-PlPlainPath -Path (Expand-PlEnv $s)
                if ((@($rules.lolbins) -contains (Get-PlLeafName -Path $x).ToLowerInvariant()) -or (@($rules.userWritableClasses) -contains (Get-PlPathClass -Path $x))) { $sev = 'HIGH' }
            }
            if ($sev -eq 'HIGH') { $high = $true }
            $found.Add(('[{0}] {1}: {2}' -f $sev, $prop, $s))
        }
    }
    if ($hidden) {
        $found.Add('Defender does not show its exclusions on this PC: a policy hides them from administrators, and exclusions that are set still apply. Look at the policy that sets them (Group Policy, Intune), or ask Defender about one path: MpCmdRun.exe -CheckExclusion -Path <path>.')
        if (-not $high) { return (New-PlEval 'Warn' 'Not checked: the exclusions are hidden from administrators' ($found -join "`r`n")) }
    }
    if ($found.Count -eq 0) { return (New-PlEval 'Pass' 'No exclusions' '' 'Default') }
    $st = 'Warn'; if ($high) { $st = 'Fail' }
    return (New-PlEval $st ('{0} exclusion(s)' -f ($found.Count - [int]$hidden)) ($found -join "`r`n") 'Changed')
}

function Test-PlThreatActions {
    <#
    .SYNOPSIS
        Evaluates the default actions Defender takes on threats, by severity and for single threats.
    .DESCRIPTION
        Allow (6), NoAction (9) and None (11) leave a threat Defender found in place. Set for a severity, that
        fails the check; set for one threat, it is what "Allow on device" in Windows Security writes, so it is
        listed for review. Other actions (Clean, Quarantine, Remove, UserDefined, Block) are listed and pass.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $p = Get-PlMpPreference
    $names = @{ 1 = 'Clean'; 2 = 'Quarantine'; 3 = 'Remove'; 6 = 'Allow'; 8 = 'UserDefined'; 9 = 'NoAction'; 10 = 'Block'; 11 = 'None' }
    $through = @(6, 9, 11)
    $lines = [System.Collections.Generic.List[string]]::new()
    $fail = 0
    $review = 0
    foreach ($sev in @('Low', 'Moderate', 'High', 'Severe', 'Unknown')) {
        $prop = $sev + 'ThreatDefaultAction'
        if ($p.PSObject.Properties.Name -notcontains $prop -or $null -eq $p.$prop) { continue }
        $a = [int]$p.$prop
        if ($a -eq 0) { continue }
        $label = [string]$a
        if ($names.ContainsKey($a)) { $label = $names[$a] + ' (' + $a + ')' }
        if ($through -contains $a) { $fail++; $lines.Add(('[HIGH] {0} threats: {1}' -f $sev, $label)) }
        else { $lines.Add(('{0} threats: {1}' -f $sev, $label)) }
    }
    $ids = @(Get-PlList $p.ThreatIDDefaultAction_Ids)
    $acts = @(Get-PlList $p.ThreatIDDefaultAction_Actions)
    for ($i = 0; $i -lt $ids.Count; $i++) {
        $a = 0
        if ($i -lt $acts.Count) { $a = [int]$acts[$i] }
        $label = [string]$a
        if ($names.ContainsKey($a)) { $label = $names[$a] + ' (' + $a + ')' }
        if ($through -contains $a) { $review++; $lines.Add(('[Review] Threat {0}: {1}' -f $ids[$i], $label)) }
        else { $lines.Add(('Threat {0}: {1}' -f $ids[$i], $label)) }
    }
    if ($lines.Count -eq 0) { return (New-PlEval 'Pass' 'Not set: the actions the security intelligence gives' '' 'Default') }
    if ($fail -gt 0) { return (New-PlEval 'Fail' ('{0} severity level(s) set to leave threats in place' -f $fail) ($lines -join "`r`n") 'Changed') }
    if ($review -gt 0) { return (New-PlEval 'Warn' ('{0} threat(s) allowed on this device' -f $review) ($lines -join "`r`n") 'Changed') }
    return (New-PlEval 'Pass' ('{0} action(s) set, none leaves a threat in place' -f $lines.Count) ($lines -join "`r`n") 'Changed')
}

function Test-PlSecurityServices {
    <#
    .SYNOPSIS
        Evaluates whether the VBS security services that are configured also run.
    .DESCRIPTION
        Looks at services 3 to 7 of SecurityServicesConfigured (System Guard Secure Launch, SMM firmware
        measurement, kernel-mode stack protection and its audit mode, hypervisor-enforced paging translation);
        Credential Guard (1) and memory integrity (2) have checks of their own.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $dg = Get-PlDeviceGuard
    $names = @{ 3 = 'System Guard Secure Launch'; 4 = 'SMM firmware measurement'; 5 = 'Kernel-mode hardware-enforced stack protection'
        6 = 'Kernel-mode hardware-enforced stack protection (audit mode)'; 7 = 'Hypervisor-enforced paging translation' }
    $conf = @(Get-PlList $dg.SecurityServicesConfigured | ForEach-Object { [int]$_ } | Where-Object { $names.ContainsKey($_) } | Sort-Object -Unique)
    $run = @(Get-PlList $dg.SecurityServicesRunning | ForEach-Object { [int]$_ })
    if ($conf.Count -eq 0) { return (New-PlEval 'Pass' 'None configured' '' 'Default') }
    $lines = [System.Collections.Generic.List[string]]::new()
    $off = 0
    foreach ($c in $conf) {
        if ($run -contains $c) { $lines.Add(('Running: {0}' -f $names[$c])) }
        else { $off++; $lines.Add(('[Not running] {0}' -f $names[$c])) }
    }
    if ($off -gt 0) { return (New-PlEval 'Warn' ('{0} of {1} configured service(s) not running' -f $off, $conf.Count) ($lines -join "`r`n") 'Changed') }
    return (New-PlEval 'Pass' ('{0} configured service(s), all running' -f $conf.Count) ($lines -join "`r`n") 'Changed')
}

function Test-PlAmsiProviders {
    <#
    .SYNOPSIS
        Evaluates whether an AMSI provider is registered whose DLL is there, so that scripts are scanned.
    .DESCRIPTION
        Each provider is listed with its DLL and signature. Whether a provider is one that should be there (not
        signed, or signed by no one known) is judged by the hiding places (PERS-EVASION, Get-PlHideEvasion), which
        can also remove it; this check judges only that something scans scripts (docs/REVIEW.md, 1.24.0).
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $subs = @(Get-PlRegSubKeyNames -Path 'HKLM\SOFTWARE\Microsoft\AMSI\Providers')
    if ($subs.Count -eq 0) { return (New-PlEval 'Fail' 'No AMSI providers registered' 'Scripts and macros run without being scanned. A broken antivirus install or tampering removes the provider; reinstalling or repairing the antivirus registers it again.') }
    $lines = [System.Collections.Generic.List[string]]::new()
    $there = 0
    foreach ($c in $subs) {
        $n = [string](Get-PlRegValue -Path ('HKLM\SOFTWARE\Classes\CLSID\' + $c) -Name '' -Default '')
        $dll = Resolve-PlBarePath (Get-PlExecutablePath -Command ([string](Get-PlRegValue -Path ('HKLM\SOFTWARE\Classes\CLSID\' + $c + '\InprocServer32') -Name '' -Default '')))
        $sig = Get-PlSignatureInfo -Path $dll
        if ($dll -and [string]$sig.Origin -ne 'Missing') { $there++ }
        $lines.Add(('{0} {1} {2} [{3}{4}]' -f $c, $n, $dll, $sig.Origin, $(if ($sig.Signer) { ', ' + $sig.Signer } else { '' })).Trim())
    }
    $lines.Add('A provider that is not signed is judged in the inventory, under PERS-EVASION.')
    $cur = '{0} provider(s)' -f $subs.Count
    if ($there -eq 0) { return (New-PlEval 'Fail' ($cur + ', none with its DLL on disk') ($lines -join "`r`n") 'Changed') }
    return (New-PlEval 'Pass' ($cur + ', {0} with its DLL on disk' -f $there) ($lines -join "`r`n"))
}

function ConvertFrom-PlHosts {
    <#
    .SYNOPSIS
        Parses hosts file lines into address, names and the original line, skipping comments.
    .DESCRIPTION
        Pure: active hosts-file entries as @{ Address; Names; Line }.
    .PARAMETER Lines
        Text lines to parse.
    #>
    param([string[]]$Lines)
    foreach ($raw in $Lines) {
        $line = ([string]$raw)
        $hash = $line.IndexOf('#', [StringComparison]::Ordinal)
        if ($hash -ge 0) { $line = $line.Substring(0, $hash) }
        $line = $line.Trim()
        if (-not $line) { continue }
        $parts = @($line -split '\s+')
        if ($parts.Count -lt 2) { continue }
        # A slice, not Select-Object: a block list has 100,000 lines, and a pipeline for each took seconds.
        [pscustomobject]@{ Address = $parts[0]; Names = @($parts[1..($parts.Count - 1)]); Line = $raw.Trim() }
    }
}

function Get-PlHostsEntries {
    <#
    .SYNOPSIS
        Reads the active entries of the hosts file, and of hosts.ics beside it.
    .DESCRIPTION
        Finding of 1.35.0 (R-500): the DNS Client answers from hosts.ics as well. Tested on Windows 11 26H2: a name
        written only there resolved at once, with a hosts file that held nothing. Internet Connection Sharing and the
        mobile hotspot keep the PCs of their network in it, as name.mshome.net; those lines are left out, and any other
        is an entry like one of hosts.
        Not followed: DataBasePath (Tcpip\Parameters), which older documents give as the place of the file. With another
        folder there the DNS Client went on using drivers\etc, and dnsrslvr.dll does not hold the name of the value.
    #>
    foreach ($file in @('hosts', 'hosts.ics')) {
        $path = Get-PlSystemTool ('drivers\etc\' + $file)
        if (-not (Test-Path -LiteralPath $path)) { continue }
        foreach ($e in @(ConvertFrom-PlHosts -Lines @(Get-Content -LiteralPath $path -ErrorAction Stop))) {
            if (($e.Address -eq '127.0.0.1' -or $e.Address -eq '::1') -and $e.Names.Count -eq 1 -and $e.Names[0] -eq 'localhost') { continue }
            if ($file -eq 'hosts.ics') {
                if (@($e.Names | Where-Object { $_ -notmatch '(?i)\.mshome\.net$' }).Count -eq 0) { continue }
                $e.Line = [string]$e.Line + '  (hosts.ics)'
            }
            $e
        }
    }
}

function Test-PlHostsFile {
    <#
    .SYNOPSIS
        Evaluates hosts file entries against the redirect rules.
    .DESCRIPTION
        The entries that redirect a security or Microsoft name come first in the detail, which shows 30 lines: a
        block list of thousands of names would push the one line that matters off the end (1.32.0).
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $rules = Get-PlRules
    $entries = @(Get-PlHostsEntries)
    if ($entries.Count -eq 0) { return (New-PlEval 'Pass' 'No active entries' '' 'Default') }
    # The pattern is built once, not looked up per line. A name that runs into the match timeout is reported with the
    # matches: ordinary names never do.
    $re = Get-PlRegex -Pattern ([string]$rules.hostsVendorRe)
    $vendor = [System.Collections.Generic.List[object]]::new()
    $rest = [System.Collections.Generic.List[object]]::new()
    foreach ($e in $entries) {
        $hit = $false
        try { $hit = $re.IsMatch($e.Names -join ' ') }
        catch {
            if ($_.Exception.GetBaseException() -isnot [System.Text.RegularExpressions.RegexMatchTimeoutException]) { throw }
            $script:Pl.RegexTimeouts = 1 + [int]$script:Pl.RegexTimeouts
            $hit = $true
        }
        if ($hit) { $vendor.Add($e) } else { $rest.Add($e) }
    }
    $show = [System.Collections.Generic.List[string]]::new()
    foreach ($e in $vendor) { if ($show.Count -lt 30) { $show.Add([string]$e.Line) } }
    foreach ($e in $rest) { if ($show.Count -ge 30) { break }; $show.Add([string]$e.Line) }
    if ($entries.Count -gt $show.Count) { $show.Add(('... and {0:N0} more' -f ($entries.Count - $show.Count))) }
    $detail = $show -join "`r`n"
    if ($vendor.Count -gt 0) { return (New-PlEval 'Fail' ('{0} entries; {1} redirect security/Microsoft domains' -f $entries.Count, $vendor.Count) $detail 'Changed') }
    return (New-PlEval 'Warn' ('{0} active entries (review)' -f $entries.Count) $detail 'Changed')
}

function Test-PlProxy {
    <#
    .SYNOPSIS
        Reports the system and user proxy configuration.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $is = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $lines = [System.Collections.Generic.List[string]]::new()
    $en = [int](Get-PlRegValue -Path $is -Name 'ProxyEnable' -Default 0)
    $srv = [string](Get-PlRegValue -Path $is -Name 'ProxyServer' -Default '')
    $pac = [string](Get-PlRegValue -Path $is -Name 'AutoConfigURL' -Default '')
    if ($en -eq 1 -and $srv) { $lines.Add('User proxy: ' + $srv) }
    if ($pac) { $lines.Add('User PAC URL: ' + $pac) }
    # Read through Get-PlRegState: REG_BINARY comes back base64-encoded instead of unrolled into the pipeline.
    $blob = Get-PlRegState -Path 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' -Name 'WinHttpSettings'
    if ($blob.Exists -and $blob.Type -eq 'Binary') {
        $text = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String([string]$blob.Data))
        $runs = @([regex]::Matches($text, '[\x21-\x7e]{4,}') | ForEach-Object { $_.Value })
        if ($runs.Count -gt 0) { $lines.Add('WinHTTP proxy: ' + ($runs -join ' ')) }
    }
    if ($lines.Count -eq 0) { return (New-PlEval 'Info' 'Direct connection (no user or WinHTTP proxy)' '' 'Default') }
    return (New-PlEval 'Info' ($lines -join '; ') ($lines -join "`r`n") 'Changed')
}

function Test-PlOfficePolicies {
    <#
    .SYNOPSIS
        Returns $true when an Office that follows Group Policy is installed.
    .DESCRIPTION
        Microsoft 365 Apps for business follows policies for privacy and web apps only (Microsoft, Office
        applications service description), so a macro or add-in policy would be written there and ignored
        (1.35.0, R-474). It is told by its product ids: O365BusinessRetail and the variants of that name.
    #>
    if (-not (Test-PlOfficeInstalled)) { return $false }
    $ids = [string](Get-PlRegValue -Path 'HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration' -Name 'ProductReleaseIds' -Default '')
    $list = @($ids -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($list.Count -eq 0) { return $true }
    return (@($list | Where-Object { $_ -notmatch '^O365Business' }).Count -gt 0)
}

function Test-PlOfficeInstalled {
    <#
    .SYNOPSIS
        Returns $true when Microsoft Office (Click-to-Run or MSI) is installed.
    #>
    if (Test-PlRegKey 'HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration') { return $true }
    if (Test-PlRegKey 'HKLM\SOFTWARE\Microsoft\Office\16.0\Common\InstallRoot') { return $true }
    return $false
}

function Test-PlServiceInstalled {
    <#
    .SYNOPSIS
        Returns $true when a service or driver is registered on this PC.
    .DESCRIPTION
        Registered means its key under HKLM\SYSTEM\CurrentControlSet\Services has the Type value that every
        installed service and driver has. Removing a Windows feature removes that, while a key left empty (by a
        tool that wrote a single value there, for one) is not an installed service.
    .PARAMETER Name
        Service or driver name.
    #>
    param([string]$Name)
    return ($null -ne (Get-PlRegValue -Path ('HKLM\SYSTEM\CurrentControlSet\Services\' + $Name) -Name 'Type' -Default $null))
}

function Test-PlEdgeInstalled {
    <#
    .SYNOPSIS
        Returns $true when Microsoft Edge (the Chromium browser) is installed.
    .DESCRIPTION
        Looks for msedge.exe where its installer registers it (App Paths) and in its two install folders.
        Windows 10 Enterprise LTSC 2019 and earlier LTSB releases come without it.
    #>
    $p = [string](Get-PlRegValue -Path 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe' -Name '' -Default '')
    if ($p -and (Test-Path -LiteralPath $p.Trim('"') -PathType Leaf)) { return $true }
    foreach ($root in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if ($root -and (Test-Path -LiteralPath (Join-Path $root 'Microsoft\Edge\Application\msedge.exe') -PathType Leaf)) { return $true }
    }
    return $false
}

function Test-PlChromeInstalled {
    <#
    .SYNOPSIS
        Returns $true when Google Chrome is installed, for every user or for one.
    .DESCRIPTION
        Looks for chrome.exe where its installer registers it (App Paths of the computer and of the user) and in
        the two Program Files folders. Chrome installed for one user lives in that user's AppData and registers
        itself under HKCU; the policies under HKLM\SOFTWARE\Policies\Google\Chrome apply to both.
    #>
    foreach ($root in @('HKLM', 'HKCU')) {
        $p = [string](Get-PlRegValue -Path ($root + '\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe') -Name '' -Default '')
        if ($p -and (Test-Path -LiteralPath $p.Trim('"') -PathType Leaf)) { return $true }
    }
    foreach ($root in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
        if ($root -and (Test-Path -LiteralPath (Join-Path $root 'Google\Chrome\Application\chrome.exe') -PathType Leaf)) { return $true }
    }
    return $false
}

function Test-PlRecallInstalled {
    <#
    .SYNOPSIS
        Returns $true when Windows on this PC has Recall, enabled or not.
    .DESCRIPTION
        Recall is the optional feature "Recall", which runs only on Copilot+ PCs (Manage Recall, Microsoft Learn). A
        PC can list it with its files removed; that is a PC without Recall. Elevated, the scan has listed the
        optional features before this check (Initialize-PlFeatureCache), and the list answers.
        Without elevation, or when only dism.exe could make the list, nothing lists it for certain: Win32_OptionalFeature, like dism.exe /Get-Features, leaves
        some features out, one that is on among them (Windows 11 26H2, 1.34.0). So the answer is also $true when
        Windows noted that Recall was turned on, and on a PC with a neural processor, which every Copilot+ PC has.
        The check is then judged on its policies, as when nothing can be read, and not passed unread.
    #>
    return [bool](Get-PlCachedValue -Key 'RecallFeature' -Fetch {
            if ($script:Pl.Cache.ContainsKey('Features')) {
                $t = $script:Pl.Cache['Features']
                if ($t.ContainsKey('RECALL')) { return ([string]$t['RECALL'] -ne 'DisabledWithPayloadRemoved') }
                # A list that dism.exe had to make leaves Recall out (Get-PlDismList): not in it says nothing.
                if (-not $script:Pl.Cache.ContainsKey('FeaturesIncomplete')) { return $false }
            }
            $noted = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Notifications\OptionalFeatures\Recall'
            if ([string](Get-PlRegValue -Path $noted -Name 'Removed') -eq '1') { return $false }
            if ([string](Get-PlRegValue -Path $noted -Name 'Selection') -eq '1') { return $true }
            # The device class of neural processors (ComputeAccelerator): one subkey 0000, 0001 for each driver.
            if (@(Get-PlRegSubKeyNames -Path 'HKLM\SYSTEM\CurrentControlSet\Control\Class\{f01a9d53-3ff6-48d2-9f97-c8a7004be10c}' | Where-Object { $_ -match '^\d{4}$' }).Count -gt 0) { return $true }
            try { return (@(Get-CimInstance -ClassName Win32_OptionalFeature -Filter "Name = 'Recall'" -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop).Count -gt 0) }
            catch { Write-PlLog ('Win32_OptionalFeature not read: ' + $_.Exception.Message); return $true }
        })
}

function Test-PlWslAny {
    <#
    .SYNOPSIS
        Returns $true when WSL is installed, from the Microsoft Store or as the feature of Windows (the service
        LxssManager comes with that feature).
    #>
    return ((Test-PlWslStoreInstalled) -or (Test-PlServiceInstalled -Name 'LxssManager'))
}

function Test-PlWslStoreInstalled {
    <#
    .SYNOPSIS
        Returns $true when WSL from the Microsoft Store (the WSL package, not the Windows feature) is installed.
    .DESCRIPTION
        Only that package reads the WSL policies under HKLM\SOFTWARE\Policies\WSL. It installs wsl.exe under
        Program Files\WSL and registers the package MicrosoftCorporationII.WindowsSubsystemForLinux; the
        wsl.exe in System32 belongs to Windows and is there without it.
    #>
    foreach ($root in @($env:ProgramFiles, ${env:ProgramW6432})) {
        if ($root -and (Test-Path -LiteralPath (Join-Path $root 'WSL\wsl.exe') -PathType Leaf)) { return $true }
    }
    $repo = 'HKLM\SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\PackageRepository\Packages'
    foreach ($n in @(Get-PlRegSubKeyNames -Path $repo)) {
        if ([string]$n -match '(?i)^MicrosoftCorporationII\.WindowsSubsystemForLinux_') { return $true }
    }
    return $false
}

function Test-PlMdeOnboarded {
    <#
    .SYNOPSIS
        Returns $true when this PC is onboarded to Microsoft Defender for Endpoint, or set up to be.
    .DESCRIPTION
        Onboarded: OnboardingState 1 under Windows Advanced Threat Protection\Status. Set up to be: the
        onboarding policy (OnboardingInfo) is there, written by Group Policy, Intune or the onboarding script; a PC
        with it whose sensor does not run is the case SVC-SENSE is for. The Sense service itself is part of
        Windows 10 and stays stopped on a PC that is not onboarded.
    #>
    $st = Get-PlRegValue -Path 'HKLM\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status' -Name 'OnboardingState' -Default $null
    if ($null -ne $st -and [string]$st -eq '1') { return $true }
    $info = [string](Get-PlRegValue -Path 'HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection' -Name 'OnboardingInfo' -Default '')
    return [bool]$info
}

# The ports that Intel's mitigation guide for INTEL-SA-00075 looks at to confirm that LMS, and programs that do the
# same (MicroLMS of MeshCentral, for one), no longer listen: 16992 to 16995, 623 and 664 (1.30.0).
$script:PlAmtPorts = @(16992, 16993, 16994, 16995, 623, 664)

function Get-PlAmtListeners {
    <#
    .SYNOPSIS
        Lists what listens on the ports of Intel AMT on this PC, read once per scan.
    .DESCRIPTION
        TCP listeners and UDP endpoints on the ports in $script:PlAmtPorts. Returns an object whose Lines hold one line
        per protocol, port and process, such as "TCP 16992 on 127.0.0.1 (LMS, PID 4242)", ordered by port. Throws when
        the endpoints cannot be read.
    #>
    return (Get-PlCachedValue -Key 'AmtListeners' -Fetch {
            $found = [System.Collections.Generic.List[object]]::new()
            foreach ($ep in @(Get-NetTCPConnection -State Listen -ErrorAction Stop)) {
                if ($script:PlAmtPorts -contains [int]$ep.LocalPort) { $found.Add([pscustomobject]@{ Proto = 'TCP'; Port = [int]$ep.LocalPort; ProcId = [int]$ep.OwningProcess; Address = [string]$ep.LocalAddress }) }
            }
            foreach ($ep in @(Get-NetUDPEndpoint -ErrorAction Stop)) {
                if ($script:PlAmtPorts -contains [int]$ep.LocalPort) { $found.Add([pscustomobject]@{ Proto = 'UDP'; Port = [int]$ep.LocalPort; ProcId = [int]$ep.OwningProcess; Address = [string]$ep.LocalAddress }) }
            }
            $lines = [System.Collections.Generic.List[string]]::new()
            foreach ($g in @($found | Group-Object -Property Port, Proto, ProcId | Sort-Object -Property { [int]$_.Group[0].Port }, { [string]$_.Group[0].Proto })) {
                $first = $g.Group[0]
                $addrs = @($g.Group | ForEach-Object { [string]$_.Address } | Select-Object -Unique)
                $proc = Get-Process -Id $first.ProcId -ErrorAction SilentlyContinue
                $pname = 'process'
                if ($null -ne $proc) { $pname = [string]$proc.ProcessName }
                $lines.Add(('{0} {1} on {2} ({3}, PID {4})' -f $first.Proto, $first.Port, ($addrs -join ', '), $pname, $first.ProcId))
            }
            [pscustomobject]@{ Lines = $lines.ToArray() }
        })
}

function Test-PlIntelAmtPresent {
    <#
    .SYNOPSIS
        Returns $true when Windows on this PC can reach Intel AMT: the LMS service is installed, an Intel Management
        Engine Interface (MEI) device is present, or something listens on an Intel AMT port.
    .DESCRIPTION
        LMS (Intel Management and Security Application Local Management Service) passes local traffic on the AMT ports
        to the firmware through the MEI driver, as Intel's mitigation guide for INTEL-SA-00075 describes it. AMD PCs,
        virtual machines and Intel PCs without the Management Engine software have none of the three. When neither the
        devices nor the ports can be read, the check is evaluated, so that the reading error shows (Get-PlAmtRuntime).
    #>
    if (Test-PlServiceInstalled -Name 'LMS') { return $true }
    $unread = $false
    try {
        $mei = Get-PlCachedValue -Key 'IntelMei' -Fetch { @(Get-CimInstance -ClassName Win32_PnPEntity -Filter "Name LIKE '%Management Engine Interface%'" -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop).Count }
        if ([int]$mei -gt 0) { return $true }
    }
    catch {
        Write-PlLog ('The Intel Management Engine Interface device could not be looked for: ' + $_.Exception.Message) 'Warn'
        $unread = $true
    }
    try { return (@((Get-PlAmtListeners).Lines).Count -gt 0) }
    catch { return $unread }
}

function Get-PlAmtRuntime {
    <#
    .SYNOPSIS
        Confirms, once LMS is off or not installed, what Intel's mitigation guide for INTEL-SA-00075 confirms: that
        nothing listens on the Intel AMT ports.
    .DESCRIPTION
        A disabled LMS still runs until it is stopped, and other programs do what it does (MicroLMS of MeshCentral, for
        one), so the listeners decide. Whether AMT is provisioned in the firmware cannot be read from Windows; the
        detail says where to look.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    #>
    param($Check)
    $note = 'Whether Intel AMT is provisioned in the firmware cannot be read from Windows: look in the Intel MEBx (Ctrl+P at startup on many PCs) or the firmware setup, or ask whoever set the PC up. A provisioned AMT answers on the network below Windows whatever LMS does; unprovision it with the tool that provisioned it, or turn it off in the firmware setup.'
    try { $lines = @((Get-PlAmtListeners).Lines) }
    catch { return @{ Status = 'Error'; Detail = ('The listening ports could not be read: {0} {1}' -f $_.Exception.Message, $note) } }
    if ($lines.Count -gt 0) { return @{ Status = 'Fail'; Detail = ('Listening on an Intel AMT port: {0}. {1}' -f ($lines -join '; '), $note) } }
    return @{ Status = 'Pass'; Detail = ('Nothing listens on the Intel AMT ports (TCP and UDP 16992 to 16995, 623 and 664). ' + $note) }
}

function Test-PlPwsh7Installed {
    <#
    .SYNOPSIS
        Returns $true when PowerShell 7 (pwsh.exe) is installed, or is the host running Palisade.
    .DESCRIPTION
        Checks the running edition, the InstalledVersions key that the PowerShell 7 MSI writes, the default
        install folder, and the package repository of Windows for the Microsoft Store package
        (Microsoft.PowerShell_7.*), which is installed per user and writes neither. A zip copy elsewhere is not
        detected, so LOG-PS7SBL then shows N/A.
    #>
    if ($PSVersionTable.PSEdition -eq 'Core') { return $true }
    if (Test-PlRegKey 'HKLM\SOFTWARE\Microsoft\PowerShellCore\InstalledVersions') { return $true }
    foreach ($root in @($env:ProgramFiles, ${env:ProgramW6432})) {
        if ($root -and (Test-Path -LiteralPath (Join-Path $root 'PowerShell\7\pwsh.exe'))) { return $true }
    }
    $repo = 'HKLM\SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\PackageRepository\Packages'
    foreach ($n in @(Get-PlRegSubKeyNames -Path $repo)) {
        if ([string]$n -match '(?i)^Microsoft\.PowerShell_7\.') { return $true }
    }
    return $false
}

function Test-PlKerbAesOnly {
    <#
    .SYNOPSIS
        Returns $true when a Kerberos encryption types value allows only AES.
    .PARAMETER Value
        SupportedEncryptionTypes value.
    #>
    param($Value)
    $v = [long](ConvertTo-PlUInt32Long $Value)
    return ((($v -band 0x7) -eq 0) -and (($v -band 0x18) -ne 0))
}

function Get-PlLapsClient {
    <#
    .SYNOPSIS
        Says which LAPS clients this Windows has: Windows LAPS (laps.dll) and the legacy Microsoft LAPS client.
    .DESCRIPTION
        Windows LAPS is part of Windows from the update of April 11, 2023 (laps.dll in System32). The legacy client
        is a Group Policy extension (AdmPwd.dll) registered under Winlogon\GPExtensions with its own GUID. Kept
        apart from Test-PlLaps so that a test can say which clients a PC has.
    .OUTPUTS
        A hashtable with WinLaps and LegacyCse, each $true or $false.
    #>
    return @{
        WinLaps   = [bool](Test-Path -LiteralPath (Get-PlSystemTool 'laps.dll'))
        LegacyCse = [bool](Test-PlRegKey 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions\{D76B9641-3288-4f75-942D-087DE603E3EA}')
    }
}

function Test-PlLaps {
    <#
    .SYNOPSIS
        Evaluates whether Windows LAPS (or legacy Microsoft LAPS) backs up a local administrator password.
    .DESCRIPTION
        Windows LAPS takes its policy from the first of four roots that holds any value, in this order: the
        CSP, Group Policy, the local configuration key and legacy Microsoft LAPS. The roots after it are ignored,
        and a setting the root does not hold takes its default (Windows LAPS policy settings, Microsoft Learn).
        In a Windows LAPS root, BackupDirectory 0 or absent means Disabled: the password is not backed up and
        every other setting is ignored. 1 backs it up to Microsoft Entra ID, which a device joined to Entra ID
        can do; 2 to Active Directory, which a device joined to a domain can do. A legacy policy manages the
        password when it switches management on (AdmPwdEnabled 1), and backs it up to Active Directory only.
        Before 1.17.0 any value under three of the roots passed, BackupDirectory 0 included.
        A root counts only where something on this PC applies it: Windows LAPS roots need laps.dll, and the
        legacy root needs the legacy client or Windows LAPS (legacy emulation mode). Get-PlLapsClient says which.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    # A policy counts only where something applies it. Windows LAPS (laps.dll) came to Windows 10 and 11 with the
    # update of April 11, 2023, and never to 20H2 and 21H1; on an older Windows its policy is just values. Legacy
    # Microsoft LAPS needs its own client (AdmPwd.dll, a Group Policy extension), or Windows LAPS, which applies the
    # legacy policy itself when that client is not installed (legacy emulation mode).
    $client = Get-PlLapsClient
    $winLaps = [bool]$client.WinLaps
    $legacyCse = [bool]$client.LegacyCse
    $roots = @(
        @{ Path = 'HKLM\SOFTWARE\Microsoft\Policies\LAPS'; Name = 'Windows LAPS (MDM/CSP)'; Legacy = $false; Works = $winLaps },
        @{ Path = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'; Name = 'Windows LAPS (Group Policy)'; Legacy = $false; Works = $winLaps },
        @{ Path = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config'; Name = 'Windows LAPS (local configuration)'; Legacy = $false; Works = $winLaps },
        @{ Path = 'HKLM\SOFTWARE\Policies\Microsoft Services\AdmPwd'; Name = 'Legacy Microsoft LAPS'; Legacy = $true; Works = ($legacyCse -or $winLaps) }
    )
    $about = 'Windows LAPS: ' + $(if ($winLaps) { 'present (laps.dll)' } else { 'not part of this Windows (it came with the update of April 11, 2023)' }) + '; legacy LAPS client: ' + $(if ($legacyCse) { 'installed' } else { 'not installed' })
    $set = @($roots | Where-Object { @(Get-PlRegValues -Path $_.Path).Count -gt 0 })
    $why = 'Without LAPS, local administrator passwords are often reused across machines.'
    if ($set.Count -eq 0) { return (New-PlEval 'Warn' 'No LAPS policy found' ($why + "`r`n" + $about)) }
    # The first root that holds a value and that something on this PC applies is in force. A root nothing applies
    # (Windows LAPS policy on a Windows without laps.dll) is only values.
    $working = @($set | Where-Object { $_.Works })
    if ($working.Count -eq 0) { return (New-PlEval 'Warn' ('Policy present but nothing on this PC applies it: ' + ((@($set | ForEach-Object { $_.Name })) -join ', ')) ($about + "`r`nInstall the latest cumulative update (Windows LAPS) or the legacy LAPS client.")) }
    $active = $working[0]
    $why = $why + "`r`n" + $about
    $more = ''
    # A root after the one in force is ignored by Windows LAPS; a root nothing on this PC applies is only values,
    # wherever it stands in the order, and the text says which is which.
    $ignored = @($working | Select-Object -Skip 1 | ForEach-Object { $_.Name })
    $idle = @($set | Where-Object { -not $_.Works } | ForEach-Object { $_.Name })
    if ($ignored.Count -gt 0) { $more = ' Also set, and ignored while this one is: ' + ($ignored -join ', ') + '.' }
    if ($idle.Count -gt 0) { $more += ' Also set, and applied by nothing on this PC: ' + ($idle -join ', ') + '.' }
    $os = Get-PlOsInfo
    $ad = [bool]$os.DomainJoined
    $entra = [bool]$os.EntraJoined
    if ($active.Legacy) {
        $on = [string](Get-PlRegValue -Path $active.Path -Name 'AdmPwdEnabled' -Default '')
        if ($on -ne '1') { return (New-PlEval 'Warn' ('{0}: AdmPwdEnabled is {1}, so the policy does not switch password management on.{2}' -f $active.Name, $(if ($on) { $on } else { 'not set' }), $more) $why) }
        if (-not $ad) { return (New-PlEval 'Warn' ('{0} is switched on, but it backs the password up to Active Directory only, and this device is not joined to a domain.{1}' -f $active.Name, $more) $why) }
        return (New-PlEval 'Pass' ('{0}: password management on (AdmPwdEnabled 1), backed up to Active Directory.{1}' -f $active.Name, $more) $about)
    }
    $bd = [string](Get-PlRegValue -Path $active.Path -Name 'BackupDirectory' -Default '')
    # 1.35.0 (R-557): a password that is backed up can still be a weak one. Source: Windows LAPS policy settings (Microsoft
    # Learn), which gives the defaults: length 14, complexity 4 (5 to 8 are as strong or are passphrases), age 30 days, reset 24
    # hours after use, expiry protected. Only a value that is set and weaker than its default counts. Expiry protection
    # belongs to the backup in Active Directory.
    $soft = [System.Collections.Generic.List[string]]::new()
    $lapsNum = New-PlMap
    foreach ($n in @('PasswordLength', 'PasswordComplexity', 'PasswordAgeDays', 'PostAuthenticationResetDelay', 'PasswordExpirationProtectionEnabled')) {
        $lapsNum[$n] = ConvertTo-PlNumber (Get-PlRegValue -Path $active.Path -Name $n)
    }
    if ($null -ne $lapsNum['PasswordLength'] -and $lapsNum['PasswordLength'] -lt 14) { $soft.Add('PasswordLength {0} (default 14)' -f $lapsNum['PasswordLength']) }
    if ($null -ne $lapsNum['PasswordComplexity'] -and $lapsNum['PasswordComplexity'] -lt 4) { $soft.Add('PasswordComplexity {0} (default 4)' -f $lapsNum['PasswordComplexity']) }
    if ($null -ne $lapsNum['PasswordAgeDays'] -and $lapsNum['PasswordAgeDays'] -gt 30) { $soft.Add('PasswordAgeDays {0} (default 30)' -f $lapsNum['PasswordAgeDays']) }
    if ($lapsNum['PostAuthenticationResetDelay'] -eq 0) { $soft.Add('PostAuthenticationResetDelay 0 (the password is not changed after use; default 24 hours)') }
    if ($bd -eq '2' -and $lapsNum['PasswordExpirationProtectionEnabled'] -eq 0) { $soft.Add('PasswordExpirationProtectionEnabled 0 (default 1)') }
    if (($bd -eq '1' -and $entra) -or ($bd -eq '2' -and $ad)) {
        if ($soft.Count -gt 0) { return (New-PlEval 'Warn' ('{0}: the password is backed up, but the policy is weaker than the default: {1}.{2}' -f $active.Name, ($soft -join '; '), $more) $about 'Changed') }
    }
    switch ($bd) {
        '1' {
            if ($entra) { return (New-PlEval 'Pass' ('{0}: the password is backed up to Microsoft Entra ID (BackupDirectory 1).{1}' -f $active.Name, $more) $about) }
            return (New-PlEval 'Warn' ('{0}: BackupDirectory 1 backs the password up to Microsoft Entra ID, and this device is not joined to Microsoft Entra ID.{1}' -f $active.Name, $more) $why)
        }
        '2' {
            if ($ad) { return (New-PlEval 'Pass' ('{0}: the password is backed up to Active Directory (BackupDirectory 2).{1}' -f $active.Name, $more) $about) }
            return (New-PlEval 'Warn' ('{0}: BackupDirectory 2 backs the password up to Active Directory, and this device is not joined to a domain.{1}' -f $active.Name, $more) $why)
        }
        { $_ -in @('', '0') } {
            return (New-PlEval 'Warn' ('{0}: BackupDirectory is {1} (Disabled), so the password is not backed up and the other settings of this root are ignored.{2}' -f $active.Name, $(if ($bd) { '0' } else { 'not set' }), $more) $why)
        }
    }
    return (New-PlEval 'Warn' ('{0}: BackupDirectory {1} is not one of the values Windows LAPS knows (0, 1, 2).{2}' -f $active.Name, $bd, $more) $why)
}

function ConvertFrom-PlPrivilegeList {
    <#
    .SYNOPSIS
        Parses a secedit privilege list into SIDs, translating names where possible.
    .DESCRIPTION
        Pure: '*S-1-5-32-544,NT SERVICE\x' -> SID strings (names translated when possible).
    .PARAMETER Value
        Comma-separated privilege holders from secedit.
    #>
    param([string]$Value)
    foreach ($raw in @($Value -split ',')) {
        $s = $raw.Trim()
        if (-not $s) { continue }
        if ($s.StartsWith('*', [StringComparison]::Ordinal)) { $s.Substring(1); continue }
        if ($s -match '^S-1-') { $s; continue }
        try { (New-Object System.Security.Principal.NTAccount($s)).Translate([System.Security.Principal.SecurityIdentifier]).Value }
        catch { $s }
    }
}

function Test-PlUserRights {
    <#
    .SYNOPSIS
        Evaluates who holds sensitive privileges against the expected principals.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $rules = Get-PlRules
    $pr = (Get-PlSecPolTable)['Privilege Rights']
    if ($null -eq $pr) { $pr = (New-PlMap) }
    $findings = [System.Collections.Generic.List[string]]::new()
    $critical = $false
    foreach ($prop in $rules.privExpected.PSObject.Properties) {
        $priv = $prop.Name
        $expected = @(Get-PlList $prop.Value)
        if (-not $pr.ContainsKey($priv)) { continue }
        foreach ($sid in @(ConvertFrom-PlPrivilegeList -Value $pr[$priv])) {
            if ($expected -contains $sid) { continue }
            $svc = $false
            foreach ($pre in @($rules.privServiceSidPrefixes)) { if ($sid.StartsWith([string]$pre, [StringComparison]::OrdinalIgnoreCase)) { $svc = $true } }
            if ($svc -and ($priv -eq 'SeImpersonatePrivilege' -or $priv -eq 'SeAssignPrimaryTokenPrivilege')) { continue }
            $name = $sid
            try { $name = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { }
            if ($priv -in @('SeTcbPrivilege', 'SeCreateTokenPrivilege', 'SeDebugPrivilege', 'SeLoadDriverPrivilege')) { $critical = $true }
            $findings.Add(('{0}: unexpected holder {1} ({2})' -f $priv, $name, $sid))
        }
    }
    if ($findings.Count -eq 0) { return (New-PlEval 'Pass' 'Only default holders' '' 'Default') }
    $st = 'Warn'; if ($critical) { $st = 'Fail' }
    return (New-PlEval $st ('{0} unexpected grant(s)' -f $findings.Count) ($findings -join "`r`n") 'Changed')
}

$script:PlWellKnownSids = @{
    'BUILTIN\ADMINISTRATORS' = 'S-1-5-32-544'; 'BUILTIN\USERS' = 'S-1-5-32-545'; 'BUILTIN\GUESTS' = 'S-1-5-32-546'
    'BUILTIN\BACKUP OPERATORS' = 'S-1-5-32-551'; 'BUILTIN\REMOTE DESKTOP USERS' = 'S-1-5-32-555'
    'NT AUTHORITY\SERVICE' = 'S-1-5-6'; 'NT AUTHORITY\LOCAL SERVICE' = 'S-1-5-19'; 'NT AUTHORITY\NETWORK SERVICE' = 'S-1-5-20'
    'NT AUTHORITY\SYSTEM' = 'S-1-5-18'; 'NT AUTHORITY\AUTHENTICATED USERS' = 'S-1-5-11'; 'EVERYONE' = 'S-1-1-0'
    'NT AUTHORITY\LOCAL ACCOUNT' = 'S-1-5-113'; 'NT AUTHORITY\LOCAL ACCOUNT AND MEMBER OF ADMINISTRATORS GROUP' = 'S-1-5-114'
    # By number, as the 25H2 baseline post warns that Windows may show this account as a bare SID: looked up by name it was
    # "missing" there, and the holder that is right was "not in the baseline" (1.35.0, R-446). The SID is in defltbase.inf.
    'RESTRICTED SERVICES\PRINTSPOOLERSERVICE' = 'S-1-5-99-216390572-1995538116-3857911515-2404958512-2623887229'
}

function ConvertTo-PlSidFromName {
    <#
    .SYNOPSIS
        Translates an English account name from a baseline list into a SID, so localized Windows matches.
    .DESCRIPTION
        English account name from a baseline list -> SID. Well-known names are mapped directly so localized
        systems (where BUILTIN\Administrators has another name) still match. '?name' when unresolvable.
    .PARAMETER Name
        Account name as written in the baseline list.
    #>
    param([string]$Name)
    $n = $Name.Trim()
    if ($n -match '^S-1-') { return $n }
    $n = $n -replace '^(?i)COMPUTERNAME\\', ($env:COMPUTERNAME + '\')
    $u = $n.ToUpperInvariant()
    if ($script:PlWellKnownSids.ContainsKey($u)) { return $script:PlWellKnownSids[$u] }
    try { return (New-Object System.Security.Principal.NTAccount($n)).Translate([System.Security.Principal.SecurityIdentifier]).Value }
    catch { return ('?' + $n) }
}

function Test-PlUserRightBaseline {
    <#
    .SYNOPSIS
        Compares one user right with the exact holder list the Microsoft baseline expects (read-only).
    .DESCRIPTION
        One user right compared with the exact holder list a baseline expects. Read-only. Two things are looser than
        the list (1.34.0): a right that denies something may be denied to more accounts, and a holder that came with a
        later Windows (since, name to build) is not missed on an older one.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $d = Get-PlField $Check 'data'
    $priv = [string](Get-PlField $d 'priv')
    $pr = (Get-PlSecPolTable)['Privilege Rights']
    $actual = @()
    if ($null -ne $pr -and $pr.ContainsKey($priv)) { $actual = @(ConvertFrom-PlPrivilegeList -Value $pr[$priv]) }
    $nameOf = (New-PlMap)
    foreach ($sid in $actual) {
        $nm = $sid
        try { $nm = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { }
        $nameOf[$sid] = $nm
    }
    $resolve = {
        param($list)
        foreach ($x in @($list)) {
            if ($null -eq $x -or [string]$x -eq '') { continue }
            $s = ConvertTo-PlSidFromName ([string]$x)
            if ($s.StartsWith('?', [StringComparison]::Ordinal)) {
                $hit = @($actual | Where-Object { [string]::Equals([string]$nameOf[$_], $s.Substring(1), [StringComparison]::OrdinalIgnoreCase) })
                if ($hit.Count -gt 0) { $s = $hit[0] }
            }
            $s
        }
    }
    # @(...) around the lists: Get-PlList of an empty list writes nothing, which arrived as $null, and @($null)
    # is one empty name, so every right the baseline gives to no one failed with "Missing: " (MSB-10301 and
    # five more).
    $expected = @(& $resolve @(Get-PlList (Get-PlField $d 'expected')))
    $default = @(& $resolve @(Get-PlList (Get-PlField $d 'default')))
    $missing = @($expected | Where-Object { $actual -notcontains $_ })
    $extra = @($actual | Where-Object { $expected -notcontains $_ })
    $since = Get-PlField $d 'since' $null
    if ($null -ne $since) {
        $build = [int](Get-PlOsInfo).Build
        foreach ($p in @($since.PSObject.Properties)) {
            $later = @(& $resolve @([string]$p.Name))
            # An older release that has the holder already got it from Windows as well (a clean 24H2 has the print service),
            # so it is not a change somebody made (1.35.0).
            if ($build -lt [int]$p.Value) {
                $missing = @($missing | Where-Object { $later -notcontains $_ })
                $default += @($later | Where-Object { $default -notcontains $_ -and $actual -contains $_ })
            }
            else { $default += @($later | Where-Object { $default -notcontains $_ }) }
        }
    }
    $cur = 'No one'
    if ($actual.Count -gt 0) { $cur = (@($actual | ForEach-Object { $nameOf[$_] }) -join ', ') }
    $same = ((@($actual | Sort-Object) -join ',') -eq (@($default | Sort-Object) -join ','))
    $ds = 'Changed'; if ($same) { $ds = 'Default' }
    if ($missing.Count -eq 0 -and $extra.Count -eq 0) { return (New-PlEval 'Pass' $cur '' $ds) }
    if ($missing.Count -eq 0 -and $priv.StartsWith('SeDeny', [StringComparison]::Ordinal)) {
        return (New-PlEval 'Pass' $cur ('Denied to more than the baseline asks for: ' + (@($extra | ForEach-Object { $nameOf[$_] + ' (' + $_ + ')' }) -join ', ')) $ds)
    }
    $lines = @()
    if ($extra.Count -gt 0) { $lines += ('Not in the baseline: ' + (@($extra | ForEach-Object { $nameOf[$_] + ' (' + $_ + ')' }) -join ', ')) }
    if ($missing.Count -gt 0) { $lines += ('Missing: ' + (@($missing | ForEach-Object { $_.TrimStart('?') }) -join ', ')) }
    return (New-PlEval 'Fail' $cur ($lines -join "`r`n") $ds)
}

function Test-PlDenyNetworkLocal {
    <#
    .SYNOPSIS
        Evaluates whether local accounts are denied network and Remote Desktop logon on domain-joined PCs.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $pr = (Get-PlSecPolTable)['Privilege Rights']
    $open = @()
    $lines = @()
    # Both rights, as in the baseline (1.35.0, R-471): with the network right alone, Remote Desktop stayed open to a stolen
    # local administrator password.
    foreach ($r in @(
            @{ Right = 'SeDenyNetworkLogonRight'; What = 'network logon'; Policy = 'Deny access to this computer from the network' }
            @{ Right = 'SeDenyRemoteInteractiveLogonRight'; What = 'Remote Desktop logon'; Policy = 'Deny log on through Remote Desktop Services' })) {
        $v = ''
        if ($null -ne $pr -and $pr.ContainsKey($r.Right)) { $v = $pr[$r.Right] }
        $sids = @(ConvertFrom-PlPrivilegeList -Value $v)
        if ($sids -contains 'S-1-5-113' -or $sids -contains 'S-1-5-114') { continue }
        $open += $r.What
        $lines += ('Configure "{0}" with "Local account and member of Administrators group" (S-1-5-114) or "Local account" (S-1-5-113) through Group Policy.' -f $r.Policy)
    }
    if ($open.Count -eq 0) { return (New-PlEval 'Pass' 'Denied: network and Remote Desktop logon') }
    return (New-PlEval 'Fail' ('Local accounts are not denied ' + ($open -join ' and ')) ($lines -join "`r`n"))
}

function Get-PlPwReqTargets {
    <#
    .SYNOPSIS
        Builds one "password required" target per enabled local account, for ACCT-PWREQ.
    .DESCRIPTION
        Before 1.31.0 the check only read the accounts. Each target now names one account by its RID, so a
        profile can set the flag on each account with a journal entry of its own, and a restore can clear it
        again. The account name is carried for the label only: the RID is what is matched and written.
    #>
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($u in @(Get-PlLocalUserTable)) {
        if ([bool]$u.Disabled) { continue }
        $rid = 0
        if (-not [int]::TryParse(([string]$u.SID).Split('-')[-1], [ref]$rid)) { continue }
        $out.Add([pscustomobject]@{ kind = 'LocalUser'; rid = $rid; prop = 'PasswordRequired'; account = [string]$u.Name; rec = $true; def = $true; cmp = 'eq' })
    }
    return @($out.ToArray() | Sort-Object -Property rid)
}

function Get-PlAdminGroupMembers {
    <#
    .SYNOPSIS
        Lists the members of the local Administrators group by SID, whatever the group's local name.
    #>
    return (Get-PlGroupMembers -Sid 'S-1-5-32-544')
}

function Get-PlGroupMembers {
    <#
    .SYNOPSIS
        Lists the members of a built-in local group by SID, whatever the group's local name.
    .DESCRIPTION
        ADSI first: Get-LocalGroupMember stops at a member nobody can resolve (a deleted account of a domain), and that
        is one worth seeing. A group this Windows does not have throws IdentityNotMappedException.
    .PARAMETER Sid
        The SID of the group, as text.
    #>
    param([string]$Sid)
    $grpName = (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
    try {
        $grp = [ADSI]('WinNT://./' + $grpName + ',group')
        foreach ($m in @($grp.psbase.Invoke('Members'))) {
            $n = $m.GetType().InvokeMember('Name', 'GetProperty', $null, $m, $null)
            $p = $m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null)
            [pscustomobject]@{ Name = [string]$n; Path = [string]$p }
        }
    }
    catch {
        foreach ($m in @(Get-LocalGroupMember -SID $Sid -ErrorAction Stop)) { [pscustomobject]@{ Name = [string]$m.Name; Path = [string]$m.SID } }
    }
}

function Test-PlOtherAdmin {
    <#
    .SYNOPSIS
        Says whether somebody besides the built-in Administrator can administer this PC: $true, $false, or $null when
        that could not be read.
    .DESCRIPTION
        Another local account in Administrators counts when it is enabled. A member from a domain or from Microsoft
        Entra ID counts as it is; a SID nobody can resolve (a deleted account) does not.
    #>
    try {
        $members = @(Get-PlAdminGroupMembers)
        $users = @(Get-PlLocalUserTable)
    }
    catch { return $null }
    if ($members.Count -eq 0 -or $users.Count -eq 0) { return $null }
    $here = '(?i)^WinNT://(?:[^/]+/)?' + [regex]::Escape([string]$env:COMPUTERNAME) + '/[^/]+$'
    foreach ($m in $members) {
        $path = [string]$m.Path
        $name = [string]$m.Name
        $u = $null
        if ($path -match $here) { $u = @($users | Where-Object { [string]::Equals([string]$_.Name, $name, [StringComparison]::OrdinalIgnoreCase) }) | Select-Object -First 1; if ($null -eq $u) { continue } }
        else { $u = @($users | Where-Object { [string]$_.SID -and [string]::Equals([string]$_.SID, $path, [StringComparison]::OrdinalIgnoreCase) }) | Select-Object -First 1 }
        if ($null -ne $u) {
            if (-not [bool]$u.Disabled -and [string]$u.SID -notmatch '-500$') { return $true }
            continue
        }
        if ($path -match '(?i)^WinNT://S-1-5-21-' -or ($path -match '(?i)^S-1-5-21-' -and $name -notmatch '\\')) { continue }
        return $true
    }
    return $false
}

function Test-PlAdminGroup {
    <#
    .SYNOPSIS
        Reports the members of the local Administrators group.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $members = @(Get-PlAdminGroupMembers)
    # S-1-12-1-* are Microsoft Entra ID objects (Global Administrator / Entra joined device local administrator
    # roles); they show as raw SIDs because they cannot be resolved locally and are expected on Entra-joined devices.
    $entra = @($members | Where-Object { $_.Name -match '^S-1-12-1-' -or $_.Path -match 'S-1-12-1-' })
    $local = @($members | Where-Object { $entra -notcontains $_ })
    $orphan = @($local | Where-Object { $_.Name -match '^S-1-5-21-' })
    $detail = ($members | ForEach-Object { $_.Name + '  ' + $_.Path }) -join "`r`n"
    if ($entra.Count -gt 0) { $detail += "`r`n" + ('{0} Microsoft Entra ID role/group SID(s): expected on Entra-joined devices.' -f $entra.Count) }
    $cur = '{0} member(s): {1}' -f $members.Count, (($members | ForEach-Object { $_.Name }) -join ', ')
    if ($orphan.Count -gt 0) { return (New-PlEval 'Warn' $cur ("Unresolvable SID(s) in Administrators: deleted accounts, or a domain controller is unreachable.`r`n" + $detail) 'Changed') }
    if ($local.Count -gt 3) { return (New-PlEval 'Warn' $cur $detail 'Changed') }
    return (New-PlEval 'Info' $cur $detail)
}

function Test-PlPrivilegedGroups {
    <#
    .SYNOPSIS
        Reports the members of the local groups that come close to administrator rights or open remote access.
    .DESCRIPTION
        1.35.0 (R-542). Warn: a member of Backup Operators, who read and replace every file whatever its permissions, or of
        Hyper-V Administrators, who control every virtual machine and its disks (Active Directory security groups, Microsoft
        Learn). Info: members of the groups that open remote access or the network settings, which are given on purpose.
        A group this Windows does not have is left out.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $lines = [System.Collections.Generic.List[string]]::new()
    $strong = [System.Collections.Generic.List[string]]::new()
    $others = [System.Collections.Generic.List[string]]::new()
    $unread = [System.Collections.Generic.List[string]]::new()
    $seen = 0
    foreach ($g in @(
            @{ Sid = 'S-1-5-32-551'; Name = 'Backup Operators'; Strong = $true }, @{ Sid = 'S-1-5-32-578'; Name = 'Hyper-V Administrators'; Strong = $true },
            @{ Sid = 'S-1-5-32-555'; Name = 'Remote Desktop Users'; Strong = $false }, @{ Sid = 'S-1-5-32-580'; Name = 'Remote Management Users'; Strong = $false },
            @{ Sid = 'S-1-5-32-562'; Name = 'Distributed COM Users'; Strong = $false }, @{ Sid = 'S-1-5-32-556'; Name = 'Network Configuration Operators'; Strong = $false })) {
        try { $members = @(Get-PlGroupMembers -Sid $g.Sid) }
        catch {
            # PowerShell wraps what a .NET method throws, so the cause is looked at as well.
            $ex = $_.Exception
            while ($null -ne $ex.InnerException) { $ex = $ex.InnerException }
            if ($ex -isnot [System.Security.Principal.IdentityNotMappedException]) { $unread.Add($g.Name + ': ' + $ex.Message) }
            continue
        }
        $seen++
        if ($members.Count -eq 0) { $lines.Add($g.Name + ': no members'); continue }
        $who = $g.Name + ': ' + (@($members | ForEach-Object { $_.Name }) -join ', ')
        if ($g.Strong) { $strong.Add($who) } else { $others.Add($who) }
        foreach ($m in $members) { $lines.Add($g.Name + ': ' + $m.Name + '  ' + $m.Path) }
    }
    # Nothing could be read: no answer, and not "no members".
    if ($seen -eq 0) { throw ('The local groups could not be read: ' + ($unread -join '; ')) }
    foreach ($u in $unread) { $lines.Add('Not read: ' + $u) }
    $detail = $lines -join "`r`n"
    if ($strong.Count -gt 0) { return (New-PlEval 'Warn' ((@($strong) + @($others)) -join '; ') $detail 'Changed') }
    if ($unread.Count -gt 0) { return (New-PlEval 'Warn' ('{0} group(s) could not be read' -f $unread.Count) $detail) }
    if ($others.Count -gt 0) { return (New-PlEval 'Info' ($others -join '; ') $detail 'Changed') }
    return (New-PlEval 'Pass' ('{0} groups checked; none has members' -f $seen) $detail 'Default')
}

function Test-PlAdminProtectionOn {
    <#
    .SYNOPSIS
        Returns $true when Administrator protection is turned on (TypeOfAdminApprovalMode 2).
    #>
    return ([string](Get-PlRegValue -Path 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'TypeOfAdminApprovalMode' -Default '') -eq '2')
}

function Test-PlTrustedHostsNamed {
    <#
    .SYNOPSIS
        Returns $true when a WinRM list of trusted hosts names computers, and not every computer ("*").
    .DESCRIPTION
        "*" alone, or as one entry of the list, stands for every computer (WindowsRemoteManagement.adml). A pattern such as
        *.example.com is a choice somebody made, and passes.
    .PARAMETER Value
        The list, separated by commas.
    #>
    param($Value)
    foreach ($h in @(([string]$Value) -split ',')) { if ($h.Trim() -eq '*') { return $false } }
    return $true
}

function Test-PlChannelBindingOn {
    <#
    .SYNOPSIS
        Returns $true unless the channel binding level of the WinRM service is None.
    .DESCRIPTION
        How Windows writes the setting of the PC (cbt_hardening_level) was not measured, so only the word itself counts, and
        content in another form is not called unsafe (1.35.0, R-549).
    .PARAMETER Value
        None, Relaxed or Strict.
    #>
    param($Value)
    return (-not [string]::Equals(([string]$Value).Trim(), 'None', [StringComparison]::OrdinalIgnoreCase))
}

function Get-PlLowGrant {
    <#
    .SYNOPSIS
        Names the accounts without administrator rights that a security descriptor gives one of the rights in a mask.
    .DESCRIPTION
        Pure (1.35.0, R-540): nothing is read. Entries that are only passed on to child objects do not count, and an earlier
        entry that denies a right to the same account, or to Everyone, takes it away, as Windows goes through the list in
        order. A descriptor without a list gives everybody everything. The owner may always change the permissions, unless
        an entry for OWNER RIGHTS (S-1-3-4) says what the owner may do.
    .PARAMETER Descriptor
        The security descriptor.
    .PARAMETER Mask
        The rights to look for.
    #>
    param([System.Security.AccessControl.RawSecurityDescriptor]$Descriptor, [long]$Mask)
    if ($null -eq $Descriptor.DiscretionaryAcl) { return 'Everyone (it has no permission list)' }
    $denied = New-PlMap
    $found = [System.Collections.Generic.List[string]]::new()
    $ownerSet = $false
    foreach ($ace in $Descriptor.DiscretionaryAcl) {
        if ($ace -isnot [System.Security.AccessControl.QualifiedAce]) { continue }
        if (([int]$ace.AceFlags -band [int][System.Security.AccessControl.AceFlags]::InheritOnly) -ne 0) { continue }
        $sid = [string]$ace.SecurityIdentifier.Value
        if ($sid -eq 'S-1-3-4') { $ownerSet = $true }
        # A mask with the highest bit (read rights in general) arrives as a negative number.
        $bits = [long](ConvertTo-PlUInt32Long ([int]$ace.AccessMask)) -band $Mask
        if ($bits -eq 0) { continue }
        if ($ace.AceQualifier -eq [System.Security.AccessControl.AceQualifier]::AccessDenied) { $denied[$sid] = ([long]$denied[$sid] -bor $bits); continue }
        if ($ace.AceQualifier -ne [System.Security.AccessControl.AceQualifier]::AccessAllowed) { continue }
        foreach ($d in @($sid, 'S-1-1-0')) { if ($denied.ContainsKey($d)) { $bits = $bits -band (-bnot [long]$denied[$d]) } }
        if ($bits -ne 0 -and (Test-PlLowSid -Sid $sid)) {
            $who = [string]$script:PlLowSids[$sid]
            if (-not $who) { $who = $sid }
            if (-not $found.Contains($who)) { $found.Add($who) }
        }
    }
    if (-not $ownerSet -and $null -ne $Descriptor.Owner -and (Test-PlLowSid -Sid ([string]$Descriptor.Owner.Value))) {
        $found.Add('the owner ' + [string]$Descriptor.Owner.Value)
    }
    return $found.ToArray()
}

function Test-PlServicePermissions {
    <#
    .SYNOPSIS
        Evaluates whether a standard user can change a service or a driver: its configuration, or its registry keys.
    .DESCRIPTION
        1.35.0 (R-540). The service manager keeps the permissions of a service that has others than the default under
        Services\<name>\Security. A right counts when it leads to another program: change configuration, change the permissions,
        take ownership, and the general rights that contain them (Service security and access rights, Microsoft Learn).
        Keys: the service itself, Parameters (the DLL of a hosted service) and Performance (a DLL that programs load to read
        counters). In the service key the right to create subkeys counts too, as it is enough to add a missing Performance
        key; below it does not, since a new subkey replaces nothing there. Windows itself gives it to signed-in users in
        embeddedmode\Parameters.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $root = 'HKLM\SYSTEM\CurrentControlSet\Services'
    $names = @(Get-PlRegSubKeyNames -Path $root)
    if ($names.Count -eq 0) { throw 'The list of services could not be read.' }
    # change configuration 0x2, change permissions 0x40000, take ownership 0x80000, all rights 0x10000000, write 0x40000000
    $serviceMask = 0x500C0002
    # set values 0x2 (the other rights are the same bits); create subkeys 0x4 is added for the service key
    $keyMask = 0x500C0002
    $sections = [System.Security.AccessControl.AccessControlSections]'Access, Owner'
    $bad = [System.Collections.Generic.List[string]]::new()
    $unread = [System.Collections.Generic.List[string]]::new()
    $keys = 0
    # 1,243 keys of Windows 11 26H2 share 47 permission lists, so each list is judged once: half a second in place of five.
    $known = New-PlMap
    $h = Open-PlRegKey -Path $root
    try {
        foreach ($n in $names) {
            foreach ($sub in @('\Security', '', '\Parameters', '\Performance')) {
                $key = $null
                try {
                    $key = $h.Key.OpenSubKey($n + $sub)
                    if ($null -eq $key) { continue }
                    if ($sub -eq '\Security') {
                        $form = $key.GetValue('Security')
                        if ($form -isnot [byte[]]) { continue }
                        $mask = $serviceMask
                    }
                    else {
                        $keys++
                        $form = $key.GetAccessControl($sections).GetSecurityDescriptorBinaryForm()
                        $mask = $keyMask
                        if (-not $sub) { $mask = $keyMask -bor 0x4 }
                    }
                    $id = [string]$mask + '|' + [Convert]::ToBase64String($form)
                    if (-not $known.ContainsKey($id)) { $known[$id] = @(Get-PlLowGrant -Descriptor ([System.Security.AccessControl.RawSecurityDescriptor]::new([byte[]]$form, 0)) -Mask $mask) -join ', ' }
                    if (-not $known[$id]) { continue }
                    if ($sub -eq '\Security') { $bad.Add(('{0}: {1} can change the service' -f $n, $known[$id])) }
                    else { $bad.Add(('{0}: {1} can write to the key {2}\{3}{4}' -f $n, $known[$id], $root, $n, $sub)) }
                }
                catch { $unread.Add($n + $sub + ': ' + $_.Exception.Message) }
                finally { if ($null -ne $key) { $key.Close() } }
            }
        }
    }
    finally { Close-PlRegKey $h }
    $lines = @($bad)
    if ($unread.Count -gt 0) { $lines += @($unread | Select-Object -First 20 | ForEach-Object { 'Not read: ' + $_ }) }
    if ($bad.Count -gt 0) { return (New-PlEval 'Fail' ('{0} way(s) for a standard user to change a service' -f $bad.Count) ($lines -join "`r`n") 'Changed') }
    # Permissions that could not be read are not "no standard user can write here".
    if ($unread.Count -gt 0) { return (New-PlEval 'Warn' ('The permissions of {0} service entries could not be read' -f $unread.Count) ($lines -join "`r`n")) }
    return (New-PlEval 'Pass' ('{0} services and drivers, {1} keys checked; standard users cannot change them' -f $names.Count, $keys) '' 'Default')
}

function Test-PlUserWritable {
    <#
    .SYNOPSIS
        Returns $true when standard users can write a file or create files in a folder (cached per path).
    .DESCRIPTION
        True when Everyone/Authenticated Users/Users/Interactive/Anonymous can write the file or create
        files in the folder.
    .PARAMETER Path
        File or folder to test.
    .PARAMETER Directory
        Test the folder rather than the file.
    .PARAMETER CheckIds
        The checks that asked, for one that reads the inventory: permissions that cannot be read leave these
        checks unanswered. Without it the reason is thrown.
    #>
    param([string]$Path, [switch]$Directory, [string[]]$CheckIds)
    if (-not $script:Pl.Cache.ContainsKey('UserWritable')) { $script:Pl.Cache['UserWritable'] = (New-PlMap) }
    $memo = $script:Pl.Cache['UserWritable']
    $mk = ([string]$Directory.IsPresent) + '|' + $Path.ToLowerInvariant()
    if (-not $memo.ContainsKey($mk)) {
        try { $memo[$mk] = [bool](Test-PlUserWritableCore -Path $Path -Directory:$Directory) }
        catch { $memo[$mk] = [string]$_.Exception.Message }
    }
    $v = $memo[$mk]
    if ($v -is [bool]) { return $v }
    # Permissions that could not be read are not "standard users cannot write here": the checks that asked are
    # not evaluated (an inventory check), or the check stops with the reason (a check of its own).
    $ids = @($CheckIds | Where-Object { $_ })
    if ($ids.Count -gt 0) { Add-PlInvError -CheckIds $ids -Message $v; return $false }
    throw $v
}

# Groups that take in accounts without administrator rights (1.35.0, R-484). Before, five of them were known, so a program of a
# service that "Local account" or the group of a domain's users could replace was called safe. Sources: Well-known SIDs
# and Special identities (Microsoft Learn). Left out on purpose: SERVICE, LOCAL SERVICE and NETWORK SERVICE (services, not
# people), CREATOR OWNER (applies to files made later), and Power Users (S-1-5-32-547), which has no members since Vista.
$script:PlLowSids = @{
    'S-1-1-0' = 'Everyone'; 'S-1-2-0' = 'LOCAL'; 'S-1-2-1' = 'CONSOLE LOGON'; 'S-1-5-2' = 'NETWORK'; 'S-1-5-4' = 'INTERACTIVE'; 'S-1-5-7' = 'ANONYMOUS LOGON'
    'S-1-5-11' = 'Authenticated Users'; 'S-1-5-13' = 'TERMINAL SERVER USER'; 'S-1-5-14' = 'REMOTE INTERACTIVE LOGON'; 'S-1-5-15' = 'This Organization'
    'S-1-5-113' = 'Local account'; 'S-1-5-32-545' = 'BUILTIN\Users'; 'S-1-5-32-546' = 'BUILTIN\Guests'; 'S-1-5-32-555' = 'BUILTIN\Remote Desktop Users'
    'S-1-15-2-1' = 'ALL APPLICATION PACKAGES'; 'S-1-15-2-2' = 'ALL RESTRICTED APPLICATION PACKAGES'
}

function Get-PlStandardUserSids {
    <#
    .SYNOPSIS
        Returns the SIDs of the enabled local accounts that are not in Administrators, once per scan.
    .DESCRIPTION
        For rights given to one person by name. Only accounts of this PC: whether an account of a domain is an
        administrator here depends on groups this PC cannot always ask for, and calling such an account a standard
        user would be a guess. The list is empty when the accounts or the group could not be read.
    #>
    return (Get-PlCachedValue -Key 'StandardUserSids' -Fetch {
            $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            try {
                $here = '(?i)^(?:WinNT://(?:[^/]+/)?' + [regex]::Escape([string]$env:COMPUTERNAME) + '/[^/]+|S-1-5-21-.*)$'
                $members = @(Get-PlAdminGroupMembers | Where-Object { [string]$_.Path -match $here })
                if ($members.Count -gt 0) {
                    foreach ($u in @(Get-PlLocalUserTable)) {
                        if ([bool]$u.Disabled -or -not [string]$u.SID) { continue }
                        $isAdmin = $false
                        foreach ($m in $members) { if ([string]$m.Path -eq [string]$u.SID -or [string]::Equals(([string]$m.Name -split '\\')[-1], [string]$u.Name, [StringComparison]::OrdinalIgnoreCase)) { $isAdmin = $true; break } }
                        if (-not $isAdmin) { [void]$set.Add([string]$u.SID) }
                    }
                }
            }
            catch { Write-PlLog ('Local accounts not read for the permission checks: ' + $_.Exception.Message) 'Warn' }
            , $set
        })
}

function Test-PlLowSid {
    <#
    .SYNOPSIS
        Whether an account or group takes in people without administrator rights.
    .PARAMETER Sid
        The SID, as text.
    #>
    param([string]$Sid)
    if ($script:PlLowSids.ContainsKey($Sid)) { return $true }
    if (-not $Sid.StartsWith('S-1-5-21-', [StringComparison]::Ordinal)) { return $false }
    # Domain Users (or None on a PC without a domain), Domain Guests, Domain Computers
    if ($Sid -match '-51[345]$') { return $true }
    # Through -contains, not .Contains(): a function that returns an empty set returns nothing, so on a PC whose accounts are
    # all administrators the call failed, and with it each permission check that met a personal account (1.35.0, R-540;
    # found on the test PC at the key of the service EapHost).
    return (@(Get-PlStandardUserSids) -contains $Sid)
}

function Test-PlUserWritableCore {
    <#
    .SYNOPSIS
        Checks a path's ACL for write rights held by accounts without administrator rights (Test-PlLowSid).
    .DESCRIPTION
        The owner counts too (1.35.0): Windows lets the owner of a file change its permissions whatever they say, unless
        they name OWNER RIGHTS (S-1-3-4). A service program that a standard user owns is theirs to replace.
    .PARAMETER Path
        File or folder to test.
    .PARAMETER Directory
        Test the folder rather than the file.
    #>
    param([string]$Path, [switch]$Directory)
    try { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop }
    catch {
        # A path that is not there has no permissions to read and nobody writes it as a file; a path that is
        # there and whose permissions cannot be read is unknown, never safe.
        if ([System.IO.Directory]::Exists($Path) -or [System.IO.File]::Exists($Path)) { throw ('The permissions of {0} could not be read: {1}' -f $Path, $_.Exception.Message) }
        return $false
    }
    if ($Directory) { $mask = 0x2 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000 }
    else { $mask = 0x2 -bor 0x4 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000 }
    $ownerRights = $false
    foreach ($ace in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        if (($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
        $sid = $ace.IdentityReference.Value
        if ($sid -eq 'S-1-3-4') { $ownerRights = $true }
        # The rights first: most entries give no right to write, and then nobody has to be looked up.
        if (([long]$ace.FileSystemRights -band $mask) -ne 0 -and (Test-PlLowSid -Sid $sid)) { return $true }
    }
    if ($ownerRights) { return $false }
    $owner = ''
    try { $owner = [string]$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value } catch { }
    return ($owner -and $owner.StartsWith('S-1-5-21-', [StringComparison]::Ordinal) -and (Test-PlLowSid -Sid $owner))
}

function Test-PlPathAcl {
    <#
    .SYNOPSIS
        Evaluates whether folders on the system PATH are writable by standard users, or could be made by them.
    .DESCRIPTION
        An entry whose folder does not exist is searched as soon as somebody makes the folder. Under C:\ every
        signed-in user may make one, so the entry an uninstalled program left behind (C:\OldTool\bin) gives a
        standard user a folder of their own in the search order of privileged programs. Since 1.32.0 such an entry
        fails the check; before, it was counted among the folders checked.
        A folder on another computer is named and not opened (Test-PlOnDisk, 1.33.0): who may write there is decided on
        that computer.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $raw = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    # A PATH entry may be quoted; Windows drops the quotes when it searches, and so does this check. A quote left
    # in the path made Test-Path stop with "Illegal characters in path" on Windows PowerShell.
    # Distinct by character, not by the rules of a language: a folder whose name differs from another only in a
    # character without weight is a folder of its own, and has to be looked at too.
    $dirs = Get-PlUniqueStrings @($raw -split ';' | ForEach-Object { $entry = ([string]$_).Trim().Trim('"').Trim(); (Expand-PlEnv $entry).TrimEnd('\') } | Where-Object { $_ })
    $bad = [System.Collections.Generic.List[string]]::new()
    $make = [System.Collections.Generic.List[string]]::new()
    $gone = [System.Collections.Generic.List[string]]::new()
    $away = [System.Collections.Generic.List[string]]::new()
    foreach ($d in $dirs) {
        if (Test-PlNetworkPath -Path $d) { $away.Add($d + '  (on another computer; it was not opened, so who can write to it is not known)'); continue }
        if (Test-PlOnDisk -Path $d -Container) { if (Test-PlUserWritable -Path $d -Directory) { $bad.Add($d) }; continue }
        $up = Get-PlNearestFolder -Path $d
        # Without -Directory the test counts the right to create folders too, which is what is needed here.
        if ($up -and (Test-PlUserWritable -Path $up)) { $make.Add($d + '  (does not exist; standard users can create it in ' + $up + ')') }
        else { $gone.Add($d + '  (does not exist)') }
    }
    $lines = @($bad) + @($make) + @($away) + @($gone)
    if ($bad.Count -eq 0 -and $make.Count -eq 0) {
        $cur = '{0} machine PATH folders checked; none user-writable' -f ($dirs.Count - $gone.Count - $away.Count)
        if ($away.Count -gt 0) { $cur += '; {0} more on another computer, not checked' -f $away.Count }
        if ($gone.Count -gt 0) { $cur += '; {0} more do not exist' -f $gone.Count }
        return (New-PlEval 'Pass' $cur ($lines -join "`r`n"))
    }
    $what = [System.Collections.Generic.List[string]]::new()
    if ($bad.Count -gt 0) { $what.Add('{0} user-writable folder(s) in the machine PATH' -f $bad.Count) }
    if ($make.Count -gt 0) { $what.Add('{0} missing PATH folder(s) that standard users can create' -f $make.Count) }
    return (New-PlEval 'Fail' ($what -join '; ') ($lines -join "`r`n") 'Changed')
}

function Get-PlNearestFolder {
    <#
    .SYNOPSIS
        Returns the closest folder above a path that exists, or an empty text when there is none on a local drive.
    .PARAMETER Path
        Full path of a folder that does not exist.
    #>
    param([string]$Path)
    if (-not (Test-PlPathChars -Path $Path) -or $Path -notmatch '^[A-Za-z]:\\') { return '' }
    $at = $Path.TrimEnd('\')
    while ($true) {
        $cut = $at.LastIndexOf('\', [StringComparison]::Ordinal)
        if ($cut -lt 2) { return '' }
        $at = $at.Substring(0, $cut)
        if ($at.Length -eq 2) { $at += '\' }
        if (Test-PlOnDisk -Path $at -Container) { return $at }
        if ($at.Length -le 3) { return '' }
    }
}

function Test-PlSysmon {
    <#
    .SYNOPSIS
        Evaluates whether Sysmon is installed and running.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $t = Get-PlServiceTable
    foreach ($n in @('SYSMON64', 'SYSMON', 'SYSMONDRV')) {
        if (-not $t.ContainsKey($n)) { continue }
        # The optional feature of Windows 11 creates its service, disabled, before sysmon -i ran: that records nothing (1.35.0).
        if ([string]$t[$n].State -ne 'Running') { return (New-PlEval 'Info' ('Installed, not running: {0} ({1})' -f $t[$n].Name, $t[$n].State) 'Nothing is recorded until Sysmon runs. For the optional feature of Windows 11, run sysmon -i with a configuration file.') }
        return (New-PlEval 'Info' ('Present: {0} ({1})' -f $t[$n].Name, $t[$n].State))
    }
    return (New-PlEval 'Info' 'Not installed')
}

function Test-PlSecureBoot {
    <#
    .SYNOPSIS
        Evaluates whether UEFI Secure Boot is on.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $v = Get-PlRegValue -Path 'HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Name 'UEFISecureBootEnabled'
    if ($null -eq $v) { return (New-PlEval 'Fail' 'Not reported (legacy BIOS/CSM boot, or unsupported firmware)') }
    if ([int]$v -eq 1) { return (New-PlEval 'Pass' 'On') }
    return (New-PlEval 'Fail' 'Off' 'Enable Secure Boot in the UEFI firmware setup.')
}

function Test-PlTpm {
    <#
    .SYNOPSIS
        Evaluates whether a TPM is present, enabled and ready.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $t = @(Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftTpm' -ClassName 'Win32_Tpm' -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)
    if ($t.Count -eq 0) { return (New-PlEval 'Fail' 'No TPM detected') }
    $x = $t[0]
    $spec = ([string]$x.SpecVersion).Split(',')[0].Trim()
    $cur = 'TPM {0}; enabled {1}; activated {2}' -f $spec, $x.IsEnabled_InitialValue, $x.IsActivated_InitialValue
    if ([bool]$x.IsEnabled_InitialValue -and [bool]$x.IsActivated_InitialValue) {
        if ($spec -like '2*') { return (New-PlEval 'Pass' $cur) }
        return (New-PlEval 'Warn' $cur 'TPM 1.2 is below the Windows 11 requirement.')
    }
    return (New-PlEval 'Fail' $cur)
}

function Get-PlDeviceGuard {
    <#
    .SYNOPSIS
        Reads the Win32_DeviceGuard status once per scan.
    #>
    return (Get-PlCachedValue -Key 'DeviceGuard' -Fetch { Get-CimInstance -Namespace 'root/Microsoft/Windows/DeviceGuard' -ClassName 'Win32_DeviceGuard' -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop })
}

function Test-PlVbs {
    <#
    .SYNOPSIS
        Evaluates whether virtualization-based security is running.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $dg = Get-PlDeviceGuard
    # The values of SecurityServicesRunning as "Enable memory integrity" (Microsoft Learn) lists them, 1 to 7.
    $names = @{ 1 = 'Credential Guard'; 2 = 'Memory integrity (HVCI)'; 3 = 'System Guard Secure Launch'; 4 = 'SMM firmware measurement'
        5 = 'Kernel-mode hardware-enforced stack protection'; 6 = 'Kernel-mode hardware-enforced stack protection (audit mode)'; 7 = 'Hypervisor-enforced paging translation' }
    $run = @(Get-PlList $dg.SecurityServicesRunning | Where-Object { [int]$_ -ne 0 } | ForEach-Object { if ($names.ContainsKey([int]$_)) { $names[[int]$_] } else { 'Service ' + $_ } })
    $detail = 'Running VBS services: ' + $(if ($run.Count) { $run -join ', ' } else { 'none' })
    $st = [int]$dg.VirtualizationBasedSecurityStatus
    if ($st -eq 2) { return (New-PlEval 'Pass' 'Running' $detail) }
    if ($st -eq 1) { return (New-PlEval 'Warn' 'Enabled but not running' $detail) }
    return (New-PlEval 'Fail' 'Not enabled' $detail)
}

function Get-PlScriptAssocUser {
    <#
    .SYNOPSIS
        Looks for entries of the signed-in user that decide over the file types EXEC-SCRIPTASSOC opens in Notepad.
    .DESCRIPTION
        HKCU\Software\Classes wins over HKLM\SOFTWARE\Classes in the merged view that Explorer reads, and a user can
        write there without administrator rights (1.35.0, R-476). Two forms count: a command for the class (JSFile),
        and an extension (.js) that points to another class.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON: its targets name the classes.
    #>
    param($Check)
    $ext = @{ jsfile = '.js'; jsefile = '.jse'; vbsfile = '.vbs'; vbefile = '.vbe'; wsffile = '.wsf'; wshfile = '.wsh'; htafile = '.hta' }
    $found = @()
    foreach ($t in @(Get-PlList (Get-PlField $Check 'targets'))) {
        if ([string]$t.path -notmatch '(?i)\\Classes\\([^\\]+)\\Shell\\Open\\Command$') { continue }
        $cls = $Matches[1]
        $s = Get-PlRegState -Path ('HKCU\Software\Classes\' + $cls + '\Shell\Open\Command') -Name ''
        if ([bool]$s.Exists -and [string]$s.Data -notmatch '(?i)\bnotepad\.exe') { $found += ('{0}: {1}' -f $cls, [string]$s.Data) }
        $e = [string]$ext[$cls.ToLowerInvariant()]
        if (-not $e) { continue }
        $s = Get-PlRegState -Path ('HKCU\Software\Classes\' + $e) -Name ''
        if ([bool]$s.Exists -and [string]$s.Data -and -not [string]::Equals([string]$s.Data, $cls, [StringComparison]::OrdinalIgnoreCase)) { $found += ('{0} opens as {1}' -f $e, [string]$s.Data) }
    }
    if ($found.Count -eq 0) { return @{ Status = 'Pass'; Detail = '' } }
    return @{ Status = 'Warn'; Detail = ('For the signed-in user another program opens these files, whatever the setting of the PC says: ' + ($found -join '; ')) }
}

function Get-PlClfsRuntime {
    <#
    .SYNOPSIS
        Reads whether the common log file driver really checks its files.
    .DESCRIPTION
        The policy only overrides; the state is Mode under Services\CLFS\Authentication (KB5056852): 0 enforced,
        1 learning, 2 turned off by an administrator, 3 turned off by Windows. The Windows 11 26H2 test PC has 3, and
        PLAT-CLFS passed there until 1.35.0 (R-442). Only administrators can read the key; without them the answer is
        not known, and not Pass. The key also holds the secret the files are signed with: read nothing else from it.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    #>
    param($Check)
    try { $s = Get-PlRegState -Path 'HKLM\SYSTEM\CurrentControlSet\Services\CLFS\Authentication' -Name 'Mode' }
    catch { return @{ Status = 'NeedsAdmin'; Detail = 'Whether the driver checks its files is in the value Mode, which only administrators can read.' } }
    if (-not [bool]$s.Exists) { return @{ Status = 'Warn'; Detail = 'No Mode value: this Windows does not check common log files yet. The update of October 28, 2025 or a later one brings it.' } }
    switch ([string]$s.Data) {
        '0' { return @{ Status = 'Pass'; Detail = 'Mode 0: the driver refuses a log file that was changed outside it.' } }
        '1' { return @{ Status = 'Pass'; Detail = 'Mode 1: the driver is learning. It signs the log files it opens, and starts to refuse others later.' } }
        '2' { return @{ Status = 'Fail'; Detail = 'Mode 2: an administrator turned the check off (fsutil clfs).' } }
        '3' { return @{ Status = 'Warn'; Detail = 'Mode 3: Windows itself turned the check off, so log files are opened unchecked.' } }
    }
    return @{ Status = 'Warn'; Detail = ('Mode {0} is not a value that Microsoft documents.' -f [string]$s.Data) }
}

function Get-PlHvciRuntime {
    <#
    .SYNOPSIS
        Reads whether memory integrity is actually running.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    #>
    param($Check)
    $dg = Get-PlDeviceGuard
    if (@(Get-PlList $dg.SecurityServicesRunning) -contains 2) { return @{ Status = 'Pass'; Detail = 'HVCI is running.' } }
    return @{ Status = 'Warn'; Detail = 'Configured but not running yet: restart pending, or incompatible drivers blocked it (see Windows Security > Core isolation).' }
}

function Get-PlCredGuardRuntime {
    <#
    .SYNOPSIS
        Reads whether Credential Guard is actually running.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    #>
    param($Check)
    $dg = Get-PlDeviceGuard
    if (@(Get-PlList $dg.SecurityServicesRunning) -contains 1) { return @{ Status = 'Pass'; Detail = 'Credential Guard is running.' } }
    return @{ Status = 'Warn'; Detail = 'Configured but not running yet: restart pending, VBS unavailable, or license/hardware requirements not met.' }
}

function Get-PlLsaPplRuntime {
    <#
    .SYNOPSIS
        Reads whether LSASS actually runs as a protected process.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    #>
    param($Check)
    $os = Get-PlOsInfo
    try {
        $ev = Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Wininit'; Id = 12 } -MaxEvents 1 -ErrorAction Stop
        if ($null -ne $ev -and ($null -eq $os.LastBoot -or $ev.TimeCreated -ge ([datetime]$os.LastBoot).AddMinutes(-10))) {
            return @{ Status = 'Pass'; Detail = ('Wininit event 12 at {0}: {1}' -f $ev.TimeCreated, (($ev.Message -split "`n")[0]).Trim()) }
        }
    }
    catch { }
    return @{ Status = 'Warn'; Detail = 'No Wininit event 12 since the last boot, so LSASS may not be running as a protected process yet (restart required?).' }
}

function Test-PlSmartAppControl {
    <#
    .SYNOPSIS
        Reports the state of Smart App Control.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $v = Get-PlRegValue -Path 'HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy' -Name 'VerifiedAndReputablePolicyState'
    $names = @{ 0 = 'Off'; 1 = 'On (enforced)'; 2 = 'Evaluation' }
    if ($null -eq $v) { return (New-PlEval 'Info' 'Not reported') }
    $n = 'Unknown (' + $v + ')'
    if ($names.ContainsKey([int]$v)) { $n = $names[[int]$v] }
    return (New-PlEval 'Info' $n)
}

function Get-PlBcdElements {
    <#
    .SYNOPSIS
        Reads the boot options Test-PlBcd judges from the boot store by their numbers, or returns $null when the
        store cannot be read that way.
    .DESCRIPTION
        Windows keeps the boot store loaded as HKLM\BCD00000000. Each boot entry is a key under Objects named by
        its GUID, and each option it sets a subkey of Elements named by the option's number, holding the value
        in Element: one byte, 0 or 1, for an option that is on or off, eight bytes for a number. bcdedit prints
        the same options by name, with Yes and No in the language of Windows; the numbers are the same in every
        language. The entry is the one bcdedit /enum {current} /v names by its GUID. Options the entry does not
        set are left out of the table, as bcdedit leaves them out. An entry also takes options from the objects its
        element 14000006 lists (BcdLibraryObjectList_InheritedObjects; {bootloadersettings}, which goes on to
        {globalsettings}), and bcdedit /enum shows the name of the object, not its options. Test signing set there was
        missed (1.35.0, R-490), so those are read too; an option of the entry itself wins. Kernel debugging is 260000a0
        (KernelDebuggerEnabled); 26000010 is detecthal, which weakens nothing (read as debug before 1.32.0).
    .PARAMETER Lines
        What bcdedit /enum {current} /v wrote.
    #>
    param([string[]]$Lines)
    $m = [regex]::Match((@($Lines) -join "`n"), '\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}')
    if (-not $m.Success) { return $null }
    $base = 'HKLM\BCD00000000\Objects\' + $m.Value + '\Elements'
    if (-not (Test-PlRegKey -Path $base)) { return $null }
    $ids = [ordered]@{ '16000049' = 'testsigning'; '16000048' = 'nointegritychecks'; '260000a0' = 'debug'; '16000010' = 'bootdebug'; '16000009' = 'recoveryenabled'; '250000e0' = 'bootstatuspolicy' }
    $out = (New-PlMap)
    $queue = [System.Collections.Generic.Queue[string]]::new()
    $queue.Enqueue($m.Value)
    $done = (New-PlMap)
    # Twenty objects are more than any boot store chains; the limit is for one that lists itself in a ring.
    while ($queue.Count -gt 0 -and $done.Count -lt 20) {
        $obj = $queue.Dequeue()
        if ($done.ContainsKey($obj)) { continue }
        $done[$obj] = $true
        $base = 'HKLM\BCD00000000\Objects\' + $obj + '\Elements'
        foreach ($id in $ids.Keys) {
            if ($out.ContainsKey($ids[$id])) { continue }
            $v = Get-PlRegValue -Path ($base + '\' + $id) -Name 'Element'
            if ($null -eq $v) { continue }
            $bytes = [byte[]]@($v)
            if ($bytes.Length -eq 0) { continue }
            if ($id.StartsWith('25', [StringComparison]::Ordinal)) {
                if ($bytes.Length -ge 8) { $out[$ids[$id]] = [long][BitConverter]::ToInt64($bytes, 0) } else { $out[$ids[$id]] = [long]$bytes[0] }
            }
            else { $out[$ids[$id]] = ($bytes[0] -ne 0) }
        }
        foreach ($next in @(Get-PlList (Get-PlRegValue -Path ($base + '\14000006') -Name 'Element'))) { if ([string]$next -match '^\{[0-9A-Fa-f-]{36}\}$') { $queue.Enqueue([string]$next) } }
    }
    return $out
}

function Test-PlBcd {
    <#
    .SYNOPSIS
        Evaluates the boot configuration for weakened settings (test signing, debugging, integrity checks).
    .DESCRIPTION
        The options are read by number from the boot store (Get-PlBcdElements), the same in every language of
        Windows. Only when that cannot be done are they read from the text bcdedit writes, whose Yes and No
        are translated: the words of the languages listed below are known there.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $r = Invoke-PlNative -FilePath (Get-PlSystemTool 'bcdedit.exe') -Arguments @('/enum', '{current}', '/v')
    if ($r.ExitCode -ne 0) { return (New-PlEval 'Error' ('bcdedit failed: ' + ($r.Output -join ' '))) }
    $bad = [System.Collections.Generic.List[string]]::new()
    $el = Get-PlBcdElements -Lines $r.Output
    if ($null -ne $el) {
        $how = 'Read by number from the boot store (HKLM\BCD00000000), the same in every language of Windows.'
        foreach ($n in @('testsigning', 'nointegritychecks', 'debug', 'bootdebug')) { if ($el.ContainsKey($n) -and $el[$n] -eq $true) { $bad.Add($n + ' = Yes') } }
        if ($el.ContainsKey('recoveryenabled') -and $el['recoveryenabled'] -eq $false) { $bad.Add('recoveryenabled = No (T1490)') }
        # BootStatusPolicy 1 is IgnoreAllFailures.
        if ($el.ContainsKey('bootstatuspolicy') -and [long]$el['bootstatuspolicy'] -eq 1) { $bad.Add('bootstatuspolicy = IgnoreAllFailures (T1490)') }
    }
    else {
        $how = 'Read from the text of bcdedit: the boot store could not be read by number.'
        $noWord = '^(?i:no|nein|non|nee|nej|ei|nie|n.o|hay[i' + [char]0x0131 + ']r)$'
        foreach ($line in $r.Output) {
            $m = [regex]::Match($line, '^\s*(testsigning|nointegritychecks|debug|bootdebug)\s+(\S+)', 'IgnoreCase')
            if ($m.Success -and $m.Groups[2].Value -notmatch $noWord) { $bad.Add(($m.Groups[1].Value + ' = ' + $m.Groups[2].Value)) }
            $m = [regex]::Match($line, '^\s*recoveryenabled\s+(\S+)', 'IgnoreCase')
            if ($m.Success -and $m.Groups[1].Value -match $noWord) { $bad.Add('recoveryenabled = ' + $m.Groups[1].Value + ' (T1490)') }
            $m = [regex]::Match($line, '^\s*bootstatuspolicy\s+(\S+)', 'IgnoreCase')
            if ($m.Success -and $m.Groups[1].Value -match '(?i)^IgnoreAll') { $bad.Add('bootstatuspolicy = ' + $m.Groups[1].Value + ' (T1490)') }
        }
    }
    if ($bad.Count -eq 0) { return (New-PlEval 'Pass' 'No weakening boot options' $how 'Default') }
    return (New-PlEval 'Fail' ($bad -join '; ') ('Fix with bcdedit /set {current} <option> off (recoveryenabled yes, bootstatuspolicy displayallfailures), then restart. ' + $how) 'Changed')
}

function Get-PlSystemMitigation {
    <#
    .SYNOPSIS
        Reads the system-wide exploit mitigations (Get-ProcessMitigation -System), or $null when this Windows
        cannot.
    .DESCRIPTION
        The ProcessMitigations module is .NET Framework code, which PowerShell 7 runs itself only from Windows
        10 1903. Before that it loads it through the Windows PowerShell compatibility layer, where the import
        fails ("Failed to generate proxies"). In PowerShell 7 a read that fails is made again in a Windows
        PowerShell 5.1 child process, which gives the six values the check reads. Windows 10 1607 has no such
        module in either PowerShell: $null.
    #>
    if (Get-Command -Name 'Get-ProcessMitigation' -ErrorAction SilentlyContinue) {
        try { return (Get-ProcessMitigation -System -ErrorAction Stop) }
        catch {
            if ([string]$PSVersionTable.PSEdition -ne 'Core') { throw }
            Write-PlLog ('Get-ProcessMitigation failed in this PowerShell ({0}); reading it with Windows PowerShell.' -f $_.Exception.Message) 'Warn'
        }
    }
    elseif ([string]$PSVersionTable.PSEdition -ne 'Core') { return $null }
    $cmd = "`$ErrorActionPreference='Stop'; `$m = Get-ProcessMitigation -System; " +
        "'DEP=' + `$m.DEP.Enable; 'BottomUp=' + `$m.ASLR.BottomUp; 'HighEntropy=' + `$m.ASLR.HighEntropy; " +
        "'SEHOP=' + `$m.SEHOP.Enable; 'CFG=' + `$m.CFG.Enable; 'Heap=' + `$m.Heap.TerminateOnError"
    $r = Invoke-PlWinPS -Command $cmd
    $v = (New-PlMap)
    foreach ($line in @($r.Output)) { if ([string]$line -match '^(\w+)=(\w*)$') { $v[$Matches[1]] = $Matches[2] } }
    if ($r.ExitCode -ne 0 -or $v.Count -ne 6) { return $null }
    return @{ DEP = @{ Enable = $v.DEP }; ASLR = @{ BottomUp = $v.BottomUp; HighEntropy = $v.HighEntropy }
        SEHOP = @{ Enable = $v.SEHOP }; CFG = @{ Enable = $v.CFG }; Heap = @{ TerminateOnError = $v.Heap } }
}

function Test-PlSystemMitigations {
    <#
    .SYNOPSIS
        Evaluates whether system-wide exploit mitigations are turned off.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $m = Get-PlSystemMitigation
    if ($null -eq $m) { return (New-PlEval 'Info' 'Get-ProcessMitigation is not available in this PowerShell host') }
    $probe = [ordered]@{
        'DEP'            = (Get-PlField (Get-PlField $m 'DEP') 'Enable')
        'ASLR BottomUp'  = (Get-PlField (Get-PlField $m 'ASLR') 'BottomUp')
        'ASLR HighEntropy' = (Get-PlField (Get-PlField $m 'ASLR') 'HighEntropy')
        'SEHOP'          = (Get-PlField (Get-PlField $m 'SEHOP') 'Enable')
        'CFG'            = (Get-PlField (Get-PlField $m 'CFG') 'Enable')
        'Heap validation' = (Get-PlField (Get-PlField $m 'Heap') 'TerminateOnError')
    }
    $off = @($probe.Keys | Where-Object { [string]$probe[$_] -eq 'OFF' })
    $detail = (($probe.Keys | ForEach-Object { '{0}: {1}' -f $_, $probe[$_] }) -join "`r`n")
    if ($off.Count -gt 0) { return (New-PlEval 'Fail' ('Disabled system-wide: ' + ($off -join ', ')) $detail 'Changed') }
    return (New-PlEval 'Pass' 'No system-wide mitigation turned off' $detail 'Default')
}

function Test-PlAppControl {
    <#
    .SYNOPSIS
        Reports App Control for Business and AppLocker policies.
    .DESCRIPTION
        CiTool's IsEnforced says that a policy is active, not that it blocks: a policy in audit mode is active
        too, and only logs. Each active policy that is not one of Windows' own is therefore told apart by its
        options: audit mode, whether it covers user-mode code (UMCI) or drivers only, and whether it leaves
        scripts alone. AppLocker rules are enforced only while the Application Identity service runs.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $lines = [System.Collections.Generic.List[string]]::new()
    $more = [System.Collections.Generic.List[string]]::new()
    $ci = Get-PlSystemTool 'CiTool.exe'
    if (Test-Path -LiteralPath $ci) {
        $r = Invoke-PlNative -FilePath $ci -Arguments @('--list-policies', '--json')
        try {
            $j = ConvertFrom-PlJson -Json (($r.Output | Where-Object { $_ }) -join "`n")
            $pol = @(Get-PlList (Get-PlField $j 'Policies'))
            $active = @($pol | Where-Object { [bool](Get-PlField $_ 'IsEnforced' $false) -and -not [bool](Get-PlField $_ 'IsSystemPolicy' $false) })
            $audit = 0
            foreach ($p in $active) {
                $opts = @(Get-PlList (Get-PlField $p 'PolicyOptions') | ForEach-Object { [string]$_ })
                $mode = 'enforced'
                if ($opts -contains 'Enabled:Audit Mode') { $mode = 'audit mode, logs only'; $audit++ }
                $scope = 'drivers only'
                if ($opts -contains 'Enabled:UMCI') {
                    $scope = 'drivers and programs, scripts too'
                    if ($opts -contains 'Disabled:Script Enforcement') { $scope = 'drivers and programs, not scripts' }
                }
                $name = [string](Get-PlField $p 'FriendlyName' '')
                if (-not $name) { $name = [string](Get-PlField $p 'PolicyID' '') }
                $more.Add(('App Control policy {0}: {1}; {2}' -f (ConvertTo-PlVisibleText -Text $name), $mode, $scope))
            }
            $lines.Add(('App Control: {0} enforced and {1} audit-mode policy(ies) beyond those of Windows, of {2} that CiTool lists' -f ($active.Count - $audit), $audit, $pol.Count))
        }
        catch { $lines.Add('App Control: CiTool present; policy list could not be parsed') }
    }
    else {
        # CiTool came with Windows 11 22H2. Elsewhere Win32_DeviceGuard says whether a code integrity policy is
        # enforced, and the policy files show what is deployed.
        $mode = @{ 0 = 'off'; 1 = 'audit'; 2 = 'enforced' }
        try {
            $dg = Get-PlDeviceGuard
            $k = [int]$dg.CodeIntegrityPolicyEnforcementStatus
            $u = [int]$dg.UsermodeCodeIntegrityPolicyEnforcementStatus
            $kn = 'unknown (' + $k + ')'; if ($mode.ContainsKey($k)) { $kn = $mode[$k] }
            $un = 'unknown (' + $u + ')'; if ($mode.ContainsKey($u)) { $un = $mode[$u] }
            $lines.Add(('App Control: kernel-mode policy {0}, user-mode policy {1} (Win32_DeviceGuard)' -f $kn, $un))
        }
        catch { $lines.Add('App Control: Win32_DeviceGuard could not be read') }
        $ciDir = Join-Path ([Environment]::GetFolderPath('System')) 'CodeIntegrity'
        $files = [System.Collections.Generic.List[string]]::new()
        if (Test-Path -LiteralPath (Join-Path $ciDir 'SiPolicy.p7b')) { $files.Add('SiPolicy.p7b') }
        $cip = @(Get-ChildItem -LiteralPath (Join-Path $ciDir 'CiPolicies\Active') -Filter '*.cip' -ErrorAction SilentlyContinue)
        if ($cip.Count -gt 0) { $files.Add(('{0} file(s) in CiPolicies\Active' -f $cip.Count)) }
        if ($files.Count -gt 0) { $lines.Add('App Control policy files: ' + ($files -join ', ')) } else { $lines.Add('App Control policy files: none deployed') }
    }
    try {
        $x = [xml](Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop)
        $enf = @($x.AppLockerPolicy.RuleCollection | Where-Object { $_.EnforcementMode -eq 'Enabled' -or $_.EnforcementMode -eq 'AuditOnly' } | ForEach-Object { $_.Type + '=' + $_.EnforcementMode })
        if ($enf.Count -gt 0) {
            $svc = Get-PlServiceState -Name 'AppIDSvc'
            $run = ''
            if ([string]$svc.Status -ne 'Running') { $run = ' (the Application Identity service is not running, so Windows does not apply these rules)' }
            $lines.Add('AppLocker: ' + ($enf -join ', ') + $run)
        }
        else { $lines.Add('AppLocker: no enforced rule collections') }
    }
    catch { $lines.Add('AppLocker: not queried') }
    return (New-PlEval 'Info' ($lines -join '; ') ((@($lines) + @($more)) -join "`r`n"))
}

function Test-PlBitLocker {
    <#
    .SYNOPSIS
        Evaluates whether the OS drive is encrypted.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $drive = $env:SystemDrive
    try { $v = @(Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName 'Win32_EncryptableVolume' -Filter ("DriveLetter='" + $drive + "'") -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop) }
    catch {
        $os = Get-PlOsInfo
        if ($os.Family -eq 'Home') { return (New-PlEval 'Fail' 'BitLocker interface not available' 'Home edition: only Device Encryption is offered, and only on supported hardware when signed in with a Microsoft or work account (Settings > Privacy & security > Device encryption).') }
        throw
    }
    if ($v.Count -eq 0) { return (New-PlEval 'Fail' ('No encryptable volume reported for ' + $drive)) }
    $vol = $v[0]
    $methods = @{ 0 = 'None'; 1 = 'AES-128 + diffuser'; 2 = 'AES-256 + diffuser'; 3 = 'AES-128-CBC'; 4 = 'AES-256-CBC'; 5 = 'Hardware'; 6 = 'XTS-AES-128'; 7 = 'XTS-AES-256' }
    $m = [int]$vol.EncryptionMethod
    $mn = [string]$m; if ($methods.ContainsKey($m)) { $mn = $methods[$m] }
    $ps = [int]$vol.ProtectionStatus
    $cur = '{0}: protection {1}; method {2}' -f $drive, $(if ($ps -eq 1) { 'On' } elseif ($ps -eq 0) { 'Off/suspended' } else { 'Unknown' }), $mn
    if ($ps -ne 1) { return (New-PlEval 'Fail' $cur 'Encryption is off or protection is suspended. Back up the recovery key, then enable or resume BitLocker.') }
    if ($m -eq 6 -or $m -eq 7) { return (New-PlEval 'Pass' $cur) }
    return (New-PlEval 'Warn' $cur 'Protected, but not with XTS-AES.')
}

function Test-PlBitLockerPin {
    <#
    .SYNOPSIS
        Evaluates whether the OS drive's BitLocker protectors require a startup PIN (TPM+PIN).
    .DESCRIPTION
        Asks Win32_EncryptableVolume.GetKeyProtectors for the TPM protector types: 1 TPM, 4 TPM And PIN,
        5 TPM And Startup Key, 6 TPM And PIN And Startup Key. Passes with type 4 or 6. N/A when BitLocker
        protection is off, because DATA-BITLOCKER already reports that.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $drive = $env:SystemDrive
    try { $v = @(Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName 'Win32_EncryptableVolume' -Filter ("DriveLetter='" + $drive + "'") -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop) }
    catch {
        if ((Get-PlOsInfo).Family -eq 'Home') { return (New-PlEval 'N/A' 'BitLocker interface not available (Home edition)') }
        throw
    }
    if ($v.Count -eq 0 -or [int]$v[0].ProtectionStatus -ne 1) { return (New-PlEval 'N/A' ('BitLocker protection is off on ' + $drive + ' (see DATA-BITLOCKER)')) }
    $names = @{ 1 = 'TPM'; 4 = 'TPM And PIN'; 5 = 'TPM And Startup Key'; 6 = 'TPM And PIN And Startup Key' }
    $found = [System.Collections.Generic.List[string]]::new()
    $pin = $false
    foreach ($type in @(1, 4, 5, 6)) {
        $r = Invoke-CimMethod -InputObject $v[0] -MethodName 'GetKeyProtectors' -Arguments @{ KeyProtectorType = [uint32]$type } -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop
        # A failed call returns no IDs; reading that as "no protector" would report a false Warn.
        if ($null -ne $r.ReturnValue -and [uint32]$r.ReturnValue -ne 0) { throw ('GetKeyProtectors failed with 0x{0:X8}.' -f [uint32]$r.ReturnValue) }
        if (@($r.VolumeKeyProtectorID | Where-Object { $_ }).Count -gt 0) {
            $found.Add($names[$type])
            if ($type -eq 4 -or $type -eq 6) { $pin = $true }
        }
    }
    $list = 'no TPM-based protector'
    if ($found.Count -gt 0) { $list = ($found -join ', ') }
    $cur = '{0}: {1}' -f $drive, $list
    if ($pin) { return (New-PlEval 'Pass' $cur) }
    return (New-PlEval 'Warn' $cur 'The drive unlocks without user input at power-on. Where theft is a real risk, add a startup PIN after reading the side effects.')
}

function Test-PlSecureBootCerts {
    <#
    .SYNOPSIS
        Evaluates whether Secure Boot trusts Microsoft's 2023 certificates.
    .DESCRIPTION
        UEFICA2023Status decides: Windows sets it to Updated once all new keys and the new boot manager are in
        place. WindowsUEFICA2023Capable is shown and does not decide that: KB5068202 says it is for reference only
        and not to be used for the status (1.33.0).
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $sbState = Get-PlRegValue -Path 'HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Name 'UEFISecureBootEnabled'
    if ($null -eq $sbState -or [int]$sbState -ne 1) { return (New-PlEval 'N/A' 'Secure Boot is off or not reported (see PLAT-SECUREBOOT)') }
    $svc = 'HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing'
    $status = [string](Get-PlRegValue -Path $svc -Name 'UEFICA2023Status' -Default '')
    $err = Get-PlRegValue -Path $svc -Name 'UEFICA2023Error'
    $capable = Get-PlRegValue -Path $svc -Name 'WindowsUEFICA2023Capable'
    $avail = Get-PlRegValue -Path 'HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot' -Name 'AvailableUpdates'
    $capText = @{ 0 = 'Windows UEFI CA 2023 not in DB'; 1 = '2023 certificate in DB'; 2 = '2023 certificate in DB and booting the 2023-signed boot manager' }
    $capN = -1; if ($null -ne $capable) { $capN = [int]$capable }
    $detail = @(
        ('UEFICA2023Status: ' + $(if ($status) { $status } else { '(not set)' })),
        ('WindowsUEFICA2023Capable: ' + $(if ($capText.ContainsKey($capN)) { '{0} ({1})' -f $capN, $capText[$capN] } else { '(not set)' })),
        ('UEFICA2023Error: ' + $(if ($null -ne $err) { $err } else { '(not set)' })),
        ('AvailableUpdates: ' + $(if ($null -ne $avail) { '0x{0:X}' -f [long]$avail } else { '(not set)' }))
    ) -join "`r`n"
    if ($null -ne $err -and [long]$err -ne 0) { return (New-PlEval 'Fail' ('Certificate update failed (error {0})' -f $err) $detail) }
    if ($status -eq 'Updated') { return (New-PlEval 'Pass' 'Updated to the 2023 certificates' $detail) }
    if ($status -eq 'InProgress' -or $capN -ge 1) { return (New-PlEval 'Warn' 'Update in progress (restart(s) pending, or boot manager not yet 2023-signed)' $detail) }
    return (New-PlEval 'Fail' 'Still on the 2011 certificate chain (expired June/October 2026)' $detail)
}

function Test-PlSpecExec {
    <#
    .SYNOPSIS
        Evaluates whether Spectre and Meltdown mitigations are disabled through overrides.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $mm = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
    $ov = Get-PlRegValue -Path $mm -Name 'FeatureSettingsOverride'
    $mask = Get-PlRegValue -Path $mm -Name 'FeatureSettingsOverrideMask'
    $detail = 'FeatureSettingsOverride: {0}; FeatureSettingsOverrideMask: {1}' -f $(if ($null -ne $ov) { $ov } else { '(not set)' }), $(if ($null -ne $mask) { $mask } else { '(not set)' })
    if ($null -eq $ov) { return (New-PlEval 'Pass' 'Not overridden (Windows default mitigations)' $detail 'Default') }
    $o = [long](ConvertTo-PlUInt32Long $ov)
    $m = [long]3; if ($null -ne $mask) { $m = [long](ConvertTo-PlUInt32Long $mask) }
    $off = [System.Collections.Generic.List[string]]::new()
    if (($o -band $m -band 1) -ne 0) { $off.Add('CVE-2017-5715 (Spectre v2)') }
    if (($o -band $m -band 2) -ne 0) { $off.Add('CVE-2017-5754 (Meltdown)') }
    if ($off.Count -gt 0) { return (New-PlEval 'Fail' ('Disabled by registry override: ' + ($off -join ', ')) $detail 'Changed') }
    return (New-PlEval 'Pass' 'Override present; core mitigations not disabled' $detail 'Changed')
}

function Test-PlMiniNt {
    <#
    .SYNOPSIS
        Evaluates whether the MiniNt key is present (it stops event logging).
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    if (Test-PlRegKey -Path 'HKLM\SYSTEM\CurrentControlSet\Control\MiniNt') {
        return (New-PlEval 'Fail' 'MiniNt key present: the Event Log service stops writing after the next restart' 'Delete HKLM\SYSTEM\CurrentControlSet\Control\MiniNt, restart, and investigate who created it.' 'Changed')
    }
    return (New-PlEval 'Pass' 'Absent' '' 'Default')
}

function ConvertTo-PlFlagNumber {
    <#
    .SYNOPSIS
        Reads a registry number that may be a DWORD or a string such as 0x200 or 512; $null when it is neither.
    .PARAMETER Value
        Registry data.
    #>
    param($Value)
    if ($null -eq $Value) { return $null }
    $s = ([string]$Value).Trim()
    if ($s -match '^0[xX]([0-9A-Fa-f]{1,8})$') { return [long][Convert]::ToUInt32($Matches[1], 16) }
    $n = ConvertTo-PlUInt32Long $Value
    if ($n -is [long] -or $n -is [int]) { return [long]$n }
    return $null
}

function Test-PlRestrictedAdmin {
    <#
    .SYNOPSIS
        Evaluates whether this PC accepts Restricted Admin and Remote Credential Guard Remote Desktop logons.
    .DESCRIPTION
        The policy "Remote host allows delegation of non-exportable credentials" (CredentialsDelegation
        AllowProtectedCreds) decides when it is set; otherwise Lsa DisableRestrictedAdmin = 0 turns acceptance on
        and anything else, or no value, leaves it off. Accepted by the policy: Info, as the Microsoft Security
        Baseline sets it. Accepted through the Lsa value with Remote Desktop on: Fail; with Remote Desktop off: Warn,
        because it takes effect as soon as Remote Desktop is turned on.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $pol = Get-PlRegState -Path 'HKLM\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' -Name 'AllowProtectedCreds'
    $lsa = Get-PlRegState -Path 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'DisableRestrictedAdmin'
    $accepted = $false
    $from = ''
    if ($pol.Exists) {
        $accepted = ((ConvertTo-PlFlagNumber $pol.Data) -eq 1)
        $from = 'the policy AllowProtectedCreds = ' + [string]$pol.Data
    }
    elseif ($lsa.Exists) {
        $accepted = ((ConvertTo-PlFlagNumber $lsa.Data) -eq 0)
        $from = 'DisableRestrictedAdmin = ' + [string]$lsa.Data
    }
    if (-not $accepted) {
        if (-not $from) { return (New-PlEval 'Pass' 'Not set: Restricted Admin logons are refused' '' 'Default') }
        return (New-PlEval 'Pass' ('Refused ({0})' -f $from) '' 'Changed')
    }
    # Set by policy, it is what the Microsoft Security Baseline asks for (MSB-10671, so that clients can connect with
    # Remote Credential Guard): an administrator's choice, shown and not judged, or applying the baseline would make
    # this check fail (docs/REVIEW.md, 1.24.0). The Lsa value, which attackers set, is judged below.
    if ($pol.Exists) {
        return (New-PlEval 'Info' ('Accepted ({0}), as the Microsoft Security Baseline sets it (MSB-10671)' -f $from) 'The policy lets clients connect with Remote Credential Guard, which sends no reusable password; it also accepts Restricted Admin connections, where a stolen NTLM hash is enough. If nobody connects to this PC that way, the policy can be removed.' 'Changed')
    }
    # Remote Desktop: the policy wins over the local setting; with neither, Windows refuses connections.
    $deny = 1
    $tsPol = Get-PlRegState -Path 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -Name 'fDenyTSConnections'
    $tsLoc = Get-PlRegState -Path 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections'
    if ($tsPol.Exists) { $deny = ConvertTo-PlFlagNumber $tsPol.Data }
    elseif ($tsLoc.Exists) { $deny = ConvertTo-PlFlagNumber $tsLoc.Data }
    $why = 'With it, a stolen NTLM hash is enough to open a Remote Desktop session to this PC (mstsc /restrictedAdmin, xfreerdp /pth). Remote Credential Guard needs the same setting: if you connect to this PC with it on purpose, this is expected.'
    if ($deny -eq 0) { return (New-PlEval 'Fail' ('Accepted ({0}), and Remote Desktop is on' -f $from) $why 'Changed') }
    return (New-PlEval 'Warn' ('Accepted ({0}); Remote Desktop is off now' -f $from) ($why + ' It takes effect as soon as Remote Desktop is turned on.') 'Changed')
}

function Find-PlLsassDumpFile {
    <#
    .SYNOPSIS
        Lists lsass*.dmp files in a folder and its direct subfolders (SilentProcessExit writes one subfolder per dump).
    .PARAMETER Folder
        Folder to look in; environment variables are expanded.
    .PARAMETER Unread
        Receives the folders that were not searched, with the reason (1.35.0, R-499). A folder on another computer is one:
        opening it from an elevated scan would sign in there with the administrator's account (Test-PlNetworkPath).
    #>
    param([string]$Folder, [System.Collections.Generic.List[string]]$Unread)
    if (-not $Folder) { return }
    $f = [Environment]::ExpandEnvironmentVariables($Folder)
    if (Test-PlNetworkPath -Path $f) { if ($null -ne $Unread) { $Unread.Add($f + ' (on another computer; it was not opened)') }; return }
    if (-not (Test-Path -LiteralPath $f -PathType Container)) { return }
    $dirs = @($f)
    $sub = @()
    try { $sub = @(Get-ChildItem -LiteralPath $f -Directory -Force -ErrorAction Stop | ForEach-Object { $_.FullName }) } catch { if ($null -ne $Unread) { $Unread.Add($f + ' (' + $_.Exception.Message + ')') }; return }
    if ($sub.Count -gt 200 -and $null -ne $Unread) { $Unread.Add(('{0} ({1:N0} subfolders; the first 200 were searched)' -f $f, $sub.Count)) }
    $dirs += @($sub | Select-Object -First 200)
    foreach ($d in $dirs) {
        try { Get-ChildItem -LiteralPath $d -Filter 'lsass*.dmp' -File -Force -ErrorAction Stop | ForEach-Object { $_.FullName } } catch { if ($null -ne $Unread) { $Unread.Add($d + ' (' + $_.Exception.Message + ')') } }
    }
}

function Test-PlLsassDumpConfig {
    <#
    .SYNOPSIS
        Evaluates whether crash reporting or the silent process exit monitor is set up to write a dump of LSASS.
    .DESCRIPTION
        Fail: a Windows Error Reporting LocalDumps key for lsass.exe, a SilentProcessExit entry for lsass.exe with
        local dumps on (ReportingMode bit 2), or an lsass dump file in the folders those settings use. Warn: full
        dumps for every program (LocalDumps DumpType 2), which LSASS Shtinkering needs and developers also use.
        The GlobalFlag 0x200 of lsass.exe (the silent process exit monitor) is reported with them.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $fail = [System.Collections.Generic.List[string]]::new()
    $warn = [System.Collections.Generic.List[string]]::new()
    $folders = [System.Collections.Generic.List[string]]::new()
    # Dumps of system services go to the system profile (Collecting User-Mode Dumps).
    $folders.Add((Join-Path $env:SystemRoot 'System32\config\systemprofile\AppData\Local\CrashDumps'))
    $wer = 'HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps'
    $k = $wer + '\lsass.exe'
    if (Test-PlRegKey -Path $k) {
        $dt = Get-PlRegState -Path $k -Name 'DumpType'
        $df = Get-PlRegState -Path $k -Name 'DumpFolder'
        $type = '1 (mini dump, the default)'
        if ($dt.Exists) { $type = [string]$dt.Data }
        if ($df.Exists) { $folders.Add([string]$df.Data) }
        $fail.Add(('Windows Error Reporting writes a dump of lsass.exe: {0} (DumpType {1})' -f $k, $type))
    }
    $gdt = Get-PlRegState -Path $wer -Name 'DumpType'
    # DumpType 0 takes its content from CustomDumpFlags, and 0x2 there (MiniDumpWithFullMemory) is a full dump as well
    # (Collecting User-Mode Dumps; MINIDUMP_TYPE), which the test for 2 alone missed (1.35.0, R-480).
    $gType = -1
    if ($gdt.Exists) { $gType = ConvertTo-PlFlagNumber $gdt.Data }
    $custom = $false
    if ($gType -eq 0) {
        $cdf = Get-PlRegState -Path $wer -Name 'CustomDumpFlags'
        $custom = ($cdf.Exists -and ((ConvertTo-PlFlagNumber $cdf.Data) -band 2) -ne 0)
    }
    if ($gType -eq 2 -or $custom) {
        $gdf = Get-PlRegState -Path $wer -Name 'DumpFolder'
        if ($gdf.Exists) { $folders.Add([string]$gdf.Data) }
        $warn.Add(('Windows Error Reporting writes a full memory dump of every program that crashes: {0} DumpType {1}. LSASS Shtinkering needs this to dump lsass.exe; developers also set it.' -f $wer, $(if ($custom) { '0 with full memory in CustomDumpFlags' } else { '2' })))
    }
    $nt = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $spe = $nt + '\SilentProcessExit\lsass.exe'
    $rm = Get-PlRegState -Path $spe -Name 'ReportingMode'
    $rmv = $null
    if ($rm.Exists) { $rmv = ConvertTo-PlFlagNumber $rm.Data }
    if ($null -ne $rmv -and ($rmv -band 2) -ne 0) {
        $lf = Get-PlRegState -Path $spe -Name 'LocalDumpFolder'
        $folder = '%TEMP%\Silent Process Exit (the default)'
        if ($lf.Exists) { $folder = [string]$lf.Data; $folders.Add($folder) }
        else { $folders.Add((Join-Path $env:SystemRoot 'Temp\Silent Process Exit')) }
        $fail.Add(('The silent process exit monitor writes a dump of lsass.exe: {0} (ReportingMode {1}, LocalDumpFolder {2})' -f $spe, [string]$rm.Data, $folder))
    }
    $gf = Get-PlRegState -Path ($nt + '\Image File Execution Options\lsass.exe') -Name 'GlobalFlag'
    if ($gf.Exists) {
        $gfv = ConvertTo-PlFlagNumber $gf.Data
        if ($null -ne $gfv -and ($gfv -band 0x200) -ne 0) {
            $line = 'Image File Execution Options turns on the silent process exit monitor for lsass.exe (GlobalFlag ' + [string]$gf.Data + ')'
            if ($fail.Count -gt 0) { $fail.Add($line) } else { $warn.Add($line) }
        }
    }
    $unread = [System.Collections.Generic.List[string]]::new()
    $seen = New-PlMap
    foreach ($f in $folders) {
        foreach ($file in @(Find-PlLsassDumpFile -Folder $f -Unread $unread)) {
            if ($seen.ContainsKey($file)) { continue }
            $seen[$file] = $true
            $fail.Add('Dump file of lsass.exe: ' + $file)
        }
    }
    $detail = ((@($fail) + @($warn) + @($unread | ForEach-Object { 'Not searched for dump files: ' + $_ })) -join "`r`n")
    if ($fail.Count -gt 0) { return (New-PlEval 'Fail' ('{0} finding(s): a dump of lsass.exe is set up or present' -f ($fail.Count + $warn.Count)) $detail 'Changed') }
    if ($warn.Count -gt 0) { return (New-PlEval 'Warn' 'Full memory dumps for every program that crashes' $detail 'Changed') }
    return (New-PlEval 'Pass' 'No dump of lsass.exe is set up' $detail 'Default')
}

function Test-PlDriftSetting {
    <#
    .SYNOPSIS
        Returns $true when a journal target is a setting of a check (a catalog target, or a per-interface value a
        check lists), $false for an item of the Running & persistence list.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER Index
        The catalog target index (Get-PlCatalogTargetIndex).
    #>
    param($Target, $Index)
    if ($null -ne $Index -and $Index.ContainsKey((Get-PlTargetKey $Target))) { return $true }
    # 1.29.0: the setting of a person signed in in another session is a copy of a per-user catalog setting.
    $twin = Get-PlHkcuTwin -Target $Target
    if ($null -ne $Index -and $null -ne $twin -and $Index.ContainsKey((Get-PlTargetKey $twin))) { return $true }
    if ([string](Get-PlField $Target 'kind') -ne 'Registry') { return $false }
    $path = [string](Get-PlField $Target 'path'); $name = [string](Get-PlField $Target 'name')
    foreach ($d in @(Get-PlDynAllowRules)) {
        if ((Test-PlRegex -Text $path -Pattern $d.PathRe) -and [string]::Equals($name, $d.Name, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Test-PlJournalDrift {
    <#
    .SYNOPSIS
        Evaluates whether the settings Palisade last changed on this computer are still as it left them.
    .DESCRIPTION
        Takes the latest journal entry of this computer for each setting and compares the state read back after
        that change (verified; after when there is none) with the state now. A setting that differs has drifted:
        Fail when the difference lowers protection (a catalog setting that passed then fails now, or a removed
        autostart entry, service, task or firewall rule is back), Warn otherwise. An item of the Running &
        persistence list is listed only when its change lowers protection. Not compared: entries that
        failed or did not take effect, process entries, entries that fail the integrity check, per-user values
        written for another user (since 1.29.0 compared when that person is signed in and Palisade runs
        elevated), and targets Palisade no longer knows.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $j = $null
    try { $j = Read-PlJournal }
    catch { return (New-PlEval 'Error' 'The change journal could not be read' $_.Exception.Message) }
    if (-not $j.Exists) { return (New-PlEval 'N/A' 'Palisade has not changed this PC' ('There is no change journal at ' + $j.Path + '.')) }
    $os = Get-PlOsInfo
    $me = [string]$os.ComputerName
    $user = [string]$os.CurrentUser
    $byKey = (New-PlOrderedMap)
    $elsewhere = 0
    foreach ($r in @($j.Records | Sort-Object -Property @{ Expression = { [string]$_.Entry.time } }, 'Line')) {
        if ($null -eq $r) { continue }
        $e = $r.Entry
        if (-not [string]::Equals([string](Get-PlField $e 'computer' ''), $me, [StringComparison]::OrdinalIgnoreCase)) { $elsewhere++; continue }
        $k = [string](Get-PlField $e 'key' '')
        if (-not $k -or [string](Get-PlField $e 'kind' '') -eq 'Process') { continue }
        # The latest entry decides, trusted or not: an older entry would report a state that was changed since.
        $byKey[$k] = $r
    }
    $held = 0; $notChecked = 0; $unread = 0; $untrusted = 0; $otherUser = 0; $quiet = 0
    $idx = Get-PlCatalogTargetIndex
    $weaker = [System.Collections.Generic.List[string]]::new()
    $other = [System.Collections.Generic.List[string]]::new()
    foreach ($k in @($byKey.Keys)) {
        $r = $byKey[$k]
        $e = $r.Entry
        if (-not $r.Trusted) { $untrusted++; continue }
        if ([string](Get-PlField $e 'result' '') -ne 'Applied') { $notChecked++; continue }
        $jt = Get-PlField $e 'target'
        if ($null -eq $jt) { $notChecked++; continue }
        $allowed = Test-PlTargetAllowed -Target $jt
        $t = $allowed.Target
        if (-not $allowed.Allowed -or $null -eq $t) { $notChecked++; continue }
        if ([string](Get-PlField $t 'path' '') -match '^(?i)HKCU\\' -and -not [string]::Equals([string](Get-PlField $e 'user' ''), $user, [StringComparison]::OrdinalIgnoreCase)) { $otherUser++; continue }
        # 1.29.0: the setting of a person in another session can be read only while they are signed in, elevated.
        $tus = Get-PlUserTargetSid -Target $t
        if ($tus -and (-not $script:Pl.IsAdmin -or -not (Test-PlUserHiveLoaded -Sid $tus))) { $otherUser++; continue }
        $want = Get-PlField $e 'verified'
        if ($null -eq $want) { $want = Get-PlField $e 'after' }
        if ($null -eq $want) { $notChecked++; continue }
        $now = $null
        try { $now = Get-PlTargetState $t } catch { $now = $null }
        if ($null -eq $now) { $unread++; continue }
        if (Test-PlStateEqual -Target $t -A $now -B $want) { $held++; continue }
        $cid = [string](Get-PlField $e 'checkId' '')
        if (-not $cid) { $cid = [string]$allowed.CheckId }
        $w = ''
        try { $w = Get-PlWeakeningNote -Target $t -Before $want -Desired $now -CheckId $cid } catch { $w = '' }
        if (-not $w -and -not (Test-PlDriftSetting -Target $t -Index $idx)) {
            # An item of the Running & persistence list that changed without lowering protection (an entry
            # Palisade put back is gone again): counted, not listed. One that is back after a removal is listed.
            $quiet++
            continue
        }
        $when = [string](Get-PlField $e 'time' '')
        if ($when.Length -ge 10) { $when = $when.Substring(0, 10) }
        $label = [string](Get-PlField $e 'title' '')
        if ($cid) { $label = $cid + ' ' + $label }
        $line = '{0} ({1}): Palisade left {2} on {3}, now {4}' -f $label, [string](Get-PlField $e 'location' ''), (Format-PlState -Target $t -State $want), $when, (Format-PlState -Target $t -State $now)
        if ($w) { $weaker.Add($line + '. Lowers protection.') } else { $other.Add($line + '.') }
    }
    $notes = [System.Collections.Generic.List[string]]::new()
    if (-not $j.OwnerTrusted) { $notes.Add(('The entries of the journal were not compared, because ' + [string](Get-PlField $j 'Doubt' 'the file is not owned by Administrators or SYSTEM') + '.')) }
    elseif (-not $j.ChainOk) { $notes.Add(('The journal fails its integrity check from line {0} on; settings whose latest entry comes after it were not compared.' -f $j.FirstBadLine)) }
    if ($untrusted -gt 0) { $notes.Add(('{0} setting(s) not compared: their latest entry fails the integrity check.' -f $untrusted)) }
    if ($unread -gt 0) { $notes.Add(('{0} setting(s) could not be read now.' -f $unread)) }
    if ($notChecked -gt 0) { $notes.Add(('{0} setting(s) not compared: their latest change failed or did not take effect, or Palisade no longer knows the setting.' -f $notChecked)) }
    if ($otherUser -gt 0) { $notes.Add(('{0} per-user setting(s) of another user not compared.' -f $otherUser)) }
    if ($quiet -gt 0) { $notes.Add(('{0} Running & persistence item(s) changed since Palisade acted on them without lowering protection (an entry it put back is gone again), so they are not listed.' -f $quiet)) }
    if ($elsewhere -gt 0) { $notes.Add(('{0} journal entries of other computers (or of this one under another name) left out.' -f $elsewhere)) }
    $lines = @($weaker) + @($other)
    $max = 40
    $parts = [System.Collections.Generic.List[string]]::new()
    if ($lines.Count -gt 0) { $parts.Add((@($lines | Select-Object -First $max) -join "`r`n")) }
    if ($lines.Count -gt $max) { $parts.Add(('... and {0} more.' -f ($lines.Count - $max))) }
    if ($notes.Count -gt 0) { $parts.Add(($notes -join "`r`n")) }
    $detail = $parts -join "`r`n"
    $checked = $held + $lines.Count
    if ($weaker.Count -gt 0) { return (New-PlEval 'Fail' ('{0} of {1} settings changed since Palisade set them; {2} now protect less' -f $lines.Count, $checked, $weaker.Count) $detail 'Changed') }
    if ($other.Count -gt 0) { return (New-PlEval 'Warn' ('{0} of {1} settings changed since Palisade set them' -f $lines.Count, $checked) $detail 'Changed') }
    if (-not $j.OwnerTrusted -or -not $j.ChainOk) { return (New-PlEval 'Warn' ('The journal fails its integrity check; {0} settings checked still hold' -f $held) $detail) }
    if ($checked -eq 0) { return (New-PlEval 'N/A' 'Palisade has not changed a setting on this PC' $detail) }
    return (New-PlEval 'Pass' ('All {0} settings Palisade changed still hold' -f $held) $detail)
}

function Test-PlHiveAcl {
    <#
    .SYNOPSIS
        Evaluates whether standard users can read the SAM, SYSTEM and SECURITY hives (HiveNightmare).
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    # FILE_READ_DATA, GENERIC_ALL, GENERIC_READ (as unsigned values)
    $readMask = [long]1 -bor [long]268435456 -bor [long]2147483648
    $hits = [System.Collections.Generic.List[string]]::new()
    $cfg = Join-Path ([Environment]::GetFolderPath('System')) 'config'
    foreach ($h in @('SAM', 'SYSTEM', 'SECURITY')) {
        $f = Join-Path $cfg $h
        $acl = Get-Acl -LiteralPath $f -ErrorAction Stop
        foreach ($ace in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
            if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
            $sid = $ace.IdentityReference.Value
            if (((ConvertTo-PlUInt32Long ([int]$ace.FileSystemRights)) -band $readMask) -eq 0 -or -not (Test-PlLowSid -Sid $sid)) { continue }
            $who = [string]$script:PlLowSids[$sid]
            if (-not $who) { $who = $sid; try { $who = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { } }
            $hits.Add(('{0}: {1} can read ({2})' -f $h, $who, $ace.FileSystemRights))
        }
    }
    $shadows = $null
    try { $shadows = @(Get-CimInstance -ClassName Win32_ShadowCopy -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop).Count } catch { }
    $sc = $(if ($null -ne $shadows) { '{0} volume shadow copy(ies) present.' -f $shadows } else { 'Shadow copies not queried.' })
    if ($hits.Count -gt 0) {
        return (New-PlEval 'Fail' ('Hive files readable by non-admins ({0} ACE(s))' -f $hits.Count) (($hits -join "`r`n") + "`r`n" + $sc + ' Shadow copies made while the ACL was open keep readable hives: delete them after fixing the ACL (KB5005357).') 'Changed')
    }
    return (New-PlEval 'Pass' 'Only privileged principals can read the hive files' $sc 'Default')
}

function Test-PlWsusTransport {
    <#
    .SYNOPSIS
        Evaluates whether a configured WSUS server is reached over HTTPS.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $wu = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $use = Get-PlRegValue -Path ($wu + '\AU') -Name 'UseWUServer'
    $srv = [string](Get-PlRegValue -Path $wu -Name 'WUServer' -Default '')
    $stat = [string](Get-PlRegValue -Path $wu -Name 'WUStatusServer' -Default '')
    # Intune names the server in its own place (Policy CSP, Update/UpdateServiceUrl), without UseWUServer (1.35.0, R-501).
    $mdm = [string](Get-PlRegValue -Path 'HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Update' -Name 'UpdateServiceUrl' -Default '')
    if ($mdm -and ($null -eq $use -or [int]$use -ne 1 -or -not $srv)) { $use = 1; $srv = $mdm; $stat = '' }
    if ($null -eq $use -or [int]$use -ne 1 -or -not $srv) { return (New-PlEval 'N/A' 'No WSUS server configured (Microsoft Update is used)') }
    $detail = 'WUServer: {0}; WUStatusServer: {1}' -f $srv, $(if ($stat) { $stat } else { '(not set)' })
    $plain = @(@($srv, $stat) | Where-Object { $_ -and $_ -match '^(?i)http://' })
    # 1.35.0 (R-546): three more values of the same policy loosen the connection to an HTTPS server. Sources: WindowsUpdate.admx
    # (CorpWuURL) and Policy CSP Update, which gives 0 or absent as the default of each. They count only here, as Windows
    # reads them only with a server of its own.
    $loose = [System.Collections.Generic.List[string]]::new()
    foreach ($x in @(
            @{ Name = 'DoNotEnforceHTTPSForUpdateDetectionFromIntranetUpdateService'; Text = 'updates may be looked for over plain HTTP' },
            @{ Name = 'DoNotEnforceEnterpriseTLSCertPinningForUpdateDetection'; Text = 'the certificates pinned for the server are not enforced' },
            @{ Name = 'SetProxyBehaviorForUpdateDetection'; Text = 'the proxy a user has set is used when the one of the PC fails' })) {
        if ([string](Get-PlRegValue -Path $wu -Name $x.Name -Default '') -eq '1') { $loose.Add($x.Name + ' = 1: ' + $x.Text) }
    }
    if ($loose.Count -gt 0) { $detail += "`r`n" + ($loose -join "`r`n") }
    if ($plain.Count -gt 0) { return (New-PlEval 'Fail' ('WSUS over plain HTTP: ' + ($plain -join ', ')) $detail 'Changed') }
    if ($loose.Count -gt 0) { return (New-PlEval 'Warn' ('WSUS over HTTPS, loosened by policy: ' + (@($loose | ForEach-Object { ($_ -split ' = ')[0] }) -join ', ')) $detail 'Changed') }
    return (New-PlEval 'Pass' ('WSUS over HTTPS: ' + $srv) $detail 'Changed')
}

function Get-PlNetbiosTargets {
    <#
    .SYNOPSIS
        Builds one NetbiosOptions target per network interface, for the NetBIOS over TCP/IP check.
    #>
    $base = 'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
    foreach ($n in @(Get-PlRegSubKeyNames -Path $base)) {
        if ($n -like 'Tcpip_*') {
            [pscustomobject]@{ kind = 'Registry'; path = ($base + '\' + $n); name = 'NetbiosOptions'; type = 'DWord'; rec = 2; def = 0; eff = 0; cmp = 'eq' }
        }
    }
}

function Get-PlFindingIndex {
    <#
    .SYNOPSIS
        Indexes an inventory by the check ids its items are tagged with, once per inventory.
    .DESCRIPTION
        25 checks read the inventory. Filtering every item for each of them cost (checks x items) script block
        calls; one pass builds check id -> items, kept until another inventory is asked about.
    .PARAMETER Inventory
        The inventory collected by this scan.
    #>
    param([object[]]$Inventory)
    $c = $script:Pl.Cache['FindingIndex']
    if ($null -ne $c -and [object]::ReferenceEquals($c.Ref, $Inventory)) { return $c.Map }
    $map = (New-PlMap)
    foreach ($i in @($Inventory)) {
        if ($null -eq $i) { continue }
        foreach ($f in @($i.Findings)) {
            $k = [string]$f
            if (-not $map.ContainsKey($k)) { $map[$k] = [System.Collections.Generic.List[object]]::new() }
            $map[$k].Add($i)
        }
    }
    $script:Pl.Cache['FindingIndex'] = @{ Ref = $Inventory; Map = $map }
    return $map
}

function Test-PlInventoryFinding {
    <#
    .SYNOPSIS
        Generic evaluator for checks fed by the inventory: collectors tag items with check ids.
    .DESCRIPTION
        No findings is a Pass only when the part of the inventory the check depends on was read. When that
        part failed (Add-PlInvError), the check is an Error; when findings exist anyway, they are reported with
        a note that the list may be incomplete. Without elevation, the checks fed by scheduled tasks and
        processes report Info, because other users' tasks and command lines are not visible.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    if ($null -eq $Inventory) { return (New-PlEval 'N/A' 'Inventory not collected (run a full scan)') }
    $id = [string]$Check.id
    $errs = @()
    if ($null -ne $script:Pl.InvErrors -and $script:Pl.InvErrors.ContainsKey($id)) { $errs = @($script:Pl.InvErrors[$id]) }
    # What a part of the inventory could not read where the check does not look (Add-PlInvNote): said, not judged.
    $notes = ''
    if ($null -ne $script:Pl.InvNotes -and $script:Pl.InvNotes.ContainsKey($id)) { $notes = (@($script:Pl.InvNotes[$id]) -join "`r`n") }
    $found = (Get-PlFindingIndex -Inventory $Inventory)[$id]
    $hits = @()
    if ($null -ne $found) { $hits = @($found | Sort-Object -Property SevRank -Descending) }
    if ($hits.Count -eq 0) {
        # Only administrators may read the part on this PC (Add-PlInvNeedsAdmin): said as for a check marked admin.
        if (-not $script:Pl.IsAdmin -and $null -ne $script:Pl.InvNeedsAdmin -and $script:Pl.InvNeedsAdmin.ContainsKey($id)) {
            return (New-PlEval 'NeedsAdmin' 'Run Palisade elevated to evaluate this check' ((@([string]$script:Pl.InvNeedsAdmin[$id]) + @($errs) + @($notes | Where-Object { $_ })) -join "`r`n"))
        }
        if ($errs.Count -gt 0) { return (New-PlEval 'Error' 'Not evaluated: part of the inventory could not be read' ((@($errs) + @($notes | Where-Object { $_ })) -join "`r`n")) }
        if (-not $script:Pl.IsAdmin -and $script:PlUserViewChecks -contains $id) {
            $seen = 'Without elevation, scheduled tasks, program files and command lines of other accounts are not visible. Run Palisade as administrator for a complete answer.'
            return (New-PlEval 'Info' 'No findings in what a standard user can see' ((@($seen) + @($notes | Where-Object { $_ })) -join "`r`n"))
        }
        return (New-PlEval 'Pass' 'No findings' $notes 'Default')
    }
    $max = [int]$hits[0].SevRank
    $detail = ($hits | Select-Object -First 25 | ForEach-Object {
            $p = ''; if ($_.Path) { $p = '  [' + $_.Path + ']' }
            '[{0}] {1}: {2} - {3}{4}' -f $_.Severity, $_.Kind, $_.Name, $_.Reasons, $p
        }) -join "`r`n"
    if ($hits.Count -gt 25) { $detail += ("`r`n... and {0} more on the Running & persistence tab" -f ($hits.Count - 25)) }
    if ($errs.Count -gt 0) { $detail += ("`r`nThis list may be incomplete: " + ($errs -join ' ')) }
    if ($notes) { $detail += ("`r`n" + $notes) }
    $st = 'Warn'; if ($max -ge 4) { $st = 'Fail' }
    return (New-PlEval $st ('{0} item(s) flagged' -f $hits.Count) $detail 'Changed')
}
#endregion
