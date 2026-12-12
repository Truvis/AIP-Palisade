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
    try { return (Get-PlRegex -Pattern $u).IsMatch($Text) }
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

function Get-PlSeverityRank {
    <#
    .SYNOPSIS
        Turns a severity name into a number for sorting.
    .PARAMETER Severity
        Severity name.
    #>
    param([string]$Severity)
    $r = @{ Critical = 5; High = 4; Medium = 3; Low = 2; Info = 1; None = 0 }
    if ($r.ContainsKey($Severity)) { return $r[$Severity] }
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
    $r = @{ Fail = 1; Error = 2; Warn = 3; NeedsAdmin = 4; Info = 5; Pass = 6; 'N/A' = 7 }
    if ($r.ContainsKey($Status)) { return $r[$Status] }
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

function Test-PlApplies {
    <#
    .SYNOPSIS
        Decides whether a check applies to this PC (build, edition, domain join, Defender or firewall in
        use).
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    #>
    param($Check)
    $a = Get-PlField $Check 'applies'
    if ($null -eq $a) { return @{ Applies = $true; Reason = '' } }
    $os = Get-PlOsInfo
    $min = Get-PlField $a 'minBuild'
    if ($null -ne $min -and $os.Build -lt [int]$min) {
        # Named as the release people know, with the build this PC runs: "Requires build 22621" alone says little.
        $rel = Get-PlReleaseInfo -Build ([int]$min)
        $what = 'build ' + [string]$min
        if ($null -ne $rel) { $what = ('{0} (build {1})' -f [string]$rel.Name, $min) }
        return @{ Applies = $false; Reason = ('Requires {0} or later; this PC runs build {1}' -f $what, $os.Build) }
    }
    # minUbr: the setting came with a cumulative update of the release minBuild names; later builds have it.
    $mu = Get-PlField $a 'minUbr'
    if ($null -ne $mu -and $null -ne $min -and $os.Build -eq [int]$min -and [int]$os.Ubr -lt [int]$mu) {
        $rel = Get-PlReleaseInfo -Build ([int]$min)
        $what = ''
        if ($null -ne $rel) { $what = ', an update of ' + [string]$rel.Name }
        return @{ Applies = $false; Reason = ('Requires build {0}.{1} or later{2}; this PC runs build {0}.{3}' -f $min, $mu, $what, $os.Ubr) }
    }
    $max = Get-PlField $a 'maxBuild'
    if ($null -ne $max -and $os.Build -gt [int]$max) { return @{ Applies = $false; Reason = "Not applicable after build $max" } }
    $fams = @(Get-PlList (Get-PlField $a 'families'))
    if ($fams.Count -gt 0 -and $fams -notcontains $os.Family) { return @{ Applies = $false; Reason = ('Applies to ' + ($fams -join '/') + ' editions only') } }
    $nf = @(Get-PlList (Get-PlField $a 'notFamilies'))
    if ($nf -contains $os.Family) { return @{ Applies = $false; Reason = ('Not supported on ' + $os.Family + ' edition') } }
    $dj = Get-PlField $a 'domainJoined'
    if ($null -ne $dj -and [bool]$dj) {
        if ($null -eq $os.DomainJoined) { return @{ Applies = $false; Reason = ('For domain-joined devices; whether this one is could not be read (' + [string]$os.FactErrors + ')') } }
        if (-not $os.DomainJoined) { return @{ Applies = $false; Reason = 'Domain-joined devices only' } }
    }
    # Joined to Active Directory or to Microsoft Entra ID (Windows LAPS backs up to either).
    $jn = Get-PlField $a 'joined'
    if ($null -ne $jn -and [bool]$jn -and -not [bool]$os.EntraJoined) {
        if ($null -eq $os.DomainJoined) { return @{ Applies = $false; Reason = ('For devices joined to a domain or to Microsoft Entra ID; whether this one is joined to a domain could not be read (' + [string]$os.FactErrors + ')') } }
        if (-not $os.DomainJoined) { return @{ Applies = $false; Reason = 'Devices joined to a domain or to Microsoft Entra ID only' } }
    }
    if ([bool](Get-PlField $a 'defender' $false)) {
        $av = Get-PlThirdPartyAv
        if ($av) { return @{ Applies = $false; Reason = "Third-party antivirus is primary ($av); Defender runs passive" } }
        try {
            $mode = [string](Get-PlMpStatus).AMRunningMode
            if ($mode -match '(?i)passive') { return @{ Applies = $false; Reason = "Defender running mode: $mode" } }
        }
        catch { }
    }
    if ([bool](Get-PlField $a 'windowsFirewall' $false)) {
        $fw = Get-PlThirdPartyFirewall
        if ($fw) { return @{ Applies = $false; Reason = "Third-party firewall is registered and enabled ($fw)" } }
    }
    $fn = [string](Get-PlField $a 'requiresFn')
    if ($fn) { if (-not [bool](& $fn)) { return @{ Applies = $false; Reason = 'Required component not present' } } }
    return @{ Applies = $true; Reason = '' }
}

function Get-PlCheckTargets {
    <#
    .SYNOPSIS
        Returns a check's targets, computing them for checks whose targets depend on the machine.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    #>
    param($Check)
    $fn = [string](Get-PlField $Check 'targetsFn')
    if ($fn) { return @(& $fn) }
    return @(Get-PlList (Get-PlField $Check 'targets'))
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
    $parts = New-Object System.Collections.Generic.List[string]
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

function Get-PlCheckTip {
    <#
    .SYNOPSIS
        Builds the tooltip text of a check: what it does, its side effects and the advice before applying
        it.
    .DESCRIPTION
        Plain-text summary shown as a row tooltip and in the review dialog: what the check does, what people
        may notice once it is applied, and the catalog's advice before applying it.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    #>
    param($Check)
    return (Join-PlTip -Does ([string](Get-PlField $Check 'does' '')) -SideEffects ([string](Get-PlField $Check 'effects' '')) -Advice (Get-PlCheckAdvice -Check $Check))
}

function New-PlResult {
    <#
    .SYNOPSIS
        Creates the result object of a check with everything the GUI, reports and plans need.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    #>
    param($Check)
    [void](Get-PlCatalog)
    $cat = [string]$Check.cat
    $attack = @(Get-PlList (Get-PlField $Check 'attack'))
    $profiles = @(Get-PlList (Get-PlField $Check 'profiles'))
    return [pscustomobject]@{
        Id           = [string]$Check.id
        Category     = $cat
        CategoryName = [string]$script:Pl.CategoryNames[$cat]
        Title        = [string]$Check.title
        Severity     = [string]$Check.sev
        SevRank      = (Get-PlSeverityRank ([string]$Check.sev))
        Status       = 'Error'
        StatusRank   = 2
        Current      = ''
        Recommended  = [string](Get-PlField $Check 'recText' '')
        Default      = [string](Get-PlField $Check 'defText' '')
        DefaultState = 'Unknown'
        Impact       = [string](Get-PlField $Check 'impact' 'None')
        ImpactNote   = [string](Get-PlField $Check 'impactNote' '')
        Does         = [string](Get-PlField $Check 'does' '')
        SideEffects  = [string](Get-PlField $Check 'effects' '')
        EffBasis     = [string](Get-PlField $Check 'effBasis' '')
        EffRefs      = @(Get-PlList (Get-PlField $Check 'effRefs'))
        Advice       = (Get-PlCheckAdvice -Check $Check)
        Tip          = (Get-PlCheckTip -Check $Check)
        Reboot       = [bool](Get-PlField $Check 'reboot' $false)
        Profiles     = ($profiles -join ', ')
        Toggle       = [string](Get-PlField $Check 'toggle' '')
        Attack       = ($attack -join ', ')
        AttackIds    = $attack
        Risk         = [string](Get-PlField $Check 'risk' '')
        Detail       = ''
        Basis        = [string](Get-PlField $Check 'basis' '')
        Refs         = @(Get-PlList (Get-PlField $Check 'refs'))
        Targets      = @()
        CanHarden    = $false
        CanDefault   = $false
        CanOff       = $false
        IsPost       = ([string](Get-PlField $Check 'stage' '') -eq 'Post')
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
    $res = New-PlResult -Check $Check
    $rows = $null; $unset = $false
    try {
        $ap = Test-PlApplies -Check $Check
        if (-not $ap.Applies) { Set-PlResultStatus $res 'N/A'; $res.Current = $ap.Reason; return $res }
        if ([bool](Get-PlField $Check 'admin' $false) -and -not $script:Pl.IsAdmin) {
            Set-PlResultStatus $res 'NeedsAdmin'; $res.Current = 'Run Palisade elevated to evaluate this check'; return $res
        }
        $evalFn = [string](Get-PlField $Check 'eval' '')
        if ($evalFn) {
            $unread = [int]$script:Pl.RegUnreadCount
            $r = & $evalFn -Check $Check -Inventory $Inventory
            Set-PlResultStatus $res ([string](Get-PlField $r 'Status' 'Error'))
            $res.Current = [string](Get-PlField $r 'Current' '')
            $res.Detail = [string](Get-PlField $r 'Detail' '')
            $res.DefaultState = [string](Get-PlField $r 'DefaultState' 'Unknown')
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
            $rows = New-Object System.Collections.Generic.List[object]
            $worst = 'Pass'
            $changed = $false; $unknown = $false
            $passCount = 0
            # Whether every setting that does not pass is simply not set (runtimeDefault below).
            $unset = $true
            foreach ($t in $targets) {
                # ToRec, ToDef and ToOff: would a plan in that mode write this setting now? $null when that could not be worked
                # out. They are judged exactly as New-PlPlan judges, so the commands of a row never offer a change that the
                # plan then finds empty.
                # DefStatus and OffStatus: the status this setting is expected to have once its Windows default, or its off
                # value, has been written; empty when that is not known. The switch of a row (Get-PlRowSwitch) offers
                # "untick" only for a change after which the check no longer passes.
                $row = [pscustomobject]@{ Key = ''; Kind = [string](Get-PlField $t 'kind'); Location = ''; Current = ''; Recommended = ''; Default = ''; Off = ''; Status = 'Error'; DefaultState = 'Unknown'; Readonly = [bool](Get-PlField $t 'readonly' $false); ToRec = $false; ToDef = $false; ToOff = $false; DefStatus = ''; OffStatus = '' }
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
                    $row.Status = Test-PlTargetPass -Target $t -State $state
                    if ([string]$row.Status -ne 'Pass' -and [bool](Get-PlField $state 'Exists' $true)) { $unset = $false }
                    $row.ToRec = ($null -ne $recState -and [string]$row.Status -ne 'Pass')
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
                    else { $row.DefaultState = 'Changed' }
                }
                catch { $row.Status = 'Error'; $row.Current = $_.Exception.Message; $unset = $false }
                if ($row.DefaultState -eq 'Changed') { $changed = $true }
                if ($row.DefaultState -eq 'Unknown') { $unknown = $true }
                if ($row.Status -eq 'Pass') { $passCount++ }
                if ((Get-PlStatusRank $row.Status) -lt (Get-PlStatusRank $worst)) { $worst = $row.Status }
                $rows.Add($row)
            }
            $res.Targets = $rows.ToArray()
            Set-PlResultStatus $res $worst
            if ($rows.Count -eq 1) { $res.Current = $rows[0].Current }
            else { $res.Current = ('{0} of {1} settings compliant' -f $passCount, $rows.Count) }
            if ($changed) { $res.DefaultState = 'Changed' } elseif ($unknown) { $res.DefaultState = 'Unknown' } else { $res.DefaultState = 'Default' }
            $res.Detail = (($rows | ForEach-Object { '[{0}] {1}: {2}' -f $_.Status, $_.Location, $_.Current }) -join "`r`n")
        }
        $rtFn = [string](Get-PlField $Check 'runtimeFn' '')
        if ($rtFn -and $res.Status -eq 'Pass') {
            $rt = & $rtFn -Check $Check
            $rs = [string](Get-PlField $rt 'Status' 'Pass')
            if ($rs -ne 'Pass') { Set-PlResultStatus $res $rs }
            $d = [string](Get-PlField $rt 'Detail' '')
            if ($d) { $res.Detail = ($res.Detail + "`r`nRuntime: " + $d).Trim() }
        }
        elseif ($rtFn -and [bool](Get-PlField $Check 'runtimeDefault' $false) -and $null -ne $rows -and $unset -and $res.Status -in @('Warn', 'Fail')) {
            # Windows turns some protections on by default on hardware that qualifies without writing the values
            # the check reads (Credential Guard on Windows 11 22H2 and later). Not set, and running, is a pass; a
            # value that is set to something else is not, as it takes effect at the next restart.
            $rt = & $rtFn -Check $Check
            if ([string](Get-PlField $rt 'Status' '') -eq 'Pass') {
                Set-PlResultStatus $res 'Pass'
                $res.Current = 'Not set, and running: on by default'
                $res.Detail = ($res.Detail + "`r`nRuntime: " + [string](Get-PlField $rt 'Detail' '') + ' The values above are not set: Windows turned it on by default.').Trim()
            }
        }
        if ([bool](Get-PlField $Check 'info' $false) -and ($res.Status -eq 'Pass' -or $res.Status -eq 'Fail')) { Set-PlResultStatus $res 'Info' }
        # On a virtual machine the firmware, the TPM and VBS are settings of the machine on its host.
        $vmNote = [string](Get-PlField $Check 'vmNote' '')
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
    $days = ($end - (Get-Date).Date).Days
    $esu = [string]$rel['Esu']
    if ($days -lt 0) {
        $d = "Security updates for this release/edition ended $date."
        if ($esu) { $d += " $esu. Palisade cannot verify ESU enrollment." }
        return (New-PlEval 'Fail' ($name + ': unsupported since ' + $date) $d)
    }
    if ($days -le 90) { return (New-PlEval 'Warn' ($name + ': support ends ' + $date + " ($days days)") 'Plan the feature update now.') }
    return (New-PlEval 'Pass' ($name + ': supported until ' + $date + " ($days days)"))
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
    $hf = @(Get-HotFix -ErrorAction Stop | Where-Object { $null -ne $_.InstalledOn } | Sort-Object -Property InstalledOn -Descending)
    if ($hf.Count -eq 0) { return (New-PlEval 'Warn' 'No dated update records found') }
    $last = $hf[0]
    $age = ((Get-Date) - [datetime]$last.InstalledOn).Days
    $cur = '{0} installed {1:yyyy-MM-dd} ({2} days ago)' -f $last.HotFixID, [datetime]$last.InstalledOn, $age
    $detail = (($hf | Select-Object -First 8 | ForEach-Object { '{0}  {1:yyyy-MM-dd}  {2}' -f $_.HotFixID, [datetime]$_.InstalledOn, $_.Description }) -join "`r`n")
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
    $why = New-Object System.Collections.Generic.List[string]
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
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    try { $prods = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'AntiVirusProduct' -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop) }
    catch { return (New-PlEval 'Info' 'Security Center is not available (server SKU or service stopped)') }
    if ($prods.Count -eq 0) { return (New-PlEval 'Fail' 'No antivirus product is registered with Security Center') }
    $lines = New-Object System.Collections.Generic.List[string]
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
    }
    $cur = $lines -join '; '
    if ($good) { return (New-PlEval 'Pass' $cur) }
    if ($on) { return (New-PlEval 'Warn' $cur 'An AV product is on but reports out-of-date definitions.') }
    return (New-PlEval 'Fail' $cur 'No registered AV product reports real-time protection on.')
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
    $src = [string](Get-PlField $s 'TamperProtectionSource' '')
    if ([bool](Get-PlField $s 'IsTamperProtected' $false)) { return (New-PlEval 'Pass' ('On' + $(if ($src) { " (source: $src)" } else { '' }))) }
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

function Test-PlDefenderExclusions {
    <#
    .SYNOPSIS
        Evaluates Defender exclusions for broad or suspicious entries.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $p = Get-PlMpPreference
    $rules = Get-PlRules
    $found = New-Object System.Collections.Generic.List[string]
    $high = $false
    $riskyExt = @('exe', 'dll', 'ps1', 'psm1', 'bat', 'cmd', 'vbs', 'vbe', 'js', 'jse', 'hta', 'scr', 'msi', 'lnk', 'iso', 'img', 'zip', 'rar', '7z', 'wsf', 'sys')
    # 1.20.0: the exclusions of attack surface reduction (all rules, and per rule), the programs allowed through
    # controlled folder access, and the exclusions of brute-force and remote encryption protection.
    $pathProps = @('ExclusionPath', 'AttackSurfaceReductionOnlyExclusions', 'AttackSurfaceReductionRules_RuleSpecificExclusions')
    foreach ($prop in @('ExclusionPath', 'ExclusionExtension', 'ExclusionProcess', 'ExclusionIpAddress', 'AttackSurfaceReductionOnlyExclusions',
            'AttackSurfaceReductionRules_RuleSpecificExclusions', 'ControlledFolderAccessAllowedApplications', 'BruteForceProtectionExclusions',
            'RemoteEncryptionProtectionExclusions')) {
        if ($p.PSObject.Properties.Name -notcontains $prop) { continue }
        foreach ($v in @(Get-PlList $p.$prop)) {
            $s = [string]$v
            if (-not $s -or $s -match '^N/A') { continue }
            $sev = 'Review'
            if ($pathProps -contains $prop) {
                $x = Expand-PlEnv $s
                $cls = Get-PlPathClass -Path $x
                if ($x -match '^[A-Za-z]:\\?$' -or $x -match '\*' -or $s -match '%' -or (@($rules.userWritableClasses) -contains $cls)) { $sev = 'HIGH' }
            }
            elseif ($prop -eq 'ExclusionExtension') { if ($riskyExt -contains $s.TrimStart('.', '*').ToLowerInvariant()) { $sev = 'HIGH' } }
            elseif ($prop -eq 'ExclusionProcess') { if (@($rules.lolbins) -contains (Get-PlLeafName -Path $s).ToLowerInvariant()) { $sev = 'HIGH' } }
            elseif ($prop -eq 'ControlledFolderAccessAllowedApplications') {
                # A program allowed to change protected folders is a way round them when it is a Windows tool that
                # runs any script, or a file in a folder users can write, which anyone can replace.
                $x = Expand-PlEnv $s
                if ((@($rules.lolbins) -contains (Get-PlLeafName -Path $x).ToLowerInvariant()) -or (@($rules.userWritableClasses) -contains (Get-PlPathClass -Path $x))) { $sev = 'HIGH' }
            }
            if ($sev -eq 'HIGH') { $high = $true }
            $found.Add(('[{0}] {1}: {2}' -f $sev, $prop, $s))
        }
    }
    if ($found.Count -eq 0) { return (New-PlEval 'Pass' 'No exclusions' '' 'Default') }
    $st = 'Warn'; if ($high) { $st = 'Fail' }
    return (New-PlEval $st ('{0} exclusion(s)' -f $found.Count) ($found -join "`r`n") 'Changed')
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
    $lines = New-Object System.Collections.Generic.List[string]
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
    $lines = New-Object System.Collections.Generic.List[string]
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
        Evaluates the registered AMSI providers and their signatures.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $subs = @(Get-PlRegSubKeyNames -Path 'HKLM\SOFTWARE\Microsoft\AMSI\Providers')
    if ($subs.Count -eq 0) { return (New-PlEval 'Fail' 'No AMSI providers registered') }
    $lines = New-Object System.Collections.Generic.List[string]
    $bad = 0
    foreach ($c in $subs) {
        $n = [string](Get-PlRegValue -Path ('HKLM\SOFTWARE\Classes\CLSID\' + $c) -Name '' -Default '')
        $dll = Resolve-PlBarePath (Get-PlExecutablePath -Command ([string](Get-PlRegValue -Path ('HKLM\SOFTWARE\Classes\CLSID\' + $c + '\InprocServer32') -Name '' -Default '')))
        $sig = Get-PlSignatureInfo -Path $dll
        if ($sig.Origin -in @('Unsigned', 'Invalid', 'Missing', 'Unknown')) { $bad++ }
        $lines.Add(('{0} {1} {2} [{3}{4}]' -f $c, $n, $dll, $sig.Origin, $(if ($sig.Signer) { ', ' + $sig.Signer } else { '' })).Trim())
    }
    $cur = '{0} provider(s)' -f $subs.Count
    if ($bad -gt 0) { return (New-PlEval 'Fail' ($cur + ', {0} with a missing, unsigned or invalid DLL' -f $bad) ($lines -join "`r`n") 'Changed') }
    return (New-PlEval 'Pass' $cur ($lines -join "`r`n"))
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
        [pscustomobject]@{ Address = $parts[0]; Names = @($parts | Select-Object -Skip 1); Line = $raw.Trim() }
    }
}

function Get-PlHostsEntries {
    <#
    .SYNOPSIS
        Reads the active entries of the hosts file.
    #>
    $path = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (-not (Test-Path -LiteralPath $path)) { return }
    $entries = @(ConvertFrom-PlHosts -Lines @(Get-Content -LiteralPath $path -ErrorAction Stop))
    foreach ($e in $entries) {
        $isLocal = (($e.Address -eq '127.0.0.1' -or $e.Address -eq '::1') -and (@($e.Names) -join ' ') -match '^(?i:localhost)$')
        if (-not $isLocal) { $e }
    }
}

function Test-PlHostsFile {
    <#
    .SYNOPSIS
        Evaluates hosts file entries against the redirect rules.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $rules = Get-PlRules
    $entries = @(Get-PlHostsEntries)
    if ($entries.Count -eq 0) { return (New-PlEval 'Pass' 'No active entries' '' 'Default') }
    $vendor = @($entries | Where-Object { Test-PlRegex -Text (@($_.Names) -join ' ') -Pattern $rules.hostsVendorRe })
    $detail = ($entries | Select-Object -First 30 | ForEach-Object { $_.Line }) -join "`r`n"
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
    $lines = New-Object System.Collections.Generic.List[string]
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

function Test-PlOfficeInstalled {
    <#
    .SYNOPSIS
        Returns $true when Microsoft Office (Click-to-Run or MSI) is installed.
    #>
    if (Test-PlRegKey 'HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration') { return $true }
    if (Test-PlRegKey 'HKLM\SOFTWARE\Microsoft\Office\16.0\Common\InstallRoot') { return $true }
    return $false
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
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $roots = @(
        @{ Path = 'HKLM\SOFTWARE\Microsoft\Policies\LAPS'; Name = 'Windows LAPS (MDM/CSP)'; Legacy = $false },
        @{ Path = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'; Name = 'Windows LAPS (Group Policy)'; Legacy = $false },
        @{ Path = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config'; Name = 'Windows LAPS (local configuration)'; Legacy = $false },
        @{ Path = 'HKLM\SOFTWARE\Policies\Microsoft Services\AdmPwd'; Name = 'Legacy Microsoft LAPS'; Legacy = $true }
    )
    $set = @($roots | Where-Object { @(Get-PlRegValues -Path $_.Path).Count -gt 0 })
    $why = 'Without LAPS, local administrator passwords are often reused across machines.'
    if ($set.Count -eq 0) { return (New-PlEval 'Warn' 'No LAPS policy found' $why) }
    $active = $set[0]
    $more = ''
    if ($set.Count -gt 1) { $more = ' Also set, and ignored while this one is: ' + ((@($set | Select-Object -Skip 1 | ForEach-Object { $_.Name })) -join ', ') + '.' }
    $os = Get-PlOsInfo
    $ad = [bool]$os.DomainJoined
    $entra = [bool]$os.EntraJoined
    if ($active.Legacy) {
        $on = [string](Get-PlRegValue -Path $active.Path -Name 'AdmPwdEnabled' -Default '')
        if ($on -ne '1') { return (New-PlEval 'Warn' ('{0}: AdmPwdEnabled is {1}, so the policy does not switch password management on.{2}' -f $active.Name, $(if ($on) { $on } else { 'not set' }), $more) $why) }
        if (-not $ad) { return (New-PlEval 'Warn' ('{0} is switched on, but it backs the password up to Active Directory only, and this device is not joined to a domain.{1}' -f $active.Name, $more) $why) }
        return (New-PlEval 'Pass' ('{0}: password management on (AdmPwdEnabled 1), backed up to Active Directory.{1}' -f $active.Name, $more))
    }
    $bd = [string](Get-PlRegValue -Path $active.Path -Name 'BackupDirectory' -Default '')
    switch ($bd) {
        '1' {
            if ($entra) { return (New-PlEval 'Pass' ('{0}: the password is backed up to Microsoft Entra ID (BackupDirectory 1).{1}' -f $active.Name, $more)) }
            return (New-PlEval 'Warn' ('{0}: BackupDirectory 1 backs the password up to Microsoft Entra ID, and this device is not joined to Microsoft Entra ID.{1}' -f $active.Name, $more) $why)
        }
        '2' {
            if ($ad) { return (New-PlEval 'Pass' ('{0}: the password is backed up to Active Directory (BackupDirectory 2).{1}' -f $active.Name, $more)) }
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
    $findings = New-Object System.Collections.Generic.List[string]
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
        One user right compared with the exact holder list a baseline expects. Read-only.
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
    $cur = 'No one'
    if ($actual.Count -gt 0) { $cur = (@($actual | ForEach-Object { $nameOf[$_] }) -join ', ') }
    $same = ((@($actual | Sort-Object) -join ',') -eq (@($default | Sort-Object) -join ','))
    $ds = 'Changed'; if ($same) { $ds = 'Default' }
    if ($missing.Count -eq 0 -and $extra.Count -eq 0) { return (New-PlEval 'Pass' $cur '' $ds) }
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
    $v = ''
    if ($null -ne $pr -and $pr.ContainsKey('SeDenyNetworkLogonRight')) { $v = $pr['SeDenyNetworkLogonRight'] }
    $sids = @(ConvertFrom-PlPrivilegeList -Value $v)
    if ($sids -contains 'S-1-5-113' -or $sids -contains 'S-1-5-114') { return (New-PlEval 'Pass' ('Denied: ' + ($sids -join ', '))) }
    return (New-PlEval 'Fail' 'Local accounts are not denied network logon' 'Configure "Deny access to this computer from the network" with "Local account and member of Administrators group" (S-1-5-114) or "Local account" (S-1-5-113) through Group Policy.')
}

function Test-PlLocalAccounts {
    <#
    .SYNOPSIS
        Evaluates whether every enabled local account requires a password.
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $bad = @(Get-PlLocalUserTable | Where-Object { -not [bool]$_.Disabled -and -not [bool]$_.PasswordRequired })
    if ($bad.Count -eq 0) { return (New-PlEval 'Pass' 'All enabled local accounts require a password') }
    return (New-PlEval 'Fail' ('{0} enabled account(s) without a password requirement' -f $bad.Count) (($bad | ForEach-Object { $_.Name + ' (' + $_.SID + ')' }) -join "`r`n") 'Changed')
}

function Get-PlAdminGroupMembers {
    <#
    .SYNOPSIS
        Lists the members of the local Administrators group by SID, whatever the group's local name.
    #>
    $grpName = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
    try {
        $grp = [ADSI]('WinNT://./' + $grpName + ',group')
        foreach ($m in @($grp.psbase.Invoke('Members'))) {
            $n = $m.GetType().InvokeMember('Name', 'GetProperty', $null, $m, $null)
            $p = $m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null)
            [pscustomobject]@{ Name = [string]$n; Path = [string]$p }
        }
    }
    catch {
        foreach ($m in @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)) { [pscustomobject]@{ Name = [string]$m.Name; Path = [string]$m.SID } }
    }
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

function Test-PlUserWritableCore {
    <#
    .SYNOPSIS
        Checks a path's ACL for write rights held by Everyone, Users, Authenticated Users and similar
        groups.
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
    $low = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4', 'S-1-5-7')
    if ($Directory) { $mask = 0x2 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000 }
    else { $mask = 0x2 -bor 0x4 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000 }
    foreach ($ace in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        if (($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
        if ($low -notcontains $ace.IdentityReference.Value) { continue }
        if (([long]$ace.FileSystemRights -band $mask) -ne 0) { return $true }
    }
    return $false
}

function Test-PlPathAcl {
    <#
    .SYNOPSIS
        Evaluates whether folders on the system PATH are writable by standard users.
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
    $bad = @($dirs | Where-Object { (Test-PlOnDisk -Path $_ -Container) -and (Test-PlUserWritable -Path $_ -Directory) })
    if ($bad.Count -eq 0) { return (New-PlEval 'Pass' ('{0} machine PATH folders checked; none user-writable' -f $dirs.Count)) }
    return (New-PlEval 'Fail' ('{0} user-writable folder(s) in the machine PATH' -f $bad.Count) ($bad -join "`r`n") 'Changed')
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
        if ($t.ContainsKey($n)) { return (New-PlEval 'Info' ('Present: {0} ({1})' -f $t[$n].Name, $t[$n].State)) }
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
        set are left out of the table, as bcdedit leaves them out.
    .PARAMETER Lines
        What bcdedit /enum {current} /v wrote.
    #>
    param([string[]]$Lines)
    $m = [regex]::Match((@($Lines) -join "`n"), '\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}')
    if (-not $m.Success) { return $null }
    $base = 'HKLM\BCD00000000\Objects\' + $m.Value + '\Elements'
    if (-not (Test-PlRegKey -Path $base)) { return $null }
    $ids = [ordered]@{ '16000049' = 'testsigning'; '16000048' = 'nointegritychecks'; '26000010' = 'debug'; '16000010' = 'bootdebug'; '16000009' = 'recoveryenabled'; '250000e0' = 'bootstatuspolicy' }
    $out = (New-PlMap)
    foreach ($id in $ids.Keys) {
        $v = Get-PlRegValue -Path ($base + '\' + $id) -Name 'Element'
        if ($null -eq $v) { continue }
        $bytes = [byte[]]@($v)
        if ($bytes.Length -eq 0) { continue }
        if ($id.StartsWith('25', [StringComparison]::Ordinal)) {
            if ($bytes.Length -ge 8) { $out[$ids[$id]] = [long][BitConverter]::ToInt64($bytes, 0) } else { $out[$ids[$id]] = [long]$bytes[0] }
        }
        else { $out[$ids[$id]] = ($bytes[0] -ne 0) }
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
    $bad = New-Object System.Collections.Generic.List[string]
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
    if (-not (Get-Command -Name 'Get-ProcessMitigation' -ErrorAction SilentlyContinue)) { return (New-PlEval 'Info' 'Get-ProcessMitigation is not available in this PowerShell host') }
    $m = Get-ProcessMitigation -System -ErrorAction Stop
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
    .PARAMETER Check
        The catalog check, as parsed from the embedded catalog JSON.
    .PARAMETER Inventory
        The inventory collected by this scan, or $null when the scan skipped it.
    #>
    param($Check, $Inventory)
    $lines = New-Object System.Collections.Generic.List[string]
    $ci = Get-PlSystemTool 'CiTool.exe'
    if (Test-Path -LiteralPath $ci) {
        $r = Invoke-PlNative -FilePath $ci -Arguments @('--list-policies', '--json')
        try {
            $j = ConvertFrom-PlJson -Json (($r.Output | Where-Object { $_ }) -join "`n")
            $pol = @(Get-PlList (Get-PlField $j 'Policies'))
            $custom = @($pol | Where-Object { [bool](Get-PlField $_ 'IsEnforced' $false) -and -not [bool](Get-PlField $_ 'IsSystemPolicy' $false) })
            $lines.Add(('App Control: {0} enforced non-system policy(ies) of {1}' -f $custom.Count, $pol.Count))
        }
        catch { $lines.Add('App Control: CiTool present; policy list could not be parsed') }
    }
    try {
        $x = [xml](Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop)
        $enf = @($x.AppLockerPolicy.RuleCollection | Where-Object { $_.EnforcementMode -eq 'Enabled' -or $_.EnforcementMode -eq 'AuditOnly' } | ForEach-Object { $_.Type + '=' + $_.EnforcementMode })
        if ($enf.Count -gt 0) { $lines.Add('AppLocker: ' + ($enf -join ', ')) } else { $lines.Add('AppLocker: no enforced rule collections') }
    }
    catch { $lines.Add('AppLocker: not queried') }
    return (New-PlEval 'Info' ($lines -join '; ') ($lines -join "`r`n"))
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
    $found = New-Object System.Collections.Generic.List[string]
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
    if ($status -eq 'Updated' -and $capN -eq 2) { return (New-PlEval 'Pass' 'Updated to the 2023 certificates' $detail) }
    if ($status -eq 'InProgress' -or $capN -eq 1) { return (New-PlEval 'Warn' 'Update in progress (restart(s) pending, or boot manager not yet 2023-signed)' $detail) }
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
    $off = New-Object System.Collections.Generic.List[string]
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
    $low = @{ 'S-1-5-32-545' = 'BUILTIN\Users'; 'S-1-5-11' = 'Authenticated Users'; 'S-1-1-0' = 'Everyone'; 'S-1-5-4' = 'INTERACTIVE' }
    # FILE_READ_DATA, GENERIC_ALL, GENERIC_READ (as unsigned values)
    $readMask = [long]1 -bor [long]268435456 -bor [long]2147483648
    $hits = New-Object System.Collections.Generic.List[string]
    $cfg = Join-Path ([Environment]::GetFolderPath('System')) 'config'
    foreach ($h in @('SAM', 'SYSTEM', 'SECURITY')) {
        $f = Join-Path $cfg $h
        $acl = Get-Acl -LiteralPath $f -ErrorAction Stop
        foreach ($ace in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
            if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
            $sid = $ace.IdentityReference.Value
            if (-not $low.ContainsKey($sid)) { continue }
            if (((ConvertTo-PlUInt32Long ([int]$ace.FileSystemRights)) -band $readMask) -ne 0) { $hits.Add(('{0}: {1} can read ({2})' -f $h, $low[$sid], $ace.FileSystemRights)) }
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
    if ($null -eq $use -or [int]$use -ne 1 -or -not $srv) { return (New-PlEval 'N/A' 'No WSUS server configured (Microsoft Update is used)') }
    $detail = 'WUServer: {0}; WUStatusServer: {1}' -f $srv, $(if ($stat) { $stat } else { '(not set)' })
    $plain = @(@($srv, $stat) | Where-Object { $_ -and $_ -match '^(?i)http://' })
    if ($plain.Count -gt 0) { return (New-PlEval 'Fail' ('WSUS over plain HTTP: ' + ($plain -join ', ')) $detail 'Changed') }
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
            if (-not $map.ContainsKey($k)) { $map[$k] = New-Object System.Collections.Generic.List[object] }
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
    $found = (Get-PlFindingIndex -Inventory $Inventory)[$id]
    $hits = @()
    if ($null -ne $found) { $hits = @($found | Sort-Object -Property SevRank -Descending) }
    if ($hits.Count -eq 0) {
        if ($errs.Count -gt 0) { return (New-PlEval 'Error' 'Not evaluated: part of the inventory could not be read' ($errs -join "`r`n")) }
        if (-not $script:Pl.IsAdmin -and $id -in @('PERS-TASKS', 'RA-RMM')) {
            return (New-PlEval 'Info' 'No findings in what a standard user can see' 'Without elevation, scheduled tasks and command lines of other accounts are not visible. Run Palisade as administrator for a complete answer.')
        }
        return (New-PlEval 'Pass' 'No findings' '' 'Default')
    }
    $max = [int]$hits[0].SevRank
    $detail = ($hits | Select-Object -First 25 | ForEach-Object {
            $p = ''; if ($_.Path) { $p = '  [' + $_.Path + ']' }
            '[{0}] {1}: {2} - {3}{4}' -f $_.Severity, $_.Kind, $_.Name, $_.Reasons, $p
        }) -join "`r`n"
    if ($hits.Count -gt 25) { $detail += ("`r`n... and {0} more on the Running & persistence tab" -f ($hits.Count - 25)) }
    if ($errs.Count -gt 0) { $detail += ("`r`nThis list may be incomplete: " + ($errs -join ' ')) }
    $st = 'Warn'; if ($max -ge 4) { $st = 'Fail' }
    return (New-PlEval $st ('{0} item(s) flagged' -f $hits.Count) $detail 'Changed')
}
#endregion
