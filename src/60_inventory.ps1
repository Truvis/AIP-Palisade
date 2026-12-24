#region ---------------------------------------------------------------- Inventory & heuristics
# "What is running and what is not default Windows": processes, services, drivers, tasks, autoruns,
# persistence locations, listeners, shares, firewall rules, software, root CAs and policy values.
# Every item gets a signature origin (Windows / Microsoft / ThirdParty / Unsigned ...), a path class,
# command-line heuristics and a score. Items that matter for a catalog check carry its id in Findings.

#region ---- Pure heuristics (mirrored by tests/test_rules.py and tests/Palisade.Tests.ps1)
# Windows cannot start a command line longer than 32,767 characters, so nothing past that length can run and the
# rules only look at that much. Registry values, task arguments and file version strings can be far longer, and
# rule matching on megabytes of text written for the purpose would stall a scan.
$script:PlMaxCommandText = 32767
# One command line may keep the rules busy this long in total; the match timeout bounds one rule, and without
# this a text that keeps every rule just under it would cost that timeout once per rule.
$script:PlArgRuleBudgetMs = 1000
# Once slow command lines have cost this much in one inventory, the rules look at the first
# $script:PlShortCommandText characters only: many crafted values must not turn a scan into an hour.
$script:PlSlowScanBudgetMs = 20000
$script:PlShortCommandText = 2048

function Limit-PlText {
    <#
    .SYNOPSIS
        Returns text cut to a maximum length, with a note saying how much was left out.
    .PARAMETER Text
        Text to limit.
    .PARAMETER Max
        Maximum number of characters to keep.
    #>
    param([string]$Text, [int]$Max)
    if ($null -eq $Text -or $Text.Length -le $Max) { return $Text }
    return ($Text.Substring(0, $Max) + (' ... [{0:N0} more characters]' -f ($Text.Length - $Max)))
}

function Test-PlSecretName {
    <#
    .SYNOPSIS
        Returns $true when a value name says its data is a secret (password, token, key), so reports and
        snapshots show that it is set but not what it holds.
    .DESCRIPTION
        Only text and binary data can be a secret. A number named like one is a switch (fPromptForPassword,
        DisablePasswordReveal, LocalAccountTokenFilterPolicy), and hiding it would hide a security setting.
    .PARAMETER Name
        Registry value name.
    .PARAMETER Type
        Registry value type as Palisade names it (String, ExpandString, MultiString, Binary, DWord, QWord).
    #>
    param([string]$Name, [string]$Type = 'String')
    if ($Type -in @('DWord', 'QWord')) { return $false }
    return ([string]$Name -match '(?i)passw|pwd|secret|token|api_?key|private_?key|credential|connectionstring|sharedkey|psk')
}

function ConvertTo-PlNormalizedCommand {
    <#
    .SYNOPSIS
        Normalizes a command line for rule matching (case, quotes, carets, repeated spaces).
    .PARAMETER Text
        Command line.
    #>
    param([string]$Text)
    $t = [string]$Text
    foreach ($d in @([char]0x2013, [char]0x2014, [char]0x2015)) { $t = $t.Replace([string]$d, '-') }
    $t = $t.Replace('^', '').Replace('""', '')
    return ([regex]::Replace($t, '\s+', ' ')).Trim()
}

function ConvertTo-PlBareCommand {
    <#
    .SYNOPSIS
        Takes the characters out of a command line that change nothing for the program that reads it.
    .DESCRIPTION
        PowerShell drops a backtick in front of a letter (i`ex) and joins 'ie'+'x', and quotes inside a word are
        dropped by PowerShell and by the command line rules of Windows (po"we"rshell). The rules read text, so each of
        these kept a command off the list (1.35.0, R-486; T1027.010). Get-PlArgHits tests both texts, the one as it is and
        this one: a quote between two letters can also part two words (powershell -c"iex ...), so neither text alone will do.
    .PARAMETER Text
        Command line, normalized (ConvertTo-PlNormalizedCommand).
    #>
    param([string]$Text)
    if ($Text -notmatch '[`"'']') { return $Text }
    $t = [regex]::Replace($Text, '(["'']) ?\+ ?\1', '')
    $t = [regex]::Replace($t, '`(?=\S)', '')
    $t = [regex]::Replace($t, '(?<=[A-Za-z-])(["''])([A-Za-z]+)\1', '$2')
    return [regex]::Replace($t, '(?<=[A-Za-z])["''](?=[A-Za-z])', '')
}

function Get-PlArgHits {
    <#
    .SYNOPSIS
        Returns the command-line rules that fire for a command.
    .DESCRIPTION
        Emits the argRules / countRules that fire for a command line.
    .PARAMETER Command
        Command line.
    #>
    param([string]$Command)
    if (-not $Command) { return }
    $rules = Get-PlRules
    $text = $Command
    if ([long]$script:Pl.SlowMatchMs -gt $script:PlSlowScanBudgetMs -and $text.Length -gt $script:PlShortCommandText) {
        $text = $text.Substring(0, $script:PlShortCommandText)
        [pscustomobject]@{ id = 'cutshort'; w = 25; why = ('Only the first {0:N0} of {1:N0} characters were checked: this scan had already lost {2:N0} s to command lines built to slow it down' -f $script:PlShortCommandText, $Command.Length, ([long]$script:Pl.SlowMatchMs / 1000)) }
    }
    elseif ($text.Length -gt $script:PlMaxCommandText) {
        $text = $text.Substring(0, $script:PlMaxCommandText)
        [pscustomobject]@{ id = 'toolong'; w = 25; why = ('Command text of {0:N0} characters, more than Windows can start ({1:N0}); the rules looked at that much' -f $Command.Length, $script:PlMaxCommandText) }
    }
    $norm = ConvertTo-PlNormalizedCommand -Text $text
    $before = [int]$script:Pl.RegexTimeouts
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $forms = @($norm)
    $bare = ConvertTo-PlBareCommand -Text $norm
    if (-not [string]::Equals($bare, $norm, [StringComparison]::Ordinal)) { $forms += $bare }
    $told = @()
    $late = $false
    foreach ($form in $forms) {
        # One test of all the patterns first: a command line no rule fits skips the 24 tests (Test-PlRuleUnion).
        $tryRules = @()
        if (Test-PlRuleUnion -Name 'argRules' -Text $form) { $tryRules = @($rules.argRules) }
        foreach ($r in $tryRules) {
            if ($told -contains [string]$r.id) { continue }
            $ctx = [string](Get-PlField $r 'ctx' '')
            if (-not $ctx -or (Test-PlRegex -Text $form -Pattern $ctx)) {
                if (Test-PlRegex -Text $form -Pattern ([string]$r.re)) { $told += [string]$r.id; $r }
            }
            if ([int]$script:Pl.RegexTimeouts -gt $before -or $sw.ElapsedMilliseconds -gt $script:PlArgRuleBudgetMs) {
                # A rule ran into the match timeout, or the rules together used up the budget for one command line:
                # ordinary command lines do neither. The remaining rules are skipped and the item is flagged
                # instead of passing.
                [pscustomobject]@{ id = 'slowmatch'; w = 35; why = 'Command text built so that pattern matching takes very long; not every rule was applied' }
                $late = $true
                break
            }
        }
        if ($late) { break }
    }
    if ($sw.ElapsedMilliseconds -gt 100) { $script:Pl.SlowMatchMs = [long]$script:Pl.SlowMatchMs + $sw.ElapsedMilliseconds }
    foreach ($c in @($rules.countRules)) {
        $ch = [string]$c.char
        $n = 0
        if ($ch.Length -gt 0) { $n = ($text.Length - $text.Replace($ch, '').Length) / $ch.Length }
        if ($n -ge [int]$c.min) { $c }
    }
}

function Get-PlPathClass {
    <#
    .SYNOPSIS
        Classifies a file path (Windows, Program Files, user-writable, temp, network and so on).
    .PARAMETER Path
        File path to classify.
    #>
    param([string]$Path)
    if (-not $Path) { return 'Unknown' }
    # The first rule that matches, in their order, as Test-PlRegex would answer each (a timeout is counted and is
    # no match), but with the patterns built once per scan: this runs for every file the inventory meets, and
    # two function calls per rule cost more than the matches.
    $list = $script:Pl.Cache['PathRuleRegex']
    if ($null -eq $list) {
        $list = @(foreach ($r in @((Get-PlRules).pathRules)) { [pscustomobject]@{ Re = (Get-PlRegex -Pattern ([string]$r.re)); Cls = [string]$r.cls } })
        $script:Pl.Cache['PathRuleRegex'] = $list
    }
    foreach ($e in $list) {
        $hit = $false
        try { $hit = $e.Re.IsMatch($Path) }
        catch {
            if ($_.Exception.GetBaseException() -isnot [System.Text.RegularExpressions.RegexMatchTimeoutException]) { throw }
            $script:Pl.RegexTimeouts = 1 + [int]$script:Pl.RegexTimeouts
        }
        if ($hit) { return $e.Cls }
    }
    return 'Other'
}

function Get-PlPathWeight {
    <#
    .SYNOPSIS
        Returns the suspicion weight of a path class.
    .PARAMETER Class
        Path class.
    #>
    param([string]$Class)
    $m = $script:Pl.Cache['PathWeights']
    if ($null -eq $m) {
        $m = (New-PlMap)
        foreach ($r in @((Get-PlRules).pathRules)) { if (-not $m.ContainsKey([string]$r.cls)) { $m[[string]$r.cls] = [int]$r.w } }
        $script:Pl.Cache['PathWeights'] = $m
    }
    if ($m.ContainsKey($Class)) { return $m[$Class] }
    return 0
}

function Get-PlPathClassLabel {
    <#
    .SYNOPSIS
        Returns the readable label of a path class.
    .PARAMETER Class
        Path class.
    #>
    param([string]$Class)
    $m = @{
        RecycleBin = 'the Recycle Bin'; Network = 'a network path'; UserTemp = 'a user Temp folder'; WindowsWritable = 'a user-writable Windows folder'
        UserPublic = 'C:\Users\Public'; UserDownloads = 'a Downloads folder'; UserAppData = 'a user AppData folder'; UserProfile = 'a user profile folder'
        ProgramData = 'ProgramData'; DriveRoot = 'the root of a drive'; Other = 'a non-standard folder'
    }
    if ($m.ContainsKey($Class)) { return $m[$Class] }
    return $Class
}

function Get-PlRmmMatch {
    <#
    .SYNOPSIS
        Returns the remote-access or tunneling tool rule that matches a name or path, or $null.
    .PARAMETER Text
        Name, path and publisher text of the item.
    #>
    param([string]$Text)
    if (-not $Text) { return $null }
    # One test of all the tools first; the tool that matched is then found one by one (Test-PlRuleUnion).
    if (-not (Test-PlRuleUnion -Name 'rmm' -Text $Text)) { return $null }
    foreach ($r in @((Get-PlRules).rmm)) { if (Test-PlRegex -Text $Text -Pattern ([string]$r.re)) { return $r } }
    return $null
}

function Test-PlPolicyWeak {
    <#
    .SYNOPSIS
        Returns the weakening-policy rule that matches a registry value, or $null.
    .DESCRIPTION
        Returns the matching policyWeak rule for a registry value, or $null.
    .PARAMETER Key
        Registry key path.
    .PARAMETER Name
        Registry value name.
    .PARAMETER Value
        Registry value data.
    #>
    param([string]$Key, [string]$Name, $Value)
    foreach ($p in @((Get-PlRules).policyWeak)) {
        if (-not (Test-PlRegex -Text $Key -Pattern ([string]$p.keyRe))) { continue }
        $pn = [string]$p.name
        if ($pn -ne '*' -and -not [string]::Equals($pn, $Name, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $nre = [string](Get-PlField $p 'nameRe' '')
        if ($nre -and -not (Test-PlRegex -Text $Name -Pattern $nre)) { continue }
        $bad = Get-PlField $p 'bad'
        if ($bad -is [string] -and $bad -eq 'any') { return $p }
        foreach ($b in @($bad)) { if (Test-PlValueEqual $Value $b) { return $p } }
    }
    return $null
}

function Get-PlRegexLiteralPrefix {
    <#
    .SYNOPSIS
        Returns the text that every match of a regular expression starts with, lower-cased: its leading literal
        characters, or '' when it has none.
    .DESCRIPTION
        Reads a leading (?i), plain characters and escaped punctuation; stops at the first class, group, anchor,
        wildcard or escape such as \d, and leaves out a character that a quantifier follows. An alternation outside
        every group gives '', as the first branch says nothing of the others.
    .PARAMETER Pattern
        The regular expression.
    #>
    param([string]$Pattern)
    $p = $Pattern
    if ($p.StartsWith('(?i)', [StringComparison]::Ordinal)) { $p = $p.Substring(4) }
    $depth = 0; $inClass = $false
    for ($i = 0; $i -lt $p.Length; $i++) {
        $c = [string]$p[$i]
        if ($c -ceq '\') { $i++; continue }
        if ($inClass) { if ($c -ceq ']') { $inClass = $false }; continue }
        if ($c -ceq '[') { $inClass = $true }
        elseif ($c -ceq '(') { $depth++ }
        elseif ($c -ceq ')') { $depth-- }
        elseif ($c -ceq '|' -and $depth -eq 0) { return '' }
    }
    $sb = [System.Text.StringBuilder]::new()
    $i = 0
    while ($i -lt $p.Length) {
        $c = [string]$p[$i]
        if ($c -ceq '\') {
            if ($i + 1 -ge $p.Length -or [char]::IsLetterOrDigit($p[$i + 1])) { break }
            $c = [string]$p[$i + 1]; $i += 2
        }
        elseif ('.^$*+?()[]{}|'.IndexOf($c, [StringComparison]::Ordinal) -ge 0) { break }
        else { $i++ }
        if ($i -lt $p.Length -and '*+?{'.IndexOf([string]$p[$i], [StringComparison]::Ordinal) -ge 0) { break }
        [void]$sb.Append($c)
    }
    return $sb.ToString().ToLowerInvariant()
}

function Test-PlPolicyKeyJudged {
    <#
    .SYNOPSIS
        Returns $true when a weak-policy rule (rules.policyWeak) could judge a value in the given key or in a key
        below it, $false when none could.
    .DESCRIPTION
        PERS-POLICY reads HKLM\SOFTWARE\Policies and HKCU\SOFTWARE\Policies, and each rule names the key a
        program reads its policy from by the start of its pattern, from \Policies on (Get-PlRegexLiteralPrefix).
        A key that could not be read can hide a value a rule judges only when it is that key, lies below it, or
        lies above it (1.24.1). A rule whose pattern ends with that key says nothing of the keys below it: Defender
        denies administrators its key Policy Manager, where Intune writes, while the policies of the baseline are
        set and for some minutes after, and a scan in that time ended in an error for it (1.34.0). A path outside
        the two roots, or a rule whose pattern does not start with \Policies\, counts as judged.
    .PARAMETER Path
        Registry key path, as the policy walk read it.
    #>
    param([string]$Path)
    $rel = ''
    foreach ($root in @('HKLM\SOFTWARE', 'HKCU\SOFTWARE')) {
        if ($Path.StartsWith($root + '\Policies', [StringComparison]::OrdinalIgnoreCase)) { $rel = $Path.Substring($root.Length).ToLowerInvariant(); break }
    }
    if (-not $rel -or ($rel.Length -gt 9 -and -not $rel.StartsWith('\policies\', [StringComparison]::Ordinal))) { return $true }
    foreach ($p in @((Get-PlRules).policyWeak)) {
        $re = [string]$p.keyRe
        $lit = Get-PlRegexLiteralPrefix -Pattern $re
        if (-not $lit.StartsWith('\policies\', [StringComparison]::Ordinal)) { return $true }
        if ($lit.StartsWith($rel + '\', [StringComparison]::Ordinal)) { return $true }
        if (-not $rel.StartsWith($lit, [StringComparison]::Ordinal)) { continue }
        # Nothing but the end of the text after the literal part: another character in its place becomes a part of it.
        $one = ($re.EndsWith('$', [StringComparison]::Ordinal) -and (Get-PlRegexLiteralPrefix -Pattern ($re.Substring(0, $re.Length - 1) + '#')) -ceq ($lit + '#'))
        if (-not $one -or $rel -ceq $lit) { return $true }
    }
    return $false
}

function Test-PlInvAllowed {
    <#
    .SYNOPSIS
        Returns $true when an inventory item is on the allowlist of expected entries.
    .PARAMETER Path
        Path of the inventory item.
    .PARAMETER Name
        Name of the inventory item.
    #>
    param([string]$Path, [string]$Name)
    foreach ($a in @((Get-PlRules).invAllow)) {
        if ((Test-PlRegex -Text $Path -Pattern ([string]$a.pathRe)) -and (Test-PlRegex -Text $Name -Pattern ([string]$a.nameRe))) { return $true }
    }
    return $false
}

function Get-PlSeverityFromScore {
    <#
    .SYNOPSIS
        Maps an inventory suspicion score to a severity band.
    .PARAMETER Score
        Suspicion score of an inventory item.
    #>
    param([int]$Score)
    foreach ($b in @((Get-PlRules).severityBands)) { if ($Score -ge [int]$b.min) { return [string]$b.sev } }
    return 'Info'
}

function ConvertTo-PlPlainPath {
    <#
    .SYNOPSIS
        Rewrites a path the way Windows reads it, so that the same file always has the same text (1.32.0).
    .DESCRIPTION
        Pure text, no file is looked at. Windows takes a slash for a backslash, resolves . and .. before it opens a
        file, and opens the same file with \\?\, \\.\ or \??\ in front. The path rules read text: before 1.32.0
        C:/Users/Public/x.exe and C:\Windows\System32\..\..\Users\Public\x.exe had the class of another folder,
        or none. Only a path with a drive letter or a leading double backslash is changed; an address such as
        https://host/a is not a path and stays as it is.
        One thing does need the disk (1.35.0, R-487): C:\PROGRA~3 is C:\ProgramData, and which folder a short name stands
        for is known to the file system only. GetFullPath writes such a name out in both PowerShells, as far as the
        folders exist. A script started from C:\PROGRA~3 was rated 15 instead of 60, and a Defender program named by its
        short path counted as moved. Paths on other computers are not asked for.
    .PARAMETER Path
        The path, as read from the machine.
    #>
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return $Path }
    if ($Path -notmatch '[/~]|\\\.|^\\|.\\\\') { return $Path }
    $p = $Path
    if ($p -match '^(?:[A-Za-z]:|[\\/]{2}|\\\?\?\\)') { $p = $p.Replace('/', '\') }
    if ($p -match '^\\(?:\\[?.]|\?\?)\\') {
        $rest = $p.Substring(4)
        if ($rest -match '^(?i)UNC\\') { $p = '\\' + $rest.Substring(4) }
        elseif ($rest -match '^[A-Za-z]:\\') { $p = $rest }
    }
    if ($p -match '^[A-Za-z]:\\.*~\d') { try { $p = [System.IO.Path]::GetFullPath($p) } catch { } }
    if ($p -notmatch '^[A-Za-z]:\\' -or $p -notmatch '\\\.{0,2}\\|\\\.{1,2}$') { return $p }
    $keep = [System.Collections.Generic.List[string]]::new()
    foreach ($seg in $p.Substring(3).Split('\')) {
        if ($seg -eq '' -or $seg -eq '.') { continue }
        if ($seg -eq '..') { if ($keep.Count -gt 0) { $keep.RemoveAt($keep.Count - 1) }; continue }
        $keep.Add($seg)
    }
    return ($p.Substring(0, 3) + ($keep -join '\'))
}

function Test-PlNetworkPath {
    <#
    .SYNOPSIS
        Whether opening a path would reach another computer or a device instead of a file on this PC (1.32.0).
    .DESCRIPTION
        True for \\server\share, in any spelling, and for \\.\ and \\?\ names that are not a drive letter. A standard
        user can write such a path into a Run value or a shortcut. Opening it from an elevated scan would sign in
        to that server with the administrator's account (ATT&CK T1187), and a server that does not answer would
        hold the scan, so the inventory rates these paths by their text and does not open them.
    .PARAMETER Path
        The path, as read from the machine.
    #>
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return $false }
    # No spelling of a path that begins with a drive letter is one of these (ConvertTo-PlPlainPath only shortens it).
    if ($Path -match '^[A-Za-z]:') { return $false }
    return (ConvertTo-PlPlainPath -Path $Path).StartsWith('\\', [StringComparison]::Ordinal)
}

function Test-PlFolderAway {
    <#
    .SYNOPSIS
        Whether a folder is on another computer; the checks that would have read it then say that it was not opened
        (1.33.0).
    .DESCRIPTION
        A standard user can point a folder of their profile at any server (User Shell Folders), and organisations
        keep Desktop and Documents on one. Opening it from a scan signs in there with the account of the scan
        (ATT&CK T1187).
    .PARAMETER Path
        The folder.
    .PARAMETER CheckIds
        The checks that depend on what is in it.
    #>
    param([string]$Path, [string[]]$CheckIds)
    if (-not (Test-PlNetworkPath -Path $Path)) { return $false }
    Add-PlInvNote -CheckIds $CheckIds -Message ('{0} is on another computer. Opening it would sign in there with the account of this scan, so what is in it was not checked.' -f $Path)
    return $true
}

function Get-PlProgramWithoutExtension {
    <#
    .SYNOPSIS
        Finds the program of an unquoted command line that names it without .exe, or '' when there is none.
    .DESCRIPTION
        Windows runs cmd /c C:\x.exe as cmd.exe: the program is the first word, and .exe is added (CreateProcessW).
        Reading up to the first known extension took "cmd /c C:\x.exe" for the program, a file that does not
        exist, so the rules for cmd.exe were never applied (1.32.0). A path is followed the same way, one blank
        after the other, but only to a file that is there.
    .PARAMETER Text
        The command line, trimmed and expanded.
    .PARAMETER Found
        What the search for a known extension found; '' for nothing.
    #>
    param([string]$Text, [string]$Found)
    $argument = '\s(?:[/"]|-\w|[A-Za-z]:[\\/]|\\\\)'
    $m = [regex]::Match($Text, '^[^\s\\/:"]+(?=\s|$)')
    if ($m.Success) {
        $word = $m.Value
        if ($Found -ceq $word) { return '' }
        if (-not $Found -or $Found -match $argument -or (Resolve-PlBarePath $word).Contains('\')) { return $word }
        return ''
    }
    if ($Found -and ($Found -notmatch $argument -or (Test-PlNetworkPath -Path $Text) -or (Test-PlOnDisk -Path $Found))) { return '' }
    if (Test-PlNetworkPath -Path $Text) { return '' }
    $ends = @(@([regex]::Matches($Text, '\s+') | Select-Object -First 32 | ForEach-Object { $_.Index }) + $Text.Length)
    foreach ($e in $ends) {
        $cand = $Text.Substring(0, $e)
        if ((Get-PlLeafName -Path $cand) -match '^[^.]+$' -and (Test-PlOnDisk -Path ($cand + '.exe'))) { return ($cand + '.exe') }
    }
    return ''
}

function Get-PlExecutablePath {
    <#
    .SYNOPSIS
        Extracts the executable path from a command line or service image path.
    .DESCRIPTION
        Executable part of a command line or image path: handles quotes, \??\, \SystemRoot\, system32\...
        relative driver paths, environment variables, unquoted paths with spaces, a program named without .exe
        (Get-PlProgramWithoutExtension) and the other spellings of a path (ConvertTo-PlPlainPath). Windows reads a
        command line up to its first NUL, and so does this (1.33.0).
    .PARAMETER Command
        Command line or image path.
    #>
    param([string]$Command)
    $c = ([string]$Command)
    $nul = $c.IndexOf([char]0)
    if ($nul -ge 0) { $c = $c.Substring(0, $nul) }
    if ($c.Length -gt $script:PlMaxCommandText) { $c = $c.Substring(0, $script:PlMaxCommandText) }
    $c = $c.Trim()
    if (-not $c) { return '' }
    $c = Expand-PlEnv $c
    if ($c.StartsWith('\??\', [StringComparison]::Ordinal)) {
        $c = $c.Substring(4)
        if ($c -match '^(?i)UNC\\') { $c = '\\' + $c.Substring(4) }
    }
    if ($c -match '^(?i)\\SystemRoot\\') { $c = $env:SystemRoot + $c.Substring(11) }
    elseif ($c -match '^(?i)(?:system32|syswow64)\\') { $c = ([string]$env:SystemRoot).TrimEnd('\') + '\' + $c }
    if ($c.StartsWith('"', [StringComparison]::Ordinal)) {
        $end = $c.IndexOf('"', 1, [StringComparison]::Ordinal)
        $q = $c.Trim('"')
        if ($end -gt 1) { $q = $c.Substring(1, $end - 1) }
        $q = ConvertTo-PlPlainPath -Path $q
        if ($q -match '^[A-Za-z]:\\(?:.*\\)?[^\\.]+$' -and -not (Test-PlOnDisk -Path $q) -and (Test-PlOnDisk -Path ($q + '.exe'))) { $q += '.exe' }
        return $q
    }
    $m = [regex]::Match($c, '^(.*?\.(?:exe|com|dll|sys|bat|cmd|ps1|vbs|vbe|js|jse|wsf|pif|scr|cpl|ocx|msc|hta))(?=[\s,]|$)', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $found = ''
    if ($m.Success) { $found = $m.Groups[1].Value }
    if (-not $found -or $found -match '\s') {
        $short = Get-PlProgramWithoutExtension -Text $c -Found $found
        if ($short) { return (ConvertTo-PlPlainPath -Path $short) }
    }
    if ($found) { return (ConvertTo-PlPlainPath -Path $found) }
    $sp = $c.IndexOf(' ', [StringComparison]::Ordinal)
    if ($sp -gt 0) { $c = $c.Substring(0, $sp) }
    return (ConvertTo-PlPlainPath -Path $c)
}

function Resolve-PlBarePath {
    <#
    .SYNOPSIS
        Resolves a bare file name against System32 and the Windows folder, never PATH.
    .DESCRIPTION
        Bare file names (no folder) resolve against System32, then the Windows folder; never PATH.
    .PARAMETER Path
        File name or path from a command line.
    .PARAMETER Wow
        Resolve against SysWOW64 instead of System32 (32-bit registrations).
    #>
    param([string]$Path, [switch]$Wow)
    if (-not $Path -or $Path.Contains('\') -or -not (Test-PlPathChars -Path $Path)) { return $Path }
    $sys = [Environment]::GetFolderPath('System')
    if ($Wow) { $sys = Join-Path $env:SystemRoot 'SysWOW64' }
    $name = $Path
    if ($name -notmatch '\.[A-Za-z0-9]{2,4}$') { $name += '.exe' }
    foreach ($d in @($sys, $env:SystemRoot)) {
        $p = Join-Path $d $name
        if (Test-PlOnDisk -Path $p) { return $p }
    }
    return $Path
}

function Test-PlAppAlias {
    <#
    .SYNOPSIS
        Whether a file is the alias of a Store app, such as winget.exe or wt.exe (1.32.0).
    .DESCRIPTION
        Windows makes these in AppData\Local\Microsoft\WindowsApps, which is on the PATH of every user: files of no
        bytes with a reparse point that names the package. Nobody signs them, and they are not the program, so their
        signature and folder say nothing about it. A program put there is a file with content, and a symbolic link
        is no alias.
    .PARAMETER Path
        Full path of the file.
    #>
    param([string]$Path)
    if ($Path -notmatch '(?i)^[A-Z]:\\.+\\Microsoft\\WindowsApps\\(?:[^\\]+\\)?[^\\]+$') { return $false }
    try {
        $f = [System.IO.FileInfo]::new($Path)
        if (([int]$f.Attributes -band [int][System.IO.FileAttributes]::ReparsePoint) -eq 0 -or $f.Length -ne 0) { return $false }
    }
    catch { return $false }
    # What cannot be read of the link itself is no sign of one: making a symbolic link takes an administrator, or
    # Developer Mode.
    $kind = ''
    try { $kind = [string](Get-Item -LiteralPath $Path -Force -ErrorAction Stop).LinkType } catch { $kind = '' }
    return (@('SymbolicLink', 'Junction', 'HardLink') -notcontains $kind)
}

function Find-PlProgramOnPath {
    <#
    .SYNOPSIS
        Finds the file of a program that a startup entry names without a folder, or '' (1.32.0).
    .DESCRIPTION
        Called for a name that is not in the Windows folders (Resolve-PlBarePath). Windows then looks in the folders
        of PATH, the machine's before the user's, and in App Paths (Application Registration, Microsoft Learn).
        AppData\Local\Microsoft\WindowsApps is on every user's PATH and the user can write to it, so before 1.32.0 a
        Run value of only a file name was listed with no signature, no folder and a score of 0.
        Folders on another computer are not looked in (Test-PlNetworkPath).
    .PARAMETER Name
        The file name.
    #>
    param([string]$Name)
    if (-not (Test-PlPathChars -Path $Name) -or $Name -match '[\\/:]') { return '' }
    $dirs = $script:Pl.Cache['PathFolders']
    if ($null -eq $dirs) {
        $dirs = [System.Collections.Generic.List[string]]::new()
        foreach ($k in @('HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'HKCU\Environment')) {
            foreach ($d in ([string](Get-PlRegValue -Path $k -Name 'Path' -Default '' -Raw)).Split(';')) {
                $x = Expand-PlEnv ($d.Trim().Trim('"').Trim())
                $x = (ConvertTo-PlPlainPath -Path $x).TrimEnd('\')
                if ($x -match '^[A-Za-z]:' -and (Test-PlPathChars -Path $x)) { $dirs.Add($x) }
            }
        }
        $script:Pl.Cache['PathFolders'] = $dirs
    }
    $names = @($Name)
    if ($Name -notmatch '\.[A-Za-z0-9]{2,4}$') { $names = @(($Name + '.com'), ($Name + '.exe'), ($Name + '.bat'), ($Name + '.cmd')) }
    foreach ($d in $dirs) { foreach ($n in $names) { if (Test-PlOnDisk -Path ($d + '\' + $n)) { return ($d + '\' + $n) } } }
    foreach ($n in $names) {
        foreach ($h in @('HKCU', 'HKLM')) {
            $v = Expand-PlEnv ([string](Get-PlRegValue -Path ($h + '\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\' + $n) -Name '' -Default '' -Raw))
            if ($v) { return (Get-PlExecutablePath -Command $v) }
        }
    }
    return ''
}

# Programs of Windows that load the file they are given, whatever its extension is.
$script:PlLoaders = @('rundll32.exe', 'regsvr32.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe', 'msbuild.exe', 'mshta.exe', 'wscript.exe', 'cscript.exe', 'cmstp.exe')
$script:PlDllLoaders = @('rundll32.exe', 'regsvr32.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe')

# How a path starts on a command line, and the extensions of what can run. The letter before a colon and a slash
# must stand alone: the s:/ of https://host is no drive.
$script:PlPathStart = '(?:[a-z]:\\|(?<![a-z])[a-z]:/|\\\\)'
$script:PlPayloadExt = 'dll|exe|com|pif|cpl|ocx|scr|sys|js|jse|vbs|vbe|wsf|wsh|wsc|hta|ps1|psm1|bat|cmd|sct|xsl|inf|msi|msp|msc|lnk|jar|py|pyw|mjs|cjs|ahk|au3|pl|rb|php'
# A path is at most 1,024 characters here. With an unbounded [^...]+ every "c:\" or "\\" in a long run without
# spaces started a scan to the end of the text, so the time grew with the square of its length.
# In quotes the path may hold blanks, but not a blank and then what starts another argument: that is a command
# line in quotes. Without quotes it ends at the first extension that a blank, a quote or a separator of cmd.exe or
# PowerShell follows (1.32.0): a.exe&b and a.exe;b name a.exe.
$script:PlPayloadRe = '(?i)"({0}(?:(?!\s(?:[/"]|-\w|[a-z]:))[^"]){{1,1024}}\.(?:{1}))"|({0}[^\s,"]{{1,1024}}?\.(?:{1}))(?=[\s,"&|;)''<>]|$)' -f $script:PlPathStart, $script:PlPayloadExt
$script:PlPayloadSingleRe = '(?i)''({0}[^''"]{{1,1024}}?\.(?:{1}))''' -f $script:PlPathStart, $script:PlPayloadExt
$script:PlPayloadFirstRe = '(?i)"({0}[^",]{{1,1024}})|(?<=[\s"])({0}[^\s,"]{{1,1024}})' -f $script:PlPathStart
# Tried only when nothing above fits: a quoted name without a folder.
$script:PlPayloadNameRe = '(?i)"([^"]{{1,1024}}\.(?:{0}))"' -f $script:PlPayloadExt

function Get-PlPayloadPath {
    <#
    .SYNOPSIS
        Finds the script, DLL or program a LOLBin command line actually runs.
    .DESCRIPTION
        For LOLBin command lines: of the script, DLL and program paths among the arguments, the one in the folder
        with the highest weight, the first of equals (1.32.0; before, the first one, so a harmless file named
        first hid the rest). A program of Windows in its place is skipped; a file elsewhere that only has the name
        of one is not. For a program that loads whatever file it is given ($script:PlLoaders) the first path counts
        with any extension.
    .PARAMETER Command
        Command line.
    .PARAMETER Program
        File name of the program, in lower case.
    #>
    param([string]$Command, [string]$Program = '')
    if (-not $Command) { return '' }
    $lol = @((Get-PlRules).lolbins)
    $text = Expand-PlEnv $Command
    if ($text.Length -gt $script:PlMaxCommandText) { $text = $text.Substring(0, $script:PlMaxCommandText) }
    # cmd.exe drops a caret before it runs the line.
    if ($Program -ceq 'cmd.exe') { $text = $text.Replace('^', '') }
    $best = ''; $most = -1
    # explorer.exe /select only shows a file.
    if ($Program -ceq 'explorer.exe' -and $text -match '(?i)/select\b') { return '' }
    $passes = @($script:PlPayloadRe)
    if ($text.IndexOf([char]39) -ge 0) { $passes += $script:PlPayloadSingleRe }
    if ($script:PlLoaders -contains $Program) { $passes += $script:PlPayloadFirstRe }
    $passes += $script:PlPayloadNameRe
    # Matched with the rule timeout and a budget for the whole text: the bounds above keep ordinary text fast,
    # but a text of nothing but "\\" still costs a path length per character, and one made of LOLBin paths
    # would be searched match after match. Running out of time counts in $script:Pl.RegexTimeouts, which
    # Measure-PlInvItem turns into a reason on the item.
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        foreach ($pass in $passes) {
            $byName = ($pass -ceq $script:PlPayloadNameRe)
            if ($byName -and $best) { break }
            $loaded = ($pass -ceq $script:PlPayloadFirstRe)
            foreach ($x in (Get-PlRegex -Pattern $pass).Matches($text)) {
                if ($sw.ElapsedMilliseconds -gt $script:PlArgRuleBudgetMs) {
                    $script:Pl.RegexTimeouts = 1 + [int]$script:Pl.RegexTimeouts
                    return $best
                }
                $v = $x.Groups[2].Value
                if ($x.Groups[1].Success) { $v = $x.Groups[1].Value }
                # The program itself, at the start of the line, is not what it runs.
                if ($Program -and $x.Index -le 1 -and @($Program, ($Program -replace '\.exe$', '')) -contains (Get-PlLeafName -Path $v)) { continue }
                # An address of only a host name (https://example.com) is no file.
                if ($byName -and $v -match '^[A-Za-z]{2,}://[^/]*$') { continue }
                $v = ConvertTo-PlPlainPath -Path $v
                $leaf = Get-PlLeafName -Path $v
                $cls = Get-PlPathClass -Path $v
                if ($lol -contains $leaf.ToLowerInvariant() -and (-not $v.Contains('\') -or (Test-PlWindowsPlace -Path $v -Class $cls))) { continue }
                if ($loaded -and $script:PlDllLoaders -contains $Program -and $leaf -match '^[^.]+$') { $v += '.dll' }
                $w = Get-PlPathWeight -Class $cls
                if ($w -gt $most) { $best = $v; $most = $w }
                if ($loaded) { break }
            }
        }
    }
    catch {
        if ($_.Exception.GetBaseException() -isnot [System.Text.RegularExpressions.RegexMatchTimeoutException]) { throw }
        $script:Pl.RegexTimeouts = 1 + [int]$script:Pl.RegexTimeouts
    }
    return $best
}

function Test-PlUnquotedPath {
    <#
    .SYNOPSIS
        Returns $true for an unquoted image path whose program path contains a space.
    .DESCRIPTION
        True for unquoted image paths whose executable path contains a space (classic service-path hijack).
    .PARAMETER ImagePath
        Service ImagePath value.
    #>
    param([string]$ImagePath)
    $p = ([string]$ImagePath).Trim()
    if (-not $p -or $p.StartsWith('"', [StringComparison]::Ordinal)) { return $false }
    $exe = Get-PlExecutablePath -Command $p
    return ($exe.Contains(' ') -and $exe -match '^[A-Za-z]:\\')
}
#endregion

#region ---- Signatures
function Get-PlCertNamePart {
    <#
    .SYNOPSIS
        Returns the values of one part (CN, O) of the subject or issuer of a certificate, in their order.
    .DESCRIPTION
        The name is read part by part from its start, as Windows writes it: parts apart by a comma or a plus sign, and
        a value that holds one of them in quotes. Looking for O=Microsoft Corporation anywhere in the text (before
        1.33.0) also found it inside a value, as in OU="O=Microsoft Corporation". '' when there is no such part.
    .PARAMETER Name
        The subject or issuer of the certificate as text.
    .PARAMETER Part
        The name of the part: CN or O.
    #>
    param([string]$Name, [string]$Part)
    $found = $false
    foreach ($m in [regex]::Matches([string]$Name, '\G\s*([A-Za-z0-9.]+)=("(?:[^"]|"")*"|[^,+"]*)(?:[,+]|$)')) {
        if (-not [string]::Equals($m.Groups[1].Value, $Part, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $found = $true
        $v = $m.Groups[2].Value.Trim()
        if ($v.Length -ge 2 -and $v[0] -eq '"') { $v = $v.Substring(1, $v.Length - 2).Replace('""', '"') }
        $v
    }
    if (-not $found) { '' }
}

function Get-PlSubjectFacts {
    <#
    .SYNOPSIS
        Returns @{ CN; Microsoft }: the name of a signer, and whether the certificate names Microsoft Corporation as
        its organization. Kept per scan, as a PC has thousands of signed files and few signers.
    .PARAMETER Subject
        The subject of the certificate.
    #>
    param([string]$Subject)
    if (-not $Subject) { return @{ CN = ''; Microsoft = $false } }
    $known = $script:Pl.Cache['SubjectFacts']
    if ($null -eq $known) { $known = (New-PlMap); $script:Pl.Cache['SubjectFacts'] = $known }
    if (-not $known.ContainsKey($Subject)) {
        $known[$Subject] = @{
            CN        = [string]@(Get-PlCertNamePart -Name $Subject -Part 'CN')[0]
            Microsoft = (@(Get-PlCertNamePart -Name $Subject -Part 'O') -contains 'Microsoft Corporation')
        }
    }
    return $known[$Subject]
}

function Test-PlProgramRoot {
    <#
    .SYNOPSIS
        Returns $true for a root certificate that Microsoft has Windows trust: one of its root program, or one that
        comes with Windows.
    .DESCRIPTION
        Windows downloads the list of its trusted roots (a certificate trust list that names each root by its SHA-1
        thumbprint) and keeps it in EncodedCtl. A root is looked up in it. A PC that never went online has no such
        list; there, the roots in the store Windows itself fills (AuthRoot) count. So do the roots every Windows comes
        with (rootCaWindows, rootCaOld). The signature on the list is not verified. Read once per scan.
    .PARAMETER Cert
        The root certificate.
    #>
    param($Cert)
    $rules = Get-PlRules
    $thumb = ([string]$Cert.Thumbprint).ToUpperInvariant()
    if ($thumb -notmatch '^[0-9A-F]{40}$') { return $false }
    if (Get-PlField $rules.rootCaWindows $thumb '') { return $true }
    foreach ($o in @($rules.rootCaOld)) {
        if ([string]$Cert.SerialNumber -eq [string]$o.serial -and ([datetime]$Cert.NotAfter).ToUniversalTime().Year -eq [int]$o.year -and
            ([string]$Cert.Subject).IndexOf([string]$o.text, [StringComparison]::Ordinal) -ge 0) { return $true }
    }
    $list = $script:Pl.Cache['RootProgram']
    if ($null -eq $list) {
        $list = @{ Text = ''; Store = (New-PlMap) }
        $au = 'HKLM\SOFTWARE\Microsoft\SystemCertificates\AuthRoot'
        $latin = [System.Text.Encoding]::GetEncoding(28591)
        try {
            $s = Get-PlRegState -Path ($au + '\AutoUpdate') -Name 'EncodedCtl'
            if ($s.Exists -and [string]$s.Type -eq 'Binary') { $list.Text = $latin.GetString([Convert]::FromBase64String([string]$s.Data)) }
        }
        catch { Write-PlLog ('The list of trusted roots Windows keeps could not be read: ' + $_.Exception.Message) 'Warn' }
        if ($list.Text.Length -lt 4096) {
            $list.Text = ''
            foreach ($t in @(Get-PlRegSubKeyNames -Path ($au + '\Certificates'))) { $list.Store[([string]$t).ToUpperInvariant()] = $true }
        }
        $script:Pl.Cache['RootProgram'] = $list
    }
    if (-not $list.Text) { return $list.Store.ContainsKey($thumb) }
    # In the list each root is an OCTET STRING (04) of 20 bytes (14 in hex) that holds its thumbprint.
    $want = [System.Text.StringBuilder]::new([string][char]4 + [string][char]20)
    for ($i = 0; $i -lt 40; $i += 2) { [void]$want.Append([char][Convert]::ToInt32($thumb.Substring($i, 2), 16)) }
    return ($list.Text.IndexOf($want.ToString(), [StringComparison]::Ordinal) -ge 0)
}

function Get-PlForeignRoots {
    <#
    .SYNOPSIS
        Returns the root certificates that this account trusts and Microsoft did not have Windows trust
        (Test-PlProgramRoot), read once per scan.
    .DESCRIPTION
        A signature Windows calls valid while its signer only claims to be Microsoft needs such a root. Stock Windows
        has none, and then no file is looked at twice (Test-PlForeignSigner).
    #>
    $known = $script:Pl.Cache['ForeignRoots']
    if ($null -eq $known) {
        $list = [System.Collections.Generic.List[object]]::new()
        $seen = (New-PlMap)
        foreach ($store in @('Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root')) {
            try {
                foreach ($c in @(Get-ChildItem -LiteralPath $store -ErrorAction Stop)) {
                    if ($seen.ContainsKey([string]$c.Thumbprint)) { continue }
                    $seen[[string]$c.Thumbprint] = $true
                    if (-not (Test-PlProgramRoot -Cert $c)) { $list.Add($c) }
                }
            }
            catch { Write-PlLog ('The root certificates of {0} could not be read, so signers were not compared with them: {1}' -f $store, $_.Exception.Message) }
        }
        $known = @{ List = $list.ToArray() }
        $script:Pl.Cache['ForeignRoots'] = $known
    }
    foreach ($c in $known.List) { $c }
}

function Get-PlEmbeddedCerts {
    <#
    .SYNOPSIS
        Returns the certificates a signed program or DLL carries in its signature; nothing for a file without them.
    .DESCRIPTION
        Reads the certificate table of the PE file (its place is in the optional header) and takes the certificates
        out of the PKCS #7 data of the first entry, the signature Windows verifies. PE Format, Microsoft Learn. At most
        1 MB is read: a signature is a few kilobytes.
    .PARAMETER Path
        The file.
    #>
    param([string]$Path)
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        $rd = New-Object System.IO.BinaryReader($fs)
        if ($fs.Length -lt 512 -or $rd.ReadUInt16() -ne 0x5A4D) { return }
        $fs.Position = 0x3C
        $pe = [long]$rd.ReadUInt32()
        if ($pe + 264 -gt $fs.Length) { return }
        $fs.Position = $pe
        if ($rd.ReadUInt32() -ne 0x4550) { return }
        $fs.Position = $pe + 24
        $dir = 128
        if ($rd.ReadUInt16() -eq 0x20B) { $dir = 144 }
        $fs.Position = $pe + 24 + $dir
        $at = [long]$rd.ReadUInt32()
        $size = [long]$rd.ReadUInt32()
        if ($at -eq 0 -or $size -lt 16 -or $size -gt 1048576 -or $at + $size -gt $fs.Length) { return }
        $fs.Position = $at
        $len = [long]$rd.ReadUInt32()
        [void]$rd.ReadUInt16()
        # 2 is WIN_CERT_TYPE_PKCS_SIGNED_DATA.
        if ($rd.ReadUInt16() -ne 2 -or $len -lt 16 -or $len -gt $size) { return }
        $data = $rd.ReadBytes([int]($len - 8))
        $all = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
        $all.Import([byte[]]$data)
        foreach ($c in $all) { $c }
    }
    catch { Write-PlLog ('The certificates in the signature of {0} could not be read: {1}' -f $Path, $_.Exception.Message) }
    finally { if ($null -ne $fs) { $fs.Dispose() } }
}

function Test-PlForeignSigner {
    <#
    .SYNOPSIS
        Returns $true when a signature made in the name of Microsoft leads to a root certificate that somebody added
        to this PC (ATT&CK T1553.004).
    .DESCRIPTION
        Windows calls every signature valid that leads to a trusted root, and the name in a certificate is what its
        issuer wrote there. Whoever can add a root to this PC can sign a program as CN=Microsoft Windows. Asked only for
        a signer who claims to be Microsoft, on a PC that trusts a root Microsoft did not have it trust, and once for
        each certificate.
        Nothing is downloaded and no revocation is looked up: the chain is built only when all of it, from the signer
        up to the added root, is in the file and in the root store. $false when that cannot be told, as for a signature
        in a catalog, whose certificates between the two are not in the file; PERS-ROOTCA names the root in any case.
    .PARAMETER Path
        The signed file.
    .PARAMETER Certificate
        The certificate of the signer, encoded, in base64. The answer is kept by this text, so that the callers, who
        ask for thousands of files with few signers, need not decode it again (ConvertFrom-PlSignatureResult).
    #>
    param([string]$Path, [string]$Certificate)
    if (-not $Certificate) { return $false }
    $known = $script:Pl.Cache['ForeignSigners']
    if ($null -eq $known) { $known = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal); $script:Pl.Cache['ForeignSigners'] = $known }
    if ($known.ContainsKey($Certificate)) { return [bool]$known[$Certificate] }
    $roots = @(Get-PlForeignRoots)
    if ($roots.Count -eq 0) { $known[$Certificate] = $false; return $false }
    $foreign = $false
    try {
        $leaf = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(, [Convert]::FromBase64String($Certificate))
        $extra = @(Get-PlEmbeddedCerts -Path $Path)
        $at = $leaf
        $reached = $false
        for ($i = 0; $i -lt 8 -and $null -ne $at -and -not $reached; $i++) {
            $issuer = [Convert]::ToBase64String($at.IssuerName.RawData)
            $reached = (@($roots | Where-Object { [Convert]::ToBase64String($_.SubjectName.RawData) -ceq $issuer }).Count -gt 0)
            $at = $extra | Where-Object { [Convert]::ToBase64String($_.SubjectName.RawData) -ceq $issuer } | Select-Object -First 1
        }
        if ($reached) {
            # The names lead there, which a certificate of Microsoft does too when the added root is a copy of
            # Microsoft's by name. The chain Windows builds goes by the signatures.
            $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
            try {
                $policy = $chain.ChainPolicy
                $policy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
                $policy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::AllFlags
                # .NET 5 and later only; Windows PowerShell has no such switch, and needs none with every part at hand.
                if ($null -ne $policy.PSObject.Properties['DisableCertificateDownloads']) { $policy.DisableCertificateDownloads = $true }
                foreach ($c in @($extra) + @($roots)) { [void]$policy.ExtraStore.Add($c) }
                [void]$chain.Build($leaf)
                $n = $chain.ChainElements.Count
                if ($n -gt 0) {
                    $top = [string]$chain.ChainElements[$n - 1].Certificate.Thumbprint
                    $foreign = (@($roots | ForEach-Object { [string]$_.Thumbprint }) -contains $top)
                }
                foreach ($st in @($chain.ChainStatus)) {
                    if (([int]$st.Status -band [int][System.Security.Cryptography.X509Certificates.X509ChainStatusFlags]::NotSignatureValid) -ne 0) { $foreign = $false }
                }
            }
            finally { $chain.Reset() }
        }
        # A file signed in a catalog says nothing about the certificates between the two, and the next file of the same
        # signer can hold them: only an answer that had them is kept.
        if ($reached -or $extra.Count -gt 0) { $known[$Certificate] = $foreign }
    }
    catch { Write-PlLog ('The signer of {0} could not be followed to its root: {1}' -f $Path, $_.Exception.Message) }
    return $foreign
}

function ConvertFrom-PlSignatureResult {
    <#
    .SYNOPSIS
        Turns what the signature check of one file gave into its signature information.
    .DESCRIPTION
        ConvertTo-PlSignatureInfo, and for a signer who claims to be Microsoft the question whether that is so
        (Test-PlForeignSigner). A program signed in the name of Microsoft by somebody else is Untrusted, Status
        NotMicrosoft.
    .PARAMETER Result
        Path, Status, Subject, IsOs, Company, Failed and Cert of the file, as $script:PlSigWorker gives them.
    #>
    param($Result)
    $info = ConvertTo-PlSignatureInfo -Status ([string]$Result.Status) -Subject ([string]$Result.Subject) -IsOs ([bool]$Result.IsOs) -Company ([string]$Result.Company) -Failed ([bool]$Result.Failed)
    $cert = [string](Get-PlField $Result 'Cert' '')
    if ($cert -and @('Windows', 'Microsoft', 'ThirdParty-WHQL') -contains [string]$info.Origin) {
        $known = $script:Pl.Cache['ForeignSigners']
        if ($null -ne $known -and $known.ContainsKey($cert)) { $foreign = [bool]$known[$cert] }
        else { $foreign = Test-PlForeignSigner -Path ([string]$Result.Path) -Certificate $cert }
        if ($foreign) {
            $info.Origin = 'Untrusted'
            $info.Status = 'NotMicrosoft'
        }
    }
    return $info
}

function ConvertTo-PlSignatureInfo {
    <#
    .SYNOPSIS
        Classifies an Authenticode result as Windows, Microsoft, third party, unsigned or invalid.
    .DESCRIPTION
        Pure classification of one Authenticode result. Origin: Windows, Microsoft, ThirdParty,
        ThirdParty-WHQL, Unsigned, Untrusted, Invalid, Unknown. PowerShell answers UnknownError for every
        signature Windows does not trust, whatever the reason: a certificate that leads to no trusted root, one
        that is revoked, or one that ran out before the file had a time stamp. With a signer that is
        Untrusted (1.33.0; before, it was Unknown, which counts for less than no signature at all, so signing a
        program with a certificate of one's own making took it off the list of findings).
    .PARAMETER Status
        Authenticode status.
    .PARAMETER Subject
        Subject of the signing certificate.
    .PARAMETER IsOs
        Whether Windows reports the file as part of the operating system.
    .PARAMETER Company
        CompanyName from the file version information.
    .PARAMETER Failed
        Whether signature verification threw an error.
    #>
    param([string]$Status, [string]$Subject, [bool]$IsOs, [string]$Company, [bool]$Failed)
    $info = [pscustomobject]@{ Origin = 'Unknown'; Signer = ''; Status = $Status; Company = $Company }
    if ($Failed) { $info.Status = 'Error'; return $info }
    $facts = Get-PlSubjectFacts -Subject $Subject
    $cn = [string]$facts.CN
    $ms = [bool]$facts.Microsoft
    $info.Signer = $cn
    switch ($Status) {
        'Valid' {
            if ($ms -and $cn -match '^Microsoft Windows Hardware Compatibility') { $info.Origin = 'ThirdParty-WHQL' }
            elseif ($IsOs -or ($ms -and $cn -match '^Microsoft Windows\b')) { $info.Origin = 'Windows' }
            elseif ($ms) { $info.Origin = 'Microsoft' }
            else { $info.Origin = 'ThirdParty' }
        }
        'NotSigned' { $info.Origin = 'Unsigned' }
        'HashMismatch' { $info.Origin = 'Invalid' }
        'NotTrusted' { $info.Origin = 'Invalid' }
        'UnknownError' { if ([string]$Subject) { $info.Origin = 'Untrusted' } }
        default { $info.Origin = 'Unknown' }
    }
    return $info
}

# How long the parallel signature check of one inventory part waits in all. A file whose verification does not
# return (on a network share that stopped answering, or while Windows waits to fetch a revocation list) held
# the scan with no end before 1.13.0; now it, and the files queued behind it, are shown as not verified.
$script:PlSigTimeoutSec = 120

# Runs inside a runspace pool: plain data in, plain data out (no engine functions are available there).
$script:PlSigWorker = @'
param([string[]]$Paths)
foreach ($p in $Paths) {
    $o = [ordered]@{ Path = $p; Status = ''; Subject = ''; IsOs = $false; Company = ''; Failed = $false; Cert = '' }
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
        $o.Status = [string]$s.Status
        if ($null -ne $s.SignerCertificate) {
            $o.Subject = [string]$s.SignerCertificate.Subject
            if ($o.Subject -match 'Microsoft') { $o.Cert = [Convert]::ToBase64String($s.SignerCertificate.RawData) }
        }
        try { $o.IsOs = [bool]$s.IsOSBinary } catch { }
    }
    catch { $o.Failed = $true }
    try { $o.Company = [string](Get-Item -LiteralPath $p -ErrorAction Stop).VersionInfo.CompanyName } catch { }
    [pscustomobject]$o
}
'@

function Get-PlSigKey {
    <#
    .SYNOPSIS
        Builds the signature cache key of a file (path, size and write time).
    .DESCRIPTION
        Signature cache key: path plus size and last-write time, so a file replaced during a GUI session is
        verified again. $null when the file does not exist, and for a path that Palisade does not open
        (Test-PlNetworkPath). While the inventory runs, a path is looked at once (1.32.0, see Get-PlInventory): the
        file is asked for its size and time when its signature is verified ahead, and not again for each item.
    .PARAMETER Path
        File path.
    #>
    param([string]$Path)
    $known = $script:Pl.Cache['InvSigKeys']
    if ($null -ne $known -and $known.ContainsKey($Path)) { return $known[$Path] }
    $key = $null
    if ($Path -match '^(?:[A-Za-z]:|[\\/])' -and $Path -notmatch '[\x00-\x1F"<>|]' -and -not (Test-PlNetworkPath -Path $Path)) {
        try {
            $fi = [System.IO.FileInfo]::new($Path)
            if ($fi.Exists) { $key = '{0}|{1}|{2}' -f $Path.ToLowerInvariant(), $fi.Length, $fi.LastWriteTimeUtc.Ticks }
        }
        catch { $key = $null }
    }
    if ($null -ne $known) { $known[$Path] = $key }
    return $key
}

function Test-PlFileDenied {
    <#
    .SYNOPSIS
        Whether Windows refuses to say anything about a file, which .NET reports as a file that does not exist
        (1.33.0, https://learn.microsoft.com/en-us/dotnet/api/system.io.fileinfo.exists).
    .PARAMETER Path
        The file.
    #>
    param([string]$Path)
    if ($Path -notmatch '^[A-Za-z]:\\[^:"<>|*?\x00-\x1F]+$') { return $false }
    try { [void][System.IO.File]::GetAttributes($Path); return $false }
    catch { return ($_.Exception.InnerException -is [System.UnauthorizedAccessException] -or $_.Exception.InnerException -is [System.Security.SecurityException]) }
}

function Add-PlDeniedFile {
    <#
    .SYNOPSIS
        Leaves checks unanswered for a file that Windows keeps from this account, when they find nothing (1.33.0).
    .DESCRIPTION
        Without elevation they ask for it. Returns $true when the file is such a one.
    .PARAMETER Path
        The file, as named by the item.
    .PARAMETER CheckIds
        The checks that judge it.
    #>
    param([string]$Path, [string[]]$CheckIds)
    if (-not $Path -or [string](Get-PlField (Get-PlSignatureInfo -Path $Path) 'Status' '') -cne 'Denied') { return $false }
    if ($script:Pl.IsAdmin) { Add-PlInvError -CheckIds $CheckIds -Message ('Windows keeps {0} from administrators too, so its signature is not known.' -f $Path) }
    else { Add-PlInvNeedsAdmin -CheckIds $CheckIds -Message ('Windows keeps {0} from standard users, so its signature is not known.' -f $Path) }
    return $true
}

function Get-PlSignatureInfo {
    <#
    .SYNOPSIS
        Returns the cached signature information of a file, verifying it on first use.
    .DESCRIPTION
        Cached per file version (see Get-PlSigKey). Missing files get Origin 'Missing'. A file without a
        signature of its own in an app package that was signed takes the package signature (Status
        PackageSigned, see Get-PlPackageSignatureInfo). A file on another computer is not opened (1.32.0, see
        Test-PlNetworkPath): Origin 'Unknown', Status NotOpened. A file Windows keeps from this account has
        Origin 'Unknown', Status Denied (1.33.0); before, it was taken for one that is not there.
    .PARAMETER Path
        File path.
    #>
    param([string]$Path)
    if (-not $Path) { return [pscustomobject]@{ Origin = 'Unknown'; Signer = ''; Status = 'NoPath'; Company = '' } }
    if (Test-PlNetworkPath -Path $Path) { return [pscustomobject]@{ Origin = 'Unknown'; Signer = ''; Status = 'NotOpened'; Company = '' } }
    $key = Get-PlSigKey -Path $Path
    $cache = $script:Pl.SigCache
    if ($null -eq $key) {
        if (Test-PlFileDenied -Path $Path) { return [pscustomobject]@{ Origin = 'Unknown'; Signer = ''; Status = 'Denied'; Company = '' } }
        return [pscustomobject]@{ Origin = 'Missing'; Signer = ''; Status = 'Missing'; Company = '' }
    }
    if ($cache.ContainsKey($key)) { $info = $cache[$key] }
    else {
        $o = [pscustomobject]@{ Path = $Path; Status = ''; Subject = ''; IsOs = $false; Company = ''; Failed = $false; Cert = '' }
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
            $o.Status = [string]$s.Status
            if ($null -ne $s.SignerCertificate) {
                $o.Subject = [string]$s.SignerCertificate.Subject
                if ($o.Subject -match 'Microsoft') { $o.Cert = [Convert]::ToBase64String($s.SignerCertificate.RawData) }
            }
            try { $o.IsOs = [bool]$s.IsOSBinary } catch { }
        }
        catch { $o.Failed = $true }
        try { $o.Company = [string](Get-Item -LiteralPath $Path -ErrorAction Stop).VersionInfo.CompanyName } catch { }
        $info = ConvertFrom-PlSignatureResult -Result $o
    }
    # Also for an answer the parallel prefetch cached: it knows nothing of packages.
    # The signature of an app package covers its files, those with a signature of no worth too.
    if (@('Unsigned', 'Untrusted') -contains [string]$info.Origin) {
        $pkg = Get-PlPackageSignatureInfo -Path $Path
        if ($null -ne $pkg) { $pkg.Company = [string]$info.Company; $info = $pkg }
    }
    $cache[$key] = $info
    return $info
}

# Runs beside the first checks of a scan (Start-PlSignatureAhead), one for each part of the inventory: lists the
# files that part will ask for and verifies each. The list is a hint, no answer: what it misses is verified when
# the part is read. Only files on a drive letter are opened (Test-PlNetworkPath), and each is named by the key of
# Get-PlSigKey, read before it is verified: a file replaced since has another key and is verified again.
$script:PlSigAheadWorker = @'
param([string]$Area, $Seen, [string]$Verify, [int]$TimeoutSec)
$check = [scriptblock]::Create($Verify)
$windows = ([string]$env:SystemRoot).TrimEnd('\')
$found = New-Object System.Collections.Generic.List[string]
if ($Area -eq 'Processes') { foreach ($p in @(Get-CimInstance -ClassName Win32_Process -OperationTimeoutSec $TimeoutSec)) { $found.Add([string]$p.ExecutablePath) } }
elseif ($Area -eq 'Drivers') { foreach ($d in @(Get-CimInstance -ClassName Win32_SystemDriver -OperationTimeoutSec $TimeoutSec)) { $found.Add([string]$d.PathName) } }
elseif ($Area -eq 'Services') {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    foreach ($s in @(Get-CimInstance -ClassName Win32_Service -OperationTimeoutSec $TimeoutSec)) {
        $c = [string]$s.PathName
        if ($c -notmatch '(?i)\\svchost\.exe') { $found.Add($c); continue }
        foreach ($sub in @("SYSTEM\CurrentControlSet\Services\$($s.Name)\Parameters", "SYSTEM\CurrentControlSet\Services\$($s.Name)")) {
            $dll = $null
            try { $key = $base.OpenSubKey($sub); if ($null -ne $key) { try { $dll = $key.GetValue('ServiceDll') } finally { $key.Close() } } } catch { $dll = $null }
            if ($dll) { $found.Add([string]$dll); break }
        }
    }
}
foreach ($f in $found) {
    $p = $f
    if ($p -match '^"([^"]+)"') { $p = $Matches[1] }
    elseif ($p -match '^(.+?\.(?:exe|sys|dll))(?:\s|$)') { $p = $Matches[1] }
    if ($p.StartsWith('\??\', [StringComparison]::Ordinal)) { $p = $p.Substring(4) }
    $p = $p -replace '^(?i)\\SystemRoot\\', ($windows + '\') -replace '^(?i)(?=system32\\)', ($windows + '\')
    if ($p -notmatch '^[A-Za-z]:\\[^/:%~"<>|]+$') { continue }
    try {
        $i = New-Object System.IO.FileInfo($p)
        if (-not $i.Exists) { continue }
        $k = '{0}|{1}|{2}' -f $p.ToLowerInvariant(), $i.Length, $i.LastWriteTimeUtc.Ticks
        if ($Seen.ContainsKey($k)) { continue }
        $Seen[$k] = $true
        [pscustomobject]@{ Key = $k; Info = (& $check -Paths @($p)) }
    }
    catch { continue }
}
'@

# How long a step waits for a file that is verified ahead before it goes on without the rest, in milliseconds.
$script:PlSigAheadWaitMs = 5000

function Start-PlSignatureAhead {
    <#
    .SYNOPSIS
        Starts verifying what processes, services and drivers run, while the scan goes on.
    .DESCRIPTION
        One thread does the three parts in the order the inventory reads them. With a thread for each the scan took
        as long on four processors, and longer on two, where they took the time of the first checks (measured).
    .PARAMETER Areas
        The parts of the inventory that will be read; Processes, Services and Drivers have files here.
    #>
    param([string[]]$Areas)
    $want = @(@('Processes', 'Services', 'Drivers') | Where-Object { $Areas -contains $_ })
    # A window that has scanned before still knows nearly every file.
    if ($want.Count -eq 0 -or $script:Pl.SigCache.Count -gt 200) { return }
    $run = @{ Pool = $null; Jobs = (New-PlOrderedMap) }
    $script:Pl.Cache['AheadSig'] = $run
    try {
        $seen = [hashtable]::Synchronized((New-PlMap))
        foreach ($k in @($script:Pl.SigCache.Keys)) { $seen[$k] = $true }
        $run.Pool = [runspacefactory]::CreateRunspacePool(1, 1)
        $run.Pool.Open()
        foreach ($a in $want) {
            $ps = [powershell]::Create()
            $ps.RunspacePool = $run.Pool
            [void]$ps.AddScript($script:PlSigAheadWorker).AddArgument($a).AddArgument($seen).AddArgument($script:PlSigWorker).AddArgument($script:PlCimTimeoutSec)
            $in = New-Object 'System.Management.Automation.PSDataCollection[psobject]'
            $in.Complete()
            $out = New-Object 'System.Management.Automation.PSDataCollection[psobject]'
            $run.Jobs[$a] = @{ PS = $ps; Out = $out; Handle = $ps.BeginInvoke($in, $out) }
        }
    }
    catch {
        Write-PlLog ('Signatures are not verified ahead: ' + $_.Exception.Message)
        Stop-PlSignatureAhead
    }
}

function Receive-PlSignatureAhead {
    <#
    .SYNOPSIS
        Puts what was verified ahead in the signature cache, after waiting for the files of one part.
    .DESCRIPTION
        When nothing is handed over for $script:PlSigAheadWaitMs, as with a file whose verification does not return,
        the thread is given up, as the parts after this one wait behind the same file: the files left are verified by
        Invoke-PlSignaturePrefetch, with its time limit.
    .PARAMETER Area
        The part to wait for; empty to take only what is there.
    #>
    param([string]$Area)
    $run = $script:Pl.Cache['AheadSig']
    if ($null -eq $run) { return }
    try {
        $job = $null
        $stuck = $false
        if ($Area) { $job = $run.Jobs[$Area] }
        if ($null -ne $job) {
            $clock = [System.Diagnostics.Stopwatch]::StartNew()
            $n = -1
            while (-not $job.Handle.IsCompleted -and -not (Test-PlStopRequested) -and $clock.ElapsedMilliseconds -lt $script:PlSigAheadWaitMs) {
                if ($job.Out.Count -ne $n) { $n = $job.Out.Count; $clock.Restart() }
                [void]$job.Handle.AsyncWaitHandle.WaitOne(50)
            }
            $stuck = -not $job.Handle.IsCompleted
        }
        $open = 0
        foreach ($j in $run.Jobs.Values) {
            if (-not $j.Handle.IsCompleted) { $open++ }
            foreach ($o in @($j.Out.ReadAll())) {
                $script:Pl.SigCache[[string]$o.Key] = ConvertFrom-PlSignatureResult -Result $o.Info
            }
        }
        if ($open -eq 0 -or $stuck) { Stop-PlSignatureAhead }
    }
    catch {
        Write-PlLog ('Signatures verified ahead could not be taken over: ' + $_.Exception.Message)
        Stop-PlSignatureAhead
    }
}

function Stop-PlSignatureAhead {
    <#
    .SYNOPSIS
        Ends the threads of Start-PlSignatureAhead; one that waits for Windows ends when that call returns.
    #>
    $run = $script:Pl.Cache['AheadSig']
    if ($null -eq $run) { return }
    [void]$script:Pl.Cache.Remove('AheadSig')
    $stuck = $false
    foreach ($j in $run.Jobs.Values) {
        if ($j.Handle.IsCompleted) { try { $j.PS.Dispose() } catch { } }
        else { $stuck = $true; try { [void]$j.PS.BeginStop($null, $null) } catch { } }
    }
    if ($null -eq $run.Pool) { return }
    $pool = [System.Management.Automation.Runspaces.RunspacePool]$run.Pool
    if ($stuck) { try { [void]$pool.BeginClose($null, $null) } catch { } }
    else { try { $pool.Close(); $pool.Dispose() } catch { } }
}

function Invoke-PlSignaturePrefetch {
    <#
    .SYNOPSIS
        Verifies many files in parallel and fills the signature cache before the collectors run.
    .DESCRIPTION
        Verifies many files in parallel (runspace pool) and fills the signature cache, so the collectors
        that follow hit the cache. Any failure falls back to the serial, on-demand path. Results are read as
        they come; what is not verified within $script:PlSigTimeoutSec seconds is cached as not verified
        (Status TimedOut, Origin Unknown), so the collector does not verify it again one file at a time, and the
        next scan tries again. A stop asked for in the window ends the wait at once and caches nothing for
        the files left.
    .PARAMETER Paths
        File paths to verify.
    .PARAMETER Area
        The part of the inventory that asks, when the scan started verifying its files ahead (Start-PlSignatureAhead).
    #>
    param([string[]]$Paths, [string]$Area)
    Receive-PlSignatureAhead -Area $Area
    $cache = $script:Pl.SigCache
    $keyOf = (New-PlMap)
    $seen = (New-PlMap)
    $todo = [System.Collections.Generic.List[string]]::new()
    foreach ($p in @($Paths)) {
        if (-not $p) { continue }
        $k = Get-PlSigKey -Path $p
        if ($null -eq $k -or $seen.ContainsKey($k) -or $cache.ContainsKey($k)) { continue }
        $seen[$k] = $true
        $keyOf[$p] = $k
        $todo.Add($p)
    }
    if ($todo.Count -lt 24) { return }
    $threads = [Math]::Max(2, [Math]::Min(8, [Environment]::ProcessorCount))
    $pool = $null
    $jobs = [System.Collections.Generic.List[object]]::new()
    try {
        $pool = [runspacefactory]::CreateRunspacePool(1, $threads)
        $pool.Open()
        $chunk = [int][Math]::Ceiling($todo.Count / [double]($threads * 3))
        for ($i = 0; $i -lt $todo.Count; $i += $chunk) {
            $slice = $todo.GetRange($i, [Math]::Min($chunk, $todo.Count - $i)).ToArray()
            $ps = [powershell]::Create()
            $ps.RunspacePool = $pool
            [void]$ps.AddScript($script:PlSigWorker).AddArgument($slice)
            # The output buffer holds each result as soon as it is written, so the files verified before one
            # that hangs keep their answer.
            $in = New-Object 'System.Management.Automation.PSDataCollection[psobject]'
            $in.Complete()
            $out = New-Object 'System.Management.Automation.PSDataCollection[psobject]'
            $jobs.Add(@{ PS = $ps; Out = $out; Handle = $ps.BeginInvoke($in, $out); Paths = $slice })
        }
        $deadline = [DateTime]::UtcNow.AddSeconds($script:PlSigTimeoutSec)
        foreach ($j in $jobs) {
            while (-not $j.Handle.IsCompleted -and [DateTime]::UtcNow -lt $deadline -and -not (Test-PlStopRequested)) { [void]$j.Handle.AsyncWaitHandle.WaitOne(200) }
        }
        $late = [System.Collections.Generic.List[string]]::new()
        foreach ($j in $jobs) {
            foreach ($o in @($j.Out.ReadAll())) {
                $cache[$keyOf[[string]$o.Path]] = ConvertFrom-PlSignatureResult -Result $o
            }
            if ($j.Handle.IsCompleted) { [void]$j.PS.EndInvoke($j.Handle); continue }
            if (Test-PlStopRequested) { continue }
            foreach ($p in $j.Paths) {
                $k = $keyOf[$p]
                if ($cache.ContainsKey($k)) { continue }
                $info = ConvertTo-PlSignatureInfo -Status '' -Subject '' -IsOs $false -Company '' -Failed $true
                $info.Status = 'TimedOut'
                $cache[$k] = $info
                $late.Add($p)
            }
        }
        if ($late.Count -gt 0) {
            $names = @($late | Select-Object -First 5 | ForEach-Object { Get-PlLeafName -Path $_ }) -join ', '
            Write-PlLog ('Signatures: {0} file(s) were not verified within {1} s and are shown as not verified ({2}{3}); the next scan tries them again' -f $late.Count, $script:PlSigTimeoutSec, $names, $(if ($late.Count -gt 5) { ', ...' } else { '' })) 'Warn'
        }
    }
    catch { Write-PlLog ('Parallel signature check unavailable, continuing serially: ' + $_.Exception.Message) 'Warn' }
    finally {
        $stuck = $false
        foreach ($j in $jobs) {
            if ($j.Handle.IsCompleted) { try { $j.PS.Dispose() } catch { } }
            else { $stuck = $true; try { [void]$j.PS.BeginStop($null, $null) } catch { } }
        }
        if ($null -ne $pool) {
            # Close would wait for a verification that does not return: the pool is closed without waiting, and
            # its threads end when the call they are in returns.
            if ($stuck) { try { [void]$pool.BeginClose($null, $null) } catch { } }
            else { try { $pool.Close(); $pool.Dispose() } catch { } }
        }
    }
}

function Get-PlOriginReason {
    <#
    .SYNOPSIS
        Returns the reason text for a signature origin (unsigned, invalid and so on).
    .PARAMETER Origin
        Signature origin from ConvertTo-PlSignatureInfo.
    .PARAMETER Status
        Signature status; NotOpened stands for a file that was not opened (Test-PlNetworkPath), Denied for one
        that Windows keeps from this account (Test-PlFileDenied).
    #>
    param([string]$Origin, [string]$Status = '')
    if ($Status -ceq 'NotOpened') { return 'On another computer or a device; the file was not opened, so its signature is not known' }
    if ($Status -ceq 'Denied') { return 'Windows keeps the file from this account, so its signature is not known' }
    if ($Status -ceq 'NotMicrosoft') { return 'Signed in the name of Microsoft with a certificate that leads to a root somebody added to this PC, not to one of Microsoft' }
    $m = @{ Unsigned = 'Not digitally signed'; Invalid = 'Signature invalid, tampered or untrusted'; Missing = 'File not found on disk'; Unknown = 'Signature could not be verified'
        Untrusted = 'Signed with a certificate this PC does not trust (made by anyone, revoked or expired)' }
    if ($m.ContainsKey($Origin)) { return $m[$Origin] }
    return $Origin
}
#endregion

#region ---- Item model
function New-PlInvItem {
    <#
    .SYNOPSIS
        Creates one inventory item with empty scoring fields.
    .DESCRIPTION
        A scan builds some 2,400 items. A text is handed to Limit-PlText only when it is longer than its limit, and the
        lists are made with ::new() rather than New-Object, which in Windows PowerShell 5.1 cost more than the rest of
        the item (1.26.0).
    .PARAMETER Kind
        Item kind, for example Service or Task.
    .PARAMETER Name
        Display name of the item.
    .PARAMETER Path
        Path of the file behind the item.
    .PARAMETER Command
        Command line of the item.
    .PARAMETER Location
        Where the item was found (registry key, folder, task path).
    .PARAMETER Detail
        Detail text of the item.
    #>
    param([string]$Kind, [string]$Name, [string]$Path = '', [string]$Command = '', [string]$Location = '', [string]$Detail = '')
    if ($Name.Length -gt 2048) { $Name = Limit-PlText -Text $Name -Max 2048 }
    if ($Command.Length -gt $script:PlMaxCommandText) { $Command = Limit-PlText -Text $Command -Max $script:PlMaxCommandText }
    if ($Location.Length -gt 2048) { $Location = Limit-PlText -Text $Location -Max 2048 }
    if ($Detail.Length -gt 8192) { $Detail = Limit-PlText -Text $Detail -Max 8192 }
    return [pscustomobject]@{
        Id         = [guid]::NewGuid().ToString('N')
        Kind       = $Kind
        Collector  = ''
        Name       = $Name
        Path       = $Path
        Command    = $Command
        Location   = $Location
        Detail     = $Detail
        State      = ''
        User       = ''
        ProcessId  = $null
        Origin     = ''
        Publisher  = ''
        Company    = ''
        PathClass  = ''
        Payload    = ''
        Score      = 0
        MinSevRank = 0
        Severity   = 'Info'
        SevRank    = 1
        Reasons    = ''
        ReasonList = [System.Collections.Generic.List[string]]::new()
        Findings   = [System.Collections.Generic.List[string]]::new()
        FindingText = ''
        Related    = ''
        NonDefault = $false
        RunsOther  = $false
        Actions    = @()
        ActionText = ''
        Raw        = $null
    }
}

function Add-PlReason {
    <#
    .SYNOPSIS
        Adds a weighted reason to an inventory item's suspicion score.
    .PARAMETER Item
        The inventory item to update.
    .PARAMETER Weight
        Score points this reason adds.
    .PARAMETER Why
        Reason text.
    #>
    param($Item, [int]$Weight, [string]$Why)
    $Item.Score += $Weight
    if ($Weight -gt 0) { $Item.ReasonList.Add(('{0} [+{1}]' -f $Why, $Weight)) } else { $Item.ReasonList.Add($Why) }
}

function Set-PlInvMinSeverity {
    <#
    .SYNOPSIS
        Raises an inventory item's severity to at least a given level, with a reason.
    .PARAMETER Item
        The inventory item to update.
    .PARAMETER Severity
        Minimum severity.
    .PARAMETER Why
        Reason text.
    #>
    param($Item, [string]$Severity, [string]$Why = '')
    $r = Get-PlSeverityRank $Severity
    if ($r -gt $Item.MinSevRank) { $Item.MinSevRank = $r }
    if ($Why) { $Item.ReasonList.Add($Why) }
}

function Add-PlFinding {
    <#
    .SYNOPSIS
        Tags an inventory item with a check id so that check reports it.
    .PARAMETER Item
        The inventory item to tag.
    .PARAMETER CheckId
        Id of the catalog check this belongs to.
    #>
    param($Item, [string]$CheckId)
    if (-not $Item.Findings.Contains($CheckId)) { $Item.Findings.Add($CheckId) }
}

# The names of the severity ranks of an item (Complete-PlInvItem), built once.
$script:PlSevNames = @{ 5 = 'Critical'; 4 = 'High'; 3 = 'Medium'; 2 = 'Low'; 1 = 'Info' }

function Complete-PlInvItem {
    <#
    .SYNOPSIS
        Finalizes an inventory item's severity from its score.
    .PARAMETER Item
        The inventory item to finalize.
    #>
    param($Item)
    # The rank of a score is worked out once per scan: some 2,400 items share a few dozen scores.
    $ranks = $script:Pl.Cache['ScoreRanks']
    if ($null -eq $ranks) { $ranks = (New-PlMap); $script:Pl.Cache['ScoreRanks'] = $ranks }
    $score = [int]$Item.Score
    if (-not $ranks.ContainsKey($score)) { $ranks[$score] = [Math]::Max(1, [int](Get-PlSeverityRank (Get-PlSeverityFromScore -Score $score))) }
    $band = $ranks[$score]
    $rank = [Math]::Max($band, [int]$Item.MinSevRank)
    $Item.SevRank = $rank
    $Item.Severity = $script:PlSevNames[$rank]
    $Item.Reasons = ($Item.ReasonList -join '; ')
    $Item.FindingText = ($Item.Findings -join ', ')
    # A loop, not ForEach-Object: the same labels, without a pipeline for each of the 2,400 items of a scan (1.26.0).
    $labels = foreach ($a in @($Item.Actions)) { $a.Label }
    $Item.ActionText = ($labels -join ' | ')
    return $Item
}

function Test-PlWindowsPlace {
    <#
    .SYNOPSIS
        Whether a file lies where Windows installs its programs (1.26.4).
    .DESCRIPTION
        The Windows folder without the folders users may write to, Program Files, and Microsoft's folders under
        ProgramData, where Defender keeps its platform. The places are data (windowsPlaces in tools/rules_src.py).
    .PARAMETER Path
        The file path.
    .PARAMETER Class
        Its path class (Get-PlPathClass).
    #>
    param([string]$Path, [string]$Class)
    $rules = $script:Pl.Rules
    if ($null -eq $rules) { $rules = Get-PlRules }
    $wp = $rules.windowsPlaces
    if (@($wp.classes) -contains $Class) { return $true }
    return (Test-PlRegex -Text $Path -Pattern ([string]$wp.re))
}

function Test-PlDefaultWindows {
    <#
    .SYNOPSIS
        Whether a scored inventory item is a program of Windows in its place, and so default Windows (1.26.4).
    .DESCRIPTION
        A program signed as part of Windows anywhere else is a moved or renamed copy (ATT&CK T1036.003). Before
        1.26.4 the signature alone decided: a copy of ping.exe named svchost.exe in ProgramData was default
        Windows, so "Not default Windows only" hid it, and a service or Run value that started it was no finding.
        An item without a path class keeps the answer of its origin. A program of Windows that only starts
        something else (cmd.exe /c with a payload) is not default Windows either (1.32.0, RunsOther, set by
        Measure-PlInvItem): a service or a task in the Microsoft folder that did this was rated High and still
        was no finding of PERS-SERVICES or PERS-TASKS.
    .PARAMETER Item
        The inventory item, after Measure-PlInvItem.
    #>
    param($Item)
    if ([string]$Item.Origin -ne 'Windows' -or [bool](Get-PlField $Item 'RunsOther' $false)) { return $false }
    if (-not [string]$Item.PathClass) { return $true }
    return (Test-PlWindowsPlace -Path ([string]$Item.Path) -Class ([string]$Item.PathClass))
}

function Get-PlPathFacts {
    <#
    .SYNOPSIS
        Returns what scoring needs to know of a file, whatever item names it: signature, folder and their weights
        (1.32.0).
    .DESCRIPTION
        @{ Sig; SigWeight; SigWhy; Stream; Class; Weight; Folder; Moved }. Stream: the path names an alternate data
        stream. Moved: a program of Windows outside the folders Windows installs to (Test-PlWindowsPlace). While the
        inventory runs, the answer for a path is kept (Get-PlInventory): half of the items of a scan are a file met
        before, svchost.exe most of all.
    .PARAMETER Path
        The path, with a folder.
    #>
    param([string]$Path)
    $known = $script:Pl.Cache['InvPathFacts']
    if ($null -ne $known -and $known.ContainsKey($Path)) { return $known[$Path] }
    $rules = Get-PlRules
    $sig = Get-PlSignatureInfo -Path $Path
    $cls = Get-PlPathClass -Path $Path
    $f = @{ Sig = $sig; SigWeight = [int](Get-PlField $rules.sigWeights $sig.Origin 0); SigWhy = ''; Stream = ($Path -match '^[A-Za-z]:[^:]+:'); Class = $cls; Weight = [int](Get-PlPathWeight -Class $cls); Folder = ''; Moved = $false }
    if ($f.SigWeight -gt 0) { $f.SigWhy = Get-PlOriginReason $sig.Origin -Status ([string]$sig.Status) }
    if ($f.Weight -gt 0) { $f.Folder = Get-PlPathClassLabel $cls }
    if ($sig.Origin -eq 'Windows') { $f.Moved = -not (Test-PlWindowsPlace -Path $Path -Class $cls) }
    if ($null -ne $known) { $known[$Path] = $f }
    return $f
}

function Measure-PlInvItem {
    <#
    .SYNOPSIS
        Scores an executable-backed item: signature, path, command line, payload and remote-access matches.
    .DESCRIPTION
        Signature, path, command-line, payload and RMM scoring shared by all executable-backed items. Sets
        RunsOther on a program of Windows that starts something that is not part of Windows (Test-PlDefaultWindows).
    .PARAMETER Item
        The inventory item to score.
    .PARAMETER Persistence
        Whether the item starts automatically, which raises its weight.
    #>
    param($Item, [switch]$Persistence)
    $rules = $script:Pl.Rules
    if ($null -eq $rules) { $rules = Get-PlRules }
    $path = [string]$Item.Path
    $alias = $false
    # Here, not where the program is rated (1.35.0, R-496): a program named without a folder skips that part, and the script it
    # was given in a stream (pwsh.exe -File readme.txt:a.ps1) went unnoticed.
    $ads = $rules.ads
    # A text direction control in a name, a path or a command line (ATT&CK T1036.002): what a grid or Explorer
    # shows then differs from what runs. Scored once, wherever it sits.
    $bidi = $rules.bidi
    if ($null -ne $bidi -and (Test-PlRegex -Text (([string]$Item.Name) + "`n" + $path + "`n" + ([string]$Item.Command)) -Pattern ([string]$bidi.re))) {
        Add-PlReason $Item ([int]$bidi.w) ([string]$bidi.why)
    }
    if ($Persistence -and $path -and -not $path.Contains('\')) {
        $onPath = Find-PlProgramOnPath -Name $path
        $alias = ($onPath -and (Test-PlAppAlias -Path $onPath))
        if ($alias) { $Item.ReasonList.Add('Named without a folder (' + $path + '); the alias of a Store app, ' + $onPath) }
        elseif ($onPath) {
            $Item.ReasonList.Add('Named without a folder (' + $path + '); found through PATH or App Paths')
            $path = $onPath
            $Item.Path = $onPath
        }
    }
    if ($path -and $path.Contains('\')) {
        $pf = Get-PlPathFacts -Path $path
        $Item.Origin = $pf.Sig.Origin
        $Item.Publisher = $pf.Sig.Signer
        $Item.Company = $pf.Sig.Company
        if ($pf.SigWeight -gt 0) { Add-PlReason $Item $pf.SigWeight $pf.SigWhy }
        if ($null -ne $ads -and $pf.Stream) { Add-PlReason $Item ([int]$ads.w) ([string]$ads.why) }
        $Item.PathClass = $pf.Class
        if ($pf.Weight -gt 0) { Add-PlReason $Item $pf.Weight ('Runs from ' + $pf.Folder) }
        if ($pf.Moved) {
            $wp = $rules.windowsPlaces
            Add-PlReason $Item ([int]$wp.w) ([string]$wp.why)
        }
    }
    elseif ($path) {
        $Item.Origin = 'Unknown'; $Item.PathClass = 'Unknown'
        if ($path -match '^(?i)(?:https?|ftp)://') { Add-PlReason $Item 30 'Loaded from an address on the network, not from a file of this PC' }
        elseif ($Persistence -and -not $alias) { Add-PlReason $Item 10 'Program named without a folder; no file of that name in the Windows folders, in PATH or in App Paths' }
    }
    $cmd = [string]$Item.Command
    if ($cmd) {
        $hits = @(Get-PlArgHits -Command $cmd)
        foreach ($h in $hits) { Add-PlReason $Item ([int]$h.w) ([string]$h.why) }
        $exeName = ''
        if ($path) { $exeName = (Get-PlLeafName -Path $path).ToLowerInvariant() }
        $isLol = (@($rules.lolbins) -contains $exeName)
        if ($isLol -or @($rules.openers) -contains $exeName) {
            $slow = [int]$script:Pl.RegexTimeouts
            $payload = Get-PlPayloadPath -Command $cmd -Program $exeName
            $own = $true
            if ([int]$script:Pl.RegexTimeouts -gt $slow) { Add-PlReason $Item 35 'Command text built so that pattern matching takes very long; what it runs was not worked out' }
            if ($payload) {
                $Item.Payload = $payload
                $pc = Get-PlPathClass -Path $payload
                $pw2 = Get-PlPathWeight -Class $pc
                if ($pw2 -gt 0) { Add-PlReason $Item $pw2 ('Payload in ' + (Get-PlPathClassLabel $pc) + ': ' + $payload) }
                $own = (@('System', 'Windows') -contains $pc)
                if ($payload -match '(?i)\.(?:dll|exe|com|pif|cpl|ocx|scr|sys)$' -or $script:PlDllLoaders -contains $exeName) {
                    $ps = Get-PlSignatureInfo -Path $payload
                    $w3 = [int](Get-PlField $rules.sigWeights $ps.Origin 0)
                    if ($w3 -gt 0) { Add-PlReason $Item $w3 ('Payload: ' + (Get-PlOriginReason $ps.Origin -Status ([string]$ps.Status))) }
                    if (@('Unsigned', 'Untrusted', 'Invalid', 'ThirdParty', 'ThirdParty-WHQL') -contains [string]$ps.Origin) { $own = $false }
                }
                if ($null -ne $ads -and $payload -match '^[A-Za-z]:[^:]+:') { Add-PlReason $Item ([int]$ads.w) ('Payload: ' + [string]$ads.why) }
            }
            # Windows runs scripts of its own with a hidden window and a bypass (UninstallSMB1ClientTask), and only
            # with those two; any other hit, or those with no file of Windows behind them, is not its doing.
            $odd = @($hits | Where-Object { -not [bool](Get-PlField $_ 'stock' $false) })
            if (-not $own -or $odd.Count -gt 0 -or ($hits.Count -gt 0 -and -not $payload)) { $Item.RunsOther = $true }
            if ($Persistence -and $isLol) {
                Add-PlReason $Item 10 ('Persistence entry launches ' + $exeName)
                if ($hits.Count -gt 0) { Add-PlReason $Item 15 'Suspicious arguments in a persistence entry' }
            }
        }
    }
    $rmm = Get-PlRmmMatch -Text (@($Item.Name, $path, $Item.Publisher, $Item.Company) -join ' ')
    if ($null -ne $rmm) {
        $label = 'Remote access tool'
        if ([string]$rmm.cat -eq 'tunnel') { $label = 'Tunnel / overlay network tool' }
        Set-PlInvMinSeverity $Item 'Medium' ('{0}: {1}' -f $label, $rmm.name)
        Add-PlFinding $Item 'RA-RMM'
    }
}

function Test-PlStockUserProgram {
    <#
    .SYNOPSIS
        Returns $true when the only thing counted against an item is that a Microsoft-signed program lies in
        the user's own AppData folder.
    .DESCRIPTION
        That is how software installed for one user is laid out, and how Windows 10 and 11 set up OneDrive for
        a new user (its Run entry and its update task). Where the program lies stays on the item as a reason;
        it does not flag the item by itself. Anything else counted against it (a script host, arguments that
        score, a second reason) keeps it flagged.
    .PARAMETER Item
        The scored inventory item.
    #>
    param($Item)
    if ([string]$Item.PathClass -ne 'UserAppData') { return $false }
    if (@('Windows', 'Microsoft') -notcontains [string]$Item.Origin) { return $false }
    return ([int]$Item.Score -eq (Get-PlPathWeight -Class 'UserAppData'))
}

function New-PlRegAction {
    <#
    .SYNOPSIS
        Creates an inventory action that sets or removes one registry value.
    .PARAMETER Label
        Label of the action in the inventory action list.
    .PARAMETER Path
        Registry key path.
    .PARAMETER Name
        Registry value name.
    .PARAMETER Type
        Registry value type name.
    .PARAMETER Desired
        The state to apply: Exists plus the fields of the target kind (Data, Start, Enabled and so on).
    .PARAMETER CheckId
        Id of the catalog check this belongs to.
    .PARAMETER Title
        Title shown in the review dialog.
    .PARAMETER Note
        Review note shown next to the change.
    #>
    param([string]$Label, [string]$Path, [string]$Name, [string]$Type, $Desired, [string]$CheckId, [string]$Title, [string]$Note = '')
    $t = [pscustomobject]@{ kind = 'Registry'; path = $Path; name = $Name; type = $Type }
    return [pscustomobject]@{ Label = $Label; Target = $t; Desired = $Desired; CheckId = $CheckId; Title = $Title; Note = $Note }
}

function New-PlRemoveValueAction {
    <#
    .SYNOPSIS
        Creates an inventory action that removes one registry value (an autostart entry, for example).
    .PARAMETER Path
        Registry key path.
    .PARAMETER Name
        Registry value name.
    .PARAMETER Type
        Registry value type of the value removed.
    .PARAMETER CheckId
        Id of the catalog check this belongs to.
    .PARAMETER Title
        Title shown in the review dialog.
    #>
    param([string]$Path, [string]$Name, [string]$Type, [string]$CheckId, [string]$Title)
    return (New-PlRegAction -Label 'Remove value' -Path $Path -Name $Name -Type $Type -Desired ([pscustomobject]@{ Exists = $false; Type = $null; Data = $null }) -CheckId $CheckId -Title $Title -Note 'The current value is saved in the journal and can be restored.')
}

function New-PlEndProcessAction {
    <#
    .SYNOPSIS
        Creates the inventory action that ends one running process, or $null when Palisade does not end it.
    .DESCRIPTION
        The target names the process by its id and its start time (Get-PlProcessTarget), so the action cannot
        reach a process that got the same id later. Why holds the reason when there is no action.
    .PARAMETER Row
        The process as Windows reports it (Win32_Process).
    .PARAMETER SelfIds
        Palisade's own process id first, then those it was started from (Get-PlSelfProcessIds).
    .PARAMETER CheckId
        Id of the catalog check this belongs to.
    #>
    param($Row, [int[]]$SelfIds = @(), [string]$CheckId = '')
    $id = [int](Get-PlField $Row 'ProcessId' 0)
    $name = [string](Get-PlField $Row 'Name' '')
    $why = Get-PlProcessRefusal -ProcessId $id -Name $name -Path ([string](Get-PlField $Row 'ExecutablePath' '')) -ParentId ([int](Get-PlField $Row 'ParentProcessId' 0)) -SelfIds $SelfIds
    $target = $null
    if (-not $why) {
        $target = Get-PlProcessTarget -Row $Row
        if ($null -eq $target) { $why = 'Windows does not report when it started, so Palisade could not tell it from a later process with the same id.' }
    }
    if ($why) { return [pscustomobject]@{ Action = $null; Why = $why } }
    $act = [pscustomobject]@{
        Label = 'End process'; Target = $target; Desired = [pscustomobject]@{ Exists = $true; State = 'Ended' }; CheckId = $CheckId
        Title = ('End the process {0} (PID {1})' -f $name, $id); Note = 'The journal entry keeps its command line, its program file and its parent'
    }
    return [pscustomobject]@{ Action = $act; Why = '' }
}

function New-PlRemovalAction {
    <#
    .SYNOPSIS
        Creates an inventory action that takes one thing away: a WMI subscription, a file share or a file in a
        Startup folder.
    .PARAMETER Label
        Label of the action in the inventory action list.
    .PARAMETER Target
        The target definition: its kind plus the location fields of that kind.
    .PARAMETER CheckId
        Id of the catalog check this belongs to.
    .PARAMETER Title
        Title shown in the review dialog.
    .PARAMETER Note
        Review note shown next to the change.
    #>
    param([string]$Label, $Target, [string]$CheckId, [string]$Title, [string]$Note = '')
    return [pscustomobject]@{ Label = $Label; Target = $Target; Desired = [pscustomobject]@{ Exists = $true; State = 'Absent' }; CheckId = $CheckId; Title = $Title; Note = $Note }
}
#endregion

#region ---- Collectors
function Get-PlOwnToolIds {
    <#
    .SYNOPSIS
        Returns the ids of the tools this scan started and that still run, and of the hosts Windows starts for them.
    .DESCRIPTION
        Since 1.32.0 the inventory is read while dism.exe still lists the Windows features, so the scan would list its
        own dism.exe, and the DismHost.exe that does the work for it: from System32\Dism on Windows 11 and Windows
        Server 2025, and a copy in a Temp folder, which DISM also uses, would be rated Medium. A tool is known by the
        process Palisade started, whose id no other process gets while that is held. Of its children only conhost.exe
        and DismHost.exe count, started after it and signed as part of Windows; any other one is listed.
    .PARAMETER Procs
        The processes as Windows reports them (Win32_Process).
    #>
    param([object[]]$Procs)
    $runs = [System.Collections.Generic.List[object]]::new()
    foreach ($k in @('DismRun:Features', 'DismRun:Capabilities')) { if ($null -ne $script:Pl.Cache[$k]) { $runs.Add($script:Pl.Cache[$k]) } }
    $ahead = $script:Pl.Cache['Ahead']
    if ($null -ne $ahead) { foreach ($r in @($ahead.Values)) { $runs.Add($r) } }
    $own = (New-PlMap)
    foreach ($r in $runs) {
        $p = $r.Process
        if ($null -eq $p) { continue }
        # Without its start time no child of it is told from one that was there before.
        $t = [datetime]::MaxValue
        try { $t = [datetime]$p.StartTime } catch { $t = [datetime]::MaxValue }
        try { $own[[int]$p.Id] = $t } catch { continue }
    }
    $ids = (New-PlMap)
    if ($own.Count -eq 0) { return $ids }
    foreach ($k in $own.Keys) { $ids[$k] = $true }
    foreach ($q in $Procs) {
        $up = [int]$q.ParentProcessId
        if (-not $own.ContainsKey($up) -or @('conhost.exe', 'dismhost.exe') -notcontains [string]$q.Name) { continue }
        if ($null -eq $q.CreationDate -or [datetime]$q.CreationDate -lt $own[$up]) { continue }
        if ($q.ExecutablePath -and (Get-PlSignatureInfo -Path ([string]$q.ExecutablePath)).Origin -eq 'Windows') { $ids[[int]$q.ProcessId] = $true }
    }
    return $ids
}

function Get-PlInvProcesses {
    <#
    .SYNOPSIS
        Lists running processes with their owners and signatures.
    #>
    $owners = (New-PlMap)
    $procs = @(Get-CimInstance -ClassName Win32_Process -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)
    if ($script:Pl.IsAdmin) {
        # -IncludeUserName opens each process with full access (Process.Handle). On lsass.exe that is what the
        # attack surface reduction rule "Block credential stealing from LSASS" blocks and logs (event 1121), so
        # the real LSASS is not opened: it runs as SYSTEM.
        $lsa = Join-Path ([Environment]::SystemDirectory) 'lsass.exe'
        $lsaIds = (New-PlMap)
        foreach ($q in $procs) {
            $qp = [string]$q.ExecutablePath
            if ([string]::Equals($qp, $lsa, [StringComparison]::OrdinalIgnoreCase) -or ((-not $qp) -and [string]::Equals([string]$q.Name, 'lsass.exe', [StringComparison]::OrdinalIgnoreCase))) { $lsaIds[[int]$q.ProcessId] = $true }
        }
        try {
            $ids = @(Get-Process -ErrorAction Stop | Where-Object { ($_.Id -gt 4) -and -not $lsaIds.ContainsKey([int]$_.Id) } | ForEach-Object { [int]$_.Id })
            if ($ids.Count -gt 0) { foreach ($p in @(Get-Process -Id $ids -IncludeUserName -ErrorAction SilentlyContinue)) { $owners[[int]$p.Id] = [string]$p.UserName } }
        } catch { }
        $system = ''
        try { $system = ([System.Security.Principal.SecurityIdentifier]'S-1-5-18').Translate([System.Security.Principal.NTAccount]).Value } catch { $system = '' }
        if ($system) { foreach ($k in @($lsaIds.Keys)) { $owners[[int]$k] = $system } }
    }
    Invoke-PlSignaturePrefetch -Area 'Processes' -Paths @($procs | ForEach-Object { [string]$_.ExecutablePath })
    $byPid = (New-PlMap)
    foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }
    $script:Pl.Cache['ProcByPid'] = $byPid
    $selfIds = @(Get-PlSelfProcessIds)
    $ownTools = Get-PlOwnToolIds -Procs $procs
    $officeRe = '^(?i)(?:winword|excel|powerpnt|outlook|onenote|mspub|msaccess|visio)\.exe$'
    $shellRe = '^(?i)(?:cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|msbuild|installutil|curl)\.exe$'
    $i = 0
    foreach ($p in $procs) {
        $i++
        $procId = [int]$p.ProcessId
        if ($procId -le 4 -or $ownTools.ContainsKey($procId)) { continue }
        if (($i % 40) -eq 0) { Send-PlMessage -Type 'Progress' -Data @{ Text = ('Processes: {0} of {1}' -f $i, $procs.Count) } }
        $path = [string]$p.ExecutablePath
        $it = New-PlInvItem -Kind 'Process' -Name ([string]$p.Name) -Path $path -Command ([string]$p.CommandLine) -Location ('PID ' + $procId)
        $it.ProcessId = $procId
        if ($owners.ContainsKey($procId)) { $it.User = $owners[$procId] }
        $parent = $byPid[[int]$p.ParentProcessId]
        # Windows gives the number of a process that ended to a new one: a parent that started later is not the parent.
        if ($null -ne $parent -and $null -ne $parent.CreationDate -and $null -ne $p.CreationDate -and [datetime]$parent.CreationDate -gt [datetime]$p.CreationDate) { $parent = $null }
        $pname = ''
        if ($null -ne $parent) { $pname = [string]$parent.Name }
        $it.Detail = ('Parent: {0} (PID {1}); started {2}' -f $pname, $p.ParentProcessId, $p.CreationDate)
        $it.State = 'Running'
        Measure-PlInvItem -Item $it
        if ($path -and $it.Origin -eq 'Missing') { Add-PlReason $it 20 'Running image was deleted from disk' }
        if ($pname -match $officeRe -and $it.Name -match $shellRe) { Add-PlReason $it 40 ('Office application ' + $pname + ' started ' + $it.Name) }
        Test-PlMasquerade -Item $it -Row $p -Parent $parent
        $it.NonDefault = -not (Test-PlDefaultWindows -Item $it)
        $end = New-PlEndProcessAction -Row $p -SelfIds $selfIds
        if ($null -ne $end.Action) { $it.Actions = @($end.Action) }
        else { $it.Detail += '. Palisade does not end it: ' + $end.Why }
        [void](Complete-PlInvItem $it)
        $it
    }
}

# Programs that run many unrelated things: service and COM hosts, script and command interpreters, the shell. A
# process of one of them is linked to a scheduled task or startup entry only when the whole command line matches,
# never by its program file alone (Add-PlStarterActions), or every rundll32.exe would be offered every Run value
# that uses rundll32.exe.
$script:PlSharedHostRe = '^(?i)(?:svchost|dllhost|rundll32|regsvr32|conhost|taskhostw|taskhost|sihost|explorer|runtimebroker|backgroundtaskhost|wmiprvse|msiexec|cmd|powershell|pwsh|powershell_ise|wscript|cscript|mshta|java|javaw|python|pythonw|py|node|wsl|bash)\.exe$'

function ConvertTo-PlCommandKey {
    <#
    .SYNOPSIS
        Returns a command line in the form two spellings of the same command share, to compare them.
    .DESCRIPTION
        Pure. %VARIABLES% are expanded, double quotes dropped, each run of white space made one space, and the
        letters lowered. An empty command gives ''.
    .PARAMETER Command
        The command line.
    #>
    param([string]$Command)
    if (-not $Command) { return '' }
    $t = ([string](Expand-PlEnv $Command)).Replace('"', '')
    return ([regex]::Replace($t, '\s+', ' ').Trim()).ToLowerInvariant()
}

function Add-PlStarterActions {
    <#
    .SYNOPSIS
        Gives each running process the actions of what starts it, so that it can be disabled or enabled from the
        process row as well as from its own row.
    .DESCRIPTION
        Pure: it reads the items and sets only the Actions of the Process items. What starts a process is a
        service that runs in it (the same process id), or a scheduled task or startup entry (a Run value, a file
        in a Startup folder) whose program is the program of the process. For a shared program such as
        svchost.exe or powershell.exe ($script:PlSharedHostRe) a task or entry counts only when its whole command
        line is the one the process runs (ConvertTo-PlCommandKey).
        Each action is a copy of the one on the row of that service, task or entry, with the same target and
        desired state, so it is planned, reviewed, applied and journaled exactly as from that row; its label
        names what it changes ('Stop and disable service: Spooler'), its note says how that starts the process,
        and Starter marks it. Disabling what starts a process does not end the copy that runs now: End process
        does that. Actions an earlier call added are replaced, so it runs again after a part of the inventory
        was read again, and a process whose service is now disabled is offered to enable it.
    .PARAMETER Items
        Inventory items: the whole list of the Running & persistence tab.
    #>
    param([object[]]$Items)
    # Runs on the window's thread after every scan, over the whole list: foreach statements, not pipelines.
    $procs = [System.Collections.Generic.List[object]]::new()
    $starters = [System.Collections.Generic.List[object]]::new()
    foreach ($i in @($Items)) {
        if ($null -eq $i) { continue }
        $kind = [string]$i.Kind
        if ($kind -eq 'Process') { $procs.Add($i) }
        elseif ($kind -eq 'Service' -or $kind -eq 'Task' -or $kind -eq 'Autorun') { $starters.Add($i) }
    }
    if ($procs.Count -eq 0) { return }
    $byPid = (New-PlMap); $byPath = (New-PlMap); $byCmd = (New-PlMap)
    $add = { param($map, [string]$key, $item) if (-not $map.ContainsKey($key)) { $map[$key] = [System.Collections.Generic.List[object]]::new() }; $map[$key].Add($item) }
    foreach ($i in $starters) {
        $kind = [string]$i.Kind
        $has = $false
        foreach ($a in @($i.Actions)) { if ($null -ne $a) { $has = $true; break } }
        if (-not $has) { continue }
        if ($kind -eq 'Service') {
            $sid = [int](Get-PlField $i 'ProcessId' 0)
            if ($sid -gt 0) { & $add $byPid ([string]$sid) $i }
        }
        elseif ($kind -eq 'Task' -or $kind -eq 'Autorun') {
            if ([string]$i.Path) { & $add $byPath ([string]$i.Path) $i }
            $ck = ConvertTo-PlCommandKey -Command ([string]$i.Command)
            if ($ck) { & $add $byCmd $ck $i }
        }
    }
    foreach ($p in $procs) {
        $own = [System.Collections.Generic.List[object]]::new()
        foreach ($a in @($p.Actions)) { if ($null -ne $a -and -not [bool](Get-PlField $a 'Starter' $false)) { $own.Add($a) } }
        $from = [System.Collections.Generic.List[object]]::new()
        $procId = [string][int](Get-PlField $p 'ProcessId' 0)
        if ($byPid.ContainsKey($procId)) { $from.AddRange($byPid[$procId]) }
        $path = [string]$p.Path
        if ($path -and (Get-PlLeafName -Path $path) -notmatch $script:PlSharedHostRe -and $byPath.ContainsKey($path)) { $from.AddRange($byPath[$path]) }
        $ck = ConvertTo-PlCommandKey -Command ([string]$p.Command)
        if ($ck -and $byCmd.ContainsKey($ck)) { $from.AddRange($byCmd[$ck]) }
        $acts = [System.Collections.Generic.List[object]]::new()
        $seen = New-Object System.Collections.Generic.HashSet[string]
        foreach ($src in $from) {
            if (-not $seen.Add([string]$src.Id)) { continue }
            foreach ($a in @($src.Actions)) {
                if ($null -eq $a) { continue }
                if ([string]$src.Kind -eq 'Service') {
                    $name = [string](Get-PlField (Get-PlField $a 'Target') 'name' $src.Name)
                    $how = 'The service {0} runs in this process.' -f $name
                }
                elseif ([string]$src.Kind -eq 'Task') { $name = [string]$src.Name; $how = 'The scheduled task {0} starts this program.' -f $name }
                else { $name = [string]$src.Name; $how = 'The startup entry {0} in {1} starts this program.' -f $name, [string]$src.Location }
                # Properties set directly: Add-Member costs about a millisecond each, and there are hundreds of copies.
                $copy = $a.PSObject.Copy()
                foreach ($f in @(@('Label', ([string]$a.Label + ': ' + $name)), @('Note', (($how + ' ' + [string](Get-PlField $a 'Note' '')).Trim())), @('Starter', $true))) {
                    $prop = $copy.PSObject.Properties[[string]$f[0]]
                    if ($null -ne $prop) { $prop.Value = $f[1] }
                    else { $copy.PSObject.Properties.Add((New-Object System.Management.Automation.PSNoteProperty([string]$f[0], $f[1]))) }
                }
                $acts.Add($copy)
            }
        }
        $own.AddRange($acts)
        $p.Actions = $own.ToArray()
        # The details window lists the actions from this text, which Complete-PlInvItem wrote before these were added.
        $names = foreach ($a in $p.Actions) { [string]$a.Label }
        $p.ActionText = (@($names) -join ' | ')
    }
}

function Get-PlServiceDll {
    <#
    .SYNOPSIS
        Returns the ServiceDll of an svchost service.
    .DESCRIPTION
        The copy of a per-user service that Windows makes for each signed-in user (CDPUserSvc_532aa, bit 0x80 of the
        type) has no Parameters key: the service host reads the DLL from the service it was made from. Until 1.34.0
        the copy was judged by the service host alone, so another DLL there was no finding.
    .PARAMETER Name
        Service name.
    #>
    param([string]$Name)
    foreach ($k in @("HKLM\SYSTEM\CurrentControlSet\Services\$Name\Parameters", "HKLM\SYSTEM\CurrentControlSet\Services\$Name")) {
        $v = Get-PlRegValue -Path $k -Name 'ServiceDll'
        if ($v) { return (Expand-PlEnv ([string]$v)) }
    }
    if ($Name -match '^(.+)_[0-9a-fA-F]{4,8}$') {
        $of = $Matches[1]
        $type = Get-PlRegValue -Path "HKLM\SYSTEM\CurrentControlSet\Services\$Name" -Name 'Type'
        if ($type -is [int] -and ($type -band 0x80) -ne 0) { return (Get-PlServiceDll -Name $of) }
    }
    return ''
}

function Get-PlServiceAccountNames {
    <#
    .SYNOPSIS
        Returns what this Windows calls LocalSystem, Local Service and Network Service: with and without the
        authority in front, in its own language.
    #>
    if ($null -eq $script:PlServiceAccountNames) {
        $names = [System.Collections.Generic.List[string]]::new()
        foreach ($sid in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')) {
            try {
                $account = [string](New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value
                $names.Add($account)
                $names.Add(($account -split '\\')[-1])
            }
            catch { Write-PlLog ('The name of {0} could not be read: {1}' -f $sid, $_.Exception.Message) }
        }
        $script:PlServiceAccountNames = $names.ToArray()
    }
    return $script:PlServiceAccountNames
}

function Test-PlPrivilegedAccount {
    <#
    .SYNOPSIS
        Returns $true for accounts that run with high privileges (LocalSystem and similar).
    .DESCRIPTION
        Services name them in English. The task cmdlets translate the account to the language of Windows, so on a
        German one the tasks of "LOKALER DIENST" were passed over (1.34.0).
    .PARAMETER Account
        Account name the service or task runs as.
    #>
    param([string]$Account)
    $a = ([string]$Account).Trim()
    if (-not $a) { return $true }
    if ($a -match '^(?i)(?:LocalSystem|NT AUTHORITY\\SYSTEM|SYSTEM|S-1-5-18|NT AUTHORITY\\LocalService|NT AUTHORITY\\NetworkService|LOCAL SERVICE|NETWORK SERVICE|S-1-5-19|S-1-5-20)$') { return $true }
    return (Test-PlExactIn -Text $a -List @(Get-PlServiceAccountNames) -IgnoreCase)
}

function Add-PlWritableChecks {
    <#
    .SYNOPSIS
        Flags executables run by privileged services or tasks that standard users can modify.
    .DESCRIPTION
        Binary / folder writability for executables run by privileged services and tasks.
    .PARAMETER Item
        The inventory item to update.
    .PARAMETER Exe
        Path of the executable to check.
    .PARAMETER CheckId
        Id of the catalog check this belongs to.
    .PARAMETER What
        Short description of the item for the finding text.
    .PARAMETER Noun
        What the file is, in the finding text: binary, or file for a DLL named in What (1.25.0).
    #>
    param($Item, [string]$Exe, [string]$CheckId, [string]$What, [string]$Noun = 'binary')
    if (-not $Exe -or -not $Exe.Contains('\') -or -not (Test-PlPathChars -Path $Exe)) { return }
    $cls = Get-PlPathClass -Path $Exe
    if ($cls -eq 'System') { return }
    if (Test-PlOnDisk -Path $Exe) {
        if (Test-PlUserWritable -Path $Exe -CheckIds @($CheckId)) {
            Set-PlInvMinSeverity $Item 'High' ($What + ' ' + $Noun + ' is writable by standard users (privilege escalation)')
            Add-PlFinding $Item $CheckId
            return
        }
    }
    $dir = Split-Path -Path $Exe -Parent
    if ($dir -and (Test-PlOnDisk -Path $dir -Container) -and (Test-PlUserWritable -Path $dir -Directory -CheckIds @($CheckId))) {
        $sev = 'Medium'
        if (-not (Test-PlOnDisk -Path $Exe)) { $sev = 'High' }
        Set-PlInvMinSeverity $Item $sev ($What + ' folder is writable by standard users (binary replacement / DLL planting): ' + $dir)
        Add-PlFinding $Item $CheckId
    }
    elseif ($dir -and -not (Test-PlOnDisk -Path $dir -Container) -and -not (Test-PlOnDisk -Path $Exe) -and -not (Test-PlNetworkPath -Path $dir)) {
        # A folder that is gone and that anyone can make again, with a program of the right name in it (1.34.0).
        # Without -Directory the test counts the right to create folders too.
        $up = Get-PlNearestFolder -Path $dir
        if ($up -and (Test-PlUserWritable -Path $up -CheckIds @($CheckId))) {
            Set-PlInvMinSeverity $Item 'High' ($What + ' folder does not exist, and standard users can create it in ' + $up + ' with a program of their own: ' + $dir)
            Add-PlFinding $Item $CheckId
        }
    }
}

function Test-PlServiceAclChecked {
    <#
    .SYNOPSIS
        Returns $true when PRIV-SVCACL checks the files of a service: it is not disabled and runs as a
        privileged account.
    .PARAMETER Service
        A row of the service table (Get-PlServiceTable).
    #>
    param($Service)
    return ([string]$Service.StartMode -ne 'Disabled' -and (Test-PlPrivilegedAccount -Account ([string]$Service.StartName)))
}

function Get-PlServiceDllFor {
    <#
    .SYNOPSIS
        Returns the checks the DLL of a hosted service is read for: those that judge what the service runs.
    .DESCRIPTION
        PERS-SERVICES and RA-RMM rate the DLL (1.24.2), and PRIV-SVCACL checks it when it checks the service
        at all (1.25.0).
    .PARAMETER Service
        A row of the service table (Get-PlServiceTable).
    #>
    param($Service)
    $ids = @('PERS-SERVICES', 'RA-RMM')
    if (Test-PlServiceAclChecked -Service $Service) { $ids += 'PRIV-SVCACL' }
    return $ids
}

function Test-PlServiceHostImage {
    <#
    .SYNOPSIS
        Returns $true when a program file is the Windows service host: svchost.exe directly in System32 or
        SysWOW64 of this Windows.
    .DESCRIPTION
        Only that file loads a service from the ServiceDll value. A program of the same name anywhere else is a
        program of its own, however its service is registered, and is rated as one.
    .PARAMETER Path
        Program file of the service, as Get-PlExecutablePath returns it.
    #>
    param([string]$Path)
    $p = ([string]$Path).Trim().ToLowerInvariant()
    if (-not $p) { return $false }
    $root = ([string]$env:SystemRoot).TrimEnd('\').ToLowerInvariant()
    if (-not $root) { $root = 'c:\windows' }
    return (Test-PlExactIn -Text $p -List @(($root + '\system32\svchost.exe'), ($root + '\syswow64\svchost.exe')))
}

function Get-PlInvServices {
    <#
    .SYNOPSIS
        Lists services with scoring, signatures and disable actions.
    #>
    $svc = @((Get-PlServiceTable).Values)
    # The DLL of a hosted service is read for the checks that judge what the service runs (Get-PlServiceDllFor):
    # a Parameters key that denies reading leaves those unanswered, not PRIV-UNQUOTED, which reads the image path.
    Invoke-PlSignaturePrefetch -Area 'Services' -Paths @(foreach ($s in $svc) {
            $e = Resolve-PlBarePath (Get-PlExecutablePath -Command ([string]$s.PathName))
            if (Test-PlServiceHostImage -Path $e) { Invoke-PlReadFor -CheckIds (Get-PlServiceDllFor -Service $s) -Body { Get-PlServiceDll -Name ([string]$s.Name) } } else { $e }
        })
    $i = 0
    foreach ($s in $svc) {
        $i++
        if (($i % 40) -eq 0) { Send-PlMessage -Type 'Progress' -Data @{ Text = ('Services: {0} of {1}' -f $i, $svc.Count) } }
        $name = [string]$s.Name
        $image = [string]$s.PathName
        $exe = Resolve-PlBarePath (Get-PlExecutablePath -Command $image)
        $path = $exe
        $hosted = ''
        # The DLL is what runs only inside the real service host. A program that merely has its name is rated
        # itself: with the name alone deciding, a ServiceDll value pointing at any Windows DLL would have made a
        # program in another folder read as a Windows component.
        $lookalike = $false
        if (Test-PlServiceHostImage -Path $exe) {
            $dll = Invoke-PlReadFor -CheckIds (Get-PlServiceDllFor -Service $s) -Body { Get-PlServiceDll -Name $name }
            if ($dll) { $path = $dll; $hosted = ' (svchost-hosted ' + $dll + ')' }
        }
        elseif ([string]::Equals((Get-PlLeafName -Path $exe), 'svchost.exe', [StringComparison]::OrdinalIgnoreCase)) { $lookalike = $true }
        if (-not $image) { Add-PlInvError -CheckIds @('PERS-SERVICES', 'PRIV-SVCACL', 'PRIV-UNQUOTED') -Message ('Windows does not say which program the service {0} runs.' -f $name) }
        $it = New-PlInvItem -Kind 'Service' -Name ('{0} ({1})' -f $s.DisplayName, $name) -Path $path -Command $image -Location ('HKLM\SYSTEM\CurrentControlSet\Services\' + $name)
        $it.State = ('{0} / {1}' -f (ConvertTo-PlStartType -Service $s), $s.State)
        $it.User = [string]$s.StartName
        $it.Detail = 'Image: ' + $image + $hosted
        if ($s.ProcessId) { $it.ProcessId = [int]$s.ProcessId }
        Measure-PlInvItem -Item $it -Persistence
        if ($lookalike) { Add-PlReason $it 40 'Service program is called svchost.exe but is not the Windows service host' }
        $active = ([string]$s.StartMode -ne 'Disabled')
        if ($active -and (Test-PlUnquotedPath -ImagePath $image)) {
            $parts = $exe.Split('\')
            $writable = ''
            for ($k = 1; $k -lt $parts.Count; $k++) {
                $prefix = ($parts[0..($k - 1)] -join '\') + '\'
                if ($parts[$k].Contains(' ') -and (Test-PlOnDisk -Path $prefix -Container) -and (Test-PlUserWritable -Path $prefix -Directory -CheckIds @('PRIV-UNQUOTED'))) { $writable = $prefix; break }
            }
            if ($writable) { Set-PlInvMinSeverity $it 'High' ('Unquoted service path; standard users can write to ' + $writable) }
            else { Set-PlInvMinSeverity $it 'Low' 'Unquoted service path containing spaces' }
            Add-PlFinding $it 'PRIV-UNQUOTED'
        }
        if (Test-PlServiceAclChecked -Service $s) {
            Add-PlWritableChecks -Item $it -Exe $exe -CheckId 'PRIV-SVCACL' -What 'Service'
            # The service host runs the DLL of a hosted service as the service account (1.25.0): before, only the
            # service host was checked, which is part of Windows, so a DLL standard users can change was missed.
            if ($path -ne $exe) { Add-PlWritableChecks -Item $it -Exe $path -CheckId 'PRIV-SVCACL' -What 'Service DLL' -Noun 'file' }
        }
        if ($it.Origin -eq 'Missing' -and $active) { $it.ReasonList.Add('Service binary is missing') }
        $it.NonDefault = -not (Test-PlDefaultWindows -Item $it)
        if ($it.NonDefault -and $it.Score -ge 15) { Add-PlFinding $it 'PERS-SERVICES' }
        $note = ''
        if (-not $it.NonDefault) { $note = 'This is a Windows component; disabling it can break features.' }
        $acts = [System.Collections.Generic.List[object]]::new()
        $t = [pscustomobject]@{ kind = 'Service'; name = $name }
        if ([string]$s.StartMode -ne 'Disabled') {
            $acts.Add([pscustomobject]@{ Label = 'Stop and disable service'; Target = $t; Desired = [pscustomobject]@{ Exists = $true; Start = 'Disabled'; Status = 'Stopped' }; CheckId = 'PERS-SERVICES'; Title = 'Disable service ' + $name; Note = $note })
        }
        if ([string]$s.StartMode -eq 'Auto') {
            $acts.Add([pscustomobject]@{ Label = 'Set service to Manual'; Target = $t; Desired = [pscustomobject]@{ Exists = $true; Start = 'Manual'; Status = $null }; CheckId = 'PERS-SERVICES'; Title = 'Set service ' + $name + ' to Manual'; Note = $note })
        }
        if ([string]$s.StartMode -eq 'Disabled') {
            # A listed item can be changed in both directions. Enabling is reviewed as lowering protection, in the
            # words Get-PlWeakeningNote uses for a restore that does the same. Manual: nothing starts now.
            $acts.Add([pscustomobject]@{ Label = 'Enable service (Manual start)'; Target = $t; Desired = [pscustomobject]@{ Exists = $true; Start = 'Manual'; Status = $null }; CheckId = 'PERS-SERVICES'; Title = 'Enable service ' + $name + ' (Manual start)'; Note = 'LOWERS PROTECTION: Re-enables a service that was disabled.' })
        }
        $it.Actions = $acts.ToArray()
        [void](Complete-PlInvItem $it)
        $it
    }
    # A service installed after the service table was read is in the registry and not in the table, and the
    # service manager shows it: before 1.28.1 it was taken for a service its permissions hide, High. Listed by
    # Win32_Service now, it was installed during the scan, and the next scan judges it as any other.
    $late = [System.Collections.Generic.List[string]]::new()
    foreach ($u in @(Get-PlUnlistedServices -Known (Get-PlServiceTable))) {
        $scm = Get-PlServiceManagerState -Name $u.Name
        if ($scm -eq 'Shown' -and (Test-PlServiceListedNow -Name $u.Name)) {
            $late.Add($u.Name)
            continue
        }
        $exe = Resolve-PlBarePath (Get-PlExecutablePath -Command $u.Image)
        $path = $exe
        $kept = $false
        if (Test-PlServiceHostImage -Path $exe) {
            $unread = [int]$script:Pl.RegUnreadCount
            $dll = Invoke-PlReadFor -CheckIds @('PERS-SERVICES', 'RA-RMM') -Body { Get-PlServiceDll -Name $u.Name }
            if ($dll) { $path = $dll }
            # Without elevation only: an administrator who may not read the key either has a reason to look at it.
            elseif (-not $script:Pl.IsAdmin -and [int]$script:Pl.RegUnreadCount -gt $unread) { $kept = $true }
        }
        $it = New-PlInvItem -Kind 'Service' -Name ($u.Name + ' (not listed by the service manager)') -Path $path -Command $u.Image -Location $u.Key
        $it.State = ('{0} / not listed' -f $u.Start)
        Measure-PlInvItem -Item $it -Persistence
        if ($scm -in @('Known', 'Shown') -and $path -ne $exe -and $it.Origin -eq 'Windows' -and [int]$it.Score -lt 15) {
            # Windows 11 24H2 ships services, such as ZTHELPER, whose security descriptor keeps them from accounts
            # that are not administrators: the service manager knows them, and the service host runs a DLL that
            # is part of Windows. Only that: a hidden service whose program is a Windows program (cmd.exe /c with
            # a payload) or that scored for anything else stays High.
            $it.Detail = ('Image: {0}. The service manager knows this service but does not show it to this account: its security descriptor keeps it from accounts that are not administrators (sc.exe sdshow {1} shows it to an administrator). Its program is part of Windows.' -f $u.Image, $u.Name)
            $it.ReasonList.Add('A Windows service that its own permissions keep from this account')
            $it.NonDefault = $false
        }
        elseif ($kept -and $scm -in @('Known', 'Shown') -and [int]$it.Score -lt 15) {
            # Windows 11 26H2 also keeps the Parameters key of ZTHELPER from a standard user, so the DLL that would
            # tell it from a service that hides is not known here. A read that was refused is no finding: the note
            # of that read leaves PERS-SERVICES and RA-RMM unanswered, and an elevated scan judges the service.
            $it.Detail = ('Image: {0}. The service manager knows this service but does not show it to this account, and this account may not read which DLL the service host runs for it. Not judged: run Palisade as administrator. Windows 11 has such services of its own, for example ZTHELPER.' -f $u.Image)
            $it.ReasonList.Add('Not judged: this account may not read what the service runs')
        }
        else {
            $why = 'Service the service manager does not list: hidden by its permissions, or written into the registry directly'
            $more = 'its security descriptor may deny reading it (sc.exe sdshow {1} shows it to an administrator), or it was written into the registry directly and starts at the next restart'
            if ($scm -in @('Known', 'Shown')) {
                $why = 'Service the service manager hides from this account by its permissions'
                $more = 'the service manager knows it, and its security descriptor keeps it from this account (sc.exe sdshow {1} shows it to an administrator)'
            }
            elseif ($scm -eq 'NotInstalled') {
                $why = 'Service written into the registry directly: the service manager does not know it'
                $more = 'the service manager does not know it, so it was written into the registry directly and starts at the next restart (sc.exe query {1} answers 1060)'
            }
            $it.Detail = ('Image: {0}. The registry holds this service and the service manager does not list it: ' + $more + '.') -f $u.Image, $u.Name
            Set-PlInvMinSeverity $it 'High' $why
            Add-PlFinding $it 'PERS-SERVICES'
            $it.NonDefault = $true
        }
        [void](Complete-PlInvItem $it)
        $it
    }
    if ($late.Count) {
        Add-PlInvNote -CheckIds @('PERS-SERVICES') -Message ('Installed while Palisade read the services, after it had read the list of the service manager, so judged at the next scan: ' + ($late -join ', ') + '.')
    }
}

function Test-PlServiceListedNow {
    <#
    .SYNOPSIS
        Asks Win32_Service again for one service, after the service table of the scan was read (1.28.1).
    .DESCRIPTION
        The service table is read once per scan (Get-PlServiceTable). A service installed after that and before
        the registry is read is in the registry and not in the table, and sc.exe query shows it. Listed now, it
        was installed during the scan. A service that sc.exe shows and Win32_Service still does not list stays
        a finding, as before. A query that fails answers no, which leaves the finding as it was.
    .PARAMETER Name
        Name of the service key.
    #>
    param([string]$Name)
    try {
        $filter = "Name='" + ($Name -replace '\\', '\\' -replace "'", "\'") + "'"
        return (@(Get-CimInstance -ClassName Win32_Service -Filter $filter -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop).Count -gt 0)
    }
    catch {
        Write-PlLog ('Service list query for {0} failed: {1}' -f $Name, $_.Exception.Message) 'Warn'
        return $false
    }
}

function Get-PlServiceManagerState {
    <#
    .SYNOPSIS
        Asks the service manager whether it knows a service: Shown, Known, NotInstalled or Unknown.
    .DESCRIPTION
        sc.exe query answers with the Windows error code as its exit code, in every language: 0 when the
        service manager shows the service (Shown), 5 (access denied) when it knows the service and its security
        descriptor keeps it from this account (Known), and 1060 when no such service is installed, which is what
        a service written into the registry directly gets until the next restart. Anything else, or a query
        that fails, is Unknown. Shown and Known were one answer until 1.28.1: a service shown now may have been
        installed during the scan (Test-PlServiceListedNow).
    .PARAMETER Name
        Name of the service key.
    #>
    param([string]$Name)
    try {
        $r = Invoke-PlNative -FilePath (Get-PlSystemTool 'sc.exe') -Arguments @('query', $Name) -TimeoutSec 15
        if ($r.ExitCode -eq 0) { return 'Shown' }
        if ($r.ExitCode -eq 5) { return 'Known' }
        if ($r.ExitCode -eq 1060) { return 'NotInstalled' }
    }
    catch { Write-PlLog ('Service manager query for {0} failed: {1}' -f $Name, $_.Exception.Message) 'Warn' }
    return 'Unknown'
}

function Get-PlUnlistedServices {
    <#
    .SYNOPSIS
        Lists the services of programs that the registry holds and the service manager does not list.
    .DESCRIPTION
        A service key of a program (type 0x10 or 0x20) that Win32_Service does not list (MITRE ATT&CK T1543.003
        and T1564): the service manager leaves out a service whose security descriptor denies reading it, and
        it loads a service written straight into the registry only at the next restart. Per-user service
        templates (bit 0x40) and their copies (0x80) are left out: Windows lists the copy of each signed-in
        user, under a name of its own. A key without an ImagePath starts nothing.
    .PARAMETER Known
        The service table (Get-PlServiceTable), keyed by the upper-case name.
    #>
    param($Known)
    $starts = @{ 0 = 'Boot'; 1 = 'System'; 2 = 'Auto'; 3 = 'Manual'; 4 = 'Disabled' }
    $root = 'HKLM\SYSTEM\CurrentControlSet\Services'
    foreach ($name in @(Get-PlRegSubKeyNames -Path $root)) {
        if ($Known.ContainsKey(([string]$name).ToUpperInvariant())) { continue }
        $key = $root + '\' + $name
        $type = Get-PlRegValue -Path $key -Name 'Type'
        if ($type -isnot [int]) { continue }
        if (($type -band 0x30) -eq 0 -or ($type -band 0xC0) -ne 0) { continue }
        $image = [string](Get-PlRegValue -Path $key -Name 'ImagePath')
        if (-not $image) { continue }
        $start = Get-PlRegValue -Path $key -Name 'Start'
        $startText = 'Start ' + [string]$start
        if ($start -is [int] -and $starts.ContainsKey($start)) { $startText = $starts[$start] }
        [pscustomobject]@{ Name = [string]$name; Key = $key; Image = $image; Type = $type; Start = $startText }
    }
}

function Find-PlDriverStoreCopy {
    <#
    .SYNOPSIS
        Returns the path of a same-named driver file in the driver store that Windows signed, or ''.
    .DESCRIPTION
        Windows services its own drivers (the Bluetooth audio, hands-free and modem drivers, for example) as
        packages in DriverStore\FileRepository. A copy that an early build left in System32\drivers stays there
        while the driver is not in use, and on Windows 10 its catalog can be gone, so the file reads as unsigned.
        A same-named file in the driver store with a Windows signature shows that the unsigned one is such a
        leftover. The store is listed once per scan, the first time it is needed.
    .PARAMETER Path
        Full path of the driver file.
    #>
    param([string]$Path)
    if (-not $Path) { return '' }
    $store = Get-PlCachedValue -Key 'DriverStoreSys' -Fetch {
        $t = (New-PlMap)
        $repo = Join-Path ([Environment]::GetFolderPath('System')) 'DriverStore\FileRepository'
        try {
            foreach ($dir in [IO.Directory]::GetDirectories($repo)) {
                try { $files = [IO.Directory]::GetFiles($dir, '*.sys') } catch { continue }
                foreach ($f in $files) {
                    $n = [IO.Path]::GetFileName($f)
                    if (-not $t.ContainsKey($n)) { $t[$n] = [System.Collections.Generic.List[string]]::new() }
                    $t[$n].Add($f)
                }
            }
        }
        catch { Write-PlLog ('Driver store not listed: ' + $_.Exception.Message) 'Info' }
        , $t
    }
    $leaf = [IO.Path]::GetFileName($Path)
    if (-not $store.ContainsKey($leaf)) { return '' }
    foreach ($c in $store[$leaf]) {
        if ((Get-PlSignatureInfo -Path $c).Origin -eq 'Windows') { return $c }
    }
    return ''
}

function Get-PlInvDrivers {
    <#
    .SYNOPSIS
        Lists kernel drivers with signature and path checks.
    #>
    $drv = @(Get-CimInstance -ClassName Win32_SystemDriver -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)
    Invoke-PlSignaturePrefetch -Area 'Drivers' -Paths @($drv | ForEach-Object { Get-PlExecutablePath -Command ([string]$_.PathName) })
    $i = 0
    foreach ($d in $drv) {
        $i++
        if (($i % 60) -eq 0) { Send-PlMessage -Type 'Progress' -Data @{ Text = ('Drivers: {0} of {1}' -f $i, $drv.Count) } }
        $mode = [string]$d.StartMode
        $running = ([string]$d.State -eq 'Running')
        $path = Get-PlExecutablePath -Command ([string]$d.PathName)
        # Every driver the service manager knows is looked up in the list of known vulnerable and malicious
        # drivers, started or not: one that is installed can be started by anyone who can start a service.
        $vuln = Find-PlVulnDriver -Path $path
        if ($null -eq $vuln -and -not ($running -or $mode -in @('Boot', 'System', 'Auto'))) {
            $sig = Get-PlSignatureInfo -Path $path
            if ($sig.Origin -notin @('Unsigned', 'Untrusted', 'Invalid')) { continue }
        }
        $it = New-PlInvItem -Kind 'Driver' -Name ('{0} ({1})' -f $d.DisplayName, $d.Name) -Path $path -Location ('HKLM\SYSTEM\CurrentControlSet\Services\' + $d.Name)
        $it.State = ('{0} / {1}' -f $mode, $d.State)
        Measure-PlInvItem -Item $it
        $copy = ''
        if ($it.Origin -in @('Unsigned', 'Untrusted', 'Invalid') -and -not $running -and $it.PathClass -in @('System', 'Windows')) { $copy = Find-PlDriverStoreCopy -Path $path }
        if ($copy) {
            # A leftover of Windows servicing, not loaded: the driver Windows uses is the signed copy in the store.
            Set-PlInvMinSeverity $it 'Low' ('Unused old copy of a Windows driver; the driver store holds a copy Windows signed: ' + $copy)
        }
        elseif ($it.Origin -in @('Unsigned', 'Untrusted', 'Invalid')) { Set-PlInvMinSeverity $it 'High' 'Kernel driver without a valid signature'; Add-PlFinding $it 'PERS-DRIVERS' }
        elseif ($it.PathClass -notin @('System', 'Windows', 'ProgramFiles') -and $it.Origin -ne 'Missing' -and -not ($it.Origin -eq 'Windows' -and (Test-PlWindowsPlace -Path $path -Class ([string]$it.PathClass)))) { Set-PlInvMinSeverity $it 'Medium' 'Driver loaded from an unusual location'; Add-PlFinding $it 'PERS-DRIVERS' }
        if ($null -ne $vuln) {
            if ($vuln.Malicious) { Set-PlInvMinSeverity $it 'Critical' ('LOLDrivers lists this driver as malicious (' + $vuln.Name + ')') }
            elseif ($running) { Set-PlInvMinSeverity $it 'High' ('A driver known to be vulnerable is loaded (LOLDrivers: ' + $vuln.Name + ')') }
            else { Set-PlInvMinSeverity $it 'Medium' ('A driver known to be vulnerable is installed (LOLDrivers: ' + $vuln.Name + ')') }
            Add-PlFinding $it 'PERS-VULNDRV'
            $it.Detail = ('Matched on its {0} in the LOLDrivers list of {1} (https://www.loldrivers.io/drivers/{2}/). An attacker with administrator rights uses such a driver to reach the kernel and switch off security tools. Update or remove the program that installed it; Microsoft''s vulnerable driver blocklist (PLAT-VDB) keeps many of these from loading. SHA-256 {3}.' -f $vuln.By, $vuln.Retrieved, $vuln.Id, $vuln.Sha256)
        }
        if ($running -and $it.Origin -eq 'Missing') {
            Set-PlInvMinSeverity $it 'Medium' 'The driver runs and its file is not on disk: it was deleted after loading (some tools such as Process Explorer do this, and so do rootkits)'
            Add-PlFinding $it 'PERS-ROOTKIT'
        }
        $it.NonDefault = -not (Test-PlDefaultWindows -Item $it)
        [void](Complete-PlInvItem $it)
        $it
    }
    # Filter drivers of the keyboard and the mouse classes: a driver in that place sees every key press or
    # movement (ATT&CK T1056.001). Windows' own are left out; another maker's driver signed through Microsoft's
    # hardware program is listed, one that is not is a finding.
    foreach ($cls in @(@{ Guid = '{4d36e96b-e325-11ce-bfc1-08002be10318}'; What = 'keyboard'; Sees = 'every key press' }, @{ Guid = '{4d36e96f-e325-11ce-bfc1-08002be10318}'; What = 'mouse'; Sees = 'every movement and click' })) {
        $ck = 'HKLM\SYSTEM\CurrentControlSet\Control\Class\' + $cls.Guid
        foreach ($vn in @('UpperFilters', 'LowerFilters')) {
            foreach ($f in @(Get-PlList (Get-PlRegValue -Path $ck -Name $vn))) {
                $fn = ([string]$f).Trim()
                if (-not $fn) { continue }
                $img = [string](Get-PlRegValue -Path ('HKLM\SYSTEM\CurrentControlSet\Services\' + $fn) -Name 'ImagePath' -Default '')
                $fpath = Join-Path ([Environment]::GetFolderPath('System')) ('drivers\' + $fn + '.sys')
                if ($img) { $fpath = Get-PlExecutablePath -Command $img }
                $fsig = Get-PlSignatureInfo -Path $fpath
                if (@('Windows', 'Microsoft') -contains [string]$fsig.Origin) { continue }
                $it = New-PlInvItem -Kind 'Driver' -Name ('{0} filter {1}' -f $cls.What, $fn) -Path $fpath -Location ($ck + ' [' + $vn + ']')
                $it.State = 'Filter'
                Measure-PlInvItem -Item $it
                if (@('ThirdParty-WHQL') -notcontains [string]$it.Origin) {
                    Set-PlInvMinSeverity $it 'High' ('A driver that Microsoft''s hardware program did not sign sits on the ' + $cls.What + ' and sees ' + $cls.Sees)
                    Add-PlFinding $it 'PERS-DRIVERS'
                }
                else { $it.Detail = ('A driver of another maker sits on the ' + $cls.What + ' and sees ' + $cls.Sees + '; touchpad, keyboard and virtual machine tools put theirs there.') }
                $it.NonDefault = $true
                [void](Complete-PlInvItem $it)
                $it
            }
        }
    }
}

function ConvertFrom-PlCodeBase {
    <#
    .SYNOPSIS
        Returns the file a CodeBase value names, or its text when it names no file of this PC or of a share.
    .DESCRIPTION
        CodeBase is an address: file:///C:/folder/name.dll, file://server/share/name.dll, or http://host/name.dll,
        which .NET Framework downloads. A character written as %XX is put back unless a file of the name as it is
        written exists, because .NET itself writes a percent sign into CodeBase as it is. An address that is no file
        is returned as it is, so that it is listed and judged and not taken for the .NET runtime (1.33.0).
    .PARAMETER Text
        The data of the CodeBase value.
    #>
    param([string]$Text)
    $t = ([string]$Text).Trim()
    if ($t -notmatch '^(?i)file:([\\/]*)(.+)$') { return $t }
    $slashes = $Matches[1].Length
    $rest = $Matches[2].Replace('/', '\')
    if ($rest -match '^[A-Za-z][:|]\\') { $rest = $rest.Substring(0, 1) + ':' + $rest.Substring(2) }
    elseif ($slashes -ge 2) { $rest = '\\' + $rest }
    else { return $t }
    if ($rest -match '%[0-9A-Fa-f]{2}' -and -not (Test-PlOnDisk -Path $rest)) { $rest = [Uri]::UnescapeDataString($rest) }
    return $rest
}

function Get-PlComServerPath {
    <#
    .SYNOPSIS
        Returns the server DLL or program registered for a COM class id.
    .DESCRIPTION
        The user's registration is read before the computer's, the order in which Windows merges them. For a
        class whose server is the .NET runtime (mscoree.dll), the assembly named by CodeBase is returned when
        there is one: that file holds the code (ConvertFrom-PlCodeBase). An assembly in the global cache has no
        CodeBase and stays the runtime.
        With -Machine the computer's registrations are read first (1.33.0): a program above medium integrity does not
        use the registrations of a user
        (https://learn.microsoft.com/en-us/archive/blogs/dsnotes/points-to-note-while-registering-and-unregistering-com-components),
        so what a user registers for the class of a task with administrator rights is not what runs, and must not
        hide it. A class only the user has registered is still found.
    .PARAMETER ClassId
        COM class id (CLSID) in braces.
    .PARAMETER Wow
        Look among the 32-bit classes first: a class id read from a WOW6432Node key names a 32-bit server.
    .PARAMETER Machine
        Look among the classes of the computer first.
    #>
    param([string]$ClassId, [switch]$Wow, [switch]$Machine)
    $id = $ClassId.Trim()
    if (-not $id.StartsWith('{', [StringComparison]::Ordinal)) { $id = '{' + $id + '}' }
    $roots = @('HKCU\Software\Classes\CLSID\', 'HKLM\SOFTWARE\Classes\CLSID\')
    if ($Wow) { $roots = @('HKCU\Software\Classes\WOW6432Node\CLSID\', 'HKLM\SOFTWARE\Classes\WOW6432Node\CLSID\') + $roots }
    if ($Machine) { $roots = @($roots -like 'HKLM\*') + @($roots -like 'HKCU\*') }
    foreach ($root in $roots) {
        foreach ($sub in @('\InprocServer32', '\LocalServer32')) {
            # As written, then expanded for the person whose settings are read: Windows would put the folders of the
            # account Palisade runs as into a value of HKCU.
            $v = Expand-PlEnv ([string](Get-PlRegValue -Path ($root + $id + $sub) -Name '' -Raw))
            if (-not $v) { continue }
            $exe = Get-PlExecutablePath -Command ([string]$v)
            # A class written in .NET names the runtime as its server; the code is the assembly in CodeBase.
            if ([string]::Equals((Get-PlLeafName -Path $exe), 'mscoree.dll', [StringComparison]::OrdinalIgnoreCase)) {
                $cb = Expand-PlEnv ([string](Get-PlRegValue -Path ($root + $id + $sub) -Name 'CodeBase' -Default '' -Raw))
                if ($cb.Trim()) { return (ConvertFrom-PlCodeBase -Text $cb) }
            }
            return $exe
        }
    }
    return ''
}

function Test-PlUserClass {
    <#
    .SYNOPSIS
        Whether the user whose settings Palisade reads has a registration of their own for a COM class, 64-bit or
        32-bit, whatever it holds (1.33.0).
    .PARAMETER ClassId
        COM class id (CLSID), with or without braces.
    #>
    param([string]$ClassId)
    $id = $ClassId
    if (-not $id.StartsWith('{', [StringComparison]::Ordinal)) { $id = '{' + $id + '}' }
    return ((Test-PlRegKey -Path ('HKCU\Software\Classes\CLSID\' + $id)) -or (Test-PlRegKey -Path ('HKCU\Software\Classes\WOW6432Node\CLSID\' + $id)))
}

function Get-PlTaskActionCommand {
    <#
    .SYNOPSIS
        Returns the program and command line of one scheduled task action.
    .DESCRIPTION
        Program and command line of one scheduled task action (exec or COM handler). A program named without a
        folder that is not in the Windows folders is looked for in the action's working directory (1.32.0).
    .PARAMETER Action
        One action of a scheduled task.
    .PARAMETER Machine
        The task runs with administrator rights: read the computer's registration of a COM class first.
    #>
    param($Action, [switch]$Machine)
    $cls = ''
    try { $cls = [string]$Action.CimClass.CimClassName } catch { }
    if ($cls -eq 'MSFT_TaskComHandlerAction') {
        return @{ Exe = (Get-PlComServerPath -ClassId ([string]$Action.ClassId) -Machine:$Machine); Cmd = ('COM handler {0} {1}' -f $Action.ClassId, $Action.Data).Trim() }
    }
    $raw = Expand-PlEnv ([string]$Action.Execute)
    $exe = Resolve-PlBarePath (Get-PlExecutablePath -Command ('"' + $raw.Trim('"') + '"'))
    if ($exe -and -not $exe.Contains('\')) {
        $wd = [string](Get-PlField $Action 'WorkingDirectory' '')
        $wd = Expand-PlEnv ($wd.Trim().Trim('"'))
        $wd = (ConvertTo-PlPlainPath -Path $wd).TrimEnd('\')
        if ($wd -match '^[A-Za-z]:') {
            $at = $wd + '\' + $exe
            if ($exe -notmatch '\.[A-Za-z0-9]{2,4}$') { $at += '.exe' }
            if (Test-PlOnDisk -Path $at) { $exe = $at }
        }
    }
    return @{ Exe = $exe; Cmd = ($raw + ' ' + [string]$Action.Arguments).Trim() }
}

function Get-PlTaskFileCommand {
    <#
    .SYNOPSIS
        Returns the first program and arguments in a task definition file, or '' when there is none to read.
    .DESCRIPTION
        Used for a task that Task Scheduler does not list, so its definition cannot be asked for. The file is
        searched as text, not loaded as XML: it is written by whoever registered the task.
    .PARAMETER TaskPath
        Path of the task below the task folder, starting with a backslash.
    .PARAMETER Root
        Folder of the task definitions; System32\Tasks when empty.
    #>
    param([string]$TaskPath, [string]$Root = '')
    foreach ($seg in @(([string]$TaskPath).Split('\'))) {
        if ($seg -eq '.' -or $seg -eq '..' -or $seg -match '[\x00-\x1F:*?"<>|/]') { return '' }
    }
    if (-not $Root) { $Root = Join-Path $env:SystemRoot 'System32\Tasks' }
    $rel = ([string]$TaskPath).TrimStart('\')
    $file = Join-Path $Root $rel
    try {
        $fi = [System.IO.FileInfo]::new($file)
        if (-not $fi.Exists -or $fi.Length -gt 1048576) { return '' }
        $xml = [System.IO.File]::ReadAllText($file)
    }
    catch { return '' }
    # A match that runs out of time is no command, not an error that stops the tasks collector.
    $m = $null
    try { $m = [regex]::Match($xml, '(?is)<Command>\s*(.{1,2048}?)\s*</Command>(?:\s*<Arguments>\s*(.{0,8192}?)\s*</Arguments>)?', [System.Text.RegularExpressions.RegexOptions]::None, [TimeSpan]::FromSeconds(2)) }
    catch { return '' }
    if ($null -eq $m -or -not $m.Success) { return '' }
    $cmd = [System.Net.WebUtility]::HtmlDecode($m.Groups[1].Value)
    $arg = ''
    if ($m.Groups[2].Success) { $arg = [System.Net.WebUtility]::HtmlDecode($m.Groups[2].Value) }
    return ('"' + $cmd.Trim('"') + '" ' + $arg).Trim()
}

function Get-PlHiddenTaskItems {
    <#
    .SYNOPSIS
        Lists scheduled tasks that are registered but that Task Scheduler does not list.
    .DESCRIPTION
        Every task has a key under TaskCache\Tree with the values Id, Index and SD. A task whose SD value was
        deleted is no longer listed by Task Scheduler or schtasks; Microsoft described this for the Tarrask
        malware of HAFNIUM (April 2022) and advises looking for tasks without SD. A key without Id is a folder.
        When the tree cannot be read as administrator, the tasks check is marked as not fully evaluated. Without
        elevation Windows 11 keeps the tree from standard users; the tasks check then says so in its answer,
        which is about what a standard user can see (Get-PlInventory, 1.24.2).
        A missing SD is one way to hide a task; permissions that keep administrators out are another, and there may be
        more. So a task that is registered, has its definition file and is not in the list is reported as well (1.35.0,
        R-488). The file makes the difference: Windows 11 26H2 has 37 registrations that Task Scheduler does not list,
        leftovers under \Microsoft\ without a file, which cannot run.
    .PARAMETER Listed
        The full names Task Scheduler lists; without it only the missing SD is looked for.
    #>
    param([string[]]$Listed)
    $known = $null
    if ($script:Pl.IsAdmin -and @($Listed).Count -gt 0) { $known = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Listed), [StringComparer]::OrdinalIgnoreCase) }
    $tasksDir = Get-PlSystemTool 'Tasks'
    $tree = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
    if (-not (Test-PlRegKey $tree)) {
        if ($script:Pl.IsAdmin) { Add-PlInvError -CheckIds @('PERS-TASKS') -Message 'The task registrations in the registry could not be opened, so tasks hidden from Task Scheduler were not looked for.' }
        return
    }
    $stack = [System.Collections.Generic.Stack[string]]::new()
    $stack.Push('')
    $count = 0
    $unread = 0
    while ($stack.Count -gt 0) {
        $rel = $stack.Pop()
        foreach ($sub in @(Get-PlRegSubKeyNames -Path ($tree + $rel))) {
            $count++
            if ($count -gt 20000) {
                Add-PlInvError -CheckIds @('PERS-TASKS') -Message 'More than 20,000 task registrations; the rest was not searched for hidden tasks.'
                return
            }
            $child = $rel + '\' + $sub
            $stack.Push($child)
            $key = $tree + $child
            $hidden = $false
            $unlisted = $false
            try {
                if ((Get-PlRegState -Path $key -Name 'Id').Exists) {
                    $hidden = -not (Get-PlRegState -Path $key -Name 'SD').Exists
                    if (-not $hidden -and $null -ne $known -and -not $known.Contains($child) -and [System.IO.File]::Exists($tasksDir + $child)) {
                        # Asked for by name before it is reported: Windows makes tasks at any time, also since the list was read.
                        $cut = $child.LastIndexOf('\', [StringComparison]::Ordinal)
                        $unlisted = ($null -eq (Get-ScheduledTask -TaskPath ($child.Substring(0, $cut + 1)) -TaskName ($child.Substring($cut + 1)) -ErrorAction SilentlyContinue))
                    }
                }
            }
            catch { $unread++ }
            if (-not $hidden -and -not $unlisted) { continue }
            $cmd = Get-PlTaskFileCommand -TaskPath $child
            $exe = ''
            if ($cmd) { $exe = Resolve-PlBarePath (Get-PlExecutablePath -Command (Expand-PlEnv $cmd)) }
            $it = New-PlInvItem -Kind 'Task' -Name $child -Path $exe -Command $cmd -Location $key
            $it.State = 'Hidden'
            Measure-PlInvItem -Item $it -Persistence
            if ($unlisted) { Set-PlInvMinSeverity $it 'Medium' 'Registered, with a definition file, but Task Scheduler does not list this task: its permissions keep administrators out, or its registration is damaged' }
            else { Set-PlInvMinSeverity $it 'High' 'Registered without a security descriptor, so Task Scheduler and schtasks do not list this task (the hiding method of the Tarrask malware)' }
            Add-PlFinding $it 'PERS-TASKS'
            $it.Detail = 'Treat this as a sign of compromise until it is explained. Task Scheduler cannot show or disable the task; its registration is the key under Location and its definition, when it still exists, is the file of the same name under System32\Tasks.'
            $it.NonDefault = $true
            Complete-PlInvItem $it
        }
    }
    if ($unread -gt 0 -and $script:Pl.IsAdmin) {
        Add-PlInvError -CheckIds @('PERS-TASKS') -Message ('{0} task registration(s) could not be read, so they were not checked for being hidden.' -f $unread)
    }
}

function Get-PlInvTasks {
    <#
    .SYNOPSIS
        Lists scheduled tasks with scoring, signatures and disable actions.
    #>
    $tasks = @(Get-ScheduledTask -ErrorAction Stop)
    # Resolve every action first and verify the programs' signatures in parallel; the loop reads the cache.
    $work = @(foreach ($t in $tasks) {
            $principal = [string]$t.Principal.UserId
            if (-not $principal) { $principal = [string]$t.Principal.GroupId }
            $privileged = ((Test-PlPrivilegedAccount -Account $principal) -or [string]$t.Principal.RunLevel -eq 'Highest')
            [pscustomobject]@{ Task = $t; Principal = $principal; Privileged = $privileged; Acts = @(foreach ($a in @($t.Actions)) { Get-PlTaskActionCommand -Action $a -Machine:$privileged }) }
        })
    Invoke-PlSignaturePrefetch -Paths @(foreach ($w in $work) { foreach ($ac in $w.Acts) { [string]$ac.Exe } })
    $i = 0
    foreach ($w in $work) {
        $t = $w.Task
        $i++
        if (($i % 40) -eq 0) { Send-PlMessage -Type 'Progress' -Data @{ Text = ('Scheduled tasks: {0} of {1}' -f $i, $tasks.Count) } }
        $full = [string]$t.TaskPath + [string]$t.TaskName
        $principal = $w.Principal
        $privileged = $w.Privileged
        $enabled = ([string]$t.State -ne 'Disabled')
        $hidden = $false
        try { $hidden = [bool]$t.Settings.Hidden } catch { }
        foreach ($ac in $w.Acts) {
            $exe = [string]$ac.Exe; $cmd = [string]$ac.Cmd
            $it = New-PlInvItem -Kind 'Task' -Name $full -Path $exe -Command $cmd -Location $full
            $it.State = [string]$t.State
            $it.User = $principal
            $it.Detail = ('Author: {0}; run level: {1}; hidden: {2}' -f $t.Author, $t.Principal.RunLevel, $hidden)
            Measure-PlInvItem -Item $it -Persistence
            $msFolder = ([string]$t.TaskPath -like '\Microsoft\*')
            if ($msFolder -and $it.Origin -in @('ThirdParty', 'Unsigned', 'Untrusted', 'Invalid')) { Add-PlReason $it 30 'Task in a Microsoft folder runs a non-Microsoft binary' }
            if ($hidden -and -not $msFolder) { Add-PlReason $it 5 'Hidden task' }
            if ($enabled -and $privileged) { Add-PlWritableChecks -Item $it -Exe $exe -CheckId 'PRIV-TASKACL' -What 'Privileged task' }
            $it.NonDefault = (-not $msFolder) -or [bool]$it.RunsOther -or -not ((Test-PlDefaultWindows -Item $it) -or $it.Origin -eq 'Microsoft')
            if ($enabled -and $it.NonDefault -and $it.Score -ge 15 -and -not (Test-PlStockUserProgram -Item $it)) { Add-PlFinding $it 'PERS-TASKS' }
            if (-not $enabled) { $it.ReasonList.Add('Task is disabled') }
            if ($enabled) {
                $tt = [pscustomobject]@{ kind = 'Task'; path = [string]$t.TaskPath; name = [string]$t.TaskName }
                $note = ''
                if ($msFolder) { $note = 'Task in the Microsoft folder; disabling it may affect Windows maintenance.' }
                $it.Actions = @([pscustomobject]@{ Label = 'Disable task'; Target = $tt; Desired = [pscustomobject]@{ Exists = $true; Enabled = $false }; CheckId = 'PERS-TASKS'; Title = 'Disable task ' + $full; Note = $note })
            }
            else {
                $tt = [pscustomobject]@{ kind = 'Task'; path = [string]$t.TaskPath; name = [string]$t.TaskName }
                $it.Actions = @([pscustomobject]@{ Label = 'Enable task'; Target = $tt; Desired = [pscustomobject]@{ Exists = $true; Enabled = $true }; CheckId = 'PERS-TASKS'; Title = 'Enable task ' + $full; Note = 'LOWERS PROTECTION: Re-enables a scheduled task that was disabled.' })
            }
            [void](Complete-PlInvItem $it)
            $it
        }
    }
    # Read for the checks it can tag (1.24.2): a task registration that could not be read leaves PRIV-TASKACL,
    # which judges the tasks Task Scheduler lists, answered.
    $listedTasks = [string[]]@($tasks | ForEach-Object { [string]$_.TaskPath + [string]$_.TaskName })
    Invoke-PlReadFor -CheckIds @('PERS-TASKS', 'RA-RMM') -Body { Get-PlHiddenTaskItems -Listed $listedTasks }
}

function Get-PlStartupApproved {
    <#
    .SYNOPSIS
        Lists autostart entries disabled through Settings or Task Manager.
    .DESCRIPTION
        Value names disabled through Settings > Apps > Startup / Task Manager (first byte odd = disabled).
    #>
    $off = (New-PlMap)
    foreach ($hive in @('HKLM', 'HKCU')) {
        foreach ($sub in @('Run', 'Run32', 'StartupFolder')) {
            foreach ($v in @(Get-PlRegValues -Path ($hive + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\' + $sub))) {
                try {
                    $b = [Convert]::FromBase64String([string]$v.Data)
                    if ($b.Length -gt 0 -and ($b[0] -band 1) -eq 1) { $off[($hive + '|' + $sub + '|' + $v.Name).ToUpperInvariant()] = $true }
                }
                catch { }
            }
        }
    }
    return $off
}

function Get-PlShortcutIdPath {
    <#
    .SYNOPSIS
        Returns the path that the item list of a shortcut spells, or '' when it does not begin at a drive.
    .DESCRIPTION
        Windows finds the target of a shortcut by this list: one item for This PC, one for the drive, and one for each
        folder and the file, with the long name in an extension block (0xBEEF0004) at the end of the item.
    .PARAMETER Bytes
        The bytes of the shortcut.
    .PARAMETER Start
        Where the list begins, after its size.
    .PARAMETER End
        Where it ends.
    #>
    param([byte[]]$Bytes, [int]$Start, [int]$End)
    $path = ''
    # Where the long name begins in the extension block, by the version of the block.
    $nameAt = @{ 3 = 20; 7 = 38; 8 = 42; 9 = 46 }
    $p = $Start
    while ($p + 3 -le $End) {
        $size = [int][BitConverter]::ToUInt16($Bytes, $p)
        if ($size -lt 3 -or $p + $size -gt $End) { break }
        $type = $Bytes[$p + 2] -band 0x70
        if ($type -eq 0x20) {
            $drive = [System.Text.Encoding]::ASCII.GetString($Bytes, $p + 3, [Math]::Min(3, $size - 3))
            if ($drive -notmatch '^[A-Za-z]:\\$') { return '' }
            $path = $drive
        }
        elseif ($type -eq 0x30) {
            if (-not $path) { return '' }
            $name = ''
            $x = $p + [int][BitConverter]::ToUInt16($Bytes, $p + $size - 2)
            if ($x -gt $p + 3 -and $x + 20 -le $p + $size -and [BitConverter]::ToUInt32($Bytes, $x + 4) -eq 3203334148) {
                $v = [int][BitConverter]::ToUInt16($Bytes, $x + 2)
                $at = $nameAt[[Math]::Min($v, 9)]
                if ($null -ne $at -and $x + $at -lt $p + $size) { $name = [System.Text.Encoding]::Unicode.GetString($Bytes, $x + $at, $p + $size - $x - $at).Split([char]0)[0] }
            }
            if (-not $name -and $size -gt 16) {
                # An old shortcut has only the name at the start of the item, in Unicode when bit 2 of the type is set.
                $enc = [System.Text.Encoding]::GetEncoding(0)
                if ($Bytes[$p + 2] -band 4) { $enc = [System.Text.Encoding]::Unicode }
                $name = $enc.GetString($Bytes, $p + 14, $size - 14).Split([char]0)[0]
            }
            if (-not $name -or $name -match '[\\/:]') { return '' }
            $path = $path.TrimEnd('\') + '\' + $name
        }
        elseif ($path -or $Bytes[$p + 2] -ne 0x1F) { return '' }
        $p += $size
    }
    return $path
}

function Get-PlShortcutInfoPath {
    <#
    .SYNOPSIS
        Returns the path that the LinkInfo part of a shortcut holds: a file of this PC, or one on a share.
    .PARAMETER Bytes
        The bytes of the shortcut.
    .PARAMETER Start
        Where the part begins.
    .PARAMETER End
        Where it ends.
    #>
    param([byte[]]$Bytes, [int]$Start, [int]$End)
    $ansi = [System.Text.Encoding]::GetEncoding(0)
    # The text at an offset that is written at a place of the part, up to its NUL; '' when there is none.
    $read = {
        param([int]$PartStart, [int]$Place, [bool]$Unicode)
        $at = $PartStart + [long][BitConverter]::ToUInt32($Bytes, $PartStart + $Place)
        if ($at -le $PartStart -or $at -ge $End) { return '' }
        $enc = $ansi
        if ($Unicode) { $enc = [System.Text.Encoding]::Unicode }
        return $enc.GetString($Bytes, [int]$at, $End - [int]$at).Split([char]0)[0]
    }
    if ($End - $Start -lt 28) { return '' }
    $wide = ([BitConverter]::ToUInt32($Bytes, $Start + 4) -ge 36 -and $End - $Start -ge 36)
    $flags = [BitConverter]::ToUInt32($Bytes, $Start + 8)
    $rest = ''
    if ($wide) { $rest = & $read $Start 32 $true }
    if (-not $rest) { $rest = & $read $Start 24 $false }
    if ($flags -band 1) {
        $base = ''
        if ($wide) { $base = & $read $Start 28 $true }
        if (-not $base) { $base = & $read $Start 16 $false }
        return ($base + $rest)
    }
    if ($flags -band 2) {
        $net = $Start + [long][BitConverter]::ToUInt32($Bytes, $Start + 20)
        if ($net -le $Start -or $net + 28 -gt $End) { return '' }
        $net = [int]$net
        $share = ''
        if ([BitConverter]::ToUInt32($Bytes, $net + 8) -gt 20) { $share = & $read $net 20 $true }
        if (-not $share) { $share = & $read $net 8 $false }
        if ($share) { return ($share.TrimEnd('\') + '\' + $rest).TrimEnd('\') }
    }
    return ''
}

function Get-PlShortcutTarget {
    <#
    .SYNOPSIS
        Reads what a shortcut starts: Target, Arguments, App (the app id of a Store app), Padded and Unread.
    .DESCRIPTION
        From the bytes of the file, by the format Microsoft documents (MS-SHLLINK), and not through WScript.Shell or
        the shell of Explorer (1.34.0). The first reads in the ANSI code page of Windows, so other letters came back as
        question marks or as another letter, and at most 1,023 characters of the arguments, so a command behind a
        thousand blanks was not seen. The second follows a folder that is itself a shortcut, to a server too.
        Nothing is opened but the file. A shortcut can hold its target up to three times: with variables, as the item
        list, and as LinkInfo. Windows tries them in this order, so the first that is there is taken; one on another
        computer is not asked for, and counts as there.
        Padded: a run of 200 or more blanks in the arguments, which keeps what follows out of the Properties window
        (ATT&CK T1027.012). It comes back as one blank. Unread: the file is no shortcut Windows would open, or it has
        arguments for a target that could not be worked out.
    .PARAMETER Path
        The .lnk file.
    #>
    param([string]$Path)
    $res = [pscustomobject]@{ Target = ''; Arguments = ''; App = ''; Padded = $false; Unread = $false }
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        # Everything read here is at the start; a longer file has something else behind it.
        $b = New-Object byte[] ([int][Math]::Min([long]1048576, $fs.Length))
        $got = 0
        while ($got -lt $b.Length) { $n = $fs.Read($b, $got, $b.Length - $got); if ($n -le 0) { break }; $got += $n }
        if ($got -lt 76 -or [BitConverter]::ToUInt32($b, 0) -ne 76 -or [BitConverter]::ToString($b, 4, 16) -ne '01-14-02-00-00-00-00-00-C0-00-00-00-00-00-00-46') { throw 'It is not a shortcut.' }
        $flags = [BitConverter]::ToUInt32($b, 20)
        $p = 76
        $byItems = ''; $byInfo = ''; $byText = ''
        if ($flags -band 1) {
            $end = $p + 2 + [int][BitConverter]::ToUInt16($b, $p)
            if ($end -gt $got) { throw 'Its item list is cut off.' }
            $byItems = Get-PlShortcutIdPath -Bytes $b -Start ($p + 2) -End $end
            # The folder of all apps: the item below it names the app.
            if (-not $byItems -and $end -gt $p + 22 -and [BitConverter]::ToString($b, $p + 6, 16) -eq '9B-D4-34-42-45-02-F3-4D-B7-80-38-93-94-34-56-E1') { $res.App = Get-PlShortcutApp -Bytes $b -Start ($p + 22) -End $end }
            $p = $end
        }
        if ($flags -band 2) {
            $end = $p + [long][BitConverter]::ToUInt32($b, $p)
            if ($end -le $p -or $end -gt $got) { throw 'Its LinkInfo part is cut off.' }
            if (-not ($flags -band 256)) { $byInfo = Get-PlShortcutInfoPath -Bytes $b -Start $p -End ([int]$end) }
            $p = [int]$end
        }
        # Name, relative path, working folder, arguments and icon: a number of characters, and the characters.
        foreach ($bit in @(4, 8, 16, 32, 64)) {
            if (-not ($flags -band $bit)) { continue }
            $chars = [int][BitConverter]::ToUInt16($b, $p)
            $p += 2
            $enc = [System.Text.Encoding]::GetEncoding(0)
            $len = $chars
            if ($flags -band 128) { $enc = [System.Text.Encoding]::Unicode; $len = 2 * $chars }
            if ($p + $len -gt $got) { throw 'One of its texts is cut off.' }
            if ($bit -eq 32) { $res.Arguments = $enc.GetString($b, $p, $len).Split([char]0)[0] }
            $p += $len
        }
        # The blocks after them: 0xA0000001 holds the target with variables, 260 bytes and then 260 characters.
        while ($p + 8 -le $got) {
            $size = [long][BitConverter]::ToUInt32($b, $p)
            if ($size -lt 8 -or $p + $size -gt $got) { break }
            if ([BitConverter]::ToUInt32($b, $p + 4) -eq 2684354561 -and $size -ge 788) {
                $byText = [System.Text.Encoding]::Unicode.GetString($b, $p + 268, 520).Split([char]0)[0]
                if (-not $byText) { $byText = [System.Text.Encoding]::GetEncoding(0).GetString($b, $p + 8, 260).Split([char]0)[0] }
            }
            $p += [int]$size
        }
        $all = @(@((Expand-PlEnv $byText), $byItems, $byInfo) | Where-Object { $_ })
        if ($all.Count -gt 0) { $res.Target = [string]$all[0] }
        if ($all.Count -gt 1) {
            foreach ($t in $all) { if ((Test-PlNetworkPath -Path $t) -or (Test-PlOnDisk -Path $t) -or (Test-PlOnDisk -Path $t -Container)) { $res.Target = [string]$t; break } }
        }
        # Not "\s{200}\s*\S": over a long run of blanks with nothing after it, that tried every start and every length
        # (1.35.0, R-485). 200 blanks and then a character is the same question.
        $res.Padded = ($res.Arguments -match '\s{200}\S')
        if ($res.Padded) { $res.Arguments = [regex]::Replace($res.Arguments, '\s{200,}', ' ') }
        $res.Arguments = $res.Arguments.Trim()
        $res.Unread = [bool]($res.Arguments -and -not $res.Target -and -not $res.App)
    }
    catch {
        $res.Unread = $true
        Write-PlLog ('Shortcut not read: {0}: {1}' -f $Path, $_.Exception.GetBaseException().Message)
    }
    finally { if ($null -ne $fs) { $fs.Dispose() } }
    return $res
}

function Get-PlShortcutApp {
    <#
    .SYNOPSIS
        Returns the app id (package family, !, app) that the item list of a shortcut to a Store app holds, or ''.
    .DESCRIPTION
        Only of a package that is installed: any program can choose an id of this shape for itself, and passing over
        its shortcut would leave it unrated.
    .PARAMETER Bytes
        The bytes of the shortcut.
    .PARAMETER Start
        Where to look.
    .PARAMETER End
        Where to stop.
    #>
    param([byte[]]$Bytes, [int]$Start, [int]$End)
    # The text can begin at an even or an odd byte.
    foreach ($from in @($Start, ($Start + 1))) {
        if ($from -ge $End) { continue }
        $m = [regex]::Match([System.Text.Encoding]::Unicode.GetString($Bytes, $from, $End - $from), '(?<![\w.\-])([A-Za-z0-9.\-]{3,50})_([0-9a-z]{13})![A-Za-z][A-Za-z0-9.]{0,63}(?![\w.\-])')
        if (-not $m.Success) { continue }
        $repo = 'HKLM\SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\PackageRepository\Packages'
        $like = '^' + [regex]::Escape($m.Groups[1].Value) + '_[^\\]*_' + [regex]::Escape($m.Groups[2].Value) + '$'
        foreach ($n in @(Get-PlRegSubKeyNames -Path $repo)) { if ([string]$n -match $like) { return $m.Value } }
    }
    return ''
}

# Why a shortcut with Padded is High.
$script:PlPaddedReason = 'The shortcut hides its command behind hundreds of blanks, where the Properties window does not show it'

function Get-PlStoreStartupTasks {
    <#
    .SYNOPSIS
        Lists the startup tasks of Store apps: the entries of Settings, Apps, Startup that no Run key holds.
    .DESCRIPTION
        Windows keeps one key for each task under the packages of the user (AppModel\SystemAppData), with its state
        in the value State: 0 off, 1 switched off by the user, 2 on, 3 off by policy, 4 on by policy. Only a package
        that is installed can have one, so they are listed without a finding (1.34.0).
    #>
    $root = 'HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData'
    $says = @{ 0 = 'Disabled'; 1 = 'Disabled (Startup apps)'; 2 = 'Enabled'; 3 = 'Disabled by policy'; 4 = 'Enabled by policy' }
    foreach ($family in @(Get-PlRegSubKeyNames -Path $root)) {
        foreach ($task in @(Get-PlRegSubKeyNames -Path ($root + '\' + $family))) {
            $key = $root + '\' + $family + '\' + $task
            $state = Get-PlRegValue -Path $key -Name 'State'
            if ($state -isnot [int]) { continue }
            $it = New-PlInvItem -Kind 'Autorun' -Name ('{0} ({1})' -f ([string]$family).Split('_')[0], $task) -Location $key
            $it.State = 'State ' + $state
            if ($says.ContainsKey($state)) { $it.State = $says[$state] }
            $it.Detail = 'A Store app starts this task when the user signs in. Switch it in Settings, Apps, Startup.'
            $it.NonDefault = -not ([string]$family -match '_(?:8wekyb3d8bbwe|cw5n1h2txyewy)$')
            [void](Complete-PlInvItem $it)
            $it
        }
    }
}

function Get-PlInvAutoruns {
    <#
    .SYNOPSIS
        Lists Run and RunOnce entries, Startup folder items and the startup tasks of Store apps.
    #>
    $off = Get-PlStartupApproved
    $keys = @(
        @{ P = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; A = 'HKLM|Run' },
        @{ P = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; A = '' },
        @{ P = 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; A = 'HKLM|Run32' },
        @{ P = 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'; A = '' },
        @{ P = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'; A = '' },
        @{ P = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; A = 'HKCU|Run' },
        @{ P = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'; A = '' },
        @{ P = 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'; A = '' }
    )
    foreach ($k in $keys) {
        foreach ($v in @(Get-PlRegValues -Path $k.P)) {
            # Expanded for the user whose settings are read, not for the account Palisade runs as (1.32.0): with
            # another administrator's %APPDATA% the file was looked for in the wrong profile.
            $cmd = Expand-PlEnv ([string]$v.Data)
            if ($v.Type -eq 'MultiString') { $cmd = Expand-PlEnv (@($v.Data) -join ' ') }
            $exe = Resolve-PlBarePath (Get-PlExecutablePath -Command $cmd)
            $it = New-PlInvItem -Kind 'Autorun' -Name ([string]$v.Name) -Path $exe -Command $cmd -Location $k.P
            $disabled = ($k.A -and $off.ContainsKey(($k.A + '|' + $v.Name).ToUpperInvariant()))
            $it.State = 'Enabled'
            if ($disabled) { $it.State = 'Disabled (Startup apps)' }
            Measure-PlInvItem -Item $it -Persistence
            $it.NonDefault = -not (Test-PlDefaultWindows -Item $it)
            if (-not $disabled -and $it.Score -ge 15 -and -not (Test-PlStockUserProgram -Item $it)) { Add-PlFinding $it 'PERS-RUNKEYS' }
            if (Test-PlInvAllowed -Path $k.P -Name ([string]$v.Name)) {
                $it.Actions = @(New-PlRemoveValueAction -Path $k.P -Name ([string]$v.Name) -Type ([string]$v.Type) -CheckId 'PERS-RUNKEYS' -Title ('Remove autorun ' + $v.Name))
            }
            [void](Complete-PlInvItem $it)
            $it
        }
    }
    Get-PlStoreStartupTasks
    # Startup folders: all users, and the console user (via that user's Shell Folders key)
    $common = ([string][Environment]::GetFolderPath('CommonStartup')).TrimEnd('\')
    $mine = ([string](Get-PlUserFolder -Name Startup)).TrimEnd('\')
    [void](Test-PlFolderAway -Path $mine -CheckIds @('PERS-RUNKEYS'))
    foreach ($f in @(Get-PlStartupFolders)) {
        $hive = ''
        if ([string]::Equals([string]$f, $common, [StringComparison]::OrdinalIgnoreCase)) { $hive = 'HKLM' }
        elseif ([string]::Equals([string]$f, $mine, [StringComparison]::OrdinalIgnoreCase)) { $hive = 'HKCU' }
        # A folder that is there and may not be listed is no empty folder (1.35.0, R-489): permissions that keep
        # administrators out hid what starts from it.
        $refused = $null
        $inFolder = @(Get-ChildItem -LiteralPath $f -File -Force -ErrorAction SilentlyContinue -ErrorVariable refused)
        if (@($refused | Where-Object { $_.Exception -is [System.UnauthorizedAccessException] }).Count -gt 0) {
            Add-PlInvError -CheckIds @('PERS-RUNKEYS') -Message ('The Startup folder {0} may not be listed by this account; what starts from it was not checked.' -f $f)
        }
        foreach ($file in $inFolder) {
            if ([string]::Equals([string]$file.Name, 'desktop.ini', [StringComparison]::OrdinalIgnoreCase)) { continue }
            $exe = $file.FullName; $cmd = $file.FullName
            $padded = $false
            $ext = ([string]$file.Extension).ToLowerInvariant()
            if ([string]::Equals($ext, '.lnk', [StringComparison]::Ordinal)) {
                $lnk = Get-PlShortcutTarget -Path $file.FullName
                $padded = [bool]$lnk.Padded
                if ($lnk.Target) { $exe = [string]$lnk.Target; $cmd = ('"' + $lnk.Target + '" ' + $lnk.Arguments).Trim() }
                elseif ($lnk.App) { $exe = ''; $cmd = ('shell:AppsFolder\' + $lnk.App + ' ' + $lnk.Arguments).Trim() }
                elseif ($lnk.Unread) { Add-PlInvNote -CheckIds @('PERS-RUNKEYS') -Message ('What the shortcut {0} starts could not be read; the shortcut itself was rated.' -f $file.FullName) }
            }
            $it = New-PlInvItem -Kind 'Autorun' -Name $file.Name -Path $exe -Command $cmd -Location $f
            $it.State = 'Startup folder'
            $disabled = ($hive -and $off.ContainsKey(($hive + '|StartupFolder|' + $file.Name).ToUpperInvariant()))
            if ($disabled) { $it.State = 'Startup folder, disabled (Startup apps)' }
            Measure-PlInvItem -Item $it -Persistence
            if (-not (Test-PlExactIn -Text $ext -List @('.lnk', '.url'))) { Add-PlReason $it 10 'File placed directly in a Startup folder' }
            if ($padded) { Set-PlInvMinSeverity $it 'High' $script:PlPaddedReason }
            $it.NonDefault = $true
            if (-not $disabled -and $it.Score -ge 15) { Add-PlFinding $it 'PERS-RUNKEYS' }
            $why = Get-PlStartupFileRefusal -Path ([string]$file.FullName)
            if (-not $why -and ([int]$file.Attributes -band 1024) -ne 0) { $why = 'It is a link to a file somewhere else, and Palisade moves only real files. Remove the link by hand.' }
            if ($why) { $it.Detail = 'Palisade does not move this file. ' + $why }
            else {
                $st = [pscustomobject]@{ kind = 'StartupFile'; path = [string]$file.FullName }
                $it.Actions = @(New-PlRemovalAction -Label 'Move to quarantine' -Target $st -CheckId 'PERS-RUNKEYS' -Title ('Move ' + $file.Name + ' out of the Startup folder') -Note 'Nothing is deleted: the file is kept in the Quarantine folder of Palisade and can be put back from the Changes tab')
            }
            [void](Complete-PlInvItem $it)
            $it
        }
    }
}

function Resolve-PlClassId {
    <#
    .SYNOPSIS
        Returns the COM class id that a class id or ProgID stands for, or '' when it names none.
    .DESCRIPTION
        A .NET profiler is named by class id or by ProgID. A ProgID is looked up for the user first and then for
        the computer, the order in which Windows merges the two; with -Machine the other way round, as in
        Get-PlComServerPath.
    .PARAMETER Text
        Class id, with or without braces, or a ProgID.
    .PARAMETER Machine
        Look among the classes of the computer first.
    #>
    param([string]$Text, [switch]$Machine)
    $t = ([string]$Text).Trim().Trim('"')
    $guid = '^\{?[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}?$'
    if ($t -match $guid) { return $t }
    if ($t -notmatch '^[A-Za-z0-9_.\-]{1,128}$') { return '' }
    $roots = @('HKCU\Software\Classes\', 'HKLM\SOFTWARE\Classes\')
    if ($Machine) { [array]::Reverse($roots) }
    foreach ($root in $roots) {
        $c = ([string](Get-PlRegValue -Path ($root + $t + '\CLSID') -Name '' -Default '')).Trim()
        if ($c -match $guid) { return $c }
    }
    return ''
}

function Get-PlWatchedVerdict {
    <#
    .SYNOPSIS
        Decides whether content found in a watched startup location is flagged, and at which severity.
    .DESCRIPTION
        Pure: the rule of one row of the "asep" rules table (tools/rules_src.py), applied to what is known about
        the target. A location with trust "none" flags any content. With trust "windows" or "signed", a target
        with the right signature that scores below 15 is expected; so is a target that is missing from a folder
        only administrators can write to, because nothing runs and nobody without those rights can put a file
        there, and one that is missing anywhere for a row marked "missingOk" (1.35.0). When the target is a script host or another LOLBin, the file it loads has to pass the same test:
        a Windows program that runs an unsigned script is not expected content. A signed target that is not a
        Windows component is still flagged, at the lower severity, when the row has one.
        tests/asep_harness.py holds the same rule in Python and the corpus both are run on.
    .PARAMETER Entry
        The row of the "asep" rules table.
    .PARAMETER Origin
        Signature origin of the target, from ConvertTo-PlSignatureInfo ('' when there is no file to verify).
    .PARAMETER Score
        Suspicion score of the item.
    .PARAMETER PathClass
        Path class of the target.
    .PARAMETER Writable
        Whether the target, or the file a script host or LOLBin in the command loads, is in a folder that
        standard users can write to.
    .PARAMETER HasTarget
        Whether the content named a file or folder.
    .PARAMETER PayloadOrigin
        Signature origin of the file that a script host or LOLBin in the command loads; '' when it names none.
    .PARAMETER PayloadClass
        Path class of that file.
    #>
    param($Entry, [string]$Origin = '', [int]$Score = 0, [string]$PathClass = '', [bool]$Writable = $false, [bool]$HasTarget = $true,
        [string]$PayloadOrigin = '', [string]$PayloadClass = '')
    $why = [string]$Entry.why
    if ([string]$Entry.kind -eq 'clsid' -and -not $HasTarget) {
        return [pscustomobject]@{ Flag = $false; Severity = ''; Why = 'The class is not registered, so nothing is loaded through this value alone' }
    }
    $sev = [string]$Entry.sev
    $higher = [string](Get-PlField $Entry 'sevWritable' '')
    if ($higher -and $Writable) { $sev = $higher }
    # A file that is not there loads nothing, and in a row marked "missingOk" that ends the matter. The score is no part
    # of it (1.35.0, R-538): a missing file has 10 points and a folder of the user adds more, so with the score asked
    # first (15 and more is never trusted) the mark had no effect for the one place it was made for, below AppData.
    # Found by the model (tests/asep_harness.py), "left behind by an app that is gone".
    if ($Origin -eq 'Missing' -and [bool](Get-PlField $Entry 'missingOk' $false)) { return [pscustomobject]@{ Flag = $false; Severity = ''; Why = '' } }
    $trust = [string]$Entry.trust
    $trusted = $false
    if ($trust -ne 'none' -and $Score -lt 15) {
        $accepted = @('Windows')
        if ($trust -eq 'signed') { $accepted = @('Windows', 'Microsoft', 'ThirdParty', 'ThirdParty-WHQL') }
        $closed = @('System', 'Windows', 'ProgramFiles')
        $trusted = (($accepted -contains $Origin) -or ($Origin -eq 'Missing' -and $closed -contains $PathClass))
        if ($trusted -and $PayloadOrigin) {
            $trusted = (($accepted -contains $PayloadOrigin) -or ($PayloadOrigin -eq 'Missing' -and $closed -contains $PayloadClass))
        }
    }
    if (-not $trusted) { return [pscustomobject]@{ Flag = $true; Severity = $sev; Why = $why } }
    $signed = [string](Get-PlField $Entry 'sevSigned' '')
    if ($signed -and $Origin -ne 'Windows') { return [pscustomobject]@{ Flag = $true; Severity = $signed; Why = $why } }
    return [pscustomobject]@{ Flag = $false; Severity = ''; Why = '' }
}

function Resolve-PlWatchedTarget {
    <#
    .SYNOPSIS
        Works out what one value found in a watched startup location names: its text, the kind of the row and
        the file it runs; $null when the value is left out.
    .DESCRIPTION
        A value is left out when it is empty or holds the Windows default (normalRe, normalRawRe), or holds in its
        own subkey what Windows stores there (the "stock" pairs of the row). Apart from New-PlWatchedItem so that
        Get-PlWatchedItems can name the files of every value first and verify their signatures together
        (Invoke-PlSignaturePrefetch), not one by one as the items are built.
    .PARAMETER Entry
        The row of the "asep" rules table.
    .PARAMETER Key
        Registry key the value was read from.
    .PARAMETER Data
        Data of the value, not expanded.
    .PARAMETER AsDll
        The data is the DLL named by the "dllValue" of the row (see New-PlWatchedItem).
    #>
    param($Entry, [string]$Key, $Data, [switch]$AsDll)
    $text = ((@($Data) | ForEach-Object { [string]$_ }) -join ' ').Trim()
    if (-not $text) { return $null }
    $expanded = ([string](Expand-PlEnv $text)).Trim()
    foreach ($pair in @(@('normalRe', $expanded), @('normalRawRe', $text))) {
        $re = [string](Get-PlField $Entry $pair[0] '')
        if ($re -and (Test-PlRegex -Text ([string]$pair[1]) -Pattern $re)) { return $null }
    }
    # What Windows itself stores in this subkey without naming a program (MSiSCSI's failure command
    # "customScript.cmd"), so no signature can vouch for it. Only in that subkey: the same text anywhere else
    # is judged like any other.
    foreach ($st in @(Get-PlField $Entry 'stock' @())) {
        if ([string]::Equals([string](Get-PlField $st 'key' ''), $Key, [StringComparison]::OrdinalIgnoreCase) -and
            [string]::Equals([string](Get-PlField $st 'data' ''), $text, [StringComparison]::OrdinalIgnoreCase)) { return $null }
    }
    $kind = [string]$Entry.kind
    $bare = [string](Get-PlField $Entry 'bare' '')
    if ($AsDll) { $kind = 'dll'; $bare = 'system' }
    $wow = ($Key -match '(?i)\\WOW6432Node\\')
    $program = $text
    $sep = [string](Get-PlField $Entry 'split' '')
    if ($sep) {
        foreach ($part in $text.Split($sep[0])) {
            if ($part.Trim()) { $program = $part.Trim(); break }
        }
    }
    $path = ''
    if ($kind -eq 'cmd') { $path = Resolve-PlBarePath (Get-PlExecutablePath -Command $program) -Wow:$wow }
    elseif ($kind -eq 'dll') { $path = Resolve-PlBarePath (ConvertTo-PlPlainPath -Path (([string](Expand-PlEnv $program)).Trim().Trim('"'))) -Wow:$wow }
    elseif ($kind -eq 'path') { $path = $expanded.Trim('"') }
    elseif ($kind -eq 'clsid') {
        $clsid = Resolve-PlClassId -Text $text
        $all = ''
        $same = $false
        if ($Key.StartsWith('HKLM\', [StringComparison]::OrdinalIgnoreCase)) {
            # A key of the computer is read for every account: this user's programs take the user's registration of
            # the class, everyone else's the computer's. When the two differ, the one with more against it is judged,
            # so that a harmless registration of one user does not hide what the computer's runs (1.33.0).
            $its = Resolve-PlClassId -Text $text -Machine
            if ($its) { $all = Resolve-PlBarePath (Get-PlComServerPath -ClassId $its -Wow:$wow -Machine) -Wow:$wow }
            # A class the user has not registered is the computer's for everyone: one lookup is enough.
            $same = ($its -and [string]::Equals($its, $clsid, [StringComparison]::OrdinalIgnoreCase) -and -not (Test-PlUserClass -ClassId $its))
        }
        if ($same) { $path = $all }
        else {
            if ($clsid) { $path = Resolve-PlBarePath (Get-PlComServerPath -ClassId $clsid -Wow:$wow) -Wow:$wow }
            if ($all -and -not [string]::Equals($all, $path, [StringComparison]::OrdinalIgnoreCase)) {
                $weights = @(foreach ($p in @($path, $all)) {
                        if (-not $p) { -1 }
                        elseif ($p.Contains('\')) { $f = Get-PlPathFacts -Path $p; [int]$f.SigWeight + [int]$f.Weight }
                        else { 100 }
                    })
                if ($weights[1] -ge $weights[0]) { $path = $all }
            }
        }
    }
    if ($kind -eq 'dll' -and $path -and -not $path.Contains('\') -and $bare -eq 'system' -and (Test-PlPathChars -Path $path) -and
        $Key.StartsWith('HKLM\', [StringComparison]::OrdinalIgnoreCase)) {
        # The list is one whose bare names Windows loads from the system folder. A name with no file there
        # loads nothing; written out, it is judged as a file missing from a folder only administrators write to.
        # Only for a key of the computer: whoever can write there can write the system folder too. In a key
        # of the user, a bare name with no file in the system folder stays an unknown file and is flagged.
        $sysDir = [Environment]::GetFolderPath('System')
        if ($wow) { $sysDir = Join-Path $env:SystemRoot 'SysWOW64' }
        if ($path -notmatch '\.[A-Za-z0-9]{2,4}$') { $path += '.dll' }
        $path = Join-Path $sysDir $path
    }
    return @{ Text = $text; Kind = $kind; Path = $path }
}

function New-PlWatchedItem {
    <#
    .SYNOPSIS
        Builds, scores and judges the inventory item for one value found in a watched startup location.
    .DESCRIPTION
        Emits nothing when the value is empty or holds the Windows default, or holds in its own subkey what
        Windows stores there (the "stock" pairs of the row), and for a row marked "hideStock" nothing for
        content that is a Windows component and not flagged. Any other content is listed, and
        flagged by the rule of its row (Get-PlWatchedVerdict). A value Palisade may change gets its action:
        remove the value, or write the default back. Both are journaled and pass the journal allowlist.
    .PARAMETER Entry
        The row of the "asep" rules table.
    .PARAMETER Key
        Registry key the value was read from.
    .PARAMETER Name
        Name of the value ('' for the default value).
    .PARAMETER Type
        Registry type of the value.
    .PARAMETER Data
        Data of the value, not expanded.
    .PARAMETER Suffix
        The subkey or value name that tells this item from its siblings; added to the item name.
    .PARAMETER AsDll
        The data is the DLL named by the "dllValue" of the row rather than the content of the row; a bare name
        then stands for the file in the system folder. (Not a parameter named Kind: PowerShell names ignore case,
        so it would be the variable $kind below.)
    .PARAMETER Resolved
        What Resolve-PlWatchedTarget gave for this value, when the caller has it already; $null when it gave
        nothing, and then no item is built.
    #>
    param($Entry, [string]$Key, [string]$Name, [string]$Type, $Data, [string]$Suffix = '', [switch]$AsDll, $Resolved)
    $rv = $Resolved
    if (-not $PSBoundParameters.ContainsKey('Resolved')) { $rv = Resolve-PlWatchedTarget -Entry $Entry -Key $Key -Data $Data -AsDll:$AsDll }
    if ($null -eq $rv) { return }
    $text = [string]$rv.Text
    $kind = [string]$rv.Kind
    $path = [string]$rv.Path
    $label = [string]$Entry.label
    if ($Suffix) { $label += ': ' + $Suffix }
    $shown = $Name
    if (-not $shown) { $shown = '(default)' }
    $it = New-PlInvItem -Kind 'Persistence' -Name $label -Path $path -Command $text -Location ($Key + ' [' + $shown + ']')
    if ($kind -eq 'path') {
        # A folder or a data file has no signature; where it points is what counts.
        $cls = Get-PlPathClass -Path $path
        $it.PathClass = $cls
        $pw = Get-PlPathWeight -Class $cls
        if ($pw -gt 0) { Add-PlReason $it $pw ('Points to ' + (Get-PlPathClassLabel $cls)) }
    }
    else { Measure-PlInvItem -Item $it -Persistence }
    if ($kind -eq 'clsid' -and [string]::Equals((Get-PlLeafName -Path $path), 'scrobj.dll', [StringComparison]::OrdinalIgnoreCase)) {
        # A script component: the server is the Windows script runtime, the code is the script the class names.
        Add-PlReason $it 40 'The class is a script component, so Windows runs the script it names'
    }
    $checkId = 'PERS-ASEP'
    if ([string]$Entry.check -eq 'PERS-WINLOGON') { $checkId = 'PERS-WINLOGON' }
    $open = @((Get-PlRules).userWritableClasses)
    $writable = ($open -contains [string]$it.PathClass)
    $payloadOrigin = ''
    $payloadClass = ''
    if ($it.Payload) {
        $payloadClass = Get-PlPathClass -Path ([string]$it.Payload)
        $payloadOrigin = [string](Get-PlSignatureInfo -Path ([string]$it.Payload)).Origin
        if ($open -contains $payloadClass) { $writable = $true }
    }
    # A file that Windows keeps from a standard user is judged like one that is not there: in a closed folder it is no
    # finding, and the check asks for elevation. Elevated it stays unknown, and that is a finding. Only a file whose
    # signature is unknown can be such a one, so the others are not asked for.
    $origin = [string]$it.Origin
    if ($kind -ne 'path' -and $origin -ceq 'Unknown' -and (Add-PlDeniedFile -Path ([string]$it.Path) -CheckIds @($checkId)) -and -not $script:Pl.IsAdmin) { $origin = 'Missing' }
    if ($it.Payload -and $payloadOrigin -ceq 'Unknown' -and (Add-PlDeniedFile -Path ([string]$it.Payload) -CheckIds @($checkId)) -and -not $script:Pl.IsAdmin) { $payloadOrigin = 'Missing' }
    $score = [int]$it.Score
    if ([bool](Get-PlField $Entry 'signedAnywhere' $false) -and @('Windows', 'Microsoft', 'ThirdParty', 'ThirdParty-WHQL') -contains [string]$it.Origin) {
        # Software installed for one user registers here from the user's profile. For a validly signed target,
        # where the file lies is a reason on the item and does not count against it in the verdict.
        $score -= (Get-PlPathWeight -Class ([string]$it.PathClass))
    }
    $v = Get-PlWatchedVerdict -Entry $Entry -Origin $origin -Score $score -PathClass ([string]$it.PathClass) -Writable $writable -HasTarget ([bool]$path) -PayloadOrigin $payloadOrigin -PayloadClass $payloadClass
    # A row with many entries that ship with Windows lists what is beyond them: content that is not flagged and
    # is a Windows component, names no file at all, or names a file that is not there, is left out.
    if (-not $v.Flag -and [bool](Get-PlField $Entry 'hideStock' $false) -and (-not $path -or @('Windows', 'Missing') -contains [string]$it.Origin)) { return }
    if ($v.Flag) {
        Set-PlInvMinSeverity $it ([string]$v.Severity) ([string]$v.Why)
        Add-PlFinding $it $checkId
    }
    elseif ($v.Why) { $it.ReasonList.Add([string]$v.Why) }
    $act = [string]$Entry.act
    if ($act -eq 'remove' -and (Test-PlInvAllowed -Path $Key -Name $Name)) {
        $it.Actions = @(New-PlRemoveValueAction -Path $Key -Name $Name -Type $Type -CheckId $checkId -Title ('Remove ' + $label))
    }
    elseif ($act -eq 'reset' -and (Test-PlInvAllowed -Path $Key -Name $Name)) {
        $rt = [string]$Entry.reset.type
        $it.Actions = @(New-PlRegAction -Label 'Reset to the default folder' -Path $Key -Name $Name -Type $rt -Desired ([pscustomobject]@{ Exists = $true; Type = $rt; Data = [string]$Entry.reset.data }) -CheckId $checkId -Title ('Reset ' + $label) -Note 'The current value is saved in the journal and can be restored.')
    }
    $note = [string](Get-PlField $Entry 'note' '')
    if ($note) { $it.Detail = $note }
    $it.NonDefault = -not (Test-PlDefaultWindows -Item $it)
    Complete-PlInvItem $it
}

function Get-PlWatchedPlaces {
    <#
    .SYNOPSIS
        Lists the registry keys that one row of the "asep" rules reads under one of its keys.
    .DESCRIPTION
        Returns @{ Places; Over }. Each place is a key path and its tail, the part below the key of the row. For
        the modes "value" and "values" the place is the key itself. For "subkeys" and "subvalues" it is every
        subkey, and the subkey "deep" of each when the row names one (only that subkey with "deepOnly"). For
        "subsubkeys" it is every subkey of every subkey, or of the subkey "mid" of every subkey. For "tree" it is
        the key and every key below it, down to "depth" levels. A row with "onlySubRe" reads only the subkeys of the
        first level whose name matches it. Over is true when a key holds more subkeys than the limit, or a tree
        more keys; the rest is then not listed.
    .PARAMETER Entry
        The row of the "asep" or "asepExtra" rules table.
    .PARAMETER Key
        One of the keys of the row.
    .PARAMETER Limit
        The most subkeys read at one level.
    #>
    param($Entry, [string]$Key, [int]$Limit = 2000)
    $mode = [string]$Entry.mode
    $places = [System.Collections.Generic.List[object]]::new()
    $over = $false
    if ($mode -in @('value', 'values')) { $places.Add(@($Key, '')) }
    elseif ($mode -eq 'tree') {
        # Breadth first, so a tree too large to read whole is cut at its deepest level.
        $depth = [int](Get-PlField $Entry 'depth' 1)
        $places.Add(@($Key, ''))
        $level = @(, @($Key, ''))
        for ($d = 1; $d -le $depth -and $level.Length -gt 0; $d++) {
            $next = [System.Collections.Generic.List[object]]::new()
            foreach ($node in $level) {
                $subs = @(Get-PlRegSubKeyNames -Path ([string]$node[0]) | Select-Object -First ($Limit + 1))
                if ($subs.Length -gt $Limit) { $over = $true }
                foreach ($sub in @($subs | Select-Object -First $Limit)) {
                    if ($places.Count -ge $Limit) { $over = $true; break }
                    $tail = [string]$sub
                    if ([string]$node[1]) { $tail = [string]$node[1] + '\' + $sub }
                    $pl = @(([string]$node[0] + '\' + $sub), $tail)
                    $places.Add($pl)
                    $next.Add($pl)
                }
            }
            $level = $next.ToArray()
        }
    }
    else {
        $deep = [string](Get-PlField $Entry 'deep' '')
        $deepOnly = [bool](Get-PlField $Entry 'deepOnly' $false)
        $mid = [string](Get-PlField $Entry 'mid' '')
        $skip = [string](Get-PlField $Entry 'skipSubRe' '')
        $only = [string](Get-PlField $Entry 'onlySubRe' '')
        $subs = @(Get-PlRegSubKeyNames -Path $Key | Select-Object -First ($Limit + 1))
        if ($subs.Length -gt $Limit) { $over = $true }
        foreach ($sub in @($subs | Select-Object -First $Limit)) {
            if ($skip -and (Test-PlRegex -Text ([string]$sub) -Pattern $skip)) { continue }
            if ($only -and -not (Test-PlRegex -Text ([string]$sub) -Pattern $only)) { continue }
            if ($mode -eq 'subsubkeys') {
                $at = [string]$sub
                if ($mid) { $at += '\' + $mid }
                $inner = @(Get-PlRegSubKeyNames -Path ($Key + '\' + $at) | Select-Object -First ($Limit + 1))
                if ($inner.Length -gt $Limit) { $over = $true }
                foreach ($s2 in @($inner | Select-Object -First $Limit)) { $places.Add(@(($Key + '\' + $at + '\' + $s2), ($at + '\' + $s2))) }
                continue
            }
            if (-not ($deep -and $deepOnly)) { $places.Add(@(($Key + '\' + $sub), [string]$sub)) }
            if ($deep) { $places.Add(@(($Key + '\' + $sub + '\' + $deep), ([string]$sub + '\' + $deep))) }
        }
    }
    return [pscustomobject]@{ Places = $places; Over = $over }
}

function ConvertFrom-PlPackedPath {
    <#
    .SYNOPSIS
        Returns the DLL path at the start of a packed Winsock catalog entry, or '' when the data has none.
    .DESCRIPTION
        A protocol entry of the Winsock catalog is one binary value that begins with the path of the provider
        DLL as single-byte text, ended by a zero byte. Data that does not begin with something shaped like a
        DLL path gives '': the entry is then not listed, instead of being judged on a guess.
    .PARAMETER Type
        Registry type of the value.
    .PARAMETER Data
        Data of the value as Get-PlRegValues returns it (base64 for a binary value).
    #>
    param([string]$Type, $Data)
    if ($Type -ne 'Binary' -or -not $Data) { return '' }
    $bytes = $null
    try { $bytes = [Convert]::FromBase64String([string]$Data) } catch { return '' }
    $n = 0
    while ($n -lt $bytes.Length -and $n -lt 520 -and $bytes[$n] -ne 0) { $n++ }
    if ($n -lt 5 -or $n -ge 520) { return '' }
    $text = [System.Text.Encoding]::ASCII.GetString($bytes, 0, $n)
    if ($text -notmatch '^(?:%[A-Za-z]{1,32}%|[A-Za-z]:)\\[\x20-\x7e]{1,500}\.[Dd][Ll][Ll]$') { return '' }
    return $text
}

function Split-PlWatchedList {
    <#
    .SYNOPSIS
        Returns the elements of a registry value that holds a list, each one once, in their order.
    .DESCRIPTION
        The strings of a multi-string value are elements by themselves; every string is also split at the
        separator characters of the row. At most 1,000 elements are returned, and when there are more the check
        says that the rest was not read (1.33.0; before, what stood behind the first 64 was passed over). The names
        are written to the output one by one: wrap the call in @( ).
    .PARAMETER Data
        Data of the value.
    .PARAMETER Separators
        The characters that separate elements.
    .PARAMETER CheckId
        The check that reads the value.
    .PARAMETER Where
        The registry value, for the message.
    #>
    param($Data, [string]$Separators, [string]$CheckId = 'PERS-ASEP', [string]$Where = 'A registry value')
    $out = [System.Collections.Generic.List[string]]::new()
    $seen = (New-PlMap)
    foreach ($d in @($Data)) {
        foreach ($part in ([string]$d).Split($Separators.ToCharArray())) {
            $t = $part.Trim()
            if (-not $t -or $seen.ContainsKey($t.ToUpperInvariant())) { continue }
            if ($out.Count -ge 1000) {
                Add-PlInvError -CheckIds @($CheckId) -Message ('{0} lists more than 1,000 names; the rest was not read.' -f $Where)
                return $out.ToArray()
            }
            $seen[$t.ToUpperInvariant()] = $true
            $out.Add($t)
        }
    }
    return $out.ToArray()
}

function Get-PlWatchedSpec {
    <#
    .SYNOPSIS
        Reads once what Get-PlWatchedContent needs from a row of the "asep" rules, for all the keys the row reads.
    .DESCRIPTION
        A row can read thousands of keys (every subkey of a list of classes). Its mode, its datum, the names it
        reads and its other fields are the same for each, and reading them for each key cost about a third of
        the time of the Persistence part in Windows PowerShell 5.1 (1.26.0).
    .PARAMETER Entry
        The row of the "asep" or "asepExtra" rules table.
    #>
    param($Entry)
    $mode = [string]$Entry.mode
    $names = @($Entry.names | ForEach-Object { [string]$_ })
    return @{
        Mode     = $mode
        Datum    = [string](Get-PlField $Entry 'datum' 'data')
        Names    = $names
        SkipName = [string](Get-PlField $Entry 'skipNameRe' '')
        Packed   = [bool](Get-PlField $Entry 'packed' $false)
        # Only the values the row names are read, and a value's name is added to the item's when the row reads more than one.
        OnlyNamed = ($mode -in @('value', 'subkeys', 'subsubkeys', 'tree'))
        NameSuffix = ($mode -in @('values', 'subvalues') -or $names.Length -gt 1)
    }
}

function Get-PlWatchedContent {
    <#
    .SYNOPSIS
        Emits what one row of the "asep" rules reads at one place: @{ Key; Name; Type; Data; Suffix }.
    .DESCRIPTION
        The content is the data of a value, unless the row says otherwise with "datum": "name" takes the name
        of each value (a list of class ids written as value names), "key" the name of the subkey itself, and
        "keyor" the default value of the subkey when that is a class id and the name of the subkey when not
        (shell handlers are registered both ways). A row marked "packed" gets the DLL path out of a Winsock
        catalog entry. The scan judges this content; a reference snapshot records it as it is.
    .PARAMETER Entry
        The row of the "asep" or "asepExtra" rules table.
    .PARAMETER Path
        Registry key to read, from Get-PlWatchedPlaces.
    .PARAMETER Tail
        The part of the path below the key of the row.
    .PARAMETER Spec
        What Get-PlWatchedSpec read from the row, when the caller has it already.
    #>
    param($Entry, [string]$Path, [string]$Tail, $Spec)
    if ($null -eq $Spec) { $Spec = Get-PlWatchedSpec -Entry $Entry }
    $datum = $Spec.Datum
    if ($datum -in @('key', 'keyor')) {
        $leaf = $Tail
        $at = $Tail.LastIndexOf('\', [StringComparison]::Ordinal)
        if ($at -ge 0) { $leaf = $Tail.Substring($at + 1) }
        $text = $leaf
        if ($datum -eq 'keyor') {
            $dv = ([string](Get-PlRegValue -Path $Path -Name '' -Default '')).Trim()
            if ($dv -match '^\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$') { $text = $dv }
        }
        [pscustomobject]@{ Key = $Path; Name = ''; Type = 'String'; Data = $text; Suffix = $Tail }
        return
    }
    $names = $Spec.Names
    $skipName = $Spec.SkipName
    $packed = $Spec.Packed
    $onlyNamed = $Spec.OnlyNamed
    $nameSuffix = $Spec.NameSuffix
    if ($onlyNamed) { $vals = @(Get-PlRegValues -Path $Path -Names $names) } else { $vals = @(Get-PlRegValues -Path $Path) }
    foreach ($v in $vals) {
        $vn = [string]$v.Name
        if ($onlyNamed -and -not ($names -contains $vn)) { continue }
        if ($skipName -and (Test-PlRegex -Text $vn -Pattern $skipName)) { continue }
        $suffix = $Tail
        if ($nameSuffix) {
            if ($suffix) { $suffix += '\' }
            if ($vn) { $suffix += $vn } else { $suffix += '(default)' }
        }
        $data = $v.Data
        if ($datum -eq 'name') { $data = $vn }
        elseif ($packed) { $data = ConvertFrom-PlPackedPath -Type ([string]$v.Type) -Data $v.Data }
        [pscustomobject]@{ Key = $Path; Name = $vn; Type = [string]$v.Type; Data = $data; Suffix = $suffix }
    }
}

function Get-PlWatchedTargetOnce {
    <#
    .SYNOPSIS
        Resolve-PlWatchedTarget, once for each different content of a row.
    .DESCRIPTION
        1.35.0 (R-562): 400 of the 886 values the rows read on Windows 11 26H2 are the signature and trust providers, which
        name about ten DLLs over and over. Of the key only three things count (see Resolve-PlWatchedTarget): whether it is one of the
        32-bit view, whether it is one of the computer, and the "stock" pairs of the row, so a row with those is not remembered,
        nor is a value that is not text.
    .PARAMETER Known
        What this row gave so far; filled here.
    #>
    param($Entry, [string]$Key, $Data, [switch]$AsDll, $Known)
    if ($Data -isnot [string] -or $null -ne (Get-PlField $Entry 'stock')) { return (Resolve-PlWatchedTarget -Entry $Entry -Key $Key -Data $Data -AsDll:$AsDll) }
    $id = '{0}|{1}|{2}|{3}' -f [bool]$AsDll, ($Key -match '(?i)\\WOW6432Node\\'), $Key.StartsWith('HKLM\', [StringComparison]::OrdinalIgnoreCase), $Data
    if (-not $Known.ContainsKey($id)) { $Known[$id] = Resolve-PlWatchedTarget -Entry $Entry -Key $Key -Data $Data -AsDll:$AsDll }
    return $Known[$id]
}

function Get-PlWatchedItems {
    <#
    .SYNOPSIS
        Lists what is found in the startup and load locations beyond what a default Windows holds there.
    .DESCRIPTION
        Reads every row of the "asep" rules table: one value, every value, or the values of every subkey. A
        value that holds a list is judged element by element when the row says so. A location with more
        entries than the limit is not read to the end, and the check that depends on it is marked as not fully
        evaluated instead of passing.
        In two passes: the first reads every location and names the file of each value (Resolve-PlWatchedTarget),
        the signatures of those files are verified together (Invoke-PlSignaturePrefetch), and the second builds
        the items in the order the values were read. One by one, the signatures took a quarter of the time of the
        Persistence part (261 files, 4.3 s, on Windows 11 26H2 in Windows PowerShell 5.1, 1.26.0).
        A row marked "hideStock" leaves out what is a component of Windows. Content that was left out once is left out again
        without being judged anew (1.35.0, R-562). The name of the item is part of that judgement (a remote access tool, a text
        direction control), so the name counts too, without the class ids in it, which can name nothing.
    #>
    $limit = 2000
    $guid = '\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}'
    $readFor = $script:Pl.ReadFor
    $work = [System.Collections.Generic.List[object]]::new()
    try {
        foreach ($e in @((Get-PlRules).asep)) {
            if ([string]$e.mode -eq 'special') { continue }
            $each = [string](Get-PlField $e 'each' '')
            # A key of the row that could not be read leaves the check of the row unanswered, not every check of the
            # part (1.24.1): the verifier DLLs of Image File Execution Options are read for PERS-ASEP alone.
            $script:Pl.ReadFor = @([string]$e.check)
            $spec = Get-PlWatchedSpec -Entry $e
            $known = New-PlMap
            foreach ($key in @($e.keys)) {
                $pl = Get-PlWatchedPlaces -Entry $e -Key ([string]$key) -Limit $limit
                $over = [bool]$pl.Over
                $seen = 0
                foreach ($p in $pl.Places) {
                    foreach ($c in @(Get-PlWatchedContent -Entry $e -Path ([string]$p[0]) -Tail ([string]$p[1]) -Spec $spec)) {
                        $seen++
                        if ($seen -gt $limit) { $over = $true; break }
                        if (-not $each) {
                            $dllName = [string](Get-PlField $e 'dllValue' '')
                            if ($dllName) {
                                # The value read names a function of the DLL in this value (Windows 11 24H2's
                                # compatibility telemetry): the DLL is what runs, so it is judged.
                                $dll = ([string](Get-PlRegValue -Path ([string]$c.Key) -Name $dllName -Default '')).Trim()
                                if ($dll) {
                                    $work.Add(@{ Entry = $e; Key = [string]$c.Key; Name = $dllName; Type = 'String'; Data = $dll; Suffix = [string]$c.Suffix; AsDll = $true
                                            Resolved = (Get-PlWatchedTargetOnce -Entry $e -Key ([string]$c.Key) -Data $dll -AsDll -Known $known) })
                                    continue
                                }
                            }
                            $work.Add(@{ Entry = $e; Key = [string]$c.Key; Name = [string]$c.Name; Type = [string]$c.Type; Data = $c.Data; Suffix = [string]$c.Suffix; AsDll = $false
                                    Resolved = (Get-PlWatchedTargetOnce -Entry $e -Key ([string]$c.Key) -Data $c.Data -Known $known) })
                            continue
                        }
                        $from = [string]$c.Key + ' [' + [string]$c.Name + ']'
                        foreach ($part in @(Split-PlWatchedList -Data $c.Data -Separators $each -CheckId ([string]$e.check) -Where $from)) {
                            $sfx = [string]$c.Suffix
                            if ($sfx) { $sfx += ': ' }
                            $work.Add(@{ Entry = $e; Key = [string]$c.Key; Name = [string]$c.Name; Type = [string]$c.Type; Data = $part; Suffix = ($sfx + $part); AsDll = $false
                                    Resolved = (Get-PlWatchedTargetOnce -Entry $e -Key ([string]$c.Key) -Data $part -Known $known) })
                        }
                    }
                    if ($over) { break }
                }
                if ($over) {
                    Add-PlInvError -CheckIds @('PERS-ASEP', 'PERS-WINLOGON') -Message ('{0} holds more than {1:N0} entries; the rest was not read.' -f $key, $limit)
                }
            }
        }
        Invoke-PlSignaturePrefetch -Paths @(foreach ($w in $work) { if ($null -ne $w.Resolved -and $w.Resolved.Path) { [string]$w.Resolved.Path } })
        $left = New-PlMap
        foreach ($w in $work) {
            if ($null -eq $w.Resolved) { continue }
            $script:Pl.ReadFor = @([string]$w.Entry.check)
            $same = ''
            if ([bool](Get-PlField $w.Entry 'hideStock' $false)) {
                $same = @([string]$w.Entry.id, [string]$w.Resolved.Kind, [string]$w.Resolved.Path, [string]$w.Resolved.Text, ([regex]::Replace([string]$w.Suffix, $guid, ''))) -join "`n"
                if ($left.ContainsKey($same)) { continue }
            }
            $it = New-PlWatchedItem -Entry $w.Entry -Key $w.Key -Name $w.Name -Type $w.Type -Data $w.Data -Suffix $w.Suffix -AsDll:([bool]$w.AsDll) -Resolved $w.Resolved
            if ($null -ne $it) { $it } elseif ($same) { $left[$same] = $true }
        }
    }
    finally { $script:Pl.ReadFor = $readFor }
}

function Get-PlNetworkProviderItems {
    <#
    .SYNOPSIS
        Lists the network providers Windows loads at sign-in, judged by the "netprovider" row of the rules.
    .DESCRIPTION
        Windows calls every provider named in ProviderOrder with the name and password of the user who signs
        in (ATT&CK T1556.008). The DLL of each provider is the ProviderPath value under its service key. The
        providers Windows ships are signed as Windows components and are listed without a flag.
    #>
    $entry = $null
    foreach ($e in @((Get-PlRules).asep)) { if ([string]$e.id -eq 'netprovider') { $entry = $e } }
    if ($null -eq $entry) { return }
    $seen = (New-PlMap)
    foreach ($order in @('HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order', 'HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\HwOrder')) {
        $list = [string](Get-PlRegValue -Path $order -Name 'ProviderOrder' -Default '')
        foreach ($name in @(Split-PlWatchedList -Data $list -Separators ',' -Where ($order + ' [ProviderOrder]'))) {
            if ($name.Length -gt 256 -or $seen.ContainsKey($name.ToUpperInvariant())) { continue }
            $seen[$name.ToUpperInvariant()] = $true
            $key = 'HKLM\SYSTEM\CurrentControlSet\Services\' + $name + '\NetworkProvider'
            $st = $null
            try { $st = Get-PlRegState -Path $key -Name 'ProviderPath' }
            catch {
                Add-PlInvError -CheckIds @('PERS-ASEP') -Message ('The network provider {0} could not be read: {1}' -f $name, $_.Exception.Message)
                continue
            }
            if (-not $st.Exists) { continue }
            New-PlWatchedItem -Entry $entry -Key $key -Name 'ProviderPath' -Type ([string]$st.Type) -Data $st.Data -Suffix $name
        }
    }
}

function Get-PlTerminalDefaultCommand {
    <#
    .SYNOPSIS
        Returns the command line of the default profile in the settings of Windows Terminal, or ''.
    .DESCRIPTION
        Pure. The profile whose guid is defaultProfile, in profiles.list or in profiles as a list; its commandline,
        or that of profiles.defaults. A profile that a source generates (WSL, Azure) has none: '' then, as for
        settings that cannot be read as JSON.
    .PARAMETER Text
        The settings, with their comments already taken out (Remove-PlJsonComments).
    #>
    param([string]$Text)
    try { $j = ConvertFrom-PlJson -Json $Text } catch { return '' }
    $def = ([string](Get-PlField $j 'defaultProfile' '')).Trim()
    $profs = Get-PlField $j 'profiles'
    $list = @()
    $defaults = $null
    # profiles is either an object with list and defaults, or the list itself (a list of one comes back as that one).
    if ($null -ne $profs -and ($null -ne (Get-PlField $profs 'list') -or $null -ne (Get-PlField $profs 'defaults'))) {
        $list = @(Get-PlList (Get-PlField $profs 'list')); $defaults = Get-PlField $profs 'defaults'
    }
    elseif ($null -ne $profs) { $list = @(Get-PlList $profs) }
    $p = $null
    foreach ($x in $list) {
        if ($null -eq $x) { continue }
        if ($def -and ([string](Get-PlField $x 'guid' '')).Trim() -ieq $def) { $p = $x; break }
    }
    if ($null -eq $p -and -not $def -and $list.Count -gt 0) { $p = $list[0] }
    $cmd = ''
    if ($null -ne $p) { $cmd = [string](Get-PlField $p 'commandline' '') }
    if (-not $cmd -and $null -ne $p -and -not (Get-PlField $p 'source' '') -and $null -ne $defaults) { $cmd = [string](Get-PlField $defaults 'commandline' '') }
    return $cmd.Trim()
}

function Test-PlPlainShellCommand {
    <#
    .SYNOPSIS
        Whether a command line only opens a shell: cmd, Windows PowerShell, PowerShell or WSL with no arguments,
        or WSL with only the distribution and start folder.
    .PARAMETER Command
        The command line.
    #>
    param([string]$Command)
    $c = $Command.Trim()
    $exe = ''
    $rest = ''
    if ($c.StartsWith('"', [StringComparison]::Ordinal)) {
        $e = $c.IndexOf('"', 1, [StringComparison]::Ordinal)
        if ($e -lt 0) { return $false }
        $exe = $c.Substring(1, $e - 1); $rest = $c.Substring($e + 1).Trim()
    }
    else {
        $sp = $c.IndexOf(' ', [StringComparison]::Ordinal)
        if ($sp -lt 0) { $exe = $c } else { $exe = $c.Substring(0, $sp); $rest = $c.Substring($sp + 1).Trim() }
    }
    $leaf = [System.IO.Path]::GetFileName($exe).ToLowerInvariant()
    if ($leaf -notin @('cmd.exe', 'cmd', 'powershell.exe', 'powershell', 'pwsh.exe', 'pwsh', 'wsl.exe', 'wsl')) { return $false }
    if (-not $rest) { return $true }
    if ($leaf -like 'wsl*') { return ($rest -match '^(?i)(?:(?:-d|--distribution)\s+[\w.-]+|~|--cd\s+~)(?:\s+(?:(?:-d|--distribution)\s+[\w.-]+|~|--cd\s+~))*$') }
    if ($leaf -like 'pwsh*' -or $leaf -like 'powershell*') { return ($rest -match '^(?i)(?:-nologo|-noexit)(?:\s+(?:-nologo|-noexit))*$') }
    return $false
}

function Test-PlStarterName {
    <#
    .SYNOPSIS
        Whether the original name in the version resource of an accessibility program is that of a program that
        starts others: a shell, Task Manager, or one of the LOLBin list (1.33.0; before, eleven names).
    .DESCRIPTION
        That any name but the expected one is a finding was left out: Windows gives some of the accessibility
        programs an original name unlike their file name, and there is no list of them by Microsoft.
    .PARAMETER OriginalName
        The original file name.
    #>
    param([string]$OriginalName)
    $rules = Get-PlRules
    $n = $OriginalName.Trim().ToLowerInvariant() -replace '\.mui$', ''
    if (-not $n -or (Test-PlExactIn -Text $n -List @($rules.accessibility))) { return $false }
    return (Test-PlExactIn -Text $n -List (@('taskmgr.exe') + @($rules.lolbins) + @($rules.openers)))
}

function Test-PlAnswerFilePassword {
    <#
    .SYNOPSIS
        Returns $true when the text of an answer file (unattend.xml, sysprep.inf in XML) holds a password.
    .DESCRIPTION
        Pure. A password stands in <Value> under <Password> or <AdministratorPassword>, and as the text of
        <Password> under <Credentials>, or of <MachinePassword>, for joining a domain (1.33.0,
        https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/microsoft-windows-unattendedjoin-identification-credentials-password).
        Setup writes *SENSITIVE*DATA*DELETED* in the place of a password in the copy it keeps: that is none.
    .PARAMETER Text
        The text of the file.
    #>
    param([string]$Text)
    $skip = '(?:\s|<!--.*?-->|<(?:\w+:)?PlainText\b[^>]*>[^<]*</(?:\w+:)?PlainText\s*>)*'
    $re = '(?is)<(?:\w+:)?(?:Administrator|Machine)?Password\b[^>]*(?<!/)>' + $skip + '(?:<(?:\w+:)?Value\b[^>]*(?<!/)>\s*)?(?:<!\[CDATA\[\s*)?(?!\*SENSITIVE\*DATA\*DELETED\*)[^<\s]'
    return (Test-PlRegex -Text $Text -Pattern $re)
}

function Get-PlUserFileStarts {
    <#
    .SYNOPSIS
        Lists what files of each user start at sign-in or with WSL 2 (PERS-ASEP).
    .DESCRIPTION
        Windows Terminal starts at sign-in when its settings say so (startOnUserLogin), and then runs the command
        line in startupActions, or with none the command line of its default profile (1.24.0); .wslconfig can make WSL 2 start a Linux kernel, kernel modules or kernel options
        of its own (docs/REVIEW.md, 1.21.0). The settings of Windows Terminal are JSON with comments.
    #>
    foreach ($pd in @(Get-PlProfileDirs)) {
        foreach ($rel in @('AppData\Local\Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState\settings.json',
                'AppData\Local\Packages\Microsoft.WindowsTerminalPreview_8wekyb3d8bbwe\LocalState\settings.json',
                'AppData\Local\Packages\Microsoft.WindowsTerminalCanary_8wekyb3d8bbwe\LocalState\settings.json',
                'AppData\Local\Microsoft\Windows Terminal\settings.json')) {
            $f = Join-Path $pd $rel
            if (-not (Test-PlOnDisk -Path $f)) { continue }
            $txt = Remove-PlJsonComments -Text (Read-PlTextHead -Path $f -Max 1048576 -CheckIds @('PERS-ASEP'))
            if ($txt -notmatch '"startOnUserLogin"\s*:\s*true\b') { continue }
            $m = [regex]::Match($txt, '"startupActions"\s*:\s*"((?:[^"\\]|\\.)*)"')
            if (-not $m.Success) {
                # 1.24.0: without startupActions, Terminal opens its default profile at sign-in, and that profile's
                # command line runs. A shell with no arguments only opens a window; anything more is listed.
                $cmd = Get-PlTerminalDefaultCommand -Text $txt
                if (-not $cmd -or (Test-PlPlainShellCommand -Command $cmd)) { continue }
                $it = New-PlInvItem -Kind 'Persistence' -Name ('Windows Terminal at sign-in: ' + $cmd) -Path (Resolve-PlBarePath (Get-PlExecutablePath -Command $cmd)) -Command $cmd -Location ($f + ' [defaultProfile commandline]')
                [void](Add-PlTextHits -Item $it -Text $cmd)
                Set-PlInvMinSeverity $it 'Medium' 'Windows Terminal starts at every sign-in and runs the command line of its default profile'
                Add-PlFinding $it 'PERS-ASEP'
                $it.Detail = 'Set in the settings of Windows Terminal (Startup, Launch on machine startup, and the command line of the default profile). Expected when this user chose it; otherwise turn off startOnUserLogin or set the profile back to a plain shell.'
                $it.Origin = 'File'
                $it.NonDefault = $true
                Complete-PlInvItem $it
                continue
            }
            $act = $m.Groups[1].Value
            try { $act = [string](@(ConvertFrom-PlJson -Json ('["' + $act + '"]'))[0]) } catch { Write-PlLog ('Windows Terminal startupActions not decoded: ' + $_.Exception.Message) }
            if (-not $act.Trim()) { continue }
            $it = New-PlInvItem -Kind 'Persistence' -Name ('Windows Terminal at sign-in: ' + $act) -Path $f -Command $act -Location ($f + ' [startupActions]')
            [void](Add-PlTextHits -Item $it -Text $act)
            Set-PlInvMinSeverity $it 'Medium' 'Windows Terminal starts at every sign-in and runs these commands'
            Add-PlFinding $it 'PERS-ASEP'
            $it.Detail = 'Set in the settings of Windows Terminal (Startup, Launch on machine startup, and the startupActions setting). Expected when this user chose it; otherwise remove startupActions or turn off startOnUserLogin.'
            $it.Origin = 'File'
            $it.NonDefault = $true
            Complete-PlInvItem $it
        }
        $wc = Join-Path $pd '.wslconfig'
        if (-not (Test-PlOnDisk -Path $wc)) { continue }
        $sect = ''
        foreach ($line in ((Read-PlTextHead -Path $wc -Max 65536 -CheckIds @('PERS-ASEP')) -split "`r?`n")) {
            $l = $line.Trim()
            if ($l -match '^\[([^\]]+)\]') { $sect = $Matches[1].Trim().ToLowerInvariant(); continue }
            if ($sect -ne 'wsl2' -or $l -notmatch '^(?i)(kernel|kernelModules|kernelCommandLine)\s*=\s*(.*)$') { continue }
            $key = $Matches[1]
            $val = ($Matches[2] -replace '\s#.*$', '').Trim().Trim('"')
            if (-not $val) { continue }
            $it = New-PlInvItem -Kind 'Persistence' -Name ('WSL 2 ' + $key + ': ' + $val) -Command $val -Location ($wc + ' [wsl2] ' + $key)
            if ($key -ieq 'kernelCommandLine') { Set-PlInvMinSeverity $it 'Low' 'WSL 2 starts its Linux kernel with options of this user' }
            else {
                $it.Path = $val.Replace('\\', '\')
                Set-PlInvMinSeverity $it 'Medium' 'WSL 2 starts a Linux kernel, or kernel modules, from this file instead of the ones Microsoft ships'
            }
            Add-PlFinding $it 'PERS-ASEP'
            $it.Detail = 'Developers set this on purpose. On a PC where nobody builds Linux kernels, a kernel of its own runs code beside every Linux distribution that no Windows tool sees: delete the line from .wslconfig.'
            $it.Origin = 'File'
            $it.NonDefault = $true
            Complete-PlInvItem $it
        }
    }
}

function Get-PlInvWmiSubscriptions {
    <#
    .SYNOPSIS
        Lists the permanent WMI event consumers of one namespace that Windows does not install itself, under
        PERS-WMI, each with the filters bound to it and an action that removes it.
    .PARAMETER Namespace
        root\subscription or root\default.
    #>
    param([string]$Namespace)
    $ns = $Namespace.Replace('\', '/')
    # A read error names the namespace, except root\subscription, whose text is as it was before 1.27.0.
    $where = ''
    if ($Namespace -ne 'root\subscription') { $where = ' in ' + $Namespace }
    try {
        $consumers = @(Get-CimInstance -Namespace $ns -ClassName '__EventConsumer' -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)
        # Which filter starts a consumer is detail: a consumer is a finding with or without it. Before 1.13.0 a
        # list of bindings or filters that could not be read left an empty "Bound filters: ; query:".
        $bindings = @()
        $filters = (New-PlMap)
        $wmiUnread = ''
        # A namespace without consumers has no subscription; its bindings and filters are not read.
        if ($consumers.Count -eq 0) { return }
        try {
            $bindings = @(Get-CimInstance -Namespace $ns -ClassName '__FilterToConsumerBinding' -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)
            foreach ($f in @(Get-CimInstance -Namespace $ns -ClassName '__EventFilter' -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)) { $filters[[string]$f.Name] = [string]$f.Query }
        }
        catch {
            $wmiUnread = $_.Exception.Message
            Write-PlLog ('WMI subscription bindings or filters' + $where + ' could not be read: ' + $wmiUnread) 'Warn'
        }
        foreach ($c in $consumers) {
            $cls = [string]$c.CimClass.CimClassName
            $name = [string]$c.Name
            if (Test-PlWmiBenign -Class $cls -Name $name -Command ([string](Get-PlField $c 'CommandLineTemplate' '')) -Namespace $Namespace) { continue }
            $cmd = ''
            $path = ''
            if ($cls -eq 'CommandLineEventConsumer') {
                $cmd = [string]$c.CommandLineTemplate
                $path = [string]$c.ExecutablePath
                if (-not $path) { $path = Resolve-PlBarePath (Get-PlExecutablePath -Command $cmd) }
            }
            elseif ($cls -eq 'ActiveScriptEventConsumer') {
                $txt = [string]$c.ScriptText
                if ($txt.Length -gt 300) { $txt = $txt.Substring(0, 300) + '...' }
                $cmd = ('{0} {1} {2}' -f $c.ScriptingEngine, $c.ScriptFileName, $txt).Trim()
            }
            # A binding belongs to this consumer by name and by class: two classes can each have a consumer of one name.
            $bound = [System.Collections.Generic.List[string]]::new()
            foreach ($b in $bindings) {
                $ref = Get-PlWmiRef -Ref (Get-PlField $b 'Consumer')
                if (-not [string]::Equals([string]$ref.Name, $name, [StringComparison]::OrdinalIgnoreCase)) { continue }
                if ($ref.Class -and -not [string]::Equals([string]$ref.Class, $cls, [StringComparison]::OrdinalIgnoreCase)) { continue }
                $bound.Add([string](Get-PlWmiRef -Ref (Get-PlField $b 'Filter')).Name)
            }
            $q = @($bound | ForEach-Object { $filters[$_] }) -join ' | '
            $detail = 'Bound filters: ' + ($bound -join ', ') + '; query: ' + $q
            if ($wmiUnread) { $detail = 'Bound filters: not read (' + $wmiUnread + ')' }
            $it = New-PlInvItem -Kind 'WMI' -Name ($cls + ' ' + $name) -Path $path -Command $cmd -Location $Namespace -Detail $detail
            Measure-PlInvItem -Item $it -Persistence
            if ($cls -in @('CommandLineEventConsumer', 'ActiveScriptEventConsumer')) { Set-PlInvMinSeverity $it 'High' 'WMI subscription runs code (fileless persistence)' }
            else { Set-PlInvMinSeverity $it 'Low' 'Non-default WMI event consumer' }
            Add-PlFinding $it 'PERS-WMI'
            $it.NonDefault = $true
            if ($cls -match '^[A-Za-z_][A-Za-z0-9_]{0,127}$' -and $name) {
                # A target in root\subscription names no namespace, as before 1.27.0, so its journal key stays the same.
                $wt = [pscustomobject]@{ kind = 'WmiSub'; class = $cls; name = $name }
                if ($Namespace -ne 'root\subscription') { $wt = [pscustomobject]@{ kind = 'WmiSub'; class = $cls; name = $name; namespace = $Namespace } }
                $it.Actions = @(New-PlRemovalAction -Label 'Remove WMI subscription' -Target $wt -CheckId 'PERS-WMI' -Title ('Remove the WMI subscription ' + $name) -Note 'The consumer, its bindings and the filters nothing else uses are removed; the journal entry keeps the full definition')
            }
            Complete-PlInvItem $it
        }
    }
    catch {
        Write-PlLog ('WMI subscription check failed' + $where + ': ' + $_.Exception.Message) 'Warn'
        Add-PlInvError -CheckIds @('PERS-WMI') -Message ('WMI event subscriptions' + $where + ' could not be read: ' + $_.Exception.Message)
    }
}

function Test-PlSameComServer {
    <#
    .SYNOPSIS
        Whether the per-user server of a COM class is the one the machine registers for it (1.28.2).
    .DESCRIPTION
        Pure. Both as stored, unexpanded, then expanded (Expand-PlEnv, so a %USERPROFILE% of the user's value is
        their folder), compared without regard to case or the blanks around them. The program and its arguments
        must both match: the same program with other arguments can do something else. No machine server is no
        match.
    .PARAMETER User
        The default value of InprocServer32 or LocalServer32 under HKCU\Software\Classes\CLSID\{class}.
    .PARAMETER Machine
        The same value under HKLM\SOFTWARE\Classes\CLSID\{class}.
    #>
    param([string]$User, [string]$Machine)
    if (-not $User -or -not $Machine) { return $false }
    return [string]::Equals((Expand-PlEnv $User).Trim(), (Expand-PlEnv $Machine).Trim(), [StringComparison]::OrdinalIgnoreCase)
}

function Test-PlSameComClass {
    <#
    .SYNOPSIS
        Whether a per-user COM registration loads the same code as the one of the machine (1.32.0).
    .DESCRIPTION
        The server (Test-PlSameComServer) and, for a class written in .NET, CodeBase, Assembly and Class too. The
        server of every such class is mscoree.dll, and those three values say which file it loads: before 1.32.0
        a CodeBase in the user's registration was taken for no change.
    .PARAMETER User
        The key of the per-user server.
    .PARAMETER Machine
        The key of the machine's server.
    #>
    param([string]$User, [string]$Machine)
    if (-not (Test-PlSameComServer -User ([string](Get-PlRegValue -Path $User -Name '' -Raw)) -Machine ([string](Get-PlRegValue -Path $Machine -Name '' -Raw)))) { return $false }
    foreach ($n in @('CodeBase', 'Assembly', 'Class')) {
        $u = [string](Get-PlRegValue -Path $User -Name $n -Default '')
        if ($u -and -not [string]::Equals($u.Trim(), ([string](Get-PlRegValue -Path $Machine -Name $n -Default '')).Trim(), [StringComparison]::OrdinalIgnoreCase)) { return $false }
    }
    return $true
}

function Get-PlInvPersistence {
    <#
    .SYNOPSIS
        Lists other persistence points: IFEO, Winlogon, AppInit, LSA packages, WMI, netsh, print, time
        providers and more.
    #>
    $rules = Get-PlRules
    $sys = [Environment]::GetFolderPath('System')
    $nt = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion'

    # Since 1.32.0 each section below says which checks its registry reads are for ($script:Pl.ReadFor): a key that
    # denies reading then leaves only those unanswered, and not the fifteen checks of this part. Get-PlInventory sets
    # it back, also when this part fails. RA-RMM is among them where a program is rated.

    # Winlogon shell / userinit
    $script:Pl.ReadFor = @('PERS-WINLOGON', 'RA-RMM')
    $wl = $nt + '\Winlogon'
    $shellVal = [string](Get-PlRegValue -Path $wl -Name 'Shell' -Default '')
    if ($shellVal -and $shellVal.Trim() -notmatch '^(?i)explorer(?:\.exe)?$') {
        $it = New-PlInvItem -Kind 'Persistence' -Name 'Winlogon Shell' -Path (Resolve-PlBarePath (Get-PlExecutablePath -Command $shellVal)) -Command $shellVal -Location $wl
        Measure-PlInvItem -Item $it -Persistence
        Set-PlInvMinSeverity $it 'High' 'Winlogon Shell is not explorer.exe'
        Add-PlFinding $it 'PERS-WINLOGON'
        $it.Actions = @(New-PlRegAction -Label 'Reset to explorer.exe' -Path $wl -Name 'Shell' -Type 'String' -Desired ([pscustomobject]@{ Exists = $true; Type = 'String'; Data = 'explorer.exe' }) -CheckId 'PERS-WINLOGON' -Title 'Reset Winlogon Shell')
        $it.NonDefault = $true
        Complete-PlInvItem $it
    }
    $ui = [string](Get-PlRegValue -Path $wl -Name 'Userinit' -Default '')
    $uiDefault = Join-Path $sys 'userinit.exe'
    $uiParts = @($ui.Split(',') | ForEach-Object { (Expand-PlEnv $_.Trim()).Trim('"') } | Where-Object { $_ })
    if ($ui -and ($uiParts.Count -ne 1 -or -not [string]::Equals($uiParts[0], $uiDefault, [StringComparison]::OrdinalIgnoreCase))) {
        $it = New-PlInvItem -Kind 'Persistence' -Name 'Winlogon Userinit' -Command $ui -Location $wl
        $other = @($uiParts | Where-Object { -not [string]::Equals($_, $uiDefault, [StringComparison]::OrdinalIgnoreCase) })
        if ($other.Count -gt 0) { $it.Path = Resolve-PlBarePath (Get-PlExecutablePath -Command $other[0]) }
        Measure-PlInvItem -Item $it -Persistence
        Set-PlInvMinSeverity $it 'High' 'Winlogon Userinit launches more than userinit.exe'
        Add-PlFinding $it 'PERS-WINLOGON'
        $it.Actions = @(New-PlRegAction -Label 'Reset to userinit.exe' -Path $wl -Name 'Userinit' -Type 'String' -Desired ([pscustomobject]@{ Exists = $true; Type = 'String'; Data = ($uiDefault + ',') }) -CheckId 'PERS-WINLOGON' -Title 'Reset Winlogon Userinit')
        $it.NonDefault = $true
        Complete-PlInvItem $it
    }
    $hkcuWl = 'HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $us = Read-PlRegState -Path $hkcuWl -Name 'Shell'
    if ($us.Exists) {
        $it = New-PlInvItem -Kind 'Persistence' -Name 'Per-user Winlogon Shell' -Path (Resolve-PlBarePath (Get-PlExecutablePath -Command ([string]$us.Data))) -Command ([string]$us.Data) -Location $hkcuWl
        Measure-PlInvItem -Item $it -Persistence
        Set-PlInvMinSeverity $it 'High' 'Per-user shell override'
        Add-PlFinding $it 'PERS-WINLOGON'
        $it.Actions = @(New-PlRemoveValueAction -Path $hkcuWl -Name 'Shell' -Type ([string]$us.Type) -CheckId 'PERS-WINLOGON' -Title 'Remove per-user Winlogon Shell')
        $it.NonDefault = $true
        Complete-PlInvItem $it
    }

    # Image File Execution Options debuggers and SilentProcessExit monitors
    $script:Pl.ReadFor = @('PERS-IFEO', 'PERS-ACCESSIBILITY', 'RA-RMM')
    $access = @($rules.accessibility)
    $seenIfeo = (New-PlMap)
    foreach ($base in @($nt, 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion')) {
        $ifeo = $base + '\Image File Execution Options'
        # A key with UseFilter holds a subkey for each path it is for (FilterFullPath), with a Debugger of its own.
        # Before 1.32.0 those were not read.
        $places = @(foreach ($name in @(Get-PlRegSubKeyNames -Path $ifeo)) {
                [pscustomobject]@{ Name = $name; Key = ($ifeo + '\' + $name); For = $name }
                # Get-PlRegState, which throws for a key that denies reading: the read of its Debugger below then
                # says so for the checks that judge it. Get-PlRegValue would say it for every check of this part.
                $filter = ''
                try { $filter = [string](Get-PlRegState -Path ($ifeo + '\' + $name) -Name 'UseFilter').Data } catch { continue }
                if (-not $filter -or $filter -eq '0') { continue }
                $ids = @('PERS-IFEO')
                if ($access -contains $name.ToLowerInvariant()) { $ids += 'PERS-ACCESSIBILITY' }
                foreach ($fk in @(Invoke-PlReadFor -CheckIds $ids -Body { Get-PlRegSubKeyNames -Path ($ifeo + '\' + $name) })) {
                    $only = ''
                    try { $only = [string](Get-PlRegState -Path ($ifeo + '\' + $name + '\' + $fk) -Name 'FilterFullPath').Data } catch { $only = '' }
                    if (-not $only) { $only = $name + ', filter ' + $fk }
                    [pscustomobject]@{ Name = $name; Key = ($ifeo + '\' + $name + '\' + $fk); For = $only }
                }
            })
        foreach ($place in $places) {
            $sub = $place.Name
            $kp = $place.Key
            # A key that denies reading leaves the checks that judge it unanswered, and the rest of this part is
            # read (1.24.1): before, the error ended the part. DefenderAgentScan.exe lets only SYSTEM and
            # Administrators read it on Windows 11 26H2.
            try { $dbg = Get-PlRegState -Path $kp -Name 'Debugger' }
            catch {
                $ids = @('PERS-IFEO')
                if ($access -contains $sub.ToLowerInvariant()) { $ids += 'PERS-ACCESSIBILITY' }
                Add-PlIfeoUnread -Path $kp -ErrorRecord $_ -CheckIds $ids
                continue
            }
            if (-not $dbg.Exists) { continue }
            $data = [string]$dbg.Data
            $dk = ('D|' + $place.For + '|' + $data).ToUpperInvariant()
            if ($seenIfeo.ContainsKey($dk)) { continue }
            $seenIfeo[$dk] = $true
            $it = New-PlInvItem -Kind 'Persistence' -Name ('IFEO debugger for ' + $place.For) -Path (Resolve-PlBarePath (Get-PlExecutablePath -Command $data)) -Command $data -Location $kp
            Measure-PlInvItem -Item $it -Persistence
            if ($access -contains $sub.ToLowerInvariant()) {
                Set-PlInvMinSeverity $it 'High' 'Debugger set on an accessibility binary (logon-screen backdoor)'
                Add-PlFinding $it 'PERS-ACCESSIBILITY'
            }
            else { Set-PlInvMinSeverity $it 'Medium' 'Image File Execution Options debugger redirects this program' }
            Add-PlFinding $it 'PERS-IFEO'
            $it.Actions = @(New-PlRemoveValueAction -Path $kp -Name 'Debugger' -Type ([string]$dbg.Type) -CheckId 'PERS-IFEO' -Title ('Remove IFEO debugger for ' + $place.For))
            $it.NonDefault = $true
            Complete-PlInvItem $it
        }
        $spe = $base + '\SilentProcessExit'
        foreach ($sub in @(Get-PlRegSubKeyNames -Path $spe)) {
            $kp = $spe + '\' + $sub
            try { $mon = Get-PlRegState -Path $kp -Name 'MonitorProcess' }
            catch { Add-PlIfeoUnread -Path $kp -ErrorRecord $_ -CheckIds @('PERS-IFEO'); continue }
            if (-not $mon.Exists) { continue }
            $data = [string]$mon.Data
            $dk = ('M|' + $sub + '|' + $data).ToUpperInvariant()
            if ($seenIfeo.ContainsKey($dk)) { continue }
            $seenIfeo[$dk] = $true
            $it = New-PlInvItem -Kind 'Persistence' -Name ('SilentProcessExit monitor for ' + $sub) -Path (Resolve-PlBarePath (Get-PlExecutablePath -Command $data)) -Command $data -Location $kp
            Measure-PlInvItem -Item $it -Persistence
            Set-PlInvMinSeverity $it 'High' 'A program runs whenever this process exits'
            Add-PlFinding $it 'PERS-IFEO'
            $it.Actions = @(New-PlRemoveValueAction -Path $kp -Name 'MonitorProcess' -Type ([string]$mon.Type) -CheckId 'PERS-IFEO' -Title ('Remove SilentProcessExit monitor for ' + $sub))
            $it.NonDefault = $true
            Complete-PlInvItem $it
        }
    }

    # Accessibility binaries replaced by shells (sethc/utilman backdoor)
    $shellHashes = (New-PlMap)
    foreach ($s in @((Join-Path $sys 'cmd.exe'), (Join-Path $sys 'WindowsPowerShell\v1.0\powershell.exe'), (Join-Path $env:SystemRoot 'explorer.exe'), (Join-Path $sys 'taskmgr.exe'))) {
        if (Test-Path -LiteralPath $s -PathType Leaf) {
            try { $shellHashes[(Get-FileHash -LiteralPath $s -Algorithm SHA256).Hash] = [System.IO.Path]::GetFileName($s) } catch { }
        }
    }
    foreach ($name in $access) {
        $p = Join-Path $sys $name
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
        $it = New-PlInvItem -Kind 'Persistence' -Name ('Accessibility binary ' + $name) -Path $p -Location $sys
        Measure-PlInvItem -Item $it
        $h = ''
        try { $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash } catch { }
        $orig = ''
        try { $orig = [string](Get-Item -LiteralPath $p).VersionInfo.OriginalFilename } catch { }
        if ($h -and $shellHashes.ContainsKey($h)) { Set-PlInvMinSeverity $it 'Critical' ('File is identical to ' + $shellHashes[$h]); Add-PlFinding $it 'PERS-ACCESSIBILITY' }
        elseif (Test-PlStarterName -OriginalName $orig) { Set-PlInvMinSeverity $it 'Critical' ('Original file name is ' + $orig); Add-PlFinding $it 'PERS-ACCESSIBILITY' }
        elseif ($it.Origin -ne 'Windows') { Set-PlInvMinSeverity $it 'High' 'Not signed as a Windows component'; Add-PlFinding $it 'PERS-ACCESSIBILITY' }
        $it.Detail = 'SHA256 ' + $h + '; original file name ' + $orig
        Complete-PlInvItem $it
    }

    # AppInit_DLLs / AppCertDlls
    $script:Pl.ReadFor = @('PERS-APPINIT', 'RA-RMM')
    foreach ($base in @($nt, 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion')) {
        $wk = $base + '\Windows'
        $ai = Read-PlRegState -Path $wk -Name 'AppInit_DLLs'
        if ($ai.Exists -and ([string]$ai.Data).Trim()) {
            # Not a number: no cast, which ended this whole part of the inventory (1.34.0). Windows then loads nothing.
            $load = (Get-PlRegValue -Path $wk -Name 'LoadAppInit_DLLs' -Default 0) -as [int]
            if ($null -eq $load) { $load = 0 }
            $first = (([string]$ai.Data) -split '[,\s]+' | Where-Object { $_ } | Select-Object -First 1)
            $it = New-PlInvItem -Kind 'Persistence' -Name 'AppInit_DLLs' -Path (Resolve-PlBarePath ([string]$first)) -Command ([string]$ai.Data) -Location $wk
            Measure-PlInvItem -Item $it
            if ($load -eq 1) { Set-PlInvMinSeverity $it 'High' 'DLLs injected into every process that loads user32.dll (ignored while Secure Boot is on)' }
            else { Set-PlInvMinSeverity $it 'Low' 'AppInit_DLLs set but LoadAppInit_DLLs is 0' }
            Add-PlFinding $it 'PERS-APPINIT'
            $acts = @(New-PlRegAction -Label 'Clear AppInit_DLLs' -Path $wk -Name 'AppInit_DLLs' -Type ([string]$ai.Type) -Desired ([pscustomobject]@{ Exists = $true; Type = [string]$ai.Type; Data = '' }) -CheckId 'PERS-APPINIT' -Title 'Clear AppInit_DLLs')
            if ($load -eq 1) { $acts += New-PlRegAction -Label 'Set LoadAppInit_DLLs to 0' -Path $wk -Name 'LoadAppInit_DLLs' -Type 'DWord' -Desired ([pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 0 }) -CheckId 'PERS-APPINIT' -Title 'Disable AppInit_DLLs loading' }
            $it.Actions = $acts
            $it.NonDefault = $true
            Complete-PlInvItem $it
        }
    }
    $acd = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'
    foreach ($v in @(Get-PlRegValues -Path $acd)) {
        $it = New-PlInvItem -Kind 'Persistence' -Name ('AppCertDlls ' + $v.Name) -Path (Resolve-PlBarePath (Expand-PlEnv ([string]$v.Data))) -Command ([string]$v.Expanded) -Location $acd
        Measure-PlInvItem -Item $it
        Set-PlInvMinSeverity $it 'High' 'DLL loaded into every process that calls CreateProcess'
        Add-PlFinding $it 'PERS-APPINIT'
        $it.Actions = @(New-PlRemoveValueAction -Path $acd -Name ([string]$v.Name) -Type ([string]$v.Type) -CheckId 'PERS-APPINIT' -Title ('Remove AppCertDlls ' + $v.Name))
        $it.NonDefault = $true
        Complete-PlInvItem $it
    }

    # LSA packages (SSP / authentication / password filter DLLs)
    $script:Pl.ReadFor = @('PERS-LSA', 'RA-RMM')
    $lsa = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
    $defaults = $rules.lsaDefaults
    foreach ($spec in @(@{ K = $lsa; N = 'Authentication Packages' }, @{ K = $lsa; N = 'Notification Packages' }, @{ K = $lsa; N = 'Security Packages' }, @{ K = ($lsa + '\OSConfig'); N = 'Security Packages' })) {
        $known = @(Get-PlList (Get-PlField $defaults $spec.N) | ForEach-Object { ([string]$_).ToLowerInvariant() })
        $val = Get-PlRegValue -Path $spec.K -Name $spec.N
        foreach ($pkg in @(Get-PlList $val)) {
            $p = ([string]$pkg).Trim()
            # Character for character: by the rules of a language, a name with an invisible character in it would
            # equal the stock name and be skipped (see Test-PlExactIn).
            if (Test-PlExactIn -Text $p.ToLowerInvariant() -List $known) { continue }
            $dll = $p
            if ($dll -notmatch '\.dll$') { $dll += '.dll' }
            $it = New-PlInvItem -Kind 'Persistence' -Name ('LSA ' + $spec.N + ': ' + $p) -Path (Resolve-PlBarePath $dll) -Location ($spec.K + ' [' + $spec.N + ']')
            Measure-PlInvItem -Item $it
            if ($it.Origin -eq 'Windows') { Set-PlInvMinSeverity $it 'Low' 'Windows-signed package not in the Palisade default list' }
            elseif ($it.Origin -in @('Microsoft', 'ThirdParty', 'ThirdParty-WHQL')) { Set-PlInvMinSeverity $it 'Medium' 'Third-party package loaded into LSASS (password filter / SSP)' }
            else { Set-PlInvMinSeverity $it 'High' 'Unsigned or missing package loaded into LSASS (credential theft technique)' }
            Add-PlFinding $it 'PERS-LSA'
            $it.Detail = 'Edit the multi-string value manually after confirming the package is not required.'
            $it.NonDefault = $true
            Complete-PlInvItem $it
        }
    }

    # Netsh helper DLLs, print monitors/processors, time providers
    $script:Pl.ReadFor = @('PERS-NETSH', 'RA-RMM')
    foreach ($nk in @(@{ K = 'HKLM\SOFTWARE\Microsoft\NetSh'; W = $false }, @{ K = 'HKLM\SOFTWARE\WOW6432Node\Microsoft\NetSh'; W = $true })) {
        foreach ($v in @(Get-PlRegValues -Path $nk.K)) {
            $p = Resolve-PlBarePath -Path (Expand-PlEnv ([string]$v.Data)) -Wow:$nk.W
            $sig = Get-PlSignatureInfo -Path $p
            if ($sig.Origin -eq 'Windows') { continue }
            $it = New-PlInvItem -Kind 'Persistence' -Name ('Netsh helper ' + $v.Name) -Path $p -Location $nk.K
            Measure-PlInvItem -Item $it
            if ($it.Origin -in @('Unsigned', 'Untrusted', 'Invalid', 'Missing')) { Set-PlInvMinSeverity $it 'High' 'Non-Windows netsh helper DLL (loads whenever netsh runs)' }
            else { Set-PlInvMinSeverity $it 'Medium' 'Third-party netsh helper DLL' }
            Add-PlFinding $it 'PERS-NETSH'
            $it.Actions = @(New-PlRemoveValueAction -Path $nk.K -Name ([string]$v.Name) -Type ([string]$v.Type) -CheckId 'PERS-NETSH' -Title ('Remove netsh helper ' + $v.Name))
            $it.NonDefault = $true
            Complete-PlInvItem $it
        }
    }
    $script:Pl.ReadFor = @('PERS-PRINT', 'RA-RMM')
    $printSpecs = @(
        @{ K = 'HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors'; N = 'Driver'; D = $sys; L = 'Print monitor' },
        @{ K = 'HKLM\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors'; N = 'Driver'; D = (Join-Path $sys 'spool\prtprocs\x64'); L = 'Print processor' },
        @{ K = 'HKLM\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows ARM64\Print Processors'; N = 'Driver'; D = (Join-Path $sys 'spool\prtprocs\arm64'); L = 'Print processor' }
    )
    foreach ($ps in $printSpecs) {
        foreach ($sub in @(Get-PlRegSubKeyNames -Path $ps.K)) {
            $dllName = [string](Get-PlRegValue -Path ($ps.K + '\' + $sub) -Name $ps.N -Default '')
            if (-not $dllName) { continue }
            $p = Expand-PlEnv $dllName
            if (-not $p.Contains('\')) { $p = Join-Path $ps.D $p }
            $sig = Get-PlSignatureInfo -Path $p
            if ($sig.Origin -eq 'Windows') { continue }
            $it = New-PlInvItem -Kind 'Persistence' -Name ($ps.L + ' ' + $sub) -Path $p -Location ($ps.K + '\' + $sub)
            Measure-PlInvItem -Item $it
            if ($it.Origin -in @('Unsigned', 'Untrusted', 'Invalid', 'Missing')) { Set-PlInvMinSeverity $it 'High' ('Unsigned or missing ' + $ps.L.ToLowerInvariant() + ' DLL loaded by the spooler (SYSTEM)') }
            else { Set-PlInvMinSeverity $it 'Low' ('Third-party ' + $ps.L.ToLowerInvariant() + ' (common with printer software)') }
            Add-PlFinding $it 'PERS-PRINT'
            $it.NonDefault = $true
            Complete-PlInvItem $it
        }
    }
    $script:Pl.ReadFor = @('PERS-TIMEPROV', 'RA-RMM')
    $tp = 'HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders'
    foreach ($sub in @(Get-PlRegSubKeyNames -Path $tp)) {
        $dll = [string](Get-PlRegValue -Path ($tp + '\' + $sub) -Name 'DllName' -Default '')
        if (-not $dll) { continue }
        $p = Resolve-PlBarePath (Expand-PlEnv $dll)
        $sig = Get-PlSignatureInfo -Path $p
        if ($sig.Origin -eq 'Windows') { continue }
        $it = New-PlInvItem -Kind 'Persistence' -Name ('Time provider ' + $sub) -Path $p -Location ($tp + '\' + $sub)
        Measure-PlInvItem -Item $it
        Set-PlInvMinSeverity $it 'High' 'Non-Windows time provider DLL loaded by the Windows Time service'
        Add-PlFinding $it 'PERS-TIMEPROV'
        $it.NonDefault = $true
        Complete-PlInvItem $it
    }

    # Boot execute (native programs run by smss.exe before Windows starts)
    $script:Pl.ReadFor = @('PERS-BOOTEXEC', 'RA-RMM')
    $smk = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager'
    foreach ($vn in @('BootExecute', 'BootExecuteNoPnpSync', 'SetupExecute', 'SetupExecuteNoPnpSync', 'PlatformExecute', 'Execute', 'S0InitialCommand')) {
        foreach ($entry in @(Get-PlList (Get-PlRegValue -Path $smk -Name $vn))) {
            $e = ([string]$entry).Trim()
            if (-not $e) { continue }
            if ($vn -eq 'BootExecute' -and $e -match '^(?i)autocheck\s+autochk\s+\*$') { continue }
            $tok = @($e -split '\s+')
            $prog = $tok[0]
            if ([string]::Equals($prog, 'autocheck', [StringComparison]::OrdinalIgnoreCase) -and $tok.Count -gt 1) { $prog = $tok[1] }
            $p = Resolve-PlBarePath $prog
            $it = New-PlInvItem -Kind 'Persistence' -Name ($vn + ': ' + $e) -Path $p -Command $e -Location ($smk + ' [' + $vn + ']')
            Measure-PlInvItem -Item $it
            if ($it.Origin -eq 'Windows') { Set-PlInvMinSeverity $it 'Low' 'Non-default boot-time command (Windows program)' }
            else { Set-PlInvMinSeverity $it 'High' 'Non-Windows program runs at boot before the OS starts' }
            Add-PlFinding $it 'PERS-BOOTEXEC'
            $it.NonDefault = $true
            Complete-PlInvItem $it
        }
    }

    # COM hijacking: per-user CLSIDs that override a machine-wide registration
    # Both lists of classes: 32-bit programs read the one under WOW6432Node (1.32.0).
    $script:Pl.ReadFor = @('PERS-COM', 'RA-RMM')
    $classes = @(foreach ($r in @(@{ U = 'HKCU\Software\Classes\CLSID'; M = 'HKLM\SOFTWARE\Classes\CLSID' }, @{ U = 'HKCU\Software\Classes\WOW6432Node\CLSID'; M = 'HKLM\SOFTWARE\Classes\WOW6432Node\CLSID' })) {
            foreach ($id in @(Get-PlRegSubKeyNames -Path $r.U)) { if ($id -match '^\{[0-9A-Fa-f-]{36}\}$') { [pscustomobject]@{ User = $r.U; Machine = $r.M; Id = $id } } }
        })
    foreach ($class in $classes) {
        $clsid = $class.Id
        $hk = $class.User
        foreach ($srv in @('InprocServer32', 'LocalServer32')) {
            $uk = $hk + '\' + $clsid + '\' + $srv
            $v = Expand-PlEnv ([string](Get-PlRegValue -Path $uk -Name '' -Raw))
            if (-not $v) { continue }
            if (-not (Test-PlRegKey ($class.Machine + '\' + $clsid))) { continue }
            # A per-user registration that names the server the machine registers for the class overrides nothing:
            # programs such as HandBrake register their class for the machine and again for the user (1.28.2).
            if (Test-PlSameComClass -User $uk -Machine ($class.Machine + '\' + $clsid + '\' + $srv)) { continue }
            $p = Get-PlExecutablePath -Command ([string]$v)
            $code = Expand-PlEnv ([string](Get-PlRegValue -Path $uk -Name 'CodeBase' -Default '' -Raw))
            if ($code -and [string]::Equals((Get-PlLeafName -Path $p), 'mscoree.dll', [StringComparison]::OrdinalIgnoreCase)) {
                $v = [string]$v + '; CodeBase ' + $code
                $p = ConvertTo-PlPlainPath -Path (ConvertFrom-PlCodeBase -Text $code)
            }
            $it = New-PlInvItem -Kind 'Persistence' -Name ('Per-user COM override ' + $clsid) -Path $p -Command ([string]$v) -Location ($hk + '\' + $clsid + '\' + $srv)
            Measure-PlInvItem -Item $it
            if ($it.Origin -in @('Windows', 'Microsoft')) { Set-PlInvMinSeverity $it 'Low' 'Per-user registration overrides a machine COM class (Microsoft-signed target)' }
            else { Set-PlInvMinSeverity $it 'High' 'Per-user registration hijacks a machine COM class' }
            Add-PlFinding $it 'PERS-COM'
            $it.Detail = 'If unexpected, delete the key ' + $hk + '\' + $clsid + ' for this user.'
            $it.NonDefault = $true
            Complete-PlInvItem $it
        }
        # TreatAs sends the class to another class; ScriptletURL makes it run a script from an address (ATT&CK
        # T1546.015). Neither is how a program registers a class of its own for one user.
        $ta = [string](Get-PlRegValue -Path ($hk + '\' + $clsid + '\TreatAs') -Name '' -Default '')
        if ($ta -and (Test-PlRegKey ($class.Machine + '\' + $clsid))) {
            $it = New-PlInvItem -Kind 'Persistence' -Name ('Per-user COM TreatAs ' + $clsid) -Command $ta -Location ($hk + '\' + $clsid + '\TreatAs')
            Set-PlInvMinSeverity $it 'High' ('A per-user TreatAs sends a machine COM class to the class ' + $ta)
            Add-PlFinding $it 'PERS-COM'
            $it.Detail = 'If unexpected, delete the key ' + $hk + '\' + $clsid + ' for this user.'
            $it.NonDefault = $true
            Complete-PlInvItem $it
        }
        $su = [string](Get-PlRegValue -Path ($hk + '\' + $clsid + '\ScriptletURL') -Name '' -Default '')
        if ($su) {
            $it = New-PlInvItem -Kind 'Persistence' -Name ('Per-user COM scriptlet ' + $clsid) -Command $su -Location ($hk + '\' + $clsid + '\ScriptletURL')
            Set-PlInvMinSeverity $it 'High' ('The COM class runs a script from ' + $su)
            Add-PlFinding $it 'PERS-COM'
            $it.Detail = 'If unexpected, delete the key ' + $hk + '\' + $clsid + ' for this user.'
            $it.NonDefault = $true
            Complete-PlInvItem $it
        }
    }
    # Per-user type libraries whose file is a script moniker, a script file or an address: every program that
    # loads the library runs the script.
    $tl = 'HKCU\Software\Classes\TypeLib'
    foreach ($lib in @(Get-PlRegSubKeyNames -Path $tl)) {
        foreach ($ver in @(Get-PlRegSubKeyNames -Path ($tl + '\' + $lib))) {
            foreach ($lcid in @(Get-PlRegSubKeyNames -Path ($tl + '\' + $lib + '\' + $ver))) {
                foreach ($plat in @('win32', 'win64')) {
                    $tk = $tl + '\' + $lib + '\' + $ver + '\' + $lcid + '\' + $plat
                    $tv = [string](Get-PlRegValue -Path $tk -Name '' -Default '')
                    if (-not $tv -or $tv -notmatch '^(?i)\s*(?:script:|https?:|\\\\)|\.(?:sct|js|vbs|wsc)\s*$') { continue }
                    $it = New-PlInvItem -Kind 'Persistence' -Name ('Per-user type library ' + $lib) -Command $tv -Location $tk
                    Set-PlInvMinSeverity $it 'High' 'A per-user type library points at a script, which runs wherever the library is loaded'
                    Add-PlFinding $it 'PERS-COM'
                    $it.Detail = 'If unexpected, delete the key ' + $tl + '\' + $lib + ' for this user.'
                    $it.NonDefault = $true
                    Complete-PlInvItem $it
                }
            }
        }
    }

    $script:Pl.ReadFor = $null

    # WMI permanent event subscriptions, in the two namespaces where a stock Windows registers the standard
    # command and script consumers. root\default was added in 1.27.0: a subscription there runs as one in
    # root\subscription does, and Autoruns reads both.
    foreach ($wns in @('root\subscription', 'root\default')) {
        Get-PlInvWmiSubscriptions -Namespace $wns
    }

    # Windows Terminal and WSL 2 start from files of each user
    Get-PlUserFileStarts

    # Unattend / sysprep answer files left on disk
    # 1.35.0 (R-531): Windows Setup asks for the file named in HKLM\SYSTEM\Setup [UnattendFile] first. A file on another
    # computer is not opened (Test-PlOnDisk), as that would sign in there.
    $answers = [System.Collections.Generic.List[string]]::new()
    foreach ($raw in @(@($rules.unattendPaths) + [string](Get-PlRegValue -Path 'HKLM\SYSTEM\Setup' -Name 'UnattendFile' -Default ''))) {
        $p = (Expand-PlEnv ([string]$raw)).Trim().Trim([char]34)
        if ($p -and -not ($answers -contains $p)) { $answers.Add($p) }
    }
    foreach ($p in $answers) {
        if (-not (Test-PlOnDisk -Path $p)) { continue }
        # An answer file that cannot be read (access denied without elevation, or far larger than any answer
        # file) has not been searched: that is an unanswered check, not "no password found".
        $txt = ''; $unread = ''
        try {
            $len = [System.IO.FileInfo]::new($p).Length
            if ($len -gt 4194304) { $unread = ('it is {0:N0} bytes, more than is read of an answer file' -f $len) }
            else { $txt = [System.IO.File]::ReadAllText($p) }
        }
        catch { $unread = $_.Exception.Message }
        $it = New-PlInvItem -Kind 'Persistence' -Name ('Answer file ' + [System.IO.Path]::GetFileName($p)) -Path $p -Location (Split-Path $p -Parent)
        $slow = [int]$script:Pl.RegexTimeouts
        $hasPassword = ((-not $unread) -and (Test-PlAnswerFilePassword -Text $txt))
        if (-not $unread -and [int]$script:Pl.RegexTimeouts -gt $slow) { $unread = 'its text could not be searched in the time allowed' }
        if ($hasPassword) {
            Set-PlInvMinSeverity $it 'High' 'Answer file contains a password (stored in clear text or base64, not encrypted)'
            Add-PlFinding $it 'PERS-UNATTEND'
        }
        elseif ($unread) {
            Set-PlInvMinSeverity $it 'Low' ('Answer file present but not searched: ' + $unread)
            Add-PlInvError -CheckIds @('PERS-UNATTEND') -Message ('{0} was not searched for passwords: {1}' -f $p, $unread)
        }
        else { Set-PlInvMinSeverity $it 'Info' 'Answer file present; no password values found' }
        $it.Origin = 'File'
        $it.NonDefault = $true
        Complete-PlInvItem $it
    }

    # Root certificates used for interception, known to be unsafe, or added to this PC
    Get-PlRootCertItems

    # Startup locations a stock Windows leaves empty or with one known content, and network providers
    Get-PlWatchedItems
    Get-PlNetworkProviderItems
}

function Get-PlRootCertItems {
    <#
    .SYNOPSIS
        Lists the trusted root certificates that are used for interception, known to be unsafe, or not among those
        Microsoft has Windows trust (PERS-ROOTCA).
    .DESCRIPTION
        Cert:\CurrentUser is the store of the account Palisade runs as: since 1.28.0 the store of the console user,
        when that is another account, is read from their hive instead (Get-PlRegCertificates), and with nobody at the
        console no user store is read.
    #>
    $rules = Get-PlRules
    $stores = @('Cert:\LocalMachine\Root')
    if ($script:Pl.TargetUserSid) { $stores += 'HKCU\Software\Microsoft\SystemCertificates\Root\Certificates' }
    elseif (-not (Test-PlNoUser)) { $stores += 'Cert:\CurrentUser\Root' }
    # The store of a user shows the roots of the computer too (Cert:\CurrentUser\Root), and each is listed once.
    $rootsSeen = (New-PlMap)
    foreach ($store in $stores) {
        # A store that cannot be listed has not been searched: PERS-ROOTCA is then not evaluated.
        $certs = @()
        try {
            if ($store -like 'Cert:*') { $certs = @(Get-ChildItem -LiteralPath $store -ErrorAction Stop) }
            else { $certs = @(Invoke-PlReadFor -CheckIds @('PERS-ROOTCA') -Body { Get-PlRegCertificates -Path $store }) }
        }
        catch { Add-PlInvError -CheckIds @('PERS-ROOTCA') -Message ('The certificate store {0} could not be read: {1}' -f $store, $_.Exception.Message) }
        foreach ($cert in $certs) {
            $text = ('{0} {1} {2}' -f $cert.Subject, $cert.Issuer, $cert.FriendlyName)
            $bad = Test-PlRegex -Text $text -Pattern ([string]$rules.rootCaBadRe)
            $insp = Test-PlRegex -Text $text -Pattern ([string]$rules.rootCaInspectRe)
            if (-not $bad -and -not $insp -and (Test-PlProgramRoot -Cert $cert)) { continue }
            if ($rootsSeen.ContainsKey([string]$cert.Thumbprint)) { continue }
            $rootsSeen[[string]$cert.Thumbprint] = $true
            $it = New-PlInvItem -Kind 'Certificate' -Name ([string]$cert.Subject) -Location $store -Detail ('Thumbprint {0}; expires {1:yyyy-MM-dd}' -f $cert.Thumbprint, $cert.NotAfter)
            $it.Origin = 'Certificate'
            if ($bad) { Set-PlInvMinSeverity $it 'High' 'Trusted root associated with traffic interception or a known-compromised key' }
            elseif ($insp) { Set-PlInvMinSeverity $it 'Low' 'TLS-inspection root (expected only if your organization runs this product)' }
            else {
                # 1.33.0: every root Microsoft did not have Windows trust, as the check says (ATT&CK T1553.004).
                $names = @(foreach ($p in $rules.rootCaWindows.PSObject.Properties) { [string]$p.Value })
                if ($names -contains [string]@(Get-PlCertNamePart -Name ([string]$cert.Subject) -Part 'CN')[0]) {
                    Set-PlInvMinSeverity $it 'High' 'This root has the name of a root certificate of Windows and is not that certificate: whoever made it can sign programs that look like Microsoft''s'
                }
                else { Set-PlInvMinSeverity $it 'Low' 'This root is not on Microsoft''s list of trusted roots: somebody or some program added it to this PC, and what it signs is trusted here' }
                $it.Detail += '. Companies, VPN and antivirus programs and developer tools add their own; one you cannot place lets its owner read encrypted connections and sign programs. Remove it in certlm.msc (certmgr.msc for the store of a user), under Trusted Root Certification Authorities.'
            }
            Add-PlFinding $it 'PERS-ROOTCA'
            $it.NonDefault = $true
            Complete-PlInvItem $it
        }
    }
}

function ConvertFrom-PlCertBlob {
    <#
    .SYNOPSIS
        Returns the certificate held in the Blob value of a certificate store kept in the registry, or $null.
    .DESCRIPTION
        Pure. The blob is a list of properties, each a 4-byte id, 4 reserved bytes and a 4-byte length (little
        endian) before its data; property 32 (CERT_CERT_PROP_ID) is the certificate itself. Checked against
        the root store of the PC in the registry, whose every blob gave the certificate its key is named by.
    .PARAMETER Blob
        The bytes of the Blob value.
    #>
    param([byte[]]$Blob)
    if ($null -eq $Blob) { return $null }
    $i = 0
    while ($i + 12 -le $Blob.Length) {
        $id = [BitConverter]::ToUInt32($Blob, $i)
        $len = [long][BitConverter]::ToUInt32($Blob, $i + 8)
        if ($i + 12 + $len -gt $Blob.Length) { return $null }
        if ($id -eq 32) {
            $der = New-Object byte[] ([int]$len)
            [Array]::Copy($Blob, $i + 12, $der, 0, [int]$len)
            try { return (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(, $der)) }
            catch { return $null }
        }
        $i += 12 + [int]$len
    }
    return $null
}

function Get-PlRegCertificates {
    <#
    .SYNOPSIS
        Reads the certificates of a certificate store kept in the registry, such as the Root store of a user
        (1.28.0).
    .DESCRIPTION
        Windows keeps each certificate of a user's store under the user's hive, in a key named by its thumbprint.
        Read this way, the store of the console user is read when Palisade runs as another account, for which
        Cert:\CurrentUser is its own store. A blob that does not hold a certificate is said in the log.
    .PARAMETER Path
        The Certificates key of the store.
    #>
    param([string]$Path)
    foreach ($thumb in @(Get-PlRegSubKeyNames -Path $Path)) {
        $c = ConvertFrom-PlCertBlob -Blob ([byte[]]@(Get-PlRegValue -Path ($Path + '\' + $thumb) -Name 'Blob' -Default @()))
        if ($null -eq $c) { Write-PlLog ('{0}\{1}: no certificate could be read from its Blob value' -f $Path, $thumb) 'Warn'; continue }
        $c
    }
}

function Get-PlInvPolicies {
    <#
    .SYNOPSIS
        Walks policy keys for values that weaken security.
    .DESCRIPTION
        Walks policy keys for values that weaken security (rules.policyWeak). HKLM\SOFTWARE\Policies is shared
        between the 64-bit and 32-bit views (Registry Keys Affected by WOW64, Microsoft Learn), so its
        WOW6432Node path is the same key and is not read: before 1.16.0 every policy value was listed twice.
    #>
    $roots = @('HKLM\SOFTWARE\Policies', 'HKCU\SOFTWARE\Policies')
    $queue = [System.Collections.Generic.Queue[object]]::new()
    foreach ($r in $roots) { $queue.Enqueue(@($r, 0)) }
    $seen = 0
    while ($queue.Count -gt 0) {
        if ($seen -ge 5000) {
            Add-PlInvError -CheckIds @('PERS-POLICY') -Message 'More than 5,000 policy keys; the rest was not read.'
            break
        }
        $cur = $queue.Dequeue()
        $path = [string]$cur[0]; $depth = [int]$cur[1]
        $seen++
        foreach ($v in @(Get-PlRegValues -Path $path)) {
            $rule = Test-PlPolicyWeak -Key $path -Name ([string]$v.Name) -Value $v.Data
            # Policy keys also hold enrollment tokens and passwords of management agents; reports and exports
            # are passed around, so such a value is listed as set without its data.
            $shown = Limit-PlText -Text (@($v.Data) -join ',') -Max 256
            if (Test-PlSecretName -Name ([string]$v.Name) -Type ([string]$v.Type)) { $shown = '(set - value hidden)' }
            # A value that a check writes is changed through that check (its recommended value, or the Windows
            # default, which removes the value): the row names it, and the row's commands lead there.
            $owner = ''
            $own = (Get-PlCatalogTargetIndex)[(Get-PlTargetKey ([pscustomobject]@{ kind = 'Registry'; path = $path; name = [string]$v.Name }))]
            if ($null -ne $own) { $owner = [string]$own.CheckId }
            if ($null -eq $rule) {
                # Every configured policy value is listed: Windows ships with these keys essentially empty, so a
                # value here was set by Group Policy, MDM, a tool or malware. A reference snapshot confirms it.
                $info = New-PlInvItem -Kind 'Policy' -Name ('{0} = {1}' -f $v.Name, $shown) -Location $path
                $info.Origin = 'Policy'
                $info.Detail = 'Configured policy value (not set on a stock install unless your image adds it). Compare with a reference snapshot to confirm.'
                $info.NonDefault = $true
                $info.Related = $owner
                Complete-PlInvItem $info
                continue
            }
            $it = New-PlInvItem -Kind 'Policy' -Name ('{0} = {1}' -f $v.Name, $shown) -Location $path
            $it.Origin = 'Policy'
            Set-PlInvMinSeverity $it ([string]$rule.sev) ([string]$rule.why)
            Add-PlFinding $it 'PERS-POLICY'
            $it.Detail = 'Fix through the matching check on the Security settings tab, or remove the policy at its source (GPO/Intune) and locally.'
            $it.NonDefault = $true
            $it.Related = $owner
            Complete-PlInvItem $it
        }
        if ($depth -lt 8) { foreach ($s in @(Get-PlRegSubKeyNames -Path $path)) { $queue.Enqueue(@(($path + '\' + $s), ($depth + 1))) } }
    }
}

function Test-PlStockFwRule {
    <#
    .SYNOPSIS
        Whether an inbound firewall rule is one of Windows: in a group of Windows, for a program of Windows (1.32.0).
    .DESCRIPTION
        Windows names its groups by a resource (@FirewallAPI.dll,-32752), and before 1.32.0 every rule with such a
        group was left out. Any program that adds a rule can write that text, so the program decides too: System, or
        a file in the Windows folders that is not a tool which runs whatever it is given (powershell.exe, mshta.exe).
        A rule that names no program is one of Windows only when it is tied to an app package or a service. Checked on
        Windows 11 26H2: of its 251 inbound rules none lacks all three, and none is for such a tool (1.35.0, R-482);
        before, any program could open every port with a rule of that kind and stay off the list.
    .PARAMETER Group
        The group of the rule.
    .PARAMETER Program
        The program of the rule, expanded.
    .PARAMETER Tied
        The rule admits one app package or one service only.
    #>
    param([string]$Group, [string]$Program, [bool]$Tied = $false)
    if (-not $Group.StartsWith('@', [StringComparison]::Ordinal)) { return $false }
    if ($Program -eq 'System') { return $true }
    if (-not $Program -or $Program -eq 'Any') { return $Tied }
    if (@('System', 'Windows') -notcontains (Get-PlPathClass -Path $Program)) { return $false }
    return (@((Get-PlRules).lolbins) -notcontains (Get-PlLeafName -Path $Program).ToLowerInvariant())
}

function ConvertFrom-PlFwRuleText {
    <#
    .SYNOPSIS
        Takes a firewall rule apart that stands in the registry as text; $null when the text is no rule.
    .DESCRIPTION
        Pure (1.35.0, R-561, taken out of Get-PlFwRuleText). "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=80|
        RA4=LocalSubnet|App=...|Name=...|", where a field that is missing means any and several of one kind mean each of
        them ([MS-GPFAS], The Firewall Rule and the Firewall Rule Grammar Rule). Protocol, ports and addresses come in the
        words of the firewall cmdlets. An ICMP rule has no ports; the cmdlets say RPC there, and so does this, since "Any"
        would read as open on every port. Odd is set when there is a field for ports or addresses that is not known here.
    .PARAMETER Text
        The data of the value.
    #>
    param([string]$Text)
    if (-not $Text.StartsWith('v2.', [StringComparison]::OrdinalIgnoreCase)) { return $null }
    $protos = @{ '1' = 'ICMPv4'; '6' = 'TCP'; '17' = 'UDP'; '58' = 'ICMPv6' }
    $words = @{ 'RPC-EPMap' = 'RPCEPMap'; 'IPTLSIn' = 'IPHTTPSIn'; 'IPHTTPSIn' = 'IPHTTPSIn'; 'Ply2Disc' = 'PlayToDiscovery' }
    $r = @{ Action = ''; Active = $true; Dir = ''; App = ''; Svc = ''; Name = ''; Package = ''; Odd = $false }
    $proto = 'Any'
    $lp = [System.Collections.Generic.List[string]]::new()
    $ra = [System.Collections.Generic.List[string]]::new()
    $pr = [System.Collections.Generic.List[string]]::new()
    foreach ($part in $Text.Split('|')) {
        $cut = $part.IndexOf('=', [StringComparison]::Ordinal)
        if ($cut -lt 1) { continue }
        $n = $part.Substring(0, $cut); $d = $part.Substring($cut + 1)
        if ($n -eq 'Protocol') { $proto = $d; if ($protos.ContainsKey($d)) { $proto = $protos[$d] } }
        elseif ($n -match '^LPort(?:2_\d+)?$') { if ($words.ContainsKey($d)) { $d = $words[$d] }; if (-not $lp.Contains($d)) { $lp.Add($d) } }
        elseif ($n -match '^RA(?:4|6|42|62)$') { if (-not $ra.Contains($d)) { $ra.Add($d) } }
        elseif ($n -match '^(?:LPort|RA\d)') { $r.Odd = $true }
        elseif ($n -eq 'Profile') { $pr.Add($d) }
        elseif ($n -eq 'Active') { $r.Active = ($d -eq 'TRUE') }
        elseif (@('Action', 'Dir', 'App', 'Svc', 'Name') -contains $n) { $r[$n] = $d }
        elseif (@('PFN', 'AppPkgId') -contains $n) { $r.Package = $d }
    }
    if ($lp.Count -eq 0) { $lp.Add($(if ($proto -like 'ICMP*') { 'RPC' } else { 'Any' })) }
    if ($ra.Count -eq 0) { $ra.Add('Any') }
    if ($pr.Count -eq 0) { $pr.Add('Any') }
    $r.Protocol = $proto; $r.LocalPort = $lp.ToArray(); $r.RemoteAddress = $ra.ToArray(); $r.Profile = $pr -join ', '
    return [pscustomobject]$r
}

function Get-PlFwRuleText {
    <#
    .SYNOPSIS
        Reads protocol, local ports and remote addresses of the local firewall rules from the registry, by rule name,
        in the words of the firewall cmdlets.
    .DESCRIPTION
        A rule with a field Palisade does not know for ports or addresses is left out, and is read by the cmdlets.
    #>
    $t = New-PlMap
    foreach ($v in @(Get-PlRegValues -Path 'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules')) {
        $r = ConvertFrom-PlFwRuleText -Text ([string]$v.Data)
        if ($null -eq $r -or $r.Odd) { continue }
        $t[[string]$v.Name] = [pscustomobject]@{ Protocol = $r.Protocol; LocalPort = $r.LocalPort; RemoteAddress = $r.RemoteAddress }
    }
    return $t
}

function Get-PlFwPolicyRules {
    <#
    .SYNOPSIS
        Lists the inbound rules that Group Policy or a management service sets and that let connections in.
    .DESCRIPTION
        1.35.0 (R-561): Get-NetFirewallRule without a store reads the local rules only (New-NetFirewallRule, Microsoft Learn:
        PersistentStore is the default), so a rule set by policy, which counts just the same, was not seen. An attacker with
        administrator rights can write there too, and the firewall window does not show such a rule among those of the PC.
        Places: SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules ([MS-GPFAS]) and FirewallPolicy\Mdm\FirewallRules, where
        Intune puts its rules (named in Microsoft's guidance on finding faults in Intune firewall rules). The text is
        the one of the local rules.
    #>
    foreach ($p in @(
            @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules'; By = 'Group Policy' }
            @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\Mdm\FirewallRules'; By = 'device management' })) {
        foreach ($v in @(Get-PlRegValues -Path $p.Key)) {
            $r = ConvertFrom-PlFwRuleText -Text ([string]$v.Data)
            if ($null -eq $r -or -not $r.Active -or $r.Action -ne 'Allow' -or $r.Dir -ne 'In') { continue }
            $r | Add-Member -NotePropertyName 'By' -NotePropertyValue $p.By
            $r | Add-Member -NotePropertyName 'Location' -NotePropertyValue ($p.Key + ' [' + [string]$v.Name + ']')
            if (-not $r.Name) { $r.Name = [string]$v.Name }
            $r
        }
    }
}

function Add-PlFwRuleReasons {
    <#
    .SYNOPSIS
        Rates what an inbound allow rule lets in: the same for a rule of the PC and one set by policy.
    .PARAMETER Item
        The inventory item of the rule.
    .PARAMETER Program
        The program of the rule: a path, Any, System, Unknown or App package <name>.
    .PARAMETER Port
        The local ports, separated by commas.
    .PARAMETER Address
        The remote addresses, separated by commas.
    #>
    param($Item, [string]$Program, [string]$Port, [string]$Address)
    $rules = Get-PlRules
    if ($Program -eq 'Any' -and $Port -eq 'Any' -and $Address -eq 'Any') { Add-PlReason $Item 35 'Allows any program on any port from any address' }
    if ((@($rules.userWritableClasses) -contains $Item.PathClass)) { Add-PlReason $Item 25 'Allows inbound connections to a program in a user-writable folder' }
    # Windows has no such rule of its own (see Test-PlStockFwRule), and a listener in one of these tools is
    # somebody's script.
    if ($Item.Path -and @('System', 'Windows') -contains $Item.PathClass -and @($rules.lolbins) -contains (Get-PlLeafName -Path ([string]$Item.Path)).ToLowerInvariant()) { Add-PlReason $Item 25 'Allows inbound connections to a Windows tool that runs whatever script or program it is given' }
}

function Get-PlInvNetwork {
    <#
    .SYNOPSIS
        Lists listeners, shares, hosts entries, proxy settings and firewall rules.
    #>
    $rules = Get-PlRules
    # Listening TCP ports
    $byPid = $script:Pl.Cache['ProcByPid']
    if ($null -eq $byPid) {
        $byPid = (New-PlMap)
        foreach ($p in @(Get-CimInstance -ClassName Win32_Process -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction SilentlyContinue)) { $byPid[[int]$p.ProcessId] = $p }
    }
    $selfIds = @(Get-PlSelfProcessIds)
    try {
        $listen = @(Get-NetTCPConnection -State Listen -ErrorAction Stop)
        $groups = @($listen | Group-Object -Property LocalPort, OwningProcess)
        foreach ($g in $groups) {
            $addrs = @($g.Group | ForEach-Object { [string]$_.LocalAddress } | Select-Object -Unique)
            $external = @($addrs | Where-Object { $_ -notin @('127.0.0.1', '::1') -and $_ -notlike '127.*' })
            if ($external.Count -eq 0) { continue }
            $port = [int]$g.Group[0].LocalPort
            $owner = [int]$g.Group[0].OwningProcess
            $proc = $byPid[$owner]
            $pname = 'PID ' + $owner; $path = ''
            if ($null -ne $proc) { $pname = [string]$proc.Name; $path = [string]$proc.ExecutablePath }
            $it = New-PlInvItem -Kind 'Listener' -Name ('TCP {0} - {1}' -f $port, $pname) -Path $path -Location ($addrs -join ', ')
            $it.ProcessId = $owner
            $it.Detail = 'Reachability also depends on the firewall rules for this port and program.'
            Measure-PlInvItem -Item $it
            $risk = Get-PlField $rules.listenRisk ([string]$port)
            if ($risk) { Set-PlInvMinSeverity $it 'Medium' ([string]$risk + ' listening on a network interface') }
            if ($it.Origin -in @('Unsigned', 'Untrusted', 'Invalid')) { Set-PlInvMinSeverity $it 'High' 'Unsigned program accepting network connections' }
            if ((@($rules.userWritableClasses) -contains $it.PathClass)) { Set-PlInvMinSeverity $it 'High' 'Program in a user-writable folder accepting network connections' }
            $it.NonDefault = -not (Test-PlDefaultWindows -Item $it)
            if ($null -ne $proc) {
                $end = New-PlEndProcessAction -Row $proc -SelfIds $selfIds -CheckId 'PERS-LISTENERS'
                if ($null -ne $end.Action) { $it.Actions = @($end.Action) }
                else { $it.Detail += ' Palisade does not end the process behind it: ' + $end.Why }
            }
            [void](Complete-PlInvItem $it)
            if ($it.SevRank -ge 3) { Add-PlFinding $it 'PERS-LISTENERS'; [void](Complete-PlInvItem $it) }
            $it
        }
    }
    catch {
        Write-PlLog ('Listener enumeration failed: ' + $_.Exception.Message) 'Warn'
        Add-PlInvError -CheckIds @('PERS-LISTENERS') -Message ('Listening ports could not be read: ' + $_.Exception.Message)
    }

    # SMB shares
    try {
        foreach ($s in @(Get-SmbShare -ErrorAction Stop)) {
            $name = [string]$s.Name
            # A name of Windows on another folder is no share of Windows (1.35.0, R-495): print$ belongs to the folder of the
            # printer drivers, and the others are marked Special, which only Windows does.
            $home0 = [string]$s.Path
            if ([bool]$s.Special -or ((Test-PlRegex -Text $name -Pattern ([string]$rules.defaultSharesRe)) -and (-not $home0 -or [string]::Equals($home0.TrimEnd('\'), (Get-PlSystemTool 'spool\drivers'), [StringComparison]::OrdinalIgnoreCase)))) { continue }
            $it = New-PlInvItem -Kind 'Share' -Name $name -Path ([string]$s.Path) -Location ('\\' + $env:COMPUTERNAME + '\' + $name) -Detail ([string]$s.Description)
            $it.Origin = 'Share'
            $acc = @(Get-SmbShareAccess -Name $name -ErrorAction SilentlyContinue)
            $txt = [System.Collections.Generic.List[string]]::new()
            $worst = 'Low'
            foreach ($a in $acc) {
                $txt.Add(('{0}: {1} {2}' -f $a.AccountName, $a.AccessControlType, $a.AccessRight))
                if ([string]$a.AccessControlType -ne 'Allow') { continue }
                $sid = ''
                try { $sid = (New-Object System.Security.Principal.NTAccount([string]$a.AccountName)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { }
                if ((Test-PlLowSid -Sid $sid) -and [string]$a.AccessRight -in @('Full', 'Change')) { $worst = 'Medium' }
            }
            $it.State = ($txt -join '; ')
            if ($worst -eq 'Medium') { Set-PlInvMinSeverity $it 'Medium' 'Share grants write access to a broad group or an account without administrator rights' }
            else { Set-PlInvMinSeverity $it 'Low' 'Non-default file share' }
            Add-PlFinding $it 'NET-SHARES'
            $it.NonDefault = $true
            if (-not (Get-PlShareRefusal -Name $name -Special ([bool]$s.Special))) {
                $sh = [pscustomobject]@{ kind = 'Share'; name = $name }
                $it.Actions = @(New-PlRemovalAction -Label 'Stop sharing' -Target $sh -CheckId 'NET-SHARES' -Title ('Stop sharing ' + $name) -Note 'The journal entry keeps the folder, the description and the permissions')
            }
            Complete-PlInvItem $it
        }
    }
    catch {
        $why = $_.Exception.Message
        Write-PlLog ('Share enumeration skipped: ' + $why) 'Info'
        # Without a running Server service there are no shares: that is a clean result. With it running, or
        # when its state cannot be told, a failed listing leaves the check unanswered.
        $srv = $null
        try { $srv = Get-PlServiceState -Name 'LanmanServer' } catch { }
        if ($null -eq $srv -or ([bool]$srv.Exists -and [string]$srv.Status -eq 'Running')) { Add-PlInvError -CheckIds @('NET-SHARES') -Message ('File shares could not be listed: ' + $why) }
    }

    # Non-built-in inbound allow firewall rules
    try {
        $fw = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction Stop)
        $apps = (New-PlMap); $ports = (New-PlMap); $addrs = (New-PlMap)
        # The filters of all rules in three reads; a read that fails is made rule by rule below.
        try { foreach ($f in @(Get-NetFirewallApplicationFilter -All -ErrorAction Stop)) { $apps[[string]$f.InstanceID] = $f } } catch { Write-PlLog ('Firewall program filters not read at once: ' + $_.Exception.Message) 'Warn' }
        try { foreach ($f in @(Get-NetFirewallPortFilter -All -ErrorAction Stop)) { $ports[[string]$f.InstanceID] = $f } } catch { Write-PlLog ('Firewall port filters not read at once: ' + $_.Exception.Message) 'Warn' }
        try { foreach ($f in @(Get-NetFirewallAddressFilter -All -ErrorAction Stop)) { $addrs[[string]$f.InstanceID] = $f } } catch { Write-PlLog ('Firewall address filters not read at once: ' + $_.Exception.Message) 'Warn' }
        # Where the policy AllowLocalPolicyMerge (AllowLocalFirewallRules) is off for a network type, Windows ignores the rules
        # of this PC there. Such a rule stays listed, since it counts again once the policy goes, but lets nobody in now
        # and is no finding (1.35.0, R-561; Set-NetFirewallProfile, Microsoft Learn).
        $merged = New-PlMap
        try { $fwp = Get-PlFwProfileTable -Store 'Active'; foreach ($n in @('Domain', 'Private', 'Public')) { $merged[$n] = ((ConvertTo-PlFwText -Prop 'AllowLocalFirewallRules' -Value (Get-PlField $fwp[$n] 'AllowLocalFirewallRules' '')) -ne 'False') } }
        catch { Write-PlLog ('Firewall profiles not read for the rules: ' + $_.Exception.Message) 'Info' }
        $unreadRules = 0
        # Windows 11 refuses a standard user the ports and addresses of all rules at once and gives them rule by rule,
        # half a second each. The same is in the registry as text (1.34.0).
        $fromText = $null
        if ($ports.Count -eq 0 -or $addrs.Count -eq 0) { $fromText = Get-PlFwRuleText }
        # Verify the programs of these rules in parallel before the loop scores each one.
        Invoke-PlSignaturePrefetch -Paths @(foreach ($r in $fw) {
                $af = $apps[[string]$r.InstanceID]
                if ($null -eq $af -or -not $af.Program) { continue }
                $prog = ConvertTo-PlPlainPath -Path (Expand-PlEnv ([string]$af.Program))
                if (Test-PlStockFwRule -Group ([string]$r.Group) -Program $prog) { continue }
                $prog
            })
        foreach ($r in $fw) {
            $id = [string]$r.InstanceID
            $stock = ([string]$r.Group).StartsWith('@', [StringComparison]::Ordinal)
            $af = $apps[$id]
            # Without its program, a rule in a group of Windows counts as one of Windows, as before.
            if ($stock) {
                if ($null -eq $af) { continue }
                $fwProg = ConvertTo-PlPlainPath -Path (Expand-PlEnv ([string]$af.Program))
                # What else a rule without a program is tied to. The service is asked for rule by rule, and only where
                # nothing else decides: on Windows 11 that is a handful of rules.
                $tied = $false
                if (-not $fwProg -or $fwProg -eq 'Any') {
                    $tied = [bool](([string](Get-PlField $r 'PackageFamilyName' '')).Trim() -or [string](Get-PlField $af 'Package' ''))
                    if (-not $tied) {
                        $sf = $r | Get-NetFirewallServiceFilter -ErrorAction SilentlyContinue
                        # A filter that could not be read leaves the rule with Windows, as before.
                        $tied = ($null -eq $sf -or ([string]$sf.Service -and [string]$sf.Service -ne 'Any'))
                    }
                }
                if (Test-PlStockFwRule -Group ([string]$r.Group) -Program $fwProg -Tied $tied) { continue }
            }
            if ($null -eq $af) { $af = $r | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue }
            $pf = $ports[$id]; if ($null -eq $pf -and $null -ne $fromText) { $pf = $fromText[$id] }
            if ($null -eq $pf) { $pf = $r | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue }
            $xf = $addrs[$id]; if ($null -eq $xf -and $null -ne $fromText) { $xf = $fromText[$id] }
            if ($null -eq $xf) { $xf = $r | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue }
            # Every rule has its three filters; one that could not be read is Unknown, never Any, which would
            # count the rule as open to any program on any port.
            if ($null -eq $af -or $null -eq $pf -or $null -eq $xf) { $unreadRules++ }
            $prog = 'Unknown'; if ($null -ne $af) { $prog = 'Any'; if ($af.Program) { $prog = ConvertTo-PlPlainPath -Path (Expand-PlEnv ([string]$af.Program)) } }
            # A rule an app package declares (Store, Xbox, Teams and the like on Windows 11) carries the package
            # family name: it admits that package's app container only, not any program.
            $pfn = ([string](Get-PlField $r 'PackageFamilyName' '')).Trim()
            if ($pfn -and $prog -eq 'Any') { $prog = 'App package ' + $pfn }
            # A rule for a Store app may name the app's package by its AppContainer SID instead: only that app can
            # receive the connections, which is not "any program" either.
            if ($prog -eq 'Any' -and [string]$af.Package -match '^S-1-15-2-') { $prog = 'App package ' + [string]$af.Package }
            $lport = 'Unknown'; $proto = 'Unknown'
            if ($null -ne $pf) { $lport = (@($pf.LocalPort) -join ','); $proto = [string]$pf.Protocol }
            $raddr = 'Unknown'; if ($null -ne $xf) { $raddr = (@($xf.RemoteAddress) -join ',') }
            $path = ''; if ($prog -notin @('Any', 'System', 'Unknown') -and -not $prog.StartsWith('App package ', [StringComparison]::Ordinal)) { $path = $prog }
            $it = New-PlInvItem -Kind 'FirewallRule' -Name ([string]$r.DisplayName) -Path $path -Location ('Profile: ' + $r.Profile) -Detail ('{0} port {1} from {2}; program {3}' -f $proto, $lport, $raddr, $prog)
            $it.State = 'Inbound allow'
            Measure-PlInvItem -Item $it
            Add-PlFwRuleReasons -Item $it -Program $prog -Port $lport -Address $raddr
            if ($stock) {
                # A group name of this form is a resource of Windows, but any program can write it. A program under
                # Program Files that is rated as nothing is listed no more than before.
                if ($it.Score -lt 15) { continue }
                $it.ReasonList.Add('The rule is in a group of Windows (' + [string]$r.Group + '), but it is not one of the rules Windows has')
            }
            $types = @(([string]$r.Profile) -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            if ($types.Count -eq 0 -or $types -contains 'Any') { $types = @('Domain', 'Private', 'Public') }
            $idle = (@($types | Where-Object { -not $merged.ContainsKey($_) -or $merged[$_] }).Count -eq 0)
            if ($idle) { $it.State = 'Inbound allow, not in force: a policy makes Windows ignore the firewall rules of this PC' }
            if ($it.Score -ge 15 -and -not $idle) { Add-PlFinding $it 'FW-RULES' }
            $it.NonDefault = $true
            $t = [pscustomobject]@{ kind = 'FwRule'; name = [string]$r.Name }
            $it.Actions = @([pscustomobject]@{ Label = 'Disable firewall rule'; Target = $t; Desired = [pscustomobject]@{ Exists = $true; Enabled = $false }; CheckId = 'FW-RULES'; Title = 'Disable firewall rule ' + $r.DisplayName; Note = '' })
            [void](Complete-PlInvItem $it)
            $it
        }
        if ($unreadRules -gt 0) { Add-PlInvError -CheckIds @('FW-RULES') -Message ('The program, port or address of {0} firewall rule(s) could not be read; they were not judged on those.' -f $unreadRules) }
    }
    catch {
        Write-PlLog ('Firewall rule enumeration failed: ' + $_.Exception.Message) 'Warn'
        # Windows 10 lets a standard user read the firewall profiles but not the rules: every rule query is
        # refused with "Access is denied" (a CimException, AccessDenied) [tested on Windows 10 22H2 with
        # runas /trustlevel:0x20000]. Windows 11 lets them read the rules. Without elevation that refusal is
        # what NeedsAdmin says, not an Error.
        if (-not $script:Pl.IsAdmin -and (Test-PlCimAccessDenied -Exception $_.Exception)) {
            Add-PlInvNeedsAdmin -CheckIds @('FW-RULES') -Message ('Windows lets only administrators read the firewall rules on this PC: ' + $_.Exception.Message.Trim())
        }
        else { Add-PlInvError -CheckIds @('FW-RULES') -Message ('Firewall rules could not be read: ' + $_.Exception.Message) }
    }
    # The rules set by policy, from the registry: a read of its own, so that one failing leaves the other.
    try {
        foreach ($r in @(Get-PlFwPolicyRules)) {
            $prog = 'Any'
            if ($r.App) { $prog = ConvertTo-PlPlainPath -Path (Expand-PlEnv ([string]$r.App)) }
            elseif ($r.Package) { $prog = 'App package ' + [string]$r.Package }
            elseif ($r.Svc -and $r.Svc -ne '*') { $prog = 'Service ' + [string]$r.Svc }
            $path = ''; if ($r.App -and $prog -ne 'System') { $path = $prog }
            $lport = @($r.LocalPort) -join ','; $raddr = @($r.RemoteAddress) -join ','
            $it = New-PlInvItem -Kind 'FirewallRule' -Name ([string]$r.Name) -Path $path -Location ([string]$r.Location) -Detail ('{0} port {1} from {2}; program {3}; network {4}. Set by {5}: it is changed there, and comes back if it is only deleted here.' -f $r.Protocol, $lport, $raddr, $prog, $r.Profile, $r.By)
            $it.State = 'Inbound allow, set by ' + $r.By
            Measure-PlInvItem -Item $it
            # A field this version does not know could be a limit, so such a rule is not called open to everything.
            if ($r.Odd) { $raddr = 'Unknown' }
            Add-PlFwRuleReasons -Item $it -Program $prog -Port $lport -Address $raddr
            if ($it.Score -ge 15) { Add-PlFinding $it 'FW-RULES' }
            $it.NonDefault = $true
            [void](Complete-PlInvItem $it)
            $it
        }
    }
    catch { Add-PlInvError -CheckIds @('FW-RULES') -Message ('The firewall rules set by policy could not be read: ' + $_.Exception.Message) }
}

function Get-PlEolFinding {
    <#
    .SYNOPSIS
        Returns the finding for software that no longer gets security updates, or $null when it still does.
    .DESCRIPTION
        Pure: the "eol" rules (tools/rules_src.py) name products by a pattern and give the day their updates
        ended, for some by version. Updates that ended more than a year ago are reported at Medium, a more
        recent end at Low. A version the table does not hold (a newer one) gives nothing.
    .PARAMETER Kind
        program for an installed program, appx for a Store package.
    .PARAMETER Name
        Name of the program as Windows lists it, or name of the package.
    .PARAMETER Today
        The day to judge by; today when not given.
    #>
    param([string]$Kind, [string]$Name, [datetime]$Today = (Get-Date).Date)
    $rules = Get-PlRules
    foreach ($e in @($rules.eol)) {
        if ([string]$e.kind -ne $Kind) { continue }
        $m = $null
        try { $m = (Get-PlRegex -Pattern ([string]$e.re)).Match($Name) } catch { continue }
        if ($null -eq $m -or -not $m.Success) { continue }
        $end = [string](Get-PlField $e 'end' '')
        if (-not $end) {
            $parts = [System.Collections.Generic.List[string]]::new()
            for ($g = 1; $g -lt $m.Groups.Count; $g++) { $parts.Add([string]$m.Groups[$g].Value) }
            $end = [string](Get-PlField $e.ends ($parts -join '.') '')
        }
        if (-not $end) { return $null }
        $day = [datetime]::ParseExact($end, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        $days = ($Today - $day).Days
        if ($days -le 0) { return $null }
        $sev = 'Low'
        if ($days -gt [int]$rules.eolOldDays) { $sev = 'Medium' }
        $when = $end
        if ([bool](Get-PlField $e 'approx' $false)) { $when = $day.ToString('MMMM yyyy', [Globalization.CultureInfo]::InvariantCulture) }
        return [pscustomobject]@{ Id = [string]$e.id; Product = [string]$e.product; End = $end; Severity = $sev; Why = ('{0} has had no security updates since {1}' -f [string]$e.product, $when) }
    }
    return $null
}

function New-PlStoreAppItem {
    <#
    .SYNOPSIS
        Builds and judges the inventory item of one Store package; nothing for a framework or resource package.
    .DESCRIPTION
        Windows records how a package was signed: by the Store, as part of Windows, by an organisation, by
        another publisher (sideloaded), or not at all. A package registered from a folder in developer mode
        and an unsigned one are reported at Medium; one sideloaded with the signature of a publisher other
        than Microsoft at Low, because signed packages offered outside the Store are how the campaigns
        Microsoft described in December 2023 installed their loaders. A retired app is reported under the
        end-of-support check. Any package that Windows allows to be removed gets the action to remove it.
    .PARAMETER Package
        Name, PackageFullName, Publisher, Version, SignatureKind, IsFramework, IsResourcePackage,
        NonRemovable, IsDevelopmentMode and InstallLocation of the package.
    .PARAMETER Today
        The day to judge end of support by; today when not given.
    #>
    param($Package, [datetime]$Today = (Get-Date).Date)
    $name = [string](Get-PlField $Package 'Name' '')
    if (-not $name -or (ConvertTo-PlBool (Get-PlField $Package 'IsFramework' $false)) -or (ConvertTo-PlBool (Get-PlField $Package 'IsResourcePackage' $false))) { return }
    $kind = [string](Get-PlField $Package 'SignatureKind' '')
    $pub = [string](Get-PlField $Package 'Publisher' '')
    $cn = $pub
    $pm = [regex]::Match($pub, '(?i)(?:^|,\s*)CN=("[^"]*"|[^,]+)')
    if ($pm.Success) { $cn = $pm.Groups[1].Value.Trim().Trim('"') }
    $it = New-PlInvItem -Kind 'StoreApp' -Name $name -Path ([string](Get-PlField $Package 'InstallLocation' '')) -Location ([string](Get-PlField $Package 'PackageFullName' ''))
    $it.Publisher = $cn
    $it.State = $kind
    $it.Origin = 'Store app'
    $it.Detail = ('Version {0}; signed as: {1}; publisher: {2}' -f [string](Get-PlField $Package 'Version' ''), $kind, $pub)
    if (ConvertTo-PlBool (Get-PlField $Package 'IsDevelopmentMode' $false)) {
        Set-PlInvMinSeverity $it 'Medium' 'Registered from a folder in developer mode, not installed as a signed package: whoever can write to that folder changes what the app runs'
        Add-PlFinding $it 'EXEC-STOREAPPS'
    }
    elseif ($kind -eq 'None') {
        Set-PlInvMinSeverity $it 'Medium' 'The package is not signed'
        Add-PlFinding $it 'EXEC-STOREAPPS'
    }
    elseif ($kind -eq 'Developer' -and @(Get-PlCertNamePart -Name $pub -Part 'O') -notcontains 'Microsoft Corporation') {
        Set-PlInvMinSeverity $it 'Low' ('Installed from outside the Microsoft Store (sideloaded); signed by ' + $cn)
        Add-PlFinding $it 'EXEC-STOREAPPS'
    }
    $eol = Get-PlEolFinding -Kind 'appx' -Name $name -Today $Today
    if ($null -ne $eol) {
        Set-PlInvMinSeverity $it ([string]$eol.Severity) ([string]$eol.Why)
        Add-PlFinding $it 'UPD-EOLSOFT'
    }
    $rmm = Get-PlRmmMatch -Text ($name + ' ' + $cn)
    if ($null -ne $rmm) {
        $label = 'Remote access tool'
        if ([string]$rmm.cat -eq 'tunnel') { $label = 'Tunnel / overlay network tool' }
        Set-PlInvMinSeverity $it 'Medium' ('{0} installed: {1}' -f $label, $rmm.name)
        Add-PlFinding $it 'RA-RMM'
    }
    $it.NonDefault = ($kind -notin @('System', 'Store'))
    if ($kind -ne 'System' -and -not (ConvertTo-PlBool (Get-PlField $Package 'NonRemovable' $false)) -and $name -match '^[A-Za-z0-9.\-]+$') {
        $target = [pscustomobject]@{ kind = 'Appx'; name = $name }
        $it.Actions = @([pscustomobject]@{ Label = 'Remove app'; Target = $target; Desired = [pscustomobject]@{ Exists = $true; State = 'Absent' }; CheckId = 'EXEC-STOREAPPS'; Title = ('Remove the app ' + $name); Note = 'Removes the app for every user of this PC and from the image for new users.' })
    }
    Complete-PlInvItem $it
}

function Read-PlAppxPackages {
    <#
    .SYNOPSIS
        Lists the Store packages (MSIX and Appx) of this computer with how each was signed; throws when they
        cannot be listed.
    .DESCRIPTION
        The package cmdlets exist only in Windows PowerShell, so one child process lists the packages as JSON
        made of ASCII characters (a publisher name may hold others, and the console code page would garble
        them). As administrator the packages of every user are listed, otherwise those of this user.
    .PARAMETER Ahead
        Only start the child process, for the call without -Ahead that comes later in the scan.
    #>
    param([switch]$Ahead)
    $scope = '-AllUsers'
    if (-not $script:Pl.IsAdmin) { $scope = '' }
    $cmd = '$ErrorActionPreference = ''Stop''; $p = @(Get-AppxPackage __SCOPE__ | Select-Object Name, PackageFullName, Publisher, @{ n = ''Version''; e = { [string]$_.Version } }, @{ n = ''SignatureKind''; e = { [string]$_.SignatureKind } }, IsFramework, IsResourcePackage, NonRemovable, IsDevelopmentMode, InstallLocation); $j = ConvertTo-Json -InputObject $p -Compress -Depth 3; [regex]::Replace($j, ''[^\x20-\x7E]'', { param($m) ''\u{0:x4}'' -f [int][char]$m.Value })'
    $cmd = $cmd.Replace('__SCOPE__', $scope)
    if ($Ahead) { Invoke-PlWinPS -Command $cmd -Ahead; return }
    $r = Invoke-PlWinPS -Command $cmd
    if ($r.ExitCode -ne 0) { throw ('Get-AppxPackage failed ({0}): {1}' -f $r.ExitCode, ((@($r.Output) | Where-Object { $_ } | Select-Object -First 3) -join ' ')) }
    $json = ((@($r.Output) | Where-Object { $_ }) -join '').Trim()
    if (-not $json) { return }
    foreach ($pkg in @(ConvertFrom-PlJson -Json $json)) { if ($null -ne $pkg) { $pkg } }
}

function Get-PlPackageSignatureInfo {
    <#
    .SYNOPSIS
        Returns the signature information of the app package a file belongs to, or $null when the file lies in
        no installed package that was signed.
    .DESCRIPTION
        A file of an MSIX or Appx package needs no signature of its own: the package signature covers it (its
        block map holds a hash of every file, checked when the package is installed; MSIX and code signing,
        Microsoft Learn), and its folder under WindowsApps is written only by the deployment service. For such
        a file Get-AuthenticodeSignature answers NotSigned (WidgetService.exe of Microsoft's Widgets Platform
        Runtime on Windows 11). The package list is read once a scan, and only when such a file turns up.
        A package registered from a folder in development mode is not under WindowsApps and does not count.
    .PARAMETER Path
        Full path of the file.
    #>
    param([string]$Path)
    if ($Path -notmatch '(?i)\\WindowsApps\\[^\\]+\\.') { return $null }
    $c = $script:Pl.Cache['AppxPackages']
    if ($null -eq $c) {
        try { $c = [pscustomobject]@{ Packages = @(Read-PlAppxPackages); Error = '' } }
        catch {
            $c = [pscustomobject]@{ Packages = $null; Error = $_.Exception.Message }
            Write-PlLog ('App packages not read, so packaged files without a signature of their own stay unsigned: ' + $c.Error) 'Warn'
        }
        $script:Pl.Cache['AppxPackages'] = $c
    }
    # Text with .. in it starts with the folder of a package and names a file outside it (1.32.0).
    $Path = ConvertTo-PlPlainPath -Path $Path
    foreach ($pkg in @($c.Packages)) {
        if ($null -eq $pkg) { continue }
        $root = ([string](Get-PlField $pkg 'InstallLocation' '')).TrimEnd('\')
        if (-not $root -or $root -notmatch '(?i)\\WindowsApps\\[^\\]+$' -or [bool](Get-PlField $pkg 'IsDevelopmentMode' $false)) { continue }
        if (-not $Path.StartsWith($root + '\', [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        $publisher = [string](Get-PlField $pkg 'Publisher' '')
        $cn = ''
        $m = [regex]::Match($publisher, '(?:^|,\s*)CN=("[^"]+"|[^,]+)')
        if ($m.Success) { $cn = $m.Groups[1].Value.Trim('"') }
        $origin = ''
        switch ([string](Get-PlField $pkg 'SignatureKind' '')) {
            'System' { $origin = 'Windows' }
            'Store' { if (@(Get-PlCertNamePart -Name $publisher -Part 'O') -contains 'Microsoft Corporation') { $origin = 'Microsoft' } else { $origin = 'ThirdParty' } }
            'Enterprise' { $origin = 'ThirdParty' }
            'Developer' { $origin = 'ThirdParty' }
        }
        if (-not $origin) { return $null }
        return [pscustomobject]@{ Origin = $origin; Signer = $cn; Status = 'PackageSigned'; Company = '' }
    }
    return $null
}

function Get-PlInvStoreApps {
    <#
    .SYNOPSIS
        Lists Store packages (MSIX and Appx) with how each was signed, and flags sideloaded, unsigned and
        retired ones.
    .DESCRIPTION
        The packages come from Read-PlAppxPackages, or from this scan's cache when the signature of a packaged
        file already needed them (Get-PlPackageSignatureInfo).
    #>
    $cached = $script:Pl.Cache['AppxPackages']
    if ($null -ne $cached -and $null -ne $cached.Packages) { $list = @($cached.Packages) }
    else { $list = @(Read-PlAppxPackages) }
    $seen = (New-PlMap)
    foreach ($pkg in $list) {
        if ($null -eq $pkg) { continue }
        # One line per package: the same package installed for several users is one item.
        $id = ([string](Get-PlField $pkg 'PackageFullName' '')).ToUpperInvariant()
        if (-not $id -or $seen.ContainsKey($id)) { continue }
        $seen[$id] = $true
        New-PlStoreAppItem -Package $pkg
    }
}

function Get-PlInvSoftware {
    <#
    .SYNOPSIS
        Lists installed software from the uninstall keys.
    #>
    $roots = @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
    $seen = (New-PlMap)
    foreach ($root in $roots) {
        foreach ($sub in @(Get-PlRegSubKeyNames -Path $root)) {
            $k = $root + '\' + $sub
            $vals = (New-PlMap)
            foreach ($v in @(Get-PlRegValues -Path $k)) { $vals[$v.Name.ToUpperInvariant()] = $v.Expanded }
            $get = { param($n, $d) if ($vals.ContainsKey($n)) { $vals[$n] } else { $d } }
            $name = [string](& $get 'DISPLAYNAME' '')
            if (-not $name) { continue }
            $sc = 0; [void][int]::TryParse([string](& $get 'SYSTEMCOMPONENT' 0), [ref]$sc)
            if ($sc -eq 1) { continue }
            if ([string](& $get 'PARENTKEYNAME' '')) { continue }
            $ver = [string](& $get 'DISPLAYVERSION' '')
            $dedupe = ($name + '|' + $ver).ToUpperInvariant()
            if ($seen.ContainsKey($dedupe)) { continue }
            $seen[$dedupe] = $true
            $pub = [string](& $get 'PUBLISHER' '')
            $it = New-PlInvItem -Kind 'Software' -Name (($name + ' ' + $ver).Trim()) -Location $k
            $it.Publisher = $pub
            $it.Origin = 'Software'
            $it.Path = [string](& $get 'INSTALLLOCATION' '')
            $it.Detail = ('Installed {0}' -f (& $get 'INSTALLDATE' 'unknown'))
            $rmm = Get-PlRmmMatch -Text ($name + ' ' + $pub)
            if ($null -ne $rmm) {
                $label = 'Remote access tool'; if ([string]$rmm.cat -eq 'tunnel') { $label = 'Tunnel / overlay network tool' }
                Set-PlInvMinSeverity $it 'Medium' ('{0} installed: {1}' -f $label, $rmm.name)
                Add-PlFinding $it 'RA-RMM'
            }
            $eol = Get-PlEolFinding -Kind 'program' -Name $name
            if ($null -ne $eol) {
                Set-PlInvMinSeverity $it ([string]$eol.Severity) ([string]$eol.Why)
                Add-PlFinding $it 'UPD-EOLSOFT'
            }
            $it.NonDefault = ($pub -notmatch '^(?i)Microsoft')
            Complete-PlInvItem $it
        }
    }
}

function Get-PlWatchedLogTable {
    <#
    .SYNOPSIS
        Returns the event logs that record what attackers do, each with what it records and how a disabled one
        is treated.
    .DESCRIPTION
        Pure. Tier Keep: logs Windows 10 and 11 write by default (as read on Windows 10 22H2) and that detection
        relies on; one that is switched off is a finding of LOG-CHANNELS (ATT&CK T1685.001). Tier Check: logs
        Windows leaves off, which a check of their own (in Check) turns on; the row points to that check. Keys
        are log names, compared without regard to case.
    #>
    $t = (New-PlMap)
    $keep = {
        param([string]$Name, [string]$Why)
        $t[$Name] = [pscustomobject]@{ Tier = 'Keep'; Why = $Why; Check = '' }
    }
    $check = {
        param([string]$Name, [string]$Why, [string]$CheckId)
        $t[$Name] = [pscustomobject]@{ Tier = 'Check'; Why = $Why; Check = $CheckId }
    }
    & $keep 'Microsoft-Windows-PowerShell/Operational' 'PowerShell script block and module logging (events 4104 and 4103) are written here.'
    & $keep 'PowerShellCore/Operational' 'PowerShell 7 script block and module logging are written here.'
    & $keep 'Microsoft-Windows-WMI-Activity/Operational' 'Records WMI errors and the registration of permanent WMI event subscriptions (event 5861), a way to persist.'
    & $keep 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall' 'Records firewall rules being added, changed or deleted, and firewall settings changing.'
    & $keep 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' 'Records Remote Desktop and console sign-ins, reconnections and sign-outs.'
    & $keep 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' 'Records incoming Remote Desktop connections with the address they came from.'
    & $keep 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational' 'Records Remote Desktop connection attempts at the network level, with the client address.'
    & $keep 'Microsoft-Windows-Bits-Client/Operational' 'Records BITS transfer jobs and the addresses they download from (ATT&CK T1197).'
    & $keep 'Microsoft-Windows-CodeIntegrity/Operational' 'Records drivers and files that code integrity blocked or would have blocked.'
    & $keep 'Microsoft-Windows-NTLM/Operational' 'Records NTLM authentication when NTLM auditing is turned on.'
    & $keep 'Microsoft-Windows-SMBServer/Security' 'Records SMB server security events, such as connections refused for missing signing or encryption.'
    & $keep 'Microsoft-Windows-SMBClient/Security' 'Records SMB client security events for connections to other computers'' shares.'
    & $keep 'Microsoft-Windows-WinRM/Operational' 'Records WinRM sessions, which PowerShell remoting runs over (ATT&CK T1021.006).'
    & $keep 'Microsoft-Windows-AppLocker/EXE and DLL' 'Records which programs and DLLs AppLocker allowed or blocked.'
    & $keep 'Microsoft-Windows-AppLocker/MSI and Script' 'Records which installers and scripts AppLocker allowed or blocked.'
    & $keep 'Microsoft-Windows-Shell-Core/Operational' 'Records the commands Windows starts from the Run and RunOnce keys at sign-in.'
    & $keep 'Microsoft-Windows-Sysmon/Operational' 'Sysmon writes everything it records here.'
    & $keep 'Microsoft-Windows-Windows Defender/Operational' 'Records what Microsoft Defender Antivirus detected and did, and changes to its settings (events 1116, 5001, 5007); ransomware switches it off (SigmaHQ, LockBit 3.0).'
    & $check 'Microsoft-Windows-TaskScheduler/Operational' 'Records every scheduled task start, action and result.' 'LOG-TASKSCHED'
    & $check 'Microsoft-Windows-DNS-Client/Operational' 'Records the names this PC looks up in DNS.' 'LOG-DNSCLIENT'
    & $check 'Microsoft-Windows-DriverFrameworks-UserMode/Operational' 'Records USB and other devices handled by user-mode drivers being connected.' 'LOG-USBDEVICES'
    & $check 'Microsoft-Windows-PrintService/Operational' 'Records print jobs and printer drivers being added.' 'LOG-PRINTSVC'
    return $t
}

function Format-PlLogSize {
    <#
    .SYNOPSIS
        Formats a size in bytes as megabytes with one decimal, for the event log rows.
    .PARAMETER Bytes
        The size, or $null when it is not known.
    #>
    param($Bytes)
    if ($null -eq $Bytes) { return 'unknown' }
    return ('{0:N1} MB' -f ([double]$Bytes / 1048576))
}

function Get-PlInvEventLogs {
    <#
    .SYNOPSIS
        Lists every event log with whether it records, and an action to switch it on or off.
    .DESCRIPTION
        One row per log (channel). A log that records attacks and is switched off is a finding of LOG-CHANNELS;
        an analytic or debug log that is on (Windows ships them off) is marked not default. Each log gets
        Enable log or Disable log, through the EventLog target that the checks use, so the change is journaled
        and can be restored. The classic logs (Application, System, Security and the like) get no action:
        Palisade does not switch them off. Neither does a log whose settings could not be read.
    #>
    $watched = Get-PlWatchedLogTable
    $chanRoot = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\'
    foreach ($l in @(Get-PlEventLogTable)) {
        $name = [string]$l.Name
        $loc = $chanRoot + $name
        if ($l.Classic) { $loc = 'HKLM\SYSTEM\CurrentControlSet\Services\EventLog\' + $name }
        $it = New-PlInvItem -Kind 'EventLog' -Name $name -Path ([Environment]::ExpandEnvironmentVariables([string]$l.File)) -Location $loc
        $it.Origin = 'Windows'
        if ($l.Error) {
            $it.State = 'Unreadable'
            $it.Detail = 'Its settings could not be read: ' + [string]$l.Error
            $it.ReasonList.Add('Settings could not be read')
            # A log LOG-CHANNELS watches and could not read is not a log that records: the check is not evaluated.
            if ($watched.ContainsKey($name)) { Add-PlInvError -CheckIds @('LOG-CHANNELS') -Message ('The log {0} could not be read: {1}' -f $name, [string]$l.Error) }
            Complete-PlInvItem $it
            continue
        }
        $on = [bool]$l.Enabled
        $it.State = 'Disabled'; if ($on) { $it.State = 'Enabled' }
        $records = 'none'; if ($null -ne $l.Records) { $records = ('{0:N0}' -f [long]$l.Records) }
        $last = ''; if ($null -ne $l.LastWrite) { $last = '; last written ' + ([datetime]$l.LastWrite).ToString('yyyy-MM-dd HH:mm') }
        $it.Detail = ('Type: {0}; records: {1}; file {2} of at most {3}; when full: {4}; provider: {5}{6}' -f $l.Type, $records, (Format-PlLogSize $l.FileBytes), (Format-PlLogSize $l.MaxBytes), $l.Mode, $l.Provider, $last)
        $w = $null
        if ($watched.ContainsKey($name)) { $w = $watched[$name] }
        $analytic = ([string]$l.Type -in @('Analytical', 'Debug'))
        if ($null -ne $w) {
            if ($on) { $it.ReasonList.Add('Records attack activity: ' + $w.Why) }
            elseif ($w.Tier -eq 'Keep') {
                Add-PlReason $it 40 ('Switched off, although it records attack activity: ' + $w.Why)
                Add-PlFinding $it 'LOG-CHANNELS'
                $it.NonDefault = $true
            }
            else {
                $it.ReasonList.Add(('Off, as Windows leaves it; check {0} turns it on. {1}' -f $w.Check, $w.Why))
                $it.Related = [string]$w.Check
            }
        }
        if ($analytic -and $on) {
            Add-PlReason $it 5 'Analytic or debug log switched on: Windows ships these off, and they can write many events'
            $it.NonDefault = $true
        }
        if (-not $l.Classic) {
            $tg = [pscustomobject]@{ kind = 'EventLog'; log = $name; prop = 'Enabled' }
            # The review and the journal file the change under the check of its own that a log has, if any.
            $checkId = 'LOG-CHANNELS'
            if ($null -ne $w -and $w.Tier -eq 'Check') { $checkId = [string]$w.Check }
            if ($on) {
                $note = ''
                if ($null -ne $w) { $note = 'LOWERS PROTECTION: Switches off a log that records attack activity. ' + $w.Why }
                $it.Actions = @([pscustomobject]@{ Label = 'Disable log'; Target = $tg; Desired = [pscustomobject]@{ Exists = $true; Value = $false }; CheckId = $checkId; Title = 'Disable event log ' + $name; Note = $note })
            }
            else {
                $note = ''
                if ($analytic) { $note = 'Enabling an analytic or debug log clears the events it holds, and such a log can write many events while it is on.' }
                $it.Actions = @([pscustomobject]@{ Label = 'Enable log'; Target = $tg; Desired = [pscustomobject]@{ Exists = $true; Value = $true }; CheckId = $checkId; Title = 'Enable event log ' + $name; Note = $note })
            }
        }
        else { $it.ReasonList.Add('Classic log: Palisade does not switch it on or off') }
        Complete-PlInvItem $it
    }
    # The times a log was cleared (LOG-CLEARED): a part of its own, so a log that cannot be read marks only
    # that check.
    try { Get-PlLogClearedItems }
    catch {
        Write-PlLog ('Cleared logs could not be read: ' + $_.Exception.Message) 'Warn'
        Add-PlInvError -CheckIds @('LOG-CLEARED') -Message ('The events that record a cleared log could not be read: ' + $_.Exception.Message)
    }
}

function Get-PlAuditCatalog {
    <#
    .SYNOPSIS
        Returns the audit policy subcategories with the events each writes, in the order of the table.
    .DESCRIPTION
        Pure. Reads $script:PlAuditSubcategories and $script:PlAuditEvents (05_data.ps1). Each entry has Guid (in
        braces, upper case), Category, Name and Events (an array); each event has Id, Type (S, F, SF or empty) and
        Title.
    #>
    $byName = (New-PlMap)
    $list = [System.Collections.Generic.List[object]]::new()
    foreach ($row in $script:PlAuditSubcategories) {
        $p = ([string]$row).Split('|')
        $e = [pscustomobject]@{ Guid = $p[0].ToUpperInvariant(); Category = $p[1]; Name = $p[2]; Events = ([System.Collections.Generic.List[object]]::new()) }
        $byName[$p[2]] = $e
        $list.Add($e)
    }
    foreach ($row in $script:PlAuditEvents) {
        # The title is the last field and may itself hold a |.
        $p = ([string]$row).Split([char[]]@('|'), 4)
        if (-not $byName.ContainsKey($p[0])) { throw ("The audit event row '{0}' names no subcategory." -f $row) }
        $byName[$p[0]].Events.Add([pscustomobject]@{ Id = [int]$p[1]; Type = $p[2]; Title = $p[3] })
    }
    # Plain arrays: @() around an empty generic list read from a property throws "Argument types do not match".
    foreach ($e in $list) { $e.Events = $e.Events.ToArray() }
    return $list.ToArray()
}

function Get-PlInvAuditPolicy {
    <#
    .SYNOPSIS
        Lists every audit policy subcategory with what it records now, the Security log events it writes, and
        actions to change what it records.
    .DESCRIPTION
        One row per subcategory of Get-PlAuditCatalog (60 on Windows 10 and 11), with the system setting read by
        auditpol /backup (Get-PlAuditTable), which names subcategories by GUID, so the language of Windows does
        not matter. The event ids are in the row's reasons, so typing 4624 in the search box finds Logon; the
        details list each event with its title. Each row offers the other three settings (success and failure,
        success only, failure only, none) through the Audit target the checks use, so a change is reviewed,
        journaled and restored like any other, and is filed under the catalog check that sets the same
        subcategory when there is one. A change that stops events being written is marked LOWERS PROTECTION.
        Nothing here is a finding: the LOG-AUD checks judge the subcategories that matter most.
    #>
    $table = Get-PlAuditTable
    $idx = Get-PlCatalogTargetIndex
    # The four settings, as auditpol numbers them: bit 1 success, bit 2 failure.
    $choices = @(
        [pscustomobject]@{ Value = 3; Label = 'Set auditing to success and failure' }
        [pscustomobject]@{ Value = 1; Label = 'Set auditing to success only' }
        [pscustomobject]@{ Value = 2; Label = 'Set auditing to failure only' }
        [pscustomobject]@{ Value = 0; Label = 'Switch auditing off' }
    )
    $states = @{ 3 = 'Success and Failure'; 1 = 'Success'; 2 = 'Failure'; 0 = 'No auditing' }
    $marks = @{ 'S' = ' (success)'; 'F' = ' (failure)'; 'SF' = ' (success or failure)' }
    foreach ($s in @(Get-PlAuditCatalog)) {
        $it = New-PlInvItem -Kind 'Audit' -Name $s.Name -Location ('Audit policy\' + $s.Category)
        $it.Origin = 'Windows'
        $v = 0
        $read = $table.ContainsKey($s.Guid)
        $now = 'Not reported'
        if ($read) { $v = ([int]$table[$s.Guid]) -band 3; $now = $states[$v] }
        else { $it.ReasonList.Add('Not in what auditpol reported: what it records is not known, so it is not changed from here') }
        $it.State = $now
        $ids = @($s.Events | ForEach-Object { [string]$_.Id })
        if ($ids.Count -gt 0) { $it.ReasonList.Add('Events ' + ($ids -join ', ')) }
        else { $it.ReasonList.Add('Microsoft lists no events for this subcategory') }
        $lines = [System.Collections.Generic.List[string]]::new()
        $lines.Add(('Category {0}, subcategory GUID {1}. Records now: {2}. The events it writes to the Security log:' -f $s.Category, $s.Guid, $now))
        foreach ($e in $s.Events) {
            $m = ''
            if ($marks.ContainsKey([string]$e.Type)) { $m = $marks[[string]$e.Type] }
            $lines.Add(('{0}{1}: {2}' -f $e.Id, $m, $e.Title))
        }
        if ($ids.Count -eq 0) { $lines.Add('(none listed by Microsoft)') }
        $it.Detail = ($lines -join "`n")
        $cid = ''
        $key = 'Audit|' + $s.Guid
        if ($idx.ContainsKey($key)) { $cid = [string]$idx[$key].CheckId; $it.Related = $cid }
        $tg = [pscustomobject]@{ kind = 'Audit'; guid = $s.Guid; sub = $s.Name }
        $acts = foreach ($c in $choices) {
            # A setting that was not read offers no change: what it would lower is not known.
            if (-not $read) { break }
            $want = [int]$c.Value
            if ($want -eq $v) { continue }
            # What is recorded now and would not be afterwards.
            $lost = $v -band (-bnot $want)
            $note = ''
            if ($lost -ne 0) { $note = ('LOWERS PROTECTION: Windows stops writing the {0} events of {1} to the Security log.' -f $states[$lost].ToLowerInvariant(), $s.Name) }
            [pscustomobject]@{ Label = [string]$c.Label; Target = $tg; Desired = [pscustomobject]@{ Exists = $true; Value = $want }; CheckId = $cid; Title = ('{0}: {1}' -f $c.Label, $s.Name); Note = $note }
        }
        $it.Actions = @($acts)
        Complete-PlInvItem $it
    }
}

# Checks whose answer without elevation is about what a standard user can see: Test-PlInventoryFinding says so
# (Info), and since 1.24.2 a key that could not be read without elevation is named in that answer instead of
# leaving it unanswered (Get-PlInventory). A part that failed still leaves them unanswered.
$script:PlUserViewChecks = @('PERS-TASKS', 'RA-RMM', 'PERS-MASQUERADE', 'PERS-LISTENERS')

# Which checks each collector feeds: when a collector fails, these checks have no answer (they must not pass).
# tools/pslint.py compares this table with the Add-PlFinding calls in the collectors.
$script:PlInvFeeds = [ordered]@{
    Processes   = @('PERS-MASQUERADE', 'RA-RMM')
    Services    = @('PERS-SERVICES', 'PRIV-SVCACL', 'PRIV-UNQUOTED', 'RA-RMM')
    Drivers     = @('PERS-DRIVERS', 'PERS-ROOTKIT', 'PERS-VULNDRV', 'RA-RMM')
    Tasks       = @('PERS-TASKS', 'PRIV-TASKACL', 'RA-RMM')
    Autoruns    = @('PERS-RUNKEYS', 'RA-RMM')
    Persistence = @('PERS-ACCESSIBILITY', 'PERS-APPINIT', 'PERS-ASEP', 'PERS-BOOTEXEC', 'PERS-COM', 'PERS-IFEO', 'PERS-LSA', 'PERS-NETSH', 'PERS-PRINT', 'PERS-ROOTCA', 'PERS-TIMEPROV', 'PERS-UNATTEND', 'PERS-WINLOGON', 'PERS-WMI', 'RA-RMM')
    Policies    = @('PERS-POLICY')
    Network     = @('FW-RULES', 'NET-SHARES', 'PERS-LISTENERS', 'RA-RMM')
    Software    = @('RA-RMM', 'UPD-EOLSOFT')
    StoreApps   = @('RA-RMM', 'UPD-EOLSOFT', 'EXEC-STOREAPPS')
    EventLogs   = @('LOG-CHANNELS', 'LOG-CLEARED')
    Hiding      = @('PERS-ADS', 'PERS-BITS', 'PERS-BROWSEREXT', 'PERS-DLLHIJACK', 'PERS-EARLYBOOT', 'PERS-EVASION', 'PERS-HIDDENACCT', 'PERS-OFFICE', 'PERS-PIPES', 'PERS-PORTPROXY',
                    'PERS-PSPROFILE', 'PERS-REGHIDE', 'PERS-REMOTE', 'PERS-ROOTKIT', 'PERS-SHORTCUTS', 'RA-RMM')
    AuditPolicy = @()
}

function Add-PlInvError {
    <#
    .SYNOPSIS
        Records that part of the inventory could not be read, for the checks that depend on it.
    .DESCRIPTION
        Test-PlInventoryFinding reports such a check as Error when it has no findings, instead of Pass: no
        findings in data that could not be read says nothing.
    .PARAMETER CheckIds
        Ids of the checks that depend on the part that failed.
    .PARAMETER Message
        What could not be read, and why.
    #>
    param([string[]]$CheckIds, [string]$Message)
    if ($null -eq $script:Pl.InvErrors) { $script:Pl.InvErrors = (New-PlMap) }
    foreach ($id in @($CheckIds)) {
        if (-not $id) { continue }
        if (-not $script:Pl.InvErrors.ContainsKey($id)) { $script:Pl.InvErrors[$id] = [System.Collections.Generic.List[string]]::new() }
        if (-not $script:Pl.InvErrors[$id].Contains($Message)) { $script:Pl.InvErrors[$id].Add($Message) }
    }
}

function Add-PlIfeoUnread {
    <#
    .SYNOPSIS
        Says that a key of Image File Execution Options or SilentProcessExit could not be read, for the checks
        that judge it (1.24.1).
    .PARAMETER Path
        The key.
    .PARAMETER ErrorRecord
        The error of the read.
    .PARAMETER CheckIds
        The checks that judge the key.
    #>
    param([string]$Path, $ErrorRecord, [string[]]$CheckIds)
    $why = 'error'
    if ($null -ne $ErrorRecord) { $why = $ErrorRecord.Exception.GetBaseException().Message }
    Write-PlLog ('Key {0} could not be read: {1}' -f $Path, $why) 'Warn'
    Add-PlInvError -CheckIds $CheckIds -Message ('The key {0} could not be read: {1}' -f $Path, $why)
}

function Test-PlCimAccessDenied {
    <#
    .SYNOPSIS
        Says whether an exception is a CIM query that Windows refused for lack of rights (Access is denied).
    .PARAMETER Exception
        The exception that a cmdlet over CIM threw.
    #>
    param($Exception)
    for ($e = $Exception; $null -ne $e; $e = $e.InnerException) {
        # NativeErrorCode AccessDenied, or StatusCode 2: CIM_ERR_ACCESS_DENIED of the CIM status codes (DSP0200).
        if ($e.GetType().FullName -eq 'Microsoft.Management.Infrastructure.CimException' -and ([string]$e.NativeErrorCode -eq 'AccessDenied' -or [int]$e.StatusCode -eq 2)) { return $true }
    }
    return $false
}

function Add-PlInvNeedsAdmin {
    <#
    .SYNOPSIS
        Records that Windows lets only administrators read a part of the inventory, for the checks that depend
        on it: without elevation they answer NeedsAdmin, as a check marked admin in the catalog does.
    .DESCRIPTION
        For a part whose rights differ by Windows release, so that the catalog cannot mark the check (FW-RULES:
        the firewall rules, refused to standard users on Windows 10). Test-PlInventoryFinding reads it.
    .PARAMETER CheckIds
        Ids of the checks that depend on the part.
    .PARAMETER Message
        What Windows refused.
    #>
    param([string[]]$CheckIds, [string]$Message)
    if ($null -eq $script:Pl.InvNeedsAdmin) { $script:Pl.InvNeedsAdmin = (New-PlMap) }
    foreach ($id in @($CheckIds)) { if ($id) { $script:Pl.InvNeedsAdmin[$id] = $Message } }
}

function Add-PlInvNote {
    <#
    .SYNOPSIS
        Records something the checks that depend on a part of the inventory should say, without changing their
        answer: a key that could not be read where none of their rules looks (1.24.1).
    .DESCRIPTION
        Test-PlInventoryFinding adds the notes to the detail of such a check.
    .PARAMETER CheckIds
        Ids of the checks that depend on the part.
    .PARAMETER Message
        What to say.
    #>
    param([string[]]$CheckIds, [string]$Message)
    if ($null -eq $script:Pl.InvNotes) { $script:Pl.InvNotes = (New-PlMap) }
    foreach ($id in @($CheckIds)) {
        if (-not $id) { continue }
        if (-not $script:Pl.InvNotes.ContainsKey($id)) { $script:Pl.InvNotes[$id] = [System.Collections.Generic.List[string]]::new() }
        if (-not $script:Pl.InvNotes[$id].Contains($Message)) { $script:Pl.InvNotes[$id].Add($Message) }
    }
}

function Get-PlOtherProfiles {
    <#
    .SYNOPSIS
        Lists the people with a profile on this PC other than the user whose per-user settings Palisade reads,
        each with whether Windows has their settings loaded.
    .DESCRIPTION
        Local and domain accounts (S-1-5-21-) and Microsoft Entra ID accounts (S-1-12-1-), as Get-PlProfileDirs
        keeps them. Windows loads the registry of a person under HKEY_USERS while that person is signed in.
    #>
    $hive = ''
    if (-not (Test-PlNoUser)) { $hive = Get-PlUserHiveSid }
    $loaded = @(Get-PlRegSubKeyNames -Path 'HKU\')
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($sid in @(Get-PlRegSubKeyNames -Path 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList')) {
        if ($sid -notmatch '^S-1-(?:5-21|12-1)-[0-9-]+$') { continue }
        if ([string]::Equals($sid, $hive, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $out.Add([pscustomobject]@{ Sid = $sid; Name = (Get-PlSidAccountName -Sid $sid); SignedIn = ($loaded -contains $sid) })
    }
    return $out.ToArray()
}

function Add-PlOtherUsersNote {
    <#
    .SYNOPSIS
        Says on the checks of per-user startup places whose registry was read and whose was not (1.28.0).
    .DESCRIPTION
        Palisade reads the per-user places in the registry of one user. The other people with a profile on this
        PC are named, so that a clean answer is not taken to cover them; the Startup folders of all of them are
        read when Palisade runs elevated (Get-PlStartupFolders).
    #>
    $others = @(Get-PlOtherProfiles)
    $noUser = Test-PlNoUser
    if ($others.Count -eq 0 -and -not $noUser) { return }
    if ($noUser) { $msg = ('Nobody is signed in at the console, so the per-user places read in the registry are those of {0}, an account no person signs in with.' -f (Get-PlSidAccountName -Sid ([string](Get-PlOsInfo).CurrentUserSid))) }
    else { $msg = ('The per-user places in the registry were read for {0}.' -f (Get-PlSidAccountName -Sid (Get-PlUserHiveSid))) }
    if ($others.Count -gt 0) {
        $list = @($others | ForEach-Object { '{0} ({1})' -f $_.Name, $(if ($_.SignedIn) { 'signed in in another session' } else { 'not signed in' }) })
        $msg += (' Not read: those of {0}. Palisade reads the registry of one user, and Windows loads the registry of a person only while they are signed in.' -f ($list -join ', '))
        if ($script:Pl.IsAdmin) { $msg += ' The Startup folders of every profile were read.' }
        else { $msg += ' Run Palisade elevated to read the Startup folders of every profile too.' }
    }
    Add-PlInvNote -CheckIds @('PERS-RUNKEYS', 'PERS-ASEP', 'PERS-COM') -Message $msg
}

function Invoke-PlReadFor {
    <#
    .SYNOPSIS
        Runs a script block whose registry reads are for some checks only, and returns what it returns.
    .DESCRIPTION
        A key that denies reading while the block runs is noted for these checks ($script:Pl.ReadFor,
        Add-PlRegUnread), so Get-PlInventory leaves only them unanswered and not every check of the part
        (1.24.2). What was set before is set again afterwards, also when the block fails.
    .PARAMETER CheckIds
        The checks the reads are for: every check that what the block reads can change.
    .PARAMETER Body
        The reads.
    #>
    param([string[]]$CheckIds, [scriptblock]$Body)
    $was = $script:Pl.ReadFor
    $script:Pl.ReadFor = @($CheckIds)
    try { & $Body }
    finally { $script:Pl.ReadFor = $was }
}

function Set-PlInvItemVisible {
    <#
    .SYNOPSIS
        Rewrites the text fields of a finished inventory item so that hidden characters are written out, and
        keeps what was read in Raw for the fields this changed.
    .DESCRIPTION
        Runs once per item, after scoring: the rules see the text as it is, people see it with nothing hidden.
        Actions keep their own targets and are not touched. Items without such characters, nearly all of them,
        cost one test of their joined text.
    .PARAMETER Item
        The inventory item to finish.
    #>
    param($Item)
    $probe = [string]::Concat([string]$Item.Name, [string]$Item.Path, [string]$Item.Location, [string]$Item.State, [string]$Item.User, [string]$Item.Publisher, [string]$Item.Company, [string]$Item.Payload, [string]$Item.Reasons)
    $long = [string]::Concat([string]$Item.Command, [string]$Item.Detail)
    if (-not $script:PlHiddenLineRe.IsMatch($probe) -and -not $script:PlHiddenTextRe.IsMatch($long)) { return $Item }
    $raw = (New-PlOrderedMap)
    foreach ($f in @('Name', 'Path', 'Location', 'State', 'User', 'Publisher', 'Company', 'Payload', 'Reasons')) {
        $v = [string]$Item.$f
        if ($v -and $script:PlHiddenLineRe.IsMatch($v)) {
            $raw[$f] = $v
            $Item.$f = Limit-PlText -Text (ConvertTo-PlVisibleText -Text $v) -Max 4096
        }
    }
    foreach ($f in @('Command', 'Detail')) {
        $v = [string]$Item.$f
        if ($v -and $script:PlHiddenTextRe.IsMatch($v)) {
            $raw[$f] = $v
            $Item.$f = Limit-PlText -Text (ConvertTo-PlVisibleText -Text $v -KeepLines) -Max $script:PlMaxCommandText
        }
    }
    if ($raw.Count -gt 0) { $Item.Raw = [pscustomobject]$raw }
    return $Item
}

function Get-PlInvCollectorsFor {
    <#
    .SYNOPSIS
        Returns the names of the collectors that feed the given inventory checks, in collector order.
    .DESCRIPTION
        The names are written to the output one by one: wrap the call in @( ).
    .PARAMETER CheckIds
        Ids of inventory checks.
    #>
    param([string[]]$CheckIds)
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($k in $script:PlInvFeeds.Keys) {
        foreach ($id in @($CheckIds)) {
            if (@($script:PlInvFeeds[$k]) -contains $id) { $names.Add([string]$k); break }
        }
    }
    return $names.ToArray()
}

function Get-PlInventory {
    <#
    .SYNOPSIS
        Runs every inventory collector; one that fails is logged, keeps the items it had produced, and marks
        the checks it feeds as not evaluated.
    .DESCRIPTION
        What could not be read is kept by collector too, in $script:Pl.InvPartErrors (1.33.0): the name of the
        collector and the reasons as one line of text. The checks have theirs in InvErrors, but a report of a part
        that feeds no check, or that is asked for alone, had nothing to say it with.
    .PARAMETER Only
        Names of the collectors to run; all when empty.
    #>
    param([string[]]$Only)
    $collectors = [ordered]@{
        Processes   = 'Get-PlInvProcesses'
        Services    = 'Get-PlInvServices'
        Drivers     = 'Get-PlInvDrivers'
        Tasks       = 'Get-PlInvTasks'
        Autoruns    = 'Get-PlInvAutoruns'
        Persistence = 'Get-PlInvPersistence'
        Policies    = 'Get-PlInvPolicies'
        Network     = 'Get-PlInvNetwork'
        Software    = 'Get-PlInvSoftware'
        StoreApps   = 'Get-PlInvStoreApps'
        EventLogs   = 'Get-PlInvEventLogs'
        Hiding      = 'Get-PlInvHiding'
        AuditPolicy = 'Get-PlInvAuditPolicy'
    }
    $script:Pl.InvErrors = (New-PlMap)
    $script:Pl.InvNotes = (New-PlMap)
    $script:Pl.InvNeedsAdmin = (New-PlMap)
    $script:Pl.InvPartErrors = (New-PlMap)
    $script:Pl.SlowMatchMs = 0
    $script:Pl.Cache.Remove('FindingIndex')
    # What is known of a file is kept while the inventory runs, and no longer: a re-check reads it anew. By the exact
    # text of the path, so that no two spellings share an answer.
    $script:Pl.Cache['InvSigKeys'] = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
    $script:Pl.Cache['InvPathFacts'] = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
    $items = [System.Collections.Generic.List[object]]::new()
    $n = 0
    foreach ($k in $collectors.Keys) {
        $n++
        if ($Only -and $Only -notcontains $k) { continue }
        if (Test-PlStopRequested) { Write-PlLog ('Inventory stopped in the window before ' + $k); break }
        Send-PlMessage -Type 'Progress' -Data @{ Phase = 'Inventory'; Done = $n; Total = $collectors.Count; Text = ('Inventory: ' + $k) }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $unread = [int]$script:Pl.RegUnreadCount
        $script:Pl.ReadFor = $null
        $stop = $null
        $why = [System.Collections.Generic.List[string]]::new()
        # The reasons the parts before this one gave: each is a list of texts, or one text.
        $had = @(@($script:Pl.InvErrors.Values) + @($script:Pl.InvNeedsAdmin.Values) | ForEach-Object { $_ })
        try {
            # Streamed into the list item by item: what a collector produced before it failed is kept.
            & $collectors[$k] | ForEach-Object {
                if ($null -ne $_ -and $null -ne $_.PSObject.Properties['Collector']) {
                    $_.Collector = [string]$k
                    $items.Add((Set-PlInvItemVisible -Item $_))
                }
            }
        }
        catch { $stop = [string]$_.Exception.Message }
        foreach ($m in @(@($script:Pl.InvErrors.Values) + @($script:Pl.InvNeedsAdmin.Values) | ForEach-Object { $_ })) {
            if ($had -cnotcontains [string]$m -and -not $why.Contains([string]$m)) { $why.Add([string]$m) }
        }
        if ($null -ne $stop) {
            Write-PlLog ('Inventory collector {0} failed: {1}' -f $k, $stop) 'Warn'
            Add-PlInvError -CheckIds @($script:PlInvFeeds[$k]) -Message ('The {0} part of the inventory stopped with an error: {1}' -f $k, $stop)
            $why.Insert(0, ('It stopped with an error: ' + $stop))
        }
        # A key that denied reading looks empty to the registry helpers (Add-PlRegUnread): what it holds was not
        # listed, so the checks this part feeds are not evaluated, or say that their list may be incomplete.
        # Since 1.24.1 a key read for some checks only ($script:Pl.ReadFor) marks those checks alone, and the
        # policy walk judges its keys by where its rules look: a key no rule looks at, or above or below, holds
        # no policy PERS-POLICY judges, which then says it was not read. Since 1.24.2, without elevation, a
        # check whose answer is about what a standard user can see names the key in that answer instead.
        $script:Pl.ReadFor = $null
        if ([int]$script:Pl.RegUnreadCount -gt $unread) {
            $judge = ''
            if ($k -eq 'Policies') { $judge = 'Test-PlPolicyKeyJudged' }
            $miss = Get-PlRegUnreadSince -Since $unread -Matters $judge
            if ($miss) { Write-PlLog ('Inventory {0}: {1}' -f $k, $miss) 'Warn'; $why.Add($miss) }
            foreach ($id in @($script:PlInvFeeds[$k])) {
                if (-not $id) { continue }
                $mine = Get-PlRegUnreadSince -Since $unread -CheckId $id -Matters $judge
                if (-not $mine) { continue }
                $said = ('The {0} part of the inventory: {1}.' -f $k, $mine.TrimEnd('.'))
                if (-not $script:Pl.IsAdmin -and $script:PlUserViewChecks -contains $id) { Add-PlInvNote -CheckIds @($id) -Message $said }
                else { Add-PlInvError -CheckIds @($id) -Message $said }
            }
            if ($judge) {
                $aside = Get-PlRegUnreadSince -Since $unread -Matters $judge -Aside
                if ($aside) {
                    Write-PlLog ('Inventory {0}: {1}, where no rule looks' -f $k, $aside) 'Info'
                    Add-PlInvNote -CheckIds @($script:PlInvFeeds[$k]) -Message ('The {0} part of the inventory: {1}. No policy this check judges is read from these keys or from keys below them.' -f $k, $aside.TrimEnd('.'))
                }
            }
        }
        if ($why.Count -gt 0) {
            $said = @($why | Select-Object -First 5 | ForEach-Object { ($_ -replace '\s+', ' ').Trim().TrimEnd('.') + '.' }) -join ' '
            if ($why.Count -gt 5) { $said += (' And {0} more, which the checks fed by this part name.' -f ($why.Count - 5)) }
            $script:Pl.InvPartErrors[$k] = $said
        }
        Write-PlLog ('Inventory {0}: done in {1:N1}s' -f $k, $sw.Elapsed.TotalSeconds)
    }
    $script:Pl.Cache.Remove('InvSigKeys')
    $script:Pl.Cache.Remove('InvPathFacts')
    if (-not $Only -or $Only -contains 'Autoruns' -or $Only -contains 'Persistence') {
        try { Add-PlOtherUsersNote } catch { Write-PlLog ('The other profiles of this PC could not be listed: ' + $_.Exception.Message) 'Warn' }
    }
    return $items.ToArray()
}
#endregion
#endregion
