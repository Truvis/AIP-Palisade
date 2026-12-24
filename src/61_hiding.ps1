# Hiding places (1.15.0): where programs, data and accounts hide on Windows beyond the autostart locations that
# the Persistence part reads, and the signs a rootkit leaves when two views of the same thing disagree. Each place
# is listed with its sources in docs/RESEARCH-1.15.md. Every part here only reads; the actions it offers are
# registry values put back, through the journal like any other change.

# DLLs that a Windows program loads by name although Windows does not ship them, with the folder where the program
# finds such a file first and what loads it there. A file of that name in that folder runs inside the program: one
# that Microsoft did not sign is a finding of PERS-DLLHIJACK. Sources: docs/RESEARCH-1.15.md.
$script:PlPhantomDlls = @(
    [pscustomobject]@{ Name = 'wlbsctrl.dll'; Dir = 'System32'; By = 'the IKE and AuthIP IPsec Keying Modules service (svchost.exe, as SYSTEM)' }
    [pscustomobject]@{ Name = 'WptsExtensions.dll'; Dir = 'System32'; By = 'the Task Scheduler service (svchost.exe, as SYSTEM)' }
    [pscustomobject]@{ Name = 'TSMSISrv.dll'; Dir = 'System32'; By = 'the Remote Desktop Configuration service (svchost.exe, as SYSTEM)' }
    [pscustomobject]@{ Name = 'TSVIPSrv.dll'; Dir = 'System32'; By = 'the Remote Desktop Configuration service (svchost.exe, as SYSTEM)' }
    [pscustomobject]@{ Name = 'cdpsgshims.dll'; Dir = 'System32'; By = 'the Connected Devices Platform service (svchost.exe)' }
    [pscustomobject]@{ Name = 'oci.dll'; Dir = 'System32'; By = 'the Distributed Transaction Coordinator (msdtc.exe)' }
    [pscustomobject]@{ Name = 'wow64log.dll'; Dir = 'System32'; By = 'every 32-bit program, whose WOW64 layer looks for it as the program starts' }
    [pscustomobject]@{ Name = 'fxsst.dll'; Dir = 'Windows'; By = 'Explorer: explorer.exe in the Windows folder finds it there before the copy in System32' }
)

# Programs of Windows that malware names itself after (ATT&CK T1036.005), with the folders they run from. A
# process of one of these names that runs from elsewhere is a finding of PERS-MASQUERADE.
$script:PlSystemProcessDirs = @{
    'smss.exe' = @('System32'); 'csrss.exe' = @('System32'); 'wininit.exe' = @('System32'); 'winlogon.exe' = @('System32')
    'services.exe' = @('System32'); 'lsass.exe' = @('System32'); 'lsaiso.exe' = @('System32'); 'svchost.exe' = @('System32', 'SysWOW64')
    'spoolsv.exe' = @('System32'); 'taskhostw.exe' = @('System32'); 'sihost.exe' = @('System32'); 'fontdrvhost.exe' = @('System32')
    'dwm.exe' = @('System32'); 'ctfmon.exe' = @('System32', 'SysWOW64'); 'conhost.exe' = @('System32'); 'dllhost.exe' = @('System32', 'SysWOW64')
    # 1.35.0 (R-529): searchindexer.exe and userinit.exe have a 32-bit copy too (both are in SysWOW64 of Windows 11 26H2, signed
    # as part of Windows), which was reported at High as a program that poses as them. None of the other names here has one.
    'runtimebroker.exe' = @('System32'); 'searchindexer.exe' = @('System32', 'SysWOW64'); 'audiodg.exe' = @('System32'); 'userinit.exe' = @('System32', 'SysWOW64')
    'wmiprvse.exe' = @('System32\wbem', 'SysWOW64\wbem'); 'explorer.exe' = @('Windows', 'SysWOW64')
}

# The parents these programs have on every Windows: a different parent means something started a copy of its own.
$script:PlSystemProcessParents = @{ 'svchost.exe' = 'services.exe'; 'lsass.exe' = 'wininit.exe'; 'services.exe' = 'wininit.exe' }

function Get-PlInvHiding {
    <#
    .SYNOPSIS
        Lists what sits in the places where programs, data and accounts hide, and the signs of a rootkit.
    .DESCRIPTION
        BITS jobs, PowerShell profiles, shortcuts, browser extensions, port forwarding, hidden accounts, doors for
        remote sign-in, alternate data streams and hidden files, the start folders of Office, early boot,
        tampering with the tools that watch, phantom DLLs, named pipes of attack tools, programs and scripts
        stored in the registry, and the cross-checks for a rootkit. Each place is read on its own: one that fails
        is logged and marks only its own checks as not evaluated, and the others are still read. Since 1.24.2 a
        key that a place could not read marks its own checks alone too (Invoke-PlReadFor), and each place lists
        every check it can tag, RA-RMM included where it rates a program (tools/pslint.py keeps that true).
    #>
    $parts = @(
        @{ Name = 'BITS jobs'; Ids = @('PERS-BITS', 'RA-RMM'); Body = { Get-PlHideBits } }
        @{ Name = 'PowerShell profiles'; Ids = @('PERS-PSPROFILE'); Body = { Get-PlHidePsProfiles } }
        @{ Name = 'Shortcuts'; Ids = @('PERS-SHORTCUTS', 'PERS-BROWSEREXT', 'RA-RMM'); Body = { Get-PlHideShortcuts } }
        @{ Name = 'Browser extensions'; Ids = @('PERS-BROWSEREXT'); Body = { Get-PlHideBrowserExt } }
        @{ Name = 'Port forwarding'; Ids = @('PERS-PORTPROXY'); Body = { Get-PlHidePortProxy } }
        @{ Name = 'Hidden accounts'; Ids = @('PERS-HIDDENACCT'); Body = { Get-PlHideAccounts } }
        @{ Name = 'Remote sign-in'; Ids = @('PERS-REMOTE', 'RA-RMM'); Body = { Get-PlHideRemote } }
        @{ Name = 'Streams and hidden files'; Ids = @('PERS-ADS', 'RA-RMM'); Body = { Get-PlHideStreams } }
        @{ Name = 'Office'; Ids = @('PERS-OFFICE', 'RA-RMM'); Body = { Get-PlHideOffice } }
        @{ Name = 'Early boot'; Ids = @('PERS-EARLYBOOT', 'RA-RMM'); Body = { Get-PlHideEarlyBoot } }
        @{ Name = 'Defense tampering'; Ids = @('PERS-EVASION', 'RA-RMM'); Body = { Get-PlHideEvasion } }
        @{ Name = 'Phantom DLLs'; Ids = @('PERS-DLLHIJACK', 'RA-RMM'); Body = { Get-PlHidePhantomDlls } }
        @{ Name = 'Named pipes'; Ids = @('PERS-PIPES'); Body = { Get-PlHidePipes } }
        @{ Name = 'Registry'; Ids = @('PERS-REGHIDE'); Body = { Get-PlHideRegistry } }
        @{ Name = 'Rootkit cross-checks'; Ids = @('PERS-ROOTKIT'); Body = { Get-PlHideRootkit } }
    )
    $n = 0
    foreach ($p in $parts) {
        $n++
        if (Test-PlStopRequested) { Write-PlLog ('Hiding places stopped in the window before ' + $p.Name); break }
        Send-PlMessage -Type 'Progress' -Data @{ Text = ('Hiding places: {0} ({1} of {2})' -f $p.Name, $n, $parts.Count) }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try { Invoke-PlReadFor -CheckIds $p.Ids -Body $p.Body }
        catch {
            Write-PlLog ('Hiding places, {0}: {1}' -f $p.Name, $_.Exception.Message) 'Warn'
            Add-PlInvError -CheckIds @($p.Ids) -Message ('Hiding places, {0}, could not be read: {1}' -f $p.Name, $_.Exception.Message)
        }
        if ($sw.Elapsed.TotalSeconds -ge 2) { Write-PlLog ('Hiding places, {0}: {1:N1}s' -f $p.Name, $sw.Elapsed.TotalSeconds) }
    }
}

function Read-PlTextHead {
    <#
    .SYNOPSIS
        Returns the start of a text file, at most a given number of characters, or '' when it cannot be read.
    .DESCRIPTION
        Opened for reading with every kind of sharing allowed, so a file another program has open (a browser's
        settings, a log) is still read. With -CheckIds, a file that is there and cannot be read, or that is longer
        than Max, leaves those checks unanswered when they find nothing, and is said when they do (1.33.0): before,
        it looked like an empty file. Without elevation, a file that Windows keeps from standard users makes them
        ask for it.
    .PARAMETER Path
        The file.
    .PARAMETER Max
        The most characters returned.
    .PARAMETER CheckIds
        The checks the file is read for.
    #>
    param([string]$Path, [int]$Max = 65536, [string[]]$CheckIds = @())
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
        $sr = New-Object System.IO.StreamReader($fs, $true)
        $buf = New-Object char[] $Max
        $got = $sr.ReadBlock($buf, 0, $Max)
        if ($CheckIds.Count -gt 0 -and $got -eq $Max -and $sr.Read() -ge 0) {
            Add-PlInvError -CheckIds $CheckIds -Message ('{0} was searched only in its first {1:N0} characters; it is longer.' -f $Path, $Max)
        }
        return (New-Object string($buf, 0, $got))
    }
    catch {
        $e = $_.Exception
        if ($e -is [System.Management.Automation.MethodInvocationException] -and $null -ne $e.InnerException) { $e = $e.InnerException }
        if ($CheckIds.Count -gt 0 -and $e -isnot [System.IO.FileNotFoundException] -and $e -isnot [System.IO.DirectoryNotFoundException]) {
            $said = ('{0} could not be read, so it was not searched: {1}' -f $Path, $e.Message)
            if (-not $script:Pl.IsAdmin -and $e -is [System.UnauthorizedAccessException]) { Add-PlInvNeedsAdmin -CheckIds $CheckIds -Message $said }
            else { Add-PlInvError -CheckIds $CheckIds -Message $said }
        }
        return ''
    }
    finally { if ($null -ne $fs) { $fs.Dispose() } }
}

function Remove-PlJsonComments {
    <#
    .SYNOPSIS
        Returns a JSON text with its // and /* */ comments taken out, the strings left as they are.
    .PARAMETER Text
        JSON with comments, as Windows Terminal and Visual Studio Code write their settings.
    #>
    param([string]$Text)
    # A string or a comment that is never closed runs to the end of the text: with no match there, the search began
    # again at every quote after it, and a settings file of 1 MB built that way held the scan for hours (1.32.0).
    $re = '("(?:[^"\\]|\\[\s\S])*(?:"|\\?\z))|//[^\n]*|/\*[\s\S]*?(?:\*/|\z)'
    try { return [regex]::Replace($Text, $re, '$1', [System.Text.RegularExpressions.RegexOptions]::None, [TimeSpan]::FromSeconds(5)) }
    catch {
        if ($_.Exception.GetBaseException() -isnot [System.Text.RegularExpressions.RegexMatchTimeoutException]) { throw }
        return $Text
    }
}

function Get-PlProfileDirs {
    <#
    .SYNOPSIS
        Lists the profile folders of the people who sign in to this PC, first that of the user whose settings
        Palisade reads (1.28.0; before, that of the account Palisade runs as).
    .DESCRIPTION
        The other accounts' folders come from the profile list of Windows and are read only when Palisade runs
        elevated: without that their files cannot be opened. Folders of service accounts are left out. Local and
        domain accounts (S-1-5-21-) and Microsoft Entra ID accounts (S-1-12-1-, on an Entra joined PC) are kept.
    #>
    $out = [System.Collections.Generic.List[string]]::new()
    $own = Get-PlUserFolder -Name UserProfile
    if ($own) { $out.Add($own.TrimEnd('\')) }
    if (-not $script:Pl.IsAdmin) { return $out.ToArray() }
    $pl = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    foreach ($sid in @(Get-PlRegSubKeyNames -Path $pl)) {
        # 1.24.0: Entra ID accounts too. Before, a PC joined to Microsoft Entra ID had only the scanning account's files read.
        if ($sid -notmatch '^S-1-(?:5-21|12-1)-') { continue }
        $p = Get-PlProfilePath -Sid $sid
        if (-not $p -or -not (Test-PlOnDisk -Path $p -Container)) { continue }
        $dup = $false
        foreach ($o in $out.ToArray()) { if ([string]::Equals($o, $p, [StringComparison]::OrdinalIgnoreCase)) { $dup = $true } }
        if (-not $dup) { $out.Add($p) }
    }
    return $out.ToArray()
}

# The most characters of a script or a registry value that are searched with the command-line rules, and the length of
# the pieces they are searched in. What stands on the border of two pieces is in both.
$script:PlTextMax = 1048576
$script:PlTextPiece = 16384
$script:PlTextOverlap = 1024

function Get-PlTextPieces {
    <#
    .SYNOPSIS
        Returns a text in pieces that overlap, up to a limit for the whole.
    .DESCRIPTION
        The rules are matched piece by piece, because their time grows with the text. Before 1.33.0 only the first
        piece was looked at, so 16 KB of anything in front of a script hid it.
    .PARAMETER Text
        The text.
    .PARAMETER Size
        The length of a piece.
    .PARAMETER Max
        The most characters of the text that are used.
    #>
    param([string]$Text, [int]$Size = $script:PlTextPiece, [int]$Max = $script:PlTextMax)
    $end = [Math]::Min($Text.Length, $Max)
    $at = 0
    while ($at -lt $end) {
        $n = [Math]::Min($Size, $end - $at)
        $Text.Substring($at, $n)
        if ($at + $n -ge $end) { break }
        $at += $Size - $script:PlTextOverlap
    }
}

function Add-PlTextHits {
    <#
    .SYNOPSIS
        Scores the text of a script or value with the command-line rules and returns the points it added.
    .DESCRIPTION
        The piece of the text that scores most counts (Get-PlTextPieces), so that a long script of an administrator
        does not add up to a finding from commands that stand far apart. Of a text longer than the limit
        ($script:PlTextMax) the start is searched, and the item says so.
    .PARAMETER Item
        The inventory item to score.
    .PARAMETER Text
        The text.
    #>
    param($Item, [string]$Text)
    if (-not $Text) { return 0 }
    $sum = 0
    $best = @()
    foreach ($piece in @(Get-PlTextPieces -Text $Text)) {
        $hits = @(Get-PlArgHits -Command $piece)
        $w = 0
        foreach ($h in $hits) { $w += [int]$h.w }
        if ($w -gt $sum) { $sum = $w; $best = $hits }
    }
    foreach ($h in $best) { Add-PlReason $Item ([int]$h.w) ([string]$h.why) }
    if ($Text.Length -gt $script:PlTextMax) { $Item.ReasonList.Add(('Only the first {0:N0} characters of the text were searched' -f $script:PlTextMax)) }
    return $sum
}

function Test-PlBitsNative {
    <#
    .SYNOPSIS
        Says whether this PowerShell reads BITS jobs with the BitsTransfer module itself.
    .DESCRIPTION
        Windows PowerShell always does. PowerShell 7 does where the module declares Core (Windows 10 2004 and
        later); before that it loads it through the Windows PowerShell compatibility layer, where a job comes
        back deserialized with an empty file list and no notify command line [tested on Windows 10 22H2 with the
        module forced through the layer], so the program a job starts would be missed. PowerShell 7 from the
        Microsoft Store (Test-PlPackagedShell) loads the module itself but Get-BitsTransfer lists none of the
        user's jobs there, which bitsadmin and Windows PowerShell started from it do list [seen with 7.7.1 on
        Windows 11 26H2, 1.24.0]; it reads them through Windows PowerShell too.
    #>
    if ([string]$PSVersionTable.PSEdition -ne 'Core') { return $true }
    if (Test-PlPackagedShell) { return $false }
    $loaded = Get-Module -Name 'BitsTransfer' | Select-Object -First 1
    if ($null -ne $loaded) { return ([string]$loaded.Path -notlike '*remoteIpMoProxy*') }
    $m = Get-Module -ListAvailable -Name 'BitsTransfer' | Sort-Object Version -Descending | Select-Object -First 1
    return ($null -ne $m -and @($m.CompatiblePSEditions) -contains 'Core')
}

function Get-PlBitsJob {
    <#
    .SYNOPSIS
        Lists the BITS jobs (of every account when elevated) with the fields Get-PlHideBits reads.
    .DESCRIPTION
        With the BitsTransfer module where this PowerShell runs it itself (Test-PlBitsNative); otherwise in a
        Windows PowerShell 5.1 child process, which writes each job as JSON: DisplayName, JobId, JobState,
        OwnerAccount, CreationTime, NotifyCmdLine (one string) and FileList (RemoteName, LocalName).
    #>
    $all = ''
    if ($script:Pl.IsAdmin) { $all = ' -AllUsers' }
    if (Test-PlBitsNative) {
        Import-Module -Name 'BitsTransfer' -ErrorAction Stop
        if ($script:Pl.IsAdmin) { return @(Get-BitsTransfer -AllUsers -ErrorAction Stop) }
        return @(Get-BitsTransfer -ErrorAction Stop)
    }
    # Remove-TypeData: Windows PowerShell would write each file list as {"value":[...],"Count":n}.
    $cmd = "`$ErrorActionPreference='Stop'; Remove-TypeData -TypeName System.Array -ErrorAction SilentlyContinue; Import-Module BitsTransfer; " +
        "`$j = @(Get-BitsTransfer" + $all + " | ForEach-Object { [pscustomobject]@{ DisplayName = [string]`$_.DisplayName; JobId = [string]`$_.JobId; " +
        "JobState = [string]`$_.JobState; OwnerAccount = [string]`$_.OwnerAccount; CreationTime = [string]`$_.CreationTime; " +
        "NotifyCmdLine = ((@(`$_.NotifyCmdLine) | Where-Object { `$_ }) -join ' '); " +
        "FileList = @(`$_.FileList | ForEach-Object { [pscustomobject]@{ RemoteName = [string]`$_.RemoteName; LocalName = [string]`$_.LocalName } }) } }); " +
        "'PLBITS' + (ConvertTo-Json -InputObject `$j -Depth 4 -Compress)"
    $r = Invoke-PlWinPS -Command $cmd
    $line = @($r.Output | Where-Object { ([string]$_).StartsWith('PLBITS', [StringComparison]::Ordinal) }) | Select-Object -Last 1
    if ($r.ExitCode -ne 0 -or -not $line) { throw ('Windows PowerShell did not list the BITS jobs (exit code {0}): {1}' -f $r.ExitCode, ((@($r.Output) | Where-Object { $_ }) -join ' ')) }
    return @(ConvertFrom-PlJson -Json ([string]$line).Substring(6))
}

function Get-PlHideBits {
    <#
    .SYNOPSIS
        Lists the BITS transfer jobs and flags one that runs a program when it ends (ATT&CK T1197).
    .DESCRIPTION
        Windows keeps a BITS job across restarts and retries it for days; a job can name a program that BITS
        starts when the transfer completes or fails, which malware uses to come back. Elevated, the jobs of
        every account are read; otherwise only the current user's.
    #>
    $jobs = @(Get-PlBitsJob)
    $uw = @((Get-PlRules).userWritableClasses)
    foreach ($j in $jobs) {
        $notify = ((@($j.NotifyCmdLine) | Where-Object { $_ }) -join ' ').Trim()
        $files = @($j.FileList)
        $shown = @($files | Select-Object -First 5 | ForEach-Object { '{0} -> {1}' -f $_.RemoteName, $_.LocalName })
        $more = ''
        if ($files.Count -gt 5) { $more = ('; and {0} more' -f ($files.Count - 5)) }
        $exe = ''
        if ($notify) { $exe = Resolve-PlBarePath (Get-PlExecutablePath -Command $notify) }
        $it = New-PlInvItem -Kind 'BITS job' -Name ([string]$j.DisplayName) -Path $exe -Command $notify -Location ('BITS job ' + [string]$j.JobId) -Detail ('Files: ' + ($shown -join '; ') + $more)
        $it.State = [string]$j.JobState
        $it.User = [string]$j.OwnerAccount
        if ($notify) {
            Measure-PlInvItem -Item $it -Persistence
            Set-PlInvMinSeverity $it 'High' 'The BITS job starts a program when its transfer ends or fails'
            Add-PlFinding $it 'PERS-BITS'
        }
        else {
            foreach ($f in $files) {
                $local = [string]$f.LocalName
                if ($local -match '(?i)\.(?:exe|dll|scr|ps1|bat|cmd|vbs|js|hta|msi|sys)$' -and $uw -contains (Get-PlPathClass -Path $local)) {
                    Set-PlInvMinSeverity $it 'Medium' ('The BITS job downloads a program into a folder users can write: ' + $local)
                    Add-PlFinding $it 'PERS-BITS'
                    break
                }
            }
        }
        $it.Detail += ('. Created {0}. An administrator can cancel it with Remove-BitsTransfer or bitsadmin /cancel and the job id.' -f $j.CreationTime)
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
}

function Get-PlHidePsProfiles {
    <#
    .SYNOPSIS
        Lists the PowerShell profile scripts of this PC and flags those that run for every user or that hold
        commands of the kind malware uses (ATT&CK T1546.013).
    .DESCRIPTION
        A profile runs at the start of every PowerShell session that loads profiles. The profiles for all users
        sit in the folders of Windows PowerShell and of PowerShell 7; those of each account in its Documents, or in
        the Documents of its OneDrive folders.
        The text of each profile is matched with the command-line rules.
    #>
    $win = [Environment]::GetFolderPath('Windows')
    $names = @('profile.ps1', 'Microsoft.PowerShell_profile.ps1', 'Microsoft.PowerShellISE_profile.ps1', 'Microsoft.VSCode_profile.ps1')
    $machine = [System.Collections.Generic.List[string]]::new()
    $machine.Add((Join-Path $win 'System32\WindowsPowerShell\v1.0'))
    $machine.Add((Join-Path $win 'SysWOW64\WindowsPowerShell\v1.0'))
    $pf = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PowerShell'
    if (Test-PlOnDisk -Path $pf -Container) {
        foreach ($d in @(Get-ChildItem -LiteralPath $pf -Directory -Force -ErrorAction SilentlyContinue)) { $machine.Add($d.FullName) }
    }
    $docs = [System.Collections.Generic.List[string]]::new()
    $myDocs = Get-PlUserFolder -Name MyDocuments
    if ($myDocs -and -not (Test-PlFolderAway -Path $myDocs -CheckIds @('PERS-PSPROFILE'))) { $docs.Add($myDocs) }
    foreach ($p in @(Get-PlProfileDirs)) {
        # 1.24.0: also Documents in each OneDrive folder of the profile, where OneDrive backup moves it (Windows 11
        # setup offers it); the Documents folder of the user whose settings Palisade reads is the one above.
        $ds = @(Join-Path $p 'Documents')
        foreach ($od in @(Get-ChildItem -LiteralPath $p -Directory -Filter 'OneDrive*' -Force -ErrorAction SilentlyContinue)) { $ds += (Join-Path $od.FullName 'Documents') }
        foreach ($d in $ds) {
            $dup = $false
            foreach ($o in $docs.ToArray()) { if ([string]::Equals($o, $d, [StringComparison]::OrdinalIgnoreCase)) { $dup = $true } }
            if (-not $dup) { $docs.Add($d) }
        }
    }
    $cands = [System.Collections.Generic.List[object]]::new()
    foreach ($m in $machine) { foreach ($n in $names) { $cands.Add(@{ Path = (Join-Path $m $n); All = $true }) } }
    foreach ($d in $docs) { foreach ($sub in @('WindowsPowerShell', 'PowerShell')) { foreach ($n in $names) { $cands.Add(@{ Path = (Join-Path (Join-Path $d $sub) $n); All = $false }) } } }
    foreach ($c in $cands) {
        if (-not (Test-PlOnDisk -Path $c.Path)) { continue }
        $text = Read-PlTextHead -Path $c.Path -Max $script:PlTextMax -CheckIds @('PERS-PSPROFILE')
        $it = New-PlInvItem -Kind 'PS profile' -Name (Split-Path -Leaf $c.Path) -Path $c.Path -Command $text -Location (Split-Path -Parent $c.Path)
        $it.State = 'All users'
        if (-not $c.All) { $it.State = 'One account' }
        $pts = Add-PlTextHits -Item $it -Text $text
        if ($c.All) {
            Set-PlInvMinSeverity $it 'Medium' 'A profile for all users runs in every PowerShell session that loads profiles, administrators'' included'
            Add-PlFinding $it 'PERS-PSPROFILE'
        }
        if ($pts -gt 0) {
            Set-PlInvMinSeverity $it 'Medium' 'The profile holds commands of the kind malware uses'
            Add-PlFinding $it 'PERS-PSPROFILE'
        }
        $it.Detail = 'PowerShell runs this file at the start of every session that loads profiles (not with -NoProfile). Read it before you delete it: developers keep settings and functions there.'
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
}

function Get-PlHideShortcuts {
    <#
    .SYNOPSIS
        Flags shortcuts on the desktops, in the Start menus and on the taskbar that start a script host with
        commands of the kind malware uses, or a browser with an extension from a folder (ATT&CK T1547.009,
        T1176.001).
    .DESCRIPTION
        Only flagged shortcuts are listed: the rest are what programs install. The Startup folders are read by
        the Run keys part.
    #>
    # 1.28.0: the folders of the user whose settings Palisade reads (Get-PlUserFolder).
    $appdata = Get-PlUserFolder -Name ApplicationData
    $dirs = @(
        (Get-PlUserFolder -Name Desktop), [Environment]::GetFolderPath('CommonDesktopDirectory'),
        (Get-PlUserFolder -Name Programs), [Environment]::GetFolderPath('CommonPrograms')
    )
    if ($appdata) { $dirs += (Join-Path $appdata 'Microsoft\Internet Explorer\Quick Launch') }
    $rules = Get-PlRules
    $browserRe = '^(?i)(?:chrome|msedge|brave|vivaldi|opera|chromium)\.exe$'
    $flagRe = '(?i)--(?:load-extension|disable-extensions-except|remote-debugging-port|remote-debugging-pipe|remote-allow-origins)\b'
    $seen = 0
    foreach ($d in $dirs) {
        if (-not $d -or (Test-PlFolderAway -Path $d -CheckIds @('PERS-SHORTCUTS')) -or -not (Test-PlOnDisk -Path $d -Container)) { continue }
        $refused = $null
        $found = @(Get-ChildItem -LiteralPath $d -Filter '*.lnk' -File -Recurse -Force -ErrorAction SilentlyContinue -ErrorVariable refused)
        $shut = @($refused | Where-Object { $_.Exception -is [System.UnauthorizedAccessException] } | ForEach-Object { [string]$_.TargetObject } | Where-Object { $_ })
        if ($shut.Count -gt 0) { Add-PlInvNote -CheckIds @('PERS-SHORTCUTS') -Message ('Not listed, because this account may not: ' + (($shut | Select-Object -First 5) -join '; ')) }
        foreach ($f in $found) {
            $seen++
            if ($seen -gt 4000) { Add-PlInvError -CheckIds @('PERS-SHORTCUTS') -Message 'More than 4,000 shortcuts; the rest was not read.'; return }
            $lnk = Get-PlShortcutTarget -Path $f.FullName
            if ($lnk.Unread) { Add-PlInvNote -CheckIds @('PERS-SHORTCUTS') -Message ('What the shortcut {0} starts could not be read.' -f $f.FullName) }
            $target = [string]$lnk.Target
            $args0 = [string]$lnk.Arguments
            if ($lnk.App) { $target = 'shell:AppsFolder\' + $lnk.App }
            if (-not $target -or -not $args0) { continue }
            $leaf = Get-PlLeafName -Path $target
            $cmd = ('"' + $target + '" ' + $args0)
            if ($lnk.App) { $target = '' }
            if ($leaf -match $browserRe -and $args0 -match $flagRe) {
                $it = New-PlInvItem -Kind 'Shortcut' -Name $f.Name -Path $target -Command $cmd -Location $f.DirectoryName
                Measure-PlInvItem -Item $it -Persistence
                Set-PlInvMinSeverity $it 'High' 'The shortcut starts the browser with an extension loaded from a folder, or open to remote control'
                Add-PlFinding $it 'PERS-SHORTCUTS'
                Add-PlFinding $it 'PERS-BROWSEREXT'
            }
            elseif ($lnk.Padded) {
                $it = New-PlInvItem -Kind 'Shortcut' -Name $f.Name -Path $target -Command $cmd -Location $f.DirectoryName
                Measure-PlInvItem -Item $it -Persistence
                Set-PlInvMinSeverity $it 'High' $script:PlPaddedReason
                Add-PlFinding $it 'PERS-SHORTCUTS'
            }
            elseif (($lnk.App -or @($rules.lolbins) -contains $leaf.ToLowerInvariant()) -and @(Get-PlArgHits -Command $cmd).Count -gt 0) {
                $it = New-PlInvItem -Kind 'Shortcut' -Name $f.Name -Path $target -Command $cmd -Location $f.DirectoryName
                Measure-PlInvItem -Item $it -Persistence
                Set-PlInvMinSeverity $it 'Medium' ('The shortcut starts ' + $leaf + ' with commands of the kind malware uses')
                Add-PlFinding $it 'PERS-SHORTCUTS'
            }
            else { continue }
            $it.Detail = 'Opening this shortcut runs the command above. If you did not make it, delete the shortcut and make a new one from the program itself.'
            $it.NonDefault = $true
            [void](Complete-PlInvItem $it)
            $it
        }
    }
}

# Browsers built on Chromium: the registry path of their policies and of extensions installed from outside the
# store, and the folder of their profiles under LocalAppData.
$script:PlChromiumBrowsers = @(
    @{ Name = 'Chrome'; Policy = 'Google\Chrome'; Ext = 'Google\Chrome\Extensions'; Data = 'Google\Chrome\User Data' }
    @{ Name = 'Edge'; Policy = 'Microsoft\Edge'; Ext = 'Microsoft\Edge\Extensions'; Data = 'Microsoft\Edge\User Data' }
    @{ Name = 'Brave'; Policy = 'BraveSoftware\Brave'; Ext = 'BraveSoftware\Brave-Browser\Extensions'; Data = 'BraveSoftware\Brave-Browser\User Data' }
    @{ Name = 'Chromium'; Policy = 'Chromium'; Ext = 'Chromium\Extensions'; Data = 'Chromium\User Data' }
)
# The update addresses of the Chrome Web Store and of Edge Add-ons.
$script:PlStoreUpdateRe = '^(?i)https://(?:clients2\.google\.com/service/update2/crx|edge\.microsoft\.com/extensionwebstorebase/v1/crx)/?$'

function New-PlExtensionItem {
    <#
    .SYNOPSIS
        Creates the item of a browser extension installed by policy or by the registry, scored by where it is
        installed from.
    .PARAMETER Browser
        The name of the browser.
    .PARAMETER Id
        The id of the extension.
    .PARAMETER Url
        The update address it is installed from, or '' when none is named.
    .PARAMETER From
        How it is installed, as a few words for the name of the item.
    .PARAMETER Location
        Where it was found.
    .PARAMETER LocalPath
        The file it is installed from, when it is one on this PC.
    #>
    param([string]$Browser, [string]$Id, [string]$Url, [string]$From, [string]$Location, [string]$LocalPath = '')
    $it = New-PlInvItem -Kind 'Extension' -Name ('{0} extension {1} ({2})' -f $Browser, $Id, $From) -Path $LocalPath -Command $Url -Location $Location
    if ($LocalPath) { Set-PlInvMinSeverity $it 'High' ('Installed from a file on this PC (' + $LocalPath + '), not from a store') }
    elseif ($Url -and $Url -notmatch $script:PlStoreUpdateRe) { Set-PlInvMinSeverity $it 'High' ('Installed from ' + $Url + ', not from the Chrome Web Store or Edge Add-ons') }
    else { Set-PlInvMinSeverity $it 'Medium' 'Installed from outside the browser: it cannot be removed from the browser''s own extension page' }
    Add-PlFinding $it 'PERS-BROWSEREXT'
    $it.Detail = ('Look the id up in the store (https://chromewebstore.google.com/detail/{0}) to see what it is. Malware installs extensions this way to read every page the browser opens.' -f $Id)
    $it.NonDefault = $true
    return $it
}

function Get-PlHideBrowserExt {
    <#
    .SYNOPSIS
        Lists browser extensions installed by policy, by the registry or from a folder (ATT&CK T1176.001).
    .DESCRIPTION
        Chrome, Edge, Brave and Chromium: the ExtensionInstallForcelist and ExtensionSettings policies, the
        Extensions keys that install an extension from outside the store, and in the current user's profiles
        the extensions loaded unpacked from a folder or from the command line (their location in the
        browser's preferences is 4 or 8).
    #>
    foreach ($b in $script:PlChromiumBrowsers) {
        foreach ($root in @('HKLM\SOFTWARE\Policies\', 'HKCU\Software\Policies\')) {
            $fk = $root + $b.Policy + '\ExtensionInstallForcelist'
            foreach ($v in @(Get-PlRegValues -Path $fk)) {
                $data = [string]$v.Data
                $parts = $data.Split(';')
                $url = ''
                if ($parts.Count -gt 1) { $url = $parts[1].Trim() }
                $it = New-PlExtensionItem -Browser $b.Name -Id $parts[0].Trim() -Url $url -From 'forced by policy' -Location ($fk + ' [' + $v.Name + ']')
                $it.Actions = @(New-PlRemoveValueAction -Path $fk -Name ([string]$v.Name) -Type ([string]$v.Type) -CheckId 'PERS-BROWSEREXT' -Title ('Remove forced extension ' + $parts[0].Trim()))
                [void](Complete-PlInvItem $it)
                $it
            }
            $sk = $root + $b.Policy
            $json = [string](Get-PlRegValue -Path $sk -Name 'ExtensionSettings' -Default '')
            if ($json) {
                try { $set = ConvertFrom-PlJson -Json $json } catch { $set = $null; Write-PlLog ('ExtensionSettings of {0} is not JSON: {1}' -f $sk, $_.Exception.Message) 'Warn' }
                if ($null -ne $set) {
                    foreach ($pr in @($set.PSObject.Properties)) {
                        $mode = [string](Get-PlField $pr.Value 'installation_mode' '')
                        if ($mode -notin @('force_installed', 'normal_installed')) { continue }
                        $it = New-PlExtensionItem -Browser $b.Name -Id ([string]$pr.Name) -Url ([string](Get-PlField $pr.Value 'update_url' '')) -From ($mode -replace '_', ' ') -Location ($sk + ' [ExtensionSettings]')
                        [void](Complete-PlInvItem $it)
                        $it
                    }
                }
            }
            # The same policy as one key for each extension, which Microsoft documents for Edge (1.34.0).
            foreach ($id in @(Get-PlRegSubKeyNames -Path ($sk + '\ExtensionSettings'))) {
                $k = $sk + '\ExtensionSettings\' + $id
                $mode = [string](Get-PlRegValue -Path $k -Name 'installation_mode' -Default '')
                if ($mode -notin @('force_installed', 'normal_installed')) { continue }
                $it = New-PlExtensionItem -Browser $b.Name -Id ([string]$id) -Url ([string](Get-PlRegValue -Path $k -Name 'update_url' -Default '')) -From ($mode -replace '_', ' ') -Location $k
                [void](Complete-PlInvItem $it)
                $it
            }
        }
        foreach ($root in @('HKLM\SOFTWARE\', 'HKLM\SOFTWARE\WOW6432Node\', 'HKCU\Software\')) {
            $ek = $root + $b.Ext
            foreach ($id in @(Get-PlRegSubKeyNames -Path $ek)) {
                $k = $ek + '\' + $id
                $path = [string](Get-PlRegValue -Path $k -Name 'path' -Default '')
                $url = [string](Get-PlRegValue -Path $k -Name 'update_url' -Default '')
                if (-not $path -and -not $url) { continue }
                $it = New-PlExtensionItem -Browser $b.Name -Id $id -Url $url -From 'installed by the registry' -Location $k -LocalPath $path
                [void](Complete-PlInvItem $it)
                $it
            }
        }
        $lad = Get-PlUserFolder -Name LocalApplicationData
        if (-not $lad) { continue }
        $base = Join-Path $lad $b.Data
        if (-not (Test-PlOnDisk -Path $base -Container)) { continue }
        foreach ($prof in @(Get-ChildItem -LiteralPath $base -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' })) {
            $seenIds = (New-PlMap)
            foreach ($fn in @('Secure Preferences', 'Preferences')) {
                $pf = Join-Path $prof.FullName $fn
                if (-not (Test-PlOnDisk -Path $pf)) { continue }
                $len = (Get-Item -LiteralPath $pf -Force).Length
                if ($len -gt 33554432) { Add-PlInvError -CheckIds @('PERS-BROWSEREXT') -Message ('{0} is larger than 32 MB and was not read.' -f $pf); continue }
                $text = Read-PlTextHead -Path $pf -Max ([int]$len + 16) -CheckIds @('PERS-BROWSEREXT')
                if (-not $text) { continue }
                try { $doc = ConvertFrom-PlJson -Json $text }
                catch {
                    Add-PlInvError -CheckIds @('PERS-BROWSEREXT') -Message ('The {0} preferences of {1} could not be read: {2}' -f $b.Name, $prof.Name, $_.Exception.Message)
                    continue
                }
                $settings = Get-PlField (Get-PlField $doc 'extensions' $null) 'settings' $null
                if ($null -eq $settings) { continue }
                foreach ($pr in @($settings.PSObject.Properties)) {
                    $loc = Get-PlField $pr.Value 'location' $null
                    # Not a number in a damaged record: no cast, which ended the whole part (1.32.0).
                    $loc = $loc -as [int]
                    if ($null -eq $loc -or @(4, 8) -notcontains $loc) { continue }
                    if ($seenIds.ContainsKey($pr.Name)) { continue }
                    $seenIds[$pr.Name] = $true
                    $epath = [string](Get-PlField $pr.Value 'path' '')
                    $ename = [string](Get-PlField (Get-PlField $pr.Value 'manifest' $null) 'name' '')
                    $how = 'from a folder'
                    if ($loc -eq 8) { $how = 'from the command line' }
                    $it = New-PlInvItem -Kind 'Extension' -Name (('{0} extension {1} {2}' -f $b.Name, $ename, $pr.Name) -replace '\s+', ' ') -Path $epath -Location $pf
                    Set-PlInvMinSeverity $it 'High' ('Loaded unpacked ' + $how + ' in developer mode, not installed from a store')
                    Add-PlFinding $it 'PERS-BROWSEREXT'
                    $it.State = ('Profile ' + $prof.Name)
                    $it.Detail = 'Info-stealing malware loads its extension this way. If you did not load it yourself while writing an extension, remove it on the browser''s extensions page and delete its folder.'
                    $it.NonDefault = $true
                    [void](Complete-PlInvItem $it)
                    $it
                }
            }
        }
    }
}

function Get-PlHidePortProxy {
    <#
    .SYNOPSIS
        Lists the port forwarding rules of netsh interface portproxy (ATT&CK T1090.001).
    .DESCRIPTION
        The IP Helper service listens on the port of each rule and passes every connection on to the address of
        the rule: an attacker uses it to reach other computers through this one, or to hide a listener behind a
        port of Windows. A default Windows has none.
    #>
    $root = 'HKLM\SYSTEM\CurrentControlSet\Services\PortProxy'
    $loop = '^(?:127\.|::1$|localhost$|0:0:0:0:0:0:0:1$)'
    # Whether IP Helper, which applies the rules, runs: read once, when there is a rule to say it for.
    $ipHelper = $null
    foreach ($kind in @(Get-PlRegSubKeyNames -Path $root)) {
        foreach ($proto in @(Get-PlRegSubKeyNames -Path ($root + '\' + $kind))) {
            $k = $root + '\' + $kind + '\' + $proto
            foreach ($v in @(Get-PlRegValues -Path $k)) {
                $listen = [string]$v.Name
                $to = [string]$v.Data
                $la = $listen; $ca = $to
                if ($listen.Contains('/')) { $la = $listen.Substring(0, $listen.LastIndexOf('/', [StringComparison]::Ordinal)) }
                if ($to.Contains('/')) { $ca = $to.Substring(0, $to.LastIndexOf('/', [StringComparison]::Ordinal)) }
                $it = New-PlInvItem -Kind 'Port proxy' -Name ('{0} {1}: {2} -> {3}' -f $kind, $proto, $listen, $to) -Location ($k + ' [' + $listen + ']')
                if ($la -notmatch $loop -and $ca -notmatch $loop) { Set-PlInvMinSeverity $it 'High' 'Connections from the network are passed on to another computer: this PC is a relay' }
                else { Set-PlInvMinSeverity $it 'Medium' 'A port forwarding rule of netsh interface portproxy' }
                Add-PlFinding $it 'PERS-PORTPROXY'
                if ($null -eq $ipHelper) { $ipHelper = Get-PlIpHelperNote }
                $it.Detail = $ipHelper + ' Removing the value takes effect when that service restarts, or at once with netsh interface portproxy delete.'
                $it.Actions = @(New-PlRemoveValueAction -Path $k -Name $listen -Type ([string]$v.Type) -CheckId 'PERS-PORTPROXY' -Title ('Remove port forwarding ' + $listen))
                $it.NonDefault = $true
                [void](Complete-PlInvItem $it)
                $it
            }
        }
    }
}

function Get-PlIpHelperNote {
    <#
    .SYNOPSIS
        Says whether the IP Helper service, which applies the port forwarding rules, runs, in one sentence.
    .DESCRIPTION
        A rule does nothing while IP Helper is stopped, and takes effect as soon as it starts again.
    #>
    $note = 'The IP Helper service (iphlpsvc) applies the rules when it starts; its state could not be read.'
    try {
        $svc = Get-PlServiceState -Name 'iphlpsvc'
        if (-not [bool]$svc.Exists) { return 'The IP Helper service (iphlpsvc), which applies the rules, is not installed: nothing applies them.' }
        $note = 'The IP Helper service (iphlpsvc), which applies the rules, is {0} (start type {1}).' -f [string]$svc.Status, [string]$svc.Start
        if ([string]$svc.Status -ne 'Running') { $note += ' The rules take effect when it starts.' }
    }
    catch { }
    return $note
}

function Test-PlHideIsAdmin {
    <#
    .SYNOPSIS
        Tells whether a local account is a member of the local Administrators group.
    .PARAMETER Members
        The members of the group, as Get-PlAdminGroupMembers lists them (Path is an ADsPath or a SID).
    .PARAMETER Sid
        The SID of the account.
    .PARAMETER Name
        The name of the account.
    #>
    param($Members, [string]$Sid, [string]$Name)
    $local = '/' + $env:COMPUTERNAME + '/' + $Name
    foreach ($m in @($Members)) {
        $p = [string]$m.Path
        if ($Sid -and [string]::Equals($p, $Sid, [StringComparison]::OrdinalIgnoreCase)) { return $true }
        if ($Name -and $p.EndsWith($local, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Get-PlHideAccounts {
    <#
    .SYNOPSIS
        Lists local accounts hidden from the sign-in screen or from account lists (ATT&CK T1564.002, T1036.010).
    .DESCRIPTION
        A DWORD 0 under Winlogon\SpecialAccounts\UserList hides that account from the sign-in screen and from
        Settings; a name that ends in $ is left out by net user. Neither is how Windows sets up an account. A
        hidden account that is a member of Administrators says so.
    #>
    $users = @(Get-PlLocalUserTable)
    $byName = (New-PlMap)
    foreach ($u in $users) { $byName[([string]$u.Name).ToUpperInvariant()] = $u }
    $ul = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
    $hidden = (New-PlMap)
    # Members of Administrators, read only when an account is found: a hidden administrator can do anything unseen.
    $admins = $null
    foreach ($v in @(Get-PlRegValues -Path $ul)) {
        if ([string]$v.Type -ne 'DWord' -or [long]$v.Data -ne 0) { continue }
        $u = $byName[([string]$v.Name).ToUpperInvariant()]
        if ($null -eq $u) { continue }
        $hidden[([string]$u.Name).ToUpperInvariant()] = $true
        $it = New-PlInvItem -Kind 'Account' -Name ([string]$u.Name) -Location ($ul + ' [' + $v.Name + ']')
        $it.User = [string]$u.SID
        if ($null -eq $admins) { $admins = @(); try { $admins = @(Get-PlAdminGroupMembers) } catch { } }
        $inAdmins = ''
        if (Test-PlHideIsAdmin -Members $admins -Sid ([string]$u.SID) -Name ([string]$u.Name)) { $inAdmins = ', and it is a member of Administrators' }
        if ($u.Disabled) { $it.State = 'Disabled'; Set-PlInvMinSeverity $it 'Medium' ('A local account is hidden from the sign-in screen (it is disabled)' + $inAdmins) }
        else { $it.State = 'Enabled'; Set-PlInvMinSeverity $it 'High' ('An enabled local account is hidden from the sign-in screen and from Settings' + $inAdmins) }
        Add-PlFinding $it 'PERS-HIDDENACCT'
        $it.Detail = 'Removing the value shows the account again. If you do not know the account, disable it in Computer Management and find out who made it.'
        $it.Actions = @(New-PlRemoveValueAction -Path $ul -Name ([string]$v.Name) -Type ([string]$v.Type) -CheckId 'PERS-HIDDENACCT' -Title ('Show account ' + $u.Name + ' again'))
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
    foreach ($u in $users) {
        $name = [string]$u.Name
        if (-not $name.EndsWith('$', [StringComparison]::Ordinal) -or $hidden.ContainsKey($name.ToUpperInvariant())) { continue }
        $it = New-PlInvItem -Kind 'Account' -Name $name -Location 'Local accounts'
        $it.User = [string]$u.SID
        if ($u.Disabled) { $it.State = 'Disabled'; Set-PlInvMinSeverity $it 'Medium' 'The name of a local account ends in $, which net user leaves out (it is disabled)' }
        else { $it.State = 'Enabled'; Set-PlInvMinSeverity $it 'High' 'The name of an enabled local account ends in $, which net user leaves out' }
        Add-PlFinding $it 'PERS-HIDDENACCT'
        $it.Detail = 'Names of computer accounts end in $; a local user account named so is made to pass unseen.'
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
}

function Get-PlSshKeyFingerprint {
    <#
    .SYNOPSIS
        Returns the SHA256 fingerprint of an OpenSSH public key as ssh-keygen -l shows it, or '' when the key
        text is not base64.
    .PARAMETER Blob
        The base64 key text of an authorized_keys line.
    #>
    param([string]$Blob)
    try { $bytes = [Convert]::FromBase64String($Blob) } catch { return '' }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ('SHA256:' + [Convert]::ToBase64String($sha.ComputeHash($bytes)).TrimEnd('=')) }
    finally { $sha.Dispose() }
}

function Get-PlSshdSettings {
    <#
    .SYNOPSIS
        Reads the settings of sshd_config that say whose keys sign in and what a sign-in runs (1.32.0).
    .DESCRIPTION
        Pure. Emits @{ Name; Value; Match; File } for every AuthorizedKeysFile and ForceCommand line, and since 1.33.0
        for TrustedUserCAKeys (whose certificates sign in), AuthorizedPrincipalsFile, Subsystem and Include
        (https://man.openbsd.org/sshd_config); Match is the condition
        of the Match block the line is in, or ''. AuthorizedKeysCommand is not in the OpenSSH that comes with Windows
        (https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration).
    .PARAMETER Text
        The text of the file.
    .PARAMETER Match
        The condition the text starts under: that of the Include line that names the file.
    .PARAMETER File
        Where the text is from.
    #>
    param([string]$Text, [string]$Match = '', [string]$File = '')
    foreach ($line in @($Text -split '\r\n?|\n')) {
        # The blanks at the end are cut off first: "(\S.*?)\s*$" tried every length again for each run of blanks in the line.
        $m = [regex]::Match($line.TrimEnd(), '^\s*([A-Za-z]+)(?:\s*=\s*|\s+)(\S.*)$')
        if (-not $m.Success) { continue }
        $name = $m.Groups[1].Value
        if ([string]::Equals($name, 'Match', [StringComparison]::OrdinalIgnoreCase)) { $Match = $m.Groups[2].Value; continue }
        foreach ($known in @('AuthorizedKeysFile', 'ForceCommand', 'TrustedUserCAKeys', 'AuthorizedPrincipalsFile', 'Subsystem', 'Include')) {
            if ([string]::Equals($name, $known, [StringComparison]::OrdinalIgnoreCase)) { [pscustomobject]@{ Name = $known; Value = $m.Groups[2].Value; Match = $Match; File = $File } }
        }
    }
}

function Get-PlSshdConfig {
    <#
    .SYNOPSIS
        Reads sshd_config and the files its Include lines name, as Get-PlSshdSettings returns them (1.33.0).
    .DESCRIPTION
        An Include line names one or more files, with wildcards, by a full path or by one below the folder of the
        configuration; the files are read where the line stands, under the condition of its Match block. An Include
        of a file on another computer is returned as a setting and the file is not opened (Test-PlNetworkPath).
        OpenSSH itself refuses more than 16 files inside each other.
    .PARAMETER Path
        The configuration file.
    .PARAMETER ProgramData
        The ProgramData folder; the configuration of Windows' SSH server is in its folder ssh.
    .PARAMETER Match
        The condition the file is read under.
    .PARAMETER Depth
        How many Include lines led here.
    #>
    param([string]$Path, [string]$ProgramData, [string]$Match = '', [int]$Depth = 0)
    $root = $ProgramData.TrimEnd('\')
    foreach ($s in @(Get-PlSshdSettings -Text (Read-PlTextHead -Path $Path -Max 1048576 -CheckIds @('PERS-REMOTE')) -Match $Match -File $Path)) {
        if ([string]$s.Name -cne 'Include') { $s; continue }
        foreach ($x in [regex]::Matches([string]$s.Value, '"([^"]+)"|(\S+)')) {
            $f = [regex]::Replace(($x.Groups[1].Value + $x.Groups[2].Value).Replace('/', '\'), '(?i)__PROGRAMDATA__', $root.Replace('$', '$$'))
            if ($f -notmatch '^(?:[A-Za-z]:|\\)') { $f = $root + '\ssh\' + $f }
            $f = ConvertTo-PlPlainPath -Path $f
            if (Test-PlNetworkPath -Path $f) { $s; continue }
            $files = @($f)
            if ($f -match '[*?\[]') {
                $cut = $f.LastIndexOf('\', [StringComparison]::Ordinal)
                $dir = $f.Substring(0, $cut)
                # A set of characters ([ab]) is read as any one character, so a file too many is read rather than one too few.
                $re = '^(?i)' + [regex]::Escape([regex]::Replace($f.Substring($cut + 1), '\[[^\]]+\]', '?')).Replace('\*', '.*').Replace('\?', '.') + '$'
                $files = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer -and (Test-PlRegex -Text ([string]$_.Name) -Pattern $re) } |
                        Sort-Object -Property Name | ForEach-Object { [string]$_.FullName })
                if ($dir -match '[*?]' -or $files.Count -gt 256) {
                    Add-PlInvError -CheckIds @('PERS-REMOTE') -Message ('Not every file that Include {0} names in {1} was read.' -f $f, $Path)
                    $files = @($files | Select-Object -First 256)
                }
            }
            foreach ($one in $files) {
                if (-not (Test-PlOnDisk -Path $one)) { continue }
                if ($Depth -ge 16) { Add-PlInvError -CheckIds @('PERS-REMOTE') -Message ('{0} was not read: more than 16 files of the SSH server include each other.' -f $one); continue }
                Get-PlSshdConfig -Path $one -ProgramData $ProgramData -Match ([string]$s.Match) -Depth ($Depth + 1)
            }
        }
    }
}

function Get-PlSshKeyFiles {
    <#
    .SYNOPSIS
        Lists the files whose keys sign in to the SSH server of this PC, as @{ Path; Admin; Ca }.
    .DESCRIPTION
        Ca is set for the files of TrustedUserCAKeys (1.33.0): whoever holds a certificate signed with a key in them
        signs in.
        The two places of the stock configuration, and every AuthorizedKeysFile of sshd_config (1.32.0): with that
        setting the keys can be in any file, which was not read before. A name without a folder and %h stand for the
        profile of each person. A file on another computer is not opened (Test-PlNetworkPath).
    .PARAMETER Settings
        What Get-PlSshdSettings returned.
    .PARAMETER Profiles
        The profile folders.
    .PARAMETER ProgramData
        The ProgramData folder.
    #>
    param($Settings, [string[]]$Profiles, [string]$ProgramData)
    $root = $ProgramData.TrimEnd('\')
    $seen = (New-PlMap)
    $all = [System.Collections.Generic.List[object]]::new()
    $all.Add(@{ Path = ($root + '\ssh\administrators_authorized_keys'); Admin = $true; Ca = $false })
    foreach ($p in $Profiles) { $all.Add(@{ Path = ($p.TrimEnd('\') + '\.ssh\authorized_keys'); Admin = $false; Ca = $false }) }
    foreach ($s in @($Settings)) {
        if ($null -ne $s -and [string]$s.Name -ceq 'TrustedUserCAKeys') {
            $f = [regex]::Replace(([string]$s.Value).Trim('"').Replace('/', '\'), '(?i)__PROGRAMDATA__', $root.Replace('$', '$$'))
            if ([string]::Equals($f, 'none', [StringComparison]::OrdinalIgnoreCase)) { continue }
            if ($f -notmatch '^(?:[A-Za-z]:|\\)') { $f = $root + '\ssh\' + $f }
            $all.Add(@{ Path = (ConvertTo-PlPlainPath -Path $f); Admin = $true; Ca = $true })
            continue
        }
        if ($null -eq $s -or [string]$s.Name -cne 'AuthorizedKeysFile') { continue }
        $admin = ([string]$s.Match -match '(?i)\bgroup\s+"?administrators\b')
        foreach ($x in [regex]::Matches([string]$s.Value, '"([^"]+)"|(\S+)')) {
            $f = ($x.Groups[1].Value + $x.Groups[2].Value).Replace('/', '\')
            if ([string]::Equals($f, 'none', [StringComparison]::OrdinalIgnoreCase)) { continue }
            $f = [regex]::Replace($f, '(?i)__PROGRAMDATA__', $root.Replace('$', '$$'))
            $own = ($f -notmatch '^(?:[A-Za-z]:|\\)' -or $f.Contains('%h') -or $f.Contains('%u'))
            foreach ($p in @(if ($own) { $Profiles } else { '' })) {
                $file = $f
                if ($own) {
                    $file = $f.Replace('%h', $p.TrimEnd('\')).Replace('%u', (Get-PlLeafName -Path $p.TrimEnd('\')))
                    if ($file -notmatch '^(?:[A-Za-z]:|\\)') { $file = $p.TrimEnd('\') + '\' + $file }
                }
                $all.Add(@{ Path = (ConvertTo-PlPlainPath -Path $file.Replace('%%', '%')); Admin = $admin; Ca = $false })
            }
        }
    }
    foreach ($k in $all) {
        $key = ([string]$k.Path).ToUpperInvariant()
        if ($seen.ContainsKey($key) -or (Test-PlNetworkPath -Path $k.Path)) { continue }
        $seen[$key] = $true
        $k
    }
}

function Get-PlHideWinRmPlugin {
    <#
    .SYNOPSIS
        Lists the plug-ins of Windows Remote Management, PowerShell remoting endpoints among them, that open a door
        (ATT&CK T1021.006): a DLL that is not validly signed, a start script, another account, or access for every user.
    .DESCRIPTION
        1.35.0 (R-560). Register-PSSessionConfiguration (Microsoft Learn) sets each of these. They stand in the value ConfigXML
        of a key per plug-in below CurrentVersion\WSMAN\Plugin (read on Windows 11 26H2; the page names WSMan:\localhost\Plugin,
        which needs the running service).
        The text is searched, not parsed: the ConfigXML of "WMI Provider", which is part of Windows, is not well-formed
        ("Subscribe"SupportsFiltering), so an XML parser refuses it. The password of RunAsUser stands in the same text
        (RunAsPassword) and is neither read nor shown. The endpoints of Windows give access to INTERACTIVE, so that
        account does not count.
    #>
    $base = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Plugin'
    foreach ($n in @(Get-PlRegSubKeyNames -Path $base)) {
        $xml = [string](Get-PlRegValue -Path ($base + '\' + $n) -Name 'ConfigXML' -Default '')
        if (-not $xml) { continue }
        $head = [regex]::Match($xml, '(?is)<PlugInConfiguration\b[^>]*>').Value
        $file = [System.Net.WebUtility]::HtmlDecode([regex]::Match($head, '(?i)\bFilename\s*=\s*"([^"]*)"').Groups[1].Value)
        $user = [System.Net.WebUtility]::HtmlDecode([regex]::Match($head, '(?i)\bRunAsUser\s*=\s*"([^"]*)"').Groups[1].Value)
        $start = ''
        foreach ($p in [regex]::Matches($xml, '(?is)<Param\b[^>]*>')) {
            if ($p.Value -match '(?i)\bName\s*=\s*"startupscript"' -and $p.Value -match '(?i)\bValue\s*=\s*"([^"]*)"') { $start = [System.Net.WebUtility]::HtmlDecode($Matches[1]) }
        }
        $open = [System.Collections.Generic.List[string]]::new()
        foreach ($m in [regex]::Matches($xml, '(?i)\bSddl\s*=\s*"([^"]*)"')) {
            try { $sd = [System.Security.AccessControl.RawSecurityDescriptor]::new([System.Net.WebUtility]::HtmlDecode($m.Groups[1].Value)) } catch { continue }
            # all rights, and to start something (GENERIC_EXECUTE, 0x20000000)
            foreach ($w in @(Get-PlLowGrant -Descriptor $sd -Mask 0x30000000)) { if ($w -ne 'INTERACTIVE' -and -not $open.Contains($w)) { $open.Add($w) } }
        }
        $it = New-PlInvItem -Kind 'Remote access' -Name ('WinRM plug-in: ' + $n) -Path (Resolve-PlBarePath (Expand-PlEnv $file)) -Command $file -Location ($base + '\' + $n + ' [ConfigXML]')
        Measure-PlInvItem -Item $it -Persistence
        $flag = $false
        if (@('Windows', 'Microsoft', 'ThirdParty', 'ThirdParty-WHQL') -notcontains [string]$it.Origin) { $flag = $true; Set-PlInvMinSeverity $it 'High' 'Windows Remote Management loads this DLL, which is not validly signed' }
        if ($start) { $flag = $true; Set-PlInvMinSeverity $it 'Medium' ('Every session through this endpoint first runs ' + $start) }
        if ($user) { $flag = $true; Set-PlInvMinSeverity $it 'Medium' ('Whoever may use this endpoint works with the rights of ' + $user) }
        if ($open.Count -gt 0) { $flag = $true; Set-PlInvMinSeverity $it 'High' ('Open to accounts without administrator rights: ' + ($open -join ', ')) }
        if (-not $flag -and [string]$it.Origin -eq 'Windows') { continue }
        if ($flag) { Add-PlFinding $it 'PERS-REMOTE' }
        $it.Detail = 'Expected where an administrator set up a restricted endpoint (Just Enough Administration) or a management product registered one. Get-PSSessionConfiguration shows it, and Unregister-PSSessionConfiguration removes it.'
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
}

function Get-PlHideRemote {
    <#
    .SYNOPSIS
        Lists the doors for signing in from elsewhere that leave no program behind: SSH keys, the shell of the
        SSH server, the DLL of the Remote Desktop service and shadowing without consent (ATT&CK T1098.004,
        T1505.005, T1021.001).
    .DESCRIPTION
        The SSH server is judged by the configuration it reads: the file named with -f in the command line of its
        service, the settings given there with -o, and the files of Include lines (1.33.0).
    #>
    $svc = Get-PlServiceTable
    $sshd = $svc['SSHD']
    $sshOn = ($null -ne $sshd)
    $pdata = [Environment]::GetFolderPath('CommonApplicationData')
    $conf = $pdata.TrimEnd('\') + '\ssh\sshd_config'
    $settings = @()
    $line = ''
    if ($sshOn) { $line = [string](Get-PlField $sshd 'PathName' '') }
    $other = [regex]::Match($line, '\s-f\s*(?:"([^"]+)"|(\S+))')
    if ($other.Success) {
        $file = ConvertTo-PlPlainPath -Path (Expand-PlEnv ($other.Groups[1].Value + $other.Groups[2].Value))
        if (-not [string]::Equals($file, $conf, [StringComparison]::OrdinalIgnoreCase)) {
            $it = New-PlInvItem -Kind 'Remote access' -Name 'OpenSSH server with another configuration file' -Path $file -Command $line -Location 'HKLM\SYSTEM\CurrentControlSet\Services\sshd [ImagePath]'
            $it.State = ('OpenSSH server ' + [string]$sshd.State)
            Set-PlInvMinSeverity $it 'Medium' ('The SSH server reads its settings from ' + $file + ', not from ' + $conf)
            Add-PlFinding $it 'PERS-REMOTE'
            $it.Detail = 'The option -f in the command line of the service sshd. Expected when an administrator moved the configuration; otherwise take the option out and restart the service.'
            $it.NonDefault = $true
            [void](Complete-PlInvItem $it)
            $it
        }
        $conf = $file
    }
    $given = @(foreach ($o in [regex]::Matches($line, '\s-o\s*(?:"([^"]+)"|(\S+))')) { $o.Groups[1].Value + $o.Groups[2].Value })
    if ($given.Count -gt 0) { $settings = @(Get-PlSshdSettings -Text ($given -join "`n") -File 'the command line of the service sshd') }
    if (Test-PlOnDisk -Path $conf) { $settings += @(Get-PlSshdConfig -Path $conf -ProgramData $pdata) }
    foreach ($s in $settings) {
        # A file on another computer is not opened; that the server takes its keys or settings from there is said.
        $far = @(foreach ($x in [regex]::Matches([string]$s.Value, '"([^"]+)"|(\S+)')) { $f = ($x.Groups[1].Value + $x.Groups[2].Value).Replace('/', '\'); if ($f.StartsWith('\', [StringComparison]::Ordinal) -and (Test-PlNetworkPath -Path $f)) { $f } })
        if ($far.Count -eq 0 -or @('AuthorizedKeysFile', 'TrustedUserCAKeys', 'Include') -cnotcontains [string]$s.Name) { continue }
        $it = New-PlInvItem -Kind 'Remote access' -Name ('OpenSSH ' + $s.Name + ' on another computer') -Path $far[0] -Command ([string]$s.Value) -Location ([string]$s.File)
        $it.State = 'No SSH server'
        if ($sshOn) {
            $it.State = ('OpenSSH server ' + [string]$sshd.State)
            Set-PlInvMinSeverity $it 'Medium' 'Whose keys sign in to the SSH server is decided by a file on another computer, which was not opened'
            Add-PlFinding $it 'PERS-REMOTE'
        }
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
    foreach ($s in $settings) {
        # A subsystem is a program the client asks for by name. Windows' configuration has sftp; PowerShell remoting
        # over SSH adds one that starts pwsh.exe with -sshs
        # (https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/ssh-remoting-in-powershell).
        if ([string]$s.Name -cne 'Subsystem') { continue }
        $m = [regex]::Match([string]$s.Value, '^(?:"([^"]+)"|(\S+))\s+(\S.*)$')
        if (-not $m.Success) { continue }
        $cmd = $m.Groups[3].Value
        if ($cmd -match '^(?i)"?(?:internal-sftp|sftp-server(?:\.exe)?)"?(?:\s|$)') { continue }
        $it = New-PlInvItem -Kind 'Remote access' -Name ('OpenSSH subsystem ' + $m.Groups[1].Value + $m.Groups[2].Value) -Path (Resolve-PlBarePath (Get-PlExecutablePath -Command $cmd)) -Command $cmd -Location ([string]$s.File)
        Measure-PlInvItem -Item $it -Persistence
        $it.State = 'No SSH server'
        $leaf = (Get-PlLeafName -Path ([string]$it.Path)).ToLowerInvariant()
        $known = (@('Windows', 'Microsoft') -contains [string]$it.Origin -and ($leaf -eq 'sftp-server.exe' -or ($leaf -eq 'pwsh.exe' -and $cmd -match '(?i)\s-sshs\b')))
        if ($sshOn) {
            $it.State = ('OpenSSH server ' + [string]$sshd.State)
            if (-not $known) {
                Set-PlInvMinSeverity $it 'Medium' 'The SSH server starts this program for a client that asks for this subsystem'
                Add-PlFinding $it 'PERS-REMOTE'
            }
        }
        $it.Detail = 'The Subsystem line of the configuration of the SSH server. Expected for sftp and for PowerShell remoting over SSH; otherwise remove the line and restart the service sshd.'
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
    foreach ($s in $settings) {
        if ([string]$s.Name -cne 'ForceCommand' -or [string]$s.Value -match '^(?i)"?(?:internal-sftp\b|none"?$)') { continue }
        $cmd = [string]$s.Value
        $it = New-PlInvItem -Kind 'Remote access' -Name 'OpenSSH ForceCommand' -Path (Resolve-PlBarePath (Get-PlExecutablePath -Command $cmd)) -Command $cmd -Location ([string]$s.File)
        Measure-PlInvItem -Item $it -Persistence
        $it.State = 'No SSH server'
        $who = 'every SSH sign-in'
        if ($s.Match) { $who = 'the SSH sign-ins of "Match ' + $s.Match + '"' }
        if ($sshOn) {
            $it.State = ('OpenSSH server ' + [string]$sshd.State)
            Set-PlInvMinSeverity $it 'Medium' ('This command runs at ' + $who)
            Add-PlFinding $it 'PERS-REMOTE'
        }
        $it.Detail = 'The ForceCommand line of sshd_config. Expected when an administrator set it to limit what an account can do; otherwise remove the line and restart the service sshd.'
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
    foreach ($kf in @(Get-PlSshKeyFiles -Settings $settings -Profiles @(Get-PlProfileDirs) -ProgramData $pdata)) {
        if (-not (Test-PlOnDisk -Path $kf.Path)) { continue }
        $text = Read-PlTextHead -Path $kf.Path -Max 1048576 -CheckIds @('PERS-REMOTE')
        foreach ($line in @($text -split "`r?`n")) {
            $l = $line.Trim()
            if (-not $l -or $l.StartsWith('#', [StringComparison]::Ordinal)) { continue }
            $m = [regex]::Match($l, '(?:^|\s)((?:ssh|ecdsa|sk)-[A-Za-z0-9@.\-]+)\s+([A-Za-z0-9+/=]{40,})(?:\s+(.*))?$')
            if (-not $m.Success) { continue }
            $type = $m.Groups[1].Value
            $comment = $m.Groups[3].Value.Trim()
            $fp = Get-PlSshKeyFingerprint -Blob $m.Groups[2].Value
            $opts = $l.Substring(0, $m.Groups[1].Index).Trim()
            $label = $comment
            if (-not $label) { $label = $fp }
            $it = New-PlInvItem -Kind 'SSH key' -Name ('{0} {1}' -f $type, $label) -Path $kf.Path -Location $kf.Path
            $it.Detail = ('Fingerprint {0}.' -f $fp)
            if ($kf.Ca) {
                $it.Detail = ('Fingerprint {0}. Named by TrustedUserCAKeys in the configuration of the SSH server.' -f $fp)
                $who = @($settings | Where-Object { [string]$_.Name -ceq 'AuthorizedPrincipalsFile' -and [string]$_.Value -ne 'none' } | ForEach-Object { [string]$_.Value })
                if ($who.Count -gt 0) { $it.Detail += (' Which certificates an account accepts is in: ' + ($who -join ', ') + '.') }
            }
            if ($opts) { $it.Detail += (' Options: ' + $opts + '.') }
            if ($sshOn) {
                $it.State = ('OpenSSH server ' + [string]$sshd.State)
                if ($kf.Ca) { Set-PlInvMinSeverity $it 'High' 'Whoever holds a certificate signed with this key signs in to the SSH server, without a password' }
                elseif ($kf.Admin) { Set-PlInvMinSeverity $it 'High' 'The key signs in to the SSH server as an administrator, without a password' }
                else { Set-PlInvMinSeverity $it 'Medium' 'The key signs in to the SSH server without a password' }
                Add-PlFinding $it 'PERS-REMOTE'
                $it.Detail += ' Remove the line from the file if you do not know whose key it is.'
            }
            else {
                $it.State = 'No SSH server'
                $it.Detail += ' The OpenSSH server is not installed, so the key opens nothing now.'
            }
            $it.NonDefault = $true
            [void](Complete-PlInvItem $it)
            $it
        }
    }
    $ds = [string](Get-PlRegValue -Path 'HKLM\SOFTWARE\OpenSSH' -Name 'DefaultShell' -Default '')
    if ($ds) {
        $it = New-PlInvItem -Kind 'Remote access' -Name 'OpenSSH default shell' -Path (Resolve-PlBarePath (Get-PlExecutablePath -Command $ds)) -Command $ds -Location 'HKLM\SOFTWARE\OpenSSH [DefaultShell]'
        Measure-PlInvItem -Item $it -Persistence
        $leaf = (Get-PlLeafName -Path ([string]$it.Path)).ToLowerInvariant()
        if (@('cmd.exe', 'powershell.exe', 'pwsh.exe', 'bash.exe', 'wsl.exe') -notcontains $leaf -or @('Windows', 'Microsoft') -notcontains [string]$it.Origin) {
            Set-PlInvMinSeverity $it 'High' 'Every SSH sign-in starts this program instead of a Windows shell'
            Add-PlFinding $it 'PERS-REMOTE'
        }
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
    $tk = 'HKLM\SYSTEM\CurrentControlSet\Services\TermService\Parameters'
    $st = Read-PlRegState -Path $tk -Name 'ServiceDll'
    if ($st.Exists) {
        $dll = Expand-PlEnv ([string]$st.Data)
        $want = Join-Path ([Environment]::GetFolderPath('System')) 'termsrv.dll'
        if (-not [string]::Equals($dll.Trim('"'), $want, [StringComparison]::OrdinalIgnoreCase)) {
            $it = New-PlInvItem -Kind 'Remote access' -Name 'Remote Desktop service DLL' -Path $dll.Trim('"') -Command ([string]$st.Data) -Location ($tk + ' [ServiceDll]')
            Measure-PlInvItem -Item $it -Persistence
            Set-PlInvMinSeverity $it 'High' 'The Remote Desktop service loads a DLL other than termsrv.dll (RDP Wrapper and its kind, which allow several sessions at once)'
            Add-PlFinding $it 'PERS-REMOTE'
            $it.Actions = @(New-PlRegAction -Label 'Reset to termsrv.dll' -Path $tk -Name 'ServiceDll' -Type 'ExpandString' -Desired ([pscustomobject]@{ Exists = $true; Type = 'ExpandString'; Data = '%SystemRoot%\System32\termsrv.dll' }) -CheckId 'PERS-REMOTE' -Title 'Reset the Remote Desktop service DLL to termsrv.dll' -Note 'Takes effect when the Remote Desktop service restarts.')
            $it.NonDefault = $true
            [void](Complete-PlInvItem $it)
            $it
        }
    }
    Get-PlHideWinRmPlugin
    # The computer policy, the user policy (of the account running the scan) and the setting of the RDP-Tcp
    # connection; a policy wins over the connection setting, the computer policy over the user policy.
    $shadowKeys = @(
        @{ Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Policy = $true; Suffix = '' }
        @{ Key = 'HKCU\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'; Policy = $true; Suffix = ', user policy' }
        @{ Key = 'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; Policy = $false; Suffix = '' }
    )
    foreach ($sk in $shadowKeys) {
        $sh = Read-PlRegState -Path $sk.Key -Name 'Shadow'
        if (-not $sh.Exists) { continue }
        # Not a number: no cast, which ended this whole part (1.34.0).
        $mode = $null
        if ([string]$sh.Data -match '^\s*\d{1,9}\s*$') { $mode = [int][string]$sh.Data }
        if (@(2, 4) -notcontains $mode) {
            # A computer policy that asks the user decides, whatever the other two say.
            if ($null -ne $mode -and $sk.Policy -and -not $sk.Suffix) { break }
            continue
        }
        $what = 'take over'
        if ($mode -eq 4) { $what = 'watch' }
        $it = New-PlInvItem -Kind 'Remote access' -Name ('Remote Desktop shadowing without consent ({0}{1})' -f $sh.Data, $sk.Suffix) -Location ($sk.Key + ' [Shadow]')
        Set-PlInvMinSeverity $it 'Medium' ('An administrator can ' + $what + ' a signed-in user''s session without asking that user')
        Add-PlFinding $it 'PERS-REMOTE'
        if ($sk.Policy) { $it.Actions = @(New-PlRemoveValueAction -Path $sk.Key -Name 'Shadow' -Type ([string]$sh.Type) -CheckId 'PERS-REMOTE' -Title 'Remove the shadowing policy') }
        else { $it.Actions = @(New-PlRegAction -Label 'Ask the user first' -Path $sk.Key -Name 'Shadow' -Type 'DWord' -Desired ([pscustomobject]@{ Exists = $true; Type = 'DWord'; Data = 1 }) -CheckId 'PERS-REMOTE' -Title 'Shadow only with the user''s consent') }
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
}

# Names of alternate data streams that Windows and common programs write: the mark of a download, SmartScreen,
# Office and Explorer properties, Dropbox, and the streams a Mac leaves on a shared folder.
$script:PlBenignStreams = @('Zone.Identifier', 'SmartScreen', 'encryptable', 'Win32App_1', 'ms-properties', 'OECustomProperty', 'com.dropbox.attrs',
    'com.dropbox.attributes', 'AFP_AfpInfo', 'AFP_Resource', 'favicon', '{4c8cc155-6c1e-11d1-8e41-00c04fb9386d}', 'Afp_AfpInfo')

function Get-PlFolderStreams {
    <#
    .SYNOPSIS
        Lists the streams of a folder and of the folders in it: a map from the full path to its streams (Stream,
        Length).
    .DESCRIPTION
        Get-Item -Stream of Windows PowerShell gives nothing for a folder, and does not say so; the one of PowerShell 7
        gives them. dir /r of cmd.exe lists them in every language of Windows as a size and "name:stream:$DATA". It
        writes Unicode (/u), and the folder is handed over in a variable that is expanded after the command line has
        been read (/v:on), so no character of its name is taken for a command (1.34.0).
    .PARAMETER Path
        The folder.
    #>
    param([string]$Path)
    $found = (New-PlMap)
    $was = $env:PL_DIR
    try {
        $env:PL_DIR = '"' + $Path + '"'
        $r = Wait-PlNative -Run (Start-PlNative -FilePath (Get-PlSystemTool 'cmd.exe') -Arguments @('/d', '/u', '/v:on', '/c', 'dir', '/r', '/-c', '/a:d', '!PL_DIR!') -Encoding ([System.Text.Encoding]::Unicode)) -TimeoutSec 60
        foreach ($line in @($r.Output)) {
            if ([string]$line -notmatch '^\s+(\d+) ([^:]+):([^:]+):\$DATA$') { continue }
            $size = [long]$Matches[1]; $name = [string]$Matches[2]; $stream = [string]$Matches[3]
            if ($name -ceq '..') { continue }
            $full = $Path
            if ($name -cne '.') { $full = $Path.TrimEnd('\') + '\' + $name }
            if (-not $found.ContainsKey($full)) { $found[$full] = [System.Collections.Generic.List[object]]::new() }
            $found[$full].Add([pscustomobject]@{ Stream = $stream; Length = $size })
        }
    }
    catch { Write-PlLog ('Streams of the folders not read: {0}: {1}' -f $Path, $_.Exception.Message) }
    finally { $env:PL_DIR = $was }
    return $found
}

function Get-PlFileStreams {
    <#
    .SYNOPSIS
        Lists the streams of a file or folder as Windows gives them (Stream, Length).
    .PARAMETER Path
        The file or folder.
    #>
    param([string]$Path)
    # 1.24.0: PowerShell 7 throws Access is denied for a file it cannot open, past -ErrorAction (seen without
    # elevation on Windows 11 26H2), which ended the whole part; such a file is skipped, as Windows PowerShell does.
    try { Get-Item -LiteralPath $Path -Stream '*' -ErrorAction SilentlyContinue } catch { Write-PlLog ('Streams not read: ' + $Path + ': ' + $_.Exception.Message) }
}

# How much of a stream is read and searched.
$script:PlStreamHeadBytes = 65536

function Get-PlStreamHead {
    <#
    .SYNOPSIS
        Returns the text of the first 65,536 bytes of a stream, or '' when it cannot be read.
    .DESCRIPTION
        A number of bytes and not of lines (1.34.0): a stream without line breaks was read whole, whatever its size,
        and a script below twenty harmless lines was not seen.
    .PARAMETER Path
        The file or folder.
    .PARAMETER Stream
        The name of the stream.
    #>
    param([string]$Path, [string]$Stream)
    $a = @{ LiteralPath = $Path; Stream = $Stream; TotalCount = $script:PlStreamHeadBytes; ReadCount = $script:PlStreamHeadBytes; ErrorAction = 'Stop' }
    if ($PSVersionTable.PSVersion.Major -lt 6) { $a['Encoding'] = 'Byte' } else { $a['AsByteStream'] = $true }
    try {
        # With ReadCount the bytes come as one list.
        $b = [System.Collections.Generic.List[byte]]::new()
        foreach ($part in @(Get-Content @a)) { $b.AddRange([byte[]]@($part)) }
        if ($b.Count -eq 0) { return '' }
        # Read as UTF-8 unless it starts with the mark of another encoding.
        return [System.IO.StreamReader]::new([System.IO.MemoryStream]::new($b.ToArray()), $true).ReadToEnd()
    }
    catch { return '' }
}

function Test-PlStreamExpected {
    <#
    .SYNOPSIS
        Whether a stream with a name that Windows or a common program writes holds what it should (1.33.0).
    .DESCRIPTION
        The name alone decided before, so a program in a stream called Zone.Identifier was passed over. Until 1.35.0
        the name was enough up to 512 bytes. That is no room for a program, but plenty for a command that fetches one
        (R-491), so all of them are read. One must not be a program or a script of the kind malware uses. The lines of Zone.Identifier that Windows and
        browsers write (HostUrl=, ReferrerUrl= and the like) are addresses of the download and are not searched. One that is longer than what is read of it (65,536 bytes) is
        not expected of any of them (1.34.0).
    .PARAMETER Name
        The name of the stream.
    .PARAMETER Length
        Its length in bytes.
    .PARAMETER Path
        The file or folder, to read the stream when that is needed.
    #>
    param([string]$Name, [long]$Length, [string]$Path)
    if ($script:PlBenignStreams -notcontains $Name) { return $false }
    if ($Length -le 0) { return $true }
    if ($Length -gt $script:PlStreamHeadBytes) { return $false }
    $head = Get-PlStreamHead -Path $Path -Stream $Name
    if ($head.StartsWith('MZ', [StringComparison]::Ordinal)) { return $false }
    if ($Name -eq 'Zone.Identifier') {
        # Only the names Windows and browsers write, and only to the end of the line, whatever ends it: the script after
        # "ab=1;", or after a line break that is not the usual one, was taken out with it.
        $head = [regex]::Replace($head, '\r\n?|[\v\f\u0085\u2028\u2029]', "`n")
        $head = [regex]::Replace($head, '(?m)^[ \t]*(?:\[ZoneTransfer\]|(?:ZoneId|ReferrerUrl|HostUrl|HostIpAddress|LastWriterPackageFamilyName|AppZoneId|AppDefinedZoneId|SmartScreenAppRepExp)=[^\s"''<>|;]*)[ \t]*$', '')
    }
    foreach ($piece in @(Get-PlTextPieces -Text $head.Trim())) { if (@(Get-PlArgHits -Command $piece).Count -gt 0) { return $false } }
    return $true
}

function Get-PlHideStreams {
    <#
    .SYNOPSIS
        Lists alternate data streams and hidden program files in the folders where malware drops its files
        (ATT&CK T1564.004, T1564.001).
    .DESCRIPTION
        The top level of the Startup folders, Public, ProgramData, the temporary folders, AppData and the profile
        folder of the current user, and the folders themselves. A stream that holds a program or a script is
        High; another stream of a name programs do not write is Medium. A program file marked hidden and system
        is Medium, and High in a Startup folder.
    #>
    $startup = @(Get-PlStartupFolders)
    $dirs = [System.Collections.Generic.List[string]]::new()
    $lad = Get-PlUserFolder -Name LocalApplicationData
    $userTemp = ''
    if ($lad) { $userTemp = Join-Path $lad 'Temp' }
    foreach ($d in @($startup + @($env:PUBLIC, [Environment]::GetFolderPath('CommonApplicationData'), [System.IO.Path]::GetTempPath(), $userTemp,
                (Join-Path ([Environment]::GetFolderPath('Windows')) 'Temp'), (Get-PlUserFolder -Name ApplicationData),
                $lad, (Get-PlUserFolder -Name UserProfile), (Get-PlUserFolder -Name Desktop)))) {
        if (-not $d) { continue }
        $p = ([string]$d).TrimEnd('\')
        if ((Test-PlFolderAway -Path $p -CheckIds @('PERS-ADS')) -or -not (Test-PlOnDisk -Path $p -Container)) { continue }
        $dup = $false
        foreach ($o in $dirs.ToArray()) { if ([string]::Equals($o, $p, [StringComparison]::OrdinalIgnoreCase)) { $dup = $true } }
        if (-not $dup) { $dirs.Add($p) }
    }
    $exeRe = '(?i)\.(?:exe|dll|scr|com|pif|cpl|sys|ps1|psm1|vbs|vbe|js|jse|wsf|hta|bat|cmd|lnk|msi)$'
    foreach ($d in $dirs) {
        $inStartup = $false
        foreach ($s in $startup) { if ([string]::Equals($s, $d, [StringComparison]::OrdinalIgnoreCase)) { $inStartup = $true } }
        $refused = $null
        $kids = @(Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue -ErrorVariable refused)
        # Without elevation Windows keeps C:\Windows\Temp closed. Until 1.34.0 nothing said so, and the check passed.
        if (@($refused | Where-Object { $_.Exception -is [System.UnauthorizedAccessException] }).Count -gt 0) {
            $say = ('The folder {0} may not be listed by this account, so it was not searched for hidden streams and programs.' -f $d)
            if ($script:Pl.IsAdmin) { Add-PlInvError -CheckIds @('PERS-ADS') -Message $say }
            else { Add-PlInvNeedsAdmin -CheckIds @('PERS-ADS') -Message $say; Add-PlInvNote -CheckIds @('PERS-ADS') -Message $say }
        }
        if ($kids.Count -gt 3000) {
            # A temporary folder can hold tens of thousands of files, and each is opened: the newest are looked at.
            Write-PlLog ('{0} holds {1:N0} entries; the 3,000 changed last were searched for hidden streams and programs.' -f $d, $kids.Count) 'Warn'
            $kids = @($kids | Sort-Object -Property LastWriteTimeUtc -Descending | Select-Object -First 3000)
        }
        $entries = @(Get-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue) + $kids
        $ofFolders = $null
        if ($PSVersionTable.PSVersion.Major -lt 6) { $ofFolders = Get-PlFolderStreams -Path $d }
        foreach ($e in $entries) {
            if ($null -eq $e) { continue }
            if ($null -ne $ofFolders -and $e.PSIsContainer) { $streams = @(Get-PlList $ofFolders[[string]$e.FullName]) }
            else { $streams = @(Get-PlFileStreams -Path $e.FullName) }
            foreach ($s in $streams) {
                $sn = [string]$s.Stream
                if ($sn -eq ':$DATA' -or (Test-PlStreamExpected -Name $sn -Length ([long]$s.Length) -Path $e.FullName)) { continue }
                # The state record of a streamed file (StorageFile.CreateStreamedFileAsync): Windows writes the file
                # empty in the temporary folder, under the name the program gives it, with this stream of 32 bytes
                # (docs/REVIEW.md, 1.23.1). Only at that size: 32 bytes leave no room for a program or a script.
                if ($sn -ceq 'StreamedFileState' -and [long]$s.Length -eq 32) { continue }
                $head = Get-PlStreamHead -Path $e.FullName -Stream $sn
                $it = New-PlInvItem -Kind 'Stream' -Name ($e.Name + ':' + $sn) -Path $e.FullName -Location $d
                $it.State = ('{0:N0} bytes' -f [long]$s.Length)
                if ($head.StartsWith('MZ', [StringComparison]::Ordinal)) { Set-PlInvMinSeverity $it 'High' 'A program is hidden in an alternate data stream' }
                elseif ((Add-PlTextHits -Item $it -Text $head) -gt 0 -or $sn -match $exeRe) { Set-PlInvMinSeverity $it 'High' 'A script is hidden in an alternate data stream' }
                else { Set-PlInvMinSeverity $it 'Medium' 'Data is stored in an alternate data stream, which Explorer and dir do not show' }
                Add-PlFinding $it 'PERS-ADS'
                $it.Detail = ('Show it with: Get-Item -LiteralPath ''{0}'' -Stream *. Remove it with Remove-Item -Stream.' -f $e.FullName)
                $it.NonDefault = $true
                [void](Complete-PlInvItem $it)
                $it
            }
            if ($e.PSIsContainer -or [string]$e.Name -notmatch $exeRe) { continue }
            $attr = [int]$e.Attributes
            $hid = (($attr -band 2) -ne 0)
            $sys = (($attr -band 4) -ne 0)
            if (-not ($hid -and ($sys -or $inStartup))) { continue }
            $it = New-PlInvItem -Kind 'Hidden file' -Name $e.Name -Path $e.FullName -Location $d
            Measure-PlInvItem -Item $it -Persistence
            $it.State = ([string]$e.Attributes)
            if ($inStartup) { Set-PlInvMinSeverity $it 'High' 'A hidden program in a Startup folder' }
            else { Set-PlInvMinSeverity $it 'Medium' 'A program file marked hidden and system, which Explorer does not show' }
            Add-PlFinding $it 'PERS-ADS'
            $it.NonDefault = $true
            [void](Complete-PlInvItem $it)
            $it
        }
    }
}

function Test-PlZipHasEntry {
    <#
    .SYNOPSIS
        Returns $true when a ZIP file (an Office document) holds an entry whose name matches a pattern.
    .PARAMETER Path
        The file.
    .PARAMETER Pattern
        A .NET regular expression for the full name of the entry.
    #>
    param([string]$Path, [string]$Pattern)
    Add-Type -AssemblyName 'System.IO.Compression'
    $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
    try {
        $zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Read)
        try {
            foreach ($en in $zip.Entries) { if ([regex]::IsMatch([string]$en.FullName, $Pattern)) { return $true } }
            return $false
        }
        finally { $zip.Dispose() }
    }
    finally { $fs.Dispose() }
}

function Get-PlHideOffice {
    <#
    .SYNOPSIS
        Lists what Office loads at start from files, and the settings that let macros in (ATT&CK T1137.001,
        T1137.006).
    .DESCRIPTION
        The Word STARTUP and Excel XLSTART folders of the current user and of the Office installation, macros in
        Word's Normal template, Outlook's macro project, and the Trust Center settings that run every macro or
        let programs write macros (AccessVBOM). The Office test key and the add-ins are read by the startup
        locations part (PERS-ASEP).
    #>
    $appdata = Get-PlUserFolder -Name ApplicationData
    $folders = [System.Collections.Generic.List[object]]::new()
    if ($appdata) {
        $folders.Add(@{ Dir = (Join-Path $appdata 'Microsoft\Word\STARTUP'); What = 'Word loads every template and add-in in this folder when it starts' })
        $folders.Add(@{ Dir = (Join-Path $appdata 'Microsoft\Excel\XLSTART'); What = 'Excel opens every workbook and add-in in this folder when it starts' })
    }
    foreach ($pfd in @([Environment]::GetFolderPath('ProgramFiles'), [Environment]::GetFolderPath('ProgramFilesX86'))) {
        if (-not $pfd) { continue }
        foreach ($v in @('root\Office16', 'Office16', 'root\Office15', 'Office15')) {
            $folders.Add(@{ Dir = (Join-Path $pfd ('Microsoft Office\' + $v + '\STARTUP')); What = 'Word loads every template and add-in in this folder when it starts, for every user' })
            $folders.Add(@{ Dir = (Join-Path $pfd ('Microsoft Office\' + $v + '\XLSTART')); What = 'Excel opens every workbook and add-in in this folder when it starts, for every user' })
        }
    }
    foreach ($fo in $folders) {
        if ((Test-PlFolderAway -Path $fo.Dir -CheckIds @('PERS-OFFICE')) -or -not (Test-PlOnDisk -Path $fo.Dir -Container)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $fo.Dir -File -Force -ErrorAction SilentlyContinue)) {
            $it = New-PlInvItem -Kind 'Office' -Name $f.Name -Path $f.FullName -Location $fo.Dir
            if ($f.Extension -match '^(?i)\.(?:wll|xll)$') {
                Measure-PlInvItem -Item $it -Persistence
                Set-PlInvMinSeverity $it 'High' ('An add-in DLL: ' + $fo.What)
            }
            else { Set-PlInvMinSeverity $it 'Medium' $fo.What }
            Add-PlFinding $it 'PERS-OFFICE'
            $it.Detail = 'If you did not put it there, close Office and move the file out of the folder.'
            $it.NonDefault = $true
            [void](Complete-PlInvItem $it)
            $it
        }
    }
    $normal = ''
    if ($appdata) { $normal = Join-Path $appdata 'Microsoft\Templates\Normal.dotm' }
    if ($normal -and (Test-PlOnDisk -Path $normal)) {
        $mac = $false
        try { $mac = Test-PlZipHasEntry -Path $normal -Pattern '(?i)(?:^|/)vbaProject\.bin$' } catch { Add-PlInvError -CheckIds @('PERS-OFFICE') -Message ('Normal.dotm, the template of every Word document, could not be read: ' + $_.Exception.GetBaseException().Message) }
        if ($mac) {
            $it = New-PlInvItem -Kind 'Office' -Name 'Normal.dotm holds macros' -Path $normal -Location (Split-Path -Parent $normal)
            Set-PlInvMinSeverity $it 'High' 'The template every Word document starts from holds macros, which run in every document'
            Add-PlFinding $it 'PERS-OFFICE'
            $it.Detail = 'Look at the macros in Word (View, Macros, Organizer). If you did not write them, close Word and rename the file: Word makes a new, empty Normal.dotm.'
            $it.NonDefault = $true
            [void](Complete-PlInvItem $it)
            $it
        }
    }
    $vers = @('16.0', '15.0', '14.0')
    # 1.35.0 (R-533): two more places of a Normal template (MITRE ATT&CK T1137.001): the value GlobalDotName names another
    # file for it, and Word takes a Normal.dotm in its program folder before the one of the user. Neither is there by
    # default, so each is reported, and at High when it holds macros. Office is not on the test PC: not tried in Word.
    $other = [System.Collections.Generic.List[object]]::new()
    foreach ($ver in $vers) {
        $k = 'HKCU\Software\Microsoft\Office\' + $ver + '\Word\Options'
        $s = Read-PlRegState -Path $k -Name 'GlobalDotName'
        if ($s.Exists -and [string]$s.Data) { $other.Add(@{ Path = (Expand-PlEnv ([string]$s.Data)).Trim(); Where = ($k + ' [GlobalDotName]'); Why = 'The value GlobalDotName makes Word start every document from this file instead of Normal.dotm' }) }
    }
    foreach ($pfd in @([Environment]::GetFolderPath('ProgramFiles'), [Environment]::GetFolderPath('ProgramFilesX86'))) {
        if (-not $pfd) { continue }
        foreach ($v in @('root\Office16', 'Office16', 'root\Office15', 'Office15')) {
            $p = Join-Path $pfd ('Microsoft Office\' + $v + '\Normal.dotm')
            if (Test-PlOnDisk -Path $p) { $other.Add(@{ Path = $p; Where = (Split-Path -Parent $p); Why = 'Word takes this template from its program folder before the one of the user' }) }
        }
    }
    foreach ($o in $other) {
        $it = New-PlInvItem -Kind 'Office' -Name ('Another Normal template: ' + (Get-PlLeafName -Path $o.Path)) -Path $o.Path -Location $o.Where
        Set-PlInvMinSeverity $it 'Medium' $o.Why
        if (Test-PlOnDisk -Path $o.Path) {
            try { if (Test-PlZipHasEntry -Path $o.Path -Pattern '(?i)(?:^|/)vbaProject\.bin$') { Set-PlInvMinSeverity $it 'High' 'It holds macros, which run in every document' } }
            catch { Add-PlInvError -CheckIds @('PERS-OFFICE') -Message ('{0}, a template Word starts from, could not be read: {1}' -f $o.Path, $_.Exception.Message) }
        }
        Add-PlFinding $it 'PERS-OFFICE'
        $it.Detail = 'If you or your organization did not set it, close Word, then delete the value or the file at the location shown: Word goes back to the Normal.dotm of the user.'
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
    $otm = ''
    if ($appdata) { $otm = Join-Path $appdata 'Microsoft\Outlook\VbaProject.OTM' }
    if ($otm -and (Test-PlOnDisk -Path $otm)) {
        $boot = $false
        foreach ($ver in $vers) { if ([string](Get-PlRegValue -Path ('HKCU\Software\Microsoft\Office\' + $ver + '\Outlook') -Name 'LoadMacroProviderOnBoot' -Default '') -eq '1') { $boot = $true } }
        $it = New-PlInvItem -Kind 'Office' -Name 'Outlook macro project' -Path $otm -Location (Split-Path -Parent $otm)
        if ($boot) { Set-PlInvMinSeverity $it 'High' 'Outlook has macros and loads them when it starts (LoadMacroProviderOnBoot), so a rule or event can run them unseen' }
        else { Set-PlInvMinSeverity $it 'Medium' 'Outlook has a macro project' }
        Add-PlFinding $it 'PERS-OFFICE'
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
    foreach ($ver in $vers) {
        foreach ($app in @('Word', 'Excel', 'PowerPoint', 'Outlook')) {
            foreach ($root in @('HKCU\Software\Microsoft\Office\', 'HKCU\Software\Policies\Microsoft\Office\')) {
                $k = $root + $ver + '\' + $app + '\Security'
                foreach ($chk in @(
                        @{ Name = 'AccessVBOM'; Bad = 1; Sev = 'Medium'; Why = ($app + ' lets programs write macros into documents (Trust access to the VBA project object model)') }
                        @{ Name = 'VBAWarnings'; Bad = 1; Sev = 'High'; Why = ($app + ' runs every macro without asking') }
                        @{ Name = 'Level'; Bad = 1; Sev = 'High'; Why = ($app + ' runs every macro without asking (macro security level 1)') })) {
                    if ($chk.Name -eq 'Level' -and $app -ne 'Outlook') { continue }
                    if ($chk.Name -eq 'VBAWarnings' -and $app -eq 'Outlook') { continue }
                    $s = Read-PlRegState -Path $k -Name $chk.Name
                    if (-not $s.Exists -or [string]$s.Data -ne [string]$chk.Bad) { continue }
                    # Office reads the policy first, so the user's own value under it decides nothing (1.35.0, R-497).
                    if ($root -notlike '*\Policies\*' -and (Read-PlRegState -Path ('HKCU\Software\Policies\Microsoft\Office\' + $ver + '\' + $app + '\Security') -Name $chk.Name).Exists) { continue }
                    $it = New-PlInvItem -Kind 'Office' -Name ('{0} {1} = {2}' -f $app, $chk.Name, $s.Data) -Location ($k + ' [' + $chk.Name + ']')
                    Set-PlInvMinSeverity $it $chk.Sev $chk.Why
                    Add-PlFinding $it 'PERS-OFFICE'
                    $it.Actions = @(New-PlRemoveValueAction -Path $k -Name $chk.Name -Type ([string]$s.Type) -CheckId 'PERS-OFFICE' -Title ('Put back the default of ' + $app + ' ' + $chk.Name))
                    $it.NonDefault = $true
                    [void](Complete-PlInvItem $it)
                    $it
                }
            }
        }
    }
}

function Get-PlSafeModeServices {
    <#
    .SYNOPSIS
        Lists the services that also start in Safe Mode and are not services of Windows (ATT&CK T1688).
    .DESCRIPTION
        A part of Get-PlHideEarlyBoot (a function of its own since 1.33.0).
    #>
    $uw = @((Get-PlRules).userWritableClasses)
    $sb = 'HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot'
    foreach ($mode in @('Minimal', 'Network')) {
        foreach ($sub in @(Get-PlRegSubKeyNames -Path ($sb + '\' + $mode))) {
            if ($sub.StartsWith('{', [StringComparison]::Ordinal)) { continue }
            $sk = 'HKLM\SYSTEM\CurrentControlSet\Services\' + $sub
            $img = [string](Get-PlRegValue -Path $sk -Name 'ImagePath' -Default '')
            if (-not $img) { continue }
            # Drivers (type 1, 2 and 8) are judged with the other drivers. By their type: before 1.33.0 the name
            # decided, and a service whose name ends in .sys was not looked at.
            if (@('1', '2', '8') -contains [string](Get-PlRegValue -Path $sk -Name 'Type' -Default '')) { continue }
            $prog = $img
            $path = Resolve-PlBarePath (Get-PlExecutablePath -Command $prog)
            # A service that svchost.exe hosts names its program in ServiceDll; svchost.exe itself is always the
            # signed one of Windows, so the DLL is what is judged. Only svchost.exe reads that value: with any
            # other program it says nothing (1.33.0, Test-PlServiceHostImage).
            if (Test-PlServiceHostImage -Path $path) {
                $dll = [string](Get-PlRegValue -Path ($sk + '\Parameters') -Name 'ServiceDll' -Default '')
                if (-not $dll) { $dll = [string](Get-PlRegValue -Path $sk -Name 'ServiceDll' -Default '') }
                if ($dll) { $prog = $dll; $path = Resolve-PlBarePath (Get-PlExecutablePath -Command $dll) }
            }
            $it = New-PlInvItem -Kind 'Boot' -Name ('Safe Mode ({0}): {1}' -f $mode, $sub) -Path $path -Command $prog -Location ($sb + '\' + $mode + '\' + $sub)
            Measure-PlInvItem -Item $it -Persistence
            # 1.33.0: the signature of Windows or Microsoft is not the end of it. cmd.exe is signed whatever it is told
            # to run, and so is a copy of it in another folder.
            $other = [bool](Get-PlField $it 'RunsOther' $false)
            if ((Test-PlDefaultWindows -Item $it) -or ([string]$it.Origin -eq 'Microsoft' -and -not $other)) { continue }
            $denied = Add-PlDeniedFile -Path $path -CheckIds @('PERS-EARLYBOOT')
            if (@('Unsigned', 'Untrusted', 'Invalid', 'Missing') -contains [string]$it.Origin -or $uw -contains [string]$it.PathClass) {
                Set-PlInvMinSeverity $it 'High' 'A service of a program that is not signed, or in a folder users can write, also starts in Safe Mode, where security tools do not'
                Add-PlFinding $it 'PERS-EARLYBOOT'
            }
            elseif ($other -or [string]$it.Origin -eq 'Windows') {
                Set-PlInvMinSeverity $it 'High' 'A service that uses a program of Windows to run something else, or a copy of one in another folder, also starts in Safe Mode, where security tools do not'
                Add-PlFinding $it 'PERS-EARLYBOOT'
            }
            elseif ($denied) { $it.Detail = 'Security programs add their own service to Safe Mode. Windows did not let this scan look at the file of this one.' }
            else { $it.Detail = 'Security programs add their own service to Safe Mode; this one is signed.' }
            $it.NonDefault = $true
            [void](Complete-PlInvItem $it)
            $it
        }
    }
}

function Get-PlHideEarlyBoot {
    <#
    .SYNOPSIS
        Lists what runs before or around the start of Windows outside the Session Manager values: the scripts of
        Windows Setup and of a feature update, the program the firmware hands Windows (WPBT), services added to Safe Mode, the shell of
        Safe Mode, and files that replace Windows files at the next restart (ATT&CK T1542.001, T1688, T1037).
    #>
    $win = [Environment]::GetFolderPath('Windows')
    $sys = [Environment]::GetFolderPath('System')
    $uw = @((Get-PlRules).userWritableClasses)
    foreach ($s in @(
            @{ Name = 'SetupComplete.cmd'; Why = 'Windows runs this script as SYSTEM when an installation or a feature update completes' }
            @{ Name = 'ErrorHandler.cmd'; Why = 'Windows runs this script as SYSTEM when Windows Setup fails' })) {
        $p = Join-Path $win ('Setup\Scripts\' + $s.Name)
        if (-not (Test-PlOnDisk -Path $p)) { continue }
        $text = Read-PlTextHead -Path $p -Max $script:PlTextMax -CheckIds @('PERS-EARLYBOOT')
        $it = New-PlInvItem -Kind 'Boot' -Name $s.Name -Path $p -Command $text -Location (Split-Path -Parent $p)
        [void](Add-PlTextHits -Item $it -Text $text)
        Set-PlInvMinSeverity $it 'Medium' $s.Why
        Add-PlFinding $it 'PERS-EARLYBOOT'
        $it.Detail = 'PC makers and deployment tools leave these scripts; malware puts them there to survive an upgrade. Read it: if it is not your organization''s or the maker''s, delete it.'
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
    # 1.35.0 (R-532): a feature update from Windows Update takes its options from SetupConfig.ini in the profile of new users.
    # PostOOBE and PostRollback name a script that Setup then runs (Windows Setup Automation Overview and Windows Setup
    # command-line options, Microsoft Learn). Windows makes no such file; companies use it, so the script is what is rated.
    $cfg = Join-Path ($win.Substring(0, 3)) 'Users\Default\AppData\Local\Microsoft\Windows\WSUS\SetupConfig.ini'
    if (Test-PlOnDisk -Path $cfg) {
        $ini = Read-PlTextHead -Path $cfg -Max $script:PlTextMax -CheckIds @('PERS-EARLYBOOT')
        foreach ($m in [regex]::Matches($ini, '(?im)^[ \t]*(PostOOBE|PostRollback)[ \t]*=[ \t]*([^\r\n]+?)[ \t]*\r?$')) {
            $file = (Expand-PlEnv $m.Groups[2].Value).Trim([char]34)
            $text = ''
            if (Test-PlOnDisk -Path $file) { $text = Read-PlTextHead -Path $file -Max $script:PlTextMax -CheckIds @('PERS-EARLYBOOT') }
            $it = New-PlInvItem -Kind 'Boot' -Name ('Feature update script ({0}): {1}' -f $m.Groups[1].Value, $file) -Path $file -Command $text -Location $cfg
            [void](Add-PlTextHits -Item $it -Text $text)
            Set-PlInvMinSeverity $it 'Medium' 'Windows Setup runs this script when a feature update completes or is rolled back'
            Add-PlFinding $it 'PERS-EARLYBOOT'
            $it.Detail = 'Organizations name their own scripts here for feature updates. If it is not your organization''s, delete the line from SetupConfig.ini, and the script.'
            $it.NonDefault = $true
            [void](Complete-PlInvItem $it)
            $it
        }
    }
    # Reset this PC runs the scripts that ResetConfig.xml in C:\Recovery\OEM names, and keeps that folder, so what is
    # there survives a reset (docs/REVIEW.md, 1.21.0). Only administrators can open C:\Recovery.
    $oem = Join-Path ($win.Substring(0, 3)) 'Recovery\OEM'
    $rcf = Join-Path $oem 'ResetConfig.xml'
    if (-not $script:Pl.IsAdmin -and (Test-PlOnDisk -Path (Split-Path -Parent $oem) -Container)) {
        $say = ('Only administrators can open {0}, where the scripts are that run when Windows is reset; it was not read.' -f $oem)
        Add-PlInvNeedsAdmin -CheckIds @('PERS-EARLYBOOT') -Message $say
        Add-PlInvNote -CheckIds @('PERS-EARLYBOOT') -Message $say
    }
    if ($script:Pl.IsAdmin -and (Test-PlOnDisk -Path $rcf)) {
        $xml = Read-PlTextHead -Path $rcf -Max $script:PlTextMax -CheckIds @('PERS-EARLYBOOT')
        foreach ($m in [regex]::Matches($xml, '(?is)<Run\b[^>]*?\bPhase\s*=\s*"([^"]*)"[^>]*>(.*?)</Run>')) {
            $phase = $m.Groups[1].Value.Trim()
            $pm = [regex]::Match($m.Groups[2].Value, '(?is)<Path>\s*(.*?)\s*</Path>')
            $rel = ''
            if ($pm.Success) { $rel = $pm.Groups[1].Value }
            $file = ''
            $text = ''
            if ($rel) {
                $file = Join-Path $oem $rel
                if (Test-PlOnDisk -Path $file) { $text = Read-PlTextHead -Path $file -Max $script:PlTextMax -CheckIds @('PERS-EARLYBOOT') }
            }
            $it = New-PlInvItem -Kind 'Boot' -Name ('Reset this PC script ({0}): {1}' -f $phase, $rel) -Path $file -Command $text -Location $rcf
            [void](Add-PlTextHits -Item $it -Text $text)
            Set-PlInvMinSeverity $it 'Medium' 'Reset this PC runs this script while it puts Windows back, and the folder it is in survives the reset'
            Add-PlFinding $it 'PERS-EARLYBOOT'
            $it.Detail = 'PC makers put scripts here to install their tools again after a reset. One that is not the maker''s brings malware back after the PC is reset: delete its Run element from ResetConfig.xml, and the script.'
            $it.NonDefault = $true
            [void](Complete-PlInvItem $it)
            $it
        }
    }
    $wp = Join-Path $sys 'wpbbin.exe'
    if (Test-PlOnDisk -Path $wp) {
        $it = New-PlInvItem -Kind 'Boot' -Name 'wpbbin.exe (program from the firmware)' -Path $wp -Location $sys
        Measure-PlInvItem -Item $it -Persistence
        if (@('Unsigned', 'Untrusted', 'Invalid') -contains [string]$it.Origin) { Set-PlInvMinSeverity $it 'High' 'The firmware hands Windows an unsigned program to run at every start (Windows Platform Binary Table)' }
        else { Set-PlInvMinSeverity $it 'Medium' 'The firmware of this PC hands Windows a program to run at every start (Windows Platform Binary Table)' }
        Add-PlFinding $it 'PERS-EARLYBOOT'
        $it.Detail = 'PC makers use this to install their tools even on a clean Windows; it also survives reinstalling Windows. Updating or setting the firmware (a vendor tool option) is how it is switched off.'
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
    $sb = 'HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot'
    Get-PlSafeModeServices
    $alt = Read-PlRegState -Path $sb -Name 'AlternateShell'
    if ($alt.Exists -and [string]$alt.Data -notmatch '^(?i)cmd(?:\.exe)?$') {
        $it = New-PlInvItem -Kind 'Boot' -Name 'Safe Mode with Command Prompt shell' -Path (Resolve-PlBarePath (Get-PlExecutablePath -Command ([string]$alt.Data))) -Command ([string]$alt.Data) -Location ($sb + ' [AlternateShell]')
        Measure-PlInvItem -Item $it -Persistence
        Set-PlInvMinSeverity $it 'High' 'Safe Mode with Command Prompt starts this program instead of cmd.exe'
        Add-PlFinding $it 'PERS-EARLYBOOT'
        $it.Actions = @(New-PlRegAction -Label 'Reset to cmd.exe' -Path $sb -Name 'AlternateShell' -Type 'String' -Desired ([pscustomobject]@{ Exists = $true; Type = 'String'; Data = 'cmd.exe' }) -CheckId 'PERS-EARLYBOOT' -Title 'Reset the Safe Mode shell to cmd.exe')
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
    $smk = 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager'
    $ops = @(Get-PlList (Get-PlRegValue -Path $smk -Name 'PendingFileRenameOperations'))
    for ($i = 0; $i + 1 -lt $ops.Count; $i += 2) {
        # Windows also writes "*1\??\C:\..." here; the prefix hid the path from the folder rules (1.35.0, R-498).
        $src = ([string]$ops[$i]) -replace '^!?(?:\*\d+)?\\\?\?\\', ''
        $dst = ([string]$ops[$i + 1]) -replace '^!?(?:\*\d+)?\\\?\?\\', ''
        if (-not $dst -or -not $src) { continue }
        if (-not $dst.StartsWith($win + '\', [StringComparison]::OrdinalIgnoreCase)) { continue }
        if ($uw -notcontains (Get-PlPathClass -Path $src)) { continue }
        $it = New-PlInvItem -Kind 'Boot' -Name ('Replace at restart: ' + (Get-PlLeafName -Path $dst)) -Path $src -Command ($src + ' -> ' + $dst) -Location ($smk + ' [PendingFileRenameOperations]')
        Measure-PlInvItem -Item $it -Persistence
        Set-PlInvMinSeverity $it 'High' ('At the next restart Windows replaces ' + $dst + ' with a file from a folder users can write')
        Add-PlFinding $it 'PERS-EARLYBOOT'
        $it.Detail = 'Windows Update and installers move files at a restart, from their own folders. One coming from a user''s folder into the Windows folder is how malware replaces a file Windows protects while it runs.'
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
}

function Get-PlCiSystemPolicyIds {
    <#
    .SYNOPSIS
        Returns the ids of the code integrity policies that Windows itself ships, as CiTool lists them.
    .DESCRIPTION
        A map of lowercase policy GUIDs without braces, read once per scan from `CiTool --list-policies --json`
        (IsSystemPolicy). Empty where CiTool is missing (before Windows 11 22H2), cannot run (not elevated) or its
        output cannot be read: every policy file is then listed as not part of a default Windows, as before 1.24.0.
    #>
    if ($script:Pl.Cache.ContainsKey('CiSystemPolicies')) { return $script:Pl.Cache['CiSystemPolicies'] }
    $out = (New-PlMap)
    $tool = Get-PlSystemTool 'CiTool.exe'
    if ($script:Pl.IsAdmin -and $tool -and (Test-Path -LiteralPath $tool)) {
        try {
            $r = Invoke-PlNative -FilePath $tool -Arguments @('--list-policies', '--json')
            $j = ConvertFrom-PlJson -Json (($r.Output | Where-Object { $_ }) -join "`n")
            foreach ($p in @(Get-PlList (Get-PlField $j 'Policies'))) {
                if ([bool](Get-PlField $p 'IsSystemPolicy' $false)) {
                    $id = ([string](Get-PlField $p 'PolicyID' '')).Trim('{', '}').ToLowerInvariant()
                    if ($id) { $out[$id] = $true }
                }
            }
        }
        catch { }
    }
    $script:Pl.Cache['CiSystemPolicies'] = $out
    return $out
}

function Get-PlHideEvasion {
    <#
    .SYNOPSIS
        Lists the settings that blind the tools watching this PC: .NET reporting to Event Tracing for Windows
        switched off, AMSI providers that are not signed, and code integrity policies (ATT&CK T1685).
    #>
    foreach ($k in @('HKLM\SOFTWARE\Microsoft\.NETFramework', 'HKLM\SOFTWARE\WOW6432Node\Microsoft\.NETFramework')) {
        $s = Read-PlRegState -Path $k -Name 'ETWEnabled'
        if (-not $s.Exists -or [string]$s.Data -ne '0') { continue }
        $it = New-PlInvItem -Kind 'Defense' -Name '.NET event tracing off (ETWEnabled = 0)' -Location ($k + ' [ETWEnabled]')
        Set-PlInvMinSeverity $it 'High' '.NET Framework programs no longer report to Event Tracing for Windows, which security tools read to see .NET malware load'
        Add-PlFinding $it 'PERS-EVASION'
        $it.Actions = @(New-PlRemoveValueAction -Path $k -Name 'ETWEnabled' -Type ([string]$s.Type) -CheckId 'PERS-EVASION' -Title 'Turn .NET event tracing back on')
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
    # 1.35.0 (R-530): only .NET Framework reads the setting (clr.dll of 4.8.1 holds the name). The newer .NET has neither
    # COMPlus_ETWEnabled nor DOTNET_ETWEnabled (clrconfigvalues.h of releases 6.0 and 10.0, github.com/dotnet/runtime; coreclr.dll
    # 10.0.16). DOTNET_ETWEnabled was reported at High although no runtime reads it, so it is no longer looked for.
    foreach ($k in @('HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'HKCU\Environment')) {
        foreach ($n in @('COMPlus_ETWEnabled')) {
            $s = Read-PlRegState -Path $k -Name $n
            if (-not $s.Exists -or ([string]$s.Data).Trim() -ne '0') { continue }
            $it = New-PlInvItem -Kind 'Defense' -Name ('{0} = 0' -f $n) -Location ($k + ' [' + $n + ']')
            Set-PlInvMinSeverity $it 'High' 'An environment variable stops .NET Framework programs from reporting to Event Tracing for Windows'
            Add-PlFinding $it 'PERS-EVASION'
            $it.Actions = @(New-PlRemoveValueAction -Path $k -Name $n -Type ([string]$s.Type) -CheckId 'PERS-EVASION' -Title ('Remove ' + $n))
            $it.NonDefault = $true
            [void](Complete-PlInvItem $it)
            $it
        }
    }
    $svcRoot = 'HKLM\SYSTEM\CurrentControlSet\Services'
    foreach ($name in @(Get-PlRegSubKeyNames -Path $svcRoot)) {
        $envs = @(Get-PlList (Get-PlRegValue -Path ($svcRoot + '\' + $name) -Name 'Environment'))
        if ($envs.Count -eq 0) { continue }
        foreach ($e in $envs) {
            if ([string]$e -notmatch '^(?i)\s*COMPlus_ETWEnabled\s*=\s*0\s*$') { continue }
            $it = New-PlInvItem -Kind 'Defense' -Name ('Service {0}: {1}' -f $name, ([string]$e).Trim()) -Location ($svcRoot + '\' + $name + ' [Environment]')
            Set-PlInvMinSeverity $it 'High' 'The environment of a service stops its .NET Framework code from reporting to Event Tracing for Windows'
            Add-PlFinding $it 'PERS-EVASION'
            $it.NonDefault = $true
            [void](Complete-PlInvItem $it)
            $it
        }
    }
    $ap = 'HKLM\SOFTWARE\Microsoft\AMSI\Providers'
    foreach ($clsid in @(Get-PlRegSubKeyNames -Path $ap)) {
        $srv = [string](Get-PlRegValue -Path ('HKLM\SOFTWARE\Classes\CLSID\' + $clsid + '\InprocServer32') -Name '' -Default '')
        $path = ''
        if ($srv) { $path = Resolve-PlBarePath (Get-PlExecutablePath -Command $srv) }
        $it = New-PlInvItem -Kind 'Defense' -Name ('AMSI provider ' + $clsid) -Path $path -Command $srv -Location ($ap + '\' + $clsid)
        if ($path) { Measure-PlInvItem -Item $it -Persistence; [void](Add-PlDeniedFile -Path $path -CheckIds @('PERS-EVASION')) }
        if (-not $path) {
            Set-PlInvMinSeverity $it 'Medium' 'An AMSI provider is registered without a DLL'
            Add-PlFinding $it 'PERS-EVASION'
        }
        elseif (@('Unsigned', 'Untrusted', 'Invalid', 'Missing') -contains [string]$it.Origin) {
            Set-PlInvMinSeverity $it 'High' 'An AMSI provider that is not signed sees every script before it runs, and can let any of them through'
            Add-PlFinding $it 'PERS-EVASION'
        }
        $it.Detail = 'AMSI providers are the antivirus programs that scan scripts and macros before they run.'
        $it.NonDefault = ([string]$it.Origin -ne 'Windows')
        [void](Complete-PlInvItem $it)
        $it
    }
    # Persistent Windows Filtering Platform filters that cut a security product off from the network, as EDRSilencer
    # and tools like it add. The filtering service keeps each one as a binary value, which holds the name of the
    # filter and the program it matches as a lowercase device path in UTF-16 (docs/REVIEW.md, 1.21.0). Only
    # administrators can read the key.
    if (-not $script:Pl.IsAdmin) {
        $say = 'Only administrators can read the persistent network filters, which tools use to cut a security product off from the network; they were not read.'
        Add-PlInvNeedsAdmin -CheckIds @('PERS-EVASION') -Message $say
        Add-PlInvNote -CheckIds @('PERS-EVASION') -Message $say
    }
    else {
        $wfp = 'HKLM\SYSTEM\CurrentControlSet\Services\BFE\Parameters\Policy\Persistent\Filter'
        $sec = @((Get-PlRules).wfpSecurityPrograms)
        foreach ($v in @(Get-PlRegValues -Path $wfp)) {
            $b = $v.Expanded -as [byte[]]
            if ($null -eq $b -or $b.Length -lt 8) { continue }
            $text = ''
            foreach ($off in 0, 1) {
                $len = $b.Length - $off
                $len -= $len % 2
                $text += [System.Text.Encoding]::Unicode.GetString($b, $off, $len) + "`n"
            }
            $silencer = $text.Contains('Custom Outbound Filter')
            $seen = New-PlMap
            foreach ($m in [regex]::Matches($text, '(?i)\\device\\[^\x00-\x1f"*<>|]{1,400}?\.exe(?![a-z0-9])')) {
                $dev = $m.Value.ToLowerInvariant()
                if ($seen.ContainsKey($dev)) { continue }
                $seen[$dev] = $true
                $leaf = Get-PlLeafName -Path $dev
                if (-not $silencer -and $sec -notcontains $leaf) { continue }
                $it = New-PlInvItem -Kind 'Defense' -Name ('Network blocked for ' + $leaf) -Command $dev -Location ($wfp + ' [' + $v.Name + ']')
                if ($sec -contains $leaf) { Set-PlInvMinSeverity $it 'High' ('A filter that stays after a restart cuts ' + $leaf + ', a program of a security product, off from the network: it keeps running but can no longer report or get updates') }
                else { Set-PlInvMinSeverity $it 'High' 'A filter that stays after a restart cuts a program off from the network, and has the name EDRSilencer gives its filters' }
                Add-PlFinding $it 'PERS-EVASION'
                $it.Detail = 'EDRSilencer and tools like it add these filters so that security products stop reporting without being stopped. netsh wfp show filters verbose=on lists them; the Windows Filtering Platform API removes one, or delete this value and restart Windows.'
                $it.NonDefault = $true
                [void](Complete-PlInvItem $it)
                $it
            }
        }
    }
    $ci = Join-Path ([Environment]::GetFolderPath('System')) 'CodeIntegrity'
    $sip = Join-Path $ci 'SiPolicy.p7b'
    if (Test-PlOnDisk -Path $sip) {
        $f = Get-Item -LiteralPath $sip -Force
        $it = New-PlInvItem -Kind 'Defense' -Name 'App Control policy (SiPolicy.p7b)' -Path $sip -Location $ci
        $it.State = ('Written {0:yyyy-MM-dd HH:mm}' -f $f.LastWriteTime)
        Set-PlInvMinSeverity $it 'Medium' 'A code integrity (App Control for Business) policy decides which drivers and programs may load'
        Add-PlFinding $it 'PERS-EVASION'
        $it.Detail = 'Expected where your organization deploys App Control. On a PC nobody manages, such a policy is how an attacker keeps the drivers of security tools from loading.'
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
    $act = Join-Path $ci 'CiPolicies\Active'
    if (Test-PlOnDisk -Path $act -Container) {
        $sys = Get-PlCiSystemPolicyIds
        foreach ($f in @(Get-ChildItem -LiteralPath $act -Filter '*.cip' -File -Force -ErrorAction SilentlyContinue)) {
            $it = New-PlInvItem -Kind 'Defense' -Name ('App Control policy ' + $f.Name) -Path $f.FullName -Location $act
            $it.State = ('Written {0:yyyy-MM-dd HH:mm}' -f $f.LastWriteTime)
            # 1.24.0: the policies Windows itself ships (CiTool IsSystemPolicy; eight on Windows 11 26H2) are part of a
            # default Windows, so that one added by anyone else stands out (docs/REVIEW.md, 1.24.0).
            $id = ([System.IO.Path]::GetFileNameWithoutExtension($f.Name)).Trim('{', '}').ToLowerInvariant()
            if ($sys.ContainsKey($id)) {
                $it.Detail = 'An active code integrity policy that Windows itself ships (CiTool lists it as a system policy).'
                $it.NonDefault = $false
                [void](Complete-PlInvItem $it)
                $it
                continue
            }
            $it.Detail = 'An active code integrity policy. Windows and management tools write these; one you cannot account for may be keeping security tools from loading.'
            $it.NonDefault = $true
            [void](Complete-PlInvItem $it)
            $it
        }
    }
}

function Get-PlHidePhantomDlls {
    <#
    .SYNOPSIS
        Flags a DLL that Windows programs load by name although Windows does not ship it, found where they look
        first (ATT&CK T1574.001).
    #>
    foreach ($r in $script:PlPhantomDlls) {
        $dir = [Environment]::GetFolderPath('System')
        if ($r.Dir -eq 'Windows') { $dir = [Environment]::GetFolderPath('Windows') }
        $p = Join-Path $dir $r.Name
        if (-not (Test-PlOnDisk -Path $p)) { continue }
        $it = New-PlInvItem -Kind 'Phantom DLL' -Name $r.Name -Path $p -Location $dir
        Measure-PlInvItem -Item $it -Persistence
        if (@('Windows', 'Microsoft') -notcontains [string]$it.Origin) {
            Set-PlInvMinSeverity $it 'High' ('Windows does not ship this DLL here, and ' + $r.By + ' loads it')
            Add-PlFinding $it 'PERS-DLLHIJACK'
        }
        $it.Detail = ('Loaded by {0}.' -f $r.By)
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
}

function Get-PlPipeNames {
    <#
    .SYNOPSIS
        Returns the names of the pipes open now, without \\.\pipe\.
    .DESCRIPTION
        Read one by one: Windows PowerShell throws at a name with a character no file name can have (| < > "), which
        any program can give its pipe, and one such pipe left PERS-PIPES unanswered (1.34.0). What was passed over is
        said in the check.
    #>
    $names = [System.Collections.Generic.List[string]]::new()
    $odd = 0
    $e = [System.IO.Directory]::EnumerateFiles('\\.\pipe\').GetEnumerator()
    try {
        while ($odd -le 1000) {
            try {
                if (-not $e.MoveNext()) { break }
                $names.Add(([string]$e.Current).Substring(9))
            }
            catch { $odd++ }
        }
    }
    finally { $e.Dispose() }
    if ($odd -gt 1000) { Add-PlInvError -CheckIds @('PERS-PIPES') -Message 'More than 1,000 pipes with names Windows PowerShell cannot read; the rest was not looked at.' }
    elseif ($odd -gt 0) { Add-PlInvNote -CheckIds @('PERS-PIPES') -Message ('{0} pipe(s) have names Windows PowerShell cannot read and were not looked at; PowerShell 7 reads them.' -f $odd) }
    return $names.ToArray()
}

function Get-PlHidePipes {
    <#
    .SYNOPSIS
        Flags named pipes open now under the default names of attack tools (Cobalt Strike, Covenant, PoshC2 and
        others).
    .DESCRIPTION
        The names come from Sigma rules (SigmaHQ, Detection Rule License 1.1); each item names the rule and its
        authors, as that license asks.
    .PARAMETER Names
        The pipe names to look at, without \\.\pipe\; when not given, the pipes open now.
    #>
    param([string[]]$Names)
    $pr = Get-PlField (Get-PlRules) 'pipes' $null
    if ($null -eq $pr) { return }
    if ($null -eq $Names) { $Names = @(Get-PlPipeNames) }
    foreach ($n in $Names) {
        if (-not $n) { continue }
        foreach ($p in @($pr.names)) {
            if (-not (Test-PlRegex -Text $n -Pattern ([string]$p.re))) { continue }
            $rule = @($pr.rules)[[int]$p.rule]
            $it = New-PlInvItem -Kind 'Pipe' -Name $n -Location ('\\.\pipe\' + $n)
            Set-PlInvMinSeverity $it 'High' ('A named pipe of ' + $p.tool + ' is open')
            Add-PlFinding $it 'PERS-PIPES'
            $it.Detail = ('{0} opens a pipe of this name by default. Matched by the Sigma rule "{1}" ({2}) by {3}, Detection Rule License 1.1. Find the process that holds it (Sysinternals handle.exe or Process Explorer) and end it.' -f $p.tool, $rule.title, $rule.id, $rule.author)
            $it.NonDefault = $true
            [void](Complete-PlInvItem $it)
            $it
            break
        }
    }
}

# The most characters of a registry value that are searched for a script: the walk has 30 seconds for all of them.
$script:PlValueMax = 262144

function Test-PlStoredPayload {
    <#
    .SYNOPSIS
        Says what a registry value hides, or returns '' when it looks like ordinary data: a program, a program in
        base64 or hex, a script, or a large encoded block.
    .DESCRIPTION
        Returns @{ Sev; Why } or $null. A program is an MZ header with a PE header where it points; a script is
        text of 256 characters or more that the command-line rules score at 40 or more within 8,192 characters. The
        first 262,144 characters are searched (before 1.33.0 the first 8,192, so a value that began with other text
        was passed over); Get-PlHideRegistry says how many values are longer.
    .PARAMETER Data
        The data of the value, as .NET reads it.
    #>
    param($Data)
    if ($Data -is [byte[]]) {
        $b = [byte[]]$Data
        if ($b.Length -ge 512 -and $b[0] -eq 0x4D -and $b[1] -eq 0x5A) {
            $pe = [BitConverter]::ToInt32($b, 0x3C)
            if ($pe -gt 0 -and $pe + 4 -le $b.Length -and $b[$pe] -eq 0x50 -and $b[$pe + 1] -eq 0x45) { return @{ Sev = 'High'; Why = 'A program is stored in the registry' } }
        }
        return $null
    }
    $s = ''
    if ($Data -is [string[]]) { $s = (@($Data) -join "`n") } elseif ($Data -is [string]) { $s = [string]$Data } else { return $null }
    if ($s.Length -lt 256) { return $null }
    $t = $s.TrimStart()
    if ($t.Length -ge 1024 -and $t -match '^TV[o-r][A-Za-z0-9+/]{200}') { return @{ Sev = 'High'; Why = 'A program is stored in the registry in base64' } }
    if ($t.Length -ge 2048 -and $t -match '^(?:0x)?4[dD]5[aA][0-9A-Fa-f]{400}') { return @{ Sev = 'High'; Why = 'A program is stored in the registry in hexadecimal' } }
    foreach ($piece in @(Get-PlTextPieces -Text $t -Size 8192 -Max $script:PlValueMax)) {
        $w = 0
        foreach ($h in @(Get-PlArgHits -Command $piece)) { $w += [int]$h.w }
        if ($w -ge 40) { return @{ Sev = 'High'; Why = 'A script of the kind malware uses is stored in the registry' } }
    }
    # The first line of base64 is one word of 60 characters or more; a long text without punctuation is not (1.35.0).
    if ($t.Length -ge 65536 -and $t -match '^[A-Za-z0-9+/]{60}' -and $t -match '^[A-Za-z0-9+/=\s]{65536}') { return @{ Sev = 'Medium'; Why = 'A large block of base64 text is stored in the registry' } }
    return $null
}

function New-PlHiddenNameItem {
    <#
    .SYNOPSIS
        Builds the item for a registry key or value whose name regedit cannot show (PERS-REGHIDE).
    .PARAMETER What
        Key or Value.
    .PARAMETER Name
        The name, as far as this PowerShell can read it.
    .PARAMETER Parent
        The key it is in.
    .PARAMETER Severity
        High, or Medium when something else could explain it.
    .PARAMETER Why
        The reason; the usual one when not given.
    #>
    param([string]$What, [string]$Name, [string]$Parent, [string]$Severity = 'High', [string]$Why = '')
    $label = $Name
    if (-not $label) { $label = '(no name)' }
    $at = $Parent + '\' + $label
    if ($What -eq 'Value') { $at = $Parent + ' [' + $label + ']' }
    if (-not $Why) { $Why = ('The name of a registry {0} holds a control character, which regedit cannot show' -f $What.ToLowerInvariant()) }
    $it = New-PlInvItem -Kind 'Registry' -Name ($What + ' ' + $label) -Location $at
    Set-PlInvMinSeverity $it $Severity $Why
    Add-PlFinding $it 'PERS-REGHIDE'
    $it.Detail = 'What it holds cannot be read here, as Windows programs read a name only up to its first NUL. Fileless malware keeps its code or its start command this way. '
    if ($What -eq 'Key') { $it.Detail += 'RegDelNull of Microsoft Sysinternals finds and deletes such keys.' }
    else { $it.Detail += 'Regedit cannot delete the value alone; deleting the key it is in removes it with every other value there, so save those first.' }
    $it.NonDefault = $true
    [void](Complete-PlInvItem $it)
    return $it
}

function Get-PlHideRegistry {
    <#
    .SYNOPSIS
        Walks the parts of the registry where fileless malware keeps its code, and flags values that hold a
        program or a script and names that regedit cannot show (ATT&CK T1027.011, T1112).
    .DESCRIPTION
        HKCU\Software whole; HKLM\SOFTWARE without its Microsoft and Classes keys (whose size would take
        minutes); the parameters of the services; since 1.33.0 the Run keys of the computer, and HKCU\Console, where
        any binary data is flagged: Windows keeps numbers and text there [INFERENCE from the values Windows writes],
        and ValleyRAT its settings and plug-ins (https://www.malwarebytes.com/blog/scams/2026/02/huorong,
        https://research.splunk.com/endpoint/ac59298a-8d81-4c02-8c9b-ffdac993891f/).
        A name with a control character (a NUL first, as Poweliks
        did) is hidden from regedit. PowerShell 7 reads such a name whole; Windows PowerShell 5.1 reads it up to the
        NUL, so there it shows as an empty name, as a second one of a name that is there, or as one that Windows
        lists and cannot open (1.33.0). Neither can read what is behind the name. The walk stops after 30 seconds and says how far it got. A key it cannot
        open is said (1.24.2): without elevation it is noted as unread, which leaves the check unanswered, as
        elevation reads it; elevated, it is a key that administrators may not open, which the check names
        (the Windows 11 test PC has seven, BTHPORT\Parameters\Keys among them). One of the three roots that
        cannot be opened leaves the check unanswered either way, as Windows ships none like that (1.32.0).
    #>
    $cv = '\Microsoft\Windows\CurrentVersion\'
    $roots = @(
        @{ Path = 'HKCU\Console'; Skip = @(); Depth = 64; NoBinary = $true }
        foreach ($sw in @('HKLM\SOFTWARE', 'HKLM\SOFTWARE\WOW6432Node')) { foreach ($run in @('Run', 'RunOnce')) { @{ Path = ($sw + $cv + $run); Skip = @(); Depth = 1 } } }
        @{ Path = 'HKCU\Software'; Skip = @(); Depth = 64 }
        @{ Path = 'HKLM\SOFTWARE'; Skip = @('MICROSOFT', 'CLASSES', 'WOW6432NODE\MICROSOFT', 'WOW6432NODE\CLASSES'); Depth = 64 }
        @{ Path = 'HKLM\SYSTEM\CurrentControlSet\Services'; Skip = @(); Depth = 3 }
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $keys = 0
    $vals = 0
    $ctl = '[\x00-\x1F]'
    $closed = [System.Collections.Generic.List[string]]::new()
    $long = [System.Collections.Generic.List[string]]::new()
    $payloadKinds = @([Microsoft.Win32.RegistryValueKind]::String, [Microsoft.Win32.RegistryValueKind]::ExpandString, [Microsoft.Win32.RegistryValueKind]::Binary, [Microsoft.Win32.RegistryValueKind]::MultiString)
    foreach ($r in $roots) {
        # A root that denies reading is noted, and the others are walked (1.32.0): before, it ended the walk.
        try { $h = Open-PlRegKey -Path $r.Path }
        catch { Add-PlRegUnread -Path $r.Path -ErrorRecord $_; continue }
        try {
            if ($null -eq $h.Key) { continue }
            $noBinary = [bool]$r['NoBinary']
            $stack = [System.Collections.Generic.Stack[object]]::new()
            $stack.Push(@{ Rel = ''; Depth = 0 })
            while ($stack.Count -gt 0) {
                if ($sw.Elapsed.TotalSeconds -ge 30) {
                    Write-PlLog ('Registry walk stopped after 30 s, {0} keys read' -f $keys) 'Warn'
                    Add-PlInvError -CheckIds @('PERS-REGHIDE') -Message ('The registry walk stopped after 30 seconds with {0:N0} keys read; the rest was not looked at.' -f $keys)
                    return
                }
                $node = $stack.Pop()
                $k = $h.Key
                if ($node.Rel) {
                    try { $k = $h.Key.OpenSubKey([string]$node.Rel) }
                    catch {
                        $shut = $r.Path + '\' + $node.Rel
                        if ($script:Pl.IsAdmin) { $closed.Add($shut) } else { Add-PlRegUnread -Path $shut -ErrorRecord $_ }
                        continue
                    }
                    if ($null -eq $k) {
                        # Listed by the key above a moment ago. Gone since, or a name that Windows PowerShell read
                        # only up to its NUL; a link to a key that is not there looks the same.
                        $cut = $node.Rel.LastIndexOf('\', [StringComparison]::Ordinal)
                        $up = $h.Key
                        if ($cut -ge 0) { $up = $h.Key.OpenSubKey($node.Rel.Substring(0, $cut)) }
                        if ($null -eq $up) { continue }
                        $leaf = $node.Rel.Substring($cut + 1)
                        try { $there = (@($up.GetSubKeyNames()) -contains $leaf) } finally { if ($cut -ge 0) { $up.Close() } }
                        if (-not $there) { continue }
                        $above = $r.Path
                        if ($cut -ge 0) { $above += '\' + $node.Rel.Substring(0, $cut) }
                        New-PlHiddenNameItem -What 'Key' -Name $leaf -Parent $above -Severity 'Medium' -Why 'Windows lists this registry key and cannot open it by its name: the name goes on after a character that ends it, which hides the key from regedit, or the key is a link to one that is not there'
                        continue
                    }
                }
                $keys++
                if (($keys % 500) -eq 0 -and (Test-PlStopRequested)) { if ($node.Rel) { $k.Close() }; return }
                $full = $r.Path
                if ($node.Rel) { $full = $r.Path + '\' + $node.Rel }
                try {
                    $names = [string[]]@($k.GetValueNames())
                    # No key holds a name twice. Windows PowerShell 5.1 reads a name up to its first NUL, so a second one
                    # that only goes on after the NUL looks like the first (1.33.0). Not a function: a call for each of the
                    # many thousand keys costs seconds there.
                    $twice = $null
                    if ($names.Length -gt 1) {
                        $set = [System.Collections.Generic.HashSet[string]]::new($names, [StringComparer]::OrdinalIgnoreCase)
                        if ($set.Count -ne $names.Length) { $set.Clear(); $twice = $set }
                    }
                    foreach ($vn in $names) {
                        # A key can hold any number of values, so the time is looked at inside it as well (1.35.0, R-493).
                        # The key goes back on the stack, and the walk ends with its message at the start of the loop.
                        if ((++$vals % 500) -eq 0 -and $sw.Elapsed.TotalSeconds -ge 30) { $stack.Push($node); break }
                        # Before its kind is asked for (1.33.0): Windows finds no value of a name with a NUL in it, and
                        # that error ended the reading of the key.
                        if ($vn -match $ctl -or ($null -ne $twice -and -not $twice.Add($vn))) { New-PlHiddenNameItem -What 'Value' -Name $vn -Parent $full; continue }
                        try { $kind = $k.GetValueKind($vn) }
                        catch {
                            if (@($k.GetValueNames()) -contains $vn) { New-PlHiddenNameItem -What 'Value' -Name $vn -Parent $full }
                            continue
                        }
                        $why = $null
                        if ($noBinary -and $kind -eq [Microsoft.Win32.RegistryValueKind]::Binary) {
                            $why = @{ Sev = 'Medium'; Why = 'Binary data is stored among the settings of the console, where Windows keeps numbers and text; malware (ValleyRAT) keeps its settings and parts of itself there' }
                        }
                        elseif ($payloadKinds -contains $kind) {
                            # Test-PlStoredPayload finds nothing in a text under 256 characters or binary data under 512
                            # bytes, which is most of what the walk reads: those are not handed to it (1.26.0).
                            $data = $k.GetValue($vn, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                            if (($data -is [string] -and $data.Length -ge 256) -or ($data -is [byte[]] -and $data.Length -ge 512) -or $data -is [string[]]) {
                                $why = Test-PlStoredPayload -Data $data
                                if ($null -eq $why -and $data -isnot [byte[]] -and (($data -join '').Length -gt $script:PlValueMax)) { $long.Add($full + ' [' + $vn + ']') }
                            }
                        }
                        if ($null -eq $why) { continue }
                        $label = $vn
                        if (-not $label) { $label = '(Default)' }
                        $it = New-PlInvItem -Kind 'Registry' -Name $label -Location ($full + ' [' + $label + ']')
                        $it.State = [string]$kind
                        Set-PlInvMinSeverity $it $why.Sev $why.Why
                        Add-PlFinding $it 'PERS-REGHIDE'
                        $it.Detail = 'Fileless malware keeps its code in the registry and starts it with a short command elsewhere (a Run value, a task). Look for that command before you remove the value.'
                        $it.Actions = @(New-PlRemoveValueAction -Path $full -Name $vn -Type ([string]$kind) -CheckId 'PERS-REGHIDE' -Title ('Remove registry value ' + $label))
                        $it.NonDefault = $true
                        [void](Complete-PlInvItem $it)
                        $it
                    }
                    if ([int]$node.Depth -lt [int]$r.Depth -and $sw.Elapsed.TotalSeconds -lt 30) {
                        $names = [string[]]@($k.GetSubKeyNames())
                        $twice = $null
                        if ($names.Length -gt 1) {
                            $set = [System.Collections.Generic.HashSet[string]]::new($names, [StringComparer]::OrdinalIgnoreCase)
                            if ($set.Count -ne $names.Length) { $set.Clear(); $twice = $set }
                        }
                        foreach ($sn in $names) {
                            # Not walked: opening a name with a NUL opens the key above it, which would be read again.
                            if (-not $sn -or $sn -match $ctl -or ($null -ne $twice -and -not $twice.Add($sn))) { New-PlHiddenNameItem -What 'Key' -Name $sn -Parent $full; continue }
                            $rel = $sn
                            if ($node.Rel) { $rel = $node.Rel + '\' + $sn }
                            if ($r.Skip -contains $rel.ToUpperInvariant()) { continue }
                            $stack.Push(@{ Rel = $rel; Depth = ([int]$node.Depth + 1) })
                        }
                    }
                }
                catch {
                    $err = $_
                    Write-PlLog ('Registry walk, {0}: {1}' -f $full, $err.Exception.Message)
                    # A key deleted while it was read has nothing more to say; one that is still there was not read
                    # to its end (1.33.0).
                    $left = $true
                    if ($node.Rel) { try { $o = $h.Key.OpenSubKey([string]$node.Rel); $left = ($null -ne $o); if ($left) { $o.Close() } } catch { $left = $true } }
                    if ($left) { Add-PlRegUnread -Path $full -ErrorRecord $err }
                }
                finally { if ($node.Rel) { $k.Close() } }
            }
        }
        finally { Close-PlRegKey -Handle $h }
    }
    if ($long.Count -gt 0) {
        Add-PlInvNote -CheckIds @('PERS-REGHIDE') -Message ('{0} registry value(s) are longer than {1:N0} characters; only that much of each was searched for a script, for example {2}.' -f $long.Count, $script:PlValueMax, (@($long | Select-Object -First 3) -join '; '))
    }
    if ($closed.Count -gt 0) {
        $eg = @($closed | Select-Object -First 3) -join '; '
        Write-PlLog ('Registry walk: {0} key(s) administrators may not open, for example {1}' -f $closed.Count, $eg) 'Info'
        Add-PlInvNote -CheckIds @('PERS-REGHIDE') -Message ('The registry walk could not open {0} key(s) that administrators may not open, so what they hold was not looked at, for example {1}.' -f $closed.Count, $eg)
    }
}

function Get-PlProcessIdSet {
    <#
    .SYNOPSIS
        Reads the running processes one way and returns their ids, as strings, with their names.
    .PARAMETER Source
        Wmi (Win32_Process, read by the WMI service) or Process (this PowerShell's own process list).
    #>
    param([ValidateSet('Wmi', 'Process')][string]$Source)
    $m = (New-PlMap)
    if ($Source -eq 'Wmi') {
        foreach ($p in @(Get-CimInstance -ClassName Win32_Process -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop)) { $m[[string]$p.ProcessId] = [string]$p.Name }
    }
    else {
        foreach ($p in @(Get-Process -ErrorAction Stop)) { $m[[string]$p.Id] = [string]$p.ProcessName }
    }
    return $m
}

function Test-PlProcessHidden {
    <#
    .SYNOPSIS
        Reads one process again, both ways: $true when this PowerShell does not list it and WMI still does, by
        the same name.
    .DESCRIPTION
        The four reads of Get-PlHideRootkit miss a process that started after the first of them and ended
        before the last: both WMI reads list it and neither of this PowerShell's does. Read again by its id,
        such a process is gone from WMI too. This PowerShell is asked first: a process it does not find then,
        and WMI lists after, was there all along. A WMI read that fails leaves the two reads as they were.
    .PARAMETER ProcessId
        The process id, as a string.
    .PARAMETER Name
        Its name as WMI gave it in the two reads.
    #>
    param([string]$ProcessId, [string]$Name)
    $n = 0
    if (-not [int]::TryParse($ProcessId, [ref]$n)) { return $false }
    if (@(Get-Process -Id $n -ErrorAction SilentlyContinue).Count -gt 0) { return $false }
    try { $w = @(Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = {0}' -f $n) -OperationTimeoutSec $script:PlCimTimeoutSec -ErrorAction Stop) }
    catch { return $true }
    if ($w.Count -eq 0) { return $false }
    return [string]::Equals([string]$w[0].Name, $Name, [StringComparison]::OrdinalIgnoreCase)
}

function Get-PlPidOrder {
    <#
    .SYNOPSIS
        Returns process ids, given as the keys of a map, in numeric order.
    .DESCRIPTION
        Pure. The order of the keys of a hashtable is not defined and differs between Windows PowerShell 5.1 and
        PowerShell 7, so items built from them would come out in a different order on each. A key that is not a
        number sorts first.
    .PARAMETER Keys
        The keys, process ids as strings.
    #>
    param($Keys)
    return @(@($Keys) | Sort-Object -Property @{ Expression = { $n = [long]-1; [void][long]::TryParse([string]$_, [ref]$n); $n } }, @{ Expression = { [string]$_ } })
}

function Get-PlConnectionOwner {
    <#
    .SYNOPSIS
        Returns the ids of the processes that hold a TCP connection or a UDP endpoint, each with one of them as
        text ("TCP 0.0.0.0:445"), without the connections Windows is closing.
    .DESCRIPTION
        Get-PlHideRootkit reads this twice, and both reads have to leave the same states out, so they are named
        here once.
    #>
    # Finding (1.35.1, R-565; since 1.15.0): a program that closed its connection and ended was reported as a hidden
    # process, High, until the other side had closed too or Windows gave up waiting. closesocket returns at once and
    # Windows closes the connection in the background, also when the program is gone; it keeps the id of the program.
    # Source: closesocket, and Graceful Shutdown, Linger Options, and Socket Closure
    #   [https://learn.microsoft.com/en-us/windows/win32/api/winsock/nf-winsock-closesocket ;
    #   https://learn.microsoft.com/en-us/windows/win32/winsock/graceful-shutdown-linger-options-and-socket-closure-2].
    #   No page says what becomes of the process id, so each state was made on Windows 11 build 26300, on 127.0.0.1,
    #   by a program that then ended: FinWait1, FinWait2, Closing and LastAck stayed with the id of the ended program,
    #   FinWait2 for about two minutes. A TimeWait connection has the process id 0 there.
    # Decision: these states are left out, and DeleteTCB, a connection being deleted, with them [INFERENCE: its
    #   description in MIB_TCPROW_OWNER_PID; it could not be made]. CloseWait stays in: there the other side has closed
    #   and Windows waits for this program, and when the program ended the connection was gone within a second. So were
    #   Established, Listen, SynSent and UDP.
    # Not covered: a process that is hidden and holds nothing but closing connections; and a socket that a child process
    #   inherited stays open, in any state, with the id of the ended parent, so it is still reported. Seen on the same PC;
    #   Windows does not say who holds such a socket.
    $closing = @('FinWait1', 'FinWait2', 'Closing', 'LastAck', 'TimeWait', 'DeleteTCB')
    $m = (New-PlMap)
    foreach ($c in @(Get-NetTCPConnection -ErrorAction Stop)) { if ($closing -notcontains [string]$c.State) { $m[[string]$c.OwningProcess] = ('TCP {0}:{1}' -f $c.LocalAddress, $c.LocalPort) } }
    foreach ($c in @(Get-NetUDPEndpoint -ErrorAction Stop)) { $m[[string]$c.OwningProcess] = ('UDP {0}:{1}' -f $c.LocalAddress, $c.LocalPort) }
    return $m
}

function Get-PlHideRootkit {
    <#
    .SYNOPSIS
        Looks for the signs a rootkit leaves: the configuration key of r77, processes that one process list
        shows and another does not, network connections of processes no list shows, and a kernel started with
        its signature checks off (ATT&CK T1014, T1553.006).
    .DESCRIPTION
        A user-mode rootkit hides its processes by changing what the programs it has entered see; the WMI
        service and this PowerShell read the list each in its own process, so a process that one sees twice and
        the other misses twice was hidden from one of them. Reading each list twice keeps a process that starts
        or ends in between from counting; one that starts after the first read and ends before the last is read
        again by its id (Test-PlProcessHidden).
    #>
    $cfg = 'HKLM\SOFTWARE\$77config'
    if (Test-PlRegKey -Path $cfg) {
        $listed = @(Get-PlRegSubKeyNames -Path 'HKLM\SOFTWARE') -contains '$77config'
        $it = New-PlInvItem -Kind 'Rootkit' -Name 'r77 rootkit configuration' -Location $cfg
        Set-PlInvMinSeverity $it 'Critical' 'The configuration key of the r77 rootkit exists'
        Add-PlFinding $it 'PERS-ROOTKIT'
        $it.Detail = 'r77 hides every file, process, service and registry key whose name starts with $77 from the programs it has entered.'
        if (-not $listed) { $it.Detail += ' Here the key opens by its name but is missing from the list of HKLM\SOFTWARE: the rootkit is active.' }
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
    $g1 = Get-PlProcessIdSet -Source 'Process'
    $w1 = Get-PlProcessIdSet -Source 'Wmi'
    $w2 = Get-PlProcessIdSet -Source 'Wmi'
    $g2 = Get-PlProcessIdSet -Source 'Process'
    foreach ($procId in @(Get-PlPidOrder $w1.Keys)) {
        if (@('0', '4') -contains $procId) { continue }
        if (-not $w2.ContainsKey($procId) -or $w1[$procId] -ne $w2[$procId] -or $g1.ContainsKey($procId) -or $g2.ContainsKey($procId)) { continue }
        if (-not (Test-PlProcessHidden -ProcessId $procId -Name $w1[$procId])) { continue }
        $it = New-PlInvItem -Kind 'Rootkit' -Name ('{0} (PID {1})' -f $w1[$procId], $procId) -Location ('PID ' + $procId)
        Set-PlInvMinSeverity $it 'High' 'WMI lists this process and this PowerShell does not: it is hidden from programs a rootkit has entered'
        Add-PlFinding $it 'PERS-ROOTKIT'
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
    foreach ($procId in @(Get-PlPidOrder $g1.Keys)) {
        if (@('0', '4') -contains $procId) { continue }
        if (-not $g2.ContainsKey($procId) -or $g1[$procId] -ne $g2[$procId] -or $w1.ContainsKey($procId) -or $w2.ContainsKey($procId)) { continue }
        $it = New-PlInvItem -Kind 'Rootkit' -Name ('{0} (PID {1})' -f $g1[$procId], $procId) -Location ('PID ' + $procId)
        Set-PlInvMinSeverity $it 'High' 'This PowerShell lists this process and WMI does not: it is hidden from the WMI service'
        Add-PlFinding $it 'PERS-ROOTKIT'
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
    # Before the network, whose failure ends this part (1.34.0).
    $opts = ' ' + ([string](Get-PlRegValue -Path 'HKLM\SYSTEM\CurrentControlSet\Control' -Name 'SystemStartOptions' -Default '')).ToUpperInvariant() + ' '
    foreach ($o in @(
            @{ Re = '\sTESTSIGNING\s'; Sev = 'High'; Why = 'Windows was started in test-signing mode: drivers signed with any certificate load' }
            @{ Re = '\s(?:DISABLE_INTEGRITY_CHECKS|NOINTEGRITYCHECKS)\s'; Sev = 'High'; Why = 'Windows was started with the signature checks of drivers off' }
            @{ Re = '\sDEBUG(?:PORT=\S+)?\s'; Sev = 'Medium'; Why = 'Windows was started with kernel debugging on, which lets a debugger change the kernel' })) {
        if ($opts -notmatch $o.Re) { continue }
        $it = New-PlInvItem -Kind 'Rootkit' -Name ('Start options:' + $opts.TrimEnd()) -Location 'HKLM\SYSTEM\CurrentControlSet\Control [SystemStartOptions]'
        Set-PlInvMinSeverity $it $o.Sev $o.Why
        Add-PlFinding $it 'PERS-ROOTKIT'
        $it.Detail = 'These are the options the running Windows started with, whatever the boot configuration says now (PLAT-BCD reads that). They hold until the next restart.'
        $it.NonDefault = $true
        [void](Complete-PlInvItem $it)
        $it
    }
    $owners = Get-PlConnectionOwner
    $odd = @(Get-PlPidOrder $owners.Keys | Where-Object { @('0', '4') -notcontains $_ -and -not ($w1.ContainsKey($_) -or $w2.ContainsKey($_) -or $g1.ContainsKey($_) -or $g2.ContainsKey($_)) })
    if ($odd.Count -gt 0) {
        $g3 = Get-PlProcessIdSet -Source 'Process'
        $w3 = Get-PlProcessIdSet -Source 'Wmi'
        $again = Get-PlConnectionOwner
        foreach ($procId in $odd) {
            if (-not $again.ContainsKey($procId) -or $g3.ContainsKey($procId) -or $w3.ContainsKey($procId)) { continue }
            $it = New-PlInvItem -Kind 'Rootkit' -Name ('Network connection of PID {0}' -f $procId) -Location $owners[$procId]
            Set-PlInvMinSeverity $it 'High' 'A network connection belongs to a process that no process list shows'
            Add-PlFinding $it 'PERS-ROOTKIT'
            $it.Detail = ('{0} is held by process {1}, which neither WMI nor this PowerShell lists, read twice each.' -f $owners[$procId], $procId)
            $it.NonDefault = $true
            [void](Complete-PlInvItem $it)
            $it
        }
    }
}

function Get-PlPeHashes {
    <#
    .SYNOPSIS
        Returns the SHA-256 of a file and, for a PE file, its Authenticode SHA-256, both as lower-case hex.
    .DESCRIPTION
        The Authenticode hash leaves out what signing changes (the checksum, the entry of the certificate table
        and the certificates), so a file signed again keeps it. It is the hash AppLocker computes for a file.
        A file larger than 256 MB is not read.
    .PARAMETER Path
        The file.
    #>
    param([string]$Path)
    $out = @{ Sha256 = ''; Auth = '' }
    $len = [System.IO.FileInfo]::new($Path).Length
    if ($len -gt 268435456) { return $out }
    $b = [System.IO.File]::ReadAllBytes($Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $out.Sha256 = ([BitConverter]::ToString($sha.ComputeHash($b))).Replace('-', '').ToLowerInvariant()
        if ($b.Length -lt 0x40 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { return $out }
        $pe = [BitConverter]::ToInt32($b, 0x3C)
        if ($pe -lt 0 -or $pe + 24 -gt $b.Length -or [BitConverter]::ToUInt32($b, $pe) -ne 0x4550) { return $out }
        $opt = $pe + 24
        $magic = [BitConverter]::ToUInt16($b, $opt)
        if ($magic -eq 0x10B) { $dd = $opt + 96 } elseif ($magic -eq 0x20B) { $dd = $opt + 112 } else { return $out }
        $ck = $opt + 64
        $sec = $dd + 32
        if ($sec + 8 -gt $b.Length) { return $out }
        $certOff = [long]0; $certLen = [long]0
        if ([BitConverter]::ToUInt32($b, $dd - 4) -gt 4) { $certOff = [long][BitConverter]::ToUInt32($b, $sec); $certLen = [long][BitConverter]::ToUInt32($b, $sec + 4) }
        $end = [long]$b.Length
        if ($certOff -gt $sec + 8 -and $certLen -gt 0 -and $certOff -lt $b.Length) { $end = $certOff }
        $sha.Initialize()
        [void]$sha.TransformBlock($b, 0, $ck, $null, 0)
        [void]$sha.TransformBlock($b, $ck + 4, $sec - ($ck + 4), $null, 0)
        [void]$sha.TransformBlock($b, $sec + 8, [int]($end - ($sec + 8)), $null, 0)
        if ($end -eq $certOff -and $certOff + $certLen -lt $b.Length) { [void]$sha.TransformBlock($b, [int]($certOff + $certLen), [int]($b.Length - ($certOff + $certLen)), $null, 0) }
        [void]$sha.TransformFinalBlock((New-Object byte[] 0), 0, 0)
        $out.Auth = ([BitConverter]::ToString($sha.Hash)).Replace('-', '').ToLowerInvariant()
        return $out
    }
    finally { $sha.Dispose() }
}

function Get-PlVulnDriverIndex {
    <#
    .SYNOPSIS
        Unpacks the list of known vulnerable and malicious drivers (LOLDrivers) once per session.
    .DESCRIPTION
        Returns @{ Map (the first 16 hex digits of a SHA-256 or Authenticode SHA-256 to the index of its driver);
        Names; Cats; Ids; Retrieved }, or $null when the rules carry no list.
    #>
    if ($null -ne $script:PlVulnDriverIndex) { return $script:PlVulnDriverIndex }
    $vd = Get-PlField (Get-PlRules) 'vulnDrivers' $null
    if ($null -eq $vd) { return $null }
    $bytes = [Convert]::FromBase64String([string]$vd.data)
    $map = (New-PlMap)
    for ($i = 0; $i + 10 -le $bytes.Length; $i += 10) {
        $map[([BitConverter]::ToString($bytes, $i, 8)).Replace('-', '').ToLowerInvariant()] = (([int]$bytes[$i + 8] -shl 8) -bor [int]$bytes[$i + 9])
    }
    $script:PlVulnDriverIndex = @{ Map = $map; Names = @($vd.names); Cats = [string]$vd.cats; Ids = @($vd.ids); Retrieved = [string]$vd.retrieved }
    return $script:PlVulnDriverIndex
}

function Find-PlVulnDriver {
    <#
    .SYNOPSIS
        Looks a driver file up in the LOLDrivers list by its SHA-256 and its Authenticode SHA-256.
    .DESCRIPTION
        Returns @{ Name; Malicious; Id; By; Sha256 } for a listed driver, or $null.
    .PARAMETER Path
        The driver file.
    #>
    param([string]$Path)
    $ix = Get-PlVulnDriverIndex
    if ($null -eq $ix -or -not $Path -or -not (Test-PlOnDisk -Path $Path)) { return $null }
    try { $h = Get-PlPeHashes -Path $Path } catch { return $null }
    foreach ($pair in @(@($h.Sha256, 'file hash (SHA-256)'), @($h.Auth, 'Authenticode hash'))) {
        $hex = [string]$pair[0]
        if ($hex.Length -lt 16) { continue }
        $k = $hex.Substring(0, 16)
        if (-not $ix.Map.ContainsKey($k)) { continue }
        $i = [int]$ix.Map[$k]
        return @{ Name = [string]$ix.Names[$i]; Malicious = ($ix.Cats[$i] -eq 'm'); Id = [string]$ix.Ids[$i]; By = [string]$pair[1]; Sha256 = $h.Sha256; Retrieved = $ix.Retrieved }
    }
    return $null
}

function Test-PlOneEditAway {
    <#
    .SYNOPSIS
        Returns $true when two names differ by exactly one letter added, left out or changed, or by two
        neighbouring letters swapped (scvhost.exe for svchost.exe). Letters are compared one by one, as they are.
    .PARAMETER A
        The first name, in lower case.
    .PARAMETER B
        The second name, in lower case.
    #>
    param([string]$A, [string]$B)
    $o = [StringComparison]::Ordinal
    if ([string]::Equals($A, $B, $o) -or [Math]::Abs($A.Length - $B.Length) -gt 1) { return $false }
    $i = 0
    while ($i -lt $A.Length -and $i -lt $B.Length -and [int]$A[$i] -eq [int]$B[$i]) { $i++ }
    if ($A.Length -eq $B.Length) {
        if ([string]::Equals($A.Substring($i + 1), $B.Substring($i + 1), $o)) { return $true }
        return ($i + 1 -lt $A.Length -and [int]$A[$i] -eq [int]$B[$i + 1] -and [int]$A[$i + 1] -eq [int]$B[$i] -and [string]::Equals($A.Substring($i + 2), $B.Substring($i + 2), $o))
    }
    if ($A.Length -gt $B.Length) { return [string]::Equals($A.Substring($i + 1), $B.Substring($i), $o) }
    return [string]::Equals($A.Substring($i), $B.Substring($i + 1), $o)
}

function Test-PlMasquerade {
    <#
    .SYNOPSIS
        Flags a process that takes the name of a Windows program and runs from another folder, that has a name
        one letter away from one and is not signed by Microsoft, or that a different parent started than the one
        Windows gives it (ATT&CK T1036.005).
    .PARAMETER Item
        The inventory item of the process, already scored.
    .PARAMETER Row
        Its Win32_Process row.
    .PARAMETER Parent
        The Win32_Process row of its parent, or $null when the parent has ended.
    #>
    param($Item, $Row, $Parent)
    $name = ([string]$Row.Name).ToLowerInvariant()
    $path = [string]$Row.ExecutablePath
    $win = [Environment]::GetFolderPath('Windows')
    if ($script:PlSystemProcessDirs.ContainsKey($name)) {
        if ($path) {
            $dir = (Split-Path -Parent $path).TrimEnd('\')
            $ok = $false
            foreach ($d in $script:PlSystemProcessDirs[$name]) {
                $want = $win
                if ($d -ne 'Windows') { $want = Join-Path $win $d }
                if ([string]::Equals($dir, $want, [StringComparison]::OrdinalIgnoreCase)) { $ok = $true }
            }
            if (-not $ok) {
                Set-PlInvMinSeverity $Item 'High' ('A process named like the Windows program ' + $name + ' runs from ' + $dir)
                Add-PlFinding $Item 'PERS-MASQUERADE'
            }
        }
        $want = [string]$script:PlSystemProcessParents[$name]
        if ($want -and $null -ne $Parent -and -not [string]::Equals([string]$Parent.Name, $want, [StringComparison]::OrdinalIgnoreCase)) {
            $older = $true
            if ($null -ne $Parent.CreationDate -and $null -ne $Row.CreationDate) { $older = ([datetime]$Parent.CreationDate -le [datetime]$Row.CreationDate) }
            if ($older) {
                Set-PlInvMinSeverity $Item 'High' ('{0} was started by {1}; Windows starts it from {2}' -f $name, $Parent.Name, $want)
                Add-PlFinding $Item 'PERS-MASQUERADE'
            }
        }
        return
    }
    if (-not $path -or @('Windows', 'Microsoft') -contains [string]$Item.Origin) { return }
    foreach ($k in @($script:PlSystemProcessDirs.Keys)) {
        if (([string]$k).Length -lt 9) { continue }
        if (Test-PlOneEditAway -A $name -B ([string]$k)) {
            # A program with a valid signature in Program Files, where only an administrator can put it, may just have
            # such a name (service.exe): worth a look, not an alarm.
            $sev = 'High'
            if ([string]$Item.Origin -eq 'ThirdParty') {
                # The folders of this PC: anyone can make a "Program Files" on another drive.
                foreach ($pf in @([Environment]::GetFolderPath('ProgramFiles'), [Environment]::GetFolderPath('ProgramFilesX86'))) {
                    if ($pf -and $path.StartsWith($pf.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { $sev = 'Medium' }
                }
            }
            Set-PlInvMinSeverity $Item $sev ('The name is one letter away from the Windows program ' + $k + ', and Microsoft did not sign it')
            Add-PlFinding $Item 'PERS-MASQUERADE'
            return
        }
    }
}

function Get-PlLogClearedItems {
    <#
    .SYNOPSIS
        Lists the times an event log was cleared: event 1102 in the Security log and event 104 in the System log
        (ATT&CK T1685.005).
    .DESCRIPTION
        Read with an XPath query on the event id and the Event Log provider, so the language of Windows does not
        matter; the account comes from the event's XML. The newest 20 of each. The Security log needs an
        elevated Palisade and is skipped without one.
    #>
    $now = Get-Date
    foreach ($q in @(@{ Log = 'Security'; Id = 1102 }, @{ Log = 'System'; Id = 104 })) {
        if ($q.Log -eq 'Security' -and -not $script:Pl.IsAdmin) { continue }
        $xp = ("*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID={0})]]" -f $q.Id)
        $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($q.Log, [System.Diagnostics.Eventing.Reader.PathType]::LogName, $xp)
        $query.ReverseDirection = $true
        $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
        try {
            $n = 0
            while ($n -lt 20) {
                $ev = $reader.ReadEvent()
                if ($null -eq $ev) { break }
                $n++
                try {
                    $x = [xml]$ev.ToXml()
                    $ud = $x.Event.UserData.FirstChild
                    $user = ''
                    $chan = $q.Log
                    if ($null -ne $ud) {
                        $user = ('{0}\{1}' -f $ud.SubjectDomainName, $ud.SubjectUserName).Trim('\')
                        if ($ud.Channel) { $chan = [string]$ud.Channel }
                    }
                    $when = $ev.TimeCreated
                    $it = New-PlInvItem -Kind 'Log cleared' -Name ('{0} log cleared' -f $chan) -Location ('{0} log, event {1}' -f $q.Log, $q.Id)
                    $it.State = ('{0:yyyy-MM-dd HH:mm}' -f $when)
                    $it.User = $user
                    if ($null -ne $when -and ($now - [datetime]$when).TotalDays -le 30) { Set-PlInvMinSeverity $it 'High' 'An event log was cleared in the last 30 days' }
                    else { Set-PlInvMinSeverity $it 'Medium' 'An event log was cleared' }
                    Add-PlFinding $it 'LOG-CLEARED'
                    $it.Detail = 'Clearing a log removes the record of what happened before. If neither you nor your administrators cleared it, look at what happened around that time in the other logs.'
                    $it.Origin = 'Windows'
                    $it.NonDefault = $true
                    [void](Complete-PlInvItem $it)
                    $it
                }
                finally { $ev.Dispose() }
            }
        }
        finally { $reader.Dispose() }
    }
}
