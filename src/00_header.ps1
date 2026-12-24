<#
.SYNOPSIS
    Palisade - Windows 10/11 security posture scanner, hardening console and change journal.

.DESCRIPTION
    Palisade scans a Windows 10/11 workstation against 664 checks: 326 curated checks (Defender,
    ASR, firewall, network protocols, remote access, credential protection, UAC, script execution,
    logging, platform integrity, data protection, service integrity, opt-in lockdown switches)
    and 338 generated from the Microsoft Security Baseline. It also inventories what is running
    and persisting (processes, services, drivers, scheduled tasks, autostart locations, WMI
    subscriptions, listeners, software, accounts, shares, firewall rules, root certificates, policy
    values, event logs, the audit policy, and the places where programs, data and accounts hide: BITS
    jobs, PowerShell profiles, shortcuts, browser extensions, port forwarding, hidden accounts, SSH
    keys, alternate data streams, Office, early boot, phantom DLLs, named pipes, the registry and the
    signs of a rootkit). Every installed driver is looked up in the LOLDrivers list of vulnerable
    and malicious drivers. Every item is classified as Windows
    default, Microsoft, third-party, unsigned or suspicious.

    Every check says what it does and which side effects people may notice once it is applied,
    and whether that was verified against Microsoft documentation or inferred. The text appears in
    the detail pane, as a tooltip on each row, and in the review dialog before anything changes.

    Every change goes through: plan -> before/after preview -> apply -> verify (re-read) ->
    append to a hash-chained JSONL change journal. Journal files can be used to roll back
    (restore BEFORE values) or replay (apply AFTER values) on this or another machine.

    The inventory also reads the places where Windows starts a program or loads a DLL by itself, by
    the autostart categories of Sysinternals Autoruns (logon, Explorer, boot execute, image hijacks,
    known DLLs, Winlogon, services, Winsock, print, LSA, codecs, Office), and lists what is there beyond
    the content of a default Windows. It reads scheduled tasks hidden from Task Scheduler, Store apps
    with how each was signed, and installed software that no longer gets security updates.

    In the window, settings are changed from their lists: every row of the Security settings, Quick
    hardening and Top findings lists has a Hardened tick box. A click ticks or unticks it and writes
    nothing; a bar at the bottom counts the ticks, and Review and apply shows every ticked change in one
    review. After Apply the rows are read again in place. A box that cannot be clicked says why when the
    pointer is on it. A double-click, Enter or Alt+Enter on a row of any list opens its details window:
    what it is, its current state, and every way to change it, each with the value it would write or the
    reason it is not available now; a right-click offers the same as a menu. A row Palisade only reads says
    where it is changed and opens that Windows page, and every command that shows items elsewhere in the
    window selects them there.

    The window comes in nine themes, three light (Light, Sand, Ocean) and six dark (Graphite, Midnight,
    Forest, and the playful Cyberpunk, Starship and Phosphor), and takes Light or Graphite after the Windows
    app mode (-Theme or the list in the window chooses another). A Windows contrast theme is followed with the system colours.

    Every kind of listed item has a way to change it from Palisade: a running process can be ended, a WMI
    event subscription removed, a folder unshared, and a file taken out of a Startup folder into a
    quarantine folder (and put back). The first three cannot be undone from the journal; the journal
    entry keeps what was there. A check for a setting that only newer Windows releases have is shown as
    not applicable on an older release, with the release it needs.

    Profiles are JSON files (format palisade.profile/1) that pick catalog checks and a mode for each.
    Nine are built in (Essential, Strict, Microsoft Security Baseline, Home PC, Gaming PC, Developer
    workstation, Small office, Travel laptop, High security); *.json files in the profiles folder next
    to the script and in the data folder's Profiles folder are loaded too.

    Modes (everything the window does has a command-line form; see README "Command line"):
      (default)       WPF GUI. Relaunches as STA / 64-bit / elevated when needed.
      -NoGui          Headless scan (alias -Scan); writes JSON, CSV and HTML reports. Never changes settings.
      -Profile, -Check, -Toggle, -ToggleOff, -InventoryAction, -Restore, -Replay
                      Plan changes and print the preview. Nothing changes without -Apply, which asks for
                      confirmation (-Confirm:$false skips it, -WhatIf only previews).
                      -Snapshot, -SaveProfile and -ExportJournal write no file with -WhatIf.
      -ListProfiles, -ListToggles, -ListInventory, -Journal, -ExportJournal, -SaveProfile
                      List or save without changing settings.
      -ListChecks     Exports the check catalog (works on any OS with PowerShell).
      -About          Says what this copy is: version, build, the file and its SHA-256, PowerShell, Windows
                      and where the data is kept. Reads only; the About button of the window shows the same.

    Exit codes: 0 done (or preview only, or nothing to apply, or -Apply -WhatIf), 1 usage or input
    error, a parameter without its value and an -OutputPath that cannot be written included, 2 a change failed, did not take effect, was skipped or could not be written to the journal,
    3 -Apply without administrator rights (also when nothing would change), 4 a scan with -FailOn found a
    failed check of that severity or above. The window sets none.

.PARAMETER NoGui
    Run a headless scan and write reports to -OutputPath (HTML, CSV and JSON unless -ReportFormat names
    others). Alias: -Scan. With -Check, scan only those checks; with -ReportSection, only the parts named.

.PARAMETER OutputPath
    Where to write. A folder for -NoGui (the reports) and -CompareTo (the comparison); both use the
    Reports folder of the data folder when it is not given. A file for -ListChecks (the catalog),
    -ListInventory (the actions, as CSV) and a change that is previewed or applied (the plan, as CSV).

.PARAMETER ListChecks
    Export the check catalog. Use -Format to pick Markdown (default), Csv or Json.

.PARAMETER Format
    Catalog export format for -ListChecks.

.PARAMETER SkipInventory
    Headless mode: skip the running/persistence inventory (faster).

.PARAMETER ReportFormat
    Headless mode: the formats of the report, one or more of Html, Markdown, Text, Csv and Json, separated by
    commas (Html, Csv and Json when not given). Csv also writes the inventory and the audit policy to files
    of their own.

.PARAMETER FailOn
    Headless mode: end with exit code 4 when a check of this severity or above fails, and write a last line
    that says how many did and which: Critical, High, Medium, Low or Any (every failed check). For a tool that
    acts on the exit code, such as an Intune remediation, whose detection script would end with 4 when
    Palisade does. Without it a scan ends with 0, whatever it found.

.PARAMETER ReportSection
    Headless mode: write a report of these parts only, and scan only what they need. A part is a check
    category by id or name (CRED, FW, "Credential protection"), a part of the inventory (Processes,
    Services, Drivers, Tasks, Autoruns, Persistence, Policies, Network, Software, StoreApps, EventLogs,
    Hiding, AuditPolicy), Checks (every category), Inventory (every part of it) or All, the full report and the
    default. Several are separated by commas. A check that reads the inventory brings the parts of the
    inventory it reads into the scan, and the score is that of the checks in the report.

.PARAMETER NoElevate
    GUI mode: do not offer to relaunch elevated.

.PARAMETER Theme
    GUI mode: the look of the window. Auto (the default) follows Windows: Graphite when the Windows app mode
    is dark, Light when it is light or not set, and the system colours with the Windows controls when a
    Windows contrast theme is on. Light, Sand and Ocean (light) and Graphite, Midnight, Forest, Cyberpunk,
    Starship and Phosphor (dark) ask for that theme whatever Windows says; Classic is the look of version 1.7
    with the Windows controls. The window can switch between the nine while it is open; that choice lasts until Palisade closes.

.PARAMETER Snapshot
    Save a reference snapshot (every setting Palisade can read) to this JSON file and exit. Run it on a
    freshly installed Windows of the same build and edition to get an exact "Windows default" reference.
    The snapshot also holds the content of every startup and load location, and the program and signer
    behind every service, driver, scheduled task, WMI subscription and Startup folder file.

.PARAMETER CompareTo
    Compare this computer with a reference snapshot and write the differences (CSV and HTML) to
    -OutputPath (or the Reports folder), then exit. Against the snapshot of a clean installation, the
    rows of the areas StartupKey and StartupItem are what was added to, removed from or changed in the
    places that start code.

.PARAMETER Profile
    Plan a profile: a built-in or listed profile name or id (see -ListProfiles), or the path of a .json
    profile file. Prints the preview; add -Apply to make the changes.

.PARAMETER Check
    Check ids. With -Mode: plan those checks (Harden selected / Revert to defaults in the window). With
    -NoGui: scan only those checks. With -SaveProfile: the checks to save.

.PARAMETER Mode
    Recommended (default), Default (the Windows default) or Off, for -Check and -SaveProfile.

.PARAMETER Toggle
    Plan a quick toggle switched on, by its label (see -ListToggles).

.PARAMETER ToggleOff
    Plan a quick toggle switched off, by its label: its off value where it has one, otherwise the Windows
    default. Where Windows passes the check by default, the check still passes afterwards.

.PARAMETER InventoryAction
    Plan Running & persistence actions as 'key=action' (keys and actions from -ListInventory). The
    action may be left out when the item has only one. A key is accepted the way lists show it, with
    hidden characters written out (<U+202E>), as long as it names one item only. A disabled service or
    task lists an enabling action ('Enable service (Manual start)', 'Enable task'); it is planned with
    the note LOWERS PROTECTION and counted in the confirmation. A Store app lists 'Remove app', which
    removes it for every user and cannot be undone from the journal. Three more actions cannot be
    undone either: 'End process' (the key holds the process id and the start time, so it is only good
    for the process that was listed), 'Remove WMI subscription' and 'Stop sharing'; the journal entry
    keeps what was removed. 'Move to quarantine' takes a file out of a Startup folder into the
    Quarantine folder of Palisade's data folder, and -Restore puts it back.

.PARAMETER Restore
    Plan a restore of journal entries to their BEFORE values (select them with -Batch). Rows from this
    computer's own journal start ticked, including the ones that lower protection (undoing hardening does);
    they are marked LOWERS PROTECTION and counted in the confirmation. Rows from a change file
    (-JournalPath), from another computer or from an untrusted line that would lower protection start
    unticked; name them in -Include.

.PARAMETER Replay
    Plan a replay of journal entries' AFTER values, here or on another PC (select them with -Batch). Rows
    start ticked or unticked by the same rule as for -Restore.

.PARAMETER Batch
    Journal batch ids or entry ids (a unique prefix of 8 or more characters is enough), 'last' for the
    newest batch (default for -Restore and -Replay), or 'all' (default for -ExportJournal).

.PARAMETER JournalPath
    A change file (.jsonl) to use instead of this PC's journal, for -Journal, -ExportJournal, -Restore
    and -Replay.

.PARAMETER AllowUntrusted
    Let journal entries that fail the allowlist, integrity or owner check be applied: they still start
    unticked, and only -Include with their check id or key ticks them. Like "Allow entries that fail the
    allowlist or integrity check" in the window. Without it such entries cannot be ticked.

.PARAMETER Include
    Tick plan items: check ids or plan keys tick those items, like ticking them in the review (also the
    ones that start unticked for safety: already configured, lockout risk, a change file that lowers
    protection, unreadable). '*' ticks what Select all ticks, which leaves those alone. Items the plan
    ruled out ([-] in the preview, such as a redacted value) cannot be ticked; they are reported.

.PARAMETER Exclude
    Untick plan items: check ids, plan keys or '*' for all. -Include and -Exclude are applied from the
    general to the specific: -Exclude * first, then -Include *, then the names in -Include, then the names
    in -Exclude. A named exclude always wins, and '-Exclude * -Include A,B' selects exactly A and B.

.PARAMETER Apply
    Make the planned changes after the preview. Needs an elevated session; asks for confirmation.

.PARAMETER RestorePoint
    With -Apply: create a System Restore point first.

.PARAMETER ListProfiles
    List the profiles (built-in and files) with their sources, check counts and any errors.

.PARAMETER ListToggles
    List the quick toggle labels for -Toggle and -ToggleOff.

.PARAMETER ListInventory
    Collect the Running & persistence inventory and list every item that has actions, with the
    'key=action' strings -InventoryAction accepts. -OutputPath saves the list as CSV.

.PARAMETER Journal
    List the change journal's batches (or those of -JournalPath) with integrity status.

.PARAMETER ExportJournal
    Write the journal entries selected with -Batch (default all) to a new change file, with HTML and CSV
    reports next to it.

.PARAMETER SaveProfile
    Save the checks given with -Check (in -Mode) as a profile file at this path.

.PARAMETER ProfileName
    Name for -SaveProfile (default: the file name).

.PARAMETER ProfileDescription
    Description for -SaveProfile.

.PARAMETER About
    Print what this copy of Palisade is and where it runs, as one object: version, build (commented source
    or production), the script file and its SHA-256, the PowerShell version, the Windows release and
    build, whether the session is elevated, how many checks, quick toggles and profiles are inside, and
    the data folder, journal and today's log (named even before they exist). Nothing is created or changed,
    and it works on any OS with PowerShell.
    Every other parameter given with it is ignored. Compare Sha256 with the hash published with a release
    to know the file is the one that was released.

.PARAMETER EngineOnly
    Internal: load engine functions only (used by background runspaces and Pester tests).

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -NoGui -OutputPath C:\Reports

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -Snapshot C:\Ref\win11-25h2-pro-clean.json

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -CompareTo C:\Ref\win11-25h2-pro-clean.json -OutputPath C:\Reports

.EXAMPLE
    pwsh -NoProfile -File ./Palisade.ps1 -ListChecks -Format Markdown -OutputPath ./Palisade-RiskCatalog.md

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -Profile home
    Preview the Home PC profile: every change with its before and after values and side effects.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -Profile .\profiles\travel.json -Apply -RestorePoint
    Apply a profile file after a restore point, asking for confirmation first.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& .\Palisade.ps1 -Restore -Batch last -Apply -Confirm:$false; exit $LASTEXITCODE"
    Put back the values the most recent batch of changes replaced, without a prompt, from cmd.exe, a task or a
    management tool. Windows PowerShell 5.1 cannot take -Confirm:$false after -File; -Command can, and
    "exit $LASTEXITCODE" keeps Palisade's exit code. In a PowerShell window, run
    .\Palisade.ps1 -Restore -Batch last -Apply -Confirm:$false instead.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -NoGui -ReportSection CRED,ACCT,AuditPolicy -ReportFormat Html,Markdown -OutputPath C:\Reports
    Scan the credential protection and account checks and read the audit policy, and write an audit report of
    those parts as HTML and Markdown.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -About
    Show the version, the build, the SHA-256 of the file and where the journal and the reports are kept.

.NOTES
    Version : 1.35.1
    Copyright (c) 2026 TRUValue Information Security
    License : MIT License
    Website : https://truv.is
    Contact : truvis.thornton@truv.is
    Feedback: send all bugs, feedback, comments and questions to truvis.thornton@truv.is
    GitHub  : https://github.com/Truvis/AIP-Palisade
    Builds  : Palisade.Source.ps1 is the commented build (every function documented). Palisade.ps1 is
              the production build: the same code with comments and blank lines removed, checked
              syntax node by syntax node at build time. Nothing is encoded in either.
    Requires: Windows PowerShell 5.1 or PowerShell 7.x on Windows 10/11 (x64/ARM64).
    Data    : %ProgramData%\Palisade (admin-only ACL): changes.jsonl, Reports, Logs, Temp.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', PositionalBinding = $false)]
param(
    [Alias('Scan')]
    [switch]$NoGui,
    [string]$OutputPath,
    [switch]$ListChecks,
    [ValidateSet('Markdown', 'Csv', 'Json')]
    [string]$Format = 'Markdown',
    [switch]$SkipInventory,
    [switch]$NoElevate,
    [ValidateSet('Auto', 'Light', 'Graphite', 'Sand', 'Ocean', 'Midnight', 'Forest', 'Cyberpunk', 'Starship', 'Phosphor', 'Classic')]
    [string]$Theme = 'Auto',
    [string]$Snapshot,
    [string]$CompareTo,
    [string]$Profile,
    [string[]]$Check,
    [ValidateSet('Recommended', 'Default', 'Off')]
    [string]$Mode = 'Recommended',
    [string]$Toggle,
    [string]$ToggleOff,
    [string[]]$InventoryAction,
    [switch]$Restore,
    [switch]$Replay,
    [string[]]$Batch,
    [string]$JournalPath,
    [switch]$AllowUntrusted,
    [string[]]$Include,
    [string[]]$Exclude,
    [switch]$Apply,
    [switch]$RestorePoint,
    [switch]$ListProfiles,
    [switch]$ListToggles,
    [switch]$ListInventory,
    [switch]$Journal,
    [string]$ExportJournal,
    [string]$SaveProfile,
    [string]$ProfileName,
    [string]$ProfileDescription,
    [switch]$About,
    [switch]$EngineOnly,
    [string[]]$ReportFormat,
    [string[]]$ReportSection,
    [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Any')]
    [string]$FailOn
)

function Get-PlLanguageModeRefusal {
    <#
    .SYNOPSIS
        Returns the reason Palisade cannot run in a PowerShell language mode, or an empty text for the full
        language.
    .DESCRIPTION
        Pure. An application control policy (App Control for Business, AppLocker script rules) makes PowerShell
        run a script the policy does not trust in ConstrainedLanguage mode. There the .NET calls Palisade is
        made of are refused one at a time, each with an error that names a type and not the cause. This says
        the cause once, before anything else runs. The window loads the engine a second time for its
        background tasks, from text; a policy that allows the file still does not trust that text, and the
        reason then says so and points to the command line.
        A policy in audit mode only logs: PowerShell 7.4 and later still report ConstrainedLanguage for a
        script it would not allow, and restrict nothing. That is no reason to stop (Lockdown 'Audit').
    .PARAMETER Mode
        The language mode of the session ($ExecutionContext.SessionState.LanguageMode).
    .PARAMETER Lockdown
        What PowerShell says of the policy of the system (SystemPolicy.GetSystemLockdownPolicy): None, Audit or
        Enforce, or empty when it could not be asked, as under an enforced policy.
    .PARAMETER Engine
        The engine is being loaded on its own (-EngineOnly), as the window does for its background tasks.
    #>
    param([string]$Mode, [string]$Lockdown = '', [switch]$Engine)
    if ($Mode -eq 'FullLanguage') { return '' }
    if ($Lockdown -eq 'Audit') { return '' }
    $why = 'An application control policy (App Control for Business or AppLocker script rules) does that to a script it does not trust. Have the script allowed by the policy (a rule for the file or its signature), then start it again.'
    if ($Engine) { $why = 'The window loads its engine a second time for background tasks, from text and not from the file, and an application control policy (App Control for Business or AppLocker script rules) does not trust that text even when it allows the file. Try the command line on this PC (-NoGui, -Profile and the other parameters): it runs in the session of the script itself.' }
    return ('Palisade cannot run here: PowerShell runs this script in {0} mode, where the .NET calls Palisade is made of are not allowed. {1} Nothing was read or changed.' -f $Mode, $why)
}
# Checked first, with nothing but language elements a constrained session allows. Under an enforced policy the
# question to PowerShell is itself refused, and the answer stays empty.
$plMode = [string]$ExecutionContext.SessionState.LanguageMode
$plLockdown = ''
if ($plMode -ne 'FullLanguage') {
    try { $plLockdown = [string][System.Management.Automation.Security.SystemPolicy]::GetSystemLockdownPolicy() } catch { $plLockdown = '' }
}
$plRefusal = Get-PlLanguageModeRefusal -Mode $plMode -Lockdown $plLockdown -Engine:$EngineOnly
if ($plRefusal) { throw $plRefusal }
if ($plMode -ne 'FullLanguage' -and -not $EngineOnly) { Write-Warning ('An application control policy in audit mode would not allow this file: PowerShell says {0}, but restricts nothing yet. Once the policy is enforced, Palisade will not run here until the policy allows the file.' -f $plMode) }

function Get-PlProtectedModulePath {
    <#
    .SYNOPSIS
        Returns a module path that names only the module folders an ordinary user cannot write to.
    .DESCRIPTION
        PowerShell loads a module by name from the first folder of PSModulePath that has one, and the first folder is
        by default in the Documents of the user. A module named Defender or NetSecurity put there, which needs no
        administrator rights, would run inside an elevated Palisade in place of the one of Windows, and could answer
        a scan as it likes (ATT&CK T1574). PSModulePath itself can also be set per user, to any folder. So this is a
        list of folders and not a test of each: the shared module folders under Program Files, the one of Windows
        PowerShell in System32, and the one next to the PowerShell that runs. Palisade uses no other module.
        Pure, and made of .NET calls alone: a cmdlet used here would be looked up through the path it replaces.
    .PARAMETER Path
        The module path as the process has it. The folders that stay keep their order.
    .PARAMETER ShellHome
        $PSHOME of the PowerShell that runs.
    .PARAMETER ProgramFiles
        The Program Files folder.
    .PARAMETER SystemFolder
        The System32 folder.
    #>
    param([string]$Path, [string]$ShellHome, [string]$ProgramFiles, [string]$SystemFolder)
    $own = $ShellHome.TrimEnd('\') + '\Modules'
    $windows = $SystemFolder.TrimEnd('\') + '\WindowsPowerShell\v1.0\Modules'
    $allowed = @($own, $windows)
    if ($ProgramFiles) { $allowed += @(($ProgramFiles.TrimEnd('\') + '\WindowsPowerShell\Modules'), ($ProgramFiles.TrimEnd('\') + '\PowerShell\Modules')) }
    $keep = [System.Collections.Generic.List[string]]::new()
    foreach ($dir in (@(([string]$Path).Split(';')) + @($own, $windows))) {
        $d = $dir.Trim().TrimEnd('\')
        if (-not $d) { continue }
        $known = $false
        foreach ($a in $allowed) { if ([string]::Equals($a, $d, [StringComparison]::OrdinalIgnoreCase)) { $known = $true } }
        foreach ($k in $keep) { if ([string]::Equals($k, $d, [StringComparison]::OrdinalIgnoreCase)) { $known = $false } }
        if ($known) { $keep.Add($d) }
    }
    return [string]::Join(';', $keep.ToArray())
}
# Before any module loads, and not for the engine alone: the window's background tasks run in this process and see
# the same path, and a test session that loads the engine keeps its own. The three folder variables can be set per
# user too, and Palisade starts programs and keeps its data below them, so they are set to what Windows answers.
if (-not $EngineOnly -and [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
    $plWindows = [Environment]::GetFolderPath('Windows')
    $plData = [Environment]::GetFolderPath('CommonApplicationData')
    if ($plWindows) { $env:SystemRoot = $plWindows; $env:windir = $plWindows }
    if ($plData) { $env:ProgramData = $plData }
    $env:PSModulePath = Get-PlProtectedModulePath -Path $env:PSModulePath -ShellHome $PSHOME -ProgramFiles ([Environment]::GetFolderPath('ProgramFiles')) -SystemFolder ([Environment]::GetFolderPath('System'))
}

function Get-PlDesktopModulePath {
    <#
    .SYNOPSIS
        Returns the module path for Windows PowerShell without the module folders of PowerShell 7.
    .DESCRIPTION
        Reads nothing but whether a pwsh.exe exists. PowerShell 7 puts its own module folders first in PSModulePath, and a Windows PowerShell 5.1 that it
        starts with Start-Process (or that any program it started starts) inherits them. Microsoft.PowerShell.Security
        is then loaded from PowerShell 7's folder and fails, so Get-Acl and Set-Acl do not work. Seen on the
        Windows 10 test VM: Palisade read that as a data folder with an owner it does not trust and moved the folder
        aside. PowerShell 7 drops these folders itself when it runs powershell.exe as a command, not through
        Start-Process.
        Dropped: a folder below a directory named PowerShell (Documents\PowerShell\Modules, Program Files\PowerShell\
        Modules, Program Files\PowerShell\7\Modules) and the folders of PowerShell from the Microsoft Store
        (WindowsApps\Microsoft.PowerShell_...), and a Modules folder with pwsh.exe beside it: PowerShell 7 from the
        ZIP file, unpacked anywhere (seen with 7.4.22, whose Security module broke Get-Acl the same way). WindowsPowerShell folders are kept, in their order, each once; the
        modules folder of Windows PowerShell itself is added at the end when it is missing.
    .PARAMETER Path
        The module path as the process has it.
    .PARAMETER ShellHome
        $PSHOME of Windows PowerShell.
    #>
    param([string]$Path, [string]$ShellHome)
    $keep = New-Object System.Collections.Generic.List[string]
    foreach ($dir in ([string]$Path).Split(';')) {
        $d = $dir.Trim()
        if (-not $d -or $d -match '(?i)\\PowerShell\\' -or $d -match '(?i)\\Microsoft\.PowerShell_[^\\]*\\') { continue }
        $isPwshHome = $false
        try { $parent = [System.IO.Path]::GetDirectoryName($d.TrimEnd('\')); $isPwshHome = ($parent -and [System.IO.File]::Exists([System.IO.Path]::Combine($parent, 'pwsh.exe'))) } catch { }
        if ($isPwshHome) { continue }
        $dup = $false
        foreach ($k in $keep) { if ([string]::Equals($k.TrimEnd('\'), $d.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) { $dup = $true } }
        if (-not $dup) { $keep.Add($d) }
    }
    $own = Join-Path $ShellHome 'Modules'
    $has = $false
    foreach ($k in $keep) { if ([string]::Equals($k.TrimEnd('\'), $own, [StringComparison]::OrdinalIgnoreCase)) { $has = $true } }
    if (-not $has) { $keep.Add($own) }
    return ($keep -join ';')
}
# Before any module loads. The window's background tasks run in this process and see the same path.
$script:PlModulePathWas = ''
if ($PSVersionTable.PSEdition -ne 'Core' -and $env:PSModulePath) {
    $plModulePath = Get-PlDesktopModulePath -Path $env:PSModulePath -ShellHome $PSHOME
    if ($plModulePath -ne $env:PSModulePath) { $script:PlModulePathWas = $env:PSModulePath; $env:PSModulePath = $plModulePath }
}

$script:PlVersion = '1.35.1'
$script:PlToolName = 'Palisade'
# Who holds the copyright and where to find the company and the project, written as the About box of the AIP
# Linux Control Panel writes them: the About window, -About and the script help say the same.
$script:PlCompany = 'TRUValue Information Security'
$script:PlCopyrightYear = '2026'
$script:PlLicense = 'MIT License'
$script:PlWebsite = 'https://truv.is'
$script:PlContact = 'truvis.thornton@truv.is'
# Where bugs, feedback, comments and questions go: the About window says it under the license, and -About and
# the text of the About window as a fact of its own.
$script:PlFeedback = ('Send all bugs, feedback, comments and questions to {0}.' -f $script:PlContact)
$script:PlRepository = 'https://github.com/Truvis/AIP-Palisade'
