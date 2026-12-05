# Research notes for 1.6.0: changing what is listed, what counts as part of Windows, and which release has which setting

Working notes. Every statement carries a tag: [VERIFIED: source], read on 2026-12-04 unless another date is given; [INFERENCE: basis]; [ASSUMPTION: basis]; [SPECULATION]. Sources are paraphrased, not quoted. Where two sources disagree, both are shown. Nothing in these notes has run in PowerShell: "checked" means the Python port and its corpus, and the Pester suites that replay the corpus are written for a Windows VM.

## 1. Four response actions

Written in the order of an alerting and detection strategy, applied to a response: what it is for, what it touches, how it decides, what it was run against, and what it gets wrong.

### 1.1 Goal

Every row on the Running & persistence tab can be changed from Palisade or says why not. Four kinds of row could only be opened in a Windows tool until now: a running process (and the process behind a listening port), a permanent WMI event subscription, a file share, and a file in a Startup folder. Each gets one action that takes the thing away after a review, reads back whether it is gone, and writes a journal entry that keeps what was removed.

### 1.2 Categorisation

| Action | Used against | D3FEND | Incident phase |
|---|---|---|---|
| End process | any running program an analyst has judged hostile or unwanted | Process Termination (D3-PT), under Process Eviction (D3-PE) [VERIFIED: https://d3fend.mitre.org] | containment |
| Remove WMI subscription | T1546.003 Windows Management Instrumentation Event Subscription | no technique of its own found | eradication |
| Stop sharing | T1021.002 SMB/Windows Admin Shares, T1135 Network Share Discovery | no technique of its own found | containment |
| Move to quarantine | T1547.001 Registry Run Keys / Startup Folder | File Eviction (D3-FEV) [VERIFIED: https://d3fend.mitre.org] | eradication; putting the file back is recovery |

- ATT&CK identifiers and names: [VERIFIED: `tools/attack_enterprise.json`, the pinned list of Enterprise ATT&CK 20.1].
- Phases are those of NIST SP 800-61 Rev. 2 (Containment, Eradication and Recovery). Rev. 3 of April 2025 replaced Rev. 2 [VERIFIED: https://csrc.nist.gov/pubs/sp/800/61/r3/final] and arranges the same work under the functions of the Cybersecurity Framework 2.0; that these four actions fall under its Respond function (incidents are contained, incidents are eradicated) is [INFERENCE: from memory of CSF 2.0, not read again in this round].
- These are actions, not detections. What makes a row suspicious is decided by the rules of 1.3 to 1.5; these actions are offered on every row of the kind, flagged or not, because the person at the PC may know more than the rules.

### 1.3 What each action does, and the source for each step

**End process.**

- A process id does not name a process: Windows applies the id of an ended process to a new one, and Microsoft's own description of the class warns against watching a process by its id alone. [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-process] The same page points to the creation date as the way to tell a parent that was created after its child, which is the rule Palisade uses to stop following its own chain of parents. [VERIFIED: same page]
- The target is the id plus the start time, written as UTC ticks. The state is "Running" only when both match; an id that has passed on reads as "Ended".
- At the moment of ending, the process is opened first, its start time is read through that handle, and the same handle ends it. [VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.process.handle for the handle of an attached process; INFERENCE: an id cannot pass to another process while a handle to its owner is open, from how the Windows object manager keeps an object alive]
- `Stop-Process` is not used: it takes an id, a name or a process object, and between reading and stopping there would be no check that the id still belongs to the process that was read. [VERIFIED for the parameters: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/stop-process]
- The debug privilege is switched on before the process is opened, because another user's process is otherwise closed even to an administrator. [VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.process.enterdebugmode]
- The two start times come from different places: the listing from Windows management (`Win32_Process.CreationDate`), the check at the end from the process handle. The library that turns the management value into a date keeps the microseconds and applies the offset carried in the value. [VERIFIED: source of the CIM client library, https://github.com/PowerShell/MMI, `src/Microsoft.Management.Infrastructure/Native/Structures/MI_Datetime.cs`, read at commit cf32fc6; that Windows PowerShell 5.1 ships the same code is INFERENCE] The handle gives a tenth of a microsecond. The two are taken for equal within 10 ticks (one microsecond). That Windows management reports the kernel's creation time to the microsecond is [ASSUMPTION]; the `Live` test group measures it.

**Remove WMI subscription.**

- A permanent subscription is three objects: a consumer (what runs), a filter (when), and a binding whose two keys are references to the one and the other. [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/wmisdk/--filtertoconsumerbinding]
- Order of removal: the bindings of this consumer, then the consumer, then each filter that no binding of another consumer points to. With the binding gone the subscription no longer fires, whatever happens to the later steps. The clean-up of Atomic Red Team test 1 for T1546.003 removes in the same order. [VERIFIED: https://github.com/redcanaryco/atomic-red-team, `atomics/T1546.003/T1546.003.md`, read at commit a0e3f9b]
- A consumer is found by class and name together. Two consumers of different classes can have the same name; a binding that names this name without a class stops the whole removal before anything is touched.
- The object is passed to `Remove-CimInstance -InputObject`; no query text is built from a name. [VERIFIED for the parameter: https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/remove-ciminstance]
- Only `root\subscription` is read. Microsoft recommends that namespace for permanent subscriptions [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/wmisdk/implementing-cross-namespace-permanent-event-subscriptions], but the binding class exists in every namespace [VERIFIED: the binding page above], so a subscription registered elsewhere is not listed. See 1.7.

**Stop sharing.**

- Removing a share disconnects everyone connected to it, and a client that is cut off cannot write out what it had cached, which can lose data. [VERIFIED: https://learn.microsoft.com/en-us/powershell/module/smbshare/remove-smbshare] The review therefore counts the files open under the shared folder at that moment and says so.
- The share is found by comparing names in code, and the object goes to `Remove-SmbShare` through the pipeline. The cmdlet takes share objects from the pipeline, and its `-Name` takes no wildcards. [VERIFIED: same page] The name is still not passed, so the rule "no name reaches a cmdlet that changes something" has no exception.
- Only the folder stops being shared. The folder and its files are not touched.

**Move to quarantine.**

- The file is opened so that nothing can write to it, hashed through that handle, moved to `%ProgramData%\Palisade\Quarantine\<sha256>.quarantine`, and hashed again where it arrived. Nothing is deleted.
- `File.Move` works across volumes and fails when the destination exists [VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.io.file.move]; a second file with the same content gets a suffix. On one volume the move is a rename, which keeps the file's dates, its other data streams and its permissions. [INFERENCE: NTFS rename]
- Putting it back needs four things: the entry is from this computer's own journal and its chain is intact, the entry records a SHA-256, a file in quarantine still has that hash, and the place in the Startup folder is free.
- The quarantine folder is inside Palisade's data folder, which is created for administrators and SYSTEM only, and is moved aside and created again when someone else owns it (`Initialize-PlDataDir`, not changed in this version).

### 1.4 What is refused, and why

**Processes** (`procProtected` in `tools/rules_src.py`). A name counts only in the place where Windows keeps that program; the same name in another folder is a look-alike and is offered.

| Row | Names | Counts where | Basis |
|---|---|---|---|
| kernel | System, Registry, Memory Compression, Secure System, vmmem, vmmemWSL, Idle | only when Windows reports no program file | [INFERENCE: these have no image on disk; names from memory] |
| critical | smss, csrss, wininit, winlogon, logonui, services | System32, or no usable path | Microsoft names these, with conhost, as the processes whose end stops Windows with bug check 0xEF [VERIFIED: https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0xef--critical-process-died] |
| critical | lsass, lsaiso | same | [INFERENCE: ending lsass forces a restart; not on that page] |
| svchost | svchost | same | [INFERENCE: one host can carry several services; the service rows have their own Disable action] |
| console | conhost | same | on the bug check page above [VERIFIED]; in practice ending it takes the console program with it [INFERENCE] |
| desktop | dwm, fontdrvhost | same | [INFERENCE: Windows restarts them; ending dwm can end the session] |
| defender | MsMpEng, NisSrv, MpDefenderCoreService, SecurityHealthService, MsSense, SenseNdr, SenseCncProxy, SenseIR | System32, the two Defender folders, or no usable path | [INFERENCE: names and folders from memory; Windows protects most of them itself] |

Also refused: process ids 0 and 4; Palisade itself; every process Palisade was started from (ending one would close Palisade before the change is read back and journaled); the console host whose parent is one of those.

A "usable path" is a plain path on a drive or on a share. No path, a device path, forward slashes, or a `.` or `..` step count as not reported, and a protected name without a usable path is refused. The other way round, a look-alike can only be offered when its folder is known.

**Shares** (`keepSharesRe`): ADMIN$, IPC$, PRINT$, the drive shares, and anything Windows marks as special: Windows creates them itself. [INFERENCE: administrative shares come back when the Server service starts unless a registry value turns them off; from memory of Microsoft's article on removing them] NETLOGON and SYSVOL: a domain controller cannot work without them. [INFERENCE]

**WMI subscriptions** (`wmiBenign`, unchanged from 1.5 apart from how names are compared): the two consumers a stock Windows has, "SCM Event Log Consumer" and "BVTConsumer" with its own command line. [INFERENCE: reported for clean installs by many responders; no Microsoft page found]

**Startup files:** a path that is not directly inside one of the two Startup folders of this PC; a path on a share; `desktop.ini`; a name with a colon (another data stream), with `*` or `?`, or ending in a dot or a space (Windows would address another file than the one listed); any path with a forward slash; a link to a file elsewhere (reparse point).

### 1.5 Evidence, and what to do first

Palisade is not a forensic tool. When the PC may become evidence, take a memory image and a disk image before using any of the four; the notes below say what each one destroys.

| Action | Kept in the journal entry | Lost |
|---|---|---|
| End process | name, program file, command line (first 2,000 characters), parent id, process id, start time | everything in memory: injected code, keys, open connections and handles. The program file stays where it was. |
| Remove WMI subscription | every property of the consumer, of its bindings and of the removed filters, as text (creator SID included) | the objects in the WMI repository. Whether they can be recovered from the repository file afterwards is [SPECULATION]. |
| Stop sharing | folder, description, access list, security descriptor, caching, encryption, enumeration mode, user limit | the sessions that were connected |
| Move to quarantine | SHA-256, size, created and modified dates, attributes; the file itself is kept | the folder's own modified date changes; on another volume the file's permissions and other data streams are not carried over [INFERENCE] |

The journal is hash-chained and its folder is closed to non-administrators (unchanged). Its redaction works on registry values named like a secret and on nothing else: the command line of an ended process and the script text of a removed consumer are stored as they were, with any password they contain, and go into a journal export or a report. See Residual risks in `docs/REVIEW.md`.

### 1.6 Corpus and results

`tests/action_harness.py` is a Python port of the rules. Its corpus, `tests/action_corpus.json`, holds 189 cases labelled by hand before the port was run against them.

| Section | Cases | Positive | Negative | Variation | Known miss |
|---|---|---|---|---|---|
| Which process is offered | 52 | 7 | 25 | 19 | 1 |
| Is it still the listed process | 11 | 3 | 8 | | |
| Is the program the service host (section 2) | 11 | 2 | 6 | 2 | 1 |
| Which share is removed | 15 | 3 | 10 | 2 | |
| Which Startup file is moved | 24 | 4 | 17 | 2 | 1 |
| What a subscription removal takes | 15 | 5 | 6 | 4 | |
| Exact comparison (section 3) | 5 | 1 | 1 | 3 | |
| Chains of parents, share lookups, journal rules, state comparison | 56 | | | | |

Positive means the action is offered or the thing is recognised. Negative cases are the benign and protected ones that must be refused: every protected process in its real place, Palisade and its parents, the stock shares and consumers, files outside the folders. Variations are spellings: upper case, a space after the name, the long-path prefix, the kernel's `\SystemRoot\` form, a Cyrillic letter or a soft hyphen in a name, object paths in place of objects, a quote and a backslash in a consumer name.

Rules the harness checks beyond the labels:

- A2: every protected program name is refused in every spelling of the folder Windows keeps it in (up to 14: upper and lower case, the long-path prefix, a device path, forward slashes, `.` and `..` steps, the kernel's `\SystemRoot\` form, a relative path, no path at all) and offered in 11 other folders. The names of the kernel row are refused without a program file and offered with one.
- A3: a start time is accepted up to 10 ticks either way and refused from 11.
- A4: Palisade is never offered itself, a parent, or its console host.
- A5: in every corpus case and in 400 generated repositories, after a removal nothing that belongs to another consumer is gone and no binding of the removed one is left.
- A6: 6,000 mutated Startup paths; every accepted one is checked against what Python's `ntpath` makes of it.
- A7: no journal entry or change file ends a process or creates a share or a subscription, whatever it claims.
- A8: the PowerShell source has the four kinds in all six dispatch functions, and no changing cmdlet is given a name, a filter or a query.

Result on 2026-12-04: every case gets its label, 0 problems, and each of 16 deliberately wrong rules is caught by the rule written for it (examples: protection by name alone, protection by folder alone, a tolerance of a second, matching bindings by name only, removing a shared filter, splitting a path at the last backslash only).

The run found one real fault before any PowerShell existed to run: rule A6 reported that `...\Startup\sub/x.lnk` was accepted, because the first version split the path at the last backslash. Any forward slash is now refused.

`tests/Actions.Tests.ps1` replays the corpus against the real functions (53 test blocks). The process table, the share list and the WMI repository are replaced by tables; Startup files are real files in a temporary folder; the `Live` group starts `ping.exe` five times: it compares the two start times, ends the process through the real function, shows that a wrong start time ends nothing, that an id that is gone does nothing, and that the provider reads Running and then Ended.

### 1.7 Blind spots

- A WMI subscription outside `root\subscription` is not listed, so it cannot be removed.
- A file in a Startup folder that the user switched off under Startup apps (`StartupApproved\StartupFolder`) is listed as if it would start.
- Security software of other vendors is not in the table. Palisade will offer to end it; whether that works is up to the product's own protection.
- The Defender engine reached through 8.3 short folder names is offered (known miss in the corpus). Windows refuses to open it.
- A critical process Microsoft's page does not name, and that is not in the table from memory, can be ended.
- A process whose program file Windows does not report, with an ordinary name, is offered. That is deliberate: a program whose file was deleted must stay endable.
- Only the per-user Startup folder of the signed-in user is read, not those of other profiles.
- When a Startup folder is on another volume than Palisade's data folder, the move is a copy followed by a delete. If the delete is refused (a read-only file might do that), the file stays where it was, a copy stays in quarantine, and the result is Failed. [SPECULATION: not tried; the tests move within one volume]
- "End process" ends one process, not its children, and does nothing about what started it: a service or a task starts it again. The row's detail names the parent; the service and task rows have their own actions.

### 1.8 False refusals and tuning

- A program an administrator really wants to end but that is on the table (a hung `conhost.exe`, `dwm.exe`): Palisade says why and leaves it to Task Manager. The table is data (`procProtected`), validated at build time, and is the place to change it.
- A Startup file written with forward slashes is refused although Windows would find it (known miss). Windows itself reports these paths with backslashes.
- A real `svchost.exe` whose path Windows reports with a `..` step is refused as "not reported"; that is the intended direction.
- If the two start times differ by more than a microsecond on some system, every process is refused. `$script:PlProcStartSlack` in `src/30_providers.ps1` is the one number to change, and the argument for a larger value is in `docs/REVIEW.md`.

### 1.9 Validation on a test PC

Run `tests/Actions.Tests.ps1` first. Then, on a disposable VM:

- T1546.003, Atomic Red Team test 1 ("Persistence via WMI Event Subscription - CommandLineEventConsumer") registers a filter, a consumer and a binding. Expected: one row with "Remove WMI subscription..."; after applying, all three are gone and the journal entry holds them. Test 2 does the same with an ActiveScriptEventConsumer. [VERIFIED: test names and what they create, repository above]
- T1547.001, tests 4 to 7 put a vbs, jse or bat file or a shortcut into a Startup folder. Expected: a row with "Move to quarantine..."; after applying, the file is in the Quarantine folder under its SHA-256, and Restore on the journal entry puts it back. [VERIFIED: test names, same repository]
- T1036.005, test 2 ("Masquerade as a built-in system executable") starts a program called `svchost.exe` from `%windir%\Temp`. Expected: "End process..." is offered on it and on no `svchost.exe` in System32. [VERIFIED: test name and default path, same repository]
- A share: `New-SmbShare` on an empty folder, then "Stop sharing...".

### 1.10 After the action

Ending a process or removing a subscription removes one instance of a problem. Look at what started it (the parent, a service, a task, a Run key: all on the same tab), keep the journal entry, and scan again; Palisade reads the state back after every change and reports a thing that is still there as not effective.

## 2. A service program called svchost.exe that is not the service host (R-81)

### 2.1 Goal

A service whose program has the name of the Windows service host but is not that program must be rated as the program it is.

### 2.2 Categorisation

T1036.005 Match Legitimate Resource Name or Location; T1543.003 Windows Service. [VERIFIED: pinned ATT&CK 20.1 list]

### 2.3 Real-world reference

- ATT&CK lists, for T1036.005, Carbanak (G0008), Pysa (S0583) and PyDCrypt (S1032) as running or dropping a program named `svchost.exe`, and Elise (S0081) as writing itself to a user's AppData folder under that name when installing as a service fails. Near-miss spellings are listed too: svchosst (Gamaredon Group), svhost (Fox Kitten), svehost.exe (MarkiRAT), svjhost.exe in %TEMP% (OutSteel). [VERIFIED: https://attack.mitre.org/techniques/T1036/005/; the reports ATT&CK cites were not read in this round]
- A service DLL loaded by the real host is the other well-known form: Atomic Red Team test 4 for T1543.003 rebuilds the TinyTurla service, with `c:\Windows\System32\svchost.exe -k TimeService` as the program and a `ServiceDll` value naming a DLL copied into System32. [VERIFIED: `atomics/T1543.003/T1543.003.md` in the repository above; it links the Talos report, which was not read in this round]
- No report was found of the exact combination that the bug allowed (a fake host plus a ServiceDll value naming a Windows DLL to mislead a scanner). [SPECULATION that anyone has used it]

### 2.4 What the code did, and does now

Before: when the file name of a service's program was `svchost.exe`, the collector read `Parameters\ServiceDll` and rated that DLL in place of the program. With `C:\ProgramData\svchost.exe` as the program and any signed Windows DLL as the value, the row read as a Windows component.

Now (`Test-PlServiceHostImage`): the program is the service host only when its full path is `%SystemRoot%\System32\svchost.exe` or `%SystemRoot%\SysWOW64\svchost.exe`, compared character for character without regard to case. Only then is the DLL rated. A program of that name anywhere else is rated itself (signature, folder, age, as for every other service) and gets one more reason worth 40 points: "Service program is called svchost.exe but is not the Windows service host".

### 2.5 What it needs

The services key of the registry and the service list, both readable without elevation. No event log.

### 2.6 Corpus and results

11 cases (table in 1.6): the two real hosts and the upper-case spelling most registries have are recognised; `svchost.exe` in ProgramData, in the Windows folder itself, in a profile, in a folder below System32, another program in System32, an empty path and a name with a soft hyphen are not. One wrong rule (decide by file name) must be caught, and is. `tests/Actions.Tests.ps1` runs the real collector on Windows with a faked service table for both forms.

### 2.7 Blind spots

- A near-miss spelling (svhost, svchosst) is not caught by this rule; it is rated like any other program.
- A real host whose path the service entry spells with a `..` step is rated as a look-alike (known miss in the corpus). It is still signed by Windows, so the 40 points stand next to a good signature.
- A malicious DLL under the real host is the TinyTurla form above: that was and is rated by the DLL, not by this rule.
- The process list has no such rule of its own: a running `svchost.exe` from another folder is rated by signature and folder only.

### 2.8 False positives

None expected on a stock Windows: every hosted service there names the host in System32. [ASSUMPTION: no vendor ships a service with its own svchost.exe; if one does, the row is flagged, which is the right default]

### 2.9 Response

Open the row. The program file and its signature are in the detail. Disable the service from the row, then deal with the file.

## 3. Names that only look equal (R-82) and letters that do not match (R-83)

### 3.1 Equal by the rules of a language

- PowerShell's comparison operators compare text with the invariant culture, with or without regard to case. [VERIFIED: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_comparison_operators]
- A culture-sensitive comparison, the invariant culture included, leaves out ignorable characters. Microsoft's example compares a word with a soft hyphen (U+00AD) inside to the same word without and gets "equal"; an ordinal comparison is what tells them apart. [VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.string.compare]
- The two sources do not agree in every sentence. The PowerShell page also says that the comparison is between code points and uses no culture-specific ordering. Read literally, that would make it ordinal. Its own example speaks against that reading: it gives 'macOS' as less than 'MacOS' in a case-sensitive comparison, which is the order of a language (by code point, capital M comes first). [VERIFIED: same page] Palisade's conclusion, that `-eq`, `-contains` and `-in` take a name with a soft hyphen for the name without, is therefore [INFERENCE], and the Pester suite has a test that shows which reading holds on the PC it runs on (it is skipped, not failed, where they differ).
- Sites that lowered a rating on such a comparison: the list of stock LSA packages (a package on the list is skipped), `autocheck` in BootExecute (the next word is then rated as the program), the two stock WMI consumers, `desktop.ini` and the `.lnk`/`.url` test in the Startup folder. All compare by code point now (`Test-PlExactIn`, or `[string]::Equals` with an ordinal comparison). Either reading of the documentation makes this change safe: where the operators are ordinal already, nothing changes.
- To use it, an attacker needed administrator rights and a file with the odd name in System32; no use in the wild is known to me. [SPECULATION]
- Corpus: 5 cases (the stock name, another name, upper case, a soft hyphen inside, a NUL at the end).

### 3.2 I and i

- Matching without regard to case uses the casing rules of the current culture unless the pattern is built culture-invariant; Microsoft's own example is a Turkish system on which `FILE://` does not match `file://`. [VERIFIED: https://learn.microsoft.com/en-us/dotnet/standard/base-types/regular-expression-options]
- Palisade's rule tables have been built culture-invariant since 1.3.2 (`Get-PlRegex`). Patterns written directly in the code (`-match '(?i)...'`, and `-match` itself, which ignores case) were not. That PowerShell's `-match` follows the current culture is [INFERENCE: it builds a .NET pattern with the ignore-case option and nothing else].
- Effect on a Turkish or Azerbaijani Windows: `WSCRIPT.EXE` not taken for a script host, a registry value named `API_KEY` not taken for a secret and written to the journal unredacted, and similar misses wherever an upper-case I meets a lower-case i.
- Fix: `Set-PlSafeCulture` switches the thread to the invariant culture when the language is `tr` or `az`, as the first step of `Initialize-PlState`, which every task of the window's worker and every command-line run goes through. Dates and numbers on such a system then appear in the invariant format; see Limitations in the README.
- The test sets the culture to tr-TR, shows the miss, calls the function, and shows the match. Where the miss does not show, it reports "inconclusive" and does not fail.

## 4. Which release has which setting

### 4.1 Method

The catalog has 559 checks; 338 come from the Microsoft security baseline for Windows 11 25H2. A setting that an older release does not have reads as "not set" there, and hardening writes a value nothing reads. 1.5.0 left that as it was; 1.6.0 adds a first build where one can be shown.

1. The baselines of nine releases were compared (Windows 10 2004, 20H2/21H1, 21H2, 22H2; Windows 11 21H2, 22H2, 23H2, 24H2, 25H2), in the transcription of the HardeningKitty project. [VERIFIED: https://github.com/scipag/HardeningKitty/tree/master/lists; a secondary source, as for the baseline itself, because the baseline announcements cannot be read by the tools here]
2. The per-computer list for 25H2 has 438 rows, 436 distinct settings (the five per-user settings of the baseline were not compared). 59 of the 436 are in no Windows 10 baseline. These are candidates only: the baseline shows when Microsoft began to recommend a setting, not when Windows got it.
3. Each candidate was looked up in Microsoft's documentation. A condition was added where a page gives the first release, and nowhere else.
4. The ASR rules were taken from the table of supported systems in the ASR rules reference.

### 4.2 Conditions added

42 baseline checks and 18 ASR checks; with the 8 curated checks that had one, 68 checks carry a first build.

| Registry key and values | Checks | From build | Basis |
|---|---|---|---|
| `Policies\Microsoft\Windows\LanmanServer`: AuditClientDoesNotSupportEncryption, AuditClientDoesNotSupportSigning, AuditInsecureGuestLogon, EnableAuthRateLimiter, InvalidAuthenticationDelayTimeInMs, MaxSmb2Dialect, MinSmb2Dialect; `...\Bowser`: EnableMailslots | MSB-10710 to 10717 | 26100 | [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanserver gives Windows 11 24H2 (10.0.26100.3613) and later for all eight policies] |
| `Policies\Microsoft\Windows\LanmanWorkstation`: AuditInsecureGuestLogon, AuditServerDoesNotSupportEncryption, AuditServerDoesNotSupportSigning, MaxSmb2Dialect, MinSmb2Dialect, RequireEncryption; `...\NetworkProvider`: EnableMailslots | MSB-10720 to 10726 | 26100 | [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanworkstation] |
| `CurrentVersion\Policies\System`: ConsentPromptBehaviorEnhancedAdmin | MSB-10232 | 26100 | [INFERENCE: a setting of administrator protection, which https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions lists for a preview build of 26100] |
| `CurrentVersion\Policies\System`: EnableMPR | MSB-11034 | 22621 | [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowslogon, EnableMPRNotifications] |
| `Policies\Microsoft\Windows\WTDS\Components`: NotifyMalicious, NotifyPasswordReuse, NotifyUnsafeApp, ServiceEnabled | MSB-11040 to 11043 | 22621 | [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-webthreatdefense] |
| `Policies\System\Kerberos\Parameters`: the five PKINIT hash values | MSB-10735 to 10739 | 22621 | [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-kerberos] |
| `Policies\System\KDC\Parameters`: the same five | MSB-10730 to 10734 | 22621 | [INFERENCE: the domain controller side of the same setting] |
| `Policies\Microsoft\Windows NT\Printers\RPC`: RpcUseNamedPipeProtocol, RpcAuthentication, RpcProtocols, ForceKerberosForRpc, RpcTcpPort | MSB-10661 to 10665 | 22621 | [VERIFIED: https://learn.microsoft.com/en-us/troubleshoot/windows-client/printing/windows-11-rpc-connection-updates-for-print; RpcAuthentication is INFERENCE] |
| `Policies\Microsoft\Windows\DeviceGuard`: ConfigureKernelShadowStacksLaunch | MSB-10698 | 22621 | [VERIFIED: https://learn.microsoft.com/en-us/windows-server/security/kernel-mode-hardware-stack-protection] |
| `Policies\Microsoft\Windows\System`: AllowCustomSSPsAPs | MSB-10699 | 22621 | [INFERENCE: first in the 22H2 baseline; its documentation page could not be read] |
| `Policies\Microsoft\Windows NT\DNSClient`: EnableNetbios | MSB-10657 | 22000 | [VERIFIED in an earlier round for the curated check NET-NBTNS: Microsoft Networking blog; not readable in this round. The baseline lists it from 22H2 only, so 22621 may be the true first build; the weaker condition is kept] |
| `CurrentVersion\Policies\LAPS`: BackupDirectory, ADBackupDSRMPassword, ADPasswordEncryptionEnabled | MSB-10701 to 10703 | 17763 | [VERIFIED: https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview: Windows 10 from the update of April 11, 2023 on, which a build number alone does not show] |

ASR rules [VERIFIED: https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference, table of supported operating systems]:

| First Windows 10 version | Build | Rules |
|---|---|---|
| 1709 | 16299 | the other twelve |
| 1803 | 17134 | credential stealing from LSASS; process creation from PSExec and WMI commands; advanced protection against ransomware; prevalence, age or trusted list |
| 1809 | 17763 | Adobe Reader child processes |
| 1903 | 18362 | persistence through WMI event subscription |

The page lists a nineteenth rule (web shell creation, servers only), which is not in the catalog.

No condition is older than the oldest baseline that contains its setting (checked by script for all 42).

### 4.3 Not verified, and left without a condition

Of the 59 candidates, 42 got a condition. Two are covered by curated checks that already had one (administrator protection, sudo: 26100). Three are old settings that Microsoft began to recommend late and that curated checks cover (command line in process creation events; two real-time protection policies of Defender). [INFERENCE: these policies are older than Windows 10 2004] Twelve stay without a condition:

- MSB-10768, no Mark of the Web for files copied from insecure sources (first in the 24H2 baseline). No page found that gives its first release.
- MSB-10932, Internet Explorer launch through COM automation (first in the 25H2 baseline). Arrived with an update, not a release. [INFERENCE]
- MSB-11035 to 11038 and 11069 (first in the 24H2 baseline) and MSB-11058, 11059, 11061, 11062, 11064 (first in the 23H2 baseline): Defender policies. What Defender understands depends on its platform version, which is updated on its own schedule, so a Windows build would be the wrong condition. [INFERENCE]

On a release that lacks one of these, the check reads as "not set", hardening writes a value nothing reads, and the read-back reports it as applied. That is the 1.5.0 behaviour, for twelve checks.

Also without a condition: 23 settings that are in a Windows 10 baseline but not in the one for 2004 (print hardening after PrintNightmare, the LSA protection policy, administrator account lockout, several Defender policies, the Xbox services). They arrived with monthly updates inside Windows 10 or are recommendations for things that were always there, and a build number does not show a monthly update.

Three curated checks whose first release is from memory and not verified: `ACCT-SECQUESTIONS` (1903), `PLAT-VDB`, and the 22000 of `NET-NBTNS` (see the table).

The comparison starts at Windows 10 2004. What a release older than that lacks cannot be told from it; those releases have been out of support since 2021 or earlier, and Palisade says so in its first finding.

### 4.4 What a condition does

`Test-PlApplies` compares the build of this PC with `applies.minBuild`. Below it the check is "Not applicable" with the reason "Requires Windows 11 22H2 (build 22621) or later; this PC runs build 19045", it is not counted in the score, and Harden, a profile or a change file does not write it. `tools/catalog_src.py` stops the build when an entry of the table names a setting that is not in the baseline, and when a curated check covers one of these settings without carrying the condition. `tests/Software.Tests.ps1` runs 16 pairs of check and build.

A condition is by build number. It cannot say "from the update of April 2023 on"; for Windows LAPS on Windows 10 the check therefore applies to every 1809 and later, patched or not.

## 5. Sources read in this round

Microsoft Learn: Win32_Process; Process.Handle; Process.EnterDebugMode; File.Move; String.Compare; CompareInfo.Compare; regular expression options; about_Comparison_Operators; Stop-Process; Remove-SmbShare; Remove-CimInstance; __FilterToConsumerBinding; cross-namespace permanent event subscriptions; ActiveScriptEventConsumer; bug check 0xEF; Policy CSP pages for LanmanServer, LanmanWorkstation, WindowsLogon, WebThreatDefense, Kerberos, LocalPoliciesSecurityOptions and DeviceGuard; ASR rules reference; Windows LAPS overview; RPC connection updates for print in Windows 11; kernel-mode hardware-enforced stack protection. NIST: SP 800-61 Rev. 3 landing page. MITRE: ATT&CK T1036.005; D3FEND. Source code: PowerShell/MMI (date conversion); redcanaryco/atomic-red-team (T1036.005, T1543.003, T1546.003, T1547.001); scipag/HardeningKitty (baseline lists).

Not readable with the tools here: the baseline announcements on techcommunity.microsoft.com; the Policy CSP page for LocalSecurityAuthority.
