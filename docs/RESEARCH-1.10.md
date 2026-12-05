# Palisade 1.10.0 research: what starts code on Windows, what a default installation holds there, and what can lock it

Tags follow the project convention: [VERIFIED: source], [INFERENCE: basis], [ASSUMPTION: basis], [SPECULATION]. Web pages were read on 2026-12-04. The text is written from them in our own words.

## 1. The request, and what it is not

Three messages, in order:

> lets research and review and make sure we did not miss any settings or ways to detect rogue/malicious file or persistence implants. we should know what a default and expected windows install looks like

> we dont want a mitra threat detector, but we want to know if a startup or file launching application location in the registry for example has a rogue dll or file listed that normally should not. mainly profile drift from a default windows install

> is it possible to lock registry locations being written to? what about locking areas in general? lets research and find commands and ways that let you lock a windows system down and add them

So the work is not a coverage matrix of attack techniques. It is two things. First, for every place where Windows starts a program or loads a DLL by itself, know what a default installation holds and show whatever is there beyond that. Second, find the supported ways to close such places, and add the ones that are safe to offer.

Done means: every autostart category of the yardstick below is read; each location states its default and where that default comes from; a clean installation can be recorded and any PC compared with it; every location has test cases; and the locks that are plain supported policies are in the catalog.

A first pass did map the 80 Windows persistence techniques of Enterprise ATT&CK 20.1 to the catalog (36 were named by a check). It was dropped as the yardstick after the second message, and BITS jobs, account and group checks, a browser extension inventory and sweeps of drop folders were dropped with it.

## 2. The yardstick: the autostart categories of Sysinternals Autoruns

Microsoft describes Autoruns as the startup monitor with the widest knowledge of auto-starting locations, and its command-line form selects them by category: logon, Explorer add-ons, Internet Explorer add-ons, boot execute, AppInit DLLs, image hijacks, known DLLs, Winlogon entries, services and non-disabled drivers, scheduled tasks, Winsock protocol and network providers, printer monitor DLLs, LSA security providers, codecs, sidebar gadgets and WMI entries [VERIFIED: https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns]. The page lists categories, not registry keys. The keys come from memory of the tool and were cross-checked one by one against the public Sigma rules that were written from the same list (section 4).

| Category | Read before 1.10.0 | Added in 1.10.0 (row ids) |
|---|---|---|
| Logon | Run and RunOnce keys, Policies\Explorer\Run, Startup folders and their location, Active Setup, RunOnceEx, RunServices, legacy load and run values, logon script, Winlogon Shell and Userinit, screen saver | policyshell, winlogonextra, winlogonvmapplet, tsrunkeys, rdpinitial, rdpstartup, wincestart, gpscripts, iconservicelib, mstscaddin |
| Explorer | per-user COM class overrides | shelldelayload, shellserviceobjects, shellexecutehooks, sharedtaskscheduler, iconoverlay, shellhandlers, mycomputer, langbaraddin |
| Internet Explorer | nothing | bho, protocolhandler |
| Boot execute | BootExecute, SetupExecute, Execute, S0InitialCommand | bootverify, scmextension, setupcmdline, safebootshell |
| AppInit | AppInit_DLLs, AppCertDlls | nothing to add |
| Image hijacks | IFEO Debugger, SilentProcessExit, per-user commands for exe, bat, cmd, com, scr and pif, Command Processor AutoRun, .NET profiler and domain manager, shim databases | aedebug, werdebugger, dbgmanaged, ifeoverifier, classcmd-user, classcmd-machine, extclass-user, extclass-machine, userenvhijack, dotnetstartuphook, sipdll, trustprovider |
| Known DLLs | nothing | knowndlls, excludeknown |
| Winlogon | Notify packages | credprovider, gpextension |
| Services and drivers | every service with its program and ServiceDll, drivers | servicefailure, perflibrary |
| Scheduled tasks | every task, tasks hidden from Task Scheduler | telemetrycmd |
| Winsock and network providers | network providers | winsocknsp, winsocklsp, autodial |
| Print monitors | monitors, print processors | printprovider, faxprovider |
| LSA providers | authentication, notification and security packages | securityproviders, lsaextension, ntdsext |
| Codecs | nothing | drivers32, fontdrivers, nlsoverride |
| Sidebar gadgets | nothing | nothing: the feature does not exist on Windows 10 and 11 [INFERENCE: memory] |
| WMI | subscriptions in root\subscription | nothing |
| Office (a tab of the tool, not on the page [INFERENCE: memory of the tool]) | Office test key | outlookhome, officeaddins |

## 3. How a location is judged

Goal. List what a startup or load location holds beyond the content of a default Windows, and flag it when it is a file or command that the default does not explain.

Categorization. Each row carries one ATT&CK technique id as a reference field where one fits (T1547.001, T1547.004, T1546.012, T1546.015, T1553.003, T1137.004, T1137.006 and others), because the catalog validates ids against Enterprise ATT&CK 20.1. The rows are organised by Autoruns category, not by technique.

Strategy. One table of rows (`ASEP` in `tools/rules_src.py`), one reader (`Get-PlWatchedItems`), one rule (`Get-PlWatchedVerdict`). A row names its keys, how they are read, what kind of content they hold, and which of three expectations applies:

1. Empty on a default Windows (trust none, no default pattern). Anything there is listed and flagged.
2. One fixed value on a default Windows (trust none, with the default as a pattern). Anything else is flagged, a Windows program included: a Windows program in the wrong place is how these values are abused (`calc` in the Atomic Red Team test of section 5).
3. A set of entries that ship with Windows (trust windows or signed, with hideStock). An entry is expected when its file is signed as required, scores below 15, and, if it is a script host, loads a file that passes the same test. Expected entries that are Windows components are not listed. The rest is listed, and flagged when the file is not validly signed. Where a signed product is worth a look anyway (a credential provider, a Winsock provider), it is flagged at Low.

Technical context. What 1.10.0 adds to the reader:

- A value that holds a list is judged element by element (`each`). Before, a list was judged by its first element: a DLL appended after the stock one would have passed.
- The content can be the name of a value or of a subkey instead of the data (`datum`): credential providers, shell service objects and Office add-ins are registered as a key named by a class id or ProgID; shell handlers are named by their default value or by their key.
- Two levels of subkeys (`subsubkeys`): Group Policy scripts are stored per policy object and then per script.
- A bare DLL name in a system list stands for the file of that name in the system folder (`bare`). The known DLL list of a default x64 Windows names files that such a PC does not have; a name without a file loads nothing and is not flagged, and the same name with an unsigned file in the system folder is. This holds for keys of the computer only: whoever can write there can write the system folder too. In a key of the user, a bare name with no file in the system folder stays an unknown file and is flagged.
- For a validly signed target, lying in the user profile does not count against it where software installs per user (`signedAnywhere`): shell extensions, overlays and Office add-ins. OneDrive registers its overlay handlers from the user's AppData.
- A Winsock protocol entry is one binary value. The DLL path is read from its start (`packed`); data that does not begin with something shaped like a DLL path is not listed, instead of being judged on a guess [INFERENCE: the layout of the entry is from memory].
- A class id is resolved among the 32-bit classes first when it comes from a WOW6432Node key.

Required data. The registry, read as an administrator; HKCU is the hive of the signed-in user. File signatures through Get-AuthenticodeSignature. No event log is needed and none is read.

Rows by expectation, of 81 rows over 248 keys: see the table of section 4 for the 56 new ones; `docs/RESEARCH-1.5.md` has the 25 older ones.

## 4. The 56 locations added in 1.10.0

The column "Default" says what a default Windows 10 or 11 holds, and the tag says where that statement comes from. Most tags read "memory": these defaults are not measured. Section 6 says how they become measured, and the rule of each uncertain row accepts Windows-signed content so that a wrong memory shows as a quiet row, not as a false finding.

| Category | Row | First key | Read | Default | Source of the default | Rule | Severity |
|---|---|---|---|---|---|---|---|
| Logon | `policyshell` | `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System (and 1 more)` | Shell | no value | [INFERENCE: memory] | empty; anything is flagged | High |
| Logon | `winlogonextra` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` | Taskman, AppSetup, mpnotify, GinaDLL, System | none of the five values | [INFERENCE: memory] | empty; anything is flagged | High |
| Logon | `winlogonvmapplet` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` | VmApplet | SystemPropertiesPerformance.exe /pagefile | [INFERENCE: memory] | the default is one value; anything else is flagged | High |
| Logon | `tsrunkeys` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run (and 2 more)` | every value | keys empty or absent | [INFERENCE: memory] | empty; anything is flagged | Medium |
| Logon | `rdpinitial` | `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp (and 1 more)` | InitialProgram | empty | [INFERENCE: memory] | empty; anything is flagged | High |
| Logon | `rdpstartup` | `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd` | StartupPrograms | rdpclip | [VERIFIED: the cleanup of Atomic Red Team T1547.001 test 18 writes it back] | the default is one value; anything else is flagged | High |
| Logon | `wincestart` | `HKLM\SOFTWARE\Microsoft\Windows CE Services (and 1 more)` | AutoStartOnConnect, AutoStartOnDisconnect | no value | [INFERENCE: memory] | empty; anything is flagged | Medium |
| Logon | `gpscripts` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\Scripts\Startup (and 7 more)` | Script | no script on a PC without script policies | [INFERENCE: memory] | empty; anything is flagged | Medium (High when users can write the folder) |
| Logon | `iconservicelib` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows` | IconServiceLib | IconCodecService.dll | [INFERENCE: memory] | only Windows components are expected | High |
| Logon | `mstscaddin` | `HKCU\Software\Microsoft\Terminal Server Client\Default\AddIns (and 1 more)` | Name | key absent | [INFERENCE: memory] | only validly signed files are expected | Medium (High when users can write the folder) |
| Explorer | `shelldelayload` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad (and 2 more)` | every value | empty, or entries whose class is no longer registered | [INFERENCE: memory] | only validly signed files are expected; a signed product that is not Windows is a Low review item | High |
| Explorer | `shellserviceobjects` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjects` | every subkey | Windows classes only | [INFERENCE: memory] | only validly signed files are expected | High |
| Explorer | `shellexecutehooks` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks (and 1 more)` | every value name | empty | [INFERENCE: memory] | only validly signed files are expected; a signed product that is not Windows is a Low review item | High |
| Explorer | `sharedtaskscheduler` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler (and 1 more)` | every value name | empty or absent | [INFERENCE: memory] | only validly signed files are expected; a signed product that is not Windows is a Low review item | High |
| Explorer | `iconoverlay` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers` | every subkey | OneDrive and Windows handlers | [INFERENCE: memory] | only validly signed files are expected | Low (High when users can write the folder) |
| Explorer | `shellhandlers` | `HKLM\SOFTWARE\Classes\*\shellex\ContextMenuHandlers (and 35 more)` | every subkey | Windows handlers, plus those of installed software | [INFERENCE: memory] | only validly signed files are expected | Low (High when users can write the folder) |
| Explorer | `mycomputer` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\BackupPath (and 2 more)` | (default) | sdclt.exe, cleanmgr.exe /D %c, dfrgui.exe in the system folder | [VERIFIED: the defaults are the filter of the Sigma rule persistence_mycomputer] | only Windows components are expected | Medium |
| Explorer | `langbaraddin` | `HKLM\SOFTWARE\Microsoft\CTF\LangBarAddin (and 1 more)` | FilePath | empty or absent | [INFERENCE: memory] | only validly signed files are expected | Medium (High when users can write the folder) |
| Internet Explorer | `bho` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects (and 1 more)` | every subkey | the Edge helper that Windows ships (Microsoft-signed) | [INFERENCE: memory] | only validly signed files are expected | Medium (High when users can write the folder) |
| Internet Explorer | `protocolhandler` | `HKLM\SOFTWARE\Classes\PROTOCOLS\Handler (and 3 more)` | CLSID | Windows handlers, plus those of installed software | [INFERENCE: memory] | only validly signed files are expected | Medium (High when users can write the folder) |
| Boot execute | `bootverify` | `HKLM\SYSTEM\CurrentControlSet\Control\BootVerificationProgram` | ImagePath | key absent | [VERIFIED: the cleanup of Atomic Red Team T1547.001 test 19 deletes the key] | empty; anything is flagged | High |
| Boot execute | `scmextension` | `HKLM\SYSTEM\CurrentControlSet\Control` | ServiceControlManagerExtension | absent, or a Windows DLL (scext.dll) on some versions | [INFERENCE: memory, uncertain; the rule accepts a Windows component either way] | only Windows components are expected | High |
| Boot execute | `setupcmdline` | `HKLM\SYSTEM\Setup` | CmdLine | empty outside of setup | [INFERENCE: memory] | only Windows components are expected | High |
| Boot execute | `safebootshell` | `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot` | AlternateShell | cmd.exe | [INFERENCE: memory] | the default is one value; anything else is flagged | High |
| Image hijacks | `aedebug` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug (and 1 more)` | Debugger | no Debugger value until a debugger is installed | [INFERENCE: memory] | only validly signed files are expected | Medium (High when users can write the folder) |
| Image hijacks | `werdebugger` | `HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\Hangs` | Debugger, ReflectDebugger | no value | [INFERENCE: memory] | empty; anything is flagged | High |
| Image hijacks | `dbgmanaged` | `HKLM\SOFTWARE\Microsoft\.NETFramework (and 1 more)` | DbgManagedDebugger | no value until a debugger is installed | [INFERENCE: memory] | only validly signed files are expected | Medium (High when users can write the folder) |
| Image hijacks | `ifeoverifier` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options (and 1 more)` | VerifierDlls | no VerifierDlls value | [INFERENCE: memory] | empty; anything is flagged | Medium |
| Image hijacks | `classcmd-user` | `HKCU\Software\Classes\mscfile\shell\open\command (and 9 more)` | (default) | keys absent for the user | [INFERENCE: memory] | empty; anything is flagged | High |
| Image hijacks | `classcmd-machine` | `HKLM\SOFTWARE\Classes\exefile\shell\open\command (and 5 more)` | (default) | "%1" %* (scrfile: "%1" /S) | [INFERENCE: memory] | the default is one value; anything else is flagged | High |
| Image hijacks | `extclass-user` | `HKCU\Software\Classes\.exe (and 5 more)` | (default) | keys absent for the user | [INFERENCE: memory] | empty; anything is flagged | High |
| Image hijacks | `extclass-machine` | `HKLM\SOFTWARE\Classes\.exe (and 5 more)` | (default) | exefile, comfile, batfile, cmdfile, scrfile, piffile | [INFERENCE: memory] | the default is one value; anything else is flagged | High |
| Image hijacks | `userenvhijack` | `HKCU\Environment` | windir, SystemRoot | neither variable set for a user | [INFERENCE: memory] | empty; anything is flagged | High |
| Image hijacks | `dotnetstartuphook` | `HKCU\Environment (and 1 more)` | DOTNET_STARTUP_HOOKS | not set | [INFERENCE: memory] | empty; anything is flagged | Medium |
| Image hijacks | `sipdll` | `HKLM\SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0\CryptSIPDllCreateIndirectData (and 13 more)` | Dll | WINTRUST.DLL and other Windows DLLs; MSOSIP.DLL with Office | [VERIFIED in part: WINTRUST.DLL and mso.dll are the filter of the Sigma rule sip_persistence] | only validly signed files are expected | High (Critical when users can write the folder) |
| Image hijacks | `trustprovider` | `HKLM\SOFTWARE\Microsoft\Cryptography\Providers\Trust\Certificate (and 15 more)` | $DLL | WINTRUST.DLL and other Windows DLLs | [VERIFIED in part: same filter] | only validly signed files are expected | High (Critical when users can write the folder) |
| Known DLLs | `knowndlls` | `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs` | every value | a list of Windows DLLs; some entries name files an x64 PC does not have | [INFERENCE: memory] | only Windows components are expected | High |
| Known DLLs | `excludeknown` | `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager` | ExcludeFromKnownDlls | no value | [INFERENCE: memory] | empty; anything is flagged | High |
| Winlogon | `credprovider` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers (and 2 more)` | every subkey | Windows providers only | [INFERENCE: memory] | only validly signed files are expected; a signed product that is not Windows is a Low review item | High |
| Winlogon | `gpextension` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions` | DllName | Windows extensions only | [INFERENCE: memory] | only validly signed files are expected; a signed product that is not Windows is a Low review item | High |
| Services | `servicefailure` | `HKLM\SYSTEM\CurrentControlSet\Services` | FailureCommand | no service of Windows has a failure command | [INFERENCE: memory, uncertain; the rule accepts a Windows program either way] | only Windows components are expected | High |
| Services | `perflibrary` | `HKLM\SYSTEM\CurrentControlSet\Services` | Library | counter DLLs of Windows and of installed software | [INFERENCE: memory] | only validly signed files are expected | Medium (High when users can write the folder) |
| Scheduled tasks | `telemetrycmd` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController` | Command | CompatTelRunner.exe and DeviceCensus.exe commands | [VERIFIED: the defaults are the filter of the Sigma rule telemetry_persistence] | only Windows components are expected | High |
| Winsock providers | `winsocknsp` | `HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries (and 1 more)` | LibraryPath | Windows providers only | [INFERENCE: memory] | only validly signed files are expected; a signed product that is not Windows is a Low review item | High |
| Winsock providers | `winsocklsp` | `HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_Catalog9\Catalog_Entries (and 1 more)` | PackedCatalogItem | mswsock.dll entries only | [INFERENCE: memory, including the layout of the packed entry] | only validly signed files are expected; a signed product that is not Windows is a Low review item | High |
| Winsock providers | `autodial` | `HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters` | AutodialDLL | %SystemRoot%\System32\rasadhlp.dll | [VERIFIED: the default is the filter of the Sigma rule persistence_autodial_dll] | only Windows components are expected | High |
| Print monitors | `printprovider` | `HKLM\SYSTEM\CurrentControlSet\Control\Print\Providers` | Name | the two Windows providers | [INFERENCE: memory] | only validly signed files are expected; a signed product that is not Windows is a Low review item | High |
| Print monitors | `faxprovider` | `HKLM\SOFTWARE\Microsoft\Fax\Device Providers` | ImageName | the Windows fax provider | [INFERENCE: memory] | only Windows components are expected | High |
| LSA providers | `securityproviders` | `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders` | SecurityProviders | credssp.dll | [INFERENCE: memory] | only Windows components are expected | High |
| LSA providers | `lsaextension` | `HKLM\SYSTEM\CurrentControlSet\Control\LsaExtensionConfig\LsaSrv` | Extensions | Windows DLLs only | [INFERENCE: memory] | only Windows components are expected | High |
| LSA providers | `ntdsext` | `HKLM\SYSTEM\CurrentControlSet\Services\NTDS` | LsaDbExtPt, DirectoryServiceExtPt | no value on a workstation | [INFERENCE: memory; Enterprise ATT&CK 20.1 does not name the two values] | only Windows components are expected | High |
| Codecs | `drivers32` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Drivers32 (and 2 more)` | every value | Windows codecs only | [INFERENCE: memory] | only validly signed files are expected | Low (High when users can write the folder) |
| Codecs | `fontdrivers` | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers` | every value | empty | [INFERENCE: memory] | only Windows components are expected | High |
| Codecs | `nlsoverride` | `HKLM\SYSTEM\CurrentControlSet\Control\ContentIndex\Language` | StemmerDLLPathOverride, WBDLLPathOverride | no override value | [INFERENCE: memory] | only Windows components are expected | High |
| Office | `outlookhome` | `HKCU\Software\Microsoft\Office\16.0\Outlook\WebView (and 5 more)` | URL | no URL value | [INFERENCE: memory] | empty; anything is flagged | High |
| Office | `officeaddins` | `HKCU\Software\Microsoft\Office\Word\Addins (and 26 more)` | every subkey | add-ins of Office itself and of installed software | [INFERENCE: memory] | only validly signed files are expected | Medium (High when users can write the folder) |

Cross-check of each location against public detection content. The SigmaHQ repository was cloned on 2026-12-04 and the rules under `rules/windows/registry/registry_set` read; the names below are those files without the `registry_set_` prefix [VERIFIED: https://github.com/SigmaHQ/sigma]. Those rules alert on a write to a key. Palisade reads what the key holds now and compares it with the default, so the two answer different questions about the same places; the Sigma filters were useful as a second statement of a few defaults.

- `policyshell`: asep_reg_keys_modification_currentversion (Policies\System\Shell)
- `winlogonextra`: asep_..._currentversion_nt (Taskman, AppSetup); persistence_mpnotify
- `winlogonvmapplet`: asep_..._currentversion_nt (VmApplet)
- `tsrunkeys`: not in the Sigma lists; an Autoruns location from memory
- `rdpinitial`: asep_..._currentcontrolset (InitialProgram)
- `rdpstartup`: asep_..._currentcontrolset (StartupPrograms)
- `wincestart`: asep_..._common (AutoStartOnConnect, AutoStartOnDisconnect)
- `gpscripts`: asep_..._currentversion and asep_..._system_scripts (Startup, Shutdown, Logon, Logoff)
- `bootverify`: not in the Sigma lists; Atomic Red Team T1547.001 test 19
- `scmextension`: not in the Sigma lists
- `setupcmdline`: asep_..._common (SYSTEM\Setup\CmdLine)
- `safebootshell`: asep_..._currentcontrolset (SafeBoot\AlternateShell)
- `aedebug`: aedebug_persistence, which cites Microsoft Learn "Configuring Automatic Debugging"
- `werdebugger`: hangs_debugger_persistence, persistence_reflectdebugger
- `dbgmanaged`: dbgmanageddebugger_persistence
- `ifeoverifier`: persistence_globalflags covers the neighbouring GlobalFlag value
- `classcmd-user`: asep_..._classes covers the class commands in general
- `classcmd-machine`: asep_..._classes (Exefile\Shell\Open\Command)
- `extclass-user`: asep_..._classes (.exe, .cmd)
- `extclass-machine`: asep_..._classes (.exe, .cmd)
- `userenvhijack`: none read
- `dotnetstartuphook`: none read
- `knowndlls`: asep_..._session_manager (KnownDlls)
- `excludeknown`: none read
- `credprovider`: asep_..._currentversion (Credential Providers, PLAP Providers), whose filter lists four Windows providers
- `gpextension`: asep_..._currentversion_nt (GpExtensions)
- `securityproviders`: asep_..._currentcontrolset (SecurityProviders)
- `lsaextension`: persistence_lsa_extension
- `ntdsext`: none in Sigma
- `shelldelayload`: asep_..._currentversion (ShellServiceObjectDelayLoad)
- `shellserviceobjects`: asep_..._currentversion (ShellServiceObjects)
- `shellexecutehooks`: asep_..._currentversion (ShellExecuteHooks)
- `sharedtaskscheduler`: asep_..._currentversion (SharedTaskScheduler)
- `bho`: asep_..._currentversion (Browser Helper Objects)
- `iconoverlay`: asep_..._currentversion (ShellIconOverlayIdentifiers)
- `shellhandlers`: asep_..._classes (ContextMenuHandlers, PropertySheetHandlers, DragDropHandlers, CopyHookHandlers, ColumnHandlers)
- `mycomputer`: persistence_mycomputer
- `protocolhandler`: asep_..._common (Classes\Protocols\Handler)
- `langbaraddin`: asep_..._common (Ctf\LangBarAddin)
- `servicefailure`: none in Sigma; the description of ATT&CK T1574.011 names the FailureCommand value
- `perflibrary`: none in Sigma; the description of ATT&CK T1574.011 names the Performance key
- `telemetrycmd`: telemetry_persistence
- `winsocknsp`: asep_..._winsock2 (NameSpace_Catalog5\Catalog_Entries)
- `winsocklsp`: asep_..._winsock2 (Protocol_Catalog9\Catalog_Entries)
- `autodial`: persistence_autodial_dll; the description of ATT&CK T1574.011 names the value
- `printprovider`: asep_..._currentcontrolset (Print\Providers)
- `faxprovider`: fax_dll_persistance
- `drivers32`: asep_..._currentversion_nt (Drivers32)
- `fontdrivers`: asep_..._currentversion_nt (Font Drivers)
- `iconservicelib`: asep_..._currentversion_nt (Windows\IconServiceLib)
- `nlsoverride`: persistence_natural_language
- `sipdll`: sip_persistence
- `trustprovider`: sip_persistence
- `outlookhome`: persistence_outlook_homepage
- `officeaddins`: asep_..._office (Word, Excel, PowerPoint, Outlook, OneNote, Access Addins)
- `mstscaddin`: none read

Sigma locations that were read and not added, with the reason:

- `Winlogon\AlternateShells\AvailableShells`: the default content on a client is not known to me, and a wrong guess would flag a clean PC. It is recorded by the snapshot only once a row exists, so it is on the list for the first measured baseline. [ASSUMPTION]
- `App Paths`: every installer registers here, so the default is whatever is installed; the snapshot comparison is the right tool for it and a row would list hundreds of entries.
- DirectShow filter categories, IFilter persistent handlers, `Internet Explorer\UrlSearchHooks` and `Desktop\Components`: loaded when a media file is opened, when the indexer meets a file type, or by Internet Explorer itself, which is retired. Left out to keep the list to places that start by themselves.
- `TreatAs` under a class id: the per-user COM override check reads InprocServer32 and LocalServer32 only. A per-user TreatAs redirect is recorded by the snapshot (every default value below a per-user class id) and not judged by the scan.

## 5. Test corpus and results

`tests/asep_harness.py` is the Python port of the reader and the rule, over a fake registry and a table of file signatures. Each case is a small registry with a label written by hand before the port ran: which items must be flagged at which severity, which must be listed without a flag, and nothing else may be listed. Classes: positive (a file or command of the kind an implant would register), negative (what a default Windows or ordinary software leaves there), review (ordinary software reported on purpose at a lower severity), variation (the same written another way), gap (a known miss, kept on record).

Result for 1.10.0: 81 rows, 232 cases (95 positive, 88 negative, 11 review, 35 variation, 3 gap), every case with its labelled verdict, every row with a case that flags it. The first run of the 131 cases written for the new rows gave one difference: the service manager extension was listed when it named a Windows DLL, and the row got `hideStock`.

20 deliberately wrong rules must each fail a case, 7 of them new: a bare name in a system list treated as an unknown file, a bare name in a key of the user taken for the system folder, stock entries listed, a list judged by its first element, a signed file in the profile counted against it, a handler named by its key only, and a script component accepted as a Windows DLL. All 20 are caught.

Two positives come from Atomic Red Team definitions and not from memory:

- T1547.001 test 18 writes the session program value `StartupPrograms` under `Terminal Server\Wds\rdpwd`, with `calc` as its default argument, and its cleanup writes `rdpclip` back [VERIFIED: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1547.001/T1547.001.md, read from a checkout]. That gives both the positive and the default. It is also why the row flags any other content: `calc` is a Windows program.
- T1547.001 test 19 writes `ImagePath` under `Control\BootVerificationProgram` and its cleanup deletes the key [VERIFIED: same file].

Validation on Windows: run those two tests, or write the values by hand, and scan. Expected: `PERS-ASEP` fails with "Remote Desktop session program: calc" and "Boot verification program" at High. `tests/Watched.Tests.ps1` replays all 232 cases against the real functions with the registry and the signatures mocked; it has not run (section 10).

False positives and tuning. A review item is by design: a signed credential provider, Winsock provider, Group Policy extension or delay-load object that is not part of Windows is Low; an unsigned shell extension or codec in Program Files is Low (7-Zip ships an unsigned shell DLL). Developer PCs: a JIT debugger from Visual Studio is listed without a flag when signed; Application Verifier settings are Medium. Managed PCs: Group Policy scripts are Medium, High when the script lies where users can write. There is no per-item accept list yet; the reference snapshot is the way to say "this is my normal" (section 6).

Response. This is the Detection and Analysis phase of NIST SP 800-61. A flagged entry is a lead, not a verdict: note the key, value, file path, signer and file times before changing anything, and keep the file. Rows whose default is "no value" offer Remove value, journaled and restorable. The others say how the entry is removed. If the PC may be part of an incident, capture memory and the registry hives first; removing a value changes evidence.

## 6. What a default installation holds: measured, not remembered

The defaults of section 4 are mostly memory. Memory is the wrong basis for a tool that says "this should not be here", and no Windows ran in the build environment. So 1.10.0 adds the means to measure:

- `-Snapshot` now records two more areas. StartupKey: the raw content of every location of the rules, the 81 rows and 15 more places that code of its own reads (Run keys, Winlogon Shell and Userinit, IFEO, AppInit, LSA packages, netsh helpers, print monitors, time providers, boot execute, per-user COM classes), what ships with Windows included. StartupItem: the command or file and the signature origin behind every service, driver, scheduled task, WMI subscription and Startup folder file.
- Paths into the profile of the signed-in user are written with `%USERPROFILE%`, and the instance suffix of a per-user service is replaced, so that two PCs compare equal where they are equal.
- `-CompareTo` against the snapshot of a clean installation lists, in those two areas, every entry that was added, removed or changed. That list is the drift from a default Windows, and it covers the locations where no rule can know the default (known DLLs removed, App Paths, a changed service DLL).
- A reference saved by an older version has neither area. Both are then named under "NOT COMPARED" instead of every startup entry showing as new.

What would turn the memory into measurement: one snapshot of a clean Windows 11 (and one of Windows 10 22H2), taken elevated right after installation and updates, before any software is installed. The commands, on the clean PC, in Windows PowerShell or PowerShell 7 run as administrator (Palisade runs on Windows only, so there is no macOS or Linux form):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -Snapshot C:\Ref\win11-clean.json
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -NoGui -OutputPath C:\Ref\scan
```

The first file is the baseline. The second run is the test of the rules: on a clean installation `PERS-ASEP` and `PERS-WINLOGON` should pass, and every item they list there is a wrong default in section 4.

Defaults I am least sure of, in the order I would check them: whether a default Windows has a `ServiceControlManagerExtension` value; whether any Windows service has a failure command; which entries the known DLL list holds on each build; the exact set of credential providers and shell service objects; whether the OneDrive Run entry and update task of a new user look as modelled in section 7. [ASSUMPTION]

## 7. Three changes to behaviour that existed

- A Microsoft-signed program in the user's AppData scored 15 for its location alone, which is the threshold of `PERS-RUNKEYS` and `PERS-TASKS`. Windows 10 and 11 set up OneDrive for a new user in exactly that way, with a Run entry and an update task [INFERENCE: memory of a default installation], so a clean PC would have shown two Low findings. Such a program is now not flagged on its location alone (`Test-PlStockUserProgram`): only Microsoft or Windows signatures, only AppData, and only when nothing else counts against the item. A copied script host scores more and stays flagged. Software of other publishers that starts from AppData stays a Low review item, as before.
- A COM class written in .NET names the runtime, mscoree.dll, as its server. That file is a Windows component, so wherever a class id was judged (a .NET profiler class, the COM handler of a task) such a class read as part of Windows. The assembly named by CodeBase is now the file that is judged. A class whose assembly is in the global cache has no CodeBase and still reads as the runtime: a blind spot.
- A class served by scrobj.dll is a script component: the code is the script it names, local or remote. It is never accepted on the signature of scrobj.dll (40 points, above every threshold).

## 8. Locking: what Windows offers, and what was added

### 8.1 Can a registry location be locked against writes?

Yes, per key. A registry key carries a security descriptor; creating, deleting or setting a value needs the right KEY_SET_VALUE on that key and creating a subkey needs KEY_CREATE_SUB_KEY [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights]. Taking those rights away from an account locks the key for it. Three limits:

- The rights are defined on keys. There is no lock for one value [INFERENCE: the page defines no right below the key], so a key that also holds values Windows writes itself cannot be locked without breaking that. The legacy load and run values share their key with the default printer setting, for example [INFERENCE: memory].
- It stops programs running as the signed-in user: with a per-user Run key owned by Administrators and read-only for the user, unelevated malware cannot add itself. It does not stop anything running as an administrator or SYSTEM, because an administrator can take ownership of a key and rewrite its access list [VERIFIED: same page, which describes taking ownership with SE_TAKE_OWNERSHIP_NAME].
- Installers and apps can no longer add or remove their own autostart entry on a locked key, and Microsoft advises additional precautions when editing access lists of files and registry keys [VERIFIED: https://support.microsoft.com/en-US/servicing/Servers/security-guidance/update/security-configuration-guidance-support].

Not built in 1.10.0. It needs a new kind of change in the journal (save the security descriptor of the key, apply, restore it exactly), a fixed list of keys that hold nothing but autostart entries, and tests on a scratch key before it touches a real one. It is planned as 1.11.0. [ASSUMPTION: the lock is opt-in per key and never part of a profile]

The alternative that changes nothing and leaves evidence: an audit entry on the key. With "Set Value" auditing in the key's system access list and the Audit Registry subcategory on, Windows logs event 4657 for every value written, with the old and new data and the process [VERIFIED: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4657]. Also a new kind of change, also not built.

### 8.2 Switches that close a whole mechanism

| Mechanism | What it closes | Source | In Palisade |
|---|---|---|---|
| "Do not process the legacy run list" | Explorer ignores the Run key of the computer (DisableLocalMachineRun) and of the user (DisableCurrentUserRun) | [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-logon] | new: LOCK-RUNLIST |
| "Do not process the run once list" | the RunOnce keys (DisableLocalMachineRunOnce, DisableCurrentUserRunOnce) | [VERIFIED: same page] | new: LOCK-RUNONCE |
| "Allow only per user or approved shell extensions" | Explorer runs only shell extensions on the approved list of the computer or of the user (EnforceShellExtensionSecurity) | [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-windowsexplorer] | new: LOCK-SHELLEXT |
| "Require that application add-ins are signed by Trusted Publisher" | Office loads an add-in only when a trusted publisher signed it (RequireAddinSig) | [VERIFIED: the policy and its value name, from audit files of the Microsoft 365 Apps security baseline at tenable.com/audits; INFERENCE: the key path, by the pattern of the other Trust Center policies] | new: LOCK-OFFICEADDINS |
| "Removable Disks: Deny execute access" | no program starts from a USB drive or memory card (Deny_Execute) | [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-removablestorage] | new: LOCK-USBEXEC |
| "All Removable Storage classes: Deny all access" | removable storage of every class (Deny_All) | [VERIFIED: same page] | new: LOCK-USBALL |
| LSA protection | with RunAsPPL on, LSA loads only plug-ins signed by Microsoft, so an unsigned security package or password filter does not load | [VERIFIED: https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection] | already: CRED-LSAPPL; custom packages blocked by the baseline setting AllowCustomSSPsAPs |
| Controlled folder access | untrusted apps cannot change files in protected folders; folders can be added, subfolders included | [VERIFIED: https://learn.microsoft.com/en-us/defender-endpoint/controlled-folders and https://learn.microsoft.com/en-us/defender-endpoint/customize-controlled-folders] | already: AV-CFA for the switch. Adding the Startup folders to the protected list is not built (below) |
| Attack surface reduction rule for WMI subscriptions | new permanent WMI subscriptions | catalog entry ASR-WMIPERSIST | already |
| Memory integrity, Smart App Control, Windows Script Host off, Point and Print restricted, AutoRun off, Office macro blocks | unsigned kernel code, untrusted apps, script hosts, printer drivers, removable-media autostart, macros | catalog entries PLAT-HVCI, PLAT-SAC, EXEC-WSH, NET-POINTPRINT, EXEC-AUTORUN, EXEC-OFFICEMACRO, EXEC-OFFICEVBA | already |
| AppLocker, App Control for Business | which programs, scripts, installers and DLLs may run at all. AppLocker policies are enforced on every edition of Windows 10 version 2004 and later and of Windows 11 | [VERIFIED: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/requirements-to-use-applocker] | state only: PLAT-APPCONTROL. Not offered as a switch (below) |

### 8.3 The six added, and what each costs

All six are in the new category Lockdown (opt-in). None is in a profile. A setting that is not set reads as Info, the Hardened box sets it, and unticking the box removes the policy value again.

- LOCK-RUNLIST. Nothing starts from the Run keys: OneDrive, the Windows Security tray icon, updaters, most tray programs. Services, tasks and the Startup folder keep running. The policy text speaks of the run lists of Windows Vista and earlier; that Explorer on Windows 10 and 11 still honours the two values is [INFERENCE: memory], and the first thing to confirm on a VM: set it, sign out and in, and see whether a Run entry starts.
- LOCK-RUNONCE. Installers that finish after a restart through RunOnce stay unfinished. Meant to be turned off while software is installed.
- LOCK-SHELLEXT. The policy is a user policy. The approved list of the user can be written without administrator rights, so this closes extensions registered for the whole computer and not ones a program adds for its own user.
- LOCK-OFFICEADDINS. Applies only where Office is installed. Unsigned add-ins stop loading.
- LOCK-USBEXEC and LOCK-USBALL. Apply after a restart [VERIFIED: the removable storage policy page says a change of access rights takes effect at restart unless a reboot is forced].

### 8.4 Looked at and not added, with the reason

- The Startup folders as protected folders of controlled folder access. It is the supported way to lock those two folders against untrusted programs. Palisade has no kind of setting for "one more entry in a Defender list", and the per-user folder is a different path for every account. Next to the access-list lock in 1.11.0. By hand, as administrator: `Add-MpPreference -ControlledFolderAccessProtectedFolders "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup","$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"` [VERIFIED: the cmdlet and parameter, customize-controlled-folders page; INFERENCE: that the Startup folders are useful targets].
- AppLocker and App Control for Business as a switch. They are the strongest lock on the list and the one most able to stop a PC from working: an enforced rule set that leaves out something Windows or an installed product needs blocks it at once. A policy has to be built for the PC, run in audit mode and read before it is enforced. That is a workflow, not a tick box. [INFERENCE: product knowledge]
- Registry audit entries and the access-list lock: section 8.1.

## 9. Blind spots

- No rule knows what software the owner installed on purpose. A signed implant, or one that reuses a signed program, passes every signature rule here, as it would in Autoruns with "hide signed entries" on.
- DLL search-order hijacking leaves no startup location: a DLL planted beside a program is loaded without any registry entry. Out of scope for a reader of locations.
- Not read at all: BITS jobs, PowerShell profile files, the files in the Word and Excel startup folders, printer driver files, Outlook rules and forms (they live in the mailbox), browser extensions, WMI subscriptions outside root\subscription, per-service environment variables.
- An Office add-in registered inside the Click-to-Run registry of Office resolves to no class and is not listed. A VSTO add-in is registered by a manifest, not a class id, and is not judged.
- HKCU is the hive of the signed-in user only. Other profiles on the PC are not loaded.
- A kernel-mode rootkit, or code already running as SYSTEM that filters registry reads, can hide anything read here.

## 10. Self-review

Assumptions. The defaults tagged "memory" in section 4. That the first key and value names of each row are right: 44 of the 56 were found in a Sigma rule; the 12 that were not rest on another source or on memory. Another source: the boot verification program (the Atomic Red Team test), the service failure command and the counter DLLs (the description of ATT&CK T1574.011 names both). Memory only: the Terminal Server install-mode Run keys, the service manager extension, the two environment rows, the known DLL exclusion, the verifier DLL value, the Remote Desktop client add-ins, the two NTDS values (Enterprise ATT&CK 20.1 does not name them), and the per-user commands for Windows file types. A wrong key name reads nothing: the row is then quiet, and the coverage claimed for it is false.

Failure modes. A stock entry whose file is not signed as a Windows component on some build would show as a finding on a clean PC. A stock value with a syntax the path reader does not expect would resolve to no file and be flagged under a trust rule. Both are what the clean-VM scan of section 6 exists to find. The snapshot runs the service, driver and task collectors inside the snapshot job for the first time; a failure there is caught per collector and the area is marked as not read.

What ran. The Python port over 232 labelled cases, the static checks of the build, and nothing else: PowerShell does not run in the build environment, so neither the new reader, nor the snapshot areas, nor the six policies have run on Windows. The Pester suite replays the corpus on Windows and holds 11 new tests for the readers and the snapshot.

## 11. References

- Autoruns: https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns
- Registry key security and access rights: https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights
- Security configuration guidance support (access-list edits): https://support.microsoft.com/en-US/servicing/Servers/security-guidance/update/security-configuration-guidance-support
- Policy CSP, ADMX_Logon: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-logon
- Policy CSP, ADMX_WindowsExplorer: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-windowsexplorer
- Policy CSP, ADMX_RemovableStorage: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-removablestorage
- LSA protection: https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection
- Controlled folder access: https://learn.microsoft.com/en-us/defender-endpoint/controlled-folders and https://learn.microsoft.com/en-us/defender-endpoint/customize-controlled-folders
- AppLocker requirements: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/requirements-to-use-applocker
- Event 4657: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4657
- Atomic Red Team, T1547.001: https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1547.001/T1547.001.md
- SigmaHQ rules: https://github.com/SigmaHQ/sigma (rules/windows/registry/registry_set)
- Microsoft 365 Apps security baseline, as audited: https://www.tenable.com/audits (items "Require that application add-ins are signed by Trusted Publisher")
- Earlier rows and their sources: docs/RESEARCH-1.5.md
