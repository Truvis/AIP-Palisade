# Research for 1.15.0: where programs, data and accounts hide, and the signs of a rootkit

Two messages: "Is there any other security scans and checks we could do? rootkit checks? can we research forums and articles on where bad things can hide and do a scan against them?" and "include the vulnerable driver list too".

Palisade already read the startup and load locations by the yardstick of Sysinternals Autoruns (RESEARCH-1.10.md). This release adds the places that list does not cover, which are documented in MITRE ATT&CK, Microsoft's pages and the research named with each, and the cross-checks that show a rootkit. Every part only reads. Each place below gives what is read, when it is a finding, and the sources.

Tags follow the project convention: [VERIFIED: source] where the fact was read in the source named, [INFERENCE: basis] where it follows from how Windows works or was read on the test PC (a Windows 10 Pro 22H2 VM). The ATT&CK ids were checked against `tools/attack_enterprise.json` (Enterprise ATT&CK v20.1); T1562 and T1070.001 are revoked there, and their successors T1685 and T1685.005 are used.

## The new part of the inventory: Hiding places

`Get-PlInvHiding` in `src/61_hiding.ps1` runs fifteen parts, each in its own try/catch: a part that fails marks only its own checks as not evaluated (`Add-PlInvError`), and the others still run. On the test PC the part takes 9 s in PowerShell 7 and 13 s in Windows PowerShell 5.1; the registry walk is most of it.

### BITS jobs (PERS-BITS, T1197)

- Read: `Get-BitsTransfer -AllUsers` when elevated (the parameter needs an administrator), the user's own jobs otherwise. [VERIFIED: Microsoft Learn, Get-BitsTransfer: "This parameter requires administrative credentials."]
- Finding: a job with a notify command (SetNotifyCmdLine), High: BITS runs that program when the transfer completes or fails. A job that downloads a program into a folder users can write, Medium. [VERIFIED: ATT&CK T1197 names SetNotifyCmdLine] [INFERENCE: the second rule]
- Not a finding: the jobs of Windows Update, Edge and other updaters, which download to their own folders and name no command.

### PowerShell profiles (PERS-PSPROFILE, T1546.013)

- Read: the four profile paths of PowerShell 7 ($PSHOME\Profile.ps1, $PSHOME\Microsoft.PowerShell_profile.ps1, and Profile.ps1 and Microsoft.PowerShell_profile.ps1 under Documents\PowerShell), the same under System32\WindowsPowerShell\v1.0, SysWOW64\WindowsPowerShell\v1.0 and Documents\WindowsPowerShell for Windows PowerShell 5.1, the ISE and VS Code host names, for the current user and, elevated, every profile in ProfileList. [VERIFIED: about_Profiles lists the PowerShell 7 paths] [INFERENCE: the 5.1 paths, which the fetched version of the page does not list]
- Finding: a profile for all users, Medium (it runs in every session, administrators' included); a profile whose first 16 KB the command-line rules score as malware-like, Medium.

### Shortcuts (PERS-SHORTCUTS, T1547.009, T1176.001)

- Read: the .lnk files on the user's and the common desktop, in both Start menus and under Quick Launch, where the taskbar keeps its pins, with the Shell.Application object.
- Finding: a shortcut to a browser (Chrome, Edge, Brave, Vivaldi, Opera, Chromium) with a switch such as `--load-extension`, `--disable-extensions-except` or `--remote-debugging-port`, High (it is also a PERS-BROWSEREXT finding); a shortcut to a script host (powershell, cmd, wscript, mshta and the like) whose arguments the command-line rules score, Medium. [VERIFIED: ATT&CK T1547.009 and T1176.001]

### Browser extensions (PERS-BROWSEREXT, T1176.001)

- Read, for Chrome, Edge, Brave and Chromium: the ExtensionInstallForcelist policy (HKLM and HKCU), the Extensions registry keys (HKLM\Software\Google\Chrome\Extensions and its Wow6432Node twin, the same for the other browsers), and the `extensions.settings` of each profile's Preferences and Secure Preferences.
- Finding: a forced or registry-installed extension whose update address is not the Chrome Web Store or Edge Add-ons, or that is installed from a file, High; one from the store but forced, Medium (users cannot remove it); an extension of location 4 (unpacked) or 8 (command line), High.
- Sources: [VERIFIED: Chrome for Developers, Install extensions: the two registry keys and the update_url value; "On Windows and macOS, the update_URL must point to the Chrome Web Store."] [VERIFIED: Chromium `extensions/common/mojom/manifest.mojom`, ManifestLocation: kInternal 1, kExternalPref 2, kExternalRegistry 3, kUnpacked 4, kComponent 5, kExternalPrefDownload 6, kExternalPolicyDownload 7, kCommandLine 8, kExternalPolicy 9, kExternalComponent 10; the preference key is "location"] [INFERENCE: the policy key and its "id;update address" entries (the Chrome Enterprise page did not load), and that Preferences keep the extensions under extensions.settings]

### Port forwarding (PERS-PORTPROXY, T1090.001)

- Read: HKLM\SYSTEM\CurrentControlSet\Services\PortProxy, the v4tov4, v4tov6, v6tov4 and v6tov6 keys.
- Finding: a rule that passes connections from the network on to another computer, High (this PC is a relay); any other rule, Medium. A default Windows has none.
- Sources: [VERIFIED: Microsoft Learn, netsh interface portproxy: the four kinds of rule] [INFERENCE: that the IP Helper service forwards and keeps the rules under that key]

### Hidden accounts (PERS-HIDDENACCT, T1564.002, T1036.010)

- Read: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList, and the local accounts.
- Finding: a local account with the value 0 there, or a name ending in `$`: High when enabled, Medium when disabled. [VERIFIED: ATT&CK T1564.002 names the UserList value]

### Remote sign-in (PERS-REMOTE, T1098.004, T1505.005, T1021.001, T1021.004)

- Read: `%ProgramData%\ssh\administrators_authorized_keys` and each profile's `.ssh\authorized_keys` (as fingerprints, never the keys), the DefaultShell value under HKLM\SOFTWARE\OpenSSH, the ServiceDll of TermService, and the Shadow policy of Remote Desktop.
- Finding: a key that signs in as an administrator, High, as another user, Medium; a DefaultShell that is not a Windows shell, High; a ServiceDll other than termsrv.dll (RDP Wrapper and its kind), High; Shadow 2 or 4 (control or view a session without the user's permission), Medium.
- Sources: [VERIFIED: Microsoft Learn, OpenSSH Server configuration: "If the user belongs to the administrator group, %programdata%/ssh/administrators_authorized_keys is used instead"; the default AuthorizedKeysFile is .ssh/authorized_keys; DefaultShell is a string value under HKEY_LOCAL_MACHINE\SOFTWARE\OpenSSH] [VERIFIED: ATT&CK T1098.004, T1505.005] [INFERENCE: the meaning of the Shadow values]

### Alternate data streams and hidden files (PERS-ADS, T1564.004, T1564.001)

- Read: the folders themselves and their top level: the Startup folders, Public, ProgramData, the temporary folders, AppData, the profile and the desktop, up to 3,000 entries each.
- Finding: a stream that holds a program (MZ) or a script, High; another stream of a name programs do not write, Medium (Zone.Identifier, SmartScreen, the sync clients' and other common names are skipped); a program file marked hidden and system, Medium, High in a Startup folder.

### Office (PERS-OFFICE, T1137.001, T1137.006)

- Read: Word's STARTUP and Excel's XLSTART folders of the user and of the Office installation; Normal.dotm (does it hold vbaProject.bin); Outlook's VbaProject.OTM and LoadMacroProviderOnBoot; the Trust Center values AccessVBOM, VBAWarnings and Outlook's Level, in the user's keys and policies.
- Finding: an add-in DLL (.wll, .xll) in a start folder, High, another file there, Medium; macros in Normal.dotm, High; Outlook macros loaded at start, High; VBAWarnings 1 or Outlook Level 1 (every macro runs), High; AccessVBOM 1, Medium. The values can be put back from their rows. The Office test key and the COM add-ins stay with the startup locations (PERS-ASEP).
- Sources: [VERIFIED: ATT&CK T1137.001, T1137.006] [INFERENCE: the folder names, the values and their meanings]

### Early boot (PERS-EARLYBOOT, T1542.001, T1688, T1037)

- Read: `%windir%\Setup\Scripts\SetupComplete.cmd` and `ErrorHandler.cmd`; `System32\wpbbin.exe`; the services under SafeBoot\Minimal and SafeBoot\Network; SafeBoot\AlternateShell; PendingFileRenameOperations.
- Finding: a Setup script, Medium (with the hits of its text); a WPBT program, Medium, High when unsigned; a Safe Mode service of a program that is unsigned or in a folder users can write, High; an AlternateShell other than cmd.exe, High, with an action that puts cmd.exe back; a file of a folder users can write set to replace a file under the Windows folder at the next restart, High.
- Sources: [VERIFIED: Microsoft Learn, Add a custom script to Windows Setup: SetupComplete.cmd runs with local system permission after installation, ErrorHandler.cmd when Setup hits a fatal error] [VERIFIED: Eclypsium, "Everyone Gets a Rootkit": the WPBT binary is stored in System32 and run at start, and there is no official way to switch it off] [VERIFIED: ATT&CK T1542.001, T1688] [INFERENCE: the file name wpbbin.exe, which no fetched page confirmed]

### Defense tampering (PERS-EVASION, T1685)

- Read: COMPlus_ETWEnabled and DOTNET_ETWEnabled in the machine and user environments and in the Environment value of each service; ETWEnabled under HKLM\SOFTWARE\Microsoft\.NETFramework; the AMSI providers; the App Control policy files.
- Finding: .NET event tracing switched off, High; an AMSI provider without a DLL, Medium, with a DLL that is not signed, High; SiPolicy.p7b, Medium (expected where an organization deploys App Control). The active policies in CiPolicies\Active are listed without a finding.
- Sources: [VERIFIED: Microsoft Learn, AMSI developer audience: providers enroll under HKLM\SOFTWARE\Microsoft\AMSI\Providers, their COM class under HKLM\SOFTWARE\Classes\CLSID] [INFERENCE: the ETWEnabled names]

### Phantom DLLs (PERS-DLLHIJACK, T1574.001)

DLLs that a Windows program loads by name although Windows does not ship them. A file of that name where the program looks first runs inside it. Only names with research of their own are listed; HijackLibs (GPLv3) was used to cross-check names, and none of its data is copied.

| DLL | Where | Loaded by | Source |
|---|---|---|---|
| wlbsctrl.dll | System32 | IKE and AuthIP IPsec Keying Modules (SYSTEM) | https://posts.specterops.io/lateral-movement-scm-and-dll-hijacking-primer-d2f61e8ab992 |
| WptsExtensions.dll | System32 | Task Scheduler (SYSTEM) | http://remoteawesomethoughts.blogspot.com/2019/05/windows-10-task-schedulerservice.html |
| TSMSISrv.dll | System32 | Remote Desktop Configuration (SYSTEM) | https://www.gendigital.com/blog/insights/research/png-steganography-hides-backdoor |
| TSVIPSrv.dll | System32 | Remote Desktop Configuration (SYSTEM) | https://blog.fox-it.com/2025/09/01/three-lazarus-rats-coming-for-your-cheese/ |
| cdpsgshims.dll | System32 | Connected Devices Platform service | https://itm4n.github.io/cdpsvc-dll-hijacking/ |
| oci.dll | System32 | Distributed Transaction Coordinator (msdtc.exe) | https://www.trustwave.com/en-us/resources/blogs/spiderlabs-blog/backdoor-at-the-end-of-the-icmp-tunnel/ , https://www.crowdstrike.com/blog/4-ways-adversaries-hijack-dlls/ |
| wow64log.dll | System32 | the WOW64 layer of every 32-bit program | https://waleedassar.blogspot.com/2013/01/wow64logdll.html |
| fxsst.dll | Windows folder | explorer.exe (search order: its own folder before System32) | https://www.fireeye.com/blog/threat-research/2011/06/fxsst.html/ |

- Finding: such a file that neither Windows nor Microsoft signed, High. fxsst.dll in System32 is the real one (read on the test PC) and is not looked at.

### Named pipes (PERS-PIPES, T1559, T1055)

- Read: the open pipes, `\\.\pipe\` listed with System.IO.Directory.
- Finding: a pipe named by one of four Sigma rules, High. Each item names the rule, its id and its authors, as the Detection Rule License 1.1 asks of messages based on matches; `docs/THIRD-PARTY-NOTICES.md` gives the rules, their authors and files. The patterns are matched from the start of the name; the generic patterns that end in hex digits are anchored at the end too, and only the exact demo names are taken from "CobaltStrike Named Pipe Patterns". On the test PC none of its 93 pipes matched, among them stock names such as `CatalogChangeListener-3a0-0`.
- Sources: [VERIFIED: the four rule files in SigmaHQ/sigma, rules/windows/pipe_created, and the license text, DRL 1.1]

### The registry (PERS-REGHIDE, T1027.011, T1112)

- Read: HKCU\Software whole; HKLM\SOFTWARE without its Microsoft and Classes keys (and their Wow6432Node twins), whose size would take minutes; the Services key three levels deep. The walk stops at 30 s and then says how far it got (an error on the check, not a pass). On the test PC: 22,951 keys and 66,082 values under HKCU\Software.
- Finding: a value that holds a program (MZ with a PE header), a program in base64 or in hex, or text of 256 characters or more that the command-line rules score at 40 or more, High; a block of base64 of 64 KB or more, Medium; a key name with a control character, which regedit cannot show (Poweliks began its name with a NUL), High.
- Sources: [VERIFIED: ATT&CK T1027.011, T1112] [INFERENCE: the thresholds, set so that none of the eight values over 20 KB on the test PC (cached JSON, printer capabilities, icon streams) matches]

### Rootkit cross-checks (PERS-ROOTKIT, T1014, T1553.006)

A user-mode rootkit hides by changing what the programs it has entered see. What it cannot hide as easily is that two views disagree.

- The configuration key of r77, HKLM\SOFTWARE\$77config, Critical; when the key opens by name but is missing from the list of HKLM\SOFTWARE, the detail says the rootkit is active. [VERIFIED: the r77 project page, https://github.com/bytecode77/r77-rootkit: the $77 prefix hides files, processes and keys, and its configuration lives in that key]
- The process lists of WMI and of this PowerShell, each read twice: a process that one sees both times and the other misses both times, High.
- The owners of TCP connections and UDP endpoints: a process that no list shows, read again to rule out one that just started, High. Since 1.35.1 without the connections Windows is still closing, which keep the id of a program that has ended (R-565 in docs/REVIEW.md).
- The options the running kernel started with (SystemStartOptions): TESTSIGNING or the integrity checks off, High; kernel debugging, Medium. [VERIFIED: Microsoft Learn, the TESTSIGNING boot option: "By default, Windows doesn't load test-signed kernel-mode drivers."]
- A driver that runs and whose file is not on disk, Medium (in the Drivers part; Process Explorer and some other tools do this too).

What it does not do: read memory, the raw disk or kernel structures. A kernel rootkit that hides from every view alike is not found this way; that takes an offline scan.

## Additions to other parts

### Processes posing as Windows programs (PERS-MASQUERADE, T1036.005)

- A process named like one of 22 Windows programs (smss, csrss, wininit, winlogon, services, lsass, svchost, explorer, wmiprvse and others) that runs from another folder, High.
- svchost.exe not started by services.exe, lsass.exe or services.exe not started by wininit.exe, High; only when the parent is older than the child, so a reused process id does not count.
- A name one letter away from one of them, nine characters or longer, that Microsoft did not sign (scvhost.exe, svhost.exe), High.
- [VERIFIED: ATT&CK T1036.005] [INFERENCE: the folders and parents, read on the test PC]

### Known vulnerable and malicious drivers (PERS-VULNDRV, T1068, T1014, T1543.003)

- The list: LOLDrivers, https://www.loldrivers.io/api/drivers.csv, read on 2026-12-11 (Last-Modified 2026-12-07): 708 drivers, 121 of them malicious, 4,147 hashes of known samples. `tools/import_loldrivers.py` keeps the first 16 hex digits of each SHA-256 and Authenticode SHA-256; the build packs them as 10-byte records (8 bytes of hash, 2 of index), 55 KB in base64. Apache License 2.0. To refresh: download the CSV into a folder of its own and run `python -I tools/import_loldrivers.py <csv> --last-modified "<header>"`.
- Every driver the service manager knows is looked up, started or not: a driver that is installed can be started by anyone who can start a service. Its SHA-256 is looked up, and its Authenticode hash, the hash of the file without its signature, which stays the same when a driver is signed again. Files over 256 MB are skipped.
- Finding: malicious, Critical; vulnerable and loaded, High; vulnerable and installed, Medium. The detail links the driver's page on loldrivers.io and names Microsoft's vulnerable driver blocklist (PLAT-VDB).
- [VERIFIED: the Authenticode hash as computed here matched `Get-AppLockerFileInformation` on 27 of 27 files on the test PC; AppLocker file hash rules use the Authenticode hash (Microsoft Learn)] On the test PC its 367 driver files were hashed in 570 ms; none is on the list.

### Keyboard and mouse filter drivers (PERS-DRIVERS, T1056.001)

- The UpperFilters and LowerFilters of the keyboard ({4d36e96b-e325-11ce-bfc1-08002be10318}) and mouse ({4d36e96f-e325-11ce-bfc1-08002be10318}) classes. A driver there sees every key press or movement. Windows' and Microsoft's are skipped; another maker's signed through Microsoft's hardware program is listed; one that is not, High. [INFERENCE: the class GUIDs, read on the test PC]

### Cleared event logs (LOG-CLEARED, T1685.005)

- Event 1102 in the Security log (elevated only) and 104 of Microsoft-Windows-Eventlog in the System log, the newest 20 of each, with the account and the log. Within 30 days, High; older, Medium. [VERIFIED: Microsoft Learn, event 1102, "The audit log was cleared", channel Security] [INFERENCE: event 104 in the System log]

### COM (PERS-COM, T1546.015)

- A per-user TreatAs on a class the machine registers, and a ScriptletURL, High.
- A per-user type library whose file is a script moniker, an address, a UNC path or a .sct, .js, .vbs or .wsc file, High (every program that loads the library runs it). [INFERENCE, after https://specterops.io/blog/2025/05/28/revisiting-com-hijacking/]

### Boot execute

- BootExecuteNoPnpSync, SetupExecuteNoPnpSync and PlatformExecute join BootExecute, SetupExecute, Execute and S0InitialCommand under the Session Manager (PERS-ASEP). [INFERENCE: values Autoruns lists on later Windows; none is set on the test PC]

## What was looked at and left out

- WMI, Run keys, services, tasks, Winlogon, IFEO and the other Autoruns locations: covered since 1.10.0.
- Firefox add-ons: Firefox keeps them in its own profile format; left for later.
- Office add-ins registered in the registry: covered as COM and startup locations.
- windowscoredeviceinfo.dll, wlanhlp.dll, ualapi.dll, phoneinfo.dll and edgegdi.dll as phantom DLLs: no source of the kind the table needs was found.
- Raw disk, memory and kernel structures: out of reach of a PowerShell script that only reads through Windows.
