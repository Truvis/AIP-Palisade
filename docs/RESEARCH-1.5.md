# Research notes for 1.5.0: Windows versions, risky apps and components, rogue startup items

Working notes. Every statement carries a tag: [VERIFIED: source], read on 2026-12-03 unless another date is given; [INFERENCE: basis]; [ASSUMPTION: basis]; [SPECULATION]. Sources are paraphrased, not quoted. Where two sources disagree, both are shown.

## 1. Windows 10 and 11: releases, editions and what Palisade does with them

### 1.1 Releases and end of security updates

Microsoft's lifecycle pages give end dates as an instant in Pacific Time (6:59:59 AM on the following day when rendered in UTC), so a page can show a date one day later than the release-health pages. The release-health dates are used here. [VERIFIED: https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-and-education shows "10/15/2025 6:59:59 AM" for a release its own text says ends on October 14, 2025]

Windows 11. [VERIFIED: https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client]

| Version | Build | Available | End: Home, Pro | End: Enterprise, Education, IoT Enterprise |
|---|---|---|---|---|
| 26H2 | 26300 | 2026-09-29 | 2028-10-10 | 2029-10-09 |
| 26H1 | 28000 | 2026-02-10 | 2028-03-14 | 2029-03-13 |
| 25H2 | 26200 | 2025-09-30 | 2027-10-12 | 2028-10-10 |
| 24H2 | 26100 | 2024-10-01 | 2026-10-13 | 2027-10-12 |
| 23H2 | 22631 | 2023-10-31 | ended (2025-11-11) | 2026-11-10 |
| 22H2 | 22621 | | ended (2024-10-08) | ended (2025-10-14) |
| 21H2 | 22000 | | ended (2023-10-10) | ended (2024-10-08) |

- Windows 11 releases once a year; Home and Pro editions get 24 months, Enterprise and Education 36. [VERIFIED: https://learn.microsoft.com/en-us/lifecycle/faq/windows]
- Editions Microsoft lists: Home, Pro, Pro Education, Pro for Workstations, SE, Enterprise, Enterprise multi-session, Education, IoT Enterprise. [VERIFIED: same page]
- 22H2 and 21H2 rows: [INFERENCE: no longer on the supported-versions page; dates kept from the table Palisade already shipped, which was read from that page while they were listed]
- 26H1 (build 28000) is listed as a General Availability release with its own dates; the page says nothing about which devices get it. That it ships on new Arm devices only is [ASSUMPTION: from the name in Palisade's table, "new silicon only"; not confirmed on a Microsoft page in this round].

Windows 11 LTSC. Enterprise LTSC 2024 (build 26100): 2029-10-09. [VERIFIED: supported-versions page] IoT Enterprise LTSC 2024: mainstream 2029-10-09, extended 2034-10-10. [VERIFIED: https://learn.microsoft.com/en-us/lifecycle/products/windows-11-iot-enterprise-ltsc-2024, shown there as 10/10/2029 and 10/11/2034 at 6:59:59 AM]

Windows 10. Build numbers [VERIFIED: https://learn.microsoft.com/en-us/windows/release-health/release-information]; dates [VERIFIED: https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro and https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-and-education, minus the rendering day].

| Version | Build | End: Home, Pro | End: Enterprise, Education |
|---|---|---|---|
| 22H2 | 19045 | 2025-10-14 | 2025-10-14 |
| 21H2 | 19044 | 2023-06-13 | 2024-06-11 |
| 21H1 | 19043 | 2022-12-13 | 2022-12-13 |
| 20H2 | 19042 | 2022-05-10 | 2023-05-09 |
| 2004 | 19041 | 2021-12-14 | 2021-12-14 |
| 1909 | 18363 | 2021-05-11 | 2022-05-10 |
| 1903 | 18362 | 2020-12-08 | 2020-12-08 |
| 1809 | 17763 | 2020-11-10 | 2021-05-11 |
| 1803 | 17134 | 2019-11-12 | 2021-05-11 |
| 1709 | 16299 | 2019-04-09 | 2020-10-13 |
| 1703 | 15063 | 2018-10-09 | 2019-10-08 |
| 1607 | 14393 | 2018-04-10 | 2019-04-09 |
| 1511 | 10586 | 2017-10-10 | 2017-10-10 |
| 1507 | 10240 | 2017-05-09 | 2017-05-09 |

Windows 10 LTSB and LTSC. [VERIFIED: supported-versions page]

| Release | Build | Enterprise | IoT Enterprise |
|---|---|---|---|
| LTSC 2021 | 19044 | 2027-01-12 (no extended support) | 2032-01-13 |
| LTSC 2019 | 17763 | 2029-01-09 | 2029-01-09 |
| LTSB 2016 | 14393 | 2026-10-13 | 2026-10-13 |
| LTSB 2015 | 10240 | 2025-10-14 [INFERENCE: from memory of the lifecycle page; the release-information page shows its last update in 2025] | |

Extended Security Updates for Windows 10 22H2. Windows 10 ended on 2025-10-14; ESU is a paid program for individuals and organisations that delivers Critical and Important security updates only. [VERIFIED: https://learn.microsoft.com/en-us/lifecycle/faq/windows] The consumer program, first one year to 2026-10-13, was extended on 2026-06-25 to 2027-10-12; the commercial program runs in yearly steps to 2028-10-10. [VERIFIED as secondary reporting of a Microsoft notice: https://bleepingcomputer.com/news/microsoft/microsoft-quietly-extends-free-windows-10-esu-support-to-october-2027 and https://www.helpnetsecurity.com/2026/06/26/microsoft-windows-10-free-security-updates-esu-program/; the Microsoft pages read in this round give no ESU end dates] Palisade cannot tell whether a PC is enrolled, so a 22H2 PC is reported as out of support with the ESU dates in the detail.

### 1.2 What changed in Palisade

- `$script:PlReleaseTable` lists every Windows 10 release from 1507 on, so an old build is reported as out of support since its date and not as unknown.
- A column `IotLtsc` holds the ten-year dates of IoT Enterprise LTSC 2021 and 2024. Before, an IoT Enterprise LTSC 2021 PC would have been reported as out of support from 2027-01-12, five years early.
- A build that is not in the table is reported as newer than this version of Palisade knows (or an Insider build) when it is above the newest release.
- `tests/soft_harness.py` checks the table at build time (builds listed once, dates that are dates and Patch Tuesdays, no edition ending before Home and Pro), and `tests/Software.Tests.ps1` runs the support check for fifteen build and edition pairs with the clock fixed at 2026-12-03.

### 1.3 Settings that depend on the release or edition

What the catalog already limits (58 curated checks and the 338 baseline checks carry a condition): the baseline pack and the ASR rules are not offered on Home; Credential Guard is offered on Enterprise, Education and LTSC only; eight checks need a minimum build (sudo, Recall, Administrator Protection, SMB NTLM blocking, Windows protected print, VBScript as a feature on demand: 26100; NetBIOS name resolution policy: 22000; WPAD: 17763); six apply to domain-joined PCs only.

Open: a per-check audit of the 215 curated checks against Microsoft's "what's new" and deprecation pages for each release has not been done in this round. [ASSUMPTION: the conditions above are right; they were set when each check was written] What protects against a wrong or missing condition is the engine's own behaviour, which this round did not change: a setting whose property does not exist on this Windows version is read as "not set" and shown as Warn, and a write to it fails and is reported as failed, never as applied.

## 2. Rogue startup items: locations that are normally empty or fixed

Written in the order of an alerting and detection strategy: what it is for, what it reads, how it decides, what it was run against, and what it misses.

### 2.1 Goal

List, and flag where the rule says so, anything in the places where Windows starts or loads code and where a stock Windows has nothing, or one known content. The check is `PERS-ASEP` (and `PERS-WINLOGON` for the two Winlogon rows, `PERS-TASKS` for hidden tasks). It is a point-in-time read of the registry, not event monitoring: it answers "is something there now".

### 2.2 Categorisation

Persistence, privilege escalation and credential access: T1037.001, T1547.001, T1547.004, T1547.014, T1546.001, T1546.002, T1546.011, T1137.002, T1574.012, T1574.014, T1556.008, T1053.005.

### 2.3 Locations, the normal content, and the source for each

Palisade already listed services (with svchost ServiceDll), drivers, scheduled tasks, Run and RunOnce keys, Startup folders, Winlogon Shell and Userinit, IFEO debuggers and SilentProcessExit monitors, accessibility binaries, AppInit and AppCert DLLs, LSA packages, netsh helpers, print monitors and processors, time providers, Session Manager boot commands, per-user COM overrides, WMI subscriptions and root certificates. The table is what 1.5.0 adds. The rows are data: `ASEP` in `tools/rules_src.py`.

| Location | Normal | Technique and reported use | Source | Palisade offers |
|---|---|---|---|---|
| `HKCU\Environment\UserInitMprLogonScript` | absent | T1037.001: an APT28 loader, Cobalt Group | [VERIFIED: https://attack.mitre.org/techniques/T1037/001/ v1.0] | Remove value |
| `Active Setup\Installed Components\<id>\StubPath` (64 and 32 bit) | commands of Windows, Edge, Chrome and other installed software | T1547.014: PoisonIvy, Tropic Trooper | [VERIFIED: https://attack.mitre.org/techniques/T1547/014/ v1.1] | Remove value |
| `RunOnceEx\<n>` and `RunOnceEx\<n>\Depend` (HKLM, HKCU, 32 bit) | absent (not created by default since Vista) | T1547.001; the Depend form is the example on the technique page | [VERIFIED: https://attack.mitre.org/techniques/T1547/001/ v2.1] | Remove value |
| `RunServices`, `RunServicesOnce` (HKLM, HKCU) | absent | T1547.001 | same | Remove value |
| `HKCU\...\Windows NT\CurrentVersion\Windows`, values `Load` and `Run` | absent or empty | T1547.001 names `load`; `Run` beside it is [INFERENCE: same key and mechanism] | same | Remove value |
| `User Shell Folders` and `Shell Folders`, values `Startup` and `Common Startup` | the Start Menu Startup folders | T1547.001: the keys that set where the startup folder is | same | Reset to the default folder (User Shell Folders); note (Shell Folders) |
| `HKCU\Control Panel\Desktop\SCRNSAVE.EXE`, also under `HKCU\Software\Policies` | absent, or a .scr of Windows | T1546.002: Gazer | [VERIFIED: https://attack.mitre.org/techniques/T1546/002/ v1.3] | Remove value |
| `Software\Microsoft\Office test\Special\Perf` default value (HKCU, HKLM, 32 bit) | key absent: Unit 42 checked a clean system with Office | T1137.002: APT28 (Sofacy) registered the loader `btecache.dll` here; Word loads it and calls an export | [VERIFIED: https://attack.mitre.org/techniques/T1137/002/ v1.3 and https://unit42.paloaltonetworks.com/unit42-technical-walkthrough-office-test-persistence-method-used-in-recent-sofacy-attacks/] | Remove value |
| `COR_PROFILER_PATH` and its 32, 64 and ARM forms, `CORECLR_` and `DOTNET_` forms, in `HKCU\Environment` and the system Environment key | absent | T1574.012: Blue Mockingbird set machine variables with wmic; since .NET Framework 4 the path variable needs no registered class | [VERIFIED: https://attack.mitre.org/techniques/T1574/012/, https://redcanary.com/blog/threat-detection/cor_profiler-for-persistence/, https://learn.microsoft.com/en-us/dotnet/core/runtime-config/debugging-profiling]; the `COR_PROFILER_PATH_32` and `_64` forms are [INFERENCE: from memory] | Remove value |
| `COR_PROFILER`, `CORECLR_PROFILER`, `DOTNET_PROFILER` (class id or ProgID) | absent | same; judged by the DLL the class is registered to, for the user first | same | Remove value |
| `APPDOMAIN_MANAGER_ASM` in the same two keys | absent | T1574.014; the variable is documented for the AppDomainManager class. The reported cases (IMAPLoader, NIMBUS MANTICORE) used .config files: no report of the variable route was read, so this row is [INFERENCE] | [VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.appdomainmanager and https://attack.mitre.org/techniques/T1574/014/ v2.0] | Remove value |
| `HKCU\Software\Classes\<type>\shell\open\command` for exefile, batfile, cmdfile, comfile, scrfile, piffile | absent per user | T1546.001: Kimsuky, SILENTTRINITY | [VERIFIED: https://attack.mitre.org/techniques/T1546/001/ v1.1; that the per-user key wins is INFERENCE from how the two class trees merge] | Remove value |
| `Winlogon\Notify\<name>\DllName` (HKLM, 32 bit) | absent; ignored since Windows Vista | T1547.004 lists it; on Windows 10 and 11 an entry is a leftover or an attempt, hence Medium | [VERIFIED: https://attack.mitre.org/techniques/T1547/004/ v1.3 and https://learn.microsoft.com/en-ie/Windows/Win32/secauthn/customizing-winlogon] | note |
| `HKCU\...\Winlogon\Userinit` | absent | T1547.004 | same | Remove value |
| `Software\Microsoft\Command Processor\AutoRun` (HKLM, HKCU, 32 bit) | absent | an Autoruns location; no incident report read: [INFERENCE] | | Remove value |
| `AppCompatFlags\InstalledSDB\<id>\DatabasePath` | none on a clean client; business software installs some | T1546.011: FIN7 registered a database described as "Microsoft KB2832077" that patched services.exe; Pillowmint, SDBbot, ShimRat | [VERIFIED: https://attack.mitre.org/techniques/T1546/011/ v1.1, https://cloud.google.com/blog/topics/threat-intelligence/fin7-shim-databases-persistence, https://blog.f-secure.com/hunting-for-application-shim-databases] | note |
| Network providers: `Control\NetworkProvider\Order` and `HwOrder`, value `ProviderOrder`, then `Services\<name>\NetworkProvider\ProviderPath` | RDPNP, LanmanWorkstation, webclient | T1556.008: NPPSPY, seen under the label "logincontroll" | [VERIFIED: https://attack.mitre.org/techniques/T1556/008/ v2.0, https://attack.mitre.org/software/S1131, https://learn.microsoft.com/en-us/troubleshoot/windows-client/deployment/network-provider-settings-removed-in-place-upgrade] | note |
| Scheduled task whose `TaskCache\Tree\<path>` key has `Id` and no `SD` | every task has `Id`, `Index` and `SD` | T1053.005: Tarrask (HAFNIUM) deleted `SD`, which took SYSTEM rights; the task was then missing from Task Scheduler and schtasks while its XML file stayed. Microsoft advises looking for tasks without `SD`. The post implies and does not state that the task keeps running: [INFERENCE] | [VERIFIED: https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/] | note |

Not added, with the reason: BITS jobs with a notification command (the cmdlet does not expose it and bitsadmin output is localized); PowerShell profile files (present on many developer PCs; needs content rules of its own); Office add-ins and Outlook rules, forms and home page (per-application formats); Explorer shell extension points (large and mostly third-party software); logon and startup scripts of local Group Policy (two levels of numbered keys; expected on domain PCs); `DOTNET_STARTUP_HOOKS` (no primary page read); the `windir` and `SystemRoot` overrides in `HKCU\Environment` used to bypass UAC (no primary page read).

### 2.4 What it needs

Read access to the registry. As administrator the task registrations are read too; as a standard user they may not open, and then hidden tasks are not looked for (the tasks check already says what a standard user cannot see). Per-user rows read the hive of the console user.

### 2.5 How it decides

One rule, `Get-PlWatchedVerdict`, with the row's `trust`:

- `none`: any content is flagged. Windows puts nothing there.
- `windows` (screen saver, Winlogon notification package): a target signed as a Windows component whose command line scores below 15 is expected. Anything else is flagged.
- `signed` (Active Setup, .NET profiler, network provider): any validly signed target that scores below 15 is expected at the row's severity. For the profiler and the network provider, a signed target that is not part of Windows is still reported at Low, because a monitoring agent or a virtual machine tool there is worth knowing about.
- A target that is missing from System32, the Windows folder or Program Files is treated as a leftover: nothing runs and only an administrator can put a file there. Missing from anywhere else is flagged.
- When the target is a script host or another LOLBin, the file it loads must pass the same test. `wscript.exe` is a Windows program; an unsigned script it runs is not expected content.
- A target, or the file a LOLBin loads, in a folder standard users can write to raises Active Setup and screen saver findings to High.
- Content equal to the Windows default (the stock Startup folder paths, `"%1" %*`) is not listed. Empty values are not listed.
- A profiler class id that is not registered is listed without a flag: nothing is loaded through it alone.

The score is the one every inventory item gets (signature, path class, command-line rules, LOLBin payload). 15 is the threshold the Run keys already use.

### 2.6 Corpus and results

`tests/asep_harness.py` is the Python port of the collectors over a fake registry. 98 cases: 36 positives of the kind the sources describe, 31 negatives (a stock Windows with Edge and Chrome, stock network providers, stock task tree, empty keys, signed vendor entries), 3 review cases (a signed monitoring agent, a signed virtual machine provider, a shell add-on: reported on purpose at the lower severity), 25 variations (value names in other case, quotes, variables, short paths, 32-bit keys, ProgID in place of a class id, the policy key, list-typed values, a path with characters no file name can have) and 3 known misses. Every case has a label written by hand before the port ran; all 98 get their label. 13 deliberately wrong rules (score ignored, payload ignored, writable folder ignored, any signature taken for Windows, signed profiler not reported, unregistered class flagged, missing file never expected, signed fine anywhere, names matched by case, Depend not read, a folder taken for a task, defaults not recognised, stored default not recognised) are each caught by at least one case. `tests/Watched.Tests.ps1` replays the 97 portable cases against the real collectors with the registry and signatures mocked, and compares every item including its score.

The stock registry content in the negatives (Active Setup commands, provider DLL names) is written from memory of Windows 10 and 11: [INFERENCE]. The corpus shows the rule handles such content; it cannot show that a real PC holds nothing else. The first scan of a clean VM is the test of that: `PERS-ASEP` should pass there.

### 2.7 Blind spots

- A program with any valid code-signing certificate in Program Files, in Active Setup, is taken for installed software. (corpus: gap)
- A Startup folder redirected to a folder of the default shape under another profile reads as the default. The files in it are still listed and scored by the Run keys check. (corpus: gap)
- A shim database registered under the id Windows uses for its own test registration is skipped. (corpus: gap) The id is the one the Elastic rule for custom shim databases excludes [VERIFIED: https://www.elastic.co/guide/en/security/current/installation-of-custom-shim-databases.html]; whether a stock Windows 11 registers it under `InstalledSDB` is [ASSUMPTION].
- Shim databases are not parsed: one installed by business software and one that patches services.exe look the same, so every one is Low.
- Only the default value of `shell\open\command` is read, not `DelegateExecute` or other verbs; only `HKCU\Software\Classes`, not handlers of other file types.
- A profiler class registered only in the 32-bit class tree is not resolved and so not flagged.
- An SD value that is present but empty or broken is not treated as missing: whether that hides a task is [SPECULATION].
- Environment variables set for one service (`Services\<name>\Environment`) are not read.
- Everything here is read through the registry API. A kernel rootkit or a hive edited offline with different content at boot is out of reach.

### 2.8 False positives and tuning

Expected where the rule is conservative on purpose: folder redirection of the Start Menu (Medium, the text says so), profile folders that are not under `Users` together with a changed legacy `Shell Folders` value (Medium), hobby screen savers (Medium), clink, conda and ConEmu in the Command Processor AutoRun value (Medium), compatibility databases of SAP GUI, Kaspersky and similar (Low), monitoring agents with a .NET profiler (Low), VirtualBox, VMware, Citrix and VPN network providers (Low). Severities and trust levels are the `ASEP` rows in `tools/rules_src.py`; a row's `normalRe` takes a default out of the list.

### 2.9 Validation on a test PC

Atomic Red Team T1574.012 tests 1 (user scope) and 2 (system scope) set the profiler variables [VERIFIED: the test definitions quoted in search results for the technique]. For the other techniques the Atomic test numbers are [INFERENCE: from memory; check the index]: T1037.001 (logon script), T1546.002 (screen saver), T1547.014 (Active Setup), T1137.002 (Office test), T1546.011 (shim). By hand in a VM: `reg add HKCU\Environment /v UserInitMprLogonScript /d C:\Users\Public\x.bat`, scan, expect `PERS-ASEP` Fail with one High item, remove it from its details window, scan again, restore it from the journal.

### 2.10 Response

A flagged item opens like any row. Where Palisade can undo the change it offers Remove value or Reset to the default folder, journaled and restorable. For a network provider, a shim database, a Winlogon notification package and a hidden task it says how the entry is removed, because taking out one value would leave the rest of the registration. A hidden task is a reason to treat the PC as compromised until explained.

## 3. Apps, Store packages and components

### 3.1 Software past its end of support (`UPD-EOLSOFT`)

Goal: name installed software whose publisher has stopped fixing it. The table is `EOL` in `tools/rules_src.py`; the check is not a vulnerability scan and knows nothing about versions that are supported but unpatched.

| Product | Updates ended | Source |
|---|---|---|
| .NET 8 and 9 | 2026-11-10 | [VERIFIED: https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core, last updated 2026-11-10] |
| .NET 7; .NET 6; .NET 5; .NET Core 3.1, 3.0, 2.2, 2.1, 2.0, 1.x | 2024-05-14; 2024-11-12; 2022-05-10; 2022-12-13, 2020-03-03, 2019-12-23, 2021-08-21, 2018-10-01, 2019-06-27 | same |
| .NET 10 and 11 | supported to 2028-11-14 | same |
| Office 2016 and 2019 | 2025-10-14 | [VERIFIED: https://support.microsoft.com/KB/5002369] |
| Office 2021 and LTSC 2021 | 2026-10-13 | [VERIFIED: https://techcommunity.microsoft.com/blog/officeeos/office-20162019-support-ends-today-prepare-for-office-ltsc-2021-end-of-support/4461272] |
| Office 2013; Office 2010 | 2023-04-11; 2020-10-13 | [INFERENCE: Microsoft lifecycle, from memory] |
| Adobe Flash Player | 2020-12-31 | [VERIFIED: https://www.adobe.com/uk/products/flashplayer/enterprise-end-of-life.html] |
| Microsoft Silverlight | 2021-10-12 | [VERIFIED: https://support.microsoft.com/en-us/kb/4513807] |
| QuickTime for Windows | 2016-04-14 (the alert that Apple had ended security updates) | [VERIFIED: https://us-cert.cisa.gov/ncas/alerts/TA16-105A] |
| Adobe Shockwave Player; Python 2 | 2019-04-09; 2020-01-01 | [INFERENCE: publisher notices, from memory] |
| Store apps: Paint 3D; 3D Viewer | removed from the Store 2024-11-04; 2026-07-01 | [VERIFIED: https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features, last updated 2026-11-11] |
| Store apps: Cortana; Mixed Reality Portal; Maps; 3D Builder | deprecated or removed June 2023; December 2023; July 2025; July 2024 (month only) | same |
| Store apps: Skype; Mail and Calendar | 2025-05-05; 2024-12-31 | Skype [VERIFIED as secondary reporting of the Microsoft notice: https://techcrunch.com/2025/02/28/microsoft-hangs-up-on-skype-service-to-shut-down-may-5-2025]; Mail and Calendar [INFERENCE: from memory] |

The package names of the Store apps and the names installed programs carry are [INFERENCE: from memory of Windows 10 and 11]. Updates that ended more than a year ago are Medium, a more recent end Low: on 2026-12-03 that puts .NET 8 and Office 2021 at Low and everything older at Medium. Corpus (`tests/soft_harness.py`): 35 program names and 26 packages with hand-written labels, judged by a fixed day; 7 wrong rules caught. Blind spots: a product is found by the name it registers, so a renamed or portable copy is not; a product the table does not hold is not judged; the table needs a new row whenever a publisher ends a product.

### 3.2 Store packages (`EXEC-STOREAPPS`)

Windows records how each package was signed. Palisade lists every package that is not a framework or resource package, with that kind, and reports: registered from a folder in developer mode (Medium), not signed (Medium), sideloaded with the signature of a publisher other than Microsoft (Low). Store, system and enterprise packages, and packages Microsoft sideloads itself (the Teams installer), are listed without a flag. Basis: [INFERENCE: the SignatureKind values of Get-AppxPackage (Store, System, Enterprise, Developer, None) and IsDevelopmentMode, from memory of the cmdlet]. Signed packages offered outside the Store are how several groups installed loaders in 2023, after which Microsoft disabled the ms-appinstaller protocol handler by default: [INFERENCE: Microsoft Threat Intelligence, December 2023, from memory; not read again for this version].

Every package Windows allows to be removed gets "Remove app" (the existing package provider: all users and the provisioned image). It is the one inventory action the journal cannot undo, and the window says so before the review. A change file cannot ask for the removal of a package: only the catalog's own package check passes the file allowlist. Blind spots: a certificate that chains to a root someone added to the PC can carry any publisher name (corpus: gap); packages of other users are listed only when Palisade runs as administrator.

### 3.3 Components

Three more checks use the existing feature provider, each off by default in every profile: `NET-LPRFEAT` (LPD Print Service and LPR Port Monitor; Microsoft lists the line printer daemon protocol as deprecated [VERIFIED: deprecated features page]), `EXEC-WMIC` (the WMIC capability; deprecated, and removed from Windows 11 24H2 and later where it is no longer offered as a feature on demand [VERIFIED: same page]), `NET-SNMPFEAT` (the SNMP service capability; v1 and v2c send community strings in clear text [INFERENCE]). The feature and capability names are [INFERENCE: from memory]; a name this Windows does not have reads as not installed, which is a pass.

Classic programs are still not uninstalled by Palisade: an uninstall command is text from the registry that would run as administrator. They open Installed apps in Settings.

## 4. Found on the way: paths with characters no file name can have (R-77)

On .NET Framework, `Path.GetFileName` and `Path.IsPathRooted` throw when the path holds `"`, `<`, `>`, `|` or a control character [VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.io.path.getfilename?view=netframework-4.8.1 and https://learn.microsoft.com/en-us/dotnet/api/system.io.path.ispathrooted?view=netframework-4.8.1], and Windows PowerShell runs on .NET Framework. Palisade called both on the program path it had cut out of a command line read from the registry. A standard user can write `HKCU\...\Run`. One value such as `C:\Users\Public\a|b.exe` therefore stopped the collector that read it: every later item of that collector, the Startup folders among them, was not listed, and its checks reported an error. That is not a silent pass, and it is still a way to blind the listing. PowerShell 7 does not throw. Fixed with `Test-PlPathChars`, `Get-PlLeafName` and `Test-PlOnDisk` (src/10_core.ps1), used wherever a path read from the machine reaches the file system; `tests/Watched.Tests.ps1` holds the cases. The same class: a quoted entry in the machine PATH made the PATH folder check stop (R-78); quotes are now dropped as Windows does when it searches.
