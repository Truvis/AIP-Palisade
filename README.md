<img src="docs/screens/logo.svg" width="64" alt="The Palisade logo: five pointed stakes joined by a rail, in the shape of a shield">

# Palisade

**Palisade hardens and audits Windows 10 and 11.** It measures a PC with 664 checks drawn from the Microsoft Security Baseline and Microsoft's own guidance, applies the ones you choose after you have seen each change in a review, reads every write back, and keeps a hash-chained journal from which changes can be undone; the review names the few that cannot, such as ending a process. Its reports show where a PC stands against the baseline and what drifted since it was hardened. It also lists everything that starts on the PC, so a backdoor hiding among ordinary autostarts is found too. It is one PowerShell file: nothing has to be installed, nothing is downloaded, nothing is sent anywhere.

![The Overview after a scan of a Windows 11 PC: the posture score, compliance with the Microsoft Security Baseline, the counts of failing and warning checks, the hardening profiles with how many of each profile's checks do not pass, and the top findings](docs/screens/Palisade-1-overview.png)

<sub>The Overview after a scan of a Windows 11 test VM that never had a baseline applied: 14% compliant with the Microsoft Security Baseline, and with Defender's real-time protection switched off, which the top findings show first. Each hardening profile says how many of its checks the PC does not pass, and Preview changes opens the review of one. <a href="#screenshots">Screenshots</a> has every tab and dialog.</sub>

## What it does

### Hardening

664 checks in 17 categories. Each says what it does, the side effects people may notice and how to undo it. Among them:

- Defender, Tamper Protection and the attack surface reduction rules, and whether another antivirus has taken Defender's place;
- the firewall;
- credential theft: LSA protection, Credential Guard, WDigest, NTLM and Kerberos;
- name resolution that attackers poison: LLMNR, NetBIOS, WPAD and mDNS;
- SMB signing and guest logons;
- UAC, remote UAC for local accounts, and services or folders that a standard user can change;
- Remote Desktop, Remote Assistance and WinRM;
- script hosts, Office macros and add-ins, browser extensions and WSL;
- the audit policy and PowerShell logging;
- Secure Boot, memory integrity and BitLocker;
- Intel AMT's local management service (LMS), and anything listening on the AMT ports;
- updates, and software past its end of support;
- protections that recent updates of Windows brought and a single value can switch off, such as the warning before an `.rdp` file connects.

How a change is made:

- **Choose what to harden:** nine hardening profiles, from Essential, low-impact hardening for almost any PC, to the Microsoft Security Baseline and High security; a switch per common protection; or one check at a time.
- **A review before any write.** It lists every change with its before and after values, its side effects and whether a restart is needed. Nothing is written until you approve it. A change that could shut you out starts unticked: one that would end the Remote Desktop, SSH or PowerShell session you came in on, or disable the last administrator.
- **Every write read back.** A value that did not take, because Group Policy, Intune or Tamper Protection keeps another one, is reported as `NotEffective`, never as success.
- **A journal you can undo.** Every change goes to the hash-chained journal, which restores or replays a batch, also on another PC. The review says which changes cannot be undone. A per-user setting is restored only into the settings of the person it was changed for.
- **Everyone's settings.** Per-user settings, such as Office macros and add-ins, are judged and changed for every person signed in on the PC, each in their own registry, when Palisade runs elevated; a check fails when any of them is not protected, and the review lists one change per person. Run as another account than the person signed in at the console, such as an administrator's account over UAC or SYSTEM from a management tool, Palisade never mistakes its own settings for theirs. With nobody signed in, it leaves per-user settings alone.

![Review dialog of the Essential profile: 87 changes, each with its value before and after, its impact and its side effects](docs/screens/Palisade-6-review-dialog.png)

<sub>Nothing is written before this review. Here, the Essential profile on the same test VM proposes 87 changes; the selected one switches Defender's real-time protection back on, and the pane below says what it does and its side effects.</sub>

### Auditing and compliance

- **The Microsoft Security Baseline.** It runs 664 checks: 326 curated checks with risk notes, ATT&CK techniques and sources, most of them Microsoft's, plus 338 checks generated from the Microsoft Security Baseline for Windows 11 25H2, which bring 437 of that baseline's 443 settings under Palisade (99%). The Overview shows how much of the baseline the PC meets. `docs/COVERAGE.md` sets the checks against the CIS Benchmark and the DISA STIG.
- **Drift.** Drift from a reference snapshot of a known-good build lists every setting that changed since (pictured below). `PERS-DRIFT` catches drift from what Palisade applied: a hardened setting that has since been weakened.
- **Reports.** The parts you choose, in HTML, Markdown, text, CSV and JSON: the findings, every check by category, the inventory flagged Medium or higher, and the audit policy with the Security log events each subcategory writes. Every batch of changes gets a report of its own as well. A report opens in your browser without administrator rights, and it names every part of the PC that could not be read, with the reason.
- **Unattended audits.** Everything the window does has a command-line form. `-NoGui` scans without a window, from a scheduled task or a management tool, and writes the report where you say. `-FailOn High` ends with exit code 4 when a check of that severity fails, for an Intune remediation or any tool that acts on exit codes.
- **Every answer explained.** A check says why it passed or failed, with the value it read and where; a value it could not read is reported as not evaluated, never taken as safe.

![Compare with reference: ten protections that drifted from a hardened reference snapshot, each with the check that writes it](docs/screens/Palisade-7-compare-with-reference.png)

<sub>Drift from a hardened build, on the same test VM. Ten protections were switched on and a reference snapshot saved, then each was put back as it was. The comparison lists all ten with the check that writes each, among them LLMNR, WPAD and mDNS, PowerShell script block logging, command lines in process events, Windows Script Host and the UAC prompt for administrators.</sub>

### Finding what persists

Hardening a PC that already runs a backdoor leaves the backdoor in place, so a scan also lists everything that starts on the PC and flags what does not belong:

- **The sign-in screen:** a debugger on sticky keys, Utilman and the other accessibility programs, an accessibility program replaced by a shell, and anything Winlogon loads beyond the default.
- **Every way code starts:** Run keys, services, drivers, scheduled tasks (with the ones hidden from Task Scheduler), WMI event subscriptions (in root\subscription and root\default), and the debuggers and exit monitors of Image File Execution Options. Beyond them, 101 startup and load locations by the yardstick of Sysinternals Autoruns, from AppInit DLLs and LSA packages to the places Windows 11 added, each with what a default Windows holds there. BITS jobs, PowerShell profiles, Office add-ins, browser extensions forced in by policy, the keys and commands of the SSH server, plug-ins of Windows Remote Management, Windows Setup scripts and firewall rules set by policy are read too.
- **Attack tools and hiding places:** named pipes of Cobalt Strike, Covenant, PoshC2, SUNBURST and 16 more; programs that pose as Windows programs; 45 remote-access and tunnel tools; programs stored in the registry; alternate data streams; hidden accounts; vulnerable drivers from the LOLDrivers list; cleared event logs; security tools blinded (.NET event tracing off, unsigned AMSI providers, network filters that cut off a security product); and rootkit cross-checks where two views of the PC disagree.

Every item is scored by its signer, its folder and its command line, and every flag says why. A program on another computer is judged by its path and not opened, so a scan never signs in to a server that an attacker chose. From the same list Palisade can remove a value, disable or enable a service or task, disable a firewall rule, switch an event log or the auditing of a subcategory on or off, stop sharing a folder, remove a Store app or a WMI subscription, move a Startup file to quarantine or end a process, each after a review, as for a setting. Ending a process and removing a WMI subscription, a share or an app cannot be undone; the others can be restored from the journal.

![Running & persistence after a scan of a Windows 11 PC with eight backdoors planted, each flagged with why: a debugger on sethc.exe, the named pipe of Cobalt Strike, a program stored in the registry, a WMI event subscription, a fake svchost.exe and the service and Run value that start it, and a task that runs hidden encoded PowerShell](docs/screens/Palisade-16-backdoors-found.png)

<sub>Eight backdoors, planted on the test VM as harmless stand-ins, as the inventory lists them after a scan. Each row says why it was flagged; the selected one, a debugger on sethc.exe, would open a program at the sign-in screen. <a href="#screenshots">Screenshots</a> says how the stand-ins were made.</sub>

It comes as two builds of the same code: `dist/Palisade.ps1`, the one to run, with comments and blank lines removed, and `dist/Palisade.Source.ps1`, the one to read, where every function has comment-based help. Neither is encoded or minified beyond that, and the build proves the two have the same syntax tree.

Scanning and changing a PC is Windows-only. Building, the rule tests, the combination harness and the catalog export also work on macOS and Linux.

## Quick start

Open PowerShell as administrator and paste this one line. It downloads `dist/Palisade.ps1` into your Downloads folder and opens the window:

```powershell
$f = "$env:USERPROFILE\Downloads\Palisade.ps1"; Invoke-WebRequest https://raw.githubusercontent.com/Truvis/AIP-Palisade/main/dist/Palisade.ps1 -OutFile $f -UseBasicParsing; powershell.exe -NoProfile -ExecutionPolicy Bypass -File $f
```

The file is saved first and then started, not piped into `Invoke-Expression`, so the copy you ran stays on disk: `-About` names its version and `Get-FileHash $f` its SHA-256. A scan changes nothing, and no change is made until you approve it in a review. Run the same line again to get a newer version. [Requirements and install](#requirements-and-install) has the other ways to get it, Git included, and what to do when it does not start.

## What is new in 1.36.0

Made for Windows 10, on a Windows 10 22H2 PC. On Windows 11 nothing changes.

- **Windows 10 lists what Windows 10 has.** On Windows 10 Pro 22H2, 66 of the 664 checks are about a setting that only another version of Windows has, nearly always Windows 11. They stood between the others, greyed and N/A, two of them as switches of Quick hardening. The lists leave them out now; the box "Other Windows versions", a search and the status N/A bring them back. Reports keep every row. `-ListToggles` leaves out the two switches and names them, and `-Check` and `-Toggle` say why such a setting is left out instead of only "Nothing to apply".
- **Two checks that Windows 10 was denied.** The graphics card in Windows Sandbox (`EXEC-SANDBOXVGPU`) and the log of SMB clients that cannot sign (`MSB-10711`) came to Windows 10 with updates of 2024 and 2025.
- **Three checks that could do nothing there.** `PLAT-WINRETRUST` failed and offered a value that Windows 10 22H2 does not read; `PRIV-PROFILEPATH` passed for a policy it does not have; `LOCK-SHELLEXT` locked nothing. They are N/A with the reason. For the first two the policy files of the PC decide, so an update that brings the policy brings the check back.
- **Extended Security Updates.** `UPD-SUPPORT` reads the enrolment of everybody signed in, also when Palisade runs as SYSTEM.

New in 1.35.1: `PERS-ROOTKIT` took a network connection for the work of a hidden process when its program had simply ended: Windows goes on closing such a connection for a while, often about two minutes, and keeps the id of the program for it. Connections that Windows is closing are left out now. One that is open or listening, and a UDP endpoint, of a process no list shows is still reported.

New in 1.35.0:

- **Every statement was put to the test.** The 312 curated checks of 1.34.0 rested on 816 claims, such as what a value does and what Windows does without it. Each was compared with a page of Microsoft, a policy file of Windows or a test PC, and the result stands beside the check in `tools/catalog_src.py`; the 81 without a source or enough proof say so. More than forty checks that answered wrongly in some situation are corrected.
- **Fourteen new checks.** Among them: services that a standard user can change (`PRIV-SVCPERM`), members of the other powerful local groups (`ACCT-PRIVGROUPS`), the lists of trusted and blocked certificates (`NET-CERTAUTOUPDATE`), passwords that WinRM hands to other computers (`RA-WINRMCRED`), Remote Desktop to a computer that did not prove who it is (`RA-RDPSERVERAUTH`), Dev Drives without a malware scan (`AV-DEVDRIVE`) and Store apps that do not update (`UPD-STOREAPPS`).
- **The running network stack.** `NET-SRCROUTE` and `NET-ICMPREDIR` read and set what Windows does now, beside the registry values that count after the next start.
- **More places where something can hide.** Firewall rules set by policy, plug-ins of Windows Remote Management, nine more startup locations, tasks that Task Scheduler does not list, and folders written with their short names.
- **Safer changes.** A change is in the journal also when Ctrl+C ends the run, an empty `-JournalPath` or `-Batch` is an error instead of "the last batch", and an update of an installed copy keeps your own profiles.

New between 1.31.0 and 1.35.0: protections that recent updates of Windows brought and a single value can switch off, such as the warning before an `.rdp` file connects (`RA-RDPFILEWARN`); an elevated Palisade that loads no module from the folders of a user and uses no data folder that somebody else made; change reports that open in the browser again; and a scan that takes about a quarter less time. [Release history](#release-history) has every version.

## Contents

- [What it does](#what-it-does): [hardening](#hardening), [auditing and compliance](#auditing-and-compliance), [finding what persists](#finding-what-persists)
- [Quick start](#quick-start)
- [What is new in 1.36.0](#what-is-new-in-1360)
- [Why Palisade](#why-palisade)
- [How it works](#how-it-works): [the pieces](#the-pieces), [a check is data](#a-check-is-data), [what a scan does](#what-a-scan-does), [what a change does](#what-a-change-does), [the journal](#the-journal-is-a-hash-chain), [inventory scoring](#how-an-inventory-item-is-scored), [the build](#how-the-build-keeps-it-honest)
- [Screenshots](#screenshots)
- [Requirements and install](#requirements-and-install): [what it needs](#what-it-needs), [get it](#get-it), [install it for every user](#install-it-for-every-user), [start it](#start-it), [when it does not start](#when-it-does-not-start)
- Using it: [Run it](#run-it-windows), [The window](#the-window), [What Palisade checks](#what-palisade-checks), [Profiles](#profiles), [Command line](#command-line), [Seeing what is not default](#seeing-what-is-not-default)
- Reference: [How a change works](#how-a-change-works), [Inventory heuristics](#inventory-heuristics), [Build and test](#build-and-test), [Validation status](#validation-status), [Release history](#release-history), [Limitations and blind spots](#limitations-and-blind-spots), [Ideas for later versions](#ideas-for-later-versions), [Layout](#layout)

## Why Palisade

Hardening a Windows workstation usually means choosing between two kinds of tool, and each leaves a gap.

- **Scanners** report what is wrong and stop there. The fixes are made by hand in a dozen consoles, and nothing records what the values were before.
- **Hardening scripts** write values in bulk. Most show no preview, do not read a value back to see whether it took, and cannot undo what they did. Group Policy, Intune or Defender Tamper Protection can reject or overwrite a local write, and the script still reports success.

Palisade puts the scan, the change and the record of the change into one tool, and keeps a person in the loop for every write.

| The gap | What Palisade does about it |
|---|---|
| A setting that was "hardened" but did not stick | Every write is read back. A value that was written but is not in effect is reported as `NotEffective`, never as success. |
| No way back | Every attempted change is appended to a journal with its before, after and read-back values. A batch can be restored (undo) or replayed (re-apply, also on another PC). |
| Changes nobody looked at | Nothing is written until a review lists each change with its before and after values, impact, restart, whether it can be undone, and the side effects people may notice. A change that could cut off the person running it (turning off Remote Desktop over a Remote Desktop session, disabling the last administrator) starts unticked; the window asks twice, and the command line makes it only when it is named. |
| "Is this setting the Windows default?" has no published answer | Microsoft publishes no single list of Windows defaults. Palisade combines documented defaults, the Policies keys, and an exact reference snapshot of a clean installation of the same build and edition. |
| Persistence hides among ordinary autostarts | 101 startup and load locations, following the categories of Sysinternals Autoruns and the places Windows 11 added, each with what a default Windows holds there. Anything else is scored by signer, path and command line, and every flag says why. |
| A tool you cannot audit | One plain PowerShell file: nothing has to be installed, nothing is downloaded, no web requests. The commented build is the one to read, and the build proves the production build has the same syntax tree apart from comments. |
| Advice without sources | Every check says what it does, the side effects people may notice and where that comes from, and whether that text was verified against the sources it cites or inferred from how the setting works. The curated checks also name their ATT&CK techniques. |
| A tool with administrator rights that others can steer | Started elevated, Palisade loads modules only from protected folders, asks Windows where its folders are instead of trusting variables a user can set, gives the tools it starts a Temp folder only administrators can write to, and opens reports without administrator rights. The file itself is as safe as the folder it lies in: the [package](#install-it-for-every-user) puts it where only administrators can change it. |

Who it is for:

- **Hardening a standalone or small-office PC**, with a profile that fits it (Essential, Strict, Microsoft Security Baseline, Home PC, Gaming PC, Developer workstation, Small office, Travel laptop, High security) or one check at a time.
- **Auditing a PC or a fleet.** A scan measures the PC against the Microsoft Security Baseline and writes a report of the findings, every check by category and the audit policy; `-NoGui -FailOn High` does the same from a scheduled task, Intune or Configuration Manager, and its exit code says whether anything of that severity fails.
- **Drift from a known-good build.** Save a reference snapshot on a clean installation, then list every setting on any PC that differs from it.
- **Drift from what was applied.** PERS-DRIFT compares every setting Palisade changed on the PC, as the journal recorded it, with the state now, and fails when one has since changed to a value that protects less.
- **Triage of a PC you do not trust yet.** `-NoGui` is a read-only scan of the settings and of everything running and persisting, written as HTML, CSV and JSON. It changes no setting, but it does write its reports and a log to disk, so capture memory and disk first if the PC may be evidence.

It is not a replacement for Group Policy or Intune on a managed fleet. Policy wins: when policy keeps another value in force, Palisade says so (`NotEffective`) instead of fighting it.

## How it works

### The pieces

Palisade is one script with three layers: data generated at build time, an engine that reads and changes Windows, and two front ends that drive the same engine.

```mermaid
flowchart TB
  subgraph FRONT["Front ends"]
    direction LR
    GUI["WPF window<br/>every task runs in a background runspace"]
    CLI["Command line<br/>same engine functions, same review"]
  end
  subgraph DATA["Data embedded at build time"]
    direction LR
    CAT["Check catalog<br/>664 checks"]
    RUL["Inventory rules<br/>weights, startup-location defaults"]
    PRF["Profiles<br/>nine built in"]
  end
  subgraph ENGINE["Engine"]
    direction LR
    EVAL["Evaluator<br/>Pass, Fail, Warn, Info"]
    INV["Inventory<br/>collectors and scoring"]
    CHG["Change engine<br/>plan, apply, read back"]
    SNAP["Reference snapshots<br/>save and compare"]
  end
  PROV["Providers: 19 kinds of target<br/>read, write, format, compare"]
  WIN[("Windows<br/>registry, services, Defender, firewall, network stack,<br/>audit and security policy, tasks, WMI")]
  JRN[("Journal<br/>hash-chained changes.jsonl")]
  REP["Reports<br/>HTML, Markdown, text, CSV, JSON"]
  FRONT --> ENGINE
  DATA --> ENGINE
  EVAL --> PROV
  CHG --> PROV
  SNAP --> PROV
  INV --> WIN
  PROV <--> WIN
  CHG --> JRN
  ENGINE --> REP
```

- **Every changeable setting is a target of one kind.** There are 19 kinds: registry values, services, Defender preferences, ASR rules, firewall profiles and rules, SMB settings, the running IPv4 and IPv6 stack, optional features, audit policy, security policy, event logs, local users, Store apps, scheduled tasks, processes, WMI subscriptions, shares and Startup folder files. Each kind implements the same small interface (read the state, write it, format it, work out its effective value, compare two states), so plan, preview, apply, verify, journal, restore and replay are one code path for all of them.
- **The registry is read through `Microsoft.Win32` directly**, not the PowerShell registry provider. The 64-bit view is used even from a 32-bit host, `REG_EXPAND_SZ` is read unexpanded so a restore puts back the exact original string, value types round-trip exactly, and `HKCU` is redirected to the console user's hive when Palisade is elevated as another account, whose folders it then reads too. The settings of everybody else who is signed in are read and written in their own hive.
- **The window never touches the system itself.** Every scan, plan and change runs in a background runspace that loads the engine with `-EngineOnly` and reports back through a message queue. Only data crosses between runspaces, never script blocks. The command line calls the same engine functions directly.

The source is split by responsibility and assembled into one file by `tools/build.py`:

| Source | What it holds |
|---|---|
| `src/00_header.ps1` | Parameters and the script help |
| `src/05_data.ps1` | The embedded catalog, rules and profiles (filled in by the build), the Windows release table and the theme colours |
| `src/10_core.ps1` | Engine state and helpers that behave the same in PowerShell 5.1 and 7, logging, the data folder and its ACL, OS facts |
| `src/20_registry.ps1` | The registry provider described above |
| `src/30_providers.ps1` | The 19 target kinds, and the comparison that decides whether a target passes |
| `src/40_eval.ps1` | Loading the catalog and evaluating every check |
| `src/50_changes.ps1` | Plan, apply, read back, journal, restore and replay |
| `src/55_profiles.ps1` | Loading, validating and resolving profile files |
| `src/60_inventory.ps1` | The inventory collectors and the scoring heuristics |
| `src/61_hiding.ps1` | The hiding places: named pipes, posing programs, streams, hidden accounts, vulnerable drivers, blinded security tools and the rootkit cross-checks |
| `src/65_snapshot.ps1` | Reference snapshots and the comparison with one |
| `src/70_report.ps1` | The reports in their five formats, the posture score, the risk catalog export, the About text |
| `src/75_scan.ps1`, `src/76_jobs.ps1` | Scan order, and the background tasks the window runs |
| `src/77_commands.ps1` | What each row of a list offers (pure functions: a row goes in, commands come out) |
| `src/78_theme.ps1`, `src/80_gui.ps1` | The themes and the WPF window |
| `src/85_cli.ps1` | The command line |
| `src/89_boundary.ps1`, `src/90_main.ps1` | The `-EngineOnly` boundary, and the entry point that picks the mode and relaunches elevated when the window needs it |

### A check is data

A check is a JSON record in the catalog, not code. This is the LLMNR check as the build embeds it (from `gen/catalog.json`, with the long text shortened and some fields left out):

```json
{
  "id": "NET-LLMNR",
  "title": "LLMNR (multicast name resolution) disabled",
  "sev": "High",
  "attack": ["T1557.001"],
  "risk": "Any host on the segment can answer LLMNR queries. Responder-style tools poison them to capture NetNTLMv2 hashes or relay authentication. ...",
  "profiles": ["Essential", "Strict", "Baseline"],
  "targets": [
    {
      "kind": "Registry",
      "path": "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient",
      "name": "EnableMulticast",
      "type": "DWord",
      "rec": 0,
      "def": null,
      "eff": 1,
      "cmp": "eq"
    }
  ],
  "toggle": "LLMNR off",
  "does": "Turns off LLMNR, the multicast fallback Windows uses for names that DNS cannot resolve.",
  "effects": "Short names of devices that are not in DNS (some NAS units, printers, Linux hosts on a home network) may stop resolving; use DNS records, full names or mDNS.",
  "effBasis": "INFERENCE",
  "refs": [
    "https://techcommunity.microsoft.com/blog/networkingblog/aligning-on-mdns-ramping-down-netbios-name-resolution-and-llmnr/3290816",
    "https://attack.mitre.org/techniques/T1557/001/"
  ]
}
```

- `rec` is the recommended value, `def` the Windows default (`null`: not set), and `eff` what Windows behaves as when the value is not set. A missing `EnableMulticast` therefore reads as 1, LLMNR on, and fails.
- `cmp` says how the current value is compared with the recommendation: equal, one of a list, at least, at most, within a range, all bits set, equal ignoring white space, empty, absent, or a named test function.
- `does`, `effects` and `effBasis` are the text shown in the detail pane, the row tooltip and the review. `effBasis` records whether that text was verified against the sources it cites (nearly always Microsoft's pages or policy files) or inferred; 325 of the 664 notes are verified.
- `toggle` puts the check on the Quick hardening tab, and `profiles` names the catalog tags (`Essential`, `Strict`, `Baseline`) that profiles are built on.
- `applies` limits a check to some Windows: a first or last build (with `minUbr`, the cumulative update of the first build that brought the setting; `minUpdate` names it for several builds), editions, a PC joined to a domain (`domainJoined`) or to a domain or Microsoft Entra ID (`joined`) or managed (`managed`), Defender or Windows Firewall in use, or a service or program that has to be there (`service`, `requiresFn`). A registry target can name a policy value that decides instead of it (`policy`, and `local` on the policy value itself), and a function that reads the setting where else Windows keeps it (`unsetFn`). `runtimeFn` names a test of whether the protection really runs; with `runtimeDefault` a check whose values are not set passes when the protection runs, as Credential Guard does by default from Windows 11 22H2 on. `vmNote` is added to the detail of a check that fails on a virtual machine, where the fix is a setting of the machine on its host.

The 338 generated `MSB-*` checks come from a transcription of the Microsoft Security Baseline (`tools/msb_win11_25h2.json`). Nearly all pass only when the value is set, the way Microsoft's Policy Analyzer compares baselines, because their transcribed defaults are not trusted to pass; the few exceptions are values the baseline itself removes and services that are not on the PC. Where a later baseline changed a value, `MSB_ACCEPT` in `tools/catalog_src.py` accepts it and can make it the recommended one: MSB-10232 recommends 1 (prompt for credentials) as the 26H2 baseline does, and MSB-10815 recommends 10240 (TLS 1.2 and 1.3) on Windows 11 and still accepts 2560. 109 checks are judged by a function instead of a stored value: 47 read the inventory (for example `PERS-ASEP` and `PERS-TASKS`), 23 compare user rights with the baseline, and 39 read something of their own, such as OS support, patch age, a pending restart, BitLocker, Secure Boot, the hosts file or who may change a service.

The catalog is generated by `tools/catalog_src.py`, and the build fails when a check has no note, a generic note, a verified note without a source, or an ATT&CK technique that is not active in Enterprise ATT&CK v20.1.

### What a scan does

```mermaid
flowchart TD
  S["Scan button, or -NoGui"] --> A["1. Settings checks<br/>read every target, compare with the catalog<br/>(those that need a slow list of Windows come after the inventory)"]
  A --> B["2. Inventory<br/>processes, services, drivers, tasks, 101 startup and load locations,<br/>WMI subscriptions, listeners, shares, firewall rules, software, Store apps, root CAs,<br/>policy values, event logs, audit policy, hiding places"]
  B --> C["3. Checks fed by the inventory<br/>PERS-ASEP, PERS-TASKS, EXEC-STOREAPPS and others"]
  C --> R["Posture score, Microsoft baseline compliance,<br/>findings by category"]
  R --> O["The window's tabs, or reports in HTML, CSV and JSON,<br/>Markdown and text"]
```

A scan changes no setting: it writes its log and the reports you ask for. "Settings only" in the window, or `-SkipInventory` on the command line, leaves out the inventory. A part of the inventory that could not be collected (a failed query, an unreadable answer file) makes the checks that depend on it report an error rather than a pass, and text that could not be judged (a command line too long to read, a rule that ran out of time) is flagged rather than taken for clean.

### What a change does

Every way of changing something ends in the same plan and the same review: the ticked Hardened boxes (in Security settings, Quick hardening and Top findings, reviewed together with Review and apply), a profile, an action on a Running & persistence row, Restore and Replay on the Changes tab, and their command-line forms (`-Check`, `-Toggle`, `-ToggleOff`, `-Profile`, `-InventoryAction`, `-Restore`, `-Replay`).

```mermaid
sequenceDiagram
  actor U as You
  participant P as Palisade
  participant W as Windows
  participant J as Journal
  U->>P: Tick a box, pick a profile, or run with -Check or -Profile
  P->>W: Read the current state of every setting involved
  P-->>U: Review: before, after, impact, restart, undo path, side effects
  Note over P,U: Lockout risks, files that lower protection, untrusted entries,<br/>settings that could not be read and baseline values that would<br/>replace one already configured start unticked
  U->>P: Apply (window) or -Apply and confirm (command line)
  P->>J: Check that the journal can be written
  loop every ticked change
    P->>W: Read again, write, read back
    P->>J: Append the entry, chained to the one before
  end
  P-->>U: Applied, NotEffective, Failed, NoChange or Skipped, plus a change report
```

- The plan only holds settings that are not already where they should be, and a setting shared by two checks is planned once.
- If a setting changed between the review and the apply step, the journal records what was really there, and a change that would now lower protection without the review having said so is skipped.
- If a journal write fails, the batch stops, so no change goes unrecorded. The change made just before that is still in the change report, marked as not in the journal.
- Ctrl+C, or closing the window, ends the batch after the change being made, and that change is still in the journal.
- Restore writes the before value of the earliest selected entry that changed the setting; Replay writes the after value of the latest. Both build a normal plan and go through the same review.

The full rules are under [How a change works](#how-a-change-works) below.

### The journal is a hash chain

Every attempted change is one line of `%ProgramData%\Palisade\changes.jsonl`, chained to the line before it:

```mermaid
flowchart LR
  Z["prev = 64 zeros"] --> E1["Entry 1<br/>hash1 = SHA-256(prev + entry1)"]
  E1 --> E2["Entry 2<br/>hash2 = SHA-256(hash1 + entry2)"]
  E2 --> E3["Entry 3<br/>hash3 = SHA-256(hash2 + entry3)"]
  E3 --> N["..."]
```

Editing, inserting or deleting a line breaks the chain, and every entry from the first bad line on is marked untrusted. That is tamper evidence, not a signature: anyone with administrator rights can rebuild a valid chain, and a cut-off tail cannot be detected. The data folder is created with an ACL for SYSTEM and Administrators only. Restore and replay write only what the catalog describes and a short allowlist of other kinds. An entry from an untrusted line or outside that allowlist starts unticked and is applied only when you allow such entries, and a change starts unticked that lowers protection unless it comes from an intact entry of this PC's own journal. From a change file, a row also starts unticked when its result does not pass the check, when it switches off a service, a task, an event log, auditing or a firewall rule that blocks, when it starts a service or lets it start with Windows, when it deletes a value Windows needs for sign-in, and when it writes another registry type than the setting has. [Trust model for journal files](#trust-model-for-journal-files) has the details.

### How an inventory item is scored

```mermaid
flowchart TB
  I["Item: service, task, autostart, driver, process, listener, WMI subscription, ..."]
  I --> SIG["Signature origin<br/>Unsigned, Untrusted, Invalid, Missing<br/>weigh more than signed;<br/>a Windows program outside<br/>Windows folders adds weight"]
  I --> PATH["Path class<br/>Recycle Bin, Temp, Users\Public,<br/>Downloads, AppData, network"]
  I --> CMD["Command-line rules<br/>after normalising dashes,<br/>carets and empty quotes"]
  I --> CTX["Context<br/>persistence, writable binary,<br/>unquoted path, remote-access tool"]
  SIG --> SC(("Score"))
  PATH --> SC
  CMD --> SC
  CTX --> SC
  SC --> SEV["60 and up: High<br/>35 and up: Medium<br/>15 and up: Low"]
```

Each reason adds weight and is listed with the item, so a flag always says why it was raised. The weights are data in `tools/rules_src.py`. The 101 startup and load locations are judged differently: each knows what a default Windows holds there (nothing, one fixed value, or a set of entries that ship with Windows) and lists what is beyond that. [Inventory heuristics](#inventory-heuristics) has every weight and rule.

### How the build keeps it honest

```mermaid
flowchart TD
  SRC["tools/catalog_src.py, rules_src.py, routes_src.py,<br/>profiles_src.py, effects_src.py, logo_src.py"] --> GEN["gen/catalog.json, rules.json, profiles.json"]
  GEN --> BUILD["tools/build.py<br/>assembles src/*.ps1 with the data"]
  BUILD --> SB["dist/Palisade.Source.ps1<br/>commented build"]
  SB -- "tools/compact.py<br/>removes comments and blank lines" --> PB["dist/Palisade.ps1<br/>production build"]
  SB -.- EQ(["Proved: same syntax tree apart from comments"])
  PB -.- EQ
  BUILD --> GATES["Static gates<br/>pslint, psbugs, xamlcheck, themecheck,<br/>netcheck, cmdletcheck, bindcheck, doccheck"]
  BUILD --> HAR["Python harnesses<br/>every combination, plus wrong versions<br/>of the logic that must be caught"]
  HAR --> COR["tests/*_corpus.json"]
  COR --> PES["Pester suites replay the corpora<br/>against the real PowerShell on Windows"]
```

The build is Python and needs no PowerShell, so it also runs on macOS and Linux and checks what it can without it: the two builds against each other, the script against the published APIs of WPF, .NET and Windows PowerShell 5.1, and the logic against Python ports that are tested over every combination of parameters, sequences of operations and Windows variants. Each harness must also catch a set of deliberately wrong versions, so a harness that passes everything fails the build. The harnesses write corpora that the Pester suites replay against the real functions, so a run of the suites on Windows shows any difference between the models and the code. GitHub builds every pull request that changes more than documents again on Windows, fails when `dist/` is not what the sources give, and runs the suites in Windows PowerShell 5.1 and PowerShell 7. `tools/doccheck.py` holds this README to the script: every parameter in a command line must exist, the counts it repeats must be those of the catalog, every picture and link inside it must lead somewhere, and the layout must name every file. [Build and test](#build-and-test) has the commands.

## Screenshots

These are Palisade 1.35.0 on a Windows 11 Enterprise 26H2 VM, run elevated: its real windows after a real scan of that PC, drawn to images in Light and, last, in four of the dark themes. The main window and the reviews are drawn at 1920 by 1080, a full HD screen, so the lists show their texts whole; open a picture to see it at full size. No Apply button was pressed: each dialog was opened, drawn and closed. For the comparison, ten protections were switched on while the reference was saved and put back as they were before the comparison. For pictures 16 and 17, harmless stand-ins for eight backdoors were planted, and removed after the pictures. The VM is a test machine without a TPM and with Defender's real-time protection switched off, so several findings are real ones. The names of the PC and of the signed-in user were written as PC-01 and user before each picture was taken.

`tools/screens.ps1` draws them all again into `docs/screens`, or the ones `-Picture` names, after a read-only scan of the PC it runs on. It needs the desktop session connected, as Windows draws nothing without a display, and it stops when it cannot draw. Pictures 7, 16 and 17 change the PC for a moment, need elevation and are skipped without it: 7 switches the ten protections on while it saves the reference and puts each back as it was, and 16 and 17 plant the stand-ins and remove them; the script's help says what each stand-in is and why none can run code of an attacker. `-Picture` takes numbers and ranges in one list, as `-Picture 6,8-10`, also under `powershell.exe -File`; an unknown number stops it. `-Width` and `-Height` set the size of the main window and of the reviews, 1920 by 1080 when not given.

**Overview.** The posture score of the curated checks, compliance with the Microsoft baseline (14% on a PC that never had it applied), and counts of failing, warning, flagged and not-default items. The profile list shows every built-in profile and profile file with how many of its checks the last scan found not passing; Preview changes, above it, opens the review. Each top finding starts with its Hardened box.

![Overview tab](docs/screens/Palisade-1-overview.png)

**Security settings.** Every check with its current value, the recommended value, the Windows default and whether the current value differs from that default. The first row filters the list; the second acts on the selected rows, Harden selected first. The detail pane says what the check does, the side effects people may notice and how to undo it. Here it shows `EXEC-CERTPAD` (CVE-2013-3900), whose two settings, native and WOW6432Node, are listed on the right.

![Security settings tab with the detail pane](docs/screens/Palisade-2-security-settings.png)

**Quick hardening.** One switch per common protection, each with its side effects in a column. A switch is the Hardened box of its check, so this list and Security settings always agree. Two boxes are ticked here, Clipboard sync across devices off and LLMNR off: each is framed and shows the position it will be set to, and the bar at the bottom counts them. Review and apply would show both in one review; nothing was applied. A box that cannot be clicked is greyed and says why when the pointer is on it: here, among others, the firewall, which is on in Windows by default, so it has no off position.

![Quick hardening tab](docs/screens/Palisade-3-quick-hardening.png)

**Review.** Nothing is written before this dialog. Previewing the Essential profile on this PC proposes 87 changes and selects them all: Defender and attack surface reduction rules, firewall logging, legacy name resolution, the running IPv4 and IPv6 stack and more. The first, `AV-RTP`, is selected: Defender's real-time protection, off on this VM, would be switched on, and the pane below says what it does and its side effects. A System Restore point can be created first.

![Review dialog of the Essential profile](docs/screens/Palisade-6-review-dialog.png)

**Microsoft Security Baseline review.** Applying the baseline profile proposes 360 changes and selects them all. `MSB-10537`, highlighted, makes Windows ignore local firewall rules on networks of the Public profile. The picture was drawn at the console of the VM, so it starts ticked; in a session that came in over Remote Desktop it starts unticked with LOCKOUT RISK, as the rule the session came in on would be ignored. A value someone already configured starts unticked too, because it may be stricter than the baseline, for example from CIS or a STIG.

![Review of the Microsoft Security Baseline profile](docs/screens/Palisade-8-baseline-review.png)

**Details and actions.** Every row of every list opens this window (a double-click, Enter or Alt+Enter, the right-click menu or Details and actions): the state now, the recommended value and the Windows default, every command that applies to the row with what it would write, and the full description. `NET-LLMNR` here: its policy is not set, so LLMNR is on, as Windows ships it. Set to the recommended value would write `EnableMulticast` = 0 to the DNS client policy and opens a review first; Set to the Windows default is greyed, as the setting is already there.

![Details window of NET-LLMNR](docs/screens/Palisade-9-details-window.png)

**Changes.** The journal, batch by batch, with its integrity status ("hash chain intact" over 5,015 entries, most of them from tests that applied 446 settings at once and undid them). The selected batch undid a test of `NET-SRCROUTE` and `NET-ICMPREDIR`, the running IPv4 and IPv6 stack and the registry values: for each, the value before, the value written, the value read back and the result. Restore, Replay and Export work on the selected batches or entries; the buttons on the right work on the journal as a whole.

![Changes tab with the hash-chained journal](docs/screens/Palisade-5-changes-journal.png)

**Compare with reference.** Drift from a hardened build. A reference snapshot was saved with ten protections switched on, and each was then put back as this PC had it, most of them not set, as Windows ships them. The comparison lists all ten as Changed, the value of the reference against the value now, each with the check that writes it in the Check column: Windows Script Host (`EXEC-WSH`), WPAD (`NET-WPAD`), AutoRun (`EXEC-AUTORUN`), command lines in process creation events (`LOG-CMDLINE`), the UAC prompt for administrators (`PRIV-UACADMIN`), LLMNR (`NET-LLMNR`), PowerShell script block logging (`LOG-SBL`), clipboard sync across devices (`DATA-CLIPSYNC`), Remote Assistance (`RA-ASSIST`) and mDNS (`NET-MDNS`). The note above the list sums up the comparison, and a double-click on a row opens the check that writes it.

![Compare with reference tab](docs/screens/Palisade-7-compare-with-reference.png)

**Export report.** The parts and formats of a report of the last scan, here an audit report: the Credential Protection and Local Accounts categories and the audit policy, in all five formats. Each part says how many checks or items the scan holds, a part it did not read cannot be ticked, and Save asks where to write the files. `-ReportSection` and `-ReportFormat` are the same choices on the command line.

![Export report window set up for an audit report](docs/screens/Palisade-12-export-report.png)

**Running & persistence.** The inventory, filtered to what the scan flagged (Low and above) that is not part of a default Windows. First comes `SetupComplete.cmd`, a script that Windows runs as SYSTEM when an installation or a feature update completes, which was placed on this VM before its upgrade; then the port of Remote Desktop, open on the network, and the unsigned Git programs that ran the tests, started with an execution policy bypass. The OneDrive entry in the Run key, selected, runs from a user AppData folder; the detail pane lists its reasons and the one action Palisade offers for it, which the Action list holds too.

![Running and persistence tab, filtered to flagged items](docs/screens/Palisade-4-running-persistence.png)

**Backdoors found.** The same tab after a scan with harmless stand-ins for eight backdoors, planted for this picture by `tools/screens.ps1` and removed after it. All eight are flagged, each with why:

- the sticky keys backdoor, a debugger on sethc.exe, selected (High; `PERS-ACCESSIBILITY` and `PERS-IFEO`);
- the default named pipe of Cobalt Strike (High; `PERS-PIPES`);
- a svchost.exe that runs from ProgramData, a copy of ping.exe signed as part of Windows (High; `PERS-MASQUERADE`), and the service that starts it (High; `PERS-SERVICES`);
- a program stored in the registry (High; `PERS-REGHIDE`);
- a WMI event subscription that would start a program four minutes after Windows starts (High; `PERS-WMI`);
- a task that runs hidden, encoded PowerShell as SYSTEM (Medium; `PERS-TASKS`);
- a Run value for every user that starts the svchost.exe copy (Low; `PERS-RUNKEYS`).

Between them are real items of this VM: `SetupComplete.cmd`, which Windows runs as SYSTEM after an upgrade, the port of Remote Desktop, the PowerShell script in a Temp folder that drew this picture, and OneDrive, which runs from AppData. Before 1.26.4 the copy of ping.exe, its service and its Run value counted as default Windows because Windows signed the file, so "Not default Windows only" hid them. The detail pane gives the reasons for the debugger and the one action for it, Remove value.

![Running and persistence tab with eight planted backdoors flagged](docs/screens/Palisade-16-backdoors-found.png)

**Backdoors on the Overview.** The Overview of that scan. After the two about the antivirus, which is off on this VM, the top findings show three more Critical ones: the accessibility programs (`PERS-ACCESSIBILITY`), Image File Execution Options (`PERS-IFEO`) and the named pipes of attack tools (`PERS-PIPES`). Their Hardened boxes are greyed, as they are findings to look into, not settings Palisade changes; their items are on Running & persistence.

![Overview tab after the scan with the planted backdoors](docs/screens/Palisade-17-backdoors-overview.png)

**About.** The copyright and license under the title, as in the About box of the AIP Linux Control Panel, and under them where to send bugs, feedback, comments and questions; then the version and build, the website, the contact address and GitHub, the file and its SHA-256 to compare with a release, PowerShell, Windows, the session, the theme, what is inside, where the data is kept, the everyday command lines for this copy, and the notices. `-About` prints these facts on the command line.

![About window](docs/screens/Palisade-10-about.png)

<details>
<summary>The dark themes: Graphite, Cyberpunk, Starship and Phosphor</summary>

**Graphite.** The Overview in the dark theme, which follows Windows when its apps are set to dark, or `-Theme Graphite`. In Graphite the title bar is Palisade's own.

![Overview tab in the Graphite theme](docs/screens/Palisade-11-graphite-overview.png)

**Cyberpunk, Starship and Phosphor.** The three playful dark themes of 1.13.1, chosen in the Theme box or with `-Theme`: Cyberpunk (neon on night violet), Starship (a bridge console: orange and peach on black, lavender buttons) and Phosphor (a green-screen terminal, here on the Security settings tab). They pass the same contrast rules as the other themes.

![Overview tab in the Cyberpunk theme](docs/screens/Palisade-13-cyberpunk-overview.png)

![Overview tab in the Starship theme](docs/screens/Palisade-14-starship-overview.png)

![Security settings tab in the Phosphor theme](docs/screens/Palisade-15-phosphor-security-settings.png)

</details>

---

The rest of this file is the reference: how to run it, every tab, profiles, the full command line, the change and trust rules, the heuristics, the build, what has been validated, and the known blind spots.

## Requirements and install

Palisade is one PowerShell file. It needs no installer, service or module: it runs from wherever it is saved, and deleting it removes it. To install it for every user of a PC there is a [package](#install-it-for-every-user). What it writes stays in `%ProgramData%\Palisade` (the journal, reports, logs, saved profiles and quarantined files), or in `%LOCALAPPDATA%\Palisade` when it runs without elevation and so changes nothing; keep the first for as long as you may want to restore a change.

### What it needs

| Need | Minimum | Without it |
|---|---|---|
| Windows | Windows 10 or 11, 64-bit. It has run on Windows 10 Pro 22H2 and Windows 11 Enterprise 24H2 and 26H2; since 1.32.0 its tests also run on GitHub's Windows 11 on ARM64 and Windows Server 2025 (see [Validation status](#validation-status)). It cannot run on S mode, Windows 10 S, Team (Surface Hub) or IoT Core, which run no desktop scripts, nor on Windows 10 1507 and 1511, which have PowerShell 5.0; 32-bit Windows is untested. `docs/RESEARCH-1.20.md` maps the Windows 10 variants, and `docs/WINDOWS10-APPLICABILITY.md` lists which checks apply on each release and edition. | On macOS and Linux, PowerShell 7 runs only `-About`, `-ListChecks`, `-ListProfiles` and `-ListToggles`. |
| PowerShell | Windows PowerShell 5.1, which every Windows 10 and 11 has, or PowerShell 7.2 or later (MSI, winget or Microsoft Store); below 7.6, which Microsoft supports, it warns. | Nothing to install: use `powershell.exe`. |
| Administrator rights | To change anything, and to read every check (audit policy, security policy, optional features and some keys need them). | A read-only scan: those checks show NeedsAdmin, the inventory is partial, and the data goes to `%LOCALAPPDATA%\Palisade`. `-Apply` stops with exit code 3 and changes nothing. The window offers to restart elevated. |
| Scripts allowed | `-ExecutionPolicy Bypass` on the command line, as in every example here. It applies to that one process and changes no setting. | See [When it does not start](#when-it-does-not-start). |
| Full language mode | No application control policy (App Control for Business, AppLocker script rules) that runs the file in ConstrainedLanguage mode. | Palisade stops before it reads anything and says why. Have the policy allow the file, by a rule for its hash, path or signature. The window also loads its engine from text, which such a policy does not trust, and says so; the command line then still works. |
| A desktop | The window is WPF, which needs the Windows desktop. | The command line scans, changes, restores, replays and takes snapshots without a window (`-NoGui` and the modes under [Command line](#command-line)). Server Core is untested. |
| A writable data folder | When elevated, Palisade creates `%ProgramData%\Palisade` and limits it to Administrators and SYSTEM; a folder there that is a link or has another owner is moved aside. | If the journal cannot be written, nothing is changed. |
| Network | None. Palisade reads and changes this PC only; it downloads nothing and has no update check. | |
| System Restore (optional) | For `-RestorePoint`: System Protection turned on for the system drive. Windows makes at most one restore point in 24 hours. | Palisade notes that no restore point was made and goes on; every change is still in the journal and can be restored from there. Before a large batch, a backup or a VM snapshot is the surer fallback. |

### Get it

All four give the same file. The repository is public, so none needs a GitHub account.

1. With Git: `git clone https://github.com/Truvis/AIP-Palisade.git`, then run `AIP-Palisade\dist\Palisade.ps1`. To get Git: `winget install --id Git.Git -e`, or the installer from git-scm.com.
2. Without Git: on the repository page, **Code**, then **Download ZIP**. Unblock the ZIP before extracting it (`Unblock-File .\AIP-Palisade-main.zip`), or the extracted files keep the mark of a download.
3. The file alone: `dist/Palisade.ps1` holds everything, the nine profiles included; the `dist/profiles` folder beside it only holds copies to edit. Open the file on GitHub and use **Download raw file**, or from PowerShell (a file saved this way has no mark of a download):

   ```powershell
   Invoke-WebRequest https://raw.githubusercontent.com/Truvis/AIP-Palisade/main/dist/Palisade.ps1 -OutFile .\Palisade.ps1
   ```

4. A release: each release on the [Releases](https://github.com/Truvis/AIP-Palisade/releases) page has `Palisade.ps1`, the commented `Palisade.Source.ps1`, and `SHA256SUMS` with their hashes. From 1.26.2 on, a release also has the deployment package, `Palisade-<version>.zip` (see [Install it for every user](#install-it-for-every-user)). A release is a version that was tested and published; `main` can be newer. A file the browser downloaded has the mark of a download: after checking its hash, `Unblock-File .\Palisade.ps1`.

To see which copy you have, `-About` prints its version and the SHA-256 of the file; `Get-FileHash .\Palisade.ps1` gives the same hash. A copy from a release has the hash in that release's `SHA256SUMS`.

### Install it for every user

The deployment package installs Palisade into `%ProgramFiles%\Palisade` and adds it to the Start menu and to Settings > Apps > Installed apps. Microsoft Intune, Configuration Manager or another tool that runs a command as SYSTEM can do the same on many PCs. `python tools/make_package.py --out <folder>` builds it from a checkout, as a folder and its ZIP, `Palisade-<version>.zip`. The package holds the two builds, the nine profiles to edit, `Install-Palisade.ps1`, `Uninstall-Palisade.ps1`, the guide `DEPLOY.md`, the icon, the license, the notices and `SHA256SUMS`. The same commit always gives the same ZIP, byte for byte. In the extracted package, as administrator:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-Palisade.ps1
```

The installer checks every file against `SHA256SUMS` and installs nothing when one does not match. Palisade runs elevated, so only administrators and SYSTEM can change the installed folder. Installing changes no setting of Windows. Uninstalling, from Settings or with `Uninstall-Palisade.ps1`, removes the folder, the shortcut and the entry, and keeps `%ProgramData%\Palisade`, the journal included, unless it is given `-RemoveData`. An update is copied beside the old install, checked and then put in its place; when that fails, the old one stays. Profiles of your own in the `profiles` folder of the install are kept: an update takes them along (a changed copy of a delivered profile gets a number, `essential-2.json`), and an uninstall copies them to the data folder. While a program runs in the installed folder, Windows does not delete the folder itself: it is left empty, and the uninstaller says so.

[deploy/DEPLOY.md](deploy/DEPLOY.md) has:

- the command lines and the detection rule for a management tool;
- scans and profiles run from one;
- what to know first. A run as SYSTEM judges and changes the per-user settings of the people signed in, at the console or over Remote Desktop; with nobody signed in, the checks of those settings say so instead. And a run from a tool has no Remote Desktop session for Palisade to protect, so a change that would lock out a remote user is not unticked.

### Start it

The usual way: open PowerShell as administrator (Start, type `PowerShell`, **Run as administrator**), go to the folder, and run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1
```

Other ways, and what each does:

| Way | What happens |
|---|---|
| The same command from a window that is not elevated | The window asks whether to restart elevated (a UAC prompt). A command-line change (`-Apply`) stops with exit code 3 instead; scans and lists run read-only. |
| PowerShell 7: `pwsh -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1` | The same Palisade; every example here works with `pwsh` in place of `powershell.exe`. |
| Right-click the file in Explorer, **Run with PowerShell** | Windows runs it in Windows PowerShell with scripts allowed for that process (unless the policy is AllSigned), not elevated; the window then asks to restart elevated. |
| Double-click the file | Windows opens `.ps1` files in Notepad. That is Windows' design, to keep scripts from running by accident. |

Windows PowerShell started from PowerShell 7 with `Start-Process powershell.exe` (not by typing `powershell.exe`) inherits PowerShell 7's module folders, and there `Get-Acl` and `Set-Acl` cannot be loaded. Since 1.11.0 Palisade leaves those folders out of its own module path and says so in its log, and since 1.32.0 it loads modules only from the folders of Windows, of the PowerShell it runs in and of Program Files, never from your Documents. 1.10.1 and earlier took the failure for a data folder with an owner they do not trust and moved `%ProgramData%\Palisade` aside to `Palisade.untrusted-<date>-<time>`, so the window showed an empty journal: if that happened, delete the new, near-empty `Palisade` folder and rename the moved one back.

### When it does not start

| What PowerShell says | Why | What to do |
|---|---|---|
| `running scripts is disabled on this system` | Windows PowerShell's policy on Windows 10 and 11 is Restricted unless someone changed it. | Add `-ExecutionPolicy Bypass` to the command, as above. |
| `is not digitally signed` | The file has the mark of a download (browser or ZIP), and the policy is RemoteSigned, PowerShell 7's default. | `Unblock-File .\Palisade.ps1`, or add `-ExecutionPolicy Bypass`. |
| One of the two above even with `-ExecutionPolicy Bypass` | Group Policy sets the policy (`Get-ExecutionPolicy -List` shows MachinePolicy or UserPolicy), and that wins over the command line. | Sign the file with a code-signing certificate the PCs trust, or ask whoever manages the policy. |
| `Palisade cannot run here: ... ConstrainedLanguage mode` | An application control policy does not trust the file. | Have the policy allow it (above). Nothing was read or changed. |
| The browser says `ERR_FILE_NOT_FOUND` for a change report that Palisade just wrote | Up to 1.32.0 the report was opened in a browser that may not read it: the folder is for administrators, and a browser runs without their rights. The file was there. | Use 1.33.0 or later. A report of an earlier batch opens from the Changes tab, Report. |
| `Palisade could not read who owns C:\ProgramData\Palisade, so it was left as it is` | Windows did not give the owner of the data folder or the journal. Palisade moves its data aside only for an owner it read and does not trust. | Run `Get-Acl C:\ProgramData\Palisade` in the same kind of window: its error is the cause. Nothing was moved or changed. |
| `Applying changes needs an elevated PowerShell` (exit code 3) | The PowerShell is not running as administrator. | Run it from an elevated window. Nothing was changed. |

After installing anything with winget, open a new window: one that was already open keeps the old `PATH` and does not find the new command.

## Run it (Windows)

```powershell
# GUI. Offers to relaunch elevated; without elevation it is a read-only preview.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1

# Headless scan (never changes anything): HTML + CSV + JSON reports
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -NoGui -OutputPath C:\Reports

# Reference snapshot of a freshly installed Windows (run elevated on the clean machine)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -Snapshot C:\Ref\win11-25h2-pro-clean.json

# Every setting on this machine that differs from that reference (CSV + HTML)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -CompareTo C:\Ref\win11-25h2-pro-clean.json -OutputPath C:\Reports

# Export the risk catalog (also works with pwsh on macOS/Linux)
pwsh -NoProfile -File .\Palisade.ps1 -ListChecks -Format Csv -OutputPath .\Palisade-RiskCatalog.csv

# Profiles: list them, preview one (changes nothing), then apply it after a restore point
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -ListProfiles
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -Profile home
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -Profile home -Apply -RestorePoint

# What this copy is: version, build, SHA-256 of the file, where the data is kept (reads only, any OS)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -About

# The window in a dark theme whatever Windows is set to (Auto, Light, Graphite, Sand, Ocean, Midnight, Forest, Cyberpunk, Starship, Phosphor or Classic; Auto follows Windows)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -Theme Graphite
```

The command line is described in full under "Command line" below.

Run `dist\Palisade.ps1`; `dist\Palisade.Source.ps1` takes the same parameters and behaves the same, and is the one to read. Works in Windows PowerShell 5.1 and PowerShell 7.x. The GUI relaunches itself as a 64-bit, STA process when needed. A parameter that does not apply to the chosen mode (for example `-Format` without `-ListChecks`) is reported with a warning rather than silently ignored. If it does not start, see [When it does not start](#when-it-does-not-start).

## The window

The window has seven tabs. Rows open the same way in every list: a double-click, Enter or Alt+Enter, its right-click menu, or the Details and actions button opens the row's [details window](#details-and-actions). On the Overview a row leads on instead: a profile to its preview, a category to its checks.

Security settings and Running & persistence are laid out the same way, and the other tabs leave out the parts they do not need. The first row says what the list shows: Search, then the drop-downs and boxes that filter it. The second row acts on the selected rows, with the tab's one primary command first, in the brand colour, and a sentence says how a row opens. Below, the list and its detail pane share the height of the tab, so a small window still shows rows of both, and the bar between them moves. A column of a fixed width keeps it: when the window is too narrow for every column, the list scrolls sideways rather than cutting the headings to a few letters. An empty detail pane says what it will show.

The window is never larger than the screen, and its rows, boxes and fields have names for screen readers. Closing it while changes are made ends after the change being made, which is in the journal; while a scan runs, it asks first.

| Tab | What it does |
|---|---|
| Overview | Posture score (curated checks), Microsoft baseline compliance, counts, top findings, results by category, and the profile list: every built-in profile and every profile file, with its check count and how many of its checks the last scan found not passing. Preview changes opens the review; Load profile file takes a .json from anywhere. |
| Security settings | Every check with its Hardened box, current value, recommended value, Windows default and whether the current value differs from the default (the "Changed from Windows default" filter). Tick or untick the checks to change and review them together, harden or revert the selected checks, or save them as a profile file. Search takes a check id, a part of one (`NET-` lists the network checks) or several ids separated by commas or spaces, such as a list pasted from a report or a risk register: the status bar counts what it found and names any id that matched nothing, and Ctrl+A then selects every check shown for Harden selected or Revert selected. The detail pane says what the check does, its side effects, how to undo it, the risk, the ATT&CK techniques and the sources. The "Microsoft Security Baseline" category holds the generated checks. On Windows 10 the checks whose setting only another version of Windows has are left out until the box "Other Windows versions" is ticked, a search finds them or the status N/A is chosen. |
| Quick hardening | 37 switches, each with its side effects in a column and a tooltip (Defender RTP, SMBv1 off, LLMNR off, NetBIOS off, RDP off, WinRM off, LSA protection, WDigest off, PowerShell 2.0 off, script block logging, HVCI, vulnerable driver blocklist, ...). A switch is the Hardened box of its check, so this list and Security settings always agree. Where Windows passes the check by default (WinRM off, WDigest off, real-time protection, the firewall, UAC and others) the box is greyed and says so; the Windows default can still be written from the row's details. A search box finds switches by name, check id, severity, status or current value, and takes several ids as Security settings does. On Windows 10 two of them, for settings of Windows 11, are listed only when the box "Other Windows versions" is ticked or a search finds them. |
| Running & persistence | The inventory: what runs, what starts code, hiding places, event logs and the audit policy (see [Running & persistence](#running--persistence)). Every item has a signature origin, path class, score and reasons, and an item with a supported fix goes through the same review and journal as a setting. |
| Changes | Journal batches and entries with before, after and read-back values; integrity status; Restore (undo), Replay (re-apply, also on another machine), export, and per-batch HTML and CSV change reports. A batch or a single change opens like any other row. |
| Compare with reference | Save this PC as a reference snapshot, or compare it with one: every setting that changed, exists only here, or exists only in the reference. |
| Log | The session log, also written to the `Logs` folder of the data folder: `%ProgramData%\Palisade\Logs`, or `%LOCALAPPDATA%\Palisade\Logs` when Palisade runs without elevation. |

The About button (top right) says what is running and whose it is: the copyright and license, where to send bugs, feedback, comments and questions, the website, the contact address and GitHub, then the version, which of the two builds, the script file and the SHA-256 it had when Palisade started (with a note when the file on disk has changed since, or is gone), PowerShell and Windows, whether the session is elevated, how many checks, quick toggles and profiles are inside, the data folder, journal, reports and log, the everyday command lines for this file, and the notices for what the script carries from others. Copy puts the text on the clipboard for a bug report; it names no computer and no user apart from what the paths hold. `-About` prints the same facts as one object, creates nothing, and also runs on macOS and Linux. To know a file is the released one, compare its `Sha256` with the hash in `SHA256SUMS` of its release on the [Releases](https://github.com/Truvis/AIP-Palisade/releases) page; for a file you signed yourself, compare `UnsignedSha256`.

### Changing a setting

Every row of the Security settings, Quick hardening and Top findings lists starts with a Hardened box. It is ticked when every setting of the check has a value that passes, as of the last read.

1. **Tick what to change.** A click only ticks or unticks the box: nothing opens and nothing is written. A ticked box shows, in a frame, the position it will be set to, and its tooltip names the command it plans and the value it writes, for example "Tick it, then Review and apply, to set the recommended value. Writes REG_DWORD 0 (0x0) to HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast. Now: (not set)." Unticking writes the Windows default, or the off value where a check has one (Remote Desktop, LSA protection, memory integrity, the vulnerable driver blocklist), and is offered only when that ends with the check no longer passing.
2. **Review and apply.** A bar at the bottom of the window counts the ticks by what they do: to harden, back to the Windows default, to switch off. Its Review and apply button plans every tick into one review, where each change can still be left out; Clear ticks takes them all away. Cancel in the review keeps the ticks.
3. **Apply.** Nothing is written until Apply in the review. A change that lowers protection, could lock you out of the PC or replaces a value someone configured is confirmed once more, and Enter answers No to that question. After a clean apply the window stays where it is: the rows are read again and the status bar says what was written. When something failed, did not take effect or was left out, a summary opens and the Changes tab shows the new batch selected.

A box that cannot be clicked is greyed and says why when the pointer is on it: Palisade only reads the check, the session is not elevated, the check does not apply to this PC, Windows passes the check with its default so there is no off position, or the setting has no documented default to go back to. A tick that the next reading makes pointless (the setting is already there, or the box can no longer be clicked) goes by itself, and so does one whose check is no longer listed, which Review and apply says. A check whose settings are all set but whose status says otherwise (a restart is pending) shows as ticked, and its tooltip says so.

A profile, the toolbar buttons with "selected" in their name and any command started for several rows end in the same review, and always with the summary afterwards.

### Details and actions

Everything else about a row is in its details window: double-click the row, press Enter or Alt+Enter on it, right-click it (or press the Menu key or Shift+F10), or select it and use the Details and actions button. The window says what the row is, shows its state (for a check: the value now, the recommended value and the Windows default) and lists everything that can be done with it. Each command has a sentence beside it that names what it writes. A command that cannot run now stays in the list with the reason: already at the recommended value, does not apply to this version or edition of Windows, needs administrator rights, another task is running, the last scan flagged nothing to show, or the console or Settings page it opens is not part of this edition. Closing the window changes nothing, and Close is its default button, so Enter twice is harmless. Choosing a command closes the window and opens the review; nothing is written until Apply there.

What a row offers depends on what it is:

| Row | Commands |
|---|---|
| A check Palisade writes (546 of 664) | Set to the recommended value, Set to the Windows default, Switch this protection off (the four checks that have an off value), Check again. A write is offered exactly when it would change something. |
| A check Palisade only reads (118) | Where it is changed: a Windows Settings page, BitLocker in Control Panel, a management console (Services, Local Security Policy, Local Group Policy Editor, TPM), Registry Editor, the folder of the hosts file, the list of the items behind an inventory finding, or, for twelve checks, a sentence saying who changes it (Group Policy or MDM, boot options, the members of a group, software Palisade does not install, permissions it does not rewrite). |
| A service, task, autostart entry, firewall rule, persistence point | Its actions (disable, remove, reset; a service can be set to Manual, and a disabled service or task can be enabled again), the check that reports it, its file location, and the Windows console for everything else. A firewall rule set by Group Policy or device management has no action here: change it where it is set. |
| A process, or a listener with the process behind it | End process, unless it is one Palisade does not end; then the row says why (Windows cannot run without it, it hosts services, it belongs to Microsoft Defender, Palisade runs under it). Also what starts it: the commands of the service that runs in it, or of the scheduled task or startup entry that runs its program. Task Manager for everything else. |
| A WMI event subscription | Remove WMI subscription: its consumer, its bindings and the filters nothing else uses. |
| A file share | Stop sharing. The folder and its files stay. |
| An event log | Enable log or Disable log, journaled like any change, and Event Viewer. A classic log (Application, System, Security and the like) has no action: Palisade does not switch it off. |
| An audit policy subcategory | Success and failure, success only, failure only, or off, journaled like any change. |
| A file in a Startup folder | Move to quarantine: the file goes to `%ProgramData%\Palisade\Quarantine` under the name of its SHA-256 and can be put back from the Changes tab. |
| A policy value | The check that writes that value, when Palisade has one, and Registry Editor, with the advice to change it at its source. |
| A driver, certificate, installed program | The Windows tool that changes it: Device Manager, the certificate store of the computer or of the user (`certlm.msc` or `certmgr.msc`, under Trusted Root Certification Authorities, Certificates), or Installed apps in Settings. Palisade does not disable drivers, delete certificates or run uninstallers; the row says so and opens that tool. |
| A Store app | Remove app, for every user. It cannot be undone from the journal: install the app again from the Store. |
| An item of the hiding places | Its action where Palisade has one (remove the value, reset the Remote Desktop DLL, ask the user before shadowing, reset the Safe Mode shell); otherwise how to remove it by hand, the check that reports it and its file location. |
| A recorded change, or a batch | Restore the value from before it, apply it again, open its report. |
| A difference from a reference | The check that writes the setting, when Palisade has one. |

The context menu holds the same commands, without the ones that cannot run now. Its first entry, in bold, is what a double-click does: Details and actions, for every row. When several rows are selected and one of them is right-clicked, the menu offers what the toolbar buttons do for the selection.

A command belongs to one of five kinds, and its sentence says which: written by Palisade after a review, journaled and restorable; done by Palisade after a review but not undoable (removing an app package, ending a process, removing a WMI subscription, stopping a share), in which case it also says how to get the thing back; done in Windows, which Palisade opens; read-only; or not possible from this PC, with the reason.

A command that takes you somewhere arrives: "Show the flagged items" brings the Running & persistence tab to the front with those items listed, selected and counted in the status bar, and is greyed with the reason when the last scan flagged none. A category, a check shown from another list and the batch of a finished change are selected the same way.

### Look and feel

- **Themes.** Nine themes: three light (Light, Sand, Ocean) and six dark (Graphite, Midnight, Forest, and the playful Cyberpunk, Starship and Phosphor). On its own the window follows Windows: Graphite when the app mode under Settings, Personalization, Colors is dark, Light otherwise. The Theme box at the right end of the status bar switches at once; `-Theme` sets the theme at start, and `-Theme Classic` gives the look of 1.7.0 with the Windows controls. Under a Windows contrast theme, with no theme chosen, Palisade uses the Windows controls and the colours of that theme and shows no Theme box. In a dark theme Palisade draws its own title bar, since the one Windows draws for a desktop program stays light.
- **Contrast.** Every colour of the window has a name in one table, and the build fails when a pair of them that carries text or meaning falls below its WCAG 2.2 contrast in any of the nine themes. Phosphor keeps amber, red and blue for the status colours, so a warning still looks like one.
- **Icons.** Every tab and button carries an icon from Windows' own icon font (Segoe Fluent Icons on Windows 11, Segoe MDL2 Assets on Windows 10), so the tool stays a single file.
- **Marks and boxes.** A column that only reports something shows a check mark, never a box: Needs restart (Windows must restart before the change takes full effect; Palisade never restarts the computer itself), Can undo (Restore can put the setting back), and Trusted (a journal file passed its integrity check). Pointing at the heading or a cell says what the mark means. The boxes that do something, Hardened and Apply, stay boxes.
- **Tooltips.** Every button, check box and drop-down says what it does, and every row of the Overview, Security settings and Quick hardening lists shows the side effects of its check.
- **Spacing.** The five windows share one spacing scale: every margin and padding is 0, 2, 4, 6, 8, 12 or 16 pixels, every button has the same padding and minimum width, the content of every tab and dialog sits 12 pixels in, and every tab and dialog has at most one primary button in the brand colour. `tools/xamlcheck.py` holds the windows to that.
- **Motion.** Three things move, each for 0.2 seconds or less: a tab that comes to the front, the progress bar as it fills, and a dialog that opens. Nothing moves where Windows has animations switched off, in a Remote Desktop session, on the Basic Display driver of Windows, or without graphics hardware.

Message boxes, file dialogs and the elevation prompt are drawn by Windows and keep its look.

## What Palisade checks

### Settings

The checks fall into 17 categories: Updates & Lifecycle, Microsoft Defender Antivirus, Attack Surface Reduction Rules, Windows Firewall, Network Protocols & Exposure, Remote Access, Credential Protection, Local Accounts & Password Policy, Privilege & UAC, Execution & Content Trust, Logging & Visibility, Platform & Boot Integrity, Data Protection, Security Service Integrity, Persistence & Tampering Indicators, Lockdown (opt-in), and Microsoft Security Baseline, which holds the generated checks.

Every check says what it does and what people may notice once it is applied, written for this tool from Microsoft documentation (Intel's for `PLAT-AMT`, and Chromium's for two notes on browsers) and tagged as verified (checked against the pages it cites) or inferred (follows from how the setting works); 325 of the 664 notes are verified. The text appears in the Security settings detail pane (What it does, Side effects you may notice, Before you apply with the undo path, Why it matters, sources), as a tooltip on every row, and in the review before anything changes. Running & persistence actions say what stops working, and restore or replay items what comes back.

- **A check that cannot apply** to this PC shows N/A, greyed, with a reason that names what is missing: a newer release of Windows 10 or 11 or a later monthly update (the one that brought the setting, and the build this PC runs), another edition, or something not installed or not in use (Microsoft Office, PowerShell 7, Microsoft Edge, WSL from the Microsoft Store, onboarding to Microsoft Defender for Endpoint, the Xbox services, or a setting the Defender platform of the PC does not have yet). Such a check cannot be hardened, a profile leaves it out, and the score does not count it. `docs/WINDOWS10-APPLICABILITY.md` and `docs/WINDOWS11-APPLICABILITY.md` list, for every release and edition, which checks apply and why the others do not.
- **A risk that is not installed passes.** A check that switches off something that is a risk in itself (SMB 1.0, Telnet, IIS, the OpenSSH server, PowerShell 2.0, Recall and others) passes when it is not installed, and says "(not installed)".
- **Lockdown (opt-in)** holds seven switches that close a whole way of starting code: Run keys not processed, RunOnce keys not processed, approved shell extensions only (Windows 10 up to 1909 and Windows 11 up to 23H2, as the other versions do not read that policy), signed Office add-ins only, no WSL, no programs from removable disks, and no removable storage. None is part of a profile; each reads as Info until it is set, or N/A where it cannot apply.
- **Drift from what was applied.** `PERS-DRIFT` compares every setting Palisade changed on the PC, as the journal recorded it, with the state now, and fails when one has since changed to a value that protects less.

### Running & persistence

The Running & persistence tab is the inventory. Every part only reads.

- **What runs:** processes, services, drivers, scheduled tasks (with the ones hidden from Task Scheduler), TCP listeners, file shares, Store apps with how each was signed, installed software, and the trusted root certificates that are not part of Microsoft's root program (one with the name of a Windows root is High). A running process also offers what starts it: the commands of the service that runs in it, or of the scheduled task or startup entry that runs its program. A shared program such as svchost.exe, rundll32.exe or powershell.exe is linked to a task or entry only when the whole command line matches, and disabling what starts a process does not end the copy that runs now.
- **What starts code:** 101 startup and load locations, by the yardstick of Sysinternals Autoruns: every autostart category that tool lists has rows here, and so do the places Windows 11 added (the debuggers and open commands of packaged apps, assistive technologies, provisioning commands, the WSL install location, WebView2 overrides, the Sysmon driver altitude, drivers that memory integrity is told to block by name, Windows Terminal started at sign-in, and a Linux kernel of the user's own in `.wslconfig`). Each row knows what a default Windows holds in its location, and only what is beyond that is listed, under `PERS-ASEP` or `PERS-WINLOGON`. `docs/RESEARCH-1.10.md` lists the first 81 rows with their defaults and where those come from; the later ones are explained in `tools/rules_src.py`.
- **What is configured:** every value under the Policies keys, unattend files and the Windows Setup answer file the registry names, and the inbound firewall rules that Windows does not bring itself, with the ones that Group Policy or device management sets. A rule counts as one of Windows by its program too, not only by the group it names. A local rule that a policy puts out of force is listed and is no finding.
- **Event logs:** every event log Windows has (1,171 on the Windows 10 test PC, read in under 4 s), whether it is on, its type, records, size, what happens when it is full and its provider. A log that records attack activity and is on by default (PowerShell, WMI-Activity, the firewall, Remote Desktop, BITS, WinRM, AppLocker and others) but has been switched off is a finding of `LOG-CHANNELS`. Four logs Windows leaves off have checks and Quick hardening switches of their own: the Task Scheduler history (`LOG-TASKSCHED`, in Essential), and in the Strict profile the DNS client (`LOG-DNSCLIENT`), device connections (`LOG-USBDEVICES`) and the print service (`LOG-PRINTSVC`).
- **The audit policy:** its 60 subcategories, each with what it records now (success, failure, both or nothing, read with auditpol by GUID, so the language of Windows does not matter) and the Security log events it writes, taken from Microsoft's page for each subcategory (405 events). Typing an event id in the search box finds the subcategory that writes it: 4624 gives Logon, 4688 Process Creation, 4698 Other Object Access Events, 5156 Filtering Platform Connection. A setting that stops events being written is marked LOWERS PROTECTION. A subcategory that auditpol does not report reads "Not reported", and the check that judges it says Error. Rows are not findings: the LOG-AUD checks on Security settings judge the subcategories that matter most. A domain Group Policy that sets the audit policy sets it again at its next refresh.
- **Hiding places**, below.

Every item gets a signature origin, a path class, a score and the reasons for it ([Inventory heuristics](#inventory-heuristics)).

### Hiding places

A part of its own lists where programs, data and accounts hide beyond the startup locations, and the signs a rootkit leaves when two views of the same thing disagree. `docs/RESEARCH-1.15.md` gives the sources of each place. On the Windows 10 test PC this part takes 9 s in PowerShell 7 and 13 s in Windows PowerShell 5.1, most of it the walk of the registry, which stops at 30 s and then says so.

| Check | What it reads |
|---|---|
| `PERS-BITS` | BITS jobs that start a program when they end, or download a program into a folder users can write to |
| `PERS-PSPROFILE` | PowerShell profiles, above all one that runs for every account |
| `PERS-SHORTCUTS` | Shortcuts that start a script host with download commands, a browser with an extension from a folder or opened to remote control, or a command hidden behind a long row of blanks |
| `PERS-BROWSEREXT` | Browser extensions forced in by policy or the registry, or loaded unpacked, in Chrome, Edge, Brave and Chromium |
| `PERS-PORTPROXY` | Port forwarding rules of netsh, and whether IP Helper, which applies them, is running |
| `PERS-HIDDENACCT` | Local accounts hidden from the sign-in screen or named with a trailing `$`, and whether one is an administrator |
| `PERS-REMOTE` | SSH keys that sign in without a password, in the files the configuration of the SSH server names (its Include files and the options of its service too), the certificate authorities it trusts, its shell, and the programs of its `ForceCommand` and `Subsystem` lines, a Remote Desktop service DLL other than termsrv.dll, and shadowing without the user's consent, in the machine and the user policy; plug-ins of Windows Remote Management and PowerShell remoting endpoints whose DLL is not validly signed, that run a start script or as another account, or that let ordinary accounts in |
| `PERS-ADS` | Alternate data streams, those of folders too, and hidden program files where malware drops its files; a stream with a well-known name such as Zone.Identifier is judged by what it holds |
| `PERS-OFFICE` | What Office loads from its STARTUP and XLSTART folders, macros in Normal.dotm and Outlook, a second Normal template named by `GlobalDotName` or kept in the program folder of Office, and Trust Center values that let macros in |
| `PERS-EARLYBOOT` | Windows Setup scripts that run as SYSTEM, the scripts of a feature update named in `SetupConfig.ini`, the program the firmware hands Windows (WPBT), Safe Mode services whose program is unsigned, lies in a folder users can write to or is a Windows program that runs something else (judged by their DLL when svchost.exe hosts them), the Safe Mode shell, files from a folder users can write to that are set to replace Windows files at the next restart, and the scripts Reset this PC runs |
| `PERS-EVASION` | .NET event tracing switched off, AMSI providers that are not signed, code integrity policies other than those Windows ships, and persistent network filters that cut a security product off from the network, the way EDRSilencer does |
| `PERS-DLLHIJACK` | Eight DLLs that services and programs of Windows load by name although Windows does not ship them |
| `PERS-PIPES` | Named pipes open now under the default names of attack tools, from four Sigma rules whose authors each item names |
| `PERS-REGHIDE` | Programs and scripts stored in registry values, names with control characters that regedit cannot show, and binary data among the console settings |
| `PERS-ROOTKIT` | A process that WMI lists and Windows does not, or the other way round; a connection of a process no list shows; a driver that runs without its file; the configuration key of r77; a kernel started with test signing, without integrity checks or with kernel debugging |
| `PERS-MASQUERADE` | Processes that pose as Windows programs: `svchost.exe` outside System32, `lsass.exe` not started by `wininit.exe`, a name one letter away from a Windows program that Microsoft did not sign |
| `PERS-VULNDRV` | Every driver the service manager knows, looked up in the LOLDrivers list of known vulnerable and malicious drivers (708 drivers, 121 of them malicious, read on 2026-12-11) by the SHA-256 of its file and by its Authenticode hash, which survives a change of signature. Malicious is Critical, vulnerable and loaded High, vulnerable and installed Medium. |
| `PERS-DRIVERS` | Drivers without a valid signature or in a folder users can write to. Keyboard and mouse filter drivers of other makers are listed, and are a finding when Microsoft's hardware program did not sign them |
| `LOG-CLEARED` | The newest 20 times an event log was cleared: event 1102 in the Security log (read only when elevated) and 104 in the System log |
| `PERS-COM` | Per-user COM classes that put another program in place of the one of the PC, 32-bit and .NET classes too, classes sent elsewhere with TreatAs or to a script with ScriptletURL, and per-user type libraries that point at a script |

The boot execute values of later Windows versions (BootExecuteNoPnpSync, SetupExecuteNoPnpSync, PlatformExecute) are read with the startup locations. `AV-EXCL` also reads the exclusions of attack surface reduction, controlled folder access and the network protections, and those of IP addresses. An exclusion of a whole drive, a public or temporary folder, every process or a common type of program fails it. When a policy hides the exclusions from administrators, it warns that it could not read them instead of passing.

### Where to read more

The full list of checks, with risk, recommendation, Windows default, impact, what each check does, its side effects and their sources, ATT&CK techniques (validated against Enterprise ATT&CK v20.1) and sources, is in `docs/Palisade-RiskCatalog.md` and `.csv`. Coverage against Microsoft, CIS and DISA lists is in `docs/COVERAGE.md`. The review findings of every release are in `docs/REVIEW.md`, and the sources behind the rules in the `docs/RESEARCH-*.md` files (see [Layout](#layout)).

### Text Palisade did not write

Names, paths and command lines come from the system; change files and snapshots come from other people. Palisade treats all of it as data:

- Characters that cannot be seen, that break a line or that change the reading direction are written out, as in `invoice<U+202E>fdp.exe`, in the window, in reports and on the command line: control characters, line and paragraph separators, the direction embeddings, overrides and isolates (U+202A to U+202E, U+2066 to U+2069), and invisible characters that no script needs in a name (zero-width space, word joiner, invisible operators, the byte order mark, the blank Hangul fillers U+3164 and U+FFA0). The setting is still found and changed under its real name, and a key copied from a list in that form is accepted by `-InventoryAction`, `-Include` and `-Exclude` as long as it names one setting only. A name, path or command that holds direction controls adds 35 to an item's score (ATT&CK T1036.002). Left as they are, because ordinary text in some scripts needs them: the joiners U+200C and U+200D, the direction marks U+200E, U+200F and U+061C, the soft hyphen and variation selectors. Those, tag characters and look-alike letters from other alphabets can still make two names read the same; the signer and the full path tell them apart.
- In CSV files, a cell that a spreadsheet would run as a formula (it starts with `=`, `+`, `-`, `@`, a tab or a line break, also after leading spaces, or with a full-width form of the four signs) gets an apostrophe in front; plain numbers are left alone. OWASP's guidance is that no CSV escaping works in every spreadsheet, and that Excel can make an escaped formula live again when a file is saved and opened once more, so give programs the JSON reports. A row copied from a list with Ctrl+C is protected in the same way.
- A policy value whose name says password, secret, token, API or private key, credential or connection string is reported as set, never with its value, in the inventory and in snapshots; a password in an unattend file is reported as found, never shown. Numeric switches such as `LocalAccountTokenFilterPolicy` are shown as they are.
- Command lines are read up to 32,767 characters (Windows does not start longer ones) and every pattern has a 500 ms limit. A command line that is longer, or on which the rules ran out of time, is flagged instead of passing as clean.
- A journal or change file above 256 MB, a snapshot above 64 MB, an unattend file above 4 MB and a profile file above 1 MB are refused or reported as unread, not loaded.

## Profiles

A profile is a JSON file that picks checks from the catalog and the mode to apply each one in. It can only name checks Palisade already has, so a profile file cannot make Palisade write anything the catalog does not describe, and applying one goes through the same review, verification and journal as any other change. In a profile file that does not ship with Palisade, a row in Off or Default mode that lowers protection starts unticked. Nothing changes until the review is approved (in the window) or `-Apply` is given and confirmed (on the command line).

```json
{
  "format": "palisade.profile/1",
  "name": "Travel laptop",
  "description": "What it is for, shown in the profile list.",
  "caution": "Optional warning shown before the plan is built.",
  "basedOn": ["Essential"],
  "checks": ["FW-PUBLICSHIELD", {"id": "RA-RDP", "mode": "Off"}],
  "exclude": ["PLAT-VDB"]
}
```

`basedOn` takes the catalog tags `Essential`, `Strict` and `Baseline` (Microsoft Security Baseline members). `checks` adds checks, in `Recommended` mode unless the entry gives `Default` (the Windows default) or `Off`; `exclude` leaves checks exactly as they are. The result is in catalog order. Unknown fields, unknown or read-only checks, modes a check does not have, duplicates and a check that is both added and excluded are errors, so a typo never changes what a profile applies quietly.

| Profile | Built on | Checks | For |
|---|---|---|---|
| Essential | Essential | 132 | Low-impact hardening for almost any PC. |
| Strict | Strict | 211 | Adds settings that can affect legacy apps, remote management, older devices or Office macros. |
| Microsoft Security Baseline | Baseline | 382 | Microsoft's baseline for managed enterprise devices; shows a caution first. |
| Home PC | Essential + 7 | 139 | Adds low-impact protection against malicious attachments, scripts and USB drives. |
| Gaming PC | Essential + 4, minus 1 | 135 | Leaves the vulnerable driver blocklist alone, because some anti-cheat, overclocking and fan-control drivers are on it. |
| Developer workstation | Strict minus 17 | 194 | Leaves out what gets in the way of building and running your own code. |
| Small office | Strict minus 13 | 198 | Leaves out what most often breaks remote support, file sharing, macros and old NAS boxes or printers. |
| Travel laptop | Essential + 8 | 140 | Shields up on public networks, no network switching and no last user name at the sign-in screen, protection against DMA attacks, SMB signing, no NetBIOS, mDNS or WebDAV. |
| High security | Strict + 4 | 215 | Adds SMB without NTLM, no saved network passwords, shields up on public networks and VBScript removed; shows a caution first. |

The shipped profiles are built into the script and also copied to `dist/profiles/` as editable examples. Palisade lists every `*.json` file in the `profiles` folder next to the script and in `%ProgramData%\Palisade\Profiles` (where "Save as profile" puts new ones; `%LOCALAPPDATA%\Palisade\Profiles` when Palisade runs without elevation); a file identical to a built-in profile is listed once. Invalid files are listed with their errors. `-Profile` accepts a profile id (the file name), its name, or the path of any .json file. It looks for the id first and the name only when no profile has that id, so an id wins over a name. An id that two profiles share, or a name that two share when no profile has it as id (a changed copy of `strict.json` next to the script and the built-in Strict, say), is an error that lists both sources, so a file never stands in for a built-in profile without you choosing it; give the path to pick one.

## Command line

Everything the window does has a command-line form, and `tools/pslint.py` fails the build if a button, or a command that a row can offer, is added without one or without being listed as a window-only convenience. Changes always print the same preview the review window shows (ticked state, location, before and after, notes, side effects) and are only made with `-Apply`, which needs an elevated PowerShell and asks for confirmation; `-Confirm:$false` skips the prompt and `-WhatIf` reports what would happen.

| In the window | On the command line |
|---|---|
| Scan, Export report, Re-check selected | `-NoGui` (alias `-Scan`) `[-OutputPath dir] [-SkipInventory] [-Check ids] [-ReportFormat formats] [-ReportSection parts] [-FailOn severity]` |
| Stop (next to the progress bar while a scan or re-check runs) | Ctrl+C stops a scan started from the command line, and no report is written (the window only) |
| Profile list, Reload | `-ListProfiles` |
| Preview changes, Load profile file | `-Profile <id, name or file.json>` |
| Harden selected, Revert to defaults | `-Check <ids> [-Mode Recommended or Default or Off]` |
| Save as profile | `-SaveProfile <file.json> -Check <ids> [-Mode] [-ProfileName] [-ProfileDescription]` |
| Quick hardening switches | `-ListToggles`, `-Toggle <label>`, `-ToggleOff <label>` |
| The Hardened boxes of checks (tick, untick, Review and apply) | `-Check <ids>` for the ticked ones, `-Check <ids> -Mode Default` or `-Mode Off` for the unticked ones: one run per mode |
| Running & persistence actions | `-ListInventory [-OutputPath file.csv]`, `-InventoryAction 'key=action'` |
| Changes tab, Open change file | `-Journal [-JournalPath file.jsonl]` |
| Restore, Replay, Allow untrusted | `-Restore` or `-Replay` `[-Batch ids or last or all] [-JournalPath] [-AllowUntrusted]` |
| Export selected entries, Change report | `-ExportJournal <file.jsonl> [-Batch] [-JournalPath]` |
| Ticking and unticking in the review | `-Include` and `-Exclude` `<check ids, plan keys or *>` |
| Create a restore point, Apply | `-RestorePoint`, `-Apply` (with `-Confirm:$false` or `-WhatIf`) |
| Compare with reference | `-Snapshot <file>`, `-CompareTo <file> [-OutputPath]` |
| About | `-About` (wins over every other parameter; the others are reported as ignored) |
| The risk catalog (no button; `docs/Palisade-RiskCatalog.md` is this export) | `-ListChecks [-Format Markdown or Csv or Json] [-OutputPath file]` |
| The question at the start whether to restart as administrator | `-NoElevate` opens the window without asking |
| Theme (right end of the status bar) | `-Theme Auto` or `Light`, `Graphite`, `Sand`, `Ocean`, `Midnight`, `Forest`, `Cyberpunk`, `Starship`, `Phosphor` or `Classic` (the window only; Classic and Auto under a contrast theme have no Theme box) |
| Details and actions of one row | The command the row offers: `-Check <id> -Mode Recommended or Default or Off`, `-NoGui -Check <id>` (Check again), `-InventoryAction 'key=action'` (including `Enable task` and `Enable service (Manual start)`), `-Restore` or `-Replay` `-Batch <entry or batch id>`. Opening a Windows page, showing a row in another list and the reasons a command is unavailable are window-only. |

`-Include` and `-Exclude` work from the general to the specific, in four steps: `-Exclude *` unticks everything, `-Include *` ticks what Select all ticks, names in `-Include` tick their rows, and names in `-Exclude` untick theirs. A named exclude therefore always wins, and `-Exclude * -Include A,B` selects exactly A and B. A name is a check id or a plan key. With `-Apply`, a name in `-Exclude` that is neither (a slip of the keyboard) ends the run before anything is changed; one of a check that has nothing to change is only reported. Naming a row ticks it as a tick in the review would, including the rows that start unticked for safety (lockout risk, a change file that lowers protection, already configured, unreadable); the confirmation then says how many flagged rows are ticked. `-Include *` leaves those rows alone. Items the plan ruled out cannot be ticked from either place, and the apply step refuses them too: the preview marks them `[-]` (a value redacted in the journal, something Palisade cannot write back, a setting that is already in the state a restore would give it, a per-user setting of somebody who is not signed in, or a journal entry that failed the allowlist or integrity check without `-AllowUntrusted`). With `-AllowUntrusted` such entries can be ticked but still start unticked, so they are only applied when named.

`-Restore` and `-Replay` of this computer's own journal start with every row ticked that can be applied, except one that could lock you out, so `-Restore -Batch last -Apply` undoes the last batch. Undoing hardening lowers protection by design: those rows carry `LOWERS PROTECTION` in their note, the preview warns about them, and the confirmation counts them. From a change file (`-JournalPath`) or another computer, a row that lowers protection, changes how a service or task runs, or writes another registry type starts unticked, because there the file decides what "before" was: name it in `-Include` to apply it. A row from a line that failed the integrity check, or from a file that others than administrators can write to, needs `-AllowUntrusted` as well.

`-ToggleOff` plans the off value of a toggle where it has one and the Windows default otherwise, also where the check keeps passing with that default (WinRM off sets the service back to Manual start, for example). The window offers a box to untick only where the check would stop passing, and the Windows default as a command of the row's details otherwise, so the two differ on purpose. `-ToggleOff`, `-Mode Off` and `-Mode Default` keep the rows that lower protection ticked, with `LOWERS PROTECTION` in their note. The window asks once more before it applies them; the command line warns and counts them in its one confirmation, which `-Confirm:$false` skips. A row that could lock you out starts unticked here too.

`-Batch` takes batch or entry ids (8 or more characters of one is enough; a prefix that fits more than one batch or entry is refused), `last` (the default; `-ExportJournal` takes `all`) or `all`. `-InventoryAction` keys are the stable target keys `-ListInventory` prints, such as `Service|FOOSVC=Stop and disable service`; the action can be left out when an item has only one. `-OutputPath` with a change saves the plan as CSV. List modes write objects, so `-ListProfiles | Format-Table` and `-Journal | Export-Csv` work.

Exit codes: 0 done (including a preview, nothing to apply, or No to the confirmation), 1 usage or input error, 2 a change failed, did not take effect, was skipped or could not be written to the journal, 3 `-Apply` without administrator rights (also when nothing would change, because some settings cannot even be read without them), 4 a scan with `-FailOn` found a failed check of that severity or above. `-Apply -WhatIf` only says what would be applied and ends with 0, elevated or not; with `-WhatIf` Palisade writes only its log and what a reading run was asked for (a scan report, a comparison, a plan, the catalog, the inventory list), and `-Snapshot`, `-ExportJournal` and `-SaveProfile` say what they would write. An empty value ends the run with 1, before anything is read or changed, for `-Profile`, `-Check`, `-Toggle`, `-ToggleOff`, `-InventoryAction`, `-Batch`, `-JournalPath`, `-Snapshot`, `-CompareTo`, `-ExportJournal` and `-SaveProfile`; an empty `-OutputPath`, `-Include`, `-Exclude`, `-ReportFormat` or `-ReportSection` counts as not given. A place that cannot be written to also ends the run with 1, before the scan. Every command-line mode ends with one of these codes, so `$LASTEXITCODE` can be relied on after `& .\Palisade.ps1`; the window sets no exit code.

Ctrl+C during `-Apply` ends the batch, and the change being made at that moment is still written to the journal. Started from a 32-bit PowerShell, a scan or a change runs in the 64-bit one and ends with its exit code.

From another program, such as a scheduled task, a management tool or `cmd.exe`, `powershell.exe -File` passes `-Apply` and most parameters as typed, and a list as one text with commas, such as `-Include A,B`. Windows PowerShell 5.1 cannot take `-Confirm:$false` there: it stops with "Cannot convert 'System.String' to the type 'System.Management.Automation.SwitchParameter'". The line it can take is `powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& 'C:\Program Files\Palisade\Palisade.ps1' -Profile essential -Apply -Confirm:$false; exit $LASTEXITCODE"`. Without `exit $LASTEXITCODE` it ends with 1 whatever Palisade returned. PowerShell 7 takes `pwsh.exe -File ... -Apply -Confirm:$false` as it is. [deploy/DEPLOY.md](deploy/DEPLOY.md) has these lines for the installed copy.

```powershell
# Preview turning off clipboard sync, then apply it without a prompt (elevated)
.\Palisade.ps1 -Toggle 'Clipboard sync across devices off'
.\Palisade.ps1 -Toggle 'Clipboard sync across devices off' -Apply -Confirm:$false

# Put back what the most recent batch changed
.\Palisade.ps1 -Restore -Batch last -Apply

# Switch the DNS client log on (the key is one -ListInventory prints), and put it back
.\Palisade.ps1 -InventoryAction 'EventLog|MICROSOFT-WINDOWS-DNS-CLIENT/OPERATIONAL|ENABLED=Enable log' -Apply -Confirm:$false
.\Palisade.ps1 -Restore -Batch last -Apply

# Preview replaying a change file exported on another PC (see "Trust model for journal files"). A file in a folder
# that users can write to is untrusted: copy it to one only administrators can write to, or add -AllowUntrusted
# and name the rows in -Include
.\Palisade.ps1 -Replay -JournalPath .\Palisade-changes-PC1.jsonl -Batch all

# Save three checks as a profile and use it on another PC
.\Palisade.ps1 -SaveProfile .\laptops.json -Check FW-PUBLICSHIELD,ACCT-NETSELECTUI,DATA-CLIPSYNC -ProfileName 'Laptops'
.\Palisade.ps1 -Profile .\laptops.json -Apply
```

### Reports

A scan writes its report as HTML, CSV and JSON. `-ReportFormat` picks others, one or more of `Html`, `Markdown`, `Text`, `Csv` and `Json`: Markdown for a wiki or a pull request, Text for an e-mail or a ticket. CSV writes the checks, the inventory and the audit policy to files of their own, whose names end in inventory.csv and auditpolicy.csv. Every format but CSV holds the same parts: the computer and when it was scanned, the score and the counts, the findings to act on, every check by category, the inventory items flagged Medium or higher, and the audit policy with the events each subcategory writes. The full report also lists what is not default Windows. A report of a scan that did not read the inventory says so (`inventoryRead` in the JSON). It also names each part that could not be read, or not in full, with the reason (`inventoryErrors` in the JSON; the CSV files hold rows only). Addresses found on the PC are not links in the Markdown.

`-ReportSection` writes a report of some parts only, and the scan then reads only what those parts need. A part is a check category by its id or its name (`CRED`, `FW`, `'Credential Protection'`), a part of the inventory (`Processes`, `Services`, `Drivers`, `Tasks`, `Autoruns`, `Persistence`, `Policies`, `Network`, `Software`, `StoreApps`, `EventLogs`, `Hiding`, `AuditPolicy`), `Checks` for every category, `Inventory` for every part of it, or `All`, the full report and the default. A part of the inventory is listed item by item. A check that reads the inventory brings the parts it reads into the scan (the persistence checks need `Persistence`, for example), so it is judged on everything it reads. The score and the counts are those of the checks in the report, and the report says which parts it holds. In a full report the counts and the findings to act on leave out the checks of the Microsoft Security Baseline, which have figures of their own, and a sentence says so; a report of some parts counts every check in it. On the Windows 10 test PC, elevated, the audit report below took 4 seconds and the full scan 56. In the window, Export report asks for the same choices: the formats, the full report or the parts, and whether to open the report when it is written.

```powershell
# An audit report: the credential and account checks and the audit policy, as HTML and Markdown
.\Palisade.ps1 -NoGui -ReportSection CRED,ACCT,AuditPolicy -ReportFormat Html,Markdown -OutputPath C:\Reports

# Everything, as plain text
.\Palisade.ps1 -NoGui -ReportFormat Text
```

A scan ends with exit code 0 whatever it found. `-FailOn` makes it end with 4 when a check of that severity or above fails (`Critical`, `High`, `Medium`, `Low`, or `Any` for every failed check), and adds a last line that counts them and names up to 25. A check that could not be evaluated does not count as failed; the last line says how many there are. That is for a tool that acts on the exit code, such as an Intune remediation (`deploy/DEPLOY.md` has a detection script):

```powershell
# Exit code 4 when a check of High or Critical severity fails
.\Palisade.ps1 -NoGui -FailOn High -ReportFormat Json
```

## Seeing what is not default

Microsoft does not publish one list of Windows defaults, so Palisade answers "what is not default here?" in three layers:

1. **Documented defaults.** Every curated check carries the Windows default from Microsoft documentation, and the Security settings tab compares the effective current value with it ("Vs default"). Generated baseline checks show the default from the baseline transcription, for reference only: they pass only when the value is set.
2. **Policy values.** `HKLM\SOFTWARE\Policies` and `HKCU\SOFTWARE\Policies` are essentially empty on a stock install, so the inventory lists every value configured there as "not default Windows", and flags the ones that weaken security.
3. **Reference snapshot (exact).** Install the same Windows build and edition in a clean VM, run `-Snapshot` (or "Save this PC as a reference") elevated, then compare any machine with it. The snapshot holds:
   - catalog settings, every value under the Policies keys (including `...\CurrentVersion\Policies`), service start types, audit and security policy (including user rights), Defender preferences, firewall profiles and rules, optional features and scheduled tasks;
   - StartupKey, the raw content of every startup and load location Palisade knows (the 101 rows and 16 more places that code of its own reads, such as the Run keys, Winlogon, IFEO and the LSA packages), what ships with Windows included;
   - StartupItem, the command or file behind every service, driver, scheduled task, WMI subscription and Startup folder file, and how it is signed (Windows, Microsoft, third party, unsigned);
   - EventLog, whether each event log is on.

   Paths into the profile of the signed-in user are written with `%USERPROFILE%`, and the instance suffix of a per-user service is left out, so two PCs compare equal where they are equal. Service running state and other volatile values are left out; per-user values are those of the user whose settings Palisade reads (see Limitations). An area that could not be read (optional features without elevation, a Defender or firewall query that failed), or that a reference saved by an older version does not have (StartupKey and StartupItem came in 1.10.0, EventLog in 1.11.0), is named under "NOT COMPARED", so a missing area never looks like a difference or like agreement. A single setting or key that could not be read is listed as "Not compared", and the rest of its area is still compared. Settings and places that a newer Palisade reads and an older reference does not hold are listed as only on this computer, so save a new reference after an update. The Policies keys are read 8 levels deep and up to 5,000 keys.

## How a change works

1. **Plan.** Palisade reads the current state of every setting it would touch and builds a list of changes (only settings that are not already as they should be; a setting shared by two checks is planned once).
2. **Review.** A dialog shows each change: setting, before, after, impact, restart needed, whether it can be undone, notes. Four kinds of change start unticked, are skipped by "Select all", and need a second confirmation: changes that could cut off the person running Palisade (turning off Remote Desktop, a service it needs or the firewall rule of its port from a Remote Desktop session, the same for WinRM and the SSH server from a session over them, disabling the account you are signed in with or the last administrator), entries from a change file, or from a profile file that does not ship with Palisade, that would lower protection (or would change what an existing autostart entry runs), Microsoft baseline changes that would replace a value someone already configured (it may be stricter than the baseline, for example from CIS or a STIG), and changes of a setting whose current state could not be read. A restore or replay of an intact entry of this computer's own journal is different: its rows that lower protection start ticked, say so in their note, and applying them asks once more; a lockout risk starts unticked there too.
3. **Apply and verify.** Palisade first checks that the journal can be written, then re-reads each setting, applies it and reads it back. Changes that depend on each other, such as the account lockout values and services that need one another, are written in the order Windows accepts. Results are `Applied`, `NotEffective` (written but did not stick: typically Tamper Protection, Intune/GPO, or a service that would not stop), `Failed`, `NoChange` (already in the requested state) or `Skipped` (ruled out by the plan, or below, or the batch ended before the change was made: Palisade was closed, Ctrl+C was pressed, or the journal could not be written). If a setting changed between the review and the apply step, the journal records what was there when the change was made and the result says so; if the change would now lower protection although the review did not warn about it, it is skipped and has to be planned again. A firewall profile setting is written to the local store; when Group Policy keeps another value in force, the result is `NotEffective`, also when the local value was already the requested one. If a journal write fails, the batch stops so that no change goes unrecorded; the change made just before that is still in the change report, marked as not in the journal.
4. **Journal.** Every change that was written or tried is appended to `%ProgramData%\Palisade\changes.jsonl`; `NoChange` and `Skipped` rows write nothing, so they are in the log and the results, not the journal. A service that Windows stopped along with another gets an entry of its own. Each batch that changed something, or tried to, also gets `Reports\changes-<time>-<batch>.html`, `.csv` and a self-contained `.jsonl` slice; when one of them could not be written, the summary says which and why.
5. **Restore or replay.** On the Changes tab select a batch or entries. Restore returns each setting to the BEFORE value of the earliest selected entry that changed it; Replay applies the AFTER value of the latest. Both build a normal review plan first.

### Journal format

```
{"hash":"<64 hex>","prev":"<64 hex>","entry":{...}}
hash = SHA-256(prev + entry)   # entry = the exact JSON text after "entry": ; the first prev is 64 zeros
```

Entry fields: `v, id, batch, session, time (UTC), computer, user, tool, os, action, source, checkId, title, kind, key, location, target, before, after, verified, beforeText, afterText, verifiedText, result, changed, message, reboot, reversible, sensitive, trusted, restoredFrom`. The entry of a per-user setting also has `userSid`, whose setting it is, and an entry that was untrusted when it was exported has `untrustedSource`.

### Trust model for journal files

- `%ProgramData%\Palisade` is created with an admin-only ACL (SYSTEM and Administrators, inheritance off), in one step. An existing folder, a folder of Palisade inside it, or a journal is moved aside, not trusted, when it is a link or not owned by Administrators/SYSTEM. Since 1.33.0 each start also takes away what lets another account change something in that folder, such as the Full Control File Explorer gives when "Continue" is clicked on it, and names the account in the log.
- An elevated Palisade opens nothing through the shell (ATT&CK T1548.002): Windows looks up in the registry of the user, which every program of that user can write, what a `.html` file, a Settings link or a folder is opened with. Reports, Settings pages and Control Panel are opened by the desktop, without administrator rights; consoles, Registry Editor and Notepad are started by their full path. The tools an elevated Palisade starts, such as `dism.exe`, use the Temp folder in the data folder, not that of the user.
- The window and the command line load PowerShell modules only from the folders of Windows, of PowerShell and of Program Files. A module in the Documents of a user, which needs no administrator rights to put there, is not loaded by an elevated Palisade.
- A change file is trusted only when administrators or Windows own it and nobody else may write to it (1.33.0): one on the desktop can be changed by every program of that user. An export replaces neither the journal nor the file it was read from.
- An entry that weakens the PC starts unticked and says why when it comes from a change file or another computer. An intact entry of this computer's own journal starts ticked, says so in its note and is counted in the confirmation. Switching off an event log, auditing or a firewall rule that blocks counts as weakening too.
- The hash chain makes edits, insertions and deletions inside the file evident; entries from the first bad line onward are marked untrusted. It is tamper-evidence, not a signature: anyone with admin rights can rebuild a valid chain, and truncating the tail is not detectable.
- Restore and replay only write targets that are (a) catalog settings, those of the running IPv4 and IPv6 stack and of another person who is signed in included (the catalog definition is used, so an edited file cannot clear `readonly` or `sensitive`), (b) per-interface NetBIOS values, (c) known persistence locations, (d) start-type/enabled changes to services, tasks and firewall rules that already exist, (e) switching an event log that exists on or off (never Application, System, Security and the other classic logs), (f) the setting of an audit policy subcategory Palisade knows, (g) whether a local account that exists must have a password, or (h) moving a file between a Startup folder and quarantine. Anything else, and anything from an untrusted line, is blocked unless you tick the advanced override (`-AllowUntrusted`); even then those entries start unticked, you tick them one by one, and the window asks again before applying. The apply step enforces this itself, whatever ticked an item.
- An append opens the journal as its only writer, reads the last line and writes the new one through the same handle, and flushes it to disk; the open handle is the lock (before 1.3.2 it was a named mutex, which any user of the computer could take and hold). Readers do not block an append. A line that is not a journal entry breaks the chain: the Changes tab and `-Journal` name the line, and the entries after it are untrusted. A last line that a power loss cut short is not appended to: the journal is copied to `changes.jsonl.corrupt-<time>` and a new chain starts.
- An exported change file gets a fresh chain, so an entry that was untrusted when exported carries a marker inside its hashed text and is never trusted again, through any number of exports.
- A process, a WMI subscription and a share are changed from the list, where Palisade has just read them. From a journal entry or a change file a process is never ended or started, and a subscription or a share is never created, with or without the override: that would be Palisade starting a program, registering a code trigger or opening a network share on the word of a file. Replaying the removal of a subscription or a share is blocked like any target outside the list above: it takes the override and a tick of its own. The journal entry keeps the command line, the full definition of the subscription, and the folder and permissions of the share, so each can be put back by hand.
- A file moved out of a Startup folder goes back only from an intact entry of this computer's own journal, only into a folder that is a Startup folder now and is not reached through a link in a place that others than administrators can change, only when its place is free, and only when the content in quarantine still has the SHA-256 the entry recorded.
- Not reversible from the journal: ending a process, removing a WMI subscription, stopping a share, removing a Store app (Quick Assist is one), registry values of a type Windows has no name for, values marked sensitive (stored as `<redacted>`), features removed with their payload, and settings whose earlier state was "not set" for kinds that cannot be unset (Defender preferences, SMB, the running IPv4 and IPv6 stack, security policy, audit, event log size, firewall profile).

## Inventory heuristics

Three kinds of finding do not come from a score. They are tables in `tools/rules_src.py`; `docs/RESEARCH-1.5.md` and `docs/RESEARCH-1.10.md` give the sources of the rows up to 1.10.0, and later rows have theirs beside them in `tools/rules_src.py`:

- Startup and load locations (`PERS-ASEP`, `PERS-WINLOGON`): 101 rows, following the autostart categories of Sysinternals Autoruns and the places Windows 11 added, each with one of three expectations. A location a default Windows leaves empty: anything there is flagged. A location with one fixed value (the Safe Mode shell, the page file helper, the command for program files): anything else is flagged. A location with a set of entries that ship with Windows (known DLLs, credential providers, shell extensions, LSA extensions, Winsock, codecs, signature handlers): entries that are Windows components are not listed, and the rest is listed, flagged when the file is not validly signed, at a lower severity when a signed product is a review item. Wherever a signature is accepted, the score must be below 15 and a script host must load a file that passes the same test. A value Palisade can undo gets Remove value or Reset to the default folder; a registration that is more than one value says how it is removed.
- Software past its end of support (`UPD-EOLSOFT`): 15 products with the day their updates ended (.NET by version, Office by year, Flash Player, Silverlight, QuickTime, Python 2, retired Store apps). More than a year ago is Medium, more recent Low.
- Store packages (`EXEC-STOREAPPS`): registered in developer mode or unsigned is Medium, sideloaded by a publisher other than Microsoft is Low. "Remove app" removes a package for every user and cannot be undone from the journal.

What Palisade refuses to end is a table too (`PROC_PROTECTED`): the processes Microsoft lists as critical, the credential store, service hosts, console hosts, the font driver host, the desktop window manager and Microsoft Defender, each only in the folder Windows keeps it in. A program with one of those names anywhere else is a look-alike and can be ended. `docs/RESEARCH-1.6.md` has the sources.

Each executable-backed item is scored from rules in `tools/rules_src.py` (embedded in the script):

- Signature origin: `Windows`, `Microsoft`, `ThirdParty`, `ThirdParty-WHQL`, `Unsigned` (+25), `Untrusted` (+25, signed with a certificate this PC does not trust), `Invalid` (+50), `Missing` (+10), `Unknown` (+10). A program signed as part of Windows is part of a default Windows only where Windows installs it: System32 and the other system folders, the Windows folder, Program Files, and Microsoft's folders under ProgramData, where Defender keeps its platform. A copy anywhere else, such as ping.exe saved as `C:\ProgramData\SysCache\svchost.exe`, is a moved or renamed system program (ATT&CK T1036.003): it adds +15, shows under "Not default Windows only", and a service, task or Run value that starts it is judged as any other program. Signatures are checked in parallel and cached per file version (path, size, last-write time). A file of an app package (under `WindowsApps`) needs no signature of its own, as the package signature covers it: such a file takes the origin of its package (`System` is Windows, `Store` from Microsoft is Microsoft, other signed packages are third party), so WidgetService.exe on Windows 11 is no longer unsigned.
- Path class: Recycle Bin (+40), user Temp (+30), user-writable Windows folders (+30), `Users\Public` (+25), Downloads (+25), profile (+20), AppData (+15), network path (+20), drive root (+20), ProgramData (+10), any other folder that is not one of Windows or its programs (+5). A program kept in an alternate data stream adds +35 and a network address in its place +30. A path is first written out in full: slashes the other way, `..`, `\\?\` and short names such as `PROGRA~3` do not hide a folder.
- 24 command-line rules after normalising Unicode dashes, carets and empty quotes, and once more without the quotes, backticks and joined pieces that change nothing for the program that reads them (`po"we"rshell`, `'ie'+'x'`), with the program name quoted or not and with or without `.exe`; three or more carets (+15); the file handed to a LOLBin or an interpreter such as Python, Node.js, Java or AutoHotkey: of the files a command line names, the one in the riskiest folder counts, not the first; persistence context; Office-spawned shells; deleted running images; writable service and task programs and folders, a missing one that a standard user could create (High), and the DLL the service host runs for a service; unquoted service paths with writable parents; 45 remote-access and tunnel tools.
- Text that could not be judged is never taken for clean: a command line longer than 32,767 characters (+25), one on which a rule ran into its time limit (+35), one read only in part because the scan had used its time budget (+25), a payload that could not be worked out (+35), and names, paths or commands with text-direction controls (+35).
- A program named without a folder is looked for where Windows looks: the Windows folders, the folders of PATH, and App Paths. One that is found nowhere scores +10. The alias of a Store app (`winget.exe`, `wt.exe`) is listed as such and not scored.
- A program of Windows that only starts something else (`cmd.exe /c` with a file elsewhere, `rundll32.exe` with a DLL that is not part of Windows) is not default Windows, and the service, task or Run value that does so is judged.
- A file on another computer (`\\server\share`) is rated by its path and command line and not opened: opening it from an elevated scan would sign in to that server with the administrator's account (ATT&CK T1187). The same holds for a Startup, Desktop or Documents folder that is on a server; the checks that would read it say so.
- A service is rated by the DLL it loads only when its program is the real service host (`svchost.exe` directly in System32 or SysWOW64). A program of that name anywhere else is rated itself, with +40 for the name.
- Names are compared character for character wherever "is on the list of stock names" lowers a rating. PowerShell's own `-eq` and `-contains` skip characters such as a soft hyphen, so `msv1_0` with one inside would have counted as the stock LSA package.
- Severity: 60+ High, 35+ Medium, 15+ Low; some findings set a minimum severity.
- The scheduled tasks in the registry are compared with the list of Task Scheduler. A task without a security descriptor, which Task Scheduler does not show, is High; one that is registered and has its definition file but is not listed is Medium, and is looked for only with elevation.
- The services in the registry are compared with the list of the service manager. One it does not list is High under PERS-SERVICES: its security descriptor may deny reading it, or it was written into the registry to start at the next restart. Per-user service templates are left out, as Windows lists the copy of each signed-in user under a name of its own; the copy is rated by the DLL its template names. `sc.exe query` tells the two apart: a service the service manager knows but hides from this account (exit code 5), run by the service host from a DLL that is part of Windows and scoring nothing else, is listed as Info without a finding (`zthelper` on Windows 11, seen without elevation); where this account may not read the DLL either, as on Windows 11 26H2, it is listed as not judged and the check says that it needs elevation. One the service manager does not know at all (1060) stays High.
- Every WMI read and call of Palisade has a time limit of 60 s (600 s to create a restore point), and so has the list of installed updates, which Windows reads through a cmdlet without one, and the parallel signature check waits 120 s at most for one part of the inventory; a file not verified by then is shown as not verified (`Unknown`) and tried again by the next scan. A read that failed is read once per scan, so the checks that need it fail at once with its reason.
- A part of the inventory that could not be collected (a failed query, an unreadable answer file, a registry key that denies reading) makes the checks that read it report an error, not a pass, and only those: a key read for one check, such as a key of Image File Execution Options for `PERS-IFEO`, leaves the others answered.
- A policy key that could not be read leaves `PERS-POLICY` unanswered only where one of its rules looks, at the key, above it or below it. A key elsewhere, such as the Defender for Endpoint key that administrators may not read on the Windows 11 test PC, or the key of Defender with the settings of Intune, is named in the check's detail, and the check answers.
- Without elevation, `PERS-TASKS`, `RA-RMM`, `PERS-MASQUERADE` and `PERS-LISTENERS` answer about what a standard user can see, and name what such a user may not read. `PERS-EVASION` says that it needs elevation when it finds nothing. The registry walk of `PERS-REGHIDE` names the keys it could not open: without elevation it reports an error, as elevation reads them; elevated it names the few that administrators may not open.
- "Re-check selected" collects again exactly the parts the selected checks need.

## Build and test

### What it needs

Besides what running Palisade needs: Python 3.11 or later (tree-sitter 0.27 needs it) with the two packages below, and Pester 5.5 or a later 5.x. The suites run under Windows PowerShell 5.1 and PowerShell 7, and on macOS and Linux under PowerShell 7.

- Python: `winget install --id Python.Python.3.12 -e`, the installer from python.org, or the Microsoft Store. The Store's Python has no `py` launcher: use `python -m venv .venv` where the commands below say `py -3 -m venv .venv`.
- PowerShell 7: `winget install --id Microsoft.PowerShell -e`, the MSI from the PowerShell releases on GitHub, or the Microsoft Store.
- Pester without a connection to the PowerShell Gallery: on a PC that has one, `Save-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999 -Path .\modules`, then copy the `Pester` folder into a folder of `$env:PSModulePath` on the other PC.

### Commands

Windows (PowerShell 7):
```powershell
py -3 -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install tree-sitter==0.27.0 tree-sitter-language-pack==1.29.0
python tools\build.py; if ($LASTEXITCODE -eq 0) { python tests\combo_harness.py }
Install-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999 -Scope CurrentUser -Force -SkipPublisherCheck
Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999
Invoke-Pester -Path .\tests -Output Detailed
```

macOS and Linux (bash or zsh):
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install tree-sitter==0.27.0 tree-sitter-language-pack==1.29.0
python3 tools/build.py && python3 tests/combo_harness.py
pwsh -NoProfile -Command 'Install-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999 -Scope CurrentUser -Force; Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999; Invoke-Pester -Path ./tests -Output Detailed'
```

Linux (fish):
```fish
python3 -m venv .venv; and source .venv/bin/activate.fish
pip install tree-sitter==0.27.0 tree-sitter-language-pack==1.29.0
python3 tools/build.py; and python3 tests/combo_harness.py
pwsh -NoProfile -Command 'Install-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999 -Scope CurrentUser -Force; Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999; Invoke-Pester -Path ./tests -Output Detailed'
```

On the Windows 11 test PC a build took about nine minutes up to 1.31.0, and the Pester suites about 30 minutes in Windows PowerShell 5.1 and 13 in PowerShell 7, with fewer tests than today. Since 1.32.0 the build runs the checks and harnesses that do not depend on each other at the same time, up to four of them.

`tests/Actions.Tests.ps1` has one group tagged `Live` that starts a `ping.exe` and ends it through Palisade's own function, which is the only way to see the handle, the start time and the end of a process work together; `-ExcludeTag Live` leaves it out. Nothing else in the suites ends, unshares or unregisters anything on the PC.

### Tests on GitHub

`.github/workflows/windows.yml` runs on every pull request that changes more than documents, on every such change of `main`, and by hand (Actions, "Windows", "Run workflow"). It uses two of GitHub's machines, Windows Server 2025 on x64 and Windows 11 Enterprise on ARM64, and on each both Windows PowerShell 5.1 and PowerShell 7. First the build runs once, on Windows Server 2025, and must leave every generated file as it is in the commit: `dist/Palisade.ps1` is what is tested and released, so it has to be the one the sources give (1.35.0). Then come:

- the fifteen Pester suites, through `tools/vm_pester.ps1`;
- a full read-only scan with the version before the change, with the new one, and with the one before again. The run fails when a check that had an answer now ends in an error, and its page shows both scan times and how long each part took, and lists every check whose answer changed and every new or missing finding;
- the same scans and the suites as a standard user, made for the job, while somebody else is signed in: the suites but `tests/Combinations.Tests.ps1`, which asks nothing of Windows. Since 1.35.1 they run in three parts at the same time, as one job came close to its time limit of 75 minutes;
- what needs real permissions: the data folder where somebody else left a link, and a Startup folder that is a link to `System32`;
- who can read a change report: a standard user, who stands for the browser, before it is opened, after, and after the next start;
- the installer: the version before, the new one over it, a repair from the installed folder, an upgrade while a file is open, a destination that is a link, a shortcut that cannot be made, a `ProgramFiles` variable that names another folder, and the uninstaller: alone, while a file of the install is open, and while a program runs in its folder.

It does not replace the two test PCs. GitHub offers no Windows 10 and no Windows 11 on x64, the accounts its tests run as always have full administrator rights (Windows gives them no second token without), no standard user is signed in at the console of one, and nobody looks at the window. `tools/ci_windows.ps1` installs and removes things, so it refuses to run anywhere but on GitHub.

The suites are written for Pester 5. Pester 6 (on the PowerShell Gallery since July 2026) changes mocking and discovery, so the commands pin 5.x and the test files refuse to run under another major version. On Windows PowerShell 5.1 the inbox Pester is 3.4, hence the install step.

### What the build does

1. **Generates the data.** `tools/catalog_src.py` writes the catalog, with the Microsoft baseline pack from `tools/msb_win11_25h2.json` (imported with `tools/import_msb.py`); `tools/effects_src.py` holds what every check does and its side effects, and `tools/routes_src.py` where each check that Palisade only reads is changed. The catalog build fails when a check has no note, a generic one, a verified one without a source, an ATT&CK technique that is not active in Enterprise ATT&CK, or, for a check Palisade only reads, no route. `tools/rules_src.py` writes the inventory rules, and `tools/profiles_src.py` validates the shipped profiles against the catalog with the rules the script uses.
2. **Assembles the script.** `src/*.ps1` becomes `dist/Palisade.Source.ps1` (ASCII, CRLF, no BOM). `tools/compact.py` derives `dist/Palisade.ps1` from it, with comments and blank lines found by the tree-sitter PowerShell parser so a `#` in a string or here-string is never touched, and proves that the two have identical syntax trees apart from comments.
3. **Runs the static checks.** Each one but `pslint.py` first proves its rules on seeded defects and their clean twins, so a check that passes everything fails the build.
4. **Runs the harnesses.** Each ports a part of the logic to Python, checks it over every combination it can enumerate, and must catch a set of deliberately wrong versions. The harnesses write corpora that the Pester suites replay against the real PowerShell functions, so the first run of the suites on Windows shows any difference between a model and the code.
5. **Checks the test files.** Every test file must parse, since a typo would hide its whole suite; every function a test names must exist, and be defined above the engine boundary, because the suites load the script with `-EngineOnly`. They may name only checks that exist, and the scripts in `tools/` and `deploy/` must parse too.

| Static check | What it holds the script to |
|---|---|
| `tools/pslint.py` | 21 rules on both builds, no PowerShell needed. Every button, background job and UI message is wired end to end; every list whose rows open is wired for the double-click, Enter, Alt+Enter and the context menu; every list of settings has the Hardened box with its click handled and its reason shown when it is greyed; every command a row can offer has code behind it and a command-line form or a place in the window-only list; a double-click and the bold entry of the context menu take their command from the same function; a question asked with a warning has No as its default button; every icon glyph exists in both Windows icon fonts; every control has a tooltip and the check and plan grids show side effects; every function in the source build has comment-based help and the production build keeps no other comments; every inventory check is fed by the collector that tags it; CSV is written in one place only; and every WMI call has a time limit. |
| `tools/psbugs.py` | 25 PowerShell bug patterns in every function's syntax tree: `continue` inside ForEach-Object, `.Count` on a value that may be a single object, `$null` on the right of a comparison, a collection changed while enumerated, output leaking from a function that returns a value, a text search that compares by the rules of a language instead of character by character, a hashtable literal whose keys Windows PowerShell 5.1 compares that way, a variable that overwrites a parameter of the same name in another letter case, and others. Each rule is proven on a seeded defect and its clean twin in `tests/psbugs_seeds.ps1`. |
| `tools/xamlcheck.py` | The XAML of the five windows against the public API of WPF (`tools/wpf_api.json`, read from Microsoft's reference source with `tools/import_wpf_api.py`): every element, property, attached property, enum value, literal, setter, trigger, markup extension, resource key and name, and what `XamlReader.Load` refuses. Each window is checked twice, with Palisade's own control templates and with the stock styles. In a control template it checks the named parts the control looks for (a scroll bar without its track draws and cannot be dragged), bindings to the control, and that every colour taken by name is in the theme table. It also holds the windows to the spacing scale and to at most one primary button in a tab or a dialog. |
| `tools/themecheck.py` | The theme table: its shape, that every system colour named for contrast themes exists, the WCAG 2.2 contrast of 54 pairs of names in each of the nine themes (4.5 to 1 for text, 3 to 1 for large text, icons and outlines, no rounding), and that every name used is in the table and every name in the table is used. |
| `tools/netcheck.py` | Every .NET type, constructor, static member, and member of a value whose type is known, against .NET Standard 2.0 and the Windows-only packages (`tools/net_api.json`, `tools/import_net_api.py`). |
| `tools/cmdletcheck.py` | Every cmdlet and every parameter passed by name against the Windows PowerShell 5.1 reference (`tools/cmdlets_51.json`, `tools/import_cmdlets.py`) and a list of the cmdlets of Windows modules that Palisade calls. |
| `tools/bindcheck.py` | What WPF never reports: that every `{Binding ...}` path of a list's columns and row style is a property of the rows the code puts in that list. |
| `tools/doccheck.py` | The documents against the script and the catalog: every parameter has help and is named in "Command line", every command line in the help, the About window and this file uses parameters that exist, the stated counts are those of the catalog, the profiles and the rules, the version is one, every picture and every link inside this file leads somewhere, and the layout below names every file. |

| Harness | What it covers | Corpus and suite |
|---|---|---|
| `tests/cli_harness.py` | The command-line and plan logic over every combination: 4,718,592 parameter sets, 40,960 dispatch states (Windows or not, elevated or not, `-Apply`, `-WhatIf`, confirmation, failures), every way of ticking a plan from the command line and the window, journal selection, inventory keys, the journal tail read, and 20,059 fuzzed profiles against an independent oracle. Ports of 1.3.0 as shipped must still fail it, and 37 seeded mutants must each be caught. | `cli_corpus.json`, `Cli.Tests.ps1` |
| `tests/seq_harness.py` | Plan, apply, restore and replay in sequence: every sequence of three operations out of 22 kinds (harden, default, restore, replay, restore everything, a setting changed by someone else between review and apply) from two start states, 11,414 sequences against 11 invariants (235,934 with `--depth 4`). Four wrong ports and the 1.3.1 restore default must fail. | `seq_corpus.json`, `Sequences.Tests.ps1` |
| `tests/text_harness.py` | Text Palisade did not write: hidden characters, CSV cells, secret names, keys typed the way lists show them, the text-direction rule, and the running time of all 202 patterns on long input with a failing tail. The character lists and patterns are read from `src/`, and 11 wrong variants must be caught. | `text_corpus.json`, `Text.Tests.ps1` |
| `tests/item_harness.py` | What a row offers when it is opened: the row of every check on 12 Windows variants in every state it can simulate (71,640 rows), against 13 rules. Among them: a write is offered exactly when the ported planner would plan a change, every row can be changed or says who changes it, the command behind a Hardened box ends with the box in the other position, and "Show the flagged items" is offered exactly when the scan flagged items. 14 wrong variants must be caught. | `item_corpus.json`, `Items.Tests.ps1` |
| `tests/asep_harness.py` | The collectors of the startup locations, network providers and hidden tasks over a fake registry: 298 cases whose verdicts were labelled by hand before the port ran (what the cited reports describe, what a stock Windows and ordinary software leave there, the same written in other ways, and known misses kept on record). Every one of the 101 rows has a case that flags it, and 30 wrong rules must each fail a case. | `asep_corpus.json`, `Watched.Tests.ps1` |
| `tests/soft_harness.py` | Software past its end of support and Store packages (61 labelled cases, judged by a fixed day), and the shape of the Windows release table. 7 wrong rules must be caught. | `soft_corpus.json`, `Software.Tests.ps1` |
| `tests/action_harness.py` | The four actions that take something away (which process is ended and which is refused, whether a process id still belongs to the listed process, what the removal of a WMI subscription takes with it, which share is removed, which Startup file is moved) and the test for the real service host: 192 cases labelled by hand, every protected program name in up to 14 spellings of its folder and in 11 other folders, 400 generated WMI repositories, and 6,000 mutated Startup paths checked against Python's `ntpath`. 17 wrong rules must be caught. It also fails when a cmdlet that changes something is given a name, a filter or a query. | `action_corpus.json`, `Actions.Tests.ps1` |
| `tests/test_rules.py` | The scoring rules on the heuristics corpus plus obfuscated variants of every command line (`tests/make_variants.py` regenerates them). | `corpus.json` |
| `tests/combo_harness.py` | Run apart from the build: 16 invariants for every check and target across 936 OS variants, among them a harden, restore and replay round trip from the stock state, that every shipped profile resolves and plans changes, that every value written has the type its setter passes on, and the firewall profile settings with the local store both taking and refusing `NotConfigured`. | |

The fifteen Pester suites run the real PowerShell code:

- `tests/Palisade.Tests.ps1` covers the engine and the command line: every combination of command-line parameters, profile loading, validation, saving and planning, plan ticking, journal and inventory selection, journal tampering, the engine caches, the side-effect text in results, plans and exports, the equivalence of the two builds with PowerShell's own tokenizer, the themes, and, on Windows, the windows built in WPF in every theme with a tooltip on every control.
- `tests/Combinations.Tests.ps1` takes every check and toggle through plan, apply, verify, journal, restore and replay against an in-memory provider, so it changes nothing and runs on any OS.
- `tests/Cli.Tests.ps1`, `tests/Sequences.Tests.ps1`, `tests/Text.Tests.ps1`, `tests/Items.Tests.ps1`, `tests/Watched.Tests.ps1`, `tests/Software.Tests.ps1` and `tests/Actions.Tests.ps1` replay the corpora of the harnesses. `tests/Items.Tests.ps1` also builds, on Windows and without showing them, the main window with its wiring, the details window for a row of every outcome, the context menu, and the About window.
- `tests/Reports.Tests.ps1` covers the parts and the five formats of a report and the reports from the command line, `tests/Hiding.Tests.ps1` what each hiding place judges, and with the PC's own data what it reads here, and `tests/Detections.Tests.ps1` the detections of 1.19.0 and 1.20.0, among them `PERS-DRIFT`.
- `tests/Protection.Tests.ps1` covers how Palisade protects itself (the module path, the data folder, change files, the installer), `tests/Regression.Tests.ps1` one block for each fault fixed in 1.32.0, in the change reports, the journal and the comparisons of 1.33.0, and in 1.34.0 and 1.35.0, and `tests/Speed.Tests.ps1` that the shorter ways through a scan of 1.32.0 answer as the longer ones do.

`tests/Measure-Palisade.ps1` times the engine on a real machine and changes nothing; `-Live` prints how long each step takes.

`tools/measure_window.ps1` measures every list of the window after a read-only scan, at the default size, at 1100 by 720 and at the minimum: the rows wholly in view and every column narrower than its width. It changes nothing and needs no display, so it runs over a disconnected session too; run it with the build before a layout change as `-Palisade` and again after, and compare. `-Sizes` takes other sizes as width,height pairs in one list, as `-Sizes 1920,1080,1100,720`. `-DrawTo` also draws each tab at each size, which needs the session connected.

### Testing in a VM

`tools/make_vmkit.py` builds a kit to copy into a VM; it needs no network there. Run in the VM, as an administrator, `vm_test.ps1` of the kit; copy back the ZIP it names and read it here.

```powershell
python tools/make_vmkit.py --out D:\palisade-vmkit --pwsh .\PowerShell-7.4.22-win-x64.zip .\PowerShell-7.6.11-win-x64.zip
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\palisade-vmkit\vm_test.ps1 -BitsJob
python tools/compare_vm.py .\palisade-vmtest-WIN1607-14393-20261213-101500.zip --reference .\a-scan-of-this-pc
```

The scans only read. `-BitsJob` makes one suspended BITS job for the probes and removes it; `-Pester` also runs the suites (about 40 minutes in Windows PowerShell 5.1).

## Validation status

Every release passes the whole build before it is merged. For 1.36.0 that is: 843 functions with 0 findings from the 21 lint rules and the 25 bug-pattern rules; the two builds with identical syntax trees (852,920 nodes); the XAML of the five windows against the WPF API (10 documents, 3,837 elements, 8,511 attributes, 0 findings); the theme table (54 contrast pairs, 529 measurements, none below its target); every .NET member (5,327 type references, 0 findings); every cmdlet and named parameter (1,191 calls, 758 parameters, 0 findings); the data bindings of 11 lists (124 paths, 0 findings); the documents against the script; and every harness with 0 problems and every wrong variant caught. The combination harness ran 513,672 target and OS combinations and 344,140 round trips with 0 problems.

Since 1.10.1 most releases have also been tested on Windows before they were merged, on two test PCs:

| Test PC | Windows | PowerShell | Releases tested there |
|---|---|---|---|
| A VM in a workgroup, run elevated over Remote Desktop | Windows 10 Pro 22H2, build 19045 | Windows PowerShell 5.1 and PowerShell 7.7.1 from the Microsoft Store; from 1.23.0 also 7.2.24, 7.4.22, 7.5.13 and 7.6.11; 1.36.0 at the console, elevated | 1.10.1 to 1.14.0, 1.20.0, 1.22.0 to 1.26.4, 1.35.1, 1.36.0 |
| A VM in a workgroup (QEMU with a BIOS, so no Secure Boot, TPM or VBS) | Windows 11 Enterprise 24H2, build 26100 | Windows PowerShell 5.1 and PowerShell 7.7.1 | 1.16.0 |
| The same VM, upgraded | Windows 11 Enterprise 26H2, build 26300 | Windows PowerShell 5.1, and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1; from 1.34.0 on, 5.1 and 7.7.1 | 1.23.1 to 1.31.0, 1.34.0 to 1.35.1, 1.36.0 (reported as passed, no counts recorded) |

1.32.0 and 1.33.0 were merged without a run on the two test PCs, and came out with 1.35.0: they were written on Linux with PowerShell 7.4.6 and are the first versions tested on GitHub's Windows machines (Windows Server 2025, and Windows 11 on ARM64; see [Tests on GitHub](#tests-on-github), and `docs/REVIEW.md`). 1.35.0 passed there on both machines, in Windows PowerShell 5.1 and PowerShell 7.6.11: 8,228 tests elevated and 5,453 as a standard user in each, none failed, 5 to 10 skipped; so did 1.35.1, with 8,240 and 5,465, and 1.36.0, with 8,292 and 5,517. 1.33.0 was scanned on the Windows 11 test PC as the reference for 1.34.0. Windows 10 got its next run after 1.26.4 with 1.35.1 and 1.36.0: 8,292 tests of 1.36.0 in each PowerShell, elevated, none failed, and the same answers in six PowerShell versions. On the Windows 11 test PC 1.36.0 passed its test before it was merged, as the repository owner reports; the counts of that run are not recorded. On the Windows 11 test PC 460 changes were applied with 1.34.0 and undone, in Windows PowerShell 5.1, and 446 with 1.35.0, in both PowerShells; without a restart in between.

A run on a test PC covers, as the release needs:

- **The Pester suites in full**, in Windows PowerShell 5.1 and PowerShell 7, elevated and, since 1.24.1, without elevation. For 1.26.2, on both test PCs, and 1.26.3, on the Windows 11 test PC: 6,785 tests in each of the four runs; for 1.26.4, on both test PCs, 6,790; for 1.26.5, on the Windows 11 test PC, 6,811; for 1.27.0, on the Windows 11 test PC, 6,864, and then the four tests added after that run, with the blocks they belong to; for 1.28.0, on the Windows 11 test PC, 6,881; for 1.28.1, 6,886; for 1.28.2, 6,893; for 1.29.0, 6,902; for 1.29.1, 1.30.0 and 1.31.0, on the Windows 11 test PC and without elevation only, 6,908, 6,920 and 6,937; for 1.34.0, 1.35.0 and 1.35.1, on the Windows 11 test PC and elevated only, 7,863, 8,228 and 8,240. None failed, apart from one test in the runs of 1.29.1 that depended on the profiles of the test PC (`docs/REVIEW.md`); 2 to 10 were skipped, as they need the other edition, elevation, or no elevation.
- **Full read-only scans in six PowerShell versions**, elevated and without elevation, compared check by check with each other and with the release before. For 1.26.2 the six gave the same 623 answers each way on both test PCs, and the same as 1.26.1, apart from `FW-RULES` without elevation on Windows 10, which now says it needs elevation instead of Error. For 1.26.3 and 1.26.4, on both test PCs, the same answers as the release before each way, and for 1.26.5, 1.27.0, 1.28.0 and 1.28.1 on the Windows 11 test PC; for 1.28.2, apart from `PERS-COM`, which it fixes; for 1.29.0, the same status for every check, its per-user checks judged on the settings of the one person signed in; for 1.29.1 and 1.30.0, without elevation only, the same status and current value for every check, apart from the new `PLAT-AMT`, N/A there; for 1.31.0, the same, apart from the new `AV-DEFACTIVE` and the per-account value of `ACCT-PWREQ` (for 1.27.0, for the 623 checks both releases have, apart from one drift the test itself caused, `docs/REVIEW.md`). For 1.34.0 and 1.35.0, on the Windows 11 test PC and in Windows PowerShell 5.1 and PowerShell 7.7.1 only, both gave the same status for every check; elevated, 3 of 638 checks answered differently from the release before with 1.34.0, and 15 of 650 with 1.35.0, each explained in `docs/REVIEW.md`. 1.35.1, elevated only, gave the same status and current value as 1.35.0 for all 664, and with connections being closed on the PC another answer for `PERS-ROOTKIT` alone, which it fixes.
- **What the release changes, live**: each new detection with its condition set on the PC and removed again, and each new setting applied, read back and restored from the journal, with nothing left behind.
- **The windows built from a real scan** and drawn to images, in several themes and with the facts of other Windows releases.

What each run found and fixed is in `docs/REVIEW.md`, under its release.

Not done:

- On Windows 10, since 1.26.4: the suites as a standard user, and whole profiles applied and undone.
- A record of what the run of 1.36.0 on the Windows 11 test PC covered.
- A restart with the settings applied: that Windows then takes the stored setting of the IPv4 stack rests on its documentation.
- Applying what the tests of 1.35.0 left out: Remote Desktop and Remote Assistance, accounts, the rules for passwords, lockout and sign-in, `AV-RTP`, `PRIV-ADMINPROT`, and Windows features and apps.
- Windows 11 on real hardware or in another edition, Windows Server apart from GitHub's machine, a PC in a domain or managed by Intune, a language other than English, and an application control policy.
- On the test PCs, the changes that would have ended the Remote Desktop session the tests ran over (turning Remote Desktop off, `FW-PUBLICSHIELD`, `MSB-10537` and `MSB-10538`) were reviewed, not applied, and neither were the actions the journal cannot put back (removing Quick Assist or a Store app). Of the optional features only Telnet Client was switched (through `dism.exe` and through the DISM cmdlets).
- The window was used by a program, not by a person: for 1.34.0 and 1.35.0 one opened it without elevation on the Windows 11 test PC, scanned, went through every tab, searched, opened the details, About and the export dialog, changed the theme and closed it. Whether a click on a Hardened box reaches Palisade in every theme, where the keyboard is after a list was shown, and what the review looks like with the keyboard on Apply are things a person at the PC still has to see.
- Whether Windows 10 and 11 honour the two Run-list policies is not confirmed by a test.
- The startup locations' idea of a stock Windows is written from memory, and checked against public detection rules and the two test PCs: on another build, anything `PERS-ASEP` or `PERS-WINLOGON` lists that Windows put there is a wrong default to report. On the Windows 10 test PC `PERS-DRIVERS` lists three Bluetooth drivers that updates left behind in `System32\drivers`: no catalog Windows knows covers them, which is what Windows itself reports.

On any other kind of PC, start on a VM you can throw away: run the Pester suites (`tests/Actions.Tests.ps1` first, then `tests/Watched.Tests.ps1`, `tests/Software.Tests.ps1` and `tests/Items.Tests.ps1`, then `tests/Cli.Tests.ps1`, `tests/Sequences.Tests.ps1` and `tests/Text.Tests.ps1`: they compare the PowerShell with the Python models the harnesses checked), a headless scan, the GUI, then tick one Hardened box, apply it, untick it again, and open the details window of a row, before using it on real machines. `tests/Measure-Palisade.ps1 -Live` prints how long each step takes on that machine.

## Release history

`docs/REVIEW.md` has a section for every release: what was found, what changed, what was decided and how it was checked.

| Version | What it brought |
|---|---|
| 1.36.0 | Windows 10: the window and `-ListToggles` list the settings this version of Windows has, and the command line says why another one is left out. `EXEC-SANDBOXVGPU` and `MSB-10711` apply there from the updates that brought them; `PLAT-WINRETRUST`, `PRIV-PROFILEPATH` and `LOCK-SHELLEXT` no longer do where Windows 10 does not have the policy or does not read it. `UPD-SUPPORT` reads the enrolment in Extended Security Updates of everybody signed in. Nothing changes on Windows 11 |
| 1.35.1 | `PERS-ROOTKIT` no longer reports a connection that Windows is still closing for a program that has ended (states `FinWait1`, `FinWait2`, `Closing`, `LastAck` and `DeleteTCB`), a false alarm since 1.15.0; open and listening connections and UDP endpoints of a process no list shows are reported as before. On GitHub the suites of the standard user run in three parts at the same time |
| 1.35.0 | A second review that took every statement for wrong until a source or a test proved it, run on Windows 11. **Proof:** the 816 claims behind the 312 curated checks of 1.34.0 were compared with Microsoft's pages, the policy files of Windows and the test PC; each check carries the result and the source beside its code, and 59 have a Microsoft link they did not have. **Checks:** more than forty answered wrongly somewhere and are corrected, among them `EXEC-WSH` and `EXEC-SCRIPTASSOC` (settings of the user win over those of the PC), `NET-SRCROUTE` (the running network stack is set as well: the two registry values alone leave it as it is), `PLAT-CLFS`, `NET-TDI` and others that passed without the update that brought the protection, `CRED-DENYNET` (Remote Desktop too) and eight baseline settings of a domain. **Fourteen new checks:** `PRIV-SVCPERM`, `PRIV-PROFILEPATH`, `PRIV-ADMINPROTREMOTE`, `ACCT-PRIVGROUPS`, `NET-CERTAUTOUPDATE`, `NET-LDAPSEAL`, `NET-SAMRPWCHANGE`, `NET-REVOCATION`, `RA-WINRMCRED`, `RA-RDPSERVERAUTH`, `AV-NOTIFY`, `AV-DEVDRIVE`, `EXEC-MSIXUNSIGNED`, `UPD-STOREAPPS`. **Detection:** firewall rules set by policy, plug-ins of WinRM, nine more startup locations, commands with quotes and carets in them, short folder names, tasks without a listing, Setup scripts. **Changes:** what was changed is in the journal also after Ctrl+C, a restore of everything ends at the first state, and the state is read again before each change. **Command line:** an empty value of `-JournalPath`, `-Batch` and the other parameters that name what to change ends the run (`-Restore -JournalPath '' -Apply` undid the last batch of this PC), `-WhatIf` writes no journal, snapshot or profile, and a place that cannot be written is found before the scan. **Installer:** an update keeps your own profiles and gives every file the rights of the folder. |
| 1.34.0 | A review of every feature, run on Windows 11. **Security:** the Windows PowerShell that an elevated Palisade starts no longer loads modules from the Documents of the user. **Changes:** services are disabled before they are stopped, and services and lockout settings that depend on each other are written in the order Windows needs; flags that are set stay set; an undo takes the policies of Defender away before it writes the preferences they override; a warning before the last administrator or the SSH session is shut out. **Command line:** `-ListToggles` and the other lists print with `-File`, `-Include A,B` works there, and a slip in `-Exclude` stops an `-Apply`. **Checks:** settings of the program count where no policy is set (Remote Desktop, WinRM), the 32-bit script host, the print spooler on builds before 2021, Recall on a PC whose feature list leaves it out, and the extended updates of LTSC. Twelve new checks, most for protections that updates since 2024 turned on and a value can switch off: `RA-RDPFILEWARN`, `RA-RDPUNSIGNED`, `PRIV-MSIREPAIR`, `NET-TDI`, `NET-NTLMLOG`, `NET-IPPCERT`, `EXEC-REMOTEICON`, `EXEC-MSIXSS`, `EXEC-BATCHLOCK`, `PLAT-CLFS`, `PLAT-WINRETRUST`, `UPD-PAUSED`. **Detection:** per-user services, folders that anyone can create, shortcuts read by their bytes (a command behind a thousand blanks, letters that look alike), Store startup tasks, streams of folders in Windows PowerShell, more interpreters, long streams. **Window:** no longer white on a PC that has only the Basic Display driver of Windows, no larger than the screen, no review over a question, and names for screen readers |
| 1.33.0 | **Change reports open again:** the browser, which runs without administrator rights, could not read the report Palisade had just written and said that there is no such file. It now gets to read that one file, and the window says so when a report could not be written or opened. **Security:** the data folder no longer opens in File Explorer, whose "Continue" gave every program of the user Full Control of it, and each start takes such access back; an elevated Palisade opens nothing through the shell; DISM uses a Temp folder only administrators can write to; closing the window during Apply ends after the change being made, which is in the journal; a change file that others than administrators can write to is untrusted, and a row of one that lowers protection starts unticked. **Journal:** a last line cut short by a power loss no longer spoils the entries after it, an export cannot replace the journal, a restore passes over attempts that changed nothing, and binary values can be put back. **Detection:** names in the registry that Windows tools do not show, signatures of certificates this PC does not trust, added root certificates, COM classes a user redefines for a program that runs as administrator, long scripts, streams, Safe Mode services and the settings of the SSH server read to the end. **Checks:** values of a policy that decide instead of the local ones (Remote Desktop, Remote Assistance, NetBIOS), hidden Defender exclusions, wrong registry types (40 baseline values were written with one), the Secure Boot certificates, and stricter baseline values that failed. New: `NET-NTLMSIGN`, `NET-NTLMSIGNSRV`, `PLAT-REFSREMOVABLE`, `PERS-USERTOOLS`. Reports and comparisons say what could not be read |
| 1.32.0 | A review of the whole script. **Security:** an elevated Palisade no longer loads modules from the folder of a user, uses no data folder that is a link or that somebody else made, opens no file on another computer while it scans, and starts the entries of a change file that switch off logs, auditing or a blocking firewall rule unticked; the installer keeps the earlier install until the new one is in place. **Detection:** command lines with a quoted program name or without `.exe`, programs of Windows that start something else, programs found through PATH, .NET classes redirected per user, `ForceCommand` and key files of the SSH server, and IFEO filters. **Fixes:** the kernel debugging flag of the boot options, two Microsoft baseline values compared the wrong way, stricter UNC and lockout settings that failed, missing PATH folders that anyone can create, a registry value that hid the ones after it, and a registry key that denies reading, which ended a whole part of the inventory. **Speed:** a full scan takes about a quarter less time with the same answers (Windows 11: 37.7 to 26.9 seconds in Windows PowerShell 5.1, 36.8 to 28.0 in PowerShell 7); the hosts file, reports, the window and the build |
| 1.31.0 | `ACCT-PWREQ` sets the "password required" flag of each enabled local account that lacks it, with a review, a journal entry per account and an undo, as `net user <name> /passwordreq:yes` does; it was read-only. A new check, `AV-DEFACTIVE`, warns when another antivirus has replaced Microsoft Defender, names it, and says which Defender protections then do not run: attack surface reduction rules, network protection, controlled folder access, cloud-delivered protection and PUA protection |
| 1.30.0 | A check for Intel AMT, `PLAT-AMT`: on a PC with the Intel Management Engine software it fails while LMS, the service through which programs reach AMT, runs or anything listens on the AMT ports, and disables LMS as Intel's INTEL-SA-00075 guide says; it says that whether AMT is provisioned in the firmware cannot be read from Windows, and where to look. The side effects of `PRIV-ADMINPROT` say that with Administrator protection a program run as administrator runs as a separate account, with its own profile |
| 1.29.1 | The search boxes of Security settings and Quick hardening take several check ids at once, separated by commas or spaces, and say which matched nothing; Quick hardening has a search box |
| 1.29.0 | Per-user settings are judged and changed for every person signed in on the PC, each in their own registry, when Palisade runs elevated, also as SYSTEM with nobody at the console; the journal restores such a setting into the registry of its person while they are signed in, in any session |
| 1.28.2 | A per-user COM class that names the server the machine registers for it is no longer reported as a hijack |
| 1.28.1 | A service installed while Palisade reads the services is no longer reported as hidden by its permissions; the build writes the risk catalog and the applicability tables |
| 1.28.0 | Run as another account than the console user, the console user's folders and root certificates are read with their registry; run as SYSTEM with nobody at the console, per-user settings are left alone; the journal restores a per-user setting into the settings of the user it was changed for; the Startup folders of every profile; `-FailOn` and exit code 4 for management tools; Intune and Configuration Manager in `deploy/DEPLOY.md` |
| 1.27.0 | Browser extension, WSL, Office, SSDP, Teredo and Secure Boot rollout hardening (nine checks); WMI subscriptions in `root\default` and WSL plugins read; a race in `PERS-ROOTKIT` fixed |
| 1.26.5 | Fixes found while researching the next releases. A package whose scripts an organization signed for AllSigned installs: the installer and `-About` compare a signed script with the release without its signature block. The command-line modes start again in the 64-bit PowerShell when a management tool starts a 32-bit one, where a scan reported boot and persistence findings that were not there. `PLAT-APPCONTROL` tells App Control policies in audit mode from enforced ones. A policy in audit mode no longer stops Palisade |
| 1.26.4 | A copy of a Windows program outside the folders Windows installs it to is not default Windows: the inventory shows it, and a service, task or Run value that starts it is a finding. The README opens with what Palisade finds and fixes, with pictures of planted backdoors and of drift |
| 1.26.3 | The `-Restore` example of the script help runs in Windows PowerShell 5.1, which cannot take `-Confirm:$false` after `-File`; the build now catches that form in the help and the documents |
| 1.26.2 | 1.23.1 to 1.26.1 tested on Windows 10, and `FW-RULES` says it needs elevation where Windows 10 lets only administrators read the firewall rules |
| 1.26.1 | The About window, its text, `-About` and the script help say where to send bugs, feedback, comments and questions |
| 1.26.0 | A scan that takes 31% less time in Windows PowerShell 5.1 and 19% less in PowerShell 7, and a window whose lists stay readable at any size |

<details>
<summary>Versions before 1.26.0</summary>

| Version | What it brought |
|---|---|
| 1.25.0 | `PRIV-SVCACL` also checks the DLL that the service host runs for a service, not only the service host |
| 1.24.2 | A registry key that cannot be read leaves only the checks it was read for unanswered, across the Hiding, Services and Tasks parts |
| 1.24.1 | A policy key no rule looks at no longer stops `PERS-POLICY`, an IFEO key no longer stops the inventory without elevation, and the tests pass without elevation |
| 1.24.0 | What each check needs that a Windows 11 PC may not have, and the Windows 10 and Windows 11 detections read side by side |
| 1.23.1 | Two false positives on Windows 11 26H2 |
| 1.23.0 | What each check needs that a Windows 10 PC may not have: N/A with a reason, and "(not installed)" for a risk that is not there |
| 1.22.0 | The hiding places read what the Windows 10 detections read, with one check per hiding place |
| 1.21.0 | The Windows 11 detections and hardening kept from 1.19.0: the Windows 11 startup places and six checks |
| 1.20.0 | The variants of Windows 10, and whether each setting works on each |
| 1.19.0 | Windows 11 security checks, detections and drift from what was applied (`PERS-DRIFT`) |
| 1.18.0 | Settings Windows 11 added that Palisade did not read |
| 1.17.0 | The variants of Windows 11: LAPS as Windows applies it, multi-session, Credential Guard on by default, virtual machines |
| 1.16.0 | The first run on Windows 11, and five items it listed that are not a risk |
| 1.15.0 | Hiding places, rootkit cross-checks and the LOLDrivers list |
| 1.14.0 | Ticks reviewed together, details on a double-click, and one spacing scale |
| 1.13.1 | The Cyberpunk, Starship and Phosphor themes |
| 1.13.0 | Reports of the parts you choose, in five formats, and reads that fail are said |
| 1.12.0 | The audit policy and its event ids, what starts a process, marks instead of boxes, and four more themes |
| 1.11.0 | Every event log, a logo, and a data folder that stays where it is |
| 1.10.1 | The first run on Windows |
| 1.10.0 | Every place that starts code and what a default Windows holds there, reference snapshots of those places, and six locks |
| 1.9.0 | A setting is switched from its list |
| 1.8.0 | Light and Graphite themes that follow Windows |
| 1.7.0 | An About button, and the script checked against the published API |
| 1.6.0 | Every listed kind can be changed, what counts as part of Windows, and which release has which setting |
| 1.5.0 | Startup locations that should be empty, apps that are risks, and every Windows release |
| 1.4.0 | Changing one listed item, and how actions are found and understood |
| 1.3 to 1.3.2 | Missing settings, profile files, the command line, every combination of it, and operations in sequence |
| 1.2 | Side effects for every option, and two builds |

</details>

Palisade was called Bulwark before 1.1. On first run it copies an existing `%ProgramData%\Bulwark\changes.jsonl` into `%ProgramData%\Palisade` (byte for byte, so the hash chain stays valid) and logs that it did.

## Limitations and blind spots

### What it changes, and how

- Every row can be opened and says how it is changed. Palisade itself does not remove certificates, network providers, shim databases or hidden tasks, disable drivers, or uninstall programs: those rows open the Windows tool that does, or say how the entry is removed. A setting takes its defined values (recommended, Windows default, off where one exists); an arbitrary value cannot be typed in.
- Policy wins: Group Policy and Intune can rewrite local changes later. Tamper Protection silently rejects many local Defender changes (reported as `NotEffective`, never as success). A registry key whose permissions keep administrators from writing is refused with the key and its owner named: on Windows 11 26H2 the upgrade makes the key of the print driver ranking policy (`NET-WPRANK`) read-only for administrators, so only Group Policy can set that policy there.
- The Hardened box says whether every setting of a check has a passing value, as of the last read, unless it is ticked: then it shows the position Review and apply will set, framed. It cannot be unticked for a check that Windows passes with its default or whose setting has no documented default (optional features, audit policy, log sizes and a few others); for the second group a change made by Palisade is undone on the Changes tab, and the tooltip of the box says so. Whether a change would end with the check not passing is worked out without reading policy: where Group Policy or MDM holds a value, the review and the read-back after Apply say what happened, and the box may stay where it was. In a session without administrator rights no box can be clicked.
- Ticks live as long as the window: closing it forgets them, and a scan or a re-check drops the ones that no longer make sense.
- The details window shows a row as of the last scan. The plan reads the setting again, so a command that has become pointless ends in a review that says so.
- Firewall profile settings: `NotConfigured` is what the local store says for a setting nobody has set, and Microsoft documents writing it for Group Policy objects only. Palisade tries it when a restore or "Revert to defaults" asks for it and writes the documented default (Block, True, False) if the store refuses; for the firewall switch and the log size it always writes the documented default (True, 4096 KB). Either way the result line says what was written. Which of the two a given Windows build does has not been observed.

### Actions on what runs

- Ending a process, removing a WMI subscription, stopping a share and removing a Store app cannot be undone from the journal.
- Ending a process discards its memory and stops only that process: what it started keeps running, and a service, task or startup entry can start it again. If the PC may be part of an incident, capture memory or isolate the PC first. Palisade does not recognise security software of other vendors; their own tamper protection decides whether such a process can be ended.
- The key of a process on the command line holds its process id and start time, so it is good for one process and changes with every scan.
- The journal entry of an ended process keeps its command line, and that of a removed WMI subscription its script text, as they were. A password typed on a command line is then in the journal, in its exports and in the journal report; only registry values named like a secret are redacted.
- A quarantined file keeps its own permissions, so the user it belonged to can still change or delete it. A changed file is not put back (its SHA-256 no longer matches); it is not an evidence store. Files on a Startup folder that is on a network share, links, and names Windows cannot address as written are not moved, and neither is a file when a folder on its way is a link in a place that others than administrators can change.
- Undoing a change leaves the empty registry keys it had made.

### What it reads, and what it does not

- Not inventoried: WSL distributions, containers, and firmware or UEFI implants beyond the program the firmware hands Windows (WPBT). Browser extensions installed from a store, and every extension of Firefox, are not listed: `PERS-BROWSEREXT` reads the ones forced in by policy or the registry, or loaded unpacked, in Chrome, Edge, Brave and Chromium. Also not read: per-service environment variables apart from the one that switches off logging of the .NET Framework (`PERS-EVASION`), printer driver files, Outlook rules and forms (they live in the mailbox), and DLLs planted in a program folder without a registry entry (search-order hijacking leaves no startup location to read; `PERS-DLLHIJACK` looks for eight DLLs that services and programs of Windows load by name).
- Of the startup and load locations, a class written in .NET is judged by its assembly only when the registration names one (CodeBase), an Office add-in registered inside the Click-to-Run registry of Office is not seen, and a Winsock catalog entry that does not begin with a DLL path is not listed. The startup tasks of Store apps are listed for the person Palisade reads per-user settings for, without a finding, as only an installed app can have one. Of the firewall rules, only inbound ones that let connections in and are switched on are listed: those of the PC and, since 1.35.0, those that Group Policy or Intune sets, which Palisade rates and does not change. What a default Windows holds in the locations added in 1.10.0 is written from memory and cross-checked against public detection rules, not measured: where the default is not documented by Microsoft the rule accepts Windows-signed content, so a clean PC should show nothing, and the snapshot of a clean installation is the test.
- A command line is read as text, so some spellings of a path are not followed: a path relative to a folder an earlier `cd` changed to, a drive letter mapped to a share, which is opened like a local drive, and a short 8.3 name on another computer (on this PC short names are followed since 1.35.0). A file or folder on a network path is not opened, so the signature of such a file stays unknown.
- A hidden scheduled task is found by its missing security descriptor or, with elevation, because it is registered and has its definition file while Task Scheduler does not list it; one that is not listed and has no such file is not reported. Listeners are TCP only, and one that listens only on the PC itself (127.x.x.x or ::1) is not listed. WMI subscriptions are read in `root\subscription`, where Microsoft recommends registering them, and since 1.27.0 in `root\default`, the other namespace where a stock Windows registers the consumers that run commands and scripts; a binding in a namespace someone set up for it is not found. Kernel-mode rootkits can hide anything Palisade reads; `PERS-ROOTKIT` catches only those that leave two views disagreeing. Until 1.35.0 it also reported a connection whose program had ended normally while Windows was still closing it. It still reports a connection or a listening port that a program left open to a program it had started (an inherited socket) and then ended: Windows names the ended program as the owner.
- Windows PowerShell 5.1 sees that a name in the registry is hidden, but not the whole name, and neither PowerShell can read what is behind it. Files that are signed through a catalog, scripts and MSI packages are not followed to their root certificate, so one signed by a made-up "Microsoft" whose root was added to this PC keeps that name; `PERS-ROOTCA` lists the root. It warns about every root that is not on Microsoft's list, also the one of your own company.
- Per-user settings are judged and changed, when Palisade runs elevated, for every person signed in: Explorer runs as them in a session (at the console, over Remote Desktop, or switched away from) and Windows has loaded their registry. A person who is not signed in is not judged, as Palisade does not load the registry of someone who is not there, and a person with another shell than Explorer is not seen. Without elevation they are judged for the account Palisade runs as. The per-user places in the registry where programs start are read for one user: the one signed in at the console when Palisade runs as another account (UAC over-the-shoulder, Administrator protection, SYSTEM), else the account Palisade runs as. Since 1.28.0 the folders read for that user (Startup, Desktop, Start menu, AppData, Office's STARTUP and XLSTART, the browser profiles) and the root certificate store are that user's too; before, they were those of the account Palisade ran as. The Startup folder of every other profile is read at its usual place when Palisade runs elevated, and not where its owner moved it to, and `PERS-RUNKEYS`, `PERS-ASEP` and `PERS-COM` name the people whose per-user registry was not read: Windows loads it only while they are signed in. Run as SYSTEM with nobody at the console (a Remote Desktop session does not count), there is no such user for those places; the per-user settings are judged for the people signed in over Remote Desktop, and with nobody signed in at all the checks of per-user settings do not apply and a profile changes only the settings of the PC.
- LSA protection (`CRED-LSAPPL`) and memory integrity (`PLAT-HVCI`) pass while they run and their values are only not set. A value deleted since Windows started therefore shows after the next restart.
- A valid signature is not proof of safety (signed vulnerable drivers, abused RMM tools), and in Active Setup a program with any valid signature in Program Files is taken for installed software. Third-party software versions are not checked for CVEs: the end-of-support list names products that get no fixes at all, found by the name they register, and is a snapshot of December 2026.
- Expect false positives on developer workstations, MSP-managed machines (RMM agents) and hosts with TLS-inspection roots. Weights live in `tools/rules_src.py`.
- Recall (`DATA-RECALL`, `DATA-RECALLEXPORT`) can be told for certain only with elevation. Without it, its settings are judged on a PC with a neural processor or where Windows noted that Recall was turned on, and the checks pass elsewhere.
- Large places are read up to a limit, and the check says when it was reached: 1,000 names in a registry list, 20,000 task registrations, 5,000 policy keys, 4,000 shortcuts, 1 MB of a script, 30 seconds for the search of the registry for programs and scripts. That search leaves out the Microsoft and Classes keys of `HKLM\SOFTWARE`, apart from Run and RunOnce. Alternate data streams are looked for at the top level of the folders where malware usually drops files, up to 3,000 entries of each, and their first 64 KB are searched.
- Whether a check applies to a Windows release is known for 131 checks: the ASR rules, the Defender, exploit protection and policy settings whose first Windows 10 release Microsoft documents, the baseline settings added since Windows 11 21H2, and 23 settings that came with a monthly update (among them Windows LAPS, administrator account lockout, queue-specific print files, Internet Explorer launch through COM, IPPS-only printers on Windows 11 24H2, disconnecting a locked Remote Desktop session on Windows 10 21H2 and 22H2 and Windows 11 21H2 to 23H2), judged by the update revision of the PC. For every other registry setting, a release that does not have it reads as "not set", and hardening writes a value nothing reads. `docs/RESEARCH-1.6.md` and `docs/RESEARCH-1.20.md` list what was looked at. Which edition honours a setting is known where Microsoft documents it (Credential Guard, consumer experiences, Remote Desktop host); a policy that Microsoft Edge enforces only on a managed PC (SmartScreen) applies only there.
- The Microsoft baseline pack is generated from a transcription of Microsoft's baseline (HardeningKitty), not from Microsoft's GPO backup, so its registry types were checked against the policy files of Microsoft's baseline package, and hardening writes that type. A generated setting passes only when its value is set, as Microsoft's Policy Analyzer compares baselines, so a machine without the baseline applied shows low baseline compliance even where the Windows default is already secure. Since 1.35.0 there are exceptions: a value the baseline deletes and a service that is not on the PC pass when they are absent, a stricter value than the baseline passes, and settings of a domain do not count on a PC outside one. Baseline user rights are assessed but never changed by Palisade. CIS benchmark content is not included because of its licence; `tools/measure_coverage.py` measures the overlap with any list in the same format, including your own licensed CIS lists, and `docs/COVERAGE.md` has the results.

### Windows, language and policy

- On a PC whose language is Turkish or Azerbaijani, Palisade compares and formats by the invariant culture, because matching without regard to case fails there for i and I. Numbers and dates in the window then look as they do in English. Where the calendar of the language is not the Gregorian one (Thai, Persian, Arabic in Saudi Arabia), dates are written in the Gregorian calendar. No other language has been tested.
- Under an application control policy (App Control for Business, AppLocker script rules) Palisade is untested with a real policy. A script the policy does not allow runs in ConstrainedLanguage mode, where Palisade cannot work: it says so and stops before reading anything. PowerShell 7.3 and later do the same, and refuse the file outright only where the policy tells them to (`BlockScriptOnPolicyFailure`). A policy in audit mode only logs: PowerShell 7.4 and later still say ConstrainedLanguage for a file it would not allow, and Palisade then runs and warns that the policy, once enforced, would stop it. Where the policy allows the script, PowerShell's own test hook for such a policy (which is not one) found two faults, not fixed yet: Windows PowerShell 5.1 ran the script as `-Command "& 'C:\path\Palisade.ps1' ..."` but not with `-File`, and in PowerShell 7 a scan gave 5 wrong answers, as parts of it run code from text, which the policy does not trust. The window loads its engine from text a second time for its background tasks, which may then stop with that reason in the Log tab: read from Microsoft's description of the policy, not tried.

### The window

- The themes have been drawn on the two test PCs and not used there by a person: every control has a template of Palisade's own, checked for names, types, parts and contrast, and the pictures under Screenshots show how they look. `-Theme Classic` is the way back to the Windows controls with the colours of 1.7.0, eight of whose colour pairs are below their WCAG 2.2 target (the build prints them).
- The theme is read from Windows at start and when Follow Windows is chosen in the Theme box; it does not change by itself while the window is open, and the choice in the box is not remembered for the next start (use `-Theme` in a shortcut).
- In the dark themes the title bar is Palisade's own: the snap layout menu of Windows 11 does not appear over its maximize button (Win+Z and dragging to a screen edge work), and how far the content is moved in when the window is maximized is an estimate.
- Under a Windows contrast theme the Windows controls and system colours are used and the status colours of rows are not; the Status column says the same in words. Message boxes, file dialogs, the elevation prompt and the HTML reports are not themed.

### Files and reports

- Reports and the journal live in a folder only administrators may open. A browser runs without administrator rights, so Palisade lets the person at the desktop read a report when it is opened from the window: that one file, read only, until the next start. A report opened from File Explorer is reported by the browser as not found; do not click "Continue" there, which gives your account Full Control of the folder (since 1.33.0 the next start takes that back and says so).
- When nobody is signed in at a desktop of the session Palisade runs in, a report, a Settings page or a Control Panel page cannot be opened from an elevated window: Palisade shows the path instead of opening it with administrator rights.
- CSV exports are for people. The apostrophe that keeps a spreadsheet from running a cell as a formula is part of the cell, and Excel can drop it when the file is saved and opened again.
- A registry value or file name that holds an unpaired UTF-16 surrogate is journaled with U+FFFD in its place, so a restore of that one entry would not find the original name.
- `tools/bindcheck.py` knows which function builds the rows of each list from a table in the tool. A list that is given other rows than the table says would pass the check with a wrong column.

## Ideas for later versions

What the reviews and tests left open. Nothing here is promised, and none of it has a date. Tell us what you miss (see [Copyright and license](#copyright-and-license)).

- Run the suites as a standard user and apply whole profiles on the Windows 10 test PC, and test a restart with the settings applied.
- Test on a PC in a domain, on one managed by Intune, and in other languages than English.
- Take over the whole Microsoft Security Baseline for Windows 11 26H2. Today the checks are those of 25H2, with the values of 26H2 accepted where they differ.
- Sign the released files, so that Windows shows who published them and a policy can allow them by their signer.
- Read the settings of people who are not signed in.
- List outbound firewall rules, UDP listeners and the extensions of Firefox.
- Remember the theme between two starts.

## Layout

```
dist/Palisade.ps1          production build: no comments or blank lines (run this one)
dist/Palisade.Source.ps1   commented build of the same code (read this one)
dist/profiles/             the nine shipped profiles as editable examples (also built into the script)
src/                       engine, data tables, registry, providers, evaluators, change journal, profiles, inventory, hiding places,
                           snapshots, reports, scan, jobs, row commands, themes, GUI, command line, entry point
profiles/                  shipped profiles (palisade.profile/1 JSON) -> gen/profiles.json
tools/catalog_src.py       curated catalog + generated Microsoft baseline pack -> gen/catalog.json
tools/msb_win11_25h2.json  Microsoft Security Baseline 25H2 transcription (from HardeningKitty, MIT), imported with tools/import_msb.py
tools/attack_enterprise.json  active Enterprise ATT&CK v20.1 technique IDs and names (validation)
tools/rules_src.py         inventory heuristics -> gen/rules.json
tools/loldrivers.json      known vulnerable and malicious drivers (LOLDrivers, Apache 2.0), imported with tools/import_loldrivers.py
tools/effects_src.py       what each check does and its side effects, with sources
tools/routes_src.py        where each check Palisade only reads is changed (Settings page, console, list, or who changes it)
tools/profiles_src.py      validates and resolves the shipped profiles against the catalog
tools/logo_src.py          the logo: its outline and window icon -> gen/logo.json, and the picture screens/logo.svg in docs
tools/build.py             assemble both builds + verify;  tools/compact.py  production build and equivalence proof
tools/pslint.py            static checks;  tools/psbugs.py  bug-pattern rules;  tools/export_catalog.py  risk catalog (run by build.py)
tools/export_applicability.py  which checks apply on which Windows 10 and Windows 11 release and edition (run by export_catalog.py)
tools/xamlcheck.py         the XAML of the windows against the WPF API (tools/wpf_api.json, made by tools/import_wpf_api.py)
tools/themecheck.py        the theme table: shape, system colours, WCAG contrast of the nine themes, every name used
tools/netcheck.py          .NET types and members against .NET Standard 2.0 and the Windows packages (tools/net_api.json, tools/import_net_api.py)
tools/cmdletcheck.py       cmdlets and their parameters against Windows PowerShell 5.1 (tools/cmdlets_51.json, tools/import_cmdlets.py)
tools/bindcheck.py         the data bindings of every list against the rows the code builds for it
tools/doccheck.py          parameters, counts, version and file names in the documents against the script and the catalog
tools/measure_coverage.py  how much of a benchmark list (HardeningKitty CSV format) Palisade reads
tools/make_vmkit.py        the test kit for a Windows 10 VM: the repository, PowerShell 7 ZIP files and Pester, in one folder
tools/vm_test.ps1          runs in the VM: facts, read-only scans in each PowerShell, probes, optional Pester; packs the results
tools/vm_probe.ps1         one PowerShell's module loading and what Palisade reads through it (run by vm_test.ps1)
tools/vm_pester.ps1        the Pester suites, all or some, with a summary (run by vm_test.ps1 -Pester and on GitHub)
tools/profile_scan.ps1     where a full scan spends its time: by step, check, function and line, without slowing it (read-only)
tools/ci_windows.ps1       a scan compared with the version before, also as a standard user, links and permissions, and the installer, on GitHub only
.github/workflows/windows.yml  runs the build, vm_pester.ps1 and ci_windows.ps1 on the Windows machines of GitHub, for every
                           pull request that changes more than documents
tools/compare_vm.py        reads the results of a VM and lists what Palisade got wrong there
tools/screens.ps1          draws the README pictures in docs/screens from the real windows after a real scan
tools/measure_window.ps1   the rows in view and the cut columns of every list of the window, at several sizes
tools/make_package.py      the deployment package from a commit: the two builds, the profiles, the logo, the installer,
                           uninstaller and guide below, and SHA256SUMS, as a folder and a reproducible ZIP
deploy/                    Install-Palisade.ps1 (checks the package and installs it for every user, as an administrator
                           or as SYSTEM), Uninstall-Palisade.ps1, DEPLOY.md (installing by hand or with Intune or
                           Configuration Manager, and scanning and hardening from there)
tests/                     corpus.json, make_variants.py, test_rules.py, combo_harness.py, cli_harness.py, seq_harness.py,
                           text_harness.py, item_harness.py, asep_harness.py, soft_harness.py, action_harness.py (Python);
                           Palisade.Tests.ps1, Combinations.Tests.ps1, Cli.Tests.ps1, Sequences.Tests.ps1, Text.Tests.ps1,
                           Items.Tests.ps1, Watched.Tests.ps1, Software.Tests.ps1, Actions.Tests.ps1, Reports.Tests.ps1,
                           Hiding.Tests.ps1, Detections.Tests.ps1, Protection.Tests.ps1, Regression.Tests.ps1, Speed.Tests.ps1
                           (Pester 5);
                           cli_corpus.json, seq_corpus.json, text_corpus.json, item_corpus.json, asep_corpus.json,
                           soft_corpus.json, action_corpus.json (written by the harnesses, replayed by the suites);
                           psbugs_seeds.ps1, Measure-Palisade.ps1 (timing, read-only)
docs/                      Palisade-RiskCatalog.md / .csv, COVERAGE.md, REVIEW.md, RESEARCH-1.5.md (sources for the
                           startup locations, the end-of-support list and the Windows releases), RESEARCH-1.6.md (the
                           four removing actions, the service host rule, which release has which setting),
                           RESEARCH-1.10.md (the Autoruns categories, every startup and load location with its
                           default and source, the snapshot areas, and what can lock a Windows system down),
                           RESEARCH-1.15.md (the hiding places and rootkit cross-checks, each with its sources),
                           RESEARCH-1.20.md (the Windows 10 releases, editions and ESU, and which setting works
                           on which of them), WINDOWS10-APPLICABILITY.md (which checks apply on which Windows 10
                           release and edition, and what else each needs), WINDOWS11-APPLICABILITY.md (the same for
                           Windows 11, from 21H2 to 26H2), WINDOWS11-BRIEF.md (the Windows 10 work of
                           1.22.0 and 1.23.0, as a brief to do it again for Windows 11), THIRD-PARTY-NOTICES.md, screens/
```

## Copyright and license

Copyright (c) 2026 TRUValue Information Security. Released under the MIT License: see [`LICENSE`](LICENSE). The About window, `-About` and `Get-Help .\Palisade.ps1 -Full` say the same, with the website (https://truv.is), the contact address (truvis.thornton@truv.is) and GitHub.

Send all bugs, feedback, comments and questions to truvis.thornton@truv.is. What the script carries from others keeps its own terms: see [`docs/THIRD-PARTY-NOTICES.md`](docs/THIRD-PARTY-NOTICES.md).
