<img src="docs/screens/logo.svg" width="64" alt="The Palisade logo: five pointed stakes joined by a rail, in the shape of a shield">

# Palisade

Windows 10/11 security posture scanner, hardening console and change journal in a single PowerShell file. It ships as two builds of the same code: `dist/Palisade.Source.ps1`, the commented build where every function has comment-based help, and `dist/Palisade.ps1`, the production build with comments and blank lines removed. Neither is encoded or minified beyond that, and the build proves them equivalent (see Build and test). It runs 623 checks: 285 curated checks with risk notes, ATT&CK mapping and Microsoft sources, plus 338 checks generated from the Microsoft Security Baseline for Windows 11 25H2, which bring 437 of that baseline's 443 settings under Palisade (99%). It inventories what is running and persisting, shows which settings differ from Windows defaults, and changes settings only through a before/after review. Hardening profiles are JSON files you can load, preview and apply (nine ship with it), and everything the window does also has a command-line form. Every change is verified, written to a hash-chained journal, and can later be restored or replayed.

![The Overview tab: posture score, Microsoft baseline compliance, the hardening profiles, top findings and results by category](docs/screens/Palisade-1-overview.png)

<sub>The Overview tab of Palisade 1.14.0 after a scan of a Windows 10 22H2 VM. <a href="#screenshots">Screenshots</a> has the other tabs, the details window, two reviews, the About and Export report windows and the dark theme; <a href="#validation-status">Validation status</a> says where it has run.</sub>

Palisade was called Bulwark before 1.1. On first run it copies an existing `%ProgramData%\Bulwark\changes.jsonl` into `%ProgramData%\Palisade` (byte for byte, so the hash chain stays valid) and logs that it did.

Running Palisade is Windows-only. Building, the rule tests, the combination harness and the catalog export also work on macOS and Linux.

## Quick start

Open PowerShell as administrator and paste this one line. It downloads `dist/Palisade.ps1` into your Downloads folder and opens the window:

```powershell
$f = "$env:USERPROFILE\Downloads\Palisade.ps1"; Invoke-WebRequest https://raw.githubusercontent.com/Truvis/AIP-Palisade/main/dist/Palisade.ps1 -OutFile $f -UseBasicParsing; powershell.exe -NoProfile -ExecutionPolicy Bypass -File $f
```

The file is saved first and then started, not piped into `Invoke-Expression`, so the copy you ran stays on disk: `-About` names its version and `Get-FileHash $f` its SHA-256. A scan changes nothing, and no change is made until you approve it in a review. Run the same line again to get a newer version. [Requirements and install](#requirements-and-install) has the other ways to get it, Git included, and what to do when it does not start.

## Contents

- [Quick start](#quick-start)
- [Why Palisade](#why-palisade)
- [How it works](#how-it-works): [the pieces](#the-pieces), [a check is data](#a-check-is-data), [what a scan does](#what-a-scan-does), [what a change does](#what-a-change-does), [the journal](#the-journal-is-a-hash-chain), [inventory scoring](#how-an-inventory-item-is-scored), [the build](#how-the-build-keeps-it-honest)
- [Screenshots](#screenshots)
- [Requirements and install](#requirements-and-install): [what it needs](#what-it-needs), [get it](#get-it), [start it](#start-it), [when it does not start](#when-it-does-not-start)
- Reference: [Run it](#run-it-windows), [What you get](#what-you-get), [Profiles](#profiles), [Command line](#command-line), [Seeing what is not default](#seeing-what-is-not-default), [How a change works](#how-a-change-works), [Inventory heuristics](#inventory-heuristics), [Build and test](#build-and-test), [Validation status](#validation-status), [Limitations and blind spots](#limitations-and-blind-spots), [Layout](#layout)

## Why Palisade

Hardening a Windows workstation usually means choosing between two kinds of tool, and each leaves a gap.

- **Scanners** report what is wrong and stop there. The fixes are made by hand in a dozen consoles, and nothing records what the values were before.
- **Hardening scripts** write values in bulk. Most show no preview, do not read a value back to see whether it took, and cannot undo what they did. Group Policy, Intune or Defender Tamper Protection can reject or overwrite a local write, and the script still reports success.

Palisade puts the scan, the change and the record of the change into one tool, and keeps a person in the loop for every write.

| The gap | What Palisade does about it |
|---|---|
| A setting that was "hardened" but did not stick | Every write is read back. A value that was written but is not in effect is reported as `NotEffective`, never as success. |
| No way back | Every attempted change is appended to a journal with its before, after and read-back values. A batch can be restored (undo) or replayed (re-apply, also on another PC). |
| Changes nobody looked at | Nothing is written until a review lists each change with its before and after values, impact, restart, whether it can be undone, and the side effects people may notice. A change that could cut off the person running it (turning off Remote Desktop over a Remote Desktop session) starts unticked and is confirmed twice. |
| "Is this setting the Windows default?" has no published answer | Microsoft publishes no single list of Windows defaults. Palisade combines documented defaults, the Policies keys, and an exact reference snapshot of a clean installation of the same build and edition. |
| Persistence hides among ordinary autostarts | 81 startup and load locations, following the categories of Sysinternals Autoruns, each with what a default Windows holds there. Anything else is scored by signer, path and command line, and every flag says why. |
| A tool you cannot audit | One plain PowerShell file: no installer, nothing downloaded, no web requests. The commented build is the one to read, and the build proves the production build has the same syntax tree apart from comments. |
| Advice without sources | Every check says what it does, the side effects people may notice, its ATT&CK techniques and its Microsoft sources, and whether that text was verified against the pages it cites or inferred from how the setting works. |

Who it is for:

- **Hardening a standalone or small-office PC**, with a profile that fits it (Essential, Strict, Microsoft Security Baseline, Home PC, Gaming PC, Developer workstation, Small office, Travel laptop, High security) or one check at a time.
- **Triage of a PC you do not trust yet.** `-NoGui` is a read-only scan of the settings and of everything running and persisting, written as HTML, CSV and JSON. It changes no setting, but it does write its reports and a log to disk, so capture memory and disk first if the PC may be evidence.
- **Drift from a known-good build.** Save a reference snapshot on a clean installation, then list every setting on any PC that differs from it.
- **Drift from what was applied.** PERS-DRIFT compares every setting Palisade changed on the PC, as the journal recorded it, with the state now, and fails when one has since changed to a value that protects less.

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
    CAT["Check catalog<br/>623 checks"]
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
  PROV["Providers: 18 kinds of target<br/>read, write, format, compare"]
  WIN[("Windows<br/>registry, services, Defender, firewall,<br/>audit and security policy, tasks, WMI")]
  JRN[("Journal<br/>hash-chained changes.jsonl")]
  REP["Reports<br/>HTML, CSV, JSON"]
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

- **Every changeable setting is a target of one kind.** There are 18 kinds: registry values, services, Defender preferences, ASR rules, firewall profiles and rules, SMB settings, optional features, audit policy, security policy, event logs, local users, Store apps, scheduled tasks, processes, WMI subscriptions, shares and Startup folder files. Each kind implements the same small interface (read the state, write it, format it, work out its effective value, compare two states), so plan, preview, apply, verify, journal, restore and replay are one code path for all of them.
- **The registry is read through `Microsoft.Win32` directly**, not the PowerShell registry provider. The 64-bit view is used even from a 32-bit host, `REG_EXPAND_SZ` is read unexpanded so a restore puts back the exact original string, value types round-trip exactly, and `HKCU` is redirected to the console user's hive when Palisade is elevated as another account.
- **The window never touches the system itself.** Every scan, plan and change runs in a background runspace that loads the engine with `-EngineOnly` and reports back through a message queue. Only data crosses between runspaces, never script blocks. The command line calls the same engine functions directly.

The source is split by responsibility and assembled into one file by `tools/build.py`:

| Source | What it holds |
|---|---|
| `src/00_header.ps1` | Parameters and the script help |
| `src/05_data.ps1` | The embedded catalog, rules and profiles (filled in by the build), the Windows release table and the theme colours |
| `src/10_core.ps1` | Engine state and helpers that behave the same in PowerShell 5.1 and 7, logging, the data folder and its ACL, OS facts |
| `src/20_registry.ps1` | The registry provider described above |
| `src/30_providers.ps1` | The 18 target kinds, and the comparison that decides whether a target passes |
| `src/40_eval.ps1` | Loading the catalog and evaluating every check |
| `src/50_changes.ps1` | Plan, apply, read back, journal, restore and replay |
| `src/55_profiles.ps1` | Loading, validating and resolving profile files |
| `src/60_inventory.ps1` | The inventory collectors and the scoring heuristics |
| `src/65_snapshot.ps1` | Reference snapshots and the comparison with one |
| `src/70_report.ps1` | HTML, CSV and JSON reports, the posture score, the risk catalog export, the About text |
| `src/75_scan.ps1`, `src/76_jobs.ps1` | Scan order, and the background tasks the window runs |
| `src/77_commands.ps1` | What each row of a list offers (pure functions: a row goes in, commands come out) |
| `src/78_theme.ps1`, `src/80_gui.ps1` | The themes and the WPF window |
| `src/85_cli.ps1` | The command line |
| `src/89_boundary.ps1`, `src/90_main.ps1` | The `-EngineOnly` boundary, and the entry point that picks the mode and relaunches elevated when the window needs it |

### A check is data

A check is a JSON record in the catalog, not code. This is the LLMNR check as the build embeds it (from `gen/catalog.json`, with the long text shortened):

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
- `does`, `effects` and `effBasis` are the text shown in the detail pane, the row tooltip and the review. `effBasis` records whether that text was verified against the cited Microsoft pages or inferred; 292 of the 623 notes are verified.
- `toggle` puts the check on the Quick hardening tab, and `profiles` names the catalog tags (`Essential`, `Strict`, `Baseline`) that profiles are built on.
- `applies` limits a check to some Windows: a first or last build (with `minUbr`, since 1.18.0, the cumulative update of the first build that brought the setting), editions, a PC joined to a domain (`domainJoined`) or to a domain or Microsoft Entra ID (`joined`, since 1.17.0), Defender or Windows Firewall in use. `runtimeFn` names a test of whether the protection really runs; with `runtimeDefault` a check whose values are not set passes when the protection runs, as Credential Guard does by default from Windows 11 22H2 on. `vmNote` is added to the detail of a check that fails on a virtual machine, where the fix is a setting of the machine on its host.

The 338 generated `MSB-*` checks come from a transcription of the Microsoft Security Baseline (`tools/msb_win11_25h2.json`). They pass only when the value is set, the way Microsoft's Policy Analyzer compares baselines, because their transcribed defaults are not trusted to pass. Where a later baseline changed a value, `MSB_ACCEPT` in `tools/catalog_src.py` accepts it and, since 1.19.0, can make it the recommended one: MSB-10232 recommends 1 (prompt for credentials) as the 26H2 baseline does, and MSB-10815 accepts the 26H2 value 10240 (TLS 1.2 and 1.3). A small number of checks are judged by a function instead of a stored value: 29 read the inventory (for example `PERS-ASEP` and `PERS-TASKS`), 23 compare user rights with the baseline, and five read OS support, patch age, a pending restart, the registered antivirus products and Tamper Protection.

The catalog is generated by `tools/catalog_src.py`, and the build fails when a check has no note, a generic note, a verified note without a source, or an ATT&CK technique that is not active in Enterprise ATT&CK v20.1.

### What a scan does

```mermaid
flowchart TD
  S["Scan button, or -NoGui"] --> A["1. Settings checks<br/>read every target, compare with the catalog"]
  A --> B["2. Inventory<br/>processes, services, drivers, tasks, 81 startup and load locations,<br/>WMI subscriptions, listeners, shares, firewall rules, software, root CAs, policy values"]
  B --> C["3. Checks fed by the inventory<br/>PERS-ASEP, PERS-TASKS, EXEC-STOREAPPS and others"]
  C --> R["Posture score, Microsoft baseline compliance,<br/>findings by category"]
  R --> O["The window's tabs, or HTML, CSV and JSON reports"]
```

A scan reads and never writes. "Settings only" in the window, or `-SkipInventory` on the command line, leaves out the inventory. A part of the inventory that could not be collected (a failed query, an unreadable answer file) makes the checks that depend on it report an error rather than a pass, and text that could not be judged (a command line too long to read, a rule that ran out of time) is flagged rather than taken for clean.

### What a change does

Every way of changing something ends in the same plan and the same review: the ticked Hardened boxes (in Security settings, Quick hardening and Top findings, reviewed together with Review and apply), a profile, an action on a Running & persistence row, Restore and Replay on the Changes tab, and their command-line forms (`-Check`, `-Toggle`, `-Profile`, `-InventoryAction`, `-Restore`, `-Replay`).

```mermaid
sequenceDiagram
  actor U as You
  participant P as Palisade
  participant W as Windows
  participant J as Journal
  U->>P: Tick a box, pick a profile, or run with -Check or -Profile
  P->>W: Read the current state of every setting involved
  P-->>U: Review: before, after, impact, restart, undo path, side effects
  Note over P,U: Lockout risks, change files that lower protection and<br/>baseline values that would replace one already configured start unticked
  U->>P: Apply (window) or -Apply and confirm (command line)
  P->>J: Check that the journal can be written
  loop every ticked change
    P->>W: Read again, write, read back
    P->>J: Append the entry, chained to the one before
  end
  P-->>U: Applied, NotEffective, Failed or NoChange, plus a change report
```

- The plan only holds settings that are not already where they should be, and a setting shared by two checks is planned once.
- If a setting changed between the review and the apply step, the journal records what was really there, and a change that would now lower protection without the review having said so is skipped.
- If a journal write fails, the batch stops, so no change goes unrecorded.
- Restore writes the before value of the earliest selected entry for each setting; Replay writes the after value of the latest. Both build a normal plan and go through the same review.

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

Editing, inserting or deleting a line breaks the chain, and every entry from the first bad line on is marked untrusted. That is tamper evidence, not a signature: anyone with administrator rights can rebuild a valid chain, and a cut-off tail cannot be detected. The data folder is created with an ACL for SYSTEM and Administrators only. Restore and replay write only what the catalog describes and a short allowlist of other kinds. An entry from an untrusted line or outside that allowlist starts unticked, and so does a change that lowers protection unless it comes from an intact entry of this PC's own journal. [Trust model for journal files](#trust-model-for-journal-files) has the details.

### How an inventory item is scored

```mermaid
flowchart TB
  I["Item: service, task, autostart, driver, process, listener, WMI subscription, ..."]
  I --> SIG["Signature origin<br/>Unsigned, Invalid, Missing<br/>weigh more than signed"]
  I --> PATH["Path class<br/>Recycle Bin, Temp, Users\Public,<br/>Downloads, AppData, network"]
  I --> CMD["Command-line rules<br/>after normalising dashes,<br/>carets and empty quotes"]
  I --> CTX["Context<br/>persistence, writable binary,<br/>unquoted path, remote-access tool"]
  SIG --> SC(("Score"))
  PATH --> SC
  CMD --> SC
  CTX --> SC
  SC --> SEV["60 and up: High<br/>35 and up: Medium<br/>15 and up: Low"]
```

Each reason adds weight and is listed with the item, so a flag always says why it was raised. The weights are data in `tools/rules_src.py`. The 81 startup and load locations are judged differently: each knows what a default Windows holds there (nothing, one fixed value, or a set of entries that ship with Windows) and lists what is beyond that. [Inventory heuristics](#inventory-heuristics) has every weight and rule.

### How the build keeps it honest

```mermaid
flowchart TD
  SRC["tools/catalog_src.py, rules_src.py,<br/>profiles_src.py, effects_src.py"] --> GEN["gen/catalog.json, rules.json, profiles.json"]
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

PowerShell could not be run where Palisade was built, so the build checks what it can without it: the two builds against each other, the script against the published APIs of WPF, .NET and Windows PowerShell 5.1, and the logic against Python ports that are tested over every combination of parameters, sequences of operations and Windows variants. Each harness must also catch a set of deliberately wrong versions, so a harness that passes everything fails the build. The harnesses write corpora that the Pester suites replay against the real functions, so a run of the suites on Windows shows any difference between the models and the code. `tools/doccheck.py` holds this README to the script: every parameter in a command line must exist, every count must match the catalog, and the layout must name every file. [Build and test](#build-and-test) has the commands.

## Screenshots

These are Palisade 1.14.0 on a Windows 10 Pro 22H2 VM, run elevated at the console: its real windows after a real scan of that PC, drawn to images in Light and, last, in Graphite. Nothing was changed on the PC for them, and no Apply button was pressed. The VM is a test machine with Defender cloud protection and Tamper Protection off and no TPM, so several findings are real ones. The names of the PC and of the signed-in user were written as PC-01 and user before each picture was taken.

**Overview.** The posture score of the curated checks, compliance with the Microsoft baseline (31% on a PC that never had it applied), and counts of failing, warning, flagged and not-default items. The profile list shows every built-in profile and profile file with how many of its checks the last scan found not passing; Preview changes opens the review. Each top finding starts with its Hardened box.

![Overview tab](docs/screens/Palisade-1-overview.png)

**Security settings.** Every check with its current value, the recommended value, the Windows default and whether the current value differs from that default. The detail pane says what the check does, the side effects people may notice and how to undo it. Here it shows `EXEC-CERTPAD` (CVE-2013-3900), whose two settings, native and WOW6432Node, are listed on the right.

![Security settings tab with the detail pane](docs/screens/Palisade-2-security-settings.png)

**Quick hardening.** One switch per common protection, each with its side effects in a column. A switch is the Hardened box of its check, so this list and Security settings always agree. Two boxes are ticked here, Block all inbound connections on public networks and Device connection log on: each is framed and shows the position it will be set to, and the bar at the bottom counts them. Review and apply would show both in one review; nothing was applied. A box that cannot be clicked is greyed and says why when the pointer is on it: here, among others, NetBIOS name resolution, which needs Windows 11 21H2.

![Quick hardening tab](docs/screens/Palisade-3-quick-hardening.png)

**Running & persistence.** The inventory, filtered to drivers that are not part of a default Windows. Three Bluetooth drivers that updates left behind in `System32\drivers` have no valid signature and score High; the VM's VirtIO drivers carry Microsoft's hardware signature and read as Info. The detail pane lists each reason and the related check.

![Running and persistence tab, filtered to drivers](docs/screens/Palisade-4-running-persistence.png)

**Changes.** The journal, batch by batch, with its integrity status ("hash chain intact" over 1,259 entries). The selected batch put the audit subcategory Audit Central Policy Staging back to No auditing after a test had set it: the value before, the value written, the value read back and the result. Restore, Replay and Export work on the selected batches or entries.

![Changes tab with the hash-chained journal](docs/screens/Palisade-5-changes-journal.png)

**Review.** Nothing is written before this dialog. Previewing the Essential profile on this PC proposes two changes, both to Defender cloud protection; selecting a row shows what it does and its side effects. A System Restore point can be created first.

![Review dialog of the Essential profile](docs/screens/Palisade-6-review-dialog.png)

**Compare with reference.** This PC against a reference snapshot that Palisade 1.10.0 saved the day before, filtered to the Setting area. Two values are Changed, each with the check that writes it in the Check column: Defender real-time protection, off in the reference, is on, and PowerShell 7 script block logging is set. Three event logs are Only here because the checks that read them came after the reference was saved, and the note above the list names the area the reference did not record.

![Compare with reference tab](docs/screens/Palisade-7-compare-with-reference.png)

**Microsoft Security Baseline review.** Applying the baseline profile proposes 262 changes and selects them all. `MSB-10537`, selected at the bottom, makes Windows ignore local firewall rules on networks of the Public profile; this session runs at the console, so it is ticked. Over Remote Desktop it starts unticked with LOCKOUT RISK, because the rule the session came in on would be ignored. A value someone already configured starts unticked too, because it may be stricter than the baseline, for example from CIS or a STIG.

![Review of the Microsoft Security Baseline profile](docs/screens/Palisade-8-baseline-review.png)

**Details and actions.** Every row of every list opens this window (a double-click, Enter or Alt+Enter, the right-click menu or Details and actions): the state now, the recommended value and the Windows default, every command that applies to the row with what it would write, and the full description. `AV-MAPS` here: cloud protection is Disabled (0), so both commands would write Advanced (2), which is the recommended value and the Windows default; each opens a review first.

![Details window of AV-MAPS](docs/screens/Palisade-9-details-window.png)

**About.** The copyright and license under the title, as in the About box of the AIP Linux Control Panel; then the version and build, the website, the contact address and GitHub, the file and its SHA-256 to compare with a release, PowerShell, Windows, the session, the theme, what is inside, where the data is kept, the everyday command lines for this copy, and the notices. `-About` prints these facts on the command line.

![About window](docs/screens/Palisade-10-about.png)

**Export report.** The parts and formats of a report of the last scan, here an audit report: the Credential Protection and Local Accounts categories and the audit policy, in all five formats. Each part says how many checks or items the scan holds, a part it did not read cannot be ticked, and Save asks where to write the files. `-ReportSection` and `-ReportFormat` are the same choices on the command line.

![Export report window set up for an audit report](docs/screens/Palisade-12-export-report.png)

**Graphite.** The Overview in the dark theme, which follows Windows when its apps are set to dark, or `-Theme Graphite`. In Graphite the title bar is Palisade's own.

![Overview tab in the Graphite theme](docs/screens/Palisade-11-graphite-overview.png)

**Cyberpunk, Starship and Phosphor.** The three playful dark themes of 1.13.1, chosen in the Theme box or with `-Theme`: Cyberpunk (neon on night violet), Starship (a bridge console: orange and peach on black, lavender buttons) and Phosphor (a green-screen terminal, here on the Security settings tab). They pass the same contrast rules as the other themes.

![Overview tab in the Cyberpunk theme](docs/screens/Palisade-13-cyberpunk-overview.png)

![Overview tab in the Starship theme](docs/screens/Palisade-14-starship-overview.png)

![Security settings tab in the Phosphor theme](docs/screens/Palisade-15-phosphor-security-settings.png)

---

The rest of this file is the reference: how to run it, every tab, profiles, the full command line, the change and trust rules, the heuristics, the build, what has been validated, and the known blind spots.

## Requirements and install

Palisade is one PowerShell file. There is no installer, service or module: it runs from wherever it is saved, and deleting it removes it. What it writes stays in `%ProgramData%\Palisade` (the journal, reports, logs and quarantined files), or in `%LOCALAPPDATA%\Palisade` when it runs without elevation and so changes nothing; keep the first for as long as you may want to restore a change.

### What it needs

| Need | Minimum | Without it |
|---|---|---|
| Windows | Windows 10 or 11, 64-bit. It has run on Windows 10 Pro 22H2 and Windows 11 Enterprise 24H2; Windows Server is untested (see [Validation status](#validation-status)). It cannot run on S mode, Windows 10 S, Team (Surface Hub) or IoT Core, which run no desktop scripts, nor on Windows 10 1507 and 1511, which have PowerShell 5.0; 32-bit and ARM64 Windows are untested. `docs/RESEARCH-1.20.md` maps the Windows 10 variants, and `docs/WINDOWS10-APPLICABILITY.md` lists which checks apply on each release and edition. | On macOS and Linux, PowerShell 7 runs only `-About`, `-ListChecks`, `-ListProfiles` and `-ListToggles`. |
| PowerShell | Windows PowerShell 5.1, which every Windows 10 and 11 has, or PowerShell 7.2 or later (MSI, winget or Microsoft Store); below 7.6, which Microsoft supports, it warns. | Nothing to install: use `powershell.exe`. |
| Administrator rights | To change anything, and to read every check (audit policy, security policy, optional features and some keys need them). | A read-only scan: those checks show NeedsAdmin, the inventory is partial, and the data goes to `%LOCALAPPDATA%\Palisade`. `-Apply` stops with exit code 3 and changes nothing. The window offers to restart elevated. |
| Scripts allowed | `-ExecutionPolicy Bypass` on the command line, as in every example here. It applies to that one process and changes no setting. | See [When it does not start](#when-it-does-not-start). |
| Full language mode | No application control policy (App Control for Business, AppLocker script rules) that runs the file in ConstrainedLanguage mode. | Palisade stops before it reads anything and says why. Have the policy allow the file, by a rule for its hash, path or signature. The window also loads its engine from text, which such a policy does not trust, and says so; the command line then still works. |
| A desktop | The window is WPF, which needs the Windows desktop. | The command line scans, changes, restores, replays and takes snapshots without a window (`-NoGui` and the modes under [Command line](#command-line)). Server Core is untested. |
| A writable data folder | When elevated, Palisade creates `%ProgramData%\Palisade` and limits it to Administrators and SYSTEM; a folder there with another owner is moved aside. | If the journal cannot be written, nothing is changed. |
| Network | None. Palisade reads and changes this PC only; it downloads nothing and has no update check. | |
| System Restore (optional) | For `-RestorePoint`: System Protection turned on for the system drive. Windows makes at most one restore point in 24 hours. | Palisade notes that no restore point was made and goes on; every change is still in the journal and can be restored from there. Before a large batch, a backup or a VM snapshot is the surer fallback. |

### Get it

All three give the same file. The repository is public, so none needs a GitHub account.

1. With Git: `git clone https://github.com/Truvis/AIP-Palisade.git`, then run `AIP-Palisade\dist\Palisade.ps1`. To get Git: `winget install --id Git.Git -e`, or the installer from git-scm.com.
2. Without Git: on the repository page, **Code**, then **Download ZIP**. Unblock the ZIP before extracting it (`Unblock-File .\AIP-Palisade-main.zip`), or the extracted files keep the mark of a download.
3. The file alone: `dist/Palisade.ps1` holds everything, the nine profiles included; the `dist/profiles` folder beside it only holds copies to edit. Open the file on GitHub and use **Download raw file**, or from PowerShell (a file saved this way has no mark of a download):

   ```powershell
   Invoke-WebRequest https://raw.githubusercontent.com/Truvis/AIP-Palisade/main/dist/Palisade.ps1 -OutFile .\Palisade.ps1
   ```

To see which copy you have, `-About` prints its version and the SHA-256 of the file; `Get-FileHash .\Palisade.ps1` gives the same hash.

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

Windows PowerShell started from PowerShell 7 with `Start-Process powershell.exe` (not by typing `powershell.exe`) inherits PowerShell 7's module folders, and there `Get-Acl` and `Set-Acl` cannot be loaded. Since 1.11.0 Palisade leaves those folders out of its own module path and says so in its log. 1.10.1 and earlier took the failure for a data folder with an owner they do not trust and moved `%ProgramData%\Palisade` aside to `Palisade.untrusted-<date>-<time>`, so the window showed an empty journal: if that happened, delete the new, near-empty `Palisade` folder and rename the moved one back.

### When it does not start

| What PowerShell says | Why | What to do |
|---|---|---|
| `running scripts is disabled on this system` | Windows PowerShell's policy on Windows 10 and 11 is Restricted unless someone changed it. | Add `-ExecutionPolicy Bypass` to the command, as above. |
| `is not digitally signed` | The file has the mark of a download (browser or ZIP), and the policy is RemoteSigned, PowerShell 7's default. | `Unblock-File .\Palisade.ps1`, or add `-ExecutionPolicy Bypass`. |
| One of the two above even with `-ExecutionPolicy Bypass` | Group Policy sets the policy (`Get-ExecutionPolicy -List` shows MachinePolicy or UserPolicy), and that wins over the command line. | Sign the file with a code-signing certificate the PCs trust, or ask whoever manages the policy. |
| `Palisade cannot run here: ... ConstrainedLanguage mode` | An application control policy does not trust the file. | Have the policy allow it (above). Nothing was read or changed. |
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

## What you get

Every check says what it does and what people may notice once it is applied, written for this tool from Microsoft documentation and tagged as verified (checked against the Microsoft pages it cites) or inferred (follows from how the setting works). 292 of the 623 notes are verified. The text appears in three places: the Security settings detail pane (What it does, Side effects you may notice, Before you apply with the undo path, Why it matters, sources), as a tooltip on every row of the Overview, Security settings and Quick hardening grids, and in the review dialog before anything changes. Running & persistence actions (disable a service, task, autostart entry or firewall rule) explain what stops working, and restore or replay items explain what comes back. Every button, check box and drop-down also has a tooltip saying what it does.

Every tab and button carries an icon from Windows' own icon font (Segoe Fluent Icons on Windows 11, Segoe MDL2 Assets on Windows 10), so the tool stays a single file.

The window has nine themes: three light (Light, Sand, Ocean) and six dark (Graphite, Midnight, Forest, Cyberpunk, Starship, Phosphor); Sand, Ocean, Midnight and Forest came in 1.12.0, and the three playful ones in 1.13.1. Cyberpunk is neon on night violet: cyan text and icons, a hot pink wordmark and a signal-yellow Scan button. Starship is a bridge console: orange and peach readouts on black, lavender buttons with black labels and pale blue icons. Phosphor is a green-screen terminal: phosphor green on black-green, with amber, red and blue kept for the status colours so a warning still looks like one. On its own it takes the one that fits Windows: Graphite when the app mode under Settings, Personalization, Colors is dark, Light when it is light or not set. The Theme box at the right end of the status bar switches between Follow Windows and the nine at once; `-Theme` sets it at start, and `-Theme Classic` gives the look of 1.7.0 with the Windows controls. With a Windows contrast theme switched on and no theme chosen (`-Theme Auto` or no `-Theme`), Palisade uses the Windows controls and the colours of that theme and shows no Theme box; a theme chosen with `-Theme` is used as asked. Every colour of the window has a name in one table, and the build fails when a pair of them that carries text or meaning falls below its WCAG 2.2 contrast in any of the nine. In a dark theme Palisade draws its own title bar, since the one Windows draws for a desktop program stays light. Three things move, each for 0.2 seconds or less: a tab that comes to the front (0.14 s), the progress bar as it fills (0.2 s), and a dialog that opens (0.12 s). Nothing moves where Windows has animations switched off, in a Remote Desktop session, or without graphics hardware. The message boxes, file dialogs and the elevation prompt are drawn by Windows and keep its look.

Since 1.15.0 the Running & persistence tab has a part of its own, Hiding places, for where programs, data and accounts hide beyond the startup locations, and for the signs a rootkit leaves when two views of the same thing disagree. Each place is listed with its sources in `docs/RESEARCH-1.15.md`:

- BITS jobs that start a program when they end (`PERS-BITS`); PowerShell profiles, above all one that runs for every account (`PERS-PSPROFILE`); shortcuts that start a script host with download commands, or a browser with an extension from a folder (`PERS-SHORTCUTS`); browser extensions forced in by policy or the registry, or loaded unpacked, in Chrome, Edge, Brave and Chromium (`PERS-BROWSEREXT`); port forwarding rules of netsh (`PERS-PORTPROXY`); local accounts hidden from the sign-in screen or named with a trailing `$` (`PERS-HIDDENACCT`).
- SSH keys that sign in without a password, the shell of the SSH server, a Remote Desktop service DLL other than termsrv.dll, and shadowing without the user's consent (`PERS-REMOTE`); alternate data streams and hidden program files where malware drops its files (`PERS-ADS`); what Office loads from its STARTUP and XLSTART folders, macros in Normal.dotm and Outlook, and Trust Center values that let macros in (`PERS-OFFICE`).
- Windows Setup scripts that run as SYSTEM, the program the firmware hands Windows (WPBT), Safe Mode services of unsigned programs, the Safe Mode shell and files set to replace Windows files at the next restart (`PERS-EARLYBOOT`); .NET event tracing switched off, AMSI providers that are not signed, and code integrity policies (`PERS-EVASION`); eight DLLs that Windows services load by name although Windows does not ship them (`PERS-DLLHIJACK`).
- Named pipes open now under the default names of attack tools, from four Sigma rules whose authors each item names (`PERS-PIPES`); programs and scripts stored in registry values, and key names with control characters that regedit cannot show (`PERS-REGHIDE`); and the rootkit cross-checks (`PERS-ROOTKIT`): a process that WMI lists and Windows does not or the other way round, a connection of a process no list shows, a driver that runs without its file, the configuration key of r77, a kernel started with test signing or without integrity checks.
- Processes that pose as Windows programs (`PERS-MASQUERADE`): `svchost.exe` outside System32, `lsass.exe` not started by `wininit.exe`, a name one letter away from a Windows program that Microsoft did not sign.
- Every driver the service manager knows is looked up in the LOLDrivers list of known vulnerable and malicious drivers (708 drivers, 121 of them malicious, read on 2026-12-11), by the SHA-256 of its file and by its Authenticode hash, which survives a change of signature (`PERS-VULNDRV`): malicious is Critical, vulnerable and loaded High, vulnerable and installed Medium. Keyboard and mouse filter drivers of other makers are listed, and a finding when Microsoft's hardware program did not sign them.
- Each time an event log was cleared, from event 1102 in the Security log and 104 in the System log (`LOG-CLEARED`); per-user COM classes sent elsewhere with TreatAs or to a script with ScriptletURL, and per-user type libraries that point at a script (`PERS-COM`); and the boot execute values of later Windows versions (BootExecuteNoPnpSync, SetupExecuteNoPnpSync, PlatformExecute).

Since 1.21.0 Palisade reads the Windows 11 places that 1.19.0 kept for later. Under `PERS-ASEP`: the debuggers and open commands of packaged apps, assistive technologies, provisioning commands, the WSL install location, WebView2 overrides, the Sysmon driver altitude, drivers that memory integrity is told to block by name (`HVCIDisallowedImages`), Windows Terminal started at sign-in with commands of its own, and a Linux kernel of the user's own in `.wslconfig`. `PERS-EVASION` flags persistent network filters that cut a security product off from the network, the way EDRSilencer does, and `PERS-EARLYBOOT` lists the scripts that Reset this PC runs. Six checks came with them: Defender's default threat actions (`AV-THREATACTIONS`), credential delegation to remote servers (`CRED-RESTRICTDELEG`), Kerberos armoring (`NET-KERBARMOR`), VBS services configured but not running (`PLAT-SECSVC`), the WSL kernel and debug settings (`EXEC-WSLKERNEL`) and the Windows Sandbox GPU (`EXEC-SANDBOXVGPU`). `AV-EXCL` also reads the exclusions of attack surface reduction, controlled folder access and the network protections. `docs/REVIEW.md` (1.21.0) gives the source of each.

Since 1.22.0 the hiding places also read what the Windows 10 detections of 1.20.0 read there: `PERS-EARLYBOOT` judges a Safe Mode service that svchost.exe hosts by its DLL, `PERS-REMOTE` reads the shadowing rule of the user policy, `PERS-HIDDENACCT` says when a hidden account is an administrator and `PERS-PORTPROXY` whether IP Helper, which applies the rules, is running. The four checks of 1.20.0 that read the same places (`ACCT-HIDDEN`, `NET-PORTPROXY`, `RA-SHADOW`, `PERS-SAFEBOOT`) were taken out, so an item there is listed under one check.

Since 1.23.0 a check that needs something this PC does not have shows N/A, greyed, with a reason that names it: a newer Windows 10 release (the release that brought the setting, and the build this PC runs), another edition, or what is not installed or not in use (Microsoft Office, PowerShell 7, Microsoft Edge, WSL from the Microsoft Store, onboarding to Microsoft Defender for Endpoint, the Xbox services, or a setting the Defender platform of the PC does not have yet). Such a check cannot be hardened, a profile leaves it out, and the score does not count it. A check that switches off something that is a risk in itself (SMB 1.0, Telnet, IIS, the OpenSSH server, PowerShell 2.0 and others) passes instead when it is not installed, and says "(not installed)". A command that opens a console or a Settings page this edition or release lacks (Local Security Policy and the Group Policy editor on Home, the BitLocker control panel on Home, the Startup page of Settings before 1803) is greyed with the reason too. `docs/WINDOWS10-APPLICABILITY.md` lists, for every Windows 10 release from 1607 to 22H2 and every edition, which checks apply and why the others do not.

Since 1.24.0 the same holds for Windows 11, from 21H2 to 26H2: Administrator protection needs the update of August 2026 (26100.9278 and 26200.9278), the disconnection of a locked Remote Desktop session the update of May 2024 on 21H2, 22H2 and 23H2, and `docs/WINDOWS11-APPLICABILITY.md` lists, per release and edition, how many checks apply and every condition. Recall is a risk in itself, so a PC without it (only Copilot+ PCs have it) passes `DATA-RECALL` and `DATA-RECALLEXPORT` "(not installed)". The detections of Windows 10 and of Windows 11 were read side by side: the Safe Mode shell and the AMSI providers are each judged by one check now, `CRED-RESTRICTEDADMIN` shows the policy the Microsoft Security Baseline sets (MSB-10671) as Info instead of failing on it, the files of Microsoft Entra ID accounts and the Documents folder OneDrive moves are read, Windows Terminal at sign-in is judged by the command line of its default profile too, Voice access and the text cursor indicator count as programs of the sign-in screen, and the code integrity policies that Windows ships are listed as part of a default Windows. Two reads that came out different in PowerShell 7 now give the answers of Windows PowerShell: without elevation, the alternate data streams were lost at the first file PowerShell 7 could not open (R-260), and PowerShell 7 from the Microsoft Store listed no BITS job (R-262). The streams are now read file by file, and the Store PowerShell reads the BITS jobs through Windows PowerShell. A registry change that Windows refuses now names the key and its owner (R-264). On 26H2 the key of the print driver ranking policy (`NET-WPRANK`) is one: the upgrade makes it with read-only access for administrators, so only Group Policy can set that policy there. The VM test kit starts again in Windows PowerShell 5.1 (R-263).

Every part only reads. On the Windows 10 test PC, Hiding places takes 9 s in PowerShell 7 and 13 s in Windows PowerShell 5.1, most of it the walk of the registry, which stops at 30 s and then says so.

Since 1.12.0 the Running & persistence tab also lists the advanced audit policy: its 60 subcategories, each with what it records now (success, failure, both or nothing, read with auditpol by GUID, so the language of Windows does not matter) and the Security log events it writes, taken from Microsoft's page for each subcategory (405 events, among them the 4600s to 4900s and the 5000s and 6000s). Typing an event id in the search box finds the subcategory that writes it: 4624 gives Logon, 4688 Process Creation, 4698 Other Object Access Events, 5156 Filtering Platform Connection. The details list every event with its title and whether a success or a failure writes it. Each row can be set to success and failure, success only, failure only, or off, through the same review, journal and Restore as any change; a setting that stops events being written is marked LOWERS PROTECTION. A subcategory that auditpol does not report reads "Not reported" and offers no change, and the check that judges it says Error (since 1.13.0; before, it was taken as no auditing). Rows are not findings: the LOG-AUD checks on Security settings judge the subcategories that matter most, and a row names its check when there is one. A domain Group Policy that sets the audit policy sets it again at its next refresh.

Since 1.12.0 a column that only reports something shows a check mark, never a box: Needs restart (Windows must restart before the change takes full effect; Palisade never restarts the computer itself), Can undo (Restore can put the setting back; removing a Store app, ending a process or removing a file share cannot be undone), and Trusted (a journal file passed its integrity check). Pointing at the column heading or a cell says what the mark means. The tick boxes that do something, Hardened and Apply, stay boxes. A running process now also offers what starts it: its row on Running & persistence, and its details window next to End process, has the commands of the service that runs in it, or of the scheduled task or startup entry that runs its program: Stop and disable service, Set service to Manual, Disable task, Remove value or Move to quarantine, and Enable service (Manual start) or Enable task once one is disabled. Each is the same change as on that service, task or entry's own row, with the same review, journal and Restore; a shared program such as svchost.exe, rundll32.exe or powershell.exe is linked to a task or entry only when the whole command line matches. Disabling what starts a process does not end the copy that runs now: End process does that. The window also has more room around its lists, tabs, buttons and boxes.

Since 1.11.0 the Running & persistence tab lists every event log Windows has (1,171 on the Windows 10 test PC, read in under 4 s): whether it is on, its type, records, size, what happens when it is full and its provider, and each row switches its log on or off with Enable log or Disable log, journaled and restored like any other change. A log that records attack activity and is on by default (PowerShell, WMI-Activity, the firewall, Remote Desktop, BITS, WinRM, AppLocker and others) but has been switched off is a finding of `LOG-CHANNELS`, and switching one off is marked LOWERS PROTECTION in the review. Four logs Windows leaves off have checks and Quick hardening switches of their own: the Task Scheduler history (`LOG-TASKSCHED`, in Essential), and in the Strict profile the DNS client (`LOG-DNSCLIENT`), device connections (`LOG-USBDEVICES`) and the print service (`LOG-PRINTSVC`). Snapshots record whether each log is on. Classic logs (Application, System, Security and the like) are listed and not switched. The header, the About window and Palisade's own title bar carry the logo, and the window icon is drawn from the same outline.

Since 1.10.0 Palisade reads the startup and load locations by the yardstick of Sysinternals Autoruns: every autostart category that tool lists has rows here, 81 in all, and each row knows what a default Windows holds in its location. Content beyond that is listed on Running & persistence and reported under `PERS-ASEP` or `PERS-WINLOGON`. A reference snapshot (`-Snapshot`) now also records these locations as they are: the raw content of every one of them, what ships with Windows included (area StartupKey), and the program and signer behind every service, driver, scheduled task, WMI subscription and Startup folder file (area StartupItem). Save one on a clean installation and `-CompareTo` it on any PC: the rows of those two areas are the drift from a default Windows, entry by entry. A new category, Lockdown (opt-in), holds six switches that close a whole way of starting code: Run keys and RunOnce keys not processed, approved shell extensions only, signed Office add-ins only, no programs from removable disks, no removable storage. None is part of a profile; each reads as Info until its Hardened box is ticked.

Since 1.14.0 a click on a Hardened box only ticks or unticks it, and nothing opens. Tick as many boxes as you like in the three lists: a ticked box shows the position it will be set to, in a frame, and its tooltip says what Review and apply will do with it. A bar at the bottom of the window counts the ticks by what they do (to harden, back to the Windows default, to switch off); its Review and apply button plans every tick into one review, where each change can still be left out, and Clear ticks takes them all away. Nothing is written until Apply in that review. Cancel there keeps the ticks, and Apply takes away the ticks it applied. A tick that the next reading makes pointless (the setting is already there, or the box can no longer be clicked) goes by itself, and so does one whose check is no longer listed, which Review and apply says. A double-click or Enter on a row of any list now opens its details window, the same in every list, and the right-click menu starts with Details and actions, in bold, as what a double-click does. The five windows also share one spacing scale: every margin and padding is 0, 2, 4, 6, 8, 12 or 16 pixels, every button has the same padding and minimum width, the content of every tab and dialog sits 12 pixels in, and the review and Export report windows have one primary button in the brand colour, under a title line. `tools/xamlcheck.py` holds the windows to that (rule X14).

Since 1.9.0 a setting is switched where it is listed. Every row of the Security settings, Quick hardening and Top findings lists starts with a Hardened tick box: ticked when every setting of the check has a value that passes. Ticking it plans the one change that flips it (since 1.14.0 together with every other tick, by Review and apply). A review of one change opens with that change selected, its side effects shown and the keyboard on Apply, so Enter applies and Esc cancels. After a clean apply there is no summary box and no jump to another tab: the rows are read again where they are, and the status bar says what was written. A box that cannot be clicked is greyed and says why when the pointer is on it: Palisade only reads the check, the session is not elevated, Windows passes the check with its default so there is no off position, or the setting has no documented default to go back to. The details window of 1.4.0 has everything else, on a double-click, Enter, Alt+Enter, the Details button and the right-click menu. A command that takes you somewhere arrives: "Show the flagged items" brings the Running & persistence tab to the front with those items listed, selected and counted in the status bar, and is greyed with the reason when the last scan flagged none; a category, a check shown from another list and the batch of a finished change are selected the same way.

| Tab | What it does |
|---|---|
| Overview | Posture score (curated checks), Microsoft baseline compliance, counts, top findings, results by category, and the profile list: every built-in profile and every profile file, with its check count and how many of its checks the last scan found not passing. Preview changes opens the review; Load profile file takes a .json from anywhere. |
| Security settings | Every check with its Hardened tick box, current value, recommended value, Windows default and whether the current value differs from the default ("Changed from Windows default" filter). Tick or untick the checks to change and review them together, harden or revert the selected checks, or save them as a profile file; per-setting detail with what it does, side effects, how to undo it, risk, ATT&CK technique names and sources. The "Microsoft Security Baseline" category holds the generated checks. |
| Quick hardening | 37 switches, each with its side effects in a column and a tooltip (Defender RTP, SMBv1 off, LLMNR off, NetBIOS off, RDP off, WinRM off, LSA protection, WDigest off, PowerShell 2.0 off, script block logging, HVCI, vulnerable driver blocklist, ...). A switch is the Hardened box of its check, so both lists always agree. It can be unticked when that ends with the check no longer passing: back to the Windows default, or to the off value the four checks with one have (Remote Desktop, LSA protection, memory integrity, the vulnerable driver blocklist). Where Windows passes the check by default (WinRM off, WDigest off, real-time protection, the firewall, UAC and others) the box is greyed and says so; the Windows default can still be written from the row's details. |
| Running & persistence | Processes, services, drivers, scheduled tasks (including ones hidden from Task Scheduler), Run keys and Startup folders, 81 startup and load locations measured against what a default Windows holds there (logon script, Active Setup, policy and legacy run values, Group Policy scripts, crash and verifier debuggers, commands for program file types, known DLLs, credential providers, shell extensions, LSA and security provider lists, Winsock, print and codec providers, signature handlers, Office add-ins, and more), network providers, Store apps with how each was signed, IFEO/SilentProcessExit, Winlogon, AppInit/AppCertDlls, LSA packages, netsh helpers, print monitors/processors, time providers, BootExecute, COM hijacks, WMI subscriptions, listeners, shares, every event log (on or off), the 60 audit policy subcategories with the event ids each writes, non-built-in firewall rules, software, interception root CAs, every configured policy value, unattend files. Each item gets a signature origin, path class, score and reasons. Items with a supported fix go through the same review and journal. |
| Changes | Journal batches and entries with before, after and read-back values; integrity status; Restore (undo), Replay (re-apply, including on another machine), export, and per-batch HTML/CSV change reports. A batch or a single change opens like any other row. |
| Compare with reference | Save this PC as a reference snapshot, or compare it with one: every setting that changed, exists only here, or exists only in the reference. |
| Log | Session log (also written to the `Logs` folder of the data folder: `%ProgramData%\Palisade\Logs`, or `%LOCALAPPDATA%\Palisade\Logs` when Palisade runs without elevation). |

The About button (top right) says what is running and whose it is: under the title, in bold, Copyright © 2026 TRUValue Information Security, and under that, Released under the MIT License, as the About box of the AIP Linux Control Panel says them. The text below starts with the copyright, the license, the website, the contact address and GitHub, then gives the version, which of the two builds, the script file and the SHA-256 it had when Palisade started (with a note when the file on disk has changed since, or is gone), PowerShell and Windows, whether the session is elevated, how many checks, quick toggles and profiles are inside, the data folder, journal, reports and log, the everyday command lines written out for this file, and the notices for what the script carries from others. The text can be selected, and Copy puts it on the clipboard for a bug report; it names no computer and no user apart from what the paths hold. `-About` prints the same facts as one object, creates nothing, and also runs on macOS and Linux. To know a file is the released one, compare its `Sha256` with the hash published with the release.

### Changing settings and items

A setting is changed from its row. In the Security settings, Quick hardening and Top findings lists, tick or untick its Hardened box. The tooltip of the box names the command a tick plans, with the value it writes, for example "Tick it, then Review and apply, to set the recommended value. Writes REG_DWORD 0 (0x0) to HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast. Now: (not set)." A click marks that change and nothing else: the box shows the position it will be set to, framed, and a second click takes the tick away. Tick every setting you want to change, then click Review and apply in the bar at the bottom of the window: one review opens with every ticked change, and nothing is written until Apply there. After the change the rows are read again, and each box shows what was read. Unticking writes the Windows default, or the off value where a check has one, and is offered only when that ends with the check no longer passing; Palisade works this out for every setting of the check when it reads it. A change that lowers protection is confirmed once more after the review, as before, and since 1.9.0 the button Enter presses in that question is No. A check whose settings are all set but whose status says otherwise (a restart is pending) shows as ticked, and its tooltip says so.

Everything else about a row is in its details window: double-click the row, press Enter or Alt+Enter on it, right-click it (or press the Menu key or Shift+F10), or select it and use the "Details and actions" button. A double-click or Enter does this on every row of every list: a setting, a finding, an inventory item, a recorded change, a difference. The window says what the row is, shows its state (for a check: the value now, the recommended value and the Windows default) and lists everything that can be done with it. Each command has a sentence beside it that names what it writes. A command that cannot run now stays in the list with the reason: already at the recommended value, does not apply to this version of Windows, needs administrator rights, another task is running, the last scan flagged nothing to show. Closing the window changes nothing, and Close is its default button, so Enter twice is harmless. Choosing a command closes the window and opens the same review; nothing is written until Apply there.

A change of the ticked boxes, or one made from a row by a command of its details window or menu, is reported in place: when it went through without a problem the window stays where it is and the status bar says what was written, also after the row has been read again. When something failed, did not take effect or was left out, the summary box opens as before and the Changes tab shows the new batch selected. The toolbar buttons with "selected" in their name, profiles and anything started for several rows always end that way.

What a row offers depends on what it is:

| Row | Commands |
|---|---|
| A check Palisade writes (508 of 623) | Set to the recommended value, Set to the Windows default, Switch this protection off (the four checks that have an off value), Check again. A write is offered exactly when it would change something. |
| A check Palisade only reads (90) | Where it is changed: a Windows Settings page, BitLocker in Control Panel, a management console (Services, Local Security Policy, TPM), the list of the items behind an inventory finding, or, for nine checks, a sentence saying who changes it (firmware, Group Policy or MDM, software Palisade does not install, permissions it does not rewrite). |
| A service, task, autostart entry, firewall rule, persistence point | Its actions (disable, remove, reset; a disabled service or task can be enabled again), the check that reports it, its file location, and the Windows console for everything else. |
| A process, or a listener with the process behind it | End process, unless it is one Palisade does not end; then the row says why (Windows cannot run without it, it hosts services, it belongs to Microsoft Defender, Palisade runs under it). Task Manager for everything else. |
| A WMI event subscription | Remove WMI subscription: its consumer, its bindings and the filters nothing else uses. |
| A file share | Stop sharing. The folder and its files stay. |
| An event log | Enable log or Disable log, journaled like any change, and Event Viewer. A classic log (Application, System, Security and the like) has no action: Palisade does not switch it off. |
| A file in a Startup folder | Move to quarantine: the file goes to `%ProgramData%\Palisade\Quarantine` under the name of its SHA-256 and can be put back from the Changes tab. |
| A policy value | The check that writes that value, when Palisade has one; otherwise Registry Editor and the advice to change it at its source. |
| A driver, certificate, installed program | The Windows tool that changes it: Device Manager, the computer certificate store (`certlm.msc`, under Trusted Root Certification Authorities, Certificates), or Installed apps in Settings. Palisade does not disable drivers, delete certificates or run uninstallers; the row says so and opens that tool. |
| A recorded change, or a batch | Restore the value from before it, apply it again, open its report. |
| A difference from a reference | The check that writes the setting, when Palisade has one. |

The context menu holds the same commands, without the ones that cannot run now. Its first entry, in bold, is what a double-click does: "Details and actions", for every row. When several rows are selected and one of them is right-clicked, the menu offers what the toolbar buttons do for the selection. The toolbar buttons with "selected" in their name still act on every selected row.

A command belongs to one of five kinds, and its sentence says which: written by Palisade after a review, journaled and restorable; done by Palisade after a review but not undoable (removing an app package, ending a process, removing a WMI subscription, stopping a share), in which case it also says how to get the thing back; done in Windows, which Palisade opens; read-only; or not possible from this PC, with the reason.

The full list of checks, with risk, recommendation, Windows default, impact, what each check does, its side effects and their sources, ATT&CK techniques (validated against Enterprise ATT&CK v20.1) and sources, is in `docs/Palisade-RiskCatalog.md` / `.csv`. Coverage against Microsoft, CIS and DISA lists is in `docs/COVERAGE.md`; the review findings of every release since 1.1 are in `docs/REVIEW.md`, and the sources behind the rules of 1.5.0, 1.6.0 and 1.10.0 in `docs/RESEARCH-1.5.md`, `docs/RESEARCH-1.6.md` and `docs/RESEARCH-1.10.md`. `docs/screens/` has the pictures under [Screenshots](#screenshots), taken from the real window of 1.14.0.

### Text Palisade did not write

Names, paths and command lines come from the system; change files and snapshots come from other people. Palisade treats all of it as data:

- Characters that cannot be seen, that break a line or that change the reading direction are written out, as in `invoice<U+202E>fdp.exe`, in the window, in reports and on the command line: control characters, line and paragraph separators, the direction embeddings, overrides and isolates (U+202A to U+202E, U+2066 to U+2069), and invisible characters that no script needs in a name (zero-width space, word joiner, invisible operators, the byte order mark, the blank Hangul fillers U+3164 and U+FFA0). The setting is still found and changed under its real name, and a key copied from a list in that form is accepted by `-InventoryAction`, `-Include` and `-Exclude` as long as it names one setting only. A name, path or command that holds direction controls adds 35 to an item's score (ATT&CK T1036.002). Left as they are, because ordinary text in some scripts needs them: the joiners U+200C and U+200D, the direction marks U+200E, U+200F and U+061C, the soft hyphen and variation selectors. Those, tag characters and look-alike letters from other alphabets can still make two names read the same; the signer and the full path tell them apart.
- In CSV files, a cell that a spreadsheet would run as a formula (it starts with `=`, `+`, `-`, `@`, a tab or a line break, also after leading spaces, or with a full-width form of the four signs) gets an apostrophe in front; plain numbers are left alone. OWASP's guidance is that no CSV escaping works in every spreadsheet, and that Excel can make an escaped formula live again when a file is saved and opened once more, so give programs the JSON reports.
- A policy value whose name says password, secret, token, API or private key, credential or connection string is reported as set, never with its value, in the inventory and in snapshots; a password in an unattend file is reported as found, never shown. Numeric switches such as `LocalAccountTokenFilterPolicy` are shown as they are.
- Command lines are read up to 32,767 characters (Windows does not start longer ones) and every pattern has a 500 ms limit. A command line that is longer, or on which the rules ran out of time, is flagged instead of passing as clean.
- A journal or change file above 256 MB, a snapshot above 64 MB and an unattend file above 4 MB are refused or reported as unread, not loaded.

## Profiles

A profile is a JSON file that picks checks from the catalog and the mode to apply each one in. It can only name checks Palisade already has, so a profile file cannot make Palisade write anything the catalog does not describe, and applying one goes through the same review, verification and journal as any other change. Nothing changes until the review is approved (in the window) or `-Apply` is given and confirmed (on the command line).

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
| Essential | Essential | 99 | Low-impact hardening for almost any PC. |
| Strict | Strict | 151 | Adds settings that can affect legacy apps, remote management, older devices or Office macros. |
| Microsoft Security Baseline | Baseline | 382 | Microsoft's baseline for managed enterprise devices; shows a caution first. |
| Home PC | Essential + 7 | 106 | Adds low-impact protection against malicious attachments, scripts and USB drives. |
| Gaming PC | Essential + 4, minus 1 | 102 | Leaves the vulnerable driver blocklist alone, because some anti-cheat, overclocking and fan-control drivers are on it. |
| Developer workstation | Strict minus 13 | 138 | Leaves out what gets in the way of building and running your own code. |
| Small office | Strict minus 12 | 139 | Leaves out what most often breaks remote support, file sharing, macros and old NAS boxes or printers. |
| Travel laptop | Essential + 8 | 107 | Shields up on public networks, no network switching at the sign-in screen, SMB signing, no NetBIOS, mDNS or WebDAV. |
| High security | Strict + 4 | 155 | Adds SMB without NTLM, no saved network passwords, shields up on public networks and VBScript removed; shows a caution first. |

The shipped profiles are built into the script and also copied to `dist/profiles/` as editable examples. Palisade lists every `*.json` file in the `profiles` folder next to the script and in `%ProgramData%\Palisade\Profiles` (where "Save as profile" puts new ones); a file identical to a built-in profile is listed once. Invalid files are listed with their errors. `-Profile` accepts a profile id (the file name), its name, or the path of any .json file. It looks for the id first and the name only when no profile has that id, so an id wins over a name. An id that two profiles share, or a name that two share when no profile has it as id (a changed copy of `strict.json` next to the script and the built-in Strict, say), is an error that lists both sources, so a file never stands in for a built-in profile without you choosing it; give the path to pick one.

## Command line

Everything the window does has a command-line form, and `tools/pslint.py` fails the build if a button, or a command that a row can offer, is added without one or without being listed as a window-only convenience. Changes always print the same preview the review window shows (ticked state, location, before and after, notes, side effects) and are only made with `-Apply`, which needs an elevated PowerShell and asks for confirmation; `-Confirm:$false` skips the prompt and `-WhatIf` reports what would happen.

| In the window | On the command line |
|---|---|
| Scan, Export report, Re-check selected | `-NoGui` (alias `-Scan`) `[-OutputPath dir] [-SkipInventory] [-Check ids] [-ReportFormat formats] [-ReportSection parts]` |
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

`-Include` and `-Exclude` work from the general to the specific, in four steps: `-Exclude *` unticks everything, `-Include *` ticks what Select all ticks, names in `-Include` tick their rows, and names in `-Exclude` untick theirs. A named exclude therefore always wins, and `-Exclude * -Include A,B` selects exactly A and B. A name is a check id or a plan key. Naming a row ticks it as a tick in the review would, including the rows that start unticked for safety (lockout risk, a change file that lowers protection, already configured, unreadable); the confirmation then says how many flagged rows are ticked. `-Include *` leaves those rows alone. Items the plan ruled out cannot be ticked from either place, and the apply step refuses them too: the preview marks them `[-]` (a value redacted in the journal, something Palisade cannot write back, or a journal entry that failed the allowlist or integrity check without `-AllowUntrusted`). With `-AllowUntrusted` such entries can be ticked but still start unticked, so they are only applied when named.

`-Restore` and `-Replay` of this computer's own journal start with every row ticked that can be applied, so `-Restore -Batch last -Apply` undoes the last batch. Undoing hardening lowers protection by design: those rows carry `LOWERS PROTECTION` in their note, the preview warns about them, and the confirmation counts them. The same entries read from a change file (`-JournalPath`), from another computer, or from a line that failed the integrity check start unticked, because there the file decides what "before" was; name them in `-Include` to apply them.

`-ToggleOff` plans the off value of a toggle where it has one and the Windows default otherwise, also where the check keeps passing with that default (WinRM off sets the service back to Manual start, for example). The window offers a box to untick only where the check would stop passing, and the Windows default as a command of the row's details otherwise, so the two differ on purpose.

`-Batch` takes batch or entry ids (8 or more characters of one is enough; a prefix that fits more than one batch or entry is refused), `last` (the default; `-ExportJournal` takes `all`) or `all`. `-InventoryAction` keys are the stable target keys `-ListInventory` prints, such as `Service|FOOSVC=Stop and disable service`; the action can be left out when an item has only one. `-OutputPath` with a change saves the plan as CSV. List modes write objects, so `-ListProfiles | Format-Table` and `-Journal | Export-Csv` work.

Exit codes: 0 done (including a preview, or nothing to apply), 1 usage or input error, 2 a change failed, did not take effect, was skipped or could not be written to the journal, 3 `-Apply` without administrator rights (also when nothing would change, because some settings cannot even be read without them). `-Apply -WhatIf` only says what would be applied and ends with 0, elevated or not. Every command-line mode ends with one of these, so `$LASTEXITCODE` is reliable after `& .\Palisade.ps1`; the window sets no exit code.

```powershell
# Preview turning off clipboard sync, then apply it without a prompt (elevated)
.\Palisade.ps1 -Toggle 'Clipboard sync across devices off'
.\Palisade.ps1 -Toggle 'Clipboard sync across devices off' -Apply -Confirm:$false

# Put back what the most recent batch changed
.\Palisade.ps1 -Restore -Batch last -Apply

# Switch the DNS client log on (the key is one -ListInventory prints), and put it back
.\Palisade.ps1 -InventoryAction 'EventLog|MICROSOFT-WINDOWS-DNS-CLIENT/OPERATIONAL|ENABLED=Enable log' -Apply -Confirm:$false
.\Palisade.ps1 -Restore -Batch last -Apply

# Preview replaying a change file exported on another PC (see "Trust model for journal files")
.\Palisade.ps1 -Replay -JournalPath .\Palisade-changes-PC1.jsonl -Batch all

# Save three checks as a profile and use it on another PC
.\Palisade.ps1 -SaveProfile .\laptops.json -Check FW-PUBLICSHIELD,ACCT-NETSELECTUI,DATA-CLIPSYNC -ProfileName 'Laptops'
.\Palisade.ps1 -Profile .\laptops.json -Apply
```

### Reports

A scan writes its report as HTML, CSV and JSON. Since 1.13.0 `-ReportFormat` picks others, one or more of `Html`, `Markdown`, `Text`, `Csv` and `Json`: Markdown for a wiki or a pull request, Text for an e-mail or a ticket. CSV writes the checks, the inventory and the audit policy to files of their own, whose names end in inventory.csv and auditpolicy.csv. Every format holds the same parts: the computer and when it was scanned, the score and the counts, the findings to act on, every check by category, the inventory items flagged Medium or higher, and the audit policy with the events each subcategory writes. The full report also lists what is not default Windows.

`-ReportSection` writes a report of some parts only, and the scan then reads only what those parts need. A part is a check category by its id or its name (`CRED`, `FW`, `'Credential Protection'`), a part of the inventory (`Processes`, `Services`, `Drivers`, `Tasks`, `Autoruns`, `Persistence`, `Policies`, `Network`, `Software`, `StoreApps`, `EventLogs`, `AuditPolicy`), `Checks` for every category, `Inventory` for every part of it, or `All`, the full report and the default. A part of the inventory is listed item by item. A check that reads the inventory brings the parts it reads into the scan (the persistence checks need `Persistence`, for example), so it is judged on everything it reads. The score and the counts are those of the checks in the report, and the report says which parts it holds. On the Windows 10 test PC, elevated, the audit report below took 4 seconds and the full scan 56. In the window, Export report asks for the same choices: the formats, the full report or the parts, and whether to open the report when it is written.

```powershell
# An audit report: the credential and account checks and the audit policy, as HTML and Markdown
.\Palisade.ps1 -NoGui -ReportSection CRED,ACCT,AuditPolicy -ReportFormat Html,Markdown -OutputPath C:\Reports

# Everything, as plain text
.\Palisade.ps1 -NoGui -ReportFormat Text
```

## Seeing what is not default

Microsoft does not publish one list of Windows defaults, so Palisade answers "what is not default here?" in three layers:

1. **Documented defaults.** Every curated check carries the Windows default from Microsoft documentation, and the Security settings tab compares the effective current value with it ("Vs default"). Generated baseline checks show the default from the baseline transcription, for reference only: they pass only when the value is set.
2. **Policy values.** `HKLM\SOFTWARE\Policies` and `HKCU\SOFTWARE\Policies` are essentially empty on a stock install, so the inventory lists every value configured there as "not default Windows", and flags the ones that weaken security.
3. **Reference snapshot (exact).** Install the same Windows build and edition in a clean VM, run `-Snapshot` (or "Save this PC as a reference") elevated, then compare any machine with it. The snapshot holds catalog settings, every value under the Policies keys (including `...\CurrentVersion\Policies`), service start types, audit and security policy (including user rights), Defender preferences, firewall profiles and rules, optional features and scheduled tasks. Since 1.10.0 it also holds two startup areas: StartupKey, the raw content of every startup and load location Palisade knows (the 81 rows and 15 more places that code of its own reads, such as the Run keys, Winlogon, IFEO and the LSA packages), and StartupItem, the command or file and the signer behind every service, driver, scheduled task, WMI subscription and Startup folder file. Paths into the profile of the signed-in user are written with `%USERPROFILE%`, and the instance suffix of a per-user service is left out, so two PCs compare equal where they are equal. A reference saved by an older version has neither area: both are then named under "NOT COMPARED". Since 1.11.0 it also holds EventLog, whether each event log is on, with the same rule for a reference that lacks it. Service running state and other volatile values are left out; per-user values are those of the account running Palisade. An area that could not be read (optional features without elevation, a Defender or firewall query that failed) is recorded in the snapshot as unread, and a comparison leaves out every area that either side could not read and names it under "NOT COMPARED", so a missing area never looks like a difference or like agreement.

## How a change works

1. **Plan.** Palisade reads the current state of every setting it would touch and builds a list of changes (only settings that are not already compliant; a setting shared by two checks is planned once).
2. **Review.** A dialog shows each change: setting, before, after, impact, restart needed, whether it can be undone, notes. Three kinds of change start unticked, are skipped by "Select all", and need a second confirmation: changes that could cut off the person running Palisade (disabling Remote Desktop from an RDP session, stopping WinRM from a remoting session, disabling the account you are signed in with), entries from a change file that would lower protection (or would change what an existing autostart entry runs), and Microsoft baseline changes that would replace a value someone already configured (it may be stricter than the baseline, for example from CIS or a STIG). A restore or replay of an intact entry of this computer's own journal is different: its rows that lower protection start ticked, say so in their note, and applying them asks once more; a lockout risk starts unticked there too.
3. **Apply and verify.** Palisade first checks that the journal can be written, then re-reads each setting, applies it and reads it back. Results are `Applied`, `NotEffective` (written but did not stick: typically Tamper Protection, Intune/GPO, or a service that would not stop), `Failed`, `NoChange` (already in the requested state) or `Skipped` (ruled out by the plan, or below). If a setting changed between the review and the apply step, the journal records what was there when the change was made and the result says so; if the change would now lower protection although the review did not warn about it, it is skipped and has to be planned again. A firewall profile setting is written to the local store; when Group Policy keeps another value in force, the result is `NotEffective`, also when the local value was already the requested one. If a journal write fails, the batch stops so that no change goes unrecorded.
4. **Journal.** Every change that was written or tried is appended to `%ProgramData%\Palisade\changes.jsonl`; `NoChange` and `Skipped` rows write nothing, so they are in the log and the results, not the journal. Each batch also gets `Reports\changes-<time>-<batch>.html`, `.csv` and a self-contained `.jsonl` slice.
5. **Restore or replay.** On the Changes tab select a batch or entries. Restore returns each setting to the BEFORE value of the earliest selected entry for it; Replay applies the AFTER value of the latest. Both build a normal review plan first.

### Journal format

```
{"hash":"<64 hex>","prev":"<64 hex>","entry":{...}}
hash = SHA-256(prev + entry)   # entry = the exact JSON text after "entry": ; the first prev is 64 zeros
```

Entry fields: `v, id, batch, session, time (UTC), computer, user, tool, os, action, source, checkId, title, kind, key, location, target, before, after, verified, beforeText, afterText, verifiedText, result, changed, message, reboot, reversible, sensitive, trusted, restoredFrom`.

### Trust model for journal files

- `%ProgramData%\Palisade` is created with an admin-only ACL (SYSTEM and Administrators, inheritance off). An existing folder or journal not owned by Administrators/SYSTEM is moved aside, not trusted.
- The hash chain makes edits, insertions and deletions inside the file evident; entries from the first bad line onward are marked untrusted. It is tamper-evidence, not a signature: anyone with admin rights can rebuild a valid chain, and truncating the tail is not detectable.
- Restore and replay only write targets that are (a) catalog settings (the catalog definition is used, so an edited file cannot clear `readonly` or `sensitive`), (b) per-interface NetBIOS values, (c) known persistence locations, (d) start-type/enabled changes to services, tasks and firewall rules that already exist, (e) switching an event log that exists on or off, or (f) the setting of an audit policy subcategory Palisade knows. Anything else, and anything from an untrusted line, is blocked unless you tick the advanced override (`-AllowUntrusted`); even then those entries start unticked, you tick them one by one, and the window asks again before applying. The apply step enforces this itself, whatever ticked an item.
- An append opens the journal as its only writer, reads the last line and writes the new one through the same handle, and flushes it to disk; the open handle is the lock (before 1.3.2 it was a named mutex, which any user of the computer could take and hold). Readers do not block an append, and a line that is not a journal entry is reported in the log, not skipped silently.
- An exported change file gets a fresh chain, so an entry that was untrusted when exported carries a marker inside its hashed text and is never trusted again, through any number of exports.
- A process, a WMI subscription and a share are changed from the list, where Palisade has just read them. From a journal entry or a change file a process is never ended or started, and a subscription or a share is never created, with or without the override: that would be Palisade starting a program, registering a code trigger or opening a network share on the word of a file. Replaying the removal of a subscription or a share is blocked like any target outside the list above: it takes the override and a tick of its own. The journal entry keeps the command line, the full definition of the subscription, and the folder and permissions of the share, so each can be put back by hand.
- A file moved out of a Startup folder goes back only from an intact entry of this computer's own journal, only into a folder that is a Startup folder now, only when its place is free, and only when the content in quarantine still has the SHA-256 the entry recorded.
- Not reversible from the journal: ending a process, removing a WMI subscription, stopping a share, removing Quick Assist, values marked sensitive (stored as `<redacted>`), features removed with their payload, and settings whose earlier state was "not set" for kinds that cannot be unset (Defender preferences, SMB, security policy, audit, event log size, firewall profile).

## Inventory heuristics

Three kinds of finding do not come from a score. They are tables in `tools/rules_src.py`; `docs/RESEARCH-1.5.md` and `docs/RESEARCH-1.10.md` give the source of every row:

- Startup and load locations (`PERS-ASEP`, `PERS-WINLOGON`): 81 rows that follow the autostart categories of Sysinternals Autoruns, each with one of three expectations. A location a default Windows leaves empty: anything there is flagged. A location with one fixed value (the Safe Mode shell, the page file helper, the command for program files): anything else is flagged. A location with a set of entries that ship with Windows (known DLLs, credential providers, shell extensions, LSA extensions, Winsock, codecs, signature handlers): entries that are Windows components are not listed, and the rest is listed, flagged when the file is not validly signed, at a lower severity when a signed product is a review item. Wherever a signature is accepted, the score must be below 15 and a script host must load a file that passes the same test. A value Palisade can undo gets Remove value or Reset to the default folder; a registration that is more than one value says how it is removed. `docs/RESEARCH-1.10.md` lists every row with its default and where that default comes from.
- Software past its end of support (`UPD-EOLSOFT`): 15 products with the day their updates ended (.NET by version, Office by year, Flash Player, Silverlight, QuickTime, Python 2, retired Store apps). More than a year ago is Medium, more recent Low.
- Store packages (`EXEC-STOREAPPS`): registered in developer mode or unsigned is Medium, sideloaded by a publisher other than Microsoft is Low. "Remove app" removes a package for every user and cannot be undone from the journal.

What Palisade refuses to end is a table too (`PROC_PROTECTED`): the processes Microsoft lists as critical, the credential store, service hosts, the desktop window manager and Microsoft Defender, each only in the folder Windows keeps it in. A program with one of those names anywhere else is a look-alike and can be ended. `docs/RESEARCH-1.6.md` has the sources.

Each executable-backed item is scored from rules in `tools/rules_src.py` (embedded in the script):

- Signature origin: `Windows`, `Microsoft`, `ThirdParty`, `ThirdParty-WHQL`, `Unsigned` (+25), `Invalid` (+50), `Missing` (+10), `Unknown` (+10). Signatures are checked in parallel and cached per file version (path, size, last-write time). A file of an app package (under `WindowsApps`) needs no signature of its own, as the package signature covers it: since 1.16.0 such a file takes the origin of its package (`System` is Windows, `Store` from Microsoft is Microsoft, other signed packages are third party), so WidgetService.exe on Windows 11 is no longer unsigned.
- Path class: Recycle Bin (+40), user Temp (+30), user-writable Windows folders (+30), `Users\Public` (+25), Downloads (+25), profile (+20), AppData (+15), network path (+20), drive root (+20), ProgramData (+10).
- 24 command-line rules after normalising Unicode dashes, carets and empty quotes; LOLBin payload resolution; persistence context; Office-spawned shells; deleted running images; writable service/task binaries and folders; unquoted service paths with writable parents; 42 remote-access and tunnel tools.
- Text that could not be judged is never taken for clean: a command line longer than 32,767 characters (+25), one on which a rule ran into its time limit (+35), one read only in part because the scan had used its time budget (+25), a payload that could not be worked out (+35), and names, paths or commands with text-direction controls (+35).
- A service is rated by the DLL it loads only when its program is the real service host (`svchost.exe` directly in System32 or SysWOW64). A program of that name anywhere else is rated itself, with +40 for the name.
- Names are compared character for character wherever "is on the list of stock names" lowers a rating. PowerShell's own `-eq` and `-contains` skip characters such as a soft hyphen, so `msv1_0` with one inside would have counted as the stock LSA package.
- Severity: 60+ High, 35+ Medium, 15+ Low; some findings set a minimum severity.
- Since 1.13.0 the services of programs in the registry are compared with the list of the service manager. One it does not list is High under PERS-SERVICES: its security descriptor may deny reading it, or it was written into the registry to start at the next restart. Per-user service templates are left out, as Windows lists the copy of each signed-in user under a name of its own. Since 1.16.0 `sc.exe query` tells the two apart: a service the service manager knows but hides from this account (exit code 5), run by the service host from a DLL that is part of Windows and scoring nothing else, is listed as Info without a finding (`zthelper` on Windows 11 24H2, seen without elevation); one it does not know at all (1060) stays High.
- Every WMI read and call has a time limit of 60 s (600 s to create a restore point), and the parallel signature check waits 120 s at most for one part of the inventory; a file not verified by then is shown as not verified (`Unknown`) and tried again by the next scan. A read that failed is read once per scan, so the checks that need it fail at once with its reason.
- A part of the inventory that could not be collected (a failed query, an unreadable answer file) makes the checks that depend on it report an error, not a pass. Since 1.24.1 a policy key that could not be read does that only where a rule of `PERS-POLICY` looks, at the key, above it or below it. A key elsewhere, such as the Defender for Endpoint key that administrators may not read on the Windows 11 test PC, is named in the check's detail, and the check answers. A key read for one check, such as a key of Image File Execution Options for `PERS-IFEO`, leaves only the checks it was read for unanswered. Without elevation on the same PC, `DefenderAgentScan.exe` there used to end the Persistence part, and 13 checks said Error. Since 1.24.2 the same holds for the places of the Hiding part, the DLL of a hosted service and the search for hidden tasks. Without elevation, `PERS-TASKS` and `RA-RMM` answer about what a standard user can see, so a key such a user may not read is named in that answer instead. The registry walk of `PERS-REGHIDE` says the keys it could not open: without elevation it reports an error, as elevation reads them; elevated it names the few that administrators may not open. "Re-check selected" collects again exactly the parts the selected checks need.

## Build and test

To build and test you need, besides the above: Python 3.11 or later (tree-sitter 0.27 needs it) with the two packages below, and Pester 5.5 or a later 5.x. The suites run under Windows PowerShell 5.1 and PowerShell 7, and on macOS and Linux under PowerShell 7. Ways to get them:

- Python: `winget install --id Python.Python.3.12 -e`, the installer from python.org, or the Microsoft Store. The Store's Python has no `py` launcher: use `python -m venv .venv` where the commands below say `py -3 -m venv .venv`.
- PowerShell 7: `winget install --id Microsoft.PowerShell -e`, the MSI from the PowerShell releases on GitHub, or the Microsoft Store.
- Pester without a connection to the PowerShell Gallery: on a PC that has one, `Save-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999 -Path .\modules`, then copy the `Pester` folder into a folder of `$env:PSModulePath` on the other PC.

`tools/catalog_src.py` and `tools/rules_src.py` generate the data (the Microsoft baseline pack comes from `tools/msb_win11_25h2.json`, imported with `tools/import_msb.py`), `tools/effects_src.py` holds what every check does and its side effects; the catalog build fails if a check has no note, a generic one, or a verified one without a source. `tools/build.py` assembles `src/*.ps1` into `dist/Palisade.Source.ps1` (ASCII, CRLF, no BOM), derives `dist/Palisade.ps1` from it with `tools/compact.py` (comments and blank lines removed, found with the tree-sitter PowerShell parser so a `#` in a string or here-string is never touched), proves the two have identical syntax trees apart from comments, and runs `tools/pslint.py` on both (20 static rules, no PowerShell needed, including that every button, background job and UI message is wired end to end, that every list whose rows open is wired for the double-click, Enter, Alt+Enter and the context menu, that every list of settings has the Hardened box with its click handled and its reason shown when it is greyed, that every command a row can offer has code behind it in the window (so no click falls through in silence) and a command-line form or a place in the window-only list, that a double-click and the bold entry of the context menu take their command from the same function, that a question asked with a warning has No as its default button, that every icon glyph exists in both Windows icon fonts, that every control has a tooltip and the check and plan grids show side effects, that every function in the source build has comment-based help, that the production build keeps no other comments, that every button and option of the window has a command-line form, that every inventory check is fed by the collector that tags it, and that CSV is written in one place only). `tools/routes_src.py` says where each check that Palisade only reads is changed, and the catalog build fails when such a check has no route. `tools/profiles_src.py` validates the shipped profiles against the catalog with the same rules the script uses and embeds them. `tools/psbugs.py` reads every function's syntax tree for 25 PowerShell bug patterns (continue inside ForEach-Object, .Count on a value that may be a single object, $null on the right of a comparison, a collection changed while enumerated, output leaking from a function that returns a value, an array returned with a leading comma and then wrapped in `@( )`, a text search that compares by the rules of a language instead of character by character, a hashtable literal whose keys Windows PowerShell 5.1 compares that way, rows written as arrays that PowerShell flattens, a variable assigned in another letter case than a parameter of the same name, which overwrites the parameter, and others); each rule is proven on a seeded defect and its clean twin in `tests/psbugs_seeds.ps1`, and the build fails on any finding. `tests/cli_harness.py` ports the command-line and plan logic to Python and checks it over every combination: 4,718,592 parameter sets, 40,960 dispatch states (Windows or not, elevated or not, -Apply, -WhatIf, confirmation, failures), every way of ticking a plan from the command line and the window, journal selection, inventory keys, the journal tail read and 20,059 fuzzed profiles against an independent oracle. Ports of 1.3.0 as shipped must still fail it (so the 1.3.1 fixes stay fixed) and 33 seeded mutants must each be caught. It writes `tests/cli_corpus.json`, which `tests/Cli.Tests.ps1` replays against the real PowerShell functions, so the first Pester run shows any difference between the model and the code. `tests/seq_harness.py` does the same for operations in sequence: it ports plan, apply, restore and replay, runs every sequence of three operations out of 22 kinds (harden, default, restore, replay, restore everything, and a setting changed by someone else between review and apply) from two start states, 11,414 sequences against 11 invariants (235,934 at `--depth 4`), requires four deliberately wrong ports and the 1.3.1 restore default to fail, and writes `tests/seq_corpus.json` for `tests/Sequences.Tests.ps1`. `tests/text_harness.py` covers text Palisade did not write: hidden characters, CSV cells, secret names, keys typed the way lists show them, the text-direction rule, and the running time of all 179 patterns on long input with a failing tail; the character lists and patterns are read from `src/`, 11 wrong variants must be caught, and `tests/text_corpus.json` goes to `tests/Text.Tests.ps1`. `tests/item_harness.py` covers what a row offers when it is opened: it ports the command functions of `src/77_commands.ps1`, builds the row of every check on 12 Windows variants in every state it can simulate (61,608 rows), and holds 13 rules, among them that a write is offered exactly when the ported planner would plan a change, that every row can be changed or says who changes it, that every route is one of the forms the window opens, that the command behind a Hardened box ends with the box in the other position when the ported planner and a model of Windows carry it out (and that a box is offered wherever exactly one command would do that), and that "Show the flagged items" is offered exactly when the scan flagged items; 14 wrong variants must be caught, and `tests/item_corpus.json` goes to `tests/Items.Tests.ps1`. The build also parses every test file, since a typo in a Pester file would hide its whole suite, checks that every function a test names still exists, and checks that it is defined above the engine boundary, because the suites load the script with `-EngineOnly` and a function below that line does not exist for them. `tests/Measure-Palisade.ps1` times the engine on a real machine and changes nothing (see Validation status). `tests/combo_harness.py` checks 16 invariants for every check and target across 672 OS variants, including a harden, restore and replay round trip from the stock state, that every shipped profile resolves and plans changes, that every value written has the type its setter passes on, and the firewall profile settings against the documented types of `Set-NetFirewallProfile` with the local store both taking and refusing `NotConfigured`. `tests/test_rules.py` runs the heuristics corpus plus obfuscated variants of every command line (`tests/make_variants.py` regenerates them). `tests/Palisade.Tests.ps1`, `tests/Combinations.Tests.ps1`, `tests/Cli.Tests.ps1`, `tests/Sequences.Tests.ps1`, `tests/Text.Tests.ps1` and `tests/Items.Tests.ps1` (Pester 5; 230 test blocks, many of them run once per check or per corpus case) run the real PowerShell code: the second one takes every check and toggle through plan, apply, verify, journal, restore and replay against an in-memory provider, so it changes nothing and runs on any OS. The first one also covers every combination of command-line parameters (including 2,048 combinations of the mode-selecting ones), profile loading, validation, saving and planning, plan ticking from the command line, journal and inventory selection, journal tampering, the engine caches, the side-effect text in results, plans and exports, the equivalence of the two builds with PowerShell's own tokenizer, the choice of theme, the theme table and the windows as assembled for each theme, and, on Windows, building the four windows in WPF in each of the four themes with a tooltip on every control, a brush for every colour name, and a switch between Light and Graphite on an open window. `tests/Items.Tests.ps1` also builds, on Windows and without showing them, the main window with its wiring, the details window for a row of every outcome, the context menu, and the About window. `tests/asep_harness.py` ports the collectors of the startup locations, network providers and hidden tasks over a fake registry and runs 240 cases whose verdicts were labelled by hand before the port ran (positives of the kind the cited reports describe, what a stock Windows and ordinary software leave there, the same written in other ways, and three known misses kept on record); every one of the 81 rows has a case that flags it; 20 deliberately wrong rules must each fail a case, and `tests/Watched.Tests.ps1` replays the cases against the real collectors with the registry and the signatures mocked, comparing every item and its score. `tests/soft_harness.py` does the same for software past its end of support and for Store packages (61 labelled cases, judged by a fixed day) and checks the shape of the Windows release table; `tests/Software.Tests.ps1` replays it, runs the support check for 15 build and edition pairs with the clock fixed, and checks 16 pairs of check and Windows build for the first-build conditions. `tests/test_rules.py` (the mirror of the scoring rules those two build on) now runs inside the build. `tests/action_harness.py` ports the rules of the four actions that take something away (which process is ended and which is refused, whether a process id still belongs to the listed process, what the removal of a WMI subscription takes with it, which share is removed, which Startup file is moved) and the test for the real service host: 192 cases labelled by hand, every protected program name tried in up to 14 spellings of its folder and in 11 other folders, 400 generated WMI repositories, 6,000 mutated Startup paths checked against Python's `ntpath`, and 17 deliberately wrong rules that must each be caught; it also reads the PowerShell source and fails when a cmdlet that changes something is given a name, a filter or a query. `tests/Actions.Tests.ps1` replays its corpus against the real functions, with the process table, the share list and the WMI repository replaced and real files in a temporary folder.

Six more tools check what otherwise only shows when a line runs on Windows, and each proves its rules on seeded defects with clean twins before it reads the source. `tools/xamlcheck.py` checks the XAML of the five windows against the public API of WPF (`tools/wpf_api.json`, read from Microsoft's reference source with `tools/import_wpf_api.py`): every element, property, attached property, enum value, literal, setter, trigger, markup extension, resource key and name, and what `XamlReader.Load` refuses. It checks each window twice, as Palisade assembles it: with its own control templates and title bar frame, and with the stock styles. In a control template it also checks that the named parts the control looks for are there and of the right type (a scroll bar without its track draws and cannot be dragged), that a binding to the control and the `ContentSource` of a presenter name a property the control has, and that every colour taken by name is a name of the theme table. Since 1.14.0 it also holds the five windows to one look (rule X14): every margin and padding is a step of the spacing scale (0, 2, 4, 6, 8, 12, 16), each window has one implicit button style with the same padding and minimum width and no button sets those itself, every icon style is the same, and the content of every tab and dialog sits 12 pixels in. `tools/themecheck.py` holds that table to four rules: its shape, that every system colour named for contrast themes exists, the WCAG 2.2 contrast of 54 pairs of names in Light and Graphite (4.5 to 1 for text, 3 to 1 for large text, icons and outlines, no rounding), and that every name used is in the table and every name in the table is used. `tools/netcheck.py` checks every .NET type, constructor, static member, and member of a value whose type is known, against .NET Standard 2.0 and the Windows-only packages (`tools/net_api.json`, `tools/import_net_api.py`). `tools/cmdletcheck.py` checks every cmdlet and every parameter passed by name against the Windows PowerShell 5.1 reference (`tools/cmdlets_51.json`, `tools/import_cmdlets.py`) and a list of the 33 cmdlets of Windows modules that Palisade calls. `tools/bindcheck.py` checks what WPF never reports: that every `{Binding ...}` path of a list's columns and row style is a property of the rows the code puts in that list. `tools/doccheck.py` checks the documents against the script and the catalog: every parameter has help and is named in "Command line", every command line in the help, the About window and this file uses parameters that exist, the stated counts are the catalog's, the version is one, and the layout below names every file. The tables hold names only; `docs/THIRD-PARTY-NOTICES.md` says where each came from.

macOS (zsh/bash):
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install tree-sitter==0.27.0 tree-sitter-language-pack==1.29.0
python3 tools/build.py && python3 tests/combo_harness.py && python3 tools/export_catalog.py
pwsh -NoProfile -Command 'Install-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999 -Scope CurrentUser -Force; Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999; Invoke-Pester -Path ./tests -Output Detailed'
```

Windows (PowerShell 7):
```powershell
py -3 -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install tree-sitter==0.27.0 tree-sitter-language-pack==1.29.0
python tools\build.py; if ($LASTEXITCODE -eq 0) { python tests\combo_harness.py; python tools\export_catalog.py }
Install-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999 -Scope CurrentUser -Force -SkipPublisherCheck
Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999
Invoke-Pester -Path .\tests -Output Detailed
```

Linux (bash):
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install tree-sitter==0.27.0 tree-sitter-language-pack==1.29.0
python3 tools/build.py && python3 tests/combo_harness.py && python3 tools/export_catalog.py
pwsh -NoProfile -Command 'Install-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999 -Scope CurrentUser -Force; Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999; Invoke-Pester -Path ./tests -Output Detailed'
```

Linux (fish):
```fish
python3 -m venv .venv; and source .venv/bin/activate.fish
pip install tree-sitter==0.27.0 tree-sitter-language-pack==1.29.0
python3 tools/build.py; and python3 tests/combo_harness.py; and python3 tools/export_catalog.py
pwsh -NoProfile -Command 'Install-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999 -Scope CurrentUser -Force; Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999; Invoke-Pester -Path ./tests -Output Detailed'
```

`tests/Actions.Tests.ps1` has one group tagged `Live` that starts a `ping.exe` and ends it through Palisade's own function, which is the only way to see the handle, the start time and the end of a process work together; `-ExcludeTag Live` leaves it out. Nothing else in the suites ends, unshares or unregisters anything on the PC.

The suites are written for Pester 5. Pester 6 (on the PowerShell Gallery since July 2026) changes mocking and discovery, so the commands pin 5.x and the test files refuse to run under another major version. On Windows PowerShell 5.1 the inbox Pester is 3.4, hence the install step.

### Testing on another Windows 10 release

`tools/make_vmkit.py` builds a kit to copy into a VM; it needs no network there. Run in the VM, as an administrator, `vm_test.ps1` of the kit; copy back the ZIP it names and read it here.

```powershell
python tools/make_vmkit.py --out D:\palisade-vmkit --pwsh .\PowerShell-7.4.22-win-x64.zip .\PowerShell-7.6.11-win-x64.zip
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\palisade-vmkit\vm_test.ps1 -BitsJob
python tools/compare_vm.py .\palisade-vmtest-WIN1607-14393-20261213-101500.zip --reference .\a-scan-of-this-pc
```

The scans only read. `-BitsJob` makes one suspended BITS job for the probes and removes it; `-Pester` also runs the suites (about 40 minutes in Windows PowerShell 5.1).

## Validation status

- Done in the build environment: catalog validation (IDs, every ATT&CK ID active in Enterprise ATT&CK v20.1, hives, GUIDs, comparison types, source tags, and that every first-build condition names a baseline setting); 421 heuristic assertions (136 corpus cases and 285 obfuscated variants); side-effect notes for all 623 checks (292 verified against the Microsoft pages they cite, 70 pages in all, 330 inferred); the nine shipped profiles validated and resolved; static analysis of both builds with 0 findings (21 lint rules, 50 buttons, 10 background jobs and 14 message types wired, 7 lists with a default action per row, 3 lists of settings with the Hardened box, 12 row commands each with code behind it, 63 window controls and 13 row commands mapped to command-line parameters or listed as window-only) and 0 findings from the 25 bug-pattern rules over all 614 functions; the XAML of the five windows against the WPF API, each window as assembled with Palisade's own templates and with the stock styles (10 documents, 3,709 elements, 8,005 attributes, 4,492 literal values, the named parts of every control template, 119 margins and paddings on the spacing scale, 0 findings), the theme table (38 colour names, 54 pairs measured for contrast in each of the six themes, 367 measurements, none below its target), every .NET type and member against the .NET tables (3,539 type references, 663 static members, 951 members of typed values, 0 findings), every cmdlet and named parameter against Windows PowerShell 5.1 (1,094 calls, 670 parameters, 0 findings), the data bindings of the 11 lists against the rows built for them (112 paths, among them the four of the Hardened box, which sits in one template that three lists share; 0 findings after the two of R-90 and R-91) and the documents against the script and the catalog (0 findings after R-92); the two builds have identical syntax trees (613,416 nodes) apart from comments; the combination harness over 316,232 target and OS combinations, 224,536 harden, restore and replay round trips, 1,848,208 simulated writes checked for type and 400 firewall plan items, with 0 problems; the command-line harness above with 0 problems, the 1.3.0 ports failing in exactly the five expected invariant classes and 33 of 33 mutants caught; the sequence harness (11,414 sequences, 0 problems, 4 of 4 wrong ports caught), the text harness (6,000 generated texts, 187 patterns timed, 0 problems, 11 of 11 wrong variants caught), the item harness (65,928 check rows, 13 rules, 0 problems, 14 of 14 wrong variants caught; of the 20,522 elevated rows of checks Palisade writes, 16,332 have a box that can be clicked), the startup-location harness (25 locations, 267 cases labelled by hand over 92 rows, all with their labelled verdict, 28 of 28 wrong rules caught), the software harness (61 labelled cases, 7 of 7 wrong rules caught, 21 Windows releases checked) and the action harness (192 labelled cases, all with their labelled answer, 17 of 17 wrong rules caught); all twelve test files parse, name only functions and check ids that exist, and use only functions defined above the engine boundary.
- Done on Windows, for 1.10.1, on one PC: a Windows 10 Pro 22H2 VM (build 19045.6456), in a workgroup, run elevated over Remote Desktop, with Windows PowerShell 5.1, PowerShell 7.7.1 from the Microsoft Store and Pester 5.9.2. The nine Pester suites ran in full under both: 5,971 tests each, 5,970 passing and one skipped (a command-line test that runs only without elevation), none failing. The command line scanned with and without the inventory and wrote every report format; it made a reference snapshot and compared the PC with it, exported the inventory, replayed a change from the journal and printed the journal. `-WhatIf`, `-RestorePoint`, `-Include`, `-Exclude` and `-SaveProfile` were used. Without administrator rights, `-About` and a scan ran and `-Apply` refused with exit code 3; the ways to get and start it under [Requirements and install](#requirements-and-install) were tried as written, except Explorer's **Run with PowerShell**. The quick toggles and single checks were applied in each mode, checked and put back, as was a saved profile: every change Palisade could undo from the journal. One inventory action removed a WMI subscription made for the test. The window was built with a real scan of the PC and drawn to images in Light and Graphite, with a details window, two reviews and the About window: the pictures under [Screenshots](#screenshots). Nobody clicked any of it. The run found and fixed defects in the PowerShell (`docs/REVIEW.md`, R-116 to R-128), among them: setting account lockout to the Windows default left its duration unchanged, because two values were written in an order Windows refuses; six baseline user rights that no one should hold failed on every PC; removing a WMI subscription always failed; restoring NetBIOS on an interface lowered protection without saying so; four values that Windows 10 itself stores were flagged in the startup locations; over Remote Desktop, a firewall setting that drops the session started ticked; and under PowerShell 7 from the Microsoft Store, where every DISM cmdlet fails after about two minutes, the optional-feature checks passed without reading anything and a scan waited about 24 minutes for them (features are now read with dism.exe there). The tests had twelve defects of their own, and the build wrote different bytes on Windows.
- Done on Windows, for 1.11.0, on the same PC: the event log collector (1,171 logs in 3.3 s), switching a log on, a watched log off and an analytic log on, each read back with wevtutil and restored from the journal; the three event log toggles on and off; snapshots with the new area against a new and a 1.10 reference; the window icon from the icon file under both editions; and Windows PowerShell started from PowerShell 7 with `Start-Process` (R-132 in `docs/REVIEW.md`). The nine Pester suites: 6,005 tests under each edition, 6,004 passing, one skipped, none failing. The pictures are still those of 1.10.1: the Remote Desktop session was disconnected while 1.11.0 was tested, and with no display Windows draws nothing to take a picture of.
- Done on Windows, for 1.12.0, on the same PC: the audit policy rows against `auditpol /get` (60 subcategories, no difference), one subcategory set from its row and restored from the journal, the starter actions on the processes of that PC, and the main window drawn in Light, Sand, Ocean and Graphite. The nine Pester suites: 6,014 tests in each edition, 6,013 passing and one skipped, none failing. The README pictures are still those of 1.10.1.
- Done on Windows, for 1.13.0, on the same PC: the full scan of 1.12.0 and of 1.13.0 compared check by check (569 checks, no status or current value different, the inventory different only in processes and services that came and went), the full scan in 48 s and 49 s against 69 s for 1.12.0, reports from the command line in every format and of some parts (CRED, ACCT and the audit policy in 4 s), the Export report window built and driven in a test, the boot store read by element number agreeing with `bcdedit`, and a registry key administrators cannot read noted with its reason. After the second pass: a full scan in 48 s with the same results, the services in the registry compared with the service manager's list in 0.35 s (none unlisted), a scan stopped from the window's Stop button in a test, and the README pictures taken of 1.13.0. The ten Pester suites: 6,078 tests under each edition, 6,077 passing and one skipped (it needs a session without elevation), none failing.
- Done on Windows, for 1.14.0, on the same PC: the main window built from a real scan with two Quick hardening boxes ticked, drawn with the frame of each tick and the bar that counts them, then the ticks taken away; nothing was applied. Every window drawn again in Light and Graphite for the pictures. The ten Pester suites: 6,078 tests under each edition, 6,077 passing and one skipped, none failing.
- Done on Windows 11, for 1.16.0, on one PC: a Windows 11 Enterprise 24H2 VM (build 26100.4946, QEMU with a BIOS, so no Secure Boot, TPM or VBS), in a workgroup, run without elevation, with Windows PowerShell 5.1.26100.4768, PowerShell 7.7.1 and Pester 5.9.2. A scan by 1.13.1 from the command line and in the window listed five kinds of Windows 11 part as a risk (R-160 to R-164 in `docs/REVIEW.md`); 1.16.0 fixes them. The Pester suites ran on it under Windows PowerShell 5.1 without elevation (6,201 passed, 0 failed, 2 skipped, after the fix of `New-PlWatchedItem` that its first run found) and under PowerShell 7 elevated (6,201 passed, 1 failed, 1 skipped). The one failure, the order of the rootkit cross-check items, is fixed, and that suite then passed under both (28 of 28 with the new test).
- Done on Windows, for 1.20.0 (built and tested as 1.14.0 on 1.13.0, before the merge with 1.14.0 to 1.19.0), on the same PC: the full scan of 1.13.0 and of that build compared check by check (11 checks changed status, each for a finding of this release, among them R-191 to R-194, R-203 and R-204, which this PC showed; the other differences are wording); the eight new detections each with its condition set and removed, and the eleven new settings applied, read back and restored from the journal (`docs/RESEARCH-1.20.md`, section 11.7); PowerShell transcription seen blocked by Controlled folder access (R-208), and the attack surface reduction event that every full scan logged for LSASS gone after R-209. The eleven Pester suites: 6,261 tests in each edition, 6,260 passing and one skipped, none failing.
- Done on Windows, for 1.22.0, on the same PC, in Windows PowerShell 5.1 and PowerShell 7.7.1: the build of 1.21.0 and this one compared check by check on the clean PC and with every condition of the hiding places and of the 1.20.0 detections set (only the four checks taken out and the two items the new reads add differ), each condition found and the PC as it was once they were cleared, with no Defender event; the twelve Pester suites: 6,597 tests in Windows PowerShell 5.1.19041.6456 and in PowerShell 7.7.1, 6,596 passing and one skipped (a command-line test that runs only without elevation), none failing.
- Done on Windows, for 1.23.0, on the same PC, in Windows PowerShell 5.1 and PowerShell 7.7.1: a full read-only scan with this build set against 1.22.0, which differs in exactly the eight checks it was meant to (four failures that are now N/A with their reason, one that passes as the SMB 1.0 client is not installed, three reasons that now name Office), with all 77 N/A rows giving a reason; the windows drawn off screen with greyed N/A rows and greyed commands, and again with the facts of the PC replaced by those of Windows 10 1607 LTSB; the twelve Pester suites: 6,633 tests in Windows PowerShell 5.1.19041.6456 and in PowerShell 7.7.1, 6,632 passing and one skipped (a command-line test that runs only without elevation), none failing. Windows 10 Home, LTSC and the releases before 22H2 were not run on a PC; the combination harness and a Pester test model each of them.
- Done on Windows, for 1.23.0, PowerShell versions, on the same PC: PowerShell 7.2.24, 7.4.22, 7.5.13 and 7.6.11 (the portable ZIP files) beside 7.7.1 and Windows PowerShell 5.1, a full read-only scan in each with the same 622 answers; then the Windows modules forced through PowerShell 7's compatibility layer, as on Windows 10 before 1809, where the build before this fix read the firewall as off and the fixed one gives the answers of a native scan (see R-236 to R-241 in `docs/REVIEW.md`).
- Done on Windows, for 1.23.0, the VM test kit, run on the same PC as if it were the VM, with PowerShell 7.4.22 and 7.6.11 and a BITS job: the same 622 answers in each PowerShell and 0 problems; then BITS forced through PowerShell 7's compatibility layer, which lost the files of a job before the fix (R-241).
- Done on Windows 11, for 1.23.1: on the Windows 11 Enterprise 26H2 VM the test PC became overnight (build 26300.10251, upgraded from 24H2), in a workgroup, elevated, in Windows PowerShell 5.1.26100.10248 and PowerShell 7.7.1. The live detections passed 26 of 26 in each shell: Screen Tint as Windows registers it and a streamed file Windows makes were not listed, and the same name under another subkey and a stream of another size were. The settings of 1.21.0 were applied and restored, 24 of 24 steps in each shell. The twelve Pester suites ran 6,660 tests: 6,657 passed in Windows PowerShell and 6,658 in PowerShell 7, the rest skipped (tests that run only without elevation or only in the other edition), none failed.
- Done on Windows 11, for 1.24.0: on the same Windows 11 Enterprise 26H2 VM, in Windows PowerShell 5.1.26100.10248 and PowerShell 7.7.1, and without elevation also in PowerShell 7.2.24, 7.4.22, 7.5.13 and 7.6.11. A full scan gave the same 623 answers in all six PowerShell versions, both elevated and without elevation, and against 1.23.1 only the four checks this release changes differ. The windows were drawn with the facts of Windows 11 Home 21H2 (375 N/A rows, greyed) and of Pro 24H2 before the update of August 2026 (Administrator protection N/A, naming the update). Elevated, the live detections passed 32 of 32 in each shell, the settings of 1.21.0 and of this release were applied and restored with the scan after each run unchanged, and the print driver ranking policy, set to 0 as SYSTEM, failed to change with the sentence that names the key's owner. The VM test kit ran as its README gives and matched this PC's scan. The twelve Pester suites ran 6,716 tests: 6,713 passed in Windows PowerShell and 6,714 in PowerShell 7, the rest skipped (tests that run only without elevation or only in the other edition), none failed. Found and fixed on the way: R-260 to R-264 in `docs/REVIEW.md`.
- Done on Windows 11, for 1.24.1: on the same Windows 11 Enterprise 26H2 VM, in Windows PowerShell 5.1.26100.10248 and PowerShell 7.7.1, elevated and without elevation, and for the full scans also in PowerShell 7.2.24, 7.4.22, 7.5.13 and 7.6.11. Elevated, a full scan gave the same 623 answers in all six versions and none is Error now: `PERS-POLICY` passes and names the Defender for Endpoint key it could not read. Without elevation the six agree too, with 18 Errors instead of 29, each naming the key it could not read. Live on this PC's registry, `PERS-POLICY` still passed with a test key only SYSTEM may open where no rule looks, and said Error with one below a key a rule names. The twelve Pester suites ran 6,756 tests: elevated, 6,753 passed in Windows PowerShell and 6,754 in PowerShell 7, the rest skipped (tests that run only without elevation or only in the other edition), none failed; without elevation, 6,752 and 6,753 passed, the rest skipped (tests that need elevation or the other edition), none failed. The five tests that 1.24.0 left failing without elevation pass now.
- Done on Windows 11, for 1.24.2: on the same VM and in the same versions. Elevated, a full scan gave the same 623 answers in all six versions, with no Error; `PERS-REGHIDE` now names the 7 keys its walk could not open. Without elevation the six agree too, with 4 Errors instead of 18: `PRIV-UNQUOTED` and 11 checks of the Hiding part answer, and `PERS-TASKS` and `RA-RMM` answer about what a standard user can see and name the keys such a user may not read. The 4 left name their keys: `PERS-IFEO` and `PERS-ASEP` (`DefenderAgentScan.exe`), `PERS-POLICY` (the Policy Manager key of Defender) and `PERS-REGHIDE` (114 keys). The twelve Pester suites ran 6,761 tests. Elevated, 6,758 passed in Windows PowerShell and 6,759 in PowerShell 7, the rest skipped, none failed. Without elevation, one test that took elevation from the PC failed in each shell; it now sets elevation itself, and passes both ways.
- Done on Windows 11, for 1.25.0: on the same VM, `PRIV-SVCACL` now checks the DLL that the service host runs for a service, not only the service host. A test service, started only on demand and hosted by `svchost.exe`, named a DLL in a folder standard users could change. 1.24.2 passed the check; 1.25.0 failed it as High, both with the DLL there and with it gone. With the service disabled the check passed, and the test left nothing behind. Full scans, elevated and without elevation, gave the same answers in all six versions, and the same as 1.24.2. The twelve Pester suites ran 6,769 tests elevated and without elevation in both shells, and none failed.
- Not done: Windows 11 on real hardware or in another edition, Windows Server, a PC in a domain or managed by Intune, a language other than English, and an application control policy. On the PC above, the changes that would have ended the Remote Desktop session the test ran over (turning Remote Desktop off, `FW-PUBLICSHIELD`, `MSB-10537` and `MSB-10538`) were reviewed, not applied, and neither were the actions the journal cannot put back (removing Quick Assist or a Store app). Of the optional features only Telnet Client was switched (through `dism.exe` and through the DISM cmdlets). The window was drawn, not used: whether a click on a Hardened box reaches Palisade in every theme, where the keyboard is after a list was shown, and what the review looks like with the keyboard on Apply are things a person at the PC still has to see. Whether Windows 10 and 11 honour the two Run-list policies is not confirmed by a test. The startup locations' idea of a stock Windows is written from memory, checked against public detection rules, against this one Windows 10 PC and against the Windows 11 24H2 VM above: on another build, anything `PERS-ASEP` or `PERS-WINLOGON` lists that Windows put there is a wrong default to report. On this PC `PERS-DRIVERS` lists three Bluetooth drivers that updates left behind in `System32\drivers`: no catalog Windows knows covers them, which is what Windows itself reports. On any other kind of PC, start on a VM you can throw away: run the ten Pester suites (`tests/Actions.Tests.ps1` first, then `tests/Watched.Tests.ps1`, `tests/Software.Tests.ps1` and `tests/Items.Tests.ps1`, then `tests/Cli.Tests.ps1`, `tests/Sequences.Tests.ps1` and `tests/Text.Tests.ps1`: they compare the PowerShell with the Python models the harnesses checked), a headless scan, the GUI, then tick one Hardened box, apply it, untick it again, and open the details window of a row before using it on real machines. `docs/REVIEW.md` ends with the commands for each version. `tests/Measure-Palisade.ps1 -Live` prints how long each step takes on that machine (it reads settings and changes nothing).

## Limitations and blind spots

- Every row can be opened and says how it is changed. Palisade itself does not remove certificates, network providers, shim databases or hidden tasks, disable drivers, or uninstall programs: those rows open the Windows tool that does, or say how the entry is removed. Ending a process, removing a WMI subscription, stopping a share and removing a Store app cannot be undone from the journal. A setting takes its defined values (recommended, Windows default, off where one exists); an arbitrary value cannot be typed in.
- Ending a process discards its memory and stops only that process: what it started keeps running, and a service, task or startup entry can start it again. If the PC may be part of an incident, capture memory or isolate the PC first. Palisade does not recognise security software of other vendors; their own tamper protection decides whether such a process can be ended.
- The key of a process on the command line holds its process id and start time, so it is good for one process and changes with every scan.
- The journal entry of an ended process keeps its command line, and that of a removed WMI subscription its script text, as they were. A password typed on a command line is then in the journal, in its exports and in the journal report; only registry values named like a secret are redacted.
- A quarantined file keeps its own permissions, so the user it belonged to can still change or delete it. A changed file is not put back (its SHA-256 no longer matches); it is not an evidence store. Files on a Startup folder that is on a network share, links, and names Windows cannot address as written are not moved.
- WMI subscriptions are read in `root\subscription`, where Microsoft recommends registering them, and nowhere else. A binding can exist in any namespace.
- Whether a check applies to a Windows release is known for 91 checks: the ASR rules, the Defender, exploit protection and policy settings whose first Windows 10 release Microsoft documents, the baseline settings added since Windows 11 21H2, and eight settings that came with a monthly update (Windows LAPS, administrator account lockout, queue-specific print files, Internet Explorer launch through COM, IPPS-only printers on Windows 11 24H2, disconnecting a locked Remote Desktop session on Windows 11 22H2), judged by the update revision of the PC. For every other registry setting, a release that does not have it reads as "not set", and hardening writes a value nothing reads. `docs/RESEARCH-1.6.md` and `docs/RESEARCH-1.20.md` list what was looked at. Which edition honours a setting is known where Microsoft documents it (Credential Guard, consumer experiences, Remote Desktop host); a policy that Microsoft Edge enforces only on a managed PC (SmartScreen) applies only there.
- On a PC whose language is Turkish or Azerbaijani, Palisade compares and formats by the invariant culture, because matching without regard to case fails there for i and I. Numbers and dates in the window then look as they do in English.
- Under an application control policy (App Control for Business, AppLocker script rules) Palisade is untested. A script the policy does not allow is run by Windows PowerShell 5.1 in ConstrainedLanguage mode, where Palisade cannot work; since 1.7.0 it says so and stops before reading anything (PowerShell 7.3 and later refuse to run such a file themselves). When the policy allows the script, the command line should work, but the window loads its engine a second time for background tasks, from text, which the policy does not trust: those tasks then stop with that reason in the Log tab. The second half is read from Microsoft's description of the policy, not tried.
- The themes have been drawn on one Windows 10 PC (Light and Graphite since 1.8.0, Sand, Ocean, Midnight and Forest since 1.12.0, Cyberpunk, Starship and Phosphor since 1.13.1) and not used there: every control has a template of Palisade's own, checked for names, types, parts and contrast, and the pictures under Screenshots show how they look. `-Theme Classic` is the way back to the Windows controls with the colours of 1.7.0, eight of whose colour pairs are below their WCAG 2.2 target (the build prints them). The theme is read from Windows at start and when Follow Windows is chosen in the Theme box; it does not change by itself while the window is open, and the choice in the box is not remembered for the next start (use `-Theme` in a shortcut). In the dark themes the title bar is Palisade's own: the snap layout menu of Windows 11 does not appear over its maximize button (Win+Z and dragging to a screen edge work), and how far the content is moved in when the window is maximized is an estimate. Under a Windows contrast theme the Windows controls and system colours are used and the status colours of rows are not; the Status column says the same in words. Message boxes, file dialogs, the elevation prompt and the HTML reports are not themed.
- The Hardened box says whether every setting of a check has a passing value, as of the last read, unless it is ticked: then it shows the position Review and apply will set, framed. It cannot be unticked for a check that Windows passes with its default (44 of the 469 checks Palisade writes on Windows 11 24H2 Enterprise, in the model) or whose setting has no documented default (27: optional features, audit policy, log sizes and a few others); for the second group a change made by Palisade is undone on the Changes tab, and the tooltip of the box says so. Whether a change would end with the check not passing is worked out without reading policy: where Group Policy or MDM holds a value, the review and the read-back after Apply say what happened, and the box may stay where it was. In a session without administrator rights no box can be clicked.
- Ticks live as long as the window: closing it forgets them, and a scan or a re-check drops the ones that no longer make sense. A change from a box takes a tick and Review and apply, and a change that lowers protection is still confirmed a second time after the review.
- `tools/bindcheck.py` knows which function builds the rows of each list from a table in the tool. A list that is given other rows than the table says would pass the check with a wrong column.
- The details window shows a row as of the last scan. The plan reads the setting again, so a command that has become pointless ends in a review that says so.
- Policy wins: Group Policy and Intune can rewrite local changes later. Tamper Protection silently rejects many local Defender changes (reported as `NotEffective`, never as success).
- The Microsoft baseline pack is generated from a transcription of Microsoft's baseline (HardeningKitty), not from Microsoft's GPO backup, so registry types are inferred (an existing value keeps its type). A generated setting passes only when its value is set, as Microsoft's Policy Analyzer compares baselines, so a machine without the baseline applied shows low baseline compliance even where the Windows default is already secure. Baseline user rights are assessed but never changed by Palisade. CIS benchmark content is not included because of its licence; `tools/measure_coverage.py` measures the overlap with any list in the same format, including your own licensed CIS lists, and `docs/COVERAGE.md` has the results.
- Per-user settings and the user Startup folder cover the console user only. `Cert:\CurrentUser\Root` is read for the account Palisade runs as.
- Not inventoried: browser extensions, WSL distributions, containers, firmware/UEFI implants. Also not read: BITS jobs, PowerShell profile files, per-service environment variables, printer driver files, the files in the Word and Excel startup folders, Outlook rules and forms (they live in the mailbox), and DLLs planted in a program folder without a registry entry (search-order hijacking leaves no startup location to read). Of the startup and load locations, a class written in .NET is judged by its assembly only when the registration names one (CodeBase), an Office add-in registered inside the Click-to-Run registry of Office is not seen, and a Winsock catalog entry that does not begin with a DLL path is not listed. What a default Windows holds in the 56 locations added in 1.10.0 is written from memory and cross-checked against public detection rules, not measured: where the default is not documented by Microsoft the rule accepts Windows-signed content, so a clean PC should show nothing, and the snapshot of a clean installation is the test. A hidden scheduled task is found only by a missing security descriptor. Listeners are TCP only. Kernel-mode rootkits can hide anything Palisade reads.
- A valid signature is not proof of safety (signed vulnerable drivers, abused RMM tools), and in Active Setup a program with any valid signature in Program Files is taken for installed software. Third-party software versions are not checked for CVEs: the end-of-support list names products that get no fixes at all, found by the name they register, and is a snapshot of 2026-12-03.
- Expect false positives on developer workstations, MSP-managed machines (RMM agents) and hosts with TLS-inspection roots. Weights live in `tools/rules_src.py`.
- Reports and the journal live in an admin-only folder, so the HTML report opens in a browser running elevated.
- Firewall profile settings: `NotConfigured` is what the local store says for a setting nobody has set, and Microsoft documents writing it for Group Policy objects only. Palisade tries it when a restore or "Revert to defaults" asks for it and writes the documented default (Block, True, False) if the store refuses; for the firewall switch and the log size it always writes the documented default (True, 4096 KB). Either way the result line says what was written. Which of the two a given Windows build does has not been observed.
- CSV exports are for people. The apostrophe that keeps a spreadsheet from running a cell as a formula is part of the cell, and Excel can drop it when the file is saved and opened again.
- A registry value or file name that holds an unpaired UTF-16 surrogate is journaled with U+FFFD in its place, so a restore of that one entry would not find the original name.

## Layout

```
dist/Palisade.ps1          production build: no comments or blank lines (run this one)
dist/Palisade.Source.ps1   commented build of the same code (read this one)
dist/profiles/             the nine shipped profiles as editable examples (also built into the script)
src/                       engine, providers, evaluators, change journal, profiles, inventory, snapshots, reports, jobs, row commands, themes, GUI, command line, entry point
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
tools/pslint.py            static checks;  tools/psbugs.py  bug-pattern rules;  tools/export_catalog.py  risk catalog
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
tools/vm_pester.ps1        the Pester suites with the kit's Pester (run by vm_test.ps1 -Pester)
tools/compare_vm.py        reads the results of a VM and lists what Palisade got wrong there
tests/                     corpus.json, make_variants.py, test_rules.py, combo_harness.py, cli_harness.py, seq_harness.py,
                           text_harness.py, item_harness.py, asep_harness.py, soft_harness.py, action_harness.py (Python);
                           Palisade.Tests.ps1, Combinations.Tests.ps1, Cli.Tests.ps1, Sequences.Tests.ps1, Text.Tests.ps1,
                           Items.Tests.ps1, Watched.Tests.ps1, Software.Tests.ps1, Actions.Tests.ps1, Reports.Tests.ps1,
                           Hiding.Tests.ps1, Detections.Tests.ps1 (Pester 5);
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

Copyright (c) 2026 TRUValue Information Security. Released under the MIT License: see [`LICENSE`](LICENSE). The About window, `-About` and `Get-Help .\Palisade.ps1 -Full` say the same, with the website (https://truv.is), the contact address (truvis.thornton@truv.is) and GitHub. What the script carries from others keeps its own terms: see [`docs/THIRD-PARTY-NOTICES.md`](docs/THIRD-PARTY-NOTICES.md).
