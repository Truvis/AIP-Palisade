# Palisade review: bugs, safety and performance (1.1), side effects and builds (1.2), profiles and command line (1.3), combinations and plan safety (1.3.1), sequences, outside text and model fidelity (1.3.2), changing one listed item and how actions are found (1.4.0), startup locations, apps and Windows versions (1.5.0), every listed kind changeable, what counts as part of Windows, and which release has which setting (1.6.0), an About button, checks against the published API, and what a theme would cost (1.7.0), Light and Graphite themes that follow Windows, and motion (1.8.0), switching a setting from its list, and commands that arrive where they point (1.9.0), every place that starts code against a default Windows, the snapshot of those places, and six locks (1.10.0), the first run on Windows (1.10.1), every event log, a logo, and a data folder that stays where it is (1.11.0), the audit policy and its event ids, what starts a process, marks, themes and room (1.12.0), reports of the parts you choose in five formats, with reads that fail said (1.13.0), three playful themes (1.13.1), ticks reviewed together, details on a double-click, and one spacing scale (1.14.0), hiding places, rootkit cross-checks and the LOLDrivers list (1.15.0), the first run on Windows 11 (1.16.0), Windows 11 variants (1.17.0), settings Windows 11 added (1.18.0), Windows 11 security checks, detections and baseline drift (1.19.0), and the variants of Windows 10 and which setting works on which (1.20.0), the Windows 11 detections and hardening kept from 1.19.0 (1.21.0), and what the Windows 10 detections read, in the hiding places, with one check per place (1.22.0), and what each check needs that a Windows 10 PC may not have (1.23.0), and two false positives on Windows 11 26H2 (1.23.1), and what each check needs that a Windows 11 PC may not have, with the Windows 10 and Windows 11 detections read side by side (1.24.0), and a policy key that no rule looks at, a key that stopped the inventory without elevation, and the tests that need it (1.24.1), and each unreadable key charged to the checks it was read for across the Hiding, Services and Tasks parts (1.24.2), and the DLL a hosted service runs, checked for who can change it (1.25.0), and a faster scan, and a window whose lists stay readable at any size (1.26.0), and where to send bugs and feedback (1.26.1)

Scope: every feature of Palisade 1.0 (then called Bulwark) and every combination the engine can produce: each catalog check and target, each mode (Recommended, Default, Off), each quick toggle in both directions, restore and replay of each journaled change, and the Windows variants that change behaviour (build, edition, domain join, Defender active or passive, Windows Firewall or a third-party firewall). The 1.1 features (Microsoft baseline pack, reference snapshots) were reviewed the same way, and the baseline pack was cross-checked against the CIS and DISA STIG lists.

Tags follow the project convention: [VERIFIED: source], [INFERENCE: basis], [ASSUMPTION: basis], [SPECULATION].

## 1.36.0: Windows 10 shows what Windows 10 has

Asked for: a test of every feature on Windows 10, with what is shown and what can be run following the Windows version found, and no change for Windows 11. 1.32.0 to 1.35.1 had not been run on Windows 10.

### What was wrong

1.35.1 ran on Windows 10 without an error: all suites passed, the scans of Windows PowerShell 5.1 and PowerShell 7.7.1 agreed on each of the 664 checks, and every command-line mode ended as documented. What was wrong is what it said about five settings, one read of the ESU state, and what its lists offered.

- R-568 (`EXEC-SANDBOXVGPU`, `MSB-10711`). Both were N/A on Windows 10, which has them. They were found by searching the policy files and 8,104 program files of Windows 10 22H2 for the value names of every check that asked for Windows 11. The others are N/A with reason.
  - `AllowVGPU` is in `WindowsSandbox.admx` and in `madrid.dll`, the program of Windows Sandbox. [VERIFIED: Policy CSP WindowsSandbox, Windows 10 2004 and later from revision 4950; the files of 19045.6466] It applies on 2004 to 22H2 from the update of September 24, 2024 (KB5043131).
  - `AuditClientDoesNotSupportSigning` is in `LanmanServer.admx` and `srv2.sys`. [VERIFIED: KB5066913; the files of 19045.6466] It applies on 1607, 1809, 21H2 and 22H2 from the updates of September 9, 2025.
- R-569 (`PLAT-WINRETRUST`, `PRIV-PROFILEPATH`, `LOCK-SHELLEXT`). Three checks applied on Windows 10 22H2, which does not read their value. The first failed and offered to write it, the second passed, the third said the lock was open. The value names of the first two are in no policy file and no program there; that of the third is in the policy file only. [VERIFIED: the files of 19045.6466, with names that are known to be there found by the same search]
- R-570 (`UPD-SUPPORT`). `ESUEligibility`, what Windows keeps about consumer ESU, is stored for each person. Palisade read it for the account it runs as, so as SYSTEM an enrolled PC looked as if nobody had enrolled. It reads it for everybody signed in now and names the account. [INFERENCE: what the numbers mean comes from public analyses, not from Microsoft] [VERIFIED: on the test PC the value is 2 in the hive of the person signed in and absent in that of SYSTEM]
- R-571 (the window, `-ListToggles`, `-Check`, `-Toggle`). 66 of the 664 checks are for a setting that Windows 10 22H2 does not have. They stood between the others, two of them as switches that nothing on the PC could make work, and `-Check PLAT-VDB` answered "Nothing to apply" without a reason.
  - Security settings and Quick hardening leave them out. The box "Other Windows versions" with their number, a search, or the status N/A lists them. "Show in Security settings" ticks the box when it has to.
  - `-ListToggles` leaves the two switches out and names them. `-Check`, `-Toggle` and `-ToggleOff` warn with the reason.
  - Reports, the score and the exit codes keep every row and are as before.

### How Windows 11 is kept out of it

- A check can have `win10` among its conditions: a first and last build, an update, or a policy that the PC's own policy file must name. Below build 22000 it stands for the check's conditions on the release. From 22000 on it is not read, nor is any policy file.
- `Test-PlOtherWindows` answers no from build 22000 on, so both boxes stay hidden, both lists stay whole and no warning is given.
- [VERIFIED: the answers of 1.35.1 and of this version were compared for 12 builds, several update revisions, Home, Pro and Enterprise, in a domain and not: of 40,680 answers for Windows 11 none changed, and on Windows 10 only those of the five checks] `docs/WINDOWS11-APPLICABILITY.md` differs in its version line alone.

### Decided

- **The policy file of the PC tells for the first two of R-569**, not a build number: an update may bring the policy to Windows 10, as others were, and the check then comes back by itself. A policy file that cannot be read counts as "has it", as before.
- **A setting that an update of this release brings stays in the lists** when the update is missing: that is worth knowing, and can be changed.
- **The lowest and highest version of SMB stay N/A** (`MSB-10715`, `MSB-10716`, `MSB-10724`, `MSB-10725`): one program of Windows 10 names two of the values, but Microsoft documents them for Windows 11 24H2 only.
- **Checked and Unchecked, not Click,** refresh the lists for the two new boxes: a screen reader turns a box without a click. The older boxes keep Click, since changing them would change Windows 11.

### Checked

On the Windows 10 test PC (Windows 10 Pro 22H2, build 19045.6466, x64, a VM in a workgroup), at its console, in Windows PowerShell 5.1.19041.6456 and PowerShell 7.7.1.

- 1.35.1 first, as the reference: the fifteen suites, elevated: 8,230 passed, 0 failed, 10 skipped in Windows PowerShell 5.1, and 8,234 passed, 0 failed, 6 skipped in PowerShell 7.
- The fifteen suites with this version, elevated: 8,278 passed, 0 failed, 14 skipped in Windows PowerShell 5.1, and 8,282 passed, 0 failed, 10 skipped in PowerShell 7: 8,292 tests in each. One of the 22 parts they ran in was run again in 5.1 after its test had been corrected. The four more that are skipped are the round trips of `LOCK-SHELLEXT`, which is N/A here now.
- Fifty-two new tests: 51 in `tests/Regression.Tests.ps1` (the five checks by build and revision, the policy file, the lists, the command line, ESU for several people), with builds of Windows 11 that must answer as before wherever a change could reach them, and one in `tests/Items.Tests.ps1` that builds the window for builds 19045, 22000 and 26200.
- Three older tests held only on Windows 11 and were corrected: one counted the switches of the file with `-ListToggles`, one clicked the row of a Windows 11 check that the list now leaves out, and one asked the reasons on Windows 10 to name the build of Windows 11. The third also found a fault of this version before it was merged: before 2004, `EXEC-SANDBOXVGPU` said that the update never came instead of naming the release it needs.
- `tools/build.py`: exit 0, 664 checks, 843 functions and 0 findings from every check and harness. The two builds have the same syntax tree (852,920 nodes). `tests/combo_harness.py`: 0 problems.
- Full scans, elevated, in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1: the same status and current value for each of the 664 checks, and against 1.35.1 the five checks above differ and nothing else. Without elevation, in Windows PowerShell 5.1: the same five. These scans and the window below ran before the last correction, a condition that only Windows 10 before 2004 reads; the elevated scans in 5.1 and 7.7.1, the command line, the live changes and all suites ran with the final file.
- The window, worked by a program in both PowerShells: a scan, the seven tabs, the two boxes (598 and 664 checks, 35 and 37 switches), searches, the details of a check that does not apply, a review of the two new checks closed without a change, the export and About windows, and the ten themes.
- The command line, in both PowerShells: the lists, the previews of the profiles, a saved profile, a report of some parts, `-FailOn`, a snapshot compared with the PC, the journal, and the new messages.
- Live, in both PowerShells, after a restore point: ten changes of eight checks that were open on this PC (`EXEC-SANDBOXVGPU`, `MSB-10711`, `NET-ICMPREDIR`, `LOG-AUD-POLICY`, `LOG-DNSCLIENT`, `LOG-USBDEVICES`, `AV-EMAILSCAN`, `NET-SSDP`), which together use six ways of writing: the registry, the network stack, the audit policy, event logs, Defender and services. All ten were applied, read back with the tools of Windows (`netsh`, `auditpol`, `wevtutil`, `Get-MpPreference`, the registry, WMI) and undone; afterwards everything read as before, a service that had been running ran again, and only two empty policy keys were left, a known limitation, which were removed by hand.
- On GitHub, on Windows Server 2025 (x64) and Windows 11 (ARM64), in Windows PowerShell 5.1 and PowerShell 7.6.11: 8,292 tests elevated and 5,517 as the standard user in each, none failed, both for the first version of the pull request and for the commit that was merged. The four scans with the installer and the four as the standard user ended without an error.
- On the Windows 11 test PC: passed on December 24, 2026, before the merge, as the repository owner reports. No counts were posted on the pull request, so what that run covered is not stated here.

**Not done:** a record of what the run on the Windows 11 test PC covered; other releases and editions of Windows 10 (the answers for them are computed, not run); on the test PC, the suites as a standard user; a restart with the settings applied; and applying whole profiles on this PC.

**Seen, not changed:** without elevation `PERS-IFEO`, `PERS-ASEP` and `PERS-REGHIDE` end in Error on this PC, in 1.35.1 too. Some of the keys they read let only administrators in, and the detail names them. Elevated, they are read.

## After 1.35.1: a build check that gave different answers for the same files

Asked for: an end to the build failing at random. Only `tools/netcheck.py` and this section changed. `src/` and `dist/` are those of 1.35.1, so there is no new version.

### What changed

- R-567 (build check, since 1.10.0 or before). `tools/netcheck.py` failed on GitHub for a commit that changed two documents: `80_gui.ps1:1044 N4 $ps.AddScript(...): no type in the tables has a method AddScript`. The sources were those of the commit before, which had passed, and the same files passed when the job was repeated.
  - The check works out which variables of a function have a known type, and kept them under `id(fn)`, the id of the Python object for the function. tree-sitter makes a new object each time a node is asked for, and Python gives the id of an object that is gone to a later one. [VERIFIED: the help text of `id`: unique "among simultaneously existing objects"] So most functions were worked out many times, and now and then a function was judged with the variables of another.
  - The variables are kept under the place where the function starts in the file now, and worked out once for each function.
- The selftest has two new texts. One function with two uses has to give one set of variables, and two functions on one line have to give two.

### Decided

- **The place in the file, and not the id tree-sitter has for a node.** Both would do. The place is the same in every run, and it can be read in a message.
- **The selftest counts the sets of variables and does not wait for a mix-up.** Whether a mix-up happens depends on what the memory held before: 300 small functions in a row showed none in 42 runs. That one function got more than one set shows in every run.
- **The other tools stay as they are.** `tools/xamlcheck.py` uses `id` too, on objects of its own that live as long as the document. `tools/psbugs.py` compares two nodes by their place as well.

### Checked

On the Windows 11 test PC, with Python 3.13.17 and tree-sitter 0.27.0 (the version the workflow installs).

- Before: 13 to 22 mix-ups in a run, in seven runs. In 48 runs with the files in a random order and other contents in the memory, thirteen different sets of counts, 1,310 to 1,314 members on values of a known type, and one false finding of the same kind (`40_eval.ps1:986`).
- After: 120 runs with 120 hash seeds print the same text, byte for byte, and 48 runs in a random order as above give the same counts: 1,314 members on values of a known type, 1,286 method calls on other values, 114 more that the tables do not describe, 0 findings. Working the variables out anew for every use, with nothing kept, gives these numbers too, so they are right and not only stable.
- The selftest, 40 runs each: it fails every time with the old key and with two other wrong ones (the line of the function; the place of the use), and passes every time with the new one.
- The corrected check found no mistake in Palisade.

## 1.35.1: a connection Windows is still closing is no hidden process

Asked for: an end to a false alarm of `PERS-ROOTKIT` that 1.35.0 named as a known issue, and a GitHub job kept away from its time limit.

### What changed

- R-565 (false alarm, since 1.15.0, `PERS-ROOTKIT`). The rootkit cross-checks report a TCP connection whose process neither WMI nor PowerShell lists, High. A program that closed its connection and ended was reported that way: `closesocket` returns at once, Windows closes the connection in the background, and the connection keeps the id of the ended program until the other side has closed too or Windows gives up. [VERIFIED: Microsoft Learn, closesocket, and Graceful Shutdown, Linger Options, and Socket Closure, for the closing in the background; no page says what becomes of the process id, so that was tried, see below] Only `TimeWait` was left out, which has the process id 0 anyway.
  - `Get-PlConnectionOwner` reads the owners now, for the first and the second read alike, and leaves out `FinWait1`, `FinWait2`, `Closing`, `LastAck`, `TimeWait` and `DeleteTCB`.
- R-566 (tests on GitHub). "Standard user (powershell, windows-11-arm)" ran fourteen suites and a scan in one job and took 63 to 73 of its 75 minutes in the runs of 1.34.0 and 1.35.0. It is three jobs now, for each machine and PowerShell: `Palisade` (30 minutes of the 73), `Watched` (27), and the scan with every other suite. A new suite falls into the last one by itself. `tools/ci_windows.ps1` takes `-Suite` and `-Except` for it. The limit stays.

### What was tried

On Windows 11 Enterprise 26H2, build 26300, over 127.0.0.1. A program (Windows PowerShell 5.1) made each connection and ended; `Get-NetTCPConnection` and `Get-NetUDPEndpoint` were read 1, 10 and 30 seconds later, with both process lists.

| How the program ended | What was left with its process id |
|---|---|
| It closed the connection, or shut down its sending side; the other side stayed | `FinWait2`, gone between 95 and 120 seconds later |
| The same with data the other side did not take | `FinWait1` |
| The same, and the other side then closed its sending side | `Closing` |
| The other side had closed its sending side first, with data not taken | `LastAck` |
| It ended or was killed without closing (`Established`), or the other side had closed first (`CloseWait`) | nothing |
| `Listen`, `SynSent`, UDP | nothing |
| `Listen`, `Established`, `CloseWait`, UDP, and a child process had inherited the socket | the same state, for as long as the child ran |

### Decided

- **`CloseWait` is still reported.** There the other side has closed and Windows waits for this program. When the program ends, Windows closes its socket and the connection is gone, so a `CloseWait` connection has somebody who holds it.
- **`DeleteTCB` is left out without a test.** [INFERENCE: MIB_TCPROW_OWNER_PID describes it as a connection being deleted; it could not be made on the test PC]
- **An inherited socket is still reported** (known limitation). It is open and somebody holds it, but Windows names the ended program and not the holder. Leaving such connections out would leave out what a hidden process holds too: the two look the same.
- **What is lost:** a hidden process that holds nothing but closing connections is not found by them any more. One that listens, is connected or uses UDP is.

### Checked

On the Windows 11 test PC (Windows 11 Enterprise 26H2, build 26300.10251, x64, a VM), elevated, in Windows PowerShell 5.1 and PowerShell 7.7.1.

- The false alarm, live: a program closed its connection and ended while the other side stayed. 1.35.0 reports the process id as High, in both PowerShells; 1.35.1 reports nothing.
- What has to stay, live: a program that listened, one that held a connection and one with a UDP endpoint were taken out of both process lists, as a rootkit would do. 1.35.1 reports each of the three as High, in both PowerShells.
- Twelve new Pester tests in `tests/Hiding.Tests.ps1`: six closing states, each also as the state of the second read; `Established`, `Listen`, `CloseWait` and `SynSent` beside a closing connection of the same process; UDP; and the names of the states against those of `Get-NetTCPConnection`. Nine of them fail with the code of 1.35.0.
- `tools/build.py`: exit 0, 664 checks, 837 functions and 0 findings from every check and harness. The two builds have the same syntax tree (848,169 nodes). `tests/combo_harness.py`: 0 problems.
- The fifteen Pester suites: 8,230 passed, 0 failed, 10 skipped in Windows PowerShell 5.1, and 8,234 passed, 0 failed, 6 skipped in PowerShell 7. That is the 8,228 tests of 1.35.0 and the twelve new ones.
- Full scans with 1.35.0 and 1.35.1 at the same time, in both PowerShells: the same status, current value and findings for each of the 664 checks. Once more in PowerShell 7 while three programs that had ended left connections in `FinWait2`: `PERS-ROOTKIT` is Fail with three findings in 1.35.0 and Pass in 1.35.1, and nothing else differs.
- On GitHub, on Windows Server 2025 (x64) and Windows 11 (ARM64), in Windows PowerShell 5.1 and PowerShell 7.6.11: 8,240 tests elevated and 5,465 as the standard user in each, none failed. 5,465 is the sum over the three parts of R-566, and the 5,453 of 1.35.0 with the twelve new ones, so the split leaves none out. The slowest of the parts took 22 minutes. All eight scans, elevated and as the standard user, answer as before the change.

**Not done:** Windows 10; the states over a real network, where the other side is another PC; and a scan as a standard user on the test PC, which the workflow on GitHub covers.

## 1.35.0: everything taken for wrong until a source or a test proves it

Asked for: a second pass over the whole of Palisade after 1.34.0, on the Windows 11 test PC, that takes everything for wrong, supports each statement with a source or a proof, and writes findings, sources and decisions beside the code. Windows 10 was read about and not run.

**How the statements were tested.** The 312 curated checks of 1.34.0 were taken apart into 816 claims (key, value, type, default, first release, effect, ATT&CK technique). Each was compared with a page of Microsoft, a policy file or program of Windows 11 26H2, or a query on the test PC. 572 held; 91 held only partly, 72 were wrong, and for 81 no source was found or the proof was not enough. What came of it stands above each check in `tools/catalog_src.py`, wrong ones included ("was wrong in 1.34.0"). The 338 baseline checks were compared with Microsoft's own policy files. The entries below have their source and decision in the same words beside the code.

### What changed: checks that answered wrongly

- R-441 (`EXEC-WSH`), R-476 (`EXEC-SCRIPTASSOC`), R-536 (`EXEC-MOTW`). Settings of the user and of the PC compete. The script hosts take `Enabled` of the user first, and a file type of the user wins over the one of the PC, so any program of the user could undo both protections unseen. For the mark of the web it is the other way round. [VERIFIED: tried on 26H2 with private registry hives]
- R-442 (`PLAT-CLFS`). The policy alone was read. Not set only means "use the setting of the PC", which is under `Services\CLFS\Authentication`. [VERIFIED: KB5056852; Policy CSP FileSystem] The secret in the same key is never read.
- R-443 (`FW-PUBLICSHIELD`), R-444 (`NET-TEREDO`), R-445 (`NET-MDNS`), R-477 (`NET-WPP`), R-457 (`NET-WPRANK`). A second place decides as well: the default action of the firewall, the state Windows gives Teredo by itself, the policy for mDNS, and two switches in Settings.
- R-446 (`CRED-URA`, a right of the baseline). An untouched 26H2 got a warning for an account Windows itself gives the right to impersonate, `RESTRICTED SERVICES\PrintSpoolerService`. [VERIFIED: defltbase.inf]
- R-447 to R-455 (baseline). `MSB-10232` passes with 1 only and `MSB-10815` recommends 10240 on Windows 11; stricter values than the baseline pass and are no longer replaced by weaker ones; values the baseline deletes pass when they are absent; settings that wait for a restart say so; eight settings of a domain do not count outside one, nor the DSRM password outside a domain controller; SmartScreen's phishing protection and EDR in block mode are judged with another antivirus too.
- R-456 (`NET-TDI`), R-458 (`NET-IPPCERT`), R-459 (`RA-RDPLOCKDISC`), R-461 (`DATA-RECALL`), R-535 (`RA-RDPFILEWARN`), R-460 (`EXEC-IE11`). The release or the update that brought the setting was wrong or not asked for, so a PC without the protection passed, or one that has the setting was N/A.
- R-462 to R-466. `CRED-CREDSSP`, `NET-NAMERELEASE` and `EXEC-CERTPAD` need a restart; `EXEC-CERTPAD` takes any type with data that is not zero; `PLAT-SEHOP` is on by default for 64-bit programs only; `RA-RDPTLS` knows what the listener of 24H2 comes with.
- R-467 to R-469 (`NET-SMBGUEST`, `NET-REMOTESAM`, `NET-TLSLEGACY`). Pro for Workstations blocks guest logons since 1709; a rule for remote SAM written in another way is the same rule; `Enabled` = 0 alone switches a protocol off.
- R-470 (`NET-SRCROUTE`, `MSB` source routing). The check passed while Windows accepted such packets: the running network stack of 26H2 does not follow the two registry values. `Set-NetIPv4Protocol` and `Set-NetIPv6Protocol` change it at once, and Palisade reads and writes that. [VERIFIED: both values written and read back on the test PC]
- R-564 (fault in R-470, found by applying and undoing on the test PC). The undo left four values under `Tcpip\Parameters` that were not there before, two with the default of Windows and two with rubbish. `Set-NetIPv4Protocol` writes them: the two registry values of the baselines are where Windows stores the IPv4 setting, so their rows found them written already and the journal did not have them. For IPv4 Palisade changes the running setting only and leaves the values as they were; the stored one is the row of the registry value. The cmdlet also fails with "Element not found" where nothing is stored. [VERIFIED on 26H2: `netsh interface ipv4 show global store=persistent` shows the registry values; Microsoft Learn, netsh interface, `store`] For IPv6 the cmdlet stores the setting itself.
- R-471 to R-475, R-478 to R-481. `CRED-DENYNET` also denies Remote Desktop, as it said; `PRIV-DEVMODE` says what the value does; `LOCK-SHELLEXT` does nothing on 24H2 and later and is N/A there; Office for business ignores the policies for macros; `EXEC-WSLLEGACY` applies to the WSL of Windows; `SVC-WU` looks at Update Orchestrator too; Tamper Protection is not called off while Defender for Endpoint locks the settings; a crash dump with full memory counts however it is asked for; `CRED-RESTRICTDELEG` can be set.
- R-483, R-479, R-501, R-546, R-557, R-543 (`AV-EXCL`, `AV-TAMPER`, `UPD-WSUS`, `CRED-LAPS`, `CRED-LSAPPL`). Exclusions of whole public folders, drives and every process are findings; Intune names its update server in a place of its own; three policy values that loosen the connection to an update server, and a LAPS policy weaker than the defaults of Windows, give a warning; the policy value of LSA protection decides over the local one.
- R-528. About 70 more texts: defaults, releases, effects and links that did not match their source.

### What changed: detection

- R-482, R-561 (firewall). A rule in a group of Windows was passed over whatever it allowed. Rules set by Group Policy or a management service were not read at all, as `Get-NetFirewallRule` shows the local ones only. Both are rated now, and a local rule that a policy puts out of force says so and is no finding. [VERIFIED: a rule under `Policies\Microsoft\WindowsFirewall\FirewallRules` was in Windows' own RSOP store at once, and not in the plain listing]
- R-484, R-540 (permissions). Five groups were taken for "standard users"; "Local account", the users of a domain and others are among them now. On a PC whose accounts are all administrators, the list of ordinary accounts came back as nothing and stopped the check that asked.
- R-485 to R-487, R-494, R-496 (commands; ATT&CK T1027.010). Quotes and carets inside a command, short folder names (`C:\PROGRA~3`), accounts created without a password, groups with a name in another language, and a script in a stream of a program named without a folder were rated too low. A long run of blanks could hold the pattern up.
- R-488, R-489, R-490, R-493, R-499 (what cannot be read). A task Task Scheduler does not list, a folder that keeps administrators out, start options that an entry inherits, and a registry key with a huge number of values are reported or read; a folder on another computer is not opened.
- R-491, R-492, R-495, R-497, R-498, R-500, R-529, R-530, R-534 (false alarms and gaps). Streams with a well-known name are read as well; three more folders of Windows that a standard user can write to; a share with a name of Windows on another folder; `hosts.ics` beside `hosts`; the 32-bit copies of two programs; a variable no runtime reads; the end of Mixed Reality Portal.
- R-531 to R-533, R-538, R-539, R-559, R-560 (places). The answer file named in the registry, Setup scripts in `SetupConfig.ini`, two more places of Word's template, the modules of Windows Error Reporting, Control Panel items, link handlers of the Event Viewer, EAP methods, disk cleanup handlers, sub-authentication packages, and plug-ins of WinRM. The startup locations are 101, from 92.

### New checks

Each has its source and decision above it in `tools/catalog_src.py`. All are for values that switch a protection of Windows off, or for rights that lead around it.

| Check | What it finds | Source |
|---|---|---|
| `PRIV-SVCPERM` (R-540, T1574.011) | A standard user can change a service or its registry keys | Service security and access rights; `sc.exe sdshow` equal to the registry in 20 of 20 |
| `NET-CERTAUTOUPDATE` (R-541) | The lists of trusted and blocked root certificates are not updated | Configure trusted roots and disallowed certificates |
| `ACCT-PRIVGROUPS` (R-542) | Members of Backup Operators, Hyper-V Administrators and the like | Active Directory security groups |
| `PRIV-ADMINPROTREMOTE` (R-544) | Administrator protection does not hold for remote sign-ins | Policy CSP LocalPoliciesSecurityOptions |
| `NET-LDAPSEAL` (R-545) | LDAP traffic is not encrypted | The security editor of Windows 11 26H2 [INFERENCE: no page names the value] |
| `PRIV-PROFILEPATH` (R-547) | Profile folders keep unsafe permissions | UserProfiles.admx |
| `AV-NOTIFY` (R-548, T1685.003) | Warnings of Windows Security are hidden | WindowsDefenderSecurityCenter.admx |
| `RA-WINRMCRED` (R-549) | CredSSP, a trusted host "*", or no channel binding in WinRM | WindowsRemoteManagement.admx; the names of the local settings from WsmSvc.dll [INFERENCE] |
| `RA-RDPSERVERAUTH` (R-551) | Remote Desktop connects to a server it cannot verify | TerminalServer.admx |
| `NET-SAMRPWCHANGE` (R-552) | Password changes with weak methods are allowed | sam.admx |
| `NET-REVOCATION` (R-553) | Revoked certificates are accepted for Kerberos or SMB | Kerberos.admx, LanmanWorkstation.admx |
| `EXEC-MSIXUNSIGNED` (R-554) | Unsigned app packages may be installed | AppxPackageManager.admx |
| `AV-DEVDRIVE` (R-555) | Antivirus is kept off Dev Drives | refs.admx |
| `UPD-STOREAPPS` (R-556) | Store apps are not updated | WindowsStore.admx |

`PERS-POLICY` knows five more loosening values (R-550), and `EXEC-WINGET` the certificate of the Store (R-558).

### What changed: applying and undoing

- R-502, R-503. "Restore everything" undid a per-user change under one name and then wrote a state in between under another, so the setting ended hardened again. Services that needed a restored one stayed stopped.
- R-504, R-505, R-507. What Windows has now is read before each change, not what the plan saw minutes ago. Ctrl+C between a change and its journal line left a change in no journal. A full disk or a second Palisade could cost the journal its last lines.
- R-506, R-512. The rule of the own Remote Desktop session is found by its port, and starting a service that lets others in counts as lowering protection.
- R-508 to R-511. A stopped firewall or task service is not "there is no such rule"; a change file without a number is refused; a key whose name ends with a blank is a key of its own; every service name Windows allows is accepted, without the characters that mean something on a command line.

### What changed: window, command line, installer, tests on GitHub

- R-519 (fault). An empty value counted as not given: `-Restore -JournalPath '' -Apply` undid the last batch of this PC. It ends the run with an error.
- R-521 to R-526. An export cannot replace the file it was made from; `$WhatIfPreference` is followed; places to write to are tried before the scan; `-WhatIf` writes no file; inventory keys with a bar in them are taken whole; a journal file that is not there is an error, exit code 1.
- R-520, R-562 (speed). The lists of the command line load no module of Windows they do not need (3 of 6.6 seconds of `-ListToggles`). The scan judges startup content that comes again once: 2.5 seconds less in Windows PowerShell 5.1, with the same items.
- R-513, R-517, R-518, R-563 (window). Two Palisade processes share the log without losing lines; the window closes while a slow read is running; the column "Setting" of the review had 60 pixels at the size the window opens with, and has 260.
- R-514 to R-516 (installer; ATT&CK T1574.010). A repair from the installed folder left the owner and the rights of single files as they were, so the former owner could change them. An update and an uninstall deleted the profiles somebody had made in the folder: an update keeps them, an uninstall copies them away first. A destination with a backslash at its end works in Windows PowerShell 5.1.
- R-527. The workflow on GitHub builds first and fails when `dist/` is not what the sources give.

### Decided

- **A value no source names is not written.** Where a statement rests on the names in a program of Windows or on how a setting works, `basis` says INFERENCE.
- **Not added, with the reason.** Relaxing it or being strict breaks common setups, and the audit checks there are say what would break: incoming NTLM refused, strict checking of the domain controller's certificate, only Microsoft-signed code in `svchost.exe`, links on file shares, Hello keys that need a TPM. The change cannot be undone, or stops old recovery media: revoking the boot certificate of 2011 and the rollback policy of virtualization-based security; `PLAT-SBCERT` stays the check for that. The default without a policy has no source, or differs by edition: Delivery Optimization with Internet peers, cross-device features, links on shares. A feature somebody uses on purpose: the PIN for Miracast, Ctrl+Alt+Del sent by support tools, access of apps to passkeys, sensors for Hello outside the isolated channel, encrypted DNS. Rare or without a safe value to compare with: the BitLocker method of drives already encrypted, a Wi-Fi password kept for Quick Machine Recovery, and the mitigation of Branch History Injection, which counts only together with other bits.
- **No attempt was made to weaken WinRM on the test PC** (trusted host "*", CredSSP) to see how Windows stores it. `RA-WINRMCRED` says INFERENCE for that part.

### Checked

**On the Windows 11 test PC** (Windows 11 Enterprise 26H2, build 26300.10251, x64, a VM), in Windows PowerShell 5.1 and PowerShell 7.7.1. Windows 10 was left out, as asked.

- The fifteen Pester suites, elevated: 8,218 passed, 0 failed, 10 skipped in Windows PowerShell 5.1, and 8,222 passed, 0 failed, 6 skipped in PowerShell 7. In the run before it nine failed in each. One was a fault of the code: a slip in the name of a report section left an empty folder behind (R-523). Seven asked for what this release had changed on purpose, and one, about signatures read ahead, gave up its thread while the PC was under load.
- `tools/build.py`: exit 0, 664 checks, 836 functions and 0 findings from every check and harness. The two builds have the same syntax tree (848,302 nodes). `tests/combo_harness.py`: 513,600 combinations, 344,068 round trips, 0 problems.
- Full scans, elevated and as a standard user: both PowerShells give the same status for each of the 664 checks. As a standard user `PERS-IFEO` and `PERS-REGHIDE` have no answer, as before: Windows denies reading keys of Defender, and each names them.
- Of the 650 checks 1.34.0 has as well, 15 answer differently on this PC, elevated. Nine are settings of a domain (N/A in a workgroup). `LOCK-SHELLEXT` is N/A, as no program of 24H2 and later reads its policy. `MSB-11006`, `NET-TEREDO` and `CRED-URA` complained about an untouched Windows. `PLAT-CLFS` (now Warn) and `PLAT-SEHOP` (now Fail) had passed with nothing set.
- The time of a scan in Windows PowerShell 5.1, elevated, one run each and nothing beside it: 57 seconds with 1.34.0 and 57 with 1.35.0, which has 14 checks more.
- Settings applied and undone, elevated, in both PowerShells: 450 settings of 386 checks, without Remote Desktop and Remote Assistance, the accounts and the rules for passwords, lockout and sign-in, `AV-RTP`, `PRIV-ADMINPROT`, Windows features and apps. 446 were applied and 4 were set already; 384 of the 386 checks passed, and `PLAT-CG` and `PLAT-HVCI` said that they wait for a restart. The undo put back all 446. After it every one of the 664 checks read as before, and so did a record of about 80,000 lines made without Palisade, but for what Windows writes itself. The first time found R-564; the numbers are those of the second.
- `NET-SRCROUTE` and `NET-ICMPREDIR` by themselves, in both PowerShells: the running and the stored setting of IPv4 and IPv6 changed, and nothing was left after the undo. A PC that routes keeps `IPEnableRouter`.
- The window, without elevation, used by a program: a scan, every tab, both searches, the details of a check, About, the export dialog and another theme. It closes in 0.6 seconds, and asks first while a scan runs.

**Not done:** a restart with the settings applied, so whether Windows takes the stored IPv4 setting at the start rests on what `netsh` shows and on Microsoft's page; the settings the test left out; Windows 10; a PC in a domain or managed by Intune; a language other than English; and Windows 11 on ARM64, which the workflow on GitHub covers once there is a pull request.

## 1.34.0: a review of every feature on Windows 11, run on the PC

Asked for: a review of the whole script on the Windows 11 test PC: that every feature works, comments, cleanliness, speed, security, what is missing for the many releases of Windows 10 and 11, and how settings act on each other. It builds on 1.33.0.

### What changed: security of Palisade itself

- R-394 (security, ATT&CK T1574). An elevated Palisade starts Windows PowerShell 5.1 for a few modules, `Appx` among them. A new Windows PowerShell puts the modules folder in the Documents of the user first on its module path when it is started with the path of the computer, which is what Palisade runs with since 1.32.0, so a module `Appx` that any program of the user had put there ran with administrator rights. [VERIFIED on the test PC: the module path of such a process] The command now sets the module path to the folder in System32 before it loads anything.
- R-395 (fault). A tool without a window writes in the OEM code page of Windows, and Palisade read it in the encoding of its own console. In a terminal set to UTF-8, names with letters outside ASCII came out wrong. It reads the OEM code page now.
- R-396 (fault). `Install-Palisade.ps1 -Destination` with a relative folder went to the folder the process had started in, not to the current one.

### What changed: what a change does

- R-397. A service gets its start type before it is stopped, so one that does not answer to the stop is off after the next restart. One that has to run and be Disabled (a journal can hold that state) goes through Manual, as Windows starts no disabled service.
- R-398. The settings of one plan act on each other, so their order counts. Services that need others are stopped before them and started after them. With a lockout threshold of 0, Windows neither shows nor accepts the lockout duration and the reset time: the threshold is written first when it goes up and last when it goes to 0, and the order of the other two follows the duration Windows holds. A duration that comes to light with the new threshold and is long enough stays: writing the recommended 15 minutes would shorten the 30 that many PCs have stored.
- R-399. The review warns, and leaves the row unticked, before the built-in Administrator is disabled when no other enabled account is an administrator, and before the SSH server is stopped or its traffic blocked in a session over SSH.
- R-400 (fault). Settings made of flags (NTLM session security, audit subcategories) were written with the recommended flags alone, which took others away. The flags that are set stay, and more flags than recommended pass.
- R-401 (fault). A DWORD of 0x80000000 or more is a negative number in .NET, so it was below every limit. Two QWORD values that differ in their last digits, and two REG_NONE values, counted as equal, so a change between them was "already in place".
- R-402. `-Restore` and `-Replay` refuse a change file without a change in it, `-ExportJournal` a name that its own report would replace, and `-Apply` warns when the journal it writes to has a broken chain.

### What changed: the command line

- R-403 (fault). `powershell.exe -File Palisade.ps1 -ListToggles` printed nothing: PowerShell holds back the first rows of a table to fit its columns, and `exit` threw them away.
- R-404 (fault). `-Include A,B` and `-Exclude A,B` after `-File` arrive as one text and matched nothing. They are taken apart. A name in `-Exclude` that nothing knows ends an `-Apply`: what it was to keep out would have been applied.
- R-405. A value without a parameter name is refused, folders to write to are made before the scan and not after it, and `-Snapshot` over the file of `-CompareTo` is refused.
- R-406. In PowerShell 7 `-WhatIf` printed seven lines "What if: ... Set Alias" from the modules of Windows before its preview.

### What changed: checks that answered wrongly

- R-407 (fault, `RA-RDPTLS`, `RA-WINRMAUTH`). Windows takes the setting of the program while the policy is not set, and the checks took the default instead. `winrm set` and the Remote Desktop listener are read, and an encryption level of 4 (FIPS) passes. Windows keeps the settings of the WinRM service from standard users: without elevation those two rows say that they need it, and a plan offers them.
- R-408 (fault, `EXEC-WSH`, `AV-AMSIWSH`). The 32-bit script host reads a key of its own (WOW6432Node), so scripts still ran in it.
- R-409 (fault, `NET-POINTPRINT`, `NET-SPOOLRPC`). Two protections of the print spooler became the default in August and September 2021. An older build passed without them. `NET-SNMPFEAT` knows the optional feature SNMP of Windows 10 1803 and older.
- R-410 (fault, `PRIV-ADMINPROT`, `RA-RDPLOCKDISC`, `NET-ANON`, `MSB-10701` to `MSB-10703`, `MSB-10003`, `MSB-10662`, `MSB-10315`, and the rights that are denied). They did not count 26H1 or 26H2, did not leave out Windows Home, failed on a value stricter than the recommended one, or asked for an account that an older Windows does not have. A right denied to more accounts than the baseline names passes.
- R-411 (`UPD-LIFECYCLE`). The extended security updates for LTSC and IoT Enterprise LTSC releases are known. [INFERENCE: that a licence is named as for Windows 10]
- R-412 (fault). The list of installed updates came from a cmdlet without a time limit; a Windows Update service that does not answer held the scan for good, and Stop with it. It is read beside the scan, with the limit of every other read, from the class behind the cmdlet, so that the process can end as well.
- R-413 (fault, `DATA-RECALL`, `DATA-RECALLEXPORT`). `dism.exe /Get-Features` leaves features out: on the test PC Remote Desktop Connection, which is on, and Recall, which `/Get-FeatureInfo` and the DISM cmdlet know. `Win32_OptionalFeature` leaves out the same two. A Copilot+ PC could so pass "Recall is not on this PC" without its settings being read, and a snapshot taken in PowerShell 7 differed from one of Windows PowerShell on an unchanged PC. The list comes from the cmdlet in a Windows PowerShell process now, 9 to 10 seconds in the background where dism.exe took 6 to 7; dism.exe is the way out when that fails, and a feature that is not in its list then counts as not known. Without elevation nothing lists the feature for certain, so a neural processor, or a note of Windows that Recall was turned on, lets its settings be judged. [INFERENCE: that every Copilot+ PC registers its neural processor in the device class ComputeAccelerator]

### New checks

Protections that monthly updates turned on since 2024, each with a value that switches it off again. Such a value is the finding, and hardening removes it.

- R-414 (`RA-RDPFILEWARN`, `RA-RDPUNSIGNED`; ATT&CK T1566.001). The warning before an `.rdp` file connects (April 14, 2026), and the policy that blocks unsigned ones. [VERIFIED: https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/understanding-security-warnings, https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/manage-rdp-file-security-settings-with-group-policy]
- R-415 (`PRIV-MSIREPAIR`; ATT&CK T1548.002). Repairing an MSI package asks for administrator rights. [VERIFIED: https://support.microsoft.com/help/5043080]
- R-416 (`NET-TDI`; ATT&CK T1068). Network transports that did not register are blocked (July 14, 2026). [VERIFIED: https://support.microsoft.com/help/5106257]
- R-417 (`EXEC-REMOTEICON`; ATT&CK T1187). Explorer loads no icons from other PCs (June 2026). [VERIFIED: https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/06/custom-folder-icons-or-localized-folder-names-might-not-appear-after-installing-the-june-2026-window]
- R-418 (`PLAT-CLFS`; ATT&CK T1068). Common log files are checked before Windows reads them (24H2). [VERIFIED: https://support.microsoft.com/help/5056852]
- R-419 (`EXEC-MSIXSS`, `NET-NTLMLOG`; 24H2). SmartScreen for app packages from the internet, and the log of who still uses NTLM. [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-applicationmanagement, https://support.microsoft.com/en-us/servicing/os/windows/2025/07/overview-of-ntlm-auditing-enhancements-in-windows-11-version-24h2-and-windows-server-2025]
- R-420 (`EXEC-BATCHLOCK`; ATT&CK T1059.003). A batch file cannot be changed while it runs. [VERIFIED: https://support.microsoft.com/help/5083631]
- R-421 (`NET-IPPCERT`, `PLAT-WINRETRUST`; in no profile, both have a high impact). The certificate of IPP printers, and the recovery environment asking for the BitLocker key (CVE-2026-45585). [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers, https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-45585]
- R-422 (`UPD-PAUSED`; read-only). Windows Update is paused, and until when. [VERIFIED: https://learn.microsoft.com/en-us/windows/deployment/update/waas-configure-wufb]

### What changed: what the scan finds

- R-423 (fault, `PERS-SERVICES`). ZTHELPER, a service of Windows 11 26H2, was High as a hidden service without elevation, because its Parameters key denies reading. A refused read is no finding: the service is listed as not judged, and the check needs elevation there.
- R-424 (services). The DLL of a per-user service is read from the service it was made from; program, start mode and account of a service Windows keeps back come from the registry; tasks that run as LOCAL SERVICE were passed over on a Windows in another language; and a folder that does not exist and that standard users can create is High for a service or task whose program would be in it (ATT&CK T1574.010).
- R-425 (fault, `PERS-RUNKEYS`, `PERS-SHORTCUTS`; ATT&CK T1027.012). `WScript.Shell` reads shortcuts in the code page of Windows: other letters in the name or the target came back as question marks, or as a letter that looks alike, so another file was rated. It gives at most 1,023 characters of the arguments, so a command behind a thousand blanks was not seen. The shell of Explorer is no way out: it follows a folder that is itself a shortcut, to a server too. A shortcut is now read by its bytes, in the format Microsoft documents, and nothing but the file is opened. One that hides its command behind 200 or more blanks is High. On the test PC the new reader and `WScript.Shell` give the same target and arguments for all 193 shortcuts. [VERIFIED: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/16cb4ca1-9339-4d0c-a68d-bf1d6cc0f943] [INFERENCE: the layout of the items in its list, which that document leaves open; the versions 3, 7, 8 and 9 of the block with the long name are known]
- R-436. The startup tasks of Store apps are listed. A shortcut to a Store app counts as one only when the package is installed, and what it hands to the app is rated.
- R-426. The interpreters node, Python, Java, Perl, Ruby, PHP, Deno, Bun, AutoHotkey and AutoIt are rated by the file they are given, also under the names of their versions (`python3.12.exe`, `AutoHotkeyU64.exe`).
- R-427 (fault). One registry value that is not a number ended a whole part of the inventory (`LoadAppInit_DLLs`, the shadowing rule), and one pipe name that Windows PowerShell 5.1 cannot read left `PERS-PIPES` unanswered. A network read that failed kept `PERS-EVASION` from reading the start options of Windows.
- R-428 (`PERS-ADS`). A stream was read by lines: one without line breaks whole, whatever its size. The first 64 KB are read and searched in full, and a stream longer than that is not taken for an ordinary one by its name. In `Zone.Identifier` only the lines Windows and browsers write are passed over; a script after `ab=1;` or after a lone carriage return was passed over with them. Windows PowerShell lists no streams of a folder, and did not say so: they come from `dir /r` there.
- R-429 (fault, Remote Desktop shadowing). A computer policy that asks the user decides over the other two places, and the hiding places reported those. An empty text there is no 0.
- R-430. A process that started later than its "child" is not its parent (Windows gives process ids out again). A drive share such as `C$` that Windows did not mark as its own was made by somebody and can be removed. `ExtensionSettings` is also read as one key for each extension. Protocol, port and addresses of the firewall rules come from the registry when the cmdlets refuse them. A signed program with a name like one of Windows is Medium instead of High only in the Program Files folders of this PC: anyone can make a folder of that name on another drive.

### What changed: reports and the window

- R-431 (fault). A report of the Microsoft baseline alone said "Findings to act on (0)" above its failed rows. It counts them, and a full report, whose counts leave the baseline out, says so. The categories have the order of the catalog in every PowerShell. An address in a Markdown report is no link.
- R-432 (fault). On a small screen or at a large scale the window opened with its title bar above the edge. It opens no larger than the screen, and can be made that small.
- R-433 (fault). The timer of the window opened a review over a message box. "Close anyway?", asked before that review and answered after it was applied, ended Palisade in the middle of the changes. No review opens while a box is open, and the question is asked again when changes are being applied by then.
- R-434 (keyboard and screen reader). The keyboard stays where it was after a task and after a list is filled again. Rows, boxes and 22 controls have a name for a screen reader.
- R-435 (security). A row copied with Ctrl+C got no protection against a spreadsheet that runs a cell as a formula, as the CSV files have. A line break in a cell becomes a blank, because what follows it would be a cell of its own.
- R-437 (fault). On a PC whose only display adapter is the Microsoft Basic Display Adapter, as on the test PC now, the window stayed white for as long as it was open, with two processor cores busy. 1.33.0 does the same, and so does a WPF window of ten lines that has nothing of Palisade. Windows reports such an adapter as able to draw (rendering tier 2). Palisade reads whether an adapter runs on that driver and then lets WPF draw in software; the window and its dialogs are drawn, and it does not animate there. [INFERENCE: that this holds for the driver, not only for the virtual display adapter of this VM]
- R-438. After a search of several terms was cleared, the status bar still told how many checks it had found. It shows again what it showed before.
- R-439 (fault, found by applying and undoing 462 changes on the test PC). An undo said that 21 changes of Defender had not taken effect, though they had. While a policy is set, Defender uses and reports its value, whatever the preference says; the undo wrote the preferences first, read the policy back, and took the policies away later. Policies of Defender that go are taken away first now. Defender followed a policy value within 0.1 seconds on the test PC.
- R-440 (fault, `PERS-POLICY`, found the same way). With the policies of the baseline for Defender set, Defender denied administrators its key `Policy Manager`, and went on doing so for minutes after the policies were gone. Every scan in that time ended with an error for `PERS-POLICY`. Which of the 34 policies does it was not found; hiding the exclusions (`MSB-11059`) alone does not. None of the rules looks there: that key holds what Intune sets. A rule that names a key to its end says nothing of the keys below it now, so such a key is named in a note and the check has its answer. [VERIFIED: https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-settings]

### Cleaned up

- `tools/compact.py` encoded the whole script again for every syntax node: the proof that both builds are the same takes seconds, not minutes. Unused parameters are gone (`Invoke-PlItemCommand`, `Get-PlNotEffectiveHint`), stale comments are corrected, and rows get their fields without `Add-Member`, about a millisecond for each call on the thread of the window.
- `tools/bindcheck.py` and `tools/netcheck.py` know the new helper and three COM methods.

### Decided

- **Looked at and not added:** blocking NTLM outright, the Event Log RPC policy, the CAPI override for smart cards, the BitLocker PCR policy, Machine Identity Isolation and the agent connectors of Windows 11: each either breaks common setups or has no documented value that a scan can judge.
- **PowerShell 7 has the same fault as R-394 in its own compatibility layer:** a module loaded with `-UseWindowsPowerShell` can come from the Documents of the user. Palisade loads the modules it needs in its own process, so only a module missing from this Windows would go that way.
- **`MSB-10302` and `MSB-10667` stay as Microsoft's baseline has them,** also where an older release cannot meet them.

### Checked

**On the Windows 11 test PC** (Windows 11 Enterprise 26H2, build 26300.10251, x64, a VM), in Windows PowerShell 5.1 and PowerShell 7.7.1. Windows 10 was left out, as asked.

- The fifteen Pester suites, elevated: 7,857 passed, 0 failed, 6 skipped in Windows PowerShell 5.1, and 7,861 passed, 0 failed, 2 skipped in PowerShell 7.
- `tools/build.py`: exit 0, 650 checks, 805 functions and 0 findings from every check and harness. The two builds have the same syntax tree (807,701 nodes). `tests/combo_harness.py`: 482,836 combinations, 339,324 round trips, 0 problems.
- Full scans of 1.33.0 and 1.34.0, elevated and as a standard user. Elevated, in both PowerShells, 1.34.0 has an answer for all 650 checks. The two PowerShells give the same status for each, and the 638 checks both releases have differ in three: `MSB-10701` to `MSB-10703` are N/A on a PC that is in no domain.
- As a standard user, both PowerShells give the same status again. Four more checks differ from 1.33.0. `PERS-ADS` and `PERS-EVASION` say that they need elevation, and `PERS-MASQUERADE` that it saw only a part, where they passed on what could be read. `PERS-SERVICES` no longer calls the service `ZTHELPER` hidden, which only denies standard users its key. The three without an answer are the same as before (`PERS-IFEO`, `PERS-POLICY`, `PERS-REGHIDE`): Windows denies reading keys of Defender.
- The time of these scans, one run each beside the test suites: elevated, 83 seconds with 1.33.0 and 72 with 1.34.0 in Windows PowerShell 5.1, and 57 in PowerShell 7; as a standard user 91, 71 and 53.
- The preview of each of the nine profiles, `-Check`, `-Toggle`, `-ListInventory`, `-Snapshot` and `-CompareTo`, in both PowerShells: exit 0, nothing written to the settings of Windows.
- The new shortcut reader against `WScript.Shell`: the same target and arguments for all 193 shortcuts of the PC, and no error from 600 damaged copies.
- The window itself, without elevation, used by a program through UI Automation: a scan, every tab, both searches, the details of a check, About, the export dialog, another theme and closing. This found R-437 and R-438.
- Settings applied and undone, elevated, in Windows PowerShell 5.1: 462 changes of 402 checks, those of the baseline and of the curated checks without Remote Desktop, the built-in accounts, `AV-RTP`, `PRIV-ADMINPROT`, Windows features and apps. 460 were applied and 2 were set already; 400 of the 402 checks passed, and `PLAT-CG` and `PLAT-HVCI` said that they wait for a restart, which was not done. The undo put back all 460. After it every one of the 650 checks read as before, the snapshot of Palisade showed no difference, and neither did a record of about 80,000 lines made without Palisade (registry, services, security and audit policy, Defender, firewall, SMB, event logs), but for what Windows writes itself and 116 empty keys, which stay as decided in 1.14.0. Done twice: the first time found R-439 and R-440, and the numbers are those of the second, with both corrected.
- `PERS-POLICY` while Defender kept its key locked: an error with 1.33.0, Pass with a note that names the key with 1.34.0.

The code was reviewed in two rounds; what the second found in the changes of the first is part of the entries above.

**Not done:** a restart with the settings applied; applying and undoing in PowerShell 7; the settings the test left out; Windows 10; a PC in a domain or managed by Intune; a language other than English; and Windows 11 on ARM64, which the workflow on GitHub covers once there is a pull request.

## 1.33.0: change reports that open, and a second review of the whole script

Asked for: "change reports dont seem to generate", and a check of all the code for security, speed and what was missed. It builds on 1.32.0.

### The change reports

- R-338 (fault). A change report was written, and then could not be opened: the browser said that there is no such file.
  - The reports are in `%ProgramData%\Palisade\Reports`, where only administrators and SYSTEM may read. The window opened them through the shell. Edge and Chrome start themselves again without administrator rights, so the page ran as the person at the desktop, who may not read that folder, and Chromium reports a file it may not see as `ERR_FILE_NOT_FOUND`. [VERIFIED: https://chromium.googlesource.com/chromium/src/+/refs/heads/main/base/win/elevation_util.cc, https://chromium-review.googlesource.com/c/chromium/src/+/6515318]
  - Shown on Windows Server 2025 and Windows 11: with the permissions as released, a reader without administrator rights got "access denied", the shell 0x80070005 and Edge `ERR_FILE_NOT_FOUND`; with an entry to read this one file, all three opened it.
  - Now the person at the desktop gets that entry when a report is opened: reading, one file, not the folder. Windows does not check the folders above the file for an account that has the right to bypass traverse checking, which every user has by default. [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants] The next start takes the entry away.
  - When it cannot be opened, the window says why and where the report is. Up to 1.32.0 nothing was said.
- R-339 (fault). When a report could not be written, a line in the log was the only sign of it. The summary after a change says it now, and the message in the status bar after a change from one row says that the Changes tab has the report.
- R-340 (security). The data folder opened in File Explorer. Explorer runs without administrator rights, and on a folder it may not read it offers "Continue", which gives the account of the user Full Control of the folder and everything in it for good. [VERIFIED: https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/dont-have-permission-access-folder] From then on every program of that user could change the journal, the profiles and the files an elevated Palisade works with. The way around the first fault that suggests itself was the button that did this.
  - The folder is now shown in the Open dialog of Palisade, and a file chosen there opens as above.
  - Each start takes such entries away, on the folders and on the files in them, and writes to the log which account had them. The files in Quarantine keep theirs, as they are put back with them. On a file only the entry of a person's account goes: a file put there meanwhile can be a second name of a file of Windows, which must keep its entry for Users.

### What changed: security of the window

- R-341 (ATT&CK T1548.002). An elevated window opened reports, Settings pages, Control Panel, consoles and folders through the shell, which looks up in the registry of the user what to start. Every program of that user can write there, and what it wrote would have run with administrator rights; the class of folders is a known way past User Account Control. [VERIFIED: https://github.com/hfiref0x/UACME] R-307 refused one of these classes.
  - Reports, Settings pages and Control Panel are opened by the desktop, without administrator rights. [VERIFIED: https://devblogs.microsoft.com/oldnewthing/20131118-00/?p=2643] There is no way back to opening them elevated when that fails: the window says so.
  - Consoles, Registry Editor and Notepad are started by their full path, without the shell.
- R-342 (ATT&CK T1574). DISM copies a part of itself with its DLLs to the Temp folder and runs it there, and the Temp folder of the user is open to every program of that user. The tools an elevated Palisade starts, and the DISM cmdlets, use the Temp folder in the data folder. [VERIFIED: https://seclists.org/bugtraq/2016/Jul/110] `%TEMP%` in a command line the scan reads still means the folder of the user.

### What changed: the window

- R-343 (fault). Closing the window during Apply ended the batch wherever it was: a setting could be written and not be in the journal. The window now closes when the change it is making has ended and is journaled, and leaves the rest of the batch undone.
- R-344. The messages of a restart that was refused went to a console that the window hides. They are in the log. After a scan of the settings only, the cards that still show the inventory of an earlier scan say so.
- R-345 (speed). The inventory list was filtered three times when a scan had ended. It is filtered once.

### What changed: the journal, restore and replay

- R-346 (fault). One file of a change report that could not be written cost the others. The report, the table and the change file are written on their own, and the summary says in one sentence what is missing and why, on the command line too. A change whose journal entry could not be written stays in the report, marked as not in the journal.
- R-347 (fault). Restore took the first entry of a setting also when that attempt had failed and changed nothing, so the later change was not undone. It takes the first entry that changed the setting.
- R-348 (fault). When Windows switched off a feature together with another one of the same batch, the second was recorded as already in place, and a restore left it off. It is recorded with its state from before the batch. [INFERENCE: that Windows switches off what depends on a feature] A change that was written and could not be read back counts as made, so it can be restored.
- R-349 (security). An export could be saved over the change journal, or over the file it was read from, and left only the selected entries there in a chain that looks intact. Both are refused, and an export replaces another file only when it is complete.
- R-350 (fault). A last journal line cut short by a power loss still begins with a hash. New entries continued from it, and all of them were untrusted. The hash of the last line is checked now, and a damaged journal is kept under a name of its own, never over an older one.
- R-351 (security, ATT&CK T1565.001). A change file that an elevated Palisade saves on the desktop belongs to Administrators, and was trusted for that, while every program of that user can change it. The chain has no key, so whoever can write the file can write one that fits. Who may write to the file counts now, read through the handle its lines come from. [VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.io.filestream.getaccesscontrol?view=netframework-4.8.1]
- R-352 (fault). After the clock was set back, a restore could take a later entry for the earliest and write back the wrong value. The journal goes by the order of its lines. A change file still goes by time, as its lines can stand in any order.
- R-353 (security). A row from a change file started ticked when the check already failed and the row made it worse, when it switched off a service or a task, when it deleted a value that sign-in needs (Winlogon Shell and Userinit [VERIFIED: https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/cannot-log-on-windows], the Startup folders [INFERENCE]), and when it wrote another registry type than the setting has, which Windows may ignore. [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-reggetvaluew] Such rows start unticked and say why. In the journal of this PC nothing changes.
- R-354 (security). A plan that takes hardening back showed the side effects of the hardening, and not that it lowers protection. It says so, and asks once more. In a profile file that does not ship with Palisade such rows start unticked.
- R-355 (security). A change file could name any check for its entry, so `-Include` with that check ticked something else. The check comes from the setting now. Hidden characters of profiles and change files are written out on the command line.
- R-356. A setting that one side of a comparison could not read was shown as a difference, and one that neither side could read as agreement. It is listed as "Not compared". Policy and startup keys that deny reading or lie too deep are counted, with one example.
- R-357 (fault). Values of the types REG_BINARY and REG_NONE, and an attack surface reduction rule that is "Not configured", could be recorded and not written back. [VERIFIED: https://learn.microsoft.com/en-us/defender-endpoint/enable-attack-surface-reduction] They can. A value of a type .NET has no name for says that it cannot be undone.

### What changed: reports, installer and speed

- R-358 (fault). A part of the inventory that could not be read was named only in the log and in the checks it feeds. A report of that part said "Nothing was listed.", and the audit policy, which feeds no check, was left out without a word. The HTML, Markdown and text reports name the part and the reason, at the head and in its section, the JSON has `inventoryErrors`, and the window says after a scan which parts were not read in full.
- R-359 (fault). A console tool can end while a program it started keeps its output open. Palisade waited for the end of that output without a limit, and the scan or the change with it. It gives up after the time limit of the tool, with at least five seconds for what is already there, and says why. [VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.process.waitforexit]
- R-360 (fault). The Start menu shortcut ran Palisade in the installed folder, and Windows does not delete the current folder of a running program. [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setcurrentdirectory] An uninstall with Palisade open deleted the files, stopped, and left the shortcut and the entry in Settings; the next one refused the empty folder. The shortcut starts in System32 now. The uninstaller removes everything else, says that the empty folder is left, and can be run again.
- R-361 (fault). A shortcut that could not be made ended the install with exit code 1, after the files were in place and before the entry in Settings was written. The entry is written first, and a missing shortcut is a warning.
- R-362 (security). R-302 says that the installer and the uninstaller set `SystemRoot` to what Windows answers. They did not. They set `SystemRoot`, `windir` and `ProgramFiles` now, which decide what goes into the shortcut and the command that uninstalls. [VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.environment.specialfolder]
- R-363 (fault). With Thai, Saudi Arabic or Persian settings the day of the install in Settings had the year 2569, 1448 or 1405. It is in the Gregorian calendar.
- R-364 (speed). The change journal is read a hundred entries at a time, and the hash is still taken over the text of each line. With the parser of Windows PowerShell 5.1 and PowerShell 7.5, 5,000 entries took 0.52 s of processor time and not 0.94 s, measured in PowerShell 7.4 on Linux. [INFERENCE for Windows PowerShell 5.1] In PowerShell 7.0 to 7.4, which need a reader of Palisade's own, the same entries took 1.4 s and not 5.1 s.

### What changed: checks that answered wrongly

- R-365 (fault). A registry value with the right data under another type passed, though a program that asks for a REG_DWORD gets an error for a REG_SZ. [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-reggetvaluew] It warns and says why, and hardening writes the right type. Palisade wrote such values itself: 40 baseline values are text in Microsoft's package and were written as numbers (`ScRemoveOption`, the FeatureControl keys of Internet Explorer, the attack surface reduction rules). A PC hardened with an earlier version shows a warning for them until the baseline is applied again. [VERIFIED: https://www.microsoft.com/en-us/download/details.aspx?id=55319]
- R-366 (fault, `RA-RDP`, `RA-RDPNLA`, `RA-ASSIST`, `NET-NBTNS`). Windows reads a Group Policy value first, and the local one only while no policy is set. The checks read the local value alone: a policy that allowed Remote Desktop passed, and one that switched it off failed. The policy value is read, and corrected when it is weak; Palisade never adds one. [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices]
- R-367 (`RA-RDP`). Over Remote Desktop, going back to the Windows default can remove the policy that keeps the session possible. That row starts unticked with the lockout warning.
- R-368 (fault, `AV-EXCL`). A policy can hide the exclusions of Defender from administrators, and the Microsoft baseline sets it. The check read that as no exclusions. It warns, and names the command that asks about one path. [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp]
- R-369 (fault, `EXEC-SMARTSCREEN`, `NET-SMBGUEST`). With no policy set, SmartScreen switched off in Windows Security, and guest logons allowed with `Set-SmbClientConfiguration`, passed. Both are read. [VERIFIED: https://learn.microsoft.com/en-us/windows-server/storage/file-server/enable-insecure-guest-logons-smb2-and-smb3] [INFERENCE: that Windows Security keeps its switch in the value `SmartScreenEnabled`]
- R-370 (fault, `UPD-POLICY`). `AUOptions` = 1 switches automatic updates off and was not read. [VERIFIED: https://learn.microsoft.com/en-us/windows/deployment/update/waas-wu-settings]
- R-371 (fault, `AV-CFA`). Mode 3 of controlled folder access blocks only writes to disk sectors, and lets programs that are not trusted change files in protected folders. It no longer passes. [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender]
- R-372 (fault, `PLAT-HVCI`, `CRED-LSAPPL`). Memory integrity and LSA protection that run without their registry values pass: Windows, the maker of the PC or a policy turned them on. [VERIFIED: https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-hvci-enablement] A value of 0 still fails.
- R-373 (fault, `PLAT-SBCERT`). `UEFICA2023Status` decides. `WindowsUEFICA2023Capable`, which Microsoft keeps for reference only, made PCs fail that have the new certificates. [VERIFIED: https://support.microsoft.com/help/5068202]
- R-374 (fault). Nine baseline settings failed on a PC that was set stricter, and the plan offered the weaker value. The stricter values pass.
- R-375 (fault). The checks of Defender were not applicable when another antivirus was registered as on, also while Defender was the one that protects the PC. What Defender says of itself decides.
- R-376 (`NET-NTLMV1SSO`). Not set passes from the update of October 13, 2026 on, which made blocking the default, and warns before it. [VERIFIED: https://support.microsoft.com/help/5066470]
- R-377 (fault). A folder of the PATH that is on another computer was called missing, and so was the file of an inventory item there. Palisade does not open such a folder, as that would sign in there, and says so.

### New checks

- R-378 (`NET-NTLMSIGN`, `NET-NTLMSIGNSRV`; ATT&CK T1557.001). Since the update of November 10, 2026 (CVE-2026-118737) Windows offers message signing on every NTLM connection it makes. `ClientAllowUnsignedNtlm` = 1 switches that off again. `ServerRequireNtlmSign` = 1 refuses clients that do not sign, which Microsoft announced as the default of servers for May 2027. [VERIFIED: https://support.microsoft.com/en-us/help/5135557]
- R-379 (`PLAT-REFSREMOVABLE`; ATT&CK T1091). Since the update of October 13, 2026 Windows can refuse to mount ReFS volumes on removable disks. [VERIFIED: https://support.microsoft.com/servicing/os/windows/docs/2026/10/hardening-changes-for-refs-volumes-on-removable-media]
- R-380 (`PERS-USERTOOLS`; ATT&CK T1112). Task Manager and the registry editor are not blocked for the user, which malware does. (Corrected in 1.35.0: this said "without administrator rights". The user can only read the `Policies` key, so writing there takes them.) [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-ctrlaltdel] In no profile, as a kiosk blocks them on purpose.
- R-381 (`AV-PRIMARY`; ATT&CK T1685). Windows believes what an antivirus says of itself, and switches Defender off for one that does not exist. A product that is registered as on and whose program is missing, not signed or part of Windows gives a warning. [INFERENCE: Microsoft does not document the property that names the program]

### What changed: what the scan finds

- R-382 (ATT&CK T1553.002, T1553.004). A file signed with a certificate that anyone can make had the origin "Unknown" (+10) and passed. Its origin is "Untrusted" (+25), the same weight as no signature. A signer whose certificate says Microsoft and leads to a root somebody added to this PC is not taken for Microsoft. `PERS-ROOTCA` shows every root that is not on Microsoft's list. [VERIFIED: https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/trusted-root-certificates-are-required]
- R-383 (ATT&CK T1546.015). A program that runs with administrator rights uses the COM class of the computer [VERIFIED: https://learn.microsoft.com/en-us/archive/blogs/dsnotes/points-to-note-while-registering-and-unregistering-com-components], and a task was judged by the one of the user, which any program of the user can write. For a startup location both are read, and the worse one counts. The assembly of a .NET class is judged wherever its CodeBase points.
- R-384 (ATT&CK T1112). A registry value or key with a NUL in its name ended the reading of its key, so everything after it was missed. It is flagged, and what comes after it is read. Text ends at its first NUL, as it does for the program that uses it.
- R-385 (fault). A file that Windows keeps from the account of the scan was taken for one that is not there, and a profile that could not be opened for an empty one. The check asks for elevation, or stays unanswered.
- R-386 (ATT&CK T1562.009). A service that starts in Safe Mode is judged by what it runs: ServiceDll counts only for svchost.exe, cmd.exe with a command is no program of Windows, and a driver is told by its type, not by a name that ends in .sys.
- R-387 (security, ATT&CK T1187). A user can point Startup, Documents or the Desktop at any server, and an elevated scan signed in there. Such a folder is not opened, and the checks say so.
- R-388 (fault). Lists in the registry were read to 64 names, scripts to 16 KB and registry values to 8 KB, without a word, so anything put in front hid what stood behind it. They are read to 1,000 names, 1 MB and 256 KB, and going past that is said. The part of a script that scores most counts, so a long script of an administrator does not add up to a finding.
- R-389 (ATT&CK T1098.004). The SSH server is judged by the configuration it reads: the options -f and -o of its service, Include files, TrustedUserCAKeys and Subsystem lines. [VERIFIED: https://man.openbsd.org/sshd_config]
- R-390 (ATT&CK T1564.004). A program in a stream called Zone.Identifier was passed over for its name. A stream with an ordinary name and more than 512 bytes is judged by what it holds.
- R-391 (ATT&CK T1552.001). An answer file holds the password for joining a domain directly in Password or MachinePassword [VERIFIED: https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/microsoft-windows-unattendedjoin-identification-credentials-password], which was missed. The mark Setup leaves in place of a password is no longer taken for one.
- R-392 (ATT&CK T1546.008). An accessibility program that is a copy of any program of the LOLBin list is known by its original name, not only by one of eleven.
- R-393 (from the research). App-Bound Encryption switched off in Edge or Chrome [VERIFIED: https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/applicationboundencryptionenabled], the previous warning for Remote Desktop files brought back [VERIFIED: https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/understanding-security-warnings], and Windows Installer allowed to repair listed products without asking [VERIFIED: https://support.microsoft.com/en-us/help/5067315]; Velociraptor, NetBird and QEMU among the remote-access and tunnel tools, each after reports of its use in attacks [VERIFIED: https://blog.talosintelligence.com/velociraptor-leveraged-in-ransomware-attacks/, https://www.sophos.com/en-us/blog/qemu-abused-to-evade-detection-and-enable-ransomware-delivery]; and binary data under `HKCU\Console`, where ValleyRAT keeps its settings [VERIFIED: https://research.splunk.com/endpoint/ac59298a-8d81-4c02-8c9b-ffdac993891f/].

### Decided

- **The report is opened with a right to read that one file, and not copied to a folder of the user.** A copy in the Temp folder or in Documents can be changed by every program of that user before the browser shows it, and a report names every weakness of the PC.
- **`PERS-ROOTCA` warns about every root that Microsoft does not have Windows trust,** the one of a company or of an antivirus that inspects HTTPS too. Each is a real change to what this PC trusts, and only the person at the PC knows whether it is wanted. Its severity is Low; it is High for a root of a known interception tool, and for one that has the name of a root of Windows and is not that root. On both of GitHub's machines it lists seven: two that the images made for themselves, and five development and test roots of Microsoft, which are not among the roots that come with Windows. [VERIFIED: https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/trusted-root-certificates-are-required]
- **LSA protection and memory integrity that run pass, also when the value has been deleted since Windows started.** The next start then ends the protection, and the next scan fails. `PERS-DRIFT` names the deletion at once on a PC where Palisade had set the value.
- **A report is still written on the thread of the window.** 638 checks and 2,400 items took 1.2 seconds as HTML and 3.6 seconds in all five formats (PowerShell 7.4 on Linux, on a busy machine).
- **Looked at and not added:** the state of the Windows Driver Policy, as Microsoft's pages disagree on how long its evaluation lasts (100 hours in KB5083631, 250 hours and 30 days in its article [VERIFIED: https://support.microsoft.com/en-us/windows/hardware/drivers/the-windows-driver-policy]); the history of the Run dialog, which shows what ran and not what starts, and is private; the hooks of Python and of coding assistants, which legitimate packages use as well, so they need a collector and rules of their own.

### Checked

**On GitHub's Windows machines, not yet on the two test PCs.** Written on Linux with PowerShell 7.4.6, and run by `.github/workflows/windows.yml` on Windows Server 2025 (x64) and Windows 11 Enterprise (ARM64), each in Windows PowerShell 5.1 and PowerShell 7, elevated and as a standard user. What is left for the test PCs before a merge: Windows 10, Windows 11 on x64, and the window as a person uses it. Four things need a PC of their own: a change report opened from the window; `AV-PRIMARY` with a real antivirus of another maker, which must stay Pass; `PLAT-SBCERT` on a PC that has the certificates of 2023; and `PLAT-HVCI` and `CRED-LSAPPL` where they run without their values.

- The report test, in all four: a program without administrator rights cannot read a report, reads the one that is opened and cannot change it, and does not see the one beside it. After the next start it is closed again.
- A full scan of 1.32.0 and one of 1.33.0, in all four and as a standard user: the report has all 638 checks, and none that had an answer now ends in an error. As a standard user 7 checks on Windows Server and 12 on Windows 11 have no answer, as with 1.32.0, because registry keys deny reading there. Two answers differ. `PERS-ROOTCA` warns about seven roots that the images of these machines hold (see Decided), and `NET-NTLMV1SSO` passes on a PC with the update of October 13, 2026. No program, driver or startup entry is flagged that was not before.
- The time of these scans, 1.32.0 and 1.33.0, one run each: 62 and 65 seconds on Windows 11 and 42 and 43 on Windows Server in Windows PowerShell 5.1, 33 and 35 and 68 and 68 in PowerShell 7; as a standard user 1 to 4 seconds more than 1.32.0. The first build of 1.33.0 took 74 seconds and not 62 in Windows PowerShell 5.1 on Windows 11, for work it did again for each item: a function call for each registry key, the certificate of a signer decoded for each file, a second look at each file and at each COM class. The workflow now shows how long each part of the inventory takes.
- The installer and the uninstaller, in all four: over 1.32.0, from the installed folder, with a file open, to a link, with a shortcut that cannot be made, and an uninstall while a program runs in the folder.
- The fifteen Pester suites, on both: 7,707 passed, 0 failed, 2 skipped in PowerShell 7, and 7,703 passed, 0 failed, 6 skipped in Windows PowerShell 5.1. As a standard user, all but `tests/Combinations.Tests.ps1`: 5,035 passed, 0 failed, 4 skipped in PowerShell 7, and 5,031, 0 and 8 in Windows PowerShell 5.1.

On Linux:

- `tools/build.py`: exit 0, 638 checks, 780 functions and 0 findings from every check and harness. The two builds have the same syntax tree (769,457 nodes); doccheck 0 findings.
- `tests/combo_harness.py`: 472,508 combinations, 335,908 round trips, 0 problems.
- The fifteen Pester suites in PowerShell 7.4.6: 7,170 passed, 82 failed, 457 skipped. The same 82 fail with 1.32.0 there: they call cmdlets and folders only Windows has.
- New tests: each was run on the code before the fix as well. Most failed there; the others guard what must not change, or call a function that is new.
- PSScriptAnalyzer 1.24.0: no kind of warning that 1.32.0 does not have.

## 1.32.0: a review of the whole script: security, faults, speed

Asked for: a full review with fixes, for security, features and speed, without breaking anything.

### What changed: how Palisade protects itself

- R-302 (security). An elevated Palisade loaded PowerShell modules by name, and the first folder PowerShell looks in is the Documents of the user. A module named `Defender` or `NetSecurity` put there needs no administrator rights, and would have run elevated in place of the one of Windows. [VERIFIED: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_psmodulepath] The path now holds only the module folders of Windows, of the PowerShell that runs, and of Program Files (`Get-PlProtectedModulePath`), and `SystemRoot`, `windir` and `ProgramData` are set to what Windows answers, as a user can set them too. The installer and the uninstaller do the same.
- R-303 (security). `%ProgramData%` lets every user create folders. A junction named `Palisade` there passed the owner test, as the owner read is that of the folder it points at.
  - A data folder, a folder of Palisade inside it, or a journal that is a link, or that belongs to somebody else, is moved aside with a warning.
  - The data folder is created with its permissions in one step. Before, it had those of `%ProgramData%` for a moment.
- R-304 (security). The change review said nothing when an entry of a change file switched off an event log, auditing, or a firewall rule that blocks, and such an entry started ticked. It now starts unticked and says why (ATT&CK T1685.001). Switching a rule that blocks back on no longer counts as weakening.
- R-305 (security). The Startup folder of a person belongs to that person, who can replace a folder on its path with a junction. Moving a file out of it or back would have followed the junction with administrator rights. Such a move is refused, unless the link is in a place that only administrators can change, as with `C:\Users` moved to another drive. Who made the link does not decide: Windows answers with the owner of the folder it points at. A person who moved their own AppData with a junction has to move such a file by hand.
- R-306 (security, installer). An upgrade deleted the earlier install first, so a failed copy left none; run from the installed folder, it deleted its own source. The files are now copied next to the destination, checked, and put in its place, and the earlier install is moved back when that fails. A folder that an antivirus holds open for a moment is tried again for some seconds. A destination that is a link is refused. The uninstaller deletes a link, not what it points at.
- R-307 (security, window). An elevated window opened `ms-settings:` links through a class that the user's own registry can redefine (ATT&CK T1548.002). It refuses while the account has such a class of its own, and says so. Reports in text format open in Notepad by its full path.

### What changed: what the scan finds

- R-308 (ATT&CK T1187). A Run value, a shortcut or a task can name a file as `\\server\share\x.exe`. Reading its signature from an elevated scan signs in to that server with the administrator's account. The inventory now rates such an entry by its text and does not open the file.
- R-309 (detection). The program and the payload of a command line are read more as Windows reads them. [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw] Missed before:
  - a program name in quotes: the rules for `powershell.exe` or `certutil.exe` asked for the bare name;
  - a name without `.exe`: `cmd /c C:\x.exe` was read as a file named "cmd /c C:\x.exe";
  - a path with `/`, `..`, `\\?\` or `\??\`, which had the folder class of another path;
  - a harmless file named first, which hid the one in the risky folder;
  - a program or a payload in an alternate data stream (ATT&CK T1564.004).
- R-310 (detection). A program of Windows that only starts something else, in the Microsoft folder of the task list or as a service, was rated High and still was no finding of `PERS-SERVICES` or `PERS-TASKS`, as its signature is that of Windows.
- R-311 (detection). A Run value with only a file name is looked for in PATH and in App Paths. [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/shell/app-registration] `AppData\Local\Microsoft\WindowsApps` is on every user's PATH and writable by the user; such an entry had no signature, no folder and a score of 0. The alias of a Store app in that folder, such as `winget.exe`, is told from a program put there and is not scored.
- R-312 (detection). Read for the first time: IFEO entries under `UseFilter` (ATT&CK T1546.012), per-user .NET classes whose `CodeBase`, `Assembly` or `Class` differs from the machine's, 32-bit COM classes (T1546.015), and `AuthorizedKeysFile` and `ForceCommand` in `sshd_config` (T1098.004). [VERIFIED: https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration]
- R-313 (detection). Firewall rules whose group name is that of a Windows component were taken for rules of Windows, whatever program they allow. Now the program has to be one of Windows too.
- R-314 (false positive). A file in a Startup folder that is switched off under Startup apps is listed as disabled and is no finding.
- R-315 (coverage). A registry value whose data does not fit its type ended the reading of its key, so one bad value hid every Run entry after it. It is listed as Unknown, and the check says that the key was not fully read.
- R-316 (coverage). A folder with more than 3,000 entries is searched for data streams newest first, and the log says that it was not searched in full.
- R-337 (coverage). One registry key that denies reading ended the whole Persistence part of the inventory, which feeds fifteen checks, the registry walk of `PERS-REGHIDE`, or the parts for remote sign-in, Office and defense tampering. The checks were left unanswered and did not pass, but what the rest of the part would have found was not shown. Any program can deny reading a key of its own user, which holds for a scan that user starts elevated too, and a standard user meets such keys when somebody else is signed in. Such a key now leaves only its own checks unanswered (`Read-PlRegState`). Found by a scan as a standard user on GitHub's Windows 11. No report of malware that does this to blind a scanner was found. [SPECULATION]

### What changed: checks that answered wrongly

- R-317. For kernel debugging, the check of the boot options read BCD element 26000010, which is `detecthal`. Kernel debugging is 260000a0. [VERIFIED: https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bcd/bcdosloaderelementtypes]
- R-318. Two values of the Microsoft baseline were compared as "at least", from the transcription, where only one value is safe. `MSB-10998` (block at first sight) passed with the feature off, and `MSB-10972` (PUA protection) passed in audit mode. [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender#puaprotection, and Set-MpPreference]
- R-319. Stricter settings failed: a hardened UNC path with `RequirePrivacy=1` added, and a lockout duration of 0, which holds until an administrator unlocks the account. The recommended value would have loosened both.
- R-320 (`PRIV-PATHACL`). A folder on the machine PATH that does not exist counted as checked. Where standard users can create it, the check now fails.
- R-321 (`AV-DEFACTIVE`). A Defender platform that reports no running mode, with real-time protection on, is active.
- R-322 (`NET-HOSTS`). The detail shows entries for security vendors and Microsoft first: a block list pushed them past the 30 lines shown.

### What changed: window and reports

- R-323. The Status and Severity columns sort by rank, not by letter. The Kind filter and the selection stay after a re-check. A scan that is stopped or fails puts back what the lists showed. A review that is waiting no longer opens behind About or Export report.
- R-324. An export asks before it replaces a file next to the one chosen: a CSV export writes up to three.
- R-325. An item with a finding is listed also with "Not default Windows only" ticked.
- R-326. A report without the inventory says that it was not read; before, it read as if nothing had been found. The JSON has `inventoryRead`. Addresses found on the PC are not links in the Markdown.
- R-327. Under Thai, Persian and Saudi Arabic settings, file names and reports gave the year as 2569, 1405 or 1448. They are now in the Gregorian calendar.

### What changed: speed

- R-328. Settings are compared with fewer function calls, each of which costs about 0.15 ms in Windows PowerShell 5.1. A hosts file of 100,000 lines, comments in browser settings and long text in reports are read in time that grows with their length.
- R-329. The window builds the inventory list once per scan and hands control back every 60 ms.
- R-330. The build runs the checks and harnesses that do not depend on each other at the same time, up to four. The command-line harness stops testing a wrong variant at the first problem, with the same combinations and the same corpus.

Where a scan spends its time was measured on GitHub's Windows machines, and the largest waits were taken out:

- R-331. The checks that read the list of Windows features run after the inventory. dism.exe takes 4 to 6 seconds for that list on Windows 11, 50 when it is the first call since the start of Windows, and 53 to 62 on Windows Server 2025; the first of these checks used to hold the scan for most of that. The results stay in the order of the catalog.
- R-332. A file is looked at once per inventory: its size and date, its folder class, its streams and its signature are kept while the inventory runs, and looked up again in the next scan. The registry hives are opened once, and only the values a check asks for are read.
- R-333. An event log that is switched off and has no file is empty and is not asked for its size. One that is switched on is always asked: Windows creates the file of 220 to 230 such logs when it is.
- R-334. What every scan waits for starts with it: the Store packages, Quick Assist and `CiTool` in their processes, the installed updates in a second runspace, and the signatures of what processes, services and drivers run in one more thread. The step that needs an answer takes it, waits for the rest of it, or reads it itself as before when it failed. A scan that is stopped ends what is left.
- R-335. The list of processes leaves out the tools the scan started itself, which now run beside it. They are known by the process Palisade holds open, not by name. Of their children only `conhost.exe` and `DismHost.exe` are left out, and only when signed as part of Windows.
- R-336. PowerShell 7 loads each Windows module whose folder is on the module path without listing it first: half a second at the start.

### Decided

- **An independent reading of the finished change** found five faults in it, all fixed before release, each with a test. The worst: without elevation, one key that denies reading (R-268) left 14 checks unanswered instead of two.
- **Only `ms-settings:` links that the account redefines are refused.** The default apps of the user (UserChoice) are not checked: they are signed by Windows, and refusing them would break normal PCs. (Corrected in 1.33.0: UserChoice has a hash, not a signature, and there are public tools that compute it. [VERIFIED: https://kolbi.cz/blog/2025/04/20/userchoicelatest-microsofts-new-protection-for-file-type-associations/] Since R-341 it no longer matters, as nothing is opened through the shell with administrator rights.)
- **A folder too large for streams is a line in the log, not an unanswered check.** A Temp folder with thousands of files is common.
- **Not found, on record:** short 8.3 names, paths relative to an earlier `cd`, a `:$DATA` suffix, and mapped drives, which are opened like local ones. No report of an attack through an IFEO filter was found; the entry is read because Windows honours it. [SPECULATION]
- **The list of dism.exe stays, instead of one call for each feature.** Nine calls took 2.6 to 6.7 seconds, the list 3.7 to 6.1 on Windows 11, where it is now ready before it is needed. `Recall` is also answered differently: the list does not show it, `/Get-FeatureInfo` says "Disabled with Payload Removed". `Win32_OptionalFeature` is quick (0.7 to 2 seconds) but does not know a change that waits for a restart.
- **The detection patterns are not compiled.** `RegexOptions.Compiled` made a scan slower in Windows PowerShell 5.1 and no faster in PowerShell 7.
- The culture is still switched to invariant only for Turkish and Azerbaijani; for calendars other than the Gregorian one only the date format changes.

### Checked

**On GitHub's Windows machines, not yet on the two test PCs.** This release was written on Linux with PowerShell 7.4.6. `.github/workflows/windows.yml`, added with it, runs it on Windows Server 2025 (build 26100, x64) and Windows 11 Enterprise (build 26200, ARM64), each in Windows PowerShell 5.1 and PowerShell 7.6.11, elevated and as a standard user while somebody else is signed in. What is left for the test PCs before a merge: Windows 10, Windows 11 on x64, a standard user at the console, and the window as a person uses it.

- A full scan of 1.31.0 and one of 1.32.0, in all four combinations: the same status for each of the 634 checks and the same findings.
- The same two scans as a standard user: before R-337 the same answers, with 23 checks unanswered on Windows 11. After it 13 are, and 8 on Windows Server. The 10 and 11 answered again belong to the Persistence part, which lists 9 and 13 findings that 1.31.0 did not show there. Such a scan takes from 3 seconds less to 13 seconds more than one of 1.31.0, which gave up on these parts (seven comparisons of single scans).
- The data folder where somebody else left a link, a Startup folder that is a link to `System32`, and the installer (over 1.31.0, from the installed folder, with a file open, to a link, and the uninstaller), in all four: as described above.
- The time of a full scan, 1.31.0 against 1.32.0, in turn on the same machine, the median of three with the files already in the cache. On Windows 11: 37.7 and 26.9 seconds in Windows PowerShell 5.1, and 36.8 and 28.0 in PowerShell 7. On Windows Server 2025, where `dism.exe` alone takes nearly a minute: 112.1 and 68.4, and 78.9 and 65.6. Only times of one job are compared: these machines differ by a factor of two from one run to the next. These scans verified files in three threads; with one, as released, they take as long or up to a second less.
- The same held to two of the four processors of Windows 11: 38.3 and 28.4 seconds in Windows PowerShell 5.1, and 39.8 and 33.1 in PowerShell 7. With three threads 29.4 and 33.7. On Windows Server 2025 in Windows PowerShell 5.1: 119.1 and 70.3, with three threads 71.6.
- The same with the reports in every format, one run each, as the workflow measures it: 96 and 65 seconds on Windows 11 and 129 and 75 on Windows Server in Windows PowerShell 5.1, 44 and 35 and 81 and 64 in PowerShell 7.
- The fifteen Pester suites, on both: 7,300 passed, 0 failed, 2 skipped in PowerShell 7.6.11, and 7,296 passed, 0 failed, 6 skipped in Windows PowerShell 5.1. Those skipped are for the other PowerShell or need a run without elevation. As a standard user, all but `tests/Combinations.Tests.ps1`: 4,663 passed, 0 failed, 4 skipped in PowerShell 7.6.11, and 4,659, 0 and 8 in Windows PowerShell 5.1.

On Linux:

- `tools/build.py`: exit 0, 634 checks, 726 functions and 0 findings from every check and harness. The two builds have the same syntax tree (711,694 nodes); doccheck 0 findings. It took 5 minutes 16 seconds with the suites running beside it, and 8 minutes 45 seconds before the change on the same machine.
- `tests/combo_harness.py`: 408,000 combinations, 292,496 round trips, 0 problems.
- The fifteen Pester suites in PowerShell 7.4.6 on Linux: 6,782 passed, 82 failed, 438 skipped. Each of the 82 also fails on 1.31.0 there, where 83 do: they call cmdlets and folders only Windows has (`Get-CimInstance`, `Get-HotFix`, `Get-NetFirewallProfile`). 289 of the skipped ones replay the startup locations, which needs Windows.
- New tests: 133 in `tests/Regression.Tests.ps1`, 65 in `tests/Speed.Tests.ps1`, three of them for Windows only, 38 in `tests/Protection.Tests.ps1`, one of them for Windows only, and 11 for R-337 in `tests/Hiding.Tests.ps1`, five of them for Windows only. For the work on speed, 22 wrong versions of the code were each caught by `tests/Speed.Tests.ps1`.
- PSScriptAnalyzer 1.24.0: no kind of warning that 1.31.0 does not have.

## 1.31.0: a password required on every local account, and another antivirus in place of Defender

Asked for: two follow-ups to the same security risk register as 1.30.0. On the PC it describes, another antivirus had replaced Microsoft Defender, and the register noted that nothing did behavior-based blocking any more; a scan showed every Defender check as N/A and said no more. And `ACCT-PWREQ` failed on the Windows 11 test PC with no way to fix it from Palisade.

### What changed

- R-300 (`ACCT-PWREQ` can be applied). The check read whether each enabled local account carries the "password required" flag, and could not set it. Its advice, to give each account a password, did not clear the flag either: the account on the Windows 11 test PC had a password and still failed.
  - The check now has a setting for each enabled local account, named by its RID (`Get-PlPwReqTargets`). Applying it sets the flag as `net user <name> /passwordreq:yes` does, with a journal entry per account, and a restore clears it again. [VERIFIED: net user reference: /passwordreq says whether an account must have a password, and the default is yes]
  - A local account setting now has a property, as an event log setting has (`prop`, here `PasswordRequired`). Without one, a setting still enables or disables the account, as `ACCT-ADMIN500` and `ACCT-GUEST` do.
  - A journal entry for the flag may be restored or replayed for an account that exists, rebuilt from its RID alone (`Test-PlTargetAllowed`). Clearing the flag is named as lowering protection. The warning that disabling the account you are signed in with can lock you out is no longer given for this flag, which does not disable anything.
  - The check is in Essential and Strict. "Revert to default" also sets the flag, as `net user` creates accounts with it.
  - Its route is gone, as Palisade now writes the check itself. Its side effects and the note before applying say what it does not do: the password stays as it is.
- R-301 (coverage). A new check, `AV-DEFACTIVE` (Microsoft Defender Antivirus, Medium, read-only). It passes while Defender reports the Normal running mode, which is active. It warns when another antivirus is on and Defender is not active, and names the product and Defender's running mode. It also warns when Defender is passive with no other antivirus on, such as by policy or for Microsoft Defender for Endpoint.
  - Its detail says what does not run without Defender active: attack surface reduction rules, network protection, controlled folder access, cloud-delivered protection and PUA protection. These are the features Microsoft lists as active-mode only. [VERIFIED: Microsoft Defender Antivirus compatibility with other security products, the table of what Defender's mode does to Defender for Endpoint features] It asks to check that the other product covers them, behavior-based blocking (EDR) above all, or to remove it.
  - With a non-Microsoft antivirus, Defender goes into disabled mode on a Windows client not onboarded to Defender for Endpoint, or passive mode with Smart App Control on. [VERIFIED: the same page] The running modes are those Microsoft documents: Normal, Passive, EDR Block Mode. [VERIFIED: Microsoft Defender Antivirus in passive mode] Whether another product is on is read from Security Center as `AV-PRIMARY` reads it. [INFERENCE: the productState decoding is not documented]

### Decided

- **The flag, not the password.** Palisade cannot tell whether an account has an empty password without trying to sign in with one, which would count as a failed sign-in. The flag is what `net user` sets and what the check reads. In Active Directory, Microsoft describes the flag as overriding the password policy when a password is set, and an attempt to clear it failing while the password is empty and the policy asks for a length. [VERIFIED: "Do you allow blank passwords in your domain?", Microsoft PFE blog] For a local account, the same is assumed [INFERENCE]: an account keeps the password it has, an empty one included, until it is changed. The note before applying says to give such an account a password first, and that with a minimum password length (`ACCT-MINLEN`) an empty password can no longer be set. Should Windows refuse to set the flag, the change is reported as failed and nothing else is touched.
- **One setting per account, not one for all.** Each change is reviewed, journaled and restored for the account it was made for. A disabled account has no setting, as before.
- **Essential.** The flag changes nothing for an account that has a password, such as any account that signs in over Remote Desktop, which Windows refuses to an empty password by default.
- **`AV-DEFACTIVE` warns, it does not fail.** Another antivirus is a choice, not a misconfiguration; what Palisade can say is what is lost, and that someone should check the other product covers it. It passes whenever Defender is active, even when another product is also registered as on, as then nothing is lost.
- **Read-only.** Palisade does not install or remove antivirus products.

### Checked

On the Windows 11 test PC: Windows 11 Enterprise 26H2, build 26300.10251, a QEMU VM. This session ran without elevation, as Administrator protection is on there (see 1.30.0).

- `tools/build.py` on the code of this version: exit 0, 634 checks, 688 functions and 0 findings from every check and harness. The two builds have the same syntax tree (665,900 nodes); doccheck 0 findings.
- `tests/combo_harness.py`: 408,000 combinations, 292,496 round trips, 0 problems.
  - The round trips did not grow: the harness counts one only from a stock state that fails, and `ACCT-PWREQ` passes at the default of `net user`.
  - Its write, read-back, default and journal checks ran for each of the 824 Windows variants.
- The new Pester tests, in Windows PowerShell 5.1 and PowerShell 7.7.1 (13 tests):
  - `ACCT-PWREQ` (7):
    - one setting per enabled account, by RID, with its key and label, and none for a disabled account;
    - Fail naming the account, with the change it offers, and Pass once every account has the flag;
    - the arguments given to `net user`: `/passwordreq:yes` and `no`, and `/active` as before;
    - a journal entry for an existing account, rebuilt from its RID; refused for an account that does not exist, a RID below 500, a RID that is not a number, and an entry without the property;
    - clearing the flag named as lowering protection, and no lock-out warning for the account signed in;
    - a plan, its apply and journal entry, and the restore from the journal, end to end.
  - `AV-DEFACTIVE` (6):
    - Pass with Defender active, also when another product is registered as on;
    - Warn with another antivirus and Defender passive, or not answering;
    - Warn with Defender passive and no other antivirus on, a product that is off not counted;
    - Info when neither can be read.
  - Two mistakes of the tests failed the first run: a mock of the account table returned the list as one item, so every account read as disabled; and a wildcard took `[Fail]` for a set of characters.
- Live, without elevation, in Windows PowerShell 5.1 and PowerShell 7.7.1, with the build of this version:
  - `ACCT-PWREQ` had one setting, for the one enabled account (this account): Fail, "Not required". `net user` says the same ("Password required No"), and so does `Get-LocalUser`.
  - `AV-DEFACTIVE` passed: Defender reports the running mode Normal, and no other antivirus is registered.
  - The plan of `ACCT-PWREQ` listed the one change, ticked. `-Apply` without elevation ended with exit 3, and no account's flag changed.
- After the merge, as asked, the rest of the tests ran on the merged code:
  - The twelve Pester suites in full, without elevation: Windows PowerShell 5.1, 6,933 passed of 6,937, 0 failed, 4 skipped; PowerShell 7.7.1, 6,934 passed, 0 failed, 3 skipped. The skipped ones need elevation, or the other edition.
  - Full read-only scans of 1.30.0 and 1.31.0 in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1, without elevation.
    - The six scans of each build gave the same status and current value for every check.
    - 1.31.0 gave the same as 1.30.0, apart from two expected changes:
      - the new `AV-DEFACTIVE`, Pass;
      - `ACCT-PWREQ`, still Fail, now states its value per account: "Not required (this account)" in place of "1 enabled account(s) without a password requirement".
  - The first run of the scans lost the four portable PowerShell 7 midway, as Storage Sense on this PC deletes old files in the temp folder, and the files unpacked from a ZIP keep their old dates. Unpacked again outside the temp folder, the scans ran in full.
- Not run, for want of elevation and of such a PC: setting and clearing the flag on an account of the PC, and a PC with another antivirus. The Pester tests cover both.

## 1.30.0: Intel AMT, and the side effects of Administrator protection

Asked for: add Intel AMT to the checks. A security risk register had listed it for one PC: its management stack was listening there, and nobody knew whether AMT was provisioned.

### What changed

- R-298 (coverage). Palisade had no check for Intel AMT. On Intel vPro PCs, AMT is a remote management channel in the firmware. It works below Windows, where antivirus and Windows logging do not see it. LMS (Intel Management and Security Application Local Management Service) is the Windows service that lets programs on the PC reach it. INTEL-SA-00075 (CVE-2017-5689) describes two flaws. Through a provisioned AMT, a network attacker could gain system privileges. Through LMS, a local user without rights could provision AMT features and gain privileges. Intel's mitigation guide for the advisory gives three steps: unprovision AMT with the tool that provisioned it, disable LMS (`sc config LMS start=disabled`), and confirm that nothing listens on the AMT ports 16992 to 16995, 623 and 664. [VERIFIED: Intel INTEL-SA-00075 mitigation guide, revision 1.2]
  - The new check `PLAT-AMT` (Platform & Boot Integrity, Medium) has one setting: LMS Disabled and stopped. It is in Strict, so also in Developer workstation, Small office and High security.
  - It applies where Windows can reach AMT (`Test-PlIntelAmtPresent`): when LMS is installed, an Intel Management Engine Interface device is present (`Win32_PnPEntity`), or something listens on an AMT port. Elsewhere it is N/A and says so. That covers AMD PCs, virtual machines and Intel PCs without the Management Engine software.
  - Once the LMS setting passes, `Get-PlAmtRuntime` makes the guide's last check: it reads the TCP listeners and UDP endpoints on the six ports (`Get-PlAmtListeners`, once per scan). The check fails when something is listening, and the detail names the port, the address and the process. When nothing listens, the detail says that the provisioning state cannot be read from Windows, and where to look for it: the MEBx or the firmware setup.
  - Harden disables and stops LMS through the service provider, with a journal entry, so restore puts the start type back. Revert to default writes Automatic.
- R-299 (side effects, `PRIV-ADMINPROT`). Before this release was tested, Administrator protection had been turned on on the test PC, with this check, and the PC had restarted. Windows had then made a profile for the separate account it elevates with: `ADMIN_` followed by the user's name. This session had run elevated before the restart and ran without elevation after it, most likely for that reason [INFERENCE]. The side effects said that every elevation asks for Windows Hello or credentials, and that some installers behave differently. They did not say what a person notices first: a program run as administrator is no longer the user's own.
  - The side effects now also say two things. Nothing elevates by itself any more. A program run as administrator runs as a separate, hidden account with its own profile, so it does not see the user's settings, sign-ins, drive mappings or profile folders, and what it saves goes to that profile. The note before applying says the same in short. [VERIFIED: Administrator protection, Microsoft Learn; "Enhance your application security with administrator protection", Windows developer blog: a hidden, system-managed, profile-separated account with its own SID, made at the first elevation; auto-elevation removed] The profile name is the one the test PC shows. [VERIFIED: ProfileList on the test PC]
- Tests. A test of the notes on the inventory (1.24.1) counted the notes of a scan of persistence and found three, not two. The third was the note that other people have profiles on this PC (1.28.0), which came from the `ADMIN_` profile above. That note has tests of its own, so this test now leaves it out, and its result no longer depends on the profiles of the PC it runs on.

### Decided

- **LMS, not AMT itself.** Windows cannot unprovision AMT or turn it off. That is done in the MEBx, in the firmware setup, or with Intel's tools, such as `ACUConfig.exe UnConfigure`, and those tools need LMS running. So Palisade takes Intel's second step and confirms the third. The first step is in the side effects and in "Before you apply": unprovision a provisioned AMT before applying this. [VERIFIED: the guide, "Step 2"]
- **The provisioning state is not read.** From Windows, AMT tells its control mode over WS-Management only after local administrator credentials have been obtained from it, or through the MEI driver in Intel's own protocol. Neither could be tested on the test PCs, which have no Intel ME, and a wrong answer here would be a false pass on the one question that matters. The detail says the state is unknown and where to look. [INFERENCE]
- **The listeners decide, not only the service.** A disabled LMS keeps running until it is stopped, and other programs do what LMS does. The guide names MicroLMS, which is part of MeshCentral. [VERIFIED: the guide, "What are alternate LMS"]
- **A read that failed does not make the check N/A.** If neither the devices nor the ports can be read, the check is evaluated, and the error shows.
- **Strict, not Essential.** Disabling LMS stops local AMT management that some organizations use, such as Intel SCS and vPro management agents. Such management is rare on home and small-office PCs.
- **Revert to default writes Automatic.** That is the start type the Intel installer gives LMS [INFERENCE]. Windows itself has no default for a service it does not ship.

### Checked

On the Windows 11 test PC: Windows 11 Enterprise 26H2, build 26300.10251. It is a QEMU VM with no Intel ME. This session ran without elevation: Claude Code was no longer running as an administrator.

- `tools/build.py` on the code of this version, R-299 included: exit 0, 633 checks, 686 functions and 0 findings from every check and harness. The two builds have the same syntax tree (661,554 nodes); doccheck 0 findings. `tests/combo_harness.py`: 407,176 combinations, 292,496 round trips, 0 problems.
- The new Pester tests, in Windows PowerShell 5.1 and PowerShell 7.7.1 (7 tests):
  - N/A with its reason without the Intel software.
  - Fail with LMS Automatic and running, and the change it offers.
  - Pass with LMS disabled and nothing listening.
  - Fail, naming the program, when something listens while LMS is disabled.
  - Pass without LMS when nothing listens, and Error when the ports cannot be read.
  - How the Intel software is found, including when a read fails.
  - The listener lines, read once per scan.
  - Also, the test that names what a check needs now includes `PLAT-AMT`. The suites that take every program as installed also take the Intel software as installed.
  - The first run of the presence test failed, through a mistake of the test: a mock with a parameter filter wins over a later one without, so LMS stayed "installed". Each mock now reads a variable.
- Live, without elevation, in Windows PowerShell 5.1 and PowerShell 7.7.1, with the build of this version:
  - As the PC is, the check is N/A with its reason. `Test-PlIntelAmtPresent` took 1,500 ms in a new 5.1 process, most of it the first CIM call, and 559 ms in 7.7.1.
  - A PowerShell process listening on 127.0.0.1:16992 made the check apply. The LMS row passed as not installed, and the check failed, naming `TCP 16992 on 127.0.0.1 (powershell, PID ...)`.
  - With the listener stopped, the check was N/A again, and nothing was left listening.
- The twelve Pester suites, without elevation, with the build of this version:
  - Windows PowerShell 5.1: 6,916 passed, 0 failed, 4 skipped, of 6,920, in 3,362 s.
  - PowerShell 7.7.1: 6,917 passed, 0 failed, 3 skipped, of 6,920, in 967 s.
  - The skipped tests need elevation or the other PowerShell.
- Full scans of 1.29.0, 1.29.1 and this version, each in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1, without elevation: 18 scans, each exit 0.
  - All 18 agree on the status and the current value of each of the 632 earlier checks: 139 Pass, 376 Fail, 5 Warn, 17 Info, 18 N/A, 74 that need elevation, and 3 Error. The 3 are reads refused without elevation (`PERS-IFEO`, `PERS-POLICY`, `PERS-REGHIDE`), said as errors, not taken as safe.
  - The one difference: this version adds `PLAT-AMT`, N/A in all six PowerShells, with its reason.
- Not run, for want of elevation: disabling and restoring LMS on the PC itself, and the elevated Pester runs and scans. The write goes through the service provider that `NET-SSDP` and the other service checks use. The Pester suites and the combination harness cover planning, harden, restore and replay of the new target.

## 1.29.1: search for several checks at once

Asked for: a way to search for check ids and quickly turn their settings on and off, after checking a security risk register against the catalog: the register's Windows items map to about a dozen check ids.

### What changed

- R-297 (usability). The search box of Security settings looked for what was typed as one piece of text, so a list of ids, `LOG-SBL, NET-LLMNR`, found nothing, and Quick hardening had no search box: its switches were found by scrolling. Several checks could be planned at once by id only from the command line, with `-Check`.
  - `Get-PlSearchTerms` splits a search into terms. Commas, semicolons, tabs and line breaks always separate them, so a column of ids pasted from a spreadsheet works. Spaces separate them only when every word looks like a check id (letters and digits joined by hyphens), so `LOG-SBL NET-LLMNR` is two terms and `screen lock` is still one phrase. `Test-PlSearchMatch` shows a row that holds any term, as a part of its text, case ignored, as before for one term.
  - Security settings: with two terms or more, the status bar says how many checks are shown for how many terms, names each term that matched no check of the last scan (a mistyped id, or one that is not in this version), and says that Ctrl+A selects them all for Harden selected or Revert selected. The list already took several selected rows; Harden selected and Revert selected plan them in one review.
  - Quick hardening has a search box, over the switch name, the check id, status, severity and current value, with the same terms and the same status line. The rows are kept apart from the filtered view (`$script:Ui.ToggleRows`), so a tick given on another tab still reaches a switch the search hides.
  - Both search boxes have a tooltip and a name for screen readers.

### Decided

- **Any term, not every term.** A list of ids is a union: each id is one check. A search for a phrase is one term, so nothing it found before is lost.
- **Spaces split only a list of ids.** Splitting every space would turn `screen lock` into `screen` or `lock` and show twice as many rows.
- **A term is still a part of the text, not a whole id.** `NET-` keeps finding the network checks. A full id can then also find a longer one that starts with it (`MSB-1000` finds `MSB-10000` to `MSB-10009`); every check row shows its id, so that is seen.
- **The Running & persistence, Changes and snapshot searches are unchanged.** They search items and entries, not check ids.
- The Quick hardening screenshot in `docs/screens` predates the search box and was not taken again.

### Checked

On the Windows 11 test PC: Windows 11 Enterprise 26H2, build 26300.10251.

- `tools/build.py` on the code of this version: exit 0, 632 checks, 683 functions and 0 findings from every check and harness, the two builds with the same syntax tree (659,536 nodes); the XAML of the five windows 3,773 elements, 0 findings; bindcheck 0 findings; doccheck 0 findings. `tests/combo_harness.py`: 406,352 combinations, 291,672 round trips, 0 problems.
- The new Pester tests, in Windows PowerShell 5.1 and PowerShell 7.7.1, elevated: the 5 of `Get-PlSearchTerms` and `Test-PlSearchMatch`, among them the eleven ids of a risk register's Windows items pasted as one list, each found in the catalog; and the window test, which builds the main window in WPF without showing it, searches Security settings for three ids (two found, the third named in the status bar), selects the two shown, searches for a phrase, and searches Quick hardening through its own box, wired as in the window.
  - The window test failed first twice, both mistakes of the test: the search timers exist only once the window is shown, so the test refreshes the view itself; and a made-up result has no targets to harden, so the tick is given as `Switch-PlTick` gives it.
  - Against a copy of the build with the old row loop of `Update-PlTickRows`, which reads the rows the search shows, the test fails: the switch the search hides gets no tick. With the new loop it passes.
- The twelve Pester suites and the full scans of 1.29.0 and 1.29.1 in six PowerShells were still running when this version was merged, at the request to merge it then. Their results came after the merge, all without elevation. Partway through, the test PC had restarted with Administrator protection on (see 1.30.0), and the session ran without elevation from then on, so the elevated runs were not done.
  - Pester, with the build of 1.29.1: Windows PowerShell 5.1, 6,903 passed, 1 failed, 4 skipped, of 6,908, in 3,563 s; PowerShell 7.7.1, 6,904 passed, 1 failed, 3 skipped, in 915 s.
  - The one failure, the same in both, was a test of the notes on the inventory (1.24.1). It found a third note, which came from the profile that Administrator protection had made on the PC, not from the code. 1.30.0 changes the test.
  - Scans of 1.29.0 and 1.29.1 in the six PowerShells: the same status and current value for each of the 632 checks.

## 1.29.0: the per-user settings of every person signed in

Asked for: start 1.29.0 with the first item of the plan re-ranked for hardening and auditing: harden and audit every signed-in person, not only the console user.

### What changed

- R-296 (gap, since per-user checks). A per-user setting (`HKCU`) was judged and changed for one user: the console user when Palisade ran as another account, else the account it ran as. Anyone else signed in, in another session or over Remote Desktop, was neither judged nor hardened, and run as SYSTEM with nobody at the console, which is how a management tool runs it on a PC used over Remote Desktop, the 6 checks that are only per-user did not apply at all [VERIFIED: source of 1.28.2; its scan as SYSTEM on this PC, below].
  - `Get-PlOtherUserSids` lists the other people signed in: the accounts Explorer runs as, in any session (`Get-PlShellOwnerSids`, `Win32_Process` and its `GetOwnerSid`), whose hive is loaded under `HKU`, apart from the user Palisade reads as `HKCU`. Only SIDs of people count, local or domain (`S-1-5-21`) and Microsoft Entra ID (`S-1-12-1`). Read once per scan or plan, and only when Palisade runs elevated, as the hives of other people cannot be opened without.
  - `Get-PlCheckTargets` follows each per-user setting of a check with a copy for each of them (`New-PlUserTargetCopy`): the same catalog target, with its path in their hive, `HKU\<SID>\...`, and `userSid`. Every row, plan item and journal entry of a copy is then a setting of its own: a check fails when anyone's setting fails, the review lists one change per person, and its location names whose settings they are. Run as SYSTEM with nobody at the console, a check of per-user settings applies when someone is signed in over Remote Desktop.
  - The journal records `userSid` for a copy too. The restore allowlist finds a copy by its `HKCU` form (`Get-PlCatalogTargetEntry`) and takes the catalog definition, copied to that person, so an edited journal cannot change it; a path under `HKU` that is not a copy of a catalog setting is refused, as before. A copy is restored while its person is signed in and Palisade runs elevated, and says so when not.
  - An entry of 1.28.0 for the console user, restored while someone else is at the console, now goes back into the hive of the person it was changed for when they are signed in, in any session, and Palisade runs elevated. Before, only while they were the user Palisade read as `HKCU`.
  - `PERS-DRIFT` compares a copy while its person is signed in and Palisade runs elevated; otherwise it counts as a setting of another user, not compared.
  - `Open-PlRegKey` refuses to create a key under `HKU\<SID>` when that hive is not loaded, as when a person signs out between the review and the apply, instead of leaving it to Windows.
  - A reference snapshot leaves the copies out (`Get-PlCheckTargets -NoOtherUsers`): it describes the PC, and the SIDs of this PC mean nothing on another.
  - The scan log names the people whose per-user settings were judged besides the user read as `HKCU`.

### Decided

- **Signed in means Explorer runs as them and their hive is loaded.** A loaded hive alone would take in the accounts of services and scheduled tasks that run with a profile, whose settings protect no person. A person with another shell than Explorer is not seen; Explorer is the shell of a standard Windows sign-in.
- **Still no `reg load` of the hive of someone who is not signed in**, for the reason 1.28.0 gives. Their per-user settings are judged at a scan while they are signed in.
- **A copy is a target of its own, under `HKU\<SID>`, not the `HKCU` target with a person attached.** Reads and writes go to that hive whoever Palisade runs as, its key differs from the key under `HKCU`, so a plan, the switches of a row and the journal keep them apart without a new field in any of them, and a journal of 1.28.0 is read as it was.
- **SYSTEM with people only over Remote Desktop**: 1.28.0 left their per-user settings alone, as picking one session would be a guess. Every one of them is judged now, so there is nothing to pick. The per-user places where programs start (`PERS-RUNKEYS`, `PERS-ASEP`, `PERS-COM`) are still read for one user; reading them for every signed-in person is detection work for a later release, and those checks keep naming who was not read.
- **A plan reads who is signed in when it is made**, as every task of the window starts with empty caches. A review can then list a change for someone who signed in after the scan, named in its location, and leaves out someone who signed out; the window's rows show them after the next scan or Check again.

### Checked

On the Windows 11 test PC: Windows 11 Enterprise 26H2, build 26300.10251, the VM of 1.23.1 to 1.28.2. One person has a profile on it and is signed in, over Remote Desktop, so nobody is at its console.

- `tools/build.py` on the code of this version: exit 0, 632 checks, 677 functions and 0 findings from every check and harness, the two builds with the same syntax tree (656,526 nodes); doccheck: 0 findings. `tests/combo_harness.py`: 406,352 target and OS combinations, 291,672 round trips, 0 problems.
  - The first quick build stopped on the bug-pattern rule B22: the copy of a target was filled into an `[ordered]@{}`, whose keys Windows PowerShell 5.1 compares by the rules of a language; it is `New-PlOrderedMap` now.
- The new Pester tests, 9, and the 10 of 1.28.0 for the user whose settings are read, in Windows PowerShell 5.1 and PowerShell 7.7.1. The first run failed 2 in each, both mistakes of the tests: a mocked `Invoke-CimMethod` cannot take a made-up process for its `-InputObject`, so the read of the processes became `Get-PlShellOwnerSids`, mocked whole and tested live on its own; and the drift test named a made-up account as the one running Palisade while the journal records the real one, so the drift check left the console user's entry out as another user's, rightly. Then all 19 passed in both.
- Live, as SYSTEM, from scheduled tasks made for the test and deleted after each, with this account signed in over Remote Desktop and nobody at the console:
  - A scan with `-FailOn Critical`, 1.28.2 and then 1.29.0: exit 0 both. 1.29.0 the same as 1.28.2 for 626 checks; the 6 checks whose every setting is per-user, N/A in 1.28.2 as nobody is at the console, judged in 1.29.0 on the settings of this account (`LOCK-SHELLEXT` Info, `MSB-U10000` to `MSB-U10004` Fail, all not set). The 5 checks with settings of the PC too each had a second row, for this account, naming it.
  - `-Check LOCK-RUNLIST,LOCK-SHELLEXT`, preview then `-Apply`: three changes, `DisableLocalMachineRun` in HKLM and `DisableCurrentUserRun` and `EnforceShellExtensionSecurity` under `HKU\<SID>` of this account, each noting it is a setting of this account, signed in in another session. Read from this account's own session after: all three 1; the hive of SYSTEM without either value.
  - `-Restore -Batch last -Apply`: all three back to not set, read from this account's session; nothing left.
- Pester, the twelve suites, 6,902 tests: none failed in Windows PowerShell 5.1 and PowerShell 7.7.1, elevated and not. Skipped were the same 2 to 4 as for 1.28.2.
- Full scans of 1.28.2 and 1.29.0 in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1, elevated and not: each build the same status for each check in all six shells, and 1.29.0 the same as 1.28.2 for each of the 632 checks. Run as this account, the one person signed in, there is nobody else to judge. The text of `PERS-DRIFT` differs elevated: the two entries the test above wrote for this account under `HKU\<SID>` are settings 1.28.2 does not know, and 1.29.0 compares them and finds them held (37 settings against 35).
  - Elevated: 425 Fail, 163 Pass, 20 N/A, 15 Info, 9 Warn and no Error. Without elevation: 396 Fail, 117 Pass, 74 that need elevation, 18 N/A, 17 Info, 7 Warn and 3 Error.
- Not tested live: two people signed in at once. That needs a second account on the test PC; the tests cover it with made-up SIDs, and the case of SYSTEM with this account is the same path, a copy for a person who is not the user read as `HKCU`.

## 1.28.2: a per-user COM class that names the machine's own server is not a hijack

Asked for: push, merge and keep going after 1.28.1, whose test found it.

### What changed

- R-295 (false positive, since the check of per-user COM classes, `PERS-COM`). A class registered under `HKCU\Software\Classes\CLSID` that the machine registers too was reported as "Per-user registration hijacks a machine COM class", High, whatever server it named. HandBrake 1.11.2 registers the class of its notification activator for the machine and again for the user, with the same `LocalServer32`, `"C:\Program Files\HandBrake\HandBrake.exe" -ToastActivated` [VERIFIED: on this PC, the two values read with `Get-ItemProperty` after HandBrake was installed]. The per-user registration then overrides nothing: Windows starts the same program with the same argument either way.
  - `Test-PlSameComServer` compares the per-user server (`InprocServer32` or `LocalServer32`) with the machine's server of the same kind for the class, both as stored and then expanded, without regard to case or surrounding blanks. Equal, the class is not listed. The program and its arguments must both match: `rundll32.exe` with another DLL is another server.
  - A class the machine registers with another server, or without a server of that kind, is reported as before. `TreatAs` and `ScriptletURL` are judged as before.

### Decided

- **Not listed at all, rather than listed as Info.** The server is the machine's own registration of the class, which `PERS-COM` does not list for any class; the per-user copy changes nothing to judge. A later change to the per-user value makes it differ, and the next scan reports it.

### Checked

On the Windows 11 test PC: Windows 11 Enterprise 26H2, build 26300.10251, the VM of 1.23.1 to 1.28.1, with HandBrake 1.11.2 installed.

- `tools/build.py` on the code of this version: exit 0, 632 checks, 669 functions and 0 findings from every check and harness, the two builds with the same syntax tree (651,315 nodes); it wrote the three generated documents, naming 1.28.2; doccheck: 0 findings. `tests/combo_harness.py`: 406,352 target and OS combinations, 291,672 round trips, 0 problems.
- Live, elevated, from Windows PowerShell 5.1 and PowerShell 7.7.1: two COM classes made up for the test, which nothing creates, each registered under `HKLM\SOFTWARE\Classes\CLSID` and `HKCU\Software\Classes\CLSID`, one with the same `LocalServer32` in both, one with another `InprocServer32` for the user (a file in `C:\Users\Public` that does not exist); the four keys deleted after.
  - 1.28.1: three per-user COM items, the class with the same server (Low, as its program is `cmd.exe`), the other (High) and HandBrake's (High, "hijacks a machine COM class").
  - 1.28.2: one, the class with another server, High as before.
- Pester, the twelve suites, 6,893 tests: none failed in Windows PowerShell 5.1 and PowerShell 7.7.1, elevated and not. Skipped were the same 2 to 4 as for 1.28.1.
- Full scans of 1.28.1 and 1.28.2 in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1, elevated and not: each build the same status for each check in all six shells. 1.28.2 the same as 1.28.1 for 631 of the 632 checks, and `PERS-COM` Pass where 1.28.1 Fails on HandBrake's class, elevated and not.
  - Elevated: 425 Fail, 163 Pass, 20 N/A, 15 Info, 9 Warn and no Error. Without elevation: 396 Fail, 117 Pass, 74 that need elevation, 18 N/A, 17 Info, 7 Warn and 3 Error.

## 1.28.1: a service installed during a scan is not a hidden service, and the build writes the generated documents

Asked for: push, merge and keep going after 1.28.0, whose test found the first.

### What changed

- R-294 (bug, since the check of services the service manager does not list, `PERS-SERVICES`). The service table is read once per scan, from `Win32_Service`, and the registry of services later. A service installed in between is in the registry and not in the table, and `sc.exe query` then shows it, which was taken for a service the service manager knows and hides from this account by its permissions: High [VERIFIED: in the test of 1.28.0, one elevated scan in PowerShell 7.2.24 had Everything as such a service while it was being installed; the scans before and after did not].
  - `Get-PlServiceManagerState` tells exit code 0 of `sc.exe query` (Shown) from 5, access denied (Known); they were one answer.
  - For a service that is shown, `Test-PlServiceListedNow` asks `Win32_Service` again for that one service. Listed now, it was installed during the scan: it is left out, and `PERS-SERVICES` notes it, as judged at the next scan. Not listed, it stays High, as before. A service the service manager knows and hides (5) or does not know (1060) is not asked about again.
- The build writes the risk catalog and the applicability tables of Windows 10 and 11 (`tools/export_catalog.py`, which runs `tools/export_applicability.py`) before its document check. They were a step after the build, which the test of 1.28.0 skipped: 1.28.0 was merged with the three documents naming 1.27.0, until another session wrote them again before the merge.

### Decided

- **Left out, not added to the inventory as a listed service.** The service table is the one every check of the scan read; a service added to it halfway would be judged by some checks and not others. The next scan judges it with all of them.

### Checked

On the Windows 11 test PC: Windows 11 Enterprise 26H2, build 26300.10251, the VM of 1.23.1 to 1.28.0.

- `tools/build.py` on the code of this version: exit 0, 632 checks, 668 functions and 0 findings from every check and harness, the two builds with the same syntax tree (650,905 nodes). It wrote the three generated documents, naming 1.28.1, before doccheck: 0 findings. `tests/combo_harness.py`: 406,352 target and OS combinations, 291,672 round trips, 0 problems.
- The tests of the service inventory, 43 with the three added, in Windows PowerShell 5.1 and PowerShell 7.7.1: none failed.
- Live, elevated, from Windows PowerShell 5.1 and PowerShell 7.7.1: the service table read, then a service created with `sc.exe create` (demand start, `cmd.exe /c exit 0`, never started), then the services walked, then the service deleted.
  - 1.28.0: the service as High, "Service the service manager hides from this account by its permissions": the bug.
  - 1.28.1: no item for it, and the note on `PERS-SERVICES` naming it.
  - A service made hidden for the test, with a security descriptor that denies Administrators reading it (`sc.exe query` answered 5) and lets them delete it: High with that reason in 1.28.1, no note, `Win32_Service` not asked again. Deleted after; its key is gone.
- Pester, the twelve suites, 6,886 tests: none failed in Windows PowerShell 5.1 and PowerShell 7.7.1, elevated and not. Skipped were the same 2 to 4 as for 1.28.0.
- Full scans of 1.28.0 and 1.28.1 in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1, elevated and not: each build the same status for each check in all six shells, and 1.28.1 the same as 1.28.0 for each of the 632 checks. The state of the Windows Update service changed between some of the scans (`SVC-WU`, Pass in all).
  - Elevated: 426 Fail, 162 Pass, 20 N/A, 15 Info, 9 Warn and no Error. Without elevation: 397 Fail, 116 Pass, 74 that need elevation, 18 N/A, 17 Info, 7 Warn and 3 Error.
  - HandBrake was installed on the PC after the scans of 1.28.0's test. `PERS-COM` Fails in both builds, High, on its per-user registration of a COM class that the machine registers too: both name the same program with the same argument, so it overrides nothing. A false positive as old as the check, which 1.28.2 fixes.

## 1.28.0: the folders, root store and journal of the user whose settings Palisade reads, no per-user settings of SYSTEM, and an exit code for findings

Asked for: keep going after 1.27.0: the user model the research of 1.26.5 placed in 1.28.0 (its F3 and F4), the exit code for findings, and the Intune part of the deployment guide.

### What changed

- R-290 (bug, since the console-user redirect, `src/61_hiding.ps1`). Run as another account than the console user (UAC over-the-shoulder, Windows 11 Administrator protection, SYSTEM with someone at the console), Palisade read the console user's registry but the folders of the account it ran as: the shortcuts on the Desktop and in the Start menu, the browser profiles of `PERS-BROWSEREXT`, the hidden streams in AppData and the profile, Word's STARTUP and Excel's XLSTART, Normal.dotm, Outlook's macro project and PowerShell's profile in Documents [VERIFIED: source, `[Environment]::GetFolderPath` in each]. Under Administrator protection, which `PRIV-ADMINPROT` recommends, the elevated account is a separate hidden one with an empty profile [VERIFIED: Microsoft Learn, Administrator protection], so those reads found nothing [INFERENCE: from the code; Administrator protection is off on this PC].
  - `Get-PlUserFolder` gives the folders of the user whose registry is read. For the account Palisade runs as, Windows' own answer, as before. For a console user, the value of `User Shell Folders` in their hive, read unexpanded, with `%USERPROFILE%` their profile folder from the profile list. A value that names another variable of a user (`%HOMEPATH%`, `%OneDrive%`) comes from `Shell Folders` instead, and a folder set nowhere is where Windows puts it.
  - `Expand-PlEnv` puts that user's folders in place of `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%TEMP%` and `%TMP%`, so a command in their Run key that starts from `%APPDATA%` is judged by the file in their folder.
- R-291 (bug, `PERS-ROOTCA`). `Cert:\CurrentUser\Root` is the store of the account Palisade runs as. For a console user, their own Root store is now read from their hive (`HKCU\Software\Microsoft\SystemCertificates\Root\Certificates`): each certificate is in the `Blob` value of a key named by its thumbprint, as property 32 of a list of id, reserved and length fields [VERIFIED: on this PC, the 12 certificates of the machine's Root store in the registry each gave the certificate whose thumbprint names its key].
- R-292 (bug, F3 of the research). Run as SYSTEM, LOCAL SERVICE or NETWORK SERVICE with nobody signed in at the console (a Remote Desktop session does not count: `Win32_ComputerSystem.UserName` names the console user only), `HKCU` was the hive of that account. Its settings protect nobody, and a profile applied then set them for SYSTEM [VERIFIED: source; DEPLOY.md said so since 1.26.2].
  - `Test-PlNoUser` says when that is so. A check whose every target is a per-user setting is then N/A, with the reason; a check with settings of the PC too (`LOCK-RUNLIST`, `LOCK-RUNONCE`, `EXEC-MOTW`, `AV-AMSIWSH`, `PRIV-AIE`) is judged and changed on those alone (`Get-PlCheckTargets`). 9 checks are per-user only and 5 are mixed.
  - The per-user folders are then not read, and no user Root store.
- R-293 (bug, the journal). An entry for a per-user setting recorded `HKCU\...`, and `HKCU` is whichever hive Palisade reads at the time. A restore made by another console user, or as SYSTEM, wrote the value back into the settings of someone else. Each such entry now records the SID of the hive it changed (`userSid`). A restore keeps the entries of each user apart and puts back only those of the user whose settings Palisade reads now; the others say whose setting it is and when it can be restored. A replay is a deliberate change of the settings read now, as before. An entry written before 1.28.0 names no user and is restored as before.
- The Startup folder of every profile is read when Palisade runs elevated (`Get-PlStartupFolders`, from the profile list as `Get-PlProfileDirs`), so a file in the Startup folder of someone who is not signed in is found and can be moved to quarantine. Before, only the folder of the user whose settings are read.
- `PERS-RUNKEYS`, `PERS-ASEP` and `PERS-COM` name the people with a profile on this PC whose per-user registry was not read, signed in in another session or not signed in: Windows loads the registry of a person only while they are signed in [VERIFIED: Microsoft Learn, Registry hives], and Palisade reads one user's. A note, as for keys a part could not read where the check does not look: it does not change the answer.
- `-FailOn Critical|High|Medium|Low|Any` for `-NoGui`: exit code 4 when a check of that severity or above fails, after a last line that counts them and names up to 25, with the number of checks not evaluated. A scan without it still ends with 0 whatever it found. 4, because Palisade's 1 is a usage error and an Intune remediation runs when its detection script ends with 1 [VERIFIED: Microsoft Learn, Remediations].
- `deploy/DEPLOY.md` has an Intune and Configuration Manager part: platform scripts under 200 KB and their defaults, the 32-bit host and `%ProgramW6432%`, a detection script for remediations, and Configuration Manager's All Signed client default and return codes [VERIFIED: the Microsoft Learn pages the research of 1.26.5 read in November 2026]. The detection rule on the file alone is called out: it takes any version for the new one.

### Decided

- **No `reg load` of the hive of a user who is not signed in.** It writes the hive and its logs, and while it holds the file that user's next sign-in gets a temporary profile [VERIFIED: Microsoft Learn, RegLoadKey; Mark Russinovich, The Case of the Temporary Registry Profiles]. Palisade names those users instead.
- **The registry of other users who are signed in is named, not read, in this release.** Reading every loaded hive means per-user readers that take a hive instead of `HKCU`, and actions on `HKU\<SID>` paths, which the restore allowlist refuses today. Planned for 1.29.0, with the sign-in events of Shell-Core (9707), which record the Run commands of each user.
- **SYSTEM with a user over Remote Desktop only** still counts as nobody at the console. Which of several sessions to read would be a guess.

### Checked

On the Windows 11 test PC: Windows 11 Enterprise 26H2, build 26300.10251, the VM of 1.23.1 to 1.27.0. Nobody else has a profile on it, and it is used over Remote Desktop, so nobody is signed in at its console.

- `tools/build.py` on the code of this version: exit 0, 632 checks, 667 functions and 0 findings from every check and harness, the two builds with the same syntax tree (650,330 nodes). doccheck: 0 findings, 37 parameters. `tests/combo_harness.py`: 406,352 target and OS combinations, 291,672 round trips, 0 problems.
  - The first builds stopped three times. The bug-pattern rule B16 found a call in a `$( if ... )` inside the arguments of a format in the new restore text; it is a variable now. The parser of the build did not take an empty script block given to `Mock`, which Pester takes. The action harness still expected the refusal text of 1.27.0 for a file outside the Startup folders.
- The new Pester tests, 13, in Windows PowerShell 5.1 and PowerShell 7.7.1: the first run failed 4 in 5.1 and 3 in 7, each a mistake of the tests: a count of a single row that 5.1 does not wrap in an array, a note expected as "not signed in" for a user whose hive the test itself lists as loaded, an array of one pair that PowerShell flattened, and a mocked `Write-PlLog` whose body `$null` became part of the output. Then all 13 passed in both.
- Live, elevated, from Windows PowerShell 5.1 and PowerShell 7.7.1, read only: this account's own SID put in as the console user's, so every read went through the new path (the hive's `User Shell Folders`, raw, with the profile from the profile list; the user Root store from the hive). The seven folders were the same as Windows gives for this account; `%APPDATA%`, `%LOCALAPPDATA%` and `%USERPROFILE%` were expanded to them; the 12 certificates of the machine's Root store in the registry were read with the thumbprints of their keys, and the user's Root store in the hive is empty, as `Cert:\CurrentUser\Root` shows only the machine's. The inventory without processes and network: 2,155 items both ways, none different.
- Live, as SYSTEM, from a scheduled task made for the test and deleted after it (3 minutes):
  - Before: `LOCK-SHELLEXT` applied as this account from 5.1. Its journal entry has `userSid`, the SID of this account, and the plan note named it.
  - `-Restore -Batch last` (preview) as SYSTEM: the entry not ticked, with the note that it is a per-user setting of this account and that Palisade now reads those of nobody, as nobody is signed in at the console.
  - A scan with `-FailOn Critical`: exit 0 and the line "no check of Critical severity or above fails (632 checks scanned)". 420 Fail, 165 Pass, 26 N/A, 14 Info, 7 Warn, no Error. The 6 checks whose every setting is per-user and that applied were N/A with the reason (`LOCK-SHELLEXT`, `MSB-U10000` to `MSB-U10004`; the other 3 are N/A as Office is not installed). `LOCK-RUNLIST`, `LOCK-RUNONCE`, `EXEC-MOTW`, `AV-AMSIWSH` and `PRIV-AIE` were judged on the settings of the PC alone. `PERS-RUNKEYS`, `PERS-ASEP` and `PERS-COM` said that the per-user places read were those of SYSTEM and that this account, signed in in another session, was not read.
  - `-Check LOCK-RUNLIST,LOCK-SHELLEXT`, preview then `-Apply`: one change, `DisableLocalMachineRun` in HKLM; nothing per-user, and the hive of SYSTEM did not get `DisableCurrentUserRun` or `EnforceShellExtensionSecurity`.
  - The detection script of `deploy/DEPLOY.md`, as written but for the path of Palisade, from the 32-bit Windows PowerShell: exit 1, the line naming 27 checks of High severity or above.
  - After: both batches restored as this account. The five values were as before the test, in HKLM, this account's hive and that of SYSTEM.
- Pester, the twelve suites, 6,881 tests (6,868 in 1.27.0 with the four added after its run): none failed in Windows PowerShell 5.1 and PowerShell 7.7.1, elevated and not. Skipped were 2 to 4 in each run, the tests that need the other edition, elevation or no elevation, as in 1.27.0.
- Full scans of 1.27.0 and 1.28.0 in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1, elevated and not, after the live tests:
  - The PC changed while the elevated scans of 1.28.0 ran, the first time: 7-Zip, Notepad++, Everything and WinRAR were installed, and this account was given the user right Lock pages in memory. Those scans differed from each other and from 1.27.0's only where that showed (`PERS-ASEP`, `PERS-RUNKEYS`, `PERS-SERVICES`, `EXEC-STOREAPPS`, `PRIV-PATHACL`). The elevated scans of both builds were made again once the PC was settled.
  - Each build gave the same status for each check in all six shells, elevated and not, and 1.28.0 the same status as 1.27.0 for each of the 632 checks, elevated and not.
  - Elevated: 425 Fail, 163 Pass, 20 N/A, 15 Info, 9 Warn and no Error. Since the scans of 1.27.0's release, `MSB-10317` (the user right) Fails, and `PERS-ASEP` (the unsigned shell extension of 7-Zip) and `PERS-RUNKEYS` (the Run entry of Notepad++ that starts a hidden PowerShell with the execution policy bypassed) Warn, in both builds.
  - Without elevation: 396 Fail, 117 Pass, 74 that need elevation, 18 N/A, 17 Info, 7 Warn and 3 Error. `PERS-ASEP`, one of the 4 Errors of 1.24.2 to 1.27.0 on this PC, Warns now that it has findings, in both builds.
  - One elevated scan of 1.28.0 in the first round, in PowerShell 7.2.24, had `PERS-SERVICES` Fail with Everything as a service that its permissions hide. It was being installed: the list of the service manager is read once at the start, and the service was created after it and before the registry was read. That race is as old as the check, and 1.28.1 fixes it.

## 1.27.0: extensions, WSL, Office and network hardening, and two more places where persistence hides

Asked for: start 1.26.5, then keep going: the hardening and the reads that the research of 1.26.5 placed in 1.27.0.

### What changed

- R-289 (bug, 1.15.0, `PERS-ROOTKIT`). `Get-PlHideRootkit` reads the processes from PowerShell and from WMI in the order PowerShell, WMI, WMI, PowerShell, and named a process hidden when both WMI reads listed it and neither PowerShell read did. A process that starts after the first read and ends before the last is that too.
  - 1.26.4 in PowerShell 7.4.22, without elevation, said Fail for conhost.exe and taskkill.exe, two short-lived processes [VERIFIED on the Windows 11 test PC, in the scans for 1.26.5; the other eleven scans without elevation agreed with each other].
  - Now each such process is read again by its id, both ways, before it is named. It is flagged only when PowerShell still does not list it and WMI still lists it under the same name, or when WMI cannot be read. `Test-PlProcessHidden` (Pester: listed by PowerShell now, ended, the id reused by another program, still hidden, WMI failing, an id that is not a number).
- Nine new checks, each with its effect note:
  - `EXEC-EDGEEXT` and `EXEC-CHROMEEXT` (Strict): `BlockExternalExtensions` and `ExtensionDeveloperModeSettings`, no extension that other software installs and no unpacked one [VERIFIED: the Edge policy pages and the Chromium policy definitions; INFERENCE: Chrome's key, by the layout of the Chrome policies Palisade already reads]. N/A where the browser is not installed (`Test-PlChromeInstalled`).
  - `EXEC-WSLLEGACY` and `EXEC-WSLCONFIG` (Strict), and `LOCK-WSL` (opt-in): the WSL policies Microsoft lists (`AllowWSL1`, `AllowInboxWSL`, the four `.wslconfig` settings, `AllowWSL`) [VERIFIED: Microsoft Learn, Intune settings for WSL, and the WSL ADMX]. N/A where WSL from the Store is not installed: the WSL that is part of Windows reads no policy.
  - `NET-SSDP` (SSDP Discovery and UPnP Device Host disabled) [VERIFIED: Microsoft's guidance on disabling system services], `NET-TEREDO` (`Teredo_State` Disabled) [VERIFIED: TCPIP.admx on this PC], `LOG-SIZEWMI` (the WMI-Activity log at 16 MB, where event 5861 records new subscriptions; at 1 MB it held about a day on this PC) and `PLAT-SBOPTOUT` (no opt-out of the Secure Boot certificate rollout) [VERIFIED: KB5068202 and SecureBoot.admx on this PC], all Strict.
  - The developer profile leaves out the two extension checks and the two WSL checks: they stop unpacked extensions, WSL 1 and nested virtualization.
- Two checks read more:
  - `EXEC-OFFICEMACRO` reads Access and Visio too, five of the seven apps that have the policy [VERIFIED: the DISA STIG for Microsoft 365 Apps, V-223280 and V-223399]. No source gives the key of Project and Publisher (the STIG lists of Microsoft 365 Apps, Project 2016 and Publisher 2016 have no such rule), so they are left out rather than guessed.
  - `LOCK-OFFICEADDINS` sets `NoTBPromptUnsignedAddin` as well, so an unsigned add-in is blocked without a prompt to enable it [VERIFIED: the DISA STIGs, Word 2016 V-71063 and Microsoft 365 Apps V-223337 and V-223384].
- `PERS-WMI` reads `root\default` as well as `root\subscription`. A stock Windows registers the command and script consumers in both, and Autoruns reads both [VERIFIED: the research for 1.26.5, which read the consumer registrations on this PC, and the Velociraptor notes on Autoruns 14.07].
  - The removal target names the namespace only for `root\default`, so the journal key of a subscription in `root\subscription` is the one of earlier releases, and their journals still restore. A journal entry that names any other namespace is refused.
  - A binding is deleted in the namespace the binding object itself names (`Get-PlCimObjectNamespace`), not one passed along: the action harness requires every removal to act on the object it was handed (A8), and caught the first version, which passed the namespace down.
  - Windows' own consumers are recognised in `root\subscription` only: one of the same name in `root\default` is listed.
  - A namespace with no consumers has its bindings and filters left unread.
- `PERS-ASEP` reads the WSL plugins (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Lxss\Plugins`): the WSL service loads each DLL there as LocalSystem when WSL starts. A plugin is flagged High unless it is signed. Harness: an unsigned DLL in a public folder, the empty key as WSL makes it, and a signed plugin in Program Files.
- The risk catalog and the applicability lists of Windows 10 and Windows 11 were generated again (they were last generated for 1.24.0); README and `docs/COVERAGE.md` give the new checks and counts.

### Decided

- Three reads that 1.26.5 placed in 1.27.0 move to 1.28.0:
  - `PLAT-SBCERT` reading db, KEK and dbx itself: this test PC starts with SeaBIOS and has no Secure Boot variables ("Cmdlet not supported on this platform"), so the reader could only be tried on bytes written for the test.
  - Office add-ins registered in Click-to-Run's own part of the registry: Office is not installed on this test PC, so where it writes them cannot be read here.
  - Browser extensions from the store as Info items: that is an item for each extension of each profile on most PCs, and belongs with the one-user scan of 1.28.0.
- An allowlist of extensions stays out (1.26.5): the browsers read a list policy up to its first gap.
- Brave stays out until its policy key can be read in its documentation.

### Checked

On the Windows 11 test PC: Windows 11 Enterprise 26H2, build 26300.10251, the VM of 1.23.1 to 1.26.5.

- `tools/build.py` on the code of this version: exit 0, 632 checks, 652 functions and 0 findings from every check and harness, the two builds with the same syntax tree (640,721 nodes). doccheck: 0 findings. `tests/combo_harness.py`: 406,352 target and OS combinations, 291,672 round trips, 0 problems.
  - The first build stopped at the action harness: the first version passed the namespace of a subscription down to `Remove-PlCimObject`, which rule A8 forbids. Fixed as described above.
- Live, elevated, with `dist/Palisade.ps1` from Windows PowerShell 5.1 (`-Check`, `-Apply`, `-Restore -Batch last`, then scans):
  - Before: `EXEC-EDGEEXT`, `EXEC-WSLLEGACY`, `EXEC-WSLCONFIG`, `NET-SSDP`, `NET-TEREDO`, `LOG-SIZEWMI` and `PLAT-SBOPTOUT` Fail, `LOCK-WSL` Info. `PLAT-SBOPTOUT` was made to fail by setting `HighConfidenceOptOut` to 1 for the test. `EXEC-CHROMEEXT`, `EXEC-OFFICEMACRO` and `LOCK-OFFICEADDINS` were N/A with their reasons, as Chrome and Office are not installed.
  - Applied, the eight passed. The values read back as written. SSDP Discovery and UPnP Device Host were Disabled and stopped, and nothing listened on UDP port 1900 (4 endpoints before). `Get-NetTeredoConfiguration` said Disabled, and the WMI-Activity log was 16 MB.
  - Restored from the journal: every value, both services (SSDP Discovery Manual and running again), Teredo, the log size and the opt-out were as before, and each check gave its status of before. The Teredo policy key, which the change created, stayed, empty, as the review of 1.14 records for every key a change creates; the test removed it.
  - `PERS-WMI` with a subscription planted in `root\default` (a filter for 03:07:00 each day, a consumer that runs `cmd.exe /c exit 0`, which does nothing if it fires, and their binding; it was there from 07:11 to 07:14): Fail, the consumer High. `-ListInventory` gave the action key `WmiSub|COMMANDLINEEVENTCONSUMER|PALISADETEST-CONSUMER|ROOT\DEFAULT=Remove WMI subscription`. The review named the subscription "in root\default". `-InventoryAction` with that key removed the filter, the consumer and the binding, and left the SCM Event Log Consumer of `root\subscription`. `PERS-WMI` passed again.
  - The first run of the test planted the binding with the objects themselves, as the research had written it. `New-CimInstance` refused that ("Type mismatch for property Consumer"): it needs `[ref]`. The filter and consumer it had made were removed by hand before the second run.

- Pester, the twelve suites, 6,864 tests (6,811 in 1.26.5): none failed in Windows PowerShell 5.1 and PowerShell 7.7.1, elevated and not. Skipped were those of 1.26.5 and four more, the round trips of `EXEC-CHROMEEXT`: the combination tests treat a check as applying when its install condition is mocked as met, and their list of those conditions did not have `Test-PlChromeInstalled`. Added to it and to the two lists of the applicability tests, with a case of the "names what is missing" table for `EXEC-CHROMEEXT`, `EXEC-EDGEEXT` and `EXEC-WSLLEGACY` each, and a test of `Test-PlChromeInstalled` (an App Paths entry of the user, none, a Program Files folder).
  - Then, elevated, in both PowerShells: the block that takes every check through plan, apply, verify, journal, restore and replay, the two applicability loops over every release and edition, and the cases added, 2,618 tests, none failed or skipped. The four of `EXEC-CHROMEEXT` passed. The suites now hold 6,868 tests.
- Full scans of 1.26.5 and 1.27.0 in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1, after the live test:
  - Each build gave the same status for each check in all six shells, elevated and not.
  - Elevated, 1.27.0: 424 Fail, 166 Pass, 20 N/A, 15 Info, 7 Warn and no Error. For the 623 checks both builds have, the same status as 1.26.5 except `PERS-DRIFT`: Warn, as the clean-up of the live test deleted `HighConfidenceOptOut` after Palisade had restored it to 1. 1.26.5 does not know that setting and leaves it out of the comparison.
  - Without elevation, 1.27.0: 396 Fail, 118 Pass, 74 that need elevation, 18 N/A, 17 Info, 5 Warn and 4 Error, the 4 Errors of 1.24.2 to 1.26.5 on this PC. The same status as 1.26.5 for each of the 623 checks both have.
  - The new checks, elevated: `EXEC-EDGEEXT`, `EXEC-WSLLEGACY`, `EXEC-WSLCONFIG`, `NET-SSDP`, `NET-TEREDO` and `LOG-SIZEWMI` Fail, `LOCK-WSL` Info, `PLAT-SBOPTOUT` Pass, `EXEC-CHROMEEXT` N/A. Without elevation `LOG-SIZEWMI` needs elevation.
  - `PERS-ROOTKIT` passed in all 24 scans. That shows no regression, not the fix: the race of R-289 was seen once in 24 scans of 1.26.5's round.

## 1.26.5: a signed package, the 64-bit command line, and application control in audit mode

Asked for: research what 1.26.4 left open (persistence the scan does not see, browser extensions, WSL and Office add-ins, deployment with Intune and Configuration Manager, application control, the Secure Boot certificates of 2023) and how each fits a hardening tool, then start with the fixes. The research found four faults in what Palisade already does; this release fixes them. The hardening and the reads it proposes are for the next releases (Decided).

### What changed

- R-285 (bug, 1.26.2, the deployment package). `deploy/DEPLOY.md` told an organization under AllSigned to sign `Palisade.ps1` and the two scripts, but `Install-Palisade.ps1` checks every file against `SHA256SUMS`, which `tools/make_package.py` makes from the files as released.
  - A signed package was refused: the installer of 1.26.4, on its own package with the three scripts signed as DEPLOY.md said, stopped with "Install-Palisade.ps1 does not match SHA256SUMS: the package was changed or damaged. Nothing was installed." [VERIFIED on the Windows 11 test PC].
  - `Set-AuthenticodeSignature` leaves the file as it was and appends CR LF and the signature block, comment lines only [VERIFIED on the Windows 11 test PC, Windows PowerShell 5.1: files that end with CR LF, with LF and with no line end; signing the same file twice, without a timestamp, gave the same bytes].
  - Now the installer takes a script whose bytes before the block have the hash in `SHA256SUMS`, when nothing but the lines of a signature block follows (begin line, lines of `# ` and Base64, end line, CR LF). It names the signer, and warns when Windows does not trust the signature on that PC. `SHA256SUMS` stays as released.
  - `-About` and the About window give, for a signed copy, the signature and the SHA-256 without the block, the hash of the release. `Get-PlSignatureBlockStart` and `Get-PlUnsignedScriptSha256` (Pester: blocks after CR LF, LF and no line end; six tails that are not a signature block, among them a command after the block, inside it, and in a line of it).
- R-286 (bug, 1.10.0 or earlier: the repository starts at 1.10.0). The command-line modes ran in the PowerShell that started them. Intune runs platform scripts and remediations in the 32-bit PowerShell unless told otherwise, and a 32-bit process on 64-bit Windows sees SysWOW64 where System32 is.
  - A full scan of 1.26.4 from the 32-bit Windows PowerShell, next to one from the 64-bit one on the same PC at the same time, gave 11 other answers [VERIFIED on the Windows 11 test PC]: `PERS-ROOTKIT` Warn with 140 items flagged, `PERS-EARLYBOOT` Fail with 89, `PERS-DRIVERS`, `PERS-PRINT` and `PERS-TIMEPROV` Fail, `PERS-WINLOGON`, `PERS-ASEP` and `PERS-NETSH` Warn, `CRED-HIVEACL` and `PLAT-BCD` Error ("Cannot find path 'C:\Windows\system32\config\SAM'", "Tool not found: C:\Windows\system32\bcdedit.exe"), and `PLAT-MITIGATIONS` Info (`Get-ProcessMitigation` missing). The 64-bit scan said Pass for all eleven. The registry was read right, through the 64-bit view (1.0).
  - Only the window started again in the 64-bit PowerShell. Now every mode but `-About`, `-ListChecks`, `-ListProfiles` and `-ListToggles` does too, in the 64-bit Windows PowerShell, with a warning, and ends with its exit code. The parameters go as PowerShell source in one quoted `-Command`, so each value arrives as it was bound, `-Confirm:$false` and `-WhatIf` included. `-EncodedCommand` was tried first: Windows PowerShell 5.1 then writes the error and progress streams as CLIXML where they are redirected, as a management tool does [VERIFIED on the Windows 11 test PC], so a deployment log would have held XML in place of Palisade's error lines (`Get-PlRelaunchCommand`, `ConvertTo-PlPsLiteral`, `ConvertTo-PlCommandLineArgument`, `Invoke-PlPowerShellCommand`; Pester: quotes, the typographic quotes PowerShell takes for quotes, `$`, backtick, backslashes before a quote and at the end, lists with an empty value, a switch given as `$false`, and a real restart that gives back the value and the exit code).
- R-287 (bug, 1.10.0 or earlier). `PLAT-APPCONTROL` counted every active App Control policy that is not one of Windows' own as enforced. CiTool's `IsEnforced` says that a policy is active: Microsoft's Smart App Control evaluation policy on this PC has `IsEnforced` true and the option `Enabled:Audit Mode` [VERIFIED: `CiTool --list-policies --json`; https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/citool-commands]. Now each such policy is told by its options: enforced or audit mode, drivers only or programs too (`Enabled:UMCI`), and scripts or not (`Disabled:Script Enforcement`). AppLocker rules are said not to apply while the Application Identity service is stopped [VERIFIED: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/configure-the-application-identity-service]. (Pester.)
- R-288 (bug, 1.7.0 with PowerShell 7.4 and later). Under an App Control policy in audit mode, PowerShell 7.4 and later report ConstrainedLanguage for a script the policy would not allow but restrict nothing, and log instead. Palisade's language check (R-94) stopped there. Now, in a language mode other than the full one, it asks PowerShell for the policy of the system (`SystemPolicy.GetSystemLockdownPolicy`). Audit: it runs and warns that the policy, once enforced, would stop it. Under an enforced policy that question is itself refused, and Palisade stops as before. With PowerShell's test hook for a policy in audit mode, PowerShell 7.7.1 refused 1.26.4 and runs 1.26.5 with the warning; Windows PowerShell 5.1 runs both, in FullLanguage there [VERIFIED on the Windows 11 test PC, with the hook, not a real policy].
- README, `deploy/DEPLOY.md`: signing (the hash algorithm, the timestamp, Trusted Publishers, Windows PowerShell 5.1 under AllSigned), the 32-bit PowerShell of management tools, and application control in audit mode.

### Decided

- What the research proposed, and where it goes. Each was sorted as hardening Palisade can check and set, a read-only detection beside the PERS checks, or a limitation to write down.
  - 1.27.0, hardening and reads that extend what is there:
    - the extension policies of Edge and Chrome (`BlockExternalExtensions`, `ExtensionDeveloperModeSettings`). Brave waits until its policy key is documented where it can be read. An allowlist as an opt-in lock waits too: the browsers read a list policy as the values 1, 2, 3 and so on up to the first gap, so an entry that Palisade adds and later takes back can cut the owner's own list short;
    - the WSL policies Microsoft lists (`AllowWSL1`, `AllowInboxWSL` and four `.wslconfig` locks);
    - Office: no prompt for unsigned add-ins, and internet macros blocked in all seven apps;
    - SSDP, UPnP and Teredo off, and the size of the WMI-Activity log;
    - the Secure Boot opt-out of the certificate rollout;
    - reads: WMI subscriptions in `root\default` as well, WSL plugins, add-ins registered in Click-to-Run's own registry, store extensions as Info, and `PLAT-SBCERT` reading db, KEK and dbx itself.
  - 1.28.0, every user and enterprise deployment:
    - one user for a scan: today the registry is read for the console user and some files for the account Palisade runs as, two users under Administrator protection;
    - per-user checks as SYSTEM;
    - the hive in the journal;
    - an exit code for findings;
    - App Control tested with a real policy.
  - Not done, and why:
    - Palisade writes no App Control, AppLocker or Smart App Control policy, and no UEFI variable or the trigger of the Secure Boot update: firmware changes cannot be undone from Windows, and a policy needs design for the PC.
    - It does not `reg load` the hive of a user who is signed out: the hive stays held, and that user then signs in to a temporary profile.
    - It does not run `wsl.exe`.
- What PowerShell's test hook for an enforced policy showed is left for 1.28.0, to be tested with a real policy first (the hook is not one). The hook trusts a script whose path contains System32 [VERIFIED on the Windows 11 test PC: a copy in a folder of that name ran in PowerShell 7.7.1, the same file elsewhere did not]:
  - Windows PowerShell 5.1 stopped the copy it trusts at once when started with `-File`: "Cannot dot-source this command because it was defined in a different language mode". As `-Command "& 'path\Palisade.ps1' -About"` it ran [VERIFIED on the Windows 11 test PC].
  - PowerShell 7.7.1 ran a full scan of that copy with 5 other answers than without the hook [VERIFIED on the Windows 11 test PC]. `PERS-BITS` and `RA-RMM` said Error: the BITS jobs are listed by a Windows PowerShell started with a command, which the hook constrains, and `[pscustomobject]` is refused there. `PERS-ASEP` said Fail and `PERS-TASKS` and `PERS-WINLOGON` Warn, with "File not found on disk" for files that are there, such as `rundll32.exe`. The parallel signature check runs its worker from text in a runspace pool, where the same conversion is refused [INFERENCE: the BITS error and the worker's code; not traced].
- PowerShell 7 under AllSigned is not recommended in DEPLOY.md: the compatibility layer writes helper modules that are not signed, which AllSigned refuses [INFERENCE: Microsoft Learn, about_Windows_PowerShell_Compatibility and Import-PSSession; not tested].

### Checked

On the Windows 11 test PC: Windows 11 Enterprise 26H2, build 26300.10251, the VM of 1.23.1 to 1.26.4.

- `tools/build.py` on the code of this version: exit 0, 623 checks, 647 functions and 0 findings from every check and harness, the two builds with the same syntax tree (638,129 nodes). doccheck: 0 findings once this section was written. `dist/Palisade.ps1` SHA-256 8198b72d..., `dist/Palisade.Source.ps1` c5e77626.... `tests/combo_harness.py`: 389,048 target and OS combinations, 276,016 round trips, 0 problems.
- The first build stopped on the new tests: the grammar the build parses test files with could not read three lines with backtick escapes in strings, two of them beside the text of a signature block, which both PowerShell editions parse. The tests now build those texts from character codes.
- The twelve Pester suites, 6,811 tests, none failing:
  - Elevated: Windows PowerShell 5.1.26100.10248 passed 6,808 and skipped 3; PowerShell 7.7.1 passed 6,809 and skipped 2.
  - Without elevation (`runas /trustlevel:0x20000`): Windows PowerShell passed 6,807 and skipped 4; PowerShell 7 passed 6,808 and skipped 3.

  The 21 more than 1.26.4 are the new tests, and the skipped tests are those of 1.26.4.
- Full scans of the release file of v1.26.4 and of 1.26.5, one after the other, in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1:
  - Elevated: the same status for each of the 623 checks in all twelve, 418 Fail, 166 Pass, 19 N/A, 14 Info, 6 Warn and no Error. Of the current values only that of `PLAT-APPCONTROL` differs between the builds, in its new words: "0 enforced and 0 audit-mode policy(ies) beyond those of Windows, of 11 that CiTool lists".
  - Without elevation: the same status for each check in all twelve, 391 Fail, 117 Pass, 73 that need elevation, 17 N/A, 16 Info, 5 Warn and 4 Error, as 1.26.4, but for one scan: 1.26.4 in PowerShell 7.4.22 said Fail for `PERS-ROOTKIT`, with `conhost.exe` and `taskkill.exe` "hidden". The check reads the process list four times, PowerShell, WMI, WMI, PowerShell, and a process that starts after the first read and ends before the last is seen by WMI only. A short program such as `taskkill.exe` fits in that window. The race is as old as the check (1.15.0) and is fixed in 1.27.0; seen once in the 24 scans of this cycle.
  - The value of `PLAT-APPCONTROL` differs between the builds as elevated.
- The 64-bit restart, live, from the 32-bit Windows PowerShell (`SysWOW64`):
  - `-NoGui -ReportFormat Json`: the warning, then the same status for each of the 623 checks as a scan in the 64-bit Windows PowerShell; 1.26.4 from the 32-bit one differed in the 11 checks above.
  - `-NoGui -Check NO-SUCH-CHECK`: "Palisade: Unknown check id(s): NO-SUCH-CHECK" as text, exit 1. With `-EncodedCommand`, the first form, that line came as CLIXML.
  - `-Toggle 'Clipboard sync across devices off' -Apply -Confirm:$false -WhatIf`, as `-Command`: "What if: ... Apply 1 change(s)", exit 0, and the policy value stayed absent.
  - `-Profile essential -Exclude ...`: the preview, exit 0. `-About` stays in the 32-bit host and says so.
- A signed package, live, elevated, in Windows PowerShell 5.1: the package of this commit (`tools/make_package.py`), its three scripts signed with a self-signed code signing certificate made for the test, SHA-256 and no timestamp.
  - The installer of 1.26.4 on its own package signed the same way: refused (above).
  - One byte of code changed in the signed `Palisade.ps1`, and a command appended after its signature block: both refused, "Palisade.ps1 does not match SHA256SUMS", exit 1.
  - The signer not trusted: installed, exit 0, with the hash without the block (8198b72d..., the release hash), each signer, and a warning per file that Windows does not trust the signature here. `-About` of the installed copy: "UnknownError, CN=Palisade Test Signing".
  - The certificate in Trusted Root Certification Authorities and Trusted Publishers of the computer, and `EnableScripts = 1`, `ExecutionPolicy = AllSigned` under `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell`, as Group Policy writes them (`Get-ExecutionPolicy -Scope MachinePolicy` said AllSigned): the unsigned release file was refused ("cannot be loaded"); the signed installer installed, each signature Valid; the installed copy ran `-About` and a full scan (75 s, exit 0), and from the 32-bit host restarted in the 64-bit one and scanned (exit 0); the signed uninstaller removed it.
  - `Import-Certificate` was refused (access denied) for the Trusted Publishers store of the computer, whose key did not exist yet; `X509Store` created it. The test removed the policy values (the key was there before, empty, and stays), the certificate from every store it was in, the store key it created, and the install, and `Get-ExecutionPolicy -List` read as before.
- Application control, live, with PowerShell's test hook (`__PSLockdownPolicy` in the machine environment; no policy, no restart; removed afterwards, and both PowerShells said FullLanguage again):
  - 4 (enforce): 1.26.4 and 1.26.5 refused with Palisade's message, in both PowerShells. The copy the hook trusts: see Decided.
  - 8 (audit): PowerShell 7.7.1 refused 1.26.4 and ran 1.26.5 with the warning, `-About` and a scan without inventory, exit 0; Windows PowerShell 5.1 ran both.

## 1.26.4: copies of Windows programs, and a README that shows what Palisade catches

Asked for: a README that shows at once what Palisade finds and fixes, above all for security and compliance, with a picture or two of real backdoor detections or of drift. Drawing the backdoors found a bug, R-284, fixed here.

### What changed

- R-284 (bug, 1.10.0 or earlier: the repository starts at 1.10.0). A program signed as part of Windows counted as default Windows wherever it was. Its signature alone made the origin `Windows`, and `NonDefault` was the origin not being `Windows`.
  - A copy of ping.exe saved as `C:\ProgramData\SysCache\svchost.exe` and running was flagged High by `PERS-MASQUERADE`, yet "Not default Windows only", which Running & persistence ticks by default, hid it [VERIFIED on the Windows 11 test PC, 1.26.3].
  - A service that started it scored 50 ("Service program is called svchost.exe but is not the Windows service host [+40]") and was no finding of `PERS-SERVICES`, which needs a service that is not default Windows [VERIFIED, 1.26.3].
  - A Run value of every user that started it scored 10, Info, and was no finding of `PERS-RUNKEYS` [VERIFIED, 1.26.3].
  - Running a signed system program under a name and in a folder of one's choice is ATT&CK T1036.003 (Rename System Utilities).
- The fix, as data in `tools/rules_src.py` (`windowsPlaces`): a program signed as part of Windows is default Windows only in the path classes System, Windows and ProgramFiles, or under `C:\ProgramData\Microsoft\`, where Defender keeps its platform. Anywhere else it is not default Windows and adds 15, "Windows program outside the folders Windows installs it to (a moved or renamed copy)". So the copy above scores 25 and is Low by its folder and this weight alone.
  - `Test-PlWindowsPlace` and `Test-PlDefaultWindows`, new, decide it for processes, services, drivers, Run keys, the watched startup locations, listeners and tasks (a task is still default when it is in a Microsoft folder of Task Scheduler and its program is a Windows program in a Windows place, or a Microsoft one). `tests/asep_harness.py` models the same rule.
  - On this PC every program signed as part of Windows is in one of those places: System32, the Windows folder, Program Files (Windows Media Player, Defender for Endpoint, the ink files of Microsoft Shared, `WindowsApps`), and under ProgramData only the Defender platform [VERIFIED: the inventory of 1.26.3, elevated].
- Pester: five tests in `tests/Detections.Tests.ps1`. The Windows places stay default with no added weight; five copies elsewhere (ProgramData, `Windows\Temp`, `Users\Public`, a user Temp folder, another drive) are not default and carry the reason, and the one in ProgramData scores 25; a Microsoft or third-party program is judged as before; a Run value that starts the copy is a `PERS-RUNKEYS` finding with the reason; the Windows Security tray program in System32 stays default with no finding.
- `tools/screens.ps1`:
  - Picture 7 is drift from a hardened build. It switches on ten protections this PC may not have (`NET-LLMNR`, `NET-WPAD`, `NET-MDNS`, `LOG-SBL`, `LOG-CMDLINE`, `EXEC-WSH`, `EXEC-AUTORUN`, `PRIV-UACADMIN`, `RA-ASSIST`, `DATA-CLIPSYNC`), saves the reference snapshot, puts each value back as it was, and compares. Before, it set two policy values after the reference and removed them. The PC is only ever more protected than before during the picture, and a protection already on is left alone.
  - Pictures 16 and 17, new: Running & persistence and the Overview after a scan with harmless stand-ins for eight backdoors, planted for the pictures and removed in a finally block. The help of the script says what each stand-in is and why none can run code of an attacker.
- README: a new opening, "What it catches, and how it fixes it", with picture 16 at the top and picture 7 below it: the backdoors and persistence Palisade finds, the settings it checks, what it gives for compliance (the Microsoft baseline, drift, reports) and how it fixes. The caption of the top picture said "Palisade 1.14.0 after a scan of a Windows 10 22H2 VM" of a picture drawn with 1.26.2 on Windows 11; the Overview stays in Screenshots. Screenshots has pictures 16 and 17 and the new picture 7; Inventory heuristics and the scoring chart have the rule of R-284.

### Decided

- The DLLs registered as netsh helpers, print monitors and processors and time providers are still left out when Windows signed them, wherever they are. A genuine Windows DLL registered from another folder loads only code of Windows [INFERENCE], and these registrations name a DLL, not a process that could be renamed.
- The rule for a service hidden from the service manager (`zthelper`) still needs the score below 15, so a Windows DLL hosted from another folder stays High.

### Checked

On the Windows 11 test PC: Windows 11 Enterprise 26H2, build 26300.10251, the VM of 1.23.1 to 1.26.3.

- `tools/build.py` on the code of this version: exit 0, 623 checks, 641 functions and 0 findings from every check and harness, the two builds with the same syntax tree (633,284 nodes). doccheck: 25 seeded defects over 8 rules, each caught; 114 command lines with 165 parameters named, 15 stated counts, 0 findings. `dist/Palisade.ps1` SHA-256 77782439..., the build that drew the pictures; `dist/Palisade.Source.ps1` ad68c831.... `tests/combo_harness.py`: 389,048 target and OS combinations, 276,016 round trips, 0 problems.
- The twelve Pester suites, 6,790 tests, none failing:
  - Elevated: Windows PowerShell 5.1.26100.10248 passed 6,787 and skipped 3; PowerShell 7.7.1 passed 6,788 and skipped 2.
  - Without elevation (`runas /trustlevel:0x20000`): Windows PowerShell passed 6,786 and skipped 4; PowerShell 7 passed 6,787 and skipped 3.

  The five more than 1.26.3 are the new tests, and the skipped tests are those of 1.26.3.
- Full scans of v1.26.3 and 1.26.4, one after the other, in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1:
  - Elevated: the same status for each of the 623 checks in all twelve, 418 Fail, 166 Pass, 19 N/A, 14 Info, 6 Warn and no Error. Of the current values only that of `SVC-WU` differed, "Manual / Stopped" or "Manual / Running", as Windows Update started and stopped between the scans.
  - Without elevation: the same status for each check in all twelve, 391 Fail, 117 Pass, 73 that need elevation, 17 N/A, 16 Info, 5 Warn and 4 Error, the 4 Errors of 1.26.3 on this PC.
  - The inventory: no item that both builds listed changed whether it counts as default Windows, and no item of the twelve scans of 1.26.4 carries the new reason, as expected on this PC (above). The items only one build listed, and every score that changed, were processes that ran during one scan only: the shells of the test, and of another session on this PC.
- Live, elevated, in Windows PowerShell 5.1, with the stand-ins of pictures 16 and 17 planted: `PERS-ACCESSIBILITY`, `PERS-IFEO`, `PERS-PIPES`, `PERS-WMI`, `PERS-MASQUERADE`, `PERS-SERVICES` and `PERS-REGHIDE` said Fail and `PERS-RUNKEYS` and `PERS-TASKS` Warn, each with one item flagged, the stand-in: all nine say Pass in the scans above, without them. With "Not default Windows only" ticked, Running & persistence lists the copy of ping.exe, its service and its Run value, which 1.26.3 hid (What changed). Picture 7: the ten protections set, the reference saved, each value put back, and the compare found 10 differences.
- After each drawing, and again after the test cycle, a script compared the state with the one before the pictures: the ten values as they were, each with its key and the number of the key's values and subkeys; no stand-in left (the folder, the IFEO key, the Run value, the registry blob, the task, the service, the WMI filter, consumer and binding, and their processes). Defender recorded no detection in the eight hours that cover the drawing and the test cycle.

On the Windows 10 test PC, after the release: Windows 10 Pro 22H2, build 19045.6466, the VM of 1.26.2, run over Remote Desktop.

- Tag v1.26.4 (fc288e9) built with `tools/build.py`: exit 0, 641 functions and 0 findings from every check and harness, the two builds with the same syntax tree (633,284 nodes). `dist/Palisade.ps1` and `dist/Palisade.Source.ps1` came out byte for byte the files of the GitHub release (77782439... and ad68c831...), and the checkout was left unchanged. `tests/combo_harness.py`: 0 problems.
- The twelve Pester suites, 6,790 tests, none failing:
  - Elevated: Windows PowerShell 5.1.19041.6456 passed 6,787 and skipped 3; PowerShell 7.7.1 passed 6,788 and skipped 2.
  - Without elevation (`runas /trustlevel:0x20000`): Windows PowerShell passed 6,786 and skipped 4; PowerShell 7 passed 6,787 and skipped 3.

  The skipped tests are those of 1.26.2 on this PC.
- Full scans of the release files of v1.26.3 and 1.26.4, one after the other, in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1:
  - Elevated: the same status for each of the 623 checks in all twelve, 296 Fail, 227 Pass, 78 N/A, 12 Warn, 10 Info and no Error, as 1.26.1 and 1.26.2 on this PC.
  - Without elevation: the same status for each check in all twelve, 279 Fail, 170 Pass, 76 N/A, 72 that need elevation, 12 Info, 9 Warn and 5 Error (PERS-IFEO, PERS-ASEP, PERS-POLICY, PERS-REGHIDE and PERS-EARLYBOOT), as 1.26.2 on this PC.
  - The inventory: no item that both builds listed changed whether it counts as default Windows, and no item of the twelve scans of 1.26.4 carries the new reason. Every program signed as part of Windows that has a path class is in System32 (with `drivers`, `DriverStore`, `wbem`, `spool` and the other folders under it), `SysWOW64`, `SystemApps`, `servicing`, `WinSxS`, the .NET Framework folder, `ImmersiveControlPanel` or the Windows folder, in Program Files (Windows Media Player, the ink files of Microsoft Shared, Microsoft Update Health Tools, `RUXIM`), or, under ProgramData, the Defender platform. So Windows 10 keeps no program of its own in a place the rule does not know, on this PC. The items only one build listed were processes that ran during one scan only.
- Live, elevated, in Windows PowerShell 5.1: `C:\Windows\System32\PING.EXE` copied to `C:\ProgramData\PlTest1264\svchost.exe` and run with `-n 300`, a full scan of each build. 1.26.3 lists the process as default Windows, score 10; 1.26.4 as not default, score 25, with "Windows program outside the folders Windows installs it to (a moved or renamed copy) [+15]". `PERS-MASQUERADE` says Fail, High, with one item flagged, in both, and is the only check whose status differs from the scans above. The process was ended and the folder removed after the scans, and both checked gone.

## 1.26.3: the -Restore example of the help, in Windows PowerShell

Asked for: fix the `-Restore` example of the script help, which Windows PowerShell 5.1 cannot run, as a version of its own with the full test cycle. It was found while testing the deployment package (1.26.2, "Decided after the release").

### What changed

- R-283 (documentation, 1.10.0 or earlier: the repository starts at 1.10.0). The example of the script help for an unattended restore read `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Palisade.ps1 -Restore -Batch last -Apply -Confirm:$false`.
  - Windows PowerShell 5.1 stops at `-Confirm:$false` after `-File`, before the script runs: "Cannot convert 'System.String' to the type 'System.Management.Automation.SwitchParameter' required by parameter 'Confirm'" [VERIFIED on the Windows 11 test PC, 1.26.2]. PowerShell 7 takes it.
  - The example is now `powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& .\Palisade.ps1 -Restore -Batch last -Apply -Confirm:$false; exit $LASTEXITCODE"`.
  - Its text says why, and gives the form to type in a PowerShell window. Without `exit $LASTEXITCODE`, `-Command` ends with 1 whatever Palisade returned [VERIFIED, 1.26.2].
  - No other help example, About command, README line or line of `deploy/DEPLOY.md` has the form. The elevated restart of the window passes plain words only (`Start-PlElevated`).
- `tools/doccheck.py` K8, new: no command line that starts Palisade with `powershell.exe -File` passes a value after a colon. It reads the help examples, the README and `deploy/DEPLOY.md`, and `-Command` and `pwsh.exe -File` lines pass.
  - Two seeded defects are new, 25 in all. The clean documents hold a `-Command` and a `pwsh.exe -File` line with `-Confirm:$false`.
  - On the help of 1.26.2, K8 reports the old example, and nothing else.
- README: the release history. "Get it" says that releases from 1.26.2 on carry the deployment package, and so does `deploy/DEPLOY.md`.

### Checked

On the Windows 11 test PC: Windows 11 Enterprise 26H2, build 26300.10251, the VM of 1.23.1 to 1.26.2.

- `tools/build.py` at this commit: exit 0, 623 checks, 639 functions and 0 findings from every check and harness, the two builds with the same syntax tree (632,751 nodes). doccheck: 25 seeded defects over 8 rules, each caught; 114 command lines with 165 parameters named, 0 findings. `dist/Palisade.ps1` SHA-256 448cfd0f..., `dist/Palisade.Source.ps1` 9890024a.... `tests/combo_harness.py`: 389,048 target and OS combinations, 276,016 round trips, 0 problems.
- The example live, elevated, from `cmd.exe` in `dist`, in Windows PowerShell 5.1, with `AllowCrossDeviceClipboard` not set before:
  - The example of 1.26.2, with `-WhatIf` added, stopped with "Cannot convert 'System.String' to the type 'System.Management.Automation.SwitchParameter'" and changed nothing.
  - `-Toggle 'Clipboard sync across devices off' -Apply -Confirm:$false` in the `-Command` form: exit 0, DATA-CLIPSYNC applied, the value 0.
  - The new example, exactly as the help has it: exit 0, one change restored, the value not set again, as before the test.
- `Get-Help -Examples` of both builds, in Windows PowerShell 5.1 and PowerShell 7.7.1, shows the new example and the form for a PowerShell window.
- The twelve Pester suites, 6,785 tests, none failing:
  - Elevated: Windows PowerShell 5.1.26100.10248 passed 6,782 and skipped 3; PowerShell 7.7.1 passed 6,783 and skipped 2.
  - Without elevation (`runas /trustlevel:0x20000`): Windows PowerShell passed 6,781 and skipped 4; PowerShell 7 passed 6,782 and skipped 3.

  The counts are those of 1.26.2 on this PC, and the skipped tests the same.
- Full scans of v1.26.2 and 1.26.3, one after the other, in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1:
  - Elevated: the same 623 answers in all twelve, 418 Fail, 166 Pass, 19 N/A, 14 Info, 6 Warn and no Error.
  - Without elevation: the same 623 answers in all twelve, 391 Fail, 117 Pass, 73 that need elevation, 17 N/A, 16 Info, 5 Warn and 4 Error, the 4 Errors of 1.26.2 on this PC.

  A help example changes nothing a scan reads, as expected.
- On the Windows 10 test PC (Windows 10 Pro 22H2, build 19045.6466), after the release of 1.26.4: Windows PowerShell 5.1.19041.6456 binds the arguments of `-File` the same way [VERIFIED]. Live, elevated, from `cmd.exe` in the folder of the release file of v1.26.3. `AllowCrossDeviceClipboard` was already 0 there (the Strict profile set it on 3 December), so the test went the other way round:
  - `-File .\Palisade.ps1 -ToggleOff 'Clipboard sync across devices off' -Confirm:$false`, without `-Apply`: "Cannot convert 'System.String' to the type 'System.Management.Automation.SwitchParameter' required by parameter 'Confirm'", exit 1, nothing changed.
  - `-ToggleOff 'Clipboard sync across devices off' -Apply -Confirm:$false` in the `-Command` form: exit 0, DATA-CLIPSYNC applied, the value not set.
  - The example of the help, exactly as it is written: exit 0, one change restored, the value 0 again, as before the test.

## 1.26.2: 1.23.1 to 1.26.1 tested on Windows 10, and the firewall rules a standard user may not read there

1.23.1 to 1.26.1 had been tested on the Windows 11 test PC only. Asked for: test release v1.26.1 on the Windows 10 test PC, redo there the live checks of each release that apply to Windows 10, and fix what that finds. It found one bug, on Windows 10 only.

### What changed

- R-282 (bug, 1.13.0, Windows 10). Without elevation, FW-RULES said Error, "Not evaluated: part of the inventory could not be read", in every scan on the Windows 10 test PC: "Firewall rules could not be read: Access is denied." Windows 10 lets a standard user read the firewall profiles but not the rules. `Get-NetFirewallRule`, the CIM class `MSFT_NetFirewallRule` and the filters all refuse with a `CimException` whose `NativeErrorCode` is AccessDenied [VERIFIED on the test PC, with `runas /trustlevel:0x20000`, in both editions]. Windows 11 lets standard users read them: FW-RULES is not among the Errors of any scan without elevation on the Windows 11 test PC [VERIFIED: the Errors listed under Checked in 1.24.0, 1.24.1 and 1.24.2]. So the catalog cannot mark the check as one that needs elevation (`admin`), which would hide it from standard users on Windows 11 too.
  - Now, without elevation, a refusal of that kind (`Test-PlCimAccessDenied`: a `CimException` with `NativeErrorCode` AccessDenied or the CIM status 2, ACCESS_DENIED, also inside another exception) is recorded with `Add-PlInvNeedsAdmin`. `Test-PlInventoryFinding` then answers NeedsAdmin, "Run Palisade elevated to evaluate this check", as a check marked `admin` does, and its detail says that Windows lets only administrators read the firewall rules on this PC (Pester).
  - Elevated, or for any other failure, the check still says Error, as before (Pester).

### Decided

- PERS-EARLYBOOT says Error without elevation on the Windows 10 test PC, where it had findings on the Windows 11 test PC and so answered with a note. The Early boot place reads the Parameters keys of LmHosts and NSI, which standard users may not read on either Windows, and since 1.24.2 that leaves only its own check unanswered (R-269). With no findings it cannot say Pass, so Error is the answer 1.24.2 chose. Left as it is.
- `runas /trustlevel:0x20000` takes the Administrators group from the token but leaves its integrity level High [VERIFIED on the test PC: `whoami /groups`]. A standard user's session runs at Medium. The runs below without elevation are the same kind as those of the Windows 11 test PC, so the two compare; a read that Windows allows at High but not at Medium would not show in them.

### Checked

On the Windows 10 test PC: Windows 10 Pro 22H2, build 19045.6466, a VM in a workgroup, run over Remote Desktop.

- Tag v1.26.1 (c3f418a) built with `tools/build.py`: exit 0, 623 checks, 637 functions and 0 findings from every check and harness, the two builds with the same syntax tree (631,805 nodes). `dist/Palisade.ps1` and `dist/Palisade.Source.ps1` came out byte for byte the files of the GitHub release (SHA-256 9df1eb54... and ab4a01f5..., as in its `SHA256SUMS`), and the checkout was left unchanged: the build is reproducible on another PC and the other Windows.
- The twelve Pester suites of v1.26.1, 6,781 tests, none of them failing:
  - Elevated: Windows PowerShell 5.1.19041.6456 passed 6,778 and skipped 3; PowerShell 7.7.1 passed 6,779 and skipped 2.
  - Without elevation (`runas /trustlevel:0x20000`): PowerShell 7 passed 6,778 and skipped 3; Windows PowerShell passed 6,777 and skipped 4. The run of Windows PowerShell also took in the four tests written for R-282 below, against the build without the fix: the two that need the fix failed, and the other two passed.

  The counts are those of the Windows 11 test PC for 1.26.0 and 1.26.1, test for test.
- Full scans of v1.26.1, elevated and without elevation, in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1:
  - Elevated: the same 623 answers in all six, 296 Fail, 227 Pass, 78 N/A, 12 Warn, 10 Info and no Error. Every N/A gives its reason. The inventories, 2,396 to 2,401 items, differ only in the processes.
  - Without elevation: the same 623 answers in all six, 279 Fail, 170 Pass, 76 N/A, 71 that need elevation, 12 Info, 9 Warn and 6 Error. The 6 Errors name what they could not read: PERS-IFEO and PERS-ASEP the key of `DefenderAgentScan.exe` (and, for PERS-ASEP, `Fax\Device Providers`); PERS-POLICY the Policy Manager key of Defender; PERS-REGHIDE the 57 keys its walk could not open; PERS-EARLYBOOT the LmHosts and NSI keys (see Decided); FW-RULES the firewall rules (R-282). The first four are the four Errors of the Windows 11 test PC.
- Against 1.23.0, the release before on this PC, scanned again the same day in the same six:
  - Elevated: one difference, NET-WPRANK, new in 1.24.0, N/A with its reason (it needs Windows 11 24H2). The text of four answers changed as 1.24.0 meant it to: AV-AMSIPROV says whether its DLL is on disk, EXEC-VBSCRIPT and PRIV-ADMINPROT say more in their reason, and RA-RDPLOCKDISC names 21H2 as its first release.
  - Without elevation: 30 Errors became 6. 22 checks of the Persistence and Hiding parts went from Error to Pass, and PERS-TASKS and RA-RMM from Error to Info, "No findings in what a standard user can see" (R-268, R-269, R-272).
- `-About` of the release build, in both editions, prints `Feedback : Send all bugs, feedback, comments and questions to truvis.thornton@truv.is.`, and the script help has the line (1.26.1).
- Live, elevated, in both shells, with scripts outside the repository written again here:
  - PRIV-SVCACL (1.25.0, R-274): a service that starts only on demand, hosted by `svchost.exe` in a group that is not registered, run as LocalSystem, its DLL a text file in a new folder under ProgramData that BUILTIN\Users may change. With the DLL there, Fail, High, "Service DLL file is writable by standard users"; with it gone, Fail, High, naming the folder; with the service disabled, Pass; after removing the service and the folder, Pass, and nothing left. The build of 1.24.2 passed the check with the DLL there and with it gone.
  - PERS-POLICY (1.24.1, R-265): as the PC is, Pass; with an empty key under `HKCU\Software\Policies` that only SYSTEM may open, Pass, naming the key and saying that no policy the check judges is read there; with a second such key below `HKCU\Software\Policies\Microsoft\Windows\System`, which a rule names, Error, naming that key; with both removed, and the `System` key the test had made, Pass again.
- The speed of 1.26.0, timed against 1.25.0 in the same session, elevated, two rounds each: a full scan in Windows PowerShell 5.1 went from 71.6 to 56.9 seconds (21% less), and in PowerShell 7.7.1 from 40.0 to 36.0 seconds (10% less). Both builds gave the same status for each of the 623 checks.
- `tools/measure_window.ps1` after a real scan, in Windows PowerShell 5.1, at the three sizes, with every tab drawn (`-DrawTo`): no column narrower than its width at any size, the Check column 226 pixels at 1340 by 860. Rows wholly in view at 1340 by 860, 1100 by 720 and 1000 by 640: Hardening profiles 3, 3, 3; Top findings 8, 5, 3; Security settings 10, 7, 4; Quick hardening 18, 13, 9; Running & persistence 10, 7, 5. That is the table of 1.26.0, or one row more where Windows 10 draws its text a little smaller.
- The VM kit of v1.26.1 (`tools/vm_test.ps1 -BitsJob`, started with `-File` in Windows PowerShell 5.1 as 1.23.1 made possible), with PowerShell 7.2.24, 7.4.22, 7.5.13 and 7.6.11: the same 623 answers in each PowerShell, the same as the scans above, and 0 problems from `tools/compare_vm.py`. By itself PowerShell 7 loads ConfigDefender and AppLocker through the compatibility layer on this PC; with Palisade the firewall, mitigation and BITS values are those of Windows PowerShell in every version. The BITS job was removed.
- A scan in PowerShell 7.7.1 with every Windows module Palisade reads forced through the compatibility layer first (ProcessMitigations cannot be proxied, as on Windows 11) gave the 623 answers of Windows PowerShell; the inventories differ only in the processes.
- Not redone: the live detections and settings of 1.23.1 and 1.24.0 (`Test-Palisade120Detections.ps1`, `scenarios-120.psd1`, `scenarios-124.psd1`), which are on the Windows 11 test PC and not in the repository, and which test Windows 11 places and settings; and the false positives of 1.23.1, which are on Windows 11 26H2.
- With R-282, at this commit: `tools/build.py` exit 0, 623 checks, 639 functions and 0 findings from every check and harness, the two builds with the same syntax tree (632,751 nodes); `tests/combo_harness.py` 0 problems. The twelve Pester suites, 6,785 tests (the 6,781 of v1.26.1 and four for R-282), none failing: elevated, Windows PowerShell 5.1 passed 6,782 and skipped 3, PowerShell 7.7.1 passed 6,783 and skipped 2; without elevation, Windows PowerShell passed 6,781 and skipped 4, PowerShell 7 passed 6,782 and skipped 3. Full scans in the six versions: without elevation the same 623 answers in each, and against v1.26.1 one difference, FW-RULES from Error to NeedsAdmin, "Windows lets only administrators read the firewall rules on this PC: Access is denied." (5 Errors left); elevated the same 623 answers in each, and no difference from v1.26.1.

On the Windows 11 test PC, after the release: Windows 11 Enterprise 26H2, build 26300.10251, the VM of 1.23.1 to 1.26.1.

- Tag v1.26.2 (9179e09) built with `tools/build.py`: exit 0, 639 functions and 0 findings from every check and harness, the two builds with the same syntax tree (632,751 nodes). `dist/Palisade.ps1` and `dist/Palisade.Source.ps1` came out byte for byte the files of the GitHub release (9ac41796... and 566e2241...), and the checkout was left unchanged. `tests/combo_harness.py`: 0 problems.
- The twelve Pester suites, 6,785 tests, none failing:
  - Elevated: Windows PowerShell 5.1.26100.10248 passed 6,782 and skipped 3; PowerShell 7.7.1 passed 6,783 and skipped 2.
  - Without elevation (`runas /trustlevel:0x20000`): Windows PowerShell passed 6,781 and skipped 4; PowerShell 7 passed 6,782 and skipped 3.

  The counts are those of the Windows 10 test PC, and the skipped tests the same.
- Full scans of v1.26.1 and v1.26.2, one after the other, in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1:
  - Elevated: the same 623 answers in all twelve, 418 Fail, 166 Pass, 19 N/A, 14 Info, 6 Warn and no Error.
  - Without elevation: the same 623 answers in all twelve, 391 Fail, 117 Pass, 73 that need elevation, 17 N/A, 16 Info, 5 Warn and 4 Error. The 4 Errors are those of 1.24.2 to 1.26.1 on this PC: PERS-IFEO, PERS-ASEP, PERS-POLICY and PERS-REGHIDE, each naming what it could not read.
  - FW-RULES says Pass without elevation as elevated: Windows 11 lets a standard user read the firewall rules, so R-282 changes nothing here, as expected.

### After the release: a deployment package and pictures that show every detail

Asked for: the README up to date after the tests on both test PCs, pictures that show all the details, and a deployment package. Nothing in `src/` or `dist/` changed, so the version stays 1.26.2.

- The deployment package, new:
  - `deploy/Install-Palisade.ps1` checks every file against the package's `SHA256SUMS` before it copies anything, and installs into `%ProgramFiles%\Palisade`.
  - It adds a Start menu shortcut for every user, and an entry in Settings > Apps with the version and the uninstaller.
  - `deploy/Uninstall-Palisade.ps1` removes the folder, the shortcut and the entry, and keeps `%ProgramData%\Palisade` unless it is given `-RemoveData`.
  - `deploy/DEPLOY.md` is the guide.
  - `tools/make_package.py` builds `Palisade-<version>.zip` from a commit through git: the two builds, the nine profiles, the logo of `gen/logo.json` as `Palisade.ico`, the two scripts, the guide, the license, the notices and `SHA256SUMS`, with sorted entries and the time of the commit.
- `tools/screens.ps1` draws the main window and the reviews at 1920 by 1080 and a scale of 1, where it drew 1340 by 880 at 1.3. At that width the columns of the lists cut their texts. `-Width` and `-Height` are new.
- `-Picture` of `tools/screens.ps1` and `-Sizes` of `tools/measure_window.ps1` were `[int[]]`. Started with `powershell.exe -File`, two bugs followed [VERIFIED on the test PC]:
  - `-Picture 2,4` arrived as the number 24, so nothing was drawn and nothing was said.
  - `-Picture 6, 8, 9` bound 8 and 9 to other parameters by position.

  Both now take one text list, with ranges such as `1-5`, and stop on a number they do not know. They also refuse arguments by position.
- `tools/doccheck.py`:
  - K2 reads the code blocks of `deploy/DEPLOY.md` too.
  - K2 no longer takes `Install-Palisade.ps1` for `Palisade.ps1`: with the old pattern, the clean seed with an `-Destination` line is reported.
  - K6 covers `deploy/`.
  - Two seeded defects are new, 23 in all.
- `tools/build.py` checks that the scripts of `tools/` and `deploy/` parse, as it did for the test files only. They are run by hand, in a VM or on the PCs Palisade is deployed to.

### Decided after the release

- Windows PowerShell 5.1 cannot take `-Confirm:$false` after `powershell.exe -File`. It stops before the script runs, with "Cannot convert 'System.String' to the type 'System.Management.Automation.SwitchParameter' required by parameter 'Confirm'" [VERIFIED on the test PC: `dist/Palisade.ps1 -ListProfiles -Confirm:$false`, from `cmd.exe` and from PowerShell]. PowerShell 7 takes it.
  - The form that works is `powershell.exe -Command "& '<path>\Palisade.ps1' ... -Apply -Confirm:$false; exit $LASTEXITCODE"`. Run from a `.cmd` file with `-Profile essential -Apply -WhatIf`, it printed the WhatIf line, changed nothing and exited 0.
  - Without `; exit $LASTEXITCODE`, `-Command` ended with 1 where the script had returned 2 [VERIFIED].
  - `deploy/DEPLOY.md` and the README's "Command line" give that form.
  - The `-Restore` example of the script help (`src/00_header.ps1`) uses `-File` with `-Confirm:$false`, so it fails in Windows PowerShell. It is left for the next version: the package holds the released 1.26.2, byte for byte.

### Checked after the release

On the Windows 11 test PC:

- `tools/make_package.py` run twice from the same commit gave the same ZIP, byte for byte, with 18 files. Its `Palisade.ps1` is the release file, 9ac41796...
- Installed elevated from the ZIP, after every extracted file was given the mark of a download [VERIFIED]:
  - in Windows PowerShell 5.1: exit 0, 18 files, none of them with the mark;
  - the folder owned by Administrators, with its inheritance off: Administrators and SYSTEM have full control, Users may read and run;
  - the shortcut runs `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\Palisade\Palisade.ps1"` minimized, with the icon;
  - the entry says 1.26.2;
  - `-About` from Program Files gives the hash of the release.

  The first version of the installer left the folder with the rights it inherits from Program Files. Those let the installing account change the folder from a session that is not elevated [VERIFIED: `Get-Acl`]. That is fixed.
- Installed again over itself: exit 0, the same state.
- A package with one byte added to `profiles/home.json`: exit 1, naming the file, and the installed copy unchanged.
- `-Destination` a folder that holds another file: exit 1, and the file kept.
- The uninstall command of the entry, run as Settings runs it: exit 0. The folder, the shortcut and the entry were gone, and `%ProgramData%\Palisade` was kept. Run again: exit 0, nothing to remove.

  The first version of the uninstaller, run from the package folder, fell back to its own folder and removed the package. It no longer falls back to its own folder.
- From 32-bit Windows PowerShell (SysWOW64), the installer hands over to the 64-bit one: the install lands in `C:\Program Files\Palisade` and in the 64-bit view of the registry, with no folder under Program Files (x86) and no `WOW6432Node` entry. The 32-bit uninstaller, run from the package folder, removed it.
- In PowerShell 7.7.1 the install is the same.
- Without elevation (`runas /trustlevel:0x20000`): the installer exits 3, the uninstaller with `-NoElevate` exits 3, and nothing changed.
- As SYSTEM, from a scheduled task, as a management tool runs it (the task was deleted afterwards):
  - install: exit 0, with the shortcut and the entry;
  - `-About`: elevated, data folder `C:\ProgramData\Palisade`;
  - `-NoGui -ReportFormat Json,Html`: exit 0 in 88 seconds, with both reports;
  - `-Profile essential`: a preview, exit 0;
  - uninstall: exit 0, with the data folder kept.

  Nobody was at the console, since the session ran over Remote Desktop. So the console user was empty, and the per-user checks read the settings of SYSTEM [VERIFIED: the `os` part of the JSON report; `Get-PlConsoleUserSid`]. `deploy/DEPLOY.md` says so.
- Not tested [UNVERIFIED]:
  - Intune and Configuration Manager themselves;
  - a PC whose execution policy is AllSigned;
  - a profile applied as SYSTEM;
  - the uninstaller's own request for elevation (a UAC prompt), when Settings starts it without;
  - the package on Windows 10.
- The 15 pictures were drawn again from 1.26.2 at the new size. None holds the name of the PC or of the user, or an account SID: a byte search found none, and the PNG files carry no text chunks.
- `tools/doccheck.py`: the self-test caught its 23 seeded defects; 0 findings.
- The parser of Windows PowerShell 5.1 and of PowerShell 7 read the two scripts of `deploy/` and the two tools with no error, and so did the tree-sitter parser of the build.

## 1.26.1: where to send bugs and feedback

Asked for after 1.26.0: the About window should say to send all bugs, feedback, comments and questions to truvis.thornton@truv.is.

### What changed

- R-281 (asked for). The About window, `-About` and the script help named the contact address, but not what it is for.
  - The About window now says "Send all bugs, feedback, comments and questions to truvis.thornton@truv.is." under the license line, at the top of the window where it is read first.
  - The text of the window, which Copy puts on the clipboard, has a Feedback line under Contact with the same sentence, and `-About` a `Feedback` property.
  - The script help has a Feedback line under Contact in its notes.
  - The sentence is built from the contact address (`$script:PlFeedback`), so the two cannot differ.

### Checked

- `tools/build.py` exit 0: 623 checks, 637 functions and 0 findings from every check and harness, the two builds with the same syntax tree (631,805 nodes). `tests/combo_harness.py`: 0 problems.
- Elevated, on the Windows 11 test PC: `tests/Palisade.Tests.ps1` passed 3,179 of 3,181 in Windows PowerShell 5.1.26100.10248 and 3,180 in PowerShell 7.7.1, none failing, the others skipped as in 1.26.0; `tests/Items.Tests.ps1` passed 32 of 32 in each. Among them, the About text has the Feedback line right under Contact, and the About window the sentence under the license.
- `-About` of the production build prints `Feedback : Send all bugs, feedback, comments and questions to truvis.thornton@truv.is.`
- The About picture of the README was drawn again from this build with `tools/screens.ps1 -Picture 10`; it shows the SHA-256 of the build, 9df1eb54...

## 1.26.0: a faster scan, and a window whose lists stay readable at any size

Two things were asked for after 1.25.0: performance work, and a window that is clean and organized in a way that makes sense. A scan was timed check by check and part by part on the Windows 11 test PC, and every tab of the window was drawn after a real scan at its default size, at 1100 by 720 and at its minimum size.

### What changed

- R-275 (performance). Each settings check read some 30 fields of its catalog entry, of its targets and of what its evaluator returned, one `Get-PlField` call at a time. In Windows PowerShell 5.1 a function call costs about 0.15 ms, so most of the 38 seconds the settings checks took went into those calls [VERIFIED on the test PC: function profile].
  - Now each of those objects is read once into a table (`Get-PlFieldMap`), and `Test-PlApplies`, `New-PlResult` and `Invoke-PlCheck` read the table.
  - A field that is there and holds nothing still differs from one that is missing: the defaults of `serviceAbsent`, `requiresAbsent`, `impact` and an evaluator without a status are those of 1.25.0 (Pester, every catalog check against the single-field readers).
  - `Get-PlCheckTip`, no longer called, is gone; `New-PlResult` builds the same tooltip.
- R-276 (performance). An elevated scan listed the optional features with dism.exe before the first check, 5 to 7 seconds with the window on "Reading optional features...". The features on demand were listed later, when a check first needed one, for as long again.
  - Now both lists are started together when the scan starts (`Start-PlDismPrefetch`, about 0.1 s), dism.exe reads them while the checks run, and the first check that reads a feature waits only for what is left. On the test PC two dism.exe started together each ended with exit code 0, in 6.6 seconds for both.
  - A list dism.exe could not give (an exit code, a time-out) is read again the old way, and the log says so (Pester, exit 740).
  - Recall is answered from the list instead of a WMI query of about 1.9 seconds. The list and `Win32_OptionalFeature` held the same 135 features on the test PC [VERIFIED on the test PC].
  - The sorted names of the features on demand are kept with the list instead of being sorted again for each lookup.
- R-277 (performance, 1.10.0). The Persistence part took 17 to 18 seconds in Windows PowerShell 5.1, and 4.3 of them went into reading the signatures of 261 files one at a time.
  - Now it first works out every file its places name, then reads their signatures together (`Invoke-PlSignaturePrefetch`, as the Services and Tasks parts already did), then rates the items (Pester, the order of the two steps).
  - What a watched place reads is worked out once per place, not once per value (`Get-PlWatchedSpec`), and text and DWORD values are converted where they are read (`Get-PlRegValues`; Pester, every value type).
  - The part takes 11.6 seconds; 62 signatures are still read one at a time.
- R-278 (performance, 1.15.0). The registry walk of PERS-REGHIDE handed every value it read to the payload test, 3.8 seconds in Windows PowerShell 5.1. The test finds nothing in text under 256 characters or binary data under 512 bytes, which is most of what the walk reads [VERIFIED: source of `Test-PlStoredPayload`].
  - Now only a value that can hold a payload is tested: 1.9 seconds in Windows PowerShell and 3.1 instead of 4.8 in PowerShell 7, with the same findings.
  - A test plants a program, a script, a script in an expandable string and a script in a list of strings in a key of the user, beside a program and a script that are too short: the walk finds the four and passes the two (Pester, live).
- R-279 (performance). A scan makes some 2,400 inventory items, and each cut four texts to their limits with a call each, made two lists with `New-Object` and listed its actions with a pipeline. Now a text is cut only when it is longer than its limit, the lists are made with `::new()` and the actions with a loop. The items are the same (Pester and the harnesses).
- R-280 (bug). The window at 1100 by 720, a common laptop size:
  - Security settings listed 2 of its rows and Running & persistence 4, because the detail pane below them kept 240 and 200 pixels, empty until a row was selected [VERIFIED: drawn on the test PC].
  - On the Overview, the top findings and the categories shrank to their headings, as the profile list kept 240 pixels.
  - The Check column of Security settings, the name of each check, got what the fixed columns left: 20 pixels at the default size of 1340 by 860 and below. Below that, WPF squeezed the fixed columns to a few letters ("Harde", "Seve"), and the Why flagged column of Running & persistence had 20 pixels too [VERIFIED: drawn, and measured from the layout].
  - Security settings had two primary buttons side by side, Details and actions and Harden selected, and Running & persistence a drop-down without a label beside its primary button.
  - Now:
    - the list and its detail pane share the height of the tab, two to one, and the Overview's profiles and findings two to three, each with a minimum: three profiles and three findings still show at the smallest size;
    - the names of checks and items, the values and the paths take the room that is left, in proportion, and a column of a fixed width keeps that width, so a narrow window scrolls the list sideways instead of cutting its headings;
    - every tab that lists rows has the same two rows: what the list shows, Search first, then what to do with the selected rows, the tab's one primary command first;
    - the profile buttons of the Overview sit in a row above the list; the Changes tab keeps the commands for the journal as a whole on the right;
    - the Action list of Running & persistence has a label;
    - an empty detail pane says what it will show, and the hints under the buttons say less.
  - `tools/xamlcheck.py` rule X14 now also holds every tab, and every window without tabs, to one primary button at most (two seeded cases in its self-test).
- The pictures of the main window in the README are drawn again on the Windows 11 test PC with 1.26.0. The names of the PC and the user, and the SIDs of its accounts, are replaced in every text drawn.

### Decided

- Four slow reads are left as they are, as the time goes to Windows and not to Palisade:
  - the installed updates of UPD-RECENT, 2.5 to 2.9 seconds;
  - the first read of the services from WMI, shared by the checks after it;
  - some 1,200 event logs, each read from the event log service, 3.8 seconds;
  - the signatures of the running processes.
- The DISM lists are started only elevated, as before, and only when the scan has a check that reads one of them.
- The window keeps its default size, 1340 by 860, and its minimum, 1000 by 640. At the minimum, Security settings shows four rows and scrolls sideways.
- The review, details, About and Export report windows did not change. Their pictures, from 1.14.0 on Windows 10, were drawn again on Windows 11 after the release, while the Remote Desktop session was connected: without a display Windows draws nothing. No button of a dialog was pressed; each was built as Palisade builds it, shown off screen, drawn and closed. The scripts that drew the pictures and measured the window are now in the repository: `tools/screens.ps1` draws all fifteen pictures, and `tools/measure_window.ps1` measures the lists and draws the tabs. Run on the test PC, the first drew all fifteen, with the two policy values of picture 7 gone afterwards, and the second gave the numbers of the table above.
- 1.26.0 rather than 1.25.1: the window's layout changed, as in 1.14.0.

### Checked

On the Windows 11 test PC: Windows 11 Enterprise 26H2, build 26300.10251, a VM in a workgroup.

- `tools/build.py` exit 0: 623 checks, 637 functions and 0 findings from every check and harness, the two builds with the same syntax tree (631,634 nodes). `tests/combo_harness.py`: 0 problems.
- A full scan of each build, timed in the same session (`time-scan.ps1`, outside the repository), elevated, one after the other:

  | | 1.25.0 | 1.26.0 |
  |---|---|---|
  | Windows PowerShell 5.1, whole scan | 96.9 s | 66.4 s |
  | settings checks | 37.8 s | 20.0 s |
  | inventory | 58.7 s | 46.2 s |
  | Persistence part | 17.9 s | 11.6 s |
  | Hiding part | 7.5 s | 5.5 s |
  | EventLogs part | 5.0 s | 3.8 s |
  | PowerShell 7.7.1, whole scan | 57.7 s | 46.9 s |
  | settings checks | 20.4 s | 13.9 s |
  | inventory | 37.2 s | 32.9 s |
  | Persistence part | 9.5 s | 6.4 s |

  The two builds gave the same status for each of the 623 checks in each shell, and each shell the same as the other. A single check that read a list of DISM waits for what is left of it: UPD-SUPPORT, the first, went from 10.9 s to 1.2 s in Windows PowerShell, and NET-SNMPFEAT from 5.5 s to under 1 s. Times vary by a few seconds from one scan to the next; the Processes part, 8 to 10 s, is the signatures of the running programs and did not change.
- The twelve Pester suites ran 6,781 tests, none failing:
  - Elevated: Windows PowerShell 5.1.26100.10248 passed 6,778 and skipped 3; PowerShell 7.7.1 passed 6,779 and skipped 2.
  - Without elevation (`runas /trustlevel:0x20000`): Windows PowerShell passed 6,777 and skipped 4; PowerShell 7 passed 6,778 and skipped 3.

  The skipped tests are those of 1.24.2. Nothing was left behind.
- Live, in both shells: the registry walk test of R-278 wrote its six values to a new key of the user and deleted the key.
- Full scans, elevated and without elevation, in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1: the same 623 answers in all six each way, and the same answers as 1.25.0. The inventory held 2,233 to 2,368 items, within four of 1.25.0 in each shell, the difference being programs that started or ended between the scans.
- The window after a real scan, in Windows PowerShell 5.1, measured from its layout (`measure-gui.ps1`, outside the repository then, now `tools/measure_window.ps1`: the rows of each list wholly in view, and every column narrower than its width) and drawn off screen in Light and Graphite (`render-gui.ps1`, now `-DrawTo` of the same tool):

  | Rows in view | 1.25.0 at 1340 by 860 | 1.26.0 | 1.25.0 at 1100 by 720 | 1.26.0 | 1.25.0 at 1000 by 640 | 1.26.0 |
  |---|---|---|---|---|---|---|
  | Hardening profiles | 6 | 3 | 6 | 3 | 6 | 3 |
  | Top findings | 6 | 8 | 0 | 5 | 0 | 3 |
  | Security settings | 7 | 10 | 2 | 6 | 0 | 4 |
  | Quick hardening | 17 | 18 | 11 | 12 | 8 | 9 |
  | Running & persistence | 10 | 10 | 4 | 7 | 1 | 4 |

  In 1.25.0, 11 columns of Security settings and 8 of Running & persistence were narrower than their width at 1100 by 720, and the Check column had 20 pixels at all three sizes; in 1.26.0 no column is narrower than its width at any of them, and the Check column has 226 pixels at 1340 by 860. Each tab has one primary button or none. Every control of 1.25.0 is still in the window, with the same name, so the code behind it is unchanged (pslint: 50 buttons wired). The pictures in the README were drawn at 1340 by 880, where the Overview gives the profiles the same 135 pixels as the final build.
- For the picture of the comparison, two policy values, EnableMulticast under `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` and AllowCrossDeviceClipboard under `HKLM\SOFTWARE\Policies\Microsoft\Windows\System`, were set after a reference was saved and removed after the picture, with the DNSClient key the script had made. Read back afterwards: neither is there.

## 1.25.0: the DLL a hosted service runs, checked for who can change it

1.24.2 saw a gap in PRIV-SVCACL and left it: for a service the service host runs, only the service host was checked, not the DLL it runs.

### What changed

- R-274 (bug, 1.10.0). PRIV-SVCACL looks for services whose program standard users can change, and its catalog entry says "a service binary (or its DLL)". For a service that `svchost.exe` runs, it checked only `svchost.exe`. That file is part of Windows, and the check leaves files in the Windows folders alone, so the DLL named by `Parameters\ServiceDll`, which runs as the service account, was never looked at [VERIFIED: source, and live below].
  - Now, for a service that is not disabled and runs as a privileged account (LocalSystem, LocalService or NetworkService, as for the program itself), the DLL is checked the same way:
    - a DLL standard users can change is High;
    - a folder they can write to is Medium, or High when the DLL is missing.
    - The finding names the DLL: "Service DLL file is writable by standard users" (Pester).
  - A DLL in the Windows folders is left alone, as the programs there are.
  - The services the service manager does not list are rated by PERS-SERVICES and are not checked: the scan has no account for them.
  - The DLL is now read for PRIV-SVCACL too, for the services it checks (`Get-PlServiceDllFor`). A Parameters key that cannot be read leaves PRIV-SVCACL unanswered only for those, which changes what R-271 said in 1.24.2 (Pester).
  - The catalog entry and the text of what the check does name the DLL.

### Decided

- The DLL is checked with the rules the program is checked with, folder included. A hosted service whose DLL sits outside the Windows folders is a third-party service, so the same reasoning applies.

### Checked

On the Windows 11 test PC: Windows 11 Enterprise 26H2, build 26300.10251, a VM in a workgroup.

- `tools/build.py` exit 0: 623 checks, 630 functions and 0 findings from every check and harness, the two builds with the same syntax tree (626,483 nodes). `tests/combo_harness.py`: 0 problems.
- The twelve Pester suites ran 6,769 tests, none failing:
  - Elevated: Windows PowerShell 5.1.26100.10248 passed 6,766 and skipped 3; PowerShell 7.7.1 passed 6,767 and skipped 2.
  - Without elevation (`runas /trustlevel:0x20000`): Windows PowerShell passed 6,765 and skipped 4; PowerShell 7 passed 6,766 and skipped 3.

  The skipped tests are those of 1.24.2. Nothing was left behind.
- Live, elevated, in both shells (`svcdll-live.ps1`, outside the repository). The test made a service that starts only on demand, hosted by `svchost.exe` in a svchost group that is not registered, run as LocalSystem. Its DLL was a text file in a new folder under ProgramData that BUILTIN\Users may change:
  - with the DLL there: PRIV-SVCACL Fail, the service High, "Service DLL file is writable by standard users";
  - with the DLL gone: Fail, High, naming the folder;
  - with the service disabled: Pass;
  - after removing the service and the folder: Pass as before, and nothing left behind.
- The same test with the build of 1.24.2 from main passed PRIV-SVCACL with the DLL there and with it gone [VERIFIED on the test PC].
- Full scans, elevated and without elevation, in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1: the same 623 answers in all six each way, and the same answers as 1.24.2 but for values that change with time. On this PC, 208 of the 279 services run as a DLL, and every one of those DLLs is under `C:\Windows`, so the new check had nothing to flag.

## 1.24.2: each unreadable key charged to the checks it was read for, across the Hiding, Services and Tasks parts

1.24.1 left one thing open on the Windows 11 test PC. Without elevation, 15 of the 18 Errors still came from the Hiding, Services and Tasks parts: there, a key that could not be read left every check of the part unanswered. Making each read name its checks turned up two more bugs, R-270 and R-273.

### What changed

- R-269 (bug, 1.13.0). Without elevation, 12 checks of the Hiding part said Error because of two keys: `Services\LmHosts\Parameters` and `Services\Nsi\Parameters`, which a standard user may not read [VERIFIED on the test PC; an administrator reads both].
  - The Early boot place reads them, for the DLL of each service that starts in safe mode with networking; LmHosts and NSI are both listed under `SafeBoot\Network` [VERIFIED on the test PC]. No other place reads them.
  - Now each place is read for its own checks (`Invoke-PlReadFor`, which sets `$script:Pl.ReadFor` of 1.24.1 and sets it back), so a key a place could not read leaves only that place's checks unanswered (Pester).
- R-270 (bug, 1.15.0). Eight of the fifteen places rate the programs they find with `Measure-PlInvItem`, which tags RA-RMM. Their lists of checks did not name RA-RMM [VERIFIED: pslint's call tracing on each place's body]. So a place that failed left RA-RMM answered on a list that missed that place's programs.
  - Each place now lists every check it can tag.
  - `tools/pslint.py` (rule 19) now compares each place's list with what its body can tag, as it already did for the parts. A copy of the build with RA-RMM taken off the BITS place was caught.
- R-271 (bug, 1.13.0). Without elevation, PRIV-UNQUOTED said Error because the Parameters keys of three hosted services (nsi, lmhosts, ZTHELPER) could not be read.
  - That key holds the DLL a hosted service runs, which the rating reads: PERS-SERVICES and RA-RMM. PRIV-UNQUOTED reads the image path, and PRIV-SVCACL checks the image and its folder (`Add-PlWritableChecks -Exe`) [VERIFIED: source].
  - Now the DLL is read for PERS-SERVICES and RA-RMM alone (Pester). A key the Services part reads for every service still marks all four checks.
- R-272 (bug, 1.13.0). Without elevation, PERS-TASKS said Error because the search for hidden tasks could not open `Schedule\TaskCache\Tree`, which Windows 11 keeps from standard users [VERIFIED on the test PC].
  - The search was written not to count that without elevation. It records an error only "as administrator", and the corpus case "task tree cannot be opened, as a standard user" expects none. Since 1.13.0 the unreadable key itself left the Tasks part unanswered, which undid that.
  - Without elevation, PERS-TASKS and RA-RMM answer Info, "No findings in what a standard user can see", and say to run elevated. Now a key that could not be read without elevation is named in that answer instead of leaving them unanswered (`$script:PlUserViewChecks`; Pester).
  - The search is read for PERS-TASKS and RA-RMM alone. Elevated, a tree that cannot be opened still leaves them unanswered, as before (Pester).
- R-273 (bug, 1.15.0). The registry walk of PERS-REGHIDE skipped every key it could not open, and said nothing.
  - Walking the same keys on the test PC, it could not open 7 elevated and 114 without elevation (7 under `HKLM\SOFTWARE`, 107 under the services) [VERIFIED on the test PC, with a copy of the walk outside the repository].
  - The 7 are `Policies\Microsoft\Windows Advanced Threat Protection\Task` in both views, and these keys below the services: `PolicyAgent\Parameters\Cache`, `NDIS\Parameters\Reserved`, `mpssvc\Parameters\AppCs`, `BTHPORT\Parameters\Keys` and `ADOVMPPackage\Final`.
  - Now, without elevation, a key the walk cannot open is noted as unread, which leaves PERS-REGHIDE unanswered, as elevation reads it. Elevated, the keys that administrators may not open are named in the check's detail, and the check answers. A test locks a key under HKCU to SYSTEM and finds it both ways (Pester).

### Decided

- Without elevation, a key that could not be read is named in the answer of PERS-TASKS and RA-RMM, not turned into Error. That answer is already Info and not Pass: it says the list holds only what a standard user can see, and says to run elevated. A part that failed still leaves them unanswered, and so does a key that could not be read elevated.
- PERS-REGHIDE names, elevated, the keys administrators may not open, instead of saying Error. Its walk already leaves out keys by design (the Microsoft and Classes keys, and anything deeper than three levels below the services), and the 7 keys on the test PC belong to Windows and Defender for Endpoint. An Error there would be in every elevated scan of that PC. Reading them as SYSTEM, or with the backup privilege, was not taken up, as decided in 1.24.1.
- Seen, not changed: PRIV-SVCACL checks whether standard users can change the program of a privileged service, but for a hosted service that program is the service host. The DLL it loads is not checked. Done in 1.25.0 (R-274).

### Checked

On the Windows 11 test PC: Windows 11 Enterprise 26H2, build 26300.10251, a VM in a workgroup.

- `tools/build.py` exit 0: 623 checks, 628 functions and 0 findings from every check and harness, the two builds with the same syntax tree (626,145 nodes). `tests/combo_harness.py`: 0 problems.
- The new comparison in pslint caught a copy of the build whose BITS place no longer listed RA-RMM; the build itself passes it.
- The twelve Pester suites ran 6,761 tests, none failing:
  - Elevated: Windows PowerShell 5.1.26100.10248 passed 6,758 and skipped 3; PowerShell 7.7.1 passed 6,759 and skipped 2.
  - Without elevation (`runas /trustlevel:0x20000`), one test failed in each shell: it took elevation from the PC, and without it RA-RMM now names the key instead of being unanswered (R-272). It is now pinned to elevated, like the five tests of R-267. Windows PowerShell passed 6,756 and skipped 4; PowerShell 7 passed 6,757 and skipped 3. After the fix, its Describe and the new one passed elevated and without elevation in both shells (190 and 5 tests elevated; 189 and 5 without elevation, plus the `bcdedit` test, which needs elevation).

  The skipped tests are those of 1.24.1. Nothing was left behind.
- Full scans, elevated, in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1:
  - The same 623 answers in each: 418 Fail, 166 Pass, 19 N/A, 14 Info, 6 Warn and no Error.
  - Against the scans of 1.24.1 nothing changed but the state of the Windows Update service at that moment. PERS-REGHIDE passes and names the 7 keys of R-273.
- Full scans without elevation, in the same six:
  - The same 623 answers in each: 391 Fail, 117 Pass, 73 that need elevation, 17 N/A, 16 Info, 5 Warn and 4 Error.
  - Against 1.24.1, PRIV-UNQUOTED and 11 checks of the Hiding part went from Error to Pass, and PERS-TASKS and RA-RMM from Error to Info, each naming the keys.
  - PERS-REGHIDE still says Error, now because of the 114 keys of R-273, not because of the Early boot place.
  - The 4 Errors: PERS-IFEO and PERS-ASEP name the key of `DefenderAgentScan.exe`; PERS-POLICY names the Policy Manager key of Defender; PERS-REGHIDE names the keys its walk could not open.
  - PERS-SERVICES and PERS-EARLYBOOT have findings, and say that their list may be incomplete because of the keys of R-271 and R-269.

## 1.24.1: a policy key that no rule looks at, a key that stopped the inventory without elevation, and the tests that need it

The two things 1.24.0 left open on the Windows 11 test PC: PERS-POLICY was not evaluated in any elevated scan, and five Pester tests failed without elevation. Finding the five led to a third: without elevation, the Persistence part of the inventory stopped at one key.

### What changed

- R-265 (bug, 1.13.0). PERS-POLICY said Error, "Not evaluated", in every elevated scan on the test PC. The policy walk met `HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection\Task`, which administrators may not read, and since 1.13.0 any key of a part of the inventory that could not be read leaves the checks of that part unanswered.
  - [VERIFIED on the test PC] As an administrator, opening the key to read it fails with "Requested registry access is not allowed", and so does opening it only to read its permissions. Its parent has no values, `Task` is its only subkey, its permissions are inherited (SYSTEM and Administrators full control, owner SYSTEM). The Defender for Endpoint service (Sense) is installed, starts manually and was stopped.
  - [UNVERIFIED] What the key holds and what made it: no Microsoft page found names it, and it was not read as SYSTEM.
  - Now a key that could not be read leaves PERS-POLICY unanswered only when one of its rules could judge a value in it: when the key is one a rule names, lies below one, or lies above one. Each rule names the key a program reads its policy from by the start of its pattern, from `\Policies` on (`Get-PlRegexLiteralPrefix`, `Test-PlPolicyKeyJudged`). A key anywhere else holds no policy the check judges, so the check answers, and its detail names the key and says so. A path outside the two roots, and a rule whose pattern does not start at `\Policies\`, count as judged (Pester).
  - [INFERENCE] A policy value works only in the key the program reads it from: a copy of a rule's path below another key does nothing. So the rules are matched from `\Policies` on, where the walk starts.
- R-266 (bug, 1.13.0). A key that could not be read was counted once per read: the walk reads the values of a key and then its subkeys, so one key made "2 registry key(s) could not be read". Each key now counts once. The sentence also ended in two full stops, as Windows ends its message with one ("is not allowed.."); it ends in one now (Pester).
- R-267 (tests). Five tests failed without elevation and passed elevated. A run of the suites without elevation at the commit of 1.24.0 on main, in both shells, named them [VERIFIED on the test PC]:
  - Three of LOG-AUTOLOGGER mock every read but took elevation from the PC, and the check needs elevation, so without it they got "Run Palisade elevated". They now set elevation themselves and run either way.
  - Two run the Persistence part of the inventory: one with a root certificate store that cannot be read, one with a WMI subscription whose bindings cannot be read. Without elevation the part stopped before it reached what they test (R-268). With that fixed they run either way.
  - No test was marked to skip.
- R-268 (bug, 1.10.0 and 1.13.0). Without elevation, the Persistence part of the inventory stopped at `Image File Execution Options\DefenderAgentScan.exe`. Its permissions let SYSTEM change it and Administrators read it, and nobody else [VERIFIED on the test PC, in the 64-bit and the 32-bit view].
  - The read of an IFEO debugger was not guarded, so nothing after the IFEO keys was read: SilentProcessExit, the accessibility programs, AppInit and the rest of the part. Its 13 checks said Error, "The Persistence part of the inventory stopped with an error".
  - The review of 1.24.0 put all 29 Errors without elevation down to the LmHosts and Nsi keys; 13 of them were this.
  - With that read guarded, the same key was still read for the Verifier DLL row of PERS-ASEP, and since 1.13.0 a key that a part could not read leaves every check of the part unanswered. So the 13 Errors stayed [VERIFIED on the test PC, a scan of the build in between].
  - Now a key of Image File Execution Options or SilentProcessExit that cannot be read leaves PERS-IFEO unanswered, naming the key, and PERS-ACCESSIBILITY too when the key is an accessibility program's.
  - A key that a collector reads for some checks only marks those checks: each watched place is read for the check of its row (`$script:Pl.ReadFor`, kept with each note of `Add-PlRegUnread`). A check that did not read the key does not name it. A key read for the part as a whole marks every check of the part, as before (Pester).
  - Without elevation on this PC, 11 checks that said Error now answer, and the scan has 18 Errors instead of 29 (see Checked).

### Decided

- The rule rests on where the rules look, which Palisade knows, and not on a list of keys Windows protects, whose content Palisade cannot read. A key that denies administrators where a rule looks, as a policy that switches off Defender could be hidden, still leaves PERS-POLICY an Error.
- Reading keys with the backup privilege, which opens a key whatever its permissions, was not taken up: every registry read of Palisade would then pass over permissions, for one key no check judges.
- Not changed: the Hiding, Services and Tasks parts read their keys for the part as a whole. Without elevation, the LmHosts and Nsi service keys and the task cache still leave every check of those parts unanswered (15 of the 18 Errors under Checked). Giving those reads their checks, as the watched places now have, is left for a later release. Done in 1.24.2 (R-269 to R-272).

### Checked

On the Windows 11 test PC: Windows 11 Enterprise 26H2, build 26300.10251, a VM in a workgroup.

- `tools/build.py` exit 0: 623 checks, 627 functions and 0 findings from every check and harness, the two builds with the same syntax tree (625,108 nodes).
- The twelve Pester suites without elevation, at the commit of 1.24.0 on main, started with `runas /trustlevel:0x20000`:
  - Windows PowerShell 5.1.26100.10248: 6,707 passed, 5 failed, 4 skipped.
  - PowerShell 7.7.1: 6,708 passed, 5 failed, 3 skipped.

  The five that failed in each are those of R-267.
- The twelve Pester suites at this commit ran 6,756 tests, none failing:
  - Elevated: Windows PowerShell 5.1 passed 6,753 and skipped 3; PowerShell 7.7.1 passed 6,754 and skipped 2.
  - Without elevation: Windows PowerShell passed 6,752 and skipped 4; PowerShell 7 passed 6,753 and skipped 3.

  The skipped tests run only without elevation, only elevated (the boot store against `bcdedit`, a report of the audit policy) or only in the other edition. Nothing was left behind.
- Live, elevated, PERS-POLICY on this PC's registry, in both shells (`policy-live.ps1`, outside the repository):
  - as the PC is: Pass, naming the Defender for Endpoint key;
  - with an empty key under `HKCU\Software\Policies` that only SYSTEM may open: still Pass, naming both keys;
  - with a second such key below `HKCU\Software\Policies\Microsoft\Windows\System`, a key a rule names: Error, naming that key;
  - with both removed: Pass again, nothing left behind.
- Full scans, elevated, in Windows PowerShell 5.1 and PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1:
  - The same 623 answers in each: 418 Fail, 166 Pass, 19 N/A, 14 Info, 6 Warn and no Error.
  - Against the scans of 1.24.0, PERS-POLICY went from Error to Pass. The rest that differs is what changes with time: the signature time, the days since the update, and whether the Windows Update service was running at that moment.
  - The inventories differ only in the processes.
- Full scans without elevation, in the same six:
  - The same 623 answers in each: 391 Fail, 105 Pass, 73 that need elevation, 18 Error, 17 N/A, 14 Info and 5 Warn.
  - Against 1.24.0, 11 checks of the Persistence part went from Error to Pass (R-268).
  - The 18 Errors: PERS-IFEO and PERS-ASEP name the key of `DefenderAgentScan.exe`; PERS-POLICY names the Policy Manager key of Defender, below a key a rule names; 12 checks of the Hiding part name the LmHosts and Nsi keys; PERS-TASKS names the task cache; PRIV-UNQUOTED and RA-RMM name three service keys.

## 1.24.0: what each check needs that a Windows 11 PC may not have, and the two sets of detections side by side

The request was "do all the checks and work like we did for win 10 that dont need seperate VMs": the Windows 10 work of 1.22.0 and 1.23.0 (`docs/WINDOWS11-BRIEF.md`) done again for Windows 11, on the Windows 11 26H2 test PC. Three reads were done in parallel and their claims checked against the pages they cite or this PC: the releases, editions and components of Windows 11; what 26H2 changed; and the hiding places and watched places of 1.20.0 to 1.22.0 against those of 1.21.0.

### What changed

- R-245 (bug, 1.20.0). CRED-RESTRICTEDADMIN failed on the value the Microsoft Security Baseline sets: MSB-10671 recommends the policy `AllowProtectedCreds` = 1 (so that clients can connect with Remote Credential Guard), and the check treated that policy as acceptance of Restricted Admin, a Fail with Remote Desktop on. Applying the Baseline profile made it fail. The policy at 1 is now Info, named as the baseline's; the `Lsa` value `DisableRestrictedAdmin` = 0, which attackers set, is judged as before. [VERIFIED: tools/msb_win11_25h2.json, MSB-10671, RecommendedValue 1] A Pester test applies the recommended value of MSB-10671 and expects no Fail or Warn.
- R-246 (bug, 1.15.0). The files of other users (PowerShell profiles, Windows Terminal settings, `.wslconfig`, `authorized_keys` and the rest) were read only for accounts whose SID starts `S-1-5-21-`. A Microsoft Entra ID account, the usual sign-in of a Windows 11 PC in a company, starts `S-1-12-1-`, so on an Entra joined PC only the scanning account was read. Both are read now. [INFERENCE: this PC is in a workgroup, so it was tested in Pester only; the prefix is the one the check of the local Administrators group already uses for Entra ID members]
- R-247 (duplicate, 1.10.0 and 1.15.0). `SafeBoot\AlternateShell` was judged twice: by the watched-place row `safebootshell` (PERS-ASEP, High, no action) and by PERS-EARLYBOOT (High, with an action that writes `cmd.exe` back). The row moved to the snapshot-only list (`x-safebootshell`), so the place is still recorded in a snapshot and judged once; its two harness cases left with it (PERS-EARLYBOOT has its own Pester test).
- R-248 (duplicate, since 1.15.0). An AMSI provider that is not signed was a Fail of AV-AMSIPROV and a High item of PERS-EVASION, and the two disagreed on a signature that could not be read. AV-AMSIPROV now judges only whether a provider is registered whose DLL is on disk, so that scripts are scanned, and lists each provider with its signature; PERS-EVASION judges the signature, and can remove the provider.
- R-249 (text). PERS-EVASION named the Sysmon altitude and `HVCIDisallowedImages`, which the watched-place rows of 1.21.0 report under PERS-ASEP. The two texts now say where each is, and PERS-ASEP carries T1685.
- R-250 (new). PERS-ACCESSIBILITY also judges `voiceaccess.exe` and `eoaexperiences.exe` (the text cursor indicator), as programs of the sign-in screen: a copy of a shell under their name, or an IFEO debugger on them, is Critical or High there instead of Medium under PERS-IFEO. [VERIFIED on the test PC: their assistive technology entries hold `CopySettingsToLockedDesktop` = 1, as those of Magnifier, Narrator and the on-screen keyboard do; Live Captions has none, and is left out] [INFERENCE: that the value means the program runs on the secure desktop] Both are signed by Microsoft Windows; a Windows 10 without them skips them.
- R-251 (new). Windows Terminal at sign-in without `startupActions` opens its default profile, whose command line then runs at every sign-in. That command line is read now (the profile whose guid is `defaultProfile`, or `profiles.defaults`), and listed at Medium unless it only opens a shell: cmd, Windows PowerShell or PowerShell with no arguments but `-NoLogo` or `-NoExit`, or WSL with only a distribution and a start folder. The settings of Windows Terminal Canary are read too. [INFERENCE: the package name `Microsoft.WindowsTerminalCanary_8wekyb3d8bbwe`, by the pattern of the other two]
- R-252 (new). The PowerShell profiles of each account are also looked for in the Documents of its OneDrive folders, where OneDrive backup moves Documents.
- R-253 (new). The code integrity policies that Windows ships (eight in `CiPolicies\Active` on this PC) were each listed as not part of a default Windows, on every Windows 11, which hid one that was added. The policies CiTool lists as system policies are now listed as default; CiTool needs elevation and Windows 11 22H2, and without it every policy is listed as before. [VERIFIED on the test PC: CiTool `--list-policies --json` gives `IsSystemPolicy`, which PLAT-APPCONTROL already reads]
- R-254 (changed). DATA-RECALL and DATA-RECALLEXPORT pass "(not installed)" on a PC without Recall, where the first failed (0 of 2 settings) on every PC that is not a Copilot+ PC. Recall is a risk in itself (snapshots of the screen), so the owner's rule makes its absence a Pass, as for SMB 1.0. Recall is the optional feature `Recall`, which Windows lists only where it can run; it is read through `Win32_OptionalFeature`, which needs no elevation, and a PC where that cannot be read is judged on the policies as before. The condition is new: `requiresAbsent` = Pass beside `requiresFn`, as `serviceAbsent` is beside `service`. [VERIFIED: Manage Recall (Microsoft Learn), optional feature "Recall", Copilot+ PCs only; VERIFIED on the test PC: no such feature]
- R-255 (changed). PRIV-ADMINPROT applies from the update that brought Administrator protection, August 27, 2026 (KB5120998, 26100.9278 and 26200.9278); 26H2 has it from its first build. [VERIFIED: Administrator protection (Microsoft Learn): "now available with KB5120998", off by default, on Home, Pro, Enterprise and Education]
- R-256 (bug, 1.19.0). RA-RDPLOCKDISC applied from 22621.3593 only: 21H2, which has the policy from 22000.2960 (KB5037770), was N/A, and any 23H2 applied, whatever its revision. It now has the update of May 14, 2024 per release. [VERIFIED: Policy CSP RemoteDesktopServices, DisconnectOnLockLegacyAuthn; INFERENCE: 23H2 at the revision of 22H2, the two sharing their updates]
- R-257 (text). EXEC-VBSCRIPT says on 22H2 and 23H2, where it is N/A, that VBScript is part of Windows there and how to block it, as EXEC-WMIC does before 22H2. EXEC-WMIC gives the timeline of the support article: a feature on demand from 22H2, not installed by default from 23H2, removed on the upgrade to 25H2 and with the update of August 2026. [VERIFIED: VBScript deprecation timelines; WMIC removal from Windows (support.microsoft.com, September 2025)]
- R-258 (new). NET-WPRANK: Windows Ready Print driver ranking, which the Windows 11 26H2 security baseline enables and `docs/COVERAGE.md` left out for want of a registry value. `Printing.admx` of 26H2 gives it: `UseWindowsReadyPrintDriverRankingGroupPolicy` under `Printers\DriverRanking`, 1 the default. Strict profile. [VERIFIED: Printing.admx on the test PC; Policy CSP Printers] The value name of "Behavior of the elevation prompt for administrators running with Administrator protection" (MSB-10232, `ConsentPromptBehaviorEnhancedAdmin`) is now verified: `wsecedit.dll` and `appinfo.dll` of 26H2 hold it.
- R-259 (new). `docs/WINDOWS11-APPLICABILITY.md`, written by `tools/export_applicability.py` beside the Windows 10 one: per Windows 11 release (21H2 to 26H2, with the one LTSC release, 24H2) and edition, how many checks apply, and every condition. `tests/combo_harness.py` models 21H2, 22H2 and 26H2 too, each release where an update brought settings twice (before it and at a current revision), and LTSC on Windows 11 on 24H2 only. A Pester block runs every check on every release and edition of Windows 11 and requires a reason wherever one does not apply.
- R-260 (bug, 1.15.0). Without elevation, PowerShell 7 ended the stream part of the hiding places at the first file whose streams it could not read: `Get-Item -Stream *` throws Access is denied there, past `-ErrorAction SilentlyContinue`, where Windows PowerShell 5.1 returns nothing. On this PC `C:\ProgramData\Packages`, `Whesvc` and `Palisade` did it, so PERS-ADS listed nothing in PowerShell 7 and the 1.23.1 tests of the streams failed there. Such a file is now skipped, and logged. [VERIFIED on the test PC, PowerShell 7.7.1 and Windows PowerShell 5.1.26100, not elevated] Found by the Pester run without elevation of this release; a Pester test makes `Get-Item` throw for one file and expects the next.
- R-261 (bug, 1.22.0). The details window said "Nothing to undo: Palisade only reads this check." for a check Palisade writes when no setting had been read: a check that passes because what it switches off is not installed (MSB-10621 since 1.22.0, when the SMB 1.0 client is not installed; DATA-RECALL and DATA-RECALLEXPORT now), and a check not read without elevation. Seen in the details window of DATA-RECALL drawn on this PC. `Get-PlUndoText` now asks the catalog: a check with a target Palisade writes says "Nothing to change or undo on this PC:" and the reason when it does not apply, and the journal sentence otherwise. [VERIFIED by three Pester tests in `tests/Items.Tests.ps1` and the window drawn again]
- R-262 (bug, 1.15.0). In PowerShell 7 from the Microsoft Store, `Get-BitsTransfer` in the PowerShell process lists none of the user's BITS jobs, while `bitsadmin /list` and Windows PowerShell, both started from that same PowerShell, list the job, and so do PowerShell 7.2.24 and 7.6.11 from their ZIP files. [VERIFIED on the test PC with PowerShell 7.7.1 from the Store, one OneDrive job] So a BITS job that starts a program (PERS-BITS) went unseen in the Store PowerShell; it was the one difference between the full scans in the six PowerShell versions, and the module probe of the VM kit (`tools/vm_probe.ps1`) showed it again. That BITS scopes what a packaged process can list is an inference [INFERENCE]. `Test-PlPackagedShell` now says when PowerShell runs from WindowsApps, which the DISM fallback of 1.23.0 read on its own; there `Test-PlBitsNative` is false and the jobs are read through Windows PowerShell, as where the module goes through the layer. A Pester test mocks the packaged shell.
- A Windows Terminal `settings.json` whose `profiles` is a list of one profile was not read for its default profile (Windows PowerShell and PowerShell 7 hand back the one profile, not a list); found by the new Pester test before release and fixed with it.
- R-263 (bug, 1.23.0). The VM kit did not start in Windows PowerShell 5.1 the way its README and `docs/WINDOWS11-BRIEF.md` give (`powershell.exe ... -File ...\vm_test.ps1`). `-Kit` took `$PSScriptRoot` as its default, and Windows PowerShell 5.1 evaluates the defaults of a script with `[CmdletBinding()]` started with `-File` before it sets `$PSScriptRoot`, `$PSCommandPath` and `$MyInvocation.MyCommand.Path`. So the kit was an empty path and the script stopped at once. The default is now taken in the body. [VERIFIED on the test PC, Windows PowerShell 5.1.26100.10248: empty under `-File` with `[CmdletBinding()]`; the folder without it, or when started with `-Command "& ..."`; PowerShell 7.7.1 gives the folder each way] The kit ran on the Windows 10 PC for 1.23.0, started in a way that review does not record; whether Windows PowerShell 5.1.19041 behaves the same is not known [UNVERIFIED]. Found by the elevated run of this release.
- R-264 (text). A registry change that Windows refused was reported with the .NET message alone ("Requested registry access is not allowed."). It now names the key that refused it and its owner. For a policy key that belongs to SYSTEM it also says that Group Policy can still set the value, as Windows applies Group Policy as SYSTEM. Found with NET-WPRANK, whose key on this PC lets Administrators only read it (see Decided). [VERIFIED on the test PC: the live test under Checked] Four Pester tests in `tests/Actions.Tests.ps1`; one of them changes a key of the tests that lets the account only read it.

### Decided

- Kept as they were, each confirmed by a source: Credential Guard on Enterprise, Education and LTSC (IoT Enterprise counts as Enterprise); Smart App Control from 22H2 on every edition (it can now be turned on without a reinstall, and no text said otherwise); Windows Sandbox not on Home; the protected print, IPPS, SMB NTLM blocking and NTLMv1 checks from 24H2, IPPS with its update (26100.4770); the vulnerable driver blocklist and NetBIOS from 22H2. [VERIFIED: the edition table of Windows security features and each feature page]
- PLAT-DMA keeps failing where the firmware has no Kernel DMA Protection, as on this VM: the policy takes effect only where the firmware supports it, but Windows says whether it does only in System Information, through a class of `NtQuerySystemInformation` that is not documented. A read of something undocumented to mark a check N/A was not added.
- Windows 11 SE counts as Pro, the edition it is built on, as before: its support ends in October 2026 and it had no feature update after 24H2, which UPD-SUPPORT reports. [VERIFIED: Windows 11 SE overview]
- WordPad, Internet Explorer mode, Personal Data Encryption, Windows Hello for Business and Windows LAPS got no new condition: Palisade has no check of the first four, and the LAPS checks already need a joined PC.
- Not added in this release, from the 26H2 reading: the new NTLM signing values (KB5135557, November 2026), NTLM enhanced blocking, the override that lets Windows Update detect over HTTP from WSUS, and the policies that only weaken something (non-standard profile paths, revocation errors ignored by the SMB client, the Secure Boot certificate opt-out). Each is documented in the local ADMX files; they are candidates for a release of their own, with their defaults read on a PC.
- The policy values PERS-POLICY reads that a settings check also judges (`DisableRoutinelyTakingAction`, the Defender exclusions, Office `VBAWarnings`) stay in both: PERS-POLICY lists that a policy weakens something, the settings check judges the value, and only the settings check writes it.
- NET-WPRANK reads `UseWindowsReadyPrintDriverRankingGroupPolicy`, the value of the policy in `Printing.admx` (`ConfigureWindowsReadyPrintDriverRanking`, supported on 24H2) [VERIFIED: `C:\Windows\PolicyDefinitions\Printing.admx` on the test PC]. The upgrade to 26H2 made its key. `Printers\DriverRanking` was last written at 01:35:11 on the night of the upgrade, the minute the upgrade wrote the Screen Tint entry of R-242, and it holds `UseWindowsReadyPrintDriverRanking` = 1, which no policy defines [VERIFIED: the key's last write time, and the first scan after the upgrade]. The key belongs to SYSTEM, which has full control. Administrators and Authenticated Users may only read it, and so may the print spooler's service SID and app packages; its parent belongs to Administrators [VERIFIED: its permissions].
  - So on such a PC an administrator cannot set the policy value, and Palisade's change of NET-WPRANK fails with the sentence of R-264. Group Policy can set it.
  - The check stays as it is. It reads the value correctly and passes while the value is not set (the default). A 0 there can only have been written as SYSTEM, which is how Group Policy writes, or after the key's permissions were changed.
  - `UseWindowsReadyPrintDriverRanking` is not the policy value, and NET-WPRANK does not read it; the policy part of the inventory lists it as a configured value, without a finding.
- PERS-POLICY is not evaluated (Error) in an elevated scan on this PC. `Policies\Microsoft\Windows Advanced Threat Protection\Task` denies administrators even reading its permissions, and since 1.13.0 a key that denies reading makes the checks that its part of the inventory feeds an Error when they have nothing else to report. The key was there before the upgrade: its parent was last written on 2025-08-13, the date of the Windows image [VERIFIED: the last write time; INFERENCE: that the image made it]. Not changed in this release: a key that administrators cannot read is also a place where a policy could hide, so accepting the protected keys of Windows needs their names and permissions pinned down first. Changed in 1.24.1 (R-265).

### Checked

- On the Windows 11 test PC (Windows 11 Enterprise 26H2, build 26300.10251, a VM in a workgroup, no VBS or TPM), at the last commit:
  - `tools/build.py` exit 0: 623 checks, 623 functions and 0 findings from every check and harness, and the two builds with the same syntax tree (620,535 nodes).
  - `tests/combo_harness.py`: 0 problems over 824 OS variants (389,048 combinations, 276,016 round trips and 2,273,040 simulated writes).
  - doccheck: 0 findings.
- Without elevation, a full scan in Windows PowerShell 5.1.26100.10248 and in PowerShell 7.2.24, 7.4.22, 7.5.13, 7.6.11 and 7.7.1 gave the same 623 answers in each: 391 Fail, 94 Pass, 73 that need elevation, 29 Error, 17 N/A, 14 Info and 5 Warn.
  - Each N/A gives its reason.
  - The 29 Errors are inventory checks that cannot read the LmHosts and Nsi keys without elevation. Corrected in 1.24.1: 13 of them came from a key of Image File Execution Options (R-268).
  - The inventories differ only in the processes and the letter case of one path. PowerShell 7.7.1 from the Store also listed no BITS job, until R-262.
- Without elevation, the scans of 1.23.1 and of this build, in Windows PowerShell 5.1 and PowerShell 7.7.1, differ in exactly four checks, and their inventories are the same:
  - AV-AMSIPROV in its text;
  - DATA-RECALL, from Fail to Pass;
  - DATA-RECALLEXPORT, Pass with the sentence that Recall is not on this PC;
  - NET-WPRANK, which is new.
- The module probe of the VM kit (`tools/vm_probe.ps1`) in every version:
  - In 7.2.24 and 7.7.1, PowerShell loads ConfigDefender, AppLocker and BitsTransfer through the compatibility layer by itself.
  - With Palisade there are no compatibility sessions, and the firewall and mitigation values are the same everywhere.
  - The one difference, no BITS rows in the Store PowerShell, is R-262.
- A scan in PowerShell 7.7.1 with every Windows module forced through the layer (`-UseWindowsPowerShell`; ProcessMitigations cannot be proxied) gave the answers and the inventory of Windows PowerShell.
- The main window and the details window were drawn off screen:
  - With the rows of this PC: 17 N/A, greyed, and DATA-RECALL passing.
  - With the facts of the PC replaced by those of Windows 11 Home 21H2 (22000.2960): 375 N/A, each row greyed and its box disabled.
  - With the facts of Windows 11 Pro 24H2 (26100.5000): 22 N/A. PRIV-ADMINPROT is among them, naming KB5120998 and 26100.9278.
- Elevated, at the commit before R-263 and R-264, in Windows PowerShell 5.1 and PowerShell 7.7.1:
  - The full scans in the six versions gave the same 623 answers: 418 Fail, 165 Pass, 19 N/A, 14 Info, 6 Warn and 1 Error (PERS-POLICY, see Decided). Their inventories, 2,366 to 2,369 items, differ only in the processes.
  - Live detections (`Test-Palisade120Detections.ps1`, outside the repository): 32 of 32 in each shell. These are the 26 of 1.23.1 and six for this release:
    - a Windows Terminal default profile with a command line, listed High under PERS-ASEP;
    - one that only opens a shell, not listed;
    - an IFEO debugger on `VoiceAccess.exe`, listed High under PERS-ACCESSIBILITY and PERS-IFEO;
    - a PowerShell profile in the Documents of a OneDrive folder, listed High under PERS-PSPROFILE;
    - the eight stock code integrity policies, none listed as not default;
    - AV-AMSIPROV, passing with the provider of Defender.

    Every artifact was gone after removal.
  - The settings of 1.21.0 (`scenarios-120.psd1`): 24 of 24 steps in each shell, and the full scan after each run matched the one before.
  - The settings of this release (`scenarios-124.psd1`) passed 22 of 24 steps in each shell:
    - Setting NET-WPRANK's policy to 0 was refused to the administrator. That led to R-264, and the step moved to the test run as SYSTEM below.
    - The scan after the Windows PowerShell run counted 18 settings under PERS-DRIFT, not 17. MSB-10671 was applied and restored for the first time on this PC, and the drift check watches every setting in the journal; the PowerShell 7 run that followed kept 18.
    - In the PowerShell 7 run, UPD-SUPPORT counted one day less, as the run crossed midnight.
  - The twelve Pester suites ran 6,712 tests: Windows PowerShell passed 6,709 and skipped 3; PowerShell 7.7.1 passed 6,710 and skipped 2; none failed.
- Elevated, at the last commit:
  - NET-WPRANK with its policy set to 0 as SYSTEM, through a scheduled task that was then removed, in each shell:
    - the check fails;
    - the change, made as administrator, fails with "Access to the registry key ... is denied." and the sentence of R-264, and the value stays 0;
    - the value is removed again as SYSTEM, and the check passes.
  - `scenarios-124.psd1` without that step: 22 of 22 in each shell, and the full scan after each run matched the one before.
  - The VM kit, built from this commit and started as its README gives (`powershell.exe -File ...\vm_test.ps1 -BitsJob`), with PowerShell 7.4.22 and 7.6.11:
    - three scans with the same 623 answers, none different from the scan of this PC;
    - the probes as above, with three BITS jobs read in each PowerShell.

    `tools/compare_vm.py` reports only the Error of PERS-POLICY in each.
  - The twelve Pester suites ran 6,716 tests: Windows PowerShell 5.1 passed 6,713 and skipped 3; PowerShell 7.7.1 passed 6,714 and skipped 2; none failed. The skipped tests are a command-line test that runs only without elevation, and the tests of the compatibility layer written for the other edition.
  - Nothing was left behind: no test key or task, no BITS job of the kit, no policy value. The WSL install location and the 48 persistent filters of the filtering engine are as they were.
- Without elevation, the suites failed five tests that need elevation: the three of LOG-AUTOLOGGER, and two that open keys only administrators may read. All five pass elevated. They are not marked to skip without elevation (not changed here).
- Not run: Windows 11 Home, 21H2, 22H2 and 23H2, LTSC, SE, a PC in a domain or managed by Intune, a Copilot+ PC with Recall, and real hardware with VBS. Those are covered by the models only: the combination harness and the Pester block over every release and edition, both of which read the catalog and the code Palisade runs.

## 1.23.1: two false positives on Windows 11 26H2

The test PC was upgraded overnight from Windows 11 24H2 (26100.4946) to 26H2 (26300.10251, an enablement package on 26100). A scan of 1.21.0 on it (made before 1.22.0 and 1.23.0 were merged), without inventory, differed from the last one on 24H2 in four checks, each from the upgrade itself (R-244). The inventory flagged two things that Windows makes.

### What changed

- R-242 (bug, 1.21.0). The assistive technology Screen Tint, which the upgrade to 26H2 registered, was flagged High under PERS-ASEP. Its `StartExe` is the bare name `screentint`, which no file, App Paths entry, execution alias or package carries, so it is neither a number nor a Windows program, the two forms 24H2 uses.
  - [VERIFIED on the test PC] The key was written at 01:35, while the upgrade was replacing system files (01:05 to 01:08); the other 31 entries keep the time of the Windows image.
  - [VERIFIED on the test PC] `AtBroker.exe` lists `ScreenTint` with `colorfiltering`, `cursorindicator`, `livecaptions` and `voiceaccess` among the assistive technologies it handles itself, and so do Utilman, Narrator, sethc, osk and the Settings code. `featurestaging-ext-102.dll` names `Feature_ScreenTint`, so it may come to other 26H2 PCs as a staged feature.
  - [INFERENCE] Windows starts it from that list, not by looking for a file named `screentint`.
  - The row now takes `screentint` as stock in the `ScreenTint` subkey only. The same name in another subkey, or another program in that subkey, is flagged as before (three new cases in the startup-location harness).
- R-243 (bug, 1.15.0). Empty files in the temporary folder with a 32-byte stream named `StreamedFileState` were listed under PERS-ADS at Medium: 42 of them here, named `xml_file.xml` to `xml_file (42).xml`.
  - [VERIFIED on the test PC] `StorageFile.CreateStreamedFileAsync` makes exactly such a file under the name the program gives it, with a stream of 32 bytes: 8 zero bytes, 16 bytes of FF, a status and a 1. In the 42 files the status is 0x80070002 (file not found), so the program that asked for them never supplied the data.
  - [VERIFIED on the test PC] `windows.storage.dll` and `SHCore.dll` hold the stream name.
  - The stream is no longer listed when it has that name and exactly 32 bytes, which leave no room for a program or a script. Another size, or another name of that size, is listed as before (Pester).
- R-244 (no change). The four checks a scan of 1.21.0 judged differently on 26H2:
  - EXEC-PSV2 passes, as PowerShell 2.0 is no longer on the PC;
  - UPD-RECENT passes, with a newer cumulative update;
  - UPD-PENDING passes, as the restart has happened;
  - MSB-10932 (Internet Explorer launched through COM) now applies, as its condition is a 26100 update from August 2025 or later.

### Decided

- Which program asked for the 42 streamed files was not found. They came two at a time, a minute apart, in three runs (12:35 to 12:40, 12:45 to 12:53 and 00:38 to 00:43), as the user who signs in, and the first run began before this session's first command. No event log entry or scheduled task matches. The name `xml_file` is in no file of the installed programs searched, so the program builds it as it runs. [UNVERIFIED] The rule does not depend on the program: what it skips is what Windows writes for any of them.
- Screen Tint is taken by its exact name and data in its own subkey, not by a pattern for bare names. A bare name that Windows does not start itself could resolve to a file a user can place.

### Checked

- On the Windows 11 test PC (Windows 11 Enterprise 26H2, build 26300.10251, a VM in a workgroup): `tools/build.py` exit 0, 622 checks, 616 functions and 0 findings from every check and harness, the two builds with the same syntax tree (614,431 nodes).
- Live, elevated, the detections under both shells (Windows PowerShell 5.1.26100.10248 and PowerShell 7.7.1; `Test-Palisade120Detections.ps1`, outside the repository): 26 of 26 in each. These were the 22 of 1.21.0 and four for this release:
  - the Screen Tint entry as Windows registers it, not listed;
  - the name `screentint` under another subkey, listed High under PERS-ASEP;
  - a file made through `StorageFile.CreateStreamedFileAsync`, not listed;
  - a `StreamedFileState` stream of 33 bytes, listed Medium under PERS-ADS.

  Every artifact was gone after removal.
- Live, elevated, the settings of 1.21.0 under both shells (`scenarios-120.psd1`): 24 of 24 steps in each, and the full scan after each run matched the one before.
- The twelve Pester suites, elevated: 6,660 tests, none failing. Windows PowerShell 5.1.26100.10248 passed 6,657 and skipped 3; PowerShell 7.7.1 passed 6,658 and skipped 2. The skipped tests are a command-line test that runs only without elevation and the tests of the compatibility layer written for the other edition.
- Found later, by the run of 1.24.0 without elevation: in PowerShell 7 the stream part of the hiding places stops at the first file it may not read, so PERS-ADS of this build says that the streams could not be read (R-260 in 1.24.0, since 1.15.0).

## 1.23.0: what each check needs that a Windows 10 PC may not have

The request was "can we confirm we tested all the features and if a feature does not exist for the version of windows 10 in play that it is not shown and hidden or greyed out with a note version mismatch or missing installed feature?". Palisade already had the mechanism: a check whose conditions (`applies`) the PC does not meet shows N/A, greyed, with the reason as its value; it cannot be hardened, a profile leaves it out and the score does not count it. The review asked where a check was judged on a PC that does not have what it reads. Three sources were set against the catalog: the last scan of the Windows 10 test PC (622 rows, 73 N/A), the `supportedOn` of the 3,203 policies in the ADMX files of Windows 10 22H2, matched by key and value to 256 of the 499 registry targets, and Microsoft's pages for each program a check depends on, read by a research agent and tagged below.

### What changed

- R-228 (fixed). SVC-SENSE failed ("Manual / Stopped") on every PC that is not onboarded to Microsoft Defender for Endpoint, where the sensor is meant to stay stopped. It now applies only to an onboarded PC: `OnboardingState` = 1 under `HKLM\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status`, the compliance rule Microsoft gives for an onboarded device [VERIFIED: configure-endpoints-sccm], or the `OnboardingInfo` policy that onboards it [INFERENCE]. Elsewhere it is N/A: "This PC is not onboarded to Microsoft Defender for Endpoint, so its sensor (the Sense service) is not meant to run." An onboarded PC without the service now fails, where it passed as "(not installed)": the sensor can be missing (on Windows 11 it is a feature on demand) [VERIFIED: troubleshoot-onboarding, error 15].
- R-229 (fixed). MSB-10621, the start type of the SMB 1.0 client driver, failed "(not set)" on the test PC, where the client is not installed: `Services\mrxsmb10` is there and empty, and `mrxsmb10.sys` is not. SMBv1 is not installed by default from Windows 10 1709 [VERIFIED: smbv1-not-installed-by-default-in-windows]. A new condition, `service`, tells whether a service is installed (its key has a `Type` value), and `serviceAbsent` says what a missing one means, following the owner's rule: "Pass (not installed) if a security risk or issue otherwise N/A for audit reasons". The SMB 1.0 client is a risk in itself, so MSB-10621 passes without it, as NET-SMB1FEAT passes without the feature. The Xbox services of the baseline are not, so their eight checks (the Start values MSB-11050, 11052, 11054, 11056 and the services MSB-11051, 11053, 11055, 11057) are N/A on a PC without them, where the four services passed as "(not installed)" before. Either way nothing is offered to write: the commands say "Nothing to change" or "Does not apply to this PC", and no plan includes the check.
- R-230 (fixed). EXEC-WSLKERNEL failed "0 of 4" on a PC without WSL from the Microsoft Store. Microsoft's Intune page for WSL says of each of the four policies that it applies only to Store WSL [VERIFIED: windows/wsl/intune], and Store WSL needs Windows 10 21H1 or later with the update of November 2022 [VERIFIED: the general availability post]. It now applies only where Store WSL is installed (`Program Files\WSL\wsl.exe` or its package).
- R-231 (fixed). EXEC-EDGESSFILES and EXEC-EDGEPUA applied on any PC, while the Edge policy pages of both say they are "available only on Windows instances that are joined to a Microsoft Active Directory domain", or enrolled for device management [VERIFIED: deployedge, all four SmartScreen pages]. They now take the `managed` condition of EXEC-EDGESS (1.20.0), and all three apply only where Microsoft Edge is installed: Windows 10 LTSC 2019 and the LTSB releases come without it.
- R-232 (fixed). Settings judged on releases that do not read them, each first build from the `supportedOn` of its ADMX policy [VERIFIED: PolicyDefinitions of Windows 10 22H2]: the attack surface reduction rules and network protection of the baseline from 1709 (16299), and each baseline ASR rule from the first build of the curated check of the same rule (MSB-10987 from 17134, MSB-10991 from 17763, MSB-10992 from 18362); Remote host allows delegation of non-exportable credentials (MSB-10671) and Disable new DMA devices when this computer is locked (MSB-10756) from 1703 (15063); DATA-BLPINEXCEPT from 1703. The catalog build stops if a baseline ASR rule has no curated check.
- R-233 (changed). Every check that needs a program names it. "Required component not present" is gone: a condition on a program (`requiresFn`) now needs its sentence (`requiresText`), which must say what is not installed or not in use, and the catalog build refuses one without it. Microsoft Office, PowerShell 7, Microsoft Edge, WSL from the Store and onboarding to Defender for Endpoint each have one.
- R-234 (new). A Defender setting the Defender platform of the PC does not have yet is N/A, naming the setting: when none of a check's `MpPref` targets is a property of `Get-MpPreference`. A platform that cannot be read leaves the check to say so itself. AV-TAMPER is N/A when `Get-MpComputerStatus` does not report `IsTamperProtected`; Microsoft names platform 4.18.1906.3 for configuring it [VERIFIED: tamper-protection-overview] and no first platform for the property.
- R-235 (new). A command that opens a console or a Settings page this PC does not have is greyed in the details window with the reason, as a command that cannot run already was: a management console missing from System32 (Local Security Policy and the Group Policy editor on Home), the BitLocker control panel on Home, and the Startup page of Settings before 1803 [INFERENCE: the ms-settings reference names no version for any page]. The window works this out once when it opens.
- `docs/WINDOWS10-APPLICABILITY.md`, written by `tools/export_applicability.py`, which `tools/export_catalog.py` runs: for each Windows 10 release from 1607 to 22H2 and each edition, how many checks apply, and every check that depends on the release, the edition, a program or how the PC is managed, with what makes it N/A.
- `tests/combo_harness.py` evaluates every Windows 10 release Palisade runs on (1607, 1703, 1709, 1803, 1809, 1903, 1909, 2004, 20H2, 21H1, 21H2, 22H2), not three.
- New Pester tests in `tests/Palisade.Tests.ps1`: on every Windows 10 release and edition each N/A has a reason, and one from a first build names the build of the PC; each program condition with its sentence; the Edge checks on a PC that is not managed; the three service conditions; the first builds of R-232; Defender settings and Tamper Protection the platform lacks; a route this PC lacks greyed with its reason.

### Checked

- On the Windows 10 test PC (Windows 10 Pro 22H2, build 19045.6466, a VM in a workgroup, elevated): `tools/build.py` exit 0, 622 checks, 611 functions and 0 findings from every check and harness, the two builds with the same syntax tree (610,859 nodes). The first build found two hashtables written as `@{}` and filled later (psbugs B22); both are made with `New-PlMap`. `tests/combo_harness.py` 0 problems over 672 OS variants, every Windows 10 release from 1607 among them (316,232 combinations, 224,536 round trips, 1,848,208 simulated writes); doccheck 0.
- Live and read-only, in Windows PowerShell 5.1 and PowerShell 7.7.1, a full scan with this build set against the scan of 1.22.0 on the same PC: eight checks differ, as intended. SVC-SENSE, EXEC-WSLKERNEL, EXEC-EDGESSFILES and EXEC-EDGEPUA went from Fail to N/A with their reasons, MSB-10621 from Fail to Pass (the SMB 1.0 client is not installed), and the three Office checks from "Required component not present" to the sentence that names Office. 77 checks are N/A (73 before), each with its reason, none empty; the two editions gave the same 622 answers. No console or Settings page is greyed on this PC, which has all 13.
- The main window and the details window, drawn off screen with rows read on this PC: the N/A rows greyed with their boxes, and the details window of MSB-10621 with both writing commands greyed and the reason beside them. Then with the facts of the PC replaced by those of Windows 10 Enterprise LTSB 2016 (1607, build 14393): each check that came later is greyed with the release it needs and the build of the PC.
- The twelve Pester suites: 6,633 tests in Windows PowerShell 5.1.19041.6456 and in PowerShell 7.7.1, 6,632 passing and one skipped (a command-line test that runs only without elevation), none failing. The first run had 7 failures and 12 skipped tests: older tests read the Edge and WSL checks on a PC where they no longer apply, and the plan suite skipped SVC-SENSE, EXEC-WSLKERNEL and MSB-10621 for the same reason. Those tests now give the checks a managed PC with Edge, or Store WSL, and the plan suite takes every program and service as installed, as it already took Office.
- Not run: a PC with Windows 10 Home, LTSC or a release before 22H2. Those are covered by the models only: the combination harness and the Pester test over every release and edition, both of which read the catalog and the code Palisade runs.

### Decided

- A check that switches off a service or feature that is a risk in itself keeps Pass "(not installed)" when it is not there, as the owner decided: SMB 1.0, WebClient, MSMQ, IIS, the Telnet and TFTP clients, Simple TCP/IP services, LPD and LPR, SNMP, WinRM, the OpenSSH server, Remote Registry, Quick Assist, PowerShell 2.0, WMIC, VBScript, Routing and Remote Access and Secondary Logon. `docs/WINDOWS10-APPLICABILITY.md` lists them.
- SVC-WSC keeps its second service, Security Health Service, as "(not installed)" on 1607, which does not have it: the check is judged by the Security Center service (wscsvc), and a single setting of a check cannot be N/A on its own.
- CRED-ARSO keeps no first build. The ADMX says 1903 for the policy as renamed then, but the same value (`DisableAutomaticRestartSignOn`) is read from Windows 8.1 [VERIFIED: the Windows Server 2012 R2 page of the policy].
- MSB-10671 keeps 1703, the release its ADMX names, though the Policy CSP, which sets it through MDM, lists 1803: Palisade writes the policy, not the CSP.
- The `managed` condition counts a PC joined to Microsoft Entra ID, as since 1.20.0; the Edge pages name only Active Directory and MDM enrollment, which Entra-joined PCs nearly always have.
- Not conditioned: the Defender autologgers of LOG-AUTOLOGGER (no source says which release brought them; both are on the test PC, and a missing one already reads as Info, not as a failure), and the Xbox services on LTSC (an IoT Enterprise page lists them as present on LTSC 2021; the service condition covers any edition without them).


### PowerShell 7 and the Windows modules it reads (third part)

The request was "did we also text powershell 5 and 7 on windows 10? does it matter? do we need fallbacks or different commands based on the version? we need to research and test the different versions". Windows PowerShell 5.1 is the same on every Windows 10 release; what differs is which Windows modules a release has, and Palisade already reads a missing one as Info or N/A. PowerShell 7 is where the release matters: a Windows module that does not declare itself compatible with PowerShell 7 is loaded through the Windows PowerShell compatibility layer, a hidden `powershell.exe` whose objects come back deserialized. Microsoft lists NetSecurity, Defender, ScheduledTasks, SmbShare, NetTCPIP and LocalAccounts as compatible from Windows 10 1809, ProcessMitigations and Dism from 1903, BitsTransfer from 2004 [VERIFIED: learn.microsoft.com/powershell/windows/module-compatibility]. On 22H2, ConfigDefender, which `Get-MpPreference` loads from, declares no edition, so it goes through the layer too [VERIFIED: this PC, PowerShell 7.2.24 to 7.7.1].

- R-236 (fixed). Through the layer, NetSecurity returns its enums as numbers: a firewall profile's `Enabled` is 1, not True, and `DefaultInboundAction` 4, not Block [VERIFIED: this PC, `Import-Module NetSecurity -UseWindowsPowerShell`]. Palisade compared names, so in PowerShell 7 on Windows 10 1607 to 1803 it would say the firewall was off when it was on. Reproduced on this PC with the modules forced through the layer: with 1.23.0 before this fix FW-ENABLED, FW-INBOUND and FW-LOGDROP failed, FW-PUBLICSHIELD read "2 (effective 1)", and PERS-DRIFT counted four settings changed that were not. Now `Import-PlNativeModule` loads the CDXML modules Palisade reads (ConfigDefender, Defender, NetSecurity, ScheduledTasks, SmbShare, NetTCPIP, AppLocker) with `-SkipEditionCheck` in each runspace, so PowerShell 7 runs them itself, and `ConvertTo-PlFwText` reads a number as its name if a module was still loaded through the layer. The same forced scan now gives the 622 answers of a native one.
- R-237 (fixed). On Windows 10 1709 to 1809, PowerShell 7 cannot load ProcessMitigations at all: "Failed to generate proxies for remote module 'ProcessMitigations'" [VERIFIED: this PC, forced]. PLAT-MITIGATIONS would show an error. `Get-PlSystemMitigation` now reads the six values in a Windows PowerShell 5.1 child process when the cmdlet fails in PowerShell 7 (0.5 s on this PC, the same values as Windows PowerShell reads itself), and gives Info when neither can (1607 has no such module).
- R-238 (fixed). Loading ConfigDefender through the layer cost about 2 seconds on first use and wrote proxy modules under `%TEMP%` that an elevated Palisade then loaded. With the modules loaded natively there is no compatibility session [VERIFIED: `Get-PSSession` after reading each module, in 7.2.24 and 7.7.1].
- R-240 (fixed). Windows PowerShell started from a PowerShell 7 that was unpacked from its ZIP file into a folder not named PowerShell kept that PowerShell's module folder, and with 7.4.22's Security module `Get-Acl` failed there, as 1.11.0 had fixed for installed PowerShell 7 only: Palisade read the owner of its data folder as unknown [VERIFIED: this PC, the Pester test of 1.11.0 run from the portable 7.4.22]. `Get-PlDesktopModulePath` now also leaves out a Modules folder with `pwsh.exe` beside it. The test itself expected `Get-Acl` to fail with any PowerShell 7's path; 7.2's Security module loads in Windows PowerShell, so from 7.2 either answer is accepted.
- R-241 (fixed). BITS jobs read through the layer, as PowerShell 7 reads them on Windows 10 before 2004, came back with an empty file list and no notify command line [VERIFIED: this PC, BitsTransfer forced through the layer, with a suspended job made for the test and removed after]. PERS-BITS would have missed a job that starts a program. `Get-PlBitsJob` now reads the jobs in a Windows PowerShell 5.1 child process when the module would go through the layer (`Test-PlBitsNative`: PowerShell 7, and the module does not declare Core or was loaded as a proxy). The same forced read now gives the job's files, state and owner.
- R-239 (new). PowerShell 7 older than 7.6 gets a warning in the log and on the console: 7.2 support ended in November 2024, 7.4 and 7.5 in November 2026, and 7.6 LTS is supported to November 2028 [VERIFIED: learn.microsoft.com/powershell/scripting/install/powershell-support-lifecycle]. Palisade still runs on them.

#### Checked

- PowerShell 7.2.24, 7.4.22, 7.5.13 and 7.6.11, the portable ZIP files from the PowerShell releases on GitHub (SHA-256 matching the published hashes, signed by Microsoft), run side by side with the installed 7.7.1 and Windows PowerShell 5.1.19041.6456: a full read-only scan in each gives the same 622 answers. 7.2 and 7.4 parse JSON with Newtonsoft (`ConvertFrom-Json -DateKind` is from 7.5), a path no tested PC had run before.
- The twelve Pester suites: 6,650 tests in each of Windows PowerShell 5.1.19041.6456 and PowerShell 7.2.24, 7.4.22, 7.6.11 and 7.7.1, none failing; skipped only a command-line test that runs without elevation and the tests of the other edition (3 in 5.1, 2 in 7). `tools/build.py` exit 0 (614 functions, 0 findings), `tests/combo_harness.py` 0 problems.
- Dates: reports, snapshots and the change journal write dates as text, so neither edition writes the `\/Date(...)\/` form of Windows PowerShell [VERIFIED: 0 in the reports of 5.1, 7.2 and 7.7 and in the journal].
- Native tools are started through `ProcessStartInfo` with Palisade's own quoting, so `$PSNativeCommandArgumentPassing` (changed in 7.3) does not apply; files are written with an explicit encoding.
- Not run: PowerShell 7 on a Windows 10 release before 22H2. The layer was forced on this PC to reproduce what those releases do; that `-SkipEditionCheck` loads the CDXML modules there is [INFERENCE: they are generated by PowerShell's own cmdletization over CIM, the same in both editions]. The test kit below is for those releases.


### A test kit for Windows 10 VMs (fourth part)

The request was "set up the 1607 and 1809 VMs next". This PC is itself a VM (QEMU) whose host does not pass virtualization through (no VT-x or SLAT to the guest, 7.8 GB of memory), so it cannot run VMs; they have to be made on the host. Microsoft no longer offers Windows 10 Enterprise evaluation media (its Evaluation Center pages redirect to a Windows 11 post); Windows Server 2016 and 2019 evaluations still exist [VERIFIED: microsoft.com/evalcenter, 2026-12-12]. So the kit is what can be done from here:

- `tools/make_vmkit.py` writes one folder (and ZIP) with the repository as git tracks it, the PowerShell 7 ZIP files given (each checked against the published `hashes.sha256`, which is UTF-16), and the Pester installed here.
- `tools/vm_test.ps1`, run in the VM as an administrator in Windows PowerShell: the facts of the VM (release, .NET Framework, Defender platform, each module Palisade reads and the editions it declares), a read-only scan in Windows PowerShell and each PowerShell 7, `tools/vm_probe.ps1` in each (how each module loads by itself and with Palisade, firewall values both ways, mitigations, BITS), optionally a suspended BITS job for the probes (`-BitsJob`, removed after) and the Pester suites (`-Pester`). It packs the results in one ZIP.
- `tools/compare_vm.py` reads that ZIP: problems (an Error, an N/A without reason, PowerShells that disagree, a firewall value read as a number, a module through the layer, mitigations or BITS jobs read otherwise than Windows PowerShell reads them, a failed test) make it exit 1; with `--reference`, every status that differs from a known PC is listed with its reason.
- Run here as if this PC were the VM, with PowerShell 7.4.22 and 7.6.11 and `-BitsJob`: three scans with the same 622 answers, the probes as expected (PowerShell 7 loads ConfigDefender and AppLocker through the layer by itself on 22H2; Palisade does not), 0 problems, and the same statuses as this PC's own scan. Two faults of the kit were found and fixed that way: the release hash file is UTF-16, and Windows PowerShell 5.1 does not bind a list of ordered tables passed by position.
- The twelve Pester suites with R-241 and the kit: 6,654 tests in each of Windows PowerShell 5.1.19041.6456 and PowerShell 7.2.24 and 7.7.1, none failing; skipped only the command-line test that runs without elevation and the tests of the other edition (3 in 5.1, 2 in 7). `tools/build.py` exit 0, `tests/combo_harness.py` 0 problems.

## 1.22.0: what the Windows 10 detections read, in the hiding places, and one check per hiding place

The request was "merge old first then merge new into old. also review the code to understnad whats hapenning and make sure features and bug fixes get pushed in". Two sessions had merged 1.19.0 into the Windows 10 variants at the same time: the build environment, whose merge was pushed first and became 1.20.0 (pull request #16), and the Windows 10 test PC, whose merge was joined to it after #16 had been merged. What the second had and 1.20.0 does not is this release, on 1.21.0. Both merges were read side by side; where they agreed, or 1.20.0 already had the change, nothing is repeated here.

### What changed

- R-227 (fixed, found in the review of the merge). PERS-EARLYBOOT judged a Safe Mode service by its ImagePath. A service that svchost.exe hosts has svchost.exe there, signed by Windows, and its own program in `Parameters\ServiceDll`, so a DLL of anyone's added to `SafeBoot\Minimal` or `SafeBoot\Network` passed. The DLL is now judged, read from `Parameters` and then from the service key, as PERS-SAFEBOOT (1.20.0) reads it [VERIFIED: the service keys of the Windows 10 test PC, 2026-12-12: of the 216 services that svchost.exe hosts, 213 name their DLL in `Parameters` only, 1 in the service key only, 2 in both].
- PERS-REMOTE reads the shadowing rule of the user policy (`HKCU\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`, `Shadow`) as well as the computer policy and the RDP-Tcp connection, as RA-SHADOW (1.20.0) does, and names it "user policy".
- PERS-HIDDENACCT says when a hidden account is a member of Administrators, matched by SID or by its local path, as ACCT-HIDDEN (1.20.0) does. The members are read once, and only when a hidden account is found. An enabled hidden administrator stays High, a disabled one Medium; a hidden name that is no local account is still not listed, as 1.15.0 decided.
- PERS-PORTPROXY says whether IP Helper (iphlpsvc), which applies the rules, is running, and that removing a rule takes effect when that service restarts, or at once with `netsh interface portproxy delete`, as NET-PORTPROXY (1.20.0) does. The service is read once, when there is a rule.
- CRED-LAPS names the roots it does not use in two groups, as the merge on the test PC wrote it: those after the one in force, which Windows LAPS ignores, and those nothing on this PC applies.
- NET-NBTNS and MSB-10657 keep first build 22621. Their source now says what the Policy CSP page ADMX_DnsClient gives for DNS_Netbios: "Windows Insider Preview" and no build [VERIFIED: read 2026-12-12], where its other DNS client policies name builds.
- `tools/cmdletcheck.py` listed `Get-BitsTransfer` twice. The second entry, for the PERS-BITS evaluator of 1.20.0 that its merge took out, is gone.
- ACCT-HIDDEN, NET-PORTPROXY, RA-SHADOW and PERS-SAFEBOOT (1.20.0) are taken out, which 1.20.0 left for a decision (PERS-SAFEBOOT was not named there; it reads the Safe Mode lists that PERS-EARLYBOOT of 1.15.0 reads). Each read a place that a hiding place of 1.15.0 reads too, PERS-HIDDENACCT, PERS-PORTPROXY, PERS-REMOTE and PERS-EARLYBOOT, so a PC with such an item showed it under two checks, and only the hiding places can remove it. With what they read that the hiding places did not brought over (above), nothing is lost. Their evaluators, notes, routes and 22 tests in `tests/Detections.Tests.ps1` went with them, and the Local Users and Groups console, which only the route of ACCT-HIDDEN opened (R-211), left the tools the window opens. 622 checks, 284 curated. On the test PC each condition that the four were tested with is found by the hiding place, in both editions. This is the second commit of the release: reverting it alone keeps the four checks.
- Six new Pester tests in `tests/Hiding.Tests.ps1`, one for each of the other three reads and three for the state of IP Helper; in `tests/Palisade.Tests.ps1` a new case of CRED-LAPS (a root after the one in force) and the text of another.

### Checked

- On the Windows 10 test PC (Windows 10 Pro 22H2, build 19045.6466, a VM in a workgroup, elevated), with the four checks of 1.20.0 still in: `tools/build.py` exit 0, 626 checks, 610 functions and 0 findings from every check and harness, the two builds with the same syntax tree (613,953 nodes); `tests/combo_harness.py` 0 problems (151,992 combinations, 108,704 round trips); doccheck 0; coverage measured again, every figure as in `docs/COVERAGE.md` but BSI, 203; the twelve Pester suites in PowerShell 7.7.1, 6,635 tests, 6,634 passed, one skipped (a command-line test that runs only without elevation), none failed.
- With the four checks taken out, on the same PC: `tools/build.py` exit 0, 622 checks, 605 functions and 0 findings, the two builds with the same syntax tree (607,321 nodes); `tests/combo_harness.py` 0 problems (151,992 combinations, 108,704 round trips, 891,760 simulated writes); doccheck 0; coverage as with them. The twelve Pester suites: 6,597 tests in Windows PowerShell 5.1.19041.6456 and in PowerShell 7.7.1, 6,596 passing and one skipped (a command-line test that runs only without elevation), none failing, 22 fewer in `tests/Detections.Tests.ps1` than with the four checks.
- Live, with the four checks taken out, in Windows PowerShell 5.1 and PowerShell 7.7.1. The clean PC scanned with the build of 1.21.0 and with this one: only the four checks differ, each Pass there. Then the conditions the 1.20.0 detections were tested with (the enabled administrator `download` and Guest hidden from the sign-in screen, a port forwarding rule, the computer shadowing policy 2, an unsigned service in `SafeBoot\Network` and one whose program is missing in `SafeBoot\Minimal`, a BITS job that starts cmd.exe) and those of this release (the user shadowing policy 4, a test service that svchost.exe hosts, never started, with a ServiceDll that does not exist, in `SafeBoot\Minimal`). PERS-HIDDENACCT flagged `download` (High, a member of Administrators) and Guest, PERS-PORTPROXY the rule and that IP Helper runs, PERS-REMOTE both policies, PERS-EARLYBOOT the three services, the svchost one by its DLL (High), PERS-BITS the job; the same in both editions. With the same conditions the build of 1.21.0 listed two of the three services under PERS-EARLYBOOT, not the svchost one (R-227), and one shadowing policy under PERS-REMOTE; every other check agreed. No Defender event during any scan. Cleared, the scan matched the one before on every check and the PC was as it was.

## 1.21.0: the Windows 11 detections and hardening kept from 1.19.0

The request was "yes, start 1.20.0 with group 1" (it became 1.21.0: the Windows 10 variants took 1.20.0 when they were merged first): the items 1.19.0 kept for a later batch whose sources give the place and the value. Three reads were done in parallel: the policies (WSL, Windows Sandbox, credential delegation, Kerberos armoring, Defender actions and exclusions, the VBS services), the persistence places, and the tampering. Each place below was then read on a Windows 11 Enterprise 24H2 PC (26100.4946) for what a stock Windows holds there.

### What changed

- R-215 (new). AV-THREATACTIONS: no severity set to Allow (6), NoAction (9) or None (11), which leave a threat Defender found in place (Set-MpPreference). A single threat allowed is what "Allow on device" in Windows Security writes, so it is listed for review (Warn). Read-only.
- R-216 (new). CRED-RESTRICTDELEG: Restrict delegation of credentials to remote servers (`RestrictedRemoteAdministration` = 1, Policy CSP ADMX_CredSsp). Read-only: the value that picks the mode is on no Microsoft page, and writing the switch without it would be half a policy. Not on Home.
- R-217 (new). NET-KERBARMOR: the Kerberos client asks for claims, compound authentication and armoring (`EnableCbacAndArmor`, Policy CSP Kerberos). Domain-joined PCs only; Strict profile.
- R-218 (new). PLAT-SECSVC: every VBS service from 3 to 7 in `SecurityServicesConfigured` (System Guard Secure Launch, SMM firmware measurement, kernel-mode stack protection and its audit mode, hypervisor-enforced paging translation) is also in `SecurityServicesRunning`. Credential Guard and memory integrity have runtime checks of their own. Read-only.
- R-219 (new). EXEC-WSLKERNEL: `AllowKernelUserSetting`, `AllowKernelCommandLineUserSetting`, `AllowKernelDebugUserSetting` and `AllowDebugShell` = 0 under `HKLM\SOFTWARE\Policies\WSL` (Microsoft's WSL ADMX; the Intune page for WSL recommends Disabled). Strict profile.
- R-220 (new). EXEC-SANDBOXVGPU: `AllowVGPU` = 0 (Policy CSP WindowsSandbox: Pro, Enterprise and Education, Windows 11 21H2 and later). Strict profile.
- R-221 (changed). AV-EXCL also reads the exclusions of attack surface reduction (all rules and per rule), the programs allowed through controlled folder access, and the exclusions of brute-force and remote encryption protection. An allowed program is High when it is a Windows tool that runs any script or lies in a folder users can write.
- R-222 (new). Watched places (PERS-ASEP), each read on the test PC first:
  - the debuggers of packaged apps (`PackagedAppXDebug` and `ActivatableClasses\Package\*\DebugInformation\*` `DebugPath`, HKCU; empty here; dissect appxdebugkeys);
  - the open command of the per-user `AppX…` classes (the Feedback Hub and WSReset hijacks, Sigma). 115 such classes here; most hold only `DelegateExecute`, 16 a quoted program in `WindowsApps`, so a command is accepted only when it starts a quoted program in `Program Files\WindowsApps` or `Windows\SystemApps` without `\..\`;
  - the WSL install location (`Lxss\MSI` `InstallLocation`; `C:\Program Files\WSL\` here);
  - assistive technologies (`Accessibility\ATs` `StartExe`; on 24H2 most entries hold a number, the others Windows programs);
  - provisioning commands (`Provisioning\Commands`, three levels down as LOLBAS shows; none here);
  - WebView2 overrides: the `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` and `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` variables and the `BrowserExecutableFolder` policy;
  - the Sysmon altitude: a `Sysmon Instance` under any service, at an altitude other than 385201 (Shhmon, TrustedSec; the driver can be renamed);
  - `HVCIDisallowedImages` under `Control\CI` and two levels below (Yarden Shafir, OffensiveCon 2023; on no Microsoft page; absent here).
- R-223 (new). The watched-place engine reads three more shapes: subkeys whose name matches a pattern (`onlySubRe`), the deep key of a subkey without the subkey itself (`deepOnly`), a fixed middle key between two levels (`mid`), and a tree down to a depth (mode `tree`, the key itself included). The startup-location harness has a wrong variant for each (W24 to W28), and each is caught.
- R-224 (new). PERS-EVASION: persistent Windows Filtering Platform filters that cut a security product off from the network (EDRSilencer). The filtering service keeps each filter as a binary value under `BFE\Parameters\Policy\Persistent\Filter`, and a filter added on the test PC the way EDRSilencer adds one stored its name and the program as a lowercase device path in UTF-16; the 48 stock filters here name no program. A filter is flagged when it names a security program (the EDRSilencer target list, plus CrowdStrike, Sophos and Sysmon) or carries the name EDRSilencer gives its filters. Elevated only: only administrators can read the key.
- R-225 (new). PERS-EARLYBOOT: each script `C:\Recovery\OEM\ResetConfig.xml` names, with its phase (ResetConfig XML reference). Medium, raised by what the script text does. Elevated only, as `C:\Recovery` is.
- R-226 (new). PERS-ASEP: Windows Terminal at sign-in (`startOnUserLogin` with a `startupActions` command line, in the settings of each user, comments allowed), and a kernel, kernel modules (Medium) or kernel options (Low) of the user's own in `.wslconfig` (`[wsl2]`).

### Decided

- Not added: mandatory ASLR. Microsoft warns that forcing it can break programs, and no page gives the default.
- Not added: the `LogonCommand` of a Windows Sandbox `.wsb` file. It runs inside the sandbox, not on the PC.
- Not added: the other WSL and Windows Sandbox policies (networking, clipboard, folders, nested virtualization and the rest). They trade function for isolation with no attack Microsoft names, unlike the kernel and debug settings and the shared GPU.
- WebView2: Microsoft lists no policy for extra browser arguments, so only the variable is read; the `LoaderOverride` key that some pages give is on no current Microsoft page.
- The network filters are matched by program name, so a security program renamed, or a filter that blocks by another condition, is not seen. `netsh wfp show filters` and the event 5447 of the filtering platform audit see all of them.

### Checked

- Build on the Windows 11 24H2 VM (26100.4946, QEMU, workgroup, no Secure Boot, TPM or VBS): after the merge with 1.20.0 (the Windows 10 variants), every lint, harness and doccheck, 0 findings (item harness: 66,024 check rows, 626 checks; startup-location harness: 92 rows, 267 cases, 28 of 28 wrong variants caught); `tests/combo_harness.py` 0 problems; risk catalog 626 checks. The build found three things on the way, each fixed: a map written as `@{}` (psbugs B22), `ConvertFrom-Json` outside `ConvertFrom-PlJson` (pslint), and a route to `gpedit.msc`, which `Start-PlRoute` did not list (item harness J9; it is listed now).
- Pester on the same PC, elevated, after the merge: Windows PowerShell 5.1, 6,627 passed, 0 failed, 1 skipped; PowerShell 7.7.1, 6,627 passed, 0 failed, 1 skipped (the skipped test needs a shell without elevation). Before the merge the first run failed two tests that were behind the change: the count of checks with first build 22000 (EXEC-SANDBOXVGPU; 1 after the merge, as 1.20.0 moved the others) and the allowlist test, which did not build a path of two levels; both suites were run again in each shell after the fix.
- Live, on the merged build, the detections, under both shells (`Test-Palisade120Detections.ps1`, outside the repository): each artifact was made for real, the collector that should see it was run, and the artifact was removed and the collector run again. 22 of 22 in each shell: the two packaged app debuggers, a per-user AppX open command, the WSL install location (changed in place and written back), an assistive technology, a provisioning command three levels down, the two WebView2 variables and the policy, a Sysmon instance under a service of another name at altitude 1, `HVCIDisallowedImages`, a Windows Terminal `settings.json` with comments, `.wslconfig`, two persistent WFP filters added through the filtering API (one on a `msmpeng.exe` path, one with the name EDRSilencer uses), `ResetConfig.xml` with a script, and in Defender an ASR exclusion, a program allowed through controlled folder access, High threats set to Allow, one threat allowed, and Severe threats set to Quarantine (which passes). Every one was found at the severity and under the check expected, and gone after removal. `Remove-MpPreference -ThreatIDDefaultAction_Ids` reports 0x57 although it removes the override; the test checks that it is gone.
- Live, on the merged build, the settings, under both shells (`scenarios-120.psd1`): 24 of 24 steps in each, and a full scan after each run matched the one before (0 checks differ). EXEC-WSLKERNEL and EXEC-SANDBOXVGPU were applied, scanned and restored; CRED-RESTRICTDELEG was set to 1 (Pass) and 0 (Fail) by hand; EXEC-WSLKERNEL with the debug shell allowed and EXEC-SANDBOXVGPU with the GPU shared fail; NET-KERBARMOR reads N/A in this workgroup, and was tested as domain-joined in Pester only. PLAT-SECSVC, AV-THREATACTIONS and AV-EXCL pass on this PC's stock settings. PLAT-SECSVC with services configured and not running was tested in Pester only: this VM has no VBS.

## 1.20.0: the variants of Windows 10, and whether each setting works on each

This release was built by the Windows 10 session on 1.13.0 and tested there as 1.14.0 (pull request #16). Meanwhile 1.14.0 to 1.19.0 were merged, so it became 1.20.0 when it was merged with them; its findings, R-156 to R-179 on its branch, are R-191 to R-214 here, and its research file is `docs/RESEARCH-1.20.md`. The test runs below are those of the branch, before the merge.

### Merged with 1.14.0 to 1.19.0

The merge was made in the build environment, not on Windows. Where both lines of work changed the same thing:

- CRED-LAPS: the rewrite of 1.17.0 (R-165: the first root that holds a value is in force, BackupDirectory and the join state decide) keeps its logic, and a root counts only where something on the PC applies it (R-201 of this release: laps.dll for Windows LAPS, the legacy client or Windows LAPS for the legacy root). The two clients are read by the new `Get-PlLapsClient`, which the tests mock.
- Conditions: `managed` (this release) and `joined` (1.17.0) are both kept, and so are `minUpdate` (this release, a monthly update by date and revision per release) and `minUbr` (1.18.0, one revision of the first build). `tests/combo_harness.py` reads all four.
- App package firewall rules: the package family name (1.16.0) and, where a rule names its package by AppContainer SID, that SID (R-203 of this release).
- Enterprise multi-session: the test of 1.17.0 (EditionID equal to ServerRdsh).
- NET-NBTNS: the Windows default of 1.19.0 (not set means off on public networks, as 2), which the Policy CSP page ADMX_DnsClient states, with this release's first build 22621. Neither that page nor the Networking blog names a build; the blog dates the setting to the Insider builds of April 2022, which became Windows 11 22H2, so the build is an inference, and 22000 (1.19.0) had no page behind it either.
- CRED-LSAPPL: the recommendation of this release (1 on Windows 10, where 2 is not enforced) and the Windows default of 1.19.0 (on for new installs of Windows 11 22H2 and later that are joined to a domain or to Entra ID and can run memory integrity). "Configure added LSA protection" says both and nothing about all devices from 24H2, so the security book reference was not taken back.
- PLAT-MITIGATIONS, PLAT-DMA and the App Installer check keep their first builds from this release and their sources, VM note and local manifests from 1.17.0 to 1.19.0.
- PERS-BITS: both lines of work added a check with this id. The one of 1.15.0 stays: it is part of Hiding places, flags a job that downloads a program into a folder users can write as well as one that runs a program, and its tests are in `tests/Hiding.Tests.ps1`. This release's evaluator (`Test-PlBitsJobs`, `Get-PlBitsJobList`), its note, its route and its three tests were taken out. 620 checks, not 621.
- Left for a decision, because nothing breaks: NET-PORTPROXY and PERS-PORTPROXY (1.15.0) both list netsh port forwarding rules, ACCT-HIDDEN and PERS-HIDDENACCT (1.15.0) both list accounts hidden from the sign-in screen, and RA-SHADOW reads the shadowing rule that PERS-REMOTE (1.15.0) also flags when it needs no consent. A PC with such an item shows it under both checks.
- A reason for a later build is a sentence: "Requires build 26100.4770 or later, ...; this PC runs build 26100.4769." ends with a full stop and the `why` of the condition, as the other reasons of this release do.

### Checked after the merge

- `tools/build.py`: exit 0, every checker and harness 0 findings, doccheck 0 (620 checks, 282 curated). `tools/export_catalog.py` and `tests/combo_harness.py` (0 problems).
- The twelve Pester suites under PowerShell 7.4 on Linux, merged and `main` side by side: no test that passes on `main` fails after the merge. The LAPS tests (24 cases, four of them new for the clients) and the update condition pass. The tests that fail on Linux on both sides need Windows (CIM, WMI, event logs, `$env:SystemRoot`); so do 20 tests of this release, whose mocks name commands Linux does not have. Not run on Windows after the merge.

Two messages: "can we research all the different variations of windows 10 and see if our windows 10 settings align and work in the correct ones? lets also make sure we have all the possible detections in place here for windows 10 and we can use the current VM to confirm.", and "is there any windows 10 security checks, detections, baseline profile drifts that we can add? research deeply and see if we have everything covered. once done then test and make sure they all work real time". The second is answered under "The second message" below.

The research is in `docs/RESEARCH-1.20.md`: the releases, LTSB and LTSC, editions, architectures and ESU of Windows 10, with sources, and every check read against them. The PC is the one of 1.13.0: a Windows 10 Pro 22H2 VM (build 19045.6466), in a workgroup, elevated, Windows PowerShell 5.1 and PowerShell 7.7.1, Pester 5.9.2.

### What changed

- Conditions a check can have: `minUpdate` (a setting that came with a monthly update: the update's date and, per release, the first revision that has it), `managed` (honoured only on a PC joined to a domain or to Entra ID, or enrolled in MDM) and `why` (what the release or edition does instead, said after the reason). Reasons now name what this PC runs: "Applies to Enterprise/Education/LTSC editions only; this PC runs Professional."
- A target can have `recRules`: the recommended and accepted values by release, and why a value fails on this one. LSA protection is recommended as 1 up to build 22620 and as 2 from Windows 11 22H2 on.
- A first build for 12 checks whose setting older Windows 10 releases do not read, and a later one for NET-NBTNS and MSB-10657 (`docs/RESEARCH-1.20.md`, section 3.1); EXEC-WMIC, PLAT-SAC and PLAT-VDB apply from Windows 11 22H2 with what Windows 10 does instead; Windows LAPS, administrator account lockout, queue-specific print files and Internet Explorer launch through COM are judged by the update revision.
- Edition conditions where Microsoft documents them: MSB-10760 and MSB-10674 on Enterprise and Education, RA-RDPTLS not on Home, the curated ASR rules on Home too; EXEC-EDGESS on managed PCs only.
- UPD-SUPPORT reads whether a Windows 10 22H2, LTSB 2016 or LTSC 2021 past its end gets Extended Security Updates: the update revision, an activated ESU license, consumer enrollment (`Get-PlEsuEvidence`). The release table has the ESU dates, the 1511 Enterprise date, and Enterprise multi-session is no longer taken for a server.
- UPD-RECENT dates the newest cumulative update in the servicing store (`Get-PlLastCumulativeUpdate`), not the newest entry of `Get-HotFix`.
- PLAT-APPCONTROL reads App Control on Windows 10 without CiTool (Win32_DeviceGuard and the policy files); CRED-LAPS passes only where something applies the policy.
- New check SVC-GPREAPPLY (registry policy processing, in the Windows 10 22H2 baseline and the DISA STIG). 570 checks.
- Store app firewall rules are shown as the app's package, not "any program"; an unused old copy of a Windows driver with a signed copy in the driver store is Low with the reason (`Find-PlDriverStoreCopy`).
- Windows 10 S (EditionID Cloud) counts as Pro.

### Decided, with the reason

- ESU passes only on installed ESU updates (a revision above the last one for devices without ESU). A license or an enrollment without them is Warn: enrollment says updates may come, not that they did. The consumer enrollment values are not documented by Microsoft, so they can raise a Fail to a Warn and nothing more.
- On an LTSB 2016 the revision is the evidence only on the client edition: Windows Server 2016 shares the build and is still serviced; servers are not judged by the client table at all.
- The IoT LTSC editions are left out of the LTSC ESU offer, which Microsoft does not make for them.
- A setting Windows 10 does not have is N/A with the reason and what to use instead, not Pass: EXEC-WMIC passed because the capability it removes does not exist on Windows 10, where wmic.exe cannot be removed.
- RA-RDPNLA and RA-RDPPORT stay on Home: they pass at the default, and a changed value on Home can mean RDP Wrapper.
- A first build is set from a Microsoft page that dates the setting, or from its absence in the administrative templates of a release; a check whose setting no page dates keeps no condition (README, Limitations).
- An unused unsigned copy of a Windows driver keeps its score (+25 for the missing signature) and is shown, Low, with the signed copy's path: it is still a file in System32\drivers that a service names.

### Findings

- R-191 (fixed, found on the test PC). CRED-LSAPPL accepted `RunAsPPL = 2` on Windows 10, which enforces only 1: the PC had 2 (written by the Strict profile of 1.3.2), LSASS was not protected, and the check said Warn ("restart required?") instead of Fail.
- R-192 (fixed, same). EXEC-WMIC passed on Windows 10: the capability `WMIC~~~~` does not exist there, which read as removed.
- R-193 (fixed, same). RA-QUICKASSIST passed with Quick Assist installed: on Windows 10 it is the capability `App.Support.QuickAssist~~~~0.0.1.0`, and the check looked for the Store app only.
- R-194 (fixed, same). UPD-RECENT passed on a licensing package installed 18 days before; the last cumulative update was 395 days old.
- R-195 (fixed, from the research). UPD-SUPPORT could not tell a PC with ESU from one without, and called Enterprise multi-session a server.
- R-196 (fixed, same). The release table gave 1511 Enterprise and Education 2017-10-10 (supplemental servicing ran to 2018-04-10) and had no ESU for LTSB 2016 and LTSC 2021.
- R-197 (fixed, same). Windows 10 S was filed under Home; it is built on Pro.
- R-198 (fixed, same). Windows LAPS, administrator account lockout and two more settings that came with a monthly update were judged by the release alone, so a Windows 10 without that update failed on a value nothing reads.
- R-199 (fixed, same). 12 checks had no first build although older Windows 10 releases ignore the setting (Defender cloud and network protection, Controlled folder access and exploit protection before 1709, Kernel DMA protection, clipboard sync and winget before 1809, and others).
- R-200 (fixed, same). MSB-10760 and MSB-10674 failed on Pro, which ignores them; RA-RDPTLS was offered on Home; the ASR rules were not offered on Home, where Defender enforces them; EXEC-EDGESS passed on PCs where Edge ignores the two policies.
- R-201 (fixed, same). CRED-LAPS passed on a Windows LAPS policy on a build without Windows LAPS, and on a legacy LAPS policy without the legacy client.
- R-202 (fixed, same). PLAT-APPCONTROL could not see App Control on Windows 10 (no CiTool).
- R-203 (fixed, found on the test PC). 18 firewall rules of Store apps were Medium, "any program": a rule for an app package reaches only that app.
- R-204 (fixed, same). Three Bluetooth drivers (the 10.0.19041.1 copies, stopped) were High, "Kernel driver without a valid signature", and failed PERS-DRIVERS: Windows signs and uses the copies in the driver store.
- R-205 (fixed, from the Windows 10 22H2 baseline). Registry policy processing was not read: the Windows 11 baseline that the pack is generated from no longer has it.
- R-206 (fixed, from the research). NET-SMBGUEST took the Enterprise default of 1709 and later for older releases, which allowed insecure guest logons on every edition.

### How it is checked

- `tools/build.py` on Windows, after both messages: exit 0; 589 checks; 0 findings from pslint, psbugs, xamlcheck, themecheck, netcheck, cmdletcheck, bindcheck and doccheck; 0 problems from the command-line, sequence, text, item, startup-location, software and action harnesses; the two builds have the same syntax tree (538,184 nodes). `tests/combo_harness.py`: 0 problems over 589 checks on 312 Windows variants (144,492 combinations, 104,620 harden, restore and replay round trips, 852,372 simulated writes).
- `tests/combo_harness.py` runs every check on 17763, 19044 and 19045 (at revisions 2006 and 6466) besides the Windows 11 builds, and models the new conditions and release rules; `tests/soft_harness.py` checks the ESU columns of the release table.
- New Pester tests (`tests/Software.Tests.ps1`): ESU in eight cases (nothing, ESU updates, a year 2 key, a year 1 key after its year, consumer enrolment, eligibility, a key not activated, the last day of ESU, an older revision), LTSB 2016 and its IoT edition, Enterprise multi-session, 1511 Education, the edition families, the cumulative update from the servicing store and the fallback, the update condition, edition and managed conditions, the LSA recommendation by release and its reason in a failing check, and the first builds of the changed checks. The eleven Pester suites after both messages: 6,261 tests in Windows PowerShell 5.1 and in PowerShell 7.7.1, 6,260 passing and one skipped (a command-line test that runs only without elevation), none failing; EXEC-IE11 and MSB-10932 now go through the round trip too (R-214).
- Live on the test PC, read only: the full scan of 1.13.0 and of 1.14.0 compared check by check, 569 and 570 checks. 11 checks changed status, each for a finding or a condition above: CRED-LSAPPL Warn to Fail (R-191), RA-QUICKASSIST and UPD-RECENT Pass to Fail (R-193, R-194), PERS-DRIVERS Fail to Pass (R-204), EXEC-WMIC, PLAT-VDB and PLAT-SAC to N/A (a Windows 11 setting, with what Windows 10 does instead), MSB-10674 and MSB-10760 to N/A (Enterprise and Education only), MSB-10932 to N/A (its first build) and EXEC-EDGESS to N/A (managed PCs only). FW-RULES kept Warn with 2 items flagged instead of 18 (R-203). The other differences are wording: the N/A reasons now name the edition and end with a period.
- The Windows 10 22H2 baseline measured with `tools/measure_coverage.py`: 374 of 388 rows read (372 before); the DISA Windows 10 STIG 160 of 393 (158).

### The second message: Windows 10 checks the lists have and Palisade did not, and drift

The research is section 11 of `docs/RESEARCH-1.20.md`: the DISA Windows 10 STIG v2r1, the DISA Defender and Firewall STIGs, the CIS Windows 10 22H2 and 24H2 lists and the BSI SiSyPHuS Windows 10 list, row by row against the catalog, then Microsoft, MITRE and detection-rule sources for each gap. "Baseline profile drift" was read three ways: where the Windows 10 22H2 baseline differs from the Windows 11 baseline the pack is built from, which Windows 11 baseline settings Windows 10 does not have (the first message), and whether what Palisade applied still holds.

#### What changed

- Eleven checks that write a value: NET-SMBSPN (SMB server name hardening), NET-NULLPIPES (no pipes for anonymous logons), NET-FORCEGUEST (classic sharing model), CRED-PKU2U (PKU2U online identities off), ACCT-CAD (Ctrl+Alt+Del required), LOG-PSTRANSCRIPT (PowerShell transcription, in no profile), AV-EMAILSCAN (Defender scans mail files), NET-RRAS (Routing and Remote Access disabled), EXEC-IE11 (Internet Explorer 11 off as a browser, Windows 10 1909 to 22H2 only) EXEC-EXPLORERPROT (three Explorer protections left on) and PRIV-SECLOGON (Secondary Logon disabled, in no profile).
- Eight read-only detections, each with its evaluator in `src/40_eval.ps1`: CRED-RESTRICTEDADMIN (Restricted Admin, which lets an NTLM hash open a Remote Desktop session), CRED-LSADUMP (LSASS dumps set up through Windows Error Reporting, the silent process exit monitor or the global flag, and dump files on disk), ACCT-HIDDEN (accounts hidden from the sign-in screen), NET-PORTPROXY (netsh port forwarding), RA-SHADOW (Remote Desktop shadowing without the user's permission) PERS-DRIFT (settings Palisade changed that no longer hold), PERS-SAFEBOOT (services and drivers that start in Safe Mode and are not part of Windows) and PERS-BITS (BITS jobs that start a program). 589 checks.
- LOG-AUD-POLICY reads Authorization Policy Change too (user rights granted and removed, 4704 and 4705).
- PERS-POLICY reads four more weakening policies: Defender waiting for the user before removing a threat, Windows Installer scripts marked safe, and two that let saved and default credentials go to any server.
- MSB-10974 (cloud sample submission) accepts 1, safe samples, on Windows 10, which is the value of the Windows 10 22H2 baseline; the Windows 11 baseline asks for 3.
- The Local Users and Groups console can be opened from a finding (`lusrmgr.msc` added to the consoles a route may open).
- The process list no longer opens lsass.exe (R-209).

#### Decided, with the reason

- PERS-DRIFT compares the newest journal entry of each setting on this computer, as Windows read it back after the change, with the state now. A change that lowers protection is Fail with the reason; any other change is Warn; a journal whose chain is broken, or whose owner is not trusted, is Warn as well, and its entries are not believed. An item of the Running & persistence list is listed only when its change lowers protection (an entry Palisade removed is back): one Palisade put back that is gone again is counted, not listed.
- PERS-DRIFT is the drift of what Palisade did. The drift of a PC against a known-good one stays with the reference snapshot (`-Snapshot`, `-CompareTo`).
- CRED-RESTRICTEDADMIN is Fail only while Remote Desktop is on, and Warn when it is off: the setting does nothing until someone turns Remote Desktop on. Remote Credential Guard needs the same value, which the text says.
- ACCT-HIDDEN is Fail for an enabled hidden account and Warn for a disabled one or a name that is no local account.
- NET-PORTPROXY is Warn, not Fail: administrators and WSL set port forwarding on purpose.
- PERS-SAFEBOOT is Fail for an unsigned or badly signed program and Warn for one signed by another publisher: security and backup software adds its own service to the Safe Mode lists on purpose. A name that is no installed service, a driver group or a device class starts nothing and is not read.
- PERS-BITS is Fail for any job with a command: Windows and Microsoft jobs set none, and a job lives up to 90 days by default.
- PRIV-SECLOGON is in no profile: Run as different user is a common way to work as a standard user, and Microsoft gives no recommendation for the service.
- LOG-PSTRANSCRIPT is in no profile (R-208). CRED-PKU2U is Strict with impact Medium: it breaks connections to Entra-joined PCs and failover clustering.
- Not added: DisablePackedExeScanning (Defender no longer reads it), `DisableInternetExplorerApp` (the policy writes only `NotifyDisableIEOptions`), the per-application exploit protection rows, user rights beyond the baseline, account renames and FIPS (section 11.6).

#### Findings

- R-207 (fixed, from the research). 16 settings and detections that the Windows 10 lists check, or that attackers use on Windows 10 (Restricted Admin for pass-the-hash, LSASS dumps through Windows Error Reporting, hidden accounts, port forwarding, shadowing), were not read.
- R-208 (fixed, found on the test PC). The Strict profile turned on PowerShell transcription and Controlled folder access together. PowerShell is not a trusted app, so Defender blocked each transcript in Documents (event 1123, with a notification each time a PowerShell session started) and no transcript was kept.
- R-209 (fixed, found on the test PC). Every scan with the inventory logged event 1121: the attack surface reduction rule "Block credential stealing from LSASS" blocked powershell.exe. `Get-Process -IncludeUserName` opens every process with full access to read its owner, lsass.exe included; on a PC watched by Defender for Endpoint that reads as an attempt to steal credentials. The real LSASS is no longer opened; its owner is SYSTEM.
- R-210 (fixed, found on the test PC). PERS-DRIFT listed autostart entries that an earlier test had put back and that were gone again, so a PC on which nothing had weakened said Warn with a list of old test items.
- R-211 (fixed, found in the build). The route of ACCT-HIDDEN named the Local Users and Groups console, which the route opener did not allow; the item harness caught it (J9).
- R-212 (fixed, from the Windows 10 22H2 baseline). MSB-10974 failed a Windows 10 PC set to the value of the Windows 10 baseline.
- R-213 (fixed, from a second pass over ATT&CK and the STIG). Services added to the Safe Mode lists (T1688, used by ransomware), BITS jobs that start a program (T1197) and the Secondary Logon service (STIG V-74719) were not read.
- R-214 (fixed, found in the tests). The round trip of `tests/Combinations.Tests.ps1` (apply, verify, journal, restore, replay, the row commands and the switch) skipped every check that does not apply to its Windows 11 24H2 test PC: EXEC-IE11 (Windows 10 only) and MSB-10932 (a monthly update the test PC did not have) were never run through it. The suite now moves the test PC to the newest revision of its build, then to Windows 10 22H2, before it skips a check.

#### How it is checked

- `tests/Detections.Tests.ps1`, new: the eight evaluators in 44 cases with a made-up PC (Restricted Admin with RDP on and off and the policies that win; LSASS dumps through LocalDumps, full dumps of every program, the silent process exit monitor and a dump file, and a monitor without dumps left to PERS-IFEO; hidden accounts enabled, as administrator or not, disabled and unknown; port forwarding rules and IP Helper stopped; shadowing values 2 and 4 from the computer and the user policy, and the policy that wins; drift that holds, weakens, is deleted, changes harmlessly, sits in a broken journal, failed, comes from another computer or is an autostart item back or gone again; the Safe Mode lists read from the registry, merged and filtered, and their programs unsigned, from another publisher, missing or part of Windows; BITS jobs with and without a command, and a read that fails), and the catalog: each new check has its evaluator or writes a value, its side effects and its routes; MSB-10974 on Windows 10 and 11; LOG-PSTRANSCRIPT out of the profiles that turn on AV-CFA.
- Live on the test PC, `docs/RESEARCH-1.20.md` section 11.7: each detection with its condition set and removed, the eleven checks applied, read back and restored through the journal, and the full scan of 586 checks compared with the one of 570.
- Coverage measured again with `tools/measure_coverage.py`: DISA Windows 10 STIG 164 of 393 (160), CIS Windows 10 22H2 289 of 612 (277), CIS Windows 11 24H2 312 of 647 (299), BSI SiSyPHuS Windows 10 202 of 324 (193); the Windows 10 22H2 baseline unchanged at 374 of 388.

### Residual risks for 1.14.0

- Only Windows 10 Pro 22H2 ran it. Home, Enterprise, Education, LTSC, IoT, multi-session, 32-bit and ARM64 Windows, a domain-joined or MDM-enrolled PC and a PC with ESU are covered by tests with a made-up PC only.
- The consumer ESU values come from public analyses, not Microsoft; a change to them turns an enrolled PC's Warn into a Fail, or the other way, until ESU updates are installed.
- The minimum revisions come from release notes. A PC that had only security-only updates (before 2019) is not modelled.
- The edition conditions follow the Policy CSP pages. A setting whose page lists every edition but that some edition ignores (MSB-10675, the VBS platform level, on Pro) is still offered there.
- Settings that a Windows 10 release does not read and that no page dates are still judged on every release, as before (README, Limitations).
- A restore deletes the value a change wrote but not a key the change created: `Lsa\pku2u` and `PowerShell\Transcription` stayed, empty, after the live test. An empty key changes nothing; it was so before 1.14.
- PERS-DRIFT knows only what this PC's journal holds: a journal that was deleted, or changes made by another tool, show no drift. Defender preferences that Defender changes by itself (real-time protection after a test) show as drift that does not lower protection.
- The LSASS dump detection reads the settings and dump folders Windows documents; a dump written by a tool to any other folder is found by the antivirus, not by Palisade.
## 1.19.0: Windows 11 security checks, detections and baseline drift

The request was "is there any windows 11 security checks, detections, baseline profile drifts that we can add? research deeply and see if we have everything covered. once done then test and make sure they all work real time". Four reads were done in parallel: OS security settings, Defender and ASR with exploit protection and the firewall, detections of persistence and defense evasion (SigmaHQ, Atomic Red Team, write-ups), and the baselines with the defaults that moved. Every addition below was read on the Microsoft page in its refs. Each was then set, read and put back on a Windows 11 24H2 PC by the live test (`Palisade-LiveTest`, outside the repository).

### What changed

- R-175 (new). PRIV-UIADESKTOP: `EnableUIADesktopToggle` = 0, so a UIAccess program cannot turn off the secure desktop for elevation prompts (UAC settings and configuration: 0 is the default). Essential profile.
- R-176 (new). NET-TLSKEYMIN: Schannel `ClientMinKeyBitLength` >= 2048 for Diffie-Hellman and PKCS (TLS registry settings: 1024 bits when not set). Strict profile.
- R-177 (new). DATA-BLPINEXCEPT: `OSEnablePreBootPinExceptionOnDECapableDevice` not 1, as it overrides a required startup PIN (Policy CSP BitLocker). Not on Home.
- R-178 (new). DATA-RECALLEXPORT: `AllowRecallExport` not 1 (Policy CSP WindowsAI; 0 is the default).
- R-179 (new). EXEC-EDGESSFILES and EXEC-EDGEPUA: the Edge SmartScreen policies for downloads (`PreventSmartScreenPromptOverrideForFiles`) and potentially unwanted apps (`SmartScreenPuaEnabled`). Their pages, like those of the two policies EXEC-EDGESS reads, say Edge applies them only on managed devices; the note says so.
- R-180 (new). LOG-AUD-WFP: Filtering Platform Connection, Failure (events 5157 and 5031), which its page recommends for workstations. Strict profile, as the volume depends on the network. Packet Drop is left out: its page recommends it for no role.
- R-181 (new). AV-BRUTEFORCE and AV-REMOTEENC: Defender brute-force and remote encryption protection not switched off (Defender CSP: 0 not configured, 1 block, 2 audit, 4 off). 0, 1 and 2 pass; Recommended writes 1.
- R-182 (new). AV-NISPARSERS: none of the ten protocols network protection inspects is switched off (`DisableTlsParsing` and the rest; Set-MpPreference and Defender CSP). `DisableQuicParsing` and `EnableDnsSinkhole` are deprecated and left out; this PC reads True for both.
- R-183 (new). RA-RDPLOCKDISC: `fDisconnectOnLockLegacy` = 1 disconnects a locked remote session (Policy CSP RemoteDesktopServices: 24H2, and 22H2 from build 22621.3593). Strict profile; it uses `minUbr` from R-172.
- R-184 (new). NET-NTLMV1SSO: `BlockNtlmv1SSO` under `Lsa\MSV1_0` not 0 (KB5066470: 0 audit, 1 enforce; enforce is the default from the October 2026 update). Not set reads as Info. This supersedes the 1.18.0 decision, which had no page with the registry path.
- R-185 (fixed). The ASR rules did not apply on Home. The ASR overview says they are available on any edition that includes Microsoft Defender Antivirus, "for example, Windows 11 Home"; Home users got no ASR finding.
- R-186 (changed). PLAT-MITIGATIONS also reads heap validation (`Heap.TerminateOnError`), one of the six system-level mitigations in Customize exploit protection, and is now VERIFIED against that page.
- R-187 (changed). LOG-AUTOLOGGER also reads `Start` of the DefenderApiLogger and DefenderAuditLogger sessions (1 on Windows 11 24H2; a missing session reads as Info). LOG-CHANNELS keeps Microsoft-Windows-Windows Defender/Operational on (enabled on this PC), which ransomware switches off.
- R-188 (changed). EXEC-WINGET also reads `EnableLocalManifestFiles` (Policy CSP DesktopAppInstaller: not configured lets users install from local manifests; Windows 11 22H2 and later).
- R-189 (changed). Baseline values that moved after the 25H2 transcription. MSB-10232 recommends 1 (prompt for credentials), which the 26H2 baseline, the refreshed 24H2 and 25H2 baselines and the Policy CSP default all use; 2 is still accepted (until 1.35.0). MSB-10815 accepts 10240 (TLS 1.2 and 1.3, the 26H2 value) as well as 2560. `MSB_ACCEPT` takes a `rec` for this; the generated text says which baseline the value comes from.
- R-190 (fixed). Default texts that did not match Microsoft: NET-NBTNS (not set is off on public networks, per the DnsClient ADMX, not "Allowed (1)"), CRED-LSAPPL (on by default only for new installs that are joined and can run memory integrity, not "on all devices from 24H2"; corrected in 1.35.0: from 24H2 on, Windows also turns it on by itself after a time of testing, which the test PC, a workgroup PC, shows), PLAT-CG (the overview says domain-joined), EXEC-WMIC (removed from 24H2 in August 2026), and the basis of NET-NTLMV2 (KB5066470 is about `BlockNtlmv1SSO`, not `LmCompatibilityLevel`). PRIV-ADMINPROT now cites the Policy CSP and its note says that Microsoft does not recommend it for LAPS-managed devices, Cloud PCs and devices that depend on Hyper-V.

### Decided

- Not added, as no Microsoft page gives the registry value: the 26H2 Windows Ready Print driver ranking, the Administrator protection remote-logon policies, Firewall audit mode (`EnableAuditMode`, 26100.7019), the Cryptography CSP minimum TLS overrides, the BitLocker encryption method and stronger crypto policies, `ConfigureLsaProtectedProcess`, the NTLM incoming-traffic restrictions, and the ASR warn-mode admin-unblock setting. (1.35.0: the policy files of Windows give the values of `ConfigureLsaProtectedProcess` and of the remote-logon policy of Administrator protection, so both are read now: R-543, R-544.)
- Not added: a task hidden by `Index` = 0 under `TaskCache\Tree` (Qualys, SigmaHQ). More than twenty stock tasks on the Windows 11 24H2 test PC have `Index` 0, so the rule would flag stock Windows.
- Not added: Dev Drive with antivirus filters detached. The value SigmaHQ watches (`FltmgrDevDriveAllowAntivirusFilter`) is on no Microsoft page, and the FilterManager key does not exist on the test PC. (1.35.0: `refs.admx` of Windows documents the value, so `AV-DEVDRIVE` reads it: R-555.)
- Not changed: MSB-10210 and MSB-10212 still fail when `RequireSecuritySignature` is not set, although Windows 11 24H2 Pro, Enterprise and Education require SMB signing by default. Generated checks pass only when the policy is set, as Policy Analyzer compares a baseline; NET-SMBSIGNSRV and NET-SMBSIGNCLI judge the effective state and pass.
- Kept for a later batch, with sources in the research notes: Windows Sandbox and WSL policies and configuration files, Windows Terminal start-up settings, WebView2 overrides, AppX debugger and packaged-app shell hijacks (HKCU), the WSL install location, accessibility AT registrations, provisioning commands, push-button reset scripts, persistent WFP filters against security products, `HVCIDisallowedImages`, the Sysmon driver altitude, Defender threat default actions and the ASR and controlled folder access allow-lists in AV-EXCL, mandatory ASLR, Credential delegation (`RestrictedRemoteAdministration`), Kerberos armoring, and a runtime check of System Guard and kernel stack protection from `SecurityServicesRunning`.

### Checked

- Build on the Windows 11 24H2 VM (26100.4946, QEMU, workgroup), after 1.18.0 and main were merged in: every lint, harness and doccheck, 0 findings (item harness: 63,792 check rows, 601 checks); `tests/combo_harness.py` 0 problems; risk catalog 601 checks.
- Pester on the same PC, elevated: Windows PowerShell 5.1, 6,349 passed, 0 failed, 1 skipped; PowerShell 7.7.1, 6,349 passed, 0 failed, 1 skipped.
- Live, on the same PC, with the build of this release before the merges (the checks are unchanged by them), under Windows PowerShell 5.1 and PowerShell 7: 68 of 68 steps passed in each shell, and a full scan after each run matched the one before (0 checks differ). The checks Palisade can apply (PRIV-UIADESKTOP, NET-TLSKEYMIN, EXEC-EDGESSFILES, EXEC-EDGEPUA, LOG-AUD-WFP, AV-BRUTEFORCE, AV-REMOTEENC, RA-RDPLOCKDISC, NET-NTLMV1SSO, MSB-10232) were applied, scanned and restored. Values were set by hand and put back to see the check fail: UIAccess toggle allowed, Diffie-Hellman at 1024 (and both lengths at 3072 to see it pass), the BitLocker PIN exception, Recall export, Defender brute-force and remote encryption protection switched off and TLS parsing off (with Set-MpPreference), `BlockNtlmv1SSO` at 0, and the Application autologger session off. MSB-10815 passes at 10240 (TLS 1.2 and 1.3); MSB-10232 was already 1 here. PLAT-MITIGATIONS passes on this PC's stock settings. DATA-BLPINEXCEPT and DATA-RECALLEXPORT were seen failing but not passing with a set value (not set passes).
- Applies that found the recommended value already in place (PRIV-UIADESKTOP and AV-BRUTEFORCE here) write no batch, so the test restores only a batch the apply created: the first run restored the last earlier batch instead, which undid two older test batches; they were re-applied from the journal and the next run checked it.
- `HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\DefenderAuditLogger` refused a write from an elevated administrator ("Attempted to perform an unauthorized operation"), so LOG-AUTOLOGGER was tested live with the Application log session and in Pester with the Defender sessions.

## 1.18.0: settings Windows 11 added that Palisade did not read

The request was "if 11 has more things we need to bring those in". Each setting was read on Microsoft Learn before it was added; the ones whose registry value Microsoft does not document were left out.

### What changed

- R-172 (new). `applies` takes `minUbr`: the cumulative update of the release `minBuild` names that brought a setting. A PC on that release with an older update is N/A ("Requires build 26100.4770 or later, an update of Windows 11 24H2 / LTSC 2024; this PC runs build 26100.4769"); later releases are not limited by it. In `Test-PlApplies` and in the model of `tests/combo_harness.py`. The test PC of `tests/Combinations.Tests.ps1` now runs update 5000 instead of 1000, so the new check is still applied and restored there.
- R-173 (new). NET-IPPS: `RequireIpps` = 1 under `Printers\IPP`, so an IPP printer that cannot encrypt its traffic (IPPS) is not installed (Policy CSP Printers: 0 by default; Windows 11 24H2 with KB5062660, build 26100.4770, and later). Strict profile, Low severity.
- R-174 (new). DATA-DEVENC, read-only: `PreventDeviceEncryption` = 1 under `Control\BitLocker` switches automatic device encryption off (BitLocker overview, "Disable device encryption"). Since 24H2 more devices qualify for it, and scripts that strip Windows down set the value. Low severity: where BitLocker is managed another way the value does not matter, which the note says. The row opens Registry Editor or the Device encryption page.

### Decided

- Not added, as Microsoft does not document the value: Dev Drive's antivirus filter (the Policy CSP gives `FsEnableDevDrive` and `FltmgrDevDriveAttachPolicy` without saying how a list is stored, and `fsutil devdrv` sets the filter per volume); `BlockNtlmv1SSO` (KB5127648 changes its default in October 2026, but no page read gives its registry path); whether the NTLM operational log is off by default. (1.35.0: `refs.admx` of Windows documents the value, so `AV-DEVDRIVE` reads it: R-555.)
- `ConfigureIppTlsCertificatePolicy` (whether an IPPS printer's certificate errors are ignored, which they are by default) is named in the note of NET-IPPS and not checked: the Policy CSP page read did not list its values.
- DATA-DEVENC does not write the value back to 0: the page documents only 1.

### Checked

- Build on the Windows 11 24H2 VM (26100.4946, QEMU, workgroup), after main (1.16.0, 1.17.0) was merged in: every lint, harness and doccheck, 0 findings; `tests/combo_harness.py` 0 problems.
- Pester on the same PC, elevated: Windows PowerShell 5.1, 6,264 passed, 0 failed, 1 skipped; PowerShell 7.7.1, 6,264 passed, 0 failed, 1 skipped. The first run found three tests of this release that expected the old release name ("Windows 11 24H2" where Palisade says "Windows 11 24H2 / LTSC 2024") and a first-build count of 22 where NET-IPPS makes 23; the tests were wrong, not the checks.
- Live, on the same PC, under Windows PowerShell 5.1 and PowerShell 7, by a script that sets each value, scans, applies, restores and puts it back: 20 of 20 steps passed in each shell. NET-IPPS applied passes and the restore puts it back; with `RequireIpps` at 0 it fails and at 1 it passes; DATA-DEVENC fails with `PreventDeviceEncryption` at 1 and passes at 0. (`minUbr` was tested in Pester only: this PC's revision is past every update it names.) A full scan after each run matched the one before (0 checks differ).

## 1.17.0: the variants of Windows 11: LAPS as Windows applies it, multi-session, Credential Guard on by default, virtual machines

The same two messages as 1.16.0 ("we want to also consider all the different variations of windows 11 as well") and "ok keep going". A read of the code against the editions, join states and machines Windows 11 runs on, each point checked on Microsoft Learn before it was changed.

### What changed

- R-165 (fixed). CRED-LAPS passed when any value stood under one of three policy roots, `BackupDirectory` 0 included, which is Disabled: the password is not backed up and every other setting is ignored. It also left out the local configuration root and did not apply to a PC joined to Microsoft Entra ID only. `Test-PlLaps` now does what Windows LAPS does (Windows LAPS policy settings, Microsoft Learn): the first of the four roots (CSP, Group Policy, `LAPS\Config`, legacy Microsoft LAPS) that holds a value is in force and the others are ignored, and the result names both. `BackupDirectory` 1 passes on a PC joined to Microsoft Entra ID, 2 on one joined to a domain; 0, not set, another value, or a directory the PC is not joined to is a Warn that says which. A legacy policy passes when `AdmPwdEnabled` is 1 on a PC joined to a domain. The check applies to a PC joined to a domain or to Microsoft Entra ID: a new key of `applies`, `joined`, in `Test-PlApplies` and in the model of `tests/combo_harness.py`.
- R-166 (fixed). Windows Enterprise multi-session reports product type 3, the value of Windows Server (Windows Enterprise multi-session FAQ, Microsoft Learn), so UPD-SUPPORT said "Server SKU" and judged nothing. Edition `ServerRdsh`, which Palisade already counts as Enterprise, is now judged by the Enterprise dates.
- R-167 (fixed). From Windows 11 22H2 Windows turns Credential Guard on by default on Enterprise and Education devices that meet the requirements, without UEFI lock (Configure Credential Guard, Microsoft Learn). PLAT-CG read only `LsaCfgFlags` and `EnableVirtualizationBasedSecurity`, and asked whether Credential Guard runs only after they passed, so such a device warned or failed. A check may now carry `runtimeDefault`: when every value that does not pass is not set, its runtime test is asked, and a protection that runs passes as "Not set, and running: on by default". A value that is set to something else does not pass this way, as explicitly configured values replace the default at the next restart. In `Invoke-PlCheck` and in the model of `tests/item_harness.py`, whose "stock" world now has both runtime answers for such a check.
- R-168 (fixed). PLAT-VBS named running services 1 to 4 and showed 5 to 7 as "Service 5". They are now named as "Enable memory integrity" (Microsoft Learn) lists them: kernel-mode hardware-enforced stack protection, the same in audit mode, and hypervisor-enforced paging translation.
- R-169 (fixed). An edition Palisade does not know (family `Other`: Surface Hub, HoloLens and the like) was judged by the dates of Home and Pro without saying so. UPD-SUPPORT now warns, names the edition and gives the Home and Pro date as a hint.
- R-170 (fixed). The Windows line of a report took its architecture from the PowerShell process: x86 in a 32-bit PowerShell on 64-bit Windows, AMD64 in an x64 PowerShell on Arm. `Get-PlOsArch` reads the system environment, which names the architecture of Windows.
- Virtual machines: `Get-PlOsInfo` tells one from the maker and model (`Test-PlVirtualModel`; `HypervisorPresent` is also true on a physical PC that runs Hyper-V or VBS). Five checks whose fix on a virtual machine is a setting on its host (PLAT-SECUREBOOT, PLAT-TPM, PLAT-VBS, PLAT-CG, PLAT-DMA) carry a note, `vmNote`, added to the detail when they fail or warn there. No status changes.
- R-171 (fixed). Links: of the 284 links of the catalog, read from this PC, one answered 404 (the Policy CSP page of the local security authority, now `policy-csp-lsa`, which also confirms that AllowCustomSSPsAPs needs Windows 11 22H2, so that basis is VERIFIED), the MSRC post on App Installer abuse led to the blog's index (it moved to microsoft.com/msrc), and the "Windows 11 security book" link of ACCT-LOCKOUT and CRED-LSAPPL led to a general page, so neither stated what the basis claimed. ACCT-LOCKOUT now cites "Account lockout policy" (10 attempts, 10 minutes by default on Windows 11) and CRED-LSAPPL "Configure added LSA protection" alone. `docs/COVERAGE.md` said Redirection Guard was not covered; MSB-10660 covers it. A comment of `src/05_data.ps1` named a `docs/WINDOWS-VERSIONS.md` that never existed; the sources of the release table are in `docs/RESEARCH-1.5.md`.

### Decided

- S mode is not detected: Windows in S mode runs only apps from the Store, so Palisade cannot run there at all.
- Memory integrity and LSA protection are not given `runtimeDefault`: Microsoft's pages do not say that Windows leaves their values unset when it turns them on by default, and a pass on that ground would be a guess.
- The baseline checks of LAPS (MSB-10701 to MSB-10703) still read the Group Policy root only: they compare the baseline GPO, as Policy Analyzer does. Reading the CSP root of a PC managed by Intune is part of reading MDM policy in general, which is left for a release of its own.
- A virtual machine's checks are not N/A: a guest can have Secure Boot, a TPM and VBS, and one without them lacks the protection all the same.

### Checked

- Build on the Windows 11 24H2 VM (26100.4946, QEMU, workgroup): every lint, harness and doccheck, 0 findings; `tests/combo_harness.py` 0 problems.
- Pester on the same PC, elevated: Windows PowerShell 5.1, 6,218 passed, 0 failed, 1 skipped; PowerShell 7.7.1, 6,218 passed, 0 failed, 1 skipped.
- Live, on the same PC, with the build of 1.18.0 that carries these changes, under both shells: CRED-LAPS with `BackupDirectory` = 1 on a workgroup PC reads N/A ("Devices joined to a domain or to Microsoft Entra ID only"); PLAT-CG applied writes both values and still warns, as Credential Guard does not run without VBS on this virtual machine, and the restore puts both back; with `LsaCfgFlags` = 0 it fails. Each value was put back and a full scan matched the one before.
## 1.16.0: the first run on Windows 11, and five items it listed that are not a risk

Two messages: "then once done we need the windows 11 machine to test everything, and make changes if something does not work or got moved compared to where it in 10 and if 11 has more things we need to bring those in. we want to also consider all the different variations of windows 11 as well. we need to also make sure we have all documenations links and descriptions for all the options." and "ok keep going and start the fixes when done". This release is the first of those changes: what Windows 11 itself puts on a PC that the inventory took for a risk. The checks that read settings Windows 11 moved or added, the editions, and the links come in the releases after it.

The PC: a Windows 11 Enterprise 24H2 VM (build 26100.4946), in a workgroup, scanned without elevation by 1.13.1 from the command line and in the window. Of its inventory, these were Windows 11 parts reported as a risk.

### What changed

- R-160 (fixed, found on Windows 11). Every policy value was listed twice. `Get-PlInvPolicies` read `HKLM\SOFTWARE\Policies` and `HKLM\SOFTWARE\WOW6432Node\Policies`, but the 64-bit and 32-bit views share that key (Registry Keys Affected by WOW64, Microsoft Learn), so the second root is the first again. The PC showed 15 policy items twice. The second root is no longer read; 64-bit Windows 10 shares the key the same way.
- R-161 (fixed, found on Windows 11). Without elevation, `zthelper` ("ZTDNS Helper service", the Zero Trust DNS helper of 24H2: `svchost.exe -k zthelper -p`, its DLL signed by Microsoft Windows) was High under PERS-SERVICES as a service the service manager does not list. The service manager lists to an account only the services whose security descriptor lets it read them, and `zthelper`'s does not let a standard user. `Get-PlServiceManagerState` now asks `sc.exe query`: exit code 5 (access denied) means the service manager knows the service, 1060 means it does not. A known service that the real service host runs from a DLL that is part of Windows, with nothing else that scores, is listed as Info with that explanation and no finding; every other case stays High, with a reason that says which of the two it is.
- R-162 (fixed, found on Windows 11). All eight compatibility telemetry entries (`AppCompatFlags\TelemetryController`) were High under PERS-ASEP. Windows 10 stores a command line in `Command` (`CompatTelRunner.exe -m:appraiser.dll -f:DoScheduledTelemetryRun`); 24H2 stores the DLL in `Binary` (a bare name, loaded from System32) and only the name of a function in `Command`, which names no program and so did not look like Windows. A new field of the startup rows, `dllValue`, says that when the subkey holds that value it names the DLL that runs, and the DLL is judged as a DLL of the system folder. A subkey without `Binary` is judged as before. In `tools/rules_src.py`, `tests/asep_harness.py` (three new cases and the wrong rule W23, which ignores `Binary`) and `src/60_inventory.ps1` alike.
- R-163 (fixed, found on Windows 11). WidgetService.exe of the Widgets Platform Runtime was "Not digitally signed". A file of an MSIX or Appx package needs no signature of its own: the package signature covers it (its block map has a hash of every file), and only the deployment service writes under `WindowsApps`. `Get-PlSignatureInfo` now gives such a file the origin of its package (`Get-PlPackageSignatureInfo`): `System` is Windows, `Store` from Microsoft is Microsoft, any other signed package is third party, and a package in development mode or outside `WindowsApps` is left as it was. The package list is read once a scan and only when such a file turns up; the Store app part of the inventory reuses it.
- R-164 (fixed, found on Windows 11). Four inbound rules of app packages (Microsoft Store, Xbox, Teams, Solitaire) "allowed any program on any port from any address" (+35). Such a rule carries the package family name (`PackageFamilyName` of `MSFT_NetFirewallRule`) and admits that package's app container only, though its program filter says Any. Its program is now shown as "App package" and the family name, and the +35 is not given.
- Found by the first Pester run on Windows 11, before this was released: the PowerShell side of R-162 did not take effect. `New-PlWatchedItem` took the override as a parameter `$Kind`, and the line below it set `$kind` from the row: PowerShell names ignore case, so that was the parameter, and the DLL was never judged. The stock entries still passed in the Pester replay only because those DLLs are really in System32 on the PC that ran it; a bare name of an unsigned DLL that is not there was not flagged. The override is now a switch, `-AsDll`. New psbugs rule B25 reports an assignment to a variable in another letter case than a parameter of the same function. It is proven on a seeded defect and a clean twin, it reports both lines of the code as it was, and it finds nothing else in `src/`.
- Found by the first Pester run under PowerShell 7 on Windows 11: the rootkit cross-check (PERS-ROOTKIT) listed hidden processes and connections in the order of the keys of a hashtable, which is not defined and differs between Windows PowerShell 5.1 and PowerShell 7, so the same scan listed them in another order under each. `Get-PlPidOrder` now sorts the process ids as numbers before the items are made.

### Decided

- R-161: only a service of the service host whose DLL is part of Windows and scores nothing else loses its finding, and only when the service manager says it knows it. A Windows program does not do: `cmd.exe /c` with a payload, hidden the same way, would otherwise have passed. A service of another maker that hides from standard users stays High: that is what a hidden service looks like, and an administrator can read it with `sc.exe sdshow`. When `sc.exe` cannot be run the answer is Unknown, which stays High.
- R-162: the rule is a field of the row, not code for this one key, so the harness and the script read it alike and the validator checks it (mode subkeys, kind cmd, no list or split, a value of its own).
- R-163: the signature kind is read from `Get-AppxPackage` and not from the package folder's name. The publisher id in the name (`8wekyb3d8bbwe`) is a hash of the publisher and says nothing about how the package was signed.

### Checked

- Build on the Windows 11 PC: every lint, harness and doccheck, 0 findings; the startup-location harness 240 cases over 81 rows, 23 of 23 wrong rules caught; psbugs 25 rules, each proven on a seeded defect.
- Pester on the Windows 11 24H2 VM (26100.4946): Windows PowerShell 5.1, not elevated, 6,201 passed, 0 failed, 2 skipped; PowerShell 7.7.1, elevated, 6,201 passed, 1 failed (the order of the rootkit items, fixed above), 1 skipped; the Hiding suite after the fix, 28 of 28 under both.

## 1.15.0: hiding places, rootkit cross-checks and the LOLDrivers list

Two messages: "Is there any other security scans and checks we could do? rootkit checks? can we research forums and articles on where bad things can hide and do a scan against them?" and "include the vulnerable driver list too". `docs/RESEARCH-1.15.md` lists every place with its sources.

### What changed

- A part of the inventory, Hiding places (`Get-PlInvHiding`, `src/61_hiding.ps1`), of fifteen parts: BITS jobs, PowerShell profiles, shortcuts, browser extensions, port forwarding, hidden accounts, remote sign-in, alternate data streams, Office, early boot, defense tampering, phantom DLLs, named pipes, the registry and the rootkit cross-checks. Each runs in its own try/catch, so one that fails marks only its own checks as not evaluated; each answers the Stop button, and one that takes 2 s or more is logged.
- 18 checks, all read-only, evaluated from the inventory (`Test-PlInventoryFinding`): PERS-BITS, PERS-PSPROFILE, PERS-SHORTCUTS, PERS-BROWSEREXT, PERS-PORTPROXY, PERS-HIDDENACCT, PERS-REMOTE, PERS-ADS, PERS-OFFICE, PERS-EARLYBOOT, PERS-EVASION, PERS-DLLHIJACK, PERS-PIPES, PERS-MASQUERADE, PERS-REGHIDE, PERS-VULNDRV, PERS-ROOTKIT and LOG-CLEARED. 587 checks, 249 curated.
- Processes: a process posing as a Windows program (`Test-PlMasquerade`). Drivers: every driver the service manager knows is looked up in the LOLDrivers list by SHA-256 and by Authenticode hash (`Find-PlVulnDriver`), a running driver without its file is a PERS-ROOTKIT finding, and the keyboard and mouse filter drivers of other makers are listed. Event logs: each time a log was cleared (`Get-PlLogClearedItems`). COM: per-user TreatAs, ScriptletURL and type libraries that point at a script. Boot execute: three more Session Manager values.
- The items whose fix is one registry value offer it on their row, journaled and restorable like any other change: removing a forced extension policy value, a port forwarding rule, the hiding value of an account, a Trust Center value, ETWEnabled or a variable that switches .NET tracing off, a registry value that holds a program or a script; putting back termsrv.dll, the Safe Mode shell and the Shadow value.
- The build: `tools/import_loldrivers.py` and `tools/loldrivers.json` (708 drivers), packed into `gen/rules.json` as 10-byte records; the pipe names of four Sigma rules in `tools/rules_src.py`, their patterns checked like every other pattern (`check_portable`); `Get-BitsTransfer` and `Get-NetUDPEndpoint` in the cmdlet table of `tools/cmdletcheck.py`, read on Microsoft Learn.

### Decided

- Read-only everywhere a removal could break something: BITS jobs, profiles, shortcuts, streams, phantom DLLs, pipes and drivers are listed with what to do, not removed by Palisade.
- The LOLDrivers list is kept as hash prefixes of 16 hex digits, not whole hashes: 55 KB of base64 in the script instead of about 190 KB. Two different files share a prefix with a chance of about 1 in 2^64 per pair, and a match names the driver's page, where the whole hash can be compared.
- Every driver is looked up, not only those that run or start at boot: a vulnerable driver that is only installed is a step away from loading, which is how bring-your-own-vulnerable-driver attacks use it.
- The Sigma pipe patterns are anchored at the start of the name, and those that end in a few hex digits at their end too, and the generic list of "CobaltStrike Named Pipe Patterns" is left out: unanchored, they would match the random hex names some programs give their pipes. Each item names the rule and its authors, as the Detection Rule License 1.1 asks.
- HijackLibs (GPLv3) was used only to cross-check names of phantom DLLs; the table cites the original research for each of its eight names, and five names without such a source were left out.
- The registry walk leaves out HKLM\SOFTWARE\Microsoft and Classes, which would take minutes, and stops at 30 s with an error on PERS-REGHIDE rather than a pass.
- The rootkit cross-checks compare views Windows offers; they say so, and say that a rootkit that hides from all of them alike takes an offline scan.

### Checked

- `python tools/build.py` with lint: pslint, psbugs, xamlcheck, themecheck, netcheck, cmdletcheck and bindcheck 0 findings, every harness 0 problems (the item harness: 62,040 check rows, 587 checks), doccheck 0 findings.
- Pester, on the PC of 1.13.0 (Windows 10 Pro 22H2, elevated), the eleven suites in each edition: 6,177 tests, 6,175 passed, R-36 skipped (it needs a session without elevation), and one failed in both, in Text.Tests: it expected nine parts of the inventory to feed RA-RMM, and Hiding places is the tenth (its items are scored by `Measure-PlInvItem`, which tags remote-access tools). The test now expects ten and names Hiding; Text.Tests then passed in both editions, 55 of 55. Windows PowerShell 5.1 took 1,629 s, PowerShell 7.7.1 451 s.
- `tests/Hiding.Tests.ps1`, 27 tests, passed in both: the part in the inventory, the catalog entries, a failing part marking only its own checks, the Stop button, port forwarding, hidden accounts, the Safe Mode shell, the kernel start options, both process cross-checks and a connection without a process, the pipe names (19 stock names pass, nine names of attack tools are flagged with rule and authors), near names, masquerading, stored programs and scripts, the driver index, and the hashes.
- The Authenticode hash against `Get-AppLockerFileInformation`: 27 of 27 files with the first version, and four Windows files in the tests in both editions. In PowerShell 7 the AppLocker module runs through the Windows PowerShell compatibility layer and gives its hash as the text "SHA256 0x..."; the test reads that form too.
- A headless report of Hiding places and the Persistence and Logging categories on the PC: all 18 new checks Pass. Hiding places took 13 s in Windows PowerShell 5.1 and 9 s in PowerShell 7 (the registry walk 8 s and 4 s of that); the driver part, which now hashes every driver, 3 s for 146 items. Three Microsoft Bluetooth drivers that are flagged as unsigned under PERS-DRIVERS are flagged the same way by 1.13.0.
- Every Microsoft and Chrome page that a check's basis calls VERIFIED was read for this release; where it did not say what the check claimed (the ExtensionInstallForcelist policy, the Windows PowerShell 5.1 profile paths, which service forwards ports), the basis says INFERENCE.
- `docs/Palisade-RiskCatalog.md` and `.csv` written again with `tools/export_catalog.py`: they still said 1.10.0 and 565 checks.
## 1.14.0: ticks reviewed together, details on a double-click, and one spacing scale

Three messages. "lets make sure spacing around buttons is the same verywhere and that spacing and design style in gneral is consitente everywhere", "can we allow checkbox selection and then apply trhem. is that what hardened was suppsoed to be?" and "some are click able and some you have to double click to open?". Asked which way to go, the answers were "Tick many, then Apply" and "Always open details".

The PC is the one of 1.13.0: a Windows 10 Pro 22H2 VM, elevated, Windows PowerShell 5.1 and PowerShell 7.7.1, Pester 5.9.2.

### What changed

- A click on a Hardened box (Security settings, Quick hardening, Top findings) only ticks or unticks it. The tick is kept per check (`$script:Ui.Ticks`, `Switch-PlTick`), so a check listed in two lists shows one tick in both. A ticked box shows the position it will be set to, in a 2-pixel frame of the brand colour, with a tooltip that says what Review and apply will do and that another click leaves it as it is (`Set-PlRowTick`; the rows carry `SwitchShow`, `SwitchEdge` and `SwitchHint` next to what was read, `SwitchOn` and `SwitchTip`).
- A bar at the bottom of the main window (`BarTicks`) shows while something is ticked: how many ticks, how many to harden, back to the Windows default and to switch off, and that nothing is written until Apply in the review. Review and apply (`Start-PlTickReview`) checks every tick again against its row, plans them in one task (`PlanTicks`, one `New-PlPlan` per mode) and opens one review; Clear ticks takes them all away. Review and apply waits while a task runs; ticking does not.
- Cancel in that review keeps the ticks. Apply takes away the ticks of the plan, and the rows are read again as after any change. A plan that turned out empty takes its ticks away, reads the rows again and says so in the status bar. A tick goes by itself when a reading makes it pointless: the setting already has the ticked position, or the box can no longer be clicked (`Set-PlRowSwitch`).
- A double-click, Enter or Alt+Enter on a row of any of the seven lists whose rows have details opens the details window (`Open-PlRowItem`). Before, a double-click flipped a setting that had a switch, went to the flagged items of a finding, and opened the details window for every other row. The right-click menu starts with Details and actions, in bold, then every command that can run now (`Show-PlRowMenu`). The profile list and the category list keep their own double-click (preview the profile, list the category): their rows have no details window.
- One spacing scale for the five windows: every margin and padding is 0, 2, 4, 6, 8, 12 or 16 pixels (negative steps where a panel makes up for the margin of its children). Every button has the padding 12,6 and the minimum width 80 from the implicit style of its window; buttons sit 8 apart; the content of every tab and dialog sits 12 in; toolbars, section gaps and the bottom bars of the dialogs use the same steps; every icon sits 6 before its text. The review and the Export report window have a title line (16, semibold) with the muted line under it, and one primary button (Apply, Save) in the brand colour from a `Primary` style instead of colours set on the button.
- `tools/xamlcheck.py` rule X14 holds the windows to that: one implicit Button style per window with the padding and minimum width above, no button setting a property the style owns, every margin and padding a step of the scale, one icon style, and the content margin of every tab and dialog. Seven seeded defects prove it (53 seeds over 14 rules).
- `tools/pslint.py`: a double-click and Enter on a row open its details window and nothing else; a click on a Hardened box ticks and starts no task; Review and apply plans with `PlanTicks` and checks each tick against its row; the context menu has Details and actions in bold. The two new buttons have their command-line form (`-Check <ids> -Mode`, one run per mode) or are listed as window-only (Clear ticks). `tools/bindcheck.py` knows the three properties `Set-PlRowTick` adds to the rows of the three lists.
- The README pictures are those of 1.14.0; the Quick hardening picture shows two ticked boxes and the bar.

### Decided, with the reason

- Ticks live in the window and are not saved. A tick is a choice made while looking at what the last scan read; kept for another day, it would plan against a reading that is no longer there.
- The box shows the ticked position, not what was read, with a frame that says it is a tick. A box that stays where it was after a click looks like a click that did nothing (the 1.9.0 behaviour, when a click opened a review); a box that moves without a frame would look like the setting had changed.
- One tick per check, not per row: Security settings and Quick hardening show the same setting, and two ticks of it could plan it twice.
- Cancel keeps the ticks: a review can be cancelled to look at something else first. Apply takes away only the ticks of its plan.
- Every tick is checked again before the plan is made: a scan or a re-check between the tick and Review and apply may have made it pointless, and a plan of a stale tick would write what nobody asked for.
- A double-click on the box itself is two clicks of the box (ticked, then not), not an open: the box takes its own clicks, as before.
- The profile and category lists keep their double-click. They are not items with a details window, and their double-click was the only way to do what it does without a button.

### Findings

- R-156 (fixed, asked for). A click on a Hardened box planned that one change and opened its review at once, so changing several settings from the lists took a review each.
- R-157 (fixed, asked for). A double-click did three different things by the row it was on: it flipped a setting that had a switch, went to the flagged items of a finding, and opened the details window everywhere else, so two rows that looked alike acted differently.
- R-158 (fixed, asked for). Rule X14, run on the windows of 1.13.0, finds 77 places off one look: buttons padded 12,7 in three dialogs and 12,6 in the other two, with a minimum width of 70 in the main window and 80 elsewhere; the tabs and the review 14 in, the other dialogs 12; icon margins of 7; margins of 1, 3, 10, 14 and 18 pixels; and an Apply button that set its colours itself.
- R-159 (fixed, found while making ticks plural). The note of an empty plan, and of an apply that wrote nothing, said "it is" and "the row" when several settings were asked for.

### How it is checked

- New and rewritten Pester tests (`tests/Items.Tests.ps1`): on rows of every kind of switch the corpus holds (to harden, back to the default, off, none; two checks of each), a click ticks or says why not and starts nothing, the box shows the ticked position in a frame bound to the row, the bar counts, a second click takes the tick away, ticking works while a task runs and Review and apply waits; a Quick hardening row ticks its check in both lists and keeps it when the tab is filled again; Review and apply makes one PlanTicks task with one group per mode and drops a tick of a check that is not listed, with a word; Cancel keeps the ticks, Apply takes them away; an empty plan of two ticks takes them away and says so; a stale tick and a tick of a row that lost its switch go; Clear ticks; a click that is not on a box ticks nothing. A double-click opens the details window of every row kind. The context menu test now wants Details and actions first and bold, then every enabled command. The review has its title line. The cell of the box is a frame around a tick box, each bound one way to the row.
- `tools/build.py` on Windows: exit 0, every check 0 findings; xamlcheck: 5 windows as 10 documents, 3,709 elements, 8,005 attributes, 4,492 literal values, 119 margins and paddings on the spacing scale, 0 findings; the self-test 53 seeded defects over 14 rules, each caught.
- The ten Pester suites on the final build: 6,078 tests in each edition, 6,077 passing and one skipped (the command-line test that runs only without elevation), none failing: 2,094 s under Windows PowerShell 5.1 and 417 s under PowerShell 7.7.1. The Items suite alone was run in both editions after each change to the ticks, 29 of 29 passing.
- The windows were drawn in Light and Graphite from a real scan of the PC, with two boxes ticked for the Quick hardening picture and taken away again; nothing was applied.

### Residual risks for 1.14.0

- The cells of a list read their row again when a tick changes (the data context is set again), because the rows do not raise change notifications. A cell that WPF builds later reads the row then, so nothing is lost, but a list with very many realized rows refreshes each cell of the changed check one by one.
- A tick does not follow a setting changed outside Palisade between the scan and Review and apply: the plan is made from what is there then, so the review shows the real change, or none.
## 1.13.1: three playful themes, Cyberpunk, Starship and Phosphor

One message: "lets also build more themes like cyberpunk and startrek".

### What changed

- Three dark themes with Palisade's own controls and title bar: Cyberpunk (night violet surfaces, cyan text and icons, a hot pink wordmark, a signal-yellow Scan button), Starship (a bridge console: black panels, orange and peach readouts, lavender buttons with black labels, pale blue icons) and Phosphor (a green-screen terminal: phosphor green on black-green). Each is a column of the colour table (`$script:PlThemeTable`) and a row of `$script:PlThemeInfo`; nothing else in the code knows a theme by name.
- The status colours keep their meaning in every theme: red for Fail and High, amber for Warn, green for Pass, blue for Info, violet for NeedsAdmin. In Phosphor, where the text itself is green, Pass is a lighter green and the others stay what they are.
- `-Theme` takes the three names, the Theme box lists them after Forest, and the help and README count nine themes.

### Decided

- "startrek" became Starship. Star Trek and the look of its consoles (LCARS) are trademarks of their owner, and Palisade is a public repository under the MIT License: the theme takes the colours of a starship console (orange, peach, lavender, pale blue on black) without the name or the shapes.
- A theme is colours only, as the six before it. A font per theme (a monospaced one for Phosphor) would change the width of every column and button, and was left out.

### Checked

- `tools/themecheck.py`: 54 contrast pairs in each of the nine enforced themes, 0 findings. The three new columns were measured against the same pairs before they were written (a scratch script that imports the pairs of the tool).
- Drawn off screen at 125 % with a real scan of the test PC (the script of 1.13.0's pictures): the Overview and Security settings tabs in each new theme. The three pictures in the README come from that run; the check for private names passed on each.
- Tests: the theme tests list the three names (the parameter, the Theme box, the variant and the dark title bar of each, and the window switching to each while open). The full suite passed in Windows PowerShell 5.1 and in PowerShell 7: 6,077 of 6,078 tests in each, the one skipped being R-36, which needs a session without elevation.

## 1.13.0: reports of the parts you choose, in five formats, and reads that fail are said

Four messages. "are there any performance improvements we could do or fall back checks? can we confirm everything is correct and right? do we have everything described right? Can we also build out the ability to generate audit reports and select category types or a full and also output in different formats.", "make sure we test all of this", and, after the first draft of this release was reviewed, "did we complete verything?" and "lets finish the rest". The second pass took the fallbacks the first had left as residual risks (R-148 to R-154). Two more came before the merge: "ok reconnected, take the pictures" and "About needs to have the same copyright style that the linux control panel has" and "add the contact email too" (R-155).

The PC is the one of 1.12.0: a Windows 10 Pro 22H2 VM, elevated, Windows PowerShell 5.1 and PowerShell 7.7.1, Pester 5.9.2.

### What changed

- Reports in five formats. `-ReportFormat` takes one or more of Html, Markdown, Text, Csv and Json (HTML, CSV and JSON stay the default). Markdown and Text are new (`ConvertTo-PlReportMarkdown`, `ConvertTo-PlReportText`); CSV also writes the audit policy to a file of its own; JSON says what the report holds (`scope`) and lists the audit policy with its events (`auditPolicy`). Every format has the same parts: the facts of the scan, the score and counts, the findings to act on, every check by category, the flagged inventory items, the audit policy, and in the full report what is not default Windows.
- Reports of some parts. `-ReportSection` takes check categories by id or name, parts of the inventory (the twelve collectors), `Checks`, `Inventory` or `All` (`Resolve-PlReportScope`). The scan then reads only what those parts need (`Get-PlReportScanPlan`): the checks of the chosen categories, the collectors those checks read, and the chosen parts of the inventory. `Invoke-PlScan` takes `-Collectors` and `-NoChecks` for it. The score, the counts and the baseline share are those of the checks in the report, and every format says which parts it holds.
- Export report in the window opens a dialog with the same choices: the formats, the full report or the parts (a part the scan did not read cannot be ticked), and whether to open the report. It keeps the last choice for the session.
- Reads that fail are said. A registry read that fails is noted with its path and reason (`Add-PlRegUnread`, the last 200 of a session). A check that would pass on what it read while a read failed is reported as Error, "Not evaluated", with what it would have been. A part of the inventory whose reads failed marks the checks it feeds (`Get-PlInventory`).
- Console tools run through one runner (`Invoke-PlNative`): arguments quoted by the rules Windows uses to split them (the same in Windows PowerShell 5.1 and PowerShell 7), both outputs read while the tool runs, and a time limit after which the tool is stopped: 120 s, 600 s for `dism` reads and `secedit /configure`, 3,600 s for `dism` changes, 900 s for a child PowerShell.
- The boot configuration (PLAT-BCD) is read by element number from the registry copy of the boot store (`Get-PlBcdElements`), so the language of Windows does not matter; the text of `bcdedit` is the fallback.
- Faster matching. The rules for command lines and for remote-support tools are first tested as one pattern each (`Test-PlRuleUnion`), and only a text that the union matches is tested rule by rule; the path rules are built once per scan instead of once per file and rule (`Get-PlPathClass`). A full elevated scan of the test PC took 69 s with 1.12.0 (two runs) and 48 s and 49 s (two runs) with 1.13.0, with the same 569 results and the same inventory scores.
- The README and the script help were read against the code; what they said wrong or no longer said right is listed under Findings.
- Every WMI read and call has a time limit: 60 s (`$script:PlCimTimeoutSec`), 600 s for creating a restore point. A read that runs out fails like any other, so its check says Error and why. `tools/pslint.py` rule 21 fails the build on a WMI call without one.
- The parallel signature check waits 120 s at most for one part of the inventory (`$script:PlSigTimeoutSec`). Results are read as they come, so the files verified before one that hangs keep their answer; the rest are shown as not verified (origin Unknown, "Signature could not be verified") and the next scan tries them again.
- A scan or a re-check can be stopped from the window: a Stop button shows next to the progress bar while one runs. It ends the task between two checks, between two parts of the inventory, or while signatures are awaited. Nothing is changed by either task, and the window shows the last complete scan again.
- The services in the registry are compared with the list of the service manager (`Get-PlUnlistedServices`). A service of a program that the service manager does not list is shown as High under PERS-SERVICES (MITRE ATT&CK T1543.003, T1564): its security descriptor may deny reading it, or it was written into the registry to start at the next restart.
- An audit subcategory that `auditpol /backup` does not report reads "Not reported": its row offers no change, and the check that judges it says Error with the reason.
- The firewall profiles, the SMB server and client configuration, the local accounts and Device Guard are read once per scan also when the read fails (`Get-PlCachedValue`), as the services, the audit policy and the security policy already were.
- A WMI subscription whose bindings or filters could not be read says so in its details ("Bound filters: not read", with the reason) and is still listed and judged.
- The About window says whose Palisade is, as the About box of the AIP Linux Control Panel does: under the version, "Copyright © 2026 TRUValue Information Security" in bold and "Released under the MIT License" under it. The About text and `-About` start with the copyright, the license, the website, the contact address (truvis.thornton@truv.is) and GitHub, in the panel's order; the script help names them under NOTES; the README ends with "Copyright and license", as the panel's does.
- The README pictures are those of 1.13.0, taken at the console once a session was signed in there, with a new one of the Export report window set up for an audit report. The dialogs are no longer cropped at the top and left edges, as those of 1.10.1 were: the script that draws them stretched what a window draws over the picture, which dropped the window's margin. The Compare picture shows the Setting area only; the other areas listed this VM's own programs.

### Decided, with the reason

- A check that cannot read what it judges says Error, not Pass. "Not set" is how most settings read when they are at the Windows default, so a key that could not be read looked exactly like a safe one.
- A report of some parts scans less, instead of scanning everything and leaving parts out. An audit report of two categories and the audit policy took 4 s on the test PC against 56 s for the full scan. A check that reads the inventory brings the collectors it reads, so it is judged on everything it reads.
- `-ReportFormat` and `-ReportSection` have no ValidateSet: `powershell.exe -File` passes `Html,Markdown` as one text, which a ValidateSet refuses. The script splits on commas and refuses unknown names itself, with the list of known ones.
- Markdown cells are escaped (pipes, brackets, emphasis, HTML, line breaks) and hidden characters written as `<U+202E>`; Text writes control characters the same way and starts with a UTF-8 byte order mark, so Notepad and mail programs read it as UTF-8.
- Replaying the removal of a file share or WMI subscription from a journal stays possible with the override, as 1.12.0 tested; the README now says so instead of saying they are changed only from the list.
- A scan stopped part-way returns no scan. Part of a scan would give a score, an overview and an export of some checks as if they were all; the window shows the last complete scan instead, or nothing when there was none. A re-check stopped part-way keeps the checks it read again, as each is complete, and the others keep their earlier answer; one stopped while the inventory was read replaces nothing.
- Only reads can be stopped. A batch of changes stopped half-way would be applied in part, so the Stop button is not shown while changes are applied, restored or replayed.
- The stop is asked for, not forced: the task stops at its next check or part. Ending the background runspace instead could stop a read in the middle of writing its cache, and the WMI and signature limits bound how long that next point is.
- Per-user service templates (type bit 0x40) and their copies (0x80) are left out of the comparison: Windows lists the copy of each signed-in user under a name of its own. On the test PC the registry holds 19 service keys of programs that the service manager does not list, all 19 templates, so none is shown.
- The copyright holder is the one the panel names, TRUValue Information Security, and `LICENSE` now says the same (it named Truvis Thornton): an About and a LICENSE naming two holders would leave it unclear whose the file is.
- A service the service manager does not list offers no action: the service manager that would stop or disable it does not answer for it. Its details say how an administrator looks at its permissions (`sc.exe sdshow`).

### Findings

- R-135 (fixed, found while reading the code for fallbacks). A registry read that failed (access denied, a damaged key) returned the same as an absent value, so a check whose safe state is "not set" passed on a key it could not read.
- R-136 (fixed, same). `secedit /export` that failed but left a file, or a file without its [System Access] or [Privilege Rights] section, was read as a policy with nothing set. It now throws with secedit's exit code and output, and the password, lockout and user-rights checks show Error.
- R-137 (fixed, same). PLAT-BCD read the Yes and No of `bcdedit /enum`, which are in the language of Windows. A word for No the list did not know (Russian, Japanese, Chinese, the Turkish word, written with a dotless i) made the check fail on a safe PC.
- R-138 (fixed, same). A root certificate store, the filters of a firewall rule or a watched event log that could not be read was left out, so PERS-ROOTCA, FW-RULES and LOG-CHANNELS could pass without having looked. Each now marks its check as an error naming what was not read, and filters that were not read show as Unknown.
- R-139 (fixed, same). Console tools ran with no time limit: a `dism`, `secedit` or `bcdedit` that hung held the scan for good.
- R-140 (fixed, same). A program file whose ACL could not be read counted as not writable by users (PRIV-SVCACL, PRIV-TASKACL, PRIV-UNQUOTED). It is now an error on those checks.
- R-141 (fixed, same). When Windows did not say whether the PC is in a domain, it was taken for a workgroup PC; checks that apply to only one of the two are now N/A with the reason.
- R-142 (fixed, found by the new tests in PowerShell 7). `Add-PlInvError` called without check ids got one empty id in PowerShell 7 and threw "Value cannot be null". Empty ids are skipped.
- R-143 (fixed, found by the live runs while writing the reports). A report of some parts chose its checks by a field the catalog does not have (`category`, not `cat`), and scanned none.
- R-144 (fixed, found by the new tests). A part name with a comma in it was split in two; a name that is a part as a whole is now taken as it is.
- R-145 (fixed, found by the review of the documents). `-About` printed an empty Log line on the command line; it now names today's log, as it names the journal, without creating either.
- R-146 (fixed, same). The README said a WMI subscription and a share are changed only from the list, a profile name or id that fits two profiles is always an error (an id wins over a name), and the restore allowlist had four kinds (it has six: event logs and audit subcategories since 1.11.0 and 1.12.0). It also said 28 checks read the inventory (29), "under 0.2 s" for motion (the progress bar takes 0.2 s), that a contrast theme always wins (only without `-Theme`), three logs with switches of their own (four), and that a change file starts unticked (only its changes that lower protection do).
- R-147 (fixed, same). The README did not say that `NoChange` and `Skipped` results write nothing to the journal, that `-Apply -WhatIf` ends with 0 even without elevation, that the window sets no exit code, where data goes without elevation, or that `-ExportJournal` takes all batches; the help of `-OutputPath` named two of its five uses. A message and a row note still named the "Change journal" tab, which is "Changes".

- R-148 (fixed, the first residual risk of the first pass). WMI reads and calls had no time limit: a provider that stopped answering (an antivirus product registered in SecurityCenter2, a BitLocker or TPM provider) held the scan for good. The 27 calls of the script now have one.
- R-149 (fixed, same). The parallel signature check waited for every file without a limit (`EndInvoke`), so one file on a network share that stopped answering held the scan.
- R-150 (fixed, same). A scan started in the window could not be stopped; closing the window was the only way.
- R-151 (fixed, same). A service hidden from the service manager by its security descriptor, or written into the registry directly, was not listed at all: the Services part read only what the service manager lists.
- R-152 (fixed, same). An audit subcategory that auditpol did not report was taken as "No auditing": its LOG-AUD check failed on a value nobody had read, and its row offered changes marked against that value.
- R-153 (fixed, same). A failed read of the firewall profiles, the SMB configuration, the local accounts or Device Guard was read again by every check that needed it, so with a time limit each of them waited for it again.
- R-154 (fixed, same). WMI bindings and filters were read with errors silenced, so a list that could not be read left "Bound filters: ; query:" as if the consumer had none.
- R-155 (fixed, asked for). The About window, `-About` and the script help did not say who holds the copyright or under which license Palisade is released; only `LICENSE` did, with another holder than the AIP Linux Control Panel names.

### How it is checked

- On the PC above, on the final build of the second pass (with the copyright and contact in About): the ten Pester suites, 6,078 tests in each edition, 6,077 passing and one skipped (the command-line test that runs only without elevation), none failing: 1,533 s under Windows PowerShell 5.1 and 333 s under PowerShell 7.7.1. The first pass had 6,066 in each, with the same one skipped and none failing. After that run a scan without checks logs "no checks" and the number of inventory items instead of an empty score; the report suite was run again in both editions, 27 of 27 passing.
- New Pester tests (`tests/Reports.Tests.ps1`, 28): the parts by id, name, case and spacing, the words for groups, unknown names, the formats; the scan plan of every category; the scan and headless runs with mocks; every format on a made-up scan whose names hold `<script>`, Markdown links and pipes, a right-to-left override, an escape sequence and a spreadsheet formula (Markdown tables keep their columns, HTML is encoded, CSV starts the formula with an apostrophe, JSON holds the scope and 60 audit rows); the baseline share of some parts; and, elevated, a live command-line run of the audit policy alone as Markdown and Text. The Export report window is built and driven on an STA thread (`tests/Items.Tests.ps1`).
- New Pester tests of the fallbacks (`tests/Palisade.Tests.ps1`): arguments quoted the way CommandLineToArgvW splits them, output and exit code, a tool stopped at its time limit, a missing tool; registry notes and their limit, a live read of a key administrators cannot read; Pass turned into Error by a failed read; a collector's failed reads marking its checks; secedit failures; the boot store by number and by German, Turkish and French text, and, elevated, against `bcdedit` itself; ACLs that cannot be read; an unknown domain; a root store that cannot be read; the rule unions and the path rules against the rules one by one over the heuristics corpus.
- `tools/build.py` on Windows: exit 0 once the version heading was here, every check 0 findings. The command-line harness covers the two new parameters: 4,718,592 parameter combinations, 0 problems, 33 of 33 mutants caught. `tests/test_rules.py`: 848 of 848 assertions, and 361 texts answered by the unions as by the rules one by one.
- Live, read only: the full scan of 1.12.0 and of 1.13.0 compared check by check: 569 checks, no status or current value different; 2,325 and 2,326 inventory items, the difference processes and services that came and went, and no item with a different score, severity, path class or origin.
- Live, from the command line: an audit report (CRED, ACCT and the audit policy, every format) in 4 s, Persistence alone in 13 s, the PERS checks in 26 s, every category in 50 s, the full report in every format in 56 s; an unknown part, an unknown format, a check outside the parts and `-SkipInventory` with only inventory parts each end with exit code 1 and say why.

### Residual risks for 1.13.0

- A file whose signature is verified on its own, outside the parallel check (fewer than 24 files to verify at once), still has no time limit.
- Stop takes effect at the next check or part of the inventory: a read in progress runs to its end or to its time limit first. A snapshot and a comparison with one cannot be stopped.
- A service whose registry key cannot be read is not compared with the service manager's list; the failed read is said, and PERS-SERVICES shows Error.
- The boot store is read from the registry copy Windows keeps (`HKLM\BCD00000000`); a PC where that copy is not loaded falls back to the text of `bcdedit`, and to the list of words for No.
- A report of some parts judges its checks on the collectors they read. With `-SkipInventory` a check that reads the inventory shows N/A, "Inventory not collected", as before, and the command line warns which parts that leaves out of the report.

## 1.12.0: the audit policy and its event ids, what starts a process, marks, themes and room

Seven messages. "for those that are not something you can click can we better explain what they mean and not make them look like they can be used so maybe an ascii art check?", "for the process area when you open up a box is it possible to also have the ability to disable enable as well next to end process" (answered: stop it starting), "can we do more themes as well", "can we add some more padding around everything so it does not feel so compact", "can we also check status of other eventid logging like the other 4000s and 5000s ect?" and "for the readme lets add a quick 1 line download and install".

The PC is the one of 1.11.0: a Windows 10 Pro 22H2 VM, elevated, Windows PowerShell 5.1 and PowerShell 7.7.1, Pester 5.9.2.

### What changed

- A collector, AuditPolicy, lists the 60 subcategories of the advanced audit policy (`Get-PlInvAuditPolicy`), each with what it records now (read with `auditpol /backup`, by GUID) and the Security log events it writes. The event ids are in the row's reasons, so the search box finds a subcategory by an event id (4624 finds Logon, 4688 Process Creation); the details list each event with its title and whether success or failure writes it. Each row offers the other three settings (Set auditing to success and failure, to success only, to failure only, Switch auditing off) through the Audit target the LOG-AUD checks use: reviewed, journaled and restored like any other change, filed under the check that sets the same subcategory, and marked LOWERS PROTECTION when events would stop being written.
- The table of subcategories and events (`$script:PlAuditSubcategories`, `$script:PlAuditEvents`) is taken from the Microsoft Learn page of each subcategory: 405 events, 382 distinct ids, 11 of them under more than one subcategory. Access Rights has no Learn page, and Other Account Logon Events writes no events ("intended for future use"). Every GUID was compared with `auditpol /list /subcategory:* /v` on the test PC.
- A running process offers what starts it (`Add-PlStarterActions`): the service that runs in it (same process id), and the scheduled task or startup entry whose program is its program. Each is a copy of the action on that row, with the same target, so the review, journal and Restore are those of the row it came from; its label names what it changes ("Stop and disable service: Spooler"). A shared program (svchost.exe, rundll32.exe, powershell.exe and the like, `$script:PlSharedHostRe`) is linked to a task or entry only by its whole command line.
- Columns that only report something (Needs restart, Can undo, Trusted) show a check mark that cannot be clicked, and their heading and cells explain the mark. Undoable is now Can undo, and Reversible on the journal entries a mark column too.
- Four themes: Sand and Ocean (light), Midnight and Forest (dark), with Palisade's own controls and, in the dark ones, its own title bar. What each theme is lives in one table (`$script:PlThemeInfo`); the command line, the theme box and the checks read it. `tools/themecheck.py` reads the theme names from the source and holds every theme but Classic to every contrast pair.
- More room: padding in grid cells, headings, tabs, buttons, boxes and around each tab, and rows at least 30 device-independent pixels high.
- The README starts with a one-line download and start, which saves the file first and does not pipe it into Invoke-Expression.

### Decided, with the reason

- Audit rows are not findings. Which subcategories matter is the judgment of the LOG-AUD checks and the Microsoft baselines; this list is for seeing and switching the rest. A row points to the check that sets the same subcategory.
- A change file may set any of the 60 subcategories, as their rows can (`Test-PlTargetAllowed`). The target is rebuilt from the table, so an edited journal can only name a subcategory Palisade knows.
- Disabling what starts a process does not end the process. Ending it is a separate action, End process, which the journal cannot undo; joining the two would make a reversible change one that is not.
- The starter actions are added in the window (`Set-PlInventoryView`), not by the collectors: `-ListInventory` keeps one action per target key, so a command-line spec stays unambiguous.

### Findings

- R-133 (fixed, found by the full build). `tools/doccheck.py` read the options of every command on a README line as options of Palisade: a one-line download with `Invoke-WebRequest ... -OutFile` failed K2. A command now ends at a pipe or at `; `.
- R-134 (fixed, found while writing the tests). The details window lists a process's actions from a text written before the starter actions were added, so it showed End process alone. `Add-PlStarterActions` writes the text again.

### How it is checked

- On the PC above, under Windows PowerShell 5.1 and PowerShell 7.7.1: the nine Pester suites, 6,014 tests each, 6,013 passing and one skipped (the command-line test that runs only without elevation), none failing. After the three mark columns were widened and one test line was rewritten for the build's parser, the suites of the windows, themes, command line, event logs, audit policy and process starters ran again on the final build: 2,108 tests each, all passing. The first focused run failed one test of the stock styles, which allowed no template at all; it now allows exactly the two that are not a control's look (the mark and a cell with room), and one audit test that met "Argument types do not match" from `@()` around an empty generic list, which `Get-PlAuditCatalog` no longer returns.
- New Pester tests: the audit table (60 subcategories, unique GUIDs and names, 405 events, known ids), the collector on a mocked auditpol table (states, event ids in the reasons, the three other settings, LOWERS PROTECTION only when events are lost, the related check), the allowlist for change files (known, unknown and malformed GUIDs, the rebuilt target), the starter actions (by process id, by program, a shared host only by its command line, run again, a service enabled since, nothing left), every theme in the theme tests and the window's theme list, and the mark columns in three themes (read only, explained, not hit by the pointer, the glyph when true and nothing when false).
- `tools/build.py` on Windows: exit 0, every check 0 findings. themecheck: 7 themes, 367 measurements. Item harness 61,608 rows and 64 inventory items, 0 problems.
- Live, read only: the 60 audit rows read in 0.96 s and compared with `auditpol /get /category:* /r` by GUID: 0 differences. Searching the reasons for 4624 finds Logon alone.
- Live, changed and put back: Central Policy Staging (no catalog check) set to success from its row, read back, then restored from the journal through the new allowlist branch, read back as no auditing.
- Live, read only: the starter actions on this PC's processes, services, tasks and startup entries: 84 of 172 processes got actions for what starts them (spoolsv.exe: Stop and disable service: Spooler), the same 218 actions on a second and third call, and the details window lists them. Linking took 1.0 s; with loops instead of pipelines and properties set directly (Add-Member took 301 ms of it) it takes 0.5 s.
- Drawn off screen at 125 %: the main window in Light, Sand, Ocean and Graphite. Then the Remote Desktop session was disconnected, and Midnight, Forest and Classic came out blank, as in 1.11.0.

### Residual risks for 1.12.0

- The README pictures are still those of 1.10.1: the session was disconnected when they were to be drawn, and Windows draws nothing without a display. The render script now writes neutral names over this PC's name and the user's in every visible text, and stops if one is left.
- A domain Group Policy that sets the audit policy sets it again at its next refresh, and the legacy category settings apply instead of the subcategories when "Audit: Force audit policy subcategory settings" is off. The row shows what auditpol reports now.
- The event list is what the Learn pages say. Some titles there are placeholders (4646, 6405 to 6408) or empty (4711), and two events marked success say the negotiation failed (4983, 4984); they are kept as written.
- A startup entry that starts a process through another program (a script host, a launcher) is linked only when the process runs the same command line.

## 1.11.0: every event log, a logo, and a data folder that stays where it is

Three messages. "we should also look into seeing what event logs we have enabled or disabled and be able to enable and disable that", then "can we also build a logo for this and use it in the about box, top left ect", then "lets also confirm we tested every feature and combination and confirm that the features worked as expected".

The PC is the one of 1.10.1: a Windows 10 Pro 22H2 VM (build 19045.6466 by now), elevated, Windows PowerShell 5.1 and PowerShell 7.7.1 from the Microsoft Store, Pester 5.9.2. Every log switched in the tests was switched back and read back.

### What changed

- A collector, EventLogs, lists every event log the Event Log service has (`Get-PlEventLogTable`, through `EventLogSession` and `EventLogConfiguration`): on or off, type, records, file size and the most it may grow to, what happens when full, provider, last write. 1,171 logs on the test PC, read in 3.3 s with no error. Each row has Enable log or Disable log, through the `EventLog` target the checks already used, so it is planned, reviewed, journaled, restored and replayed like any change.
- `LOG-CHANNELS` (inventory, Medium, T1685.001): a log that records attack activity and that Windows has on is a finding when it is off. Its list (`Get-PlWatchedLogTable`) names each log and why it matters. Disabling one of these logs carries LOWERS PROTECTION in the review.
- Three logs that Windows leaves off get checks and Quick hardening switches of their own, in the Strict profile: `LOG-DNSCLIENT` (T1071.004, T1568), `LOG-USBDEVICES` (T1091, T1052.001, T1200) and `LOG-PRINTSVC` (T1547.012, T1068). A change to one of these logs from its row is filed under that check.
- Snapshots have an area EventLog: whether each log is on. A reference from before 1.11.0 lacks the area, and the comparison leaves it out and says so.
- The logo: five pointed stakes joined by a rail, cut to the outline of a shield, in the brand colour. `tools/logo_src.py` makes the outline, a Windows icon with eight sizes (16 to 96 pixels) and `docs/screens/logo.svg` from the same points. The window draws the outline in the header, in the About window and in Palisade's own title bar, filled with a named colour of the theme; the icon is the window icon (title bar, taskbar, Alt+Tab).
- Snapshots no longer read the WOW6432Node paths of the two shared policy keys (R-131).
- A Windows PowerShell that has the module folders of PowerShell 7 gets them out of its module path, and the data folder is moved aside only for an owner that was read and is not trusted (R-132).

### Decided, with the reason

- Classic logs (on the test PC: Application, System, Security, Windows PowerShell, HardwareEvents, Internet Explorer and Key Management Service) are listed but get no action, and `Set-PlEventLogState` refuses them as a second guard. Security off would stop the audit trail, and Application and System hold what people and tools read first; none of them is a log anyone needs to switch from here.
- Any existing log may be switched on or off, also from a change file, but a log's size may still only be set where a catalog check sets it. On and off are reversible and journaled; a size chosen by a file from elsewhere is not something Palisade can judge.
- The window icon is an icon file, not the outline handed to WPF as a picture. Given a picture, WPF makes the icon by drawing it off screen with RenderTargetBitmap; on the test VM, while its Remote Desktop session was disconnected, a window given the outline that way got icons of 16 and 32 pixels with no pixel set. The frames of an icon file are used as they are; the same window got icons with 80 and 372 pixels set.
- The logo is one closed outline, so it fills the same under either fill rule, in WPF and in SVG. The rasterizer and PNG writer of `tools/logo_src.py` are plain Python with zlib, so the build stays reproducible and needs no image library.

### Findings

- R-130 (fixed, found by the live test of the new action). Restoring a log switched from its row was blocked: "EventLog targets must match a catalog setting". The journal check allowed only the logs a check names. An existing, non-classic log may now be switched on or off from a journal or change file (`Test-PlTargetAllowed`), with the target rebuilt from its three fields. In the same test the review filed the DNS client log under `LOG-CHANNELS` instead of `LOG-DNSCLIENT`; fixed.
- R-131 (fixed). A snapshot read `HKLM\SOFTWARE\Policies` and `HKLM\SOFTWARE\WOW6432Node\Policies`, and the same for `CurrentVersion\Policies`. Both keys are shared between the 64-bit and 32-bit views ("one physical copy of the key is mapped into each logical view", Registry Keys Affected by WOW64, Microsoft Learn); on the test PC a value written under one path showed under the other. Every policy value was recorded twice, and a changed one showed as two rows, one without a check. The WOW6432Node paths are no longer read, and the 85 entries a 1.10 reference holds under them are set aside when comparing.
- R-132 (fixed, found when starting the window for the logo, and the most serious of this release). Started with `Start-Process powershell.exe` from PowerShell 7, Windows PowerShell inherits PowerShell 7's module path; its `Microsoft.PowerShell.Security` is then loaded from PowerShell 7's folder and fails, so `Get-Acl` and `Set-Acl` do not exist. `Test-PlTrustedOwner` answered false for any error, and `Initialize-PlDataDir` took that for a data folder with an untrusted owner: it renamed `C:\ProgramData\Palisade` to `Palisade.untrusted-20261210-215000`, journal and quarantine included, then failed to protect the new folder, and the window never opened. Started by typing `powershell.exe` in PowerShell 7 the path is cleaned by PowerShell 7 itself, which is why every earlier run worked. Two fixes: in Windows PowerShell, `Get-PlDesktopModulePath` drops PowerShell 7's module folders before anything loads, and the log says so; and the data folder or journal is moved aside only for an owner that was read and is not trusted (`Test-PlOwnerToMoveAside`): an owner that cannot be read stops Palisade with that message and moves nothing. On the test PC the moved folder (owner Administrators, its ACL intact) was renamed back after checking that the new folder was empty.

### How it is checked

- On the PC above, under Windows PowerShell 5.1 and PowerShell 7.7.1: the nine Pester suites, 6,005 tests each, 6,004 passing and one skipped (a command-line test that runs only without elevation), none failing. The first full run found two tests of the comparison summary that still expected the startup areas first in the list of areas not compared; with EventLog before them they were brought up to date, and their two suites run again under both.
- New Pester tests: the event log collector on a mocked table of seven kinds of log, the allowlist for change files, the arguments to wevtutil and the refusal of a classic log, the snapshot area against an older reference, the WOW6432Node mirror both ways, the module path cleanup, the data folder moved only for an owner read and not trusted, and a live test that gives Windows PowerShell the module path of PowerShell 7: plain `Get-Acl` fails there and `Get-PlOwnerSid` reads the owner. The window test builds every window in every theme and finds the icon from the icon file and the outline in each logo shape; another test finds the same outline in the script, `gen/logo.json` and `docs/screens/logo.svg`, and in each icon frame as much ink, in the brand colour, as the outline covers of its box.
- `tools/build.py` on Windows: exit 0, every check 0 findings. Item harness 61,608 rows, combination harness 569 checks, 88,196 combinations and 64,860 round trips, 0 problems each.
- Live, each change read back with wevtutil and restored from the journal: the DNS client log on; Shell-Core/Operational off (`LOG-CHANNELS` failed with that one log, and passed after the restore); the analytic WLAN-AutoConfig/Diagnostic log on. The three toggles on and off. A snapshot holds 1,167 EventLog entries; switching one log gave one changed row, and its restore none. Against the 1.10 reference the EventLog area was left out with its note, and the WOW6432Node entries set aside, with the same rows as before the change.
- The window started with `Start-Process powershell.exe` from PowerShell 7, as when R-132 was found: it opened, the log names the module folders it left out, and the data folder stayed where it was.
- Compared with the 1.10 reference, two new rows were outbound Allow rules named Claude in the firewall, added by the Claude app on the VM while these tests ran, and two drivers were only in the reference (IndirectKmd and WUDFRd), the rows 1.10.1 also saw go while the session was disconnected.

### Residual risks for 1.11.0

- The README pictures are those of 1.10.1, and the logo has not been seen in the window on screen: while 1.11.0 was tested the Remote Desktop session was disconnected, and with no display Windows draws nothing that a picture or PrintWindow could take. The tests check that every window in every theme has the icon from the icon file and the outline in each logo shape, not how it looks.
- Which logs count as recording attack activity is a judgment, made from the ATT&CK data sources and Microsoft's pages on each log. A log missing from the list is listed and switchable, but not a finding when off.
- `Get-PlDesktopModulePath` drops any module folder below a directory named PowerShell. Palisade loads only modules that ship with Windows, so it needs none of them, but a module the person put in such a folder is not found by Palisade's process either.
- Switching a log on can record names, addresses or document titles, and an analytic or debug log can write many events and is cleared when switched on. The review says so for each.

## 1.10.1: the first run on Windows

Three messages. "can we run this application on this machine and then test all the features by running them, checking them, then unsetting them?", then "lets make sure we fix push the fixes to the repo as we test", then "update the read me with new images and changes. no more warnings. make sure we have the about window as well".

The PC: a Windows 10 Pro 22H2 VM (build 19045.6456) in a workgroup, run elevated over Remote Desktop, with Windows PowerShell 5.1, PowerShell 7.7.1 from the Microsoft Store and Pester 5.9.2. The VM had a snapshot to fall back on. Every change that the journal can undo was made, checked and put back; the changes that end the Remote Desktop session (turning Remote Desktop off, `FW-PUBLICSHIELD`, `MSB-10537`, `MSB-10538`) and those the journal cannot undo (removing Quick Assist or a Store app) were reviewed, not applied.

### What changed

- The defects in the PowerShell below (R-116 to R-128), each seen on Windows and checked there after its fix.
- Twelve defects in the tests and their models, and a build that wrote different bytes on Windows (CRLF from `write_text`). The README pins the parser versions that reproduce `dist/` byte for byte.
- Features are read and changed with `dism.exe` where the DISM cmdlets do not work.
- A startup rule can name the exact stock data of one subkey (the `stock` field of `tools/rules_src.py`).
- The README shows the window as it is: real captures of this build on that PC, the About window among them, instead of the illustrations drawn for 1.3.

### Findings

- R-116 (fixed). `ACCT-LOCKOUT` at Default ended with LockoutDuration NotEffective. Windows refuses a lockout duration shorter than the reset window, and the two were written in catalog order. A lower duration is now written after the reset window and a higher one before it.
- R-117 (fixed). Over Remote Desktop, `FW-PUBLICSHIELD`, and `MSB-10537` in the baseline, started ticked, although a firewall profile that ignores its allow rules drops the session and blocks reconnecting. The guard also covers the policy `DoNotAllowExceptions` 1. They now start unticked with a LOCKOUT RISK note, like the Remote Desktop switch.
- R-118 (fixed). `RA-SSHD` at Default planned sshd -> Manual on a PC without OpenSSH Server, and the apply failed (sc.exe 1060). A service that is not installed is left alone in every mode.
- R-119 (fixed). "Remove WMI subscription" always failed with "Not found": CIM cannot delete a `__FilterToConsumerBinding`. The binding is now found and deleted through System.Management; the filter and the consumer still go through CIM.
- R-120 (fixed). Restoring a Default, Off, restore or replay change said "Whatever the change protected against applies again", the opposite of what happens. Such an entry now says that it undoes the change.
- R-121 (fixed). Profile validation accepted `["T"]` for a text field, `[null]` entries and nested lists (12 of the 300 fuzzed profiles), because the pipeline unrolled them; `Get-PlJsonField` reads a field as parsed. `-SaveProfile` with one check in two spellings wrote a file it then refused.
- R-122 (fixed). Five small ones: `-WhatIf` kept the System.Array type data on 5.1; every PowerShell 7 report warned about an obsolete parameter; each security-policy write left a secedit .jfm file; `AV-RTP` showed "Current: True" for protection off; `LOG-PS7SBL` read N/A with the Store build of PowerShell 7.
- R-123 (fixed). Six baseline rights that no one should hold (`MSB-10301`, -10303, -10307, -10309, -10313, -10317) failed on every PC with "Missing: ": the empty expected list arrived as one empty name.
- R-124 (fixed). Restoring `NET-NETBT` on an interface from 2 to 0 got no LOWERS PROTECTION note: its targets are made per interface at run time, outside the index the note used.
- R-125 (fixed). A snapshot with an empty `entries` list was refused; a restore plan dropped a redacted journal entry instead of showing it as not applicable (R-37); `Get-Help ConvertTo-PlRegData` was empty, because a help line starting with ".NET" voids the block.
- R-126 (fixed). On a stock Windows 10, `PERS-ASEP` failed on four values Windows itself ships: Themes Setup `/UserInstall`, Windows Desktop Update `U`, MSiSCSI `customScript.cmd` and WEPHOSTSVC `not used`. Each is now accepted under its own subkey only; the same text anywhere else is still flagged.
- R-127 (fixed). Under PowerShell 7.7.1 from the Microsoft Store every DISM cmdlet failed with "Class not registered" after about 133 s. Elevated, the feature checks then read "not present" and passed without reading anything (`EXEC-PSV2`, `NET-LEGACYFEAT`, `NET-LPRFEAT`, `NET-SMB1FEAT`), and a scan waited about 24 minutes. Packaged PowerShell reads and changes features with `dism.exe`, and elsewhere a cmdlet that fails elevated switches the process to it.
- R-128 (my own, found by the final comparison, fixed). The clearer Defender wording of R-122 also changed what a reference snapshot records, so a snapshot saved by 1.10.0 showed six unchanged Defender settings as changed. A snapshot records the 1.10.0 text again (`-Plain`); the window and reports keep the new wording.
- R-129 (fixed). The item-harness counts in the README (18,086 and 14,512) were stale in 1.10.0 already; the harness gives 18,482 and 14,908.

### How it is checked

- On the PC above, under Windows PowerShell 5.1 and PowerShell 7.7.1: the nine Pester suites, 5,971 tests each, 5,970 passing, one skipped (a command-line test that runs only without elevation), none failing. Before R-127 they could not finish under 7.7.1.
- `tools/build.py` on Windows: exit 0, every check 0 findings, `dist/` rebuilt from these sources and `gen/` unchanged.
- A settings scan takes 12 s under 7.7.1 and 13 s under 5.1, with the same status for every check.
- Compared with a snapshot saved after the toggle and profile tests, the PC shows no changed setting. The only rows, two Remote Desktop display drivers, came from the session being disconnected, and they went away when it reconnected.
- `tests/asep_harness.py`: 237 cases, 22 of 22 wrong rules caught (five cases and two wrong variants new).

### Feature by feature

Each feature was run on the PC above, checked against what Windows itself reported, and put back. "Fixed" means it failed first, was fixed in this version, and passed when run again.

| Feature | How it ran | Result |
|---|---|---|
| Scan, settings and inventory | `-NoGui`, with and without `-SkipInventory`, under both editions; the window's scan | Same status for every check under both editions; 12 s and 13 s for settings |
| Reports | `-Format` Html, Csv and Json; change reports after every batch | Written and read |
| Lists | `-ListChecks`, `-ListToggles`, `-ListProfiles`, `-ListInventory`, `-Journal`, `-About` | As documented |
| Quick toggles (34) | Each switched, read again, restored from the journal and read again | 17 changed and came back exactly; 13 had nothing to change here in either direction (already hardened, Windows default equals hardened, or not for this build); RA-SSHD failed, fixed (R-118); turning Remote Desktop off, `FW-PUBLICSHIELD` and removing Quick Assist not applied |
| One check in each mode | `-Check` with `-Mode` Recommended, Default and Off, including the 147 Strict checks but Remote Desktop at Windows default | First run: one item not effective and one failed, fixed (R-116, R-118). Run again on 1.10.1: 117 changes Applied, none not effective or failed, all 117 restored, and every check read as before (Security Center's antivirus summary after a delay of its own) |
| Profiles (9) | Every profile previewed; Essential (3 changes), High security (4), Microsoft baseline (262) and the six Lockdown switches (7) applied and restored | Applied and restored, every check read as before; `FW-PUBLICSHIELD`, `MSB-10537` and `MSB-10538` not applied |
| Saved profile | `-SaveProfile` with `-ProfileName` and `-ProfileDescription`, listed, applied, restored | Works; one spelling bug fixed (R-121) |
| `-Include`, `-Exclude`, `-WhatIf`, `-RestorePoint` | With profile previews and real changes | `-WhatIf` wrote nothing (type data bug fixed, R-122); the restore point was created |
| Restore and replay | Every change above restored by batch; a batch replayed and its replay restored; a change file exported and replayed | Each came back to the value recorded before |
| Change files from elsewhere | An exported batch replayed as it was, then with one entry altered, without and with `-AllowUntrusted` (previews) | As it was: planned. Altered: blocked; with `-AllowUntrusted`: offered unticked with OVERRIDE and LOWERS PROTECTION |
| Inventory actions (10 kinds) | On items made for the test: disable a firewall rule, remove two startup values, stop and disable a service, remove a WMI subscription, remove a Run value, quarantine a Startup file, disable a task, stop a share, end a process | All Applied; the WMI one failed first, fixed (R-119); the seven that the journal can undo were restored |
| Optional features | Read under both editions; Telnet Client turned off under PowerShell 7 (dism.exe), restored on through the journal, turned off under 5.1 (DISM cmdlets) | Applied each time; feature reads fixed for PowerShell 7 from the Store (R-127) |
| Snapshot and compare | `-Snapshot`, `-CompareTo`, the window's comparison | After every test, no setting differed from the snapshot; a 1.10.0 snapshot compared falsely, fixed (R-128) |
| Without administrator rights | `-About`, a scan and an `-Apply` under a token without them (`runas /trustlevel:0x20000`) | `-About` and the scan ran (36 checks NeedsAdmin, data in `%LOCALAPPDATA%\Palisade`); `-Apply` stopped with exit code 3 and the value it would have changed was as before |
| Getting and starting it | The file alone, downloaded with `Invoke-WebRequest`; a copy with the mark of a download, under 5.1 (policy Restricted, the Windows default) and PowerShell 7 (RemoteSigned), with and without `-ExecutionPolicy Bypass` and `Unblock-File` | The lone file runs and lists its nine profiles. Restricted refuses it until `-ExecutionPolicy Bypass`; RemoteSigned refuses the marked copy until `Unblock-File` or `-ExecutionPolicy Bypass`, as the README says |
| Window | Built with a real scan; every tab, the details window, two reviews and About drawn in Light and Graphite | Drawn as the Screenshots show; not clicked by anyone |
| Lockout guard | Reviews over Remote Desktop | Remote Desktop off, `FW-PUBLICSHIELD` and `MSB-10537` start unticked with LOCKOUT RISK (R-117) |

Combinations are not run by hand. The Python harnesses enumerate them, and the Pester suites replay their corpora against the real functions on Windows. Every one passed here: 4,194,304 command-line parameter combinations; 87,620 check and Windows-variant combinations with 64,284 harden, restore and replay round trips; 11,414 sequences of three operations; 61,224 check rows of the window; 237 startup-location cases.

Not run: the window without elevation, and `-NoElevate`, which only matters there; Explorer's **Run with PowerShell** (the README says what Windows runs for it, read from the registry); the changes that end the session or that the journal cannot undo, as above; any click in the window.

### Residual risks for 1.10.1

- One PC: Windows 11, Windows Server, a domain or Intune, another language and an application control policy are untried.
- Only one optional feature, Telnet Client, was switched on this PC; other features go through the same two commands.
- The window was drawn, not used by a person: whether every click reaches Palisade in every theme is still to be seen at the PC.
- The four stock values of R-126 are those of one Windows 10 build. Another build may store others.

## 1.10.0: every place that starts code, what a default Windows holds there, and six locks

Three messages. "lets research and review and make sure we did not miss any settings or ways to detect rogue/malicious file or persistence implants. we should know what a default and expected windows install looks like", then "we dont want a mitra threat detector, but we want to know if a startup or file launching application location in the registry for example has a rogue dll or file listed that normally should not. mainly profile drift from a default windows install", then "is it possible to lock registry locations being written to? what about locking areas in general? lets research and find commands and ways that let you lock a windows system down and add them". `docs/RESEARCH-1.10.md` has the research, the table of locations and the sources; this section has what changed, what was found on the way, and what is not proven.

### What changed

- 56 startup and load locations, 81 in all, organised by the autostart categories of Sysinternals Autoruns instead of by attack technique. Every category of that tool now has rows. Each row states one of three expectations: empty on a default Windows, one fixed value, or a set of entries that ship with Windows.
- The reader of those locations learned six things: a list is judged element by element; the content can be the name of a value or of a subkey; two levels of subkeys; a bare DLL name in a system list stands for the file in the system folder; a validly signed target in the user profile is not counted against where software installs per user; a Winsock catalog entry is decoded. Rows with many stock entries list only what is beyond them.
- The reference snapshot records two more areas: StartupKey, the raw content of every location (the 81 rows and 15 places that code of its own reads), and StartupItem, the command or file and signer behind every service, driver, scheduled task, WMI subscription and Startup folder file. `-CompareTo` against the snapshot of a clean installation shows the drift from a default Windows, entry by entry.
- A new category, Lockdown (opt-in), with six policy switches that close a whole way of starting code. 565 checks, 476 of them writable.
- A lint rule against writing a variable that PowerShell reserves (rule 20 of `tools/pslint.py`).

### Decided, with the reason

- The yardstick is the list of a tool whose job is exactly this, and that Microsoft documents [VERIFIED: https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns]. The ATT&CK ids stay on the rows as a reference field. The first pass of this round was an ATT&CK coverage table; it was dropped when the second message said what was wanted.
- Where a default is not documented by Microsoft, the rule accepts content signed as a Windows component instead of a list of names from memory. A wrong memory then gives a quiet row, not a finding on a clean PC. Where the default is one known value (the Safe Mode shell, the page file helper, the Remote Desktop session program), anything else is flagged, a Windows program included.
- The default of a location is measured by a snapshot of a clean installation, not asserted. The rules ship with what is known; the snapshot comparison covers what no rule can know.
- The locks are opt-in and outside every profile. A lock that is not set reads as Info, not as a failed check: not locking the Run keys is the normal state of a PC.
- The lock on registry keys by access list is not in this version. It is possible, per key, and stops programs running as the user, not as an administrator [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights]. It needs a new kind of journaled change that restores a security descriptor exactly, and that is not something to write and ship unrun in the same pass as 56 rows. Planned as 1.11.0, with adding the Startup folders to controlled folder access and audit entries on startup keys.

### Findings

- R-108 (found by reading while modelling a default PC, fixed). A Microsoft-signed program in the user's AppData scored 15 for where it lies, which is exactly the threshold of `PERS-RUNKEYS` and `PERS-TASKS`. A new user's OneDrive is installed that way, with a Run entry and an update task [INFERENCE: memory of a default installation], so a clean Windows 10 or 11 would have shown two Low findings since 1.0. Such a program is no longer flagged on its location alone; a second reason, or another publisher, keeps the flag.
- R-109 (found by writing the cases, fixed). A value that holds a list was judged by its first element. No row before 1.10.0 held a list of DLLs, so nothing was missed; the security provider list and the LSA extensions would have been, with the rogue DLL appended after the stock one.
- R-110 (found by reading, fixed). A COM class written in .NET names the runtime, mscoree.dll, as its server, a Windows component. Wherever a class id was judged (the .NET profiler class, the COM handler of a task) such a class read as part of Windows. The assembly named by CodeBase is now judged. A class served by the script runtime, scrobj.dll, is never accepted on the signature of that DLL.
- R-111 (found by the model, fixed before it shipped). The known DLL list of a default x64 Windows names files that such a PC does not have. Read as written, each would have been an "unknown file" at High on every PC. A bare name in a system list now stands for the file in the system folder, and a name without a file there is not flagged.
- R-112 (found by the existing tests, fixed). A reference saved before 1.10.0 has no startup areas. Compared as it was, every startup entry of the PC would have shown as "Only here". A snapshot now lists its areas, and an area the reference lacks is named under "NOT COMPARED". The assertion of `tests/Text.Tests.ps1` that an old reference names nothing as not compared was changed to expect exactly those two areas.
- R-113 (my own, found by reading before the first build). The new snapshot code assigned `$home`, which PowerShell reserves: the function would have stopped at its first line, and no parser or rule here minded. Renamed, and rule 20 of `tools/pslint.py` now refuses an assignment to, or a foreach over, a reserved variable (three hand-made defects caught, one clean twin passed).
- R-114 (psbugs B21, fixed before the build passed). A `.LastIndexOf('\')` without a comparison rule in the new reader.
- R-115 (source, corrected). I wrote that the ATT&CK page for T1547.008 names the two NTDS extension values. Enterprise ATT&CK 20.1 does not; the row rests on memory and says so. The same check found that the description of T1574.011 names the service failure command, the Performance key and the autodial DLL, which three rows now cite.

### How it is checked

- `tests/asep_harness.py`: the Python port of the reader and the rule over 232 hand-labelled cases, 132 of them new; every row has a case that flags it; 20 of 20 deliberately wrong rules caught (7 new). The first run of the new cases differed from their labels in one place (R-111's sibling: the service manager extension listed a Windows DLL).
- Two positives are Atomic Red Team definitions, T1547.001 tests 18 and 19, whose cleanup commands also state the default of their location.
- 44 of the 56 locations were found in public Sigma rules written from the Autoruns list; four defaults are the filters of such rules.
- The build: 491 functions, both builds with identical syntax trees, psbugs 0, the XAML, .NET, cmdlet and binding checks 0, the item harness over 565 checks, the command-line harness unchanged at 4,194,304 combinations.
- Pester, not run: 11 new blocks in `tests/Watched.Tests.ps1` (32 there, 351 in nine suites). Pure: the catalog entry decoder, the list splitter, the per-user program rule, the profile-neutral text, the snapshot skip rule. With the registry mocked: two levels of subkeys, a handler named by value or by key, and the raw snapshot entries of a small registry, stock content included. With the collectors mocked: one entry per task action, a per-user service name made neutral, a failing collector reported.

### Residual risks for 1.10.0

- None of it has run on Windows. The defaults of 49 of the 56 new locations are memory. The scan of a clean VM is their test: `PERS-ASEP` and `PERS-WINLOGON` should pass there.
- A row whose key name is wrong reads nothing and looks covered. 9 locations have neither a Sigma rule nor another source behind their key name (`docs/RESEARCH-1.10.md`, section 10).
- The snapshot now runs the service, driver and task collectors, which verify signatures: it takes about as long as a scan, where it took seconds. Not measured.
- StartupItem keys use the registry path of a service and the path of a task. A per-user service instance is recognised by a suffix of 4 to 8 hex digits; a service whose real name ends that way would lose the suffix in the key, and two such services would share one entry. [ASSUMPTION: none ships with Windows]
- Whether Windows 10 and 11 still honour the two Run-list policies is not confirmed. The policy text names older run lists. If Explorer ignores them, LOCK-RUNLIST and LOCK-RUNONCE read as hardened and lock nothing: test before relying on them (smoke test below).
- LOCK-SHELLEXT does not stop an extension that a program adds to the approved list of its own user.
- The six locks are plain registry policies. An administrator, or malware running as one, can remove them.
- R-108 accepts any Microsoft-signed program in AppData that has no other reason against it. A Microsoft-signed tool that runs other code without being on the script-host list, started from there with harmless-looking arguments, is no longer a Low finding.

## 1.9.0: a setting is switched from its list, and a command that takes you somewhere arrives

Two messages from the first use on a real PC, both about 1.7.0 or earlier. "when doing a double click on a setting, especially ones that can be on or off, when possible make that an option. having to open up a window and find the setting, ect... should be a last option if it cant be done from a button click." And: "start up locations not normally empty and you click to show the items it does nothing. can we maybe in cases like this show them in the origonal box or take you to the page/box that shows said items and they are shown highlighted? this same concept needs to be applied everywhere and tested to ensure when we do something it works". No PowerShell has run here, so the second report was not reproduced: its cause below is read from the code and tagged as such.

### What changed

- A Hardened tick box is the first column of the Security settings, Quick hardening and Top findings lists. Ticked means every setting of the check has a value that passes. A click on the box, a double-click on the row and Enter on the row all plan the one change that flips it.
- The review opens with that change selected, its note and side effects shown, and the keyboard on Apply. After a clean apply there is no summary box and no jump to the Changes tab: the row is read again in place, stays selected, and the status bar says what was written. That text stays after the re-check that follows.
- A box that cannot be clicked is greyed and says why in its tooltip: Palisade only reads the check, the session is not elevated, the check is shown for information, Windows passes it with its default, the hardened value is the Windows default, or the setting has no documented default.
- The details window is now for everything else. Alt+Enter, the Details button and the right-click menu open it for any row; a double-click or Enter opens it for a row that has no single obvious command. The bold first entry of the context menu is what a double-click does for that row.
- A double-click or Enter on a finding whose check flagged items goes straight to those items, without the window in between.
- "Show the flagged items" lands: the Running & persistence tab comes to the front listing the items the check flagged, they are selected, the keyboard is on the first, and the status bar gives the count. When the last scan flagged nothing the command is listed greyed with the reason, by status: nothing flagged, not readable without elevation, not evaluated, inventory not scanned.
- The same rule for every command that shows something elsewhere: a check shown from another list is selected with its filters cleared, a category from the Overview is listed with its first row selected and counted, and after a change of several rows the Changes tab shows the new batch selected.
- Buttons that could end without anything to see now say something (R-104).

### Decided, with the reason

- A double-click and Enter run the default command of a row, and the context menu shows that command first and in bold. That is the Windows convention, and it also asks that a double-click is never the only way to a command: the box, the menu entry and the key do the same [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/uxguide/cmd-menus, https://learn.microsoft.com/en-us/windows/win32/uxguide/inter-mouse, https://learn.microsoft.com/en-gb/windows/win32/uxguide/ctrl-list-views]. For a setting with a switch the default command is the flip, and for a finding with flagged items it is the command that shows them (it changes nothing, so it also runs while a task is running); for every other row it stays the details window. Opening a Windows page or console stays a deliberate choice in the details window: a double-click should not start another program.
- The review stays. One click, then Enter, is the whole path for a tick, and the dialog is where a lockout guard, a value someone configured and the side effects are read. A change that lowers protection keeps its second confirmation, so unticking is three steps. [ASSUMPTION: this is acceptable; the message asks for fewer windows to search through, not for changes without a look.]
- "Can be unticked" means: one command exists after which the check no longer passes. Palisade now works that out when it reads a check. For every setting it records the status the setting would have at its Windows default and at its off value (`DefStatus`, `OffStatus`), judged by the same function that judges the current value, on the state a write is expected to leave (`Get-PlExpectedState`: a service keeps whatever the wanted state does not name, since `sc.exe config` changes the start type and nothing else; every other kind reads back as asked). The switch offers the off value or the default only when a setting that would be written ends not passing. No policy is read for this: where Group Policy holds the value, the read-back after Apply reports it as before.
- Ticked means set, not effective. A check whose settings all pass but whose status is Warn or Fail from what is running (memory integrity before the restart, for example) shows as ticked, can be unticked, and its tooltip starts with why the status differs. The Status column keeps saying whether it is in effect. A box that jumped back to unticked right after a successful Apply would read as a failed change.
- Tick is offered for a change the journal cannot undo too (removing an app package), because the review says so and Quick hardening offered it before. Untick is only offered for a change the journal can undo.
- Two ways to switch off (default and off value both ending not passing) would get no box and a tooltip that says so. No check has that today: the four with an off value pass with the Windows default.
- No box in a session that is not elevated. The commands of the details window still open a preview there; a switch that cannot switch would be the "click that does nothing" this version is about.
- A question asked with a warning has No as the button Enter presses: applying changes that lower protection or could lock the operator out, applying entries that failed the integrity check, closing while a task runs, and building the plan of a profile that carries a caution. With the keyboard on Apply, Enter on a row and Enter in the review is the whole path, so a third Enter must not answer Yes. The safest answer as the default of a question is the Windows guidance, and the message box takes it as a parameter [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/uxguide/win-dialog-box, https://learn.microsoft.com/en-us/dotnet/api/system.windows.messagebox.show]. `tools/pslint.py` holds it for every such question.
- Quick hardening uses the same switch as Security settings. Its own rule ("off value if there is one, else the default") offered an untick that could not untick (R-101). The command line keeps that rule for `-ToggleOff`, where writing the default is a real change even if the check still passes; the README says that the two differ.
- A change started from one row is reported in place only when nothing went wrong. Anything failed, not effective, left out or not journaled gets the summary box and the Changes tab, with the batch selected.
- The box does not move on a click. It is bound one way to the row, and the handler binds it to the row again, because a click leaves a value on the box that is not the row's, and the handler of 1.0 to 1.8.0 then assigned the old value to the box. WPF has a method for changing what a control shows while its data bindings "continue to work" [VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.windows.dependencyobject.setcurrentvalue]; an assignment is not that method. [INFERENCE: the assigned value stood in place of the binding for that box until the list was rebuilt; no wrong tick was reported, and binding the box again is right either way.] Moving the box at once and moving it back on Cancel would need a place to remember which box is pending; the re-check does it without.
- The reason on a greyed box needs `ToolTipService.ShowOnDisabled`, which WPF leaves off by default [VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.windows.controls.tooltipservice.showondisabled]. `tools/pslint.py` holds it.
- "Show the flagged items" finds the items first, by the check id each flagged item carries, and only then touches filters and tabs. With none it leaves the window alone and says so.
- Selecting is one function (`Select-PlGridRows`): select, lay the tab out, scroll to the first row, put the current cell there, focus the list, return the count. Every "show" command reports that count or says there was nothing.
- A command id that the window has no code for is an error (`Invoke-PlItemCommand` ends with a throw), and the build holds every id a row can offer against the branches of that function.

### Findings

- R-100 (reported; cause read from the code, not reproduced). "Show the flagged items" for PERS-ASEP "does nothing". With items flagged, the path reads correctly: the details window hands the command over, the filters are reset, the search box gets the check id, the list is refreshed and the tab comes to the front; every collector attaches its findings before the item is finalized, and the same list feeds the check and the window. What the code did wrong is offer the command whatever the scan found: with status Pass it led to an empty list without a word, and with nothing selected even a full list gave no sign of what had been asked for. [INFERENCE: the report is the Pass case. If the check said Fail or Warn when it happened, there is a defect this reading did not find, and the new test "lands where a command takes the user" in `tests/Items.Tests.ps1` is the first thing that will show it on Windows.] Fixed for both cases.
- R-101 (found by the model, fixed). Nine Quick hardening switches, ten on the releases where Windows requires SMB signing by default, could be unticked to no effect. Three wrote the Windows default and stayed ticked, because Windows passes the check with it: WinRM off, WDigest cleartext caching off, Remote UAC filtering for local accounts. Six opened "Nothing to change", because the hardened value is the default: Defender real-time protection on, Firewall on (all profiles), SMBv1 off, Remote Registry off, Guest account off, UAC on; SMB signing required did the same on 4 of the 12 modelled Windows variants. Two more were greyed without a word, having no default to go back to: Quick Assist removed and PowerShell 2.0 off. Each box is greyed now and says which of these it is.
- R-102 (tests, fixed). The Pester test for toggles asked for "not Pass" after switching off and could never pass for the three above. It has never run here, which is why nobody saw it. `tests/combo_harness.py` (I5) only asked that an off state exists, not where it ends. The test is rewritten on the switch, a new one runs the real engine through tick, untick and tick for every check with settings, and rule J12 of `tests/item_harness.py` holds the same in the model.
- R-103 (harness, fixed). 30 checks had no modelled state in the item harness and were skipped without a line of output: the kinds without a documented Windows default (7 optional features, 7 services, 9 audit policy, 3 log sizes, 4 security policy values). None of its rules judged them. They start from a state that does not pass now, as the Pester suite does: 60,432 rows instead of 56,544, 0 problems.
- R-104 (found by reading every button, fixed). Ends without anything to see: Open file location for an item that is not a file, or with nothing selected; Copy details with nothing selected; Open log before a log exists; Restart as administrator when Windows did not start the copy; Scan and a profile preview while a task runs; Apply in the review with nothing ticked (the dialog closed and that was all); a category the Category box does not hold; a row command that is not available now. Without a confirmation although they worked: both reloads, opening a change file, exporting changes, and the three Copy buttons. Each now gives a message or a status line.
- R-105 (fixed). After a re-check the row lost its selection, because the new result replaces the old one in the list. The row a person had just changed went blank in the detail pane. Replaced rows are selected again, and the keyboard stays on the row.
- R-107 (fixed, found while putting the keyboard on Apply). The four Yes/No questions asked with a warning had Yes as their default button, since 1.0: Enter confirmed a change that lowers protection, and Enter closed the window while changes were being applied. No is the default now.
- R-106 (changed on purpose). A double-click on a setting with a switch plans the change instead of opening the details window. The background job `PlanToggle` is gone; Quick hardening plans through the same job as every check. The JSON report has two more fields per setting, `DefStatus` and `OffStatus`.

### How it is checked

- `tests/item_harness.py`: rule J12 (the switch) and J13 (the route to the items), 13 rules in all. J12 carries the command of every box out with the ported planner on a model of Windows and asks that the box is on the other side afterwards; it also asks the reverse, that a box exists wherever exactly one command would do that, that an elevated failing check that can be hardened always has one, that no box exists without elevation, and that each "no off position" sentence is true of the row it is on. 60,432 rows, 0 problems. Six wrong variants were added and are caught, among them the rule Quick hardening had and the first rule written for this version, which missed three checks. 14 of 14.
- `tests/item_corpus.json` carries the switch of 271 check rows, one or more for every sentence a box can say; `tests/Items.Tests.ps1` compares the real function with it, text for text.
- `tools/pslint.py`: every command id has a branch in the function that runs commands, and that function ends with a throw; the three lists of settings are the three whose box clicks are handled; the box binds position, availability and reason, and shows its tooltip when disabled; a double-click and Enter run the default action and Alt+Enter the details window; the double-click and the bold entry of the context menu take their command from one function; every question asked with a warning names No as its default. 16 defects made on purpose in the built script, 16 caught.
- `tools/bindcheck.py` follows a cell template that sits in the window's resources and is named by a column (one new seed). 109 binding paths, 0 findings.
- `tools/xamlcheck.py`, `tools/netcheck.py`, `tools/cmdletcheck.py`, `tools/psbugs.py`: 0 findings over the new code.
- Pester, not run: 13 new blocks, 340 in nine suites. Pure, any system: the switch against the corpus, where a default or an off value leaves a check, and the expected state of a service. With the real engine on an in-memory provider (`tests/Combinations.Tests.ps1`): tick, untick, tick for every check with settings, no switch without elevation, the toggles. In WPF on Windows (`tests/Items.Tests.ps1`): every result gets its switch as it arrives and the three lists show it; a click, a double-click and a running task; the flagged items of a finding listed, selected and counted, from the command and from a double-click on the finding, and the case with nothing to show; every command of every corpus row leaves something to see and starts exactly one task where it should; a change from one row reported in place, the selection kept across the re-check, the note outliving it, and the summary box with the batch selected otherwise; the review with one change, and Apply with nothing ticked; every button of the main window with nothing selected.

### Residual risks for 1.9.0

- None of it has run. The tests in WPF build the window without showing it, so they see selection, tabs, text and bindings as defined, not where the keyboard focus really is, not whether a click on the box reaches the handler in each theme, and not what the review looks like with the focus on Apply.
- Whether the first click on a box in a row that is not selected both selects the row and reaches the box is how Quick hardening has worked since 1.0, by the same kind of cell; it has not been watched there either. [ASSUMPTION]
- The expected state after a write is exact for the kinds Palisade models and blind to policy. A setting held by Group Policy or MDM gets a box that the read-back will not move; the status bar and the row say what was read.
- 27 checks without a documented default can be ticked and not unticked from the box (the tooltip points to the Changes tab). Restoring the journaled value from the box would close that, and is not built.
- The numbers about which boxes can be clicked come from the model of 12 Windows variants, not from a PC.

## 1.8.0: Light and Graphite themes that follow Windows, and motion in three places

The request: "looks good. lets build light and graphite and go off light or dark mode on windows", after the mockup of 1.7.0. Built: the corrected Light theme, the Graphite theme, the choice between them from the Windows app mode, the base both rest on (every colour has a name, a Windows contrast theme is followed), and the three short movements of the "Subtle" setting. No PowerShell has run and no window has been drawn: this version changes how every control is drawn, so the first start on a VM is a look at screenshots, not a formality (Residual risks, Smoke test).

### What changed

- Two themes. Light is the look of 1.7.0 with its contrast misses corrected (dark text on the orange Scan button, darker tab icons and N/A rows, a visible focus ring). Graphite is dark: dark surfaces, light text, lighter status colours. Both are drawn with templates of Palisade's own for every control the windows use: button, check box, combo box, tabs, list header and cells, scroll bar, scroll viewer, progress bar, group box, text box, tooltip, context menu, splitter.
- The theme follows Windows. At start Palisade reads the app mode of the signed-in user (Settings, Personalization, Colors): dark gives Graphite, light or not set gives Light. A Windows contrast theme wins over both: then the Windows controls are used with the system colours.
- `-Theme Auto, Light, Graphite or Classic` on the command line. Classic is the look of 1.7.0 with the Windows controls, kept as a way back. A Theme box at the right end of the status bar switches between Follow Windows, Light and Graphite at once, for the session; it is hidden in Classic and under a contrast theme, where the Windows controls are in use.
- Graphite has a title bar of its own, because the title bar Windows draws for a desktop program stays light [VERIFIED: https://learn.microsoft.com/en-us/windows/apps/desktop/modernize/ui/apply-windows-themes]. It is WPF's own `WindowChrome` [VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.windows.shell.windowchrome]: the window keeps its frame, so resizing, snapping, the system menu and a double-click on the bar work as before. No call into a Windows library and nothing compiled at run time.
- Motion in three places, each under 0.2 s: a tab that comes to the front fades in and rises 6 pixels, the progress bar glides to a higher value, a dialog fades in. None of it where Windows has animations switched off, in a Remote Desktop session, or when the graphics card does not do the drawing.
- The About text and `-About` name the theme in use.
- `tools/themecheck.py` (new) and four more rules in `tools/xamlcheck.py` (How it is checked).

### Decided, with the reason

- The colours are a table (`$script:PlThemeTable`, 38 names, in `src/05_data.ps1`): one row per name with its colour in Classic, Light and Graphite and the Windows system colour that stands in under a contrast theme. The windows say `{DynamicResource Pl.<name>}` and nothing else; no window definition holds a colour any more. A brush per name goes into the resources of each window, where replacing it changes the window at once. The table is data, so the build can measure it.
- Contrast is a build gate, not a review step. 54 pairs of names that carry text or meaning are measured by the WCAG 2.2 formula, without rounding, against 4.5 to 1 for text and 3 to 1 for large text, icons and the outline of a control [VERIFIED: https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html, https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html]. Light and Graphite must meet every pair or the build fails. Classic is measured and reported, not enforced: it is the old look on purpose.
- The Windows app mode is read from `AppsUseLightTheme`, with `SystemUsesLightTheme` as the fallback, under `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`. Microsoft's own WPF reads the same two values for its Fluent theme, and lets a contrast theme win [VERIFIED: dotnet/wpf, commit bddc4298, `src/Microsoft.DotNet.Wpf/src/PresentationFramework/System/Windows/ThemeManager.cs`, lines 454 to 474]. One difference, on purpose: where neither value exists, that code takes dark and Palisade takes Light, the look it had before. The value is read from the hive of the signed-in user also when Palisade runs elevated as another account, because that is whose desktop the window sits on.
- Read at start, not watched. Changing the Windows mode while Palisade is open does not restyle it; choosing "Follow Windows" in the Theme box reads Windows again. Watching would mean a handler on a static .NET event that lives as long as the process, in a script whose window can be rebuilt.
- A contrast theme gets the Windows controls, not Palisade's templates with other colours. Those controls are what Microsoft maintains for contrast themes; a template of Palisade's would have to be proven in every one of them, and nothing here can show one. The named colours then resolve to system colours, so the backgrounds Palisade sets itself follow as well. That closes the risk recorded for 1.7.0 (light text on a light background) [INFERENCE: not seen under a contrast theme, before or after].
- A window is assembled as text before WPF reads it. Each definition carries three markers; `New-PlWindow` puts the base styles of the theme at the first and, with the own templates, the title bar frame around the content at the other two. One document and one name scope result, and `tools/xamlcheck.py` assembles and checks exactly the same two texts per window that Palisade can build.
- The title bar is Palisade's own only in Graphite. In Light the bar of Windows fits and is left alone, so the larger risk (below) is taken only where it buys something. When Windows refuses the chrome, the bar of Windows stays and the reason goes to the log; the window works either way.
- The caption height given to Windows is 26, not 32: Windows takes the top of the window down to the resize border plus that height as the caption [VERIFIED: dotnet/wpf, same commit, `Shell/WindowChromeWorker.cs`, `_HitTestNca`], the border is 6 and the bar is 32. A maximized window reaches past the screen on every side and with the chrome all of it is content [VERIFIED: same file, `_HandleNCCalcSize` leaves the client area equal to the window when no frame edge is kept], so the content is moved in by the resize border plus 4 [INFERENCE: the padded border of Windows 10 and 11; SystemParameters has no name for it. To be tuned on the VM].
- The frame keeps one pixel of glass at the bottom, covered by the content, so that Windows still draws the shadow around the window. Microsoft's page describes only a glass frame of 0 on every side, which hides the caption buttons of Windows, and says that with a glass frame those buttons are visible and can be used [VERIFIED: the WindowChrome page above]. Palisade switches their use off (`UseAeroCaptionButtons`) and covers the frame; the WPF source names exactly this use, a frame that is not empty, covered by content, for the sake of the shadow [VERIFIED: same file, the comment above the `IsHitTestVisibleInChrome` test]. That one pixel at the bottom is enough, and that nothing of Windows shows through, is INFERENCE. If a line or a button of Windows shows on the VM, the fallback is the documented 0, at the price of the shadow.
- The theme choice lasts for the session. Palisade keeps no settings file, and its data folder is writable by administrators only, so a remembered choice would work elevated and silently not otherwise. `-Theme` in a shortcut does the same job.
- `-Theme` reaches a restarted Palisade (64-bit, STA, elevated) as one of three fixed words chosen by comparison, never as the text that was passed in, and the function that starts the elevated process refuses any argument that is not a plain word. The command line of an elevated process is not a place for text from outside.
- The focus ring has two colours, one inside the other. A ring of one colour disappears on the dark header in Light; with two, one of them stands out on every background the window has, and the gate measures the better of the two.
- A splitter is a short grip instead of a bar across the window. The bar of 1.7.0 measured 1.45 to 1 against the page; a bar dark enough to count as visible would have cut every tab in two.
- The tick boxes of list columns get a style by name. WPF gives those boxes a style of their own, so the one for check boxes in general never reaches them [VERIFIED: dotnet/wpf, same commit, `Controls/DataGridCheckBoxColumn.cs`, `DefaultElementStyle`]; with the Windows controls the named style repeats what that default sets.
- The tab entrance takes the page from the event (`AddedItems`), not from `SelectedContent`. Which of the two is up to date when the event arrives depends on a compatibility switch [VERIFIED: dotnet/wpf, same commit, `Controls/TabControl.cs`, `OnSelectionChanged`].
- Motion is started from code and lets go of the value when it ends, so no property stays animated and the value read back is the value set. Left out: easing of the row selection (rows are recycled while scrolling, and frozen brushes cannot be animated), and a mark on the row that was changed (after an apply the window shows the Changes tab, which lists it).
- Not themed, because Windows draws them: message boxes, the file dialogs, the elevation prompt. The HTML reports keep their own colours.

### Findings

- R-95 (fixed in Light and Graphite). The pairs below their WCAG target in the look of 1.7.0 are eight, not the four recorded then; the list of pairs is longer now and figures are cut, not rounded: the white Scan label on the orange (3.09), the orange tab icons on the window grey (2.81), N/A rows (3.45 and 3.30), white on the selection blue of Windows (4.49), Warn on an untrusted row (4.45), an unticked change on an untrusted row (3.14), and the splitter (1.45). Classic keeps them and says so in the build output.
- R-96 (fixed before it shipped, found by the new gate). The palette shown in the 1.7.0 mockup had two misses the mockup did not measure: the scroll thumb (1.96 in Light, 2.26 in Graphite) and the splitter (1.39 and 1.51). Both colours are darker (Light) and lighter (Graphite) now, and both pairs are in the gate.
- R-97 (tools, fixed). Mutating the new templates showed what the checks did not hold: a resource key that is itself a static member (`MenuItem.SeparatorStyleKey`, without which menu separators keep the Windows look); a value of an enum that belongs to .NET and not to WPF (`SortDirection`); the path of a binding to the templated control, an ancestor or a named element (a combo box whose popup binding is misspelt never opens, and WPF says nothing); the `ContentSource` of a presenter (a tab without its label); the names the title bar code looks up with `FindName` (a misspelt one switches the title bar off without a word); an icon written with three hex digits instead of four; and the name of a font (a misspelt icon font shows boxes). All are checked now, the first four by `tools/xamlcheck.py` (rule X13 is new), the last three by `tools/pslint.py`.
- R-98 (harness, fixed). The two wrong variants written for `-Theme` survived at first: the runs for wrong variants pass only a few extra parameters and `-Theme` was not among them. A check that cannot fail is not a check; it is among them now and both are caught.
- R-99 (changed on purpose). Two things differ in Classic from 1.7.0: the three dialogs have the window grey of the main window as background instead of white, and the empty part of the review list is white instead of light grey. Both come from giving every window the same named background.

### How it is checked

- `tools/themecheck.py`, rules T1 to T4, 12 seeds: the table is well formed, every system colour exists in WPF, the contrast gate (54 pairs, 151 measurements, 0 misses in Light and Graphite), and every name the script uses is in the table and the reverse.
- `tools/xamlcheck.py`, rules X1 to X13, 46 seeds. Every window is checked twice, as assembled with the own templates and with the stock styles: 8 documents, 2,890 elements, 6,180 attributes, 3,490 literal values, 1,280 markup extensions, 998 setters and triggers, 0 findings. New: X10 (a colour name is in the table), X11 (a control template has the named parts its control looks for, of the type it expects, and no other `PART_` name; the part names are read from the same reference source as the rest of the API table, 61 parts of 26 controls), X12 (the three markers, once each), X13 (a binding whose source the XAML names, and the `ContentSource` of a presenter in a template, name a property of that source; WPF reports neither), and path data is checked as path data. One-off: every word of the own templates and of the title bar frame with its last character dropped, 1,493 mutants. `tools/xamlcheck.py` catches 1,471. Of the other 22, the names the code looks up, the icon code points and the font names are held by `tools/pslint.py`; what is left is the text of three tooltips, an automation id and one name nothing refers to.
- `tools/netcheck.py`, `tools/cmdletcheck.py`, `tools/psbugs.py`, `tools/bindcheck.py` and `tools/pslint.py` over the new code: 0 findings. `tools/pslint.py` now also holds every element the code looks up by name (`FindName`) to the window definitions and the title bar frame, and every icon glyph written anywhere, including the four of the title bar, to the list of code points that exist in both Windows icon fonts [VERIFIED: https://learn.microsoft.com/en-us/windows/apps/design/style/segoe-fluent-icons-font, https://learn.microsoft.com/en-us/windows/apps/design/style/segoe-ui-symbol-font].
- `tests/cli_harness.py`: `-Theme` is a parameter of the window only. 4,194,304 parameter sets, 0 problems; the invariant that `-NoElevate` and `-Theme` are used by the window and reported as ignored by every other mode is new, and 33 of 33 wrong variants are caught.
- Pester, not run. `tests/Palisade.Tests.ps1`, 13 new blocks that run on any system: the choice of theme over 120 combinations of request, contrast theme and app mode; the table; contrast of 14 pairs worked out again in PowerShell; the app mode read through a replaced registry; the restart arguments; `-Theme` in the run mode; the four windows assembled both ways as well-formed XML; no fixed colour left in a window definition; the About line. Four blocks on Windows build every window in each of the four themes in WPF, switch an open window from Light to Graphite and back, drive the Theme box, and set the progress bar. 327 test blocks in nine suites.
- Read against Microsoft's source, once: the part names and bindings of the default templates of the controls that have parts (to write templates that the controls can use, not copied), and the four files cited above.

### Residual risks for 1.8.0

- Nothing has been drawn. A template can be valid in every name and still look wrong: a clipped label, a tick off centre, a list header a pixel off its column. The checks hold names, types, parts and contrast; they do not hold layout.
- The WPF table is the 3.0 port, not the WPF of .NET Framework 4.8 that Windows PowerShell 5.1 uses. A part name or property that differs between the two would pass the build and fail on the VM.
- The title bar of Graphite is the part most likely to need a second round: the inset when maximized (a guess of 8 units), the shadow, the edge, and switching it on and off while the window is open. On Windows 11 the snap layout menu that appears over the maximize button of Windows does not appear over Palisade's.
- Popups. Tooltips and context menus are drawn outside the window's own tree. They find the named colours because a popup without a parent takes the element it belongs to as its parent for resources [VERIFIED: dotnet/wpf, same commit, `MS/Internal/FrameworkObject.cs`, `FrameworkParent`, and `Controls/Primitives/Popup.cs`, `GetUIParentCore` and the comment in `CreateRootPopup`]; the list of a combo box and the focus ring are inside the tree. Read, not seen: a tooltip or menu that came up in the Windows colours on the VM would be this.
- A contrast theme: the Windows controls with system colours, read once at start. Not seen.
- A long context menu does not scroll: the own template is a plain column. The menus have up to about ten entries.
- The gate measures pairs I listed. A pair that is not in the list (a colour used on a background nobody thought of) is not measured.
- The theme is not remembered between runs, by decision.

## 1.7.0: an About button, the script checked against the published API, and what a theme would cost

Three requests: an About button, "more bug, feature and function checks to make sure everything works", and to "explore animations and color themes". The checks came first, so that the new code was written under them. They found bugs in existing code, listed below. Themes and motion are not built: `Palisade-Themes-and-Motion.html` in the release folder shows them, with measured contrast and what each would take, for a decision. No PowerShell has run (see Residual risks).

### What changed

- An About button in the header and `-About` on the command line. Both show the version, which of the two builds is running, the script file with the SHA-256 it had when Palisade started, PowerShell, Windows, whether the session is elevated, what the catalog holds, the data folder, journal, reports and log, and the notices for what the script carries from others. The window adds the everyday command lines written out for that file, and a Copy button. `-About` prints the facts as one object, prepares no data folder, and runs on any operating system.
- Palisade now says why it cannot run in a constrained language mode, once and before anything else, instead of failing at its first .NET call with an error that names a type.
- Five build tools that check the script against what Microsoft publishes, and the documents against the script (How it is checked). Two more bug rules, 24 in all.
- Text searches say how they compare, and maps are created with a comparer of their own (R-87, R-88).
- A batch of the change journal reads red when a change in it failed and amber when one did not take effect, as a single change always did (R-90).
- A background task that ends outside its own error handling no longer leaves "Ready" in the status line (R-93).

### Decided, with the reason

- `-About` is a mode of its own and the first in the precedence. A switch that says what a file is must never do anything else, whatever stands next to it; every other parameter given with it is reported as ignored. The harness holds that it uses no parameter but itself.
- `-About` creates nothing. `-ListProfiles` prepares the data folder, which when elevated can move an untrusted folder aside; a question about the version must not do that. The folder is named by `Get-PlDataRoot`, which `Initialize-PlDataDir` now uses too, so the two cannot name different folders.
- The hash shown is the one taken at the start. The window keeps running the text it read then, so a hash taken later would describe another file once the file is replaced. A changed or missing file is said in a note with the new hash, not silently shown as the hash.
- The text names no computer and no user, because it is made to be pasted into a bug report. A path can hold a user name; the tooltip of Copy says so.
- The path is shown the way lists show text from outside, with hidden characters written out, also inside the command lines: a file renamed with a text-direction control cannot produce a command line that reads as another file.
- Which build is running is read from the function's own text (the commented build keeps its help comment, the production build has none), not from the file, so it also holds when there is no file. `tests/Palisade.Tests.ps1` loads both builds and compares.
- No author and no licence line: none was given. The notices are for the baseline transcription, the ATT&CK terms and the icon fonts.
- No theme and no animation was built. Nothing here can draw WPF, a dark theme means Palisade's own templates for about a dozen kinds of control, and the look cannot be judged from XAML. The mockup measures the candidates; the recommendation in it is named colours with support for Windows contrast themes, the corrected light theme, and motion only where it answers an action.
- The API tables hold names, are read from pinned commits of Microsoft's reference source and documentation, and are in the source package with the importers. Downloading them at build time would make the build depend on the network and on whatever is there that day.

### Findings in existing code

- R-87 (fixed). 23 text searches did not say how they compare. `IndexOf`, `LastIndexOf`, `StartsWith` and `EndsWith` with a text and no comparison type, `String.Compare`, `ToUpper` and `ToLower` go by the rules of the current language [VERIFIED: https://learn.microsoft.com/en-us/dotnet/standard/base-types/best-practices-strings], and Microsoft warns that such a search can miss a character that is there, so a check built on it can be bypassed [VERIFIED: https://learn.microsoft.com/en-us/dotnet/standard/base-types/string-comparison-net-5-plus]. One of them split a Startup file's path at its last backslash. In PowerShell 7 a backslash followed by a combining mark is not found by such a search [INFERENCE: the same page shows a letter and its combining mark matching as one unit under ICU], so `...\Startup\sub\<U+0301>x.lnk` was split one folder too early and taken for a file directly in the Startup folder, which the rule exists to refuse. The others parsed command lines, registry paths, INF lines and `key=action` specifications. All now compare character by character (`Ordinal`), which is what Microsoft recommends for paths, registry names and security decisions (first page above). Rule B21 keeps it so.
- R-88 (fixed). In Windows PowerShell 5.1 a hashtable written as `@{}` compares its keys by the rules of the language the process started in, without regard to case; PowerShell 7 compares them character by character [VERIFIED: PowerShell source, `src/System.Management.Automation/engine/parser/Compiler.cs`: tag v6.0.0 lines 547 and 5543 to 5545 use `StringComparer.CurrentCultureIgnoreCase`, the main branch at commit a9cd045 lines 680 and 6537 to 6539 uses `OrdinalIgnoreCase`; that 5.1 behaves as 6.0.0 is INFERENCE, 6.0 being the published 5.1 code]. Two keys that differ only in a character without weight are then one key. `Get-PlServiceTable` kept services in such a table by name: of two services whose names differ by a soft hyphen, the second replaced the first and was never listed. The comparer is fixed when PowerShell starts, so setting the culture later (R-83) does not change it. 74 empty literals are now `New-PlMap` or `New-PlOrderedMap`, which compare character by character without regard to case. Rules B22 and B24 keep it so; B24 found nothing: no key of a table that is still a literal is read in another letter case, which matters on a Turkish or Azerbaijani Windows.
- R-89 (fixed). The folders of the machine PATH were made distinct with `Select-Object -Unique`, which compares by language as well; two folders that differ in a character without weight were one. Now `Get-PlUniqueStrings`.
- R-90 (fixed, found by `tools/bindcheck.py`). The list of batches uses the row style of the list of changes, which colours a row by its `Result`. A batch row had no such property. WPF does not report that: the trigger never fired and every row logged a binding error nobody sees. A batch now has `Result`: failed when a change in it failed, not effective when one did not take effect, applied otherwise.
- R-91 (fixed, found by the same tool once it followed `BasedOn`). The profile list used the row style of the check lists for its tooltip. That style is based on the one that colours by `Status`, and a profile row has no `Status`. The profile list has a row style of its own now.
- R-92 (fixed, text only, found by `tools/doccheck.py`). `-ListChecks`, `-Format` and `-NoElevate` were parameters of the script that the README's "Command line" section never named, and `tools/import_msb.py` was missing from the layout. No count was stale this time; R-85 was the reason for the tool.
- R-93 (fixed). When a background task ended outside its own error handling (while loading the engine, for example), the error went to the log and the status line said "Ready. Last task: Scan", which reads as a scan that finished. It now says that the task ended with an error and that the Log tab has the reason.
- R-94 (fixed). Under an application control policy Windows PowerShell 5.1 runs a script the policy does not trust in ConstrainedLanguage mode [VERIFIED: https://learn.microsoft.com/en-us/powershell/scripting/security/app-control/how-app-control-works], where types and methods outside a short list are refused [VERIFIED: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_language_modes?view=powershell-5.1]. Palisade failed there at its first .NET call. It now reads the language mode first, which that mode allows (second page), and stops with the reason and what to do. When the engine is loaded on its own, as the window does for background tasks, the reason says that instead (see Residual risks).
- While writing the About text, its rows were first written as arrays, one per line, inside `@( )`. PowerShell adds the elements of each to the outer array one by one, so the rows would have been gone. Caught by reading, never shipped; rule B23 now catches the pattern, and it occurs nowhere else.
- Measured, not fixed: four colour pairs of the window are below the WCAG 2.2 targets (4.5 to 1 for text, 3 to 1 for large text and for the parts of a control or icon that carry meaning, no rounding) [VERIFIED: https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html, https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html]: the white Scan label on #E87024 (3.10), the #E87024 tab icons on #F4F4F4 (2.82), and the #8A8A8A of N/A rows on white (3.45) and on #FAFAFA (3.30). The wordmark of the About window uses #C75A12 for that reason (4.29 on white, large text). The others wait for the theme decision, because the fix for the Scan label (dark text on the same orange) changes the look.

### How it is checked

Every tool below runs in the build, and each first has to catch its own seeded defects and pass their clean twins.

- `tools/xamlcheck.py`, rules X1 to X9, 33 seeds: the four windows against the WPF API. 607 elements, 1,385 attributes, 1,013 literal values each checked against the type of its property, 180 markup extensions, 76 setters and triggers: 0 findings. One-off: of 987 single-character mutants of the XAML, 870 were caught; every miss was free text (a label, a tooltip).
- `tools/netcheck.py`, rules N1 to N4, 12 seeds: 2,320 type references of 140 types, 166 `New-Object` calls, 404 static members, 510 members of values whose type is known, 547 method calls on other values (65 more on COM objects and PowerShell's own, which the tables do not describe): 0 findings. One-off: 287 of 300 mutants caught.
- `tools/cmdletcheck.py`, 7 seeds: 772 calls of 82 cmdlets, 476 parameters passed by name, 7 splatted tables not checked: 0 findings.
- `tools/bindcheck.py`, rules D1 and D2, 13 seeds: 11 lists, 102 binding paths against 13 row literals: 2 findings (R-90, R-91), now 0. One-off: 210 of 210 mutants caught (each bound property renamed in its row, each path misspelt in the XAML).
- `tools/doccheck.py`, rules K1 to K7, 18 seeds: 33 parameters, 93 command lines naming 132 parameters, 10 stated counts, 62 files against the layout: 4 findings (R-92), now 0.
- `tools/psbugs.py`: 24 rules (B21 to B24 are new). B21 had 23 findings and B22 had 74, all fixed; B23 and B24 have none.
- `tests/cli_harness.py`: `-About` is a selector, so the parameter sets doubled to 3,932,160; 40,960 dispatch states; 0 problems. Three new wrong variants (About gives way to another mode, About uses `-OutputPath`, About refused off Windows) are each caught; 31 of 31 in all.
- `tests/action_harness.py`: three Startup cases for R-87 and wrong variant W17; 192 cases, 17 of 17.
- Pester, not run: `tests/Palisade.Tests.ps1` has ten new test blocks (About outranks every one of 8,192 combinations; the facts, the hash, both builds, a changed, missing and absent file, the data folder with and without one prepared, the text and its command lines, a hidden character in the path, the language-mode reason; the result of a batch). `tests/Items.Tests.ps1` builds the About window. `tests/Actions.Tests.ps1` has four for R-87 and R-88. 311 test blocks in nine suites.
- Read by eye, once: of 659 member names the code reads, 107 are defined neither in the code nor in the tables (properties of WMI classes and cmdlet results). The 52 that occur once, and 29 names passed to `Get-PlField`, were compared with the classes they belong to: no misspelling.

### Residual risks for 1.7.0

- Nothing here has run in PowerShell. The About window has not been drawn; its XAML is checked against the API, not looked at.
- The tables stand in for Windows. The .NET table is .NET Standard 2.0 plus the Windows-only packages of .NET Core 3.1, not .NET Framework 4.8 itself: a member those packages have and the Framework lacks would pass. The WPF table is the 3.0 port, not the Framework's WPF. Of the 33 cmdlets of Windows modules, 17 were read on Microsoft Learn; the parameters of the other 16 are from memory.
- Most values in a script have no declared type. For those, `tools/netcheck.py` can only ask whether any type has a method of that name and number of arguments.
- `tools/bindcheck.py` trusts its table of which function builds the rows of which list.
- That a function's text keeps its comments, which the build detection rests on, is how PowerShell is known to behave, not something seen here. The Builds test in `tests/Palisade.Tests.ps1` decides it.
- Application control. If the policy allows the script, the command line should run, but the window loads the engine a second time from text for its background tasks, and the policy does not trust text: every task would stop with the reason of R-94 in the Log tab [INFERENCE from the two pages cited there; no such PC was available]. Making the window work there means loading the engine from the file inside the worker, which PowerShell refuses across language modes, or turning the engine into a module. Not done.
- Contrast themes. The window sets some backgrounds itself and leaves the text colour of the same area to Windows. With a Windows contrast theme switched on, Windows would supply light text and Palisade its own light background [INFERENCE from how WPF resolves a colour that is set and one that is not; not seen]. Fixing it means naming every colour (25 colours, 54 references), which is the first step of every theme in the mockup.
- The mockup is HTML. Its colours and timings are the ones proposed; the shape of the controls and the font are not what WPF draws.

## 1.6.0: every listed kind can be changed, what counts as part of Windows, and which release has which setting

Two requests were still open after 1.5.0: "item listed, it should be modifiable", for the four kinds of row that only opened a Windows tool (a process, a WMI event subscription, a file share, a file in a Startup folder), and the audit of which checks apply to which Windows release. Reading the code for the first turned up three older bugs in how Palisade decides that something is part of Windows. The research, with a source or a tag for every statement, is in `docs/RESEARCH-1.6.md`. No PowerShell has run (see Residual risks).

### What changed

- Four provider kinds with the same path as every other change (plan, review, apply, read back, journal): `Process`, `WmiSub`, `Share`, `StartupFile`. The actions are "End process", "Remove WMI subscription", "Stop sharing" and "Move to quarantine".
- "End process" is offered on every listed process and on every listener whose process is known, except the ones in a table of processes Palisade does not end; those rows say why.
- A file in a Startup folder is moved to `%ProgramData%\Palisade\Quarantine` under the name of its SHA-256, never deleted, and can be restored from the journal.
- The journal entry of a removal keeps what was removed: the command line, program file and parent of a process; every property of a subscription's consumer, bindings and filters; the folder, description, permissions and security descriptor of a share.
- 68 checks now say from which Windows build their setting exists (8 before): 42 settings of the Microsoft baseline and the 18 ASR rules were added. On an older build such a check reads "Requires Windows 11 22H2 (build 22621) or later; this PC runs build 19045" instead of failing, and is not offered for hardening.
- Three fixes in existing detection code (R-81 to R-83).

### Decided, with the reason

- 1.5.0 said a first version of these actions should not ship without having run once on Windows. It ships now because the request was to continue, and this is what stands in for the run: every rule refuses when in doubt; a corpus of 189 cases labelled by hand, with 16 wrong rules that must be caught; a Pester suite that replays it with the changing cmdlets replaced; and one group (tag `Live`) that ends a `ping.exe` the test itself starts, through the real function. That group is the first real contact, and it should happen on a VM before anything else is ended with Palisade.
- A process is named by its process id and its start time. Windows gives the id of an ended process to a later one [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-process], so the id alone could end the wrong program after a review that stayed open. The start time is checked twice: when the state is read, and again through the handle that then ends the process, because a process cannot change hands while a handle to it is open [INFERENCE: handle semantics of the Windows object manager].
- What is refused is decided by name and by folder together. By name alone, a `svchost.exe` in `C:\Users\Public` could not be ended, which is the case the action exists for. By folder alone, any program in System32 would be protected.
- A program file that Windows reports in any form but a plain drive or share path (no path, a device path, forward slashes, a step back with `..`) counts as not reported, and a protected name without a reported path is refused. Otherwise an unusual spelling of System32 would make `lsass.exe` look like a look-alike.
- Palisade does not create a WMI subscription or a share from a journal entry. Restoring one would mean writing a command that runs as SYSTEM on an event, or opening a folder to the network, with content taken from a file. The definition is kept in the entry for a person to use.
- A process is never ended from a journal entry, not even with the override for untrusted entries, and whatever the entry says about being reversible. An entry names a process that was running when it was written.
- These three kinds are not on the list of targets a journal entry or a change file may write, as with an app package that is not in the catalog: such a row is blocked and starts unticked. The override for untrusted entries, ticked row by row, can repeat the removal of a share or a subscription, with the same refusals as from the list; it cannot create one and cannot end a process. Only the Startup file is accepted without it, because moving it is undone by moving it back.
- A file goes back into a Startup folder only from an intact entry of this computer's own journal, and only when what is in quarantine still has the recorded SHA-256. Putting a program where Windows starts it at sign-in is the one write among the four that could be turned against the PC.
- Quarantine is a rename where the volumes allow it, so the file keeps its dates, its second data streams and its permissions. The cost is that the user it belonged to can still open it by path. The hash check covers a changed file; a deleted one is simply gone.
- A share and a subscription are found by comparing names in code, and the object is passed on. No name reaches `-Name`, `-Filter` or `-Query` of a cmdlet that changes something. The harness reads the source and fails the build if one does.
- A first-build condition is added only where a source says from which release the setting exists. The comparison of the baselines of nine releases gives candidates, not proof: a setting that first appears in the 24H2 baseline may be an old setting Microsoft began to recommend. Twelve such candidates stay without a condition and are listed in the research notes.
- The culture is switched to invariant only for Turkish and Azerbaijani. Doing it everywhere would change how numbers and dates look for every other language to fix a bug they do not have.
- Not done: a file in a Startup folder that Windows has switched off under Startup apps still shows as active; subscriptions outside `root\subscription` are not read; a condition cannot name a monthly update inside a release; security software of other vendors is not recognised by "End process".

### Findings in existing code

- R-81 (fixed). The service collector took any program whose file name is `svchost.exe` for the Windows service host and rated the DLL in `Parameters\ServiceDll` in its place. A service whose program is `C:\ProgramData\svchost.exe`, with a ServiceDll value naming any Windows DLL, was listed as a Windows component, not flagged, with the note that disabling it can break features. Naming malware after the service host is common: ATT&CK lists Carbanak, Elise, Pysa and PyDCrypt for it [VERIFIED: https://attack.mitre.org/techniques/T1036/005/]. That the ServiceDll value was used to hide from a scanner is [SPECULATION]; the gap was real either way. Now only `svchost.exe` directly in System32 or SysWOW64 is the host, and a program of that name elsewhere is rated itself, with a reason of its own.
- R-82 (fixed). PowerShell compares text by the rules of the invariant culture [VERIFIED: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_comparison_operators], and such a comparison skips characters that carry no weight, a soft hyphen for example [VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.globalization.compareinfo.compare]. The same PowerShell page also says that the comparison is between code points, which read literally would rule this out; its own example ('macOS' before 'MacOS' in a case-sensitive comparison) is the order of a language, not of code points, and Microsoft's page for `String.Compare` shows an invariant-culture comparison taking a word with a soft hyphen for the word without [VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.string.compare]. What follows is therefore [INFERENCE], and the test for it is skipped, not failed, on a PowerShell that tells the two apart. On that reading, `-contains` took `msv1_0` with a soft hyphen inside for the stock LSA package and skipped it, and the BootExecute rule took a program for `autocheck` the same way and rated the second word as the program. Both needed an administrator and a file of that odd name in System32, and no use in the wild is known to me [SPECULATION]. The comparisons that lower a rating are now made character for character (`Test-PlExactIn`), also for the stock WMI consumers and the Startup folder's `desktop.ini`.
- R-83 (fixed). A pattern that ignores case follows the casing rules of the current culture unless told otherwise [VERIFIED: https://learn.microsoft.com/en-us/dotnet/standard/base-types/regular-expression-options], and the patterns written directly in the code were not told. On a Turkish or Azerbaijani Windows, `WSCRIPT.EXE` did not match `wscript`, and a registry value called `API_KEY` was not taken for a secret and went into the journal unredacted. That PowerShell's `-match` behaves this way is [INFERENCE] from its use of .NET patterns; the new test shows it on the VM. The rule tables were not affected: they have been built culture-invariant since 1.3.2.
- R-84 (found by the harness before the code ran, fixed). The first version of the Startup file rule split the path at the last backslash. With a forward slash in the last part (`...\Startup\sub/x.lnk`) it accepted a file in a folder below the Startup folder. The harness compares every accepted path with what Python's `ntpath` makes of it, and reported it on its first run.
- R-85 (fixed, text only). The script header and the README still gave 553 checks; there have been 559 since 1.5.0.
- R-86 (fixed, test only). The new test for checks that must stay free of a build condition named a check id that does not exist (`MSB-10000`), so that one assertion passed without testing anything. Found by reading the suite again; the id is replaced and the test now requires each check to exist. The build checks that tests name only functions that exist; it does not check ids.
- The WMI collector listed the filters of a consumer by the consumer's name alone. Two consumers of different classes can have one name; the list of bound filters now goes by class and name.

### How it is checked

- `tests/action_harness.py`: the rules ported to Python. 189 cases labelled by hand (25 positive, 73 negative, 32 variation, 3 known misses, and 56 for chains of parents, share lookups, journal rules and state comparisons). Rules A1 to A9: every case gets its label; every protected program name is refused in every spelling of its folder (up to 14) and offered in 11 other folders; a process is the listed one only within one microsecond of its start time; Palisade never offers itself, a parent, or its console; after the removal of a subscription, in the corpus and in 400 generated worlds, nothing of another consumer is gone and nothing of the removed one is left; 6,000 mutated Startup paths, each accepted one checked against `ntpath`; no journal entry ends a process or creates a share or subscription; the PowerShell source has the four kinds in all six dispatch functions and reaches no object by name. 16 wrong rules are each caught.
- `tests/Actions.Tests.ps1` (53 test blocks) replays the corpus against the real functions. The process table, the share list and the WMI repository are replaced; files are real, in a temporary folder that stands in for the Startup folder; the `Live` group ends a real `ping.exe`.
- `tools/rules_src.py` validates the table of protected processes; `tools/catalog_src.py` fails the build if a first-build entry names a setting that is not in the baseline, or if a curated check covers such a setting without the condition.
- `tests/item_harness.py`: the once-only tier now follows `$script:PlOnceKinds`, each such action has to say how to get the thing back, and a wrong variant that offers "End process" as undoable is caught.
- `tests/Software.Tests.ps1`: 16 pairs of check and build for the first-build conditions.

### Residual risks for 1.6.0

- Nothing here has run in PowerShell. These four actions change the PC in ways the journal mostly cannot undo, so this matters more than for a check that misreports. Run `tests/Actions.Tests.ps1` on a VM first.
- A process is recognised when the start time read from Windows management and the one read through the process handle differ by no more than a microsecond. The library that turns the management value into a date keeps its microseconds and applies its time zone offset [VERIFIED: source of the CIM client library, https://github.com/PowerShell/MMI, `src/Microsoft.Management.Infrastructure/Native/Structures/MI_Datetime.cs`]. That Windows management reports the kernel's creation time to the microsecond in the first place is [ASSUMPTION]. The first `Live` test measures it. If the two differ by more, "End process" refuses every process with "not the process that was listed": nothing wrong is ended, but nothing is ended either.
- `Process.Handle` asks for full access. Where Windows grants the right to end a process but not full access, Palisade reports a refusal although Task Manager could end it.
- The list of protected processes is the list Microsoft gives for one stop code [VERIFIED: https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0xef--critical-process-died] plus names from memory (lsass, the desktop window manager, the Defender processes and their folders). A critical process that is not on it can be ended, and Windows will stop.
- The names of the kernel's own processes ("Registry", "Memory Compression") and the property names read from `Get-SmbShare`, `Get-SmbOpenFile` and the WMI consumer classes are from memory.
- The journal entry of an ended process keeps its command line (first 2,000 characters), and that of a removed subscription its script text, as they were. A password typed on a command line is then in the journal, in every export of it and in the journal report. The journal's redaction looks at registry value names only. The journal folder is closed to non-administrators; an export is not.
- A script that ends processes and removes WMI subscriptions may look hostile to security software. Whether any product flags the two builds is not known.
- The first-build conditions rest on Microsoft's documentation of the policy as an MDM setting, read on 2026-12-04. Where that page gives the release in which the MDM setting arrived rather than the Windows setting, the condition would be too strict and a check would read as not applicable on a release that has the setting. The baselines agree for all 42 (none is in a baseline older than its condition), which is evidence, not proof.
- The page for `AllowCustomSSPsAPs` could not be read, and the baseline announcements cannot be read by the tools here at all.

## 1.5.0: startup locations that should be empty, apps that are risks, and every Windows release

Three requests: research the releases and editions of Windows 10 and 11; look into removing apps, Store apps and other items that are security risks; and look for rogue startup items in locations and ways that normally should not be there. The research, with a source or a tag for every statement, is in `docs/RESEARCH-1.5.md`. No PowerShell has run (see Residual risks).

### What changed

- A table of 25 startup locations that a stock Windows leaves empty or with one known content (`ASEP` in `tools/rules_src.py`), read by one collector and judged by one rule. New check `PERS-ASEP`; Winlogon notification packages and a per-user Userinit value now reach `PERS-WINLOGON`, whose title had named Notify without the collector reading it.
- Network providers, read the way Windows loads them: the names in `ProviderOrder`, then each provider's DLL.
- Scheduled tasks registered without a security descriptor, which Task Scheduler does not list (the Tarrask method). Reported under `PERS-TASKS`. The README had listed this as a blind spot.
- Store packages as an inventory kind of their own, with how each was signed. New check `EXEC-STOREAPPS`. "Remove app" on every package Windows allows to be removed.
- Software past its end of support, for installed programs and Store apps. New check `UPD-EOLSOFT` and a table of 15 products.
- Three more component checks through the existing feature provider: `NET-LPRFEAT`, `NET-SNMPFEAT`, `EXEC-WMIC`. None is in a profile.
- The release table now holds every Windows 10 and 11 release, with the ten-year dates of IoT Enterprise LTSC.
- Two new actions: "Reset to the default folder" for a moved Startup folder (journaled, restorable) and "Remove app" (once only; the details window says so).

### Decided, with the reason

- A location is a row of data with its technique, its source and its rule, not code. The build refuses a row whose value Palisade could remove but the journal allowlist would not let it restore.
- Signed is not enough where the target is a script host: the file it loads must pass the same test. Without this, `wscript.exe` with an unsigned script in Program Files read as expected content in Active Setup. Found while writing the corpus, before any code ran.
- A missing target is a leftover only where an administrator alone can write. Missing from a folder users can write to is the more serious case, not the less serious one.
- Shim databases are Low and all alike, because they are not parsed. Saying Medium for every one would have been a guess.
- A signed .NET profiler and a signed network provider of another publisher are reported at Low, not left out: both see what every .NET process does or every password typed at sign-in.
- Removing a Store app is offered; uninstalling a program is not. The first goes through the package cmdlets with a validated package name. The second would run text from the registry as administrator.
- A change file cannot remove a package. The allowlist for targets that come from files still accepts only the catalog's own package check.
- Ending a process, removing a WMI subscription, a share or a startup file are still not actions of Palisade. Each needs a provider kind of its own (read, write, read back, journal, refusal rules), and a first version of those should not ship without having run once on Windows. They stay with the Windows tool their row opens.
- A setting that this Windows release does not have still reads as "not set" and shows Warn. Calling it "not applicable" would need to tell a missing property from a failed read, which could not be tried here.

### Findings in existing code

- R-77 (fixed). A path with a quote, `<`, `>`, `|` or a control character made `Path.GetFileName` and `Path.IsPathRooted` throw on Windows PowerShell [VERIFIED: https://learn.microsoft.com/en-us/dotnet/api/system.io.path.getfilename?view=netframework-4.8.1], which stopped the collector that was scoring the item. A standard user can write such a Run value, and every item after it in that collector, the Startup folders included, was then missing from the list; its checks reported an error. `Test-PlPathChars`, `Get-PlLeafName` and `Test-PlOnDisk` now stand between a path read from the machine and the file system.
- R-78 (fixed). A quoted folder in the machine PATH did the same to the PATH folder check.
- R-79 (fixed). `PERS-WINLOGON` said "Shell, Userinit and Notify are default" and read no Notify key.
- R-80 (fixed). An IoT Enterprise LTSC 2021 PC would have been reported as out of support from 2027-01-12, five years early, and a Windows 10 release older than 1809 as an unknown build.

### How it is checked

- `tests/asep_harness.py`: the collectors ported to Python over a fake registry; 98 cases labelled by hand (36 positive, 31 negative, 3 review, 25 variation, 3 known misses), all with their labelled verdict; 13 wrong rules each caught. `tests/Watched.Tests.ps1` replays the cases against the real collectors with the registry and signatures mocked, item for item with the score.
- `tests/soft_harness.py`: the end-of-support rule and the Store package rule; 61 cases labelled by hand, judged by a fixed day; 7 wrong rules caught; the release table checked for shape. `tests/Software.Tests.ps1` replays them and runs the support check for 15 build and edition pairs with the clock fixed.
- `tools/rules_src.py` validates both tables at build time; 13 seeded defects were each refused.
- Lint rule 19 still holds: each collector feeds exactly the checks it can tag, the new ones included.
- The item harness knows the once-only tier of "Remove app" and fails if any other inventory action claims it, or this one does not.

### Residual risks for 1.5.0

- Nothing here has run in PowerShell. The Python ports agree with labels I wrote; the PowerShell agrees with the ports only once `tests/Watched.Tests.ps1` and `tests/Software.Tests.ps1` pass on Windows.
- The negatives say what a stock Windows holds, from memory. If a clean Windows 10 or 11 has content in one of the 25 locations that the corpus does not model (an Active Setup entry with an unusual command, a shim database, a Winlogon notification key), `PERS-ASEP` will warn on a clean PC. The first scan of a clean VM settles it.
- `Get-AppxPackage` output is read as JSON from a Windows PowerShell child process. The property names (SignatureKind, IsDevelopmentMode, NonRemovable) and the shape of the JSON are from memory of the cmdlet.
- Whether administrators can read `TaskCache\Tree` on every build is taken from Microsoft's own description of inspecting it. If they cannot, `PERS-TASKS` reports an error instead of passing.
- The names that programs and packages register are from memory. A wrong name is a missed finding, not a false one.
- The end-of-support table is a snapshot of 2026-12-03 and goes stale as products end.

## 1.4.0: changing one listed item, and how actions are found and understood

Two requests: a row of a list should open a window with its information and the means to enable, disable or otherwise change it, because "there is no obvious way to change a value"; and every listed item should be changeable. The work was a usability review of the window against published guidance, a design from that review, and the checks that hold the design in place. No PowerShell has run (see Residual risks).

### What the review of the window found

Read from `src/80_gui.ps1` as shipped in 1.3.2, not observed on a screen.

| # | Finding | Guidance it goes against |
|---|---|---|
| U-01 | The two main lists (Security settings, Running & persistence) had no default action: a double-click and Enter did nothing. Top findings jumped to another tab instead. | A list item has a default command, and a double-click or Enter runs it. [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/uxguide/cmd-menus] |
| U-02 | No list had a context menu. | For collections, every item command belongs in the context menu, with faster routes added for the frequent ones. [VERIFIED: https://learn.microsoft.com/windows/apps/design/controls/collection-commanding] |
| U-03 | The only commands were toolbar buttons placed after four filter controls and named in the tool's own vocabulary ("Harden selected..."). | Labels are specific imperative phrases; people read button labels before any other text. [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/uxguide/ctrl-command-buttons] [VERIFIED: https://learn.microsoft.com/en-au/windows/win32/uxguide/top-violations] |
| U-04 | The value a command would write appeared only in the review dialog, after the command had been chosen. | [INFERENCE: a command whose effect is not stated cannot be chosen knowingly; the review dialog was the first place the value appeared] |
| U-05 | Nothing said why a command would do nothing for a row (already at the recommended value, a check Palisade only reads, not applicable, needs administrator). The button built a plan in the background and then reported "Nothing to change". | [INFERENCE: same basis as U-04] |
| U-06 | 86 of the 553 checks and ten kinds of inventory item (processes, drivers, startup-folder files, WMI subscriptions, certificates, policy values, listeners, shares, software, most persistence points) had no command and did not say where they are changed. | The second request. |
| U-07 | Running & persistence needed two steps (choose an action in a list, then press Review), and an item that was already disabled had no action, so a task or service could be disabled from its row but only re-enabled by finding the journal entry. | [INFERENCE: a change that can be made from a row should be reversible from the same row] |
| U-08 | No keyboard route led from a row to a command for that row. | The keyboard is a first-class way to operate an app, and anything invokable answers to Enter and Space. [VERIFIED: https://learn.microsoft.com/windows/apps/design/accessibility/keyboard-accessibility] All functionality is operable from the keyboard (WCAG 2.2, SC 2.1.1, Level A). [VERIFIED: https://www.w3.org/WAI/WCAG22/Understanding/keyboard.html] |

### Design rules and where each came from

| Rule in 1.4.0 | Source |
|---|---|
| The default command of a row is "Details and actions": it opens a window and changes nothing. Double-click and Enter run it; it is the first, bold entry of the context menu. | Default command first and bold, run by double-click or Enter; never a destructive default. [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/uxguide/cmd-menus] [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/uxguide/ctrl-command-buttons] |
| No command exists only in a context menu: each list has a visible "Details and actions" button or a line of text that names the double-click, and the window holds every command. | Context menus are shortcuts, mostly found by experienced users. [VERIFIED: cmd-menus, as above] |
| The context menu lists only what can run now; the details window lists everything that applies to the row and gives the reason for what cannot run now. | Remove, do not disable, context menu items that do not apply. [VERIFIED: cmd-menus] The window is where the reason has room. [INFERENCE] |
| "..." ends a label exactly when a review follows. "Details and actions", "Check again" and the commands that open a Windows page have none. | An ellipsis marks a command that needs more input or a confirmation, not one that only shows a window. [VERIFIED: cmd-menus] [VERIFIED: ctrl-command-buttons] |
| The default button of the details window is Close; Enter on a row and Enter again changes nothing. | The default button is the safest command. [VERIFIED: ctrl-command-buttons] |
| The menu opens from the keyboard as well (Menu key, Shift+F10) for the row the keyboard is on. | Windows produces one context-menu request for the right-click and the keyboard. [VERIFIED: https://devblogs.microsoft.com/oldnewthing/20110809-00/?p=9943] WPF raises `ContextMenuOpening` for both. [INFERENCE: from the WPF sources as remembered; the handler reads two signs, a preceding right-click and the pointer position, so neither has to be right alone] |
| The menu is filled when it opens, in a placeholder menu that exists from the start. | The event is raised for an empty menu too, items added in the handler are shown, and a placeholder avoids the documented timing problem of replacing a missing menu; marking the event handled suppresses the menu. [VERIFIED: https://learn.microsoft.com/en-us/dotnet/desktop/wpf/advanced/how-to-handle-the-contextmenuopening-event] |
| A handler on the list receives the double-click wherever in the row it happened. | `MouseDoubleClick` is raised by each control along the tree. [VERIFIED: https://learn.microsoft.com/dotnet/api/system.windows.controls.control.mousedoubleclick] That the original source leads up to the row is [INFERENCE]; a double-click on a header, a scroll bar or a switch is not a double-click on a row and does nothing. |

### What changed

- **Details window** (`$script:PlItemXaml`, `New-PlItemWindow`, `Show-PlItemWindow`). Title, a line with kind, status and severity, three facts (for a check: now, recommended, Windows default), up to six commands, and the detail text. Each command is a button with the sentence beside it that says what it writes ("Writes REG_DWORD 0 (0x0) to HKLM\...\EnableMulticast. Now: (not set).") or, when it cannot run now, why. Choosing a command closes the window and starts the same plan-and-review task the toolbar uses. Nothing in the window writes to the system.
- **Commands as data** (`src/77_commands.ps1`). Pure functions: a row and two facts about the session in, command objects out (label, explanation, icon, tier, enabled, reason). The window and the context menu show the same objects. A tier says what a command does to the PC: Journal (written after a review, journaled, restorable), Once (after a review, not undoable: removing an app package), Windows (opens the Windows page; Palisade changes nothing), Read (changes nothing), None (a sentence: who changes it and why Palisade does not).
- **A write is offered exactly when it would do something.** A check result's settings now carry `ToRec`, `ToDef` and `ToOff`: would a plan in that mode write this setting now. They are computed with the planner's own comparison (`Test-PlTargetPass` for the recommended value, `Test-PlStateEqual` after `Resolve-PlDesiredType` for the other two), and `New-PlPlan` goes through the same `Resolve-PlDesiredType`. Judging by the check's status or by the "Vs default" column would have been wrong in two real cases: a check whose settings are all hardened but whose status comes from what is running (LSA protection or HVCI before the restart), and a value written out explicitly with the default's data (the column says Default, the plan still removes the value). Both are wrong variants W1 and W2 of the harness.
- **Every row can be changed, or says who changes it** (`tools/routes_src.py`, the catalog field `routes`, `$script:PlKindRoutes`). The 86 checks Palisade only reads each name where they are changed: a documented Settings page, a Control Panel item, a management console, the list of the items behind an inventory finding, or a sentence (nine checks: firmware, managed policy, software Palisade does not install, permissions it does not rewrite). Each kind of inventory item has the same. A policy value names the check that writes the same registry value (`Related`), so its row leads to that check's commands. The catalog build fails when a read-only check has no route or a writable one has one.
- **Enabling** (`Get-PlInvServices`, `Get-PlInvTasks`). A disabled service lists "Enable service (Manual start)" and a disabled task "Enable task". Both are planned with the note LOWERS PROTECTION in the words `Get-PlWeakeningNote` already uses for a restore that does the same, so they are ticked and counted in the second confirmation.
- **Context menus** on the seven lists whose rows open (`$script:PlGridKinds`). A right-click selects the row under the pointer first. Inside a selection of several rows the menu offers what the toolbar does for the selection (`$script:PlBulkMenus`), so a careful multi-selection is not destroyed by a right-click.
- **Found without being told**: a "Details and actions" button leads the toolbar of Security settings and of Running & persistence and sits in Changes; a line of text beside each list names the double-click, Enter and the right-click; a double-click on a category lists that category; Enter previews the selected profile.

### Decided against, with the reason

- **Typing an arbitrary value for a setting.** Each setting has its defined states. A free value needs validation per setting and per provider, and a wrong one (a firewall log size of 0, an audit value of 7) is exactly what the setter-type invariant I16 exists to prevent. Its own change if wanted.
- **Ending a process, removing a WMI subscription, a share or a startup file, uninstalling a program** as Palisade actions in this version. Each is irreversible and needs a provider of its own with identity checks (a process id is reused), a guard (ending a Windows process can crash the session) and a place in the harnesses. Rows of these kinds open the Windows tool that does it and say so. Planned with the application inventory.
- **Running an uninstall command.** It is text from the registry, in part from keys an ordinary user can write, and Palisade runs elevated. [INFERENCE: running it would be a privilege-escalation path]
- **A generic "remove this policy value" action.** The journal allowlist would have to admit any value under the policy keys, and that allowlist is what stops a change file from writing arbitrary policy. A policy value a check owns is changed through the check instead.
- **Applying the lowers-protection rule of restore to every inventory action.** `Get-PlWeakeningNote` flags any write of a command to a persistence location, which is right for a change file and wrong for "Reset to explorer.exe". Only the enabling actions carry the note.
- **Disabling a driver** and **writing Explorer's StartupApproved values.** The first can stop Windows from starting; the format of the second is not documented by Microsoft. [ASSUMPTION: no primary source was found for the StartupApproved layout]
- **Renaming the toolbar buttons.** "Harden" is the tool's word in profiles, the journal and the command line. The details window says it in plain words ("Set to the recommended value...") and the toolbar keeps acting on the whole selection.

### Findings in existing code

| # | Area | Finding | Fix |
|---|---|---|---|
| R-74 | Tests, build | All five Pester suites load the script with `-EngineOnly`, which returns at the engine boundary, but three suites and the timing script called functions defined below it (`Select-PlPlanItems`, `Select-PlJournalRecords`, `Resolve-PlInventoryActionSpec`, `Get-PlInventoryActionRows`, `Export-PlPlanCsv`, `Find-PlByKey`, `Invoke-PlCliApply`, `Invoke-PlCliJournal`). [INFERENCE: a top-level `return` ends a dot-sourced script before later function definitions run; not executed] If so, every such test failed with CommandNotFound since 1.3.0, and the advice in 1.3.0 to 1.3.2 to run `Cli.Tests.ps1` first tested nothing. The stale-name check added in 1.3.2 could not see it: the functions exist, only not for a suite. | The boundary moved below the window and command-line functions (`src/89_boundary.ps1`); above it nothing runs until called. The build now fails when a test file uses a function defined below the boundary, and that check failed on the 1.3.2 layout with 15 uses before the move. |
| R-75 | Window | A double-click on the header or the scroll bar of Top findings or of the profile list acted on whichever row was selected. | A double-click acts only when it happened on a row (`Get-PlRowFromEvent`). |
| R-76 | Window | The inventory search did not look at the check ids of a row, so the items behind a finding could not be listed by its id. | The search covers the finding ids and the owning check; "Show the flagged items" uses it. |

### How it is checked

`tests/item_harness.py` ports the command functions to Python line by line and reads their tables from the PowerShell source. It builds the row of every check on 12 Windows variants in every state the combination harness can simulate (stock, hardened, Windows default, switched off, the default written out explicitly, half hardened, hardened but not running), elevated and not: 56,472 rows. Rules J1 to J11: a write is enabled exactly when the ported planner would plan a change; every row has a way to be changed or a sentence; labels are imperative, in sentence case, at most 48 characters, with "..." exactly when a review follows; no row has more commands than the window has slots; nothing that needs a task is enabled while a task runs; a write to one setting names the value and the place; only an app-package removal is marked as not undoable; every action label has a side-effect text and every inventory kind a route; every route target is one of the five forms `Start-PlRoute` opens and one of the tools on its list; the window has the slots the code fills; Restore is refused exactly by the entry-only rules of the planner. Seven wrong variants must each break the rule named for it. The corpus (394 cases) is replayed by `tests/Items.Tests.ps1` against the real functions, text for text.

On Windows the same suite builds the main window with its wiring, the details window for one row of every outcome, and the context menu, in WPF and without showing them. `tests/Combinations.Tests.ps1` holds J1 for the real code: for every check with settings, as found, after hardening and after returning to defaults, each command of the row is enabled exactly when `New-PlPlan` returns a change. `tools/pslint.py` now also checks that the lists in `$script:PlGridKinds` are lists of the main window and are wired for the double-click, Enter, the right-click and the menu, that the details window's buttons are handled, and that every command a row can offer has a command-line form or is listed as window-only.

### Residual risks for 1.4.0

- None of the PowerShell has run, and this version adds a window and event wiring that no model covers. The first run of `tests/Items.Tests.ps1` on Windows is the first time the new XAML and the handlers meet WPF. An error in the main window's XAML or wiring would stop the window from opening at all; `New-PlMainWindow` exists so that test finds it.
- What the Windows tests cannot see is behaviour that needs a person: that a right-click selects the row before the menu opens, that Enter is not also taken by the list (it is handled in the preview event), that the details window gets the focus on Close, and how the window looks at other text sizes.
- Route texts are guidance written for this tool. The Settings pages are on Microsoft's list. [VERIFIED: https://learn.microsoft.com/en-us/windows/apps/develop/launch/launch-settings] That `control.exe /name Microsoft.BitLockerDriveEncryption` still opens BitLocker on Windows 10 and 11 is [INFERENCE]: Microsoft's list of canonical names stops at Windows 8.1. [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/shell/controlpanel-canonical-names] The console file names (`secpol.msc`, `certlm.msc` and the rest) are [INFERENCE]; a console this edition lacks produces a message, not an error.
- The details window shows the state as of the last scan. A command that became possible or impossible since then is caught by the plan, which reads the setting again.

## 1.3.2: operations in sequence, text from outside, and what the models could not see

Scope: a second, independent pass over everything 1.3.1 shipped, with the first pass treated as wrong until shown otherwise. Five angles. First, operations in every order (harden, default, restore, replay, restore everything, and a setting changed by someone else between review and apply), because 1.3.1 tested each operation on its own. Second, text Palisade did not write: names, command lines and registry data from the system, and change files, snapshots and profiles from other people, followed to every place they are shown, exported, matched or acted on. Third, the window's task logic in every order of events, by reading. Fourth, the fidelity of the test models themselves, which is where the last finding came from. Fifth, performance of the paths that changed.

How it is tested. `tests/seq_harness.py` ports `New-PlPlan`, `Invoke-PlPlan` and `New-PlPlanFromJournal` on the state functions of the combination harness and runs every sequence of three operations out of 22 kinds from two start states (11,414 sequences, 11 invariants; 235,934 at `--depth 4`, 0 problems). Four deliberately wrong ports must be caught (restore to the latest value instead of the recorded one, the journal text taken at plan time, a journal entry for a change that did nothing, no guard against a setting that changed after the review) and the 1.3.1 restore default must fail. `tests/text_harness.py` reads the character lists and patterns from `src/` and `gen/rules.json`, ports the functions around them, checks 23 invariants over 6,000 generated texts, times all 129 patterns on 2,048 and 8,192 characters with a failing tail (the case that exposes backtracking), and requires 11 wrong variants to be caught. Both write a corpus that `tests/Sequences.Tests.ps1` and `tests/Text.Tests.ps1` replay against the real functions. The combination harness gained I15 and I16 (see R-73), `tools/psbugs.py` rule B20, `tools/pslint.py` rules 19 and 20, and the build now fails when a test file names a function that no longer exists. Every finding below has a named Pester test unless its row says otherwise.

What the second pass says about the first. R-52 was made worse by a 1.3.1 fix (R-39). R-73 had been in the product since 1.0 and passed three reviews, because the model it was tested against accepted any value. One 1.3.1 Pester test asserted something PowerShell does not do (B-04). And the first draft of this round's own fixes had four defects that reading the diff found before delivery: a function that returns an array with a leading comma was wrapped in `@( )` at four call sites, which would have made "Re-check" read no part of the inventory and comparisons ignore unread areas (now rule B20, which then found the same mistake in a 1.3.1 test); the first lookup for keys with hidden characters let an exact match hide a look-alike; the first secret-name rule also hid numeric switches such as `LocalAccountTokenFilterPolicy`; and a rewritten condition counted a missing Server service as a failed share listing.

In order of how much they matter: R-52, R-60 and R-73 change what the tool does for an ordinary user; R-56, R-61 and R-66 are about input an attacker chooses.

| ID | Area | Finding | Fix | Verified by |
|---|---|---|---|---|
| R-52 | Restore | Restore rows from this computer's own journal that undo hardening started unticked ("LOWERS PROTECTION, not selected"). Undoing hardening lowers protection by definition, so `-Restore -Batch last -Apply`, the example in the help, did nothing, and neither did Select all. 1.3.1 made it worse: R-39 stopped `-Include *` from ticking those rows, which left naming every row as the only way. | Rows of the own journal, trusted and from this computer, start ticked and carry `LOWERS PROTECTION: <check> passes now and would not afterwards.`; the window asks again and the command line counts them in its confirmation (`ConfirmImpact` High). Rows from a change file, another computer or an untrusted line still start unticked. | Seq harness Q3, Q9 (the 1.3.1 default fails both), corpus, Pester in three suites |
| R-53 | Change files | A change file could give an existing autostart value (a Run entry, say) new data in a row that started ticked: only creating such a value counted as lowering protection. | Writing a command to a persistence location is flagged whether it creates the value or changes it. | Pester |
| R-54 | Journal | A line that is not a journal entry was left out without a word, so a damaged or hand-edited journal looked complete. | Counted and written to the log. | Pester |
| R-55 | Journal | Appends were serialized with a named mutex, which is visible to every process on the computer [VERIFIED: https://learn.microsoft.com/dotnet/standard/threading/mutexes, which also recommends protecting such objects because code other than your own can lock them]; a process of any user that creates and holds it first makes every journal write wait 15 seconds and fail, which stops the batch [INFERENCE: from the 1.3.1 code, not run]. A reader holding the file could also make an append fail. | The open file handle is the lock: one writer, readers allowed, the last line read and the new one written through the same handle, flushed to disk. A missing folder fails at once instead of waiting. | Pester (Windows) |
| R-56 | Inventory | Nothing bounded the work done on text an attacker chooses. A registry value holds data of any size [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-element-size-limits] and a standard user owns HKCU Run; .NET patterns run without a time limit unless one is set [VERIFIED: https://learn.microsoft.com/dotnet/api/system.text.regularexpressions.regex.matchtimeout], and Microsoft's guidance for untrusted input is to pass one [VERIFIED: https://learn.microsoft.com/dotnet/standard/base-types/best-practices]. One crafted value could stall a scan. | Command lines are read to 32,767 characters, the most `CreateProcessW` takes [VERIFIED: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw]; every pattern has a 500 ms limit; the rules have a budget per command line and per scan; the payload pattern has bounded runs. Text that could not be judged is flagged (`toolong`, `slowmatch`, `cutshort`, "what it runs was not worked out"), never passed as clean. | Text harness P1, P2, R1, R2, corpus, Pester |
| R-57 | Providers | Task and firewall rule names were handed to cmdlets that treat `*` as a query [VERIFIED: https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/get-scheduledtask; for firewall rules the page says wildcards are accepted in the text and "False" in the parameter table: https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallrule]. An inventory action or a change file naming `*` could have disabled every match. | Looked up, then compared letter for letter; exactly one match or nothing. Setters pipe that object. | Pester (Windows) |
| R-58 | Providers | The audit policy backup also holds per-user settings [VERIFIED: https://learn.microsoft.com/windows-server/administration/windows-commands/auditpol-backup], and the parser kept the last row per subcategory. | Rows whose policy target is a SID are skipped. [SPECULATION: that per-user rows carry the SID in that column; the page does not show the file format] | Pester |
| R-59 | Providers | A missing system tool did not stop the call, and the exit code read afterwards was the previous tool's, which could be 0. | The path is checked first. Every caller passes an absolute path. | Pester |
| R-60 | Inventory | A collector that failed (a query that threw, a part that needs elevation) produced no items, and the checks reading that part reported Pass: no findings looked the same as not looked. The same held for an answer file that could not be read. | Each collector records what it could not read; the checks it feeds report Error with the reason; what was collected before the failure is kept. `tools/pslint.py` rule 19 keeps the table of which collector feeds which check in step with the code. | pslint 19 (seeded), Pester |
| R-61 | Exports | CSV cells hold names, command lines and registry data. A cell starting with `=`, `+`, `-` or `@` is a formula to a spreadsheet [VERIFIED: https://community.owasp.org/attacks/CSV_Injection; https://cwe.mitre.org/data/definitions/1236], so a Run value named for the purpose would run on the desk of whoever opens the report. | One writer, `Export-PlCsv`: every cell quoted, quotes doubled, a leading apostrophe on cells a spreadsheet would run (also after blanks, after a tab or line break, and for the full-width signs), plain numbers left alone. OWASP states that no escaping is reliable in every spreadsheet and that Excel can revive a formula on save and re-open; the README says so and points to JSON. | Text harness C1 to C5, corpus, pslint 20, Pester |
| R-62 | Inventory, snapshots | Policy values named like secrets were shown and saved with their data. | Reported as set, value hidden, for text and binary data; numbers are shown. | Text harness S1, Pester |
| R-63 | Window | "Re-check selected" on an inventory check evaluated it against the inventory of the last scan, so it could never change. | The job collects again exactly the parts those checks need and merges them. | pslint 19, Pester |
| R-64 | Window | The report file name for a batch used the batch id as text, and a change file chooses its batch ids. | Reduced to letters and digits. | Reading; no window test |
| R-65 | Window | An export after a re-check wrote the results of the scan before it. | Re-checked rows replace the scan's rows and the score; reports say that rows were re-checked. | Reading; no window test |
| R-66 | Display | Names, paths, commands, change files and snapshots were shown as they are. U+202E makes `gnp.js` read `sj.png` (ATT&CK T1036.002) [VERIFIED: https://attack.mitre.org/techniques/T1036/002]; a line break in a value forged a line in a detail pane or the log; a zero-width character made two keys look the same. | Shown text has such characters written out as `<U+XXXX>` everywhere it is displayed or exported; the raw value is kept for acting. Direction controls add 35 to an item's score. A key typed the way lists show it is accepted when it fits one setting only. Left alone on purpose: the joiners and direction marks some scripts need (U+200C to U+200F, U+061C), the soft hyphen, variation selectors; tag characters and look-alike letters are not handled. | Text harness T1 to T6, K1 to K6, B1, corpus, command-line harness, Pester |
| R-67 | Snapshots | An area that could not be read when a snapshot was taken was simply absent, so a comparison showed every entry of that area as a difference, or none. Snapshot and journal files of any size were loaded. | Unread areas are recorded with the reason, left out of the comparison on both sides and named under "NOT COMPARED". Size limits: 64 MB for a snapshot, 256 MB for a journal or change file. | Pester |
| R-68 | Apply | The journal's "before" text was the one from the review, also when the setting had changed since. And a change that had been harmless at review time was applied even if the changed setting made it lower protection. | The journal records what was there when the change was made and the result says that it differed. If the change would now lower protection and the review did not warn, it is skipped. | Seq harness Q2, Q3, Q11 (two wrong ports), corpus, Pester |
| R-69 | Firewall | A profile setting written locally while Group Policy keeps another value in force was reported as Applied, or as already compliant when the local value matched. | The value in force is compared after the write and in the "nothing to do" case: `NotEffective` with the reason. | Pester |
| R-70 | Evaluator | A Defender signature age that does not fit a signed 32-bit number raised a conversion error and the check reported Error. [ASSUMPTION: Defender reports 4294967295 when it has no signatures; not found in a Microsoft source] | Parsed as a 64-bit number; an age above 100 years is a Fail with the number shown. | Pester |
| R-71 | Catalog | The pattern that allows per-interface NetBIOS settings from a change file compared case, unlike the registry. A path in another case was refused. | Case-insensitive. | Pester |
| R-72 | Plans | The note for a row that lowers protection said the reason twice. | One sentence. | Pester |
| R-73 | Firewall | "Revert to defaults" asked for `NotConfigured` on every firewall profile setting. For the log size that can never be written: the parameter is a UInt64 [VERIFIED: https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile] and the setter's own cast of the text fails, so the three rows always ended as Failed. For the other settings Microsoft documents `NotConfigured` as valid only when configuring a Group Policy object [VERIFIED: same page]; whether the local store takes it has not been observed, and published output of clean installs shows the firewall switch written out as True [INFERENCE: sample output, not a Microsoft statement], so a revert on a clean computer planned changes and would have replaced an explicit "on" with a missing value. Present since 1.0. It passed three reviews because the combination harness modelled a write as "the value is now what was asked". | The catalog default is 4096 for the log size and True for the switch, the documented defaults for a computer [VERIFIED: same page]. The setter refuses a log size that is not a number, writes the documented default for those two, and for the others tries `NotConfigured` and writes the documented default if the store refuses. The comparison takes the documented default as satisfying a requested `NotConfigured`, never the reverse, so an explicit value is always written. The result says what was written. | Combination harness I15 (the 1.3.1 setter and defaults fail it), I16, Pester |
| B-03 | Tests | The restore tests did not mock the owner check of the journal file, so their result depended on who ran them. | Mocked. | Reading |
| B-04 | Tests | A 1.3.1 test wrapped a comma-returning function in `@( )` and counted one element where there were none. | Fixed; rule B20 covers test files too. | psbugs B20 (seeded) |
| B-05 | Harness | The combination harness accepted any value as written. | I16 checks every simulated write against what its setter converts to or passes on (516,444 writes; 12 seeded wrong values must be refused). I15 models `Set-NetFirewallProfile` from its documentation, with the local store both taking and refusing `NotConfigured`. | The harness itself |

Performance. The same rule as before: each change keeps the old results, and a test compares them.

| ID | Path | Before | After |
|---|---|---|---|
| P-06 | Inventory checks | Each of the 25 checks that read the inventory filtered every item. | One index from check id to items per inventory. |
| P-07 | Change files | The allowlist asked every check for its per-interface rules for each registry value outside the catalog: about 550 lookups per entry. | Built once per runspace. |
| P-08 | CSV | `Export-Csv` on objects built for it. | One pass with a fast path for cells that need nothing; `tests/Measure-Palisade.ps1` times it beside `Export-Csv`. |
| P-09 | Re-check | The results list was searched once per re-checked row. | An index by position. |
| P-10 | Shown text | New in this version, on every row. | Text without such characters, the normal case, costs one scan and no copy. |

New costs, accepted and to be measured on a real machine: every journal entry is flushed to disk before the next change (R-55), which adds a disk flush per applied change; every pattern match carries a time limit (R-56); and re-checking an inventory check collects that part of the inventory again (R-63). `tests/Measure-Palisade.ps1` times the journal append with its flush and the rules with their limits on ordinary and on hostile command lines; with `-Live` it times the whole inventory, of which a re-check repeats a part.

Decided against, with the reason. Re-checking inventory checks automatically after an inventory action: the row says "rescan or re-check to refresh", and a full collection after every action would make acting on several items slow. A Python model of the window's message pump: the task logic was read event by event, and a model of WPF dispatching would test the model. A score for invisible characters other than direction controls, and marking look-alike letters: both need a rule for which scripts are legitimate where, which is detection work and not a correction.

Residual risks for 1.3.2. None of the PowerShell has run, as before; the three suites that replay a corpus are the first thing to run. R-73 rests on documentation for the types and defaults and on sample output for what a clean local store holds [INFERENCE]; the Pester suite mocks the cmdlet, so the first real answer to "does the local store take `NotConfigured`" comes from the smoke test below. That `@( )` around a comma-returned array yields one element, and that `$_` in a `catch` survives a nested `try`, are PowerShell semantics stated from knowledge, not from a run [INFERENCE]; the code no longer depends on either. The apostrophe in CSV cells is the documented compromise, not a guarantee (R-61). A name with an unpaired UTF-16 surrogate is journaled with U+FFFD in its place, because the encoder replaces it; the chain stays valid, but a restore of that entry would not find the original name. Setters other than the firewall one have still never met their cmdlets; I16 checks types, not behaviour.

## 1.3.1: every combination of the command line, plan safety, and speed

Scope: the 1.3 features (profiles, the command line, the new target kinds) and the paths they touch, reviewed three ways. First, a Python model of the pure PowerShell logic, run over every combination that matters. Second, a review by hand of the high-risk paths: dispatch and exit codes, plan ticking, apply, the journal and its exports, profile loading, the 1.3 providers, GUI task handling and the HTML reports (every inserted value goes through the HTML encoder; nothing found there). Third, a performance review of the paths that grow with use.

How it is tested. `tests/cli_harness.py` ports `Get-PlRunMode`, the dispatch in `90_main.ps1`, `Select-PlPlanItems`, the review window's ticking and confirmation, the apply filter, `Select-PlJournalRecords`, `Resolve-PlInventoryActionSpec`, the feature-on-demand lookup, `Get-PlJournalTail` and the profile validator. It checks invariants over 1,966,080 parameter sets (every subset of the 17 mode-selecting parameters, alone and with each of the other 14), 36,864 dispatch states, 6,975 tick selections and window runs, 2,000 journal selections, 20,059 fuzzed profiles (61 of them hand-made type confusion) against an independent oracle, and 400 fuzzed journal files. Two self-checks keep the harness honest: ports of 1.3.0 as shipped must fail in exactly the five invariant classes of the bugs below, and 26 seeded mutants must each be caught. A first version passed with 0 problems because two ports were more correct than the code they modelled; making them faithful is what surfaced R-34 and R-35. PowerShell cannot run here, so the harness writes `tests/cli_corpus.json` (inputs and the model's answers) and `tests/Cli.Tests.ps1` replays it against the real functions: any difference between model and code fails on the first Pester run. Every finding also has a named Pester test. The build runs all of this and also parses every test file.

| ID | Area | Finding | Fix | Verified by |
|---|---|---|---|---|
| R-34 | Command line | `-InventoryAction` split `key=action` at the last `=`, so a key that contains `=` (a Run value named `A=B`), given without its action, was read as key `A` and action `B`, and refused. | The whole text is tried as a key first. | Harness V1, corpus, Pester |
| R-35 | Command line | A text parameter whose value was the word False, in any case, counted as not given. `$v -ne $false` converts `$false` to the text `False` and compares without case, so `-ProfileName False` was dropped without the usual warning. | Booleans are compared as booleans and text by emptiness. | Harness C6, corpus, Pester |
| R-36 | Command line | Without elevation, `-Apply` exited 0 with "Nothing to apply" when every planned change was unticked because its state cannot be read unelevated (audit policy, for example). A script took that for success. | The elevation check now comes before the empty-plan exit: `-Apply` unelevated always exits 3. | Harness C5, Pester (runs the script; unelevated only) |
| R-37 | Apply | Nothing below the review window enforced the plan's own rulings. Restore and replay plans leave unticked what they cannot apply, but Select all ticked rows noted "Value was redacted in the journal" (applying one writes the text `<redacted>` into the value), "cannot create or delete", "recorded state is not set", app reinstall and not reversible. A Blocked row ticked by hand (an allowlist failure) on an intact journal was applied without the untrusted prompt, and `-Include *` ticked the same rows. | Plan items carry CanApply, Blocked and Override. `Invoke-PlPlan` applies only items that pass `Test-PlItemApplicable`, however they were ticked; the window disables every other row's box and asks before any Blocked row; the command line refuses to tick them and names them. | Harness S1 (what the window shows, what it applies, and the apply filter alone), corpus, Pester |
| R-38 | Restore, replay | "Allow entries that fail the allowlist or integrity check" and `-AllowUntrusted` planned those entries ticked, although the help of both said they start unticked. With `-Apply -Confirm:$false` they were applied without being named. A 1.3 test asserted the ticked state. | They start unticked; a tick of the row (and the window's prompt) or `-Include` with the item is needed. The test now asserts the documented behaviour. | Harness S1, Pester |
| R-39 | Command line | `-Include *` ticked rows the window's Select all leaves alone for safety: lockout risk, lowers protection, already configured, unreadable and overrides. | One rule, `Test-PlItemBulkSelectable`, behind both. A row named in `-Include` is ticked like a hand tick; such rows are counted in the confirmation text and warned about. | Harness S1 (Select all and `*` must tick the same rows), corpus |
| R-40 | Command line | Errors in `-ListChecks`, `-ListProfiles`, `-ListToggles`, `-Snapshot` and `-CompareTo` came out as raw exceptions, and those modes ended with `return`, which leaves an earlier `$LASTEXITCODE` in place for a caller in the same session. | Same error path and explicit exit codes as the other modes. | Harness C5, Pester (runs the script) |
| R-41 | Journal | Batch and entry ids are separate GUIDs, so an 8-character prefix can fit a batch and an entry of another batch; the batch silently won. | Refused as ambiguous. | Harness J1, corpus, Pester |
| R-42 | Command line | A journal write failure on the last change, or changes skipped after one, still exited 0. | Exit 2; the summary records the journal failure. | Harness C5, Pester |
| R-43 | Journal | An export gives the slice a fresh, valid chain, and an elevated export is owned by Administrators, so entries that had failed the integrity or owner check came back trusted when the file was read again. | An untrusted entry is exported with a marker inside its hashed text, and an entry with the marker is never trusted, through any number of exports. The marker only lowers trust, so leaving it out of a crafted file gains nothing. | Pester |
| R-44 | Command line | `-ExportJournal` with no journal warned and exited 0. | Error, exit 1. | Pester |
| R-45 | Profiles | A profile file with the id or name of a built-in profile (a changed copy of `strict.json` next to the script) silently replaced it for `-Profile strict`, including in an elevated `-Apply`. | A name or id that fits two profiles is an error that lists both sources; the path picks one. | Pester |
| R-46 | Profiles (latent) | "Recommended first, then Off, then Default" held only between planned changes: when the Recommended check's setting already passed, it planned nothing, and a Default-mode check sharing that setting reverted it. No shipped profile can trigger this: the one shared setting (VBS) has no Default state. | `New-PlPlan` reports every setting it considered, passing or not, and later modes skip them. | Pester (synthetic catalog) |
| R-47 | Providers | The event log provider reported "log not present" for any error, including the access errors Microsoft documents for unelevated `-ListLog` [VERIFIED: https://learn.microsoft.com/en-us/previous-versions/powershell/module/Microsoft.PowerShell.Diagnostics/get-winevent?view=powershell-3.0], which scored a readable-but-denied log as missing. | A log is "not present" only when the Event Log service does not list it (`EventLogSession.GetLogNames`); anything else is shown as an error. | Pester |
| R-48 | Evaluator | A failed `GetKeyProtectors` call returns no protector ids, which the TPM+PIN check read as "no PIN" (a false Warn). | A non-zero return value is an error. | Pester |
| R-49 | GUI | Save as profile with read-only checks selected (Ctrl+A picks them) failed validation with a long list of them. | Read-only checks are left out and counted in the confirmation. | Code review |
| R-50 | Command line | `-OutputPath` with an empty plan (everything already compliant) failed: a `foreach` with no output leaves `$null`, and `@($rows) | Export-Csv` passes it on as one null record. | An empty plan writes the header row. | Pester |
| R-51 | Profiles | The validator accepted `"format": ["palisade.profile/1"]`, `"mode": ["Default"]` and nested lists such as `[["Strict"]]`: a `[string]` cast joins a one-element array, and writing an array to the pipeline unrolls it. The Python mirror rejected them. | Format and mode must be text; profile lists are read without unrolling (`Get-PlJsonArray`). | Corpus (PowerShell must match Python on 300 profiles) |
| B-02 | Tests | The 1.3 TPM+PIN test mocks CIM cmdlets that do not exist in PowerShell 7 on Linux and macOS, where Pester cannot mock a missing command. | Stand-ins for the Windows-only cmdlets in both suites. | Code review |

Performance. The paths that grow with use were reviewed for repeated work and quadratic behaviour; each change keeps the old results, and a Pester test compares them.

| ID | Path | Before | After |
|---|---|---|---|
| P-01 | Journal append | Each append read the whole journal to find the last line's hash, so a batch of n changes on a journal of m lines read n times m lines. | Reads backwards from the end until it holds the last non-blank line (the window grows for long lines). Fuzzed against the old semantics on 400 journals with byte order marks, CRLF, blank lines and lines longer than the window; three mutants. A last line with leading spaces is now read the way the chain check reads it. |
| P-02 | Journal batches | `Group-Object`, which community measurements show slowing sharply with many groups in Windows PowerShell 5.1 [INFERENCE: secondary sources only, for example https://gist.github.com/trackd/fd7c7cb9d25d63e7f78197c71d2bc2e2 (62 s on 5.1, 0.2 s on 7.3 for 30,000 items); no Microsoft source]. | One dictionary pass with the same case-insensitive grouping and order. |
| P-03 | Distinct lists | `Select-Object -Unique`, which compares each item with every kept one, on up to 553 check ids per plan and on every journal record's batch id for each selector. | `Get-PlUniqueStrings` (a hash set, same case-sensitive result and order); journal batch ids are listed once per call. |
| P-04 | Hashing | A new SHA-256 object for every journal line on every read. | One per runspace. |
| P-05 | Profile list | The canonical text of the built-in profiles was rebuilt on every listing. | Built once per process. |

Left as they are, with the reason: the feature-on-demand list is still read in full, because `Get-WindowsCapability -Name` takes an exact identity and has no wildcard support [VERIFIED: https://learn.microsoft.com/en-us/powershell/module/dism/get-windowscapability], and it runs once per scan and only elevated. Journal entries are still parsed one line at a time; parsing in batches would complicate the trust logic for a gain that has to be measured first. `tests/Measure-Palisade.ps1` times all of these on a real machine, with the 1.3.0 tail read, `Group-Object` and `Select-Object -Unique` side by side, and with `-Live` a scan, the inventory, every profile plan and the feature-on-demand list. It changes nothing.

Residual risks for 1.3.1: none of the PowerShell has run yet, as for 1.3; `tests/Cli.Tests.ps1` is the first thing to run, because it shows any difference between the Python model and the code. The model covers the pure logic; the providers, WPF and Windows itself are covered only by the Pester suites and the smoke test. R-47 relies on `EventLogSession.GetLogNames` working without elevation [INFERENCE: it enumerates channel names, which the Event Viewer shows to standard users]. The error id Get-WinEvent raises for a missing log was not confirmed in a primary source, so the fix does not depend on it.

## 1.3: missing settings, profile files, and the command line

Gap review. The catalog was compared row by row with the CIS Windows 11 Enterprise 24H2 list and with Microsoft guidance published since 1.2. Fourteen checks were added (215 curated, 553 in total); `docs/COVERAGE.md` lists them with their sources, and also the settings left out on purpose with the reason (3DES and cipher suite order, Store auto-update, WMIC, CIS Level 2 and privacy rows). Two engine extensions came with them: an EventLog target can switch a log on or off (`prop: Enabled`, `wevtutil sl /e`), and a Feature target can name a feature on demand (VBScript), matched by identity prefix because Windows reports the identity with a version. Windows protected print mode and TPM+PIN are read-only on purpose: turning print protection on uninstalls printers with third-party drivers, and a startup PIN needs the user at the keyboard.

Profiles are files. A `palisade.profile/1` JSON file picks catalog checks and a mode for each, on top of the Essential, Strict or Baseline tags. Nine ship with the script (built in, and copied to `dist/profiles` as examples): Essential, Strict, Microsoft Security Baseline, Home PC, Gaming PC, Developer workstation, Small office, Travel laptop and High security. The Overview tab lists them with any files from the profile folders, shows how many of each profile's checks the last scan found not passing, and previews a profile in the review window before anything changes. "Save as profile" turns a selection of checks into a file. Validation is strict and the same in PowerShell (`Test-PlProfileData`) and Python (`tools/profiles_src.py`), so a file can only select checks the catalog already describes.

Command line. Every control of the window maps to parameters: `-Profile`, `-Check` with `-Mode`, `-Toggle` and `-ToggleOff`, `-InventoryAction`, `-Restore` and `-Replay` with `-Batch`, `-ListProfiles`, `-ListToggles`, `-ListInventory`, `-Journal`, `-ExportJournal`, `-SaveProfile`, plus `-Include`, `-Exclude`, `-Apply` and `-RestorePoint`. Changes print the review preview and need `-Apply`, an elevated session and confirmation (`SupportsShouldProcess`, impact High, so `-WhatIf` and `-Confirm:$false` behave as in any cmdlet). The engine's own cmdlets run with the normal preferences, so `-Confirm` prompts once rather than for every registry write. Exit codes: 0, 1 usage, 2 failed or not effective, 3 elevation needed.

| ID | Area | Finding | Fix | Verified by |
|---|---|---|---|---|
| R-30 | Coverage | PowerShell 7 had no logging check: its policy key is separate, so a machine with Windows PowerShell logging on still ran pwsh unlogged. | LOG-PS7SBL, applied only where PowerShell 7 is installed. | [VERIFIED: about_Logging_Windows] |
| R-31 | Coverage | The firewall default for AllowInboundRules was missing from the effective-value table, so a Public profile left at NotConfigured would have reported NotConfigured as its effective value instead of True. | Added True (rules apply) to `Resolve-PlFwEffective` and the harness model. | Harness I12 for FW-PUBLICSHIELD |
| R-32 | Command line | Relative paths for new outputs went through .NET file APIs, which resolve against the process folder, not the PowerShell location. | Every path parameter is resolved with `GetUnresolvedProviderPathFromPSPath` before use. | Code review |
| R-33 | GUI | The three profile buttons hard-coded Essential, Strict and Baseline, so a new profile needed code. | Profile list fed by files; the buttons are gone. | pslint rule 14 and 18 |

What holds this in place: lint rule 18 fails the build when a button or option of the window has no command-line form, or names a parameter the script does not have (confirmed with seeded defects); harness invariant I14 checks that every shipped profile validates, that every Default or Off entry has that state somewhere, and that each profile plans changes on a stock system; the profile validator rejects read-only checks, unknown checks, unknown fields and modes a check lacks (confirmed with ten negative cases); Pester covers profile loading, saving, planning and status, 2,048 combinations of the mode-selecting parameters, plan ticking, journal and inventory selection, capability states, event log enablement and the TPM+PIN evaluator.

Residual risks for 1.3: none of the new PowerShell has run yet (see "Not done" in the README). The Task Scheduler log being off by default is an inference from Microsoft Q&A and the Task Scheduler UI, not a Microsoft page. The WPP policy value name comes from CIS, not Microsoft, which is one reason that check is read-only. NET-DOTNETTLS writes the WOW6432Node values even on 32-bit Windows 10, where they are harmless but unused. Profile names that match a built-in profile resolve to the file in the profile folders first (fixed in 1.3.1, R-45).

## 1.2: side effects for every option, and two builds

Every one of the 539 checks now carries two short texts: what it does, and the side effects people may notice once it is applied (for read-only checks, what fixing the finding involves). They come from `tools/effects_src.py`, are written in our own words, and each is tagged by basis. 252 notes are verified: the side effects were checked against the Microsoft pages they cite (39 pages, among them the ASR rules reference, SMB signing and SMB hardening, network protection, controlled folder access, memory integrity, LSA protection, Kernel DMA Protection, Credential Guard, Point and Print KB5005652, the print RPC changes, Enhanced Phishing Protection, the Remote Desktop, power, Windows logon, BitLocker, WinRM, Defender, firewall and VBS policy references, command-line process auditing and PowerShell logging). 287 are inferred from how the setting works and say so in the detail pane. The 136 Internet Explorer baseline settings get notes from keyword rules, the 23 user rights get notes computed from which principals lose the right compared with the Windows default, and the baseline settings that duplicate a curated check reuse its note. [VERIFIED: the per-note sources in the catalog; INFERENCE: everything tagged INFERENCE]

The GUI shows the text in the detail pane (What it does, Side effects you may notice, Before you apply with the undo path, Why it matters, sources), as row tooltips on the Overview, Security settings, Quick hardening and review grids, in the Quick hardening side-effects column, and in the review dialog's note box. Running & persistence actions, restores and replays carry their own side-effect text. Every button, check box and drop-down has a tooltip. Reports and the risk catalog export carry the same columns.

Palisade now ships as two builds of one code base. `dist/Palisade.Source.ps1` is the commented build: all 298 functions open with comment-based help (a synopsis, the earlier explanatory comment as the description, and all 432 parameters), and each source file opens with an overview. `dist/Palisade.ps1` is the production build: the same text with comments and blank lines removed (1,353,965 to 1,260,808 bytes; two thirds of either file is the embedded catalog). Comments are located with the tree-sitter PowerShell parser rather than a regex, so a `#` inside a string, a here-string (XAML, CSS, JSON) or a URL is never touched, and lines inside multi-line strings are kept byte for byte. The build refuses any comment that does not start at a token boundary (all 463 do), because PowerShell reads a `#` glued to a word, as in `a#b`, as part of that word, and the syntax comparison leaves comments out and could not catch such a removal.

| ID | Area | Finding | Fix | Verified by |
|---|---|---|---|---|
| R-28 | ASR | The JavaScript/VBScript rule's note said warn mode is not supported and its accepted values excluded Warn. Microsoft lists only the LSASS and Office code-injection rules as unsupported in warn mode. [VERIFIED: https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction] | Note corrected; Warn (6) now passes for that rule, as for the other Strict rules. | Catalog rebuild, harness |
| R-29 | GUI | Users saw an impact level and one short note, but not what a setting does or what it changes for them, and the review dialog showed nothing about it. | Side-effect text in results, plans, the detail pane, row tooltips and the review dialog. | Pester, harness I13, lint rule 15 |
| B-01 | Build | One build only; few functions documented (27 of 292 had a comment). | Commented source build plus compact production build, proven equivalent. | tree-sitter at build time, PowerShell tokenizer in Pester, lint rules 16 and 17 |

New checks that hold this in place: the catalog build rejects a check without a note, a note that is generic, not ASCII, or uses dash characters, and a VERIFIED note without an https source; harness invariant I13 checks every note and the tooltip built from it; lint rule 15 requires a tooltip sentence on every button, check box and drop-down and a `{Binding Tip}` row tooltip on the four check and plan grids; rule 16 requires comment-based help with a synopsis on every function of the source build; rule 17 allows only the script help block and the build notice as comments in the production build, and no blank lines outside here-strings. Each rule and the invariant was confirmed by seeding a defect and watching it fail. The two builds parse to identical syntax trees apart from comment nodes (239,929 nodes compared at build time); the Pester suite repeats the comparison with PowerShell's own tokenizer and checks every function's help with `GetHelpContent()`.

Residual risks for 1.2: inferred notes are judgment, not documentation, and side effects depend on what else runs on a machine, so the text says "may" and names typical cases rather than promising outcomes. Notes describe current Windows 11 behavior; some differ on Windows 10 (for example SMB signing defaults). The WPF tooltip style and the new detail layout have not been seen on screen yet; the smoke test below covers them.

## How it was checked

PowerShell could not run in the build environment, so the review combined four methods that do not need it, and wrote Pester suites for the rest.

| Method | What it covers | Result |
|---|---|---|
| `tools/pslint.py` on the assembled script | 14 rules: undefined functions, unknown parameters, XAML names and resources, icon glyphs, catalog function references, risky patterns, and wiring (every button has a handler, every background job the GUI starts is handled by the worker, every message the engine sends is handled by the GUI, and the reverse) | 0 findings; 27 buttons, 10 jobs and 12 message types wired. Each rule added in 1.1 caught seeded defects (15 mutations). |
| `tests/combo_harness.py` | A line-by-line Python port of the evaluation engine, run over 539 checks x 192 OS variants (82,740 target and OS combinations) against 12 invariants, including 60,780 harden, restore and replay round trips from the stock state | 0 problems. Seeded regressions for I4, I9, I10, I11 and I12 were each detected. |
| `tests/test_rules.py` | Inventory heuristics: 136 corpus assertions (command lines, paths, LOLBins, RMM tools) plus 285 obfuscated variants of every command line (upper case, Unicode dashes, tabs, empty quotes, carets) | 421 of 421 pass. |
| Benchmark cross-check | `tools/measure_coverage.py` against the Microsoft 25H2 baseline, CIS Windows 11 24H2 and DISA Windows 10 STIG lists | Found R-21 and R-22 below. |
| Pester 5 suites | `tests/Palisade.Tests.ps1` and `tests/Combinations.Tests.ps1`: every check through plan, apply, verify, journal, restore and replay against an in-memory provider; lockout guards; journal failure handling; all 256 combinations of command-line parameters; journal tampering (edit, delete, reorder, insert, garbage, truncated tail); the engine caches; the obfuscated variants; on Windows, both windows loaded in WPF with every control and icon present | Parsed with tree-sitter and every referenced function exists. Not executed: run them first on Windows (commands below). |

## Correctness findings (all fixed)

| ID | Area | Problem in 1.0 | Fix in 1.1 | Verified by |
|---|---|---|---|---|
| R-01 | ATT&CK mapping | 26 mappings used IDs that ATT&CK v19 revoked (the T1562 Impair Defenses sub-techniques and T1070.001). | Remapped to their v20.1 replacements; the catalog build now fails on any revoked or unknown ID. | Catalog validation against the pinned v20.1 list [VERIFIED: enterprise-attack-20.1.json] |
| R-02 | PowerShell 7 | `ConvertFrom-Json` in PowerShell 7 turns ISO-8601 strings into DateTime objects, so journal times and any string value that looks like a date changed type when read back. | `ConvertFrom-PlJson` keeps strings as strings (`-DateKind String` on 7.5+, Newtonsoft `DateParseHandling.None` before that). | Pester [VERIFIED: https://learn.microsoft.com/powershell/module/microsoft.powershell.utility/convertfrom-json] |
| R-03 | "Vs default" column | Firewall profiles at their Windows default showed "Changed" (local value NotConfigured against an effective value), and unconfigured ASR rules showed "Unknown". | `Get-PlDefaultEffective` compares effective values for every kind. | Harness I4, Pester |
| R-04 | Registry compare | Binary data (stored as base64 text) compared case-insensitively, so two different values could compare equal; MultiString relied on PowerShell array comparison. | Ordinal comparison for String, ExpandString, Binary and MultiString. | Pester |
| R-05 | Restore | Defender preferences, SMB, security policy, audit, event log size and firewall profiles have no "not set" state; restoring a recorded "not set" could write 0. | `Set-PlTargetState` refuses it; restore and replay skip the item with an explanation. | Harness I9, Pester |
| R-06 | Quick Assist (Appx) | Package detection counted any output line as "present", including the error text of a failed query (standard error is merged into the output), and could not tell a failed query from an absent package. | Requires elevation, checks the exit code, and only counts a package full name that starts with `<name>_`. | Code review |
| R-07 | Optional features | Each feature target queried the feature list separately. | One enumeration per scan when elevated, with a per-feature fallback. | Code review |
| R-08 | Third-party firewall | With another firewall registered, the Windows Firewall checks failed and offered changes that do nothing. | Those checks report Not applicable. | Harness (firewall variants) |
| R-09 | Local Administrators | Microsoft Entra ID role SIDs (S-1-12-1-...) were reported as orphaned accounts on Entra-joined devices. | Recognised and listed as expected. | Code review [VERIFIED: https://learn.microsoft.com/entra/identity/devices/assign-local-admin] |
| R-10 | BitLocker on Home | The BitLocker WMI class does not exist on Home, so the check errored. | Reports that only Device Encryption is available. | Code review |
| R-11 | Boot configuration | Ransomware pre-staging (recovery disabled, boot failures ignored) was not detected. | PLAT-BCD flags `recoveryenabled No` and `bootstatuspolicy IgnoreAllFailures` (T1490). | Code review [VERIFIED: https://attack.mitre.org/techniques/T1490/] |
| R-12 | AMSI providers | Providers were listed but not verified. | Each provider DLL must exist and be validly signed. | Code review |
| R-13 | Services | Stopping a service silently stopped its running dependents. | The plan note and the log name them. | Code review |
| R-14 | Quick toggles | A switch was clickable whenever any mode existed, so it could be clicked in a direction with no defined target state. | Clickable only in a direction that has one. | Code review; harness I5 checks that every toggle has both directions or is documented as one-way |
| R-15 | Plan evaluation | The review dialog and the weakening check judge desired states directly; a service change without a Status (RA-WINRM) evaluated as Fail, and a firewall profile without an Effective value as Warn. | `Get-PlStateForEval` and effective-value resolution for planned states. | Harness I10 (found RA-WINRM) |
| R-16 | Plans | Checks that share a setting (VBS for HVCI and Credential Guard; baseline settings) were planned twice. | Each setting is planned once. | Pester |
| R-17 | Pester suite | Data-driven tests loaded their cases in `BeforeAll`, so Pester 5 discovered zero cases and the per-check tests ran nothing. | Cases load in `BeforeDiscovery`. | Pester discovery rules [VERIFIED: https://pester.dev/docs/usage/data-driven-tests] |
| R-18 | Signature cache | Cached by path only, so a binary replaced during a GUI session kept its old verdict; relative paths were looked up. | Keyed by path, size and last-write time; relative paths are treated as missing. | Code review |
| R-19 | Reports | LastBoot was serialized as a DateTime object (`\/Date(...)\/` in 5.1). | ISO-8601 UTC string. | Code review |
| R-20 | Inventory | Policy values that were not on the "weakening" list were skipped, so the inventory could not show which policies differ from a stock install. | Every value under the Policies keys is listed as not default. | Code review |
| R-21 | Baseline pack | Generated checks trusted the transcription's "default value" column to pass an unset value. That column is not reliable: it gives 1 for Allow Windows Ink Workspace where Microsoft documents 2, so an unconfigured machine passed. 27 other generated settings passed while unset. | A generated setting passes only when its value is set, the way Policy Analyzer compares a baseline (new harness invariant I11). | Harness I11 with a seeded regression; Pester [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsinkworkspace] |
| R-22 | Baseline pack | Generated checks compared with "=" only. A machine hardened beyond the baseline (CIS: minimum SMB 3.1.1 and SMB client encryption required; STIG: Ink Workspace off) failed, and the Microsoft baseline profile would have lowered those values. | Stricter values are accepted for those four settings (documented per setting), and any baseline change that would replace a configured, non-default value starts unticked as "ALREADY CONFIGURED". | Benchmark cross-check, Pester [VERIFIED: https://techcommunity.microsoft.com/t5/microsoft-security-baselines/windows-11-version-24h2-security-baseline/ba-p/4252801] |
| R-23 | Review dialog | "Select all" also ticked restores flagged "LOWERS PROTECTION" and items whose current state was unreadable, contrary to the documented behaviour. | It now skips every item that starts unticked for safety. | Code review |
| R-24 | Snapshots | The snapshot read the Policies keys but not `...\CurrentVersion\Policies` (UAC, Explorer and system policies), so drift there was missed. | Included; their Windows defaults cancel out against the reference. | Code review |
| R-25 | Test tooling | The suites asked only for Pester 5.0 or later, so `Install-Module Pester` would now install Pester 6 (released July 2026), which changes mocking and discovery. | The test files require Pester 5.5 to 5.x and the commands pin it. | [VERIFIED: https://www.powershellgallery.com/packages/Pester/6.0.1; MaximumVersion in #Requires: https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_requires] |
| R-26 | Log tab | The log box was trimmed using `TextBox.LineCount`, which is -1 while the Log tab is not shown, so the text grew without limit in long sessions and every line forced a layout pass. | Lines are buffered, written once per UI tick and counted by Palisade. | [VERIFIED: https://learn.microsoft.com/dotnet/api/system.windows.controls.textbox.linecount] |
| R-27 | Command line | Parameters that do not apply to the chosen mode (`-Format` without `-ListChecks`, `-SkipInventory` with the window, `-OutputPath` with `-Snapshot` alone) were silently ignored. | `Get-PlRunMode` decides the mode in one place and the ignored parameters are reported as warnings. | Pester, all 256 combinations |
| D-01 | Documentation | `COVERAGE.md` reported 142 referenced ATT&CK techniques by also counting parents of referenced sub-techniques. | Recomputed with exact IDs: 122. | Recomputed from the STIX bundle |

## Safety changes

| ID | Change |
|---|---|
| S-01 | Lockout guard: disabling Remote Desktop or stopping its services from an RDP session, stopping WinRM from a remoting session, and disabling the account you are signed in with (matched by SID) start unticked as "LOCKOUT RISK". |
| S-02 | Restore and replay items that would lower protection (a passing setting would fail, or a removed autostart entry, disabled service, task or firewall rule would come back) start unticked as "LOWERS PROTECTION". |
| S-03 | Before a batch changes anything, Palisade checks that the journal can be written; if not, nothing is applied. |
| S-04 | If a journal write fails mid-batch, the batch stops and the remaining items are marked Skipped, so no change goes unrecorded. |
| S-05 | Services that would be stopped as dependents are named in the plan and the log. |
| S-06 | Microsoft baseline changes that would replace a configured value start unticked as "ALREADY CONFIGURED"; "Select all" skips S-01, S-02 and S-06 items, and applying any of them asks again. |

## Performance changes

| ID | Change | Expected effect |
|---|---|---|
| P-01 | The GUI keeps one worker runspace and loads the engine into it once, instead of creating a runspace and re-parsing the 1 MB script for every task. | Each task after the first starts without the engine load. [INFERENCE: not timed; Windows was not available] |
| P-02 | Authenticode checks for processes, services and drivers run in a runspace pool before the collectors need them. | Signature verification, the slowest part of the inventory, runs in parallel. [INFERENCE] |
| P-03 | Signature results are cached per file version (path, size, last-write time). | Re-scans in one session skip unchanged files. |
| P-04 | The software inventory reads each uninstall key once instead of once per value. | One registry call per installed program instead of seven. [VERIFIED: 1.0 source] |
| P-05 | The user-writable ACL test is memoized per path for the scan. | Paths shared by many services and tasks are evaluated once. |
| P-06 | The search boxes on the Security settings, Running and Compare tabs filter after a short pause in typing instead of on every keystroke. | No grid refresh per character. |
| P-07 | Optional features are enumerated once per scan (R-07). | One DISM query instead of one per feature target. |
| P-08 | The catalog (about 670 KB of JSON with the baseline pack) and the inventory rules are parsed once per runspace. Before, the GUI worker parsed them again for every task, because each task resets the engine state. | Plan, apply, re-check and toggle tasks start without a catalog parse; the Pester suites, which reset state for every test, parse it once per file. [INFERENCE: not timed] |
| P-09 | A failing slow provider is cached for the scan as well as a working one: Defender preferences and status, the service table, audit policy and security policy. | When Defender is removed or its service is stopped, one failed query per scan instead of one for each of the 73 checks that depend on Defender. |
| P-10 | The parallel signature check now also covers scheduled task programs and firewall rule programs. | The two largest remaining serial signature loops run in parallel. [INFERENCE: typically 100 or more task actions] |
| P-11 | At the end of a scan the results grid is bound to a new collection in one step instead of being cleared and refilled. | One view refresh instead of 539 change events on the UI thread. |
| P-12 | Log lines are written to the Log tab once per UI tick (R-26). | One text layout per tick instead of one per line during a large apply. |
| P-13 | Filter search text is built with a foreach loop and a direct note property instead of a pipeline and Add-Member. | The first search after a scan, which builds it for every item, is cheaper. [VERIFIED: https://learn.microsoft.com/powershell/scripting/dev-cross-plat/performance/script-authoring-considerations] |

## Residual risks

- Nothing has executed on Windows yet. The engine, GUI and Pester suites are verified statically and through the Python port, which mirrors the PowerShell semantics line by line but is not the PowerShell runtime. The first run should be the smoke test below on a disposable VM.
- The baseline pack comes from a secondary source (the HardeningKitty transcription). R-21 removed the dependency on its defaults, and R-22 covers the stricter values found by comparing three lists, but other transcription errors in recommended values are possible. Microsoft's GPO backup in the Security Compliance Toolkit is the authoritative source for an audit. [ASSUMPTION: the transcription matches Microsoft's values except where noted]
- Registry types for generated settings are inferred: a number becomes REG_DWORD and text REG_SZ, unless the value already exists, in which case its type is kept.
- Performance effects are reasoned, not measured. Timing a scan and an apply before and after on the same VM (the GUI status bar shows each task's duration) would confirm them.
- Not optimized, on purpose: the journal is still parsed one line at a time when it is loaded (a batched parse would be faster for journals with thousands of entries, but it is integrity code and the gain is small at normal sizes).

## Smoke test on a Windows VM

Run elevated in a disposable Windows 11 VM with a checkpoint. The suites need Pester 5: Windows PowerShell 5.1 ships 3.4, and Pester 6 (on the Gallery since July 2026) changes mocking and discovery, so the commands pin 5.x.

```powershell
Install-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999 -Scope CurrentUser -Force -SkipPublisherCheck
Import-Module Pester -MinimumVersion 5.5.0 -MaximumVersion 5.999.999
Invoke-Pester -Path .\tests -Output Detailed
.\dist\Palisade.ps1 -NoGui -OutputPath C:\Reports
.\dist\Palisade.ps1 -Snapshot C:\Ref\this-vm.json
.\dist\Palisade.ps1 -CompareTo C:\Ref\this-vm.json -OutputPath C:\Reports
.\dist\Palisade.ps1
.\dist\Palisade.Source.ps1 -NoGui -OutputPath C:\Reports\source-build
```

For 1.10.0, on a VM you can throw away. The first three lines only read. The `reg add` lines are the commands of Atomic Red Team T1547.001 tests 18 and 19 and change the VM; the last two lines put it back.

```powershell
Invoke-Pester -Path .\tests\Watched.Tests.ps1 -Output Detailed
.\dist\Palisade.ps1 -Snapshot C:\Ref\this-pc.json       # note how long it takes: it now reads services, drivers and tasks with their signatures
.\dist\Palisade.ps1 -NoGui -OutputPath C:\Reports      # on a clean VM, PERS-ASEP and PERS-WINLOGON should pass; whatever they list is a wrong default to report
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd" /f /v StartupPrograms /t REG_SZ /d "calc"
reg add HKLM\System\CurrentControlSet\Control\BootVerificationProgram /v ImagePath /t REG_SZ /d "C:\Program Files\Internet Explorer\iexplore.exe"
.\dist\Palisade.ps1 -NoGui -OutputPath C:\Reports      # PERS-ASEP: Fail, "Remote Desktop session program: calc" and "Boot verification program", both High
.\dist\Palisade.ps1 -CompareTo C:\Ref\this-pc.json -OutputPath C:\Reports   # area StartupKey: StartupPrograms Changed, ImagePath Only here
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\Wds\rdpwd" /f /v StartupPrograms /t REG_SZ /d "rdpclip"
reg delete HKLM\System\CurrentControlSet\Control\BootVerificationProgram /f
```

In the window, elevated: open the category Lockdown (opt-in) on Security settings. Expected: six rows that read Info, each with an empty Hardened box. Tick LOCK-RUNLIST and apply. Sign out and in again. Expected, if Windows honours the policy: the Windows Security tray icon and OneDrive do not start by themselves. If they do start, the policy is not honoured on this Windows and the lock is worth nothing: report it. Untick the box to remove the two values.

On the PC you want to know about, with the snapshot of a clean installation of the same Windows: `.\dist\Palisade.ps1 -CompareTo C:\Ref\win11-clean.json -OutputPath C:\Reports`, then read the rows of the areas StartupKey and StartupItem in the HTML report. Those rows are the drift from a default Windows.

For 1.9.0, run the suites first: they are the only place the new handlers have met WPF. The two blocks of tests only read; the steps in the window after them change the VM and put it back.

```powershell
Invoke-Pester -Path .\tests\Items.Tests.ps1 -Output Detailed
Invoke-Pester -Path .\tests\Combinations.Tests.ps1 -FullNameFilter '*the switch of its row*', '*no row has a switch*', '*toggle*' -Output Detailed
.\dist\Palisade.ps1 -Check NET-LLMNR                 # preview only: what ticking LLMNR would write
.\dist\Palisade.ps1 -Check NET-LLMNR -Mode Default   # preview only: what unticking would write
.\dist\Palisade.ps1
```

In the window, elevated, after the scan: on Security settings find NET-LLMNR and tick its Hardened box. Expected: a review titled "Set to the recommended value: NET-LLMNR" with the one change selected and the keyboard on Apply; Enter applies; no summary box; the window stays on the tab, the status bar says "Applied and verified: 1 change(s), NET-LLMNR. ...", and a moment later the box is ticked and the row still selected. Untick it: the review, then the question about lowering protection, then the box is clear again. Double-click another failing row and press Esc in the review: the status bar says nothing was changed. Point at a greyed box (PRIV-UAC, AV-RTP or a check Palisade only reads) and read why it is greyed. Press Alt+Enter on a row: its details window. Right-click a failing row: the first entry is bold and is the recommended value. On Quick hardening, WinRM off and UAC on should be greyed with a reason once they pass. Then the report that started this: open PERS-ASEP (Startup locations that are normally empty or fixed). With findings, "Show the flagged items" must bring Running & persistence to the front with exactly those items selected and counted in the status bar; without findings the command is greyed and the sentence beside it says the last scan flagged nothing. If it does anything else, the status of the check, what the status bar said and the Log tab are what is needed to find it. Last, on Overview, double-click a category, and after "Harden selected..." with two rows look at the Changes tab: the new batch is selected.

For 1.8.0, look before anything else: this version redraws every control. Everything in this block only reads.

```powershell
Invoke-Pester -Path .\tests\Palisade.Tests.ps1 -FullNameFilter 'Themes*', 'Window definitions*' -Output Detailed
Invoke-Pester -Path .\tests\Items.Tests.ps1 -FullNameFilter 'The windows*' -Output Detailed
.\dist\Palisade.ps1 -About | Select-Object Version, Theme
.\dist\Palisade.ps1 -Theme Light
.\dist\Palisade.ps1 -Theme Graphite
.\dist\Palisade.ps1 -Theme Classic
.\dist\Palisade.ps1                      # follows Settings > Personalization > Colors > Choose your mode
.\dist\Palisade.ps1 -Theme Graphite -NoGui -SkipInventory   # a warning that -Theme is ignored, then a scan
```

In Light and in Graphite, a screenshot of each of these is worth more than a description: the Overview tab after a scan; Security settings with a row selected, a column sorted and the list scrolled; an open combo box; a tooltip; the context menu of a row; the review dialog of a profile; the details window; About; the window maximized (Graphite: is anything cut off at the edges, is there a gap); the window with keyboard focus moved by Tab across the header buttons, a check box, a tab and a list. Then switch the Theme box (bottom right) between the three choices with a scan running. Under Settings > Accessibility > Contrast themes, start it again: it should come up with the Windows controls and the colours of that theme. Classic should look like 1.7.0, apart from the grey background of the dialogs.

For 1.7.0, everything in this block only reads:

```powershell
.\dist\Palisade.ps1 -About
(.\dist\Palisade.ps1 -About).Sha256 -eq (Get-FileHash .\dist\Palisade.ps1 -Algorithm SHA256).Hash.ToLower()   # True
.\dist\Palisade.Source.ps1 -About | Select-Object Version, Build                                              # commented source build
.\dist\Palisade.ps1 -About -ListChecks -Apply                                                                  # About, and two warnings
Invoke-Pester -Path .\tests\Palisade.Tests.ps1 -FullNameFilter 'About*', 'Batch rows*', 'Command line*' -Output Detailed
Invoke-Pester -Path .\tests\Items.Tests.ps1 -FullNameFilter 'The windows*' -Output Detailed
powershell.exe -NoProfile -Command "`$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'; Invoke-Expression (Get-Content -Raw .\dist\Palisade.ps1)"
```

The last line should end with "Palisade cannot run here: PowerShell runs this script in ConstrainedLanguage mode" and nothing else; it is the only way to see that reason on a PC without an application control policy, and it has not been tried. Then in the window: press About (top right), compare the SHA-256 with the hash file of the release, press Copy and paste the text somewhere; replace the script file with another copy while the window is open and open About again, which should add a note that the file has changed. On the Changes tab a batch with a failed change is red now.

For 1.6.0, run the new suite before anything else, on a VM. The first command starts and ends five `ping.exe` processes; the rest of the suite changes nothing outside a temporary folder. The block after it changes the VM (a share, a Startup file, a process) and puts back what can be put back:

```powershell
Invoke-Pester -Path .\tests\Actions.Tests.ps1 -Output Detailed
Invoke-Pester -Path .\tests\Software.Tests.ps1, .\tests\Items.Tests.ps1 -Output Detailed
New-Item -ItemType Directory C:\PalisadeTest | Out-Null; New-SmbShare -Name PalisadeTest -Path C:\PalisadeTest -ReadAccess Everyone | Out-Null      # changes the VM
Set-Content -Path "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\palisade-test.cmd" -Value '@echo test'                              # changes the VM
Start-Process notepad.exe
.\dist\Palisade.ps1 -ListInventory | Where-Object { $_.Action -in 'End process', 'Stop sharing', 'Move to quarantine' } | Format-Table Kind, Name, Spec -Wrap
.\dist\Palisade.ps1 -InventoryAction 'Share|PALISADETEST=Stop sharing'                         # preview only
.\dist\Palisade.ps1 -InventoryAction 'Share|PALISADETEST=Stop sharing' -Apply -Confirm:$false  # changes the VM
.\dist\Palisade.ps1 -Journal | Select-Object -First 2
Remove-Item C:\PalisadeTest
```

Then in the window, on Running & persistence: open the notepad.exe row and use "End process..."; open `palisade-test.cmd` and use "Move to quarantine...", then restore that entry on the Change journal tab and delete the file by hand; open a `svchost.exe` row and read why it has no such command. On a Windows 10 VM, MSB-10713 and MSB-11034 should read "Not applicable" with the release they need.

For 1.5.0, start with the two new suites, then look at a clean VM (everything here only reads, except the three lines marked):

```powershell
Invoke-Pester -Path .\tests\Watched.Tests.ps1, .\tests\Software.Tests.ps1 -Output Detailed
.\dist\Palisade.ps1 -NoGui -OutputPath C:\Reports      # on a clean VM, PERS-ASEP, PERS-TASKS, EXEC-STOREAPPS should pass or list only what you installed
.\dist\Palisade.ps1 -ListInventory -OutputPath C:\Reports\inventory.csv
Select-String -Path C:\Reports\inventory.csv -Pattern 'Active Setup|Network provider|StoreApp'
reg add HKCU\Environment /v UserInitMprLogonScript /d C:\Users\Public\x.bat /f      # changes the VM: a test value
.\dist\Palisade.ps1 -NoGui -OutputPath C:\Reports      # PERS-ASEP: Fail, one High item "Logon script"
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v odd /d "C:\Users\Public\a|b.exe" /f      # changes the VM: the R-77 value
.\dist\Palisade.ps1 -NoGui -OutputPath C:\Reports      # the scan finishes; PERS-RUNKEYS lists the entry and reports no error
reg delete HKCU\Environment /v UserInitMprLogonScript /f; reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v odd /f      # changes the VM: clean up
```

In the window, open the "Logon script" row before deleting the value and use Remove value, then restore it from the Changes tab.

For 1.3, also run these (each one only previews unless it says -Apply):

```powershell
.\dist\Palisade.ps1 -ListProfiles | Format-Table Id, Name, Checks, Valid
.\dist\Palisade.ps1 -Profile travel
.\dist\Palisade.ps1 -Profile travel -WhatIf -Apply
.\dist\Palisade.ps1 -Toggle 'Task Scheduler history on' -Apply -Confirm:$false
.\dist\Palisade.ps1 -Journal | Select-Object -First 3
.\dist\Palisade.ps1 -Restore -Batch last -Apply -Confirm:$false
.\dist\Palisade.ps1 -ListInventory | Select-Object -First 10
.\dist\Palisade.ps1 -SaveProfile $env:TEMP\two.json -Check NET-LLMNR,NET-MDNS; .\dist\Palisade.ps1 -Profile $env:TEMP\two.json
```

For 1.4.0, run the suite that builds the windows first, then the ones that replay a corpus (after 1.4.0 they can find their functions, see R-74), then try the window by hand. The last block changes one policy value and one scheduled task of the VM and puts both back:

```powershell
Invoke-Pester -Path .\tests\Items.Tests.ps1 -Output Detailed
Invoke-Pester -Path .\tests\Cli.Tests.ps1, .\tests\Sequences.Tests.ps1, .\tests\Text.Tests.ps1 -Output Detailed
Invoke-Pester -Path .\tests\Combinations.Tests.ps1, .\tests\Palisade.Tests.ps1 -Output Detailed
.\dist\Palisade.ps1
```

In the window: on Security settings double-click NET-LLMNR, read the sentence beside "Set to the recommended value...", choose it, apply the review, then open the row again (the command is now unavailable with the reason "Already at the recommended value.") and choose "Set to the Windows default...". Press Enter on a row, then Enter again: nothing changes. Right-click a row, then press the Menu key or Shift+F10 on another. Select three rows with Ctrl, right-click one of them: the menu offers the toolbar's commands for the selection. Double-click UPD-RECENT: it offers "Open Windows Update" and no write. On Running & persistence, disable a task you can spare from its row, open the row again, and enable it: the review marks it LOWERS PROTECTION and asks once more.

For 1.3.2, run the three suites that replay a harness corpus first, then the two cases this version changed most (the last five commands change the firewall log settings of the VM and leave them at the Windows default):

```powershell
Invoke-Pester -Path .\tests\Cli.Tests.ps1, .\tests\Sequences.Tests.ps1, .\tests\Text.Tests.ps1 -Output Detailed
Get-NetFirewallProfile -PolicyStore PersistentStore | Format-List Name, Enabled, DefaultInboundAction, AllowInboundRules, LogBlocked, LogMaxSizeKilobytes
.\dist\Palisade.ps1 -Check FW-LOGDROP -Apply -Confirm:$false
.\dist\Palisade.ps1 -Restore -Batch last
.\dist\Palisade.ps1 -Restore -Batch last -Apply -Confirm:$false
.\dist\Palisade.ps1 -Check FW-LOGDROP -Apply -Confirm:$false
.\dist\Palisade.ps1 -Check FW-LOGDROP -Mode Default -Apply -Confirm:$false
.\tests\Measure-Palisade.ps1 -Live
```

The second command shows what the local firewall store of this build holds. The restore preview (fourth command) must show every row ticked, with `LOWERS PROTECTION` in the note, and the fifth must undo the batch (R-52). The seventh must end without a failed row (R-73): a result line says "Written as ..." where the documented default was written in place of `NotConfigured`, and the log has a warning if the store refused `NotConfigured`. Open a CSV report in a spreadsheet and check that no cell is run as a formula (R-61). `auditpol /backup /file:C:\Reports\audit.csv` shows whether per-user rows carry a SID in the second column (R-58).

In the window, check the profile list on the Overview tab (counts fill in after a scan), preview a profile, load `$env:TEMP\two.json` with Load profile file, and save two selected checks with Save as profile.

In the GUI, run a scan, hover over a check to see its tooltip and read its detail pane, turn one quick toggle on and off (the review dialog's note box shows what the change does and its side effects), apply one Microsoft baseline setting, then restore it from the Changes tab and confirm the journal shows "Integrity OK". The comparison right after the snapshot should report no differences other than volatile values, and the two headless reports (production and source build) should list the same results.

The Python checks run anywhere:

macOS (zsh/bash):
```bash
python3 tools/build.py && python3 tests/test_rules.py && python3 tests/combo_harness.py
```

Windows (PowerShell 7):
```powershell
python tools\build.py; if ($LASTEXITCODE -eq 0) { python tests\test_rules.py; python tests\combo_harness.py }
```

Linux (bash): identical to macOS.

Linux (fish):
```fish
python3 tools/build.py; and python3 tests/test_rules.py; and python3 tests/combo_harness.py
```
