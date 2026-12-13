# Windows 11: the Windows 10 work of 1.22.0 and 1.23.0, to do again

A brief for the session that works on Windows 11 (branches `claude/win11-*`). The Windows 10 session did the work below for Windows 10, release 1607 to 22H2, on a Windows 10 Pro 22H2 VM. Each part says what was done there, where to find it, and what the same work is on Windows 11. Read `docs/REVIEW.md` (sections 1.22.0 and 1.23.0, R-228 to R-241) for the detail and the sources.

Start from main after PR #20 and the PR of the VM test kit (`claude/win10-vmkit`) are merged. The engine work is shared: what Windows 10 got in the engine, Windows 11 has too. What is left is the catalog, the models and the tests for Windows 11, and the live checks on a Windows 11 PC.

## The owner's rules (apply as they are)

1. **A check that cannot apply shows N/A, greyed, with a reason that names what is missing**: the release that brought the setting and the build of this PC, the edition, management, or the component not installed. It is never hardened, never in a plan or profile, not in the score, and its commands are greyed with the reason. Owner's words: "if a feature does not exist for the version of windows 10 in play that it is not shown and hidden or greyed out with a note version mismatch or missing installed feature".
2. **A missing component**: "Pass (not installed) if a security risk or issue otherwise N/A for audit reasons". A check that switches off something risky in itself (SMB1, Telnet, IIS, the OpenSSH server, PowerShell 2.0, WMIC, VBScript, Remote Registry...) passes when it is not installed. Anything else a check needs that is missing makes it N/A. A security part that should be there and is not (Defender's service, the Defender for Endpoint sensor on an onboarded PC) fails. `docs/WINDOWS10-APPLICABILITY.md` lists which checks are which.
3. **PowerShell 5.1 and 7 must give the same answers**, in every PowerShell 7 from 7.2 on.

## 1. What each check needs (1.23.0, PR #19)

Done for Windows 10:
- Catalog conditions in `tools/catalog_src.py` (`applies`): `minBuild`, `maxBuild`, `minUbr`, `families`, `notFamilies`, `managed`, `domainJoined`, `defender`, `windowsFirewall`, `requiresFn` with `requiresText` (always together: the text is the N/A reason), `service` with `serviceAbsent` (`Pass` or `N/A`).
- The first Windows 10 build of each baseline setting from its ADMX and Microsoft Learn (`MSB_FIRST_BUILD`, `ASR_FIRST_BUILD`), with a source each.
- Program conditions: Office, Edge, WSL from the Store, Defender for Endpoint onboarding, a Defender setting this Defender platform does not have (`Get-PlMissingMpPrefs`), Tamper Protection reporting.
- Commands of a check that does not apply are greyed with the reason (`src/77_commands.ps1`), and so is a route to a console or Settings page this PC does not have (`Get-PlAbsentRoutes` in `src/80_gui.ps1`).
- `tools/export_applicability.py` writes `docs/WINDOWS10-APPLICABILITY.md`: per release and edition, how many checks apply, and every condition.

To do for Windows 11:
- **Releases:** for 21H2 (22000), 22H2 (22621), 23H2 (22631), 24H2 (26100), 25H2 (26200) and the Windows 11 checks already in the catalog, verify the first build of each setting the same way (ADMX `supportedOn`, Policy CSP "Applicability", Microsoft Learn). Give each a source tag.
- **Editions:** Home, Pro, Enterprise, Education, SE, and IoT Enterprise LTSC 2024. Smart App Control, Windows Hello for Business, Credential Guard and Administrator protection each differ by edition or hardware.
- **Components that Windows 11 removed or made optional:** WMIC (a feature on demand, then removed), VBScript (a feature on demand), PowerShell 2.0 (removed in 24H2 by 2025 updates), WordPad, the Defender for Endpoint sensor (a feature on demand on Windows 11), Internet Explorer mode. For each, decide by rule 2: risky in itself (Pass "(not installed)", `absentOk` or `serviceAbsent: 'Pass'`) or needed (N/A, `requiresFn` and `requiresText`). Verify each claim; these are leads, not findings.
- **Generated document:** extend `tools/export_applicability.py` with the Windows 11 releases (or write `docs/WINDOWS11-APPLICABILITY.md` beside it), and add the new file to the README's layout.
- **Models:** `tests/combo_harness.py` already evaluates 22631, 26100, 26200 and 28000. Add 22000 and 22621 so every release Palisade runs on is modelled.
- **Tests:** the Pester block "What a check needs that this Windows 10 may not have" in `tests/Palisade.Tests.ps1` loops over the Windows 10 releases and editions. Give Windows 11 the same: every N/A has a reason, and one from a first build names the build of the PC.

## 2. Hiding places (1.22.0, PR #18)

Done for Windows 10: the Windows 10 detections read their hiding places (`src/61_hiding.ps1`), with one check per hiding place (four 1.20.0 duplicates removed). Windows 11 got its places in 1.21.0 (PR #17).

To do: compare the two lists for duplicates and for places one Windows has and the other reads only on one side. Every place Windows 11 has should be read there too.

## 3. PowerShell versions (PR #20)

Done in the engine for every Windows. On Windows 11 the risks are fewer, since its modules declare Core, but check these:
- **Windows modules:** `Import-PlNativeModule` (`src/10_core.ps1`) loads ConfigDefender, Defender, NetSecurity, ScheduledTasks, SmbShare, NetTCPIP and AppLocker natively in PowerShell 7. ConfigDefender and AppLocker declare no edition, even on Windows 10 22H2. Check on Windows 11 whether any other module Palisade reads (for example the one behind `CiTool` or Smart App Control) goes through the compatibility layer: `(Get-Module X).Path -like '*remoteIpMoProxy*'`.
- **Fallbacks:** `ConvertTo-PlFwText` (firewall numbers), `Get-PlSystemMitigation` (exploit protection through Windows PowerShell), `Get-PlBitsJob` (BITS through Windows PowerShell), and `Get-PlDesktopModulePath` (a PowerShell 7 unzipped anywhere). Nothing to redo; the kit's probes check them.
- **Version warning:** PowerShell 7 below 7.6 gets a warning (`$script:PlPwshSupported`).
- **To run on Windows 11:** a full read-only scan in Windows PowerShell 5.1 and in PowerShell 7.2.24, 7.4.22, 7.5.13 and 7.6.11 (the portable ZIP files from the PowerShell releases on GitHub, hashes checked) beside the installed one. All must give the same answers; any difference is a finding.
- **To repeat on Windows 11:** force a module through the layer (`Import-Module X -UseWindowsPowerShell`) before a scan, and compare with a native scan.

## 4. The VM test kit

`tools/make_vmkit.py`, `tools/vm_test.ps1`, `tools/vm_probe.ps1`, `tools/vm_pester.ps1`, `tools/compare_vm.py`; see "Testing on another Windows 10 release" in the README. Nothing in it is Windows 10 only. On a Windows 11 PC or VM:

```powershell
python tools/make_vmkit.py --out D:\palisade-vmkit --pwsh .\PowerShell-7.4.22-win-x64.zip .\PowerShell-7.6.11-win-x64.zip
powershell.exe -NoProfile -ExecutionPolicy Bypass -File D:\palisade-vmkit\vm_test.ps1 -BitsJob -Pester
python tools/compare_vm.py <the ZIP it names> --reference <a scan of a known PC>
```

Run it on as many Windows 11 releases and editions as there are VMs for, Home and 21H2 first: they differ most from the PCs tested so far. `compare_vm.py` exits 1 on any problem.

## 5. How the work was checked (do the same)

- `python tools/build.py`: exit 0, 0 findings from every check, both builds with the same syntax tree. Then `python tests/combo_harness.py` with 0 problems.
- **Pester in both editions:** the twelve suites in Windows PowerShell 5.1 and in PowerShell 7, none failing. A test that needs a PC a check does not apply to gets mocks, not a skip.
- **Live and read-only:** a full scan with the new build against the scan of the last release on the same PC. Every difference is explained; every N/A row gives a reason.
- **Screenshots:** the window drawn off screen with real rows, then with the facts of the PC replaced by an older release, to see the greyed rows and reasons.

## 6. Ways of working

- **Files are LF.** Write bytes from Python; `write_text` on Windows writes CRLF and makes a whole-file diff.
- **Version and branch:** the version is raised once per merged PR. Branches are named `claude/<machine>-<topic>`, PRs are drafts with a "Tested on" section, and the owner merges. Never enable auto-merge. Keep branches; delete one only if it causes a problem.
- **Commits** end with the co-author line the session is given; PR descriptions end with the Claude Code line.
- **Sources:** tag every claim in `docs/REVIEW.md` [VERIFIED: source], [INFERENCE] or [UNVERIFIED]. A first build or a condition without a source is not added.
- **Stacked PRs:** one PR merged before its last commit was pushed left that commit off main (PR #19). Before pushing to a PR's branch, check that the PR is still open.
