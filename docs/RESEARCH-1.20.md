# Palisade 1.20.0 research: the variants of Windows 10, and whether each setting works on each

Written for the release that was built on 1.13.0 and tested as 1.14.0 (pull request #16), and merged as 1.20.0. Where this file says 1.14.0 it means that release; its findings are numbered R-191 to R-214 in `docs/REVIEW.md` (R-191 to R-214 on its branch).

Tags follow the project convention: [VERIFIED: source], [INFERENCE: basis], [ASSUMPTION: basis], [SPECULATION]. Web pages were read on 2026-12-11. The text is written from them in our own words. Sources are numbered as [S1] and so on and listed in section 11.

## 1. The request

One message:

> can we research all the different variations of windows 10 and see if our windows 10 settings align and work in the correct ones? lets also make sure we have all the possible detections in place here for windows 10 and we can use the current VM to confirm.

That asks for three things:

1. A map of the Windows 10 variants: releases 1507 to 22H2, the LTSB and LTSC releases, the editions, the architectures, and how long each is serviced.
2. For every check, whether it applies to each variant, whether the value it recommends works there, and whether it says so when it does not.
3. The Windows 10 detections that were missing, confirmed on the test PC: a Windows 10 Pro 22H2 VM, build 19045.6466, elevated, with Windows PowerShell 5.1 and PowerShell 7.7.1.

## 2. The variants of Windows 10

### 2.1 Releases and how long each is serviced

The release table in `src/05_data.ps1` already listed every release. Two dates were wrong or missing and three ESU programs were not modelled.

| Build | Release | Home, Pro | Enterprise, Education | LTSB / LTSC | Change in 1.14.0 |
|---|---|---|---|---|---|
| 10240 | 1507 / LTSB 2015 | 2017-05-09 | 2017-05-09 | 2025-10-14 | none |
| 10586 | 1511 | 2017-10-10 | **2018-04-10** | | Enterprise and Education got supplemental servicing to 2018-04-10; KB4093109 was its last update [VERIFIED: S12, S13]. It was 2017-10-10. |
| 14393 | 1607 / LTSB 2016 | 2018-04-10 | 2019-04-09 | 2026-10-13, **paid ESU to 2029-10-09** | ESU added [VERIFIED: S4]. The last update for LTSB 2016 without ESU was 14393.9612 (KB5126868, 2026-10-13) [VERIFIED: S39]. |
| 15063 to 19043 | 1703 to 21H1 | as before | as before | | none |
| 17763 | 1809 / LTSC 2019 | 2020-11-10 | 2021-05-11 | 2029-01-09 | none |
| 19044 | 21H2 / LTSC 2021 | 2023-06-13 | 2024-06-11 | 2027-01-12, **paid ESU to 2030-01-08**; IoT 2032-01-13 | ESU added [VERIFIED: S6, S30]. IoT LTSC is not part of that offer [VERIFIED: S30]. |
| 19045 | 22H2 | 2025-10-14 | 2025-10-14 | | ESU modelled: consumer ESU to 2027-10-12, commercial years to 2026-10-13, 2027-10-12 and 2028-10-10 [VERIFIED: S23, S25]; Education up to three years [VERIFIED: S29]. |

Windows Server 2016 shares build 14393 and is still supported, so a revision above 9612 proves ESU only on the client edition [INFERENCE: S39]. A server is not judged by this table: UPD-SUPPORT says Info.

### 2.2 Editions and the family Palisade files each under

`Get-PlEditionFamily` maps the EditionID in the registry to a family; the family picks the column of the table and the edition conditions of the checks.

| EditionID | Edition | Family | Note |
|---|---|---|---|
| Core, CoreN, CoreSingleLanguage, CoreCountrySpecific | Home | Home | |
| Professional, ProfessionalN, ProfessionalEducation, ProfessionalWorkstation | Pro, Pro Education, Pro for Workstations | Pro | |
| Enterprise, EnterpriseN, EnterpriseG, IoTEnterprise | Enterprise, Enterprise G (China government), IoT Enterprise | Enterprise | |
| ServerRdsh | Enterprise multi-session (Azure Virtual Desktop) | Enterprise | Reports product type 3, as a server does [VERIFIED: S14, S18]. Until 1.14.0 the support check called it a server. |
| Education, EducationN | Education | Education | |
| EnterpriseS, EnterpriseSN, IoTEnterpriseS | LTSB, LTSC, IoT LTSC | LTSC | |
| Cloud, CloudN | Windows 10 S | **Pro** (was Home) | Built on Pro [VERIFIED: S19]. |
| PPIPro | Team (Surface Hub) | Other | |

### 2.3 Variants Palisade cannot run on

| Variant | Why | Source |
|---|---|---|
| S mode, Windows 10 S | powershell.exe and the other script hosts are blocked; only Store apps run. | [VERIFIED: S19] |
| Team (Surface Hub) | No desktop programs. | [VERIFIED: S21] |
| IoT Core | No desktop, no WPF. | [VERIFIED: S45] |
| 1507 and 1511 | They ship PowerShell 5.0, and WMF 5.1 is not offered for them. Palisade needs 5.1. | [VERIFIED: S43] |
| 32-bit, ARM64 | Windows 10 22H2 exists for x86 and ARM64. On ARM64, Windows 10 emulates x86 only, not x64, so a 64-bit PowerShell is the native ARM64 one. Palisade relaunches itself into 64-bit PowerShell only when that exists. | [VERIFIED: S44]; untested |

LTSB and LTSC releases have no Microsoft Store, and LTSC 2019 has no Chromium Edge [VERIFIED: S46, S48]; the checks of Store apps find none there. N editions lack the media components, which no check reads.

## 3. Which settings work where: what was checked

Every curated check was read against the release that brought its setting, the editions that honour it, and whether a monthly update or device management is needed. The 338 generated baseline checks come from the Windows 11 25H2 baseline; those were checked against the Windows 10 22H2 baseline and the Policy CSP pages.

### 3.1 A first build that was missing

On an older build these settings are stored and nothing reads them, so a check that wants them set fails for a value that would do nothing.

| Check | First build | Source |
|---|---|---|
| AV-CFA, AV-NETPROT, AV-CLOUDLEVEL, AV-CLOUDTIMEOUT, PLAT-MITIGATIONS | 16299 (1709) | Controlled folder access, network protection, the cloud block level, the extended cloud check and exploit protection came with 1709 [VERIFIED: Set-MpPreference, exploit protection pages]; on older builds the preference is stored and does nothing |
| PLAT-DMA, DATA-CLIPSYNC, EXEC-WINGET | 17763 (1809) | Policy CSP DmaGuard, Privacy, DesktopAppInstaller [VERIFIED] |
| ACCT-SECQUESTIONS, MSB-10750 | 18362 (1903) | Policy CSP ADMX_CredUI, Privacy [VERIFIED] |
| NET-MDNS, EXEC-SMARTSCREENBLOCK | 15063 (1703) | [INFERENCE: the DNS client resolves mDNS from 1703; ShellSmartScreenLevel from 1703] |
| NET-NBTNS, MSB-10657 | 22621 (was 22000) | [INFERENCE: the first ADMX with the setting is Windows 11 22H2's] |
| MSB-10932 | 26100, from revision 5074 | Added to 24H2 by KB5064081; Windows 10 has no such policy [VERIFIED] |

### 3.2 Settings Windows 10 does not have, with what it does instead

These now say why when they do not apply (the new `why` of a condition):

| Check | On Windows 10 | Before 1.14.0 |
|---|---|---|
| EXEC-WMIC | wmic.exe is part of Windows 10, not a feature on demand: there is nothing to remove. Blocking it takes App Control or AppLocker. | **Passed**: the capability `WMIC~~~~` does not exist, which read as "not installed". Seen on the test PC. |
| PLAT-SAC | Smart App Control exists from Windows 11 22H2 only. | Info "Not reported". |
| PLAT-VDB | The driver blocklist is enforced on Windows 10 only while memory integrity (HVCI) is on; PLAT-HVCI judges that. | Judged on the value alone: on the test PC it **passed** (value 1) while memory integrity is configured and VBS is not running (PLAT-VBS: "Enabled but not running"), so the blocklist was not enforced. |

### 3.3 A setting whose value means something else on Windows 10

CRED-LSAPPL recommended `RunAsPPL = 2`, LSA protection without the UEFI lock. Microsoft documents that value 2 is enforced only from Windows 11 22H2 [VERIFIED: Configuring additional LSA protection]. On Windows 10 only 1 turns it on (and sets the UEFI lock). The check took 2 as passing.

On the test PC the journal shows the Strict profile of Palisade 1.3.2 wrote `RunAsPPL = 2` on 2026-12-03. Wininit has never logged event 12 (LSASS started as a protected process) there, and LSASS opens with full access for an administrator: it is not protected. The setting passed, and the check said Warn only because event 12 was missing, as if a restart would fix it.

Targets can now carry `recRules`: the first rule that matches the PC gives the recommended value, the accepted ones, and a sentence on why the value fails on this release. CRED-LSAPPL recommends 1 and accepts only 1 up to build 22620, and 2 (accepting 1 or 2) from 22621. On the test PC it now fails and says why.

### 3.4 Settings that came with a monthly update

A release alone does not tell whether these exist. The new condition `minUpdate` names the update's date and, per release, the first revision that has it; a release not listed that is older than the newest listed never got it.

| Settings | Update | Revisions | Source |
|---|---|---|---|
| Windows LAPS (MSB-10701 to 10703; CRED-LAPS judges the client itself, section 4.4) | 2023-04-11 | 17763.4252, 19042/19044/19045.2846, 20348.1668, 22000.1817, 22621.1555. 19043 never got it. | [VERIFIED: LAPS overview, release notes] |
| Administrator account lockout (MSB-10003) | 2022-10-11 | 17763.3532, 19042 to 19045.2130, 20348.1129, 22000.1098, 22621.674 | [VERIFIED: KB5020282] |
| Queue-specific files (MSB-10667) | 2021-09-14 | 17763.2183, 19041 to 19043.1237 | [VERIFIED: Windows 10 22H2 baseline; INFERENCE: the B release] |
| IE launch via COM (MSB-10932) | 2025-08-29 | 26100.5074 | [VERIFIED: KB5064081] |

### 3.5 Settings only some editions honour

| Check | Honoured on | Change |
|---|---|---|
| MSB-10760 (consumer experiences) | Enterprise, Education | was offered on Pro [VERIFIED: Policy CSP Experience] |
| MSB-10674 (Credential Guard policy) | Enterprise, Education | was offered on Pro; CRED-CG already had the condition [VERIFIED: Configure Credential Guard] |
| RA-RDPTLS | Pro and above | Home cannot accept Remote Desktop connections. RA-RDPNLA and RA-RDPPORT stay on Home: they pass by default, and a changed value there can mean RDP Wrapper. |
| ASR rules (curated) | **every edition with Defender, Home included** | were not offered on Home. The ASR reference says the rules are available on any edition that includes Defender Antivirus, for example Windows 11 Home [VERIFIED: ASR reference]; that Windows 10 Home is the same is [INFERENCE]. |
| EXEC-EDGESS | PCs joined to a domain or to Entra ID, or enrolled in MDM | Edge ignores SmartScreenEnabled and PreventSmartScreenPromptOverride elsewhere [VERIFIED: Edge policy reference]. New condition `managed`. |

### 3.6 Smaller corrections

- NET-SMBGUEST: Enterprise and Education blocked insecure guest logons from 1709 on; before that the default was allowed on every edition [VERIFIED: SMB insecure guest logons, section 11]. A rule `maxBuild 16298 → eff 1` was added.
- RA-QUICKASSIST: on Windows 10 Quick Assist is the capability `App.Support.QuickAssist~~~~0.0.1.0`, not the Store app. The check looked for the Store app only and **passed** on the test PC, where the capability is installed (quickassist.exe 10.0.19041.3758). It now has both targets.

## 4. Detections added or corrected

### 4.1 Windows 10 22H2 after 2025-10-14: is the PC getting ESU? (UPD-SUPPORT)

Before 1.14.0 the check failed every Windows 10 22H2 and said Palisade could not verify ESU. It now reads three things, none over the network (`Get-PlEsuEvidence`):

- the revision: an update later than 19045.6466, the last one Microsoft released to devices without ESU (the out-of-band KB5071959 of 2025-11-11 went to every device; the first ESU-only update was 19045.6575, KB5068781) [VERIFIED: S34 to S36]. Only this makes the check pass;
- an activated ESU license (`SoftwareLicensingProduct`, filtered on the Windows application id and an installed key; the commercial MAK keys are named `ESU-Year1` to `ESU-Year3` and each year has its own end);
- the consumer enrollment state of the signed-in user (`HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows\ConsumerESU\ESUEligibility`: 2 eligible, 3 enrolled for the device, 5 enrolled with a Microsoft account) and Windows 365 eligibility (`SoftwareProtectionPlatform\ESU\Win10CommercialW365ESUEligible`). The meaning of those numbers comes from public analyses, not Microsoft [INFERENCE: S32], so on its own it can only turn a Fail into a Warn.

| What is found | Status |
|---|---|
| ESU updates installed, coverage more than 90 days | Pass: "covered by Extended Security Updates" (and until when, when a license or enrollment says) |
| ESU updates installed, 90 days or less left | Warn |
| ESU updates installed, the only license found has ended (a year 1 key after 2026-10-13) | Fail |
| Enrolled or licensed, no ESU update yet | Warn: run Windows Update |
| Nothing | Fail, "(eligible)" when Windows says so |
| After 2028-10-10 (2029-10-09 for LTSB 2016, 2030-01-08 for LTSC 2021) | Fail |

On the test PC: eligible (ESUEligibility 2), no key, revision 6466: Fail, "not enrolled in ESU (eligible)".

### 4.2 The date of the last cumulative update (UPD-RECENT)

The check took the newest entry of `Get-HotFix`. On the test PC that is KB5126256 of 2026-11-23, a licensing package, so the check passed while the last cumulative update (KB5071959, 19041.6466) had been installed on 2025-11-11, 395 days before. It now reads the newest installed `Package_for_RollupFix` package of the servicing store (state 112, its install time, its KB from the install location), and falls back to `Get-HotFix` only when there is none (`Get-PlLastCumulativeUpdate`).

### 4.3 App Control on Windows 10 (PLAT-APPCONTROL)

CiTool came with Windows 11 22H2, so on Windows 10 the check reported AppLocker only. It now reads `Win32_DeviceGuard` (kernel-mode and user-mode code integrity policy: off, audit or enforced) and the policy files (`SiPolicy.p7b`, `CiPolicies\Active\*.cip`).

### 4.4 LAPS only counts where something applies it (CRED-LAPS)

A Windows LAPS policy passed the check on any build. Windows LAPS (`laps.dll`) came with the update of 2023-04-11, so an older Windows 10 has the policy and nothing that applies it. The check now passes on a Windows LAPS policy only where `laps.dll` exists, and on a legacy LAPS policy where the legacy client (its Group Policy extension) or Windows LAPS (legacy emulation mode) is there; otherwise Warn, naming the policy nothing applies.

### 4.5 Group Policy reapplies registry policy (SVC-GPREAPPLY, new)

The Windows 10 22H2 baseline and the DISA Windows 10 STIG set "Configure registry policy processing" to process even when the GPOs have not changed and during background refresh (`NoGPOListChanges = 0`, `NoBackgroundPolicy = 0`). The Windows 11 25H2 baseline Palisade generates its pack from has neither, so the setting was missing. The new check applies to domain-joined PCs.

### 4.6 Two inventory false positives

- Store app firewall rules: a rule that names a Store app's package (its AppContainer SID) and no program read as "any program", +35, and was listed under FW-RULES. On the test PC that was 18 rules (Microsoft Store, Skype, Game Bar, OneNote, Solitaire, Microsoft 365 Copilot). Such a rule reaches only that app; it is now shown as "App package S-1-15-2-…".
- Old copies of Windows drivers: `BthA2dp.sys`, `bthhfenum.sys` and `bthmodem.sys` in System32\drivers were High, "Kernel driver without a valid signature". They are the 10.0.19041.1 copies of the first build, stopped and unused (the VM has no Bluetooth); Windows services these drivers from the driver store, where newer copies are signed by Windows. A driver that is not running, reads as unsigned, and has a Windows-signed copy of the same name in `DriverStore\FileRepository` is now Low with that explanation and no finding (`Find-PlDriverStoreCopy`).

## 5. The Windows 10 22H2 baseline

Palisade's baseline pack is generated from the Windows 11 25H2 baseline. Against the Windows 10 22H2 baseline (the HardeningKitty transcription, measured with `tools/measure_coverage.py`), 374 of its 388 machine rows and all 5 user rows are read by a check; it was 372 before SVC-GPREAPPLY. Of the registry rows read with a comparable value, 290 agree with what Palisade recommends and 1 differs. The 14 rows not read:

- 6 that the Windows 11 baseline has too and Palisade does not implement: the device installation restriction list (10679, a list of values), the four Remote Assistance ticket and invitation settings (10693 to 10696; RA-ASSIST turns Remote Assistance off) and the XblGameSave scheduled task (11060).
- Legacy LAPS `AdmPwdEnabled` (10610): the legacy client is out of support; CRED-LAPS reads its policy.
- 7 rows of the five Edge Legacy settings (10950 to 10954, two listed twice): Edge Legacy was removed from Windows 10 in 2021, so there is nothing for them to set.

## 6. Confirmed on the test PC

The full scan of 1.13.0 and of 1.14.0 on the test PC, compared check by check (569 and 570 checks; `docs/REVIEW.md`, section 1.20.0, has the run). What changed status, and nothing else:

| Check | 1.13.0 | 1.14.0 |
|---|---|---|
| CRED-LSAPPL | Warn (value 2, "restart required?") | Fail, and why value 2 does nothing on Windows 10 |
| RA-QUICKASSIST | Pass, "Absent" | Fail: the capability is installed |
| UPD-RECENT | Pass, KB5126256 18 days old | Fail, KB5071959 (19041.6466) 395 days old |
| UPD-SUPPORT | Fail, "Palisade cannot verify ESU enrollment" | Fail, "not enrolled in ESU (eligible)", with the revision and the enrollment state |
| EXEC-WMIC | Pass | N/A, with what to use instead |
| PLAT-VDB | Pass | N/A, see PLAT-HVCI |
| PLAT-SAC | Info, "Not reported" | N/A |
| EXEC-EDGESS | Pass | N/A: the PC is not managed |
| MSB-10674, MSB-10760 | Fail | N/A: Pro ignores them |
| MSB-10932 | Fail | N/A: a Windows 11 24H2 policy |
| PERS-DRIVERS | Fail, 3 drivers | Pass; the three are Low with the signed copy's path |
| FW-RULES | Warn, 18 items | Warn, 2 items (qBittorrent, unsigned) |
| PLAT-APPCONTROL | Info, AppLocker only | Info, App Control off in both modes, no policy files, AppLocker |
| SVC-GPREAPPLY | (new) | N/A: not in a domain |

No other check changed status or current value. The reasons of N/A checks are now sentences, and an edition condition names the edition this PC runs.

## 7. Looked at and left as they are

- MSB-10675 (platform security level for VBS): the CSP lists it for Enterprise and Education, but VBS and memory integrity run on Pro, and whether Pro ignores the value is not documented. Left on Pro.
- NET-POINTPRINT and NET-SPOOLRPC: their defaults changed with 2021 updates on releases that are long out of support. Not modelled.
- MSB-10660 (Redirection Guard): in the Windows 10 22H2 baseline; left without a condition.
- NET-SNMPFEAT on 1607 (SNMP was an optional feature, not a capability): not modelled.
- AV-TAMPER: its text names the Windows Security switch, which 1709 to 1809 lack. Not changed.
- PLAT-SBCERT (Secure Boot certificates 2023): on an unsupported Windows 10 the check fails as before; reading the UEFI db for "Windows UEFI CA 2023" is left for later.

## 8. The model and the tests

- `tools/catalog_src.py` validates every condition: known keys, edition families, builds as numbers, a `minUpdate` with a date and unique builds, rules with their value, `why` as a sentence.
- `tests/combo_harness.py` models `minUpdate`, `managed` and `recRules` and runs every check on 17763, 19044 and 19045 (at revision 2006 and 6466) besides the Windows 11 builds.
- `tests/soft_harness.py` checks the ESU columns of the release table.
- `tests/Software.Tests.ps1` has cases for ESU, the cumulative update, update conditions, edition and managed conditions, and the LSA recommendation by release.

## 9. Blind spots

- The consumer ESU numbers are not documented by Microsoft (section 4.1).
- Not run on: Home, Enterprise, Education, LTSC, IoT, multi-session, x86, ARM64, a domain-joined or MDM-enrolled PC, a PC with ESU.
- The minimum revisions of section 3.4 come from release notes; a PC that installed only a security-only update (before 2019) is not modelled.

## 10. Self-review

Every change of status was checked on the test PC where the PC could show it (WMIC, Quick Assist, Smart App Control, LSA protection, the cumulative update, ESU, the two inventory items). Conditions the PC cannot show (other editions, builds, a domain) are covered by the Pester cases and the harness only.

## 11. Second request: what the Windows 10 lists check that Palisade did not, and drift

The second message: "is there any windows 10 security checks, detections, baseline profile drifts that we can add? research deeply and see if we have everything covered. once done then test and make sure they all work real time".

### 11.1 How far the Windows 10 lists are covered

Each list was measured with `tools/measure_coverage.py` (HardeningKitty finding lists, master of 2026-07-21; a secondary source, transcribed from the benchmarks). Before this pass and after it:

| List | Rows read before | After |
|---|---|---|
| Microsoft Windows 10 22H2 baseline, computer / user | 374 of 388 / 5 of 5 | unchanged |
| DISA Windows 10 STIG V2R1, computer | 160 of 393 | 164 |
| DISA Microsoft Defender Antivirus STIG | 20 of 31 | 20 (21 by hand: AV-EMAILSCAN reads the effective preference, which the tool does not match to the policy row) |
| DISA Windows Firewall STIG | 18 of 18 | 18 |
| CIS Windows 10 Enterprise 22H2 3.0.0, computer / user | 277 of 612 / 4 of 12 | 289 / 4 |
| BSI SiSyPHuS Windows 10, normal protection, computer / user | 193 of 324 / 4 of 11 | 202 / 4 |
| BSI SiSyPHuS Windows 10, high protection, computer | 6 of 128 | 6 |

What the rest is [INFERENCE: from the rows the tool lists as not read]:

- 192 of the 233 STIG rows not read are exploit protection settings per application (one row per program and mitigation). Palisade reads the system-wide settings (EXEC-EXPLOIT); a list per program is a policy choice, not a Windows 10 fault.
- Most CIS rows not read are Level 2 settings of features a workstation can do without (Game DVR, Windows Ink, Push to install, the Store, location, cloud content), user rights Palisade judges only through the baseline pack, and services the CIS Level 2 profile disables (about 35). They are choices of a stricter profile; none is a detection.
- The BSI "high protection" list is mostly settings of other software (Office, Edge) and of an enterprise that runs its own PKI; nothing for a single PC.
- Values that differ between lists: the only value where the Windows 10 22H2 baseline and the Windows 11 25H2 baseline (the pack Palisade generates) differ is Defender sample submission (section 11.3). The other differences are STIG or CIS choices that are stricter than either baseline.

### 11.2 What was added

Settings the lists have, written by Palisade:

| Check | Setting | Lists | Profile |
|---|---|---|---|
| NET-SMBSPN | SMB server SPN target name validation, `SMBServerNameHardeningLevel` 1 or more | CIS 2.3.9.5, BSI | Strict |
| NET-NULLPIPES | No named pipes for anonymous callers, `NullSessionPipes` empty | CIS 2.3.10.6, BSI | Essential |
| NET-FORCEGUEST | Classic sharing model, `ForceGuest` 0 | CIS 2.3.10.12, BSI | Essential |
| CRED-PKU2U | PKU2U does not accept online identities, `AllowOnlineID` 0 | STIG V-63767, CIS 2.3.11.3 | Strict |
| ACCT-CAD | Ctrl+Alt+Del required, policy `DisableCAD` 0 | CIS 2.3.7.1, BSI | Strict |
| LOG-PSTRANSCRIPT | PowerShell transcription | STIG WN10-CC-000327, CIS 18.10.86.2 | none (section 11.7: Controlled folder access blocks the default output) |
| AV-EMAILSCAN | Defender scans mail files | Defender STIG V-75239, CIS 18.10.42.13.3 | Strict |
| NET-RRAS | Routing and Remote Access disabled | CIS 5.26, BSI | Essential |
| EXEC-IE11 | Internet Explorer 11 disabled as a standalone browser (1909 to 22H2) | CIS 18.10.34.1 | Essential |
| EXEC-EXPLORERPROT | Explorer keeps DEP, heap termination and shell protocol protected mode | STIG WN10-CC-000215/220/225, CIS 18.10.28.2 to 4 | Essential |
| LOG-AUD-POLICY | now also Authorization Policy Change, Success (4703 to 4705, 4670) | STIG, CIS 17.7.3 | (existing check) |
| PRIV-SECLOGON | Secondary Logon service disabled (Run as different user stops working) | STIG V-74719 (WN10-00-000175) | none |

Detections (read-only, each with a way to change it):

| Check | Fail when | Source |
|---|---|---|
| CRED-RESTRICTEDADMIN | `DisableRestrictedAdmin` 0, or the policy `AllowProtectedCreds` 1, with Remote Desktop on (Warn with it off) | Remote Credential Guard page; advisory 2871997; MITRE T1550.002 (Aquatic Panda) |
| CRED-LSADUMP | A LocalDumps key for lsass.exe, a SilentProcessExit local dump for lsass.exe, or an lsass dump file in the folders these use; Warn for full dumps of every program (`LocalDumps` `DumpType` 2) | Collecting User-Mode Dumps; Deep Instinct LSASS Shtinkering; MITRE T1003.001 |
| ACCT-HIDDEN | An enabled local account hidden by `SpecialAccounts\UserList` (Warn for a disabled or unknown one) | MITRE T1564.002 |
| NET-PORTPROXY | (Warn) any `netsh interface portproxy` rule, with the state of IP Helper | MITRE T1090.001 (APT28, Volt Typhoon); CISA AA23-144A |
| RA-SHADOW | Remote Desktop shadowing without the user's permission (2 or 4), from the computer policy, the user policy or the RDP-Tcp setting, in that order | Win32_TSRemoteControlSetting; TerminalServer.admx; Elastic rule |
| PERS-DRIFT | A setting Palisade applied has changed since to a value that protects less (Warn for any other change) | the journal of the PC |
| PERS-SAFEBOOT | A service or driver in `SafeBoot\Minimal` or `SafeBoot\Network` whose program is unsigned or badly signed (Warn for another publisher's, a missing program or one not verified) | MITRE T1688 (AvosLocker, Black Basta, LockBit 3.0, REvil) |
| PERS-BITS | A BITS job of any user with a notification command, which BITS starts when the job finishes or fails | MITRE T1197 (UBoatRAT) |

Rows of the weak-policy table (PERS-POLICY): Defender routine remediation off, Windows Installer scripts without the security prompt (`SafeForScripting`), and credential delegation by CredSSP (`AllowDefaultCredentials`, `AllowDefCredentialsWhenNTLMOnly`).

### 11.3 Baseline drift between Windows 10 and Windows 11

MSB-10974 asks for sample submission "Send all samples" (3), the value of the Windows 11 25H2 baseline. The Windows 10 22H2 baseline sends safe samples (1) [INFERENCE: both values as transcribed by HardeningKitty; the baseline posts do not state them, and the values sit in the Security Compliance Toolkit]. On Windows 10 the check now accepts 1 and 3 and says why (`MSB_REC_RULES` in `tools/catalog_src.py`). The Policy CSP lists all four values from Windows 10 1507 [VERIFIED: Policy CSP Defender, SubmitSamplesConsent].

The other Windows 11 baseline settings that apply on build 19045 and are not in the Windows 10 baseline were read against the administrative templates of the test PC: 256 of the 327 policy targets that apply on 19045 are in its ADMX files; the other 71 are security options, firewall profile values, ASR and list values, or settings of software with its own templates (Office, Edge, PowerShell 7, App Installer), and the Defender platform policies. None is a setting Windows 10 lacks.

### 11.4 Drift of what Palisade applied (PERS-DRIFT)

"Baseline drift" read as: a setting Palisade applied that has changed since. The journal holds, for each change, the state read back after it (`verified`). PERS-DRIFT takes the latest entry of this PC for each setting and compares that state with the state now:

- A setting that passed its check then and fails now, or a removed autostart entry, service, task or firewall rule that is back, is Fail ("Lowers protection"). Any other change is Warn.
- Not compared: changes that failed or did not take effect, process entries, settings whose latest entry fails the integrity check, per-user values of another user, and targets Palisade no longer knows. Each is counted in the detail.
- A journal that fails its integrity check, or is not owned by Administrators or SYSTEM, is Warn by itself.

On the test PC the journal has 1,259 entries (2026-12-03 to 2026-12-11), 432 settings with a change that took effect.

### 11.5 Corrections the sources made to the first plan

- `DisableRestrictedAdmin` 0 is not proof of an attack: Remote Credential Guard needs the same value [VERIFIED: Remote Credential Guard page]. CRED-RESTRICTEDADMIN says so, and fails only with Remote Desktop on.
- LSASS Shtinkering needs full dumps for every program, not a key for lsass.exe [VERIFIED: Deep Instinct README]. That is now a Warn of its own, because developers set it too.
- The IE11 policy writes only `NotifyDisableIEOptions` [VERIFIED: inetres.admx on the test PC, which has no enabled value for the policy]. The research agent named a value `DisableInternetExplorerApp`; that is the CSP name, not a registry value.
- `DisablePackedExeScanning` does nothing any more: Defender always scans packed executables [VERIFIED: Windows 11 25H2 baseline post]. It was not added.
- With no policy value, Windows reads `Winlogon\DisableCAD` (1 on the test PC, outside a domain) [INFERENCE: seen on the test PC]. ACCT-CAD judges the policy value, which the STIG and CIS name.
- Shadowing without permission is not described by MITRE; the sources are a detection rule (Elastic) and red-team research [VERIFIED: MITRE T1021.001 and T1563.002 do not mention it].

### 11.6 Left out

- Per-application exploit protection (192 STIG rows) and the CIS Level 2 service list: profile choices, see 11.1.
- User rights not in the baseline pack (the STIG's "Create symbolic links" and others): user rights are read through the baseline only, because a wrong grant can lock every account out.
- Account renames, password age and the other account policies the STIG has beyond the baseline: not detections, and renaming the built-in accounts is no protection against SID-based tools.
- FIPS mode, Edge Legacy settings, the Windows 10 PIN complexity: FIPS breaks software for no gain on a workstation, Edge Legacy is gone, PIN complexity is a policy choice.
- `GlobalFlag` 0x200 on lsass.exe is only reported with a dump setting (or as Warn alone); the live test does not set it, because it turns the silent process exit monitor on for LSASS.

### 11.7 Confirmed on the test PC

On the Windows 10 Pro 22H2 VM of section 10 (build 19045, a workgroup, elevated over Remote Desktop, which is on), on 2026-12-11. Each condition was set by a script, scanned with the command line, then removed and scanned again; every key the script created was deleted afterwards. [VERIFIED: the scans named below]

The six detections, with the condition set and after it was removed (7 checks scanned in 10 s):

| Check | Condition set | Result | After removal |
|---|---|---|---|
| CRED-RESTRICTEDADMIN | `Lsa\DisableRestrictedAdmin = 0` | Fail: accepted, and Remote Desktop is on | Pass: not set, Restricted Admin logons refused |
| CRED-LSADUMP | `LocalDumps\lsass.exe` (DumpType 2), global `DumpType 2`, `SilentProcessExit\lsass.exe` (ReportingMode 2, a dump folder) and a file `lsass.exe_test.dmp` in a subfolder of it | Fail, 4 findings: each of the three settings and the file | Pass |
| ACCT-HIDDEN | `UserList` values 0 for `download` (enabled, an administrator), `Guest` (disabled) and a name that is no account | Fail: 3 hidden, 1 enabled, its Administrators membership and the leftover name said | Pass |
| NET-PORTPROXY | `netsh interface portproxy` rule 127.0.0.1:50999 to 127.0.0.1:80 | Warn: the rule and IP Helper running | Pass |
| RA-SHADOW | policy `Shadow = 2` | Fail: 2 from the computer policy, the RDP-Tcp value 1 listed under it | Pass: 1 from RDP-Tcp |
| PERS-DRIFT | `AllowInsecureGuestAuth = 1`, which the journal says Palisade had set to 0 | Fail: names NET-SMBGUEST, "Lowers protection" | see below |

Ten checks that write a value, with MSB-10974 and the new audit row: before, 8 failed (NET-SMBSPN, CRED-PKU2U, ACCT-CAD, LOG-PSTRANSCRIPT, AV-EMAILSCAN, EXEC-IE11, the Authorization Policy Change row of LOG-AUD-POLICY, MSB-10974) and NET-NULLPIPES, NET-FORCEGUEST, NET-RRAS and EXEC-EXPLORERPROT passed at the Windows default. `-Mode Recommended -Apply` applied 8, none failed or not effective; all 12 then passed. `-Restore -Batch last -Apply` put the 8 back, none failed, and the scan read them back as before. Two keys that the change had created stayed, empty (`Lsa\pku2u`, `PowerShell\Transcription`); they were deleted by hand.

What the tests found, and what changed because of them:

- PERS-DRIFT listed Running & persistence items that an earlier test had put back and later removed again ("Palisade left REG_SZ ..., now (not set)"), so a PC where nothing had weakened showed Warn with test leftovers. Such an item is now listed only when its change lowers protection (an entry Palisade removed is back), and the others are counted in one line. Afterwards the check said 1 of 422 settings changed: Defender had turned real-time protection back on by itself after a test turned it off, which is drift that does not lower protection (Warn).
- With MSB-10974 applied, PERS-DRIFT also named AV-SAMPLES: the policy overrides the preference Palisade had left. That is correct: the effective value changed, to one that protects more.
- PowerShell transcription wrote no transcript. Controlled folder access is on on this PC (AV-CFA, in the Strict profile), PowerShell is not a trusted app, and Defender blocked every write to Documents (event 1123). With an output directory under `C:\Windows\Temp` the transcript was written. LOG-PSTRANSCRIPT is therefore in no profile, and its note and that of AV-CFA say so: an output directory outside the protected folders comes first. [VERIFIED: event 1123 for powershell.exe and `%userprofile%\Documents\`]
- Each full scan logged event 1121, the attack surface reduction rule "Block credential stealing from LSASS" (ASR-LSASS) blocking powershell.exe. The process list read each owner with `Get-Process -IncludeUserName`, which opens every process with full access, lsass.exe included. The real LSASS is no longer opened; its owner is SYSTEM. The full scan with that change logged no event 1121 and listed lsass.exe as NT AUTHORITY\SYSTEM. [VERIFIED: event 1121 at the scan times before, none after, rule 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2]
- Defender detected nothing while the LSASS dump settings and the dump file were in place.

The three checks of the second pass (PERS-SAFEBOOT, PERS-BITS, PRIV-SECLOGON), tested the same way in Windows PowerShell 5.1 and PowerShell 7:

| Check | Condition set | Result | After removal |
|---|---|---|---|
| PERS-SAFEBOOT | two test services, never started: one for the unsigned `qbittorrent.exe`, added to `SafeBoot\Network`, one for a program that does not exist, added to `SafeBoot\Minimal` | Fail: 2 programs not part of Windows, the first "not signed", the second "not on disk"; 71 programs in the lists | Pass: all 69 programs part of Windows; the services, keys and folder deleted |
| PERS-BITS | a suspended job (`bitsadmin /create`, `/addfile`, `/SetNotifyCmdLine` with `cmd.exe /c exit 0`), never resumed | Fail: the job, its owner, the program and its command line apart, the file | Pass: 0 jobs, after `Remove-BitsTransfer` |
| PRIV-SECLOGON | applied with `-Mode Recommended -Apply` | Pass: Disabled / Stopped; PERS-DRIFT unchanged | `-Restore -Batch last`: Manual / Stopped, Fail, as before |

- The notification command of the test job was gone a few minutes after it was set: the BITS service had stopped while idle and loaded its job list from disk again (event 306), and `bitsadmin /info /verbose` then said "NOTIFICATION COMMAND LINE: none". The job's owner was an elevated administrator. MITRE writes that the command also runs after a reboot; on this build it did not survive a reload of the service for this owner, and the check text no longer says it does. The detection reads the jobs as they are, so it was set again for the scan. [VERIFIED: the BITS client log and bitsadmin on the test PC; INFERENCE: why, unknown]
- Defender detected nothing while the test services, the Safe Mode entries and the BITS job existed.
- Reading the Safe Mode lists took under a second (69 programs, most already verified for the inventory). Reading the BITS jobs took 4.3 s in Windows PowerShell 5.1, the first time the BitsTransfer module loads, and 0.1 s in PowerShell 7.

The full scan of all 586 checks compared with the one of 570 checks made earlier that day: no status or current value different apart from the 16 new checks, the new audit row (Fail, not set), the signature date, and PERS-LISTENERS, which flagged an unsigned qBittorrent listening while the scan ran.

## 12. References

- S1 https://learn.microsoft.com/en-us/lifecycle/products/windows-10-home-and-pro
- S2 https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-and-education
- S3 https://learn.microsoft.com/en-us/lifecycle/products/windows-10-2015-ltsb
- S4 https://learn.microsoft.com/en-us/lifecycle/products/windows-10-2016-ltsb
- S5 https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-ltsc-2019
- S6 https://learn.microsoft.com/en-us/lifecycle/products/windows-10-enterprise-ltsc-2021
- S7 https://learn.microsoft.com/en-us/lifecycle/products/windows-10-iot-enterprise
- S8 https://learn.microsoft.com/en-us/lifecycle/products/windows-10-iot-enterprise-ltsc-2021
- S9 https://learn.microsoft.com/en-us/lifecycle/products/windows-10-iot-enterprise-ltsc-2019
- S10 https://learn.microsoft.com/en-us/lifecycle/products/windows-10-iot-enterprise-ltsb-2016
- S11 https://learn.microsoft.com/en-us/lifecycle/products/windows-10-iot-enterprise-ltsb-2015
- S12 https://support.microsoft.com/en-us/help/4093109
- S13 https://techcommunity.microsoft.com/blog/windows-itpro-blog/end-of-supplemental-servicing-for-windows-10-version-1511/161166
- S14 https://learn.microsoft.com/en-us/intune/intune-service/fundamentals/filters-device-properties
- S18 https://learn.microsoft.com/en-us/azure/virtual-desktop/windows-multisession-faq
- S19 https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-10-s-planning
- S21 https://learn.microsoft.com/en-us/surface-hub/differences-between-surface-hub-and-windows-10-enterprise
- S23 https://www.microsoft.com/en-us/windows/extended-security-updates
- S25 https://learn.microsoft.com/en-us/windows/whats-new/extended-security-updates
- S26 https://learn.microsoft.com/en-us/windows/whats-new/enable-extended-security-updates
- S29 https://microsoft.com/en-us/education/blog/?p=5226
- S30 https://techcommunity.microsoft.com/blog/windows-itpro-blog/plan-for-windows-10-enterprise-ltsc-2021-end-of-support/4539866
- S32 https://woshub.com/get-windows-10-security-updates-after-eol/ (secondary)
- S34 https://support.microsoft.com/en-us/help/5066791
- S35 https://support.microsoft.com/en-us/help/5068781
- S36 https://support.microsoft.com/en-us/help/5071959
- S39 https://support.microsoft.com/en-us/help/4000825
- S40 https://learn.microsoft.com/en-us/windows/release-health/release-information
- S43 https://learn.microsoft.com/en-us/powershell/scripting/windows-powershell/wmf-overview
- S44 https://learn.microsoft.com/en-us/windows/arm/apps-on-arm-x86-emulation
- S45 https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/development/app_dev
- S46 https://learn.microsoft.com/en-us/windows/whats-new/ltsc/overview
- S48 https://learn.microsoft.com/en-us/windows/whats-new/ltsc/whats-new-windows-10-2019
- LSA protection: https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection
- ASR rules reference: https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- Edge SmartScreen policy: https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies#smartscreenenabled
- Windows LAPS overview: https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview
- KB5020282 (administrator lockout): https://support.microsoft.com/help/5020282
- KB5064081: https://support.microsoft.com/help/5064081
- SMB insecure guest logons: https://learn.microsoft.com/en-us/windows-server/storage/file-server/enable-insecure-guest-logons-smb2-and-smb3
- Windows 10 22H2 security baseline: https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-10-version-22h2-security-baseline/3655724
