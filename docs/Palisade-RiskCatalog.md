# Palisade risk catalog

Palisade 1.36.0. 664 checks across 17 categories. Severity reflects the risk of the insecure state; Impact reflects the likelihood that the recommended setting breaks something. Technique IDs are validated against MITRE Enterprise ATT&CK v20.1.

| Category | Checks |
|---|---|
| Updates & Lifecycle | 8 |
| Microsoft Defender Antivirus | 28 |
| Attack Surface Reduction Rules | 18 |
| Windows Firewall | 5 |
| Network Protocols & Exposure | 62 |
| Remote Access | 16 |
| Credential Protection | 17 |
| Local Accounts & Password Policy | 13 |
| Privilege & UAC | 21 |
| Execution & Content Trust | 30 |
| Logging & Visibility | 28 |
| Platform & Boot Integrity | 21 |
| Data Protection | 6 |
| Security Service Integrity | 7 |
| Persistence & Tampering Indicators | 39 |
| Lockdown (opt-in) | 7 |
| Microsoft Security Baseline | 338 |

## Updates & Lifecycle

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| UPD-SUPPORT | Critical | Windows version still receives security updates | T1190, T1203, T1068 | Run a Windows 11 release inside its servicing window (Home/Pro 24 months, Enterprise/Education 36 months), or, where Microsoft sells them (Windows 10 22H2, LTSB 2016, LTSC 2021), take part in Extended Security Updates. | Depends on install date; Windows does not upgrade feature releases on managed devices automatically. | None |  |
| UPD-RECENT | High | Latest quality update installed recently | T1190, T1203 | Newest installed cumulative update is less than 45 days old. | Windows Update installs monthly updates automatically unless deferred or blocked. | None |  |
| UPD-POLICY | High | Windows Update not disabled by policy | T1685 | NoAutoUpdate and DisableWindowsUpdateAccess absent or 0; AUOptions absent or not 1. | Not configured (updates enabled). | Low | Essential, Strict |
| UPD-PENDING | Low | Pending reboot to finish servicing |  | No pending reboot. | n/a | None |  |
| UPD-WSUS | High | WSUS update source uses HTTPS | T1557, T1072 | WUServer and WUStatusServer use https:// (or WSUS is not used) | Not configured: updates come from Microsoft Update over HTTPS | None |  |
| UPD-STOREAPPS | Medium | Store apps update by themselves | T1203 | AutoDownload absent or 4 | Not configured (the setting in the Store, on by default) | Low | Essential, Strict |
| UPD-PAUSED | Medium | Updates are not paused | T1190 | No pause in effect | Not paused | None |  |
| UPD-EOLSOFT | Medium | No installed software past its end of support | T1203, T1190 | No findings | n/a | None |  |

### UPD-SUPPORT - Windows version still receives security updates

**Risk.** An out-of-support build stops receiving security fixes, so every new Windows CVE stays exploitable indefinitely. Poor patch management is one of the ten misconfigurations NSA/CISA red teams find most often.

**What it does.** Checks that this Windows release is still inside Microsoft's servicing window, so it keeps getting security updates.

**Side effects (inferred).** Read-only. Fixing it means a feature update to a newer release: a long restart, possible driver or app compatibility changes, and some settings that the upgrade resets.

**Impact (None).** Upgrading the feature release is an OS update, not a setting; plan it through your normal update channel.

**ATT&CK:** T1190 Exploit Public-Facing Application; T1203 Exploitation for Client Execution; T1068 Exploitation for Privilege Escalation

**Basis:** VERIFIED: the lifecycle pages of Windows 11 (24H2 Home/Pro ended 2026-10-13; Ent/Edu 2027-10)
- https://learn.microsoft.com/en-us/lifecycle/products/windows-11-home-and-pro
- https://learn.microsoft.com/en-us/lifecycle/products/windows-11-enterprise-and-education
- https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a
- https://attack.mitre.org/techniques/T1190/
- https://attack.mitre.org/techniques/T1203/
- https://attack.mitre.org/techniques/T1068/

### UPD-RECENT - Latest quality update installed recently

**Risk.** Monthly cumulative updates close actively exploited vulnerabilities; a device that has not installed one in 45+ days is likely missing fixes for exploited CVEs.

**What it does.** Checks that a cumulative (quality) update was installed recently.

**Side effects (inferred).** Read-only. Installing the pending update restarts the PC; on rare occasions an update changes a driver or app behavior, and Update history lets you uninstall the latest one.

**Impact (None).** Read-only. Install pending updates through Windows Update.

**ATT&CK:** T1190 Exploit Public-Facing Application; T1203 Exploitation for Client Execution

**Basis:** INFERENCE: install time of the newest cumulative update package in the servicing store (Win32_QuickFixEngineering dates when there is none); 45-day threshold is a policy choice. VERIFIED (1.35.0): Monthly updates on the second Tuesday: one cumulative security update a month
- https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a
- https://learn.microsoft.com/en-us/windows/deployment/update/release-cycle
- https://attack.mitre.org/techniques/T1190/
- https://attack.mitre.org/techniques/T1203/

### UPD-POLICY - Windows Update not disabled by policy

**Risk.** Policies that disable automatic updates or block access to Windows Update freeze the patch level. Malware and careless tuning scripts both set these values.

**What it does.** Removes policy values that switch off or postpone Windows Update (NoAutoUpdate, DisableWindowsUpdateAccess, AUOptions 1 and similar).

**Side effects (inferred).** Windows Update returns to its normal schedule, including automatic downloads and restarts outside active hours. On managed devices WSUS, Intune or Group Policy may set the values again when they are applied the next time.

**Impact (Low).** Removing the values returns Windows Update to its default behavior. Managed devices may intentionally defer updates through WSUS or Intune instead.

**ATT&CK:** T1685 Disable or Modify Tools

**Basis:** VERIFIED: NoAutoUpdate and AUOptions (1: Keep my computer up to date is disabled in Automatic Updates), Manage additional Windows Update settings; the other values of AUOptions are those WindowsUpdate.admx offers; VERIFIED: ICM.admx (DisableWindowsUpdateAccess); INFERENCE: that Windows acts as with 4 when AUOptions is not set
- https://learn.microsoft.com/en-us/windows/deployment/update/waas-wu-settings
- https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a
- https://attack.mitre.org/techniques/T1685/

### UPD-PENDING - Pending reboot to finish servicing

**Risk.** Updates staged but awaiting restart are not protecting the system yet.

**What it does.** Detects servicing work that is waiting for a restart (updates, component store, pending file renames).

**Side effects (inferred).** Read-only. Until the PC restarts some fixes are not active, and further updates may refuse to install.

**Impact (None).** Read-only. Restart to complete servicing.

**Basis:** INFERENCE: CBS RebootPending / WU RebootRequired / PendingFileRenameOperations
- https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a

### UPD-WSUS - WSUS update source uses HTTPS

**Risk.** When a device takes updates from a WSUS server over plain HTTP, anyone on the network path can tamper with update metadata and get malicious software installed on the client.

**What it does.** Checks that a WSUS update source is reached over HTTPS rather than HTTP.

**Side effects (inferred).** Read-only. Switching the policy to HTTPS needs a WSUS certificate the PC trusts; otherwise updates stop arriving.

**Impact (None).** Read-only. Configure TLS on the WSUS server and point the policy at https://<fqdn>:8531.

**ATT&CK:** T1557 Adversary-in-the-Middle; T1072 Software Deployment Tools

**Basis:** VERIFIED: Microsoft Learn, Configure WSUS section 2.3 (use TLS; without it an attacker can install malicious software on clients)
- https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus
- https://attack.mitre.org/techniques/T1557/
- https://attack.mitre.org/techniques/T1072/

### UPD-STOREAPPS - Store apps update by themselves

**Risk.** Apps from the Microsoft Store, among them parts of Windows such as Photos and Notepad, get security fixes through the Store. With the update off, known holes stay open.

**What it does.** Turns the automatic update of Microsoft Store apps back on.

**Side effects (verified).** Apps update in the background, which uses some data. People cannot switch it off in the Store while the policy is set.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-applicationmanagement

**Impact (Low).** Store apps are updated in the background again. Leave it where Intune or Configuration Manager updates the apps.

**ATT&CK:** T1203 Exploitation for Client Execution

**Basis:** VERIFIED: WindowsStore.admx (DisableAutoInstall) and Policy CSP ApplicationManagement; INFERENCE: on by default in the Store
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-applicationmanagement
- https://attack.mitre.org/techniques/T1203/

### UPD-PAUSED - Updates are not paused

**Risk.** While updates are paused, fixes for flaws that are being used right now do not arrive. A pause is one click in Settings, can be renewed, and is easily forgotten; malware and tuning scripts set it too.

**What it does.** Looks for a pause of Windows Update, made in Settings or by policy.

**Side effects (verified).** Read-only. Resuming in Settings, Windows Update installs what was held back, which can need a restart.

- https://learn.microsoft.com/en-us/windows/deployment/update/waas-configure-wufb

**Impact (None).** Read-only. Resume updates in Settings, Windows Update.

**ATT&CK:** T1190 Exploit Public-Facing Application

**Basis:** VERIFIED: Configure Windows Update client policies (PausedQualityStatus and PausedFeatureStatus: 0 not paused, 1 paused, 2 resumed by itself); INFERENCE: a pause made in Settings ends at PauseUpdatesExpiryTime under WindowsUpdate\UX\Settings, a value name of the Windows Update programs
- https://learn.microsoft.com/en-us/windows/deployment/update/waas-configure-wufb
- https://attack.mitre.org/techniques/T1190/

### UPD-EOLSOFT - No installed software past its end of support

**Risk.** Software that its publisher no longer patches keeps every flaw found after that day: a browser plug-in, a runtime, an Office suite or a retired Store app. Removing it, or moving to a supported version, closes them all at once.

**What it does.** Compares installed programs and Store apps with a list of products whose security updates have ended.

**Side effects (inferred).** Read-only here. Removing an old runtime or Office version stops the programs that need it until they are moved to a supported one.

**Impact (None).** Read-only. The Running & Persistence tab lists each product with the day its updates ended. A Store app can be removed there; a program is uninstalled in Windows Settings.

**ATT&CK:** T1203 Exploitation for Client Execution; T1190 Exploit Public-Facing Application

**Basis:** VERIFIED: end-of-support dates from the publisher pages listed in docs/RESEARCH-1.5.md (Microsoft .NET and Office, Adobe Flash Player, Silverlight, CISA TA16-105A for QuickTime, the Windows deprecated features list); INFERENCE: the names installed programs and packages carry
- https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core
- https://support.microsoft.com/KB/5002369
- https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features
- https://us-cert.cisa.gov/ncas/alerts/TA16-105A
- https://attack.mitre.org/techniques/T1203/
- https://attack.mitre.org/techniques/T1190/

## Microsoft Defender Antivirus

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| AV-PRIMARY | Critical | An antivirus product is active and up to date | T1685 | At least one registered AV product reports enabled and up to date. | Microsoft Defender Antivirus active. | None |  |
| AV-DEFACTIVE | Medium | Microsoft Defender Antivirus is the active antivirus (review) | T1685 | Defender active (running mode Normal), or the other antivirus reviewed and known to cover what Defender would do | Active, unless another antivirus is installed | None |  |
| AV-RTP | Critical | Defender real-time protection on | T1685 | DisableRealtimeMonitoring = False | On | Low | Essential, Strict |
| AV-BEHAV | High | Defender behavior monitoring on | T1685, T1059 | DisableBehaviorMonitoring = False | On | Low | Essential, Strict |
| AV-IOAV | High | Defender scans downloads and attachments | T1566.001, T1105 | DisableIOAVProtection = False | On | Low | Essential, Strict |
| AV-SCRIPT | High | Defender script scanning on | T1059.001, T1059.005, T1059.007 | DisableScriptScanning = False | On | Low | Essential, Strict |
| AV-ARCHIVE | Low | Defender scans archive files | T1027 | DisableArchiveScanning = False | On | Low | Essential, Strict |
| AV-MAPS | High | Cloud-delivered protection (MAPS) on | T1204.002 | MAPSReporting = Advanced (2) | Advanced | Low | Essential, Strict |
| AV-SAMPLES | Medium | Automatic sample submission on | T1204.002 | SubmitSamplesConsent = Send safe samples (1) or Send all (3) | Send safe samples | Low | Essential, Strict |
| AV-BAFS | High | Block at first sight on | T1204.002 | DisableBlockAtFirstSeen = False | On | Low | Essential, Strict |
| AV-CLOUDLEVEL | Medium | Cloud block level High or stricter | T1204.002 | CloudBlockLevel = High (2), High+ (4) or Zero tolerance (6) | Default (0) | Medium | Strict |
| AV-CLOUDTIMEOUT | Low | Extended cloud check timeout | T1204.002 | CloudExtendedTimeout >= 20 (recommended 50) | 0 | Low | Strict |
| AV-NOTIFY | Medium | Warnings of Windows Security are not hidden | T1685.003 | DisableNotifications, HideSystray, UILockdown, HideSecureBoot and Notification_Suppress absent or 0 | All absent (shown) | Low | Essential, Strict |
| AV-DEVDRIVE | Medium | A Dev Drive is scanned for malware | T1685, T1564 | FltmgrDevDriveAllowAntivirusFilter absent or 1 | Absent (antivirus may attach) | Low | Essential, Strict |
| AV-PUA | Medium | Potentially unwanted app (PUA) blocking on | T1204.002, T1219 | PUAProtection = Enabled (1) | Audit (2): recorded, not blocked; block (1) on Windows 10 2004 and later in Microsoft Defender for Endpoint | Low | Essential, Strict |
| AV-NETPROT | High | Network protection in block mode | T1189, T1071.001, T1566.002 | EnableNetworkProtection = Enabled (1) | Disabled (0) | Low | Essential, Strict |
| AV-CFA | Medium | Controlled folder access (ransomware protection) | T1486 | EnableControlledFolderAccess = Enabled (1) | Disabled (0) | High | Strict |
| AV-TAMPER | High | Defender Tamper Protection on | T1685 | Tamper Protection on | On for consumer and most MDE-onboarded devices | None |  |
| AV-SIGAGE | High | Defender security intelligence is current | T1685 | Antivirus signature age <= 3 days | Updated several times a day | None |  |
| AV-EXCL | High | No broad or suspicious Defender exclusions | T1685, T1564.012 | No exclusions, or only narrow, documented application paths. | None configured | None |  |
| AV-POLICYOFF | Critical | Defender not disabled through policy registry values | T1685 | Policy disable values absent or 0. | Not configured | Low | Essential, Strict, Baseline |
| AV-AMSIPROV | High | An AMSI provider is registered, with its DLL on disk | T1685 | One or more providers under HKLM\SOFTWARE\Microsoft\AMSI\Providers with the DLL present | Defender (or the active AV) registers a signed provider | None |  |
| AV-AMSIWSH | Critical | AMSI not disabled for Windows Script Host | T1685 | AmsiEnable absent or 1 (HKCU and HKLM) | Absent (AMSI on) | Low | Essential, Strict |
| AV-BRUTEFORCE | Medium | Defender brute-force protection not switched off | T1110, T1021.001 | BruteForceProtectionConfiguredState = 1 (block); 0 (engine default) and 2 (audit) accepted | Not configured (0): the engine default applies | Low | Essential, Strict |
| AV-REMOTEENC | Medium | Defender remote encryption protection not switched off | T1486 | RemoteEncryptionProtectionConfiguredState = 1 (block); 0 (engine default) and 2 (audit) accepted | Not configured (0): the engine default applies | Low | Essential, Strict |
| AV-NISPARSERS | Medium | Network protection inspects every protocol it supports | T1071.001, T1685 | DisableTlsParsing, DisableHttpParsing, DisableDnsParsing, DisableDnsOverTcpParsing, DisableSshParsing, DisableRdpParsing, DisableFtpParsing, DisableSmtpParsing, DisableDatagramProcessing, DisableInboundConnectionFiltering all False | All False (inspected) | Low | Essential, Strict |
| AV-THREATACTIONS | High | Defender default threat actions do not let threats through | T1685 | No severity set to Allow, NoAction or None; per-threat overrides reviewed | Not set (0): the action the security intelligence gives | None |  |
| AV-EMAILSCAN | Low | Defender scans mailbox files | T1566.001 | DisableEmailScanning = False | Off (True) | Low | Strict |

### AV-PRIMARY - An antivirus product is active and up to date

**Risk.** With no active real-time antivirus, commodity malware and ransomware run unchallenged. If another antivirus is registered, Defender steps aside (disabled, or passive on a PC in Microsoft Defender for Endpoint or with Smart App Control on or in evaluation mode) and the Defender checks in this tool become informational.

**What it does.** Confirms through Windows Security Center that an antivirus is registered, enabled and up to date, and that one of another maker has a signed program of its own.

**Side effects (inferred).** Read-only. When another antivirus is the active product, Windows disables Defender, or runs it passive on a PC in Microsoft Defender for Endpoint or with Smart App Control on or in evaluation mode, and the Defender checks do not apply.

**Impact (None).** Read-only (Windows Security Center, client SKUs only).

**ATT&CK:** T1685 Disable or Modify Tools

**Basis:** INFERENCE: root\SecurityCenter2 AntiVirusProduct productState decoding is undocumented but widely used
- https://attack.mitre.org/techniques/T1685/

### AV-DEFACTIVE - Microsoft Defender Antivirus is the active antivirus (review)

**Risk.** With another antivirus on, Defender is disabled, or passive on a PC in Microsoft Defender for Endpoint, and its attack surface reduction rules, network protection, controlled folder access, cloud-delivered protection and PUA protection do not run. What protects the PC then depends on the other product, which may have no behavior-based blocking (EDR).

**What it does.** Reads which antivirus is on in Windows Security Center and the running mode Defender reports, and warns when Defender is not the active antivirus.

**Side effects (verified).** Read-only. With another antivirus active, the Defender checks of Palisade are N/A, and this check says what does not run instead: attack surface reduction rules, network protection, controlled folder access, cloud-delivered protection and PUA protection.

- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-passive-mode

**Impact (None).** Read-only. Palisade does not install or remove antivirus products.

**ATT&CK:** T1685 Disable or Modify Tools

**Basis:** VERIFIED: Microsoft Defender Antivirus compatibility with other security products (with a non-Microsoft antivirus, Defender goes into disabled mode on a Windows client not onboarded to Defender for Endpoint, or passive mode with Smart App Control on; network protection, attack surface reduction rules, controlled folder access, cloud-delivered protection and PUA protection run in active mode only); Microsoft Defender Antivirus in passive mode (AMRunningMode Normal, Passive, EDR Block Mode); INFERENCE: Security Center productState decoding, as AV-PRIMARY
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-passive-mode
- https://attack.mitre.org/techniques/T1685/

### AV-RTP - Defender real-time protection on

**Risk.** Real-time protection is the on-access scanner. Disabling it is the first thing hands-on-keyboard operators do before staging tools.

**What it does.** Turns on Defender real-time protection, which scans files as they are opened, created or run.

**Side effects (inferred).** A small CPU and disk cost during heavy file work (builds, unpacking archives, VM images). With Tamper Protection on, other tools cannot turn it off, which is intended.

**Impact (Low).** With Tamper Protection on, Windows ignores attempts to turn this off, which is intended.

**Quick toggle:** Defender real-time protection on

**ATT&CK:** T1685 Disable or Modify Tools

**Basis:** VERIFIED: Set-MpPreference reference
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://attack.mitre.org/techniques/T1685/

### AV-BEHAV - Defender behavior monitoring on

**Risk.** Behavior monitoring catches fileless and living-off-the-land activity that has no file on disk to scan.

**What it does.** Turns on behavior monitoring, which watches what running processes do instead of matching file signatures.

**Side effects (inferred).** Now and then a legitimate tool that behaves like malware (credential or automation tools, some anti-cheat software) is stopped and listed in Protection history.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1685 Disable or Modify Tools; T1059 Command and Scripting Interpreter

**Basis:** VERIFIED: Set-MpPreference reference
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://attack.mitre.org/techniques/T1685/
- https://attack.mitre.org/techniques/T1059/

### AV-IOAV - Defender scans downloads and attachments

**Risk.** IOAV scanning inspects files as browsers and mail clients write them, before the user opens the payload.

**What it does.** Scans files and attachments as they are downloaded.

**Side effects (inferred).** Downloads complete a moment later while the scan runs; files that are detected are quarantined.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1566.001 Spearphishing Attachment; T1105 Ingress Tool Transfer

**Basis:** VERIFIED: Set-MpPreference reference
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://attack.mitre.org/techniques/T1566/001/
- https://attack.mitre.org/techniques/T1105/

### AV-SCRIPT - Defender script scanning on

**Risk.** Script scanning (with AMSI) inspects PowerShell, VBScript and JScript content at execution time, including deobfuscated buffers.

**What it does.** Scans PowerShell, VBScript and JavaScript content through AMSI before it runs.

**Side effects (inferred).** Scripts that match known malicious patterns are blocked even when they are your own admin or test scripts.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1059.001 PowerShell; T1059.005 Visual Basic; T1059.007 JavaScript

**Basis:** INFERENCE: Set-MpPreference page wording for this parameter is inverted; standard semantics assumed
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://attack.mitre.org/techniques/T1059/001/
- https://attack.mitre.org/techniques/T1059/005/
- https://attack.mitre.org/techniques/T1059/007/

### AV-ARCHIVE - Defender scans archive files

**Risk.** Malware is commonly delivered inside ZIP/RAR/ISO containers; skipping archives leaves the payload unscanned until extraction.

**What it does.** Lets Defender look inside ZIP, CAB and other archive files during scans.

**Side effects (inferred).** Scheduled and full scans take longer on machines that hold large archives; real-time protection behaves the same.

**Impact (Low).** Slightly longer scans.

**ATT&CK:** T1027 Obfuscated Files or Information

**Basis:** VERIFIED: Set-MpPreference reference
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://attack.mitre.org/techniques/T1027/

### AV-MAPS - Cloud-delivered protection (MAPS) on

**Risk.** Cloud protection supplies verdicts for never-before-seen files within seconds; without it Defender relies on local signatures only, and several ASR rules (prevalence, obfuscated scripts, ransomware) stop working.

**What it does.** Joins cloud-delivered protection (MAPS) so Defender can ask Microsoft's cloud about files it does not recognize.

**Side effects (verified).** Details about detected and suspicious files are sent to Microsoft. Block at first sight, network protection and several ASR rules depend on it, so they stop working without it.

- https://learn.microsoft.com/en-us/defender-endpoint/configure-block-at-first-sight-microsoft-defender-antivirus
- https://learn.microsoft.com/en-us/defender-endpoint/network-protection
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Low).** Sends file metadata to Microsoft.

**ATT&CK:** T1204.002 Malicious File

**Basis:** VERIFIED: Set-MpPreference (0 Disabled, 1 Basic, 2 Advanced)
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://learn.microsoft.com/en-us/defender-endpoint/cloud-protection-configure
- https://attack.mitre.org/techniques/T1204/002/

### AV-SAMPLES - Automatic sample submission on

**Risk.** Block-at-first-sight needs automatic sample submission. With samples set to never send, unknown files are not detonated in the cloud.

**What it does.** Lets Defender send samples of suspicious files to Microsoft automatically (safe samples only at this level).

**Side effects (verified).** Executables and scripts can be uploaded for analysis without asking; files that may hold personal data, such as documents, still prompt. Block at first sight needs automatic submission.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender
- https://learn.microsoft.com/en-us/defender-endpoint/configure-block-at-first-sight-microsoft-defender-antivirus

**Impact (Low).** Sends suspicious files (without personal data, for safe samples) to Microsoft.

**ATT&CK:** T1204.002 Malicious File

**Basis:** VERIFIED: Defender CSP / Set-MpPreference (0 prompt, 1 safe, 2 never, 3 all)
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender
- https://attack.mitre.org/techniques/T1204/002/

### AV-BAFS - Block at first sight on

**Risk.** Holds new executables for a cloud verdict before first execution, which catches freshly compiled loaders.

**What it does.** Block at first sight: a file Defender has never seen is held while the cloud decides whether it is malicious.

**Side effects (verified).** The first run of a program just downloaded from the internet that Microsoft has not seen can pause for 10 seconds by default (up to 60 with the extended check), and users see a block message when the cloud says no.

- https://learn.microsoft.com/en-us/defender-endpoint/configure-block-at-first-sight-microsoft-defender-antivirus
- https://learn.microsoft.com/en-us/defender-endpoint/configure-cloud-block-timeout-period-microsoft-defender-antivirus

**Impact (Low).** Brief delay on first launch of unknown files.

**ATT&CK:** T1204.002 Malicious File

**Basis:** VERIFIED: Configure block at first sight
- https://learn.microsoft.com/en-us/defender-endpoint/configure-block-at-first-sight-microsoft-defender-antivirus
- https://attack.mitre.org/techniques/T1204/002/

### AV-CLOUDLEVEL - Cloud block level High or stricter

**Risk.** Raises how aggressively the cloud blocks unknown files. High catches more first-stage loaders at a modest false-positive cost.

**What it does.** Raises the cloud protection level to High or stricter, so unknown files are blocked more aggressively.

**Side effects (verified).** Microsoft says High raises the chance of false positives; High+ can also slow the PC, and Zero tolerance blocks every unknown executable. Expect more blocks of niche, unsigned or freshly compiled software.

- https://learn.microsoft.com/en-us/defender-endpoint/specify-cloud-protection-level-microsoft-defender-antivirus

**Impact (Medium).** More false positives on niche or self-built software. Test on developer workstations first.

**ATT&CK:** T1204.002 Malicious File

**Basis:** VERIFIED: Defender CSP CloudBlockLevel (0 default, 1 moderate, 2 high, 4 high+, 6 zero tolerance)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender
- https://learn.microsoft.com/en-us/defender-endpoint/cloud-protection-configure
- https://attack.mitre.org/techniques/T1204/002/

### AV-CLOUDTIMEOUT - Extended cloud check timeout

**Risk.** Gives the cloud more time (up to an extra 50 s) to analyze a suspicious file before it is allowed to run.

**What it does.** Extends how long Defender holds a suspicious file while it waits for the cloud verdict.

**Side effects (verified).** An unknown file can take up to 60 seconds in total to open instead of 10 when the cloud needs more time.

- https://learn.microsoft.com/en-us/defender-endpoint/configure-cloud-block-timeout-period-microsoft-defender-antivirus

**Impact (Low).** Unknown files may take longer to open.

**ATT&CK:** T1204.002 Malicious File

**Basis:** VERIFIED: Set-MpPreference (standard 10 s, extend by up to 50 s)
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://attack.mitre.org/techniques/T1204/002/

### AV-NOTIFY - Warnings of Windows Security are not hidden

**Risk.** With the warnings, the icon or whole pages of Windows Security hidden, people do not see that protection was switched off or that malware was found.

**What it does.** Shows the warnings, the icon and the pages of Windows Security that a policy had hidden.

**Side effects (inferred).** Notifications about threats and about protection that is off appear again. The icon returns after the next sign-in.

**Impact (Low).** Hidden pages, the icon and the warnings appear again. Organizations hide them on purpose where a security team gets the warnings instead.

**ATT&CK:** T1685.003 Modify or Spoof Tool UI

**Basis:** VERIFIED: WindowsDefenderSecurityCenter.admx and WindowsDefender.admx of Windows 11 26H2 (1 hides, not configured shows)
- https://attack.mitre.org/techniques/T1685/003/

### AV-DEVDRIVE - A Dev Drive is scanned for malware

**Risk.** A Dev Drive can be set up so that no antivirus sees what happens on it, which makes it a place for malware to work undisturbed.

**What it does.** Lets the antivirus see a Dev Drive.

**Side effects (verified).** Reading and writing on a Dev Drive becomes slower than without a scan. A trusted Dev Drive still uses the faster performance mode of Microsoft Defender. A restart is needed.

- https://learn.microsoft.com/en-us/windows/dev-drive/

**Impact (Low).** Building software on a Dev Drive gets slower where the antivirus was kept out before.

**ATT&CK:** T1685 Disable or Modify Tools; T1564 Hide Artifacts

**Basis:** VERIFIED: refs.admx and .adml (EnableDevDrive, with the restart it needs) and Policy CSP FileSystem
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-filesystem
- https://attack.mitre.org/techniques/T1685/
- https://attack.mitre.org/techniques/T1564/

### AV-PUA - Potentially unwanted app (PUA) blocking on

**Risk.** PUA blocking stops bundleware, crypto-miners and dual-use tools (including some remote access tools) that are not classified as malware.

**What it does.** Blocks potentially unwanted applications: adware, bundleware that installs other software, and tools built to evade security products.

**Side effects (verified).** Some free-software installers with bundled offers and ad-supported tools are blocked and quarantined, with a notification that starts with PUA:. Restore the file from Protection history if you trust it.

- https://learn.microsoft.com/en-us/defender-endpoint/detect-block-potentially-unwanted-apps-microsoft-defender-antivirus

**Impact (Low).** Some free-software installers with bundled offers will be blocked.

**Quick toggle:** Block potentially unwanted apps

**ATT&CK:** T1204.002 Malicious File; T1219 Remote Access Tools

**Basis:** VERIFIED: Set-MpPreference (Disabled, Enabled, AuditMode)
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://learn.microsoft.com/en-us/defender-endpoint/detect-block-potentially-unwanted-apps-microsoft-defender-antivirus
- https://attack.mitre.org/techniques/T1204/002/
- https://attack.mitre.org/techniques/T1219/

### AV-NETPROT - Network protection in block mode

**Risk.** Network protection applies SmartScreen reputation to all outbound connections from every process (not just Edge), blocking phishing, C2 and exploit-kit domains.

**What it does.** Turns on network protection in block mode: connections from any app to hosts known as malicious are blocked, not only in the browser, and a host of unknown reputation gives a warning.

**Side effects (verified).** A toast appears when a site is blocked, browsers other than Edge are covered only while QUIC and Encrypted Client Hello are off, and tools that reach unusual hosts can be cut off. It needs real-time protection, behavior monitoring and cloud protection, and policy changes can take up to two hours to apply.

- https://learn.microsoft.com/en-us/defender-endpoint/network-protection

**Impact (Low).** Sites known as bad are blocked; for one of unknown reputation the user gets a warning that can be passed. Microsoft lists Pro and Enterprise as supported, not Home. Audit mode (2) only records what it would block, so it does not pass.

**Quick toggle:** Network protection (block)

**ATT&CK:** T1189 Drive-by Compromise; T1071.001 Web Protocols; T1566.002 Spearphishing Link

**Basis:** VERIFIED: Set-MpPreference (Disabled, Enabled, AuditMode)
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://attack.mitre.org/techniques/T1189/
- https://attack.mitre.org/techniques/T1071/001/
- https://attack.mitre.org/techniques/T1566/002/

### AV-CFA - Controlled folder access (ransomware protection)

**Risk.** Blocks untrusted processes from modifying files in protected folders (Documents, Pictures, Desktop...), which blunts ransomware encryption of user data.

**What it does.** Controlled folder access: only trusted apps may change files in Documents, Pictures, Videos, Music, Favorites, the Public folders and boot sectors.

**Side effects (verified).** Unknown apps that save into those folders (games, older editors, backup or sync tools) fail to save and the user gets a "Controlled folder access blocked" message until the app is allowed. PowerShell is not trusted by default, so its transcripts written to Documents are blocked too. Microsoft recommends audit mode first.

- https://learn.microsoft.com/en-us/defender-endpoint/controlled-folders

**Impact (High).** Legitimate apps that save to Documents may be blocked until allowed, PowerShell transcripts written there among them. Start in audit mode (2) on production machines.

**Quick toggle:** Ransomware: controlled folder access

**ATT&CK:** T1486 Data Encrypted for Impact

**Basis:** VERIFIED: Set-MpPreference (Disabled, Enabled, AuditMode); Policy CSP Defender (3 blocks writes to disk sectors only and lets untrusted apps change files in protected folders, so it does not pass)
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender
- https://attack.mitre.org/techniques/T1486/

### AV-TAMPER - Defender Tamper Protection on

**Risk.** Tamper Protection prevents local admins and malware from disabling Defender components through PowerShell, the registry or Group Policy.

**What it does.** Reports whether Tamper Protection is on; it stops tools and malware from changing Defender's key settings.

**Side effects (inferred).** Read-only, because only Windows Security, Intune, the Microsoft Defender portal and Configuration Manager with tenant attach can change it. While it is on, scripts and policies that try to switch Defender features off are ignored, including your own.

**Impact (None).** Tamper Protection cannot be changed by scripts; turn it on in Windows Security > Virus & threat protection settings, or through Intune, the Microsoft Defender portal or Configuration Manager with tenant attach.

**ATT&CK:** T1685 Disable or Modify Tools

**Basis:** INFERENCE: Get-MpComputerStatus IsTamperProtected
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://attack.mitre.org/techniques/T1685/

### AV-SIGAGE - Defender security intelligence is current

**Risk.** Stale signatures miss current malware families; signatures older than a week usually mean updates are blocked or broken.

**What it does.** Checks that Defender's security intelligence (definitions) is recent.

**Side effects (inferred).** Read-only. Updating downloads new definitions in the background and needs no restart.

**Impact (None).** Read-only. Run Update-MpSignature or Windows Update.

**ATT&CK:** T1685 Disable or Modify Tools

**Basis:** INFERENCE: Get-MpComputerStatus AntivirusSignatureAge
- https://attack.mitre.org/techniques/T1685/

### AV-EXCL - No broad or suspicious Defender exclusions

**Risk.** Attackers add exclusions (whole drives, %TEMP%, user profiles, .exe/.ps1 extensions, powershell.exe) so their tooling is never scanned. The exclusions of attack surface reduction rules, the programs allowed through controlled folder access, and the exclusions of brute-force and remote encryption protection open the same kind of hole in those protections. Any exclusion is non-default and deserves review.

**What it does.** Lists Defender exclusions, and those of attack surface reduction, controlled folder access, brute-force and remote encryption protection, that are broad (whole drives, user-writable folders, common file types) or look suspicious.

**Side effects (inferred).** Read-only. Removing an exclusion a vendor asked for (databases, backup agents, build folders) can slow that workload or cause scan conflicts. When a policy hides the exclusions from administrators, the check cannot list them and warns.

**Impact (None).** Read-only here; remove unneeded exclusions in Windows Security or with Remove-MpPreference after review.

**ATT&CK:** T1685 Disable or Modify Tools; T1564.012 File/Path Exclusions

**Basis:** INFERENCE: Get-MpPreference Exclusion* plus policy Exclusions keys; non-admins cannot read exclusions. VERIFIED (1.21.0): AttackSurfaceReductionOnlyExclusions and ControlledFolderAccessAllowedApplications (Set-MpPreference); INFERENCE: AttackSurfaceReductionRules_RuleSpecificExclusions, BruteForceProtectionExclusions and RemoteEncryptionProtectionExclusions, named only in the Defender WMI class and CSP
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://learn.microsoft.com/en-us/defender-endpoint/configure-exclusions-microsoft-defender-antivirus
- https://attack.mitre.org/techniques/T1685/
- https://attack.mitre.org/techniques/T1564/012/

### AV-POLICYOFF - Defender not disabled through policy registry values

**Risk.** Values such as DisableAntiSpyware or the Real-Time Protection policy keys are classic tampering. Current Defender platforms ignore some of them when Tamper Protection is on, but their presence still means something tried to switch Defender off.

**What it does.** Removes policy values that switch Defender or its components off (DisableAntiSpyware, DisableRealtimeMonitoring and similar).

**Side effects (inferred).** Defender protection comes back. If another antivirus is meant to be primary, Windows switches Defender off by itself; on managed devices the policy may be applied again.

**Impact (Low).** Removing these values has no downside unless an enterprise intentionally runs another AV, in which case Windows switches Defender off by itself.

**ATT&CK:** T1685 Disable or Modify Tools

**Basis:** VERIFIED: WindowsDefender.admx of Windows 11 26H2 (the names, and that 0 for DisableAntiSpyware runs Defender whatever other antivirus is installed). VERIFIED (1.35.0): DisableAntiVirus: named beside DisableAntiSpyware as a legacy switch; ignored on MDE devices from platform 4.18.2108.4
- https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/security-malware-windows-defender-disableantispyware
- https://attack.mitre.org/techniques/T1685/

### AV-AMSIPROV - An AMSI provider is registered, with its DLL on disk

**Risk.** The Antimalware Scan Interface lets AV inspect script content after deobfuscation. With no provider registered, or none whose DLL is there, PowerShell/VBA/JScript buffers are never inspected. A provider that is not signed is judged in the inventory under PERS-EVASION (1.24.0: one check per place).

**What it does.** Checks that an AMSI provider, which lets antivirus scan scripts in memory, is registered with its DLL on disk.

**Side effects (inferred).** Read-only. A missing provider can point to tampering; the usual fix is reinstalling the security product. An unsigned provider is listed under PERS-EVASION.

**Impact (None).** Read-only. A missing provider usually means AV tampering or a broken AV install; reinstall or repair the antivirus.

**ATT&CK:** T1685 Disable or Modify Tools

**Basis:** INFERENCE: AMSI provider registration key and COM InprocServer32 path; the DLL read from disk (1.24.0: its signature is judged under PERS-EVASION)
- https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal
- https://attack.mitre.org/techniques/T1685/

### AV-AMSIWSH - AMSI not disabled for Windows Script Host

**Risk.** Setting AmsiEnable = 0 under Windows Script\Settings switches off AMSI scanning for VBScript/JScript run by wscript/cscript. It is a known evasion value with no legitimate use.

**What it does.** Removes the value that turns AMSI off for Windows Script Host (VBScript and JScript).

**Side effects (inferred).** Scripts run through wscript and cscript are scanned again, so ones that look malicious are blocked.

**Impact (Low).** Removing the value restores default AMSI behavior.

**ATT&CK:** T1685 Disable or Modify Tools

**Basis:** INFERENCE: documented in public threat research; no Microsoft primary doc
- https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal
- https://attack.mitre.org/techniques/T1685/

### AV-BRUTEFORCE - Defender brute-force protection not switched off

**Risk.** Brute-force protection detects and blocks attempts to force sign-ins and sessions (RDP, SMB) from other devices. Switching it off (4) is a step an attacker takes before guessing passwords over the network.

**What it does.** Sets Defender brute-force protection to block.

**Side effects (verified).** An address that keeps failing to sign in to this PC over the network (RDP, SMB) is blocked for a while.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference

**Impact (Low).** Repeated failed sign-ins from one address get that address blocked for a while.

**ATT&CK:** T1110 Brute Force; T1021.001 Remote Desktop Protocol

**Basis:** VERIFIED: Defender CSP BehavioralNetworkBlocks/BruteForceProtection (0 not configured, engine default; 1 block; 2 audit; 4 off); Set-MpPreference -BruteForceProtectionConfiguredState
- https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://attack.mitre.org/techniques/T1110/
- https://attack.mitre.org/techniques/T1021/001/

### AV-REMOTEENC - Defender remote encryption protection not switched off

**Risk.** Remote encryption protection detects and blocks attempts from another device to replace local files with encrypted copies over the network, which is how ransomware on one PC encrypts the shares of others.

**What it does.** Sets Defender remote encryption protection to block.

**Side effects (verified).** A device that replaces files on this PC with encrypted copies over the network is blocked from connecting for a while.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference

**Impact (Low).** A device that writes encrypted copies over files on this PC can be blocked from connecting for a while.

**ATT&CK:** T1486 Data Encrypted for Impact

**Basis:** VERIFIED: Defender CSP BehavioralNetworkBlocks/RemoteEncryptionProtection (0 not configured, 1 block, 2 audit, 4 off); Set-MpPreference -RemoteEncryptionProtectionConfiguredState
- https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://attack.mitre.org/techniques/T1486/

### AV-NISPARSERS - Network protection inspects every protocol it supports

**Risk.** Network protection and the network inspection system read TLS, HTTP, DNS, SSH, RDP, FTP and SMTP traffic and UDP datagrams. Each can be switched off on its own, which leaves that traffic unchecked while network protection still reads as on.

**What it does.** Makes network protection inspect every protocol it supports (TLS, HTTP, DNS, SSH, RDP, FTP, SMTP, UDP datagrams, inbound connections).

**Side effects (verified).** These are the defaults. Inspection costs a little network throughput, and a site blocked by network protection is blocked whatever protocol reaches it.

- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp

**Impact (Low).** Inspection costs a little network throughput.

**ATT&CK:** T1071.001 Web Protocols; T1685 Disable or Modify Tools

**Basis:** VERIFIED: Set-MpPreference (network protection inspects TLS traffic by default; DisableDatagramProcessing, UDP inspection) and Defender CSP (each parsing setting, 0 default enabled); DisableQuicParsing and EnableDnsSinkhole are deprecated and left out
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp
- https://attack.mitre.org/techniques/T1071/001/
- https://attack.mitre.org/techniques/T1685/

### AV-THREATACTIONS - Defender default threat actions do not let threats through

**Risk.** Defender acts on what it finds by severity. Setting a severity, or one threat, to Allow (6), NoAction (9) or None (11) means Defender finds the malware and leaves it running: a quiet way to switch protection off that the Defender status still shows as on.

**What it does.** Reports the actions Defender takes on threats by severity, and on single threats, where they are set.

**Side effects (verified).** Read-only. Allow (6) and None (11) cannot be set while Tamper Protection is on. A threat allowed with Allow on device in Windows Security is listed for review: removing it lets Defender quarantine that file again.

- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp

**Impact (None).** Read-only. Remove the overrides with Set-MpPreference or at their source (Group Policy, Intune).

**ATT&CK:** T1685 Disable or Modify Tools

**Basis:** VERIFIED: Set-MpPreference ThreatAction values (0 default, 1 Clean, 2 Quarantine, 3 Remove, 6 Allow, 8 UserDefined, 9 NoAction, 10 Block, 11 None; 6 and 11 cannot be set while Tamper Protection is on); Policy CSP Defender ThreatSeverityDefaultAction
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender
- https://attack.mitre.org/techniques/T1685/

### AV-EMAILSCAN - Defender scans mailbox files

**Risk.** With e-mail scanning on, scheduled and on-demand scans look inside mail files (DBX, MBX and MIME), so a malicious attachment kept in one is found before someone opens it. The mail stores of current mail clients are not covered; the DISA STIG requires it.

**What it does.** Lets Defender scan inside DBX, MBX and MIME mail files during scheduled and on-demand scans.

**Side effects (verified).** Those scans take longer where such files are kept; real-time protection is unchanged. Threats found inside old PST files are reported but cannot be removed from them.

- https://learn.microsoft.com/en-us/defender-endpoint/configure-advanced-scan-types-microsoft-defender-antivirus

**Impact (Low).** Scheduled and on-demand scans take longer where such mail files are kept.

**ATT&CK:** T1566.001 Spearphishing Attachment

**Basis:** VERIFIED: Set-MpPreference reference (DisableEmailScanning); Configure scanning options (DBX, MBX and MIME files; PST only from old Outlook, not remediated); INFERENCE: DISA Microsoft Defender Antivirus STIG V-75239 and CIS 18.10.42.13.3
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- https://learn.microsoft.com/en-us/defender-endpoint/configure-advanced-scan-types-microsoft-defender-antivirus
- https://public.cyber.mil/stigs/downloads/
- https://attack.mitre.org/techniques/T1566/001/

## Attack Surface Reduction Rules

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| ASR-VULNDRV | High | ASR: Block abuse of exploited vulnerable signed drivers | T1068, T1014 | Block (1) | Not configured (off) | Low | Essential, Strict, Baseline |
| ASR-LSASS | High | ASR: Block credential stealing from LSASS | T1003.001 | Block (1) | Not configured (off) | Low | Essential, Strict, Baseline |
| ASR-WMIPERSIST | High | ASR: Block persistence through WMI event subscription | T1546.003 | Block (1) | Not configured (off) | Low | Essential, Strict, Baseline |
| ASR-OFFICECHILD | High | ASR: Block all Office applications from creating child processes | T1204.002, T1566.001, T1059 | Block (1) | Not configured (off) | Medium | Strict, Baseline |
| ASR-EMAILEXE | High | ASR: Block executable content from email client and webmail | T1566.001 | Block (1) | Not configured (off) | Low | Strict, Baseline |
| ASR-OBFUSCATED | High | ASR: Block execution of potentially obfuscated scripts | T1027, T1059.001 | Block (1) | Not configured (off) | Medium | Strict, Baseline |
| ASR-JSVBSDL | High | ASR: Block JavaScript or VBScript from launching downloaded executable content | T1059.007, T1059.005, T1105 | Block (1) | Not configured (off) | Low | Strict, Baseline |
| ASR-OFFICEEXE | High | ASR: Block Office applications from creating executable content | T1204.002, T1566.001 | Block (1) | Not configured (off) | Low | Strict, Baseline |
| ASR-OFFICEINJ | Medium | ASR: Block Office applications from injecting code into other processes | T1055 | Block (1) | Not configured (off) | Medium | Strict, Baseline |
| ASR-OFFICECOMM | Medium | ASR: Block Office communication application from creating child processes | T1566.001, T1204.002 | Block (1) | Not configured (off) | Low | Strict, Baseline |
| ASR-ADOBECHILD | Medium | ASR: Block Adobe Reader from creating child processes | T1204.002, T1203 | Block (1) | Not configured (off) | Low | Strict, Baseline |
| ASR-WIN32API | Medium | ASR: Block Win32 API calls from Office macros | T1106, T1204.002 | Block (1) | Not configured (off) | Medium | Strict, Baseline |
| ASR-PSEXECWMI | Medium | ASR: Block process creations originating from PSExec and WMI commands | T1569.002, T1047 | Block (1) | Not configured (off) | High | Strict, Baseline |
| ASR-USB | Medium | ASR: Block untrusted and unsigned processes that run from USB | T1091 | Block (1) | Not configured (off) | Low | Strict, Baseline |
| ASR-RANSOM | High | ASR: Use advanced protection against ransomware | T1486 | Block (1) | Not configured (off) | Medium | Strict, Baseline |
| ASR-SAFEMODE | Medium | ASR: Block rebooting machine in Safe Mode | T1688 | Block (1) | Not configured (off) | Low | Strict |
| ASR-COPIEDTOOLS | Medium | ASR: Block use of copied or impersonated system tools | T1036.003 | Audit (2) | Not configured (off) | Medium | Strict |
| ASR-PREVALENCE | Medium | ASR: Block executable files unless they meet a prevalence, age, or trusted list criterion | T1204.002 | Audit (2) | Not configured (off) | High | Strict |

### ASR-VULNDRV - ASR: Block abuse of exploited vulnerable signed drivers

**Risk.** Attack surface reduction rule "Block abuse of exploited vulnerable signed drivers" (GUID 56a863a9-875e-4185-98a7-b882c64b5ce5).

**What it does.** Blocks apps from writing known-vulnerable signed drivers to disk, the bring-your-own-vulnerable-driver technique.

**Side effects (verified).** Drivers that are already installed keep loading; only saving a listed driver is blocked. Old hardware, overclocking or RGB utilities that ship such a driver can fail to install.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Low).** Standard protection rule. Blocks writing known-vulnerable signed drivers to disk (BYOVD). It does not unload drivers that are already present.

**ATT&CK:** T1068 Exploitation for Privilege Escalation; T1014 Rootkit

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1068/
- https://attack.mitre.org/techniques/T1014/

### ASR-LSASS - ASR: Block credential stealing from LSASS

**Risk.** Attack surface reduction rule "Block credential stealing from LSASS" (GUID 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2).

**What it does.** Blocks other processes from opening LSASS memory to read credentials.

**Side effects (verified).** Microsoft notes many audit events, no warn mode and a known break with Quest DirSync Password Sync. Where LSA protection (CRED-LSAPPL) is on, the rule is not needed and adds nothing.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction

**Impact (Low).** Standard protection rule. Microsoft says it is redundant when LSA protection or Credential Guard is on, but harmless. Expect a high volume of audit events. Warn mode is not supported.

**ATT&CK:** T1003.001 LSASS Memory

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1003/001/

### ASR-WMIPERSIST - ASR: Block persistence through WMI event subscription

**Risk.** Attack surface reduction rule "Block persistence through WMI event subscription" (GUID e6db77e5-3df2-4cf1-b95a-636979351e5b).

**What it does.** Blocks creating permanent WMI event subscriptions, a fileless way to survive reboots.

**Side effects (verified).** Configuration Manager relies heavily on WMI, so Microsoft says to test in audit mode first where it is used; monitoring agents that register WMI subscriptions can fail.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Low).** Standard protection rule. If Configuration Manager is in use, test in audit mode first.

**ATT&CK:** T1546.003 Windows Management Instrumentation Event Subscription

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1546/003/

### ASR-OFFICECHILD - ASR: Block all Office applications from creating child processes

**Risk.** Attack surface reduction rule "Block all Office applications from creating child processes" (GUID d4f940ab-401b-4efc-aadc-ad5f3c50688a).

**What it does.** Stops Word, Excel, PowerPoint, OneNote and Access from starting other programs.

**Side effects (verified).** Add-ins and macros that launch helpers (PDF converters, ERP or CRM connectors, mail-merge tools) stop working. Enforced only when Office is installed under Program Files.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Breaks Office add-ins and macros that legitimately spawn processes. Enforced only when Office is installed under Program Files.

**ATT&CK:** T1204.002 Malicious File; T1566.001 Spearphishing Attachment; T1059 Command and Scripting Interpreter

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1204/002/
- https://attack.mitre.org/techniques/T1566/001/
- https://attack.mitre.org/techniques/T1059/

### ASR-EMAILEXE - ASR: Block executable content from email client and webmail

**Risk.** Attack surface reduction rule "Block executable content from email client and webmail" (GUID be9ba2d9-53ea-4cdc-84e5-9b1eeee46550).

**What it does.** Blocks executables and scripts started from Outlook or from files downloaded out of webmail.

**Side effects (inferred).** Programs cannot be run straight from an email; users have to get them another way, which rarely affects legitimate work.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Low).** Rarely breaks legitimate workflows.

**ATT&CK:** T1566.001 Spearphishing Attachment

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1566/001/

### ASR-OBFUSCATED - ASR: Block execution of potentially obfuscated scripts

**Risk.** Attack surface reduction rule "Block execution of potentially obfuscated scripts" (GUID 5beb7efe-fd9a-4556-801d-275e5ffc04cc).

**What it does.** Blocks scripts that look obfuscated; Microsoft names PowerShell scripts as covered.

**Side effects (verified).** It needs AMSI and cloud protection. Minified or packed installer and admin scripts are occasionally blocked.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Requires cloud-delivered protection. Occasionally flags minified or packed admin scripts.

**ATT&CK:** T1027 Obfuscated Files or Information; T1059.001 PowerShell

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1027/
- https://attack.mitre.org/techniques/T1059/001/

### ASR-JSVBSDL - ASR: Block JavaScript or VBScript from launching downloaded executable content

**Risk.** Attack surface reduction rule "Block JavaScript or VBScript from launching downloaded executable content" (GUID d3e037e1-3eb8-44c8-a917-57927947596d).

**What it does.** Stops JavaScript or VBScript from starting executables they have just downloaded.

**Side effects (verified).** Old web-based installers and logon scripts that download and then run a program fail. Unlike the LSASS and Office injection rules, this rule does support warn mode.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction

**Impact (Low).** Breaks old web-based installers and logon scripts that download and run a program. Warn mode is supported (Microsoft lists only the LSASS and Office injection rules as unsupported).

**ATT&CK:** T1059.007 JavaScript; T1059.005 Visual Basic; T1105 Ingress Tool Transfer

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1059/007/
- https://attack.mitre.org/techniques/T1059/005/
- https://attack.mitre.org/techniques/T1105/

### ASR-OFFICEEXE - ASR: Block Office applications from creating executable content

**Risk.** Attack surface reduction rule "Block Office applications from creating executable content" (GUID 3b576869-a4ec-4529-8536-b80a7769e899).

**What it does.** Keeps executable files that Office apps or their macros write to disk from being opened or run.

**Side effects (verified).** Macros and add-ins that generate or unpack executables fail. Where Office is installed makes no difference for this rule.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Low).** Not affected by the Office install location.

**ATT&CK:** T1204.002 Malicious File; T1566.001 Spearphishing Attachment

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1204/002/
- https://attack.mitre.org/techniques/T1566/001/

### ASR-OFFICEINJ - ASR: Block Office applications from injecting code into other processes

**Risk.** Attack surface reduction rule "Block Office applications from injecting code into other processes" (GUID 75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84).

**What it does.** Stops Office apps from injecting code into other processes.

**Side effects (verified).** It covers Word, Excel, OneNote and PowerPoint, and only when Office is installed under Program Files. Microsoft 365 Apps must be restarted for it to apply, it has no warn mode, and Microsoft lists conflicts with BeyondTrust Privilege Guard and Heimdal.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction

**Impact (Medium).** Requires restarting Microsoft 365 Apps. Known incompatibilities include BeyondTrust Privilege Guard and Heimdal. Warn mode is not supported.

**ATT&CK:** T1055 Process Injection

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1055/

### ASR-OFFICECOMM - ASR: Block Office communication application from creating child processes

**Risk.** Attack surface reduction rule "Block Office communication application from creating child processes" (GUID 26190899-1602-49e8-8b27-eb1d0a1ce869).

**What it does.** Stops Outlook from starting other programs.

**Side effects (verified).** Outlook add-ins or rules that launch helper programs stop working. Enforced only when Office is installed under Program Files.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Low).** Applies to Outlook. Enforced only when Office is installed under Program Files.

**ATT&CK:** T1566.001 Spearphishing Attachment; T1204.002 Malicious File

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1566/001/
- https://attack.mitre.org/techniques/T1204/002/

### ASR-ADOBECHILD - ASR: Block Adobe Reader from creating child processes

**Risk.** Attack surface reduction rule "Block Adobe Reader from creating child processes" (GUID 7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c).

**What it does.** Stops Adobe Reader from starting other programs.

**Side effects (inferred).** Reader plug-ins or workflows that open another application stop working; this is rare in practice.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Low).** Rarely breaks legitimate workflows.

**ATT&CK:** T1204.002 Malicious File; T1203 Exploitation for Client Execution

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1204/002/
- https://attack.mitre.org/techniques/T1203/

### ASR-WIN32API - ASR: Block Win32 API calls from Office macros

**Risk.** Attack surface reduction rule "Block Win32 API calls from Office macros" (GUID 92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b).

**What it does.** Blocks Office VBA macros from calling Win32 APIs.

**Side effects (verified).** Legacy VBA that uses Declare statements, common in finance and engineering workbooks, stops working. It needs AMSI.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Breaks legacy VBA that declares Win32 APIs. Client-only rule.

**ATT&CK:** T1106 Native API; T1204.002 Malicious File

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1106/
- https://attack.mitre.org/techniques/T1204/002/

### ASR-PSEXECWMI - ASR: Block process creations originating from PSExec and WMI commands

**Risk.** Attack surface reduction rule "Block process creations originating from PSExec and WMI commands" (GUID d1e49aac-8f56-4280-b9ba-993a6d77406c).

**What it does.** Blocks processes started through PsExec or WMI, the usual routes for remote execution and lateral movement.

**Side effects (verified).** Breaks Configuration Manager and many deployment, RMM and remote-support tools that start processes over WMI or PsExec. Use audit mode first; Microsoft says not to mix deployment methods for it on Configuration Manager devices.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (High).** Configuration Manager depends heavily on WMI and breaks under this rule. Use audit mode (2) on SCCM-managed devices.

**ATT&CK:** T1569.002 Service Execution; T1047 Windows Management Instrumentation

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1569/002/
- https://attack.mitre.org/techniques/T1047/

### ASR-USB - ASR: Block untrusted and unsigned processes that run from USB

**Risk.** Attack surface reduction rule "Block untrusted and unsigned processes that run from USB" (GUID b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4).

**What it does.** Blocks unsigned or untrusted programs from running from USB drives and SD cards.

**Side effects (verified).** Portable tools on a USB stick are blocked. They can be copied to the PC, and the copies are blocked from running as well.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Low).** Files can still be copied from USB; only execution is blocked.

**ATT&CK:** T1091 Replication Through Removable Media

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1091/

### ASR-RANSOM - ASR: Use advanced protection against ransomware

**Risk.** Attack surface reduction rule "Use advanced protection against ransomware" (GUID c1db55ab-c21a-4637-bb3f-a12568109d35).

**What it does.** Uses cloud heuristics to block files that resemble ransomware.

**Side effects (verified).** It needs cloud protection, and benign unknown files can be blocked until they build a reputation.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Requires cloud-delivered protection. May temporarily block benign unknown files.

**ATT&CK:** T1486 Data Encrypted for Impact

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1486/

### ASR-SAFEMODE - ASR: Block rebooting machine in Safe Mode

**Risk.** Attack surface reduction rule "Block rebooting machine in Safe Mode" (GUID 33ddedf1-c6e0-47cb-833e-de6133960387).

**What it does.** Blocks commands that restart the PC into Safe Mode, a trick ransomware uses to run with antivirus off.

**Side effects (verified).** Admins who use bcdedit or bootcfg to boot into Safe Mode are blocked; Safe Mode stays reachable from the Windows Recovery Environment.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Low).** Ransomware reboots into Safe Mode to run with AV off. Safe Mode stays reachable from WinRE.

**ATT&CK:** T1688 Safe Mode Boot

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1688/

### ASR-COPIEDTOOLS - ASR: Block use of copied or impersonated system tools

**Risk.** Attack surface reduction rule "Block use of copied or impersonated system tools" (GUID c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb).

**What it does.** Blocks copied or renamed Windows system tools, a common way to dodge detection.

**Side effects (verified).** The heuristics can block legitimate third-party tools that ship their own copy of a system binary outside the default folders.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Heuristic rule that can block legitimate third-party executables, so the recommended mode here is audit (2).

**ATT&CK:** T1036.003 Rename Legitimate Utilities

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1036/003/

### ASR-PREVALENCE - ASR: Block executable files unless they meet a prevalence, age, or trusted list criterion

**Risk.** Attack surface reduction rule "Block executable files unless they meet a prevalence, age, or trusted list criterion" (GUID 01443614-cd74-433a-b99e-2ecdc07bfc25).

**What it does.** Blocks executables that are not common, old or trusted enough according to the cloud.

**Side effects (verified).** It needs cloud protection. Fresh builds, rare tools and in-house programs are blocked until they gain reputation or are excluded.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (High).** Requires cloud-delivered protection. High false-positive rate on developer and line-of-business software, so the recommended mode here is audit (2).

**ATT&CK:** T1204.002 Malicious File

**Basis:** VERIFIED: ASR rules reference (GUID, first Windows 10 version) and ASR overview (available on any edition with Microsoft Defender Antivirus, for example Windows 11 Home); modes 0 off, 1 block, 2 audit, 5 not configured, 6 warn
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-configure
- https://attack.mitre.org/techniques/T1204/002/

## Windows Firewall

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| FW-ENABLED | Critical | Windows Firewall on for all profiles | T1686.003 | Enabled = True on Domain, Private and Public | On (not configured = on) | Low | Essential, Strict |
| FW-INBOUND | High | Firewall blocks unsolicited inbound by default | T1686.003, T1021 | DefaultInboundAction = Block on all profiles | Block (not configured = block) | Low | Essential, Strict |
| FW-LOGDROP | Low | Firewall logs dropped packets | T1046 | LogBlocked = True, LogMaxSizeKilobytes >= 16384 on all profiles | Logging off, 4 MB | Low | Essential, Strict |
| FW-RULES | Medium | No risky non-default inbound allow rules | T1686.003, T1021 | Inbound allow rules limited to known applications and scoped addresses. | Built-in rule groups only | None |  |
| FW-PUBLICSHIELD | Medium | Public networks block all inbound connections (shields up) | T1021, T1210, T1046 | Public profile: AllowInboundRules = False, DefaultInboundAction = Block, firewall on | True (inbound allow rules apply), Block, on | Medium |  |

### FW-ENABLED - Windows Firewall on for all profiles

**Risk.** A disabled firewall profile exposes every listening service (SMB, RPC, RDP, third-party agents) to the local network. Turning the firewall off is a common pre-ransomware step.

**What it does.** Turns Windows Firewall on for the Domain, Private and Public profiles.

**Side effects (inferred).** Incoming connections without an allow rule are dropped, and apps that listen on the network may show a one-time prompt to allow access.

**Impact (Low).** No breakage for outbound traffic. Inbound allow rules still apply.

**Quick toggle:** Firewall on (all profiles)

**ATT&CK:** T1686.003 Windows Host Firewall

**Basis:** INFERENCE: Get-NetFirewallProfile ActiveStore values
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/
- https://attack.mitre.org/techniques/T1686/003/

### FW-INBOUND - Firewall blocks unsolicited inbound by default

**Risk.** With the default inbound action set to Allow, the firewall stops filtering inbound connections that no rule covers.

**What it does.** Sets the default inbound action to Block on every profile, so only connections that match an allow rule get in.

**Side effects (verified).** Services, games and local servers that listen without a firewall rule are no longer reachable from other machines; outbound traffic is not affected.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Low).** No breakage unless a service relied on the permissive default.

**ATT&CK:** T1686.003 Windows Host Firewall; T1021 Remote Services

**Basis:** INFERENCE: Get-NetFirewallProfile ActiveStore values
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/
- https://attack.mitre.org/techniques/T1686/003/
- https://attack.mitre.org/techniques/T1021/

### FW-LOGDROP - Firewall logs dropped packets

**Risk.** Dropped-packet logs show internal scanning and lateral-movement attempts that never reached a service, which is evidence that otherwise doesn't exist.

**What it does.** Logs dropped packets to pfirewall.log on every profile.

**Side effects (inferred).** A size-capped log is written under System32\LogFiles\Firewall; traffic itself is not affected.

**Impact (Low).** Writes %SystemRoot%\System32\LogFiles\Firewall\pfirewall.log.

**ATT&CK:** T1046 Network Service Discovery

**Basis:** INFERENCE: CIS Windows benchmark firewall logging recommendations
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/
- https://attack.mitre.org/techniques/T1046/

### FW-RULES - No risky non-default inbound allow rules

**Risk.** Third-party or hand-made inbound allow rules (especially for programs in user-writable folders, or open to Any on the Public profile) punch holes that attackers use for C2 listeners and lateral movement.

**What it does.** Reviews non-default inbound allow rules that open the machine widely (any program, port or address).

**Side effects (inferred).** Read-only. Removing a rule from the Persistence tab breaks whatever relied on it, such as game servers, file sharing or remote tools.

**Impact (None).** Review the Firewall rules list on the Running & Persistence tab.

**ATT&CK:** T1686.003 Windows Host Firewall; T1021 Remote Services

**Basis:** INFERENCE: NetSecurity cmdlets (Get-NetFirewallRule plus filters); a rule is non-built-in when its Group is not an indirect @resource string
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/
- https://attack.mitre.org/techniques/T1686/003/
- https://attack.mitre.org/techniques/T1021/

### FW-PUBLICSHIELD - Public networks block all inbound connections (shields up)

**Risk.** On hotel, airport and cafe networks every inbound allow rule is a service other people on that network can reach. Ignoring the rules on the Public profile closes all of them while leaving home and work networks alone.

**What it does.** Makes the firewall ignore every inbound allow rule while the PC is on a network marked Public, and keeps it on and blocking there.

**Side effects (inferred).** On public networks nothing can connect in, including apps you allowed before: Remote Desktop, file and printer sharing, casting, game hosting and local development servers. Outbound connections and their replies work as usual, and Private and Domain networks are not affected.

- https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile

**Impact (Medium).** On networks marked Public, nothing can connect in: Remote Desktop, file sharing, casting and local servers stop accepting connections.

**Quick toggle:** Block all inbound connections on public networks

**ATT&CK:** T1021 Remote Services; T1210 Exploitation of Remote Services; T1046 Network Service Discovery

**Basis:** VERIFIED: Set-NetFirewallProfile AllowInboundRules (False ignores the firewall rules) and DefaultInboundAction (what happens to traffic no rule decides)
- https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/
- https://attack.mitre.org/techniques/T1021/
- https://attack.mitre.org/techniques/T1210/
- https://attack.mitre.org/techniques/T1046/

## Network Protocols & Exposure

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| NET-SMB1SRV | Critical | SMBv1 server protocol disabled | T1210 | EnableSMB1Protocol = False | Disabled on clean installs since Windows 10 1709 | Low | Essential, Strict |
| NET-SMB1FEAT | High | SMB 1.0/CIFS optional feature removed | T1210 | Feature SMB1Protocol disabled | Not installed on Windows 11, nor on Windows 10 Pro from 1809, Enterprise and Education; on Windows 10 Home the client part is installed and removes itself after 15 days without use | Low | Essential, Strict |
| NET-SMBSIGNSRV | High | SMB server requires signing | T1557.001 | RequireSecuritySignature = True (server) | Required on 24H2+ Pro/Enterprise/Education; not required on Home or older builds | Low | Essential, Strict |
| NET-SMBSIGNCLI | High | SMB client requires signing | T1557.001 | RequireSecuritySignature = True (client) | Required on 24H2+ Pro/Enterprise/Education | Medium | Strict |
| NET-SMBGUEST | Medium | SMB insecure guest logons blocked | T1557, T1105 | AllowInsecureGuestAuth = 0 | Blocked on Enterprise, Education and Pro for Workstations, and on Pro from 24H2; still allowed on Home | Medium | Essential, Strict, Baseline |
| NET-NULLSESS | Medium | Anonymous (null session) access to shares and pipes restricted | T1135, T1087.001 | RestrictNullSessAccess = 1; NullSessionShares empty | Restricted | Low | Essential, Strict, Baseline |
| NET-LLMNR | High | LLMNR (multicast name resolution) disabled | T1557.001 | EnableMulticast = 0 | Enabled (policy not configured) | Low | Essential, Strict, Baseline |
| NET-NBTNS | High | NetBIOS name resolution disabled in the DNS client | T1557.001 | EnableNetbios = 0, in the policy where one is set | Not set: off on public networks, used on others (as 2); 3 (only after mDNS and LLMNR) in Insider builds | Low | Essential, Strict |
| NET-NETBT | Medium | NetBIOS over TCP/IP disabled on every interface | T1557.001, T1046 | NetbiosOptions = 2 on every Tcpip_{GUID} interface | 0 (use DHCP setting) | Medium | Strict |
| NET-NODETYPE | Low | NetBT node type P-node (no broadcasts) | T1557.001 | NodeType = 2 | Broadcast or hybrid (not configured) | Low | Essential, Strict, Baseline |
| NET-MDNS | Medium | mDNS resolver disabled | T1557.001 | EnableMDNS = 0, in the policy where one is set | Enabled | Medium | Strict |
| NET-WPAD | High | WinHTTP proxy auto-discovery (WPAD) disabled | T1557, T1187 | DisableWpad = 1 | WPAD enabled | Medium | Essential, Strict |
| NET-SRCROUTE | Low | IP source routing disabled | T1557 | Source-routed packets dropped (SourceRoutingBehavior = Drop) and DisableIPSourceRouting = 2, for IPv4 and IPv6 | DontForward: received, not forwarded | Low | Essential, Strict, Baseline |
| NET-ICMPREDIR | Low | ICMP redirects ignored | T1557 | Redirects ignored for IPv4 and IPv6 (IcmpRedirects = Disabled), and EnableICMPRedirect = 0 | Accepted | Low | Essential, Strict, Baseline |
| NET-NAMERELEASE | Low | NetBIOS name release requests ignored | T1498 | NoNameReleaseOnDemand = 1 | Honored | Low | Essential, Strict, Baseline |
| NET-WEBCLIENT | Medium | WebClient (WebDAV) service disabled | T1187, T1557.001 | WebClient start type Disabled | Manual (trigger start) | Medium | Strict |
| NET-SPOOLREMOTE | High | Print Spooler does not accept remote client connections | T1210, T1068 | RegisterSpoolerRemoteRpcEndPoint = 2 | Accepts client connections (1) | Low | Essential, Strict |
| NET-POINTPRINT | High | Point and Print driver installs restricted to administrators | T1068 | RestrictDriverInstallationToAdministrators = 1; NoWarningNoElevationOnInstall and UpdatePromptSettings absent or 0 | Admins only since the August 2021 updates | Low | Essential, Strict, Baseline |
| NET-HOSTS | Medium | Hosts file contains no suspicious entries | T1685, T1565.001 | No active entries, or only documented internal mappings | Comments only | None |  |
| NET-PROXY | Low | System and user proxy configuration (review) | T1090, T1557 | Proxy settings match your organization's design | Direct connection | None |  |
| NET-MSMQ | Medium | Message Queuing (MSMQ) not running | T1210 | MSMQ service absent or disabled | Not installed | Medium | Strict |
| NET-IIS | Medium | IIS web server not running on this workstation | T1190, T1505.003 | W3SVC absent or disabled | Not installed | Medium | Strict |
| NET-LEGACYFEAT | Low | Legacy network clients not installed (Telnet, TFTP, Simple TCP/IP) | T1105, T1048 | TelnetClient, TFTP, SimpleTCP features disabled | Not installed | Low | Essential, Strict |
| NET-LPRFEAT | Low | Line printer (LPR and LPD) components not installed | T1210 | LPD Print Service and LPR Port Monitor features disabled | Not installed | Low |  |
| NET-SNMPFEAT | Low | SNMP service not installed | T1602.001, T1040 | SNMP capability, or on Windows 10 1803 and older the SNMP feature, not installed | Not installed | Low |  |
| NET-TLSLEGACY | Medium | TLS 1.0 and TLS 1.1 disabled (client and server) | T1557, T1040 | Enabled = 0 for TLS 1.0/1.1 Client and Server (hardening writes DisabledByDefault = 1 as well) | Enabled on in-market Windows 11 builds | Medium | Strict |
| NET-SSL3 | Low | SSL 2.0 and SSL 3.0 disabled | T1557 | Enabled = 0 for SSL 2.0/3.0 Client and Server | Disabled on current Windows | Low | Essential, Strict |
| NET-NTLMV2 | High | LAN Manager authentication: NTLMv2 only, refuse LM and NTLM | T1557.001, T1110.002 | LmCompatibilityLevel = 5 | Not defined (behaves as 3: send NTLMv2 only) | Low | Essential, Strict, Baseline |
| NET-NTLMSEC | Medium | NTLM SSP minimum session security: NTLMv2 + 128-bit | T1557.001 | NTLMMinClientSec and NTLMMinServerSec = 537395200, or with more requirements set | 536870912 (128-bit only) | Low | Essential, Strict, Baseline |
| NET-NTLMAUDIT | Low | NTLM usage auditing enabled | T1557.001, T1550.002 | AuditReceivingNTLMTraffic = 2; RestrictSendingNTLMTraffic = 1 (audit), or 2 (blocks outgoing NTLM) | Not configured | Low | Essential, Strict |
| NET-ANON | Medium | Anonymous SAM account and share enumeration blocked | T1087.001, T1135 | RestrictAnonymousSAM = 1, RestrictAnonymous = 1, EveryoneIncludesAnonymous = 0 | SAM restricted; shares not restricted | Low | Essential, Strict, Baseline |
| NET-REMOTESAM | Low | Remote SAM calls restricted to Administrators | T1087.001, T1087.002 | RestrictRemoteSAM = O:BAG:BAD:(A;;RC;;;BA), or the default written out, and not in audit-only mode | Equivalent behavior by default since Windows 10 1607 | Low | Essential, Strict, Baseline |
| NET-SHARES | Medium | No unexpected shares or Everyone-writable shares | T1135, T1039, T1021.002 | Only default administrative shares | ADMIN$, C$ (per drive), IPC$ | None |  |
| NET-ADMINSHARES | Medium | Automatic administrative shares disabled | T1021.002, T1570 | AutoShareWks = 0 | Created automatically | High | Strict |
| NET-LDAPSIGN | Low | LDAP client signing at least negotiated | T1557 | LDAPClientIntegrity >= 1 | Negotiate signing (1) | Low | Essential, Strict, Baseline |
| NET-LDAPSEAL | Low | LDAP client encryption at least negotiated | T1557, T1040 | LDAPClientConfidentiality >= 1 | Negotiate encryption (1) on Windows 11 24H2 and later | Low | Essential, Strict |
| NET-SAMRPWCHANGE | Low | Password changes over old remote methods stay blocked | T1098, T1110 | SamrChangeUserPasswordApiPolicy = 1 or 2 | All blocked on a PC (1) | Low | Essential, Strict |
| NET-REVOCATION | Low | Revoked server certificates are not ignored | T1557 | NoRevocationCheck and IgnoreRevocationOfflineErrors absent or 0 | Both absent | Low | Essential, Strict |
| NET-CERTAUTOUPDATE | High | Lists of trusted and blocked certificates are kept up to date | T1553.004, T1557 | DisableRootAutoUpdate absent or 0, EnableDisallowedCertAutoUpdate absent or 1 | Both absent (updated) | Low | Essential, Strict |
| NET-UNCHARDEN | Medium | Hardened UNC paths for SYSVOL and NETLOGON | T1557 | RequireMutualAuthentication=1, RequireIntegrity=1 for \\*\SYSVOL and \\*\NETLOGON | Applied by default on Windows 10+ | Low | Essential, Strict, Baseline |
| NET-KERBAES | Medium | Kerberos limited to AES encryption types | T1558.003, T1558.004 | SupportedEncryptionTypes = 2147483640 (AES128, AES256, future types) | RC4 and AES allowed | Medium | Strict |
| NET-SPOOLRPC | Medium | Print Spooler RPC packet privacy enforced (CVE-2021-1678) | T1557 | RpcAuthnLevelPrivacyEnabled absent or 1 | Enforced (1) since the September 14, 2021 updates | Low | Essential, Strict, Baseline |
| NET-DOTNETTLS | Medium | .NET Framework apps use the OS TLS defaults and strong cryptography | T1557, T1689 | SchUseStrongCrypto = 1 and SystemDefaultTlsVersions = 1 for v2.0.50727 and v4.0.30319, 64-bit and 32-bit | Not set: depends on the version each app targets | Low | Essential, Strict |
| NET-SMBNTLMBLOCK | Medium | SMB client blocks NTLM (Kerberos only) | T1187, T1557.001, T1550.002 | Set-SmbClientConfiguration -BlockNTLM $true | False (NTLM allowed) | High |  |
| NET-WPRANK | Low | Windows prefers its own IPP class driver for printers (Windows Ready Print driver ranking) | T1068 | UseWindowsReadyPrintDriverRankingGroupPolicy absent or 1 | Enabled (1, the policy default) | Low | Strict |
| NET-WPP | Low | Windows protected print mode (review) | T1068, T1547.012 | Configure Windows protected print = Enabled | Off | None |  |
| NET-IPPS | Low | IPP printers installed only when they support IPPS | T1040, T1557 | RequireIpps = 1 | Not set (0): IPP printers without IPPS can be installed | Medium | Strict |
| NET-TLSKEYMIN | Low | TLS clients refuse Diffie-Hellman and RSA keys shorter than 2048 bits | T1557 | ClientMinKeyBitLength >= 2048 for Diffie-Hellman and PKCS | Not set: 1024 bits minimum | Medium | Strict |
| NET-NTLMV1SSO | Medium | NTLMv1 derived credentials blocked for single sign-on | T1557.001, T1003 | BlockNtlmv1SSO absent or 1 | Not set: enforced (1) from the October 13, 2026 update where Credential Guard is off | Low | Essential, Strict |
| NET-NTLMSIGN | Medium | NTLM connections of this PC offer signing | T1557.001 | ClientAllowUnsignedNtlm absent or 0 | Not set: signing is offered | Low | Essential, Strict |
| NET-NTLMSIGNSRV | Medium | Incoming NTLM connections must be signed | T1557.001, T1021 | ServerRequireNtlmSign = 1 | Not set (0): signed and unsigned clients are accepted | High | Strict |
| NET-TDI | Medium | Unregistered network transports stay blocked | T1068 | AfdTdiUnknownProviderValidationLevel absent, 2 or 3 | Not set (2): unregistered transports are blocked and logged | Low | Essential, Strict |
| NET-NTLMLOG | Low | Windows logs who still uses NTLM | T1557.001 | LogEnhancedAuditEvents absent or 1 | Not set: logged | Low | Essential, Strict |
| NET-IPPCERT | Low | IPP printers must show a valid certificate | T1557 | SecurityFlagsBlockUnknownCA, BlockCertWrongUsage, BlockCertCNInvalid and BlockCertDateInvalid = 1 | Not set: certificate errors are ignored | High |  |
| NET-KERBARMOR | Low | Kerberos client asks for claims, compound authentication and armoring | T1558, T1557 | EnableCbacAndArmor = 1 | Not configured: the client asks for neither | Low | Strict |
| NET-RPCEPAUTH | Low | RPC clients authenticate to the endpoint mapper | T1046 | EnableAuthEpResolution = 1 | Disabled | Low | Strict |
| NET-SSDP | Low | SSDP Discovery and UPnP Device Host off | T1046, T1210 | SSDPSRV and upnphost Disabled | Manual: started when a program asks | Low | Strict |
| NET-TEREDO | Low | Teredo tunnelling off | T1572 | Teredo off: Teredo_State = Disabled, or its default since Windows 10 1803 | Not set: off since Windows 10 1803; before, a client where no domain controller is reachable | Low | Strict |
| NET-SMBSPN | Low | SMB server checks the name clients authenticate to (SPN validation) | T1557.001 | SMBServerNameHardeningLevel = 1 (when the client provides one) or 2 (required) | Off (0) | Low | Strict |
| NET-NULLPIPES | Medium | No named pipes open to anonymous users | T1135, T1087.001, T1210 | NullSessionPipes empty | Empty | Low | Essential, Strict |
| NET-FORCEGUEST | Medium | Network logons with local accounts keep their identity (Classic model) | T1078.001, T1021.002 | ForceGuest = 0 (Classic: local users authenticate as themselves) | Classic (0) | Low | Essential, Strict |
| NET-RRAS | Medium | Routing and Remote Access service disabled | T1090, T1133 | RemoteAccess Disabled | Disabled | Low | Essential, Strict |

### NET-SMB1SRV - SMBv1 server protocol disabled

**Risk.** SMBv1 is the transport for EternalBlue-class wormable exploits (WannaCry, NotPetya) and offers no pre-auth integrity.

**What it does.** Turns off the SMBv1 server protocol.

**Side effects (inferred).** Devices that only speak SMBv1 (XP-era PCs, old NAS boxes, some scanners with scan-to-folder) can no longer open shares on this PC.

**Impact (Low).** Breaks only very old devices (XP-era NAS, old scanners).

**Quick toggle:** SMBv1 off

**ATT&CK:** T1210 Exploitation of Remote Services

**Basis:** VERIFIED: SMB security hardening
- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening
- https://attack.mitre.org/techniques/T1210/

### NET-SMB1FEAT - SMB 1.0/CIFS optional feature removed

**Risk.** Removing the SMB1 feature takes the SMBv1 client and server binaries out of play entirely.

**What it does.** Removes the SMB 1.0/CIFS optional feature, client and server.

**Side effects (inferred).** This PC can no longer open shares on SMBv1-only devices such as old NAS boxes, printers or media players. A restart is needed, and Windows Features can add it back.

**Impact (Low).** Requires restart.

**ATT&CK:** T1210 Exploitation of Remote Services

**Basis:** VERIFIED: SMB security hardening
- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening
- https://attack.mitre.org/techniques/T1210/

### NET-SMBSIGNSRV - SMB server requires signing

**Risk.** Without required signing, relayed NTLM authentication can be replayed against this host's SMB server (ntlmrelayx-style attacks).

**What it does.** Requires SMB signing for connections to shares on this PC.

**Side effects (verified).** Clients that cannot sign, and guest connections, fail to connect. Windows 11 24H2 Pro, Enterprise and Education already require signing by default.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing

**Impact (Low).** Minor throughput cost. Very old clients that cannot sign fail to connect.

**Quick toggle:** SMB signing required

**ATT&CK:** T1557.001 Name Resolution Poisoning and SMB Relay

**Basis:** VERIFIED: Control SMB signing behavior (24H2 Ent/Pro/Edu require inbound and outbound)
- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing
- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening
- https://attack.mitre.org/techniques/T1557/001/

### NET-SMBSIGNCLI - SMB client requires signing

**Risk.** Client-side signing stops a rogue or relaying SMB server from tampering with sessions this host opens.

**What it does.** Requires SMB signing on every SMB connection this PC makes.

**Side effects (verified).** NAS boxes and third-party SMB servers that cannot sign fail with "The cryptographic signature is invalid", and guest-access shares stop working. Windows 11 24H2 Pro, Enterprise and Education require this by default.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing

**Impact (Medium).** Third-party NAS devices without signing support (or with guest-only shares) stop working.

**ATT&CK:** T1557.001 Name Resolution Poisoning and SMB Relay

**Basis:** VERIFIED: Control SMB signing behavior
- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing
- https://attack.mitre.org/techniques/T1557/001/

### NET-SMBGUEST - SMB insecure guest logons blocked

**Risk.** Guest fallback lets the client connect to a rogue SMB server with no authentication, so a man-in-the-middle can serve malicious files.

**What it does.** Blocks SMB guest logons, where the client connects to a share without credentials.

**Side effects (verified).** NAS boxes and routers that only offer guest shares become unreachable (errors such as 0x80070035), so create an account on the device. Current Windows 11 Pro already blocks guest connections by default.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening
- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing

**Impact (Medium).** Guest-only NAS shares stop working; configure an account on the NAS instead.

**ATT&CK:** T1557 Adversary-in-the-Middle; T1105 Ingress Tool Transfer

**Basis:** VERIFIED: SMB insecure guest auth defaults (Enterprise and Education off from Windows 10 1709; Pro off from 24H2; Home still on), and that Set-SmbClientConfiguration -EnableInsecureGuestLogons turns them on without the policy
- https://learn.microsoft.com/en-us/windows-server/storage/file-server/enable-insecure-guest-logons-smb2-and-smb3
- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening
- https://attack.mitre.org/techniques/T1557/
- https://attack.mitre.org/techniques/T1105/

### NET-NULLSESS - Anonymous (null session) access to shares and pipes restricted

**Risk.** Null sessions let unauthenticated users enumerate shares and named pipes.

**What it does.** Restricts anonymous (null session) access to named pipes and shares.

**Side effects (inferred).** Anonymous access is refused, which only very old software that browses anonymously notices. This matches the Windows default.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1135 Network Share Discovery; T1087.001 Local Account

**Basis:** INFERENCE: CIS "Network access" security options. VERIFIED (1.35.0): restrict anonymous access to named pipes and shares, default 1
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions
- https://attack.mitre.org/techniques/T1135/
- https://attack.mitre.org/techniques/T1087/001/

### NET-LLMNR - LLMNR (multicast name resolution) disabled

**Risk.** Any host on the segment can answer LLMNR queries. Responder-style tools poison them to capture NetNTLMv2 hashes or relay authentication. It is the most common internal-network credential capture.

**What it does.** Turns off LLMNR, the multicast fallback Windows uses for names that DNS cannot resolve.

**Side effects (inferred).** Short names of devices that are not in DNS (some NAS units, printers, Linux hosts on a home network) may stop resolving; use DNS records, full names or mDNS.

**Impact (Low).** Only affects networks that depend on LLMNR for name resolution, which is rare where DNS works.

**Quick toggle:** LLMNR off

**ATT&CK:** T1557.001 Name Resolution Poisoning and SMB Relay

**Basis:** INFERENCE: "Turn off multicast name resolution" policy value; Microsoft is ramping LLMNR down
- https://techcommunity.microsoft.com/blog/networkingblog/aligning-on-mdns-ramping-down-netbios-name-resolution-and-llmnr/3290816
- https://attack.mitre.org/techniques/T1557/001/

### NET-NBTNS - NetBIOS name resolution disabled in the DNS client

**Risk.** NBT-NS broadcast queries are the second protocol Responder poisons. Windows 11 lets the DNS client stop issuing them.

**What it does.** Turns off NetBIOS name resolution in the DNS client.

**Side effects (inferred).** Legacy devices that are only known by their NetBIOS name stop resolving by name.

**Impact (Low).** Legacy name resolution of devices without DNS entries stops working.

**Quick toggle:** NetBIOS name resolution off

**ATT&CK:** T1557.001 Name Resolution Poisoning and SMB Relay

**Basis:** VERIFIED: Microsoft Networking blog (0 disabled, 1 allowed, 2 disabled on public networks; introduced in the Windows Insider builds of April 2022); Policy CSP ADMX_DnsClient DNS_Netbios (by default the DNS client disables NetBIOS name resolution on public networks, and it uses the local setting only while the policy is not configured; applicable OS: Windows Insider Preview only, read 2026-12-12); the value name of the policy is in DnsClient.admx; INFERENCE: first build 22621 (Windows 11 22H2), the release those Insider builds became, as neither page names a build
- https://techcommunity.microsoft.com/blog/networkingblog/aligning-on-mdns-ramping-down-netbios-name-resolution-and-llmnr/3290816
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-dnsclient
- https://attack.mitre.org/techniques/T1557/001/

### NET-NETBT - NetBIOS over TCP/IP disabled on every interface

**Risk.** NetBT keeps UDP 137/138 and TCP 139 open and answers name queries. Disabling it per interface removes the listener and the poisoning surface.

**What it does.** Disables NetBIOS over TCP/IP on every network adapter.

**Side effects (inferred).** Name resolution and network browsing with devices that only speak NetBIOS stop working. Adapters added later start with the default again, which the next scan reports.

**Impact (Medium).** Breaks name resolution and SMB browsing with legacy devices that only speak NetBIOS. New adapters added later need re-hardening.

**ATT&CK:** T1557.001 Name Resolution Poisoning and SMB Relay; T1046 Network Service Discovery

**Basis:** INFERENCE: NetBT per-interface NetbiosOptions (0 DHCP, 1 enabled, 2 disabled). VERIFIED (1.35.0): NetbiosOptions 0 DHCP, 1 on, 2 off: the same three values; return code 0 = no restart needed, 1 = restart
- https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/settcpipnetbios-method-in-class-win32-networkadapterconfiguration
- https://attack.mitre.org/techniques/T1557/001/
- https://attack.mitre.org/techniques/T1046/

### NET-NODETYPE - NetBT node type P-node (no broadcasts)

**Risk.** P-node uses WINS point-to-point queries only and never broadcasts name queries that can be poisoned.

**What it does.** Sets the NetBIOS node type to P-node, so NetBIOS names are looked up through WINS and never by broadcast.

**Side effects (inferred).** Without a WINS server, NetBIOS names stop resolving by broadcast. No effect when NetBIOS is off. A restart is needed.

**Impact (Low).** Requires restart. No effect when NetBT is disabled.

**ATT&CK:** T1557.001 Name Resolution Poisoning and SMB Relay

**Basis:** INFERENCE: MS Security Guide "NetBT NodeType configuration". VERIFIED (1.35.0): NodeType 2 = P-node, restart needed: 1 B, 2 P, 4 M, 8 H; changes need a restart. The page was written for Windows XP; Default broadcast or hybrid: 1 without WINS, 8 with WINS configured
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/tcpip-and-nbt-configuration-parameters
- https://attack.mitre.org/techniques/T1557/001/

### NET-MDNS - mDNS resolver disabled

**Risk.** Responder also poisons multicast DNS. Disabling the DNS client mDNS resolver stops this host from trusting mDNS answers.

**What it does.** Turns off the mDNS resolver used for .local names and zero-configuration discovery.

**Side effects (inferred).** Discovery of printers, casting targets and AirPlay-style devices, and .local names, stop working. Microsoft prefers blocking mDNS at the firewall on untrusted networks.

**Impact (Medium).** Breaks discovery of printers, casting targets and .local names. Microsoft prefers blocking inbound "mDNS (UDP-In)" firewall rules, because other resolvers ignore this value.

**ATT&CK:** T1557.001 Name Resolution Poisoning and SMB Relay

**Basis:** VERIFIED: mDNS in the Enterprise (Microsoft Networking blog: the local value EnableMDNS, and why firewall rules are preferred) and DnsClient.admx (policy DNS_MDNS, EnableMDNS 1 or 0, Windows 10 1703 and later)
- https://techcommunity.microsoft.com/blog/networkingblog/mdns-in-the-enterprise/3275777
- https://attack.mitre.org/techniques/T1557/001/

### NET-WPAD - WinHTTP proxy auto-discovery (WPAD) disabled

**Risk.** An attacker who answers WPAD lookups (DNS/LLMNR/NBT-NS) can push a malicious proxy config, intercept HTTP and harvest NTLM authentication.

**What it does.** Turns off WinHTTP proxy auto-discovery (WPAD).

**Side effects (inferred).** Networks that hand out their proxy through WPAD need an explicit proxy or PAC address, or apps that use WinHTTP lose internet access.

**Impact (Medium).** Networks that rely on WPAD discovery for proxy configuration must set the proxy explicitly (GPO/PAC URL). It covers WinHTTP, which services use; for browsers turn off "Automatically detect settings" in the proxy settings as well. Requires Windows 10 1809 or later.

**ATT&CK:** T1557 Adversary-in-the-Middle; T1187 Forced Authentication

**Basis:** VERIFIED: How to disable HTTP proxy features (Windows 10 1809+)
- https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/disable-http-proxy-auth-features
- https://attack.mitre.org/techniques/T1557/
- https://attack.mitre.org/techniques/T1187/

### NET-SRCROUTE - IP source routing disabled

**Risk.** Source-routed packets let a sender dictate the path traffic takes back, which supports spoofing and filter evasion.

**What it does.** Drops IPv4 and IPv6 packets that use source routing.

**Side effects (inferred).** Nothing on normal networks; legitimate traffic no longer uses source routing.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1557 Adversary-in-the-Middle

**Basis:** VERIFIED: Set-NetIPv4Protocol and Set-NetIPv6Protocol (SourceRoutingBehavior: Forward, DontForward, the default, or Drop) and a test on Windows 11 26H2; the registry values are the MSS settings of CIS and the Microsoft Security Guide
- https://learn.microsoft.com/en-us/powershell/module/nettcpip/set-netipv6protocol
- https://attack.mitre.org/techniques/T1557/

### NET-ICMPREDIR - ICMP redirects ignored

**Risk.** Forged ICMP redirects can override routes and steer traffic through an attacker host.

**What it does.** Ignores ICMP redirect messages that try to change the routing table.

**Side effects (inferred).** Nothing on typical networks; only a misconfigured network that relies on redirects for routing could lose a path.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1557 Adversary-in-the-Middle

**Basis:** VERIFIED: Set-NetIPv4Protocol and Set-NetIPv6Protocol (IcmpRedirects: Enabled, the default, or Disabled); the registry value is the MSS setting of CIS and the Microsoft Security Guide
- https://learn.microsoft.com/en-us/powershell/module/nettcpip/set-netipv6protocol
- https://attack.mitre.org/techniques/T1557/

### NET-NAMERELEASE - NetBIOS name release requests ignored

**Risk.** Unauthenticated name-release packets can knock this host off its NetBIOS name.

**What it does.** Ignores NetBIOS name release requests unless they come from a WINS server.

**Side effects (inferred).** Other hosts can no longer force this PC to give up its NetBIOS name, so a real name conflict can stay unresolved. A restart is needed.

**Impact (Low).** A real NetBIOS name conflict on the network can stay unresolved. Restart required. Without effect where NetBIOS over TCP/IP is off (NET-NETBT).

**ATT&CK:** T1498 Network Denial of Service

**Basis:** INFERENCE: MSS settings in CIS. VERIFIED (1.35.0): NoNameReleaseOnDemand 1, default 0: DWORD, 0 by default: release requests are honoured
- https://learn.microsoft.com/en-us/security-updates/securitybulletins/2000/ms00-047
- https://attack.mitre.org/techniques/T1498/

### NET-WEBCLIENT - WebClient (WebDAV) service disabled

**Risk.** The WebDAV client lets attackers coerce HTTP-based NTLM authentication from this host (PetitPotam/PrinterBug over WebDAV) and relay it to LDAP or AD CS. It also enables WebDAV-hosted payload delivery.

**What it does.** Stops and disables the WebClient (WebDAV) service.

**Side effects (inferred).** SharePoint "Open with Explorer", mapped WebDAV drives and some Office co-authoring paths stop working.

**Impact (Medium).** Breaks SharePoint "Open with Explorer", mapped WebDAV drives and some Office co-authoring paths.

**Quick toggle:** WebDAV client off

**ATT&CK:** T1187 Forced Authentication; T1557.001 Name Resolution Poisoning and SMB Relay

**Basis:** INFERENCE: WebDAV coercion research; service name WebClient. VERIFIED (1.35.0): SharePoint "Open with Explorer" breaks: with the service Disabled the button does not work
- https://learn.microsoft.com/en-us/troubleshoot/sharepoint/lists-and-libraries/troubleshoot-issues-using-open-with-explorer
- https://attack.mitre.org/techniques/T1187/
- https://attack.mitre.org/techniques/T1557/001/

### NET-SPOOLREMOTE - Print Spooler does not accept remote client connections

**Risk.** A workstation spooler listening for remote RPC exposes PrintNightmare-class bugs and the PrinterBug authentication-coercion primitive to the network.

**What it does.** Stops the Print Spooler from accepting connections from other computers.

**Side effects (inferred).** Printers shared from this PC become unavailable to other machines. Local printing keeps working; restart the spooler for the change to apply.

**Impact (Low).** This workstation can no longer share printers. Local printing still works. Restart the Spooler service or reboot to apply.

**Quick toggle:** Spooler remote connections off

**ATT&CK:** T1210 Exploitation of Remote Services; T1068 Exploitation for Privilege Escalation

**Basis:** INFERENCE: "Allow Print Spooler to accept client connections" policy (1 allow, 2 deny). VERIFIED (1.35.0): Value 2 = no client connections, absent = accepted: not configured or enabled accepts; disabled refuses clients and new shares; the spooler needs a restart; Local printing works on: no longer a print server, local printing goes on
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-printing2
- https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527
- https://attack.mitre.org/techniques/T1210/
- https://attack.mitre.org/techniques/T1068/

### NET-POINTPRINT - Point and Print driver installs restricted to administrators

**Risk.** Unrestricted Point and Print lets standard users install (malicious or vulnerable) printer drivers that run as SYSTEM, which is the PrintNightmare local-escalation path.

**What it does.** Requires administrator rights to install printer drivers through Point and Print.

**Side effects (verified).** Standard users are asked for admin credentials when adding a shared printer that needs a new or updated driver. Microsoft suggests putting drivers in the image or having an admin approve.

- https://support.microsoft.com/en-us/topic/kb5005652-manage-new-point-and-print-default-driver-installation-behavior-cve-2021-34481-873642bf-2634-49c5-a23b-6d8e9a302872

**Impact (Low).** Users need an admin, or an approved print-server list, to add printers with new drivers.

**ATT&CK:** T1068 Exploitation for Privilege Escalation

**Basis:** VERIFIED: KB5005652 / KB5005010; the builds from the page of each update of August 10, 2021
- https://support.microsoft.com/help/5005652
- https://support.microsoft.com/help/5005010
- https://attack.mitre.org/techniques/T1068/

### NET-HOSTS - Hosts file contains no suspicious entries

**Risk.** Malware edits the hosts file to block AV/EDR update and telemetry endpoints, or to redirect banking and login domains.

**What it does.** Checks the hosts file for entries that redirect security, update or sign-in domains.

**Side effects (inferred).** Read-only. Removing entries that a developer tool, ad blocker or VPN added changes where those names resolve.

**Impact (None).** Read-only. Entries are listed on the Running & Persistence tab.

**ATT&CK:** T1685 Disable or Modify Tools; T1565.001 Stored Data Manipulation

**Basis:** INFERENCE: %SystemRoot%\System32\drivers\etc\hosts
- https://attack.mitre.org/techniques/T1685/
- https://attack.mitre.org/techniques/T1565/001/

### NET-PROXY - System and user proxy configuration (review)

**Risk.** An unexpected proxy or PAC URL routes web traffic through an interception point. Attackers and adware set them silently.

**What it does.** Lists the system and per-user proxy settings.

**Side effects (inferred).** Read-only. Changing a proxy that your organization or VPN set can cut off internet access.

**Impact (None).** Read-only.

**ATT&CK:** T1090 Proxy; T1557 Adversary-in-the-Middle

**Basis:** INFERENCE: WinINet Internet Settings and WinHttpSettings blob
- https://attack.mitre.org/techniques/T1090/
- https://attack.mitre.org/techniques/T1557/

### NET-MSMQ - Message Queuing (MSMQ) not running

**Risk.** MSMQ listens on TCP 1801 and has had critical pre-auth RCE (CVE-2023-21554 "QueueJumper"). It is rarely needed on workstations.

**What it does.** Stops and disables Message Queuing (MSMQ) when it is installed.

**Side effects (inferred).** Apps that use MSMQ, such as some line-of-business, point-of-sale and older .NET programs, stop sending and receiving messages.

**Impact (Medium).** Applications that use MSMQ stop working.

**ATT&CK:** T1210 Exploitation of Remote Services

**Basis:** INFERENCE: MSMQ service name
- https://attack.mitre.org/techniques/T1210/

### NET-IIS - IIS web server not running on this workstation

**Risk.** A web server on a workstation is non-default attack surface and a common web-shell host.

**What it does.** Stops and disables the IIS web server on a workstation.

**Side effects (inferred).** Websites, development sites and apps hosted locally in IIS stop responding.

**Impact (Medium).** Breaks locally hosted web apps.

**ATT&CK:** T1190 Exploit Public-Facing Application; T1505.003 Web Shell

**Basis:** INFERENCE: IIS service name W3SVC
- https://attack.mitre.org/techniques/T1190/
- https://attack.mitre.org/techniques/T1505/003/

### NET-LEGACYFEAT - Legacy network clients not installed (Telnet, TFTP, Simple TCP/IP)

**Risk.** Telnet and TFTP clients are cleartext transfer tools used to stage payloads and exfiltrate data. Simple TCP/IP services open legacy listeners.

**What it does.** Removes the Telnet client, TFTP client and Simple TCP/IP services features.

**Side effects (inferred).** Anyone who uses telnet or tftp on this PC (network equipment setup, old scripts) has to add the feature back.

**Impact (Low).** No impact unless someone uses these tools.

**ATT&CK:** T1105 Ingress Tool Transfer; T1048 Exfiltration Over Alternative Protocol

**Basis:** INFERENCE: Windows optional feature names
- https://attack.mitre.org/techniques/T1105/
- https://attack.mitre.org/techniques/T1048/

### NET-LPRFEAT - Line printer (LPR and LPD) components not installed

**Risk.** The LPD print service listens on TCP 515 and the LPR port monitor prints to such listeners, both without authentication or encryption. Microsoft lists them as deprecated.

**What it does.** Removes the LPD Print Service and the LPR Port Monitor features.

**Side effects (inferred).** Printers and print servers reached through an LPR port, and UNIX hosts that print to this PC over LPD, stop working until the feature is added back.

**Impact (Low).** Printing to or from UNIX-style LPR queues stops.

**ATT&CK:** T1210 Exploitation of Remote Services

**Basis:** VERIFIED: Windows deprecated features list (line printer daemon protocol); INFERENCE: Windows optional feature names
- https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features
- https://attack.mitre.org/techniques/T1210/

### NET-SNMPFEAT - SNMP service not installed

**Risk.** The Windows SNMP service answers SNMP v1 and v2c, whose community strings cross the network in clear text and often stay at their defaults. It exposes the configuration of the PC to anyone who can reach it.

**What it does.** Removes the Windows SNMP service capability.

**Side effects (inferred).** Network monitoring that polls this PC over SNMP shows it as not answering. Adding it back downloads it from Windows Update.

**Impact (Low).** Monitoring systems that poll this PC over SNMP no longer get answers.

**ATT&CK:** T1602.001 SNMP (MIB Dump); T1040 Network Sniffing

**Basis:** INFERENCE: Windows capability name, and the name of the optional feature it replaced in Windows 10 1809; SNMP v1 and v2c send community strings unencrypted. VERIFIED (1.35.0): Capability SNMP.Client~~~~0.0.1.0, from 1809, not preinstalled: same name and build
- https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/features-on-demand-non-language-fod
- https://attack.mitre.org/techniques/T1602/001/
- https://attack.mitre.org/techniques/T1040/

### NET-TLSLEGACY - TLS 1.0 and TLS 1.1 disabled (client and server)

**Risk.** Legacy TLS versions allow downgrade and weak-cipher attacks. Microsoft has deprecated them.

**What it does.** Disables TLS 1.0 and 1.1 in Schannel for both client and server roles.

**Side effects (inferred).** Old apps, SQL Server and ODBC drivers, management consoles, printers and appliances that only speak TLS 1.0 or 1.1 fail to connect. Browsers such as Edge and Chrome use their own TLS stacks.

**Impact (Medium).** Old applications, devices and SQL/ODBC drivers that only speak TLS 1.0/1.1 fail (Schannel event 36871). Restart required.

**ATT&CK:** T1557 Adversary-in-the-Middle; T1040 Network Sniffing

**Basis:** VERIFIED: TLS 1.0 and TLS 1.1 deprecation in Windows (registry locations; in-market builds still enabled) and Transport Layer Security registry settings (Enabled = 0 switches a version off)
- https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-10-11-deprecation-in-windows
- https://techcommunity.microsoft.com/blog/windows-itpro-blog/tls-1-0-and-tls-1-1-soon-to-be-disabled-in-windows/3887947
- https://attack.mitre.org/techniques/T1557/
- https://attack.mitre.org/techniques/T1040/

### NET-SSL3 - SSL 2.0 and SSL 3.0 disabled

**Risk.** SSL 3.0 is vulnerable to POODLE. Both protocols should stay disabled.

**What it does.** Disables SSL 2.0 and SSL 3.0 in Schannel.

**Side effects (inferred).** Nothing visible for current software, which no longer negotiates SSL.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1557 Adversary-in-the-Middle

**Basis:** INFERENCE: Schannel protocol registry layout (same as TLS keys)
- https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-10-11-deprecation-in-windows
- https://attack.mitre.org/techniques/T1557/

### NET-NTLMV2 - LAN Manager authentication: NTLMv2 only, refuse LM and NTLM

**Risk.** LM/NTLMv1 responses can be cracked or relayed trivially. Level 5 makes this host send NTLMv2 only and refuse LM/NTLMv1 when acting as a server. NTLMv1 is removed from 24H2+, but the policy still governs older peers.

**What it does.** Sets LAN Manager authentication to send NTLMv2 only and to refuse LM and NTLMv1.

**Side effects (inferred).** Devices or apps that only do LM or NTLMv1 (very old NAS boxes, printers, legacy Samba or NT-era systems) fail to authenticate.

**Impact (Low).** Breaks only devices that require LM/NTLMv1.

**ATT&CK:** T1557.001 Name Resolution Poisoning and SMB Relay; T1110.002 Password Cracking

**Basis:** VERIFIED: removed features list (NTLMv1 removed from Windows 11 24H2); INFERENCE: Microsoft guidance and baselines set LmCompatibilityLevel 5
- https://learn.microsoft.com/en-us/windows/whats-new/removed-features
- https://attack.mitre.org/techniques/T1557/001/
- https://attack.mitre.org/techniques/T1110/002/

### NET-NTLMSEC - NTLM SSP minimum session security: NTLMv2 + 128-bit

**Risk.** Requiring NTLMv2 session security and 128-bit encryption prevents downgrade of NTLM-based sessions.

**What it does.** Requires NTLMv2 session security and 128-bit encryption for NTLM connections, as client and as server.

**Side effects (verified).** Microsoft notes that older clients without these capabilities cannot communicate with a computer that requires them.

- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-minimum-session-security-for-ntlm-ssp-based-including-secure-rpc-servers

**Impact (Low).** Breaks only very old clients.

**ATT&CK:** T1557.001 Name Resolution Poisoning and SMB Relay

**Basis:** INFERENCE: CIS "Network security: Minimum session security for NTLM SSP". VERIFIED (1.35.0): default 536870912 for client and server
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions
- https://attack.mitre.org/techniques/T1557/001/

### NET-NTLMAUDIT - NTLM usage auditing enabled

**Risk.** Auditing incoming and outgoing NTLM gives you an inventory of NTLM dependencies before you restrict it, and catches relay and pass-the-hash attempts.

**What it does.** Turns on NTLM auditing so NTLM use is recorded in the NTLM operational log.

**Side effects (inferred).** Audit only: it adds events and blocks nothing.

**Impact (Low).** Audit only; events go to the NTLM operational log.

**ATT&CK:** T1557.001 Name Resolution Poisoning and SMB Relay; T1550.002 Pass the Hash

**Basis:** INFERENCE: CIS NTLM auditing settings, and that 1 is the second of the three choices, Audit all
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://attack.mitre.org/techniques/T1557/001/
- https://attack.mitre.org/techniques/T1550/002/

### NET-ANON - Anonymous SAM account and share enumeration blocked

**Risk.** Anonymous enumeration hands an unauthenticated attacker the list of local accounts and shares.

**What it does.** Blocks anonymous enumeration of local accounts and shares.

**Side effects (inferred).** Very old apps or devices that list accounts or shares anonymously fail; signed-in users browse as before.

**Impact (Low).** Very old applications that browse anonymously may fail.

**ATT&CK:** T1087.001 Local Account; T1135 Network Share Discovery

**Basis:** INFERENCE: CIS "Network access" security options. VERIFIED (1.35.0): Defaults 1, 0, 0: SAM accounts 1, SAM accounts and shares 0, Everyone includes anonymous 0
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions
- https://attack.mitre.org/techniques/T1087/001/
- https://attack.mitre.org/techniques/T1135/

### NET-REMOTESAM - Remote SAM calls restricted to Administrators

**Risk.** Restricting remote SAM-R calls stops domain users from enumerating local accounts and group memberships (BloodHound-style collection).

**What it does.** Lets only Administrators query local users and groups remotely through SAM-RPC.

**Side effects (inferred).** Remote tools running without admin rights get access denied when they list local accounts. This matches the default on current Windows.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1087.001 Local Account; T1087.002 Domain Account

**Basis:** VERIFIED: Network access: Restrict clients allowed to make remote calls to SAM (Microsoft Learn: the default since Windows 10 1607, the audit-only mode); the baselines set O:BAG:BAD:(A;;RC;;;BA)
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-restrict-clients-allowed-to-make-remote-sam-calls
- https://attack.mitre.org/techniques/T1087/001/
- https://attack.mitre.org/techniques/T1087/002/

### NET-SHARES - No unexpected shares or Everyone-writable shares

**Risk.** Shares beyond the defaults (ADMIN$, C$, IPC$, print$), especially writable by Everyone, expose data and give ransomware a lateral write path.

**What it does.** Lists shared folders and flags shares that Everyone can write to.

**Side effects (inferred).** Read-only. Removing or tightening a share cuts off whoever uses it.

**Impact (None).** Read-only. Shares are listed on the Running & Persistence tab.

**ATT&CK:** T1135 Network Share Discovery; T1039 Data from Network Shared Drive; T1021.002 SMB/Windows Admin Shares

**Basis:** INFERENCE: Get-SmbShare / Get-SmbShareAccess. VERIFIED (1.35.0): Default shares ADMIN$, C$, IPC$: created by Windows by default
- https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/problems-administrative-shares-missing
- https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a
- https://attack.mitre.org/techniques/T1135/
- https://attack.mitre.org/techniques/T1039/
- https://attack.mitre.org/techniques/T1021/002/

### NET-ADMINSHARES - Automatic administrative shares disabled

**Risk.** C$ and ADMIN$ give any local administrator credential remote file system access, which PsExec-style lateral movement and ransomware deployment use.

**What it does.** Turns off the automatic administrative shares such as C$ and ADMIN$.

**Side effects (inferred).** Remote management that copies files over admin shares breaks: Configuration Manager, PsExec, many RMM and backup agents, and remote software installs. A restart is needed.

**Impact (High).** Breaks remote management tools that depend on admin shares (SCCM, PsExec, many RMMs, remote deployment). Use only on standalone or tightly managed hosts.

**ATT&CK:** T1021.002 SMB/Windows Admin Shares; T1570 Lateral Tool Transfer

**Basis:** INFERENCE: LanmanServer AutoShareWks. VERIFIED (1.35.0): AutoShareWks 0, absent = created: DWORD, 0 = no shares
- https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/problems-administrative-shares-missing
- https://attack.mitre.org/techniques/T1021/002/
- https://attack.mitre.org/techniques/T1570/

### NET-LDAPSIGN - LDAP client signing at least negotiated

**Risk.** Unsigned LDAP binds from this client can be tampered with or relayed.

**What it does.** Makes the LDAP client ask for signing whenever the server supports it.

**Side effects (inferred).** Nothing visible; this matches the default and adds signing only where the server offers it.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1557 Adversary-in-the-Middle

**Basis:** INFERENCE: CIS "Network security: LDAP client signing requirements". VERIFIED (1.35.0): default 1
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions
- https://attack.mitre.org/techniques/T1557/

### NET-LDAPSEAL - LDAP client encryption at least negotiated

**Risk.** Without encryption, what this PC asks the domain controller and what comes back can be read on the network, even where it is signed.

**What it does.** Makes the LDAP client ask for encryption whenever the server supports it.

**Side effects (inferred).** Nothing visible; it is the default of Windows 11 24H2 and later. Servers without encryption keep working.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1557 Adversary-in-the-Middle; T1040 Network Sniffing

**Basis:** INFERENCE: the security editor of Windows 11 26H2 (SecEdit, Reg Values) names the value and its data 0, 1 and 2; a new installation holds 1
- https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing
- https://attack.mitre.org/techniques/T1557/
- https://attack.mitre.org/techniques/T1040/

### NET-SAMRPWCHANGE - Password changes over old remote methods stay blocked

**Risk.** The old remote methods for changing a password use weak encryption, so whoever records the exchange can work out the new password.

**What it does.** Keeps the old remote methods for changing a password blocked.

**Side effects (verified).** Password changes in Settings, with Ctrl+Alt+Del and in the domain work as before. Only old tools that change a local password over the network fail.

- https://learn.microsoft.com/en-us/windows-server/get-started/whats-new-windows-server-2025

**Impact (Low).** Old tools that change the password of a local account over the network stop working.

**ATT&CK:** T1098 Account Manipulation; T1110 Brute Force

**Basis:** VERIFIED: sam.admx (values and default), What is new in Windows Server 2025; INFERENCE: the first Windows 11 release that reads it (24H2)
- https://learn.microsoft.com/en-us/windows-server/get-started/whats-new-windows-server-2025
- https://attack.mitre.org/techniques/T1098/
- https://attack.mitre.org/techniques/T1110/

### NET-REVOCATION - Revoked server certificates are not ignored

**Risk.** With the check switched off, a server that shows a stolen and revoked certificate is trusted with the sign-in (KDC proxy) or with files (SMB over QUIC).

**What it does.** Makes Windows check again whether the certificate of a KDC proxy, or of a file server reached over QUIC, was revoked.

**Side effects (inferred).** Only matters where one of the two is in use. Connections fail while the list of revoked certificates cannot be reached.

**Impact (Low).** Connections through a KDC proxy fail while its certificate cannot be checked, which is the purpose.

**ATT&CK:** T1557 Adversary-in-the-Middle

**Basis:** VERIFIED: Kerberos.admx (KdcProxyDisableServerRevocationCheck) and LanmanWorkstation.admx (Pol_IgnoreRevocationOfflineErrors) of Windows 11 26H2
- https://attack.mitre.org/techniques/T1557/

### NET-CERTAUTOUPDATE - Lists of trusted and blocked certificates are kept up to date

**Risk.** Windows learns through these lists which certificate authorities are no longer trusted. A PC that does not update them goes on trusting an authority whose keys were stolen.

**What it does.** Lets Windows update its lists of trusted and of blocked certificate authorities.

**Side effects (verified).** Nothing visible. The PC fetches the lists from Windows Update by itself; websites whose certificate authority was blocked show a warning.

- https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/configure-trusted-roots-disallowed-certificates

**Impact (Low).** The PC fetches the lists from Windows Update. In a network without Internet access, put them on a server of your own (RootDirUrl) and leave the update on.

**ATT&CK:** T1553.004 Install Root Certificate; T1557 Adversary-in-the-Middle

**Basis:** VERIFIED: Configure trusted roots and disallowed certificates (Microsoft Learn): the two values and their meaning; ICM.admx (DisableRootAutoUpdate)
- https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/configure-trusted-roots-disallowed-certificates
- https://www.microsoft.com/msrc/blog/2026/10/microsoft-response-to-compromised-emudhra-certificate-authority-keys
- https://attack.mitre.org/techniques/T1553/004/
- https://attack.mitre.org/techniques/T1557/

### NET-UNCHARDEN - Hardened UNC paths for SYSVOL and NETLOGON

**Risk.** Requires mutual authentication and integrity when the client fetches Group Policy scripts and settings, so a spoofed server cannot push malicious policy (MS15-011).

**What it does.** Requires mutual authentication and integrity on SYSVOL and NETLOGON connections (hardened UNC paths).

**Side effects (inferred).** Only matters on domain-joined PCs, where it stops Group Policy from being served by an impostor. All supported domain controllers handle it.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1557 Adversary-in-the-Middle

**Basis:** INFERENCE: MS15-011 hardened UNC path policy. VERIFIED (1.35.0): Values for SYSVOL and NETLOGON: RequireMutualAuthentication=1, RequireIntegrity=1 for both; Built in on Windows 10+: required by default for both shares; no registry value by default
- https://support.microsoft.com/help/3000483
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/overview-of-threat-mitigations-in-windows-10
- https://attack.mitre.org/techniques/T1557/

### NET-KERBAES - Kerberos limited to AES encryption types

**Risk.** RC4 Kerberos tickets are fast to crack offline (Kerberoasting) and DES is broken. Microsoft began defaulting DCs to AES-SHA1 tickets in 2026 (CVE-2026-20833 phases).

**What it does.** Limits Kerberos to AES encryption types, without RC4 or DES.

**Side effects (inferred).** Services and accounts that still need RC4 (old service accounts, some appliances and trusts) fail to authenticate. Check domain controller Kerberos events before enforcing.

**Impact (Medium).** Services and accounts that still need RC4 fail to authenticate. Check DC Kerberos events before enforcing.

**ATT&CK:** T1558.003 Kerberoasting; T1558.004 AS-REP Roasting

**Basis:** VERIFIED: Microsoft RC4 deprecation phases (January/April 2026)
- https://techcommunity.microsoft.com/blog/askds/what-is-going-on-with-rc4-in-kerberos/4489365
- https://support.microsoft.com/help/5073381
- https://attack.mitre.org/techniques/T1558/003/
- https://attack.mitre.org/techniques/T1558/004/

### NET-SPOOLRPC - Print Spooler RPC packet privacy enforced (CVE-2021-1678)

**Risk.** RpcAuthnLevelPrivacyEnabled = 0 lowers the authentication level of the IRemoteWinspool RPC interface and reopens the relay path fixed for CVE-2021-1678.

**What it does.** Enforces RPC packet privacy for connections to the print spooler (CVE-2021-1678).

**Side effects (inferred).** Print clients missing the January 2021 update cannot print to printers shared from this PC; restart the spooler or the PC for it to apply.

**Impact (Low).** Only print clients without the January 2021 update fail to print. Restart the spooler or the device.

**ATT&CK:** T1557 Adversary-in-the-Middle

**Basis:** VERIFIED: KB4599464 (REG_DWORD; 1 enforces, 0 not recommended; default 1 from the 2021-09-14 updates); the builds from the page of each of those updates
- https://support.microsoft.com/help/4599464
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers
- https://attack.mitre.org/techniques/T1557/

### NET-DOTNETTLS - .NET Framework apps use the OS TLS defaults and strong cryptography

**Risk.** Apps built for older .NET Framework versions pick their own TLS versions and can fall back to TLS 1.0 or weak ciphers. These values make every .NET Framework app (64-bit and 32-bit, 2.0 and 4.x runtimes) follow the operating system TLS settings.

**What it does.** Makes .NET Framework apps, 64-bit and 32-bit, on both the 2.0 and 4.x runtimes, use the TLS versions and strong cryptography the operating system allows.

**Side effects (verified).** Older .NET apps negotiate TLS 1.2 or 1.3 instead of the protocol they were built with. An app that talks to a server offering only TLS 1.0 or weak ciphers can stop connecting, and running apps pick up the change only after a restart.

- https://learn.microsoft.com/en-us/dotnet/framework/network-programming/tls

**Impact (Low).** Old .NET apps that talk to servers offering only TLS 1.0 or weak ciphers can stop connecting; restart those apps to pick up the change.

**ATT&CK:** T1557 Adversary-in-the-Middle; T1689 Downgrade Attack

**Basis:** VERIFIED: Transport Layer Security best practices with the .NET Framework (registry values, both runtimes and both views)
- https://learn.microsoft.com/en-us/dotnet/framework/network-programming/tls
- https://attack.mitre.org/techniques/T1557/
- https://attack.mitre.org/techniques/T1689/

### NET-SMBNTLMBLOCK - SMB client blocks NTLM (Kerberos only)

**Risk.** An SMB client that still answers with NTLM can be lured to an attacker share that captures or relays the hash. Windows 11 24H2 can refuse NTLM for outbound SMB entirely.

**What it does.** Makes the SMB client refuse NTLM for outbound connections, so shares must authenticate with Kerberos.

**Side effects (verified).** Shares on servers outside an Active Directory domain stop opening, which includes most NAS boxes and other PCs with local accounts. Specific servers can be allowed with the Block NTLM Server Exception List policy, and a single mapping can opt in with NET USE /BLOCKNTLM.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking

**Impact (High).** Shares that need NTLM stop working: NAS boxes and workgroup PCs with local accounts, and shares opened by IP address. Add exceptions with the "Block NTLM Server Exception List" policy.

**ATT&CK:** T1187 Forced Authentication; T1557.001 Name Resolution Poisoning and SMB Relay; T1550.002 Pass the Hash

**Basis:** VERIFIED: Block NTLM connections on SMB (Windows 11 24H2 and Windows Server 2025, Set-SmbClientConfiguration -BlockNTLM, exception list policy)
- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking
- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening
- https://attack.mitre.org/techniques/T1187/
- https://attack.mitre.org/techniques/T1557/001/
- https://attack.mitre.org/techniques/T1550/002/

### NET-WPRANK - Windows prefers its own IPP class driver for printers (Windows Ready Print driver ranking)

**Risk.** With Windows Ready Print driver ranking, Windows chooses the Microsoft IPP Class Driver for printers that support the Internet Printing Protocol, over the network or over USB, instead of a driver of the printer maker. Fewer third-party printer drivers run in the spooler. The Windows 11 26H2 security baseline sets it.

**What it does.** Makes Windows prefer the Microsoft IPP Class Driver for printers that support IPP (Windows Ready Print driver ranking).

**Side effects (inferred).** Printers that support IPP, over the network or USB, get the Microsoft class driver when they are added instead of a driver of their maker; options only that driver offers are not available. This is the default.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers

**Impact (Low).** Printers that support IPP get the Microsoft class driver when they are added; features only a maker's driver offers are not available for them.

**ATT&CK:** T1068 Exploitation for Privilege Escalation

**Basis:** VERIFIED: Printing.admx of Windows 11 26H2, policy ConfigureWindowsReadyPrintDriverRanking (value UseWindowsReadyPrintDriverRankingGroupPolicy, 1 enabled, 0 disabled, supportedOn Windows 11 24H2); Policy CSP Printers (1, Enabled, the default); the Windows 11 26H2 security baseline (Enabled); INFERENCE: the value of the switch in Settings, from the names spoolsv.exe and the ADMX hold
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-26h2-security-baseline/4560382
- https://attack.mitre.org/techniques/T1068/

### NET-WPP - Windows protected print mode (review)

**Risk.** Windows protected print mode runs printing on the modern print stack only and refuses third-party printer drivers, which removes the class of spooler driver bugs behind PrintNightmare.

**What it does.** Reports whether the policy that turns on Windows protected print mode is set.

**Side effects (verified).** Read-only. Turning the mode on uninstalls printers that use third-party drivers, deletes those drivers from the driver store and blocks new ones, so only printers that work with the inbox modern print stack (Mopria certified) keep printing.

- https://learn.microsoft.com/en-us/windows/modern-print/windows-protected-print-mode/windows-protected-print-mode

**Impact (None).** Read-only. Turning it on uninstalls printers that use third-party drivers and deletes those drivers; check that your printers are Mopria certified first.

**ATT&CK:** T1068 Exploitation for Privilege Escalation; T1547.012 Print Processors

**Basis:** VERIFIED: Windows protected print mode (driver removal, Mopria), the enterprise policy page and Printing.admx (the policy value); INFERENCE: WindowsProtectedPrintMode is what Settings writes
- https://learn.microsoft.com/en-us/windows/modern-print/windows-protected-print-mode/windows-protected-print-mode
- https://learn.microsoft.com/en-us/windows/modern-print/windows-protected-print-mode/windows-protected-print-mode-for-enterprises
- https://attack.mitre.org/techniques/T1068/
- https://attack.mitre.org/techniques/T1547/012/

### NET-IPPS - IPP printers installed only when they support IPPS

**Risk.** IPP without TLS sends print jobs, and the documents in them, in clear text over the network, where anyone on the path can read or change them.

**What it does.** Allows only IPP printers that support IPPS (IPP over TLS) to be installed.

**Side effects (verified).** Adding an IPP printer that does not support IPPS fails. The policy page says nothing about printers installed before. A related policy, Configure IPP TLS certificate policy, decides whether certificate errors of an IPPS printer are ignored, which they are by default.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers

**Impact (Medium).** Installing an IPP printer that does not support IPPS is refused. The policy page says nothing about printers installed before.

**ATT&CK:** T1040 Network Sniffing; T1557 Adversary-in-the-Middle

**Basis:** VERIFIED: Policy CSP Printers, RequireIppsPolicy (0 default, Disabled; 1, only IPP printers which support IPPS can be installed; Windows 11, version 24H2 with KB5062660 [10.0.26100.4770] and later)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers
- https://attack.mitre.org/techniques/T1040/
- https://attack.mitre.org/techniques/T1557/

### NET-TLSKEYMIN - TLS clients refuse Diffie-Hellman and RSA keys shorter than 2048 bits

**Risk.** Unless told otherwise, Schannel accepts 1024-bit Diffie-Hellman and RSA keys from servers. Keys that short are within reach of a well-funded attacker, and Microsoft has deprecated RSA keys under 2048 bits for TLS.

**What it does.** Makes TLS clients that use Schannel refuse Diffie-Hellman and RSA keys shorter than 2048 bits from servers.

**Side effects (verified).** Connections to servers that still offer 1024-bit keys fail in apps that use Schannel (Edge and Chrome use their own TLS stacks for web pages). Unset, the minimum is 1024 bits.

- https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings

**Impact (Medium).** TLS connections to servers that still use 1024-bit keys fail; such servers are rare but turn up on old appliances and printers.

**ATT&CK:** T1557 Adversary-in-the-Middle

**Basis:** VERIFIED: TLS registry settings (ClientMinKeyBitLength under KeyExchangeAlgorithms\Diffie-Hellman and \PKCS; if not configured, 1024 bits is the minimum; added in Windows 10 1507)
- https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings
- https://attack.mitre.org/techniques/T1557/

### NET-NTLMV1SSO - NTLMv1 derived credentials blocked for single sign-on

**Risk.** Even with NTLMv1 removed, credentials derived for NTLMv1 can still be used for single sign-on through MS-CHAPv2 and some legacy protocols, which gives an attacker a crackable hash. BlockNtlmv1SSO = 0 keeps that path open (audit only).

**What it does.** Blocks single sign-on with credentials derived for NTLMv1 (BlockNtlmv1SSO = 1).

**Side effects (verified).** Apps that sign in with NTLMv1 derived credentials, such as MS-CHAPv2 VPN and Wi-Fi connections on PCs without Credential Guard, ask for credentials or fail. From the October 2026 update this is the default when the value is not set.

- https://support.microsoft.com/help/5066470

**Impact (Low).** Apps that still use NTLMv1 single sign-on, such as MS-CHAPv2 VPNs and Wi-Fi without Credential Guard, ask for credentials or fail.

**ATT&CK:** T1557.001 Name Resolution Poisoning and SMB Relay; T1003 OS Credential Dumping

**Basis:** VERIFIED: KB5066470 (BlockNtlmv1SSO under HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0; 0 audit, 1 enforce; a PC with the security update of October 13, 2026 or later enforces while the value is not set, one without it audits); the builds of that update from the Windows 11 release information
- https://support.microsoft.com/help/5066470
- https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information
- https://attack.mitre.org/techniques/T1557/001/
- https://attack.mitre.org/techniques/T1003/

### NET-NTLMSIGN - NTLM connections of this PC offer signing

**Risk.** Since the update of November 10, 2026 Windows offers real message signing on every NTLM connection it makes, so that a sign-in passed on by an attacker in the middle (NTLM relay) can be refused. ClientAllowUnsignedNtlm = 1 switches that off again; Microsoft describes it for temporary compatibility only.

**What it does.** Removes the value that stops Windows from offering message signing on its NTLM connections (ClientAllowUnsignedNtlm = 1).

**Side effects (verified).** Windows offers signing again, as it does by default since the update of November 10, 2026. Sign-in through a proxy, a single sign-on product or a device that sends incomplete NTLM messages can fail until its maker fixes it. A sign-in made after the change follows it.

- https://support.microsoft.com/en-us/help/5135557

**Impact (Low).** Proxies, single sign-on products and older devices whose NTLM does not follow the specification may refuse the sign-in again; they need an update from their maker.

**ATT&CK:** T1557.001 Name Resolution Poisoning and SMB Relay

**Basis:** VERIFIED: KB5135557 (ClientAllowUnsignedNtlm under HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0, REG_DWORD, 0 default, 1 for temporary compatibility); the builds from the page of each update of November 10, 2026
- https://support.microsoft.com/en-us/help/5135557
- https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information
- https://attack.mitre.org/techniques/T1557/001/

### NET-NTLMSIGNSRV - Incoming NTLM connections must be signed

**Risk.** A PC that accepts NTLM sign-ins without signing (file sharing, remote management) can be the target of a relay: an attacker passes on the sign-in of someone else and acts in their name. With ServerRequireNtlmSign = 1 Windows refuses clients that do not sign. Microsoft announced this as the default of servers for May 2027.

**What it does.** Makes this PC refuse incoming NTLM sign-ins that are not signed (ServerRequireNtlmSign = 1).

**Side effects (verified).** Clients and devices that do not offer NTLM signing can no longer reach shares or other services of this PC that use NTLM. On Windows 11 24H2 and later the events 4023 in the log Microsoft-Windows-NTLM/Operational show them beforehand. No restart is needed.

- https://support.microsoft.com/en-us/help/5135557

**Impact (High).** Clients and devices without NTLM signing can no longer sign in to this PC. On Windows 11 24H2 and later look first at the events 4023 of the log Microsoft-Windows-NTLM/Operational, which show the clients that do not sign; earlier releases do not record them.

**ATT&CK:** T1557.001 Name Resolution Poisoning and SMB Relay; T1021 Remote Services

**Basis:** VERIFIED: KB5135557 (ServerRequireNtlmSign under HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0, REG_DWORD, 0 default, 1 rejects unsigned clients, recommended once auditing confirms readiness; no restart); the builds from the page of each update of November 10, 2026
- https://support.microsoft.com/en-us/help/5135557
- https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information
- https://attack.mitre.org/techniques/T1557/001/
- https://attack.mitre.org/techniques/T1021/

### NET-TDI - Unregistered network transports stay blocked

**Risk.** A transport driver for the old TDI interface that never registered with it can be used to attack the socket driver of Windows (afd.sys). Since the update of July 14, 2026 Windows blocks such transports. AfdTdiUnknownProviderValidationLevel = 0 or 1 lets them through again.

**What it does.** Removes a value that lets network transport drivers through that never registered with Windows.

**Side effects (verified).** Sockets of software with such an old driver stop working. Event 16003 of AFD in the System log names the driver, once per start of Windows.

- https://support.microsoft.com/help/5106257

**Impact (Low).** Software with an old network driver, such as some VPN clients, can lose its connections. The System log names the driver in event 16003 of AFD.

**ATT&CK:** T1068 Exploitation for Privilege Escalation

**Basis:** VERIFIED: KB5106257 (the key, the value name, REG_DWORD; 0 ignore, 1 log only, 2 block unregistered providers, the default, 3 block all; Microsoft recommends 2 or higher); INFERENCE: the driver reads the value when Windows starts, and that some VPN clients are affected; VERIFIED: the updates of July 14, 2026 in the release history of Windows
- https://support.microsoft.com/help/5106257
- https://attack.mitre.org/techniques/T1068/

### NET-NTLMLOG - Windows logs who still uses NTLM

**Risk.** From Windows 11 24H2 on Windows writes an event for each NTLM sign-in with the program, the account and the reason Kerberos was not used. That list is what NTLM can be switched off with later, and it shows a relay or a hash in use. LogEnhancedAuditEvents = 0 stops it.

**What it does.** Removes the value that stops Windows from logging NTLM sign-ins in detail.

**Side effects (verified).** The log Microsoft-Windows-NTLM/Operational fills with one event for each NTLM sign-in. Nothing else changes.

- https://support.microsoft.com/en-us/servicing/os/windows/2025/07/overview-of-ntlm-auditing-enhancements-in-windows-11-version-24h2-and-windows-server-2025

**Impact (Low).** Events only, in the log Microsoft-Windows-NTLM/Operational.

**ATT&CK:** T1557.001 Name Resolution Poisoning and SMB Relay

**Basis:** VERIFIED: Overview of NTLM auditing enhancements in Windows 11, version 24H2 (on by default) and Ntlm.admx (key, value name, enabled 1, disabled 0)
- https://support.microsoft.com/en-us/servicing/os/windows/2025/07/overview-of-ntlm-auditing-enhancements-in-windows-11-version-24h2-and-windows-server-2025
- https://attack.mitre.org/techniques/T1557/001/

### NET-IPPCERT - IPP printers must show a valid certificate

**Risk.** Printing over IPPS encrypts the connection, but unless told otherwise Windows accepts any certificate, so a PC in between can pose as the printer and read what is printed.

**What it does.** Makes Windows refuse IPP printers whose TLS certificate is unknown, expired, for another name or for another use.

**Side effects (verified).** Most network printers come with a certificate they signed themselves. Printing to them over IPPS fails until each has a certificate from an authority this PC trusts, issued for the name it is reached by.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers

**Impact (High).** Printers with a certificate they signed themselves, which is most of them, stop printing over IPPS until they get one this PC trusts.

**ATT&CK:** T1557 Adversary-in-the-Middle

**Basis:** VERIFIED: Policy CSP Printers ConfigureIppTlsCertificatePolicy (Windows 11 24H2 and later) and Printing.admx (the four value names, each 1 to block, 0 not to)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers
- https://attack.mitre.org/techniques/T1557/

### NET-KERBARMOR - Kerberos client asks for claims, compound authentication and armoring

**Risk.** Kerberos armoring (FAST) wraps the sign-in exchange in a protected channel, which hides it from offline password guessing (AS-REP roasting) and lets domain controllers send signed errors. Clients ask for it only when this policy is on.

**What it does.** Makes the Kerberos client ask for claims, compound authentication and armoring (EnableCbacAndArmor = 1).

**Side effects (verified).** Nothing changes with domain controllers that do not support armoring; those that do armor the requests of this PC. Applies to PCs joined to a domain.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-kerberos

**Impact (Low).** Nothing changes with domains that do not support it; domain controllers that do support it start armoring this PC's requests.

**ATT&CK:** T1558 Steal or Forge Kerberos Tickets; T1557 Adversary-in-the-Middle

**Basis:** VERIFIED: Policy CSP Kerberos KerberosClientSupportsClaimsCompoundArmor (EnableCbacAndArmor under Policies\System\Kerberos\Parameters; disabled or not configured: the client does not request claims or armor). INFERENCE: the enabled value is DWORD 1, as in every other ADMX of that key
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-kerberos
- https://attack.mitre.org/techniques/T1558/
- https://attack.mitre.org/techniques/T1557/

### NET-RPCEPAUTH - RPC clients authenticate to the endpoint mapper

**Risk.** Without it, RPC clients query the endpoint mapper anonymously even when the call carries credentials, which leaves room for anonymous RPC interface discovery.

**What it does.** Makes RPC clients authenticate to the endpoint mapper when the call they make carries credentials.

**Side effects (verified).** Nothing changes on a modern network; only Windows NT4 endpoint mappers cannot process it. The setting takes effect after a restart.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remoteprocedurecall

**Impact (Low).** Windows NT4 endpoint mappers cannot handle it. Restart required.

**ATT&CK:** T1046 Network Service Discovery

**Basis:** VERIFIED: Policy CSP RemoteProcedureCall RPCEndpointMapperClientAuthentication (key, value, default disabled, restart)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remoteprocedurecall
- https://attack.mitre.org/techniques/T1046/

### NET-SSDP - SSDP Discovery and UPnP Device Host off

**Risk.** SSDP Discovery listens on UDP port 1900 for devices that announce themselves on the local network, and UPnP Device Host lets the PC host such devices. Most PCs need neither, and Microsoft rates both safe to disable.

**What it does.** Stops and disables the SSDP Discovery and UPnP Device Host services.

**Side effects (verified).** The PC no longer discovers UPnP and DLNA devices on the network itself (some media renderers, printers and cameras) and cannot host UPnP devices; programs that depend on either service cannot start them.

- https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server

**Impact (Low).** The PC no longer finds UPnP and DLNA devices on the network itself, such as media renderers and some network printers and cameras, and cannot host UPnP devices.

**ATT&CK:** T1046 Network Service Discovery; T1210 Exploitation of Remote Services

**Basis:** VERIFIED: Microsoft guidance on disabling system services (SSDPSRV and upnphost: Manual, OK to disable; Windows Server 2016 with Desktop Experience, and the default from Windows Server 2019)
- https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server
- https://attack.mitre.org/techniques/T1046/
- https://attack.mitre.org/techniques/T1210/

### NET-TEREDO - Teredo tunnelling off

**Risk.** Teredo carries IPv6 inside UDP over IPv4, through NAT, so a PC behind a router can be reached over IPv6 from the internet past a network firewall that does not look inside the tunnel.

**What it does.** Turns the Teredo IPv6 tunnel off.

**Side effects (inferred).** IPv6 over Teredo stops. A PC with native IPv6, or none, is not affected; peer-to-peer programs and games that relied on Teredo may connect less well.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-tcpip

**Impact (Low).** IPv6 over Teredo stops; a PC with native IPv6, or none, is not affected. Peer-to-peer programs and games that relied on Teredo may connect less well.

**ATT&CK:** T1572 Protocol Tunneling

**Basis:** VERIFIED: TCPIP.admx of Windows (policy Teredo_State, key Software\Policies\Microsoft\Windows\TCPIP\v6Transition, string Default, Disabled, Client or Enterprise Client) and Policy CSP ADMX_TCPIP; off by default since Windows 10 1803 (Deprecated features, Microsoft Learn); INFERENCE: iphlpsvc\Teredo Type 4 is off, seen on Windows 11 26H2
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-tcpip
- https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features
- https://attack.mitre.org/techniques/T1572/

### NET-SMBSPN - SMB server checks the name clients authenticate to (SPN validation)

**Risk.** An SMB relay forwards the authentication a client sent to another server. When this PC checks the service name inside that authentication against its own names, a session relayed from elsewhere is refused.

**What it does.** Makes the SMB server check the service name a client authenticated to against the names of this PC, which stops relayed sessions.

**Side effects (inferred).** A client that reaches this PC under a name the PC does not know, such as a DNS alias, is refused until the alias is added to the allowed server names.

- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-server-server-spn-target-name-validation-level

**Impact (Low).** Clients that reach this PC under a name it does not know (an alias or a DNS name of a load balancer) are refused; level 2 also refuses clients that send no name.

**ATT&CK:** T1557.001 Name Resolution Poisoning and SMB Relay

**Basis:** VERIFIED: security policy reference "Microsoft network server: Server SPN target name validation level"; INFERENCE: CIS Windows 10 22H2 2.3.9.5 and DISA STIG as transcribed by HardeningKitty
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-server-server-spn-target-name-validation-level
- https://www.cisecurity.org/benchmark/microsoft_windows_desktop
- https://attack.mitre.org/techniques/T1557/001/

### NET-NULLPIPES - No named pipes open to anonymous users

**Risk.** Each pipe named here can be opened over SMB without signing in, which gives anonymous callers a way into the service behind it. A Windows 10 or 11 workstation lists none.

**What it does.** Empties the list of named pipes that anonymous callers may open over SMB.

**Side effects (inferred).** A service that expects anonymous callers on its pipe, which is rare outside domain controllers and old print or backup servers, refuses them.

- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-named-pipes-that-can-be-accessed-anonymously

**Impact (Low).** A program that relies on anonymous access to its pipe (rare on a workstation) is refused.

**ATT&CK:** T1135 Network Share Discovery; T1087.001 Local Account; T1210 Exploitation of Remote Services

**Basis:** VERIFIED: security policy reference "Network access: Named Pipes that can be accessed anonymously"; INFERENCE: empty on Windows 10 22H2 Pro (seen on the test PC)
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-named-pipes-that-can-be-accessed-anonymously
- https://www.cisecurity.org/benchmark/microsoft_windows_desktop
- https://attack.mitre.org/techniques/T1135/
- https://attack.mitre.org/techniques/T1087/001/
- https://attack.mitre.org/techniques/T1210/

### NET-FORCEGUEST - Network logons with local accounts keep their identity (Classic model)

**Risk.** With "Guest only" every network logon with a local account is mapped to the Guest account. Permissions can then no longer tell users apart, and whatever Guest may read is open to every caller.

**What it does.** Keeps the Classic sharing model, in which a network logon with a local account uses that account and not Guest.

**Side effects (inferred).** None on a default PC, which already uses Classic. Where Guest only was set on purpose, callers now need an account of their own on this PC to reach its shares.

- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-sharing-and-security-model-for-local-accounts

**Impact (Low).** No expected breakage: Classic is the Windows default.

**ATT&CK:** T1078.001 Default Accounts; T1021.002 SMB/Windows Admin Shares

**Basis:** VERIFIED: security policy reference "Network access: Sharing and security model for local accounts"; INFERENCE: CIS Windows 10 22H2 2.3.10.12
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-sharing-and-security-model-for-local-accounts
- https://www.cisecurity.org/benchmark/microsoft_windows_desktop
- https://attack.mitre.org/techniques/T1078/001/
- https://attack.mitre.org/techniques/T1021/002/

### NET-RRAS - Routing and Remote Access service disabled

**Risk.** Routing and Remote Access turns the PC into a router or a dial-in and VPN server. Turned on by an attacker, it routes traffic between networks through the PC. A workstation does not need it.

**What it does.** Stops and disables the Routing and Remote Access service.

**Side effects (inferred).** A PC set up as a VPN or dial-in server, or as a router between networks, stops doing that. Internet Connection Sharing and VPN connections made from this PC are separate and keep working.

**Impact (Low).** Only a PC that someone set up as a VPN or dial-in server or as a LAN router stops doing so. Internet Connection Sharing is a different service.

**ATT&CK:** T1090 Proxy; T1133 External Remote Services

**Basis:** VERIFIED: Microsoft guidance on system services (RemoteAccess, start type Disabled by default); INFERENCE: CIS Windows 10 22H2 5.26; Disabled on Windows 10 22H2 (seen on the test PC)
- https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server
- https://www.cisecurity.org/benchmark/microsoft_windows_desktop
- https://attack.mitre.org/techniques/T1090/
- https://attack.mitre.org/techniques/T1133/

## Remote Access

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| RA-RDP | High | Remote Desktop disabled | T1021.001, T1133 | fDenyTSConnections = 1, in the policy where one is set | Disabled (1) | High | Strict |
| RA-RDPNLA | High | Remote Desktop requires Network Level Authentication | T1021.001, T1110 | UserAuthentication = 1, in the policy where one is set | Required (1) | Low | Essential, Strict |
| RA-RDPTLS | Low | Remote Desktop uses TLS and high encryption | T1557, T1021.001 | SecurityLayer = 2, MinEncryptionLevel = 3 or higher, by policy or in the settings of the listener | TLS with level Client Compatible from Windows 11 24H2 on; negotiated before | Low | Essential, Strict, Baseline |
| RA-RDPPORT | Info | Remote Desktop listening port (review) | T1021.001, T1571 | Port documented | 3389 | None |  |
| RA-ASSIST | Medium | Remote Assistance disabled | T1219, T1021 | fAllowToGetHelp = 0, in the policy where one is set; fAllowUnsolicited = 0 | Solicited Remote Assistance allowed | Low | Essential, Strict |
| RA-WINRM | Medium | WinRM (PowerShell remoting) service not running | T1021.006 | WinRM disabled and stopped | Manual (stopped) on client SKUs | High | Strict |
| RA-WINRMAUTH | Medium | WinRM disallows Basic auth and unencrypted traffic | T1021.006, T1557 | Client and Service AllowBasic = 0, AllowUnencryptedTraffic = 0; Service DisableRunAs = 1 | Client Basic allowed | Low | Essential, Strict, Baseline |
| RA-WINRMCRED | Medium | WinRM hands no password to other computers | T1021.006, T1557 | Client and Service AllowCredSSP = 0, no "*" among the trusted hosts, CbtHardeningLevel Relaxed or Strict | CredSSP off, no trusted hosts, Relaxed | Low | Essential, Strict |
| RA-RDPSERVERAUTH | Medium | Remote Desktop does not connect silently to an unproven computer | T1557, T1021.001 | AuthenticationLevel absent, 1 or 2 | Not configured (Remote Desktop Connection warns) | Low | Essential, Strict |
| RA-SSHD | Medium | OpenSSH server not running | T1021.004 | sshd absent or disabled | Not installed | High | Strict |
| RA-REMREG | Medium | Remote Registry service disabled | T1012, T1112 | RemoteRegistry Disabled | Disabled on Windows 10/11 clients | Medium | Essential, Strict |
| RA-QUICKASSIST | Medium | Quick Assist removed (if not used) | T1219.002, T1566.004 | Quick Assist app not installed (Store app and the Windows 10 capability) | Installed (Store app; on Windows 10 and Windows 11 21H2 also the App.Support.QuickAssist capability) | Medium | Strict |
| RA-RMM | Medium | Remote access / RMM / tunneling tools present (review) | T1219, T1572 | Only sanctioned remote access tools | None | None |  |
| RA-RDPLOCKDISC | Low | A locked Remote Desktop session is disconnected | T1021.001, T1563.002 | fDisconnectOnLockLegacy = 1 | Not set: the remote lock screen is shown | Low | Strict |
| RA-RDPFILEWARN | High | The warning before an .rdp file connects is not switched back | T1566.001, T1204.002 | RedirectionWarningDialogVersion absent or not 1 | Not set: the new dialog | Low | Essential, Strict |
| RA-RDPUNSIGNED | Medium | Unsigned .rdp files are blocked | T1566.001, T1204.002 | AllowUnsignedFiles = 0 | Not set: unsigned files open after a warning | Medium | Strict |

### RA-RDP - Remote Desktop disabled

**Risk.** RDP is a top ransomware initial-access and lateral-movement channel, both brute-forced from the internet and abused with stolen credentials.

**What it does.** Turns off incoming Remote Desktop connections.

**Side effects (inferred).** Nobody can connect to this PC with Remote Desktop, including help desk staff and you. Sessions that are already open are not dropped.

**Impact (High).** Remote Desktop into this machine stops working. RDP sessions in progress are not dropped.

**Quick toggle:** Remote Desktop off

**ATT&CK:** T1021.001 Remote Desktop Protocol; T1133 External Remote Services

**Basis:** VERIFIED: fDenyTSConnections (0 turns Remote Desktop on, 1 off; RDP troubleshooting page), and that Remote Desktop uses the setting of the PC only while the policy "Allow users to connect remotely by using Remote Desktop Services" is not configured (Policy CSP RemoteDesktopServices; the value name of the policy is in TerminalServer.admx)
- https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/rdp-error-general-troubleshooting
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices
- https://attack.mitre.org/techniques/T1021/001/
- https://attack.mitre.org/techniques/T1133/

### RA-RDPNLA - Remote Desktop requires Network Level Authentication

**Risk.** Without NLA, unauthenticated users reach the full logon screen, which allows pre-auth exploits (BlueKeep class) and username harvesting.

**What it does.** Requires Network Level Authentication before a Remote Desktop session is created.

**Side effects (inferred).** Users sign in before they see the remote logon screen, and very old RDP clients or thin clients without CredSSP cannot connect.

**Impact (Low).** Very old RDP clients cannot connect.

**ATT&CK:** T1021.001 Remote Desktop Protocol; T1110 Brute Force

**Basis:** VERIFIED: Policy CSP ADMX_TerminalServer (UserAuthentication under the Terminal Services policy key; the local setting is enforced only while the policy is not configured); INFERENCE: RDP-Tcp UserAuthentication, the local setting
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-terminalserver
- https://attack.mitre.org/techniques/T1021/001/
- https://attack.mitre.org/techniques/T1110/

### RA-RDPTLS - Remote Desktop uses TLS and high encryption

**Risk.** Forcing the TLS security layer and High encryption prevents downgrade to native RDP encryption.

**What it does.** Requires TLS for Remote Desktop and high (128-bit) encryption.

**Side effects (verified).** Only clients that support 128-bit encryption and TLS can connect; all current Remote Desktop clients do.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices

**Impact (Low).** Clients without TLS cannot connect. The encryption level counts only for the old security layer of RDP, in case that is ever switched back on.

**ATT&CK:** T1557 Adversary-in-the-Middle; T1021.001 Remote Desktop Protocol

**Basis:** INFERENCE: CIS Remote Desktop Services security settings; the values of the same names under WinStations\RDP-Tcp, which count while the policy is not configured; 4 (FIPS) is stricter than 3; VERIFIED: Remote Desktop host needs Pro, Enterprise or Education. VERIFIED (1.35.0): SecurityLayer 0/1/2, MinEncryptionLevel 1-4: As stated
- https://learn.microsoft.com/en-us/windows/win32/termserv/win32-tsgeneralsetting
- https://attack.mitre.org/techniques/T1557/
- https://attack.mitre.org/techniques/T1021/001/

### RA-RDPPORT - Remote Desktop listening port (review)

**Risk.** A changed RDP port is obscurity, not security. On a machine you didn't configure, it can also mean someone set up hidden remote access.

**What it does.** Reports which port Remote Desktop listens on.

**Side effects (inferred).** Informational only; a non-default port is not a security control on its own.

**Impact (None).** Informational.

**ATT&CK:** T1021.001 Remote Desktop Protocol; T1571 Non-Standard Port

**Basis:** INFERENCE: RDP-Tcp PortNumber. VERIFIED (1.35.0): PortNumber 3389: As stated
- https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/change-listening-port
- https://attack.mitre.org/techniques/T1021/001/
- https://attack.mitre.org/techniques/T1571/

### RA-ASSIST - Remote Assistance disabled

**Risk.** Remote Assistance and unsolicited offers give another party interactive control of the session. It is abused in tech-support scams.

**What it does.** Turns off Remote Assistance, both solicited and offered.

**Side effects (inferred).** Remote Assistance invitations (msra.exe) stop working; Quick Assist and other remote support tools are separate.

**Impact (Low).** Remote Assistance invitations stop working (Quick Assist is separate).

**Quick toggle:** Remote Assistance off

**ATT&CK:** T1219 Remote Access Tools; T1021 Remote Services

**Basis:** VERIFIED: Policy CSP RemoteAssistance (fAllowToGetHelp and fAllowUnsolicited under the Terminal Services policy key; users decide in System Properties only while the solicited policy is not configured); INFERENCE: fAllowToGetHelp under Control\Remote Assistance, the local setting
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remoteassistance
- https://attack.mitre.org/techniques/T1219/
- https://attack.mitre.org/techniques/T1021/

### RA-WINRM - WinRM (PowerShell remoting) service not running

**Risk.** WinRM gives remote command execution to anyone with valid admin credentials, so it is a standard lateral-movement path.

**What it does.** Stops and disables the WinRM service used for WS-Management and PowerShell remoting.

**Side effects (inferred).** PowerShell remoting, Server Manager, Windows Admin Center, some Intune and Configuration Manager features and many monitoring tools stop working against this PC.

**Impact (High).** Breaks PowerShell remoting, Intune/SCCM features and remote management tools that use WS-Man.

**Quick toggle:** WinRM off

**ATT&CK:** T1021.006 Windows Remote Management

**Basis:** INFERENCE: WinRM service. VERIFIED (1.35.0): Manual and stopped on clients: Demand start; clients have to start it by hand; no listener by default
- https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management
- https://attack.mitre.org/techniques/T1021/006/

### RA-WINRMAUTH - WinRM disallows Basic auth and unencrypted traffic

**Risk.** Basic authentication sends reusable credentials and unencrypted WinRM exposes command content on the wire.

**What it does.** Stops WinRM from using or accepting Basic authentication and unencrypted traffic, and from storing RunAs credentials.

**Side effects (verified).** Scripts that connect with Basic authentication or without encryption stop working, and plug-ins that stored a RunAs password lose it. Kerberos and NTLM connections are unaffected.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotemanagement

**Impact (Low).** Scripts that use -Authentication Basic stop working, over HTTPS as well.

**ATT&CK:** T1021.006 Windows Remote Management; T1557 Adversary-in-the-Middle

**Basis:** VERIFIED: WindowsRemoteManagement.admx and .adml, and the Microsoft security baseline (the values); INFERENCE: auth_basic and allow_unencrypted under CurrentVersion\WSMAN, where winrm set keeps the setting of the PC (both names are in WsmSvc.dll). VERIFIED (1.35.0): Client Basic on, service Basic off, unencrypted off on both by default: As stated; the ADML text says the opposite for the client; Stored RunAs passwords are erased and must be entered again after it is turned off
- https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotemanagement
- https://attack.mitre.org/techniques/T1021/006/
- https://attack.mitre.org/techniques/T1557/

### RA-WINRMCRED - WinRM hands no password to other computers

**Risk.** With CredSSP the other computer receives the password itself. With "*" as trusted hosts, sign-ins go to computers that proved nothing about who they are. Without channel binding, a sign-in can be passed on to this PC by somebody in between.

**What it does.** Turns off CredSSP for Windows Remote Management, and reports trusted hosts set to "*" and channel binding that is switched off.

**Side effects (inferred).** Remote PowerShell keeps working. Scripts that go on from one remote computer to a third with -Authentication CredSSP need another way, such as Kerberos delegation. The list of trusted hosts and the channel binding level stay as they are.

**Impact (Low).** Scripts that sign in with -Authentication CredSSP, to go on from there to a third computer, stop working. Trusted hosts and the channel binding level are reported only: set them with Set-Item WSMan:\localhost\Client\TrustedHosts and winrm set winrm/config/service/auth.

**ATT&CK:** T1021.006 Windows Remote Management; T1557 Adversary-in-the-Middle

**Basis:** VERIFIED: WindowsRemoteManagement.admx and .adml (AllowCredSSP, TrustedHostsList, CbtHardeningLevel and their defaults); INFERENCE: auth_credssp, trusted_hosts and cbt_hardening_level under CurrentVersion\WSMAN (names in WsmSvc.dll)
- https://attack.mitre.org/techniques/T1021/006/
- https://attack.mitre.org/techniques/T1557/

### RA-RDPSERVERAUTH - Remote Desktop does not connect silently to an unproven computer

**Risk.** With this policy at 0, a computer that stands in for the real one receives the session and the password, and nobody sees a warning.

**What it does.** Makes Remote Desktop Connection warn when a computer cannot prove who it is.

**Side effects (inferred).** People see a warning for computers with a certificate Windows made for itself, and can still connect.

**Impact (Low).** People see a warning for computers with a self-made certificate and can still connect.

**ATT&CK:** T1557 Adversary-in-the-Middle; T1021.001 Remote Desktop Protocol

**Basis:** VERIFIED: TerminalServer.admx and .adml (TS_SERVER_AUTH: the three values, and what decides without the policy)
- https://attack.mitre.org/techniques/T1557/
- https://attack.mitre.org/techniques/T1021/001/

### RA-SSHD - OpenSSH server not running

**Risk.** An SSH server gives remote shell access and port forwarding. It is non-default on Windows clients.

**What it does.** Stops and disables the OpenSSH server.

**Side effects (inferred).** SSH, SCP and SFTP into this PC stop working, including VS Code remote sessions and automation such as Ansible.

**Impact (High).** Breaks SSH access to this machine.

**Quick toggle:** SSH server off

**ATT&CK:** T1021.004 SSH

**Basis:** INFERENCE: OpenSSH Server service name sshd. VERIFIED (1.35.0): Not installed on clients: Not installed on Windows 10 1809 and later (the table does not name Windows 11); OpenSSH.Server is Not Present here
- https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-overview
- https://attack.mitre.org/techniques/T1021/004/

### RA-REMREG - Remote Registry service disabled

**Risk.** Remote Registry allows remote reading and writing of registry hives (credential harvesting, remote persistence) for authenticated admins.

**What it does.** Stops and disables the Remote Registry service.

**Side effects (inferred).** Inventory tools, vulnerability scanners and admin consoles that read the registry remotely report errors or less data.

**Impact (Medium).** Breaks some inventory and vulnerability scanners that read the registry remotely.

**Quick toggle:** Remote Registry off

**ATT&CK:** T1012 Query Registry; T1112 Modify Registry

**Basis:** INFERENCE: RemoteRegistry default start type on client SKUs
- https://attack.mitre.org/techniques/T1012/
- https://attack.mitre.org/techniques/T1112/

### RA-QUICKASSIST - Quick Assist removed (if not used)

**Risk.** Storm-1811 (Black Basta) vishing campaigns talked users into opening Quick Assist sessions. Microsoft recommends blocking or uninstalling remote assistance tools that are not in use.

**What it does.** Removes the Quick Assist app.

**Side effects (inferred).** Remote help through Quick Assist is unavailable until it is reinstalled from the Microsoft Store; Palisade cannot reinstall it.

**Impact (Medium).** Not reversible from Palisade; reinstall from the Microsoft Store if needed. Removes the app for all users and the provisioned copy. On Windows 10 and Windows 11 21H2 it also removes the Quick Assist capability, which Optional features can add back.

**Quick toggle:** Quick Assist removed

**ATT&CK:** T1219.002 Remote Desktop Software; T1566.004 Spearphishing Voice

**Basis:** VERIFIED: Microsoft Threat Intelligence, Storm-1811 Quick Assist abuse (May 2024); INFERENCE: capability App.Support.QuickAssist~~~~0.0.1.0, installed on Windows 10 22H2 (seen on the test PC)
- https://www.microsoft.com/en-us/security/blog/2024/05/15/threat-actors-misusing-quick-assist-in-social-engineering-attacks-leading-to-ransomware/
- https://attack.mitre.org/techniques/T1219/002/
- https://attack.mitre.org/techniques/T1566/004/

### RA-RMM - Remote access / RMM / tunneling tools present (review)

**Risk.** Legitimate RMM tools (AnyDesk, ScreenConnect, TeamViewer, Atera, NetSupport...) and tunnels (ngrok, cloudflared) are favorite persistence and C2 channels because they are signed and allow-listed.

**What it does.** Looks for installed remote access, RMM and tunneling tools.

**Side effects (inferred).** Read-only. Removing a tool your IT provider uses cuts off their support.

**Impact (None).** Read-only. Matches are listed on the Running & Persistence tab.

**ATT&CK:** T1219 Remote Access Tools; T1572 Protocol Tunneling

**Basis:** INFERENCE: name/publisher/path signatures in the rules data block. VERIFIED (1.35.0): RMM tools abused by attackers: Names ScreenConnect and NetSupport Manager
- https://attack.mitre.org/techniques/T1219/
- https://www.microsoft.com/en-us/security/blog/2024/05/15/threat-actors-misusing-quick-assist-in-social-engineering-attacks-leading-to-ransomware/
- https://attack.mitre.org/techniques/T1572/

### RA-RDPLOCKDISC - A locked Remote Desktop session is disconnected

**Risk.** When a remote session signed in with a password, a certificate or a smart card locks, Windows normally shows the lock screen of the remote PC, which anyone at the client can keep trying to unlock. Disconnecting the session instead ends it at the client and makes a sign-in with credentials necessary again.

**What it does.** Disconnects a remote session signed in with a password when it locks, instead of showing the remote lock screen.

**Side effects (verified).** Locking a remote session ends the connection; the user signs in again to reconnect to the same session.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices

**Impact (Low).** Locking a remote session disconnects it; signing in again reconnects to the same session.

**ATT&CK:** T1021.001 Remote Desktop Protocol; T1563.002 RDP Hijacking

**Basis:** VERIFIED: Policy CSP RemoteDesktopServices DisconnectOnLockLegacyAuthn (fDisconnectOnLockLegacy; Windows 11 24H2, 22H2 with KB5037771 [10.0.22621.3593] and 21H2 with KB5037770 [10.0.22000.2960]) and Remote Desktop session lock behavior (Windows 10 21H2 and later with KB5039211); INFERENCE: 23H2 with the same update as 22H2, the two sharing their revisions (1.24.0; before, 21H2 was left out and any 23H2 counted)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices
- https://attack.mitre.org/techniques/T1021/001/
- https://attack.mitre.org/techniques/T1563/002/

### RA-RDPFILEWARN - The warning before an .rdp file connects is not switched back

**Risk.** An .rdp file from a message can connect this PC to a server of an attacker and hand it the drives, the clipboard and the smart cards of the user. Since the update of April 14, 2026 Windows shows who made the file and leaves every such redirection off until the user allows it. RedirectionWarningDialogVersion = 1 brings the old dialog back.

**What it does.** Removes the value that brings back the old dialog for .rdp files (RedirectionWarningDialogVersion = 1).

**Side effects (verified).** Opening an .rdp file shows who made it, and drives, clipboard and other devices are shared only after the user ticks them. Only a file signed with a certificate that the policy on trusted .rdp publishers names opens without the dialog.

- https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/understanding-security-warnings

**Impact (Low).** Users see the new dialog and tick what a connection may use. Microsoft calls the value temporary and may remove it.

**ATT&CK:** T1566.001 Spearphishing Attachment; T1204.002 Malicious File

**Basis:** VERIFIED: Understanding security warnings when opening Remote Desktop files (the key, the value name, REG_DWORD, 1 for the previous dialog, meant to be temporary); INFERENCE: any other value leaves the new dialog on
- https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/understanding-security-warnings
- https://attack.mitre.org/techniques/T1566/001/
- https://attack.mitre.org/techniques/T1204/002/

### RA-RDPUNSIGNED - Unsigned .rdp files are blocked

**Risk.** Phishing with .rdp files needs no exploit: the user opens the file and confirms. With this policy Remote Desktop Connection refuses a file that nobody signed or whose signer Windows does not trust. Microsoft recommends it to every organization whose environment allows it.

**What it does.** Makes Remote Desktop Connection refuse .rdp files that are not signed by a publisher this PC trusts.

**Side effects (verified).** An unsigned file, also one the user saved, ends with the message that the publisher has been blocked. Typing the name of the PC into Remote Desktop Connection still works. Files you hand out have to be signed (rdpsign.exe).

- https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/manage-rdp-file-security-settings-with-group-policy

**Impact (Medium).** Saved .rdp files that are not signed stop opening, also ones the user made. Connections typed into Remote Desktop Connection still work. Sign the files you hand out with rdpsign.exe.

**ATT&CK:** T1566.001 Spearphishing Attachment; T1204.002 Malicious File

**Basis:** VERIFIED: Manage RDP file security settings with Group Policy ("Allow .rdp files from unknown publishers", disabled in the configuration for high security) and TerminalServer.admx (AllowUnsignedFiles, enabled 1, disabled 0)
- https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/manage-rdp-file-security-settings-with-group-policy
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-terminalserver
- https://attack.mitre.org/techniques/T1566/001/
- https://attack.mitre.org/techniques/T1204/002/

## Credential Protection

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| CRED-LSAPPL | High | LSA protection (LSASS as a protected process) | T1003.001 | RunAsPPL = 1 (UEFI lock) or 2 (no lock, Windows 11 22H2 and later); 1 on Windows 10 | On for new installs of Windows 11 22H2 and later that are joined to a domain or Microsoft Entra ID and can run memory integrity; Windows 11 24H2 and later also turn it on by themselves after an audit period; otherwise off | Medium | Essential, Strict, Baseline |
| CRED-WDIGEST | Critical | WDigest cleartext credential caching disabled | T1003.001, T1112 | UseLogonCredential absent or 0 | Absent (off since Windows 8.1) | Low | Essential, Strict |
| CRED-LMHASH | High | LM hashes are not stored | T1003.002 | NoLMHash = 1 | On (1) | Low | Essential, Strict, Baseline |
| CRED-BLANKPW | High | Accounts with blank passwords limited to console logon | T1078.003 | LimitBlankPasswordUse = 1 | On (1) | Low | Essential, Strict, Baseline |
| CRED-CACHED | Medium | Cached domain logons limited | T1003.005 | CachedLogonsCount <= 4 (ACSC: 1) | 10 | Medium | Essential, Strict |
| CRED-CREDSSP | Medium | CredSSP encryption oracle remediation: force updated clients | T1557 | AllowEncryptionOracle = 0 | Mitigated (1) | Low | Essential, Strict, Baseline |
| CRED-AUTOLOGON | Critical | No automatic logon with a stored cleartext password | T1552.002 | DefaultPassword absent; AutoAdminLogon = 0 | Absent | Medium | Essential, Strict |
| CRED-LAPS | Medium | Windows LAPS manages a local administrator password | T1550.002, T1078.003 | The policy in force backs the password up to Microsoft Entra ID or Active Directory, as this device is joined (or legacy LAPS manages it) | Not configured | None |  |
| CRED-URA | High | Sensitive privileges held only by expected principals | T1134, T1068, T1003 | Only Windows default holders | Administrators and built-in service SIDs | None |  |
| CRED-DENYNET | High | Local accounts denied network and Remote Desktop logon (domain-joined) | T1550.002, T1021.002, T1021.001 | SeDenyNetworkLogonRight and SeDenyRemoteInteractiveLogonRight include S-1-5-113 or S-1-5-114 | Guest only for the network, no one for Remote Desktop | High |  |
| CRED-ARSO | Low | No automatic sign-in after restarts (ARSO) | T1003.004 | DisableAutomaticRestartSignOn = 1 | Not configured: ARSO on for client editions | Low | Essential, Strict, Baseline |
| CRED-HIVEACL | Critical | SAM, SYSTEM and SECURITY hives not readable by users (HiveNightmare) | T1003.002, T1068 | No read access for Users, Authenticated Users or Everyone on %windir%\System32\config\SAM, SYSTEM and SECURITY | Administrators and SYSTEM only | None |  |
| CRED-RESTRICTDELEG | Medium | Credentials not handed to remote servers (Restricted Admin or Remote Credential Guard required) | T1003.001, T1550.002, T1021.001 | Restrict delegation of credentials to remote servers enabled (RestrictedRemoteAdministration = 1) | Not configured: neither mode is enforced | Medium |  |
| CRED-NETCREDS | Medium | Credential Manager does not store network passwords | T1555.004 | DisableDomainCreds = 1 | Disabled | Medium |  |
| CRED-PKU2U | Low | PKU2U does not accept online identities | T1550, T1021 | AllowOnlineID = 0 | Not configured (allowed) | Medium | Strict |
| CRED-RESTRICTEDADMIN | High | Remote Desktop does not accept logons that need no password (Restricted Admin) | T1550.002, T1021.001 | DisableRestrictedAdmin not set, or not 0 (the policy AllowProtectedCreds = 1, which the Microsoft Security Baseline sets as MSB-10671, is shown as Info) | Not set: such logons are refused | None |  |
| CRED-LSADUMP | Critical | No dump of LSASS set up through crash reporting | T1003.001 | No LocalDumps key for lsass.exe, no full dumps for every program, no local dump in SilentProcessExit for lsass.exe, no lsass dump file | Absent | None |  |

### CRED-LSAPPL - LSA protection (LSASS as a protected process)

**Risk.** Running LSASS as PPL blocks non-protected processes (Mimikatz, procdump, most credential dumpers) from opening LSASS memory and loading unsigned plug-ins.

**What it does.** Runs LSASS as a protected process so other processes cannot read credentials from its memory.

**Side effects (verified).** LSA plug-ins that are not Microsoft-signed (some smart card drivers, password filters, SSO or VPN add-ons) fail to load and log CodeIntegrity events 3033 or 3063, and LSASS can no longer be debugged. A restart is needed.

- https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection

**Impact (Medium).** Third-party LSA plug-ins/drivers that do not meet Microsoft signing requirements fail to load (some smart-card and SSO agents). Restart required. Turning it off (RunAsPPL = 0) has no effect while the UEFI lock (value 1) is in place; that needs Microsoft's LSA protected process opt-out tool.

**Quick toggle:** LSA protection on

**ATT&CK:** T1003.001 LSASS Memory

**Basis:** VERIFIED: Configure added LSA protection (RunAsPPL 1 with UEFI lock, 2 without, which is enforced only on Windows 11 22H2 and later; on by default for new installs of Windows 11 22H2 and later that are joined to a domain or Microsoft Entra ID and can run memory integrity); Policy CSP LocalSecurityAuthority (the policy writes to Policies\Microsoft\Windows\System, which is read first); the event 12 of Wininit that says LSASS started as a protected process
- https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lsa
- https://attack.mitre.org/techniques/T1003/001/

### CRED-WDIGEST - WDigest cleartext credential caching disabled

**Risk.** UseLogonCredential = 1 makes LSASS keep cleartext passwords for WDigest. Attackers set it, then wait for the next logon to harvest cleartext.

**What it does.** Stops WDigest from keeping cleartext passwords in memory.

**Side effects (inferred).** Nothing visible on current Windows, where this is already the default; only apps that still rely on Digest with stored passwords notice.

**Impact (Low).** No expected breakage.

**Quick toggle:** WDigest cleartext caching off

**ATT&CK:** T1003.001 LSASS Memory; T1112 Modify Registry

**Basis:** INFERENCE: WDigest UseLogonCredential (KB2871997 behavior). VERIFIED (1.35.0): 1 keeps clear text; absent = off since 8.1: stated there, same key
- https://support.microsoft.com/help/2871997
- https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a
- https://attack.mitre.org/techniques/T1003/001/
- https://attack.mitre.org/techniques/T1112/

### CRED-LMHASH - LM hashes are not stored

**Risk.** LM hashes are trivially crackable.

**What it does.** Stops Windows from storing the weak LM hash of new passwords.

**Side effects (inferred).** Takes effect at the next password change; nothing current uses LM hashes.

**Impact (Low).** Takes effect at the next password change.

**ATT&CK:** T1003.002 Security Account Manager

**Basis:** INFERENCE: CIS "Do not store LAN Manager hash value". VERIFIED (1.35.0): default on, applies at the next password change, no restart: enabled on clients; NoLMHash=4,1
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-do-not-store-lan-manager-hash-value-on-next-password-change
- https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a
- https://attack.mitre.org/techniques/T1003/002/

### CRED-BLANKPW - Accounts with blank passwords limited to console logon

**Risk.** Without this, a local account with an empty password can be used over the network.

**What it does.** Lets accounts with blank passwords sign in only at the console, never over the network.

**Side effects (inferred).** Network access with a blank-password account is refused. This is the Windows default.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1078.003 Local Accounts

**Basis:** INFERENCE: CIS "Accounts: Limit local account use of blank passwords". VERIFIED (1.35.0): default on, console only: enabled on clients; network and Remote Desktop refused
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/accounts-limit-local-account-use-of-blank-passwords-to-console-logon-only
- https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a
- https://attack.mitre.org/techniques/T1078/003/

### CRED-CACHED - Cached domain logons limited

**Risk.** Each cached domain logon is an offline-crackable verifier (DCC2). Fewer cached entries mean fewer harvestable credentials on stolen or compromised laptops.

**What it does.** Limits how many domain logons are cached for signing in when no domain controller is reachable.

**Side effects (inferred).** Users beyond the cache limit cannot sign in while off the network (for example on a laptop when traveling) until they have signed in once on the network.

**Impact (Medium).** Users beyond the cache limit cannot log on while off-network.

**ATT&CK:** T1003.005 Cached Domain Credentials

**Basis:** INFERENCE: CIS (<=4); ACSC recommends 1. VERIFIED (1.35.0): default 10, REG_SZ, 0 to 50, no restart: same
- https://www.cyber.gov.au/publication/hardening-microsoft-windows-11-workstations
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/interactive-logon-number-of-previous-logons-to-cache-in-case-domain-controller-is-not-available
- https://attack.mitre.org/techniques/T1003/005/

### CRED-CREDSSP - CredSSP encryption oracle remediation: force updated clients

**Risk.** Blocks CredSSP sessions with unpatched peers (CVE-2018-0886), which could otherwise be abused to execute code on the target.

**What it does.** Sets CredSSP encryption oracle remediation to "Force updated clients".

**Side effects (inferred).** Remote Desktop and WinRM connections with CredSSP from clients without the update of 2018, old third-party clients included, are refused by this PC. Connections from this PC to such hosts already fail at the default. A restart is needed.

**Impact (Low).** Clients without the CredSSP update of 2018 can no longer connect to this PC over Remote Desktop or WinRM with CredSSP. Restart required.

**ATT&CK:** T1557 Adversary-in-the-Middle

**Basis:** VERIFIED: KB4093492 (0 Force updated clients, 1 Mitigated, the default since May 2018; the interoperability table; a restart is needed)
- https://support.microsoft.com/help/4093492
- https://attack.mitre.org/techniques/T1557/

### CRED-AUTOLOGON - No automatic logon with a stored cleartext password

**Risk.** AutoAdminLogon with a DefaultPassword value stores the account password in cleartext in HKLM, where every user and every program on the PC can read it, and signed-in users of other PCs remotely when the Remote Registry service runs. AutoAdminLogon without DefaultPassword (Sysinternals Autologon keeps it as an LSA secret) shows no clear text, and the PC still signs in by itself.

**What it does.** Removes automatic logon that uses a password stored in cleartext (Winlogon DefaultPassword).

**Side effects (inferred).** The PC no longer signs in by itself at startup; kiosks or lab machines that relied on it need another auto-logon method.

**Impact (Medium).** The machine will stop logging on automatically. The stored password is never written to the change journal and cannot be restored.

**ATT&CK:** T1552.002 Credentials in Registry

**Basis:** VERIFIED: Turn on automatic logon in Windows (AutoAdminLogon, DefaultPassword in clear text, readable by authenticated users)
- https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/turn-on-automatic-logon
- https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a
- https://attack.mitre.org/techniques/T1552/002/

### CRED-LAPS - Windows LAPS manages a local administrator password

**Risk.** Without LAPS, local admin passwords are often identical across a fleet, so one dumped hash gives pass-the-hash access everywhere.

**What it does.** Checks that the Windows LAPS policy in force backs the local administrator password up to Microsoft Entra ID or Active Directory.

**Side effects (inferred).** Read-only. Once LAPS manages the account its password changes regularly, so retrieve it from Intune, Entra ID or Active Directory.

**Impact (None).** Read-only. Configure through Intune or Group Policy.

**ATT&CK:** T1550.002 Pass the Hash; T1078.003 Local Accounts

**Basis:** VERIFIED: Windows LAPS policy settings (the four policy roots, the first that holds a value in force; BackupDirectory 0 or absent is Disabled) and the Windows LAPS overview (backup by join state)
- https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview
- https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-management-policy-settings
- https://attack.mitre.org/techniques/T1550/002/
- https://attack.mitre.org/techniques/T1078/003/

### CRED-URA - Sensitive privileges held only by expected principals

**Risk.** Extra holders of SeDebug, SeImpersonate, SeLoadDriver, SeBackup/Restore, SeTakeOwnership, SeTcb or SeCreateToken can escalate to SYSTEM or read any file. Unexpected grants are a persistence trick.

**What it does.** Checks that powerful privileges (debug, backup, restore, take ownership, load drivers) are held only by expected groups.

**Side effects (inferred).** Read-only. Removing a privilege that a backup agent or service account needs breaks that software.

**Impact (None).** Read-only. Review with secpol.msc > User Rights Assignment.

**ATT&CK:** T1134 Access Token Manipulation; T1068 Exploitation for Privilege Escalation; T1003 OS Credential Dumping

**Basis:** INFERENCE: secedit export [Privilege Rights]; expected holders are Windows defaults
- https://attack.mitre.org/techniques/T1134/
- https://attack.mitre.org/techniques/T1068/
- https://attack.mitre.org/techniques/T1003/

### CRED-DENYNET - Local accounts denied network and Remote Desktop logon (domain-joined)

**Risk.** Denying network logon to the "Local account" SID (S-1-5-113) stops local-admin pass-the-hash lateral movement across a domain.

**What it does.** On domain-joined PCs, checks that local accounts are denied network and Remote Desktop logon.

**Side effects (verified).** Read-only. When applied through Group Policy, remote administration with local accounts (SMB, WMI, Remote Desktop) stops working; use domain accounts instead.

- https://support.microsoft.com/en-us/kb/4488256

**Impact (High).** Read-only. Breaks remote management with local accounts; configure through Group Policy.

**ATT&CK:** T1550.002 Pass the Hash; T1021.002 SMB/Windows Admin Shares; T1021.001 Remote Desktop Protocol

**Basis:** INFERENCE: CIS/MS baseline for member workstations. VERIFIED (1.35.0): S-1-5-113 stops use of local accounts: both rights are named; S-1-5-114 is for servers in a cluster
- https://support.microsoft.com/kb/4488256
- https://attack.mitre.org/techniques/T1550/002/
- https://attack.mitre.org/techniques/T1021/002/
- https://attack.mitre.org/techniques/T1021/001/

### CRED-ARSO - No automatic sign-in after restarts (ARSO)

**Risk.** Automatic Restart Sign-On saves the last user's credentials as an LSA secret so Windows can sign them in and lock the session after an update restart, and on a PC in no domain after any restart or shutdown the user starts. Disabling it keeps those credentials off the device.

**What it does.** Turns off automatic sign-in after restarts (ARSO).

**Side effects (inferred).** After a restart Windows waits at the sign-in screen: lock-screen apps do not restart, and per-user update steps finish only after the user signs in.

- https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/winlogon-automatic-restart-sign-on--arso-
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowslogon

**Impact (Low).** After a restart the user signs in manually; lock-screen apps start only after sign-in.

**ATT&CK:** T1003.004 LSA Secrets

**Basis:** VERIFIED: Winlogon ARSO documentation (1 disables; credentials stored as an LSA secret); DISA STIG requires 1
- https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/winlogon-automatic-restart-sign-on-arso
- https://attack.mitre.org/techniques/T1003/004/

### CRED-HIVEACL - SAM, SYSTEM and SECURITY hives not readable by users (HiveNightmare)

**Risk.** CVE-2021-36934 left the registry hive files readable by BUILTIN\Users, so any user could copy SAM/SYSTEM/SECURITY from a shadow copy and extract local password hashes and LSA secrets. The update corrects the rights of the files; shadow copies made before it keep the old ones, and an old backup can bring them back. CISA lists it as known exploited.

**What it does.** Checks that standard users cannot read the SAM, SYSTEM and SECURITY hives or their shadow copies.

**Side effects (inferred).** Read-only. The fix also deletes existing shadow copies, which removes restore points.

**Impact (None).** Read-only. Fix: icacls %windir%\system32\config\*.* /inheritance:e, then delete shadow copies made before the fix (KB5005357) and create a new restore point.

**ATT&CK:** T1003.002 Security Account Manager; T1068 Exploitation for Privilege Escalation

**Basis:** VERIFIED: MSRC CVE-2021-36934 workaround and FAQ; KB5005357; CISA KEV (added 2022-02-10)
- https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-36934
- https://support.microsoft.com/help/5005357
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- https://attack.mitre.org/techniques/T1003/002/
- https://attack.mitre.org/techniques/T1068/

### CRED-RESTRICTDELEG - Credentials not handed to remote servers (Restricted Admin or Remote Credential Guard required)

**Risk.** A plain Remote Desktop connection hands the reusable password and tickets to the server, so a compromised server collects the credentials of every administrator who connects. The policy makes connections use Restricted Admin or Remote Credential Guard, which keep them on this PC.

**What it does.** Reports whether credentials are kept from remote servers (Restrict delegation of credentials to remote servers).

**Side effects (verified).** Read-only. With the policy on, connections to servers that support neither Restricted Admin nor Remote Credential Guard fail. Palisade does not write it because only you know which servers this PC connects to and which mode they support.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-credssp

**Impact (Medium).** Connections to servers that support neither mode fail, and with Restricted Admin the session reaches network resources as the server, not as the user.

**ATT&CK:** T1003.001 LSASS Memory; T1550.002 Pass the Hash; T1021.001 Remote Desktop Protocol

**Basis:** VERIFIED: Policy CSP ADMX_CredSsp RestrictedRemoteAdministration (CredentialsDelegation key; not configured: not enforced) and CredSsp.admx (RestrictedRemoteAdministrationType: 1 Restricted Admin, 2 Remote Credential Guard, 3 either)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-credssp
- https://learn.microsoft.com/en-us/windows/security/identity-protection/remote-credential-guard
- https://attack.mitre.org/techniques/T1003/001/
- https://attack.mitre.org/techniques/T1550/002/
- https://attack.mitre.org/techniques/T1021/001/

### CRED-NETCREDS - Credential Manager does not store network passwords

**Risk.** Passwords saved in Credential Manager for shares and Microsoft accounts can be read back by malware running as the user.

**What it does.** Stops Credential Manager from saving passwords for network resources and other sign-ins that the domain account does not cover.

**Side effects (verified).** Users type the password each time they connect to a Microsoft account service or a network resource their domain account cannot reach. The setting takes effect after a restart.

- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-do-not-allow-storage-of-passwords-and-credentials-for-network-authentication

**Impact (Medium).** Scheduled tasks that run with a stored password and some backup tools can stop working (reported by CIS). Restart required.

**ATT&CK:** T1555.004 Windows Credential Manager

**Basis:** VERIFIED: Network access: Do not allow storage of passwords and credentials for network authentication (effective default Disabled)
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-do-not-allow-storage-of-passwords-and-credentials-for-network-authentication
- https://attack.mitre.org/techniques/T1555/004/

### CRED-PKU2U - PKU2U does not accept online identities

**Risk.** PKU2U lets another PC authenticate to this one with an online identity instead of an account this PC or its domain knows. Turning it off removes that path where nothing uses it.

**What it does.** Stops this PC from accepting PKU2U authentication with online identities.

**Side effects (verified).** Connections to PCs joined to Microsoft Entra ID that use online identities stop working, Remote Desktop from a hybrid-joined server included, and so does failover clustering. PCs only in a domain notice nothing; PCs in a workgroup that share files under a Microsoft account may have to sign in with a local account.

- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-allow-pku2u-authentication-requests-to-this-computer-to-use-online-identities

**Impact (Medium).** Microsoft recommends leaving it on where Microsoft Entra ID is used: connections to Entra-joined PCs (Remote Desktop included) and failover clustering stop working. PCs only in a domain notice nothing; PCs in a workgroup that share files under a Microsoft account may have to sign in with a local account.

**ATT&CK:** T1550 Use Alternate Authentication Material; T1021 Remote Services

**Basis:** VERIFIED: security policy reference "Network security: Allow PKU2U authentication requests to this computer to use online identities" (on by default on clients from Windows 10 1607); INFERENCE: DISA Windows 10 STIG V-63767 and CIS 2.3.11.3
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-allow-pku2u-authentication-requests-to-this-computer-to-use-online-identities
- https://public.cyber.mil/stigs/downloads/
- https://attack.mitre.org/techniques/T1550/
- https://attack.mitre.org/techniques/T1021/

### CRED-RESTRICTEDADMIN - Remote Desktop does not accept logons that need no password (Restricted Admin)

**Risk.** DisableRestrictedAdmin = 0, or the policy "Remote host allows delegation of non-exportable credentials", makes this PC accept Restricted Admin and Remote Credential Guard connections, which sign in without sending a reusable password. Attackers set the value so that a stolen NTLM hash is enough to open a Remote Desktop session (pass the hash).

**What it does.** Checks that this PC does not accept Restricted Admin and Remote Credential Guard logons unless they are wanted.

**Side effects (verified).** Read-only. Removing the value stops Remote Credential Guard and Restricted Admin connections to this PC; normal Remote Desktop sign-in with a password keeps working.

- https://learn.microsoft.com/en-us/windows/security/identity-protection/remote-credential-guard

**Impact (None).** Read-only. Remove the value unless you connect to this PC with Remote Credential Guard or Restricted Admin on purpose.

**ATT&CK:** T1550.002 Pass the Hash; T1021.001 Remote Desktop Protocol

**Basis:** VERIFIED: Remote Credential Guard (DisableRestrictedAdmin = 0 on the host accepts such connections); Policy CSP CredentialsDelegation (AllowProtectedCreds); security advisory 2871997 (off by default since 2014); MITRE ATT&CK T1550.002 (Aquatic Panda turned it on through the registry)
- https://learn.microsoft.com/en-us/windows/security/identity-protection/remote-credential-guard
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-credentialsdelegation
- https://learn.microsoft.com/en-us/security-updates/securityadvisories/2016/2871997
- https://attack.mitre.org/techniques/T1550/002/
- https://attack.mitre.org/techniques/T1021/001/

### CRED-LSADUMP - No dump of LSASS set up through crash reporting

**Risk.** Windows Error Reporting and the silent process exit monitor can be told to write a memory dump of lsass.exe to a folder. The dump holds the credentials LSASS keeps in memory, and Windows itself writes it, which slips past tools that watch for programs reading LSASS.

**What it does.** Looks for crash reporting and silent process exit settings that write a memory dump of lsass.exe.

**Side effects (inferred).** Read-only. Deleting these keys stops the dumps; dump files already written stay where they are until deleted.

**Impact (None).** Read-only. Delete the keys and values listed under Detail, delete the dump files, and find out who set them. Full dumps for every program are common on developer PCs.

**ATT&CK:** T1003.001 LSASS Memory

**Basis:** VERIFIED: Collecting User-Mode Dumps (LocalDumps per program, DumpType 2 = full dump, dumps of system services under the system profile); Deep Instinct LSASS Shtinkering (needs LocalDumps DumpType 2); MITRE ATT&CK T1003.001; INFERENCE: SilentProcessExit ReportingMode 2 (local dump) with GlobalFlag 0x200
- https://learn.microsoft.com/en-us/windows/win32/wer/collecting-user-mode-dumps
- https://github.com/deepinstinct/Lsass-Shtinkering
- https://attack.mitre.org/techniques/T1003/001/

## Local Accounts & Password Policy

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| ACCT-ADMIN500 | High | Built-in Administrator account disabled | T1078.003, T1110 | Disabled | Disabled | Medium | Essential, Strict |
| ACCT-GUEST | High | Guest account disabled | T1078.001 | Disabled | Disabled | Low | Essential, Strict |
| ACCT-PWREQ | High | Enabled local accounts require a password | T1078.003 | Password required on every enabled local account | Required, as net user creates accounts; some accounts are made without it | Low | Essential, Strict |
| ACCT-ADMINS | Medium | Local Administrators group membership (review) | T1098, T1136.001 | Built-in Administrator plus named admins only | Administrator and the first user | None |  |
| ACCT-PRIVGROUPS | Medium | Members of the other powerful local groups (review) | T1098.007, T1078.003 | No members in Backup Operators and Hyper-V Administrators; known members in the groups for remote access | All empty | None |  |
| ACCT-MINLEN | Medium | Minimum password length 14 | T1110 | MinimumPasswordLength >= 14 | 0 | Low | Essential, Strict, Baseline |
| ACCT-COMPLEX | Low | Password complexity required | T1110 | PasswordComplexity = 1 | 0 on standalone machines | Low | Essential, Strict, Baseline |
| ACCT-LOCKOUT | Medium | Account lockout after 10 or fewer failed attempts | T1110.001, T1110.003 | LockoutBadCount 1-10; LockoutDuration >= 15; ResetLockoutCount >= 15 | 10 attempts / 10 minutes on a PC set up with the updates of October 2022 or later; before that no lockout (0) | Low | Essential, Strict, Baseline |
| ACCT-INACTIVITY | Low | Screen locks after 15 minutes of inactivity | T1078 | InactivityTimeoutSecs 1-900 | Not configured | Low | Essential, Strict, Baseline |
| ACCT-LASTUSER | Low | Last signed-in user name hidden | T1087.001 | DontDisplayLastUserName = 1 | Shown (0) | Low | Strict |
| ACCT-SECQUESTIONS | Low | Local accounts cannot use security questions | T1078.003 | NoLocalPasswordResetQuestions = 1 | Security questions allowed | Low | Strict |
| ACCT-NETSELECTUI | Low | Network selection hidden on the sign-in screen | T1557, T1200 | DontDisplayNetworkSelectionUI = 1 | Network icon shown | Low | Strict |
| ACCT-CAD | Low | Ctrl+Alt+Del required before signing in | T1056.002 | DisableCAD = 0 (policy) | Not set by policy: not required (Winlogon\DisableCAD = 1) | Low | Strict |

### ACCT-ADMIN500 - Built-in Administrator account disabled

**Risk.** The RID-500 account is a well-known target, exempt from Admin Approval Mode by default, and historically exempt from lockout.

**What it does.** Disables the built-in Administrator account.

**Side effects (inferred).** Anything that signs in as the built-in Administrator (old scripts, scheduled tasks, local recovery habits) stops working. Make sure another administrator account exists first. Windows turns it on in Safe Mode when no other local administrator is enabled, so give it a strong password all the same.

**Impact (Medium).** Make sure another administrator account exists before disabling.

**ATT&CK:** T1078.003 Local Accounts; T1110 Brute Force

**Basis:** INFERENCE: well-known RID 500. VERIFIED (1.35.0): Disabled by default: Setup disables it and creates another administrator
- https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts
- https://attack.mitre.org/techniques/T1078/003/
- https://attack.mitre.org/techniques/T1110/

### ACCT-GUEST - Guest account disabled

**Risk.** An enabled Guest account allows unauthenticated-equivalent access.

**What it does.** Disables the Guest account.

**Side effects (inferred).** Nothing visible; this is the Windows default. Shares of a PC whose sharing model is "Guest only" (ForceGuest = 1) stop working, see NET-FORCEGUEST.

**Impact (Low).** Only a PC whose sharing model is "Guest only" (NET-FORCEGUEST) needs the account: its shares stop working.

**Quick toggle:** Guest account off

**ATT&CK:** T1078.001 Default Accounts

**Basis:** INFERENCE: well-known RID 501. VERIFIED (1.35.0): Disabled by default: Same, with a blank password
- https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts
- https://attack.mitre.org/techniques/T1078/001/

### ACCT-PWREQ - Enabled local accounts require a password

**Risk.** An account flagged "password not required" may be given an empty password whatever the password policy says, and an account with an empty password can be signed in to by anyone at the PC.

**What it does.** Sets the "password required" flag of each enabled local account, as net user <name> /passwordreq:yes does. The password itself does not change.

**Side effects (inferred).** Nothing visible for an account that has a password. An account without one keeps its empty password until it is changed, and then needs one that meets the password policy. Restore clears the flag again.

- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/cc771865(v=ws.11)

**Impact (Low).** Sets the flag only: each account keeps the password it has, an empty one included, until it is changed. Give an account without a password one first. Together with a minimum password length (ACCT-MINLEN), an empty password can then no longer be set.

**ATT&CK:** T1078.003 Local Accounts

**Basis:** VERIFIED: net user reference (/passwordreq: whether an account must have a password; the default is yes); INFERENCE: Win32_UserAccount PasswordRequired is that flag; clearing it does not change the current password, as Microsoft describes for the flag in Active Directory, where it overrides the password policy when a password is set
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/cc771865(v=ws.11)
- https://attack.mitre.org/techniques/T1078/003/

### ACCT-ADMINS - Local Administrators group membership (review)

**Risk.** Every extra member of Administrators is another credential that yields full control. Unknown or orphaned SIDs are a persistence red flag.

**What it does.** Lists the members of the local Administrators group.

**Side effects (inferred).** Read-only. Removing a member takes administrator rights away from that person or tool.

**Impact (None).** Read-only.

**ATT&CK:** T1098 Account Manipulation; T1136.001 Local Account

**Basis:** INFERENCE: ADSI WinNT group enumeration of S-1-5-32-544. VERIFIED (1.35.0): Administrator and the first user: Setup creates another account that is a member of Administrators; the built-in one cannot be removed
- https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts
- https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a
- https://attack.mitre.org/techniques/T1098/
- https://attack.mitre.org/techniques/T1136/001/

### ACCT-PRIVGROUPS - Members of the other powerful local groups (review)

**Risk.** Backup Operators can read and replace every file, and Hyper-V Administrators the disks of every virtual machine, without being administrators. Few people look there, so it is a good place to hide an account.

**What it does.** Lists the members of the local groups that come close to administrator rights or open remote access.

**Side effects (verified).** Read-only. Taking an account out of a group ends what the group allowed: backups that run with it, managing virtual machines, or signing in from elsewhere.

- https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups

**Impact (None).** Read-only. Take an account out with lusrmgr.msc or net localgroup.

**ATT&CK:** T1098.007 Additional Local or Domain Groups; T1078.003 Local Accounts

**Basis:** VERIFIED: Active Directory security groups (Microsoft Learn): the rights and SIDs of these groups; INFERENCE: ADSI WinNT group enumeration
- https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups
- https://attack.mitre.org/techniques/T1098/007/
- https://attack.mitre.org/techniques/T1078/003/

### ACCT-MINLEN - Minimum password length 14

**Risk.** Short passwords fall to online guessing and offline cracking.

**What it does.** Sets the local minimum password length to 14 characters.

**Side effects (inferred).** Applies to local accounts at their next password change, when shorter passwords are refused. Microsoft and domain accounts follow their own policies.

**Impact (Low).** Applies at the next password change. Domain accounts use the domain policy instead.

**ATT&CK:** T1110 Brute Force

**Basis:** INFERENCE: CIS password policy. VERIFIED (1.35.0): Client default 0; applies at the next change: Same
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/minimum-password-length
- https://attack.mitre.org/techniques/T1110/

### ACCT-COMPLEX - Password complexity required

**Risk.** Complexity rules block the most common dictionary passwords.

**What it does.** Requires local passwords to mix character types and not contain the user name.

**Side effects (inferred).** Applies at the next password change, when simple passwords are refused.

**Impact (Low).** Applies at the next password change.

**ATT&CK:** T1110 Brute Force

**Basis:** INFERENCE: CIS password policy. VERIFIED (1.35.0): Off on stand-alone PCs; applies at the next change: Three character categories; no account name or parts of the full name
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/password-must-meet-complexity-requirements
- https://attack.mitre.org/techniques/T1110/

### ACCT-LOCKOUT - Account lockout after 10 or fewer failed attempts

**Risk.** Without lockout, RDP/SMB password guessing against local accounts is unlimited.

**What it does.** Locks a local account after 10 or fewer failed sign-ins.

**Side effects (inferred).** Someone, or an app with a stale saved password, can lock an account by failing repeatedly; the user then waits out the lockout duration.

**Impact (Low).** Locked-out users wait out the duration.

**ATT&CK:** T1110.001 Password Guessing; T1110.003 Password Spraying

**Basis:** VERIFIED: Account lockout policy (Windows 11: 10 failed sign-ins by default, locked out for 10 minutes, counter reset after 10 minutes)
- https://learn.microsoft.com/en-us/windows/security/identity-protection/account-lockout-policy
- https://attack.mitre.org/techniques/T1110/001/
- https://attack.mitre.org/techniques/T1110/003/

### ACCT-INACTIVITY - Screen locks after 15 minutes of inactivity

**Risk.** An unlocked, unattended session gives anyone at the keyboard the user's full access.

**What it does.** Locks the session after 15 minutes without keyboard or mouse input.

**Side effects (inferred).** Presentations, dashboards and long reads lock when nobody touches the PC, and users sign in again more often.

**Impact (Low).** The session locks after idle time.

**ATT&CK:** T1078 Valid Accounts

**Basis:** INFERENCE: CIS "Interactive logon: Machine inactivity limit". VERIFIED (1.35.0): InactivityTimeoutSecs; not configured: Default 0, not enforced; range 0 to 599940 seconds
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions
- https://attack.mitre.org/techniques/T1078/

### ACCT-LASTUSER - Last signed-in user name hidden

**Risk.** Showing the last user name hands half of a credential to anyone at the logon screen.

**What it does.** Hides the last signed-in user name on the sign-in screen.

**Side effects (inferred).** Users type their user name each time, and on shared PCs nobody can see who used it last.

**Impact (Low).** Users must type their user name.

**ATT&CK:** T1087.001 Local Account

**Basis:** INFERENCE: CIS "Interactive logon: Don't display last signed-in". VERIFIED (1.35.0): 1 hides the last user; default 0: Same
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions
- https://attack.mitre.org/techniques/T1087/001/

### ACCT-SECQUESTIONS - Local accounts cannot use security questions

**Risk.** Security question answers are often guessable or found online, and they reset a local account password at the sign-in screen without the old password.

**What it does.** Stops local accounts from setting up or using security questions to reset a forgotten password.

**Side effects (verified).** A user who forgets a local account password needs another administrator or a password reset disk; Microsoft accounts and domain accounts are not affected.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-credui

**Impact (Low).** A Microsoft Q&A report links this policy to an error in Windows setup (OOBE) on sysprepped images; set it back to Default before running sysprep.

**ATT&CK:** T1078.003 Local Accounts

**Basis:** VERIFIED: Policy CSP ADMX_CredUI NoLocalPasswordResetQuestions (Windows 10 1903 and later)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-credui
- https://attack.mitre.org/techniques/T1078/003/

### ACCT-NETSELECTUI - Network selection hidden on the sign-in screen

**Risk.** At the lock screen anyone can connect the PC to a different Wi-Fi network, for example one the attacker controls, without signing in.

**What it does.** Hides the network selection button on the sign-in screen.

**Side effects (verified).** The PC cannot be moved to another network until someone signs in, so a first sign-in that needs a new Wi-Fi network has to use a cable or a network the PC already knows.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowslogon

**Impact (Low).** Users connect to Wi-Fi after signing in.

**ATT&CK:** T1557 Adversary-in-the-Middle; T1200 Hardware Additions

**Basis:** VERIFIED: Policy CSP WindowsLogon DontDisplayNetworkSelectionUI
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowslogon
- https://attack.mitre.org/techniques/T1557/
- https://attack.mitre.org/techniques/T1200/

### ACCT-CAD - Ctrl+Alt+Del required before signing in

**Risk.** Ctrl+Alt+Del is a secure attention sequence: only Windows receives it. A program that draws a fake sign-in screen to collect passwords cannot answer it, so users who always press it first reach the real one.

**What it does.** Requires Ctrl+Alt+Del on the sign-in screen before the password is entered.

**Side effects (inferred).** Everyone presses Ctrl+Alt+Del before signing in or unlocking. Remote Desktop clients send it with Ctrl+Alt+End; on a tablet the Windows key plus Power does it.

- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/interactive-logon-do-not-require-ctrl-alt-del

**Impact (Low).** Everyone presses Ctrl+Alt+Del before signing in; on a tablet without a keyboard, Windows key + Power does the same.

**ATT&CK:** T1056.002 GUI Input Capture

**Basis:** VERIFIED: security policy reference "Interactive logon: Do not require CTRL+ALT+DEL" (1 not required, 0 required); INFERENCE: with no policy value Windows reads Winlogon\DisableCAD (1 on the Windows 10 22H2 test PC, outside a domain); DISA Windows 10 STIG and CIS 2.3.7.1
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/interactive-logon-do-not-require-ctrl-alt-del
- https://www.cisecurity.org/benchmark/microsoft_windows_desktop
- https://attack.mitre.org/techniques/T1056/002/

## Privilege & UAC

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| PRIV-UAC | Critical | User Account Control enabled | T1548.002 | EnableLUA = 1 | On (1) | Low | Essential, Strict, Baseline |
| PRIV-UACADMIN | Medium | UAC prompts administrators on the secure desktop | T1548.002 | ConsentPromptBehaviorAdmin = 2 (consent on secure desktop) or 1 (credentials) | 5 (consent for non-Windows binaries) | Low | Essential, Strict, Baseline |
| PRIV-UACUSER | Medium | UAC automatically denies elevation for standard users | T1548.002, T1056.002 | ConsentPromptBehaviorUser = 0 | 3 (prompt for credentials) | Medium | Strict, Baseline |
| PRIV-UACSECURE | Medium | UAC uses the secure desktop | T1548.002 | PromptOnSecureDesktop = 1 | On (1) | Low | Essential, Strict |
| PRIV-UACBUILTIN | Medium | Admin Approval Mode for the built-in Administrator | T1548.002 | FilterAdministratorToken = 1 | 0 | Low | Essential, Strict, Baseline |
| PRIV-LATFP | High | Remote UAC token filtering applies to local accounts | T1550.002, T1021.002 | LocalAccountTokenFilterPolicy absent or 0 | Absent (filtered) | Medium | Essential, Strict, Baseline |
| PRIV-ADMINPROT | Medium | Administrator protection (Windows 11) | T1548.002 | TypeOfAdminApprovalMode = 2 | Legacy Admin Approval Mode | Medium | Strict, Baseline |
| PRIV-ADMINPROTREMOTE | Medium | Administrator protection covers remote sign-ins | T1548.002, T1021 | EnableFullTokenForRemoteAuth = 0 | 0 | Medium | Strict |
| PRIV-PROFILEPATH | Low | User profiles stay in standard folders | T1574, T1547.001 | AllowNonStandardUserProfilePaths absent or 0 | Absent (standard paths only) | Low | Essential, Strict |
| PRIV-AIE | Critical | AlwaysInstallElevated disabled | T1548 | AlwaysInstallElevated absent or 0 (HKLM and HKCU) | Absent | Low | Essential, Strict, Baseline |
| PRIV-MSIUSER | Low | Users cannot change Windows Installer options | T1548 | EnableUserControl = 0 | 0 | Low | Essential, Strict, Baseline |
| PRIV-UNQUOTED | High | No exploitable unquoted service paths | T1574.009 | All service image paths with spaces are quoted | Windows services are quoted; third-party installers sometimes are not | None |  |
| PRIV-SVCACL | Critical | Service executables not writable by standard users | T1574.010 | No service binary, and no DLL the service host runs for a service, grants write to Users/Authenticated Users/Everyone | Windows binaries are TrustedInstaller-owned | None |  |
| PRIV-SVCPERM | Critical | Standard users cannot change services | T1574.011, T1543.003 | No service, and no service key, gives write rights to Users/Authenticated Users/Everyone | Standard users can only look at services | None |  |
| PRIV-PATHACL | High | System PATH directories not writable by standard users | T1574.007, T1574.001 | No machine PATH entry is writable by Users/Authenticated Users/Everyone, or missing where they can create it | Default PATH entries are protected | None |  |
| PRIV-TASKACL | High | Privileged scheduled tasks do not run user-writable files | T1053.005, T1574.010 | Privileged tasks execute files only from protected locations | Windows tasks run protected binaries | None |  |
| PRIV-DEVMODE | Low | Developer mode off | T1553 | AllowDevelopmentWithoutDevLicense = 0 | Off | Low | Strict |
| PRIV-SUDO | Medium | Sudo for Windows disabled or limited to a new window | T1548.002 | Policy Enabled = 0 (disabled) or 1 (force new window) | Not configured: users can turn sudo on in Settings, including inline mode | Low | Essential, Strict, Baseline |
| PRIV-UIADESKTOP | Medium | UIAccess programs cannot switch off the secure desktop for elevation | T1548.002 | EnableUIADesktopToggle = 0 | Disabled (0) | Low | Essential, Strict |
| PRIV-MSIREPAIR | High | Repairing an installed program asks for administrator rights | T1548.002, T1068 | DisableLUAInRepair absent or 0 | Not set: Windows asks, since September 2025 only for a package with an elevated custom action | Medium | Essential, Strict |
| PRIV-SECLOGON | Low | Secondary Logon service disabled | T1134.002 | seclogon Disabled | Manual | Medium |  |

### PRIV-UAC - User Account Control enabled

**Risk.** With UAC off, every admin process runs with a full token and any code an admin launches gets full system control silently.

**What it does.** Keeps User Account Control on, so administrators work with a standard token and confirm elevation.

**Side effects (inferred).** If UAC was off, turning it on needs a restart, and older apps that assumed admin rights may need "Run as administrator".

**Impact (Low).** Restart required.

**Quick toggle:** UAC on

**ATT&CK:** T1548.002 Bypass User Account Control

**Basis:** VERIFIED: MS-GPSB EnableLUA
- https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/958053ae-5397-4f96-977f-b7700ee461ec
- https://attack.mitre.org/techniques/T1548/002/

### PRIV-UACADMIN - UAC prompts administrators on the secure desktop

**Risk.** The default (5) auto-elevates Windows binaries, which is what most UAC bypasses exploit. Prompting for consent or credentials on every elevation closes that class.

**What it does.** Makes elevation prompts for administrators ask for consent on the secure desktop.

**Side effects (inferred).** Administrators see an elevation prompt for the tools of Windows itself too, which elevate without one by default. As before, remote-control tools without elevation cannot see or answer it.

**Impact (Low).** More elevation prompts for admins: the programs of Windows itself ask too. Not used while Administrator protection (PRIV-ADMINPROT) is on.

**ATT&CK:** T1548.002 Bypass User Account Control

**Basis:** VERIFIED: UAC elevation prompt behavior policy
- https://learn.microsoft.com/en-us/windows/device-security/security-policy-settings/user-account-control-behavior-of-the-elevation-prompt-for-administrators-in-admin-approval-mode
- https://attack.mitre.org/techniques/T1548/002/

### PRIV-UACUSER - UAC automatically denies elevation for standard users

**Risk.** Credential prompts in a standard user session can be spoofed to phish admin credentials. Denying elevation forces admins to use a separate session.

**What it does.** Automatically denies elevation requests from standard users.

**Side effects (verified).** Standard users get an access denied message instead of a credential prompt, so "over the shoulder" elevation by the help desk no longer works; admins sign in with their own account.

- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration

**Impact (Medium).** Standard users can no longer elevate over the shoulder.

**ATT&CK:** T1548.002 Bypass User Account Control; T1056.002 GUI Input Capture

**Basis:** INFERENCE: Microsoft security baseline value. VERIFIED (1.35.0): 0 denies, 3 is the default: Same
- https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/341747f5-6b5d-4d30-85fc-fa1cc04038d4
- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration
- https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a
- https://attack.mitre.org/techniques/T1548/002/
- https://attack.mitre.org/techniques/T1056/002/

### PRIV-UACSECURE - UAC uses the secure desktop

**Risk.** The secure desktop prevents other processes from driving or spoofing the elevation prompt.

**What it does.** Shows elevation prompts on the secure desktop.

**Side effects (inferred).** The screen dims for each prompt, and screen-sharing or remote-control tools cannot see or click it.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1548.002 Bypass User Account Control

**Basis:** INFERENCE: CIS UAC settings. VERIFIED (1.35.0): 1 is the default, all prompts on the secure desktop: Same
- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration
- https://attack.mitre.org/techniques/T1548/002/

### PRIV-UACBUILTIN - Admin Approval Mode for the built-in Administrator

**Risk.** Without it, the RID-500 account runs everything fully elevated with no prompt.

**What it does.** Puts the built-in Administrator account in Admin Approval Mode.

**Side effects (verified).** The built-in Administrator gets UAC prompts like other admins instead of running everything elevated; scripts that assumed full rights may need "Run as administrator".

- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration

**Impact (Low).** The built-in Administrator gets UAC prompts.

**ATT&CK:** T1548.002 Bypass User Account Control

**Basis:** INFERENCE: STIG V-253468 registry value. VERIFIED (1.35.0): 1 turns Admin Approval Mode on for the built-in Administrator; default 0: Same
- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration
- https://attack.mitre.org/techniques/T1548/002/

### PRIV-LATFP - Remote UAC token filtering applies to local accounts

**Risk.** LocalAccountTokenFilterPolicy = 1 gives local admin accounts a full token over the network, so pass-the-hash with any local admin works against admin shares, WMI and services. Attackers set it to enable lateral movement.

**What it does.** Applies UAC token filtering to local accounts that sign in over the network.

**Side effects (inferred).** Remote administration with a local account (admin shares, WMI, PowerShell remoting, PsExec) no longer gets admin rights; accounts of the domain of this PC are unaffected.

**Impact (Medium).** Remote admin with local accounts (not accounts of the domain of this PC) loses elevation. The built-in Administrator is filtered only with PRIV-UACBUILTIN as well. Setting up WinRM can set the value to 1 again.

**Quick toggle:** Remote UAC filtering for local accounts

**ATT&CK:** T1550.002 Pass the Hash; T1021.002 SMB/Windows Admin Shares

**Basis:** INFERENCE: MS Security Guide "Apply UAC restrictions to local accounts on network logons". VERIFIED (1.35.0): Absent or 0 = filtered: Same
- https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/user-account-control-and-remote-restriction
- https://attack.mitre.org/techniques/T1550/002/
- https://attack.mitre.org/techniques/T1021/002/

### PRIV-ADMINPROT - Administrator protection (Windows 11)

**Risk.** Administrator protection replaces split-token UAC with a separate isolated admin account and Windows Hello authorization for every elevation, which eliminates token-sharing UAC bypasses. It reached general availability in 2026 and is part of the 24H2-26H2 baselines.

**What it does.** Turns on Administrator protection: each elevation uses a separate, temporary admin token after Windows Hello or credential confirmation.

**Side effects (inferred).** Every elevation asks for Windows Hello or credentials (for a click only with ConsentPromptBehaviorEnhancedAdmin = 2), and nothing elevates by itself any more. A program run as administrator runs as a separate, hidden account with its own profile (on the Windows 11 test PC, ADMIN_ and the user's name), so it does not see the user's settings, sign-ins, drive mappings or profile folders, and what it saves goes to that profile. Some installers behave differently, and a restart is needed.

- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/administrator-protection
- https://blogs.windows.com/windowsdeveloper/2025/05/19/enhance-your-application-security-with-administrator-protection/

**Impact (Medium).** Every elevation needs Windows Hello or credential authorization, and a program run as administrator runs as a separate account with its own profile, without the user's settings and sign-ins. Microsoft does not recommend it for devices managed with Windows LAPS, Cloud PCs, Azure Virtual Desktop session hosts or devices that depend on Hyper-V; test app compatibility first. On a PC people reach over Remote Desktop, install the updates of October 28, 2026 first (KB5127936, on 26H1 KB5127653): before them, users who are no administrators were refused (0xC000000D). It takes the place of ConsentPromptBehaviorAdmin (PRIV-UACADMIN). Restart required.

**ATT&CK:** T1548.002 Bypass User Account Control

**Basis:** VERIFIED: Policy CSP LocalPoliciesSecurityOptions UserAccountControl_TypeOfAdminApprovalMode (1 default legacy, 2 Administrator protection); Windows 11 26H2 security baseline; Administrator protection (Microsoft Learn): available with KB5120998 (26100.9278 and 26200.9278, August 27, 2026), off by default, and on 26H1 with KB5124006 (28000.3086, September 22, 2026), whose page also names the Remote Desktop problem and KB5127653 that ends it, on Home, Pro, Enterprise and Education; INFERENCE: registry value name from the 24H2 baseline GPO as quoted on the baseline post
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-26h2-security-baseline/4560382
- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/administrator-protection
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions
- https://techcommunity.microsoft.com/blog/windows-itpro-blog/administrator-protection-on-windows-11/4303482
- https://attack.mitre.org/techniques/T1548/002/

### PRIV-ADMINPROTREMOTE - Administrator protection covers remote sign-ins

**Risk.** With this value at 1, an administrator who signs in over the network keeps full rights, so a stolen password goes around Administrator protection.

**What it does.** Lets remote sign-ins of an administrator go without administrator rights while Administrator protection is on.

**Side effects (verified).** Tools that manage this PC over the network with a local administrator account are refused. Accounts that must keep the rights can be named in the policy for them.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions

**Impact (Medium).** Remote administration with a local administrator account stops working. Accounts that need it can be named in RemoteAdminAllowList instead.

**ATT&CK:** T1548.002 Bypass User Account Control; T1021 Remote Services

**Basis:** VERIFIED: Policy CSP LocalPoliciesSecurityOptions; the name and the data in the security editor of Windows 11 26H2 (SecEdit, Reg Values)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions
- https://attack.mitre.org/techniques/T1548/002/
- https://attack.mitre.org/techniques/T1021/

### PRIV-PROFILEPATH - User profiles stay in standard folders

**Risk.** Windows runs programs and loads registry hives from a user profile. When unusual path formats are allowed, a profile can lead to a place somebody else controls.

**What it does.** Accepts only standard folder paths for user profiles.

**Side effects (verified).** Nothing visible on an ordinary PC. A program that stores profiles under an unusual path cannot load them any more.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-system

**Impact (Low).** A program that keeps profiles under an unusual path stops working.

**ATT&CK:** T1574 Hijack Execution Flow; T1547.001 Registry Run Keys / Startup Folder

**Basis:** VERIFIED: UserProfiles.admx and .adml of Windows 11 26H2, which warn of it, and Policy CSP System
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-system
- https://attack.mitre.org/techniques/T1574/
- https://attack.mitre.org/techniques/T1547/001/

### PRIV-AIE - AlwaysInstallElevated disabled

**Risk.** With both HKLM and HKCU AlwaysInstallElevated = 1, any user can install an MSI as SYSTEM. It is a one-step privilege escalation.

**What it does.** Turns off AlwaysInstallElevated, which lets any user install MSI packages as SYSTEM.

**Side effects (inferred).** Nothing visible, since it is off by default; MSI installs that relied on it need an administrator.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1548 Abuse Elevation Control Mechanism

**Basis:** INFERENCE: Windows Installer policy
- https://learn.microsoft.com/en-us/windows/win32/msi/alwaysinstallelevated
- https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a
- https://attack.mitre.org/techniques/T1548/

### PRIV-MSIUSER - Users cannot change Windows Installer options

**Risk.** Stops users from overriding installer security options normally reserved for admins.

**What it does.** Stops users from changing Windows Installer options during installs.

**Side effects (inferred).** Nothing visible; this is the Windows default.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1548 Abuse Elevation Control Mechanism

**Basis:** INFERENCE: CIS Windows Installer
- https://attack.mitre.org/techniques/T1548/

### PRIV-UNQUOTED - No exploitable unquoted service paths

**Risk.** An unquoted service path containing spaces lets anyone who can write to an intermediate folder plant an executable that runs as the service account (often SYSTEM).

**What it does.** Finds services whose program path contains spaces but no quotes.

**Side effects (inferred).** Read-only. Adding quotes is safe for the service, but a mistyped path stops it from starting.

**Impact (None).** Read-only. Quote the ImagePath in the service registry key.

**ATT&CK:** T1574.009 Path Interception by Unquoted Path

**Basis:** INFERENCE: path-interception analysis in the inventory engine. VERIFIED (1.35.0): An unquoted path with spaces lets an earlier part of it run: c:\program.exe is tried before the longer names; the security remarks warn about it
- https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw
- https://attack.mitre.org/techniques/T1574/009/

### PRIV-SVCACL - Service executables not writable by standard users

**Risk.** If a standard user can modify a service binary (or its DLL), they can replace it and run code as the service account at the next start.

**What it does.** Finds service programs, and the DLLs the service host runs for services, that standard users can modify.

**Side effects (inferred).** Read-only. Tightening the file permissions can break the vendor's own updater; reinstalling the software is the clean fix.

**Impact (None).** Read-only. Fix the file ACL or reinstall the vendor software.

**ATT&CK:** T1574.010 Services File Permissions Weakness

**Basis:** INFERENCE: NTFS ACL inspection in the inventory engine
- https://attack.mitre.org/techniques/T1574/010/

### PRIV-SVCPERM - Standard users cannot change services

**Risk.** A standard user who may change a service, or write to its registry key, can name another program for it. Windows then runs that program, mostly with full rights.

**What it does.** Finds services, and registry keys of services, that standard users can change.

**Side effects (verified).** Read-only. Setting the permissions right by hand can break the program that relied on them; updating or reinstalling it is the clean fix.

- https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights

**Impact (None).** Read-only. Reinstall or update the software the service belongs to, or set its permissions with sc.exe sdset and in Registry Editor.

**ATT&CK:** T1574.011 Services Registry Permissions Weakness; T1543.003 Windows Service

**Basis:** VERIFIED: Service security and access rights (Microsoft Learn); INFERENCE: Services\<name>\Security holds what the service manager uses (compared with sc.exe sdshow on Windows 11 26H2)
- https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights
- https://attack.mitre.org/techniques/T1574/011/
- https://attack.mitre.org/techniques/T1543/003/

### PRIV-PATHACL - System PATH directories not writable by standard users

**Risk.** A user-writable directory in the machine PATH lets an attacker plant DLLs or executables that privileged processes load by name. An entry whose folder does not exist is as good when standard users can create it, as they can under C:\.

**What it does.** Finds folders on the system PATH that standard users can write to, or that do not exist and standard users can create.

**Side effects (inferred).** Read-only. Removing the PATH entry breaks tools found through it, and changing folder permissions can break the installer that owns it.

**Impact (None).** Read-only. Remove the entry or fix the folder ACL.

**ATT&CK:** T1574.007 Path Interception by PATH Environment Variable; T1574.001 DLL

**Basis:** INFERENCE: NTFS ACL inspection
- https://attack.mitre.org/techniques/T1574/007/
- https://attack.mitre.org/techniques/T1574/001/

### PRIV-TASKACL - Privileged scheduled tasks do not run user-writable files

**Risk.** A SYSTEM or highest-privilege task whose executable or script lives in a user-writable path is a privilege escalation waiting to happen.

**What it does.** Finds scheduled tasks that run as SYSTEM or an administrator from files users can modify.

**Side effects (inferred).** Read-only. Fixing the permissions can break the vendor's updater; disabling the task stops whatever it maintains.

**Impact (None).** Read-only. Fix the task or the file ACL.

**ATT&CK:** T1053.005 Scheduled Task; T1574.010 Services File Permissions Weakness

**Basis:** INFERENCE: scheduled task principal and NTFS ACL inspection
- https://attack.mitre.org/techniques/T1053/005/
- https://attack.mitre.org/techniques/T1574/010/

### PRIV-DEVMODE - Developer mode off

**Risk.** Developer mode lets a program register app packages from a folder without a signature, lets every user create symbolic links, and can open Device Portal and SSH for remote tools.

**What it does.** Turns off Developer Mode.

**Side effects (inferred).** Developers lose Developer Mode features such as deploying their own unsigned app packages and creating symbolic links without elevation.

**Impact (Low).** Breaks local app development workflows.

**ATT&CK:** T1553 Subvert Trust Controls

**Basis:** VERIFIED: Developer Mode features (Microsoft Learn) and AppxPackageManager.admx (policy AllowDevelopmentWithoutDevLicense); INFERENCE: the AppModelUnlock value is what Settings writes
- https://learn.microsoft.com/en-us/windows/advanced-settings/developer-mode
- https://attack.mitre.org/techniques/T1553/

### PRIV-SUDO - Sudo for Windows disabled or limited to a new window

**Risk.** In inline mode an unelevated process in the same console can send input to, and read output from, the elevated process. Microsoft documents sudo as a potential elevation-of-privilege vector in that configuration.

**What it does.** Disables Sudo for Windows, or limits it to opening a new elevated window.

**Side effects (inferred).** The sudo command stops working (disabled), or always opens a separate elevated window instead of running inline, which some scripts do not expect.

**Impact (Low).** sudo.exe stops working (0) or always opens a new elevated window (1).

**ATT&CK:** T1548.002 Bypass User Account Control

**Basis:** VERIFIED: Sudo for Windows (inline-mode risk); Policy CSP Sudo EnableSudo (0 to 3, default 3, key Software\Policies\Microsoft\Windows\Sudo); INFERENCE: value name Enabled from a Sudo.admx mirror
- https://learn.microsoft.com/en-us/windows/advanced-settings/sudo/
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-sudo
- https://attack.mitre.org/techniques/T1548/002/

### PRIV-UIADESKTOP - UIAccess programs cannot switch off the secure desktop for elevation

**Risk.** With EnableUIADesktopToggle = 1, a program that has UIAccess (an accessibility tool, or anything that can pass as one) turns off the secure desktop for the elevation prompts of standard users, so other programs on the desktop can see the prompt and send input to it.

**What it does.** Keeps programs with UIAccess from turning off the secure desktop for elevation prompts.

**Side effects (verified).** Elevation prompts stay on the secure desktop even when a UIAccess program, such as a remote assistance tool, is running; a helper on the other end of such a tool cannot answer the prompt for the user. This is the Windows default.

- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration

**Impact (Low).** Remote assistance tools that answer elevation prompts for the user stop doing so; the user answers them on the secure desktop.

**ATT&CK:** T1548.002 Bypass User Account Control

**Basis:** VERIFIED: UAC settings and configuration ("Allow UIAccess applications to prompt for elevation without using the secure desktop": EnableUIADesktopToggle, 0 default disabled, 1 enabled)
- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration
- https://attack.mitre.org/techniques/T1548/002/

### PRIV-MSIREPAIR - Repairing an installed program asks for administrator rights

**Risk.** A repair of an installed MSI package runs parts of it as SYSTEM, and any user can start one. Flaws in such packages gave users administrator rights (CVE-2025-50173 among them). Since the update of September 2024 Windows asks for administrator credentials first. DisableLUAInRepair = 1 takes that prompt away.

**What it does.** Removes the value that takes away the administrator prompt for repairs of installed programs (DisableLUAInRepair = 1).

**Side effects (verified).** A program that repairs itself when a user starts it can show a prompt for administrator credentials when its package runs a step with elevated rights. Its maker solves that, or the list of exempted products (SecureRepairPolicy = 2 with the key SecureRepairAllowlist, on older updates SecureRepairWhitelist).

- https://support.microsoft.com/help/5043080
- https://support.microsoft.com/en-us/servicing/os/windows/docs/2025/08/unexpected-uac-prompts-when-running-msi-repair-operations-after-installing-the-august-2025-windows-s

**Impact (Medium).** Programs that repair themselves for users without administrator rights show the prompt again. Microsoft offers a list of exempted products for those (SecureRepairPolicy = 2), which keeps the prompt for everything else.

**ATT&CK:** T1548.002 Bypass User Account Control; T1068 Exploitation for Privilege Escalation

**Basis:** VERIFIED: KB5043080 (the prompt, and DisableLUAInRepair = 1 to turn it off) and Unexpected UAC prompts when running MSI repair operations (CVE-2025-50173, the list of exempted products)
- https://support.microsoft.com/help/5043080
- https://support.microsoft.com/en-us/servicing/os/windows/docs/2025/08/unexpected-uac-prompts-when-running-msi-repair-operations-after-installing-the-august-2025-windows-s
- https://attack.mitre.org/techniques/T1548/002/
- https://attack.mitre.org/techniques/T1068/

### PRIV-SECLOGON - Secondary Logon service disabled

**Risk.** Secondary Logon starts programs under another account (Run as different user, runas.exe, CreateProcessWithLogonW). With stolen credentials it starts a program as that account without signing out; the DISA STIG requires it disabled.

**What it does.** Stops and disables the Secondary Logon service.

**Side effects (inferred).** Run as different user, runas.exe and programs that start a part of themselves under another account stop working. Run as administrator (UAC) uses another service and keeps working.

- https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server

**Impact (Medium).** Run as different user and runas.exe stop working, and so do programs that ask for another account's password to start a part of themselves. Run as administrator is not affected.

**ATT&CK:** T1134.002 Create Process with Token

**Basis:** INFERENCE: DISA Windows 10 STIG V-74719 (WN10-00-000175, Disabled), from the HardeningKitty transcription; Microsoft's guidance on system services gives no recommendation for it; Manual and stopped on the Windows 10 22H2 test PC
- https://public.cyber.mil/stigs/downloads/
- https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server
- https://attack.mitre.org/techniques/T1134/002/

## Execution & Content Trust

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| EXEC-PSV2 | High | PowerShell 2.0 engine removed | T1689, T1059.001 | MicrosoftWindowsPowerShellV2Root disabled or absent | Removed on 24H2+; optional feature on older builds | Low | Essential, Strict |
| EXEC-WSH | High | Windows Script Host disabled | T1059.005, T1059.007, T1204.002 | Enabled = 0 and IgnoreUserSettings = 1, for the 64-bit and the 32-bit script host | Enabled; a value of the user counts before the one of the PC | Medium | Strict |
| EXEC-SCRIPTASSOC | Medium | Script file types open in Notepad when double-clicked | T1204.002, T1059.005, T1218.005 | Shell\Open\Command for JSFile, JSEFile, VBSFile, VBEFile, WSFFile, WSHFile, htafile = notepad | wscript.exe / mshta.exe | Medium | Strict |
| EXEC-SMARTSCREEN | High | SmartScreen for apps and files enabled | T1204.002, T1553.005 | EnableSmartScreen = 1, or no policy and "Check apps and files" on in Windows Security | On (warn) when not configured | Low | Essential, Strict, Baseline |
| EXEC-SMARTSCREENBLOCK | Medium | SmartScreen warnings cannot be bypassed | T1204.002 | ShellSmartScreenLevel = Block | Warn | Medium | Strict, Baseline |
| EXEC-EDGESS | Medium | Microsoft Edge SmartScreen enforced | T1189, T1566.002 | Edge SmartScreenEnabled = 1, PreventSmartScreenPromptOverride = 1 | On, override allowed | Low | Essential, Strict |
| EXEC-MOTW | High | Downloaded files keep Mark-of-the-Web zone information | T1553.005 | SaveZoneInformation absent or 2 (HKCU and HKLM) | Preserve (absent) | Low | Essential, Strict |
| EXEC-AUTORUN | Medium | AutoRun and AutoPlay disabled | T1091 | NoDriveTypeAutoRun = 255, NoAutorun = 1, NoAutoplayfornonVolume = 1 | Not set: AutoPlay is on for removable drives | Low | Essential, Strict, Baseline |
| EXEC-OFFICEMACRO | High | Office blocks macros in files from the internet | T1566.001, T1204.002 | blockcontentexecutionfrominternet = 1 for Word, Excel, PowerPoint, Access and Visio | Blocked by default in current Microsoft 365 Apps; policy not set | Low | Essential, Strict |
| EXEC-OFFICEVBA | Medium | Office VBA macros disabled except digitally signed | T1566.001, T1204.002 | VBAWarnings = 3 (signed only) or 4 (all disabled) | 2 (disable with notification) | High | Strict |
| EXEC-CERTPAD | Medium | Strict Authenticode padding check on (CVE-2013-3900) | T1553.002, T1027 | EnableCertPaddingCheck = 1 (DWORD) under Wintrust\Config, native and WOW6432Node | Not set: the stricter check is dormant | Low | Essential, Strict |
| EXEC-SAFEDLL | Medium | Safe DLL search mode not disabled | T1574.001 | SafeDllSearchMode absent or 1 | Absent (enabled) | None | Essential, Strict |
| EXEC-MSIXUNSIGNED | Low | Unsigned app packages are refused unless asked for | T1553.002, T1204.002 | DisablePerUserUnsignedPackagesByDefault = 1 | Off | Low | Strict |
| EXEC-WINGET | Medium | App Installer link installs and winget safety overrides blocked | T1204.002, T1566.002, T1105 | EnableMSAppInstallerProtocol = 0, EnableHashOverride = 0, EnableLocalArchiveMalwareScanOverride = 0, EnableLocalManifestFiles = 0, EnableBypassCertificatePinningForMicrosoftStore = 0 | Link installs blocked by App Installer 1.21.3421.0 and later; users may turn on the hash override and install from local manifests; archive scan override follows winget admin settings | Low | Essential, Strict |
| EXEC-EDGESSFILES | Medium | Microsoft Edge SmartScreen download warnings cannot be bypassed | T1204.002, T1566.002 | PreventSmartScreenPromptOverrideForFiles = 1 | Not set: users can keep unverified downloads | Low | Essential, Strict |
| EXEC-EDGEPUA | Low | Microsoft Edge SmartScreen blocks potentially unwanted apps | T1204.002 | SmartScreenPuaEnabled = 1 | Not set: users choose, off unless they turn it on | Low | Essential, Strict |
| EXEC-EDGEEXT | Medium | Microsoft Edge loads no extension that other software installs, and no unpacked one | T1176.001 | BlockExternalExtensions = 1, ExtensionDeveloperModeSettings = 1 (Disallow) | Not set: both allowed | Low | Strict |
| EXEC-CHROMEEXT | Medium | Google Chrome loads no extension that other software installs, and no unpacked one | T1176.001 | BlockExternalExtensions = 1, ExtensionDeveloperModeSettings = 1 (Disallow) | Not set: both allowed | Low | Strict |
| EXEC-REMOTEICON | Medium | Explorer does not load icons from other PCs or write outside a drop folder | T1187, T1204.002 | EnableShellShortcutIconRemotePath and AllowAllCopyFGDDestinations absent or 0 | Not set: both protections on | Low | Essential, Strict |
| EXEC-MSIXSS | Medium | SmartScreen checks app packages from the internet | T1204.002, T1553.005 | EnableMsixSmartScreenCheck absent or 1 | Not set: checked | Low | Essential, Strict |
| EXEC-BATCHLOCK | Low | A batch file cannot be changed while it runs | T1059.003 | LockBatchFilesWhenInUse = 1 | Off (0) | Low | Strict |
| EXEC-WSLKERNEL | Low | WSL users cannot load their own kernel or debug the WSL virtual machine | T1202, T1564.006 | AllowKernelUserSetting, AllowKernelCommandLineUserSetting, AllowKernelDebugUserSetting and AllowDebugShell = 0 | Not configured: allowed | Low | Strict |
| EXEC-WSLLEGACY | Low | Only WSL from the Microsoft Store runs, and only WSL 2 | T1202, T1564.006 | AllowWSL1 = 0, AllowInboxWSL = 0 | Not configured: both allowed | Low | Strict |
| EXEC-WSLCONFIG | Low | WSL users cannot change the networking, firewall, nesting or system distribution of WSL | T1202, T1564.006 | AllowNetworkingModeUserSetting, AllowFirewallUserSetting, AllowNestedVirtualization and AllowSystemDistroUserSetting = 0 | Not configured: allowed | Low | Strict |
| EXEC-SANDBOXVGPU | Low | Windows Sandbox does not share the graphics card | T1611 | AllowVGPU = 0 | Not configured: allowed (1) | Low | Strict |
| EXEC-WMIC | Low | WMIC command-line tool removed | T1047 | WMIC capability not installed | Part of Windows 10 and of Windows 11 21H2; a feature on demand on 22H2 (installed) and 23H2 and 24H2 (not installed by default; for 23H2 the pages of Microsoft disagree); removed on the upgrade to 25H2, from 24H2 and 25H2 with the preview update of August 2026 and from 26H1 with that of September 2026 | Low |  |
| EXEC-VBSCRIPT | Medium | VBScript feature on demand removed | T1059.005, T1204.002 | VBSCRIPT capability not installed | Installed (Phase 1, until around 2027) | Medium |  |
| EXEC-STOREAPPS | Medium | Store apps come from the Store, Windows or a known publisher | T1204.002, T1553.002 | No findings | n/a | None |  |
| EXEC-IE11 | Medium | Internet Explorer 11 disabled as a standalone browser | T1189, T1203 | Policy "Disable Internet Explorer 11 as a standalone browser" on (NotifyDisableIEOptions set) | Not configured | Low | Essential, Strict |
| EXEC-EXPLORERPROT | Medium | File Explorer keeps DEP, heap termination and shell protocol protected mode | T1203, T1204.002 | NoDataExecutionPrevention = 0, NoHeapTerminationOnCorruption = 0, PreXPSP2ShellProtocolBehavior = 0 | Not configured (all protections on) | None | Essential, Strict |

### EXEC-PSV2 - PowerShell 2.0 engine removed

**Risk.** powershell -Version 2 downgrades to an engine with no AMSI, no script block logging and no Constrained Language Mode, which is a well-known logging and AV bypass. Microsoft removed it from 24H2+ in August 2025.

**What it does.** Removes the PowerShell 2.0 engine, which lacks AMSI and modern logging.

**Side effects (inferred).** Software that needs the 2.0 engine itself (old snap-ins and modules) fails. On Windows 11 24H2 and later "powershell -Version 2" starts PowerShell 5.1 with a message; current PowerShell is unaffected.

**Impact (Low).** Only breaks software that hard-requires PowerShell 2.0.

**Quick toggle:** PowerShell 2.0 off

**ATT&CK:** T1689 Downgrade Attack; T1059.001 PowerShell

**Basis:** VERIFIED: KB5065506 PowerShell 2.0 removal
- https://support.microsoft.com/help/5065506
- https://attack.mitre.org/techniques/T1689/
- https://attack.mitre.org/techniques/T1059/001/

### EXEC-WSH - Windows Script Host disabled

**Risk.** wscript/cscript execute .vbs/.js/.wsf payloads from phishing archives and are a staple of initial-access loaders.

**What it does.** Disables Windows Script Host, the 64-bit and the 32-bit one, so .vbs and .js files cannot run through wscript or cscript, and keeps a user from turning it on again.

**Side effects (inferred).** Legacy logon scripts, some installers and vendor tools that use VBScript fail with a message that Windows Script Host access is disabled. HTA files run in mshta.exe and are not affected; EXEC-SCRIPTASSOC covers them.

**Impact (Medium).** Breaks legacy .vbs logon scripts and some installers.

**Quick toggle:** Windows Script Host off

**ATT&CK:** T1059.005 Visual Basic; T1059.007 JavaScript; T1204.002 Malicious File

**Basis:** VERIFIED: TechNet "Disabling Windows Script Host" (Enabled, REG_DWORD, 0 switches it off, under HKLM or HKCU) and a test on Windows 11 26H2 (HKCU Enabled = 1 overrides HKLM Enabled = 0 unless HKLM IgnoreUserSettings is 1); the 32-bit script host in SysWOW64 reads the same key under WOW6432Node, which Windows keeps apart (1.34.0)
- https://learn.microsoft.com/en-us/previous-versions/tn-archive/ee198684(v=technet.10)
- https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a
- https://attack.mitre.org/techniques/T1059/005/
- https://attack.mitre.org/techniques/T1059/007/
- https://attack.mitre.org/techniques/T1204/002/

### EXEC-SCRIPTASSOC - Script file types open in Notepad when double-clicked

**Risk.** Phishing payloads (.js, .jse, .vbs, .vbe, .wsf, .wsh, .hta) depend on the user double-clicking them. Associating them with Notepad turns execution into display.

**What it does.** Makes script file types such as VBScript, JScript and HTA open in Notepad when double-clicked.

**Side effects (inferred).** Double-clicking these files no longer runs them; scripts started explicitly (wscript file.vbs, scheduled tasks, "Open with Command Prompt" in the menu of the file) still run.

**Impact (Medium).** Users can no longer launch these script types by double-click. Explicit "wscript file.vbs" still works.

**ATT&CK:** T1204.002 Malicious File; T1059.005 Visual Basic; T1218.005 Mshta

**Basis:** VERIFIED: HKEY_CLASSES_ROOT (the entries of the user win over those of the PC); INFERENCE: common hardening practice; original commands are journaled for exact rollback
- https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-278a
- https://attack.mitre.org/techniques/T1204/002/
- https://attack.mitre.org/techniques/T1059/005/
- https://attack.mitre.org/techniques/T1218/005/

### EXEC-SMARTSCREEN - SmartScreen for apps and files enabled

**Risk.** SmartScreen checks downloaded executables against reputation and Mark-of-the-Web, warning on unknown or malicious files.

**What it does.** Turns on SmartScreen checks for apps and files downloaded from the internet.

**Side effects (inferred).** Unrecognized downloaded apps show a "Windows protected your PC" warning that users can bypass, and file reputation is looked up with Microsoft.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1204.002 Malicious File; T1553.005 Mark-of-the-Web Bypass

**Basis:** VERIFIED: EnableSmartScreen, and that users decide while the policy is not configured (Policy CSP SmartScreen, available SmartScreen settings); INFERENCE: the switch "Check apps and files" of Windows Security is SmartScreenEnabled under SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer, and Off there is off
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-smartscreen
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/available-settings
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/
- https://attack.mitre.org/techniques/T1204/002/
- https://attack.mitre.org/techniques/T1553/005/

### EXEC-SMARTSCREENBLOCK - SmartScreen warnings cannot be bypassed

**Risk.** In Warn mode users click "Run anyway"; Block mode removes the bypass for unknown or malicious files.

**What it does.** Makes SmartScreen block unrecognized apps with no way to bypass the warning.

**Side effects (inferred).** SmartScreen no longer offers "Run anyway" for downloaded programs it does not know, so new or niche tools do not start from a download. A user who removes the Mark of the Web from a file can still run it.

**Impact (Medium).** SmartScreen no longer offers "Run anyway" for a downloaded program it does not know. It counts only while SmartScreen is on by policy (EXEC-SMARTSCREEN).

**ATT&CK:** T1204.002 Malicious File

**Basis:** INFERENCE: Windows Defender SmartScreen policy (ShellSmartScreenLevel, Windows 10 1703 and later)
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/
- https://attack.mitre.org/techniques/T1204/002/

### EXEC-EDGESS - Microsoft Edge SmartScreen enforced

**Risk.** Edge SmartScreen blocks phishing and malware sites and downloads; preventing override stops users clicking through warnings.

**What it does.** Enforces Microsoft Edge SmartScreen and prevents bypassing its warnings.

**Side effects (inferred).** Users cannot click through SmartScreen warnings for sites in Edge. Warnings about downloads are EXEC-EDGESSFILES.

**Impact (Low).** Users cannot bypass SmartScreen warnings in Edge.

**ATT&CK:** T1189 Drive-by Compromise; T1566.002 Spearphishing Link

**Basis:** VERIFIED: Microsoft Edge policy reference (SmartScreenEnabled and PreventSmartScreenPromptOverride are available only on Windows joined to Active Directory, or Pro and Enterprise enrolled for device management); INFERENCE: Microsoft Entra ID join, which that page does not name
- https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies#smartscreenenabled
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/
- https://attack.mitre.org/techniques/T1189/
- https://attack.mitre.org/techniques/T1566/002/

### EXEC-MOTW - Downloaded files keep Mark-of-the-Web zone information

**Risk.** SaveZoneInformation = 1 stops Windows tagging downloads with Mark-of-the-Web, which silently disables SmartScreen, Office Protected View and macro blocking for those files.

**What it does.** Keeps Mark-of-the-Web zone information on downloaded files.

**Side effects (inferred).** Downloaded Office files open in Protected View with macros blocked, and downloaded programs get SmartScreen checks; trusted files can be unblocked in Properties.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1553.005 Mark-of-the-Web Bypass

**Basis:** VERIFIED: AttachmentManager.admx and .adml (1 do not preserve, 2 preserve, not configured preserves) and a test on Windows 11 26H2 (HKLM is read first)
- https://attack.mitre.org/techniques/T1553/005/

### EXEC-AUTORUN - AutoRun and AutoPlay disabled

**Risk.** AutoRun/AutoPlay executes or offers content from inserted media and network locations, which spreads USB-borne malware.

**What it does.** Turns off AutoRun and AutoPlay for all drives and devices.

**Side effects (inferred).** Inserting a USB stick, disc or phone no longer pops up actions or starts installers; open the drive in File Explorer instead.

**Impact (Low).** Media no longer prompts with actions on insert. It counts when File Explorer starts the next time, at the latest at the next sign-in.

**Quick toggle:** AutoRun / AutoPlay off

**ATT&CK:** T1091 Replication Through Removable Media

**Basis:** INFERENCE: CIS AutoPlay policies. VERIFIED (1.35.0): 255 switches AutoPlay off on all drives; NoAutorun 1; NoAutoplayfornonVolume 1: Same
- https://learn.microsoft.com/en-us/windows/win32/shell/autoplay-reg
- https://attack.mitre.org/techniques/T1091/

### EXEC-OFFICEMACRO - Office blocks macros in files from the internet

**Risk.** VBA macros in downloaded documents are a long-running initial-access vector. Current Microsoft 365 Apps block them by default, and the explicit policy makes that independent of channel and version.

**What it does.** Makes Office block macros in files that came from the internet.

**Side effects (inferred).** Users cannot enable macros in downloaded or emailed files; save trusted files to a trusted location or unblock them.

**Impact (Low).** Users cannot enable macros in internet-sourced files. Trusted locations or unblocking the file still work.

**ATT&CK:** T1566.001 Spearphishing Attachment; T1204.002 Malicious File

**Basis:** VERIFIED: Office internet macro blocking (a policy for each of seven apps); the key and value of Word, Excel, PowerPoint, Access and Visio per the DISA STIGs for Word 2016 and Microsoft 365 Apps (V-71107, V-223336, V-223383, V-223280, V-223399). Project and Publisher are left out: no source gives their key
- https://learn.microsoft.com/en-us/deployoffice/security/internet-macros-blocked
- https://www.stigviewer.com/stig/microsoft_office_365_proplus/2026-02-12/finding/V-223280
- https://www.stigviewer.com/stig/microsoft_office_365_proplus/2026-02-12/finding/V-223399
- https://attack.mitre.org/techniques/T1566/001/
- https://attack.mitre.org/techniques/T1204/002/

### EXEC-OFFICEVBA - Office VBA macros disabled except digitally signed

**Risk.** Restricting VBA to signed macros removes the user's ability to enable arbitrary macro code.

**What it does.** Disables Office VBA macros except digitally signed ones.

**Side effects (inferred).** Unsigned business macros and templates stop working until they are signed with a trusted certificate.

**Impact (High).** Breaks unsigned business macros.

**ATT&CK:** T1566.001 Spearphishing Attachment; T1204.002 Malicious File

**Basis:** INFERENCE: the values 2, 3 and 4 per the DISA STIG for Office; Microsoft lists the policy for Access, Outlook, Project, Publisher and Visio too, which are not read here. VERIFIED (1.35.0): Default is "disable with notification": Same
- https://learn.microsoft.com/en-us/deployoffice/security/internet-macros-blocked
- https://attack.mitre.org/techniques/T1566/001/
- https://attack.mitre.org/techniques/T1204/002/

### EXEC-CERTPAD - Strict Authenticode padding check on (CVE-2013-3900)

**Risk.** Without the stricter check, data appended to the signature area of a signed PE file does not invalidate the signature, so a signed binary can carry an extra payload and still show as validly signed. CISA lists CVE-2013-3900 as known exploited.

**What it does.** Turns on the strict Authenticode padding check (CVE-2013-3900).

**Side effects (inferred).** Installers that store extra data after their signature (some self-extracting or stamped installers) show as unsigned and may be blocked.

**Impact (Low).** Installers that append data after their signature show as unsigned and may be blocked. A restart is needed.

**ATT&CK:** T1553.002 Code Signing; T1027 Obfuscated Files or Information

**Basis:** VERIFIED: MSRC CVE-2013-3900 (any value that is not zero enables; revision 2.3 names REG_DWORD, revision 2.4 any type of 1 to 4 bytes); Security Advisory 2915720 (restart); CISA KEV (added 2022-01-10)
- https://msrc.microsoft.com/update-guide/vulnerability/CVE-2013-3900
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- https://attack.mitre.org/techniques/T1553/002/
- https://attack.mitre.org/techniques/T1027/

### EXEC-SAFEDLL - Safe DLL search mode not disabled

**Risk.** SafeDllSearchMode = 0 makes Windows search the current folder before the system folders when loading DLLs, so a DLL planted next to a document or in a working folder is loaded instead of the system copy.

**What it does.** Makes sure Safe DLL search mode is on, so system folders are searched before the current folder.

**Side effects (inferred).** Nothing visible; this is the Windows default. A restart is needed.

**Impact (None).** No expected breakage. Restart required.

**ATT&CK:** T1574.001 DLL

**Basis:** VERIFIED: Dynamic-link library search order (enabled by default; 0 disables)
- https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order
- https://attack.mitre.org/techniques/T1574/001/

### EXEC-MSIXUNSIGNED - Unsigned app packages are refused unless asked for

**Risk.** Windows 11 can install app packages without a signature for one user, so nothing says who made them.

**What it does.** Makes Windows refuse app packages without a signature unless the installation asks for them.

**Side effects (verified).** Apps from the Store and signed packages install as before. Developers add -AllowUnsigned when they install their own unsigned package.

- https://learn.microsoft.com/en-us/windows/msix/package/unsigned-package

**Impact (Low).** Developers who install their own unsigned packages have to ask for it in every installation.

**ATT&CK:** T1553.002 Code Signing; T1204.002 Malicious File

**Basis:** VERIFIED: AppxPackageManager.admx and .adml of Windows 11 26H2; Create an unsigned MSIX package (Microsoft Learn)
- https://learn.microsoft.com/en-us/windows/msix/package/unsigned-package
- https://attack.mitre.org/techniques/T1553/002/
- https://attack.mitre.org/techniques/T1204/002/

### EXEC-WINGET - App Installer link installs and winget safety overrides blocked

**Risk.** The ms-appinstaller link handler lets a web page start an MSIX install directly; several ransomware-linked groups used it in late 2023 to get past SmartScreen and download warnings. The winget overrides let a user skip installer hash validation and the malware scan of archives.

**What it does.** Blocks installs started from ms-appinstaller web links, and stops users from switching off winget's installer hash check and its malware scan of archives.

**Side effects (verified).** A website can no longer open App Installer straight from a link; users download the .msix or .appinstaller file and open it. Packages whose installer hash does not match the manifest fail in winget instead of offering an override, and "winget install --manifest" with a manifest file of your own no longer works.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-desktopappinstaller
- https://msrc.microsoft.com/blog/2023/12/microsoft-addresses-app-installer-abuse

**Impact (Low).** Websites can no longer open App Installer directly; download the .msix or .appinstaller file and open it instead.

**Quick toggle:** App Installer link installs and winget overrides blocked

**ATT&CK:** T1204.002 Malicious File; T1566.002 Spearphishing Link; T1105 Ingress Tool Transfer

**Basis:** VERIFIED: Policy CSP DesktopAppInstaller (not configured: link installs blocked, hash override and local manifests allowed; local manifests from Windows 11 22H2) and MSRC App Installer advisory; INFERENCE: winget admin settings keep the archive scan override off when the policy is not configured
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-desktopappinstaller
- https://www.microsoft.com/en-us/msrc/blog/2023/12/microsoft-addresses-app-installer-abuse
- https://attack.mitre.org/techniques/T1204/002/
- https://attack.mitre.org/techniques/T1566/002/
- https://attack.mitre.org/techniques/T1105/

### EXEC-EDGESSFILES - Microsoft Edge SmartScreen download warnings cannot be bypassed

**Risk.** EXEC-EDGESS stops users clicking past SmartScreen warnings about sites. Downloads have a policy of their own: without it, a user can still keep a file that SmartScreen flagged as unverified.

**What it does.** Stops users keeping downloads that Microsoft Defender SmartScreen warns about in Microsoft Edge.

**Side effects (verified).** A download SmartScreen flags as unverified cannot be kept from the Edge downloads list. Edge applies the policy only on devices joined to a domain or Microsoft Entra ID, or enrolled in device management.

- https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/preventsmartscreenpromptoverrideforfiles

**Impact (Low).** Users cannot keep downloads that SmartScreen warns about. Edge honours the policy only on devices joined to a domain, joined to Microsoft Entra ID or enrolled in device management.

**ATT&CK:** T1204.002 Malicious File; T1566.002 Spearphishing Link

**Basis:** VERIFIED: Microsoft Edge policy PreventSmartScreenPromptOverrideForFiles (REG_DWORD; enabled, users cannot ignore SmartScreen warnings about downloads; available only on managed Windows devices)
- https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/preventsmartscreenpromptoverrideforfiles
- https://attack.mitre.org/techniques/T1204/002/
- https://attack.mitre.org/techniques/T1566/002/

### EXEC-EDGEPUA - Microsoft Edge SmartScreen blocks potentially unwanted apps

**Risk.** Edge can block downloads of potentially unwanted apps (bundleware, adware, crypto-miners); left to the user, it is off.

**What it does.** Turns on blocking of potentially unwanted app downloads by SmartScreen in Microsoft Edge.

**Side effects (verified).** Edge blocks downloads that SmartScreen classes as potentially unwanted, such as bundled installers, and the user can no longer turn the setting off in Edge. Edge applies the policy only on managed devices.

- https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/smartscreenpuaenabled

**Impact (Low).** Some free-software installers with bundled offers are blocked in Edge. Edge honours the policy only on devices joined to a domain, joined to Microsoft Entra ID or enrolled in device management.

**ATT&CK:** T1204.002 Malicious File

**Basis:** VERIFIED: Microsoft Edge policy SmartScreenPuaEnabled (REG_DWORD; enabled, PUA blocking on; not configured, users choose; available only on managed Windows devices)
- https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/smartscreenpuaenabled
- https://attack.mitre.org/techniques/T1204/002/

### EXEC-EDGEEXT - Microsoft Edge loads no extension that other software installs, and no unpacked one

**Risk.** Software can add an extension to Edge by writing to the registry or a preference file, without the user installing it, and developer mode lets anyone load an unpacked extension from a folder. An extension can read every page the user opens, with passwords and session cookies.

**What it does.** Stops Microsoft Edge from installing extensions that other software adds through the registry or a preference file, and turns off developer mode for extensions.

**Side effects (verified).** An extension that a program adds to Edge on its own is not installed; some security and password-manager suites add theirs that way and need it from the Edge store or by policy instead. Nobody can load an unpacked extension from a folder. Edge reads the first policy when it starts.

- https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/blockexternalextensions
- https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/extensiondevelopermodesettings

**Impact (Low).** Extensions that other software installs through the registry or a preference file are not installed, and nobody can load an unpacked extension. Extensions from the store, and those an administrator sets by policy, keep working.

**ATT&CK:** T1176.001 Browser Extensions

**Basis:** VERIFIED: Microsoft Edge policies BlockExternalExtensions (REG_DWORD, 1 blocks external extensions; Edge 88 and later; read at browser start) and ExtensionDeveloperModeSettings (0 allow, 1 disallow; Edge 128 and later); neither page limits the policy to managed devices
- https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/blockexternalextensions
- https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/extensiondevelopermodesettings
- https://attack.mitre.org/techniques/T1176/001/

### EXEC-CHROMEEXT - Google Chrome loads no extension that other software installs, and no unpacked one

**Risk.** As in Edge: software can add an extension to Chrome through the registry or a preference file, and developer mode loads unpacked extensions from a folder. An extension can read every page the user opens, with passwords and session cookies.

**What it does.** Stops Google Chrome from installing extensions that other software adds through the registry or a preference file, and turns off developer mode for extensions.

**Side effects (verified).** An extension that a program adds to Chrome on its own is not installed; it has to come from the Chrome Web Store or a policy instead. Nobody can load an unpacked extension from a folder. Chrome reads the first policy when it starts.

- https://chromium.googlesource.com/chromium/src/+/main/components/policy/resources/templates/policy_definitions/Extensions/BlockExternalExtensions.yaml
- https://chromium.googlesource.com/chromium/src/+/main/components/policy/resources/templates/policy_definitions/Extensions/ExtensionDeveloperModeSettings.yaml

**Impact (Low).** Extensions that other software installs through the registry or a preference file are not installed, and nobody can load an unpacked extension. Extensions from the Chrome Web Store, and those an administrator sets by policy, keep working.

**ATT&CK:** T1176.001 Browser Extensions

**Basis:** VERIFIED: Chromium policy definitions BlockExternalExtensions (Chrome 80 and later; true blocks external extensions) and ExtensionDeveloperModeSettings (Chrome 128 and later; 0 allow, 1 disallow); neither is limited to managed devices. INFERENCE: the registry key, by the layout of the Chrome policies Palisade already reads (ExtensionInstallForcelist)
- https://chromium.googlesource.com/chromium/src/+/main/components/policy/resources/templates/policy_definitions/Extensions/BlockExternalExtensions.yaml
- https://chromium.googlesource.com/chromium/src/+/main/components/policy/resources/templates/policy_definitions/Extensions/ExtensionDeveloperModeSettings.yaml
- https://attack.mitre.org/techniques/T1176/001/

### EXEC-REMOTEICON - Explorer does not load icons from other PCs or write outside a drop folder

**Risk.** A shortcut or a desktop.ini file whose icon lies on a server of an attacker makes Explorer sign in to that server as soon as the folder is shown, which hands over an NTLM response. Windows blocks such icons, since June 2026 also those of folders from the internet, and refuses file names in dropped or pasted files that lead out of the chosen folder. Two policies switch these protections off.

**What it does.** Removes two policy values: one lets Explorer load icons from other PCs, the other lets dropped or pasted files be written outside the chosen folder.

**Side effects (verified).** Shortcuts and folders on servers that are neither in the intranet nor in the trusted zone show standard icons and names. Access to the files does not change.

- https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/06/custom-folder-icons-or-localized-folder-names-might-not-appear-after-installing-the-june-2026-window

**Impact (Low).** Shortcuts and folders on servers outside the trusted and intranet zones show standard icons and names. Adding a server you manage to Trusted Sites is the narrower way to get them back.

**ATT&CK:** T1187 Forced Authentication; T1204.002 Malicious File

**Basis:** VERIFIED: Custom folder icons or localized folder names might not appear after installing the June 2026 update (the first policy restores the earlier behaviour); WindowsExplorer.admx of Windows 11 26H2 (both value names, enabled 1, disabled 0, and what each does)
- https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/06/custom-folder-icons-or-localized-folder-names-might-not-appear-after-installing-the-june-2026-window
- https://attack.mitre.org/techniques/T1187/
- https://attack.mitre.org/techniques/T1204/002/

### EXEC-MSIXSS - SmartScreen checks app packages from the internet

**Risk.** MSIX packages opened from a web page install a program with a few clicks, and signed ones have carried malware. Windows asks SmartScreen about the address of a package first. EnableMsixSmartScreenCheck = 0 leaves that out.

**What it does.** Removes the policy value that lets app packages from the internet install without a SmartScreen check.

**Side effects (verified).** Installing a package from a web page sends its address to SmartScreen, which can warn or block. Packages from the Microsoft Store and from this PC are not affected.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-applicationmanagement

**Impact (Low).** No package that SmartScreen knows as safe is affected. Microsoft lists the policy for Enterprise, Education and IoT Enterprise only.

**ATT&CK:** T1204.002 Malicious File; T1553.005 Mark-of-the-Web Bypass

**Basis:** VERIFIED: Policy CSP ApplicationManagement and AppxPackageManager.admx (EnableMsixSmartScreenCheck, Windows 11 24H2 and later, enabled 1 or not configured checks, 0 does not)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-applicationmanagement
- https://attack.mitre.org/techniques/T1204/002/
- https://attack.mitre.org/techniques/T1553/005/

### EXEC-BATCHLOCK - A batch file cannot be changed while it runs

**Risk.** The command prompt reads a batch file line by line while it runs, so another program that may write to the file can put commands into a script that runs with higher rights, after App Control has approved it. LockBatchFilesWhenInUse = 1 keeps the file locked until it ends.

**What it does.** Keeps a batch file locked while the command prompt runs it.

**Side effects (verified).** A batch file that changes or deletes itself while it runs, as some installers and updaters do at their end, reports that the file is in use.

- https://support.microsoft.com/help/5083631

**Impact (Low).** Batch files that rewrite or delete themselves while they run fail.

**ATT&CK:** T1059.003 Windows Command Shell

**Basis:** VERIFIED: KB5083631 (April 30, 2026) and KB5089570 (May 26, 2026, Windows 11 26H1): the key, the value name, DWORD 0 disabled, 1 enabled; the value is there as 0 on Windows 11 26H2
- https://support.microsoft.com/help/5083631
- https://support.microsoft.com/help/5089570
- https://attack.mitre.org/techniques/T1059/003/

### EXEC-WSLKERNEL - WSL users cannot load their own kernel or debug the WSL virtual machine

**Risk.** WSL 2 runs a Linux kernel in a virtual machine. A user who can name their own kernel or kernel command line in .wslconfig, or open the debug shell, can run code beside every Linux distribution with nothing on the Windows side seeing it.

**What it does.** Stops WSL users from setting their own Linux kernel, kernel command line or kernel debugging, and from opening the WSL debug shell.

**Side effects (verified).** Developers who build or test their own kernel cannot use it in WSL; distributions run on the kernel Microsoft ships. Applies to WSL from the Microsoft Store.

- https://learn.microsoft.com/en-us/windows/wsl/intune

**Impact (Low).** Users cannot use a custom kernel or kernel options from .wslconfig or the WSL debug shell. The settings apply to WSL from the Microsoft Store only.

**ATT&CK:** T1202 Indirect Command Execution; T1564.006 Run Virtual Instance

**Basis:** VERIFIED: Microsoft WSL ADMX (HKLM\SOFTWARE\Policies\WSL, DWORD 1 allowed, 0 disabled) and Intune settings for WSL (Microsoft recommends Disabled; applies only to Store WSL). INFERENCE: not configured is allowed, as WSL behaves without the policy; Store WSL is found by Program Files\WSL\wsl.exe or its package
- https://learn.microsoft.com/en-us/windows/wsl/intune
- https://github.com/microsoft/WSL/blob/master/intune/WSL.admx
- https://attack.mitre.org/techniques/T1202/
- https://attack.mitre.org/techniques/T1564/006/

### EXEC-WSLLEGACY - Only WSL from the Microsoft Store runs, and only WSL 2

**Risk.** WSL 1 runs Linux programs as Windows processes through a translation layer, which security tools see less well than the virtual machine of WSL 2. The WSL that is part of Windows is the old one, without the updates of the Store version and without its other policies.

**What it does.** Allows only WSL from the Microsoft Store to run, and only WSL 2 distributions.

**Side effects (verified).** A distribution set to WSL 1 does not start until it is converted to WSL 2. The WSL that is part of Windows does not start, so without WSL from the Microsoft Store no distribution starts at all.

- https://learn.microsoft.com/en-us/windows/wsl/intune

**Impact (Low).** Distributions set to WSL 1 do not start until they are converted with wsl --set-version <name> 2. The WSL that is part of Windows does not start; WSL from the Microsoft Store does.

**ATT&CK:** T1202 Indirect Command Execution; T1564.006 Run Virtual Instance

**Basis:** VERIFIED: Microsoft WSL ADMX and Intune settings for WSL (AllowWSL1 and AllowInboxWSL, DWORD 1 allowed, 0 disabled; Microsoft recommends Disabled). INFERENCE: not configured is allowed, as WSL behaves without the policy; the WSL of Windows obeys AllowInboxWSL
- https://learn.microsoft.com/en-us/windows/wsl/intune
- https://github.com/microsoft/WSL/blob/master/intune/WSL.admx
- https://attack.mitre.org/techniques/T1202/
- https://attack.mitre.org/techniques/T1564/006/

### EXEC-WSLCONFIG - WSL users cannot change the networking, firewall, nesting or system distribution of WSL

**Risk.** In .wslconfig a user can change how WSL reaches the network, turn the Hyper-V firewall for WSL off, run virtual machines inside WSL, or replace the system distribution that WSL runs beside each Linux distribution.

**What it does.** Stops WSL users from changing the networking mode, the Hyper-V firewall, nested virtualization or the system distribution in .wslconfig.

**Side effects (verified).** WSL keeps its default networking and firewall whatever .wslconfig says, and nothing runs virtual machines inside WSL, which some Docker setups and Android emulators need. Applies to WSL from the Microsoft Store.

- https://learn.microsoft.com/en-us/windows/wsl/intune

**Impact (Low).** WSL ignores these .wslconfig settings: it keeps its default networking, firewall and system distribution, and nothing can run virtual machines inside WSL (Docker or Android emulators that need it).

**ATT&CK:** T1202 Indirect Command Execution; T1564.006 Run Virtual Instance

**Basis:** VERIFIED: Microsoft WSL ADMX and Intune settings for WSL (the four user-setting policies, DWORD 1 allowed, 0 disabled; Microsoft recommends Disabled). INFERENCE: not configured is allowed
- https://learn.microsoft.com/en-us/windows/wsl/intune
- https://github.com/microsoft/WSL/blob/master/intune/WSL.admx
- https://attack.mitre.org/techniques/T1202/
- https://attack.mitre.org/techniques/T1564/006/

### EXEC-SANDBOXVGPU - Windows Sandbox does not share the graphics card

**Risk.** With virtualized GPU the sandbox renders through the GPU driver of the host, which is code running on the host that the sandbox can reach. Without it the sandbox renders in software and cannot touch the host GPU.

**What it does.** Stops Windows Sandbox from sharing the graphics card of the PC (AllowVGPU = 0).

**Side effects (verified).** Graphics in the sandbox are drawn in software: slower, and some 3D programs do not run. Takes effect the next time Windows Sandbox starts.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowssandbox

**Impact (Low).** Graphics in Windows Sandbox are slower; 3D programs may not run in it.

**ATT&CK:** T1611 Escape to Host

**Basis:** VERIFIED: Policy CSP WindowsSandbox AllowVGPU (0 not allowed, 1 allowed, default 1; Pro, Enterprise, Education; Windows 11 21H2 and later, Windows 10 2004 and later from revision 4950) and WindowsSandbox.admx of Windows 10 22H2
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowssandbox
- https://attack.mitre.org/techniques/T1611/

### EXEC-WMIC - WMIC command-line tool removed

**Risk.** wmic.exe starts processes, queries and changes the system locally and on other PCs, and is one of the most used built-in tools in intrusions. Microsoft has deprecated it and removed it from current Windows 11.

**What it does.** Removes the WMIC capability, so wmic.exe is no longer on the PC.

**Side effects (inferred).** Old scripts, installers and some hardware vendor tools call wmic.exe and fail without it. On Windows 11 24H2 and later it cannot be added back.

**Impact (Low).** Scripts and management tools that call wmic.exe fail; PowerShell (Get-CimInstance) does the same work.

**ATT&CK:** T1047 Windows Management Instrumentation

**Basis:** VERIFIED: Windows deprecated features list (WMIC deprecated, removed and no longer offered as a feature on demand on Windows 11 24H2 and later); WMIC removal from Windows (support.microsoft.com, September 2025: a feature on demand from 22H2, disabled by default from 23H2, removed on the upgrade to 25H2 and with the August 2026 update); INFERENCE: capability name
- https://learn.microsoft.com/en-us/windows/whats-new/deprecated-features
- https://support.microsoft.com/servicing/os/windows/docs/2025/09/windows-management-instrumentation-command-line-wmic-removal-from-windows
- https://attack.mitre.org/techniques/T1047/

### EXEC-VBSCRIPT - VBScript feature on demand removed

**Risk.** VBScript (vbscript.dll) runs .vbs droppers and legacy web and HTA content. Since Windows 11 24H2 it is an optional feature on demand that Microsoft is phasing out.

**What it does.** Removes the VBScript feature on demand, so vbscript.dll is no longer available to scripts, installers or apps.

**Side effects (verified).** .vbs files and legacy HTA or web content stop running, installers that use VBScript custom actions can fail, and Office VBA projects that reference VBScript (for example its RegExp object) can show errors. Adding it back from Optional features needs Windows Update or a feature source.

- https://techcommunity.microsoft.com/blog/windows-itpro-blog/vbscript-deprecation-timelines-and-next-steps/4148301

**Impact (Medium).** Installers with VBScript custom actions, .vbs logon scripts and Office VBA projects that reference VBScript can fail. Adding it back downloads it from Windows Update.

**ATT&CK:** T1059.005 Visual Basic; T1204.002 Malicious File

**Basis:** VERIFIED: VBScript deprecation timelines (feature on demand, pre-installed and on by default in every Windows 11 24H2, off by default around 2027, then removed; custom action and VBA impact) and Remove-WindowsCapability; INFERENCE: before 24H2 VBScript is part of Windows (the deprecation notice of October 2023 says it becomes a feature on demand in future releases)
- https://techcommunity.microsoft.com/blog/windows-itpro-blog/vbscript-deprecation-timelines-and-next-steps/4148301
- https://learn.microsoft.com/en-us/powershell/module/dism/remove-windowscapability
- https://attack.mitre.org/techniques/T1059/005/
- https://attack.mitre.org/techniques/T1204/002/

### EXEC-STOREAPPS - Store apps come from the Store, Windows or a known publisher

**Risk.** An app package can be installed from outside the Microsoft Store when it is signed, and registered from a plain folder in developer mode. Signed packages offered on look-alike download pages have been used to install loaders and ransomware.

**What it does.** Lists Store packages with how each was signed, and reports sideloaded, unsigned and developer-mode ones.

**Side effects (inferred).** Read-only here. Removing an app deletes the data it keeps for every user; Palisade cannot put the app back.

**Impact (None).** Read-only. The Running & Persistence tab lists every package with how it was signed; an app can be removed there (this cannot be undone from the journal).

**ATT&CK:** T1204.002 Malicious File; T1553.002 Code Signing

**Basis:** INFERENCE: the signature kind Windows records for a package (Store, System, Enterprise, Developer, None) and developer-mode registration as the signal; the reported abuse of signed packages offered outside the Store is described by Microsoft Threat Intelligence (December 2023), not read again for this version. VERIFIED (1.35.0): Signed packages offered outside the Store were abused: Several groups spread signed malicious MSIX packages through web pages
- https://www.microsoft.com/en-us/security/blog/2023/12/28/financially-motivated-threat-actors-misusing-app-installer/
- https://attack.mitre.org/techniques/T1204/002/
- https://attack.mitre.org/techniques/T1553/002/

### EXEC-IE11 - Internet Explorer 11 disabled as a standalone browser

**Risk.** Internet Explorer 11 gets security fixes only where Windows still supports it, and its engine is a frequent target of drive-by exploits. On the LTSC and LTSB editions the app still opens; on the others Microsoft disabled it in February 2023, and the policy keeps it disabled. Sites that need it keep working in Microsoft Edge IE mode.

**What it does.** Sets the policy that disables Internet Explorer 11 as a standalone browser and opens Microsoft Edge in its place.

**Side effects (inferred).** Shortcuts and programs that start iexplore.exe open Microsoft Edge instead. Sites that need Internet Explorer keep working in Edge IE mode, which this policy does not affect.

- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Low).** Starting iexplore.exe opens Microsoft Edge instead; with notification on, users are told why. IE mode in Edge is not affected.

**ATT&CK:** T1189 Drive-by Compromise; T1203 Exploitation for Client Execution

**Basis:** VERIFIED: inetres.admx on Windows 10 22H2 (the policy writes only NotifyDisableIEOptions 0, 1 or 2); Disable Internet Explorer 11 (the updates of each release; Microsoft Edge has to be installed); retirement FAQ (LTSC and LTSB editions keep the app); INFERENCE: CIS 18.10.34.1
- https://learn.microsoft.com/en-us/deployedge/edge-ie-disable-ie11
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge
- https://www.cisecurity.org/benchmark/microsoft_windows_desktop
- https://attack.mitre.org/techniques/T1189/
- https://attack.mitre.org/techniques/T1203/

### EXEC-EXPLORERPROT - File Explorer keeps DEP, heap termination and shell protocol protected mode

**Risk.** Three policies turn off protections of File Explorer: Data Execution Prevention, the end of Explorer when its heap is corrupted, and the protected mode of the shell protocol, which limits what a link opened from a web page or document can start. Each makes a crafted file, folder or link easier to exploit.

**What it does.** Keeps Data Execution Prevention, heap corruption termination and shell protocol protected mode on for File Explorer.

**Side effects (inferred).** None on a default PC, which has all three on. A very old shell extension that needs them off makes File Explorer close instead of running on.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-fileexplorer

**Impact (None).** No expected breakage: these are the Windows defaults. Old shell extensions that crash Explorer keep crashing it instead of running on.

**ATT&CK:** T1203 Exploitation for Client Execution; T1204.002 Malicious File

**Basis:** VERIFIED: Policy CSP FileExplorer (TurnOffDataExecutionPreventionForExplorer, TurnOffHeapTerminationOnCorruption); INFERENCE: CIS 18.10.28.2 to 18.10.28.4 and DISA Windows 10 STIG
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-fileexplorer
- https://www.cisecurity.org/benchmark/microsoft_windows_desktop
- https://attack.mitre.org/techniques/T1203/
- https://attack.mitre.org/techniques/T1204/002/

## Logging & Visibility

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| LOG-SBL | High | PowerShell script block logging on | T1059.001, T1027 | EnableScriptBlockLogging = 1 | Off (only suspicious blocks are auto-logged) | Low | Essential, Strict, Baseline |
| LOG-PSMODULE | Low | PowerShell module logging on | T1059.001 | EnableModuleLogging = 1 with ModuleNames * | Off | Low | Strict |
| LOG-CMDLINE | High | Process command lines included in event 4688 | T1059, T1218 | ProcessCreationIncludeCmdLine_Enabled = 1 | 0 | Low | Essential, Strict, Baseline |
| LOG-SCENOLEGACY | Low | Advanced audit policy overrides legacy categories | T1685.001 | SCENoApplyLegacyAuditPolicy = 1 (or not set) | Enabled (effective default on client computers) | Low | Essential, Strict, Baseline |
| LOG-AUD-ACCTLOGON | Medium | Audit: credential validation | T1110, T1078 | Credential Validation: Success and Failure | Varies by subcategory (Windows client defaults audit only a subset) | Low | Essential, Strict, Baseline |
| LOG-AUD-ACCTMGMT | Medium | Audit: account and group management | T1136.001, T1098 | Security Group Management: Success; User Account Management: Success and Failure | Varies by subcategory (Windows client defaults audit only a subset) | Low | Essential, Strict, Baseline |
| LOG-AUD-TRACKING | Medium | Audit: process creation and PnP | T1059, T1200 | Process Creation: Success; Plug and Play Events: Success | Varies by subcategory (Windows client defaults audit only a subset) | Low | Essential, Strict, Baseline |
| LOG-AUD-LOGON | Medium | Audit: logon, logoff, lockout and special logons | T1078, T1110, T1021 | Logon: Success and Failure; Logoff: Success; Account Lockout: Failure; Special Logon: Success; Other Logon/Logoff Events: Success and Failure; Group Membership: Success | Varies by subcategory (Windows client defaults audit only a subset) | Low | Essential, Strict, Baseline |
| LOG-AUD-OBJECT | Medium | Audit: removable storage, shares and other object access | T1052, T1039, T1053.005 | Removable Storage: Success and Failure; Other Object Access Events: Success and Failure; Detailed File Share: Failure; File Share: Success and Failure | Varies by subcategory (Windows client defaults audit only a subset) | Low | Essential, Strict, Baseline |
| LOG-AUD-POLICY | Medium | Audit: audit, authentication and firewall policy changes | T1685.001, T1686.003 | Audit Policy Change: Success; Authentication Policy Change: Success; Authorization Policy Change: Success; MPSSVC Rule-Level Policy Change: Success and Failure | Varies by subcategory (Windows client defaults audit only a subset) | Low | Essential, Strict, Baseline |
| LOG-AUD-PRIV | Medium | Audit: sensitive privilege use | T1134 | Sensitive Privilege Use: Success and Failure | Varies by subcategory (Windows client defaults audit only a subset) | Low | Essential, Strict, Baseline |
| LOG-AUD-SYSTEM | Medium | Audit: system integrity and security extensions | T1543.003, T1547.002, T1685.005 | Security State Change: Success; Security System Extension: Success; System Integrity: Success and Failure; Other System Events: Success and Failure; IPsec Driver: Success and Failure | Varies by subcategory (Windows client defaults audit only a subset) | Low | Essential, Strict, Baseline |
| LOG-SIZESEC | Medium | Security event log at least 192 MB | T1685.005 | Maximum size >= 196,608 KB | 20,480 KB | Low | Essential, Strict |
| LOG-SIZESYS | Low | System and Application logs at least 32 MB | T1685.005 | Maximum size >= 32,768 KB | 20,480 KB | Low | Essential, Strict |
| LOG-SIZEPS | Low | PowerShell Operational log at least 64 MB | T1059.001, T1685.005 | Maximum size >= 65,536 KB | 15,360 KB | Low | Strict |
| LOG-SIZEWMI | Low | WMI-Activity Operational log at least 16 MB | T1546.003, T1685.005 | Maximum size >= 16,384 KB | 1,028 KB | Low | Strict |
| LOG-SYSMON | Info | Sysmon telemetry present | T1059, T1055 | Sysmon installed with a maintained config | Not installed | None |  |
| LOG-MININT | Critical | MiniNt key absent (event logging not suppressed) | T1685.001 | Key absent | Absent | None |  |
| LOG-AUTOLOGGER | High | Event Log and Defender autologger sessions enabled | T1685.001 | Start = 1 for EventLog-Application, EventLog-System, EventLog-Security, DefenderApiLogger and DefenderAuditLogger | 1 | None | Essential, Strict |
| LOG-PS7SBL | High | PowerShell 7 script block logging on | T1059.001, T1027 | PowerShellCore EnableScriptBlockLogging = 1 | Off (only suspicious blocks are auto-logged) | Low | Essential, Strict |
| LOG-TASKSCHED | Medium | Task Scheduler history (operational log) on | T1053.005 | Microsoft-Windows-TaskScheduler/Operational enabled | Off on client Windows (Task Scheduler shows "Enable All Tasks History") | Low | Essential, Strict |
| LOG-CHANNELS | Medium | Event logs that record attack activity are not switched off | T1685.001 | No findings | n/a | None |  |
| LOG-CLEARED | Medium | No event log was cleared | T1685.005 | No findings | n/a | None |  |
| LOG-DNSCLIENT | Low | DNS client log (operational) on | T1071.004, T1568 | Microsoft-Windows-DNS-Client/Operational enabled | Off | Low | Strict |
| LOG-USBDEVICES | Low | Device connection log (DriverFrameworks-UserMode) on | T1091, T1052.001, T1200 | Microsoft-Windows-DriverFrameworks-UserMode/Operational enabled | Off | Low | Strict |
| LOG-PRINTSVC | Low | Print service log (operational) on | T1547.012, T1068 | Microsoft-Windows-PrintService/Operational enabled | Off | Low | Strict |
| LOG-AUD-WFP | Medium | Audit: blocked network connections (Filtering Platform Connection) | T1686.003, T1046 | Filtering Platform Connection: Failure | No Auditing | Low | Strict |
| LOG-PSTRANSCRIPT | Low | PowerShell transcription on | T1059.001 | EnableTranscripting = 1 | Off | Low |  |

### LOG-SBL - PowerShell script block logging on

**Risk.** Script block logging (event 4104) records deobfuscated PowerShell as it executes. It is the primary source for PowerShell detections.

**What it does.** Turns on PowerShell script block logging (event 4104).

**Side effects (verified).** The content of scripts and commands PowerShell runs is recorded, which grows the PowerShell Operational log and can capture secrets in scripts; Microsoft recommends Protected Event Logging beyond diagnostics.

- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows

**Impact (Low).** Increases PowerShell Operational log volume.

**Quick toggle:** PowerShell script block logging on

**ATT&CK:** T1059.001 PowerShell; T1027 Obfuscated Files or Information

**Basis:** INFERENCE: PowerShell Group Policy ScriptBlockLogging
- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows
- https://attack.mitre.org/techniques/T1059/001/
- https://attack.mitre.org/techniques/T1027/

### LOG-PSMODULE - PowerShell module logging on

**Risk.** Module logging (event 4103) records pipeline execution details, including parameter values.

**What it does.** Turns on PowerShell module logging for all modules (event 4103).

**Side effects (inferred).** Pipeline details are logged for every module, which is noisy on admin and automation machines and can record parameter values.

**Impact (Low).** Noticeable log volume on admin workstations.

**ATT&CK:** T1059.001 PowerShell

**Basis:** INFERENCE: PowerShell Group Policy ModuleLogging
- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows
- https://attack.mitre.org/techniques/T1059/001/

### LOG-CMDLINE - Process command lines included in event 4688

**Risk.** Without command lines, process-creation auditing shows only image names, which is useless for detecting LOLBin abuse.

**What it does.** Adds the full command line to process creation events (4688).

**Side effects (verified).** Command lines are stored in plain text in the Security log and can include passwords or tokens; anyone who can read Security events can see them.

- https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing

**Impact (Low).** Command lines can contain secrets; restrict Security log access.

**Quick toggle:** Process command-line auditing on

**ATT&CK:** T1059 Command and Scripting Interpreter; T1218 System Binary Proxy Execution

**Basis:** INFERENCE: "Include command line in process creation events" policy
- https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-process-creation
- https://attack.mitre.org/techniques/T1059/
- https://attack.mitre.org/techniques/T1218/

### LOG-SCENOLEGACY - Advanced audit policy overrides legacy categories

**Risk.** If this is turned off, legacy category-level audit settings can silently override the subcategory settings below, which an attacker or a stale GPO can use to switch auditing off.

**What it does.** Makes advanced audit subcategory settings take precedence over the legacy audit categories.

**Side effects (inferred).** Nothing visible; legacy category settings applied later no longer silently replace the detailed audit policy.

**Impact (Low).** No expected breakage.

**ATT&CK:** T1685.001 Disable or Modify Windows Event Log

**Basis:** VERIFIED: Microsoft Learn security policy reference (effective default Enabled on client computers)
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/audit-force-audit-policy-subcategory-settings-to-override
- https://attack.mitre.org/techniques/T1685/001/

### LOG-AUD-ACCTLOGON - Audit: credential validation

**Risk.** Credential validation events (4776) show password spraying and NTLM authentication against local accounts.

**What it does.** Audits credential validation, success and failure.

**Side effects (inferred).** Adds Security log events for credential checks (event 4776 and related); volume is low on most workstations.

**Impact (Low).** Increases Security log volume. Size the Security log accordingly.

**ATT&CK:** T1110 Brute Force; T1078 Valid Accounts

**Basis:** VERIFIED: subcategory GUIDs per MS-GPAC and Ntsecapi auditing constants; levels follow CIS and, where it has the subcategory, the Microsoft baseline (Sensitive Privilege Use: CIS; the baseline 25H2 has Success alone)
- https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpac/77878370-0712-47cd-997d-b07053429f6d
- https://learn.microsoft.com/en-us/windows/win32/secauthz/auditing-constants
- https://attack.mitre.org/techniques/T1110/
- https://attack.mitre.org/techniques/T1078/

### LOG-AUD-ACCTMGMT - Audit: account and group management

**Risk.** Account and group change events (4720, 4732...) catch backdoor accounts and privilege grants.

**What it does.** Audits changes to user accounts, groups and security groups.

**Side effects (inferred).** Low volume: events appear when accounts or group memberships change.

**Impact (Low).** Increases Security log volume. Size the Security log accordingly.

**ATT&CK:** T1136.001 Local Account; T1098 Account Manipulation

**Basis:** VERIFIED: subcategory GUIDs per MS-GPAC and Ntsecapi auditing constants; levels follow CIS and, where it has the subcategory, the Microsoft baseline (Sensitive Privilege Use: CIS; the baseline 25H2 has Success alone)
- https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpac/77878370-0712-47cd-997d-b07053429f6d
- https://learn.microsoft.com/en-us/windows/win32/secauthz/auditing-constants
- https://attack.mitre.org/techniques/T1136/001/
- https://attack.mitre.org/techniques/T1098/

### LOG-AUD-TRACKING - Audit: process creation and PnP

**Risk.** Process creation (4688) is the backbone of endpoint detection when no EDR or Sysmon is present. PnP events record device insertion.

**What it does.** Audits process creation (4688) and Plug and Play device connections (6416).

**Side effects (verified).** Microsoft rates the volume of process creation as medium to high, depending on how many programs start; build machines and script-heavy systems produce most.

- https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing

**Impact (Low).** Increases Security log volume. Size the Security log accordingly.

**ATT&CK:** T1059 Command and Scripting Interpreter; T1200 Hardware Additions

**Basis:** VERIFIED: subcategory GUIDs per MS-GPAC and Ntsecapi auditing constants; levels follow CIS and, where it has the subcategory, the Microsoft baseline (Sensitive Privilege Use: CIS; the baseline 25H2 has Success alone)
- https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpac/77878370-0712-47cd-997d-b07053429f6d
- https://learn.microsoft.com/en-us/windows/win32/secauthz/auditing-constants
- https://attack.mitre.org/techniques/T1059/
- https://attack.mitre.org/techniques/T1200/

### LOG-AUD-LOGON - Audit: logon, logoff, lockout and special logons

**Risk.** Logon events (4624, 4625, 4672) are required to trace lateral movement and brute force. The lockout itself (4740) is written by LOG-AUD-ACCTMGMT.

**What it does.** Audits logon, logoff, account lockout, special logons, group membership and other logon events.

**Side effects (inferred).** Machines with many network logons (file sharing, Remote Desktop, services) fill the Security log faster, so size it accordingly.

**Impact (Low).** Increases Security log volume. Size the Security log accordingly.

**ATT&CK:** T1078 Valid Accounts; T1110 Brute Force; T1021 Remote Services

**Basis:** VERIFIED: subcategory GUIDs per MS-GPAC and Ntsecapi auditing constants; levels follow CIS and, where it has the subcategory, the Microsoft baseline (Sensitive Privilege Use: CIS; the baseline 25H2 has Success alone)
- https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpac/77878370-0712-47cd-997d-b07053429f6d
- https://learn.microsoft.com/en-us/windows/win32/secauthz/auditing-constants
- https://attack.mitre.org/techniques/T1078/
- https://attack.mitre.org/techniques/T1110/
- https://attack.mitre.org/techniques/T1021/

### LOG-AUD-OBJECT - Audit: removable storage, shares and other object access

**Risk.** Covers removable-media file access, share access and "Other Object Access" (scheduled task create/modify 4698-4702).

**What it does.** Audits removable storage access, file share access, detailed share failures and other object access events.

**Side effects (verified).** Copying many files to USB drives creates many events. Detailed share auditing is low volume on workstations but high on file servers.

- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-detailed-file-share

**Impact (Low).** Increases Security log volume. Size the Security log accordingly.

**ATT&CK:** T1052 Exfiltration Over Physical Medium; T1039 Data from Network Shared Drive; T1053.005 Scheduled Task

**Basis:** VERIFIED: subcategory GUIDs per MS-GPAC and Ntsecapi auditing constants; levels follow CIS and, where it has the subcategory, the Microsoft baseline (Sensitive Privilege Use: CIS; the baseline 25H2 has Success alone)
- https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpac/77878370-0712-47cd-997d-b07053429f6d
- https://learn.microsoft.com/en-us/windows/win32/secauthz/auditing-constants
- https://attack.mitre.org/techniques/T1052/
- https://attack.mitre.org/techniques/T1039/
- https://attack.mitre.org/techniques/T1053/005/

### LOG-AUD-POLICY - Audit: audit, authentication and firewall policy changes

**Risk.** Policy change events catch attackers disabling auditing (4719), granting user rights (4704) or changing firewall rules (MPSSVC).

**What it does.** Audits changes to audit, authentication, authorization (user rights) and firewall rule policy.

**Side effects (verified).** Medium volume, and high where programs adjust privileges all the time: event 4703 can flood the log on Windows 10 and 11 where management agents such as Configuration Manager run, and Microsoft then advises against auditing Authorization Policy Change. Software that adds or removes firewall rules logs more too.

- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-authorization-policy-change

**Impact (Low).** Increases Security log volume. Size the Security log accordingly.

**ATT&CK:** T1685.001 Disable or Modify Windows Event Log; T1686.003 Windows Host Firewall

**Basis:** VERIFIED: subcategory GUIDs per MS-GPAC and Ntsecapi auditing constants; levels follow CIS and, where it has the subcategory, the Microsoft baseline (Sensitive Privilege Use: CIS; the baseline 25H2 has Success alone)
- https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpac/77878370-0712-47cd-997d-b07053429f6d
- https://learn.microsoft.com/en-us/windows/win32/secauthz/auditing-constants
- https://attack.mitre.org/techniques/T1685/001/
- https://attack.mitre.org/techniques/T1686/003/

### LOG-AUD-PRIV - Audit: sensitive privilege use

**Risk.** Sensitive privilege use (4673/4674) surfaces SeDebug and SeTcb usage.

**What it does.** Audits use of sensitive privileges (events 4673 and 4674).

**Side effects (inferred).** Microsoft rates the volume as high: some apps exercise privileges constantly, so the Security log may roll over sooner.

**Impact (Low).** Increases Security log volume. Size the Security log accordingly.

**ATT&CK:** T1134 Access Token Manipulation

**Basis:** VERIFIED: subcategory GUIDs per MS-GPAC and Ntsecapi auditing constants; levels follow CIS and, where it has the subcategory, the Microsoft baseline (Sensitive Privilege Use: CIS; the baseline 25H2 has Success alone)
- https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpac/77878370-0712-47cd-997d-b07053429f6d
- https://learn.microsoft.com/en-us/windows/win32/secauthz/auditing-constants
- https://attack.mitre.org/techniques/T1134/

### LOG-AUD-SYSTEM - Audit: system integrity and security extensions

**Risk.** Captures security system extensions (4697 service installs, LSA packages), integrity failures and security state changes.

**What it does.** Audits system integrity, security state changes, security system extensions and other system events.

**Side effects (inferred).** Low volume. It adds events for new services and security packages, and for the IPsec driver (more where IPsec is used); integrity failures are recorded by default already.

**Impact (Low).** Increases Security log volume. Size the Security log accordingly.

**ATT&CK:** T1543.003 Windows Service; T1547.002 Authentication Package; T1685.005 Clear Windows Event Logs

**Basis:** VERIFIED: subcategory GUIDs per MS-GPAC and Ntsecapi auditing constants; levels follow CIS and, where it has the subcategory, the Microsoft baseline (Sensitive Privilege Use: CIS; the baseline 25H2 has Success alone)
- https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpac/77878370-0712-47cd-997d-b07053429f6d
- https://learn.microsoft.com/en-us/windows/win32/secauthz/auditing-constants
- https://attack.mitre.org/techniques/T1543/003/
- https://attack.mitre.org/techniques/T1547/002/
- https://attack.mitre.org/techniques/T1685/005/

### LOG-SIZESEC - Security event log at least 192 MB

**Risk.** A 20 MB Security log rolls over in hours on a busy host, so the evidence is gone before anyone looks.

**What it does.** Sets the Security log maximum size to at least 192 MB.

**Side effects (inferred).** Uses up to that much disk, and older events stay longer before being overwritten.

**Impact (Low).** Uses more disk.

**ATT&CK:** T1685.005 Clear Windows Event Logs

**Basis:** INFERENCE: CIS event log size recommendations. VERIFIED (1.35.0): The Microsoft security baseline (25H2) sets exactly 196608 KB
- https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings
- https://attack.mitre.org/techniques/T1685/005/

### LOG-SIZESYS - System and Application logs at least 32 MB

**Risk.** Larger System/Application logs keep service-install (7045) and application-crash history long enough to investigate.

**What it does.** Sets the System and Application logs to at least 32 MB.

**Side effects (inferred).** Uses a little more disk, and older events stay longer.

**Impact (Low).** Uses more disk.

**ATT&CK:** T1685.005 Clear Windows Event Logs

**Basis:** INFERENCE: CIS event log size recommendations. VERIFIED (1.35.0): Microsoft baseline: 32768 KB for Application and System
- https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings
- https://attack.mitre.org/techniques/T1685/005/

### LOG-SIZEPS - PowerShell Operational log at least 64 MB

**Risk.** Script block logging fills the default 15 MB PowerShell log quickly.

**What it does.** Sets the PowerShell Operational log to at least 64 MB.

**Side effects (inferred).** Uses a little more disk, and script block events stay longer.

**Impact (Low).** Uses more disk.

**ATT&CK:** T1059.001 PowerShell; T1685.005 Clear Windows Event Logs

**Basis:** INFERENCE: operational sizing guidance
- https://attack.mitre.org/techniques/T1059/001/
- https://attack.mitre.org/techniques/T1685/005/

### LOG-SIZEWMI - WMI-Activity Operational log at least 16 MB

**Risk.** Event 5861 of this log records each new permanent WMI event subscription, in any namespace: the trace a WMI backdoor leaves. At its default 1 MB the log held about one day on the Windows 11 test PC, so the event is gone before anyone looks.

**What it does.** Sets the WMI-Activity Operational log to at least 16 MB.

**Side effects (inferred).** The log keeps WMI subscription events (5861) for about two weeks rather than a day (an estimate from the test PC), and uses up to 16 MB of disk.

**Impact (Low).** Uses more disk.

**ATT&CK:** T1546.003 Windows Management Instrumentation Event Subscription; T1685.005 Clear Windows Event Logs

**Basis:** INFERENCE: measured on the Windows 11 test PC (1 MB, 1,310 records, about one day); event 5861 per the event definitions of the provider Microsoft-Windows-WMI-Activity in Windows; LOG-CHANNELS keeps the log on
- https://learn.microsoft.com/en-us/windows/win32/wmisdk/tracing-wmi-activity
- https://attack.mitre.org/techniques/T1546/003/
- https://attack.mitre.org/techniques/T1685/005/

### LOG-SYSMON - Sysmon telemetry present

**Risk.** Sysmon adds process, network, image-load and registry telemetry that native auditing lacks. Palisade reports only whether it is present.

**What it does.** Checks whether Sysmon is installed and running.

**Side effects (inferred).** Informational. Installing Sysmon adds a driver and an event volume that depends on its configuration.

**Impact (None).** Informational. Windows 11 has Sysmon as an optional feature from the update of February 24, 2026 on (KB5077241, 26100.7922 and 26200.7922), off by default (Enable-WindowsOptionalFeature -Online -FeatureName Sysmon, then sysmon -i). Remove the download from Sysinternals first: the two do not run beside each other.

**ATT&CK:** T1059 Command and Scripting Interpreter; T1055 Process Injection

**Basis:** INFERENCE: Sysmon service/driver names; VERIFIED: How to enable Sysmon (the optional feature, off by default, and that the standalone version has to go first)
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon
- https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- https://attack.mitre.org/techniques/T1059/
- https://attack.mitre.org/techniques/T1055/

### LOG-MININT - MiniNt key absent (event logging not suppressed)

**Risk.** Creating HKLM\SYSTEM\CurrentControlSet\Control\MiniNt makes Windows treat itself as WinPE after the next restart, and the Event Log service stops writing events. A normal installation never has this key.

**What it does.** Checks for the MiniNt key, which makes Windows behave like WinPE and stops event logging.

**Side effects (inferred).** Read-only. Deleting the key needs a restart; find out who created it.

**Impact (None).** Read-only. Delete the key, restart, and find out who created it (registry auditing, Sysmon event 12).

**ATT&CK:** T1685.001 Disable or Modify Windows Event Log

**Basis:** INFERENCE: MITRE ATT&CK T1685.001 and CAR-2022-03-001 (MiniNt key creation disables event logging after a reboot); wevtsvc.dll of Windows 11 26H2 names the key
- https://car.mitre.org/analytics/CAR-2022-03-001
- https://attack.mitre.org/techniques/T1685/001/

### LOG-AUTOLOGGER - Event Log and Defender autologger sessions enabled

**Risk.** Setting Start = 0 on the EventLog-* autologger sessions stops those logs from being written after the next restart, without touching the Event Log service or the audit policy. The same value on DefenderApiLogger and DefenderAuditLogger silences the trace sessions that record Defender activity.

**What it does.** Makes sure the Event Log autologger sessions for Application, System and Security are enabled.

**Side effects (inferred).** Nothing visible once fixed; a restart is needed for the change to apply.

**Impact (None).** Restart required for a change to take effect.

**ATT&CK:** T1685.001 Disable or Modify Windows Event Log

**Basis:** VERIFIED: MITRE ATT&CK T1685.001 (autologger Start value); INFERENCE: default value 1 (read on Windows 10 22H2 and Windows 11 24H2); the Defender sessions after the SigmaHQ rule on disabled autologger sessions, a missing Defender session reads as Info. VERIFIED (1.35.0): Start 1 = session starts at next restart, 0 = not: As stated
- https://learn.microsoft.com/en-us/windows/win32/etw/configuring-and-starting-an-autologger-session
- https://attack.mitre.org/techniques/T1685/001/

### LOG-PS7SBL - PowerShell 7 script block logging on

**Risk.** PowerShell 7 (pwsh.exe) has its own policy key, so turning on script block logging for Windows PowerShell does not cover it. An attacker who finds pwsh.exe installed can run code that LOG-SBL never records.

**What it does.** Turns on script block logging for PowerShell 7 (pwsh.exe) through its own policy key.

**Side effects (verified).** Script content run by PowerShell 7 is written to the PowerShellCore/Operational log (event 4104), which grows that log and can capture secrets in scripts. Windows only shows these events once the PowerShell 7 event provider is registered with RegisterManifest.ps1.

- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows

**Impact (Low).** Increases PowerShellCore/Operational log volume; run RegisterManifest.ps1 from the PowerShell 7 folder if that log is missing.

**Quick toggle:** PowerShell 7 script block logging on

**ATT&CK:** T1059.001 PowerShell; T1027 Obfuscated Files or Information

**Basis:** VERIFIED: about_Logging_Windows (PowerShellCore policy key, PowerShellCore/Operational log, event provider registration)
- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows
- https://attack.mitre.org/techniques/T1059/001/
- https://attack.mitre.org/techniques/T1027/

### LOG-TASKSCHED - Task Scheduler history (operational log) on

**Risk.** Scheduled tasks are a top persistence and lateral-movement tool. With the Task Scheduler operational log off there is no record of which task ran, when, or what it started.

**What it does.** Turns on the Task Scheduler operational log, the history shown in Task Scheduler.

**Side effects (inferred).** Every task start, action and result is logged, a busy but small log that overwrites itself when full. The History tab in Task Scheduler fills in again.

- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil

**Impact (Low).** Adds a small, busy log (default 10 MB, overwritten as it fills).

**Quick toggle:** Task Scheduler history on

**ATT&CK:** T1053.005 Scheduled Task

**Basis:** VERIFIED: wevtutil set-log /e enables or disables a log; INFERENCE: the log is disabled by default on client editions
- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil
- https://attack.mitre.org/techniques/T1053/005/

### LOG-CHANNELS - Event logs that record attack activity are not switched off

**Risk.** Switching off a log such as PowerShell/Operational, WMI-Activity or the Remote Desktop logs with one wevtutil command removes the record of what an attacker does next, without stopping the Event Log service or touching the audit policy.

**What it does.** Lists every event log with whether it records, and flags a log that records attack activity and has been switched off.

**Side effects (inferred).** Nothing changes from the check itself. Switching a log back on from its row records new events from then on; what was not recorded while it was off cannot be recovered.

- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil

**Impact (None).** Read-only. Every event log is listed on the Running & Persistence tab (kind EventLog), where each can be switched on or off with journaling.

**ATT&CK:** T1685.001 Disable or Modify Windows Event Log

**Basis:** VERIFIED: wevtutil set-log /e enables or disables a log; INFERENCE: which logs record attack activity, and that Windows 10 and 11 write them by default (read on Windows 10 22H2)
- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil
- https://attack.mitre.org/techniques/T1685/001/

### LOG-CLEARED - No event log was cleared

**Risk.** Clearing the Security log, or any other, removes the record of what an attacker did before. Windows writes one event when it happens: 1102 in the Security log, 104 in the System log. They stay until the log overwrites them.

**What it does.** Lists the times an event log was cleared, from event 1102 in the Security log and 104 in the System log.

**Side effects (inferred).** Read-only. Reading the Security log needs an elevated Palisade; the events stay until the log overwrites them, so an old clearing may be gone from the list.

**Impact (None).** Read-only. Each time a log was cleared is listed on the Running & Persistence tab (kind Log cleared), with when and by which account.

**ATT&CK:** T1685.005 Clear Windows Event Logs

**Basis:** VERIFIED: event 1102 (The audit log was cleared, Microsoft Learn) and MITRE ATT&CK T1685.005; INFERENCE: event 104 of the Event Log provider in the System log
- https://attack.mitre.org/techniques/T1685/005/
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102

### LOG-DNSCLIENT - DNS client log (operational) on

**Risk.** Malware finds its servers by name. With the DNS client operational log on, the names this PC looked up, and when, are on record for an investigation; without it, they are nowhere on the PC.

**What it does.** Turns on the DNS client operational log, which records the names this PC looks up.

**Side effects (inferred).** A busy log that overwrites itself within minutes at its default size unless that size is raised. Anyone who can read the event logs can see which sites and servers the PC contacted.

- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil

**Impact (Low).** A busy log: at its default 1 MB it holds only the most recent lookups, so raise its size for a longer history. It records every name looked up, which shows where users browse.

**Quick toggle:** DNS client log on

**ATT&CK:** T1071.004 DNS; T1568 Dynamic Resolution

**Basis:** VERIFIED: wevtutil set-log /e enables or disables a log; INFERENCE: what the log records, and that it is off by default (read on Windows 10 22H2)
- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil
- https://attack.mitre.org/techniques/T1071/004/
- https://attack.mitre.org/techniques/T1568/

### LOG-USBDEVICES - Device connection log (DriverFrameworks-UserMode) on

**Risk.** USB drives and other devices are a way in and a way out. The DriverFrameworks-UserMode operational log records devices whose driver runs in user mode, which the System log does not show for every device. It does not cover every device: event 6416 (LOG-AUD-TRACKING) does.

**What it does.** Turns on the DriverFrameworks-UserMode operational log, which records devices whose driver runs in user mode being connected.

**Side effects (inferred).** Nothing visible changes: a small log fills as devices are connected and removed.

- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil

**Impact (Low).** A small log (default 1 MB) that grows only when devices come and go.

**Quick toggle:** Device connection log on

**ATT&CK:** T1091 Replication Through Removable Media; T1052.001 Exfiltration over USB; T1200 Hardware Additions

**Basis:** VERIFIED: wevtutil set-log /e enables or disables a log; INFERENCE: what the log records, and that it is off by default (read on Windows 10 22H2)
- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil
- https://attack.mitre.org/techniques/T1091/
- https://attack.mitre.org/techniques/T1052/001/
- https://attack.mitre.org/techniques/T1200/

### LOG-PRINTSVC - Print service log (operational) on

**Risk.** Printer drivers have been a way to run code as SYSTEM (PrintNightmare). The PrintService operational log records printer drivers and printers being added, which is how such an attack shows; it also records print jobs.

**What it does.** Turns on the PrintService operational log, which records printer drivers and printers being added and every print job.

**Side effects (inferred).** Nothing visible changes. The log holds who printed when and on which printer, and the names of the documents only where the policy "Allow job name in event logs" is on.

- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil

**Impact (Low).** A small log (default 1 MB). It records who printed, when and on which printer. The name of the document is left out unless the policy "Allow job name in event logs" is on. Every signed-in user can read it.

**Quick toggle:** Print service log on

**ATT&CK:** T1547.012 Print Processors; T1068 Exploitation for Privilege Escalation

**Basis:** VERIFIED: wevtutil set-log /e enables or disables a log; INFERENCE: what the log records, and that it is off by default (read on Windows 10 22H2)
- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil
- https://attack.mitre.org/techniques/T1547/012/
- https://attack.mitre.org/techniques/T1068/

### LOG-AUD-WFP - Audit: blocked network connections (Filtering Platform Connection)

**Risk.** Failure events of Filtering Platform Connection record a connection that the firewall blocked with the program and both addresses (5157), and a program that was kept from accepting connections (5031), which shows blocked command-and-control traffic.

**What it does.** Audits connections that the Windows Filtering Platform blocked (Filtering Platform Connection, Failure).

**Side effects (verified).** Every blocked connection writes event 5157 to the Security log, which can be many events a minute on a PC on a busy network; the log rolls over sooner unless it is made bigger.

- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-filtering-platform-connection

**Impact (Low).** On a PC that blocks a lot of inbound traffic this fills the Security log quickly. Size the Security log accordingly (LOG-SIZESEC).

**ATT&CK:** T1686.003 Windows Host Firewall; T1046 Network Service Discovery

**Basis:** VERIFIED: Audit Filtering Platform Connection (workstations: Failure yes; failure events are much more important than success events); subcategory GUID per Ntsecapi auditing constants
- https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-filtering-platform-connection
- https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpac/77878370-0712-47cd-997d-b07053429f6d
- https://attack.mitre.org/techniques/T1686/003/
- https://attack.mitre.org/techniques/T1046/

### LOG-PSTRANSCRIPT - PowerShell transcription on

**Risk.** A transcript records each PowerShell session as it ran: the commands typed or sent and what they printed, including sessions started by scripts and remote sessions. Script block logging records the code; the transcript also records its output.

**What it does.** Turns on PowerShell transcription, which writes each session with its commands and output to a text file.

**Side effects (verified).** Every PowerShell session, including those of scripts and installers, writes a transcript into the Documents folder of the user who runs it; the files keep growing, and anything typed at a prompt, passwords included, ends up in them. Where Controlled folder access is on, Defender blocks those writes (event 1123, with a notification) and no transcript is kept until an output directory outside the protected folders is set.

- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings

**Impact (Low).** Every PowerShell session writes a text file, into the Documents folder of the user unless an output directory is set; the files grow over time and hold whatever was typed, including secrets typed at a prompt. With Controlled folder access on (AV-CFA), Defender blocks those writes to Documents and keeps no transcript, so set an output directory outside the protected folders first; for that reason no profile turns it on.

**ATT&CK:** T1059.001 PowerShell

**Basis:** VERIFIED: about_Group_Policy_Settings (Turn on PowerShell Transcription); VERIFIED on the Windows 10 22H2 test PC: with Controlled folder access on and no output directory, powershell.exe wrote no transcript and Defender logged event 1123 for Documents, while with an output directory under C:\Windows\Temp the transcript was written; INFERENCE: DISA Windows 10 STIG WN10-CC-000327 (V-252896) and CIS 18.10.86.2
- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings
- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows
- https://public.cyber.mil/stigs/downloads/
- https://attack.mitre.org/techniques/T1059/001/

## Platform & Boot Integrity

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| PLAT-SECUREBOOT | High | UEFI Secure Boot enabled | T1542.003, T1542.001 | Secure Boot on | Windows 11 requires a PC that is capable of it; whether it is on is the choice of the maker | None |  |
| PLAT-TPM | Medium | TPM present and ready | T1542 | TPM 2.0 enabled and activated | Required by Windows 11 | None |  |
| PLAT-VBS | Medium | Virtualization-based security running | T1003.001, T1068 | VirtualizationBasedSecurityStatus = 2 (running) | Running on many new Windows 11 devices | None |  |
| PLAT-HVCI | High | Memory integrity (HVCI) enabled | T1068, T1014, T1543.003 | HypervisorEnforcedCodeIntegrity Enabled = 1 and running | On for many new Windows 11 installs on capable hardware | Medium | Strict |
| PLAT-CG | High | Credential Guard running | T1003.001, T1550.002, T1550.003 | LsaCfgFlags = 1 or 2 and running, or not set and running by default | On by default from Windows 11 22H2 on Enterprise/Education devices that meet the requirements (Microsoft's overview says domain-joined) | Medium | Strict |
| PLAT-VDB | High | Microsoft vulnerable driver blocklist enabled | T1068, T1014 | VulnerableDriverBlocklistEnable = 1 | On by default from Windows 11 22H2 | Low | Essential, Strict |
| PLAT-SAC | Info | Smart App Control state | T1204.002 | On (1) where usable | Evaluation on clean installs | None |  |
| PLAT-BCD | Critical | Boot configuration not weakened (signing, debug, recovery) | T1553.006, T1014, T1542, T1490 | testsigning/nointegritychecks/debug not set; recovery enabled; boot status policy not IgnoreAllFailures | Not set / recovery enabled | None |  |
| PLAT-MITIGATIONS | High | System-wide exploit mitigations not disabled | T1211, T1068 | No system mitigation set to OFF | NOTSET/ON | None |  |
| PLAT-SEHOP | Low | SEHOP enabled | T1211 | DisableExceptionChainValidation = 0 | Not set: on for 64-bit programs only | Low | Essential, Strict, Baseline |
| PLAT-APPCONTROL | Info | Application control (App Control for Business / AppLocker) | T1204.002, T1218 | An enforced App Control or AppLocker policy | None | None |  |
| PLAT-SBCERT | High | Secure Boot trusts the 2023 Microsoft certificates | T1542.003 | UEFICA2023Status = Updated, and UEFICA2023Error absent or 0 | Rolled out by Windows Update in phases; some devices need an OEM firmware update first | None |  |
| PLAT-SBOPTOUT | Medium | Windows is not kept from updating the Secure Boot certificates | T1542.003 | HighConfidenceOptOut absent or 0 | Not set: in the automatic rollout | Medium | Strict |
| PLAT-REFSREMOVABLE | Low | ReFS volumes on removable disks are not mounted | T1091 | RefsRemovableDeviceMountPolicy = 2 (block) | Not set: 1, audit only; Microsoft announced blocking as the default for January 2027 | Low | Strict |
| PLAT-DMA | Medium | Kernel DMA Protection blocks incompatible external devices | T1200 | DeviceEnumerationPolicy = 0 (block all incompatible devices) | 1: incompatible devices start only after sign-in or unlock | Medium | Strict, Baseline |
| PLAT-SPECEXEC | High | Spectre/Meltdown kernel mitigations not disabled | T1212, T1068 | FeatureSettingsOverride bits 0 and 1 clear (or the values absent) | Absent: the default mitigations; some more need a value (KB4073119) | None |  |
| PLAT-CLFS | Medium | Common log files are checked before Windows reads them | T1068 | ClfsAuthenticationChecking absent or 1, and the driver enforces or learns (Mode 0 or 1) | Not set: the setting of the PC, which starts by learning; Windows can turn it off | Low | Essential, Strict |
| PLAT-WINRETRUST | Medium | BitLocker does not open the drive for the recovery environment | T1006, T1200 | DisableWinRETrust = 1 | Not set: the recovery environment is trusted | High |  |
| PLAT-SECSVC | Medium | Configured VBS security services are running | T1068, T1014, T1542 | Every service from 3 to 7 in SecurityServicesConfigured is also in SecurityServicesRunning (Credential Guard and memory integrity have checks of their own) | None configured on most PCs | None |  |
| PLAT-BLPIN | Medium | BitLocker asks for a PIN before Windows starts (TPM+PIN) | T1006, T1200 | OS drive has a TPM And PIN (or TPM And PIN And Startup Key) protector | TPM only | None |  |
| PLAT-AMT | Medium | Intel AMT local management service (LMS) off | T1068, T1219, T1542.002 | LMS Disabled and stopped, nothing listening on the Intel AMT ports (16992 to 16995, 623, 664); AMT unprovisioned first where it is provisioned | Installed with the Intel Management Engine software: Automatic, running | Low | Strict |

### PLAT-SECUREBOOT - UEFI Secure Boot enabled

**Risk.** Secure Boot stops unsigned bootloaders and bootkits (BlackLotus-class) from loading before the OS and its defenses.

**What it does.** Checks that UEFI Secure Boot is on.

**Side effects (inferred).** Read-only. Turning it on in firmware can stop unsigned boot loaders, some dual-boot setups and old option ROMs from loading.

**Impact (None).** Read-only. Enable in UEFI firmware settings.

**ATT&CK:** T1542.003 Bootkit; T1542.001 System Firmware

**Basis:** INFERENCE: SecureBoot\State UEFISecureBootEnabled value
- https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-secure-boot
- https://attack.mitre.org/techniques/T1542/003/
- https://attack.mitre.org/techniques/T1542/001/

### PLAT-TPM - TPM present and ready

**Risk.** The TPM anchors BitLocker, Credential Guard, Windows Hello and measured boot.

**What it does.** Checks that a TPM is present, enabled and ready.

**Side effects (inferred).** Read-only. Clearing a TPM destroys its keys (BitLocker, Windows Hello), so have recovery keys first.

**Impact (None).** Read-only (firmware).

**ATT&CK:** T1542 Pre-OS Boot

**Basis:** INFERENCE: Win32_Tpm (root\CIMV2\Security\MicrosoftTpm). VERIFIED (1.35.0): TPM 2.0 required by Windows 11: TPM version 2.0; Clearing loses keys: keys and the data they protect are lost (virtual smart card, sign-in PIN)
- https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements
- https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/initialize-and-configure-ownership-of-the-tpm
- https://attack.mitre.org/techniques/T1542/

### PLAT-VBS - Virtualization-based security running

**Risk.** VBS hosts Credential Guard and memory integrity in a hypervisor-isolated environment the kernel cannot tamper with.

**What it does.** Checks that virtualization-based security is running.

**Side effects (inferred).** Read-only. VBS reserves some memory and can cost performance on older CPUs, and other hypervisors run on top of Hyper-V.

**Impact (None).** Read-only; enabled by HVCI or Credential Guard below.

**ATT&CK:** T1003.001 LSASS Memory; T1068 Exploitation for Privilege Escalation

**Basis:** VERIFIED: Enable memory integrity (Win32_DeviceGuard fields)
- https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity
- https://attack.mitre.org/techniques/T1003/001/
- https://attack.mitre.org/techniques/T1068/

### PLAT-HVCI - Memory integrity (HVCI) enabled

**Risk.** HVCI enforces kernel code integrity from the hypervisor, which blocks unsigned and many vulnerable drivers and kernel code injection.

**What it does.** Turns on memory integrity (hypervisor-protected code integrity).

**Side effects (verified).** Incompatible drivers are blocked, which can make a device or app malfunction and rarely stop the PC from booting. CPUs older than Intel Kaby Lake or AMD Zen 2 lose more performance. A restart is needed, and Microsoft documents recovery steps.

- https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity

**Impact (Medium).** Incompatible drivers fail to load (check Windows Security > Core isolation for the list). Restart required.

**Quick toggle:** Memory integrity (HVCI) on

**ATT&CK:** T1068 Exploitation for Privilege Escalation; T1014 Rootkit; T1543.003 Windows Service

**Basis:** VERIFIED: Enable memory integrity (registry method); OEM enablement (a PC that comes with it on has Enabled = 1 and no EnableVirtualizationBasedSecurity) and the Windows IT Pro blog (updates turn it on from October 2026), so a PC where it runs passes when a value is only not set
- https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity
- https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-hvci-enablement
- https://techcommunity.microsoft.com/blog/windows-itpro-blog/expanding-memory-integrity-protection-across-windows-devices/4551984
- https://attack.mitre.org/techniques/T1068/
- https://attack.mitre.org/techniques/T1014/
- https://attack.mitre.org/techniques/T1543/003/

### PLAT-CG - Credential Guard running

**Risk.** Credential Guard isolates NTLM hashes and Kerberos TGTs in VBS, so dumping LSASS no longer yields reusable domain credentials.

**What it does.** Turns on Credential Guard, which isolates domain credential secrets with virtualization-based security.

**Side effects (verified).** NTLMv1, MS-CHAPv2 (PEAP Wi-Fi and VPN), Digest and CredSSP lose single sign-on; saved Windows credentials in Remote Desktop fail with "Logon attempt failed"; Kerberos unconstrained delegation and DES stop working.

- https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/considerations-known-issues
- https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/how-it-works

**Impact (Medium).** Blocks NTLMv1, MS-CHAPv2 (PEAP), unconstrained delegation and saved domain credentials in some apps. Restart required.

**ATT&CK:** T1003.001 LSASS Memory; T1550.002 Pass the Hash; T1550.003 Pass the Ticket

**Basis:** VERIFIED: Configure Credential Guard (LsaCfgFlags 1 UEFI lock, 2 no lock; Enterprise/Education only; on by default from Windows 11 22H2 on devices that meet the requirements, without UEFI lock; explicitly configured values overwrite the default after a restart)
- https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/
- https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/configure
- https://attack.mitre.org/techniques/T1003/001/
- https://attack.mitre.org/techniques/T1550/002/
- https://attack.mitre.org/techniques/T1550/003/

### PLAT-VDB - Microsoft vulnerable driver blocklist enabled

**Risk.** Blocks known-vulnerable signed drivers that BYOVD attacks load to kill EDR or gain kernel code execution.

**What it does.** Turns on Microsoft's vulnerable driver blocklist.

**Side effects (inferred).** Rarely, an old hardware or utility driver on the list stops loading; a restart is needed.

**Impact (Low).** Rarely blocks an old hardware driver. Restart required.

**Quick toggle:** Vulnerable driver blocklist on

**ATT&CK:** T1068 Exploitation for Privilege Escalation; T1014 Rootkit

**Basis:** VERIFIED: KB5020779 (on by default from 22H2); value name corroborated by Microsoft Q&A
- https://support.microsoft.com/help/5020779
- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules
- https://attack.mitre.org/techniques/T1068/
- https://attack.mitre.org/techniques/T1014/

### PLAT-SAC - Smart App Control state

**Risk.** Smart App Control is consumer application control: only known-good or signed apps run.

**What it does.** Reports the state of Smart App Control.

**Side effects (inferred).** Informational. When Smart App Control is on it blocks apps that lack a known good reputation or a trusted signature.

**Impact (None).** Informational. It is switched in Windows Security, App & browser control. With the updates from March 26, 2026 on, Windows 11 24H2 and 25H2 can turn it on again without a new installation.

**ATT&CK:** T1204.002 Malicious File

**Basis:** VERIFIED: Smart App Control is available on Windows 11 22H2 and later; INFERENCE: CI\Policy VerifiedAndReputablePolicyState (0 off, 1 on, 2 evaluation)
- https://learn.microsoft.com/en-us/windows/apps/develop/smart-app-control/overview
- https://support.microsoft.com/help/5079391
- https://attack.mitre.org/techniques/T1204/002/

### PLAT-BCD - Boot configuration not weakened (signing, debug, recovery)

**Risk.** testsigning, nointegritychecks or debug in the boot configuration let unsigned kernel code (rootkits) load. recoveryenabled No and bootstatuspolicy IgnoreAllFailures are the bcdedit steps ransomware uses to stop Windows from repairing itself.

**What it does.** Checks boot settings for test signing, disabled integrity checks, kernel debugging and disabled recovery.

**Side effects (inferred).** Read-only. Fixing them stops unsigned test drivers or kernel debugging setups from working.

**Impact (None).** Read-only. Fix with bcdedit /set {current} testsigning off (or nointegritychecks off), bcdedit /set {current} recoveryenabled yes, bcdedit /set {current} bootstatuspolicy displayallfailures.

**ATT&CK:** T1553.006 Code Signing Policy Modification; T1014 Rootkit; T1542 Pre-OS Boot; T1490 Inhibit System Recovery

**Basis:** VERIFIED: ATT&CK T1490 lists bcdedit recoveryenabled no / bootstatuspolicy ignoreallfailures; INFERENCE: element names are not localized, Yes/No values are. VERIFIED (1.35.0): testsigning, nointegritychecks, bootstatuspolicy values: defaults off; nointegritychecks cannot be set with Secure Boot on
- https://attack.mitre.org/techniques/T1490/
- https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--set
- https://attack.mitre.org/techniques/T1553/006/
- https://attack.mitre.org/techniques/T1014/
- https://attack.mitre.org/techniques/T1542/

### PLAT-MITIGATIONS - System-wide exploit mitigations not disabled

**Risk.** DEP, ASLR, SEHOP, CFG and heap validation turned off system-wide make memory-corruption exploits reliable again.

**What it does.** Checks that system-wide exploit mitigations (DEP, ASLR, CFG, SEHOP) are not turned off.

**Side effects (inferred).** Read-only. Re-enabling a mitigation can break an old app that needed it off; per-app exceptions are the fix.

**Impact (None).** Read-only. Reset in Windows Security > App & browser control > Exploit protection.

**ATT&CK:** T1211 Exploitation for Stealth; T1068 Exploitation for Privilege Escalation

**Basis:** VERIFIED: Customize exploit protection (system-level mitigations and their PowerShell names; NOTSET means the default applies); INFERENCE: Get-ProcessMitigation -System needs exploit protection (Windows 10 1709 and later)
- https://learn.microsoft.com/en-us/defender-endpoint/customize-exploit-protection
- https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference
- https://attack.mitre.org/techniques/T1211/
- https://attack.mitre.org/techniques/T1068/

### PLAT-SEHOP - SEHOP enabled

**Risk.** Structured Exception Handler Overwrite Protection breaks a classic exploitation technique.

**What it does.** Turns on Structured Exception Handler Overwrite Protection for all processes.

**Side effects (inferred).** Very old 32-bit apps that misuse exception handlers can crash; a restart is needed.

**Impact (Low).** Very old 32-bit programs that change the exception chain themselves can stop working. Restart required.

**ATT&CK:** T1211 Exploitation for Stealth

**Basis:** VERIFIED: Microsoft security baselines (Enable Structured Exception Handling Overwrite Protection, up to 26H2) and Override process mitigation options (on by default for 64-bit programs); INFERENCE: which programs break
- https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings
- https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference
- https://attack.mitre.org/techniques/T1211/

### PLAT-APPCONTROL - Application control (App Control for Business / AppLocker)

**Risk.** Allowlisting is the strongest control against unknown executables, and the top Essential Eight strategy.

**What it does.** Reports App Control for Business (WDAC) and AppLocker policies.

**Side effects (inferred).** Informational. Enforced application control blocks everything the policy does not allow, so deploy in audit mode first.

**Impact (None).** Informational; design policies carefully before enforcing.

**ATT&CK:** T1204.002 Malicious File; T1218 System Binary Proxy Execution

**Basis:** INFERENCE: CiTool policy listing and AppLocker effective policy. VERIFIED (1.35.0): since KB5024351 AppLocker rules are enforced on every edition (Windows 10 2004+, Windows 11)
- https://www.cyber.gov.au/publication/hardening-microsoft-windows-11-workstations
- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/requirements-to-use-applocker
- https://attack.mitre.org/techniques/T1204/002/
- https://attack.mitre.org/techniques/T1218/

### PLAT-SBCERT - Secure Boot trusts the 2023 Microsoft certificates

**Risk.** The 2011 Microsoft Secure Boot CAs expired in June 2026 (KEK CA, UEFI CA) and October 2026 (Windows Production PCA). Devices left on the 2011 chain still boot, but can no longer receive boot manager updates, DB/DBX revocations or fixes for new boot-level vulnerabilities.

**What it does.** Checks that Secure Boot trusts Microsoft's 2023 certificates, which replace the 2011 ones that expired during 2026.

**Side effects (inferred).** Read-only. The update comes through Windows Update and firmware; some devices need a firmware update first, and new Windows installation media do not start on a PC that knows only the certificates of 2011. The change of the boot loader can ask for the BitLocker recovery key, so keep it at hand.

**Impact (None).** Read-only. Install the latest cumulative update and OEM firmware. IT-managed devices can start the update with the AvailableUpdates value described in KB5068202.

**ATT&CK:** T1542.003 Bootkit

**Basis:** VERIFIED: KB5062710 and KB5079373 (expiry dates and impact); KB5068202 (Servicing registry values: UEFICA2023Status is Updated once all new keys and the new boot manager are in place; WindowsUEFICA2023Capable is for reference only and not to be used for the status)
- https://support.microsoft.com/help/5062710
- https://support.microsoft.com/help/5079373
- https://support.microsoft.com/help/5068202
- https://attack.mitre.org/techniques/T1542/003/

### PLAT-SBOPTOUT - Windows is not kept from updating the Secure Boot certificates

**Risk.** Windows Update replaces the Secure Boot certificates of 2011, which expire from June 2026, with those of 2023. HighConfidenceOptOut = 1 keeps this PC out of that automatic rollout, so it stays on certificates that can no longer sign boot manager fixes and revocations.

**What it does.** Removes the opt-out from the automatic update of the Secure Boot certificates (HighConfidenceOptOut).

**Side effects (verified).** Windows Update may then write the 2023 certificates to the Secure Boot variables of the firmware as its rollout reaches this PC; that firmware change cannot be undone from Windows. Restoring from the journal only puts the opt-out back.

- https://support.microsoft.com/help/5068202

**Impact (Medium).** Windows may then update the Secure Boot variables of the firmware as its rollout reaches this PC. That firmware change cannot be undone from Windows, and Palisade does not make it: it only removes the opt-out.

**ATT&CK:** T1542.003 Bootkit

**Basis:** VERIFIED: KB5068202 (HighConfidenceOptOut = 1 opts out of the automatic deployment through updates) and SecureBoot.admx of Windows (key SYSTEM\CurrentControlSet\Control\SecureBoot, enabled 1, disabled 0; the policy is named for the deployment, its value opts out)
- https://support.microsoft.com/help/5068202
- https://attack.mitre.org/techniques/T1542/003/

### PLAT-REFSREMOVABLE - ReFS volumes on removable disks are not mounted

**Risk.** Windows reads the file system of a disk in its core as soon as the disk is connected, so a disk with a manipulated file system is a way in. ReFS on a removable disk is no supported configuration, and since the update of October 13, 2026 Windows can refuse to mount it.

**What it does.** Makes Windows refuse to mount ReFS volumes on USB disks and other external disks (RefsRemovableDeviceMountPolicy = 2).

**Side effects (verified).** An external disk formatted with ReFS can no longer be opened on this PC, so copy its data to a supported disk first. Disks with NTFS, exFAT or FAT work as before. Takes effect after a restart.

- https://support.microsoft.com/servicing/os/windows/docs/2026/10/hardening-changes-for-refs-volumes-on-removable-media

**Impact (Low).** ReFS volumes on USB disks and other external disks can no longer be opened on this PC; copy their data to a supported disk first. NTFS, exFAT and FAT disks are not affected. A restart is needed.

**ATT&CK:** T1091 Replication Through Removable Media

**Basis:** VERIFIED: KB5130741 (RefsRemovableDeviceMountPolicy, DWORD, 0 off, 1 audit, 2 block; the Group Policy value under HKLM\SYSTEM\CurrentControlSet\Policies wins over the one under Control\FileSystem; restart needed); the builds from the page of each update of October 13, 2026
- https://support.microsoft.com/servicing/os/windows/docs/2026/10/hardening-changes-for-refs-volumes-on-removable-media
- https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information
- https://attack.mitre.org/techniques/T1091/

### PLAT-DMA - Kernel DMA Protection blocks incompatible external devices

**Risk.** Thunderbolt/USB4 and other external PCIe devices can read and write memory directly (DMA). Kernel DMA Protection isolates devices whose drivers support DMA remapping; the enumeration policy decides what happens to devices whose drivers do not.

**What it does.** Sets Kernel DMA Protection to block all external devices whose drivers do not support DMA remapping.

**Side effects (verified).** By default such Thunderbolt or USB4 devices start only after sign-in or unlock; with this setting they never start, so older docks, eGPUs and capture devices stop working until the vendor updates the driver.

- https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt

**Impact (Medium).** Docks, eGPUs and capture devices whose drivers lack DMA remapping stop working until the vendor ships a compatible driver. Only effective where the firmware supports Kernel DMA Protection.

**ATT&CK:** T1200 Hardware Additions

**Basis:** VERIFIED: Policy CSP DmaGuard DeviceEnumerationPolicy (0 block all, 1 default, 2 allow all; Pro and above, build 17763+)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-dmaguard
- https://attack.mitre.org/techniques/T1200/

### PLAT-SPECEXEC - Spectre/Meltdown kernel mitigations not disabled

**Risk.** FeatureSettingsOverride with bit 0 or 1 set turns off the Windows mitigations for CVE-2017-5715 (Spectre variant 2) and CVE-2017-5754 (Meltdown), so unprivileged code can read kernel or other-process memory on affected CPUs. It is usually set to win back performance.

**What it does.** Checks that Spectre and Meltdown kernel mitigations are not disabled through FeatureSettingsOverride.

**Side effects (inferred).** Read-only. Re-enabling the mitigations can cost some CPU performance on older processors.

**Impact (None).** Read-only. Clear bits 0 and 1 of FeatureSettingsOverride (subtract 1, 2 or 3), keep its other bits, which turn protections on, and restart. Where the value is 1, 2 or 3, delete it and FeatureSettingsOverrideMask.

**ATT&CK:** T1212 Exploitation for Credential Access; T1068 Exploitation for Privilege Escalation

**Basis:** VERIFIED: KB4073119 (override 3 + mask 3 disables both mitigations, 0 + mask 3 enables); INFERENCE: bit 0 = CVE-2017-5715, bit 1 = CVE-2017-5754
- https://support.microsoft.com/help/4073119
- https://attack.mitre.org/techniques/T1212/
- https://attack.mitre.org/techniques/T1068/

### PLAT-CLFS - Common log files are checked before Windows reads them

**Risk.** The Common Log File System driver has been used again and again to get SYSTEM rights with a crafted log file, also by ransomware groups. Windows 11 now signs these files with a key of the PC and refuses one that was changed outside the driver. The policy ClfsAuthenticationChecking = 0 turns that off.

**What it does.** Removes the policy value that stops Windows from checking common log files before it reads them.

**Side effects (verified).** A program that moves such a log file from one PC to another cannot open it until an administrator runs fsutil clfs authenticate. Opening large log files reads them once in full.

- https://support.microsoft.com/help/5056852

**Impact (Low).** A log file moved here from another PC opens only after fsutil clfs authenticate. Whether the driver is still learning, enforcing or off is in the value Mode under Services\CLFS\Authentication, which only administrators can read.

**ATT&CK:** T1068 Exploitation for Privilege Escalation

**Basis:** VERIFIED: Policy CSP FileSystem ClfsAuthenticationChecking (Windows 11 24H2 and later), KB5056852 (what it protects, Mode 0 enforced, 1 learning, 2 off by an administrator, 3 off by Windows) and FileSys.admx (key and value name)
- https://support.microsoft.com/help/5056852
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-filesystem
- https://attack.mitre.org/techniques/T1068/

### PLAT-WINRETRUST - BitLocker does not open the drive for the recovery environment

**Risk.** With a TPM-only protector the Windows recovery environment opens the encrypted drive without the recovery key. A person with the PC in hand can use a flaw in that environment to reach the files, as CVE-2026-45585 showed on Windows 11 24H2 to 26H1 until the updates of June 2026. DisableWinRETrust = 1 makes every such access ask for the recovery key.

**What it does.** Makes the Windows recovery environment ask for the BitLocker recovery key before it can open the Windows drive.

**Side effects (inferred).** Startup Repair, Quick Machine Recovery, Reset this PC and a wipe started by a management service wait for the recovery key or fail. Without the key at hand, a PC that does not start cannot be repaired this way.

**Impact (High).** Startup Repair, Quick Machine Recovery, Reset this PC and a remote wipe stop at the prompt for the BitLocker recovery key. Keep that key at hand before you turn this on. A startup PIN (PLAT-BLPIN) covers the same flaw.

**ATT&CK:** T1006 Direct Volume Access; T1200 Hardware Additions

**Basis:** VERIFIED: VolumeEncryption.admx of Windows 11 26H2 (DisableWinRETrust, enabled 1, what it stops, and that it counts only with BitLocker or device encryption on; Windows 8.1 and later) and MSRC, CVE-2026-45585
- https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-45585
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/
- https://attack.mitre.org/techniques/T1006/
- https://attack.mitre.org/techniques/T1200/

### PLAT-SECSVC - Configured VBS security services are running

**Risk.** A service of virtualization-based security that is configured but not running (System Guard Secure Launch, SMM firmware measurement, kernel-mode stack protection, hypervisor-enforced paging translation) protects nothing, and the policy that asked for it still reads as compliant. Firmware, missing hardware support or an incompatible driver are the usual reasons.

**What it does.** Compares the VBS security services that are configured with those that run.

**Side effects (verified).** Read-only. A service that is configured but not running needs firmware, hardware or driver support it does not have; Windows Security, Device security says what is missing.

- https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity

**Impact (None).** Read-only. Windows Security > Device security > Core isolation, and the System Information page (msinfo32), say why a service is not running.

**ATT&CK:** T1068 Exploitation for Privilege Escalation; T1014 Rootkit; T1542 Pre-OS Boot

**Basis:** VERIFIED: Enable memory integrity (Win32_DeviceGuard SecurityServicesConfigured and SecurityServicesRunning: 1 Credential Guard, 2 memory integrity, 3 System Guard Secure Launch, 4 SMM firmware measurement, 5 kernel-mode hardware-enforced stack protection, 6 the same in audit mode, 7 hypervisor-enforced paging translation)
- https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity
- https://learn.microsoft.com/en-us/windows/security/hardware-security/system-guard/configure
- https://attack.mitre.org/techniques/T1068/
- https://attack.mitre.org/techniques/T1014/
- https://attack.mitre.org/techniques/T1542/

### PLAT-BLPIN - BitLocker asks for a PIN before Windows starts (TPM+PIN)

**Risk.** With a TPM-only protector the disk unlocks by itself at power-on, so a stolen laptop is exposed to DMA, bus sniffing and memory attacks against a running or sleeping system. A startup PIN keeps the key locked until the user types it. It also holds against the way through the recovery environment that was made public in 2026 (CVE-2026-45585), which opened TPM-only drives of Windows 11 24H2 to 26H1 until the updates of June 2026.

**What it does.** Checks that the OS drive has a BitLocker protector that needs a startup PIN together with the TPM.

**Side effects (verified).** Read-only. Adding a PIN means typing it before Windows starts on every boot, so restarts after updates wait at the PIN screen unless Network Unlock is set up. A startup PIN is allowed only after the Require additional authentication at startup policy permits it.

- https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/countermeasures

**Impact (None).** Read-only. A PIN is typed at every start, which also holds unattended restarts; allow it with the "Require additional authentication at startup" policy, then run manage-bde -protectors -add C: -TPMAndPIN.

**ATT&CK:** T1006 Direct Volume Access; T1200 Hardware Additions

**Basis:** VERIFIED: BitLocker countermeasures (preboot authentication) and Win32_EncryptableVolume GetKeyProtectors (types 4 and 6); MSRC, CVE-2026-45585 (TPM+PIN is not affected)
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/countermeasures
- https://learn.microsoft.com/en-us/windows/win32/secprov/getkeyprotectors-win32-encryptablevolume
- https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-45585
- https://attack.mitre.org/techniques/T1006/
- https://attack.mitre.org/techniques/T1200/

### PLAT-AMT - Intel AMT local management service (LMS) off

**Risk.** Intel AMT on vPro PCs is a remote management channel in the firmware that works below Windows, out of sight of antivirus and Windows logging. LMS lets programs on the PC reach it; through LMS the flaws of INTEL-SA-00075 let a local user without rights provision AMT features and gain privileges through them. Intel tells owners to unprovision AMT, then disable LMS and confirm that nothing listens on the AMT ports.

**What it does.** Stops and disables the Intel LMS service (Local Management Service), and checks that nothing else listens on the Intel AMT ports.

**Side effects (verified).** Programs on this PC that manage Intel AMT through LMS stop working, such as Intel SCS (ACUConfig) and vPro management agents, and AMT can no longer be unprovisioned with them: do that first. Remote management through a provisioned AMT does not pass through Windows and goes on. An Intel software or driver update can install or enable LMS again.

- https://cdrdv2-public.intel.com/841935/intc-sa-00075_mitigation_guide-r1.2.pdf

**Impact (Low).** Programs on this PC that manage AMT through LMS stop working, such as Intel SCS (ACUConfig) and vPro management agents. Unprovision a provisioned AMT before applying this: the unprovisioning tools need LMS. An Intel software or driver update can install or enable LMS again.

**ATT&CK:** T1068 Exploitation for Privilege Escalation; T1219 Remote Access Tools; T1542.002 Component Firmware

**Basis:** VERIFIED: Intel INTEL-SA-00075 mitigation guide (unprovision first, then sc config LMS start=disabled; LMS listens on 16992 to 16995, 623 and 664 and passes the traffic to the firmware through the MEI driver; confirm with netstat that nothing listens on those ports; reinstalling the Intel software can bring LMS back); INFERENCE: LMS installed as Automatic, and the device name Intel(R) Management Engine Interface
- https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00075.html
- https://cdrdv2-public.intel.com/841935/intc-sa-00075_mitigation_guide-r1.2.pdf
- https://attack.mitre.org/techniques/T1068/
- https://attack.mitre.org/techniques/T1219/
- https://attack.mitre.org/techniques/T1542/002/

## Data Protection

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| DATA-BITLOCKER | High | OS drive encrypted with BitLocker / Device Encryption | T1005, T1003 | Protection on, XTS-AES | Device encryption on for many new Windows 11 devices | None |  |
| DATA-DEVENC | Low | Automatic device encryption not switched off | T1005 | PreventDeviceEncryption not set to 1 | Not set: Windows encrypts devices that qualify | None |  |
| DATA-RECALL | Medium | Recall snapshots disabled (Copilot+ PCs) | T1113, T1005 | AllowRecallEnablement = 0; DisableAIDataAnalysis = 1 | Available on Copilot+ PCs, off until the user opts in; removed by default on managed PCs | Medium | Strict |
| DATA-BLPINEXCEPT | Medium | Devices cannot opt out of the BitLocker startup PIN | T1005, T1200 | OSEnablePreBootPinExceptionOnDECapableDevice absent or 0 | Not set | Low | Essential, Strict |
| DATA-RECALLEXPORT | Low | Recall snapshots cannot be exported | T1113, T1005 | AllowRecallExport absent or 0 | Not allowed (0) | Low | Essential, Strict |
| DATA-CLIPSYNC | Low | Clipboard sync across devices off | T1115 | AllowCrossDeviceClipboard = 0 | Allowed (users opt in under Settings > System > Clipboard) | Low | Strict |

### DATA-BITLOCKER - OS drive encrypted with BitLocker / Device Encryption

**Risk.** An unencrypted disk gives anyone with physical access (lost or stolen laptop) all data, cached credentials and the offline SAM.

**What it does.** Checks that the OS drive is encrypted with BitLocker or Device Encryption.

**Side effects (inferred).** Read-only. Encryption is transparent in daily use, but firmware, TPM or boot changes can trigger a recovery-key prompt, so back up the key.

**Impact (None).** Read-only. Enable from Control Panel > BitLocker Drive Encryption and escrow the recovery key first.

**ATT&CK:** T1005 Data from Local System; T1003 OS Credential Dumping

**Basis:** INFERENCE: Win32_EncryptableVolume ProtectionStatus/EncryptionMethod
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/
- https://attack.mitre.org/techniques/T1005/
- https://attack.mitre.org/techniques/T1003/

### DATA-DEVENC - Automatic device encryption not switched off

**Risk.** PreventDeviceEncryption = 1 stops Windows from encrypting the drive of a device that qualifies for device encryption, which since Windows 11 24H2 includes more devices. Scripts that strip Windows down often set it; a lost or stolen device is then readable unless BitLocker is turned on some other way.

**What it does.** Reports whether automatic device encryption is switched off with PreventDeviceEncryption = 1.

**Side effects (verified).** Read-only. The value stops automatic device encryption; Microsoft recommends keeping device encryption on for any system that supports it.

- https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/

**Impact (None).** Read-only. Delete the value to let Windows encrypt the drive of a device that qualifies; where BitLocker is managed another way (DATA-BITLOCKER passes), the value does not matter.

**ATT&CK:** T1005 Data from Local System

**Basis:** VERIFIED: BitLocker overview, "Disable device encryption" (PreventDeviceEncryption REG_DWORD 1; keep device encryption on for any systems that support it; 24H2 removed the DMA and HSTI/Modern Standby prerequisites). The page names no other value and no first build.
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/
- https://attack.mitre.org/techniques/T1005/

### DATA-RECALL - Recall snapshots disabled (Copilot+ PCs)

**Risk.** Recall stores periodic screen snapshots and a searchable index. A compromised session or an attacker with the user's access can mine it for secrets.

**What it does.** Turns off Recall snapshots on Copilot+ PCs and removes the feature.

**Side effects (inferred).** After a restart, Recall and its searchable timeline of past screens are gone, with every snapshot saved so far: undoing the change does not bring them back. Enabling it again needs the policy reversed and the optional feature reinstalled.

**Impact (Medium).** Removes the Recall component and deletes the snapshots saved so far, which undoing the change does not bring back; enabling it again needs the policy reversed and the feature re-added.

**ATT&CK:** T1113 Screen Capture; T1005 Data from Local System

**Basis:** VERIFIED: Policy CSP WindowsAI and Manage Recall (Recall is the optional feature "Recall", on Copilot+ PCs only); 1.24.0: a PC without it passes, as Recall is the risk (docs/REVIEW.md)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai
- https://learn.microsoft.com/en-us/windows/client-management/manage-recall
- https://attack.mitre.org/techniques/T1113/
- https://attack.mitre.org/techniques/T1005/

### DATA-BLPINEXCEPT - Devices cannot opt out of the BitLocker startup PIN

**Risk.** The policy "Allow devices compliant with InstantGo or HSTI to opt out of pre-boot PIN" overrides a startup PIN that the BitLocker policy requires, so a stolen laptop unlocks with the TPM alone.

**What it does.** Removes the policy that lets devices compliant with InstantGo or HSTI skip the BitLocker startup PIN.

**Side effects (verified).** Where the BitLocker policy requires a startup PIN, devices that qualified for the exception ask for it at startup again. Where no PIN is required, nothing changes.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/bitlocker-csp

**Impact (Low).** Devices that qualify keep asking for the startup PIN that the BitLocker policy requires.

**ATT&CK:** T1005 Data from Local System; T1200 Hardware Additions

**Basis:** VERIFIED: BitLocker CSP (SystemDrivesEnablePreBootPinExceptionOnDECapableDevice; overrides the "Require startup PIN with TPM" options; Windows 11 21H2 and later, Pro, Enterprise, Education); VERIFIED: the Group Policy template VolumeEncryption.admx of Windows 10 22H2, supportedOn "At least Windows Server 2016, Windows 10 Version 1703" (read 2026-12-12)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/bitlocker-csp
- https://attack.mitre.org/techniques/T1005/
- https://attack.mitre.org/techniques/T1200/

### DATA-RECALLEXPORT - Recall snapshots cannot be exported

**Risk.** Where it is offered, exporting Recall lets a user hand their snapshots and the index to an app or website. An attacker in the session, or a user tricked into it, gets the whole history of the screen.

**What it does.** Keeps Recall snapshots from being exported.

**Side effects (verified).** Recall does not offer to export snapshots. The policy is offered only to Enterprise and Education in the European Economic Area; elsewhere nothing changes. This is the default.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai

**Impact (Low).** Recall export is not offered.

**ATT&CK:** T1113 Screen Capture; T1005 Data from Local System

**Basis:** VERIFIED: Policy CSP WindowsAI AllowRecallExport (0 default, not allowed; 1 allowed; Enterprise and Education in the European Economic Area)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai
- https://attack.mitre.org/techniques/T1113/
- https://attack.mitre.org/techniques/T1005/

### DATA-CLIPSYNC - Clipboard sync across devices off

**Risk.** Cloud clipboard copies whatever is copied, passwords and keys included, to Microsoft's cloud and to the user's other signed-in devices.

**What it does.** Turns off clipboard sync across devices and locks the setting.

**Side effects (verified).** What users copy is no longer shared with their other devices, and the sync option in Settings > System > Clipboard is unavailable. Local clipboard history is a separate setting and keeps working.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-privacy

**Impact (Low).** Users who rely on it lose clipboard sync to their other devices.

**Quick toggle:** Clipboard sync across devices off

**ATT&CK:** T1115 Clipboard Data

**Basis:** VERIFIED: Policy CSP Privacy AllowCrossDeviceClipboard (registry mapping, default allowed; Windows 10 1809 and later)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-privacy
- https://attack.mitre.org/techniques/T1115/

## Security Service Integrity

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| SVC-DEFENDER | Critical | Microsoft Defender Antivirus service running | T1685 | WinDefend Automatic and Running | Automatic, Running | None |  |
| SVC-FIREWALL | Critical | Windows Defender Firewall and BFE services running | T1686.003 | mpssvc and BFE Automatic and Running | Automatic, Running | None |  |
| SVC-EVENTLOG | Critical | Windows Event Log service running | T1685.001, T1685.005 | EventLog Automatic and Running | Automatic, Running | None |  |
| SVC-WSC | High | Security Center and Security Health services running | T1685 | wscsvc and SecurityHealthService running | Running | None |  |
| SVC-WU | High | Windows Update service not disabled | T1685 | wuauserv, UsoSvc and WaaSMedicSvc not Disabled | Manual (trigger start); UsoSvc starts with Windows | Low | Essential, Strict |
| SVC-SENSE | High | Defender for Endpoint sensor running (if onboarded) | T1685 | Sense Running | Present and stopped until the PC is onboarded | None |  |
| SVC-GPREAPPLY | Low | Group Policy reapplies registry policies even when unchanged | T1112 | NoGPOListChanges = 0 (process even if the Group Policy objects have not changed), NoBackgroundPolicy = 0 (apply during background processing) | Not configured: registry policy is applied in the background, but only when a GPO changed | Low |  |

### SVC-DEFENDER - Microsoft Defender Antivirus service running

**Risk.** Stopping or disabling WinDefend removes antivirus protection entirely.

**What it does.** Checks that the Microsoft Defender Antivirus service is running.

**Side effects (inferred).** Read-only, because Windows protects this service.

**Impact (None).** Protected service: Palisade reports it but cannot change it.

**ATT&CK:** T1685 Disable or Modify Tools

**Basis:** INFERENCE: Defender service names. VERIFIED (1.35.0): Automatic; protected: Automatic, do not disable; protection level "antimalware light"
- https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/optimize/services
- https://attack.mitre.org/techniques/T1685/

### SVC-FIREWALL - Windows Defender Firewall and BFE services running

**Risk.** The firewall (mpssvc) and Base Filtering Engine (BFE) must run for any filtering, including IPsec and WFP-based EDR network isolation.

**What it does.** Checks that the Windows Firewall and Base Filtering Engine services are running.

**Side effects (inferred).** Read-only. When the Base Filtering Engine is stopped, IPsec and many network features stop with it.

**Impact (None).** Read-only: Windows does not let administrators stop or change these services. To turn the firewall off for a test, turn off its profiles.

**ATT&CK:** T1686.003 Windows Host Firewall

**Basis:** INFERENCE: service names
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/
- https://attack.mitre.org/techniques/T1686/003/

### SVC-EVENTLOG - Windows Event Log service running

**Risk.** Stopping EventLog (or suspending its threads) blinds every log-based detection.

**What it does.** Checks that the Windows Event Log service is running.

**Side effects (inferred).** Read-only. While it is stopped nothing is logged, including Security events.

**Impact (None).** Read-only. An administrator, or malware running as one, can stop and disable this service. If it is off, find out who did it before you set it back to Automatic.

**ATT&CK:** T1685.001 Disable or Modify Windows Event Log; T1685.005 Clear Windows Event Logs

**Basis:** INFERENCE: service name. VERIFIED (1.35.0): Automatic, Running: Automatic, do not disable
- https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/optimize/services
- https://attack.mitre.org/techniques/T1685/001/
- https://attack.mitre.org/techniques/T1685/005/

### SVC-WSC - Security Center and Security Health services running

**Risk.** Security Center aggregates AV/firewall health; stopping it hides security warnings from the user.

**What it does.** Checks that the Security Center and Security Health services are running.

**Side effects (inferred).** Read-only. Without them Windows Security shows no status and antivirus registration fails.

**Impact (None).** Reported only.

**ATT&CK:** T1685 Disable or Modify Tools

**Basis:** INFERENCE: service names. VERIFIED (1.35.0): wscsvc and SecurityHealthService are needed: do not disable; both have the level "Windows light"
- https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility
- https://attack.mitre.org/techniques/T1685/

### SVC-WU - Windows Update service not disabled

**Risk.** Disabling wuauserv is a common "tuning" and malware tactic that silently stops patching.

**What it does.** Sets the services that scan for, install and repair Windows updates back to their normal start when they were disabled.

**Side effects (inferred).** Updates install again, including restarts outside active hours; a debloat tool that disabled the service may disable it again.

**Impact (Low).** Restores the ability to install updates.

**ATT&CK:** T1685 Disable or Modify Tools

**Basis:** VERIFIED: Services to optimize (UsoSvc and WaaSMedicSvc: do not disable; stopping UsoSvc prevents download and install)
- https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/optimize/services
- https://attack.mitre.org/techniques/T1685/

### SVC-SENSE - Defender for Endpoint sensor running (if onboarded)

**Risk.** If the MDE sensor is installed but not running, the device is dark to the SOC.

**What it does.** Checks that the Defender for Endpoint sensor runs on onboarded devices.

**Side effects (inferred).** Read-only. While the sensor is stopped the device stops reporting to Defender for Endpoint.

**Impact (None).** Reported only.

**ATT&CK:** T1685 Disable or Modify Tools

**Basis:** INFERENCE: MDE sensor service name; VERIFIED: OnboardingState = 1 under HKLM\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status is the compliance rule Microsoft gives for an onboarded device; INFERENCE: the OnboardingInfo policy, which onboards it, counts as set up to be
- https://learn.microsoft.com/en-us/defender-endpoint/configure-endpoints-sccm
- https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-onboarding
- https://attack.mitre.org/techniques/T1685/

### SVC-GPREAPPLY - Group Policy reapplies registry policies even when unchanged

**Risk.** By default Windows applies the registry part of Group Policy only when a GPO changes, so a policy value that a local administrator, a tool or malware changes (turning off Defender or the firewall, for example) stays changed until someone edits the GPO. Reprocessing at every background refresh puts the domain values back within about 90 minutes.

**What it does.** Makes Group Policy rewrite its registry settings at every background refresh, even when no GPO changed.

**Side effects (inferred).** Each background refresh takes a little longer, and a local change to a setting that Group Policy manages is undone at the next refresh (about every 90 minutes), so a temporary local exception has to be made in the GPO instead. Where firewall rules come from Group Policy, Microsoft advises against it: a refresh that fails half-way leaves the filters incomplete. Where Group Policy sets the LLTDIO or RSPNDR driver, network connections drop at each refresh.

**Impact (Low).** Registry policies are rewritten at every background refresh, which takes a little longer; a local change to a value that Group Policy manages is undone at the next refresh. Do not turn it on where firewall rules come from Group Policy: each refresh writes the filters anew, and an error leaves them incomplete, so that allowed traffic is blocked (Microsoft).

**ATT&CK:** T1112 Modify Registry

**Basis:** INFERENCE: Windows 10 22H2 security baseline and DISA Windows 10 STIG V-63609 as transcribed by HardeningKitty (Configure registry policy processing, both options 0); on in the Intune security baselines for Windows 11 23H2 to 26H2, not in the Group Policy baseline
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-10-version-22h2-security-baseline/3655724
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-grouppolicy
- https://attack.mitre.org/techniques/T1112/

## Persistence & Tampering Indicators

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| PERS-USERTOOLS | Medium | Task Manager and the registry editor are not blocked | T1112, T1685 | DisableTaskMgr and DisableRegistryTools absent or 0 | Not set: both can be started | Low |  |
| PERS-DRIFT | Medium | Settings Palisade applied still hold (no drift) | T1685, T1112 | Every setting is still as Palisade left it | n/a | None |  |
| PERS-IFEO | Critical | No Image File Execution Options debugger or SilentProcessExit hijacks | T1546.012 | No findings | n/a | None |  |
| PERS-ACCESSIBILITY | Critical | Accessibility binaries are genuine (sticky keys backdoor) | T1546.008 | No findings | n/a | None |  |
| PERS-WINLOGON | Critical | Winlogon and the sign-in screen load nothing beyond the default | T1547.004, T1556, T1547 | No findings | n/a | None |  |
| PERS-APPINIT | High | AppInit_DLLs and AppCertDlls are empty | T1546.010, T1546.009 | No findings | n/a | None |  |
| PERS-LSA | High | No non-default LSA authentication, security or notification packages | T1547.002, T1547.005, T1556.002 | No findings | n/a | None |  |
| PERS-WMI | High | No suspicious WMI event subscriptions | T1546.003 | No findings | n/a | None |  |
| PERS-RUNKEYS | High | Run keys and Startup folders contain no suspicious entries | T1547.001 | No findings | n/a | None |  |
| PERS-ASEP | High | Startup and load locations hold nothing beyond what a default Windows has | T1037.001, T1547.014, T1547.001, T1546.001, T1546.002, T1546.011, T1137.002, T1574.012, T1574.014, T1556.008, T1547, T1546, T1546.012, T1546.015, T1574.001, T1574.007, T1574.011, T1547.005, T1547.008, T1547.012, T1053.005, T1553.003, T1137.004, T1137.006, T1176, T1546.008, T1202, T1574, T1185, T1685 | No findings | n/a | None |  |
| PERS-TASKS | High | No suspicious scheduled tasks | T1053.005 | No findings | n/a | None |  |
| PERS-SERVICES | High | No suspicious services (including svchost ServiceDll) | T1543.003 | No findings | n/a | None |  |
| PERS-DRIVERS | High | No unsigned or suspicious kernel drivers | T1543.003, T1014, T1068 | No findings | n/a | None |  |
| PERS-NETSH | Medium | No non-default netsh helper DLLs | T1546.007 | No findings | n/a | None |  |
| PERS-PRINT | Medium | Print monitors and processors are Microsoft-signed | T1547.010, T1547.012 | No findings | n/a | None |  |
| PERS-TIMEPROV | Medium | Time providers are Microsoft-signed | T1547.003 | No findings | n/a | None |  |
| PERS-BOOTEXEC | High | Session Manager BootExecute is default | T1547.001 | No findings | n/a | None |  |
| PERS-ROOTCA | Medium | No unexpected trusted root certificates | T1553.004 | No findings | n/a | None |  |
| PERS-COM | Low | Per-user COM overrides (review) | T1546.015 | No findings | n/a | None |  |
| PERS-POLICY | High | No security-weakening policy values | T1685 | No findings | n/a | None |  |
| PERS-UNATTEND | High | No unattend/sysprep files with stored credentials | T1552.001 | No findings | n/a | None |  |
| PERS-LISTENERS | Medium | Non-Microsoft listeners on all interfaces (review) | T1571, T1219 | No findings | n/a | None |  |
| PERS-BITS | High | No BITS job starts a program when it ends | T1197 | No findings | n/a | None |  |
| PERS-PSPROFILE | Medium | No PowerShell profile runs for every user or holds malware-like commands | T1546.013 | No findings | n/a | None |  |
| PERS-SHORTCUTS | Medium | Shortcuts start what their name says | T1547.009, T1176.001 | No findings | n/a | None |  |
| PERS-BROWSEREXT | High | No browser extension is forced in or loaded from a folder | T1176.001 | No findings | n/a | None |  |
| PERS-PORTPROXY | Medium | No port forwarding rules (netsh portproxy) | T1090.001 | No findings | n/a | None |  |
| PERS-HIDDENACCT | High | No local account is hidden | T1564.002, T1036.010 | No findings | n/a | None |  |
| PERS-REMOTE | High | No unknown doors for signing in from elsewhere | T1098.004, T1505.005, T1021.001, T1021.004 | No findings | n/a | None |  |
| PERS-ADS | Medium | Nothing is hidden in alternate data streams or as hidden program files | T1564.004, T1564.001 | No findings | n/a | None |  |
| PERS-OFFICE | Medium | Office loads nothing at start from files, and macros stay in check | T1137.001, T1137.006, T1137 | No findings | n/a | None |  |
| PERS-EARLYBOOT | High | Nothing unexpected runs around the start of Windows | T1542.001, T1688, T1037 | No findings | n/a | None |  |
| PERS-EVASION | High | The tools that watch this PC are not blinded | T1685 | No findings | n/a | None |  |
| PERS-DLLHIJACK | High | No phantom DLL waits where a Windows program looks for it | T1574.001 | No findings | n/a | None |  |
| PERS-PIPES | Critical | No named pipe of an attack tool is open | T1559, T1055 | No findings | n/a | None |  |
| PERS-MASQUERADE | High | No process poses as a Windows program | T1036.005 | No findings | n/a | None |  |
| PERS-REGHIDE | High | No program or script is stored in the registry | T1027.011, T1112 | No findings | n/a | None |  |
| PERS-VULNDRV | High | No known vulnerable or malicious driver is installed | T1068, T1014, T1543.003 | No findings | n/a | None |  |
| PERS-ROOTKIT | Critical | No sign of a rootkit | T1014, T1553.006 | No findings | n/a | None |  |

### PERS-USERTOOLS - Task Manager and the registry editor are not blocked

**Risk.** Malware switches off Task Manager and the registry editor for the user, so that nobody ends its process or removes its start entry. Two policy values of the user do it; writing them takes administrator rights once. DisableRegistryTools also stops reg.exe, and so the scripts that clean up with it. On a school PC or a kiosk whoever manages the PC may have set them.

**What it does.** Removes the policy values that keep the user from starting Task Manager and the registry editor (DisableTaskMgr, DisableRegistryTools).

**Side effects (verified).** Both programs start again for this user. On a kiosk or a school PC that is what whoever manages it wanted to prevent, so leave the values there. Where malware set them, look for the program that did it before you rely on this fix.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-ctrlaltdel
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-shellcommandpromptregedittools

**Impact (Low).** The user can start Task Manager and the registry editor again. Leave the values where whoever manages this PC blocked them on purpose.

**ATT&CK:** T1112 Modify Registry; T1685 Disable or Modify Tools

**Basis:** VERIFIED: Policy CSP ADMX_CtrlAltDel DisableTaskMgr (value and key), ADMX_ShellCommandPromptRegEditTools DisableRegedit (key), and the policy files of Windows 11 25H2 (CtrlAltDel.admx: DisableTaskMgr 1; Shell-CommandPrompt-RegEditTools.admx: DisableRegistryTools 1, or 2 to stop silent use as well)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-ctrlaltdel
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-shellcommandpromptregedittools
- https://www.microsoft.com/en-us/download/details.aspx?id=108428
- https://attack.mitre.org/techniques/T1112/
- https://attack.mitre.org/techniques/T1685/

### PERS-DRIFT - Settings Palisade applied still hold (no drift)

**Risk.** Palisade writes down every change it makes. When a setting it applied has changed since, something else changed it back: Group Policy or MDM, another tool, an update, a person, or malware lowering a protection.

**What it does.** Compares each setting Palisade changed on this PC, as read back after the change, with its state now.

**Side effects (inferred).** Read-only. Applying a setting again that Group Policy or MDM manages lasts only until the policy is applied again (when it changes, or with gpupdate /force); change it there instead.

**Impact (None).** Read-only. Each changed setting is listed under Detail with what Palisade set and when. Find out what changed it before applying it again.

**ATT&CK:** T1685 Disable or Modify Tools; T1112 Modify Registry

**Basis:** INFERENCE: the change journal of this PC (the state read back after each change) compared with the state now
- https://attack.mitre.org/techniques/T1685/
- https://attack.mitre.org/techniques/T1112/

### PERS-IFEO - No Image File Execution Options debugger or SilentProcessExit hijacks

**Risk.** IFEO "Debugger" and SilentProcessExit "MonitorProcess" values make Windows launch attacker code whenever a target executable starts or exits.

**What it does.** Looks for Image File Execution Options Debugger and SilentProcessExit MonitorProcess values.

**Side effects (inferred).** Read-only. Removing a value that a debugger, accessibility aid or compatibility shim set breaks that tool.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1546.012 Image File Execution Options Injection

**Basis:** INFERENCE: inventory engine heuristics
- https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/registry-entries-for-silent-process-exit
- https://attack.mitre.org/techniques/T1546/012/

### PERS-ACCESSIBILITY - Accessibility binaries are genuine (sticky keys backdoor)

**Risk.** Replacing sethc/utilman/osk/narrator/magnify/displayswitch/atbroker, or Voice access and the text cursor indicator of Windows 11 (voiceaccess, eoaexperiences), with cmd.exe, or pointing their IFEO Debugger at a shell, gives a SYSTEM shell at the logon screen.

**What it does.** Checks that sethc, utilman, osk, narrator, magnify and similar binaries are the genuine Microsoft files.

**Side effects (inferred).** Read-only. Repairing a replaced binary (sfc /scannow) restores the real accessibility tool.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1546.008 Accessibility Features

**Basis:** INFERENCE: inventory engine heuristics
- https://attack.mitre.org/techniques/T1546/008/

### PERS-WINLOGON - Winlogon and the sign-in screen load nothing beyond the default

**Risk.** Programs appended to Winlogon Shell or Userinit, a shell set by policy, other Winlogon start values, Notify packages, credential providers and Group Policy extensions all run at every sign-in, several of them with the password in hand. Windows ships each with one known content or a set of its own components, so anything else stands out.

**What it does.** Checks the Winlogon Shell, Userinit and Notify values, the other Winlogon start values, a shell set by policy, credential providers and Group Policy extensions.

**Side effects (inferred).** Read-only. Kiosk and thin-client setups sometimes replace the shell on purpose, and sign-in products add credential providers; removing theirs changes what starts at sign-in or how people sign in.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1547.004 Winlogon Helper DLL; T1556 Modify Authentication Process; T1547 Boot or Logon Autostart Execution

**Basis:** VERIFIED: Winlogon Shell, Userinit and Notify per the MITRE ATT&CK technique page; INFERENCE: the other values and what a default Windows holds in them (docs/RESEARCH-1.10.md lists each with its source)
- https://attack.mitre.org/techniques/T1547/004/
- https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns
- https://attack.mitre.org/techniques/T1556/
- https://attack.mitre.org/techniques/T1547/

### PERS-APPINIT - AppInit_DLLs and AppCertDlls are empty

**Risk.** AppInit_DLLs load into every user32-linked process and AppCertDlls into every process created via CreateProcess*: both are classic system-wide injection points. Windows ignores AppInit_DLLs while Secure Boot is on, and AppCertDlls never.

**What it does.** Checks AppInit_DLLs and AppCertDlls.

**Side effects (inferred).** Read-only. A few legacy security or DRM products use these; clearing them disables that product's hooks.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1546.010 AppInit DLLs; T1546.009 AppCert DLLs

**Basis:** INFERENCE: inventory engine heuristics
- https://attack.mitre.org/techniques/T1546/010/
- https://attack.mitre.org/techniques/T1546/009/

### PERS-LSA - No non-default LSA authentication, security or notification packages

**Risk.** Malicious LSA packages and password filters receive cleartext credentials at every logon and password change.

**What it does.** Lists LSA authentication, security and notification packages and password filters.

**Side effects (inferred).** Read-only. Removing a vendor password filter or SSO package breaks password sync or sign-in for that product.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1547.002 Authentication Package; T1547.005 Security Support Provider; T1556.002 Password Filter DLL

**Basis:** INFERENCE: inventory engine heuristics
- https://learn.microsoft.com/en-us/windows/win32/secmgmt/installing-and-registering-a-password-filter-dll
- https://attack.mitre.org/techniques/T1547/002/
- https://attack.mitre.org/techniques/T1547/005/
- https://attack.mitre.org/techniques/T1556/002/

### PERS-WMI - No suspicious WMI event subscriptions

**Risk.** Permanent WMI subscriptions (CommandLine/ActiveScript consumers) give fileless, reboot-surviving persistence.

**What it does.** Lists WMI event subscriptions that run commands or scripts.

**Side effects (inferred).** Read-only. Some management agents (Configuration Manager, OEM tools) use WMI subscriptions, and removing theirs stops that function.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1546.003 Windows Management Instrumentation Event Subscription

**Basis:** INFERENCE: inventory engine heuristics
- https://learn.microsoft.com/en-us/windows/win32/wmisdk/standard-consumer-classes
- https://attack.mitre.org/techniques/T1546/003/

### PERS-RUNKEYS - Run keys and Startup folders contain no suspicious entries

**Risk.** Run/RunOnce keys and Startup folders are the most common autostart locations for commodity malware and RATs.

**What it does.** Reviews Run, RunOnce and Startup folder entries.

**Side effects (inferred).** Read-only here. Disabling an entry on the Persistence tab stops that program from starting at sign-in (tray apps, sync clients, updaters).

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1547.001 Registry Run Keys / Startup Folder

**Basis:** INFERENCE: inventory engine heuristics
- https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys
- https://attack.mitre.org/techniques/T1547/001/

### PERS-ASEP - Startup and load locations hold nothing beyond what a default Windows has

**Risk.** Windows starts programs and loads DLLs by itself from many more places than the Run keys: logon scripts, Active Setup, policy and legacy run values, Group Policy scripts, crash and verifier debuggers, the commands for program file types, the known DLL list, shell extensions, LSA and security provider lists, Winsock, print and codec providers, the handlers that verify signatures, Office add-ins, the debuggers and open commands of packaged apps, assistive technologies, provisioning commands, the install folder of WSL, the browser of WebView2, Windows Terminal started at sign-in with commands of its own, a Linux kernel of its own for WSL 2, Sysmon moved off its altitude, the undocumented HVCIDisallowedImages list that keeps the drivers of security tools from loading, and more. A default Windows leaves each of them empty, with one known value, or with its own components only, so a file or command beyond that stands out. The check follows the autostart categories of Sysinternals Autoruns.

**What it does.** Reads the places where Windows starts a program or loads a DLL by itself, and lists what is there beyond the content of a default Windows.

**Side effects (inferred).** Read-only here. Removing a value that monitoring software, a shell add-on or a kiosk setup put there switches that function off until the value is restored from the journal. Entries that belong to an installed product are removed by uninstalling it.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1037.001 Logon Script (Windows); T1547.014 Active Setup; T1547.001 Registry Run Keys / Startup Folder; T1546.001 Change Default File Association; T1546.002 Screensaver; T1546.011 Application Shimming; T1137.002 Office Test; T1574.012 COR_PROFILER; T1574.014 AppDomainManager; T1556.008 Network Provider DLL; T1547 Boot or Logon Autostart Execution; T1546 Event Triggered Execution; T1546.012 Image File Execution Options Injection; T1546.015 Component Object Model Hijacking; T1574.001 DLL; T1574.007 Path Interception by PATH Environment Variable; T1574.011 Services Registry Permissions Weakness; T1547.005 Security Support Provider; T1547.008 LSASS Driver; T1547.012 Print Processors; T1053.005 Scheduled Task; T1553.003 SIP and Trust Provider Hijacking; T1137.004 Outlook Home Page; T1137.006 Add-ins; T1176 Software Extensions; T1546.008 Accessibility Features; T1202 Indirect Command Execution; T1574 Hijack Execution Flow; T1185 Browser Session Hijacking; T1685 Disable or Modify Tools

**Basis:** VERIFIED: the Autoruns categories (Microsoft Learn) and, for the rows that name one, the location and its reported use per the MITRE ATT&CK technique page; INFERENCE: what a default Windows holds in each location, written from memory and cross-checked against the default values that public Sigma autostart rules filter out, until a snapshot of a clean installation is compared (docs/RESEARCH-1.5.md and docs/RESEARCH-1.10.md list each row)
- https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns
- https://attack.mitre.org/techniques/T1547/001/
- https://attack.mitre.org/techniques/T1037/001/
- https://attack.mitre.org/techniques/T1547/014/
- https://attack.mitre.org/techniques/T1546/011/
- https://attack.mitre.org/techniques/T1574/012/
- https://attack.mitre.org/techniques/T1556/008/
- https://attack.mitre.org/techniques/T1553/003/
- https://attack.mitre.org/techniques/T1546/001/
- https://attack.mitre.org/techniques/T1546/002/
- https://attack.mitre.org/techniques/T1137/002/
- https://attack.mitre.org/techniques/T1574/014/
- https://attack.mitre.org/techniques/T1547/
- https://attack.mitre.org/techniques/T1546/
- https://attack.mitre.org/techniques/T1546/012/
- https://attack.mitre.org/techniques/T1546/015/
- https://attack.mitre.org/techniques/T1574/001/
- https://attack.mitre.org/techniques/T1574/007/
- https://attack.mitre.org/techniques/T1574/011/
- https://attack.mitre.org/techniques/T1547/005/
- https://attack.mitre.org/techniques/T1547/008/
- https://attack.mitre.org/techniques/T1547/012/
- https://attack.mitre.org/techniques/T1053/005/
- https://attack.mitre.org/techniques/T1137/004/
- https://attack.mitre.org/techniques/T1137/006/
- https://attack.mitre.org/techniques/T1176/
- https://attack.mitre.org/techniques/T1546/008/
- https://attack.mitre.org/techniques/T1202/
- https://attack.mitre.org/techniques/T1574/
- https://attack.mitre.org/techniques/T1185/
- https://attack.mitre.org/techniques/T1685/

### PERS-TASKS - No suspicious scheduled tasks

**Risk.** Scheduled tasks are the most-used persistence mechanism in hands-on intrusions. Hidden tasks, encoded PowerShell and LOLBin actions stand out. A task registered without a security descriptor keeps running while Task Scheduler no longer lists it.

**What it does.** Reviews scheduled tasks for hidden, encoded or living-off-the-land actions, and looks for tasks registered without a security descriptor, which Task Scheduler does not list.

**Side effects (inferred).** Read-only here. Disabling a vendor task stops its updates or maintenance.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1053.005 Scheduled Task

**Basis:** INFERENCE: inventory engine heuristics
- https://www.microsoft.com/en-us/security/blog/2022/04/12/tarrask-malware-uses-scheduled-tasks-for-defense-evasion/
- https://attack.mitre.org/techniques/T1053/005/

### PERS-SERVICES - No suspicious services (including svchost ServiceDll)

**Risk.** Malicious services, or legitimate svchost groups pointed at a rogue ServiceDll, run as SYSTEM at boot.

**What it does.** Reviews services and svchost ServiceDll values.

**Side effects (inferred).** Read-only here. Disabling a service stops whatever depends on it, possibly from the next boot.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1543.003 Windows Service

**Basis:** INFERENCE: inventory engine heuristics
- https://attack.mitre.org/techniques/T1543/003/

### PERS-DRIVERS - No unsigned or suspicious kernel drivers

**Risk.** Unsigned, untrusted or user-path drivers indicate rootkits or BYOVD tooling.

**What it does.** Reviews kernel drivers for missing or untrusted signatures and user-writable paths.

**Side effects (inferred).** Read-only here. Removing a driver disables its hardware or software (VPN, anti-cheat, backup filters) and can affect startup for boot drivers.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1543.003 Windows Service; T1014 Rootkit; T1068 Exploitation for Privilege Escalation

**Basis:** INFERENCE: inventory engine heuristics
- https://attack.mitre.org/techniques/T1543/003/
- https://attack.mitre.org/techniques/T1014/
- https://attack.mitre.org/techniques/T1068/

### PERS-NETSH - No non-default netsh helper DLLs

**Risk.** Netsh helper DLLs load whenever netsh runs, which some admin tooling does regularly.

**What it does.** Lists netsh helper DLLs beyond the Windows defaults.

**Side effects (inferred).** Read-only. Some VPN and networking products register helpers, and removing one breaks their netsh commands.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1546.007 Netsh Helper DLL

**Basis:** INFERENCE: inventory engine heuristics
- https://attack.mitre.org/techniques/T1546/007/

### PERS-PRINT - Print monitors and processors are Microsoft-signed

**Risk.** Port monitors and print processors are DLLs loaded by the SYSTEM spooler at boot.

**What it does.** Checks print monitors and print processors for Microsoft signatures.

**Side effects (inferred).** Read-only. Printer vendors install their own monitors, and removing one breaks printing to that printer.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1547.010 Port Monitors; T1547.012 Print Processors

**Basis:** INFERENCE: inventory engine heuristics
- https://attack.mitre.org/techniques/T1547/010/
- https://attack.mitre.org/techniques/T1547/012/

### PERS-TIMEPROV - Time providers are Microsoft-signed

**Risk.** W32Time loads provider DLLs as LocalService at startup.

**What it does.** Checks W32Time time provider DLLs for Microsoft signatures.

**Side effects (inferred).** Read-only. Some time-sync and GPS products add providers, and removing them stops that sync.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1547.003 Time Providers

**Basis:** INFERENCE: inventory engine heuristics
- https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings
- https://attack.mitre.org/techniques/T1547/003/

### PERS-BOOTEXEC - Session Manager BootExecute is default

**Risk.** BootExecute programs run before Win32 starts, before the services of an antivirus do.

**What it does.** Checks the Session Manager BootExecute value.

**Side effects (inferred).** Read-only. Disk checks and some backup or defrag tools add boot-time entries on purpose.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1547.001 Registry Run Keys / Startup Folder

**Basis:** INFERENCE: inventory engine heuristics
- https://attack.mitre.org/techniques/T1547/001/

### PERS-ROOTCA - No unexpected trusted root certificates

**Risk.** A rogue root CA lets an attacker intercept TLS silently and sign code that the machine trusts. Every root that is not on Microsoft's list of trusted roots is shown; one your organization, an antivirus or an inspection product added is expected.

**What it does.** Lists trusted root certificates that are not part of Microsoft's root program.

**Side effects (inferred).** Read-only. Corporate TLS inspection, VPN and developer tools add roots, and removing one breaks HTTPS for that tool.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1553.004 Install Root Certificate

**Basis:** INFERENCE: inventory engine heuristics
- https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/configure-trusted-roots-disallowed-certificates
- https://attack.mitre.org/techniques/T1553/004/

### PERS-COM - Per-user COM overrides (review)

**Risk.** HKCU CLSID InprocServer32 entries override machine COM registrations without admin rights. Common for persistence, but also used by OneDrive/Teams.

**What it does.** Lists per-user COM registrations that override machine-wide ones.

**Side effects (inferred).** Read-only. OneDrive, Teams and other per-user apps register these, and removing one breaks that app's integration.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1546.015 Component Object Model Hijacking

**Basis:** INFERENCE: inventory engine heuristics
- https://learn.microsoft.com/en-us/windows/win32/sysinfo/hkey-classes-root-key
- https://attack.mitre.org/techniques/T1546/015/

### PERS-POLICY - No security-weakening policy values

**Risk.** Policy keys are where attackers and debloat scripts switch off Defender, updates, SmartScreen and logging.

**What it does.** Looks for policy values that weaken Defender, updates, SmartScreen or logging.

**Side effects (inferred).** Read-only here. Values set by your organization's management are intentional; values left behind by debloat scripts usually are not.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1685 Disable or Modify Tools

**Basis:** INFERENCE: inventory engine heuristics
- https://attack.mitre.org/techniques/T1685/

### PERS-UNATTEND - No unattend/sysprep files with stored credentials

**Risk.** Leftover Unattend.xml/sysprep files often contain local admin passwords (in clear text or base64, not encrypted).

**What it does.** Looks for unattend and sysprep answer files that contain credentials.

**Side effects (inferred).** Read-only. Deleting the files after setup is safe; change any password found in them.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1552.001 Credentials In Files

**Basis:** INFERENCE: inventory engine heuristics
- https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/wsim/hide-sensitive-data-in-an-answer-file
- https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-setup-automation-overview
- https://attack.mitre.org/techniques/T1552/001/

### PERS-LISTENERS - Non-Microsoft listeners on all interfaces (review)

**Risk.** Third-party or unsigned processes listening on 0.0.0.0/:: expose services, and are how backdoors and RATs accept connections.

**What it does.** Lists non-Microsoft processes that listen on all network interfaces.

**Side effects (inferred).** Read-only. Blocking or stopping a listener breaks what it serves (sync, game or dev servers, remote tools).

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1571 Non-Standard Port; T1219 Remote Access Tools

**Basis:** INFERENCE: inventory engine heuristics
- https://attack.mitre.org/techniques/T1571/
- https://attack.mitre.org/techniques/T1219/

### PERS-BITS - No BITS job starts a program when it ends

**Risk.** A BITS transfer job survives restarts and is retried for days, and it can name a program that BITS starts when the transfer completes or fails. Malware uses that to download itself again and to come back after it was removed, from a service of Windows that firewalls let through.

**What it does.** Lists the BITS transfer jobs and flags one that starts a program when it ends, or downloads a program into a folder users can write.

**Side effects (inferred).** Read-only. Windows Update, Edge and other updaters keep BITS jobs; cancelling one of theirs only delays an update, which they start again.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1197 BITS Jobs

**Basis:** VERIFIED: MITRE ATT&CK T1197 (SetNotifyCmdLine, a program run when a job completes or errors) and Get-BitsTransfer -AllUsers (Microsoft Learn); INFERENCE: a job that downloads a program into a folder users can write
- https://attack.mitre.org/techniques/T1197/
- https://learn.microsoft.com/en-us/powershell/module/bitstransfer/get-bitstransfer

### PERS-PSPROFILE - No PowerShell profile runs for every user or holds malware-like commands

**Risk.** A PowerShell profile runs at the start of every session that loads profiles. One in the folder of PowerShell runs for every account, administrators included, and a line added to an account's profile runs each time that account opens PowerShell.

**What it does.** Lists the PowerShell profile scripts and flags one that runs for every account or holds commands of the kind malware uses.

**Side effects (inferred).** Read-only. Developers keep settings and functions in their profiles; deleting one takes them away from every session.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1546.013 PowerShell Profile

**Basis:** VERIFIED: the profile paths of PowerShell 7 under $PSHOME and the Documents folder (about_Profiles, Microsoft Learn) and MITRE ATT&CK T1546.013; INFERENCE: the WindowsPowerShell paths of Windows PowerShell 5.1, and which profiles to flag
- https://attack.mitre.org/techniques/T1546/013/
- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_profiles

### PERS-SHORTCUTS - Shortcuts start what their name says

**Risk.** A shortcut on the desktop, in the Start menu or on the taskbar can be changed to start a script host with a download command, or a browser with an extension loaded from a folder (current Google Chrome no longer takes that switch) or open to remote debugging, while it keeps its name and icon. Each click then runs the attacker's command.

**What it does.** Flags shortcuts that start a script host with malware-like commands, or a browser with an extension from a folder or open to remote debugging.

**Side effects (inferred).** Read-only. A shortcut that a tool made on purpose with such switches stops working when it is deleted.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1547.009 Shortcut Modification; T1176.001 Browser Extensions

**Basis:** VERIFIED: MITRE ATT&CK T1547.009 and T1176.001; INFERENCE: the browser switches and script hosts that are flagged
- https://attack.mitre.org/techniques/T1547/009/
- https://attack.mitre.org/techniques/T1176/001/

### PERS-BROWSEREXT - No browser extension is forced in or loaded from a folder

**Risk.** An extension sees every page the browser opens, passwords and cookies included. Malware installs its own through the ExtensionInstallForcelist policy or the Extensions registry keys, where the browser's page cannot remove it, or loads it unpacked from a folder.

**What it does.** Lists browser extensions forced in by policy or the registry, or loaded unpacked from a folder.

**Side effects (inferred).** Removing a forced extension's policy value lets users remove it from the browser; one your organization forces in comes back when Group Policy is applied again.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1176.001 Browser Extensions

**Basis:** VERIFIED: the Extensions registry keys and their update_url value, which must point to the Chrome Web Store on Windows (Chrome for Developers), the install locations 4 (unpacked) and 8 (command line) of an extension (Chromium source, manifest.mojom); INFERENCE: the ExtensionInstallForcelist policy key and its entries of an id and an update address, and that the preferences keep extensions under extensions.settings. VERIFIED (1.35.0): ExtensionInstallForcelist key and "id;update URL" entries: key SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist, entries numbered from 1; Extensions registry keys, update_url must be the store: same keys; Windows accepts store addresses only
- https://attack.mitre.org/techniques/T1176/001/
- https://chromeenterprise.google/policies/#ExtensionInstallForcelist
- https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions
- https://chromium.googlesource.com/chromium/src/+/main/extensions/common/mojom/manifest.mojom
- https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/extensioninstallforcelist
- https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/alternate-distribution-options

### PERS-PORTPROXY - No port forwarding rules (netsh portproxy)

**Risk.** A rule of netsh interface portproxy makes the IP Helper service listen on a port and pass every connection on: an attacker reaches other computers through this one, or puts Remote Desktop behind a harmless-looking port. A default Windows has none.

**What it does.** Lists the port forwarding rules of netsh interface portproxy.

**Side effects (inferred).** Removing a rule stops the forwarding once the IP Helper service restarts: a tool that relies on it (WSL port forwarding scripts, some lab setups) no longer reaches its target.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1090.001 Internal Proxy

**Basis:** VERIFIED: the v4tov4, v4tov6, v6tov4 and v6tov6 rules of netsh interface portproxy (Microsoft Learn) and MITRE ATT&CK T1090.001; INFERENCE: that the IP Helper service does the forwarding and keeps the rules under its PortProxy key
- https://attack.mitre.org/techniques/T1090/001/
- https://learn.microsoft.com/en-us/windows-server/networking/technologies/netsh/netsh-interface-portproxy

### PERS-HIDDENACCT - No local account is hidden

**Risk.** A value of 0 under Winlogon\SpecialAccounts\UserList hides an account from the sign-in screen and from Settings, and a name that ends in $ is left out by net user. An attacker keeps an administrator account that way.

**What it does.** Lists local accounts hidden from the sign-in screen or with a name ending in $.

**Side effects (inferred).** Removing the hiding value shows the account on the sign-in screen again; it changes nothing else about the account.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1564.002 Hidden Users; T1036.010 Masquerade Account Name

**Basis:** VERIFIED: MITRE ATT&CK T1564.002 (the SpecialAccounts\UserList value) and T1036.010
- https://attack.mitre.org/techniques/T1564/002/
- https://attack.mitre.org/techniques/T1036/010/

### PERS-REMOTE - No unknown doors for signing in from elsewhere

**Risk.** An SSH key in an authorized_keys file signs in without a password, so does a certificate of an authority named by TrustedUserCAKeys, a changed DefaultShell or a ForceCommand in sshd_config runs a program at each SSH sign-in, a Subsystem line starts any program for a client that asks for it, a replaced Remote Desktop service DLL (RDP Wrapper) and shadowing without consent let others into sessions. None of them is a program that a list of startup entries shows.

**What it does.** Lists SSH keys that sign in without a password, the shell and the ForceCommand of the SSH server, the DLL of the Remote Desktop service and shadowing without consent.

**Side effects (inferred).** Putting the Remote Desktop DLL back to termsrv.dll ends RDP Wrapper's several sessions at once after the service restarts; asking before shadowing makes helpdesk tools wait for the user's yes.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1098.004 SSH Authorized Keys; T1505.005 Terminal Services DLL; T1021.001 Remote Desktop Protocol; T1021.004 SSH

**Basis:** VERIFIED: the OpenSSH key files and DefaultShell (Microsoft Learn), MITRE ATT&CK T1098.004 and T1505.005; INFERENCE: the Shadow values 2 and 4 (control or view without the user's permission)
- https://attack.mitre.org/techniques/T1098/004/
- https://attack.mitre.org/techniques/T1505/005/
- https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration
- https://attack.mitre.org/techniques/T1021/001/
- https://attack.mitre.org/techniques/T1021/004/

### PERS-ADS - Nothing is hidden in alternate data streams or as hidden program files

**Risk.** An NTFS file or folder can hold more streams than the one Explorer shows; malware keeps a program or a script in one and starts it from there. Program files marked hidden and system are left out by Explorer and dir.

**What it does.** Lists alternate data streams and hidden program files in the folders where malware drops its files.

**Side effects (inferred).** Read-only. A few programs keep data of their own in streams (sync clients, older security tools); removing theirs makes them build it again.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1564.004 NTFS File Attributes; T1564.001 Hidden Files and Directories

**Basis:** VERIFIED: MITRE ATT&CK T1564.004 and T1564.001; INFERENCE: the folders read and the stream names programs write (Zone.Identifier and the like)
- https://attack.mitre.org/techniques/T1564/004/
- https://attack.mitre.org/techniques/T1564/001/

### PERS-OFFICE - Office loads nothing at start from files, and macros stay in check

**Risk.** Word loads every template and add-in in its STARTUP folder, Excel every workbook in XLSTART, and the macros of Normal.dotm, or of the template that GlobalDotName or the program folder of Word puts in its place, run in every document. Macro malware also turns on trust in the VBA object model, or every macro, so its next document needs no click.

**What it does.** Lists what Office loads at start from its STARTUP and XLSTART folders, macros in Normal.dotm and Outlook, and Trust Center values that let macros in.

**Side effects (inferred).** Putting a Trust Center value back makes Office ask about macros again, or refuse programs that write macros into documents (some add-ins and document generators do).

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1137.001 Office Template Macros; T1137.006 Add-ins; T1137 Office Application Startup

**Basis:** VERIFIED: MITRE ATT&CK T1137.001 and T1137.006; INFERENCE: the folders, the Trust Center values (AccessVBOM, VBAWarnings, Outlook Level) and LoadMacroProviderOnBoot
- https://attack.mitre.org/techniques/T1137/001/
- https://attack.mitre.org/techniques/T1137/006/
- https://attack.mitre.org/techniques/T1137/

### PERS-EARLYBOOT - Nothing unexpected runs around the start of Windows

**Risk.** SetupComplete.cmd and ErrorHandler.cmd run as SYSTEM after an installation (not with the product key of a PC maker, except on Enterprise), SetupConfig.ini names scripts that a feature update runs, Reset this PC runs the scripts ResetConfig.xml names and keeps them through the reset, the firmware can hand Windows a program to run (WPBT), a service added to Safe Mode runs where security tools do not, and a file set to replace a Windows file at the next restart gets past the protection of running files.

**What it does.** Lists Windows Setup scripts, the scripts Reset this PC runs, the program the firmware hands Windows, Safe Mode services of unsigned programs, the Safe Mode shell and files set to replace Windows files at restart.

**Side effects (inferred).** Read-only, except putting the Safe Mode shell back to cmd.exe. PC makers leave Setup scripts and WPBT programs on purpose; removing theirs takes away their tools.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1542.001 System Firmware; T1688 Safe Mode Boot; T1037 Boot or Logon Initialization Scripts

**Basis:** VERIFIED: SetupComplete.cmd and ErrorHandler.cmd run with local system permissions (Microsoft Learn, Add a custom script to Windows Setup); WPBT binaries are stored in System32 and run at start (Eclypsium); MITRE ATT&CK T1542.001 and T1688; INFERENCE: the file name wpbbin.exe and which Safe Mode entries are flagged
- https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/add-a-custom-script-to-windows-setup
- https://eclypsium.com/research/everyone-gets-a-rootkit/
- https://attack.mitre.org/techniques/T1542/001/
- https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/resetconfig-xml-reference-s14
- https://attack.mitre.org/techniques/T1688/
- https://attack.mitre.org/techniques/T1037/

### PERS-EVASION - The tools that watch this PC are not blinded

**Risk.** ETWEnabled = 0 or the COMPlus_ETWEnabled variable stops .NET Framework programs from reporting to Event Tracing for Windows, which security tools read; an AMSI provider that is not signed sees every script and can let any through; a code integrity policy can keep the drivers of security tools from loading; a persistent network filter (EDRSilencer) cuts a security product off from the network while it keeps running.

**What it does.** Flags .NET event tracing switched off, AMSI providers that are not signed, code integrity policies, and persistent network filters that block a security product.

**Side effects (inferred).** Turning .NET event tracing back on lets security tools see .NET programs again; nothing a user does changes. An App Control policy your organization deploys is meant to be there. Removing a network filter lets the security product report again.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1685 Disable or Modify Tools

**Basis:** VERIFIED: MITRE ATT&CK T1685, and that AMSI providers enroll under HKLM\SOFTWARE\Microsoft\AMSI\Providers with their COM class under HKLM\SOFTWARE\Classes\CLSID (Microsoft Learn, AMSI developer audience); INFERENCE: the ETWEnabled value and variables, and the policy files of App Control; 1.21.0: the persistent filters of EDRSilencer (its source) and how the filtering service stores them (seen on Windows 11 24H2, docs/REVIEW.md)
- https://attack.mitre.org/techniques/T1685/
- https://learn.microsoft.com/en-us/windows/win32/amsi/dev-audience
- https://github.com/netero1010/EDRSilencer
- https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-wfp

### PERS-DLLHIJACK - No phantom DLL waits where a Windows program looks for it

**Risk.** Some Windows services and programs load a DLL by name that Windows does not ship (wlbsctrl.dll, WptsExtensions.dll, TSMSISrv.dll and others). A file of that name in System32 runs inside the service, with its rights (SYSTEM for several of them), at every start.

**What it does.** Flags DLLs that Windows does not ship, found where a Windows service or program loads them by name.

**Side effects (inferred).** Read-only. Deleting such a file stops what it does inside the service at the next start of that service.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1574.001 DLL

**Basis:** VERIFIED: MITRE ATT&CK T1574.001; the DLL names and the programs that load them, from the research each entry of docs/RESEARCH-1.15.md cites
- https://attack.mitre.org/techniques/T1574/001/
- https://itm4n.github.io/cdpsvc-dll-hijacking/
- https://posts.specterops.io/lateral-movement-scm-and-dll-hijacking-primer-d2f61e8ab992
- https://hijacklibs.net/

### PERS-PIPES - No named pipe of an attack tool is open

**Risk.** Cobalt Strike, Covenant, PoshC2 and other attack tools talk between their parts through named pipes, under default names that their operators often leave as they are. Such a pipe open now means the tool runs now.

**What it does.** Flags named pipes open now under the default names of attack tools.

**Side effects (inferred).** Read-only. A red-team exercise or a security product test may open such pipes on purpose.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1559 Inter-Process Communication; T1055 Process Injection

**Basis:** VERIFIED: the pipe names of four Sigma rules (SigmaHQ, Detection Rule License 1.1), named with their authors on each item
- https://github.com/SigmaHQ/sigma/tree/master/rules/windows/pipe_created
- https://github.com/SigmaHQ/Detection-Rule-License
- https://attack.mitre.org/techniques/T1559/
- https://attack.mitre.org/techniques/T1055/

### PERS-MASQUERADE - No process poses as a Windows program

**Risk.** Malware names itself svchost.exe or lsass.exe and runs from another folder, takes a name one letter away (scvhost.exe), or starts a copy that the right parent did not start, so that a glance at a process list passes over it.

**What it does.** Flags processes named like Windows programs that run from another folder, are one letter away from one, or were started by the wrong parent.

**Side effects (inferred).** Read-only. Ending such a process from its row stops it until whatever started it starts it again.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1036.005 Match Legitimate Resource Name or Location

**Basis:** VERIFIED: MITRE ATT&CK T1036.005; INFERENCE: the folders and parents of the Windows programs, read on Windows 10 22H2
- https://attack.mitre.org/techniques/T1036/005/

### PERS-REGHIDE - No program or script is stored in the registry

**Risk.** Fileless malware keeps its code in a registry value (a program, a program in base64, a script) and starts it with a short command elsewhere, and gives values names with a NUL that regedit cannot show. No file on disk holds it. Binary data among the console settings (HKCU\Console) is where the remote-access trojan ValleyRAT keeps its settings and plug-ins.

**What it does.** Walks the registry for values that hold a program or a script and for names regedit cannot show.

**Side effects (inferred).** Removing a value takes away the code it held; the command that started it stays until it is removed too, and fails from then on.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1027.011 Fileless Storage; T1112 Modify Registry

**Basis:** VERIFIED: MITRE ATT&CK T1027.011 and T1112; Splunk and Malwarebytes on ValleyRAT; INFERENCE: the parts of the registry walked and the markers of a program or a script
- https://attack.mitre.org/techniques/T1027/011/
- https://attack.mitre.org/techniques/T1112/

### PERS-VULNDRV - No known vulnerable or malicious driver is installed

**Risk.** An attacker with administrator rights loads a signed driver with a known flaw to reach the kernel and switch off security tools (bring your own vulnerable driver). Programs that tune hardware install such drivers too, and some of them let any user into the kernel.

**What it does.** Looks every installed driver up in the LOLDrivers list of known vulnerable and malicious drivers, by its file hash and its Authenticode hash.

**Side effects (inferred).** Read-only. Removing such a driver stops the program that installed it (fan, RGB and overclocking tools, older anti-cheat) from working until it is updated.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1068 Exploitation for Privilege Escalation; T1014 Rootkit; T1543.003 Windows Service

**Basis:** VERIFIED: the SHA-256 and Authenticode SHA-256 of the known samples in the LOLDrivers list (Apache License 2.0; tools/loldrivers.json says when it was read); the Authenticode hash as AppLocker computes it, compared on this PC
- https://www.loldrivers.io/
- https://github.com/magicsword-io/LOLDrivers
- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules
- https://attack.mitre.org/techniques/T1068/
- https://attack.mitre.org/techniques/T1014/
- https://attack.mitre.org/techniques/T1543/003/

### PERS-ROOTKIT - No sign of a rootkit

**Risk.** A rootkit hides processes, files and connections from the programs it has entered. What it cannot hide as easily is that two views disagree: a process that one list shows and another does not, a connection of a process no list shows, a driver that runs without its file, its own configuration key, or a kernel started with its signature checks off.

**What it does.** Compares process lists read two ways, network connections with the processes, running drivers with their files, and the options the kernel started with, and looks for the configuration key of r77.

**Side effects (inferred).** Read-only. A process that starts or ends while the lists are read is read twice to rule that out, so the cross-checks make the scan a few seconds longer.

**Impact (None).** Read-only. Review the items on the Running & Persistence tab, where entries can be disabled or removed with journaling.

**ATT&CK:** T1014 Rootkit; T1553.006 Code Signing Policy Modification

**Basis:** VERIFIED: MITRE ATT&CK T1014 and T1553.006, the $77 prefix and configuration key of r77 (its project page); INFERENCE: the cross-checks
- https://attack.mitre.org/techniques/T1014/
- https://github.com/bytecode77/r77-rootkit
- https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option
- https://attack.mitre.org/techniques/T1553/006/

## Lockdown (opt-in)

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| LOCK-RUNLIST | Medium | Run keys are not processed at sign-in | T1547.001 | DisableLocalMachineRun = 1 and DisableCurrentUserRun = 1 ("Do not process the legacy run list") | Not set: the Run keys are processed | High |  |
| LOCK-RUNONCE | Low | RunOnce keys are not processed | T1547.001 | DisableLocalMachineRunOnce = 1 and DisableCurrentUserRunOnce = 1 ("Do not process the run once list") | Not set: the RunOnce keys are processed | High |  |
| LOCK-SHELLEXT | Low | Explorer loads approved shell extensions only | T1546.015 | EnforceShellExtensionSecurity = 1 ("Allow only per user or approved shell extensions") | Not set: any registered shell extension is loaded | Medium |  |
| LOCK-OFFICEADDINS | Medium | Office loads signed add-ins from trusted publishers only | T1137.006 | RequireAddinSig = 1 and NoTBPromptUnsignedAddin = 1 for Word, Excel and PowerPoint ("Require that application add-ins are signed by Trusted Publisher", and block the others without asking) | Not set: add-ins are loaded without a signature check | High |  |
| LOCK-WSL | Low | WSL is off | T1202, T1564.006 | AllowWSL = 0 | Not configured: WSL allowed | High |  |
| LOCK-USBEXEC | Medium | Programs cannot be started from removable disks | T1091 | Removable Disks: Deny execute access (Deny_Execute = 1) | Not set: programs run from removable disks | Medium |  |
| LOCK-USBALL | Medium | All removable storage is blocked | T1091, T1052.001 | All Removable Storage classes: Deny all access (Deny_All = 1) | Not set: removable storage is usable | High |  |

### LOCK-RUNLIST - Run keys are not processed at sign-in

**Risk.** The Run keys are where most commodity malware registers itself, because a program needs no rights to write the one of its user. With this policy Explorer ignores both Run lists, so an entry there starts nothing.

**What it does.** Makes Explorer ignore the Run keys of the computer and of the user at sign-in.

**Side effects (inferred).** Programs that start from a Run key no longer start by themselves: OneDrive, the Windows Security tray icon, updaters, sync clients and most tray programs. They still work when started by hand, and services, scheduled tasks and the Startup folder keep running.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-logon

**Impact (High).** Everything that starts from a Run key stops starting at sign-in: OneDrive, the Windows Security tray icon, updaters and most tray programs. Services, scheduled tasks and the Startup folder are not affected.

**ATT&CK:** T1547.001 Registry Run Keys / Startup Folder

**Basis:** VERIFIED: the policy, its two value names and its key, per the Policy CSP page; INFERENCE: that Explorer on Windows 10 and 11 still honours it (the policy text names the run lists of Windows Vista and earlier)
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-logon
- https://attack.mitre.org/techniques/T1547/001/

### LOCK-RUNONCE - RunOnce keys are not processed

**Risk.** A RunOnce entry runs one time at the next sign-in or start and then deletes itself, which makes it a quiet way to run something after a restart. With this policy Windows ignores both RunOnce lists.

**What it does.** Makes Windows ignore the RunOnce keys of the computer and of the user.

**Side effects (inferred).** Setup programs, drivers and updates that register a step to run once after a restart never run that step, so the installation stays unfinished. Turn the lock off while installing software.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-logon

**Impact (High).** Installers and updates that finish their work after a restart through RunOnce do not complete. Turn the lock off before installing software or drivers.

**ATT&CK:** T1547.001 Registry Run Keys / Startup Folder

**Basis:** VERIFIED: the policy, its two value names and its key, per the Policy CSP page; INFERENCE: that Windows 10 and 11 still honour it
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-logon
- https://attack.mitre.org/techniques/T1547/001/

### LOCK-SHELLEXT - Explorer loads approved shell extensions only

**Risk.** A shell extension is a DLL that Explorer loads into itself for menus, icons and property sheets. With this policy Explorer runs only the extensions on the approved lists of the computer and of the user.

**What it does.** Makes Explorer run only the shell extensions that are on the approved list of the computer or of the user.

**Side effects (verified).** Context menu entries, icon overlays and property pages of software that is not on an approved list are no longer shown. A program can still add an extension to the approved list of its own user.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-windowsexplorer

**Impact (Medium).** Menu entries, icon overlays and property pages of software that did not put itself on an approved list disappear from Explorer. The per-user list can be written without administrator rights, so this stops extensions registered for the whole computer, not ones a program adds for its own user.

**ATT&CK:** T1546.015 Component Object Model Hijacking

**Basis:** VERIFIED: the policy, its value name, its key and the two approved lists, per the Policy CSP page
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-windowsexplorer
- https://attack.mitre.org/techniques/T1546/015/

### LOCK-OFFICEADDINS - Office loads signed add-ins from trusted publishers only

**Risk.** An Office add-in is code that Word, Excel or PowerPoint load at every start. By default Office does not check who signed it. With this policy an add-in must be signed by a publisher on the trusted list or it is not loaded.

**What it does.** Makes Word, Excel and PowerPoint load an add-in only when it is signed by a publisher on the trusted list, and block the others without asking.

**Side effects (inferred).** Unsigned add-ins, and add-ins whose publisher is not trusted on this PC, are disabled, and users are not offered to enable them. In-house add-ins need to be signed and their certificate trusted first.

**Impact (High).** Add-ins without a signature, or signed by a publisher that is not trusted on this PC, stop loading, without a prompt to enable them; the publisher has to be trusted first.

**ATT&CK:** T1137.006 Add-ins

**Basis:** VERIFIED: both policies are part of the Microsoft 365 Apps security baseline (read from an audit file of that baseline), and the DISA STIGs give their key under 16.0\<app>\Security (Word 2016 V-71059 and V-71063; Microsoft 365 Apps V-223337 and V-223384 for Excel and PowerPoint). INFERENCE: the key of RequireAddinSig for Excel and PowerPoint, by the pattern of Word
- https://techcommunity.microsoft.com/t5/microsoft-security-baselines/security-baseline-for-m365-apps-for-enterprise-v2306/ba-p/3858702
- https://www.stigviewer.com/stig/microsoft_office_365_proplus/2026-02-12/finding/V-223337
- https://www.stigviewer.com/stig/microsoft_office_365_proplus/2026-02-12/finding/V-223384
- https://attack.mitre.org/techniques/T1137/006/

### LOCK-WSL - WSL is off

**Risk.** WSL runs a Linux system beside Windows, where Windows security tools see little of what it does. On a PC that does not need it, the lock keeps its distributions from starting. Linux containers of WSL have a policy of their own, AllowWSLContainer.

**What it does.** Turns WSL off with its policy, so no Linux distribution starts.

**Side effects (verified).** Every WSL distribution stops starting, and with it Docker Desktop on the WSL engine and remote development in WSL, until the lock is turned off. Applies to WSL from the Microsoft Store.

- https://learn.microsoft.com/en-us/windows/wsl/intune

**Impact (High).** No WSL distribution starts: Docker Desktop with the WSL engine, remote development in WSL and every Linux tool in WSL stop until the lock is turned off.

**ATT&CK:** T1202 Indirect Command Execution; T1564.006 Run Virtual Instance

**Basis:** VERIFIED: Microsoft WSL ADMX and Intune settings for WSL (AllowWSL, DWORD 1 allowed, 0 disabled; read by WSL from the Store only)
- https://learn.microsoft.com/en-us/windows/wsl/intune
- https://github.com/microsoft/WSL/blob/master/intune/WSL.admx
- https://attack.mitre.org/techniques/T1202/
- https://attack.mitre.org/techniques/T1564/006/

### LOCK-USBEXEC - Programs cannot be started from removable disks

**Risk.** A USB drive or memory card is a way to bring a program onto a PC past every download check. With this policy Windows denies execute access on removable disks, so programs there can be read and copied and not run. A script can still be read by a script host.

**What it does.** Denies execute access on removable disks, so programs there can be copied and not started.

**Side effects (verified).** Portable programs and installers on USB drives and memory cards do not start until they are copied to the PC. The change applies after a restart.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-removablestorage

**Impact (Medium).** Portable programs and installers do not start from USB drives and memory cards until they are copied to the PC. Applies after a restart.

**ATT&CK:** T1091 Replication Through Removable Media

**Basis:** VERIFIED: the policy, its value name and its key, per the Policy CSP page, which also says a change of access rights applies at restart
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-removablestorage
- https://attack.mitre.org/techniques/T1091/

### LOCK-USBALL - All removable storage is blocked

**Risk.** Removable storage carries files in and data out without touching the network. With this policy Windows denies read and write access to every class of removable storage.

**What it does.** Denies all read and write access to removable storage of every class.

**Side effects (verified).** USB drives, memory cards, CD and DVD drives and phones in file transfer mode cannot be used on this PC. The change applies after a restart.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-removablestorage

**Impact (High).** USB drives, memory cards, phones in file transfer mode, CD and DVD drives cannot be read or written by anyone on this PC. Applies after a restart. The service Portable Device Enumerator (WPDBusEnum) enforces it: do not disable that service.

**ATT&CK:** T1091 Replication Through Removable Media; T1052.001 Exfiltration over USB

**Basis:** VERIFIED: the policy, its value name and its key, per the Policy CSP page
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-removablestorage
- https://attack.mitre.org/techniques/T1091/
- https://attack.mitre.org/techniques/T1052/001/

## Microsoft Security Baseline

| ID | Severity | Check | ATT&CK | Recommended | Windows default | Impact | Profiles |
|---|---|---|---|---|---|---|---|
| MSB-10003 | Medium | Allow Administrator account lockout |  | System Access\AllowAdministratorLockout = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10100 | Low | Length of password history maintained |  | Length of password history maintained = 24 or higher | Not configured (effective None) | Medium | Baseline |
| MSB-10103 | High | Store passwords using reversible encryption |  | System Access\ClearTextPassword = 0 | Not configured (effective 0) | Medium | Baseline |
| MSB-10202 | Medium | Domain member: Digitally encrypt or sign secure channel data (always) |  | RequireSignOrSeal = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10203 | Medium | Domain member: Digitally encrypt secure channel data (when possible) |  | SealSecureChannel = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10204 | Medium | Domain member: Digitally sign secure channel data (when possible) |  | SignSecureChannel = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10205 | Medium | Domain member: Disable machine account password changes |  | DisablePasswordChange = 0 | Not configured (effective 0) | Medium | Baseline |
| MSB-10207 | Medium | Domain member: Require strong (Windows 2000 or later) session key |  | RequireStrongKey = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10209 | Low | Interactive logon: Smart card removal behavior |  | ScRemoveOption = 1 (also accepted: 1, 2) | Not configured (effective 0) | Medium | Baseline |
| MSB-10210 | Medium | Microsoft network client: Digitally sign communications (always) |  | RequireSecuritySignature = 1 | Not configured | Medium | Baseline |
| MSB-10211 | Medium | Microsoft network client: Send unencrypted password to third-party SMB servers |  | EnablePlainTextPassword = 0 | Not configured (effective 0) | Medium | Baseline |
| MSB-10212 | Medium | Microsoft network server: Digitally sign communications (always) |  | RequireSecuritySignature = 1 | Not configured | Medium | Baseline |
| MSB-10213 | Medium | Network access: Allow anonymous SID/Name translation |  | System Access\LSAAnonymousNameLookup = 0 | Not configured (effective 0) | Medium | Baseline |
| MSB-10218 | Medium | Network security: Allow LocalSystem NULL session fallback |  | allownullsessionfallback = 0 | Not configured (effective 0) | Medium | Baseline |
| MSB-10224 | Medium | System objects: Strengthen default permissions of internal system objects (e.g. Symbolic Links) |  | ProtectionMode = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10232 | Medium | User Account Control: Behavior of the elevation prompt for administrators running with Administrator protection |  | ConsentPromptBehaviorEnhancedAdmin = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10228 | Medium | User Account Control: Detect application installations and prompt for elevation |  | EnableInstallerDetection = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10229 | Medium | User Account Control: Only elevate UIAccess applications that are installed in secure locations |  | EnableSecureUIAPaths = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10231 | Medium | User Account Control: Virtualize file and registry write failures to per-user locations |  | EnableVirtualization = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10301 | Medium | User right: Access Credential Manager as a trusted caller |  | No one | No one | None |  |
| MSB-10302 | Medium | User right: Access this computer from the network |  | BUILTIN\Remote Desktop Users, BUILTIN\Administrators | BUILTIN\Backup Operators, BUILTIN\Users, BUILTIN\Administrators, Everyone | None |  |
| MSB-10303 | Medium | User right: Act as part of the operating system |  | No one | No one | None |  |
| MSB-10304 | Medium | User right: Allow log on locally |  | BUILTIN\Users, BUILTIN\Administrators | BUILTIN\Backup Operators, BUILTIN\Users, BUILTIN\Administrators, COMPUTERNAME\Guest | None |  |
| MSB-10305 | Medium | User right: Back up files and directories |  | BUILTIN\Administrators | BUILTIN\Administrators, BUILTIN\Backup Operators | None |  |
| MSB-10306 | Medium | User right: Create a pagefile |  | BUILTIN\Administrators | BUILTIN\Administrators | None |  |
| MSB-10307 | Medium | User right: Create a token object |  | No one | No one | None |  |
| MSB-10308 | Medium | User right: Create global objects |  | NT AUTHORITY\SERVICE, BUILTIN\Administrators, NT AUTHORITY\NETWORK SERVICE, NT AUTHORITY\LOCAL SERVICE | NT AUTHORITY\SERVICE, BUILTIN\Administrators, NT AUTHORITY\NETWORK SERVICE, NT AUTHORITY\LOCAL SERVICE | None |  |
| MSB-10309 | Medium | User right: Create permanent shared objects |  | No one | No one | None |  |
| MSB-10310 | Medium | User right: Debug programs |  | BUILTIN\Administrators | BUILTIN\Administrators | None |  |
| MSB-10311 | Medium | User right: Deny access to this computer from the network |  | NT AUTHORITY\Local account | COMPUTERNAME\Guest | None |  |
| MSB-10312 | Medium | User right: Deny log on through Remote Desktop Services |  | NT AUTHORITY\Local account | No one | None |  |
| MSB-10313 | Medium | User right: Enable computer and user accounts to be trusted for delegation |  | No one | No one | None |  |
| MSB-10314 | Medium | User right: Force shutdown from a remote system |  | BUILTIN\Administrators | BUILTIN\Administrators | None |  |
| MSB-10315 | Medium | User right: Impersonate a client after authentication |  | NT AUTHORITY\SERVICE, BUILTIN\Administrators, NT AUTHORITY\NETWORK SERVICE, NT AUTHORITY\LOCAL SERVICE, RESTRICTED SERVICES\PrintSpoolerService | NT AUTHORITY\SERVICE, BUILTIN\Administrators, NT AUTHORITY\NETWORK SERVICE, NT AUTHORITY\LOCAL SERVICE | None |  |
| MSB-10316 | Medium | User right: Load and unload device drivers |  | BUILTIN\Administrators | BUILTIN\Administrators | None |  |
| MSB-10317 | Medium | User right: Lock pages in memory |  | No one | No one | None |  |
| MSB-10318 | Medium | User right: Manage auditing and security log |  | BUILTIN\Administrators | BUILTIN\Administrators | None |  |
| MSB-10319 | Medium | User right: Modify firmware environment values |  | BUILTIN\Administrators | BUILTIN\Administrators | None |  |
| MSB-10320 | Medium | User right: Perform volume maintenance tasks |  | BUILTIN\Administrators | BUILTIN\Administrators | None |  |
| MSB-10321 | Medium | User right: Profile single process |  | BUILTIN\Administrators | BUILTIN\Administrators | None |  |
| MSB-10322 | Medium | User right: Restore files and directories |  | BUILTIN\Administrators | BUILTIN\Backup Operators, BUILTIN\Administrators | None |  |
| MSB-10323 | Medium | User right: Take ownership of files or other objects |  | BUILTIN\Administrators | BUILTIN\Administrators | None |  |
| MSB-10417 | Low | Other Policy Change Events |  | {0CCE9234-69AE-11D9-BED3-505054503030} = Failure | Not configured (effective No Auditing) | Medium | Baseline |
| MSB-10501 | Medium | EnableFirewall (Domain Profile, Policy) |  | EnableFirewall = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10503 | Medium | Inbound Connections (Domain Profile, Policy) |  | DefaultInboundAction = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10505 | Medium | Outbound Connections (Domain Profile, Policy) |  | DefaultOutboundAction = 0 (also accepted: 1) | Not configured (effective 0) | Medium | Baseline |
| MSB-10507 | Low | Display a notification (Domain Profile, Policy) |  | DisableNotifications = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10509 | Medium | Log size limit (Domain Profile, Policy) |  | LogFileSize = 16384 or higher | Not configured (effective 4096) | Medium | Baseline |
| MSB-10511 | Medium | Log dropped packets (Domain Profile, Policy) |  | LogDroppedPackets = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10513 | Low | Log successful connections (Domain Profile, Policy) |  | LogSuccessfulConnections = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10515 | Medium | EnableFirewall (Private Profile, Policy) |  | EnableFirewall = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10517 | Medium | Inbound Connections (Private Profile, Policy) |  | DefaultInboundAction = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10519 | Medium | Outbound Connections (Private Profile, Policy) |  | DefaultOutboundAction = 0 (also accepted: 1) | Not configured (effective 0) | Medium | Baseline |
| MSB-10521 | Low | Display a notification (Private Profile, Policy) |  | DisableNotifications = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10523 | Medium | Log size limit (Private Profile, Policy) |  | LogFileSize = 16384 or higher | Not configured (effective 4096) | Medium | Baseline |
| MSB-10525 | Medium | Log dropped packets (Private Profile, Policy) |  | LogDroppedPackets = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10527 | Low | Log successful connections (Private Profile, Policy) |  | LogSuccessfulConnections = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10529 | Medium | EnableFirewall (Public Profile, Policy) |  | EnableFirewall = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10531 | Medium | Inbound Connections (Public Profile, Policy) |  | DefaultInboundAction = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10533 | Medium | Outbound Connections (Public Profile, Policy) |  | DefaultOutboundAction = 0 (also accepted: 1) | Not configured (effective 0) | Medium | Baseline |
| MSB-10535 | Low | Display a notification (Public Profile, Policy) |  | DisableNotifications = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10537 | Low | Apply local firewall rules (Public Profile, Policy) |  | AllowLocalPolicyMerge = 0 | Not configured (effective 1) | Medium | Baseline |
| MSB-10538 | Low | Apply local connection security rules (Public Profile, Policy) |  | AllowLocalIPsecPolicyMerge = 0 | Not configured (effective 1) | Medium | Baseline |
| MSB-10539 | Medium | Log size limit (Public Profile, Policy) |  | LogFileSize = 16384 or higher | Not configured (effective 4096) | Medium | Baseline |
| MSB-10541 | Medium | Log dropped packets (Public Profile, Policy) |  | LogDroppedPackets = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10543 | Low | Log successful connections (Public Profile, Policy) |  | LogSuccessfulConnections = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10600 | Low | Personalization: Prevent enabling lock screen camera |  | NoLockScreenCamera = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10601 | Low | Personalization: Prevent enabling lock screen slide show |  | NoLockScreenSlideshow = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10621 | Medium | Configure SMB v1 client driver |  | Start = 4 | Not configured (effective 1) | Medium | Baseline |
| MSB-10622 | Medium | Configure SMB v1 server |  | SMB1 = 0 | Not configured (effective 1) | Medium | Baseline |
| MSB-10657 | Medium | DNS Client: Configure NetBIOS settings |  | EnableNetbios = 0 | Not configured | Medium | Baseline |
| MSB-10710 | Medium | Lanman Server: Audit client does not support encryption |  | AuditClientDoesNotSupportEncryption = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10711 | Medium | Lanman Server: Audit client does not support signing |  | AuditClientDoesNotSupportSigning = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10712 | Medium | Lanman Server: Audit insecure guest logon |  | AuditInsecureGuestLogon = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10713 | Medium | Lanman Server: Enable authentication rate limiter |  | EnableAuthRateLimiter = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10714 | Medium | Lanman Server: Enable remote mailslots |  | EnableMailslots = 0 | Not configured (effective 0) | Medium | Baseline |
| MSB-10715 | Medium | Lanman Server: Mandate the maximum version of SMB |  | MaxSmb2Dialect = 785 | Not configured | Medium | Baseline |
| MSB-10716 | Medium | Lanman Server: Mandate the minimum version of SMB |  | MinSmb2Dialect = 768 or higher | Not configured | Medium | Baseline |
| MSB-10717 | Medium | Lanman Server: Set authentication rate limiter delay (milliseconds) |  | InvalidAuthenticationDelayTimeInMs = 2000 or higher | Not configured | Medium | Baseline |
| MSB-10720 | Medium | Lanman Workstation: Audit insecure guest logon |  | AuditInsecureGuestLogon = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10721 | Medium | Lanman Workstation: Audit server does not support encryption |  | AuditServerDoesNotSupportEncryption = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10722 | Medium | Lanman Workstation: Audit server does not support signing |  | AuditServerDoesNotSupportSigning = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10723 | Medium | Lanman Workstation: Enable remote mailslots |  | EnableMailslots = 0 | Not configured (effective 0) | Medium | Baseline |
| MSB-10724 | Medium | Lanman Workstation: Mandate the maximum version of SMB |  | MaxSmb2Dialect = 785 | Not configured | Medium | Baseline |
| MSB-10725 | Medium | Lanman Workstation: Mandate the minimum version of SMB |  | MinSmb2Dialect = 768 or higher | Not configured | Medium | Baseline |
| MSB-10726 | Medium | Lanman Workstation: Require Encryption |  | RequireEncryption = 0 (also accepted: 1) | Not configured (effective 0) | Medium | Baseline |
| MSB-10652 | Medium | Network Connections: Prohibit use of Internet Connection Sharing on your DNS domain network |  | NC_ShowSharedAccessUI = 0 | Not configured (effective 1) | Medium | Baseline |
| MSB-10655 | Medium | Windows Connection Manager: Prohibit connection to non-domain networks when connected to domain authenticated network |  | fBlockNonDomain = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10656 | Medium | WLAN Service: WLAN Settings: Allow Windows to automatically connect to suggested open hotspots, to networks shared by contacts, and to ho... |  | AutoConnectAllowedOEM = 0 | Not configured (effective 1) | Medium | Baseline |
| MSB-10660 | Medium | Configure Redirection Guard |  | RedirectionGuardPolicy = 1 | Not configured | Medium | Baseline |
| MSB-10661 | Medium | Configure RPC connection settings (RpcUseNamedPipeProtocol) |  | RpcUseNamedPipeProtocol = 0 | Not configured | Medium | Baseline |
| MSB-10662 | Medium | Configure RPC connection settings (RpcAuthentication) |  | RpcAuthentication = 0 (also accepted: 1) | Not configured | Medium | Baseline |
| MSB-10663 | Medium | Configure RPC listener settings (RpcProtocols) |  | RpcProtocols = 5 | Not configured | Medium | Baseline |
| MSB-10664 | Medium | Configure RPC listener settings (ForceKerberosForRpc) |  | ForceKerberosForRpc = 0 (also accepted: 1) | Not configured | Medium | Baseline |
| MSB-10665 | Medium | Configure RPC over TCP port |  | RpcTcpPort = 0 | Not configured | Medium | Baseline |
| MSB-10667 | Medium | Manage processing of Queue-specific files |  | CopyFilesPolicy = 1 (also accepted: 0) | Not configured | Medium | Baseline |
| MSB-10671 | Medium | Credentials Delegation: Remote host allows delegation of non-exportable credentials |  | AllowProtectedCreds = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10672 | Medium | Device Guard: Turn On Virtualization Based Security (Policy) |  | EnableVirtualizationBasedSecurity = 1 | Not configured | Medium | Baseline |
| MSB-10673 | Medium | Device Guard: Virtualization Based Protection of Code Integrity (Policy) |  | HypervisorEnforcedCodeIntegrity = 1 | Not configured | Medium | Baseline |
| MSB-10674 | Medium | Device Guard: Credential Guard Configuration (Policy) |  | LsaCfgFlags = 1 | Not configured | Medium | Baseline |
| MSB-10698 | Medium | Device Guard: Kernel-mode Hardware-enforced Stack Protection (Policy) |  | ConfigureKernelShadowStacksLaunch = 1 | Not configured | Medium | Baseline |
| MSB-10675 | Medium | Device Guard: Select Platform Security Level (Policy) |  | RequirePlatformSecurityFeatures = 1 (also accepted: 3) | Not configured | Medium | Baseline |
| MSB-10676 | Medium | Device Guard: Secure Launch Configuration (Policy) |  | ConfigureSystemGuardLaunch = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10677 | Medium | Device Guard: Require UEFI Memory Attributes Table (Policy) |  | HVCIMATRequired = 1 | Not configured | Medium | Baseline |
| MSB-10678 | Medium | Device Installation: Device Installation Restrictions: Prevent installation of devices using drivers that match an device setup class (Re... |  | DenyDeviceClassesRetroactive = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10680 | Medium | Early Launch Antimalware: Boot-Start Driver Initialization Policy |  | DriverLoadPolicy = 3 (also accepted: 1, 8) | Not configured (effective 3) | Medium | Baseline |
| MSB-10683 | Medium | Internet Communication Management: Internet Communication settings: Turn off downloading of print drivers over HTTP |  | DisableWebPnPDownload = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10684 | Medium | Internet Communication Management: Internet Communication settings: Turn off Internet download for Web publishing and online ordering wiz... |  | NoWebServices = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10730 | Medium | KDC: Configure hash algorithms for certificate logon |  | PKINITHashAlgorithmConfigurationEnabled = 1 | Not configured | Medium | Baseline |
| MSB-10731 | Medium | KDC: Configure hash algorithms for certificate logon (SHA-1) |  | PKINITSHA1 = 0 | Not configured | Medium | Baseline |
| MSB-10732 | Medium | KDC: Configure hash algorithms for certificate logon (SHA-256) |  | PKINITSHA256 = 3 | Not configured | Medium | Baseline |
| MSB-10733 | Medium | KDC: Configure hash algorithms for certificate logon (SHA-384) |  | PKINITSHA384 = 3 | Not configured | Medium | Baseline |
| MSB-10734 | Medium | KDC: Configure hash algorithms for certificate logon (SHA-512) |  | PKINITSHA512 = 3 | Not configured | Medium | Baseline |
| MSB-10735 | Medium | Kerberos: Configure hash algorithms for certificate logon |  | PKINITHashAlgorithmConfigurationEnabled = 1 | Not configured | Medium | Baseline |
| MSB-10736 | Medium | Kerberos: Configure hash algorithms for certificate logon (SHA-1) |  | PKINITSHA1 = 0 | Not configured | Medium | Baseline |
| MSB-10737 | Medium | Kerberos: Configure hash algorithms for certificate logon (SHA-256) |  | PKINITSHA256 = 3 | Not configured | Medium | Baseline |
| MSB-10738 | Medium | Kerberos: Configure hash algorithms for certificate logon (SHA-384) |  | PKINITSHA384 = 3 | Not configured | Medium | Baseline |
| MSB-10739 | Medium | Kerberos: Configure hash algorithms for certificate logon (SHA-512) |  | PKINITSHA512 = 3 | Not configured | Medium | Baseline |
| MSB-10701 | Medium | LAPS: Configure password backup directory |  | BackupDirectory = 2 (also accepted: 1) | Not configured | Medium | Baseline |
| MSB-10702 | Medium | LAPS: Enable password backup for DSRM accounts |  | ADBackupDSRMPassword = 1 | Not configured | Medium | Baseline |
| MSB-10703 | Medium | LAPS: Enable password encryption |  | ADPasswordEncryptionEnabled = 1 | Not configured | Medium | Baseline |
| MSB-10699 | Medium | Local Security Authority: Allow Custom SSPs and APs to be loaded into LSASS |  | AllowCustomSSPsAPs = 0 | Not configured | Medium | Baseline |
| MSB-10686 | Medium | Logon: Enumerate local users on domain-joined computers |  | EnumerateLocalUsers = 0 | Not configured (effective 0) | Medium | Baseline |
| MSB-10687 | Medium | Logon: Turn on convenience PIN sign-in |  | AllowDomainPINLogon = 0 | Not configured (effective 0) | Medium | Baseline |
| MSB-10688 | Medium | Sleep Settings: Allow standby states (S1-S3) when sleeping (on battery) |  | DCSettingIndex = 0 | Not configured (effective 1) | Medium | Baseline |
| MSB-10689 | Medium | Sleep Settings: Allow standby states (S1-S3) when sleeping (plugged in) |  | ACSettingIndex = 0 | Not configured (effective 1) | Medium | Baseline |
| MSB-10690 | Medium | Sleep Settings: Require a password when a computer wakes (on battery) |  | DCSettingIndex = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10691 | Medium | Sleep Settings: Require a password when a computer wakes (plugged in) |  | ACSettingIndex = 1 | Not configured (effective 1) | Medium | Baseline |
| MSB-10692 | Medium | Remote Assistance: Configure Solicited Remote Assistance |  | fAllowToGetHelp = 0 | Not configured (effective 1) | Medium | Baseline |
| MSB-10697 | Medium | Remote Procedure Call: Restrict Unauthenticated RPC clients |  | RestrictRemoteClients = 1 (also accepted: 2) | Not configured (effective 1) | Medium | Baseline |
| MSB-10750 | Medium | App Privacy: Let Windows apps activate with voice while the system is locked |  | LetAppsActivateWithVoiceAboveLock = 2 | Not configured (effective 0) | Medium | Baseline |
| MSB-10751 | Medium | App runtime: Allow Microsoft accounts to be optional |  | MSAOptional = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10755 | Medium | Biometrics: Facial Features: Configure enhanced anti-spoofing |  | EnhancedAntiSpoofing = 1 | Not configured | Medium | Baseline |
| MSB-10756 | Medium | BitLocker Drive Encryption: Disable new DMA devices when this computer is locked |  | DisableExternalDMAUnderLock = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10757 | Medium | BitLocker Drive Encryption: Operating System Drives: Allow enhanced PINs for startup |  | UseEnhancedPin = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10758 | Medium | BitLocker Drive Encryption: Removable Data Drives: Deny write access to removable drives not protected by BitLocker |  | RDVDenyWriteAccess = 1 | Not configured | Medium | Baseline |
| MSB-10759 | Medium | BitLocker Drive Encryption: Removable Data Drives: Do not allow write access to devices configured in another organization |  | RDVDenyCrossOrg = 0 (also accepted: 1) | Not configured | Medium | Baseline |
| MSB-10760 | Medium | Cloud Content: Turn off Microsoft consumer experiences |  | DisableWindowsConsumerFeatures = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10762 | Medium | Credential User Interface: Enumerate administrator accounts on elevation |  | EnumerateAdministrators = 0 | Not configured (effective 0) | Medium | Baseline |
| MSB-10763 | Medium | Event Log Service: Application: Specify the maximum log file size (KB) |  | MaxSize = 32768 or higher | Not configured (effective 20480) | Medium | Baseline |
| MSB-10764 | Medium | Event Log Service: Security: Specify the maximum log file size (KB) |  | MaxSize = 196608 or higher | Not configured (effective 20480) | Medium | Baseline |
| MSB-10765 | Medium | Event Log Service: System: Specify the maximum log file size (KB) |  | MaxSize = 32768 or higher | Not configured (effective 20480) | Medium | Baseline |
| MSB-10768 | Medium | File Explorer: Do not apply the Mark of the Web tag to files copied from insecure sources |  | DisableMotWOnInsecurePathCopy = 0 | Not configured (effective 0) | Medium | Baseline |
| MSB-10932 | Medium | Internet Explorer: Disable Internet Explorer 11 Launch Via COM Automation |  | DisableInternetExplorerLaunchViaCOM = 1 | Not configured | Medium | Baseline |
| MSB-10800 | Medium | Internet Explorer: Prevent bypassing SmartScreen Filter warnings |  | PreventOverride = 1 | Not configured | Medium | Baseline |
| MSB-10801 | Medium | Internet Explorer: Prevent bypassing SmartScreen Filter warnings about files that are not commonly downloaded from the Internet |  | PreventOverrideAppRepUnknown = 1 | Not configured | Medium | Baseline |
| MSB-10802 | Medium | Internet Explorer: Prevent managing SmartScreen Filter |  | EnabledV9 = 1 | Not configured | Medium | Baseline |
| MSB-10803 | Medium | Internet Explorer: Prevent per-user installation of ActiveX controls |  | BlockNonAdminActiveXInstall = 1 | Not configured | Medium | Baseline |
| MSB-10804 | Medium | Internet Explorer: Security Zones: Do not allow users to add/delete sites |  | Security_zones_map_edit = 1 | Not configured | Medium | Baseline |
| MSB-10805 | Medium | Internet Explorer: Security Zones: Do not allow users to change policies |  | Security_options_edit = 1 | Not configured | Medium | Baseline |
| MSB-10806 | Medium | Internet Explorer: Security Zones: Use only machine settings |  | Security_HKLM_only = 1 | Not configured | Medium | Baseline |
| MSB-10807 | Medium | Internet Explorer: Specify use of ActiveX Installer Service for installation of ActiveX controls |  | OnlyUseAXISForActiveXInstall = 1 | Not configured | Medium | Baseline |
| MSB-10808 | Medium | Internet Explorer: Turn off Crash Detection |  | NoCrashDetection = 1 | Not configured | Medium | Baseline |
| MSB-10809 | Medium | Internet Explorer: Turn off the Security Settings Check feature |  | DisableSecuritySettingsCheck = 0 | Not configured | Medium | Baseline |
| MSB-10810 | Medium | Internet Explorer: Internet Control Panel: Prevent ignoring certificate errors |  | PreventIgnoreCertErrors = 1 | Not configured | Medium | Baseline |
| MSB-10811 | Medium | Internet Explorer: Internet Control Panel: Advanced Page: Allow software to run or install even if the signature is invalid |  | RunInvalidSignatures = 0 | Not configured | Medium | Baseline |
| MSB-10812 | Medium | Internet Explorer: Internet Control Panel: Advanced Page: Check for server certificate revocation |  | CertificateRevocation = 1 | Not configured | Medium | Baseline |
| MSB-10813 | Medium | Internet Explorer: Internet Control Panel: Advanced Page: Check for signatures on downloaded programs |  | CheckExeSignatures = yes | Not configured | Medium | Baseline |
| MSB-10814 | Medium | Internet Explorer: Internet Control Panel: Advanced Page: Do not allow ActiveX controls to run in Protected Mode when Enhanced Protected ... |  | DisableEPMCompat = 1 | Not configured | Medium | Baseline |
| MSB-10815 | Medium | Internet Explorer: Internet Control Panel: Advanced Page: Turn off encryption support |  | SecureProtocols = 2560 (also accepted: 10240) | Not configured | Medium | Baseline |
| MSB-10816 | Medium | Internet Explorer: Internet Control Panel: Advanced Page: Turn on 64-bit tab processes when running in Enhanced Protected Mode on 64-bit ... |  | Isolation64Bit = 1 | Not configured | Medium | Baseline |
| MSB-10817 | Medium | Internet Explorer: Internet Control Panel: Advanced Page: Turn on Enhanced Protected Mode |  | Isolation = PMEM | Not configured | Medium | Baseline |
| MSB-10818 | Medium | Internet Explorer: Internet Control Panel: Security Page: Intranet Sites: Include all network paths (UNCs) |  | UNCAsIntranet = 0 | Not configured | Medium | Baseline |
| MSB-10819 | Medium | Internet Explorer: Internet Control Panel: Security Page: Turn on certificate address mismatch warning |  | WarnOnBadCertRecving = 1 | Not configured | Medium | Baseline |
| MSB-10820 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Access data sources across domains |  | 1406 = 3 | Not configured | Medium | Baseline |
| MSB-10821 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow cut, copy or paste operations from the clipboard via script |  | 1407 = 3 | Not configured | Medium | Baseline |
| MSB-10822 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow drag and drop or copy and paste files |  | 1802 = 3 | Not configured | Medium | Baseline |
| MSB-10823 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow loading of XAML files |  | 2402 = 3 | Not configured | Medium | Baseline |
| MSB-10824 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow only approved domains to use ActiveX controls without prompt |  | 120b = 3 | Not configured | Medium | Baseline |
| MSB-10825 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow only approved domains to use the TDC ActiveX control |  | 120c = 3 | Not configured | Medium | Baseline |
| MSB-10826 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow scripting of Internet Explorer WebBrowser controls |  | 1206 = 3 | Not configured | Medium | Baseline |
| MSB-10827 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow script-initiated windows without size or position constraints |  | 2102 = 3 | Not configured | Medium | Baseline |
| MSB-10828 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow scriptlets |  | 1209 = 3 | Not configured | Medium | Baseline |
| MSB-10829 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow updates to status bar via script |  | 2103 = 3 | Not configured | Medium | Baseline |
| MSB-10830 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow VBScript to run in Internet Explorer |  | 140C = 3 | Not configured | Medium | Baseline |
| MSB-10831 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Automatic prompting for file downloads |  | 2200 = 3 | Not configured | Medium | Baseline |
| MSB-10832 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Don't run antimalware programs against ActiveX controls |  | 270C = 0 | Not configured | Medium | Baseline |
| MSB-10833 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Download signed ActiveX controls |  | 1001 = 3 | Not configured | Medium | Baseline |
| MSB-10834 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Download unsigned ActiveX controls |  | 1004 = 3 | Not configured | Medium | Baseline |
| MSB-10835 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Enable dragging of content from different domains across windows |  | 2709 = 3 | Not configured | Medium | Baseline |
| MSB-10836 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Enable dragging of content from different domains within a window |  | 2708 = 3 | Not configured | Medium | Baseline |
| MSB-10837 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Include local path when user is uploading files to a server |  | 160A = 3 | Not configured | Medium | Baseline |
| MSB-10838 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Initialize and script ActiveX controls not marked as safe |  | 1201 = 3 | Not configured | Medium | Baseline |
| MSB-10839 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Java permissions |  | 1C00 = 0 | Not configured | Medium | Baseline |
| MSB-10840 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Launching applications and files in an IFRAME |  | 1804 = 3 | Not configured | Medium | Baseline |
| MSB-10841 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Logon options |  | 1A00 = 65536 (also accepted: 196608) | Not configured | Medium | Baseline |
| MSB-10842 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Navigate windows and frames across different domains |  | 1607 = 3 | Not configured | Medium | Baseline |
| MSB-10843 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Run .NET Framework-reliant components not signed with Authenticode |  | 2004 = 3 | Not configured | Medium | Baseline |
| MSB-10844 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Run .NET Framework-reliant components signed with Authenticode |  | 2001 = 3 | Not configured | Medium | Baseline |
| MSB-10845 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Show security warning for potentially unsafe files |  | 1806 = 1 (also accepted: 3) | Not configured | Medium | Baseline |
| MSB-10846 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Turn on Cross-Site Scripting Filter |  | 1409 = 0 | Not configured | Medium | Baseline |
| MSB-10847 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Turn on Protected Mode |  | 2500 = 0 | Not configured | Medium | Baseline |
| MSB-10848 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Turn on SmartScreen Filter scan |  | 2301 = 0 | Not configured | Medium | Baseline |
| MSB-10849 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Use Pop-up Blocker |  | 1809 = 0 | Not configured | Medium | Baseline |
| MSB-10850 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Userdata persistence |  | 1606 = 3 | Not configured | Medium | Baseline |
| MSB-10851 | Medium | Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Web sites in less privileged Web content zones can navigate into... |  | 2101 = 3 | Not configured | Medium | Baseline |
| MSB-10852 | Medium | Internet Explorer: Internet Control Panel: Security Page: Intranet Zone: Don't run antimalware programs against ActiveX controls |  | 270C = 0 | Not configured | Medium | Baseline |
| MSB-10853 | Medium | Internet Explorer: Internet Control Panel: Security Page: Intranet Zone: Initialize and script ActiveX controls not marked as safe |  | 1201 = 3 | Not configured | Medium | Baseline |
| MSB-10854 | Medium | Internet Explorer: Internet Control Panel: Security Page: Intranet Zone: Java permissions |  | 1C00 = 65536 (also accepted: 0) | Not configured | Medium | Baseline |
| MSB-10855 | Medium | Internet Explorer: Internet Control Panel: Security Page: Local Machine Zone: Don't run antimalware programs against ActiveX controls |  | 270C = 0 | Not configured | Medium | Baseline |
| MSB-10856 | Medium | Internet Explorer: Internet Control Panel: Security Page: Local Machine Zone: Java permissions |  | 1C00 = 0 | Not configured | Medium | Baseline |
| MSB-10857 | Medium | Internet Explorer: Internet Control Panel: Security Page: Locked-Down Internet Zone: Turn on SmartScreen Filter scan |  | 2301 = 0 | Not configured | Medium | Baseline |
| MSB-10858 | Medium | Internet Explorer: Internet Control Panel: Security Page: Locked-Down Intranet Zone: Java permissions |  | 1C00 = 0 | Not configured | Medium | Baseline |
| MSB-10859 | Medium | Internet Explorer: Internet Control Panel: Security Page: Locked-Down Local Machine Zone: Java permissions |  | 1C00 = 0 | Not configured | Medium | Baseline |
| MSB-10860 | Medium | Internet Explorer: Internet Control Panel: Security Page: Locked-Down Restricted Sites Zone: Java permissions |  | 1C00 = 0 | Not configured | Medium | Baseline |
| MSB-10861 | Medium | Internet Explorer: Internet Control Panel: Security Page: Locked-Down Restricted Sites Zone: Turn on SmartScreen Filter scan |  | 2301 = 0 | Not configured | Medium | Baseline |
| MSB-10862 | Medium | Internet Explorer: Internet Control Panel: Security Page: Locked-Down Trusted Sites Zone: Java permissions |  | 1C00 = 0 | Not configured | Medium | Baseline |
| MSB-10863 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Access data sources across domains |  | 1406 = 3 | Not configured | Medium | Baseline |
| MSB-10864 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow active scripting |  | 1400 = 3 | Not configured | Medium | Baseline |
| MSB-10865 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow binary and script behaviors |  | 2000 = 3 | Not configured | Medium | Baseline |
| MSB-10866 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow cut, copy or paste operations from the clipboard v... |  | 1407 = 3 | Not configured | Medium | Baseline |
| MSB-10867 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow drag and drop or copy and paste files |  | 1802 = 3 | Not configured | Medium | Baseline |
| MSB-10868 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow file downloads |  | 1803 = 3 | Not configured | Medium | Baseline |
| MSB-10869 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow loading of XAML files |  | 2402 = 3 | Not configured | Medium | Baseline |
| MSB-10870 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow META REFRESH |  | 1608 = 3 | Not configured | Medium | Baseline |
| MSB-10871 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow only approved domains to use ActiveX controls with... |  | 120b = 3 | Not configured | Medium | Baseline |
| MSB-10872 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow only approved domains to use the TDC ActiveX control |  | 120c = 3 | Not configured | Medium | Baseline |
| MSB-10873 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow scripting of Internet Explorer WebBrowser controls |  | 1206 = 3 | Not configured | Medium | Baseline |
| MSB-10874 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow script-initiated windows without size or position ... |  | 2102 = 3 | Not configured | Medium | Baseline |
| MSB-10875 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow scriptlets |  | 1209 = 3 | Not configured | Medium | Baseline |
| MSB-10876 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow updates to status bar via script |  | 2103 = 3 | Not configured | Medium | Baseline |
| MSB-10877 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow VBScript to run in Internet Explorer |  | 140C = 3 | Not configured | Medium | Baseline |
| MSB-10878 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Automatic prompting for file downloads |  | 2200 = 3 | Not configured | Medium | Baseline |
| MSB-10879 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Don't run antimalware programs against ActiveX controls |  | 270C = 0 | Not configured | Medium | Baseline |
| MSB-10880 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Download signed ActiveX controls |  | 1001 = 3 | Not configured | Medium | Baseline |
| MSB-10881 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Download unsigned ActiveX controls |  | 1004 = 3 | Not configured | Medium | Baseline |
| MSB-10882 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Enable dragging of content from different domains across... |  | 2709 = 3 | Not configured | Medium | Baseline |
| MSB-10883 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Enable dragging of content from different domains within... |  | 2708 = 3 | Not configured | Medium | Baseline |
| MSB-10884 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Include local path when user is uploading files to a server |  | 160A = 3 | Not configured | Medium | Baseline |
| MSB-10885 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Initialize and script ActiveX controls not marked as safe |  | 1201 = 3 | Not configured | Medium | Baseline |
| MSB-10886 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Java permissions |  | 1C00 = 0 | Not configured | Medium | Baseline |
| MSB-10887 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Launching applications and files in an IFRAME |  | 1804 = 3 | Not configured | Medium | Baseline |
| MSB-10888 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Logon options |  | 1A00 = 196608 | Not configured | Medium | Baseline |
| MSB-10889 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Navigate windows and frames across different domains |  | 1607 = 3 | Not configured | Medium | Baseline |
| MSB-10890 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Run .NET Framework-reliant components not signed with Au... |  | 2004 = 3 | Not configured | Medium | Baseline |
| MSB-10891 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Run .NET Framework-reliant components signed with Authen... |  | 2001 = 3 | Not configured | Medium | Baseline |
| MSB-10892 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Run ActiveX controls and plugins |  | 1200 = 3 | Not configured | Medium | Baseline |
| MSB-10893 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Script ActiveX controls marked safe for scripting |  | 1405 = 3 | Not configured | Medium | Baseline |
| MSB-10894 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Scripting of Java applets |  | 1402 = 3 | Not configured | Medium | Baseline |
| MSB-10895 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Show security warning for potentially unsafe files |  | 1806 = 3 | Not configured | Medium | Baseline |
| MSB-10896 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Turn on Cross-Site Scripting Filter |  | 1409 = 0 | Not configured | Medium | Baseline |
| MSB-10897 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Turn on Protected Mode |  | 2500 = 0 | Not configured | Medium | Baseline |
| MSB-10898 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Turn on SmartScreen Filter scan |  | 2301 = 0 | Not configured | Medium | Baseline |
| MSB-10899 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Use Pop-up Blocker |  | 1809 = 0 | Not configured | Medium | Baseline |
| MSB-10900 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Userdata persistence |  | 1606 = 3 | Not configured | Medium | Baseline |
| MSB-10901 | Medium | Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Web sites in less privileged Web content zones can navig... |  | 2101 = 3 | Not configured | Medium | Baseline |
| MSB-10902 | Medium | Internet Explorer: Internet Control Panel: Security Page: Trusted Sites Zone: Don't run antimalware programs against ActiveX controls |  | 270C = 0 | Not configured | Medium | Baseline |
| MSB-10903 | Medium | Internet Explorer: Internet Control Panel: Security Page: Trusted Sites Zone: Initialize and script ActiveX controls not marked as safe |  | 1201 = 3 | Not configured | Medium | Baseline |
| MSB-10904 | Medium | Internet Explorer: Internet Control Panel: Security Page: Trusted Sites Zone: Java permissions |  | 1C00 = 65536 (also accepted: 0) | Not configured | Medium | Baseline |
| MSB-10905 | Medium | Internet Explorer: Security Features: Allow fallback to SSL 3.0 (Internet Explorer) |  | EnableSSL3Fallback = 0 | Not configured | Medium | Baseline |
| MSB-10906 | Medium | Internet Explorer: Security Features: Add-on Management: Remove 'Run this time' button for outdated ActiveX controls in Internet Explorer |  | RunThisTimeEnabled = 0 | Not configured | Medium | Baseline |
| MSB-10907 | Medium | Internet Explorer: Security Features: Add-on Management: Turn off blocking of outdated ActiveX controls for Internet Explorer |  | VersionCheckEnabled = 1 | Not configured | Medium | Baseline |
| MSB-10908 | Medium | Internet Explorer: Security Features: Consistent Mime Handling: Internet Explorer Processes iexplore.exe |  | iexplore.exe = 1 | Not configured | Medium | Baseline |
| MSB-10909 | Medium | Internet Explorer: Security Features: Consistent Mime Handling: Internet Explorer Processes explorer.exe |  | explorer.exe = 1 | Not configured | Medium | Baseline |
| MSB-10910 | Medium | Internet Explorer: Security Features: Consistent Mime Handling: Internet Explorer Processes (Reserved) |  | (Reserved) = 1 | Not configured | Medium | Baseline |
| MSB-10911 | Medium | Internet Explorer: Security Features: Mime Sniffing Safety Feature: Internet Explorer Processes iexplore.exe |  | iexplore.exe = 1 | Not configured | Medium | Baseline |
| MSB-10912 | Medium | Internet Explorer: Security Features: Mime Sniffing Safety Feature: Internet Explorer Processes explore.exe |  | explorer.exe = 1 | Not configured | Medium | Baseline |
| MSB-10913 | Medium | Internet Explorer: Security Features: Mime Sniffing Safety Feature: Internet Explorer Processes (Reserved) |  | (Reserved) = 1 | Not configured | Medium | Baseline |
| MSB-10914 | Medium | Internet Explorer: Security Features: MK Protocol Security Restriction: Internet Explorer Processes iexplore.exe |  | iexplore.exe = 1 | Not configured | Medium | Baseline |
| MSB-10915 | Medium | Internet Explorer: Security Features: MK Protocol Security Restriction: Internet Explorer Processes explorer.exe |  | explorer.exe = 1 | Not configured | Medium | Baseline |
| MSB-10916 | Medium | Internet Explorer: Security Features: MK Protocol Security Restriction: Internet Explorer Processes (Reserved) |  | (Reserved) = 1 | Not configured | Medium | Baseline |
| MSB-10917 | Medium | Internet Explorer: Security Features: Notification bar: Internet Explorer Processes iexplore.exe |  | iexplore.exe = 1 | Not configured | Medium | Baseline |
| MSB-10918 | Medium | Internet Explorer: Security Features: Notification bar: Internet Explorer Processes explorer.exe |  | explorer.exe = 1 | Not configured | Medium | Baseline |
| MSB-10919 | Medium | Internet Explorer: Security Features: Notification bar: Internet Explorer Processes (Reserved) |  | (Reserved) = 1 | Not configured | Medium | Baseline |
| MSB-10920 | Medium | Internet Explorer: Security Features: Protection From Zone Elevation: Internet Explorer Processes iexplore.exe |  | iexplore.exe = 1 | Not configured | Medium | Baseline |
| MSB-10921 | Medium | Internet Explorer: Security Features: Protection From Zone Elevation: Internet Explorer Processes explorer.exe |  | explorer.exe = 1 | Not configured | Medium | Baseline |
| MSB-10922 | Medium | Internet Explorer: Security Features: Protection From Zone Elevation: Internet Explorer Processes (Reserved) |  | (Reserved) = 1 | Not configured | Medium | Baseline |
| MSB-10923 | Medium | Internet Explorer: Security Features: Restrict ActiveX Install: Internet Explorer Processes iexplore.exe |  | iexplore.exe = 1 | Not configured | Medium | Baseline |
| MSB-10924 | Medium | Internet Explorer: Security Features: Restrict ActiveX Install: Internet Explorer Processes explorer.exe |  | explorer.exe = 1 | Not configured | Medium | Baseline |
| MSB-10925 | Medium | Internet Explorer: Security Features: Restrict ActiveX Install: Internet Explorer Processes (Reserved) |  | (Reserved) = 1 | Not configured | Medium | Baseline |
| MSB-10926 | Medium | Internet Explorer: Security Features: Restrict File Download: Internet Explorer Processes iexplore.exe |  | iexplore.exe = 1 | Not configured | Medium | Baseline |
| MSB-10927 | Medium | Internet Explorer: Security Features: Restrict File Download: Internet Explorer Processes explorer.exe |  | explorer.exe = 1 | Not configured | Medium | Baseline |
| MSB-10928 | Medium | Internet Explorer: Security Features: Restrict File Download: Internet Explorer Processes (Reserved) |  | (Reserved) = 1 | Not configured | Medium | Baseline |
| MSB-10929 | Medium | Internet Explorer: Security Features: Scripted Window Security Restrictions: Internet Explorer Processes iexplore.exe |  | iexplore.exe = 1 | Not configured | Medium | Baseline |
| MSB-10930 | Medium | Internet Explorer: Security Features: Scripted Window Security Restrictions: Internet Explorer Processes explorer.exe |  | explorer.exe = 1 | Not configured | Medium | Baseline |
| MSB-10931 | Medium | Internet Explorer: Security Features: Scripted Window Security Restrictions: Internet Explorer Processes (Reserved) |  | (Reserved) = 1 | Not configured | Medium | Baseline |
| MSB-10972 | Medium | Microsoft Defender Antivirus: Configure detection for potentially unwanted applications |  | PUAProtection = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-11058 | Medium | Microsoft Defender Antivirus: Configure local administrator merge behavior for lists |  | DisableLocalAdminMerge = 0 (also accepted: 1) | Not configured | Medium | Baseline |
| MSB-11059 | Medium | Microsoft Defender Antivirus: Control whether or not exclusions are visible to Local Admins |  | HideExclusionsFromLocalAdmins = 1 | Not configured | Medium | Baseline |
| MSB-11061 | Medium | Microsoft Defender Antivirus: Turn off routine remediation |  | DisableRoutinelyTakingAction = 0 | Not configured | Medium | Baseline |
| MSB-11069 | Medium | Microsoft Defender Antivirus: Features: Enable EDR in block mode |  | PassiveRemediation = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10998 | Medium | Microsoft Defender Antivirus: MAPS: Configure the 'Block at First Sight' feature |  | DisableBlockAtFirstSeen = 0 | Not configured | Medium | Baseline |
| MSB-10973 | Medium | Microsoft Defender Antivirus: MAPS: Join Microsoft MAPS |  | SpynetReporting = 2 | Not configured (effective 0) | Medium | Baseline |
| MSB-10974 | Medium | Microsoft Defender Antivirus: MAPS: Send file samples when further analysis is required |  | SubmitSamplesConsent = 3 | Not configured | Medium | Baseline |
| MSB-10977 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: Attack Surface Reduction rules |  | ExploitGuard_ASR_Rules = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10978 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block executable content from email client and webmail (Policy) |  | be9ba2d9-53ea-4cdc-84e5-9b1eeee46550 = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10979 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block all Office applications from creating child processes (Policy) |  | d4f940ab-401b-4efc-aadc-ad5f3c50688a = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10980 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block Office applications from creating executable content (Policy) |  | 3b576869-a4ec-4529-8536-b80a7769e899 = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10981 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block Office applications from injecting code into other processes (... |  | 75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84 = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10982 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block JavaScript or VBScript from launching downloaded executable co... |  | d3e037e1-3eb8-44c8-a917-57927947596d = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10983 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block execution of potentially obfuscated scripts (Policy) |  | 5beb7efe-fd9a-4556-801d-275e5ffc04cc = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10984 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block Win32 API calls from Office macros (Policy) |  | 92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10986 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Use advanced protection against ransomware (Policy) |  | c1db55ab-c21a-4637-bb3f-a12568109d35 = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10987 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block credential stealing from the Windows local security authority ... |  | 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10989 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block untrusted and unsigned processes that run from USB (Policy) |  | b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4 = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10990 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block Office communication application from creating child processes... |  | 26190899-1602-49e8-8b27-eb1d0a1ce869 = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10991 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block Adobe Reader from creating child processes (Policy) |  | 7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10992 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block persistence through WMI event subscription (Policy) |  | e6db77e5-3df2-4cf1-b95a-636979351e5b = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-11032 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block abuse of exploited vulnerable signed drivers (Policy) |  | 56a863a9-875e-4185-98a7-b882c64b5ce5 = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-11044 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block process creations originating from PSExec and WMI commands (Po... |  | d1e49aac-8f56-4280-b9ba-993a6d77406c = 2 (also accepted: 1, 2) | Not configured (effective 0) | Medium | Baseline |
| MSB-10993 | Medium | Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: Network Protection: Prevent users and apps from accessing dangerous websites |  | EnableNetworkProtection = 1 | Not configured | Medium | Baseline |
| MSB-11062 | Medium | Microsoft Defender Antivirus: MpEngine: Configure extended cloud check |  | MpBafsExtendedTimeout = 50 | Not configured (effective 0) | Medium | Baseline |
| MSB-10999 | Medium | Microsoft Defender Antivirus: MpEngine: Select cloud protection level |  | MpCloudBlockLevel = 2 or higher | Not configured (effective 0) | Medium | Baseline |
| MSB-11035 | Medium | Microsoft Defender Antivirus: Network Inspection System: Convert warn verdict to block |  | EnableConvertWarnToBlock = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-11064 | Medium | Microsoft Defender Antivirus: Real-time Protection: Configure monitoring for incoming and outgoing file and program activity |  | RealtimeScanDirection = 0 | Not configured | Medium | Baseline |
| MSB-11036 | Medium | Microsoft Defender Antivirus: Real-time Protection: Configure real-time protection and Security Intelligence Updates during OOBE |  | OobeEnableRtpAndSigUpdate = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-11031 | Medium | Microsoft Defender Antivirus: Real-time Protection: Turn on script scanning |  | DisableScriptScanning = 0 | Not configured (effective 0) | Medium | Baseline |
| MSB-11037 | Medium | Microsoft Defender Antivirus: Reporting: Configure whether to report Dynamic Signature dropped events |  | EnableDynamicSignatureDroppedEventReporting = 1 | Not configured | Medium | Baseline |
| MSB-11038 | Medium | Microsoft Defender Antivirus: Scan: Scan excluded files and directories during quick scans |  | QuickScanIncludeExclusions = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10976 | Medium | Microsoft Defender Antivirus: Scan: Scan removable drives |  | DisableRemovableDriveScanning = 0 | Not configured (effective 1) | Medium | Baseline |
| MSB-10960 | Medium | Remote Desktop Connection Client: Do not allow passwords to be saved |  | DisablePasswordSaving = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10961 | Medium | Remote Desktop Session Host: Device and Resource Redirection: Do not allow drive redirection |  | fDisableCdm = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10962 | Medium | Remote Desktop Session Host: Security: Always prompt for password upon connection |  | fPromptForPassword = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10963 | Medium | Remote Desktop Session Host: Security: Require secure RPC communication |  | fEncryptRPCTraffic = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10970 | Medium | RSS Feeds: Prevent downloading of enclosures |  | DisableEnclosureDownload = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-10971 | Medium | Search: Allow indexing of encrypted files |  | AllowIndexingEncryptedStoresOrItems = 0 | Not configured (effective 0) | Medium | Baseline |
| MSB-11040 | Medium | Windows Defender SmartScreen: Enhanced Phishing Protection |  | NotifyMalicious = 1 | Not configured | Medium | Baseline |
| MSB-11041 | Medium | Windows Defender SmartScreen: Notify Password Reuse |  | NotifyPasswordReuse = 1 | Not configured | Medium | Baseline |
| MSB-11042 | Medium | Windows Defender SmartScreen: Notify Unsafe App |  | NotifyUnsafeApp = 1 | Not configured | Medium | Baseline |
| MSB-11043 | Medium | Windows Defender SmartScreen: Service Enabled |  | ServiceEnabled = 1 | Not configured | Medium | Baseline |
| MSB-11000 | Low | Windows Game Recording and Broadcasting: Enables or disables Windows Game Recording and Broadcasting |  | AllowGameDVR = 0 | Not configured (effective 1) | Medium | Baseline |
| MSB-11001 | Low | Windows Ink Workspace: Allow Windows Ink Workspace |  | AllowWindowsInkWorkspace = 1 or lower | Not configured (effective 2) | Medium | Baseline |
| MSB-11034 | Medium | Windows Logon Options: Configure the transmission of the user's password in the content of MPR notifications sent by winlogon |  | EnableMPR = 0 | Not configured | Medium | Baseline |
| MSB-11006 | Low | Windows PowerShell: Turn on PowerShell Script Block Logging (Invocation) |  | EnableScriptBlockInvocationLogging = 0 or not set | Not configured (effective 0) | Medium | Baseline |
| MSB-11009 | Medium | WinRM Client: Disallow Digest authentication |  | AllowDigest = 0 | Not configured (effective 1) | Medium | Baseline |
| MSB-11050 | Medium | Xbox Accessory Management Service (XboxGipSvc) |  | Start = 4 | Not configured (effective 3) | Medium | Baseline |
| MSB-11051 | Medium | Xbox Accessory Management Service (XboxGipSvc) (Service Startup type) |  | XboxGipSvc = Disabled | Not configured (effective Manual) | Medium | Baseline |
| MSB-11052 | Medium | Xbox Live Auth Manager (XblAuthManager) |  | Start = 4 | Not configured (effective 3) | Medium | Baseline |
| MSB-11053 | Medium | Xbox Live Auth Manager (XblAuthManager) (Service Startup type) |  | XblAuthManager = Disabled | Not configured (effective Manual) | Medium | Baseline |
| MSB-11054 | Medium | Xbox Live Game Save (XblGameSave) |  | Start = 4 | Not configured (effective 3) | Medium | Baseline |
| MSB-11055 | Medium | Xbox Live Game Save (XblGameSave) (Service Startup type) |  | XblGameSave = Disabled | Not configured (effective Manual) | Medium | Baseline |
| MSB-11056 | Medium | Xbox Live Networking Service (XboxNetApiSvc) |  | Start = 4 | Not configured (effective 3) | Medium | Baseline |
| MSB-11057 | Medium | Xbox Live Networking Service (XboxNetApiSvc) (Service Startup type) |  | XboxNetApiSvc = Disabled | Not configured (effective Manual) | Medium | Baseline |
| MSB-U10000 | Medium | Notifications: Turn off toast notifications on the lock screen |  | NoToastApplicationNotificationOnLockScreen = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-U10001 | Medium | Cloud Content: Do not suggest third-party content in Windows spotlight |  | DisableThirdPartySuggestions = 1 | Not configured (effective 0) | Medium | Baseline |
| MSB-U10002 | Medium | Internet Explorer: Turn on the auto-complete feature for user names and passwords on forms (Main) |  | FormSuggest Passwords = no | Not configured | Medium | Baseline |
| MSB-U10003 | Medium | Internet Explorer: Turn on the auto-complete feature for user names and passwords on forms (Control Panel) |  | FormSuggest Passwords = 1 | Not configured | Medium | Baseline |
| MSB-U10004 | Medium | Internet Explorer: Turn on the auto-complete feature for user names and passwords on forms (Ask) |  | FormSuggest PW Ask = no | Not configured | Medium | Baseline |

### MSB-10003 - Allow Administrator account lockout

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends System Access\AllowAdministratorLockout = 1 (Account Policies).

**What it does.** Lets the built-in Administrator account be locked out after failed sign-ins, like other accounts.

**Side effects (inferred).** Repeated wrong passwords can lock out the built-in Administrator, which removes a last-resort local admin until the lockout ends.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); VERIFIED: KB5020282 (account lockout for the built-in Administrator, from the updates of October 11, 2022)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://support.microsoft.com/help/5020282

### MSB-10100 - Length of password history maintained

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends Length of password history maintained = 24 or higher (Account Policies).

**What it does.** Remembers the last 24 passwords of local accounts so they cannot be reused.

**Side effects (inferred).** Users must choose a password they have not used recently at each change.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10103 - Store passwords using reversible encryption

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends System Access\ClearTextPassword = 0 (Account Policies).

**What it does.** Keeps passwords from being stored with reversible encryption.

**Side effects (inferred).** Nothing visible; this is the Windows default, and only Digest or CHAP setups that need reversible passwords notice.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10202 - Domain member: Digitally encrypt or sign secure channel data (always)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RequireSignOrSeal = 1 (Security Options).

**What it does.** Requires the domain secure channel (Netlogon) to be signed or encrypted.

**Side effects (inferred).** Only matters on domain-joined PCs; all supported domain controllers support it.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; VERIFIED: the explanation of the policy (it is about a PC that is joined to a domain)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions

### MSB-10203 - Domain member: Digitally encrypt secure channel data (when possible)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends SealSecureChannel = 1 (Security Options).

**What it does.** Encrypts the domain secure channel whenever possible.

**Side effects (inferred).** Only matters on domain-joined PCs; nothing visible with supported domain controllers.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; VERIFIED: the explanation of the policy (it is about a PC that is joined to a domain)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions

### MSB-10204 - Domain member: Digitally sign secure channel data (when possible)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends SignSecureChannel = 1 (Security Options).

**What it does.** Signs the domain secure channel whenever possible.

**Side effects (inferred).** Only matters on domain-joined PCs; nothing visible with supported domain controllers.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; VERIFIED: the explanation of the policy (it is about a PC that is joined to a domain)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions

### MSB-10205 - Domain member: Disable machine account password changes

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisablePasswordChange = 0 (Security Options).

**What it does.** Lets the computer change its machine account password regularly.

**Side effects (inferred).** Nothing visible on domain-joined PCs, although restoring a VM snapshot older than the last change can break its trust with the domain.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; VERIFIED: the explanation of the policy (it is about a PC that is joined to a domain)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions

### MSB-10207 - Domain member: Require strong (Windows 2000 or later) session key

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RequireStrongKey = 1 (Security Options).

**What it does.** Requires a 128-bit session key for the domain secure channel.

**Side effects (inferred).** Only matters on domain-joined PCs; all supported domain controllers support it.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; VERIFIED: the explanation of the policy (it is about a PC that is joined to a domain)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions

### MSB-10209 - Interactive logon: Smart card removal behavior

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends ScRemoveOption = 1 (Security Options). Palisade also accepts stricter values: 2 signs the user out when the smart card is removed, 1 locks the PC.

**What it does.** Locks the session when the smart card is removed.

**Side effects (inferred).** Pulling the smart card (or a security key used as one) locks the PC at once; it needs the Smart Card Removal Policy service.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions

### MSB-10210 - Microsoft network client: Digitally sign communications (always)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RequireSecuritySignature = 1 (Security Options).

**What it does.** Through Group Policy: requires SMB signing on every SMB connection this PC makes.

**Side effects (verified).** NAS boxes and third-party SMB servers that cannot sign fail with "The cryptographic signature is invalid", and guest-access shares stop working. Windows 11 24H2 Pro, Enterprise and Education require this by default.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10211 - Microsoft network client: Send unencrypted password to third-party SMB servers

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnablePlainTextPassword = 0 (Security Options).

**What it does.** Stops the SMB client from sending cleartext passwords to third-party SMB servers.

**Side effects (inferred).** Nothing visible; this is the default, and only ancient servers that need cleartext fail.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10212 - Microsoft network server: Digitally sign communications (always)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RequireSecuritySignature = 1 (Security Options).

**What it does.** Through Group Policy: requires SMB signing for connections to shares on this PC.

**Side effects (verified).** Clients that cannot sign, and guest connections, fail to connect. Windows 11 24H2 Pro, Enterprise and Education already require signing by default.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10213 - Network access: Allow anonymous SID/Name translation

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends System Access\LSAAnonymousNameLookup = 0 (Security Options).

**What it does.** Blocks anonymous translation between account names and SIDs.

**Side effects (inferred).** Nothing visible; this is the Windows default.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10218 - Network security: Allow LocalSystem NULL session fallback

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends allownullsessionfallback = 0 (Security Options).

**What it does.** Stops LocalSystem from falling back to a NULL session when it cannot authenticate.

**Side effects (inferred).** Nothing visible on current Windows; only old services that relied on NULL sessions fail.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10224 - System objects: Strengthen default permissions of internal system objects (e.g. Symbolic Links)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends ProtectionMode = 1 (Security Options).

**What it does.** Strengthens the default permissions of internal system objects such as symbolic links.

**Side effects (inferred).** Nothing visible; this is the Windows default.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10232 - User Account Control: Behavior of the elevation prompt for administrators running with Administrator protection

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends ConsentPromptBehaviorEnhancedAdmin = 2 (Security Options). Palisade recommends 1 instead: Microsoft's 24H2, 25H2 and 26H2 baselines set 1, prompt for credentials on the secure desktop, which is also the Policy CSP default; the 2 of the transcription only asks for consent, which is weaker.

**What it does.** Sets the elevation prompt used when Administrator protection is on to ask for Windows Hello or credentials on the secure desktop.

**Side effects (inferred).** Only matters when Administrator protection is turned on; each elevation then needs Hello or credentials.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; recommended value from a later Microsoft baseline; first Windows build INFERENCE: a setting of administrator protection, which the Policy CSP lists for build 26100 (preview); VERIFIED: Administrator protection (Microsoft Learn): the updates that brought it, as in PRIV-ADMINPROT
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-26h2-security-baseline/4560382
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions

### MSB-10228 - User Account Control: Detect application installations and prompt for elevation

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableInstallerDetection = 1 (Security Options).

**What it does.** Prompts for elevation when Windows detects an installer by its name or contents.

**Side effects (verified).** Old setup programs without a manifest show an elevation prompt. Microsoft describes the default as on for Home and off for Enterprise; a clean Windows 11 Enterprise has it on.

- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10229 - User Account Control: Only elevate UIAccess applications that are installed in secure locations

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableSecureUIAPaths = 1 (Security Options).

**What it does.** Only elevates UIAccess apps (accessibility tools) installed in secure locations such as Program Files.

**Side effects (inferred).** Accessibility tools installed elsewhere cannot interact with elevated windows.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10231 - User Account Control: Virtualize file and registry write failures to per-user locations

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableVirtualization = 1 (Security Options).

**What it does.** Redirects legacy apps' failed writes to protected folders and registry keys into per-user locations.

**Side effects (verified).** Nothing visible; this is the default, and without it old apps that write to protected locations fail.

- https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10301 - User right: Access Credential Manager as a trusted caller

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Access Credential Manager as a trusted caller" (SeTrustedCredManAccessPrivilege) to no one.

**What it does.** Lets a process act as a trusted caller of Credential Manager, used only by Winlogon for credential backup and restore.

**Side effects (inferred).** Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10302 - User right: Access this computer from the network

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Access this computer from the network" (SeNetworkLogonRight) to BUILTIN\Remote Desktop Users, BUILTIN\Administrators.

**What it does.** Decides who may connect to this PC over the network: file shares, remote management and named pipes.

**Side effects (inferred).** Read-only in Palisade. Compared with the Windows default, BUILTIN\Backup Operators, BUILTIN\Users, Everyone lose this right if it is applied by Group Policy, so they can no longer open shares or manage this PC over the network.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10303 - User right: Act as part of the operating system

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Act as part of the operating system" (SeTcbPrivilege) to no one.

**What it does.** Lets a process act as part of the operating system and impersonate any user without credentials.

**Side effects (inferred).** Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10304 - User right: Allow log on locally

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Allow log on locally" (SeInteractiveLogonRight) to BUILTIN\Users, BUILTIN\Administrators.

**What it does.** Decides who may sign in at the keyboard of this PC.

**Side effects (inferred).** Read-only in Palisade. Compared with the Windows default, BUILTIN\Backup Operators, COMPUTERNAME\Guest lose this right if it is applied by Group Policy, so they can no longer sign in locally.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10305 - User right: Back up files and directories

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Back up files and directories" (SeBackupPrivilege) to BUILTIN\Administrators.

**What it does.** Lets an account read any file for backup, bypassing file permissions.

**Side effects (inferred).** Read-only in Palisade. Compared with the Windows default, BUILTIN\Backup Operators lose this right if it is applied by Group Policy, so backup software running under those accounts may fail.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10306 - User right: Create a pagefile

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Create a pagefile" (SeCreatePagefilePrivilege) to BUILTIN\Administrators.

**What it does.** Lets an account create or resize the page file.

**Side effects (inferred).** Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10307 - User right: Create a token object

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Create a token object" (SeCreateTokenPrivilege) to no one.

**What it does.** Lets a process create access tokens from scratch.

**Side effects (inferred).** Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10308 - User right: Create global objects

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Create global objects" (SeCreateGlobalPrivilege) to NT AUTHORITY\SERVICE, BUILTIN\Administrators, NT AUTHORITY\NETWORK SERVICE, NT AUTHORITY\LOCAL SERVICE.

**What it does.** Lets an account create global objects visible to all sessions.

**Side effects (inferred).** Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10309 - User right: Create permanent shared objects

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Create permanent shared objects" (SeCreatePermanentPrivilege) to no one.

**What it does.** Lets a process create permanent kernel objects.

**Side effects (inferred).** Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10310 - User right: Debug programs

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Debug programs" (SeDebugPrivilege) to BUILTIN\Administrators.

**What it does.** Lets an account debug any process, including LSASS, which also allows reading credentials from memory.

**Side effects (inferred).** Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10311 - User right: Deny access to this computer from the network

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Deny access to this computer from the network" (SeDenyNetworkLogonRight) to NT AUTHORITY\Local account.

**What it does.** Denies network logon to local accounts ("Local account").

**Side effects (verified).** Read-only in Palisade. Applied by Group Policy, local accounts can no longer use file shares, WMI or other network access to this PC, which ends workgroup sharing and remote administration with local accounts.

- https://support.microsoft.com/en-us/kb/4488256

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10312 - User right: Deny log on through Remote Desktop Services

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Deny log on through Remote Desktop Services" (SeDenyRemoteInteractiveLogonRight) to NT AUTHORITY\Local account.

**What it does.** Denies Remote Desktop logon to local accounts ("Local account").

**Side effects (verified).** Read-only in Palisade. Applied by Group Policy, nobody can connect to this PC over Remote Desktop with a local account; use domain or Entra ID accounts.

- https://support.microsoft.com/en-us/kb/4488256

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10313 - User right: Enable computer and user accounts to be trusted for delegation

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Enable computer and user accounts to be trusted for delegation" (SeEnableDelegationPrivilege) to no one.

**What it does.** Lets an account mark users and computers as trusted for Kerberos delegation.

**Side effects (inferred).** Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10314 - User right: Force shutdown from a remote system

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Force shutdown from a remote system" (SeRemoteShutdownPrivilege) to BUILTIN\Administrators.

**What it does.** Lets an account shut this PC down remotely.

**Side effects (inferred).** Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10315 - User right: Impersonate a client after authentication

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Impersonate a client after authentication" (SeImpersonatePrivilege) to NT AUTHORITY\SERVICE, BUILTIN\Administrators, NT AUTHORITY\NETWORK SERVICE, NT AUTHORITY\LOCAL SERVICE, RESTRICTED SERVICES\PrintSpoolerService.

**What it does.** Lets a service impersonate a client after authentication.

**Side effects (inferred).** Read-only in Palisade. This is the default assignment of current Windows 11, where RESTRICTED SERVICES\PrintSpoolerService holds the right too; older releases do not have that account and are not asked for it. It only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10316 - User right: Load and unload device drivers

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Load and unload device drivers" (SeLoadDriverPrivilege) to BUILTIN\Administrators.

**What it does.** Lets an account load and unload kernel drivers.

**Side effects (inferred).** Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10317 - User right: Lock pages in memory

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Lock pages in memory" (SeLockMemoryPrivilege) to no one.

**What it does.** Lets a process lock pages in physical memory.

**Side effects (inferred).** Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10318 - User right: Manage auditing and security log

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Manage auditing and security log" (SeSecurityPrivilege) to BUILTIN\Administrators.

**What it does.** Lets an account manage auditing and read or clear the Security log.

**Side effects (inferred).** Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10319 - User right: Modify firmware environment values

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Modify firmware environment values" (SeSystemEnvironmentPrivilege) to BUILTIN\Administrators.

**What it does.** Lets an account change firmware (UEFI) variables.

**Side effects (inferred).** Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10320 - User right: Perform volume maintenance tasks

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Perform volume maintenance tasks" (SeManageVolumePrivilege) to BUILTIN\Administrators.

**What it does.** Lets an account run volume maintenance, which also enables instant file initialization.

**Side effects (inferred).** Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10321 - User right: Profile single process

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Profile single process" (SeProfileSingleProcessPrivilege) to BUILTIN\Administrators.

**What it does.** Lets an account profile the performance of a single process.

**Side effects (inferred).** Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10322 - User right: Restore files and directories

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Restore files and directories" (SeRestorePrivilege) to BUILTIN\Administrators.

**What it does.** Lets an account write any file during restore, bypassing file permissions.

**Side effects (inferred).** Read-only in Palisade. Compared with the Windows default, BUILTIN\Backup Operators lose this right if it is applied by Group Policy, so restore jobs under those accounts may fail.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10323 - User right: Take ownership of files or other objects

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft limits "Take ownership of files or other objects" (SeTakeOwnershipPrivilege) to BUILTIN\Administrators.

**What it does.** Lets an account take ownership of any file or object.

**Side effects (inferred).** Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.

**Impact (None).** Read-only in Palisade: change user rights in Local Security Policy (secpol.msc) or Group Policy, because a wrong grant can lock every account out.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10417 - Other Policy Change Events

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends {0CCE9234-69AE-11D9-BED3-505054503030} = Failure (Advanced Audit Policy Configuration).

**What it does.** Audits Other Policy Change Events (failure).

**Side effects (inferred).** Low volume on most workstations; adds Security log events when the audited activity happens.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10501 - EnableFirewall (Domain Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableFirewall = 1 (Windows Firewall).

**What it does.** Turns Windows Firewall on for the domain profile through policy.

**Side effects (inferred).** Users can no longer switch the firewall off for that profile in Windows Security; incoming connections without an allow rule are dropped.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10503 - Inbound Connections (Domain Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DefaultInboundAction = 1 (Windows Firewall).

**What it does.** Blocks unsolicited inbound connections on the domain profile through policy.

**Side effects (verified).** Services, games and local servers that listen without a firewall rule are no longer reachable from other machines; outbound traffic is not affected.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10505 - Outbound Connections (Domain Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DefaultOutboundAction = 0 (Windows Firewall). Palisade also accepts stricter values: 1 blocks outbound connections that no rule allows, 0 allows them.

**What it does.** Allows outbound connections by default on the domain profile through policy.

**Side effects (verified).** Nothing visible: this is the Windows default, and outbound traffic is only blocked by explicit rules.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

### MSB-10507 - Display a notification (Domain Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableNotifications = 1 (Windows Firewall).

**What it does.** Stops firewall notifications when an app is blocked from listening on the domain profile.

**Side effects (verified).** Apps that want to accept connections are blocked silently, without the prompt that lets users allow them; an admin has to add a rule (games, local servers, casting).

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10509 - Log size limit (Domain Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends LogFileSize = 16384 or higher (Windows Firewall).

**What it does.** Caps the domain profile firewall log at 16384 KB.

**Side effects (verified).** Uses up to that much disk; the log wraps when full.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10511 - Log dropped packets (Domain Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends LogDroppedPackets = 1 (Windows Firewall).

**What it does.** Logs dropped packets on the domain profile.

**Side effects (inferred).** A size-capped log is written under System32\LogFiles\Firewall; traffic itself is not affected.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10513 - Log successful connections (Domain Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends LogSuccessfulConnections = 1 (Windows Firewall).

**What it does.** Logs every allowed connection on the domain profile.

**Side effects (inferred).** The log fills and wraps quickly on busy machines, so older entries disappear sooner; a little extra disk activity.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10515 - EnableFirewall (Private Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableFirewall = 1 (Windows Firewall).

**What it does.** Turns Windows Firewall on for the private profile through policy.

**Side effects (inferred).** Users can no longer switch the firewall off for that profile in Windows Security; incoming connections without an allow rule are dropped.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10517 - Inbound Connections (Private Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DefaultInboundAction = 1 (Windows Firewall).

**What it does.** Blocks unsolicited inbound connections on the private profile through policy.

**Side effects (verified).** Services, games and local servers that listen without a firewall rule are no longer reachable from other machines; outbound traffic is not affected.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10519 - Outbound Connections (Private Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DefaultOutboundAction = 0 (Windows Firewall). Palisade also accepts stricter values: 1 blocks outbound connections that no rule allows, 0 allows them.

**What it does.** Allows outbound connections by default on the private profile through policy.

**Side effects (verified).** Nothing visible: this is the Windows default, and outbound traffic is only blocked by explicit rules.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

### MSB-10521 - Display a notification (Private Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableNotifications = 1 (Windows Firewall).

**What it does.** Stops firewall notifications when an app is blocked from listening on the private profile.

**Side effects (verified).** Apps that want to accept connections are blocked silently, without the prompt that lets users allow them; an admin has to add a rule (games, local servers, casting).

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10523 - Log size limit (Private Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends LogFileSize = 16384 or higher (Windows Firewall).

**What it does.** Caps the private profile firewall log at 16384 KB.

**Side effects (verified).** Uses up to that much disk; the log wraps when full.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10525 - Log dropped packets (Private Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends LogDroppedPackets = 1 (Windows Firewall).

**What it does.** Logs dropped packets on the private profile.

**Side effects (inferred).** A size-capped log is written under System32\LogFiles\Firewall; traffic itself is not affected.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10527 - Log successful connections (Private Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends LogSuccessfulConnections = 1 (Windows Firewall).

**What it does.** Logs every allowed connection on the private profile.

**Side effects (inferred).** The log fills and wraps quickly on busy machines, so older entries disappear sooner; a little extra disk activity.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10529 - EnableFirewall (Public Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableFirewall = 1 (Windows Firewall).

**What it does.** Turns Windows Firewall on for the public profile through policy.

**Side effects (inferred).** Users can no longer switch the firewall off for that profile in Windows Security; incoming connections without an allow rule are dropped.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10531 - Inbound Connections (Public Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DefaultInboundAction = 1 (Windows Firewall).

**What it does.** Blocks unsolicited inbound connections on the public profile through policy.

**Side effects (verified).** Services, games and local servers that listen without a firewall rule are no longer reachable from other machines; outbound traffic is not affected.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10533 - Outbound Connections (Public Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DefaultOutboundAction = 0 (Windows Firewall). Palisade also accepts stricter values: 1 blocks outbound connections that no rule allows, 0 allows them.

**What it does.** Allows outbound connections by default on the public profile through policy.

**Side effects (verified).** Nothing visible: this is the Windows default, and outbound traffic is only blocked by explicit rules.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

### MSB-10535 - Display a notification (Public Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableNotifications = 1 (Windows Firewall).

**What it does.** Stops firewall notifications when an app is blocked from listening on the public profile.

**Side effects (verified).** Apps that want to accept connections are blocked silently, without the prompt that lets users allow them; an admin has to add a rule (games, local servers, casting).

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10537 - Apply local firewall rules (Public Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends AllowLocalPolicyMerge = 0 (Windows Firewall).

**What it does.** On the public profile, ignores firewall rules created locally by apps, installers or local admins; only Group Policy and MDM rules apply.

**Side effects (verified).** Apps that add their own inbound rules (games, file sharing, development servers, meeting tools) cannot accept incoming connections on public networks. Rules set in local Group Policy still apply.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10538 - Apply local connection security rules (Public Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends AllowLocalIPsecPolicyMerge = 0 (Windows Firewall).

**What it does.** On the public profile, ignores connection security (IPsec) rules created locally.

**Side effects (verified).** Local IPsec rules, used by some VPN or isolation tools, are not enforced on public networks.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10539 - Log size limit (Public Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends LogFileSize = 16384 or higher (Windows Firewall).

**What it does.** Caps the public profile firewall log at 16384 KB.

**Side effects (verified).** Uses up to that much disk; the log wraps when full.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10541 - Log dropped packets (Public Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends LogDroppedPackets = 1 (Windows Firewall).

**What it does.** Logs dropped packets on the public profile.

**Side effects (inferred).** A size-capped log is written under System32\LogFiles\Firewall; traffic itself is not affected.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10543 - Log successful connections (Public Profile, Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends LogSuccessfulConnections = 1 (Windows Firewall).

**What it does.** Logs every allowed connection on the public profile.

**Side effects (inferred).** The log fills and wraps quickly on busy machines, so older entries disappear sooner; a little extra disk activity.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10600 - Personalization: Prevent enabling lock screen camera

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends NoLockScreenCamera = 1 (Administrative Templates: Control Panel).

**What it does.** Turns off the camera on the lock screen.

**Side effects (inferred).** Users cannot take photos from the lock screen.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10601 - Personalization: Prevent enabling lock screen slide show

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends NoLockScreenSlideshow = 1 (Administrative Templates: Control Panel).

**What it does.** Turns off the picture slide show on the lock screen.

**Side effects (inferred).** The lock screen shows a static image instead of a slide show.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10621 - Configure SMB v1 client driver

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends Start = 4 (MS Security Guide).

**What it does.** Disables the SMBv1 client driver.

**Side effects (inferred).** This PC can no longer open shares on devices that only speak SMBv1, such as old NAS boxes, printers and media players. A restart is needed.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; VERIFIED: SMBv1 is not installed by default from Windows 10 1709 on (the page says which editions keep the client and for how long); INFERENCE: the driver is registered only while the SMB 1.0/CIFS client feature is installed
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/smbv1-not-installed-by-default-in-windows

### MSB-10622 - Configure SMB v1 server

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends SMB1 = 0 (MS Security Guide).

**What it does.** Through Group Policy: turns off the SMBv1 server protocol.

**Side effects (inferred).** Devices that only speak SMBv1 (XP-era PCs, old NAS boxes, some scanners with scan-to-folder) can no longer open shares on this PC.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10657 - DNS Client: Configure NetBIOS settings

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableNetbios = 0 (Administrative Templates: Network).

**What it does.** Through Group Policy: turns off NetBIOS name resolution in the DNS client.

**Side effects (inferred).** Legacy devices that are only known by their NetBIOS name stop resolving by name.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Microsoft Networking blog, a setting of the Windows 11 DNS client brought in with the Insider builds of April 2022, after Windows 11 21H2 (22000) was released; Policy CSP ADMX_DnsClient lists DNS_Netbios for Windows Insider Preview only; INFERENCE: from Windows 11 22H2, the first release whose ADMX has it
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://techcommunity.microsoft.com/blog/networkingblog/aligning-on-mdns-ramping-down-netbios-name-resolution-and-llmnr/3290816

### MSB-10710 - Lanman Server: Audit client does not support encryption

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends AuditClientDoesNotSupportEncryption = 1 (Administrative Templates: Network).

**What it does.** Logs an event when an SMB client that cannot encrypt connects to this PC.

**Side effects (verified).** Audit only: events in the SMB server log show which clients would fail if encryption were required.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP LanmanServer lists it for Windows 11, version 24H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanserver

### MSB-10711 - Lanman Server: Audit client does not support signing

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends AuditClientDoesNotSupportSigning = 1 (Administrative Templates: Network).

**What it does.** Logs an event when an SMB client that cannot sign connects to this PC.

**Side effects (verified).** Audit only: events in the SMB server log show which clients would fail if signing were required.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP LanmanServer lists it for Windows 11, version 24H2 and later; VERIFIED: KB5066913 (the audit of SMB clients without signing came to the supported releases of Windows 10 with the updates of September 9, 2025) and LanmanServer.admx of Windows 10 22H2
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanserver
- https://support.microsoft.com/help/5066913

### MSB-10712 - Lanman Server: Audit insecure guest logon

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends AuditInsecureGuestLogon = 1 (Administrative Templates: Network).

**What it does.** Logs an event when SMB guest logon is used.

**Side effects (verified).** Audit only: events show which devices still rely on guest access.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP LanmanServer lists it for Windows 11, version 24H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanserver

### MSB-10713 - Lanman Server: Enable authentication rate limiter

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableAuthRateLimiter = 1 (Administrative Templates: Network).

**What it does.** Turns on the SMB server authentication rate limiter.

**Side effects (verified).** Each failed NTLM or local Kerberos sign-in to this PC's shares is delayed (2 seconds by default), which slows password guessing and anyone who mistypes.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP LanmanServer lists it for Windows 11, version 24H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanserver

### MSB-10714 - Lanman Server: Enable remote mailslots

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableMailslots = 0 (Administrative Templates: Network).

**What it does.** Turns off remote mailslots, an obsolete SMB messaging protocol.

**Side effects (verified).** Microsoft calls remote mailslots deprecated and unsafe and no longer turns them on by default, so only software that still relies on them, such as very old network browsing tools, is affected.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP LanmanServer EnableMailslots, Windows 11, version 24H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanserver

### MSB-10715 - Lanman Server: Mandate the maximum version of SMB

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends MaxSmb2Dialect = 785 (Administrative Templates: Network).

**What it does.** Caps the highest SMB version at 3.1.1, the current maximum.

**Side effects (inferred).** Nothing visible; no newer SMB version exists today.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP LanmanServer lists it for Windows 11, version 24H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanserver

### MSB-10716 - Lanman Server: Mandate the minimum version of SMB

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends MinSmb2Dialect = 768 (Administrative Templates: Network). Palisade also accepts stricter values: A higher minimum SMB dialect (3.1.1 = 785) is stricter than the baseline minimum 3.0 (768).

**What it does.** Requires at least SMB 3.0 (Palisade also accepts a stricter minimum).

**Side effects (verified).** Devices that only speak SMB 2.x (older NAS boxes, printers, media players, embedded systems with old Samba) cannot connect.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation; first Windows build VERIFIED: Policy CSP LanmanServer lists it for Windows 11, version 24H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanserver

### MSB-10717 - Lanman Server: Set authentication rate limiter delay (milliseconds)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends InvalidAuthenticationDelayTimeInMs = 2000 (Administrative Templates: Network). Palisade also accepts stricter values: A longer delay after a failed sign-in (up to 10000) slows password guessing more.

**What it does.** Sets the delay after each failed SMB authentication to 2000 ms.

**Side effects (verified).** Each failed sign-in to this PC's shares waits 2 seconds; scripts that try many credentials slow down.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation; first Windows build VERIFIED: Policy CSP LanmanServer lists it for Windows 11, version 24H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows-server/storage/file-server/configure-smb-authentication-rate-limiter
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanserver

### MSB-10720 - Lanman Workstation: Audit insecure guest logon

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends AuditInsecureGuestLogon = 1 (Administrative Templates: Network).

**What it does.** Logs an event when SMB guest logon is used.

**Side effects (verified).** Audit only: events show which devices still rely on guest access.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP LanmanWorkstation lists it for Windows 11, version 24H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanworkstation

### MSB-10721 - Lanman Workstation: Audit server does not support encryption

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends AuditServerDoesNotSupportEncryption = 1 (Administrative Templates: Network).

**What it does.** Logs an event when this PC connects to an SMB server that cannot encrypt.

**Side effects (verified).** Audit only: events in the SMB client log show which servers would fail if encryption were required.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP LanmanWorkstation lists it for Windows 11, version 24H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanworkstation

### MSB-10722 - Lanman Workstation: Audit server does not support signing

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends AuditServerDoesNotSupportSigning = 1 (Administrative Templates: Network).

**What it does.** Logs an event when this PC connects to an SMB server that cannot sign.

**Side effects (verified).** Audit only: events in the SMB client log show which servers would fail if signing were required.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP LanmanWorkstation lists it for Windows 11, version 24H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanworkstation

### MSB-10723 - Lanman Workstation: Enable remote mailslots

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableMailslots = 0 (Administrative Templates: Network).

**What it does.** Turns off remote mailslots, an obsolete SMB messaging protocol.

**Side effects (verified).** Microsoft calls remote mailslots deprecated and unsafe and no longer turns them on by default, so only software that still relies on them, such as very old network browsing tools, is affected.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP LanmanWorkstation EnableMailslots, Windows 11, version 24H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanworkstation

### MSB-10724 - Lanman Workstation: Mandate the maximum version of SMB

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends MaxSmb2Dialect = 785 (Administrative Templates: Network).

**What it does.** Caps the highest SMB version at 3.1.1, the current maximum.

**Side effects (inferred).** Nothing visible; no newer SMB version exists today.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP LanmanWorkstation lists it for Windows 11, version 24H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanworkstation

### MSB-10725 - Lanman Workstation: Mandate the minimum version of SMB

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends MinSmb2Dialect = 768 (Administrative Templates: Network). Palisade also accepts stricter values: A higher minimum SMB dialect (3.1.1 = 785) is stricter than the baseline minimum 3.0 (768).

**What it does.** Requires at least SMB 3.0 (Palisade also accepts a stricter minimum).

**Side effects (verified).** Devices that only speak SMB 2.x (older NAS boxes, printers, media players, embedded systems with old Samba) cannot connect.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation; first Windows build VERIFIED: Policy CSP LanmanWorkstation lists it for Windows 11, version 24H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanworkstation

### MSB-10726 - Lanman Workstation: Require Encryption

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RequireEncryption = 0 (Administrative Templates: Network). Palisade also accepts stricter values: Microsoft sets "Require Encryption" to Disabled; requiring SMB client encryption (1) is stricter.

**What it does.** Leaves SMB client encryption optional, as the baseline does (Palisade also accepts requiring it).

**Side effects (verified).** Nothing at the baseline value. If you require encryption, servers without SMB 3 encryption can no longer be reached.

- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation; first Windows build VERIFIED: Policy CSP LanmanWorkstation lists it for Windows 11, version 24H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lanmanworkstation

### MSB-10652 - Network Connections: Prohibit use of Internet Connection Sharing on your DNS domain network

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends NC_ShowSharedAccessUI = 0 (Administrative Templates: Network).

**What it does.** Prevents Internet Connection Sharing on the domain network.

**Side effects (inferred).** Users cannot share this PC's internet connection while it is on the domain network.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; VERIFIED: the explanation of the policy (it is about a PC that is joined to a domain)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions

### MSB-10655 - Windows Connection Manager: Prohibit connection to non-domain networks when connected to domain authenticated network

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends fBlockNonDomain = 1 (Administrative Templates: Network).

**What it does.** Blocks connections to non-domain networks while the PC is connected to the domain network.

**Side effects (inferred).** A laptop on the corporate network cannot join Wi-Fi or other non-domain networks at the same time.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; VERIFIED: the explanation of the policy (it is about a PC that is joined to a domain)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions

### MSB-10656 - WLAN Service: WLAN Settings: Allow Windows to automatically connect to suggested open hotspots, to networks shared by contacts, and to ho...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends AutoConnectAllowedOEM = 0 (Administrative Templates: Network).

**What it does.** Stops Windows from connecting automatically to suggested open hotspots and networks shared by contacts.

**Side effects (inferred).** Users pick and join hotspots themselves.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10660 - Configure Redirection Guard

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RedirectionGuardPolicy = 1 (Administrative Templates: Printers).

**What it does.** Turns on Redirection Guard for the print spooler, so it does not follow file system redirections such as junctions.

**Side effects (inferred).** Rare: print drivers that rely on redirected paths can fail to install or print.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10661 - Configure RPC connection settings (RpcUseNamedPipeProtocol)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RpcUseNamedPipeProtocol = 0 (Administrative Templates: Printers).

**What it does.** Makes the print client use RPC over TCP, the Windows 11 default.

**Side effects (verified).** Printing to a server needs TCP port 135 and the dynamic RPC ports open through firewalls; setups that only allow named pipes fail.

- https://learn.microsoft.com/en-us/troubleshoot/windows-client/printing/windows-11-rpc-connection-updates-for-print

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: the print RPC settings are described for Windows 11, version 22H2 and later (RpcAuthentication, an option of the same policy, is INFERENCE)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/printing/windows-11-rpc-connection-updates-for-print

### MSB-10662 - Configure RPC connection settings (RpcAuthentication)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RpcAuthentication = 0 (Administrative Templates: Printers). Palisade also accepts stricter values: 1 always authenticates the connection to the print server, 0 is the default, which does so in a domain; 2 never does.

**What it does.** Uses the default authentication for outgoing print RPC connections.

**Side effects (inferred).** Nothing visible; this is the default.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation; first Windows build VERIFIED: the print RPC settings are described for Windows 11, version 22H2 and later (RpcAuthentication, an option of the same policy, is INFERENCE)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/printing/windows-11-rpc-connection-updates-for-print
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/printing/windows-11-rpc-connection-updates-for-print

### MSB-10663 - Configure RPC listener settings (RpcProtocols)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RpcProtocols = 5 (Administrative Templates: Printers).

**What it does.** Makes the print spooler accept incoming print RPC over TCP only.

**Side effects (verified).** Clients that reach printers shared from this PC over named pipes fail; Windows 11 clients use TCP.

- https://learn.microsoft.com/en-us/troubleshoot/windows-client/printing/windows-11-rpc-connection-updates-for-print

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: the print RPC settings are described for Windows 11, version 22H2 and later (RpcAuthentication, an option of the same policy, is INFERENCE)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/printing/windows-11-rpc-connection-updates-for-print

### MSB-10664 - Configure RPC listener settings (ForceKerberosForRpc)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends ForceKerberosForRpc = 0 (Administrative Templates: Printers). Palisade also accepts stricter values: 1 takes Kerberos only, 0 also NTLM.

**What it does.** Lets incoming print RPC use Negotiate (Kerberos or NTLM).

**Side effects (inferred).** Nothing visible; this is the default.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation; first Windows build VERIFIED: the print RPC settings are described for Windows 11, version 22H2 and later (RpcAuthentication, an option of the same policy, is INFERENCE)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/printing/windows-11-rpc-connection-updates-for-print
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/printing/windows-11-rpc-connection-updates-for-print

### MSB-10665 - Configure RPC over TCP port

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RpcTcpPort = 0 (Administrative Templates: Printers).

**What it does.** Uses a dynamic port for print RPC over TCP.

**Side effects (verified).** Firewalls between clients and printers shared from this PC must allow the dynamic RPC range (49152-65535).

- https://learn.microsoft.com/en-us/troubleshoot/windows-client/printing/windows-11-rpc-connection-updates-for-print

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: the print RPC settings are described for Windows 11, version 22H2 and later (RpcAuthentication, an option of the same policy, is INFERENCE)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/printing/windows-11-rpc-connection-updates-for-print

### MSB-10667 - Manage processing of Queue-specific files

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends CopyFilesPolicy = 1 (Administrative Templates: Printers). Palisade also accepts stricter values: 0 allows no queue-specific files at all, 1 color profiles only.

**What it does.** Limits the print queue-specific files that are processed to color profiles.

**Side effects (inferred).** Printer drivers that depend on other vendor files copied to the queue may lose features.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation; VERIFIED: the Windows 10 22H2 security baseline (setting added in September 2021); INFERENCE: the update of September 14, 2021
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-10-version-22h2-security-baseline/3655724

### MSB-10671 - Credentials Delegation: Remote host allows delegation of non-exportable credentials

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends AllowProtectedCreds = 1 (Administrative Templates: System).

**What it does.** Lets this PC accept delegated non-exportable credentials as a remote host (Remote Credential Guard and Restricted Admin).

**Side effects (inferred).** Nothing visible; it enables safer Remote Desktop sign-in modes when clients ask for them.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: supportedOn of AllowProtectedCreds in CredSsp.admx of Windows 10 22H2, "At least Windows Server 2016, Windows 10 Version 1703" (the Policy CSP, which sets it by MDM, lists 1803)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-credentialsdelegation

### MSB-10672 - Device Guard: Turn On Virtualization Based Security (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableVirtualizationBasedSecurity = 1 (Administrative Templates: System).

**What it does.** Turns on virtualization-based security through policy.

**Side effects (inferred).** Hyper-V runs underneath Windows: some memory is reserved, there is a small performance cost, and other hypervisors run on top of Hyper-V.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10673 - Device Guard: Virtualization Based Protection of Code Integrity (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends HypervisorEnforcedCodeIntegrity = 1 (Administrative Templates: System).

**What it does.** Turns on memory integrity through policy, with UEFI lock.

**Side effects (verified).** Incompatible drivers are blocked as with memory integrity in general. With UEFI lock the setting cannot be turned off remotely, and Microsoft's recovery steps require disabling Secure Boot first.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-virtualizationbasedtechnology
- https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10674 - Device Guard: Credential Guard Configuration (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends LsaCfgFlags = 1 (Administrative Templates: System).

**What it does.** Turns on Credential Guard through policy, with UEFI lock.

**Side effects (verified).** Same effects as Credential Guard (NTLMv1, MS-CHAPv2, Digest and CredSSP lose single sign-on). With UEFI lock, turning it off needs more than policy: firmware variables must be cleared and a prompt confirmed at the PC.

- https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/considerations-known-issues
- https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/configure

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; VERIFIED: Configure Credential Guard (Enterprise and Education only)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/configure

### MSB-10698 - Device Guard: Kernel-mode Hardware-enforced Stack Protection (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends ConfigureKernelShadowStacksLaunch = 1 (Administrative Templates: System).

**What it does.** Turns on kernel-mode hardware-enforced stack protection in enforcement mode.

**Side effects (verified).** Needs an Intel 11th gen or AMD Zen 3 (or newer) CPU. Drivers on the incompatible list are blocked with a "A driver cannot load on this device" message, and the feature will not turn on while one is installed.

- https://learn.microsoft.com/en-us/windows-server/security/kernel-mode-hardware-stack-protection

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Kernel-mode Hardware-enforced Stack Protection needs the Windows 11 2022 update or newer
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows-server/security/kernel-mode-hardware-stack-protection

### MSB-10675 - Device Guard: Select Platform Security Level (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RequirePlatformSecurityFeatures = 1 (Administrative Templates: System). Palisade also accepts stricter values: 3 asks for Secure Boot and DMA protection, 1 for Secure Boot only.

**What it does.** Requires Secure Boot for virtualization-based security.

**Side effects (inferred).** Nothing visible on modern PCs with Secure Boot on; without it, VBS features do not start.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-deviceguard

### MSB-10676 - Device Guard: Secure Launch Configuration (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends ConfigureSystemGuardLaunch = 1 (Administrative Templates: System).

**What it does.** Turns on System Guard Secure Launch, which measures the boot with the CPU's dynamic root of trust.

**Side effects (inferred).** Needs supported hardware and firmware; other PCs ignore it.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10677 - Device Guard: Require UEFI Memory Attributes Table (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends HVCIMATRequired = 1 (Administrative Templates: System).

**What it does.** Requires the UEFI Memory Attributes Table for memory integrity.

**Side effects (verified).** On older firmware without the table, memory integrity may not start.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-virtualizationbasedtechnology

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10678 - Device Installation: Device Installation Restrictions: Prevent installation of devices using drivers that match an device setup class (Re...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DenyDeviceClassesRetroactive = 1 (Administrative Templates: System).

**What it does.** Makes a list of blocked device setup classes count for devices that are installed already.

**Side effects (inferred).** Nothing by itself: the list, which the baseline fills with the IEEE 1394 SBP-2 class (FireWire storage), is a policy Palisade does not write. Where a list is set, devices of its classes stop working.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10680 - Early Launch Antimalware: Boot-Start Driver Initialization Policy

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DriverLoadPolicy = 3 (Administrative Templates: System). Palisade also accepts stricter values: 8 starts good drivers only and 1 good and unknown ones, while 3 also starts bad ones that Windows needs to boot (the numbers are in EarlyLaunchAM.admx).

**What it does.** Lets Early Launch Antimalware load good, unknown and bad-but-critical boot drivers.

**Side effects (inferred).** Nothing visible; only boot drivers that antimalware marks bad and not critical are skipped.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-system

### MSB-10683 - Internet Communication Management: Internet Communication settings: Turn off downloading of print drivers over HTTP

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableWebPnPDownload = 1 (Administrative Templates: System).

**What it does.** Stops downloading print drivers over HTTP.

**Side effects (inferred).** Adding printers that rely on HTTP driver download (Internet Printing) needs drivers installed another way.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10684 - Internet Communication Management: Internet Communication settings: Turn off Internet download for Web publishing and online ordering wiz...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends NoWebServices = 1 (Administrative Templates: System).

**What it does.** Turns off internet downloads for the legacy web publishing and online ordering wizards.

**Side effects (inferred).** Nothing visible for most users.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10730 - KDC: Configure hash algorithms for certificate logon

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends PKINITHashAlgorithmConfigurationEnabled = 1 (Administrative Templates: System).

**What it does.** Sets which hash algorithms certificate logon (PKINIT, used by smart cards and Windows Hello for Business certificates) accepts: SHA-1 off, SHA-256, SHA-384 and SHA-512 on.

**Side effects (inferred).** Only matters on domain controllers; smart cards or certificates that can only use SHA-1 for PKINIT fail to sign in.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build INFERENCE: the domain controller half of the Kerberos setting the Policy CSP lists for Windows 11, version 22H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-kerberos

### MSB-10731 - KDC: Configure hash algorithms for certificate logon (SHA-1)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends PKINITSHA1 = 0 (Administrative Templates: System).

**What it does.** Sets which hash algorithms certificate logon (PKINIT, used by smart cards and Windows Hello for Business certificates) accepts: SHA-1 off, SHA-256, SHA-384 and SHA-512 on.

**Side effects (inferred).** Only matters on domain controllers; smart cards or certificates that can only use SHA-1 for PKINIT fail to sign in.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build INFERENCE: the domain controller half of the Kerberos setting the Policy CSP lists for Windows 11, version 22H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-kerberos

### MSB-10732 - KDC: Configure hash algorithms for certificate logon (SHA-256)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends PKINITSHA256 = 3 (Administrative Templates: System).

**What it does.** Sets which hash algorithms certificate logon (PKINIT, used by smart cards and Windows Hello for Business certificates) accepts: SHA-1 off, SHA-256, SHA-384 and SHA-512 on.

**Side effects (inferred).** Only matters on domain controllers; smart cards or certificates that can only use SHA-1 for PKINIT fail to sign in.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build INFERENCE: the domain controller half of the Kerberos setting the Policy CSP lists for Windows 11, version 22H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-kerberos

### MSB-10733 - KDC: Configure hash algorithms for certificate logon (SHA-384)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends PKINITSHA384 = 3 (Administrative Templates: System).

**What it does.** Sets which hash algorithms certificate logon (PKINIT, used by smart cards and Windows Hello for Business certificates) accepts: SHA-1 off, SHA-256, SHA-384 and SHA-512 on.

**Side effects (inferred).** Only matters on domain controllers; smart cards or certificates that can only use SHA-1 for PKINIT fail to sign in.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build INFERENCE: the domain controller half of the Kerberos setting the Policy CSP lists for Windows 11, version 22H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-kerberos

### MSB-10734 - KDC: Configure hash algorithms for certificate logon (SHA-512)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends PKINITSHA512 = 3 (Administrative Templates: System).

**What it does.** Sets which hash algorithms certificate logon (PKINIT, used by smart cards and Windows Hello for Business certificates) accepts: SHA-1 off, SHA-256, SHA-384 and SHA-512 on.

**Side effects (inferred).** Only matters on domain controllers; smart cards or certificates that can only use SHA-1 for PKINIT fail to sign in.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build INFERENCE: the domain controller half of the Kerberos setting the Policy CSP lists for Windows 11, version 22H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-kerberos

### MSB-10735 - Kerberos: Configure hash algorithms for certificate logon

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends PKINITHashAlgorithmConfigurationEnabled = 1 (Administrative Templates: System).

**What it does.** Sets which hash algorithms certificate logon (PKINIT, used by smart cards and Windows Hello for Business certificates) accepts: SHA-1 off, SHA-256, SHA-384 and SHA-512 on.

**Side effects (inferred).** smart cards or certificates that can only use SHA-1 for PKINIT fail to sign in.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP Kerberos PKInitHashAlgorithm settings, Windows 11, version 22H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-kerberos

### MSB-10736 - Kerberos: Configure hash algorithms for certificate logon (SHA-1)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends PKINITSHA1 = 0 (Administrative Templates: System).

**What it does.** Sets which hash algorithms certificate logon (PKINIT, used by smart cards and Windows Hello for Business certificates) accepts: SHA-1 off, SHA-256, SHA-384 and SHA-512 on.

**Side effects (inferred).** smart cards or certificates that can only use SHA-1 for PKINIT fail to sign in.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP Kerberos PKInitHashAlgorithm settings, Windows 11, version 22H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-kerberos

### MSB-10737 - Kerberos: Configure hash algorithms for certificate logon (SHA-256)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends PKINITSHA256 = 3 (Administrative Templates: System).

**What it does.** Sets which hash algorithms certificate logon (PKINIT, used by smart cards and Windows Hello for Business certificates) accepts: SHA-1 off, SHA-256, SHA-384 and SHA-512 on.

**Side effects (inferred).** smart cards or certificates that can only use SHA-1 for PKINIT fail to sign in.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP Kerberos PKInitHashAlgorithm settings, Windows 11, version 22H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-kerberos

### MSB-10738 - Kerberos: Configure hash algorithms for certificate logon (SHA-384)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends PKINITSHA384 = 3 (Administrative Templates: System).

**What it does.** Sets which hash algorithms certificate logon (PKINIT, used by smart cards and Windows Hello for Business certificates) accepts: SHA-1 off, SHA-256, SHA-384 and SHA-512 on.

**Side effects (inferred).** smart cards or certificates that can only use SHA-1 for PKINIT fail to sign in.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP Kerberos PKInitHashAlgorithm settings, Windows 11, version 22H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-kerberos

### MSB-10739 - Kerberos: Configure hash algorithms for certificate logon (SHA-512)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends PKINITSHA512 = 3 (Administrative Templates: System).

**What it does.** Sets which hash algorithms certificate logon (PKINIT, used by smart cards and Windows Hello for Business certificates) accepts: SHA-1 off, SHA-256, SHA-384 and SHA-512 on.

**Side effects (inferred).** smart cards or certificates that can only use SHA-1 for PKINIT fail to sign in.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP Kerberos PKInitHashAlgorithm settings, Windows 11, version 22H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-kerberos

### MSB-10701 - LAPS: Configure password backup directory

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends BackupDirectory = 2 (Administrative Templates: System). Palisade also accepts stricter values: 1 backs the password up to Microsoft Entra ID, 2 to Active Directory; a PC joined to both may use either.

**What it does.** Backs up the LAPS-managed local admin password to Active Directory.

**Side effects (inferred).** Only works on Active Directory domain-joined PCs; Entra-joined or workgroup PCs need a different backup directory.

- https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-management-policy-settings

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation; first Windows build VERIFIED: Windows LAPS overview: Windows 10 and Windows Server 2019 from the update of April 11, 2023 on (see MSB_CONDITIONS for the update); VERIFIED: Windows LAPS overview and the April 11, 2023 release notes (Windows LAPS arrived with that update; 20H2 and 21H1 Enterprise were the only Windows 10 releases left out)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/laps-csp
- https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview

### MSB-10702 - LAPS: Enable password backup for DSRM accounts

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends ADBackupDSRMPassword = 1 (Administrative Templates: System).

**What it does.** Backs up the Directory Services Restore Mode password on domain controllers.

**Side effects (verified).** Applies only to domain controllers; workstations ignore it.

- https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-management-policy-settings

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Windows LAPS overview: Windows 10 and Windows Server 2019 from the update of April 11, 2023 on (see MSB_CONDITIONS for the update); VERIFIED: Windows LAPS overview and the April 11, 2023 release notes (Windows LAPS arrived with that update; 20H2 and 21H1 Enterprise were the only Windows 10 releases left out)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview

### MSB-10703 - LAPS: Enable password encryption

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends ADPasswordEncryptionEnabled = 1 (Administrative Templates: System).

**What it does.** Encrypts the LAPS password stored in Active Directory.

**Side effects (verified).** Needs domain functional level 2016 or later: below it, the password is not backed up to the directory at all. Only authorized decryptors can read it.

- https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-management-policy-settings

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Windows LAPS overview: Windows 10 and Windows Server 2019 from the update of April 11, 2023 on (see MSB_CONDITIONS for the update); VERIFIED: Windows LAPS overview and the April 11, 2023 release notes (Windows LAPS arrived with that update; 20H2 and 21H1 Enterprise were the only Windows 10 releases left out)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview

### MSB-10699 - Local Security Authority: Allow Custom SSPs and APs to be loaded into LSASS

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends AllowCustomSSPsAPs = 0 (Administrative Templates: System).

**What it does.** Stops custom security support providers and authentication packages from loading into LSASS.

**Side effects (inferred).** Third-party SSPs (some SSO, VPN or smart card middleware) no longer load.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: LocalSecurityAuthority Policy CSP, AllowCustomSSPsAPs: Windows 11, version 22H2 [10.0.22621] and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-lsa

### MSB-10686 - Logon: Enumerate local users on domain-joined computers

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnumerateLocalUsers = 0 (Administrative Templates: System).

**What it does.** Stops the sign-in screen from listing local users on domain-joined PCs.

**Side effects (verified).** Users type their local user name.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowslogon

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; VERIFIED: the explanation of the policy (it is about a PC that is joined to a domain)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions

### MSB-10687 - Logon: Turn on convenience PIN sign-in

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends AllowDomainPINLogon = 0 (Administrative Templates: System).

**What it does.** Turns off convenience PIN sign-in for domain users.

**Side effects (inferred).** Domain users cannot sign in with a convenience PIN; Windows Hello for Business PINs are not affected.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; VERIFIED: the explanation of the policy (it is about a PC that is joined to a domain)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions

### MSB-10688 - Sleep Settings: Allow standby states (S1-S3) when sleeping (on battery)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DCSettingIndex = 0 (Administrative Templates: System).

**What it does.** Does not allow the standby sleep states S1 to S3 (on battery).

**Side effects (verified).** PCs that rely on classic sleep cannot use it, so they hibernate, stay on or shut down instead. The policy text does not say whether Modern Standby is affected.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-power

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10689 - Sleep Settings: Allow standby states (S1-S3) when sleeping (plugged in)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends ACSettingIndex = 0 (Administrative Templates: System).

**What it does.** Does not allow the standby sleep states S1 to S3 (plugged in).

**Side effects (verified).** PCs that rely on classic sleep cannot use it, so they hibernate, stay on or shut down instead. The policy text does not say whether Modern Standby is affected.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-power

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10690 - Sleep Settings: Require a password when a computer wakes (on battery)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DCSettingIndex = 1 (Administrative Templates: System).

**What it does.** Asks for the password when the PC wakes from sleep (on battery).

**Side effects (verified).** Users sign in again after sleep, which is the Windows default behavior.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-power

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10691 - Sleep Settings: Require a password when a computer wakes (plugged in)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends ACSettingIndex = 1 (Administrative Templates: System).

**What it does.** Asks for the password when the PC wakes from sleep (plugged in).

**Side effects (verified).** Users sign in again after sleep, which is the Windows default behavior.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-power

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10692 - Remote Assistance: Configure Solicited Remote Assistance

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends fAllowToGetHelp = 0 (Administrative Templates: System).

**What it does.** Turns off solicited Remote Assistance.

**Side effects (inferred).** Users cannot invite someone to help them through Remote Assistance; Quick Assist is separate.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10697 - Remote Procedure Call: Restrict Unauthenticated RPC clients

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RestrictRemoteClients = 1 (Administrative Templates: System). Palisade also accepts stricter values: 2 refuses clients that are not authenticated without exceptions, 1 lets interfaces ask for an exception.

**What it does.** Requires RPC clients to authenticate, except for interfaces that explicitly allow anonymous calls.

**Side effects (inferred).** Rare: software that calls RPC interfaces anonymously gets access denied.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remoteprocedurecall

### MSB-10750 - App Privacy: Let Windows apps activate with voice while the system is locked

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends LetAppsActivateWithVoiceAboveLock = 2 (Administrative Templates: Windows Components).

**What it does.** Stops apps from being activated by voice while the PC is locked.

**Side effects (inferred).** Voice assistants do not respond on the lock screen.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP Privacy LetAppsActivateWithVoiceAboveLock, Windows 10 1903 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-privacy

### MSB-10751 - App runtime: Allow Microsoft accounts to be optional

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends MSAOptional = 1 (Administrative Templates: Windows Components).

**What it does.** Lets Store apps that support it use an organizational account instead of a Microsoft account.

**Side effects (inferred).** Nothing visible; apps may stop insisting on a Microsoft account.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10755 - Biometrics: Facial Features: Configure enhanced anti-spoofing

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnhancedAntiSpoofing = 1 (Administrative Templates: Windows Components).

**What it does.** Requires enhanced anti-spoofing for Windows Hello face sign-in on devices that support it.

**Side effects (inferred).** Face sign-in may be unavailable with cameras that lack the required capability.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10756 - BitLocker Drive Encryption: Disable new DMA devices when this computer is locked

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableExternalDMAUnderLock = 1 (Administrative Templates: Windows Components).

**What it does.** Blocks new DMA-capable devices, such as Thunderbolt devices, while the PC is locked.

**Side effects (inferred).** Docks and devices plugged in while the PC is locked start only after it is unlocked.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: supportedOn of DisableExternalDMAUnderLock_Name in VolumeEncryption.admx of Windows 10 22H2, "At least Windows Server 2016, Windows 10 Version 1703"; the BitLocker settings page lists it as a Group Policy setting with no CSP
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/configure

### MSB-10757 - BitLocker Drive Encryption: Operating System Drives: Allow enhanced PINs for startup

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends UseEnhancedPin = 1 (Administrative Templates: Windows Components).

**What it does.** Allows enhanced PINs with letters, symbols and spaces for BitLocker startup.

**Side effects (inferred).** Only matters with a startup PIN; some characters are hard to type on the pre-boot keyboard layout.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10758 - BitLocker Drive Encryption: Removable Data Drives: Deny write access to removable drives not protected by BitLocker

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RDVDenyWriteAccess = 1 (Administrative Templates: Windows Components).

**What it does.** Mounts removable drives that are not BitLocker-protected as read-only.

**Side effects (verified).** Users cannot copy files to unencrypted USB sticks, external disks or SD cards until they are encrypted with BitLocker To Go; reading still works.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-bitlocker

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10759 - BitLocker Drive Encryption: Removable Data Drives: Do not allow write access to devices configured in another organization

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RDVDenyCrossOrg = 0 (Administrative Templates: Windows Components). Palisade also accepts stricter values: 1 also denies writing to removable drives that another organization encrypted.

**What it does.** Does not restrict writing to drives that another organization encrypted.

**Side effects (verified).** Nothing at the baseline value.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-bitlocker

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/bitlocker-csp

### MSB-10760 - Cloud Content: Turn off Microsoft consumer experiences

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableWindowsConsumerFeatures = 1 (Administrative Templates: Windows Components).

**What it does.** Turns off Microsoft consumer experiences such as suggested and automatically installed promoted apps.

**Side effects (inferred).** No promoted third-party apps appear in Start; the policy is only enforced on Enterprise and Education editions.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; VERIFIED: Policy CSP Experience AllowWindowsConsumerFeatures (Enterprise and Education only)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-experience

### MSB-10762 - Credential User Interface: Enumerate administrator accounts on elevation

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnumerateAdministrators = 0 (Administrative Templates: Windows Components).

**What it does.** Stops elevation prompts from listing administrator accounts.

**Side effects (inferred).** Standard users must type an admin user name and password to elevate.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10763 - Event Log Service: Application: Specify the maximum log file size (KB)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends MaxSize = 32768 or higher (Administrative Templates: Windows Components).

**What it does.** Sets the Application event log maximum size to 32768 KB through policy.

**Side effects (inferred).** Uses up to that much disk, older events stay longer, and the size can no longer be changed in Event Viewer while the policy applies.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10764 - Event Log Service: Security: Specify the maximum log file size (KB)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends MaxSize = 196608 or higher (Administrative Templates: Windows Components).

**What it does.** Sets the Security event log maximum size to 196608 KB through policy.

**Side effects (inferred).** Uses up to that much disk, older events stay longer, and the size can no longer be changed in Event Viewer while the policy applies.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10765 - Event Log Service: System: Specify the maximum log file size (KB)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends MaxSize = 32768 or higher (Administrative Templates: Windows Components).

**What it does.** Sets the System event log maximum size to 32768 KB through policy.

**Side effects (inferred).** Uses up to that much disk, older events stay longer, and the size can no longer be changed in Event Viewer while the policy applies.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10768 - File Explorer: Do not apply the Mark of the Web tag to files copied from insecure sources

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableMotWOnInsecurePathCopy = 0 (Administrative Templates: Windows Components).

**What it does.** Keeps adding Mark of the Web to files copied from insecure sources.

**Side effects (inferred).** Documents copied from such sources open in Protected View and programs get SmartScreen checks, as if they had been downloaded.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10932 - Internet Explorer: Disable Internet Explorer 11 Launch Via COM Automation

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableInternetExplorerLaunchViaCOM = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Disable Internet Explorer 11 Launch Via COM Automation" to the Microsoft Security Baseline value.

**Side effects (inferred).** Scripts and programs can no longer start Internet Explorer 11 through COM automation (InternetExplorer.Application), so old automation that drives IE fails.

- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: added to Windows 11 24H2 with the update of August 29, 2025 (KB5064081); Windows 10 has no such policy; VERIFIED: KB5064081 (24H2 revision 5074 adds the policy)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://support.microsoft.com/help/5064081

### MSB-10800 - Internet Explorer: Prevent bypassing SmartScreen Filter warnings

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends PreventOverride = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Prevent bypassing SmartScreen Filter warnings" to the Microsoft Security Baseline value.

**Side effects (verified).** Users cannot click through or switch off SmartScreen warnings for pages and downloads in IE mode. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10801 - Internet Explorer: Prevent bypassing SmartScreen Filter warnings about files that are not commonly downloaded from the Internet

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends PreventOverrideAppRepUnknown = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Prevent bypassing SmartScreen Filter warnings about files that are not commonly downloaded from the Internet" to the Microsoft Security Baseline value.

**Side effects (verified).** Users cannot click through or switch off SmartScreen warnings for pages and downloads in IE mode. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10802 - Internet Explorer: Prevent managing SmartScreen Filter

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnabledV9 = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Prevent managing SmartScreen Filter" to the Microsoft Security Baseline value.

**Side effects (verified).** Users cannot click through or switch off SmartScreen warnings for pages and downloads in IE mode. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10803 - Internet Explorer: Prevent per-user installation of ActiveX controls

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends BlockNonAdminActiveXInstall = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Prevent per-user installation of ActiveX controls" to the Microsoft Security Baseline value.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10804 - Internet Explorer: Security Zones: Do not allow users to add/delete sites

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends Security_zones_map_edit = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Zones: Do not allow users to add/delete sites" to the Microsoft Security Baseline value.

**Side effects (verified).** Users cannot add sites to the Trusted or Local intranet zones themselves; an admin must define zone sites by policy. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10805 - Internet Explorer: Security Zones: Do not allow users to change policies

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends Security_options_edit = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Zones: Do not allow users to change policies" to the Microsoft Security Baseline value.

**Side effects (verified).** Users cannot change zone security levels, and per-user zone settings are ignored in favor of the machine policy. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10806 - Internet Explorer: Security Zones: Use only machine settings

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends Security_HKLM_only = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Zones: Use only machine settings" to the Microsoft Security Baseline value.

**Side effects (verified).** Users cannot change zone security levels, and per-user zone settings are ignored in favor of the machine policy. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10807 - Internet Explorer: Specify use of ActiveX Installer Service for installation of ActiveX controls

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends OnlyUseAXISForActiveXInstall = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Specify use of ActiveX Installer Service for installation of ActiveX controls" to the Microsoft Security Baseline value.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10808 - Internet Explorer: Turn off Crash Detection

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends NoCrashDetection = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Turn off Crash Detection" to the Microsoft Security Baseline value.

**Side effects (verified).** IE mode stops detecting add-ons that crash and no longer offers to disable them. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10809 - Internet Explorer: Turn off the Security Settings Check feature

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableSecuritySettingsCheck = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Turn off the Security Settings Check feature" to the Microsoft Security Baseline value.

**Side effects (verified).** Users are warned when Internet Explorer security settings are at risky levels. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10810 - Internet Explorer: Internet Control Panel: Prevent ignoring certificate errors

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends PreventIgnoreCertErrors = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Prevent ignoring certificate errors" to the Microsoft Security Baseline value.

**Side effects (verified).** Users cannot click through certificate errors in IE mode, so sites with invalid certificates do not open. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10811 - Internet Explorer: Internet Control Panel: Advanced Page: Allow software to run or install even if the signature is invalid

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RunInvalidSignatures = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Advanced Page: Allow software to run or install even if the signature is invalid" to the Microsoft Security Baseline value.

**Side effects (verified).** Programs downloaded in IE mode with a missing or broken signature are blocked from running or installing. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10812 - Internet Explorer: Internet Control Panel: Advanced Page: Check for server certificate revocation

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends CertificateRevocation = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Advanced Page: Check for server certificate revocation" to the Microsoft Security Baseline value.

**Side effects (verified).** Pages whose certificate revocation cannot be checked, for example when CRL servers are unreachable, can load slowly or show warnings. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10813 - Internet Explorer: Internet Control Panel: Advanced Page: Check for signatures on downloaded programs

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends CheckExeSignatures = yes (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Advanced Page: Check for signatures on downloaded programs" to the Microsoft Security Baseline value.

**Side effects (verified).** Programs downloaded in IE mode with a missing or broken signature are blocked from running or installing. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10814 - Internet Explorer: Internet Control Panel: Advanced Page: Do not allow ActiveX controls to run in Protected Mode when Enhanced Protected ...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableEPMCompat = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Advanced Page: Do not allow ActiveX controls to run in Protected Mode when Enhanced Protected Mode is enabled" to the Microsoft Security Baseline value.

**Side effects (verified).** Older add-ons and ActiveX controls that do not support Enhanced Protected Mode or 64-bit tabs no longer load in IE mode. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10815 - Internet Explorer: Internet Control Panel: Advanced Page: Turn off encryption support

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends SecureProtocols = 2560 (Administrative Templates: Windows Components). Palisade also accepts stricter values: The 26H2 baseline changes "Turn off encryption support" to TLS 1.2 and TLS 1.3 (10240, 0x2800, per inetres.admx), because TLS 1.1 is obsolete; 25H2 sets TLS 1.1 and 1.2 (2560).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Advanced Page: Turn off encryption support" to the Microsoft Security Baseline value.

**Side effects (verified).** IE mode only negotiates TLS 1.1 and TLS 1.2, so old intranet servers limited to SSL or TLS 1.0 cannot be reached in IE mode. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-26h2-security-baseline/4560382

### MSB-10816 - Internet Explorer: Internet Control Panel: Advanced Page: Turn on 64-bit tab processes when running in Enhanced Protected Mode on 64-bit ...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends Isolation64Bit = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Advanced Page: Turn on 64-bit tab processes when running in Enhanced Protected Mode on 64-bit versions of Windows" to the Microsoft Security Baseline value.

**Side effects (verified).** Older add-ons and ActiveX controls that do not support Enhanced Protected Mode or 64-bit tabs no longer load in IE mode. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10817 - Internet Explorer: Internet Control Panel: Advanced Page: Turn on Enhanced Protected Mode

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends Isolation = PMEM (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Advanced Page: Turn on Enhanced Protected Mode" to the Microsoft Security Baseline value.

**Side effects (verified).** Older add-ons and ActiveX controls that do not support Enhanced Protected Mode or 64-bit tabs no longer load in IE mode. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10818 - Internet Explorer: Internet Control Panel: Security Page: Intranet Sites: Include all network paths (UNCs)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends UNCAsIntranet = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Intranet Sites: Include all network paths (UNCs)" to the Microsoft Security Baseline value.

**Side effects (verified).** Network paths (\\server\share) are no longer placed in the Local intranet zone automatically, so files opened from shares can get Internet-zone prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10819 - Internet Explorer: Internet Control Panel: Security Page: Turn on certificate address mismatch warning

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends WarnOnBadCertRecving = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Turn on certificate address mismatch warning" to the Microsoft Security Baseline value.

**Side effects (verified).** Users are warned when a certificate does not match the site name. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10820 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Access data sources across domains

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1406 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Access data sources across domains" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10821 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow cut, copy or paste operations from the clipboard via script

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1407 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow cut, copy or paste operations from the clipboard via script" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10822 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow drag and drop or copy and paste files

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1802 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow drag and drop or copy and paste files" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10823 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow loading of XAML files

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2402 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow loading of XAML files" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10824 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow only approved domains to use ActiveX controls without prompt

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 120b = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow only approved domains to use ActiveX controls without prompt" to Disable in the Internet Zone.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10825 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow only approved domains to use the TDC ActiveX control

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 120c = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow only approved domains to use the TDC ActiveX control" to Disable in the Internet Zone.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10826 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow scripting of Internet Explorer WebBrowser controls

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1206 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow scripting of Internet Explorer WebBrowser controls" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10827 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow script-initiated windows without size or position constraints

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2102 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow script-initiated windows without size or position constraints" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10828 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow scriptlets

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1209 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow scriptlets" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10829 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow updates to status bar via script

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2103 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow updates to status bar via script" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10830 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Allow VBScript to run in Internet Explorer

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 140C = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow VBScript to run in Internet Explorer" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10831 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Automatic prompting for file downloads

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2200 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Automatic prompting for file downloads" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10832 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Don't run antimalware programs against ActiveX controls

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 270C = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Internet Zone: Don't run antimalware programs against ActiveX controls" to the Microsoft Security Baseline value.

**Side effects (verified).** ActiveX controls are scanned by antimalware before they run, which can stop a control that antivirus flags. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10833 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Download signed ActiveX controls

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1001 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Download signed ActiveX controls" to Disable in the Internet Zone.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10834 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Download unsigned ActiveX controls

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1004 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Download unsigned ActiveX controls" to Disable in the Internet Zone.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10835 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Enable dragging of content from different domains across windows

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2709 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Enable dragging of content from different domains across windows" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10836 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Enable dragging of content from different domains within a window

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2708 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Enable dragging of content from different domains within a window" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10837 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Include local path when user is uploading files to a server

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 160A = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Include local path when user is uploading files to a server" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10838 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Initialize and script ActiveX controls not marked as safe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1201 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Initialize and script ActiveX controls not marked as safe" to Disable in the Internet Zone.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10839 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Java permissions

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1C00 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Internet Zone: Java permissions" to the Microsoft Security Baseline value.

**Side effects (verified).** Java applets cannot run in that zone. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10840 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Launching applications and files in an IFRAME

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1804 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Launching applications and files in an IFRAME" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10841 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Logon options

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1A00 = 65536 (Administrative Templates: Windows Components). Palisade also accepts stricter values: 196608 never sends the user name and password (anonymous logon), 65536 asks for them.

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Internet Zone: Logon options" to the Microsoft Security Baseline value.

**Side effects (verified).** Internet-zone sites in IE mode prompt for credentials instead of signing in automatically with the Windows account. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-internetexplorer

### MSB-10842 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Navigate windows and frames across different domains

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1607 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Navigate windows and frames across different domains" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10843 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Run .NET Framework-reliant components not signed with Authenticode

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2004 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Run .NET Framework-reliant components not signed with Authenticode" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10844 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Run .NET Framework-reliant components signed with Authenticode

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2001 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Run .NET Framework-reliant components signed with Authenticode" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10845 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Show security warning for potentially unsafe files

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1806 = 1 (Administrative Templates: Windows Components). Palisade also accepts stricter values: 3 never starts such files, 1 asks first.

**What it does.** Sets the Internet Explorer zone policy "Show security warning for potentially unsafe files" to Prompt in the Internet Zone.

**Side effects (verified).** Legacy sites in IE mode show more prompts or have pop-ups and unsafe content blocked. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-internetexplorer

### MSB-10846 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Turn on Cross-Site Scripting Filter

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1409 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Turn on Cross-Site Scripting Filter" to Enable in the Internet Zone.

**Side effects (verified).** Legacy sites in IE mode show more prompts or have pop-ups and unsafe content blocked. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10847 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Turn on Protected Mode

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2500 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Turn on Protected Mode" to Enable in the Internet Zone.

**Side effects (verified).** Legacy sites in IE mode show more prompts or have pop-ups and unsafe content blocked. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10848 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Turn on SmartScreen Filter scan

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2301 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Turn on SmartScreen Filter scan" to Enable in the Internet Zone.

**Side effects (verified).** Pages in that zone are checked by SmartScreen, which can block known malicious sites and downloads. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10849 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Use Pop-up Blocker

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1809 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Use Pop-up Blocker" to Enable in the Internet Zone.

**Side effects (verified).** Legacy sites in IE mode show more prompts or have pop-ups and unsafe content blocked. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10850 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Userdata persistence

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1606 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Userdata persistence" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10851 - Internet Explorer: Internet Control Panel: Security Page: Internet Zone: Web sites in less privileged Web content zones can navigate into...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2101 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Web sites in less privileged Web content zones can navigate into this zone" to Disable in the Internet Zone.

**Side effects (verified).** Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10852 - Internet Explorer: Internet Control Panel: Security Page: Intranet Zone: Don't run antimalware programs against ActiveX controls

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 270C = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Intranet Zone: Don't run antimalware programs against ActiveX controls" to the Microsoft Security Baseline value.

**Side effects (verified).** ActiveX controls are scanned by antimalware before they run, which can stop a control that antivirus flags. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10853 - Internet Explorer: Internet Control Panel: Security Page: Intranet Zone: Initialize and script ActiveX controls not marked as safe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1201 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Initialize and script ActiveX controls not marked as safe" to Disable in the Intranet Zone.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10854 - Internet Explorer: Internet Control Panel: Security Page: Intranet Zone: Java permissions

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1C00 = 65536 (Administrative Templates: Windows Components). Palisade also accepts stricter values: 0 turns Java off, 65536 runs it with high safety.

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Intranet Zone: Java permissions" to the Microsoft Security Baseline value.

**Side effects (verified).** Java applets cannot run in that zone. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-internetexplorer

### MSB-10855 - Internet Explorer: Internet Control Panel: Security Page: Local Machine Zone: Don't run antimalware programs against ActiveX controls

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 270C = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Local Machine Zone: Don't run antimalware programs against ActiveX controls" to the Microsoft Security Baseline value.

**Side effects (verified).** ActiveX controls are scanned by antimalware before they run, which can stop a control that antivirus flags. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10856 - Internet Explorer: Internet Control Panel: Security Page: Local Machine Zone: Java permissions

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1C00 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Local Machine Zone: Java permissions" to the Microsoft Security Baseline value.

**Side effects (verified).** Java applets cannot run in that zone. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10857 - Internet Explorer: Internet Control Panel: Security Page: Locked-Down Internet Zone: Turn on SmartScreen Filter scan

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2301 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Turn on SmartScreen Filter scan" to Enable in the Locked-Down Internet Zone.

**Side effects (verified).** Pages in that zone are checked by SmartScreen, which can block known malicious sites and downloads. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10858 - Internet Explorer: Internet Control Panel: Security Page: Locked-Down Intranet Zone: Java permissions

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1C00 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Locked-Down Intranet Zone: Java permissions" to the Microsoft Security Baseline value.

**Side effects (verified).** Java applets cannot run in that zone. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10859 - Internet Explorer: Internet Control Panel: Security Page: Locked-Down Local Machine Zone: Java permissions

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1C00 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Locked-Down Local Machine Zone: Java permissions" to the Microsoft Security Baseline value.

**Side effects (verified).** Java applets cannot run in that zone. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10860 - Internet Explorer: Internet Control Panel: Security Page: Locked-Down Restricted Sites Zone: Java permissions

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1C00 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Locked-Down Restricted Sites Zone: Java permissions" to the Microsoft Security Baseline value.

**Side effects (verified).** Java applets cannot run in that zone. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10861 - Internet Explorer: Internet Control Panel: Security Page: Locked-Down Restricted Sites Zone: Turn on SmartScreen Filter scan

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2301 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Turn on SmartScreen Filter scan" to Enable in the Locked-Down Restricted Sites Zone.

**Side effects (verified).** Pages in that zone are checked by SmartScreen, which can block known malicious sites and downloads. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10862 - Internet Explorer: Internet Control Panel: Security Page: Locked-Down Trusted Sites Zone: Java permissions

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1C00 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Locked-Down Trusted Sites Zone: Java permissions" to the Microsoft Security Baseline value.

**Side effects (verified).** Java applets cannot run in that zone. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10863 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Access data sources across domains

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1406 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Access data sources across domains" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10864 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow active scripting

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1400 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow active scripting" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10865 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow binary and script behaviors

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2000 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow binary and script behaviors" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10866 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow cut, copy or paste operations from the clipboard v...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1407 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow cut, copy or paste operations from the clipboard via script" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10867 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow drag and drop or copy and paste files

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1802 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow drag and drop or copy and paste files" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10868 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow file downloads

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1803 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow file downloads" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10869 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow loading of XAML files

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2402 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow loading of XAML files" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10870 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow META REFRESH

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1608 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow META REFRESH" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10871 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow only approved domains to use ActiveX controls with...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 120b = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow only approved domains to use ActiveX controls without prompt" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10872 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow only approved domains to use the TDC ActiveX control

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 120c = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow only approved domains to use the TDC ActiveX control" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10873 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow scripting of Internet Explorer WebBrowser controls

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1206 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow scripting of Internet Explorer WebBrowser controls" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10874 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow script-initiated windows without size or position ...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2102 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow script-initiated windows without size or position constraints" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10875 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow scriptlets

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1209 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow scriptlets" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10876 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow updates to status bar via script

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2103 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow updates to status bar via script" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10877 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Allow VBScript to run in Internet Explorer

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 140C = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Allow VBScript to run in Internet Explorer" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10878 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Automatic prompting for file downloads

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2200 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Automatic prompting for file downloads" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10879 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Don't run antimalware programs against ActiveX controls

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 270C = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Restricted Sites Zone: Don't run antimalware programs against ActiveX controls" to the Microsoft Security Baseline value.

**Side effects (verified).** ActiveX controls are scanned by antimalware before they run, which can stop a control that antivirus flags. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10880 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Download signed ActiveX controls

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1001 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Download signed ActiveX controls" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10881 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Download unsigned ActiveX controls

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1004 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Download unsigned ActiveX controls" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10882 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Enable dragging of content from different domains across...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2709 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Enable dragging of content from different domains across windows" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10883 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Enable dragging of content from different domains within...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2708 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Enable dragging of content from different domains within a window" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10884 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Include local path when user is uploading files to a server

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 160A = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Include local path when user is uploading files to a server" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10885 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Initialize and script ActiveX controls not marked as safe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1201 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Initialize and script ActiveX controls not marked as safe" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10886 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Java permissions

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1C00 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Restricted Sites Zone: Java permissions" to the Microsoft Security Baseline value.

**Side effects (verified).** Java applets cannot run in that zone. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10887 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Launching applications and files in an IFRAME

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1804 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Launching applications and files in an IFRAME" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10888 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Logon options

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1A00 = 196608 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Restricted Sites Zone: Logon options" to the Microsoft Security Baseline value.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10889 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Navigate windows and frames across different domains

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1607 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Navigate windows and frames across different domains" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10890 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Run .NET Framework-reliant components not signed with Au...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2004 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Run .NET Framework-reliant components not signed with Authenticode" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10891 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Run .NET Framework-reliant components signed with Authen...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2001 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Run .NET Framework-reliant components signed with Authenticode" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10892 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Run ActiveX controls and plugins

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1200 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Run ActiveX controls and plugins" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10893 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Script ActiveX controls marked safe for scripting

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1405 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Script ActiveX controls marked safe for scripting" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10894 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Scripting of Java applets

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1402 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Scripting of Java applets" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Java applets cannot run in that zone. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10895 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Show security warning for potentially unsafe files

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1806 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Show security warning for potentially unsafe files" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10896 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Turn on Cross-Site Scripting Filter

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1409 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Turn on Cross-Site Scripting Filter" to Enable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10897 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Turn on Protected Mode

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2500 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Turn on Protected Mode" to Enable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10898 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Turn on SmartScreen Filter scan

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2301 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Turn on SmartScreen Filter scan" to Enable in the Restricted Sites Zone.

**Side effects (verified).** Pages in that zone are checked by SmartScreen, which can block known malicious sites and downloads. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10899 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Use Pop-up Blocker

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1809 = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Use Pop-up Blocker" to Enable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10900 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Userdata persistence

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1606 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Userdata persistence" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10901 - Internet Explorer: Internet Control Panel: Security Page: Restricted Sites Zone: Web sites in less privileged Web content zones can navig...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 2101 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Web sites in less privileged Web content zones can navigate into this zone" to Disable in the Restricted Sites Zone.

**Side effects (verified).** Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10902 - Internet Explorer: Internet Control Panel: Security Page: Trusted Sites Zone: Don't run antimalware programs against ActiveX controls

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 270C = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Trusted Sites Zone: Don't run antimalware programs against ActiveX controls" to the Microsoft Security Baseline value.

**Side effects (verified).** ActiveX controls are scanned by antimalware before they run, which can stop a control that antivirus flags. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10903 - Internet Explorer: Internet Control Panel: Security Page: Trusted Sites Zone: Initialize and script ActiveX controls not marked as safe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1201 = 3 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer zone policy "Initialize and script ActiveX controls not marked as safe" to Disable in the Trusted Sites Zone.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10904 - Internet Explorer: Internet Control Panel: Security Page: Trusted Sites Zone: Java permissions

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 1C00 = 65536 (Administrative Templates: Windows Components). Palisade also accepts stricter values: 0 turns Java off, 65536 runs it with high safety.

**What it does.** Sets the Internet Explorer policy "Internet Control Panel: Security Page: Trusted Sites Zone: Java permissions" to the Microsoft Security Baseline value.

**Side effects (verified).** Java applets cannot run in that zone. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-internetexplorer

### MSB-10905 - Internet Explorer: Security Features: Allow fallback to SSL 3.0 (Internet Explorer)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableSSL3Fallback = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Allow fallback to SSL 3.0 (Internet Explorer)" to the Microsoft Security Baseline value.

**Side effects (verified).** IE mode no longer falls back to SSL 3.0 when a secure connection fails. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10906 - Internet Explorer: Security Features: Add-on Management: Remove 'Run this time' button for outdated ActiveX controls in Internet Explorer

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RunThisTimeEnabled = 0 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Add-on Management: Remove 'Run this time' button for outdated ActiveX controls in Internet Explorer" to the Microsoft Security Baseline value.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10907 - Internet Explorer: Security Features: Add-on Management: Turn off blocking of outdated ActiveX controls for Internet Explorer

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends VersionCheckEnabled = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Add-on Management: Turn off blocking of outdated ActiveX controls for Internet Explorer" to the Microsoft Security Baseline value.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10908 - Internet Explorer: Security Features: Consistent Mime Handling: Internet Explorer Processes iexplore.exe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends iexplore.exe = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Consistent Mime Handling: Internet Explorer Processes iexplore.exe" to the Microsoft Security Baseline value.

**Side effects (verified).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10909 - Internet Explorer: Security Features: Consistent Mime Handling: Internet Explorer Processes explorer.exe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends explorer.exe = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Consistent Mime Handling: Internet Explorer Processes explorer.exe" to the Microsoft Security Baseline value.

**Side effects (inferred).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working.

- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10910 - Internet Explorer: Security Features: Consistent Mime Handling: Internet Explorer Processes (Reserved)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends (Reserved) = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Consistent Mime Handling: Internet Explorer Processes (Reserved)" to the Microsoft Security Baseline value.

**Side effects (verified).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10911 - Internet Explorer: Security Features: Mime Sniffing Safety Feature: Internet Explorer Processes iexplore.exe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends iexplore.exe = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Mime Sniffing Safety Feature: Internet Explorer Processes iexplore.exe" to the Microsoft Security Baseline value.

**Side effects (verified).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10912 - Internet Explorer: Security Features: Mime Sniffing Safety Feature: Internet Explorer Processes explore.exe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends explorer.exe = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Mime Sniffing Safety Feature: Internet Explorer Processes explore.exe" to the Microsoft Security Baseline value.

**Side effects (verified).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10913 - Internet Explorer: Security Features: Mime Sniffing Safety Feature: Internet Explorer Processes (Reserved)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends (Reserved) = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Mime Sniffing Safety Feature: Internet Explorer Processes (Reserved)" to the Microsoft Security Baseline value.

**Side effects (verified).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10914 - Internet Explorer: Security Features: MK Protocol Security Restriction: Internet Explorer Processes iexplore.exe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends iexplore.exe = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: MK Protocol Security Restriction: Internet Explorer Processes iexplore.exe" to the Microsoft Security Baseline value.

**Side effects (verified).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10915 - Internet Explorer: Security Features: MK Protocol Security Restriction: Internet Explorer Processes explorer.exe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends explorer.exe = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: MK Protocol Security Restriction: Internet Explorer Processes explorer.exe" to the Microsoft Security Baseline value.

**Side effects (inferred).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working.

- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10916 - Internet Explorer: Security Features: MK Protocol Security Restriction: Internet Explorer Processes (Reserved)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends (Reserved) = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: MK Protocol Security Restriction: Internet Explorer Processes (Reserved)" to the Microsoft Security Baseline value.

**Side effects (verified).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10917 - Internet Explorer: Security Features: Notification bar: Internet Explorer Processes iexplore.exe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends iexplore.exe = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Notification bar: Internet Explorer Processes iexplore.exe" to the Microsoft Security Baseline value.

**Side effects (verified).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10918 - Internet Explorer: Security Features: Notification bar: Internet Explorer Processes explorer.exe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends explorer.exe = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Notification bar: Internet Explorer Processes explorer.exe" to the Microsoft Security Baseline value.

**Side effects (inferred).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working.

- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10919 - Internet Explorer: Security Features: Notification bar: Internet Explorer Processes (Reserved)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends (Reserved) = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Notification bar: Internet Explorer Processes (Reserved)" to the Microsoft Security Baseline value.

**Side effects (verified).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10920 - Internet Explorer: Security Features: Protection From Zone Elevation: Internet Explorer Processes iexplore.exe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends iexplore.exe = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Protection From Zone Elevation: Internet Explorer Processes iexplore.exe" to the Microsoft Security Baseline value.

**Side effects (verified).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10921 - Internet Explorer: Security Features: Protection From Zone Elevation: Internet Explorer Processes explorer.exe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends explorer.exe = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Protection From Zone Elevation: Internet Explorer Processes explorer.exe" to the Microsoft Security Baseline value.

**Side effects (inferred).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working.

- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10922 - Internet Explorer: Security Features: Protection From Zone Elevation: Internet Explorer Processes (Reserved)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends (Reserved) = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Protection From Zone Elevation: Internet Explorer Processes (Reserved)" to the Microsoft Security Baseline value.

**Side effects (verified).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10923 - Internet Explorer: Security Features: Restrict ActiveX Install: Internet Explorer Processes iexplore.exe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends iexplore.exe = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Restrict ActiveX Install: Internet Explorer Processes iexplore.exe" to the Microsoft Security Baseline value.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10924 - Internet Explorer: Security Features: Restrict ActiveX Install: Internet Explorer Processes explorer.exe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends explorer.exe = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Restrict ActiveX Install: Internet Explorer Processes explorer.exe" to the Microsoft Security Baseline value.

**Side effects (inferred).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts.

- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10925 - Internet Explorer: Security Features: Restrict ActiveX Install: Internet Explorer Processes (Reserved)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends (Reserved) = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Restrict ActiveX Install: Internet Explorer Processes (Reserved)" to the Microsoft Security Baseline value.

**Side effects (verified).** Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10926 - Internet Explorer: Security Features: Restrict File Download: Internet Explorer Processes iexplore.exe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends iexplore.exe = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Restrict File Download: Internet Explorer Processes iexplore.exe" to the Microsoft Security Baseline value.

**Side effects (verified).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10927 - Internet Explorer: Security Features: Restrict File Download: Internet Explorer Processes explorer.exe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends explorer.exe = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Restrict File Download: Internet Explorer Processes explorer.exe" to the Microsoft Security Baseline value.

**Side effects (inferred).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working.

- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10928 - Internet Explorer: Security Features: Restrict File Download: Internet Explorer Processes (Reserved)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends (Reserved) = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Restrict File Download: Internet Explorer Processes (Reserved)" to the Microsoft Security Baseline value.

**Side effects (verified).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10929 - Internet Explorer: Security Features: Scripted Window Security Restrictions: Internet Explorer Processes iexplore.exe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends iexplore.exe = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Scripted Window Security Restrictions: Internet Explorer Processes iexplore.exe" to the Microsoft Security Baseline value.

**Side effects (verified).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10930 - Internet Explorer: Security Features: Scripted Window Security Restrictions: Internet Explorer Processes explorer.exe

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends explorer.exe = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Scripted Window Security Restrictions: Internet Explorer Processes explorer.exe" to the Microsoft Security Baseline value.

**Side effects (inferred).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working.

- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10931 - Internet Explorer: Security Features: Scripted Window Security Restrictions: Internet Explorer Processes (Reserved)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends (Reserved) = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Security Features: Scripted Window Security Restrictions: Internet Explorer Processes (Reserved)" to the Microsoft Security Baseline value.

**Side effects (verified).** An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-10972 - Microsoft Defender Antivirus: Configure detection for potentially unwanted applications

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends PUAProtection = 1 (Administrative Templates: Windows Components). Only 1 passes: 2 is audit mode, which records potentially unwanted apps and lets them run, although the transcription accepts any value from 1 up.

**What it does.** Through Group Policy: blocks potentially unwanted applications: adware, bundleware that installs other software, and tools built to evade security products.

**Side effects (verified).** Some free-software installers with bundled offers and ad-supported tools are blocked and quarantined, with a notification that starts with PUA:. Restore the file from Protection history if you trust it.

- https://learn.microsoft.com/en-us/defender-endpoint/detect-block-potentially-unwanted-apps-microsoft-defender-antivirus

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; comparison corrected per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender#puaprotection

### MSB-11058 - Microsoft Defender Antivirus: Configure local administrator merge behavior for lists

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableLocalAdminMerge = 0 (Administrative Templates: Windows Components). Palisade also accepts stricter values: 1 ignores the exclusions that local administrators add, which Microsoft's Intune baseline asks for; 0 leaves them in force.

**What it does.** Merges exclusions and settings that local administrators add with those from policy, the Windows default.

**Side effects (inferred).** Nothing visible; locally added exclusions keep working alongside policy ones, also one that malware with administrator rights adds.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings

### MSB-11059 - Microsoft Defender Antivirus: Control whether or not exclusions are visible to Local Admins

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends HideExclusionsFromLocalAdmins = 1 (Administrative Templates: Windows Components).

**What it does.** Hides the list of Defender exclusions from local administrators.

**Side effects (inferred).** Local admins no longer see exclusions in Windows Security or Get-MpPreference, which keeps malware from reading them but makes troubleshooting harder.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-11061 - Microsoft Defender Antivirus: Turn off routine remediation

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableRoutinelyTakingAction = 0 (Administrative Templates: Windows Components).

**What it does.** Lets Defender act on detected threats automatically, the default.

**Side effects (inferred).** Nothing visible; detections are remediated without waiting for a user.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-11069 - Microsoft Defender Antivirus: Features: Enable EDR in block mode

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends PassiveRemediation = 1 (Administrative Templates: Windows Components).

**What it does.** Turns on EDR in block mode, so Defender for Endpoint can remediate detections even when another antivirus is primary.

**Side effects (inferred).** Only matters on devices onboarded to Defender for Endpoint with Plan 2; elsewhere it has no effect.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10998 - Microsoft Defender Antivirus: MAPS: Configure the 'Block at First Sight' feature

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableBlockAtFirstSeen = 0 (Administrative Templates: Windows Components). Only 0 passes: the value turns the feature off, so 1 disables block at first sight, although the transcription accepts any value from 0 up.

**What it does.** Through Group Policy: block at first sight: a file Defender has never seen is held while the cloud decides whether it is malicious.

**Side effects (verified).** The first run of a program just downloaded from the internet that Microsoft has not seen can pause for 10 seconds by default (up to 60 with the extended check), and users see a block message when the cloud says no.

- https://learn.microsoft.com/en-us/defender-endpoint/configure-block-at-first-sight-microsoft-defender-antivirus
- https://learn.microsoft.com/en-us/defender-endpoint/configure-cloud-block-timeout-period-microsoft-defender-antivirus

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; comparison corrected per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference

### MSB-10973 - Microsoft Defender Antivirus: MAPS: Join Microsoft MAPS

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends SpynetReporting = 2 (Administrative Templates: Windows Components).

**What it does.** Through Group Policy: joins cloud-delivered protection (MAPS) so Defender can ask Microsoft's cloud about files it does not recognize.

**Side effects (verified).** Details about detected and suspicious files are sent to Microsoft. Block at first sight, network protection and several ASR rules depend on it, so they stop working without it.

- https://learn.microsoft.com/en-us/defender-endpoint/configure-block-at-first-sight-microsoft-defender-antivirus
- https://learn.microsoft.com/en-us/defender-endpoint/network-protection
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10974 - Microsoft Defender Antivirus: MAPS: Send file samples when further analysis is required

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends SubmitSamplesConsent = 3 (Administrative Templates: Windows Components). On Windows 10: The Windows 10 22H2 security baseline sends safe samples (1); sending all samples (3), as the Windows 11 baseline does, is accepted too.

**What it does.** Sends all suspicious file samples to Microsoft automatically, including files that may contain personal data.

**Side effects (verified).** Documents and other files that may hold personal or business data can be uploaded for analysis without a prompt; the AV-SAMPLES check uses the more private "safe samples" level.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; INFERENCE: the Windows 10 22H2 security baseline as transcribed by HardeningKitty sets Send safe samples (1); Policy CSP Defender offers 3 from Windows 10 1507
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-10-version-22h2-security-baseline/3655724

### MSB-10977 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: Attack Surface Reduction rules

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends ExploitGuard_ASR_Rules = 1 (Administrative Templates: Windows Components).

**What it does.** Turns on configuring attack surface reduction rules through Group Policy.

**Side effects (inferred).** Nothing by itself: the individual rule settings decide what is blocked or audited.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: supportedOn of ExploitGuard_ASR_Rules in WindowsDefender.admx of Windows 10 22H2, "At least Windows Server 2016, Windows 10 Version 1709"; Policy CSP Defender AttackSurfaceReductionRules
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender

### MSB-10978 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block executable content from email client and webmail (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends be9ba2d9-53ea-4cdc-84e5-9b1eeee46550 = 1 (Administrative Templates: Windows Components).

**What it does.** Group Policy form of the ASR rule: blocks executables and scripts started from Outlook or from files downloaded out of webmail.

**Side effects (inferred).** Programs cannot be run straight from an email; users have to get them another way, which rarely affects legitimate work.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build the first Windows 10 version of the rule in the ASR rules reference, as for ASR-EMAILEXE
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

### MSB-10979 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block all Office applications from creating child processes (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends d4f940ab-401b-4efc-aadc-ad5f3c50688a = 1 (Administrative Templates: Windows Components).

**What it does.** Group Policy form of the ASR rule: stops Word, Excel, PowerPoint, OneNote and Access from starting other programs.

**Side effects (verified).** Add-ins and macros that launch helpers (PDF converters, ERP or CRM connectors, mail-merge tools) stop working. Enforced only when Office is installed under Program Files.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build the first Windows 10 version of the rule in the ASR rules reference, as for ASR-OFFICECHILD
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

### MSB-10980 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block Office applications from creating executable content (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 3b576869-a4ec-4529-8536-b80a7769e899 = 1 (Administrative Templates: Windows Components).

**What it does.** Group Policy form of the ASR rule: keeps executable files that Office apps or their macros write to disk from being opened or run.

**Side effects (verified).** Macros and add-ins that generate or unpack executables fail. Where Office is installed makes no difference for this rule.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build the first Windows 10 version of the rule in the ASR rules reference, as for ASR-OFFICEEXE
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

### MSB-10981 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block Office applications from injecting code into other processes (...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84 = 1 (Administrative Templates: Windows Components).

**What it does.** Group Policy form of the ASR rule: stops Office apps from injecting code into other processes.

**Side effects (verified).** It covers Word, Excel, OneNote and PowerPoint, and only when Office is installed under Program Files. Microsoft 365 Apps must be restarted for it to apply, it has no warn mode, and Microsoft lists conflicts with BeyondTrust Privilege Guard and Heimdal.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build the first Windows 10 version of the rule in the ASR rules reference, as for ASR-OFFICEINJ
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

### MSB-10982 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block JavaScript or VBScript from launching downloaded executable co...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends d3e037e1-3eb8-44c8-a917-57927947596d = 1 (Administrative Templates: Windows Components).

**What it does.** Group Policy form of the ASR rule: stops JavaScript or VBScript from starting executables they have just downloaded.

**Side effects (verified).** Old web-based installers and logon scripts that download and then run a program fail. Unlike the LSASS and Office injection rules, this rule does support warn mode.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build the first Windows 10 version of the rule in the ASR rules reference, as for ASR-JSVBSDL
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

### MSB-10983 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block execution of potentially obfuscated scripts (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 5beb7efe-fd9a-4556-801d-275e5ffc04cc = 1 (Administrative Templates: Windows Components).

**What it does.** Group Policy form of the ASR rule: blocks scripts that look obfuscated; Microsoft names PowerShell scripts as covered.

**Side effects (verified).** It needs AMSI and cloud protection. Minified or packed installer and admin scripts are occasionally blocked.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build the first Windows 10 version of the rule in the ASR rules reference, as for ASR-OBFUSCATED
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

### MSB-10984 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block Win32 API calls from Office macros (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b = 1 (Administrative Templates: Windows Components).

**What it does.** Group Policy form of the ASR rule: blocks Office VBA macros from calling Win32 APIs.

**Side effects (verified).** Legacy VBA that uses Declare statements, common in finance and engineering workbooks, stops working. It needs AMSI.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build the first Windows 10 version of the rule in the ASR rules reference, as for ASR-WIN32API
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

### MSB-10986 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Use advanced protection against ransomware (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends c1db55ab-c21a-4637-bb3f-a12568109d35 = 1 (Administrative Templates: Windows Components).

**What it does.** Group Policy form of the ASR rule: uses cloud heuristics to block files that resemble ransomware.

**Side effects (verified).** It needs cloud protection, and benign unknown files can be blocked until they build a reputation.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build the first Windows 10 version of the rule in the ASR rules reference, as for ASR-RANSOM
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

### MSB-10987 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block credential stealing from the Windows local security authority ...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 = 1 (Administrative Templates: Windows Components).

**What it does.** Group Policy form of the ASR rule: blocks other processes from opening LSASS memory to read credentials.

**Side effects (verified).** Microsoft notes many audit events, no warn mode and a known break with Quest DirSync Password Sync. Where LSA protection (CRED-LSAPPL) is on, the rule is not needed and adds nothing.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build the first Windows 10 version of the rule in the ASR rules reference, as for ASR-LSASS
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

### MSB-10989 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block untrusted and unsigned processes that run from USB (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4 = 1 (Administrative Templates: Windows Components).

**What it does.** Group Policy form of the ASR rule: blocks unsigned or untrusted programs from running from USB drives and SD cards.

**Side effects (verified).** Portable tools on a USB stick are blocked. They can be copied to the PC, and the copies are blocked from running as well.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build the first Windows 10 version of the rule in the ASR rules reference, as for ASR-USB
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

### MSB-10990 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block Office communication application from creating child processes...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 26190899-1602-49e8-8b27-eb1d0a1ce869 = 1 (Administrative Templates: Windows Components).

**What it does.** Group Policy form of the ASR rule: stops Outlook from starting other programs.

**Side effects (verified).** Outlook add-ins or rules that launch helper programs stop working. Enforced only when Office is installed under Program Files.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build the first Windows 10 version of the rule in the ASR rules reference, as for ASR-OFFICECOMM
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

### MSB-10991 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block Adobe Reader from creating child processes (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c = 1 (Administrative Templates: Windows Components).

**What it does.** Group Policy form of the ASR rule: stops Adobe Reader from starting other programs.

**Side effects (inferred).** Reader plug-ins or workflows that open another application stop working; this is rare in practice.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build the first Windows 10 version of the rule in the ASR rules reference, as for ASR-ADOBECHILD
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

### MSB-10992 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block persistence through WMI event subscription (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends e6db77e5-3df2-4cf1-b95a-636979351e5b = 1 (Administrative Templates: Windows Components).

**What it does.** Group Policy form of the ASR rule: blocks creating permanent WMI event subscriptions, a fileless way to survive reboots.

**Side effects (verified).** Configuration Manager relies heavily on WMI, so Microsoft says to test in audit mode first where it is used; monitoring agents that register WMI subscriptions can fail.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build the first Windows 10 version of the rule in the ASR rules reference, as for ASR-WMIPERSIST
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

### MSB-11032 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block abuse of exploited vulnerable signed drivers (Policy)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends 56a863a9-875e-4185-98a7-b882c64b5ce5 = 1 (Administrative Templates: Windows Components).

**What it does.** Group Policy form of the ASR rule: blocks apps from writing known-vulnerable signed drivers to disk, the bring-your-own-vulnerable-driver technique.

**Side effects (verified).** Drivers that are already installed keep loading; only saving a listed driver is blocked. Old hardware, overclocking or RGB utilities that ship such a driver can fail to install.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build the first Windows 10 version of the rule in the ASR rules reference, as for ASR-VULNDRV
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

### MSB-11044 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: ASR: Block process creations originating from PSExec and WMI commands (Po...

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends d1e49aac-8f56-4280-b9ba-993a6d77406c = 2 (Administrative Templates: Windows Components). Palisade also accepts stricter values: 1 blocks what 2, audit mode, only records.

**What it does.** Group Policy form of the ASR rule, in audit mode: blocks processes started through PsExec or WMI, the usual routes for remote execution and lateral movement.

**Side effects (verified).** Nothing is blocked: Defender only records what the rule would have stopped (event 1122). Set to 1, it would block: Breaks Configuration Manager and many deployment, RMM and remote-support tools that start processes over WMI or PsExec. Use audit mode first; Microsoft says not to mix deployment methods for it on Configuration Manager devices.

- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation; first Windows build the first Windows 10 version of the rule in the ASR rules reference, as for ASR-PSEXECWMI
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
- https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference

### MSB-10993 - Microsoft Defender Antivirus: Microsoft Defender Exploit Guard: Network Protection: Prevent users and apps from accessing dangerous websites

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableNetworkProtection = 1 (Administrative Templates: Windows Components).

**What it does.** Through Group Policy: turns on network protection in block mode: connections from any app to hosts known as malicious are blocked, not only in the browser, and a host of unknown reputation gives a warning.

**Side effects (verified).** A toast appears when a site is blocked, browsers other than Edge are covered only while QUIC and Encrypted Client Hello are off, and tools that reach unusual hosts can be cut off. It needs real-time protection, behavior monitoring and cloud protection, and policy changes can take up to two hours to apply.

- https://learn.microsoft.com/en-us/defender-endpoint/network-protection

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: supportedOn of ExploitGuard_EnableNetworkProtection in WindowsDefender.admx of Windows 10 22H2, "At least Windows Server 2016, Windows 10 Version 1709"; Policy CSP Defender EnableNetworkProtection
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender

### MSB-11062 - Microsoft Defender Antivirus: MpEngine: Configure extended cloud check

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends MpBafsExtendedTimeout = 50 (Administrative Templates: Windows Components).

**What it does.** Through Group Policy: extends how long Defender holds a suspicious file while it waits for the cloud verdict.

**Side effects (verified).** An unknown file can take up to 60 seconds in total to open instead of 10 when the cloud needs more time.

- https://learn.microsoft.com/en-us/defender-endpoint/configure-cloud-block-timeout-period-microsoft-defender-antivirus

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10999 - Microsoft Defender Antivirus: MpEngine: Select cloud protection level

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends MpCloudBlockLevel = 2 or higher (Administrative Templates: Windows Components).

**What it does.** Through Group Policy: raises the cloud protection level to High or stricter, so unknown files are blocked more aggressively.

**Side effects (verified).** Microsoft says High raises the chance of false positives; High+ can also slow the PC, and Zero tolerance blocks every unknown executable. Expect more blocks of niche, unsigned or freshly compiled software.

- https://learn.microsoft.com/en-us/defender-endpoint/specify-cloud-protection-level-microsoft-defender-antivirus

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-11035 - Microsoft Defender Antivirus: Network Inspection System: Convert warn verdict to block

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableConvertWarnToBlock = 1 (Administrative Templates: Windows Components).

**What it does.** Turns network protection warnings for malicious sites into blocks.

**Side effects (verified).** Users can no longer click through the warning; the connection is simply blocked.

- https://learn.microsoft.com/en-us/defender-endpoint/network-protection

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-11064 - Microsoft Defender Antivirus: Real-time Protection: Configure monitoring for incoming and outgoing file and program activity

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends RealtimeScanDirection = 0 (Administrative Templates: Windows Components).

**What it does.** Scans files both when they are written and when they are read, the default.

**Side effects (verified).** Nothing visible; this is the default.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-11036 - Microsoft Defender Antivirus: Real-time Protection: Configure real-time protection and Security Intelligence Updates during OOBE

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends OobeEnableRtpAndSigUpdate = 1 (Administrative Templates: Windows Components).

**What it does.** Turns on real-time protection and definition updates during Windows setup (OOBE).

**Side effects (inferred).** Setup can take a little longer while definitions download.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-11031 - Microsoft Defender Antivirus: Real-time Protection: Turn on script scanning

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableScriptScanning = 0 (Administrative Templates: Windows Components).

**What it does.** Through Group Policy: scans PowerShell, VBScript and JavaScript content through AMSI before it runs.

**Side effects (inferred).** Scripts that match known malicious patterns are blocked even when they are your own admin or test scripts.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-11037 - Microsoft Defender Antivirus: Reporting: Configure whether to report Dynamic Signature dropped events

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableDynamicSignatureDroppedEventReporting = 1 (Administrative Templates: Windows Components).

**What it does.** Reports when Defender drops dynamic signatures.

**Side effects (inferred).** Adds a few diagnostic events; users see nothing.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-11038 - Microsoft Defender Antivirus: Scan: Scan excluded files and directories during quick scans

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends QuickScanIncludeExclusions = 1 (Administrative Templates: Windows Components).

**What it does.** Makes quick scans also check excluded files and folders.

**Side effects (inferred).** Quick scans can take longer and touch files that were excluded for performance, such as databases or VM images.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10976 - Microsoft Defender Antivirus: Scan: Scan removable drives

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableRemovableDriveScanning = 0 (Administrative Templates: Windows Components).

**What it does.** Includes USB and other removable drives in full scans.

**Side effects (inferred).** Full scans take longer while large removable drives are attached.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10960 - Remote Desktop Connection Client: Do not allow passwords to be saved

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisablePasswordSaving = 1 (Administrative Templates: Windows Components).

**What it does.** Stops Remote Desktop Connection from saving passwords.

**Side effects (verified).** Users type the password for each connection, and saving an RDP file removes any password stored in it.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10961 - Remote Desktop Session Host: Device and Resource Redirection: Do not allow drive redirection

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends fDisableCdm = 1 (Administrative Templates: Windows Components).

**What it does.** Blocks drive redirection into Remote Desktop sessions on this PC.

**Side effects (verified).** People connecting to this PC cannot use their local drives in the session, and copying files through the clipboard is also blocked.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10962 - Remote Desktop Session Host: Security: Always prompt for password upon connection

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends fPromptForPassword = 1 (Administrative Templates: Windows Components).

**What it does.** Always asks for a password on Remote Desktop connections to this PC.

**Side effects (verified).** Saved credentials and single sign-on from the client are ignored, so users type the password at every connection.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10963 - Remote Desktop Session Host: Security: Require secure RPC communication

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends fEncryptRPCTraffic = 1 (Administrative Templates: Windows Components).

**What it does.** Requires secure RPC for Remote Desktop administration.

**Side effects (verified).** Nothing visible with current clients.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10970 - RSS Feeds: Prevent downloading of enclosures

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableEnclosureDownload = 1 (Administrative Templates: Windows Components).

**What it does.** Stops RSS feeds from downloading attachments (enclosures).

**Side effects (inferred).** Nothing visible for most users.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-10971 - Search: Allow indexing of encrypted files

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends AllowIndexingEncryptedStoresOrItems = 0 (Administrative Templates: Windows Components).

**What it does.** Stops Windows Search from indexing encrypted files and stores.

**Side effects (inferred).** The contents of encrypted (EFS) files no longer show up in search results.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-11040 - Windows Defender SmartScreen: Enhanced Phishing Protection

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends NotifyMalicious = 1 (Administrative Templates: Windows Components).

**What it does.** Warns when the Windows password is typed into a reported phishing site or an app connected to one.

**Side effects (verified).** Users see a warning and are encouraged to change their password.

- https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/enhanced-phishing-protection

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP WebThreatDefense, Windows 11, version 22H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-webthreatdefense

### MSB-11041 - Windows Defender SmartScreen: Notify Password Reuse

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends NotifyPasswordReuse = 1 (Administrative Templates: Windows Components).

**What it does.** Warns when the work or school password is reused on a site or app.

**Side effects (verified).** Users who reuse their password elsewhere get a warning each time.

- https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/enhanced-phishing-protection

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP WebThreatDefense, Windows 11, version 22H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-webthreatdefense

### MSB-11042 - Windows Defender SmartScreen: Notify Unsafe App

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends NotifyUnsafeApp = 1 (Administrative Templates: Windows Components).

**What it does.** Warns when the password is typed into Notepad or Microsoft 365 apps such as Word.

**Side effects (verified).** Users who keep passwords in text files or documents are warned and told to delete them.

- https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/enhanced-phishing-protection

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP WebThreatDefense, Windows 11, version 22H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-webthreatdefense

### MSB-11043 - Windows Defender SmartScreen: Service Enabled

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends ServiceEnabled = 1 (Administrative Templates: Windows Components).

**What it does.** Turns on Enhanced Phishing Protection, which watches where the Windows password is typed.

**Side effects (verified).** With no warning options set it runs in audit mode, and users cannot turn it off. It only covers password sign-in, not Windows Hello.

- https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/enhanced-phishing-protection

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP WebThreatDefense, Windows 11, version 22H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-webthreatdefense

### MSB-11000 - Windows Game Recording and Broadcasting: Enables or disables Windows Game Recording and Broadcasting

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends AllowGameDVR = 0 (Administrative Templates: Windows Components).

**What it does.** Turns off Xbox Game Bar recording and broadcasting.

**Side effects (inferred).** Users cannot record gameplay clips or broadcast with Game Bar.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-11001 - Windows Ink Workspace: Allow Windows Ink Workspace

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends AllowWindowsInkWorkspace = 1 (Administrative Templates: Windows Components). Palisade also accepts stricter values: 0 turns Ink Workspace off, which is stricter than 1 (on, not above the lock screen); the Windows default is 2 (on above the lock screen), not 1 as transcribed.

**What it does.** Allows Windows Ink Workspace, but not above the lock screen.

**Side effects (inferred).** Pen users cannot open Ink Workspace from the lock screen.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; stricter values accepted per Microsoft documentation
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsinkworkspace

### MSB-11034 - Windows Logon Options: Configure the transmission of the user's password in the content of MPR notifications sent by winlogon

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableMPR = 0 (Administrative Templates: Windows Components).

**What it does.** Stops Winlogon from passing the user's password to network providers in MPR notifications.

**Side effects (verified).** Third-party network providers that used the sign-in password (some legacy drive-mapping or credential sync tools) receive an empty password.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowslogon

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; first Windows build VERIFIED: Policy CSP WindowsLogon EnableMPRNotifications, Windows 11, version 22H2 and later
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowslogon

### MSB-11006 - Windows PowerShell: Turn on PowerShell Script Block Logging (Invocation)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends EnableScriptBlockInvocationLogging = 0 (Administrative Templates: Windows Components). Microsoft's own policy file removes the value, so a PC without it passes.

**What it does.** Leaves PowerShell script block invocation (start and stop) logging off.

**Side effects (inferred).** Keeps PowerShell log volume down; script block content is still logged.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-11009 - WinRM Client: Disallow Digest authentication

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends AllowDigest = 0 (Administrative Templates: Windows Components).

**What it does.** Stops the WinRM client from using Digest authentication.

**Side effects (verified).** Scripts that connect to endpoints accepting only Digest fail.

- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotemanagement

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-11050 - Xbox Accessory Management Service (XboxGipSvc)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends Start = 4 (System Services).

**What it does.** Disables the Xbox Accessory Management Service.

**Side effects (inferred).** The Xbox Accessories app cannot configure or update controllers and headsets; basic controller input usually keeps working.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; INFERENCE: a service that is not installed has no start type to set (editions without the Xbox apps may not have it)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server

### MSB-11051 - Xbox Accessory Management Service (XboxGipSvc) (Service Startup type)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends XboxGipSvc = Disabled (System Services).

**What it does.** Disables the Xbox Accessory Management Service.

**Side effects (inferred).** The Xbox Accessories app cannot configure or update controllers and headsets; basic controller input usually keeps working.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); INFERENCE: a service that is not installed has no start type to set (editions without the Xbox apps may not have it)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server

### MSB-11052 - Xbox Live Auth Manager (XblAuthManager)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends Start = 4 (System Services).

**What it does.** Disables Xbox Live sign-in for apps and games.

**Side effects (inferred).** Games and the Xbox app cannot sign in to the Xbox network: no achievements, multiplayer or PC Game Pass titles that need it.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; INFERENCE: a service that is not installed has no start type to set (editions without the Xbox apps may not have it)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server

### MSB-11053 - Xbox Live Auth Manager (XblAuthManager) (Service Startup type)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends XblAuthManager = Disabled (System Services).

**What it does.** Disables Xbox Live sign-in for apps and games.

**Side effects (inferred).** Games and the Xbox app cannot sign in to the Xbox network: no achievements, multiplayer or PC Game Pass titles that need it.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); INFERENCE: a service that is not installed has no start type to set (editions without the Xbox apps may not have it)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server

### MSB-11054 - Xbox Live Game Save (XblGameSave)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends Start = 4 (System Services).

**What it does.** Disables Xbox cloud saves for games.

**Side effects (inferred).** Games that sync saves through the Xbox network stop syncing them.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; INFERENCE: a service that is not installed has no start type to set (editions without the Xbox apps may not have it)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server

### MSB-11055 - Xbox Live Game Save (XblGameSave) (Service Startup type)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends XblGameSave = Disabled (System Services).

**What it does.** Disables Xbox cloud saves for games.

**Side effects (inferred).** Games that sync saves through the Xbox network stop syncing them.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); INFERENCE: a service that is not installed has no start type to set (editions without the Xbox apps may not have it)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server

### MSB-11056 - Xbox Live Networking Service (XboxNetApiSvc)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends Start = 4 (System Services).

**What it does.** Disables the Xbox Live networking service.

**Side effects (inferred).** Xbox multiplayer connectivity and party chat can fail.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package; INFERENCE: a service that is not installed has no start type to set (editions without the Xbox apps may not have it)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server

### MSB-11057 - Xbox Live Networking Service (XboxNetApiSvc) (Service Startup type)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends XboxNetApiSvc = Disabled (System Services).

**What it does.** Disables the Xbox Live networking service.

**Side effects (inferred).** Xbox multiplayer connectivity and party chat can fail.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); INFERENCE: a service that is not installed has no start type to set (editions without the Xbox apps may not have it)
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server

### MSB-U10000 - Notifications: Turn off toast notifications on the lock screen

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends NoToastApplicationNotificationOnLockScreen = 1 (Administrative Templates: Start Menu and Taskbar).

**What it does.** Turns off app notifications on the lock screen.

**Side effects (inferred).** Message, calendar and other notifications no longer appear while the PC is locked.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-U10001 - Cloud Content: Do not suggest third-party content in Windows spotlight

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends DisableThirdPartySuggestions = 1 (Administrative Templates: Windows Components).

**What it does.** Stops Windows Spotlight from suggesting third-party content.

**Side effects (inferred).** Spotlight and suggestions show only Microsoft content.

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-U10002 - Internet Explorer: Turn on the auto-complete feature for user names and passwords on forms (Main)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends FormSuggest Passwords = no (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Turn on the auto-complete feature for user names and passwords on forms (Main)" to the Microsoft Security Baseline value.

**Side effects (verified).** IE mode no longer offers to save or fill in user names and passwords on forms. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319

### MSB-U10003 - Internet Explorer: Turn on the auto-complete feature for user names and passwords on forms (Control Panel)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends FormSuggest Passwords = 1 (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Turn on the auto-complete feature for user names and passwords on forms (Control Panel)" to the Microsoft Security Baseline value.

**Side effects (verified).** IE mode no longer offers to save or fill in user names and passwords on forms. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists

### MSB-U10004 - Internet Explorer: Turn on the auto-complete feature for user names and passwords on forms (Ask)

**Risk.** Part of the Microsoft Security Baseline for Windows 11, version 25H2: Microsoft recommends FormSuggest PW Ask = no (Administrative Templates: Windows Components).

**What it does.** Sets the Internet Explorer policy "Turn on the auto-complete feature for user names and passwords on forms (Ask)" to the Microsoft Security Baseline value.

**Side effects (verified).** IE mode no longer offers to save or fill in user names and passwords on forms. This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; the stand-alone IE11 app is retired.

- https://learn.microsoft.com/en-us/deployedge/edge-ie-mode
- https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge

**Impact (Medium).** Microsoft Security Baseline setting, designed for managed enterprise devices. Review before applying on personal or special-purpose machines.

**Basis:** INFERENCE: Microsoft Security Baseline for Windows 11, version 25H2 as transcribed in the HardeningKitty finding list (secondary source); registry type as in the policy files of the baseline package
- https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231
- https://github.com/scipag/HardeningKitty/tree/master/lists
- https://www.microsoft.com/en-us/download/details.aspx?id=55319
