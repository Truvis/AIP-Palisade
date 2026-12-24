# Palisade coverage of Windows security areas

This answers "have we covered all the Windows security options?" four ways: measured coverage of the Microsoft Security Baseline, CIS and DISA STIG lists; an area-by-area matrix of what Palisade checks and what it deliberately leaves out; a view against MITRE Enterprise ATT&CK v20.1 computed from the official STIX bundle; and how Palisade shows which settings are not at their Windows default.

Tags follow the project convention: [VERIFIED: source], [INFERENCE: basis], [ASSUMPTION: basis], [SPECULATION].

## How it was assessed

1. Benchmark lists. The Microsoft Security Baseline for Windows 11 25H2, the CIS Microsoft Windows 11 Enterprise 24H2 benchmark and the DISA Windows 10 STIG v2r1, all in the HardeningKitty finding-list format (scipag/HardeningKitty, commit da09760, July 2026; for 1.14 also the CIS Windows 10 22H2, DISA Defender and Firewall and BSI SiSyPHuS lists, and the CIS 24H2 list again, from the master of December 2026). `tools/measure_coverage.py` matched each row against the settings Palisade reads; nothing from the CIS or STIG lists is copied into Palisade. [VERIFIED: https://github.com/scipag/HardeningKitty/tree/master/lists]
2. MITRE Enterprise ATT&CK v20.1 (released 2026-11-05). The numbers were computed from `enterprise-attack-20.1.json` in mitre-attack/attack-stix-data. [VERIFIED: https://github.com/mitre-attack/attack-stix-data]
3. The CISA Known Exploited Vulnerabilities catalog (version 2026.11.30), for Windows CVEs that depend on configuration and that a settings scanner can detect. [VERIFIED: https://www.cisa.gov/known-exploited-vulnerabilities-catalog]
4. Microsoft's own documentation for each control (Learn, KB and MSRC pages), cited per check in `docs/Palisade-RiskCatalog.md`.

A benchmark row counts as covered when Palisade reads the same setting: same registry path and value name, audit subcategory GUID, security policy key, user right, service, ASR rule or built-in account. The recommended value may differ (see "Where the lists disagree"). Checks that assess a setting through an evaluator rather than a declared target are only matched for user rights, so every figure below is a lower bound. [INFERENCE: matching method]

## Benchmark coverage

| List | Rows | Read by Palisade |
|---|---|---|
| Microsoft Security Baseline, Windows 11 25H2, computer | 438 | 432 (99%) |
| Microsoft Security Baseline, Windows 11 25H2, user | 5 | 5 (100%) |
| Microsoft Security Baseline, Windows 10 22H2, computer | 388 | 374 (96%) in 1.20; 372 before. The 14 not read: the 6 below, legacy LAPS `AdmPwdEnabled`, and 7 rows of Edge Legacy, which Windows 10 no longer has (`docs/RESEARCH-1.20.md`, section 5) |
| Microsoft Security Baseline, Windows 10 22H2, user | 5 | 5 (100%) |
| CIS Microsoft Windows 11 Enterprise 24H2, computer | 647 | 312 (48%) in 1.20; 299 (46%) before, 290 (45%) in 1.2 |
| CIS Microsoft Windows 11 Enterprise 24H2, user | 13 | 4 (31%) |
| DISA Windows 10 STIG v2r1, computer | 393 | 164 (42%) in 1.20, 158 in 1.13; 164 of 201 (82%) without the per-application exploit protection rows |
| DISA Windows 10 STIG v2r1, user | 4 | 2 (50%) |
| DISA Microsoft Defender Antivirus STIG v2r1 | 31 | 20 (65%); 21 counting AV-EMAILSCAN, which reads the effective preference and so does not match the policy row by key |
| DISA Windows Firewall STIG v1r7 | 18 | 18 (100%) |
| CIS Microsoft Windows 10 Enterprise 22H2 3.0.0, computer | 612 | 289 (47%) in 1.20; 277 (45%) before |
| CIS Microsoft Windows 10 Enterprise 22H2 3.0.0, user | 12 | 4 (33%) |
| BSI SiSyPHuS Windows 10, normal protection, computer | 324 | 203 (63%) in 1.22; 202 (62%) in 1.20 before its merge, 193 (60%) before 1.20 (`docs/RESEARCH-1.20.md`, section 11.1) |

[VERIFIED: measured with tools/measure_coverage.py against the lists above. The "in 1.20" figures were measured on the Windows 10 branch before it was merged with 1.14.0 to 1.19.0; the merge only added checks, so they are a lower bound. Measured again on 1.22.0: every figure the same but BSI, one row more.]

The Microsoft baseline is the reference Palisade implements, through the MIT-licensed HardeningKitty transcription; the CIS and STIG figures are measurements, not goals. CIS Benchmark PDFs are licensed CC BY-NC-SA 4.0, which does not allow commercial use, so Palisade does not ship CIS content. [VERIFIED: https://www.cisecurity.org/terms-of-use-for-non-member-cis-products] To check your own licensed lists, run the measurement yourself (commands at the end of this file).

Where CIS goes further than Palisade, by benchmark section: Administrative Templates 220 rows, System Services 72 (CIS Level 2 disables many services that the Microsoft baseline leaves alone), Security Options 27, User Rights Assignment 17, MSS (Legacy) 7, Microsoft Defender Application Guard 6 (a deprecated feature), Account Policies 3, Windows Firewall 3, Advanced Audit Policy 2. For the STIG the gap is mostly the 192 per-application exploit protection (ProcessMitigation) rows; Palisade scores only the system-wide mitigation defaults. [VERIFIED: measured]

### The 6 baseline settings Palisade does not implement

| Baseline ID | Setting | Why |
|---|---|---|
| 10679 | Device Installation Restrictions: prevent installation of SBP-2 drives by device class | A device-class list (RegistryList); Palisade has no list-valued target kind. |
| 10693, 10694 | Remote Assistance: maximum ticket time (value, units) | The baseline turns Remote Assistance off, so these sub-values carry no recommended value. RA-ASSIST covers the setting itself. |
| 10695 | Remote Assistance: method for sending email invitations | Same. |
| 10696 | Remote Assistance: permit remote control of this computer | Same. |
| 11060 | XblGameSave Standby Task disabled | Scheduled tasks are inventoried and can be disabled from the Running tab, but are not a catalog target kind. |

[VERIFIED: gen/catalog.json baseline.notImplemented]

### How the baseline pack works

The 25H2 baseline lists 443 settings. 99 of them are already covered by curated checks, which keep their own Microsoft-documented logic; 338 became generated checks in the "Microsoft Security Baseline" category, 23 of which are user rights that Palisade assesses but never changes; 6 are not implemented. The "Microsoft baseline" profile applies the 382 checks that have something to set (67 curated, 315 generated). The Overview card counts each distinct setting once, 435 in all, because the baseline lists the two SmartScreen policy values twice. [VERIFIED: tools/catalog_src.py and gen/catalog.json]

Two rules make the generated checks safe to apply:

1. A generated setting passes only when the value is set to the baseline value, as Microsoft's Policy Analyzer compares a machine with a baseline. The transcription's "default value" column is shown for reference but no longer decides a pass, because it proved unreliable: it gives 1 as the Windows default for Allow Windows Ink Workspace, where Microsoft documents 2 (Ink available above the lock screen), so an unconfigured machine passed. [VERIFIED: https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsinkworkspace] [INFERENCE: Policy Analyzer semantics]
2. Where a stricter value exists, it is accepted, and a value someone configured is never overwritten silently. Microsoft's 24H2 and 25H2 baselines set the minimum SMB dialect to 3.0.0 and Lanman Workstation "Require Encryption" to Disabled [VERIFIED: https://techcommunity.microsoft.com/t5/microsoft-security-baselines/windows-11-version-24h2-security-baseline/ba-p/4252801]; CIS sets 3.1.1 and Enabled, and Palisade 1.0 would have lowered both. Those settings, and Ink Workspace (0, off, is stricter than 1), now accept the stricter value. In addition, when the Microsoft baseline profile would replace a value that exists and is not the Windows default, the change starts unticked as "ALREADY CONFIGURED".

### Where the lists disagree

Where Palisade and another list read the same registry value and both values are comparable, they agree on 212 of 214 CIS rows and 96 of 98 STIG rows (measured again in 1.20). In all four disagreements Palisade follows Microsoft, whose value is the same or stricter:

| Setting | Palisade (Microsoft 25H2) | Other list |
|---|---|---|
| Configure NetBIOS settings | 0, disabled on all networks; new in the 25H2 baseline [VERIFIED: https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-25h2-security-baseline/4456231] | CIS 24H2: 2, disabled on public networks only |
| Join Microsoft MAPS | 2, advanced cloud protection | CIS 24H2: 0, off (a privacy choice that also turns off cloud-delivered protection) |
| Include command line in process creation events | 1 | STIG v2r1 transcription: 0. DISA requires the setting enabled, so the transcription row looks inverted. [INFERENCE: DISA rule WN10-CC-000066] |
| Require UEFI Memory Attributes Table | 1 | STIG v2r1 transcription: 0 |

[VERIFIED: measured; values from the finding lists]

### Microsoft baseline 26H2 (September 2026)

The 26H2 baseline changes four things relative to 25H2 (version 3.0 of the post, October 2026). Palisade still generates its checks from the 25H2 transcription and takes the changed values on top of it. [VERIFIED: https://techcommunity.microsoft.com/blog/microsoft-security-baselines/windows-11-version-26h2-security-baseline/4560382]

- Printer: Configure Windows Ready Print driver ranking, Enabled. NET-WPRANK since 1.24.0: the Policy CSP lists the policy (1, Enabled, is its default) but no registry value, which `Printing.admx` of Windows 11 26H2 gives. [VERIFIED: Printing.admx, ConfigureWindowsReadyPrintDriverRanking, `UseWindowsReadyPrintDriverRankingGroupPolicy`]
- "Turn off encryption support" allows only TLS 1.2 and TLS 1.3. MSB-10815 recommends 10240 (0x2800) on Windows 11 since 1.35.0, as TLS 1.3 is there since build 22000 and the 25H2 value 2560 switches TLS 1.1 on; a PC with 2560 still passes. [VERIFIED: inetres.admx, item Protocols_TLS12_TLS13 = 10240; "Protocols in TLS/SSL (Schannel SSP)", Microsoft Learn]
- Administrator protection: "Configure type of Admin Approval Mode" (curated check PRIV-ADMINPROT).
- "Behavior of the elevation prompt for administrators running with Administrator protection": prompt for credentials on the secure desktop (1, the Policy CSP default). MSB-10232 recommends 1 since 1.19.0. Since 1.35.0 only 1 passes: the policy files of the 24H2 and 25H2 baselines both have 1, and only the transcription has 2, which asks for a click and no credentials. [VERIFIED: Policy CSP LocalPoliciesSecurityOptions; the value name ConsentPromptBehaviorEnhancedAdmin is in `wsecedit.dll` and `appinfo.dll` of Windows 11 26H2 (1.24.0), beside TypeOfAdminApprovalMode]

## Seeing what is not default

Microsoft documents defaults per setting (Policy CSP, the Security Options reference, service documentation) but publishes no single list of a stock machine's state, and that state varies by build, edition and installed features. [INFERENCE: no such list found in Microsoft Learn or the Security Compliance Toolkit] Palisade therefore uses three methods, from approximate to exact:

1. Documented defaults. Each curated check records the Windows default from Microsoft documentation; the Security settings tab shows whether the current value differs ("Changed from Windows default" filter).
2. Policy values. On a stock install `HKLM\SOFTWARE\Policies` (including WOW6432Node) and `HKCU\SOFTWARE\Policies` are nearly empty, so every value configured there is listed in the inventory as not default, and the ones that weaken security are flagged. [INFERENCE: these keys are written by Group Policy, MDM, administrators or tools] The `...\CurrentVersion\Policies` keys are not listed this way, because Windows itself writes defaults there (UAC, for example).
3. Reference snapshot (exact). Install the same build and edition in a clean VM, run `Palisade.ps1 -Snapshot <file>` elevated (or "Save this PC as a reference" on the Compare tab), then compare any machine with it. The snapshot holds every catalog setting, every value under the Policies keys (including `...\CurrentVersion\Policies`, whose defaults cancel out against the reference), service start types, audit policy, security policy including user rights, Defender preferences, firewall profiles and rules, optional features (when elevated) and scheduled tasks. Service running state and other volatile values are left out, per-user values are those of the account running Palisade, and a warning appears when build, edition or elevation differ between the two machines.

## Side effects per area (added in 1.2)

Every check has a "what it does" and a "side effects you may notice" note (`tools/effects_src.py`). Verified notes were checked against the Microsoft page they cite; inferred notes follow from how the setting works. The split per category:

| Category | Verified | Inferred |
|---|---|---|
| Microsoft Security Baseline | 209 | 129 |
| Network Protocols & Exposure | 5 | 31 |
| Microsoft Defender Antivirus | 8 | 12 |
| Persistence & Tampering Indicators | 0 | 19 |
| Attack Surface Reduction Rules | 16 | 2 |
| Logging & Visibility | 4 | 14 |
| Privilege & UAC | 2 | 13 |
| Platform & Boot Integrity | 3 | 11 |
| Credential Protection | 2 | 10 |
| Execution & Content Trust | 0 | 12 |
| Remote Access | 2 | 9 |
| Local Accounts & Password Policy | 0 | 9 |
| Security Service Integrity | 0 | 6 |
| Updates & Lifecycle | 0 | 5 |
| Windows Firewall | 1 | 3 |
| Data Protection | 0 | 2 |

The Microsoft baseline category is mostly verified because its 136 Internet Explorer settings share one verified fact (Edge IE mode honors the IE zone and Protected Mode policies) plus a per-setting effect, and its SMB, firewall, Remote Desktop, Enhanced Phishing Protection, LAPS and VBS settings are documented in detail. Read-only categories (Running & persistence, most of Updates) are inferred because they describe what fixing a finding involves rather than a Microsoft setting.

## Area matrix

| Area | What Palisade checks (catalog IDs) | Inventory | Not covered, and why |
|---|---|---|---|
| Patching and lifecycle | UPD-SUPPORT, UPD-RECENT, UPD-POLICY, UPD-PENDING, UPD-WSUS, SVC-WU | Software list (third-party versions shown, not scored) | Third-party application patch levels: no reliable local source of "latest version" without an online feed. |
| Antimalware | AV-* (26 checks: whether Defender is the active antivirus or another has replaced it, RTP, behaviour, cloud, PUA, network protection and the protocols it inspects, brute-force and remote encryption protection, CFA, tamper, signatures, exclusions (since 1.21.0 also those of ASR, controlled folder access, brute-force and remote encryption protection), default threat actions, AMSI), SVC-DEFENDER, SVC-SENSE | Processes, services, drivers | Third-party AV internals beyond Security Center state (vendor-specific). |
| Attack surface reduction | ASR-* (18 rules; on Home too since 1.19.0, as Microsoft Defender Antivirus runs them there) | | "Block Webshell creation for Servers" is server-only and out of scope for a workstation tool. [INFERENCE: Microsoft ASR reference lists it for servers] |
| Exploit mitigation | PLAT-MITIGATIONS (DEP, ASLR, SEHOP, CFG, heap validation), PLAT-SEHOP, PLAT-SPECEXEC, EXEC-SAFEDLL | | Per-process exploit protection overrides (only system-wide defaults are scored; the STIG lists 192 of them). |
| Application control and code trust | PLAT-APPCONTROL, PLAT-SAC, EXEC-SMARTSCREEN, EXEC-SMARTSCREENBLOCK, EXEC-EDGESS, EXEC-EDGESSFILES, EXEC-EDGEPUA, EXEC-MOTW, EXEC-CERTPAD, EXEC-EXPLORERPROT, EXEC-IE11, EXEC-WSLKERNEL (no WSL kernel, kernel options or debug shell of the user), EXEC-SANDBOXVGPU (Windows Sandbox without the host GPU), EXEC-EDGEEXT and EXEC-CHROMEEXT (no extension that other software installs, no unpacked one; 1.27.0), EXEC-WSLLEGACY and EXEC-WSLCONFIG (only WSL 2 from the Store, and the .wslconfig settings a user could weaken; 1.27.0), LOCK-WSL (opt-in: WSL off) | Signature origin on every executable; the WSL install location and WSL plugins, a kernel of its own in .wslconfig | Writing App Control or AppLocker policy (reported, never authored by Palisade). |
| Script and macro execution | EXEC-PSV2, EXEC-WSH, EXEC-SCRIPTASSOC, EXEC-AUTORUN, EXEC-OFFICEMACRO (Word, Excel, PowerPoint, Access and Visio since 1.27.0), EXEC-OFFICEVBA, LOCK-OFFICEADDINS, AV-AMSIPROV, AV-AMSIWSH | LOLBin argument rules on tasks, services, Run keys | PowerShell Constrained Language Mode (depends on App Control policy, covered only indirectly). |
| Host firewall | FW-ENABLED, FW-INBOUND, FW-LOGDROP, FW-RULES, SVC-FIREWALL, plus baseline firewall policy values | Firewall rules, listeners | Outbound filtering policy (environment-specific). |
| Network protocols and name resolution | NET-* (58: SMB 1/signing/guest, LLMNR, NBT-NS, NetBT, mDNS, WPAD, NTLM, NTLMv1 single sign-on, the NTLM audit log, unregistered network transports, LDAP signing, Kerberos AES, Kerberos armoring, TLS/SSL, TLS key lengths, source routing, ICMP redirects, null sessions and pipes open to anonymous users, the Classic model for network logons, SMB server name validation, port forwarding rules, Routing and Remote Access, admin shares, UNC hardening, WebDAV, MSMQ, IIS, SSDP and UPnP Device Host, Teredo), plus baseline SMB dialect and NetBIOS policy | Shares, listeners | DNS over HTTPS policy; the IPv6 transition tunnels other than Teredo (6to4, ISATAP, IP-HTTPS: low value on current builds). |
| Printing | NET-SPOOLREMOTE, NET-POINTPRINT, NET-SPOOLRPC, NET-IPPS (IPP printers only with IPPS, 24H2), NET-IPPCERT (their certificate checked, 24H2), NET-WPRANK (Windows Ready Print driver ranking), MSB-10660 (Redirection Guard) | Print monitors and processors (PERS-PRINT) | |
| Remote access | RA-* (14: RDP, NLA, TLS, port, disconnect on lock, the warning for .rdp files and unsigned ones, Remote Assistance, WinRM, WinRM auth, SSH server, Remote Registry, Quick Assist, RMM tools, shadowing that asks the user first) | RMM and tunnelling tools (42 signatures) | Third-party remote access configuration inside the tools themselves. |
| Credential protection | CRED-LSAPPL, CRED-WDIGEST, CRED-LMHASH, CRED-BLANKPW, CRED-CACHED, CRED-CREDSSP, CRED-AUTOLOGON, CRED-LAPS, CRED-URA, CRED-DENYNET, CRED-ARSO, CRED-HIVEACL, CRED-RESTRICTDELEG (credentials kept from remote servers), CRED-RESTRICTEDADMIN, CRED-LSADUMP, CRED-PKU2U, PLAT-CG | Unattend files, LSA packages | Credential Manager and DPAPI vault contents (reading them would expose secrets). |
| Accounts and password policy | ACCT-* (12, among them Ctrl+Alt+Del before sign-in and local accounts hidden from the sign-in screen), baseline password history and lockout options | Local Administrators membership | Maximum and minimum password age (CIS, STIG); Windows Hello for Business and passwordless policy (identity-provider side). |
| Privilege and UAC | PRIV-* (18, the prompt before an MSI repair, including the Secondary Logon service, Administrator protection, the UIAccess secure-desktop switch, AlwaysInstallElevated, unquoted paths, service and task ACLs, PATH ACLs, developer mode, PRIV-SUDO), 23 baseline user rights (read-only) | Writable binaries of privileged services and tasks | Token privilege abuse at runtime (behavioural, not configuration). |
| Logging and audit | LOG-* (28: PowerShell transcription, cleared logs (1102, 104), PowerShell logging, command line in 4688, audit subcategories including blocked connections, log sizes (WMI-Activity too, since 1.27.0), Sysmon, LOG-MININT, LOG-AUTOLOGGER with the Defender sessions), SVC-EVENTLOG | | Event forwarding (WEF) and SIEM delivery, which are off-host. |
| Boot and platform integrity | PLAT-SECUREBOOT, PLAT-SBCERT, PLAT-TPM, PLAT-VBS, PLAT-HVCI, PLAT-VDB, PLAT-BCD, PLAT-DMA, PLAT-SECSVC (configured VBS services that do not run), PLAT-SBOPTOUT (no opt-out of the Secure Boot certificate update; 1.27.0), PLAT-AMT (Intel AMT's local management service off, nothing listening on the AMT ports; 1.30.0), PLAT-CLFS (common log files checked before they are read; 1.34.0), PLAT-WINRETRUST (the recovery environment asks for the BitLocker key; 1.34.0) | Drivers (signature, path); drivers blocked by name (HVCIDisallowedImages) | Firmware versions and UEFI DBX contents (vendor tooling needed). Whether Intel AMT is provisioned (Intel's tools or the MEBx needed). |
| Data protection | DATA-BITLOCKER, DATA-DEVENC (automatic device encryption not switched off), DATA-BLPINEXCEPT (no opt-out of the startup PIN), DATA-RECALL, DATA-RECALLEXPORT, baseline BitLocker and removable-storage policy values | | Device installation control by class (list-valued policy). |
| Security service and tamper integrity | SVC-* (7), AV-TAMPER, LOG-MININT, LOG-AUTOLOGGER, PERS-POLICY | Policy values that switch off Defender, updates, logging | |
| Persistence | PERS-* (39 indicators: services started in Safe Mode, drift of settings Palisade applied, IFEO, accessibility, Winlogon, AppInit/AppCert, LSA, WMI, Run keys, tasks, services, drivers, netsh, print, time providers, BootExecute, root CAs, COM, policies, unattend, listeners; since 1.15.0 BITS jobs, PowerShell profiles, shortcuts, browser extensions, port forwarding, hidden accounts, remote sign-in, alternate data streams, Office, early boot, defense tampering, phantom DLLs, named pipes, masquerading processes, the registry, vulnerable drivers (LOLDrivers) and rootkit cross-checks; since 1.21.0 the debuggers and open commands of packaged apps, assistive technologies, provisioning commands, WebView2 overrides, Windows Terminal at sign-in, the scripts of Reset this PC, the Sysmon altitude and persistent network filters against security products) | The collectors, Hiding places among them | Firefox add-ins, Office add-ins registered in the registry (COM add-ins are read as COM), and a rootkit that hides from every view alike: Palisade compares the views Windows offers, it does not read memory or the disk below the file system. |
| Recovery (ransomware pre-staging) | PLAT-BCD (recoveryenabled, bootstatuspolicy), CRED-HIVEACL (shadow copy count) | | Backup catalog and WinRE state: `wbadmin` and `reagentc` output is localized, so no reliable parse yet. [INFERENCE] |

## ATT&CK Enterprise v20.1 view

Counts include sub-techniques. "Windows" means the technique lists Windows as a platform, and a technique in several tactics is counted in each. A technique counts as referenced only when a check names that exact ID. [VERIFIED: computed from enterprise-attack-20.1.json and gen/catalog.json]

| Tactic | Windows techniques | Referenced by a Palisade check |
|---|---|---|
| Initial Access | 21 | 11 |
| Execution | 45 | 15 |
| Persistence | 80 | 29 |
| Privilege Escalation | 64 | 26 |
| Stealth | 132 | 19 |
| Defense Impairment | 31 | 13 |
| Credential Access | 53 | 20 |
| Discovery | 42 | 6 |
| Lateral Movement | 18 | 11 |
| Collection | 32 | 6 |
| Command and Control | 45 | 7 |
| Exfiltration | 18 | 2 |
| Impact | 30 | 4 |
| Distinct techniques | 479 | 122 |

An earlier version of this table reported 142 referenced techniques; it also counted a parent technique whenever one of its sub-techniques was referenced. The figures above count exact IDs only.

The low numbers for Discovery, Collection, Command and Control and Exfiltration are expected: those techniques use normal system functionality and are answered by detection, not by a configuration setting. Configuration matters most in Initial Access, Lateral Movement, Defense Impairment, Credential Access and Persistence, where Palisade's share is highest. [INFERENCE: ATT&CK lists few or no preventive mitigations for most Discovery techniques] The generated baseline checks carry no ATT&CK mapping, because the transcription has none and inventing one per setting would be guesswork.

### ATT&CK restructure handled in 1.1

ATT&CK v19 (2026) split Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112) and revoked the Impair Defenses sub-techniques. Palisade 1.0 used 26 revoked mappings; 1.1 maps them to their replacements, and the catalog build now fails on any revoked or unknown ID. [VERIFIED: revoked-by relationships in enterprise-attack-20.1.json]

| 1.0 ID (revoked) | 1.1 ID | Name in v20.1 |
|---|---|---|
| T1562.001 | T1685 | Disable or Modify Tools |
| T1562.002 | T1685.001 | Disable or Modify Windows Event Log |
| T1562.004 | T1686.003 | Windows Host Firewall (the revoked-by target is the parent T1686; the Windows sub-technique is more precise) |
| T1562.009 | T1688 | Safe Mode Boot |
| T1562.010 | T1689 | Downgrade Attack |
| T1070.001 | T1685.005 | Clear Windows Event Logs |

## Added in 1.3

A gap review in December 2026 compared the catalog with the CIS Windows 11 Enterprise 24H2 list (row by row) and with Microsoft guidance published since 1.2. These 14 checks came out of it; each has its side effects written down like every other check. Read-only checks report and explain; they never change anything.

| ID | Area | What it checks | Profiles | Source |
|---|---|---|---|---|
| EXEC-WINGET | Code trust | App Installer: ms-appinstaller link installs, winget installer-hash override and local archive malware-scan override all blocked by policy. | Essential | [VERIFIED: Policy CSP DesktopAppInstaller; MSRC App Installer abuse advisory] |
| LOG-PS7SBL | Logging | Script block logging for PowerShell 7, which has its own policy key (applies only where PowerShell 7 is installed). | Essential | [VERIFIED: about_Logging_Windows] |
| LOG-TASKSCHED | Logging | The Task Scheduler operational log is enabled. New in the engine: an EventLog target can now switch a log on or off, not only size it. | Essential | [VERIFIED: wevtutil set-log /e; INFERENCE: off by default on client editions] |
| NET-DOTNETTLS | Protocols | .NET Framework 2.0 and 4.x, 64-bit and 32-bit, use the OS TLS defaults and strong cryptography (eight values). | Essential | [VERIFIED: TLS best practices with the .NET Framework] |
| NET-SMBNTLMBLOCK | Protocols | SMB client refuses NTLM (Windows 11 24H2 and later). | High security | [VERIFIED: Block NTLM connections on SMB] |
| NET-WPP | Printing | Windows protected print mode policy (read-only: turning it on removes printers with third-party drivers). | none | [VERIFIED: Windows protected print mode; INFERENCE: policy value name from CIS, not documented by Microsoft] |
| NET-RPCEPAUTH | Protocols | RPC clients authenticate to the endpoint mapper. | Strict | [VERIFIED: Policy CSP RemoteProcedureCall] |
| CRED-NETCREDS | Credentials | Credential Manager does not store network passwords (DisableDomainCreds). | High security | [VERIFIED: Learn security policy reference] |
| ACCT-SECQUESTIONS | Accounts | Local accounts cannot use security questions. | Strict | [VERIFIED: Policy CSP ADMX_CredUI] |
| ACCT-NETSELECTUI | Accounts | No network selection on the sign-in screen. | Strict, Travel laptop | [VERIFIED: Policy CSP WindowsLogon] |
| DATA-CLIPSYNC | Data | Clipboard sync across devices off. | Strict | [VERIFIED: Policy CSP Privacy] |
| FW-PUBLICSHIELD | Firewall | The Public profile ignores inbound allow rules (shields up). | Travel laptop, High security | [VERIFIED: Set-NetFirewallProfile AllowInboundRules] |
| PLAT-BLPIN | Data | The OS drive has a TPM+PIN BitLocker protector (read-only). | none | [VERIFIED: BitLocker countermeasures; GetKeyProtectors types 4 and 6] |
| EXEC-VBSCRIPT | Code trust | The VBScript feature on demand is removed (24H2 and later). New in the engine: Feature targets accept features on demand, matched by identity prefix. | High security | [VERIFIED: VBScript deprecation timelines; Remove-WindowsCapability] |

Profiles also became files in 1.3 (see README "Profiles"): nine ship with the script, and any `palisade.profile/1` file in the profile folders, or anywhere with `-Profile`, can be previewed and applied in the window or on the command line.

## Added in 1.1

| ID | Area | What it checks | Source |
|---|---|---|---|
| MSB-* (338) | All areas | Microsoft Security Baseline 25H2 settings not covered by curated checks, plus the Microsoft baseline profile and compliance card. | [INFERENCE: HardeningKitty transcription of Microsoft's baseline, a secondary source] |
| Compare with reference | Defaults | Reference snapshot and drift report (`-Snapshot`, `-CompareTo`, Compare tab). | Palisade design |
| PLAT-SBCERT | Boot integrity | Secure Boot moved to the 2023 Microsoft CAs (UEFICA2023Status, WindowsUEFICA2023Capable, UEFICA2023Error). The 2011 KEK and UEFI CAs expired in June 2026 and the Windows Production PCA in October 2026; devices left on them keep booting but stop receiving boot-level fixes. | [VERIFIED: KB5062710, KB5079373, KB5068202] |
| PLAT-DMA | Boot integrity | Kernel DMA Protection enumeration policy (0 blocks incompatible external DMA devices). | [VERIFIED: Policy CSP DmaGuard] |
| PLAT-SPECEXEC | Exploit mitigation | FeatureSettingsOverride does not disable the Spectre v2 / Meltdown mitigations. | [VERIFIED: KB4073119] |
| EXEC-CERTPAD | Code trust | WinVerifyTrust strict padding check (CVE-2013-3900), native and WOW6432Node, REG_DWORD 1. Listed by CISA as known exploited. | [VERIFIED: MSRC CVE-2013-3900 FAQ revision 2.3; CISA KEV 2022-01-10] |
| EXEC-SAFEDLL | Exploit mitigation | SafeDllSearchMode not set to 0. | [VERIFIED: Learn, DLL search order] |
| CRED-ARSO | Credential protection | Automatic Restart Sign-On disabled (no LSA-secret copy of the last user's credentials). | [VERIFIED: Learn ARSO; DISA STIG WN25-CC-000450] |
| CRED-HIVEACL | Credential protection | SAM, SYSTEM and SECURITY hive files not readable by Users (HiveNightmare), plus shadow copy count. | [VERIFIED: MSRC CVE-2021-36934; KB5005357; CISA KEV 2022-02-10] |
| LOG-MININT | Logging integrity | The MiniNt key that silences the Event Log after a reboot is absent. | [VERIFIED: ATT&CK T1685.001; CAR-2022-03-001] |
| LOG-AUTOLOGGER | Logging integrity | EventLog-Application/System/Security autologger Start = 1. | [VERIFIED: ATT&CK T1685.001; INFERENCE: default value 1] |
| NET-SPOOLRPC | Printing | RpcAuthnLevelPrivacyEnabled not set to 0 (CVE-2021-1678 relay fix). | [VERIFIED: KB4599464] |
| PRIV-SUDO | Privilege | Sudo for Windows disabled or limited to "force new window" by policy (inline mode is a documented elevation risk). | [VERIFIED: Learn Sudo for Windows; Policy CSP Sudo; INFERENCE: value name from a Sudo.admx mirror] |
| UPD-WSUS | Patching | A configured WSUS server is reached over HTTPS, not HTTP. | [VERIFIED: Learn, Configure WSUS section 2.3] |
| PLAT-BCD (extended) | Recovery | Adds recoveryenabled No and bootstatuspolicy IgnoreAllFailures (ransomware pre-encryption steps). | [VERIFIED: ATT&CK T1490] |
| AV-AMSIPROV (extended) | Antimalware | Each AMSI provider DLL must exist and be validly signed. | [INFERENCE: provider hijack and removal are tampering indicators] |

## Deliberately not covered (and why)

These are real Windows risk areas that Palisade does not score, so nobody reads the posture score as covering them:

- TLS cipher suite order and 3DES. Windows 11 still enables TLS_RSA_WITH_3DES_EDE_CBC_SHA by default, but Microsoft says cipher suites should be managed through the cipher suite order and that editing the undocumented Schannel cipher keys is not recommended, so Palisade does not write them. [VERIFIED: Learn, TLS registry settings] Use the "SSL Cipher Suite Order" policy or Disable-TlsCipherSuite.
- Microsoft Store automatic app updates: left out until 1.35.0, because no page gave the numbers of AutoDownload. `WindowsStore.admx`, which is part of Windows, does (2 off, 4 on), so `UPD-STOREAPPS` ships. The setting made in the Store itself is still not read: no page names its place.
- WMIC. Already removed from supported Windows 11 releases, so there is nothing left to remove. [VERIFIED: KB5067470]
- CIS Level 2 and privacy rows (telemetry, advertising ID, consumer features, many service disables). They are mostly privacy or attack-surface preferences with real usability costs; the CIS gap list is reproducible with `measure_coverage.py --missing`.

- Browser and Office extensions or add-ins (T1176.001). Per-browser profile stores need their own parsers; planned as an inventory collector.
- Device installation control by device class or ID (list-valued policies), and BitLocker To Go beyond the baseline's policy values.
- Per-application exploit protection settings.
- Identity-provider controls (Conditional Access, MFA, Windows Hello for Business). They live in Entra ID or AD, not on the endpoint.
- Third-party application patch levels. No trustworthy offline source.
- Backup catalog and WinRE health. Tool output is localized; a parser that guesses would produce false alarms.
- Credential Manager, DPAPI and Wi-Fi profile secrets. Inspecting them means reading secrets, which a hardening tool should not do.

## Reproducing the measurements

Download the HardeningKitty lists (or point the script at your own lists in the same CSV format) into a folder of their own, then run the measurement from the Palisade folder. `--missing` lists every row Palisade does not read.

macOS (zsh/bash):
```bash
git clone --depth 1 https://github.com/scipag/HardeningKitty.git ~/bench/hk
python3 -I tools/measure_coverage.py ~/bench/hk/lists/finding_list_msft_security_baseline_windows_11_25h2_machine.csv ~/bench/hk/lists/finding_list_cis_microsoft_windows_11_enterprise_24h2_machine.csv
```

Windows (PowerShell 7):
```powershell
git clone --depth 1 https://github.com/scipag/HardeningKitty.git "$HOME\bench\hk"
python -I tools\measure_coverage.py "$HOME\bench\hk\lists\finding_list_msft_security_baseline_windows_11_25h2_machine.csv" "$HOME\bench\hk\lists\finding_list_cis_microsoft_windows_11_enterprise_24h2_machine.csv"
```

Linux (bash): identical to macOS.

Linux (fish):
```fish
git clone --depth 1 https://github.com/scipag/HardeningKitty.git ~/bench/hk
python3 -I tools/measure_coverage.py ~/bench/hk/lists/finding_list_msft_security_baseline_windows_11_25h2_machine.csv ~/bench/hk/lists/finding_list_cis_microsoft_windows_11_enterprise_24h2_machine.csv
```
