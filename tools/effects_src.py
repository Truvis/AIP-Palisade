#!/usr/bin/env python3
"""
What each Palisade check does, and the side effects people may notice when it is applied.

Every check in the catalog gets four fields from this module (catalog_src.py calls apply()):

  does       one or two plain sentences: what the setting or check does
  effects    what users and admins may notice after applying it (or, for read-only checks,
             what fixing the finding involves)
  effBasis   VERIFIED  the side effects were checked against the Microsoft page(s) in effRefs
             INFERENCE the side effects follow from what the setting does; effRefs may still
                       name the page that documents the setting itself
  effRefs    https URLs behind the side-effect text
  quietNote  true when the check's impactNote is generic or repeats the side effects word for word, so
             the GUI leaves it out of "Before you apply" and the row tooltip (absent otherwise)

The text is written in our own words from the cited pages; nothing is copied from them.
validate() rejects a check without a note, a generic or malformed note, and a VERIFIED note
without a source, so a new check cannot ship without its side effects written down.
"""
import re

# ---------------------------------------------------------------- sources (checked 2026-12)
U_ASR = 'https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference'
U_ASROV = 'https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction'
U_SMBSIGN = 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing'
U_SMBHARD = 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening'
U_NETPROT = 'https://learn.microsoft.com/en-us/defender-endpoint/network-protection'
U_CFA = 'https://learn.microsoft.com/en-us/defender-endpoint/controlled-folders'
U_HVCI = 'https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity'
U_VBSCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-virtualizationbasedtechnology'
U_LSAPPL = 'https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection'
U_DMA = 'https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt'
U_PNP = 'https://support.microsoft.com/en-us/topic/kb5005652-manage-new-point-and-print-default-driver-installation-behavior-cve-2021-34481-873642bf-2634-49c5-a23b-6d8e9a302872'
U_PRINTRPC = 'https://learn.microsoft.com/en-us/troubleshoot/windows-client/printing/windows-11-rpc-connection-updates-for-print'
U_EPP = 'https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/enhanced-phishing-protection'
U_RDS = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices'
U_ARSO = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/winlogon-automatic-restart-sign-on--arso-'
U_POWER = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-power'
U_CMDLINE = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing'
U_PSLOG = 'https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows'
U_BAFS = 'https://learn.microsoft.com/en-us/defender-endpoint/configure-block-at-first-sight-microsoft-defender-antivirus'
U_CLOUDTO = 'https://learn.microsoft.com/en-us/defender-endpoint/configure-cloud-block-timeout-period-microsoft-defender-antivirus'
U_PUA = 'https://learn.microsoft.com/en-us/defender-endpoint/detect-block-potentially-unwanted-apps-microsoft-defender-antivirus'
U_CLOUDLVL = 'https://learn.microsoft.com/en-us/defender-endpoint/specify-cloud-protection-level-microsoft-defender-antivirus'
U_DEFCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender'
U_WINLOGON = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowslogon'
U_BLCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/bitlocker-csp'
U_BITLOCKER = 'https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/'
U_PRINTERSCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-printers'
U_UACSET = 'https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration'
U_TLSREG = 'https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings'
U_BLCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-bitlocker'
U_WINAICSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai'
U_EDGEPOL = 'https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/'
U_AUDWFP = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-filtering-platform-connection'
U_DEFCFGCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/defender-csp'
U_MPPREF119 = 'https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference'
U_RDSCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotedesktopservices'
U_KB5066470 = 'https://support.microsoft.com/help/5066470'
U_KB5135557 = 'https://support.microsoft.com/en-us/help/5135557'
U_KB5130741 = 'https://support.microsoft.com/servicing/os/windows/docs/2026/10/hardening-changes-for-refs-volumes-on-removable-media'
U_CADCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-ctrlaltdel'
U_REGEDITCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-shellcommandpromptregedittools'
U_CREDSSPCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-credssp'
U_KERBCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-kerberos'
U_WSLPOL = 'https://learn.microsoft.com/en-us/windows/wsl/intune'
U_CHROMEPOL = 'https://chromium.googlesource.com/chromium/src/+/main/components/policy/resources/templates/policy_definitions/Extensions/'
U_SVCGUIDE = 'https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server'
U_SBKEYS = 'https://support.microsoft.com/help/5068202'
U_SANDBOXCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowssandbox'
U_HVCI120 = 'https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity'
U_IEMODE = 'https://learn.microsoft.com/en-us/deployedge/edge-ie-mode'
U_IELIFE = 'https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge'
U_FWCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp'
U_FWRULES = 'https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules'
U_LAPS = 'https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-management-policy-settings'
U_KSTACK = 'https://learn.microsoft.com/en-us/windows-server/security/kernel-mode-hardware-stack-protection'
U_WINRM = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remotemanagement'
U_AUDDFS = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-detailed-file-share'
U_CG = 'https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/considerations-known-issues'
U_CGHOW = 'https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/how-it-works'
U_CGCFG = 'https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/configure'
U_LOCALACCT = 'https://support.microsoft.com/en-us/kb/4488256'
U_UAC = 'https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration'
U_NTLMSRV = ('https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/'
             'security-policy-settings/network-security-minimum-session-security-for-ntlm-ssp-based-including-secure-rpc-servers')

U_AMTGUIDE = 'https://cdrdv2-public.intel.com/841935/intc-sa-00075_mitigation_guide-r1.2.pdf'

VERIFIED, INFERENCE = 'VERIFIED', 'INFERENCE'
NOTES = {}


def V(cid, does, effects, *refs):
    """A note whose side effects were checked against the cited Microsoft pages."""
    _put(cid, does, effects, VERIFIED, refs)


def I(cid, does, effects, *refs):
    """A note whose side effects are inferred from what the setting does."""
    _put(cid, does, effects, INFERENCE, refs)


def _put(cid, does, effects, basis, refs):
    if cid in NOTES:
        raise SystemExit('effects_src: duplicate note for ' + cid)
    NOTES[cid] = {'does': does, 'effects': effects, 'effBasis': basis, 'effRefs': list(refs)}


# ================================================================ curated checks
# ---- updates and lifecycle
I('UPD-SUPPORT', 'Checks that this Windows release is still inside Microsoft\'s servicing window, so it keeps getting security updates.',
  'Read-only. Fixing it means a feature update to a newer release: a long restart, possible driver or app compatibility changes, and some settings that the upgrade resets.')
I('UPD-RECENT', 'Checks that a cumulative (quality) update was installed recently.',
  'Read-only. Installing the pending update restarts the PC; on rare occasions an update changes a driver or app behavior, and Update history lets you uninstall the latest one.')
I('UPD-POLICY', 'Removes policy values that switch off or postpone Windows Update (NoAutoUpdate, DisableWindowsUpdateAccess, AUOptions 1 and similar).',
  'Windows Update returns to its normal schedule, including automatic downloads and restarts outside active hours. On managed devices WSUS, Intune or Group Policy may set the values again when they are applied the next time.')
I('UPD-PENDING', 'Detects servicing work that is waiting for a restart (updates, component store, pending file renames).',
  'Read-only. Until the PC restarts some fixes are not active, and further updates may refuse to install.')
V('UPD-STOREAPPS', 'Turns the automatic update of Microsoft Store apps back on.',
  'Apps update in the background, which uses some data. People cannot switch it off in the Store while the policy is set.',
  'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-applicationmanagement')
I('UPD-WSUS', 'Checks that a WSUS update source is reached over HTTPS rather than HTTP.',
  'Read-only. Switching the policy to HTTPS needs a WSUS certificate the PC trusts; otherwise updates stop arriving.')

# ---- Defender Antivirus
I('AV-PRIMARY', 'Confirms through Windows Security Center that an antivirus is registered, enabled and up to date, and that one of another maker has a signed program of its own.',
  'Read-only. When another antivirus is the active product, Windows disables Defender, or runs it passive on a PC in Microsoft Defender for Endpoint or with Smart App Control on or in evaluation mode, and the Defender checks do not apply.')
V('AV-DEFACTIVE', 'Reads which antivirus is on in Windows Security Center and the running mode Defender reports, and warns when Defender is not the active antivirus.',
  'Read-only. With another antivirus active, the Defender checks of Palisade are N/A, and this check says what does not run instead: attack surface reduction rules, network protection, controlled folder access, cloud-delivered protection and PUA protection.',
  'https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility', 'https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-passive-mode')
I('AV-RTP', 'Turns on Defender real-time protection, which scans files as they are opened, created or run.',
  'A small CPU and disk cost during heavy file work (builds, unpacking archives, VM images). With Tamper Protection on, other tools cannot turn it off, which is intended.')
I('AV-BEHAV', 'Turns on behavior monitoring, which watches what running processes do instead of matching file signatures.',
  'Now and then a legitimate tool that behaves like malware (credential or automation tools, some anti-cheat software) is stopped and listed in Protection history.')
I('AV-IOAV', 'Scans files and attachments as they are downloaded.',
  'Downloads complete a moment later while the scan runs; files that are detected are quarantined.')
I('AV-SCRIPT', 'Scans PowerShell, VBScript and JavaScript content through AMSI before it runs.',
  'Scripts that match known malicious patterns are blocked even when they are your own admin or test scripts.')
I('AV-ARCHIVE', 'Lets Defender look inside ZIP, CAB and other archive files during scans.',
  'Scheduled and full scans take longer on machines that hold large archives; real-time protection behaves the same.')
V('AV-MAPS', 'Joins cloud-delivered protection (MAPS) so Defender can ask Microsoft\'s cloud about files it does not recognize.',
  'Details about detected and suspicious files are sent to Microsoft. Block at first sight, network protection and several ASR rules depend on it, so they stop working without it.',
  U_BAFS, U_NETPROT, U_ASR)
V('AV-SAMPLES', 'Lets Defender send samples of suspicious files to Microsoft automatically (safe samples only at this level).',
  'Executables and scripts can be uploaded for analysis without asking; files that may hold personal data, such as documents, still prompt. Block at first sight needs automatic submission.',
  U_DEFCSP, U_BAFS)
V('AV-BAFS', 'Block at first sight: a file Defender has never seen is held while the cloud decides whether it is malicious.',
  'The first run of a program just downloaded from the internet that Microsoft has not seen can pause for 10 seconds by default (up to 60 with the extended check), and users see a block message when the cloud says no.',
  U_BAFS, U_CLOUDTO)
V('AV-CLOUDLEVEL', 'Raises the cloud protection level to High or stricter, so unknown files are blocked more aggressively.',
  'Microsoft says High raises the chance of false positives; High+ can also slow the PC, and Zero tolerance blocks every unknown executable. Expect more blocks of niche, unsigned or freshly compiled software.',
  U_CLOUDLVL)
V('AV-CLOUDTIMEOUT', 'Extends how long Defender holds a suspicious file while it waits for the cloud verdict.',
  'An unknown file can take up to 60 seconds in total to open instead of 10 when the cloud needs more time.',
  U_CLOUDTO)
I('AV-NOTIFY', 'Shows the warnings, the icon and the pages of Windows Security that a policy had hidden.',
  'Notifications about threats and about protection that is off appear again. The icon returns after the next sign-in.')
V('AV-DEVDRIVE', 'Lets the antivirus see a Dev Drive.',
  'Reading and writing on a Dev Drive becomes slower than without a scan. A trusted Dev Drive still uses the faster performance mode of Microsoft Defender. A restart is needed.',
  'https://learn.microsoft.com/en-us/windows/dev-drive/')
V('AV-PUA', 'Blocks potentially unwanted applications: adware, bundleware that installs other software, and tools built to evade security products.',
  'Some free-software installers with bundled offers and ad-supported tools are blocked and quarantined, with a notification that starts with PUA:. Restore the file from Protection history if you trust it.',
  U_PUA)
V('AV-NETPROT', 'Turns on network protection in block mode: connections from any app to hosts known as malicious are blocked, not only in the browser, and a host of unknown reputation gives a warning.',
  'A toast appears when a site is blocked, browsers other than Edge are covered only while QUIC and Encrypted Client Hello are off, and tools that reach unusual hosts can be cut off. It needs real-time protection, behavior monitoring and cloud protection, and policy changes can take up to two hours to apply.',
  U_NETPROT)
V('AV-CFA', 'Controlled folder access: only trusted apps may change files in Documents, Pictures, Videos, Music, Favorites, the Public folders and boot sectors.',
  'Unknown apps that save into those folders (games, older editors, backup or sync tools) fail to save and the user gets a "Controlled folder access blocked" message until the app is allowed. PowerShell is not trusted by default, so its transcripts written to Documents are blocked too. Microsoft recommends audit mode first.',
  U_CFA)
I('AV-TAMPER', 'Reports whether Tamper Protection is on; it stops tools and malware from changing Defender\'s key settings.',
  'Read-only, because only Windows Security, Intune, the Microsoft Defender portal and Configuration Manager with tenant attach can change it. While it is on, scripts and policies that try to switch Defender features off are ignored, including your own.')
I('AV-SIGAGE', 'Checks that Defender\'s security intelligence (definitions) is recent.',
  'Read-only. Updating downloads new definitions in the background and needs no restart.')
I('AV-EXCL', 'Lists Defender exclusions, and those of attack surface reduction, controlled folder access, brute-force and remote encryption protection, that are broad (whole drives, user-writable folders, common file types) or look suspicious.',
  'Read-only. Removing an exclusion a vendor asked for (databases, backup agents, build folders) can slow that workload or cause scan conflicts. When a policy hides the exclusions from administrators, the check cannot list them and warns.')
I('AV-POLICYOFF', 'Removes policy values that switch Defender or its components off (DisableAntiSpyware, DisableRealtimeMonitoring and similar).',
  'Defender protection comes back. If another antivirus is meant to be primary, Windows switches Defender off by itself; on managed devices the policy may be applied again.')
I('AV-AMSIPROV', 'Checks that an AMSI provider, which lets antivirus scan scripts in memory, is registered with its DLL on disk.',
  'Read-only. A missing provider can point to tampering; the usual fix is reinstalling the security product. An unsigned provider is listed under PERS-EVASION.')
I('AV-AMSIWSH', 'Removes the value that turns AMSI off for Windows Script Host (VBScript and JScript).',
  'Scripts run through wscript and cscript are scanned again, so ones that look malicious are blocked.')

# ---- attack surface reduction rules
V('ASR-VULNDRV', 'Blocks apps from writing known-vulnerable signed drivers to disk, the bring-your-own-vulnerable-driver technique.',
  'Drivers that are already installed keep loading; only saving a listed driver is blocked. Old hardware, overclocking or RGB utilities that ship such a driver can fail to install.',
  U_ASR)
V('ASR-LSASS', 'Blocks other processes from opening LSASS memory to read credentials.',
  'Microsoft notes many audit events, no warn mode and a known break with Quest DirSync Password Sync. Where LSA protection (CRED-LSAPPL) is on, the rule is not needed and adds nothing.',
  U_ASR, U_ASROV)
V('ASR-WMIPERSIST', 'Blocks creating permanent WMI event subscriptions, a fileless way to survive reboots.',
  'Configuration Manager relies heavily on WMI, so Microsoft says to test in audit mode first where it is used; monitoring agents that register WMI subscriptions can fail.',
  U_ASR)
V('ASR-OFFICECHILD', 'Stops Word, Excel, PowerPoint, OneNote and Access from starting other programs.',
  'Add-ins and macros that launch helpers (PDF converters, ERP or CRM connectors, mail-merge tools) stop working. Enforced only when Office is installed under Program Files.',
  U_ASR)
I('ASR-EMAILEXE', 'Blocks executables and scripts started from Outlook or from files downloaded out of webmail.',
  'Programs cannot be run straight from an email; users have to get them another way, which rarely affects legitimate work.', U_ASR)
V('ASR-OBFUSCATED', 'Blocks scripts that look obfuscated; Microsoft names PowerShell scripts as covered.',
  'It needs AMSI and cloud protection. Minified or packed installer and admin scripts are occasionally blocked.',
  U_ASR)
V('ASR-JSVBSDL', 'Stops JavaScript or VBScript from starting executables they have just downloaded.',
  'Old web-based installers and logon scripts that download and then run a program fail. Unlike the LSASS and Office injection rules, this rule does support warn mode.',
  U_ASR, U_ASROV)
V('ASR-OFFICEEXE', 'Keeps executable files that Office apps or their macros write to disk from being opened or run.',
  'Macros and add-ins that generate or unpack executables fail. Where Office is installed makes no difference for this rule.',
  U_ASR)
V('ASR-OFFICEINJ', 'Stops Office apps from injecting code into other processes.',
  'It covers Word, Excel, OneNote and PowerPoint, and only when Office is installed under Program Files. Microsoft 365 Apps must be restarted for it to apply, it has no warn mode, and Microsoft lists conflicts with BeyondTrust Privilege Guard and Heimdal.',
  U_ASR, U_ASROV)
V('ASR-OFFICECOMM', 'Stops Outlook from starting other programs.',
  'Outlook add-ins or rules that launch helper programs stop working. Enforced only when Office is installed under Program Files.',
  U_ASR)
I('ASR-ADOBECHILD', 'Stops Adobe Reader from starting other programs.',
  'Reader plug-ins or workflows that open another application stop working; this is rare in practice.', U_ASR)
V('ASR-WIN32API', 'Blocks Office VBA macros from calling Win32 APIs.',
  'Legacy VBA that uses Declare statements, common in finance and engineering workbooks, stops working. It needs AMSI.',
  U_ASR)
V('ASR-PSEXECWMI', 'Blocks processes started through PsExec or WMI, the usual routes for remote execution and lateral movement.',
  'Breaks Configuration Manager and many deployment, RMM and remote-support tools that start processes over WMI or PsExec. Use audit mode first; Microsoft says not to mix deployment methods for it on Configuration Manager devices.',
  U_ASR)
# Attack surface reduction, 1.35.0 (R-528): five texts said more, or something else, than Microsoft's page on the rules
# (https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference).
# A copy of a blocked program on the disk is blocked too; the obfuscation rule names PowerShell only; the Office rule
# keeps the files from being opened, not from being written; injection counts only with Office under Program Files; the
# Safe Mode rule names bcdedit and bootcfg, not msconfig; LSA protection, not Credential Guard, makes the LSASS rule
# unneeded. All rules need Defender as the active antivirus with real-time protection (condition DEFENDER).
V('ASR-USB', 'Blocks unsigned or untrusted programs from running from USB drives and SD cards.',
  'Portable tools on a USB stick are blocked. They can be copied to the PC, and the copies are blocked from running as well.',
  U_ASR)
V('ASR-RANSOM', 'Uses cloud heuristics to block files that resemble ransomware.',
  'It needs cloud protection, and benign unknown files can be blocked until they build a reputation.',
  U_ASR)
V('ASR-SAFEMODE', 'Blocks commands that restart the PC into Safe Mode, a trick ransomware uses to run with antivirus off.',
  'Admins who use bcdedit or bootcfg to boot into Safe Mode are blocked; Safe Mode stays reachable from the Windows Recovery Environment.',
  U_ASR)
V('ASR-COPIEDTOOLS', 'Blocks copied or renamed Windows system tools, a common way to dodge detection.',
  'The heuristics can block legitimate third-party tools that ship their own copy of a system binary outside the default folders.',
  U_ASR)
V('ASR-PREVALENCE', 'Blocks executables that are not common, old or trusted enough according to the cloud.',
  'It needs cloud protection. Fresh builds, rare tools and in-house programs are blocked until they gain reputation or are excluded.',
  U_ASR)

# ---- firewall
I('FW-ENABLED', 'Turns Windows Firewall on for the Domain, Private and Public profiles.',
  'Incoming connections without an allow rule are dropped, and apps that listen on the network may show a one-time prompt to allow access.')
V('FW-INBOUND', 'Sets the default inbound action to Block on every profile, so only connections that match an allow rule get in.',
  'Services, games and local servers that listen without a firewall rule are no longer reachable from other machines; outbound traffic is not affected.',
  U_FWCSP)
I('FW-LOGDROP', 'Logs dropped packets to pfirewall.log on every profile.',
  'A size-capped log is written under System32\\LogFiles\\Firewall; traffic itself is not affected.')
I('FW-RULES', 'Reviews non-default inbound allow rules that open the machine widely (any program, port or address).',
  'Read-only. Removing a rule from the Persistence tab breaks whatever relied on it, such as game servers, file sharing or remote tools.')

# ---- network protocols and exposure
I('NET-SMB1SRV', 'Turns off the SMBv1 server protocol.',
  'Devices that only speak SMBv1 (XP-era PCs, old NAS boxes, some scanners with scan-to-folder) can no longer open shares on this PC.')
I('NET-SMB1FEAT', 'Removes the SMB 1.0/CIFS optional feature, client and server.',
  'This PC can no longer open shares on SMBv1-only devices such as old NAS boxes, printers or media players. A restart is needed, and Windows Features can add it back.')
V('NET-SMBSIGNSRV', 'Requires SMB signing for connections to shares on this PC.',
  'Clients that cannot sign, and guest connections, fail to connect. Windows 11 24H2 Pro, Enterprise and Education already require signing by default.',
  U_SMBSIGN)
V('NET-SMBSIGNCLI', 'Requires SMB signing on every SMB connection this PC makes.',
  'NAS boxes and third-party SMB servers that cannot sign fail with "The cryptographic signature is invalid", and guest-access shares stop working. Windows 11 24H2 Pro, Enterprise and Education require this by default.',
  U_SMBSIGN)
V('NET-SMBGUEST', 'Blocks SMB guest logons, where the client connects to a share without credentials.',
  'NAS boxes and routers that only offer guest shares become unreachable (errors such as 0x80070035), so create an account on the device. Current Windows 11 Pro already blocks guest connections by default.',
  U_SMBHARD, U_SMBSIGN)
I('NET-NULLSESS', 'Restricts anonymous (null session) access to named pipes and shares.',
  'Anonymous access is refused, which only very old software that browses anonymously notices. This matches the Windows default.')
I('NET-LLMNR', 'Turns off LLMNR, the multicast fallback Windows uses for names that DNS cannot resolve.',
  'Short names of devices that are not in DNS (some NAS units, printers, Linux hosts on a home network) may stop resolving; use DNS records, full names or mDNS.')
I('NET-NBTNS', 'Turns off NetBIOS name resolution in the DNS client.',
  'Legacy devices that are only known by their NetBIOS name stop resolving by name.')
I('NET-NETBT', 'Disables NetBIOS over TCP/IP on every network adapter.',
  'Name resolution and network browsing with devices that only speak NetBIOS stop working. Adapters added later start with the default again, which the next scan reports.')
I('NET-NODETYPE', 'Sets the NetBIOS node type to P-node, so NetBIOS names are looked up through WINS and never by broadcast.',
  'Without a WINS server, NetBIOS names stop resolving by broadcast. No effect when NetBIOS is off. A restart is needed.')
I('NET-MDNS', 'Turns off the mDNS resolver used for .local names and zero-configuration discovery.',
  'Discovery of printers, casting targets and AirPlay-style devices, and .local names, stop working. Microsoft prefers blocking mDNS at the firewall on untrusted networks.')
I('NET-WPAD', 'Turns off WinHTTP proxy auto-discovery (WPAD).',
  'Networks that hand out their proxy through WPAD need an explicit proxy or PAC address, or apps that use WinHTTP lose internet access.')
I('NET-SRCROUTE', 'Drops IPv4 and IPv6 packets that use source routing.',
  'Nothing on normal networks; legitimate traffic no longer uses source routing.')
I('NET-ICMPREDIR', 'Ignores ICMP redirect messages that try to change the routing table.',
  'Nothing on typical networks; only a misconfigured network that relies on redirects for routing could lose a path.')
I('NET-NAMERELEASE', 'Ignores NetBIOS name release requests unless they come from a WINS server.',
  'Other hosts can no longer force this PC to give up its NetBIOS name, so a real name conflict can stay unresolved. A restart is needed.')
I('NET-WEBCLIENT', 'Stops and disables the WebClient (WebDAV) service.',
  'SharePoint "Open with Explorer", mapped WebDAV drives and some Office co-authoring paths stop working.')
I('NET-SPOOLREMOTE', 'Stops the Print Spooler from accepting connections from other computers.',
  'Printers shared from this PC become unavailable to other machines. Local printing keeps working; restart the spooler for the change to apply.')
V('NET-POINTPRINT', 'Requires administrator rights to install printer drivers through Point and Print.',
  'Standard users are asked for admin credentials when adding a shared printer that needs a new or updated driver. Microsoft suggests putting drivers in the image or having an admin approve.',
  U_PNP)
I('NET-HOSTS', 'Checks the hosts file for entries that redirect security, update or sign-in domains.',
  'Read-only. Removing entries that a developer tool, ad blocker or VPN added changes where those names resolve.')
I('NET-PROXY', 'Lists the system and per-user proxy settings.',
  'Read-only. Changing a proxy that your organization or VPN set can cut off internet access.')
I('NET-MSMQ', 'Stops and disables Message Queuing (MSMQ) when it is installed.',
  'Apps that use MSMQ, such as some line-of-business, point-of-sale and older .NET programs, stop sending and receiving messages.')
I('NET-IIS', 'Stops and disables the IIS web server on a workstation.',
  'Websites, development sites and apps hosted locally in IIS stop responding.')
I('NET-LEGACYFEAT', 'Removes the Telnet client, TFTP client and Simple TCP/IP services features.',
  'Anyone who uses telnet or tftp on this PC (network equipment setup, old scripts) has to add the feature back.')
I('NET-LPRFEAT', 'Removes the LPD Print Service and the LPR Port Monitor features.',
  'Printers and print servers reached through an LPR port, and UNIX hosts that print to this PC over LPD, stop working until the feature is added back.')
I('NET-SNMPFEAT', 'Removes the Windows SNMP service capability.',
  'Network monitoring that polls this PC over SNMP shows it as not answering. Adding it back downloads it from Windows Update.')
I('NET-TLSLEGACY', 'Disables TLS 1.0 and 1.1 in Schannel for both client and server roles.',
  'Old apps, SQL Server and ODBC drivers, management consoles, printers and appliances that only speak TLS 1.0 or 1.1 fail to connect. Browsers such as Edge and Chrome use their own TLS stacks.')
I('NET-SSL3', 'Disables SSL 2.0 and SSL 3.0 in Schannel.',
  'Nothing visible for current software, which no longer negotiates SSL.')
I('NET-NTLMV2', 'Sets LAN Manager authentication to send NTLMv2 only and to refuse LM and NTLMv1.',
  'Devices or apps that only do LM or NTLMv1 (very old NAS boxes, printers, legacy Samba or NT-era systems) fail to authenticate.')
V('NET-NTLMSEC', 'Requires NTLMv2 session security and 128-bit encryption for NTLM connections, as client and as server.',
  'Microsoft notes that older clients without these capabilities cannot communicate with a computer that requires them.',
  U_NTLMSRV)
I('NET-NTLMAUDIT', 'Turns on NTLM auditing so NTLM use is recorded in the NTLM operational log.',
  'Audit only: it adds events and blocks nothing.')
I('NET-ANON', 'Blocks anonymous enumeration of local accounts and shares.',
  'Very old apps or devices that list accounts or shares anonymously fail; signed-in users browse as before.')
I('NET-REMOTESAM', 'Lets only Administrators query local users and groups remotely through SAM-RPC.',
  'Remote tools running without admin rights get access denied when they list local accounts. This matches the default on current Windows.')
I('NET-SHARES', 'Lists shared folders and flags shares that Everyone can write to.',
  'Read-only. Removing or tightening a share cuts off whoever uses it.')
I('NET-ADMINSHARES', 'Turns off the automatic administrative shares such as C$ and ADMIN$.',
  'Remote management that copies files over admin shares breaks: Configuration Manager, PsExec, many RMM and backup agents, and remote software installs. A restart is needed.')
I('NET-LDAPSIGN', 'Makes the LDAP client ask for signing whenever the server supports it.',
  'Nothing visible; this matches the default and adds signing only where the server offers it.')
I('NET-LDAPSEAL', 'Makes the LDAP client ask for encryption whenever the server supports it.',
  'Nothing visible; it is the default of Windows 11 24H2 and later. Servers without encryption keep working.')
V('NET-SAMRPWCHANGE', 'Keeps the old remote methods for changing a password blocked.',
  'Password changes in Settings, with Ctrl+Alt+Del and in the domain work as before. Only old tools that change a local password over the network fail.',
  'https://learn.microsoft.com/en-us/windows-server/get-started/whats-new-windows-server-2025')
I('NET-REVOCATION', 'Makes Windows check again whether the certificate of a KDC proxy, or of a file server reached over QUIC, was revoked.',
  'Only matters where one of the two is in use. Connections fail while the list of revoked certificates cannot be reached.')
V('NET-CERTAUTOUPDATE', 'Lets Windows update its lists of trusted and of blocked certificate authorities.',
  'Nothing visible. The PC fetches the lists from Windows Update by itself; websites whose certificate authority was blocked show a warning.',
  'https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/configure-trusted-roots-disallowed-certificates')
I('NET-UNCHARDEN', 'Requires mutual authentication and integrity on SYSVOL and NETLOGON connections (hardened UNC paths).',
  'Only matters on domain-joined PCs, where it stops Group Policy from being served by an impostor. All supported domain controllers handle it.')
I('NET-KERBAES', 'Limits Kerberos to AES encryption types, without RC4 or DES.',
  'Services and accounts that still need RC4 (old service accounts, some appliances and trusts) fail to authenticate. Check domain controller Kerberos events before enforcing.')

# ---- remote access
I('RA-RDP', 'Turns off incoming Remote Desktop connections.',
  'Nobody can connect to this PC with Remote Desktop, including help desk staff and you. Sessions that are already open are not dropped.')
I('RA-RDPNLA', 'Requires Network Level Authentication before a Remote Desktop session is created.',
  'Users sign in before they see the remote logon screen, and very old RDP clients or thin clients without CredSSP cannot connect.')
V('RA-RDPTLS', 'Requires TLS for Remote Desktop and high (128-bit) encryption.',
  'Only clients that support 128-bit encryption and TLS can connect; all current Remote Desktop clients do.',
  U_RDS)
I('RA-RDPPORT', 'Reports which port Remote Desktop listens on.',
  'Informational only; a non-default port is not a security control on its own.')
I('RA-ASSIST', 'Turns off Remote Assistance, both solicited and offered.',
  'Remote Assistance invitations (msra.exe) stop working; Quick Assist and other remote support tools are separate.')
I('RA-WINRM', 'Stops and disables the WinRM service used for WS-Management and PowerShell remoting.',
  'PowerShell remoting, Server Manager, Windows Admin Center, some Intune and Configuration Manager features and many monitoring tools stop working against this PC.')
V('RA-WINRMAUTH', 'Stops WinRM from using or accepting Basic authentication and unencrypted traffic, and from storing RunAs credentials.',
  'Scripts that connect with Basic authentication or without encryption stop working, and plug-ins that stored a RunAs password lose it. Kerberos and NTLM connections are unaffected.',
  U_WINRM)
I('RA-WINRMCRED', 'Turns off CredSSP for Windows Remote Management, and reports trusted hosts set to "*" and channel binding that is switched off.',
  'Remote PowerShell keeps working. Scripts that go on from one remote computer to a third with -Authentication CredSSP need another way, such as Kerberos delegation. The list of trusted hosts and the channel binding level stay as they are.')
I('RA-RDPSERVERAUTH', 'Makes Remote Desktop Connection warn when a computer cannot prove who it is.',
  'People see a warning for computers with a certificate Windows made for itself, and can still connect.')
I('RA-SSHD', 'Stops and disables the OpenSSH server.',
  'SSH, SCP and SFTP into this PC stop working, including VS Code remote sessions and automation such as Ansible.')
V('NET-SSDP', 'Stops and disables the SSDP Discovery and UPnP Device Host services.',
  'The PC no longer discovers UPnP and DLNA devices on the network itself (some media renderers, printers and cameras) and cannot host UPnP devices; programs that depend on either service cannot start them.',
  U_SVCGUIDE)
I('NET-TEREDO', 'Turns the Teredo IPv6 tunnel off.',
  'IPv6 over Teredo stops. A PC with native IPv6, or none, is not affected; peer-to-peer programs and games that relied on Teredo may connect less well.',
  'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-tcpip')
V('PLAT-AMT', 'Stops and disables the Intel LMS service (Local Management Service), and checks that nothing else listens on the Intel AMT ports.',
  'Programs on this PC that manage Intel AMT through LMS stop working, such as Intel SCS (ACUConfig) and vPro management agents, and AMT can no longer be unprovisioned with them: do that first. Remote management through a provisioned AMT does not pass through Windows and goes on. An Intel software or driver update can install or enable LMS again.',
  U_AMTGUIDE)
V('PLAT-SBOPTOUT', 'Removes the opt-out from the automatic update of the Secure Boot certificates (HighConfidenceOptOut).',
  'Windows Update may then write the 2023 certificates to the Secure Boot variables of the firmware as its rollout reaches this PC; that firmware change cannot be undone from Windows. Restoring from the journal only puts the opt-out back.',
  U_SBKEYS)
I('RA-REMREG', 'Stops and disables the Remote Registry service.',
  'Inventory tools, vulnerability scanners and admin consoles that read the registry remotely report errors or less data.')
I('RA-QUICKASSIST', 'Removes the Quick Assist app.',
  'Remote help through Quick Assist is unavailable until it is reinstalled from the Microsoft Store; Palisade cannot reinstall it.')
I('RA-RMM', 'Looks for installed remote access, RMM and tunneling tools.',
  'Read-only. Removing a tool your IT provider uses cuts off their support.')

# ---- credential protection
V('CRED-LSAPPL', 'Runs LSASS as a protected process so other processes cannot read credentials from its memory.',
  'LSA plug-ins that are not Microsoft-signed (some smart card drivers, password filters, SSO or VPN add-ons) fail to load and log CodeIntegrity events 3033 or 3063, and LSASS can no longer be debugged. A restart is needed.',
  U_LSAPPL)
I('CRED-WDIGEST', 'Stops WDigest from keeping cleartext passwords in memory.',
  'Nothing visible on current Windows, where this is already the default; only apps that still rely on Digest with stored passwords notice.')
I('CRED-LMHASH', 'Stops Windows from storing the weak LM hash of new passwords.',
  'Takes effect at the next password change; nothing current uses LM hashes.')
I('CRED-BLANKPW', 'Lets accounts with blank passwords sign in only at the console, never over the network.',
  'Network access with a blank-password account is refused. This is the Windows default.')
I('CRED-CACHED', 'Limits how many domain logons are cached for signing in when no domain controller is reachable.',
  'Users beyond the cache limit cannot sign in while off the network (for example on a laptop when traveling) until they have signed in once on the network.')
I('CRED-CREDSSP', 'Sets CredSSP encryption oracle remediation to "Force updated clients".',
  'Remote Desktop and WinRM connections with CredSSP from clients without the update of 2018, old third-party clients included, are refused by this PC. Connections from this PC to such hosts already fail at the default. A restart is needed.')
I('CRED-AUTOLOGON', 'Removes automatic logon that uses a password stored in cleartext (Winlogon DefaultPassword).',
  'The PC no longer signs in by itself at startup; kiosks or lab machines that relied on it need another auto-logon method.')
I('CRED-LAPS', 'Checks that the Windows LAPS policy in force backs the local administrator password up to Microsoft Entra ID or Active Directory.',
  'Read-only. Once LAPS manages the account its password changes regularly, so retrieve it from Intune, Entra ID or Active Directory.')
I('CRED-URA', 'Checks that powerful privileges (debug, backup, restore, take ownership, load drivers) are held only by expected groups.',
  'Read-only. Removing a privilege that a backup agent or service account needs breaks that software.')
V('CRED-DENYNET', 'On domain-joined PCs, checks that local accounts are denied network and Remote Desktop logon.',
  'Read-only. When applied through Group Policy, remote administration with local accounts (SMB, WMI, Remote Desktop) stops working; use domain accounts instead.',
  U_LOCALACCT)
I('CRED-ARSO', 'Turns off automatic sign-in after restarts (ARSO).',
  'After a restart Windows waits at the sign-in screen: lock-screen apps do not restart, and per-user update steps finish only after the user signs in.', U_ARSO, U_WINLOGON)
I('CRED-HIVEACL', 'Checks that standard users cannot read the SAM, SYSTEM and SECURITY hives or their shadow copies.',
  'Read-only. The fix also deletes existing shadow copies, which removes restore points.')

# ---- accounts
I('ACCT-ADMIN500', 'Disables the built-in Administrator account.',
  'Anything that signs in as the built-in Administrator (old scripts, scheduled tasks, local recovery habits) stops working. Make sure another administrator account exists first. Windows turns it on in Safe Mode when no other local administrator is enabled, so give it a strong password all the same.')
I('ACCT-GUEST', 'Disables the Guest account.',
  'Nothing visible; this is the Windows default. Shares of a PC whose sharing model is "Guest only" (ForceGuest = 1) stop working, see NET-FORCEGUEST.')
I('ACCT-PWREQ', 'Sets the "password required" flag of each enabled local account, as net user <name> /passwordreq:yes does. The password itself does not change.',
  'Nothing visible for an account that has a password. An account without one keeps its empty password until it is changed, and then needs one that meets the password policy. Restore clears the flag again.',
  'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/cc771865(v=ws.11)')
I('ACCT-ADMINS', 'Lists the members of the local Administrators group.',
  'Read-only. Removing a member takes administrator rights away from that person or tool.')
V('ACCT-PRIVGROUPS', 'Lists the members of the local groups that come close to administrator rights or open remote access.',
  'Read-only. Taking an account out of a group ends what the group allowed: backups that run with it, managing virtual machines, or signing in from elsewhere.',
  'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups')
I('ACCT-MINLEN', 'Sets the local minimum password length to 14 characters.',
  'Applies to local accounts at their next password change, when shorter passwords are refused. Microsoft and domain accounts follow their own policies.')
I('ACCT-COMPLEX', 'Requires local passwords to mix character types and not contain the user name.',
  'Applies at the next password change, when simple passwords are refused.')
I('ACCT-LOCKOUT', 'Locks a local account after 10 or fewer failed sign-ins.',
  'Someone, or an app with a stale saved password, can lock an account by failing repeatedly; the user then waits out the lockout duration.')
I('ACCT-INACTIVITY', 'Locks the session after 15 minutes without keyboard or mouse input.',
  'Presentations, dashboards and long reads lock when nobody touches the PC, and users sign in again more often.')
I('ACCT-LASTUSER', 'Hides the last signed-in user name on the sign-in screen.',
  'Users type their user name each time, and on shared PCs nobody can see who used it last.')

# ---- privilege
I('PRIV-UAC', 'Keeps User Account Control on, so administrators work with a standard token and confirm elevation.',
  'If UAC was off, turning it on needs a restart, and older apps that assumed admin rights may need "Run as administrator".')
I('PRIV-UACADMIN', 'Makes elevation prompts for administrators ask for consent on the secure desktop.',
  'Administrators see an elevation prompt for the tools of Windows itself too, which elevate without one by default. As before, remote-control tools without elevation cannot see or answer it.')
V('PRIV-UACUSER', 'Automatically denies elevation requests from standard users.',
  'Standard users get an access denied message instead of a credential prompt, so "over the shoulder" elevation by the help desk no longer works; admins sign in with their own account.',
  U_UAC)
I('PRIV-UACSECURE', 'Shows elevation prompts on the secure desktop.',
  'The screen dims for each prompt, and screen-sharing or remote-control tools cannot see or click it.')
V('PRIV-UACBUILTIN', 'Puts the built-in Administrator account in Admin Approval Mode.',
  'The built-in Administrator gets UAC prompts like other admins instead of running everything elevated; scripts that assumed full rights may need "Run as administrator".',
  U_UAC)
I('PRIV-LATFP', 'Applies UAC token filtering to local accounts that sign in over the network.',
  'Remote administration with a local account (admin shares, WMI, PowerShell remoting, PsExec) no longer gets admin rights; accounts of the domain of this PC are unaffected.')
I('PRIV-ADMINPROT', 'Turns on Administrator protection: each elevation uses a separate, temporary admin token after Windows Hello or credential confirmation.',
  'Every elevation asks for Windows Hello or credentials (for a click only with ConsentPromptBehaviorEnhancedAdmin = 2), and nothing elevates by itself any more. A program run as administrator runs as a separate, hidden account with its own profile (on the Windows 11 test PC, ADMIN_ and the user\'s name), so it does not see the user\'s settings, sign-ins, drive mappings or profile folders, and what it saves goes to that profile. Some installers behave differently, and a restart is needed.',
  'https://learn.microsoft.com/en-us/windows/security/application-security/application-control/administrator-protection',
  'https://blogs.windows.com/windowsdeveloper/2025/05/19/enhance-your-application-security-with-administrator-protection/')
I('PRIV-AIE', 'Turns off AlwaysInstallElevated, which lets any user install MSI packages as SYSTEM.',
  'Nothing visible, since it is off by default; MSI installs that relied on it need an administrator.')
I('PRIV-MSIUSER', 'Stops users from changing Windows Installer options during installs.',
  'Nothing visible; this is the Windows default.')
I('PRIV-UNQUOTED', 'Finds services whose program path contains spaces but no quotes.',
  'Read-only. Adding quotes is safe for the service, but a mistyped path stops it from starting.')
I('PRIV-SVCACL', 'Finds service programs, and the DLLs the service host runs for services, that standard users can modify.',
  'Read-only. Tightening the file permissions can break the vendor\'s own updater; reinstalling the software is the clean fix.')
V('PRIV-SVCPERM', 'Finds services, and registry keys of services, that standard users can change.',
  'Read-only. Setting the permissions right by hand can break the program that relied on them; updating or reinstalling it is the clean fix.',
  'https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights')
I('PRIV-PATHACL', 'Finds folders on the system PATH that standard users can write to, or that do not exist and standard users can create.',
  'Read-only. Removing the PATH entry breaks tools found through it, and changing folder permissions can break the installer that owns it.')
I('PRIV-TASKACL', 'Finds scheduled tasks that run as SYSTEM or an administrator from files users can modify.',
  'Read-only. Fixing the permissions can break the vendor\'s updater; disabling the task stops whatever it maintains.')
V('PRIV-ADMINPROTREMOTE', 'Lets remote sign-ins of an administrator go without administrator rights while Administrator protection is on.',
  'Tools that manage this PC over the network with a local administrator account are refused. Accounts that must keep the rights can be named in the policy for them.',
  'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-localpoliciessecurityoptions')
V('PRIV-PROFILEPATH', 'Accepts only standard folder paths for user profiles.',
  'Nothing visible on an ordinary PC. A program that stores profiles under an unusual path cannot load them any more.',
  'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-system')
I('PRIV-DEVMODE', 'Turns off Developer Mode.',
  'Developers lose Developer Mode features such as deploying their own unsigned app packages and creating symbolic links without elevation.')
I('PRIV-SUDO', 'Disables Sudo for Windows, or limits it to opening a new elevated window.',
  'The sudo command stops working (disabled), or always opens a separate elevated window instead of running inline, which some scripts do not expect.')

# ---- script and code execution
I('EXEC-PSV2', 'Removes the PowerShell 2.0 engine, which lacks AMSI and modern logging.',
  'Software that needs the 2.0 engine itself (old snap-ins and modules) fails. On Windows 11 24H2 and later "powershell -Version 2" starts PowerShell 5.1 with a message; current PowerShell is unaffected.')
I('EXEC-WSH', 'Disables Windows Script Host, the 64-bit and the 32-bit one, so .vbs and .js files cannot run through wscript or cscript, and keeps a user from turning it on again.',
  'Legacy logon scripts, some installers and vendor tools that use VBScript fail with a message that Windows Script Host access is disabled. HTA files run in mshta.exe and are not affected; EXEC-SCRIPTASSOC covers them.')
I('EXEC-SCRIPTASSOC', 'Makes script file types such as VBScript, JScript and HTA open in Notepad when double-clicked.',
  'Double-clicking these files no longer runs them; scripts started explicitly (wscript file.vbs, scheduled tasks, "Open with Command Prompt" in the menu of the file) still run.')
I('EXEC-SMARTSCREEN', 'Turns on SmartScreen checks for apps and files downloaded from the internet.',
  'Unrecognized downloaded apps show a "Windows protected your PC" warning that users can bypass, and file reputation is looked up with Microsoft.')
I('EXEC-SMARTSCREENBLOCK', 'Makes SmartScreen block unrecognized apps with no way to bypass the warning.',
  'SmartScreen no longer offers "Run anyway" for downloaded programs it does not know, so new or niche tools do not start from a download. A user who removes the Mark of the Web from a file can still run it.')
I('EXEC-EDGESS', 'Enforces Microsoft Edge SmartScreen and prevents bypassing its warnings.',
  'Users cannot click through SmartScreen warnings for sites in Edge. Warnings about downloads are EXEC-EDGESSFILES.')
I('EXEC-MOTW', 'Keeps Mark-of-the-Web zone information on downloaded files.',
  'Downloaded Office files open in Protected View with macros blocked, and downloaded programs get SmartScreen checks; trusted files can be unblocked in Properties.')
I('EXEC-AUTORUN', 'Turns off AutoRun and AutoPlay for all drives and devices.',
  'Inserting a USB stick, disc or phone no longer pops up actions or starts installers; open the drive in File Explorer instead.')
I('EXEC-OFFICEMACRO', 'Makes Office block macros in files that came from the internet.',
  'Users cannot enable macros in downloaded or emailed files; save trusted files to a trusted location or unblock them.')
I('EXEC-OFFICEVBA', 'Disables Office VBA macros except digitally signed ones.',
  'Unsigned business macros and templates stop working until they are signed with a trusted certificate.')
I('EXEC-CERTPAD', 'Turns on the strict Authenticode padding check (CVE-2013-3900).',
  'Installers that store extra data after their signature (some self-extracting or stamped installers) show as unsigned and may be blocked.')
I('EXEC-SAFEDLL', 'Makes sure Safe DLL search mode is on, so system folders are searched before the current folder.',
  'Nothing visible; this is the Windows default. A restart is needed.')

# ---- logging and audit
V('LOG-SBL', 'Turns on PowerShell script block logging (event 4104).',
  'The content of scripts and commands PowerShell runs is recorded, which grows the PowerShell Operational log and can capture secrets in scripts; Microsoft recommends Protected Event Logging beyond diagnostics.',
  U_PSLOG)
I('LOG-PSMODULE', 'Turns on PowerShell module logging for all modules (event 4103).',
  'Pipeline details are logged for every module, which is noisy on admin and automation machines and can record parameter values.')
V('LOG-CMDLINE', 'Adds the full command line to process creation events (4688).',
  'Command lines are stored in plain text in the Security log and can include passwords or tokens; anyone who can read Security events can see them.',
  U_CMDLINE)
I('LOG-SCENOLEGACY', 'Makes advanced audit subcategory settings take precedence over the legacy audit categories.',
  'Nothing visible; legacy category settings applied later no longer silently replace the detailed audit policy.')
I('LOG-AUD-ACCTLOGON', 'Audits credential validation, success and failure.',
  'Adds Security log events for credential checks (event 4776 and related); volume is low on most workstations.')
I('LOG-AUD-ACCTMGMT', 'Audits changes to user accounts, groups and security groups.',
  'Low volume: events appear when accounts or group memberships change.')
V('LOG-AUD-TRACKING', 'Audits process creation (4688) and Plug and Play device connections (6416).',
  'Microsoft rates the volume of process creation as medium to high, depending on how many programs start; build machines and script-heavy systems produce most.',
  U_CMDLINE)
I('LOG-AUD-LOGON', 'Audits logon, logoff, account lockout, special logons, group membership and other logon events.',
  'Machines with many network logons (file sharing, Remote Desktop, services) fill the Security log faster, so size it accordingly.')
V('LOG-AUD-OBJECT', 'Audits removable storage access, file share access, detailed share failures and other object access events.',
  'Copying many files to USB drives creates many events. Detailed share auditing is low volume on workstations but high on file servers.',
  U_AUDDFS)
V('LOG-AUD-POLICY', 'Audits changes to audit, authentication, authorization (user rights) and firewall rule policy.',
  'Medium volume, and high where programs adjust privileges all the time: event 4703 can flood the log on Windows 10 and 11 where management agents such as Configuration Manager run, and Microsoft then advises against auditing Authorization Policy Change. Software that adds or removes firewall rules logs more too.',
  'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-authorization-policy-change')
I('LOG-AUD-PRIV', 'Audits use of sensitive privileges (events 4673 and 4674).',
  'Microsoft rates the volume as high: some apps exercise privileges constantly, so the Security log may roll over sooner.')
I('LOG-AUD-SYSTEM', 'Audits system integrity, security state changes, security system extensions and other system events.',
  'Low volume. It adds events for new services and security packages, and for the IPsec driver (more where IPsec is used); integrity failures are recorded by default already.')
I('LOG-SIZESEC', 'Sets the Security log maximum size to at least 192 MB.',
  'Uses up to that much disk, and older events stay longer before being overwritten.')
I('LOG-SIZESYS', 'Sets the System and Application logs to at least 32 MB.',
  'Uses a little more disk, and older events stay longer.')
I('LOG-SIZEPS', 'Sets the PowerShell Operational log to at least 64 MB.',
  'Uses a little more disk, and script block events stay longer.')
I('LOG-SIZEWMI', 'Sets the WMI-Activity Operational log to at least 16 MB.',
  'The log keeps WMI subscription events (5861) for about two weeks rather than a day (an estimate from the test PC), and uses up to 16 MB of disk.')
I('LOG-SYSMON', 'Checks whether Sysmon is installed and running.',
  'Informational. Installing Sysmon adds a driver and an event volume that depends on its configuration.')
I('LOG-MININT', 'Checks for the MiniNt key, which makes Windows behave like WinPE and stops event logging.',
  'Read-only. Deleting the key needs a restart; find out who created it.')
I('LOG-AUTOLOGGER', 'Makes sure the Event Log autologger sessions for Application, System and Security are enabled.',
  'Nothing visible once fixed; a restart is needed for the change to apply.')

# ---- platform
I('PLAT-SECUREBOOT', 'Checks that UEFI Secure Boot is on.',
  'Read-only. Turning it on in firmware can stop unsigned boot loaders, some dual-boot setups and old option ROMs from loading.')
I('PLAT-TPM', 'Checks that a TPM is present, enabled and ready.',
  'Read-only. Clearing a TPM destroys its keys (BitLocker, Windows Hello), so have recovery keys first.')
I('PLAT-VBS', 'Checks that virtualization-based security is running.',
  'Read-only. VBS reserves some memory and can cost performance on older CPUs, and other hypervisors run on top of Hyper-V.')
V('PLAT-HVCI', 'Turns on memory integrity (hypervisor-protected code integrity).',
  'Incompatible drivers are blocked, which can make a device or app malfunction and rarely stop the PC from booting. CPUs older than Intel Kaby Lake or AMD Zen 2 lose more performance. A restart is needed, and Microsoft documents recovery steps.',
  U_HVCI)
V('PLAT-CG', 'Turns on Credential Guard, which isolates domain credential secrets with virtualization-based security.',
  'NTLMv1, MS-CHAPv2 (PEAP Wi-Fi and VPN), Digest and CredSSP lose single sign-on; saved Windows credentials in Remote Desktop fail with "Logon attempt failed"; Kerberos unconstrained delegation and DES stop working.',
  U_CG, U_CGHOW)
I('PLAT-VDB', 'Turns on Microsoft\'s vulnerable driver blocklist.',
  'Rarely, an old hardware or utility driver on the list stops loading; a restart is needed.')
I('PLAT-SAC', 'Reports the state of Smart App Control.',
  'Informational. When Smart App Control is on it blocks apps that lack a known good reputation or a trusted signature.')
I('PLAT-BCD', 'Checks boot settings for test signing, disabled integrity checks, kernel debugging and disabled recovery.',
  'Read-only. Fixing them stops unsigned test drivers or kernel debugging setups from working.')
I('PLAT-MITIGATIONS', 'Checks that system-wide exploit mitigations (DEP, ASLR, CFG, SEHOP) are not turned off.',
  'Read-only. Re-enabling a mitigation can break an old app that needed it off; per-app exceptions are the fix.')
I('PLAT-SEHOP', 'Turns on Structured Exception Handler Overwrite Protection for all processes.',
  'Very old 32-bit apps that misuse exception handlers can crash; a restart is needed.')
I('PLAT-APPCONTROL', 'Reports App Control for Business (WDAC) and AppLocker policies.',
  'Informational. Enforced application control blocks everything the policy does not allow, so deploy in audit mode first.')
I('PLAT-SBCERT', 'Checks that Secure Boot trusts Microsoft\'s 2023 certificates, which replace the 2011 ones that expired during 2026.',
  'Read-only. The update comes through Windows Update and firmware; some devices need a firmware update first, and new Windows installation media do not start on a PC that knows only the certificates of 2011. The change of the boot loader can ask for the BitLocker recovery key, so keep it at hand.')
V('PLAT-REFSREMOVABLE', 'Makes Windows refuse to mount ReFS volumes on USB disks and other external disks (RefsRemovableDeviceMountPolicy = 2).',
  'An external disk formatted with ReFS can no longer be opened on this PC, so copy its data to a supported disk first. Disks with NTFS, exFAT or FAT work as before. Takes effect after a restart.',
  U_KB5130741)
V('PLAT-DMA', 'Sets Kernel DMA Protection to block all external devices whose drivers do not support DMA remapping.',
  'By default such Thunderbolt or USB4 devices start only after sign-in or unlock; with this setting they never start, so older docks, eGPUs and capture devices stop working until the vendor updates the driver.',
  U_DMA)
I('PLAT-SPECEXEC', 'Checks that Spectre and Meltdown kernel mitigations are not disabled through FeatureSettingsOverride.',
  'Read-only. Re-enabling the mitigations can cost some CPU performance on older processors.')

# ---- data protection
V('DATA-DEVENC', 'Reports whether automatic device encryption is switched off with PreventDeviceEncryption = 1.',
  'Read-only. The value stops automatic device encryption; Microsoft recommends keeping device encryption on for any system that supports it.',
  U_BITLOCKER)
I('DATA-BITLOCKER', 'Checks that the OS drive is encrypted with BitLocker or Device Encryption.',
  'Read-only. Encryption is transparent in daily use, but firmware, TPM or boot changes can trigger a recovery-key prompt, so back up the key.')
I('DATA-RECALL', 'Turns off Recall snapshots on Copilot+ PCs and removes the feature.',
  'After a restart, Recall and its searchable timeline of past screens are gone, with every snapshot saved so far: undoing the change does not bring them back. Enabling it again needs the policy reversed and the optional feature reinstalled.')

# ---- protected services
I('SVC-DEFENDER', 'Checks that the Microsoft Defender Antivirus service is running.',
  'Read-only, because Windows protects this service.')
I('SVC-FIREWALL', 'Checks that the Windows Firewall and Base Filtering Engine services are running.',
  'Read-only. When the Base Filtering Engine is stopped, IPsec and many network features stop with it.')
I('SVC-EVENTLOG', 'Checks that the Windows Event Log service is running.',
  'Read-only. While it is stopped nothing is logged, including Security events.')
I('SVC-WSC', 'Checks that the Security Center and Security Health services are running.',
  'Read-only. Without them Windows Security shows no status and antivirus registration fails.')
I('SVC-WU', 'Sets the services that scan for, install and repair Windows updates back to their normal start when they were disabled.',
  'Updates install again, including restarts outside active hours; a debloat tool that disabled the service may disable it again.')
I('SVC-SENSE', 'Checks that the Defender for Endpoint sensor runs on onboarded devices.',
  'Read-only. While the sensor is stopped the device stops reporting to Defender for Endpoint.')
I('SVC-GPREAPPLY', 'Makes Group Policy rewrite its registry settings at every background refresh, even when no GPO changed.',
  'Each background refresh takes a little longer, and a local change to a setting that Group Policy manages is undone at the next refresh (about every 90 minutes), so a temporary local exception has to be made in the GPO instead. Where firewall rules come from Group Policy, Microsoft advises against it: a refresh that fails half-way leaves the filters incomplete. Where Group Policy sets the LLTDIO or RSPNDR driver, network connections drop at each refresh.')
I('NET-SPOOLRPC', 'Enforces RPC packet privacy for connections to the print spooler (CVE-2021-1678).',
  'Print clients missing the January 2021 update cannot print to printers shared from this PC; restart the spooler or the PC for it to apply.')

# ---- 1.3 additions (gap research, sources checked 2026-12-03)
U_APPINST = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-desktopappinstaller'
U_APPINSTABUSE = 'https://msrc.microsoft.com/blog/2023/12/microsoft-addresses-app-installer-abuse'
U_DOTNETTLS = 'https://learn.microsoft.com/en-us/dotnet/framework/network-programming/tls'
U_SMBNTLM = 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking'
U_WPP = 'https://learn.microsoft.com/en-us/windows/modern-print/windows-protected-print-mode/windows-protected-print-mode'
U_RPCCSP = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-remoteprocedurecall'
U_DOMAINCREDS = ('https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/'
                 'security-policy-settings/network-access-do-not-allow-storage-of-passwords-and-credentials-for-network-authentication')
U_CREDUI = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-credui'
U_PRIVACY = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-privacy'
U_FWPROFILE = 'https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile'
U_BLCOUNTER = 'https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/countermeasures'
U_VBSDEP = 'https://techcommunity.microsoft.com/blog/windows-itpro-blog/vbscript-deprecation-timelines-and-next-steps/4148301'
U_WEVTUTIL = 'https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil'

V('EXEC-MSIXUNSIGNED', 'Makes Windows refuse app packages without a signature unless the installation asks for them.',
  'Apps from the Store and signed packages install as before. Developers add -AllowUnsigned when they install their own unsigned package.',
  'https://learn.microsoft.com/en-us/windows/msix/package/unsigned-package')
V('EXEC-WINGET', 'Blocks installs started from ms-appinstaller web links, and stops users from switching off winget\'s installer hash check and its malware scan of archives.',
  'A website can no longer open App Installer straight from a link; users download the .msix or .appinstaller file and open it. Packages whose installer hash does not match the manifest fail in winget instead of offering an override, and "winget install --manifest" with a manifest file of your own no longer works.',
  U_APPINST, U_APPINSTABUSE)
V('LOG-PS7SBL', 'Turns on script block logging for PowerShell 7 (pwsh.exe) through its own policy key.',
  'Script content run by PowerShell 7 is written to the PowerShellCore/Operational log (event 4104), which grows that log and can capture secrets in scripts. Windows only shows these events once the PowerShell 7 event provider is registered with RegisterManifest.ps1.',
  U_PSLOG)
I('LOG-TASKSCHED', 'Turns on the Task Scheduler operational log, the history shown in Task Scheduler.',
  'Every task start, action and result is logged, a busy but small log that overwrites itself when full. The History tab in Task Scheduler fills in again.',
  U_WEVTUTIL)
I('LOG-CHANNELS', 'Lists every event log with whether it records, and flags a log that records attack activity and has been switched off.',
  'Nothing changes from the check itself. Switching a log back on from its row records new events from then on; what was not recorded while it was off cannot be recovered.',
  U_WEVTUTIL)
I('LOG-DNSCLIENT', 'Turns on the DNS client operational log, which records the names this PC looks up.',
  'A busy log that overwrites itself within minutes at its default size unless that size is raised. Anyone who can read the event logs can see which sites and servers the PC contacted.',
  U_WEVTUTIL)
I('LOG-USBDEVICES', 'Turns on the DriverFrameworks-UserMode operational log, which records devices whose driver runs in user mode being connected.',
  'Nothing visible changes: a small log fills as devices are connected and removed.',
  U_WEVTUTIL)
I('LOG-PRINTSVC', 'Turns on the PrintService operational log, which records printer drivers and printers being added and every print job.',
  'Nothing visible changes. The log holds who printed when and on which printer, and the names of the documents only where the policy "Allow job name in event logs" is on.',
  U_WEVTUTIL)
V('NET-DOTNETTLS', 'Makes .NET Framework apps, 64-bit and 32-bit, on both the 2.0 and 4.x runtimes, use the TLS versions and strong cryptography the operating system allows.',
  'Older .NET apps negotiate TLS 1.2 or 1.3 instead of the protocol they were built with. An app that talks to a server offering only TLS 1.0 or weak ciphers can stop connecting, and running apps pick up the change only after a restart.',
  U_DOTNETTLS)
V('NET-SMBNTLMBLOCK', 'Makes the SMB client refuse NTLM for outbound connections, so shares must authenticate with Kerberos.',
  'Shares on servers outside an Active Directory domain stop opening, which includes most NAS boxes and other PCs with local accounts. Specific servers can be allowed with the Block NTLM Server Exception List policy, and a single mapping can opt in with NET USE /BLOCKNTLM.',
  U_SMBNTLM)
V('PRIV-UIADESKTOP', 'Keeps programs with UIAccess from turning off the secure desktop for elevation prompts.',
  'Elevation prompts stay on the secure desktop even when a UIAccess program, such as a remote assistance tool, is running; a helper on the other end of such a tool cannot answer the prompt for the user. This is the Windows default.',
  U_UACSET)
V('NET-TLSKEYMIN', 'Makes TLS clients that use Schannel refuse Diffie-Hellman and RSA keys shorter than 2048 bits from servers.',
  'Connections to servers that still offer 1024-bit keys fail in apps that use Schannel (Edge and Chrome use their own TLS stacks for web pages). Unset, the minimum is 1024 bits.',
  U_TLSREG)
V('DATA-BLPINEXCEPT', 'Removes the policy that lets devices compliant with InstantGo or HSTI skip the BitLocker startup PIN.',
  'Where the BitLocker policy requires a startup PIN, devices that qualified for the exception ask for it at startup again. Where no PIN is required, nothing changes.',
  'https://learn.microsoft.com/en-us/windows/client-management/mdm/bitlocker-csp')
V('DATA-RECALLEXPORT', 'Keeps Recall snapshots from being exported.',
  'Recall does not offer to export snapshots. The policy is offered only to Enterprise and Education in the European Economic Area; elsewhere nothing changes. This is the default.',
  U_WINAICSP)
V('EXEC-EDGESSFILES', 'Stops users keeping downloads that Microsoft Defender SmartScreen warns about in Microsoft Edge.',
  'A download SmartScreen flags as unverified cannot be kept from the Edge downloads list. Edge applies the policy only on devices joined to a domain or Microsoft Entra ID, or enrolled in device management.',
  U_EDGEPOL + 'preventsmartscreenpromptoverrideforfiles')
V('EXEC-EDGEPUA', 'Turns on blocking of potentially unwanted app downloads by SmartScreen in Microsoft Edge.',
  'Edge blocks downloads that SmartScreen classes as potentially unwanted, such as bundled installers, and the user can no longer turn the setting off in Edge. Edge applies the policy only on managed devices.',
  U_EDGEPOL + 'smartscreenpuaenabled')
V('LOG-AUD-WFP', 'Audits connections that the Windows Filtering Platform blocked (Filtering Platform Connection, Failure).',
  'Every blocked connection writes event 5157 to the Security log, which can be many events a minute on a PC on a busy network; the log rolls over sooner unless it is made bigger.',
  U_AUDWFP)
V('AV-BRUTEFORCE', 'Sets Defender brute-force protection to block.',
  'An address that keeps failing to sign in to this PC over the network (RDP, SMB) is blocked for a while.',
  U_DEFCFGCSP, U_MPPREF119)
V('AV-REMOTEENC', 'Sets Defender remote encryption protection to block.',
  'A device that replaces files on this PC with encrypted copies over the network is blocked from connecting for a while.',
  U_DEFCFGCSP, U_MPPREF119)
V('AV-NISPARSERS', 'Makes network protection inspect every protocol it supports (TLS, HTTP, DNS, SSH, RDP, FTP, SMTP, UDP datagrams, inbound connections).',
  'These are the defaults. Inspection costs a little network throughput, and a site blocked by network protection is blocked whatever protocol reaches it.',
  U_MPPREF119, U_DEFCFGCSP)
V('RA-RDPLOCKDISC', 'Disconnects a remote session signed in with a password when it locks, instead of showing the remote lock screen.',
  'Locking a remote session ends the connection; the user signs in again to reconnect to the same session.',
  U_RDSCSP)
V('NET-NTLMV1SSO', 'Blocks single sign-on with credentials derived for NTLMv1 (BlockNtlmv1SSO = 1).',
  'Apps that sign in with NTLMv1 derived credentials, such as MS-CHAPv2 VPN and Wi-Fi connections on PCs without Credential Guard, ask for credentials or fail. From the October 2026 update this is the default when the value is not set.',
  U_KB5066470)
V('NET-NTLMSIGN', 'Removes the value that stops Windows from offering message signing on its NTLM connections (ClientAllowUnsignedNtlm = 1).',
  'Windows offers signing again, as it does by default since the update of November 10, 2026. Sign-in through a proxy, a single sign-on product or a device that sends incomplete NTLM messages can fail until its maker fixes it. A sign-in made after the change follows it.',
  U_KB5135557)
V('NET-NTLMSIGNSRV', 'Makes this PC refuse incoming NTLM sign-ins that are not signed (ServerRequireNtlmSign = 1).',
  'Clients and devices that do not offer NTLM signing can no longer reach shares or other services of this PC that use NTLM. On Windows 11 24H2 and later the events 4023 in the log Microsoft-Windows-NTLM/Operational show them beforehand. No restart is needed.',
  U_KB5135557)
U_RDPWARN = 'https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/understanding-security-warnings'
U_RDPFILEGP = 'https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/manage-rdp-file-security-settings-with-group-policy'
V('RA-RDPFILEWARN', 'Removes the value that brings back the old dialog for .rdp files (RedirectionWarningDialogVersion = 1).',
  'Opening an .rdp file shows who made it, and drives, clipboard and other devices are shared only after the user ticks them. Only a file signed with a certificate that the policy on trusted .rdp publishers names opens without the dialog.',
  U_RDPWARN)
V('RA-RDPUNSIGNED', 'Makes Remote Desktop Connection refuse .rdp files that are not signed by a publisher this PC trusts.',
  'An unsigned file, also one the user saved, ends with the message that the publisher has been blocked. Typing the name of the PC into Remote Desktop Connection still works. Files you hand out have to be signed (rdpsign.exe).',
  U_RDPFILEGP)
V('PRIV-MSIREPAIR', 'Removes the value that takes away the administrator prompt for repairs of installed programs (DisableLUAInRepair = 1).',
  'A program that repairs itself when a user starts it can show a prompt for administrator credentials when its package runs a step with elevated rights. Its maker solves that, or the list of exempted products (SecureRepairPolicy = 2 with the key SecureRepairAllowlist, on older updates SecureRepairWhitelist).',
  'https://support.microsoft.com/help/5043080', 'https://support.microsoft.com/en-us/servicing/os/windows/docs/2025/08/unexpected-uac-prompts-when-running-msi-repair-operations-after-installing-the-august-2025-windows-s')
V('NET-TDI', 'Removes a value that lets network transport drivers through that never registered with Windows.',
  'Sockets of software with such an old driver stop working. Event 16003 of AFD in the System log names the driver, once per start of Windows.',
  'https://support.microsoft.com/help/5106257')
V('EXEC-REMOTEICON', 'Removes two policy values: one lets Explorer load icons from other PCs, the other lets dropped or pasted files be written outside the chosen folder.',
  'Shortcuts and folders on servers that are neither in the intranet nor in the trusted zone show standard icons and names. Access to the files does not change.',
  'https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/06/custom-folder-icons-or-localized-folder-names-might-not-appear-after-installing-the-june-2026-window')
V('PLAT-CLFS', 'Removes the policy value that stops Windows from checking common log files before it reads them.',
  'A program that moves such a log file from one PC to another cannot open it until an administrator runs fsutil clfs authenticate. Opening large log files reads them once in full.',
  'https://support.microsoft.com/help/5056852')
V('EXEC-MSIXSS', 'Removes the policy value that lets app packages from the internet install without a SmartScreen check.',
  'Installing a package from a web page sends its address to SmartScreen, which can warn or block. Packages from the Microsoft Store and from this PC are not affected.',
  'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-applicationmanagement')
V('EXEC-BATCHLOCK', 'Keeps a batch file locked while the command prompt runs it.',
  'A batch file that changes or deletes itself while it runs, as some installers and updaters do at their end, reports that the file is in use.',
  'https://support.microsoft.com/help/5083631')
V('NET-NTLMLOG', 'Removes the value that stops Windows from logging NTLM sign-ins in detail.',
  'The log Microsoft-Windows-NTLM/Operational fills with one event for each NTLM sign-in. Nothing else changes.',
  'https://support.microsoft.com/en-us/servicing/os/windows/2025/07/overview-of-ntlm-auditing-enhancements-in-windows-11-version-24h2-and-windows-server-2025')
V('NET-IPPCERT', 'Makes Windows refuse IPP printers whose TLS certificate is unknown, expired, for another name or for another use.',
  'Most network printers come with a certificate they signed themselves. Printing to them over IPPS fails until each has a certificate from an authority this PC trusts, issued for the name it is reached by.',
  U_PRINTERSCSP)
I('PLAT-WINRETRUST', 'Makes the Windows recovery environment ask for the BitLocker recovery key before it can open the Windows drive.',
  'Startup Repair, Quick Machine Recovery, Reset this PC and a wipe started by a management service wait for the recovery key or fail. Without the key at hand, a PC that does not start cannot be repaired this way.')
V('UPD-PAUSED', 'Looks for a pause of Windows Update, made in Settings or by policy.',
  'Read-only. Resuming in Settings, Windows Update installs what was held back, which can need a restart.',
  'https://learn.microsoft.com/en-us/windows/deployment/update/waas-configure-wufb')
V('NET-IPPS', 'Allows only IPP printers that support IPPS (IPP over TLS) to be installed.',
  'Adding an IPP printer that does not support IPPS fails. The policy page says nothing about printers installed before. A related policy, Configure IPP TLS certificate policy, decides whether certificate errors of an IPPS printer are ignored, which they are by default.',
  U_PRINTERSCSP)
I('NET-WPRANK', 'Makes Windows prefer the Microsoft IPP Class Driver for printers that support IPP (Windows Ready Print driver ranking).',
  'Printers that support IPP, over the network or USB, get the Microsoft class driver when they are added instead of a driver of their maker; options only that driver offers are not available. This is the default.',
  U_PRINTERSCSP)
V('NET-WPP', 'Reports whether the policy that turns on Windows protected print mode is set.',
  'Read-only. Turning the mode on uninstalls printers that use third-party drivers, deletes those drivers from the driver store and blocks new ones, so only printers that work with the inbox modern print stack (Mopria certified) keep printing.',
  U_WPP)
V('NET-RPCEPAUTH', 'Makes RPC clients authenticate to the endpoint mapper when the call they make carries credentials.',
  'Nothing changes on a modern network; only Windows NT4 endpoint mappers cannot process it. The setting takes effect after a restart.',
  U_RPCCSP)
V('AV-THREATACTIONS', 'Reports the actions Defender takes on threats by severity, and on single threats, where they are set.',
  'Read-only. Allow (6) and None (11) cannot be set while Tamper Protection is on. A threat allowed with Allow on device in Windows Security is listed for review: removing it lets Defender quarantine that file again.',
  U_MPPREF119, U_DEFCFGCSP)
V('CRED-RESTRICTDELEG', 'Reports whether credentials are kept from remote servers (Restrict delegation of credentials to remote servers).',
  'Read-only. With the policy on, connections to servers that support neither Restricted Admin nor Remote Credential Guard fail. Palisade does not write it because only you know which servers this PC connects to and which mode they support.',
  U_CREDSSPCSP)
V('NET-KERBARMOR', 'Makes the Kerberos client ask for claims, compound authentication and armoring (EnableCbacAndArmor = 1).',
  'Nothing changes with domain controllers that do not support armoring; those that do armor the requests of this PC. Applies to PCs joined to a domain.',
  U_KERBCSP)
V('PLAT-SECSVC', 'Compares the VBS security services that are configured with those that run.',
  'Read-only. A service that is configured but not running needs firmware, hardware or driver support it does not have; Windows Security, Device security says what is missing.',
  U_HVCI120)
V('EXEC-WSLKERNEL', 'Stops WSL users from setting their own Linux kernel, kernel command line or kernel debugging, and from opening the WSL debug shell.',
  'Developers who build or test their own kernel cannot use it in WSL; distributions run on the kernel Microsoft ships. Applies to WSL from the Microsoft Store.',
  U_WSLPOL)
V('EXEC-EDGEEXT', 'Stops Microsoft Edge from installing extensions that other software adds through the registry or a preference file, and turns off developer mode for extensions.',
  'An extension that a program adds to Edge on its own is not installed; some security and password-manager suites add theirs that way and need it from the Edge store or by policy instead. Nobody can load an unpacked extension from a folder. Edge reads the first policy when it starts.',
  U_EDGEPOL + 'blockexternalextensions', U_EDGEPOL + 'extensiondevelopermodesettings')
V('EXEC-CHROMEEXT', 'Stops Google Chrome from installing extensions that other software adds through the registry or a preference file, and turns off developer mode for extensions.',
  'An extension that a program adds to Chrome on its own is not installed; it has to come from the Chrome Web Store or a policy instead. Nobody can load an unpacked extension from a folder. Chrome reads the first policy when it starts.',
  U_CHROMEPOL + 'BlockExternalExtensions.yaml', U_CHROMEPOL + 'ExtensionDeveloperModeSettings.yaml')
V('EXEC-WSLLEGACY', 'Allows only WSL from the Microsoft Store to run, and only WSL 2 distributions.',
  'A distribution set to WSL 1 does not start until it is converted to WSL 2. The WSL that is part of Windows does not start, so without WSL from the Microsoft Store no distribution starts at all.',
  U_WSLPOL)
V('EXEC-WSLCONFIG', 'Stops WSL users from changing the networking mode, the Hyper-V firewall, nested virtualization or the system distribution in .wslconfig.',
  'WSL keeps its default networking and firewall whatever .wslconfig says, and nothing runs virtual machines inside WSL, which some Docker setups and Android emulators need. Applies to WSL from the Microsoft Store.',
  U_WSLPOL)
V('EXEC-SANDBOXVGPU', 'Stops Windows Sandbox from sharing the graphics card of the PC (AllowVGPU = 0).',
  'Graphics in the sandbox are drawn in software: slower, and some 3D programs do not run. Takes effect the next time Windows Sandbox starts.',
  U_SANDBOXCSP)
V('CRED-NETCREDS', 'Stops Credential Manager from saving passwords for network resources and other sign-ins that the domain account does not cover.',
  'Users type the password each time they connect to a Microsoft account service or a network resource their domain account cannot reach. The setting takes effect after a restart.',
  U_DOMAINCREDS)
V('ACCT-SECQUESTIONS', 'Stops local accounts from setting up or using security questions to reset a forgotten password.',
  'A user who forgets a local account password needs another administrator or a password reset disk; Microsoft accounts and domain accounts are not affected.',
  U_CREDUI)
V('ACCT-NETSELECTUI', 'Hides the network selection button on the sign-in screen.',
  'The PC cannot be moved to another network until someone signs in, so a first sign-in that needs a new Wi-Fi network has to use a cable or a network the PC already knows.',
  U_WINLOGON)
V('DATA-CLIPSYNC', 'Turns off clipboard sync across devices and locks the setting.',
  'What users copy is no longer shared with their other devices, and the sync option in Settings > System > Clipboard is unavailable. Local clipboard history is a separate setting and keeps working.',
  U_PRIVACY)
I('FW-PUBLICSHIELD', 'Makes the firewall ignore every inbound allow rule while the PC is on a network marked Public, and keeps it on and blocking there.',
  'On public networks nothing can connect in, including apps you allowed before: Remote Desktop, file and printer sharing, casting, game hosting and local development servers. Outbound connections and their replies work as usual, and Private and Domain networks are not affected.',
  U_FWPROFILE)
V('PLAT-BLPIN', 'Checks that the OS drive has a BitLocker protector that needs a startup PIN together with the TPM.',
  'Read-only. Adding a PIN means typing it before Windows starts on every boot, so restarts after updates wait at the PIN screen unless Network Unlock is set up. A startup PIN is allowed only after the Require additional authentication at startup policy permits it.',
  U_BLCOUNTER)
I('EXEC-WMIC', 'Removes the WMIC capability, so wmic.exe is no longer on the PC.',
  'Old scripts, installers and some hardware vendor tools call wmic.exe and fail without it. On Windows 11 24H2 and later it cannot be added back.')
I('UPD-EOLSOFT', 'Compares installed programs and Store apps with a list of products whose security updates have ended.',
  'Read-only here. Removing an old runtime or Office version stops the programs that need it until they are moved to a supported one.')
I('EXEC-STOREAPPS', 'Lists Store packages with how each was signed, and reports sideloaded, unsigned and developer-mode ones.',
  'Read-only here. Removing an app deletes the data it keeps for every user; Palisade cannot put the app back.')
V('EXEC-VBSCRIPT', 'Removes the VBScript feature on demand, so vbscript.dll is no longer available to scripts, installers or apps.',
  '.vbs files and legacy HTA or web content stop running, installers that use VBScript custom actions can fail, and Office VBA projects that reference VBScript (for example its RegExp object) can show errors. Adding it back from Optional features needs Windows Update or a feature source.',
  U_VBSDEP)

# ---- 1.20 additions (Windows 10 lists, sources checked 2026-12-11)
U_SECOPT = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/'
I('NET-SMBSPN', 'Makes the SMB server check the service name a client authenticated to against the names of this PC, which stops relayed sessions.',
  'A client that reaches this PC under a name the PC does not know, such as a DNS alias, is refused until the alias is added to the allowed server names.',
  U_SECOPT + 'microsoft-network-server-server-spn-target-name-validation-level')
I('NET-NULLPIPES', 'Empties the list of named pipes that anonymous callers may open over SMB.',
  'A service that expects anonymous callers on its pipe, which is rare outside domain controllers and old print or backup servers, refuses them.',
  U_SECOPT + 'network-access-named-pipes-that-can-be-accessed-anonymously')
I('NET-FORCEGUEST', 'Keeps the Classic sharing model, in which a network logon with a local account uses that account and not Guest.',
  'None on a default PC, which already uses Classic. Where Guest only was set on purpose, callers now need an account of their own on this PC to reach its shares.',
  U_SECOPT + 'network-access-sharing-and-security-model-for-local-accounts')
V('CRED-PKU2U', 'Stops this PC from accepting PKU2U authentication with online identities.',
  'Connections to PCs joined to Microsoft Entra ID that use online identities stop working, Remote Desktop from a hybrid-joined server included, and so does failover clustering. PCs only in a domain notice nothing; PCs in a workgroup that share files under a Microsoft account may have to sign in with a local account.',
  U_SECOPT + 'network-security-allow-pku2u-authentication-requests-to-this-computer-to-use-online-identities')
I('ACCT-CAD', 'Requires Ctrl+Alt+Del on the sign-in screen before the password is entered.',
  'Everyone presses Ctrl+Alt+Del before signing in or unlocking. Remote Desktop clients send it with Ctrl+Alt+End; on a tablet the Windows key plus Power does it.',
  U_SECOPT + 'interactive-logon-do-not-require-ctrl-alt-del')
V('LOG-PSTRANSCRIPT', 'Turns on PowerShell transcription, which writes each session with its commands and output to a text file.',
  'Every PowerShell session, including those of scripts and installers, writes a transcript into the Documents folder of the user who runs it; the files keep growing, and anything typed at a prompt, passwords included, ends up in them. Where Controlled folder access is on, Defender blocks those writes (event 1123, with a notification) and no transcript is kept until an output directory outside the protected folders is set.',
  'https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings')
V('AV-EMAILSCAN', 'Lets Defender scan inside DBX, MBX and MIME mail files during scheduled and on-demand scans.',
  'Those scans take longer where such files are kept; real-time protection is unchanged. Threats found inside old PST files are reported but cannot be removed from them.',
  'https://learn.microsoft.com/en-us/defender-endpoint/configure-advanced-scan-types-microsoft-defender-antivirus')
I('NET-RRAS', 'Stops and disables the Routing and Remote Access service.',
  'A PC set up as a VPN or dial-in server, or as a router between networks, stops doing that. Internet Connection Sharing and VPN connections made from this PC are separate and keep working.')
I('EXEC-IE11', 'Sets the policy that disables Internet Explorer 11 as a standalone browser and opens Microsoft Edge in its place.',
  'Shortcuts and programs that start iexplore.exe open Microsoft Edge instead. Sites that need Internet Explorer keep working in Edge IE mode, which this policy does not affect.',
  'https://learn.microsoft.com/en-us/lifecycle/faq/internet-explorer-microsoft-edge')
I('EXEC-EXPLORERPROT', 'Keeps Data Execution Prevention, heap corruption termination and shell protocol protected mode on for File Explorer.',
  'None on a default PC, which has all three on. A very old shell extension that needs them off makes File Explorer close instead of running on.',
  'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-fileexplorer')
V('CRED-RESTRICTEDADMIN', 'Checks that this PC does not accept Restricted Admin and Remote Credential Guard logons unless they are wanted.',
  'Read-only. Removing the value stops Remote Credential Guard and Restricted Admin connections to this PC; normal Remote Desktop sign-in with a password keeps working.',
  'https://learn.microsoft.com/en-us/windows/security/identity-protection/remote-credential-guard')
I('CRED-LSADUMP', 'Looks for crash reporting and silent process exit settings that write a memory dump of lsass.exe.',
  'Read-only. Deleting these keys stops the dumps; dump files already written stay where they are until deleted.')
V('PERS-USERTOOLS', 'Removes the policy values that keep the user from starting Task Manager and the registry editor (DisableTaskMgr, DisableRegistryTools).',
  'Both programs start again for this user. On a kiosk or a school PC that is what whoever manages it wanted to prevent, so leave the values there. Where malware set them, look for the program that did it before you rely on this fix.',
  U_CADCSP, U_REGEDITCSP)
I('PERS-DRIFT', 'Compares each setting Palisade changed on this PC, as read back after the change, with its state now.',
  'Read-only. Applying a setting again that Group Policy or MDM manages lasts only until the policy is applied again (when it changes, or with gpupdate /force); change it there instead.')
I('PRIV-SECLOGON', 'Stops and disables the Secondary Logon service.',
  'Run as different user, runas.exe and programs that start a part of themselves under another account stop working. Run as administrator (UAC) uses another service and keeps working.',
  'https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server')

# ---- running and persistence (all read-only; changes happen on the Persistence tab)
I('PERS-IFEO', 'Looks for Image File Execution Options Debugger and SilentProcessExit MonitorProcess values.',
  'Read-only. Removing a value that a debugger, accessibility aid or compatibility shim set breaks that tool.')
U_ADMXLOGON = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-logon'
U_ADMXEXPLORER = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-windowsexplorer'
U_ADMXREMOVABLE = 'https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-removablestorage'
I('LOCK-RUNLIST', 'Makes Explorer ignore the Run keys of the computer and of the user at sign-in.',
  'Programs that start from a Run key no longer start by themselves: OneDrive, the Windows Security tray icon, updaters, sync clients and most tray programs. They still work when started by hand, and services, scheduled tasks and the Startup folder keep running.',
  U_ADMXLOGON)
I('LOCK-RUNONCE', 'Makes Windows ignore the RunOnce keys of the computer and of the user.',
  'Setup programs, drivers and updates that register a step to run once after a restart never run that step, so the installation stays unfinished. Turn the lock off while installing software.',
  U_ADMXLOGON)
V('LOCK-SHELLEXT', 'Makes Explorer run only the shell extensions that are on the approved list of the computer or of the user.',
  'Context menu entries, icon overlays and property pages of software that is not on an approved list are no longer shown. A program can still add an extension to the approved list of its own user.',
  U_ADMXEXPLORER)
I('LOCK-OFFICEADDINS', 'Makes Word, Excel and PowerPoint load an add-in only when it is signed by a publisher on the trusted list, and block the others without asking.',
  'Unsigned add-ins, and add-ins whose publisher is not trusted on this PC, are disabled, and users are not offered to enable them. In-house add-ins need to be signed and their certificate trusted first.')
V('LOCK-WSL', 'Turns WSL off with its policy, so no Linux distribution starts.',
  'Every WSL distribution stops starting, and with it Docker Desktop on the WSL engine and remote development in WSL, until the lock is turned off. Applies to WSL from the Microsoft Store.',
  U_WSLPOL)
V('LOCK-USBEXEC', 'Denies execute access on removable disks, so programs there can be copied and not started.',
  'Portable programs and installers on USB drives and memory cards do not start until they are copied to the PC. The change applies after a restart.',
  U_ADMXREMOVABLE)
V('LOCK-USBALL', 'Denies all read and write access to removable storage of every class.',
  'USB drives, memory cards, CD and DVD drives and phones in file transfer mode cannot be used on this PC. The change applies after a restart.',
  U_ADMXREMOVABLE)
I('PERS-ACCESSIBILITY', 'Checks that sethc, utilman, osk, narrator, magnify and similar binaries are the genuine Microsoft files.',
  'Read-only. Repairing a replaced binary (sfc /scannow) restores the real accessibility tool.')
I('PERS-WINLOGON', 'Checks the Winlogon Shell, Userinit and Notify values, the other Winlogon start values, a shell set by policy, credential providers and Group Policy extensions.',
  'Read-only. Kiosk and thin-client setups sometimes replace the shell on purpose, and sign-in products add credential providers; removing theirs changes what starts at sign-in or how people sign in.')
I('PERS-APPINIT', 'Checks AppInit_DLLs and AppCertDlls.',
  'Read-only. A few legacy security or DRM products use these; clearing them disables that product\'s hooks.')
I('PERS-LSA', 'Lists LSA authentication, security and notification packages and password filters.',
  'Read-only. Removing a vendor password filter or SSO package breaks password sync or sign-in for that product.')
I('PERS-WMI', 'Lists WMI event subscriptions that run commands or scripts.',
  'Read-only. Some management agents (Configuration Manager, OEM tools) use WMI subscriptions, and removing theirs stops that function.')
I('PERS-RUNKEYS', 'Reviews Run, RunOnce and Startup folder entries.',
  'Read-only here. Disabling an entry on the Persistence tab stops that program from starting at sign-in (tray apps, sync clients, updaters).')
I('PERS-ASEP', 'Reads the places where Windows starts a program or loads a DLL by itself, and lists what is there beyond the content of a default Windows.',
  'Read-only here. Removing a value that monitoring software, a shell add-on or a kiosk setup put there switches that function off until the value is restored from the journal. Entries that belong to an installed product are removed by uninstalling it.')
I('PERS-TASKS', 'Reviews scheduled tasks for hidden, encoded or living-off-the-land actions, and looks for tasks registered without a security descriptor, which Task Scheduler does not list.',
  'Read-only here. Disabling a vendor task stops its updates or maintenance.')
I('PERS-SERVICES', 'Reviews services and svchost ServiceDll values.',
  'Read-only here. Disabling a service stops whatever depends on it, possibly from the next boot.')
I('PERS-DRIVERS', 'Reviews kernel drivers for missing or untrusted signatures and user-writable paths.',
  'Read-only here. Removing a driver disables its hardware or software (VPN, anti-cheat, backup filters) and can affect startup for boot drivers.')
I('PERS-NETSH', 'Lists netsh helper DLLs beyond the Windows defaults.',
  'Read-only. Some VPN and networking products register helpers, and removing one breaks their netsh commands.')
I('PERS-PRINT', 'Checks print monitors and print processors for Microsoft signatures.',
  'Read-only. Printer vendors install their own monitors, and removing one breaks printing to that printer.')
I('PERS-TIMEPROV', 'Checks W32Time time provider DLLs for Microsoft signatures.',
  'Read-only. Some time-sync and GPS products add providers, and removing them stops that sync.')
I('PERS-BOOTEXEC', 'Checks the Session Manager BootExecute value.',
  'Read-only. Disk checks and some backup or defrag tools add boot-time entries on purpose.')
I('PERS-ROOTCA', 'Lists trusted root certificates that are not part of Microsoft\'s root program.',
  'Read-only. Corporate TLS inspection, VPN and developer tools add roots, and removing one breaks HTTPS for that tool.')
I('PERS-COM', 'Lists per-user COM registrations that override machine-wide ones.',
  'Read-only. OneDrive, Teams and other per-user apps register these, and removing one breaks that app\'s integration.')
I('PERS-BITS', 'Lists the BITS transfer jobs and flags one that starts a program when it ends, or downloads a program into a folder users can write.',
  'Read-only. Windows Update, Edge and other updaters keep BITS jobs; cancelling one of theirs only delays an update, which they start again.')
I('PERS-PSPROFILE', 'Lists the PowerShell profile scripts and flags one that runs for every account or holds commands of the kind malware uses.',
  'Read-only. Developers keep settings and functions in their profiles; deleting one takes them away from every session.')
I('PERS-SHORTCUTS', 'Flags shortcuts that start a script host with malware-like commands, or a browser with an extension from a folder or open to remote debugging.',
  'Read-only. A shortcut that a tool made on purpose with such switches stops working when it is deleted.')
I('PERS-BROWSEREXT', 'Lists browser extensions forced in by policy or the registry, or loaded unpacked from a folder.',
  'Removing a forced extension\'s policy value lets users remove it from the browser; one your organization forces in comes back when Group Policy is applied again.')
I('PERS-PORTPROXY', 'Lists the port forwarding rules of netsh interface portproxy.',
  'Removing a rule stops the forwarding once the IP Helper service restarts: a tool that relies on it (WSL port forwarding scripts, some lab setups) no longer reaches its target.')
I('PERS-HIDDENACCT', 'Lists local accounts hidden from the sign-in screen or with a name ending in $.',
  'Removing the hiding value shows the account on the sign-in screen again; it changes nothing else about the account.')
I('PERS-REMOTE', 'Lists SSH keys that sign in without a password, the shell and the ForceCommand of the SSH server, the DLL of the Remote Desktop service and shadowing without consent.',
  'Putting the Remote Desktop DLL back to termsrv.dll ends RDP Wrapper\'s several sessions at once after the service restarts; asking before shadowing makes helpdesk tools wait for the user\'s yes.')
I('PERS-ADS', 'Lists alternate data streams and hidden program files in the folders where malware drops its files.',
  'Read-only. A few programs keep data of their own in streams (sync clients, older security tools); removing theirs makes them build it again.')
I('PERS-OFFICE', 'Lists what Office loads at start from its STARTUP and XLSTART folders, macros in Normal.dotm and Outlook, and Trust Center values that let macros in.',
  'Putting a Trust Center value back makes Office ask about macros again, or refuse programs that write macros into documents (some add-ins and document generators do).')
I('PERS-EARLYBOOT', 'Lists Windows Setup scripts, the scripts Reset this PC runs, the program the firmware hands Windows, Safe Mode services of unsigned programs, the Safe Mode shell and files set to replace Windows files at restart.',
  'Read-only, except putting the Safe Mode shell back to cmd.exe. PC makers leave Setup scripts and WPBT programs on purpose; removing theirs takes away their tools.')
I('PERS-EVASION', 'Flags .NET event tracing switched off, AMSI providers that are not signed, code integrity policies, and persistent network filters that block a security product.',
  'Turning .NET event tracing back on lets security tools see .NET programs again; nothing a user does changes. An App Control policy your organization deploys is meant to be there. Removing a network filter lets the security product report again.')
I('PERS-DLLHIJACK', 'Flags DLLs that Windows does not ship, found where a Windows service or program loads them by name.',
  'Read-only. Deleting such a file stops what it does inside the service at the next start of that service.')
I('PERS-PIPES', 'Flags named pipes open now under the default names of attack tools.',
  'Read-only. A red-team exercise or a security product test may open such pipes on purpose.')
I('PERS-MASQUERADE', 'Flags processes named like Windows programs that run from another folder, are one letter away from one, or were started by the wrong parent.',
  'Read-only. Ending such a process from its row stops it until whatever started it starts it again.')
I('PERS-REGHIDE', 'Walks the registry for values that hold a program or a script and for names regedit cannot show.',
  'Removing a value takes away the code it held; the command that started it stays until it is removed too, and fails from then on.')
I('PERS-VULNDRV', 'Looks every installed driver up in the LOLDrivers list of known vulnerable and malicious drivers, by its file hash and its Authenticode hash.',
  'Read-only. Removing such a driver stops the program that installed it (fan, RGB and overclocking tools, older anti-cheat) from working until it is updated.')
I('PERS-ROOTKIT', 'Compares process lists read two ways, network connections with the processes, running drivers with their files, and the options the kernel started with, and looks for the configuration key of r77.',
  'Read-only. A process that starts or ends while the lists are read is read twice to rule that out, so the cross-checks make the scan a few seconds longer.')
I('LOG-CLEARED', 'Lists the times an event log was cleared, from event 1102 in the Security log and 104 in the System log.',
  'Read-only. Reading the Security log needs an elevated Palisade; the events stay until the log overwrites them, so an old clearing may be gone from the list.')
I('PERS-POLICY', 'Looks for policy values that weaken Defender, updates, SmartScreen or logging.',
  'Read-only here. Values set by your organization\'s management are intentional; values left behind by debloat scripts usually are not.')
I('PERS-UNATTEND', 'Looks for unattend and sysprep answer files that contain credentials.',
  'Read-only. Deleting the files after setup is safe; change any password found in them.')
I('PERS-LISTENERS', 'Lists non-Microsoft processes that listen on all network interfaces.',
  'Read-only. Blocking or stopping a listener breaks what it serves (sync, game or dev servers, remote tools).')


# ================================================================ Microsoft Security Baseline (generated MSB-* checks)
IE_TAIL = ('This applies to sites opened in Microsoft Edge IE mode, which honors Internet Explorer zone and Protected Mode policies; '
           'the stand-alone IE11 app is retired.')
ZONE_ACTION = {'0': 'Enable', '1': 'Prompt', '3': 'Disable'}
IE_NOT_IEMODE = r'Launch Via COM Automation|Internet Explorer Processes explorer\.exe'  # IE11 COM automation and File Explorer feature controls
IE_RULES = [
    (r'Launch Via COM Automation', 'Scripts and programs can no longer start Internet Explorer 11 through COM automation (InternetExplorer.Application), so old automation that drives IE fails.'),
    (r'SmartScreen Filter scan', 'Pages in that zone are checked by SmartScreen, which can block known malicious sites and downloads.'),
    (r'SmartScreen', 'Users cannot click through or switch off SmartScreen warnings for pages and downloads in IE mode.'),
    (r'Security Zones: Do not allow users to add/delete sites', 'Users cannot add sites to the Trusted or Local intranet zones themselves; an admin must define zone sites by policy.'),
    (r'Security Zones: (Do not allow users to change policies|Use only machine settings)', 'Users cannot change zone security levels, and per-user zone settings are ignored in favor of the machine policy.'),
    (r'certificate errors', 'Users cannot click through certificate errors in IE mode, so sites with invalid certificates do not open.'),
    (r'certificate address mismatch', 'Users are warned when a certificate does not match the site name.'),
    (r'server certificate revocation', 'Pages whose certificate revocation cannot be checked, for example when CRL servers are unreachable, can load slowly or show warnings.'),
    (r'signature is invalid|signatures on downloaded programs', 'Programs downloaded in IE mode with a missing or broken signature are blocked from running or installing.'),
    (r'Enhanced Protected Mode|64-bit tab processes|ActiveX controls to run in Protected Mode', 'Older add-ons and ActiveX controls that do not support Enhanced Protected Mode or 64-bit tabs no longer load in IE mode.'),
    (r'Turn off encryption support', 'IE mode only negotiates TLS 1.1 and TLS 1.2, so old intranet servers limited to SSL or TLS 1.0 cannot be reached in IE mode.'),
    (r'fallback to SSL 3\.0', 'IE mode no longer falls back to SSL 3.0 when a secure connection fails.'),
    (r'Crash Detection', 'IE mode stops detecting add-ons that crash and no longer offers to disable them.'),
    (r'Security Settings Check', 'Users are warned when Internet Explorer security settings are at risky levels.'),
    (r'auto-complete feature for user names and passwords', 'IE mode no longer offers to save or fill in user names and passwords on forms.'),
    (r'Include all network paths \(UNCs\)', 'Network paths (\\\\server\\share) are no longer placed in the Local intranet zone automatically, so files opened from shares can get Internet-zone prompts.'),
    (r'Java', 'Java applets cannot run in that zone.'),
    (r'antimalware programs against ActiveX', 'ActiveX controls are scanned by antimalware before they run, which can stop a control that antivirus flags.'),
    (r'ActiveX|TDC', 'Sites in IE mode that rely on ActiveX controls in that zone cannot install or run them, or users see more prompts.'),
    (r'Restricted Sites Zone', 'Only sites you place in the Restricted sites zone are affected; they lose scripting, downloads, ActiveX and similar capabilities.'),
    (r'Logon options', 'Internet-zone sites in IE mode prompt for credentials instead of signing in automatically with the Windows account.'),
    (r'Security Features: ', 'An Internet Explorer security feature is turned on for the named process (Internet Explorer or File Explorer); legacy pages that depend on the blocked behavior stop working.'),
    (r'Turn on Protected Mode|Pop-up Blocker|Cross-Site Scripting Filter|potentially unsafe files', 'Legacy sites in IE mode show more prompts or have pop-ups and unsafe content blocked.'),
    (r'Internet Zone: ', 'Internet-zone pages in IE mode lose the capability this setting describes; only legacy sites that depend on it notice.'),
]

DEF_SAME = {  # Defender policy value -> curated check with the same effect
    'PUAProtection': 'AV-PUA', 'DisableBlockAtFirstSeen': 'AV-BAFS', 'EnableNetworkProtection': 'AV-NETPROT',
    'MpBafsExtendedTimeout': 'AV-CLOUDTIMEOUT', 'MpCloudBlockLevel': 'AV-CLOUDLEVEL', 'DisableIOAVProtection': 'AV-IOAV',
    'DisableBehaviorMonitoring': 'AV-BEHAV', 'DisableScriptScanning': 'AV-SCRIPT', 'SpynetReporting': 'AV-MAPS',
}
REG_SAME = {  # baseline registry value -> curated check with the same effect
    ('LANMANWORKSTATION', 'REQUIRESECURITYSIGNATURE'): 'NET-SMBSIGNCLI', ('LANMANSERVER', 'REQUIRESECURITYSIGNATURE'): 'NET-SMBSIGNSRV',
    ('', 'SMB1'): 'NET-SMB1SRV', ('', 'ENABLENETBIOS'): 'NET-NBTNS', ('', 'DISABLEAUTOMATICRESTARTSIGNON'): 'CRED-ARSO',
    ('', 'ENABLESMARTSCREEN'): 'EXEC-SMARTSCREEN', ('', 'SHELLSMARTSCREENLEVEL'): 'EXEC-SMARTSCREENBLOCK',
}
RIGHTS = {  # privilege -> (what the right allows, what removing it from others breaks)
    'SeTrustedCredManAccessPrivilege': ('Lets a process act as a trusted caller of Credential Manager, used only by Winlogon for credential backup and restore.', ''),
    'SeNetworkLogonRight': ('Decides who may connect to this PC over the network: file shares, remote management and named pipes.', 'they can no longer open shares or manage this PC over the network'),
    'SeTcbPrivilege': ('Lets a process act as part of the operating system and impersonate any user without credentials.', ''),
    'SeInteractiveLogonRight': ('Decides who may sign in at the keyboard of this PC.', 'they can no longer sign in locally'),
    'SeBackupPrivilege': ('Lets an account read any file for backup, bypassing file permissions.', 'backup software running under those accounts may fail'),
    'SeCreatePagefilePrivilege': ('Lets an account create or resize the page file.', ''),
    'SeCreateTokenPrivilege': ('Lets a process create access tokens from scratch.', ''),
    'SeCreateGlobalPrivilege': ('Lets an account create global objects visible to all sessions.', 'apps running under those accounts that create global objects fail'),
    'SeCreatePermanentPrivilege': ('Lets a process create permanent kernel objects.', ''),
    'SeDebugPrivilege': ('Lets an account debug any process, including LSASS, which also allows reading credentials from memory.', 'they can no longer debug processes they do not own'),
    'SeEnableDelegationPrivilege': ('Lets an account mark users and computers as trusted for Kerberos delegation.', ''),
    'SeRemoteShutdownPrivilege': ('Lets an account shut this PC down remotely.', 'they can no longer restart this PC remotely'),
    'SeImpersonatePrivilege': ('Lets a service impersonate a client after authentication.', 'services running under those accounts lose impersonation'),
    'SeLoadDriverPrivilege': ('Lets an account load and unload kernel drivers.', 'they can no longer install drivers'),
    'SeLockMemoryPrivilege': ('Lets a process lock pages in physical memory.', 'database servers configured to use locked pages lose that tuning'),
    'SeSecurityPrivilege': ('Lets an account manage auditing and read or clear the Security log.', 'they can no longer read or manage the Security log'),
    'SeSystemEnvironmentPrivilege': ('Lets an account change firmware (UEFI) variables.', ''),
    'SeManageVolumePrivilege': ('Lets an account run volume maintenance, which also enables instant file initialization.', 'database service accounts lose instant file initialization'),
    'SeProfileSingleProcessPrivilege': ('Lets an account profile the performance of a single process.', ''),
    'SeRestorePrivilege': ('Lets an account write any file during restore, bypassing file permissions.', 'restore jobs under those accounts may fail'),
    'SeTakeOwnershipPrivilege': ('Lets an account take ownership of any file or object.', ''),
}


def _same(cid, prefix):
    n = NOTES[cid]
    return dict(n, does=prefix + n['does'][0].lower() + n['does'][1:])


def _ie(it):
    name = it['Name'][len('Internet Explorer: '):]
    m = re.match(r'Internet Control Panel: Security Page: (.+?): (.+)$', name)
    if (m and it['RecommendedValue'] in ZONE_ACTION and m.group(1) != 'Intranet Sites'
            and not re.search(r'Java permissions|Logon options|antimalware programs', m.group(2))):
        does = 'Sets the Internet Explorer zone policy "%s" to %s in the %s.' % (m.group(2), ZONE_ACTION[it['RecommendedValue']], m.group(1))
    else:
        does = 'Sets the Internet Explorer policy "%s" to the Microsoft Security Baseline value.' % name
    for pat, eff in IE_RULES:
        if re.search(pat, name):
            if re.search(IE_NOT_IEMODE, name):
                return {'does': does, 'effects': eff, 'effBasis': INFERENCE, 'effRefs': [U_IELIFE]}
            return {'does': does, 'effects': eff + ' ' + IE_TAIL, 'effBasis': VERIFIED, 'effRefs': [U_IEMODE, U_IELIFE]}
    return None


def _right(it, check):
    data = check.get('data') or {}
    priv = data.get('priv') or it['MethodArgument']
    what, loss = RIGHTS.get(priv, ('', ''))
    if not what:
        return None
    exp, dflt = data.get('expected') or [], data.get('default') or []
    if priv in ('SeDenyNetworkLogonRight', 'SeDenyRemoteInteractiveLogonRight'):
        return None
    removed = [d for d in dflt if d.lower() not in {e.lower() for e in exp}]
    since = data.get('since') or {}
    if removed and loss:
        eff = 'Read-only in Palisade. Compared with the Windows default, %s lose this right if it is applied by Group Policy, so %s.' % (', '.join(removed), loss)
    elif removed:
        eff = 'Read-only in Palisade. Compared with the Windows default, %s lose this right if it is applied by Group Policy; little software depends on that.' % ', '.join(removed)
    elif since:
        eff = 'Read-only in Palisade. This is the default assignment of current Windows 11, where %s holds the right too; older releases do not have that account and are not asked for it. It only matters if software or an admin granted the right to others.' % ', '.join(since)
    else:
        eff = 'Read-only in Palisade. This matches the Windows default assignment, so it only matters if software or an admin granted the right to others.'
    return {'does': what, 'effects': eff, 'effBasis': INFERENCE, 'effRefs': []}


def msb_note(it, check, asr_by_guid):
    """Side-effect note for one generated baseline check (it = the baseline item it came from)."""
    name, item, rec = it['Name'], (it['RegistryItem'] or ''), it['RecommendedValue']
    path = (it['RegistryPath'] or '').upper()
    if name.startswith('Internet Explorer'):
        return _ie(it)
    if it['Method'] == 'accesschk':
        priv = it['MethodArgument']
        if priv == 'SeDenyNetworkLogonRight':
            return {'does': 'Denies network logon to local accounts ("Local account").',
                    'effects': 'Read-only in Palisade. Applied by Group Policy, local accounts can no longer use file shares, WMI or other network access to this PC, which ends workgroup sharing and remote administration with local accounts.',
                    'effBasis': VERIFIED, 'effRefs': [U_LOCALACCT]}
        if priv == 'SeDenyRemoteInteractiveLogonRight':
            return {'does': 'Denies Remote Desktop logon to local accounts ("Local account").',
                    'effects': 'Read-only in Palisade. Applied by Group Policy, nobody can connect to this PC over Remote Desktop with a local account; use domain or Entra ID accounts.',
                    'effBasis': VERIFIED, 'effRefs': [U_LOCALACCT]}
        return _right(it, check)
    if 'ASR' in name and re.fullmatch(r'[0-9a-fA-F-]{36}', item):
        cid = asr_by_guid.get(item.lower())
        # The baseline asks for audit (2) in one rule, PsExec and WMI commands. The text of the curated check is about
        # blocking, which this value does not do (1.35.0, R-455).
        if cid and str(rec) == '2':
            n = _same(cid, 'Group Policy form of the ASR rule, in audit mode: ')
            n['effects'] = 'Nothing is blocked: Defender only records what the rule would have stopped (event 1122). Set to 1, it would block: ' + n['effects']
            return n
        return _same(cid, 'Group Policy form of the ASR rule: ') if cid else None
    if 'ExploitGuard_ASR_Rules' == item:
        return {'does': 'Turns on configuring attack surface reduction rules through Group Policy.',
                'effects': 'Nothing by itself: the individual rule settings decide what is blocked or audited.', 'effBasis': INFERENCE, 'effRefs': [U_ASR]}
    if item in DEF_SAME:
        return _same(DEF_SAME[item], 'Through Group Policy: ')
    for (p, v), cid in REG_SAME.items():
        if item.upper() == v and (not p or p in path):
            return _same(cid, 'Through Group Policy: ')
    if 'MRXSMB10' in path:
        return _s('Disables the SMBv1 client driver.', 'This PC can no longer open shares on devices that only speak SMBv1, such as old NAS boxes, printers and media players. A restart is needed.')
    simple = MSB_SIMPLE.get(item) or MSB_SIMPLE.get(name)
    if simple:
        return dict(simple)
    if 'WINDOWSFIREWALL' in path:
        return _firewall(it)
    if re.match(r'(KDC|Kerberos): Configure hash algorithms', name):
        dc = name.startswith('KDC')
        return {'does': 'Sets which hash algorithms certificate logon (PKINIT, used by smart cards and Windows Hello for Business certificates) accepts: SHA-1 off, SHA-256, SHA-384 and SHA-512 on.',
                'effects': ('Only matters on domain controllers; ' if dc else '') + 'smart cards or certificates that can only use SHA-1 for PKINIT fail to sign in.',
                'effBasis': INFERENCE, 'effRefs': []}
    if name.startswith('Sleep Settings: Allow standby states'):
        return {'does': 'Does not allow the standby sleep states S1 to S3 (%s).' % ('on battery' if 'battery' in name else 'plugged in'),
                'effects': 'PCs that rely on classic sleep cannot use it, so they hibernate, stay on or shut down instead. The policy text does not say whether Modern Standby is affected.',
                'effBasis': VERIFIED, 'effRefs': [U_POWER]}
    if name.startswith('Sleep Settings: Require a password'):
        return {'does': 'Asks for the password when the PC wakes from sleep (%s).' % ('on battery' if 'battery' in name else 'plugged in'),
                'effects': 'Users sign in again after sleep, which is the Windows default behavior.', 'effBasis': VERIFIED, 'effRefs': [U_POWER]}
    if name.startswith('Event Log Service:'):
        log = name.split(':')[1].strip()
        return {'does': 'Sets the %s event log maximum size to %s KB through policy.' % (log, rec),
                'effects': 'Uses up to that much disk, older events stay longer, and the size can no longer be changed in Event Viewer while the policy applies.',
                'effBasis': INFERENCE, 'effRefs': []}
    m = re.match(r'Xbox .*\((\w+)\)', name)
    if m and m.group(1) in XBOX:
        does, eff = XBOX[m.group(1)]
        return {'does': does, 'effects': eff, 'effBasis': INFERENCE, 'effRefs': []}
    if it['Method'] == 'auditpol':
        return {'does': 'Audits %s (%s).' % (name, rec.lower()),
                'effects': 'Low volume on most workstations; adds Security log events when the audited activity happens.', 'effBasis': INFERENCE, 'effRefs': []}
    return None


XBOX = {
    'XboxGipSvc': ('Disables the Xbox Accessory Management Service.', 'The Xbox Accessories app cannot configure or update controllers and headsets; basic controller input usually keeps working.'),
    'XblAuthManager': ('Disables Xbox Live sign-in for apps and games.', 'Games and the Xbox app cannot sign in to the Xbox network: no achievements, multiplayer or PC Game Pass titles that need it.'),
    'XblGameSave': ('Disables Xbox cloud saves for games.', 'Games that sync saves through the Xbox network stop syncing them.'),
    'XboxNetApiSvc': ('Disables the Xbox Live networking service.', 'Xbox multiplayer connectivity and party chat can fail.'),
}


def _firewall(it):
    name, item, rec = it['Name'], it['RegistryItem'], it['RecommendedValue']
    prof = (re.search(r'\((\w+) Profile', name) or [None, 'this'])[1].lower()
    if item == 'EnableFirewall':
        return {'does': 'Turns Windows Firewall on for the %s profile through policy.' % prof,
                'effects': 'Users can no longer switch the firewall off for that profile in Windows Security; incoming connections without an allow rule are dropped.', 'effBasis': INFERENCE, 'effRefs': [U_FWCSP]}
    if item == 'DefaultInboundAction':
        return {'does': 'Blocks unsolicited inbound connections on the %s profile through policy.' % prof,
                'effects': NOTES['FW-INBOUND']['effects'], 'effBasis': VERIFIED, 'effRefs': [U_FWCSP]}
    if item == 'DefaultOutboundAction':
        return {'does': 'Allows outbound connections by default on the %s profile through policy.' % prof,
                'effects': 'Nothing visible: this is the Windows default, and outbound traffic is only blocked by explicit rules.', 'effBasis': VERIFIED, 'effRefs': [U_FWCSP]}
    if item == 'DisableNotifications':
        return {'does': 'Stops firewall notifications when an app is blocked from listening on the %s profile.' % prof,
                'effects': 'Apps that want to accept connections are blocked silently, without the prompt that lets users allow them; an admin has to add a rule (games, local servers, casting).',
                'effBasis': VERIFIED, 'effRefs': [U_FWCSP]}
    if item == 'LogFileSize':
        return {'does': 'Caps the %s profile firewall log at %s KB.' % (prof, rec),
                'effects': 'Uses up to that much disk; the log wraps when full.', 'effBasis': VERIFIED, 'effRefs': [U_FWCSP]}
    if item == 'LogDroppedPackets':
        return {'does': 'Logs dropped packets on the %s profile.' % prof, 'effects': NOTES['FW-LOGDROP']['effects'], 'effBasis': INFERENCE, 'effRefs': []}
    if item == 'LogSuccessfulConnections':
        return {'does': 'Logs every allowed connection on the %s profile.' % prof,
                'effects': 'The log fills and wraps quickly on busy machines, so older entries disappear sooner; a little extra disk activity.', 'effBasis': INFERENCE, 'effRefs': []}
    if item == 'AllowLocalPolicyMerge':
        return {'does': 'On the %s profile, ignores firewall rules created locally by apps, installers or local admins; only Group Policy and MDM rules apply.' % prof,
                'effects': 'Apps that add their own inbound rules (games, file sharing, development servers, meeting tools) cannot accept incoming connections on public networks. Rules set in local Group Policy still apply.',
                'effBasis': VERIFIED, 'effRefs': [U_FWCSP, U_FWRULES]}
    if item == 'AllowLocalIPsecPolicyMerge':
        return {'does': 'On the %s profile, ignores connection security (IPsec) rules created locally.' % prof,
                'effects': 'Local IPsec rules, used by some VPN or isolation tools, are not enforced on public networks.', 'effBasis': VERIFIED, 'effRefs': [U_FWCSP]}
    return None


def _s(does, effects, basis=INFERENCE, *refs):
    return {'does': does, 'effects': effects, 'effBasis': basis, 'effRefs': list(refs)}


MSB_SIMPLE = {
    # account policy
    'Allow Administrator account lockout': _s('Lets the built-in Administrator account be locked out after failed sign-ins, like other accounts.',
        'Repeated wrong passwords can lock out the built-in Administrator, which removes a last-resort local admin until the lockout ends.'),
    'Length of password history maintained': _s('Remembers the last 24 passwords of local accounts so they cannot be reused.',
        'Users must choose a password they have not used recently at each change.'),
    'Store passwords using reversible encryption': _s('Keeps passwords from being stored with reversible encryption.',
        'Nothing visible; this is the Windows default, and only Digest or CHAP setups that need reversible passwords notice.'),
    # security options
    'RequireSignOrSeal': _s('Requires the domain secure channel (Netlogon) to be signed or encrypted.', 'Only matters on domain-joined PCs; all supported domain controllers support it.'),
    'SealSecureChannel': _s('Encrypts the domain secure channel whenever possible.', 'Only matters on domain-joined PCs; nothing visible with supported domain controllers.'),
    'SignSecureChannel': _s('Signs the domain secure channel whenever possible.', 'Only matters on domain-joined PCs; nothing visible with supported domain controllers.'),
    'DisablePasswordChange': _s('Lets the computer change its machine account password regularly.',
        'Nothing visible on domain-joined PCs, although restoring a VM snapshot older than the last change can break its trust with the domain.'),
    'RequireStrongKey': _s('Requires a 128-bit session key for the domain secure channel.', 'Only matters on domain-joined PCs; all supported domain controllers support it.'),
    'ScRemoveOption': _s('Locks the session when the smart card is removed.',
        'Pulling the smart card (or a security key used as one) locks the PC at once; it needs the Smart Card Removal Policy service.'),
    'EnablePlainTextPassword': _s('Stops the SMB client from sending cleartext passwords to third-party SMB servers.', 'Nothing visible; this is the default, and only ancient servers that need cleartext fail.'),
    'Network access: Allow anonymous SID/Name translation': _s('Blocks anonymous translation between account names and SIDs.', 'Nothing visible; this is the Windows default.'),
    'allownullsessionfallback': _s('Stops LocalSystem from falling back to a NULL session when it cannot authenticate.', 'Nothing visible on current Windows; only old services that relied on NULL sessions fail.'),
    'ProtectionMode': _s('Strengthens the default permissions of internal system objects such as symbolic links.', 'Nothing visible; this is the Windows default.'),
    'ConsentPromptBehaviorEnhancedAdmin': _s('Sets the elevation prompt used when Administrator protection is on to ask for Windows Hello or credentials on the secure desktop.',
        'Only matters when Administrator protection is turned on; each elevation then needs Hello or credentials.'),
    'EnableInstallerDetection': _s('Prompts for elevation when Windows detects an installer by its name or contents.',
        'Old setup programs without a manifest show an elevation prompt. Microsoft describes the default as on for Home and off for Enterprise; a clean Windows 11 Enterprise has it on.', VERIFIED, U_UAC),
    'EnableSecureUIAPaths': _s('Only elevates UIAccess apps (accessibility tools) installed in secure locations such as Program Files.',
        'Accessibility tools installed elsewhere cannot interact with elevated windows.'),
    'EnableVirtualization': _s('Redirects legacy apps\' failed writes to protected folders and registry keys into per-user locations.',
        'Nothing visible; this is the default, and without it old apps that write to protected locations fail.', VERIFIED, U_UAC),
    # personalization, notifications, cloud content
    'NoLockScreenCamera': _s('Turns off the camera on the lock screen.', 'Users cannot take photos from the lock screen.'),
    'NoLockScreenSlideshow': _s('Turns off the picture slide show on the lock screen.', 'The lock screen shows a static image instead of a slide show.'),
    'Notifications: Turn off toast notifications on the lock screen': _s('Turns off app notifications on the lock screen.', 'Message, calendar and other notifications no longer appear while the PC is locked.'),
    'DisableThirdPartySuggestions': _s('Stops Windows Spotlight from suggesting third-party content.', 'Spotlight and suggestions show only Microsoft content.'),
    'DisableWindowsConsumerFeatures': _s('Turns off Microsoft consumer experiences such as suggested and automatically installed promoted apps.',
        'No promoted third-party apps appear in Start; the policy is only enforced on Enterprise and Education editions.'),
    # SMB
    'AuditClientDoesNotSupportEncryption': _s('Logs an event when an SMB client that cannot encrypt connects to this PC.', 'Audit only: events in the SMB server log show which clients would fail if encryption were required.', VERIFIED, U_SMBHARD),
    'AuditClientDoesNotSupportSigning': _s('Logs an event when an SMB client that cannot sign connects to this PC.', 'Audit only: events in the SMB server log show which clients would fail if signing were required.', VERIFIED, U_SMBHARD),
    'AuditInsecureGuestLogon': _s('Logs an event when SMB guest logon is used.', 'Audit only: events show which devices still rely on guest access.', VERIFIED, U_SMBHARD),
    'AuditServerDoesNotSupportEncryption': _s('Logs an event when this PC connects to an SMB server that cannot encrypt.', 'Audit only: events in the SMB client log show which servers would fail if encryption were required.', VERIFIED, U_SMBHARD),
    'AuditServerDoesNotSupportSigning': _s('Logs an event when this PC connects to an SMB server that cannot sign.', 'Audit only: events in the SMB client log show which servers would fail if signing were required.', VERIFIED, U_SMBHARD),
    'EnableAuthRateLimiter': _s('Turns on the SMB server authentication rate limiter.', 'Each failed NTLM or local Kerberos sign-in to this PC\'s shares is delayed (2 seconds by default), which slows password guessing and anyone who mistypes.', VERIFIED, U_SMBHARD),
    'InvalidAuthenticationDelayTimeInMs': _s('Sets the delay after each failed SMB authentication to 2000 ms.', 'Each failed sign-in to this PC\'s shares waits 2 seconds; scripts that try many credentials slow down.', VERIFIED, U_SMBHARD),
    'EnableMailslots': _s('Turns off remote mailslots, an obsolete SMB messaging protocol.', 'Microsoft calls remote mailslots deprecated and unsafe and no longer turns them on by default, so only software that still relies on them, such as very old network browsing tools, is affected.', VERIFIED, U_SMBHARD),
    'MaxSmb2Dialect': _s('Caps the highest SMB version at 3.1.1, the current maximum.', 'Nothing visible; no newer SMB version exists today.'),
    'MinSmb2Dialect': _s('Requires at least SMB 3.0 (Palisade also accepts a stricter minimum).',
        'Devices that only speak SMB 2.x (older NAS boxes, printers, media players, embedded systems with old Samba) cannot connect.', VERIFIED, U_SMBHARD),
    'RequireEncryption': _s('Leaves SMB client encryption optional, as the baseline does (Palisade also accepts requiring it).',
        'Nothing at the baseline value. If you require encryption, servers without SMB 3 encryption can no longer be reached.', VERIFIED, U_SMBHARD),
    # networking
    'NC_ShowSharedAccessUI': _s('Prevents Internet Connection Sharing on the domain network.', 'Users cannot share this PC\'s internet connection while it is on the domain network.'),
    'fBlockNonDomain': _s('Blocks connections to non-domain networks while the PC is connected to the domain network.', 'A laptop on the corporate network cannot join Wi-Fi or other non-domain networks at the same time.'),
    'AutoConnectAllowedOEM': _s('Stops Windows from connecting automatically to suggested open hotspots and networks shared by contacts.', 'Users pick and join hotspots themselves.'),
    # printing
    'RedirectionGuardPolicy': _s('Turns on Redirection Guard for the print spooler, so it does not follow file system redirections such as junctions.', 'Rare: print drivers that rely on redirected paths can fail to install or print.'),
    'RpcUseNamedPipeProtocol': _s('Makes the print client use RPC over TCP, the Windows 11 default.', 'Printing to a server needs TCP port 135 and the dynamic RPC ports open through firewalls; setups that only allow named pipes fail.', VERIFIED, U_PRINTRPC),
    'RpcAuthentication': _s('Uses the default authentication for outgoing print RPC connections.', 'Nothing visible; this is the default.'),
    'RpcProtocols': _s('Makes the print spooler accept incoming print RPC over TCP only.', 'Clients that reach printers shared from this PC over named pipes fail; Windows 11 clients use TCP.', VERIFIED, U_PRINTRPC),
    'ForceKerberosForRpc': _s('Lets incoming print RPC use Negotiate (Kerberos or NTLM).', 'Nothing visible; this is the default.'),
    'RpcTcpPort': _s('Uses a dynamic port for print RPC over TCP.', 'Firewalls between clients and printers shared from this PC must allow the dynamic RPC range (49152-65535).', VERIFIED, U_PRINTRPC),
    'CopyFilesPolicy': _s('Limits the print queue-specific files that are processed to color profiles.', 'Printer drivers that depend on other vendor files copied to the queue may lose features.'),
    # system
    'AllowProtectedCreds': _s('Lets this PC accept delegated non-exportable credentials as a remote host (Remote Credential Guard and Restricted Admin).', 'Nothing visible; it enables safer Remote Desktop sign-in modes when clients ask for them.'),
    'EnableVirtualizationBasedSecurity': _s('Turns on virtualization-based security through policy.', 'Hyper-V runs underneath Windows: some memory is reserved, there is a small performance cost, and other hypervisors run on top of Hyper-V.'),
    'HypervisorEnforcedCodeIntegrity': _s('Turns on memory integrity through policy, with UEFI lock.',
        'Incompatible drivers are blocked as with memory integrity in general. With UEFI lock the setting cannot be turned off remotely, and Microsoft\'s recovery steps require disabling Secure Boot first.', VERIFIED, U_VBSCSP, U_HVCI),
    'LsaCfgFlags': _s('Turns on Credential Guard through policy, with UEFI lock.',
        'Same effects as Credential Guard (NTLMv1, MS-CHAPv2, Digest and CredSSP lose single sign-on). With UEFI lock, turning it off needs more than policy: firmware variables must be cleared and a prompt confirmed at the PC.', VERIFIED, U_CG, U_CGCFG),
    'ConfigureKernelShadowStacksLaunch': _s('Turns on kernel-mode hardware-enforced stack protection in enforcement mode.',
        'Needs an Intel 11th gen or AMD Zen 3 (or newer) CPU. Drivers on the incompatible list are blocked with a "A driver cannot load on this device" message, and the feature will not turn on while one is installed.', VERIFIED, U_KSTACK),
    'RequirePlatformSecurityFeatures': _s('Requires Secure Boot for virtualization-based security.', 'Nothing visible on modern PCs with Secure Boot on; without it, VBS features do not start.'),
    'ConfigureSystemGuardLaunch': _s('Turns on System Guard Secure Launch, which measures the boot with the CPU\'s dynamic root of trust.', 'Needs supported hardware and firmware; other PCs ignore it.'),
    'HVCIMATRequired': _s('Requires the UEFI Memory Attributes Table for memory integrity.', 'On older firmware without the table, memory integrity may not start.', VERIFIED, U_VBSCSP),
    'DenyDeviceClassesRetroactive': _s('Makes a list of blocked device setup classes count for devices that are installed already.', 'Nothing by itself: the list, which the baseline fills with the IEEE 1394 SBP-2 class (FireWire storage), is a policy Palisade does not write. Where a list is set, devices of its classes stop working.'),
    'DriverLoadPolicy': _s('Lets Early Launch Antimalware load good, unknown and bad-but-critical boot drivers.', 'Nothing visible; only boot drivers that antimalware marks bad and not critical are skipped.'),
    'DisableWebPnPDownload': _s('Stops downloading print drivers over HTTP.', 'Adding printers that rely on HTTP driver download (Internet Printing) needs drivers installed another way.'),
    'NoWebServices': _s('Turns off internet downloads for the legacy web publishing and online ordering wizards.', 'Nothing visible for most users.'),
    'BackupDirectory': _s('Backs up the LAPS-managed local admin password to Active Directory.', 'Only works on Active Directory domain-joined PCs; Entra-joined or workgroup PCs need a different backup directory.', INFERENCE, U_LAPS),
    'ADBackupDSRMPassword': _s('Backs up the Directory Services Restore Mode password on domain controllers.', 'Applies only to domain controllers; workstations ignore it.', VERIFIED, U_LAPS),
    'ADPasswordEncryptionEnabled': _s('Encrypts the LAPS password stored in Active Directory.', 'Needs domain functional level 2016 or later: below it, the password is not backed up to the directory at all. Only authorized decryptors can read it.', VERIFIED, U_LAPS),
    'AllowCustomSSPsAPs': _s('Stops custom security support providers and authentication packages from loading into LSASS.', 'Third-party SSPs (some SSO, VPN or smart card middleware) no longer load.'),
    'EnumerateLocalUsers': _s('Stops the sign-in screen from listing local users on domain-joined PCs.', 'Users type their local user name.', VERIFIED, U_WINLOGON),
    'AllowDomainPINLogon': _s('Turns off convenience PIN sign-in for domain users.', 'Domain users cannot sign in with a convenience PIN; Windows Hello for Business PINs are not affected.'),
    'fAllowToGetHelp': _s('Turns off solicited Remote Assistance.', 'Users cannot invite someone to help them through Remote Assistance; Quick Assist is separate.'),
    'RestrictRemoteClients': _s('Requires RPC clients to authenticate, except for interfaces that explicitly allow anonymous calls.', 'Rare: software that calls RPC interfaces anonymously gets access denied.'),
    'LetAppsActivateWithVoiceAboveLock': _s('Stops apps from being activated by voice while the PC is locked.', 'Voice assistants do not respond on the lock screen.'),
    'MSAOptional': _s('Lets Store apps that support it use an organizational account instead of a Microsoft account.', 'Nothing visible; apps may stop insisting on a Microsoft account.'),
    'EnhancedAntiSpoofing': _s('Requires enhanced anti-spoofing for Windows Hello face sign-in on devices that support it.', 'Face sign-in may be unavailable with cameras that lack the required capability.'),
    'DisableExternalDMAUnderLock': _s('Blocks new DMA-capable devices, such as Thunderbolt devices, while the PC is locked.', 'Docks and devices plugged in while the PC is locked start only after it is unlocked.'),
    'UseEnhancedPin': _s('Allows enhanced PINs with letters, symbols and spaces for BitLocker startup.', 'Only matters with a startup PIN; some characters are hard to type on the pre-boot keyboard layout.'),
    'RDVDenyWriteAccess': _s('Mounts removable drives that are not BitLocker-protected as read-only.',
        'Users cannot copy files to unencrypted USB sticks, external disks or SD cards until they are encrypted with BitLocker To Go; reading still works.', VERIFIED, U_BLCSP),
    'RDVDenyCrossOrg': _s('Does not restrict writing to drives that another organization encrypted.', 'Nothing at the baseline value.', VERIFIED, U_BLCSP),
    'EnumerateAdministrators': _s('Stops elevation prompts from listing administrator accounts.', 'Standard users must type an admin user name and password to elevate.'),
    'DisableMotWOnInsecurePathCopy': _s('Keeps adding Mark of the Web to files copied from insecure sources.',
        'Documents copied from such sources open in Protected View and programs get SmartScreen checks, as if they had been downloaded.'),
    'DisablePasswordSaving': _s('Stops Remote Desktop Connection from saving passwords.', 'Users type the password for each connection, and saving an RDP file removes any password stored in it.', VERIFIED, U_RDS),
    'fDisableCdm': _s('Blocks drive redirection into Remote Desktop sessions on this PC.', 'People connecting to this PC cannot use their local drives in the session, and copying files through the clipboard is also blocked.', VERIFIED, U_RDS),
    'fPromptForPassword': _s('Always asks for a password on Remote Desktop connections to this PC.', 'Saved credentials and single sign-on from the client are ignored, so users type the password at every connection.', VERIFIED, U_RDS),
    'fEncryptRPCTraffic': _s('Requires secure RPC for Remote Desktop administration.', 'Nothing visible with current clients.', VERIFIED, U_RDS),
    'DisableEnclosureDownload': _s('Stops RSS feeds from downloading attachments (enclosures).', 'Nothing visible for most users.'),
    'AllowIndexingEncryptedStoresOrItems': _s('Stops Windows Search from indexing encrypted files and stores.', 'The contents of encrypted (EFS) files no longer show up in search results.'),
    'AllowGameDVR': _s('Turns off Xbox Game Bar recording and broadcasting.', 'Users cannot record gameplay clips or broadcast with Game Bar.'),
    'AllowWindowsInkWorkspace': _s('Allows Windows Ink Workspace, but not above the lock screen.', 'Pen users cannot open Ink Workspace from the lock screen.'),
    'EnableMPR': _s('Stops Winlogon from passing the user\'s password to network providers in MPR notifications.',
        'Third-party network providers that used the sign-in password (some legacy drive-mapping or credential sync tools) receive an empty password.', VERIFIED, U_WINLOGON),
    'EnableScriptBlockInvocationLogging': _s('Leaves PowerShell script block invocation (start and stop) logging off.', 'Keeps PowerShell log volume down; script block content is still logged.'),
    'AllowDigest': _s('Stops the WinRM client from using Digest authentication.', 'Scripts that connect to endpoints accepting only Digest fail.', VERIFIED, U_WINRM),
    'XblGameSaveTask': _s('Disables the Xbox Live game save standby task.', 'Cloud game saves are not synced in the background.'),
    # Defender policy values without a curated twin
    'DisableLocalAdminMerge': _s('Merges exclusions and settings that local administrators add with those from policy, the Windows default.', 'Nothing visible; locally added exclusions keep working alongside policy ones, also one that malware with administrator rights adds.'),
    'HideExclusionsFromLocalAdmins': _s('Hides the list of Defender exclusions from local administrators.',
        'Local admins no longer see exclusions in Windows Security or Get-MpPreference, which keeps malware from reading them but makes troubleshooting harder.'),
    'DisableRoutinelyTakingAction': _s('Lets Defender act on detected threats automatically, the default.', 'Nothing visible; detections are remediated without waiting for a user.'),
    'PassiveRemediation': _s('Turns on EDR in block mode, so Defender for Endpoint can remediate detections even when another antivirus is primary.', 'Only matters on devices onboarded to Defender for Endpoint with Plan 2; elsewhere it has no effect.'),
    'SubmitSamplesConsent': _s('Sends all suspicious file samples to Microsoft automatically, including files that may contain personal data.',
        'Documents and other files that may hold personal or business data can be uploaded for analysis without a prompt; the AV-SAMPLES check uses the more private "safe samples" level.', VERIFIED, U_DEFCSP),
    'EnableConvertWarnToBlock': _s('Turns network protection warnings for malicious sites into blocks.', 'Users can no longer click through the warning; the connection is simply blocked.', VERIFIED, U_NETPROT),
    'RealtimeScanDirection': _s('Scans files both when they are written and when they are read, the default.', 'Nothing visible; this is the default.', VERIFIED, U_DEFCSP),
    'OobeEnableRtpAndSigUpdate': _s('Turns on real-time protection and definition updates during Windows setup (OOBE).', 'Setup can take a little longer while definitions download.'),
    'DisableOnAccessProtection': _s('Keeps monitoring of file and program activity on, the default.', 'Nothing visible; this is the default.'),
    'DisableRealtimeMonitoring': _s('Keeps real-time protection on through policy.', 'Users cannot switch real-time protection off in Windows Security while the policy applies.'),
    'DisableScanOnRealtimeEnable': _s('Scans running processes whenever real-time protection is turned on, the default.', 'Nothing visible; this is the default.'),
    'EnableDynamicSignatureDroppedEventReporting': _s('Reports when Defender drops dynamic signatures.', 'Adds a few diagnostic events; users see nothing.'),
    'QuickScanIncludeExclusions': _s('Makes quick scans also check excluded files and folders.', 'Quick scans can take longer and touch files that were excluded for performance, such as databases or VM images.'),
    'DisableRemovableDriveScanning': _s('Includes USB and other removable drives in full scans.', 'Full scans take longer while large removable drives are attached.'),
    # Enhanced Phishing Protection
    'ServiceEnabled': _s('Turns on Enhanced Phishing Protection, which watches where the Windows password is typed.',
        'With no warning options set it runs in audit mode, and users cannot turn it off. It only covers password sign-in, not Windows Hello.', VERIFIED, U_EPP),
    'NotifyMalicious': _s('Warns when the Windows password is typed into a reported phishing site or an app connected to one.', 'Users see a warning and are encouraged to change their password.', VERIFIED, U_EPP),
    'NotifyPasswordReuse': _s('Warns when the work or school password is reused on a site or app.', 'Users who reuse their password elsewhere get a warning each time.', VERIFIED, U_EPP),
    'NotifyUnsafeApp': _s('Warns when the password is typed into Notepad or Microsoft 365 apps such as Word.', 'Users who keep passwords in text files or documents are warned and told to delete them.', VERIFIED, U_EPP),
}

# ---------------------------------------------------------------- validation and application
GENERIC = {'no expected breakage.', 'none.', 'n/a', 'none expected.', 'uses more disk.', 'informational.', 'read-only.'}


def check_note(cid, n):
    errs = []
    for f in ('does', 'effects'):
        t = n.get(f) or ''
        if len(t) < (15 if f == 'effects' and t.startswith('Read-only') else 25):
            errs.append('%s: %s too short' % (cid, f))
        if t.strip().lower() in GENERIC:
            errs.append('%s: %s is generic' % (cid, f))
        if not t.endswith('.'):
            errs.append('%s: %s must end with a period' % (cid, f))
        if '  ' in t or '—' in t or '–' in t:
            errs.append('%s: %s has a double space or a dash character' % (cid, f))
        try:
            t.encode('ascii')
        except UnicodeEncodeError:
            errs.append('%s: %s is not ASCII' % (cid, f))
    if n['effBasis'] not in (VERIFIED, INFERENCE):
        errs.append(cid + ': bad effBasis')
    if n['effBasis'] == VERIFIED and not n['effRefs']:
        errs.append(cid + ': VERIFIED side effects need a source')
    for r in n['effRefs']:
        if not r.startswith('https://'):
            errs.append(cid + ': effRef not https')
    return errs


GENERIC_ADVICE = {'no expected breakage.', 'uses more disk.', 'informational.', 'read-only.', 'reported only.', 'restart required.',
                  'slightly longer scans.', 'no impact.'}


def advice_for(impact_note, effects):
    """The catalog's impactNote, shown as "Before you apply", unless it is generic or says nothing the side
    effects do not already say (every word of four letters or more already appears in them)."""
    note = (impact_note or '').strip()
    if not note or note.lower() in GENERIC_ADVICE:
        return ''
    words = set(re.findall(r'[a-z0-9]{4,}', note.lower()))
    if words and words <= set(re.findall(r'[a-z0-9]{4,}', effects.lower())):
        return ''
    return note


def apply(checks, msb_items):
    """Attach does/effects/effBasis/effRefs to every check; returns a list of errors."""
    errs = []
    items = {('U' if it['Scope'] == 'user' else '') + it['ID']: it for it in msb_items}
    asr_by_guid = {}
    for c in checks:
        if c['cat'] == 'ASR':
            for t in c.get('targets', []):
                asr_by_guid[t['id'].lower()] = c['id']
    used = set()
    for c in checks:
        cid = c['id']
        if c['cat'] == 'MSB':
            n = msb_note(items[cid[4:]], c, asr_by_guid)
            if n is None:
                errs.append(cid + ': no side-effect rule matches baseline item "%s"' % items[cid[4:]]['Name'])
                continue
        else:
            n = NOTES.get(cid)
            if n is None:
                errs.append(cid + ': no side-effect note')
                continue
            used.add(cid)
        errs += check_note(cid, n)
        c['does'], c['effects'], c['effBasis'], c['effRefs'] = n['does'], n['effects'], n['effBasis'], list(n['effRefs'])
        c.pop('quietNote', None)
        if c.get('impactNote') and not advice_for(c['impactNote'], n['effects']):
            c['quietNote'] = True
    for k in sorted(set(NOTES) - used):
        errs.append(k + ': note for a check that does not exist')
    return errs
